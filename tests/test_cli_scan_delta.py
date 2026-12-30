import json
import re
from pathlib import Path
import subprocess

import pytest

from factoryline import compat_sha
from factoryline.cli import main


@pytest.mark.parametrize(
    "flags,expected_json",
    [
        ([], False),
        (["--json"], True),
        (["--sarif"], True),
        (["--", "--json", "--sarif"], False),
    ],
)
def test_scan_preflight_only_uses_output_flags_before_separator(
    flags, expected_json, monkeypatch
):
    from factoryline import cli, cli_setup

    observed = []

    def preflight(root, command, dispatch, *, as_json):
        observed.append((command, as_json))
        return 3

    monkeypatch.setattr(cli_setup, "command_preflight", preflight)
    cli._lazy_import.cache_clear()
    try:
        assert main(["scan", *flags]) == 3
    finally:
        cli._lazy_import.cache_clear()
    assert observed == [("scan", expected_json)]


@pytest.mark.parametrize(
    "staged,deep,complete,code,expected",
    [
        (False, False, False, 0, True),
        (False, True, False, 0, False),
        (True, True, False, 0, True),
        (True, False, True, 0, False),
        (True, False, False, 4, False),
    ],
)
def test_record_live_scan_binds_only_explicit_staged_operations(
    staged, deep, complete, code, expected, tmp_path, monkeypatch
):
    from types import SimpleNamespace
    from factoryline import cli_scan_delta

    args = SimpleNamespace(staged=staged, deep=deep, require_complete=complete)
    record = {}
    operation = object()
    result = {"state": "PASS" if not code else "INCOMPLETE"}
    live = SimpleNamespace(
        record_scan_result=lambda data, **kw: record.update(data=data, **kw),
        live_record=lambda path: operation if path == tmp_path / "scan.json" else None,
    )
    verify = object()
    cli_scan_delta.record_live_scan(args, result, code, live, verify)
    assert record["data"] is result and record["static_only"] is expected
    if not staged:
        assert record["staged"] is None
        return
    monkeypatch.setattr(
        cli_scan_delta,
        "staged_live_clean",
        lambda *items: items == (Path.cwd(), operation, result, live, verify),
    )
    assert record["staged"](tmp_path / "scan.log", result)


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
    assert code == 4
    assert second["state"] == "INCOMPLETE"
    assert second["gate"]["decision"] == "BLOCKED"
    assert second["gate"]["reasons"] == ["incomplete_coverage"]
    assert second["delta"]["no_longer_observed"] == original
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


def test_compare_scan_reports_unauthenticated_history_without_overwriting_it(
    tmp_path, monkeypatch, capsys
):
    from argparse import Namespace
    from factoryline import cli_scan_delta
    from factoryline.cli_scan_delta import compare_scan, print_delta

    history = tmp_path / "observations.bin"
    history.write_bytes(b"unverified")
    monkeypatch.setattr(
        cli_scan_delta, "_history", lambda _: (history, b"k" * 32, (b"scope",))
    )
    scan = {"scope": "full", "run_receipt_sha256": "f" * 64}
    for explicit, expected in [(False, 0), (True, 2)]:
        result, code = compare_scan(
            Namespace(root=tmp_path, since_last=explicit), scan, 0
        )
        assert code == expected
        assert result["observation_receipt_sha256"] == scan["run_receipt_sha256"]
        assert result["delta"]["state"] == "unavailable"
        print_delta(result)
        assert "could not be authenticated" in capsys.readouterr().out
    assert history.read_bytes() == b"unverified"


def test_default_changed_selection_and_display(capsys):
    from argparse import Namespace
    from factoryline.cli_scan_scope import default_changed, print_changed
    from factoryline.cli_scan_delta import print_delta

    args = Namespace(deep=True, full=False, staged=False, since_last=True)
    assert default_changed(args)
    args.staged = True
    with pytest.raises(ValueError, match="--since-last requires"):
        default_changed(args)
    args.staged, args.full = False, True
    assert not default_changed(args)
    print_changed({"scope": "full"}, 2.0)
    assert capsys.readouterr().out == ""
    print_changed(
        {
            "scope": "changed",
            "changed_paths": ["app.py"],
            "timing": {"python_files_reused": 1},
        },
        1.25,
    )
    assert (
        "changed: 1 files in 1.25s (1 Python files reused)" in capsys.readouterr().out
    )
    print_delta({"delta": {"counts": {"new": 1, "no_longer_observed": 2}}})
    assert (
        capsys.readouterr().out.strip()
        == "Since last scan: new 1, no longer observed 2"
    )
