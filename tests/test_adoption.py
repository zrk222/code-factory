from __future__ import annotations


from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import runpy
import sys


import pytest

from factoryline.adoption import (
    FIRST_PROOF_CACHE_ENV,
    AdoptionError,
    _card_markdown,
    _call_records,
    _proof_selection,
    _digest,
    _sha,
    _scan_identity_projection,
    adoption_status,
    export_adoption_status,
    find_first_proof_candidates,
    proof_card_from_receipt,
    record_adoption_event,
    run_first_proof,
    run_first_proof_on_repo,
    run_deep_repository_audit,
    run_repo_scan,
    _repo_scan_state,
    _state_for_findings,
    _workspace_inventory,
    accept_scan_findings,
    load_scan_baseline,
    scan_baseline_expiry,
    scan_gate,
    verify_proof_card,
    write_proof_card,
    write_scan_baseline,
)
from factoryline.cli import main


def test_scan_output_contract_required_shapes_are_frozen_v1():
    import hashlib
    from factoryline.cli_first_lap import scan_output_contract

    schema = scan_output_contract()["output_schema"]
    canonical = json.dumps(
        schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    # Freeze the published envelope, not whitespace or platform line endings.
    assert hashlib.sha256(canonical).hexdigest() == (
        "d28527641b5367ed03f0e3316e570cd2b4812f252227e7844e6d276fcaca643e"
    )
    success, error = schema["oneOf"]
    assert set(success["required"]) == {
        "schema",
        "state",
        "verdict",
        "assessment",
        "static_security",
        "deep_audit",
        "evidence_limits",
        "next_actions",
        "scan_sha256",
        "run_receipt_sha256",
    }
    assert set(error["required"]) == {"schema", "state", "verdict", "message"}
    assert success["additionalProperties"] and error["additionalProperties"]


def _scan_interface_result(state="PASS", findings=()):
    return {
        "schema": "factory.repo-scan.v1",
        "state": state,
        "verdict": state,
        "assessment": {"files_discovered": 1},
        "static_security": {
            "state": state,
            "findings": list(findings),
            "audit_coverage": {"complete": state == "PASS"},
        },
        "deep_audit": None,
        "evidence_limits": [],
        "next_actions": [],
        "scan_sha256": "a" * 64,
        "run_receipt_sha256": "b" * 64,
    }


@pytest.mark.parametrize(
    "other", ["--json", "--output-contract", "--pre-commit-config"]
)
def test_scan_interface_format_conflicts_precede_execution(monkeypatch, other):
    import factoryline.adoption as adoption

    def forbidden(*args, **kwargs):
        pytest.fail("format conflict invoked scanner")

    monkeypatch.setattr(adoption, "run_repo_scan", forbidden)
    with pytest.raises(SystemExit) as error:
        main(["scan", "--sarif", other])
    assert error.value.code == 2


@pytest.mark.parametrize(
    "flags,structured",
    [
        ([], False),
        (["--json"], True),
        (["--sarif"], True),
        (["--", "--json"], False),
        (["--", "--sarif"], False),
    ],
)
def test_scan_preflight_respects_output_format_and_separator(
    tmp_path, monkeypatch, flags, structured
):
    from factoryline import cli

    def preflight(root, command, dispatch, *, as_json):
        assert command == "scan" and root == tmp_path
        assert as_json is structured
        return 17

    original = cli._lazy_import

    def resolve(module, symbol):
        if (module, symbol) == ("cli_setup", "command_preflight"):
            return preflight
        return original(module, symbol)

    monkeypatch.setattr(cli, "_lazy_import", resolve)
    assert main(["scan", "--root", str(tmp_path), *flags]) == 17


@pytest.mark.parametrize("option", ["--output-contract", "--output-contr"])
def test_scan_output_contract_is_bound_and_discovery_does_not_scan(
    tmp_path, monkeypatch, capsys, option
):
    import hashlib
    import factoryline.cli_first_lap as cli
    import factoryline.adoption as adoption

    monkeypatch.setattr(
        adoption, "run_repo_scan", lambda *a, **k: pytest.fail("discovery scanned")
    )
    missing = tmp_path / "not created"
    assert main(["scan", "--root", str(missing), option]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == cli.scan_output_contract()
    assert result["schema"] == "factory.scan-interface-discovery.v1"
    raw = (Path(cli.__file__).parent / "data" / "repo_scan.schema.json").read_bytes()
    assert result["contract_sha256"] == hashlib.sha256(raw).hexdigest()
    assert result["output_schema"] == json.loads(raw)
    assert not missing.exists()


@pytest.mark.parametrize("option", ["--pre-commit-config", "--pre-commit-confi"])
def test_scan_precommit_configuration_is_print_only(
    tmp_path, monkeypatch, capsys, option
):
    import yaml
    import factoryline.adoption as adoption

    monkeypatch.setattr(
        adoption, "run_repo_scan", lambda *a, **k: pytest.fail("config scanned")
    )
    assert main(["scan", "--root", str(tmp_path / "missing"), option]) == 0
    text = capsys.readouterr().out
    scan_hook, janitor_hook = yaml.safe_load(text)["repos"][0]["hooks"]
    hook = scan_hook
    assert hook["entry"] == "factory check --staged"
    assert janitor_hook["entry"] == "factory ops janitor guard --staged --pre-commit"
    assert hook["language"] == "system"
    assert hook["pass_filenames"] is False and hook["require_serial"] is True
    assert "types_or" not in hook and hook["stages"] == ["pre-commit"]
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "option",
    [
        "--sarif",
        "--sar",
        "--output-contract",
        "--output-contr",
        "--pre-commit-config",
        "--pre-commit-confi",
    ],
)
def test_scan_interface_machine_modes_disable_tty_update_check(option):
    from factoryline.cli import _interactive_update_check_allowed

    class Tty:
        def isatty(self):
            return True

    assert not _interactive_update_check_allowed(
        ["scan", option], stdin=Tty(), stderr=Tty(), environ={}
    )


def test_scan_output_contract_corruption_fails_without_scanning(
    tmp_path, monkeypatch, capsys
):
    import importlib.resources
    import factoryline.adoption as adoption

    class CorruptResource:
        def joinpath(self, *parts):
            return self

        def read_bytes(self):
            return b"PRIVATE_CORRUPT_CONTRACT"

    monkeypatch.setattr(importlib.resources, "files", lambda *a: CorruptResource())
    monkeypatch.setattr(
        adoption, "run_repo_scan", lambda *a, **k: pytest.fail("corruption scanned")
    )
    missing = tmp_path / "private missing root"
    assert main(["scan", "--root", str(missing), "--output-contract"]) == 2
    captured = capsys.readouterr()
    error = json.loads(captured.err)
    assert error["schema"] == "factory.scan-interface.error.v1"
    assert not captured.out and not missing.exists()
    assert "PRIVATE_CORRUPT" not in captured.err and str(missing) not in captured.err


@pytest.mark.parametrize(
    "state,require_complete,expected",
    [
        ("PASS", False, 0),
        ("BLOCKED", False, 2),
        ("INCOMPLETE", False, 4),
        ("INCOMPLETE", True, 2),
    ],
)
def test_scan_sarif_one_execution_and_original_exit(
    tmp_path, monkeypatch, capsys, state, require_complete, expected
):
    import factoryline.adoption as adoption

    calls = []
    result = _scan_interface_result(state)
    monkeypatch.setattr(
        adoption, "run_repo_scan", lambda *a, **k: calls.append((a, k)) or result
    )
    argv = ["scan", "--root", str(tmp_path), "--sarif"]
    assert main(argv + (["--require-complete"] if require_complete else [])) == expected
    document = json.loads(capsys.readouterr().out)
    assert len(calls) == 1 and document["version"] == "2.1.0"
    run = document["runs"][0]
    assert state in json.dumps(run["properties"])
    if state != "PASS":
        assert run["invocations"][0]["toolExecutionNotifications"]


@pytest.mark.parametrize("format_option", ["--json", "--sarif"])
def test_scan_positional_root_and_strict_alias(
    tmp_path, monkeypatch, capsys, format_option
):
    from factoryline import adoption, ops_telemetry
    from factoryline.cli import _build_parser
    from factoryline.cli_bootstrap import _root_from_argv
    from factoryline.cli_first_lap import scan_workspace_arg
    from factoryline.security_sensors import fast_checks

    scans = []
    advisories = []
    receipts = []

    def scan(root, **_kwargs):
        scans.append(root)
        return _scan_interface_result("INCOMPLETE")

    def fast_scan(root, **_kwargs):
        advisories.append(root)
        return {}

    monkeypatch.setattr(adoption, "run_repo_scan", scan)
    monkeypatch.setattr(fast_checks, "run_fast_checks", fast_scan)
    monkeypatch.setattr(
        ops_telemetry,
        "record_lifecycle",
        lambda root, *_args, **_kwargs: receipts.append(root),
    )
    argv = ["scan", format_option, str(tmp_path), "--strict"]
    parsed = _build_parser().parse_args(argv)
    assert scan_workspace_arg(parsed) == str(tmp_path)
    assert _root_from_argv(argv, tmp_path.parent) == tmp_path.resolve()
    assert parsed.require_complete
    assert main(argv) == 2
    assert "INCOMPLETE" in json.dumps(json.loads(capsys.readouterr().out))
    assert scans == [tmp_path.resolve()]
    assert advisories == ([tmp_path.resolve()] if format_option == "--json" else [])
    assert receipts == [tmp_path.resolve()]


def test_scan_rejects_positional_root_with_root_flag(tmp_path, monkeypatch, capsys):
    from factoryline import adoption

    monkeypatch.setattr(
        adoption, "run_repo_scan", lambda *a, **k: pytest.fail("unexpected scan")
    )
    with pytest.raises(SystemExit) as result:
        main(["scan", str(tmp_path), "--root", str(tmp_path), "--json"])
    assert result.value.code == 2
    error = capsys.readouterr().err
    assert error.count("not allowed with argument") == 1


def test_scan_sarif_shared_selection_preserves_static_multiplicity():
    import factoryline.cli_first_lap as cli

    static = {
        "code": "STATIC",
        "message": "review",
        "path": "file with space.py",
        "line": 1,
    }
    native = {**static, "lane_id": "lane", "finding_id": "native"}
    result = _scan_interface_result(findings=[static, static, native])
    result["deep_audit"] = {
        "lanes": [{"measurement_id": "other", "result": {"findings": [native]}}]
    }
    assert cli._scan_findings(result) == [static, static, native]
    assert len(cli._scan_sarif(result, 0)["runs"][0]["results"]) == 3


@pytest.mark.parametrize("failed", [True, False])
def test_scan_execution_successful_follows_analyzer_not_blocked_verdict(failed):
    from factoryline.cli_first_lap import _scan_execution_successful, _scan_sarif

    result = _scan_interface_result("BLOCKED")
    result["static_security"]["state"] = "INVALID" if failed else "BLOCKED"
    invocation = _scan_sarif(result, 2)["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is (not failed)
    assert _scan_execution_successful(result) is (not failed)


@pytest.mark.parametrize(
    "argv,expected",
    [
        (["scan", "--output-contr"], True),
        (["scan", "--pre-commit-confi"], True),
        (["scan", "--oracle-evidence"], False),
        (["plan", "--output-contr"], False),
    ],
)
def test_scan_machine_option_matches_only_discovery_prefixes(argv, expected):
    from factoryline.ops_telemetry import _scan_machine_option

    assert (
        _scan_machine_option(argv, ("--output-contract", "--pre-commit-config"))
        is expected
    )


def test_scan_sarif_malformed_tenant_contract_is_unsuccessful(tmp_path, capsys):
    (tmp_path / "app.py").write_text("value = 1\n")
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory/tenant-read-contract.json").write_text("{}")
    assert main(["scan", "--root", str(tmp_path), "--static-only", "--sarif"]) == 2
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False


@pytest.mark.parametrize(
    "path,line",
    [
        ("/absolute.py", 1),
        ("../escape.py", 1),
        ("folder\\file.py", 1),
        ("bad\x00.py", 1),
        ("safe.py", None),
        ("safe.py", True),
    ],
)
def test_scan_sarif_unsafe_or_unknown_locations_retain_findings(path, line):
    import factoryline.cli_first_lap as cli

    result = _scan_interface_result(
        findings=[{"code": "RULE", "message": "review", "path": path, "line": line}]
    )
    run = cli._scan_sarif(result, 0)["runs"][0]
    assert len(run["results"]) == 1
    assert not run["results"][0].get("locations")
    assert run["invocations"][0]["toolExecutionNotifications"]


def test_scan_sarif_unicode_uri_and_private_payload_omission():
    import factoryline.cli_first_lap as cli

    row = {
        "code": "RULE",
        "path": "src/été file.py",
        "line": 3,
        "column": 17,
        "message": "Review finding",
        "facts": {"token": "PRIVATE_FACT"},
        "snippet": "PRIVATE_SNIPPET",
    }
    run = cli._scan_sarif(_scan_interface_result(findings=[row]), 0)["runs"][0]
    location = run["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "src/%C3%A9t%C3%A9%20file.py"
    assert location["region"] == {"startLine": 3}
    assert "PRIVATE_" not in json.dumps(run)


@pytest.mark.parametrize(
    "private_path",
    [
        r"\\private-server\private-share\customer\app.py",
        r"C:\private\app.py",
        "/private/app.py",
    ],
)
def test_scan_sarif_diagnostic_redacts_absolute_roots(private_path):
    from factoryline.cli_first_lap import _sarif_message

    assert _sarif_message({"message": f"Cannot inspect {private_path} safely"}) == (
        "Cannot inspect [local path] safely"
    )


@pytest.mark.parametrize(
    "error", [OSError("PRIVATE_PATH"), ValueError("PRIVATE_SCHEMA")]
)
def test_scan_sarif_unavailable_contract_is_structured_failure(
    monkeypatch, capsys, error
):
    import factoryline.adoption as adoption
    import factoryline.cli_first_lap as cli
    from factoryline import runtime_audit_policy as policy

    monkeypatch.setattr(
        policy,
        "preflight_doctor_trigger",
        lambda *a, **kw: dict(
            exit_code=0,
            report=dict(repairs=[dict(action="restore_meter", verified=False)]),
        ),
    )

    calls = []
    monkeypatch.setattr(
        adoption,
        "run_repo_scan",
        lambda *a, **k: calls.append(1) or _scan_interface_result(),
    )

    def unavailable():
        raise error

    monkeypatch.setattr(cli, "scan_output_contract", unavailable)
    assert main(["scan", "--sarif"]) == 2
    captured = capsys.readouterr()
    assert not captured.out and calls == [1]
    assert json.loads(captured.err)["schema"] == "factory.scan-interface.error.v1"
    assert "PRIVATE_" not in captured.err


def test_scan_sarif_invalid_exception_is_unsuccessful(monkeypatch, capsys):
    import factoryline.adoption as adoption

    def invalid(*args, **kwargs):
        raise ValueError("PRIVATE_EXCEPTION_DETAIL")

    monkeypatch.setattr(adoption, "run_repo_scan", invalid)
    assert main(["scan", "--sarif"]) == 2
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False
    assert run["invocations"][0]["toolExecutionNotifications"]
    assert "PRIVATE_EXCEPTION_DETAIL" not in json.dumps(run)


@pytest.mark.parametrize("unsafe", [False, True])
def test_scan_output_contract_public_smoke_preserves_sources(tmp_path, capsys, unsafe):
    import hashlib
    import factoryline.cli_first_lap as cli

    path = tmp_path / "file with space.py"
    path.write_text(
        "import yaml\ndef load(value):\n    return yaml.load(value, Loader=yaml.Loader)\n"
        if unsafe
        else "def identity(value):\n    return value\n",
        encoding="utf-8",
    )
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    code = main(["scan", "--root", str(tmp_path), "--static-only", "--json"])
    result = json.loads(capsys.readouterr().out)
    assert code == (2 if result["state"] == "BLOCKED" else 0)
    contract = cli.scan_output_contract()["output_schema"]
    success = contract["oneOf"][0]
    assert set(success["required"]) <= result.keys()
    assert result["schema"] == "factory.repo-scan.v1"
    assert all(
        result[name] in success["properties"][name]["enum"]
        for name in ("state", "verdict")
    )
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before
    if unsafe:
        assert result["static_security"]["findings"]


@pytest.mark.parametrize("format_flag", ["--json", "--sarif"])
def test_scan_detects_stripe_secret_and_security_md5_without_exposing_secret(
    tmp_path, capsys, format_flag
):
    synthetic_secret = "sk_" + "live_" + "A" * 24
    (tmp_path / "credential.py").write_text(
        f"payment_provider = {synthetic_secret!r}\n", encoding="utf-8"
    )
    (tmp_path / "hashing.py").write_text(
        "import hashlib\n"
        "def password_digest(value):\n"
        "    return hashlib.md5(value).hexdigest()\n"
        "def compatibility_checksum(value):\n"
        "    return hashlib.new('md5', value, usedforsecurity=False).hexdigest()\n"
        "def unrelated_provider(hashlib, value):\n"
        "    return hashlib.md5(value)\n",
        encoding="utf-8",
    )
    assert main(["scan", "--root", str(tmp_path), format_flag]) == 2
    captured = capsys.readouterr()
    assert synthetic_secret not in captured.out + captured.err
    result = json.loads(captured.out)
    if format_flag == "--json":
        findings = [
            (row["code"], row["line"]) for row in result["static_security"]["findings"]
        ]
    else:
        findings = [
            (
                row["ruleId"],
                row["locations"][0]["physicalLocation"]["region"]["startLine"],
            )
            for row in result["runs"][0]["results"]
        ]
    assert sorted(findings) == [
        ("SECURITY_HARDCODED_SECRET", 1),
        ("SECURITY_WEAK_HASH", 3),
    ]


def test_scan_text_labels_raw_credentials_as_leads(tmp_path, capsys):
    specimen = "sk_" + "live_" + "A" * 24
    (tmp_path / "credential.py").write_text(
        f"payment_provider = {specimen!r}\n", encoding="utf-8"
    )
    assert main(["scan", "--root", str(tmp_path)]) == 2
    output = capsys.readouterr().out
    assert "CREDENTIAL LEAD SECURITY_HARDCODED_SECRET credential.py" in output
    assert "Janitor CI requires a supported credential finding" in output
    assert "CRITICAL SECURITY_HARDCODED_SECRET" not in output
    assert specimen not in output


@pytest.mark.parametrize(
    "language,suffix",
    [
        ("typescript", "tsx"),
        ("go", "go"),
        ("rust", "rs"),
        ("c_cpp", "c"),
        ("c_cpp", "cpp"),
        ("shell", "sh"),
        ("shell", "ps1"),
    ],
)
@pytest.mark.parametrize(
    "defect",
    [
        None,
        "stale",
        "missing",
        "path",
        "duplicate",
        "malformed_paths",
        "gap",
        "unobserved",
        "digest",
        "obligations",
        "unsupported",
    ],
)
def test_non_python_projects_trusted_engine_return_boundary(
    tmp_path, language, suffix, defect
):
    """Synthetic parser controls; native transport/signature proof lives in deep-audit tests."""
    from factoryline.adoption import _non_python_security_lane
    from factoryline.deep_audit_io import inventory_candidate
    import subprocess

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / f"app.{suffix}").write_text("// captured source\n", encoding="utf-8")
    inventory = inventory_candidate(tmp_path)
    finding = {
        "id": "native-rule",
        "severity": "high",
        "path": f"app.{suffix}",
        "line": 1,
    }
    worker = {
        "family": "static",
        "engine": "semgrep",
        "state": "OBSERVED",
        "gaps": [],
        "report_sha256": "a" * 64,
        "coverage_sha256": "b" * 64,
        "challenge_sha256": "c" * 64,
        "obligations": ["source-static"],
        "covered_paths": [f"app.{suffix}"],
        "findings": [finding],
    }
    execution = {
        "candidate_sha256": inventory["candidate_sha256"],
        "gaps": [],
        "lanes": [worker],
    }
    if defect == "stale":
        (tmp_path / f"app.{suffix}").write_text("// changed source\n", encoding="utf-8")
    elif defect == "missing":
        execution["lanes"] = []
    elif defect == "unsupported":
        language = "unsupported"
    worker.update(
        {
            "path": {"covered_paths": ["elsewhere.tsx"]},
            "duplicate": {"covered_paths": [f"app.{suffix}"] * 2},
            "malformed_paths": {"covered_paths": [{"path": f"app.{suffix}"}]},
            "gap": {"gaps": ["NATIVE_ARTIFACTS_UNVERIFIED"]},
            "unobserved": {"state": "VERIFIED"},
            "digest": {"challenge_sha256": None},
            "obligations": {"obligations": []},
        }.get(defect, {})
    )
    lane = _non_python_security_lane(tmp_path, [language], execution)
    assert lane["state"] == ("REVIEW_REQUIRED" if defect is None else "INCOMPLETE")
    assert lane["result"]["verification"] != "VERIFIED"
    if defect is None:
        assert lane["result"]["findings"] == [finding]
        assert lane["result"]["languages"][0]["sources"] == inventory["files"]
        assert _repo_scan_state(None, {"findings": [finding]}, True, {}) == (
            "BLOCKED",
            "BLOCKED",
        )
    if defect in {
        "stale",
        "gap",
        "unobserved",
        "digest",
        "obligations",
        "missing",
        "path",
        "duplicate",
        "malformed_paths",
    }:
        assert lane["result"]["findings"] == []
        assert lane["result"]["languages"][0]["covered"] == 0


@pytest.mark.parametrize("suffixes", [("c", "cpp"), ("sh", "ps1")])
@pytest.mark.parametrize("coverage", ["all", "first", "second", "none"])
def test_native_language_group_coverage_keeps_every_member(
    tmp_path, suffixes, coverage
):
    """Synthetic engine returns exercise real inventory grouping, not scanner accuracy."""
    import subprocess
    from factoryline.adoption import _non_python_security_lane
    from factoryline.deep_audit_io import inventory_candidate

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    paths = [f"app.{suffix}" for suffix in suffixes]
    for path in paths:
        (tmp_path / path).write_text("// source\n", encoding="utf-8")
    inventory = inventory_candidate(tmp_path)
    selected = {"all": paths, "first": paths[:1], "second": paths[1:], "none": []}
    worker = {
        "family": "static",
        "state": "OBSERVED",
        "gaps": [],
        "obligations": ["source-static"],
        "covered_paths": selected[coverage],
        "report_sha256": "a" * 64,
        "coverage_sha256": "b" * 64,
        "challenge_sha256": "c" * 64,
        "findings": [],
    }
    execution = {"candidate_sha256": inventory["candidate_sha256"], "lanes": [worker]}
    languages = [
        key
        for key, count in _workspace_inventory(tmp_path)["file_types"].items()
        if count
    ]
    lane = _non_python_security_lane(tmp_path, languages, execution)
    assert lane["state"] == ("REVIEW_REQUIRED" if coverage == "all" else "INCOMPLETE")
    assert len(lane["result"]["languages"]) == 1
    assert lane["result"]["languages"][0]["sources"] == inventory["files"]

    assert lane["result"]["languages"][0]["covered"] == len(selected[coverage])


def test_polyglot_inventory_matches_worker_suffixes_without_assuming_execution(
    tmp_path,
    monkeypatch,
):
    from factoryline.deep_audit_io import LANGUAGES
    from factoryline.protocol import POLYGLOT_SUFFIXES, polyglot_language

    groups = {"c_cpp": ("c", "cpp"), "shell": ("shell", "powershell")}
    for name, suffixes in POLYGLOT_SUFFIXES.items():
        expected = {
            s for lang in groups.get(name, (name,)) for s in LANGUAGES[lang].split()
        }
        assert set(suffixes) == expected
        for suffix in suffixes:
            assert polyglot_language("src.v1/app" + suffix.upper()) == name
            (tmp_path / ("app" + suffix)).write_text("sample", encoding="utf-8")
    result = run_repo_scan(tmp_path, deep=False)
    rows = result["worker_coverage"]
    assert {r["language"]: r["sources"] for r in rows} == {
        name: len(suffixes) for name, suffixes in POLYGLOT_SUFFIXES.items()
    }
    assert all(r["covered"] == 0 and r["state"] == "NOT_RUN" for r in rows)
    assert all(r["local_checked"] == r["sources"] for r in rows)
    assert all(r["worker_reason"] == "STATIC_ONLY" for r in rows)
    assert result["deep_audit"] is None and result["state"] != "PASS"

    # The same inventory with an imported lane must preserve its original evidence.
    from factoryline import adoption

    finding = {"path": "app.js", "line": 1, "code": "EXAMPLE", "severity": "INFO"}
    lane = {"findings": [finding], "state": "INCOMPLETE"}
    evidence = {
        "state": "INCOMPLETE",
        "lanes": [],
        "original": lane,
        "next_actions": [],
    }
    monkeypatch.setattr(
        adoption, "_scan_security_and_deep_audit", lambda *_: (lane, evidence, None)
    )
    deep = run_repo_scan(tmp_path, deep=True)
    assert deep["static_security"]["findings"][0]["finding_id"]
    assert "finding_id" not in deep["deep_audit"]["original"]["findings"][0]
    assert all(row["covered"] == 0 for row in deep["worker_coverage"])


@pytest.mark.parametrize(
    "name,body,language",
    [("app.ts", "const x = 1;\n", "typescript"), ("launch", "#!/bin/sh\n", "shell")],
)
def test_polyglot_precedes_python_and_survives_interruption(
    tmp_path, monkeypatch, name, body, language
):
    from factoryline import adoption, worker_budget
    from factoryline.protocol import worker_coverage_rows

    (tmp_path / "main.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / name).write_text(body, encoding="utf-8")
    stats = dict(phase="start", python_files_reused=0, elapsed_ms=100)
    progress = worker_budget._ScanProgress(stats, worker_coverage_rows)
    order = []
    observe = adoption._observed_native_lane

    def record(recorder, name, operation):
        order.append(name)
        if name == "python":
            raise TimeoutError("test deadline")
        return observe(recorder, name, operation)

    def emit(event):
        if "polyglot" in event:
            order.append("policy")
        progress.observe(b"CF_SCAN " + json.dumps(event).encode())

    monkeypatch.setattr(adoption, "_observed_native_lane", record)
    token = worker_budget._SCAN_PROGRESS.set((os.getpid(), emit))
    try:
        try:
            run_repo_scan(tmp_path)
        except TimeoutError as exc:
            assert str(exc) == "test deadline"
    finally:
        worker_budget._SCAN_PROGRESS.reset(token)
    assert order[:4] == ["policy", "inventory", "workers", "languages"]
    assert order[-1] == "python"
    partial = worker_budget.seal_deadline(progress.partial(1, True), stats, _digest)
    assert partial["verdict"] == "INCOMPLETE" and "scan_sha256" not in partial
    assert "worker_coverage" not in partial
    assert partial["polyglot_progress"]["languages"] == [
        {"language": language, "sources": 1, "local_checked": 1}
    ]
    assert "Polyglot local checks 1/1" in partial["message"]
    failed = progress.worker_exit(
        1, dict(cleanup_confirmed=True, exit_code=1, reason="exit")
    )
    assert failed["polyglot_progress"] == partial["polyglot_progress"]
    assert failed["state"] == "INVALID"


@pytest.mark.parametrize(
    "change", ["replace", "add", "delete", "first", "late", "launcher"]
)
def test_polyglot_preview_rejects_drift_during_python(tmp_path, monkeypatch, change):
    from factoryline import adoption

    source = tmp_path / "a.js"
    first = change in {"first", "launcher"}
    if not first:
        source.write_bytes(b"let x=1")
    (tmp_path / "a.py").write_bytes(b"x=1")
    stage = "_bind_file_policy" if change == "late" else "_scan_security_and_deep_audit"
    analyze = getattr(adoption, stage)

    def drift(*args):
        result = analyze(*args)
        if change == "delete":
            source.unlink()
        elif change == "launcher":
            (tmp_path / "launch").write_bytes(b"#!/bin/sh\n")
        else:
            (tmp_path / "b.js" if change == "add" else source).write_bytes(b"let x=2")
        return result

    monkeypatch.setattr(adoption, stage, drift)
    report = run_repo_scan(tmp_path, deep=False)
    assert report["verdict"] == "BLOCKED"
    assert "E_POLYGLOT_DRIFT" in report["static_security_error"]
    if first:
        assert "worker_coverage" not in report
    else:
        assert report["worker_missing"] == {"javascript": 1}
    if change in {"replace", "late"}:
        assert report["worker_coverage"][0]["local_checked"] == 0


@pytest.mark.parametrize(
    "pin", ["manifest_sha256", "candidate_sha256", "authorization_sha256", "source"]
)
def test_polyglot_worker_rechecks_signed_plan_after_python(tmp_path, monkeypatch, pin):
    import subprocess
    from factoryline import repo_scan_lanes as lanes
    from factoryline.deep_audit_io import inventory_candidate

    source = tmp_path / "a.py"
    source.write_bytes(b"x=1\n")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "a.py"], cwd=tmp_path, check=True)
    candidate = inventory_candidate(tmp_path)
    assert not candidate["gaps"]

    pins = dict(
        manifest_sha256="a" * 64,
        candidate_sha256=candidate["candidate_sha256"],
        authorization_sha256="c" * 64,
    )
    current = dict(pins, state="SIGNATURE_VERIFIED")
    monkeypatch.setattr(lanes, "inspect_worker_config", lambda *_: current)
    rows = [
        dict(measurement_id=name, state="REVIEW_REQUIRED", result={"lanes": []})
        for name in ("native_worker_execution", "non_python_security")
    ]
    lanes._revalidate_worker_plan(tmp_path, None, pins, rows)
    assert all(row["state"] == "REVIEW_REQUIRED" for row in rows)
    if pin == "source":
        source.write_bytes(b"x=2\n")
    else:
        current[pin] = "e" * 64
    lanes._revalidate_worker_plan(tmp_path, None, pins, rows)
    assert all(row["state"] == "BLOCKED" for row in rows)
    assert all(row["result"]["verification"] == "STALE" for row in rows)
    reason = "SOURCE_CHANGED" if pin == "source" else pin
    assert all(row["result"]["binding_failure"] == reason for row in rows)
    rows.extend(
        dict(measurement_id=target, result={})
        for target in ("dependencies_and_supply_chain", "runtime_coverage")
    )
    projected = lanes._native_domain_projection(rows)
    assert not projected["findings"]
    assert all(row["state"] == "NOT_RUN" for row in projected["domains"])


def test_worker_coverage_rows_preserve_uncertainty_and_reject_duplicate_claims():
    from factoryline.protocol import worker_coverage_rows

    row = dict(language="swift", state="INCOMPLETE", covered=1, sources=2)
    assert worker_coverage_rows([row]) == [row]
    assert worker_coverage_rows([row, row]) == []
    for damage in (
        dict(covered=True),
        dict(covered=3),
        dict(language="PRIVATE"),
        dict(state="REVIEW_REQUIRED"),
        dict(state="PASS"),
    ):
        assert worker_coverage_rows([{**row, **damage}]) == []
        complete = dict(language="go", state="REVIEW_REQUIRED", covered=1, sources=1)
        assert worker_coverage_rows([complete, {**row, **damage}]) == [
            dict(complete, state="INCOMPLETE")
        ]
    assert worker_coverage_rows([row, None]) == [row]


def test_local_coverage_rejects_unverified_and_duplicate_rows(tmp_path, capsys):
    from factoryline.cli_first_lap import _print_worker_coverage
    from factoryline.protocol import bind_local_policy, worker_coverage_rows

    row = dict(language="kotlin", sources=2, state="NOT_RUN", covered=0)
    files = [{"path": name, "bytes": 2} for name in ("a.kt", "b.kts")]
    good = dict(**files[0], handling="literal_policy", sha256="a" * 64)
    other = dict(good, path=files[1]["path"])
    for items in (
        [good],
        [good, good],
        [good, dict(other, path="c.kt")],
        [good, dict(other, bytes=8)],
    ):
        observed = row.copy()
        bind_local_policy([observed], {"files": items}, files, static_only=False)
        assert observed == row
    for damage in (
        {"sha256": "bad"},
        {"reason_code": "budget"},
        {"truncated": True},
        {"handling": "binary"},
        {"handling": "text_integrity"},
    ):
        observed = row.copy()
        bind_local_policy(
            [observed], {"files": [good, {**other, **damage}]}, files, static_only=True
        )
        assert worker_coverage_rows([observed]) == [
            dict(row, local_checked=1, worker_reason="STATIC_ONLY")
        ]
    _print_worker_coverage([observed])
    text = capsys.readouterr().out
    assert "0/2  NOT_RUN" in text and "local policy 1/2" in text
    assert "Static-only" in text and "a.kt" not in text
    for bad in (-1, True, 3, 1.5, "private"):
        assert worker_coverage_rows(
            [dict(row, local_checked=bad, worker_reason="private")]
        ) == [row]


@pytest.mark.parametrize(
    "change",
    [
        {"sha256": "b" * 64},
        {"sha256": int("1" * 64)},
        {"bytes": True},
        {"reason_code": "missing"},
        {"truncated": True},
    ],
)
def test_local_policy_rechecks_source_bindings_without_losing_valid_peers(change):
    from factoryline.protocol import bind_local_policy

    good = dict(path="a.js", bytes=1, sha256="a" * 64)
    peer = dict(good, path="b.js")
    policy = {"files": [dict(r, handling="literal_policy") for r in (peer, good)]}
    row = dict(language="javascript", sources=2, state="NOT_RUN", covered=0)
    bind_local_policy([row], policy, [good, peer], static_only=False)
    assert row["local_checked"] == 2
    bind_local_policy([row], policy, [{**good, **change}, peer], static_only=False)
    assert row["local_checked"] == 1
    assert row["covered"] == 0
    bind_local_policy([row], policy, [peer, peer], static_only=False)
    assert "local_checked" not in row


def test_native_static_requires_string_digests_for_every_obligation():
    from factoryline.repo_scan_lanes import _native_static_paths

    row = dict(
        state="OBSERVED",
        gaps=[],
        obligations=["source"],
        covered_paths=["a.go"],
        report_sha256="a" * 64,
        coverage_sha256="b" * 64,
        challenge_sha256="c" * 64,
    )
    assert _native_static_paths(row, {"a.go"}) == {"a.go"}
    for key in ("report_sha256", "coverage_sha256", "challenge_sha256"):
        assert not _native_static_paths({**row, key: int("1" * 64)}, {"a.go"})


def test_shell_launchers_join_bounded_policy_and_native_coverage(tmp_path):
    import subprocess
    from factoryline.adoption import _non_python_security_lane, _polyglot_coverage
    from factoryline.deep_audit_io import inventory_candidate

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for name, body in {
        "gradlew": "#!/bin/sh\n",
        "launch": "#!/usr/bin/env -S pwsh -NoProfile\n",
        "entrypoint": "#!/usr/bin/env bash\n",
        "app.js": "console.log(1)\n",
        "other.cmd": "echo batch\n",
        "LICENSE": "plain text\n",
    }.items():
        (tmp_path / name).write_text(body, encoding="utf-8")
    scan = run_repo_scan(tmp_path, deep=False)
    row = next(r for r in scan["worker_coverage"] if r["language"] == "shell")
    assert row["sources"] == row["local_checked"] == 3
    assert row["covered"] == 0 and row["state"] == "NOT_RUN"
    inputs = []
    _workspace_inventory(tmp_path, policy=inputs)
    inventory = inventory_candidate(tmp_path)
    worker = dict(
        family="static",
        state="OBSERVED",
        gaps=[],
        obligations=["fixture"],
        covered_paths=["entrypoint", "gradlew"],
        report_sha256="a" * 64,
        coverage_sha256="b" * 64,
        challenge_sha256="c" * 64,
    )
    execution = dict(candidate_sha256=inventory["candidate_sha256"], lanes=[worker])
    scan["deep_audit"] = {
        "lanes": [dict(measurement_id="native_worker_execution", state="INCOMPLETE")]
    }

    def shell():
        lane = _non_python_security_lane(tmp_path, ["javascript"], execution)
        scan["static_security"] = lane["result"]
        rows = _polyglot_coverage(scan, None, inputs)
        return next(r for r in rows if r["language"] == "shell")

    assert shell() == dict(language="shell", sources=3, covered=2, state="INCOMPLETE")
    worker["covered_paths"].append("launch")
    assert shell()["covered"] == 3
    launcher = next(r for r in scan["file_policy"]["files"] if r["path"] == "launch")
    launcher["sha256"] = "f" * 64
    assert shell()["covered"] == 0


@pytest.mark.parametrize(
    "change, gap",
    [
        ({}, False),
        ({"sha256": "b" * 64}, True),
        ({"truncated": True}, True),
        ({"reason_code": "budget"}, True),
        ({"handling": "text_integrity"}, True),
    ],
)
def test_polyglot_gap_requires_current_local_policy(change, gap):
    from factoryline.repo_scan_lanes import _seal_repo_scan_result

    source = dict(path="app.js", bytes=10, sha256="a" * 64)
    policy = dict(source, handling="literal_policy")
    policy.update(change)
    scan = dict(
        assessment=dict(file_types={"javascript": 1}, files_truncated=False),
        static_security={},
        deep_audit=None,
        file_policy={"files": [policy]},
    )
    result = _seal_repo_scan_result(scan, None, None, [source])
    assert result["coverage_gaps"] == (["javascript"] if gap else [])
    assert result["worker_missing"] == {"javascript": 1}
    assert result["worker_coverage"][0]["state"] == "NOT_RUN"


@pytest.mark.parametrize("suffix", ["c", "cpp", "h", "hpp"])
def test_c_cpp_static_scan_binds_actual_sources(tmp_path, capsys, suffix):
    path = tmp_path / f"sample.{suffix}"
    path.write_text("int valid(void) { return 1; }\n", encoding="utf-8")
    args = ["scan", "--static-only", "--json", "--root", str(tmp_path)]
    assert main(args) == 0
    scan = json.loads(capsys.readouterr().out)
    assert scan["coverage_gaps"] == []
    assert scan["worker_missing"] == {"c_cpp": 1}
    [row] = scan["worker_coverage"]
    assert row["local_checked"] == row["sources"] == 1
    assert row["covered"] == 0 and row["state"] == "NOT_RUN"
    path.write_text("int run(char *cmd) { return system(cmd); }\n", encoding="utf-8")
    assert main(args) == 2
    scan = json.loads(capsys.readouterr().out)
    assert any(
        finding["rule_id"] == "CC-CMD-001" and finding["path"] == path.name
        for finding in scan["fast_checks"]["findings"]
        if finding["source"] == "pattern"
    )


@pytest.mark.parametrize("suffix", [".h", ".hpp"])
def test_c_cpp_gap_requires_supported_header_rules(tmp_path, monkeypatch, suffix):
    from factoryline.security_sensors.core import EXT_LANG

    monkeypatch.delitem(EXT_LANG, suffix, raising=False)
    (tmp_path / "sample.c").write_text("int ok;\n", encoding="utf-8")
    assert run_repo_scan(tmp_path, deep=False)["coverage_gaps"] == []
    (tmp_path / f"sample{suffix}").write_text("int missing;\n", encoding="utf-8")
    assert run_repo_scan(tmp_path, deep=False)["coverage_gaps"] == ["c_cpp"]


def test_polyglot_coverage_requires_unique_current_inventory():
    from factoryline.adoption import _polyglot_coverage

    group = dict(
        language="swift",
        sources=[
            {"path": "s.swift", "sha256": "a" * 64},
            {"path": "t.swift", "sha256": "b" * 64},
        ],
        covered=1,
        covered_paths=["s.swift"],
        state="INCOMPLETE",
    )
    files = [{"path": "s.swift", "bytes": 1}, {"path": "t.swift", "bytes": 2}]
    inventory = dict(files_truncated=False, file_types={"swift": 2})
    scan = dict(
        assessment=inventory,
        static_security={"languages": [group]},
        file_policy={
            "files": [dict(files[0], sha256="a" * 64), dict(files[1], sha256="b" * 64)]
        },
        deep_audit={
            "lanes": [
                dict(measurement_id="native_worker_execution", state="REVIEW_REQUIRED")
            ]
        },
    )
    assert _polyglot_coverage(scan, None, files) == [
        dict(language="swift", sources=2, covered=1, state="INCOMPLETE")
    ]
    # A same-size replacement after the native snapshot cannot inherit its credit.
    policy = scan["file_policy"]["files"]
    for change in (
        {"sha256": "c" * 64},
        {"sha256": None},
        {"reason_code": "budget"},
        {"truncated": True},
    ):
        tampered = dict(
            scan, file_policy={"files": [dict(policy[0], **change), policy[1]]}
        )
        assert _polyglot_coverage(tampered, None, files)[0]["covered"] == 0
    for rows in ([], [*policy, policy[0]]):
        assert (
            _polyglot_coverage(dict(scan, file_policy={"files": rows}), None, files)[0][
                "covered"
            ]
            == 0
        )
    for damage in (
        dict(sources=[{"path": "s.swift"}, {"path": "s.swift"}]),
        dict(sources=[{"path": "s.swift"}, {"path": "other.swift"}]),
        dict(covered_paths=None),
        dict(covered_paths=["other.swift"]),
        dict(covered_paths=["s.swift", "s.swift"]),
        dict(covered=2),
        dict(state="REVIEW_REQUIRED"),
    ):
        scan["static_security"]["languages"] = [{**group, **damage}]
        assert _polyglot_coverage(scan, None, files)[0]["covered"] == 0
    scan["static_security"]["languages"] = [group]
    partial = [files[0], {"path": "t.swift", "reason_code": "missing"}]
    observation = _polyglot_coverage(scan, None, partial)[0]
    assert observation["covered"] == 1 and observation["state"] == "INCOMPLETE"
    assert (
        _polyglot_coverage(
            scan, None, [{"path": "s.swift", "reason_code": "missing"}, files[1]]
        )[0]["covered"]
        == 0
    )
    assert _polyglot_coverage(scan, None)[0]["covered"] == 0
    assert _polyglot_coverage(scan, None, [files[0], files[0]])[0]["covered"] == 0
    assert _polyglot_coverage(scan, "source changed", files)[0]["covered"] == 0
    missing_size = [dict(path="s.swift"), files[1]]
    assert _polyglot_coverage(scan, None, missing_size)[0]["covered"] == 0
    for change in (
        {"bytes": 9},
        {"bytes": True},
        {"truncated": True},
        {"sha256": "c" * 64},
    ):
        inputs = [dict(files[0], **change), files[1]]
        assert _polyglot_coverage(scan, None, inputs)[0]["covered"] == 0
    worker = scan["deep_audit"]["lanes"][0]
    for status in ("FAILED", "INVALID", "NOT_APPLICABLE", None, "PASS"):
        untrusted = dict(scan, deep_audit={"lanes": [dict(worker, state=status)]})
        assert _polyglot_coverage(untrusted, None, files)[0]["covered"] == 0
    for key, value in (("bytes", 3), ("sha256", 1), ("truncated", True)):
        invalid = dict(
            group,
            sources=[dict(group["sources"][0], **{key: value}), group["sources"][1]],
        )
        changed = dict(scan, static_security={"languages": [invalid]})
        assert _polyglot_coverage(changed, None, files)[0]["covered"] == 0
    inventory["files_truncated"] = True
    assert _polyglot_coverage(scan, None, files)[0]["covered"] == 0
    inventory["files_truncated"] = False
    scan["static_security"]["languages"].append(group)
    assert _polyglot_coverage(scan, None, files)[0]["covered"] == 0


def test_non_python_receipt_flags_cannot_admit_native_evidence(tmp_path):
    from factoryline.adoption import _non_python_security_lane

    (tmp_path / "app.tsx").write_text("// source\n", encoding="utf-8")
    (tmp_path / "semgrep.json").write_text(
        json.dumps({"verification": "VERIFIED", "state": "OBSERVED"})
    )
    lane = _non_python_security_lane(tmp_path, ["typescript"])
    assert lane["state"] == "NOT_MEASURED"
    assert lane["result"]["verification"] == "UNVERIFIED"


def test_python_only_security_lane_byte_parity_ignores_native_projection(tmp_path):
    from factoryline.adoption import _non_python_security_lane
    from factoryline import canonical_json_compat_bytes

    baseline = _non_python_security_lane(tmp_path, ["python", "docs"])
    candidate = _non_python_security_lane(
        tmp_path, ["python", "docs"], {"candidate_sha256": "a" * 64}
    )
    assert canonical_json_compat_bytes(candidate) == canonical_json_compat_bytes(
        baseline
    )


def _local_completion_fixture(root: Path):
    from factoryline.product_missions import close_mission

    helpers = runpy.run_path(str(Path(__file__).with_name("test_product_missions.py")))
    _graph, _slices, mission = helpers["_pipeline"](root)
    evidence = root / "legacy-evidence.json"
    evidence.write_text('{"passed": true}', encoding="utf-8")
    # This is legacy integrity fixture data, never execution or UI proof.
    manifest = helpers["_validation_for"](mission, "builder", "reviewer", evidence)
    validation = root / "validation.json"
    validation.write_text(json.dumps(manifest), encoding="utf-8")
    completion = close_mission(Path(mission["path"]), validation, root)
    return Path(completion["path"]), evidence, mission


def test_local_completion_card_keeps_legacy_claims_incomplete(tmp_path):
    from factoryline.adoption import completion_card_from_receipt

    source, _evidence, mission = _local_completion_fixture(tmp_path)
    result = completion_card_from_receipt(tmp_path, source, Path("local-summary"))
    card = result["card"]
    assert card["status"] == "INCOMPLETE"
    assert card["integrity_valid"] is True
    assert card["local_execution_observed"] is False
    assert card["independent_execution_verified"] is False
    assert card["required_criteria"] == len(mission["completion_contract"]["criteria"])
    assert card["requested_behavior"] == mission["slice"]["user_outcome"]
    assert card["authority"]["share"] is False
    assert card["source_receipt"] == source.relative_to(tmp_path).as_posix()
    assert "not a share card" in result["markdown"]
    assert "No current executed cases" in result["markdown"]
    assert (
        "Applied-change projection: unavailable (baseline_unbound)"
        in result["markdown"]
    )
    assert set(result["paths"]) == {"json", "markdown"}
    assert card["applied_changes"]["state"] == "unavailable"
    assert card["applied_changes"]["reason"] == "baseline_unbound"
    assert "Applied changes unavailable: baseline\\_unbound." in result["markdown"]


def test_local_completion_card_does_not_expose_private_intent_when_invalid(tmp_path):
    from factoryline.adoption import completion_card_from_receipt

    source, evidence, _mission = _local_completion_fixture(tmp_path)
    evidence.write_text('{"changed": true}', encoding="utf-8")
    result = completion_card_from_receipt(tmp_path, source, Path("local-summary"))
    card = result["card"]
    assert card["status"] == "INVALID"
    assert card["applied_changes"]["state"] == "unavailable"
    assert card["applied_changes"]["reason"] == "completion_receipt_invalid"
    assert card["applied_changes"]["rationale"] is None


def test_applied_change_baseline_comes_from_real_mission_candidate_binding(
    tmp_path, monkeypatch
):
    from factoryline import proof_worklog
    from factoryline.proof_worklog import bound_candidate_context

    helpers = runpy.run_path(str(Path(__file__).with_name("test_product_missions.py")))
    mission, decision, _candidate, declaration = helpers["_approved_binding_inputs"](
        tmp_path
    )
    binding = helpers["bind_mission_candidate"](
        Path(mission["path"]),
        Path(decision["path"]),
        tmp_path,
        owner="release-owner",
        declaration=declaration,
    )
    mission_path = Path(mission["path"])
    import hashlib

    context = bound_candidate_context(
        tmp_path,
        mission_path,
        mission,
        hashlib.sha256(mission_path.read_bytes()).hexdigest(),
    )

    assert context[0] == declaration["base_commit"]
    assert context[1] == Path(binding["workspace"])
    assert context[2] == {"src/signal-review.py"}
    assert context[3] == {"src/signal-review.py": None}
    assert context[4] == binding["binding_sha256"]
    late = mission_path.parent / "candidate-binding-zzzz.json"
    late.write_bytes(b"x" * (1_048_577))
    exhausted = bound_candidate_context(
        tmp_path,
        mission_path,
        mission,
        hashlib.sha256(mission_path.read_bytes()).hexdigest(),
    )
    assert exhausted[0] is None
    late.write_text("{}", encoding="utf-8")
    read_binding = proof_worklog._read_candidate_binding

    def exhaust_after_first_match(path, workspace, budget):
        if Path(path) == Path(binding["path"]):
            return read_binding(path, workspace, budget)
        budget["deadline"] = proof_worklog.time.monotonic() - 1
        return {"mission": {}, "owner": "foreign-owner"}

    monkeypatch.setattr(
        proof_worklog, "_read_candidate_binding", exhaust_after_first_match
    )
    late_exhaustion = bound_candidate_context(
        tmp_path,
        mission_path,
        mission,
        hashlib.sha256(mission_path.read_bytes()).hexdigest(),
        _budget={"deadline": proof_worklog.time.monotonic() + 30, "retained": 0},
    )
    assert late_exhaustion[0] is None

    monkeypatch.setattr(proof_worklog, "_read_candidate_binding", read_binding)
    budget = {"deadline": proof_worklog.time.monotonic() + 30, "retained": 0}
    read_files = proof_worklog._candidate_baseline_files

    def expire_after_file_validation(paths, files):
        result = read_files(paths, files)
        budget["deadline"] = proof_worklog.time.monotonic() - 1
        return result

    monkeypatch.setattr(
        proof_worklog, "_candidate_baseline_files", expire_after_file_validation
    )
    expected = {
        "path": str(mission_path.resolve()),
        "file_sha256": hashlib.sha256(mission_path.read_bytes()).hexdigest(),
        "mission_sha256": mission.get("mission_sha256"),
    }
    with pytest.raises(ValueError, match="resource_exhausted"):
        proof_worklog._matching_candidate_binding(
            Path(binding["path"]), tmp_path, expected, "release-owner", budget
        )


@pytest.mark.parametrize("stage_during_render", [False, True])
def test_completion_card_renders_candidate_bytes_from_public_bound_mission(
    tmp_path, monkeypatch, stage_during_render
):
    import hashlib
    import subprocess

    from factoryline.adoption import completion_card_from_receipt
    from factoryline.e2e_proof import public_e2e_proof_receipt, verify_e2e_proof
    from factoryline.product_missions import _canonical, _sha_bytes

    helpers = runpy.run_path(str(Path(__file__).with_name("test_product_missions.py")))
    _graph, _slices, mission = helpers["_pipeline"](tmp_path)
    candidate, declaration = helpers["_candidate_workspace"](tmp_path)
    source = candidate / "candidate.py"
    source.write_text("VALUE = 0\n", encoding="utf-8")

    def git(*args):
        return subprocess.run(
            ["git", "-C", str(candidate), *args],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    git("add", "candidate.py")
    git(
        "-c",
        "user.name=Test Owner",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--quiet",
        "-m",
        "source baseline",
    )
    declaration["paths"] = ["candidate.py"]
    declaration["base_commit"] = git("rev-parse", "HEAD")
    decision = helpers["decide_mission"](
        Path(mission["path"]),
        tmp_path,
        owner="release-owner",
        decision="approved_execution",
        rationale="Approve this bounded candidate slice.",
    )
    binding = helpers["bind_mission_candidate"](
        Path(mission["path"]),
        Path(decision["path"]),
        tmp_path,
        owner="release-owner",
        declaration=declaration,
    )

    daily = helpers["_daily_verification_for"](mission, tmp_path)
    source.write_text(
        (tmp_path / "candidate.py").read_text(encoding="utf-8"), encoding="utf-8"
    )
    manifest_path = tmp_path / "e2e-manifest.json"
    proof_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    proof_manifest["artifact_paths"] = ["candidate/candidate.py"]
    manifest_path.write_text(json.dumps(proof_manifest), encoding="utf-8")
    proof = verify_e2e_proof(tmp_path, manifest_path)
    receipt_path = tmp_path / "e2e-receipt.json"
    receipt_path.write_text(
        json.dumps(public_e2e_proof_receipt(proof)), encoding="utf-8"
    )

    source_row = {
        "path": "candidate/candidate.py",
        "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
    }
    daily["source_manifest"] = [source_row]
    daily["candidate_sha256"] = _sha_bytes(_canonical([source_row]))
    receipt_sha = hashlib.sha256(receipt_path.read_bytes()).hexdigest()
    for criterion in daily["criteria"]:
        for case in criterion["cases"]:
            case["input_paths"] = [source_row["path"]]
            case["input_sha256"] = _sha_bytes(_canonical([source_row]))
            case["evidence"]["sha256"] = receipt_sha

    evidence = tmp_path / "test-results.json"
    evidence.write_text('{"passed": true}\n', encoding="utf-8")
    validation = helpers["_validation_for"](mission, "worker", "verifier", evidence)
    validation["daily_verification"] = daily
    validation_path = tmp_path / "validation.json"
    validation_path.write_text(json.dumps(validation), encoding="utf-8")
    completion = helpers["close_mission"](
        Path(mission["path"]), validation_path, tmp_path
    )

    if stage_during_render:
        import factoryline.adoption as adoption

        render = adoption._completion_card_markdown

        def stage_candidate_after_render(card):
            markdown = render(card)
            subprocess.run(
                ["git", "-C", str(candidate), "add", "candidate.py"],
                check=True,
                capture_output=True,
            )
            return markdown

        monkeypatch.setattr(
            adoption, "_completion_card_markdown", stage_candidate_after_render
        )
        with pytest.raises(AdoptionError, match="applied-change snapshot changed"):
            completion_card_from_receipt(
                tmp_path, Path(completion["path"]), Path("local-summary")
            )
        return
    result = completion_card_from_receipt(
        tmp_path, Path(completion["path"]), Path("local-summary")
    )
    projection = result["card"]["applied_changes"]
    assert projection["state"] == "available"
    assert projection["baseline_oid"] == binding["declaration"]["base_commit"]
    assert projection["binding_sha256"] == binding["binding_sha256"]
    change = next(row for row in projection["changes"] if row["path"] == "candidate.py")
    assert change["disposition"] == "verified_candidate_bytes", change["reason"]
    assert change["before_sha256"] == binding["files"][0]["sha256"]
    assert change["after_sha256"] == source_row["sha256"]
    assert "Declared rationale:" in result["markdown"]


def test_local_completion_card_refresh_rejects_stale_evidence(tmp_path):
    from factoryline.adoption import completion_card_from_receipt

    source, evidence, _mission = _local_completion_fixture(tmp_path)
    first = completion_card_from_receipt(tmp_path, source, Path("local-summary"))
    evidence.write_text('{"changed": true}', encoding="utf-8")
    refreshed = completion_card_from_receipt(tmp_path, source, Path("local-summary"))
    assert refreshed["card"]["status"] == "INVALID"
    assert refreshed["card"]["integrity_valid"] is False
    assert refreshed["card"]["requested_behavior"] is None
    assert refreshed["card"]["cases"] == []
    assert refreshed["card"]["card_sha256"] != first["card"]["card_sha256"]


def test_local_completion_card_rejects_mission_change_during_render(
    tmp_path, monkeypatch
):
    from factoryline.adoption import completion_card_from_receipt
    from factoryline import product_missions

    source, _evidence, _mission = _local_completion_fixture(tmp_path)
    verify = product_missions.verify_mission_completion

    def changing_verify(path):
        result = verify(path)
        assert result["integrity_valid"] is True
        receipt = json.loads(path.read_text(encoding="utf-8"))
        mission_path = Path(receipt["mission"]["path"])
        mission_path.write_bytes(mission_path.read_bytes() + b" ")
        return result

    monkeypatch.setattr(product_missions, "verify_mission_completion", changing_verify)
    with pytest.raises(AdoptionError, match="mission changed during rendering"):
        completion_card_from_receipt(tmp_path, source, Path("local-summary"))
    assert not (tmp_path / "local-summary").exists()


def test_local_completion_card_rejects_paths_and_schema_escape(tmp_path):
    from factoryline.adoption import completion_card_from_receipt

    source, _evidence, _mission = _local_completion_fixture(tmp_path)
    with pytest.raises(AdoptionError, match="inside the workspace"):
        completion_card_from_receipt(tmp_path, source, Path("../outside-card"))
    receipt = json.loads(source.read_text(encoding="utf-8"))
    receipt["mission"]["path"] = str(tmp_path.parent / "outside-mission.json")
    source.write_text(json.dumps(receipt), encoding="utf-8")
    with pytest.raises(AdoptionError, match="inside the workspace"):
        completion_card_from_receipt(tmp_path, source, Path("local-summary"))
    source.write_text('{"schema": "unrelated"}', encoding="utf-8")
    with pytest.raises(AdoptionError, match="mission completion receipt"):
        completion_card_from_receipt(tmp_path, source, Path("local-summary"))


def test_local_completion_card_escapes_untrusted_text():
    from factoryline.adoption import _completion_card_text

    text = _completion_card_text(
        "<script>alert(1)</script> [open](https://example.test)"
    )
    assert "<script>" not in text
    assert "[open](" not in text


def test_local_completion_card_markdown_shows_expected_and_observed(tmp_path):
    from factoryline.adoption import (
        completion_card_from_receipt,
        _completion_card_markdown,
    )

    source, _evidence, _mission = _local_completion_fixture(tmp_path)
    card = completion_card_from_receipt(tmp_path, source, Path("local-summary"))["card"]
    # Rendering-only fixture; this does not establish execution of this case.
    card["cases"] = [
        {
            "case_id": "render-only",
            "expected": "expected-output",
            "observed": "observed-output",
            "disposition": "unverified",
            "input_sha256": "a" * 64,
        }
    ]
    markdown = _completion_card_markdown(card)
    assert "Expected: expected-output" in markdown
    assert "Observed: observed-output" in markdown
    assert "Input digest: " + "a" * 64 in markdown


def test_local_completion_card_bounds_receipt_reads(tmp_path):
    from factoryline.adoption import completion_card_from_receipt
    from factoryline.product_missions import MAX_DAILY_RECEIPT_BYTES

    source = tmp_path / "oversized.json"
    source.write_bytes(b" " * (MAX_DAILY_RECEIPT_BYTES + 1))
    with pytest.raises(AdoptionError, match="oversized local artifact"):
        completion_card_from_receipt(tmp_path, source, Path("local-summary"))
    assert not (tmp_path / "local-summary").exists()


def test_local_completion_card_cli_uses_existing_surface(tmp_path, capsys):
    source, _evidence, _mission = _local_completion_fixture(tmp_path)
    assert (
        main(
            [
                "proof-card",
                str(source),
                "--root",
                str(tmp_path),
                "--local-details",
                "--out-dir",
                "local-summary",
                "--json",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["card"]["status"] == "INCOMPLETE"
    assert result["card"]["authority"]["publication"] is False
    assert not (tmp_path / ".factory" / "adoption" / "events.jsonl").exists()


def test_local_completion_card_cli_default_is_separate_from_share(tmp_path, capsys):
    source, _evidence, _mission = _local_completion_fixture(tmp_path)
    assert (
        main(
            [
                "proof-card",
                str(source),
                "--root",
                str(tmp_path),
                "--local-details",
                "--json",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert (
        Path(result["paths"]["json"]).parent
        == tmp_path / ".factory" / "completion-details"
    )
    assert not (tmp_path / ".factory" / "share").exists()


def test_receipt_inventory_skips_stat_for_unmatched_files(tmp_path, monkeypatch):
    from factoryline.adoption import _receipt_inventory

    evidence = tmp_path / ".factory"
    evidence.mkdir()
    for index in range(100):
        (evidence / f"unrelated-{index}.log").write_text("unrelated")
    receipt = evidence / "native.sarif"
    receipt.write_text('{"schema":"native-control"}')
    original = Path.is_file
    inspected = []

    def tracked(path):
        inspected.append(path.name)
        return original(path)

    monkeypatch.setattr(Path, "is_file", tracked)
    result = _receipt_inventory(tmp_path, patterns=("*.sarif",))
    assert [row["path"] for row in result] == [".factory/native.sarif"]
    assert not any(name.startswith("unrelated-") for name in inspected)
    assert result[0]["verification"] == "PRESENT_UNVERIFIED"


@pytest.mark.parametrize("language", ["js", "ts"])
def test_run_first_proof_typescript_uses_reviewed_mutant_without_changing_source(
    tmp_path, capsys, language
):
    import hashlib
    import shutil

    pytest.importorskip("forgeline.gates.typescript_mutants")
    if not shutil.which("node"):
        pytest.skip("Node is required for the local JavaScript/TypeScript proof")
    root = Path(__file__).resolve().parents[1] / "examples" / f"first-proof-{language}"
    workspace = tmp_path / language
    shutil.copytree(root, workspace)
    source = next(workspace.glob("pricing.*"))
    original = source.read_bytes()
    assert (
        main(
            [
                "first-proof",
                "--root",
                str(workspace),
                "--typescript-manifest",
                "mutant.json",
                "--json",
            ]
        )
        == 0
    )
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["status"] == "CAUGHT"
    assert receipt["source_sha256"] == hashlib.sha256(original).hexdigest()
    assert source.read_bytes() == original
    saved = json.loads(Path(receipt["receipt_path"]).read_text(encoding="utf-8"))
    assert saved["receipt_sha256"] == receipt["receipt_sha256"]


def test_run_first_proof_typescript_rejects_workspace_escape(tmp_path, capsys):
    from factoryline.adoption import run_first_proof_typescript

    manifest = tmp_path / "mutant.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "forgeline.typescript_mutants.v1",
                "mutants": [{"path": "../outside.mjs"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(AdoptionError, match="workspace-relative"):
        run_first_proof_typescript(tmp_path, manifest)
    assert (
        main(
            [
                "first-proof",
                "--root",
                str(tmp_path),
                "--typescript-manifest",
                "mutant.json",
            ]
        )
        == 2
    )
    assert "workspace-relative" in capsys.readouterr().err


def test_first_proof_catches_the_deliberately_hollow_check_and_writes_a_private_card(
    tmp_path: Path,
) -> None:
    result = run_first_proof(
        tmp_path, observed_at=datetime(2026, 8, 21, 12, 0, tzinfo=timezone.utc)
    )

    assert result["activation"]["marker"] == "HOLLOW_TEST_DETECTED"
    assert result["proof"]["marker"] == "HOLLOW_E2E_TEST"
    manifest = next(tmp_path.rglob("first-proof.manifest.json"))
    approval = json.loads(manifest.read_text(encoding="utf-8"))["approval"]
    assert approval["approved_by"] == "factoryline-bundled-sample-policy"
    assert result["proof_card"]["card"]["hollow_test_detected"] is True
    assert result["proof_card"]["card"]["negative_case_rejected"] is False
    commands = result["proof"]["commands"]
    original = commands["positive"]["argv"][-1]
    broken = commands["negative"]["argv"][-1]
    assert "return subtotal >= 50" in original
    assert "return False" in broken
    assert (
        "assert isinstance(free_shipping(60), bool)" in original
        and "assert isinstance(free_shipping(60), bool)" in broken
    )
    assert original.endswith("assert free_shipping(60) is True")
    assert "except AssertionError:" in broken
    assert commands["positive"]["exit_code"] == commands["negative"]["exit_code"] == 0
    assert Path(result["proof_card"]["paths"]["svg"]).is_file()
    assert result["adoption_status"]["milestones"] == {
        "first_proof_completed": 1,
        "proof_card_saved": 1,
        "proof_receipt_saved": 1,
        "seven_day_return": 0,
    }

    svg = Path(result["proof_card"]["paths"]["svg"]).read_text(encoding="utf-8")
    markdown = Path(result["proof_card"]["paths"]["markdown"]).read_text(
        encoding="utf-8"
    )
    assert "BUILT-IN SAMPLE, not your code" in svg
    assert "## BUILT-IN SAMPLE, not your code" in markdown
    assert "HOLLOW_TEST_DETECTED" in svg
    assert str(tmp_path) not in svg
    assert "raise SystemExit" not in svg
    assert "local-first-proof-user" not in svg


def test_proof_card_reuses_only_verified_receipt_facts_and_rejects_tampering(
    tmp_path: Path,
) -> None:
    first = run_first_proof(tmp_path)
    receipt_path = Path(first["proof_artifacts"]["paths"]["json"])
    result = proof_card_from_receipt(tmp_path, receipt_path, Path("share-again"))

    assert result["card"]["source_receipt_sha256"] == first["proof"]["receipt_sha256"]
    assert result["card"] == first["proof_card"]["card"]
    tampered = dict(result["card"])
    tampered["headline"] = "Everything is production ready"
    with pytest.raises(AdoptionError, match="hash does not match"):
        verify_proof_card(tampered)


def test_direct_proof_card_writer_exports_the_same_verified_receipt(tmp_path: Path):
    first = run_first_proof(tmp_path)
    saved = write_proof_card(first["proof"], tmp_path / "direct-card")
    assert saved["card"]["source_receipt_sha256"] == first["proof"]["receipt_sha256"]
    assert Path(saved["paths"]["json"]).is_file()
    assert Path(saved["paths"]["svg"]).is_file()
    link = "[Weigh the release decision in SUDHI](https://sudhi.app/?ref=cf-receipt)"
    assert Path(saved["paths"]["markdown"]).read_text(encoding="utf-8").count(link) == 1


def test_proof_card_markdown_only_offers_sudhi_for_blocking_outcomes():
    card = dict.fromkeys(
        (
            "headline",
            "marker",
            "positive_check_passed",
            "negative_case_rejected",
            "hollow_test_detected",
            "source_receipt_sha256",
            "card_sha256",
            "scope_limit",
        ),
        "local",
    )
    assert "sudhi.app" not in _card_markdown(
        dict(card, outcome="FAILURE_CASE_REJECTED")
    )
    assert "sudhi.app" not in _card_markdown(dict(card, outcome="UNKNOWN"))
    for outcome in ("HOLLOW_TEST_DETECTED", "PROOF_BLOCKED"):
        text = _card_markdown(dict(card, outcome=outcome))
        assert text.count("https://sudhi.app/?ref=cf-receipt)") == 1


def test_local_adoption_funnel_withholds_provider_metrics_and_never_stores_identity(
    tmp_path: Path,
) -> None:
    observed = datetime(2026, 8, 1, tzinfo=timezone.utc)
    record_adoption_event(tmp_path, "first_proof_completed", observed_at=observed)
    record_adoption_event(
        tmp_path, "seven_day_return", observed_at=observed + timedelta(days=8)
    )
    exported = export_adoption_status(tmp_path, Path(".factory/public-adoption.json"))

    assert exported["status"]["funnel"]["page_visit"] is None
    assert exported["status"]["funnel"]["install"] is None
    assert exported["status"]["funnel"]["first_proof"] == 1
    assert exported["status"]["funnel"]["seven_day_return"] == 1
    assert exported["status"]["repeat_use"] == {
        "scope": "one local workspace",
        "first_proof_observed": True,
        "second_proof_observed": False,
        "completed_proof_runs": 1,
    }
    record_adoption_event(
        tmp_path, "first_proof_completed", observed_at=observed + timedelta(days=3)
    )
    assert adoption_status(tmp_path)["repeat_use"]["second_proof_observed"] is True
    serialized = json.dumps(exported, sort_keys=True)
    assert str(tmp_path) not in serialized
    assert "user_id" not in serialized
    assert "repository" not in serialized


def test_adoption_event_rejects_unknown_milestones_and_bad_evidence(
    tmp_path: Path,
) -> None:
    with pytest.raises(AdoptionError, match="milestone must be"):
        record_adoption_event(tmp_path, "clicked_everything")
    with pytest.raises(AdoptionError, match="lowercase SHA-256"):
        record_adoption_event(
            tmp_path, "proof_card_saved", evidence_sha256="not-a-digest"
        )


def test_first_proof_cli_returns_one_for_the_deliberately_missed_demo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["first-proof", "--root", str(tmp_path), "--json"])
    output = json.loads(capsys.readouterr().out)

    assert code == 1
    assert output["activation"]["demo"] is True
    assert output["activation"]["marker"] == "HOLLOW_TEST_DETECTED"
    assert output["activation"]["assessment"]["state"] == "INCOMPLETE"


def test_default_file_policy_batches_keep_explicit_and_aggregate_limits(
    tmp_path, monkeypatch
):
    from factoryline import review_audits
    from factoryline.security_sensors import fast_checks

    monkeypatch.setattr(review_audits, "MAX_SECURITY_SOURCE_FILES", 2)
    for i in range(5):
        (tmp_path / f"doc{i}.md").write_bytes(b"hello")
    (tmp_path / "last.json").write_bytes(b'{"password": "sample-123456789"}')
    limited = run_repo_scan(tmp_path, deep=False, max_files=2)["file_policy"]
    assert limited["counts"]["budget"] == 4
    complete = run_repo_scan(tmp_path, deep=False)["file_policy"]
    assert complete["total"] == 6 and complete["gaps"] == 0
    assert complete["leads"][0]["path"] == "last.json"
    assert fast_checks.policy_receipt(complete["files"], complete["leads"]) == complete
    monkeypatch.setattr(fast_checks, "_POLICY_TOTAL", 15)
    capped = run_repo_scan(tmp_path, deep=False)["file_policy"]
    assert capped["state"] == "INCOMPLETE"
    assert capped["counts"]["byte_budget"] == 3
    assert sum(r["bytes"] for r in capped["files"] if r.get("sha256")) == 15


@pytest.mark.parametrize(
    "asset",
    [
        "docs/assets/marketplace/graph-ops-live-annotated.png",
        "deploy/huggingface/cf-operations-pr354-105s.mp4",
    ],
)
def test_streamed_media_binds_only_stable_verified_containers(
    tmp_path, monkeypatch, asset
):
    from hashlib import sha256
    from factoryline import adoption
    from factoryline.security_sensors import fast_checks

    source = Path(__file__).resolve().parents[1] / asset
    data = source.read_bytes()
    path = tmp_path / source.name
    path.write_bytes(data)

    def inspect():
        return run_repo_scan(tmp_path, deep=False)["file_policy"]

    report = inspect()
    assert report["state"] == "OBSERVED"
    assert report["files"][0]["sha256"] == sha256(data).hexdigest()
    assert report["files"][0]["media_scope"] == "container_structure"
    assert not report["independent_review"]
    assert inspect() == report
    with monkeypatch.context() as scope:
        scope.setattr(fast_checks, "_POLICY_TOTAL", len(data) - 1)
        assert inspect()["gaps"] == 1
    path.write_bytes(data[:-1])
    assert inspect()["state"] == "INCOMPLETE"
    path.write_bytes(data[:32] + bytes(len(data) - 32))
    assert inspect()["gaps"] == 1
    path.write_bytes(data)
    original = adoption._janitor_inside
    calls = []

    def changed(root, candidate):
        calls.append(candidate)
        if len(calls) == 2:
            path.write_bytes(b"x" * len(data))
            os.utime(path, (1234567890, 1234567890))
        return original(root, candidate)

    monkeypatch.setattr(adoption, "_janitor_inside", changed)
    assert inspect()["gaps"] == 1
    assert len(calls) == 2


def test_bounded_policy_container_formats_and_truncation(tmp_path):
    from hashlib import sha256

    expected = {}
    for asset in (
        "deploy/huggingface/cf-story-v5-poster.jpg",
        "docs/assets/first-proof-live-demo.gif",
        "videos/code-factory-proof-of-survival/assets/audio/narration-deepgram.mp3",
        "docs/assets/prestige-design-review.pdf",
        "docs/evidence/study435-record/original-blind-score.json.gz",
        "editors/intellij/gradle/wrapper/gradle-wrapper.jar",
    ):
        source = Path(__file__).resolve().parents[1] / asset
        data = source.read_bytes()
        (tmp_path / source.name).write_bytes(data)
        expected[source.name] = sha256(data).hexdigest()
    report = run_repo_scan(tmp_path, deep=False)["file_policy"]
    assert report["state"] == "OBSERVED"
    assert {r["path"]: r["sha256"] for r in report["files"]} == expected
    assert all(r["media_scope"] == "container_structure" for r in report["files"])
    assert not report["independent_review"]
    for name in expected:
        path = tmp_path / name
        # Strip the PDF terminal marker as well as its optional newline.
        path.write_bytes(path.read_bytes()[:-8])
    report = run_repo_scan(tmp_path, deep=False)["file_policy"]
    assert report["state"] == "INCOMPLETE"
    assert report["gaps"] == len(expected)
    assert all("media_scope" not in r for r in report["files"])


def test_bounded_policy_rejects_unverified_archives(tmp_path):
    import gzip
    import zipfile

    (tmp_path / "large.json.gz").write_bytes(gzip.compress(b" " * 1048577 + b"{}"))
    (tmp_path / "multi.json.gz").write_bytes(gzip.compress(b"{}") * 2)
    (tmp_path / "invalid.json.gz").write_bytes(gzip.compress(b"{not json}"))
    with zipfile.ZipFile(tmp_path / "bad.jar", "w") as archive:
        archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        archive.writestr("../Test.class", b"\xca\xfe\xba\xbe" + bytes(12))
    report = run_repo_scan(tmp_path, deep=False)["file_policy"]
    assert report["state"] == "INCOMPLETE"
    assert report["gaps"] == 4
    assert all("media_scope" not in r for r in report["files"])


def test_generated_output_policy_requires_untracked_ignored_peers(
    tmp_path, monkeypatch
):
    from hashlib import sha256
    from factoryline import adoption
    from factoryline.security_sensors import fast_checks as checks

    code = b"x = 1\n"
    digest = sha256(code).hexdigest()
    source = f"registry_store/project-{digest[:12]}.py"
    sig = source + ".sig"
    key = "registry_store/.signing.key"
    lock = ".forge/project/store.lock"
    files = {
        source: code,
        sig: b"9" * 64,
        key: b"synthetic-private-fixture".ljust(32),
        lock: b"",
        ".forge/project/state.json": b"{}",
        ".forge/project/receipts.jsonl": b"{}\n",
    }
    rows = []
    for name, data in files.items():
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(data)
        rows.append(dict(path=name, bytes=len(data)))
    ignored = set(files)
    tracked = set()
    monkeypatch.setattr(checks, "_tracked_names", lambda root: tracked)
    monkeypatch.setattr(checks, "git_inventory_names", lambda *a, **k: ignored)
    original = checks._policy_bytes

    def guarded(root, name, size):
        assert not name.endswith(".signing.key")
        return original(root, name, size)

    monkeypatch.setattr(checks, "_policy_bytes", guarded)
    static = {"sources": [{"path": source, "sha256": digest}]}

    def inspect():
        report = adoption._inventory_policy(
            tmp_path, rows, 2000, checks, dict(static=static)
        )
        assert "synthetic-private-fixture" not in str(report)
        assert sha256(files[key]).hexdigest() not in str(report)
        return {r["path"]: r for r in report["files"]}

    result = inspect()
    assert result[source]["handling"] == "python_lane"
    for name in (key, sig, lock):
        assert result[name]["handling"] == "excluded"
        assert result[name]["reason_code"] == "ignored_tool_output"
        assert "sha256" not in result[name]
    tracked.update((key, lock))
    result = inspect()
    assert result[key]["handling"] == "sensitive"
    assert result[lock]["handling"] != "excluded"
    assert result[sig]["handling"] != "excluded"
    tracked.clear()
    ignored.remove(sig)
    assert inspect()[key]["handling"] == "sensitive"
    ignored.add(sig)
    static["sources"][0]["sha256"] = "0" * 64
    assert inspect()[key]["handling"] == "sensitive"
    static["sources"][0]["sha256"] = digest
    rows.append(dict(path="other/.signing.key", bytes=32))
    assert inspect()["other/.signing.key"]["handling"] == "sensitive"
    original_path = adoption._janitor_inside

    def linked(root, path):
        if path.as_posix() == key:
            raise ValueError("linked")
        return original_path(root, path)

    monkeypatch.setattr(adoption, "_janitor_inside", linked)
    assert inspect()[key]["handling"] == "sensitive"


def test_repo_scan_is_zero_config_without_inventing_tenant_contract_advice(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    result = run_repo_scan(tmp_path)

    assert result["schema"] == "factory.repo-scan.v1"
    assert result["assessment"]["files_discovered"] == 1
    assert result["assessment"]["file_types"]["python"] == 1
    static = run_repo_scan(tmp_path, deep=False)
    assert static["deep_audit"] is None
    assert "static_scope_sha256" not in result
    assert "static_scope_sha256" not in static
    scoped = run_repo_scan(tmp_path, deep=False, bind_static_scope=True)
    assert scoped["static_scope_sha256"] == _sha(
        ["static-only", str(tmp_path.resolve())]
    )
    assert scoped["state"] == scoped["verdict"] == "INCOMPLETE"
    assert scoped["run_receipt_sha256"] != static["run_receipt_sha256"]
    assert static["file_policy"] == result["file_policy"]
    assert [(r["path"], r["handling"]) for r in static["file_policy"]["files"]] == [
        ("app.py", "python_lane")
    ]
    assert result["state"] == "INCOMPLETE"
    assert result["verdict"] == "INCOMPLETE"
    assert result["static_security"]["state"] == "CLEAN"
    assert result["deep_audit"] is not None
    assert any(
        lane["measurement_id"] == "native_worker_execution"
        for lane in result["deep_audit"]["lanes"]
    )
    assert not any(
        "tenant-read-contract" in action for action in result["next_actions"]
    )


@pytest.mark.parametrize(
    "state,expected", [("INCOMPLETE", 2), ("NOT_RUN", 2), ("PASS", 0)]
)
def test_scan_missing_coverage_distinguishes_default_and_strict_exit(
    tmp_path, monkeypatch, capsys, state, expected
):
    from factoryline.cli import main
    from factoryline import adoption

    monkeypatch.setattr(
        adoption, "run_repo_scan", lambda *a, **k: {"state": state, "verdict": state}
    )
    assert main(["scan", "--root", str(tmp_path), "--json"]) == (
        4 if state == "INCOMPLETE" else 0
    )
    assert (
        main(["scan", "--root", str(tmp_path), "--json", "--require-complete"])
        == expected
    )


def test_repo_scan_identity_is_stable_and_run_receipt_binds_telemetry(tmp_path):
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")

    first = run_repo_scan(tmp_path)
    second = run_repo_scan(tmp_path)

    assert first["scan_sha256"] == second["scan_sha256"]
    assert first["run_receipt_sha256"] != second["run_receipt_sha256"]
    for result in (first, second):
        receipt = {
            key: value for key, value in result.items() if key != "run_receipt_sha256"
        }
        assert result["run_receipt_sha256"] == _sha(receipt)
        deep_audit = result["deep_audit"].copy()
        assert deep_audit["telemetry"]["trace_id"]
        audit_sha256 = deep_audit.pop("audit_sha256")
        assert audit_sha256 == _digest(deep_audit)


def test_repo_scan_phase_telemetry_preserves_source_and_no_source_results(tmp_path):
    from factoryline.ops_telemetry import _phase_telemetry

    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    expected = run_repo_scan(tmp_path, deep=False)
    with _phase_telemetry(0) as telemetry:
        observed = run_repo_scan(tmp_path, deep=False)
    assert observed["scan_sha256"] == expected["scan_sha256"]
    phases = {phase["phase"]: phase for phase in telemetry.snapshot()["phases"]}
    assert phases["source_inventory"]["completed"] == 1
    assert phases["source_audit"]["completed"] == 1
    assert str(tmp_path) not in json.dumps(telemetry.snapshot())

    empty = tmp_path / "empty"
    empty.mkdir()
    with _phase_telemetry(0) as telemetry:
        no_sources = run_repo_scan(empty, deep=False)
    assert no_sources["static_security"]["state"] == "NO_SOURCES"
    assert no_sources["state"] == "INCOMPLETE"
    phases = {phase["phase"]: phase for phase in telemetry.snapshot()["phases"]}
    assert phases["source_inventory"]["completed"] == 1
    assert phases["source_audit"]["completed"] == 1


def test_repo_scan_inventory_phase_error_is_re_raised_without_error_text(
    tmp_path, monkeypatch
):
    from factoryline import adoption
    from factoryline.ops_telemetry import _phase_telemetry

    def fail_inventory(*args, **kwargs):
        raise RuntimeError("PRIVATE SOURCE PATH")

    monkeypatch.setattr(adoption, "_workspace_inventory", fail_inventory)
    with _phase_telemetry(0) as telemetry:
        with pytest.raises(RuntimeError, match="PRIVATE SOURCE PATH"):
            run_repo_scan(tmp_path, deep=False)
    snapshot = telemetry.snapshot()
    assert snapshot["status"] == "incomplete"
    assert snapshot["phases"] == [
        {
            "phase": "source_inventory",
            "elapsed_ms": snapshot["phases"][0]["elapsed_ms"],
            "calls": 1,
            "completed": 0,
            "incomplete": 1,
        }
    ]
    assert "PRIVATE SOURCE PATH" not in json.dumps(snapshot)


def test_repo_scan_identity_changes_when_source_finding_changes(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("value = 1\n", encoding="utf-8")
    clean = run_repo_scan(tmp_path, deep=False)

    source.write_text("def execute(value):\n    return eval(value)\n", encoding="utf-8")
    finding = run_repo_scan(tmp_path, deep=False)

    assert clean["scan_sha256"] != finding["scan_sha256"]
    assert (
        clean["static_security"]["findings"] != finding["static_security"]["findings"]
    )
    assert finding["run_receipt_sha256"] == _sha(
        {key: value for key, value in finding.items() if key != "run_receipt_sha256"}
    )


def test_script_language_inventory_includes_module_and_declaration_variants(tmp_path):
    from factoryline.cli_foundations import project_script_inventory

    typescript = [
        "app.ts",
        "ui.tsx",
        "module.mts",
        "module.cts",
        "types.d.ts",
        "types.d.mts",
        "types.d.cts",
        "UPPER.MTS",
    ]
    javascript = ["app.js", "ui.jsx", "module.mjs", "module.cjs"]
    for name in [*typescript, *javascript]:
        (tmp_path / name).write_text("", encoding="utf-8")
    inventory = _workspace_inventory(tmp_path)
    suffixes, roots, complete = project_script_inventory(tmp_path)
    assert inventory["file_types"]["typescript"] == len(typescript)
    assert inventory["file_types"]["javascript"] == len(javascript)
    assert suffixes == {
        Path(name).suffix.lower() for name in [*typescript, *javascript]
    }
    assert complete and roots == [tmp_path]


@pytest.mark.parametrize("deep", [False, True])
def test_scan_identity_roundtrip_recomputes_producer_hash(tmp_path, deep):
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    report = run_repo_scan(tmp_path, deep=deep)
    serialized = json.dumps(report, sort_keys=True)
    restored = json.loads(serialized)
    assert restored["scan_sha256"] == _sha(_scan_identity_projection(restored))
    assert restored["run_receipt_sha256"] == _sha(
        {key: value for key, value in restored.items() if key != "run_receipt_sha256"}
    )
    assert json.dumps(report, sort_keys=True) == serialized


def test_scan_identity_roundtrip_does_not_depend_on_native_observation_aliases():
    domain = {
        "measurement_id": "native_runtime",
        "result": {"run_id": "run-1", "state": "NOT_RUN", "sources_sha256": "a" * 64},
    }
    report = {
        "deep_audit": {
            "lanes": [
                {
                    "measurement_id": "runtime_coverage",
                    "result": {"native_observations": domain},
                }
            ],
            "native_domains": {"domains": [domain]},
        }
    }
    restored = json.loads(json.dumps(report))
    expected = _scan_identity_projection(report)
    assert _scan_identity_projection(restored) == expected
    assert domain["result"]["run_id"] == "run-1"
    restored["deep_audit"]["lanes"][0]["result"]["native_observations"]["result"][
        "sources_sha256"
    ] = "b" * 64
    assert _scan_identity_projection(restored) != expected


def test_scan_identity_projection_drops_run_envelopes_but_keeps_semantic_fields():
    def run_result(run_id, event_hash, action_id):
        return {
            "run_id": run_id,
            "parent_run": "parent-" + run_id,
            "sequence": 12,
            "event_sha256": event_hash,
            "updated_at": "2026-10-15T10:00:00Z",
            "review_evidence": {
                "packet_sha256": "stable-packet-hash",
                "evidence": [{"id": "evidence-1", "provenance": {"sha256": "1" * 64}}],
                "claims": [{"id": "claim-1", "text": "observed"}],
            },
            "review_evidence_path": ".factory/analysis-evidence/" + run_id,
            "action_enrollment": {
                "actions_sha256": event_hash,
                "actions": [{"run_id": run_id, "action_id": action_id}],
            },
            "lanes": [{"action_id": action_id}],
            "findings": [{"run_id": "source-finding-id", "code": "RULE_X"}],
        }

    def report(run_id, event_hash, action_id):
        return {
            "deep_audit": {
                "audit_sha256": event_hash,
                "telemetry": {"trace_id": run_id},
                "lanes": [
                    {
                        "measurement_id": "native_worker_execution",
                        "result": run_result(run_id, event_hash, action_id),
                    },
                    {
                        "measurement_id": "other_lane",
                        "result": {
                            "candidate_sha256": "c" * 64,
                            "config_sha256": "f" * 64,
                            "findings": [
                                {
                                    "code": "RULE_X",
                                    "severity": "HIGH",
                                    "duration_ms": 12,
                                    "timestamp": "2026-10-15T10:00:00Z",
                                    "sha256": "1" * 64,
                                }
                            ],
                        },
                    },
                ],
                "native_domains": {
                    "domains": [{"result": {"run_id": run_id}}],
                    "findings": [{"run_id": run_id, "code": "RULE_X"}],
                },
            }
        }

    first = report("run-one", "a" * 64, "action-one")
    second = report("run-two", "b" * 64, "action-two")
    assert _scan_identity_projection(first) == _scan_identity_projection(second)

    result_finding = second["deep_audit"]["lanes"][0]["result"]["findings"][0]
    result_finding["run_id"] = "different-source-value"
    assert _scan_identity_projection(first) != _scan_identity_projection(second)
    result_finding["run_id"] = "source-finding-id"

    review_evidence = second["deep_audit"]["lanes"][0]["result"]["review_evidence"]
    for key, changed in (
        ("claims", [{"id": "claim-2", "text": "changed"}]),
        ("evidence", [{"id": "evidence-2", "provenance": {"sha256": "2" * 64}}]),
        ("packet_sha256", "changed-packet-hash"),
    ):
        original = review_evidence[key]
        review_evidence[key] = changed
        assert _scan_identity_projection(first) != _scan_identity_projection(second)
        review_evidence[key] = original

    deterministic = second["deep_audit"]["lanes"][1]["result"]
    deterministic["config_sha256"] = "0" * 64
    assert _scan_identity_projection(first) != _scan_identity_projection(second)
    deterministic["config_sha256"] = "f" * 64
    finding = deterministic["findings"][0]
    for key, value in (
        ("severity", "CRITICAL"),
        ("duration_ms", 13),
        ("timestamp", "2026-10-15T10:00:01Z"),
        ("sha256", "2" * 64),
    ):
        finding[key] = value
        assert _scan_identity_projection(first) != _scan_identity_projection(second)
        finding[key] = {
            "severity": "HIGH",
            "duration_ms": 12,
            "timestamp": "2026-10-15T10:00:00Z",
            "sha256": "1" * 64,
        }[key]


def test_repo_scan_native_trace_covers_every_reported_lane(tmp_path):
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    result = run_repo_scan(tmp_path)
    audit = result["deep_audit"]
    spans = audit["telemetry"]["spans"]
    roots = [span for span in spans if span["parent_span_id"] is None]
    assert len(roots) == 1
    by_id = {span["span_id"]: span for span in spans}
    assert all(span["parent_span_id"] in by_id for span in spans if span not in roots)
    observed = {
        span["name"]: span
        for span in spans
        if span["attributes"].get("kind") == "lane_result_observation"
    }
    assert set(observed) == {row["measurement_id"] for row in audit["lanes"]}
    assert all(
        len(span["attributes"]["result_sha256"]) == 64 for span in observed.values()
    )


def test_repo_scan_native_trace_preserves_analyzer_failure_without_raw_error(
    tmp_path, monkeypatch
):
    from factoryline import adoption

    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")

    def failed(*args):
        raise RuntimeError("PRIVATE ERROR CONTENT")

    monkeypatch.setattr(adoption, "_architecture_health_lane", failed)
    result = run_repo_scan(tmp_path)
    spans = result["deep_audit"]["telemetry"]["spans"]
    assert any(
        span["name"] == "architecture" and span["status"] == "ERROR" for span in spans
    )
    assert result["state"] == "BLOCKED"
    assert "PRIVATE ERROR CONTENT" not in json.dumps(result)


def test_repo_scan_recommends_tenant_contract_for_observed_orm_reads(tmp_path: Path):
    (tmp_path / "app.py").write_text(
        "from sqlalchemy.orm import Session\n"
        "def users(session: Session):\n"
        "    return session.query(User).all()\n",
        encoding="utf-8",
    )
    factory_dir = tmp_path / ".factory"
    factory_dir.mkdir()
    (factory_dir / "tenant-read-contract.json").write_text(
        json.dumps({"schema": "factory.tenant-read-contract.v1", "reads": []}),
        encoding="utf-8",
    )
    result = run_repo_scan(tmp_path)
    assert any(
        finding["code"] == "SECURITY_TENANT_READ_UNDECLARED"
        for finding in result["static_security"]["findings"]
    )
    assert any("tenant-read-contract" in action for action in result["next_actions"])


def test_repo_scan_does_not_raise_tenant_high_for_generic_orm_without_policy(
    tmp_path: Path,
):
    (tmp_path / "app.py").write_text(
        "from sqlalchemy.orm import Session\n"
        "def users(session: Session):\n"
        "    return session.query(User).all()\n",
        encoding="utf-8",
    )
    result = run_repo_scan(tmp_path)

    assert result["static_security"]["tenant_read_contract"]["policy_applies"] is False
    assert not any(
        finding["code"] == "SECURITY_TENANT_READ_UNDECLARED"
        and finding["severity"] == "HIGH"
        for finding in result["static_security"]["findings"]
    )


@pytest.mark.parametrize("deep", [False, True])
@pytest.mark.parametrize(
    "options",
    [
        {"oracle_evidence": "evidence.json"},
        {"unexpected": "value"},
        {
            "oracle_evidence": "x",
            "oracle_trust_root": "x",
            "oracle_trust_sha256": "x",
            "oracle_environment_sha256": "",
        },
    ],
)
def test_unified_scan_rejects_partial_oracle_options(tmp_path, deep, options):
    (tmp_path / "app.py").write_text("value = 1\n")
    with pytest.raises(ValueError, match="all four"):
        run_repo_scan(tmp_path, deep=deep, oracle_options=options)


def test_unified_scan_rejects_unused_evidence_without_python(tmp_path):
    from factoryline.adoption import _validated_oracle_options

    options = {
        name: "value"
        for name in (
            "oracle_evidence",
            "oracle_trust_root",
            "oracle_trust_sha256",
            "oracle_environment_sha256",
        )
    }
    assert _validated_oracle_options(None, 0) == {}
    assert _validated_oracle_options(options, 1) == options
    with pytest.raises(ValueError, match="Python sources"):
        run_repo_scan(tmp_path, oracle_options=options)
    with pytest.raises(ValueError, match="Python sources"):
        run_deep_repository_audit(
            tmp_path, _workspace_inventory(tmp_path), oracle_options=options
        )


@pytest.mark.parametrize("deep", [False, True])
def test_unified_scan_cli_partial_evidence_is_invalid(tmp_path, capsys, deep):
    (tmp_path / "app.py").write_text("value = 1\n")
    command = [
        "scan",
        "--root",
        str(tmp_path),
        "--json",
        "--oracle-evidence",
        "missing.json",
    ]
    if deep:
        command.append("--deep")
    assert main(command) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "INVALID"
    assert "all four" in result["message"]


@pytest.mark.parametrize("deep", [False, True])
def test_unified_scan_invalid_signed_evidence_cannot_clear_findings(tmp_path, deep):
    (tmp_path / "test_app.py").write_text("def test_behavior():\n    validate(1)\n")
    options = {
        "oracle_evidence": "missing.json",
        "oracle_trust_root": "missing-trust.json",
        "oracle_trust_sha256": "0" * 64,
        "oracle_environment_sha256": "1" * 64,
    }
    result = run_repo_scan(tmp_path, deep=deep, oracle_options=options)
    assert result["state"] == "BLOCKED"
    assert result["static_security"]["state"] == "INVALID"


@pytest.mark.parametrize("deep", [False, True])
def test_unified_scan_limit_reports_requested_but_unused_oracles(tmp_path, deep):
    for index in range(461):
        (tmp_path / f"source_{index}.py").write_text("value = 1\n")
    options = {
        "oracle_evidence": "missing.json",
        "oracle_trust_root": "missing-trust.json",
        "oracle_trust_sha256": "0" * 64,
        "oracle_environment_sha256": "1" * 64,
    }
    result = run_repo_scan(tmp_path, deep=deep, oracle_options=options, max_files=460)
    assert result["state"] == "BLOCKED"
    oracle = result["static_security"]["runtime_oracles"]
    assert oracle["state"] == "NOT_VERIFIED"
    assert oracle["reason"] == "SOURCE_LIMIT_EXCEEDED"
    assert oracle["requested"] is True
    assert oracle["reconciled_count"] == 0
    assert oracle["reconciled"] == []


def test_repo_scan_cli_reports_a_real_workspace_assessment(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "README.md").write_text("# sample\n", encoding="utf-8")
    assert main(["scan", "--root", str(tmp_path), "--json"]) == 4
    output = json.loads(capsys.readouterr().out)
    assert output["gate"]["decision"] == "BLOCKED"
    assert output["assessment"]["files_discovered"] == 1
    assert output["verdict"] == "INCOMPLETE"
    assert output["static_security"]["state"] == "NO_SOURCES"


def test_default_repo_scan_reads_python_and_keeps_quality_findings_advisory(
    tmp_path: Path,
) -> None:
    (tmp_path / "test_app.py").write_text("def test_behavior():\n    assert True\n")
    result = run_repo_scan(tmp_path)
    assert result["static_security"]["state"] == "FINDINGS"
    assert result["static_security"]["findings"][0]["code"] == "QUALITY_HOLLOW_TEST"
    assert result["state"] == "INCOMPLETE"
    assert result["verdict"] == "INCOMPLETE"


def test_default_repo_scan_blocks_high_severity_security_findings(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text("def execute(value):\n    eval(value)\n")
    result = run_repo_scan(tmp_path)
    assert result["static_security"]["state"] == "BLOCKED"
    assert result["state"] == "BLOCKED"
    assert result["verdict"] == "BLOCKED"


def test_repo_scan_deep_runs_static_lane_on_small_workspace(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    inventory = _workspace_inventory(tmp_path)
    result = run_deep_repository_audit(tmp_path, inventory)

    assert result["schema"] == "factory.deep-repository-audit.v1"
    assert result["scope"]["python_source_limit"] == 2000
    lane_ids = {lane["measurement_id"] for lane in result["lanes"]}
    assert {
        "candidate_inventory",
        "python_ast_security",
        "scanner_self_evaluation",
        "runtime_coverage",
        "dependencies_and_supply_chain",
    } <= lane_ids
    assert result["state"] in {"INCOMPLETE", "BLOCKED"}


def test_repo_scan_deep_quality_only_finding_is_advisory(tmp_path: Path) -> None:
    (tmp_path / "test_behavior.py").write_text(
        "def test_behavior():\n    assert True\n"
    )
    result = run_repo_scan(tmp_path, deep=True)
    lanes = {lane["measurement_id"]: lane for lane in result["deep_audit"]["lanes"]}
    lane = lanes["python_ast_security"]
    assert lane["result"]["state"] == "FINDINGS"
    assert lane["state"] == "REVIEW_REQUIRED"
    assert lane["measurement_state"] == "REVIEW_REQUIRED"
    assert result["deep_audit"]["state"] != "BLOCKED"


def test_repo_scan_deep_high_severity_security_pattern_blocks(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def execute(value):\n    eval(value)\n")
    result = run_repo_scan(tmp_path, deep=True)
    lanes = {lane["measurement_id"]: lane for lane in result["deep_audit"]["lanes"]}
    assert lanes["python_ast_security"]["result"]["state"] == "BLOCKED"
    assert lanes["python_ast_security"]["measurement_state"] == "BLOCKED"
    assert result["deep_audit"]["state"] == "BLOCKED"


def test_scan_binds_current_docs_and_manifests_without_granting_worker_credit(tmp_path):
    from factoryline.adoption import _local_input_evidence

    (tmp_path / "README.md").write_bytes(b"# App\n")
    (tmp_path / "package.json").write_bytes(b'{"name":"sample"}\n')
    (tmp_path / "fake.sbom.json").write_bytes(b"{}")
    result = run_repo_scan(tmp_path, deep=True)
    evidence = result["local_inputs"]
    assert evidence["documentation"]["checked"] == 1
    assert evidence["dependencies"]["checked"] == 1
    assert evidence["documentation"]["checked_paths"] == ["README.md"]
    assert evidence["dependencies"]["checked_paths"] == ["package.json"]
    assert (
        evidence["dependencies"]["manifest_sha256"]
        != evidence["documentation"]["manifest_sha256"]
    )
    assert result["state"] != "PASS"
    files = result["file_policy"]["files"]
    doc = next(r for r in files if r["path"] == "README.md")
    old = doc["sha256"]
    doc["sha256"] = "f" * 64
    assert _local_input_evidence(result)["documentation"]["checked"] == 0
    doc["sha256"] = old
    files.append(doc)
    assert _local_input_evidence(result)["documentation"]["checked"] == 0


def test_local_input_evidence_reports_specific_missing_documents_and_manifests(
    tmp_path,
):
    from factoryline import compat_sha
    from factoryline.adoption import _local_input_evidence

    for name in ("first.md", "second.rst", "package.json"):
        (tmp_path / name).write_bytes(b"{}")
    scan = run_repo_scan(tmp_path, deep=True)
    policy = scan["file_policy"]
    rows = {r["path"]: r for r in policy["files"]}
    rows["second.rst"].update(reason_code="budget")
    rows["package.json"]["sha256"] = int("1" * 64)
    policy["digest"] = compat_sha({k: v for k, v in policy.items() if k != "digest"})
    out = _local_input_evidence(scan)
    assert out["documentation"]["missing_paths"] == ["second.rst"]
    assert out["documentation"]["checked_paths"] == ["first.md"]
    assert out["dependencies"]["missing_paths"] == ["package.json"]
    assert out["dependencies"]["checked"] == 0
    assert out["dependencies"]["authority"] == "none"


def test_repo_scan_deep_exposes_non_python_and_supply_chain_gaps(
    tmp_path: Path,
) -> None:
    (tmp_path / "package.json").write_text('{"name":"sample"}\n', encoding="utf-8")
    (tmp_path / "app.ts").write_text("export const value = 1;\n", encoding="utf-8")

    result = run_repo_scan(tmp_path, deep=True)
    lanes = {lane["measurement_id"]: lane for lane in result["deep_audit"]["lanes"]}

    assert lanes["python_ast_security"]["state"] == "NOT_APPLICABLE"
    assert lanes["non_python_security"]["state"] == "NOT_MEASURED"
    assert lanes["dependencies_and_supply_chain"]["state"] == "NOT_MEASURED"
    assert result["worker_missing"] == {"typescript": 1}
    assert result["deep_audit"]["coverage"]["audit_rate"] < 1


def test_documentation_lane_checks_canonical_index_and_local_links(tmp_path):
    from factoryline.repo_scan_lanes import _documentation_integrity_lane

    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "README.md").write_text("# Guide\n\n[Next](next.md)\n", encoding="utf-8")
    (docs / "next.md").write_text("# Next\n", encoding="utf-8")
    (docs / "DOCUMENTATION_INDEX.json").write_text(
        json.dumps(
            {
                "schema": "factory.documentation-index.v1",
                "canonical": [{"path": "docs/README.md", "executable": "docs/next.md"}],
                "coverage": [{"glob": "**/*.md", "status": "canonical"}],
                "rules": {
                    "canonical_paths_must_exist": True,
                    "canonical_entries_require_executable_or_decision": True,
                    "evidence_refs_must_exist": True,
                },
            }
        ),
        encoding="utf-8",
    )
    lane = _documentation_integrity_lane(tmp_path, 2)
    assert lane["state"] == "REVIEW_REQUIRED"
    assert lane["result"]["canonical_index"]["status"] == "valid"
    assert lane["result"]["local_links"] == {"checked": 1, "errors": []}
    assert lane["result"]["source_hashes"][0]["path"] == "docs/README.md"
    assert len(lane["result"]["source_hashes"][0]["sha256"]) == 64
    assert lane["result"]["unverified"] == [
        "examples",
        "product_claim_boundaries",
        "external_links",
    ]


def test_documentation_lane_accepts_contained_parents_and_requires_real_evidence(
    tmp_path,
):
    from factoryline.repo_scan_lanes import _documentation_integrity_lane

    docs = tmp_path / "docs"
    docs.mkdir()
    index = docs / "DOCUMENTATION_INDEX.json"
    (docs / "guide.md").write_text("[Root](../README.md#hello)\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# Hello\n", encoding="utf-8")
    index.write_text(
        json.dumps(
            {
                "schema": "factory.documentation-index.v1",
                "canonical": [{"path": "docs/guide.md", "decision": "README.md"}],
                "coverage": [{"glob": "**/*.md", "status": "canonical"}],
                "rules": {
                    "canonical_paths_must_exist": True,
                    "canonical_entries_require_executable_or_decision": True,
                    "evidence_refs_must_exist": True,
                },
            }
        ),
        encoding="utf-8",
    )
    lane = _documentation_integrity_lane(tmp_path, 2)
    assert lane["state"] == "REVIEW_REQUIRED"
    assert lane["result"]["local_links"] == {"checked": 1, "errors": []}
    (docs / "guide.md").write_text("[Outside](../../README.md)", encoding="utf-8")
    lane = _documentation_integrity_lane(tmp_path, 2)
    assert lane["state"] == "BLOCKED"
    assert lane["result"]["local_links"]["errors"][0]["code"] == "DOC_LINK_ESCAPE"
    (tmp_path / "README.md").unlink()
    lane = _documentation_integrity_lane(tmp_path, 1)
    assert lane["state"] == "BLOCKED"
    assert lane["result"]["canonical_index"]["status"] == "invalid"


@pytest.mark.parametrize(
    "raw", ["[", "null", "[]", pytest.param(" " * 1_048_577, id="oversize")]
)
def test_documentation_lane_blocks_invalid_index_without_crashing(tmp_path, raw):
    from factoryline.repo_scan_lanes import _documentation_integrity_lane

    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/DOCUMENTATION_INDEX.json").write_text(raw, encoding="utf-8")
    lane = _documentation_integrity_lane(tmp_path, 1)
    assert lane["state"] == "BLOCKED"
    assert lane["result"]["source_hashes"] == []
    assert lane["result"]["index_sha256"] is None


def test_documentation_lane_reports_broken_local_link_without_pass(tmp_path):
    from factoryline.repo_scan_lanes import _documentation_integrity_lane

    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "README.md").write_text("[Missing](absent.md)\n", encoding="utf-8")
    (docs / "DOCUMENTATION_INDEX.json").write_text(
        json.dumps(
            {
                "schema": "factory.documentation-index.v1",
                "canonical": [{"path": "docs/README.md", "decision": "docs/README.md"}],
                "coverage": [{"glob": "**/*.md", "status": "canonical"}],
                "rules": {
                    "canonical_paths_must_exist": True,
                    "canonical_entries_require_executable_or_decision": True,
                    "evidence_refs_must_exist": True,
                },
            }
        ),
        encoding="utf-8",
    )
    lane = _documentation_integrity_lane(tmp_path, 1)
    assert lane["state"] == "BLOCKED"
    assert lane["result"]["local_links"]["errors"] == [
        {"path": "docs/README.md", "code": "DOC_LINK_MISSING"}
    ]


def test_repo_scan_deep_blocks_when_python_limit_is_exceeded(tmp_path: Path) -> None:
    for index in range(461):
        (tmp_path / f"module_{index:03d}.py").write_text(
            "value = 1\n", encoding="utf-8"
        )

    result = run_repo_scan(tmp_path, deep=True, max_files=460)
    lanes = {lane["measurement_id"]: lane for lane in result["deep_audit"]["lanes"]}

    assert result["deep_audit"]["scope"]["python_source_limit"] == 460
    assert lanes["python_ast_security"]["state"] == "BLOCKED"
    assert (
        lanes["python_ast_security"]["result"]["audit_coverage"]["files_discovered"]
        == 461
    )
    assert result["deep_audit"]["state"] == "BLOCKED"


@pytest.mark.parametrize("deep", [False, True])
def test_daily_scan_accepts_479_python_files_on_first_run(tmp_path, deep):
    for index in range(479):
        (tmp_path / f"module_{index:03d}.py").write_text(
            "value = 1\n", encoding="utf-8"
        )
    result = run_repo_scan(tmp_path, deep=deep)
    security = result["static_security"]
    assert security["state"] == "CLEAN"
    assert security["audit_coverage"]["files_discovered"] == 479
    assert security["audit_coverage"]["files_audited"] == 479
    assert security["audit_coverage"]["complete"] is True
    assert len(security["sources"]) == 479
    assert security["audit_coverage"]["limit"] == 2000


@pytest.mark.parametrize("deep", [False, True])
def test_normal_scan_accepts_pytest_cache_only_plugin_disable(tmp_path, deep):
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\naddopts = -p no:cacheprovider\n", encoding="utf-8"
    )
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    (tmp_path / "test_case.py").write_text(
        "from app import value\n\ndef test_value():\n    assert value == 1\n",
        encoding="utf-8",
    )
    result = run_repo_scan(tmp_path, deep=deep)
    security = result["static_security"]
    assert security["audit_coverage"]["complete"] is True
    assert security["audit_coverage"]["files_audited"] == 2
    collection = security["oracle_context"]["static_pytest_collection"]
    assert collection.get("collection_state") not in {"UNKNOWN", "DISCOVERY_ONLY"}
    assert collection["path"] == "pytest.ini"


@pytest.mark.parametrize("deep", [False, True])
@pytest.mark.parametrize(
    "config",
    [
        '[tool.pytest.ini_options]\naddopts = "--doctest-modules"\ntestpaths = ["tests"]\n',
        '[tool.pytest]\nstrict = true\ntestpaths = ["tests"]\naddopts = ["-ra", "--import-mode=importlib"]\n',
        '[tool.pytest.ini_options]\naddopts = "-p custom_plugin"\n',
        '[tool.pytest.ini_options]\naddopts = "-p no:cacheprovider -p custom_plugin"\n',
        '[tool.pytest.ini_options]\naddopts = "-p no:cacheprovider --last-failed"\n',
    ],
)
def test_normal_scan_collection_uncertainty_keeps_source_analysis(
    tmp_path, capsys, deep, config
):
    from factoryline.review_audits import ReviewAuditError, security_scan

    (tmp_path / "pyproject.toml").write_text(config, encoding="utf-8")
    (tmp_path / "app.py").write_text(
        "def apply(program):\n    exec(program)\n", encoding="utf-8"
    )
    (tmp_path / "test_case.py").write_text(
        "def test_dead():\n    assert True\n", encoding="utf-8"
    )
    args = ["scan", "--root", str(tmp_path), "--json"]
    if not deep:
        args.append("--static-only")
    assert main(args) == 2
    report = json.loads(capsys.readouterr().out)
    security = report["static_security"]
    assert security["state"] == "INCOMPLETE"
    assert security["audit_coverage"]["files_audited"] == 2
    assert security["audit_coverage"]["complete"] is True
    collection = security["oracle_context"]["static_pytest_collection"]
    assert collection["collection_state"] == "UNKNOWN"
    assert collection["mode"] == "static_without_collection"
    assert any(
        row["code"] == "SECURITY_DYNAMIC_EXECUTION" for row in security["findings"]
    )
    assert not any(row["code"].startswith("QUALITY_") for row in security["findings"])
    with pytest.raises(ReviewAuditError, match="collection"):
        security_scan(tmp_path, cache_enabled=True)


@pytest.mark.parametrize("deep", [False, True])
def test_normal_scan_collection_error_reports_cause(
    tmp_path, capsys, deep, monkeypatch
):
    from factoryline import runtime_audit_policy as policy

    monkeypatch.setattr(
        policy,
        "preflight_doctor_trigger",
        lambda *a, **kw: dict(
            exit_code=0,
            report=dict(repairs=[dict(action="restore_meter", verified=True)]),
        ),
    )
    (tmp_path / "pyproject.toml").write_text("[unterminated", encoding="utf-8")
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    args = ["scan", "--root", str(tmp_path)]
    if not deep:
        args.append("--static-only")
    assert main(args) == 2
    result = capsys.readouterr()
    assert "Python audited 1/1" in result.out
    assert (
        "collection: UNKNOWN (pyproject.toml; malformed_collection_configuration)"
        in result.out
    )
    assert not result.err


def test_normal_scan_collection_gap_is_visible_in_human_output(tmp_path, capsys):
    (tmp_path / "pyproject.toml").write_text(
        '[tool.pytest]\naddopts = ["--import-mode=importlib"]\n'
    )
    (tmp_path / "app.py").write_text("value = 1\n")
    main(["scan", "--static-only", "--root", str(tmp_path)])
    output = capsys.readouterr().out
    assert "Python audited 1/1" in output
    assert "collection: UNKNOWN" in output
    assert "pyproject.toml" in output
    assert "test behavior has not been verified" in output
    assert "test-oracle authority" not in output


@pytest.mark.parametrize("mode", ["importlib", "doctest"])
def test_static_collection_lists_declared_tests_without_authority(tmp_path, mode):
    from factoryline.mission_control_status import (
        prepare_security_scan_receipt_report,
        security_scan_pytest_collection_snapshot,
        security_scan_status,
        write_security_scan_receipt,
    )
    from factoryline.pytest_collection_audit import advisory_collection_context

    flag = "--import-mode=importlib" if mode == "importlib" else "--doctest-modules"
    (tmp_path / "pyproject.toml").write_text(
        '[tool.pytest]\nstrict = true\ntestpaths = ["tests"]\n'
        f'addopts = ["-ra", "{flag}"]\n',
        encoding="utf-8",
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/test_declared.py").write_text("def test_present(): pass\n")
    (tmp_path / "test_unselected.py").write_text("def test_unselected(): pass\n")
    (tmp_path / "tests/helper.py").write_text('"""Example.\n>>> 1 + 1\n2\n"""\n')
    with advisory_collection_context():
        before = security_scan_pytest_collection_snapshot(tmp_path)
        security = run_repo_scan(tmp_path, deep=False)["static_security"]
        prepared = prepare_security_scan_receipt_report(tmp_path, security, before)
    write_security_scan_receipt(tmp_path, prepared)
    assert security["audit_coverage"]["files_audited"] == 3
    collection = security["oracle_context"]["static_pytest_collection"]
    assert collection["collection_state"] == "DISCOVERY_ONLY"
    assert [row["path"] for row in collection["static_test_sources"]] == [
        "tests/test_declared.py"
    ]
    assert [row["path"] for row in collection["static_doctest_sources"]] == (
        ["tests/helper.py"] if mode == "doctest" else []
    )
    assert security["state"] == "INCOMPLETE"
    assert not any(row["code"].startswith("QUALITY_") for row in security["findings"])
    assert (
        security_scan_status(tmp_path)["candidate_freshness"]
        == "PYTEST_COLLECTION_DISCOVERY_ONLY"
    )
    (tmp_path / "tests/conftest.py").write_text(
        "def pytest_collection_modifyitems(items):\n    items.clear()\n"
    )
    updated = run_repo_scan(tmp_path, deep=False)["static_security"]
    capture = updated["oracle_context"]["static_pytest_collection"]
    assert capture["collection_state"] == "UNKNOWN"
    assert "static_test_sources" not in capture


def test_normal_scan_collection_receipt_rechecks_unknown_mode_and_source_drift(
    tmp_path,
):
    from factoryline.mission_control_status import (
        prepare_security_scan_receipt_report,
        security_scan_pytest_collection_snapshot,
        security_scan_status,
        write_security_scan_receipt,
    )
    from factoryline.pytest_collection_audit import advisory_collection_context

    config = tmp_path / "pyproject.toml"
    config.write_text('[tool.pytest]\naddopts = ["--import-mode=importlib"]\n')
    (tmp_path / "app.py").write_text("value = 1\n")
    with advisory_collection_context():
        before = security_scan_pytest_collection_snapshot(tmp_path)
        report = run_repo_scan(tmp_path, deep=False)["static_security"]
        prepared = prepare_security_scan_receipt_report(tmp_path, report, before)
    write_security_scan_receipt(tmp_path, prepared)
    status = security_scan_status(tmp_path)
    assert status["source_freshness"] == "CURRENT_SOURCE_HASHES_VERIFIED"
    assert status["candidate_freshness"] == "PYTEST_COLLECTION_UNKNOWN"
    assert status["state"] != "CLEAN"
    config.write_text('[tool.pytest]\naddopts = ["--doctest-modules"]\n')
    assert (
        security_scan_status(tmp_path)["source_freshness"]
        != "CURRENT_SOURCE_HASHES_VERIFIED"
    )


@pytest.mark.parametrize("deep", [False, True])
def test_normal_scan_collection_oracle_request_retains_strict_admission(tmp_path, deep):
    (tmp_path / "pyproject.toml").write_text(
        '[tool.pytest]\naddopts = ["--import-mode=importlib"]\n'
    )
    (tmp_path / "app.py").write_text("value = 1\n")
    options = {
        "oracle_evidence": "evidence.json",
        "oracle_trust_root": "trust.json",
        "oracle_trust_sha256": "a" * 64,
        "oracle_environment_sha256": "b" * 64,
    }
    result = run_repo_scan(tmp_path, deep=deep, oracle_options=options)
    assert result["state"] == "BLOCKED"
    assert (
        "Cannot determine pytest test collection from pyproject.toml"
        in result["static_security"]["message"]
    )


def test_normal_scan_collection_custom_hook_keeps_security_visible(tmp_path):
    (tmp_path / "conftest.py").write_text(
        "def pytest_collection_modifyitems(items):\n    items.clear()\n"
    )
    (tmp_path / "app.py").write_text("def apply(program):\n    exec(program)\n")
    report = run_repo_scan(tmp_path, deep=False)
    security = report["static_security"]
    identity = security["oracle_context"]["static_pytest_collection"]
    assert security["files_scanned"] == 2
    assert identity["collection_state"] == "UNKNOWN"
    assert identity["collection_hook_sources"][0]["path"] == "conftest.py"
    assert any(
        row["code"] == "SECURITY_DYNAMIC_EXECUTION" for row in security["findings"]
    )
    assert report["state"] == "BLOCKED"


@pytest.mark.parametrize("name", ["conftest.py", "test_case.py"])
@pytest.mark.parametrize("security_only", [False, True])
def test_unparseable_collection_source_retains_security_findings(
    tmp_path, capsys, name, security_only
):
    from hashlib import sha256

    source = b"def broken(:\n"
    (tmp_path / name).write_bytes(source)
    (tmp_path / "app.py").write_text("def apply(program):\n    exec(program)\n")
    args = (
        ["audit", "security", "--security-only"]
        if security_only
        else ["scan", "--static-only"]
    )
    assert main([*args, "--root", str(tmp_path), "--json"]) == 2
    report = json.loads(capsys.readouterr().out)
    security = report if security_only else report["static_security"]
    identity = security["oracle_context"]["static_pytest_collection"]
    assert identity["collection_state"] == "UNKNOWN"
    assert identity["reason"] == "unparseable_collection_source"
    assert any(
        row["path"] == name and row["sha256"] == sha256(source).hexdigest()
        for row in identity["collection_hook_sources"]
    )
    assert any(
        row["code"] == "SECURITY_DYNAMIC_EXECUTION" for row in security["findings"]
    )
    assert security["audit_coverage"]["complete"] is False
    assert security["state"] != "PASS"


def test_normal_scan_collection_domain_error_detail_is_bounded_and_other_errors_private():
    from factoryline.adoption import _analyzer_failure_message
    from factoryline.review_audits import ReviewAuditError

    assert (
        _analyzer_failure_message(RuntimeError("private payload"))
        == "Analyzer failed: RuntimeError"
    )
    message = _analyzer_failure_message(
        ReviewAuditError("invalid config\n" + "x" * 800)
    )
    assert "invalid config" in message and "\n" not in message
    assert len(message) < 550


@pytest.mark.parametrize(
    ("source", "code", "finding"),
    [
        ("value = 1\n", 0, "findings : 0"),
        ("def execute(value):\n    eval(value)\n", 2, "SECURITY_DYNAMIC_EXECUTION"),
        ("def test_behavior():\n    assert True\n", 0, "QUALITY_HOLLOW_TEST"),
    ],
)
def test_daily_scan_human_output_explains_findings_and_exit(
    tmp_path, capsys, source, code, finding
):
    (tmp_path / "test_app.py").write_text(source, encoding="utf-8")
    assert main(["scan", "--static-only", "--explain", "--root", str(tmp_path)]) == code
    output = capsys.readouterr().out
    assert finding in output
    assert "Python audited 1/1, limit 2000" in output
    assert f"exit     : {code}" in output
    assert "advisories may remain" in output
    assert "INCOMPLETE means missing evidence" in output
    assert "JS/shell" in output
    if code == 2:
        assert "test_app.py:2:" in output
    if finding == "findings : 0":
        assert "Use --strict if automation requires complete evidence." in output
        assert "Run applicable local evidence checks: factory scan --root " in output
        assert f"{tmp_path}" in output and "--deep" in output
        assert "Review every finding" not in output
        assert "Review unmeasured lanes" in output


def test_scan_blocking_reason_names_critical_credential_lead(tmp_path, capsys):
    (tmp_path / "db.py").write_text(
        'password = "fixture-only-placeholder-613"\n', encoding="utf-8"
    )
    (tmp_path / "helpers.py").write_text("value = 1\n", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--static-only"]) == 2
    output = capsys.readouterr().out
    assert "BLOCKED: 1 CRITICAL credential lead at db.py:1" in output
    assert "Python audited 2/2" in output
    assert "fixture-only-placeholder-613" not in output


_GATE_SOURCE = (
    "import hashlib\n\n\n"
    "def digest(data):\n    return hashlib.md5(data).hexdigest()\n\n\n"
    "def run(expr):\n    return eval(expr)\n"
)


def _gate_scan(root, capsys, *extra):
    argv = ["scan", str(root), "--static-only", "--json", "--no-fast-checks"]
    code = main(argv + list(extra))
    captured = capsys.readouterr()
    result = json.loads(captured.out) if captured.out.strip() else {}
    return code, result.get("gate"), result, captured.err


def _utc_day(offset: int = 0) -> str:
    return (datetime.now(timezone.utc).date() + timedelta(days=offset)).isoformat()


def _judged_scan(*findings: tuple[str, str, str]) -> dict:
    return {
        "state": "INCOMPLETE",
        "verdict": "INCOMPLETE",
        "static_security": {
            "marker": "SECURITY_AUDIT_COMPLETE",
            "findings": [
                {
                    "finding_id": fid * 64,
                    "code": rule,
                    "path": "app.py",
                    "severity": sev,
                }
                for fid, rule, sev in findings
            ],
        },
    }


def test_baseline_api_accepts_writes_loads_and_expires_findings(tmp_path):
    from datetime import date

    today = date(2026, 6, 1)
    assert scan_baseline_expiry(None, today) == "2026-08-30"
    assert scan_baseline_expiry("2026-07-01", today) == "2026-07-01"
    for bad in ("2026-W27-1", "2026-06-01", "2027-06-03"):
        with pytest.raises(ValueError):
            scan_baseline_expiry(bad, today)

    result = _judged_scan(("a", "SECURITY_WEAK_HASH", "MEDIUM"))
    document, added = accept_scan_findings(
        result,
        None,
        owner="team-sec",
        reason="legacy",
        expires="2026-07-01",
        today=today,
    )
    assert added == 1 and document["entries"][0]["owner"] == "team-sec"
    path = write_scan_baseline(tmp_path, None, document)
    assert path == tmp_path / ".factory" / "scan-baseline.json"
    baseline = load_scan_baseline(tmp_path, today=today)
    assert baseline["entries"] == document["entries"]
    assert load_scan_baseline(tmp_path / "empty", today=today) is None

    passed = scan_gate(result, fail_on="medium", baseline=baseline, today=today)
    assert (passed["decision"], passed["accepted"], passed["failing"]) == ("PASS", 1, 0)
    new = _judged_scan(("a", "SECURITY_WEAK_HASH", "MEDIUM"), ("b", "X", "HIGH"))
    gate = scan_gate(new, fail_on="high", baseline=baseline, today=today)
    assert (gate["decision"], gate["new_counts"]) == ("FAIL", {"HIGH": 1})
    lapsed = scan_gate(result, fail_on="low", baseline=baseline, today=date(2026, 7, 2))
    assert (lapsed["decision"], lapsed["expired"], lapsed["accepted"]) == ("FAIL", 1, 0)

    again, added = accept_scan_findings(
        new, baseline, owner="o", reason="r", expires="2026-07-01", today=today
    )
    assert added == 1 and len(again["entries"]) == 2
    blocked = {**result, "static_security": {"marker": "INCOMPLETE", "findings": []}}
    with pytest.raises(ValueError, match="could not judge"):
        accept_scan_findings(
            blocked, None, owner="o", reason="r", expires="2026-07-01", today=today
        )
    nameless = {**result, "static_security": {**result["static_security"]}}
    nameless["static_security"]["findings"] = [{"code": "X", "path": "app.py"}]
    with pytest.raises(ValueError, match="no stable finding id"):
        accept_scan_findings(
            nameless, None, owner="o", reason="r", expires="2026-07-01", today=today
        )


def test_baseline_rename_preserves_only_the_same_declaration(tmp_path, monkeypatch):
    app = tmp_path / "toy.py"
    source = "def demo():\n    DEMO_PASSWORD = 'toy-example-placeholder-1234'\n    return DEMO_PASSWORD\n"

    def scan(text):
        app.write_text(text, encoding="utf-8")
        return run_repo_scan(tmp_path, deep=False)

    original = scan(source)
    acceptance = dict(owner="team", reason="test only", expires=_utc_day(10))
    secret = original["static_security"]["findings"][0]["finding_id"]
    document, _ = accept_scan_findings(
        original, None, disputes=(secret,), approver="reviewer", **acceptance
    )
    path = write_scan_baseline(tmp_path, None, document)
    assert (
        "toy-example" not in path.read_text()
        and "DEMO_PASSWORD" not in path.read_text()
    )
    baseline = load_scan_baseline(tmp_path)
    renamed = source.replace("DEMO_PASSWORD", "OTHER_PASSWORD")
    current = scan(renamed)
    gate = scan_gate(current, baseline=baseline)
    finding = current["static_security"]["findings"][0]
    assert finding["finding_id"] != document["entries"][0]["finding_id"]
    assert gate["decision"] == "PASS" and gate["stale_entries"] == 0
    assert gate["accepted_findings"] == [
        dict(
            finding_id=finding["finding_id"],
            approver="reviewer",
            disposition="false_positive",
            **acceptance,
        )
    ]
    refreshed, added = accept_scan_findings(
        current, baseline, owner="new", reason="new", expires=_utc_day(20)
    )
    assert added == 0 and refreshed["entries"][0]["owner"] == "team"
    assert refreshed["entries"][0]["expires"] == acceptance["expires"]
    expired = {
        **baseline,
        "entries": [{**baseline["entries"][0], "expires": _utc_day(-1)}],
    }
    gate = scan_gate(current, baseline=expired)
    assert gate["expired"] == gate["failing"] == 1
    second = {**baseline["entries"][0], "finding_id": "f" * 64}
    ambiguous = {
        **baseline,
        "entries": baseline["entries"] + [second],
        "rename_sha256": {
            **baseline["rename_sha256"],
            second["finding_id"]: finding["rename_sha256"],
        },
    }
    assert scan_gate(current, baseline=ambiguous)["accepted"] == 0
    for changed in (
        renamed.replace("1234", "1235"),
        renamed.replace("PASSWORD", "SECRET"),
        renamed.replace("demo", "another"),
        renamed.replace("return OTHER_PASSWORD", "return str(OTHER_PASSWORD)"),
        source.replace("return DEMO_PASSWORD", "return str(DEMO_PASSWORD)"),
    ):
        assert scan_gate(scan(changed), baseline=baseline)["failing"] == 1
    more = scan(renamed + "\n" + source.replace("demo", "unrelated"))
    gate = scan_gate(more, baseline=baseline)
    assert gate["accepted"] == 1 and gate["failing"] == 1
    current["static_security"]["findings"].append({**finding, "finding_id": "f" * 64})
    assert scan_gate(current, baseline=baseline)["failing"] == 2
    document.pop("rename_sha256")
    write_scan_baseline(tmp_path, None, document)
    legacy = load_scan_baseline(tmp_path)
    assert scan_gate(original, baseline=legacy)["accepted"] == 1
    assert scan_gate(scan(renamed), baseline=legacy)["accepted"] == 0
    prior = path.read_bytes()
    with monkeypatch.context() as patch:
        patch.setattr("factoryline.first_lap._BASELINE_MAX_BYTES", len(prior))
        with pytest.raises(ValueError, match="exceed 2 MiB"):
            write_scan_baseline(tmp_path, None, refreshed)
        assert path.read_bytes() == prior
    document["rename_sha256"] = {document["entries"][0]["finding_id"]: "bad"}
    write_scan_baseline(tmp_path, None, document)
    with pytest.raises(ValueError, match="rename_sha256"):
        load_scan_baseline(tmp_path)


def test_baseline_rejects_escalation_and_reused_identity(tmp_path):
    result = _judged_scan(("a", "DEMO", "HIGH"))
    document, _ = accept_scan_findings(
        result, None, owner="team", reason="test", expires=_utc_day(10)
    )
    write_scan_baseline(tmp_path, None, document)
    baseline = load_scan_baseline(tmp_path)
    assert (
        scan_gate(_judged_scan(("a", "DEMO", "CRITICAL")), baseline=baseline)["failing"]
        == 1
    )
    duplicate = _judged_scan(("a", "DEMO", "HIGH"), ("a", "DEMO", "HIGH"))
    assert scan_gate(duplicate, baseline=baseline)["failing"] == 2
    with pytest.raises(ValueError, match="must be unique"):
        accept_scan_findings(
            duplicate, baseline, owner="team", reason="test", expires=_utc_day(10)
        )


def test_baseline_waivers_record_ticket_but_never_critical_or_secrets(tmp_path):
    from factoryline.protocol import _scan_sarif

    result = _judged_scan(
        ("a", "DEMO", "HIGH"),
        ("b", "DEMO", "CRITICAL"),
        ("c", "SECURITY_HARDCODED_SECRET", "MEDIUM"),
    )
    policy = {"path": "factory.policy.toml", "max_days": 30, "require_ticket": True}
    waiver = {"ticket": "SEC-1", "approver": "lead", "policy": policy}
    document, added = accept_scan_findings(
        result, None, owner="team", reason="tracked", expires=_utc_day(10), **waiver
    )
    assert added == 1 and [row["rule"] for row in document["entries"]] == ["DEMO"]
    assert document["entries"][0]["ticket"] == "SEC-1"
    write_scan_baseline(tmp_path, None, document)
    gate = scan_gate(result, baseline=load_scan_baseline(tmp_path, policy=policy))
    assert gate["accepted_findings"][0]["approver"] == "lead"
    assert gate["new_counts"] == {"CRITICAL": 1, "MEDIUM": 1}
    sarif = _scan_sarif({**result, "gate": gate}, 2, contract={})
    suppressed = [row for row in sarif["runs"][0]["results"] if "suppressions" in row]
    assert len(suppressed) == 1 and suppressed[0]["ruleId"] == "DEMO"
    assert "SEC-1" in suppressed[0]["suppressions"][0]["justification"]
    for rule, severity in (("DEMO", "CRITICAL"), ("SECURITY_HARDCODED_SECRET", "LOW")):
        forged = {**document["entries"][0], "rule": rule, "severity": severity}
        write_scan_baseline(tmp_path, None, {**document, "entries": [forged]})
        with pytest.raises(ValueError, match="cannot be waived"):
            load_scan_baseline(tmp_path, policy=policy)
        assert load_scan_baseline(tmp_path)["entries"][0]["rule"] == rule


def test_critical_and_secret_findings_are_never_accepted_without_a_policy(tmp_path):
    result = _judged_scan(
        ("a", "DEMO", "HIGH"),
        ("b", "DEMO", "CRITICAL"),
        ("c", "SECURITY_HARDCODED_SECRET", "MEDIUM"),
    )
    document, added = accept_scan_findings(
        result, None, owner="team", reason="legacy", expires=_utc_day(10)
    )
    assert added == 1 and [row["rule"] for row in document["entries"]] == ["DEMO"]
    write_scan_baseline(tmp_path, None, document)
    gate = scan_gate(result, fail_on="medium", baseline=load_scan_baseline(tmp_path))
    assert gate["decision"] == "FAIL"
    assert gate["new_counts"] == {"CRITICAL": 1, "MEDIUM": 1}


@pytest.mark.parametrize("role", ["test_signing_value", "example_signing_default"])
def test_source_role_signing_waiver_remains_bound_to_finding(tmp_path, role):
    from factoryline.first_lap import _unwaivable

    rule = "SECURITY_HARDCODED_SECRET"
    result = _judged_scan(("a", rule, "MEDIUM"), ("b", rule, "CRITICAL"))
    first, second = result["static_security"]["findings"]
    first["facts"] = {
        "source_role": role,
        "severity_downgrade_from": "CRITICAL",
        "value_evidence": "configuration_slot",
    }
    document, added = accept_scan_findings(
        result,
        None,
        owner="team",
        reason="reviewed",
        approver="lead",
        expires=_utc_day(10),
    )
    assert _unwaivable(rule, "CRITICAL", role)
    assert added == 1 and document["entries"][0]["source_role"] == role
    write_scan_baseline(tmp_path, None, document)
    baseline = load_scan_baseline(tmp_path)
    assert scan_gate(result, baseline=baseline)["new_counts"] == {"CRITICAL": 1}
    result["static_security"]["findings"] = [first]
    assert scan_gate(result, fail_on="medium", baseline=baseline)["decision"] == "PASS"
    first["facts"] = {}
    assert scan_gate(result, fail_on="medium", baseline=baseline)["decision"] == "FAIL"
    document["entries"][0]["source_role"] = []
    write_scan_baseline(tmp_path, None, document)
    with pytest.raises(ValueError, match="source_role"):
        load_scan_baseline(tmp_path)


@pytest.mark.parametrize("dispute", [True, False])
def test_baseline_review_metadata_stays_with_its_finding(tmp_path, dispute):
    from factoryline.protocol import _scan_sarif

    rule = "SECURITY_HARDCODED_SECRET" if dispute else "NEW_RISK"
    result = _judged_scan(("a", "OLD_RISK", "HIGH"), ("b", rule, "HIGH"))
    original, _ = accept_scan_findings(
        _judged_scan(("a", "OLD_RISK", "HIGH")),
        None,
        owner="original",
        reason="legacy",
        expires=_utc_day(60),
    )
    write_scan_baseline(tmp_path, None, original)
    updated, added = accept_scan_findings(
        result,
        load_scan_baseline(tmp_path),
        owner="team",
        reason="reviewed",
        expires=_utc_day(20),
        ticket="SEC-42",
        approver="boss",
        disputes=("b" * 64,) if dispute else (),
    )
    write_scan_baseline(tmp_path, None, updated)
    saved = load_scan_baseline(tmp_path)
    gate = scan_gate(result, baseline=saved)
    assert added == 1 and gate["accepted"] == 2
    sarif = _scan_sarif({**result, "gate": gate}, 0, contract={})
    reasons = {
        row["ruleId"]: row["suppressions"][0]["justification"]
        for row in sarif["runs"][0]["results"]
    }
    prefix = "false positive: " if dispute else ""
    assert reasons == {
        "OLD_RISK": "legacy",
        rule: prefix + "reviewed; ticket SEC-42; approved by boss",
    }
    assert original["entries"][0] in saved["entries"]


def test_disputes_are_approved_short_lived_and_never_hidden(tmp_path):
    from factoryline.protocol import _scan_sarif

    result = _judged_scan(
        ("a", "DEMO", "HIGH"), ("c", "SECURITY_HARDCODED_SECRET", "HIGH")
    )
    secret = "c" * 64
    claim = dict(owner="team", reason="fixture placeholder", expires=_utc_day(20))
    for approver, match in ((None, "approver"), ("TEAM", "different person")):
        with pytest.raises(ValueError, match=match):
            accept_scan_findings(
                result, None, disputes=(secret,), approver=approver, **claim
            )
    with pytest.raises(ValueError, match="not in this scan"):
        accept_scan_findings(
            result, None, disputes=("e" * 64,), approver="lead", **claim
        )
    document, added = accept_scan_findings(
        result, None, disputes=(secret,), approver="lead", **claim
    )
    assert added == 1 and len(document["entries"]) == 1
    assert document["entries"][0]["disposition"] == "false_positive"
    path = write_scan_baseline(tmp_path, None, document)
    gate = scan_gate(result, fail_on="high", baseline=load_scan_baseline(tmp_path))
    assert (gate["accepted"], gate["disputed"]) == (1, 1)
    assert gate["new_counts"] == {"HIGH": 1}
    sarif = _scan_sarif({**result, "gate": gate}, 2, contract={})
    suppressed = [row for row in sarif["runs"][0]["results"] if "suppressions" in row]
    justification = suppressed[0]["suppressions"][0]["justification"]
    assert justification.startswith("false positive") and "lead" in justification
    kept, _ = accept_scan_findings(
        result,
        load_scan_baseline(tmp_path),
        owner="new",
        reason="r",
        expires=_utc_day(10),
    )
    assert {row["rule"]: row.get("disposition") for row in kept["entries"]} == {
        "DEMO": None,
        "SECURITY_HARDCODED_SECRET": "false_positive",
    }
    strict = {"path": "factory.policy.toml", "max_days": 30, "allow_disputes": False}
    with pytest.raises(ValueError, match="disputes"):
        load_scan_baseline(tmp_path, policy=strict)
    with pytest.raises(ValueError, match="disputes"):
        accept_scan_findings(
            result, None, disputes=(secret,), approver="lead", policy=strict, **claim
        )
    for change in ({"expires": _utc_day(31)}, {"approver": "team"}):
        entry = {**document["entries"][0], **change}
        path.write_text(json.dumps({**document, "entries": [entry]}), encoding="utf-8")
        with pytest.raises(ValueError, match="30 days|different person"):
            load_scan_baseline(tmp_path)


def test_legacy_secret_acceptances_count_until_the_sunset(tmp_path):
    from datetime import date, timedelta

    from factoryline.first_lap import _LEGACY_UNWAIVABLE_SUNSET

    sunset = date.fromisoformat(_LEGACY_UNWAIVABLE_SUNSET)
    before, after = sunset - timedelta(days=10), sunset + timedelta(days=1)
    result = _judged_scan(("c", "SECURITY_HARDCODED_SECRET", "HIGH"))
    entry = {
        "finding_id": "c" * 64,
        "rule": "SECURITY_HARDCODED_SECRET",
        "path": "app.py",
        "severity": "HIGH",
        "owner": "team",
        "reason": "accepted before disputes existed",
        "expires": (sunset + timedelta(days=60)).isoformat(),
    }
    folder = tmp_path / ".factory"
    folder.mkdir()
    (folder / "scan-baseline.json").write_text(
        json.dumps({"schema": "factory.scan-baseline.v1", "entries": [entry]}),
        encoding="utf-8",
    )
    baseline = load_scan_baseline(tmp_path, today=before)
    gate = scan_gate(result, baseline=baseline, today=before)
    assert (gate["decision"], gate["legacy_unwaivable"]) == ("PASS", 1)
    assert gate["legacy_sunset"] == _LEGACY_UNWAIVABLE_SUNSET
    lapsed = scan_gate(result, baseline=baseline, today=after)
    assert (lapsed["decision"], lapsed["expired"]) == ("FAIL", 1)
    assert "legacy_unwaivable" not in lapsed
    kept, _ = accept_scan_findings(
        result, baseline, owner="o", reason="r", expires=_utc_day(10), today=before
    )
    assert kept["entries"] == [entry]
    dropped, _ = accept_scan_findings(
        result, baseline, owner="o", reason="r", expires=_utc_day(10), today=after
    )
    assert dropped["entries"] == []


def test_signing_fixture_baseline_does_not_authorize_application_code(tmp_path, capsys):
    fixture = tmp_path / "tests" / "conftest.py"
    fixture.parent.mkdir()
    fixture.write_text(
        "import pytest\nfrom flask import Flask\n@pytest.fixture\n"
        "def app():\n    app = Flask(__name__)\n"
        "    app.config.update(TESTING=True, SECRET_KEY='test key')\n    return app\n"
    )
    flags = ("--update-baseline", "--owner", "team", "--reason", "test signing key")
    code, gate, _, err = _gate_scan(tmp_path, capsys, *flags, "--fail-on", "medium")
    assert code == 0 and gate["decision"] == "PASS", err
    assert any(
        f.get("source_role") == "test_signing_value" for f in gate["accepted_findings"]
    )
    (tmp_path / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n"
        "app.config.update(SECRET_KEY='test key')\n"
    )
    code, gate, _, err = _gate_scan(tmp_path, capsys, *flags)
    assert code == 2 and gate["new_counts"]["CRITICAL"] == 1 and "app.py:3" in err


def test_baseline_update_names_each_refused_credential_and_next_action(
    tmp_path, capsys
):
    (tmp_path / "app.py").write_text('SECRET_KEY = "some-unreviewed-secret"\n')
    flags = ("--update-baseline", "--owner", "team", "--reason", "triage")
    code, gate, report, err = _gate_scan(tmp_path, capsys, *flags)
    assert code == 2 and gate["decision"] == "FAIL"
    finding = report["static_security"]["findings"][0]
    assert "cannot be accepted" in err and "app.py:1" in err
    assert f"--dispute {finding['finding_id']}" in err
    assert "some-unreviewed-secret" not in err


def test_scan_dispute_flag_needs_a_distinct_approver(tmp_path, capsys):
    (tmp_path / "app.py").write_text(_GATE_SOURCE, encoding="utf-8")
    _, gate, result, _ = _gate_scan(tmp_path, capsys)
    finding = result["static_security"]["findings"][0]["finding_id"]
    dispute = ("--dispute", finding, "--owner", "team", "--reason", "fixture")
    code, _, _, err = _gate_scan(tmp_path, capsys, *dispute)
    assert code == 2 and "--approver" in err
    code, _, _, err = _gate_scan(
        tmp_path, capsys, *dispute, "--approver", "lead", "--expires", _utc_day(31)
    )
    assert code == 2 and "30 days" in err
    code, gate, _, _ = _gate_scan(tmp_path, capsys, *dispute, "--approver", "lead")
    assert gate["disputed"] == 1 and gate["accepted_findings"][0]["expires"] == (
        _utc_day(30)
    )


def test_scan_waiver_policy_needs_ticket_approver_and_caps_expiry(tmp_path, capsys):
    (tmp_path / "app.py").write_text(_GATE_SOURCE, encoding="utf-8")
    (tmp_path / "factory.policy.toml").write_text(
        'schema = "factory.policy.v1"\n'
        "[waivers]\nmax_days = 30\nrequire_ticket = true\nrequire_approver = true\n",
        encoding="utf-8",
    )
    policy = ("--policy-waivers", "factory.policy.toml")
    update = ("--update-baseline", "--owner", "team", "--reason", "tracked", *policy)
    code, _, _, err = _gate_scan(tmp_path, capsys, *update)
    assert code == 2 and "--ticket" in err
    ticket = ("--ticket", "SEC-9", "--approver", "lead")
    code, _, _, err = _gate_scan(tmp_path, capsys, "--fail-on", "high", *ticket)
    assert code == 2 and "--update-baseline" in err
    code, _, _, err = _gate_scan(
        tmp_path, capsys, *update, *ticket, "--expires", _utc_day(45)
    )
    assert code == 2 and "30 days" in err
    code, gate, result, _ = _gate_scan(tmp_path, capsys, *update, *ticket)
    assert code == 0 and gate["decision"] == "PASS" and gate["accepted"] >= 1
    assert {row["expires"] for row in gate["accepted_findings"]} == {_utc_day(30)}
    assert {row["ticket"] for row in gate["accepted_findings"]} == {"SEC-9"}
    assert gate["baseline"]["waiver_policy"]["max_days"] == 30
    baseline = tmp_path / ".factory" / "scan-baseline.json"
    document = json.loads(baseline.read_text(encoding="utf-8"))
    for row in document["entries"]:
        del row["ticket"]
    baseline.write_text(json.dumps(document), encoding="utf-8")
    code, _, _, err = _gate_scan(tmp_path, capsys, *policy)
    assert code == 2 and "ticket" in err


@pytest.mark.parametrize("detailed", [False, True])
def test_incomplete_scans_are_not_successful_ci_checks(detailed):
    from argparse import Namespace
    from factoryline.cli_first_lap import _apply_scan_gate

    for field in ("state", "verdict"):
        for restricted, static in [(False, "CLEAN"), (True, "INCOMPLETE")]:
            args = Namespace(deep=not restricted, detailed_exit_codes=detailed)
            report = dict(
                state="PASS",
                verdict="PASS",
                static_security={"state": static, "findings": []},
            )
            report[field] = "INCOMPLETE"
            assert _apply_scan_gate(report, args, None, True) == 4
            assert report["gate"]["decision"] == "BLOCKED"
            assert report[field] == "INCOMPLETE"
            args.require_complete = True
            assert _apply_scan_gate(report, args, None, True) == 2


def test_incomplete_scans_block_unobserved_language_at_cli(tmp_path, capsys):
    (tmp_path / "app.java").write_text("class Demo {}\n", encoding="utf-8")
    code = main(["scan", "--root", str(tmp_path), "--full", "--json"])
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "INCOMPLETE"
    assert result["gate"]["decision"] == "BLOCKED"
    assert code == 4


def test_scan_fail_on_sets_a_ci_gate_by_severity(tmp_path, capsys):
    (tmp_path / "app.py").write_text(_GATE_SOURCE, encoding="utf-8")
    code, gate, _, _ = _gate_scan(tmp_path, capsys)
    assert code == 2 and gate["decision"] == "FAIL" and gate["fail_on"] is None
    assert gate["threshold"] == "HIGH" and gate["baseline"] is None
    for level, expected in (("critical", 0), ("high", 1), ("medium", 1), ("low", 1)):
        code, gate, _, _ = _gate_scan(tmp_path, capsys, "--fail-on", level)
        assert code == expected, level
        assert gate["decision"] == ("PASS" if expected == 0 else "FAIL"), level
    assert gate["new_counts"] == {"HIGH": 1, "MEDIUM": 1} and gate["failing"] == 2
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    code, gate, _, _ = _gate_scan(tmp_path, capsys, "--fail-on", "low")
    assert code == 0 and gate["decision"] == "PASS" and gate["new_counts"] == {}


def test_scan_baseline_accepts_known_findings_until_they_expire(tmp_path, capsys):
    app = tmp_path / "app.py"
    app.write_text(_GATE_SOURCE, encoding="utf-8")
    accept = ["scan", str(tmp_path), "--static-only", "--update-baseline"]
    assert main(accept) == 2
    assert "--owner" in capsys.readouterr().err
    assert main(accept + ["--owner", "team-sec", "--reason", "legacy, SEC-12"]) == 0
    assert "2 accepted" in capsys.readouterr().out
    path = tmp_path / ".factory" / "scan-baseline.json"
    text = path.read_text(encoding="utf-8")
    document = json.loads(text)
    assert document["schema"] == "factory.scan-baseline.v1"
    assert sorted(row["rule"] for row in document["entries"]) == [
        "SECURITY_DYNAMIC_EXECUTION",
        "SECURITY_WEAK_HASH",
    ]
    assert {(row["owner"], row["expires"]) for row in document["entries"]} == {
        ("team-sec", _utc_day(90))
    }
    assert "eval" not in text and "md5" not in text
    code, gate, _, _ = _gate_scan(tmp_path, capsys, "--fail-on", "low")
    assert code == 0 and gate["accepted"] == 2 and gate["new_counts"] == {}
    assert gate["baseline"]["entries"] == 2 and len(gate["baseline"]["sha256"]) == 64
    assert _gate_scan(tmp_path, capsys)[0] == 0
    # Moving code keeps its acceptance; a new finding still fails the gate.
    app.write_text(
        "# moved\n\n" + _GATE_SOURCE + "\n\ndef load(text):\n    return eval(text)\n",
        encoding="utf-8",
    )
    code, gate, _, _ = _gate_scan(tmp_path, capsys, "--fail-on", "high")
    assert code == 1 and gate["accepted"] == 2 and gate["new_counts"] == {"HIGH": 1}
    assert _gate_scan(tmp_path, capsys)[0] == 2
    assert _gate_scan(tmp_path, capsys, "--no-baseline", "--fail-on", "low")[0] == 1
    app.write_text(_GATE_SOURCE, encoding="utf-8")
    for row in document["entries"]:
        row["expires"] = _utc_day(-1)
    path.write_text(json.dumps(document), encoding="utf-8")
    code, gate, _, _ = _gate_scan(tmp_path, capsys, "--fail-on", "medium")
    assert code == 1 and gate["expired"] == 2 and gate["accepted"] == 0
    for row in document["entries"]:
        row["expires"] = _utc_day(400)
    path.write_text(json.dumps(document), encoding="utf-8")
    code, _, _, err = _gate_scan(tmp_path, capsys)
    assert code == 2 and "366 days" in err
    # Malformed baselines refuse the scan with exit 2; they never crash into exit 1.
    for key, value in (("expires", "2026-W01-1"), ("severity", ["HIGH"])):
        broken = json.loads(json.dumps(document))
        broken["entries"][0][key] = value
        path.write_text(json.dumps(broken), encoding="utf-8")
        code, _, _, err = _gate_scan(tmp_path, capsys)
        assert code == 2 and "scan refused: scan baseline" in err, key
    path.write_text("[" * 100_000, encoding="utf-8")
    code, _, _, err = _gate_scan(tmp_path, capsys)
    assert code == 2 and "scan refused: scan baseline" in err


def test_detailed_scan_uses_reviewed_gate_without_rewriting_receipt(tmp_path, capsys):
    for name, code in (
        ("a.py", "import pickle\ndef load(b): return pickle.loads(b)\n"),
        ("b.py", "import yaml\ndef cfg(s): return yaml.load(s)\n"),
    ):
        (tmp_path / name).write_text(code, encoding="utf-8")
    flags = ["--detailed-exit-codes"]
    assert _gate_scan(tmp_path, capsys, *flags)[0] == 1
    assert (
        _gate_scan(
            tmp_path,
            capsys,
            "--update-baseline",
            "--owner",
            "alice",
            "--reason",
            "legacy accepted",
        )[0]
        == 0
    )
    code, gate, raw, _ = _gate_scan(tmp_path, capsys, *flags)
    assert gate["decision"] == "PASS" and gate["accepted"] == 2
    assert raw["state"] == raw["verdict"] == "BLOCKED"
    assert code == 0
    assert _gate_scan(tmp_path, capsys, *flags, "--no-baseline")[0] == 1
    assert _gate_scan(tmp_path, capsys, *flags, "--require-complete")[0] == 2


def test_scan_baseline_never_accepts_a_scan_that_could_not_judge(tmp_path, capsys):
    for name in ("a.py", "b.py"):
        (tmp_path / name).write_text("value = 1\n", encoding="utf-8")
    limited = ["--max-files", "1"]
    accept = ["--update-baseline", "--owner", "o", "--reason", "r"]
    assert main(["scan", str(tmp_path), "--static-only", *limited, *accept]) == 2
    assert "could not judge" in capsys.readouterr().err
    path = tmp_path / ".factory" / "scan-baseline.json"
    assert not path.exists()
    code, gate, result, _ = _gate_scan(tmp_path, capsys, *limited, "--fail-on", "low")
    assert code == 2 and gate["decision"] == "BLOCKED"
    assert "audit_incomplete" in gate["reasons"]
    finding = result["static_security"]["findings"][0]
    path.parent.mkdir(exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "schema": "factory.scan-baseline.v1",
                "entries": [
                    {
                        "finding_id": finding["finding_id"],
                        "rule": finding["code"],
                        "path": finding["path"],
                        "severity": finding["severity"],
                        "owner": "o",
                        "reason": "r",
                        "expires": _utc_day(30),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    code, _, _, err = _gate_scan(tmp_path, capsys, *limited)
    assert code == 2 and "cannot be accepted" in err


def test_staged_scan_gates_on_the_committed_baseline(tmp_path, capsys):
    import subprocess

    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True)

    git("init", "-q")
    app = tmp_path / "app.py"
    app.write_text(_GATE_SOURCE, encoding="utf-8")
    accept = ["--update-baseline", "--owner", "o", "--reason", "known"]
    assert main(["scan", str(tmp_path), "--static-only", *accept]) == 0
    git("add", "app.py")
    staged = ["scan", str(tmp_path), "--staged", "--no-fast-checks", "--json"]
    assert main(staged + ["--fail-on", "low"]) == 0
    capsys.readouterr()
    app.write_text(_GATE_SOURCE + "\n\ndef load(t):\n    return eval(t)\n", "utf-8")
    git("add", "app.py")
    assert main(staged + ["--fail-on", "low"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["gate"]["new_counts"] == {"HIGH": 1}
    from factoryline import compat_sha

    # A staged receipt covers its whole report, the gate included.
    signed = {k: v for k, v in report.items() if k != "run_receipt_sha256"}
    assert report["run_receipt_sha256"] == compat_sha(signed)


def test_scan_gate_stays_outside_the_receipt_and_marks_sarif(tmp_path, capsys):
    from factoryline.live_activity import _static_receipt_current

    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    _, gate, result, _ = _gate_scan(tmp_path, capsys, "--fail-on", "low")
    assert gate["decision"] == "PASS" and _static_receipt_current(result)
    (tmp_path / "app.py").write_text(_GATE_SOURCE, encoding="utf-8")
    accept = ["--update-baseline", "--owner", "o", "--reason", "known risk"]
    assert main(["scan", str(tmp_path), "--static-only", *accept]) == 0
    capsys.readouterr()
    assert main(["scan", str(tmp_path), "--static-only", "--sarif"]) == 0
    results = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert len(results) == 2
    assert all(
        row["suppressions"]
        == [{"kind": "external", "status": "accepted", "justification": "known risk"}]
        for row in results
    )


def test_scan_evidence_command_keeps_scope_and_incomplete_exit(tmp_path, capsys):
    root = tmp_path / "example repo"
    root.mkdir()
    (root / "app.py").write_text("value = 1\n", encoding="utf-8")
    assert (
        main(["scan", str(root), "--static-only", "--strict", "--max-files", "9"]) == 2
    )
    output = capsys.readouterr().out
    command = next(
        line for line in output.splitlines() if "local evidence checks:" in line
    )
    assert f"factory scan --root '{root}' --deep --max-files 9" in command
    assert "state    : INCOMPLETE" in output
    assert main(["scan", str(root), "--deep"]) == 4
    concise = capsys.readouterr().out
    assert "INCOMPLETE" in concise and "missing evidence" in concise
    assert main(["scan", str(root), "--deep", "--explain"]) == 4
    output = capsys.readouterr().out
    assert "state    : INCOMPLETE" in output
    assert (
        f"factory scan --root '{root}' --deep --worker-config .factory/native-worker-config.json"
        in output
    )


def test_scan_guidance_keeps_the_hard_cap_and_staged_scope(capsys):
    from factoryline.cli_first_lap import (
        _print_scan_blocking_reason,
        _print_scan_evidence_command,
    )

    _print_scan_blocking_reason(
        {}, {"files_discovered": 2001, "files_attempted": 0, "limit": 2000}
    )
    output = capsys.readouterr().out
    assert "2001 Python files exceed the scan limit of 2000" in output
    assert "factory scan --root PATH" in output
    assert "--max-files 2001" not in output
    _print_scan_evidence_command({"staged_scope": {"kind": "git_index"}}, ".", None)
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("deep", [False, True])
def test_daily_scan_cli_threads_explicit_budget(tmp_path, capsys, deep):
    for name in ["a.py", "b.py"]:
        (tmp_path / name).write_text("value = 1\n", encoding="utf-8")
    args = ["scan", "--root", str(tmp_path), "--max-files", "1", "--json"]
    if not deep:
        args.append("--static-only")
    assert main(args) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["static_security"]["audit_coverage"]["limit"] == 1
    assert report["static_security"]["audit_coverage"]["files_attempted"] == 0
    if deep:
        assert report["deep_audit"]["scope"]["python_source_limit"] == 1
    assert main([arg for arg in args if arg != "--json"]) == 2
    output = capsys.readouterr().out
    assert "BLOCKED: 2 Python files exceed the scan limit of 1" in output
    assert "--max-files 2 or scan a smaller folder" in output


def test_daily_scan_help_and_invalid_budget(tmp_path, capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["scan", "--help"])
    assert exit_info.value.code == 0
    assert "--max-files" in capsys.readouterr().out
    assert main(["scan", "--root", str(tmp_path), "--max-files", "0", "--json"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["state"] == "INVALID"
    assert "max_files must be" in report["message"]


def test_scan_guidance_preserves_deep_audit_actions_when_adding_tenant_review():
    from factoryline.adoption import _repo_scan_next_actions

    deep_audit = {"next_actions": ["Review the worker receipt."]}
    actions = _repo_scan_next_actions(
        deep_audit, {"findings": [{"code": "SECURITY_TENANT_READ_UNDECLARED"}]}
    )
    assert "tenant-read-contract" in actions[0]
    assert actions[1:] == deep_audit["next_actions"] == ["Review the worker receipt."]


def test_sqlite_parameter_bindings_respect_position_and_scope():
    import ast

    from factoryline.audit_action_refs import sqlite_parameter_bindings
    from factoryline.semantic_credential_sensor import _security_scope_request_aliases

    module = ast.parse(
        "import sqlite3 as db\n"
        "from sqlite3 import Cursor as ResultCursor\n"
        "def load(conn: db.Connection, /, *, cursor: ResultCursor, other: Cursor):\n"
        "    def nested(cursor: ResultCursor):\n"
        "        return cursor\n"
        "    return conn\n"
    )
    top_level = module.body[-1]
    assert sqlite_parameter_bindings(
        top_level, module, {}, _security_scope_request_aliases
    ) == (
        {("sql-connection", "sqlite3", "conn")},
        {("sql-cursor", "sqlite3", "cursor")},
    )
    assert sqlite_parameter_bindings(
        top_level.body[0], module, {}, _security_scope_request_aliases
    ) == (set(), set())


def test_static_partitions_cover_disjoint_sources_without_a_full_verdict(
    tmp_path, capsys
):
    for name in "abcd":
        (tmp_path / f"{name}.py").write_text("value = 1\n", encoding="utf-8")
    args = [
        "scan",
        "--root",
        str(tmp_path),
        "--static-only",
        "--max-files",
        "2",
        "--json",
    ]
    for index in (1, 2):
        assert main([*args, "--partition", f"{index}/2"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["source_partition"] == {
            "index": index,
            "count": 2,
            "scope": "partial_python_static",
            "workspace_inventory_python_files": 4,
            "workspace_inventory_truncated": False,
        }
        assert report["verdict"] == "INCOMPLETE"
        assert report["static_security"]["audit_coverage"]["files_audited"] == 2
        assert "static_scope_sha256" not in report
        assert [row["path"] for row in report["static_security"]["sources"]] == [
            f"{name}.py" for name in "abcd"[index - 1 :: 2]
        ]
        assert "fast_checks" not in report
    assert main([*args, "--partition", "1/2", "--strict"]) == 2
    capsys.readouterr()
    assert main([*args, "--partition", "3/2"]) == 2
    assert "INDEX/COUNT" in json.loads(capsys.readouterr().out)["message"]
    sarif_args = [arg for arg in args if arg != "--json"]
    assert main([*sarif_args, "--partition", "2/2", "--sarif"]) == 0
    props = json.loads(capsys.readouterr().out)["runs"][0]["properties"]
    assert props["sourcePartition"] == {
        "index": 2,
        "count": 2,
        "scope": "partial_python_static",
        "workspace_inventory_python_files": 4,
        "workspace_inventory_truncated": False,
    }
    assert props["staticCoverage"]["files_audited"] == 2


@pytest.mark.parametrize("static", [True, False])
@pytest.mark.parametrize(
    ("driver_type", "statement"),
    [
        ("Connection", "'SELECT name FROM records WHERE id=%s' % value"),
        ("Cursor", "f'SELECT name FROM records WHERE id={value}'"),
    ],
)
def test_scan_recognizes_typed_sqlite_sinks(
    tmp_path, capsys, static, driver_type, statement
):
    (tmp_path / "query.py").write_text(
        f"from sqlite3 import {driver_type} as Database\n"
        f"def lookup(db: Database, value):\n    return db.execute({statement})\n"
        "def bound(db: Database, value):\n"
        "    return db.execute('SELECT name FROM records WHERE id=?', (value,))\n"
        "def unrelated(db, value):\n"
        f"    return db.execute({statement})\n",
        encoding="utf-8",
    )
    args = ["scan", "--root", str(tmp_path), "--json", "--no-fast-checks"]
    if static:
        args.append("--static-only")
    assert main(args) == 2
    report = json.loads(capsys.readouterr().out)
    rows = [
        row
        for row in report["static_security"]["findings"]
        if row["code"] == "SECURITY_SQL_INJECTION"
    ]
    assert [row["line"] for row in rows] == [3]


def test_short_unmarked_signing_value_in_test_is_still_critical(tmp_path, capsys):
    source = tmp_path / "tests" / "test_session.py"
    source.parent.mkdir()
    source.write_text("def test_cookie(app):\n    app.secret_key = 'RotateMeNow'\n")
    code, gate, result, _ = _gate_scan(tmp_path, capsys)
    assert code == 2 and gate["new_counts"]["CRITICAL"] == 1
    assert "source_role" not in result["static_security"]["findings"][0]["facts"]


def test_short_test_signing_value_is_reviewable(tmp_path, capsys):
    source = tmp_path / "tests" / "test_session.py"
    source.parent.mkdir()
    source.write_text(
        "from flask import Flask\n"
        "def test_session():\n"
        "    app = Flask(__name__)\n"
        "    app.secret_key = 'sample'\n",
        encoding="utf-8",
    )
    assert main(["scan", str(tmp_path), "--static-only", "--json"]) == 4
    result = json.loads(capsys.readouterr().out)
    rows = [
        row
        for row in result["static_security"]["findings"]
        if row["code"] == "SECURITY_HARDCODED_SECRET"
    ]
    assert len(rows) == 1
    assert rows[0]["facts"]["source_role"] == "test_signing_value"
    assert rows[0]["facts"]["severity_downgrade_from"] == "CRITICAL"
    assert rows[0]["severity"] == "MEDIUM"
    assert result["state"] == "INCOMPLETE"
    assert result["gate"]["decision"] == "BLOCKED"
    assert result["gate"]["reasons"] == ["incomplete_coverage"]
    assert (
        result["static_security"]["finding_counts"]["QUALITY_UNKNOWN_TEST_ORACLE"] == 1
    )


@pytest.mark.parametrize("worker_state", ["OBSERVED", "INCOMPLETE"])
def test_daily_scan_human_output_preserves_native_worker_findings(capsys, worker_state):
    from factoryline.cli_first_lap import _print_repo_scan
    from factoryline.adoption import _native_domain_projection

    finding = {
        "finding_id": "worker-sink",
        "lane_id": "native-static",
        "path": "app.ts",
        "line": 4,
        "remediation": "Repair the boundary",
    }
    second_worker_finding = {**finding, "lane_id": "another-static-worker"}
    projected = [finding, second_worker_finding] if worker_state == "OBSERVED" else []
    lanes = [
        {
            "measurement_id": "native_worker_execution",
            "result": {
                "lanes": [
                    {
                        "engine": "scanner",
                        "family": "static",
                        "state": worker_state,
                        "gaps": [],
                        "findings": [finding],
                    }
                ]
            },
        },
        {"measurement_id": "non_python_security", "result": {"findings": projected}},
        {"measurement_id": "dependencies_and_supply_chain", "result": {}},
        {"measurement_id": "runtime_coverage", "result": {}},
    ]
    _print_repo_scan(
        {
            "state": "INCOMPLETE",
            "verdict": "INCOMPLETE",
            "static_security": {"findings": projected},
            "deep_audit": {
                "lanes": lanes,
                "native_domains": _native_domain_projection(lanes),
            },
        },
        0,
    )
    output = capsys.readouterr().out
    count = 2 if worker_state == "OBSERVED" else 1
    assert f"findings : {count}" in output
    assert output.count("worker-sink") == count
    assert "app.ts:4:0 - Repair the boundary" in output


def test_daily_scan_human_output_exposes_analyzer_error(capsys):
    from factoryline.cli_first_lap import _print_repo_scan

    _print_repo_scan(
        {
            "state": "BLOCKED",
            "verdict": "BLOCKED",
            "static_security": {
                "state": "INVALID",
                "message": "Analyzer failed: ReviewAuditError",
            },
        },
        2,
    )
    assert "Analyzer failed: ReviewAuditError" in capsys.readouterr().err


@pytest.mark.parametrize(
    "check, label",
    [
        ("python_ast_security", "Python security checks"),
        ("native_worker_execution", "Configured workers"),
        ("runtime_coverage", "Runtime coverage"),
        ("dependencies_and_supply_chain", "Dependencies and supply chain"),
        ("custom_worker_check", "custom_worker_check"),
    ],
)
def test_scan_human_blocking_check_labels_preserve_unknown_ids(capsys, check, label):
    from factoryline.cli_first_lap import _print_repo_scan

    report = {
        "state": "BLOCKED",
        "verdict": "BLOCKED",
        "deep_audit": {
            "lanes": [
                {
                    "measurement_id": check,
                    "state": "BLOCKED",
                    "next_action": "Review evidence.",
                }
            ]
        },
    }
    _print_repo_scan(report, 2)
    assert f"blocking : {label}: Review evidence." in capsys.readouterr().out
    assert report["deep_audit"]["lanes"][0]["measurement_id"] == check


@pytest.mark.parametrize(
    "finding",
    [
        {"code": "QUALITY_HOLLOW_TEST", "severity": "MEDIUM"},
        {"code": "SECURITY_PATTERN", "severity": "LOW"},
    ],
)
def test_findings_require_review_without_claiming_a_security_block(finding):
    result = {"state": "FINDINGS", "findings": [finding]}
    assert _state_for_findings(result, advisory_findings=True) == "REVIEW_REQUIRED"


def test_security_block_and_invalid_analysis_remain_blocked():
    assert (
        _state_for_findings({"state": "BLOCKED", "findings": [{"severity": "HIGH"}]})
        == "BLOCKED"
    )
    assert _state_for_findings({"state": "INVALID", "findings": []}) == "BLOCKED"


def test_repo_scan_advisory_findings_require_review_but_security_state_blocks():
    inventory = {"files_discovered": 1}
    assert _repo_scan_state(
        None,
        {"state": "FINDINGS", "findings": [{"severity": "MEDIUM"}]},
        True,
        inventory,
    ) == ("INCOMPLETE", "INCOMPLETE")
    assert _repo_scan_state(
        None,
        {"state": "BLOCKED", "findings": [{"severity": "HIGH"}]},
        True,
        inventory,
    ) == ("BLOCKED", "BLOCKED")


def test_adoption_cli_reports_local_counts_without_claiming_conversion(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        main(
            [
                "adoption",
                "record",
                "first_proof_completed",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["adoption", "status", "--root", str(tmp_path), "--json"]) == 0
    status = json.loads(capsys.readouterr().out)

    assert status["events"] == 1
    assert status["funnel"]["first_proof"] == 1
    assert status["measurement"] == "local_opt_in_events_only"


def test_adoption_status_fails_closed_for_a_tampered_event(tmp_path: Path) -> None:
    event = record_adoption_event(tmp_path, "first_proof_completed")
    path = Path(event["path"])
    value = json.loads(path.read_text(encoding="utf-8"))
    value["milestone"] = "seven_day_return"
    path.write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(AdoptionError, match="malformed or tampered"):
        adoption_status(tmp_path)


def test_native_worker_configuration_requires_explicit_deep(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="requires --deep"):
        run_repo_scan(tmp_path, deep=False, worker_config="worker.json")


def test_repo_scan_static_only_does_not_discover_or_execute_workers(tmp_path, capsys):
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory/native-worker-config.json").write_text("{}")
    assert main(["scan", "--static-only", "--root", str(tmp_path), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["deep_audit"] is None
    assert result["static_security"]["state"] == "CLEAN"


def test_native_worker_discovery_rejects_unsigned_or_malformed_configuration(tmp_path):
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory/native-worker-config.json").write_text("{}")
    result = run_repo_scan(tmp_path)
    lane = next(
        row
        for row in result["deep_audit"]["lanes"]
        if row["measurement_id"] == "native_worker_execution"
    )
    assert lane["state"] == "BLOCKED"
    assert result["state"] == "BLOCKED"


@pytest.mark.parametrize("linked", ["config", "manifest", "authorization", "trust"])
def test_native_worker_discovery_rejects_linked_operator_controls(
    tmp_path, monkeypatch, linked
):
    from factoryline import deep_audit
    from factoryline.adoption import _native_worker_lane

    (tmp_path / "app.ts").write_text("export const x = 1;", encoding="utf-8")
    operator = tmp_path / ".factory/operator"
    operator.mkdir(parents=True)
    settings = {
        "manifest": ".factory/operator/manifest.json",
        "manifest_sha256": "a" * 64,
        "authorization": ".factory/operator/authorization.json",
        "trust_root": ".factory/operator/trust.json",
        "trust_root_sha256": "b" * 64,
    }
    config = tmp_path / ".factory/native-worker-config.json"
    config.write_text(json.dumps(settings))
    for name in ("manifest", "authorization", "trust"):
        (operator / f"{name}.json").write_text("{}")
    calls = []

    def accepted_transport(*args, **kwargs):
        calls.append((args, kwargs))
        return {"analysis_complete": True}

    monkeypatch.setattr(deep_audit, "scan_deep_audit", accepted_transport)
    assert _native_worker_lane(tmp_path, None, True)["state"] == "REVIEW_REQUIRED"
    assert len(calls) == 1
    calls.clear()
    path = config if linked == "config" else operator / f"{linked}.json"
    target = tmp_path / "target.json"
    target.write_bytes(path.read_bytes())
    path.unlink()
    try:
        path.symlink_to(target)
    except OSError:
        pytest.skip("Host does not grant symlink creation")
    lane = _native_worker_lane(tmp_path, None, True)
    assert lane["state"] == "BLOCKED"
    assert calls == []


def test_native_worker_configuration_rejects_unknown_fields(tmp_path: Path) -> None:
    (tmp_path / "app.ts").write_text("export const x = 1;", encoding="utf-8")
    (tmp_path / "worker.json").write_text('{"command":"arbitrary"}', encoding="utf-8")
    result = run_repo_scan(tmp_path, deep=True, worker_config="worker.json")
    lane = next(
        row
        for row in result["deep_audit"]["lanes"]
        if row["measurement_id"] == "native_worker_execution"
    )
    assert lane["state"] == "BLOCKED"
    assert str(tmp_path) not in json.dumps(lane)


@pytest.mark.parametrize("discover", [False, True])
def test_native_worker_executes_existing_engine_without_granting_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, discover: bool
) -> None:
    from factoryline import deep_audit
    import subprocess

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "app.rs").write_text("fn main() {}", encoding="utf-8")
    for name in ("manifest.json", "auth.json", "trust.json"):
        (tmp_path / name).write_text("{}", encoding="utf-8")
    settings = {
        "manifest": "manifest.json",
        "manifest_sha256": "a" * 64,
        "authorization": "auth.json",
        "trust_root": "trust.json",
        "trust_root_sha256": "b" * 64,
    }
    (tmp_path / "worker.json").write_text(json.dumps(settings), encoding="utf-8")
    if discover:
        (tmp_path / ".factory").mkdir()
        (tmp_path / ".factory/native-worker-config.json").write_text(
            json.dumps(settings), encoding="utf-8"
        )
    calls = []

    def observe(*args, **kwargs):
        from factoryline.deep_audit_io import inventory_candidate

        calls.append((args, kwargs))
        return {
            "state": "INCOMPLETE",
            "analysis_complete": True,
            "review": "REQUIRED",
            "run_id": "sample",
            "candidate_sha256": inventory_candidate(tmp_path)["candidate_sha256"],
            "lanes": [
                {
                    "family": family,
                    "engine": "bounded-scanner",
                    "state": "OBSERVED",
                    "gaps": [],
                    "findings": [],
                    "covered_paths": ["app.rs"],
                    "obligations": ["synthetic-return-boundary"],
                    "report_sha256": "a" * 64,
                    "coverage_sha256": "b" * 64,
                    "challenge_sha256": "c" * 64,
                }
                for family in (
                    "static",
                    "secrets",
                    "configuration",
                    "dependencies",
                    "runtime",
                    "fuzz",
                )
            ],
        }

    monkeypatch.setattr(deep_audit, "scan_deep_audit", observe)
    result = (
        run_repo_scan(tmp_path)
        if discover
        else run_repo_scan(tmp_path, deep=True, worker_config="worker.json")
    )
    lane = next(
        row
        for row in result["deep_audit"]["lanes"]
        if row["measurement_id"] == "native_worker_execution"
    )
    assert len(calls) == 1
    assert lane["measurement_state"] == "REVIEW_REQUIRED"
    assert result["state"] != "PASS"
    assert result["assessment"]["file_types"]["rust"] == 1
    static = next(
        row
        for row in result["deep_audit"]["lanes"]
        if row["measurement_id"] == "non_python_security"
    )
    assert static["state"] == "REVIEW_REQUIRED"
    assert static["result"]["languages"][0]["language"] == "rust"
    from factoryline.cli_first_lap import _worker_status, _worker_coverage

    assert _worker_status(result) == "review_required"
    assert _worker_coverage(result) == [
        {
            "language": "rust",
            "sources": 1,
            "covered": 1,
            "state": "REVIEW_REQUIRED",
            "local_checked": 1,
        }
    ]
    domains = result["deep_audit"]["native_domains"]["domains"]
    assert len(domains) == 6
    assert all(row["state"] == "REVIEW_REQUIRED" for row in domains)
    assert all(
        row["result"]["candidate_sha256"] == lane["result"]["candidate_sha256"]
        for row in domains
    )


@pytest.mark.parametrize(
    "family", ["static", "secrets", "configuration", "dependencies", "runtime", "fuzz"]
)
@pytest.mark.parametrize("worker_state", ["OBSERVED", "INCOMPLETE"])
def test_native_domains_preserve_scoped_evidence(family, worker_state):
    from factoryline.adoption import _native_domain_projection

    worker = {
        "lane_id": "bounded-worker",
        "engine": "scanner",
        "family": family,
        "state": worker_state,
        "gaps": [] if worker_state == "OBSERVED" else ["MUTATION_SURVIVED"],
        "report_sha256": "a" * 64,
        "coverage_sha256": "b" * 64,
        "challenge_sha256": "c" * 64,
        "covered_paths": ["app.ts"],
        "obligations": ["security-boundary"],
        "findings": [
            {
                "finding_id": "finding",
                "path": "app.ts",
                "line": 4,
                "remediation": "Repair the boundary",
                "source_sha256": "d" * 64,
            }
        ],
    }
    lanes = [
        {
            "measurement_id": "native_worker_execution",
            "result": {
                "run_id": "run",
                "candidate_sha256": "e" * 64,
                "manifest_sha256": "f" * 64,
                "lanes": [worker],
                "gaps": [],
            },
        },
        {
            "measurement_id": "dependencies_and_supply_chain",
            "state": "NOT_MEASURED",
            "result": {},
        },
        {"measurement_id": "runtime_coverage", "state": "NOT_MEASURED", "result": {}},
    ]
    report = _native_domain_projection(lanes)
    domain = next(
        row for row in report["domains"] if row["measurement_id"] == "native_" + family
    )
    assert domain["state"] == (
        "REVIEW_REQUIRED" if worker_state == "OBSERVED" else "INCOMPLETE"
    )
    assert domain["result"]["workers"] == [worker]
    assert domain["result"]["candidate_sha256"] == "e" * 64
    assert report["findings"][0]["remediation"] == "Repair the boundary"
    assert report["findings"][0]["engine"] == "scanner"
    assert report["authority"] == "none"
    assert all(row["state"] == "NOT_RUN" for row in report["domains"] if row != domain)
    assert lanes[1]["state"] == lanes[2]["state"] == "NOT_MEASURED"


@pytest.mark.parametrize(
    "drift", ["SOURCE_CHANGED_DURING_RUN", "CANDIDATE_DRIFT", "SNAPSHOT_DRIFT"]
)
def test_native_domains_do_not_promote_stale_or_partial_workers(drift):
    from factoryline.adoption import _native_domain_projection

    lanes = [
        {
            "measurement_id": "native_worker_execution",
            "result": {
                "lanes": [
                    {
                        "family": "static",
                        "engine": "scanner",
                        "state": "OBSERVED",
                        "gaps": [],
                    }
                ],
                "gaps": [{"code": drift}],
            },
        },
        {"measurement_id": "dependencies_and_supply_chain", "result": {}},
        {"measurement_id": "runtime_coverage", "result": {}},
    ]
    report = _native_domain_projection(lanes)
    assert report["domains"][0]["state"] == "INCOMPLETE"
    assert report["domains"][0]["result"]["observed_workers"] == 0
    assert report["domains"][0]["result"]["source_current"] is False
    lanes[0]["result"]["gaps"] = []
    lanes[0]["result"]["lanes"].append(
        {"family": "static", "state": "INCOMPLETE", "gaps": ["coverage"]}
    )
    assert _native_domain_projection(lanes)["domains"][0]["state"] == "INCOMPLETE"


@pytest.mark.parametrize("python_state", ["INVALID", "BLOCKED", "COMPLETE"])
@pytest.mark.parametrize("mixed", [False, True])
def test_mixed_language_projection_preserves_python_failure_states(
    tmp_path, monkeypatch, python_state, mixed
):
    from factoryline import adoption
    from copy import deepcopy
    from factoryline.deep_audit_io import inventory_candidate
    import subprocess

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "app.py").write_text("pass\n")
    (tmp_path / "app.ts").write_text("// source\n")
    captured = inventory_candidate(tmp_path)
    python_finding = {"id": "python-finding", "path": "app.py"}
    native_finding = {
        "id": "native-finding",
        "path": "app.ts",
        "source_sha256": next(
            row["sha256"] for row in captured["files"] if row["path"] == "app.ts"
        ),
    }
    python_result = {
        "state": python_state,
        "findings": [python_finding],
        "message": "original Python diagnostic",
        "audit_coverage": {"complete": False},
    }
    original = deepcopy(python_result)
    report = {
        "lanes": [
            {"measurement_id": "python_ast_security", "result": python_result},
            {
                "measurement_id": "non_python_security",
                "result": {
                    "findings": [native_finding],
                    "languages": [{"language": "typescript"}],
                    "source_current": True,
                    "sources": captured["files"],
                    "candidate_sha256": captured["candidate_sha256"],
                },
            },
        ]
    }
    monkeypatch.setattr(
        adoption, "run_deep_repository_audit", lambda *args, **kwargs: report
    )
    inventory = {"file_types": {"python": 1, "typescript": int(mixed)}}
    result, deep, error = adoption._scan_security_and_deep_audit(
        tmp_path, inventory, True, None
    )
    assert error is None and deep is report
    assert result["state"] == (
        "INCOMPLETE" if mixed and python_state == "COMPLETE" else python_state
    )
    assert result["message"] == original["message"]
    assert result["findings"] == [python_finding] + ([native_finding] if mixed else [])
    assert python_result == original
    if not mixed:
        assert result == original


@pytest.mark.parametrize(
    "defect",
    [None, "stale", "conflict", "duplicate", "unbound", "not_current", "other_lane"],
)
@pytest.mark.parametrize("python_present", [True, False])
def test_mixed_security_aggregate_counts_sources_and_scoped_seals(
    tmp_path, defect, python_present
):
    from factoryline import adoption
    from factoryline.deep_audit_io import inventory_candidate
    from copy import deepcopy
    import subprocess

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    if python_present:
        (tmp_path / "app.py").write_text("pass\n")
    (tmp_path / "app.ts").write_text("// source\n")
    captured = inventory_candidate(tmp_path)
    bindings = {row["path"]: row["sha256"] for row in captured["files"]}
    python_finding = {"code": "PYTHON_RULE", "path": "app.py", "line": 1}
    python = {
        "schema": "factory.security-audit.v1",
        "state": "COMPLETE",
        "findings": [python_finding],
        "finding_counts": {"PYTHON_RULE": 1},
        "sources": [{"path": "app.py", "sha256": bindings.get("app.py")}],
        "finding_conservation": {"state": "PASS", "expected_raw_rows": 1},
        "finding_tier_report": {"ledger": [{"raw_finding": python_finding}]},
        "candidate_sha256": "b" * 64,
    }
    if python_present:
        python["audit_sha256"] = adoption._digest(python)
    else:
        python = adoption._scan_static_security(tmp_path, {"file_types": {}})
    original = deepcopy(python)
    finding = {
        "lane_id": "static-one",
        "finding_id": "a" * 64,
        "rule_id": "NATIVE_RULE",
        "path": "app.ts",
        "line": 1,
        "source_sha256": bindings["app.ts"],
        "flows": [{"path": "app.ts", "line": 1}],
        "remediation": "Original native guidance",
    }
    native = {
        "findings": [finding],
        "sources": deepcopy(captured["files"]),
        "candidate_sha256": captured["candidate_sha256"],
        "source_current": True,
        "verification": "INCOMPLETE",
        "languages": [{"language": "typescript"}],
    }
    if defect == "stale":
        (tmp_path / "app.ts").write_text("// changed\n")
    elif defect == "conflict":
        native["sources"].append({"path": "app.py", "sha256": "c" * 64})
    elif defect == "duplicate":
        native["findings"].append(deepcopy(finding))
    elif defect == "unbound":
        native["sources"] = [
            row for row in native["sources"] if row["path"] != "app.ts"
        ]
    elif defect == "not_current":
        native["source_current"] = False
    elif defect == "other_lane":
        native["findings"].append({**finding, "lane_id": "static-two"})
    result, error = adoption._mixed_security_report(tmp_path, python, native)
    assert python == original
    assert result["schema"] == "factory.mixed-security-audit.v1"
    assert result["python_ast_security"] == original
    assert result["policy_scope"] == "python_ast_security"
    assert result["audit_sha256"] == adoption._digest(
        {key: value for key, value in result.items() if key != "audit_sha256"}
    )
    assert result["policy_scopes"]["native_static"]["admitted_rows"] is None
    if defect not in {None, "other_lane"}:
        assert error.startswith("E_NATIVE_PROJECTION:")
        assert result["state"] == "INVALID"
        assert result["findings"] == original["findings"]
        assert result["finding_conservation"]["state"] == "FAILED"
    else:
        assert error is None
        assert result["state"] == "INCOMPLETE"
        assert result["findings"] == [*original["findings"], *native["findings"]]
        assert result["finding_counts"] == {
            **original.get("finding_counts", {}),
            "NATIVE_RULE": len(native["findings"]),
        }
        assert result["sources"] == [
            {"path": path, "sha256": value} for path, value in sorted(bindings.items())
        ]
        assert result["finding_conservation"]["state"] == "UNASSESSED"
        assert result["finding_conservation"]["expected_raw_rows"] == len(
            native["findings"]
        ) + int(python_present)
        assert result["finding_conservation"]["native_raw_rows"] == len(
            native["findings"]
        )
        assert result["python_finding_conservation"] == original.get(
            "finding_conservation", {}
        )


@pytest.mark.parametrize("python_state", ["COMPLETE", "INVALID", "BLOCKED"])
@pytest.mark.parametrize("regressions", [False, True])
def test_mixed_parent_keeps_python_coverage_and_fail_closed_controls(
    tmp_path, python_state, regressions
):
    from factoryline import adoption
    from copy import deepcopy

    python = {
        "state": python_state,
        "findings": [],
        "audit_coverage": {"limit": 2000, "files_attempted": 3},
        "regressions": [{"code": "PYTHON_REGRESSION"}] if regressions else [],
        "agent_actions": [{"id": "existing-python-action"}],
    }
    original = deepcopy(python)
    mixed, error = adoption._mixed_security_report(tmp_path, python, {})
    assert error is None
    assert mixed["python_ast_security"] == original
    assert mixed["audit_coverage"]["python_ast_security"] == original["audit_coverage"]
    expected = "BLOCKED" if regressions or python_state != "COMPLETE" else "INCOMPLETE"
    assert adoption._repo_scan_state({"state": "PASS"}, mixed, True, {}) == (
        expected,
        expected,
    )
    assert adoption._repo_scan_state(None, mixed, True, {}) == (expected, expected)


@pytest.mark.parametrize("size", [10_000_001, 16 * 1024 * 1024, 16 * 1024 * 1024 + 1])
def test_mixed_source_binding_uses_native_source_byte_budget(tmp_path, size):
    from factoryline import adoption
    from factoryline.deep_audit_io import inventory_candidate, SOURCE_LIMIT
    import subprocess

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "large.ts").write_bytes(b"x" * size)
    inventory = inventory_candidate(tmp_path)
    python = adoption._scan_static_security(tmp_path, {"file_types": {}})
    native = {
        "sources": inventory["files"],
        "candidate_sha256": inventory["candidate_sha256"],
        "source_current": not inventory["gaps"],
        "findings": [],
    }
    result, error = adoption._mixed_security_report(tmp_path, python, native)
    if size <= SOURCE_LIMIT:
        assert error is None
        assert result["state"] == "INCOMPLETE"
        assert result["sources"][0]["sha256"] == inventory["files"][0]["sha256"]
    else:
        assert error.startswith("E_NATIVE_PROJECTION:")
        assert result["state"] == "INVALID"


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        7,
        "bad",
        {"findings": None},
        {"findings": "bad"},
        {"findings": {}},
        {"findings": [None]},
        {"findings": ["bad"]},
        {"languages": None},
        {"languages": {}},
        {"languages": "bad"},
        {"languages": [None]},
        {"languages": [{"language": []}]},
    ],
)
@pytest.mark.parametrize("python_state", ["BLOCKED", "INVALID"])
@pytest.mark.parametrize("mixed", [False, True])
def test_invalid_native_projection_keeps_python_diagnostics(
    tmp_path, monkeypatch, payload, python_state, mixed
):
    from factoryline import adoption
    from copy import deepcopy

    python_result = {
        "state": python_state,
        "findings": [{"id": "python-finding"}],
        "message": "original Python failure",
        "audit_coverage": {"complete": False},
    }
    original = deepcopy(python_result)
    report = {
        "diagnostic": "deep evidence retained",
        "lanes": [
            {"measurement_id": "python_ast_security", "result": python_result},
            {"measurement_id": "non_python_security", "result": payload},
        ],
    }
    monkeypatch.setattr(
        adoption, "run_deep_repository_audit", lambda *args, **kwargs: report
    )
    result, deep, error = adoption._scan_security_and_deep_audit(
        tmp_path, {"file_types": {"python": 1, "typescript": int(mixed)}}, True, None
    )
    assert deep is report
    assert result["state"] == python_state
    assert result["findings"] == original["findings"]
    assert result["message"] == original["message"]
    assert python_result == original
    if mixed:
        assert error.startswith("E_NATIVE_PROJECTION:")
        assert result["languages"] == []
    else:
        assert error is None and result == original


@pytest.mark.parametrize(
    "arguments,expected_warning",
    [
        ("usedforsecurity=False", False),
        ('**{"usedforsecurity": False}', False),
        ('**{"usedforsecurity": True}', True),
        ("**options", True),
        ("usedforsecurity=False, **options", True),
        ('**{"usedforsecurity": False}, **{"usedforsecurity": False}', True),
        ("**{key: False}", True),
        ('**{"usedforsecurity": flag}', True),
        ('**{"usedforsecurity": False, **options}', True),
        ('**{"usedforsecurity": False, "usedforsecurity": True}', True),
    ],
)
@pytest.mark.parametrize("constructor", ["md5", "new"])
def test_md5_compatibility_keyword_expansion_is_definite(
    tmp_path, arguments, expected_warning, constructor
):
    prefix = "'md5', " if constructor == "new" else ""
    (tmp_path / "hashing.py").write_text(
        "import hashlib\n"
        "def checksum(payload, options, key, flag):\n"
        f"    return hashlib.{constructor}({prefix}payload, {arguments})\n",
        encoding="utf-8",
    )
    result = run_repo_scan(tmp_path)
    codes = [row["code"] for row in result["static_security"]["findings"]]
    assert ("SECURITY_WEAK_HASH" in codes) is expected_warning


@pytest.mark.parametrize(
    ("kwargs", "compatibility"),
    [
        ("", False),
        (", usedforsecurity=False", True),
        (", **{'usedforsecurity': False}", True),
        (", **options", False),
    ],
)
def test_configured_call_finding_respects_definite_compatibility_checksum(
    kwargs, compatibility
):
    import ast

    from factoryline.captured_security_audit import configured_call_finding
    from factoryline.semantic_credential_sensor import definite_compatibility_checksum

    call = ast.parse(f"hashlib.md5(value{kwargs})", mode="eval").body
    assert definite_compatibility_checksum(call) is compatibility
    finding = configured_call_finding(
        "hashlib.md5", "sample.py", call, {"hashlib": "hashlib"}
    )
    assert (finding is None) is compatibility


FIRST_PROOF_PRICING = """def free_shipping(subtotal):
    # Free shipping on orders of $50 or more.
    return subtotal >= 50


def discount(subtotal, member):
    if member and subtotal > 100:
        return 0.1
    return 0.0
"""


def _first_proof_repo(root: Path, test_body: str, conftest: str | None = None) -> Path:
    (root / "shop").mkdir(parents=True)
    (root / "shop" / "__init__.py").write_text("", encoding="utf-8")
    (root / "shop" / "pricing.py").write_text(FIRST_PROOF_PRICING, encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_pricing.py").write_text(test_body, encoding="utf-8")
    if conftest is not None:
        (root / "conftest.py").write_text(conftest, encoding="utf-8")
    return root


FIRST_PROOF_HOLLOW = """from shop.pricing import free_shipping


def test_free_shipping_returns_bool():
    assert isinstance(free_shipping(60), bool)
"""

FIRST_PROOF_STRONG = """from shop.pricing import free_shipping


def test_free_shipping_threshold():
    assert free_shipping(60) is True
    assert free_shipping(40) is False
"""


def test_candidate_pairs_test_with_repo_function(tmp_path):
    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_HOLLOW)
    [candidate] = find_first_proof_candidates(root)
    assert (
        candidate["nodeid"] == "tests/test_pricing.py::test_free_shipping_returns_bool"
    )
    assert (candidate["module_file"], candidate["function"]) == (
        "shop/pricing.py",
        "free_shipping",
    )
    assert (candidate["base"], candidate["nodeid_in_base"]) == (
        ".",
        "tests/test_pricing.py::test_free_shipping_returns_bool",
    )


@pytest.mark.parametrize(
    "expectation,marker",
    [
        ("isinstance(check('y'), int)", "HOLLOW_TEST_DETECTED"),
        ("check('y') == 0", "TEST_CAUGHT_BREAK"),
    ],
)
def test_only_a_line_the_test_executes_is_changed(tmp_path, expectation, marker):
    root = tmp_path / "repo"
    _first_proof_repo(root, FIRST_PROOF_HOLLOW)
    (root / "shop" / "pricing.py").write_text(
        "def check(text):\n    if text.startswith('x'):\n        return 1\n    return 0\n",
        encoding="utf-8",
    )
    (root / "tests" / "test_pricing.py").write_text(
        "from shop.pricing import check\n\n\ndef test_check_returns_int():\n"
        f"    assert {expectation}\n",
        encoding="utf-8",
    )
    activation = run_first_proof_on_repo(root, python=sys.executable)["activation"]
    assert activation["subject"]["mutation"] == {
        "line": 4,
        "original": "return 0",
        "broken": "return 1",
    }
    assert activation["marker"] == marker


def test_subproject_and_unittest_tests_are_found(tmp_path):
    root = tmp_path / "repo"
    (root / "worker" / "app").mkdir(parents=True)
    (root / "worker" / "app" / "__init__.py").write_text("", encoding="utf-8")
    (root / "worker" / "app" / "rules.py").write_text(
        "def allowed(age):\n    return age >= 18\n", encoding="utf-8"
    )
    (root / "worker" / "tests").mkdir()
    (root / "worker" / "tests" / "test_rules.py").write_text(
        "import unittest\nfrom app.rules import allowed\n\n\n"
        "class RulesCase(unittest.TestCase):\n"
        "    def test_adult(self):\n        self.assertIn(allowed(30), (True, False))\n",
        encoding="utf-8",
    )
    [candidate] = find_first_proof_candidates(root)
    assert candidate["base"] == "worker"
    assert candidate["nodeid_in_base"] == "tests/test_rules.py::RulesCase::test_adult"
    activation = run_first_proof_on_repo(root, python=sys.executable)["activation"]
    assert activation["marker"] == "HOLLOW_TEST_DETECTED"


def test_hollow_test_detected_without_touching_caller_files(tmp_path):
    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_HOLLOW)
    before = (root / "shop" / "pricing.py").read_bytes()
    result = run_first_proof_on_repo(root, python=sys.executable)
    activation = result["activation"]
    assert activation["marker"] == "HOLLOW_TEST_DETECTED"
    assert activation["demo"] is False
    assert activation["subject"]["mutation"] == {
        "line": 3,
        "original": "subtotal >= 50",
        "broken": "subtotal < 50",
    }
    assert [row["outcome"] for row in activation["tried"]] == ["hollow"]
    assert (root / "shop" / "pricing.py").read_bytes() == before
    run_dir = Path(result["activation_path"]).parent
    assert not (run_dir / "work").exists()
    card = json.loads(
        Path(result["proof_card"]["paths"]["json"]).read_text(encoding="utf-8")
    )
    assert card["hollow_test_detected"] is True
    assert card["headline"] == "The feature broke. The test still passed."
    assert "pricing" not in json.dumps(card)


def test_mutation_registry_canonical_scope_and_witness():
    from hashlib import sha256
    from factoryline.proof_delta_telemetry import (
        emit_mutations,
        verify_mutations,
        compare_mutations,
        sign_mutations,
        verify_mutation_witness,
    )

    trial = ["a" * 64, "b" * 64, "CAUGHT"]
    gap = ["c" * 64, "d" * 64, "SURVIVED"]
    raw = emit_mutations([gap, trial])
    pin = sha256(raw).hexdigest()
    assert pin == "2e411b9e8e4e0effb0cde2c7cd345f9883fd3fb313e55a5d8d02181566a637b7"
    assert json.loads(raw)["entries"] == [trial, gap]
    assert verify_mutations(raw, pin) == {"caught": 1, "total": 2}
    assert compare_mutations(
        raw, pin, emit_mutations([trial]), sha256(emit_mutations([trial])).hexdigest()
    ) == {
        "added": 0,
        "removed": 1,
        "regressed": 0,
        "repaired": 0,
        "retained": 1,
    }
    for rows in (
        [],
        [trial] * 2,
        [trial, [gap[0], trial[1], "SURVIVED"]],
        [[*trial[:2], True]],
        [trial[:2]],
        [trial] * 1001,
    ):
        with pytest.raises(ValueError):
            emit_mutations(rows)
    for invalid in (
        raw + b" ",
        raw.replace(b'"entries":', b'"entries":[],"entries":'),
        raw.replace(b"CAUGHT", b"SKIPPED"),
    ):
        with pytest.raises(ValueError):
            verify_mutations(invalid, sha256(invalid).hexdigest())
    with pytest.raises(ValueError):
        verify_mutations(raw, "f" * 64)
    ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    signer = ed.Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
    signature = sign_mutations(raw, pin, signer)
    assert signature.hex() == (
        "0bc4e87eb73c722937c557045f08deb9ce0d306db29fcf528493bac853888712"
        "1504883c2d3c69599e37290322a0334c3c21220a593e1c790ed6505b8e226c02"
    )
    key = signer.public_key().public_bytes_raw()
    assert verify_mutation_witness(raw, pin, key, signature)["caught"] == 1
    for wrong in (b"X" * 32, key[:-1]):
        with pytest.raises(ValueError):
            verify_mutation_witness(raw, pin, wrong, signature)


def test_mutation_registry_verifies_selected_first_proof_before_export(
    tmp_path, capsys
):
    from factoryline import compat_sha

    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_HOLLOW)
    run = run_first_proof_on_repo(root, python=sys.executable)
    activation = Path(run["activation_path"])
    args = [
        "proof-card",
        str(activation),
        "--root",
        str(root),
        "--mutation-badge",
        "--json",
    ]
    assert main(args) == 0
    data = json.loads(capsys.readouterr().out)
    folder = root / ".factory" / "share" / data["sha256"]
    from factoryline.adoption import export_first_proof_pairs
    from factoryline.live_activity import linked_first_proof
    from factoryline.proof_delta_telemetry import activation_binding
    from factoryline.receipt_index import export_mutations

    _, record, proof = linked_first_proof(activation.parent)
    assert activation_binding(record) == (proof["receipt_sha256"], proof["marker"])
    assert export_first_proof_pairs(root, [activation], folder.parent) == data
    with pytest.raises(ValueError, match="Select 1 to 1000"):
        export_mutations(root, [], folder.parent, read_pair=None)
    assert data["total"] == 1 and data["caught"] == 0 and "learning" not in data
    assert "0/1" in (folder / "badge.svg").read_text(encoding="utf-8")
    assert data["sha256"] in (folder / "index.html").read_text(encoding="utf-8")
    assert "pricing" not in (folder / "receipt.json").read_text()
    assert main([*args, "--learn-locally"]) == 0
    assert (
        json.loads(capsys.readouterr().out)["learning"]["triagePriority"]
        == "comparison"
    )
    assert main([*args, "--include-activation", str(activation)]) == 2
    assert main([*args, "--local-details"]) == 2
    assert main([*args, "--include-activation", "../outside"]) == 2
    act = json.loads(activation.read_bytes())
    act.pop("receipt_sha256")
    for change in (
        {"demo": True},
        {"marker": "TEST_CAUGHT_BREAK"},
        {"tried": []},
        {"subject": {}},
        {"proof_card_sha256": "e" * 64},
    ):
        body = {**act, **change}
        activation.write_text(json.dumps({**body, "receipt_sha256": compat_sha(body)}))
        assert main(args) == 2
    activation.write_text(json.dumps(run["activation"]))
    (folder / "badge.svg").write_text("forged")
    assert main(args) == 2
    assert (folder / "badge.svg").read_text() == "forged"


@pytest.mark.parametrize(
    "expectation, marker",
    [("> 0", "HOLLOW_TEST_DETECTED"), ("== 15", "TEST_CAUGHT_BREAK")],
)
def test_first_proof_checkout_exercises_shipping_rule(tmp_path, expectation, marker):
    root = _first_proof_repo(
        tmp_path / "repo",
        "from shop.pricing import total\n"
        f"def test_checkout_works():\n    assert total(10, 1) {expectation}\n",
    )
    source = root / "shop/pricing.py"
    source.write_text(
        FIRST_PROOF_PRICING + "\ndef total(price, qty):\n    subtotal = price * qty\n"
        "    return subtotal + (0 if free_shipping(subtotal) else 5)\n",
        encoding="utf-8",
    )
    original = source.read_bytes()
    result = run_first_proof_on_repo(root, python=sys.executable)["activation"]
    assert result["marker"] == marker
    assert result["subject"]["function"].endswith(":free_shipping")
    assert result["subject"]["mutation"]["original"] == "subtotal >= 50"
    assert source.read_bytes() == original


def test_first_proof_strong_checkout_cannot_hide_a_second_weak_test(tmp_path):
    root = _first_proof_repo(
        tmp_path / "repo",
        "from shop.pricing import total\n"
        "def test_threshold():\n    assert total(50, 1) == 50\n",
    )
    (root / "tests/test_weak.py").write_text(
        "from shop.pricing import total\n"
        "def test_checkout_works():\n    assert total(10, 1) > 0\n",
        encoding="utf-8",
    )
    (root / "shop/pricing.py").write_text(
        FIRST_PROOF_PRICING + "\ndef total(price, qty):\n    subtotal = price * qty\n"
        "    return subtotal + (0 if free_shipping(subtotal) else 5)\n",
        encoding="utf-8",
    )
    result = run_first_proof_on_repo(root, python=sys.executable)["activation"]
    assert result["marker"] == "HOLLOW_TEST_DETECTED"
    assert result["subject"]["test"] == "tests/test_weak.py::test_checkout_works"
    assert [row["outcome"] for row in result["tried"]] == ["caught", "hollow"]


def test_first_proof_says_when_the_tests_ran_out_of_time():
    """A slow computer is not a failing test, so never send people to fix one."""
    from factoryline import adoption

    tried = [{"outcome": "timed_out"}, {"outcome": "test_failed_on_your_code"}]
    message = str(adoption._first_proof_not_runnable(tried, "python"))
    assert "1 of 2" in message and "ran out of time" in message
    assert str(adoption.FIRST_PROOF_RUN_TIMEOUT_SECONDS) in message
    assert "fix them first" not in message
    # The user's own test passed here. Only the copy broken on purpose never ended.
    tried = [{"outcome": "inconclusive_mutation_timeout"}]
    message = str(adoption._first_proof_not_runnable(tried, "python"))
    assert (
        "copy broken on purpose never finished" in message
        and "Close other" not in message
    )


@pytest.mark.parametrize(
    "marker, outcome",
    [
        ("E2E_POSITIVE_TIMEOUT", "timed_out"),
        ("E2E_NEGATIVE_TIMEOUT", "inconclusive_mutation_timeout"),
        ("E2E_POSITIVE_FAILED", "test_failed_on_your_code"),
    ],
)
def test_first_proof_pair_names_which_copy_ran_out_of_time(
    tmp_path, monkeypatch, marker, outcome
):
    from factoryline import adoption

    monkeypatch.setattr(adoption, "_first_proof_argv", lambda *_a: ["python"])
    monkeypatch.setattr(
        adoption, "verify_e2e_proof", lambda *_a, **_k: {"marker": marker}
    )
    setup = {"run_id": "run", "original": tmp_path, "broken": tmp_path}
    result, _ = adoption._first_proof_pair(tmp_path, tmp_path, setup, 0, {})
    assert result == {"outcome": outcome}


def test_first_proof_repeats_preserve_distinct_functions_and_limit(tmp_path):
    from factoryline import adoption

    root = _first_proof_repo(
        tmp_path / "repo",
        "from shop.pricing import free_shipping, discount\n"
        + "".join(
            f"def test_shipping_{i}():\n    assert free_shipping(60) and free_shipping(61)\n"
            for i in range(adoption.FIRST_PROOF_MAX_CANDIDATES + 2)
        )
        + "def test_both():\n    assert free_shipping(60) and discount(70, True)\n",
    )
    candidates = find_first_proof_candidates(root)
    assert len(candidates) == adoption.FIRST_PROOF_MAX_CANDIDATES
    assert len({row["nodeid"] for row in candidates}) == len(candidates)
    assert {row["function"] for row in candidates[:2]} == {"free_shipping", "discount"}
    assert candidates == find_first_proof_candidates(root)


@pytest.mark.parametrize("internal_assertion", [False, True])
def test_first_proof_runtime_error_is_not_an_assertion(tmp_path, internal_assertion):
    root = _first_proof_repo(
        tmp_path / "repo",
        "from shop.pricing import free_shipping\n"
        "def test_shipping():\n"
        "    assert {True: 1}[free_shipping(50)] == 1\n",
    )
    if internal_assertion:
        (root / "shop/pricing.py").write_text(
            "def free_shipping(subtotal):\n    assert subtotal >= 50\n    return True\n"
        )
    with pytest.raises(AdoptionError, match="without a failed test assertion"):
        run_first_proof_on_repo(root, python=sys.executable)


def test_first_proof_limits_smoke_sites_before_semantic_sites():
    import ast

    from factoryline.e2e_proof import FIRST_PROOF_MAX_SITES, first_proof_mutation_sites

    source = "def adjust(a,b):\n" + "".join(
        f"    if flag{i}: return a + b\n" for i in range(FIRST_PROOF_MAX_SITES)
    )
    sites = first_proof_mutation_sites(ast.parse(source).body[0], source)
    assert len(sites) == FIRST_PROOF_MAX_SITES
    assert {site["kind"] for site in sites} == {3}


def test_strong_test_reports_caught(tmp_path):
    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_STRONG)
    result = run_first_proof_on_repo(root, python=sys.executable)
    assert result["activation"]["marker"] == "TEST_CAUGHT_BREAK"
    assert result["proof"]["marker"] == "E2E_PROOF_PASS"


def test_import_from_outside_the_copy_is_never_reported_hollow(tmp_path):
    root = tmp_path / "repo"
    conftest = f"import sys\nsys.path.insert(0, {str(root)!r})\n"
    _first_proof_repo(root, FIRST_PROOF_HOLLOW, conftest=conftest)
    with pytest.raises(AdoptionError) as info:
        run_first_proof_on_repo(root, python=sys.executable)
    assert info.value.code == "E_FIRST_PROOF_NOT_RUNNABLE"
    assert "installed copy" in str(info.value)


def test_no_candidate_is_a_specific_error(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("print('hi')\n", encoding="utf-8")
    with pytest.raises(AdoptionError) as info:
        run_first_proof_on_repo(root, python=sys.executable)
    assert info.value.code == "E_FIRST_PROOF_NO_CANDIDATE"


def test_cli_mine_text_and_sample_fallback(tmp_path, capsys):
    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_HOLLOW)
    assert (
        main(["first-proof", "--mine", "--root", str(root), "--python", sys.executable])
        == 1
    )
    out = capsys.readouterr().out
    assert "Your files are not changed." in out
    assert "subtotal >= 50  ->  subtotal < 50" in out
    assert "still passes when it is changed" in out

    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["first-proof", "--mine", "--root", str(empty)]) == 2
    out = capsys.readouterr().out
    assert "E_FIRST_PROOF_NO_CANDIDATE" in out
    assert "Showing the built-in sample instead" in out
    assert "BUILT-IN SAMPLE, not your code" in out
    assert "Looked at 0 pytest tests in 0 Python test files." in out
    assert "A test qualifies when it calls a function defined in this repository" in out
    assert "Try it on one of your own tests: factory first-proof --mine" in out


def test_first_proof_uses_one_snapshot_and_only_executed_sites(tmp_path, monkeypatch):
    from factoryline import adoption

    target = tmp_path / "pricing.py"
    source = "def eligible(total):\n    if total >= 50:\n        return True\n    return False\n"
    target.write_text(source, encoding="utf-8")
    original = Path.read_text
    reads = []

    def read_once(path, **kwargs):
        if path == target:
            reads.append(path)
            assert len(reads) == 1
        return original(path, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_once)
    candidate = dict(module_file=target.name, function="eligible", changed_lines=[4])
    chosen = adoption._first_proof_choose_site({"original": tmp_path}, candidate, {3})
    assert reads == [target]
    assert chosen and chosen[-1] == 3
    assert "return False" in chosen[2] and "return True" not in chosen[2]


def test_cli_mine_failed_baseline_exits_2_without_the_sample(tmp_path, capsys):
    """A sample result after 'test my tests' would read as a verdict on your code."""
    broken_baseline = FIRST_PROOF_STRONG.replace("is True", "is False")
    root = _first_proof_repo(tmp_path / "repo", broken_baseline)
    assert (
        main(["first-proof", "--mine", "--root", str(root), "--python", sys.executable])
        == 2
    )
    out = capsys.readouterr().out
    assert "E_FIRST_PROOF_NOT_RUNNABLE" in out
    assert "BUILT-IN SAMPLE" not in out


def test_cli_mine_json_error_exits_2(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["first-proof", "--mine", "--root", str(empty), "--json"]) == 2
    error = json.loads(capsys.readouterr().err)
    assert error["code"] == "E_FIRST_PROOF_NO_CANDIDATE"


@pytest.fixture
def ide_health(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from factoryline import cli_agent, runtime_audit_policy as policy

    root = tmp_path / "repo"
    root.mkdir()
    state = SimpleNamespace(root=root, now=1_700_000_000, calls=0, ok=True)
    monkeypatch.setattr(
        policy, "time", SimpleNamespace(time_ns=lambda: state.now * 10**9)
    )
    monkeypatch.setattr(policy.probes, "user_cache_path", lambda: tmp_path / "cache")
    monkeypatch.setattr(cli_agent, "_ide_coordination", lambda root: ())
    monkeypatch.delenv("FACTORY_DOCTOR_AUTO_REPAIR", raising=False)
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)

    def doctor(root, host):
        state.calls += 1
        return dict(ok=state.ok, url="http://127.0.0.1:9/activity", detail="locked")

    monkeypatch.setattr(cli_agent, "_run_cf_doctor", doctor)
    state.check = lambda: cli_agent._ensure_doctor(root, "codex")
    return state


def test_ide_hook_recovers_live_once_after_wake(ide_health, monkeypatch):
    from factoryline import cli_studio, live_activity

    state = ide_health
    directory = live_activity.live_directory(state.root, create=True)
    live_activity.publish_viewer(directory, 9)
    identity = live_activity.activity_identity(state.root)
    probes = []

    def available(port, expected):
        assert (port, expected) == (9, identity)
        probes.append(state.now)
        return state.calls == 2

    monkeypatch.setattr(cli_studio, "_viewer_matches", available)
    assert state.check()[1]["ok"]
    assert state.check()[0] and not probes
    state.now += 31
    cached, result = state.check()
    assert not cached and result["ok"] and state.calls == 2
    assert len(probes) == 2
    state.now += 31
    assert state.check()[0] and state.check()[0]
    assert len(probes) == 3 and state.calls == 2
    state.now += 269
    assert not state.check()[0] and state.calls == 3


def test_ide_hook_unverified_reconnect_never_passes(ide_health, monkeypatch):
    from factoryline import cli_studio

    state = ide_health
    assert state.check()[1]["ok"]
    state.now += 31
    with monkeypatch.context() as paused:
        paused.setenv("FACTORY_DOCTOR_AUTO_REPAIR", "off")
        paused.setattr(cli_studio, "_activity_url", lambda *_: pytest.fail("paused"))
        assert state.check()[0] and state.calls == 1
    for _ in range(8):
        cached, result = state.check()
        assert not cached and not result["ok"]
    assert state.calls <= 3


def test_ide_hook_failed_build_retries_are_bounded(ide_health):
    state = ide_health
    state.ok = False
    for _ in range(20):
        cached, result = state.check()
        assert not cached and not result["ok"]
    assert state.calls == 2 and "retry" in result["detail"].lower()
    state.ok = True
    state.now += 31
    assert state.check()[1]["ok"] and state.calls == 3
    assert state.check()[0] and state.calls == 3


def test_ide_hook_overlapping_edits_share_one_doctor(ide_health, monkeypatch):
    from factoryline import cli_agent

    state = ide_health
    doctor = cli_agent._run_cf_doctor

    def during_check(*args):
        monkeypatch.setattr(cli_agent, "_run_cf_doctor", doctor)
        cached, result = state.check()
        assert not cached and not result["ok"] and "progress" in result["detail"]
        return doctor(*args)

    monkeypatch.setattr(cli_agent, "_run_cf_doctor", during_check)
    assert state.check()[1]["ok"] and state.calls == 1
    assert state.check()[0] and state.calls == 1


@pytest.mark.parametrize("code", [0, 2, 3])
def test_doctor_preflight_preserves_json_error(tmp_path, capsys, monkeypatch, code):
    from factoryline import runtime_audit_policy as policy

    status = {0: "ok", 2: "fail", 3: "transient"}[code]
    report = dict(
        checks=[dict(status=status, summary='Check "storage"')],
        repairs=[dict(action="restore_meter", verified=True)] if not code else [],
    )
    monkeypatch.setattr(
        policy,
        "preflight_doctor_trigger",
        lambda *a, **kw: dict(exit_code=code, report=report),
    )
    args = ["first-proof", "--mine", "--root", str(tmp_path)]
    assert main([*args, "--json"]) == (code or 2)
    output = capsys.readouterr()
    assert not output.out
    error = json.loads(output.err)
    if code:
        assert error["code"] == "E_DOCTOR_PREFLIGHT"
        assert 'Check "storage"' in error["message"]
        assert not (tmp_path / ".factory").exists()
    else:
        assert error["code"] == "E_FIRST_PROOF_NO_CANDIDATE"
        assert main(args) == 2
        assert "Doctor restore_meter verified=True" in capsys.readouterr().err


class _Tty:
    def isatty(self):
        return True


def _entry(root, answer="", environ=None):
    from factoryline.cli_first_lap import run_entry

    return run_entry(
        root,
        stdin=_Tty(),
        stdout=_Tty(),
        environ={} if environ is None else environ,
        ask=lambda _prompt: answer,
    )


def test_entry_runs_the_proof_on_your_tests_after_one_keypress(
    tmp_path, capsys, monkeypatch
):
    from factoryline import adoption

    trace = adoption._first_proof_trace
    old_interpreter = str(tmp_path / "older-factory-python")

    def trace_with_stale_path(workspace, destination, setup, index, candidate):
        if setup["python"] == old_interpreter:
            return "pytest_missing", set()
        return trace(workspace, destination, setup, index, candidate)

    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setattr(adoption, "_first_proof_path_python", lambda: old_interpreter)
    monkeypatch.setattr(adoption, "_first_proof_trace", trace_with_stale_path)
    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_HOLLOW)
    assert _entry(root) == 1
    out = capsys.readouterr().out
    assert "Found 1 test in 1 file that calls your own functions." in out
    assert "still passes when it is changed" in out
    assert "Fix it:     in tests/test_pricing.py::" in out
    assert "Re-check:   factory first-proof --test tests/test_pricing.py::" in out
    assert (root / ".factory").is_dir()
    with pytest.raises(adoption.AdoptionError, match="pytest is not installed"):
        adoption.run_first_proof_on_repo(root, python=old_interpreter)


def test_entry_declined_changes_nothing(tmp_path, capsys):
    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_HOLLOW)
    assert _entry(root, answer="n") == 0
    assert "factory first-proof --mine" in capsys.readouterr().out
    assert not (root / ".factory").exists()


def test_first_proof_copy_skips_an_out_dir_inside_the_repository(tmp_path):
    from factoryline import adoption

    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    destination = tmp_path / "proofout"
    (destination / "first_proof_runner.py").parent.mkdir(parents=True)
    (destination / "first_proof_runner.py").write_text("", encoding="utf-8")
    setup = {
        "original": destination / "work" / "original",
        "broken": destination / "work" / "broken",
    }
    assert adoption._first_proof_copy_whole(tmp_path, setup) == {adoption.WHOLE_REPO}
    assert (setup["original"] / "pkg" / "mod.py").is_file()
    assert not (setup["original"] / "proofout").exists()
    assert not (setup["broken"] / "proofout").exists()


def test_first_proof_treats_distinct_venv_launchers_as_distinct(tmp_path):
    from factoryline.adoption import _first_proof_can_retry

    launcher = tmp_path / "python"
    try:
        launcher.symlink_to(sys.executable)
    except OSError:
        pytest.skip("Creating a Python launcher symlink is unavailable on this host")
    missing_pytest = [{"outcome": "pytest_missing"}]
    assert _first_proof_can_retry(str(launcher), missing_pytest)
    assert not _first_proof_can_retry(sys.executable, missing_pytest)


def test_entry_steps_aside_for_ci_and_pipes(tmp_path):
    from factoryline.cli_first_lap import run_entry

    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_HOLLOW)
    assert _entry(root, environ={"CI": "true"}) is None
    assert (
        run_entry(root, environ={}) is None
    )  # pytest's captured streams are not a TTY
    (root / ".factory").mkdir()
    assert _entry(root, environ={"CI": "true"}) is None


def test_returning_user_sees_the_last_test_check_in_plain_words(tmp_path, capsys):
    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_HOLLOW)
    (root / ".factory").mkdir()
    assert _entry(root) == 0
    out = capsys.readouterr().out
    assert "Your tests have not been checked here yet." in out
    assert "Check my tests     factory first-proof --mine" in out
    run_first_proof_on_repo(root, python=sys.executable)
    assert _entry(root) == 0
    out = capsys.readouterr().out
    assert "0 of 1 caught a deliberately broken line." in out
    assert "MISSED  tests/test_pricing.py::" in out
    assert "line 3, is changed." in out
    assert "Re-check a fix     factory first-proof --mine" in out
    for jargon in ("bricks", "passports", "NOT_REQUESTED", "--json"):
        assert jargon not in out


def _feature_branch_repo(tmp_path):
    root = _since_repo(tmp_path)
    _git(root, "branch", "-M", "main")
    _git(root, "switch", "-qc", "feature")
    pricing = root / "shop" / "pricing.py"
    pricing.write_text(
        pricing.read_text(encoding="utf-8").replace("> 100", ">= 100"), encoding="utf-8"
    )
    _git(root, "commit", "-qam", "change discount")
    return root


def _clean_scan(findings=()):
    return {
        "state": "FINDINGS" if findings else "CLEAN",
        "candidate_freshness": "CURRENT_SOURCE_HASHES_VERIFIED",
        "incomplete": False,
        "finding_count": len(findings),
        "findings": list(findings),
    }


def test_daily_view_checks_changed_code_before_anything_else(tmp_path, monkeypatch):
    from factoryline import cli_first_lap

    monkeypatch.setattr(cli_first_lap, "_daily_scan_status", lambda root: _clean_scan())
    root = _feature_branch_repo(tmp_path)
    view = cli_first_lap.daily_view(root)
    assert view["schema"] == "factory.daily-view.v1"
    assert view["changed"] == {
        "base": "main",
        "compared": True,
        "count": 1,
        "paths": ["shop/pricing.py"],
        "uncheckable": 0,
    }
    assert view["tests"]["freshness"] == "NOT_CHECKED"
    assert view["next"]["id"] == "check_changed_tests"
    assert view["next"]["command"] == "factory first-proof --since main"
    assert "1 changed file" in view["next"]["why"]
    assert view["authority"] == {"execution": False, "approval": False, "repair": False}


def test_daily_view_puts_a_test_that_missed_a_break_first(tmp_path, monkeypatch):
    from factoryline import cli_first_lap

    monkeypatch.setattr(cli_first_lap, "_daily_scan_status", lambda root: _clean_scan())
    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_HOLLOW)
    run_first_proof_on_repo(root, python=sys.executable)
    view = cli_first_lap.daily_view(root)
    assert view["changed"]["compared"] is False
    assert view["tests"]["caught"] == 0 and view["tests"]["ran"] == 1
    assert view["next"]["id"] == "fix_missed_break"
    assert view["next"]["command"].startswith(
        "factory first-proof --test tests/test_pricing.py::"
    )
    assert (
        "Changes were not compared: this folder is not a git repository."
        in view["gaps"]
    )


def test_daily_view_flags_edits_made_after_the_last_test_check(tmp_path, monkeypatch):
    import os
    import time

    from factoryline import cli_first_lap

    monkeypatch.setattr(cli_first_lap, "_daily_scan_status", lambda root: _clean_scan())
    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_STRONG)
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    _git(root, "branch", "-M", "main")
    run_first_proof_on_repo(root, python=sys.executable)
    assert cli_first_lap.daily_view(root)["next"]["id"] == "nothing_needed"
    pricing = root / "shop" / "pricing.py"
    pricing.write_text(pricing.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    later = time.time() + 3600
    os.utime(pricing, (later, later))
    view = cli_first_lap.daily_view(root)
    assert view["changed"]["paths"] == ["shop/pricing.py"]
    assert view["tests"]["freshness"] == "CHANGED_SINCE_CHECK"
    assert view["next"]["id"] == "check_changed_tests"
    assert "Files changed after your last test check." in view["gaps"]


def test_daily_view_ranks_scan_findings_in_changed_files(tmp_path, monkeypatch):
    from factoryline import cli_first_lap

    findings = [
        {"path": "other.py", "line": 2, "severity": "HIGH", "message": "elsewhere"},
        {"path": "shop/pricing.py", "line": 6, "severity": "MEDIUM", "message": "m"},
        {"path": "shop/pricing.py", "line": 2, "severity": "critical", "message": "c"},
    ]
    monkeypatch.setattr(
        cli_first_lap, "_daily_scan_status", lambda root: _clean_scan(findings)
    )
    view = cli_first_lap.daily_view(_feature_branch_repo(tmp_path))
    assert view["scan"]["by_severity"] == {"critical": 1, "high": 1, "medium": 1}
    assert [row["line"] for row in view["scan"]["in_changed"]] == [2, 6]
    assert view["next"]["id"] == "review_changed_findings"
    assert view["next"]["command"] == "factory scan --root ."
    assert "2 scan findings" in view["next"]["why"]


def test_daily_view_keeps_missing_and_stale_scans_visible(tmp_path, monkeypatch):
    from factoryline import cli_first_lap

    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_STRONG)
    run_first_proof_on_repo(root, python=sys.executable)
    for status, gap in (
        ({"state": "NOT_RUN", "incomplete": False}, "Your code has not been scanned."),
        (
            {**_clean_scan(), "candidate_freshness": "SOURCE_CHANGED"},
            "Your last scan is out of date.",
        ),
        ({**_clean_scan(), "incomplete": True}, "Your last scan did not finish."),
    ):
        monkeypatch.setattr(
            cli_first_lap, "_daily_scan_status", lambda root, status=status: status
        )
        view = cli_first_lap.daily_view(root)
        assert gap in view["gaps"]
        assert view["next"]["id"] == "scan_code"

    def unreadable(root):
        raise ValueError("broken receipt")

    monkeypatch.setattr(cli_first_lap, "_daily_scan_status", unreadable)
    view = cli_first_lap.daily_view(root)
    assert view["scan"]["state"] == "UNREADABLE"
    assert view["next"]["id"] == "scan_code"


def test_returning_screen_shows_the_daily_view_without_jargon(
    tmp_path, capsys, monkeypatch
):
    from factoryline import cli_first_lap

    monkeypatch.setattr(cli_first_lap, "_daily_scan_status", lambda root: _clean_scan())
    root = _feature_branch_repo(tmp_path)
    (root / ".factory").mkdir()
    assert _entry(root) == 0
    out = capsys.readouterr().out
    assert "Changed    1 file since main" in out
    assert "shop/pricing.py" in out
    assert "Check the tests for what you changed" in out
    assert "factory first-proof --since main" in out
    for jargon in ("bricks", "NOT_CHECKED", "CHANGED_SINCE_CHECK", "--json", "None"):
        assert jargon not in out


def test_home_json_includes_the_daily_view(tmp_path, monkeypatch, capsys):
    from factoryline import cli_first_lap

    monkeypatch.setattr(cli_first_lap, "_daily_scan_status", lambda root: _clean_scan())
    root = _feature_branch_repo(tmp_path)
    main(["home", "--root", str(root), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["today"]["next"]["id"] == "check_changed_tests"


def test_entry_without_tests_shows_the_sample(tmp_path, capsys):
    root = tmp_path / "empty"
    root.mkdir()
    assert _entry(root) == 1
    out = capsys.readouterr().out
    assert "MISSED (built-in sample)" in out
    assert "No pytest test here calls a function defined in this folder." in out
    assert "The feature broke. The test still passed." in out


def test_large_monorepo_copies_only_the_test_project(tmp_path, monkeypatch):
    from factoryline import adoption

    root = tmp_path / "repo"
    (root / "worker" / "app").mkdir(parents=True)
    (root / "worker" / "app" / "__init__.py").write_text("", encoding="utf-8")
    (root / "worker" / "app" / "rules.py").write_text(
        "def allowed(age):\n    return age >= 18\n", encoding="utf-8"
    )
    (root / "worker" / "tests").mkdir()
    (root / "worker" / "tests" / "test_rules.py").write_text(
        "from app.rules import allowed\n\n\n"
        "def test_adult():\n    assert allowed(30) is True\n",
        encoding="utf-8",
    )
    (root / "media").mkdir()
    (root / "media" / "big.bin").write_bytes(b"x" * 4096)
    monkeypatch.setattr(adoption, "FIRST_PROOF_MAX_COPY_BYTES", 2048)
    activation = run_first_proof_on_repo(root, python=sys.executable)["activation"]
    assert activation["marker"] != "HOLLOW_TEST_DETECTED"
    assert [row["outcome"] for row in activation["tried"]] == ["caught"]


def test_a_test_that_cannot_be_collected_is_not_called_a_failure():
    from factoryline.adoption import _first_proof_trace_outcome

    facts = {"timed_out": False, "exit_code": 0}
    marker = {"loaded": False, "exit": 4, "lines": []}
    assert _first_proof_trace_outcome(facts, marker) == "could_not_load_test"
    marker = {"loaded": True, "exit": 1, "lines": [3]}
    assert _first_proof_trace_outcome(facts, marker) == "test_failed_on_your_code"


def _git(root, *args):
    import subprocess

    subprocess.run(
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


def _since_repo(tmp_path):
    root = tmp_path / "repo"
    (root / "shop").mkdir(parents=True)
    (root / "shop" / "__init__.py").write_text("", encoding="utf-8")
    (root / "shop" / "pricing.py").write_text(
        "def free_shipping(subtotal):\n    return subtotal >= 50\n\n\n"
        "def discount(subtotal):\n    return subtotal > 100\n",
        encoding="utf-8",
    )
    (root / "tests").mkdir()
    (root / "tests" / "test_pricing.py").write_text(
        "from shop.pricing import discount, free_shipping\n\n\n"
        "def test_shipping():\n    assert free_shipping(60) is True\n\n\n"
        "def test_discount():\n    assert isinstance(discount(150), bool)\n",
        encoding="utf-8",
    )
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


def test_parse_diff_keeps_new_side_lines_only():
    from factoryline.adoption import _first_proof_parse_diff

    diff = (
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
        "@@ -3,0 +4,2 @@\n+x\n+y\n@@ -9 +11 @@\n-a\n+b\n"
        "diff --git a/gone.py b/gone.py\n--- a/gone.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-z\n"
    )
    assert _first_proof_parse_diff(diff) == {"a.py": {4, 5, 11}}


def test_parse_diff_handles_git_quoted_paths_and_added_header_like_lines():
    from factoryline.adoption import _first_proof_parse_diff

    diff = (
        'diff --git a/x b/x\n--- a/x\n+++ "b/caf\\303\\251\\tfile.py"\n'
        "@@ -1 +2 @@\n-old\n+++ b/not-a-header.py\n"
        "@@ -4 +5 @@\n-old\n+new\n"
    )
    assert _first_proof_parse_diff(diff) == {"caf\u00e9\tfile.py": {2, 5}}


def test_first_proof_runner_never_caches_same_size_mutants(tmp_path):
    """Run two same-size edits with exactly the same timestamp through the real runner."""
    import os
    import sys
    import subprocess
    from factoryline.adoption import FIRST_PROOF_RUNNER

    runner = tmp_path / "runner.py"
    runner.write_text(FIRST_PROOF_RUNNER, encoding="utf8")
    (tmp_path / "test_subject.py").write_text(
        "from subject import ok\ndef test_value(): assert ok == 1\n", encoding="utf8"
    )
    target = tmp_path / "subject.py"
    env = dict(os.environ, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    for value in (1, 0):
        target.write_text(f"ok = {value}\n", encoding="utf8")
        os.utime(target, (1710000000, 1710000000))
        run = subprocess.run(
            [
                sys.executable,
                str(runner),
                str(tmp_path),
                ".",
                "test_subject.py::test_value",
                "subject.py",
                str(tmp_path / "marker.json"),
                "pair",
            ],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            timeout=30,
        )
        assert run.returncode == 1 - value, run.stdout
        assert not list(tmp_path.glob("__pycache__/subject.*.pyc"))


@pytest.mark.parametrize("first", ["other", "unchanged"])
def test_since_earlier_call_cannot_hide_changed_function(tmp_path, monkeypatch, first):
    import factoryline.adoption as adoption

    monkeypatch.setenv(FIRST_PROOF_CACHE_ENV, str(tmp_path / ".cache"))
    (tmp_path / "other.py").write_text("def unrelated(x): return x > 4\n")
    (tmp_path / "subject.py").write_text(
        "def same(x): return x > 0\ndef changed(x): return x >= 3\n"
    )
    setup = "unrelated" if first == "other" else "v.same"
    (tmp_path / "test_subject.py").write_text(
        "from other import unrelated\nimport subject as v\n"
        f"def test_both():\n    assert {setup}(5)\n    assert v.changed(3)\n"
    )
    visited = []
    original = adoption._first_proof_function

    def count(path, name, cache):
        visited.append((path.name, name))
        return original(path, name, cache)

    monkeypatch.setattr(adoption, "_first_proof_function", count)
    found = adoption._first_proof_candidates_for_lines(tmp_path, {"subject.py": {2}})
    assert [(c["function"], c["changed_lines"]) for c in found] == [("changed", [2])]
    assert ("other.py", "unrelated") not in visited
    assert visited.count(("subject.py", "changed")) == 1
    visited.clear()
    assert (
        adoption._first_proof_candidates_for_lines(tmp_path, {"subject.py": {2}})
        == found
    )
    assert not visited
    if first == "unchanged":
        [switched] = adoption._first_proof_candidates_for_lines(
            tmp_path, {"subject.py": {1}}
        )
        assert switched["function"] == "same" and switched["changed_lines"] == [1]
        assert not visited


def test_since_checks_only_the_function_the_change_touched(tmp_path, monkeypatch):
    from factoryline.adoption import (
        first_proof_candidates_since,
        first_proof_changed_lines,
    )

    root = _since_repo(tmp_path)
    pricing = root / "shop" / "pricing.py"
    pricing.write_text(
        pricing.read_text(encoding="utf-8").replace("> 100", ">= 100"), encoding="utf-8"
    )
    _git(root, "commit", "-qam", "change discount")
    assert first_proof_changed_lines(root, "HEAD~1") == {"shop/pricing.py": {6}}
    [candidate] = first_proof_candidates_since(root, "HEAD~1")
    assert candidate["function"] == "discount"
    assert candidate["changed_lines"] == [6]
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.chdir(root)
    from factoryline.cli import main

    assert main(["first-proof", "--since", "HEAD~1", "--python", sys.executable]) == 1
    assert (
        main(
            ["first-proof", "--since", "HEAD~1", "--python", sys.executable, "--strict"]
        )
        == 1
    )
    text = summary.read_text(encoding="utf-8")
    assert "### Test check on this change" in text
    assert "**Hollow test:** `tests/test_pricing.py::test_discount`" in text
    assert "`shop/pricing.py:discount`, line 6" in text


def test_first_proof_applies_one_site_without_mutating_the_original_ast():
    import ast

    from factoryline.adoption import first_proof_apply_site, first_proof_mutation_sites

    source = "def qualifies(total):\n    return total >= 60\n"
    func = ast.parse(source).body[0]
    site = next(site for site in first_proof_mutation_sites(func) if site["kind"] == 0)
    assert site["line"] == 2

    original, changed, candidate = first_proof_apply_site(source, func, site)

    assert (original, changed) == ("total >= 60", "total < 60")
    assert ast.unparse(ast.parse(candidate).body[0].body[0]) == "return total < 60"
    assert ast.unparse(func.body[0]) == "return total >= 60"


def test_first_proof_python_prefers_explicit_then_active_environment(
    tmp_path, monkeypatch
):
    from factoryline.adoption import first_proof_python

    active = tmp_path / "active"
    interpreter = active / "bin" / "python"
    interpreter.parent.mkdir(parents=True)
    interpreter.touch()
    monkeypatch.setenv("VIRTUAL_ENV", str(active))

    assert first_proof_python(tmp_path, "project-python") == "project-python"
    assert first_proof_python(tmp_path) == str(interpreter)


def test_since_without_a_tested_change_passes_and_says_so(
    tmp_path, monkeypatch, capsys
):
    root = _since_repo(tmp_path)
    (root / "README.md").write_text("docs\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "docs")
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.chdir(root)
    from factoryline.cli import main

    assert main(["first-proof", "--since", "HEAD~1"]) == 0
    assert (
        "No eligible pytest test covers a function changed since HEAD~1"
        in capsys.readouterr().out
    )
    assert "No eligible pytest test" in summary.read_text(encoding="utf-8")
    assert main(["first-proof", "--since", "HEAD~1", "--strict"]) == 0
    assert "UNCOVERED" not in capsys.readouterr().out
    assert main(["first-proof", "--since", "no-such-ref"]) == 2
    assert "E_FIRST_PROOF_BASE_UNAVAILABLE" in capsys.readouterr().out


def test_since_names_changed_functions_no_test_calls(tmp_path, monkeypatch, capsys):
    """An untested change must read as a gap, not as a quiet pass."""
    root = _since_repo(tmp_path)
    (root / "shop" / "tax.py").write_text(
        "def vat(total):\n    return total * 0.2\n", encoding="utf-8"
    )
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "tax")
    monkeypatch.chdir(root)
    from factoryline.cli import main

    assert main(["first-proof", "--since", "HEAD~1"]) == 0
    out = capsys.readouterr().out
    assert "UNCOVERED" in out and "shop/tax.py:vat" in out
    assert main(["first-proof", "--since", "HEAD~1", "--strict"]) == 1
    capsys.readouterr()
    assert main(["first-proof", "--since", "HEAD~1", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "UNCOVERED"
    assert data["uncovered"] == ["shop/tax.py:vat"]
    from factoryline.adoption import _first_proof_changed_functions

    changed = {"shop/tax.py": {2}, "tests/test_pricing.py": {1}, "README.md": {1}}
    assert _first_proof_changed_functions(root, changed) == ["shop/tax.py:vat"]
    named_by_a_test = {"shop/pricing.py": set(range(1, 100))}
    assert _first_proof_changed_functions(root, named_by_a_test) == []


def test_first_proof_path_python_prefers_one_with_pytest(tmp_path, monkeypatch):
    """The first python on PATH may be another tool's environment without pytest."""
    from factoryline import adoption

    name = "python.exe" if adoption.os.name == "nt" else "python3"
    folders = [tmp_path / "old-runtime", tmp_path / "project-python"]
    for folder in folders:
        folder.mkdir()
        (folder / name).write_text("", encoding="utf-8")
        (folder / name).chmod(0o755)
    monkeypatch.setenv("PATH", adoption.os.pathsep.join(map(str, folders)))
    monkeypatch.setattr(adoption, "_first_proof_own_python", lambda _p: False)
    monkeypatch.setattr(
        adoption, "_first_proof_has_pytest", lambda p: Path(p).parent == folders[1]
    )
    assert Path(adoption._first_proof_path_python()).parent == folders[1]
    monkeypatch.setattr(adoption, "_first_proof_has_pytest", lambda _p: False)
    assert Path(adoption._first_proof_path_python()).parent == folders[0]


def test_first_proof_skips_its_own_interpreter_only_without_pytest(
    tmp_path, monkeypatch
):
    from factoryline import adoption

    own = tmp_path / "uvx-env"
    other = tmp_path / "system"
    name = "python.exe" if adoption.os.name == "nt" else "python3"
    for env in (own, other):
        (env / "bin").mkdir(parents=True)
        python = env / "bin" / name
        python.write_text("#!/bin/sh\n", encoding="utf-8")
        python.chmod(0o755)
    monkeypatch.setattr(adoption.sys, "prefix", str(own))
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setenv(
        "PATH", adoption.os.pathsep.join([str(own / "bin"), str(other / "bin")])
    )
    root = tmp_path / "repo"
    root.mkdir()
    monkeypatch.setattr(adoption, "_first_proof_own_lacks_pytest", lambda: True)
    assert Path(adoption.first_proof_python(root)) == other / "bin" / name
    monkeypatch.setenv("VIRTUAL_ENV", str(own))
    assert Path(adoption.first_proof_python(root)) == other / "bin" / name
    monkeypatch.delenv("VIRTUAL_ENV")
    monkeypatch.setattr(adoption, "_first_proof_own_lacks_pytest", lambda: False)
    assert Path(adoption.first_proof_python(root)) == own / "bin" / name
    venv = root / ".venv" / "bin"
    venv.mkdir(parents=True)
    (venv / "python").write_text("", encoding="utf-8")
    assert adoption.first_proof_python(root) == str(venv / "python")


def test_next_steps_say_how_to_keep_the_factory_command(tmp_path, capsys, monkeypatch):
    import shutil

    from factoryline import cli_first_lap

    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_HOLLOW)
    (root / ".factory").mkdir()
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: None)
    assert _entry(root) == 0
    assert "uv tool install factoryline-code-factory" in capsys.readouterr().out
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/factory")
    cli_first_lap._print_install_hint()
    assert capsys.readouterr().out == ""


FIRST_PROOF_NO_ASSERT = """from shop.pricing import free_shipping


def test_free_shipping_runs():
    free_shipping(60)
"""


def test_a_test_without_assertions_is_the_headline(tmp_path, capsys):
    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_NO_ASSERT)
    [candidate] = find_first_proof_candidates(root)
    assert candidate["asserts"] is False
    activation = run_first_proof_on_repo(root, python=sys.executable)["activation"]
    assert activation["marker"] == "HOLLOW_TEST_DETECTED"
    assert activation["tried"][0]["test_has_assertion"] is False
    assert (
        main(["first-proof", "--mine", "--root", str(root), "--python", sys.executable])
        == 1
    )
    out = capsys.readouterr().out
    assert "has no assertion, so it cannot fail" in out
    assert "QUALITY_UNKNOWN_TEST_ORACLE" in out


def test_a_mistyped_root_stops_and_creates_nothing(tmp_path, capsys):
    missing = tmp_path / "no-such-folder"
    assert main(["first-proof", "--root", str(missing)]) == 2
    assert "is not a folder; nothing was created." in capsys.readouterr().err
    assert not missing.exists()


def test_the_fallback_says_why_no_test_qualified(tmp_path):
    from factoryline.adoption import first_proof_survey
    from factoryline.cli_first_lap import _no_candidate_lines

    root = tmp_path / "repo"
    (root / "tests").mkdir(parents=True)
    (root / "tests" / "test_misc.py").write_text(
        "import json\n\n\ndef test_json():\n    assert json.loads('1') == 1\n",
        encoding="utf-8",
    )
    (root / "web").mkdir()
    (root / "web" / "app.test.ts").write_text("", encoding="utf-8")
    survey = first_proof_survey(root)
    assert survey["python_tests"] == 1 and survey["no_repo_function_call"] == 1
    assert survey["other_language_test_files"] == {"JavaScript/TypeScript": 1}
    text = "\n".join(_no_candidate_lines(root))
    assert "1 call no function imported from this repository." in text
    assert "1 JavaScript/TypeScript test files: first-proof checks Python" in text


def test_risky_functions_rank_first_and_test_matching(tmp_path):
    from factoryline.adoption import _first_proof_matches, _first_proof_rank

    plain = {"function": "slugify", "module_file": "text.py", "asserts": True}
    money = {"function": "refund_total", "module_file": "billing.py", "asserts": True}
    bare = {"function": "slugify", "module_file": "text.py", "asserts": False}
    assert sorted([plain, money, bare], key=_first_proof_rank) == [bare, money, plain]
    nodeid = "tests/test_a.py::TestA::test_b"
    assert _first_proof_matches(nodeid, "tests/test_a.py")
    assert _first_proof_matches(nodeid, "tests/test_a.py::test_b")
    assert not _first_proof_matches(nodeid, "tests/test_c.py")


def test_recheck_one_test_and_score_and_trend(tmp_path, capsys):
    from factoryline.adoption import AdoptionError
    from factoryline.cli_first_lap import _break_score, _test_checks, _trend

    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_NO_ASSERT)
    run_first_proof_on_repo(root, python=sys.executable)
    (root / "tests" / "test_pricing.py").write_text(
        FIRST_PROOF_STRONG, encoding="utf-8"
    )
    result = run_first_proof_on_repo(
        root,
        python=sys.executable,
        test="tests/test_pricing.py",
        observed_at=datetime(2030, 1, 1, tzinfo=timezone.utc),
    )
    assert result["activation"]["marker"] == "TEST_CAUGHT_BREAK"
    assert _trend(_test_checks(root)) == " (up from 0 of 1 last time)"
    with pytest.raises(AdoptionError) as missing:
        run_first_proof_on_repo(root, python=sys.executable, test="tests/test_x.py")
    assert missing.value.code == "E_FIRST_PROOF_TEST_NOT_FOUND"
    tried = [{"outcome": "caught"}, {"outcome": "hollow"}, {"outcome": "timed_out"}]
    assert _break_score(tried) == "Your tests caught 1 of 2 deliberate breaks."
    assert _break_score(tried[:1]) == ""


def test_verdict_next_steps_counts_and_scan_hint_wording(tmp_path, capsys):
    from factoryline.adoption import _first_proof_other_tests
    from factoryline.cli_first_lap import (
        _counts,
        _print_oracle_hint,
        _print_repo_next,
        _verdict_line,
    )

    subject = {"test": "tests/test_a.py::test_b", "function": "shop/a.py:total"}
    hollow = {
        "marker": "HOLLOW_TEST_DETECTED",
        "subject": subject,
        "tried": [
            {"test": subject["test"], "test_has_assertion": False, "outcome": "hollow"}
        ],
    }
    assert "has no assertion" in _verdict_line(hollow)
    hollow["tried"][0]["test_has_assertion"] = True
    assert "still passes when it is changed" in _verdict_line(hollow)
    assert _counts(hollow) == (0, 1)
    _print_repo_next(subject, True)
    out = capsys.readouterr().out
    assert "assert on what total() returns" in out
    assert "factory first-proof --test tests/test_a.py::test_b" in out
    assert "factory first-proof --since origin/main" in out
    finding = {
        "code": "QUALITY_UNKNOWN_TEST_ORACLE",
        "path": "tests/test_a.py",
        "line": 4,
    }
    _print_oracle_hint({"static_security": {"findings": [finding]}})
    assert "factory first-proof --test tests/test_a.py" in capsys.readouterr().out
    _print_oracle_hint({"static_security": {"findings": []}})
    assert capsys.readouterr().out == ""
    (tmp_path / "go").mkdir()
    (tmp_path / "go" / "x_test.go").write_text("", encoding="utf-8")
    assert _first_proof_other_tests(tmp_path) == {"Go": 1}


def test_staged_scan_binds_git_bytes_without_scanning_worktree_edits(tmp_path, capsys):
    import hashlib
    import subprocess

    from factoryline.cli import main

    def git(*args):
        subprocess.run(
            ["git", "-C", str(tmp_path), *args], capture_output=True, check=True
        )

    git("init", "--template=")
    staged = b"def double(value):\n    return value * 2\n"
    path = tmp_path / "calculation.py"
    path.write_bytes(staged)
    generated = tmp_path / ".factory" / "generated.json"
    generated.parent.mkdir()
    generated.write_text("{}", encoding="utf-8")
    git("add", "--", "calculation.py")
    git("add", "-f", "--", ".factory/generated.json")
    path.write_bytes(b"# different worktree bytes\n")
    (tmp_path / "untracked.py").write_text("raise AssertionError()\n", encoding="utf-8")
    assert main(["scan", "--staged", "--root", str(tmp_path), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["staged_scope"]["captured"] == [
        {"path": path.name, "sha256": hashlib.sha256(staged).hexdigest()}
    ]
    assert result["deep_audit"] is None
    assert result["staged_scope"]["excluded_factory_paths"] == [
        ".factory/generated.json"
    ]
    assert path.read_bytes() == b"# different worktree bytes\n"


def test_staged_pattern_review_binds_index_even_in_build_folders(tmp_path, capsys):
    import subprocess
    from factoryline import canonical_sha, cli_first_lap, sha256_hex
    from factoryline.cli import main

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    code = tmp_path / "build" / "client.rs"
    code.parent.mkdir()
    original = (
        b"let client = builder.danger_accept_invalid_certs(true); // PRIVATE_SAMPLE"
    )
    code.write_bytes(original)
    subprocess.run(
        ["git", "-C", str(tmp_path), "add", "-f", "--", "build/client.rs"], check=True
    )
    code.write_bytes(b"unstaged")
    assert (
        main(
            [
                "scan",
                "--staged",
                "--root",
                str(tmp_path),
                "--json",
                "--fail-on",
                "medium",
            ]
        )
        == 1
    )
    result = json.loads(capsys.readouterr().out)
    review = result["fast_checks"]["patterns"]["observer"]
    [file] = review["files"]
    assert file["source_sha256"] == sha256_hex(original)
    assert file["path_sha256"] == sha256_hex(b"build/client.rs")
    assert file["leads"] == [{"line": 1, "rule_id": "RS-CERT-001", "cwe": "295"}]
    assert "PRIVATE_SAMPLE" not in json.dumps(review)
    daily = cli_first_lap._check_scan(result, True)
    assert daily["pattern_review"]["observations_sha256"] == canonical_sha(review)
    assert daily["pattern_review"]["authority"] == "review_only"
    assert daily["leads"] == 1
    assert daily["pattern_blocks"] == []
    assert result["gate"]["block"][0]["severity"] == "MEDIUM"


def test_first_proof_since_includes_worktree_edits_before_commit(tmp_path):
    import subprocess
    from factoryline.adoption import first_proof_changed_lines

    def git(*args):
        subprocess.run(
            ["git", "-C", str(tmp_path), *args], capture_output=True, check=True
        )

    git("init", "--template=")
    path = tmp_path / "calcul\u00e9.py"
    path.write_bytes(b"def double(value):\n    return value * 2\n")
    notes = tmp_path / "notes.txt"
    notes.write_bytes(b"original\n")
    git("add", "--", path.name, notes.name)
    git(
        "-c",
        "user.name=fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-m",
        "baseline",
    )
    path.write_bytes(b"def double(value):\n    return value * 3\n")
    # An unrelated non-UTF-8 hunk must never discard the Python change on Windows.
    notes.write_bytes(b"legacy text \x81\n")
    assert first_proof_changed_lines(tmp_path, "HEAD") == {
        path.name: {2},
        notes.name: {1},
    }


def _changed_lines_repo(tmp_path):
    import subprocess

    def git(*args):
        subprocess.run(
            ["git", "-C", str(tmp_path), *args], capture_output=True, check=True
        )

    git("init", "--template=")
    (tmp_path / "a.py").write_bytes(b"x = 1\n")
    git("add", "--", "a.py")
    ident = ("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid")
    git(*ident, "commit", "-m", "one")
    return git, ident


def test_first_proof_changed_lines_uses_one_git_process_per_base(tmp_path, monkeypatch):
    import subprocess

    from factoryline import adoption

    _changed_lines_repo(tmp_path)
    (tmp_path / "a.py").write_bytes(b"x = 2\n")
    calls = []
    real = subprocess.run
    monkeypatch.setattr(
        adoption.subprocess, "run", lambda *a, **k: calls.append(a[0]) or real(*a, **k)
    )
    assert adoption.first_proof_changed_lines(tmp_path, "HEAD") == {"a.py": {1}}
    assert len(calls) == 1


def test_first_proof_changed_lines_ignores_prefix_config_and_preserves_paths(tmp_path):
    from factoryline.adoption import first_proof_changed_lines

    git, ident = _changed_lines_repo(tmp_path)
    names = ("my app/b.py", "caf\u00e9.py")
    (tmp_path / "my app").mkdir()
    for name in names:
        (tmp_path / name).write_bytes(b"x = 1\ny = 2\n")
    git("add", "--", *names)
    git(*ident, "commit", "-m", "paths")
    for name in names:
        (tmp_path / name).write_bytes(b"x = 1\ny = 3\n")
    for config in ("diff.noprefix", "diff.mnemonicPrefix"):
        git("config", config, "true")
        assert first_proof_changed_lines(tmp_path, "HEAD") == {
            name: {2} for name in names
        }
        git("config", config, "false")


def test_first_proof_changed_lines_falls_back_without_a_merge_base(tmp_path):
    from factoryline.adoption import first_proof_changed_lines

    git, ident = _changed_lines_repo(tmp_path)
    git("checkout", "--orphan", "other")
    git("rm", "-rf", "--", ".")
    (tmp_path / "b.py").write_bytes(b"y = 1\n")
    git("add", "--", "b.py")
    git(*ident, "commit", "-m", "unrelated")
    git("branch", "-f", "main", "HEAD~0")
    git("checkout", "--orphan", "third")
    (tmp_path / "c.py").write_bytes(b"z = 1\n")
    git("add", "--", "c.py")
    git(*ident, "commit", "-m", "third")
    changed = first_proof_changed_lines(tmp_path, "main")
    assert changed.get("c.py") == {1}


def test_first_proof_changed_lines_rejects_unknown_and_option_like_bases(tmp_path):
    import pytest

    from factoryline.adoption import AdoptionError, first_proof_changed_lines

    _changed_lines_repo(tmp_path)
    for bad in ("origin/nope", "--output=x"):
        with pytest.raises(AdoptionError) as caught:
            first_proof_changed_lines(tmp_path, bad)
        assert caught.value.code == "E_FIRST_PROOF_BASE_UNAVAILABLE"


def test_require_strict_t3_spec_rejects_missing_and_stale_gates(tmp_path):
    import shutil

    from factoryline.adoption import _require_strict_t3_spec

    gates = pytest.importorskip("specline.gates")
    if not hasattr(gates, "spec_gate_current"):
        pytest.skip("installed SpecLine predates spec_gate_current; upgrade SpecLine")
    source = (
        Path(__file__).resolve().parents[1]
        / "examples"
        / "prooflab"
        / "specs"
        / "prooflab.md"
    )
    (tmp_path / "specs").mkdir()
    (tmp_path / "context").mkdir()
    spec = tmp_path / "specs" / "prooflab.md"
    shutil.copy2(source, spec)
    (tmp_path / "context" / "PROGRESS.md").write_text(
        "## Current phase\nspec\n", encoding="utf8"
    )
    with pytest.raises(ValueError, match="gate spec"):
        _require_strict_t3_spec(tmp_path, "prooflab")
    gates.gate(tmp_path, "spec", "prooflab")
    _require_strict_t3_spec(tmp_path, "prooflab")
    spec.write_bytes(spec.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="gate spec"):
        _require_strict_t3_spec(tmp_path, "prooflab")


@pytest.mark.parametrize("language", ["typescript", "go"])
def test_t3_reviewed_snapshot_binds_proof_to_the_changed_git_candidate(
    tmp_path, language
):
    import shutil
    import subprocess

    from factoryline.adoption import t3_checkpoint_first_proof, t3_current_mission

    root = tmp_path / "project"
    if language == "typescript":
        pytest.importorskip("forgeline.gates.typescript_mutants")
        if not shutil.which("node"):
            pytest.skip("Node is required for the local TypeScript proof")
        sample = Path(__file__).resolve().parents[1] / "examples" / "first-proof-ts"
        shutil.copytree(sample, root)
        source = root / "pricing.ts"
        selector = "typescript_manifest"
    else:
        if not shutil.which("go"):
            pytest.skip("Go is required for the local checkpoint proof")
        root.mkdir()
        source = root / "shipping.go"
        source.write_text(
            "package shipping\nfunc Ships(total int) bool { return total >= 75 }\n"
        )
        (root / "go.mod").write_text("module example.test/shipping\ngo 1.20\n")
        (root / "shipping_test.go").write_text(
            'package shipping\nimport "testing"\n'
            'func TestShipping(t *testing.T) { if !Ships(75) { t.Errorf("wrong boundary") } }\n'
        )
        (root / "mutant.json").write_text(
            json.dumps(
                {
                    "schema": "factory.native-mutant.v1",
                    "language": "go",
                    "source_path": source.name,
                    "test_path": "shipping_test.go",
                    "test_name": "TestShipping",
                    "original": "total >= 75",
                    "replacement": "total > 75",
                    # Each native trial uses a private cold Go cache.
                    "timeout_s": 120,
                }
            )
        )
        selector = "native_manifest"
    original = source.read_bytes()

    def git(*args):
        return subprocess.check_output(
            [
                "git",
                "-C",
                str(root),
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            text=True,
        ).strip()

    git("init", "--template=")
    git("config", "core.autocrlf", "false")
    source.write_bytes(original.replace(b"75", b"74"))
    git("add", ".")
    git("commit", "-m", "baseline")
    baseline = git("rev-parse", "HEAD")
    source.write_bytes(original)
    git("commit", "-am", "candidate")
    record = {
        "schema": "factory.t3-checkpoint.v1",
        "environment_id": "local",
        "project_id": "project:fixture",
        "thread_id": "thread:fixture",
        "worktree": str(root.resolve()),
        "run_id": "run:1",
        "checkpoint_id": "checkpoint:1",
        "generation": "1",
        "base_commit": baseline,
        "candidate_commit": git("rev-parse", "HEAD"),
    }
    export = tmp_path / "checkpoint.json"
    export.write_text(json.dumps(record), encoding="utf8")
    store = tmp_path / "receipts"
    proof = t3_checkpoint_first_proof(
        root, export, store, **{selector: Path("mutant.json")}
    )
    assert proof["status"] == "CAUGHT", proof
    assert proof["proof"]["source_path"] == source.name
    assert (
        t3_current_mission(root, export, store)["feedback"]["receipt_sha256"]
        == proof["receipt_sha256"]
    )
    with pytest.raises(ValueError, match="already has a different proof"):
        t3_checkpoint_first_proof(root, export, store, **{selector: Path("other.json")})
    assert t3_checkpoint_first_proof(root, export, store, status_only=True) == proof
    assert source.read_bytes() == original
    source.write_bytes(original + b"\n")
    assert (
        t3_checkpoint_first_proof(root, export, store, status_only=True)["status"]
        == "STALE"
    )
    assert (
        t3_current_mission(root, export, store)["feedback"]["status"]
        == "NO_CURRENT_PROOF"
    )
    source.write_bytes(original)
    record["base_commit"] = record["candidate_commit"]
    record["generation"] = "2"
    export.write_text(json.dumps(record), encoding="utf8")
    skipped = t3_checkpoint_first_proof(
        root, export, store, **{selector: Path("mutant.json")}
    )
    assert skipped["status"] == "SKIPPED"
    assert skipped["proof"] is None


@pytest.mark.parametrize(
    "memory,busy,tokens,expected",
    [
        (8192, 0, 101, (2, 2, 3072, 50)),
        (1024, 95, 0, (0, 0, 0, 0)),
        (0, 100, None, (0, 0, 0, None)),
        (None, None, None, (0, 0, None, None)),
    ],
)
def test_worker_budget_splits_shared_capacity(
    monkeypatch, memory, busy, tokens, expected
):
    from factoryline import worker_budget

    monkeypatch.delenv("FACTORY_WORKERS", raising=False)
    monkeypatch.delenv("FACTORY_CPU_QUOTA", raising=False)
    monkeypatch.setattr(worker_budget, "_effective_cpu_count", lambda: (8, 4, True))
    monkeypatch.setattr(worker_budget, "_pressure", lambda: (memory, busy))
    budget = worker_budget.shared_resource_budget(2, model_tokens=tokens)
    cpu, subprocess, ram, model = expected
    assert budget == {
        "active_bricks": 2,
        "cpu_workers_per_brick": cpu,
        "subprocess_workers_per_brick": subprocess,
        "memory_mib_per_brick": ram,
        "model_tokens_per_brick": model,
    }
    assert worker_budget.optimal_worker_count("subprocess", items=0) == 0
    assert worker_budget.optimal_worker_count("subprocess", items=8) == (
        4 if memory == 8192 else 1
    )


def test_worker_budget_uses_valid_counter_pairs(monkeypatch):
    from factoryline import worker_budget

    times = iter([0, 1, 2, 3, 4])
    counters = iter([(100, 50), (200, 50), None, (400, 200), (500, 300)])

    def cpu_times():
        sample = next(counters)
        if sample is None:
            raise OSError("sample unavailable")
        return sample

    monkeypatch.setattr(worker_budget, "monotonic", lambda: next(times))
    monkeypatch.setattr(worker_budget, "_cpu_times", cpu_times)
    monkeypatch.setattr(worker_budget, "_memory_headroom_mib", lambda: 0)
    monkeypatch.setattr(worker_budget, "_previous", None)
    monkeypatch.setattr(worker_budget, "_last_pressure", (None, None))
    assert [worker_budget._pressure() for _ in range(5)] == [
        (0, None),
        (0, 100),
        (0, None),
        (0, None),
        (0, 0),
    ]


def test_ordered_work_reuses_worker_for_nested_jobs_and_releases_reserved_slots(
    monkeypatch,
):
    from contextlib import closing
    from threading import get_ident

    from factoryline import worker_budget

    monkeypatch.setattr(
        worker_budget,
        "cpu_kernel_profile",
        lambda: {
            "io_bound": 2,
            "available_mib": 1024,
        },
    )
    caller = get_ident()

    def work(item):
        child_threads = list(
            worker_budget.ordered_work(lambda _: get_ident(), [1, 2], 2)
        )
        assert child_threads == [get_ident()] * 2
        return item, get_ident()

    with closing(worker_budget.ordered_work(work, [1, 2, 3], 2)) as outstanding:
        item, worker = next(outstanding)
        assert item == 1 and worker != caller
        assert (
            list(worker_budget.ordered_work(lambda _: get_ident(), [1, 2], 2))
            == [caller] * 2
        )

    result = list(worker_budget.ordered_work(work, [4, 5], 2))
    assert [item for item, _ in result] == [4, 5]
    assert all(worker != caller for _, worker in result)


def test_ordered_pool_grows_back_after_starting_under_pressure(monkeypatch):
    from threading import get_ident

    from factoryline import worker_budget

    samples = []

    def profile():
        samples.append(None)
        return {"io_bound": 1 if len(samples) <= 2 else 2, "available_mib": 1024}

    monkeypatch.setattr(worker_budget, "cpu_kernel_profile", profile)
    caller = get_ident()
    result = list(worker_budget.ordered_work(lambda i: (i, get_ident()), range(6), 2))
    assert [item for item, _ in result] == list(range(6))
    assert result[0][1] == caller, "the first item runs while capacity is low"
    assert any(thread != caller for _, thread in result[2:]), "the pool grows back"
    assert worker_budget._reserved_threads == 0


def test_cpu_taper_discounts_the_pool_own_running_workers(monkeypatch):
    from factoryline import worker_budget

    monkeypatch.delenv("FACTORY_WORKERS", raising=False)
    monkeypatch.delenv("FACTORY_CPU_QUOTA", raising=False)
    monkeypatch.setattr(worker_budget, "_effective_cpu_count", lambda: (4, 4, False))
    monkeypatch.setattr(worker_budget, "_pressure", lambda: (8192, 100))
    assert worker_budget.cpu_kernel_profile()["subprocess"] == 1
    # Three of four CPUs are this pool's own workers: only 25% is outside load.
    monkeypatch.setattr(worker_budget, "_running_workers", 3)
    profile = worker_budget.cpu_kernel_profile()
    assert profile["subprocess"] == 4 and profile["busy_percent"] == 100


def test_t3_checkpoint_first_proof_binds_exact_commits_and_retires_old_generation(
    tmp_path, capsys, monkeypatch
):
    import subprocess

    from factoryline import worker_budget
    from factoryline.adoption import t3_checkpoint_first_proof, t3_current_mission
    from factoryline.cli import main

    # The mission's advisory worker budget follows live CPU load and free memory.
    # This test compares two mission snapshots for equality, so pin one host
    # reading; otherwise a busy machine changes the budget between the reads.
    host = worker_budget.cpu_kernel_profile()
    monkeypatch.setattr(worker_budget, "cpu_kernel_profile", lambda: dict(host))
    root = _first_proof_repo(tmp_path / "repo", FIRST_PROOF_HOLLOW)
    proof = root / "shop/pricing.py"
    original = proof.read_bytes()

    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(root), *args], text=True
        ).strip()

    git("init", "--template=")
    (root / ".git/info").mkdir(exist_ok=True)
    (root / ".git/info/exclude").write_text("/receipts/\n", encoding="utf-8")
    git("config", "core.autocrlf", "false")
    (root / ".gitattributes").write_bytes(b"*.svg text\n*.bin -text\n")
    template = root / "prices.svg"
    template.write_bytes(b"<svg>\n</svg>\n")
    binary = root / "prices.bin"
    binary.write_bytes(b"price\n")
    git("add", "--", ".")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-m",
        "before",
    )
    baseline = git("rev-parse", "HEAD")
    proof.write_bytes(original.replace(b"    return ", b"    return (0 + 0) + ", 1))
    assert proof.read_bytes() != original
    git("add", "--", "shop/pricing.py")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-m",
        "checkpoint",
    )
    candidate = git("rev-parse", "HEAD")
    template.write_bytes(b"<svg>\r\n</svg>\r\n")
    export = tmp_path / "checkpoint.json"
    record = {
        "schema": "factory.t3-checkpoint.v1",
        "environment_id": "local",
        "project_id": "project:fixture",
        "thread_id": "thread:fixture",
        "worktree": str(root.resolve()),
        "run_id": "run:1",
        "checkpoint_id": "checkpoint:1",
        "generation": "1",
        "base_commit": baseline,
        "candidate_commit": candidate,
    }
    export.write_text(json.dumps(record), encoding="utf-8")
    args = [
        "first-proof",
        "--root",
        str(root),
        "--t3-checkpoint",
        str(export),
        "--checkpoint-store",
        str(tmp_path / "receipts"),
        "--python",
        sys.executable,
        "--json",
    ]
    assert main(args) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["status"] == "MISSED"
    from factoryline.e2e_proof import validate_e2e_proof_receipt

    assert receipt["repair_target"]["test"].startswith("tests/")
    assert len(receipt["repair_target"]["challenge_sha256"]) == 64
    validate_e2e_proof_receipt(receipt["proof"])
    assert receipt["checkpoint"] == record
    assert receipt["worktree_head"] == candidate
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "foreign-git-dir"))
    assert main([*args, "--checkpoint-status"]) == 0
    current = json.loads(capsys.readouterr().out)
    assert current["receipt_sha256"] == receipt["receipt_sha256"]
    binary.write_bytes(b"price\r\n")
    assert main([*args, "--checkpoint-status"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "STALE"
    binary.write_bytes(b"price\n")
    record["generation"] = "2"
    export.write_text(json.dumps(record), encoding="utf-8")
    after_rewind = t3_checkpoint_first_proof(
        root, export, tmp_path / "receipts", status_only=True
    )
    assert after_rewind["status"] == "NO_CURRENT_PROOF"
    from factoryline.contract import Receipt

    evidence = Receipt("forgeline", "verify_tests", "pricing", True).write(root)
    Receipt("forgeline", "verify_tests", "another", False).write(root)
    assert main([*args, "--checkpoint-mission", "pricing"]) == 0
    mission = json.loads(capsys.readouterr().out)
    assert mission["schema"] == "factory.t3-mission.v1"
    assert mission["feature"] == "pricing"
    assert mission["intent_command"] == ["specline", "new", "pricing", "--root", "."]
    assert t3_current_mission(root, export, tmp_path / "receipts") == mission
    assert mission["authority"] == "advisory"
    assert mission["feedback"]["status"] == "NO_CURRENT_PROOF"
    assert mission["feedback"]["receipt_sha256"] is None
    assert (
        mission["recorded_stages"][0]["receipt_path"]
        == evidence.relative_to(root).as_posix()
    )
    assert len(mission["recorded_stages"]) == 1

    record["thread_id"] = "thread:other"
    export.write_text(json.dumps(record), encoding="utf-8")
    assert main([*args, "--current-mission"]) == 0
    other = json.loads(capsys.readouterr().out)
    assert other["mission_id"] != mission["mission_id"]
    assert other["feature"] is None and other["recorded_stages"] == []
    record["thread_id"] = "thread:fixture"
    record["generation"] = "1"
    export.write_text(json.dumps(record), encoding="utf-8")
    assert main([*args, "--current-mission"]) == 0
    current_mission = json.loads(capsys.readouterr().out)
    assert current_mission["mission_id"] == mission["mission_id"]
    assert current_mission["feedback"]["status"] == "MISSED"
    assert current_mission["feedback"]["receipt_sha256"] == receipt["receipt_sha256"]
    assert current_mission["feedback"]["failed_stage"] == "first-proof"
    assert "add an assertion" in current_mission["operator_summary"]
    assert current_mission["workspace_activity"]["saved_tokens"] is None
    assert "savings unmeasured" in current_mission["operator_summary"]
    assert main([*args, "--checkpoint-mission", "something-else"]) == 2
    assert "already have a different mission" in capsys.readouterr().out
    assert main([*args, "--checkpoint-mission", "../outside"]) == 2
    assert "lowercase feature slug" in capsys.readouterr().out

    monkeypatch.delenv("GIT_DIR")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "--allow-empty",
        "-m",
        "changed HEAD",
    )
    assert main([*args, "--current-mission"]) == 0
    stale_mission = json.loads(capsys.readouterr().out)
    assert stale_mission["feedback"]["status"] == "NO_CURRENT_PROOF"
    assert stale_mission["feedback"]["receipt_sha256"] is None
    test = root / "tests/test_pricing.py"
    test.write_text(
        FIRST_PROOF_STRONG.replace(
            "test_free_shipping_threshold", "test_free_shipping_returns_bool"
        ),
        encoding="utf-8",
    )
    git("add", "tests/test_pricing.py")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        "Strengthen the assertion",
    )
    after = record | dict(
        base_commit=candidate,
        candidate_commit=git("rev-parse", "HEAD"),
        run_id="run:2",
        checkpoint_id="checkpoint:2",
        generation="2",
    )
    export.write_text(json.dumps(after), encoding="utf-8")
    assert main([*args, "--recheck-node", receipt["repair_target"]["test"]]) == 0
    checked = json.loads(capsys.readouterr().out)
    assert checked["status"] == "CAUGHT"
    assert checked["repair_target"] == receipt["repair_target"]
    assert main([*args, "--checkpoint-status"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "NO_CURRENT_PROOF"
    export.write_text(json.dumps(record), encoding="utf-8")
    proof.write_bytes(original)
    assert main([*args, "--checkpoint-status"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "STALE"


def test_t3_project_action_uses_installed_reader_and_no_paid_turn(
    tmp_path, monkeypatch, capsys
):
    import os
    import subprocess
    import sysconfig
    from types import SimpleNamespace
    from factoryline.cli_first_lap import _open_t3_thread

    args = SimpleNamespace(root=tmp_path, json=False, checkpoint_store=None)
    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    assert _open_t3_thread(args) == 2
    assert "T3CODE_THREAD_ID" in capsys.readouterr().err
    for key, value in {
        "T3CODE_THREAD_ID": "current",
        "CF_T3_URL": "http://127.0.0.1:9090",
        "CF_T3_ENVIRONMENT_ID": "dev",
        "CF_T3_SESSION_FILE": str(tmp_path / "private"),
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(sysconfig, "get_path", lambda key: str(tmp_path / key))
    script = tmp_path / "data/share/code-factory/t3/t3_checkpoint_projection.mjs"
    executable = (
        tmp_path / "scripts" / ("factory.exe" if os.name == "nt" else "factory")
    )
    for file in (script, executable):
        file.parent.mkdir(parents=True)
        file.touch()
    seen = []

    def record(command, **options):
        seen.append(command)
        return SimpleNamespace(returncode=2)

    monkeypatch.setattr(subprocess, "run", record)
    assert _open_t3_thread(args) == 2
    assert seen[0][1:4] == [str(script), "--current-thread", "--mission"]
    assert "--notify-home" not in seen[0] and "--proof" not in seen[0]
    assert "--summary" in seen[0] and str(executable) in seen[0]
    args.json = True
    assert _open_t3_thread(args) == 2
    assert "--summary" not in seen[1]
    args.repair_thread = True
    args.json = False
    monkeypatch.delenv("CF_T3_REPAIR_HOME", raising=False)
    assert _open_t3_thread(args) == 2
    assert len(seen) == 2
    monkeypatch.setenv("CF_T3_REPAIR_HOME", str(tmp_path / "private-home"))
    assert _open_t3_thread(args) == 2
    assert "--repair" in seen[2] and "--mission" not in seen[2]


def test_t3_workspace_aggregates_exclude_other_thread_details(tmp_path, monkeypatch):
    from factoryline import live_activity as live
    from factoryline.adoption import _t3_workspace_summary

    private = {"status": "finished", "exit_code": 1, "path": "private-other-thread"}
    snapshot = {
        "assembly": {"resolved_stages": 2},
        "active_by_brick": {"a": private},
        "latest_by_brick": {"b": private, "c": dict(private, history_only=True)},
        "resolved_commands": 1,
        "token_savings": {"pairs": 1, "saved_tokens": "125"},
        "token_usage": {"measured": 0, "tokens_in": None, "tokens_out": None},
    }

    def summary(root, *, summary_only):
        assert summary_only
        return snapshot

    monkeypatch.setattr(live, "live_view_snapshot", summary)
    activity = live.workspace_activity(tmp_path)
    assert "private" not in str(activity)
    assert activity["running_bricks"] == activity["attention_bricks"] == 1
    summary = " ".join(_t3_workspace_summary(activity))
    assert "commands 1" in summary and "stages 2" in summary
    assert "125 saved tokens" in summary
    snapshot.clear()
    assert live.workspace_activity(tmp_path) == {}


def test_t3_daily_action_is_scoped_fresh_and_advisory(tmp_path, monkeypatch):
    import subprocess
    import time
    from factoryline import live_activity as live, repo_coordination
    from factoryline.adoption import _t3_mission_summary

    def git(*args):
        return (
            subprocess.check_output(["git", "-C", str(tmp_path), *args])
            .decode()
            .strip()
        )

    git("init", "--template=")
    git(
        "-c",
        "user.name=fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "--allow-empty",
        "-m",
        "base",
    )
    head = git("rev-parse", "HEAD")
    cp = {"candidate_commit": head, "thread_id": "one"}
    monkeypatch.setenv("T3CODE_THREAD_ID", "one")
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    monkeypatch.setattr(live, "_DIRECT", type(live._DIRECT)("fixture", default=None))
    path = tmp_path / "private_customer.py"
    path.write_bytes(b"n = 1\n")
    git("add", "--", path.name)
    op = live.LiveOperation(
        live.live_directory(tmp_path, create=True), "factory", "check", "terminal"
    )
    monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
    snapshot = repo_coordination._check_snapshot(
        tmp_path, time.monotonic() + 10, None, False
    )
    lenses = {
        k: {"state": "attention" if k == "security" else "unmeasured"}
        for k in ("correctness", "security", "performance", "ux", "reliability")
    }
    report = dict(
        scope="staged",
        task=None,
        verdict="BLOCK",
        elapsed_ms=40,
        lanes=[],
        snapshot=snapshot,
        receipt_sha256="b" * 64,
        review=dict(
            priority="security",
            lenses=lenses,
            repair="static",
            next_action="PRIVATE_COMMAND",
        ),
    )
    live.record_daily_check(tmp_path, report)
    op.record(status="finished", exit_code=2)

    def prohibit_duplicate(*args):
        pytest.fail("T3 must reuse the already verified worktree HEAD")

    with monkeypatch.context() as m:
        m.setattr(repo_coordination, "_check_snapshot", prohibit_duplicate)
        metrics = live.workspace_activity(tmp_path, checkpoint=cp, verified_head=head)
    check = metrics["daily_check"]
    assert check["advisory"] and check["state"] == "snapshot_match"
    assert "private" not in str(check).lower()
    summary = _t3_mission_summary(
        None,
        head,
        {"status": "CAUGHT", "next_human_action": "Continue."},
        None,
        None,
        metrics,
    )
    assert "Continue." not in summary and "Security" in summary and "BLOCK" in summary
    assert "factory scan --static-only" in summary
    assert "daily_check" not in live.workspace_activity(
        tmp_path, checkpoint={**cp, "thread_id": "two"}
    )
    assert (
        live.workspace_activity(
            tmp_path, checkpoint={**cp, "candidate_commit": "f" * 40}
        )["daily_check"]["state"]
        == "recheck"
    )
    path.write_bytes(b"n = 2\n")
    git("add", "--", path.name)
    assert live.workspace_activity(tmp_path, checkpoint=cp)["daily_check"] == {
        "state": "recheck",
        "advisory": True,
    }
    monkeypatch.setenv("T3CODE_THREAD_ID", "two")
    assert "daily_check" not in live.workspace_activity(
        tmp_path, checkpoint={**cp, "thread_id": "two"}
    )


def test_t3_mission_summary_keeps_only_current_proof_for_the_operator():
    from factoryline.adoption import _t3_mission_summary

    decision = {
        "state": "active",
        "oracle_replay": {"state": "verified", "next_action": "Review decisions"},
        "shadow_review": {"state": "recorded", "receipt_path": ".factory/shadow.json"},
    }
    delivery = {"state": "verified", "receipt_path": ".factory/mobile-evidence.json"}
    fields = ("mobile\x1b[2J\nrelease", "a" * 40, {"status": "CAUGHT"})
    current = _t3_mission_summary(*fields, decision, delivery)
    assert "signed replay verified" in current
    assert "Review decisions" in current
    assert "Shadow review recorded · owner review required" in current
    assert "Release evidence · mobile evidence verified" in current
    assert "Receipt .factory/mobile-evidence.json" in current
    assert "\x1b" not in current

    decision["state"] = delivery["state"] = "drifted"
    stale = _t3_mission_summary(*fields, decision, delivery)
    assert "candidate changed" in stale
    assert "signed replay verified" not in stale
    assert "Shadow review recorded" not in stale
    assert "Receipt .factory/mobile-evidence.json" not in stale
    assert "Next: factory appforge next --root ." in stale


def test_issue_614_repository_identity_and_legacy_mapping(tmp_path):
    from factoryline.protocol import _sarif_result

    source = "def example():\n    password = 'fixture-only-placeholder-613'\n"
    files = {
        "first.py": source + source.split("\n", 1)[1],
        "second.py": source,
        "test_app.py": "def test_result():\n    assert True\n",
    }

    def scan(prefix):
        for path, content in files.items():
            (tmp_path / path).write_text(prefix + content, encoding="utf-8")
        result = run_repo_scan(tmp_path, deep=False)
        rows = result["static_security"]["findings"]
        assert {r["path"] for r in rows} == set(files)
        assert len(rows) >= 4
        mapping = {}
        for row in rows:
            fps = _sarif_result(row)["partialFingerprints"]
            assert fps["factoryFinding/v1"] == row["finding_id"]
            assert fps["factoryFindingLegacy/v1"] == row["legacy_finding_id"]
            mapping[row["finding_id"]] = (
                row["path"],
                row["code"],
                row["line"],
                row["legacy_finding_id"],
            )
        assert len(mapping) == len(rows)
        return result["scan_sha256"], mapping

    original, before = scan("")
    for prefix in ("# unrelated\n# comment\n", "\n\n"):
        receipt, after = scan(prefix)
        assert receipt != original and before.keys() == after.keys()
        for key, (path, rule, line, legacy) in before.items():
            assert after[key][:3] == (path, rule, line + 2)
            assert after[key][3] != legacy


def test_scan_prints_every_blocking_location(tmp_path, capsys):
    for name in ("first.py", "second.py", "third.py"):
        (tmp_path / name).write_text(
            "password = 'fixture-only-placeholder-613'\n", encoding="utf-8"
        )
    assert main(["scan", "--static-only", str(tmp_path)]) == 2
    output = capsys.readouterr().out
    assert "BLOCKED: 3 HIGH or CRITICAL" in output
    assert "results  : 3" in output
    for name in ("first.py", "second.py", "third.py"):
        assert output.count(f"SECURITY_HARDCODED_SECRET {name}:1:") == 1
    assert "fixture-only-placeholder-613" not in output


def test_scan_reports_only_missing_applicable_evidence(capsys):
    from factoryline.cli_first_lap import _print_scan_gaps

    lanes = [
        {"measurement_id": name, "measurement_state": state}
        for name, state in (
            ("native_worker_execution", "MEASURED"),
            ("runtime_coverage", "NOT_MEASURED"),
            ("dependencies_and_supply_chain", "REVIEW_REQUIRED"),
            ("unconfigured", "NOT_APPLICABLE"),
        )
    ]
    lanes.append(
        {
            "measurement_id": "other",
            "measurement_state": "NOT_MEASURED",
            "applicability_state": "NOT_APPLICABLE",
        }
    )
    _print_scan_gaps({"deep_audit": {"lanes": lanes}})
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    assert (
        "runtime_coverage needs evidence to measure executed statements and branches"
        in lines[0]
    )
    assert (
        "dependencies_and_supply_chain needs review to assess the declared dependencies"
        in lines[1]
    )


def test_issue_614_finding_ids_survive_comments_blanks_and_moves(tmp_path):
    from factoryline.cli_first_lap import _sarif_result

    base = (
        "def helper():\n"
        "    return 1\n\n"
        "def connect():\n"
        "    PASSWORD = 'super_secret_password_value_12345'\n"
        "    return PASSWORD\n"
    )
    (tmp_path / "db.py").write_text(base, encoding="utf-8")
    r0 = run_repo_scan(tmp_path, deep=False)
    f0 = r0["static_security"]["findings"][0]
    s0 = _sarif_result(f0)

    # Comment-only edit above finding keeps finding_id & SARIF factoryFinding/v1 identical
    (tmp_path / "db.py").write_text("# c1\n# c2\n" + base, encoding="utf-8")
    r1 = run_repo_scan(tmp_path, deep=False)
    f1 = r1["static_security"]["findings"][0]
    s1 = _sarif_result(f1)
    assert f1["line"] != f0["line"]
    assert f1["finding_id"] == f0["finding_id"]
    assert f1["legacy_finding_id"] != f0["legacy_finding_id"]
    assert (
        s1["partialFingerprints"]["factoryFinding/v1"]
        == s0["partialFingerprints"]["factoryFinding/v1"]
    )
    assert r1["scan_sha256"] != r0["scan_sha256"]

    # Blank lines above keep ID identical
    (tmp_path / "db.py").write_text("\n\n\n" + base, encoding="utf-8")
    r2 = run_repo_scan(tmp_path, deep=False)
    assert r2["static_security"]["findings"][0]["finding_id"] == f0["finding_id"]

    # Moving enclosing function within file keeps ID identical
    moved = (
        "def connect():\n"
        "    PASSWORD = 'super_secret_password_value_12345'\n"
        "    return PASSWORD\n\n"
        "def helper():\n"
        "    return 1\n"
    )
    (tmp_path / "db.py").write_text(moved, encoding="utf-8")
    r3 = run_repo_scan(tmp_path, deep=False)
    assert r3["static_security"]["findings"][0]["finding_id"] == f0["finding_id"]
    assert r3["static_security"]["findings"][0]["enclosing_symbol"] == "connect"

    # Changing flagged code changes ID
    changed = (
        "def helper():\n"
        "    return 1\n\n"
        "def connect():\n"
        "    API_PASSWORD = 'super_secret_password_value_12345'\n"
        "    return API_PASSWORD\n"
    )
    (tmp_path / "db.py").write_text(changed, encoding="utf-8")
    r4 = run_repo_scan(tmp_path, deep=False)
    assert r4["static_security"]["findings"][0]["finding_id"] != f0["finding_id"]


def test_daily_driver_assertion_suggestion_hooks_and_papercuts(tmp_path, capsys):
    from factoryline.cli_first_lap import (
        _print_repo_scan,
        _sarif_message,
        _suggest_assertion_diff,
        pytest_addoption,
    )
    from factoryline.redteam_bridge import _parse_args_json

    # 1. Suggested 1-line assertion diff for missed First Proof test
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_pricing.py").write_text(
        "def test_bulk():\n    total(12)\n", encoding="utf-8"
    )
    suggestion = _suggest_assertion_diff(
        tmp_path,
        {
            "test": "tests/test_pricing.py::test_bulk",
            "function": "shop/pricing.py:total",
            "mutation": {"original": "qty > 10", "broken": "qty <= 10"},
        },
    )
    assert suggestion is not None
    assert "assert total(12) == <expected>" in suggestion["diff"]

    # 2. --print-hooks prints Claude Code, Cursor, Codex, T3 Code configs
    assert main(["first-proof", "--print-hooks", "--json"]) == 0
    hooks = json.loads(capsys.readouterr().out)
    assert "PostToolUse" in hooks["claude_code"]["config"]["hooks"]
    assert "afterFileEdit" in hooks["cursor"]["config"]["hooks"]

    claude = hooks["claude_code"]["config"]["hooks"]["PreToolUse"]
    codex = hooks["codex"]["config"]["hooks"]["PreToolUse"]
    assert claude == [
        {
            "hooks": [
                {
                    "type": "command",
                    "command": "factory agent claude-pre-tool",
                    "timeout": 60,
                    "onFailure": "block",
                }
            ]
        }
    ]
    assert codex == [
        {
            "hooks": [
                {
                    "type": "command",
                    "command": "factory agent host-hook --host codex --event pre-tool",
                }
            ]
        }
    ]
    assert hooks["cursor"]["config"]["hooks"]["preToolUse"] == [
        {"command": "factory agent host-hook --host cursor --event pre-tool"}
    ]
    assert hooks["t3_code"]["provider_pre_tool"] == {
        "claude_code": hooks["claude_code"]["path"],
        "codex": hooks["codex"]["path"],
        "opencode": ".opencode/plugins/factoryline.js",
    }
    assert (
        hooks["t3_code"]["command"]
        == "factory first-proof --since HEAD --t3-checkpoint .factory/t3-checkpoint.json"
    )

    # 3. Pytest plugin registers --first-proof-changed
    added = []

    class DummyGroup:
        def addoption(self, *a, **kw):
            added.append(a[0])

    class DummyParser:
        def getgroup(self, _name):
            return DummyGroup()

    pytest_addoption(DummyParser())
    assert "--first-proof-changed" in added

    # 4. SARIF hollow-test diagnostic wording + INCOMPLETE covered/not-covered clarity
    msg = _sarif_message(
        {"code": "QUALITY_HOLLOW_TEST", "message": "Test has no assert."}
    )
    assert msg.startswith("This test would not notice a break: ")
    capsys.readouterr()
    _print_repo_scan(
        {
            "state": "INCOMPLETE",
            "verdict": "INCOMPLETE",
            "assessment": {"files_discovered": 1, "inventory_sha256": "a" * 64},
            "static_security": {
                "state": "PASS",
                "findings": [],
                "audit_coverage": {
                    "files_audited": 1,
                    "files_discovered": 1,
                    "limit": 2000,
                },
            },
            "next_actions": [],
        },
        0,
        root=".",
    )
    scan_out = capsys.readouterr().out
    assert "covered  :" in scan_out and "not cov. :" in scan_out

    # Invalid input reports its location without logging argument values.
    with pytest.raises(
        ValueError, match=r"invalid --args JSON at line 1 col \d+"
    ) as error:
        _parse_args_json('{"token": "fixture-value",}')
    assert "fixture-value" not in str(error.value)
    assert error.value.__suppress_context__
    with pytest.raises(ValueError, match="must decode to a JSON object"):
        _parse_args_json("[]")
    assert _parse_args_json(' {"enabled": true} ') == {"enabled": True}
    assert _parse_args_json("   ") == {}


def test_attach_stable_finding_ids_uses_coordinates_only_to_order_identical_spans():
    from factoryline.adoption import (
        _finding_coordinate,
        _finding_scan_order,
        attach_stable_finding_ids,
    )

    early = {"path": "app.txt", "line": 1, "column": 2, "code": "DEMO"}
    late = {**early, "column": 7}
    native = {**early, "lane_id": "native", "finding_id": "retained"}
    assert _finding_coordinate({"end_line": "unknown"}, "end_line", 1) == 1
    assert _finding_scan_order({"line": "unknown", "column": None}) == ("", 0, 0, "")
    data = {"app.txt": "sample"}
    attach_stable_finding_ids([late, native, early], file_contents=data)
    expected = [early["finding_id"], late["finding_id"]]
    assert len(set(expected)) == 2 and native["finding_id"] == "retained"
    attach_stable_finding_ids([early, late, native], file_contents=data)
    assert [early["finding_id"], late["finding_id"]] == expected


def test_first_proof_writes_a_story_comment_for_the_pull_request(tmp_path, monkeypatch):
    root = _since_repo(tmp_path)
    pricing = root / "shop" / "pricing.py"
    pricing.write_text(
        pricing.read_text(encoding="utf-8").replace("> 100", ">= 100"), encoding="utf-8"
    )
    _git(root, "commit", "-qam", "change discount")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    monkeypatch.chdir(root)
    comment = tmp_path / "out" / "comment.md"
    from factoryline.cli import main

    argv = ["first-proof", "--since", "HEAD~1", "--python", sys.executable]
    assert main([*argv, "--json", "--comment-out", str(comment)]) == 1
    body = comment.read_text(encoding="utf-8")
    assert body.startswith("<!-- factoryline-first-proof -->")
    assert "1 of 1 deliberate break slipped past your tests" in body
    assert "`discount`" in body and "`test_discount`" in body
    assert "Share on LinkedIn" in body

    assert main([*argv, "--comment-out", str(comment), "--no-share"]) == 1
    assert "Share on" not in comment.read_text(encoding="utf-8")


def test_first_proof_comment_says_nothing_to_check_when_no_test_covers_the_change(
    tmp_path, monkeypatch
):
    root = _since_repo(tmp_path)
    (root / "README.md").write_text("docs\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "docs")
    monkeypatch.chdir(root)
    comment = tmp_path / "comment.md"
    from factoryline.cli import main

    assert (
        main(["first-proof", "--since", "HEAD~1", "--comment-out", str(comment)]) == 0
    )
    assert "nothing to check in this PR" in comment.read_text(encoding="utf-8")


def test_first_proof_github_action_is_pasteable_and_privacy_safe():
    import yaml

    repo = Path(__file__).resolve().parents[1]
    action = yaml.safe_load(
        (repo / "plugins" / "github-first-proof" / "action.yml").read_text(
            encoding="utf-8"
        )
    )
    assert action["runs"]["using"] == "composite"
    assert {"base", "comment", "share", "fail-on-miss"} <= set(action["inputs"])
    assert action["inputs"]["fail-on-miss"]["default"] == "false"
    assert set(action["outputs"]) == {"verdict", "caught", "total", "comment-file"}
    steps = action["runs"]["steps"]
    assert not any("uses" in step for step in steps)
    script = "\n".join(step.get("run", "") for step in steps)
    assert "--comment-out" in script and "<!-- factoryline-first-proof -->" in script
    assert "${{" not in script
    post = next(step for step in steps if "GH_TOKEN" in step.get("env", {}))
    assert "head.repo.full_name == github.repository" in post["if"]
    assert "github-actions[bot]" in post["run"]
    assert "mktemp -d" in script and 'exit "$status"' in script
    doc = (repo / "docs" / "FIRST_USE.md").read_text(encoding="utf-8")
    assert "zrk222/code-factory/plugins/github-first-proof@" in doc


def _first_proof_action_step():
    import yaml

    repo = Path(__file__).resolve().parents[1]
    action = yaml.safe_load(
        (repo / "plugins" / "github-first-proof" / "action.yml").read_text(
            encoding="utf-8"
        )
    )
    return next(s for s in action["runs"]["steps"] if s.get("id") == "proof")


@pytest.mark.parametrize(
    ("outcomes", "expected"),
    [
        (["function_not_exercised", "caught"], "verdict=CAUGHT\ncaught=1\ntotal=1"),
        (["caught", "hollow"], "verdict=MISSED\ncaught=1\ntotal=2"),
        (
            ["test_failed_on_your_code", "timed_out"],
            "verdict=SKIPPED\ncaught=0\ntotal=0",
        ),
    ],
)
def test_first_proof_action_counts_only_real_breaks(tmp_path, outcomes, expected):
    import os
    import subprocess
    import textwrap

    run = _first_proof_action_step()["run"]
    script = textwrap.dedent(run.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0])
    out = tmp_path / "out"
    out.mkdir()
    tried = [{"outcome": outcome} for outcome in outcomes]
    (out / "result.json").write_text(
        json.dumps({"activation": {"tried": tried}}), encoding="utf-8"
    )
    (out / "comment.md").write_text("comment", encoding="utf-8")
    output, summary = tmp_path / "output", tmp_path / "summary"
    env = {
        **os.environ,
        "GITHUB_OUTPUT": str(output),
        "GITHUB_STEP_SUMMARY": str(summary),
    }
    status = "1" if "hollow" in outcomes else "0"
    result = subprocess.run(
        [sys.executable, "-I", "-", str(out), status],
        input=script,
        text=True,
        check=True,
        capture_output=True,
        env=env,
    )
    assert "verdict=" + result.stdout.strip() == expected.splitlines()[0]
    assert output.read_text(encoding="utf-8").startswith(expected + "\n")


def test_first_proof_action_is_advisory_when_the_proof_cannot_run():
    import yaml

    step = _first_proof_action_step()
    assert step["env"]["FP_FAIL_ON_MISS"] == "${{ inputs.fail-on-miss }}"
    # A run that could not start only fails the job when the user opted in;
    # otherwise the fallback comment is still posted.
    assert '[[ "$FP_FAIL_ON_MISS" == "true" ]] && exit "$status"' in step["run"]
    # GitHub runs `shell: bash` with -e; without set +e a non-zero First
    # Proof exit aborts the step before status=$? and the fallback comment.
    assert step["run"].lstrip().startswith("set +e")
    steps = yaml.safe_load(
        (
            Path(__file__).resolve().parents[1]
            / "plugins/github-first-proof/action.yml"
        ).read_text(encoding="utf-8")
    )["runs"]["steps"]
    post = next(s for s in steps if "GH_TOKEN" in s.get("env", {}))
    assert post["run"].lstrip().startswith("set +e")


def test_first_proof_suggests_a_value_assertion_for_a_type_only_test(tmp_path):
    from factoryline.cli_first_lap import _suggest_assertion_diff

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_pricing.py").write_text(
        "def test_discount():\n    assert isinstance(discount(150), bool)\n",
        encoding="utf-8",
    )
    subject = {
        "test": "tests/test_pricing.py::test_discount",
        "function": "shop/pricing.py:discount",
        "mutation": {"original": "a >= 1", "broken": "a < 1"},
    }

    suggestion = _suggest_assertion_diff(tmp_path, subject)

    assert suggestion["diff"] == (
        "-    assert isinstance(discount(150), bool)\n"
        "+    assert discount(150) == <expected>"
    )


def test_first_proof_asks_for_a_boundary_case_when_the_test_already_asserts(
    tmp_path,
):
    from factoryline.cli_first_lap import _suggest_assertion_diff

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_cart.py").write_text(
        "def test_total():\n    assert total([10, 20]) == 30\n", encoding="utf-8"
    )
    subject = {
        "test": "tests/test_cart.py::test_total",
        "function": "shop/cart.py:total",
        "mutation": {"original": "subtotal > 100", "broken": "subtotal <= 100"},
    }

    suggestion = _suggest_assertion_diff(tmp_path, subject)

    assert "`subtotal > 100`" in suggestion["hint"]
    assert "same result" in suggestion["hint"]
    assert suggestion["diff"] == (
        "+    assert total(<input where subtotal > 100 changes the result>) == <expected>"
    )
    assert suggestion["fix"] == "add a case where `subtotal > 100` changes the result"


def test_command_and_flag_typos_suggest_the_closest_match(capsys):
    from factoryline.cli import main

    with pytest.raises(SystemExit) as exit_info:
        main(["scna"])
    err = capsys.readouterr().err
    assert exit_info.value.code == 2
    assert "unknown command 'scna'" in err and "factory scan" in err
    assert len(err) < 600, "a typo must not print every command"

    with pytest.raises(SystemExit) as exit_info:
        main(["scan", "--statc-only"])
    err = capsys.readouterr().err
    assert exit_info.value.code == 2
    assert "--statc-only" in err and "did you mean --static-only?" in err

    with pytest.raises(SystemExit) as exit_info:
        main(["ops", "janitor", "guard", "--jsn"])
    err = capsys.readouterr().err
    assert exit_info.value.code == 2
    assert "factory ops janitor guard: error" in err and "did you mean --json?" in err


def test_friendly_parse_error_and_factory_parser_name_the_closest_match():
    from factoryline.cli_first_lap import FactoryParser, friendly_parse_error

    parser = FactoryParser(prog="factory")
    scan = parser.add_subparsers(dest="cmd").add_parser("scan")
    scan.add_argument("--static-only", action="store_true")
    _, unknown = parser.parse_known_args(["scan", "--statc-only"])
    assert parser.factory_argv == ["scan", "--statc-only"]
    assert unknown == ["--statc-only"]

    flag = friendly_parse_error(parser, "unrecognized arguments: --statc-only")
    assert "factory scan: error: unrecognized arguments: --statc-only; " in flag
    assert flag.endswith("did you mean --static-only?\n")
    command = friendly_parse_error(
        parser, "argument cmd: invalid choice: 'scna' (choose from 'scan')"
    )
    assert command.startswith(
        "factory: unknown command 'scna'. Did you mean: factory scan?"
    )
    other = friendly_parse_error(parser, "the following arguments are required: path")
    assert other.endswith(
        "factory: error: the following arguments are required: path\n"
    )


def test_scan_leads_with_a_plain_result_and_says_how_to_fix_each_finding(
    tmp_path, capsys
):
    from factoryline.cli import main

    (tmp_path / "ship.py").write_text(
        "import subprocess\n\n\ndef ship(order):\n"
        '    return subprocess.call("ship " + order, shell=True)\n',
        encoding="utf-8",
    )
    assert main(["scan", "--root", str(tmp_path), "--static-only"]) == 2
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[2] == "result   : 2 new findings at HIGH or above."
    assert "fix: pass the command as a list of arguments and drop shell=True" in out
    # Findings come straight after the result; the fixed legends wait for --explain.
    assert lines[3] == "static   : 1 (1 HIGH)"
    assert "HIGH SECURITY_SHELL_COMMAND ship.py:5" in out
    assert "HIGH PY-CMD-003 ship.py:5" in out
    assert out.index("static   :") < out.index("gate     :") < out.index("inventory:")
    assert "exit     : 2\n" in out and "evidence :" not in out
    assert lines[-1] == (
        "details  : factory scan . --explain adds the coverage scope, "
        "exit-code legend and evidence notes"
    )
    assert main(["scan", "--root", str(tmp_path), "--static-only", "--explain"]) == 2
    out = capsys.readouterr().out
    assert "evidence : INCOMPLETE means" in out and "1=--fail-on met" in out
    assert "details  :" not in out

    (tmp_path / "ship.py").write_text("def ship(order):\n    return order\n")
    assert main(["scan", "--root", str(tmp_path), "--static-only"]) == 0
    concise = capsys.readouterr().out.splitlines()
    assert len(concise) == 1 and "1 Python file audited" in concise[0]
    assert main(["scan", "--root", str(tmp_path), "--static-only", "--explain"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[2] == (
        "result   : No problems found in 1 Python file (static checks; coverage below)."
    )

    assert main(["scan", "--root", str(tmp_path), "--max-files", "0"]) == 2
    lines = capsys.readouterr().out.splitlines()
    assert lines[2] == "result   : The scan could not check everything; see why below."


_AUTOFIX_SOURCE = (
    "import subprocess\n\nimport yaml\n\n\n"
    "def load(path):\n"
    "    with open(path) as handle:\n"
    "        return yaml.load(handle, Loader=yaml.FullLoader)\n\n\n"
    "def listing():\n"
    '    return subprocess.run("ls -l", shell=True, check=True)\n\n\n'
    "def ship(order):\n"
    '    return subprocess.call("ship " + order, shell=True)\n\n\n'
    "def risky():\n"
    "    try:\n"
    "        return 1 / 0\n"
    "    except:\n"
    "        return None\n"
)
_AUTOFIXED_SOURCE = (
    _AUTOFIX_SOURCE.replace(
        "yaml.load(handle, Loader=yaml.FullLoader)", "yaml.safe_load(handle)"
    )
    .replace('run("ls -l", shell=True, check=True)', "run(['ls', '-l'], check=True)")
    .replace("    except:\n", "    except Exception:\n")
)
_AUTOFIX_FINDINGS = [
    {"code": "SECURITY_UNSAFE_YAML", "line": 8, "column": 15},
    {"code": "SECURITY_SHELL_COMMAND", "line": 12, "column": 11},
    {"code": "SECURITY_SHELL_COMMAND", "line": 16, "column": 11},
    {"code": "QUALITY_BARE_EXCEPT", "line": 22, "column": 4},
]


def test_safe_fix_source_rewrites_only_mechanical_findings():
    from factoryline.adoption import safe_fix_source

    fixed, applied = safe_fix_source(_AUTOFIX_SOURCE, _AUTOFIX_FINDINGS)
    assert fixed == _AUTOFIXED_SOURCE
    assert [row["line"] for row in applied] == [8, 12, 22]

    crlf = _AUTOFIX_SOURCE.replace("\n", "\r\n")
    fixed, applied = safe_fix_source(crlf, _AUTOFIX_FINDINGS)
    assert fixed == _AUTOFIXED_SOURCE.replace("\n", "\r\n") and len(applied) == 3

    # Shell builtins, shell syntax, extra arguments and stale lines stay as they are.
    for source, finding in (
        ('subprocess.run("echo hi", shell=True)\n', ("SECURITY_SHELL_COMMAND", 1, 0)),
        ('subprocess.run("npm ci", shell=True)\n', ("SECURITY_SHELL_COMMAND", 1, 0)),
        ('subprocess.run("ls *.py", shell=True)\n', ("SECURITY_SHELL_COMMAND", 1, 0)),
        ("subprocess.run(cmd, shell=True)\n", ("SECURITY_SHELL_COMMAND", 1, 0)),
        (
            'subprocess.run("ls", shell=True, **extra)\n',
            ("SECURITY_SHELL_COMMAND", 1, 0),
        ),
        ("yaml.load(a, b)\n", ("SECURITY_UNSAFE_YAML", 1, 0)),
        ("yaml.load(a, Loader=L, extra=1)\n", ("SECURITY_UNSAFE_YAML", 1, 0)),
        ("yaml.load(a)\n", ("SECURITY_UNSAFE_YAML", 2, 0)),
        ("x = (\n", ("QUALITY_BARE_EXCEPT", 1, 0)),
        ("d = y.load(s)\n", ("SECURITY_UNSAFE_YAML", 1, 4)),
        ("yaml.load(a, Loader=MyLoader)\n", ("SECURITY_UNSAFE_YAML", 1, 0)),
        ("yaml.load(a, Loader=yaml.BaseLoader)\n", ("SECURITY_UNSAFE_YAML", 1, 0)),
        ("yaml.load(a, Loader=get_loader())\n", ("SECURITY_UNSAFE_YAML", 1, 0)),
        (
            'run("mkdir out", shell=True, executable="/bin/bash")\n',
            ("SECURITY_SHELL_COMMAND", 1, 0),
        ),
        ('subprocess.run(". env.sh", shell=True)\n', ("SECURITY_SHELL_COMMAND", 1, 0)),
        ('subprocess.run("mkdir out", shell=True)\n', ("SECURITY_SHELL_COMMAND", 1, 0)),
        ('subprocess.run("ls\\xa0-l", shell=True)\n', ("SECURITY_SHELL_COMMAND", 1, 0)),
    ):
        code, line, column = finding
        rows = [{"code": code, "line": line, "column": column}]
        assert safe_fix_source(source, rows) == (source, [])


@pytest.mark.parametrize(
    "prefix, statement, code, column",
    [
        ("", "yaml.load(data, Loader=yaml.Loader)", "SECURITY_UNSAFE_YAML", 0),
        (
            "import yaml\nyaml = other\n",
            "yaml.load(data, Loader=yaml.Loader)",
            "SECURITY_UNSAFE_YAML",
            0,
        ),
        (
            "import yaml\nyaml.load = custom\n",
            "yaml.load(data, Loader=yaml.Loader)",
            "SECURITY_UNSAFE_YAML",
            0,
        ),
        (
            "import yaml\nsetattr(yaml, 'load', custom)\n",
            "yaml.load(data, Loader=yaml.Loader)",
            "SECURITY_UNSAFE_YAML",
            0,
        ),
        ("import yaml\n", "yaml.load(*data)", "SECURITY_UNSAFE_YAML", 0),
        (
            "import yaml\n",
            "yaml.load(data, Loader=yaml.Loader, other=True)",
            "SECURITY_UNSAFE_YAML",
            0,
        ),
        ("import yaml\n", "yaml.load(data, Loader=custom)", "SECURITY_UNSAFE_YAML", 0),
        (
            "import subprocess\nsubprocess = other\n",
            'subprocess.run("ls -l", shell=True)',
            "SECURITY_SHELL_COMMAND",
            0,
        ),
        (
            "import subprocess\nsubprocess.run = custom\n",
            'subprocess.run("ls -l", shell=True)',
            "SECURITY_SHELL_COMMAND",
            0,
        ),
        (
            "import subprocess\n",
            'other.run("ls -l", shell=True)',
            "SECURITY_SHELL_COMMAND",
            0,
        ),
        (
            "import subprocess\n",
            'subprocess.run("ls -l", shell=True, executable="custom")',
            "SECURITY_SHELL_COMMAND",
            0,
        ),
        (
            "import subprocess\n",
            'subprocess.run("command.cmd arg", shell=True)',
            "SECURITY_SHELL_COMMAND",
            0,
        ),
        (
            "import subprocess\n",
            'subprocess.run(["echo"], shell=True)',
            "SECURITY_SHELL_COMMAND",
            0,
        ),
        (
            "import subprocess\n",
            'subprocess.run("bash -c command", shell=True)',
            "SECURITY_SHELL_COMMAND",
            0,
        ),
        (
            "Exception = other\ntry:\n    work()\n",
            "except:\n    pass",
            "QUALITY_BARE_EXCEPT",
            0,
        ),
        (
            "from custom import Exception\ntry:\n    work()\n",
            "except:\n    pass",
            "QUALITY_BARE_EXCEPT",
            0,
        ),
        (
            "def work(Exception):\n    try:\n        run()\n",
            "    except:\n        pass",
            "QUALITY_BARE_EXCEPT",
            4,
        ),
    ],
)
def test_safe_fix_source_refuses_ambiguous_bindings(prefix, statement, code, column):
    from factoryline.adoption import safe_fix_source

    source = prefix + statement + "\n"
    finding = {"code": code, "line": prefix.count("\n") + 1, "column": column}
    assert safe_fix_source(source, [finding]) == (source, [])


def test_scan_fix_batches_unique_lines_and_refuses_ambiguous_edits(monkeypatch):
    from factoryline import repair_loop as review

    original, calls = review.safe_fix_source, []

    def trace(source, rows):
        calls.append(len(rows))
        return original(source, rows)

    monkeypatch.setattr(review, "safe_fix_source", trace)
    rows = [*_AUTOFIX_FINDINGS, _AUTOFIX_FINDINGS[0]]
    changes = review._line_fixes(_AUTOFIX_SOURCE.encode(), rows)
    assert calls == [3]
    assert [r["line"] for r in changes] == [12, 22]


def test_scan_fix_reviews_mechanical_rewrites_through_one_writer(
    tmp_path, monkeypatch, capsys
):
    from factoryline import cli_review_surfaces as review
    from factoryline.cli import main
    from factoryline.protocol import _scan_findings

    monkeypatch.setattr(review.Path, "home", lambda: tmp_path / "user")
    root = tmp_path / "code"
    root.mkdir()
    target = root / "demo.py"
    target.write_text(_AUTOFIX_SOURCE, encoding="utf-8")
    original = target.read_bytes()
    flags = ["scan", "--root", str(root), "--static-only"]

    assert main(flags) == 2
    assert (
        "fixes    : 3 safe fixes ready; review them with factory scan --fix"
        in capsys.readouterr().out
    )

    # Agents get the same reviewed edits as data, and nothing is written.
    assert main(flags + ["--fix", "--json"]) == 2
    proposed = json.loads(capsys.readouterr().out)["proposed_fixes"]
    assert sorted((row["line"], row["rule"]) for row in proposed) == [
        (8, "SECURITY_UNSAFE_YAML"),
        (12, "SECURITY_SHELL_COMMAND"),
        (22, "QUALITY_BARE_EXCEPT"),
    ]
    assert all(row["finding_id"] and row["source_sha256"] for row in proposed)
    assert target.read_bytes() == original

    # Writing stays with a person at a terminal, after Enter, and undo restores it.
    assert main(flags + ["--fix"]) == 2
    assert "require an interactive terminal" in capsys.readouterr().err
    monkeypatch.setattr(review.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(review.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(review, "_review_key", lambda: "q")
    assert main(flags + ["--fix"]) == 2
    assert target.read_bytes() == original
    capsys.readouterr()
    monkeypatch.setattr(review, "_review_key", lambda: "\r")
    assert main(flags + ["--fix"]) == 2
    out = capsys.readouterr().out
    assert "yaml.safe_load(handle)" in out
    assert "except Exception no longer catches KeyboardInterrupt" in out
    assert target.read_text(encoding="utf-8") == _AUTOFIXED_SOURCE
    assert main(flags + ["--json"]) == 2
    rows = _scan_findings(json.loads(capsys.readouterr().out))
    assert [row["code"] for row in rows] == ["SECURITY_SHELL_COMMAND"]
    assert main(["undo", "--root", str(root)]) == 0
    assert target.read_bytes() == original


def test_scan_result_line_leaves_out_findings_a_baseline_accepted():
    from factoryline.cli_first_lap import _scan_result_line

    finding = {"finding_id": "a" * 64, "code": "SECURITY_SHELL_COMMAND"}
    result = {
        "state": "BLOCKED",
        "verdict": "BLOCKED",
        "static_security": {"findings": [{**finding, "severity": "HIGH"}]},
    }
    assert _scan_result_line(result)[0].startswith("1 problem to fix")
    result["gate"] = {"decision": "PASS", "accepted_findings": [finding]}
    assert _scan_result_line(result)[0] == (
        "No new problems; 1 accepted by the baseline."
    )
    result["gate"]["decision"] = "BLOCKED"
    assert _scan_result_line(result)[0].startswith("The scan could not check")


def test_first_proof_asks_for_the_exact_value_when_the_assert_is_weak(tmp_path):
    from factoryline.cli_first_lap import _suggest_assertion_diff

    (tmp_path / "tests").mkdir()
    subject = {
        "test": "tests/test_cart.py::test_total",
        "function": "shop/cart.py:total",
        "mutation": {"original": "subtotal > 100", "broken": "subtotal <= 100"},
    }
    for weak in ("total([10]) > 0", "total([10]) is not None", "total([10])"):
        (tmp_path / "tests" / "test_cart.py").write_text(
            f"def test_total():\n    assert {weak}\n", encoding="utf-8"
        )
        suggestion = _suggest_assertion_diff(tmp_path, subject)
        assert (
            suggestion["fix"] == "compare `total([10])` with its exact expected value"
        )
        assert suggestion["diff"].endswith("+    assert total([10]) == <expected>")


def test_discovery_review_suggests_only_matching_safe_root_paths(tmp_path, capsys):
    from factoryline.cli_bootstrap import main

    def discover(*flags):
        assert main(["first-proof", "--root", str(tmp_path), "--discover", *flags]) == 0
        return capsys.readouterr().out

    for name in (
        "pricing.ts",
        "price.test.ts",
        "shipping.go",
        "shipping_test.go",
        "other_spec.rb",
    ):
        (tmp_path / name).touch()
    manifest = (
        Path(__file__).resolve().parents[1] / "examples/first-proof-ts/mutant.json"
    )
    ts = tmp_path / "mutant.json"
    ts.write_bytes(manifest.read_bytes())
    native = tmp_path / "review.json"
    native.write_text(
        json.dumps(
            dict(
                schema="factory.native-mutant.v1",
                language="go",
                source_path="shipping.go",
                test_path="shipping_test.go",
                test_name="TestFree",
                original="total >= 50",
                replacement="total > 50",
            )
        )
    )
    packet = json.loads(discover("--json"))
    assert packet["executed"] is False
    rows = {row["language"]: row for row in packet["routes"]}
    assert rows["Go"]["command"].endswith("--native-manifest review.json")
    assert rows["JavaScript/TypeScript"]["command"].endswith(
        "--typescript-manifest mutant.json"
    )
    assert rows["Ruby"]["command"].endswith(" PATH")
    assert all(row["status"] == "MANIFEST_REQUIRED" for row in rows.values())
    assert "Review" in discover() and "--typescript-manifest mutant.json" in discover()
    (tmp_path / "shipping_test.go").unlink()
    no_go = json.loads(discover("--json"))
    assert no_go["routes"] and all(
        "review.json" not in row["command"] for row in no_go["routes"]
    )
    (tmp_path / "shipping_test.go").touch()
    ts.write_bytes(b" " * 64001 + manifest.read_bytes())
    native.write_text(native.read_text().replace("shipping.go", "../shipping.go"))
    assert all(
        row["command"].endswith(" PATH")
        for row in json.loads(discover("--json"))["routes"]
    )


def test_polyglot_inventory_never_executes_and_mine_does_not_claim_sample(
    tmp_path, capsys, monkeypatch
):
    import os
    from factoryline.cli import main

    for filename in (
        "price.test.ts",
        "PriceTest.kt",
        "CartTests.swift",
        "tax_test.go",
        "tests.rs",
        "BillTest.php",
        "cart_spec.rb",
        "CartTest.java",
    ):
        (tmp_path / filename).touch()
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "ignored.test.ts").touch()
    (tmp_path / "mutant.json").write_text("not a reviewed manifest", encoding="utf8")
    walk = os.walk
    calls = []

    def counted(*args, **kwargs):
        calls.append(1)
        return walk(*args, **kwargs)

    monkeypatch.setattr(os, "walk", counted)
    base = ["first-proof", "--root", str(tmp_path)]
    assert main([*base, "--discover", "--json"]) == 0
    packet = json.loads(capsys.readouterr().out)
    assert packet["executed"] is False
    assert {r["language"] for r in packet["routes"]} == {
        "JavaScript/TypeScript",
        "Go",
        "Java",
        "PHP",
        "Ruby",
        "Kotlin",
        "Swift",
        "Rust",
    }
    assert all(
        r["file_hints"] == 1 and r["status"] == "MANIFEST_REQUIRED"
        for r in packet["routes"]
    )
    calls.clear()
    assert main([*base, "--mine"]) == 2
    text = capsys.readouterr().out
    assert "--native-manifest" in text and "--typescript-manifest" in text
    assert "built-in sample" not in text and len(calls) == 1
    assert main([*base, "--mine", "--json"]) == 2
    assert json.loads(capsys.readouterr().err)["routes"] == packet["routes"]
    assert (
        main([*base, "--discover", "--native-manifest", "mutant.json", "--json"]) == 2
    )
    assert json.loads(capsys.readouterr().err)["code"] == "E_FIRST_PROOF_SELECTION"
    # The CLI records its lifecycle even on a rejected invocation.
    assert all(
        path.is_relative_to(tmp_path / ".factory" / "ops" / "lifecycle")
        for path in (tmp_path / ".factory").rglob("*")
        if path.is_file()
    )


def test_scoped_discovery_prioritizes_changed_module_without_hiding_omissions(
    tmp_path, monkeypatch
):
    from factoryline import adoption

    monkeypatch.setattr(adoption, "FIRST_PROOF_MAX_TEST_FILES", 1)
    for name in ("apple", "zebra"):
        (tmp_path / f"{name}.py").write_text(
            "def price(total):\n    return total >= 75\n"
        )
        (tmp_path / f"test_{name}.py").write_text(
            f"from {name} import price\ndef test_price():\n    assert price(75)\n"
        )
    candidates, survey = adoption._proof_selection(tmp_path, {"zebra.py": {2}})
    assert candidates[0]["nodeid"] == "test_zebra.py::test_price"
    assert survey["omitted_python_files"] == 1
    assert "--mine" in str(adoption._discovery_error(survey, None, "HEAD", {}))
    files, survey = adoption._first_proof_inventory(
        tmp_path, changed={"test_zebra.py": {1}}
    )
    assert [p.name for p in files] == ["test_zebra.py"]
    assert survey["omitted_python_files"] == 1
    files, survey = adoption._first_proof_inventory(
        tmp_path, changed={"unknown.py": {1}}
    )
    assert [p.name for p in files] == ["test_apple.py"]
    assert survey["omitted_python_files"] == 1


def test_scoped_discovery_finds_unconventional_test_name(tmp_path):
    from factoryline import adoption

    (tmp_path / "price.py").write_text("def price(x):\n    return x >= 1\n")
    (tmp_path / "test_contract.py").write_text(
        "from price import price\ndef test_price():\n    assert price(1)\n"
    )
    candidates, survey = adoption._proof_selection(tmp_path, {"price.py": {2}})
    assert candidates[0]["nodeid"] == "test_contract.py::test_price"
    assert survey["omitted_python_files"] == 0


def test_scoped_empty_change_does_not_run_an_unrelated_test(tmp_path, monkeypatch):
    from factoryline import adoption

    (tmp_path / "price.py").write_text("def price(x):\n    return x >= 1\n")
    (tmp_path / "test_price.py").write_text(
        "from price import price\ndef test_price():\n    assert price(1)\n"
    )
    candidates, survey = adoption._proof_selection(tmp_path, {})
    assert candidates == []
    assert survey["omitted_python_files"] == 0


def _price_repo(root: Path) -> None:
    (root / "price.py").write_text(
        "def price(total):\n    return total >= 75\n\n\n"
        "def free(total):\n    return total == 0\n",
        encoding="utf-8",
    )
    (root / "test_price.py").write_text(
        "from price import price\nimport price as p\n\n\n"
        "def test_price():\n    assert price(75)\n    assert price(75)\n\n\n"
        "def test_free():\n    assert p.free(0)\n",
        encoding="utf-8",
    )


def test_first_proof_cache_gives_the_same_pick_without_parsing_again(
    tmp_path, monkeypatch
):
    import ast

    repo, store = tmp_path / "repo", tmp_path / "store"
    repo.mkdir()
    _price_repo(repo)
    # Both filenames match price.py. The first file has no relevant calls.
    (repo / "other.py").write_text(
        "def other(n):\n    return n > 0\n", encoding="utf-8"
    )
    (repo / "price_test.py").write_text(
        "from other import other\n\ndef test_other():\n    assert other(1)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv(FIRST_PROOF_CACHE_ENV, "off")
    plain = _proof_selection(repo, {"price.py": {2}})
    assert [item["function"] for item in plain[0]] == ["price"]
    monkeypatch.setenv(FIRST_PROOF_CACHE_ENV, str(store))
    cold = _proof_selection(repo, {"price.py": {2}})
    assert cold == plain
    assert len(list(store.glob("*.json"))) == 3

    def no_parse(*args, **kwargs):
        raise AssertionError("a warm run must not parse")

    with monkeypatch.context() as patch:
        patch.setattr(ast, "parse", no_parse)
        assert _proof_selection(repo, {"price.py": {2}}) == plain

    from factoryline.adoption import FIRST_PROOF_MAX_CANDIDATES

    assert _proof_selection(repo, changed={})[0] == []
    unfiltered, _ = _proof_selection(repo, changed=None)
    assert "other.py" in {row["module_file"] for row in unfiltered}
    assert {row["module_file"] for row in cold[0]} == {"price.py"}

    # Spread candidates across files. A single oversized batch masks an early break.
    batch = tmp_path / "batch"
    batch.mkdir()
    limit = FIRST_PROOF_MAX_CANDIDATES
    assert limit == 40
    (batch / "batch.py").write_text(
        "".join(f"def item_{i}(): return {i}\n" for i in range(limit + 2)),
        encoding="utf-8",
    )
    for part, indices in enumerate(
        (range(limit // 2), range(limit // 2, limit), range(limit, limit + 2))
    ):
        (batch / f"test_batch_{part}.py").write_text(
            "import batch\n"
            + "".join(
                f"def test_{i}(): assert batch.item_{i}() == {i}\n" for i in indices
            ),
            encoding="utf-8",
        )
    changed = {"batch.py": set(range(1, limit + 3))}
    from factoryline import adoption

    visited = []
    collect = adoption._first_proof_test_candidates

    def record(root, path, *args):
        visited.append(path.name)
        return collect(root, path, *args)

    monkeypatch.setattr(adoption, "_first_proof_test_candidates", record)
    scoped = _proof_selection(batch, changed=changed)
    assert visited == ["test_batch_0.py", "test_batch_1.py"]
    selected, _ = scoped
    assert len(selected) == limit
    assert {row["module_file"] for row in selected} == {"batch.py"}
    assert {row["function"] for row in selected} == {f"item_{i}" for i in range(limit)}
    with monkeypatch.context() as patch:
        patch.setattr(ast, "parse", no_parse)
        assert _proof_selection(batch, changed=changed) == scoped


def test_first_proof_cache_reads_an_edited_test_afresh(tmp_path, monkeypatch):
    monkeypatch.setenv(FIRST_PROOF_CACHE_ENV, str(tmp_path / "store"))
    repo = tmp_path / "repo"
    repo.mkdir()
    _price_repo(repo)
    assert _proof_selection(repo, {"price.py": {6}})[0][0]["function"] == "free"
    (repo / "test_price.py").write_text(
        "from price import price\n\n\ndef test_price():\n    assert price(75)\n",
        encoding="utf-8",
    )
    assert _proof_selection(repo, {"price.py": {6}})[0] == []


def test_first_proof_cache_rebuilds_a_damaged_entry(tmp_path, monkeypatch):
    store = tmp_path / "store"
    monkeypatch.setenv(FIRST_PROOF_CACHE_ENV, str(store))
    repo = tmp_path / "repo"
    repo.mkdir()
    _price_repo(repo)
    expected = _proof_selection(repo, {"price.py": {2}})
    for entry in store.glob("*.json"):
        entry.write_text('{"digest": "other", "facts": null}', encoding="utf-8")
    assert _proof_selection(repo, {"price.py": {2}}) == expected
    for entry in store.glob("*.json"):
        entry.write_text("not json", encoding="utf-8")
    assert _proof_selection(repo, {"price.py": {2}}) == expected


def test_first_proof_cache_off_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv(FIRST_PROOF_CACHE_ENV, "off")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "local"))
    repo = tmp_path / "repo"
    repo.mkdir()
    _price_repo(repo)
    assert _proof_selection(repo, {"price.py": {2}})[0]
    assert not (tmp_path / "local").exists()


def test_first_proof_cache_stays_within_its_byte_budget(tmp_path, monkeypatch):
    from factoryline import adoption

    store = tmp_path / "store"
    monkeypatch.setenv(FIRST_PROOF_CACHE_ENV, str(store))
    store.mkdir()
    for index in range(10):
        old = store / f"old-{index}.json"
        old.write_text("x" * 100, encoding="utf-8")
        os.utime(old, (index, index))
    monkeypatch.setattr(adoption, "FIRST_PROOF_CACHE_MAX_BYTES", 800)
    repo = tmp_path / "repo"
    repo.mkdir()
    _price_repo(repo)
    _proof_selection(repo, {"price.py": {2}})
    sizes = [entry.stat().st_size for entry in store.iterdir()]
    assert sum(sizes) <= 600
    assert not (store / "old-0.json").exists()


def test_call_records_keep_first_occurrences_in_walk_order() -> None:
    import ast

    tree = ast.parse("def test_x():\n    f(1)\n    g.h(2)\n    f(3)\n    g.h(f(4))\n")
    assert _call_records(tree.body[0]) == [["n", "f"], ["a", "g.*", "h"]]


def test_first_proof_filters_scope_before_candidate_limit_and_reports_truncation(
    tmp_path, monkeypatch, capsys
):
    from factoryline import adoption
    from factoryline.cli import main

    monkeypatch.setattr(adoption, "FIRST_PROOF_MAX_CANDIDATES", 1)
    for name in ("apple", "zebra"):
        (tmp_path / f"{name}.py").write_text(
            "def price(total):\n    return total >= 75\n", encoding="utf8"
        )
        (tmp_path / f"test_{name}.py").write_text(
            f"from {name} import price\ndef test_price():\n    assert price(75)\n",
            encoding="utf8",
        )
    changed = {"zebra.py": {2}}
    [found] = adoption._first_proof_candidates_for_lines(tmp_path, changed)
    assert found["nodeid"] == "test_zebra.py::test_price"
    monkeypatch.setattr(adoption, "FIRST_PROOF_MAX_TEST_FILES", 1)
    candidates, survey = adoption._proof_selection(
        tmp_path, test="test_zebra.py::test_price"
    )
    assert candidates == [
        dict((k, v) for k, v in found.items() if k != "changed_lines")
    ]
    assert survey["omitted_python_files"] == 0
    monkeypatch.setattr(adoption, "first_proof_changed_lines", lambda *args: changed)
    comment = tmp_path / "comment.md"
    assert (
        main(
            [
                "first-proof",
                "--root",
                str(tmp_path),
                "--since",
                "HEAD",
                "--json",
                "--comment-out",
                str(comment),
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["activation"]["marker"] == "TEST_CAUGHT_BREAK"
    assert "nothing to check" not in comment.read_text(encoding="utf8")


def test_scan_human_baseline_distinguishes_raw_findings_from_gate(tmp_path, capsys):
    (tmp_path / "app.py").write_text(_GATE_SOURCE, encoding="utf-8")
    scan = ["scan", str(tmp_path), "--static-only"]
    assert main([*scan, "--update-baseline", "--owner", "o", "--reason", "known"]) == 0
    capsys.readouterr()
    assert main(scan) == 0
    out = capsys.readouterr().out
    assert "No new problems; 2 accepted by the baseline." in out
    assert (
        "gate     : PASS" in out
        and "before baseline: state BLOCKED, verdict BLOCKED" in out
    )
    assert "why      : BLOCKED" not in out and "verdict  : BLOCKED" not in out

    (tmp_path / "new.py").write_text("def load(text):\n    return eval(text)\n")
    assert main([*scan, "--fail-on", "high"]) == 1
    out = capsys.readouterr().out
    assert "1 new finding at HIGH or above; 2 accepted by the baseline." in out
    assert "gate     : FAIL" in out and "1 HIGH finding at new.py:2" in out
    assert main([*scan, "--fail-on", "critical"]) == 0
    out = capsys.readouterr().out
    assert "1 new finding below the CRITICAL threshold" in out
    assert "why      : BLOCKED" not in out

    assert main([*scan, "--max-files", "1"]) == 2
    out = capsys.readouterr().out
    assert "could not check everything" in out and "gate     : BLOCKED" in out
    assert "2 Python files exceed the scan limit" in out


def test_daily_repair_and_undo_with_recheck(tmp_path, monkeypatch, capsys):
    from factoryline import cli_review_surfaces as review

    user = tmp_path / "profile"
    root = tmp_path / "service"
    root.mkdir()
    monkeypatch.setattr(review.Path, "home", lambda: user)
    file = root / "client.py"
    source = b'import subprocess\r\nimport requests\r\nsubprocess.run(["whoami"], shell=True)\r\nresponse = requests.get(url)\r\n'
    file.write_bytes(source)
    argv = ["scan", "--root", str(root), "--static-only"]
    assert main(argv) == 2
    capsys.readouterr()
    assert main(["explain", "SECURITY_SHELL_COMMAND", "--root", str(root)]) == 0
    out = capsys.readouterr().out
    assert (
        "client.py:3" in out and "subprocess.run" in out and "owner and reason" in out
    )
    assert main(argv + ["--fix"]) == 2
    assert "interactive" in capsys.readouterr().err
    assert file.read_bytes() == source
    monkeypatch.setattr(review.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(review.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(review, "_review_key", lambda: "\r")
    assert main(argv + ["--fix"]) == 0
    out = capsys.readouterr().out
    assert "- subprocess.run" in out and "Rechecking" in out and "timeout=10" in out
    assert file.read_bytes() == source.replace(b"True", b"False").replace(
        b"(url)", b"(url, timeout=10)"
    )
    undo = ["undo", "--root", str(root)]
    after = file.read_bytes()
    file.write_bytes(after + b"# user edit\r\n")
    assert main(undo) == 2
    assert file.read_bytes().endswith(b"# user edit\r\n")
    file.write_bytes(after)
    assert main(undo) == 0
    assert file.read_bytes() == source
    assert main(undo) == 2


def test_daily_review_refuses_ambiguous_or_drifted_source(tmp_path):
    from factoryline import cli_coordination as coordination
    from factoryline import cli_review_surfaces as review
    import hashlib

    path = tmp_path / "a.py"
    raw = b'import requests\nimport subprocess\nrequests = client\nrequests.get(url)\nsubprocess.run(["echo","hi"],shell=True)\n'
    path.write_bytes(raw)
    source = dict(path="a.py", sha256=hashlib.sha256(raw).hexdigest())
    assert list(review._source_edits(tmp_path, source, {})) == []
    path.write_bytes(raw + b"# drift")
    with pytest.raises(ValueError, match="stale"):
        list(review._source_edits(tmp_path, source, {}))
    with pytest.raises(ValueError):
        coordination._review_target(tmp_path, "../other.py")
    with pytest.raises(ValueError):
        review._apply_reviewed(tmp_path, [dict(path="a.py", sha=source["sha256"])])
    assert path.read_bytes() == raw + b"# drift"


def test_daily_review_policy_and_history(tmp_path, monkeypatch, capsys):
    from factoryline import cli_review_surfaces as review

    monkeypatch.setattr(review.Path, "home", lambda: tmp_path / "user")
    root = tmp_path / "repo"
    root.mkdir()
    flags = ["--root", str(root)]
    assert main(["config-init", *flags]) == 0
    assert main(["config-init", *flags]) == 2
    target = root / "factory.toml"
    assert target.exists()
    assert main(["undo", *flags]) == 0
    assert not target.exists()
    target.write_text(
        '[scan]\nfail_on="medium"\nignore_paths=["generated/**"]\n', encoding="utf-8"
    )
    (root / "source.py").write_text("value=1\n", encoding="utf-8")
    capsys.readouterr()
    argv = ["scan", "--static-only", *flags]
    assert main(argv + ["--json"]) == 0
    assert json.loads(capsys.readouterr().out)["gate"]["threshold"] == "MEDIUM"
    assert main(argv + ["--fail-on", "low", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["gate"]["threshold"] == "LOW"
    assert main(argv) == 0
    assert len(capsys.readouterr().out.strip().splitlines()) == 1
    assert main(argv + ["--explain"]) == 0
    assert "Python audited" in capsys.readouterr().out
    (root / "source.py").write_text(_GATE_SOURCE, encoding="utf-8")
    target.write_text('[scan]\nfail_on="critical"\n', encoding="utf-8")
    assert main(argv + ["--json"]) == 2
    captured = capsys.readouterr()
    gate = json.loads(captured.out)["gate"]
    assert (gate["threshold"], gate["decision"]) == ("HIGH", "FAIL")
    assert "--fail-on critical" in captured.err
    assert main(argv + ["--fail-on", "critical", "--json"]) == 0
    captured = capsys.readouterr()
    gate = json.loads(captured.out)["gate"]
    assert (gate["threshold"], gate["decision"]) == ("CRITICAL", "PASS")
    assert "cannot raise" not in captured.err
    target.write_text('[scan]\nfail_on="off"\n', encoding="utf-8")
    assert main(argv) == 2
    assert "factory.toml" in capsys.readouterr().err


def test_daily_review_terminal_output_sanitizes_untrusted_text(
    tmp_path, monkeypatch, capsys
):
    from argparse import Namespace

    from factoryline import cli_first_lap, cli_review_surfaces as review

    monkeypatch.setattr(review.Path, "home", lambda: tmp_path / "user")
    path = "foo\x1b[2J\u202e.py"
    finding = {"severity": "HIGH", "code": "RULE", "path": path}
    cli_first_lap._print_scan_blocking_reason({"findings": [finding]}, {})
    review._remember_findings(tmp_path, [finding], {})
    review._explain_review(Namespace(report=None, finding="RULE"), tmp_path)

    def refusal(*_args):
        raise OSError(path)

    monkeypatch.setattr(review, "review_scan", refusal)
    monkeypatch.setattr(
        cli_first_lap, "_execute_scan_request", lambda *_args: ({}, 0, True)
    )
    assert cli_first_lap._review_and_scan(Namespace(fix=True), True, None)[1] == 2
    output = capsys.readouterr()
    assert output.out.count("foo?[2J?.py") == 2
    assert "foo?[2J?.py" in output.err
    assert not any(char in output.out + output.err for char in "\x1b\u202e")


def test_daily_triage_accepts_only_selected_row_and_undo(tmp_path, monkeypatch, capsys):
    from factoryline import cli_review_surfaces as review

    monkeypatch.setattr(review.Path, "home", lambda: tmp_path / "user")
    root = tmp_path / "code"
    root.mkdir()
    file = root / "run.py"
    file.write_text(
        'import subprocess\nsubprocess.run(["whoami"], shell=True)\nsubprocess.run(["date"], shell=True)\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(review.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(review.sys.stdout, "isatty", lambda: True)
    keys = iter(["down", "up", "a", "s", "\r"])
    replies = iter(["owner", "legacy reviewed", ""])
    monkeypatch.setattr(review, "_review_key", lambda: next(keys))
    monkeypatch.setattr("builtins.input", lambda _: next(replies))
    flags = ["--root", str(root)]
    assert main(["scan", "--static-only", "--triage", *flags]) == 2
    target = root / ".factory/scan-baseline.json"
    rows = json.loads(target.read_bytes())["entries"]
    assert (
        len(rows) == 1
        and rows[0]["owner"] == "owner"
        and rows[0]["reason"] == "legacy reviewed"
    )
    assert main(["undo", *flags]) == 0
    assert not target.exists()


def test_daily_pulse_limits_and_week(tmp_path, monkeypatch, capsys):
    from factoryline import live_activity as live

    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    with live.app_scope("qa"):
        folder = live.live_directory(tmp_path, create=True)
        op = live.LiveOperation(folder, "factory", "scan", "vscode")
        assert live.live_pulse(tmp_path)["latest"]["state"] == "running"
        op.record(status="finished", exit_code=2)
        view = live.live_pulse(tmp_path)
        assert view["latest"]["state"] == "red"
        assert set(view["latest"]) == {
            "action",
            "id",
            "elapsed_ms",
            "state",
            "started_ms",
        }
        op = live.LiveOperation(folder, "factory", "scan", "vscode")
        op.record(status="finished", exit_code=0)
        assert live.live_pulse(tmp_path)["latest"]["state"] != "green"
    for flag in ([], ["--week"]):
        assert main(["pulse", "--app", "qa", "--root", str(tmp_path), *flag]) == 0
        assert len(capsys.readouterr().out.strip().splitlines()) == 1


def test_review_scan_keeps_existing_file_on_cancel_and_invalid_baseline(
    tmp_path, monkeypatch
):
    from argparse import Namespace
    from factoryline import cli_review_surfaces as review
    from factoryline.first_lap import SCAN_BASELINE_SCHEMA

    monkeypatch.setattr(review.Path, "home", lambda: tmp_path / "settings")
    current = tmp_path / "app.py"
    raw = b"import requests\nrequests.get(url)\n"
    current.write_bytes(raw)
    result = dict(
        static_security=dict(
            findings=[], sources=[dict(path="app.py", sha256=review._edit_digest(raw))]
        )
    )
    monkeypatch.setattr(review, "_review_key", lambda: "n")
    assert review.review_scan(Namespace(root=tmp_path, triage=False), result) is False
    assert current.read_bytes() == raw
    baseline = tmp_path / "review.json"
    document = {"schema": SCAN_BASELINE_SCHEMA, "entries": []}
    assert (
        review.write_review_baseline(tmp_path, "review.json", document, None)
        == baseline
    )
    saved = baseline.read_bytes()
    with pytest.raises(ValueError, match="changed"):
        review.write_review_baseline(tmp_path, "review.json", document, None)
    assert saved == baseline.read_bytes()


def test_daily_review_rolls_back_partial_batch_and_recovers(tmp_path, monkeypatch):
    from factoryline import cli_coordination as review

    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.setattr(review.Path, "home", lambda: tmp_path / "home")
    for name in ("one.py", "two.py"):
        (root / name).write_bytes(b"a\n")
    review._write_reviewed(root, "factory.toml", None, b"[scan]\n")
    writes = [(f, b"a\n", b"b\n") for f in ("one.py", "two.py")]
    replace = review._replace_review

    def interrupt(root, name, before, after):
        if name == "two.py":
            raise OSError("test save failure")
        return replace(root, name, before, after)

    monkeypatch.setattr(review, "_replace_review", interrupt)
    with pytest.raises(OSError, match="save failure"):
        review._write_batch(root, writes)
    assert all((root / name).read_bytes() == b"a\n" for name, _, _ in writes)
    review._undo_review(root)
    assert not (root / "factory.toml").exists()
    monkeypatch.setattr(review, "_replace_review", replace)
    review._write_batch(root, writes)
    review._undo_review(root)
    assert all((root / name).read_bytes() == b"a\n" for name, _, _ in writes)
    assert review._display_value("\x1b\u202efile.py") == "??file.py"


def test_review_approval_requires_current_scan_and_denies_links(tmp_path, monkeypatch):
    from factoryline import cli_coordination as coordination
    from factoryline import cli_review_surfaces as review
    from argparse import Namespace
    from factoryline.adoption import run_repo_scan

    root = tmp_path / "repo"
    root.mkdir()
    path = root / "run.py"
    path.write_bytes(b'import subprocess\nsubprocess.run(["whoami"],shell=True)\n')
    result = run_repo_scan(root, deep=False)
    row = result["static_security"]["findings"][0]
    path.write_bytes(b"changed=True\n")
    replies = iter(["owner", "reason", ""])
    monkeypatch.setattr("builtins.input", lambda _: next(replies))
    with pytest.raises(ValueError, match="changed"):
        review._accept_selected(
            root,
            Namespace(no_baseline=False, baseline=None),
            result,
            {row["finding_id"]},
        )
    assert not (root / ".factory/scan-baseline.json").exists()
    alias = root / "alias.py"
    alias.hardlink_to(path)
    with pytest.raises(ValueError, match="single regular"):
        coordination._review_target(root, "alias.py")


def test_scan_recheck_review_never_writes_or_suppresses_and_keeps_attribution(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli import main

    monkeypatch.setattr(Path, "home", lambda: tmp_path / "operator")
    root = tmp_path / "app"
    root.mkdir()
    source = root / "app.py"
    source.write_text("def run(value):\n    return eval(value)\n")
    flags = [
        "scan",
        str(root),
        "--static-only",
        "--json",
        "--no-fast-checks",
        "--update-baseline",
        "--owner",
        "dev",
        "--reason",
        "observed",
    ]
    assert main(flags) == 0
    capsys.readouterr()
    baseline = root / ".factory/scan-baseline.json"
    before = baseline.read_bytes()
    assert main(flags + ["--recheck-review"]) != 0
    blocked = json.loads(capsys.readouterr().out)
    assert (
        blocked["gate"]["decision"] != "PASS" and blocked["static_security"]["findings"]
    )
    source.write_text("def run(value):\n    return int(value)\n")
    assert main(flags + ["--recheck-review"]) == 0
    assert json.loads(capsys.readouterr().out)["static_security"]["state"] == "CLEAN"
    assert main(flags[:-1] + ["wrong", "--recheck-review"]) == 2
    with pytest.raises(SystemExit) as refused:
        main(flags + ["--recheck-review", "--fix"])
    assert refused.value.code == 2
    assert baseline.read_bytes() == before


def test_review_recheck_links_only_clean_receipt_to_matching_blocked_review(tmp_path):
    from factoryline import live_activity as live, compat_sha

    args = [
        "scan",
        "--static-only",
        "--update-baseline",
        "--owner",
        "dev",
        "--reason",
        "seen",
    ]
    prev = live.retry_target(tmp_path, "factory", "scan", args)
    op = live.LiveOperation(
        live.live_directory(tmp_path, create=True),
        "factory",
        "scan",
        "codex",
        scan_scope=lambda target: "a" * 64,
        target=live.retry_target(
            tmp_path, "factory", "scan", args + ["--recheck-review"]
        ),
    )
    op.record(status="finished", exit_code=0)
    row = live._operation_fields(live.live_record(op.path))
    clean = dict(
        row,
        exit_code=0,
        observations=0,
        verdict="STATIC_CLEAN",
        receipt_sha256="a" * 64,
    )
    old = dict(
        row,
        target_sha256=compat_sha(prev),
        verdict="BLOCK",
        observations=1,
        receipt_sha256="b" * 64,
        started_at="2025-01-01T00:00:00+00:00",
        heartbeat_at="2025-01-01T00:00:01+00:00",
    )
    for new, prior, ok in [
        (clean, old, True),
        (dict(clean, observations=1), old, False),
        (dict(clean, verdict="INCOMPLETE"), old, False),
        (dict(clean, receipt_sha256=None), old, False),
        (clean, dict(old, exit_code=2), False),
        (clean, dict(old, host="another-editor"), False),
        (clean, dict(old, receipt_sha256=None), False),
        (clean, dict(old, target_sha256="c" * 64), False),
        (clean, dict(old, heartbeat_at="2099-01-01T00:00:00+00:00"), False),
    ]:
        attempt = prior.copy()
        live._command_activity([new.copy(), attempt])
        assert attempt["resolved"] is ok


def test_reviewed_scan_inputs_reject_mismatched_dispute(tmp_path, monkeypatch):
    from argparse import Namespace
    from factoryline import first_lap

    args = Namespace(
        update_baseline=True,
        deep=False,
        json=True,
        sarif_out=None,
        root=tmp_path,
        recheck_review=True,
        dispute=["b" * 64],
        owner="dev",
        reason="test",
        ticket=None,
        approver="boss",
    )
    entry = dict(
        finding_id="a" * 64,
        owner="dev",
        reason="test",
        approver="boss",
        disposition="false_positive",
    )
    monkeypatch.setattr(
        first_lap, "load_scan_baseline", lambda *a, **k: dict(entries=[entry])
    )
    with pytest.raises(ValueError, match="No matching"):
        first_lap.reviewed_scan_inputs(args, None)
    args.dispute = [entry["finding_id"]]
    args.ticket = "other-ticket"
    with pytest.raises(ValueError, match="No matching"):
        first_lap.reviewed_scan_inputs(args, None)
    args.ticket = None
    assert first_lap.reviewed_scan_inputs(args, None) is None
    assert not args.update_baseline and args.fail_on == "low"
    assert entry["approver"] == "boss"


def test_review_parent_binding_and_file_permissions(tmp_path, monkeypatch):
    from factoryline import cli_coordination as review
    import os
    import stat

    root = tmp_path.resolve()
    path = root / "app.py"
    path.write_bytes(b"a=1\n")
    path.chmod(0o640)
    mode = stat.S_IMODE(path.stat().st_mode)
    review._replace_review(root, path.name, b"a=1\n", b"a=2\n")
    assert stat.S_IMODE(path.stat().st_mode) == mode
    with pytest.raises(ValueError, match="changed"):
        review._replace_review(root, path.name, b"a=1\n", b"a=3\n")
    assert path.read_bytes() == b"a=2\n"
    if os.name != "nt":
        other = root / "moved"
        other.mkdir()
        (other / path.name).write_bytes(path.read_bytes())
        fd = os.open(other, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with pytest.raises(ValueError, match="directory changed"):
                review._pinned_preimage(path, fd, path.read_bytes())
        finally:
            os.close(fd)
        path.chmod(0o4750)
        with pytest.raises(ValueError, match="permissions"):
            review._replace_review(root, path.name, path.read_bytes(), b"a=3\n")
        assert not list(root.glob(".cf-review-*"))


def test_review_rechecks_acceptance_inside_locked_batch(tmp_path, monkeypatch):
    from factoryline import cli_coordination as review

    root = tmp_path / "repo"
    root.mkdir()
    monkeypatch.setattr(review.Path, "home", lambda: tmp_path / "user")
    source = root / "changed.py"
    source.write_bytes(b"accepted")
    expected = {source.name: review._edit_digest(source.read_bytes())}
    original = review._private_replace

    def drift(*args):
        original(*args)
        source.write_bytes(b"edited after review")

    monkeypatch.setattr(review, "_private_replace", drift)
    with pytest.raises(ValueError, match="accepted source changed"):
        review._write_batch(root, [("baseline.json", None, b"{}")], expected)
    assert not (root / "baseline.json").exists()
    assert source.read_bytes() == b"edited after review"


def _launch_review_input(root):
    folder = root / "supabase/migrations"
    folder.mkdir(parents=True)
    sql = "supabase/migrations/20250101000000_init.sql"
    (root / sql).write_text(
        "create table public.orders (id int);\ncreate table public.users (id int);\n"
    )
    (root / ".env").write_text("DB_PASSWORD=not-for-display\n")
    rows = [
        dict(
            source="launch",
            rule_id="LAUNCH-RLS-001",
            table="public." + t,
            path=sql,
            line=i,
        )
        for i, t in enumerate(("orders", "users"), 1)
    ]
    rows.extend(
        dict(
            source="launch",
            rule_id=rule,
            path=".env",
            line=1,
            message="not-for-display",
        )
        for rule in ("LAUNCH-ENV-003", "LAUNCH-KEY-002")
    )
    return dict(
        static_security={"findings": []},
        fast_checks={
            "findings": rows,
            "launch": {"state": "OK", "finding_count": len(rows)},
        },
    )


def test_launch_review_preview_confirm_recheck_and_undo(tmp_path, monkeypatch, capsys):
    from argparse import Namespace
    from factoryline import cli_first_lap as cli, cli_review_surfaces as review
    from factoryline.security_sensors import fast_checks

    root = tmp_path / "app"
    result = _launch_review_input(root)
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    ignore = root / ".gitignore"
    ignore.write_bytes(b"# local\r\nold")
    scans = []

    def scan(*args):
        scans.append(1)
        return (
            result
            if not ignore.read_bytes().endswith(b".env\r\n")
            else {"rechecked": True},
            0,
            True,
        )

    monkeypatch.setattr(cli, "_execute_scan_request", scan)
    monkeypatch.setattr(cli, "_scan_baseline_request", lambda args: None)
    monkeypatch.setattr(
        fast_checks,
        "_launch_section",
        lambda root: (
            result["fast_checks"]["launch"],
            result["fast_checks"]["findings"],
        ),
        raising=False,
    )
    args = Namespace(fix=True, triage=False, root=root, json=True)
    planned = cli._review_and_scan(args, False, None)[0]["launch_repairs"]
    assert len(planned) == 3
    assert "not-for-display" not in str(planned)
    assert ignore.read_bytes() == b"# local\r\nold"
    args.json = False
    monkeypatch.setattr(review, "_review_key", lambda: "q")
    assert review.review_scan(args, result) is False
    assert not list(root.rglob("*_factory_enable_rls.sql"))
    assert ignore.read_bytes() == b"# local\r\nold"
    monkeypatch.setattr(review, "_review_key", lambda: "\r")
    assert cli._review_and_scan(args, False, None) == ({"rechecked": True}, 0, True)
    assert len(scans) == 3
    text = capsys.readouterr().out
    assert "not-for-display" not in text
    assert "cannot read or write" in text and "policies" in text
    assert (
        "git rm --cached -- .env" in text
        and "server function" in text
        and "rotate" in text
    )
    assert ignore.read_bytes() == b"# local\r\nold\r\n/.env\r\n"
    (migration,) = root.rglob("*_factory_enable_rls.sql")
    assert len(migration.name.split("_")[0]) == 14
    assert migration.read_text().splitlines() == [
        'alter table public."orders" enable row level security;',
        'alter table public."users" enable row level security;',
    ]
    review._undo_review(root)
    assert not migration.exists() and ignore.read_bytes() == b"# local\r\nold"
    assert (root / ".env").read_text() == "DB_PASSWORD=not-for-display\n"


def test_launch_review_refuses_drift_injection_and_incomplete(tmp_path, monkeypatch):
    from argparse import Namespace
    from factoryline import cli_review_surfaces as review
    from factoryline.security_sensors import fast_checks
    from factoryline import cli_coordination as journal
    from factoryline.repair_loop import launch_repairs

    result = _launch_review_input(tmp_path)
    fc = result["fast_checks"]
    args = Namespace(fix=True, triage=False, root=tmp_path)
    monkeypatch.setattr(review, "_review_key", lambda: "\r")
    monkeypatch.setattr(
        fast_checks,
        "_launch_section",
        lambda root: ({"state": "OK"}, []),
        raising=False,
    )
    with pytest.raises(ValueError, match="changed"):
        review.review_scan(args, result)
    assert not list(tmp_path.rglob("*_factory_enable_rls.sql"))
    assert not (tmp_path / ".gitignore").exists()
    fc["launch"]["state"] = "INCOMPLETE"
    assert all(not row.get("new") for row in launch_repairs(tmp_path, result, journal))
    fc["launch"]["state"] = "OK"
    fc["findings"][0]["table"] = "public.invalid; drop table other"
    fc["findings"][2]["path"] = "../.env"
    plan = launch_repairs(tmp_path, result, journal)
    assert "drop table" not in str(plan) and "../" not in str(plan)
    assert all(not row.get("new") for row in plan)


def test_launch_migration_quotes_names_and_rejects_invalid_stamp(tmp_path):
    from factoryline import cli_coordination as journal
    from factoryline.repair_loop import launch_repairs

    result = _launch_review_input(tmp_path)
    rows = result["fast_checks"]["findings"]
    rows[0]["table"], rows[1]["table"] = "public.order", "public.Customer"
    plan = launch_repairs(tmp_path, result, journal, stamp="20261218091122")
    (sql,) = [e["new"] for e in plan if e.get("rule") == "LAUNCH-RLS-001"]
    assert sql.splitlines() == [
        'alter table public."Customer" enable row level security;',
        'alter table public."order" enable row level security;',
    ]
    for stamp in ("20261218", "2026121809112x", "prefix/20261218091122"):
        plan = launch_repairs(tmp_path, result, journal, stamp=stamp)
        assert not any("new" in edit for edit in plan)


def test_launch_nested_ignore_repair_follows_git_and_undo(tmp_path, monkeypatch):
    import os
    import subprocess

    from factoryline import cli_coordination as journal, repair_loop
    from factoryline.security_sensors import fast_checks

    monkeypatch.setattr(Path, "home", lambda: tmp_path / "operator")
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    (root / ".gitignore").write_bytes(b".env\n")
    app = root / "apps"
    app.mkdir()
    original = b"!.env\r\n!.env.local"
    (app / ".gitignore").write_bytes(original)
    paths = ["apps/.env", "apps/.env.local", "other/.env.local"]
    for path in paths:
        (root / path).parent.mkdir(exist_ok=True)
        (root / path).write_text("SERVER_KEY=local-fixture-only\n")

    def ignored(path):
        return subprocess.run(
            [
                "git",
                "-c",
                "core.excludesFile=" + os.devnull,
                "check-ignore",
                "--no-index",
                "-q",
                "--",
                path,
            ],
            cwd=root,
        ).returncode

    assert [ignored(path) for path in paths] == [1, 1, 1]
    rows = [
        dict(source="launch", rule_id="LAUNCH-ENV-003", path=path, line=1)
        for path in paths
    ]
    status = dict(state="OK", finding_count=len(rows))
    monkeypatch.setattr(
        fast_checks, "_launch_section", lambda root: (status, rows), raising=False
    )
    plan = repair_loop.launch_repairs(
        root, {"fast_checks": dict(launch=status, findings=rows)}, journal
    )
    assert len({edit["path"] for edit in plan}) == len(plan)
    assert "git rm --cached -- apps/.env.local" in str(plan)
    assert "local-fixture-only" not in str(plan)
    assert (app / ".gitignore").read_bytes() == original
    writes = repair_loop.launch_writes(root, plan, journal)
    journal._write_batch(root, writes)
    assert [ignored(path) for path in paths] == [0, 0, 0]
    assert (
        app / ".gitignore"
    ).read_bytes() == original + b"\r\n/.env\r\n/.env.local\r\n"
    journal._undo_review(root)
    assert (app / ".gitignore").read_bytes() == original
    assert (root / ".gitignore").read_bytes() == b".env\n"
    assert [ignored(path) for path in paths] == [1, 1, 1]


def test_launch_create_never_overwrites_concurrent_migration(tmp_path, monkeypatch):
    from factoryline import cli_coordination as journal

    name = "supabase/migrations/20261218091122_factory_enable_rls.sql"
    path = tmp_path / name
    publish = journal._publish_review

    def concurrent(*args):
        path.write_bytes(b"another developer")
        publish(*args)

    monkeypatch.setattr(journal, "_publish_review", concurrent)
    with pytest.raises(FileExistsError):
        journal._replace_review(tmp_path, name, None, b"reviewed")
    assert path.read_bytes() == b"another developer"
    assert list(path.parent.iterdir()) == [path]


def test_review_launch_writes_rejects_changed_ignore_and_timestamp_conflicts(
    tmp_path, monkeypatch
):
    from factoryline import cli_coordination as journal
    from factoryline.repair_loop import review_launch, launch_writes
    from factoryline.security_sensors import fast_checks

    result = _launch_review_input(tmp_path)
    fc = result["fast_checks"]
    monkeypatch.setattr(
        fast_checks,
        "_launch_section",
        lambda root: (fc["launch"], fc["findings"]),
        raising=False,
    )
    edits = review_launch(tmp_path, result, journal)
    assert len(edits) == 2
    (tmp_path / ".gitignore").write_bytes(b"new rules")
    with pytest.raises(ValueError, match="changed"):
        launch_writes(tmp_path, edits, journal)
    (tmp_path / edits[0]["path"]).write_bytes(b"concurrent migration")
    with pytest.raises(ValueError, match="changed"):
        launch_writes(tmp_path, edits, journal)
    assert (tmp_path / ".gitignore").read_bytes() == b"new rules"


def test_launch_key_review_plan_is_guidance_only(tmp_path, monkeypatch):
    from argparse import Namespace
    from factoryline import cli_review_surfaces as review

    result = _launch_review_input(tmp_path)
    fc = result["fast_checks"]
    fc["findings"] = fc["findings"][-1:]
    fc["launch"]["finding_count"] = 1
    plan = review.review_plan(tmp_path, result)
    (action,) = plan["launch_repairs"]
    assert action["rule"] == "LAUNCH-KEY-002"
    assert set(action) == {"rule", "guidance"}
    assert "rotate" in action["guidance"] and "not-for-display" not in str(action)
    monkeypatch.setattr(
        review, "_review_key", lambda: pytest.fail("no edit to approve")
    )
    assert not review.review_scan(Namespace(root=tmp_path, triage=False), result)


def test_show_launch_recheck_counts_only_absent_rows_in_complete_section(
    tmp_path, capsys
):
    from factoryline.repair_loop import show_launch_recheck

    before = _launch_review_input(tmp_path)
    old = before["fast_checks"]["findings"]
    after = {
        "fast_checks": {
            "launch": {"state": "OK", "finding_count": 2},
            "findings": [old[-1], dict(old[0], table="public.newtable")],
        }
    }
    show_launch_recheck(before, after)
    out = capsys.readouterr().out
    assert "3 of 4 previous findings cleared" in out and "2 currently reported" in out
    assert "not-for-display" not in out
    after["fast_checks"]["launch"]["state"] = "INCOMPLETE"
    show_launch_recheck(before, after)
    assert "clearance unverified" in capsys.readouterr().out
    show_launch_recheck(before, {})
    assert "clearance unverified" in capsys.readouterr().out


def test_scan_legend_costs_no_analysis(monkeypatch, capsys):
    from factoryline import cli_bootstrap, cli_first_lap

    monkeypatch.setattr(
        cli_first_lap, "_workspace_scan", lambda *_: pytest.fail("legend ran analysis")
    )
    for entry in (main, cli_bootstrap.main):
        assert entry(["scan", "--explain"]) == 0
        text = capsys.readouterr().out
        assert "5=BUDGET" in text and "4=INCOMPLETE" in text


def test_detailed_scan_budget_is_not_a_security_incident(tmp_path, capsys):
    for name in ("a.py", "b.py"):
        (tmp_path / name).write_text("value=1")
    flags = ["scan", str(tmp_path), "--static-only", "--detailed-exit-codes", "--json"]
    assert main([*flags, "--max-files", "1"]) == 5
    data = json.loads(capsys.readouterr().out)
    assert data["gate"]["decision"] == "BLOCKED"
    assert data["static_security"]["audit_coverage"]["reason"] == "BUDGET"
    assert not data["gate"]["new_counts"].get("HIGH")
    assert main(flags) == 4


def test_local_worktree_binds_changed_bytes(tmp_path, capsys):
    source = tmp_path / "app.py"
    args = ["scan", str(tmp_path), "--worktree", "--json"]

    def snapshot(n):
        source.write_text(f"val = {n}")
        assert main(args) == 4
        report = json.loads(capsys.readouterr().out)
        assert report["state"] == "INCOMPLETE"
        assert report["gate"]["decision"] == "BLOCKED"
        assert report["gate"]["reasons"] == ["incomplete_coverage"]
        binding = report["worktree"]
        assert (
            binding["state"] == "UNCOMMITTED" and binding["release_approval"] is False
        )
        assert binding["policy_sha256"] == report["file_policy"]["digest"]
        return report["scan_sha256"], binding["policy_sha256"]

    left = snapshot(1)
    right = snapshot(2)
    assert all(a != b for a, b in zip(left, right))


def test_parallel_scan_packing_keeps_every_binding_and_byte(tmp_path, monkeypatch):
    import hashlib
    import zlib
    from factoryline import credential_role_constructor_provider as provider
    from factoryline import worker_budget as wb

    # Cross the wire threshold with a complete 424-file model.
    sources = {
        tmp_path / f"{i}.py": f"# item {i}\n".encode() * 2500 for i in range(424)
    }
    calls = []
    original = wb.ordered_work

    def observe(fn, items, workers, **kwargs):
        if kwargs.get("batch_size", 1) > 1:
            calls.append((workers, kwargs["kind"]))
        return original(fn, items, workers, **kwargs)

    monkeypatch.setattr(wb, "ordered_work", observe)
    count, payload = provider._spawn_sources(sources, 4, parent=True)
    assert calls == [(4, "cpu_bound")]
    assert count == 4 * provider._SPAWN_WIRE_BYTES // sum(map(len, sources.values()))
    bindings, compressed = payload
    assert list(bindings) == list(compressed) == list(sources)
    assert all(
        bindings[p] == (len(b), hashlib.sha256(b).digest()) for p, b in sources.items()
    )
    assert all(compressed[p] == zlib.compress(b, 4) for p, b in sources.items())
    assert provider._restore_scan_sources(payload) == sources
    assert provider._spawn_sources({tmp_path / "small.py": b"pass"}, 4)[0] == 4
    assert len(calls) == 1


def test_supervised_full_scan_budget_and_explicit_override():
    from argparse import Namespace
    from factoryline import worker_budget as wb

    def limit(**options):
        return wb.console_scan(lambda _: wb._scan_limit(Namespace(**options)), [])

    assert wb._scan_limit(Namespace(full=True)) is None
    assert limit(full=True) == 270
    assert limit(full=True, time_budget=42) == 42
    assert limit(staged=True) == limit(changed_default=True) == 90
    assert limit(full=False) == 90
    assert wb._CONSOLE_BUDGET.get() is None


def test_prewarm_resumes_only_durable_progress_while_idle(tmp_path, monkeypatch):
    from concurrent.futures import Future
    from unittest.mock import Mock
    from factoryline import cli_ops, assembly_process

    monkeypatch.setattr(cli_ops, "_audit_git_paths", lambda root: ())
    monkeypatch.setattr(
        cli_ops.repo_coordination, "_static_scan_cache_dir", lambda: tmp_path
    )
    child = dict(ok=False, reason="stage timed out", cleanup_confirmed=True)
    kept = 5

    def run(*args, stderr_line, **kwargs):
        assert kwargs["timeout"] == 150
        stderr_line(b'CF_SCAN {"python_files_reused":4}')
        stderr_line(b'CF_SCAN {"kept":4,"checkpoint_gain":%d}' % (kept - 4))
        return child

    monkeypatch.setattr(assembly_process, "run_cli_detailed", run)

    def warm():
        return cli_ops.prewarm_python(tmp_path, lambda: True)

    assert warm() == "checkpoint"
    kept = 4
    assert warm() == "unavailable"
    kept = 8
    child["cleanup_confirmed"] = False
    assert warm() == "unavailable"
    child.update(cleanup_confirmed=True, reason="failed")
    assert warm() == "unavailable"

    pool = Mock()
    watcher = cli_ops.AutoAudit(tmp_path, tmp_path, None, pool, None)
    watcher.prewarm = True
    for n in range(3):
        watcher.last_activity -= 6
        pool.submit.return_value = Future()
        watcher._maybe_prewarm()
        assert pool.submit.call_count == n + 1
        watcher._maybe_prewarm()
        assert pool.submit.call_count == n + 1
        pool.submit.return_value.set_result("checkpoint")
        watcher._maybe_prewarm()
        assert pool.submit.call_count == n + 1
    watcher.last_activity -= 6
    watcher._maybe_prewarm()
    assert pool.submit.call_count == 3

    failed = Future()
    failed.set_exception(OSError("unavailable"))
    watcher.prewarm_retries = 1
    watcher.prewarm_stamp = watcher.last_activity
    watcher.prewarm_task = failed
    watcher._maybe_prewarm()
    assert watcher.prewarm_task is None and pool.submit.call_count == 3


def test_idle_prewarm_keeps_outer_deadline_and_restores_scan_state(
    tmp_path, monkeypatch
):
    from factoryline import (
        assembly_process,
        cli_ops,
        repo_scan_lanes as lanes,
        worker_budget,
    )

    observed = []
    prior = worker_budget._SCAN_STATS.get()
    monkeypatch.setattr(
        cli_ops.repo_coordination, "_static_scan_cache_dir", lambda: tmp_path
    )
    monkeypatch.setattr(lanes.advisor, "_workspace_inventory", lambda root: {})
    monkeypatch.setattr(
        lanes,
        "_scan_static_security",
        lambda *a, **kw: observed.append(dict(worker_budget._SCAN_STATS.get())),
    )
    monkeypatch.setattr(
        cli_ops, "time", type("Clock", (), {"monotonic": lambda: 100.25})
    )

    def launch(executable, argv, cwd, **kwargs):
        assert kwargs["timeout"] == worker_budget._PREWARM_SECONDS == 150
        assert float(argv[-1]) == 100.25 + kwargs["timeout"]
        lanes._prewarm_observations(argv[-2], float(argv[-1]))
        return {"ok": True, "stdout": b"stored"}

    monkeypatch.setattr(assembly_process, "run_cli_detailed", launch)
    assert cli_ops.prewarm_python(tmp_path, lambda: False) == "disabled"
    assert not observed
    assert cli_ops.prewarm_python(tmp_path, lambda: True) == "stored"
    assert worker_budget._SCAN_STATS.get() is prior
    assert len(observed) == 1 and observed[0]["prewarm"]
    if sys.platform == "win32":
        assert observed[0]["_scan_deadline"] == 100.25 + worker_budget._PREWARM_SECONDS
    else:
        assert "_scan_deadline" not in observed[0]


def test_prewarm_reuses_only_exact_python_inputs_across_scan_modes(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli_ops import prewarm_python

    repo = tmp_path / "repo"
    repo.mkdir()
    cache = tmp_path / "cache"
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(cache))
    path = repo / "app.py"
    path.write_text("answer = 42\n")
    assert prewarm_python(repo, lambda: True) == "stored"
    assert prewarm_python(repo, lambda: True) == "reused"
    assert _gate_scan(repo, capsys)[2]["timing"]["python_files_reused"] == 1
    main(["scan", str(repo), "--json", "--no-fast-checks"])
    full = json.loads(capsys.readouterr().out)
    assert full["timing"]["python_files_reused"] == 1
    path.write_text("SECRET_KEY = 'unreviewed-production-key'\n")
    code, gate, result, _ = _gate_scan(repo, capsys)
    assert code and gate["decision"] == "FAIL"
    assert result["timing"]["python_files_reused"] == 0
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", "off")
    assert prewarm_python(repo, lambda: True) == "disabled"


def test_python_scan_repeat_reuses_bound_work_and_records_timing(
    tmp_path, capsys, monkeypatch
):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    cache = tmp_path / "cache"
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(cache))
    (repo / "sample.py").write_text("value = 42\n")
    (repo / "consumer.py").write_text("from sample import value\n")
    first, again = [_gate_scan(repo, capsys)[2] for _ in range(2)]
    assert first["scan_sha256"] == again["scan_sha256"]
    assert first["timing"]["python_files_reused"] == 0
    timing = again["timing"]
    assert timing["python_files_reused"] == timing["python_files_scanned"] == 2
    assert timing["elapsed_ms"] >= timing["python_ms"] >= 0
    assert timing["elapsed_ms"] == timing["python_ms"] + timing["other_ms"]
    payload = {
        k: v for k, v in again.items() if k not in {"gate", "run_receipt_sha256"}
    }
    assert _sha(payload) == again["run_receipt_sha256"]
    records = list(cache.glob("python-*/*.bin"))
    assert records
    for record in records:
        record.write_bytes(b"tampered")
    assert _gate_scan(repo, capsys)[2]["timing"]["python_files_reused"] == 0
    (repo / "pytest.ini").write_text("[pytest]\npython_files = other_*.py\n")
    assert _gate_scan(repo, capsys)[2]["timing"]["python_files_reused"] == 0
    (repo / "sample.py").write_text("SECRET_KEY = 'some-unreviewed-secret'\n")
    code, gate, changed, _ = _gate_scan(repo, capsys)
    assert code and gate["decision"] == "FAIL"
    assert changed["timing"]["python_files_reused"] == 0
    assert _gate_scan(repo, capsys)[0] == code
    assert _gate_scan(repo, capsys, "--strict")[2]["timing"]["python_files_reused"] == 0
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", "off")
    assert _gate_scan(repo, capsys)[2]["timing"]["python_files_reused"] == 0


def test_staged_scan_reuses_exact_index_bytes_across_captures(
    tmp_path, capsys, monkeypatch
):
    import subprocess

    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    cache = tmp_path / "cache"
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(cache))
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    source = repo / "sample.py"

    def staged(text):
        source.write_text(text, encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "sample.py"], check=True)
        main(["scan", "--staged", "--root", str(repo), "--json", "--no-fast-checks"])
        return json.loads(capsys.readouterr().out)

    first, again = staged("value = 42\n"), staged("value = 42\n")
    assert first["timing"]["python_files_reused"] == 0
    assert again["timing"]["python_files_reused"] == 1
    assert again["scan_sha256"] == first["scan_sha256"]
    # Each capture is a new temporary folder; one cache folder serves them all.
    assert len(list(cache.glob("python-*"))) == 1
    changed = staged("SECRET_KEY = 'unreviewed-production-key'\n")
    assert changed["timing"]["python_files_reused"] == 0
    assert changed["static_security"]["findings"]
    # A full scan of the same workspace never shares the staged analysis.
    _gate_scan(repo, capsys)
    assert len(list(cache.glob("python-*"))) == 2


def test_scan_cache_keeps_only_the_newest_workspace_folders(tmp_path):
    import os

    from factoryline import repo_coordination

    limit = repo_coordination._STATIC_SCAN_DISK_MAX_ENTRIES
    for index in range(limit + 5):
        old = tmp_path / f"python-{index:024x}"
        old.mkdir()
        os.utime(old, (index, index))
    keep = tmp_path / "python-notahexname"
    keep.mkdir()
    newest = tmp_path / f"python-{'f' * 24}"
    repo_coordination._make_scan_shard(newest)
    repo_coordination._make_scan_shard(newest)
    remaining = sorted(p.name for p in tmp_path.glob("python-*"))
    assert len(remaining) == limit + 1 and keep.name in remaining
    assert newest.name in remaining
    assert f"python-{0:024x}" not in remaining


def test_scan_identity_restores_workspace_after_staged_capture(tmp_path):
    from factoryline.worker_budget import _SCAN_STATS, scan_identity

    capture = tmp_path / "staged"
    assert scan_identity(capture) == str(capture)
    token = _SCAN_STATS.set({"workspace": str(tmp_path)})
    try:
        assert scan_identity(capture) == str(tmp_path)
    finally:
        _SCAN_STATS.reset(token)
    assert scan_identity(capture) == str(capture)


def test_scan_shard_eviction_preserves_unrelated_files(tmp_path, monkeypatch):
    import os

    from factoryline import repo_coordination as cache

    monkeypatch.setattr(cache, "_STATIC_SCAN_DISK_MAX_ENTRIES", 1)
    old = tmp_path / ("python-" + "0" * 24)
    old.mkdir()
    (old / "observations.bin").write_bytes(b"cached")
    (old / "notes.txt").write_bytes(b"keep")
    os.utime(old, (1, 1))
    cache._make_scan_shard(tmp_path / ("python-" + "a" * 24))
    assert (old / "notes.txt").read_bytes() == b"keep"
    assert not (old / "observations.bin").exists()


def test_python_scan_reuses_only_unchanged_local_work(tmp_path, capsys, monkeypatch):
    from factoryline import review_audits

    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))
    checked = []
    scan = review_audits._security_scan_tree

    def observed(root, path, *args, **kwargs):
        checked.append(path.name)
        return scan(root, path, *args, **kwargs)

    monkeypatch.setattr(review_audits, "_security_scan_tree", observed)
    for i in range(25):
        (repo / f"unit{i}.py").write_text(f"def value(x): return x + {i}\n")
    previous = _gate_scan(repo, capsys)[2]
    for change in (
        "def value(x): return x + 0  # comment",
        "def value(x): return x + 42",
    ):
        checked.clear()
        (repo / "unit0.py").write_text(change + "\n")
        code, _, result, _ = _gate_scan(repo, capsys)
        assert code == 0 and result["scan_sha256"] != previous["scan_sha256"]
        assert result["timing"]["python_files_scanned"] == 25
        assert result["timing"]["python_files_reused"] == 24
        assert checked == ["unit0.py"]
        previous = result
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", "off")
    assert _gate_scan(repo, capsys)[2]["scan_sha256"] == previous["scan_sha256"]


def test_python_scan_reuses_calls_only_after_verified_comment_append(
    tmp_path, capsys, monkeypatch
):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))
    for name in ("a", "b", "c"):
        (repo / f"{name}.py").write_bytes(b"def value(x):\n    return max(0, x)\n")
    _gate_scan(repo, capsys)
    source = repo / "a.py"
    for suffix, expected in (
        (b"\n# change notes\r\n", 2),
        (b"# comment\nvalue = 4\n", 0),
        (b"# type: ignore\n", 0),
    ):
        source.write_bytes(source.read_bytes() + suffix)
        cached = _gate_scan(repo, capsys)[2]
        assert cached["timing"]["python_files_reused"] == expected
        with monkeypatch.context() as cold:
            cold.setenv("FACTORY_SCAN_CACHE_DIR", "off")
            assert _gate_scan(repo, capsys)[2]["scan_sha256"] == cached["scan_sha256"]
    source.write_bytes(
        source.read_bytes().replace(b"max", b"min") + b"# change notes\n"
    )
    assert _gate_scan(repo, capsys)[2]["timing"]["python_files_reused"] == 0
    source.write_bytes(b"def value(x):\n    return min(0, x)\n# change notes\n")
    assert _gate_scan(repo, capsys)[2]["timing"]["python_files_reused"] == 0


def test_python_return_edit_rechecks_importers_and_unknowns(
    tmp_path, capsys, monkeypatch
):
    from factoryline import review_audits

    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))
    checked = []
    scan = review_audits._security_scan_tree

    def observed(root, path, *args, **kwargs):
        checked.append(path.name)
        return scan(root, path, *args, **kwargs)

    monkeypatch.setattr(review_audits, "_security_scan_tree", observed)
    pkg = repo / "pkg"
    pkg.mkdir()
    leaf = pkg / "leaf.py"
    leaf.write_text("def value(x): return x + 1\n")
    (pkg / "__init__.py").write_text("from .leaf import value\n")
    (pkg / "relative.py").write_text("from . import value\nanswer = value(2)\n")
    (repo / "relay.py").write_text("from pkg.leaf import value as compute\n")
    (repo / "consumer.py").write_text("import relay\ny = relay.compute(2)\n")
    (repo / "dynamic.py").write_text("mod = __import__('pkg')\n")
    (repo / "unknown.py").write_text("from dynamic import mod\n")
    (repo / "wild.py").write_text("from math import *\n")
    (repo / "flag.py").write_text("def unsafe(x): return eval(x)\n")
    for i in range(8):
        (repo / f"peer{i}.py").write_text("import math\ny = math.sqrt(9)\n")
    _gate_scan(repo, capsys)
    leaf.write_text("def value(x): return x + 1\n# change notes\n")
    _gate_scan(repo, capsys)
    checked.clear()
    leaf.write_text("def value(x): return x + 42\n# change notes\n")
    warm = _gate_scan(repo, capsys)[2]
    assert warm["timing"]["python_files_reused"] == 8
    assert set(checked) == {
        "leaf.py",
        "__init__.py",
        "relative.py",
        "wild.py",
        "unknown.py",
        "relay.py",
        "consumer.py",
        "dynamic.py",
        "flag.py",
    }
    assert warm["static_security"]["findings"]
    with monkeypatch.context() as cold:
        cold.setenv("FACTORY_SCAN_CACHE_DIR", "off")
        baseline = _gate_scan(repo, capsys)[2]
        assert baseline["scan_sha256"] == warm["scan_sha256"]
        assert (
            baseline["static_security"]["findings"]
            == warm["static_security"]["findings"]
        )
    (repo / "relay.py").write_text("from pkg import value as compute\n")
    leaf.write_text("def value(x): return x + 2\n# change notes\n")
    assert _gate_scan(repo, capsys)[2]["timing"]["python_files_reused"] == 0
    leaf.write_text("def value(x): return eval(x)\n")
    changed = _gate_scan(repo, capsys)[2]
    assert changed["timing"]["python_files_reused"] == 0
    assert any(
        f["path"] == "pkg/leaf.py" for f in changed["static_security"]["findings"]
    )


def test_python_scan_rechecks_reverse_contract_dependency(
    tmp_path, capsys, monkeypatch
):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))
    (repo / "local.py").write_text("answer = 42\n")
    (repo / "base.py").write_text(
        "class Adapter:\n    def run(self):\n        raise NotImplementedError\n"
    )
    implementation = repo / "impl.py"
    implementation.write_text(
        "from base import Adapter\nclass Concrete(Adapter):\n    def run(self): return 1\n"
    )
    assert not _gate_scan(repo, capsys)[2]["static_security"]["findings"]
    implementation.write_text("from base import Adapter\n")
    changed = _gate_scan(repo, capsys)[2]
    assert changed["timing"]["python_files_reused"] == 1
    assert any(
        f["path"] == "base.py" and f["code"] == "QUALITY_EMPTY_IMPLEMENTATION"
        for f in changed["static_security"]["findings"]
    )
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", "off")
    assert _gate_scan(repo, capsys)[2]["scan_sha256"] == changed["scan_sha256"]


def test_python_scan_discards_partial_reuse_on_incomplete_or_shifted_input(
    tmp_path, capsys, monkeypatch
):
    from factoryline import context_efficiency

    repo = tmp_path / "repo"
    repo.mkdir()
    cache = tmp_path / "cache"
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(cache))
    (repo / "other.py").write_text("answer = 42\n")
    source = repo / "app.py"
    source.write_text("value = 1\n")
    first = _gate_scan(repo, capsys)[2]
    record = next(cache.glob("python-*/*.bin"))
    original = record.read_bytes()
    source.write_text("value = (\n")
    broken = _gate_scan(repo, capsys)[2]
    assert broken["timing"]["python_files_reused"] == 0
    assert broken["static_security"]["parse_errors"] == 1
    assert not broken["static_security"]["audit_coverage"]["complete"]
    assert broken["scan_sha256"] != first["scan_sha256"]
    assert record.read_bytes() == original

    source.write_text("value = 2\n")
    key = context_efficiency._scan_input_key
    calls = []

    def changed_during_verification(root, options):
        calls.append(1)
        if len(calls) == 2:
            source.write_text("SECRET_KEY = 'some-unreviewed-secret'\n")
        return key(root, options)

    monkeypatch.setattr(
        context_efficiency, "_scan_input_key", changed_during_verification
    )
    code, _, changed, _ = _gate_scan(repo, capsys)
    assert code and changed["static_security"]["state"] == "INVALID"
    assert changed["timing"]["python_files_reused"] == 0
    assert record.read_bytes() == original
    code, gate, retry, _ = _gate_scan(repo, capsys)
    assert code and gate["decision"] == "FAIL"
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", "off")
    assert _gate_scan(repo, capsys)[2]["scan_sha256"] == retry["scan_sha256"]


class _ScanKilled(BaseException):
    """Stand in for the supervisor ending the worker process."""


_RESUME_SOURCES = {
    "base.py": "class Adapter:\n    def run(self):\n        raise NotImplementedError\n",
    "impl.py": "from base import Adapter\nclass Concrete(Adapter):\n    def run(self): return 1\n",
    "settings.py": "SECRET_KEY = 'some-unreviewed-secret'\n",
    "shell.py": "import subprocess\ndef go(x): subprocess.run(x, shell=True)\n",
    "load.py": "import pickle\ndef read(x): return pickle.loads(x)\n",
    "query.py": "def find(cur, x): cur.execute('select ' + x)\n",
    "conftest.py": "import pytest\n@pytest.fixture\ndef one(): return 1\n",
    "test_empty.py": "def test_nothing(): pass\n",
    "test_value.py": "from impl import Concrete\ndef test_run(): assert Concrete().run() == 1\n",
    "unit.py": "def value(x): return x + 1\n",
}


@pytest.fixture
def resumable_scan(tmp_path, capsys, monkeypatch):
    """End every scan after a set number of newly analyzed files."""
    from factoryline import primitive_observation_binding, repo_scan_lanes
    from factoryline import review_audits

    repo = tmp_path / "repo"
    repo.mkdir()
    for name, text in _RESUME_SOURCES.items():
        (repo / name).write_text(text)
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "1")
    monkeypatch.setattr(repo_scan_lanes, "_KEEP_SECONDS", 0, raising=False)
    scan = review_audits._security_scan_tree
    recheck = primitive_observation_binding._regenerate_native_findings
    checked, rechecking = [], []

    def second_pass(path, *args, **kwargs):
        if len(checked) == run.limit:
            raise _ScanKilled
        checked.append("second:" + path)
        rechecking.append(path)
        try:
            return recheck(path, *args, **kwargs)
        finally:
            rechecking.pop()

    monkeypatch.setattr(
        primitive_observation_binding, "_regenerate_native_findings", second_pass
    )

    def attempt(limit=None):
        checked.clear()
        run.limit = limit

        def observed(root, path, *args, **kwargs):
            if rechecking:
                return scan(root, path, *args, **kwargs)
            if len(checked) == limit:
                raise _ScanKilled
            checked.append(path.name)
            return scan(root, path, *args, **kwargs)

        monkeypatch.setattr(review_audits, "_security_scan_tree", observed)
        try:
            return list(checked), _gate_scan(repo, capsys)[2]
        except _ScanKilled:
            capsys.readouterr()
            return list(checked), None

    def run(limit=None):
        _, result = attempt(limit)
        return list(checked), result

    run.repo, run.cache = repo, tmp_path / "cache"
    return run


@pytest.mark.parametrize("digest", [None, "0" * 64])
def test_scan_without_retained_bytes_requires_exact_parse_digest(tmp_path, digest):
    import ast
    import hashlib

    from factoryline.repo_scan_lanes import _KeptScanRows

    path = tmp_path / "unit.py"
    path.write_bytes(b"value = 1")
    tree = ast.parse(path.read_bytes())
    if digest is not None:
        tree._oracle_source_sha256 = digest
    sources = [
        {"path": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    ]
    memo = (tmp_path / "observations.bin", b"key" * 11, (b"shared", sources))
    stats = {}
    kept = _KeptScanRows(memo, stats, [], None, lambda: True)
    kept.start(tmp_path, {}, {path: tree})
    assert "keep_row" not in stats
    assert not kept.path.exists()


def test_interrupted_scan_without_retained_bytes_matches_uncached(
    resumable_scan, monkeypatch
):
    from functools import partial
    from factoryline import review_audits

    monkeypatch.setattr(
        review_audits,
        "_oracle_source_inputs",
        partial(review_audits._oracle_source_inputs, retention_limit=1),
    )
    with monkeypatch.context() as uncached:
        uncached.setenv("FACTORY_SCAN_CACHE_DIR", "off")
        expected, whole = resumable_scan()
    assert whole["static_security"]["findings"]
    assert whole["gate"]["decision"] == "FAIL"
    first, incomplete = resumable_scan(3)
    assert incomplete is None and len(first) == 3
    rest, resumed = resumable_scan()
    assert sorted(first + rest) == sorted(expected)
    assert resumed["timing"]["python_files_reused"] == 3
    assert resumed["static_security"] == whole["static_security"]
    assert resumed["scan_sha256"] == whole["scan_sha256"]
    assert resumed["gate"] == whole["gate"]


def test_interrupted_scan_resumes_to_the_uninterrupted_result(
    resumable_scan, monkeypatch
):
    attempts, result = [], None
    while result is None:
        assert len(attempts) < 6, "retries make no progress"
        files, result = resumable_scan(3)
        attempts.append(files)
    # Each file is analyzed once. Files with security findings get one more pass.
    again = {row["path"] for row in result["static_security"]["findings"]}
    again &= {"load.py", "query.py", "settings.py", "shell.py"}
    work = [*_RESUME_SOURCES, *("second:" + name for name in again)]
    assert again and sorted(sum(attempts, [])) == sorted(work)
    assert result["timing"]["python_files_reused"] == len(_RESUME_SOURCES)
    assert result["timing"]["python_files_scanned"] == len(_RESUME_SOURCES)
    # A finished scan replaces the kept rows with one complete observation.
    assert [p.name for p in resumable_scan.cache.glob("python-*/*")] == [
        "observations.bin"
    ]
    assert resumable_scan()[0] == []
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", "off")
    files, whole = resumable_scan()
    assert sorted(files) == sorted(work) and whole["static_security"]["findings"]
    assert result["static_security"] == whole["static_security"]
    assert json.dumps(result["static_security"]) == json.dumps(whole["static_security"])
    assert result["scan_sha256"] == whole["scan_sha256"]
    assert result["gate"] == whole["gate"]


@pytest.mark.parametrize(
    "change",
    ["source", "config", "added", "tampered", "truncated", "empty", "engine"],
)
def test_kept_scan_rows_are_dropped_after_any_change(
    resumable_scan, monkeypatch, change
):
    from factoryline import audit_action_refs

    first, _ = resumable_scan(4)
    kept = next(resumable_scan.cache.glob("python-*/observations-partial.bin"))
    raw = kept.read_bytes()
    if change == "source":
        (resumable_scan.repo / "unit.py").write_text("def value(x): return x + 2\n")
    elif change == "config":
        (resumable_scan.repo / "pytest.ini").write_text("[pytest]\n")
    elif change == "added":
        (resumable_scan.repo / "zeta.py").write_text("value = 1\n")
    elif change == "engine":
        monkeypatch.setattr(audit_action_refs, "_STATIC_SCAN_ENGINE_DIGEST", "0" * 64)
    else:
        kept.write_bytes(
            {
                "tampered": raw[:-9] + b"X" + raw[-8:],
                "truncated": raw[:-9],
                "empty": b"",
            }[change]
        )
    files, result = resumable_scan()
    assert set(first) <= set(files)
    assert result["timing"]["python_files_reused"] == 0


def test_kept_scan_rows_stop_when_a_source_changes_during_the_scan(
    resumable_scan, monkeypatch
):
    from factoryline import review_audits

    resumable_scan(2)
    kept = next(resumable_scan.cache.glob("python-*/observations-partial.bin"))
    before = json.loads(kept.read_bytes()[32:])["rows"]
    unit = resumable_scan.repo / "unit.py"
    original = unit.read_text()
    contracts = review_audits.contracts.implementation_findings
    seen = []

    def edit(relative, *args, **kwargs):
        seen.append(relative)
        if len(seen) == 1:
            unit.write_text("def value(x): return x + 20\n")
        return contracts(relative, *args, **kwargs)

    monkeypatch.setattr(review_audits.contracts, "implementation_findings", edit)
    resumable_scan(3)
    assert len(seen) > 1
    assert json.loads(kept.read_bytes()[32:])["rows"] == before
    unit.write_text(original)


def test_kept_rows_survive_a_stall_after_a_fast_burst_near_deadline(
    tmp_path, monkeypatch
):
    from hashlib import sha256

    from factoryline import repo_scan_lanes as lanes

    clock = [80.0]
    monkeypatch.setattr(lanes.time, "monotonic", lambda: clock[0])
    paths = [tmp_path / f"m{i}.py" for i in range(7)]
    captured = {p: f"x = {i}\n".encode() for i, p in enumerate(paths)}
    sources = []
    for path, raw in captured.items():
        path.write_bytes(raw)
        sources.append({"path": path.name, "sha256": sha256(raw).hexdigest()})
    memo = (tmp_path / "observations.bin", b"key", (b"shared", sources))

    def start():
        stats = {"_scan_deadline": 90.0}
        kept = lanes._KeptScanRows(memo, stats, [], None, lambda: True)
        kept.start(tmp_path, captured, {})
        return kept

    current = start()
    for path in paths[:-1]:
        current.keep(path, (None, [], "audited"))
        clock[0] += 0.075
    # Last file stalls. No final callback runs before the supervisor stops it.
    retry = start()
    assert set(retry.rows) == {p.name for p in paths[:-1]}
    assert retry.lookup(paths[-1].name, None, None, None) is None


def test_deadline_checkpoint_throttles_expensive_disk_writes(tmp_path, monkeypatch):
    from factoryline import repo_scan_lanes as lanes

    clock, writes = [80.0], []

    def slow_write(self):
        writes.append(clock[0])
        clock[0] += 0.3

    monkeypatch.setattr(lanes.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(lanes._KeptScanRows, "_write", slow_write)
    memo = (tmp_path / "observations.bin", b"key", (b"shared", []))
    kept = lanes._KeptScanRows(memo, {"_scan_deadline": 90.0}, [], None, lambda: True)
    for _ in range(50):
        kept._save()
    assert writes == [80.0]
    clock[0] = 87.0
    kept._save()
    assert writes == [80.0, 87.0]


def test_kept_rows_are_saved_on_a_schedule_that_grows_with_their_cost(
    tmp_path, monkeypatch
):
    from factoryline import repo_scan_lanes as lanes

    clock, writes = [100.0], []

    def slow_write(self):
        writes.append(clock[0])
        clock[0] += 0.5

    monkeypatch.setattr(lanes.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(lanes._KeptScanRows, "_write", slow_write)
    names = [f"m{n}.py" for n in range(200)]
    sources = [{"path": name, "sha256": "0" * 64} for name in names]
    memo = (tmp_path / "observations.bin", b"key", (b"shared", sources))
    kept = lanes._KeptScanRows(memo, {}, [], None, lambda: True)
    kept.root, kept.seen, kept.bound = tmp_path, set(), set(names)
    row = {"path": "m0.py", "line": 1}
    for name in names:
        kept.keep_check(name, [dict(row, path=name)])
        clock[0] += 0.2
    # Every finished row is kept, while saving takes a small share of the time.
    assert len(kept.second) == len(names)
    assert 2 <= len(writes) <= 6
    # One stalled write must not stop later work from being saved.
    kept.written, kept.cost = clock[0], 30
    clock[0] += 11
    before = len(writes)
    kept.keep_check(names[0], [dict(row)])
    assert len(writes) == before + 1


@pytest.mark.parametrize("failure", ["unverified", "raised"])
def test_failed_worker_pool_keeps_only_rows_from_earlier_attempts(
    tmp_path, monkeypatch, failure
):
    from factoryline import audit_action_refs as refs, repo_scan_lanes as lanes
    from factoryline import worker_budget

    names = ["early.py", "pool.py", "late.py"]
    for name in names:
        (tmp_path / name).write_text("x = 1\n")
    sources = [{"path": name, "sha256": "0" * 64} for name in names]
    memo = (tmp_path / "observations.bin", b"key" * 11, (b"shared", sources))
    kept = lanes._KeptScanRows(memo, {}, [], None, lambda: True)
    kept.root, kept.stamp = tmp_path, None
    kept.stamp = kept._stamp()
    kept._resume()
    early = [None, [], "audited"]
    kept.rows, kept.seen, kept.first = {"early.py": early}, {"early.py"}, 1
    kept.resumed = dict(kept.rows)

    from concurrent.futures import Future

    late = Future()

    class Pool:
        def submit(self, _run, index):
            if index == 2:
                return late
            early = Future()
            early.set_result(
                ([(tmp_path / "pool.py", (None, ["pool"], "audited"))], None)
            )
            return early

    save_row = kept.keep

    def checkpoint(path, row):
        save_row(path, row)
        if failure == "raised":
            late.set_exception(RuntimeError("Shared batch rejected."))
        else:
            late.set_result(None)

    from factoryline import credential_role_constructor_provider as snapshot

    monkeypatch.setattr(refs, "spawn_scan_workers", lambda *_: 2)
    monkeypatch.setattr(snapshot, "_spawn_scan_chunks", lambda *_, **__: [1, 2])
    monkeypatch.setattr(worker_budget, "persistent_spawn_pool", lambda _: Pool())
    monkeypatch.setattr(worker_budget, "retire_spawn_pool", lambda _, **kwargs: None)
    monkeypatch.setattr(worker_budget, "spawn_pool_failure", lambda: None)
    stats = {"keep_row": checkpoint, "second_pass": kept}
    token = worker_budget._SCAN_STATS.set(stats)
    try:
        jobs = [(tmp_path / name,) for name in names[1:]]
        assert refs.map_scan_jobs_spawned(jobs, tmp_path, {}, None, False, {}) is None
    finally:
        worker_budget._SCAN_STATS.reset(token)
    # The serial scan replaces the failed pool. Its own row must be the one kept.
    assert set(kept.rows) == {"early.py"}
    saved = lanes._read_python_scan(kept.path, kept.key, kept.scope)
    assert set(saved["rows"]) == {"early.py"}
    kept.keep(tmp_path / "pool.py", (None, ["serial"], "audited"))
    assert kept.rows["pool.py"][1] == ["serial"]


def test_rejected_worker_batch_leaves_no_rows_for_a_retry(resumable_scan):
    from factoryline import audit_action_refs, repo_scan_lanes
    from factoryline.runtime_audit_common import RuntimeAuditError
    from factoryline.worker_budget import _SCAN_STATS

    resumable_scan(3)
    path = next(resumable_scan.cache.glob("python-*/observations-partial.bin"))
    assert json.loads(path.read_bytes()[32:])["rows"]
    kept = object.__new__(repo_scan_lanes._KeptScanRows)
    kept.rows, kept.second, kept.seen = {"a.py": [None, [], "audited"]}, {}, {"a.py"}
    kept.path = path
    token = _SCAN_STATS.set({"second_pass": kept})
    try:
        with pytest.raises(RuntimeAuditError, match="Shared batch rejected"):
            audit_action_refs._batch_absorb({}, [(False, [])])
    finally:
        _SCAN_STATS.reset(token)
    assert not kept.rows and not kept.seen and not path.exists()


def test_resume_leaves_the_cache_file_another_scan_is_writing(resumable_scan):
    resumable_scan(3)
    shard = next(resumable_scan.cache.glob("python-*"))
    active, torn = shard / "observations-now.tmp", shard / "observations-old.tmp"
    active.write_bytes(b"being written")
    torn.write_bytes(b"torn write")
    os.utime(torn, (1, 1))
    resumable_scan(3)
    assert active.exists() and not torn.exists()


def test_scan_checkpoint_denial_does_not_stall_dispatch(tmp_path, monkeypatch):
    import tempfile
    from factoryline import repo_scan_lanes as lanes

    memo = (tmp_path / "observations.bin", b"key", (b"shared", []))
    kept = lanes._KeptScanRows(memo, {}, [], None, lambda: True)
    kept.start(tmp_path, {}, {})
    attempts = []

    def denied(path, flags, mode):
        attempts.append((path, flags, mode))
        raise PermissionError("cache unavailable")

    with monkeypatch.context() as guard:
        guard.setattr(
            tempfile, "mkstemp", lambda *a, **k: pytest.fail("unbounded Windows retry")
        )
        guard.setattr(lanes.os, "open", denied)
        kept._write(spawn_pending=True)
    assert len(attempts) == 1
    path, flags, mode = attempts[0]
    assert path.parent == tmp_path and path.name.startswith("observations-")
    assert flags & os.O_EXCL and flags & os.O_CREAT and mode == 0o600
    assert not list(tmp_path.iterdir())


def test_scan_checkpoint_preserves_other_writer_and_previous_result(
    tmp_path, monkeypatch
):
    from factoryline import repo_scan_lanes as lanes

    path = tmp_path / "observations.bin"
    args = path, b"key", (b"scope", [])
    assert lanes._seal_python_scan(*args, '{"version":1}')
    existing = tmp_path / ("observations-" + "ab" * 16 + ".tmp")
    existing.write_bytes(b"another writer")
    with monkeypatch.context() as guard:
        guard.setattr(lanes.os, "urandom", lambda size: b"\xab" * size)
        with pytest.raises(FileExistsError):
            lanes._seal_python_scan(*args, '{"version":2}')
    assert existing.read_bytes() == b"another writer"

    def reject(*args):
        raise PermissionError("destination locked")

    monkeypatch.setattr(lanes.os, "replace", reject)
    with pytest.raises(PermissionError):
        lanes._seal_python_scan(*args, '{"version":3}')
    assert set(tmp_path.iterdir()) == {existing, path}
    assert lanes._read_python_scan(*args) == {"version": 1}


def test_interrupted_context_or_legacy_checkpoint_does_not_disable_spawn(tmp_path):
    from factoryline import repo_scan_lanes as lanes

    memo = (tmp_path / "observations.bin", b"key", (b"shared", []))

    def resume():
        kept = lanes._KeptScanRows(memo, {}, [], None, lambda: True)
        kept.start(tmp_path, {}, {})
        return kept

    assert not resume().stats["serial_rows"]
    kept = resume()
    assert not kept.stats["serial_rows"]
    assert not kept.path.exists()
    lanes._seal_python_scan(
        kept.path, kept.key, kept.scope, '{"first":0,"rows":{},"second":{}}'
    )
    assert not resume().stats["serial_rows"]


def test_scan_goes_serial_after_a_pool_attempt_that_kept_nothing(
    resumable_scan, monkeypatch
):
    from factoryline import audit_action_refs

    pooled = []

    def killed_pool(*args):
        pooled.append(1)
        raise _ScanKilled

    from factoryline import (
        context_efficiency,
        credential_role_constructor_provider,
        worker_budget,
    )

    monkeypatch.setattr(audit_action_refs, "spawn_scan_workers", lambda *_: 2)
    monkeypatch.setattr(worker_budget, "spawn_pool_failure", lambda: None)
    monkeypatch.setattr(
        credential_role_constructor_provider,
        "_spawn_scan_chunks",
        lambda *a, **kw: [1, 2],
    )
    monkeypatch.setattr(worker_budget, "persistent_spawn_pool", killed_pool)
    dispatch = context_efficiency._dispatch_security_scan_jobs

    def eligible(audit, *args):
        # The pool only takes an unpatched analyzer.
        audit._security_scan_tree.__module__ = "factoryline.review_audits"
        return dispatch(audit, *args)

    monkeypatch.setattr(context_efficiency, "_dispatch_security_scan_jobs", eligible)
    assert resumable_scan(3) == ([], None) and len(pooled) == 1
    files, _ = resumable_scan(3)
    assert len(files) == 3 and len(pooled) == 1
    # Serial progress makes the pool eligible again for the files that remain.
    assert resumable_scan(3) == ([], None) and len(pooled) == 2


def test_kept_scan_rows_are_bounded_and_evicted_with_their_folder(
    resumable_scan, monkeypatch
):
    from factoryline import repo_coordination, repo_scan_lanes

    resumable_scan(3)
    (shard,) = resumable_scan.cache.glob("python-*")
    assert [p.name for p in shard.iterdir()] == ["observations-partial.bin"]
    (shard / "observations-left.tmp").write_bytes(b"torn write")
    monkeypatch.setattr(repo_coordination, "_STATIC_SCAN_DISK_MAX_ENTRIES", 1)
    os.utime(shard, (1, 1))
    repo_coordination._make_scan_shard(shard.with_name("python-" + "a" * 24))
    assert not shard.exists()

    monkeypatch.setattr(repo_scan_lanes, "_SCAN_CACHE_BYTES", 32)
    resumable_scan(3)
    assert not list(shard.glob("*"))


def test_scan_cache_key_binds_pytest_sources_without_collecting_twice(
    tmp_path, monkeypatch
):
    from factoryline import pytest_collection_audit as collection
    from factoryline.context_efficiency import _scan_input_key

    test = tmp_path / "test_edge.py"
    hook = tmp_path / "conftest.py"
    test.write_text("def test_edge(): assert 1\n")
    hook.write_text("# hook a\n")
    parse_calls = []
    original = collection._pytest_collection_hook_names

    def observe(*args):
        parse_calls.append(1)
        return original(*args)

    monkeypatch.setattr(collection, "_pytest_collection_hook_names", observe)
    with collection.advisory_collection_context():
        first = _scan_input_key(tmp_path, {})
        assert first and _scan_input_key(tmp_path, {}) == first
        test.write_text("def test_edge(): assert 2\n")
        second = _scan_input_key(tmp_path, {})
        hook.write_text("# hook b\n")
        third = _scan_input_key(tmp_path, {})
        (tmp_path / "pytest.ini").write_text("[pytest]\npython_files = edge_*.py\n")
        fourth = _scan_input_key(tmp_path, {})
        assert len({key[0] for key in (first, second, third, fourth)}) == 4
        assert not parse_calls
        collection._pytest_collection_config(tmp_path)
        assert parse_calls
        (tmp_path / "pytest.ini").write_bytes(b" " * 1_000_001)
        assert _scan_input_key(tmp_path, {}) is None


def test_scan_heartbeat_counts_unique_visits_without_conferring_coverage():
    from factoryline.cli_scan_delta import scan_heartbeat
    from factoryline.worker_budget import _ScanProgress

    stats = {"phase": "Python spawn analysis", "python_files_reused": 1}
    progress = _ScanProgress(stats)
    progress.observe(b'CF_SCAN {"total":12}')
    for i in (0, 1, 1, 2, 3, 4):
        progress.observe(
            f'CF_SCAN {{"file":"{i}.py","findings":[],"audited":true}}'.encode()
        )
    first = scan_heartbeat(stats, 135)
    assert "5/12 visited" in first and "~" not in first
    progress.observe(b'CF_SCAN {"file":"5.py","findings":[],"audited":true}')
    assert "~" not in scan_heartbeat(stats, 140)
    for i in range(6, 10):
        progress.observe(
            f'CF_SCAN {{"file":"{i}.py","findings":[],"audited":false}}'.encode()
        )
    assert "10/12 visited · ~4s" in scan_heartbeat(stats, 145)
    for i in range(10, 12):
        progress.observe(
            f'CF_SCAN {{"file":"{i}.py","findings":[],"audited":false}}'.encode()
        )
    assert "12/12 visited · verifying results" in scan_heartbeat(stats, 150)
    assert (
        progress.partial(240, True)["static_security"]["audit_coverage"][
            "files_audited"
        ]
        == 6
    )
    progress.observe(b'CF_SCAN {"coverage":{"files_audited":6}}')
    assert "visited" not in scan_heartbeat(stats, 155)


def test_scan_progress_is_limited_to_stderr(capsys):
    from factoryline.cli_first_lap import _scan_heartbeat
    from unittest.mock import Mock
    import time

    stop = Mock()
    stop.wait.side_effect = [False, True]
    _scan_heartbeat(
        stop,
        time.perf_counter(),
        {"phase": "Python analysis", "python_files_reused": 0},
    )
    output = capsys.readouterr()
    assert not output.out and "Python analysis" in output.err
    assert stop.wait.call_count == 2


@pytest.mark.parametrize(
    "relative,value,expected",
    [
        ("tests/conftest.py", "test key", "CRITICAL"),
        ("tests/test_config.py", "test key", "CRITICAL"),
        ("service/settings.py", "test key", "CRITICAL"),
        ("tests/test_config.py", "test key plus private material", "CRITICAL"),
        ("tests/test_config.py", "A91m2Zp8notAPlaceholder", "CRITICAL"),
    ],
)
def test_python_fixture_key_does_not_exempt_real_credentials(
    tmp_path, capsys, relative, value, expected
):
    src = tmp_path / relative
    src.parent.mkdir()
    src.write_text(f"SECRET_KEY = {value!r}\n")
    code, gate, result, _ = _gate_scan(tmp_path, capsys)
    assert code == 2 and gate["new_counts"] == {expected: 1}
    assert [row["path"] for row in gate["block"]] == [relative]
    assert gate["advisory"] == []
    assert result["static_security"]["findings"][0]["severity"] == expected
    assert value not in json.dumps(result)


@pytest.mark.parametrize("exported", [False, True])
def test_python_fixture_key_requires_scoped_fixture(tmp_path, capsys, exported):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_config.py").write_text(
        "import pytest\n@pytest.fixture\ndef config():\n"
        + ("    global SECRET_KEY\n" if exported else "")
        + "    SECRET_KEY = 'test key'\n    return {'key': SECRET_KEY}\n"
    )
    code, gate, result, _ = _gate_scan(tmp_path, capsys)
    if exported:
        assert code == 2 and gate["new_counts"] == {"CRITICAL": 1}
        assert gate["advisory"] == []
    else:
        assert code == 0 and gate["block"] == []
        assert gate["advisory"][0]["severity"] == "INFO"
    assert any(
        row["severity"] == ("CRITICAL" if exported else "INFO")
        for row in result["static_security"]["findings"]
    )


def test_harness_quality_is_advisory_but_credentials_still_gate(tmp_path, capsys):
    tests = tmp_path / "tests"
    tests.mkdir()
    fixture_source = "SECRET_KEY = 'synthetic-fixture-sample-424242'\n"
    (tests / "conftest.py").write_text(
        fixture_source + "def test_empty():\n    assert True\n"
    )
    code, gate, result, _ = _gate_scan(tmp_path, capsys, "--fail-on", "low")
    assert code == 1 and gate["new_counts"] == {"CRITICAL": 1}
    assert [row["code"] for row in gate["block"]] == ["SECURITY_HARDCODED_SECRET"]
    assert [row["code"] for row in gate["advisory"]] == ["QUALITY_HOLLOW_TEST"]
    assert gate["advisory"][0]["severity"] == "MEDIUM"
    assert len(result["static_security"]["findings"]) == 2
    app = tmp_path / "app"
    app.mkdir()
    (app / "settings.py").write_text(fixture_source)
    code, gate, _, _ = _gate_scan(tmp_path, capsys, "--strict")
    assert code == 2 and len(gate["advisory"]) == 1
    assert {row["path"] for row in gate["block"]} == {
        "app/settings.py",
        "tests/conftest.py",
    }


def test_python_fixture_key_imported_into_production_is_blocking(tmp_path, capsys):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_config.py").write_text("SECRET_KEY = 'test key'\n")
    (tmp_path / "settings.py").write_text("from tests.test_config import SECRET_KEY\n")
    (tmp_path / "pytest.ini").write_text("[pytest]\npython_files = check_*.py\n")
    code, gate, _, _ = _gate_scan(tmp_path, capsys)
    assert code == 2 and gate["new_counts"]["CRITICAL"] == 1


def test_fixture_severity_is_only_a_display_choice(monkeypatch):
    from factoryline.security_sensors.fast_checks import format_fast_checks

    fc = {
        "patterns": {
            "state": "OK",
            "files_matched": 2,
            "finding_count": 2,
            "files_scanned": 2,
        },
        "findings": [
            {
                "source": "pattern",
                "rule_id": "TSJS-EVAL-001",
                "severity": "error",
                "line": 1,
                "path": name,
                "message": "example",
            }
            for name in ("one.test.cjs", "production.js")
        ],
    }
    monkeypatch.delenv("FACTORY_TEST_EVAL_LEVEL", raising=False)
    output = " ".join(format_fast_checks(fc))
    assert "INFO TSJS-EVAL-001 one.test.cjs" in output
    assert "HIGH TSJS-EVAL-001 production.js" in output
    assert fc["findings"][0]["severity"] == "error"
    monkeypatch.setenv("FACTORY_TEST_EVAL_LEVEL", "original")
    assert "MEDIUM TSJS-EVAL-001 one.test.cjs" in " ".join(format_fast_checks(fc))


def test_worker_setup_precedes_scan_summary(tmp_path, capsys):
    (tmp_path / "client.js").write_text("export const total = 2;")
    assert main(["scan", str(tmp_path), "--static-only"]) == 0
    text = capsys.readouterr().out
    assert text.index("factory adopt --verify-workers") < text.index("result   :")
    assert "javascript" in text and "NOT_RUN" in text


def test_native_usage_refreshes_next_second_without_recounting_cache(
    tmp_path, monkeypatch
):
    import hashlib
    from factoryline import savings

    session = "meter-refresh-test"
    app = "codex-" + hashlib.sha256(session.encode()).hexdigest()[:12]
    monkeypatch.setenv("CODEX_THREAD_ID", session)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    clock = [100.1]
    counter = [10]
    reads = []

    class SnapshotClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls.fromtimestamp(1_700_000_000, tz)

    monkeypatch.setattr(savings, "datetime", SnapshotClock)
    monkeypatch.setattr(savings.time, "monotonic", lambda: clock[0])

    def read_counter(root, home, selected, identity):
        assert identity == {}
        reads.append(selected)
        return counter[0], 1_699_999_999

    monkeypatch.setattr(savings, "_codex_total", read_counter)
    savings._native_snapshot.cache_clear()
    try:
        first = savings.native_usage(tmp_path, app)
        assert first == {
            "source": "codex",
            "tokens": "10",
            "age": "current",
            "reported_at": 1_699_999_999,
        }
        counter[0] = 25
        assert savings.native_usage(tmp_path, app) == first
        assert len(reads) == 1
        clock[0] = 101.1
        assert savings.native_usage(tmp_path, app)["tokens"] == "25"
        assert len(reads) == 2
        monkeypatch.setenv("FACTORY_AUTO_USAGE", "off")
        assert savings.native_usage(tmp_path, app) is None
    finally:
        savings._native_snapshot.cache_clear()


def test_first_proof_filters_noise_without_renumbering(tmp_path):
    from factoryline.e2e_proof import _first_proof_function, first_proof_apply_site

    source = """def check(x):
    logger.debug("value", x < 1)
    logging.info(x < 2)
    if typing.TYPE_CHECKING:
        return x < 3
    else:
        if x < 4:
            return False
    label = f"{x < 5}"
    text = "{}".format(x < 6)
    description = "%s" % (x < 7)
    if x < 8:  # factory: ignore-mutant
        return True
    if x == "# factory: ignore-mutant":
        return logger.info(x < 9)
    return x < 10  # factory: ignore-mutant extra
"""
    module = tmp_path / "subject.py"
    module.write_text(source)
    func, sites = _first_proof_function(module, "check", {})
    comparisons = [site for site in sites if site["kind"] == 0]
    assert [site["line"] for site in comparisons] == [7, 14, 15, 16]
    assert first_proof_apply_site(source, func, comparisons[0])[:2] == (
        "x < 4",
        "x >= 4",
    )
    assert [site["line"] for site in sites if site["kind"] == 2] == [8, 13, 15, 16]


def test_first_proof_ignored_only_has_no_candidate(tmp_path):
    from factoryline.e2e_proof import _first_proof_function

    module = tmp_path / "subject.py"
    module.write_text("""def check(x):
    if TYPE_CHECKING:
        return x > 0
    return x > 1  # factory: ignore-mutant
""")
    assert _first_proof_function(module, "check", {}) is None


@pytest.mark.parametrize(
    "relative, function, value, expected",
    [
        ("tests/conftest.py", "fixture", "test key", "MEDIUM"),
        ("tests/test_config.py", "test", "test key", "MEDIUM"),
        ("tests/test_config.py", "test", "config", "MEDIUM"),
        ("tests/test_config.py", "test", "secret_key", "MEDIUM"),
        ("tests/test_config.py", "test", "? key", "CRITICAL"),
        ("tests/test_config.py", "test", "A8bc9Z3x", "CRITICAL"),
        ("tests/test_config.py", "test", "test key plus private material", "CRITICAL"),
        ("tests/test_config.py", "helper", "test key", "MEDIUM"),
        ("settings.py", "test", "test key", "CRITICAL"),
        ("examples/app.py", "helper", "dev", "MEDIUM"),
    ],
)
def test_explicit_flask_test_signing_literals(relative, function, value, expected):
    import ast

    from factoryline.source_provenance import positional_credential_findings

    prefix = "from flask import Flask\n"
    if function == "fixture":
        prefix += "import pytest\n@pytest.fixture\ndef app():\n"
    else:
        prefix += f"def {function}_config():\n"
    tree = ast.parse(
        prefix
        + "    app = Flask(__name__)\n"
        + f"    app.config.update(TESTING=True, SECRET_KEY={value!r})\n"
        + ("    return app\n" if function == "fixture" else "    assert app.testing\n")
    )
    rows = positional_credential_findings(tree, relative, None)
    assert len(rows) == 1 and rows[0]["severity"] == expected
    assert value not in rows[0].get("message", "")


def test_live_inline_change_must_preserve_surrounding_markup():
    from factoryline.release_route_integrity import _same_inline_markup

    marker = b' type="application/x-factory-live"'
    old = (b"<style>.a{color:red}</style><p>", marker, b"</p>")
    new = (b"<style>/* theme */.a{color:blue}</style><p>", marker, old[2])
    assert _same_inline_markup(old, new)
    assert not _same_inline_markup(old, (new[0] + b"<img>", marker, new[2]))
    assert not _same_inline_markup(old, (new[0], marker, b"<a>"))
    assert not _same_inline_markup(old, (new[0], b"", new[2]))
    for value in (b"url(x)", b"u/**/rl(x)", b"</STYLE><style>", b"@import 'x'"):
        assert not _same_inline_markup(old, (new[0].replace(b"blue", value), *new[1:]))


def test_remaining_php_preserves_unchecked_languages_and_drops_stale_credit():
    from factoryline.workflow_audit import remaining_php

    row = {"php": {"executed": True}}
    other = [".php", ".rs"]
    scan = {"staged_scope": {"captured": []}}
    calls = []

    def checked(paths, actual, scope, compiler, capture, complete):
        calls.append((paths, scope))
        return True

    args = (other, ["a.php", "b.rs"], row)
    assert remaining_php(*args, "block", scan, True, None, checked) == other
    assert "php" not in row and not calls
    assert remaining_php(*args, "warn", scan, True, None, checked) == [".rs"]
    assert calls == [(args[1], scan["staged_scope"])]


def test_mixed_staged_sources_require_pinned_syntax_and_exact_bytes(
    tmp_path, monkeypatch
):
    from hashlib import sha256
    import time
    from factoryline import assembly_process, first_lap

    php = "unit.php"
    blobs = {php: b"<?php exit(1);"}
    files = [
        {
            "path": name,
            "sha256": sha256(raw).hexdigest(),
            "bytes": len(raw),
            "handling": "literal_policy",
            "language": "php",
        }
        for name, raw in blobs.items()
    ]
    row = {
        "omitted": 0,
        "pattern_state": "OK",
        "leads": 0,
        "file_policy": {
            "state": "OBSERVED",
            "gaps": 0,
            "leads": [],
            "files": files,
            "counts": {"literal_policy": 1},
        },
        "text_integrity": {
            "omitted_count": 0,
            "findings": [],
            "coverage": {"source": dict(matched=1, checked=1, failed=0)},
        },
    }
    monkeypatch.setattr(
        first_lap, "_staged_source_blobs", lambda *args: {php: blobs[php]}
    )

    def gaps():
        return first_lap.document_and_language_gaps(
            [".php"],
            [php],
            row,
            "warn",
            {"staged_scope": {"captured": files}},
            (tmp_path, time.monotonic() + 10),
            None,
        )

    monkeypatch.setenv("FACTORY_STAGED_PHP", "operator-php")
    monkeypatch.setenv("FACTORY_STAGED_PHP_SHA256", "a" * 64)
    linted = []

    def lint(raw, root, deadline):
        linted.append(raw)
        return "a" * 64

    monkeypatch.setattr(assembly_process, "_lint_staged_php", lint)
    assert gaps() == []
    assert row["php"] == {
        "files": {php: sha256(blobs[php]).hexdigest()},
        "php_sha256": "a" * 64,
        "executed": False,
    }
    row["file_policy"]["leads"] = ["review"]
    assert gaps()
    assert "php" not in row
    row["file_policy"]["leads"] = []
    blobs[php] = b"<?php exit(2);"
    assert gaps()
    blobs[php] = b"<?php exit(1);"
    monkeypatch.delenv("FACTORY_STAGED_PHP", raising=False)
    assert gaps()
    assert "php" not in row
    assert linted == [blobs[php]]


def test_discovery_looks_each_import_path_up_once(tmp_path, monkeypatch):
    from factoryline import adoption

    (tmp_path / "tests").mkdir()
    (tmp_path / "shop.py").write_text(
        "def total(x):\n    y = x + 1\n    return y\n", encoding="utf-8"
    )
    for name in "abc":
        (tmp_path / "tests" / f"test_{name}.py").write_text(
            "import absent\nfrom shop import total\n\n\n"
            "def test_total():\n    assert total(1) == 2\n",
            encoding="utf-8",
        )
    looked, original = [], Path.is_file

    def track(path):
        if path.stem in ("shop", "absent"):
            looked.append(path)
        return original(path)

    monkeypatch.setattr(Path, "is_file", track)
    survey = adoption.first_proof_survey(tmp_path)
    assert survey["python_tests"] == 3 and survey["no_repo_function_call"] == 0
    assert looked and len(looked) == len(set(looked))


def test_scan_invalidation_tracks_only_bound_file_changes(tmp_path, capsys):
    from factoryline import compat_sha, cli_scan_delta as delta

    history = tmp_path / "observations.bin"
    key, scope = b"k" * 32, (b"scope",)

    def scan(inputs, config, mode="full"):
        def rows(data):
            return [{"path": p, "sha256": v * 64} for p, v in data.items()]

        result = {
            "schema": "factory.repo-scan.v1",
            "scope": mode,
            "static_security": {
                "sources": rows(inputs),
                "audit_coverage": {"complete": True},
                "oracle_context": {"configuration_sources": rows(config)},
            },
            "file_policy": {"files": [{"path": p} for p in inputs]},
            "assessment": {"files_truncated": False},
            "results": [],
            "timing": {"python_files_scanned": len(inputs), "python_files_reused": 0},
        }
        result["run_receipt_sha256"] = compat_sha(result)
        result["gate"] = {"decision": "FAIL"}
        receipt = delta._update_scan_history(history, key, scope, result, True)
        assert delta.observation(receipt) == result
        assert receipt["gate"]["decision"] == "FAIL"
        return receipt

    first = scan({"app.py": "a", "gone.py": "b"}, {"pytest.ini": "c"})
    assert "invalidation" not in first["delta"]
    second = scan({"app.py": "d", "new.py": "e"}, {"pytest.ini": "f"})
    assert second["delta"]["prior_receipt_sha256"] == first["run_receipt_sha256"]
    explanation = second["delta"]["invalidation"]
    assert explanation["reason"] == "inputs_changed"
    assert explanation["python_files_rechecked"] == 2
    assert explanation["edits"] == [
        {"path": "app.py", "kind": "source", "change": "modified"},
        {"path": "gone.py", "kind": "source", "change": "removed"},
        {"path": "new.py", "kind": "source", "change": "added"},
        {"path": "pytest.ini", "kind": "configuration", "change": "modified"},
    ]
    delta.print_delta(second)
    printed = capsys.readouterr().out
    assert "modified source: app.py" in printed and str(tmp_path) not in printed
    assert "d" * 64 not in printed
    same = scan({"app.py": "d", "new.py": "e"}, {"pytest.ini": "f"})
    assert same["delta"]["invalidation"]["reason"] == "same_measured_inputs"
    partial = scan({"app.py": "a"}, {}, "changed")
    assert partial["delta"]["invalidation"]["edits"] == [
        {"path": "app.py", "kind": "source", "change": "modified"}
    ]
    assert partial["delta"]["invalidation"]["scope"] == "overlap"
    assert (
        scan({"unrelated.py": "a"}, {}, "changed")["delta"]["invalidation"]["reason"]
        == "no_shared_inputs"
    )


def test_scan_invalidation_rejects_unsealed_and_unsafe_inputs():
    from factoryline import compat_sha, cli_scan_delta as delta

    result = {
        "scope": "full",
        "static_security": {"audit_coverage": {"complete": True}, "sources": []},
    }
    for path in (
        "/outside.py",
        "C:/private.py",
        "../escape.py",
        "unsafe\nname.py",
        "a\\b.py",
    ):
        result["static_security"]["sources"] = [{"path": path, "sha256": "a" * 64}]
        result.pop("run_receipt_sha256", None)
        result["run_receipt_sha256"] = compat_sha(result)
        assert delta._input_snapshot(result) is None
    result["static_security"]["sources"] = [{"path": "safe.py", "sha256": "a" * 64}]
    assert delta._input_snapshot(result) is None
    result.pop("run_receipt_sha256")
    result["run_receipt_sha256"] = compat_sha(result)
    assert delta._input_snapshot(result)
    current = delta._input_snapshot(result)
    assert (
        delta._input_changes(None, current, {})["reason"] == "input_history_unavailable"
    )
    old = {"scope": "full", "inputs": {"/private.py": ["source", "a" * 64]}}
    assert delta._input_changes(old, current, {})["edits"] == []
