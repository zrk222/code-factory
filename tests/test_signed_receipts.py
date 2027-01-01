from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import pytest
from scripts import verify_release_preflight as portable_verifier
from factoryline.signed_receipts import (
    SignedReceiptError,
    bundle_path_for,
    receipt_status,
    resolve_sigstore_command,
    sign_receipt,
    validate_receipt,
    verify_receipt,
)
from factoryline.cli import main
from factoryline.enterprise_receipts import canonical_json
from factoryline.signed_receipts import MUTATION_GATE_SCHEMA, verify_receipt_mutations
from factoryline.receipt_index import build_receipt_index
from factoryline.runtime_audit import runtime_audit_status
from factoryline.runtime_audit_common import canonical_bytes, sha256_bytes
from factoryline.runtime_audit_contract import LANES
from datetime import datetime, timedelta, timezone
from factoryline.enterprise_receipts import generate_key_material, sign_payload
from factoryline.runtime_audit_common import (
    RuntimeAuditError,
)
from factoryline.runtime_audit_contract import (
    PLAN_SCHEMA,
    PLAN_TYPE,
    verify_runtime_audit_plan,
)
from factoryline.intake_parameters import REQUIRED_AUDIT_LANES
from test_adoption_guide import _intake
from conftest import run_script


def _receipt(tmp_path: Path) -> Path:
    path = tmp_path / "build.json"
    path.write_text(
        json.dumps(
            {"schema": "factory.receipt.v2", "module": "factoryline", "ok": True}
        ),
        encoding="utf-8",
    )
    return path


def test_receipt_validation_rejects_non_receipt_json(tmp_path):
    path = tmp_path / "not-receipt.json"
    path.write_text('{"schema":"other.v1"}', encoding="utf-8")
    with pytest.raises(SignedReceiptError, match="E_INVALID_RECEIPT"):
        validate_receipt(path)


def test_receipt_validation_bounds_read_before_parsing(tmp_path, monkeypatch):
    import factoryline.signed_receipts as receipts

    path = tmp_path / "oversized.json"
    path.write_bytes(
        b'{"schema":"factory.receipt.v2"}' + b" " * receipts.MAX_RECEIPT_BYTES
    )
    monkeypatch.setattr(
        receipts.json,
        "loads",
        lambda *_args, **_kwargs: pytest.fail("parsed oversize receipt"),
    )
    with pytest.raises(SignedReceiptError) as error:
        validate_receipt(path)
    assert error.value.code == "E_RECEIPT_SIZE"


def test_receipt_validation_accepts_exact_byte_limit(tmp_path):
    import factoryline.signed_receipts as receipts

    path = tmp_path / "boundary.json"
    prefix = b'{"schema":"factory.receipt.v2"}'
    path.write_bytes(prefix + b" " * (receipts.MAX_RECEIPT_BYTES - len(prefix)))
    assert path.stat().st_size == receipts.MAX_RECEIPT_BYTES
    assert validate_receipt(path)["schema"] == "factory.receipt.v2"


@pytest.mark.parametrize(
    "raw",
    [
        b'{"schema":"factory.receipt.v2","schema":"factory.receipt.v3"}',
        b'{"schema":"factory.receipt.v2","ok":true,"ok":false}',
        b'{"schema":"factory.receipt.v2","nested":{"field":1,"field":2}}',
    ],
)
def test_receipt_validation_rejects_duplicate_members(tmp_path, raw):
    path = tmp_path / "duplicate.json"
    path.write_bytes(raw)
    with pytest.raises(SignedReceiptError) as error:
        validate_receipt(path)
    assert error.value.code == "E_INVALID_RECEIPT"


@pytest.mark.parametrize(
    "raw",
    [
        b'{"schema":"factory.receipt.v2","value":NaN}',
        b'{"schema":"factory.receipt.v2","value":Infinity}',
        b'{"schema":"factory.receipt.v2","value":1e999}',
        b'{"schema":"factory.receipt.v2","value":"\xff"}',
        b'{"schema":"factory.receipt.v2","value":'
        + b"[" * 1200
        + b"0"
        + b"]" * 1200
        + b"}",
    ],
)
def test_receipt_validation_normalizes_invalid_bounded_json(tmp_path, raw):
    path = tmp_path / "invalid.json"
    path.write_bytes(raw)
    with pytest.raises(SignedReceiptError) as error:
        validate_receipt(path)
    assert error.value.code == "E_INVALID_RECEIPT"


def test_enterprise_json_depth_is_bounded_before_parse_and_ignores_string_delimiters(
    monkeypatch,
):
    from factoryline import enterprise_receipts as receipts

    previous_limit = sys.getrecursionlimit()
    try:
        sys.setrecursionlimit(max(previous_limit, 5000))
        delimiters = 'quoted braces { [ and escaped quote: "'
        at_limit = (
            "[" * receipts.MAX_JSON_DEPTH
            + json.dumps(delimiters)
            + "]" * receipts.MAX_JSON_DEPTH
        )
        parsed = receipts._json_loads(at_limit)
        assert len(parsed) == 1

        bom_bytes = b"\xef\xbb\xbf" + at_limit.encode("utf-8")
        assert receipts._json_loads(bom_bytes) == parsed

        def unexpected_parse(*_args, **_kwargs):
            pytest.fail("excessive nesting reached json.loads")

        monkeypatch.setattr(receipts.json, "loads", unexpected_parse)
        excessive = (
            "[" * (receipts.MAX_JSON_DEPTH + 1)
            + "0"
            + "]" * (receipts.MAX_JSON_DEPTH + 1)
        )
        with pytest.raises(ValueError, match="maximum depth"):
            receipts._json_loads(excessive)
    finally:
        sys.setrecursionlimit(previous_limit)


def test_unsigned_receipt_is_never_reported_verified(tmp_path):
    result = receipt_status(_receipt(tmp_path))
    assert result.verdict == "UNSIGNED"
    assert result.to_dict()["schema"] == "factory.sigstore.result.v1"


def test_missing_sigstore_returns_install_action(monkeypatch):
    monkeypatch.setattr("factoryline.signed_receipts.shutil.which", lambda name: None)
    monkeypatch.setattr(
        "factoryline.signed_receipts.importlib.util.find_spec", lambda name: None
    )
    with pytest.raises(SignedReceiptError, match="E_SIGSTORE_UNAVAILABLE") as error:
        resolve_sigstore_command()
    assert "factoryline-code-factory[sigstore]" in str(error.value)


def test_sign_receipt_delegates_to_sigstore_and_requires_bundle(tmp_path, monkeypatch):
    receipt = _receipt(tmp_path)

    def fake_run(args, **kwargs):
        assert args[-2:] == ["sign", str(receipt.resolve())]
        assert kwargs["timeout"] == 300
        bundle_path_for(receipt.resolve()).write_text(
            '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}'
        )
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr("factoryline.signed_receipts.subprocess.run", fake_run)
    result = sign_receipt(receipt, command=["sigstore"])
    assert result.verdict == "SIGNED"
    assert Path(result.bundle_path).exists()


def test_sign_receipt_fails_when_sigstore_produces_no_bundle(tmp_path, monkeypatch):
    receipt = _receipt(tmp_path)
    monkeypatch.setattr(
        "factoryline.signed_receipts.subprocess.run",
        lambda args, **kwargs: subprocess.CompletedProcess(args, 0, "", ""),
    )
    with pytest.raises(SignedReceiptError, match="E_SIGNING_FAILED"):
        sign_receipt(receipt, command=["sigstore"])


def test_verify_requires_expected_identity_before_running_sigstore(tmp_path):
    receipt = _receipt(tmp_path)
    with pytest.raises(SignedReceiptError, match="E_IDENTITY_REQUIRED"):
        verify_receipt(
            receipt, cert_identity="", cert_oidc_issuer="issuer", command=["sigstore"]
        )


def test_verify_without_bundle_returns_unsigned_without_running_sigstore(
    tmp_path, monkeypatch
):
    receipt = _receipt(tmp_path)
    monkeypatch.setattr(
        "factoryline.signed_receipts.subprocess.run",
        lambda *args, **kwargs: pytest.fail("Sigstore must not run without a bundle"),
    )
    result = verify_receipt(
        receipt,
        cert_identity="workflow@example",
        cert_oidc_issuer="https://issuer.example",
        command=["sigstore"],
    )
    assert result.verdict == "UNSIGNED"


def test_verify_delegates_identity_chain_and_transparency_checks(tmp_path, monkeypatch):
    receipt = _receipt(tmp_path)
    bundle_path_for(receipt).write_text("{}", encoding="utf-8")

    def fake_run(args, **kwargs):
        assert args[-4:] == [
            "--cert-identity",
            "workflow@example",
            "--cert-oidc-issuer",
            "https://issuer.example",
        ]
        return subprocess.CompletedProcess(args, 0, "Verified OK", "")

    monkeypatch.setattr("factoryline.signed_receipts.subprocess.run", fake_run)
    result = verify_receipt(
        receipt,
        cert_identity="workflow@example",
        cert_oidc_issuer="https://issuer.example",
        command=["sigstore"],
    )
    assert result.verdict == "SIGSTORE_IDENTITY_VERIFIED"
    assert result.verification_method == "sigstore_identity"


def test_verify_is_fail_closed_on_sigstore_rejection(tmp_path, monkeypatch):
    receipt = _receipt(tmp_path)
    bundle_path_for(receipt).write_text("{}", encoding="utf-8")
    monkeypatch.setattr(
        "factoryline.signed_receipts.subprocess.run",
        lambda args, **kwargs: subprocess.CompletedProcess(
            args, 1, "", "signature mismatch"
        ),
    )
    with pytest.raises(SignedReceiptError, match="E_VERIFICATION_FAILED"):
        verify_receipt(
            receipt,
            cert_identity="workflow@example",
            cert_oidc_issuer="https://issuer.example",
            command=["sigstore"],
        )


def test_cli_receipt_status_is_json_and_unsigned_is_nonzero(tmp_path, capsys):
    from factoryline.cli import main

    receipt = _receipt(tmp_path)
    assert main(["receipt", "status", str(receipt)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "factory.sigstore.result.v1"
    assert payload["verdict"] == "UNSIGNED"
    assert "module" not in payload


def _compare_check(scope="staged"):
    from factoryline import compat_sha

    data = {
        "schema": "factory.check.v1",
        "scope": scope,
        "verdict": "PASS",
        "release_approval": False,
        "snapshot": {
            "head": COMMIT,
            "base": COMMIT if scope == "staged" else "d" * 40,
            "change_sha256": "b" * 64,
            "paths": ["PRIVATE/customer.txt"],
        },
    }
    return {**data, "receipt_sha256": compat_sha(data)}


def _compare_ci(aggregate=False):
    from factoryline.signed_receipts import (
        CI_CHECK_SCHEMA,
        CI_RECEIPT_SCHEMA,
        CI_COMMANDS,
    )

    commands = CI_COMMANDS if aggregate else CI_COMMANDS[:1]
    env = {"python": "3.11 PRIVATE", "platform": "Linux PRIVATE"}
    deps = ["package @ file:///PRIVATE/checkout"]
    return {
        "schema": CI_RECEIPT_SCHEMA if aggregate else CI_CHECK_SCHEMA,
        "identity": {
            "commit": COMMIT,
            "repository": "PRIVATE/repo",
            "ref": "refs/heads/main",
            "runner_os": "Linux",
        },
        "commands": [
            {"name": name, "argv": list(argv), "exit_code": 0}
            for name, argv in commands
        ],
        "ok": True,
        "environment": {n: dict(env) for n, _ in commands} if aggregate else env,
        "dependencies": {n: deps[:] for n, _ in commands} if aggregate else deps,
        "signature_status": "VERIFIED",
    }


def _run_compare(tmp_path, capsys, left, right, expected):
    paths = [tmp_path / f"PRIVATE-{i}.json" for i in (1, 2)]
    for path, data in zip(paths, (left, right)):
        if data is not None:
            path.write_bytes(
                data if isinstance(data, bytes) else json.dumps(data).encode()
            )
    assert main(
        ["receipt", "status", str(paths[0]), "--compare", str(paths[1])]
    ) == int(expected != "MATCH")
    captured = capsys.readouterr()
    assert "PRIVATE" not in captured.out + captured.err
    result = json.loads(captured.out)
    assert result["verdict"] == expected and result["signature_status"] == "UNVERIFIED"
    assert result["authority"] == "none" and result["release_approval"] is False
    return result


@pytest.mark.parametrize("aggregate", [False, True])
def test_receipt_compare_exact_provenance_is_advisory(
    tmp_path, capsys, monkeypatch, aggregate
):
    import factoryline.signed_receipts as receipts

    monkeypatch.setattr(
        receipts, "_run", lambda *a, **k: pytest.fail("unexpected signing operation")
    )
    left, right = _compare_ci(aggregate), _compare_ci(aggregate)
    right["identity"]["run_id"] = "new attempt"
    from factoryline.verifier_plane import compare_receipt_metadata

    result = _run_compare(tmp_path, capsys, left, right, "MATCH")
    paths = (tmp_path / "PRIVATE-1.json", tmp_path / "PRIVATE-2.json")
    assert receipts.compare_receipts(*paths) == result
    assert (
        compare_receipt_metadata(
            *paths,
            receipts._read_receipt,
            receipts.CI_RECEIPT_SCHEMA,
            receipts.CI_CHECK_SCHEMA,
        )
        == result
    )
    fields = result["fields"]
    assert set(fields.values()) == {"MATCH"}
    assert {p.name for p in tmp_path.iterdir()} == {"PRIVATE-1.json", "PRIVATE-2.json"}


def test_receipt_compare_local_and_ci_same_commit_different_scope(tmp_path, capsys):
    local = _compare_check("pr")
    fields = _run_compare(tmp_path, capsys, local, _compare_ci(), "DIFFERENT")["fields"]
    assert fields["commit"] == "MATCH" and fields["scope"] == "DIFFERENT"
    assert all(
        fields[key] == "UNKNOWN_LEFT" for key in ("runtime", "tools", "environment")
    )
    with pytest.raises(SignedReceiptError):
        validate_receipt(tmp_path / "PRIVATE-1.json")
    local["snapshot"]["paths"].clear()
    result = _run_compare(tmp_path, capsys, local, _compare_ci(), "ERROR")
    assert result["error"]["side"] == "left"


def test_receipt_compare_missing_provenance_and_staged_scope(tmp_path, capsys):
    fields = _run_compare(
        tmp_path, capsys, _compare_check(), _compare_check(), "INCOMPLETE"
    )["fields"]
    assert fields["tools"] == fields["runtime"] == fields["environment"] == "UNKNOWN"
    fields = _run_compare(
        tmp_path, capsys, _compare_check(), _compare_check("pr"), "DIFFERENT"
    )["fields"]
    assert fields["scope"] == fields["inputs"] == "DIFFERENT"


@pytest.mark.parametrize(
    ("key", "field"),
    [
        ("commit", "commit"),
        ("repository", "inputs"),
        ("ref", "inputs"),
        ("runner_os", "environment"),
    ],
)
def test_receipt_compare_ci_identity_drift(tmp_path, capsys, key, field):
    changed = _compare_ci()
    changed["identity"][key] = "d" * 40
    fields = _run_compare(tmp_path, capsys, _compare_ci(), changed, "DIFFERENT")[
        "fields"
    ]
    assert fields[field] == "DIFFERENT"


def test_receipt_compare_per_job_provenance_and_commands(tmp_path, capsys):
    changed = _compare_ci(True)
    changed["environment"]["tests"]["python"] = "3.12"
    changed["environment"]["quality"]["platform"] = "macOS"
    changed["dependencies"]["tests"].append("PRIVATE==2")
    changed["commands"][0]["argv"].append("--PRIVATE")
    fields = _run_compare(tmp_path, capsys, _compare_ci(True), changed, "DIFFERENT")[
        "fields"
    ]
    assert all(
        fields[k] == "DIFFERENT" for k in ("scope", "tools", "runtime", "environment")
    )
    incomplete = _compare_ci(True)
    incomplete["environment"].pop("tests")
    fields = _run_compare(
        tmp_path, capsys, _compare_ci(True), incomplete, "INCOMPLETE"
    )["fields"]
    assert fields["runtime"] == fields["environment"] == "UNKNOWN_RIGHT"


@pytest.mark.parametrize(
    "raw",
    [
        None,
        b'{"PRIVATE":1,"PRIVATE":2}',
        b'{"schema":"PRIVATE"}',
        b"[" * 130,
        pytest.param(b"x" * 1_000_001, id="over-limit"),
    ],
)
def test_receipt_compare_invalid_input_redacts_paths(tmp_path, capsys, raw):
    result = _run_compare(tmp_path, capsys, _compare_ci(), raw, "ERROR")
    assert result["error"] == {"code": "E_COMPARE_INPUT", "side": "right"}


def test_receipt_compare_failed_or_wrong_scope_cannot_match(tmp_path, capsys):
    failed = _compare_ci()
    failed["commands"][0]["exit_code"] = 1
    _run_compare(tmp_path, capsys, failed, failed, "INCOMPLETE")
    duplicate = _compare_ci(True)
    duplicate["commands"].append(duplicate["commands"][0])
    _run_compare(tmp_path, capsys, duplicate, duplicate, "ERROR")
    enterprise = {
        "schema": "factory.receipt.v2",
        "module": "factoryline",
        "stage": "tests",
        "feature": "PRIVATE",
        "tenant_id": "one",
        "run_id": "run",
        "ok": True,
        "ts": "2026-12-02T12:00:00Z",
        "subject_sha256": "d" * 64,
    }
    other = {**enterprise, "tenant_id": "two"}
    assert (
        _run_compare(tmp_path, capsys, enterprise, other, "DIFFERENT")["fields"][
            "scope"
        ]
        == "DIFFERENT"
    )


def test_cli_receipt_verify_requires_identity(capsys):
    from factoryline.cli import main

    with pytest.raises(SystemExit, match="2"):
        main(["receipt", "verify", "receipt.json"])
    assert "--cert-identity" in capsys.readouterr().err


def test_sigstore_workflow_uses_oidc_and_verifies_exact_workflow_identity():
    import re

    workflow = Path(".github/workflows/signed-receipts.yml").read_text(encoding="utf-8")
    assert "id-token: write" in workflow
    assert "persist-credentials: false" in workflow
    assert "verify: true" in workflow
    assert "signed-receipts.yml@refs/heads/main" in workflow
    issuers = re.findall(r"oidc-issuer:? \"?([^\s\"]+)", workflow)
    assert set(issuers) == {"https://token.actions.githubusercontent.com"}
    assert "tampered receipt unexpectedly verified" in workflow
    assert "factory verify-receipts" in workflow
    assert ".factory/challenges/verify-receipts.json" in workflow
    assert "PYPI_TOKEN" not in workflow


def test_release_receipts_reject_local_runner(tmp_path, monkeypatch):
    from factoryline.signed_receipts import produce_ci_receipt

    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    with pytest.raises(SignedReceiptError, match="E_CI_IDENTITY"):
        produce_ci_receipt(tmp_path, tmp_path / "receipt.json")


@pytest.mark.parametrize("index_flag", [None, "--assume-unchanged", "--skip-worktree"])
def test_ci_check_rejects_tracked_source_mutation(tmp_path, index_flag):
    import sys
    from factoryline.signed_receipts import _ci_run

    subprocess.run(["git", "init", str(tmp_path)], check=True, capture_output=True)
    source = tmp_path / "candidate.py"
    source.write_text("VALUE = 1\n")
    subprocess.run(["git", "add", "candidate.py"], cwd=tmp_path, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=CI fixture",
            "-c",
            "user.email=ci@example.invalid",
            "commit",
            "-m",
            "candidate",
        ],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    if index_flag:
        subprocess.run(
            ["git", "update-index", index_flag, "candidate.py"],
            cwd=tmp_path,
            check=True,
        )
    with pytest.raises(SignedReceiptError, match="E_CI_SOURCE_CHANGED"):
        _ci_run(
            tmp_path,
            "mutation",
            (
                sys.executable,
                "-c",
                "from pathlib import Path; Path('candidate.py').write_text('VALUE = 2\\n')",
            ),
        )
    assert not (tmp_path / "ci-mutation.log").exists()


def test_release_receipts_bind_commands_and_commit(tmp_path):
    from factoryline.signed_receipts import (
        CI_COMMANDS,
        CI_RECEIPT_SCHEMA,
        validate_ci_receipt,
    )

    path = tmp_path / "receipt.json"
    payload = {
        "schema": CI_RECEIPT_SCHEMA,
        "ok": True,
        "identity": {"commit": "a" * 40, "ref": "refs/heads/main"},
        "junit_sha256": "b" * 64,
        "commands": [
            {"name": n, "argv": list(a), "exit_code": 0} for n, a in CI_COMMANDS
        ],
    }
    path.write_text(json.dumps(payload))
    assert validate_ci_receipt(path, "a" * 40)["ok"]
    with pytest.raises(SignedReceiptError, match="E_CI_RECEIPT"):
        validate_ci_receipt(path, "c" * 40)
    payload["commands"][0]["exit_code"] = 1
    path.write_text(json.dumps(payload))
    with pytest.raises(SignedReceiptError, match="E_CI_RECEIPT"):
        validate_ci_receipt(path, "a" * 40)


def test_every_publisher_requires_attested_candidate_evidence():
    for name in (
        "publish",
        "jetbrains-marketplace",
        "vscode-marketplace",
        "openvsx",
        "huggingface-space",
    ):
        workflow = Path(f".github/workflows/{name}.yml").read_text()
        assert "factoryline.signed_receipts fetch-ci" in workflow, name


def test_ci_receipt_executes_only_one_fixed_check(tmp_path, monkeypatch):
    import factoryline.signed_receipts as receipts

    monkeypatch.setattr(receipts, "_ci_identity", lambda root: {"commit": "a" * 40})
    monkeypatch.setattr(receipts, "_ci_pristine", lambda root: None)
    executed = []

    def run(root, name, argv):
        executed.append(name)
        return {"name": name, "argv": list(argv), "exit_code": 0}

    monkeypatch.setattr(receipts, "_ci_run", run)
    monkeypatch.setattr(
        receipts.subprocess, "check_output", lambda *args, **kwargs: "pytest==8\n"
    )
    with pytest.raises(SignedReceiptError, match="E_CI_CHECK"):
        receipts.produce_ci_receipt(tmp_path, tmp_path / "receipt.json")
    result = receipts.produce_ci_receipt(tmp_path, tmp_path / "receipt.json", "quality")
    assert executed == ["quality"]
    assert result["schema"] == receipts.CI_CHECK_SCHEMA


def test_ci_aggregation_requires_all_source_bound_checks(tmp_path, monkeypatch):
    import factoryline.signed_receipts as receipts

    identity = {"commit": "a" * 40, "ref": "refs/heads/main"}
    monkeypatch.setattr(receipts, "_ci_identity", lambda root: identity)
    monkeypatch.setattr(receipts, "_ci_pristine", lambda root: None)
    for name, argv in receipts.CI_COMMANDS:
        check = {
            "schema": receipts.CI_CHECK_SCHEMA,
            "ok": True,
            "identity": identity,
            "commands": [{"name": name, "argv": list(argv), "exit_code": 0}],
            "environment": {},
            "dependencies": [],
            "junit_sha256": "b" * 64,
        }
        (tmp_path / f"ci-{name}.json").write_text(json.dumps(check))
    result = receipts.combine_ci_receipts(
        tmp_path, tmp_path, tmp_path / "combined.json"
    )
    assert receipts.validate_ci_payload(result, "a" * 40)["ok"]
    path = tmp_path / "ci-quality.json"
    invalid = json.loads(path.read_text())
    invalid["identity"]["commit"] = "c" * 40
    path.write_text(json.dumps(invalid))
    with pytest.raises(SignedReceiptError, match="E_CI_RECEIPT"):
        receipts.combine_ci_receipts(tmp_path, tmp_path, tmp_path / "bad.json")
    assert not (tmp_path / "bad.json").exists()


def test_ci_workflow_isolates_checks_and_signing_permissions():
    import yaml

    workflow = Path(".github/workflows/signed-receipts.yml").read_text()
    jobs = yaml.safe_load(workflow)["jobs"]
    check = jobs["isolated-check"]
    assert check["timeout-minutes"] == "${{ matrix.check == 'tests' && 60 || 25 }}"
    assert jobs["sign-and-verify"]["timeout-minutes"] == 35
    run = next(
        step["run"]
        for step in check["steps"]
        if step.get("name") == "Run fixed audit command"
    )
    assert "set -euo pipefail" in run
    assert "tail --pid=$$" in run
    assert (
        "python -m pytest -n 2 -q --junitxml=ci-tests.xml > ci-tests.log 2>&1 ;;" in run
    )
    assert "check: [tests, architecture, quality, scanner_controls]" in workflow
    assert "needs: [resolve-source, isolated-check]" in workflow
    check_job, attestor = workflow.split("  sign-and-verify:", 1)
    check_permissions = check_job.split("    permissions:", 1)[1].split(
        "    steps:", 1
    )[0]
    assert "id-token:" not in check_permissions
    assert "attestations:" not in check_permissions
    assert "actions/checkout" not in attestor
    assert "pip install" not in attestor
    assert (
        "python -m pytest -n 2 -q --junitxml=ci-tests.xml > ci-tests.log" in check_job
    )
    assert "factoryline.signed_receipts run-ci" not in check_job
    assert check_job.index("factory verify-receipts") < check_job.index(
        "Record fixed-command evidence"
    )
    assert "recorded_hashes == [actual_hash]" in attestor
    assert "step['conclusion'] == 'success'" in attestor
    assert attestor.index("Validate isolated runner results") < attestor.index(
        "Attest the runner and source commit"
    )


def _historical_payload():
    import factoryline.signed_receipts as receipts

    return {
        "schema": receipts.CI_RECEIPT_SCHEMA,
        "ok": True,
        "identity": {
            "commit": "a" * 40,
            "workflow_commit": "b" * 40,
            "repository": "owner/repo",
            "run_id": "12",
            "run_attempt": "2",
            "ref": "refs/heads/main",
            "runner_os": "Linux",
        },
        "issued_at": "2026-09-30T12:01:00+00:00",
        "junit_sha256": "c" * 64,
        "commands": [
            {"name": n, "argv": list(a), "exit_code": 0}
            for n, a in receipts.CI_COMMANDS
        ],
    }


def _historical_run():
    return {
        "id": 12,
        "head_sha": "b" * 40,
        "head_branch": "main",
        "path": ".github/workflows/signed-receipts.yml",
        "conclusion": "success",
        "event": "workflow_dispatch",
        "run_attempt": 2,
        "run_started_at": "2026-09-30T12:00:00Z",
        "updated_at": "2026-09-30T12:02:00Z",
    }


@pytest.mark.parametrize(
    "field,value",
    [
        ("commit", "d" * 40),
        ("workflow_commit", "d" * 40),
        ("run_id", "13"),
        ("run_attempt", "1"),
        ("repository", "other/repo"),
    ],
)
def test_historical_audit_rejects_changed_bindings(field, value):
    import factoryline.signed_receipts as receipts

    payload = _historical_payload()
    payload["identity"][field] = value
    with pytest.raises(SignedReceiptError, match="E_CI_RECEIPT"):
        receipts.validate_ci_payload(payload, "a" * 40)
        receipts._ci_verify_run_payload(payload, "owner/repo", _historical_run())


@pytest.mark.parametrize(
    "issued", ["2026-09-30T11:59:59Z", "2026-09-30T12:02:01Z", "invalid"]
)
def test_historical_audit_rejects_issuance_outside_selected_attempt(issued):
    import factoryline.signed_receipts as receipts

    payload = _historical_payload()
    payload["issued_at"] = issued
    with pytest.raises(SignedReceiptError, match="E_CI_RECEIPT"):
        receipts._ci_verify_run_payload(payload, "owner/repo", _historical_run())


@pytest.mark.parametrize("legacy_artifact", [False, True])
def test_historical_fetch_verifies_workflow_digest_and_exact_candidate(
    tmp_path, monkeypatch, legacy_artifact
):
    import factoryline.signed_receipts as receipts

    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_SHA", "e" * 40)
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    monkeypatch.setattr(
        receipts,
        "_ci_successful_runs",
        lambda repo: [
            {"databaseId": 12, "headSha": "b" * 40, "event": "workflow_dispatch"}
        ],
    )
    commands = []

    def run(argv, **kwargs):
        commands.append(argv)
        if argv[:3] == ["gh", "run", "download"]:
            name = argv[argv.index("--name") + 1]
            if legacy_artifact and name == "signed-factory-receipt-attempt-2":
                raise receipts.subprocess.CalledProcessError(
                    1,
                    argv,
                    stderr="no artifact matches any of the names or patterns provided",
                )
            directory = Path(argv[argv.index("--dir") + 1])
            (directory / "ci-receipt.json").write_text(
                json.dumps(_historical_payload())
            )

    monkeypatch.setattr(receipts.subprocess, "run", run)
    monkeypatch.setattr(
        receipts.subprocess,
        "check_output",
        lambda *a, **kw: json.dumps(_historical_run()),
    )
    payload = receipts.fetch_ci_receipt("a" * 40, tmp_path / "evidence")
    assert payload["identity"]["commit"] == "a" * 40
    expected = ["signed-factory-receipt-attempt-2"]
    if legacy_artifact:
        expected.append("signed-factory-receipt")
    assert [
        argv[argv.index("--name") + 1]
        for argv in commands
        if argv[:3] == ["gh", "run", "download"]
    ] == expected
    assert ["git", "merge-base", "--is-ancestor", "b" * 40, "e" * 40] in commands
    assert ["git", "merge-base", "--is-ancestor", "a" * 40, "b" * 40] in commands
    verify = next(c for c in commands if c[:3] == ["gh", "attestation", "verify"])
    assert verify[verify.index("--source-digest") + 1] == "b" * 40
    assert verify[verify.index("--signer-digest") + 1] == "b" * 40
    assert "--deny-self-hosted-runners" in verify


def _signed_workflow_validator_case(tmp_path, monkeypatch, mutation):
    import hashlib
    import subprocess
    import textwrap
    import time

    workflow = Path(".github/workflows/signed-receipts.yml").read_text(encoding="utf-8")
    block = workflow.split(
        "      - name: Validate isolated runner results without executing repository code\n",
        1,
    )[1]
    program = textwrap.dedent(
        block.split("          python - <<'PY'\n", 1)[1].split("\n          PY", 1)[0]
    )
    identity = {
        "commit": "c" * 40,
        "workflow_commit": "a" * 40,
        "repository": "owner/repo",
        "run_id": "41",
        "run_attempt": "3",
        "ref": "refs/heads/main",
        "runner_os": "Linux",
    }
    commands = {
        "tests": ["python", "-m", "pytest", "-n", "2", "-q", "--junitxml=ci-tests.xml"],
        "architecture": [
            "python",
            "-m",
            "factoryline.cli",
            "architecture",
            "health",
            "--root",
            ".",
            "--json",
        ],
        "quality": ["forge", "qa", "--repo-wide", "--root", ".", "--strict"],
        "scanner_controls": [
            "python",
            "-m",
            "factoryline.cli",
            "audit",
            "evals",
            "--json",
        ],
    }
    steps = [
        "Run fixed audit command",
        "Verify pristine candidate before installation",
        "Verify pristine candidate before fixed audit",
        "Record fixed-command evidence without importing candidate code",
    ]
    logs, jobs = {}, []
    for number, (name, argv) in enumerate(commands.items()):
        folder = tmp_path / "ci-checks" / f"ci-check-{name}"
        folder.mkdir(parents=True)
        log, junit = b"completed successfully\n", b"<testsuite tests='1' failures='0'/>"
        (folder / f"ci-{name}.log").write_bytes(log)
        (folder / "ci-tests.xml").write_bytes(junit)
        producer = ("1", "2", "1", "3")[number]
        receipt = {
            "schema": "factory.receipt.ci.check.v1",
            "ok": True,
            "identity": {**identity, "run_attempt": producer},
            "commands": [
                {
                    "name": name,
                    "argv": argv,
                    "exit_code": 0,
                    "log_sha256": hashlib.sha256(log).hexdigest(),
                }
            ],
            "junit_sha256": hashlib.sha256(junit).hexdigest(),
            "environment": {},
            "dependencies": [],
        }
        receipt["identity"].update(
            {
                "future-attempt": {"run_attempt": "4"},
                "boolean-attempt": {"run_attempt": True},
                "wrong-run": {"run_id": "42"},
                "wrong-candidate": {"commit": "b" * 40},
                "wrong-workflow": {"workflow_commit": "b" * 40},
            }.get(mutation, {})
        )
        if mutation == "wrong-command":
            receipt["commands"][0]["argv"] = ["true"]
        raw = json.dumps(receipt).encode()
        logs[100 + number] = (
            "CF_CI_RECEIPT_SHA256:" + hashlib.sha256(raw).hexdigest() + "\n"
        )
        (folder / f"ci-{name}.json").write_bytes(
            raw + (b" " if mutation == "tampered-artifact" else b"")
        )
        job = {
            "id": 100 + number,
            "name": f"isolated-check ({name})",
            "run_id": 41,
            "head_sha": "a" * 40,
            "conclusion": "success",
            "steps": [{"name": s, "conclusion": "success"} for s in steps],
        }
        job.update(
            {
                "failed-producer": {"conclusion": "failure"},
                "wrong-provider-run": {"run_id": 42},
                "wrong-provider-head": {"head_sha": "b" * 40},
            }.get(mutation, {})
        )
        jobs.append(job)
    calls, sleeps = [], []

    def provider(command, **kwargs):
        if command == ["gh", "api", "--help"]:
            return "" if mutation == "legacy-cli" else "--allow-escape-sequences"
        endpoint = command[-1]
        calls.append(endpoint)
        if endpoint.endswith("/logs"):
            assert ("--allow-escape-sequences" in command) == (mutation != "legacy-cli")
            return logs[int(endpoint.split("/")[-2])]
        attempt = int(endpoint.split("/attempts/")[1].split("/")[0])
        incomplete = (
            mutation == "metadata-incomplete"
            or mutation == "metadata-delay"
            and len(calls) == 1
        )
        return json.dumps(
            {
                "jobs": [
                    {
                        **job,
                        "run_attempt": attempt + (mutation == "wrong-provider-attempt"),
                        "steps": [] if incomplete else job["steps"],
                    }
                    for job in jobs
                ]
            }
        )

    for key, value in {
        "CANDIDATE_SHA": identity["commit"],
        "WORKFLOW_SHA": identity["workflow_commit"],
        "GITHUB_SHA": identity["workflow_commit"],
        "GITHUB_REPOSITORY": identity["repository"],
        "GITHUB_RUN_ID": "41",
        "GITHUB_RUN_ATTEMPT": "3",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(subprocess, "check_output", provider)
    monkeypatch.setattr(time, "sleep", sleeps.append)
    return program, identity, sleeps


@pytest.mark.parametrize(
    "mutation",
    [
        None,
        "metadata-delay",
        "legacy-cli",
        "future-attempt",
        "boolean-attempt",
        "wrong-run",
        "wrong-candidate",
        "wrong-workflow",
        "failed-producer",
        "wrong-provider-run",
        "wrong-provider-attempt",
        "wrong-provider-head",
        "tampered-artifact",
        "wrong-command",
        "metadata-incomplete",
    ],
)
def test_signed_workflow_validator_binds_retained_receipts_to_producer_attempts(
    tmp_path, monkeypatch, mutation
):
    """Execute the actual trusted validator against producer and tamper controls."""
    program, identity, sleeps = _signed_workflow_validator_case(
        tmp_path, monkeypatch, mutation
    )
    if mutation not in (None, "metadata-delay", "legacy-cli"):
        with pytest.raises(AssertionError):
            run_script(program)
        assert not (tmp_path / "ci-receipt.json").exists()
        assert len(sleeps) <= 19
        return
    run_script(program)
    result = json.loads((tmp_path / "ci-receipt.json").read_text())
    assert result["identity"] == identity
    assert {
        name: p["run_attempt"] for name, p in result["check_producers"].items()
    } == {"tests": "1", "architecture": "2", "quality": "1", "scanner_controls": "3"}
    assert len(result["commands"]) == 4
    assert len(sleeps) == (1 if mutation == "metadata-delay" else 0)


def test_historical_workflow_checks_source_before_installation_and_after_commands():
    workflow = Path(".github/workflows/signed-receipts.yml").read_text()
    assert 'git merge-base --is-ancestor "$candidate" "$GITHUB_SHA"' in workflow
    isolated = workflow.split("  isolated-check:", 1)[1].split("  sign-and-verify:", 1)[
        0
    ]
    assert isolated.index(
        "Verify pristine candidate before installation"
    ) < isolated.index("pip install")
    assert isolated.index("Run fixed audit command") < isolated.index(
        "Record fixed-command evidence"
    )
    assert "assert head == os.environ['CANDIDATE_SHA']" in isolated
    attestor = workflow.split("  sign-and-verify:", 1)[1]
    assert "os.environ['WORKFLOW_SHA'] == os.environ['GITHUB_SHA']" in attestor
    assert "'commit': os.environ['CANDIDATE_SHA']" in attestor
    assert "actions/checkout" not in attestor


def test_editor_publishers_keep_trusted_tools_and_bind_approved_candidate():
    for name in ("vscode-marketplace", "openvsx", "jetbrains-marketplace"):
        workflow = Path(f".github/workflows/{name}.yml").read_text()
        assert 'git checkout --detach "$APPROVED_COMMIT"' in workflow
        assert 'git checkout --detach "$GITHUB_SHA"' in workflow
        assert 'git fetch --no-tags origin "refs/tags/$RELEASE_REF"' in workflow
        assert 'test "$(git rev-parse HEAD)" = "$APPROVED_COMMIT"' in workflow
        assert "Bind trusted publisher and recheck immutable candidate tag" in workflow


def test_signed_and_pr_quality_use_the_same_pinned_forge():
    import re

    def pin(workflow):
        return re.findall(
            r"code-factory-2-forge @ git\+https://github\.com/zrk222/code-factory-2-forge\.git@([a-f0-9]{40})",
            Path(workflow).read_text(encoding="utf-8"),
        )

    signed = pin(".github/workflows/signed-receipts.yml")
    assert len(signed) == 1 and signed == pin(".github/workflows/ci.yml")


def test_legacy_receipt_is_valid_only_when_candidate_is_workflow_commit():
    import factoryline.signed_receipts as receipts

    payload = _historical_payload()
    del payload["identity"]["workflow_commit"]
    with pytest.raises(SignedReceiptError, match="E_CI_RECEIPT"):
        receipts._ci_verify_run_payload(payload, "owner/repo", _historical_run())
    payload["identity"]["commit"] = "b" * 40
    receipts._ci_verify_run_payload(payload, "owner/repo", _historical_run())


COMMIT = "a" * 40
REPOSITORY = "example/project"
WORKFLOW = ".github/workflows/verify.yml"
PIN = {"repository": REPOSITORY, "workflow": WORKFLOW, "commit": COMMIT}


@pytest.fixture
def portable_ci_receipt(tmp_path):
    digest = "b" * 64
    value = {
        "schema": "factory.receipt.ci.v1",
        "ok": True,
        "identity": {
            "commit": COMMIT,
            "workflow_commit": "c" * 40,
            "repository": REPOSITORY,
            "ref": "refs/heads/main",
            "run_id": "1",
            "run_attempt": "1",
            "runner_os": "Linux",
        },
        "issued_at": "2026-12-02T12:00:00Z",
        "commands": [
            {"name": "tests", "argv": ["pytest"], "exit_code": 0, "log_sha256": digest}
        ],
        "environment": {"tests": {}},
        "dependencies": {"tests": []},
        "junit_sha256": digest,
        "check_receipt_sha256": {"tests": digest},
        "authority": "none",
        "signature_status": "requires_verified_ci_attestation",
    }
    path = tmp_path / "portable_ci_receipt.json"
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")
    return path


def test_portable_digest_checks_metadata_offline(portable_ci_receipt, capsys):
    raw = portable_ci_receipt.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    command = [
        "ci-receipt-digest",
        str(portable_ci_receipt),
        "--repository",
        REPOSITORY,
        "--expected-sha256",
        digest,
    ]
    standalone = subprocess.run(
        [
            sys.executable,
            "-I",
            str(portable_verifier.__file__),
            *command,
            "--commit",
            COMMIT,
        ],
        cwd=portable_ci_receipt.parent,
        capture_output=True,
        check=False,
    )
    assert standalone.returncode == 0, standalone.stderr
    assert json.loads(standalone.stdout) == {
        "verdict": "DIGEST_MATCH",
        "receipt_sha256": digest,
    }
    assert portable_verifier.main([*command, "--commit", "d" * 40]) == 1
    assert "expected source" in capsys.readouterr().err
    portable_ci_receipt.write_bytes(raw + b" ")
    assert portable_verifier.main([*command, "--commit", COMMIT]) == 1
    assert "independently supplied" in capsys.readouterr().err


def test_policy_and_original_bytes_reach_github_verifier(
    portable_ci_receipt, tmp_path, monkeypatch
):
    raw = portable_ci_receipt.read_bytes()
    monkeypatch.setattr(portable_verifier.shutil, "which", lambda name: "trusted-gh")
    bundle, trusted = tmp_path / "bundle.jsonl", tmp_path / "root.jsonl"

    def run(argv, **kwargs):
        assert argv[:3] == ["trusted-gh", "attestation", "verify"]
        assert Path(argv[3]) != portable_ci_receipt
        assert Path(argv[3]).read_bytes() == raw
        assert argv[argv.index("--repo") + 1] == REPOSITORY
        assert argv[argv.index("--signer-workflow") + 1] == f"{REPOSITORY}/{WORKFLOW}"
        assert argv[argv.index("--cert-oidc-issuer") + 1] == portable_verifier.ISSUER
        assert argv[argv.index("--source-ref") + 1] == "refs/heads/main"
        assert argv[argv.index("--source-digest") + 1] == "c" * 40
        assert "--deny-self-hosted-runners" in argv
        assert argv[argv.index("--bundle") + 1] == str(bundle.resolve())
        assert argv[argv.index("--custom-trusted-root") + 1] == str(trusted.resolve())
        assert kwargs["timeout"] == 60
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(portable_verifier.subprocess, "run", run)
    code, result = portable_verifier.verify_receipt(
        portable_ci_receipt, bundle=bundle, trusted_root=trusted, **PIN
    )
    assert code == 0
    assert result == {
        "verdict": "VERIFIED",
        "receipt_sha256": hashlib.sha256(raw).hexdigest(),
        "repository": REPOSITORY,
        "commit": COMMIT,
    }


@pytest.mark.parametrize(
    "mutation",
    ["duplicate", "oversize", "failed_check", "other_authority", "missing_check_hash"],
)
def test_invalid_receipt_stops_before_crypto(
    portable_ci_receipt, mutation, monkeypatch
):
    if mutation == "duplicate":
        portable_ci_receipt.write_bytes(
            b'{"schema":"invalid",' + portable_ci_receipt.read_bytes()[1:]
        )
    elif mutation == "oversize":
        portable_ci_receipt.write_bytes(
            portable_ci_receipt.read_bytes()
            + b" " * portable_verifier.CI_RECEIPT_MAX_BYTES
        )
    else:
        body = json.loads(portable_ci_receipt.read_bytes())
        if mutation == "failed_check":
            body["commands"][0]["exit_code"] = 1
        elif mutation == "other_authority":
            body["authority"] = "release"
        else:
            body["check_receipt_sha256"] = {}
        portable_ci_receipt.write_text(json.dumps(body), encoding="utf-8")
    monkeypatch.setattr(
        portable_verifier.shutil, "which", lambda name: pytest.fail("Crypto was called")
    )
    assert portable_verifier.verify_receipt(portable_ci_receipt, **PIN) == (
        2,
        {"verdict": "INVALID_RECEIPT"},
    )


def test_rejects_mismatched_source_and_half_offline_policy(
    portable_ci_receipt, monkeypatch
):
    monkeypatch.setattr(
        portable_verifier.shutil, "which", lambda name: pytest.fail("Crypto was called")
    )
    assert (
        portable_verifier.verify_receipt(
            portable_ci_receipt, **{**PIN, "commit": "c" * 40}
        )[0]
        == 2
    )
    assert (
        portable_verifier.verify_receipt(
            portable_ci_receipt, bundle="bundle.jsonl", **PIN
        )[0]
        == 2
    )


def test_failed_crypto_never_verifies(portable_ci_receipt, monkeypatch):
    monkeypatch.setattr(portable_verifier.shutil, "which", lambda name: "trusted-gh")
    monkeypatch.setattr(
        portable_verifier.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=1),
    )
    status, result = portable_verifier.verify_receipt(portable_ci_receipt, **PIN)
    assert status == 1
    assert result["verdict"] == "UNVERIFIED"


def test_missing_github_cli_has_no_verdict_of_success(portable_ci_receipt, monkeypatch):
    monkeypatch.setattr(portable_verifier.shutil, "which", lambda name: None)
    assert portable_verifier.verify_receipt(portable_ci_receipt, **PIN) == (
        2,
        {"verdict": "VERIFIER_UNAVAILABLE"},
    )


def test_invalid_local_schema_is_unavailable(
    portable_ci_receipt, tmp_path, monkeypatch
):
    schema = tmp_path / "invalid-schema.json"
    schema.write_text('{"type":"nonsense"}', encoding="utf-8")
    monkeypatch.setattr(portable_verifier, "SCHEMA", schema)
    assert portable_verifier.verify_receipt(portable_ci_receipt, **PIN) == (
        2,
        {"verdict": "VERIFIER_UNAVAILABLE"},
    )


def test_release_preflight_single_argument_remains_supported(tmp_path, capsys):
    path = tmp_path / "ci-receipt"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-candidate-preflight.v1",
                "ok": True,
                "marker": "RELEASE_CANDIDATE_PREFLIGHT_WRITTEN",
            }
        ),
        encoding="utf-8",
    )
    assert portable_verifier.main([str(path)]) == 0
    assert capsys.readouterr().out == "RELEASE_PREFLIGHT_OK\n"


# Consolidated tests from tests/test_signed_receipts.py

EXPECTED_CODES = {
    "payload_byte_flip": "E_PAYLOAD_DIGEST_MISMATCH",
    "digest_rebound_without_signature": "E_SIGNATURE_INVALID",
    "identity_swap": "E_IDENTITY_MISMATCH",
    "backdated_revocation": "E_SIGNER_REVOKED",
}


def test_receipt_mutation_gate_rejects_every_declared_mutant(tmp_path: Path) -> None:
    result = verify_receipt_mutations(tmp_path)

    assert result["schema"] == MUTATION_GATE_SCHEMA
    assert result["passed"] is True
    assert result["marker"] == "RECEIPT_MUTATIONS_REJECTED"
    assert result["offline_marker"] == "RECEIPT_CHALLENGE_OFFLINE"
    assert result["control"]["verdict"] == "VERIFIED"
    assert result["attempted"] == result["rejected"] == 4
    assert {
        item["name"]: item["observed_code"] for item in result["mutations"]
    } == EXPECTED_CODES
    assert all(item["rejected"] for item in result["mutations"])
    assert not any(result["authority"].values())
    assert result["ephemeral_private_keys_preserved"] is False
    assert not list(tmp_path.rglob("*.pem"))

    receipt_path = Path(result["path"])
    stored = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt_path.read_bytes() == canonical_json(stored) + b"\n"


def test_verify_receipts_cli_emits_json_and_fails_when_a_mutant_survives(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    assert main(["verify-receipts", "--root", str(tmp_path), "--json"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["marker"] == "RECEIPT_MUTATIONS_REJECTED"

    monkeypatch.setattr(
        "factoryline.signed_receipts.verify_receipt_mutations",
        lambda root, out=None: {
            "schema": MUTATION_GATE_SCHEMA,
            "passed": False,
            "marker": "RECEIPT_MUTATION_SURVIVED",
            "attempted": 4,
            "rejected": 3,
            "path": str(tmp_path / "failed.json"),
        },
    )
    assert main(["verify-receipts", "--root", str(tmp_path), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["marker"] == "RECEIPT_MUTATION_SURVIVED"


def test_unclassified_mutation_failure_cannot_be_reported_as_a_pass(
    tmp_path: Path, monkeypatch
) -> None:
    from factoryline import signed_receipts as receipt_challenge

    original = receipt_challenge.verify_receipt_v2
    calls = 0

    def fail_after_control(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return original(*args, **kwargs)
        raise RuntimeError("unexpected verifier failure")

    monkeypatch.setattr(receipt_challenge, "verify_receipt_v2", fail_after_control)
    result = receipt_challenge.verify_receipt_mutations(tmp_path)

    assert result["passed"] is False
    assert result["marker"] == "RECEIPT_MUTATION_SURVIVED"
    assert result["rejected"] == 0
    assert all(
        item["observed_code"] == "UNCLASSIFIED:RuntimeError"
        for item in result["mutations"]
    )


# --- Merged from test_receipt_index.py; test definitions and fixtures retained ---


def test_receipt_index_is_content_addressed_and_plan_only(tmp_path: Path) -> None:
    receipt_dir = tmp_path / "receipts"
    receipt_dir.mkdir()
    (receipt_dir / "one.json").write_text('{"ok":true}\n', encoding="utf-8")
    (receipt_dir / "two.json").write_text('{"ok":true}\n', encoding="utf-8")
    result = build_receipt_index(tmp_path, hot_days=0, max_files=1)
    assert result["counts"]["files"] == 2
    assert result["counts"]["over_limit"] == 1
    assert result["counts"]["duplicate_groups"] == 1
    assert result["retention_plan"]["mutation"] is False


def test_receipt_index_cli_writes_local_index(tmp_path: Path, capsys) -> None:
    (tmp_path / "receipts").mkdir()
    (tmp_path / "receipts" / "one.json").write_text("{}", encoding="utf-8")
    assert main(["ops", "receipts", "--root", str(tmp_path), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "factory.receipt-index.v1"
    assert (tmp_path / ".factory" / "ops" / "receipt-index.json").is_file()


def test_receipt_index_reports_scan_budget_and_keeps_hot_entries_first(
    tmp_path: Path,
) -> None:
    receipt_dir = tmp_path / "receipts"
    receipt_dir.mkdir()
    for index in range(3):
        (receipt_dir / f"{index}.json").write_text(str(index), encoding="utf-8")
    result = build_receipt_index(tmp_path, hot_days=999, max_files=1, max_scan_files=2)
    assert result["counts"]["scan_truncated"] is True
    assert result["entries"][0]["temperature"] == "hot"


def test_receipt_index_rejects_output_escape(tmp_path: Path) -> None:
    import pytest

    with pytest.raises(ValueError, match="inside the workspace"):
        from factoryline.receipt_index import write_receipt_index

        write_receipt_index(tmp_path, tmp_path.parent / "outside.json")


# --- Merged from test_runtime_receipt_readiness.py; test definitions and fixtures retained ---


@pytest.mark.parametrize(
    "mutation",
    [
        "empty",
        "duplicate",
        "id",
        "state",
        "decision",
        "authority",
        "release",
        "malformed",
        "unknown",
    ],
)
def test_rehashed_false_readiness_is_rejected(tmp_path, mutation):
    receipt = {
        "schema": "factory.runtime-audit-receipt.v1",
        "decision": "READY_FOR_HUMAN_REVIEW",
        "authority": "none",
        "release_approval": False,
        "lanes": [{"id": kind, "lane": kind, "state": "PASS"} for kind in LANES],
    }
    if mutation == "empty":
        receipt["lanes"] = []
    elif mutation == "duplicate":
        receipt["lanes"][-1] = receipt["lanes"][0]
    elif mutation == "id":
        receipt["lanes"][0]["id"] = ""
    elif mutation == "state":
        receipt["lanes"][0]["state"] = "UNKNOWN"
    elif mutation == "decision":
        receipt["lanes"][0]["state"] = "FAIL"
    elif mutation == "authority":
        receipt["authority"] = "release"
    elif mutation == "release":
        receipt["release_approval"] = True
    elif mutation == "unknown":
        receipt["lanes"][0]["lane"] = "other"
    else:
        receipt["lanes"][0] = None
    receipt["receipt_sha256"] = sha256_bytes(canonical_bytes(receipt))
    path = tmp_path / ".factory/runtime-audits/run-test/runtime-audit-receipt.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(receipt))
    assert runtime_audit_status(tmp_path)["state"] == "INCOMPLETE"


# Consolidated tests from tests/test_signed_receipts.py

D = hashlib.sha256(b"x").hexdigest()


def _configs():
    return {
        "stateful_invariant": {
            "invariant_ids": ["i"],
            "required_actions": ["a"],
            "min_examples": 2,
            "min_actions": 2,
        },
        "tenant_isolation": {
            "forbidden_fields": ["tenant_id"],
            "denial_statuses": [403],
            "surfaces": [
                {
                    "id": "api",
                    "category": "api",
                    "operation": "GET",
                    "resource": "/x",
                    "owner_data_sha256": D,
                    "owner_required_fields": ["id"],
                }
            ],
        },
        "failure_recovery": {
            "fault_modes": ["timeout"],
            "min_interleavings": 2,
            "postconditions": [
                {"id": "p", "metric": "count", "operator": "eq", "value": 1}
            ],
            "min_concurrency": 2,
            "max_attempts_per_key": 2,
        },
        "consumer_compatibility": {
            "provider_version": "1",
            "provider_branch": "main",
            "environment": "test",
            "deployment_matrix_required": True,
            "interactions": [
                {
                    "id": "i",
                    "consumer_id": "c",
                    "consumer_version": "1",
                    "expected_sha256": D,
                }
            ],
        },
        "migration_integrity": {
            "before_schema_sha256": D,
            "expected_after_schema_sha256": D,
            "invariants": [{"id": "i", "expected_sha256": D}],
            "tables": [{"id": "t", "before": 1, "after": 1}],
            "recovery_strategy": "rollback",
            "required_catalog_objects": ["t_pkey"],
            "max_lock_wait_seconds": 1,
        },
        "performance_regression": {
            "workload_sha256": D,
            "environment_sha256": D,
            "thresholds": [
                {
                    "id": "p",
                    "metric": "p95",
                    "mode": "absolute",
                    "operator": "lte",
                    "value": 10,
                    "origin": "human_confirmed",
                }
            ],
            "resource_metrics": ["rss"],
            "minimum_resource_samples": 3,
            "max_retained_growth_ratio": 0.1,
            "max_loadgen_cpu_pct": 80,
            "max_loadgen_memory_pct": 80,
            "max_dropped_iterations": 0,
            "min_soak_seconds": 1,
            "min_cooldown_seconds": 1,
            "leak_engine": "runtime_metrics",
        },
    }


def signed_plan(
    tmp_path: Path, *, execution_policy: dict | None = None, worker: str | None = None
):
    source = tmp_path / "candidate.txt"
    source.write_text("candidate", encoding="utf-8")
    raw = source.read_bytes()
    sources = [
        {"path": "candidate.txt", "sha256": sha256_bytes(raw), "bytes": len(raw)}
    ]
    if worker is not None:
        worker_bytes = worker.encode("utf-8")
        (tmp_path / "runner.py").write_bytes(worker_bytes)
        sources.append(
            {
                "path": "runner.py",
                "sha256": sha256_bytes(worker_bytes),
                "bytes": len(worker_bytes),
            }
        )
    engines = {
        "stateful_invariant": "hypothesis",
        "tenant_isolation": "runtime_http_matrix",
        "failure_recovery": "approved_fault_runner",
        "consumer_compatibility": "pact_verifier",
        "migration_integrity": "database_rehearsal",
        "performance_regression": "approved_load_runner",
    }
    now = datetime.now(timezone.utc)
    plan = {
        "schema": PLAN_SCHEMA,
        "id": "test-plan",
        "candidate_sha256": sha256_bytes(canonical_bytes(sources)),
        "issued_at": (now - timedelta(minutes=1)).isoformat(),
        "expires_at": (now + timedelta(hours=1)).isoformat(),
        "environment": {
            "kind": "local_test",
            "digest": D,
            "origins": ["http://127.0.0.1"],
        },
        "sources": sources,
        "counterfactual_mesh": {
            "id": "checkout-retry",
            "scenario_sha256": D,
            "relations": ["same_business_operation", "same_runtime_environment"],
            "origin": "human_confirmed",
        },
        "lanes": [],
    }
    if execution_policy is not None:
        plan["execution_policy"] = execution_policy
    for kind, config in _configs().items():
        plan["lanes"].append(
            {
                "id": kind.replace("_", "-"),
                "kind": kind,
                "engine": engines[kind],
                "engine_version": "1",
                "timeout_seconds": 5,
                "target_argv": ["python", "runner.py", kind, "{artifact}"],
                "known_bad_argv": ["python", "runner.py", kind, "bad", "{artifact}"],
                "expected_negative_code": {
                    "stateful_invariant": "STATEFUL_INVARIANT_VIOLATION",
                    "tenant_isolation": "TENANT_ISOLATION_VIOLATION",
                    "failure_recovery": "RECOVERY_INVARIANT_VIOLATION",
                    "consumer_compatibility": "CONSUMER_CONTRACT_BROKEN",
                    "migration_integrity": "MIGRATION_INTEGRITY_VIOLATION",
                    "performance_regression": "PERFORMANCE_OR_RESOURCE_REGRESSION",
                }[kind],
                "config": config,
            }
        )
    material = generate_key_material(
        out_dir=tmp_path / "keys",
        keyid="operator",
        identity="operator@example.test",
        issuer="https://issuer.example.test",
    )
    envelope = sign_payload(
        plan,
        payload_type=PLAN_TYPE,
        private_key_path=Path(material["private_key"]),
        keyid=material["keyid"],
        identity=material["identity"],
        issuer=material["issuer"],
    )
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps(envelope), encoding="utf-8")
    trust = Path(material["trust_root"])
    trust_sha = sha256_bytes(trust.read_bytes())
    return plan_path, trust, trust_sha, plan


def test_signed_plan_binds_six_lanes_sources_environment_and_authority(tmp_path):
    plan_path, trust, trust_sha, plan = signed_plan(tmp_path)
    result = verify_runtime_audit_plan(plan_path, trust, trust_sha, tmp_path, D)
    assert result["plan"] == plan and result["authority"] == "none"
    assert result["execution_policy"]["max_parallelism"] == 1


def test_signed_plan_verifies_captured_documents_not_reopened_files(
    tmp_path, monkeypatch
):
    import factoryline.runtime_audit_contract as contract

    path, trust, pin, plan = signed_plan(tmp_path)
    original = contract.verify_signed_document_value

    def replace_paths_after_capture(envelope, **kwargs):
        path.write_text('{"tampered":true}')
        trust.write_text('{"keys":[]}')
        return original(envelope, **kwargs)

    monkeypatch.setattr(
        contract, "verify_signed_document_value", replace_paths_after_capture
    )
    result = verify_runtime_audit_plan(path, trust, pin, tmp_path, D)
    assert result["plan"] == plan
    assert result["trust_root_sha256"] == pin
    assert result["authority"] == "none"


def test_runtime_plan_pin_refuses_dispatch_before_execution(tmp_path, monkeypatch):
    import factoryline.runtime_audit as audit

    path, trust, pin, _ = signed_plan(tmp_path)
    monkeypatch.setattr(
        audit,
        "run_runtime_audit_plan",
        lambda *a, **kw: pytest.fail("unadmitted execution"),
    )
    with pytest.raises(RuntimeAuditError, match="E_PLAN_CHANGED"):
        audit.execute_runtime_audit(
            path,
            trust,
            pin,
            tmp_path,
            D,
            tmp_path / ".factory/runtime-audits",
            expected_plan_sha256="0" * 64,
        )


def _proof_agent_fixture(tmp_path, *, fail_target=False):
    import subprocess
    import sys
    from factoryline.product_missions import bind_mission_candidate, decide_mission
    from test_product_missions import _pipeline

    _, _, mission = _pipeline(tmp_path)
    decision = decide_mission(
        Path(mission["path"]),
        tmp_path,
        owner="release-owner",
        decision="approved_execution",
        rationale="Run only the exact signed local proof commands.",
    )
    workspace = tmp_path / "candidate"
    workspace.mkdir()
    path, trust, pin, plan = _runtime_rehearsal_plan(workspace)
    # Allow cold interpreter startup on shared Windows runners in this signed fixture.
    if sys.platform == "win32":
        for lane in plan["lanes"]:
            lane["timeout_seconds"] = 15
    if fail_target:
        plan["lanes"][0]["target_argv"] = list(plan["lanes"][0]["known_bad_argv"])
        plan["lanes"][0]["target_argv"][-2] = "approved-target-failure"
    parameters, _ = _intake(workspace, scope=[item["path"] for item in plan["sources"]])
    plan["intake_parameters"] = {
        "path": parameters.relative_to(workspace).as_posix(),
        "parameter_sha256": json.loads(parameters.read_text())["parameter_sha256"],
        "external_effects": "local_only",
    }
    plan["execution_policy"] = {
        "max_parallelism": 1,
        "non_mutating": True,
        "resource_safe": True,
    }
    path.write_text(
        json.dumps(
            sign_payload(
                plan,
                payload_type=PLAN_TYPE,
                private_key_path=workspace / "keys/operator.private.pem",
                keyid="operator",
                identity="operator@example.test",
                issuer="https://issuer.example.test",
            )
        )
    )
    (workspace / ".gitignore").write_text(
        ".factory/\nkeys/\nplan.json\nmission.md\nintake-request.json\n"
    )

    def git(*args):
        return subprocess.run(
            ["git", "-C", str(workspace), *args],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    git("init", "-q")
    git("add", "candidate.txt", "runner.py", ".gitignore")
    git(
        "-c",
        "user.name=Test Owner",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "bound audit candidate",
    )
    commands = [
        {"id": f"{side}-{i}", "argv": lane[key]}
        for i, lane in enumerate(plan["lanes"])
        for side, key in (("target", "target_argv"), ("bad", "known_bad_argv"))
    ]
    declaration = {
        "schema": "factory.mission.candidate-declaration.v1",
        "workspace": "candidate",
        "base_commit": git("rev-parse", "HEAD"),
        "paths": [item["path"] for item in plan["sources"]],
        "interfaces": ["signed local six-business-lane audit"],
        "profiles": ["factory.runtime-audit.v1"],
        "commands": commands,
        "audit_lanes": {
            family: {
                "applicable": family == "runtime",
                "reason": "This packet runs local business-workflow evidence only.",
            }
            for family in (
                "static",
                "secrets",
                "configuration",
                "dependencies",
                "runtime",
                "fuzz",
            )
        },
    }
    binding = bind_mission_candidate(
        Path(mission["path"]),
        Path(decision["path"]),
        tmp_path,
        owner="release-owner",
        declaration=declaration,
    )
    return path, trust, pin, workspace, plan, binding


def test_proof_agent_runs_real_approved_six_lane_packet(tmp_path):
    from factoryline.runtime_audit import execute_proof_agent

    path, trust, pin, workspace, plan, binding = _proof_agent_fixture(tmp_path)
    result = execute_proof_agent(
        path,
        trust,
        pin,
        workspace,
        D,
        Path(".factory/runtime-audits"),
        mission_binding_path=Path(binding["path"]),
        mission_root=tmp_path,
        owner="release-owner",
        confirmation="RUN Proof Agent",
    )
    assert result["state"] == "PASS", result["proof_debt"]
    assert result["valid"] and result["proof_debt"] == []
    assert len(result["lanes"]) == 6 and {
        lane["state"] for lane in result["lanes"]
    } == {"PASS"}
    assert result["authority"] == "none" and not result["release_approval"]
    assert result["signature_status"] == "UNSIGNED"
    receipt = json.loads((workspace / result["runtime_receipt"]["path"]).read_text())
    assert receipt["receipt_sha256"] == result["runtime_receipt"]["sha256"]
    assert result["mission_binding_sha256"] == binding["binding_sha256"]
    assert result["receipt_sha256"] == sha256_bytes(
        canonical_bytes({k: v for k, v in result.items() if k != "receipt_sha256"})
    )


@pytest.mark.parametrize("failure", ["target", "postflight"])
def test_proof_agent_cli_preserves_real_failure_and_returns_nonzero(
    tmp_path, capsys, monkeypatch, failure
):
    from factoryline.cli import main
    import factoryline.runtime_audit as audit

    path, trust, pin, workspace, _, binding = _proof_agent_fixture(
        tmp_path, fail_target=True
    )
    if failure == "postflight":
        validate = audit._proof_agent_receipt

        def contradict_written_receipt(result, *args):
            result["receipt"]["decision"] = "invented"
            return validate(result, *args)

        monkeypatch.setattr(audit, "_proof_agent_receipt", contradict_written_receipt)
    code = main(
        [
            "agent",
            "prove",
            "--plan",
            str(path),
            "--trust-root",
            str(trust),
            "--trust-root-sha256",
            pin,
            "--environment-digest",
            D,
            "--root",
            str(workspace),
            "--mission-root",
            str(tmp_path),
            "--mission-binding",
            binding["path"],
            "--owner",
            "release-owner",
            "--confirmation",
            "RUN Proof Agent",
            "--json",
        ]
    )
    result = json.loads(capsys.readouterr().out)
    assert code == 1 and result["state"] == "BLOCKED"
    if failure == "postflight":
        assert result == {
            "schema": "factory.proof-agent.v1",
            "state": "BLOCKED",
            "valid": False,
            "finding": "E_PROOF_RECEIPT_DRIFT",
            "authority": "none",
            "release_approval": False,
        }
        receipts = list(
            workspace.glob(".factory/runtime-audits/run-*/runtime-audit-receipt.json")
        )
        assert len(receipts) == 1
        retained = json.loads(receipts[0].read_text(encoding="utf-8"))
        assert retained["decision"] == "BLOCKED" and retained["repair_queue"]
        return
    assert result.get("proof_debt") and not result["valid"], result
    assert not result["release_approval"]
    assert (workspace / result["runtime_receipt"]["path"]).is_file()


def test_proof_agent_incomplete_retains_evidence_and_never_passes(
    tmp_path, monkeypatch
):
    import factoryline.runtime_audit as audit

    path, trust, pin, workspace, _, binding = _proof_agent_fixture(tmp_path)
    original = audit.execute_runtime_audit

    def missing_output(*args, **kwargs):
        result = original(*args, **kwargs)
        receipt = result["receipt"]
        receipt["decision"] = "BLOCKED"
        receipt["lanes"][0]["state"] = "INCOMPLETE"
        receipt["lanes"][0]["finding"] = "RUNTIME_AUDIT_EXECUTION_MISSING"
        receipt.pop("receipt_sha256")
        receipt["receipt_sha256"] = sha256_bytes(canonical_bytes(receipt))
        (workspace / result["receipt_path"]).write_text(json.dumps(receipt))
        return result

    monkeypatch.setattr(audit, "execute_runtime_audit", missing_output)
    result = audit.execute_proof_agent(
        path,
        trust,
        pin,
        workspace,
        D,
        Path(".factory/runtime-audits"),
        mission_binding_path=Path(binding["path"]),
        mission_root=tmp_path,
        owner="release-owner",
        confirmation="RUN Proof Agent",
    )
    assert result["state"] == "INCOMPLETE" and not result["valid"]
    assert result["lanes"][0]["finding"] == "RUNTIME_AUDIT_EXECUTION_MISSING"


def test_execute_proof_agent_wall_includes_final_receipt_validation(
    tmp_path, monkeypatch
):
    import time
    import factoryline.runtime_audit as audit

    path, trust, pin, workspace, plan, binding = _proof_agent_fixture(tmp_path)
    clock = [100.0]
    receipt = {
        "decision": "READY_FOR_HUMAN_REVIEW",
        "receipt_sha256": D,
        "lanes": [{"lane": lane["kind"], "state": "PASS"} for lane in plan["lanes"]],
        "repair_queue": [],
    }
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        audit,
        "execute_runtime_audit",
        lambda *a, **kw: {
            "receipt": receipt,
            "receipt_path": ".factory/runtime-audits/unit/receipt.json",
        },
    )

    def final_validation(*args):
        clock[0] += binding["budgets"]["max_wall_seconds"] + 1
        return receipt

    monkeypatch.setattr(audit, "_proof_agent_receipt", final_validation)
    result = audit.execute_proof_agent(
        path,
        trust,
        pin,
        workspace,
        D,
        Path(".factory/runtime-audits"),
        mission_binding_path=Path(binding["path"]),
        mission_root=tmp_path,
        owner="release-owner",
        confirmation="RUN Proof Agent",
    )
    assert result["state"] == "INCOMPLETE" and not result["valid"]
    assert result["observed_wall_seconds"] == binding["budgets"]["max_wall_seconds"] + 1
    assert not result["within_wall_budget"]


@pytest.mark.parametrize("damage", ["persisted", "hash", "plan", "decision"])
def test_proof_agent_receipt_rechecks_child_proof(tmp_path, damage):
    from factoryline.runtime_audit import _proof_agent_receipt
    from factoryline.runtime_audit_contract import LANES

    receipt = {
        "schema": "factory.runtime-audit-receipt.v1",
        "candidate_sha256": D,
        "plan_payload_sha256": D,
        "decision": "READY_FOR_HUMAN_REVIEW",
        "lanes": [{"id": lane, "lane": lane, "state": "PASS"} for lane in LANES],
        "authority": "none",
        "release_approval": False,
    }
    if damage == "plan":
        receipt["plan_payload_sha256"] = "0" * 64
    if damage == "decision":
        receipt["lanes"][0]["state"] = "INCOMPLETE"
    receipt["receipt_sha256"] = sha256_bytes(canonical_bytes(receipt))
    if damage == "hash":
        receipt["receipt_sha256"] = "0" * 64
    (tmp_path / "receipt.json").write_text(json.dumps(receipt))
    returned = json.loads(json.dumps(receipt))
    if damage == "persisted":
        returned["decision"] = "invented"
    with pytest.raises(RuntimeAuditError):
        _proof_agent_receipt(
            {"receipt_path": "receipt.json", "receipt": returned},
            {"payload_sha256": D, "plan": {"candidate_sha256": D}},
            tmp_path,
        )


@pytest.mark.parametrize("damage", ["confirmation", "owner", "source"])
def test_proof_agent_stops_before_dispatch_on_unapproved_or_stale_packet(
    tmp_path, monkeypatch, damage
):
    import factoryline.runtime_audit as audit
    from factoryline.product_missions import ProductMissionError

    path, trust, pin, workspace, _, binding = _proof_agent_fixture(tmp_path)
    monkeypatch.setattr(
        audit,
        "execute_runtime_audit",
        lambda *a, **kw: pytest.fail("unadmitted execution"),
    )
    if damage == "source":
        (workspace / "candidate.txt").write_text("changed")
    with pytest.raises((RuntimeAuditError, ProductMissionError)):
        audit.execute_proof_agent(
            path,
            trust,
            pin,
            workspace,
            D,
            Path(".factory/runtime-audits"),
            mission_binding_path=Path(binding["path"]),
            mission_root=tmp_path,
            owner="other" if damage == "owner" else "release-owner",
            confirmation="missing" if damage == "confirmation" else "RUN Proof Agent",
        )


@pytest.mark.parametrize(
    "damage,code",
    [
        ("commands", "E_PROOF_COMMAND_SCOPE"),
        ("sources", "E_PROOF_SCOPE"),
        ("profile", "E_PROOF_PROFILE"),
        ("policy", "E_PROOF_POLICY"),
        ("budget", "E_PROOF_BUDGET"),
    ],
)
def test_proof_agent_scope_requires_exact_commands_sources_and_budget(
    tmp_path, damage, code
):
    import copy
    from factoryline.runtime_audit import _proof_agent_scope

    path, trust, pin, workspace, _, binding = _proof_agent_fixture(tmp_path)
    verified = verify_runtime_audit_plan(
        path, trust, pin, workspace, D, require_intake=True
    )
    binding = copy.deepcopy(binding)
    if damage == "commands":
        binding["declaration"]["commands"][0]["argv"] = ["unapproved"]
    elif damage == "sources":
        binding["files"][0]["sha256"] = "0" * 64
    elif damage == "profile":
        binding["declaration"]["profiles"] = ["unrelated"]
    elif damage == "policy":
        verified["execution_policy"]["non_mutating"] = False
    else:
        binding["budgets"]["max_wall_seconds"] = 1
    with pytest.raises(RuntimeAuditError, match=code):
        _proof_agent_scope(binding, verified, workspace.resolve())


def test_signed_six_lane_run_rejects_wrong_scenario_and_persists_receipt(tmp_path):
    from factoryline.runtime_audit import execute_runtime_audit, runtime_audit_status

    worker = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "case = {'scenario_sha256': '0' * 64, 'passed': True, "
        "'lane': sys.argv[1], 'known_bad': len(sys.argv) == 4}\n"
        "Path(sys.argv[-1]).write_text(json.dumps(case), encoding='utf-8')\n"
        "sys.exit(int(case['known_bad']))\n"
    )
    plan, trust, pin, _ = signed_plan(tmp_path, worker=worker)
    output = tmp_path / ".factory" / "runtime-audits"
    result = execute_runtime_audit(plan, trust, pin, tmp_path, D, output)
    executions = result["execution"]["executions"]
    assert len(executions) == 6
    for execution in executions:
        target, bad = execution["target"], execution["known_bad"]
        assert (
            target["artifact"]["lane"] == bad["artifact"]["lane"] == execution["kind"]
        )
        assert target["artifact"]["known_bad"] is False
        assert bad["artifact"]["known_bad"] is True
        assert target["artifact_sha256"] != bad["artifact_sha256"]

    receipt = result["receipt"]
    assert receipt["decision"] == "BLOCKED"
    assert receipt["release_approval"] is False
    assert len(receipt["repair_queue"]) == 6
    assert {lane["finding"] for lane in receipt["lanes"]} == {
        "CROSS_LANE_SCENARIO_MISMATCH"
    }
    status = runtime_audit_status(tmp_path)
    assert status["state"] == "BLOCKED"
    assert status["receipt_sha256"] == receipt["receipt_sha256"]


def _runtime_rehearsal_plan(tmp_path):
    import runpy

    fixture = Path(__file__).parent / "fixtures" / "runtime_six_lane_worker.py"
    helpers = runpy.run_path(str(fixture))
    path, trust, pin, plan = signed_plan(tmp_path, worker=fixture.read_text())
    lanes = {lane["kind"]: lane for lane in plan["lanes"]}
    lanes["stateful_invariant"]["engine"] = "approved_state_machine"
    lanes["tenant_isolation"]["config"]["surfaces"][0]["owner_data_sha256"] = helpers[
        "digest"
    ]({"id": 1})
    lanes["consumer_compatibility"]["engine"] = "approved_schema_validator"
    lanes["consumer_compatibility"]["config"]["interactions"][0]["expected_sha256"] = (
        helpers["digest"]({"id": 1})
    )
    lanes["migration_integrity"]["config"].update(
        before_schema_sha256=helpers["digest"](
            [("CREATE TABLE orders(id INTEGER PRIMARY KEY, amount INTEGER)",)]
        ),
        expected_after_schema_sha256=helpers["digest"](
            [
                (
                    "CREATE TABLE orders(id INTEGER PRIMARY KEY, amount INTEGER, note TEXT)",
                )
            ]
        ),
        invariants=[{"id": "i", "expected_sha256": helpers["digest"](1)}],
        required_catalog_objects=["orders"],
        tables=[{"id": "orders", "before": 1, "after": 1}],
    )
    lanes["performance_regression"]["timeout_seconds"] = 15
    lanes["performance_regression"]["config"].update(
        resource_metrics=["python_bytes"],
        leak_engine="python_tracemalloc",
        max_loadgen_cpu_pct=100,
        max_loadgen_memory_pct=100,
    )
    lanes["performance_regression"]["config"]["thresholds"][0]["value"] = 0.2
    lanes["performance_regression"]["config"]["thresholds"][0]["metric"] = "p95_seconds"
    envelope = sign_payload(
        plan,
        payload_type=PLAN_TYPE,
        private_key_path=tmp_path / "keys" / "operator.private.pem",
        keyid="operator",
        identity="operator@example.test",
        issuer="https://issuer.example.test",
    )
    path.write_text(json.dumps(envelope), encoding="utf-8")
    return path, trust, pin, plan


def test_signed_six_lane_real_workloads_persist_human_review_receipt(tmp_path):
    """Local approved runners; retention and leak findings are snapshot-scoped.

    This does not verify native lost bytes, host saturation, Pact, k6, or
    production behavior. The schema's zero lost-byte field adds no such claim.
    """
    from factoryline.runtime_audit import execute_runtime_audit, runtime_audit_status

    plan_path, trust, pin, plan = _runtime_rehearsal_plan(tmp_path)
    output = tmp_path / ".factory" / "runtime-audits"
    result = execute_runtime_audit(plan_path, trust, pin, tmp_path, D, output)
    receipt = result["receipt"]
    failures = {
        lane["lane"]: (lane["state"], lane["finding"], lane["details"])
        for lane in receipt["lanes"]
        if lane["state"] != "PASS"
    }
    assert receipt["decision"] == "READY_FOR_HUMAN_REVIEW", failures
    assert receipt["release_approval"] is False
    assert receipt["repair_queue"] == []
    assert {lane["state"] for lane in receipt["lanes"]} == {"PASS"}
    performance = next(
        lane for lane in receipt["lanes"] if lane["lane"] == "performance_regression"
    )
    assert performance["details"]["leak_engine"] == "python_tracemalloc"
    assert (
        performance["details"]["leak_claim"]
        == "no finding within declared profiler coverage"
    )
    executions = result["execution"]["executions"]
    assert len(executions) == 6
    for execution in executions:
        for role in ("target", "known_bad"):
            observed = execution[role]
            assert observed["artifact"]["scenario_sha256"] == D
            assert observed["execution"]["exit_code"] == int(role == "known_bad")
            assert observed["execution"]["cleanup_confirmed"] is True
        assert (
            execution["target"]["artifact_sha256"]
            != execution["known_bad"]["artifact_sha256"]
        )
    status = runtime_audit_status(tmp_path)
    assert status["state"] == "READY_FOR_HUMAN_REVIEW"
    assert status["receipt_sha256"] == receipt["receipt_sha256"]
    assert receipt["candidate_sha256"] == plan["candidate_sha256"]


def test_workload_helpers_measure_http_revocation_resources_and_bind_observations(
    monkeypatch,
    capsys,
):
    import socket
    import tracemalloc
    from types import SimpleNamespace
    from fixtures import runtime_six_lane_worker
    from fixtures.runtime_six_lane_worker import (
        Handler,
        digest,
        hashed_observation,
        http_cases,
        measured_run,
        process_memory_percent,
        wait_for_window,
    )

    observation = hashed_observation(mode="timeout", observed=True)
    assert observation["evidence_sha256"] == digest(
        {"mode": "timeout", "observed": True}
    )
    assert observation["evidence_sha256"] != digest(
        {"mode": "timeout", "observed": False}
    )
    calls = {"get": 0, "log": 0}

    class ObservedHandler(Handler):
        def do_GET(self):
            calls["get"] += 1
            Handler.do_GET(self)

        def log_message(self, *args):
            calls["log"] += 1
            Handler.log_message(self, *args)

    monkeypatch.setattr(runtime_six_lane_worker, "Handler", ObservedHandler)

    def unexpected_lookup(*_):
        raise AssertionError("loopback fixture must not perform a hostname lookup")

    monkeypatch.setattr(socket, "getfqdn", unexpected_lookup)
    cases = http_cases(False)
    assert calls == {"get": 14, "log": 14}
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
    assert len(cases) == 12
    assert {case["status"] for case in cases if case["relation"] == "owner"} == {200}
    assert {
        case["status"] for case in cases if case["relation"] == "revoked_session"
    } == {403}
    assert 0 < process_memory_percent() <= 100
    tracemalloc.start()
    try:
        run, resource = measured_run(0.001)
    finally:
        tracemalloc.stop()
    assert run["observations"] == 10 and run["correctness_failures"] == 0
    assert run["metrics"]["p95_seconds"] >= 0.001
    assert run["soak_seconds"] >= 1 and run["cooldown_seconds"] >= 1
    assert len(resource["samples"]) == 10 and min(resource["samples"]) > 0
    assert len(resource["retained"]) == 3 and min(resource["retained"]) > 0
    clock = iter((0.0, 0.99, 1.001))
    sleeps = []
    monkeypatch.setattr(
        runtime_six_lane_worker,
        "time",
        SimpleNamespace(perf_counter=lambda: next(clock), sleep=sleeps.append),
    )
    assert wait_for_window(0) >= 1
    assert sleeps == pytest.approx([1, 0.01])


def test_signed_execution_policy_requires_safe_bounded_parallelism(tmp_path):
    plan_path, trust, trust_sha, plan = signed_plan(tmp_path)
    plan["execution_policy"] = {
        "max_parallelism": 2,
        "non_mutating": True,
        "resource_safe": True,
    }
    material = generate_key_material(
        out_dir=tmp_path / "keys2",
        keyid="operator2",
        identity="operator@example.test",
        issuer="https://issuer.example.test",
    )
    envelope = sign_payload(
        plan,
        payload_type=PLAN_TYPE,
        private_key_path=Path(material["private_key"]),
        keyid=material["keyid"],
        identity=material["identity"],
        issuer=material["issuer"],
    )
    plan_path.write_text(json.dumps(envelope), encoding="utf-8")
    trust = Path(material["trust_root"])
    trust_sha = sha256_bytes(trust.read_bytes())
    result = verify_runtime_audit_plan(plan_path, trust, trust_sha, tmp_path, D)
    assert result["execution_policy"]["max_parallelism"] == 2
    for unsafe in (
        {"max_parallelism": 2, "non_mutating": False, "resource_safe": True},
        {"max_parallelism": 2, "non_mutating": True, "resource_safe": False},
    ):
        plan["execution_policy"] = unsafe
        envelope = sign_payload(
            plan,
            payload_type=PLAN_TYPE,
            private_key_path=Path(material["private_key"]),
            keyid=material["keyid"],
            identity=material["identity"],
            issuer=material["issuer"],
        )
        plan_path.write_text(json.dumps(envelope), encoding="utf-8")
        with pytest.raises(RuntimeAuditError, match="E_EXECUTION_POLICY"):
            verify_runtime_audit_plan(plan_path, trust, trust_sha, tmp_path, D)


def test_contract_rejects_environment_source_and_signature_drift(tmp_path):
    plan_path, trust, trust_sha, _ = signed_plan(tmp_path)
    with pytest.raises(RuntimeAuditError, match="E_ENVIRONMENT_DRIFT"):
        verify_runtime_audit_plan(plan_path, trust, trust_sha, tmp_path, "0" * 64)
    (tmp_path / "candidate.txt").write_text("changed", encoding="utf-8")
    with pytest.raises(RuntimeAuditError, match="E_SOURCE_DRIFT"):
        verify_runtime_audit_plan(plan_path, trust, trust_sha, tmp_path, D)
    with pytest.raises(RuntimeAuditError, match="E_TRUST_ROOT_DRIFT"):
        verify_runtime_audit_plan(plan_path, trust, "0" * 64, tmp_path, D)


def test_strict_runtime_plan_requires_authoritative_intake_binding(tmp_path):
    plan_path, trust, trust_sha, _ = signed_plan(tmp_path)
    with pytest.raises(RuntimeAuditError, match="E_INTAKE_BINDING_REQUIRED"):
        verify_runtime_audit_plan(
            plan_path, trust, trust_sha, tmp_path, D, require_intake=True
        )


def test_runtime_plan_binding_matches_scope_digest_and_six_lanes(tmp_path):
    intake_path, _ = _intake(tmp_path, scope=["candidate.txt"])
    plan_path, trust, trust_sha, plan = signed_plan(tmp_path)
    intake = json.loads(intake_path.read_text(encoding="utf-8"))
    plan["intake_parameters"] = {
        "path": intake_path.relative_to(tmp_path).as_posix(),
        "parameter_sha256": intake["parameter_sha256"],
        "external_effects": "local_only",
    }
    envelope = sign_payload(
        plan,
        payload_type=PLAN_TYPE,
        private_key_path=tmp_path / "keys" / "operator.private.pem",
        keyid="operator",
        identity="operator@example.test",
        issuer="https://issuer.example.test",
    )
    plan_path.write_text(json.dumps(envelope), encoding="utf-8")
    result = verify_runtime_audit_plan(
        plan_path, trust, trust_sha, tmp_path, D, require_intake=True
    )
    assert result["intake_parameters"]["parameter_sha256"] == intake["parameter_sha256"]
    assert set(result["plan"]["lanes"][index]["kind"] for index in range(6)) == set(
        REQUIRED_AUDIT_LANES
    )


def test_runtime_plan_private_stages_respect_complexity_limit():
    import ast
    import inspect
    import textwrap
    import factoryline.runtime_audit_contract as module

    for name, value in vars(module).items():
        if not (
            name.startswith("_plan_") or name == "verify_runtime_audit_plan"
        ) or not callable(value):
            continue
        tree = ast.parse(textwrap.dedent(inspect.getsource(value)))
        count = 1
        for node in ast.walk(tree):
            if isinstance(
                node,
                (
                    ast.If,
                    ast.For,
                    ast.While,
                    ast.ExceptHandler,
                    ast.With,
                    ast.Assert,
                    ast.IfExp,
                ),
            ):
                count += 1
            elif isinstance(node, ast.BoolOp):
                count += len(node.values) - 1
        assert count <= 10, (name, count)
