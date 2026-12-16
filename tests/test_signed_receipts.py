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


def test_cli_receipt_verify_requires_identity(capsys):
    from factoryline.cli import main

    with pytest.raises(SystemExit, match="2"):
        main(["receipt", "verify", "receipt.json"])
    assert "--cert-identity" in capsys.readouterr().err


def test_sigstore_workflow_uses_oidc_and_verifies_exact_workflow_identity():
    workflow = Path(".github/workflows/signed-receipts.yml").read_text(encoding="utf-8")
    assert "id-token: write" in workflow
    assert "persist-credentials: false" in workflow
    assert "verify: true" in workflow
    assert "signed-receipts.yml@refs/heads/main" in workflow
    assert "https://token.actions.githubusercontent.com" in workflow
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
    workflow = Path(".github/workflows/signed-receipts.yml").read_text()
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
            exec(compile(program, "signed-receipts-workflow", "exec"), {})
        assert not (tmp_path / "ci-receipt.json").exists()
        assert len(sleeps) <= 19
        return
    exec(compile(program, "signed-receipts-workflow", "exec"), {})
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
