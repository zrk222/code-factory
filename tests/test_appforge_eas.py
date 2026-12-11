from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

import pytest

from factoryline.appforge_eas import (
    PROVIDER_RETURN_SCHEMA,
    appforge_eas_projection,
    verify_eas_preflight,
    verify_provider_return,
)
from factoryline.appforge_evidence_kit import CANDIDATE_SCHEMA
from factoryline.cli import main
from factoryline.revenueforge import RevenueForgeError


def _write(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    return path


def _candidate(root: Path) -> Path:
    return _write(
        root / "candidate.json",
        {
            "schema": CANDIDATE_SCHEMA,
            "candidate": {
                "bundle_identifier": "com.example.calm",
                "version": "1.0",
                "build_number": "42",
                "source_commit": "a" * 40,
            },
        },
    )


def _eas(root: Path, value: object | None = None) -> Path:
    return _write(
        root / "eas.json",
        value
        or {
            "build": {"production": {"distribution": "store"}},
            "submit": {"production": {"ios": {"ascAppId": "1234567890"}}},
        },
    )


def test_eas_preflight_is_candidate_bound_and_never_an_execution(
    tmp_path: Path,
) -> None:
    receipt = verify_eas_preflight(
        tmp_path,
        _candidate(tmp_path),
        _eas(tmp_path),
        "production",
        "production",
        out=Path(".factory/appforge/eas-preflight.json"),
    )

    assert receipt["ok"] is True
    assert receipt["marker"] == "APPFORGE_EAS_PREFLIGHT_READY"
    assert receipt["profiles"]["asc_app_id"] == "1234567890"
    assert receipt["authority"]["credential_access"] is False
    assert receipt["authority"]["eas_build_execute"] is False
    assert appforge_eas_projection(tmp_path)["current_count"] == 1


def test_eas_preflight_fails_closed_for_missing_app_id_or_secret(
    tmp_path: Path,
) -> None:
    missing = verify_eas_preflight(
        tmp_path,
        _candidate(tmp_path),
        _eas(
            tmp_path,
            {"build": {"production": {}}, "submit": {"production": {"ios": {}}}},
        ),
        "production",
        "production",
    )
    assert missing["ok"] is False
    assert any(
        item["code"] == "APPFORGE_EAS_ASC_APP_ID_MISSING"
        for item in missing["findings"]
    )

    with_secret = verify_eas_preflight(
        tmp_path,
        _candidate(tmp_path),
        _eas(
            tmp_path,
            {
                "token": "do-not-store",
                "build": {"production": {}},
                "submit": {"production": {"ios": {"ascAppId": "123"}}},
            },
        ),
        "production",
        "production",
    )
    assert with_secret["ok"] is False
    assert any(
        item["code"] == "APPFORGE_EAS_SECRET_IN_CONFIG"
        for item in with_secret["findings"]
    )


@pytest.mark.parametrize("force_claim", [False, True])
def test_publish_file_exclusive_keeps_the_existing_output(
    tmp_path, monkeypatch, force_claim
):
    import errno

    from factoryline import contract
    from factoryline.contract import AtomicOutputExistsError, publish_file_exclusive

    if force_claim:

        def unavailable(_source, _destination):
            raise OSError(errno.ENOTSUP, "test volume does not support hard links")

        monkeypatch.setattr(contract.os, "link", unavailable)
    source, destination = tmp_path / "first", tmp_path / "output.json"
    source.write_bytes(b'{"first": true}\n')
    publish_file_exclusive(source, destination)
    original = destination.read_bytes()
    replacement = tmp_path / "retry"
    replacement.write_bytes(b'{"retry": true}\n')

    with pytest.raises(AtomicOutputExistsError):
        publish_file_exclusive(replacement, destination)
    assert destination.read_bytes() == original == b'{"first": true}\n'
    assert not (tmp_path / ".output.json.publishing").exists()


def test_completed_eas_export_uses_reviewed_candidate_profile_and_app_id(
    tmp_path, capsys
):
    from factoryline.appforge_eas import pack_provider_return

    candidate, eas = _candidate(tmp_path), _eas(tmp_path)
    out = tmp_path / "preflight.json"
    preflight = verify_eas_preflight(
        tmp_path, candidate, eas, "production", "production", out=out
    )
    binary = tmp_path / "app.ipa"
    binary.write_bytes(b"fixture build")
    report = _write(tmp_path / "eas-build.json", {"fixture": "complete"})

    def ref(path):
        return {"path": path.name, "sha256": sha256(path.read_bytes()).hexdigest()}

    result = {
        "schema": PROVIDER_RETURN_SCHEMA,
        "candidate": preflight["candidate"],
        "provider": "eas",
        "platform": "ios",
        "status": "completed",
        "run_id": "fixture-eas-run",
        "preflight_sha256": ref(out)["sha256"],
        "identity": preflight["profiles"],
        "binary": ref(binary),
        "artifacts": {"build_report": ref(report)},
    }
    plan = _write(
        tmp_path / "export-plan.json",
        {
            **result,
            "schema": "factory.appforge.provider-export-plan.v1",
            "binary": binary.name,
            "artifacts": {"build_report": report.name},
        },
    )
    argv = [
        "appforge",
        "ci-export",
        "--root",
        str(tmp_path),
        "--candidate",
        candidate.name,
        "--plan",
        plan.name,
        "--out",
        "return.json",
        "--json",
    ]
    assert main(argv) == 0
    packed = json.loads(capsys.readouterr().out)
    returned = tmp_path / "return.json"
    assert packed["reference"] == ref(returned)
    assert json.loads(returned.read_bytes()) == result
    other = _write(
        tmp_path / "other-candidate.json",
        {
            **json.loads(candidate.read_bytes()),
            "candidate": {**preflight["candidate"], "build_number": "99"},
        },
    )
    with pytest.raises(RevenueForgeError, match="exact preflight and candidate"):
        pack_provider_return(tmp_path, plan, other, Path("wrong-build.json"))
    assert not (tmp_path / "wrong-build.json").exists()
    assert main(argv) == 2
    assert (
        json.loads(capsys.readouterr().err)["code"]
        == "APPFORGE_ASSURANCE_OUTPUT_EXISTS"
    )

    def check():
        return verify_provider_return(
            tmp_path,
            preflight["candidate"],
            "eas:ios",
            ref(out),
            ref(returned),
            verified={},
            binaries={"ios": ref(binary)["sha256"]},
        )

    assert check()["state"] == "BOUND"
    _write(
        returned, {**result, "identity": {**result["identity"], "asc_app_id": "6789"}}
    )
    with pytest.raises(RevenueForgeError, match="different reviewed"):
        check()
    _write(returned, result)
    _eas(
        tmp_path,
        {
            "build": {"production": {}},
            "submit": {"production": {"ios": {"ascAppId": "123"}}},
        },
    )
    with pytest.raises(RevenueForgeError, match="changed"):
        check()


def test_eas_preflight_cli_writes_an_explicit_local_handoff(
    tmp_path: Path, capsys
) -> None:
    _candidate(tmp_path)
    _eas(tmp_path)
    assert (
        main(
            [
                "revenue",
                "appforge-eas",
                "--root",
                str(tmp_path),
                "--candidate",
                "candidate.json",
                "--eas-json",
                "eas.json",
                "--build-profile",
                "production",
                "--submit-profile",
                "production",
                "--out",
                ".factory/appforge/eas-preflight.json",
                "--json",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["marker"] == "APPFORGE_EAS_PREFLIGHT_READY"
    assert result["path"] == ".factory/appforge/eas-preflight.json"
