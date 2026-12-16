from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import sys

import pytest

from factoryline.cli import main
from factoryline.gauntlet_draft import draft_gauntlet
from factoryline.loop_passport import build_loop_passport, init_loop
from factoryline.run_admission import prepare_admission
from factoryline.session_recorder import run_observed_session, verify_session_receipt


AGENT = {
    "schema": "factory.agent-identity.v1",
    "subject": "agent-alpha",
    "provider": "local",
    "model": "test",
}


def _admission(root: Path, identifier: str = "observed-run") -> Path:
    manifest = Path(init_loop(root, "observed-loop", "platform-team")["path"])
    passport = Path(build_loop_passport(root, manifest)["paths"]["json"])
    request = root / "request.json"
    request.write_text(
        json.dumps(
            {
                "schema": "factory.run-admission.request.v1",
                "id": identifier,
                "valid_until": (
                    datetime.now(timezone.utc) + timedelta(minutes=30)
                ).isoformat(),
                "trigger": {"type": "manual"},
                "actions": ["read_repository"],
                "paths": ["."],
                "budget": {
                    "max_iterations": 1,
                    "max_wall_seconds": 30,
                    "max_tokens": 0,
                    "max_cost_usd": 0,
                },
                "approvals": [],
                "agent": AGENT,
            }
        ),
        encoding="utf-8",
    )
    return Path(prepare_admission(root, passport, request)["path"])


def _validators(root: Path, *, passing: bool = True) -> Path:
    path = root / "validators.json"
    code = (
        "from pathlib import Path; assert Path('product.txt').read_text() == 'ready'"
        if passing
        else "raise AssertionError('wrong output')"
    )
    path.write_text(
        json.dumps(
            {
                "schema": "factory.session-recorder.validators.v1",
                "verifier_subject": "independent-verifier",
                "validators": [
                    {
                        "id": "product-proof",
                        "argv": [sys.executable, "-c", code],
                        "timeout_seconds": 10,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_observed_session_binds_pre_run_admission_delta_validators_and_license_event(
    tmp_path: Path,
) -> None:
    validators = _validators(tmp_path)
    admission = _admission(tmp_path)

    result = run_observed_session(
        tmp_path,
        admission,
        validators,
        [
            sys.executable,
            "-c",
            "from pathlib import Path; Path('product.txt').write_text('ready')",
        ],
        "observed-run",
    )

    assert result["session"]["passed"] is True
    assert result["ledger"]["marker"] == "AGENT_LICENSE_EVENT_RECORDED"
    receipt = json.loads(Path(result["path"]).read_text(encoding="utf-8"))
    observed = json.loads(
        (tmp_path / receipt["result"]["path"]).read_text(encoding="utf-8")
    )
    assert observed["admission"]["pre_run_verdict"] == "READY"
    assert observed["workspace_delta"] == [
        {
            "after_sha256": observed["workspace_delta"][0]["after_sha256"],
            "path": "product.txt",
            "status": "created",
        }
    ]
    assert (
        observed["scope_limits"][0] == "Observed execution is not sandboxed execution."
    )
    assert "Path('product.txt')" not in json.dumps(observed)
    assert verify_session_receipt(tmp_path, Path(result["path"]))["ok"] is True


def test_observed_session_classifies_validator_failure_without_calling_it_hollow(
    tmp_path: Path,
) -> None:
    validators = _validators(tmp_path, passing=False)
    result = run_observed_session(
        tmp_path,
        _admission(tmp_path, "failed-run"),
        validators,
        [
            sys.executable,
            "-c",
            "from pathlib import Path; Path('product.txt').write_text('ready')",
        ],
        "failed-run",
    )

    assert result["session"]["passed"] is False
    assert result["session"]["failure_classes"] == ["wrong_output"]
    assert result["ledger"]["incident_path"] is None


def test_gauntlet_draft_uses_structural_cli_evidence_and_withholds_route_execution(
    tmp_path: Path,
) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="demo"\nversion="1.0"\n[project.scripts]\ndemo="demo:main"\n',
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text(
        'from fastapi import FastAPI\napp=FastAPI()\n@app.get("/health")\ndef health(): return {"ok": True}\n',
        encoding="utf-8",
    )

    result = draft_gauntlet(tmp_path, "demo-draft")
    source = json.loads(Path(result["source_path"]).read_text(encoding="utf-8"))

    assert result["draft"]["status"] == "DRAFT"
    assert result["draft"]["facts"]["runnable_manifest_count"] == 0
    assert source["promises"][0]["evidence"]["target"] == "demo:main"
    assert source["unresolved_http_routes"][0]["route"] == "/health"
    assert all(value is False for value in result["draft"]["authority"].values())


def test_cli_draft_and_wrap_are_exposed(tmp_path: Path, capsys) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="demo"\nversion="1.0"\n[project.scripts]\ndemo="demo:main"\n',
        encoding="utf-8",
    )
    assert (
        main(
            [
                "gauntlet",
                "draft",
                "--root",
                str(tmp_path),
                "--source-id",
                "demo-draft",
                "--json",
            ]
        )
        == 0
    )
    assert (
        json.loads(capsys.readouterr().out)["draft"]["marker"]
        == "GAUNTLET_DRAFT_CREATED"
    )

    validators = _validators(tmp_path)
    admission = _admission(tmp_path, "cli-wrap")
    args = [
        "wrap",
        "--root",
        str(tmp_path),
        "--admission",
        str(admission),
        "--validators",
        str(validators),
        "--run-id",
        "cli-wrap",
        "--json",
    ]
    command = [
        "--",
        sys.executable,
        "-c",
        "from pathlib import Path; Path('product.txt').write_text('ready')",
    ]
    from hashlib import sha256

    approved = sha256(validators.read_bytes()).hexdigest()
    assert main([*args, *command]) == 2
    incomplete = json.loads(capsys.readouterr().err)
    assert incomplete["verdict"] == "INCOMPLETE"
    assert incomplete["code"] == "SESSION_APPROVAL_REQUIRED"
    assert any("hsf harness check" in step for step in incomplete["harness_guidance"])
    assert not (tmp_path / "product.txt").exists()

    changed = json.loads(validators.read_bytes())
    changed["verifier_subject"] = "updated-verifier"
    wrong_pin = sha256(json.dumps(changed).encode()).hexdigest()
    assert main([*args, "--execute", "--validators-sha256", wrong_pin, *command]) == 2
    assert (
        json.loads(capsys.readouterr().err)["code"] == "SESSION_VALIDATOR_PIN_MISMATCH"
    )
    assert not (tmp_path / "product.txt").exists()
    assert not (tmp_path / ".factory/session-recorder/cli-wrap").exists()

    code = main([*args, "--execute", "--validators-sha256", approved, *command])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["session"]["passed"] is True
    assert payload["proof_verification"]["ok"] is True
    assert (
        payload["proof_verification"]["session_sha256"]
        == payload["session"]["session_sha256"]
    )


def test_claude_hook_plugin_hashes_input_without_retaining_it(tmp_path: Path) -> None:
    script = (
        Path(__file__).parents[1]
        / "plugins"
        / "code-factory-session-recorder"
        / "scripts"
        / "record_hook.py"
    )
    secret = "do-not-retain-this-command"
    env = {**os.environ, "CLAUDE_PROJECT_DIR": str(tmp_path)}
    completed = subprocess.run(
        [sys.executable, str(script), "pre-tool"],
        input=json.dumps(
            {
                "session_id": "abc",
                "tool_name": "Bash",
                "tool_input": {"command": secret},
            }
        ),
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )
    assert completed.returncode == 0
    record = next(
        (tmp_path / ".factory" / "session-recorder" / "claude-hooks").rglob("*.json")
    )
    text = record.read_text(encoding="utf-8")
    assert secret not in text
    assert json.loads(text)["tool_name"] == "Bash"


def test_session_lock_is_released_on_writer_failure(tmp_path: Path):
    import runpy

    hook = (
        Path(__file__).parents[1]
        / "plugins/code-factory-session-recorder/scripts/record_hook.py"
    )
    session_lock = runpy.run_path(str(hook))["session_lock"]
    with pytest.raises(RuntimeError, match="writer stopped"), session_lock(tmp_path):
        raise RuntimeError("writer stopped")
    with session_lock(tmp_path):
        assert not list(tmp_path.glob("*.json"))


def test_claude_hook_plugin_concurrent_events_form_an_immutable_chain(
    tmp_path: Path,
) -> None:
    script = (
        Path(__file__).parents[1]
        / "plugins"
        / "code-factory-session-recorder"
        / "scripts"
        / "record_hook.py"
    )
    secret = "concurrent-private-command"
    env = {**os.environ, "CLAUDE_PROJECT_DIR": str(tmp_path)}
    payload = json.dumps(
        {
            "session_id": "concurrent-session",
            "tool_name": "Bash",
            "tool_input": {"command": secret},
        }
    )
    from concurrent.futures import ThreadPoolExecutor

    def record(event):
        subprocess.run(
            [sys.executable, str(script), event],
            input=payload,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=True,
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(record, ["pre-tool", "stop"] * 8))

    folder = next(
        (tmp_path / ".factory" / "session-recorder" / "claude-hooks").iterdir()
    )
    paths = sorted(folder.glob("*.json"))
    assert len(paths) == 16
    records = [json.loads(path.read_text(encoding="utf-8")) for path in paths]
    assert all(secret not in path.read_text(encoding="utf-8") for path in paths)
    assert records[0]["previous_event_sha256"] is None
    for previous, current in zip(records, records[1:]):
        assert current["previous_event_sha256"] == previous["event_sha256"]
    paths[0].unlink()
    record("stop")
    final = json.loads((folder / "000017-stop.json").read_bytes())
    assert final["previous_event_sha256"] == records[-1]["event_sha256"]


def test_observed_session_rejects_reused_or_mismatched_admission_before_execution(
    tmp_path: Path,
) -> None:
    validators = _validators(tmp_path)
    admission = _admission(tmp_path, "single-use-run")
    command = [
        sys.executable,
        "-c",
        "from pathlib import Path; Path('product.txt').write_text('ready')",
    ]
    run_observed_session(tmp_path, admission, validators, command, "single-use-run")

    with pytest.raises(ValueError, match="already been consumed"):
        run_observed_session(
            tmp_path,
            admission,
            validators,
            [
                sys.executable,
                "-c",
                "from pathlib import Path; Path('should-not-exist.txt').write_text('bad')",
            ],
            "single-use-run",
        )
    assert not (tmp_path / "should-not-exist.txt").exists()

    mismatch_root = tmp_path / "mismatch"
    mismatch_root.mkdir()
    other_validators = _validators(mismatch_root)
    other_admission = _admission(mismatch_root, "admitted-name")
    with pytest.raises(ValueError, match="exactly match"):
        run_observed_session(
            mismatch_root, other_admission, other_validators, command, "different-name"
        )


def test_observed_session_detects_validator_manifest_tampering(tmp_path: Path) -> None:
    validators = _validators(tmp_path)
    admission = _admission(tmp_path, "manifest-drift")
    command = [
        sys.executable,
        "-c",
        "from pathlib import Path; Path('product.txt').write_text('ready'); Path('validators.json').write_text('{}')",
    ]

    result = run_observed_session(
        tmp_path, admission, validators, command, "manifest-drift"
    )

    assert result["session"]["passed"] is False
    assert "hollow_validator" in result["session"]["failure_classes"]


def test_session_chain_uses_recorded_time_not_lexical_run_id(tmp_path: Path) -> None:
    recorder = tmp_path / ".factory" / "session-recorder"
    for run_id, recorded_at, digest in (
        ("z-old", "2026-01-01T00:00:00Z", "a" * 64),
        ("a-new", "2026-01-02T00:00:00Z", "b" * 64),
    ):
        path = recorder / run_id / "session.json"
        path.parent.mkdir(parents=True)
        path.write_text(
            json.dumps(
                {"run_id": run_id, "recorded_at": recorded_at, "session_sha256": digest}
            ),
            encoding="utf-8",
        )

    from factoryline.session_recorder import _previous_session

    assert _previous_session(tmp_path) == "b" * 64
