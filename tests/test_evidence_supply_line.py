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
from factoryline.change_review import ChangeReviewError
from factoryline.continuity import ContinuityPrincipal, ContinuityStore
from factoryline.developer_memory import MAX_ACTIONS, developer_memory_brief
from factoryline.proof_reuse import record_proof
from factoryline.habituation import (
    HabituationError,
    MIN_AGENT_REVIEWS,
    MIN_DEFECT_SAMPLE,
    blind_spot_sample,
    calibrate_reviewer,
    defect_linkage,
    evaluate_gate,
    export_public_habituation_report,
    load_reviews,
    normalize_review,
    public_habituation_report,
    record_calibration,
    record_resample_outcome,
    record_review,
)
from factoryline.index_continuity import (
    INDEX_CONTINUITY_BASELINE_SCHEMA,
    INDEX_CONTINUITY_MARKER,
    IndexContinuityError,
    capture_continuity_baseline,
    compare_continuity,
    write_continuity_baseline,
)
import hashlib
from factoryline.learning_loop import (
    LearningLoopError,
    OBSERVER_GATE_PAYLOAD_TYPE,
    OBSERVER_GATES,
    build_fresh_worker_packet,
    diagnose_forensic_rejection,
    init_learning_task,
    plan_learning_experiment,
    promote_instruction_candidate,
    propose_instruction_candidate,
    restore_instruction_promotion,
    seal_forensic_rejection_packet,
    validate_forensic_rejection_packet,
    validate_instruction_candidate,
)
from factoryline.enterprise_receipts import generate_key_material, sign_payload
import sqlite3
from factoryline.continuity import ContinuityError
from factoryline.engineering_memory import recall_engineering_memory
from test_continuity import _record, _principal, PURPOSE, SCOPE
from factoryline.evidence_frontier import (
    EvidenceFrontierError,
    plan_evidence_frontier,
    verify_evidence_frontier,
)
from factoryline.proofsearch import evaluate_proofsearch
from test_e2e_proof import (
    _candidate_continuous_proof as _candidate,
    _plan_continuous_proof as _plan,
    _request as _proofsearch_request,
)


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


# Consolidated tests from tests/test_evidence_supply_line.py


def _files(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
    }


def _stale_proof_workspace(root: Path) -> None:
    (root / "input.txt").write_text("before", encoding="utf-8")
    (root / "output.txt").write_text("green", encoding="utf-8")
    record_proof(
        root,
        {
            "name": "unit",
            "command": ["python", "-m", "pytest"],
            "read_only": True,
            "inputs": ["input.txt"],
            "outputs": ["output.txt"],
        },
        elapsed_ms=50,
    )
    (root / "input.txt").write_text("after", encoding="utf-8")


def _git(root: Path, *arguments: str) -> None:
    subprocess.run(
        ["git", *arguments], cwd=root, check=True, capture_output=True, text=True
    )


def _continuity_record() -> dict[str, object]:
    return {
        "schema": "factory.continuity.record.v1",
        "tenant_id": "tenant-a",
        "record_type": "lesson",
        "memory_ref": "memory://private/strategy-42",
        "purpose": {"id": "delivery-review", "version": "1"},
        "scope": {"repository_ref": "repo:sha256:private"},
        "evidence_refs": ["receipt:sha256:proof-001"],
        "summary": "private continuity summary",
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=3)).isoformat(),
    }


def _principal_developer_memory(
    subject: str, roles: tuple[str, ...]
) -> ContinuityPrincipal:
    return ContinuityPrincipal(subject, "tenant-a", roles, ("delivery-review@1",))


def test_developer_memory_brief_makes_stale_proof_visual_action_without_writing(
    tmp_path: Path,
) -> None:
    _stale_proof_workspace(tmp_path)
    before = _files(tmp_path)

    brief = developer_memory_brief(tmp_path, changed=["input.txt"])

    assert brief["schema"] == "factory.developer-memory-brief.v1"
    assert "DEVELOPER_MEMORY_BRIEF_V1" in brief["markers"]
    assert "DEVELOPER_MEMORY_CHANGE_REVIEW_EXACT" in brief["markers"]
    assert "DEVELOPER_MEMORY_STALE_PROOF_ACTIONS" in brief["markers"]
    assert "DEVELOPER_MEMORY_VISUAL_EXPLAINED" in brief["markers"]
    assert brief["actions"][0]["kind"] == "rerun_stale_proof"
    assert brief["actions"][0]["evidence"]["proof_id"]
    assert (
        brief["actions"][0]["evidence"]["review_sha256"]
        == brief["change_review"]["review_sha256"]
    )
    assert brief["presentation"]["action_fields"] == [
        "what_changed",
        "why_it_matters",
        "do_this_next",
        "evidence",
    ]
    assert brief["authority"]["external_effects"] is False
    assert all(value is False for value in brief["authority"].values())
    assert _files(tmp_path) == before
    assert (
        developer_memory_brief(tmp_path, changed=["input.txt"])["brief_sha256"]
        == brief["brief_sha256"]
    )


def test_developer_memory_brief_withholds_continuity_bodies(tmp_path: Path) -> None:
    store = ContinuityStore(tmp_path / ".factory" / "continuity.sqlite3")
    store.record(
        _principal_developer_memory("worker", ("writer",)),
        _continuity_record(),
        idempotency_key="memory",
        record_id="private-record",
    )
    store.promote(
        _principal_developer_memory("reviewer", ("promoter",)),
        "tenant-a",
        "private-record",
        reason="independent review",
    )

    brief = developer_memory_brief(tmp_path, changed=["app/service.py"])
    rendered = json.dumps(brief, sort_keys=True)

    assert "DEVELOPER_MEMORY_REDACTED_CONTINUITY" in brief["markers"]
    assert brief["continuity"]["record_ids"] == ["private-record"]
    assert "memory://private/strategy-42" not in rendered
    assert "private continuity summary" not in rendered
    assert brief["actions"][0]["kind"] == "bind_changed_path_to_proof"


def test_developer_memory_attributes_observed_local_git_contributors_without_claiming_seats(
    tmp_path: Path,
) -> None:
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.name", "Ada Lovelace")
    _git(tmp_path, "config", "user.email", "ada@example.test")
    (tmp_path / "app.py").write_text("first\n", encoding="utf-8")
    _git(tmp_path, "add", "app.py")
    _git(tmp_path, "commit", "-m", "Ada adds app")
    _git(tmp_path, "config", "user.name", "Grace Hopper")
    _git(tmp_path, "config", "user.email", "grace@example.test")
    (tmp_path / "app.py").write_text("second\n", encoding="utf-8")
    _git(tmp_path, "add", "app.py")
    _git(tmp_path, "commit", "-m", "Grace updates app")

    brief = developer_memory_brief(tmp_path, changed=["app.py"])

    assert "DEVELOPER_MEMORY_TEAM_ATTRIBUTION_LOCAL_GIT" in brief["markers"]
    assert brief["team"]["source"] == {
        "kind": "local_git_history",
        "directory_connected": False,
        "roster_completeness": "observed_contributors_only",
        "scope": "all local Git refs",
    }
    names = {seat["display_name"] for seat in brief["team"]["seats"]}
    assert names == {"Ada Lovelace", "Grace Hopper"}
    assert all("email" not in seat for seat in brief["team"]["seats"])
    assert brief["actions"][0]["contributor_seat_ids"]
    assert "billing" not in json.dumps(brief["team"]["source"]).lower()
    assert (
        "not a verified identity-provider or billing-seat roster"
        in brief["team"]["scope_limits"][0]
    )


def test_developer_memory_reports_unavailable_change_set_without_inference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable(*_args, **_kwargs):
        raise ChangeReviewError("DIFF_BASE_UNAVAILABLE", "base unavailable")

    monkeypatch.setattr("factoryline.developer_memory.review_change", unavailable)

    brief = developer_memory_brief(tmp_path)

    assert "DEVELOPER_MEMORY_UNAVAILABLE_EXPLICIT" in brief["markers"]
    assert brief["actions"] == [brief["actions"][0]]
    assert brief["actions"][0]["kind"] == "change_review_unavailable"
    assert brief["actions"][0]["evidence"]["failure_code"] == "DIFF_BASE_UNAVAILABLE"
    assert brief["change_review"]["changed_paths"] == []
    assert "productivity" in brief["scope_limits"][0]


def test_developer_memory_caps_action_cards_before_lower_priority_advice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = [f"src/path-{index}.py" for index in range(MAX_ACTIONS + 4)]
    review = {
        "base": "main",
        "input_source": "explicit",
        "changed_paths": paths,
        "review_sha256": "a" * 64,
        "impact": {"unmatched_changed_paths": paths, "rerun_proofs": []},
        "coverage": {"ok": True, "uncovered": []},
        "risk": {"rerun_stages": []},
        "unproven_claims": [],
    }
    monkeypatch.setattr(
        "factoryline.developer_memory.review_change", lambda *_args, **_kwargs: review
    )

    brief = developer_memory_brief(tmp_path, changed=paths)

    assert len(brief["actions"]) == MAX_ACTIONS
    assert all(
        action["kind"] == "bind_changed_path_to_proof" for action in brief["actions"]
    )
    assert brief["next_action"]["id"] == "scope-gap:src/path-0.py"


def test_developer_memory_cli_is_machine_readable_and_read_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _stale_proof_workspace(tmp_path)
    before = _files(tmp_path)

    assert (
        main(
            [
                "memory",
                "brief",
                "--root",
                str(tmp_path),
                "--changed",
                "input.txt",
                "--json",
            ]
        )
        == 0
    )

    brief = json.loads(capsys.readouterr().out)
    assert brief["schema"] == "factory.developer-memory-brief.v1"
    assert brief["next_action"]["action"] == "rerun_stale_proof"
    assert _files(tmp_path) == before


"""Habituation gate — calibrating the human approval signal.

Grouped by the guarantee under test. The guarantees that matter are: drift is
measured against a reviewer's own baseline and never against peers, an
uncorrected proxy cannot block a merge, and no identity or per-person row
reaches a public export.
"""


def review(
    rid,
    reviewer="alice",
    kind="agent",
    seconds=60.0,
    lines=100,
    comments=3,
    approved=True,
):
    return {
        "review_id": rid,
        "reviewer": reviewer,
        "author_kind": kind,
        "review_seconds": seconds,
        "changed_lines": lines,
        "inline_comments": comments,
        "approved": approved,
    }


def seed(root, *, agent_seconds=10.0, human_seconds=60.0, n=6, reviewer="alice"):
    """Habituated reviewer: fast on agent code, slow on human code.

    Review ids are namespaced per reviewer because a review id identifies a
    reviewer-and-change pair, not a change alone.
    """
    who = reviewer.split("@")[0]
    for i in range(n):
        record_review(root, review(f"a-{who}-{i}", reviewer, "agent", agent_seconds))
        record_review(root, review(f"h-{who}-{i}", reviewer, "human", human_seconds))


# ---------------------------------------------------------------------------
# Event validation
# ---------------------------------------------------------------------------
def test_scrutiny_ratio_is_seconds_per_hundred_lines():
    r = normalize_review(review("r-1", seconds=60.0, lines=200))
    assert r["scrutiny_ratio"] == 30.0


def test_zero_changed_lines_refused():
    """A review of nothing has no scrutiny ratio; inventing one poisons the window."""
    with pytest.raises(HabituationError) as exc:
        normalize_review(review("r-1", lines=0))
    assert exc.value.code == "CHANGED_LINES_INVALID"


def test_boolean_changed_lines_refused():
    with pytest.raises(HabituationError) as exc:
        normalize_review({**review("r-1"), "changed_lines": True})
    assert exc.value.code == "CHANGED_LINES_INVALID"


def test_unknown_author_kind_refused():
    with pytest.raises(HabituationError) as exc:
        normalize_review({**review("r-1"), "author_kind": "robot"})
    assert exc.value.code == "AUTHOR_KIND_INVALID"


def test_reviewer_identity_is_hashed_not_stored():
    r = normalize_review(review("r-1", reviewer="alice@example.com"))
    assert "alice" not in json.dumps(r)
    assert len(r["reviewer_key"]) == 16


def test_identity_hash_is_case_and_space_stable():
    a = normalize_review(review("r-1", reviewer="Alice@Example.com "))
    b = normalize_review(review("r-2", reviewer="alice@example.com"))
    assert a["reviewer_key"] == b["reviewer_key"]


def test_review_overwrite_refused(tmp_path):
    record_review(tmp_path, review("r-1"))
    with pytest.raises(HabituationError) as exc:
        record_review(tmp_path, review("r-1"))
    assert exc.value.code == "REVIEW_OVERWRITE_REFUSED"
    record_review(tmp_path, review("r-1"), replace=True)


# ---------------------------------------------------------------------------
# Calibration: self-baseline only
# ---------------------------------------------------------------------------
def test_drift_detected_against_own_baseline(tmp_path):
    seed(tmp_path, agent_seconds=10.0, human_seconds=60.0)
    result = calibrate_reviewer(load_reviews(tmp_path))
    assert result["withheld"] is False
    assert result["scrutiny_drift"] == pytest.approx(1 - 10 / 60)
    assert result["drift_band"] == "block"


def test_no_drift_when_scrutiny_matches(tmp_path):
    seed(tmp_path, agent_seconds=60.0, human_seconds=60.0)
    result = calibrate_reviewer(load_reviews(tmp_path))
    assert result["scrutiny_drift"] == 0.0
    assert result["drift_band"] == "nominal"


def test_drift_withheld_below_agent_sample_floor(tmp_path):
    for i in range(MIN_AGENT_REVIEWS - 1):
        record_review(tmp_path, review(f"a-{i}", kind="agent"))
    for i in range(10):
        record_review(tmp_path, review(f"h-{i}", kind="human"))
    result = calibrate_reviewer(load_reviews(tmp_path))
    assert result["withheld"] is True
    assert result["scrutiny_drift"] is None
    assert "agent-authored reviews observed" in result["withheld_reason"]


def test_drift_withheld_without_a_personal_baseline(tmp_path):
    """No human-authored baseline means no comparison. Comparing against other
    reviewers would attribute an exposure effect to a person."""
    for i in range(10):
        record_review(tmp_path, review(f"a-{i}", kind="agent"))
    result = calibrate_reviewer(load_reviews(tmp_path))
    assert result["withheld"] is True
    assert "own baseline" in result["withheld_reason"]


def test_calibration_receipt_marks_self_baseline(tmp_path):
    seed(tmp_path)
    receipt = record_calibration(tmp_path)
    assert "BASELINE_IS_SELF_NOT_PEER" in receipt["markers"]
    assert "SCRUTINY_FLOOR_BREACHED" in receipt["markers"]


def test_calibration_refuses_empty_corpus(tmp_path):
    with pytest.raises(HabituationError) as exc:
        record_calibration(tmp_path)
    assert exc.value.code == "NO_REVIEWS"


def test_separate_reviewers_calibrated_independently(tmp_path):
    seed(tmp_path, reviewer="alice", agent_seconds=10.0, human_seconds=60.0)
    seed(tmp_path, reviewer="bob", agent_seconds=60.0, human_seconds=60.0)
    receipt = record_calibration(tmp_path)
    assert receipt["reviewers"] == 2
    bands = sorted(c["drift_band"] for c in receipt["calibrations"])
    assert bands == ["block", "nominal"]


# ---------------------------------------------------------------------------
# Blind-spot sampling
# ---------------------------------------------------------------------------
def test_sampling_is_deterministic(tmp_path):
    seed(tmp_path, n=20)
    first = blind_spot_sample(tmp_path, rate=50)
    second = blind_spot_sample(tmp_path, rate=50)
    assert first["selected"] == second["selected"]


def test_sampling_only_draws_from_low_scrutiny_half(tmp_path):
    for i in range(10):
        record_review(tmp_path, review(f"fast-{i}", kind="agent", seconds=1.0))
        record_review(tmp_path, review(f"slow-{i}", kind="agent", seconds=999.0))
    sample = blind_spot_sample(tmp_path, rate=100)
    assert all(s.startswith("fast-") for s in sample["selected"])


def test_invalid_sample_rate_refused(tmp_path):
    seed(tmp_path)
    for bad in (0, 101, True):
        with pytest.raises(HabituationError) as exc:
            blind_spot_sample(tmp_path, rate=bad)
        assert exc.value.code == "SAMPLE_RATE_INVALID"


def test_resample_reviewer_must_differ_from_approver(tmp_path):
    """A signal cannot correct itself; reuses the learning-loop identity rule."""
    record_review(tmp_path, review("a-1", reviewer="alice"))
    with pytest.raises(HabituationError) as exc:
        record_resample_outcome(tmp_path, "a-1", defect_found=True, reviewer="alice")
    assert exc.value.code == "RESAMPLE_IDENTITY_CONFLICT"


def test_resample_outcome_recorded(tmp_path):
    record_review(tmp_path, review("a-1", reviewer="alice"))
    receipt = record_resample_outcome(
        tmp_path, "a-1", defect_found=True, reviewer="bob"
    )
    assert receipt["defect_found"] is True
    assert "alice" not in json.dumps(receipt) and "bob" not in json.dumps(receipt)


# ---------------------------------------------------------------------------
# The central safety property: an uncorrected proxy cannot block
# ---------------------------------------------------------------------------
def test_breach_alone_does_not_block(tmp_path):
    seed(tmp_path, agent_seconds=5.0, human_seconds=60.0)
    gate = evaluate_gate(tmp_path, allow_block=False)
    assert gate["action"] == "second_approver"
    assert gate["blocking"] is False


def test_blocking_refused_while_proxy_is_uncorrected(tmp_path):
    """allow_block is requested but no resample outcomes exist."""
    seed(tmp_path, agent_seconds=5.0, human_seconds=60.0)
    gate = evaluate_gate(tmp_path, allow_block=True)
    assert gate["blocking"] is False
    assert gate["action"] == "second_approver"
    assert "uncorrected proxy" in gate["reason"]
    assert "PROXY_UNCORRECTED" in gate["markers"]


def test_blocking_permitted_once_resampling_exists(tmp_path):
    seed(tmp_path, agent_seconds=5.0, human_seconds=60.0)
    record_resample_outcome(tmp_path, "a-alice-0", defect_found=False, reviewer="bob")
    gate = evaluate_gate(tmp_path, allow_block=True)
    assert gate["blocking"] is True
    assert gate["action"] == "fail_closed"
    assert "FAIL_CLOSED_ENGAGED" in gate["markers"]


def test_nominal_scrutiny_takes_no_action(tmp_path):
    seed(tmp_path, agent_seconds=60.0, human_seconds=60.0)
    gate = evaluate_gate(tmp_path, allow_block=True)
    assert gate["action"] == "none"
    assert gate["blocking"] is False


def test_warn_band_only_surfaces(tmp_path):
    seed(tmp_path, agent_seconds=25.0, human_seconds=60.0)  # ~58% drift, below block
    gate = evaluate_gate(tmp_path, allow_block=True)
    assert gate["action"] == "surface"
    assert gate["blocking"] is False


# ---------------------------------------------------------------------------
# Defect linkage: modeled, withheld by default, never individual blame
# ---------------------------------------------------------------------------
def test_defect_linkage_withheld_by_default(tmp_path):
    seed(tmp_path)
    linkage = defect_linkage(tmp_path)
    assert linkage["withheld"] is True
    assert linkage["tier"] == "modeled"
    assert linkage["assumptions"]


def test_defect_linkage_withheld_below_sample_floor(tmp_path):
    seed(tmp_path)
    record_resample_outcome(tmp_path, "a-alice-0", defect_found=True, reviewer="bob")
    linkage = defect_linkage(tmp_path, enable=True)
    assert linkage["withheld"] is True
    assert str(MIN_DEFECT_SAMPLE) in linkage["withheld_reason"]


def test_defect_linkage_emits_with_limits_once_sampled(tmp_path):
    for i in range(MIN_DEFECT_SAMPLE):
        record_review(tmp_path, review(f"a-{i}", reviewer="alice"))
        record_resample_outcome(
            tmp_path, f"a-{i}", defect_found=(i % 4 == 0), reviewer="bob"
        )
    linkage = defect_linkage(tmp_path, enable=True)
    assert linkage["withheld"] is False
    assert linkage["defect_rate_in_low_scrutiny_sample"] == 0.25
    assert "not attributable to any individual" in linkage["interpretation_limit"]
    assert any(
        "not evidence that low scrutiny caused" in a for a in linkage["assumptions"]
    )


# ---------------------------------------------------------------------------
# Disclosure boundary
# ---------------------------------------------------------------------------
def test_public_report_exports_no_identity_or_per_person_row(tmp_path):
    seed(tmp_path, reviewer="alice@example.com")
    seed(tmp_path, reviewer="bob@example.com", n=6)
    report = public_habituation_report(tmp_path)
    blob = json.dumps(report)
    assert "alice" not in blob and "bob" not in blob
    for row in load_reviews(tmp_path):
        assert row["reviewer_key"] not in blob, (
            "pseudonymous key still identifies a person"
        )
        assert row["review_id"] not in blob
    assert "calibrations" not in report, "no per-reviewer rows may be exported"


def test_public_report_carries_band_distribution_only(tmp_path):
    seed(tmp_path, reviewer="alice", agent_seconds=5.0, human_seconds=60.0)
    seed(tmp_path, reviewer="bob", agent_seconds=60.0, human_seconds=60.0)
    report = public_habituation_report(tmp_path)
    assert report["reviewers_by_drift_band"] == {"block": 1, "nominal": 1}
    assert report["reviewers_observed"] == 2


def test_public_report_on_empty_store(tmp_path):
    report = public_habituation_report(tmp_path)
    assert report["reviews_observed"] == 0
    assert report["median_scrutiny_drift"] is None
    assert report["defect_linkage"]["withheld"] is True


def test_public_report_export_round_trips(tmp_path):
    seed(tmp_path)
    out = export_public_habituation_report(tmp_path, tmp_path / "pub.json")
    assert (
        json.loads(out.read_text(encoding="utf-8"))["marker"]
        == "HABITUATION_PUBLIC_REPORT"
    )


def _baseline(root: Path) -> Path:
    output = root / ".factory" / "index-continuity" / "baseline.json"
    write_continuity_baseline(capture_continuity_baseline(root), root, output)
    return output


def test_baseline_is_explicit_local_and_never_stores_source_contents(tmp_path: Path):
    (tmp_path / "package.json").write_text('{"name":"demo-secret"}', encoding="utf-8")
    baseline = capture_continuity_baseline(tmp_path)
    output = tmp_path / ".factory" / "index-continuity" / "baseline.json"

    assert baseline["schema"] == INDEX_CONTINUITY_BASELINE_SCHEMA
    assert baseline["marker"] == INDEX_CONTINUITY_MARKER
    assert all(value is False for value in baseline["authority"].values())
    assert "demo-secret" not in json.dumps(baseline)
    assert (
        write_continuity_baseline(baseline, tmp_path, output)
        == ".factory/index-continuity/baseline.json"
    )
    with pytest.raises(IndexContinuityError, match="workspace root"):
        write_continuity_baseline(baseline, tmp_path, tmp_path.parent / "outside.json")


def test_identical_baseline_is_stable_and_does_not_fabricate_a_duration(tmp_path: Path):
    (tmp_path / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
    result = compare_continuity(tmp_path, _baseline(tmp_path))

    assert result["review_scope"] == "stable"
    assert result["changes"] == []
    assert "no reindexing duration" in json.dumps(result).lower()
    assert "INDEX_CONTINUITY_NO_IDE_MUTATION" in result["markers"]


def test_changed_manifest_requires_broad_reanalysis_with_exact_path(tmp_path: Path):
    manifest = tmp_path / "package.json"
    manifest.write_text('{"name":"demo","version":"1"}', encoding="utf-8")
    baseline = _baseline(tmp_path)
    manifest.write_text('{"name":"demo","version":"2"}', encoding="utf-8")

    result = compare_continuity(tmp_path, baseline)

    assert result["review_scope"] == "broad_reanalysis"
    file_change = next(
        item for item in result["changes"] if item["kind"] == "structural_files"
    )
    assert file_change["files"] == [{"path": "package.json", "change": "changed"}]


def test_managed_directory_drift_is_targeted_not_a_corruption_claim(tmp_path: Path):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    baseline = _baseline(tmp_path)
    generated = tmp_path / "build"
    generated.mkdir()
    (generated / "bundle.js").write_text("output", encoding="utf-8")

    result = compare_continuity(tmp_path, baseline)

    assert result["review_scope"] == "targeted_reanalysis"
    assert "corrupt" not in json.dumps(result).lower()


def test_tampered_or_invalid_baseline_fails_closed(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text(
        "[project]\nname='demo'\n", encoding="utf-8"
    )
    baseline = _baseline(tmp_path)
    payload = json.loads(baseline.read_text(encoding="utf-8"))
    payload["source_roots"] = ["unexpected"]
    baseline.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(IndexContinuityError, match="digest"):
        compare_continuity(tmp_path, baseline)


def test_cli_end_to_end_baseline_then_compare(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    manifest = tmp_path / "Cargo.toml"
    manifest.write_text("[package]\nname='demo'\n", encoding="utf-8")
    baseline = tmp_path / ".factory" / "index-continuity" / "baseline.json"

    assert (
        main(
            [
                "workspace",
                "continuity",
                "baseline",
                "--root",
                str(tmp_path),
                "--out",
                str(baseline),
                "--json",
            ]
        )
        == 0
    )
    captured = json.loads(capsys.readouterr().out)
    assert captured["baseline_path"] == ".factory/index-continuity/baseline.json"
    manifest.write_text("[package]\nname='changed'\n", encoding="utf-8")
    assert (
        main(
            [
                "workspace",
                "continuity",
                "compare",
                "--root",
                str(tmp_path),
                "--baseline",
                str(baseline),
                "--json",
            ]
        )
        == 0
    )
    compared = json.loads(capsys.readouterr().out)
    assert compared["review_scope"] == "broad_reanalysis"


MILESTONES = [
    {
        "id": "spec",
        "criteria": [
            {"id": "requirements", "statement": "Requirements are executable."}
        ],
    },
    {
        "id": "runtime",
        "criteria": [{"id": "smoke", "statement": "Runtime smoke passes."}],
    },
]

OBSERVER_MILESTONES = [
    {
        "id": "skill-repair",
        "criteria": [
            {"id": key, "statement": f"Run and bind {key}."}
            for key in (
                "forensic-replay",
                "holdout-regression",
                "false-positive-control",
                "specialty-ai-review",
            )
        ],
    }
]


def _observer_candidate(tmp_path: Path):
    evidence = tmp_path / "rejection.json"
    evidence.write_text('{"mutation":"survived"}\n', encoding="utf-8")
    candidate_sha = "a" * 64
    source_sha = "b" * 64
    packet = seal_forensic_rejection_packet(
        tmp_path,
        {
            "schema": "factory.forensic-rejection.v1",
            "candidate_sha256": candidate_sha,
            "source_sha256": source_sha,
            "failure_class": "mutation_survivor",
            "failure_id": "mutant-survived-01",
            "failed_mutation_seeds": [
                {
                    "id": "mutant-01",
                    "seed_sha256": "c" * 64,
                    "expected": "test failure",
                    "observed": "test pass",
                    "evidence_id": "mutation-run",
                }
            ],
            "policy_breaches": [],
            "counterfactual_profiles": [],
            "review_corrections": [],
            "validator_versions": [{"name": "factory", "version": "0.47.0"}],
            "evidence_bindings": [
                {
                    "id": "mutation-run",
                    "kind": "mutation-test",
                    "path": str(evidence),
                    "sha256": hashlib.sha256(evidence.read_bytes()).hexdigest(),
                }
            ],
            "unknowns": [],
        },
    )
    packet_path = tmp_path / "forensic.json"
    packet_path.write_text(json.dumps(packet), encoding="utf-8")
    task = init_learning_task(
        tmp_path, "observer", "owner", "Harden worker test skills", OBSERVER_MILESTONES
    )
    outcome = tmp_path / "outcome.json"
    outcome.write_text(
        json.dumps({"candidate_sha256": candidate_sha, "source_sha256": source_sha}),
        encoding="utf-8",
    )
    candidate = propose_instruction_candidate(
        Path(task["path"]),
        tmp_path,
        "skill-repair",
        "observer-agent",
        outcome,
        [
            {
                "dimension": "d6_output_processing",
                "instruction": "Assert the mutated state is rejected.",
            }
        ],
        forensic_packet_path=packet_path,
    )
    return task, candidate, packet_path, packet


def _observer_gate_evidence(
    tmp_path: Path,
    packet: dict,
    *,
    signed: bool = True,
    runner_role: str = "observer-gate-runner",
):
    trust_dir = tmp_path.parent / f"{tmp_path.name}-observer-trust"
    runner = generate_key_material(
        out_dir=trust_dir / "runner",
        keyid="audit-runner",
        identity="factory-audit:runner",
        issuer="https://audit.example",
    )
    reviewer = generate_key_material(
        out_dir=trust_dir / "reviewer",
        keyid="specialty-reviewer",
        identity="specialty-ai:cf-reviewer",
        issuer="https://review.example",
    )
    trust_root = trust_dir / "trust-root.json"
    trust_root.write_text(
        json.dumps(
            {
                "schema": "factory.trust.root.v1",
                "version": 1,
                "keys": [
                    {
                        "keyid": key["keyid"],
                        "algorithm": "ed25519",
                        "public_key": Path(key["public_key"])
                        .read_text(encoding="ascii")
                        .strip(),
                        "identity": key["identity"],
                        "issuer": key["issuer"],
                        "roles": [
                            runner_role if key is runner else "specialty-ai-reviewer"
                        ],
                    }
                    for key in (runner, reviewer)
                ],
            }
        ),
        encoding="utf-8",
    )
    results = []
    for gate in sorted(OBSERVER_GATES):
        is_review = gate == "specialty-ai-review"
        payload = {
            "schema": (
                "factory.specialty-ai-review.v1"
                if is_review
                else "factory.observer-replay.v1"
            ),
            "candidate_sha256": packet["candidate_sha256"],
            "forensic_packet_sha256": packet["packet_sha256"],
        }
        if is_review:
            payload.update(
                {
                    "reviewer_agent": "specialty-ai:cf-reviewer",
                    "verdict": "APPROVE",
                    "findings": [],
                }
            )
        else:
            payload.update({"check_id": gate, "result": "PASS"})
        key = reviewer if is_review else runner
        evidence = payload
        if signed:
            evidence = sign_payload(
                payload,
                payload_type=OBSERVER_GATE_PAYLOAD_TYPE,
                private_key_path=Path(key["private_key"]),
                keyid=key["keyid"],
                identity=key["identity"],
                issuer=key["issuer"],
            )
        path = tmp_path / f"{gate}.json"
        path.write_text(json.dumps(evidence), encoding="utf-8")
        results.append({"id": gate, "passed": True, "evidence": [str(path)]})
    return results, trust_root


def _candidate_developer_memory(tmp_path: Path):
    task = init_learning_task(
        tmp_path, "checkout", "owner", "Ship verified checkout", MILESTONES
    )
    outcome = tmp_path / "outcome.json"
    outcome.write_text('{"requirements": "passed"}\n', encoding="utf-8")
    candidate = propose_instruction_candidate(
        Path(task["path"]),
        tmp_path,
        "spec",
        "worker-1",
        outcome,
        [
            {
                "dimension": "d6_output_processing",
                "instruction": "Run the strict requirement mutation gate before implementation.",
            }
        ],
    )
    evidence = tmp_path / "strict.json"
    evidence.write_text('{"valid": true}\n', encoding="utf-8")
    return task, candidate, evidence


def test_fresh_packet_excludes_prior_reasoning_and_worker_outputs(tmp_path: Path):
    task = init_learning_task(
        tmp_path, "checkout", "owner", "Ship verified checkout", MILESTONES
    )
    packet = build_fresh_worker_packet(Path(task["path"]), "spec", "worker-2")
    assert packet["context"] == {
        "fresh": True,
        "prior_reasoning": [],
        "prior_worker_outputs": [],
    }
    assert packet["instructions"] == []
    assert packet["authority"]["promote_instructions"] is False


def test_candidate_cannot_self_validate(tmp_path: Path):
    _task, candidate, evidence = _candidate_developer_memory(tmp_path)
    results = [{"id": "requirements", "passed": True, "evidence": [str(evidence)]}]
    with pytest.raises(LearningLoopError, match="VALIDATOR_IDENTITY_DISTINCT"):
        validate_instruction_candidate(
            Path(candidate["path"]), tmp_path, "worker-1", results
        )


def test_validation_requires_exact_complete_criteria(tmp_path: Path):
    _task, candidate, _evidence = _candidate_developer_memory(tmp_path)
    with pytest.raises(LearningLoopError, match="MILESTONE_VALIDATION_INCOMPLETE"):
        validate_instruction_candidate(
            Path(candidate["path"]), tmp_path, "validator", []
        )


def test_human_promotes_validated_candidate_to_aku_and_next_milestone(tmp_path: Path):
    task, candidate, evidence = _candidate_developer_memory(tmp_path)
    results = [{"id": "requirements", "passed": True, "evidence": [str(evidence)]}]
    validation = validate_instruction_candidate(
        Path(candidate["path"]), tmp_path, "validator", results
    )
    promotion = promote_instruction_candidate(Path(validation["path"]), "owner")
    assert promotion["aku"]["procedure"] == candidate["instructions"]
    assert promotion["aku"]["metadata"]["control_dimensions"] == [
        "d6_output_processing"
    ]
    assert promotion["aku"]["governance"]["autonomy"] == "supervised"
    assert "HUMAN_PROMOTION_BOUND" in promotion["markers"]

    refined_packet = build_fresh_worker_packet(Path(task["path"]), "spec", "worker-2")
    assert refined_packet["instructions"] == candidate["instructions"]
    assert (
        refined_packet["harness_adaptation"]["d6_output_processing"]
        == candidate["instructions"]
    )
    assert refined_packet["context"]["prior_worker_outputs"] == []

    packet = build_fresh_worker_packet(Path(task["path"]), "runtime", "worker-2")
    assert packet["milestone"]["id"] == "runtime"
    assert packet["context"]["prior_reasoning"] == []


def test_promotion_history_is_immutable_and_owner_can_restore_prior_version(
    tmp_path: Path, capsys
):
    task, candidate, evidence = _candidate_developer_memory(tmp_path)
    validation = validate_instruction_candidate(
        Path(candidate["path"]),
        tmp_path,
        "validator-1",
        [{"id": "requirements", "passed": True, "evidence": [str(evidence)]}],
    )
    first = promote_instruction_candidate(Path(validation["path"]), "owner")

    outcome2 = tmp_path / "outcome-v2.json"
    outcome2.write_text('{"requirements": "revised"}\n', encoding="utf-8")
    candidate2 = propose_instruction_candidate(
        Path(task["path"]),
        tmp_path,
        "spec",
        "worker-2",
        outcome2,
        [
            {
                "dimension": "d6_output_processing",
                "instruction": "Assert both accepted and rejected boundary cases.",
            }
        ],
    )
    evidence2 = tmp_path / "strict-v2.json"
    evidence2.write_text('{"valid": true, "boundaries": true}\n', encoding="utf-8")
    validation2 = validate_instruction_candidate(
        Path(candidate2["path"]),
        tmp_path,
        "validator-2",
        [{"id": "requirements", "passed": True, "evidence": [str(evidence2)]}],
    )
    second = promote_instruction_candidate(
        Path(validation2["path"]), "owner", force=True
    )
    history = (
        Path(second["path"]).parent
        / "history"
        / (f"spec-{first['promotion_sha256'][:16]}.json")
    )
    assert (
        json.loads(history.read_text(encoding="utf-8"))["promotion_sha256"]
        == first["promotion_sha256"]
    )

    with pytest.raises(LearningLoopError, match="OWNER_MISMATCH"):
        restore_instruction_promotion(
            Path(task["path"]), "different-owner", first["promotion_sha256"]
        )
    assert (
        main(
            [
                "learning",
                "promote",
                "--restore",
                first["promotion_sha256"],
                "--task",
                task["path"],
                "--owner",
                "owner",
                "--json",
            ]
        )
        == 0
    )
    restored = json.loads(capsys.readouterr().out)
    assert restored["restored"] is True
    assert restored["promotion_sha256"] == first["promotion_sha256"]
    active = json.loads(Path(restored["path"]).read_text(encoding="utf-8"))
    assert active["promotion_sha256"] == first["promotion_sha256"]
    assert restored["rollback"]["from_promotion_sha256"] == second["promotion_sha256"]
    assert restored["rollback"]["to_promotion_sha256"] == first["promotion_sha256"]
    assert (
        build_fresh_worker_packet(Path(task["path"]), "spec", "worker-after-rollback")[
            "instruction_version"
        ]
        == 1
    )


def test_rollback_rejects_unknown_promotion_hash(tmp_path: Path):
    task = init_learning_task(
        tmp_path, "checkout", "owner", "Ship verified checkout", MILESTONES
    )
    with pytest.raises(LearningLoopError, match="PROMOTION_HISTORY_NOT_FOUND"):
        restore_instruction_promotion(Path(task["path"]), "owner", "a" * 64)


def test_candidate_rejects_unclassified_harness_edit(tmp_path: Path):
    task = init_learning_task(
        tmp_path, "checkout", "owner", "Ship verified checkout", MILESTONES
    )
    outcome = tmp_path / "outcome.json"
    outcome.write_text("{}\n", encoding="utf-8")
    with pytest.raises(LearningLoopError, match="INSTRUCTION_CANDIDATE_INVALID"):
        propose_instruction_candidate(
            Path(task["path"]),
            tmp_path,
            "spec",
            "worker",
            outcome,
            [{"dimension": "prompt_magic", "instruction": "Try harder."}],
        )


def test_forensic_observer_binds_packet_replay_specialty_review_and_deferred_skill(
    tmp_path: Path,
):
    task, candidate, packet_path, packet = _observer_candidate(tmp_path)
    verified = validate_forensic_rejection_packet(tmp_path, packet_path)
    diagnosis = diagnose_forensic_rejection(verified)
    assert diagnosis["cause"] == "weak_oracle_or_assertion"
    assert diagnosis["confidence"] == "hypothesis_requires_replay"
    assert candidate["forensic_rejection"]["packet_sha256"] == packet["packet_sha256"]

    results, trust_root = _observer_gate_evidence(tmp_path, packet)

    validation = validate_instruction_candidate(
        Path(candidate["path"]),
        tmp_path,
        "specialty-ai:cf-reviewer",
        results,
        observer_trust_root=trust_root,
    )
    promotion = promote_instruction_candidate(Path(validation["path"]), "owner")
    packet = build_fresh_worker_packet(
        Path(task["path"]), "skill-repair", "worker-next"
    )
    assert (
        promotion["aku"]["metadata"]["provenance"]["forensic_packet_sha256"]
        == verified["packet_sha256"]
    )
    assert packet["instruction_version"] == 1
    assert packet["instructions"] == candidate["instructions"]


def test_forensic_observer_rejects_unsigned_gate_receipts(tmp_path: Path):
    _, candidate, _, packet = _observer_candidate(tmp_path)
    results, trust_root = _observer_gate_evidence(tmp_path, packet, signed=False)
    with pytest.raises(LearningLoopError, match="OBSERVER_SIGNATURE_INVALID"):
        validate_instruction_candidate(
            Path(candidate["path"]),
            tmp_path,
            "specialty-ai:cf-reviewer",
            results,
            observer_trust_root=trust_root,
        )


def test_forensic_observer_rejects_trusted_key_without_gate_role(tmp_path: Path):
    _, candidate, _, packet = _observer_candidate(tmp_path)
    results, trust_root = _observer_gate_evidence(
        tmp_path, packet, runner_role="worker"
    )
    with pytest.raises(LearningLoopError, match="OBSERVER_SIGNATURE_INVALID"):
        validate_instruction_candidate(
            Path(candidate["path"]),
            tmp_path,
            "specialty-ai:cf-reviewer",
            results,
            observer_trust_root=trust_root,
        )


def test_forensic_observer_requires_trust_root_outside_candidate_workspace(
    tmp_path: Path,
):
    _, candidate, _, packet = _observer_candidate(tmp_path)
    results, _ = _observer_gate_evidence(tmp_path, packet)
    in_workspace = tmp_path / "untrusted-root.json"
    in_workspace.write_text("{}", encoding="utf-8")
    with pytest.raises(LearningLoopError, match="OBSERVER_TRUST_ROOT_IN_WORKSPACE"):
        validate_instruction_candidate(
            Path(candidate["path"]),
            tmp_path,
            "specialty-ai:cf-reviewer",
            results,
            observer_trust_root=in_workspace,
        )


def test_forensic_observer_rejects_missing_gates_and_mismatched_outcome(tmp_path: Path):
    evidence = tmp_path / "evidence.json"
    evidence.write_text("{}\n", encoding="utf-8")
    packet = seal_forensic_rejection_packet(
        tmp_path,
        {
            "schema": "factory.forensic-rejection.v1",
            "candidate_sha256": "a" * 64,
            "source_sha256": "b" * 64,
            "failure_class": "policy_breach",
            "failure_id": "complexity",
            "failed_mutation_seeds": [],
            "policy_breaches": [
                {
                    "id": "breach",
                    "rule_id": "complexity-10",
                    "severity": "high",
                    "evidence_id": "audit",
                }
            ],
            "counterfactual_profiles": [],
            "review_corrections": [],
            "validator_versions": [{"name": "forge", "version": "1"}],
            "evidence_bindings": [
                {
                    "id": "audit",
                    "kind": "audit",
                    "path": str(evidence),
                    "sha256": hashlib.sha256(evidence.read_bytes()).hexdigest(),
                }
            ],
            "unknowns": [],
        },
    )
    packet_path = tmp_path / "packet.json"
    packet_path.write_text(json.dumps(packet), encoding="utf-8")
    task = init_learning_task(
        tmp_path, "observer", "owner", "Fix complexity", MILESTONES
    )
    outcome = tmp_path / "outcome.json"
    outcome.write_text(
        json.dumps({"candidate_sha256": "a" * 64, "source_sha256": "b" * 64}),
        encoding="utf-8",
    )
    with pytest.raises(LearningLoopError, match="OBSERVER_GATES_INCOMPLETE"):
        propose_instruction_candidate(
            Path(task["path"]),
            tmp_path,
            "spec",
            "observer",
            outcome,
            [{"dimension": "d4_orchestration", "instruction": "Split decisions."}],
            forensic_packet_path=packet_path,
        )


def test_asha_experiment_is_correctness_first_and_has_no_execution_authority(
    tmp_path: Path,
):
    task = init_learning_task(
        tmp_path, "checkout", "owner", "Ship verified checkout", MILESTONES
    )
    plan = plan_learning_experiment(
        Path(task["path"]),
        {
            "d1_context_assembly": ["compact", "retrieval"],
            "d4_orchestration": ["plan-execute", "plan-refine"],
        },
        variant="asha",
        max_resource=50,
        grace_period=5,
        reduction_factor=3,
    )
    assert plan["scheduler"]["asynchronous"] is True
    assert plan["objective"]["primary"] == {
        "metric": "correctness",
        "mode": "max",
        "required": True,
        "range": [0.0, 1.0],
    }
    assert plan["authority"] == {
        "execute": False,
        "read_credentials": False,
        "train": False,
        "promote": False,
    }


def test_experiment_rejects_unknown_dimensions_and_unbounded_budget(tmp_path: Path):
    task = init_learning_task(
        tmp_path, "checkout", "owner", "Ship verified checkout", MILESTONES
    )
    with pytest.raises(LearningLoopError, match="SEARCH_SPACE_INVALID"):
        plan_learning_experiment(Path(task["path"]), {"prompt_magic": [True]})
    with pytest.raises(LearningLoopError, match="SEARCH_BUDGET_INVALID"):
        plan_learning_experiment(
            Path(task["path"]),
            {"d1_context_assembly": ["compact"]},
            max_concurrent=1001,
        )


def test_milestone_order_is_fail_closed(tmp_path: Path):
    task = init_learning_task(
        tmp_path, "checkout", "owner", "Ship verified checkout", MILESTONES
    )
    with pytest.raises(LearningLoopError, match="MILESTONE_ORDER_BLOCKED"):
        build_fresh_worker_packet(Path(task["path"]), "runtime", "worker-2")


def test_promotion_rechecks_evidence_hashes(tmp_path: Path):
    _task, candidate, evidence = _candidate_developer_memory(tmp_path)
    validation = validate_instruction_candidate(
        Path(candidate["path"]),
        tmp_path,
        "validator",
        [{"id": "requirements", "passed": True, "evidence": [str(evidence)]}],
    )
    evidence.write_text('{"valid": false}\n', encoding="utf-8")
    with pytest.raises(LearningLoopError, match="HASH_INVALID"):
        promote_instruction_candidate(Path(validation["path"]), "owner")


def test_cli_runs_complete_learning_lane(tmp_path: Path, capsys):
    milestones = tmp_path / "milestones.json"
    milestones.write_text(json.dumps(MILESTONES), encoding="utf-8")
    assert (
        main(
            [
                "learning",
                "init",
                "checkout",
                "--root",
                str(tmp_path),
                "--owner",
                "owner",
                "--objective",
                "Ship verified checkout",
                "--milestones",
                str(milestones),
                "--json",
            ]
        )
        == 0
    )
    task = json.loads(capsys.readouterr().out)

    outcome = tmp_path / "outcome.json"
    outcome.write_text('{"requirements": "passed"}\n', encoding="utf-8")
    instructions = tmp_path / "instructions.json"
    instructions.write_text(
        json.dumps(
            [
                {
                    "dimension": "d6_output_processing",
                    "instruction": "Run strict validation.",
                }
            ]
        ),
        encoding="utf-8",
    )
    assert (
        main(
            [
                "learning",
                "propose",
                task["path"],
                "--root",
                str(tmp_path),
                "--milestone",
                "spec",
                "--worker",
                "worker",
                "--outcome",
                str(outcome),
                "--instructions",
                str(instructions),
                "--json",
            ]
        )
        == 0
    )
    candidate = json.loads(capsys.readouterr().out)

    evidence = tmp_path / "evidence.json"
    evidence.write_text('{"passed": true}\n', encoding="utf-8")
    results = tmp_path / "results.json"
    results.write_text(
        json.dumps(
            [{"id": "requirements", "passed": True, "evidence": [str(evidence)]}]
        ),
        encoding="utf-8",
    )
    assert (
        main(
            [
                "learning",
                "validate",
                candidate["path"],
                "--root",
                str(tmp_path),
                "--validator",
                "validator",
                "--results",
                str(results),
                "--json",
            ]
        )
        == 0
    )
    validation = json.loads(capsys.readouterr().out)
    assert (
        main(["learning", "promote", validation["path"], "--owner", "owner", "--json"])
        == 0
    )
    promotion = json.loads(capsys.readouterr().out)
    assert promotion["aku"]["procedure"] == ["Run strict validation."]


# Consolidated tests from tests/test_evidence_supply_line.py


def setup(root, promote=True, name="one", summary=None, evidence_name="proof.json"):
    evidence = root / evidence_name
    evidence.write_text('{"observed":"failed-repair"}')
    store = ContinuityStore(root / ".factory/continuity.sqlite3")
    payload = _record()
    if summary is not None:
        payload["summary"] = summary
    payload["evidence_refs"] = [
        "sha256:"
        + hashlib.sha256(evidence.read_bytes()).hexdigest()
        + ":"
        + evidence_name
    ]
    store.record(
        _principal("writer", ("writer",)), payload, idempotency_key=name, record_id=name
    )
    if promote:
        store.promote(
            _principal("reviewer", ("promoter",)),
            "tenant-a",
            name,
            reason="reviewed evidence",
        )
    return store


def recall(root, scope=SCOPE):
    return recall_engineering_memory(
        root, _principal("reader", ("reader",)), "tenant-a", PURPOSE, scope
    )


def test_admits_promoted_bound_metadata_and_deterministic_influence(tmp_path):
    setup(tmp_path)
    first = recall(tmp_path)
    assert len(first["records"]) == 1
    assert first == recall(tmp_path)
    assert first["authority"] == "none"
    assert first["records"][0]["usage"] == "untrusted_reference_not_instruction"
    assert recall(tmp_path, "other")["records"] == []


@pytest.mark.parametrize("mutation", ["changed", "missing", "draft", "row"])
def test_invalid_memory_cannot_influence(tmp_path, mutation):
    store = setup(tmp_path, promote=mutation != "draft")
    if mutation == "changed":
        (tmp_path / "proof.json").write_text("changed")
    if mutation == "missing":
        (tmp_path / "proof.json").unlink()
    if mutation == "row":
        with sqlite3.connect(store.path) as db:
            db.execute("UPDATE continuity_records SET summary='forged instruction'")
    result = recall(tmp_path)
    assert not result["records"] and len(result["excluded"]) == 1
    assert "summary" not in result["excluded"][0]


@pytest.mark.parametrize("status", ["revoked", "contradicted", "superseded"])
def test_withdrawal_is_audited_and_excluded(tmp_path, status):
    store = setup(tmp_path)
    replacement = None
    if status == "superseded":
        setup(tmp_path, name="two")
        replacement = "two"
    store.withdraw(
        _principal("reviewer", ("promoter",)),
        "tenant-a",
        "one",
        status=status,
        reason="new evidence",
        replacement_id=replacement,
    )
    assert all(item["record_id"] != "one" for item in recall(tmp_path)["records"])
    assert store.verify_audit(
        _principal("reader", ("reader",)), "tenant-a", purpose_ref=PURPOSE
    )["valid"]
    # A row-only restoration must not override a withdrawal event.
    with sqlite3.connect(store.path) as db:
        db.execute(
            "UPDATE continuity_records SET status='verified' WHERE record_id='one'"
        )
    assert all(item["record_id"] != "one" for item in recall(tmp_path)["records"])


def test_self_withdrawal_and_invalid_replacement_rejected(tmp_path):
    store = setup(tmp_path)
    with pytest.raises(ContinuityError, match="creator"):
        store.withdraw(
            _principal("writer", ("promoter",)),
            "tenant-a",
            "one",
            status="revoked",
            reason="hide",
        )
    with pytest.raises(ContinuityError):
        store.withdraw(
            _principal("reviewer", ("promoter",)),
            "tenant-a",
            "one",
            status="superseded",
            reason="new",
            replacement_id="one",
        )
    assert len(recall(tmp_path)["records"]) == 1


def test_tenant_and_audit_fail_closed(tmp_path):
    store = setup(tmp_path)
    with pytest.raises(ContinuityError):
        recall_engineering_memory(
            tmp_path, _principal("reader", ("reader",)), "other", PURPOSE, SCOPE
        )
    with sqlite3.connect(store.path) as db:
        db.execute("UPDATE continuity_audit_events SET event_hash='bad'")
    with pytest.raises(ContinuityError, match="chain changed"):
        recall(tmp_path)


def test_cli_recall(tmp_path, capsys):
    setup(tmp_path)
    assert (
        main(
            [
                "evidence-memory",
                "--root",
                str(tmp_path),
                "--tenant",
                "tenant-a",
                "--subject",
                "reader",
                "--purpose",
                PURPOSE,
                "--scope",
                SCOPE,
            ]
        )
        == 0
    )
    assert len(json.loads(capsys.readouterr().out)["records"]) == 1


def test_expiry_blocks_influence(tmp_path, monkeypatch):
    setup(tmp_path)
    monkeypatch.setattr(
        "factoryline.engineering_memory._is_expired", lambda value: True
    )
    result = recall(tmp_path)
    assert result["records"] == [] and result["influence_edges"] == []


def test_failed_audit_write_rolls_back_withdrawal(tmp_path, monkeypatch):
    store = setup(tmp_path)

    def fail(*args, **kwargs):
        raise RuntimeError("simulated audit failure")

    monkeypatch.setattr(store, "_audit", fail)
    with pytest.raises(RuntimeError):
        store.withdraw(
            _principal("reviewer", ("promoter",)),
            "tenant-a",
            "one",
            status="revoked",
            reason="review",
        )
    assert len(recall(tmp_path)["records"]) == 1


def test_recall_does_not_write_database(tmp_path):
    store = setup(tmp_path)
    before = store.path.read_bytes()
    recall(tmp_path)
    assert store.path.read_bytes() == before


def test_malformed_audit_payload_has_typed_fail_closed_error(tmp_path):
    store = setup(tmp_path)
    with sqlite3.connect(store.path) as db:
        db.execute("UPDATE continuity_audit_events SET payload_json='{'")
    with pytest.raises(ContinuityError) as exc:
        recall(tmp_path)
    assert exc.value.code == "E_MEMORY_AUDIT"


def query_recall(root, queries, limit=None):
    return recall_engineering_memory(
        root,
        _principal("reader", ("reader",)),
        "tenant-a",
        PURPOSE,
        SCOPE,
        queries=queries,
        limit=limit,
    )


def test_query_recall_reserves_each_topic_without_writing_or_new_authority(tmp_path):
    for name, text in (
        ("a", "Tenant cache authorization isolation"),
        ("b", "Tenant cache authorization isolation tenant cache"),
        ("c", "Database migration rollback rehearsal"),
        ("d", "User interface contrast"),
    ):
        store = setup(tmp_path, name=name, summary=text)
    before = store.path.read_bytes()
    result = query_recall(tmp_path, ["tenant cache", "migration rollback"], 2)
    assert {row["record_id"] for row in result["records"]} == {"b", "c"}
    trace = result["retrieval"]
    assert trace["status"] == "MATCHED_CONTEXT"
    assert trace["matched"] == 3 and trace["admissible"] == 4
    assert all(
        hop["selected_record_ids"] and hop["gap"] is None for hop in trace["queries"]
    )
    assert result == query_recall(tmp_path, ["tenant cache", "migration rollback"], 2)
    assert trace["authority"] == result["authority"] == "none"
    assert "tenant cache" not in json.dumps(trace)
    assert store.path.read_bytes() == before
    assert {edge["target"] for edge in result["influence_edges"]} == {
        row["record_sha256"] for row in result["records"]
    }


def test_query_recall_reports_budget_and_absence_separately(tmp_path):
    setup(tmp_path, name="a", summary="tenant authorization")
    setup(tmp_path, name="b", summary="migration rollback")
    result = query_recall(tmp_path, ["tenant", "migration", "quasar"], 1)
    trace = result["retrieval"]
    assert trace["status"] == "PARTIAL_CONTEXT"
    assert [hop["gap"] for hop in trace["queries"]] == [
        None,
        "budget_exhausted",
        "no_admissible_lexical_match",
    ]
    assert [row["record_id"] for row in result["records"]] == ["a"]


@pytest.mark.parametrize(
    "status", ["superseded", "contradicted", "revoked", "draft", "changed"]
)
def test_ranking_cannot_rescue_invalid_evidence(tmp_path, status):
    store = setup(
        tmp_path,
        name="bad",
        summary="migration migration migration",
        promote=status != "draft",
        evidence_name="bad-proof.json",
    )
    setup(tmp_path, name="good", summary="migration", evidence_name="good-proof.json")
    if status in {"superseded", "contradicted", "revoked"}:
        store.withdraw(
            _principal("reviewer", ("promoter",)),
            "tenant-a",
            "bad",
            status=status,
            reason="independent correction",
            replacement_id="good" if status == "superseded" else None,
        )
    if status == "changed":
        (tmp_path / "bad-proof.json").write_text("changed")
    result = query_recall(tmp_path, ["migration"])
    assert all(row["record_id"] != "bad" for row in result["records"])
    assert [row["record_id"] for row in result["records"]] == ["good"]
    assert "migration migration" not in json.dumps(result)
    assert all("summary" not in row for row in result["excluded"])


def test_each_topic_uses_next_unselected_candidate_in_same_round(monkeypatch):
    from factoryline import engineering_memory as memory

    monkeypatch.setattr(
        memory, "_recall_rankings", lambda records, queries: [["a", "b"], ["a", "c"]]
    )
    records = [{"record_id": key} for key in "abc"]
    result, trace = memory._balanced_recall(records, (["first", "second"], 2))
    assert [row["record_id"] for row in result] == ["a", "c"]
    assert trace["queries"][1]["selected_record_ids"] == ["a", "c"]


@pytest.mark.parametrize(
    "queries,limit",
    [
        ([], None),
        ([""], None),
        (["!!!"], None),
        (["a\nb"], None),
        (["a"] * 9, None),
        (["a" * 513], None),
        ([True], None),
        (["tenant"], True),
        (["tenant"], 0),
        (["tenant"], 21),
        (None, 1),
    ],
)
def test_query_bounds_reject_before_database_io(tmp_path, queries, limit):
    with pytest.raises(ValueError):
        query_recall(tmp_path, queries, limit)


def test_ascii_del_is_rejected_before_database_io(tmp_path):
    with pytest.raises(ValueError):
        query_recall(tmp_path, ["tenant\x7f"])


@pytest.mark.parametrize("mutation", ["evidence", "withdrawal", "scope", "ledger"])
def test_consecutive_batch_requests_never_reuse_admission(tmp_path, mutation):
    store = setup(tmp_path, summary="tenant rollback")
    assert [
        row["record_id"]
        for row in query_recall(tmp_path, ["tenant", "rollback"])["records"]
    ] == ["one"]
    if mutation == "evidence":
        (tmp_path / "proof.json").write_text("changed")
    elif mutation == "withdrawal":
        store.withdraw(
            _principal("reviewer", ("promoter",)),
            "tenant-a",
            "one",
            status="revoked",
            reason="fresh correction",
        )
    elif mutation == "scope":
        with sqlite3.connect(store.path) as db:
            db.execute("UPDATE continuity_records SET scope_ref='other'")
    else:
        with sqlite3.connect(store.path) as db:
            db.execute("UPDATE continuity_audit_events SET event_hash='corrupted'")
    if mutation == "ledger":
        with pytest.raises(ContinuityError):
            query_recall(tmp_path, ["tenant", "rollback"])
    else:
        result = query_recall(tmp_path, ["tenant", "rollback"])
        assert result["records"] == [] and result["influence_edges"] == []
        assert result["retrieval"]["status"] == "PARTIAL_CONTEXT"


def test_cli_query_recall_and_handoff_cannot_be_silently_narrowed(tmp_path, capsys):
    setup(tmp_path, summary="migration rollback")
    args = [
        "evidence-memory",
        "--root",
        str(tmp_path),
        "--tenant",
        "tenant-a",
        "--subject",
        "reader",
        "--purpose",
        PURPOSE,
        "--scope",
        SCOPE,
    ]
    assert (
        main([*args, "--query", "migration", "--query", "quasar", "--limit", "1"]) == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["retrieval"]["status"] == "PARTIAL_CONTEXT"
    assert len(result["records"]) == 1
    assert main([*args, "--query", "migration", "--sender", "forgeline"]) == 1
    assert json.loads(capsys.readouterr().out)["authority"] == "none"


def test_batch_recall_fixed_complete_trace_and_single_shared_call(monkeypatch):
    from factoryline import audit_rule_search as search, engineering_memory as memory

    calls = []
    original = search._bm25_scores_batch

    def observed(rules, queries, *, fielded):
        calls.append((len(rules), list(queries), fielded))
        return original(rules, queries, fielded=fielded)

    monkeypatch.setattr(search, "_bm25_scores_batch", observed)
    rows = [
        {
            "record_id": "a",
            "summary": "tenant cache",
            "evidence": [{"path": "one.json"}],
        },
        {"record_id": "b", "summary": "rollback", "evidence": [{"path": "two.json"}]},
    ]
    selected, trace = memory._balanced_recall(
        rows, (["tenant", "rollback", "quasar"], 2)
    )
    assert selected == rows
    assert calls == [(2, ["tenant", "rollback", "quasar"], True)]
    assert trace == {
        "schema": "factory.evidence-recall-selection.v1",
        "method": "trust-first-bm25f-round-robin",
        "limit": 2,
        "admissible": 2,
        "matched": 2,
        "authority": "none",
        "status": "PARTIAL_CONTEXT",
        "claim_boundary": "Lexical context matches, not semantic completeness, defect recall or proof authority.",
        "queries": [
            {
                "query_sha256": "da048eda4e78177117649659a8517977d116dfc0f72643eea55f87a528990b4d",
                "matched": 1,
                "selected_record_ids": ["a"],
                "gap": None,
            },
            {
                "query_sha256": "3770b198a03f18cbf37a3bfd4eba2fbbab9ea2eb9795b207678b45c957a6ce18",
                "matched": 1,
                "selected_record_ids": ["b"],
                "gap": None,
            },
            {
                "query_sha256": "b02c69f5565815b842073bb3e0266e00c1b2702169942cb0c7fa97804c34cdf2",
                "matched": 0,
                "selected_record_ids": [],
                "gap": "no_admissible_lexical_match",
            },
        ],
        "selection_sha256": "8dfe1920d7e6a5431b09dad3c9e2447950157a97096de684a002c5a2ea561079",
    }


def _metadata(key, summary, path):
    return {"record_id": key, "summary": summary, "evidence": [{"path": path}]}


def test_question_words_alone_do_not_hide_a_missing_topic():
    from factoryline import engineering_memory as memory

    rows = [
        _metadata("r1", "The retry budget for the payment worker", "src/retry.py"),
        _metadata("r2", "How the release gate blocks unsigned wheels", "gate.py"),
    ]
    selected, trace = memory._balanced_recall(
        rows, (["payment retry", "how is the cache invalidated"], 2)
    )
    assert [row["record_id"] for row in selected] == ["r1"]
    assert [hop["gap"] for hop in trace["queries"]] == [
        None,
        "no_admissible_lexical_match",
    ]
    assert trace["status"] == "PARTIAL_CONTEXT"
    natural, _ = memory._balanced_recall(rows, (["how does the payment retry work"], 2))
    assert [row["record_id"] for row in natural] == ["r1"]


def test_records_citing_new_evidence_precede_same_evidence_duplicates():
    from factoryline import engineering_memory as memory

    rows = [
        _metadata(f"d{i}", "tenant cache invalidation keys cleared", "cache.py")
        for i in range(3)
    ] + [_metadata("x1", "CDN cache invalidation is asynchronous", "cdn.py")]
    selected, _ = memory._balanced_recall(rows, (["cache invalidation"], 2))
    assert [row["record_id"] for row in selected] == ["d0", "x1"]
    padded, _ = memory._balanced_recall(rows, (["cache invalidation"], 4))
    assert len(padded) == 4


# Consolidated tests from tests/test_evidence_supply_line.py


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _evaluation(root: Path) -> Path:
    plan = _plan(root)
    request = _proofsearch_request(
        root,
        plan,
        [
            _candidate(root, "repair-a", risk=4, lines=9),
            _candidate(root, "repair-b", risk=5, lines=10),
            _candidate(root, "repair-c", risk=6, lines=11),
        ],
    )
    output = root / ".factory" / "proofsearch" / "comparison.evaluation.json"
    evaluate_proofsearch(root, request, output)
    return output


def _request(
    root: Path, evaluation: Path, experiments: list[dict], maximum: int = 8
) -> Path:
    value = {
        "schema": "factory.evidence-frontier-request.v1",
        "evaluation": {
            "path": evaluation.relative_to(root).as_posix(),
            "sha256": _sha(evaluation),
        },
        "max_experiments": maximum,
        "experiments": experiments,
    }
    path = root / "frontier.request.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _experiment(
    identifier: str,
    predictions: dict[str, str],
    *,
    elapsed: int | None = None,
    root: Path | None = None,
) -> dict:
    measurement = None
    if elapsed is not None:
        assert root is not None
        receipt = root / f"{identifier}.measurement.json"
        receipt.write_text(
            json.dumps({"historical": True, "elapsed_ms": elapsed}), encoding="utf-8"
        )
        measurement = {
            "elapsed_ms": elapsed,
            "receipt": {
                "path": receipt.relative_to(root).as_posix(),
                "sha256": _sha(receipt),
            },
        }
    return {
        "experiment_id": identifier,
        "kind": "test",
        "description": f"Run {identifier} only.",
        "predictions": predictions,
        "measurement": measurement,
    }


def test_frontier_selects_largest_separation_then_measured_elapsed_and_seals_output(
    tmp_path: Path,
):
    evaluation = _evaluation(tmp_path)
    request = _request(
        tmp_path,
        evaluation,
        [
            _experiment(
                "b-slower",
                {"repair-a": "pass", "repair-b": "fail", "repair-c": "fail"},
                elapsed=90,
                root=tmp_path,
            ),
            _experiment(
                "a-faster",
                {"repair-a": "pass", "repair-b": "fail", "repair-c": "fail"},
                elapsed=40,
                root=tmp_path,
            ),
            _experiment(
                "low-value",
                {"repair-a": "pass", "repair-b": "pass", "repair-c": "fail"},
                root=tmp_path,
            ),
        ],
    )
    output = tmp_path / ".factory" / "proofsearch" / "comparison.frontier.json"

    result = plan_evidence_frontier(tmp_path, request, output)

    assert result["marker"] == "EVIDENCE_FRONTIER_NEXT_EXPERIMENT_SELECTED"
    assert result["next_experiment"] == "a-faster"
    assert [item["experiment_id"] for item in result["experiments"]] == [
        "a-faster",
        "b-slower",
        "low-value",
    ]
    assert result["experiments"][0]["separation_count"] == 2
    assert result["savings"] == {
        "elapsed_ms": None,
        "tokens": None,
        "cost_usd": None,
        "productivity": None,
        "evidence": "unavailable",
    }
    assert all(value is False for value in result["authority"].values())
    assert verify_evidence_frontier(tmp_path, output)["valid"] is True


def test_frontier_halts_when_no_experiment_discriminates(tmp_path: Path):
    evaluation = _evaluation(tmp_path)
    request = _request(
        tmp_path,
        evaluation,
        [
            _experiment(
                "same",
                {"repair-a": "pass", "repair-b": "pass", "repair-c": "unknown"},
                root=tmp_path,
            ),
        ],
    )

    result = plan_evidence_frontier(tmp_path, request, tmp_path / "frontier.json")

    assert result["marker"] == "EVIDENCE_FRONTIER_NO_DISCRIMINATING_EXPERIMENT"
    assert result["next_experiment"] is None
    assert result["decision"] == "no_discriminating_experiment"


def test_frontier_rejects_prediction_drift_and_evaluation_tampering(tmp_path: Path):
    evaluation = _evaluation(tmp_path)
    bad = _request(
        tmp_path,
        evaluation,
        [
            _experiment(
                "incomplete", {"repair-a": "pass", "repair-b": "fail"}, root=tmp_path
            ),
        ],
    )
    with pytest.raises(EvidenceFrontierError) as prediction_error:
        plan_evidence_frontier(tmp_path, bad, tmp_path / "frontier.json")
    assert prediction_error.value.code == "EVIDENCE_FRONTIER_PREDICTION_INVALID"

    good = _request(
        tmp_path,
        evaluation,
        [
            _experiment(
                "targeted",
                {"repair-a": "pass", "repair-b": "fail", "repair-c": "fail"},
                root=tmp_path,
            ),
        ],
    )
    evaluation.write_text("{}", encoding="utf-8")
    with pytest.raises(EvidenceFrontierError) as tamper_error:
        plan_evidence_frontier(tmp_path, good, tmp_path / "frontier.json")
    assert tamper_error.value.code == "EVIDENCE_FRONTIER_EVIDENCE_HASH_MISMATCH"


def test_frontier_verification_detects_changed_bound_evaluation(tmp_path: Path):
    evaluation = _evaluation(tmp_path)
    request = _request(
        tmp_path,
        evaluation,
        [
            _experiment(
                "targeted",
                {"repair-a": "pass", "repair-b": "fail", "repair-c": "fail"},
                root=tmp_path,
            ),
        ],
    )
    output = tmp_path / "frontier.json"
    plan_evidence_frontier(tmp_path, request, output)
    evaluation.write_text(
        evaluation.read_text(encoding="utf-8") + " ", encoding="utf-8"
    )

    result = verify_evidence_frontier(tmp_path, output)

    assert result["valid"] is False
    assert result["marker"] == "EVIDENCE_FRONTIER_INVALID"
    assert any(
        "EVIDENCE_FRONTIER_EVIDENCE_HASH_MISMATCH" in item for item in result["errors"]
    )


def test_frontier_cli_plans_and_verifies_without_execution(tmp_path: Path, capsys):
    evaluation = _evaluation(tmp_path)
    request = _request(
        tmp_path,
        evaluation,
        [
            _experiment(
                "targeted",
                {"repair-a": "pass", "repair-b": "fail", "repair-c": "fail"},
                root=tmp_path,
            ),
        ],
    )
    frontier = tmp_path / ".factory" / "proofsearch" / "comparison.frontier.json"

    assert (
        main(
            [
                "proofsearch",
                "frontier",
                "plan",
                str(request),
                "--root",
                str(tmp_path),
                "--out",
                str(frontier),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["next_experiment"] == "targeted"
    assert (
        main(
            [
                "proofsearch",
                "frontier",
                "verify",
                str(frontier),
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["marker"] == "EVIDENCE_FRONTIER_VERIFIED"


def test_frontier_shared_writer_preserves_atomic_replace_failure_cleanup(
    tmp_path, monkeypatch
):
    import ast
    import inspect
    import os
    import factoryline.evidence_frontier as frontier
    import factoryline.proofsearch as search

    assert frontier._write is search._write
    owners = [
        module
        for module in (frontier, search)
        for n in ast.parse(inspect.getsource(module)).body
        if isinstance(n, ast.FunctionDef) and n.name == "_write"
    ]
    assert owners == [frontier]
    target = tmp_path / "nested" / "receipt.json"
    frontier._write({"z": "é", "a": 1}, target)
    before = target.read_bytes()
    assert before == '{\n  "a": 1,\n  "z": "é"\n}\n'.replace("\n", os.linesep).encode(
        "utf-8"
    )

    def refused_replace(self, destination):
        raise OSError("controlled replacement failure")

    monkeypatch.setattr(Path, "replace", refused_replace)
    with pytest.raises(OSError, match="controlled replacement failure"):
        frontier._write({"new": True}, target)
    assert target.read_bytes() == before
    assert list(target.parent.glob(".*.tmp")) == []


def test_frontier_ranks_only_the_bytes_verified(tmp_path, monkeypatch):
    from factoryline import evidence_frontier as frontier

    path = _evaluation(tmp_path)
    ref = {"path": path.relative_to(tmp_path).as_posix(), "sha256": _sha(path)}
    original = frontier.read_bounded
    reads = 0

    def replace_after_read(handle, limit):
        nonlocal reads
        data = original(handle, limit)
        if Path(handle.name) == path.resolve():
            reads += 1
            path.write_bytes(b"{}")
        return data

    monkeypatch.setattr(frontier, "read_bounded", replace_after_read)
    value, binding, eligible = frontier._evaluation(tmp_path.resolve(), ref)
    assert reads == 1
    assert value["schema"] == frontier.EVALUATION_SCHEMA
    assert binding == ref
    assert eligible == ["repair-a", "repair-b", "repair-c"]
    with pytest.raises(EvidenceFrontierError) as exc:
        frontier._evaluation(tmp_path.resolve(), ref)
    assert exc.value.code == "EVIDENCE_FRONTIER_EVIDENCE_HASH_MISMATCH"


def test_proof_reads_bound_oversized_files_and_keep_error_contract(tmp_path):
    from factoryline import proofsearch, evidence_frontier

    path = tmp_path / "large.json"
    size = proofsearch.MAX_SOURCE_BYTES
    path.write_bytes(b"{}" + b" " * (size - 2))
    assert proofsearch._load(path) == evidence_frontier._load(path) == {}
    with path.open("ab") as handle:
        handle.write(b" ")
    for module, err, code in [
        (proofsearch, proofsearch.ProofSearchError, "PROOFSEARCH"),
        (evidence_frontier, EvidenceFrontierError, "EVIDENCE_FRONTIER"),
    ]:
        with pytest.raises(err) as exc:
            module._load(path)
        assert exc.value.code == code + "_SOURCE_UNREADABLE"


def _intake_first_proof(root: Path, rows: int = 1, name: str = "run-1") -> Path:
    from factoryline import canonical_or_bytes_sha

    core = {
        "schema": "factory.first-proof.v1",
        "demo": False,
        "tried": [
            {
                "test": "tests/test_cart.py::test_total",
                "function": "total",
                "mutation": {"line": index},
                "outcome": "hollow",
            }
            for index in range(rows)
        ],
        "proof_receipt_sha256": "d" * 64,
    }
    path = root / ".factory" / "adoption" / "first-proof" / name / "activation.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({**core, "receipt_sha256": canonical_or_bytes_sha(core)})
    )
    return path


def _intake_repair(root: Path, name: str, *, valid: bool = True) -> Path:
    from factoryline import canonical_or_bytes_sha

    core = {
        "schema": "factory.repair-loop-receipt.v1",
        "id": name,
        "issue": {"failure_code": "E_CHECKOUT_TOTAL"},
        "consequences": [{"severity": "high"}, {"severity": "low"}],
        "repair": {"candidate": {"sha256": "e" * 64}},
        "reproduction": {"sha256": "f" * 64},
    }
    path = root / ".factory" / "repair-loops" / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {**core, "receipt_sha256": canonical_or_bytes_sha(core)} if valid else {}
    path.write_text(json.dumps(body))
    return path


def test_observer_intake_binds_from_root_and_seals_a_separate_packet(
    tmp_path: Path, monkeypatch
):
    from factoryline.learning_loop import observer_intake, validate_observer_intake

    root = tmp_path / "workspace"
    _intake_first_proof(root)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    result = observer_intake(root)

    assert len(result["drafted"]) == 1 and result["invalid"] == []
    envelope_rel = f".factory/learning/intake/{result['drafted'][0]}"
    envelope = validate_observer_intake(root, Path(envelope_rel))
    packet = validate_forensic_rejection_packet(root, Path(envelope["packet"]["path"]))
    assert packet["packet_sha256"] == envelope["packet"]["sha256"]
    assert packet["failure_class"] == "mutation_survivor"


def test_observer_intake_rejects_changed_source_bytes(tmp_path: Path):
    from factoryline.learning_loop import observer_intake, validate_observer_intake

    source = _intake_first_proof(tmp_path)
    drafted = observer_intake(tmp_path)["drafted"][0]
    source.write_text(source.read_text() + " ")
    with pytest.raises(LearningLoopError) as caught:
        validate_observer_intake(tmp_path, Path(".factory/learning/intake", drafted))
    assert caught.value.code == "HASH_INVALID"


def test_observer_commands_parse_with_the_real_cli(tmp_path: Path):
    import shlex

    from factoryline.cli import _build_parser
    from factoryline.learning_loop import observer_commands

    commands = observer_commands(".factory/learning/intake/packets/p.json", "v.json")
    propose = _build_parser().parse_args(shlex.split(commands["propose"])[1:])
    promote = _build_parser().parse_args(shlex.split(commands["promote"])[1:])

    assert (propose.learning_cmd, propose.forensic_packet) == (
        "propose",
        ".factory/learning/intake/packets/p.json",
    )
    assert propose.milestone and propose.worker and propose.outcome
    assert propose.instructions
    assert (promote.learning_cmd, promote.validation) == ("promote", "v.json")


def test_observer_intake_is_fair_and_resumable(tmp_path: Path):
    from factoryline.learning_loop import observer_intake

    for index in range(200):
        _intake_repair(tmp_path, f"loop-{index:03d}", valid=index % 2 == 0)
    _intake_first_proof(tmp_path)

    first = observer_intake(tmp_path, budget=50)

    assert any(name.startswith("first-proof-") for name in first["drafted"])
    assert first["deferred"] == 151 and first["cursor"]
    processed = first["processed"]
    for _ in range(4):
        step = observer_intake(tmp_path, budget=50)
        processed += step["processed"]
        assert len(step["invalid"]) >= len(first["invalid"])
    assert processed == 201
    final = observer_intake(tmp_path, budget=50)
    assert (final["deferred"], final["unchanged"], final["drafted"]) == (0, 201, [])
    assert len(final["invalid"]) == 100


def test_observer_intake_batches_and_accounts_for_every_hollow_seed(tmp_path: Path):
    from factoryline.learning_loop import MAX_CRITERIA, observer_intake

    _intake_first_proof(tmp_path, rows=MAX_CRITERIA + 1)

    result = observer_intake(tmp_path)

    assert len(result["drafted"]) == 2 and result["seeds"] == MAX_CRITERIA + 1
    packets = sorted((tmp_path / ".factory/learning/intake/packets").glob("*.json"))
    sizes = [len(json.loads(p.read_text())["failed_mutation_seeds"]) for p in packets]
    assert sorted(sizes) == [1, MAX_CRITERIA]


def test_observer_survives_malformed_and_tampered_files(tmp_path: Path):
    from factoryline.learning_loop import observer_intake, observer_status

    _intake_repair(tmp_path, "good")
    (tmp_path / ".factory/repair-loops/null.json").write_text("null")
    (tmp_path / ".factory/repair-loops/list.json").write_text("[]")
    result = observer_intake(tmp_path)
    assert len(result["drafted"]) == 1
    assert {row["source"].rsplit("/", 1)[-1] for row in result["invalid"]} == {
        "null.json",
        "list.json",
    }
    intake = tmp_path / ".factory/learning/intake"
    (intake / "bad-0000-0.json").write_text("[]")
    tampered = json.loads((intake / result["drafted"][0]).read_text())
    (intake / "tampered-0000-0.json").write_text(
        json.dumps({**tampered, "failure_class": "policy_breach"})
    )

    status = observer_status(tmp_path)

    assert status["new_drafts"] == 1 and status["rejected"] >= 1
    assert status["next"]["id"] == "observer_review"


def test_observer_status_snapshot_follows_add_replace_and_delete(tmp_path: Path):
    from factoryline.learning_loop import observer_intake, observer_status

    assert observer_status(tmp_path)["drafts"] == 0
    _intake_repair(tmp_path, "one")
    drafted = observer_intake(tmp_path)["drafted"]
    assert observer_status(tmp_path)["drafts"] == 1
    envelope = tmp_path / ".factory/learning/intake" / drafted[0]
    envelope.write_text(envelope.read_text().replace("runtime_failure", "x", 1))
    assert observer_status(tmp_path)["drafts"] == 0
    envelope.unlink()
    assert observer_status(tmp_path)["rejected"] == 0


def test_observer_status_removes_promoted_pairs_from_awaiting_owner(tmp_path: Path):
    import shlex

    from factoryline.cli import _build_parser
    from factoryline.learning_loop import observer_status

    task, candidate, packet_path, packet = _observer_candidate(tmp_path)
    results, trust_root = _observer_gate_evidence(tmp_path, packet)
    validation = validate_instruction_candidate(
        Path(candidate["path"]),
        tmp_path,
        "specialty-ai:cf-reviewer",
        results,
        observer_trust_root=trust_root,
    )

    waiting = observer_status(tmp_path)
    assert waiting["awaiting_owner"] == 1
    command = waiting["next"]["command"]
    assert (
        _build_parser().parse_args(shlex.split(command)[1:]).learning_cmd == "promote"
    )

    promote_instruction_candidate(Path(validation["path"]), "owner")
    done = observer_status(tmp_path)
    assert (done["awaiting_owner"], done["promotions"], done["next"]) == (0, 1, None)


def test_observer_idle_intake_keeps_index_and_status_cache_untouched(
    tmp_path: Path, monkeypatch
):
    from factoryline import learning_loop

    _intake_repair(tmp_path, "one")
    learning_loop.observer_intake(tmp_path)
    index = tmp_path / ".factory/learning/intake/index.json"
    before = index.stat().st_mtime_ns
    learning_loop.observer_status(tmp_path)
    loads = []
    real = learning_loop._load
    monkeypatch.setattr(
        learning_loop, "_load", lambda *a, **k: loads.append(a) or real(*a, **k)
    )

    learning_loop.observer_intake(tmp_path)
    learning_loop.observer_intake(tmp_path)
    status = learning_loop.observer_status(tmp_path)

    assert index.stat().st_mtime_ns == before
    assert loads == [] and status["drafts"] == 1


def test_observer_status_reloads_only_changed_records(tmp_path: Path, monkeypatch):
    from factoryline import learning_loop

    for name in ("one", "two", "three"):
        _intake_repair(tmp_path, name)
    drafted = learning_loop.observer_intake(tmp_path)["drafted"]
    assert learning_loop.observer_status(tmp_path)["drafts"] == 3
    loads = []
    real = learning_loop._load
    monkeypatch.setattr(
        learning_loop, "_load", lambda *a, **k: loads.append(a) or real(*a, **k)
    )

    (tmp_path / ".factory/learning/intake" / drafted[0]).unlink()

    assert learning_loop.observer_status(tmp_path)["drafts"] == 2
    assert loads == []


def test_observer_intake_rechecks_bytes_behind_a_preserved_stamp(tmp_path: Path):
    from factoryline.learning_loop import observer_intake

    source = _intake_repair(tmp_path, "one")
    assert len(observer_intake(tmp_path)["drafted"]) == 1
    stat = source.stat()
    text = source.read_text()
    source.write_text(text.replace("E_CHECKOUT_TOTAL", "E_CHECKOUT_TOTAX"))
    os.utime(source, ns=(stat.st_atime_ns, stat.st_mtime_ns))

    result = observer_intake(tmp_path)

    assert result["processed"] == 1
    assert result["invalid"][0]["code"] == "HASH_INVALID"


def test_observer_intake_rotates_past_the_listing_limit(tmp_path: Path, monkeypatch):
    from factoryline import learning_loop

    monkeypatch.setattr(learning_loop, "INTAKE_LISTING_LIMIT", 3)
    for index in range(7):
        _intake_repair(tmp_path, f"loop-{index}")
    seen = 0
    for _ in range(4):
        seen += learning_loop.observer_intake(tmp_path)["processed"]
    final = learning_loop.observer_intake(tmp_path)
    assert seen == 7 and (final["processed"], final["deferred"]) == (0, 0)
