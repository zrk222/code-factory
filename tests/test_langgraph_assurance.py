from __future__ import annotations

import json
from operator import add
from typing import Annotated
from typing_extensions import TypedDict
from pathlib import Path

import pytest

from factoryline.cli import main
from factoryline.langgraph_assurance import (
    CAPSULE_MARKER,
    DIVERGENCE_MARKER,
    INPUT_MARKER,
    MCP_MARKER,
    PARITY_MARKER,
    TRANSITION_MARKER,
    LangGraphAssuranceError,
    LangGraphTransitionRecorder,
    verify_langgraph_resume_parity,
)


def _record(root: Path, run_id: str, final_status: str = "accepted") -> Path:
    recorder = LangGraphTransitionRecorder("support-agent", run_id)
    recorder.record_transition(
        "classify",
        superstep=1,
        checkpoint_id="checkpoint-1",
        before_state={"request": "super-secret-request"},
        after_state={"request": "super-secret-request", "status": "classified"},
        decision={"route": "triage", "reason": "private-prompt-text"},
    )
    recorder.record_transition(
        "respond",
        superstep=2,
        checkpoint_id="checkpoint-2",
        before_state={"request": "super-secret-request", "status": "classified"},
        after_state={"request": "super-secret-request", "status": final_status},
        decision={"route": final_status, "reason": "private-response-text"},
        side_effects=[
            {
                "effect_id": "customer-message",
                "idempotency_key": "secret-key",
                "status": "completed",
            }
        ],
    )
    output = Path(".factory/langgraph") / f"{run_id}.json"
    sealed = recorder.seal(root, output)
    assert sealed["marker"] == TRANSITION_MARKER
    return root / output


def test_hash_only_recorder_and_parity_receipt_do_not_retain_source_values(
    tmp_path: Path,
) -> None:
    reference = _record(tmp_path, "reference")
    resumed = _record(tmp_path, "resumed")
    out = Path(".factory/langgraph/assurance.json")

    payload = verify_langgraph_resume_parity(
        tmp_path, reference.relative_to(tmp_path), resumed.relative_to(tmp_path), out
    )

    assert payload["marker"] == PARITY_MARKER
    assert payload["verdict"] == "VERIFIED"
    assert payload["recovery_plan"]["action"] == "no_recovery_required"
    assert all(value is False for value in payload["authority"].values())
    written = (tmp_path / out).read_text(encoding="utf-8")
    assert "super-secret-request" not in written
    assert "private-prompt-text" not in written
    assert "secret-key" not in written
    assert "time" in " ".join(payload["scope_limits"])


def test_divergence_emits_a_shareable_hash_only_incident_capsule(
    tmp_path: Path,
) -> None:
    reference = _record(tmp_path, "reference")
    resumed = _record(tmp_path, "resumed", final_status="rejected")

    payload = verify_langgraph_resume_parity(
        tmp_path, reference.relative_to(tmp_path), resumed.relative_to(tmp_path)
    )

    assert payload["marker"] == DIVERGENCE_MARKER
    assert payload["verdict"] == "REVIEW_REQUIRED"
    assert CAPSULE_MARKER in payload["markers"]
    capsule = payload["incident_capsule"]
    assert capsule["marker"] == CAPSULE_MARKER
    assert capsule["first_divergence"]["candidate_node"] == "respond"
    assert "flowchart LR" in capsule["mermaid"]
    assert "rejected" not in json.dumps(payload)
    assert "super-secret-request" not in json.dumps(payload)
    assert payload["recovery_plan"]["execute"] is False
    assert payload["recovery_plan"]["requires_human_approval"] is True


def test_duplicate_effect_and_parallel_write_are_replay_anomalies(
    tmp_path: Path,
) -> None:
    recorder = LangGraphTransitionRecorder("support-agent", "reference")
    recorder.record_transition(
        "left",
        superstep=1,
        checkpoint_id="cp-1",
        before_state={"state": "new"},
        after_state={"state": "left"},
        decision={"route": "left", "reason": "one"},
        side_effects=[
            {"effect_id": "mail", "idempotency_key": "one", "status": "completed"}
        ],
    )
    recorder.record_transition(
        "right",
        superstep=1,
        checkpoint_id="cp-2",
        before_state={"state": "new"},
        after_state={"state": "right"},
        decision={"route": "right", "reason": "two"},
        side_effects=[
            {"effect_id": "mail", "idempotency_key": "two", "status": "completed"}
        ],
    )
    reference = recorder.seal(tmp_path, ".factory/langgraph/reference.json")["lineage"][
        "path"
    ]
    resumed = _record(tmp_path, "resumed")

    payload = verify_langgraph_resume_parity(
        tmp_path, Path(reference).relative_to(tmp_path), resumed.relative_to(tmp_path)
    )

    assert payload["marker"] == DIVERGENCE_MARKER
    codes = {item["code"] for item in payload["anomalies"]}
    assert {"DUPLICATE_SIDE_EFFECT", "PARALLEL_WRITE_CONFLICT"} <= codes
    assert payload["incident_capsule"]["marker"] == CAPSULE_MARKER


def test_invalid_state_or_workspace_escape_fails_before_output(tmp_path: Path) -> None:
    recorder = LangGraphTransitionRecorder("support-agent", "bad-run")
    with pytest.raises(LangGraphAssuranceError) as state_error:
        recorder.record_transition(
            "bad",
            superstep=1,
            checkpoint_id="cp",
            before_state={"value": object()},
            after_state={},
            decision={"route": "bad", "reason": "bad"},
        )
    assert state_error.value.code == INPUT_MARKER
    with pytest.raises(LangGraphAssuranceError) as escape_error:
        recorder.seal(tmp_path, "../escape.json")
    assert escape_error.value.code == INPUT_MARKER
    assert not (tmp_path.parent / "escape.json").exists()


def test_cli_is_workspace_bound_machine_readable_and_nonzero_for_divergence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reference = _record(tmp_path, "reference")
    resumed = _record(tmp_path, "resumed", final_status="rejected")
    out = ".factory/langgraph/cli-assurance.json"

    code = main(
        [
            "langgraph",
            "replay-verify",
            "--root",
            str(tmp_path),
            "--reference",
            reference.relative_to(tmp_path).as_posix(),
            "--resumed",
            resumed.relative_to(tmp_path).as_posix(),
            "--out",
            out,
            "--json",
        ]
    )

    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["marker"] == DIVERGENCE_MARKER
    assert (tmp_path / out).is_file()
    assert MCP_MARKER == "LANGGRAPH_MCP_READ_ONLY"


def test_module_has_no_langgraph_or_execution_dependency() -> None:
    source = (
        Path(__file__).parents[1] / "factoryline" / "langgraph_assurance.py"
    ).read_text(encoding="utf-8")
    forbidden = (
        "import langgraph",
        "subprocess",
        "requests",
        "httpx",
        "urllib",
        "socket",
        "os.system",
    )
    assert not any(token in source for token in forbidden)


def test_github_action_is_opt_in_and_never_requests_merge_or_write_authority() -> None:
    action = (Path(__file__).parents[1] / "action.yml").read_text(encoding="utf-8")

    assert "factory langgraph replay-verify" in action
    assert "GITHUB_STEP_SUMMARY" in action
    assert "pull_request_target" not in action
    assert "checks: write" not in action
    assert "pull-requests: write" not in action
    assert "merge" not in action.lower().replace(
        "does not invoke a graph, replay an effect, approve, merge", ""
    )


@pytest.fixture
def github_action_shell(tmp_path, monkeypatch):
    import os
    import shutil
    import subprocess
    import sys

    import yaml

    root = Path(__file__).resolve().parents[1]
    bash = shutil.which("bash")
    if os.name == "nt":
        git = shutil.which("git")
        candidate = Path(git).resolve().parents[1] / "usr/bin/bash.exe" if git else None
        bash = str(candidate) if candidate and candidate.is_file() else None
    if not bash:
        pytest.skip("Bash is unavailable")
    action = yaml.safe_load((root / "action.yml").read_text(encoding="utf-8"))
    monkeypatch.setenv("CF_TEST_ROOT", root.as_posix())
    monkeypatch.setenv("CF_TEST_PYTHON", Path(sys.executable).as_posix())
    monkeypatch.setenv("CF_TEST_CALLS", (tmp_path / "calls").as_posix())
    fake_python = """python() {
      if [[ "$1 $2 $3" == "-I -m factoryline.cli" || "$*" == *"pip"* ]]; then
        printf '%s\\0' "$@" >> "$CF_TEST_CALLS"
        printf '%s' "${CF_TEST_RECEIPT:-}"
        return "${CF_TEST_EXIT:-0}"
      fi
      "$CF_TEST_PYTHON" -I -c 'import os,sys;sys.path.insert(0,os.environ["CF_TEST_ROOT"]);exec(sys.stdin.read())' "${@:3}"
    }
    """

    def run(step):
        return subprocess.run(
            [bash, "-s"],
            input=fake_python + step["run"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=30,
        )

    return action, run


def test_github_action_check_mode_validates_mode_sha_and_install_source(
    tmp_path, monkeypatch, github_action_shell
):
    action, run = github_action_shell
    install, legacy, daily = action["runs"]["steps"]
    assert action["inputs"]["mode"]["default"] == "langgraph"
    assert not action["inputs"]["reference"]["required"]
    assert not action["inputs"]["resumed"]["required"]
    assert legacy["if"] == "${{ inputs.mode == 'langgraph' }}"
    assert daily["if"] == "${{ inputs.mode == 'check' }}"
    workspace, package = tmp_path / "PR checkout", tmp_path / "pinned action"
    workspace.mkdir()
    package.mkdir()
    monkeypatch.setenv("GITHUB_WORKSPACE", workspace.as_posix())
    monkeypatch.setenv("GITHUB_ACTION_PATH", workspace.as_posix())
    monkeypatch.setenv("FACTORY_MODE", "typo")
    monkeypatch.setenv("FACTORY_SINCE", "a" * 40)
    assert run(install).returncode == 2
    monkeypatch.setenv("FACTORY_MODE", "check")
    monkeypatch.setenv("FACTORY_SINCE", "--trust-tests")
    assert run(install).returncode == 2
    monkeypatch.setenv("FACTORY_SINCE", "a" * 40)
    result = run(install)
    assert result.returncode != 0
    assert "trusted external action" in result.stderr
    assert not (tmp_path / "calls").exists()
    monkeypatch.setenv("GITHUB_ACTION_PATH", package.as_posix())
    result = run(install)
    assert result.returncode == 0, result.stderr
    arguments = (tmp_path / "calls").read_bytes().decode().split("\0")[:-1]
    assert arguments == ["-I", "-m", "pip", "--isolated", "install", package.as_posix()]


@pytest.mark.parametrize(
    ("verdict", "status", "valid", "expected"),
    [
        ("WARN", 0, True, "WARN"),
        ("BLOCK", 2, True, "BLOCK"),
        ("INCOMPLETE", 2, True, "INCOMPLETE"),
        ("INCOMPLETE", 0, True, "ERROR"),
        ("PASS", 0, False, "ERROR"),
        ("PASS", 2, True, "ERROR"),
    ],
)
def test_github_action_check_runs_once_and_preserves_verdict(
    tmp_path, monkeypatch, github_action_shell, verdict, status, valid, expected
):
    from factoryline import compat_sha

    action, run = github_action_shell
    payload = {
        "schema": "factory.check.v1",
        "scope": "pr",
        "verdict": verdict,
        "actions": ["test-only payload stays out of summary"],
    }
    payload["receipt_sha256"] = compat_sha(payload) if valid else "f" * 64
    root = "./folder with spaces"
    base = "c" * 40
    monkeypatch.setenv("FACTORY_ROOT", root)
    monkeypatch.setenv("FACTORY_SINCE", base)
    monkeypatch.setenv("CF_TEST_RECEIPT", json.dumps(payload))
    monkeypatch.setenv("CF_TEST_EXIT", str(status))
    monkeypatch.setenv("RUNNER_TEMP", tmp_path.as_posix())
    monkeypatch.setenv("GITHUB_OUTPUT", (tmp_path / "output").as_posix())
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", (tmp_path / "summary").as_posix())
    result = run(action["runs"]["steps"][2])
    assert result.returncode == (2 if expected == "ERROR" else status), result.stderr
    arguments = (tmp_path / "calls").read_bytes().decode().split("\0")[:-1]
    assert arguments == [
        "-I",
        "-m",
        "factoryline.cli",
        "check",
        f"--root={root}",
        "--since",
        base,
        "--json",
    ]
    outputs = dict(
        line.split("=", 1) for line in (tmp_path / "output").read_text().splitlines()
    )
    assert outputs["verdict"] == expected
    assert "test-only payload" not in (tmp_path / "summary").read_text()
    if expected != "ERROR":
        assert json.loads(Path(outputs["receipt"]).read_bytes()) == payload
    else:
        assert outputs["receipt"] == ""


def test_native_langgraph_stream_replay_and_frozen_evaluation(tmp_path: Path) -> None:
    pytest.importorskip("langgraph")
    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.graph import END, START, StateGraph

    from factoryline.langgraph_assurance import (
        _sha,
        evaluate_langgraph_runs,
        freeze_langgraph_evaluation,
        observe_langgraph_run,
        replay_langgraph_runs,
    )

    class State(TypedDict):
        text: str
        score: Annotated[int, add]

    graph = StateGraph(State)
    graph.add_node("score", lambda state: {"score": len(state["text"])})
    graph.add_edge(START, "score")
    graph.add_edge("score", END)
    resumed_graph = graph.compile(
        checkpointer=InMemorySaver(), interrupt_before=["score"]
    )
    graph = graph.compile(checkpointer=InMemorySaver())
    plan = freeze_langgraph_evaluation(
        tmp_path,
        "plan.json",
        graph_id="fixture",
        candidate_sha256="a" * 64,
        namespace="local-eval",
        runs={run: f"{run}.json" for run in ("first", "second", "changed", "missing")},
        expected_nodes=["score"],
        expected_output_sha256=_sha({"text": "benign-fixture", "score": 14}),
    )

    def observe(run: str, request: str, max_events: int = 64) -> dict:
        config = {"configurable": {"thread_id": run}, "recursion_limit": 4}
        state = {"text": request, "score": 0}
        engine = resumed_graph if run == "second" else graph
        if run == "second":
            engine.invoke(state, config)
            suspended = engine.get_state(config)
            assert suspended.next == ("score",)
            config = {**config, **suspended.config}
            state = None
        stream = engine.stream(
            state,
            config,
            stream_mode=["tasks", "checkpoints"],
            version="v1",
        )
        return observe_langgraph_run(
            tmp_path,
            f"{run}.json",
            graph_id="fixture",
            run_id=run,
            candidate_sha256="a" * 64,
            namespace="local-eval",
            stream=stream,
            max_events=max_events,
        )

    first = observe("first", "benign-fixture")
    second = observe("second", "benign-fixture")
    observe("changed", "different-fixture")
    assert first["external_runtime_attestation"] is False
    assert (
        first["checkpoints"][-1]["checkpoint_id"]
        != second["checkpoints"][-1]["checkpoint_id"]
    )
    assert first["output_sha256"] == plan["expected_output_sha256"]
    assert second["start_mode"] == "checkpoint_resume"
    for path in tmp_path.glob("*.json"):
        assert "benign-fixture" not in path.read_text(encoding="utf-8")
    assert (
        replay_langgraph_runs(
            tmp_path, "first.json", "second.json", expected_nodes=["score"]
        )["marker"]
        == PARITY_MARKER
    )
    changed = replay_langgraph_runs(
        tmp_path, "first.json", "changed.json", expected_nodes=["score"]
    )
    assert changed["marker"] == DIVERGENCE_MARKER
    assert changed["first_divergence"]["candidate_node"] == "score"
    evaluation = evaluate_langgraph_runs(
        tmp_path, "plan.json", plan_sha256=plan["plan_sha256"]
    )
    assert evaluation["marker"] == "LANGGRAPH_EVALUATION_BLOCKED"
    assert evaluation["counts"] == {"pass": 2, "fail": 1, "missing": 1, "invalid": 0}
    assert evaluation["precision"] is None
    with pytest.raises(LangGraphAssuranceError) as budget:
        observe("budget", "benign-fixture", max_events=1)
    assert budget.value.code == "LANGGRAPH_RUNTIME_BUDGET_EXCEEDED"
    assert not (tmp_path / "budget.json").exists()
