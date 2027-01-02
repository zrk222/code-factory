from __future__ import annotations

import hashlib
import json
import socket
import sqlite3
import sys
import threading
import time
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from pathlib import Path

import pytest

from factoryline.meter import MeterLog, StageTiming
from factoryline.app_builder import (
    _studio_execute_plan,
    serve_studio_preview_asset,
    studio_journey_plan,
    studio_journey_status,
)
from factoryline.proof_delta_telemetry import (
    _not_run_view,
    _nothing_checked,
    _whole_scan,
)
from factoryline.studio import (
    MAX_BODY_BYTES,
    StudioRequestError,
    _workspace_port,
    continue_from_studio,
    create_from_studio,
    create_product_mission_from_studio,
    create_server,
    decide_product_mission_from_studio,
    developer_memory_snapshot,
    make_handler,
    savings_from_studio,
    serve_studio,
    studio_dashboard,
    studio_status,
)


def test_t3_usage_isolates_sessions_and_withholds_ambiguous_cost(tmp_path, monkeypatch):
    from factoryline import live_activity as live

    def report(session, count):
        row = dict(
            inputTokens=count,
            cacheReadInputTokens=0,
            cacheCreationInputTokens=0,
            outputTokens=3,
        )
        event = dict(
            type="result",
            session_id=session,
            modelUsage={"test": row},
            total_cost_usd=0.125,
        )
        live.record_host_usage(tmp_path, "claude", json.dumps(event).encode())

    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    report("legacy", 10)
    assert "thread_usage" not in live.live_view_snapshot(tmp_path)
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "legacy")
    monkeypatch.setenv("CODEX_THREAD_ID", "legacy")
    with live.app_scope(live.client_app("claude")):
        assert live._usage_views(tmp_path)["host_usage"]["tokens_in"] == "10"
    with live.app_scope(live.client_app("codex")):
        assert live._usage_views(tmp_path)["host_usage"]["sessions"] == 0
    monkeypatch.setenv("T3CODE_THREAD_ID", "private-a")
    report("legacy", 11)
    report("a", 2)
    report("a", 2)
    monkeypatch.setenv("T3CODE_THREAD_ID", "private-b")
    report("b", 7)
    view = live.live_view_snapshot(tmp_path)
    assert view["host_usage"]["tokens_in"] == "20"
    assert view["thread_usage"]["tokens_in"] == "7"
    cp = {"thread_id": "private-a"}
    assert "thread_usage" not in live.workspace_activity(tmp_path, checkpoint=cp)
    monkeypatch.setenv("T3CODE_THREAD_ID", "private-a")
    activity = live.workspace_activity(tmp_path, checkpoint=cp)
    assert activity["thread_usage"]["detail"]["usd"] == "0.125"
    assert "Thread usage · 2 in · 3 out · $0.125" in live.t3_workspace_summary(activity)
    report("b", 7)
    monkeypatch.setenv("T3CODE_THREAD_ID", "private-b")
    report("b", 8)
    view = live.live_view_snapshot(tmp_path)
    assert view["host_usage"]["tokens_in"] == "21"
    assert view["thread_usage"]["tokens_in"] is None
    for path in (tmp_path / ".factory/live-usage").glob("*.json"):
        assert "private-" not in path.read_text()


def test_live_reports_subsets_without_double_counting_or_estimating_cost(tmp_path):
    from factoryline import live_activity as live

    event = dict(
        type="result",
        session_id="secret",
        total_cost_usd=0.125,
        modelUsage={
            "secret": dict(
                inputTokens=2,
                cacheReadInputTokens=5,
                cacheCreationInputTokens=1,
                outputTokens=3,
            )
        },
    )
    for _ in range(2):
        live.record_host_usage(tmp_path, "claude", json.dumps(event).encode())
    usage = live._live_host_usage(tmp_path)
    assert usage["detail"] == dict(cached="5", written="1", usd="0.125")
    assert usage["tokens_in"] == "8" and usage["tokens_out"] == "3"
    totals = dict(
        inputTokens=6,
        cachedInputTokens=4,
        outputTokens=5,
        reasoningOutputTokens=3,
        totalTokens=11,
    )
    codex = dict(
        method="thread/tokenUsage/updated",
        params=dict(threadId="other", tokenUsage=dict(total=totals)),
    )
    live.record_host_usage(tmp_path, "codex", json.dumps(codex).encode())
    usage = live._live_host_usage(tmp_path)
    assert usage["detail"] == {
        "cached": "9"
    }  # No whole-workspace cost from one session.
    assert usage["tokens_in"] == "14" and usage["tokens_out"] == "8"
    assert usage["recent"] == dict(
        sessions=2, peak_tokens="11", priced_sessions=1, peak_usd="0.125"
    )
    assert "secret" not in str(usage)


def test_live_model_mix_is_bounded_private_and_deduplicated(tmp_path):
    from factoryline import live_activity as live

    def report(key, tokens):
        return {
            key: dict(
                inputTokens=tokens,
                cacheReadInputTokens=2,
                cacheCreationInputTokens=1,
                outputTokens=3,
            )
        }

    event = dict(
        type="result",
        session_id="private",
        modelUsage=report("claude-sonnet-4-5-20250929", 10)
        | report("claude-sonnet-4-6", 2)
        | report("claude-haiku-4-5", 1)
        | report("private-claude-opus-4", 0),
    )
    raw = json.dumps(event).encode()
    live.record_host_usage(tmp_path, "claude", raw)
    usage = live._live_host_usage(tmp_path)
    assert usage["recent"]["model_tokens"] == {
        "sonnet": "24",
        "haiku": "7",
        "unknown": "6",
    }
    assert usage["detail"] == {"cached": "8", "written": "4"}
    live.record_host_usage(tmp_path, "claude", raw)
    assert live._live_host_usage(tmp_path) == usage
    path = next((tmp_path / ".factory/live-usage").glob("*.json"))
    data = live.live_record(path)
    assert "private" not in str(data) and "20250929" not in str(data)
    now = datetime.now(timezone.utc)
    mixed = live._session_peaks([(0, 9, now, {}), (31, 6, now, data)], now)
    assert mixed["model_tokens"]["unknown"] == "15"
    expired = (now - timedelta(minutes=6)).isoformat()
    live.write_live_record(path, dict(data, updated_at=expired))
    live.record_host_usage(
        tmp_path, "claude", json.dumps(dict(event, total_cost_usd=0.3)).encode()
    )
    stale = live._live_host_usage(tmp_path)
    assert stale["recent"] is None and stale["detail"]["usd"] == "0.3"
    assert stale["updated_at"] == expired
    live.write_live_record(path, dict(data, model_opus=7))
    assert live._live_host_usage(tmp_path)["action"] == "invalid"


def test_session_alerts_ignore_history_and_preserve_unknown_costs():
    from factoryline.live_activity import _session_peaks

    now = datetime.now(timezone.utc)
    older = (999, 999, now - timedelta(seconds=301), {"usd": 999})
    edge = (7, 8, now - timedelta(seconds=300), {})
    assert _session_peaks([older], now) is None
    assert _session_peaks([older, edge], now) == dict(
        sessions=1, peak_tokens="15", priced_sessions=0, peak_usd=None
    )
    assert _session_peaks([older, edge, (1, 2, now, {"usd": 0})], now) == dict(
        sessions=2, peak_tokens="15", priced_sessions=1, peak_usd="0"
    )


def test_live_cold_host_inventory_rechecks_replacements_and_invalid_rows(
    tmp_path, monkeypatch
):
    from factoryline import live_activity as live

    store = tmp_path / ".factory" / "live-usage"
    store.mkdir(parents=True)
    for i in range(96):
        path = store / f"{i:064x}.json"
        record = dict(
            session_sha256=path.stem, updated_at=live._now(), tokens_in=1, tokens_out=2
        )
        live.write_live_record(path, record)
    first = live._live_host_usage(tmp_path)
    assert (first["sessions"], first["tokens_in"], first["tokens_out"]) == (
        96,
        "96",
        "192",
    )
    live.write_live_record(path, dict(record, tokens_out=120))
    assert live._live_host_usage(tmp_path)["tokens_out"] == "310"
    live.write_live_record(path, dict(record, session_sha256="invalid"))
    assert live._live_host_usage(tmp_path)["action"] == "invalid"

    def unexpected(*args):
        pytest.fail("Thread readback accessed a viewer-only projection")

    for name in (
        "_live_host_usage",
        "_weekly_view",
        "_bridge_report",
        "_live_proof_outcomes",
    ):
        monkeypatch.setattr(live, name, unexpected)
    assert live.workspace_activity(tmp_path)["measured_runs"] == 0


def _studio_bound_candidate(tmp_path: Path):
    from test_product_missions import _approved_binding_inputs
    from factoryline.product_missions import bind_mission_candidate

    mission, decision, candidate, declaration = _approved_binding_inputs(tmp_path)
    declaration["paths"] = ["README.md"]
    binding = bind_mission_candidate(
        Path(mission["path"]),
        Path(decision["path"]),
        tmp_path,
        owner="release-owner",
        declaration=declaration,
    )
    return candidate, declaration, binding


def test_journey_status_and_plan_require_current_binding_and_exact_command(
    tmp_path: Path,
):
    candidate, declaration, binding = _studio_bound_candidate(tmp_path)
    payload = {"binding_path": binding["path"], "owner": "release-owner"}
    status = studio_journey_status(tmp_path, payload)
    assert status["complete_application"] is False
    assert all(
        status["stages"][name]["state"] == "missing_evidence"
        for name in ("build", "preview", "verification", "repair")
    )
    assert status["commands"] == [declaration["commands"][0]["argv"]]
    with pytest.raises(ValueError, match="command_index"):
        studio_journey_plan(
            tmp_path,
            {**payload, "stage": "build", "image": "python@sha256:" + "a" * 64},
        )
    plan = studio_journey_plan(
        tmp_path,
        {
            **payload,
            "stage": "build",
            "command_index": 0,
            "image": "python@sha256:" + "a" * 64,
        },
    )
    assert plan["argv"] == status["commands"][0]
    assert plan["candidate_sha256"] == status["candidate_sha256"]
    (candidate / "README.md").write_text("changed", encoding="utf-8")
    with pytest.raises(Exception, match="MISSION_CANDIDATE_INVALID"):
        studio_journey_status(tmp_path, payload)


def test_journey_preview_is_candidate_declared_regular_file_only(tmp_path: Path):
    _candidate, declaration, binding = _studio_bound_candidate(tmp_path)
    result = serve_studio_preview_asset(
        tmp_path, Path(binding["path"]), "release-owner", "README.md"
    )
    assert result["content"].replace("\r\n", "\n") == "candidate base\n"
    assert result["sandbox"] == "allow-scripts"
    assert result["parent_origin_access"] is False
    with pytest.raises(ValueError, match="not declared"):
        serve_studio_preview_asset(
            tmp_path, Path(binding["path"]), "release-owner", "../outside"
        )


def test_journey_execution_requires_exact_confirmation_and_cleans_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from factoryline import app_builder

    _candidate, _declaration, binding = _studio_bound_candidate(tmp_path)
    plan = studio_journey_plan(
        tmp_path,
        {
            "binding_path": binding["path"],
            "owner": "release-owner",
            "stage": "build",
            "command_index": 0,
            "image": "python@sha256:" + "a" * 64,
        },
    )
    base = {
        "plan_path": plan["path"],
        "plan_sha256": plan["plan_sha256"],
        "owner": "release-owner",
    }
    with pytest.raises(ValueError, match="confirmation"):
        _studio_execute_plan(tmp_path, {**base, "confirmed": False})
    calls = []

    def runner(cli, args, cwd, **kwargs):
        calls.append((cli, args, kwargs))
        if args[0] == "inspect":
            return {
                "ok": False,
                "exit_code": 1,
                "cleanup_confirmed": True,
                "stdout": b"",
                "stderr": b"no such container",
            }
        return {
            "ok": True,
            "exit_code": 0,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "stdout": b"ok",
            "stderr": b"",
        }

    monkeypatch.setattr(app_builder, "run_cli_detailed", runner)
    receipt = _studio_execute_plan(tmp_path, {**base, "confirmed": True})
    assert receipt["ok"] is True
    assert receipt["cleanup_confirmed"] is True
    docker = calls[0][1]
    for flag in (
        "--network=none",
        "--read-only",
        "--memory=512m",
        "--pids-limit=64",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
    ):
        assert flag in docker
    assert "--rm" not in docker
    assert calls[1][1][:2] == ["rm", "--force"]
    assert calls[2][1][:2] == ["inspect", "--type"]


def test_journey_rejects_tampered_plan_and_root_relative_binding(tmp_path: Path):
    _candidate, _declaration, binding = _studio_bound_candidate(tmp_path)
    relative_binding = Path(binding["path"]).relative_to(tmp_path)
    status = studio_journey_status(
        tmp_path, {"binding_path": str(relative_binding), "owner": "release-owner"}
    )
    plan = studio_journey_plan(
        tmp_path,
        {
            "binding_path": binding["path"],
            "owner": "release-owner",
            "stage": "build",
            "command_index": 0,
            "image": "python@sha256:" + "a" * 64,
        },
    )
    raw = json.loads(Path(plan["path"]).read_text(encoding="utf-8"))
    raw["receipt"]["image"] = "evil:latest"
    Path(plan["path"]).write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="integrity"):
        _studio_execute_plan(
            tmp_path,
            {
                "plan_path": plan["path"],
                "plan_sha256": plan["plan_sha256"],
                "confirmed": True,
                "owner": "release-owner",
            },
        )
    assert status["complete_application"] is False


def test_journey_preview_enforces_csp_in_html_and_rejects_binary(tmp_path: Path):
    from test_product_missions import _approved_binding_inputs
    from factoryline.product_missions import bind_mission_candidate

    mission, decision, candidate, declaration = _approved_binding_inputs(tmp_path)
    (candidate / "index.html").write_text(
        "<!doctype html><html><head><title>Test</title></head><body>ok</body></html>",
        encoding="utf-8",
    )
    import subprocess

    subprocess.run(["git", "-C", str(candidate), "add", "index.html"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(candidate),
            "-c",
            "user.name=Test Owner",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "preview asset",
        ],
        check=True,
    )
    declaration["base_commit"] = subprocess.run(
        ["git", "-C", str(candidate), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    declaration["paths"] = ["index.html"]
    binding = bind_mission_candidate(
        Path(mission["path"]),
        Path(decision["path"]),
        tmp_path,
        owner="release-owner",
        declaration=declaration,
    )
    result = serve_studio_preview_asset(
        tmp_path, Path(binding["path"]), "release-owner", "index.html"
    )
    assert "Content-Security-Policy" in result["content"]
    assert "connect-src 'none'" in result["content"]
    assert "<title>Test</title>" in result["content"]
    (candidate / "index.html").write_bytes(b"\x00\xff")
    with pytest.raises(Exception, match="MISSION_CANDIDATE_INVALID"):
        serve_studio_preview_asset(
            tmp_path, Path(binding["path"]), "release-owner", "index.html"
        )


def test_studio_dual_track_defaults_to_instant_mvp_and_keeps_pro_controls_visible():
    from factoryline.studio import _studio_html

    page = _studio_html("session-token")

    assert "FACTORY_DUAL_TRACK_START" in page
    assert "Instant MVP" in page
    assert "Professional workflow" in page
    assert "GRAPH_OPS_UNIFIED_READ_ONLY" in page
    assert "else setMode('starter')" in page
    assert "Build my MVP" in page
    assert "Prior measured runs" in page
    assert "Request safe stop" in page
    assert "Memory Spine: next safe proof" in page
    assert "Refresh stats and proof brief" in page
    assert "Refresh team attribution" in page
    assert "renderStudioMemory(payload.developer_memory)" in page
    assert "fetch('/api/developer-memory'" in page
    assert "profile.approval}`])));rows('authority-list'" in page
    assert "innerHTML" not in page


def test_studio_assembly_uses_shared_continuation_and_preserves_authority(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        "factoryline.studio.continue_assembly",
        lambda root, feature: {
            "status": "waiting_for_human",
            "feature": feature,
            "next_action": {"label": "Review"},
        },
    )
    result = continue_from_studio(tmp_path, {"action": "continue", "feature": "sample"})
    assert result["studio_marker"] == "STUDIO_ASSEMBLY_CONTAINED"
    assert result["status"] == "waiting_for_human"
    status = studio_status(tmp_path, 0)
    assert status["authority"]["can_continue_assembly_to_human_boundary"] is True
    assert status["authority"]["can_publish"] is False


def test_studio_savings_records_exact_pair_and_rejects_path_escape(tmp_path):
    result = savings_from_studio(
        tmp_path,
        {
            "action": "savings-record",
            "pair_id": "studio-pair",
            "baseline_elapsed_ms": 1000,
            "factory_elapsed_ms": 600,
            "baseline_tokens": 100,
            "factory_tokens": 70,
        },
    )
    assert result["studio_marker"] == "SAVINGS_STUDIO_CONTAINED"
    assert result["savings"]["time_saved_ms"] == 400
    assert studio_dashboard(tmp_path)["savings"]["tokens"]["saved_total"] == 30
    with pytest.raises(StudioRequestError, match="PATH_REJECTED"):
        savings_from_studio(
            tmp_path,
            {
                "action": "savings-record",
                "pair_id": "escape",
                "baseline_elapsed_ms": 1,
                "factory_elapsed_ms": 1,
                "equivalent_outcome": True,
                "evidence": "../private.txt",
            },
        )


def test_activity_proof_outcomes_require_linked_receipts(tmp_path):
    import sys

    from factoryline import compat_sha
    from factoryline.e2e_proof import verify_e2e_proof, write_e2e_proof_artifacts
    from factoryline.live_activity import live_view_snapshot

    history = tmp_path / ".factory" / "adoption" / "first-proof"
    for day, outcome in ((13, "HOLLOW_TEST_DETECTED"), (14, "TEST_CAUGHT_BREAK")):
        directory = history / f"first-proof-202612{day}T120000Z"
        directory.mkdir(parents=True)
        manifest = directory / "manifest.json"
        code = int(outcome == "TEST_CAUGHT_BREAK")
        manifest.write_text(
            json.dumps(
                {
                    "schema": "factory.e2e_proof_manifest.v1",
                    "id": f"first-proof-fixture-{day}",
                    "approval": {
                        "state": "approved",
                        "approved_by": "private-fixture-operator",
                    },
                    "working_directory": ".",
                    "timeout_seconds": 30,
                    "network_egress": "not_granted",
                    "positive": {"argv": [sys.executable, "-c", "pass"]},
                    "negative": {
                        "argv": [sys.executable, "-c", f"raise SystemExit({code})"]
                    },
                    "artifact_paths": [],
                }
            ),
            encoding="utf-8",
        )
        proof = verify_e2e_proof(tmp_path, manifest)
        artifacts = write_e2e_proof_artifacts(proof, directory / "evidence")
        activation = {
            "schema": "factory.first-proof.v1",
            "observed_at": f"2026-12-{day}T12:00:00Z",
            "demo": False,
            "marker": outcome,
            "subject": {"test": "private-fixture-test"},
            "proof_receipt_sha256": proof["receipt_sha256"],
        }
        (directory / "activation.json").write_text(
            json.dumps({**activation, "receipt_sha256": compat_sha(activation)}),
            encoding="utf-8",
        )
        if day == 14:
            tampered = Path(artifacts["paths"]["json"])
    observed = live_view_snapshot(tmp_path)["proof_outcomes"]
    from factoryline.live_activity import operations_panel

    assert operations_panel(tmp_path)["proof"] == dict(
        scope="recent_local_pairs",
        caught=1,
        attempted=2,
        latest_caught=True,
        release_approval=False,
    )
    assert observed["attempted"] == 2 and observed["caught"] == 1
    assert observed["repeat_proof"] and observed["active_days"] == 2
    assert observed["time_to_second_seconds"] == 86400
    assert observed["timed_commands"] == 4 and observed["median_command_ms"] >= 0
    assert observed["trend"] == [
        {"day": "2026-12-13", "attempted": 1, "caught": 0},
        {"day": "2026-12-14", "attempted": 1, "caught": 1},
    ]
    assert "private-fixture" not in json.dumps(observed)
    from factoryline.cli_first_lap import _project_outcomes

    assert _project_outcomes(tmp_path)["first_proof"] == observed
    tampered.write_text("{}", encoding="utf-8")
    from factoryline.live_activity import _live_proof_outcomes

    _live_proof_outcomes.cache_clear()
    observed = live_view_snapshot(tmp_path)["proof_outcomes"]
    assert observed["attempted"] == 1 and observed["caught"] == 0
    assert not observed["repeat_proof"] and observed["active_days"] == 1
    assert observed["time_to_second_seconds"] is None
    assert observed["latest_caught"] is False


def test_activity_view_requests_the_workspace_token(tmp_path):
    from factoryline.live_activity import LiveActivity

    activity = LiveActivity(tmp_path, "run-a", "refunds", 3)
    activity.start()
    activity.stage_started("hsf", "compile")
    server, token = create_server(tmp_path, activity=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
    try:
        client.request("GET", "/")
        response = client.getresponse()
        page = response.read().decode("utf-8")
        assert response.status == 200
        assert "Code Factory activity" in page
        assert "__FACTORY_STUDIO_TOKEN__" not in page
        assert token in page

        for headers in ({}, {"X-Factory-Studio-Token": "another-viewer"}):
            client.request("GET", "/api/activity", headers=headers)
            response = client.getresponse()
            assert response.status == 403
            response.read()

        client.request(
            "GET", "/api/activity", headers={"X-Factory-Studio-Token": token}
        )
        response = client.getresponse()
        assert response.status == 200
        value = json.loads(response.read())
        assert value["run_id"] == "run-a"
        assert value["current_stage"]["module"] == "hsf"
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_studio_status_is_exact_and_loopback_only(tmp_path: Path):
    status = studio_status(tmp_path, 4321)
    assert status["marker"] == "STUDIO_STATUS_EXACT"
    assert status["listener"] == {
        "host": "127.0.0.1",
        "port": 4321,
        "production": False,
    }
    assert status["limits"]["overwrite"] is False
    assert status["authority"]["can_deploy"] is False
    assert status["authority"]["can_inject_credentials"] is False

    server, _token = create_server(tmp_path)
    try:
        assert server.server_address[0] == "127.0.0.1"
    finally:
        server.server_close()


def test_studio_telemetry_records_status_without_copying_private_results():
    from factoryline.product_missions import studio_telemetry

    digest = "a" * 64
    private = {"ok": False, "stderr": "private diagnostic"}
    failure = studio_telemetry("check", private, -0.5, digest)
    assert failure["status"] == "ERROR" and failure["duration_ms"] == 0
    assert failure["attributes"]["result_sha256"] == digest
    assert "private diagnostic" not in str(failure)
    success = studio_telemetry("check", {"ok": True}, 0.125, digest)
    assert success["status"] == "OK" and success["duration_ms"] == 125


def test_dashboard_preserves_unknowns_and_exposes_control_state(tmp_path: Path):
    dashboard = studio_dashboard(tmp_path)
    assert dashboard["schema"] == "factory.studio.dashboard.v1"
    assert dashboard["meter"]["summary"]["stages_measured"] == 0
    assert dashboard["meter"]["activity"]["stage_success_rate"] is None
    assert dashboard["approvals"]["awaiting_owner"] == 0
    assert len(dashboard["packs"]) == 30
    assert any(pack["target_kind"] == "security-sensors" for pack in dashboard["packs"])
    assert all(
        pack["signature_verified"] and pack["mutations_rejected"] == 10
        for pack in dashboard["packs"]
    )
    assert all(pack["deployment_profiles"] for pack in dashboard["packs"])
    assert dashboard["authority"]["can_deploy"] is False
    assert dashboard["developer_memory"]["marker"] == "DEVELOPER_MEMORY_STUDIO_CACHED"
    assert (
        dashboard["developer_memory"]["brief"]["schema"]
        == "factory.developer-memory-brief.v1"
    )
    assert "STUDIO_DEVELOPER_MEMORY_VISIBLE" in dashboard["markers"]
    repeated = developer_memory_snapshot(tmp_path)
    assert repeated["cache"]["state"] == "reused"
    assert repeated["cache"]["refresh_interval_ms"] == 5000


def test_studio_audit_http_flow_is_token_bound_and_prepares_selected_proposal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from factoryline import studio
    from test_product_missions import _selected_origin

    run_id, finding_id, _origin = _selected_origin(tmp_path, monkeypatch)
    projection = {
        "state": "INCOMPLETE",
        "run_id": run_id,
        "state_content_sha256": "d" * 64,
        "candidate_sha256": "c" * 64,
        "observed_state": "RUNNING",
        "repair_tasks": [
            {
                "finding_id": finding_id,
                "rule_id": "sample-rule",
                "severity": "high",
                "path": "src/value.py",
                "line": 1,
                "remediation": "Inspect this selected finding.",
            }
        ],
        "truncated": False,
    }
    monkeypatch.setattr(
        studio, "deep_scan_projection", lambda _root: (projection, None)
    )
    monkeypatch.setattr(
        studio,
        "pause_deep_run",
        lambda _root, value: {"run_id": value, "state": "PAUSE_REQUESTED"},
    )
    server, token = create_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    conn = HTTPConnection("127.0.0.1", server.server_port, timeout=30)

    def call(method, path, body=None, *, authenticated=True):
        headers = {}
        if authenticated:
            headers["X-Factory-Studio-Token"] = token
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn.request(
            method, path, json.dumps(body) if body is not None else None, headers
        )
        response = conn.getresponse()
        data = response.read()
        try:
            body = json.loads(data) if data else None
        except json.JSONDecodeError:
            body = data.decode("utf-8")
        return response.status, body

    try:
        assert call("GET", "/api/studio-audit", authenticated=False)[0] == 403
        assert call("GET", "/api/studio-audit") == (200, projection)
        assert call("GET", "/studio_audit.js")[0] == 200
        status, active = call(
            "POST",
            "/api/studio-audit/prepare",
            {
                "run_id": run_id,
                "expected_state_content_sha256": "d" * 64,
                "finding_ids": [finding_id],
            },
        )
        assert status == 409 and active["code"] == "AUDIT_ACTIVE"
        status, pause = call(
            "POST",
            "/api/studio-audit/pause",
            {"run_id": run_id, "expected_state_content_sha256": "d" * 64},
        )
        assert status == 201 and pause["state"] == "PAUSE_REQUESTED"
        projection["observed_state"] = "INCOMPLETE"
        assert (
            call(
                "POST",
                "/api/studio-audit/prepare",
                {
                    "run_id": run_id,
                    "expected_state_content_sha256": "e" * 64,
                    "finding_ids": [finding_id],
                },
            )[0]
            == 409
        )
        status, malformed = call(
            "POST",
            "/api/studio-audit/prepare",
            {
                "run_id": run_id,
                "expected_state_content_sha256": "d" * 64,
                "finding_ids": [finding_id],
                "out_dir": "../outside",
            },
        )
        assert status == 400 and malformed["code"] == "AUDIT_REQUEST_INVALID"
        status, invalid = call(
            "POST",
            "/api/studio-audit/prepare",
            {
                "run_id": run_id,
                "expected_state_content_sha256": "d" * 64,
                "finding_ids": ["f" * 64],
            },
        )
        assert status == 409 and invalid["code"] == "REPAIR_SCOPE_REJECTED"
        status, proposal = call(
            "POST",
            "/api/studio-audit/prepare",
            {
                "run_id": run_id,
                "expected_state_content_sha256": "d" * 64,
                "finding_ids": [finding_id],
            },
        )
        assert status == 201, proposal
        assert proposal["finding_ids"] == [finding_id]
        assert set(proposal["paths"].values()) == {
            f".factory/repair-scopes/{proposal['scope_id']}.json",
            f".factory/repair-scopes/{proposal['scope_id']}.md",
            f".factory/repair-scopes/{proposal['scope_id']}.mmd",
        }
        saved = json.loads((tmp_path / proposal["paths"]["json"]).read_text())
        assert saved["finding_ids"] == [finding_id]
        assert saved["authority"]["patch_apply"] is False
    finally:
        conn.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_request_studio_audit_pause_preserves_bound_state(tmp_path, monkeypatch):
    from factoryline import studio

    projection = {
        "run_id": "a" * 32,
        "state_content_sha256": "b" * 64,
        "observed_state": "RUNNING",
    }
    monkeypatch.setattr(studio, "deep_scan_projection", lambda root: (projection, None))
    calls = []

    def pause(root, run_id):
        calls.append((root, run_id))
        return {"run_id": run_id, "state": "PAUSE_REQUESTED"}

    monkeypatch.setattr(studio, "pause_deep_run", pause)
    payload = {
        "run_id": projection["run_id"],
        "expected_state_content_sha256": projection["state_content_sha256"],
    }
    assert studio.request_studio_audit_pause(tmp_path, payload) == {
        "run_id": projection["run_id"],
        "state": "PAUSE_REQUESTED",
    }
    assert calls == [(tmp_path, projection["run_id"])]
    for changed in ({**payload, "run_id": "c" * 32}, {**payload, "extra": True}):
        with pytest.raises(StudioRequestError):
            studio.request_studio_audit_pause(tmp_path, changed)
    projection["observed_state"] = "PAUSE_REQUESTED"
    with pytest.raises(StudioRequestError, match="AUDIT_NOT_RUNNING"):
        studio.request_studio_audit_pause(tmp_path, payload)
    assert calls == [(tmp_path, projection["run_id"])]


def test_studio_audit_refresh_preserves_selection_and_focus(tmp_path: Path):
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required for the Studio JavaScript execution profile")
    script = tmp_path / "audit-refresh.cjs"
    script.write_text(
        r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
class Element {
  constructor(tag) { this.tag = tag; this.children = []; this.checked = false; }
  set textContent(value) { this.text = value; this.children = []; }
  setAttribute() {}
  append(...items) { this.children.push(...items); }
  appendChild(item) { this.append(item); }
  prepend(item) { this.children.unshift(item); }
  replaceChildren(...items) { this.children = items; }
  addEventListener() {}
  querySelectorAll() {
    return this.children.flatMap(item => [
      ...(item.tag === 'input' && item.checked ? [item] : []),
      ...item.querySelectorAll()
    ]);
  }
  querySelector() { return this.querySelectorAll()[0]; }
}
const grid = new Element('grid');
const document = { querySelector: () => grid, createElement: tag => new Element(tag) };
let refresh, fail = false;
let projection = {run_id: 'run-1', state_content_sha256: 'hash-1', state: 'INCOMPLETE',
  observed_state: 'INCOMPLETE', repair_tasks: [{finding_id: 'finding-1',
    rule_id: 'rule', path: 'src/a.py', severity: 'HIGH', remediation: 'Review'}]};
const context = {document, token: 'local-test', window: {setInterval: fn => {refresh = fn;}},
  fetch: async () => {if (fail) throw new Error('offline');
    return {ok: true, json: async () => structuredClone(projection)};}};
const inputs = element => element.children.flatMap(child =>
  [...(child.tag === 'input' ? [child] : []), ...inputs(child)]);
const settle = () => new Promise(resolve => setImmediate(resolve));
(async () => {
  vm.runInNewContext(fs.readFileSync(process.argv[2], 'utf8'), context);
  await settle();
  const box = inputs(grid)[0];
  assert.ok(box);
  box.checked = true;
  document.activeElement = box;
  await refresh();
  assert.equal(inputs(grid)[0], box, 'unchanged projection must retain DOM identity');
  assert.equal(box.checked, true, 'selection must survive the polling interval');
  assert.equal(document.activeElement, box, 'polling must not replace focused input');
  projection.state_content_sha256 = 'hash-2';
  await refresh();
  assert.notEqual(inputs(grid)[0], box, 'changed evidence must invalidate selection');
  assert.equal(inputs(grid)[0].checked, false);
  fail = true;
  await refresh();
  fail = false;
  await refresh();
  assert.equal(inputs(grid).length, 1, 'same projection must render after recovery');
  process.stdout.write(JSON.stringify(inputs(grid).map(item => item.checked)));
})().catch(error => {console.error(error); process.exitCode = 1;});
""",
        encoding="utf-8",
    )
    asset = Path(__file__).parents[1] / "factoryline" / "studio_audit.js"
    recovered = subprocess.run(
        [node, str(script), str(asset)], check=True, timeout=10, capture_output=True
    )
    # Also prove the async refresh reached recovery before Node exited.
    assert json.loads(recovered.stdout) == [False]


def test_studio_audit_active_pause_state_and_package_asset_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from factoryline import studio

    running = {
        "state": "INCOMPLETE",
        "run_id": "a" * 32,
        "state_content_sha256": "b" * 64,
        "observed_state": "RUNNING",
        "repair_tasks": [{"finding_id": "c" * 64}],
    }
    monkeypatch.setattr(studio, "deep_scan_projection", lambda _root: (running, None))
    with pytest.raises(StudioRequestError, match="AUDIT_ACTIVE"):
        studio.prepare_studio_repair_scope(
            tmp_path,
            {
                "run_id": running["run_id"],
                "expected_state_content_sha256": running["state_content_sha256"],
                "finding_ids": ["c" * 64],
            },
        )
    package_data = Path("pyproject.toml").read_text(encoding="utf-8")
    manifest = Path("MANIFEST.in").read_text(encoding="utf-8")
    asset = Path(studio.__file__).with_name("studio_audit.js")
    assert asset.is_file() and asset.stat().st_size <= 6500
    assert (
        "studio_audit.js" in package_data and "factoryline/studio_audit.js" in manifest
    )


def test_context_value_reports_unknowns_without_promising_target(tmp_path):
    value = studio_dashboard(tmp_path)["context_engine"]
    assert value["schema"] == "factory.studio.context-value.v1"
    assert value["target_latency_reduction"] == 0.5
    assert value["observed_latency_reduction"] is None
    assert value["observed_cost_delta"] is None
    assert "target, not an observed result" in value["claim_boundary"]
    assert value["next_action"]


def test_context_value_projects_only_finite_aggregate_fields(tmp_path, monkeypatch):
    from factoryline.studio import _context_engine_value, _studio_html

    monkeypatch.setattr(
        "factoryline.context_efficiency.context_efficiency_status",
        lambda root: {
            "state": "READY",
            "packet_count": 2,
            "cache_hits": 3,
            "paired_sample_count": 4,
            "observed_latency_reduction": 0.25,
            "observed_cost_delta": -0.03,
            "observed_token_delta": float("nan"),
            "estimated_tokens": True,
            "packets": [{"excerpt": "private body"}],
        },
    )
    value = _context_engine_value(tmp_path)
    assert value["observed_latency_reduction"] == 0.25
    assert value["observed_cost_delta"] == -0.03
    assert value["observed_token_delta"] is None
    assert value["estimated_tokens"] is None
    assert "private body" not in json.dumps(value)
    page = _studio_html("local-token")
    assert "Context engine: measured user value" in page
    assert 'aria-live="polite"' in page
    assert "renderContextValue(payload.context_engine)" in page
    assert "renderContextValue({state:'UNAVAILABLE'})" in page


def test_dashboard_lists_prior_measured_runs_without_inferring_success(tmp_path: Path):
    ledger = MeterLog(tmp_path)
    ledger.record(
        StageTiming(
            module="spec",
            stage="validate",
            wall_ms=125,
            model_calls=0,
            tokens_in=0,
            tokens_out=0,
            ok=True,
            feature="approval-tracker",
            run_id="run-earlier",
            recorded_at="2026-08-18T10:00:00+00:00",
        )
    )
    ledger.record(
        StageTiming(
            module="verify",
            stage="tests",
            wall_ms=250,
            model_calls=1,
            tokens_in=40,
            tokens_out=20,
            ok=False,
            feature="approval-tracker",
            run_id="run-latest",
            recorded_at="2026-08-18T11:00:00+00:00",
        )
    )

    runs = studio_dashboard(tmp_path)["recent_runs"]

    assert [item["run_id"] for item in runs] == ["run-latest", "run-earlier"]
    assert runs[0]["outcome"] == "failed_stage_observed"
    assert runs[0]["tokens"] == 60
    assert runs[0]["cost_usd"] is None


def test_studio_contains_output_and_forbids_promotion(tmp_path: Path):
    result = create_from_studio(
        tmp_path,
        {
            "action": "create",
            "target": "worker",
            "prompt": "Build a deterministic inbox worker.",
            "name": "inbox-worker",
            "deployment_profile": "container-host",
        },
    )
    assert result["studio_marker"] == "STUDIO_CONTAINED"
    assert Path(result["out_dir"]).parent == tmp_path.resolve()
    assert result["deployment"]["selected_profile_id"] == "container-host"
    assert result["deployment"]["external_effects_authorized"] is False

    with pytest.raises(StudioRequestError, match="PATH_REJECTED"):
        create_from_studio(
            tmp_path,
            {
                "action": "create",
                "target": "worker",
                "prompt": "Build another worker.",
                "name": "../escaped",
            },
        )
    with pytest.raises(StudioRequestError, match="ACTION_FORBIDDEN"):
        create_from_studio(tmp_path, {"action": "publish"})
    assert not (tmp_path.parent / "escaped").exists()


def test_studio_compiles_a_contained_supervised_product_mission(tmp_path: Path):
    from factoryline.assembly import _forge_product_intent, _forge_product_intent_blocks
    from test_product_missions import PRD

    result = create_product_mission_from_studio(
        tmp_path,
        {
            "action": "product-mission",
            "prompt": PRD,
            "name": "signal-desk",
            "executor": "codex",
            "owner": "product-owner",
            "resolution_mode": "auto_resolve_safe",
        },
    )
    assert result["studio_marker"] == "STUDIO_PRODUCT_MISSION_CONTAINED"
    assert result["mission"]["approval_state"] == "required_before_execution"
    assert result["mission"]["authority"]["merge"] is False
    assert result["approval"]["state"] == "ready_for_human_decision"
    assert result["approval"]["authority_after_approval"]["deploy"] is False
    assert result["resolution"]["mode"] == "auto_resolve_safe"
    assert Path(result["mission"]["path"]).is_relative_to(tmp_path)
    draft = result["mission"]["spec_draft"]
    assert draft["intent_sha256"] == result["mission"]["task_packet"]["packet_sha256"]
    assert draft["next_argv"] == [
        "specline",
        "strict",
        result["mission"]["id"],
        "--root",
        str(tmp_path),
    ]
    contents = (tmp_path / draft["path"]).read_text(encoding="utf-8")
    assert "Status: draft" in contents
    assert draft["intent_sha256"] in contents
    assert all(
        row["statement"] in contents
        for row in result["mission"]["task_packet"]["requirements"]
    )
    binding = {}
    _forge_product_intent(tmp_path, result["mission"]["id"], binding)
    assert binding["product_intent_sha256"] == draft["intent_sha256"]
    spec = tmp_path / draft["path"]
    spec.write_text(
        contents.replace(draft["intent_sha256"], "0" * 64), encoding="utf-8"
    )
    report = {"stages": []}
    assert _forge_product_intent_blocks(
        tmp_path, result["mission"]["id"], report, binding
    )
    assert report["halted_at"] == "specline:intent"
    spec.write_text(contents, encoding="utf-8")

    decision = decide_product_mission_from_studio(
        tmp_path,
        {
            "action": "mission-decision",
            "mission": result["mission"]["path"],
            "owner": "product-owner",
            "decision": "approved_execution",
            "rationale": "The bounded mission and budget are ready.",
        },
    )
    assert decision["execution_authorized"] is True
    assert decision["authority"]["merge"] is False

    dashboard = studio_dashboard(tmp_path)
    assert dashboard["products"][0]["journeys"]
    assert dashboard["slice_queue"][0]["priority"] >= 0
    assert ".factory/worktrees/" in dashboard["missions"][0]["worktree"].replace(
        "\\", "/"
    )
    assert dashboard["missions"][0]["branch"].startswith("codex/")
    assert dashboard["proof_timeline"][0]["requirement_id"]
    assert dashboard["receipt_comparison"]["status"] == "insufficient_runs"


def test_approved_studio_mission_returns_exact_bound_agent_handoff(tmp_path: Path):
    from test_product_missions import PRD

    planned = create_product_mission_from_studio(
        tmp_path,
        {
            "action": "product-mission",
            "prompt": PRD,
            "name": "handoff-proof",
            "executor": "codex",
            "owner": "owner",
        },
    )
    mission_path = Path(planned["mission"]["path"])
    source = json.loads(mission_path.read_bytes())
    decision = decide_product_mission_from_studio(
        tmp_path,
        {
            "action": "mission-decision",
            "mission": str(mission_path),
            "owner": "owner",
            "decision": "approved_execution",
            "rationale": "Implement this bounded slice.",
        },
    )
    handoff = decision["agent_handoff"]
    assert (
        handoff["candidate_binding"]["bind_command"] == "factory mission bind-candidate"
    )
    assert (
        handoff["candidate_binding"]["verify_command"]
        == "factory mission verify-candidate"
    )
    assert handoff["candidate_binding"]["operator_input_required"] is False
    assert handoff["candidate_binding"]["execution_authorized"] is False
    assert handoff["task_packet"] == source["task_packet"]
    assert handoff["mission"] == decision["mission"]
    assert handoff["decision"]["sha256"] == decision["decision_sha256"]
    assert handoff["executor"] == "codex"
    assert handoff["dispatched"] is False
    assert handoff["state"] == "approved_needs_candidate_binding"
    assert (
        handoff["candidate_binding"]["repair_command"]
        == "factory mission execute-repair"
    )
    assert "Separate exact" in handoff["candidate_binding"]["repair_prerequisite"]
    guidance = handoff["acceptance_guidance"]
    assert len(guidance["starter_scenarios"]) == 5
    assert "reload" in guidance["starter_scenarios"][2].lower()
    assert "account or workspace" in guidance["custom_scenarios"]
    assert any("disposable test data" in step for step in guidance["protocol"])
    assert any("exact candidate" in step for step in guidance["protocol"])
    assert any("Invalidate prior results" in step for step in guidance["protocol"])
    assert handoff["verify_argv"] == [
        "factory",
        "mission",
        "verify",
        str(mission_path),
        "--json",
    ]
    assert "exact permitted paths" in handoff["instructions"][1]
    persisted = json.loads(Path(decision["path"]).read_bytes())
    assert "agent_handoff" not in persisted


def test_studio_handoff_requires_approval_and_exact_mission_bytes():
    from factoryline.studio import _mission_agent_handoff

    assert (
        _mission_agent_handoff(Path("mission.json"), b"", {"decision": "deferred"})
        is None
    )
    assert (
        _mission_agent_handoff(Path("mission.json"), b"", {"decision": "rejected"})
        is None
    )
    with pytest.raises(StudioRequestError, match="MISSION_INPUT_DRIFT"):
        _mission_agent_handoff(
            Path("mission.json"),
            b"changed",
            {
                "decision": "approved_execution",
                "mission": {"file_sha256": "0" * 64},
            },
        )


def test_studio_handoff_ui_is_explicit_readonly_and_never_dispatches():
    from factoryline.studio import _studio_html

    page = _studio_html("token")
    assert "renderAgentHandoff(payload.agent_handoff)" in page
    assert "Nothing has been dispatched" in page
    assert "input.readOnly=true" in page
    assert "input.value=JSON.stringify(handoff,null,2)" in page
    assert "input.onclick=()=>input.select()" in page
    assert "Beginner acceptance checks:" in page
    assert "Build success is not proof that your app works." in page
    assert "Approve this exact" in page
    assert "guidedButton('Run'" not in page


def test_guided_resume_renders_restored_agent_handoff():
    from factoryline.studio import _studio_html

    page = _studio_html("token")
    render_guided = page.split("function renderGuided(payload)", 1)[1].split(
        "async function confirmGuided", 1
    )[0]
    assert "renderAgentHandoff(payload.agent_handoff)" in render_guided


def test_studio_mission_decision_uses_inline_required_rationale():
    from factoryline.studio import _studio_html

    page = _studio_html("token")
    decision_function = page.split("async function decideMission(decision)", 1)[
        1
    ].split("function renderAgentHandoff", 1)[0]
    assert "window.prompt(" not in decision_function
    assert "rationaleLabel.htmlFor='mission-rationale'" in page
    assert "rationaleInput.maxLength=4000" in page
    assert "Explain this decision before continuing" in page
    assert "rationaleInput.oninput=()=>rationaleInput.setCustomValidity('')" in page


def test_studio_decision_serializes_requests_and_ignores_stale_responses():
    from factoryline.studio import _studio_html

    page = _studio_html("token")
    action = page.split("async function decideMission(decision)", 1)[1].split(
        "function renderAgentHandoff", 1
    )[0]
    assert "if(missionDecisionBusy||!currentMission||!rationaleInput)return" in action
    assert "generation!==guidedGeneration||currentMission!==mission" in action
    assert "finally{missionDecisionBusy=false" in action
    assert "DECISION_STATUS_UNKNOWN" in action
    assert "may have been recorded" in action


def test_dashboard_mission_decisions_use_an_in_page_rationale_form():
    from factoryline.studio import _studio_html

    page = _studio_html("token")
    interaction = page.split("function dashboardDecisionReasons", 1)[1].split(
        "async function decideMission(decision)", 1
    )[0]
    assert all(call not in interaction for call in ("window.prompt(", "window.alert("))
    open_action = page.split("function decideDashboardMission", 1)[1].split(
        "function cancelDashboardMissionDecision", 1
    )[0]
    assert "fetch(" not in open_action
    assert "Choose a starting point" in interaction
    assert "Write a custom reason" in interaction
    assert "Confirm decision" in interaction
    assert "Cancel" in interaction
    assert "I reviewed the bounded scope and budget" in interaction
    assert "I need more information before deciding." in interaction
    assert "The scope or risk is not acceptable as written." in interaction


def test_delivery_evidence_is_explicit_and_token_gated(tmp_path: Path):
    from factoryline.appforge_mobile_evidence import verify_mobile_evidence
    from test_appforge_mobile_evidence import _strict_mobile_fixture

    candidate, contract, evidence = _strict_mobile_fixture(tmp_path)
    path = Path(".factory/appforge/mobile-evidence.json")
    assert verify_mobile_evidence(tmp_path, candidate, contract, evidence, path)["ok"]
    server, token = create_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def get(endpoint, session=None):
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        headers = {"X-Factory-Studio-Token": session} if session else {}
        try:
            connection.request("GET", endpoint, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    try:
        status, shell = get("/")
        assert status == 200 and b"Check release evidence" in shell
        assert get("/api/delivery-evidence")[0] == 403
        status, raw = get("/api/delivery-evidence", token)
        payload = json.loads(raw)
        assert status == 200 and payload["state"] == "verified"
        assert payload["delivery_evidence"]["path"] == path.as_posix()
        (tmp_path / "release.apk").write_bytes(b"changed fixture")
        status, raw = get("/api/delivery-evidence", token)
        payload = json.loads(raw)
        assert status == 200 and payload["state"] == "blocked"
        assert payload["delivery_evidence"] is None
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_dashboard_refresh_coalesces_clears_failures(tmp_path: Path):
    import shutil
    import subprocess
    from factoryline.studio import _studio_html

    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required for the Studio JavaScript execution profile")
    page = _studio_html("local-test")
    source = tmp_path / "dashboard.js"
    source.write_text(
        page[
            page.index("let dashboardMissionSnapshot=[];") : page.index(
                "function addText("
            )
        ]
        + page[
            page.index("function cancelDashboardMissionDecision()") : page.index(
                "async function decideMission(decision)"
            )
        ],
        encoding="utf-8",
    )
    script = tmp_path / "dashboard-refresh.cjs"
    script.write_text(
        r"""
const A=require('node:assert/strict'),F=require('node:fs'),V=require('node:vm');
class E{constructor(tag='div'){this.tag=tag;this.children=[];this.attrs={};this.disabled=false;this.value=''}set textContent(v){this.text=v;this.children=[]}setAttribute(k,v){this.attrs[k]=v}append(...xs){xs.forEach(x=>{x.parentElement=this;this.children.push(x)})}appendChild(x){this.append(x)}walk(){return [this,...this.children.flatMap(x=>x.walk())]}querySelectorAll(q){let ns=this.walk().slice(1),tags=q.includes(':is(')?['button','select','textarea']:q.includes('textarea')?['textarea']:q.includes('select')?['select']:q.includes('button')?['button']:[];return ns.filter(x=>tags.includes(x.tag)||q.includes('.dashboard-decision-form')&&x.className==='dashboard-decision-form'||q.includes('[role=')&&x.attrs.role==='alert')}querySelector(q){return this.querySelectorAll(q)[0]||null}}
const root=new E(),grid=new E(),activity=new E(),list=new E();grid.className='dash-grid';list.id='activity-list';activity.append(list);grid.append(activity);root.append(grid);const approval=new E();approval.id='approval-list';grid.append(approval);for(const id of ['stat-stages','stat-first-pass','stat-runs','stat-flow','context-value-next']){let x=new E();x.id=id;root.append(x)}
const doc={getElementById:id=>root.walk().find(x=>x.id===id)||null,createElement:t=>new E(t),querySelector:q=>q.includes('.dash-grid')?grid:root.querySelector(q),querySelectorAll:q=>approval.querySelectorAll(q)};
let timer,calls=[],pending=[],rendered={};const ctx={document:doc,token:'local-test',mode:'dashboard',setInterval:f=>timer=f,rows:(id,x)=>rendered[id]=x,textValue:x=>x==null?'not available':String(x),fetch:(url,options)=>{calls.push({url,options});return new Promise((resolve,reject)=>pending.push({url,options,resolve,reject}))}};
const payload=(feature='fresh-proof',extra=false)=>({meter:{summary:{stages_measured:7,flow:{}},activity:{}},savings:{},missions:[{path:'m1',id:'m1',decision:'awaiting_owner'},...(extra?[{path:'m2',id:'m2',decision:'awaiting_owner'}]:[])],products:[],slice_queue:[],proof_timeline:[{requirement_id:feature,slice_id:'s',mission_id:'m'}],receipt_comparison:{status:'pending'},packs:[],authority:{},live_activity:{available:true,status:'active',feature},recent_runs:[{feature}]});
const take=url=>{let i=pending.findIndex(x=>x.url===url);A.notEqual(i,-1,url);return pending.splice(i,1)[0]};
(async()=>{const api=V.runInNewContext(F.readFileSync(process.argv[2],'utf8')+'\n({refresh:()=>refreshDashboard(),sequence:()=>dashboardRefreshSequence,choose:()=>{dashboardDecisionDraft={item:dashboardMissionSnapshot[0],decision:"approved_execution",rationale:""};approvalRows(dashboardMissionSnapshot)},draft:()=>dashboardDecisionDraft,clear:()=>{dashboardDecisionDraft=null;approvalRows(dashboardMissionSnapshot)}})',ctx);V.runInNewContext('studioMemoryAutoRefresh=false',ctx);let first=api.refresh();timer();A.equal(calls.length,1);take('/api/dashboard').reject(Error('offline'));await first;A.ok(doc.getElementById('previous-run-list'));A.match(rendered['previous-run-list'][0][1],/offline/);
let good=api.refresh();take('/api/dashboard').resolve({ok:true,json:async()=>payload()});await good;A.equal(doc.getElementById('stat-stages').text,'7');A.equal(rendered['proof-list'][0][0],'fresh-proof -> s -> m');let auto=doc.getElementById('dashboard-auto-refresh');auto.onclick({currentTarget:auto});A.equal(auto.attrs['aria-pressed'],'false');
api.choose();let form=approval.querySelector('.dashboard-decision-form'),area=form.querySelector('textarea');area.value='draft';area.oninput();let delayed=api.refresh(),seq=api.sequence();api.draft().uncertain=true;api.draft().uncertainAfter=seq;take('/api/dashboard').resolve({ok:true,json:async()=>payload()});await delayed;A.equal(api.draft().uncertain,true);let later=api.refresh();take('/api/dashboard').resolve({ok:true,json:async()=>payload()});await later;A.equal(api.draft().uncertain,false);A.equal(api.draft().rationale,'draft');api.clear();
api.choose();form=approval.querySelector('.dashboard-decision-form');area=form.querySelector('textarea');area.value='approved';area.oninput();let submitted=form.querySelector('button').onclick(),post=take('/api/mission-decision');A.equal(post.options.headers['X-Factory-Studio-Token'],'local-test');let read=api.refresh();take('/api/dashboard').resolve({ok:true,json:async()=>payload('after-submit',true)});await read;A.ok(approval.querySelectorAll(':is(button,select,textarea)').every(x=>x.disabled));post.resolve({ok:true,status:200,json:async()=>({})});await new Promise(setImmediate);let after=take('/api/dashboard');after.resolve({ok:true,json:async()=>payload()});await submitted;A.ok(approval.querySelectorAll(':is(button,select,textarea)').some(x=>x.tag==='button'&&!x.disabled));
api.choose();form=approval.querySelector('.dashboard-decision-form');area=form.querySelector('textarea');area.value='retry-safe';area.oninput();submitted=form.querySelector('button').onclick();post=take('/api/mission-decision');read=api.refresh();take('/api/dashboard').reject(Error('telemetry down'));await read;post.resolve({ok:false,status:400,json:async()=>({code:'BAD',message:'definite rejection'})});await submitted;A.ok(approval.querySelectorAll(':is(button,select,textarea)').every(x=>x.disabled));A.equal(api.draft().rationale,'retry-safe');A.equal(doc.getElementById('dashboard-stop').disabled,true);A.match(rendered['proof-list'][0][1],/telemetry down/);
console.log('STUDIO_HARNESS_COMPLETE')})().catch(e=>{console.error(e);process.exitCode=1});
""",
        encoding="utf-8",
    )
    result = subprocess.run(
        [node, str(script), str(source)], capture_output=True, text=True, timeout=30
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().endswith("STUDIO_HARNESS_COMPLETE")


def test_dashboard_decision_uncertainty_requires_refresh_before_retry():
    from factoryline.studio import _studio_html

    page = _studio_html("token")
    uncertain = page.split("function markDashboardDecisionUncertain", 1)[1].split(
        "let missionDecisionBusy", 1
    )[0]
    approval_rows = page.split("function approvalRows(missions,refreshId)", 1)[1].split(
        "function dashboardDecisionReasons", 1
    )[0]
    cancel = page.split("function cancelDashboardMissionDecision()", 1)[1].split(
        "function showDashboardDecisionError", 1
    )[0]
    assert "response.status>=500" in uncertain
    assert "dashboardDecisionDraft.uncertain=true" in uncertain
    assert "uncertainAfter=dashboardRefreshSequence" in uncertain
    assert (
        "Refresh the dashboard and inspect the saved decision before retrying."
        in uncertain
    )
    assert "if(!current)return" in approval_rows
    assert "current.decision!=='awaiting_owner'" in approval_rows
    assert "refreshId<=dashboardDecisionDraft.uncertainAfter" in approval_rows
    assert "approvalRows(dashboardMissionSnapshot);refreshDashboard()" in cancel


def test_studio_gap_feedback_is_actionable_and_never_auto_invents_product_facts(
    tmp_path: Path,
):
    result = create_product_mission_from_studio(
        tmp_path,
        {
            "action": "product-mission",
            "prompt": "# Idea\n\nA useful dashboard.",
            "name": "idea",
            "resolution_mode": "auto_resolve_safe",
        },
    )
    assert result["status"] == "needs_input"
    assert result["resolution"]["status"] == "human_input_required"
    assert result["resolution"]["auto_resolved"] == []
    assert all(
        item["next_action"] and item["approval_required"]
        for item in result["resolution"]["items"]
    )
    assert "cannot be invented" in result["resolution"]["why_auto_stopped"]


def test_studio_guided_prd_requires_bound_confirmation_before_mission_compile(
    tmp_path: Path,
):
    from test_product_missions import PRD
    from factoryline.studio import product_grill_from_studio

    draft = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": PRD,
            "name": "guided-demo",
            "mode": "quick",
        },
    )
    assert draft["status"] == "ready_for_confirmation"
    assert draft["confirmation_required"] is True
    with pytest.raises(StudioRequestError, match="CONFIRMATION_REQUIRED"):
        product_grill_from_studio(
            tmp_path,
            {
                "action": "product-grill-confirm",
                "session_path": draft["session"]["path"],
                "session_sha256": draft["session"]["session_sha256"],
                "confirmed": False,
            },
        )
    confirmed = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-confirm",
            "session_path": draft["session"]["path"],
            "session_sha256": draft["session"]["session_sha256"],
            "confirmed": True,
        },
    )
    compiled = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-guided-compile",
            "confirmation_path": confirmed["confirmation"]["path"],
            "confirmation_sha256": confirmed["confirmation"]["sha256"],
            "owner": "product-owner",
            "executor": "manual",
            "resolution_mode": "human_approval",
        },
    )
    assert compiled["studio_marker"] == "STUDIO_PRODUCT_MISSION_CONTAINED"
    assert compiled["guided_source_sha256"] == draft["source_sha256"]
    assert compiled["mission"]["approval_state"] == "required_before_execution"
    with pytest.raises(StudioRequestError, match="CONFIRMATION_BINDING_INVALID"):
        product_grill_from_studio(
            tmp_path,
            {
                "action": "product-guided-compile",
                "confirmation_path": confirmed["confirmation"]["path"],
                "confirmation_sha256": "0" * 64,
                "owner": "product-owner",
                "executor": "manual",
                "resolution_mode": "human_approval",
            },
        )
    session_document = json.loads(
        (tmp_path / Path(draft["session"]["path"])).read_text(encoding="utf-8")
    )
    (tmp_path / Path(session_document["source_path"])).write_text(
        PRD + "\nChanged after confirmation.\n", encoding="utf-8"
    )
    with pytest.raises(StudioRequestError, match="SOURCE_BINDING_INVALID"):
        product_grill_from_studio(
            tmp_path,
            {
                "action": "product-guided-compile",
                "confirmation_path": confirmed["confirmation"]["path"],
                "confirmation_sha256": confirmed["confirmation"]["sha256"],
            },
        )


def test_guided_resume_restores_verified_approval_and_handoff(tmp_path: Path):
    from test_product_missions import PRD
    from factoryline.studio import product_grill_from_studio

    draft = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": PRD,
            "name": "resume-ok",
            "mode": "quick",
        },
    )
    confirmed = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-confirm",
            "session_path": draft["session"]["path"],
            "session_sha256": draft["session"]["session_sha256"],
            "confirmed": True,
        },
    )
    mission = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-guided-compile",
            "confirmation_path": confirmed["confirmation"]["path"],
            "confirmation_sha256": confirmed["confirmation"]["sha256"],
            "owner": "resume-owner",
            "executor": "manual",
        },
    )
    decide_product_mission_from_studio(
        tmp_path,
        {
            "action": "mission-decision",
            "mission": mission["mission"]["path"],
            "owner": "resume-owner",
            "decision": "approved_execution",
            "rationale": "Resume this approved bounded mission.",
        },
    )
    resumed = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-resume",
            "session_path": draft["session"]["path"],
            "session_sha256": draft["session"]["session_sha256"],
        },
    )
    assert resumed["agent_handoff"]["mission"]["path"] == mission["mission"]["path"]
    assert resumed["agent_handoff"]["state"] == "approved_needs_candidate_binding"
    assert resumed["agent_handoff"]["dispatched"] is False


def test_guided_resume_ignores_approved_mission_from_other_project(tmp_path: Path):
    from test_product_missions import PRD
    from factoryline.studio import product_grill_from_studio

    current = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": PRD,
            "name": "current-project",
            "mode": "quick",
        },
    )
    other = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": PRD,
            "name": "other-project",
            "mode": "quick",
        },
    )
    assert other["source_sha256"] == current["source_sha256"]
    confirmed = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-confirm",
            "session_path": other["session"]["path"],
            "session_sha256": other["session"]["session_sha256"],
            "confirmed": True,
        },
    )
    mission = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-guided-compile",
            "confirmation_path": confirmed["confirmation"]["path"],
            "confirmation_sha256": confirmed["confirmation"]["sha256"],
            "owner": "other-owner",
            "executor": "manual",
        },
    )
    decide_product_mission_from_studio(
        tmp_path,
        {
            "action": "mission-decision",
            "mission": mission["mission"]["path"],
            "owner": "other-owner",
            "decision": "approved_execution",
            "rationale": "Approve only the other project's bounded mission.",
        },
    )
    resumed = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-resume",
            "session_path": current["session"]["path"],
            "session_sha256": current["session"]["session_sha256"],
        },
    )
    assert "agent_handoff" not in resumed


@pytest.mark.parametrize(
    "sabotage",
    ["decision_tamper", "mission_stale", "wrong_owner", "graph_source_stale"],
)
def test_guided_resume_never_restores_unverified_approval(
    tmp_path: Path, sabotage: str
):
    from test_product_missions import PRD
    from factoryline.studio import product_grill_from_studio

    draft = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": PRD,
            "name": f"resume-{sabotage}",
            "mode": "quick",
        },
    )
    confirmed = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-confirm",
            "session_path": draft["session"]["path"],
            "session_sha256": draft["session"]["session_sha256"],
            "confirmed": True,
        },
    )
    mission = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-guided-compile",
            "confirmation_path": confirmed["confirmation"]["path"],
            "confirmation_sha256": confirmed["confirmation"]["sha256"],
            "owner": "resume-owner",
            "executor": "manual",
        },
    )
    decision = decide_product_mission_from_studio(
        tmp_path,
        {
            "action": "mission-decision",
            "mission": mission["mission"]["path"],
            "owner": "resume-owner",
            "decision": "approved_execution",
            "rationale": "Resume this approved bounded mission.",
        },
    )
    if sabotage == "decision_tamper":
        receipt_path = Path(decision["path"])
        receipt = json.loads(receipt_path.read_bytes())
        receipt["rationale"] = "Tampered without updating the decision hash."
        receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    elif sabotage == "wrong_owner":
        receipt_path = Path(decision["path"])
        receipt = json.loads(receipt_path.read_bytes())
        receipt["owner"] = "other-owner"
        core = {
            key: value
            for key, value in receipt.items()
            if key not in {"decision_sha256", "generated_at"}
        }
        receipt["decision_sha256"] = hashlib.sha256(
            json.dumps(
                core, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        ).hexdigest()
        receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    elif sabotage == "mission_stale":
        mission_path = Path(mission["mission"]["path"])
        mission_path.write_bytes(mission_path.read_bytes() + b" ")
    else:
        graph_path = Path(mission["mission"]["inputs"]["graph_path"])
        source_path = graph_path.parent / "source.md"
        source_path.write_bytes(source_path.read_bytes() + b" tampered")
    resumed = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-resume",
            "session_path": draft["session"]["path"],
            "session_sha256": draft["session"]["session_sha256"],
        },
    )
    assert "agent_handoff" not in resumed


def test_studio_guided_prd_answers_are_explicit_bounded_and_linked(tmp_path: Path):
    from factoryline.studio import product_grill_from_studio

    draft = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": "# Idea\n\nA useful dashboard.",
            "name": "answered-demo",
            "mode": "quick",
        },
    )
    assert draft["status"] == "needs_answers"
    question_id = draft["questions"][0]["id"]
    request = {
        "action": "product-grill-answer",
        "session_path": draft["session"]["path"],
        "session_sha256": draft["session"]["session_sha256"],
        "answers": [
            {
                "question_id": question_id,
                "answer": "The operator must be able to review a prioritized dashboard.",
            }
        ],
    }
    answered = product_grill_from_studio(tmp_path, request)
    assert answered["session"]["session_sha256"] != draft["session"]["session_sha256"]
    assert answered["session"]["path"] != draft["session"]["path"]
    assert question_id not in {item["id"] for item in answered["questions"]}
    session_path = tmp_path / Path(answered["session"]["path"])
    session = json.loads(session_path.read_text(encoding="utf-8"))
    answered_source = tmp_path / Path(session["source_path"])
    assert "## Requirements" in answered_source.read_text(encoding="utf-8")
    assert session["previous"]["path"] == draft["session"]["path"]
    assert session["answers"] == [
        {
            "question_id": question_id,
            "answer": "The operator must be able to review a prioritized dashboard.",
        }
    ]
    with pytest.raises(StudioRequestError, match="QUESTION_ID_INVALID"):
        product_grill_from_studio(
            tmp_path,
            {
                **request,
                "answers": [{"question_id": "Q-NOT-DECLARED", "answer": "invented"}],
            },
        )
    with pytest.raises(StudioRequestError, match="QUESTION_ID_INVALID"):
        product_grill_from_studio(
            tmp_path,
            {
                **request,
                "answers": [
                    {"question_id": question_id, "answer": "one"},
                    {"question_id": question_id, "answer": "two"},
                ],
            },
        )
    with pytest.raises(StudioRequestError, match="ANSWER_INVALID"):
        product_grill_from_studio(
            tmp_path,
            {
                **request,
                "answers": [{"question_id": question_id, "answer": "\ud800"}],
            },
        )


def test_studio_guided_receipts_reject_hash_consistent_bad_shape_and_source_binding(
    tmp_path: Path,
):
    import hashlib

    from test_product_missions import PRD
    from factoryline.studio import product_grill_from_studio

    draft = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": PRD,
            "name": "receipt-shape",
            "mode": "quick",
        },
    )
    session_file = tmp_path / Path(draft["session"]["path"])
    session = json.loads(session_file.read_text(encoding="utf-8"))
    session.pop("project")
    core = {key: value for key, value in session.items() if key != "session_sha256"}
    session["session_sha256"] = hashlib.sha256(
        json.dumps(
            core, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    session_file.write_text(json.dumps(session), encoding="utf-8")
    with pytest.raises(StudioRequestError, match="ARTIFACT_INVALID"):
        product_grill_from_studio(
            tmp_path,
            {
                "action": "product-grill-confirm",
                "session_path": draft["session"]["path"],
                "session_sha256": session["session_sha256"],
                "confirmed": True,
            },
        )

    typed = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": PRD,
            "name": "receipt-type",
            "mode": "quick",
        },
    )
    typed_file = tmp_path / Path(typed["session"]["path"])
    typed_session = json.loads(typed_file.read_text(encoding="utf-8"))
    typed_session["mode"] = []
    typed_core = {
        key: value for key, value in typed_session.items() if key != "session_sha256"
    }
    typed_session["session_sha256"] = hashlib.sha256(
        json.dumps(
            typed_core, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    typed_file.write_text(json.dumps(typed_session), encoding="utf-8")
    with pytest.raises(StudioRequestError, match="SESSION_INVALID"):
        product_grill_from_studio(
            tmp_path,
            {
                "action": "product-grill-confirm",
                "session_path": typed["session"]["path"],
                "session_sha256": typed_session["session_sha256"],
                "confirmed": True,
            },
        )

    bound = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": PRD,
            "name": "receipt-source",
            "mode": "quick",
        },
    )
    bound_file = tmp_path / Path(bound["session"]["path"])
    bound_session = json.loads(bound_file.read_text(encoding="utf-8"))
    changed_source = (
        tmp_path / ".factory" / "studio-guided" / "receipt-source" / "changed.md"
    )
    changed_source.write_text(PRD + "\nAdditional text.", encoding="utf-8")
    changed_bytes = changed_source.read_bytes()
    bound_session["source_path"] = changed_source.relative_to(tmp_path).as_posix()
    bound_session["source_sha256"] = hashlib.sha256(changed_bytes).hexdigest()
    bound_core = {
        key: value for key, value in bound_session.items() if key != "session_sha256"
    }
    bound_session["session_sha256"] = hashlib.sha256(
        json.dumps(
            bound_core, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    bound_file.write_text(json.dumps(bound_session), encoding="utf-8")
    with pytest.raises(StudioRequestError, match="RECEIPT_INVALID"):
        product_grill_from_studio(
            tmp_path,
            {
                "action": "product-grill-confirm",
                "session_path": bound["session"]["path"],
                "session_sha256": bound_session["session_sha256"],
                "confirmed": True,
            },
        )


def test_studio_guided_malformed_grill_and_surrogate_session_fail_closed(
    tmp_path: Path,
):
    from test_product_missions import PRD
    from factoryline.studio import (
        _guided_canonical,
        _guided_digest,
        product_grill_from_studio,
    )

    draft = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": PRD,
            "name": "malformed-grill",
            "mode": "quick",
        },
    )
    session_path = tmp_path / Path(draft["session"]["path"])
    session = json.loads(session_path.read_text(encoding="utf-8"))
    grill_path = tmp_path / Path(session["grill_path"])
    grill = json.loads(grill_path.read_text(encoding="utf-8"))
    grill["source"] = []
    grill_core = {
        key: value
        for key, value in grill.items()
        if key not in {"grill_sha256", "generated_at"}
    }
    grill["grill_sha256"] = _guided_digest(_guided_canonical(grill_core))
    grill_bytes = json.dumps(grill, sort_keys=True).encode("utf-8") + b"\n"
    grill_path.write_bytes(grill_bytes)
    session["grill_sha256"] = _guided_digest(grill_bytes)
    session_core = {
        key: value for key, value in session.items() if key != "session_sha256"
    }
    session["session_sha256"] = _guided_digest(_guided_canonical(session_core))
    session_path.write_text(json.dumps(session), encoding="utf-8")
    with pytest.raises(StudioRequestError, match="RECEIPT_INVALID"):
        product_grill_from_studio(
            tmp_path,
            {
                "action": "product-grill-confirm",
                "session_path": draft["session"]["path"],
                "session_sha256": session["session_sha256"],
                "confirmed": True,
            },
        )

    unicode_draft = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": PRD,
            "name": "surrogate-session",
            "mode": "quick",
        },
    )
    unicode_file = tmp_path / Path(unicode_draft["session"]["path"])
    raw_session = json.loads(unicode_file.read_text(encoding="utf-8"))
    raw_session["project"] = "\ud800"
    unicode_file.write_text(json.dumps(raw_session), encoding="utf-8")
    with pytest.raises(StudioRequestError, match="ARTIFACT_INVALID"):
        product_grill_from_studio(
            tmp_path,
            {
                "action": "product-grill-confirm",
                "session_path": unicode_draft["session"]["path"],
                "session_sha256": unicode_draft["session"]["session_sha256"],
                "confirmed": True,
            },
        )


def test_studio_guided_acceptance_answer_reaches_confirmed_compile(tmp_path: Path):
    from test_product_missions import PRD
    from factoryline.studio import product_grill_from_studio

    prompt = PRD.split("\n## Acceptance\n", 1)[0]
    draft = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": prompt,
            "name": "acceptance-answer",
            "mode": "quick",
        },
    )
    assert [item["id"] for item in draft["questions"]] == ["Q-ACCEPTANCE"]
    scenario = """Scenario: [REQ-LOGIN, REQ-DASH] Review a signal
  Given an authenticated operator has prioritized signals
  When the operator opens the dashboard
  Then the highest-priority signal and its reason are visible

Scenario: [REQ-EXPORT] Export the report
  Given one selected signal
  When the operator exports
  Then a local file contains the selected signal"""
    answered = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-answer",
            "session_path": draft["session"]["path"],
            "session_sha256": draft["session"]["session_sha256"],
            "answers": [{"question_id": "Q-ACCEPTANCE", "answer": scenario}],
        },
    )
    assert answered["status"] == "ready_for_confirmation"
    answered_session = json.loads(
        (tmp_path / Path(answered["session"]["path"])).read_text(encoding="utf-8")
    )
    saved_prd = (tmp_path / Path(answered_session["source_path"])).read_text(
        encoding="utf-8"
    )
    assert "Scenario: [REQ-LOGIN, REQ-DASH] Review a signal" in saved_prd
    assert "- Scenario: [REQ-LOGIN, REQ-DASH] Review a signal" not in saved_prd
    confirmed = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-confirm",
            "session_path": answered["session"]["path"],
            "session_sha256": answered["session"]["session_sha256"],
            "confirmed": True,
        },
    )
    compiled = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-guided-compile",
            "confirmation_path": confirmed["confirmation"]["path"],
            "confirmation_sha256": confirmed["confirmation"]["sha256"],
        },
    )
    assert compiled["studio_marker"] == "STUDIO_PRODUCT_MISSION_CONTAINED"


def test_studio_guided_quick_mode_escalates_remaining_deep_gaps(tmp_path: Path):
    from test_product_missions import PRD
    from factoryline.studio import product_grill_from_studio

    prefix, remainder = PRD.split("\n## Experience states\n", 1)
    acceptance = "\n## Acceptance\n" + remainder.split("\n## Acceptance\n", 1)[1]
    prompt = prefix + acceptance
    quick = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": prompt,
            "name": "quick-escalation",
            "mode": "quick",
        },
    )
    assert quick["status"] == "deep_review_required"
    assert quick["next_action"] == "start_deep_review"
    with pytest.raises(StudioRequestError, match="PRD_UNRESOLVED"):
        product_grill_from_studio(
            tmp_path,
            {
                "action": "product-grill-confirm",
                "session_path": quick["session"]["path"],
                "session_sha256": quick["session"]["session_sha256"],
                "confirmed": True,
            },
        )
    deep = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": prompt,
            "name": "quick-escalation-deep",
            "mode": "deep",
        },
    )
    assert deep["questions"]


def test_legacy_product_endpoint_labels_direct_compile_compatibility(tmp_path: Path):
    from test_product_missions import PRD

    result = create_product_mission_from_studio(
        tmp_path,
        {"action": "product-mission", "prompt": PRD, "name": "legacy-demo"},
    )
    assert result["compatibility_path"] == "legacy-product-mission-v1"


def test_http_studio_spec_draft_requires_token_and_keeps_review_separate(tmp_path):
    pytest.importorskip("specline.scaffold")
    server, token = create_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    payload = {
        "action": "specline-draft",
        "prompt": "Help buyers check refund eligibility",
        "name": "refunds",
    }

    def post(session_token=None):
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        headers = {"Content-Type": "application/json"}
        if session_token:
            headers["X-Factory-Studio-Token"] = session_token
        try:
            connection.request(
                "POST", "/api/product-grill", body=json.dumps(payload), headers=headers
            )
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    try:
        assert post()[0] == 403
        assert not (tmp_path / "specs").exists()
        status, result = post(token)
        assert status == 201 and result["state"] == "draft"
        assert result["spec"] == "specs/refunds.md"
        assert result["plan"] == "plans/refunds.md"
        assert result["next_argv"][:3] == ["specline", "strict", "refunds"]
        spec = (tmp_path / result["spec"]).read_bytes()
        assert b"Help buyers check refund eligibility" in spec
        assert not (tmp_path / ".factory").exists()
        assert post(token)[1]["code"] == "DRAFT_EXISTS"
        assert (tmp_path / result["spec"]).read_bytes() == spec
        payload["name"] = "../external"
        assert post(token)[1]["code"] == "PATH_REJECTED"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http_guided_prd_route_is_token_bound(tmp_path: Path):
    server, token = create_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        connection.request(
            "POST",
            "/api/product-grill",
            body=json.dumps(
                {
                    "action": "product-grill-start",
                    "prompt": "# Product\n\nA dashboard for private team notes.",
                    "name": "http-guided",
                    "mode": "quick",
                }
            ),
            headers={"Content-Type": "application/json"},
        )
        denied = connection.getresponse()
        denied.read()
        assert denied.status == 403
        connection.close()
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        connection.request(
            "POST",
            "/api/product-grill",
            body=json.dumps(
                {
                    "action": "product-grill-start",
                    "prompt": "# Product\n\nA dashboard for private team notes.",
                    "name": "http-guided",
                    "mode": "quick",
                }
            ),
            headers={
                "Content-Type": "application/json",
                "X-Factory-Studio-Token": token,
            },
        )
        response = connection.getresponse()
        result = json.loads(response.read())
        assert response.status == 201
        assert result["schema"] == "factory.studio.guided-prd.v1"
        assert result["confirmation_required"] is True
        assert (
            hashlib.sha256(result["source_text"].encode("utf-8")).hexdigest()
            == result["source_sha256"]
        )
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_studio_guided_ui_consumes_questions_confirmation_compile_and_source_safely():
    from factoryline.studio import _studio_html

    page = _studio_html("session-token")
    assert "fetch('/api/product-grill'" in page
    assert "action:'product-grill-start'" in page
    assert "/api/product/product-mission" not in page
    assert "renderGuided" in page
    assert "sendGuided" in page
    assert "confirmGuided" in page
    assert "compileGuided" in page
    assert "payload.questions" in page
    assert "product-grill-confirm" in page
    assert "product-guided-compile" in page
    assert "payload.source_text" in page
    assert "textContent" in page
    assert "innerHTML" not in page


def test_guided_ui_offers_multiple_choice_and_editable_custom_answers_without_saving():
    from factoryline.studio import _studio_html

    page = _studio_html("session-token")
    assert "guidedAnswerOptions(question)" in page
    assert "Custom answer" in page
    assert "choice.onchange" in page
    assert "input.value=guidedAnswerOptions(question)[Number(choice.value)]" in page
    assert "input.addEventListener('input'" in page
    assert "action:'product-grill-answer'" in page
    assert "guidedButton('Save my answers'" in page
    assert "guidedButton('Confirm this PRD'" in page
    assert "choice.onchange" in page
    change_handler = page.split("choice.onchange=", 1)[1].split(";field.append", 1)[0]
    assert "sendGuided" not in change_handler
    assert "confirmGuided" not in change_handler


def test_guided_ui_question_stepper_keeps_answers_local_until_validated_save():
    from factoryline.studio import _studio_html

    page = _studio_html("session-token")
    assert "guidedStepper(answers,save)" in page
    assert "Question " in page and " of " in page
    assert "Back" in page
    assert "Next" in page
    assert "field.hidden" in page
    assert "validateGuidedAnswer(answers[active].input)" in page
    assert "input.value.trim()" in page
    assert "guidedButton('Save my answers'" in page

    stepper = page.split("function guidedStepper(answers,save)", 1)[1].split(
        "function sendGuided", 1
    )[0]
    assert "guidedButton('Back',()=>show(active-1))" in stepper
    assert (
        "guidedButton('Next question',()=>{if(validateGuidedAnswer(answers[active].input))show(active+1);})"
        in stepper
    )
    assert "sendGuided" not in stepper


def test_http_guided_answer_returns_explicit_answer_source(tmp_path: Path):
    server, token = create_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        headers = {
            "Content-Type": "application/json",
            "X-Factory-Studio-Token": token,
        }
        prompt = "# Product\n\nA dashboard for private team notes."
        connection.request(
            "POST",
            "/api/product-grill",
            body=json.dumps(
                {
                    "action": "product-grill-start",
                    "prompt": prompt,
                    "name": "answer-source",
                    "mode": "quick",
                }
            ),
            headers=headers,
        )
        start = json.loads(connection.getresponse().read())
        question = start["questions"][0]
        answer_text = "Keep notes private and searchable by their owners."
        connection.request(
            "POST",
            "/api/product-grill",
            body=json.dumps(
                {
                    "action": "product-grill-answer",
                    "session_path": start["session"]["path"],
                    "session_sha256": start["session"]["session_sha256"],
                    "answers": [{"question_id": question["id"], "answer": answer_text}],
                }
            ),
            headers=headers,
        )
        answer = json.loads(connection.getresponse().read())
        assert answer_text in answer["source_text"]
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http_surface_requires_session_token_and_enforces_body_limit(tmp_path: Path):
    # Real requests exercise _StudioHandler.do_GET, do_POST, and log_message.
    server, token = create_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        connection.request("GET", "/api/status")
        response = connection.getresponse()
        assert response.status == 200
        status = json.loads(response.read())
        assert status["listener"]["port"] == server.server_port

        connection.request("GET", "/api/dashboard")
        response = connection.getresponse()
        assert response.status == 403
        assert int(response.getheader("Content-Length")) > 0
        response.read()

        connection.request(
            "GET", "/api/dashboard", headers={"X-Factory-Studio-Token": token}
        )
        response = connection.getresponse()
        assert response.status == 200
        dashboard = json.loads(response.read())
        assert dashboard["schema"] == "factory.studio.dashboard.v1"
        assert dashboard["live_activity"]["status"] == "idle"

        connection.request("GET", "/api/savings")
        response = connection.getresponse()
        assert response.status == 403
        response.read()

        connection.request("GET", "/api/developer-memory")
        response = connection.getresponse()
        assert response.status == 403
        response.read()

        connection.request(
            "GET", "/api/developer-memory", headers={"X-Factory-Studio-Token": token}
        )
        response = connection.getresponse()
        assert response.status == 200
        developer_memory = json.loads(response.read())
        assert developer_memory["marker"] == "DEVELOPER_MEMORY_STUDIO_CACHED"
        assert developer_memory["brief"]["authority"]["external_effects"] is False

        connection.request("GET", "/api/graph-ops")
        response = connection.getresponse()
        assert response.status == 403
        response.read()

        connection.request("GET", "/graph-ops")
        response = connection.getresponse()
        assert response.status == 200
        page = response.read().decode("utf-8")
        assert "GRAPH_OPS_VISUAL_ACCESSIBLE" in page
        assert "session-token" not in page

        connection.request(
            "GET", "/api/graph-ops", headers={"X-Factory-Studio-Token": token}
        )
        response = connection.getresponse()
        assert response.status == 200
        graph_ops = json.loads(response.read())
        assert graph_ops["schema"] == "factory.graph-ops.v1"
        assert graph_ops["authority"]["publication"] is False
        assert graph_ops["live_telemetry"]["activity"]["status"] == "idle"
        assert graph_ops["live_telemetry"]["refresh_interval_ms"] == 1000
        assert graph_ops["live_telemetry"]["recent_runs"] == []

        savings_body = json.dumps(
            {
                "action": "savings-record",
                "pair_id": "http-pair",
                "baseline_elapsed_ms": 500,
                "factory_elapsed_ms": 300,
                "baseline_tokens": 50,
                "factory_tokens": 40,
            }
        )
        connection.request(
            "POST",
            "/api/savings",
            body=savings_body,
            headers={
                "Content-Type": "application/json",
                "X-Factory-Studio-Token": token,
            },
        )
        response = connection.getresponse()
        assert response.status == 201
        assert json.loads(response.read())["savings"]["time_saved_ms"] == 200

        connection.request(
            "GET", "/api/savings", headers={"X-Factory-Studio-Token": token}
        )
        response = connection.getresponse()
        assert response.status == 200
        savings = json.loads(response.read())
        assert savings["tokens"]["saved_total"] == 10

        connection.request("GET", "/favicon.ico")
        response = connection.getresponse()
        assert response.status == 204
        assert response.getheader("Content-Length") == "0"
        assert response.read() == b""

        connection.close()
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        body = json.dumps(
            {
                "action": "create",
                "target": "worker",
                "prompt": "Build a worker.",
                "name": "http-worker",
            }
        )
        connection.request(
            "POST",
            "/api/create",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        assert response.status == 403
        assert response.getheader("Connection") == "close"
        token_failure = json.loads(response.read())
        assert token_failure["failure"]["point_of_failure"]
        assert token_failure["failure"]["next_action"]

        connection.close()
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        connection.request(
            "POST",
            "/api/create",
            body=None,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(MAX_BODY_BYTES + 1),
                "X-Factory-Studio-Token": token,
            },
        )
        assert connection.getresponse().status == 413
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_tracker_studio_preview_switches_without_stale_receipts():
    from factoryline.studio import _linear_integration_html

    api = pytest.importorskip("playwright.sync_api")
    seen = []

    def serve(route):
        request = route.request
        if request.method == "GET":
            return route.fulfill(
                content_type="text/html", body=_linear_integration_html("fixture-token")
            )
        assert request.headers["x-factory-studio-token"] == "fixture-token"
        data = request.post_data_json
        seen.append(data)
        state = {
            "status": "CONFIGURED" if data.get("provider") else "CONNECTED",
            "import": "IMPORTED",
            "preview": "PREVIEW",
        }[data["action"]]
        route.fulfill(
            json={
                "state": state,
                "connection": "work",
                "site": "https://demo.atlassian.net",
                "issue": "APP-7",
                "receipt": "proof.json" if state in ("PREVIEW", "IMPORTED") else "",
                "command": "factory issues draft"
                if state == "IMPORTED"
                else "factory issues sync",
                "track": 2,
                "verify": 1,
                "review": int(data.get("provider") == "jira"),
                "head": "abc",
            }
        )

    with api.sync_playwright() as engine:
        if not Path(engine.chromium.executable_path).is_file():
            pytest.skip("Chromium unavailable")
        browser = engine.chromium.launch()
        page = browser.new_page()
        page.route("http://studio.test/**", serve)
        page.goto("http://studio.test/integrations")
        api.expect(page.locator("#result")).to_contain_text("Connected")
        for width, provider, fields in (
            (1280, "linear", {"team": "a" * 36, "done": "b" * 36}),
            (360, "jira", {"project": "app", "kind": "11", "transition": "21"}),
        ):
            page.set_viewport_size({"width": width, "height": 820})
            if provider == "jira":
                page.click('[data-provider="jira"]')
                api.expect(page.locator("#jira-state")).to_contain_text(
                    "demo.atlassian.net"
                )
                api.expect(page.locator("#review-step")).to_be_hidden()
                api.expect(page.locator("#criteria")).to_have_value("")
            page.fill("#ticket", "app-7")
            page.fill("#criteria", " Deliver once\n\nKeep proof ")
            page.click("#ticket-form button")
            api.expect(page.locator("#review-command")).to_contain_text("issues draft")
            assert (
                seen[-1]["criteria"] == ["Deliver once", "Keep proof"]
                and seen[-1]["issue"] == "APP-7"
            )
            api.expect(page.locator("#outcome strong")).to_have_text("APP-7 imported")
            api.expect(page.locator("#review-command")).to_be_hidden()
            page.click("#proof-info summary")
            api.expect(page.locator("#review-command")).to_be_visible()
            if provider == "linear":
                page.click("#manual summary")
            for name, value in fields.items():
                page.fill("#" + name, value)
            api.expect(page.locator("#review-step")).to_be_hidden()
            page.click("#preview-submit")
            api.expect(page.locator("#outcome")).to_contain_text("2 to track")
            api.expect(page.locator("#outcome")).to_have_attribute(
                "data-tone", "review" if provider == "jira" else "pending"
            )
            api.expect(page.locator("#receipt")).to_be_hidden()
            api.expect(page.locator("#copy-preview")).to_be_visible()
            assert seen[-1]["provider"] == provider and "apply" not in seen[-1]
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.fill("#project", "NEXT")
        api.expect(page.locator("#review-step")).to_be_hidden()
        api.expect(page.locator("#receipt")).to_have_text("")
        browser.close()


def test_tracker_studio_secure_preview_and_ticket_import(tmp_path, monkeypatch):
    from contextlib import nullcontext

    from factoryline import integrations, studio

    calls = []
    monkeypatch.setenv("FACTORY_JIRA_EMAIL", "owner@example.invalid")
    monkeypatch.setenv("FACTORY_JIRA_TOKEN", "test-private")
    monkeypatch.setenv("FACTORY_JIRA_SITE", "https://demo.atlassian.net/")
    monkeypatch.setattr(
        integrations, "linear_connection_status", lambda alias: {"state": "CONNECTED"}
    )
    monkeypatch.setattr(
        integrations, "use_linear_connection", lambda alias: nullcontext()
    )

    def fake_issue(provider, key, site):
        calls.append((provider, key, site))
        return {"key": key, "title": "test-private", "description": "untrusted-data"}

    monkeypatch.setattr(integrations, "_issue_fetch", fake_issue)

    def preview(root, **options):
        assert root == tmp_path and options["apply"] is False and "test" not in options
        calls.append(options)
        return {
            "actions": [
                {"action": "PROPOSE_TRACK", "finding": "test-private"},
                {"action": "PROPOSE_VERIFY_CLOSE"},
            ],
            "state": "PREVIEW",
            "path": "receipt.json",
            "review_required": 0,
            "head": "a" * 40,
            "proof_outcome": "GAP",
        }

    monkeypatch.setattr(integrations, "sync_proof_issues", preview)
    server, token = studio.create_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def post(payload, auth=True, origin=None):
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["X-Factory-Studio-Token"] = token
        if origin:
            headers["Origin"] = origin
        con = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        try:
            con.request(
                "POST",
                "/api/integrations/issues",
                body=json.dumps(payload),
                headers=headers,
            )
            reply = con.getresponse()
            body = reply.read().decode()
            assert all(
                private not in body
                for private in (
                    "owner@example.invalid",
                    "test-private",
                    "untrusted-data",
                )
            )
            return reply.status, json.loads(body)
        finally:
            con.close()

    try:
        jira = {"provider": "jira", "action": "status"}
        assert post(jira, False)[0] == 403
        assert post(jira, origin="https://unknown.example")[0] == 403
        assert post(jira)[1] == {
            "state": "CONFIGURED",
            "site": "https://demo.atlassian.net",
        }
        for invalid in (
            dict(site="https://other.atlassian.net"),
            dict(apply=True),
            dict(action="apply"),
            dict(provider=[]),
            dict(token="unsafe"),
        ):
            assert post({**jira, **invalid})[0] == 400
        assert calls == []
        for base, fields in (
            (jira, dict(project="PROJ", issue_type="21", completed_state="31")),
            (
                dict(provider="linear", connection="work"),
                dict(team="a" * 36, completed_state="b" * 36),
            ),
        ):
            request = {**base, "action": "import", "issue": "APP-1"}
            before = len(calls)
            for invalid in ("text", [" "], [[]], ["too many"] * 65):
                assert post({**request, "criteria": invalid})[0] == 400
            assert post({**request, "issue": "APP-1;other"})[0] == 400
            assert len(calls) == before
            code, row = post({**request, "criteria": ["Deliver once"]})
            assert row["receipt"] in row["command"] and "issues draft" in row["command"]
            assert "--apply" not in row["command"]
            assert code == 201 and row["state"] == "IMPORTED"
            local = json.loads((tmp_path / row["receipt"]).read_bytes())
            assert local["criteria"] == ["Deliver once"]
            assert (
                local["content_trust"] == "UNTRUSTED_DATA"
                and local["execution"] == "NOT_RUN"
            )
            assert calls[-1] == (
                base["provider"],
                "APP-1",
                "" if base["provider"] == "linear" else "https://demo.atlassian.net",
            )
            code, row = post({**base, "action": "preview", **fields})
            assert code == 201 and (row["track"], row["verify"]) == (1, 1)
            assert (
                row["command"].startswith("factory issues sync ")
                and "--apply" not in row["command"]
            )
        with studio._TRACKER_WORK:
            assert post(jira)[0] == 409
        web = dict(provider="jira", action="web-import", tenant="team", issue="APP-12")
        browser_calls = []

        def browser_issue(root, issue, site):
            browser_calls.append((issue, site))
            return {
                "key": issue,
                "title": "untrusted-data",
                "description": "test-private",
            }

        monkeypatch.setattr(integrations, "_jira_web_fetch", browser_issue)
        monkeypatch.setattr(
            integrations, "jira_web_connect", lambda root: {"state": "AUTHORIZED"}
        )
        assert post(dict(jira, action="connect"), False)[0] == 403
        assert post(dict(jira, action="connect"))[1]["state"] == "AUTHORIZED"
        assert post(dict(web, token="test-private"))[0] == 400
        assert post(dict(web, apply="true"))[0] == 400
        assert post(dict(web, tenant="bad.host"))[0] == 422
        assert post(dict(web, issue="bad"))[0] == 422
        assert not browser_calls
        assert post(web)[1]["state"] == "IMPORTED"
        assert browser_calls == [("APP-12", "https://team.atlassian.net")]
        destinations = {
            "provider": "linear",
            "connection": "work",
            "action": "destinations",
        }
        monkeypatch.setattr(integrations, "linear_issue_destinations", lambda alias: [])
        assert post(dict(destinations, team="x"))[0] == 400
        assert post(destinations)[1] == {"state": "DESTINATIONS", "choices": []}
        monkeypatch.setenv(
            "FACTORY_JIRA_SITE", "https://demo.atlassian.net.example.net"
        )
        assert post(jira)[0] == 409
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_linear_studio_requires_local_session_and_reuses_saved_grant(
    tmp_path, monkeypatch
):
    from factoryline import integrations

    calls = []
    grants = {}

    def status(alias):
        return grants.get(alias, {"connection": alias, "state": "NOT_CONNECTED"})

    def connect(alias, *, enable_sync, announce):
        calls.append((alias, enable_sync, announce))
        grants[alias] = {
            "connection": alias,
            "state": "CONNECTED",
            "sync_enabled": enable_sync,
            "access_token": "fixture-token-must-stay-out",
        }

    monkeypatch.setattr(integrations, "linear_connection_status", status)
    monkeypatch.setattr(integrations, "connect_linear_connection", connect)
    server, token = create_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    auth = {"X-Factory-Studio-Token": token, "Origin": origin}

    def call(method, path, *, headers=None, payload=None):
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        try:
            body = json.dumps(payload) if payload is not None else None
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            content = response.read().decode()
            return response.status, content
        finally:
            connection.close()

    def post(action, *, alias="work", enable_sync=False, headers=auth):
        code, content = call(
            "POST",
            "/api/integrations/linear",
            headers=headers,
            payload={"connection": alias, "action": action, "enable_sync": enable_sync},
        )
        return code, json.loads(content)

    try:
        for route in ("/", "/integrations", "/graph-ops", "/janitor", "/activity"):
            code, content = call("GET", route, headers={"Host": "untrusted.example"})
            assert code == 403
            assert token not in content
        code, page = call("GET", "/integrations")
        assert code == 200
        assert "Connect Linear" in page
        assert "Request permission to create issues and update their status" in page
        assert token in page
        assert post("connect", headers={})[0] == 403
        assert post("connect", headers={**auth, "Host": "untrusted.example"})[0] == 403
        assert (
            post("connect", headers={**auth, "Origin": "https://untrusted.example"})[0]
            == 403
        )
        assert post("connect", enable_sync="true")[0] == 400
        assert post("status")[1]["state"] == "NOT_CONNECTED"
        assert not calls
        assert post("connect") == (
            201,
            {"connection": "work", "state": "CONNECTED", "sync_enabled": False},
        )
        assert post("status")[1]["state"] == "CONNECTED"
        assert post("connect")[0] == 409
        assert post("connect", alias="sync", enable_sync=True) == (
            201,
            {"connection": "sync", "state": "CONNECTED", "sync_enabled": True},
        )
        assert calls == [("work", False, False), ("sync", True, False)]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_studio_route_contract_golden_preserves_public_and_token_bound_surfaces(
    tmp_path: Path,
):
    """Keep the externally visible Studio route, token, and error contract stable."""
    from test_runtime_audit import _fixture, _write_report

    _write_report(tmp_path, _fixture(tmp_path))
    server, token = create_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def get(
        path: str, headers: dict[str, str] | None = None
    ) -> tuple[int, str, str | None]:
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        connection.request("GET", path, headers=headers or {})
        response = connection.getresponse()
        body = response.read().decode("utf-8")
        content_type = response.getheader("Content-Type")
        connection.close()
        return response.status, body, content_type

    def post(
        path: str, body: dict[str, object], headers: dict[str, str] | None = None
    ) -> tuple[int, dict[str, object], str | None]:
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        connection.request(
            "POST",
            path,
            body=json.dumps(body),
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        response = connection.getresponse()
        payload = json.loads(response.read())
        connection_header = response.getheader("Connection")
        connection.close()
        return response.status, payload, connection_header

    try:
        for path, status, marker in [
            ("/", 200, "FACTORY_DUAL_TRACK_START"),
            ("/?screen=overview", 200, "FACTORY_DUAL_TRACK_START"),
            ("/graph-ops", 200, "GRAPH_OPS_VISUAL_ACCESSIBLE"),
            ("/favicon.ico", 204, ""),
            ("/favicon.ico?cache=1", 404, "NOT_FOUND"),
            ("/unknown", 404, "NOT_FOUND"),
        ]:
            actual_status, body, _content_type = get(path)
            assert (actual_status, marker in body) == (status, True)

        protected_schemas = {
            "/api/dashboard": "factory.studio.dashboard.v1",
            "/api/savings": "factory.savings-report.public.v1",
            "/api/developer-memory": "factory.studio.developer-memory.v1",
            "/api/graph-ops": "factory.graph-ops.v1",
            "/api/coverage-report": "factory.runtime-coverage.v1",
        }
        for path, schema in protected_schemas.items():
            rejected_status, rejected_body, _content_type = get(path)
            assert (rejected_status, json.loads(rejected_body)["code"]) == (
                403,
                "TOKEN_REQUIRED",
            )
            accepted_status, accepted_body, _content_type = get(
                path, {"X-Factory-Studio-Token": token}
            )
            assert (accepted_status, json.loads(accepted_body)["schema"]) == (
                200,
                schema,
            )
        coverage_status, coverage_body, _coverage_type = get(
            "/api/coverage-report", {"X-Factory-Studio-Token": token}
        )
        coverage = json.loads(coverage_body)
        assert (coverage_status, coverage["state"], coverage["file_count"]) == (
            200,
            "OBSERVED",
            1,
        )
        assert coverage["files"][0]["path"] == "factoryline/demo.py"

        unknown_status, unknown_body, unknown_connection = post(
            "/api/unknown", {}, {"X-Factory-Studio-Token": token}
        )
        assert (unknown_status, unknown_body["code"], unknown_connection) == (
            404,
            "NOT_FOUND",
            "close",
        )
        stopped_status, stopped_body, _stopped_connection = post(
            "/api/activity/stop",
            {"action": "request-stop"},
            {"X-Factory-Studio-Token": token},
        )
        assert (stopped_status, stopped_body["code"]) == (409, "NO_ACTIVE_ASSEMBLY")
        action_status, action_body, _action_connection = post(
            "/api/activity/stop", {}, {"X-Factory-Studio-Token": token}
        )
        assert (action_status, action_body["code"]) == (400, "ACTION_UNSUPPORTED")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_unauthorized_partial_body_has_bounded_drain_deadline(tmp_path: Path):
    server, _token = create_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = socket.create_connection(("127.0.0.1", server.server_port), timeout=2)
    client.settimeout(2)
    started = time.monotonic()
    try:
        client.sendall(
            b"POST /api/create HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 10\r\n"
            b"X-Factory-Studio-Token: wrong-token\r\n\r\n{}"
        )
        response = client.recv(4096)
        assert b" 403 " in response
        assert time.monotonic() - started < 1.5
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http_graph_ops_authorization_requires_token_and_consumes_one_reality_check(
    tmp_path: Path,
):
    from test_adoption_guide import _write

    from factoryline.graph_ops import graph_ops_snapshot
    from factoryline.reality_check import (
        run_reality_check,
        write_reality_check_artifacts,
    )

    receipt = run_reality_check(tmp_path, _write(tmp_path))
    write_reality_check_artifacts(receipt, tmp_path / ".factory" / "reality")
    node_id = next(
        node["id"]
        for node in graph_ops_snapshot(tmp_path)["nodes"]
        if node["kind"] == "reality_check"
    )
    server, token = create_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    now = datetime.now(timezone.utc)
    authorization = {
        "action": "reality_check_execution",
        "id": "http-reality",
        "node_id": node_id,
        "approved_by": "reviewer",
        "rationale": "Run the exact declared behavior once.",
        "expires_at": (now + timedelta(hours=1))
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "confirmation": "AUTHORIZE http-reality",
    }

    def post(path: str, payload: dict, session_token: str) -> tuple[int, dict]:
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        connection.request(
            "POST",
            path,
            body=json.dumps(payload),
            headers={
                "Content-Type": "application/json",
                "X-Factory-Studio-Token": session_token,
            },
        )
        response = connection.getresponse()
        parsed = json.loads(response.read())
        connection.close()
        return response.status, parsed

    try:
        status, rejected = post(
            "/api/graph-ops-authorize", authorization, "wrong-token"
        )
        assert status == 403
        assert rejected["code"] == "TOKEN_REQUIRED"

        status, approved = post("/api/graph-ops-authorize", authorization, token)
        assert status == 201
        assert approved["marker"] == "GRAPH_OPS_HUMAN_AUTHORIZATION_RECORDED"

        status, executed = post(
            "/api/graph-ops-run", {"authorization": approved["path"]}, token
        )
        assert status == 201
        assert executed["marker"] == "GRAPH_OPS_AUTHORIZED_REALITY_CHECK_EXECUTED"
        assert executed["receipt"]["marker"] == "REALITY_CHECK_VERIFIED"

        status, replayed = post(
            "/api/graph-ops-run", {"authorization": approved["path"]}, token
        )
        assert status == 409
        assert replayed["code"] == "GRAPH_AUTHORIZATION_NOT_EXECUTABLE"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_forge_mutants_killed_counts_behavioral_controls_only():
    from factoryline.assembly import _forge_mutants_killed

    exempt = {"passed": True, "evidence": "exempt: declared structural check"}
    killed = {"passed": True, "evidence": "correctly failed on stub: missing output"}
    assert (
        _forge_mutants_killed({"n_checked": 1, "n_passed": 1, "units": [exempt]}) == 0
    )
    assert (
        _forge_mutants_killed(
            {"n_checked": 2, "n_passed": 2, "units": [exempt, killed]}
        )
        == 1
    )


def test_decision_sources_fails_closed_when_changed_hsf_is_removed(tmp_path):
    import subprocess

    from factoryline.cli_studio import _decision_sources

    pytest.importorskip("yaml")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q")
    git("config", "user.email", "fixture@example.invalid")
    git("config", "user.name", "Fixture")
    spec = tmp_path / "policy.yaml"
    spec.write_text('workflow_spec: "feature_flag"\n', encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "policy")
    base = git("rev-parse", "HEAD")
    assert _decision_sources(tmp_path, base) == []
    spec.write_text('workflow_spec: "changed"\n', encoding="utf-8")
    git("commit", "-qam", "changed policy")
    assert _decision_sources(tmp_path, base) == [spec]
    spec.unlink()
    git("commit", "-qam", "deleted policy")
    with pytest.raises(ValueError, match="no current workflow"):
        _decision_sources(tmp_path, base)


def test_review_specline_diff_uses_git_paths_and_bound_approval(tmp_path, monkeypatch):
    import subprocess
    from factoryline.change_review import review_specline_diff

    gates = pytest.importorskip("specline.gates")
    monkeypatch.setattr(
        gates, "require_plan_approval", lambda *_: {"seal": "a" * 64}, raising=False
    )

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q")
    git("config", "user.email", "fixture@example.invalid")
    git("config", "user.name", "Fixture")
    for folder in ("specs", "plans"):
        (tmp_path / folder).mkdir()
    (tmp_path / "specs/example.md").write_text("# Spec", encoding="utf-8")
    plan = tmp_path / "plans/example.md"
    plan.write_text(
        "- [ ] T1 | slice=example | files=allowed.md | verify=`check` | Expected change.\n",
        encoding="utf-8",
    )
    git("add", ".")
    git("commit", "-qm", "intent")
    base = git("rev-parse", "HEAD")
    (tmp_path / "allowed.md").write_text("Approved", encoding="utf-8")
    (tmp_path / "outside.md").write_text("Unapproved", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "work")
    result = review_specline_diff(tmp_path, "example", base)
    assert result["unmatched_changed_paths"] == ["outside.md"]
    assert not result["ok"] and result["approval_seal"] == "a" * 64
    plan.write_text("Mutated plan", encoding="utf-8")
    with pytest.raises(ValueError, match="differs from the PR revision"):
        review_specline_diff(tmp_path, "example", base)


def test_scaffold_prestige_checks_intake_before_dispatch(tmp_path, monkeypatch):
    from factoryline.intake_grill import (
        _PRESTIGE_ANSWERS,
        _PRESTIGE_PILLARS,
        verify_prestige_intake,
    )
    from factoryline.studio import StudioRequestError, scaffold_prestige

    path = tmp_path / ".factory/prestige-intake/example.json"
    path.parent.mkdir(parents=True)
    record = {
        "project": "example",
        "answers": dict.fromkeys(_PRESTIGE_ANSWERS, "Reviewed"),
        "pillar_scores": dict.fromkeys(_PRESTIGE_PILLARS, 79),
    }
    path.write_text(json.dumps(record), encoding="utf-8")
    calls = []

    def scaffold(executable, argv, *_args, **_kwargs):
        calls.append(executable)
        Path(argv[1]).write_bytes(b"<button>Save</button>")
        return {"ok": True}

    monkeypatch.setattr("factoryline.assembly_process.run_cli_detailed", scaffold)
    with pytest.raises(StudioRequestError, match="80"):
        scaffold_prestige(tmp_path, "example")
    assert not calls and not (tmp_path / "design").exists()
    record["pillar_scores"] = dict.fromkeys(_PRESTIGE_PILLARS, 80)
    path.write_text(json.dumps(record), encoding="utf-8")
    result = scaffold_prestige(tmp_path, "example")
    assert calls == ["prestige"]
    assert result["intake"] == verify_prestige_intake(tmp_path, "example")
    assert (tmp_path / result["path"]).read_bytes() == b"<button>Save</button>"


def test_prestige_misses_rank_behavior_before_tokens():
    from factoryline.studio import _prestige_misses

    design = {
        "mutations": {
            "mutations": [
                {
                    "killed": False,
                    "group": "color",
                    "token": "#fff",
                    "failure_class": "fixture",
                },
            ]
        }
    }
    challenge = {
        "mutations": [
            {"killed": False, "unit": "hidden_surface", "evidence": "still passed"},
            {"killed": True, "unit": "mobile", "evidence": "detected"},
        ]
    }
    assert [row["check"] for row in _prestige_misses(design, challenge)] == [
        "hidden_surface",
        "color:#fff",
    ]


def test_http_mission_decision_rejects_wrong_token_escape_and_replay(tmp_path: Path):
    from test_product_missions import PRD

    mission = create_product_mission_from_studio(
        tmp_path,
        {
            "action": "product-mission",
            "prompt": PRD,
            "name": "decision-api",
            "executor": "codex",
            "owner": "product-owner",
        },
    )
    decision = {
        "action": "mission-decision",
        "mission": mission["mission"]["path"],
        "owner": "product-owner",
        "decision": "approved_execution",
        "rationale": "The bounded mission and budget are ready.",
    }
    server, token = create_server(tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def post(payload: dict, session_token: str) -> tuple[int, dict]:
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        body = json.dumps(payload)
        connection.request(
            "POST",
            "/api/mission-decision",
            body=body,
            headers={
                "Content-Type": "application/json",
                "X-Factory-Studio-Token": session_token,
            },
        )
        response = connection.getresponse()
        parsed = json.loads(response.read())
        connection.close()
        return response.status, parsed

    try:
        status, rejected = post(decision, "wrong-token")
        assert status == 403
        assert rejected["code"] == "TOKEN_REQUIRED"

        escaped = {**decision, "mission": str(tmp_path.parent / "foreign-mission.json")}
        status, rejected = post(escaped, token)
        assert status == 403
        assert rejected["code"] == "PATH_REJECTED"

        status, accepted = post(decision, token)
        assert status == 201
        receipt_path = Path(accepted["path"])
        original = receipt_path.read_bytes()

        status, rejected = post(decision, token)
        assert status == 400
        assert rejected["code"] == "ARTIFACT_EXISTS"
        assert receipt_path.read_bytes() == original
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_handler_binding_and_serve_lifecycle(tmp_path: Path, monkeypatch, capsys):
    handler = make_handler(tmp_path, "session-token")
    assert handler.studio_root == tmp_path
    assert handler.studio_token == "session-token"

    events: list[str] = []

    class FakeServer:
        server_port = 43117

        def serve_forever(self, poll_interval: float) -> None:
            events.append(f"serve:{poll_interval}")

        def server_close(self) -> None:
            events.append("closed")

    monkeypatch.setattr(
        "factoryline.studio.create_server",
        lambda root, port, **kwargs: (FakeServer(), "token"),
    )
    serve_studio(tmp_path, open_browser=False, on_started=events.append)

    assert "http://127.0.0.1:43117/" in events
    assert events[-1] == "closed"
    assert "Factory Studio: http://127.0.0.1:43117/" in capsys.readouterr().out


def test_guided_ui_explains_required_actor_and_experience_answer_formats():
    from factoryline.studio import _studio_html

    page = _studio_html("local-contract")
    assert "Use Role: responsibility" in page
    assert "question.id.startsWith('Q-UX-')" in page
    assert "question.id.slice(5).toLowerCase()" in page
    assert "guidedAnswerFormat(question)" in page


def test_guided_resume_restores_saved_frontier_and_rejects_changed_source(
    tmp_path: Path,
):
    from factoryline.studio import product_grill_from_studio

    started = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": "Build a private dashboard.",
            "name": "resume-proof",
            "mode": "deep",
        },
    )
    saved = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-answer",
            "session_path": started["session"]["path"],
            "session_sha256": started["session"]["session_sha256"],
            "answers": [
                {
                    "question_id": "Q-ACTORS",
                    "answer": "Operator: reviews private records.",
                }
            ],
        },
    )
    request = {
        "action": "product-grill-resume",
        "session_path": saved["session"]["path"],
        "session_sha256": saved["session"]["session_sha256"],
    }
    resumed = product_grill_from_studio(tmp_path, request)
    assert resumed["project"] == "resume-proof"
    assert resumed["session"] == saved["session"]
    assert resumed["source_text"] == saved["source_text"]
    assert resumed["questions"] == saved["questions"]
    assert "Q-ACTORS" not in [q["id"] for q in resumed["questions"]]
    assert resumed["confirmation_required"] is True
    assert resumed["implementation_authorized"] is False
    session = json.loads(
        (tmp_path / saved["session"]["path"]).read_text(encoding="utf-8")
    )
    (tmp_path / session["source_path"]).write_text("changed", encoding="utf-8")
    with pytest.raises(StudioRequestError, match="SOURCE_BINDING_INVALID"):
        product_grill_from_studio(tmp_path, request)


def test_guided_resume_rejects_extra_fields_and_escape(tmp_path: Path):
    from factoryline.studio import product_grill_from_studio

    with pytest.raises(StudioRequestError, match="REQUEST_INVALID"):
        product_grill_from_studio(
            tmp_path,
            {
                "action": "product-grill-resume",
                "session_path": "x",
                "session_sha256": "0" * 64,
                "confirmed": True,
            },
        )
    with pytest.raises(StudioRequestError, match="PATH_REJECTED"):
        product_grill_from_studio(
            tmp_path,
            {
                "action": "product-grill-resume",
                "session_path": "../foreign.json",
                "session_sha256": "0" * 64,
            },
        )


def test_guided_resume_ui_stores_only_locator_and_requires_explicit_resume():
    from factoryline.studio import _studio_html

    html = _studio_html("local-contract")
    bookmark = html.split("function saveGuidedBookmark(payload)", 1)[1].split(
        "async function resumeGuided", 1
    )[0]
    assert "project:payload.project,session:payload.session" in bookmark
    assert "source_text" not in bookmark
    assert "token" not in bookmark
    assert "sessionStorage" in bookmark
    assert "Resume saved interview" in html
    assert "Unsaved answers are not restored" in html
    assert "action:'product-grill-resume'" in html
    assert "document.getElementById('prompt').value=payload.source_text" in html


def test_guided_resume_reads_verified_snapshot_without_regrilling(
    tmp_path: Path, monkeypatch
):
    from factoryline.studio import product_grill_from_studio

    saved = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-start",
            "prompt": "Build a private dashboard.",
            "name": "resume-snapshot",
            "mode": "deep",
        },
    )
    before = {
        p.relative_to(tmp_path).as_posix(): p.read_bytes()
        for p in tmp_path.rglob("*")
        if p.is_file()
    }

    def forbidden(*args, **kwargs):
        raise AssertionError("Resume must not regenerate immutable Grill evidence")

    monkeypatch.setattr("factoryline.studio.grill_prd", forbidden)
    resumed = product_grill_from_studio(
        tmp_path,
        {
            "action": "product-grill-resume",
            "session_path": saved["session"]["path"],
            "session_sha256": saved["session"]["session_sha256"],
        },
    )
    after = {
        p.relative_to(tmp_path).as_posix(): p.read_bytes()
        for p in tmp_path.rglob("*")
        if p.is_file()
    }
    assert resumed == saved
    assert after == before


def test_guided_product_advanced_controls_are_optional_and_collapsed():
    from html.parser import HTMLParser
    from factoryline.studio import _studio_html

    class Controls(HTMLParser):
        def __init__(self):
            super().__init__()
            self.advanced = False
            self.collapsed = False
            self.inside = []
            self.outside = []

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "details" and attrs.get("id") == "mission-advanced":
                self.advanced = True
                self.collapsed = "open" not in attrs
            if tag in {"input", "select", "textarea"}:
                (self.inside if self.advanced else self.outside).append(attrs.get("id"))

        def handle_endtag(self, tag):
            if tag == "details":
                self.advanced = False

    html = _studio_html("simple-ux-contract")
    controls = Controls()
    controls.feed(html)
    assert controls.collapsed
    assert controls.inside == ["executor", "owner", "resolution-mode"]
    assert {"name", "prompt"}.issubset(controls.outside)
    assert "Advanced options" in html
    assert "The defaults are ready to use." in html


@pytest.mark.parametrize("failure", ["timeout", "cleanup", "drift"])
def test_journey_execution_retains_failures_without_success(
    tmp_path, monkeypatch, failure
):
    from factoryline import app_builder

    candidate, _, binding = _studio_bound_candidate(tmp_path)
    payload = {"binding_path": binding["path"], "owner": "release-owner"}
    plan = studio_journey_plan(
        tmp_path,
        {
            **payload,
            "stage": "verify",
            "command_index": 0,
            "image": "python@sha256:" + "a" * 64,
        },
    )

    def runner(cli, args, cwd, **kwargs):
        if args[0] == "inspect":
            return {
                "ok": False,
                "exit_code": 1,
                "stderr": b"daemon unavailable"
                if failure == "cleanup"
                else b"no such container",
            }
        if args[0] == "run" and failure == "drift":
            (candidate / "README.md").write_text("changed", encoding="utf-8")
        return {
            "ok": failure != "timeout",
            "exit_code": 0,
            "reason": "timeout" if failure == "timeout" else None,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "stdout": b"bounded log",
            "stderr": b"",
        }

    monkeypatch.setattr(app_builder, "run_cli_detailed", runner)
    result = _studio_execute_plan(
        tmp_path,
        {
            **payload,
            "plan_path": plan["path"],
            "plan_sha256": plan["plan_sha256"],
            "confirmed": True,
        },
    )
    assert result["ok"] is False
    retained = json.loads(Path(result["path"]).read_text(encoding="utf-8"))
    assert retained["receipt"]["ok"] is False
    assert retained["receipt"]["telemetry"]["status"] == "ERROR"
    if failure == "cleanup":
        assert result["container_removed"] is False
    if failure == "drift":
        assert result["candidate_unchanged"] is False
    if failure == "timeout":
        assert result["timed_out"] is True


def test_journey_status_ignores_malformed_and_other_binding_receipts(tmp_path):
    from factoryline import app_builder

    _, _, binding = _studio_bound_candidate(tmp_path)
    payload = {"binding_path": binding["path"], "owner": "release-owner"}
    status = studio_journey_status(tmp_path, payload)
    app_builder._studio_write(
        tmp_path,
        "attempt",
        {
            "stage": "build",
            "ok": True,
            "candidate_sha256": status["candidate_sha256"],
            "binding_sha256": "f" * 64,
        },
    )
    evidence = tmp_path / ".factory" / "studio-journey"
    (evidence / "attempt-malformed.json").write_text("{}", encoding="utf-8")
    status = studio_journey_status(tmp_path, payload)
    assert status["stages"]["build"] == {"state": "missing_evidence", "attempts": []}


@pytest.mark.parametrize("status, expected", [("VERIFIED", True), ("FAILED", False)])
def test_journey_repair_requires_existing_approval_and_preserves_result(
    tmp_path, monkeypatch, status, expected
):
    from factoryline import app_builder

    _, _, binding = _studio_bound_candidate(tmp_path)
    observed = []

    def repair(binding_path, approval_path, root, *, owner):
        observed.append((binding_path, approval_path, owner))
        return {"status": status, "attempt_id": "bound-attempt"}

    monkeypatch.setattr(app_builder, "execute_mission_repair", repair)
    approval = tmp_path / "existing-exact-approval.json"
    approval.write_text("{}", encoding="utf-8")
    payload = {
        "action": "repair",
        "binding_path": binding["path"],
        "owner": "release-owner",
        "approval_path": approval.name,
    }
    result = app_builder.studio_journey(tmp_path, payload)
    assert observed == [(Path(binding["path"]), approval, "release-owner")]
    assert result["ok"] is expected
    assert result["repair_result"]["status"] == status
    assert Path(result["path"]).is_file()


def test_journey_wrapper_handles_repair_sandbox_errors_as_validation(
    tmp_path, monkeypatch
):
    from factoryline import app_builder
    from factoryline.repair_sandbox import RepairSandboxError
    from factoryline.studio import journey_from_studio

    def rejected(root, payload):
        raise RepairSandboxError("REPAIR_APPROVAL_INVALID", "private approval detail")

    monkeypatch.setattr(app_builder, "studio_journey", rejected)
    with pytest.raises(StudioRequestError) as caught:
        journey_from_studio(
            tmp_path,
            {
                "action": "repair",
                "binding_path": "bound.json",
                "owner": "owner",
                "approval_path": "approval.json",
            },
        )
    assert caught.value.code == "JOURNEY_ACTION_REJECTED"
    assert "private approval detail" not in str(caught.value)


def test_hsf_compile_parity_checks_nested_decisions_without_execution():
    from factoryline.studio_evidence import _compile_parity
    from hashlib import sha256

    data = b"raise RuntimeError('must never execute')"
    result = _compile_parity(data)
    assert result["matched"] and result["artifact_sha256"] == sha256(data).hexdigest()
    with pytest.raises(ValueError, match="differs"):
        _compile_parity(b"def decide(): return __debug__")
    with pytest.raises(ValueError, match="both modes"):
        _compile_parity(b"def broken(")


def test_hsf_row_challenge_rejects_a_pass_with_a_surviving_mutation():
    from factoryline.studio_evidence import _decision_coverage

    row = "pricing.yaml#decide.rules[0]"
    challenge = {
        "schema": "factory.challenge.v1",
        "brick": "hsf",
        "feature": "pricing",
        "stage": "decision_counterfactual",
        "mutants_total": 2,
        "mutants_killed": 1,
        "mutations": [
            {"trace": row, "killed": False},
            {"trace": "runtime.injection", "killed": True},
        ],
    }
    assert _decision_coverage({**challenge, "passed": False}, "pricing", [row]) == [row]
    with pytest.raises(ValueError, match="Invalid HSF decision row challenge"):
        _decision_coverage({**challenge, "passed": True}, "pricing", [row])


def test_decision_in_force_preserves_uncovered_rows_and_rejects_drift(tmp_path, capsys):
    import shutil

    from factoryline.cli_studio import _run_decisions
    from factoryline.studio import _decisions_in_force

    if shutil.which("hsf") is None:
        pytest.skip("HSF is needed for native decision coverage")
    source = Path(__file__).resolve().parents[1] / "examples" / "decision-tables"
    demo = tmp_path / "examples" / "decision-tables"
    shutil.copytree(source, demo)
    assert {row["state"] for row in _decisions_in_force(tmp_path)} == {"missing"}
    assert _run_decisions(tmp_path, None) == 0
    records = json.loads(capsys.readouterr().out)["compiled"]
    assert len(records) == 3
    assert all(
        row["decision_rows"] == 3 and row["uncovered_rows"] == [] for row in records
    )
    from factoryline.studio_evidence import verify_hsf_decision

    active = _decisions_in_force(tmp_path)
    assert {row["state"] for row in active} == {"active"}
    for row in active:
        verdict = verify_hsf_decision(tmp_path, tmp_path / row["receipt"])
        assert verdict["state"] == "active"
        assert verdict["receipt_sha256"] == row["receipt_sha256"]
        assert verdict["compile_parity"]["matched"] is True
        receipt = tmp_path / row["receipt"]
        original = receipt.read_bytes()
        altered = json.loads(original)
        assert altered["compile_parity"] == verdict["compile_parity"]
        altered["compile_parity"]["artifact_sha256"] = "0" * 64
        receipt.write_text(json.dumps(altered), encoding="utf8")
        from factoryline.studio_evidence import StudioRequestError

        with pytest.raises(StudioRequestError, match="decision evidence differs"):
            verify_hsf_decision(tmp_path, receipt)
        receipt.write_bytes(original)

    from factoryline import sha256_hex

    receipt = tmp_path / active[0]["receipt"]
    original = receipt.read_bytes()
    proof = json.loads(original)
    native_path = tmp_path / proof["native_receipt"]["path"]
    native_bytes = native_path.read_bytes()
    native = json.loads(native_bytes)
    failing_gate = {**native["gates"][0], "passed": False}
    native["gates"].insert(0, failing_gate)
    altered_bytes = json.dumps(native).encode("utf-8")
    native_path.write_bytes(altered_bytes)
    proof["native_receipt"]["sha256"] = sha256_hex(altered_bytes)
    receipt.write_text(json.dumps(proof), encoding="utf-8")
    with pytest.raises(ValueError, match="verified zero-model decision table"):
        verify_hsf_decision(tmp_path, receipt)

    native["gates"].pop(0)
    accuracy = native["gates"][-1]["evidence"]
    accuracy["n"] += 1
    accuracy["correct"] += 1
    proof["golden_cases"] += 1
    altered_bytes = json.dumps(native).encode("utf-8")
    native_path.write_bytes(altered_bytes)
    proof["native_receipt"]["sha256"] = sha256_hex(altered_bytes)
    receipt.write_text(json.dumps(proof), encoding="utf-8")
    with pytest.raises(StudioRequestError, match="decision evidence differs"):
        verify_hsf_decision(tmp_path, receipt)
    native_path.write_bytes(native_bytes)
    receipt.write_bytes(original)

    cases = demo / "goldens" / "entitlement" / "cases.jsonl"
    rows = cases.read_bytes().splitlines(keepends=True)
    cases.write_bytes(b"".join(rows[1:]))
    assert _run_decisions(tmp_path, None) == 2
    capsys.readouterr()
    current = {row["workflow"]: row for row in _decisions_in_force(tmp_path)}
    assert current["entitlement"]["state"] == "blocked"
    assert current["entitlement"]["uncovered_rows"] == [
        "entitlement.yaml#decide.rules[0]"
    ]
    assert current["pricing"]["state"] == "active"

    artifact = tmp_path / records[0]["artifact"]["path"]
    artifact.write_bytes(artifact.read_bytes() + b"\n# local drift")
    rows = {row["workflow"]: row for row in _decisions_in_force(tmp_path)}
    assert rows["entitlement"]["state"] == "drifted"
    assert rows["entitlement"]["changed"] == ["artifact"]


def test_related_decision_sources_resolves_project_goldens(tmp_path):
    from factoryline.cli_studio import _related_decision_sources

    spec = tmp_path / "billing" / "specs" / "plans.yml"
    spec.parent.mkdir(parents=True)
    spec.write_text("workflow_spec: pricing\n", encoding="utf-8")
    assert _related_decision_sources(
        tmp_path, ["billing/goldens/pricing/cases.jsonl"]
    ) == {spec}
    with pytest.raises(ValueError, match="exactly one current table"):
        _related_decision_sources(tmp_path, ["billing/goldens/removed/cases.jsonl"])


def _install_oracle_fixture(root, record):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from hsf.registry.artifacts import store_artifact

    from factoryline import canonical_json_bytes, canonical_sha, sha256_hex

    key = Ed25519PrivateKey.generate()
    directory = root / "oracle-evidence" / "entitlement"
    artifact = (root / record["artifact"]["path"]).read_bytes()
    signed, _digest = store_artifact(
        artifact.decode("utf-8"),
        directory,
        "entitlement",
        signing_key=key.private_bytes_raw(),
    )
    signed.rename(directory / "decision.py")
    signed.with_suffix(".py.sig").rename(directory / "decision.py.sig")
    evidence = {
        "artifact": ("decision.py", artifact),
        "signature": ("decision.py.sig", (directory / "decision.py.sig").read_bytes()),
        "public_key": ("issuer.ed25519", key.public_key().public_bytes_raw()),
        "facts": ("facts.json", canonical_json_bytes({"paid": True, "member": True})),
    }
    for filename, content in evidence.values():
        (directory / filename).write_bytes(content)
    manifest = root / "specs/entitlement.yaml.oracle.json"
    manifest.write_bytes(
        canonical_json_bytes(
            {
                "schema": "factory.hsf-oracle-pins.v1",
                "source_sha256": record["source"]["sha256"],
                "expected_output_sha256": canonical_sha(
                    {"status": "APPROVED", "reason": "Paid Access"}
                ),
                **{
                    label: sha256_hex(content)
                    for label, (_name, content) in evidence.items()
                },
            }
        )
    )
    return manifest, directory


def test_hsf_oracle_replay_is_checkpoint_bound_and_fails_closed(
    tmp_path, capsys, monkeypatch
):
    import inspect
    import shutil
    import subprocess

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from factoryline import canonical_sha, sha256_hex, studio_evidence
    from factoryline.adoption import _t3_mission_decision
    from factoryline.cli_studio import (
        _decision_oracle,
        _related_decision_sources,
        _run_decisions,
    )
    from factoryline.studio import _decisions_in_force

    runtime = pytest.importorskip("hsf.runtime")
    if (
        shutil.which("hsf") is None
        or "structured_only" not in inspect.signature(runtime.Orchestrator).parameters
    ):
        pytest.skip("HSF signed structured runtime is required")
    replay_calls = []
    native_outputs = studio_evidence._oracle_outputs

    def capture_replay(evidence, pins, replays):
        replay_calls.append(replays)
        return native_outputs(evidence, pins, replays)

    monkeypatch.setattr(studio_evidence, "_oracle_outputs", capture_replay)
    demo = Path(__file__).resolve().parents[1] / "examples" / "decision-tables"
    shutil.copytree(demo, tmp_path, dirs_exist_ok=True)
    source = "specs/entitlement.yaml"
    assert _run_decisions(tmp_path, None, source) == 0
    baseline = json.loads(capsys.readouterr().out)["compiled"][0]
    manifest, directory = _install_oracle_fixture(tmp_path, baseline)
    assert _decisions_in_force(tmp_path)[0]["state"] == "blocked"
    assert _run_decisions(tmp_path, None, source) == 0
    replay = json.loads(capsys.readouterr().out)["compiled"][0]["oracle_replay"]
    assert replay["state"] == "verified"
    assert set(replay) == {"state", "manifest", "manifest_sha256", "output_sha256"}

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init")
    git("config", "--local", "core.autocrlf", "false")
    git("add", "--", "specs", "goldens")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.test",
        "commit",
        "-m",
        "Bind the oracle pins",
    )
    head = git("rev-parse", "HEAD")
    [current] = _decisions_in_force(tmp_path)
    assert current["state"] == "active"
    bound = studio_evidence.verify_hsf_decision(tmp_path, tmp_path / current["receipt"])
    assert bound["oracle_replay"] == replay
    assert bound["input_sha256"][replay["manifest"]] == replay["manifest_sha256"]
    t3 = _t3_mission_decision(tmp_path, "entitlement", head, head)
    assert t3["state"] == "active" and t3["oracle_replay"] == replay
    assert t3["input_sha256"][replay["manifest"]] == replay["manifest_sha256"]
    assert _decisions_in_force(tmp_path)[0]["oracle_replay"] == replay
    assert replay_calls == [2]
    stale = _t3_mission_decision(tmp_path, "entitlement", head, "f" * 40)
    assert stale["state"] == "drifted"
    assert stale["oracle_replay"]["state"] == "blocked"
    assert "output_sha256" not in stale["oracle_replay"]

    original = manifest.read_bytes()
    wrong_output = canonical_sha({"status": "DENIED", "reason": "Wrong decision"})
    manifest.write_text(
        json.dumps({**json.loads(original), "expected_output_sha256": wrong_output}),
        encoding="utf-8",
    )
    assert (
        _decision_oracle(tmp_path, tmp_path / source, baseline, 1)["state"] == "blocked"
    )
    issuer = directory / "issuer.ed25519"
    original_key = issuer.read_bytes()
    wrong_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    issuer.write_bytes(wrong_key)
    manifest.write_text(
        json.dumps({**json.loads(original), "public_key": sha256_hex(wrong_key)}),
        encoding="utf-8",
    )
    assert (
        _decision_oracle(tmp_path, tmp_path / source, baseline, 1)["state"] == "blocked"
    )
    issuer.write_bytes(original_key)
    manifest.write_bytes(original)
    assert (
        _t3_mission_decision(tmp_path, "entitlement", head, head)["state"] == "active"
    )

    facts = directory / "facts.json"
    assert _related_decision_sources(
        tmp_path, [facts.relative_to(tmp_path).as_posix()]
    ) == {tmp_path / source}
    facts.write_bytes(b'{"paid":false,"member":true}')
    assert (
        _t3_mission_decision(tmp_path, "entitlement", head, head)["state"] == "blocked"
    )
    assert _run_decisions(tmp_path, None, source) == 2
    assert (
        json.loads(capsys.readouterr().out)["compiled"][0]["oracle_replay"]["state"]
        == "blocked"
    )
    manifest.unlink()
    with pytest.raises(StudioRequestError, match="missing"):
        _related_decision_sources(tmp_path, [replay["manifest"]])
    assert _decisions_in_force(tmp_path)[0]["state"] == "blocked"


def test_hsf_shadow_proposal_proves_declared_change_without_applying(
    tmp_path, capsys, monkeypatch
):
    import shutil

    from factoryline import canonical_json_bytes, canonical_sha, cli_studio, sha256_hex
    from factoryline.cli_studio import (
        _run_decisions,
        _run_shadow_decision,
        decision_shadow_readback,
    )
    from factoryline.repair_sandbox import create_repair_scope

    if shutil.which("hsf") is None:
        pytest.skip("HSF compiler is required for native shadow verification")
    demo = Path(__file__).resolve().parents[1] / "examples" / "decision-tables"
    shutil.copytree(demo, tmp_path, dirs_exist_ok=True)
    source = "specs/entitlement.yaml"
    goldens = "goldens/entitlement/cases.jsonl"
    assert _run_decisions(tmp_path, None, source) == 0
    active = json.loads(capsys.readouterr().out)["compiled"][0]
    (active_receipt,) = (tmp_path / ".factory/decision-tables").glob("*.proof.json")
    baseline = active_receipt.read_bytes()
    active_source = (tmp_path / source).read_bytes()
    active_goldens = (tmp_path / goldens).read_bytes()
    candidate_root = tmp_path / ".factory/decision-proposals/entitlement"
    shutil.copytree(demo, candidate_root)
    candidate_source = active_source.replace(b"Paid Access", b"Pro Plan Access")
    candidate_goldens = active_goldens.replace(b"Paid Access", b"Pro Plan Access")
    (candidate_root / source).write_bytes(candidate_source)
    (candidate_root / goldens).write_bytes(candidate_goldens)
    scope = create_repair_scope(tmp_path, "Entitlement wording", [source, goldens])
    scope_path = candidate_root / "repair-scope.json"
    scope_path.write_bytes(canonical_json_bytes(scope))
    changes = {
        "entitlement-2": {
            "from_sha256": canonical_sha(
                {"status": "APPROVED", "reason": "Paid Access"}
            ),
            "to_sha256": canonical_sha(
                {"status": "APPROVED", "reason": "Pro Plan Access"}
            ),
        },
    }
    proposal = {
        "schema": "factory.hsf-decision-proposal.v1",
        "active_receipt": {
            "path": active_receipt.relative_to(tmp_path).as_posix(),
            "sha256": sha256_hex(baseline),
        },
        "candidate": {
            "root": candidate_root.relative_to(tmp_path).as_posix(),
            "source_sha256": sha256_hex(candidate_source),
            "goldens_sha256": sha256_hex(candidate_goldens),
            "oracle_sha256": None,
        },
        "expected_changes": changes,
        "repair_scope": {
            "path": scope_path.relative_to(tmp_path).as_posix(),
            "sha256": sha256_hex(scope_path.read_bytes()),
        },
    }
    manifest = candidate_root / "proposal.json"
    manifest.write_bytes(canonical_json_bytes(proposal))
    command = manifest.relative_to(tmp_path).as_posix()
    assert _run_shadow_decision(tmp_path, command) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["status"] == "DECLARED_CHANGE_VERIFIED"
    assert receipt["active"]["artifact_sha256"] == active["artifact"]["sha256"]
    assert receipt["candidate"]["artifact_sha256"] != active["artifact"]["sha256"]
    assert receipt["comparison"] == {"cases": 3, "oracle_cases": 0, "changes": changes}
    assert receipt["repair_scope_sha256"] == scope["scope_sha256"]
    assert receipt["apply"] == {"state": "human_confirmation_required"}
    receipt_path = receipt.pop("receipt_path")
    receipt_bytes = (tmp_path / receipt_path).read_bytes()
    assert json.loads(receipt_bytes) == receipt

    def unexpected_compile(*args):
        pytest.fail("readback and rejected pins must not compile either table")

    monkeypatch.setattr(cli_studio, "_shadow_compile", unexpected_compile)
    assert decision_shadow_readback(tmp_path, active_receipt) == {
        "status": "DECLARED_CHANGE_VERIFIED",
        "state": "recorded",
        "cases": 3,
        "oracle_cases": 0,
        "changed_cases": 1,
        "receipt_path": receipt_path,
    }
    (tmp_path / receipt_path).write_bytes(receipt_bytes + b"\n")
    assert decision_shadow_readback(tmp_path, active_receipt) is None
    (tmp_path / receipt_path).write_bytes(receipt_bytes)
    assert active_receipt.read_bytes() == baseline
    assert (tmp_path / source).read_bytes() == active_source
    assert (tmp_path / goldens).read_bytes() == active_goldens
    assert not (candidate_root / ".factory").exists()

    manifest.write_bytes(canonical_json_bytes({**proposal, "expected_changes": {}}))
    assert decision_shadow_readback(tmp_path, active_receipt) is None
    assert _run_shadow_decision(tmp_path, command) == 2
    assert "declared behavior change" in json.loads(capsys.readouterr().out)["reason"]
    (candidate_root / source).write_bytes(candidate_source + b"\n")
    assert _run_shadow_decision(tmp_path, command) == 2
    assert "changed after proposal" in json.loads(capsys.readouterr().out)["reason"]


def test_t3_mission_decision_shares_active_proof_only_at_its_checkpoint(tmp_path):
    import shutil
    import subprocess

    from factoryline.adoption import _t3_mission_decision
    from factoryline.cli_studio import _run_decisions
    from factoryline.studio import _decisions_in_force

    if shutil.which("hsf") is None:
        pytest.skip("HSF is needed for native decision coverage")
    demo = Path(__file__).resolve().parents[1] / "examples" / "decision-tables"
    shutil.copytree(demo / "specs", tmp_path / "specs")
    shutil.copytree(demo / "goldens", tmp_path / "goldens")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init")
    git("add", "--", "specs", "goldens")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.test",
        "commit",
        "-m",
        "Bind decision tables",
    )
    head = git("rev-parse", "HEAD")
    assert _run_decisions(tmp_path, None, "specs/entitlement.yaml") == 0
    [studio] = _decisions_in_force(tmp_path)
    current = _t3_mission_decision(tmp_path, "entitlement", head, head)
    assert current["state"] == "active"
    assert current["receipt_sha256"] == studio["receipt_sha256"]
    assert current["receipt"] == studio["receipt"]
    stale = _t3_mission_decision(tmp_path, "entitlement", head, "f" * 40)
    assert stale["state"] == "drifted"
    assert _t3_mission_decision(tmp_path, "unknown", head, head) is None
    cases = tmp_path / "goldens/entitlement/cases.jsonl"
    cases.write_bytes(cases.read_bytes() + b"\n")
    assert (
        _t3_mission_decision(tmp_path, "entitlement", head, head)["state"] == "drifted"
    )


def test_attached_live_prepares_only_an_enabled_ide_checkout(tmp_path, monkeypatch):
    from factoryline import live_feedback as feedback

    calls = []
    monkeypatch.setattr(feedback, "_watch_prewarm", lambda *a: calls.append(a))
    monkeypatch.setenv("FACTORY_LIVE_APP", "codex-test")
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("FACTORY_LIVE_PREWARM", raising=False)

    def serve(background=True):
        with feedback.viewer_prewarm(tmp_path, tmp_path, background, None, None):
            pass

    serve()
    (tmp_path / ".git").mkdir()
    serve(False)
    monkeypatch.setenv("FACTORY_LIVE_PREWARM", "0")
    serve()
    monkeypatch.setenv("FACTORY_LIVE_PREWARM", "1")
    monkeypatch.delenv("FACTORY_LIVE_APP")
    serve()
    assert not calls
    monkeypatch.setenv("FACTORY_LIVE_APP", "codex-test")
    serve()
    assert len(calls) == 1 and calls[0][-1].is_set()
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", "off")
    serve()
    assert len(calls) == 1


def test_viewer_idle_prewarm_yields_and_rearms_without_duplicate_workers(
    tmp_path, monkeypatch
):
    from contextlib import nullcontext
    from concurrent.futures import Future
    from threading import Event
    from unittest.mock import Mock
    from factoryline import cli_ops, live_activity, live_feedback

    pool = Mock()
    first, second = Future(), Future()
    pool.submit.side_effect = [first, second]
    stop = Event()
    now = [0]
    monkeypatch.setattr(cli_ops, "time", Mock(monotonic=lambda: now[0]))
    monkeypatch.setattr(cli_ops, "_audit_directory", lambda _: tmp_path)
    monkeypatch.setattr(cli_ops, "_audit_git_paths", lambda _: ())
    monkeypatch.setattr(cli_ops, "_audit_revision", lambda: ())
    policy = Mock(return_value=("auto_resolve_safe", False))

    def events(root):
        yield set()
        now[0] = 4
        yield set()
        assert not pool.submit.called
        now[0] = 5
        yield set()
        warm, workspace, running = pool.submit.call_args.args
        assert warm is cli_ops.prewarm_python and workspace == root and running()
        foreground = live_activity.LiveOperation(tmp_path, "factory", "scan", "codex")
        for _ in range(5):
            done = live_activity.LiveOperation(tmp_path, "factory", "check", "codex")
            done.record(status="finished", exit_code=0)
        yield set()
        assert not running()
        first.set_result("interrupted")
        now[0] = 12
        yield set()
        assert pool.submit.call_count == 1
        foreground.record(status="finished", exit_code=0)
        policy.return_value = ("human_approval", False)
        yield set()
        policy.return_value = ("auto_resolve_safe", True)
        yield set()
        assert pool.submit.call_count == 1
        policy.return_value = ("auto_resolve_safe", False)
        yield {"changed.py"}
        now[0] = 18
        yield set()
        assert pool.submit.call_count == 2
        active = pool.submit.call_args.args[-1]
        assert active() and not running()
        done.record(status="finished", exit_code=0)
        yield set()
        assert active()
        second.set_result("stored")
        yield set()
        done.record(status="finished", exit_code=0)
        yield set()
        now[0] += 10
        yield set()
        assert pool.submit.call_count == 2
        stop.set()
        yield set()
        pytest.fail("closed viewer continued prewarming")

    monkeypatch.setattr(cli_ops, "_audit_events", events)
    # The outgoing viewer can still own the lease during a build handoff.
    claim = Mock(side_effect=[nullcontext(False), nullcontext(True)])
    monkeypatch.setattr(stop, "wait", Mock(return_value=False))
    live_feedback._watch_prewarm(tmp_path, tmp_path, policy, claim, pool, stop)
    stop.wait.assert_called_once_with(1)
    assert claim.call_count == 2
    assert pool.submit.call_count == 2
    assert not pool.submit.call_args.args[-1]()


def test_prewarm_yields_to_unreadable_records_and_expires_stale_heartbeats(tmp_path):
    from datetime import datetime, timedelta, timezone
    from factoryline import cli_ops, live_activity as live

    path = tmp_path / "operation-1.json"
    path.write_bytes(b"{")
    assert cli_ops._foreground_active(tmp_path)
    stale = datetime.now(timezone.utc) - timedelta(seconds=live.STALE_AFTER_SECONDS + 1)
    live.write_live_record(
        path, {"status": "running", "heartbeat_at": stale.isoformat()}
    )
    assert not cli_ops._foreground_active(tmp_path)


def test_factoryd_prewarm_shares_viewer_lock_without_blocking_checks(
    tmp_path, monkeypatch
):
    from contextlib import nullcontext
    from factoryline import cli_first_lap, cli_ops, cli_studio

    state = tmp_path / "auto-audit"
    state.mkdir()
    monkeypatch.setattr(cli_ops, "_audit_directory", lambda _: state)
    monkeypatch.setattr(cli_ops, "_audit_git_paths", lambda _: ())
    monkeypatch.setattr(cli_ops.repo_coordination, "_check_git", lambda *a: b"")
    monkeypatch.setattr(cli_first_lap, "staged_session", lambda *a, **kw: nullcontext())
    monkeypatch.setattr(cli_ops, "_publish_audit", lambda *a: None)
    options = cli_studio._factoryd_options(["--prewarm"])
    seen = []

    def run(watcher, once):
        with cli_studio._claim_staged_check(state, "prewarm.lock") as owned:
            assert not owned
        seen.append((watcher.prewarm, watcher.warm_on_change))
        watcher.last_activity -= 6
        watcher._maybe_prewarm()
        assert watcher.prewarm_task is None

    monkeypatch.setattr(cli_ops.AutoAudit, "run", run)
    with cli_studio._claim_staged_check(state, "prewarm.lock") as owned:
        assert owned
        cli_studio._factoryd_session(tmp_path, options)
    live_activity = tmp_path / "operation-1.json"
    live_activity.write_bytes(b"{")
    cli_studio._factoryd_session(tmp_path, options)
    assert seen == [(False, False), (True, True)]


def test_prewarm_owns_one_model_and_restores_foreground_capacity(monkeypatch):
    from factoryline import worker_budget as budget
    from factoryline.capability_evidence import _local_sensor_slots

    profile = {"process_pool": 8, "io_bound": 4}
    monkeypatch.setattr(budget, "cpu_kernel_profile", lambda: profile)
    token = budget._SCAN_STATS.set({"prewarm": True})
    try:
        files = dict.fromkeys(range(427), b"x" * 8192)
        assert _local_sensor_slots(files, budget._SCAN_STATS.get(), budget) == 0
        assert budget.optimal_worker_count("process_pool", items=427) == 1
        assert budget.optimal_worker_count("process_pool", items=0) == 0
        assert budget.optimal_worker_count("io_bound", items=427) == 4
    finally:
        budget._SCAN_STATS.reset(token)
    assert budget.optimal_worker_count("process_pool", items=427) == 8


def test_live_file_tracks_only_work_in_progress(tmp_path, monkeypatch):
    import time
    from factoryline import live_activity as live
    from factoryline.cli_studio import _live_env

    monkeypatch.chdir(tmp_path)
    directory = live.live_directory(tmp_path, create=True)
    first = live.LiveOperation(directory, "factory", "scan", "codex")
    other = live.LiveOperation(
        directory, "prestige", "audit", "terminal", input_file="ui.html"
    )
    monkeypatch.setenv(
        "FACTORY_LIVE_OPERATION", _live_env(first)["FACTORY_LIVE_OPERATION"]
    )
    assert "FACTORY_LIVE_OPERATION" not in _live_env(None)

    def see(name):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            active = live.live_view_snapshot(tmp_path)["active_by_brick"]
            assert active["prestige"]["current_file"] == "ui.html"
            if active["factory"].get("current_file") == name:
                return
            time.sleep(0.03)
        pytest.fail(f"did not see active file {name}")

    publish = live.write_live_record
    denied = []

    def contend(path, payload):
        if path.suffix == ".current" and payload["name"] == "orders.py" and not denied:
            denied.append(True)
            raise PermissionError("concurrent reader")
        publish(path, payload)

    monkeypatch.setattr(live, "write_live_record", contend)
    with live.processing_file(tmp_path / "private" / "Résumé.py"):
        see("Résumé.py")
        assert "private" not in first.path.with_suffix(".current").read_text()
        with live.processing_file("orders.py"):
            see("orders.py")
            assert denied
        see("Résumé.py")
    see(None)
    first.record(status="finished", exit_code=1)
    other.record(status="interrupted")
    assert "ui.html" not in other.path.read_text()
    assert all(
        "current_file" not in row
        for row in live.live_view_snapshot(tmp_path)["operations"]
    )


def test_live_app_and_t3_tabs_isolate_same_workspace(tmp_path, monkeypatch):
    from factoryline import live_activity as live
    from factoryline.cli_studio import _live_env, run_live

    monkeypatch.setenv("FACTORY_LIVE_APP", "terminal")
    assert live.live_app() == "terminal"
    with live.app_scope("api"):
        assert live.live_app() == "api"
    assert live.live_app() == "terminal"

    def start(app, thread, name):
        monkeypatch.setenv("T3CODE_THREAD_ID", thread)
        with live.app_scope(app):
            folder = live.live_directory(tmp_path, create=True)
            op = live.LiveOperation(folder, "factory", "scan", "codex", input_file=name)
            assembly = live.LiveActivity(tmp_path, app, name, 2)
            assembly.start()
            assembly.stage_started("specline", "strict")
            assembly.stage_finished("specline", "strict", "ok")
            assembly.stage_started("hsf", "compile")
            assert _live_env(op)["FACTORY_LIVE_APP"] == app
            return op, assembly, live.activity_identity(tmp_path)["workspace_sha256"]

    tabs = [
        ("store", "private-thread-1", "orders.py"),
        ("billing", "private-thread-1", "totals.py"),
        ("store", "private-thread-2", "catalog.py"),
    ]
    sessions = [start(*tab) for tab in tabs]
    assert len({identity for _, _, identity in sessions}) == 3
    sessions[1][0].record(status="finished", exit_code=1)
    for i, (app, thread, name) in enumerate(tabs):
        monkeypatch.setenv("T3CODE_THREAD_ID", thread)
        with live.app_scope(app):
            snap = live.live_view_snapshot(tmp_path)
            assert snap["workflow_label"].startswith(app + " · T3 ")
            assert thread not in json.dumps(snap)
            assert len(snap["operations"]) == 1
            assert snap["assembly"]["feature"] == name
            assert len(snap["assembly"]["recent_handoffs"]) == 1
            assert snap["failed_commands"] == int(i == 1)
            assert snap["operations"][0].get("current_file") == (
                None if i == 1 else name
            )
            if i == 0:
                live.request_stop(tmp_path)
    assert [a.cancel_requested() for _, a, _ in sessions] == [True, False, False]
    assert run_live(["--root", str(tmp_path), "--app", "../private", "--attach"]) == 2


@pytest.mark.parametrize("host", ["codex", "claude", "jetbrains", "muse"])
def test_live_local_client_is_opt_in_and_preserves_results(tmp_path, monkeypatch, host):
    from factoryline import cli_bootstrap, live_activity as live

    monkeypatch.chdir(tmp_path)
    for name in ("T3CODE_THREAD_ID", "FACTORY_LIVE_APP", "FACTORY_LIVE_OPERATION"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CODEX_THREAD_ID", "private-1")
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "private-2")
    monkeypatch.setenv("FACTORY_LIVE_HOST", host)
    app = live.client_app(host)
    assert app.startswith(host) and "private" not in app
    # Viewer children must keep the IDE scope even under a parent agent.
    assert live.client_app("vscode") == "vscode"
    calls = []

    def work(args):
        calls.append(args)
        if len(calls) == 2:
            row = live.live_view_snapshot(tmp_path)["active_by_brick"]["factory"]
            assert row["host"] == host and row["action"] == "scan"
        return 7

    monkeypatch.setattr(cli_bootstrap, "_run_command", work)
    assert cli_bootstrap.main(["scan"]) == 7
    assert not (tmp_path / ".factory").exists()
    with live.app_scope(app):
        directory = live.live_directory(tmp_path, create=True)
        live.write_live_record(directory / "viewer.json", {"port": 4567})
    assert cli_bootstrap.main(["scan"]) == 7
    assert len(calls) == 2
    with live.app_scope(app):
        snapshot = live.live_view_snapshot(tmp_path)
        assert snapshot["operations"][0]["exit_code"] == 7
        assert "private" not in json.dumps(snapshot)
    assert not live.live_view_snapshot(tmp_path)["operations"]


def test_live_direct_ide_launches_once_without_changing_the_command(
    tmp_path, monkeypatch
):
    from factoryline import (
        cli_bootstrap as cli,
        cli_studio as studio,
        live_activity as live,
    )

    monkeypatch.chdir(tmp_path)
    for key in (
        "FACTORY_LIVE_OPERATION",
        "FACTORY_LIVE_HOST",
        "FACTORY_LIVE_APP",
        "FACTORY_LIVE_AUTO",
        "TERM_PROGRAM",
        "TERMINAL_EMULATOR",
        "CURSOR_TRACE_ID",
        "VSCODE_GIT_ASKPASS_NODE",
        "T3CODE_THREAD_ID",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "sensitive-session")
    monkeypatch.setattr(cli, "_local_display", lambda env: True)
    url = "http://127.0.0.1:41999/activity"
    monkeypatch.setattr(studio, "_activity_url", lambda *_: url)
    opened, calls = [], []
    monkeypatch.setattr(studio, "_phone_open", opened.append)
    monkeypatch.setattr(cli, "_run_command", lambda args: calls.append(args) or 7)
    assert cli.main(["scan", "--help"]) == 7
    assert not opened
    for _ in range(2):
        assert cli.main(["scan"]) == 7
    assert not opened and len(calls) == 3
    monkeypatch.setenv("TERM_PROGRAM", "vscode")
    assert cli.main(["doctor"]) == 7
    with live.app_scope(live.client_app("claude")):
        folder = live.live_directory(tmp_path)
        marker = live.live_record(folder / "panel.json")
        assert (
            marker["schema"] == "factory.live-panel.v1" and marker["host"] == "vscode"
        )
        assert (
            marker["workspace_sha256"]
            == live.activity_identity(tmp_path)["workspace_sha256"]
        )
        assert marker["port"] == 41999 and "sensitive-session" not in str(marker)
        assert live.live_view_snapshot(tmp_path)["operations"][0]["exit_code"] == 7
    assert cli.main(["live", "--popup"]) == 0
    assert opened == [url]
    monkeypatch.setenv("FACTORY_LIVE_OPERATION", "parent")
    assert cli.main(["scan"]) == 7 and len(calls) == 5


def test_live_studio_activation_routes_to_the_current_host_and_keeps_json_small(
    tmp_path, monkeypatch, capsys
):
    from factoryline import (
        cli_bootstrap as cli,
        cli_studio as ui,
        live_activity as live,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_local_display", lambda env: True)
    monkeypatch.setattr(cli, "_editor_host", lambda env: None)
    monkeypatch.setattr(cli, "_terminal_host", lambda: "opencode")
    monkeypatch.setenv("FACTORY_LIVE_AUTO", "auto")
    for name in ("FACTORY_LIVE_APP", "FACTORY_LIVE_HOST", "T3CODE_THREAD_ID"):
        monkeypatch.delenv(name, raising=False)
    root = tmp_path / "project"
    root.mkdir()
    url = "http://127.0.0.1:41863/activity"
    opened = []
    monkeypatch.setattr(ui, "_attach_activity", lambda *_: url)
    monkeypatch.setattr(ui, "_phone_open", opened.append)
    args = ["studio", "--attach", "--root", str(root), "--json"]
    for _ in range(2):
        assert cli.main(args) == 0
        raw = capsys.readouterr().out
        assert len(raw) < 430 and str(root) not in raw
        packet = json.loads(raw)
        assert packet["url"] == url + "?view=guided&panel=1"
        assert packet["read_only"] is True
    assert not opened
    assert (
        cli.main(["live", "--host", "deepseek", "--root", str(root), "--attach"]) == 0
    )
    assert capsys.readouterr().out.strip() == url and not opened
    monkeypatch.setattr(cli, "_editor_host", lambda env: "cursor")
    assert cli.main(args) == 0
    with live.app_scope("opencode"):
        record = live.live_record(live.live_directory(root) / "panel.json")
        assert record["host"] == "cursor"
        assert (
            record["workspace_sha256"]
            == live.activity_identity(root)["workspace_sha256"]
        )
    assert not (tmp_path / ".factory").exists()
    assert not opened
    monkeypatch.setattr(cli, "_run_command", lambda _: 7)
    monkeypatch.setattr(ui, "_activity_url", lambda *_: url)
    assert cli.main(["check", "--root", str(root)]) == 7
    assert cli.main(["check", "--root=project"]) == 7
    with live.app_scope("opencode"):
        assert [
            op["exit_code"] for op in live.live_view_snapshot(root)["operations"]
        ] == [7, 7]
    assert not (tmp_path / ".factory").exists()
    monkeypatch.setenv("FACTORY_LIVE_AUTO", "popup")
    assert cli.main([*args, "--app", "other", "--no-browser"]) == 0
    assert not opened
    assert cli._auto_panel(["studio", "--check"], "terminal") is None
    assert cli._auto_panel(["studio", "--no-browser"], "terminal") is None
    with pytest.raises(SystemExit) as exc:
        cli.main([*args, "--", "factory", "scan"])
    assert exc.value.code == 2


def test_live_piped_ide_can_present_only_on_a_local_desktop(monkeypatch):
    from factoryline import cli_bootstrap as cli

    for key in (
        "CI",
        "GITHUB_ACTIONS",
        "SSH_CLIENT",
        "SSH_TTY",
        "SSH_CONNECTION",
        "CODESPACES",
        "T3CODE_THREAD_ID",
        "PYTEST_CURRENT_TEST",
        "VSCODE_AGENT_FOLDER",
        "VSCODE_REMOTE_NAME",
        "FACTORY_LIVE_OPERATION",
        "CLAUDE_CODE_REMOTE",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("TERM", "dumb")
    monkeypatch.setenv("FACTORY_LIVE_AUTO", "auto")
    monkeypatch.setattr(cli, "_terminal_host", lambda: None)
    monkeypatch.setattr(cli, "_editor_host", lambda _: None)
    assert cli._auto_panel(["scan"], "terminal") is None
    for host in ("opencode", "deepseek", "claude", "codex"):
        assert cli._auto_panel(["scan"], host) is None
        monkeypatch.setenv("FACTORY_LIVE_AUTO", "popup")
        assert cli._auto_panel(["scan"], host) == "popup"
        monkeypatch.setenv("FACTORY_LIVE_AUTO", "auto")
    assert cli._auto_panel(["check"], "vscode") == "vscode"
    monkeypatch.setenv("SSH_CLIENT", "remote")
    assert cli._auto_panel(["check"], "opencode") is None


def test_live_presentation_failure_and_remote_shell_guards(tmp_path, monkeypatch):
    from factoryline import (
        cli_bootstrap as cli,
        cli_studio as studio,
        live_activity as live,
    )

    for flag in (
        "CI",
        "SSH_TTY",
        "SSH_CONNECTION",
        "CLAUDE_CODE_REMOTE",
        "T3CODE_THREAD_ID",
    ):
        assert not cli._local_display({flag: "1", "DISPLAY": ":0"})
    assert cli._editor_host({"TERMINAL_EMULATOR": "JetBrains-JediTerm"}) == "jetbrains"
    assert (
        cli._editor_host({"TERM_PROGRAM": "vscode", "CURSOR_TRACE_ID": "opaque"})
        == "cursor"
    )
    monkeypatch.setenv("FACTORY_LIVE_AUTO", "off")
    assert cli._auto_panel(["scan"], "claude") is None
    directory = live.live_directory(tmp_path, create=True)
    opened = []

    def fail_open(*args):
        opened.append(args)
        raise OSError("No desktop")

    monkeypatch.setattr(studio, "_phone_open", fail_open)
    studio.present_live(
        tmp_path, directory, "popup", "https://example.invalid/activity"
    )
    assert not opened
    for _ in range(2):
        studio.present_live(
            tmp_path, directory, "popup", "http://127.0.0.1:41367/activity"
        )
    assert len(opened) == 2
    monkeypatch.setattr(studio, "_activity_url", lambda *_: None)
    spawned = []
    monkeypatch.setattr(studio, "_spawn_live", spawned.append)
    studio.present_live(tmp_path, directory, "popup")
    assert spawned[0][-2:] == ["--present", "popup"]


def test_live_build_credit_survives_next_run_without_marking_it_passed(tmp_path):
    from factoryline import live_activity as live

    prior = live.LiveActivity(tmp_path, "a", "shop", 1)
    prior.start()
    prior._state["completed_stages"] = 1
    prior.finish("completed")
    active = live.LiveActivity(tmp_path, "b", "shop", 4)
    active.start()
    view = live.live_view_snapshot(tmp_path)["assembly"]
    assert view["recent_clean_build"] and view["status"] == "active"
    assert view["completed_stages"] == 0 and view["run_elapsed_ms"] >= 0
    active.finish("halted")
    assert live.live_view_snapshot(tmp_path)["assembly"]["status"] == "halted"
    with live.app_scope("other"):
        assert live.live_view_snapshot(tmp_path)["assembly"] is None


def test_observe_client_interruption_is_recorded_once(tmp_path, monkeypatch):
    from factoryline import live_activity as live

    monkeypatch.chdir(tmp_path)
    directory = live.live_directory(tmp_path, create=True)
    live.write_live_record(directory / "viewer.json", {"port": 4567})
    calls = []

    def cancel():
        calls.append("attempt")
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        live.observe_client("jetbrains", "factory", "verify", cancel)
    assert calls == ["attempt"]
    assert live.live_view_snapshot(tmp_path)["operations"][0]["status"] == "interrupted"
    assert live._DIRECT.get() is None


def test_live_token_preview_command_and_connection_states(tmp_path):
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        pytest.skip("Token preview requires Node")
    html = (Path(__file__).parents[1] / "factoryline/studio_live.html").read_text(
        encoding="utf8"
    )
    assert '#connection[data-state="offline"]' in html
    assert 'signal("offline", "Disconnected")' in html
    assert 'isActive ? "Connected" : "Idle"' in html
    script = tmp_path / "preview.cjs"
    script.write_text(
        """
const assert = require('node:assert/strict');
const countFormat = new Intl.NumberFormat("en-US");
const nodes = {};
const document = {getElementById(id) {return nodes[id] ??= {addEventListener(){}};}};
"""
        + html[
            html.index("    function tokenDifference") : html.index(
                "    function showRecentModels"
            )
        ]
        + """
const set = (...inputs) => { pairLab.querySelectorAll = () => inputs.map(value => ({value})); updatePair(); };
set('4800','1200','100','50');
assert.equal(pairOutput.textContent, 'Preview · 3,600 saved · 75.0% less');
assert.equal(pairCLI.textContent, '');
nodes['pair-match'].checked = true;
set('0','5','100','50');
assert.equal(pairOutput.textContent,'Preview · 5 more');
assert.match(pairCLI.textContent,/--baseline-tokens 0 --factory-tokens 5/);
set('', '', '1500', '800');
assert.match(pairCLI.textContent,/--baseline-usage-json baseline.json --factory-usage-json factory.json/);
set('1;exit','7','120','41');
assert.equal(pairCLI.textContent,'');
assert.equal(pairCopy.hidden,true);
set('11','11','0','0');
assert.equal(pairOutput.textContent,'Preview · No change');
assert.equal(pairCLI.textContent,'');
""",
        encoding="utf8",
    )
    subprocess.run([node, str(script)], check=True, timeout=30)


def test_live_session_alerts_never_mix_sessions_or_change_savings(tmp_path):
    from factoryline import live_activity as live
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    expect = api.expect
    payload = live.live_view_snapshot(tmp_path)
    recent = dict(
        sessions=2,
        priced_sessions=1,
        peak_tokens="80",
        peak_usd="0.08",
        model_tokens={"sonnet": "72", "unknown": "8"},
    )
    payload["host_usage"] = dict(
        sessions=3, tokens_in="9000", tokens_out="400", action="reported", recent=recent
    )
    payload["thread_usage"] = dict(
        sessions=1,
        tokens_in="30",
        tokens_out="4",
        action="reported",
        detail={"usd": "0.012"},
    )
    url = "http://studio.test/activity?view=guided&panel=1"
    with api.sync_playwright() as playwright:
        if not Path(playwright.chromium.executable_path).is_file():
            pytest.skip("Live panel verification requires Chromium")
        with playwright.chromium.launch() as browser:
            page = browser.new_page(
                viewport={"width": 360, "height": 740}, reduced_motion="reduce"
            )
            page.route(
                url,
                lambda r: r.fulfill(body=_activity_html("t"), content_type="text/html"),
            )
            page.route("http://studio.test/api/live", lambda r: r.fulfill(json=payload))
            page.goto(url)
            page.locator("#panel-meter").click()
            warning = page.locator("#meter-warning")
            models = page.locator("#meter-models")
            expect(models).to_contain_text("Sonnet 72 · Unattributed 8")
            tokens = page.get_by_label("Tokens per session")
            usd = page.get_by_label("US$ per session")
            expect(warning).to_be_hidden()
            page.locator("#base-count").fill("200")
            page.locator("#cf-count").fill("100")
            tokens.fill("101")
            expect(warning).to_be_hidden()
            tokens.fill("100")
            usd.fill("0.10")
            expect(warning).to_contain_text("80% used · tokens + cost")
            expect(warning).to_contain_text("Cost coverage incomplete")
            tokens.fill("80")
            expect(warning).to_contain_text("Limit reached · tokens")
            usd.fill("1e4")
            expect(usd).to_have_attribute("aria-invalid", "true")
            expect(warning).to_contain_text("Limit reached · tokens")
            expect(page.locator("#pair-result")).to_contain_text("100 saved")
            expect(page.locator("#tokens-saved")).to_have_text("9,400 tokens")
            expect(page.locator("#thread-usage")).to_contain_text(
                "30 in · 4 out · US$0.012"
            )
            assert page.evaluate("document.body.scrollWidth <= innerWidth")
            # Drop a reply that is already on its way, or it restores the old models.
            page.evaluate(
                "poll = () => {}; ++checkGeneration; clearTimeout(timer);"
                "sessionUsage = {}; showRecentModels()"
            )
            expect(models).to_contain_text("Model family unavailable")
            usd.fill("0.10")
            for source, scope in (
                ("codex", "Thread total"),
                ("claude", "Last reply"),
                ("opencode", "Observed messages"),
            ):
                page.evaluate(
                    """source => paintTokenSavings(null, null, null, null, null,
                       {source, tokens:'80', age:'current'})""",
                    source,
                )
                expect(warning).to_contain_text("Limit reached · tokens")
                expect(warning).to_contain_text(scope)
                expect(warning).to_contain_text("Cost coverage incomplete")
            page.evaluate("""paintTokenSavings(null, null, null, null, null,
                          {source:'codex', tokens:'9999', age:'history'})""")
            expect(warning).to_have_text("Alerts waiting for data")
            page.evaluate("clearTimeout(timer); signal('offline', 'Disconnected')")
            expect(warning).to_have_text("Alerts waiting for data")
            expect(models).to_be_hidden()
            page.locator("#clear-limits").press("Enter")
            expect(warning).to_be_hidden()
            expect(tokens).to_be_focused()
            expect(usd).to_have_value("")


def _assert_live_working_cards(page, snapshot, cards, expect):
    from factoryline.live_activity import BRICKS

    cards[0].hover()
    for card in cards:
        expect(card).to_have_css("transform", "none")
        assert (
            card.evaluate("card => getComputedStyle(card, '::before').content")
            == "none"
        )

    snapshot["active_by_brick"] = {
        brick: {
            "brick": brick,
            "action": "verify",
            "elapsed_ms": 20,
            "current_file": f"src/{brick}.py",
        }
        for brick in BRICKS
    }
    page.evaluate("clearTimeout(timer); poll()")
    expect(page.locator("#work-signal")).to_contain_text("verify")
    for brick, card in zip(BRICKS, cards):
        expect(card).to_have_css("animation-name", "working-glow")
        assert (
            card.evaluate("el => getComputedStyle(el, '::before').animationName")
            == "work-sweep"
        )
        expect(card).to_have_attribute("data-running", "true")
        expect(card).not_to_have_css("transform", "none")
        assert (
            card.evaluate("card => getComputedStyle(card, '::before').boxShadow")
            != "none"
        )
        expect(card.locator(".brick-description")).to_have_text(f"src/{brick}.py")


def test_live_pipeline_quick_actions_fit_at_534px(tmp_path):
    with _factory_scene(tmp_path, width=534, height=760) as (page, expect):
        toolbar = page.get_by_role("toolbar", name="Pipeline quick actions")
        expect(toolbar).to_be_visible()
        buttons = toolbar.get_by_role("button")
        expect(buttons).to_have_count(6)
        sizes = buttons.evaluate_all("""buttons => buttons.map(button => {
          const rect = button.getBoundingClientRect();
          const hit = getComputedStyle(button, "::before");
          return [rect.top, rect.height, rect.height-parseFloat(hit.top)-parseFloat(hit.bottom)];
        })""")
        assert len({top for top, _, _ in sizes}) == 1
        assert all(height == 27 and target >= 44 for _, height, target in sizes)


def test_live_arrows_stay_between_bricks_at_all_breakpoints():
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    with api.sync_playwright() as browser:
        if not Path(browser.chromium.executable_path).is_file():
            pytest.skip("Needs Chromium")
        with browser.chromium.launch() as chrome:
            page = chrome.new_page()
            page.route(
                "**/*",
                lambda r: r.fulfill(
                    body=_activity_html("fixture"), content_type="text/html"
                )
                if "/activity" in r.request.url
                else r.fulfill(json={}),
            )
            for width in (360, 566, 1340):
                page.set_viewport_size({"width": width, "height": 800})
                page.goto(
                    "http://studio.test/activity" + ("?panel=1" if width == 360 else "")
                )
                failures = page.evaluate("""() => {
                  clearTimeout(timer);
                  const keys = ["host", ...slots.keys()], failures=[], colors=new Set();
                  showTransfer({from_module:"host",to_module:"factory",dispatch:"Codex"},true,false);
                  const svg=routeMap.getBoundingClientRect(), path=routeMap.querySelector(".wire");
                  const boxes=[...slots.values()].map(s=>s.getBoundingClientRect());
                  let bridges=0;
                  for (const from of keys) for (const to of keys) {
                    if (from===to) continue;
                    Object.assign(routeMap.dataset, {from,to});
                    traceRoute();
                    if(from!=="host")colors.add(getComputedStyle(path).stroke);
                    const bridge=routeMap.dataset.bridge==="true";
                    if(bridge) bridges++;
                    const length=path.getTotalLength();
                    const start=path.getPointAtLength(0), end=path.getPointAtLength(length);
                    if (Math.abs(start.x-end.x)<1 && Math.abs(start.y-end.y)<45 && length>50)
                      failures.push([from,to,"detour"]);
                    for (let i=0; i<length; i+=5) {
                      const p=path.getPointAtLength(i), x=svg.x+p.x, y=svg.y+p.y;
                      if (boxes.some((r,j)=>x>r.left && x<r.right && y>r.top && y<r.bottom &&
                        !(bridge && cards[j].dataset.state==="idle" && y<=r.top+6 &&
                          cards[j].dataset.brick!==from && cards[j].dataset.brick!==to))) {
                        failures.push([from,to,"overlap"]); break;
                      }
                    }
                  }
                  if(colors.size!==slots.size || !bridges) failures.push(["missing route colors or bridges",colors.size,bridges]);
                  Object.assign(routeMap.dataset,{from:"factory",to:"forge"});
                  const middle=slots.get("specline").querySelector(".brick");
                  for (const state of ["running","error","complete","idle"]) {
                    middle.dataset.state=state;
                    traceRoute();
                    if((routeMap.dataset.bridge==="true")!==(state==="idle")) failures.push(["unsafe crossing",state]);
                  }
                  return failures;
                }""")
                assert not failures, (width, failures)
                assert page.evaluate("""() => {
                    const watch=new MutationObserver(()=>{});
                    watch.observe(routeMap,{subtree:true,attributes:true});
                    traceRoute();
                    return watch.takeRecords().length===0;
                }""")
                pulse = page.locator("#route-map .pulse")
                page.locator("#foundry-style-enterprise").click()
                api.expect(pulse).to_have_css("animation-name", "none")
                page.locator("#foundry-style-solo").click()
                api.expect(pulse).to_have_css("animation-name", "route-pulse")


def _assert_arrow_moves(route):
    """Check actual SVG dash movement and direction, not only CSS class names."""
    pulse = route.locator(".pulse")
    assert pulse.evaluate("""async path => {
        const start = Number.parseFloat(getComputedStyle(path).strokeDashoffset);
        for (let n = 0; n < 60; n++) {
          await new Promise(requestAnimationFrame);
          const delta = (start - parseFloat(getComputedStyle(path).strokeDashoffset) + 64) % 64;
          if (delta > 0.2 && delta < 32) return true;
        }
        return false;
    }""")
    assert route.evaluate("""svg => {
        const path = svg.querySelector(".wire");
        const end = path.getPointAtLength(path.getTotalLength());
        const to = svg.dataset.to;
        const box = svg.getBoundingClientRect();
        const target = document.querySelector('[data-brick="' + to + '"]').parentElement.getBoundingClientRect();
        return Math.abs(end.x + box.left - target.left - target.width / 2) < 2 &&
          Math.abs(end.y + box.top - target.top + 6) < 2;
    }""")


def _assert_live_transfers(page, snapshot, cards, route, expect):
    import re

    for source, target in [
        ("specline", "forgeline"),
        ("prestige", "specline"),
        ("hsf", "appforge"),
    ]:
        ts = "2026-12-14T11:00:00Z"
        assembly = dict(
            status="active",
            available=False,
            current_stage=dict(module=target, stage="check", started_at=ts),
            recent_handoffs=[
                dict(
                    from_module=source,
                    from_stage="proof",
                    to_module=target,
                    to_stage="check",
                    started_at=ts,
                )
            ],
            recent_stages=[
                dict(
                    module=source,
                    stage="proof",
                    status="failed",
                    resolved=True,
                    finished_at="2026-12-14T10:59:00Z",
                ),
                dict(
                    module=source,
                    stage="proof",
                    status="ok",
                    finished_at="2026-12-14T10:59:59Z",
                ),
            ],
        )
        snapshot["assembly"] = assembly
        # A timer can already own the fetch. Wait for it before requesting
        # the next fixture, then hold that snapshot during the motion check.
        page.wait_for_function("() => !inFlight && !streamActive && !!agentEpoch")
        page.evaluate(
            "async () => { clearTimeout(timer); await poll(); clearTimeout(timer); }"
        )
        expect(route).to_have_attribute("data-from", source)
        expect(route).to_have_attribute(
            "data-to", "forge" if target == "forgeline" else target
        )
        expect(route).to_have_attribute("data-repaired", "true")
        expect(route.locator(".pulse")).to_have_css("animation-name", "route-pulse")
        expect(page.locator("#handoff-badge")).to_have_text("Resolved")
        _assert_arrow_moves(route)
    page.set_viewport_size({"width": 375, "height": 800})
    expect(route.locator(".wire")).to_have_attribute(
        "d", re.compile(r".* H[-0-9.]+ V[-0-9.]+ H.*")
    )
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    _assert_arrow_moves(route)
    page.locator("#pause").click()
    expect(route.locator(".pulse")).to_have_css("animation-play-state", "paused")
    page.locator("#pause").click()
    page.emulate_media(reduced_motion="reduce")
    expect(route.locator(".pulse")).to_have_css("animation-name", "none")
    replay = page.locator("#replay-flow")
    expect(replay).to_be_hidden()
    assembly.update(
        available=True,
        status="waiting_for_human",
        paused_at="architecture_approval",
        current_stage=None,
    )
    assembly["recent_handoffs"].insert(
        0,
        dict(
            from_module="specline",
            from_stage="gate-plan",
            to_module="forgeline",
            to_stage="expand",
            started_at="2026-12-14T10:55:00Z",
        ),
    )
    page.evaluate("clearTimeout(timer); poll()")
    expect(page.locator("#assembly-stage")).to_contain_text(
        "approve the ForgeLine architecture"
    )
    replay.click()
    expect(page.locator("#handoff-badge")).to_have_text("Replay 1 of 2")
    expect(route).to_have_attribute("data-from", "specline")
    expect(route).to_have_attribute("data-to", "forge")
    expect(route).to_have_attribute("data-live", "false")
    expect(route.locator(".pulse")).to_have_css("animation-name", "none")
    expect(page.locator("#running-count")).to_have_text("6")
    page.locator("#pause").click()
    expect(route).to_have_attribute("data-from", "hsf")
    expect(replay).to_be_disabled()
    page.locator("#pause").click()
    expect(replay).to_be_enabled()
    replay.click()
    page.set_viewport_size({"width": 1280, "height": 900})
    snapshot["assembly"] = None
    page.evaluate("clearTimeout(timer); poll()")
    expect(route).to_be_hidden()
    expect(replay).to_be_hidden()
    expect(page.locator("#handoff-badge")).to_have_text("Handoffs")
    expect(cards[0]).to_have_css("animation-name", "none")
    expect(cards[0]).not_to_have_css("transform", "none")


def _assert_live_productivity(page, expect):
    """Progress requires evidence. Views can never hide an outstanding gate."""
    page.evaluate("""() => {
      clearTimeout(timer);
      window.baseFrame = latestLive;
      paint({...latestLive, weekly:{passes:4,checks:8,streak:3,best_ms:812,reused:2,
        repairs:1,boss_wins:1,repeat_priority:"correctness",repeat_count:2,days:[1,0,0,1,1,0,1],
        last_recovery:{attempts:2,verdict:"BLOCK",before:"a".repeat(64),after:"b".repeat(64),
          before_ms:730,after_ms:420,guidance:"Review Python findings."},
        pairs:2,saved_ms:-1200}, assistant:{state:"READY"},resources:{active_bricks:2,
        cpu_workers_per_brick:1,memory_mib_per_brick:768,model_tokens_per_brick:0}});
    }""")
    expect(page.locator("#week-head")).to_contain_text("3 in a row")
    expect(page.locator("#week-head")).to_contain_text("4 changes passed")
    expect(page.locator("#week-head")).to_contain_text("slower across 2 matched runs")
    expect(page.locator("#prepare-note")).to_contain_text("Recheck")
    page.get_by_role("button", name="Mission control", exact=True).click()
    expect(page.locator("#weekly")).to_have_attribute("open", "")
    expect(page.locator("#personal-records")).to_contain_text("812 ms")
    expect(page.locator("#week-cost")).to_contain_text("slower")
    expect(page.locator("#habit")).to_contain_text("Correctness")
    replay = page.locator("#week-recovery")
    expect(replay).to_be_visible()
    replay.locator("summary").press("Enter")
    expect(replay).to_contain_text("Review Python findings.")
    expect(replay).to_contain_text("730 ms")
    expect(replay).to_contain_text("420 ms")
    expect(replay.locator("code")).to_have_text(["a" * 64, "b" * 64])
    expect(page.locator("#week-chart i")).to_have_count(7)
    expect(page.locator("#capacity")).to_contain_text("768 MiB")
    expect(page.locator("#capacity")).to_contain_text("0 model tokens")
    page.get_by_role("button", name="Guided", exact=True).click()
    expect(page.locator("#pilot-help")).to_be_visible()
    page.set_viewport_size({"width": 360, "height": 820})
    assert page.evaluate("document.body.scrollWidth <= innerWidth")
    page.get_by_role("button", name="Professional", exact=True).click()
    page.evaluate("""() => {
      paint({...baseFrame, assistant:{state:"CHECKING"}});
    }""")
    expect(page.locator("#pilot-check")).to_be_disabled()
    expect(replay).to_be_hidden()
    page.evaluate(
        """() => paint({...baseFrame, active_by_brick:{},assistant:{state:"PREPARING"}})"""
    )
    expect(page.locator("#pilot-check")).to_have_text("Queue recheck")
    expect(page.locator("#pilot-check")).to_be_enabled()
    expect(page.locator('[data-brick="factory"] .brick-state')).to_have_text(
        "Preparing staged scan"
    )
    page.evaluate("""() => paint({...baseFrame, active_by_brick:{}, assembly:null,
        assistant:{state:"CHECKING",queued:true,elapsed_ms:12000}})""")
    expect(page.locator("#pilot-check")).to_have_text("Recheck queued")
    expect(page.locator("#pilot-check")).to_be_disabled()
    expect(page.locator("#live-progress-state")).to_have_text("Queued")
    expect(page.locator("#live-progress-elapsed")).to_have_text("Elapsed 12 s")
    expect(page.locator("#live-progress-percent")).to_be_hidden()
    expect(page.locator("#prepare-note")).to_contain_text("after preparation")
    page.evaluate("""() => {
      const missing={brick:"factory",action:"check",status:"finished",exit_code:2};
      paint({...baseFrame,active_by_brick:{},latest_by_brick:{factory:missing},issue_history:[missing],
        daily_check:{verdict:"NO_CHANGES",scope:"staged",lanes:0,elapsed_ms:5,receipt_sha256:"c".repeat(64)},
        assistant:{state:"EMPTY"}});
    }""")
    expect(page.locator("#prepare-note")).to_contain_text("No staged changes")
    expect(page.locator("#pilot-check")).to_be_disabled()
    expect(page.locator("#check-title")).to_contain_text("No staged changes")
    page.locator('[data-show="open"]').click()
    expect(page.locator("#operations")).to_contain_text("Original scope unavailable")
    page.locator("#back-summary").click()
    page.evaluate("""() => {
      const past={brick:"factory",action:"check",status:"finished",exit_code:2,history_only:true};
      paint({...baseFrame,active_by_brick:{},latest_by_brick:{factory:past},issue_history:[past]});
    }""")
    expect(page.locator('[data-brick="factory"] .brick-state')).to_contain_text(
        "Review history"
    )
    expect(page.locator('[data-brick="factory"]')).to_have_attribute(
        "data-state", "idle"
    )
    page.locator('[data-brick="factory"]').click()
    expect(page.locator("#brick-retry")).to_be_hidden()
    expect(page.locator("#attention-count")).to_have_text("0")
    expect(page.locator("#attention-card")).to_have_attribute("data-alert", "false")
    expect(page.locator("#attention-summary")).to_contain_text("Issue history")
    expect(page.locator("#prior-checks")).to_contain_text("1 earlier run unverified")
    page.locator("#prior-checks").click()
    expect(page.locator("#operations")).to_contain_text("Original scope unavailable")
    page.locator("#back-summary").click()
    page.locator('[data-show="open"]').click()
    expect(page.locator("#operations li")).to_have_count(0)
    page.locator("#back-summary").click()
    page.evaluate("""() => {
      const old={brick:"factory",action:"check",status:"finished",exit_code:2,verdict:"BLOCK",
        target_sha256:"a".repeat(64),history_only:true,superseded:true};
      paint({...baseFrame,active_by_brick:{},latest_by_brick:{},issue_history:[old]});
    }""")
    expect(page.locator("#attention-count")).to_have_text("0")
    page.locator("#prior-checks").click()
    expect(page.locator("#operations")).to_contain_text("BLOCK · superseded")
    expect(page.locator("#operations")).to_contain_text("Superseded, not passed")
    page.locator("#back-summary").click()
    page.evaluate("""() => {
      const gone={brick:"factory",action:"check",status:"stale",history_only:true};
      paint({...baseFrame,active_by_brick:{},latest_by_brick:{factory:gone},issue_history:[gone]});
    }""")
    expect(page.locator('[data-brick="factory"] .brick-state')).to_have_text("Idle")
    expect(page.locator("#attention-count")).to_have_text("0")
    page.evaluate("""() => {
      const failed={brick:"factory",action:"check",status:"finished",exit_code:2,retry_staged:true};
      paint({...baseFrame,active_by_brick:{},latest_by_brick:{factory:failed},
        assistant:{state:"READY"},issue_history:[failed],assembly:null});
    }""")
    expect(page.locator("#brick-retry")).to_be_visible()
    expect(page.locator("#brick-retry")).to_be_enabled()
    page.evaluate("() => {paint(baseFrame);delete window.baseFrame;}")
    expect(page.locator("#pilot-check")).to_be_hidden()
    page.set_viewport_size({"width": 1280, "height": 900})


def _assert_live_pending_checks(page, expect):
    """A new gate is current without resolving a different failed command."""
    page.evaluate("""() => {
      clearTimeout(timer);
      const issue={brick:"factory",host:"codex",action:"verify-workers",status:"finished",
        exit_code:2,started_at:"2026-01-01T00:00:00Z",heartbeat_at:"2026-01-01T00:00:02Z"};
      const gate={...issue,action:"architecture",exit_code:0,started_at:"2026-01-01T00:00:03Z",
        heartbeat_at:"2026-01-01T00:00:04Z"};
      window.pendingRun={...latestLive,latest_by_brick:{factory:issue},active_by_brick:{},
        focus:{focus_brick:"factory",situation:"ATTENTION",next_action:"REVIEW_FAILURE"},
        assembly:null,daily_check:null,operations:[gate,issue],issue_history:[issue],resolved_commands:0};
      paint(pendingRun);
    }""")
    card = page.locator('.brick[data-brick="factory"]')
    expect(card).to_have_attribute("data-state", "complete")
    expect(card).to_have_attribute("data-open-error", "false")
    expect(card).to_contain_text("Architecture complete")
    expect(page.locator("#focus-step")).to_contain_text("Earlier issue")
    expect(page.locator("#focus-step")).to_contain_text("1 failed attempt still open")
    expect(page.locator("#focus-step")).to_have_attribute("data-outstanding", "true")
    expect(page.locator('#attention-card [data-show="open"]')).to_have_text(
        "Need attention"
    )
    expect(page.locator("#brick-remedy")).to_be_hidden()
    expect(page.locator("#trail-step")).not_to_contain_text("open issue")
    expect(page.locator("#pilot-next")).to_contain_text("Open issues")
    page.locator("#focus-step").press("Enter")
    expect(page.locator("#operations-title")).to_be_focused()
    expect(page.locator("#operations")).to_contain_text("verify-workers")
    page.keyboard.press("Escape")
    expect(page.locator("#focus-step")).to_be_focused()
    expect(page.locator("#attention-count")).to_have_text("1")
    expect(page.locator("#attention-card")).to_have_attribute("data-alert", "true")
    expect(page.locator("#attention-summary")).to_contain_text(
        "1 earlier issue still open"
    )
    expect(page.locator("#resolved-count")).to_have_text("0")
    page.locator('[data-show="open"]').click()
    expect(page.locator("#operations")).to_contain_text("verify-workers")
    page.keyboard.press("Escape")
    page.evaluate("""() => {
      const scan={...pendingRun.operations[0], action:"scan", verdict:"INCOMPLETE", observations:0,
        receipt_sha256:"a".repeat(64), target_sha256:"b".repeat(64), heartbeat_at:"2026-01-01T00:00:06Z"};
      paint({...pendingRun, operations:[pendingRun.operations[0],scan], issue_history:[scan,...pendingRun.issue_history]});
    }""")
    expect(card).to_contain_text("Scan limited")
    expect(page.locator("#attention-count")).to_have_text("2")
    for override in [
        {"action": "doctor"},
        {"started_at": "2026-01-01T00:00:01Z"},
        {"action": "verify-workers"},
        {"action": "scan"},
        {"action": "check"},
        {"exit_code": 2},
        {"verdict": "INCOMPLETE"},
    ]:
        page.evaluate(
            """o => paint({...pendingRun, operations:[{...pendingRun.operations[0], ...o}]})""",
            override,
        )
        expect(card).to_have_attribute("data-state", "error")
        expect(page.locator("#attention-count")).to_have_text("1")
    # A check with nothing staged checked nothing, so the last real gate still counts.
    page.evaluate("""() => {
      const empty={...pendingRun.operations[0],action:"check",verdict:"NO_CHANGES",
        started_at:"2026-01-01T00:00:07Z",heartbeat_at:"2026-01-01T00:00:08Z"};
      paint({...pendingRun,operations:[empty,...pendingRun.operations]});
    }""")
    expect(card).to_contain_text("Architecture complete")
    expect(page.locator("#attention-count")).to_have_text("1")
    expect(page.locator("#attention-summary")).to_contain_text(
        "1 earlier issue still open"
    )
    page.evaluate("""() => {
      const old={...pendingRun.issue_history[0],action:"scan",target_sha256:"a".repeat(64),verdict:"BLOCK"};
      const repaired={...old,target_sha256:"b".repeat(64),resolved:true};
      const pass={...pendingRun.operations[0],action:"scan",target_sha256:repaired.target_sha256,
        verdict:"PASS",receipt_sha256:"c".repeat(64),recovered:true};
      window.afterFix={...pendingRun,operations:[],last_gate_by_brick:{factory:pass},
        latest_by_brick:{factory:old},issue_history:[repaired,old],resolved_commands:1};
      paint(afterFix);
    }""")
    expect(card).to_contain_text("Scan resolved")
    expect(page.locator("#attention-count")).to_have_text("1")
    expect(page.locator("#attention-summary")).to_contain_text(
        "1 earlier issue still open"
    )
    expect(page.locator("#resolved-count")).to_have_text("1")
    page.evaluate("""() => {
      const current={...afterFix.latest_by_brick.factory,brick:"forge",action:"qa"};
      paint({...afterFix,latest_by_brick:{...afterFix.latest_by_brick,forge:current},
        issue_history:[current,...afterFix.issue_history]});
    }""")
    expect(page.locator("#attention-count")).to_have_text("2")
    expect(page.locator("#focus-step")).to_contain_text("ForgeLine")
    expect(page.locator("#focus-step")).to_have_attribute("data-attention", "true")
    expect(page.locator("#trail-step")).to_contain_text("open issue")
    page.evaluate("""() => {
      const pass=afterFix.last_gate_by_brick.factory;
      paint({...afterFix,latest_by_brick:{factory:pass},resolved_commands:2,
        issue_history:afterFix.issue_history.map(row=>({...row,resolved:true}))});
    }""")
    expect(page.locator("#focus-step")).to_be_hidden()
    expect(page.locator("#trail-step")).not_to_contain_text("open issue")
    expect(page.locator("#attention-summary")).to_have_text("No open issues")
    expect(page.locator("#attention-badge")).to_have_text("Clear")
    expect(page.locator("#attention-count")).to_have_text("0")
    expect(page.locator("#resolved-count")).to_have_text("2")


def _assert_live_summary_shortcuts(page, expect):
    """Counters lead to real evidence including simultaneous work and earlier retries."""
    page.evaluate("""() => {
      const failed={brick:"factory",action:"check",host:"codex",status:"finished",
        verdict:"BLOCK",exit_code:2,receipt_sha256:"a".repeat(64),target_sha256:"c".repeat(64)};
      const prior={...failed,started_at:"2026-01-01T00:00:00Z"};
      const other={...failed,target_sha256:"d".repeat(64),receipt_sha256:"e".repeat(64)};
      const active={brick:"forge",host:"codex",action:"verify",status:"running",current_file:"screen.ts"};
      const stage={module:"hsf",stage:"Compile decisions",status:"failed"};
      const live={available:true,status:"active",current_stage:{module:"specline",stage:"Confirm intent"},
        recent_stages:[{...stage,stage:"Prior proof",resolved:true}, stage],resolved_stages:1};
      const daily={verdict:"PASS",scope:"pr",receipt_sha256:"b".repeat(64),review:{next_action:"UNRELATED"}};
      const complete={brick:"factory",action:"doctor",host:"codex",status:"finished",exit_code:0};
      const history=[failed,prior,other,{...failed,brick:"prestige",resolved:true}];
      window.trailFixture={...latestLive,operations:[complete],latest_by_brick:{factory:failed},
        active_by_brick:{forge:active},issue_history:history,assembly:live,daily_check:daily,resolved_commands:1};
      clearTimeout(timer);
      paint(window.trailFixture);
    }""")
    history = page.locator("#operations")
    jump = page.locator('[data-show="open"]')
    page.locator("#op-search").fill("old search")
    jump.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#operations-title")).to_be_focused()
    expect(page.locator("#op-search")).to_have_value("")
    expect(page.locator("#attention-count")).to_have_text("3")
    expect(page.locator("#attention-count")).to_have_attribute(
        "aria-label", "3 open issues"
    )
    expect(history.locator("li")).to_have_count(3)
    expect(history).to_contain_text("2 attempts")
    expect(history.locator('[data-tone="error"] .run-state')).to_have_count(3)
    expect(history.locator("li").first.locator(".run-meta")).to_contain_text("Codex")
    expect(history).to_contain_text("scope cccccccc")
    expect(history).to_contain_text("scope dddddddd")
    expect(history).to_contain_text("Compile decisions")
    expect(history).not_to_contain_text("UNRELATED")
    expect(page.locator("#focus-step")).not_to_contain_text("UNRELATED")
    page.keyboard.press("Escape")
    expect(jump).to_be_focused()
    page.locator('[data-show="running"]').click()
    expect(history).to_contain_text("Confirm intent")
    expect(history).to_contain_text("screen.ts")
    page.locator('[data-show="resolved"]').click()
    expect(history).to_contain_text("Prior proof")
    expect(history.locator('[data-tone="good"] .run-state')).to_have_count(2)
    expect(history.locator(".tip")).to_have_count(0)
    expect(history).to_contain_text("Prestige")
    expect(history.locator("li")).to_have_count(2)
    expect(history).to_contain_text("Original · Blocked")
    expect(history).to_contain_text("Rerun proof unavailable")
    page.evaluate("""() => {
      const retry={...trailFixture.issue_history[0],action:"scan",exit_code:0,verdict:"STATIC_CLEAN",
        receipt_sha256:"f".repeat(64),started_at:"2026-01-01T00:00:03Z",heartbeat_at:"2026-01-01T00:00:04Z"};
      const issue={...trailFixture.issue_history[0],action:"scan",resolved:true,
        started_at:"2026-01-01T00:00:01Z",heartbeat_at:"2026-01-01T00:00:02Z",
        retry_started_at:retry.started_at,retry_receipt_sha256:retry.receipt_sha256,argv:"private-argument"};
      paint({...trailFixture, operations:[retry], issue_history:[issue]});
    }""")
    expect(history).to_contain_text("Rerun · Static checks clean · ffffffffff")
    expect(history).not_to_contain_text("Verified rerun")
    expect(history).not_to_contain_text("private-argument")
    page.evaluate("() => paint(trailFixture)")
    page.locator('[data-show="complete"]').click()
    expect(history).to_contain_text("doctor")
    expect(history).not_to_contain_text("Awaiting rerun")
    expect(history.locator("li")).to_have_count(1)
    page.locator('[data-filter="attention"]').click()
    expect(history.locator("li")).to_have_count(6)
    groups = page.locator("#operations > li")
    expect(groups).to_have_count(5)
    expect(groups.first).to_contain_text("Source · Codex")
    expect(groups.first).to_contain_text("Awaiting rerun")
    expect(groups.first.locator(".tip")).to_have_count(1)
    disclosure = groups.first.get_by_text("1 other attempt")
    disclosure.focus()
    page.keyboard.press("Enter")
    expect(groups.first.locator("ol li")).to_be_visible()
    page.set_viewport_size({"width": 360, "height": 820})
    assert page.evaluate("document.body.scrollWidth <= innerWidth")
    page.locator('[data-show="open"]').click()
    assert page.evaluate("document.body.scrollWidth <= innerWidth")
    expect(page.locator("#issue-scope")).to_have_text("2 bricks · 3 open issues")
    expect(page.locator("#foundry-now-cooking")).to_contain_text("3 open issues")
    page.evaluate("""() => {
      const gap = {...trailFixture.issue_history[0], action:"scan", exit_code:0,
        observations:1, verdict:"INCOMPLETE", target_sha256:"f".repeat(64)};
      paint({...trailFixture, issue_history:[...trailFixture.issue_history,gap]});
    }""")
    expect(page.locator("#foundry-now-cooking")).to_contain_text(
        "3 failed checks · 1 coverage gap"
    )
    expect(page.locator("#issue-scope")).to_have_text(
        "2 bricks · 3 failed checks · 1 coverage gap"
    )
    page.evaluate("() => paint(trailFixture)")
    top, bottom = page.evaluate("""() => [document.getElementById('operations-title')
        .getBoundingClientRect().top, document.querySelector('header.bar').getBoundingClientRect().bottom]""")
    assert top >= bottom
    evidence = history.locator("details").first
    expect(evidence.locator("code").first).to_be_hidden()
    evidence.locator("summary").focus()
    page.keyboard.press("Enter")
    expect(evidence.locator("code").first).to_have_text("a" * 64)
    assert page.evaluate("document.body.scrollWidth <= innerWidth")
    page.evaluate("""() => {
      const data=window.trailFixture;
      data.daily_check.receipt_sha256="a".repeat(64);
      data.daily_check.verdict="BLOCK";
      data.daily_check.review.next_action="Review exact receipt";
      paint(data);
    }""")
    expect(evidence.locator("summary")).to_be_focused()
    expect(evidence.locator("code").first).to_be_visible()
    expect(history.locator("li").filter(has_text="Review exact receipt")).to_have_count(
        1
    )
    page.set_viewport_size({"width": 1280, "height": 900})
    page.locator('[data-filter="all"]').click()
    page.evaluate("delete window.trailFixture; clearTimeout(timer); poll()")


def _assert_live_brick_outcomes(page, snapshot, cards, expect):
    from factoryline.live_activity import BRICKS

    for index, exit_code in enumerate((0, 1)):
        brick = BRICKS[index]
        snapshot["latest_by_brick"][brick] = {
            **snapshot["active_by_brick"].pop(brick),
            "status": "finished",
            "exit_code": exit_code,
        }
    page.evaluate("clearTimeout(timer); poll()")
    for card, state in zip(cards[:2], ("complete", "error")):
        expect(card).to_have_attribute("data-state", state)
        expect(card).to_have_css("transform", "none")
        expect(card.locator(".brick-description[data-file]")).to_have_count(0)


def test_live_error_replay_is_read_only_until_explicit_staged_retry(tmp_path):
    import hashlib
    from factoryline.live_activity import live_view_snapshot

    api = pytest.importorskip("playwright.sync_api")
    from factoryline.studio import _activity_html

    html = _activity_html("test-token")
    issue = dict(
        brick="factory",
        host="codex",
        action="check",
        status="finished",
        started_at="2026-01-01T00:01:00Z",
        exit_code=2,
        verdict="BLOCK",
        receipt_sha256="a" * 64,
        target_sha256="b" * 64,
        retry_staged=True,
        argv="private-argument",
    )
    frame = live_view_snapshot(tmp_path)
    frame.update(
        operations=[issue], latest_by_brick={"factory": issue}, issue_history=[issue]
    )
    posts = []

    def request(route):
        if route.request.method == "POST":
            posts.append(
                (
                    route.request.url,
                    route.request.headers.get("x-factory-studio-token"),
                    route.request.post_data,
                )
            )
            route.fulfill(json={"ok": True})
        else:
            route.fulfill(json=frame)

    with api.sync_playwright() as pw:
        if not Path(pw.chromium.executable_path).is_file():
            pytest.skip("Replay requires Chromium")
        with pw.chromium.launch() as browser:
            page = browser.new_page()
            page.route(
                "https://studio.test/",
                lambda route: route.fulfill(content_type="text/html", body=html),
            )
            page.route("https://studio.test/api/live**", request)
            page.goto("https://studio.test/")
            panel = page.locator("#operations details").first
            panel.locator("summary").click()
            api.expect(panel).to_contain_text("Error replay")
            api.expect(panel).to_contain_text("factory live --assist")
            button = panel.get_by_role("button", name="Recheck staged files")
            api.expect(button).to_have_count(0)
            with page.expect_download() as download:
                panel.get_by_role("button", name="Save replay receipt").click()
            data = download.value.path().read_bytes()
            packet = json.loads(data)
            assert b"private-argument" not in data
            assert packet["facts"]["receipt_sha256"] == "a" * 64
            assert packet["facts"]["authority"] == "observation_only"
            assert (
                hashlib.sha256(
                    json.dumps(packet["facts"], separators=(",", ":")).encode()
                ).hexdigest()
                == packet["facts_sha256"]
            )
            frame.update(assistant={"state": "READY"})
            page.evaluate("clearTimeout(timer);poll()")
            api.expect(button).to_be_visible()
            assert posts == []
            page.evaluate("""() => {
                const original = window.fetch;
                window.fetch = (url, options) => {
                    if (url !== "/api/live/recheck") return original(url, options);
                    window.fetch = original;
                    return new Promise(resolve => {
                        window.finishPost = () => resolve(original(url, options));
                    });
                };
            }""")
            button.click()
            assert page.evaluate(
                """frame => {
                paint(frame);
                const disabled = pilotCheck.disabled && retryCheck.disabled;
                pilotCheck.click();
                return disabled;
            }""",
                frame,
            )
            with page.expect_response("https://studio.test/api/live/recheck"):
                page.evaluate("finishPost()")
            assert posts == [
                ("https://studio.test/api/live/recheck", "test-token", None)
            ]
            for motion in ["no-preference", "reduce"]:
                page.emulate_media(reduced_motion=motion)
                assert page.evaluate(
                    """frame => {
                  clearTimeout(timer);
                  const row=frame.issue_history[0];
                  const done={...row,resolved:true,retry_started_at:"2026-01-01T00:02:00Z"};
                  const update=(issues,latest)=>paint({...frame,operations:issues,issue_history:issues,
                    latest_by_brick:latest?{factory:latest}:{},active_by_brick:{}});
                  update([row],row);
                  update([],null);
                  if(document.querySelector(".clear-burst") || attentionCard.dataset.cleared) return false;
                  update([row],row);
                  update([done,row],row);
                  if(attentionCount.textContent!=="1" || attentionCard.dataset.cleared) return false;
                  update([done],null);update([done],null);
                  return attentionCount.textContent==="0" && attentionCard.dataset.cleared==="true" &&
                    document.querySelectorAll(".clear-burst i").length===(reducedMotion.matches?0:16);
                }""",
                    frame,
                )


def _assert_live_layout_controls(page, expect):
    for layout in ("balanced", "senior", "factory"):
        mode_button = page.locator(f'[data-cf-set-mode="{layout}"]')
        mode_button.click()
        expect(mode_button).to_have_attribute("aria-pressed", "true")
        expect(page.locator("#pilot-next")).to_be_visible()
        expect(page.locator("#token-savings")).to_be_visible()
        if layout == "senior":
            expect(page.locator("#senior-deck")).to_be_visible()
            expect(page.locator("#proof-trail")).to_be_hidden()
            expect(page.locator("#sr-cache")).to_have_text("Unavailable")
            expect(page.locator("#sr-janitor")).to_have_text("Unavailable")
        else:
            expect(page.locator("#senior-deck")).to_be_hidden()


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_live_brick_depth_tracks_active_operations(tmp_path, theme):
    from factoryline.live_activity import BRICKS, live_view_snapshot

    playwright_api = pytest.importorskip("playwright.sync_api")
    expect = playwright_api.expect
    from factoryline.studio import _activity_html

    html = _activity_html("test-token")
    snapshot = live_view_snapshot(tmp_path)
    offline = False

    def live_response(route):
        if offline:
            route.abort()
        else:
            route.fulfill(json=snapshot)

    with playwright_api.sync_playwright() as playwright:
        executable = playwright.chromium.executable_path
        if not Path(executable).is_file():
            pytest.skip("Brick depth verification requires Chromium")
        with playwright.chromium.launch(executable_path=executable) as browser:
            page = browser.new_page(viewport={"width": 1280, "height": 900})
            if theme == "dark":
                page.add_init_script(
                    "window.ResizeObserver = undefined; AbortSignal.timeout = undefined"
                )
            url = "http://studio.test/" + ("?theme=dark" if theme == "dark" else "")
            page.route(
                url, lambda route: route.fulfill(content_type="text/html", body=html)
            )
            page.route("http://studio.test/api/live", live_response)
            # Exercise polling fallback explicitly. No request leaves this fixture.
            page.route(
                "http://studio.test/api/live/stream",
                lambda route: route.fulfill(status=404),
            )
            page.route(
                "http://studio.test/api/live/ops-health",
                lambda route: route.fulfill(status=404),
            )
            reports = []

            def monitor(route):
                assert route.request.headers["x-factory-studio-token"] == "test-token"
                reports.append(route.request.url)
                data = {"state": "connected", "active": 1, "ready": 1, "failed": 0}
                if route.request.url.endswith("/summary"):
                    data["summary"] = {"items": 3, "tier": "free-trial"}
                route.fulfill(json=data)

            page.route("http://studio.test/api/live/reporting", monitor)
            page.route("http://studio.test/api/live/reporting/summary", monitor)
            page.goto(url)
            toggle = page.get_by_role("switch", name="Dark mode")
            expect(page.locator("html")).to_have_attribute("data-theme", theme)
            gallery = page.get_by_role("link", name="AppForge designs")
            expect(gallery).to_have_attribute("href", "/appforge")
            gallery.focus()
            expect(gallery).to_be_focused()
            assert gallery.evaluate("""link => {
              const a = getComputedStyle(link);
              const b = getComputedStyle(document.getElementById("connection"));
              return a.borderRadius === b.borderRadius && a.height === b.height &&
                a.boxShadow.includes("inset") && a.backgroundImage.includes("linear-gradient");
            }""")
            toggle.focus()
            page.keyboard.press("Space")
            expect(page.locator("html")).to_have_attribute(
                "data-theme", "dark" if theme == "light" else "light"
            )
            expect(page.locator("#pause")).to_have_text("Pause updates")
            toggle.click()
            expect(page.locator("html")).to_have_attribute("data-theme", theme)
            switch = page.get_by_role("switch", name="RED-TEAM reporting")
            secondary = page.get_by_role("switch", name="Live reports")
            expect(page.locator(".brick-slot #report-switch")).to_be_visible()
            expect(secondary).to_have_attribute("aria-checked", "false")
            expect(page.locator("#bridge-status")).to_have_text("Reporting off")
            expect(switch).to_have_attribute("aria-checked", "false")
            assert not reports
            snapshot["redteam"]["wired"] = True
            page.evaluate("clearTimeout(timer); poll()")
            expect(page.locator("#report-health")).to_contain_text("1 active")
            expect(page.locator('.brick[data-brick="redteam"]')).to_contain_text(
                "active on key"
            )
            expect(secondary).to_have_attribute("aria-checked", "true")
            expect(page.locator("#running-count")).to_have_text("1")
            expect(page.locator("#bridge-status")).to_have_text("1 active on key")
            expect(page.locator("#bridge-request")).to_be_hidden()
            assert len(reports) == 1
            # Hold a background poll across the click. A ready report must stay readable.
            assert page.evaluate("""() => {
              const original = window.fetch;
              window.fetch = (_, {signal}) => {
                window.fetch = original;
                return new Promise((resolve, reject) => {
                  signal.addEventListener("abort", () => reject(signal.reason), {once:true});
                });
              };
              checkReports();
              return reportRequest !== null && !readBrief.disabled;
            }""")
            with page.expect_response("http://studio.test/api/live/reporting/summary"):
                page.locator("#report-read").click()
            expect(page.locator("#report-summary")).to_contain_text("Full trial")
            assert reports[-1].endswith("/summary")
            expect(page.locator("#bridge-request")).to_have_text("Request Pro access")
            secondary.click()
            expect(switch).to_have_attribute("aria-checked", "false")
            expect(page.locator("#report-summary")).to_have_text("")
            expect(page.locator("#bridge-status")).to_have_text("Reporting off")
            expect(page.locator("#report-controls")).to_be_hidden()
            expect(page.locator('.brick[data-brick="redteam"]')).to_have_attribute(
                "data-running", "false"
            )
            page.keyboard.press("1")
            expect(page.locator("#connection")).to_have_text("Idle")
            expect(page.locator("#proof-count")).to_have_text(
                "No completed local proof pairs."
            )
            expect(page.locator("#proof-time")).to_be_hidden()
            expect(page.locator("#award-check")).to_have_attribute(
                "data-earned", "false"
            )
            page.evaluate("""() => {
              const host = {sessions:1, action:'reported', tokens_in:'9',tokens_out:'10'};
              const local = {unknown:0,measured:1,model_free:1,tokens_in:'0',tokens_out:'0'};
              const value = () => document.getElementById('tokens-saved').textContent;
              const check = (v) => { if (value() !== v) throw Error(value()+' != '+v); };
              paintTokenSavings(null,null,host,local); check('19 tokens');
              paintTokenSavings(null,null,null,local); check('0 tokens');
              paintTokenSavings(null,null,{action:'invalid'},null); check('Unavailable');
              paintTokenSavings(null,null,null,null); check('Listening…');
              if (document.querySelector('#token-savings input')) throw Error('manual prompt');
              const log = Array.from({length:12},(_,i)=>({id:'op'+i,brick:'factory',action:'check',
                status:'finished',exit_code:0,verdict:'PASS',started_at:new Date(1000*i).toISOString()}));
              log[9].exit_code=1; log[9].verdict='BLOCK';
              log[10].status='running'; log[11].verdict='INCOMPLETE';
              paintOperations(log);
              const countRows = () => document.querySelectorAll('#operations li:not([hidden])').length;
              if(countRows()!==9 || operations.querySelector('[hidden][data-tone]:not([data-tone=good])'))
                throw Error('hidden blocker, warning, or active operation');
              const more=document.getElementById('operations-more');
              more.click();
              if(countRows()!==12) throw Error('unreachable command history');
              more.click();
              searchQuery='check'; paintOperations(log);
              if(countRows()!==12||!more.hidden) throw Error('filtered search lost commands');
              searchQuery=''; paintOperations([]);
              const native = {source:'codex',tokens:'4500',age:'current'};
              paintTokenSavings(null,null,null,null,null,native); check('4,500 tokens');
              if (document.getElementById('token-usage').textContent !== 'Codex · Thread total') throw Error('scope hidden');
              paintTokenSavings(null,null,host,null,null,native); check('19 tokens');
              paintTokenSavings(null,null,null,null,null,{...native,source:'claude',age:'history'});
              if (!document.getElementById('token-pairs').textContent.includes('Last reply')) throw Error('wrong scope');
              paintTokenSavings(null,null,{...host,action:'stale'},null);
              if (document.getElementById('meter-source').textContent !== 'History') throw Error('stale host');
              paintTokenSavings({pairs:1,saved_tokens:'1',with_factory_tokens:'9',without_factory_tokens:'10'},null,host,local);
              check('19 tokens');
              const comparison = document.getElementById('comparison-value');
              if(comparison.textContent!=='Workspace · 1 saved · 10.0% less') throw Error('lost paired result');
              const cell = key => document.getElementById(key).textContent;
              if(cell('session-saved')!=='—'||cell('lifetime-saved')!=='1') throw Error('mixed periods');
              paintTokenSavings(null,null,null,null,null,native);
              paintTokenSavings(null,null,null,null,null,{...native,tokens:'4576'},'76',null,null,{install:'510'});
              if(cell('session-used')!=='76'||cell('lifetime-used')!=='510'||cell('meter-period')!=='Since install'||cell('pair-count')!=='No matched runs') throw Error('stuck meter');
              if(!cell('usage-delta').includes('+76')) throw Error('live increase missing');
              const context={unit:'tokens',lifetime:{pairs:2,full:'500',brief:'90'},session:{pairs:1,full:'125',brief:'50'}};
              paintTokenSavings(null,null,null,null,null,{...native,tokens:'4576'},'76',null,context);
              if(cell('session-saved')!=='75'||cell('lifetime-saved')!=='410'||!cell('usage-delta').includes('+76')||
                 !cell('pair-count').includes('82%')||cell('meter-base-label')!=='Full') throw Error('context comparison missing');
              paintTokenSavings(null,null,null,null,null,native,'0',null,{...context,unit:'bytes'});
              if(!cell('pair-count').includes('bytes')||cell('usage-delta').includes('+76')) throw Error('mixed units or stale delta');
              const all={pairs:2,saved_tokens:'50',with_factory_tokens:'150',without_factory_tokens:'200'};
              const recent={pairs:1,saved_tokens:'-20',with_factory_tokens:'120',without_factory_tokens:'100'};
              paintTokenSavings(all,null,null,null,null,native,'0',recent,context);
              if(!cell('meter-base-label').includes('Without')) throw Error('pair must take precedence');
              if(cell('session-used')!=='0'||cell('session-saved')!=='-20'||cell('lifetime-saved')!=='50'||
                 cell('session-cf')!=='120'||cell('lifetime-base')!=='200') throw Error('misattributed tokens');
              paintTokenSavings(null,null,null,null,null,{...native,tokens:'1'});
              check('1 token');
              if(cell('session-used')!=='—'||cell('lifetime-saved')!=='—') throw Error('stale session');
              paintTokenSavings(null,null,null,null,null,{...native,source:'claude',tokens:'5900'});
              check('5,900 tokens');
              if(cell('lifetime-used')!=='—'||cell('session-used')!=='—') throw Error('reply inflated into totals');
              const claude={...native,source:'claude',tokens:'15',age:'history'};
              paintTokenSavings(null,null,null,null,null,claude,'50',null,null,{install:'600'});
              if(cell('session-used')!=='50'||!cell('usage-delta').includes('idle')) throw Error('Claude lost idle totals');
              paintTokenSavings(null,null,null,null,null,{...claude,age:'current',tokens:'4'},'54',null,null,{install:'604'});
              if(cell('lifetime-used')!=='604'||!cell('usage-delta').includes('+4')) throw Error('Claude reply delta');
              for (const editor of ['claude','codex']) {
                const latest={full:'125',brief:'50',sequence:1,at_ms:Date.now(),repeated:false};
                const paint=()=>paintTokenSavings(null,null,null,null,null,null,null,null,null,{editor,install:null,comparison:{...context,latest}});
                paint();
                if(!cell('brief-event').includes('75 fewer')||!document.querySelector('#manual-pair').hidden) throw Error('missing live comparison');
                const brief=document.querySelector('#brief-event');
                const sample=brief.dataset.sample;
                tickBriefAge(latest.at_ms+9000);
                if(brief.dataset.age!=='9s ago'||brief.dataset.sample!==sample) throw Error('brief clock stalled or counted again');
                latest.repeated=true; latest.sequence++;
                paint();
                if(!cell('brief-event').includes('Repeat · counted once')||cell('session-saved')!=='75') throw Error('recounted duplicate');
                const fallback={unit:'bytes',full:'420',brief:'120',sequence:3,at_ms:latest.at_ms};
                const help=document.getElementById('meter-help');
                const withBytes=comparison=>paintTokenSavings(null,null,null,null,null,null,null,null,null,{editor,comparison,byte_latest:fallback});
                withBytes(null);
                if(document.querySelectorAll('#meter-help').length!==1||!help.textContent.includes('factory doctor')||
                   !document.getElementById('meter-comparison-help').textContent.toLowerCase().includes('matched runs')) throw Error('recovery and comparison guidance collided');
                if(help.hidden||!cell('brief-event').includes('300 fewer bytes')||cell('session-saved')!=='—'||!cell('pair-count').includes('Sizes only')) throw Error('missing byte guidance');
                withBytes({...context,latest});
                if(help.hidden||cell('session-saved')!=='75') throw Error('mixed bytes and tokens');
                fallback.at_ms--;
                withBytes({...context,latest});
                if(!help.hidden||!cell('brief-event').includes('Repeat')) throw Error('old byte event masked new tokens');
                latest.full='10';latest.brief='15';latest.repeated=false;latest.sequence++;
                paint();
                if(!cell('brief-event').includes('5 more')) throw Error('negative savings hidden');
                if(!cell('brief-event').startsWith('From CF briefs · ')||document.querySelector('#meter-table').dataset.briefs) throw Error('brief source unlabeled');
                if(!document.querySelector('#usage-comparison').title.includes('Used stays live')) throw Error('saved column source missing');
                latest.at_ms=Date.now()-(2*60+5)*60000;latest.sequence++;
                paint();
                const event=document.querySelector('#brief-event');
                if(!cell('brief-event').includes('Last report 2 h 5 min ago')||!cell('brief-event').includes('5 more')||event.dataset.tone!=='stale'||
                   document.querySelector('#meter-table').dataset.briefs!=='stale') throw Error('stale briefs not marked');
                latest.at_ms=Date.now();latest.sequence++;
                paint();
                if(event.dataset.tone==='stale'||document.querySelector('#meter-table').dataset.briefs) throw Error('fresh brief still stale');
              }
              paintTokenSavings({pairs:1,saved_tokens:'9',with_factory_tokens:'1',without_factory_tokens:'10'},null,null,null,null,claude,'54',null,context,{editor:'claude',install:'54',comparison:null});
              if(cell('lifetime-used')!=='54'||cell('lifetime-saved')!=='—'||cell('pair-count')!=='No Claude reports yet') throw Error('cross-editor totals');
              paintTokenSavings({pairs:1,saved_tokens:'5',with_factory_tokens:'9',without_factory_tokens:'10'},null,host,local);
              if(cell('pair-count')!=='Check pair data'||cell('lifetime-saved')!=='—') throw Error('inconsistent savings shown');
              if(document.getElementById("xp"))throw Error("points should be removed");
              const verified = () => document.querySelectorAll('#proof-trail [data-earned="true"]').length;
              paintMilestones(null,null,null,null,{situation:'IDLE'});
              const step=document.getElementById('trail-step');
              if(step.dataset.target!=='first-command') throw Error('missing first check');
              if(!starterCommand('cursor').includes('--app cursor -- factory check --staged')) throw Error('app scope');
              if(starterCommand('bad;command').includes('bad')) throw Error('untrusted command');
              step.click();
              const first=document.getElementById('first-command');
              if(first.hidden || !first.value.endsWith('factory check --staged')) throw Error('no copy fallback');
              paintMilestones(null,null,null,null,{situation:'ATTENTION',next_action:'REVIEW_FAILURE'});
              if(step.dataset.target!=='focus-step'|| !first.hidden) throw Error('issue displaced');
              paintMilestones({verdict:'PASS',milestone:'repair'},null,null,null,null,null,
                [{resolved:true,status:"finished",exit_code:1,action:"qa"}]);
              if(verified()!==0)throw Error("unverified retry scored");
              if(document.getElementById('award-repair').textContent.includes('succeeded')) throw Error('contradictory retry');
              for(let i=0;i<2;i++){
                paintMilestones({receipt_bound:true,verdict:'PASS',milestone:'repair'},{latest_caught:true,caught:1},null,{pairs:1,saved_tokens:'5'});
                if(verified()!==4) throw Error('distinct proof trail');
              }
              const goal = document.getElementById('award-savings');
              goal.click();
              const guide = document.getElementById('trail-guide');
              if(guide.hidden || !guide.textContent.includes('5 fewer tokens')) throw Error('missing measured savings');
              paintMilestones({verdict:'INCOMPLETE'},null,null);
              if(guide.textContent.includes('5 fewer tokens')) throw Error('stale savings');
              const build = {status:'completed',planned_stages:3,completed_stages:3,skipped_stages:0,failed_stages:0};
              paintMilestones(null,null,build);
              if(verified()!==1) throw Error('missing clean build');
              for(const change of [{failed_stages:1},{skipped_stages:1},{status:'active'},{completed_stages:2},{status:'waiting_for_human'}]){
                paintMilestones(null,null,{...build,...change});
                if(verified()!==0) throw Error('unearned build');
              }
              goal.click();
              if(!guide.hidden) throw Error('guide did not collapse');
              if(verified()!==0) throw Error('rewarded incomplete');
              const gap={status:'finished',exit_code:0,verdict:'INCOMPLETE'};
              const scan={...gap,action:'scan',brick:'factory',observations:0,target_sha256:'c'.repeat(64),receipt_sha256:'a'.repeat(64)};
              const savedLive=latestLive;
              const brick=document.querySelector('.brick[data-brick="factory"]');
              function assertTone(row,tone,other=[]) {
                latestLive={issue_history:[row,...other]};
                paintBricks({factory:row},{},null,null);
                if(brick.dataset.state!==tone || attentionCard.dataset.alert!==(tone==='review'?'review':'true'))
                  throw Error('Wrong scan status '+brick.dataset.state+' expected '+tone);
              }
              assertTone(scan,'review');
              assertTone({...scan,observations:1},'review');
              assertTone({...scan,exit_code:2},'error');
              assertTone({...scan,verdict:'BLOCK'},'error');
              assertTone({...scan,receipt_sha256:null},'error');
              assertTone({...scan,target_sha256:null},'error');
              assertTone(scan,'error',[{...scan,exit_code:1}]);
              assertTone(scan,'review',[{...scan,exit_code:1,resolved:true}]);
              latestLive=savedLive;
              paintBricks({},{},null,null);
              activeFilter='open';
              if(!matchesFilter(gap)||matchesFilter({...gap,resolved:true})) throw Error('open issues');
              activeFilter='resolved';
              if(matchesFilter(gap)||!matchesFilter({...gap,resolved:true})) throw Error('resolved filter');
              activeFilter='complete';
              if(matchesFilter(gap)) throw Error('mistook zero exit for proof');
              activeFilter='all';
              paintMilestones({receipt_bound:true,verdict:'PASS',milestone:'repair'},null,null);
              const repair = document.getElementById('award-repair');
              if(repair.dataset.earned!=='true')throw Error('lost repair');
              paintMilestones({verdict:'BLOCK',milestone:'checkpoint'},null,null);
              if(repair.dataset.earned!=='false'|| !document.getElementById('reward-note').textContent.includes('Human checkpoint'))throw Error('false reward');
            }""")
            snapshot["proof_outcomes"] = {
                "attempted": 2,
                "caught": 1,
                "trend": [{"day": "2026-12-14", "caught": 1, "attempted": 2}],
                "median_command_ms": 1250,
                "timed_commands": 4,
                "latest_caught": False,
            }
            page.evaluate("clearTimeout(timer); poll()")
            expect(page.locator("#proof-count")).to_have_text(
                "1 of 2 recorded proof pairs caught the break"
            )
            expect(page.locator("#proof-time")).to_contain_text("1.25 s")
            expect(page.locator("#proof-trend")).to_contain_text(
                "2026-12-14 · 1/2 caught"
            )
            expect(page.locator("#proof-next")).to_contain_text(
                "Strengthen the assertion"
            )

            cards = [page.locator(f'.brick[data-brick="{brick}"]') for brick in BRICKS]
            expect(page.locator("#preview-flow")).to_have_count(0)
            route = page.locator("#route-map")
            expect(route).to_be_hidden()
            assert len(reports) == 2
            # Capture the transition as it happens. On busy CI runners the
            # following Playwright round trips can outlast the 1.8s flash.
            cards[0].evaluate("""card => {
                const observer = new MutationObserver(() => {
                    if (card.classList.contains("result-flash")) {
                        card.dataset.sawResultFlash = "true";
                        observer.disconnect();
                    }
                });
                observer.observe(card, {attributes:true, attributeFilter:["class"]});
            }""")
            snapshot["operations"] = [
                dict(
                    brick="factory",
                    host="codex",
                    action="doctor",
                    status="finished",
                    started_at="2026-12-14T10:00:00Z",
                    exit_code=0,
                    elapsed_ms=90,
                )
            ]
            page.evaluate("clearTimeout(timer); poll()")
            expect(route).to_have_attribute("data-from", "factory")
            expect(route).to_have_attribute("data-to", "host")
            expect(route).to_have_attribute("data-live", "false")
            expect(page.locator("#work-signal")).to_contain_text("doctor")
            expect(page.locator("#work-signal")).to_contain_text("Complete")
            expect(page.locator("#running-count")).to_have_text("0")
            expect(cards[0]).to_have_attribute("data-saw-result-flash", "true")
            active = dict(
                brick="forge",
                host="codex",
                started_at="2026-12-14T10:00:02Z",
                action="verify",
                elapsed_ms=200,
                status="running",
            )
            snapshot["active_by_brick"] = {"forge": active}
            snapshot["operations"] = [active]
            page.evaluate("clearTimeout(timer); poll()")
            expect(route).to_have_attribute("data-from", "host")
            expect(route).to_have_attribute("data-to", "forge")
            expect(route.locator(".pulse")).to_have_css("animation-name", "route-pulse")
            expect(page.locator("#handoff-banner-chain")).to_contain_text("Codex")
            _assert_arrow_moves(route)
            snapshot["active_by_brick"] = {}
            snapshot["operations"] = []
            snapshot["daily_check"] = dict(
                scope="pr", task="fix", verdict="BLOCK", lanes=2, elapsed_ms=20
            )
            page.evaluate("clearTimeout(timer); poll()")
            expect(page.locator("#last-check")).to_contain_text(
                "Fix the blocked checks"
            )
            page.evaluate("""() => {
              clearTimeout(timer);
              paint({...latestLive, active_by_brick:{},latest_by_brick:{},issue_history:[],
                focus:{situation:"GAPS",focus_brick:"factory",next_action:"INSPECT_LAST_CHECK"},
                daily_check:{scope:"staged",verdict:"WARN",lanes:1,elapsed_ms:310,file_limits:[{count:2,reason:"Read permission denied."}]}});
            }""")
            expect(page.locator("#attention-count")).to_have_text("0")
            expect(page.locator("#focus-step")).to_be_hidden()
            expect(page.locator("#pilot-next")).to_have_text("Review last warning →")
            _assert_live_layout_controls(page, expect)
            page.click("#pilot-next")
            expect(page.locator("#last-check")).to_be_focused()
            expect(page.locator("#check-title")).to_contain_text("Warning")
            expect(page.locator("#check-meta")).to_contain_text("1 check")
            page.evaluate("""() => paintPolyglot({operations:[],daily_check:{
                receipt_sha256:'a'.repeat(64),worker_coverage:[
                  {language:"rust",covered:1,sources:2,state:"INCOMPLETE"},
                  {language:"kotlin",covered:0,sources:1,state:"NOT_RUN"}
                ]}})""")
            panel = page.locator("#polyglot")
            expect(panel).to_contain_text("Rust")
            expect(panel).to_contain_text("1/2")
            expect(panel).to_contain_text("1/3 polyglot files · 2 unverified")
            expect(panel).to_contain_text("Kotlin")
            expect(panel).to_contain_text("factory adopt --verify-workers")
            expect(
                panel.get_by_role("progressbar", name="Rust sources observed")
            ).to_have_attribute("value", "1")
            page.evaluate("""() => paintPolyglot({operations:[{
                brick:"factory",action:"scan",status:"finished",receipt_sha256:"b".repeat(64),
                worker_coverage:[{language:"go",covered:1,sources:1,state:"REVIEW_REQUIRED"}]
            }]})""")
            expect(panel).to_contain_text("Review required")
            expect(panel).to_contain_text("All files observed · review required")
            expect(panel).not_to_contain_text("Rust")
            page.evaluate("""() => paintPolyglot({operations:[{
                brick:"factory",action:"scan",status:"finished",receipt_sha256:"c".repeat(64),
                worker_coverage:[{language:"kotlin",covered:0,sources:21,state:"NOT_RUN",
                  local_checked:21,worker_reason:"STATIC_ONLY"}]
            }]})""")
            expect(panel).to_contain_text("Local policy 21/21")
            expect(panel).to_contain_text("Native workers 0/21")
            expect(panel).to_contain_text("static-only scan skipped native workers")
            expect(panel).not_to_contain_text("All files observed")
            expect(
                panel.get_by_role("progressbar", name="Kotlin local policy checks")
            ).to_have_attribute("value", "21")
            page.evaluate("""() => paintPolyglot({operations:[{
                brick:"factory",action:"scan",status:"failed",verdict:"INCOMPLETE",
                receipt_sha256:"d".repeat(64),polyglot_progress:{local_leads:2,
                languages:[{language:"shell",local_checked:3,sources:4}]}
            }]})""")
            expect(panel).to_contain_text("Local policy 3/4")
            expect(panel).to_contain_text("2 local leads")
            expect(panel).to_contain_text("Worker evidence unverified")
            expect(panel).not_to_contain_text("Native workers 0/")
            expect(panel).not_to_contain_text("Kotlin")
            expect(panel.get_by_role("progressbar")).to_have_count(1)
            page.evaluate("() => paintPolyglot({operations:[]})")
            expect(panel).to_be_hidden()
            caption = page.locator("#file-limits summary")
            expect(caption).to_have_text("Coverage limits · 2 entries")
            caption.click()
            expect(page.locator("#limit-reasons")).to_contain_text(
                "2 × Read permission denied."
            )
            expect(page.locator("#review-pin").locator("..")).to_be_hidden()
            page.evaluate("""() => {
              const row=commandLine("Scan",{brick:"factory",action:"scan",status:"finished",
                verdict:"INCOMPLETE",exit_code:0,receipt_sha256:"d".repeat(64),
                file_limits:[{count:1,reason:"Path disappeared before capture."}]});
              row.id="scan-limit-test";
              document.body.append(row);
            }""")
            page.click("#scan-limit-test summary")
            expect(page.locator("#scan-limit-test .coverage")).to_have_text(
                "1 × Path disappeared before capture."
            )
            page.locator("#scan-limit-test").evaluate("el=>el.remove()")
            page.evaluate("""paintFileLimits({file_limits:[
              {count:1,reason:"Path disappeared before capture."}]},true)""")
            expect(caption).to_have_text("Coverage limits · 1 entry")
            snapshot["daily_check"] = None
            _assert_live_productivity(page, expect)
            _assert_live_pending_checks(page, expect)
            _assert_live_summary_shortcuts(page, expect)
            _assert_live_working_cards(page, snapshot, cards, expect)
            reporting = page.locator('.brick[data-brick="redteam"]')
            job = {
                "brick": "redteam",
                "action": "redteam-report",
                "status": "running",
                "host": "codex",
                "elapsed_ms": 250,
            }
            snapshot["active_by_brick"]["redteam"] = job
            snapshot["operations"] = [job]
            snapshot["redteam"]["latest"] = job
            page.evaluate("clearTimeout(timer); poll()")
            expect(reporting).to_have_attribute("data-running", "true")
            expect(reporting).not_to_have_css("transform", "none")
            expect(reporting).to_contain_text("Report retrieval")
            expect(page.locator("#running-count")).to_have_text("7")
            page.keyboard.press("7")
            expect(reporting).to_have_attribute("aria-pressed", "true")
            expect(page.locator("#brick-work")).to_contain_text("Report retrieval")
            expect(page.locator("#brick-work")).to_contain_text("Codex")
            page.set_viewport_size({"width": 360, "height": 820})
            assert reporting.evaluate("el => el.scrollWidth <= el.clientWidth")
            page.set_viewport_size({"width": 1280, "height": 900})
            snapshot["latest_by_brick"]["redteam"] = snapshot["active_by_brick"].pop(
                "redteam"
            )
            for code, expected in [(4, "error"), (0, "complete")]:
                job.update(status="finished", exit_code=code)
                page.evaluate("clearTimeout(timer); poll()")
                expect(reporting).to_have_attribute("data-state", expected)
                expect(reporting).to_have_css("transform", "none")
                expect(reporting).to_contain_text("Security operator")
            page.keyboard.press("2")
            expect(cards[1]).to_have_attribute("aria-pressed", "true")
            cards[0].focus()
            page.keyboard.press("Tab")
            page.keyboard.press("Shift+Tab")
            expect(cards[0]).to_be_focused()
            expect(cards[0]).to_have_css("outline-style", "solid")

            route = page.locator("#route-map")
            expect(route).to_be_hidden()
            _assert_live_transfers(page, snapshot, cards, route, expect)
            _assert_live_brick_outcomes(page, snapshot, cards, expect)
            offline = True
            page.evaluate("clearTimeout(timer); poll()")
            expect(page.locator("#connection")).to_have_attribute(
                "data-state", "offline"
            )
            for card in cards:
                expect(card).to_have_attribute("data-running", "false")
                expect(card).to_have_css("transform", "none")
                expect(card.locator(".brick-description[data-file]")).to_have_count(0)


def test_live_phone_auto_rewards_receipt_and_real_progress(tmp_path):
    """Read the normal projection in a phone viewport, including after a reload."""
    from factoryline import live_activity as live
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    expect = api.expect
    job = live.LiveActivity(tmp_path, "first", "shop", 4)
    job.start()
    for brick in ("specline", "forge"):
        job.stage_started(brick, "verify")
        # Long stages keep the estimate valid however slowly this test runs.
        job.stage_finished(brick, "verify", "ok", wall_ms=600000)
    job.stage_started("prestige", "design")
    payload = live.live_view_snapshot(tmp_path)
    url = "http://studio.test/activity?view=guided&panel=1"
    with api.sync_playwright() as playwright:
        if not Path(playwright.chromium.executable_path).is_file():
            pytest.skip("Live panel verification requires Chromium")
        with playwright.chromium.launch() as browser:
            page = browser.new_page(viewport={"width": 410, "height": 780})
            page.route(
                url,
                lambda route: route.fulfill(
                    body=_activity_html("test-token"), content_type="text/html"
                ),
            )
            page.route(
                "http://studio.test/api/live", lambda route: route.fulfill(json=payload)
            )
            page.goto(url)
            expect(page.locator("#panel-nav")).to_be_visible()
            page.route(
                "http://studio.test/api/live/studio",
                lambda route: route.fulfill(json={"status": "STALE"}),
            )
            page.locator("#panel-coach-label").click()
            page.locator("#studio-proof").click()
            expect(page.locator("#studio-result")).to_contain_text("Inputs changed")
            result = page.locator("#studio-result")
            proof = page.locator("#studio-proof")
            page.evaluate("""() => {
                const original = window.fetch;
                window.fetch = (url, options) => {
                    if (url !== "/api/live/studio") return original(url, options);
                    window.fetch = original;
                    return new Promise(resolve => {
                        window.finishReview = () => resolve(Response.json({status: "CAUGHT"}));
                    });
                };
            }""")
            proof.press("Enter")
            expect(result).to_contain_text("Checking")
            page.locator("#pause").click()
            expect(proof).to_be_disabled()
            expect(result).not_to_contain_text("Checking")
            page.locator("#pause").click()
            expect(proof).to_be_enabled()
            proof.click()
            expect(result).to_contain_text("Inputs changed")
            page.evaluate(
                "() => { finishReview(); return new Promise(requestAnimationFrame); }"
            )
            expect(result).to_contain_text("Inputs changed")
            page.evaluate("resetScope()")
            expect(result).not_to_contain_text("Inputs changed")
            page.locator("#panel-coach-label").click()
            expect(page.locator("#token-savings #live-progress-card")).to_have_count(0)
            expect(page.locator("#evidence-card #live-progress-card")).to_have_count(1)
            expect(page.locator("#live-progress-track")).to_have_attribute("value", "2")
            expect(page.locator("#live-progress-percent")).to_have_text("50%")
            expect(page.locator("#live-progress-eta")).to_contain_text(
                "2 measured stages"
            )
            expect(page.locator("#proof-trail [data-earned=true]")).to_have_count(0)
            for brick in ("prestige", "appforge"):
                job.stage_finished(brick, "design", "ok", wall_ms=65)
            job.finish("completed")
            payload = live.live_view_snapshot(tmp_path)
            expect(page.locator("#live-progress-percent")).to_have_text("100%")
            expect(page.locator("#live-progress-track")).to_have_attribute("value", "4")
            expect(page.locator("#proof-trail [data-earned=true]")).to_have_count(1)
            second = live.LiveActivity(tmp_path, "second", "shop", 3)
            second.start()
            second.finish("waiting_for_human")
            payload = live.live_view_snapshot(tmp_path)
            page.reload()
            expect(page.locator("#live-progress-card")).to_have_attribute(
                "data-state", "paused"
            )
            expect(page.locator("#proof-trail [data-earned=true]")).to_have_count(1)
            trail = page.locator("#proof-trail")
            expect(trail).not_to_have_attribute("open", "")
            expect(page.locator("#award-repair")).to_be_hidden()
            assert trail.bounding_box()["height"] <= 54
            trail.locator("summary").press("Enter")
            page.locator("#award-repair").click()
            expect(page.locator("#trail-guide")).to_contain_text("last seven days")
            trail.locator("summary").press("Space")
            expect(page.locator("#award-repair")).to_be_hidden()
            page.set_viewport_size({"width": 320, "height": 780})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.evaluate("""() => {
                clearTimeout(timer);
                const old={action:"qa",brick:"forge",status:"finished",exit_code:1,resolved:true};
                const check={status:"finished",brick:"factory",host:"codex",action:"scan",
                  verdict:"INCOMPLETE",exit_code:0,observations:0,started_at:"2026-01-01T00:00:01Z",
                  heartbeat_at:"2026-01-01T00:00:02Z",target_sha256:"b".repeat(64),receipt_sha256:"a".repeat(64)};
                const frame={...latestLive,assembly:null,weekly:{...latestLive.weekly,passes:1},
                  operations:[check],latest_by_brick:{factory:check},issue_history:[old,old,check]};
                paint(frame); paint(frame);
            }""")
            # A successful retry isn't evidence of a verified repair.
            expect(page.locator("#proof-trail [data-earned=true]")).to_have_count(1)
            page.evaluate(
                "() => paint({...latestLive,weekly:{...latestLive.weekly,repairs:1}})"
            )
            expect(page.locator("#evidence-count")).to_contain_text("1 receipt")
            page.locator("#evidence-count").click()
            page.locator("#evidence-open").click()
            expect(page.locator("#operations details[open]")).to_contain_text("a" * 64)
            expect(page.locator("#proof-trail [data-earned=true]")).to_have_count(2)
            page.evaluate("() => paint({...latestLive,operations:[]})")
            expect(page.locator("#evidence-open")).to_have_text(
                "Inspect earlier receipt"
            )
            page.locator("#evidence-open").click()
            expect(page.locator("#operations details[open]")).to_contain_text("a" * 64)
            page.evaluate("""() => {
                const base={available:true,planned_stages:3,completed_stages:2,failed_stages:0,
                  skipped_stages:1,status:"completed",recent_stages:[]};
                paintRunProgress(base,null,[],[]);
                if(document.getElementById("live-progress-percent").textContent==="100%")
                    throw Error("skipped stage got completion credit");
                paintRunProgress(null,null,[{brick:"factory",action:"scan",status:"running"}],[]);
            }""")
            expect(page.locator("#live-progress-track")).to_be_hidden()
            expect(page.locator("#live-progress-card")).to_have_attribute(
                "data-unknown", "true"
            )
            expect(page.locator("#live-progress-eta")).to_contain_text("unmeasured")


def test_live_file_limits_and_stale_history(tmp_path):
    from factoryline import live_activity as live

    broken = tmp_path / ".factory/adoption/first-proof/first-proof-invalid"
    broken.mkdir(parents=True)
    (broken / "receipt.json").write_text('{"marker":"E2E_PROOF_PASS"}')
    assert live.recent_project_proofs(tmp_path)["attempted"] == 0
    target = tmp_path / "demo.html"
    target.write_text("<main></main>")
    assert (
        live.live_input_file(tmp_path, "prestige", ["audit", target.name])
        == target.name
    )
    assert live.live_input_file(tmp_path, "factory", ["command", target.name]) is None
    assert live.live_input_file(tmp_path, "forge", ["verify", "--key"]) is None
    for name in (
        ".env",
        "private.pem",
        "a/b",
        r"a\b",
        "bad\ntext",
        "a" * 256,
        "x\u202ey",
        42,
    ):
        assert live._display_file(name) is None
    op = live.LiveOperation(
        live.live_directory(tmp_path, create=True), "hsf", "compile", "codex"
    )
    live.write_live_record(
        op.path.with_suffix(".current"),
        {"name": "stale.py", "at": "2000-01-01T00:00:00+00:00"},
    )
    assert "current_file" not in live.live_view_snapshot(tmp_path)["operations"][0]
    live.write_live_record(
        op.path.with_suffix(".current"), {"name": "secret/hidden.py", "at": live._now()}
    )
    assert "current_file" not in live.live_view_snapshot(tmp_path)["operations"][0]
    op.record(status="finished", exit_code=0)
    assert not op.path.with_suffix(".current").exists()


def test_live_activity_projects_concurrent_bricks_and_assembly(tmp_path):
    from factoryline.live_activity import (
        LiveActivity,
        LiveOperation,
        live_directory,
        live_view_snapshot,
    )

    assembly = LiveActivity(tmp_path, "local-first", "customer-flow", 3)
    assembly.start()
    assembly.stage_started("hsf", "compile")
    native = live_view_snapshot(tmp_path)
    assert native["operations"] == []
    assert native["assembly"]["current_stage"]["stage"] == "compile"
    live = live_directory(tmp_path, create=True)
    spec = LiveOperation(live, "specline", "strict", "codex")
    design = LiveOperation(live, "prestige", "audit", "claude")
    facts = live_view_snapshot(tmp_path)
    assert {row["brick"] for row in facts["operations"]} == {"specline", "prestige"}
    assert facts["assembly"]["current_stage"]["stage"] == "compile"
    assert not facts["assembly"]["recent_handoffs"]
    assembly.stage_finished("hsf", "compile", "ok")
    assembly.stage_finished("specline", "verify", "skipped")
    assembly.stage_started("forgeline", "build")
    handoff = live_view_snapshot(tmp_path)["assembly"]["recent_handoffs"][0]
    assert (handoff["from_module"], handoff["to_module"]) == ("hsf", "forgeline")
    assert (handoff["from_stage"], handoff["to_stage"]) == ("compile", "build")
    assembly.stage_finished("forgeline", "build", "failed")
    assembly.stage_started("prestige", "audit")
    assert live_view_snapshot(tmp_path)["assembly"]["recent_handoffs"] == [handoff]
    legacy = json.loads(assembly.path.read_text(encoding="utf-8"))
    legacy["current_stage"]["output"] = "PRIVATE_OUTPUT"
    legacy["recent_stages"][0]["command"] = ["PRIVATE_ARG"]
    legacy["recent_handoffs"][0]["details"] = "PRIVATE_TRANSFER"
    assembly.path.write_text(json.dumps(legacy), encoding="utf-8")
    safe = json.dumps(live_view_snapshot(tmp_path))
    assert "PRIVATE_OUTPUT" not in safe and "PRIVATE_ARG" not in safe
    assert "PRIVATE_TRANSFER" not in safe
    legacy.pop("recent_handoffs")
    legacy["recent_stages"][2]["status"] = "ok"
    assembly.path.write_text(json.dumps(legacy), encoding="utf-8")
    projected = live_view_snapshot(tmp_path)["assembly"]["recent_handoffs"]
    assert [(row["from_module"], row["to_module"]) for row in projected] == [
        ("forgeline", "prestige"),
    ]
    spec.record(status="finished", exit_code=0)
    design.record(status="finished", exit_code=7)
    finished = {row["brick"]: row for row in live_view_snapshot(tmp_path)["operations"]}
    assert finished["specline"]["exit_code"] == 0
    assert finished["prestige"]["exit_code"] == 7
    assert all(row["status"] == "finished" for row in finished.values())
    assert all("argv" not in row and "output" not in row for row in finished.values())


def test_staged_display_pin_falls_back_on_untrusted_inputs(tmp_path):
    from factoryline.repo_coordination import _staged_review_pin

    shared = tmp_path / ".git"
    ref = shared / "refs/heads/topic"
    ref.parent.mkdir(parents=True)
    ref.write_bytes(b"1" * 40 + b"\n")
    head = shared / "HEAD"
    head.write_bytes(b"ref: refs/heads/topic\n")
    index = shared / "index"
    index.write_bytes(b"DIRC" + bytes(64))
    paths = (index, head, shared / "packed-refs", shared / "reftable/tables.list", ref)
    pin = _staged_review_pin(tmp_path, paths)
    assert pin and _staged_review_pin(tmp_path, paths[:-1]) is None
    checkout = tmp_path / "linked"
    checkout.mkdir()
    private = shared / "worktrees" / "linked"
    private.mkdir(parents=True)
    linked = (private / "index", private / "HEAD", *paths[2:])
    linked[0].write_bytes(index.read_bytes())
    linked[1].write_bytes(head.read_bytes())
    (private / "commondir").write_text("../..\n")
    gitfile = checkout / ".git"
    gitfile.write_text("gitdir: " + private.as_posix(), encoding="utf-8")
    assert _staged_review_pin(checkout, linked)
    gitfile.write_text("gitdir: something-else")
    assert _staged_review_pin(checkout, linked) is None
    assert _staged_review_pin(tmp_path, (shared / "config", *paths[1:])) is None
    index.write_bytes(b"DIRC" + bytes(63) + b"b")
    assert _staged_review_pin(tmp_path, paths) != pin
    index.write_bytes(b"DIRClink\x00shared-index")
    assert _staged_review_pin(tmp_path, paths) is None
    index.write_bytes(b"DIRC" + bytes(4 << 20))
    assert _staged_review_pin(tmp_path, paths) is None
    index.write_bytes(b"DIRC" + bytes(64))
    head.write_bytes(b"ref: refs/heads/other\n")
    assert _staged_review_pin(tmp_path, paths) is None
    head.write_bytes(b"ref: refs/heads/topic\n")
    ref.unlink()
    assert _staged_review_pin(tmp_path, paths) is None


def test_live_idle_refresh_rechecks_bytes_without_reopening_git(tmp_path, monkeypatch):
    import os
    import subprocess
    from types import SimpleNamespace
    from factoryline import live_activity as live, studio

    def git(*args):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                *args,
            ],
            cwd=tmp_path,
        ).strip()

    git("init", "-q", "-b", "internal-topic")
    git("commit", "--allow-empty", "-qm", "base")
    file = tmp_path / "private.py"
    file.write_text("n=1\n")
    git("add", file.name)
    handler = object.__new__(studio._ActivityHandler)
    handler.server = SimpleNamespace()
    handler.headers = {}

    def read():
        return handler._shared_snapshot(tmp_path, context=True)

    from factoryline import repo_coordination as repo

    calls = []
    original = repo._check_git

    def record(root, deadline, *args):
        calls.append(args[0])
        return original(root, deadline, *args)

    with monkeypatch.context() as guard:
        guard.setattr(repo, "_check_git", record)
        initial = read()
    assert calls == ["rev-parse", "diff", "rev-parse"]
    body = json.loads(initial[0])
    assert body["count"] == 1 and body["state"] == "unverified"
    assert b"internal-topic" not in initial[0] and b"private.py" not in initial[0]
    handler.headers["If-None-Match"] = initial[1]
    with monkeypatch.context() as guard:
        guard.setattr(
            subprocess, "Popen", lambda *a, **kw: pytest.fail("idle launched Git")
        )
        assert read() == initial
    # A changed index with the same mtime must not reuse the old view.
    index = tmp_path / ".git/index"
    before = index.stat()
    file.write_text("n=2\n")
    git("add", file.name)
    os.utime(index, ns=(before.st_atime_ns, before.st_mtime_ns))
    current = read()
    assert json.loads(current[0])["snapshot"] != body["snapshot"]
    handler.headers["If-None-Match"] = current[1]
    with monkeypatch.context() as guard:
        guard.setattr(live, "_workspace_operations", lambda *_: ([], {"scope": "pr"}))
        assert json.loads(read()[0])["state"] == "unavailable"
    # No validator or expired validator always brings us back through Git.
    handler.headers.clear()
    refreshed = read()
    handler.headers["If-None-Match"] = refreshed[1]
    clock = studio.monotonic
    with monkeypatch.context() as guard:
        guard.setattr(studio, "monotonic", lambda: clock() + 70)
        with guard.context() as check:
            check.setattr(
                subprocess,
                "Popen",
                lambda *_a, **_kw: (_ for _ in ()).throw(subprocess.SubprocessError()),
            )
            assert json.loads(read()[0])["state"] == "unavailable"


def _allow_slow_git(monkeypatch):
    """Keep a busy machine from turning a correct scope into an unavailable one."""
    from factoryline import repo_coordination as repo

    monkeypatch.setattr(repo, "_remaining", lambda deadline: 30)


def test_live_scope_head_reuse_rejects_races_and_keeps_pr_base(tmp_path, monkeypatch):
    _allow_slow_git(monkeypatch)
    import subprocess
    from types import SimpleNamespace
    from factoryline import live_activity as live, repo_coordination as repo, studio

    def git(*args):
        return (
            subprocess.check_output(
                [
                    "git",
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.org",
                    *args,
                ],
                cwd=tmp_path,
            )
            .strip()
            .decode()
        )

    git("init", "-q", "-b", "main")
    git("commit", "--allow-empty", "-qm", "base")
    base = git("rev-parse", "HEAD")
    (tmp_path / "staged.py").write_text("n=1\n")
    git("add", "staged.py")
    handler = object.__new__(studio._ActivityHandler)
    handler.server = SimpleNamespace()
    handler.headers = {}
    nested = tmp_path / "nested"
    nested.mkdir()
    assert handler._context(nested)["state"] == "unavailable"

    original = repo._staged_snapshot

    def move_after_diff(*args):
        snapshot = original(*args)
        git("commit", "-qm", "move during read")
        return snapshot

    monkeypatch.setattr(repo, "_staged_snapshot", move_after_diff)
    raced = handler._context(tmp_path)
    assert raced["state"] in ("changed", "unavailable") and "snapshot" not in raced
    assert handler._verified_pin is None
    check = {"scope": "pr", "binding": {"base_commit": base}}
    monkeypatch.setattr(live, "_workspace_operations", lambda *_: ([], check))
    review = handler._context(tmp_path)
    assert review["scope"] == "pr" and review["count"] == 1
    assert review["head"] == git("rev-parse", "HEAD")[:12]


def _live_scope_repo(tmp_path):
    import subprocess

    def git(*args):
        command = ["git", "-c", "user.name=T", "-c", "user.email=t@example.org"]
        out = subprocess.check_output([*command, *args], cwd=tmp_path)
        return out.strip().decode()

    git("init", "-q", "-b", "main")
    (tmp_path / "staged.py").write_text("n=1\n")
    git("add", "staged.py")
    return git


def _live_scope_handler():
    from types import SimpleNamespace
    from factoryline import studio

    handler = object.__new__(studio._ActivityHandler)
    handler.server = SimpleNamespace()
    handler.headers = {}
    return handler


def test_live_scope_unborn_head_keeps_watch_paths(tmp_path):
    from factoryline import repo_coordination as repo

    _live_scope_repo(tmp_path)
    paths, oid = repo._review_git_state(tmp_path, time.monotonic() + 5)
    assert oid is None and len(paths) == 4
    handler = _live_scope_handler()
    view = handler._context(tmp_path)
    assert handler.server.review_paths == paths
    assert view["index_pulse"] is not None and view["state"] == "unavailable"


def test_live_scope_rejects_head_moving_before_staged_diff(tmp_path, monkeypatch):
    from factoryline import repo_coordination as repo

    git = _live_scope_repo(tmp_path)
    git("commit", "-qm", "base")
    (tmp_path / "staged.py").write_text("n=2\n")
    git("add", "staged.py")
    first, diffed = repo._review_git_state, []
    original_diff = repo._staged_snapshot

    def move_after_first_read(*args):
        state = first(*args)
        git("commit", "-qm", "move before diff")
        return state

    def record_diff(root, deadline, head, *rest):
        diffed.append(head)
        return original_diff(root, deadline, head, *rest)

    monkeypatch.setattr(repo, "_review_git_state", move_after_first_read)
    monkeypatch.setattr(repo, "_staged_snapshot", record_diff)
    handler = _live_scope_handler()
    view = handler._context(tmp_path)
    assert diffed and diffed[0] != git("rev-parse", "HEAD")
    assert view["state"] in ("changed", "unavailable") and "snapshot" not in view
    assert handler._verified_pin is None


def test_live_scope_invalidation_follows_only_git_metadata(tmp_path, monkeypatch):
    import subprocess
    from types import SimpleNamespace
    from factoryline.studio import _ActivityHandler

    def git(*args):
        return (
            subprocess.check_output(
                [
                    "git",
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.org",
                    *args,
                ],
                cwd=tmp_path,
            )
            .strip()
            .decode()
        )

    git("init", "-q", "-b", "confidential-branch")
    git("commit", "--allow-empty", "-qm", "base")
    first = git("rev-parse", "HEAD")
    second = git("commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "next")
    handler = object.__new__(_ActivityHandler)
    handler.server = SimpleNamespace()
    assert "confidential-branch" not in str(handler._context(tmp_path))
    with monkeypatch.context() as guard:
        guard.setattr(
            subprocess, "Popen", lambda *_a, **_kw: pytest.fail("frame launched Git")
        )
        before = handler._scope_pulse()
        assert before and before == handler._scope_pulse()
    git("update-ref", "HEAD", second)
    moved = handler._scope_pulse()
    assert moved != before
    git("pack-refs", "--all", "--prune")
    packed = handler._scope_pulse()
    assert packed != moved
    git("update-ref", "HEAD", first)
    assert handler._scope_pulse() != packed
    git("checkout", "-q", "--detach", first)
    assert handler._context(tmp_path)["branch"] == "detached"
    detached = handler._scope_pulse()
    git("update-ref", "HEAD", second)
    assert handler._scope_pulse() != detached


@pytest.mark.parametrize("compact", [False, True])
def test_live_scope_updates_without_waiting_for_another_command(
    tmp_path, compact, monkeypatch
):
    """Real index, loopback API and browser, with a local check receipt."""
    _allow_slow_git(monkeypatch)
    import subprocess
    from http.server import ThreadingHTTPServer
    from threading import Thread
    from factoryline import live_activity as live
    from factoryline.repo_coordination import _check_snapshot
    from factoryline.studio import _ActivityHandler

    api = pytest.importorskip("playwright.sync_api")

    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, capture_output=True, check=True)

    git("init", "-q")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.org",
        "commit",
        "--allow-empty",
        "-m",
        "base",
    )
    path = tmp_path / "source.py"
    path.write_text("n = 1\n")
    git("add", path.name)
    operation = live.LiveOperation(
        live.live_directory(tmp_path, create=True), "factory", "check", "codex"
    )
    report = dict(
        schema="factory.check.v1",
        scope="staged",
        task="fix",
        lanes=[{"lane": "scan"}],
        verdict="PASS",
        elapsed_ms=70,
        snapshot=_check_snapshot(tmp_path, time.monotonic() + 5, None, False),
    )
    report["receipt_sha256"] = live.compat_sha(report)
    live.record_daily_check(tmp_path, report, operation=operation.path)
    operation.record(status="finished", exit_code=0)
    handler = type(
        "Local",
        (_ActivityHandler,),
        dict(studio_root=tmp_path, studio_token="local-view"),
    )
    with (
        api.sync_playwright() as browser,
        ThreadingHTTPServer(("127.0.0.1", 0), handler) as server,
    ):
        if not Path(browser.chromium.executable_path).is_file():
            pytest.skip("Needs Chromium")
        server.workflow_scope = live.live_app()
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            with browser.chromium.launch() as chrome:
                page = chrome.new_page(
                    viewport={"width": 566, "height": 668}, reduced_motion="reduce"
                )
                page.add_init_script(
                    "Object.defineProperty(navigator,'clipboard',{value:{writeText:async()=>{throw Error('denied')}}})"
                )
                url = "http://127.0.0.1:" + str(server.server_port) + "/activity"
                if compact:
                    page.set_viewport_size({"width": 390, "height": 820})
                    url += "?view=guided&panel=1"
                page.goto(url)
                if compact:
                    api.expect(page.locator("#studio-state")).to_have_text(
                        "Checks passed"
                    )
                    assert (
                        page.locator("#pause").evaluate(
                            "el=>parseFloat(getComputedStyle(el).fontSize)"
                        )
                        >= 12
                    )
                    page.locator("#panel-coach-label").press("Space")
                    api.expect(page.locator("#scope-refresh")).to_be_visible()
                title = page.locator("#pilot-title")
                api.expect(title).to_have_text("Checks passed")
                api.expect(page.locator("#pilot-next")).to_have_text(
                    "Review current evidence"
                )
                # A concurrent viewer can receive a shared context computed
                # before the latest daily receipt. Never cache its validator.
                assert page.evaluate(
                    """async () => {
                      const native = window.fetch, current = scopeData, tag = scopeTag;
                      let calls = 0, stale = true, late;
                      // Hold live frames, which would restart the refresh being tested.
                      const show = paint;
                      paint = frame => { late = frame; };
                      window.fetch = (url, opts) => {
                        if (url !== "/api/live/context") return native(url, opts);
                        ++calls;
                        if (!stale && calls === 2) {
                          return Promise.resolve(new Response(JSON.stringify(current),
                            {headers: {ETag:tag}}));
                        }
                        return Promise.resolve(new Response(
                          JSON.stringify({receipt:"old",state:"match",scope:"staged"}),
                          {headers: {ETag:'"old"'}}
                        ));
                      };
                      try {
                        await refreshScope(true);
                        const rejected = [calls, scopeTag, scopeData?.state, agentView().verdict];
                        calls = 0;
                        stale = false;
                        await refreshScope(true);
                        return [...rejected, calls, scopeData?.state];
                      } finally {
                        window.fetch = native;
                        paint = show;
                        if (late) paint(late);
                      }
                    }"""
                ) == [2, None, "unverified", None, 2, "match"]
                # A quiet authenticated stream must keep the read-only view
                # fresh without resending or repainting an unchanged frame.
                if compact:
                    page.wait_for_function(
                        "()=>streamActive && !scopePending && latestLive.index_pulse"
                    )
                    page.evaluate("""() => {
                      window.idleFrame=latestLive;
                      agentFrameAt=performance.now()-6000;
                      scopePoll=performance.now()-16000;
                    }""")
                    page.wait_for_function(
                        "()=>agentView().verdict==='PASS' && performance.now()-scopePoll<5000",
                        timeout=6500,
                    )
                    assert page.evaluate("latestLive===window.idleFrame")
                # Advance only the idle timer, then compare with a user refresh.
                if not compact:
                    page.wait_for_function(
                        "()=>latestLive.index_pulse && !scopePending && scopeTime && scopeKey===scopeIdentity(latestLive,latestLive.index_pulse)"
                    )
                    stamp = page.evaluate("scopeTime")
                    with page.expect_response("**/api/live/context") as unchanged:
                        page.evaluate(
                            "async()=>{scopePoll=performance.now()-13000;await refreshScope()}"
                        )
                    assert unchanged.value.status == 304
                    assert page.evaluate("scopeTime") == stamp
                    with page.expect_response("**/api/live/context") as refreshed:
                        page.locator("#scope-refresh").click()
                    assert refreshed.value.status == 200
                    page.wait_for_function("time=>scopeTime>time", arg=stamp)
                # Move only the branch tip. Neither the staged bytes nor the
                # index metadata changes, so an index-only hint would miss it.
                before = (tmp_path / ".git/index").stat()
                head = report["snapshot"]["head"]
                alternate = (
                    subprocess.check_output(
                        [
                            "git",
                            "-c",
                            "user.name=Test",
                            "-c",
                            "user.email=test@example.org",
                            "commit-tree",
                            "HEAD^{tree}",
                            "-p",
                            head,
                            "-m",
                            "same tree",
                        ],
                        cwd=tmp_path,
                    )
                    .strip()
                    .decode()
                )
                git("update-ref", "HEAD", alternate)
                api.expect(title).to_have_text("Change updated · recheck required")
                assert (
                    tmp_path / ".git/index"
                ).stat().st_mtime_ns == before.st_mtime_ns
                git("update-ref", "HEAD", head)
                api.expect(title).to_have_text("Checks passed")
                page.locator("#pause").click()
                api.expect(title).not_to_have_text("Checks passed")
                api.expect(page.locator("#pilot-next")).to_be_disabled()
                api.expect(page.locator("#pilot-next")).not_to_have_text(
                    "Review current evidence"
                )
                path.write_text("n = 2\n")
                git("add", path.name)
                page.locator("#pause").click()
                api.expect(title).to_have_text("Change updated · recheck required")
                api.expect(page.locator("#pilot-next")).to_be_enabled()
                api.expect(page.locator("#pilot-next")).to_have_text(
                    "Copy staged check"
                )
                git("reset", "-q", "HEAD", "--", path.name)
                api.expect(title).to_have_text("Nothing staged")
                api.expect(page.locator("#last-check")).to_contain_text("Last check")
                # A local PASS can leave dependency review outstanding. Both the
                # visible action and the agent brief must respect that boundary.
                manifest = tmp_path / "package-lock.json"
                manifest.write_text("{}\n")
                git("add", manifest.name)
                dependency = live.LiveOperation(
                    live.live_directory(tmp_path), "factory", "check", "codex"
                )
                changed = {
                    **report,
                    "snapshot": _check_snapshot(
                        tmp_path, time.monotonic() + 5, None, False
                    ),
                }
                changed.pop("receipt_sha256")
                changed["receipt_sha256"] = live.compat_sha(changed)
                live.record_daily_check(tmp_path, changed, operation=dependency.path)
                dependency.record(status="finished", exit_code=0)
                api.expect(title).to_have_text("Dependency review outstanding")
                api.expect(page.locator("#review-extra")).to_contain_text("1 manifest")
                assert page.evaluate("agentView().verdict") is None
                assert page.evaluate("agentView().next") == "REVIEW_DEPENDENCIES"
                api.expect(page.locator("#prepare-note")).to_contain_text("OSV")
                step = page.locator("#pilot-next")
                api.expect(step).to_have_text("Copy dependency check")
                step.press("Enter")
                cmd = page.locator("#pr-check-command")
                api.expect(cmd).to_be_visible()
                assert cmd.input_value().endswith(f"--since {head} --check-deps")
                git("reset", "-q", "HEAD", "--", manifest.name)
                manifest.unlink()
                api.expect(title).to_have_text("Nothing staged")
                api.expect(cmd).to_be_hidden()
                # A PR receipt has a different base than the staged check.
                (tmp_path / ".git/info/exclude").write_text(".factory/\n")
                git("add", path.name)
                git(
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.org",
                    "commit",
                    "-qm",
                    "candidate",
                )
                review = live.LiveOperation(
                    live.live_directory(tmp_path), "factory", "check", "codex"
                )
                report.pop("receipt_sha256")
                report.update(
                    scope="pr",
                    snapshot=_check_snapshot(
                        tmp_path, time.monotonic() + 5, head, False
                    ),
                )
                report["review"] = dict(
                    priority="continue",
                    lenses={
                        name: {"state": "checked"}
                        for name in (
                            "correctness",
                            "security",
                            "performance",
                            "ux",
                            "reliability",
                        )
                    },
                )
                report["receipt_sha256"] = live.compat_sha(report)
                live.record_daily_check(tmp_path, report, operation=review.path)
                review.record(status="finished", exit_code=0)
                api.expect(title).to_have_text("Checks passed")
                api.expect(page.locator("#prepare-note")).to_have_text(
                    "Reuse this head and watch required checks once after authorized delivery."
                )
                assert page.evaluate("""()=>{
                  const check=structuredClone(latestLive.daily_check);
                  check.review.lenses.security.state="unmeasured";
                  return !prDeliveryReady(check,scopeData) && !prDeliveryReady(latestLive.daily_check,{...scopeData,head:null});
                }""")
                git(
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.org",
                    "commit",
                    "--allow-empty",
                    "-qm",
                    "new head",
                )
                next_step = page.locator("#pilot-next")
                if compact:
                    page.locator("#panel-coach-label").press("Enter")
                    api.expect(page.locator("#studio-state")).to_have_text(
                        "PR changed · recheck"
                    )
                    page.locator("#panel-coach-label").press("Enter")
                api.expect(next_step).to_have_text("Copy PR check")
                next_step.press("Enter")
                command = page.locator("#pr-check-command")
                api.expect(command).to_be_visible()
                assert command.input_value().endswith(
                    " -- factory check --since " + head
                )
                page.locator("#scope-refresh").click()
                api.expect(command).to_be_hidden()
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= innerWidth"
                )
        finally:
            server.shutdown()


def test_pr_delivery_operations_panel_without_current_scope_rechecks(
    tmp_path, monkeypatch
):
    from factoryline import live_activity as live
    from factoryline.mcp import _client_status
    from factoryline.cli_studio import _panel_lines

    check = dict(scope="pr", verdict="PASS", receipt_bound=True)
    monkeypatch.setattr(live, "_workspace_operations", lambda root: ([], check))
    monkeypatch.setattr(
        live, "_review_context", lambda *args: pytest.fail("idle panel polled Git")
    )
    panel = live.operations_panel(tmp_path)
    assert panel["next_action"] == "RECHECK_PR_SCOPE"
    assert _client_status(tmp_path, {"activity": True}) == panel
    assert "recheck pr scope" in " ".join(_panel_lines(panel, 0, 120))
    assert not panel["release_approval"]
    check["verdict"] = "BLOCK"
    assert live.operations_panel(tmp_path)["next_action"] == "INSPECT_LAST_CHECK"
    check.update(scope="staged", verdict="PASS")
    assert live.operations_panel(tmp_path)["next_action"] == "CHECK_CHANGES"


def test_live_review_follows_the_index_and_rejects_invalid_evidence(
    tmp_path, monkeypatch
):
    import subprocess
    import time

    from factoryline import live_activity as live
    from factoryline.repo_coordination import _check_snapshot

    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.org",
        "commit",
        "--allow-empty",
        "-m",
        "initial",
    )
    git("checkout", "-b", "confidential-ticket")
    assert live.live_review_context(tmp_path)["state"] == "empty"
    target = tmp_path / "private-name.py"
    target.write_text("n = 1\n")
    git("add", target.name)
    assert live.live_review_context(tmp_path)["state"] == "unverified"
    directory = live.live_directory(tmp_path, create=True)
    op = live.LiveOperation(directory, "factory", "check", "codex")
    monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
    snapshot = _check_snapshot(tmp_path, time.monotonic() + 5, None, False)
    report = dict(
        schema="factory.check.v1",
        task="fix",
        scope="staged",
        verdict="PASS",
        elapsed_ms=89,
        lanes=[dict(lane="scan")],
        snapshot=snapshot,
    )
    report["receipt_sha256"] = live.compat_sha(report)
    live.record_daily_check(tmp_path, report)
    op.record(status="finished", exit_code=0)
    ctx = live.live_review_context(tmp_path)
    assert ctx["state"] == "match" and ctx["count"] == 1
    assert "private-name" not in str(ctx) and "confidential-ticket" not in str(ctx)
    target.write_text("n = 2\n")
    assert live.live_review_context(tmp_path)["state"] == "match"
    git("add", target.name)
    assert live.live_review_context(tmp_path)["state"] == "changed"
    target.write_text("n = 1\n")
    git("add", target.name)
    path = op.path.with_suffix(".daily")
    live.write_live_record(path, dict(live.live_record(path), elapsed_ms=1))
    assert live.live_review_context(tmp_path)["state"] == "unverified"
    assert not live.live_view_snapshot(tmp_path)["daily_check"].get("receipt_bound")


def test_live_audit_history_requires_a_bound_check(tmp_path, monkeypatch):
    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)
    op = live.LiveOperation(directory, "factory", "check", "codex")
    monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
    lane = dict(
        lane="red_team",
        state="BLOCK",
        verdict="failed",
        receipt_sha256="b" * 64,
        location="PRIVATE_PATH",
        message="PRIVATE_TOKEN",
    )
    report = dict(
        schema="factory.check.v1",
        task="fix",
        scope="pr",
        verdict="BLOCK",
        elapsed_ms=27,
        lanes=[lane],
        snapshot=dict(base="a" * 40, change_sha256="c" * 64),
    )
    report["receipt_sha256"] = live.compat_sha(report)
    live.record_daily_check(tmp_path, report)
    op.record(status="finished", exit_code=2)
    path = op.path.with_suffix(".daily")
    assert "PRIVATE" not in str(live.live_record(path))
    view = live.live_view_snapshot(tmp_path)["daily_check"]
    assert view["audit_at_check"] == dict(
        state="BLOCK", verdict="failed", receipt_sha256="b" * 64
    )
    assert live._audit_history(dict(lane, verdict="passed")) is None
    assert live._audit_history(dict(lane, receipt_sha256="invalid")) is None
    live.write_live_record(path, dict(live.live_record(path), elapsed_ms=1))
    assert "audit_at_check" not in live.live_view_snapshot(tmp_path)["daily_check"]


def test_live_only_projects_bounded_matching_assembly_evidence(tmp_path):
    from factoryline import live_activity as live
    from factoryline.contract import Meter

    job = live.LiveActivity(tmp_path, "build", "feature", 3)
    job.start()
    event = dict(
        sequence_run_id="build",
        stage="hsf:compile",
        sequence_position=1,
        receipt_sha256="b" * 64,
        intent_sha256="a" * 64,
        receipt_path="PRIVATE_PATH",
    )
    for change in ({"sequence_run_id": "other"}, {"stage": "forge:ship"}, {}):
        job.stage_started("hsf", "compile")
        job.stage_finished("hsf", "compile", "failed", outcome={**event, **change})
    rows = live.live_view_snapshot(tmp_path)["assembly"]["recent_stages"]
    assert all("receipt_sha256" not in row for row in rows[:-1])
    assert "tokens_in" not in rows[-1] and rows[-1]["receipt_sha256"] == "b" * 64
    job.stage_started("hsf", "compile")
    job.stage_finished(
        "hsf",
        "compile",
        "ok",
        outcome={**event, "sequence_position": 2, "receipt_sha256": "c" * 64},
        meter=Meter(),
    )
    retry = live.live_view_snapshot(tmp_path)["assembly"]["recent_stages"][-2]
    assert retry["resolved"] and retry["receipt_sha256"] == "b" * 64
    assert retry["retry_receipt_sha256"] == "c" * 64
    data = live.live_record(job.path)
    assert "PRIVATE_PATH" not in str(data)
    row = data["recent_stages"][-1]
    assert row["tokens_in"] == row["tokens_out"] == row["model_calls"] == 0
    row.update(intent_sha256="PRIVATE_TOKEN", model_calls=True)
    live.write_live_record(job.path, data)
    exposed = live.live_view_snapshot(tmp_path)["assembly"]["recent_stages"][-1]
    assert not {
        "tokens_in",
        "model_calls",
        "receipt_sha256",
        "intent_sha256",
    }.intersection(exposed)


def test_live_brick_inspection_discloses_its_own_receipts(tmp_path):
    from factoryline import live_activity as live
    from factoryline.contract import Meter
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    job = live.LiveActivity(tmp_path, "build", "sample", 6)
    job.start()
    cards = {
        "factory": "factoryline",
        "specline": "specline",
        "forge": "forgeline",
        "hsf": "hsf",
        "prestige": "prestige",
        "appforge": "appforge",
    }
    for i, module in enumerate(cards.values(), 1):
        job.stage_started(module, "verify")
        event = dict(
            sequence_run_id="build",
            stage=f"{module}:verify",
            sequence_position=i,
            receipt_sha256=str(i) * 64,
            intent_sha256="a" * 64,
        )
        job.stage_finished(
            module,
            "verify",
            "ok",
            outcome=event,
            meter=Meter(1, 1, i, 0) if i != 5 else None,
        )
    job.finish("completed")
    payload = live.live_view_snapshot(tmp_path)
    payload["daily_check"] = dict(
        scope="pr",
        verdict="WARN",
        receipt_sha256="c" * 64,
        audit_at_check=dict(state="PASS", verdict="passed", receipt_sha256="b" * 64),
    )
    url = "http://studio.test/activity?view=guided&panel=1"
    with api.sync_playwright() as playwright:
        if not Path(playwright.chromium.executable_path).is_file():
            pytest.skip("Live panel verification requires Chromium")
        with playwright.chromium.launch() as browser:
            page = browser.new_page(
                viewport={"width": 375, "height": 730}, reduced_motion="reduce"
            )
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.route(
                url,
                lambda route: route.fulfill(
                    body=_activity_html("fixture"), content_type="text/html"
                ),
            )
            page.route(
                "http://studio.test/api/live", lambda route: route.fulfill(json=payload)
            )
            checks = []

            def verify_record(route):
                headers = route.request.headers
                checks.append(
                    (headers["x-factory-studio-token"], headers["x-factory-stage"])
                )
                route.fulfill(json={"matches": len(checks) != 2})

            page.route("http://studio.test/api/live/receipt", verify_record)
            page.goto(url)
            page.set_default_timeout(4000)
            for i, brick in enumerate([*cards, "redteam"], 1):
                if i == 4:
                    page.locator("#theme-toggle").click()
                page.locator(f'[data-brick="{brick}"].brick').press("Enter")
                work = page.locator("#brick-work")
                api.expect(page.locator("#brick-evidence")).to_contain_text(
                    "1 recorded receipt"
                )
                api.expect(work.locator("summary")).to_have_count(1)
                work.locator("summary").press("Enter")
                pin = "b" if brick == "redteam" else str(i)
                api.expect(work.locator("code").first).to_have_text(pin * 64)
                if i == 1:
                    verify = work.get_by_role("button", name="Verify record")
                    verify.press("Enter")
                    api.expect(work).to_contain_text("Intent and receipt matched")
                    verify.press("Enter")
                    api.expect(work).to_contain_text("Record missing or changed")
                    key = payload["assembly"]["recent_stages"][0]["evidence_id"]
                    api.expect(work.locator(".run-state")).to_have_text("Unverified")
                    verify.press("Enter")
                    api.expect(work.locator(".run-state")).to_have_text("Complete")
                    assert checks == [("fixture", key)] * 3
                if brick == "redteam":
                    api.expect(
                        work.get_by_role("button", name="Verify record")
                    ).to_have_count(0)
                    api.expect(work).to_contain_text("Passed at check")
                    api.expect(work).to_contain_text("c" * 64)
                    daily = payload["daily_check"]
                    pin = daily.pop("audit_at_check")
                    daily.update(verdict="BLOCK", receipt_bound=True)
                    notice = page.locator("#bridge-audit")
                    for reason, label in (
                        ("red_team_missing", "Audit required"),
                        ("red_team", "Audit unverified"),
                    ):
                        daily["review"] = {"repair": reason}
                        api.expect(work).to_contain_text(label)
                        api.expect(notice).to_contain_text(label)
                        api.expect(page.locator("#audit-pin")).to_have_text("")
                        api.expect(work.locator("summary")).to_have_count(0)
                    daily["receipt_bound"] = False
                    api.expect(notice).to_be_hidden()
                    api.expect(work).not_to_contain_text("Audit unverified")
                    daily.update(receipt_bound=True, audit_at_check=pin, verdict="WARN")
                    api.expect(work).to_contain_text("Passed at check")
                    api.expect(notice).to_be_hidden()
                else:
                    api.expect(work).to_contain_text(
                        "Tokens unknown" if i == 5 else f"{i} in · 0 out"
                    )
                    api.expect(work).to_contain_text("Execution intent")
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
                page.locator("#back-bricks").click()
            assert not errors


def test_record_cli_check_ignores_unwrapped_external_workspace(tmp_path, monkeypatch):
    from factoryline.cli_review_surfaces import record_cli_check

    monkeypatch.delenv("FACTORY_LIVE_OPERATION", raising=False)
    record_cli_check(tmp_path, {})
    assert not (tmp_path / ".factory").exists()


def test_live_external_check_retry_requires_matching_invocation(tmp_path, monkeypatch):
    import argparse
    import sys
    from factoryline import compat_sha, cli_first_lap, live_activity as live

    workspace = tmp_path / "viewer"
    project = tmp_path / "other"
    project.mkdir()
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    directory = live.live_directory(workspace, create=True)
    argv = ["check", "--root", str(project), "--staged", "--strict"]
    target = live.retry_target(workspace, "factory", "check", argv)
    args = argparse.Namespace(root=project, json=True)

    def attempt(arguments, corrupt=False):
        op = live.LiveOperation(directory, "factory", "check", "codex", target=target)
        monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
        monkeypatch.setattr(sys, "argv", ["factory", *arguments])
        report = dict(
            schema="factory.check.v1",
            scope="staged",
            task=None,
            verdict="PASS",
            elapsed_ms=500,
            lanes=[{"lane": "scan", "state": "PASS"}],
            actions=["PRIVATE_TEXT"],
            release_approval=False,
        )
        report["receipt_sha256"] = "f" * 64 if corrupt else compat_sha(report)
        op.record(status="finished", exit_code=cli_first_lap._emit_check(args, report))
        return op.path.with_suffix(".daily")

    failed = live.LiveOperation(directory, "factory", "check", "codex", target=target)
    failed.record(status="finished", exit_code=2)
    assert not attempt(argv[:-1]).exists()
    assert not attempt(argv, corrupt=True).exists()
    history = directory / "context"
    assert not list(history.glob("*.json"))
    assert live.live_view_snapshot(workspace)["resolved_commands"] == 0
    result = attempt([*argv, "--budget", "60", "--json"])
    view = live.live_view_snapshot(workspace)
    assert view["resolved_commands"] == 1
    assert not view["daily_check"]
    assert view["issue_history"][0]["retry_receipt_sha256"]
    assert not live.live_view_snapshot(project)["operations"]
    assert "PRIVATE_TEXT" not in result.read_text()
    (comparison,) = history.glob("*.json")
    assert "PRIVATE_TEXT" not in comparison.read_text()
    assert str(project) not in comparison.read_text()
    assert live.live_record(comparison)["full"] > live.live_record(comparison)["brief"]
    assert not {"snapshot_sha256", "weekly", "review_index", "view_sha256"} & set(
        live.live_record(result)
    )


def test_live_check_of_another_folder_settles_only_its_own_block(tmp_path, monkeypatch):
    import argparse
    from factoryline import compat_sha, cli_first_lap, live_activity as live

    workspace, project = tmp_path / "viewer", tmp_path / "other"
    project.mkdir()
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    # The viewer's own timeout must not be excused by a check of another folder.
    _finish_check(workspace, "INCOMPLETE", [], **_SCAN_TIMEOUT)
    directory = live.live_directory(workspace, create=True)
    args = argparse.Namespace(root=project, json=True)

    def attempt(verdict, lanes, base="main", **extra):
        argv = ["check", "--root", str(project), "--since", base]
        target = live.retry_target(workspace, "factory", "check", argv)
        op = live.LiveOperation(directory, "factory", "check", "claude", target=target)
        monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
        monkeypatch.setattr(sys, "argv", ["factory", *argv])
        report = dict(schema="factory.check.v1", scope="pr", verdict=verdict)
        report |= dict(lanes=lanes, elapsed_ms=5, actions=[], release_approval=False)
        report |= extra
        report["receipt_sha256"] = compat_sha(report)
        op.record(status="finished", exit_code=cli_first_lap._emit_check(args, report))
        return live.live_view_snapshot(workspace)

    def blocks(view):
        found = [r for r in view["issue_history"] if r.get("verdict") == "BLOCK"]
        return [bool(r["resolved"]) for r in found]

    assert blocks(attempt(*_FOUND)) == [False]
    assert blocks(attempt("WARN", [_scan_lane()], base="other")) == [False]
    assert blocks(attempt("WARN", [_scan_lane(omitted=1)])) == [False]
    view = attempt("BLOCK", [], nothing_selected=True)
    assert blocks(view) == [False] and view["operations"][0]["not_run"] == "empty"
    view = attempt("WARN", [_scan_lane()])
    assert blocks(view) == [True] and view["daily_check"]["verdict"] == "INCOMPLETE"
    timeout = view["issue_history"][-1]
    assert not timeout["resolved"] and not timeout.get("superseded")


def test_live_daily_receipt_is_operation_scoped_and_redacted(tmp_path, monkeypatch):
    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)
    op = live.LiveOperation(directory, "factory", "check", "codex")
    monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
    report = dict(
        task="fix",
        scope="pr",
        lanes=[
            {
                "lane": "scan",
                "path": "PRIVATE_PATH",
                "worker_coverage": [
                    dict(
                        language="rust",
                        sources=2,
                        covered=1,
                        state="INCOMPLETE",
                        path="PRIVATE_PATH",
                    ),
                    dict(
                        language="PRIVATE_NAME", sources=1, covered=0, state="NOT_RUN"
                    ),
                    dict(language="go", sources=2, covered=1, state="REVIEW_REQUIRED"),
                    dict(
                        language="ruby",
                        sources=1,
                        covered=True,
                        state="REVIEW_REQUIRED",
                    ),
                ],
                "file_policy": {
                    "files": [
                        {
                            "reason_code": "permission",
                            "path": "PRIVATE_PATH",
                            "reason": "PRIVATE_ERROR",
                        },
                        {"reason_code": "PRIVATE_REASON"},
                        {"reason_code": "python_lane"},
                    ]
                },
            }
        ],
        actions=["PRIVATE_COMMAND"],
        receipt_sha256="a" * 64,
        verdict="BLOCK",
        elapsed_ms=99,
    )
    live.record_daily_check(tmp_path, report)
    assert not live.live_view_snapshot(tmp_path)["daily_check"]
    op.record(status="finished", exit_code=1)
    snapshot = live.live_view_snapshot(tmp_path)
    assert snapshot["daily_check"]["lanes"] == 1
    assert snapshot["daily_check"]["worker_coverage"] == [
        dict(language="rust", sources=2, covered=1, state="INCOMPLETE")
    ]
    assert snapshot["daily_check"]["file_limits"] == [
        {"count": 1, "reason": "Read permission denied. Verify access before retrying."}
    ]
    assert snapshot["operations"][0]["receipt_sha256"] == report["receipt_sha256"]
    assert "milestone" not in snapshot["daily_check"]
    report["lanes"] = [{"lane": "assembly", "build": {"status": "waiting_for_human"}}]
    assert live._daily_milestone(report) == "checkpoint"
    report.update(verdict="PASS", regression={"state": "VERIFIED"})
    assert live._daily_milestone(report) == "passed"
    for k in ("patch_sha256", "proof_sha256", "rehearsal_sha256", "contract_sha256"):
        report["regression"][k] = "e" * 64
    assert live._daily_milestone(report) == "repair"
    report["verdict"] = "WARN"
    assert live._daily_milestone(report) == "review"
    assert "PRIVATE" not in json.dumps(snapshot)
    op.path.with_suffix(".daily").write_text('{"task":"PRIVATE_PATH"}')
    assert not live.live_view_snapshot(tmp_path)["daily_check"]
    monkeypatch.setenv("FACTORY_LIVE_OPERATION", "../outside.json")
    live.record_daily_check(tmp_path, report)
    assert not (directory.parent / "outside.daily").exists()


@pytest.mark.parametrize("broken", [False, True])
def test_live_tabs_share_only_inflight_frames(tmp_path, monkeypatch, broken):
    from concurrent.futures import Future, ThreadPoolExecutor
    from hashlib import sha256
    from threading import Event
    from types import SimpleNamespace

    from factoryline.studio import _ActivityHandler

    started, joined = Event(), Event()
    frames = []
    result = Future.result

    def wait_for_frame(self, timeout=None):
        if timeout == 2.5:
            joined.set()
        return result(self, timeout)

    def capture(root):
        frames.append(root)
        started.set()
        assert joined.wait(5)
        if broken:
            raise ValueError("read failed")
        return dict(workspace=root.name)

    monkeypatch.setattr(Future, "result", wait_for_frame)
    server = SimpleNamespace()
    first, other = [SimpleNamespace(server=server, _snapshot=capture) for _ in range(2)]
    read = _ActivityHandler._shared_snapshot
    with ThreadPoolExecutor(2) as pool:
        a = pool.submit(read, first, tmp_path)
        assert started.wait(5)
        b = pool.submit(read, other, tmp_path)
        for attempt in (a, b):
            if broken:
                with pytest.raises(ValueError, match="read failed"):
                    attempt.result(timeout=7)
            else:
                body, tag = attempt.result(timeout=7)
                assert json.loads(body)["workspace"] == tmp_path.name
                assert tag == f'"{sha256(body).hexdigest()}"'
        if not broken:
            assert a.result()[0] is b.result()[0]
    assert frames == [tmp_path]
    first._snapshot = lambda _: {"fresh": True}
    assert json.loads(read(first, tmp_path)[0]) == {"fresh": True}
    assert server.live_frame is None


def test_shared_frame_independent_cancellation(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Event, Lock
    from types import SimpleNamespace
    from factoryline import mission_control_status as status

    ready, release = Barrier(21, timeout=5), Event()
    lock, server, calls = Lock(), SimpleNamespace(), []
    wait = status._FrameRead.wait

    def joined(self, *args):
        ready.wait()
        return wait(self, *args)

    def capture():
        calls.append(1)
        assert release.wait(5)
        return "current", None

    monkeypatch.setattr(status._FrameRead, "wait", joined)
    flags = [Event() for _ in range(20)]
    with ThreadPoolExecutor(20) as pool:
        jobs = [
            pool.submit(
                status.shared_frame,
                server,
                "live_frame",
                "a",
                capture,
                lock,
                cancelled=flag,
            )
            for flag in flags
        ]
        ready.wait()
        with pytest.raises(TimeoutError, match="retiring"):
            status.shared_frame(server, "live_frame", "b", capture, lock)
        for flag in flags[:-1]:
            flag.set()
        for job in jobs[:-1]:
            with pytest.raises(TimeoutError, match="cancelled"):
                job.result(timeout=3)
        release.set()
        assert jobs[-1].result(timeout=3) == "current"
    assert calls == [1] and server.live_frame is None


def test_shared_frame_late_result_cannot_publish():
    from threading import Event, Lock
    from types import SimpleNamespace
    from factoryline.mission_control_status import shared_frame

    server, release, lock = SimpleNamespace(), Event(), Lock()

    def late():
        assert release.wait(3)
        return "obsolete", "pin"

    with pytest.raises(TimeoutError):
        shared_frame(server, "review_frame", "key", late, lock, timeout=0.02)
    pending = server.review_frame
    release.set()
    with pytest.raises(TimeoutError, match="Expired"):
        pending.future.result(timeout=3)
    assert server.review_frame is None and not hasattr(server, "staged_view")
    assert (
        shared_frame(server, "review_frame", "key", lambda: ("fresh", None), lock)
        == "fresh"
    )


def test_issue_dependencies_require_identical_evidence_and_preserve_history():
    from factoryline.mission_control_status import issue_dependencies

    row = dict(
        brick="factory",
        action="scan",
        host="codex",
        target_sha256="1" * 64,
        receipt_sha256="e" * 64,
        verdict="INCOMPLETE",
        resolved=False,
    )
    history = [
        row,
        dict(row, receipt_sha256="a" * 64),
        dict(row, resolved=True),
        dict(row, history_only=True),
        dict(row, host="other"),
        dict(row, target_sha256="b" * 64),
        dict(row),
        dict(row, action="check"),
    ]
    original = [r.copy() for r in history]
    assert issue_dependencies(history) == [
        {"dependency": "receipt", "attempts": [0, 6]}
    ]
    assert original == history
    staged = dict(row, action="check", watch_timeout="f" * 64)
    assert issue_dependencies([staged, dict(staged, receipt_sha256="c" * 64)]) == [
        {"dependency": "staged_snapshot", "attempts": [0, 1]}
    ]
    assert issue_dependencies([dict(row, target_sha256=None)] * 2) == []
    assert issue_dependencies([dict(row, receipt_sha256=None)] * 2) == []


def test_live_frame_keeps_all_retained_issues_and_refreshes_cached_views(
    tmp_path, monkeypatch
):
    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)
    for i in range(26):
        op = live.LiveOperation(directory, "hsf", "compile", "codex", target=str(i))
        op.record(status="finished", exit_code=2)
    snapshot = live.live_view_snapshot(tmp_path)
    assert len(snapshot["operations"]) == 24
    assert len(snapshot["issue_history"]) == 26
    snapshot["operations"][0]["exit_code"] = 77
    assert live.live_view_snapshot(tmp_path)["operations"][0]["exit_code"] == 2
    op.record(status="finished", exit_code=0)
    assert len(live.live_view_snapshot(tmp_path)["issue_history"]) == 25

    monkeypatch.setattr(live, "OPERATION_LIMIT", 2)
    marker = directory / "attention-test.json"
    live.write_live_record(marker, {**op.state, "exit_code": 1})
    burst = live.live_view_snapshot(tmp_path)
    assert any(row["exit_code"] == 1 for row in burst["issue_history"])


def test_live_incomplete_check_survives_rotation_until_a_receipted_pass(
    tmp_path, monkeypatch
):
    from factoryline import live_activity as live

    monkeypatch.setattr(live, "OPERATION_LIMIT", 2)
    directory = live.live_directory(tmp_path, create=True)
    for verdict in ("INCOMPLETE", None, "PASS"):
        op = live.LiveOperation(directory, "factory", "check", "codex", target="staged")
        if verdict:
            live.write_live_record(
                op.path.with_suffix(".daily"),
                dict(
                    verdict=verdict,
                    scope="staged",
                    receipt_sha256="a" * 64,
                    elapsed_ms=4,
                    lanes=1,
                ),
            )
        op.record(status="finished", exit_code=0)
        for _ in range(3):
            live.LiveOperation(directory, "forge", "qa", "codex").record(
                status="finished", exit_code=0
            )
        view = live.live_view_snapshot(tmp_path)
        issues = [row["verdict"] for row in view["issue_history"]]
        assert issues == ([] if verdict == "PASS" else ["INCOMPLETE"])


def test_live_exit_zero_without_a_verdict_cannot_clear_a_block(tmp_path, monkeypatch):
    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)
    for verdict, code in [
        ("BLOCK", 2),
        ("INCOMPLETE", 0),
        ("NO_CHANGES", 0),
        ("WARN", 0),
        ("PASS", 0),
    ]:
        op = live.LiveOperation(directory, "factory", "check", "codex", target="staged")
        monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
        live.record_daily_check(
            tmp_path,
            dict(
                task="fix",
                scope="staged",
                lanes=[],
                actions=[],
                receipt_sha256="a" * 64,
                verdict=verdict,
                elapsed_ms=5,
            ),
        )
        op.record(status="finished", exit_code=code)
        view = live.live_view_snapshot(tmp_path)
        assert view["resolved_commands"] == (2 if verdict == "PASS" else 0)
        assert view["focus"]["situation"] == (
            "IDLE" if verdict == "PASS" else "ATTENTION"
        )


def test_live_retry_clears_current_failure_but_retains_failure_history(
    tmp_path, monkeypatch
):
    """Keep a retry ordered even with a coarse Windows clock and timeline rollover."""
    import time

    tick = time.time_ns()
    monkeypatch.setattr(time, "time_ns", lambda: tick)
    monkeypatch.setattr(time, "monotonic_ns", lambda: tick)
    from factoryline.live_activity import (
        LiveOperation,
        live_directory,
        live_view_snapshot,
    )

    directory = live_directory(tmp_path, create=True)
    failed = LiveOperation(directory, "forge", "qa", "codex")
    failed.record(status="finished", exit_code=1)
    for _ in range(24):
        unrelated = LiveOperation(directory, "forge", "review", "codex")
        unrelated.record(status="finished", exit_code=0)
    retry = LiveOperation(directory, "forge", "qa", "codex")
    pending = live_view_snapshot(tmp_path)
    assert pending["active_by_brick"]["forge"]["action"] == "qa"
    assert pending["latest_by_brick"]["forge"]["exit_code"] == 1
    assert all(row["exit_code"] != 1 for row in pending["operations"])
    assert [row["exit_code"] for row in pending["issue_history"]] == [1]
    assert pending["failed_commands"] == 1
    assert pending["resolved_commands"] == 0
    retry.record(status="finished", exit_code=0)
    recovered = live_view_snapshot(tmp_path)
    assert recovered["latest_by_brick"]["forge"]["exit_code"] == 0
    assert recovered["latest_by_brick"]["forge"]["recovered"] is True
    assert "forge" not in recovered["active_by_brick"]
    assert recovered["failed_commands"] == 1
    assert recovered["resolved_commands"] == 1
    assert recovered["issue_history"][0]["resolved"] is True
    assert "resolved" not in json.loads(failed.path.read_bytes())


def test_live_repairs_track_three_issues_without_hiding_a_regression(tmp_path):
    from factoryline.cli_studio import _live_action
    from factoryline.live_activity import (
        LiveOperation,
        live_directory,
        live_view_snapshot,
    )

    directory = live_directory(tmp_path, create=True)

    def finish(brick, action, code):
        LiveOperation(directory, brick, action, "codex").record(
            status="finished", exit_code=code
        )

    bricks = ("forge", "factory", "specline")
    for brick in bricks:
        finish(brick, "verify", 1)
    finish("forge", _live_action(["verify", "--help"]), 0)
    finish("factory", "scan", 0)
    assert live_view_snapshot(tmp_path)["resolved_commands"] == 0
    for number, brick in enumerate(bricks, 1):
        finish(brick, "verify", 0)
        state = live_view_snapshot(tmp_path)
        assert state["resolved_commands"] == number
        assert state["failed_commands"] == 3
        assert state["latest_by_brick"][brick]["exit_code"] == 0
    finish("forge", "verify", 2)
    state = live_view_snapshot(tmp_path)
    assert state["resolved_commands"] == 3 and state["failed_commands"] == 4
    assert [row["resolved"] for row in state["issue_history"]] == [
        False,
        True,
        True,
        True,
    ]
    assert state["latest_by_brick"]["forge"]["exit_code"] == 2


def test_live_parallel_success_cannot_clear_a_later_failure(tmp_path):
    from factoryline.live_activity import (
        LiveOperation,
        live_directory,
        live_view_snapshot,
    )

    directory = live_directory(tmp_path, create=True)
    first = LiveOperation(directory, "forge", "qa", "codex")
    parallel = LiveOperation(directory, "forge", "qa", "codex")
    parallel.record(status="finished", exit_code=0)
    first.record(status="finished", exit_code=1)
    state = live_view_snapshot(tmp_path)
    assert state["resolved_commands"] == 0
    assert state["latest_by_brick"]["forge"]["exit_code"] == 1


def test_live_stage_repairs_require_the_same_module_and_stage(tmp_path):
    from factoryline.live_activity import LiveActivity, live_view_snapshot

    live = LiveActivity(tmp_path, "retry", "checkout", 6)
    live.start()
    live.stage_finished("hsf", "compile", "failed")
    live.stage_finished("hsf", "compile", "skipped")
    live.stage_finished("other", "compile", "ok")
    live.stage_finished("hsf", "verify", "ok")
    assert live_view_snapshot(tmp_path)["assembly"]["resolved_stages"] == 0
    live.stage_finished("hsf", "compile", "ok")
    live.stage_finished("hsf", "compile", "failed")
    state = live_view_snapshot(tmp_path)["assembly"]
    assert state["resolved_stages"] == 1 and state["failed_stages"] == 2
    assert state["recent_stages"][0]["resolved"] is True
    assert state["recent_stages"][-1]["resolved"] is False


def test_live_meter_automatic_host_counters_are_scoped_and_cached(
    tmp_path, monkeypatch
):
    import time
    from factoryline import savings, live_activity as live

    session = "01234567-89ab-cdef-0123-456789abcdef"
    home = tmp_path / "profile"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setenv("CODEX_HOME", str(home))
    monkeypatch.setenv("CODEX_THREAD_ID", session)
    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    cwd, updated = str(tmp_path), int(time.time())
    db = sqlite3.connect(home / "state_5.sqlite")
    try:
        with db:
            db.execute(
                "CREATE TABLE threads(id TEXT, cwd TEXT, tokens_used INTEGER, updated_at INTEGER)"
            )
            db.execute(
                "INSERT INTO threads VALUES(?,?,?,?)", (session, cwd, 507, updated)
            )
    finally:
        db.close()
    with live.app_scope(live.client_app("codex")):
        native = live._usage_views(tmp_path)["native_usage"]
        assert 0 <= time.time() - native.pop("reported_at") < 10
        assert native == {"source": "codex", "tokens": "507", "age": "current"}
        assert session not in json.dumps(native)
        assert live._live_host_usage(tmp_path)["sessions"] == 0
        assert savings.native_usage(tmp_path.parent, live.live_app()) is None
        assert savings.native_usage(tmp_path, "codex-other") is None
    monkeypatch.setenv("FACTORY_AUTO_USAGE", "off")
    assert savings.native_usage(tmp_path, live.client_app("codex")) is None


def test_live_meter_automatic_claude_reply_is_bounded_and_private(
    tmp_path, monkeypatch
):
    import re
    from datetime import datetime, timezone
    from factoryline import savings, live_activity as live

    session = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", session)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "home"))
    project = (
        tmp_path / "home" / "projects" / re.sub(r"[^a-zA-Z0-9]", "-", str(tmp_path))
    )
    project.mkdir(parents=True)
    file = project / f"{session}.jsonl"
    event = dict(
        type="assistant",
        sessionId=session,
        cwd=str(tmp_path),
        timestamp=datetime.now(timezone.utc).isoformat(),
        message={
            "role": "assistant",
            "content": "PRIVATE",
            "usage": {
                "input_tokens": 4,
                "output_tokens": 2,
                "cache_read_input_tokens": 7,
                "cache_creation_input_tokens": 3,
            },
        },
    )
    file.write_text((json.dumps(event) + "\n") * 2 + '{"partial"', encoding="utf8")
    app = "claude-" + hashlib.sha256(session.encode()).hexdigest()[:12]
    with live.app_scope(app):
        assert live._usage_views(tmp_path)["native_usage"] == {
            "source": "claude",
            "tokens": "16",
            "reported_at": int(datetime.fromisoformat(event["timestamp"]).timestamp()),
            "age": "current",
        }
    assert savings.native_usage(tmp_path, "claude-wrong") is None
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "../other")
    assert savings.native_usage(tmp_path, app) is None


@pytest.mark.parametrize(
    ("age", "expected"),
    [(-1, None), (0, "current"), (300, "current"), (301, "history")],
)
def test_live_meter_opencode_clock_boundaries(tmp_path, monkeypatch, age, expected):
    from datetime import datetime, timezone
    from factoryline import savings

    now = datetime(2026, 12, 22, 12, 0, 0, 123456, tzinfo=timezone.utc)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now.astimezone(tz)

    # Simulate a wall clock one tick behind the timestamp recorded by the IDE.
    monkeypatch.setattr(savings, "datetime", Clock)
    monkeypatch.setattr(savings.time, "time", lambda: now.timestamp() - 0.001)
    monkeypatch.setattr(
        savings, "_opencode_latest", lambda root: (124, now.timestamp() - age)
    )
    result = savings.native_usage(tmp_path, "opencode")
    assert (result["age"] if result else None) == expected


def test_live_meter_automatic_opencode_has_no_raw_identity(tmp_path):
    from datetime import datetime, timezone
    from factoryline import savings

    path = tmp_path / ".factory" / "opencode-usage.json"
    path.parent.mkdir()
    row = dict(
        schema="factory.live.opencode-usage.v1",
        input_tokens=100,
        output_tokens=24,
        messages=2,
        updated_at=datetime.now(timezone.utc).isoformat(),
        other="PRIVATE",
    )
    path.write_text(json.dumps(row), encoding="utf8")
    assert savings.native_usage(tmp_path, "opencode") == {
        "source": "opencode",
        "tokens": "124",
        "reported_at": int(datetime.fromisoformat(row["updated_at"]).timestamp()),
        "age": "current",
    }
    assert savings.native_usage(tmp_path, "cursor") is None


def test_live_exact_run_usage_is_separate_from_paired_savings(tmp_path):
    from factoryline.live_activity import _live_run_usage, live_view_snapshot
    from factoryline.run_metrics import write_run_receipt

    huge = 2**60 + 7
    usage = {"quality": "exact", "model_calls": 1, "tokens_in": huge, "tokens_out": 0}
    row = write_run_receipt(
        tmp_path, {"run_id": "one", "usage": usage, "feature": "private"}
    )
    write_run_receipt(tmp_path, {"run_id": "two"})
    row.with_name("copy.json").write_bytes(row.read_bytes())
    bad = json.loads(row.read_bytes())
    bad["usage"]["total_tokens"] = 99
    bad["run_id"] = "bad"
    row.with_name("bad.json").write_text(json.dumps(bad), encoding="utf8")
    result = live_view_snapshot(tmp_path)
    assert result["token_usage"] == {
        "measured": 1,
        "runs": 3,
        "tokens_in": str(huge),
        "tokens_out": "0",
    }
    assert result["token_savings"]["saved_tokens"] is None
    assert "private" not in json.dumps(result)
    row.unlink()
    assert _live_run_usage(tmp_path, -1)["tokens_in"] is None


def test_live_meter_architecture_brief_directory_requires_own_active_operation(
    tmp_path, monkeypatch
):
    from factoryline import live_activity as live
    from factoryline.cli_review_surfaces import architecture_brief_directory

    root = tmp_path.resolve()
    directory = live.live_directory(root, create=True)
    path = directory / ("operation-" + "1" * 20 + "-" + "a" * 32 + ".json")
    monkeypatch.setenv("FACTORY_LIVE_OPERATION", path.name)
    record = dict(schema=live.OPERATION_SCHEMA, action="architecture", status="running")
    live.write_live_record(path, record)
    assert architecture_brief_directory(root) == directory
    assert architecture_brief_directory(root / "other") is None
    for delta in (dict(status="finished"), dict(action="scan"), dict(schema="unknown")):
        live.write_live_record(path, {**record, **delta})
        assert architecture_brief_directory(root) is None


@pytest.mark.parametrize(
    "host,variable",
    [("codex", "CODEX_THREAD_ID"), ("claude", "CLAUDE_CODE_SESSION_ID")],
)
def test_live_meter_tracks_json_checks_without_waiting_for_host_tokens(
    tmp_path, monkeypatch, capsys, host, variable
):
    import json
    from types import SimpleNamespace
    from factoryline import cli, live_activity as live, telemetry, architecture_health

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    # A wrapping Live process owns a different session from this fixture.
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    monkeypatch.setenv(variable, "test-meter")
    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    monkeypatch.setattr(telemetry, "_cached_tokenizer", lambda: len)
    monkeypatch.setattr(cli, "_doctor_checks", lambda **kw: ([], []))
    app = live.client_app(host)
    monkeypatch.setenv("FACTORY_LIVE_APP", app)
    directory = live.live_directory(tmp_path, create=True)
    path = directory / ("operation-" + "1" * 20 + "-" + "a" * 32 + ".json")
    monkeypatch.setenv("FACTORY_LIVE_OPERATION", path.name)

    def active(action):
        live.write_live_record(
            path,
            dict(
                schema=live.OPERATION_SCHEMA,
                brick="factory",
                action=action,
                status="running",
            ),
        )

    def readings():
        views = {"native_usage": None, "context_comparison": None}
        telemetry.project_usage(app, views)
        return views.get("context_comparison")

    active("doctor")
    assert readings() is None
    for attempt in range(2):
        assert cli._doctor(strict=True, as_json=True) == 0
        assert json.loads(capsys.readouterr().out)["ok"]
        assert readings()["session"]["pairs"] == 1
        pulse = readings()["latest"]
        assert pulse["sequence"] == attempt + 1
        assert pulse["repeated"] is bool(attempt)
        assert pulse["full"] == readings()["session"]["full"]
        assert pulse["brief"] == readings()["session"]["brief"]
        assert pulse["at_ms"] > 0
        assert "digest" not in pulse
        assert readings()["latest"] == pulse
    active("architecture")
    report = {
        "decision": "HEALTHY",
        "metrics": {
            "modularity": {"counts": {}, "modules": {}, "grade": "A"},
            "d_module_ratio": None,
        },
        "policy": {"budgets": {}},
        "next_action": "review",
        "private": "ignored detail",
        "regressions": [],
        "baseline_debt": [],
    }
    monkeypatch.setattr(
        architecture_health, "evaluate_architecture_health", lambda *a, **kw: report
    )
    args = SimpleNamespace(
        cmd="architecture", root=".", strict=True, policy=None, json=True
    )
    assert cli._dispatch_routes(args, None, None) == 0
    assert json.loads(capsys.readouterr().out) == report
    assert readings()["session"]["pairs"] == 2
    assert all(
        "ignored detail" not in p.read_text()
        for p in (directory / "context").glob("*.json")
    )
    monkeypatch.setenv("FACTORY_AUTO_USAGE", "off")
    assert readings() is None


def test_live_meter_keeps_configured_cache_and_rejects_invalid_ranks(
    tmp_path, monkeypatch
):
    from factoryline import telemetry

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    folder = tmp_path / "AppData/Local/Temp/data-gym-cache"
    folder.mkdir(parents=True)
    (folder / "fb374d419588a4632f3f557e76b4b70aebbca790").write_bytes(b"truncated")
    for env in (
        {"TIKTOKEN_CACHE_DIR": ""},
        {"DATA_GYM_CACHE_DIR": "custom"},
        {"FACTORY_AUTO_USAGE": "off"},
    ):
        before = env.copy()
        telemetry.bind_meter_cache(env)
        assert env == before
    env = {"LOCALAPPDATA": str(tmp_path / "AppData/Local")}
    monkeypatch.setattr(telemetry.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(telemetry.sys, "platform", "win32")
    telemetry.bind_meter_cache(env)
    assert "TIKTOKEN_CACHE_DIR" not in env
    monkeypatch.setenv("TIKTOKEN_CACHE_DIR", str(folder))
    assert telemetry._cached_tokenizer() is None


def test_meter_cache_paths(tmp_path, monkeypatch):
    from factoryline import telemetry

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(
        telemetry.tempfile, "gettempdir", lambda: str(tmp_path / "temp")
    )
    first = tmp_path / "temp/data-gym-cache"
    local = tmp_path / "redirected"
    env = {"LOCALAPPDATA": str(local), "XDG_CACHE_HOME": str(local)}
    assert list(telemetry.meter_cache_paths("win32", env)) == [
        first,
        local / "Temp/data-gym-cache",
        tmp_path / "AppData/Local/Temp/data-gym-cache",
        local / "data-gym-cache",
        local / "tiktoken",
    ]
    for platform, root in (("darwin", tmp_path / "Library/Caches"), ("linux", local)):
        assert list(telemetry.meter_cache_paths(platform, env)) == [
            first,
            root / "data-gym-cache",
            root / "tiktoken",
        ]


@pytest.mark.parametrize(
    "platform,relative",
    [
        ("win32", "AppData/Local/Temp/data-gym-cache"),
        ("linux", ".cache/tiktoken"),
        ("darwin", "Library/Caches/data-gym-cache"),
    ],
)
def test_live_meter_skips_corrupt_redirected_cache(
    tmp_path, monkeypatch, platform, relative
):
    import hashlib
    from factoryline import telemetry

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(telemetry.sys, "platform", platform)
    monkeypatch.setattr(telemetry.tempfile, "gettempdir", lambda: str(tmp_path))
    good = tmp_path / relative
    bad = tmp_path / "data-gym-cache"
    for cache, byte in ((good, b"a"), (bad, b"b")):
        cache.mkdir(parents=True)
        (cache / telemetry._RANK_FILE).write_bytes(byte * 3613922)
    monkeypatch.setattr(
        telemetry, "_RANK_HASH", hashlib.sha256(b"a" * 3613922).hexdigest()
    )
    child = {}
    telemetry.bind_meter_cache(child)
    assert child == {"TIKTOKEN_CACHE_DIR": str(good)}
    monkeypatch.setenv("TIKTOKEN_CACHE_DIR", "")
    assert telemetry._cached_tokenizer() is None


@pytest.mark.parametrize(
    "host,variable",
    [("codex", "CODEX_THREAD_ID"), ("claude", "CLAUDE_CODE_SESSION_ID")],
)
def test_live_meter_byte_fallback_recovers_across_tabs(
    tmp_path, monkeypatch, host, variable
):
    from factoryline import live_activity as live, savings, telemetry

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    monkeypatch.setenv(variable, "fallback-test")
    app = live.client_app(host)
    monkeypatch.setenv("FACTORY_LIVE_APP", app)
    root = tmp_path / "checkout"
    root.mkdir()
    directory = live.live_directory(root, create=True)
    store = tmp_path / ".factoryline"
    monkeypatch.setattr(telemetry, "_cached_tokenizer", lambda: None)
    full = {"value": "unpublished text"}
    savings.record_context(directory, full, "é")
    views = {}
    telemetry.project_usage(app, views)
    totals = views["meter_totals"]
    assert totals["byte_latest"]["brief"] == "2"
    assert "unpublished" not in json.dumps(totals)
    assert totals["comparison"] is None
    assert "byte_latest" not in telemetry.install_totals(store, host + "-other", None)
    first = next((directory / "context").glob("*.json"))
    original = first.read_bytes()
    for brief, expected in (("longer", "6"), ("é", "2")):
        savings.record_context(directory, full, brief)
        current = telemetry.install_totals(store, app, None)
        assert current["byte_latest"]["brief"] == expected
        assert current["comparison"] is None
    assert first.read_bytes() == original
    monkeypatch.setattr(telemetry, "_cached_tokenizer", lambda: len)
    for _ in range(2):
        savings.record_context(directory, full, "é")
    totals = telemetry.install_totals(store, app, None)
    assert "byte_latest" not in totals
    assert totals["comparison"]["session"]["pairs"] == 1
    assert totals["comparison"]["session"]["brief"] == "1"
    assert totals["comparison"]["latest"]["repeated"]
    monkeypatch.setattr(telemetry, "_cached_tokenizer", lambda: None)
    savings.record_context(directory, full, "next")
    fallback = telemetry.install_totals(store, app, None)
    assert fallback["byte_latest"]["brief"] == "4"
    assert fallback["comparison"] == totals["comparison"]
    monkeypatch.setenv("FACTORY_AUTO_USAGE", "off")
    assert telemetry.install_totals(store, app, None) is None


def test_live_meter_bounds_transient_sizes_without_losing_verified_totals(
    tmp_path, monkeypatch
):
    from factoryline import telemetry

    monkeypatch.setattr(telemetry.time, "time_ns", lambda: 123456789)
    with closing(telemetry._private_meter(tmp_path)) as db, db:
        telemetry._meter_schema(db)
        telemetry._bind_meter_host(db, "first", "codex")
        telemetry._meter_counter(db, "first", 100)
        telemetry._meter_counter(db, "first", 180)
        for i in range(256):
            telemetry._byte_event(db, str(i), (200, 50), False)
        telemetry._byte_event(db, "256", (200, 50), False)
        telemetry._byte_event(db, "1", (300, 60), False)
        assert telemetry._byte_event(db, "0", None, False) is None
        assert telemetry._byte_event(db, "1", None, False)["brief"] == "60"
        assert telemetry._meter_counter(db, "first", 180) == "80"
    _assert_byte_meter_count(tmp_path / "usage-v1.sqlite3")


def _assert_byte_meter_count(path):
    with closing(sqlite3.connect(path)) as connection:
        if not {"session", "at_ms", "original", "brief"} <= {
            row[1] for row in connection.execute("PRAGMA table_info(brief_bytes)")
        }:
            raise AssertionError("Missing byte meter data")
        assert connection.execute("SELECT COUNT(*) FROM brief_bytes").fetchone() == (
            256,
        )


def test_live_meter_weekly_delta_needs_timings_and_equivalence_in_window():
    from factoryline.savings import weekly_delta

    row = dict(baseline=dict(elapsed_ms=9), factory=dict(elapsed_ms=11))
    assert weekly_delta(row, 0) is None
    row["equivalence"] = dict(asserted=True, evidence_sha256="b" * 64)
    assert weekly_delta(row, 6) == -2
    assert weekly_delta(row, 7) is None
    assert weekly_delta(row, -1) is None
    row["factory"]["elapsed_ms"] = False
    assert weekly_delta(row, 0) is None


def test_live_meter_context_is_scoped_deduplicated_and_distinct_from_runs(tmp_path):
    import json
    from factoryline import savings, live_activity as live

    directory = live.live_directory(tmp_path, create=True)
    first = {"verdict": "WARN", "sensitive": "never persist this string"}
    brief = {"verdict": "WARN"}
    savings.record_context(directory, first, brief)
    savings.record_context(directory, first, brief)

    def read():
        return savings.context_comparison(directory, 0, live.live_record)

    assert read()["unit"] == "bytes"
    assert read()["lifetime"]["pairs"] == 1
    assert read()["lifetime"]["full"] == str(
        len(json.dumps(first, separators=(",", ":")))
    )
    savings.record_context(directory, first, brief, count=lambda s: len(s.split()))
    summary = read()
    assert summary["unit"] == "tokens"
    assert summary["session"]["pairs"] == summary["lifetime"]["pairs"] == 1
    assert (
        savings.context_comparison(directory, 10**12, live.live_record)["session"][
            "pairs"
        ]
        == 0
    )
    assert savings.load_savings_pairs(tmp_path) == []
    (path,) = (directory / "context").glob("*.json")
    assert "never persist" not in path.read_text()
    damaged = json.loads(path.read_text())
    damaged["full"] = 999999
    path.write_text(json.dumps(damaged))
    assert read() is None


def test_install_meter_survives_restart_tabs_and_session_change(tmp_path):
    from factoryline import telemetry

    folder = tmp_path / "profile"
    first, second = "codex-0123456789ab", "codex-abcdef012345"

    def observe(app, total, reports=()):
        return telemetry.install_totals(folder, app, total, reports)

    assert observe(first, 5000)["session"] == "0"
    report = ("a" * 64, 100, 45)
    values = observe(first, 5060, (report,))
    assert observe(first, 5060, (report,)) == values
    assert values["session"] == values["install"] == "60"
    assert values["comparison"]["lifetime"] == {
        "pairs": 1,
        "full": "100",
        "brief": "45",
    }
    assert observe(second, 300)["session"] == "0"
    second_read = observe(second, 320, (("b" * 64, 20, 10),))
    assert second_read["session"] == "20" and second_read["install"] == "80"
    assert second_read["comparison"]["session"]["full"] == "20"
    assert second_read["comparison"]["lifetime"]["full"] == "120"
    assert observe(first, 5001)["session"] is None
    assert observe(first, 5070)["install"] == "90"
    assert first.encode() not in (folder / "usage-v1.sqlite3").read_bytes()
    assert observe(first, 5071, (("x", 10, 20),)) is None
    assert observe(first, 5070)["install"] == "90"


def test_project_usage_retains_measured_install_totals_across_tabs(
    tmp_path, monkeypatch
):
    from factoryline import telemetry

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    first, second = "codex-000000000000", "codex-111111111111"

    def sample(app, tokens):
        data = {"native_usage": {"source": "codex", "tokens": str(tokens)}}
        telemetry.project_usage(app, data)
        return data

    assert sample(first, 7_000_000)["session_tokens"] == "0"
    assert sample(first, 7_000_021)["session_tokens"] == "21"
    telemetry._observed_meter.cache_clear()
    assert sample(first, 7_000_021)["meter_totals"]["install"] == "21"
    assert sample(second, 40)["session_tokens"] == "0"
    assert sample(second, 42)["meter_totals"]["install"] == "23"
    assert sample(first, 7_000_031)["meter_totals"]["install"] == "33"


def test_install_meter_rejects_corrupt_state_and_opt_out(tmp_path, monkeypatch):
    from factoryline import telemetry

    folder = tmp_path / "profile"
    monkeypatch.setenv("FACTORY_AUTO_USAGE", "off")
    assert telemetry.install_totals(folder, "codex-0123456789ab", 10) is None
    assert not folder.exists()
    monkeypatch.delenv("FACTORY_AUTO_USAGE")
    folder.mkdir()
    path = folder / "usage-v1.sqlite3"
    path.write_bytes(b"not a database")
    assert telemetry.install_totals(folder, "codex-0123456789ab", 11) is None
    assert path.read_bytes() == b"not a database"


def test_project_usage_counts_observed_claude_replies_once(tmp_path, monkeypatch):
    from factoryline import telemetry

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    first, second = "codex-0123456789ab", "claude-987654321000"
    telemetry.install_totals(tmp_path / ".factoryline", first, 100)
    telemetry.install_totals(tmp_path / ".factoryline", first, 150)

    def record(digest, amount, age="current"):
        native = dict(source="claude", tokens=str(amount), age=age, reply=digest)
        view = {"native_usage": native}
        telemetry.project_usage(second, view)
        assert "reply" not in view["native_usage"]
        return view.get("meter_totals", {})

    assert not record("a" * 64, 10, "history")
    assert record("b" * 64, 12)["session"] == "12"
    telemetry._observed_meter.cache_clear()
    assert record("b" * 64, 12)["install"] == "12"
    assert record("b" * 64, 14)["session"] == "14"
    assert record("c" * 64, 3)["install"] == "17"
    assert record("c" * 64, 3)["session"] == "17"
    assert (
        telemetry.install_totals(tmp_path / ".factoryline", first, 155)["install"]
        == "55"
    )


def test_install_meter_isolates_editor_usage_and_shared_report_ids(
    tmp_path, monkeypatch
):
    from factoryline import telemetry

    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    codex, claude = "codex-123456789012", "claude-123456789012"
    report = ("b" * 64, 100, 30)
    telemetry.install_totals(tmp_path, codex, 100)
    telemetry.install_totals(tmp_path, codex, 145, [report, ("c" * 64, 90, 20)])
    own = telemetry.install_totals(tmp_path, claude, 6, reply="d" * 64)
    assert own["install"] == own["session"] == "6"
    assert own["comparison"] is None
    own = telemetry.install_totals(tmp_path, claude, None, [report])
    assert own["comparison"]["session"] == own["comparison"]["lifetime"]
    assert own["comparison"]["lifetime"]["full"] == "100"
    other = telemetry.install_totals(tmp_path, codex, None)
    assert other["install"] == "45"
    assert other["comparison"]["lifetime"]["full"] == "190"


def test_claude_live_follows_only_reciprocal_git_worktrees(tmp_path, monkeypatch):
    import re
    from datetime import datetime, timezone
    from factoryline import savings, live_activity as live

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / ".claude"))
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "active")
    home = tmp_path / ".claude"
    source, linked = tmp_path / "primary", tmp_path / "linked"
    linked.mkdir()
    private = source / ".git/worktrees/linked"
    private.mkdir(parents=True)
    (private / "commondir").write_bytes(b"../..\n")
    (private / "gitdir").write_text(
        (linked / ".git").as_posix() + "\n", encoding="utf8"
    )
    (linked / ".git").write_text(
        "gitdir: " + private.as_posix() + "\n", encoding="utf8"
    )
    (home / "sessions").mkdir(parents=True)
    (home / "sessions/1234.json").write_text(
        json.dumps(dict(sessionId="active", cwd=str(source), pid=1234)), encoding="utf8"
    )
    project = home / "projects" / re.sub("[^a-zA-Z0-9]", "-", str(source))
    project.mkdir(parents=True)
    event = dict(
        type="assistant",
        sessionId="active",
        cwd=str(source),
        timestamp=datetime.now(timezone.utc).isoformat(),
        message=dict(
            role="assistant", id="msg-one", usage=dict(input_tokens=24, output_tokens=6)
        ),
    )
    (project / "active.jsonl").write_text(json.dumps(event) + "\n", encoding="utf8")
    with live.app_scope("claude-" + hashlib.sha256(b"active").hexdigest()[:12]):
        assert live._usage_views(linked)["session_tokens"] == "30"
        assert live._usage_views(source)["meter_totals"]["install"] == "30"
        (private / "gitdir").write_text("elsewhere/.git", encoding="utf8")
        savings._native_snapshot.cache_clear()
        assert not live._usage_views(linked).get("native_usage")
        assert not live._usage_views(tmp_path).get("native_usage")


def test_read_reply_window_recovers_rotation_and_anonymous_tail(tmp_path, monkeypatch):
    import time
    from factoryline import telemetry

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    session = "rotation"
    app = "claude-" + hashlib.sha256(session.encode()).hexdigest()[:12]
    path = tmp_path / "sample.jsonl"
    stamp = time.time()
    line = b'{"type":"assistant","usage":1}\n'

    def decode(raw):
        count = json.loads(raw)["usage"]
        return count, stamp, str(count) * 64 if count else None

    path.write_bytes(line + line.replace(b":1", b":0"))
    assert telemetry.read_reply_window(path, session, decode)[0] == 1
    path.write_bytes(line.replace(b":1", b":2"))
    assert telemetry.read_reply_window(path, session, decode)[0] == 2
    assert (
        telemetry.install_totals(tmp_path / ".factoryline", app, None)["session"] == "3"
    )


def test_claude_live_replays_bursts_after_idle_and_restart(tmp_path, monkeypatch):
    import re
    from datetime import datetime, timezone
    from factoryline import savings, telemetry, live_activity as live

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "sample")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / ".claude"))
    directory = (
        tmp_path / ".claude/projects" / re.sub(r"[^a-zA-Z0-9]", "-", str(tmp_path))
    )
    directory.mkdir(parents=True)
    path = directory / "sample.jsonl"
    now = datetime.now(timezone.utc).isoformat()

    def reply(key, amount, **extra):
        event = dict(
            type="assistant",
            sessionId="sample",
            cwd=str(tmp_path),
            timestamp=now,
            message=dict(
                id=key,
                role="assistant",
                content="PRIVATE",
                usage=dict(input_tokens=amount, output_tokens=1),
            ),
        )
        return json.dumps({**event, **extra}) + "\n"

    def read():
        savings._native_snapshot.cache_clear()
        telemetry._observed_meter.cache_clear()
        with live.app_scope("claude-" + hashlib.sha256(b"sample").hexdigest()[:12]):
            view = live._usage_views(tmp_path)
        assert "PRIVATE" not in json.dumps(view)
        return view["meter_totals"]["session"]

    path.write_text(reply("first", 3), encoding="utf8")
    assert read() == "4"
    end = reply("last", 5)
    with path.open("a", encoding="utf8") as stream:
        stream.write(reply("first", 4) + reply("second", 6))
        stream.write(
            reply("foreign", 70, sessionId="other") + reply("sub", 80, isSidechain=True)
        )
        stream.write(reply("different", 90, cwd=str(tmp_path.parent)))
        stream.write(
            "bad json\n" + json.dumps({"type": "user", "body": "x" * 300000}) + "\n"
        )
        stream.write(end[:-2])
    assert read() == "12"
    with path.open("a", encoding="utf8") as stream:
        stream.write(end[-2:])
    assert read() == read() == "18"
    clock = savings.time.time()
    monkeypatch.setattr(savings.time, "time", lambda: clock + 400)
    assert read() == "18"
    with path.open("a", encoding="utf8") as stream:
        stream.write(reply("missed", 7))
    assert read() == "26"
    monkeypatch.setenv("FACTORY_AUTO_USAGE", "off")
    assert savings.native_usage(tmp_path, live.client_app("claude")) is None


def test_live_pairs_keep_a_pair_from_the_tick_the_session_began(monkeypatch):
    from datetime import datetime, timezone
    from factoryline import savings

    started = datetime.now(timezone.utc).timestamp()
    # Windows can report one clock tick through time.time() as slightly earlier.
    monkeypatch.setattr(savings.time, "time", lambda: started - 1e-6)
    pairs = savings.LivePairs(started)
    pairs.add((8, 9), datetime.fromtimestamp(started, timezone.utc).isoformat())
    assert pairs.session_pairs()["pairs"] == 1


def test_live_meter_separates_lifetime_from_current_session(tmp_path):
    from datetime import datetime, timezone
    from factoryline import savings

    meter = savings.live_meter(tmp_path, "a")
    assert meter.observe("codex", 100) == "0"
    assert meter.observe("codex", 125) == "25"
    assert savings.live_meter(tmp_path, "b").observe("codex", 200) == "0"
    assert meter.observe("codex", 130) == "30"
    assert meter.observe("codex", 2) is None
    assert meter.observe("codex", 4) is None
    assert meter.observe("host", 7) == "0"
    assert meter.observe("host", 9) == "2"
    pairs = savings.LivePairs(meter.started)
    for stamp in (meter.started - 10, meter.started + 3600, meter.started):
        pairs.add((8, 9), datetime.fromtimestamp(stamp, timezone.utc).isoformat())
    pairs.add((5, 5), "damaged")
    assert pairs.all_pairs()["pairs"] == 4
    assert pairs.all_pairs()["saved_tokens"] == "-3"
    assert pairs.session_pairs() == {
        "pairs": 1,
        "without_factory_tokens": "8",
        "with_factory_tokens": "9",
        "saved_tokens": "-1",
    }


def test_live_token_savings_ignores_unknown_pairs_and_refreshes(tmp_path):
    from factoryline.live_activity import _live_token_savings
    from factoryline.savings import record_savings_pair

    baseline = {"elapsed_ms": 20, "tokens": 100}
    candidate = {"elapsed_ms": 10, "tokens": 90}
    record_savings_pair(tmp_path, "unmatched", baseline, candidate)
    withheld = {
        "pairs": 0,
        "recorded_pairs": 1,
        "without_factory_tokens": None,
        "with_factory_tokens": None,
        "saved_tokens": None,
    }
    assert _live_token_savings(tmp_path, 1) == withheld
    evidence = tmp_path / "comparison.txt"
    evidence.write_text("fixture", encoding="utf-8")
    record_savings_pair(
        tmp_path,
        "measured",
        baseline,
        candidate,
        equivalent_outcome=True,
        evidence=evidence,
    )
    ledger = tmp_path / ".factory" / "savings"
    (ledger / "copied.json").write_bytes((ledger / "measured.json").read_bytes())
    (ledger / "broken.json").write_text("{", encoding="utf-8")
    assert _live_token_savings(tmp_path, 1) == withheld
    assert _live_token_savings(tmp_path, 2) == {
        "pairs": 1,
        "recorded_pairs": 2,
        "without_factory_tokens": "100",
        "with_factory_tokens": "90",
        "saved_tokens": "10",
    }


def test_live_reporting_is_independent_and_display_only(tmp_path):
    from factoryline.live_activity import (
        BRICKS,
        BRIDGE_ACTIONS,
        LiveOperation,
        live_directory,
        live_view_snapshot,
    )

    assert "redteam" not in BRICKS
    directory = live_directory(tmp_path, create=True)
    LiveOperation(directory, "factory", "scan", "codex")
    for action in sorted(BRIDGE_ACTIONS):
        op = LiveOperation(directory, "factory", action, "codex")
        snap = live_view_snapshot(tmp_path)
        active = snap["active_by_brick"]
        assert active["factory"]["action"] == "scan"
        assert active["redteam"] == snap["redteam"]["latest"]
        assert active["redteam"]["action"] == action
        assert "current_file" not in active["redteam"]
        op.record(status="finished", exit_code=0)
    assert set(live_view_snapshot(tmp_path)["active_by_brick"]) == {"factory"}


def test_exclusive_live_port_rejects_a_second_viewer():
    from http.server import ThreadingHTTPServer
    from factoryline import studio

    with studio._LiveServer(("127.0.0.1", 0), studio._ActivityHandler) as active:
        with pytest.raises(OSError):
            with ThreadingHTTPServer(active.server_address, studio._ActivityHandler):
                pass


def test_live_pane_runs_current_svg_states_and_denies_studio_post(tmp_path):
    import http.client
    import re
    from threading import Thread
    from http.server import ThreadingHTTPServer
    from factoryline.live_activity import (
        BRICKS,
        LiveOperation,
        activity_identity,
        live_directory,
    )
    from factoryline.studio import _ActivityHandler
    from factoryline.savings import record_savings_pair

    directory = live_directory(tmp_path, create=True)
    operation = LiveOperation(directory, "forge", "challenge", "claude")
    evidence = tmp_path / "comparison.txt"
    evidence.write_text("fixture", encoding="utf-8")
    record_savings_pair(
        tmp_path,
        "measured",
        {"elapsed_ms": 20, "tokens": 1800},
        {"elapsed_ms": 10, "tokens": 600},
        equivalent_outcome=True,
        evidence=evidence,
    )
    handler = type(
        "TestActivity",
        (_ActivityHandler,),
        {"studio_root": tmp_path, "studio_token": "local-proof"},
    )
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        connection = http.client.HTTPConnection(
            "127.0.0.1", server.server_port, timeout=2
        )
        try:
            connection.request("GET", "/activity")
            body = connection.getresponse().read().decode()
            assert set(re.findall(r'data-brick="([a-z]+)"', body)) == {
                *BRICKS,
                "redteam",
            }
            assert body.count('<svg class="glyph"') == len(BRICKS) + 1
            assert "prefers-reduced-motion" in body
            assert 'id="resolved-count"' in body
            assert 'id="session-used"' in body and 'id="tokens-saved"' in body
            assert "First Proof outcomes" in body
            for endpoint in ("/api/live/reporting", "/api/live/reporting/summary"):
                connection.request("GET", endpoint)
                response = connection.getresponse()
                assert response.status == 403
                response.read()
                connection.request(
                    "GET",
                    endpoint,
                    headers={
                        "X-Factory-Studio-Token": "local-proof",
                        "Sec-Fetch-Site": "cross-site",
                    },
                )
                response = connection.getresponse()
                assert response.status == 403
                response.read()
                connection.request(
                    "GET", endpoint, headers={"X-Factory-Studio-Token": "local-proof"}
                )
                response = connection.getresponse()
                assert response.status == 200 and json.loads(response.read()) == {
                    "state": "unwired"
                }
            connection.request("GET", "/api/live/health")
            health = connection.getresponse()
            assert health.status == 200
            assert json.loads(health.read()) == activity_identity(tmp_path)
            from unittest.mock import patch

            with patch("factoryline.studio._viewer_outdated", return_value=True):
                connection.request("GET", "/api/live/health")
                stale = connection.getresponse()
                assert stale.status == 409
                assert json.loads(stale.read())["code"] == "VIEWER_OUTDATED"
                connection.request("GET", "/activity?view=guided")
                page = connection.getresponse().read()
                assert b"out of date" in page and b"local-proof" not in page
                connection.request(
                    "GET",
                    "/api/live",
                    headers={"X-Factory-Studio-Token": "local-proof"},
                )
                pinned = connection.getresponse()
                assert pinned.status == 200
                pinned.read()
            connection.request("GET", "/api/live")
            response = connection.getresponse()
            assert response.status == 403
            response.read()
            connection.request(
                "GET", "/api/live", headers={"X-Factory-Studio-Token": "local-proof"}
            )
            response = connection.getresponse()
            assert response.status == 200
            payload = json.loads(response.read())
            assert payload["operations"][0]["status"] == "running"
            tag = response.getheader("ETag")
            assert tag and response.getheader("Cache-Control") == "no-store"
            headers = {"If-None-Match": tag}
            connection.request("GET", "/api/live", headers=headers)
            response = connection.getresponse()
            assert response.status == 403 and response.getheader("ETag") is None
            response.read()
            headers["X-Factory-Studio-Token"] = "local-proof"
            operation.record(status="finished", exit_code=2)
            connection.request("GET", "/api/live", headers=headers)
            response = connection.getresponse()
            assert response.status == 200 and response.getheader("ETag") != tag
            assert json.loads(response.read())["operations"][0]["exit_code"] == 2
            headers["If-None-Match"] = response.getheader("ETag")
            connection.request("GET", "/api/live", headers=headers)
            response = connection.getresponse()
            assert response.status == 304 and response.read() == b""
            assert payload["proof_outcomes"]["attempted"] == 0
            assert payload["token_savings"] == {
                "pairs": 1,
                "recorded_pairs": 1,
                "without_factory_tokens": "1800",
                "with_factory_tokens": "600",
                "saved_tokens": "1200",
            }
            connection.request("POST", "/api/activity/stop")
            response = connection.getresponse()
            assert response.status == 405
            response.read()
            connection.request("GET", "/activity", headers={"Host": "unrelated.test"})
            response = connection.getresponse()
            assert response.status == 403
            response.read()
        finally:
            connection.close()
            server.shutdown()
            thread.join(timeout=2)


def test_live_wrapper_preserves_command_when_telemetry_cannot_start(
    tmp_path, monkeypatch, capsys
):
    from factoryline import cli_studio

    (tmp_path / ".factory").write_text("unavailable")
    calls = []

    def invoke(root, directory, command, host):
        calls.append((root, directory, command, host))
        return 7

    monkeypatch.setattr(cli_studio, "_run_live_operation", invoke)
    assert (
        cli_studio.run_live(["--root", str(tmp_path), "--", "factory", "--version"])
        == 7
    )
    assert calls == [(tmp_path.resolve(), None, ["factory", "--version"], "terminal")]
    assert "telemetry unavailable" in capsys.readouterr().err


def test_live_cold_attach_waits_for_one_viewer(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from factoryline import cli_studio as ui

    elapsed = 0.0
    launches = []
    url = "http://127.0.0.1:50001/activity"

    def advance(delay):
        nonlocal elapsed
        elapsed += delay

    clock = SimpleNamespace(monotonic=lambda: elapsed, sleep=advance)
    monkeypatch.setattr(ui, "time", clock)
    monkeypatch.setattr(ui, "_activity_url", lambda *_: url if elapsed > 5 else None)

    def spawn(args):
        launches.append(args)
        return SimpleNamespace(poll=lambda: None)

    monkeypatch.setattr(ui, "_spawn_live", spawn)
    assert ui._reuse_or_start(tmp_path, tmp_path) == url
    assert len(launches) == 1 and elapsed < 6
    assert not (tmp_path / "viewer.lock").exists()


def test_live_failed_child_stops_waiting_and_preserves_command(
    tmp_path, monkeypatch, capsys
):
    from types import SimpleNamespace
    from factoryline import cli_studio as ui

    calls = []
    monkeypatch.setattr(ui, "_spawn_live", lambda args: SimpleNamespace(poll=lambda: 1))
    monkeypatch.setattr(ui, "_activity_url", lambda *_: None)
    monkeypatch.setattr(time, "sleep", lambda n: pytest.fail("slept after viewer exit"))
    monkeypatch.setattr(
        ui, "_run_live_operation", lambda *args: calls.append(args) or 7
    )
    command = ["--root", str(tmp_path), "--host", "terminal"]
    assert ui.run_live([*command, "--attach"]) == 2
    assert "factory doctor --strict" in capsys.readouterr().err
    assert ui.run_live([*command, "--", "factory", "check"]) == 7
    assert len(calls) == 1 and calls[0][2] == ["factory", "check"]
    assert calls[0][1].is_dir() and not (calls[0][1] / "viewer.lock").exists()


def test_live_preflight_reports_dependency_without_leaking_exception(
    tmp_path, monkeypatch, capsys
):
    import builtins
    from factoryline import cli_studio as ui

    original = builtins.__import__

    def missing(name, *args, **kwargs):
        if name == "studio":
            raise ModuleNotFoundError("private/workspace", name="yaml")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing)
    report = ui.live_readiness()
    assert not report["ok"] and report["state"] == "IMPORT_FAILED"
    assert "PyYAML" in report["reason"] and "private" not in str(report)
    assert "pip" in report["remediation"]
    assert ui.run_live(["--root", str(tmp_path)]) == 2
    message = capsys.readouterr().err
    assert "PyYAML" in message and "private" not in message


def test_live_startup_keeps_session_analysis_lazy():
    import subprocess
    import sys

    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            "import sys;sys.path.insert(0,sys.argv[1]);"
            "from factoryline.cli_studio import _live_options;"
            "assert _live_options(['--attach'])[0].attach;"
            "assert 'factoryline.agent_contract' not in sys.modules;"
            "assert 'factoryline.audit_taxonomy' not in sys.modules",
            str(Path(__file__).parents[1]),
        ],
        capture_output=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr


def test_live_command_accepts_contract_module_ids_as_brick_executables(tmp_path):
    from factoryline.cli_studio import _live_options
    from factoryline.live_activity import live_input_file

    _, command = _live_options(["--", "forgeline", "qa", "--strict"])
    (tmp_path / "spec.md").write_text("# spec\n", encoding="utf-8")

    assert command == ["forge", "qa", "--strict"]
    assert live_input_file(tmp_path, "forgeline", ["strict", "spec.md"]) == "spec.md"
    with pytest.raises(SystemExit):
        _live_options(["--", "red-team", "scan"])


def test_live_build_identity_covers_assets_and_is_stable_per_process(
    tmp_path, monkeypatch
):
    import shutil
    from factoryline import live_activity as live

    fingerprint = live.viewer_fingerprint
    root = Path(live.__file__).parent
    for name in live._VIEWER_INPUTS:
        shutil.copyfile(root / name, tmp_path / name)
    original = fingerprint()
    monkeypatch.setattr(live, "__file__", str(tmp_path / "live_activity.py"))
    try:
        for name in live._VIEWER_INPUTS:
            live._viewer_bundle.cache_clear()
            assert fingerprint() == original
            asset = tmp_path / name
            before = (
                live.viewer_template(name, "first") if name.endswith(".html") else None
            )
            from factoryline.studio import _viewer_outdated

            assert not _viewer_outdated()
            asset.write_bytes(asset.read_bytes() + b" ")
            assert _viewer_outdated()
            assert fingerprint() == original
            if before:
                assert live.viewer_template(name, "first") == before
                assert live.viewer_template(name, "second") != before
            live._viewer_bundle.cache_clear()
            assert fingerprint() != original
            shutil.copyfile(root / name, asset)
    finally:
        live._viewer_bundle.cache_clear()


def test_live_attach_uses_verified_marker_when_build_registry_is_stale(tmp_path):
    from http.server import ThreadingHTTPServer
    from factoryline import cli_studio, live_activity as live, studio

    directory = live.live_directory(tmp_path, create=True)
    handler = type("Viewer", (studio._ActivityHandler,), {"studio_root": tmp_path})
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            live.publish_viewer(directory, server.server_port)
            live.write_live_record(
                directory / "viewer-builds.json", {live.viewer_fingerprint(): 0}
            )
            assert (
                cli_studio._activity_url(tmp_path, directory)
                == f"http://127.0.0.1:{server.server_port}/activity"
            )
            assert cli_studio._activity_url(tmp_path / "other", directory) is None
        finally:
            server.shutdown()
            thread.join()


def test_live_recovers_after_denied_frames_and_token_rotation(tmp_path, monkeypatch):
    """Require a new authenticated frame after a dropped stream and a restart."""
    from http.server import ThreadingHTTPServer
    from factoryline import live_activity as live, studio

    api = pytest.importorskip("playwright.sync_api")
    denied = threading.Event()
    unsupported = threading.Event()
    unsupported.set()

    # Drop the accepted stream only after the browser observes the first
    # frame. A timed close races the assertion on busy runners.
    def wait_for_drop(generation, timeout):
        if denied.wait(timeout):
            raise ConnectionResetError("test stream dropped")
        return generation

    monkeypatch.setattr(live, "wait_for_live_change", wait_for_drop)

    class Viewer(studio._ActivityHandler):
        studio_root = tmp_path
        studio_token = "first-local-test-session"

        def do_GET(self):
            if unsupported.is_set() and self.path == "/api/live/stream":
                self._error(404, "NO_STREAM", "Polling only")
                return
            if denied.is_set() and self.path in ("/api/live", "/api/live/stream"):
                self._error(403, "TOKEN_REQUIRED", "Denied")
                return
            super().do_GET()

    with (
        ThreadingHTTPServer(("127.0.0.1", 0), Viewer) as server,
        api.sync_playwright() as pw,
    ):
        if not Path(pw.chromium.executable_path).is_file():
            pytest.skip("Live reconnect requires Chromium")
        server.last_view = time.monotonic()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with pw.chromium.launch(
                executable_path=pw.chromium.executable_path
            ) as browser:
                page = browser.new_page()
                errors = []
                page.on("pageerror", lambda exc: errors.append(str(exc)))
                page.add_init_script("""
                  AbortSignal.timeout = undefined;
                  const schedule = window.setTimeout.bind(window);
                  const cancel = window.clearTimeout.bind(window);
                  let pending = null;
                  window.setTimeout = (fn, ms, ...args) => {
                    if (ms < 30000 || ms >= 30250) return schedule(fn, ms, ...args);
                    pending = {fn, ms};
                    return pending;
                  };
                  window.clearTimeout = handle => {
                    if (pending && handle === pending) pending = null;
                    else cancel(handle);
                  };
                  window.advanceRetry = ms => {
                    if (!pending || (pending.ms -= ms) > 0) return false;
                    const {fn} = pending;
                    pending = null;
                    fn();
                    return true;
                  };
                """)
                streams = []
                page.on(
                    "request",
                    lambda r: streams.append(r.url)
                    if r.url.endswith("/api/live/stream")
                    else None,
                )
                page.goto(f"http://127.0.0.1:{server.server_port}/activity")
                page.wait_for_function(
                    "() => streamDisabled && streamReconnectTimer && idleTag",
                    timeout=10000,
                )
                # A delayed pageshow or a focus bounce must not cancel a 404 cooldown.
                assert page.evaluate("""() => {
                    const retry = streamReconnectTimer;
                    for (const name of ['pageshow', 'focus', 'online']) {
                        window.dispatchEvent(new Event(name));
                    }
                    return streamDisabled && streamReconnectTimer === retry;
                }""")
                assert not page.evaluate("advanceRetry(29999)")
                assert len(streams) == 1
                unsupported.clear()
                assert page.evaluate("advanceRetry(251)")
                page.wait_for_function("() => streamActive", timeout=10000)
                assert len(streams) == 2
                denied.set()
                api.expect(page.locator("#connection")).to_have_text(
                    "Disconnected", timeout=9000
                )
                # Isolate the next request from the automatic retries.
                page.evaluate("() => {paused=true; stopStream(); clearTimeout(timer)}")
                page.wait_for_function("() => !tokenRefreshPromise && !inFlight")
                assert not page.evaluate("""async () => {
                    const native = window.fetch;
                    let release;
                    window.fetch = () => new Promise(done => {release = done});
                    try {
                        paused=false;
                        const renewal = refreshSessionToken();
                        stopStream();
                        release(new Response('const viewerBinding = "' + viewerBinding +
                            '"; let token = "stale-session-must-never-win";'));
                        return await renewal;
                    } finally { paused=true; window.fetch = native; }
                }""")
                # Each reply must come from the actual replacement viewer.
                real_identity = studio.activity_identity
                resume = "/activity/resume/" + page.evaluate("viewerScope")
                other = tmp_path / "other"
                other.mkdir()
                for kind in ("workspace", "access", "editor"):
                    Viewer.studio_root = other if kind == "workspace" else tmp_path
                    Viewer.studio_token = "other-local-test-" + kind
                    with monkeypatch.context() as scoped:
                        if kind == "access":
                            scoped.setattr(Viewer, "assistant", object(), raising=False)
                        if kind == "editor":
                            scoped.setattr(
                                server, "workflow_scope", "other-editor", raising=False
                            )
                        with page.expect_response(
                            lambda r: r.url.endswith("/activity")
                        ) as reply:
                            assert not page.evaluate("""async () => {
                                paused=false;
                                try { return await refreshSessionToken(); }
                                finally { paused=true; }
                            }""")
                        assert Viewer.studio_token in reply.value.text()
                        assert page.evaluate("token === 'first-local-test-session'")
                        assert page.evaluate("viewerScope") not in reply.value.text()
                        # Another viewer can take the port after the first response.
                        rejected = page.request.get(
                            page.url.split("/activity")[0] + resume
                        )
                        assert rejected.status == 409
                        assert Viewer.studio_token not in rejected.text()
                Viewer.studio_root = tmp_path
                Viewer.studio_token = "second-local-test-session"
                denied.clear()
                page.evaluate("() => {paused=false; kickReconnect()}")
                page.wait_for_function(
                    "() => streamActive && failures === 0 && reconnect.hidden",
                    timeout=12000,
                )
                api.expect(page.locator("#connection")).to_have_text("Idle")
                Viewer.studio_token = "third-local-test-session"
                monkeypatch.setattr(
                    studio,
                    "activity_identity",
                    lambda root: dict(real_identity(root), viewer_sha256="a" * 64),
                )
                with page.expect_navigation(
                    wait_until="domcontentloaded", timeout=12000
                ) as navigation:
                    page.evaluate("() => { stopStream(); kickReconnect(); }")
                assert navigation.value.url.endswith(resume)
                page.wait_for_function(
                    "() => streamActive && token === 'third-local-test-session'"
                )
                assert not errors
        finally:
            server.shutdown()
            thread.join()


def test_live_attach_rechecks_health_after_older_launcher_replaces_marker(
    tmp_path, monkeypatch
):
    from http.server import ThreadingHTTPServer
    from threading import Thread
    from factoryline import cli_studio, live_activity as live, studio

    directory = live.live_directory(tmp_path, create=True)
    handler = type("TestViewer", (studio._ActivityHandler,), {"studio_root": tmp_path})
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_port
            live.publish_viewer(directory, port)
            old = "a" * 64
            live.write_live_record(directory / "viewer.json", {"port": 0})
            url = f"http://127.0.0.1:{port}/activity"
            assert cli_studio._activity_url(tmp_path, directory) == url
            assert cli_studio._activity_url(tmp_path / "other", directory) is None
            send = handler._json
            monkeypatch.setattr(
                handler,
                "_json",
                lambda self, status, data: send(
                    self, status, dict(data, viewer_sha256=old)
                ),
            )
            assert cli_studio._activity_url(tmp_path, directory) is None
        finally:
            server.shutdown()
            thread.join()


def test_live_viewer_stays_out_of_git_add(tmp_path, monkeypatch):
    import subprocess
    from factoryline import live_activity as live

    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)

    def git(*args):
        return subprocess.check_output(
            ["git", "-c", "core.excludesFile=.git/info/exclude", *args], cwd=tmp_path
        )

    git("init", "-q")
    for app in ("", "editor"):
        with live.app_scope(app):
            directory = live.live_directory(tmp_path, create=True)
            live.publish_viewer(directory, 3210)
            for name in (
                "panel.json",
                "fleet-counts.json",
                "viewer.lock",
                "recheck.lock",
                "popup-3210.once",
            ):
                (directory / name).write_bytes(b"{}")
            (directory / "review.json").write_bytes(b"{}")
            assert live.live_record(directory / "viewer.json")["port"] == 3210
    git("add", "-A")
    staged = git("ls-files").decode().splitlines()
    assert len(staged) == 2 and all(p.endswith("/review.json") for p in staged)


def test_live_install_local_ignore_publishes_one_complete_file(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from factoryline.repo_coordination import install_local_ignore

    marker = tmp_path / ".gitignore"
    policies = [b"/a\n" * 4096, b"/b\n" * 4096]
    start = Barrier(2, timeout=10)

    def publish(contents):
        start.wait()
        install_local_ignore(marker, contents)
        return marker.read_bytes()

    with ThreadPoolExecutor(max_workers=2) as pool:
        left, right = pool.map(publish, policies)
    assert left == right == marker.read_bytes() and left in policies
    assert list(tmp_path.iterdir()) == [marker]


def test_live_viewer_preserves_local_ignore_policy(tmp_path):
    from factoryline import live_activity as live

    (tmp_path / ".git").mkdir()
    directory = live.live_directory(tmp_path, create=True)
    marker = directory / ".gitignore"
    marker.write_bytes(b"/local-only\n")
    live.live_directory(tmp_path, create=True)
    assert marker.read_bytes() == b"/local-only\n"
    marker.unlink()
    live.live_directory(tmp_path)
    assert not marker.exists()


@pytest.mark.parametrize("background", [True, False])
def test_background_viewer_retires_changed_build_while_active(
    tmp_path, monkeypatch, background
):
    from factoryline import live_activity as live, studio

    now = 0
    checks = []

    def request(server):
        nonlocal now
        now += 0.5
        assert now <= 1
        server.last_view = now

    def outdated():
        checks.append(now)
        return True

    monkeypatch.setattr(studio, "monotonic", lambda: now)
    monkeypatch.setattr(studio._LiveServer, "handle_request", request)
    monkeypatch.setattr(studio, "_viewer_outdated", outdated)
    monkeypatch.setattr(
        studio._LiveServer, "serve_forever", lambda _: pytest.fail("unwatched server")
    )
    studio.serve_activity(
        tmp_path, live.live_directory(tmp_path, create=True), 0, background=background
    )
    assert checks == [1]


def test_active_viewer_waits_for_scoped_successor(tmp_path, monkeypatch):
    from factoryline import live_activity as live, studio

    directory = live.live_directory(tmp_path, create=True)
    old = live.viewer_fingerprint()
    new = "b" * 64
    now = 0.0
    monkeypatch.setattr(studio, "monotonic", lambda: now)
    monkeypatch.setattr(studio, "_disk_build", lambda: new)
    monkeypatch.setattr(studio, "sleep", lambda _: None)

    def request(server):
        nonlocal now
        now += 1
        assert now <= 4
        server.last_page = server.last_view = now
        if now == 1:
            # A stale handoff must not end the pinned session.
            marker = live.live_record(directory / "viewer.json")
            live.write_live_record(
                directory / "viewer-handoff.json",
                dict(marker, successor=new, requested=now - 3),
            )
        elif now == 2:
            # A successor for another build cannot claim the port.
            marker = live.live_record(directory / "viewer.json")
            live.write_live_record(
                directory / "viewer-handoff.json",
                dict(marker, successor="c" * 64, requested=now),
            )
        elif now == 4:
            with monkeypatch.context() as successor:
                successor.setattr(live, "viewer_fingerprint", lambda: new)
                ports = studio._viewer_ports(tmp_path, directory)
                assert next(ports) == next(ports) == server.server_port

    monkeypatch.setattr(studio._LiveServer, "handle_request", request)
    studio.serve_activity(tmp_path, directory, 0, background=True)
    assert now == 4
    assert live.viewer_fingerprint() == old


@pytest.mark.parametrize(
    "path, lifetime",
    [("/api/live/health", 600), ("/activity", 43200), ("/", 43200)],
)
def test_background_viewer_outlives_a_hidden_page(
    tmp_path, monkeypatch, path, lifetime
):
    """A hidden tab stops polling, so an opened page must not lose its server."""
    from factoryline import live_activity as live, studio

    now = 0
    waits = []
    handle = studio._LiveServer.handle_request

    def request(server):
        nonlocal now
        if waits:
            now += 300
            waits.append(now)
            return
        waits.append(now)
        client = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
        try:
            client.request("GET", path)
            handle(server)
            response = client.getresponse()
            assert response.status == 200
            response.read()
        finally:
            client.close()

    monkeypatch.setattr(studio, "monotonic", lambda: now)
    monkeypatch.setattr(studio._LiveServer, "handle_request", request)
    monkeypatch.setattr(studio, "_viewer_outdated", lambda: False)
    studio.serve_activity(
        tmp_path, live.live_directory(tmp_path, create=True), 0, background=True
    )
    assert waits[-1] == lifetime


def test_live_restart_preserves_the_url_and_rotates_the_token(tmp_path, monkeypatch):
    from factoryline import live_activity as live, studio

    directory = live.live_directory(tmp_path, create=True)
    starts = []

    def once(server, directory, background):
        assert background
        starts.append((server.server_port, server.RequestHandlerClass.studio_token))
        live.publish_viewer(directory, server.server_port)

    monkeypatch.setattr(studio, "_watch_activity", once)
    for _ in range(2):
        studio.serve_activity(tmp_path, directory, 0, background=True)
    port, token = starts[0]
    assert starts[1][0] == port
    assert starts[1][1] != token
    with studio._LiveServer(("127.0.0.1", port), studio._ActivityHandler) as holder:
        studio.serve_activity(tmp_path, directory, 0, background=True)
        assert starts[-1][0] != port == holder.server_port
        with pytest.raises(OSError):
            studio.serve_activity(tmp_path, directory, port, background=True)


def _serve_live_ports(studio, live, monkeypatch):
    ports = []

    def once(server, directory, background):
        assert background
        ports.append(server.server_port)
        live.publish_viewer(directory, server.server_port)

    monkeypatch.setattr(studio, "_watch_activity", once)
    return ports


@pytest.mark.parametrize("busy", [False, True])
def test_live_viewer_keeps_its_workspace_port_across_build_restarts(
    tmp_path, monkeypatch, busy
):
    from contextlib import nullcontext
    from types import SimpleNamespace
    import errno

    from factoryline import live_activity as live, studio

    directory = live.live_directory(tmp_path, create=True)
    ports = _serve_live_ports(studio, live, monkeypatch)
    expected = _workspace_port(tmp_path)
    base, span = studio._WORKSPACE_PORT_BASE, studio._WORKSPACE_PORT_SPAN
    selected = base + (expected - base + int(busy)) % span
    attempts = []

    def bind(address, handler):
        host, port = address
        assert host == studio.LOOPBACK_HOST
        attempts.append(port)
        if busy and port == expected:
            raise OSError(errno.EADDRINUSE, "busy workspace port")
        return nullcontext(SimpleNamespace(server_port=port))

    monkeypatch.setattr(studio, "_LiveServer", bind)
    for _ in range(2):
        # A new build leaves no reusable marker. The open tab must still work.
        for name in ("viewer.json", "viewer-builds.json"):
            (directory / name).unlink(missing_ok=True)
        studio.serve_activity(tmp_path, directory, 0, background=True)
    assert attempts == ([expected, selected] if busy else [expected]) * 2
    assert ports == [selected, selected]


def test_live_retiring_build_retries_registered_port_only(tmp_path, monkeypatch):
    from factoryline import live_activity as live, studio

    directory = live.live_directory(tmp_path, create=True)
    live.publish_viewer(directory, 64453)
    waits = []
    monkeypatch.setattr(studio, "sleep", waits.append)
    monkeypatch.setattr(live, "viewer_fingerprint", lambda: "b" * 64)
    ports = studio._viewer_ports(tmp_path, directory)
    assert next(ports) == 64453 and not waits
    assert next(ports) == 64453 and waits == [1.15]
    assert next(ports) == _workspace_port(tmp_path)
    assert studio._viewer_port_hint(tmp_path / "other", directory) == 0


def test_live_workspace_ports_differ_by_root_and_stay_in_range(tmp_path):
    from factoryline import studio

    ports = [_workspace_port(tmp_path / f"workspace-{n}") for n in range(10)]
    low = studio._WORKSPACE_PORT_BASE
    assert all(low <= port < low + studio._WORKSPACE_PORT_SPAN for port in ports)
    assert len(set(ports)) >= 9


def _workspace_with_free_ports(studio, tmp_path):
    """Find a workspace whose own port and the next one are both unused here."""
    base, span = studio._WORKSPACE_PORT_BASE, studio._WORKSPACE_PORT_SPAN
    for index in range(20):
        workspace = tmp_path / str(index)
        workspace.mkdir()
        expected = _workspace_port(workspace)
        following = base + (expected - base + 1) % span
        try:
            for port in (expected, following):
                studio._LiveServer(
                    ("127.0.0.1", port), studio._ActivityHandler
                ).server_close()
        except OSError:
            continue
        return workspace, expected, following
    pytest.fail("20 workspaces in a row had a busy port")


def test_live_viewer_moves_past_a_busy_workspace_port(tmp_path, monkeypatch):
    from factoryline import live_activity as live, studio

    workspace, expected, following = _workspace_with_free_ports(studio, tmp_path)
    directory = live.live_directory(workspace, create=True)
    ports = _serve_live_ports(studio, live, monkeypatch)
    # Another workspace's viewer or an unrelated process holds the port.
    with studio._LiveServer(("127.0.0.1", expected), studio._ActivityHandler):
        studio.serve_activity(workspace, directory, 0, background=True)
    assert ports == [following]


def test_live_explicit_port_overrides_the_workspace_port(tmp_path, monkeypatch):
    from factoryline import live_activity as live, studio

    directory = live.live_directory(tmp_path, create=True)
    ports = _serve_live_ports(studio, live, monkeypatch)
    with studio._LiveServer(("127.0.0.1", 0), studio._ActivityHandler) as probe:
        chosen = probe.server_port
    assert chosen != _workspace_port(tmp_path)
    studio.serve_activity(tmp_path, directory, chosen, background=True)
    assert ports == [chosen]


def test_live_restart_rejects_other_workspaces_builds_and_invalid_ports(tmp_path):
    from factoryline import live_activity as live, studio

    directory = live.live_directory(tmp_path, create=True)
    live.publish_viewer(directory, 64453)
    assert studio._viewer_port_hint(tmp_path, directory) == 64453
    assert studio._viewer_port_hint(tmp_path / "other", directory) == 0
    marker = directory / "viewer.json"
    record = live.live_record(marker)
    for invalid in (80, 65536, "64453", True):
        live.write_live_record(marker, dict(record, port=invalid))
        assert studio._viewer_port_hint(tmp_path, directory) == 0
    live.write_live_record(marker, dict(record, viewer_sha256="0" * 64))
    assert studio._viewer_port_hint(tmp_path, directory) == 0


def test_live_pulse_reports_when_a_page_last_connected(tmp_path):
    import http.client
    from http.server import ThreadingHTTPServer

    from factoryline.studio import _ActivityHandler

    handler = type(
        "PulseActivity",
        (_ActivityHandler,),
        {"studio_root": tmp_path, "studio_token": "page-secret"},
    )

    def get(path, **headers):
        connection = http.client.HTTPConnection(*server.server_address, timeout=5)
        connection.request("GET", path, headers=headers)
        body = connection.getresponse().read()
        connection.close()
        return json.loads(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            assert get("/api/live/pulse")["page_seconds"] is None
            get("/api/live", **{"X-Factory-Studio-Token": "wrong"})
            assert get("/api/live/pulse")["page_seconds"] is None
            get("/api/live", **{"X-Factory-Studio-Token": "page-secret"})
            assert 0 <= get("/api/live/pulse")["page_seconds"] < 60
            server.last_page -= 600  # polling the pulse is not a page view
            assert get("/api/live/pulse")["page_seconds"] >= 600
            assert "page_seconds" not in get("/api/live/health")
        finally:
            server.shutdown()


def test_serve_activity_publishes_a_bounded_live_record(tmp_path, monkeypatch, capsys):
    from factoryline import live_activity as live, studio
    from factoryline.live_activity import live_directory, live_record, write_live_record

    state = live_directory(tmp_path, create=True)
    # Model an idle wait independently of how often the server reads its clock.
    now = 0

    def idle(server):
        nonlocal now
        assert server.last_view == now == 0
        now = 601

    monkeypatch.setattr(studio, "monotonic", lambda: now)
    monkeypatch.setattr(studio._LiveServer, "handle_request", idle)
    monkeypatch.setattr(studio, "_viewer_outdated", lambda: False)
    studio.serve_activity(tmp_path, state, 0, background=True)
    viewer = state / "viewer.json"
    record = live_record(viewer)
    assert 0 < record["port"] <= 65535
    assert record["viewer_sha256"] == live.viewer_fingerprint()
    for index in range(12):
        monkeypatch.setattr(live, "viewer_fingerprint", lambda i=index: f"{i:064x}")
        live.publish_viewer(state, 3000 + index)
    assert live_record(state / "viewer-builds.json") == {
        f"{i:064x}": 3000 + i for i in range(8, 12)
    }
    assert (
        capsys.readouterr().out.strip() == f"http://127.0.0.1:{record['port']}/activity"
    )
    write_live_record(viewer, {"port": 12345})
    assert live_record(viewer) == {"port": 12345}
    viewer.write_bytes(b" " * 65_537)
    assert live_record(viewer) == {}


def test_hsf_decision_rows_follow_the_compiler_workflow_trace_name():
    from factoryline.cli_studio import _decision_rows

    source = b"""workflow_spec: polyglot_first_proof_decisions
steps:
- id: decide
  type: branch
  rules:
  - if: current
    then: {status: CAUGHT}
"""
    assert _decision_rows("polyglot_first_proof_decisions", source) == [
        "polyglot_first_proof_decisions.yaml#decide.rules[0]"
    ]


def test_studio_dashboard_surfaces_prestige_and_appforge_depth(tmp_path):
    from factoryline.studio import _studio_html, studio_dashboard

    empty_dash = studio_dashboard(tmp_path)
    assert empty_dash["prestige"]["present"] is False
    assert empty_dash["appforge"]["present"] is False
    assert empty_dash["appforge"]["dossier_total"] >= 8

    # Populate a prestige workflow receipt + appforge directory
    prestige_dir = tmp_path / ".factory" / "prestige"
    prestige_dir.mkdir(parents=True)
    (prestige_dir / "landing-deadbeef.json").write_text(
        json.dumps(
            {
                "schema": "factory.prestige-workflow.v1",
                "passed": True,
                "scorecard": {
                    "overall_score": 92,
                    "grade": "A",
                    "token_pass_rate": 100,
                    "source_mutants_killed": 7,
                    "source_mutants_total": 7,
                    "token_mutants_killed": 5,
                    "token_mutants_total": 5,
                    "top_fixes": [],
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / ".factory" / "appforge").mkdir(parents=True)
    populated = studio_dashboard(tmp_path)
    assert populated["prestige"]["present"] is True
    assert populated["prestige"]["overall_score"] == 92
    assert populated["prestige"]["grade"] == "A"
    assert populated["appforge"]["present"] is True

    page = _studio_html("token")
    assert "Prestige design quality" in page
    assert "AppForge iOS delivery readiness" in page
    assert "renderBrickDepth(payload.prestige,payload.appforge)" in page


def test_live_viewer_can_be_embedded_by_ide_panes_but_studio_cannot(tmp_path):
    import http.client
    from threading import Thread
    from http.server import ThreadingHTTPServer
    from factoryline.live_activity import HOSTS
    from factoryline.studio import ACTIVITY_FRAME_ANCESTORS, _ActivityHandler

    assert {"jetbrains", "muse", "opencode", "vscode"} <= set(HOSTS)
    assert "*" not in ACTIVITY_FRAME_ANCESTORS.split()
    assert "https:" not in ACTIVITY_FRAME_ANCESTORS
    handler = type(
        "EmbedActivity",
        (_ActivityHandler,),
        {"studio_root": tmp_path, "studio_token": "local-proof"},
    )
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        connection = http.client.HTTPConnection(
            "127.0.0.1", server.server_port, timeout=2
        )
        try:
            connection.request("GET", "/activity?theme=light")
            response = connection.getresponse()
            assert response.status == 200
            body = response.read().decode()
            policy = response.getheader("Content-Security-Policy")
            assert f"frame-ancestors {ACTIVITY_FRAME_ANCESTORS}" in policy
            assert "vscode-webview:" in policy
            assert response.getheader("X-Frame-Options") is None
            assert 'id="reconnect"' in body
            assert 'id="copy-fallback"' in body
            assert 'aria-live="polite"' in body
            assert ':root[data-theme="light"]' in body
            assert "@media (max-width: 520px)" in body
            assert 'data-empty="true"' in body
            assert 'opencode: "OpenCode"' in body
            assert "Review latest proof" in body
            connection.request("GET", "/api/live/studio")
            response = connection.getresponse()
            assert response.status == 403
            response.read()
            connection.request(
                "GET",
                "/api/live/studio",
                headers={"X-Factory-Studio-Token": "local-proof"},
            )
            response = connection.getresponse()
            assert response.status == 200 and json.loads(response.read()) == {
                "status": "NO_RECEIPT"
            }
            connection.request("POST", "/api/activity/stop")
            response = connection.getresponse()
            assert response.status == 405
            response.read()
        finally:
            connection.close()
            server.shutdown()
            thread.join(timeout=2)

    server, token = create_server(tmp_path)
    thread = Thread(target=server.serve_forever)
    thread.start()
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
    try:
        connection.request("GET", "/")
        response = connection.getresponse()
        response.read()
        assert "frame-ancestors 'none'" in response.getheader("Content-Security-Policy")
        assert response.getheader("X-Frame-Options") == "DENY"
    finally:
        connection.close()
        server.shutdown()
        thread.join(timeout=2)


def _appforge_gallery_workspace(tmp_path):
    import shutil
    import struct
    import zlib
    from factoryline import compat_sha
    from factoryline.appforge_design import compile_appforge_design

    brief = tmp_path / "brief.json"
    shutil.copy2(
        Path(__file__).resolve().parents[1]
        / "examples"
        / "revenueforge"
        / "appforge-design-brief.json",
        brief,
    )
    compile_appforge_design(tmp_path, brief, Path(".factory/appforge/design"))

    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(b"\x00\x10\x20\x30"))
        + chunk(b"IEND", b"")
    )
    image = tmp_path / ".factory" / "appforge" / "media" / "overview.png"
    image.parent.mkdir(parents=True)
    image.write_bytes(png)
    core = {
        "schema": "factory.appforge.store-media-receipt.v1",
        "ok": True,
        "media_sets": {
            "iphone-6.9": {
                "count": 1,
                "captures": [
                    {
                        "id": "overview-1",
                        "route": "/overview",
                        "journey": "overview",
                        "path": ".factory/appforge/media/overview.png",
                        "sha256": hashlib.sha256(png).hexdigest(),
                    }
                ],
            }
        },
    }
    core["receipt_sha256"] = compat_sha(core)
    (tmp_path / ".factory" / "appforge" / "media" / "store-media.json").write_text(
        json.dumps(core), encoding="utf-8"
    )
    return image, png


def test_appforge_gallery_projects_screens_catalogue_and_verified_media(tmp_path):
    from factoryline.appforge_design import (
        PRESTIGE_CATALOGUE,
        appforge_gallery_media,
        appforge_gallery_snapshot,
    )

    empty = appforge_gallery_snapshot(tmp_path)
    assert empty["available"] is False
    assert empty["next_action"].startswith("factory appforge design")

    image, png = _appforge_gallery_workspace(tmp_path)
    gallery = appforge_gallery_snapshot(tmp_path)
    assert gallery["schema"] == "factory.appforge.gallery.v1"
    assert gallery["available"] is True
    assert gallery["app"]["name"] == "Signal Ledger"
    assert [s["screen_id"] for s in gallery["screens"]] == [
        "overview",
        "decision",
        "confirmation",
    ]
    first, last = gallery["screens"][0], gallery["screens"][-1]
    assert first["captures"] == ["overview-1"]
    assert {c["id"]: c["status"] for c in first["checks"]} == {
        "halo-first-screen": "pass",
        "one-primary-action": "pass",
        "real-states": "review",
    }
    # Three screens end on the agency beat, so peak-end needs a person to review.
    assert {c["id"]: c["status"] for c in last["checks"]}["peak-end"] == "review"
    app_checks = {c["id"]: c["status"] for c in gallery["app_checks"]}
    assert app_checks["hidden-cancel"] == "guarded"
    assert app_checks["color-only-status"] == "guarded"
    assert app_checks["contrast"] == "declared"
    assert gallery["catalogue"] == list(PRESTIGE_CATALOGUE)
    assert all(value is False for value in gallery["authority"].values())

    assert appforge_gallery_media(tmp_path, "overview-1") == (png, "image/png")
    assert appforge_gallery_media(tmp_path, "missing") is None
    image.write_bytes(png + b"tampered")
    assert appforge_gallery_media(tmp_path, "overview-1") is None
    assert appforge_gallery_snapshot(tmp_path)["screens"][0]["captures"] == [
        "overview-1"
    ]


def test_appforge_gallery_routes_are_token_gated_and_embeddable(tmp_path):
    import http.client
    from threading import Thread
    from http.server import ThreadingHTTPServer
    from factoryline.studio import ACTIVITY_FRAME_ANCESTORS, _ActivityHandler

    _, png = _appforge_gallery_workspace(tmp_path)
    handler = type(
        "GalleryActivity",
        (_ActivityHandler,),
        {"studio_root": tmp_path, "studio_token": "local-proof"},
    )
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        connection = http.client.HTTPConnection(
            "127.0.0.1", server.server_port, timeout=2
        )
        auth = {"X-Factory-Studio-Token": "local-proof"}
        try:
            connection.request("GET", "/appforge?theme=light")
            response = connection.getresponse()
            body = response.read().decode()
            assert response.status == 200
            assert "Prestige pattern catalogue" in body
            assert '"local-proof"' in body
            policy = response.getheader("Content-Security-Policy")
            assert "img-src 'self' blob:" in policy
            assert f"frame-ancestors {ACTIVITY_FRAME_ANCESTORS}" in policy
            for path in ("/api/appforge/gallery", "/api/appforge/media/overview-1"):
                connection.request("GET", path)
                response = connection.getresponse()
                response.read()
                assert response.status == 403
            connection.request("GET", "/api/appforge/gallery", headers=auth)
            response = connection.getresponse()
            assert json.loads(response.read())["screens"][0]["screen_id"] == "overview"
            connection.request("GET", "/api/appforge/media/overview-1", headers=auth)
            response = connection.getresponse()
            assert response.getheader("Content-Type") == "image/png"
            assert response.read() == png
            for bad in ("../etc", "missing", "a%2Fb"):
                connection.request("GET", "/api/appforge/media/" + bad, headers=auth)
                response = connection.getresponse()
                response.read()
                assert response.status == 404
        finally:
            connection.close()
            server.shutdown()
            thread.join(timeout=2)


def test_t3_actions_open_the_appforge_gallery():
    actions = json.loads(
        (Path(__file__).resolve().parents[1] / "t3.json").read_text(encoding="utf-8")
    )["scripts"]
    assert all(a["command"].startswith("factory live --root . ") for a in actions)
    daily = [a["command"] for a in actions if a["name"].startswith("Daily check")]
    assert daily == [
        "factory live --root . -- factory check --root . --staged",
        "factory live --root . -- factory check --root . --since origin/main",
    ]
    gallery = next(a for a in actions if a["name"] == "Open AppForge designs")
    assert gallery["command"] == "factory live --root . --attach --page appforge"


def test_appforge_gallery_media_rejects_matching_hash_for_non_image(
    tmp_path, monkeypatch
):
    from factoryline import appforge_design
    from hashlib import sha256

    content = b"not an image"
    (tmp_path / "capture.png").write_bytes(content)
    capture = {
        "id": "item",
        "path": "capture.png",
        "sha256": sha256(content).hexdigest(),
    }
    receipt = {"media_sets": {"demo": {"captures": [capture]}}}
    monkeypatch.setattr(appforge_design, "_store_media_receipt", lambda root: receipt)
    assert appforge_design.appforge_gallery_media(tmp_path, "item") is None
    jpeg = b"\xff\xd8fixture"
    (tmp_path / "capture.png").write_bytes(jpeg)
    assert appforge_design.appforge_gallery_media(tmp_path, "item") is None
    capture["sha256"] = sha256(jpeg).hexdigest()
    assert appforge_design.appforge_gallery_media(tmp_path, "item") == (
        jpeg,
        "image/jpeg",
    )


def test_live_reporting_switch_limits_private_reads(tmp_path, monkeypatch):
    from factoryline import redteam_bridge as bridge
    from factoryline.live_activity import reporting_snapshot

    calls = []

    def reply(url, tool, params, key, timeout):
        assert url == bridge.DEFAULT_URL and key == "local-example"
        calls.append((tool, params))
        data = {
            "jobs": [
                {"job_id": "private-id", "status": "DONE"},
                {"status": "RUNNING"},
                {"status": "FAILED"},
            ]
        }
        if tool == "job_report":
            data = {
                "job_id": "private-id",
                "tier": "free-trial (1 full passes left)",
                "findings": [{"body": "private finding"}],
            }
        return {"data": data, "is_error": False}

    monkeypatch.setattr(bridge, "call_tool", reply)
    assert reporting_snapshot(tmp_path)["state"] == "unwired"
    config = tmp_path / ".factory/mcp.json"
    config.parent.mkdir()

    def wire(url):
        config.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "red-team": {
                            "url": url,
                            "headers": {"authorization": "Bearer local-example"},
                        }
                    }
                }
            ),
            encoding="utf8",
        )

    from factoryline.live_activity import _wired_reports

    wire("https://example.invalid")
    assert not _wired_reports(tmp_path, 1)
    assert reporting_snapshot(tmp_path)["state"] == "unavailable" and not calls
    wire(bridge.DEFAULT_URL)
    assert _wired_reports(tmp_path, 2) and not calls
    summary = reporting_snapshot(tmp_path)
    assert summary == {"state": "connected", "ready": 1, "active": 1, "failed": 1}
    assert calls == [("job_list", {})]
    assert reporting_snapshot(tmp_path, read=True) == dict(
        summary, summary={"tier": "free-trial", "items": 1}
    )
    assert calls[-1] == ("job_report", {"job_id": "private-id"})
    monkeypatch.setattr(
        bridge, "call_tool", lambda *_: {"data": {"jobs": [None]}, "is_error": False}
    )
    assert reporting_snapshot(tmp_path, read=True) == {"state": "unavailable"}


@pytest.mark.parametrize("winerror", [5, 32, 33])
def test_live_locked_history_keeps_active_record_and_retries(
    tmp_path, monkeypatch, winerror
):
    from factoryline import live_activity as live

    monkeypatch.setattr(live, "OPERATION_LIMIT", 1)
    previous = live.LiveOperation(tmp_path, "factory", "scan", "codex")
    previous.record(status="finished", exit_code=1)

    def locked(*args):
        error = PermissionError("record being read")
        error.winerror = winerror
        raise error

    with monkeypatch.context() as patch:
        patch.setattr(live, "_retire_operation", locked)
        active = live.LiveOperation(tmp_path, "factory", "doctor", "codex")
        active.record(status="finished", exit_code=0)
        assert live.live_record(active.path)["status"] == "finished"
        assert live.live_record(previous.path)["exit_code"] == 1
    live.LiveOperation._rotate_history(tmp_path)
    assert not previous.path.exists()
    (marker,) = tmp_path.glob("attention-*.json")
    assert live.live_record(marker)["exit_code"] == 1


def test_live_assembly_retries_sharing_conflicts_and_preserves_prior_state(
    tmp_path, monkeypatch
):
    from factoryline import live_activity as live

    activity = live.LiveActivity(tmp_path, "test", "change", 2)
    replace = live.os.replace
    attempts = []

    def busy(src, dst):
        attempts.append(dst)
        if len(attempts) <= 3:
            exc = PermissionError("locked by viewer")
            exc.winerror = 32
            raise exc
        replace(src, dst)

    monkeypatch.setattr(live.os, "replace", busy)
    monkeypatch.setattr(live.time, "sleep", lambda _: None)
    activity.start()
    assert len(attempts) == 4
    before = activity.path.read_bytes()

    def denied(*_):
        raise PermissionError("access refused")

    monkeypatch.setattr(live.os, "replace", denied)
    with pytest.raises(PermissionError):
        activity.start()
    assert activity.path.read_bytes() == before
    assert not list(activity.path.parent.glob("tmp*"))


def test_live_record_retries_only_short_windows_sharing_conflicts(
    tmp_path, monkeypatch
):
    from factoryline import live_activity as live

    path = tmp_path / "progress.json"
    real_replace = live.os.replace
    calls = []

    def locked(name, target):
        calls.append(name)
        if len(calls) < 3:
            error = PermissionError("sharing conflict")
            error.winerror = 32
            raise error
        real_replace(name, target)

    monkeypatch.setattr(live.os, "replace", locked)
    live.write_live_record(path, {"status": "finished"})
    assert len(calls) == 3 and live.live_record(path)["status"] == "finished"
    waits = []

    def slow_reader(name, target):
        if len(waits) < 4:
            error = PermissionError("destination in use")
            error.winerror = 5
            raise error
        real_replace(name, target)

    monkeypatch.setattr(live.time, "sleep", waits.append)
    monkeypatch.setattr(live.os, "replace", slow_reader)
    with pytest.raises(PermissionError):
        live.write_live_record(path, {"status": "running"})
    assert len(waits) == 2
    waits.clear()
    live.write_live_record(path, {"status": "interrupted"})
    assert len(waits) == 4 and sum(waits) <= 0.25
    assert live.live_record(path)["status"] == "interrupted"
    assert list(tmp_path.iterdir()) == [path]


def test_live_explain_help_recheck_binds_exact_output_and_host(tmp_path):
    from factoryline import compat_sha
    from factoryline.proof_delta_telemetry import (
        SCAN_LEGEND,
        build_explain_help_recheck,
        explain_help_legend_sha256,
        explain_help_target,
    )

    target = explain_help_target(tmp_path / "child" / "..")
    assert target == (str(tmp_path.resolve()), ("scan", "--explain"))
    stdout = SCAN_LEGEND + "\n"
    assert explain_help_legend_sha256() == compat_sha(stdout)
    old = dict(
        schema="factory.live-operation.v1",
        brick="factory",
        action="scan",
        host="codex",
        status="finished",
        verdict="INCOMPLETE",
        exit_code=0,
        target_sha256=compat_sha(target),
        receipt_sha256=None,
        started_at="2026-01-01T00:00:00Z",
        heartbeat_at="2026-01-01T00:00:01Z",
    )
    rerun = dict(
        old,
        action="help",
        verdict=None,
        started_at="2026-01-01T00:00:02Z",
        heartbeat_at="2026-01-01T00:00:03Z",
    )
    args = (tmp_path, old, "operation-help.json")
    proof = build_explain_help_recheck(*args, rerun, stdout.replace("\n", "\r\n"))
    assert proof["release_approval"] is False
    assert proof["help_sha256"] == compat_sha(stdout)
    assert proof.pop("receipt_sha256") == compat_sha(proof)
    assert build_explain_help_recheck(*args, rerun, stdout + "extra") is None
    assert build_explain_help_recheck(*args, dict(rerun, host="other"), stdout) is None


def test_run_live_explain_help_signal_skips_binding(tmp_path, monkeypatch, capsys):
    import subprocess
    from unittest.mock import Mock
    from factoryline.cli_studio import run_live_explain_help

    argv = ["factory", "scan", "--explain"]
    operation, bind = Mock(), Mock()
    monkeypatch.setattr("factoryline.live_activity.bind_legacy_explain_sidecars", bind)
    result = subprocess.CompletedProcess(argv, -9, "partial", "killed")
    monkeypatch.setattr(subprocess, "run", Mock(return_value=result))
    assert run_live_explain_help(tmp_path, tmp_path, argv, {}, operation) == 137
    operation.record.assert_called_once_with(status="finished", exit_code=-9)
    bind.assert_not_called()
    assert capsys.readouterr() == ("partial", "killed")


@pytest.mark.parametrize("interruption", ["deadline", "worker_failure"])
def test_live_interrupted_polyglot_keeps_only_local_progress(
    tmp_path, monkeypatch, interruption
):
    from factoryline import live_activity as live

    monkeypatch.chdir(tmp_path)
    directory = live.live_directory(tmp_path, create=True)
    op = live.LiveOperation(directory, "factory", "scan", "codex")
    monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
    local = dict(language="shell", sources=4, local_checked=3)
    progress = dict(
        state="INCOMPLETE", policy_sha256="b" * 64, local_leads=2, languages=[local]
    )
    live.record_scan_result(
        dict(
            state="INVALID" if interruption == "worker_failure" else "INCOMPLETE",
            verdict="INCOMPLETE",
            run_receipt_sha256="a" * 64,
            polyglot_progress=dict(
                progress,
                languages=[dict(local, path="PRIVATE_PATH", covered=4, state="PASS")],
            ),
            **{interruption: dict(phase="Native worker execution", seconds=90)},
        )
    )
    op.record(status="finished", exit_code=5 if interruption == "deadline" else 2)
    operation = live.live_view_snapshot(tmp_path)["operations"][0]
    assert operation["verdict"] == "INCOMPLETE"
    assert operation["polyglot_progress"] == progress
    assert "worker_coverage" not in operation and "PRIVATE" not in json.dumps(operation)
    if interruption == "deadline":
        assert operation["deadline"]["phase"] == "Native worker execution"
    for invalid in (
        dict(languages=[local, local]),
        dict(languages=[dict(local, language="PRIVATE")]),
        dict(languages=[dict(local, local_checked=True)]),
        dict(languages=[dict(local, local_checked=5)]),
        dict(policy_sha256="PRIVATE"),
        dict(local_leads=-1),
    ):
        row = dict(operation, polyglot_progress=dict(progress, **invalid))
        assert "polyglot_progress" not in live._scan_summary(row)
    assert "polyglot_progress" not in live._scan_summary(
        dict(operation, verdict="PASS")
    )


def test_live_scan_requires_matching_scope_and_receipt_before_recovery(
    tmp_path, monkeypatch
):
    from factoryline import live_activity as live
    from factoryline.cli_studio import _live_action

    monkeypatch.chdir(tmp_path)
    directory = live.live_directory(tmp_path, create=True)
    assert _live_action(["scan", "--output-contract"]) == "help"
    assert _live_action(["scan", "--pre-commit-config"]) == "help"
    assert _live_action(["scan", "--explain"]) == "help"
    for extra in (".", "--staged", "--json"):
        assert _live_action(["scan", "--explain", extra]) == "scan"

    def scan(args, state=None, pin="f" * 64):
        target = live.retry_target(tmp_path, "factory", "scan", ["scan", *args])
        op = live.LiveOperation(directory, "factory", "scan", "codex", target=target)
        monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
        if state:
            live.record_scan_result(
                dict(
                    state=state,
                    verdict=state,
                    run_receipt_sha256=pin,
                    static_security={"findings": [{"message": "PRIVATE_TEXT"}]},
                    worker_coverage=[
                        dict(
                            language="typescript",
                            sources=2,
                            covered=1,
                            state="INCOMPLETE",
                            path="PRIVATE_PATH",
                        )
                    ],
                    file_policy={
                        "files": [
                            {"path": "PRIVATE_PATH", "reason_code": "missing"},
                            {"reason_code": "PRIVATE_TEXT"},
                        ]
                        if state == "INCOMPLETE"
                        else [],
                    },
                )
            )
        op.record(status="finished", exit_code=2 if state == "BLOCKED" else 0)
        return live.live_view_snapshot(tmp_path)

    staged = ["--staged"]
    assert scan(staged, "BLOCKED")["focus"]["situation"] == "ATTENTION"
    gap = scan(staged, "INCOMPLETE")
    assert gap["resolved_commands"] == 0 and gap["operations"][0]["observations"] == 1
    assert "PRIVATE" not in json.dumps(gap)
    assert gap["operations"][0]["worker_coverage"] == [
        dict(language="typescript", sources=2, covered=1, state="INCOMPLETE")
    ]
    limits = gap["operations"][0]["file_limits"]
    assert len(limits) == limits[0]["count"] == 1
    assert "disappeared" in limits[0]["reason"]
    assert scan(staged)["resolved_commands"] == 0
    assert scan(staged, "PASS", "bad-pin")["resolved_commands"] == 0
    assert scan(["--root", "PRIVATE_PATH"], "PASS")["resolved_commands"] == 0
    repaired = scan([*staged, "--json"], "PASS", "a" * 64)
    assert repaired["resolved_commands"] == 4
    assert all(
        item["retry_receipt_sha256"] == "a" * 64 and item["retry_started_at"]
        for item in repaired["issue_history"]
    )
    assert gap["operations"][0]["receipt_sha256"] == "f" * 64
    assert "retry_receipt_sha256" not in gap["operations"][0]
    assert "PRIVATE" not in json.dumps(repaired)
    assert repaired["focus"]["situation"] == "IDLE"


def test_static_repair_only_retires_matching_complete_source_checks(
    tmp_path, monkeypatch
):
    from factoryline import live_activity as live
    from factoryline.adoption import run_repo_scan
    from factoryline.cli_studio import _static_scan_scope

    monkeypatch.chdir(tmp_path)
    root = tmp_path / "project"
    root.mkdir()
    code = root / "demo.py"
    code.write_text("def ready(:", encoding="utf8")
    directory = live.live_directory(tmp_path, create=True)

    def run(report, static_only=True):
        args = (
            ["scan", "--static-only", "--root", "project"]
            if static_only
            else ["scan", "--deep"]
        )
        target = live.retry_target(tmp_path, "factory", "scan", args)
        op = live.LiveOperation(
            directory,
            "factory",
            "scan",
            "codex",
            target=target,
            scan_scope=_static_scan_scope,
        )
        monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
        live.record_scan_result(report, static_only=static_only)
        op.record(status="finished", exit_code=2 if report["state"] == "BLOCKED" else 0)
        return live.live_view_snapshot(tmp_path)

    broken = run_repo_scan(root, deep=False, bind_static_scope=True)
    assert run(broken)["focus"]["situation"] == "ATTENTION"
    code.write_text("def ready(): return True\n", encoding="utf8")
    clean = run_repo_scan(root, deep=False, bind_static_scope=True)
    assert clean["verdict"] == "INCOMPLETE"
    other = tmp_path / "other"
    other.mkdir()
    (other / "demo.py").write_bytes(code.read_bytes())
    assert not run(run_repo_scan(other, deep=False, bind_static_scope=True))[
        "resolved_commands"
    ]
    assert run(dict(clean, run_receipt_sha256="0" * 64))["resolved_commands"] == 0
    assert not live._static_scope_clean(dict(clean, fast_checks={"findings": [{}]}))
    (root / "binary.dat").write_bytes(bytes(2))
    assert (
        run(run_repo_scan(root, deep=False, bind_static_scope=True))[
            "resolved_commands"
        ]
        == 0
    )
    (root / "binary.dat").unlink()
    assert not run(clean, False)["resolved_commands"]
    repaired = run(run_repo_scan(root, deep=False, bind_static_scope=True))
    row = repaired["operations"][0]
    assert row["verdict"] == "STATIC_CLEAN" and row["full_scan_verdict"] == "INCOMPLETE"
    history = repaired["issue_history"]
    assert repaired["resolved_commands"] == 4
    assert all(
        item["resolved"]
        for item in history
        if item["target_sha256"] == row["target_sha256"]
    )
    assert repaired["focus"]["situation"] == "ATTENTION"  # separate deep scope
    assert clean["verdict"] == "INCOMPLETE"


@pytest.fixture
def reviewed_scan(tmp_path, monkeypatch, capsys):
    """Run the real scan command as one Live operation with one accepted finding."""
    from factoryline import live_activity as live
    from factoryline.cli import main
    from factoryline.cli_studio import _static_scan_scope

    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", "off")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FACTORY_LIVE_HOST", raising=False)
    directory = live.live_directory(tmp_path, create=True)
    app = tmp_path / "app.py"
    app.write_text("import subprocess\ndef go(x): subprocess.run(x, shell=True)\n")
    argv = ["scan", ".", "--static-only", "--json", "--no-fast-checks"]

    def run(*extra, change=None, args=argv):
        target = live.retry_target(tmp_path, "factory", "scan", args)
        op = live.LiveOperation(
            directory,
            "factory",
            "scan",
            "claude",
            target=target,
            scan_scope=_static_scan_scope,
        )
        monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
        record = live.record_scan_result

        def recorded(result, **options):
            if change:
                change(result)
            record(result, **options)

        with monkeypatch.context() as patch:
            patch.setattr(live, "record_scan_result", recorded)
            code = main([*args, *extra])
        capsys.readouterr()
        op.record(status="finished", exit_code=code)
        view = live.live_view_snapshot(tmp_path)
        return view["operations"][0], view

    run.app = app
    row, view = run()
    assert row["verdict"] == "BLOCK" and view["focus"]["situation"] == "ATTENTION"
    accept = ("--update-baseline", "--owner", "ops", "--reason", "fixed command")
    monkeypatch.delenv("FACTORY_LIVE_OPERATION")
    assert main([*argv, *accept]) == 0
    capsys.readouterr()
    return run


def test_reviewed_findings_resolve_the_failed_scan_without_hiding_the_count(
    reviewed_scan,
):
    row, view = reviewed_scan()
    assert row["verdict"] == "STATIC_REVIEWED"
    assert row["full_scan_verdict"] == "INCOMPLETE"
    assert row["observations"] == row["accepted"] == 1
    assert row["exit_code"] == 0
    assert view["resolved_commands"] == 1
    assert view["focus"]["situation"] == "IDLE"


_NEW_FINDINGS = {
    "new": "\ndef again(y): subprocess.run(y, shell=True)\n",
    "new_medium": (
        "\nclass Later:\n    def run(self):\n        raise NotImplementedError\n"
    ),
}
_SAMPLE_FAST_CHECKS = {
    "findings": [{"rule_id": "sample"}],
    "patterns": {"state": "OK"},
    "dependencies": {"state": "SKIPPED"},
}
_UNSEALED_PROBLEMS = {
    "expired": lambda result: result["gate"]["accepted_findings"][0].update(
        expires="2020-01-01"
    ),
    "unaccepted": lambda result: result["gate"].update(new_counts={"LOW": 1}),
    "swapped": lambda result: result["gate"]["accepted_findings"][0].update(
        finding_id="0" * 64
    ),
    "tampered": lambda result: result["static_security"]["findings"][0].update(line=99),
    "no_baseline": lambda result: result["gate"].update(baseline=None),
    "fast_check": lambda result: result.update(fast_checks=_SAMPLE_FAST_CHECKS),
}


def _add_accepted_oracle_gap(result):
    """An accepted finding must not hide a test that could not be judged."""
    row = {**result["static_security"]["findings"][0], "finding_id": "f" * 64}
    result["static_security"]["findings"].append(
        dict(row, code="QUALITY_UNKNOWN_TEST_ORACLE", severity="MEDIUM")
    )
    accepted = result["gate"]["accepted_findings"]
    accepted.append(dict(accepted[0], finding_id="f" * 64))


# These carry a valid receipt, so only the reviewed rule itself can refuse them.
_SEALED_PROBLEMS = {
    "partial": lambda result: result["static_security"]["audit_coverage"].update(
        complete=False
    ),
    "gap": lambda result: result["file_policy"].update(state="INCOMPLETE", gaps=1),
    "lead": lambda result: result["file_policy"].update(state="REVIEW", leads=[{}]),
    "regression": lambda result: result["static_security"].update(regressions=[{}]),
    "database": lambda result: result["static_security"].update(
        database_context={"status": "INCOMPLETE"}
    ),
    "oracle": _add_accepted_oracle_gap,
}


def _sealed_change(problem):
    from factoryline import compat_sha

    def change(result):
        _SEALED_PROBLEMS[problem](result)
        result.pop("run_receipt_sha256")
        pinned = {key: value for key, value in result.items() if key != "gate"}
        result["run_receipt_sha256"] = compat_sha(pinned)

    return change


@pytest.mark.parametrize(
    "problem", [*_NEW_FINDINGS, *_UNSEALED_PROBLEMS, *_SEALED_PROBLEMS]
)
def test_reviewed_scan_stays_red_for_anything_unreviewed(reviewed_scan, problem):
    source = reviewed_scan.app.read_text() + _NEW_FINDINGS.get(problem, "")
    reviewed_scan.app.write_text(source)
    change = _UNSEALED_PROBLEMS.get(problem)
    if problem in _SEALED_PROBLEMS:
        change = _sealed_change(problem)
    row, view = reviewed_scan(change=change)
    assert row["verdict"] in ("BLOCK", "INCOMPLETE")
    assert row["observations"] >= 1 and "accepted" not in row
    assert view["resolved_commands"] == 0
    assert view["focus"]["situation"] == "ATTENTION"


def test_reviewed_scan_page_never_reads_as_finished_or_clean(reviewed_scan):
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    _, view = reviewed_scan()
    url = "http://studio.test/activity?view=guided&panel=1"
    with api.sync_playwright() as playwright:
        executable = playwright.chromium.executable_path
        if not Path(executable).is_file():
            pytest.skip("Reviewed scan page needs Chromium")
        with playwright.chromium.launch(executable_path=executable) as browser:
            page = browser.new_page()
            html = _activity_html("test-token")
            page.route("**/*", lambda route: route.fulfill(status=404))
            page.route(
                url, lambda route: route.fulfill(content_type="text/html", body=html)
            )
            page.route(
                "http://studio.test/api/live", lambda route: route.fulfill(json=view)
            )
            page.goto(url)
            # Read only what the page shows. Its script holds every label as text.
            run = page.locator("li.run", has_text="Findings reviewed").first
            api.expect(run).to_have_attribute("data-tone", "review")
            shown = run.evaluate("node => node.textContent")
            assert "Findings reviewed" in shown
            assert "1 accepted by review · deep verification pending" in shown
            row = view["operations"][0]
            assert page.evaluate("row => reviewedRow(row)", row) is True
            assert page.evaluate("row => completedRow(row)", row) is False
            state = page.locator("#live-progress-state")
            api.expect(state).to_have_text("Review coverage")
            # The brick card must not call an accepted finding resolved either.
            card = page.locator(".brick-state", has_text="Findings reviewed")
            api.expect(card).to_have_count(1)
            brick = page.locator(".brick", has=card)
            api.expect(brick).to_have_attribute("data-state", "review")
            # Accepted findings need no action, and they are not a finished pass.
            assert page.evaluate("attentionCount.textContent") == "0"
            assert page.evaluate("completeCount.textContent") == "0"
            page.evaluate("activeFilter='complete'")
            assert page.evaluate("row => matchesFilter(row)", row) is False


def test_reviewed_scan_panel_line_reads_reviewed(reviewed_scan):
    from factoryline import live_activity as live

    _, view = reviewed_scan()
    assert view["latest_by_brick"]["factory"]["recovered"] is True
    assert live._brick_line("factory", view) == ("REVIEWED", "scan")


def test_an_empty_check_never_replaces_the_last_real_gate():
    from factoryline import live_activity as live

    gate = dict(
        brick="factory", action="architecture", status="finished", heartbeat_at="1"
    )
    empty = dict(gate, action="check", verdict="NO_CHANGES", heartbeat_at="2")
    assert live._last_gates([empty, gate]) == {"factory": gate}
    assert live._last_gates([empty]) == {}


def test_scan_of_a_single_file_is_refused_and_never_recorded_as_a_failure(
    reviewed_scan, capsys
):
    # The command checked nothing, so Live must not show a red scan for it.
    args = ["scan", "app.py", "--static-only"]
    row, view = reviewed_scan(args=args)
    assert (row["action"], row["exit_code"]) == ("scan", 2)
    assert row.get("verdict") is None and row.get("observations") is None


def test_reviewed_scan_record_needs_a_matching_count_and_no_gaps():
    from factoryline import live_activity as live

    row = dict(
        verdict="STATIC_REVIEWED", receipt_sha256="a" * 64, observations=2, accepted=2
    )
    assert live._scan_summary(row)["verdict"] == "STATIC_REVIEWED"
    skipped = {"tool_cache": 4}
    summary = live._scan_summary(dict(row, policy_gaps=skipped))
    assert summary["verdict"] == "STATIC_REVIEWED"
    assert summary["policy_gaps"] == skipped
    clean = dict(row, verdict="STATIC_CLEAN", observations=0, policy_gaps=skipped)
    assert live._scan_summary(clean)["verdict"] == "STATIC_CLEAN"
    for bad in (
        dict(accepted=1),
        dict(accepted=None),
        dict(accepted=True, observations=True),
        dict(accepted=0, observations=0),
        dict(policy_gaps={"budget": 1}),
        dict(policy_gaps={"excluded": 1, "tool_cache": 1}),
    ):
        summary = live._scan_summary({**row, **bad})
        assert summary["verdict"] == "BLOCK" and "accepted" not in summary


def test_static_clean_requires_launch_check_coverage():
    from factoryline import compat_sha, live_activity as live

    core = dict(
        schema="factory.repo-scan.v1",
        state="INCOMPLETE",
        verdict="INCOMPLETE",
        static_security=dict(
            state="CLEAN",
            findings=[],
            audit_coverage=dict(
                complete=True,
                inventory_complete=True,
                files_audited=1,
                files_discovered=1,
            ),
        ),
        file_policy=dict(state="OBSERVED", gaps=0),
    )
    clean = dict(core, run_receipt_sha256=compat_sha(core))
    fast = dict(
        findings=[], patterns=dict(state="OK"), dependencies=dict(state="SKIPPED")
    )
    assert live._static_scope_clean(clean)
    assert live._static_scope_clean(dict(clean, fast_checks=fast))
    for launch in (
        dict(state="INCOMPLETE"),
        dict(state="ERROR"),
        dict(state="OK", omitted_count=1),
    ):
        assert not live._static_scope_clean(
            dict(clean, fast_checks=dict(fast, launch=launch))
        )
    for state in ("OK", "SKIPPED"):
        assert live._static_scope_clean(
            dict(clean, fast_checks=dict(fast, launch=dict(state=state)))
        )


@pytest.mark.parametrize(
    "phase",
    [
        "Python import context",
        "Python fixture context",
        "Python project contracts",
        "Python spawn analysis",
        "Python fork analysis",
        "Python serial analysis",
        "Python parent analysis (no spawn, prefetch: ready)",
        "Python parent analysis (slots, prefetch: absent) (242/426 files)",
        "Python parent analysis (wire limit, prefetch: pool or source changed)",
        "Python low-memory analysis (32/426 files)",
        "Python local sensors (7 processes)",
    ],
)
def test_live_deadline_shows_true_coverage_without_raw_output(
    tmp_path, monkeypatch, phase
):
    from factoryline import live_activity as live

    monkeypatch.chdir(tmp_path)
    directory = live.live_directory(tmp_path, create=True)
    target = live.retry_target(tmp_path, "factory", "scan", ["scan", "--static-only"])
    op = live.LiveOperation(directory, "factory", "scan", "codex", target=target)
    monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
    live.record_scan_result(
        dict(
            state="INCOMPLETE",
            verdict="INCOMPLETE",
            run_receipt_sha256="d" * 64,
            deadline=dict(phase=phase, seconds=90, cleanup_confirmed=True),
            static_security=dict(
                audit_coverage=dict(files_audited=0, files_discovered=403)
            ),
        )
    )
    op.record(status="finished", exit_code=5)
    row = live.live_view_snapshot(tmp_path)["operations"][0]
    assert row["verdict"] == "INCOMPLETE"
    assert row["deadline"] == {
        "phase": phase.partition(" (")[0],
        "seconds": 90,
        "audited": 0,
        "total": 403,
    }
    row["deadline"].update(phase="PRIVATE_OUTPUT", total=-1, audited=True)
    assert "PRIVATE_OUTPUT" not in json.dumps(live._scan_summary(row))


@pytest.mark.parametrize(
    "phase",
    [
        "Python parent analysis (slots, prefetch: private)",
        "Python parent analysis (slots, prefetch: ready) (5/8 files)\nraw",
        "Python local sensors (0 processes)",
        "Python low-memory analysis (1/2 files) /private",
        "Python serial analysis (1/2 files)",
        ["Python parent analysis"],
    ],
)
def test_live_deadline_rejects_unknown_or_private_dispatch_details(phase):
    from factoryline.meter import live_deadline

    row = {"verdict": "INCOMPLETE", "deadline": {"phase": phase, "seconds": 240}}
    assert live_deadline(row) == {}


def test_live_deadline_uses_measured_files_instead_of_last_chunk_label():
    from factoryline.meter import live_deadline

    row = {
        "verdict": "INCOMPLETE",
        "deadline": {
            "phase": "Python parent analysis (slots, prefetch: absent) (242/426 files)",
            "seconds": 240,
            "cleanup_confirmed": False,
        },
    }
    assert live_deadline(row, {"files_audited": 252, "files_discovered": 426}) == {
        "deadline": {
            "phase": "Python parent analysis",
            "seconds": 240,
            "audited": 252,
            "total": 426,
            "cleanup_confirmed": False,
        }
    }


def test_live_workflow_retries_bind_the_evidence_paths(tmp_path):
    from factoryline import live_activity as live

    def scope(contract, observations):
        args = [
            "audit",
            "workflows",
            "--contract",
            contract,
            "--observations",
            observations,
        ]
        return live.retry_target(tmp_path, "factory", "audit", args)

    target = scope("first.json", "out.json")
    assert target and scope("first.json", "out.json") == target
    assert scope("second.json", "out.json") != target
    assert scope("first.json", "other.json") != target
    assert (
        live.retry_target(tmp_path, "factory", "audit", ["audit", "taxonomy"]) != target
    )


def test_live_audit_pass_clears_only_the_same_audit(tmp_path):
    from factoryline import live_activity as live

    def row(started, code, *arguments):
        target = live.retry_target(tmp_path, "factory", "audit", ["audit", *arguments])
        assert target is not None
        return {
            "id": f"{started:032x}",
            "brick": "factory",
            "action": "audit",
            "status": "finished",
            "exit_code": code,
            "target_sha256": live.compat_sha(target),
            "started_at": f"2026-12-22T10:0{started}:00Z",
            "updated_at": f"2026-12-22T10:0{started}:30Z",
        }

    failed = row(0, 2, "security", "--security-only")
    others = [
        row(1, 0, "governance"),
        row(2, 0, "security"),
        row(3, 0, "security", "--security-only", "--defect-policy", "source-role-v3"),
    ]
    assert all(live._retry_key(other) != live._retry_key(failed) for other in others)
    same = row(4, 0, "security", "--security-only", "--json")
    assert live._retry_key(same) == live._retry_key(failed)
    assert live._successful_retry(same)


def test_live_scan_strip_retry_budget_matches_only_a_changed_time_limit(tmp_path):
    from factoryline import live_activity as live
    from factoryline.worker_budget import strip_retry_budget

    positional = ["scan", "--", "--time-budget=90"]
    strip_retry_budget(positional, "scan")
    assert positional == ["scan", "--", "--time-budget=90"]

    def target(*extra):
        return live.retry_target(
            tmp_path, "factory", "scan", ["scan", "--static-only", *extra]
        )

    assert (
        target()
        == target("--time-budget", "1.5", "--json")
        == target("--time-budget=90")
    )
    for option in (
        "--max-files=20",
        "--staged",
        "--strict",
        "--time-budget=-2",
        "--time-budget=nan",
        "--root=other",
        "--time-budget",
    ):
        assert target(option) != target()
    assert target("--time-budget", "--strict") != target()


def test_live_retry_extends_time_without_changing_coverage(tmp_path):
    from factoryline import live_activity as live

    def target(*extra):
        return live.retry_target(
            tmp_path, "factory", "check", ["check", "--staged", *extra]
        )

    assert target() == target("--budget", "300", "--json") == target("--budget=90")
    assert (
        target() == target("--budget-seconds", "240") == target("--budget-seconds=45")
    )
    for option in (
        "--budget-seconds=301",
        "--budget-seconds=bad",
        "--strict",
        "--trust-tests",
        "--budget=bad",
        "--budget=0",
        "--budget=301",
    ):
        assert target(option) != target()
    assert target("--budget", "--strict") != target()
    directory = live.live_directory(tmp_path, create=True)
    for scope, auto in ((target("--budget=90"), True), (target("--strict"), False)):
        live.LiveOperation(directory, "factory", "check", "codex", target=scope).record(
            status="finished", exit_code=2
        )
        latest = live.live_view_snapshot(tmp_path)["latest_by_brick"]["factory"]
        assert latest.get("retry_staged", False) is auto


def test_challenge_retry_and_coverage_notice_cannot_mask_failure(tmp_path):
    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)

    def challenge(file, flags, code):
        args = ["challenge", file, *flags]
        target = live.retry_target(tmp_path, "prestige", "challenge", args)
        live.LiveOperation(
            directory, "prestige", "challenge", "codex", target=target
        ).record(status="finished", exit_code=code)
        return live.live_view_snapshot(tmp_path)

    challenge("panel.html", ["--json"], 2)
    assert challenge("other.html", [], 0)["resolved_commands"] == 0
    assert challenge("panel.html", [], 0)["resolved_commands"] == 1
    challenge("real.html", ["--json"], 1)
    assert challenge("real.html", [], 0)["focus"]["situation"] == "ATTENTION"
    note = dict(
        brick="factory",
        action="scan",
        target_sha256="a" * 64,
        receipt_sha256="b" * 64,
        status="finished",
        verdict="INCOMPLETE",
        exit_code=0,
        observations=0,
        started_at="2026-01-01T00:00:01Z",
        heartbeat_at="2026-01-01T00:00:02Z",
    )
    good = dict(
        brick="factory",
        action="audit",
        status="finished",
        exit_code=0,
        started_at="2026-01-01T00:00:03Z",
    )
    history = note.copy()
    assert (
        live._command_activity([good, history])["latest_by_brick"]["factory"] is history
    )
    assert not history.get("history_only") and not history["resolved"]
    newer = dict(note, started_at=good["started_at"], receipt_sha256="c" * 64)
    assert (
        live._command_activity([newer, history])["latest_by_brick"]["factory"] is newer
    )
    assert history["history_only"] and not history["resolved"]
    observed = dict(note, observations=1)
    live._command_activity([newer, observed])
    assert not observed.get("history_only") and not observed["resolved"]
    failure = dict(note, exit_code=2)
    assert (
        live._command_activity([note, failure])["latest_by_brick"]["factory"] is failure
    )
    assert not failure["resolved"]


def test_live_prior_scope_gaps_stay_in_history_without_masking_a_new_failure(tmp_path):
    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)
    for brick in ("factory", "prestige"):
        old = {
            "brick": brick,
            "action": "command",
            "status": "stale",
            "heartbeat_at": "2026-01-01T00:00:01Z",
        }
        done = {
            "brick": brick,
            "action": "audit",
            "status": "finished",
            "exit_code": 0,
            "started_at": "2026-01-01T01:00:00Z",
        }
        assert live._command_activity([done, old])["latest_by_brick"][brick] is done
        assert old["history_only"] and not old["resolved"]
        scoped = dict(old, target_sha256="c" * 64)
        scoped.pop("history_only")
        assert live._command_activity([done, scoped])["latest_by_brick"][brick] is done
        assert scoped["history_only"] and not scoped["resolved"]
        lost = dict(old, target_sha256="d" * 64)
        lost.pop("history_only")
        failed = dict(done, exit_code=1, heartbeat_at=old["heartbeat_at"])
        current = live._command_activity([lost, failed])
        assert current["latest_by_brick"][brick] is failed
        assert lost["history_only"] and live._failure_focus(current)[0] == "ATTENTION"
    for action, code in (("check", 2), ("doctor", 0)):
        live.LiveOperation(directory, "factory", action, "codex").record(
            status="finished", exit_code=code
        )
    view = live.live_view_snapshot(tmp_path)
    assert view["latest_by_brick"]["factory"]["action"] == "doctor"
    assert view["issue_history"][0]["history_only"] is True
    assert view["focus"]["situation"] == "IDLE"
    assert not view["issue_history"][0]["resolved"]
    assert view["resolved_commands"] == 0
    failing = live.LiveOperation(directory, "factory", "scan", "codex", target="repo")
    live.write_live_record(failing.path.with_suffix(".daily"), {"verdict": "BLOCK"})
    failing.record(status="finished", exit_code=2)
    live.LiveOperation(directory, "factory", "doctor", "codex").record(
        status="finished", exit_code=0
    )
    view = live.live_view_snapshot(tmp_path)
    assert view["latest_by_brick"]["factory"]["action"] == "scan"
    assert not view["latest_by_brick"]["factory"].get("history_only")
    assert len(view["issue_history"]) == 2
    retry = live.LiveOperation(directory, "factory", "scan", "codex", target="repo")
    live.write_live_record(
        retry.path.with_suffix(".daily"),
        {"verdict": "PASS", "receipt_sha256": "a" * 64, "observations": 0},
    )
    retry.record(status="finished", exit_code=0)
    view = live.live_view_snapshot(tmp_path)
    assert view["latest_by_brick"]["factory"].get("recovered")
    assert view["resolved_commands"] == 1
    assert [i["action"] for i in view["issue_history"] if i.get("history_only")] == [
        "check"
    ]


def test_live_scan_that_stops_before_checking_is_not_run_not_an_issue(tmp_path):
    from factoryline import live_activity as live

    stopped = {"action": "scan", "status": "finished", "exit_code": 2}
    assert not live._needs_review(stopped)
    for other in (
        dict(stopped, verdict="BLOCK"),
        dict(stopped, action="check"),
        dict(stopped, exit_code=1),
        dict(stopped, status="interrupted"),
    ):
        assert live._needs_review(other)
    directory = live.live_directory(tmp_path, create=True)
    # Bad flags: argparse exits 2 before the scan records any result.
    live.LiveOperation(directory, "factory", "scan", "claude", target="repo").record(
        status="finished", exit_code=2
    )
    view = live.live_view_snapshot(tmp_path)
    assert view["focus"]["situation"] == "IDLE"
    assert not view["issue_history"] and "factory" not in view["latest_by_brick"]
    page = Path(live.__file__).with_name("studio_live.html").read_text("utf-8")
    assert 'const notRun = row => row.action==="scan"' in page
    failing = live.LiveOperation(directory, "factory", "scan", "codex", target="repo")
    live.write_live_record(failing.path.with_suffix(".daily"), {"verdict": "BLOCK"})
    failing.record(status="finished", exit_code=2)
    live.LiveOperation(directory, "factory", "scan", "claude", target="repo").record(
        status="finished", exit_code=2
    )
    view = live.live_view_snapshot(tmp_path)
    assert view["latest_by_brick"]["factory"]["verdict"] == "BLOCK"
    assert view["resolved_commands"] == 0
    assert view["focus"]["situation"] != "IDLE"


def test_live_corrected_repair_supersedes_only_the_exact_rejected_input(tmp_path):
    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)
    prefix = ["agent", "repair", "a" * 24]
    protected = ".factory/review-audits.json"
    bad = [*prefix, protected]
    previous = live.LiveOperation(
        directory,
        "factory",
        "command",
        "claude",
        target=live.retry_target(tmp_path, "factory", "command", bad),
    )
    previous.record(status="finished", exit_code=1)
    old = live.live_record(previous.path)
    fixed = ["factory", "agent", "repair", "b" * 24, "review-audits.json"]
    flag = ["--correct-protected", prefix[-1]]
    code, view = _live_run(tmp_path, *fixed, *flag, "app.py")
    assert code == 2 and view["focus"]["situation"] == "ATTENTION"
    code, view = _live_run(tmp_path, *fixed, *flag, ".factory/other.json")
    assert code == 0 and view["focus"]["situation"] == "ATTENTION"
    code, view = _live_run(tmp_path, *fixed[:-1], *flag, protected, fixed[-1])
    assert code == 0 and view["focus"]["situation"] == "IDLE"
    assert live.live_record(previous.path) == old
    new = view["operations"][0]
    assert protected not in json.dumps(view)
    assert new.get("verdict") is None
    earlier = old.copy()
    live._command_activity([{**new, "host": "codex"}, new, earlier])
    assert earlier["resolved"]
    for change in ({"host": "codex"}, {"exit_code": 1}, {"status": "interrupted"}):
        failed = old.copy()
        live._command_activity([{**new, **change}, failed])
        assert not failed.get("resolved") and not failed.get("history_only")


def test_repair_alias_respects_end_of_options_and_never_retries_a_check(tmp_path):
    from factoryline import live_activity as live

    ref, path = "c" * 24, ".factory/policy.json"
    request = ("agent", "repair", "a" * 24, "app.py")
    args = ("--correct-protected", ref, path)
    target = live.protected_repair_pin(str(tmp_path), ref, path)
    assert target and live._repair_alias((str(tmp_path), request + args)) == target
    assert live._repair_alias((str(tmp_path), request + ("--",) + args)) is None
    assert live._repair_alias((str(tmp_path), ("check",) + args)) is None


@pytest.mark.parametrize("form", ["positional", "separate", "equals"])
def test_live_scan_requires_matching_workspace_before_start(
    tmp_path, capsys, monkeypatch, form
):
    from factoryline import cli_studio

    viewer = tmp_path / "viewer"
    viewer.mkdir()
    fixture = tmp_path / "temporary-fixture"
    fixture.mkdir()
    arguments = {
        "positional": ["../temporary-fixture"],
        "separate": ["--root", str(fixture)],
        "equals": ["--root=../temporary-fixture"],
    }
    command = ["factory", "scan", *arguments[form], "--full", "--json"]
    with monkeypatch.context() as guard:
        guard.setattr(
            cli_studio.subprocess,
            "Popen",
            lambda *_a, **_k: pytest.fail("wrong workspace launched"),
        )
        code, view = _live_run(viewer, *command)
    message = capsys.readouterr().err
    assert code == 2 and "factory-live --root" in message
    assert str(fixture) not in message and not (fixture / ".factory").exists()
    assert not view["operations"] and not view["issue_history"]


@pytest.mark.parametrize("selector", ["--root=.", "--root", "."])
def test_live_scan_same_workspace_records_the_real_retry(
    tmp_path, monkeypatch, selector
):
    from factoryline import ide_playbook, live_activity as live

    monkeypatch.delenv("FACTORY_LIVE_OPERATION", raising=False)
    (tmp_path / "example.py").write_text("answer = 42\n", encoding="utf-8")
    workspace = ["--root", str(tmp_path)] if selector == "--root" else [selector]
    args = ["scan", *workspace, "--static-only", "--json"]
    target = live.retry_target(tmp_path, "factory", "scan", args)
    failed = live.LiveOperation(
        live.live_directory(tmp_path, create=True),
        "factory",
        "scan",
        "claude",
        target=target,
    )
    failed.record(status="finished", exit_code=5)
    assert ide_playbook._first_open(live, tmp_path)
    code, view = _live_run(tmp_path, "factory", *args)
    assert code == 0 and view["resolved_commands"] == 1
    assert ide_playbook._first_open(live, tmp_path) is None
    current, previous = view["operations"][:2]
    assert current["verdict"] == "STATIC_CLEAN" and previous["resolved"]
    assert previous["retry_receipt_sha256"] == current["receipt_sha256"]


def test_live_worktree_retry_keeps_missing_evidence_open(tmp_path, monkeypatch):
    from factoryline import ide_playbook, live_activity as live

    monkeypatch.delenv("FACTORY_LIVE_OPERATION", raising=False)
    (tmp_path / "example.py").write_text("answer = 42\n", encoding="utf-8")
    code, view = _live_run(tmp_path, "factory", "scan", ".", "--worktree", "--json")
    assert code == 4 and view["operations"][0]["verdict"] == "INCOMPLETE"
    assert ide_playbook._first_open(live, tmp_path)
    code, view = _live_run(
        tmp_path, "factory", "scan", "--root=.", "--static-only", "--json"
    )
    assert code == 0 and view["operations"][0]["verdict"] == "STATIC_CLEAN"
    assert not view["operations"][1]["resolved"]
    assert ide_playbook._first_open(live, tmp_path)


def _live_run(tmp_path, *command):
    """Run one real command through the Live wrapper and return the new view."""
    from factoryline import live_activity as live
    from factoryline.cli_studio import _run_live_operation

    directory = live.live_directory(tmp_path, create=True)
    code = _run_live_operation(tmp_path, directory, list(command), "claude")
    return code, live.live_view_snapshot(tmp_path)


@pytest.mark.parametrize(
    "command",
    [
        ("factory", "github", "private-name"),
        ("factory", "private-name"),
        ("factory", "check", "--private-name"),
        ("factory", "blame"),
        ("factory", "appforge", "private-name"),
        ("factory", "agent", "repair", "a" * 24, "app.py", ".factory/live/state.json"),
        ("factory", "agent", "repair", "invalid", "app.py"),
        ("factory", "agent", "repair", "a" * 24, "../outside.py"),
    ],
)
def test_live_command_the_parser_rejects_is_not_run(tmp_path, command):
    from factoryline.live_activity import live_directory

    code, view = _live_run(tmp_path, *command)
    (row,) = view["operations"]
    assert code == row["exit_code"] == 2
    assert row["status"] == "finished" and row["not_run"] == "usage"
    assert view["focus"]["situation"] == "IDLE"
    assert not view["issue_history"] and not view["latest_by_brick"]
    assert view["failed_commands"] == 0
    directory = live_directory(tmp_path)
    stored = [p for p in directory.rglob("*") if p.is_file()]
    assert stored and not any(b"private-name" in p.read_bytes() for p in stored)
    assert not any(p.suffix == ".current" for p in stored)


def test_live_rejected_command_never_becomes_the_last_gate(tmp_path):
    from factoryline import live_activity as live, studio_evidence

    directory = live.live_directory(tmp_path, create=True)
    gate = live.LiveOperation(directory, "factory", "audit", "claude")
    gate.record(status="finished", exit_code=0)
    _live_run(tmp_path, "factory", "check", "--private-name")
    code, view = _live_run(tmp_path, "factory", "redteam", "submit", "--private-name")
    assert code == 2
    assert [row.get("not_run") for row in view["operations"]] == [
        "usage",
        "usage",
        None,
    ]
    assert view["last_gate_by_brick"]["factory"]["action"] == "audit"
    assert view["redteam"]["latest"] is None
    refused = {"brick": "factory", "action": "check", "status": "finished"}
    refused |= {"exit_code": 2, "not_run": "usage"}
    passed = {**view["last_gate_by_brick"]["factory"]}
    alone = {"last_gate_by_brick": {"factory": passed}, "operations": []}
    both = {**alone, "operations": [refused]}
    pin = "a" * 64
    expected = studio_evidence._factory_gate(alone, pin)
    assert studio_evidence._factory_gate(both, pin) == expected


def test_live_exit_two_after_parsing_stays_an_open_issue(tmp_path):
    babysit = ("factory", "github", "babysit", "1")
    code, view = _live_run(
        tmp_path, *babysit, "--repository", "bad", "--head-sha", "bad"
    )
    row = view["latest_by_brick"]["factory"]
    assert code == row["exit_code"] == 2
    assert "not_run" not in row
    assert view["focus"]["situation"] == "ATTENTION"


@pytest.mark.parametrize("entry, excused", [("main", False), ("live_child", True)])
def test_live_nested_rejection_never_excuses_the_parent(tmp_path, entry, excused):
    import subprocess
    import sys
    from factoryline import live_activity as live
    from factoryline.cli_studio import _live_env

    directory = live.live_directory(tmp_path, create=True)
    parent = live.LiveOperation(directory, "factory", "command", "claude", target="x")
    root = str(Path(live.__file__).parents[1])
    script = f"from factoryline.cli_bootstrap import {entry};{entry}()"
    env = {**_live_env(parent), "PYTHONPATH": root}
    child = subprocess.run(
        [sys.executable, "-c", script, "private-name"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
    )
    assert child.returncode == 2
    parent.record(status="finished", exit_code=2)
    view = live.live_view_snapshot(tmp_path)
    assert view["operations"][0].get("not_run") == ("usage" if excused else None)
    assert view["focus"]["situation"] == ("IDLE" if excused else "ATTENTION")


def test_live_direct_client_records_a_rejected_command(tmp_path, monkeypatch, capsys):
    from factoryline import cli_bootstrap, live_activity as live

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FACTORY_LIVE_OPERATION", raising=False)
    with live.app_scope(live.client_app("claude")):
        directory = live.live_directory(tmp_path, create=True)
    live.write_live_record(directory / "viewer.json", {"port": 4567})
    assert cli_bootstrap._local_client(["private-name"], "claude") == 2
    assert "unknown command" in capsys.readouterr().err
    with live.app_scope(live.client_app("claude")):
        (row,) = live.live_view_snapshot(tmp_path)["operations"]
    assert (row["status"], row["exit_code"]) == ("finished", 2)
    assert row["not_run"] == "usage"

    def stop_midway(values):
        raise SystemExit(2)

    monkeypatch.setattr(cli_bootstrap, "_run_command", stop_midway)
    assert cli_bootstrap._local_client(["private-name"], "claude") == 2
    with live.app_scope(live.client_app("claude")):
        view = live.live_view_snapshot(tmp_path)
    latest = view["latest_by_brick"]["factory"]
    assert (latest["status"], latest["exit_code"]) == ("finished", 2)
    assert "not_run" not in latest and view["focus"]["situation"] == "ATTENTION"


@pytest.mark.parametrize("brick", ["factory", "specline", "appforge"])
def test_live_unclassified_failure_waits_for_the_same_command(tmp_path, brick):
    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)

    def finish(code, *args):
        target = live.retry_target(tmp_path, brick, "command", args)
        op = live.LiveOperation(directory, brick, "command", "claude", target=target)
        op.record(status="finished", exit_code=code)
        assert b"private-name" not in op.path.read_bytes()
        return live.live_view_snapshot(tmp_path)

    for code in (1, 2):
        finish(code, "github", "private-name", str(code))
        view = finish(0, "github", "other")
        assert view["resolved_commands"] == code - 1
        assert view["latest_by_brick"][brick]["exit_code"] == code
        assert view["focus"]["situation"] == "ATTENTION"
        view = finish(0, "github", "private-name", str(code), "--json")
        assert view["resolved_commands"] == code
        assert view["focus"]["situation"] == "IDLE"


def test_live_unclassified_failure_survives_history_rotation(tmp_path, monkeypatch):
    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)
    monkeypatch.setattr(live, "OPERATION_LIMIT", 2)

    def finish(code, name):
        target = live.retry_target(tmp_path, "factory", "command", [name])
        live.LiveOperation(
            directory, "factory", "command", "claude", target=target
        ).record(status="finished", exit_code=code)

    finish(1, "broken")
    for number in range(6):
        finish(0, f"other-{number}")
    view = live.live_view_snapshot(tmp_path)
    assert view["focus"]["situation"] == "ATTENTION"
    for _ in range(4):
        finish(0, "broken")
    assert not live.live_view_snapshot(tmp_path)["issue_history"]


def test_live_unscoped_command_failure_from_an_older_build_becomes_history(tmp_path):
    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)
    live.LiveOperation(directory, "factory", "command", "claude").record(
        status="finished", exit_code=2
    )
    assert live.live_view_snapshot(tmp_path)["focus"]["situation"] == "ATTENTION"
    target = live.retry_target(tmp_path, "factory", "command", ["other"])
    live.LiveOperation(directory, "factory", "command", "claude", target=target).record(
        status="finished", exit_code=0
    )
    view = live.live_view_snapshot(tmp_path)
    assert view["focus"]["situation"] == "IDLE" and view["resolved_commands"] == 0
    assert view["issue_history"][0]["history_only"] is True


def test_live_page_explains_a_rejected_command(tmp_path):
    import shutil
    import subprocess
    from factoryline import live_activity as live

    node = shutil.which("node")
    if not node:
        pytest.skip("The page rules require Node")
    page = Path(live.__file__).with_name("studio_live.html").read_text("utf-8")

    def rule(name, end):
        start = page.index(f"const {name} = row =>")
        return page[start : page.index(end, start) + len(end)]

    source = "\n".join(
        [
            "const actionName = row => row.action, stageSummary = String;",
            rule("notRun", ";\n"),
            rule("reviewedRow", ";\n"),
            rule("needsReview", ";\n"),
            rule("outcome", '"Running";'),
            rule("completedRow", ";\n"),
            rule("limitedScan", ";\n"),
            page[page.index("function laterCheck") : page.index("let outstanding =")],
            "const at = n => `2026-01-01T00:00:0${n}Z`;",
            "const gate = (n, more) => ({brick:'factory',action:'audit',",
            "  status:'finished',exit_code:0,started_at:at(n),heartbeat_at:at(n),...more});",
            "const issue = gate(1,{action:'qa',exit_code:1});",
            "const typo = gate(5,{exit_code:2,not_run:'usage'});",
            "const latestLive = {operations:[typo,gate(3)],issue_history:[issue]};",
            "const row = {action:'command',status:'finished',exit_code:2};",
            "const refused = {...row,not_run:'usage'};",
            "console.log(JSON.stringify([outcome(refused),needsReview(refused),",
            "  outcome(row),needsReview(row),laterCheck(issue)?.started_at]));",
        ]
    )
    script = tmp_path / "rules.cjs"
    script.write_text(source, encoding="utf8")
    result = subprocess.run([node, str(script)], capture_output=True)
    assert result.returncode == 0, result.stderr.decode("utf8", errors="replace")
    text, review, plain, open_issue, later = json.loads(result.stdout)
    assert later == "2026-01-01T00:00:03Z"
    assert text.startswith("Not run") and "command or option" in text
    assert (review, plain, open_issue) == (False, "Exit 2", True)


def test_live_pause_reasons_and_check_retries_are_scoped(tmp_path):
    from factoryline.cli_studio import _live_action
    from factoryline.live_activity import (
        LiveActivity,
        LiveOperation,
        live_directory,
        live_view_snapshot,
    )

    path = live_directory(tmp_path, create=True)
    run = LiveActivity(tmp_path, "run", "checkout", 4)
    run.start()
    run.stage_started("specline", "gate-plan")
    run.stage_finished("specline", "gate-plan", "ok")
    run.stage_started("forgeline", "expand")
    run.stage_finished("forgeline", "expand", "ok")
    run.finish("waiting_for_human", paused_at="architecture_approval")
    state = live_view_snapshot(tmp_path)["assembly"]
    assert state["paused_at"] == "architecture_approval"
    assert (
        state["current_stage"] is None
        and state["recent_handoffs"][0]["to_module"] == "forgeline"
    )
    run.finish("waiting_for_human", paused_at="PRIVATE_PATH")
    assert "PRIVATE_PATH" not in json.dumps(live_view_snapshot(tmp_path))
    for args, code in [
        (["check", "--staged"], 2),
        (["controls", "fleet"], 0),
        (["check", "--help"], 0),
    ]:
        LiveOperation(path, "factory", _live_action(args), "codex", target=args).record(
            status="finished", exit_code=code
        )
    view = live_view_snapshot(tmp_path)
    assert view["latest_by_brick"]["factory"]["action"] == "check"
    assert view["resolved_commands"] == 0
    from factoryline.live_activity import write_live_record

    retry = LiveOperation(
        path,
        "factory",
        _live_action(["check", "--staged"]),
        "codex",
        target=["check", "--staged"],
    )
    retry.record(status="finished", exit_code=0)
    assert live_view_snapshot(tmp_path)["resolved_commands"] == 0
    write_live_record(
        retry.path.with_suffix(".daily"),
        dict(
            scope="staged",
            verdict="PASS",
            receipt_sha256="b" * 64,
            elapsed_ms=1,
            lanes=1,
        ),
    )
    assert live_view_snapshot(tmp_path)["resolved_commands"] == 1


def test_live_terminal_bricks_track_native_stages_and_keep_agent_reads_private(
    tmp_path, monkeypatch, capsys
):
    from factoryline import cli_studio, live_activity as live
    from factoryline.mcp import _client_status

    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    monkeypatch.setattr(
        cli_studio, "_attach_activity", lambda *_: "http://127.0.0.1:10001/activity"
    )
    with live.app_scope("deepseek"):
        build = live.LiveActivity(tmp_path, "build", "private feature", 3)
        build.start()
        build.stage_started("specline", "gate-plan")
        build.stage_finished("specline", "gate-plan", "ok")
        build.stage_started("forgeline", "expand")
        run = live.LiveOperation(
            live.live_directory(tmp_path, create=True),
            "prestige",
            "audit",
            "deepseek",
            input_file="private.html",
        )
        packet = _client_status(tmp_path, {"activity": True})
        assert packet["bricks"]["forge"]["state"] == "RUNNING"
        assert packet["handoff"] == ["specline", "forge"]
        assert "private" not in json.dumps(packet)
        assert len(packet["bricks"]) == 7 and not packet["release_approval"]
        assert (
            cli_studio.run_live(
                ["--host", "deepseek", "--terminal", "--root", str(tmp_path)]
            )
            == 0
        )
        text = capsys.readouterr().out
        assert "Last handoff" in text and "RED-TEAM" in text and "private.html" in text
        assert "http://127.0.0.1:10001/activity" in text
        run.record(status="finished", exit_code=1)
        assert live.operations_panel(tmp_path)["open"] == 1
    with live.app_scope("opencode"):
        assert live.operations_panel(tmp_path)["open"] == 0


def test_live_worker_retry_requires_same_root_and_config(tmp_path):
    from factoryline.cli_studio import _live_action
    from factoryline.live_activity import (
        LiveOperation,
        live_directory,
        live_view_snapshot,
        retry_target,
    )

    directory = live_directory(tmp_path, create=True)

    def verify(options, code):
        args = ["adopt", *options]
        action = _live_action(args)
        assert action == "verify-workers"
        target = retry_target(tmp_path, "factory", action, args)
        LiveOperation(directory, "factory", action, "codex", target=target).record(
            status="finished", exit_code=code
        )

    verify(["--verify-workers", "--json"], 2)
    verify(["--verify-workers=private.json"], 0)
    verify(["--root", "other", "--verify-workers"], 0)
    pending = live_view_snapshot(tmp_path)
    assert not pending["issue_history"][0]["resolved"]
    assert "private.json" not in str(pending)
    verify(["--verify-workers=.factory/native-worker-config.json", "--root=."], 0)
    assert live_view_snapshot(tmp_path)["resolved_commands"] == 1


def test_live_worker_verification_does_not_resolve_on_adoption_summary(tmp_path):
    from factoryline.cli_studio import _live_action
    from factoryline.live_activity import (
        LiveOperation,
        live_directory,
        live_view_snapshot,
    )

    directory = live_directory(tmp_path, create=True)

    def finish(args, code):
        LiveOperation(directory, "factory", _live_action(args), "codex").record(
            status="finished", exit_code=code
        )

    verify = ["adopt", "--verify-workers"]
    finish(verify, 2)
    for _ in range(26):
        finish(["adopt", "--json"], 0)
    view = live_view_snapshot(tmp_path)
    assert view["latest_by_brick"]["factory"]["action"] == "verify-workers"
    assert not view["issue_history"][0]["resolved"]
    assert view["focus"]["next_action"] == "REVIEW_FAILURE"
    retry = LiveOperation(directory, "factory", _live_action(verify), "codex")
    assert live_view_snapshot(tmp_path)["focus"]["situation"] == "RETRYING"
    retry.record(status="finished", exit_code=0)
    assert live_view_snapshot(tmp_path)["resolved_commands"] == 1
    assert live_view_snapshot(tmp_path)["focus"]["situation"] == "IDLE"


@pytest.mark.parametrize("exit_code", [1, 2])
def test_live_failed_target_survives_rotation_until_proven(
    tmp_path, monkeypatch, exit_code
):
    from factoryline import live_activity as live

    monkeypatch.setattr(live, "OPERATION_LIMIT", 4)
    directory = live.live_directory(tmp_path, create=True)

    def finish(target, code):
        live.LiveOperation(
            directory, "prestige", "challenge", "codex", target=target
        ).record(status="finished", exit_code=code)

    finish("private/screen.html", exit_code)
    for _ in range(5):
        finish("elsewhere/screen.html", 0)
    view = live.live_view_snapshot(tmp_path)
    assert view["focus"] == {
        "situation": "ATTENTION",
        "focus_brick": "prestige",
        "next_action": "REVIEW_FAILURE",
    }
    assert "private/screen" not in json.dumps(view)
    finish("private/screen.html", 0)
    assert live.live_view_snapshot(tmp_path)["resolved_commands"] == 1
    for _ in range(5):
        finish("elsewhere/screen.html", 0)
    assert live.live_view_snapshot(tmp_path)["focus"]["situation"] == "IDLE"


@pytest.mark.parametrize(
    "argv",
    [
        ["factory", "check", "--help"],
        ["appforge", "--help"],
        ["factory", "appforge", "--help"],
    ],
)
def test_live_factory_commands_use_viewer_runtime(tmp_path, monkeypatch, argv):
    import shutil
    import subprocess
    from factoryline import cli_studio

    def no_fallback(name):
        pytest.fail(f"Unexpected PATH lookup for {name}")

    monkeypatch.setattr(shutil, "which", no_fallback)
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline/__init__.py").write_text(
        "raise RuntimeError('wrong checkout')", encoding="utf8"
    )
    args = cli_studio._live_argv(argv[0], argv[1:])
    assert args and args.count("appforge") == int("appforge" in argv)
    result = subprocess.run(args, cwd=tmp_path, capture_output=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert (b"--run-bricks" if "check" in argv else b"appforge") in result.stdout


def test_live_companion_prefers_same_forge_as_doctor(tmp_path, monkeypatch):
    import os
    import sys
    from factoryline import cli_studio, protocol

    ambient, runtime = tmp_path / "old", tmp_path / "current"
    name = "forge.exe" if os.name == "nt" else "forge"
    for directory in (ambient, runtime):
        directory.mkdir()
        (directory / name).touch(mode=0o700)
    monkeypatch.setenv("PATH", str(ambient))
    monkeypatch.setattr(sys, "argv", ["-c"])
    monkeypatch.setattr(sys, "executable", str(runtime / "python"))
    entry = protocol.companion_binary("forge")
    assert entry == str(runtime / name)
    assert cli_studio._live_argv("forge", ["qa", "--strict"]) == [
        entry,
        "qa",
        "--strict",
    ]
    (runtime / name).unlink()
    fallback, action = cli_studio._live_argv("forge", ["qa"])
    assert os.path.samefile(fallback, ambient / name) and action == "qa"


def test_live_companion_keeps_existing_entry_point(tmp_path, monkeypatch):
    import shutil
    from factoryline import cli_studio

    monkeypatch.setattr(cli_studio.sys, "executable", str(tmp_path / "python"))
    monkeypatch.setattr(shutil, "which", lambda name: "tools/" + name)
    assert cli_studio._live_argv("specline", ["strict", "demo"]) == [
        "tools/specline",
        "strict",
        "demo",
    ]


@pytest.mark.parametrize("action", ["check", "scan"])
def test_live_unscoped_failure_cannot_borrow_a_success(tmp_path, monkeypatch, action):
    from factoryline import live_activity as live

    monkeypatch.setattr(live, "OPERATION_LIMIT", 2)
    directory = live.live_directory(tmp_path, create=True)
    failed = live.LiveOperation(directory, "factory", action, "codex")
    if action == "scan":  # Exit 2 with no recorded result means it never ran.
        live.write_live_record(failed.path.with_suffix(".daily"), {"verdict": "BLOCK"})
    failed.record(status="finished", exit_code=2)
    for scope in (None, "staged"):
        op = live.LiveOperation(directory, "factory", action, "codex", target=scope)
        assert live.workspace_focus(tmp_path)["situation"] != "RETRYING"
        live.write_live_record(
            op.path.with_suffix(".daily"),
            dict(
                scope="staged",
                verdict="PASS",
                receipt_sha256="c" * 64,
                elapsed_ms=3,
                lanes=1,
            ),
        )
        op.record(status="finished", exit_code=0)
        assert live.live_view_snapshot(tmp_path)["resolved_commands"] == 0
    for _ in range(3):
        live.LiveOperation(directory, "forge", "qa", "codex").record(
            status="finished", exit_code=0
        )
    view = live.live_view_snapshot(tmp_path)
    assert view["focus"]["situation"] == "ATTENTION"
    assert len(view["issue_history"]) == 1


def test_live_index_change_during_prepare_invalidates_ready(tmp_path):
    from factoryline.cli_studio import LiveAssistant
    from factoryline.live_activity import live_directory

    index = tmp_path / "index"
    index.write_bytes(b"a")

    def request(verb):
        assert verb == "prepare"
        index.write_bytes(b"updated")
        return {"state": "READY"}

    pilot = LiveAssistant(
        tmp_path,
        live_directory(tmp_path, create=True),
        "terminal",
        request,
        None,
        index,
    )
    stamp, state = pilot._prepare()
    assert state == "WAITING" and stamp != pilot._index_stamp()


def test_live_assist_single_flight_no_prepare_credit(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from factoryline import compat_sha
    from factoryline.cli_studio import LiveAssistant
    from factoryline.live_activity import live_directory, live_view_snapshot

    directory = live_directory(tmp_path, create=True)
    ready, release = Event(), Event()
    index = tmp_path / "index"
    index.write_bytes(b"a")
    calls = []

    def request(verb):
        calls.append(verb)
        if verb == "prepare":
            ready.set()
            assert release.wait(4)
            return {"state": "READY"}
        result = dict(
            schema="factory.check.v1",
            verdict="PASS",
            scope="staged",
            task=None,
            elapsed_ms=12,
            lanes=[],
            snapshot={"change_sha256": "a" * 64},
            release_approval=False,
        )
        return dict(result, receipt_sha256=compat_sha(result))

    with ThreadPoolExecutor(max_workers=1) as pool:
        pilot = LiveAssistant(tmp_path, directory, "terminal", request, pool, index)
        pilot.status()
        pilot.status(now=10**12)
        assert ready.wait(3)
        preparing = pilot.status()
        assert preparing["state"] == "PREPARING" and preparing["queued"] is False
        assert preparing["elapsed_ms"] >= 0
        assert live_view_snapshot(tmp_path)["daily_check"] is None
        assert pilot.recheck()
        assert not pilot.recheck()
        queued = pilot.status()
        index.write_bytes(b"queued while the index changed")
        release.set()
        pilot.pending.result(timeout=4)
        assert queued["state"] == "CHECKING" and queued["queued"] is True
        assert queued["elapsed_ms"] >= 0
        assert calls == ["prepare", "check"]
        assert pilot.status() == {"state": "CHECKED"}
        assert live_view_snapshot(tmp_path)["daily_check"]["verdict"] == "PASS"
        index.write_bytes(b"changed")
        assert pilot.status()["state"] == "WAITING"
        assert pilot.status(now=10**12, foreground=True)["state"] == "DEFERRED"
        assert pilot.status(now=10**12)["state"] == "WAITING"
        assert calls == ["prepare", "check"]
        assert len(live_view_snapshot(tmp_path)["operations"]) == 1
        index.write_bytes(b"later edit")
        assert pilot.status()["state"] == "WAITING"
        pilot.status(now=10**12)
        pilot.pending.result(timeout=4)
        assert calls == ["prepare", "check", "prepare"]


def test_live_assist_denies_arbitrary_actions(tmp_path, monkeypatch):
    import http.client
    from threading import Thread
    from http.server import ThreadingHTTPServer
    from factoryline.studio import _AssistedActivityHandler
    from types import SimpleNamespace

    actions = []
    assistant = SimpleNamespace(
        recheck=lambda: actions.append("staged") or True,
        status=lambda **kwargs: {"state": "WAITING"},
    )
    handler = type(
        "Isolated",
        (_AssistedActivityHandler,),
        dict(studio_root=tmp_path, studio_token="only-local", assistant=assistant),
    )
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        conn = http.client.HTTPConnection(*server.server_address, timeout=4)
        origin = "http://127.0.0.1:" + str(server.server_port)
        headers = {
            "Origin": origin,
            "X-Factory-Studio-Token": "only-local",
            "Sec-Fetch-Site": "same-origin",
        }
        path = "/api/live/recheck"
        try:
            from factoryline.cli_studio import _activity_url
            from factoryline.live_activity import write_live_record

            write_live_record(tmp_path / "viewer.json", {"port": server.server_port})
            assert _activity_url(tmp_path, tmp_path) is None
            for auth, expected in (({}, 403), (headers, 200)):
                conn.request("GET", "/api/live/context", headers=auth)
                response = conn.getresponse()
                assert response.status == expected
                body = json.loads(response.read())
                if expected == 200:
                    assert body["state"] == "unavailable"
                    assert str(tmp_path) not in str(body)
            for h, body, url in [
                ({}, None, path),
                ({"Origin": "null"}, None, path),
                ({"X-Factory-Studio-Token": "wrong"}, None, path),
                ({"Sec-Fetch-Site": "cross-site"}, None, path),
                ({}, b"project --options", path),
                ({}, None, path + "?command=run"),
            ]:
                actual = headers | h if (h or body or url != path) else {}
                conn.request("POST", url, body=body, headers=actual)
                response = conn.getresponse()
                assert response.status in (403, 405)
                response.read()
            assert actions == []
            conn.request("POST", path, headers=headers)
            response = conn.getresponse()
            assert response.status == 202 and actions == ["staged"]
            assert "frame-ancestors 'none'" in response.getheader(
                "Content-Security-Policy"
            )
            response.read()
            monkeypatch.setattr("factoryline.studio._viewer_outdated", lambda: True)
            for method, endpoint in (("POST", path), ("GET", "/api/live")):
                conn.request(method, endpoint, headers=headers)
                response = conn.getresponse()
                assert response.status == 409
                assert json.loads(response.read())["code"] == "VIEWER_OUTDATED"
            assert actions == ["staged"]
        finally:
            conn.close()
            server.shutdown()
            thread.join(timeout=2)


def test_tracker_studio_guided_user_sign_in():
    from factoryline.studio import _linear_integration_html

    api = pytest.importorskip("playwright.sync_api")
    seen = []
    team, state = "a" * 36, "b" * 36

    def serve(route):
        request = route.request
        if request.method == "GET":
            return route.fulfill(
                content_type="text/html", body=_linear_integration_html("fixture")
            )
        assert request.headers["x-factory-studio-token"] == "fixture"
        data = request.post_data_json
        seen.append(data)
        if data.get("provider") == "jira" and data["action"] == "status":
            return route.fulfill(status=409, json={"code": "JIRA_SETUP_REQUIRED"})
        route.fulfill(
            json={
                "status": {"state": "CONNECTED", "connection": "work"},
                "destinations": {
                    "state": "DESTINATIONS",
                    "choices": [
                        {
                            "team": team,
                            "completed_state": state,
                            "label": "<img src=x> → Shipped",
                        }
                    ],
                },
                "preview": {
                    "state": "PREVIEW",
                    "track": 1,
                    "head": "abc",
                    "receipt": "proposed.json",
                },
                "connect": {"state": "AUTHORIZED"},
                "web-import": {
                    "state": "IMPORTED",
                    "issue": "APP-7",
                    "receipt": "ticket.json",
                },
            }[data["action"]]
        )

    with api.sync_playwright() as engine:
        if not Path(engine.chromium.executable_path).is_file():
            pytest.skip("Chromium unavailable")
        browser = engine.chromium.launch()
        page = browser.new_page(viewport={"width": 360, "height": 820})
        page.route("http://studio.test/**", serve)
        page.goto("http://studio.test/integrations")
        page.click("#load-destinations")
        page.select_option("#destination", index=1)
        assert not page.locator("#choice img").count()
        page.click("#preview-submit")
        api.expect(page.locator("#receipt")).to_have_text("proposed.json")
        assert seen[-1]["team"] == team and seen[-1]["completed_state"] == state
        page.fill("#ticket", "APP-11")
        page.fill("#alias", "other")
        api.expect(page.locator("#ticket")).to_have_value("")
        api.expect(page.locator("#team")).to_have_value("")
        api.expect(page.locator("#load-destinations")).to_be_disabled()
        page.click('[data-provider="jira"]')
        api.expect(page.locator("#jira-state")).to_contain_text("Use Connect Jira")
        page.click("#jira-connect")
        api.expect(page.locator("#jira-state")).to_contain_text("Sign-in finished")
        api.expect(page.locator("#sync-section")).to_be_hidden()
        page.fill("#ticket", "https://team.atlassian.net.evil/browse/APP-7")
        page.click("#ticket-form button")
        api.expect(page.locator("#outcome")).to_contain_text("Paste the Jira Cloud")
        api.expect(page.locator("#outcome")).to_have_attribute("data-tone", "error")
        api.expect(page.locator("#proof-info")).to_be_hidden()
        assert seen[-1] == {"provider": "jira", "action": "connect"}
        page.fill("#ticket", "https://team.atlassian.net/browse/app-7")
        page.click("#ticket-form button")
        api.expect(page.locator("#receipt")).to_have_text("ticket.json")
        api.expect(page.locator("#outcome")).to_have_attribute("data-tone", "done")
        api.expect(page.locator("#proof-info summary")).to_have_text("Receipt path")
        assert seen[-1] == {
            "provider": "jira",
            "action": "web-import",
            "tenant": "team",
            "issue": "APP-7",
            "criteria": [],
        }
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.click('[data-provider="linear"]')
        api.expect(page.locator("#receipt")).to_have_text("")
        api.expect(page.locator("#ticket")).to_have_value("")
        browser.close()


def _intake_round(root, draft, action="answer", **fields):
    from factoryline.studio import product_grill_from_studio

    return product_grill_from_studio(
        root,
        dict(
            action=f"product-grill-{action}",
            session_path=draft["session"]["path"],
            session_sha256=draft["session"]["session_sha256"],
            **fields,
        ),
    )


def test_studio_specline_return_link_answer_confirmation_and_resume(tmp_path):
    from test_product_missions import PRD
    from factoryline.studio import product_grill_from_studio

    original = PRD.split("Scenario: [REQ-EXPORT]", 1)[0].replace(
        "[REQ-LOGIN, REQ-DASH] ", ""
    )
    draft = product_grill_from_studio(
        tmp_path,
        dict(action="product-grill-start", name="export", prompt=original, mode="deep"),
    )
    link = draft["questions"][0]
    assert link["gap_code"] == "SPEC_LINK"
    assert link["options"] == ["REQ-LOGIN", "REQ-DASH", "REQ-EXPORT"]
    with pytest.raises(StudioRequestError, match="ANSWER_INVALID"):
        _intake_round(
            tmp_path,
            draft,
            answers=[dict(question_id=link["id"], answer="REQ-UNKNOWN")],
        )
    linked = _intake_round(
        tmp_path,
        draft,
        answers=[dict(question_id=link["id"], answer="REQ-LOGIN, REQ-DASH")],
    )
    (question,) = linked["questions"]
    assert question["target"] == "REQ-EXPORT"
    assert question["return_to"] == "intake_grill"
    assert _intake_round(tmp_path, linked, "resume")["questions"] == [question]
    with pytest.raises(StudioRequestError, match="PRD_UNRESOLVED"):
        _intake_round(tmp_path, linked, "confirm", confirmed=True)
    with pytest.raises(StudioRequestError, match="QUESTION_ID_INVALID"):
        _intake_round(
            tmp_path,
            linked,
            answers=[dict(question_id=link["id"], answer="REQ-EXPORT")],
        )
    for bad in (
        "do it",
        "Then ready\nGiven A\nWhen B",
        "Given A\nWhen B\nThen C\n## Scope",
    ):
        with pytest.raises(StudioRequestError, match="ANSWER_INVALID"):
            _intake_round(
                tmp_path, linked, answers=[dict(question_id=question["id"], answer=bad)]
            )
    revised = _intake_round(
        tmp_path,
        linked,
        answers=[
            dict(
                question_id=question["id"],
                answer="Given a selected signal\nWhen the operator exports\nThen the local report includes the signal ID",
            )
        ],
    )
    assert revised["source_sha256"] != linked["source_sha256"]
    assert revised["status"] == "ready_for_confirmation"
    assert not revised["implementation_authorized"]
    assert _intake_round(tmp_path, draft, "resume")["source_text"] == original
    confirmed = _intake_round(tmp_path, revised, "confirm", confirmed=True)[
        "confirmation"
    ]
    payload = product_grill_from_studio(
        tmp_path,
        dict(
            action="product-guided-compile",
            confirmation_path=confirmed["path"],
            confirmation_sha256=confirmed["sha256"],
        ),
    )
    assert payload["guided_source_sha256"] == revised["source_sha256"]
    assert payload["mission"]["approval_state"] == "required_before_execution"
    assert len(payload["mission"]["task_packet"]["acceptance_examples"]) == 1


def test_specline_strict_returns_vague_intent_to_grill(tmp_path):
    pytest.importorskip("specline.strict_lint")
    from test_product_missions import PRD
    from factoryline.studio import product_grill_from_studio

    request = PRD.replace(
        "must export an audit report", "must quickly export an audit report"
    )
    draft = product_grill_from_studio(
        tmp_path,
        dict(
            action="product-grill-start", name="latency", prompt=request, mode="quick"
        ),
    )
    (question,) = draft["questions"]
    assert (
        question["gap_code"] == "SPEC_INTENT" and "S_VAGUE_TERM" in question["prompt"]
    )
    assert not (tmp_path / "specs").exists()
    revised = _intake_round(
        tmp_path,
        draft,
        answers=[
            dict(
                question_id=question["id"],
                answer="The system shall emit the audit report in 2 seconds.",
            )
        ],
    )
    assert revised["status"] == "ready_for_confirmation"
    assert revised["source_text"].count("REQ-EXPORT:") == 1
    assert "quickly" not in revised["source_text"]
    assert not revised["implementation_authorized"]


def test_shared_scenario_strict_rejection_holds_both_owners_and_preserves_other_steps(
    tmp_path,
):
    pytest.importorskip("specline.strict_lint")
    from test_product_missions import PRD
    from factoryline.studio import product_grill_from_studio
    from factoryline.product_missions import _pending_intent, analyze_product_text

    request = PRD.replace(
        "highest-priority signal is visible", 'label "undeclared mode" is visible'
    )
    draft = product_grill_from_studio(
        tmp_path,
        dict(action="product-grill-start", name="cases", prompt=request, mode="deep"),
    )
    (question,) = draft["questions"]
    assert question["gap_code"] == "SPEC_SCENARIO" and question["target"] == "AC-001"
    assert _pending_intent(analyze_product_text(request, "product.md")) == {
        "REQ-LOGIN",
        "REQ-DASH",
    }
    answered = _intake_round(
        tmp_path,
        draft,
        answers=[
            dict(
                question_id=question["id"],
                answer="Given an operator\nWhen the dashboard opens\nThen prioritized signals appear",
            )
        ],
    )
    assert "undeclared mode" not in answered["source_text"]
    assert "Then the local report contains" in answered["source_text"]
    assert answered["status"] == "ready_for_confirmation"


def test_studio_grill_plans_only_a_confirmed_independent_slice(tmp_path):
    from test_product_missions import PRD
    from factoryline.studio import product_grill_from_studio

    prompt = PRD.replace("[REQ-LOGIN, REQ-DASH]", "[REQ-DASH]")
    draft = product_grill_from_studio(
        tmp_path,
        dict(action="product-grill-start", name="report", prompt=prompt, mode="deep"),
    )
    ready = draft["ready_slice"]
    assert ready["requirements"] == ["REQ-EXPORT"]
    assert ready["pending"] == ["REQ-DASH", "REQ-LOGIN"]
    with pytest.raises(StudioRequestError, match="CONFIRMATION_REQUIRED"):
        _intake_round(
            tmp_path, draft, "plan-slice", slice_id=ready["id"], confirmed=False
        )
    with pytest.raises(StudioRequestError, match="SLICE_UNAVAILABLE"):
        _intake_round(tmp_path, draft, "plan-slice", slice_id="wrong", confirmed=True)
    plan = _intake_round(
        tmp_path, draft, "plan-slice", slice_id=ready["id"], confirmed=True
    )
    assert plan["mission"]["slice_id"] == ready["id"]
    assert (
        plan["graph"]["bindings"]["planning_session_sha256"]
        == draft["session"]["session_sha256"]
    )
    assert not plan["implementation_authorized"]
    assert plan["mission"]["approval_state"] == "required_before_execution"
    assert _intake_round(tmp_path, draft, "resume")["questions"] == draft["questions"]
    with pytest.raises(StudioRequestError, match="PRD_UNRESOLVED"):
        _intake_round(tmp_path, draft, "confirm", confirmed=True)


@pytest.mark.parametrize("auto_panel", [True, False])
def test_static_scan_cli_publishes_only_explicit_scope(
    tmp_path, monkeypatch, capsys, auto_panel
):
    from factoryline import cli_bootstrap, live_activity as live

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FACTORY_LIVE_OPERATION", raising=False)
    monkeypatch.setenv("FACTORY_LIVE_HOST", "codex")
    monkeypatch.setenv("FACTORY_LIVE_APP", "scope-check")
    root = tmp_path / "sample"
    root.mkdir()
    (root / "app.py").write_text("def ready(): return True\n", encoding="utf8")
    viewing = tmp_path
    if auto_panel:
        from factoryline import cli_studio

        viewing = root
        monkeypatch.setattr(cli_bootstrap, "_auto_panel", lambda *_: "vscode")
        monkeypatch.setattr(cli_studio, "present_live", lambda *_: None)
    directory = live.live_directory(viewing, create=True)
    live.write_live_record(directory / "viewer.json", {"port": 4567})
    for strict in (False, True):
        args = [
            "scan",
            "--root",
            "sample",
            "--static-only",
            "--no-fast-checks",
            "--json",
        ]
        if strict:
            args.append("--require-complete")
        code = cli_bootstrap.main(args)
        result = json.loads(capsys.readouterr().out)
        assert code == (2 if strict else 0)
        assert result["verdict"] == "INCOMPLETE"
        view = live.live_view_snapshot(viewing)["operations"][0]
        assert view["verdict"] == ("INCOMPLETE" if strict else "STATIC_CLEAN")


def test_prestige_missing_file_retries_stay_bound_across_creation(tmp_path):
    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)

    def finish(args, code):
        target = live.retry_target(tmp_path, "prestige", args[0], args)
        live.LiveOperation(
            directory, "prestige", args[0], "codex", target=target
        ).record(status="finished", exit_code=code)
        return live.live_view_snapshot(tmp_path)

    strict = ["critique", "screen.html", "--strict"]
    failed = finish(strict, 1)
    assert failed["issue_history"][0]["target_sha256"]
    (tmp_path / "screen.html").write_text("<main>Ready</main>", encoding="utf8")
    assert (
        finish(["critique", "different.html", "--strict"], 0)["focus"]["situation"]
        == "ATTENTION"
    )
    assert finish(strict[:-1], 0)["resolved_commands"] == 0
    fixed = finish(strict, 0)
    assert fixed["resolved_commands"] == 1 and fixed["focus"]["situation"] == "IDLE"
    assert "screen.html" not in json.dumps(fixed)
    live.LiveOperation(directory, "prestige", "challenge", "codex").record(
        status="finished", exit_code=1
    )
    assert finish(strict, 0)["focus"]["situation"] == "ATTENTION"
    history = finish(["challenge", "screen.html"], 0)
    assert history["issue_history"][0]["history_only"]
    assert not history["issue_history"][0]["resolved"]
    assert history["resolved_commands"] == 1 and history["focus"]["situation"] == "IDLE"

    def data(file):
        return live.retry_target(
            tmp_path, "factory", "audit", ["audit", "data", "--file", file]
        )

    assert data("a.csv") and data("a.csv") != data("b.csv")


def test_live_completed_review_supersedes_only_exact_staged_scan_timeout(
    tmp_path, monkeypatch
):
    from factoryline import live_activity as live

    advice = live.REPAIR_ACTIONS["staged_latency"]
    assert "--budget 300" not in advice
    assert "--watch" in advice and "coverage" in advice
    panel = (
        Path(live.__file__).with_name("studio_live.html").read_text(encoding="utf-8")
    )
    assert "--budget 300" not in panel
    directory = live.live_directory(tmp_path, create=True)

    def finish(verdict, lanes, repair=None, scope="staged", legacy=False):
        op = live.LiveOperation(directory, "factory", "check", "codex", target=scope)
        review = dict(
            priority="performance",
            repair=repair,
            lenses={
                k: {"state": "checked"}
                for k in ("correctness", "security", "performance", "ux", "reliability")
            },
        )
        live.write_live_record(
            op.path.with_suffix(".daily"),
            dict(
                verdict=verdict,
                receipt_sha256="a" * 64,
                elapsed_ms=30,
                lanes=lanes,
                scope="staged",
                review=review,
            ),
        )
        op.record(
            status="finished", exit_code=0 if legacy else live.check_exit_code(verdict)
        )
        return live.live_view_snapshot(tmp_path)

    finish("INCOMPLETE", 0, "staged_latency")
    assert finish("WARN", 1)["focus"]["situation"] == "ATTENTION"
    assert finish("PASS", 1)["resolved_commands"] == 1

    finish("INCOMPLETE", 0, "staged_latency", legacy=True)
    assert finish("WARN", 1, scope="other")["focus"]["situation"] == "ATTENTION"
    assert finish("WARN", 0)["focus"]["situation"] == "ATTENTION"
    view = finish("WARN", 1)
    assert view["focus"]["situation"] == "GAPS"
    assert view["resolved_commands"] == 1
    assert view["issue_history"][0]["history_only"]
    assert view["daily_check"]["verdict"] == "WARN"
    finish("BLOCK", 1)
    finish("INCOMPLETE", 0, "staged_latency")
    assert finish("WARN", 1)["focus"]["situation"] == "ATTENTION"
    monkeypatch.setattr(live, "OPERATION_LIMIT", 2)
    for _ in range(5):
        live.LiveOperation(directory, "forge", "qa", "codex").record(
            status="finished", exit_code=0
        )
    history = live.live_view_snapshot(tmp_path)
    assert history["focus"]["situation"] == "ATTENTION"
    assert any(r["verdict"] == "BLOCK" for r in history["issue_history"])


def _scan_lane(**changes):
    lane = dict(
        lane="scan",
        state="REVIEW",
        complete=True,
        audited=3,
        static_findings=0,
        leads=0,
        pattern_state="OK",
        pattern_files=0,
        pattern_matches=0,
        omitted=0,
        review_index={"total": 0, "items": []},
        file_policy={"files": []},
    )
    return {**lane, **changes}


def _finish_check(
    root, verdict, lanes, *, scope="staged", target=None, head="c" * 40, **report
):
    """Record one check through the same path as the real command."""
    from factoryline import live_activity as live

    directory = live.live_directory(root, create=True)
    op = live.LiveOperation(
        directory,
        "factory",
        "check",
        report.pop("host", "claude"),
        target=target or scope,
    )
    repair = report.pop("repair", "static")
    body = dict(
        schema="factory.check.v1",
        scope=scope,
        task=report.pop("task", None),
        policy=report.pop("policy", "warn"),
        verdict=verdict,
        elapsed_ms=30,
        lanes=lanes,
        snapshot=dict(base="b" * 40, head=head, change_sha256="d" * 64, paths=[]),
        review=dict(
            priority=report.pop("priority", "security"),
            repair=repair,
            lenses={
                k: {"state": "checked"}
                for k in ("correctness", "security", "performance", "ux", "reliability")
            },
        ),
        **report,
    )
    body["receipt_sha256"] = live.compat_sha(body)
    live.record_daily_check(root, body, operation=op.path)
    op.record(status="finished", exit_code=live.check_exit_code(verdict))
    return live.live_view_snapshot(root)


_SCAN_TIMEOUT = dict(repair="staged_latency", timed_out_lane="scan")
_CHANGED = dict(repair="snapshot_changed", snapshot_changed=True)
_NO_FINDING_FAILURES = {
    "timeout": ("INCOMPLETE", [], dict(_SCAN_TIMEOUT)),
    "snapshot_changed": (
        "BLOCK",
        [_scan_lane()],
        dict(repair="snapshot_changed", snapshot_changed=True),
    ),
    "changed_before_scan": (
        "BLOCK",
        [],
        dict(repair="snapshot_changed", snapshot_changed=True),
    ),
}


def test_live_recheck_receipt_staged_digest_includes_gate_and_checks():
    from factoryline import live_activity as live

    report = dict(
        staged_scope={"kind": "git_index"},
        gate={"decision": "PASS"},
        fast_checks=dict(
            findings=[], patterns=dict(state="OK"), dependencies=dict(state="SKIPPED")
        ),
    )
    report["run_receipt_sha256"] = live.compat_sha(report)
    assert live._static_receipt_current(report)
    report["gate"]["decision"] = "BLOCK"
    assert not live._static_receipt_current(report)


@pytest.mark.parametrize(
    ("seconds", "budget"),
    [
        (None, 90),
        ("240", 90),
        (True, 90),
        (0, 90),
        (90, 90),
        (135, 135),
        (240, 240),
        (241, 241),
        (270, 270),
        (271, 270),
        (300, 270),
    ],
)
def test_live_recheck_cold_capture_budget(seconds, budget):
    from factoryline import cli_bootstrap as boot

    assert boot._staged_recheck_deadline(17, {"budget_seconds": seconds}) == 17 + budget


def test_live_recheck_cold_capture_includes_setup_time(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from factoryline import cli_bootstrap as boot

    ticks = iter([17, 42])
    monkeypatch.setattr(boot, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    current = {"snapshot": {"head": "head"}, "budget_seconds": 240}

    def verified(root, directory, options, deadline):
        assert deadline == 107
        assert boot.time.monotonic() == 42
        return {}, current, {"exit_code": 0}, None

    def capture(root, deadline, head, prior):
        assert deadline == 257
        raise ValueError("capture failed")

    monkeypatch.setattr(boot, "_recheck_input", verified)
    monkeypatch.setattr(boot, "_rescan_paths", capture)
    options = SimpleNamespace(recheck_receipt=("old", "current", "staged"))
    with pytest.raises(ValueError, match="capture failed"):
        boot.recheck_receipt(tmp_path, tmp_path, options)
    assert not list(tmp_path.glob("recheck-*.json"))


@pytest.mark.parametrize("drift", ["", "supporting_inputs", "supporting_head"])
def test_live_recheck_retains_only_committed_database_support(
    tmp_path, monkeypatch, drift
):
    from factoryline import cli_bootstrap as boot, cli_first_lap as lap, cli_ops
    from factoryline import cli_scan_delta, live_activity

    root = tmp_path.resolve()
    env = cli_ops._janitor_sandbox_git()

    def git(*args):
        return cli_ops._janitor_git(root, *args, env=env).decode().strip()

    git("init", "--template=")
    config = root / "factory.database.json"
    config.write_text(
        json.dumps(
            dict(
                schema="factory.database-context-config.v1",
                dialect="sqlite",
                migration_order=["schema.sql"],
            )
        ),
        encoding="utf-8",
    )
    (root / "schema.sql").write_bytes(b"CREATE TABLE sample (id INTEGER);\n")
    (root / "consumer.py").write_bytes(b"x = 1\n")
    git("add", ".")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-m",
        "test",
    )
    head = git("rev-parse", "HEAD")
    config.write_text("invalid uncommitted change", encoding="utf-8")
    git("add", "factory.database.json")
    original = git("write-tree")
    scope = dict(
        kind="git_index",
        captured=[{"path": "consumer.py"}],
        excluded=[],
        excluded_factory_paths=[],
        deleted_or_nonregular=[],
    )

    def check(stage, deadline, command, flags):
        assert (command, flags) == ("scan", "--staged")
        assert (
            cli_ops._janitor_git(
                stage, "diff", "--cached", "--name-only", env=env
            ).strip()
            == b"consumer.py"
        )
        target = root / "capture"
        target.mkdir()
        packets = [
            dict(path="consumer.py", sha256=hashlib.sha256(b"x = 1\n").hexdigest())
        ]
        (target / "consumer.py").write_bytes(b"x = 1\n")
        context = cli_scan_delta.staged_database_scope(
            stage, None, target, packets, cli_ops
        )
        assert sorted(context["supporting_inputs"]) == [
            "factory.database.json",
            "schema.sql",
        ]
        if drift:
            context[drift] = None
        return dict(
            context,
            staged_scope=dict(scope, captured=packets),
            gate=dict(decision="PASS"),
            text_integrity=dict(
                omitted_count=0, findings=[], unsupported_extensions=[]
            ),
            run_receipt_sha256="a" * 64,
            state="INCOMPLETE",
        )

    monkeypatch.setattr(lap, "_check_child", check)
    monkeypatch.setattr(live_activity, "_static_scope_clean", lambda _: True)
    args = (root, time.monotonic() + 30, head, dict(staged_scope=scope))
    if drift:
        with pytest.raises(ValueError, match="Database context changed"):
            boot._rescan_paths(*args)
    else:
        assert boot._rescan_paths(*args)["supporting_inputs"] == 2
    assert git("rev-parse", "HEAD") == head and git("write-tree") == original


def _staged_measurement_error(reason):
    from factoryline import live_activity as live

    state = "INCOMPLETE" if reason == "semantic_coverage" else "BLOCKED"
    packet = dict(path="component.py", sha256="a" * 64)
    report = dict(
        schema="factory.repo-scan.v1",
        scope="staged",
        state=state,
        verdict=state,
        gate=dict(
            decision="BLOCKED",
            failing=0,
            accepted=0,
            baseline=None,
            block=[],
            reasons=[reason],
        ),
        static_security=dict(
            state="INCOMPLETE" if state == "INCOMPLETE" else "INVALID", findings=[]
        ),
        text_integrity=dict(omitted_count=0, findings=[], unsupported_extensions=[]),
        file_policy=dict(leads=[packet.copy()]),
        staged_scope=dict(
            kind="git_index",
            captured=[packet],
            excluded=[],
            excluded_factory_paths=[],
            deleted_or_nonregular=[],
        ),
        deep_audit=None,
    )
    report["run_receipt_sha256"] = live.compat_sha(report)
    return report


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r.update(scope="full"),
        lambda r: r["gate"].update(reasons=["semantic_coverage", "other"]),
        lambda r: r["gate"].update(failing=1),
        lambda r: r["static_security"].update(findings=[{}]),
        lambda r: r["staged_scope"].update(excluded=["x.py"]),
        lambda r: r["file_policy"]["leads"][0].update(sha256="b" * 64),
        lambda r: r["text_integrity"].update(omitted_count=1),
        lambda r: r.update(source_partition="1/2"),
    ],
)
def test_live_recheck_rejects_other_failures_even_when_resealed(change):
    from factoryline import cli_bootstrap as boot, live_activity as live

    prior = _staged_measurement_error("semantic_coverage")
    change(prior)
    prior.pop("run_receipt_sha256")
    prior["run_receipt_sha256"] = live.compat_sha(prior)
    with pytest.raises(ValueError):
        boot._staged_recheck_kind(prior, dict(verdict="INCOMPLETE", exit_code=4), live)


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r.update(scope="workspace"),
        lambda r: r["staged_scope"].update(kind="committed_changes"),
        lambda r: r["gate"].update(accepted=1),
        lambda r: r["gate"].update(block=["x"]),
        lambda r: r["gate"].update(baseline="old"),
        lambda r: r["static_security"].update(sources=[]),
        lambda r: r["static_security"]["audit_coverage"].update(files_audited=2),
        lambda r: r["static_security"]["sources"][0].update(path="unrelated.py"),
        lambda r: r["gate"]["semantic_coverage"].update(partial_lanes=["database"]),
        lambda r: r["gate"]["semantic_coverage"].update(status="partial"),
        lambda r: r["file_policy"].update(files=[]),
        lambda r: r["file_policy"]["files"][0].update(sha256="e" * 64),
        lambda r: r["text_integrity"].update(unsupported_extensions=[".py"]),
        lambda r: r["gate"].update(reasons=["incomplete_coverage"]),
    ],
)
def test_live_recheck_rejects_unmeasured_replacement(change):
    from factoryline import cli_bootstrap as boot

    prior = _staged_measurement_error("audit_invalid")
    packets = prior["staged_scope"]["captured"]
    result = dict(
        scope="staged",
        staged_scope=dict(kind="git_index"),
        static_security=dict(
            sources=[packets[0].copy()], audit_coverage=dict(files_audited=1)
        ),
        file_policy=dict(files=[packets[0].copy()]),
        text_integrity=dict(unsupported_extensions=[]),
        gate=dict(
            semantic_coverage=dict(status="complete", partial_lanes=[]),
            reasons=[],
            failing=0,
            accepted=0,
            block=[],
            baseline=None,
        ),
    )
    boot._verify_repaired_inventory(prior, packets, result)
    change(result)
    with pytest.raises(ValueError):
        boot._verify_repaired_inventory(prior, packets, result)


@pytest.mark.parametrize(
    ("reason", "verdict", "code"),
    [
        ("semantic_coverage", "INCOMPLETE", 4),
        ("audit_invalid", "BLOCK", 2),
    ],
)
def test_live_recheck_staged_coverage_preserves_both_receipts(
    tmp_path, monkeypatch, reason, verdict, code
):
    from types import SimpleNamespace
    from factoryline import (
        cli_bootstrap as boot,
        cli_first_lap as lap,
        live_activity as live,
    )

    prior = _staged_measurement_error(reason)
    current = dict(snapshot=dict(head="d" * 40, base="e" * 40), receipt_sha256="f" * 64)
    row = dict(
        action="scan",
        brick="factory",
        host="codex",
        status="finished",
        receipt_sha256=prior["run_receipt_sha256"],
        target_sha256="b" * 64,
        verdict=verdict,
        exit_code=code,
    )
    monkeypatch.setattr(boot, "_recheck_input", lambda *a: (prior, current, row, None))
    monkeypatch.setattr(lap, "_check_snapshot", lambda *a: current["snapshot"])
    monkeypatch.setattr(
        boot,
        "_rescan_paths",
        lambda *a: dict(scan="9" * 64, captured="1" * 64, files=1),
    )
    directory = live.live_directory(tmp_path.resolve(), create=True)
    opts = SimpleNamespace(recheck_receipt=("old", "new", "staged"))
    assert boot.recheck_receipt(tmp_path, directory, opts) == 0
    stored = live.live_record(directory / f"recheck-{live._recheck_key(row)}.json")
    assert stored["release_approval"] is False
    assert (
        live._rechecked_scope(row, lambda _: stored)["rechecked_scope"]
        == "staged-coverage"
    )
    assert not live._rechecked_scope(dict(row, host="claude"), lambda _: stored)
    for field, value in (
        ("prior", "0" * 64),
        ("files", 0),
        ("target", "0" * 64),
        ("head", "0" * 40),
        ("current", "0" * 64),
        ("scan", row["receipt_sha256"]),
        ("reason", "other"),
        ("captured", "invalid"),
    ):
        edited = dict(stored, pins=dict(stored["pins"], **{field: value}))
        edited.pop("receipt_sha256")
        edited["evidence"] = live.compat_sha(edited["pins"])
        edited["receipt_sha256"] = live.compat_sha(edited)
        assert not live._rechecked_scope(row, lambda _: edited)


def test_live_recheck_receipt_preserves_original_mission_and_ui(tmp_path, monkeypatch):
    from factoryline import cli_bootstrap as boot, cli_first_lap as lap

    old = dict(missions=["feature"], snapshot=dict(base="b", paths=["page.html"]))
    monkeypatch.setattr(
        lap, "_check_snapshot", lambda *_: dict(base="b", head="h", paths=["x.py"])
    )
    monkeypatch.setattr(lap, "_check_policy", lambda *_: {})
    calls = []

    def bricks(request, deadline):
        calls.append(request[1:4])
        return dict(lanes=[dict(lane="assembly", state="PASS")], actions=[])

    monkeypatch.setattr(lap, "_bounded_bricks", bricks)
    result = boot._recheck_prerequisite(tmp_path, 123, "b", old, "assembly")
    assert calls == [[["feature"], True, "h"]]
    assert result["lanes"][0]["state"] == "PASS"


def test_live_recheck_receipt_requires_same_host_and_current_head(
    tmp_path, monkeypatch
):
    from factoryline import (
        cli_bootstrap as boot,
        cli_first_lap as lap,
        cli_studio,
        live_activity as live,
    )

    root = tmp_path.resolve()
    directory = live.live_directory(root, create=True)
    old = root / "old.json"
    current = root / "current.json"
    base = "a" * 40
    failed = dict(
        scope="pr",
        verdict="BLOCK",
        lanes=[],
        actions=[
            "Proof needs a clean worktree matching the snapshot and a committed base."
        ],
    )
    failed["receipt_sha256"] = live.compat_sha(failed)
    live.write_live_record(old, failed)
    target = live.retry_target(
        root, "factory", "check", ["check", "--root", ".", "--since", base]
    )
    row = dict(
        schema=live.OPERATION_SCHEMA,
        brick="factory",
        action="check",
        host="claude",
        status="finished",
        started_at="2025-01-01T00:00:00+00:00",
        heartbeat_at="2025-01-01T00:00:01+00:00",
        verdict="BLOCK",
        exit_code=2,
        target_sha256=live.compat_sha(target),
        receipt_sha256=failed["receipt_sha256"],
    )
    live.write_live_record(directory / "attention-x.json", row)
    current_snapshot = dict(
        base=base, head="c" * 40, paths=["one.py"], change_sha256="d" * 64
    )
    report = dict(
        scope="pr", verdict="WARN", snapshot=current_snapshot, lanes=[_scan_lane()]
    )
    report["receipt_sha256"] = live.compat_sha(report)
    live.write_live_record(current, report)
    live.write_live_record(
        directory / "operation-0001.json",
        dict(
            row,
            exit_code=0,
            started_at="2025-01-02T00:00:00+00:00",
            heartbeat_at="2025-01-02T00:00:01+00:00",
            receipt_sha256=report["receipt_sha256"],
            verdict="WARN",
        ),
    )
    monkeypatch.setattr(
        live, "_daily_summary", lambda *args: dict(report, clean_commit=True)
    )
    options, _ = cli_studio._live_options(
        ["--host", "codex", "--recheck-receipt", str(old), str(current), base]
    )
    monkeypatch.setattr(lap, "_check_snapshot", lambda *_: current_snapshot)
    with pytest.raises(ValueError, match="workspace and host"):
        boot.recheck_receipt(root, directory, options)
    options.host = "claude"
    monkeypatch.setattr(
        lap, "_check_snapshot", lambda *_: dict(current_snapshot, head="f" * 40)
    )
    with pytest.raises(ValueError, match="clean HEAD"):
        boot.recheck_receipt(root, directory, options)
    assert not list(directory.glob("recheck-*.json"))
    monkeypatch.setattr(lap, "_check_snapshot", lambda *_: current_snapshot)
    assert boot.recheck_receipt(root, directory, options) == 0
    assert len(list(directory.glob("recheck-*.json"))) == 1


def test_live_recheck_refuses_other_failures_and_incomplete_coverage():
    from factoryline.cli_bootstrap import _failed_prerequisite, _staged_rechecked

    dirty = "Proof needs a clean worktree matching the snapshot and a committed base."
    block = dict(scope="pr", verdict="BLOCK", lanes=[], actions=[dirty])
    assert _failed_prerequisite(block) == "snapshot"
    assert not _failed_prerequisite(dict(block, actions=[dirty, "unresolved"]))
    assert not _failed_prerequisite(dict(block, lanes=[{"lane": "scan"}]))
    assert not _failed_prerequisite(dict(block, verdict="INCOMPLETE"))
    assembly = dict(
        block,
        missions=["app"],
        lanes=[dict(lane="assembly", feature="app", state="BLOCK")],
        actions=["Refresh app evidence. Run factory verify app --strict-release."],
    )
    assert _failed_prerequisite(assembly) == "assembly"
    assert not _failed_prerequisite(dict(assembly, missions=["different"]))
    assert not _failed_prerequisite(dict(assembly, task="fix"))
    packets = [{"path": "one.py", "sha256": "b" * 64}]
    scan = dict(
        staged_scope=dict(
            captured=packets,
            excluded=[],
            excluded_factory_paths=[],
            deleted_or_nonregular=[],
        ),
        text_integrity=dict(omitted_count=0, findings=[]),
        gate=dict(decision="PASS"),
    )
    from factoryline.cli_bootstrap import _recheck_diagnostic

    incomplete = dict(
        scan,
        state="INCOMPLETE",
        static_security={
            "findings": [{"message": "private row"}],
            "database_context": {"gaps": ["private table name"]},
            "audit_coverage": {"files_discovered": 2, "files_audited": 1},
        },
    )
    reason = _recheck_diagnostic(incomplete, packets)
    assert "files=1/2" in reason and "findings=1" in reason
    assert "database gaps=1" in reason and "static clean=False" in reason
    assert "private" not in reason and "one.py" not in reason
    assert "capture=changed" in _recheck_diagnostic(incomplete, [])
    assert _staged_rechecked(scan, packets)
    assert not _staged_rechecked(scan, [])
    assert not _staged_rechecked(dict(scan, gate={"decision": "BLOCK"}), packets)
    assert not _staged_rechecked(
        dict(scan, text_integrity={"omitted_count": 1}), packets
    )
    scan["staged_scope"]["excluded"] = ["lost.py"]
    assert not _staged_rechecked(scan, packets)


def test_live_recheck_is_history_only_and_bound_to_original(tmp_path):
    from factoryline import live_activity as live
    from factoryline.proof_delta_telemetry import _recheck_key

    original = dict(
        schema=live.OPERATION_SCHEMA,
        brick="factory",
        action="check",
        host="codex",
        status="finished",
        started_at="2026-01-01T01:00:00+00:00",
        heartbeat_at="2026-01-01T01:00:02+00:00",
        target_sha256="1" * 64,
        receipt_sha256="2" * 64,
        verdict="BLOCK",
        exit_code=2,
    )
    path = tmp_path / "attention-a.json"
    live.write_live_record(path, original)

    def project(i):
        row = live._display_operation(str(path), i, 0).copy()
        live._command_activity([row])
        return row

    assert not project(1).get("history_only")
    pin = _recheck_key(original)
    proof = dict(
        schema="factory.live-recheck.v1",
        original=pin,
        scope="snapshot",
        head="a" * 40,
        current_check="3" * 64,
        evidence="4" * 64,
        release_approval=False,
    )
    marker = tmp_path / f"recheck-{pin}.json"
    live.write_live_record(marker, proof)
    assert not project(2).get("history_only")
    live.write_live_record(marker, dict(proof, receipt_sha256=live.compat_sha(proof)))
    row = project(3)
    assert row["history_only"] and row["superseded"] and not row["resolved"]
    assert row["verdict"] == "BLOCK" and not live._successful_retry(row)
    for i, key in enumerate(
        ["target_sha256", "host", "receipt_sha256", "started_at"], 4
    ):
        live.write_live_record(path, {**original, key: "c" * 64})
        assert not project(i).get("history_only")


@pytest.mark.parametrize("name", _NO_FINDING_FAILURES)
def test_live_clean_committed_check_supersedes_a_failure_without_findings(
    tmp_path, name
):
    verdict, lanes, extra = _NO_FINDING_FAILURES[name]
    assert (
        _finish_check(tmp_path, verdict, lanes, **extra)["focus"]["situation"]
        == "ATTENTION"
    )
    view = _finish_check(tmp_path, "WARN", [_scan_lane()], scope="pr")
    old = view["issue_history"][0]
    assert old["history_only"] and old["superseded"]
    # It never becomes a pass or earns recovery credit.
    assert not old["resolved"] and view["resolved_commands"] == 0
    assert view["focus"]["situation"] == "GAPS"
    # A later failure is judged on its own.
    assert (
        _finish_check(tmp_path, verdict, lanes, **extra)["focus"]["situation"]
        == "ATTENTION"
    )


@pytest.mark.parametrize(
    "verdict,lanes,extra",
    [
        ("BLOCK", [_scan_lane(review_index={"total": 1, "items": [None]})], {}),
        ("BLOCK", [_scan_lane(static_findings=1)], {}),
        ("BLOCK", [_scan_lane(leads=1)], {}),
        ("BLOCK", [_scan_lane(), {"lane": "red_team", "state": "BLOCK"}], {}),
        ("BLOCK", [{"lane": "dependencies", "state": "BLOCK"}], {}),
        ("BLOCK", [], {}),
        # A proof that could not run raises after the scan lane was recorded.
        ("BLOCK", [_scan_lane()], {}),
        ("INCOMPLETE", [_scan_lane()], dict(timed_out_lane="first-proof")),
        ("BLOCK", [_scan_lane(state="BLOCK")], _CHANGED),
        ("BLOCK", [_scan_lane(workers="review_required")], _CHANGED),
        ("BLOCK", [_scan_lane(file_policy={"leads": [{}]})], _CHANGED),
        ("BLOCK", [_scan_lane(text_integrity={"findings": [{}]})], _CHANGED),
        ("BLOCK", [_scan_lane(static_findings=1)], _CHANGED),
        ("INCOMPLETE", [], dict(_SCAN_TIMEOUT, policy="block")),
        ("BLOCK", [_scan_lane()], dict(_CHANGED, policy="block")),
        (
            "BLOCK",
            [_scan_lane()],
            dict(_CHANGED, required_security=["dependencies"]),
        ),
        (
            "BLOCK",
            [_scan_lane()],
            dict(_CHANGED, security_controls={"missing_required": ["red_team"]}),
        ),
        ("BLOCK", [_scan_lane()], dict(_CHANGED, task="fix")),
    ],
)
def test_live_clean_committed_check_never_hides_a_real_failure(
    tmp_path, verdict, lanes, extra
):
    _finish_check(tmp_path, verdict, lanes, **extra)
    view = _finish_check(tmp_path, "WARN", [_scan_lane()], scope="pr")
    assert view["focus"]["situation"] == "ATTENTION"
    assert not view["issue_history"][0].get("superseded")


@pytest.mark.parametrize(
    "verdict,lanes,extra",
    [
        ("WARN", [_scan_lane()], dict(scope="staged", target="elsewhere")),
        ("NO_CHANGES", [], dict(scope="pr")),
        ("WARN", [], dict(scope="pr")),
        ("WARN", [_scan_lane(complete=False)], dict(scope="pr")),
        ("WARN", [_scan_lane(audited=0)], dict(scope="pr")),
        ("WARN", [_scan_lane(omitted=1)], dict(scope="pr")),
        ("WARN", [_scan_lane(static_findings=1)], dict(scope="pr")),
        ("WARN", [_scan_lane(leads=1)], dict(scope="pr")),
        ("WARN", [_scan_lane(pattern_matches=1)], dict(scope="pr")),
        ("WARN", [_scan_lane(pattern_state="INCOMPLETE")], dict(scope="pr")),
        ("WARN", [_scan_lane(pattern_state=None)], dict(scope="pr")),
        ("WARN", [_scan_lane(file_policy={"leads": [{}]})], dict(scope="pr")),
        ("WARN", [_scan_lane(file_policy={"gaps": [{}]})], dict(scope="pr")),
        ("WARN", [_scan_lane(text_integrity={"findings": [{}]})], dict(scope="pr")),
        ("WARN", [_scan_lane(text_integrity={"omitted_count": 1})], dict(scope="pr")),
        ("WARN", [_scan_lane(), {"lane": "x", "state": "WARN"}], dict(scope="pr")),
        ("WARN", [_scan_lane()], dict(scope="pr", snapshot_changed=True)),
        ("INCOMPLETE", [_scan_lane()], dict(scope="pr")),
    ],
)
def test_live_only_a_complete_clean_committed_check_supersedes(
    tmp_path, verdict, lanes, extra
):
    _finish_check(tmp_path, "INCOMPLETE", [], **_SCAN_TIMEOUT)
    view = _finish_check(tmp_path, verdict, lanes, **extra)
    assert not view["issue_history"][-1].get("superseded")
    assert view["focus"]["situation"] == "ATTENTION"


def _older_check(patch, *args, **kwargs):
    """Record a check the way versions without the supersede flags did."""
    from factoryline import live_activity as live

    with patch.context() as older:
        older.setattr(live, "_supersede_flags", lambda _report: {})
        return _finish_check(*args, **kwargs)


def _roll_over(root, monkeypatch):
    """Push every earlier record out of the rolling history."""
    from factoryline import live_activity as live

    monkeypatch.setattr(live, "OPERATION_LIMIT", 2)
    for _ in range(4):
        live.LiveOperation(live.live_directory(root), "forge", "qa", "claude").record(
            status="finished", exit_code=0
        )
    return live.live_view_snapshot(root)["focus"]["situation"]


# A timeout whose cause is unknown, unlike the known scan timeout above.
_UNEXPLAINED = dict(repair=None)


@pytest.mark.parametrize("scope", ["pr", "staged"])
def test_live_same_content_rerun_supersedes_its_own_timeout(
    tmp_path, monkeypatch, scope
):
    timeout = (tmp_path, "INCOMPLETE", [])
    view = _older_check(monkeypatch, *timeout, scope=scope, **_UNEXPLAINED)
    assert view["focus"]["situation"] == "ATTENTION"
    view = _finish_check(tmp_path, "WARN", [_scan_lane()], scope=scope)
    old = view["issue_history"][0]
    assert old["superseded"] and old["history_only"] and not old["resolved"]
    assert view["resolved_commands"] == 0 and view["focus"]["situation"] == "GAPS"
    # The answer survives after both records leave the rolling history.
    assert _roll_over(tmp_path, monkeypatch) != "ATTENTION"
    # A new timeout is judged on its own.
    view = _older_check(monkeypatch, *timeout, scope=scope, **_UNEXPLAINED)
    assert view["focus"]["situation"] == "ATTENTION"


@pytest.mark.parametrize(
    "first,second",
    [
        ({}, dict(head="e" * 40)),
        ({}, dict(target="elsewhere")),
        ({}, dict(lanes=[_scan_lane(review_index={"total": 1, "items": [None]})])),
        ({}, dict(lanes=[_scan_lane(static_findings=1)])),
        ({}, dict(lanes=[_scan_lane(complete=False)])),
        ({}, dict(lanes=[_scan_lane(audited=0)])),
        ({}, dict(lanes=[_scan_lane(pattern_state="ERROR")])),
        ({}, dict(lanes=[_scan_lane(text_integrity={"omitted_count": 4})])),
        ({}, dict(lanes=[_scan_lane(omitted=1)])),
        ({}, dict(lanes=[])),
        ({}, dict(lanes=[_scan_lane(), {"lane": "x", "state": "WARN"}])),
        ({}, dict(verdict="INCOMPLETE")),
        (dict(verdict="BLOCK", lanes=[_scan_lane()]), {}),
        (dict(verdict="BLOCK"), {}),
        (dict(lanes=[_scan_lane()]), {}),
    ],
)
def test_live_same_content_rerun_never_hides_anything_else(
    tmp_path, monkeypatch, first, second
):
    def fields(verdict, lanes, changes):
        base = dict(verdict=verdict, lanes=lanes, scope="staged", **_UNEXPLAINED)
        return base | changes

    _finish_check(tmp_path, **fields("INCOMPLETE", [], first))
    view = _finish_check(tmp_path, **fields("WARN", [_scan_lane()], second))
    assert view["focus"]["situation"] == "ATTENTION"
    assert not view["issue_history"][-1].get("superseded")
    assert _roll_over(tmp_path, monkeypatch) == "ATTENTION"


@pytest.mark.parametrize(
    "case",
    [
        "same",
        "changed",
        "strict",
        "finding",
        "unprepared",
        "policy",
        "unexplained",
        "other_host",
        "required",
    ],
)
@pytest.mark.parametrize("archived", [True, False])
def test_live_prepared_watch_answers_only_matching_timeout(
    tmp_path, monkeypatch, case, archived
):
    from factoryline import live_activity as live

    def target(*extra):
        return live.retry_target(
            tmp_path, "factory", "check", ["check", "--staged", *extra]
        )

    if case == "finding":
        _finish_check(
            tmp_path, "BLOCK", [_scan_lane(static_findings=1)], target=target()
        )
    else:
        failed = {
            "policy": dict(_SCAN_TIMEOUT, policy="block"),
            "unexplained": dict(repair="static"),
            "other_host": dict(_SCAN_TIMEOUT, host="codex"),
            "required": dict(_SCAN_TIMEOUT, required_security=["red_team"]),
        }
        _finish_check(
            tmp_path,
            "INCOMPLETE",
            [],
            target=target(),
            **failed.get(case, _SCAN_TIMEOUT),
        )
    if archived:
        assert _roll_over(tmp_path, monkeypatch) == "ATTENTION"
    watched = target("--watch", "--json", "--budget-seconds", "240")
    if case == "strict":
        watched = target("--watch", "--strict", "--json")
    assert watched != target()
    view = _finish_check(
        tmp_path,
        "PASS",
        [] if case == "unprepared" else [_scan_lane()],
        target=watched,
        head=("e" if case == "changed" else "c") * 40,
    )
    assert view["resolved_commands"] == 0
    assert (view["focus"]["situation"] != "ATTENTION") == (case == "same")
    assert (_roll_over(tmp_path, monkeypatch) != "ATTENTION") == (case == "same")


def test_live_prepared_watch_cannot_clear_a_combined_marker(tmp_path, monkeypatch):
    from factoryline import live_activity as live

    args = ["check", "--staged"]
    direct = live.retry_target(tmp_path, "factory", "check", args)
    watched = live.retry_target(
        tmp_path, "factory", "check", [*args, "--watch", "--json"]
    )
    for head in ("a", "b", "b"):
        _finish_check(
            tmp_path, "INCOMPLETE", [], target=direct, head=head * 40, **_SCAN_TIMEOUT
        )
        assert _roll_over(tmp_path, monkeypatch) == "ATTENTION"
    view = _finish_check(
        tmp_path, "PASS", [_scan_lane()], target=watched, head="b" * 40
    )
    assert view["focus"]["situation"] == "ATTENTION"
    assert _roll_over(tmp_path, monkeypatch) == "ATTENTION"
    view = _finish_check(tmp_path, "PASS", [_scan_lane()], target=direct, head="b" * 40)
    assert view["focus"]["situation"] != "ATTENTION"


def test_live_older_review_cannot_prove_a_complete_scan(tmp_path, monkeypatch):
    """Those records never said whether the scan read every file."""
    fields = dict(scope="staged", **_UNEXPLAINED)
    _older_check(monkeypatch, tmp_path, "INCOMPLETE", [], **fields)
    view = _older_check(monkeypatch, tmp_path, "WARN", [_scan_lane()], **fields)
    assert view["focus"]["situation"] == "ATTENTION"


@pytest.mark.parametrize("lanes", [[], [_scan_lane(complete=False)]])
def test_live_rerun_of_one_commit_keeps_another_commits_failure(
    tmp_path, monkeypatch, lanes
):
    fields = dict(scope="staged", **_UNEXPLAINED)
    _finish_check(tmp_path, "INCOMPLETE", [], **fields)
    _finish_check(tmp_path, "INCOMPLETE", lanes, head="e" * 40, **fields)
    assert _roll_over(tmp_path, monkeypatch) == "ATTENTION"
    _finish_check(tmp_path, "WARN", [_scan_lane()], **fields)
    assert _roll_over(tmp_path, monkeypatch) == "ATTENTION"


_FOUND = ("BLOCK", [_scan_lane(static_findings=1)])


def test_live_clean_rerun_of_the_same_check_resolves_its_block(tmp_path):
    same = dict(scope="pr", target="same")
    _finish_check(tmp_path, *_FOUND, **same)
    view = _finish_check(tmp_path, "WARN", [_scan_lane()], **same)
    old = view["issue_history"][0]
    assert old["resolved"] and old["retry_receipt_sha256"]
    # The files the scan cannot read keep the latest check at WARN.
    assert view["focus"]["situation"] == "GAPS"
    assert view["daily_check"]["verdict"] == "WARN"
    # A block that comes back is a new open issue.
    view = _finish_check(tmp_path, *_FOUND, **same)
    assert view["focus"]["situation"] == "ATTENTION"


@pytest.mark.parametrize(
    "target,lanes,extra",
    [
        ("other", [_scan_lane()], {}),
        ("same", [], {}),
        ("same", [_scan_lane(complete=False)], {}),
        ("same", [_scan_lane(omitted=1)], {}),
        ("same", [_scan_lane(launch_gap=True)], {}),
        ("same", [_scan_lane(leads=1)], {}),
        ("same", [_scan_lane(static_findings=1)], {}),
        ("same", [_scan_lane(file_policy={"gaps": [{}]})], {}),
        ("same", [_scan_lane(), {"lane": "first-proof", "state": "SKIPPED"}], {}),
        ("same", [_scan_lane()], dict(snapshot_changed=True)),
        ("same", [_scan_lane()], dict(scope="staged")),
    ],
)
def test_live_block_stays_open_without_a_complete_clean_rerun(
    tmp_path, target, lanes, extra
):
    _finish_check(tmp_path, *_FOUND, scope="pr", target="same")
    extra = {"scope": "pr", **extra}
    view = _finish_check(tmp_path, "WARN", lanes, target=target, **extra)
    assert not view["issue_history"][-1]["resolved"]
    assert view["focus"]["situation"] == "ATTENTION"


def test_live_clean_rerun_keeps_its_block_resolved_after_rotation(
    tmp_path, monkeypatch
):
    from factoryline import live_activity as live

    monkeypatch.setattr(live, "OPERATION_LIMIT", 2)
    same = dict(scope="pr", target="same")

    def rotate():
        directory = live.live_directory(tmp_path, create=True)
        for _ in range(4):
            live.LiveOperation(directory, "forge", "qa", "claude").record(
                status="finished", exit_code=0
            )
        return live.live_view_snapshot(tmp_path)["focus"]["situation"]

    _finish_check(tmp_path, *_FOUND, **same)
    assert rotate() == "ATTENTION"
    _finish_check(tmp_path, "WARN", [_scan_lane()], **{**same, "target": "other"})
    assert rotate() == "ATTENTION"
    _finish_check(tmp_path, "WARN", [_scan_lane()], **same)
    assert rotate() == "IDLE"


def test_live_check_with_nothing_selected_is_not_run(tmp_path):
    _two_commit_repo(tmp_path, {"app.py": "def add(a, b):\n    return b + a\n"})
    report, view = _checked(tmp_path, "--since", "HEAD")
    # The command still fails for scripts and hooks. Only the pane calls it not run.
    assert report["verdict"] == "BLOCK" and not report["lanes"]
    (row,) = view["operations"]
    assert row["exit_code"] == 2 and row["not_run"] == "empty"
    assert view["focus"]["situation"] == "IDLE" and view["daily_check"] is None
    assert not view["issue_history"] and view["failed_commands"] == 0


def test_live_check_since_does_not_block_on_its_own_history(tmp_path):
    import subprocess

    from factoryline import live_activity as live

    _two_commit_repo(
        tmp_path, {"app.py": "def add(a, b):\n    return b + a\n"}, ignore_factory=False
    )
    history = tmp_path / ".factory" / ("live-" + "a" * 24) / "checks"
    history.mkdir(parents=True)
    old = history / (
        "operation-" + "1" * 20 + "-" + "b" * 16 + "-" + "c" * 32 + ".json"
    )
    old.write_text("{}")
    since = ("--since", "HEAD~1")
    report, _ = _checked(tmp_path, *since)
    assert report["verdict"] == "WARN" and report["lanes"][0]["state"] == "PASS"
    old.unlink()
    assert list((live.live_directory(tmp_path) / "checks").glob("operation-*.json"))
    assert not subprocess.check_output(["git", "status", "--porcelain"], cwd=tmp_path)
    extra = history / "operation-important.json"
    extra.write_text("{}")
    assert _checked(tmp_path, *since)[0]["verdict"] == "BLOCK"
    extra.unlink()
    assert _checked(tmp_path, *since)[0]["verdict"] == "WARN"
    old.write_text("{}")
    subprocess.run(["git", "add", "-f", str(old)], cwd=tmp_path, check=True)
    assert _checked(tmp_path, *since)[0]["verdict"] == "BLOCK"


def test_live_check_unresolved_since_never_creates_or_clears_a_failure(tmp_path):
    _two_commit_repo(tmp_path, {"app.py": "value = 1\n"})
    report, view = _checked(tmp_path, "--since", "missing-branch")
    assert report["verdict"] == "BLOCK" and not report["lanes"]
    assert "--since" in report["actions"][0]
    (row,) = view["operations"]
    assert row["exit_code"] == 2 and row["not_run"] == "empty"
    assert not view["issue_history"] and view["failed_commands"] == 0

    # A real snapshot error still blocks, even after a subsequent typo.
    (tmp_path / "app.py").write_text("dirty = True\n", encoding="utf-8")
    failed, view = _checked(tmp_path, "--since", "HEAD~1")
    assert failed["verdict"] == "BLOCK" and view["failed_commands"] == 1
    _, view = _checked(tmp_path, "--since", "missing-again")
    assert view["failed_commands"] == 1 and not view["issue_history"][0]["resolved"]


def test_only_an_empty_selection_counts_as_nothing_checked():
    empty = {"nothing_selected": True, "verdict": "BLOCK", "lanes": []}
    assert _nothing_checked(empty) is True
    assert _nothing_checked({**empty, "nothing_selected": False}) is False
    assert _nothing_checked({**empty, "verdict": "INCOMPLETE"}) is False
    assert _nothing_checked({**empty, "lanes": [_scan_lane()]}) is False
    assert _nothing_checked({**empty, "snapshot_changed": True}) is False
    assert _nothing_checked({**empty, "required_security": ["red_team"]}) is False


def test_a_real_result_outranks_an_empty_selection():
    assert _not_run_view("empty", False, 2) == {"not_run": "empty"}
    assert _not_run_view("usage", True, 2) == {"not_run": "usage"}
    assert _not_run_view("empty", True, 2) == {}
    assert _not_run_view("empty", False, 0) == {}
    assert _not_run_view("PRIVATE_TEXT", False, 2) == {}


def test_only_a_whole_scan_can_clear_a_block():
    assert _whole_scan(_scan_lane()) is True
    assert _whole_scan(_scan_lane(launch_gap=True)) is False
    assert _whole_scan(_scan_lane(omitted=1)) is False
    assert _whole_scan(_scan_lane(static_findings=1)) is False


def test_live_empty_selection_never_clears_an_open_block(tmp_path):
    _two_commit_repo(tmp_path, {"app.py": "def add(a, b):\n    return b + a\n"})
    _finish_check(tmp_path, *_FOUND, scope="pr", target=["--since", "HEAD"])
    _, view = _checked(tmp_path, "--since", "HEAD")
    assert view["focus"]["situation"] == "ATTENTION"
    assert not view["issue_history"][0]["resolved"]


@pytest.mark.parametrize("order", [("empty", "found"), ("found", "empty")])
def test_live_watch_never_hides_a_block_behind_an_empty_selection(tmp_path, order):
    """Watch mode records every round on one operation."""
    from factoryline import live_activity as live

    _finish_check(tmp_path, *_FOUND)
    source = live.live_directory(tmp_path)
    (saved,) = source.glob("*.daily")
    receipt = live.live_record(saved)["receipt_sha256"]
    op = live.LiveOperation(source, "factory", "check", "claude", target="watch")
    common = dict(scope="staged", task=None, elapsed_ms=1, receipt_sha256=receipt)
    reports = {
        "empty": dict(common, verdict="BLOCK", lanes=[], nothing_selected=True),
        "found": dict(common, verdict="BLOCK", lanes=_FOUND[1]),
    }
    for name in order:
        live.record_daily_check(tmp_path, reports[name], operation=op.path)
    # The pane can hold the note open, so a stale one may survive a real result.
    live.write_live_record(op.path.with_suffix(".current"), {"not_run": "empty"})
    op.record(status="finished", exit_code=2)
    row = live.live_view_snapshot(tmp_path)["operations"][0]
    assert "not_run" not in row and live._needs_review(row)


def test_live_empty_selection_keeps_the_last_check_result(tmp_path):
    _two_commit_repo(tmp_path, {"app.py": "def add(a, b):\n    return b + a\n"})
    before = _finish_check(tmp_path, "WARN", [_scan_lane()], scope="pr")
    _, view = _checked(tmp_path, "--since", "HEAD")
    assert view["operations"][0]["not_run"] == "empty"
    assert view["daily_check"] == before["daily_check"]
    assert view["focus"]["situation"] == before["focus"]["situation"] == "GAPS"


@pytest.mark.parametrize(
    "changes",
    [
        {"nothing_selected": False},
        {"required_security": ["dependencies"]},
        {"security_controls": {"missing_required": ["red_team"]}},
        {"lanes": [_scan_lane()]},
        {"snapshot_changed": True},
    ],
)
def test_live_other_blocks_are_never_called_not_run(tmp_path, changes):
    report = {"nothing_selected": True, "lanes": [], **changes}
    lanes = report.pop("lanes")
    view = _finish_check(tmp_path, "BLOCK", lanes, scope="pr", **report)
    assert view["focus"]["situation"] == "ATTENTION"
    assert "not_run" not in view["operations"][0]


def test_live_empty_task_stays_blocked_after_an_unrelated_clean_check(tmp_path):
    view = _finish_check(
        tmp_path, "BLOCK", [], scope="pr", task="fix", nothing_selected=True
    )
    assert view["focus"]["situation"] == "ATTENTION"
    assert "not_run" not in view["operations"][0]
    view = _finish_check(tmp_path, "WARN", [_scan_lane()], scope="pr", target="other")
    assert view["focus"]["situation"] == "ATTENTION"
    assert not view["issue_history"][0].get("superseded")


@pytest.mark.parametrize(
    "extra,superseded",
    [
        ({}, True),
        ({"nothing_selected": False}, False),
        ({"task": "fix"}, False),
        ({"required_security": ["dependencies"]}, False),
    ],
)
def test_live_an_empty_range_moves_to_history_after_a_clean_check(
    tmp_path, extra, superseded, monkeypatch
):
    from factoryline import live_activity as live

    empty = {"nothing_selected": True, "scope": "pr", **extra}
    # Earlier viewers stored an empty selection as a failed check.
    with monkeypatch.context() as older:
        older.setattr(live, "_nothing_checked", lambda _report: False)
        red = _finish_check(tmp_path, "BLOCK", [], **empty)
    assert red["focus"]["situation"] == "ATTENTION"
    view = _finish_check(tmp_path, "WARN", [_scan_lane()], scope="pr")
    assert bool(view["issue_history"][0].get("superseded")) is superseded


def test_live_overlapping_clean_check_does_not_supersede():
    from factoryline import live_activity as live

    base = dict(brick="factory", action="check", host="claude", status="finished")
    clean = dict(
        base,
        verdict="WARN",
        exit_code=0,
        clean_commit=True,
        target_sha256="a" * 64,
        started_at="2026-01-01T00:00:01Z",
        heartbeat_at="2026-01-01T00:00:09Z",
    )
    failed = dict(
        base,
        verdict="INCOMPLETE",
        exit_code=2,
        no_findings=True,
        target_sha256="b" * 64,
        started_at="2026-01-01T00:00:00Z",
        heartbeat_at="2026-01-01T00:00:05Z",
    )
    live._command_activity([clean, failed])
    assert not failed.get("superseded") and not failed.get("history_only")


def test_live_caught_proof_break_counts_as_clean(tmp_path):
    _finish_check(tmp_path, "INCOMPLETE", [], **_SCAN_TIMEOUT)
    proof = {"lane": "first-proof", "state": "TEST_CAUGHT_BREAK"}
    view = _finish_check(tmp_path, "PASS", [_scan_lane(), proof], scope="pr")
    assert view["issue_history"][0]["superseded"]


@pytest.mark.parametrize(
    "verdict,lanes,repair,superseded",
    [
        ("INCOMPLETE", 0, "staged_latency", True),
        ("INCOMPLETE", 0, None, False),
        # Old records cannot say whether a block was strict, required or a proof.
        ("BLOCK", 1, "static", False),
        ("BLOCK", 1, "snapshot_changed", False),
    ],
)
def test_live_older_records_supersede_only_a_known_timeout(
    tmp_path, monkeypatch, verdict, lanes, repair, superseded
):
    from factoryline import live_activity as live

    with monkeypatch.context() as patch:
        patch.setattr(live, "_supersede_flags", lambda _report: {})
        _finish_check(tmp_path, verdict, [_scan_lane()][:lanes], repair=repair)
    view = _finish_check(tmp_path, "WARN", [_scan_lane()], scope="pr")
    assert bool(view["issue_history"][0].get("superseded")) is superseded


_OUT_OF_TIME = dict(scope="pr", repair=None, priority="performance", target="old")


@pytest.mark.parametrize(
    "changes,superseded",
    [
        ({}, True),
        # Without the budget marker, nothing says why the check stopped.
        (dict(priority="security"), False),
        (dict(scope="staged"), False),
        (dict(task="fix"), False),
        (dict(lanes=[_scan_lane()]), False),
        (dict(verdict="BLOCK"), False),
    ],
)
def test_live_older_branch_timeout_needs_its_budget_marker(
    tmp_path, monkeypatch, changes, superseded
):
    fields = dict(verdict="INCOMPLETE", lanes=[]) | _OUT_OF_TIME | changes
    _older_check(monkeypatch, tmp_path, **fields)
    view = _finish_check(tmp_path, "WARN", [_scan_lane()], scope="pr")
    old = view["issue_history"][0]
    assert bool(old.get("superseded")) is superseded and not old["resolved"]
    assert (view["focus"]["situation"] == "ATTENTION") is not superseded
    assert (_roll_over(tmp_path, monkeypatch) == "ATTENTION") is not superseded


def test_live_older_branch_timeout_needs_a_clean_committed_check(tmp_path, monkeypatch):
    _older_check(monkeypatch, tmp_path, "INCOMPLETE", [], **_OUT_OF_TIME)
    partial = [_scan_lane(complete=False)]
    for lanes, scope in ((partial, "pr"), ([_scan_lane()], "staged")):
        view = _finish_check(tmp_path, "WARN", lanes, scope=scope)
        assert view["focus"]["situation"] == "ATTENTION"


def test_live_rotation_keeps_the_latest_failure_without_findings(tmp_path):
    from factoryline import live_activity as live

    def row(started, ended, **fields):
        return dict(
            schema=live.OPERATION_SCHEMA,
            brick="factory",
            action="check",
            host="claude",
            status="finished",
            target_sha256="a" * 64,
            started_at=f"2026-01-01T00:00:{started:02}+00:00",
            heartbeat_at=f"2026-01-01T00:00:{ended:02}+00:00",
            **fields,
        )

    failed = dict(verdict="INCOMPLETE", exit_code=2, no_findings=True)
    clean = dict(verdict="WARN", exit_code=0, clean_commit=True)
    # The clean check started before the second timeout ended.
    rows = [row(1, 2, **failed), row(3, 9, **failed), row(5, 10, **clean)]
    for index, item in enumerate(rows):
        old = tmp_path / f"operation-{index}.json"
        live.write_live_record(old, item)
        live._retire_operation(old, item)
    (marker,) = tmp_path.glob("attention-*.json")
    assert live.live_record(marker)["heartbeat_at"] == rows[1]["heartbeat_at"]


def _checked(root, *flags, during=None, monkeypatch=None):
    """Run the real check and record it as the pane would."""
    import argparse

    from factoryline import cli_first_lap as checks
    from factoryline import live_activity as live

    parser = argparse.ArgumentParser()
    checks.add_parser(parser.add_subparsers())
    args = parser.parse_args(["check", "--root", str(root), "--budget", "200", *flags])
    if during:
        scan = checks._daily_coverage

        def edited(*call):
            result = scan(*call)
            during()
            return result

        monkeypatch.setattr(checks, "_daily_coverage", edited)
    report = checks._seal_check(checks._evaluate_check(args))
    if during:
        monkeypatch.setattr(checks, "_daily_coverage", scan)
    directory = live.live_directory(root, create=True)
    op = live.LiveOperation(
        directory, "factory", "check", "claude", target=[str(f) for f in flags]
    )
    live.record_daily_check(root, report, operation=op.path)
    op.record(status="finished", exit_code=live.check_exit_code(report["verdict"]))
    return report, live.live_view_snapshot(root)


def _two_commit_repo(root, changed, *, ignore_factory=True):
    import subprocess

    def git(*args):
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
            cwd=root,
            check=True,
            capture_output=True,
        )

    first = {
        ".gitignore": (".factory/\n" if ignore_factory else "")
        + "__pycache__/\n.pytest_cache/\n",
        "app.py": "def add(a, b):\n    return a + b\n",
        "tests/test_app.py": "from app import add\n\n\n"
        "def test_add():\n    assert add(1, 2) == 3\n",
    }
    git("init", "-q")
    for files in (first, changed):
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf8")
        git("add", "-A")
        git("commit", "-qm", "change")


def test_live_broken_test_stays_open_when_a_later_check_skips_the_proof(tmp_path):
    _two_commit_repo(tmp_path, {"app.py": "def add(a, b):\n    return a - b\n"})
    since = ("--since", "HEAD~1")
    report, view = _checked(
        tmp_path, *since, "--trust-tests", "--python", sys.executable
    )
    assert report["verdict"] == "BLOCK" and view["focus"]["situation"] == "ATTENTION"
    report, view = _checked(tmp_path, *since)
    assert report["verdict"] == "WARN" and view["focus"]["situation"] == "ATTENTION"


@pytest.mark.parametrize(
    "extra,static_state",
    [
        ({}, "CLEAN"),
        # Files read for language patterns are coverage, not findings.
        ({"tool.sh": "echo hi\n"}, "CLEAN"),
        # Every source was audited. Only the database structure is unconfirmed.
        (
            {
                "db.py": "import sqlite3\n\n"
                "sqlite3.connect('a').execute('SELECT id FROM users')\n"
            },
            "INCOMPLETE",
        ),
    ],
)
def test_live_edit_during_a_real_check_is_superseded_once_clean(
    tmp_path, monkeypatch, extra, static_state
):
    changed = {"app.py": "def add(a, b):\n    return b + a\n", **extra}
    _two_commit_repo(tmp_path, changed)
    stray = tmp_path / "stray.py"
    report, view = _checked(
        tmp_path,
        "--since",
        "HEAD~1",
        during=lambda: stray.write_text("x = 1\n", encoding="utf8"),
        monkeypatch=monkeypatch,
    )
    assert report["verdict"] == "BLOCK" and report["snapshot_changed"] is True
    assert view["focus"]["situation"] == "ATTENTION"
    stray.unlink()
    report, view = _checked(tmp_path, "--since", "HEAD~1")
    assert report["verdict"] == "WARN" and view["issue_history"][0]["superseded"]
    assert report["lanes"][0]["static_state"] == static_state


def test_live_timeout_in_the_final_recheck_is_not_reported_as_an_edit(
    tmp_path, monkeypatch
):
    from factoryline import cli_first_lap as checks

    _two_commit_repo(tmp_path, {"app.py": "def add(a, b):\n    return b + a\n"})
    snapshot, calls = checks._check_snapshot, []

    def slow(*args):
        calls.append(args)
        if len(calls) > 1:
            raise checks.CheckDeadline("ran out of time")
        return snapshot(*args)

    monkeypatch.setattr(checks, "_check_snapshot", slow)
    report, view = _checked(tmp_path, "--since", "HEAD~1")
    assert len(calls) == 2 and report["verdict"] == "INCOMPLETE"
    assert not report.get("snapshot_changed")
    assert view["focus"]["situation"] == "ATTENTION"


def test_live_superseded_failures_survive_history_rotation(tmp_path, monkeypatch):
    from factoryline import live_activity as live

    monkeypatch.setattr(live, "OPERATION_LIMIT", 2)

    def rotate():
        directory = live.live_directory(tmp_path, create=True)
        for _ in range(4):
            live.LiveOperation(directory, "forge", "qa", "claude").record(
                status="finished", exit_code=0
            )
        return live.live_view_snapshot(tmp_path)

    timeout = ("INCOMPLETE", [])
    _finish_check(tmp_path, *timeout, **_SCAN_TIMEOUT)
    assert rotate()["focus"]["situation"] == "ATTENTION"
    view = _finish_check(tmp_path, "WARN", [_scan_lane()], scope="pr")
    assert view["focus"]["situation"] == "GAPS"
    # Retiring the clean check must not turn the old failure red again.
    assert rotate()["focus"]["situation"] == "IDLE"

    # Findings stay on record in either order for the same command.
    found = ("BLOCK", [_scan_lane(static_findings=1)])
    for first, second in ((found, timeout), (timeout, found)):
        for verdict, lanes in (first, second):
            _finish_check(tmp_path, verdict, lanes, **({} if lanes else _SCAN_TIMEOUT))
            rotate()
        _finish_check(tmp_path, "WARN", [_scan_lane()], scope="pr")
        assert rotate()["focus"]["situation"] == "ATTENTION"
        assert _finish_check(tmp_path, "PASS", [_scan_lane()])["resolved_commands"] == 1
        rotate()


@pytest.mark.parametrize(
    "name", ["operation-1.json", "attention-1.json", "operation-1.daily"]
)
def test_live_directory_without_file_ids_tracks_replacements(
    tmp_path, monkeypatch, name
):
    import os
    from contextlib import nullcontext
    from types import SimpleNamespace
    from factoryline import live_activity as live

    path = tmp_path / name
    live.write_live_record(path, {"status": "finished", "n": 1})
    initial = path.stat()
    # A Windows DirEntry may report no inode and identical creation/write times.
    metadata = SimpleNamespace(
        st_mode=initial.st_mode,
        st_ino=0,
        st_dev=0,
        st_mtime_ns=1,
        st_ctime_ns=1,
        st_size=initial.st_size,
    )
    entry = SimpleNamespace(name=name, path=str(path), stat=lambda **kw: metadata)
    with monkeypatch.context() as patch:
        patch.setattr(os, "scandir", lambda _: nullcontext([entry]))

        def snapshot():
            paths, _, signature = live._display_inputs_with_meta(tmp_path)
            return paths, signature

        previous = snapshot()
        replace = os.replace

        def preserve_time(source, target):
            os.utime(source, ns=(initial.st_atime_ns, initial.st_mtime_ns))
            replace(source, target)

        patch.setattr(os, "replace", preserve_time)
        for value in (0, 1):
            live.write_live_record(path, {"status": "finished", "n": value})
            assert path.stat().st_mtime_ns == initial.st_mtime_ns
            assert path.stat().st_size == initial.st_size
            current = snapshot()
            assert current[1] != previous[1]
            if name.endswith(".json"):
                assert current[0] != previous[0]
            assert snapshot() == current
            previous = current


def test_live_repair_replacing_same_size_and_mtime_invalidates_cached_failure(tmp_path):
    import os

    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)
    operation = live.LiveOperation(directory, "factory", "scan", "codex")
    operation.record(status="finished", exit_code=1)
    assert (
        live.live_view_snapshot(tmp_path)["latest_by_brick"]["factory"]["exit_code"]
        == 1
    )

    path = operation.path
    stamp = path.stat()
    record = live.live_record(path)
    record["exit_code"] = 0
    replacement = directory / "replacement"
    live.write_live_record(replacement, record)
    os.utime(replacement, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    os.replace(replacement, path)
    assert path.stat().st_size == stamp.st_size
    assert path.stat().st_mtime_ns == stamp.st_mtime_ns
    assert (
        live.live_view_snapshot(tmp_path)["latest_by_brick"]["factory"]["exit_code"]
        == 0
    )


def test_live_operation_ring_rotation_and_snapshot_freshness(tmp_path, monkeypatch):
    """Verify O(1) ring rotation enforces OPERATION_LIMIT and snapshot sees live transitions."""
    from factoryline import live_activity as live

    monkeypatch.setattr(live, "OPERATION_LIMIT", 6)
    directory = live.live_directory(tmp_path, create=True)
    for i in range(18):
        op = live.LiveOperation(directory, "factory", "check", "codex")
        op.record(status="finished", exit_code=(1 if i == 17 else 0))

    on_disk = [
        p
        for p in directory.iterdir()
        if p.name.startswith("operation-") and p.name.endswith(".json")
    ]
    assert len(on_disk) == 6
    assert (
        live.live_view_snapshot(tmp_path)["latest_by_brick"]["factory"]["exit_code"]
        == 1
    )
    assert (
        live.live_view_snapshot(tmp_path)["latest_by_brick"]["factory"]["exit_code"]
        == 1
    )

    running = live.LiveOperation(directory, "forge", "verify", "codex")
    try:
        snap = live.live_view_snapshot(tmp_path)
        assert snap["active_by_brick"]["forge"]["status"] == "running"
    finally:
        running.record(status="finished", exit_code=0)


def _read_sse_json_event(stream) -> dict:
    data_lines = []
    while True:
        raw = stream.readline()
        if not raw:
            break
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if line == "" and data_lines:
            return json.loads("\n".join(data_lines))
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
    raise AssertionError("Stream ended before event arrived")


def test_live_sse_stream_auth_and_instant_push(tmp_path):
    """Verify /api/live/stream enforces token + same-origin and pushes updates immediately."""
    import http.client
    import time
    from http.server import ThreadingHTTPServer
    from factoryline.live_activity import LiveOperation, live_directory
    from factoryline.studio import _ActivityHandler

    directory = live_directory(tmp_path, create=True)
    handler = type(
        "StreamActivity",
        (_ActivityHandler,),
        {"studio_root": tmp_path, "studio_token": "sse-secret"},
    )
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.daemon_threads = True
        server.last_view = time.monotonic()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for bad_headers in (
                {},
                {"X-Factory-Studio-Token": "wrong"},
                {
                    "X-Factory-Studio-Token": "sse-secret",
                    "Sec-Fetch-Site": "cross-site",
                },
            ):
                conn = http.client.HTTPConnection(*server.server_address, timeout=30)
                conn.request("GET", "/api/live/stream", headers=bad_headers)
                resp = conn.getresponse()
                assert resp.status == 403
                resp.read()
                conn.close()

            conn = http.client.HTTPConnection(*server.server_address, timeout=4)
            conn.request(
                "GET",
                "/api/live/stream",
                headers={
                    "X-Factory-Studio-Token": "sse-secret",
                    "Sec-Fetch-Site": "same-origin",
                },
            )
            resp = conn.getresponse()
            assert resp.status == 200
            assert "text/event-stream" in (resp.getheader("Content-Type") or "")
            first = _read_sse_json_event(resp)
            assert "forge" not in first["active_by_brick"]

            t0 = time.monotonic()
            op = LiveOperation(directory, "forge", "verify", "codex")
            try:
                second = _read_sse_json_event(resp)
                assert "forge" in second["active_by_brick"]
                assert (time.monotonic() - t0) * 1000 < 1000
            finally:
                op.record(status="finished", exit_code=0)
                conn.close()
        finally:
            server.shutdown()
            thread.join(timeout=2)


def _check_compact_professional_modes(page, expect):
    for layout in ("balanced", "senior"):
        page.locator(f'[data-cf-set-mode="{layout}"]').click()
        expect(page.locator("#senior-strip")).to_be_visible()
        expect(page.locator("#audit-paths")).to_be_hidden()
        # Sample both fields in one paint before a real poll can replace the fixture.
        assert page.evaluate("""() => {
            paintSenior({project:"Current",auto_audit:{state:"OFF"},
                ops:{resolution_mode:"auto_resolve_safe",paused:false}}, {count:0});
            return ["senior-verdict","senior-next"].map(id=>document.getElementById(id).textContent);
        }""") == ["Waiting", "Settings"]
        page.set_viewport_size({"width": 483, "height": 686})
        expect(page.locator("#senior-next")).to_be_in_viewport(ratio=1)
        if layout == "senior":
            expect(page.locator("#sr-janitor")).to_be_in_viewport(ratio=1)
            expect(page.locator("#sr-perm-status")).to_be_hidden()
            page.locator("#senior-settings > summary").press("Enter")
            expect(page.locator("#sr-perm-status")).to_be_visible()
            page.locator("#senior-settings > summary").press("Enter")


def test_auto_audit_live_progressive_disclosure(tmp_path):
    from factoryline.live_activity import live_view_snapshot
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    frame = live_view_snapshot(tmp_path)
    errors, writes = [], []
    with api.sync_playwright() as pw:
        if not Path(pw.chromium.executable_path).is_file():
            pytest.skip("Live panel verification requires Chromium")
        with pw.chromium.launch() as browser:
            page = browser.new_page(viewport={"width": 360, "height": 800})
            page.on("pageerror", lambda e: errors.append(str(e)))

            def respond(route):
                if route.request.method != "GET":
                    writes.append(route.request.method)
                if "/activity" in route.request.url:
                    route.fulfill(
                        body=_activity_html("fixture"), content_type="text/html"
                    )
                else:
                    route.fulfill(
                        json=frame if route.request.url.endswith("/api/live") else {}
                    )

            page.route("**/*", respond)
            page.goto("http://studio.test/activity?view=guided&panel=1")
            expect = api.expect
            expect(page.locator("#audit-state")).to_have_text("OFF")
            expect(page.locator("#audit-start")).to_be_hidden()
            expect(page.locator("#audit-paths")).to_be_hidden()
            expect(page.locator("#audit-launch > summary")).to_have_text(
                "Change settings"
            )
            expect(page.locator("#audit-policy")).to_be_hidden()
            expect(page.locator("#foundry-floor #summary")).to_be_visible()
            stage = page.locator('#foundry-stage-pills [data-stage="proof"]')
            stage.press("Enter")
            expect(page.locator("#stage-tip")).to_contain_text("tests")
            stage.press("Enter")
            expect(page.locator("#stage-tip")).to_be_hidden()
            for width, height in ((483, 686), (360, 800)):
                page.set_viewport_size({"width": width, "height": height})
                assert page.evaluate("""() => {
                    const rect = s => document.querySelector(s).getBoundingClientRect();
                    const a=rect(".meter-usage"), b=rect("#usage-comparison");
                    const card=document.querySelector("#token-savings");
                    const used=rect("#session-used"), saved=rect("#session-saved");
                    return a.right <= b.left && b.top < a.bottom && a.top < b.bottom
                        && used.top===saved.top && rect("#lifetime-used").top===rect("#lifetime-saved").top
                        && !card.querySelector("#live-progress-card")
                        && card.scrollWidth<=card.clientWidth;
                }""")
                for control in (
                    "#usage-comparison",
                    ".foundry-scene",
                    "#foundry-floor #summary",
                    "#check-settings",
                ):
                    expect(page.locator(control)).to_be_in_viewport(ratio=1)
                assert page.evaluate("""() => {
                    const top = sel => document.querySelector(sel).getBoundingClientRect().top;
                    return top("#summary") < top(".lane") && top(".lane") < top("#auto-audit")
                        && top("#auto-audit") < top(".panel-coach");
                }""")
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= innerWidth"
                )
            expect(page.locator("#xp, #factory-reward")).to_have_count(0)
            expect(page.locator("#ops-drawer-btn")).to_be_hidden()
            page.locator("#factory-tools").press("Enter")
            expect(page.locator("#ops-drawer-btn")).to_be_visible()
            page.locator("#factory-tools").press("Enter")
            _check_compact_professional_modes(page, expect)
            expect(page.locator("#usage-comparison")).to_be_visible()
            expect(page.locator("#foundry-floor #summary")).to_have_count(0)
            expect(page.locator("#ops-drawer-btn")).to_be_visible()
            page.locator('[data-cf-set-mode="factory"]').click()
            expect(page.locator("#summary")).to_have_count(1)
            expect(page.locator("#foundry-floor #summary")).to_be_visible()
            expect(page.locator("#usage-comparison")).to_be_visible()
            expect(page.locator("#audit-copy")).to_be_hidden()
            expect(page.locator("#audit-command")).to_be_hidden()
            page.locator("#check-settings").press("Enter")
            expect(page.locator("#audit-launch > summary")).to_be_focused()
            expect(page.locator("#audit-paths")).to_be_visible()
            page.locator("#audit-start").click()
            expect(page.locator("#audit-setup")).to_be_visible()
            expect(page.locator("#audit-command")).to_have_value("factoryd --panel")
            page.locator("#audit-trust").check()
            expect(page.locator("#audit-command")).to_have_value(
                "factoryd --panel --trust-tests"
            )
            page.locator("#audit-trust").uncheck()
            # Feed the pending approval through Live so a poll cannot erase it mid-click.
            frame["assembly"] = {
                "feature": "checkout",
                "status": "waiting_for_human",
                "paused_at": "architecture_approval",
            }
            expect(page.locator("#audit-question")).to_contain_text("checkout")
            page.locator("#audit-accept").click()
            expect(page.locator("#audit-answer")).to_contain_text(
                "forge gate architected checkout"
            )
            page.locator("#audit-hold").click()
            expect(page.locator("#audit-answer")).to_contain_text("Still paused")
            # The remaining synthetic paints intentionally differ from the server.
            page.evaluate("clearTimeout(timer)")
            del frame["assembly"]
            page.evaluate(
                """() => paintJourney({assembly:{feature:"bad; input",status:"waiting_for_human",paused_at:"architecture_approval"}})"""
            )
            expect(page.locator("#audit-decision")).to_be_hidden()
            page.locator('[data-audit-path="assembly"]').press("Enter")
            expect(page.locator("#audit-copy")).to_be_disabled()
            page.locator("#audit-feature").fill("test; whoami")
            expect(page.locator("#audit-copy")).to_be_disabled()
            page.locator("#audit-feature").fill("checkout-flow")
            expect(page.locator("#audit-command")).to_have_value(
                "factory assemble checkout-flow"
            )
            page.locator('[data-audit-path="both"]').click()
            expect(page.locator("#audit-command")).to_have_value(
                "factoryd --panel --assemble checkout-flow"
            )
            page.evaluate("""() => {
                clearTimeout(timer);
                paintAutoAudit({state:"PASS",scope:"save",files:2,elapsed_ms:74,
                    reused_scan:true,security_findings:0,receipt_sha256:"a".repeat(64),
                    actions:["<img src=x onerror=alert(1)>"],
                    surviving_mutants:[{path:"src/foo.py",line:12,mutation:"return false"}],
                    staged:{state:"BLOCK",scope:"staged",receipt_sha256:"b".repeat(64)}});
            }""")
            expect(page.locator("#audit-scope")).to_contain_text("advisory only")
            expect(page.locator("#audit-staged")).to_contain_text("BLOCK")
            expect(page.locator("#audit-state")).to_have_text("BLOCK")
            expect(page.locator("#audit-details summary")).to_be_visible()
            expect(page.locator("#audit-facts")).to_be_hidden()
            page.evaluate("() => document.querySelector('[data-mode=pro]').click()")
            expect(page.locator("#audit-facts")).to_have_text("74 ms · Reused scan")
            expect(page.locator("#audit-mutants")).to_contain_text("src/foo.py:12")
            expect(page.locator("#audit-receipt")).to_contain_text("a" * 64)
            page.locator('[data-cf-set-mode="senior"]').click()
            strip = page.locator("#senior-strip")
            expect(strip).to_be_visible()
            page.evaluate("""() => paintSenior({
                project:"Checkout",auto_audit:{state:"PASS",scope:"save",files:3,
                staged:{scope:"staged",state:"BLOCK",security_findings:2,files:1,
                elapsed_ms:157,first_proof:"HOLLOW"}}},
                {branch:"feature/"+"x".repeat(100),head:"1234567890"})""")
            for value in (
                "Checkout",
                "BLOCK",
                "157 ms",
                "HOLLOW",
                "Staged",
                "12345678",
            ):
                expect(strip).to_contain_text(value)
            expect(strip.locator("[data-tone=bad]").first).to_be_visible()
            expect(page.locator("#senior-findings")).to_have_text("2")
            page.locator("#senior-next").click()
            expect(page.locator("#audit-details summary")).to_be_focused()
            for width in (1280, 390, 320):
                page.set_viewport_size({"width": width, "height": 800})
                assert strip.evaluate("el=>el.scrollWidth <= el.clientWidth")
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= innerWidth"
                )
                page.evaluate("scrollTo(0,900)")
                assert abs(strip.bounding_box()["y"]) < 2
            page.evaluate("""() => paintSenior({auto_audit:{state:"STALE"}})""")
            expect(page.locator("#senior-verdict")).to_have_text("STALE")
            expect(page.locator("#senior-findings")).to_have_text("—")
            page.set_viewport_size({"width": 360, "height": 800})
            page.evaluate("scrollTo(0,0)")
            assert page.locator("#audit-actions img").count() == 0
            page.evaluate('() => paintAutoAudit({state:"STALE",scope:"staged"})')
            expect(page.locator("#audit-state")).to_have_text("STALE")
            expect(page.locator("#audit-mutants")).to_be_hidden()
            page.locator("body").press("a")
            expect(page.locator("#audit-launch > summary")).to_be_focused()
            assert page.evaluate("document.body.scrollWidth <= innerWidth")
            assert not writes and not errors
            page.locator('[data-cf-set-mode="factory"]').click()
            frame["assistant"] = {"state": "READY"}
            frame["ops"] = dict(
                factoryd=True, paused=False, resolution_mode="auto_resolve_safe"
            )
            frame["auto_audit"] = {"state": "WATCHING"}
            page.reload()
            expect(page.locator("#audit-paths")).to_be_hidden()
            expect(page.locator("#audit-loop")).to_have_text("Automatic checks on")
            expect(page.locator("#audit-run")).to_be_hidden()
            page.locator("#audit-launch > summary").click()
            expect(page.locator("#audit-policy")).to_be_checked()
            page.evaluate("""() => {
                clearTimeout(timer);
                paintAutoAudit({state:"OFF"});
                paintAuditControls({...latestLive.ops, factoryd:false}, "OFF");
            }""")
            expect(page.locator("#audit-heading")).to_have_text("Automatic checks on")
            expect(page.locator("#audit-state")).to_be_hidden()
            expect(page.locator("#audit-guidance")).to_contain_text("stage")
            page.evaluate("""() => {
                paintAutoAudit({state:"BLOCK",scope:"staged"});
                paintAuditControls(latestLive.ops,"BLOCK");
            }""")
            expect(page.locator("#audit-state")).to_be_visible()
            expect(page.locator("#audit-state")).to_have_text("BLOCK")
            assert not writes
            expect(page.locator("#audit-start")).to_have_text(
                "Check staged changes now"
            )
            page.evaluate("setMode('guided')")
            with page.expect_request("**/api/live/recheck"):
                page.locator("#audit-start").click()
            expect(page.locator("#audit-copy")).to_be_hidden()
            assert writes == ["POST"] and not errors


def _ops_http(addr, method, path, headers=None, body=None):
    import http.client

    conn = http.client.HTTPConnection(*addr, timeout=30)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    return resp.status, json.loads(raw) if raw else {}


def test_live_ops_metrics_returns_only_cache_and_workspace_leases(tmp_path):
    from factoryline.mission_control_status import live_ops_metrics

    metrics = live_ops_metrics(tmp_path)
    assert set(metrics) == {"scan_cache", "agent_leases"}
    assert metrics["agent_leases"]["active_count"] == 0
    assert isinstance(metrics["scan_cache"], dict)


def test_live_ops_health_and_semi_autonomous_circuit_breaker(tmp_path):
    """Verify /api/live/ops-health, /api/live/ops policy validation, and circuit breaker."""
    import time
    from concurrent.futures import ThreadPoolExecutor
    from http.server import ThreadingHTTPServer
    from factoryline import compat_sha
    from factoryline.cli_studio import LiveAssistant
    from factoryline.live_activity import live_directory
    from factoryline.studio import _AssistedActivityHandler

    directory = live_directory(tmp_path, create=True)
    index = tmp_path / "index"
    index.write_bytes(b"v1")
    verdicts = ["BLOCK", "BLOCK", "BLOCK", "PASS"]

    def request(verb: str) -> dict:
        if verb == "prepare":
            return {"state": "READY"}
        base = {
            "schema": "factory.check.v1",
            "verdict": verdicts.pop(0) if verdicts else "PASS",
            "scope": "staged",
            "task": None,
            "elapsed_ms": 5,
            "lanes": [],
            "snapshot": {"change_sha256": "b" * 64},
            "release_approval": False,
        }
        return {**base, "receipt_sha256": compat_sha(base)}

    with ThreadPoolExecutor(max_workers=1) as pool:
        assistant = LiveAssistant(tmp_path, directory, "terminal", request, pool, index)
        assert assistant.ops_status()["resolution_mode"] == "auto_resolve_safe"
        handler = type(
            "AssistedOps",
            (_AssistedActivityHandler,),
            {
                "studio_root": tmp_path,
                "studio_token": "ops-tok",
                "assistant": assistant,
            },
        )
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            server.daemon_threads = True
            server.last_view = time.monotonic()
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            addr = server.server_address
            auth = {
                "Origin": f"http://127.0.0.1:{server.server_port}",
                "Sec-Fetch-Site": "same-origin",
                "X-Factory-Studio-Token": "ops-tok",
                "Content-Type": "application/json",
            }
            try:
                assert _ops_http(addr, "GET", "/api/live/ops-health")[0] == 403
                st, health = _ops_http(
                    addr,
                    "GET",
                    "/api/live/ops-health",
                    {"X-Factory-Studio-Token": "ops-tok"},
                )
                assert st == 200 and health["schema"] == "factory.live-ops-health.v1"
                assert "deploy" in health["forbidden_actions"] and health["assisted"]

                assert "scan_cache" in health
                assert health["agent_leases"]["active_count"] == 0
                assert not (tmp_path / ".factory/live/telemetry.sqlite3").exists()
                from factoryline.ops_telemetry import acquire_workspace_lease

                assert acquire_workspace_lease(tmp_path, "reader", ["src"])["acquired"]
                st, status = _ops_http(
                    addr,
                    "GET",
                    "/api/live/ops-health",
                    {"X-Factory-Studio-Token": "ops-tok"},
                )
                assert st == 200 and status["agent_leases"]["active_count"] == 1
                assert status["agent_leases"]["leases"][0]["agent_id"] == "reader"

                for bad, code in (
                    ({"deploy": True}, 403),
                    ({"resolution_mode": "auto_deploy"}, 400),
                    ({"paused": "yes"}, 400),
                ):
                    assert (
                        _ops_http(addr, "POST", "/api/live/ops", auth, json.dumps(bad))[
                            0
                        ]
                        == code
                    )

                st, ops = _ops_http(
                    addr,
                    "POST",
                    "/api/live/ops",
                    auth,
                    json.dumps({"resolution_mode": "auto_resolve_safe"}),
                )
                assert st == 200 and ops["resolution_mode"] == "auto_resolve_safe"
                assert ops["authority"]["deploy"] is False

                for idx_num in range(1, 4):
                    index.write_bytes(f"v{idx_num + 1}".encode())
                    assistant.status(now=10**12 + idx_num * 10)
                    assistant.status(now=10**12 + idx_num * 10 + 2)
                    if assistant.pending is not None:
                        assistant.pending.result(timeout=4)
                    assistant.status(now=10**12 + idx_num * 10 + 3)
                    if assistant.pending is not None:
                        assistant.pending.result(timeout=4)
                    assistant.status(now=10**12 + idx_num * 10 + 4)

                ops_after = assistant.ops_status()
                assert ops_after["circuit_breaker"]["open"] is True
                assert ops_after["auto_rechecks_triggered"] == 3

                index.write_bytes(b"v5")
                assistant.status(now=10**12 + 100)
                assistant.status(now=10**12 + 102)
                if assistant.pending is not None:
                    assistant.pending.result(timeout=4)
                assistant.status(now=10**12 + 103)
                assert assistant.ops_status()["auto_rechecks_triggered"] == 3

                st, reset_ops = _ops_http(
                    addr,
                    "POST",
                    "/api/live/ops",
                    auth,
                    json.dumps({"reset_breaker": True, "paused": False}),
                )
                assert st == 200 and reset_ops["circuit_breaker"]["open"] is False
            finally:
                server.shutdown()
                thread.join(timeout=2)


def test_live_stream_policy_refuses_invalid_updates_and_wakes_only_on_write(tmp_path):
    from factoryline.cli_studio import LiveAssistant
    from factoryline import live_activity as live

    assistant = LiveAssistant(tmp_path, tmp_path, "codex", None, None, None)
    before = assistant.ops_status()
    for invalid in (
        dict(paused=1),
        dict(resolution_mode="automatic"),
        dict(reset_breaker="true"),
    ):
        with pytest.raises(ValueError):
            assistant.set_policy(**invalid)
    assert assistant.ops_status() == before
    generation = live.live_generation()
    assert live.wait_for_live_change(generation, timeout=0) == generation
    live.write_live_record(tmp_path / "a.json", {"status": "finished"})
    assert live.wait_for_live_change(generation, timeout=0) > generation


def test_local_assistant_runs_default_offline_check_once_per_stamp(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from factoryline import compat_sha
    from factoryline.cli_studio import LiveAssistant
    from factoryline.live_activity import live_directory

    index = tmp_path / "index"
    index.write_bytes(b"first")
    calls = []

    def request(verb):
        calls.append(verb)
        if verb == "prepare":
            return {"state": "READY"}
        result = dict(
            schema="factory.check.v1",
            verdict="BLOCK",
            scope="staged",
            task=None,
            elapsed_ms=5,
            lanes=[],
            snapshot={"change_sha256": "a" * 64},
            release_approval=False,
        )
        return dict(result, receipt_sha256=compat_sha(result))

    with ThreadPoolExecutor(max_workers=1) as pool:
        assistant = LiveAssistant(
            tmp_path,
            live_directory(tmp_path, create=True),
            "terminal",
            request,
            pool,
            index,
        )
        assistant.status(now=0)
        assistant.status(now=2)
        assistant.pending.result(timeout=4)
        assistant.status(now=3)
        assistant.pending.result(timeout=4)
        assistant.status(now=4)
        assistant.status(now=5)
        assert calls == ["prepare", "check"]
        assert assistant.ops_status()["auto_rechecks_triggered"] == 1
        assert assistant.ops_status()["last_verdict"] == "BLOCK"


def test_local_assistant_policy_remembers_workspace_opt_out(tmp_path, monkeypatch):
    from factoryline import cli_ops
    from factoryline.cli_studio import LiveAssistant, _local_check_policy
    from factoryline.live_activity import app_scope, live_directory

    def assistant():
        return LiveAssistant(
            tmp_path,
            live_directory(tmp_path, create=True),
            "terminal",
            None,
            None,
            None,
        )

    first = assistant()
    assert first.ops_status()["resolution_mode"] == "auto_resolve_safe"
    first.set_policy(resolution_mode="human_approval", paused=True)
    with app_scope("another-app"):
        next_session = assistant()
        assert next_session.ops_status()["resolution_mode"] == "human_approval"
        assert next_session.ops_status()["paused"]
        monkeypatch.setattr(cli_ops, "_audit_git_paths", lambda _: ())
        watcher = cli_ops.AutoAudit(
            tmp_path,
            live_directory(tmp_path),
            None,
            None,
            None,
            policy=_local_check_policy,
        )
        assert watcher.ops_status()["resolution_mode"] == "human_approval"
        assert watcher.ops_status()["paused"]
        watcher.set_policy(resolution_mode="auto_resolve_safe", paused=False)
    restarted = assistant()
    assert restarted.ops_status()["resolution_mode"] == "auto_resolve_safe"
    assert not restarted.ops_status()["paused"]


@pytest.mark.parametrize(
    "policy", [("human_approval", False), ("auto_resolve_safe", True)]
)
def test_queued_recheck_observes_external_opt_out(tmp_path, monkeypatch, policy):
    from unittest.mock import Mock

    from factoryline.cli_studio import LiveAssistant, _local_check_policy
    from factoryline.live_activity import live_directory

    monkeypatch.setenv("FACTORY_DOCTOR_AUTO_REPAIR", "1")
    index = tmp_path / "index"
    index.write_bytes(b"staged")
    pool = Mock()
    pilot = LiveAssistant(
        tmp_path,
        live_directory(tmp_path, create=True),
        "terminal",
        lambda _: pytest.fail("revoked check ran"),
        pool,
        index,
    )
    pilot.mode = "READY"
    stamp = pilot._index_stamp()
    pilot._maybe_recheck(stamp, False)
    _local_check_policy(tmp_path, policy)
    run, *args = pool.submit.call_args.args
    assert run(*args) == (stamp, "READY")
    assert pilot.auto_rechecks_triggered == 0


@pytest.mark.parametrize(
    "report",
    [
        {},
        {"verdict": "UNKNOWN"},
        {"verdict": "PASS"},
        {"verdict": "WARN", "receipt_sha256": "invalid"},
    ],
)
def test_malformed_staged_report_fails_closed(tmp_path, report):
    from factoryline.cli_studio import LiveAssistant
    from factoryline.live_activity import live_directory, live_view_snapshot

    index = tmp_path / "index"
    index.write_bytes(b"staged")
    pilot = LiveAssistant(
        tmp_path,
        live_directory(tmp_path, create=True),
        "terminal",
        lambda _: report,
        None,
        index,
    )
    with pytest.raises(ValueError, match="staged"):
        pilot._run()
    snapshot = live_view_snapshot(tmp_path)
    assert snapshot["daily_check"] is None
    assert snapshot["operations"][0]["status"] == "interrupted"


def test_local_assistant_policy_rejects_linked_preference(tmp_path):
    import os
    from factoryline.cli_studio import LiveAssistant
    from factoryline.live_activity import live_directory

    directory = live_directory(tmp_path, create=True)
    assistant = LiveAssistant(tmp_path, directory, "terminal", None, None, None)
    assistant.set_policy(resolution_mode="human_approval", paused=True)
    policy = tmp_path / ".factory" / "live-policy" / "checks.json"
    outside = tmp_path / "outside.json"
    outside.write_bytes(policy.read_bytes())
    policy.unlink()
    os.link(outside, policy)
    original = outside.read_bytes()
    restarted = LiveAssistant(tmp_path, directory, "terminal", None, None, None)
    assert restarted.ops_status()["resolution_mode"] == "human_approval"
    assert restarted.ops_status()["paused"]
    with pytest.raises(ValueError):
        restarted.set_policy(resolution_mode="auto_resolve_safe", paused=False)
    assert restarted.ops_status()["paused"]
    assert outside.read_bytes() == original


def test_stage_receipt_refuses_an_unrelated_run_manifest(tmp_path):
    from factoryline import verification

    directory = verification._directory(tmp_path, "proof", "first")
    directory.mkdir(parents=True)
    (directory / "manifest.json").write_text(
        json.dumps(
            {
                "schema": verification.SEQUENCE_SCHEMA,
                "feature": "proof",
                "run_id": "other",
                "stages": ["forge:build"],
            }
        ),
        encoding="utf8",
    )
    with pytest.raises(ValueError, match="identity"):
        verification.stage_record_matches(
            tmp_path, "proof", "first", {"sequence_position": 1}
        )


def test_propose_verified_fixes_proves_patches_in_sandbox_without_mutating_workspace(
    tmp_path,
):
    from factoryline.fix_workflow import propose_verified_fixes
    from factoryline.review_audits import security_scan

    target = tmp_path / "unsafe_cfg.py"
    original = (
        "import subprocess, yaml\n\n"
        "def load_cfg(raw: str):\n"
        "    return yaml.load(raw)\n\n"
        "def list_dir():\n"
        "    return subprocess.run('ls -la', shell=True)\n"
    )
    target.write_text(original, encoding="utf-8")
    scan = security_scan(tmp_path, cache_enabled=False)
    res = propose_verified_fixes(tmp_path, scan.get("findings", []), verify=True)

    assert res["schema"] == "factory.verified-fix-proposals.v1"
    assert res["authority"]["auto_apply"] is False
    assert res["authority"]["workspace_modified"] is False
    assert target.read_text(encoding="utf-8") == original
    assert res["total_proposals"] >= 1
    assert res["verified_count"] >= 1
    assert any(
        "yaml.safe_load(" in p["diff"] and p["verified"] for p in res["proposals"]
    )


def test_live_brick_router_and_fixes_endpoints_are_token_gated_and_read_only(tmp_path):
    import subprocess
    import time
    from http.server import ThreadingHTTPServer
    from factoryline.studio_evidence import route_bricks_for_paths
    from factoryline.live_activity import LiveOperation, live_directory
    from factoryline.studio import _ActivityHandler

    routed = route_bricks_for_paths(
        ["factoryline/studio_live.html", "factoryline/auth_token.py", "docs/spec.md"]
    )
    assert routed["schema"] == "factory.brick-router.v1"
    assert {"factory", "specline", "forge", "prestige", "redteam"} <= set(
        routed["required_bricks"]
    )
    assert "appforge" in routed["skipped_bricks"]

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "app.py").write_text(
        "import yaml\ndef parse(s: str):\n    return yaml.load(s)\n",
        encoding="utf-8",
    )
    (tmp_path / "ui.html").write_text("<main>ok</main>\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "app.py", "ui.html"], check=True)

    directory = live_directory(tmp_path, create=True)
    LiveOperation(directory, "factory", "check", "codex").record(
        status="finished", exit_code=0
    )

    handler = type(
        "RouterActivity",
        (_ActivityHandler,),
        {"studio_root": tmp_path, "studio_token": "route-tok"},
    )
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.daemon_threads = True
        server.last_view = time.monotonic()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        addr = server.server_address
        hdr = {"X-Factory-Studio-Token": "route-tok"}
        try:
            assert _ops_http(addr, "GET", "/api/live/brick-router")[0] == 403
            assert _ops_http(addr, "GET", "/api/live/cpu")[0] == 403
            code, sample = _ops_http(addr, "GET", "/api/live/cpu", hdr)
            assert code == 200 and set(sample) == {"cpu_percent", "ram_percent"}
            for value in sample.values():
                assert value is None or (type(value) is int and 0 <= value <= 100)
            assert _ops_http(addr, "GET", "/api/live/fixes")[0] == 403

            st, router_data = _ops_http(addr, "GET", "/api/live/brick-router", hdr)
            assert st == 200 and router_data["diff_scope"] == "staged"
            assert "prestige" in router_data["required_bricks"]
            assert router_data["bricks"]["factory"]["live_verdict"] == "pending"
            assert not router_data["release_readiness"]["ready_for_human_review"]

            st2, fixes_data = _ops_http(addr, "GET", "/api/live/fixes", hdr)
            assert st2 == 200 and fixes_data["authority"]["auto_apply"] is False
            assert fixes_data["verified_count"] >= 1
        finally:
            server.shutdown()
            thread.join(timeout=2)


def test_live_router_rejects_stale_and_unavailable_evidence(tmp_path, monkeypatch):
    from factoryline import studio_evidence as router
    from factoryline.live_activity import _dependency_input

    assert router._changed_workspace_paths(tmp_path) == ([], "unavailable")
    paths = [
        ".github/workflows/build.yml",
        "./.github/workflows/build.yml",
        "a/go.sum",
        "notes.json",
        "lib/main.swift",
    ]
    routed = router.route_bricks_for_paths(paths, _dependency_input)
    assert routed["total_paths"] == 4
    secrets = [
        "server.key",
        "cert.pem",
        ".env",
        ".env.dev",
        "credential-store.py",
        "redteam/a.py",
    ]
    assert router.route_bricks_for_paths(secrets)["bricks"]["redteam"][
        "matched_count"
    ] == len(secrets)
    assert routed["bricks"]["redteam"]["matched_count"] == 2
    assert routed["bricks"]["hsf"]["matched_count"] == 1
    assert routed["bricks"]["forge"]["matched_count"] == 1
    monkeypatch.setattr(router, "_git_paths", lambda *_: [f"f{n}" for n in range(257)])
    assert router._changed_workspace_paths(tmp_path)[1] == "truncated"
    monkeypatch.setattr(router, "_git_paths", lambda *_: ["readme.txt"])
    check = dict(
        scope="staged", verdict="PASS", receipt_bound=True, receipt_sha256="a" * 64
    )
    row = dict(check, action="check", exit_code=0, status="finished")
    view = dict(daily_check=check, last_gate_by_brick={"factory": row})
    ctx = dict(impact={}, state="match", receipt=check["receipt_sha256"])

    def ready():
        report = router.brick_router_snapshot(
            tmp_path,
            view,
            lambda *_, routed_paths: routed_paths.append("readme.txt") or ctx,
            _dependency_input,
        )
        return report["release_readiness"]["ready_for_human_review"]

    assert ready()
    ctx["state"] = "changed"
    assert not ready()
    ctx.update(state="match", impact={"dependencies": 1})
    assert not ready()
    check["dependency_check"] = "PASS"
    assert ready()
    row["receipt_sha256"] = "b" * 64
    assert not ready()
    row["action"] = "help"
    row["receipt_sha256"] = check["receipt_sha256"]
    assert not ready()


def test_live_foundry_modes_and_opt_in_previews(tmp_path):
    from factoryline.live_activity import live_view_snapshot
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    frame = live_view_snapshot(tmp_path)
    requests, errors = [], []
    with api.sync_playwright() as motor:
        if not Path(motor.chromium.executable_path).is_file():
            pytest.skip("Live panel verification requires Chromium")
        with motor.chromium.launch() as browser:
            page = browser.new_page(viewport={"width": 360, "height": 800})
            page.on("pageerror", lambda e: errors.append(str(e)))

            def respond(route):
                url = route.request.url
                if "/activity" in url:
                    route.fulfill(
                        body=_activity_html("fixture"), content_type="text/html"
                    )
                elif url.endswith("/brick-router"):
                    requests.append("route")
                    route.fulfill(
                        json={
                            "diff_scope": "staged",
                            "preview_available": True,
                            "next_step": {"phase": "verify", "brick": "hsf"},
                        }
                    )
                elif url.endswith("/fixes"):
                    requests.append("preview")
                    route.fulfill(json={"proposals": []})
                else:
                    route.fulfill(json=frame if url.endswith("/api/live") else {})

            page.route("**/*", respond)
            url = "http://studio.test/activity?view=guided&panel=1"
            page.goto(url)
            expect = api.expect
            floor = page.locator("#foundry-floor")
            page.wait_for_function("latestLive")
            page.evaluate("""() => {
              clearTimeout(timer);
              const help={brick:'factory',action:'help',exit_code:0,status:'finished'};
              paint({...latestLive,operations:[help],weekly:{passes:2,checks:2,streak:2}});
            }""")
            expect(floor).to_have_attribute("data-sealed", "false")
            expect(page.locator("#foundry-shields, .foundry-metrics")).to_have_count(0)
            expect(page.locator("header #foundry-mode-switch")).to_be_visible()
            expect(page.locator("header #check-settings")).to_be_visible()
            page.evaluate("""() => {
              const stage={module:'forge',stage:'test',started_at:'2026-12-12T09:15:00Z'};
              window.liveStage={...latestLive.assembly,status:'active',current_stage:stage};
              paint({...latestLive,assembly:liveStage});
            }""")
            expect(floor).to_have_attribute("data-cooking", "true")
            expect(page.locator("#foundry-handoff-chip")).to_be_hidden()
            page.evaluate("""() => paint({...latestLive,assembly:{...liveStage,recent_handoffs:[{
               from_module:'specline',from_stage:'intent',to_module:'forge',to_stage:'test',
               started_at:liveStage.current_stage.started_at}]}})""")
            expect(page.locator("#foundry-handoff-chip")).to_contain_text("→")
            page.locator("#foundry-style-enterprise").press("Enter")
            assert page.locator(".foundry-scene").evaluate(
                "el=>!el.getAnimations({subtree:true}).some(a=>a.playState==='running'&&a.animationName)"
            )
            page.locator("#pause").click()
            expect(floor).to_have_attribute("data-cooking", "false")
            page.evaluate("() => document.querySelector('[data-mode=pro]').click()")
            page.goto(url)
            expect(page.locator("html")).to_have_attribute("data-view", "pro")
            expect(floor).to_have_attribute("data-tone-mode", "enterprise")
            page.keyboard.press("f")
            expect(page.locator("#router-preview")).to_be_enabled()
            expect(page.locator("#router-next")).to_contain_text("Recompile")
            assert requests == ["route"]
            page.locator("#router-preview").click()
            expect(page.locator("#fix-list")).to_contain_text("No suggestions")
            assert requests == ["route", "preview"]
            assert page.evaluate("document.body.scrollWidth <= innerWidth")
            assert not errors


def test_live_factory_floor_ships_without_external_resources():
    import re

    html = (Path(__file__).parents[1] / "factoryline/studio_live.html").read_text(
        encoding="utf-8"
    )
    # Only the confirmed share action may open these composer URLs.
    composers = html[html.index("urls: {", html.index("const shareRepoUrl")) :]
    composers = composers[: composers.index("},")]
    template = re.compile(r"`https://([^/`]+)(/[^`]+)`")
    assert template.findall(composers) == [
        ("x.com", "/intent/tweet?text=${encodeURIComponent(x)}"),
        (
            "www.linkedin.com",
            "/feed/?shareActive=true&text=${encodeURIComponent(linkedin)}",
        ),
        ("bsky.app", "/intent/compose?text=${encodeURIComponent(bluesky)}"),
        (
            "www.reddit.com",
            "/submit?title=${encodeURIComponent(redditTitle)}&text=${encodeURIComponent(reddit)}",
        ),
    ]
    assert re.search(
        r'compose\.addEventListener\("click", \(\) => \{\s*openWithConfirmation\(\(\) => \{'
        r"\s*if \(!currentShare\.urls\[sharePlat\]\) return;"
        r'\s*window\.open\(currentShare\.urls\[sharePlat\], "_blank", "noopener,noreferrer"\)',
        html,
    )
    # All other external references are links, the repository URL or SVG namespaces.
    remaining = html.replace(composers, template.sub("", composers), 1)
    hosts = set(re.findall(r"(?:https?:)?//((?:[\w-]+\.)+[a-z]{2,})", remaining))
    assert hosts == {"github.com", "buy.stripe.com", "www.w3.org"}
    assert not re.search(r"@import|@font-face|<link\b|<img\b|<script[^>]+src=", html)
    assert not re.findall(r"url\((?!#)", html)
    scene = html[
        html.index("const STATION_X=") : html.index('const floor = pilotNode("found')
    ]
    assert 'getContext("webgl2"' in scene
    assert not re.search(r"fetch\(|XMLHttp|new Image|import\(|\beval\b|Worker", scene)


def _assert_factory_floor_starts_empty(page, expect):
    floor = page.locator("#foundry-floor")
    scene = page.locator(".foundry-scene")
    stages = page.locator("#foundry-stage-pills [data-stage]")
    expect(floor).to_have_attribute("data-empty", "true")
    expect(page.locator("#hud-streak")).to_have_text("Streak 0")
    assert not page.locator("#foundry-stage-pills [title]").count()
    expect(scene).not_to_have_attribute("data-render", "pending", timeout=20000)
    # A machine without WebGL2 keeps the drawn line instead of a blank stage.
    render = scene.get_attribute("data-render")
    assert render in ("webgl", "flat")
    expect(
        page.locator("canvas" if render == "webgl" else ".foundry-flat")
    ).to_be_visible()
    expect(page.locator("#foundry-status-pill")).to_have_text("Ready")
    expect(page.locator("#hud-badges")).to_contain_text("Badges 0/4")
    for stage in stages.all():
        expect(stage).to_contain_text("Level 0")
    return render


def _assert_factory_unsealed(page, expect):
    floor = page.locator("#foundry-floor")
    stages = page.locator("#foundry-stage-pills [data-stage]")
    expect(floor).to_have_attribute("data-sealed", "false")
    expect(page.locator("#hud-seal")).to_be_hidden()
    expect(stages.nth(3)).to_have_attribute("data-lit", "idle")
    assert floor.get_attribute("data-just-sealed") is None


def _assert_factory_floor_follows_a_run(page, expect, render, motion):
    floor = page.locator("#foundry-floor")
    scene = page.locator(".foundry-scene")
    stages = page.locator("#foundry-stage-pills [data-stage]")
    # Let a poll in flight finish, then supply each frame directly.
    page.evaluate("poll = () => {}")
    page.wait_for_timeout(900)
    page.evaluate("""() => {
      const op={brick:"factory",action:"proof",status:"running",elapsed_ms:9};
      window.week={checks:7,passes:3,streak:2,repairs:0,boss_wins:0,days:[0,0,0,0,0,0,3]};
      window.base=latestLive;
      paint({...base,active_by_brick:{factory:op},operations:[op],weekly:week,
        proof_outcomes:{...base.proof_outcomes,caught:1}});
    }""")
    expect(floor).to_have_attribute("data-cooking", "true")
    for stage, level in zip(stages.all(), (3, 2, 1, 0)):
        expect(stage).to_contain_text(f"Level {level}")
    expect(page.locator("#hud-streak")).to_have_text("Streak 2")
    expect(stages.nth(2)).to_have_attribute("aria-current", "step")
    stages.nth(0).click()
    expect(page.locator("#stage-tip")).to_contain_text(
        "Level 3 · 7 checks run in the last 7 days. Level 4 at 15."
    )
    stages.nth(0).click()
    if render == "webgl":
        expect(scene).to_have_attribute(
            "data-motion", "still" if motion == "reduce" else "running"
        )
    if render == "webgl" and motion != "reduce":
        page.locator("#foundry-style-enterprise").click()
        expect(scene).to_have_attribute("data-motion", "still")
        page.locator("#foundry-style-solo").click()


def _assert_factory_seal_needs_a_matching_receipt(page, expect, motion):
    floor = page.locator("#foundry-floor")
    _assert_factory_unsealed(page, expect)
    # PASS from an earlier change is history. It must not light the vault.
    page.evaluate("""() => {
      window.passed={verdict:"PASS",scope:"staged",receipt_bound:true,receipt_sha256:"a".repeat(64),
        milestone:"passed",lanes:1,elapsed_ms:5};
      scopeData={state:"changed",receipt:"a".repeat(64)}; scopePoll=performance.now();
      paint({...base,weekly:week,daily_check:passed});
    }""")
    expect(page.locator("#foundry-status-pill")).to_have_text("Last check")
    _assert_factory_unsealed(page, expect)
    page.evaluate("""() => {
      const pin="b".repeat(64);
      scopePending=false; scopeData={state:"match",receipt:pin}; scopePoll=performance.now();
      paint({...base,weekly:week,daily_check:{...passed,receipt_sha256:pin}});
    }""")
    expect(floor).to_have_attribute("data-sealed", "true")
    expect(page.locator("#hud-seal")).to_have_text("Proof sealed · bbbbbbbb")
    assert (floor.get_attribute("data-just-sealed") == "true") is (
        motion == "no-preference"
    )


def _assert_factory_blocker_comes_first(page, expect, motion):
    floor = page.locator("#foundry-floor")
    page.evaluate("""() => {
      const failed={brick:"factory",action:"check",status:"finished",exit_code:2,verdict:"BLOCK",
        started_at:"2026-01-01T00:00:00Z"};
      paint({...base,weekly:week,operations:[failed],issue_history:[failed],latest_by_brick:{factory:failed},
        daily_check:{...passed,verdict:"BLOCK"},
        focus:{situation:"ATTENTION",focus_brick:"factory",next_action:"REVIEW_FAILURE"}});
    }""")
    _assert_factory_unsealed(page, expect)
    expect(floor).to_have_attribute("data-alert", "true")
    expect(page.locator("#foundry-jump")).to_have_text("Review issues")
    # The blocker sits directly under the scene, ahead of every score.
    assert page.evaluate("""() => {
      const top=id=>document.getElementById(id).getBoundingClientRect().top;
      return top("foundry-stage-pills")<top("focus-step") && top("focus-step")<top("summary") &&
        document.documentElement.scrollWidth<=innerWidth;
    }""")
    if motion == "reduce":
        assert floor.evaluate("""el => !el.getAnimations({subtree:true})
            .some(a => a.playState==="running" && a.animationName)""")


def _assert_other_modes_hide_the_factory_floor(page, expect):
    floor = page.locator("#foundry-floor")
    page.locator('[data-cf-set-mode="balanced"]').click()
    for hidden in (".foundry-stage-wrap", "#game-hud", "canvas"):
        expect(page.locator(hidden)).to_be_hidden()
    for level in page.locator(".stage-level").all():
        expect(level).to_be_hidden()
    expect(floor).to_be_visible()
    assert page.locator("#foundry-floor #focus-step").count() == 0
    page.locator('[data-cf-set-mode="senior"]').click()
    page.evaluate("weekly.open=true; trail.open=true")
    expect(page.locator("#week-head")).to_contain_text("3 changes passed")
    expect(page.locator("#week-head")).not_to_contain_text("in a row")
    for selector in (
        "#foundry-floor",
        ".foundry-scene",
        "#game-hud",
        "#hud-seal",
        "#proof-trail",
        ".achievements",
        "#week-prize",
    ):
        expect(page.locator(selector)).to_be_hidden()


@pytest.mark.parametrize("motion", ["no-preference", "reduce"])
def test_live_factory_floor_is_truthful_and_scoped_to_its_mode(tmp_path, motion):
    from factoryline.live_activity import live_view_snapshot
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    expect = api.expect
    frame = live_view_snapshot(tmp_path)
    policy = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' blob:"
    )
    errors, urls = [], []

    def respond(route):
        urls.append(route.request.url)
        if "/activity" in route.request.url:
            route.fulfill(
                body=_activity_html("fixture"),
                content_type="text/html",
                headers={"Content-Security-Policy": policy},
            )
        else:
            live = route.request.url.endswith("/api/live")
            route.fulfill(json=frame if live else {})

    with api.sync_playwright() as motor:
        if not Path(motor.chromium.executable_path).is_file():
            pytest.skip("Live panel verification requires Chromium")
        with motor.chromium.launch() as browser:
            page = browser.new_page(
                viewport={"width": 380, "height": 800}, reduced_motion=motion
            )
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on(
                "console",
                lambda m: errors.append(m.text)
                if "Content Security Policy" in m.text
                else None,
            )
            page.route("**/*", respond)
            page.goto("http://studio.test/activity?view=guided&panel=1")
            render = _assert_factory_floor_starts_empty(page, expect)
            _assert_factory_floor_follows_a_run(page, expect, render, motion)
            _assert_factory_seal_needs_a_matching_receipt(page, expect, motion)
            _assert_factory_blocker_comes_first(page, expect, motion)
            _assert_other_modes_hide_the_factory_floor(page, expect)

            # Senior never starts the renderer when it is the saved mode.
            page.reload()
            expect(page.locator("html")).to_have_attribute("data-cf-mode", "senior")
            expect(page.locator("#senior-verdict")).not_to_have_text("Loading")
            expect(page.locator(".foundry-scene")).to_have_attribute(
                "data-render", "pending"
            )
            assert all(url.startswith("http://studio.test/") for url in urls)
            assert not errors


def test_live_verified_fixes_do_not_scan_unreviewed_scope(tmp_path, monkeypatch):
    from factoryline import fix_workflow, review_audits

    calls = []
    (tmp_path / "a.py").write_text("a = 1")

    def scan(*a, **kw):
        assert a[0] != tmp_path and [p.name for p in a[0].iterdir()] == ["a.py"]
        calls.append(kw)
        return {"findings": [{"path": "other.py", "line": 1}]}

    monkeypatch.setattr(review_audits, "security_scan", scan)
    monkeypatch.setattr(
        fix_workflow,
        "_build_single_fix_proposal",
        lambda *a, **k: pytest.fail("other.py is outside the change"),
    )
    for paths, scope in [
        (["a.py"], "truncated"),
        (["b.ts"], "staged"),
        (["a.py"], "pr"),
    ]:
        assert not fix_workflow.live_verified_fixes(tmp_path, paths, scope)["proposals"]
    assert not calls
    result = fix_workflow.live_verified_fixes(tmp_path, ["a.py"], "working_tree")
    assert len(calls) == 1 and not result["proposals"]
    assert fix_workflow.live_verified_fixes(tmp_path, ["gone.py"], "staged")[
        "incomplete"
    ]
    assert fix_workflow.live_verified_fixes(
        tmp_path, [f"x{n}.py" for n in range(65)], "staged"
    )["incomplete"]
    assert not result["authority"]["workspace_modified"]


def test_live_preflight_revocation_and_index_drift(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from factoryline.cli_studio import LiveAssistant
    from factoryline.live_activity import live_directory

    index = tmp_path / "index"
    index.write_bytes(b"first")
    with ThreadPoolExecutor(max_workers=1) as pool:
        a = LiveAssistant(
            tmp_path,
            live_directory(tmp_path, create=True),
            "terminal",
            lambda _: pytest.fail("unapproved dispatch"),
            pool,
            index,
        )
        a.set_policy(resolution_mode="auto_resolve_safe")
        stamp = a._index_stamp()
        a.mode = "UNAVAILABLE"
        a._maybe_recheck(stamp, False)
        assert a.pending is None
        a.mode = "READY"
        revision = a.policy_revision
        a.set_policy(paused=True)
        a.set_policy(paused=False)
        assert a._approved_recheck(stamp, revision) == (stamp, "READY")
        a.foreground = True
        assert a._approved_recheck(stamp, a.policy_revision) == (stamp, "READY")
        a.foreground = False
        index.write_bytes(b"new content")
        assert a._approved_recheck(stamp, a.policy_revision) == (stamp, "READY")
        a.breaker_open = True
        a.set_policy(resolution_mode="human_approval")
        a.set_policy(resolution_mode="auto_resolve_safe")
        assert a.ops_status()["circuit_breaker"]["open"]
        assert a.auto_rechecks_triggered == 0


def test_live_router_current_pr_brick_evidence(tmp_path, monkeypatch):
    import subprocess
    import time
    from factoryline import live_activity as live, studio_evidence as router, webmcp
    from factoryline.repo_coordination import _check_snapshot

    def git(*args):
        return (
            subprocess.check_output(
                [
                    "git",
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.org",
                    *args,
                ],
                cwd=tmp_path,
            )
            .strip()
            .decode()
        )

    git("init", "-q")
    git("commit", "--allow-empty", "-m", "base")
    base = git("rev-parse", "HEAD")
    (tmp_path / ".git/info/exclude").write_text("/.factory/\n")
    src = tmp_path / "pricing.tsx"
    src.write_text("export const price = 1")
    git("add", src.name)
    git("commit", "-m", "change")
    snapshot = _check_snapshot(tmp_path, time.monotonic() + 10, base, False)
    lane = dict(
        lane="assembly",
        feature="private-title",
        state="PASS",
        stages=dict(forgeline="passed", hsf="passed", prestige="passed"),
        verification_sha256="a" * 64,
    )
    rows = [lane, dict(lane, stages={"hsf": "failed"})]
    assert not webmcp.verified_bricks(rows, live._weekly_digest, live._audit_history)
    assert not webmcp.verified_bricks(
        [dict(lane, verification_sha256="")], live._weekly_digest, live._audit_history
    )
    report = dict(
        schema="factory.check.v1",
        task="feature",
        scope="pr",
        verdict="PASS",
        elapsed_ms=42,
        lanes=[lane],
        snapshot=snapshot,
    )
    report["receipt_sha256"] = live.compat_sha(report)
    directory = live.live_directory(tmp_path, create=True)
    op = live.LiveOperation(directory, "factory", "check", "codex")
    monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
    live.record_daily_check(tmp_path, report)
    op.record(status="finished", exit_code=0)
    view = live.live_view_snapshot(tmp_path)
    assert "private-title" not in str(view)

    # Test multiple UI states against one real Git read. Re-read after an edit.
    names = []
    context = live._review_context(tmp_path, view["daily_check"], routed_paths=names)
    assert context["state"] == "match" and names == [src.name]

    def same_frame(root, check, *, routed_paths):
        routed_paths.extend(names)
        return context

    def read(review=same_frame):
        return router.brick_router_snapshot(
            tmp_path, view, review, live._dependency_input
        )

    route = read()
    assert route["diff_scope"] == "pr", route
    assert route["next_step"] == {"phase": "review"}
    assert set(route["release_readiness"]["passed_required"]) == {
        "factory",
        "hsf",
        "forge",
        "prestige",
    }
    view["last_gate_by_brick"]["factory"] = dict(
        action="audit", status="finished", exit_code=0
    )
    assert read()["next_step"] == {"phase": "review"}
    view["last_gate_by_brick"]["factory"]["exit_code"] = 2
    assert read()["next_step"] == {"phase": "repair", "brick": "factory"}
    view["last_gate_by_brick"]["factory"]["exit_code"] = 0
    view["active_by_brick"] = {"hsf": {"status": "running"}}
    assert read()["next_step"] == {"phase": "checking", "brick": "hsf"}
    view["active_by_brick"] = {}
    src.write_text("export const price = 2")
    stale = read(live._review_context)
    assert not stale["release_readiness"]["passed_required"]
    assert not stale["release_readiness"]["ready_for_human_review"]


def test_live_recheck_exclusive_across_editor_processes(tmp_path):
    import subprocess
    import sys
    from concurrent.futures import ThreadPoolExecutor
    from factoryline.cli_studio import LiveAssistant, _claim_staged_check
    from factoryline.live_activity import app_scope, live_directory

    directory = live_directory(tmp_path, create=True)
    index = tmp_path / "index"
    index.write_bytes(b"snapshot")
    invoked = []

    def request(action):
        invoked.append(action)
        index.write_bytes(b"different snapshot")
        return {"verdict": "PASS", "receipt_sha256": "a" * 64}

    # Exercise the same OS lock in another interpreter and force an unclean exit.
    script = (
        "from factoryline.cli_studio import _claim_staged_check\n"
        "from pathlib import Path\nimport sys\n"
        "with _claim_staged_check(Path(sys.argv[1])) as held:\n"
        " print(held,flush=True)\n sys.stdin.read(1)\n"
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        pilot = LiveAssistant(tmp_path, directory, "codex", request, pool, index)
        pilot.set_policy(resolution_mode="auto_resolve_safe")
        pilot.stamp = pilot._index_stamp()
        with subprocess.Popen(
            [sys.executable, "-c", script, str(directory)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as child:
            try:
                assert (
                    pool.submit(child.stdout.readline).result(timeout=20).strip()
                    == "True"
                )
                assert (
                    pilot._approved_recheck(pilot.stamp, pilot.policy_revision)[1]
                    == "DEFERRED"
                )
                assert pilot.recheck()
                assert pilot.pending.result(timeout=5)[1] == "DEFERRED"
                assert pilot.status()["state"] == "WAITING"
                assert not invoked and pilot.auto_rechecks_triggered == 0
                assert pilot.ops_status()["last_receipt_sha256"] is None
                with app_scope("different-app"):
                    with _claim_staged_check(
                        live_directory(tmp_path, create=True)
                    ) as free:
                        assert free
            finally:
                child.kill()
                child.wait(timeout=10)
        # Windows can signal process exit before releasing its byte-range lock.
        # Observe kernel readiness before issuing exactly one new check.
        deadline = time.monotonic() + 5
        while True:
            with _claim_staged_check(directory) as ready:
                if ready:
                    break
            assert time.monotonic() < deadline, "dead editor retained its lock"
            time.sleep(0.01)
        assert pilot.recheck()
        assert pilot.pending.result(timeout=5)[1] == "STALE"
        assert invoked == ["check"]
        assert pilot.ops_status()["last_verdict"] is None
        assert not list(directory.glob("operation-*.daily"))
        assert pilot.status()["state"] == "WAITING"


def test_live_recheck_does_not_follow_lock_alias(tmp_path):
    import os
    from factoryline.cli_studio import _claim_staged_check

    source = tmp_path / "source"
    source.write_bytes(b"original")
    os.link(source, tmp_path / "recheck.lock")
    with pytest.raises(ValueError):
        with _claim_staged_check(tmp_path):
            pytest.fail("Unexpected dispatch")
    assert source.read_bytes() == b"original"


def test_unserved_live_template_explains_connection_without_polling():
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    raw = (Path(__file__).parents[1] / "factoryline/studio_live.html").resolve()
    errors, calls = [], []
    with api.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.on("request", lambda req: calls.append(req.url))
        page.goto(raw.as_uri())
        assert not errors and calls == [raw.as_uri()]
        assert "factory-live --root . --attach" in page.locator("body").inner_text()
        assert not page.locator("#connection").is_visible()
        browser.close()
    served = _activity_html("local-session")
    assert "application/x-factory-live" not in served
    assert "let token = " in served


def test_live_ui_resilient_reconnect_and_token_refresh_contract():
    from factoryline.studio import ACTIVITY_FRAME_ANCESTORS, _activity_html

    html = _activity_html("tok-resilient-1234567890")
    assert 'let token = "tok-resilient-1234567890";' in html
    assert "async function refreshSessionToken(" in html
    assert "if (response.status === 403 && await refreshSessionToken())" in html
    assert 'window.addEventListener("online", kickReconnect)' in html
    assert 'window.addEventListener("focus", kickReconnect)' in html
    assert 'window.addEventListener("pageshow", kickReconnect)' in html
    assert "Math.min(3000," in html
    assert "http://[::1]:*" in ACTIVITY_FRAME_ANCESTORS
    assert "*" not in ACTIVITY_FRAME_ANCESTORS.split()
    assert "https:" not in ACTIVITY_FRAME_ANCESTORS


def test_live_launch_check_endpoint_and_three_mode_senior_ui(tmp_path):
    from http.server import ThreadingHTTPServer
    import threading
    import time
    from factoryline.fix_workflow import live_launch_check_bundle
    from factoryline.studio import _ActivityHandler

    (tmp_path / ".env").write_text("SECRET_KEY=demo\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")

    direct = live_launch_check_bundle(tmp_path)
    assert direct["schema"] == "factory.live-launch-check.v1"
    assert direct["report"]["verdict"] == "not_ready"
    assert direct["report"]["authority"]["workspace_modified"] is False

    html = (
        Path(__file__).resolve().parents[1] / "factoryline" / "studio_live.html"
    ).read_text(encoding="utf-8")
    for marker in (
        'data-cf-set-mode="factory"',
        'data-cf-set-mode="balanced"',
        'data-cf-set-mode="senior"',
        'id="senior-deck"',
        'id="launch-drawer"',
        "/api/live/launch-check",
    ):
        assert marker in html

    handler = type(
        "LaunchActivity",
        (_ActivityHandler,),
        {"studio_root": tmp_path, "studio_token": "launch-tok"},
    )
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.daemon_threads = True
        server.last_view = time.monotonic()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        addr = server.server_address
        try:
            assert _ops_http(addr, "GET", "/api/live/launch-check")[0] == 403
            hdr = {
                "X-Factory-Studio-Token": "launch-tok",
                "Sec-Fetch-Site": "same-origin",
            }
            status, body = _ops_http(addr, "GET", "/api/live/launch-check", hdr)
            assert status == 200
            assert body["schema"] == "factory.live-launch-check.v1"
            assert body["report"]["blocker_count"] >= 1
        finally:
            server.shutdown()
            thread.join(timeout=2)


def test_live_deadline_accepts_exact_bounds_and_discards_private_invalid_fields():
    from factoryline.meter import live_deadline

    row = {
        "verdict": "INCOMPLETE",
        "deadline": {
            "phase": "reading files",
            "seconds": 86400,
            "audited": 2,
            "total": 3,
            "cleanup_confirmed": False,
            "private_output": "secret",
        },
    }
    assert live_deadline(row) == {
        "deadline": {
            "phase": "reading files",
            "seconds": 86400,
            "audited": 2,
            "total": 3,
            "cleanup_confirmed": False,
        }
    }
    assert live_deadline(row, {"files_audited": True, "files_discovered": 3}) == {
        "deadline": {
            "phase": "reading files",
            "seconds": 86400,
            "cleanup_confirmed": False,
        }
    }
    row["deadline"]["seconds"] = 86401
    assert live_deadline(row) == {}
    row["deadline"]["seconds"] = 1
    row["verdict"] = "PASS"
    assert live_deadline(row) == {}


def test_decision_safe_yaml_reads_plain_data_with_either_parser(monkeypatch):
    import sys
    import yaml
    from types import SimpleNamespace
    from factoryline import read_yaml

    assert read_yaml(b"steps: [{id: a}]") == {"steps": [{"id": "a"}]}
    with pytest.raises(yaml.YAMLError):
        read_yaml("!!python/object/apply:os.getcwd []")
    without_c = SimpleNamespace(
        __with_libyaml__=False, SafeLoader="safe", load=lambda raw, Loader: Loader
    )
    monkeypatch.setitem(sys.modules, "yaml", without_c)
    assert read_yaml(b"steps: []") == "safe"


_FACTORY_THEME_AUDIT = r"""() => {
  const pen=document.createElement("canvas").getContext("2d",{willReadFrequently:true});
  const rgba=c=>{pen.clearRect(0,0,1,1);pen.fillStyle=c;pen.fillRect(0,0,1,1);
    const d=pen.getImageData(0,0,1,1).data;return [d[0],d[1],d[2],d[3]/255]};
  const over=(a,b)=>[0,1,2].map(i=>a[i]*a[3]+b[i]*(1-a[3])).concat(1);
  const light=c=>{const [r,g,b]=c.slice(0,3).map(v=>(v/=255)<=.03928?v/12.92:((v+.055)/1.055)**2.4);
    return .2126*r+.7152*g+.0722*b};
  const name=e=>e.id||e.className||e.tagName, small=[], faint=[], targets=[];
  for(const e of document.querySelectorAll("main *")){
    if(e.closest("svg,.sr-only,option")||!e.checkVisibility({visibilityProperty:true}))continue;
    const style=getComputedStyle(e), box=e.getBoundingClientRect();
    if(box.width<2||box.height<2)continue;
    if(e.matches("button,summary,a[href]")){
      // Count the area that answers a tap, which can be larger than the drawn control.
      e.scrollIntoView({block:"center"});
      const r=e.getBoundingClientRect(), x=r.x+r.width/2, y=r.y+r.height/2;
      const hit=at=>{const found=document.elementFromPoint(x,at);return found&&(e===found||e.contains(found))};
      let height=0;
      for(const step of [-1,1]) for(let at=step<0?y:y+1;hit(at)&&height<60;at+=step)height++;
      if(height<44&&!e.disabled)targets.push([name(e),height]);
    }
    if(![...e.childNodes].some(n=>n.nodeType===3&&n.data.trim()))continue;
    if(parseFloat(style.fontSize)<12)small.push([name(e),style.fontSize]);
    if(e.closest(":disabled"))continue;
    const layers=[];
    for(let n=e;n;n=n.parentElement){const c=rgba(getComputedStyle(n).backgroundColor);if(c[3])layers.push(c);if(c[3]===1)break}
    const back=layers.reverse().reduce((under,c)=>over(c,under),[255,255,255,1]);
    const [hi,lo]=[light(over(rgba(style.color),back)),light(back)].sort((a,b)=>b-a);
    const ratio=(hi+.05)/(lo+.05);
    if(ratio<4.5)faint.push([name(e),e.textContent.trim().slice(0,24),+ratio.toFixed(2)]);
  }
  return {small,faint,targets,wide:document.documentElement.scrollWidth-innerWidth};
}"""


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_live_factory_theme_covers_every_panel_and_no_other_mode(tmp_path, theme):
    from factoryline.live_activity import live_view_snapshot
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    frame = live_view_snapshot(tmp_path)

    def respond(route):
        if "/activity" in route.request.url:
            route.fulfill(body=_activity_html("fixture"), content_type="text/html")
        else:
            live = route.request.url.endswith("/api/live")
            route.fulfill(json=frame if live else {})

    # Every panel the page can show, not only the ones open on first load.
    surfaces = (
        "header.bar",
        "#foundry-floor",
        ".pipeline-wrap",
        "#auto-audit",
        ".panel-coach .pilot",
        "#scoreboard",
        "#last-check",
        "#bridge",
        ".proof-outcomes",
        "#token-lab",
        ".panel:has(#operations)",
        "#ops-drawer",
        "#launch-drawer",
        "#router-drawer",
        "footer.bar",
    )
    with api.sync_playwright() as motor:
        if not Path(motor.chromium.executable_path).is_file():
            pytest.skip("Live panel verification requires Chromium")
        with motor.chromium.launch() as browser:
            page = browser.new_page(viewport={"width": 450, "height": 900})
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.route("**/*", respond)
            # Loopback is a secure context, as in the real viewer.
            page.goto(f"http://127.0.0.1/activity?view=guided&theme={theme}")
            api.expect(page.locator("#foundry-status-pill")).to_have_text("Ready")
            # :has() on the page root or main restyles every element on each repaint.
            assert not page.evaluate("""() => {
              const found=[], read=rules => { for (const rule of rules) {
                if (/(^|[\\s,&])(html|main|body|&)(\\[[^\\]]*\\])*:has\\(/.test(rule.selectorText || "")) found.push(rule.selectorText);
                if (rule.cssRules) read(rule.cssRules);
              }};
              [...document.styleSheets].forEach(sheet => read(sheet.cssRules));
              return found;
            }""")
            page.evaluate("poll = () => {}")
            page.wait_for_timeout(900)
            # One recorded failure and one live command, with every drawer open.
            page.evaluate("""() => {
              const live={brick:"factory",action:"proof",status:"running",elapsed_ms:9};
              const failed={brick:"forge",action:"check",status:"finished",exit_code:2,verdict:"BLOCK",
                started_at:"2026-01-01T00:00:00Z"};
              window.busy={...latestLive,active_by_brick:{factory:live},latest_by_brick:{forge:failed},
                operations:[live,failed],issue_history:[failed]};
              // A reply that was already on its way must not replace this state on a slow computer.
              const show=paint;
              paint=()=>show(busy);
              paint();
              for(const id of ["ops-drawer","launch-drawer","router-drawer","last-check"])
                document.getElementById(id).hidden=false;
              document.querySelectorAll("main details").forEach(d=>{d.open=true});
              document.getElementById("factory-tools").click();
              for(const id of ["scope-lenses","review-lenses"]){
                document.getElementById(id).hidden=false;
                document.getElementById(id).replaceChildren(...["checked","attention","limited","unmeasured"].map(state=>
                  Object.assign(document.createElement("span"),{textContent:"Security " + state})));
                for(const lens of document.getElementById(id).children)lens.dataset.state=lens.textContent.slice(9);
              }
            }""")
            finish = """selectors => selectors.map(selector => {
              const style=getComputedStyle(document.querySelector(selector));
              return [selector,style.backgroundImage.split("gradient(").length>3 && style.boxShadow!=="none"];
            })"""
            assert [
                s for s, plated in page.evaluate(finish, surfaces) if not plated
            ] == []
            machines = page.locator(".brick .machine")
            assert machines.count() == 7
            assert len(set(machines.evaluate_all("m => m.map(e => e.innerHTML)"))) == 7
            for machine in machines.all():
                api.expect(machine).to_be_visible()

            # A lamp is lit only by a real state: idle, blocked and passed differ.
            lamp = """() => ["specline","forge"].map(brick => {
              const state=document.querySelector(`[data-brick="${brick}"] .brick-state`);
              return getComputedStyle(state,"::before").backgroundColor;
            })"""
            idle, blocked = page.evaluate(lamp)
            _, passed = page.evaluate(f"""() => {{
              document.querySelector('[data-brick="forge"]').dataset.state="complete";
              return ({lamp})();
            }}""")
            assert len({idle, blocked, passed}) == 3
            page.evaluate("paint()")

            for width in (360, 450, 768, 1280):
                page.set_viewport_size({"width": width, "height": 900})
                found = page.evaluate(_FACTORY_THEME_AUDIT)
                assert found["wide"] <= 0, width
                assert found["small"] == [], width
                assert found["faint"] == [], width
                if width <= 768:
                    assert found["targets"] == [], width

            page.set_viewport_size({"width": 450, "height": 900})
            moving = """() => document.querySelector("main").getAnimations({subtree:true})
              .filter(a => a.playState === "running").map(a => a.animationName || "transition")"""
            assert "working-glow" in page.evaluate(moving)
            page.locator("#foundry-style-enterprise").click()
            page.wait_for_timeout(500)
            assert page.evaluate(moving) == []

            for mode in ("balanced", "senior"):
                page.locator(f'[data-cf-set-mode="{mode}"]').click()
                assert page.evaluate("""() =>
                  !getComputedStyle(document.documentElement).getPropertyValue("--fx-steel")
                  && [...document.querySelectorAll(".machine")].every(m => !m.checkVisibility())
                """)
            assert not errors


# Records what the page really draws: each part's position, its lamp colour and the camera.
_FACTORY_SCENE_PROBE = """(() => {
  const gl=WebGL2RenderingContext.prototype, names=new WeakMap(), wrap=(name,fn)=>{
    const real=gl[name]; gl[name]=function(...a){ const out=real.apply(this,a); fn.call(this,a,out); return out; }; };
  let shadow=false, open=null, vertices=null;
  const probe=window.probe={frames:0,parts:[],lamps:[],camera:null,hold:false};
  wrap("getUniformLocation",(a,at)=>{ if (at) names.set(at,a[1]); });
  wrap("bufferData",a=>{ if (a[2]===gl.STATIC_DRAW) vertices=a[1]; });
  wrap("bindFramebuffer",a=>{
    shadow=!!a[1];
    if (!shadow || !vertices) return;
    const frame=open={parts:[],lamps:[]};
    // The scene draws one frame in one task, so the frame is whole when that task ends.
    queueMicrotask(()=>{ if (frame.camera) {
      Object.assign(probe,frame); probe.frames++; probe.capture?.();
    } });
  });
  wrap("uniformMatrix4fv",a=>{
    const name=names.get(a[0]);
    if (name==="uModel" && open) (shadow?open.parts:open.lamps).push({m:[...a[2]]});
    if (name==="uCam" && !shadow && open && !open.camera) open.camera=[...a[2]];
  });
  wrap("uniform3fv",a=>{ if (names.get(a[0])==="uLamp" && !shadow && open?.lamps.length) open.lamps.at(-1).lamp=[...a[1]]; });
  wrap("drawArrays",a=>{ if (shadow && open?.parts.length) open.parts.at(-1).range=a.slice(1); });
  const sync=gl.getSyncParameter;
  gl.getSyncParameter=function(...a){ return probe.hold ? gl.UNSIGNALED : sync.apply(this,a); };
  const near=(p,x,y,z)=>[x,y,z].every((v,i)=>v===null || Math.abs(p.m[12+i]-v)<.02);
  const at={gears:[-5.18,1.95,1],scanner:[-1.6,1.42,0],press:[1.6,null,0],needle:[2.22,2.5,1.085]};
  Object.assign(at,{train:[4.58,1.52,.702],pinion:[5.13,1.52,.702],balance:[4.99,1.11,.772]});
  probe.read=()=>{
    const out={};
    for (const [name,spot] of Object.entries(at)) out[name]=probe.parts.filter(p=>near(p,...spot) && (name!=="press" || p.m[13]>.5)).map(p=>p.m);
    out.wheel=probe.parts.filter(p=>p.m[12]>4 && p.m[14]>.8 && Math.abs(p.m[13]-1.4)<.02).map(p=>p.m);
    out.boxes=probe.parts.filter(p=>Math.abs(p.m[13]-.705)<.005 && p.m[14]===0).map(p=>p.m[12]);
    return out;
  };
  const stations=[-4.8,-1.6,1.6,4.8], same=(m,x)=>m[13]===0 && m[14]===0 && m[0]===1 && Math.abs(m[12]-x)<.001;
  probe.stationLamps=()=>stations.map(x=>probe.lamps.filter(p=>p.lamp && same(p.m,x)).at(-1).lamp);
  // Project every vertex of the four machines and the shield above the vault.
  probe.bounds=()=>stations.map((x,i)=>{
    const c=probe.camera, box=[1e9,1e9,-1e9,-1e9], view=document.querySelector(".foundry-scene canvas").getBoundingClientRect();
    const parts=probe.parts.filter(p=>same(p.m,x) || (i===3 && p.m[13]>3.3 && Math.abs(p.m[12]-x)<.01));
    for (const {m,range} of parts) for (let v=range[0];v<range[0]+range[1];v++) {
      const [a,b,d]=vertices.subarray(v*12,v*12+3), w=[0,1,2].map(k=>m[k]*a+m[4+k]*b+m[8+k]*d+m[12+k]);
      const q=[0,1,3].map(k=>c[k]*w[0]+c[4+k]*w[1]+c[8+k]*w[2]+c[12+k]);
      const sx=view.left+(q[0]/q[2]+1)/2*view.width, sy=view.top+(1-q[1]/q[2])/2*view.height;
      box[0]=Math.min(box[0],sx); box[1]=Math.min(box[1],sy); box[2]=Math.max(box[2],sx); box[3]=Math.max(box[3],sy);
    }
    return box;
  });
})()"""


@contextmanager
def _factory_scene(
    tmp_path, width=450, height=900, before="", view="guided", **changes
):
    """Open the Factory page on a local fixture and record what its canvas draws."""
    from factoryline.live_activity import live_view_snapshot
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    frame = {**live_view_snapshot(tmp_path), **changes}

    def respond(route):
        if "/activity" in route.request.url:
            route.fulfill(body=_activity_html("fixture"), content_type="text/html")
        else:
            live = route.request.url.endswith("/api/live")
            route.fulfill(json=frame if live else {})

    with api.sync_playwright() as motor:
        if not Path(motor.chromium.executable_path).is_file():
            pytest.skip("Live panel verification requires Chromium")
        with motor.chromium.launch() as browser:
            page = browser.new_page(viewport={"width": width, "height": height})
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.add_init_script(_FACTORY_SCENE_PROBE + ";" + before)
            page.route("**/*", respond)
            page.goto(f"http://studio.test/activity?view={view}")
            api.expect(page.locator("#hud-streak")).to_have_text("Streak 0")
            page.evaluate("""() => {
              window.livePoll=poll;
              poll=()=>{};
              window.command=(action,status,brick="factory",ms=400)=>({brick,action,status,elapsed_ms:ms,exit_code:0,
                started_at:new Date().toISOString()});
              window.report=(op,extra={})=>paint({...base,...extra,operations:[op,...base.operations],
                active_by_brick:op.status==="running"?{[op.brick]:op}:{}});
            }""")
            page.wait_for_timeout(900)
            page.wait_for_function("latestLive")
            page.evaluate("window.base=latestLive")
            yield page, api.expect
            assert not errors


def _needs_webgl(page, expect):
    scene = page.locator(".foundry-scene")
    expect(scene).not_to_have_attribute("data-render", "pending", timeout=20000)
    if scene.get_attribute("data-render") != "webgl":
        pytest.skip("The scene requires WebGL2")
    return scene


def test_live_factory_gives_every_recorded_action_a_station(tmp_path):
    from factoryline.live_activity import OPERATIONS
    from factoryline.protocol import ASSEMBLY_STAGE_KEYS

    extra = ("agent-contract", "intake", "intent", "expand", "cdte")
    work = [("factory", name) for name in sorted(OPERATIONS)]
    work += [*ASSEMBLY_STAGE_KEYS, *(("factoryline", name) for name in extra)]
    work.append(("factoryline", "continuation-release-checkpoint"))
    with _factory_scene(tmp_path) as (page, _):
        found = page.evaluate(
            """work => work.map(([module,action]) =>
                stationFor({brick:brickOf(module),action}))""",
            work,
        )
    stations = dict(zip(work, found))
    assert not [k for k, v in stations.items() if v not in _FACTORY_STATIONS]
    expected = {
        "init": "parse",
        "scan": "security",
        "redteam-jobs": "security",
        "build": "proof",
        "compile": "proof",
        "assemble": "proof",
        "verify": "proof",
        "evidence": "seal",
    }
    for action, station in expected.items():
        assert stations["factory", action] == station


_FACTORY_STATIONS = ("parse", "security", "proof", "seal")


def _sample_scene(page):
    """Read the drawn parts of every frame for a few seconds."""
    return page.evaluate("""async () => {
      const frames=[], from=performance.now();
      for (let seen=probe.frames; performance.now()-from<4000 || frames.length<8; await new Promise(requestAnimationFrame)) {
        if (probe.frames===seen) continue;
        seen=probe.frames;
        frames.push(probe.read());
      }
      return frames;
    }""")


def _assert_every_machine_moves(frames):
    import math

    for name in (
        "gears",
        "scanner",
        "press",
        "needle",
        "wheel",
        "boxes",
        "train",
        "pinion",
        "balance",
    ):
        assert len({json.dumps(f[name]) for f in frames}) > 3, name
    # The 14 and 8 tooth wheels stay meshed through a full turn at any frame rate.
    for frame in frames:
        train, pinion = frame["train"][0], frame["pinion"][0]
        angle = 14 * math.atan2(train[1], train[0]) + 8 * math.atan2(
            pinion[1], pinion[0]
        )
        assert math.cos(angle) == pytest.approx(-1, abs=1e-5)


def _assert_whole_line_in_view(page):
    view = page.evaluate("""() => {
      const rect=q=>document.querySelector(q).getBoundingClientRect();
      const box=rect(".foundry-scene canvas"), hud=rect("#game-hud"), pills=rect("#foundry-stage-pills");
      return {bounds:probe.bounds(),edge:[box.left,hud.bottom,box.right,pills.top]};
    }""")
    left, top, right, bottom = view["edge"]
    for x0, y0, x1, y1 in view["bounds"]:
        assert x0 >= left and x1 <= right and y0 >= top and y1 <= bottom, view


@pytest.mark.parametrize(
    "action,station", [("build", 2), ("scan", 1), ("command", None)]
)
def test_live_factory_runs_every_machine_for_any_work(tmp_path, action, station):
    with _factory_scene(tmp_path) as (page, expect):
        scene = _needs_webgl(page, expect)
        page.evaluate("action => report(command(action,'running'))", action)
        expect(scene).to_have_attribute("data-motion", "running")
        frames = _sample_scene(page)
        _assert_every_machine_moves(frames)
        # Parts ride from before the hopper into the vault.
        boxes = [x for frame in frames for x in frame["boxes"]]
        assert min(boxes) < -4.8 and max(boxes) > 3.2
        _assert_whole_line_in_view(page)
        page.set_viewport_size({"width": 1280, "height": 900})
        page.wait_for_timeout(3000)
        _assert_whole_line_in_view(page)
        # Working is amber. No machine may look passed, and the working one stands out.
        lamps = page.evaluate("probe.stationLamps()")
        assert all(red > green for red, green, _ in lamps)
        if station is not None:
            rest = [max(c) for i, c in enumerate(lamps) if i != station]
            assert max(lamps[station]) > 1.8 * max(rest)
        floor = page.locator("#foundry-floor")
        expect(floor).to_have_attribute("data-sealed", "false")
        assert not page.locator('#foundry-stage-pills [data-lit="done"]').count()

        page.evaluate("paint(base)")
        expect(scene).to_have_attribute("data-motion", "still", timeout=9000)
        drawn = page.evaluate("probe.frames")
        page.wait_for_timeout(500)
        assert page.evaluate("probe.frames") == drawn


_CANVAS_CHANGES = """async () => {
  const canvas=document.querySelector(".foundry-scene canvas"), copy=document.createElement("canvas");
  copy.width=canvas.width; copy.height=canvas.height;
  const pen=copy.getContext("2d",{willReadFrequently:true}), changes=[];
  for (let k=0,last=null; k<7; k++) {
    // Capture before the WebGL drawing buffer clears, even on a slow renderer.
    await new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{
        delete probe.capture; reject(new Error("No completed WebGL frame"));
      }, 5000);
      probe.capture=()=>{
        delete probe.capture; clearTimeout(timer);
        pen.drawImage(canvas,0,0); resolve();
      };
    });
    const now=pen.getImageData(0,0,copy.width,copy.height).data;
    if (last) {
      // The rack occupies the right edge. Measure only projected machine pixels.
      const rect=canvas.getBoundingClientRect(), bounds=probe.bounds(), columns=[0,0,0,0];
      const centers=bounds.map(([left,,right])=>(left+right)/2);
      for (let i=0;i<now.length;i+=4) {
        if (Math.abs(now[i]-last[i])+Math.abs(now[i+1]-last[i+1])+Math.abs(now[i+2]-last[i+2])<=40) continue;
        const x=rect.left+(i/4%copy.width+.5)*rect.width/copy.width;
        const y=rect.top+(Math.floor(i/4/copy.width)+.5)*rect.height/copy.height;
        const station=centers.findIndex((c,j)=>j===3 || x<(c+centers[j+1])/2);
        const [left,top,right,bottom]=bounds[station];
        if (x>=left && x<=right && y>=top && y<=bottom) columns[station]++;
      }
      changes.push(columns);
    }
    last=now;
    await new Promise(done=>setTimeout(done,500));
  }
  return changes;
}"""


def test_live_ram_percent_uses_available_memory_and_rejects_missing_counters(
    monkeypatch,
):
    from types import SimpleNamespace
    from factoryline import telemetry

    monkeypatch.setattr(telemetry, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(telemetry, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(telemetry, "_darwin_stats", lambda _: (10, 60, 15, 15))
    assert telemetry.live_ram_percent() == 75
    monkeypatch.setattr(telemetry, "sys", SimpleNamespace(platform="linux"))
    memory = SimpleNamespace(read_text=lambda: "MemTotal: 100 kB\nMemAvailable: 45 kB")
    monkeypatch.setattr(telemetry, "Path", lambda _: memory)
    assert telemetry.live_ram_percent() == 55
    memory.read_text = lambda: "MemTotal: 0 kB"
    assert telemetry.live_ram_percent() is None


@pytest.mark.parametrize(
    "case", ["pinned", "other-session", "outside-sessions", "legacy"]
)
def test_live_codex_output_rate_only_reads_the_pinned_session(
    tmp_path, monkeypatch, case
):
    from types import SimpleNamespace

    from factoryline import savings

    path = tmp_path / "sessions" / "rollout-thread.jsonl"
    path.parent.mkdir()
    path.write_text(
        "".join(
            json.dumps(
                dict(
                    timestamp=f"1970-01-01T00:00:{n:02d}Z",
                    type="event_msg",
                    payload=dict(
                        type="token_count",
                        info=dict(total_token_usage=dict(output_tokens=n * 16)),
                    ),
                )
            )
            + "\n"
            for n in (11, 13)
        ),
        encoding="utf-8",
    )
    if case == "outside-sessions":
        path = path.rename(tmp_path / path.name)
    session = "other" if case == "other-session" else "thread"
    row = (session, str(tmp_path), 512, 13, str(path))
    with closing(sqlite3.connect(tmp_path / "state_5.sqlite")) as db, db:
        if case == "legacy":
            db.execute(
                "CREATE TABLE threads(id TEXT, cwd TEXT, tokens_used INTEGER, updated_at INTEGER)"
            )
            legacy = row[:4]
            db.execute("INSERT INTO threads VALUES (?,?,?,?)", legacy)
        else:
            schema = Path(__file__).parent / "fixtures" / "local_stores.sqlite.sql"
            ddl = (
                "CREATE TABLE threads(id TEXT, cwd TEXT, tokens_used INTEGER, "
                "updated_at INTEGER, rollout_path TEXT);"
            )
            assert schema.read_text(encoding="utf-8").splitlines()[-1] == ddl
            db.execute(ddl)
            db.execute("INSERT INTO threads VALUES (?,?,?,?,?)", row)

    # Reopen through the meter so a rejected rollout cannot hide a failed DB read.
    monkeypatch.setattr(savings, "time", SimpleNamespace(time=lambda: 14))
    identity = {}
    assert savings._codex_total(tmp_path, tmp_path, session, identity) == (512, 13)
    assert identity == (
        {"output_rate": 16.0, "rate_at": 13} if case == "pinned" else {}
    )


def test_codex_output_rate_drops_sample_if_meter_closes(tmp_path):
    from factoryline.meter import codex_output_rate

    db = sqlite3.connect(":memory:")
    db.close()
    assert codex_output_rate(db, tmp_path, "thread", 14) == {}


def test_live_output_rate_is_scoped_to_generated_tokens(tmp_path):
    from factoryline.meter import observe_output_rate

    path = tmp_path / "sample.jsonl"

    def event(second, total):
        usage = dict(output_tokens=total, input_tokens=500000 * second)
        return (
            json.dumps(
                dict(
                    timestamp=f"1970-01-01T00:00:{second:02d}Z",
                    type="event_msg",
                    payload=dict(
                        type="token_count", info=dict(total_token_usage=usage)
                    ),
                )
            )
            + "\n"
        )

    path.write_text(event(10, 30) + event(12, 80) + "{", encoding="utf-8")
    assert observe_output_rate(path, "local", 13) == {
        "output_rate": 25.0,
        "rate_at": 12,
    }
    assert not observe_output_rate(path, "local", 43)
    for value in (0, 30, True, "80", None):
        path.write_text(event(10, 30) + event(12, value), encoding="utf-8")
        assert not observe_output_rate(path, "local", 13)

    def reply(second, identifier, side=False):
        return (
            json.dumps(
                dict(
                    type="assistant",
                    sessionId="local",
                    cwd=str(tmp_path),
                    timestamp=f"1970-01-01T00:00:{second:02d}Z",
                    isSidechain=side,
                    message=dict(
                        role="assistant", id=identifier, usage=dict(output_tokens=72)
                    ),
                )
            )
            + "\n"
        )

    path.write_text(
        reply(10, "A") + reply(11, "B") + reply(12, "X", True) + reply(13, "B"),
        encoding="utf-8",
    )
    assert observe_output_rate(path, "local", 14, tmp_path)["output_rate"] == 24
    assert not observe_output_rate(path, "other", 14, tmp_path)
    assert not observe_output_rate(path, "local", 14, tmp_path.parent)


def test_live_open_issues_include_scopes_outside_recent_commands():
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        pytest.skip("Live issue grouping requires Node")
    page = (Path(__file__).parents[1] / "factoryline/studio_live.html").read_text(
        "utf-8"
    )
    source = "".join(
        page[page.index(start) : page.index(end, page.index(start))]
        for start, end in [
            ("const completedRow =", "function stageEntry"),
            ("function issueRows", "function paintOperations"),
            ("function laterCheck", "let outstanding ="),
            ("const earlierBricks=", "function latestAssemblyStages"),
            ("function paintFocus", "/* The strip leads"),
        ]
    )
    checks = """
    const assert=require("node:assert/strict");
    const node=()=>({dataset:{},setAttribute(k,v){this[k]=v},getAttribute(k){return this[k]},
      querySelector:node,replaceChildren(...parts){this.parts=parts}});
    const document={getElementById:node,createElement:node}, attentionCard=node(),
      attentionCount=node(),attentionBadge=node(),attentionSummary=node(),focusStep=node();
    const noop=()=>{}, announce=noop, paintFile=noop, markRecovery=noop, recovery=()=>"Review",
      latestAssemblyStages=()=>[], setCount=(el,n)=>el.textContent=String(n),
      actionName=r=>r.action, outcome=r=>r.verdict, elapsed=String, sentence=String,
      names={factory:"Factory"}, keyJobs=0;
    const card=node(), cards=[card];
    card.dataset.brick="factory";
    let focusReason, activeFilter="open", searchQuery="";
    const old={brick:"factory",action:"scan",status:"finished",exit_code:2,verdict:"BLOCK",
      started_at:"2026-01-01T00:00:01Z", heartbeat_at:"2026-01-01T00:00:02Z"};
    const history=Array.from({length:17},(_,i)=>({...old,target_sha256:(i%3).toString().repeat(64),
      host:i%2?"claude":"codex", exit_code:i%2?2:5}));
    history.push({...old,resolved:true},{...old,history_only:true});
    const pass={...old,verdict:"PASS",exit_code:0,target_sha256:"a".repeat(64),
      started_at:"2026-01-01T00:00:03Z",heartbeat_at:"2026-01-01T00:00:04Z"};
    const latestLive={operations:[pass],issue_history:history,latest_by_brick:{factory:history[0]}};
    const paint=()=>{
      paintBricks(latestLive.latest_by_brick,{},null,null);
      paintFocus(latestLive);
    };
    paint();
    assert.equal(card.dataset.state,"complete");
    assert.equal(card.dataset.openIssue,"true");
    const openCount=attentionCount.textContent;
    assert.equal(openCount,"3");
    assert.equal(attentionCount["aria-label"],"3 open issues");
    assert.equal(attentionCard.dataset.alert,"true");
    assert.equal(focusStep.dataset.earlier,"true");
    assert.match(focusStep["aria-label"],/17 failed attempts/);
    assert.deepEqual(groupAttempts(history.filter(matchesFilter)).map(r=>r.attempts),[6,6,5]);
    const attempts=history.slice(0,6);
    const groups=groupAttempts(attempts,true);
    assert.deepEqual(groups.map(g=>g.attempts),[2,2,2]);
    assert.equal(groups[0].host,"codex");
    assert.equal(groups[0].prior[0].host,"claude");
    assert.ok(attempts.every(r=>!r.prior && !r.attempts));
    const issue=history[0], retry={...pass,target_sha256:issue.target_sha256,receipt_sha256:"e".repeat(64)};
    const fixed={...issue,resolved:true,retry_started_at:retry.started_at,retry_receipt_sha256:retry.receipt_sha256};
    assert.equal(rerunLabel(issue,[retry]),"Awaiting rerun");
    assert.equal(rerunLabel(retry,[retry]),"");
    assert.equal(rerunLabel(fixed,[retry]),"Rerun · Passed · eeeeeeeeee");
    assert.equal(rerunLabel(fixed,[retry,retry]),"Rerun proof unavailable");
    const late={...fixed,heartbeat_at:"2026-01-01T00:00:03.000001Z"};
    assert.equal(rerunLabel(late,[retry]),"Rerun proof unavailable");
    for(const changed of [{status:"stale"},{superseded:true},{history_only:true},{verdict:"INCOMPLETE"},
      {receipt_sha256:undefined},{target_sha256:pass.target_sha256},{started_at:old.started_at},
      {started_at:"2026-01-01T00:00:03.000001Z"},{status:"running"},{not_run:"usage"},
      {resolved:true},{brick:"forge"},{intent_sha256:pass.target_sha256},{heartbeat_at:old.heartbeat_at},
      {action:"check"},{verdict:undefined},{exit_code:1}]) {
      assert.equal(rerunLabel(fixed,[{...retry,...changed}]),"Rerun proof unavailable");
    }
    assert.equal(rerunLabel(fixed,[]),"Rerun proof unavailable");
    const overlap={...fixed,heartbeat_at:pass.heartbeat_at};
    assert.equal(rerunLabel(groupAttempts([fixed,overlap],true)[0],[retry]),"Rerun proof unavailable");
    assert.equal(groupAttempts([issue,fixed,{...fixed,retry_receipt_sha256:"f".repeat(64)}],true).length,3);
    for(const changed of [{target_sha256:"bad"},{target_sha256:undefined},{history_only:true},
      {target_sha256:undefined,intent_sha256:"e".repeat(64)},
      {status:"stale"},{status:"interrupted"},{superseded:true}]) {
      assert.equal(groupAttempts([{...issue,...changed},{...issue,...changed}],true).length,2);
    }
    latestLive.latest_by_brick.factory=pass;
    latestLive.focus={situation:"IDLE",focus_brick:"factory",next_action:"CHECK_CHANGES"};
    paint();
    assert.equal(attentionCount.textContent,"3");
    assert.equal(focusStep.hidden,false);
    latestLive.issue_history=history.map(r=>({...r,resolved:true}));
    paint();
    assert.equal(attentionCount.textContent,"0");
    assert.equal(card.dataset.openIssue,"false");
    assert.equal(focusStep.hidden,true);
    assert.equal(attentionBadge.textContent,"Clear");
    console.log(JSON.stringify([openCount,attentionCount.textContent,attentionBadge.textContent]));
    """
    result = subprocess.run(
        [node],
        input=(source + checks).encode("utf-8"),
        check=True,
        stdout=subprocess.PIPE,
    )
    assert json.loads(result.stdout) == ["3", "0", "Clear"]


def test_live_brief_meter_refreshes_changed_samples_and_marks_disconnected_totals():
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        pytest.skip("Live brief meter requires Node")
    page = (Path(__file__).parents[1] / "factoryline/studio_live.html").read_text(
        "utf-8"
    )
    source = page[
        page.index("function signal(state, label)") : page.index(
            "const currentStage = live"
        )
    ]
    source += page[
        page.index("const BRIEF_STALE_MS") : page.index("function meterCell(")
    ]
    checks = """
    const assert = require("node:assert/strict");
    const nodes = new Map(), document = {hidden:false, getElementById:id=>{
      if(!nodes.has(id)) nodes.set(id,{dataset:{},animate(){}});
      return nodes.get(id);
    }};
    const noop=()=>{}, paintOutputRate=noop, paintSenior=noop, showSessionAlerts=noop,
      showRecentModels=noop, focusStep={}, connection={dataset:{}}, latestLive=null,
      meterClock=Intl.DateTimeFormat(), countFormat=Intl.NumberFormat("en-US"),
      matchMedia=()=>({matches:true});
    let paused=false, failures=0, meterReading=null, sessionUsage=null;
    const event=document.getElementById("brief-event"), table=document.getElementById("meter-table");
    const latest={sequence:1,at_ms:Date.now(),full:"125",brief:"50",repeated:false};
    const paint=()=>paintBriefEvent("codex",{unit:"tokens",latest});
    paint();
    const saving=event.textContent;
    assert.match(saving,/75 fewer/);
    latest.brief="130";
    paint();
    assert.match(event.textContent,/5 more/);
    latest.repeated=true;
    paint();
    assert.match(event.textContent,/Repeat/);
    for(const [state,label] of [["offline","Disconnected"],["paused","Paused"],["idle","Reconnecting…"]]){
      signal(state,label);
      assert.equal(event.dataset.tone,"stale");
      assert.equal(table.dataset.briefs,"stale");
      assert.equal(event.dataset.age,undefined);
      assert.ok(event.textContent.includes(label));
      paint();
      assert.match(event.textContent,/Repeat/);
      assert.equal(event.dataset.tone,"more");
      assert.equal(table.dataset.briefs,undefined);
    }
    const local={...latest,workspace_only:true,repeated:false};
    paintBriefEvent("codex",{unit:"bytes",latest:local});
    assert.match(event.textContent,/Workspace only .*5 more bytes/);
    paintBriefEvent("codex",{unit:"bytes",latest:{...local,workspace_only:false,unit:"bytes"}});
    assert.match(event.textContent,/5 more bytes .*Token counter unavailable/);
    assert.match(event.title,/Saved excludes this report/);
    paintBriefEvent("codex",{unit:"tokens",latest:local});
    assert.match(event.textContent,/Workspace only .*5 more tokens/);
    paint();
    assert.doesNotMatch(event.textContent,/Workspace only/);
    paintBriefEvent("codex",null);
    assert.match(event.textContent,/waiting for a report/);

    console.log(JSON.stringify([saving,event.textContent]));
    """
    result = subprocess.run(
        [node],
        input=(source + checks).encode("utf-8"),
        check=True,
        stdout=subprocess.PIPE,
    )
    saving, waiting = json.loads(result.stdout)
    assert "75 fewer" in saving
    assert "waiting for a report" in waiting


def test_live_auto_reconnect_after_failed_polls():
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        pytest.skip("Live polling requires Node")
    page = (Path(__file__).parents[1] / "factoryline/studio_live.html").read_text(
        "utf-8"
    )
    source = page[
        page.index("function resetConnection()") : page.index(
            'reconnect.addEventListener("click"'
        )
    ]
    source += page[
        page.index("async function poll()") : page.index(
            'window.addEventListener("online", kickReconnect)'
        )
    ]
    harness = """
    const assert = require("node:assert/strict");
    let token="fixture", failures=0, paused=false, agentEpoch={}, streamActive=false;
    let inFlight=null, timer=null, streamRevision=0, checkGeneration=0, idleTag=null;
    let isActive=false, streamFailures=0, resets=0, reads=0, meters=0;
    const controls={hidden:true}, reconnect={}, workSignal={}, pilotCheck={}, cards=[];
    const document={hidden:false, documentElement:{dataset:{}}, getElementById:()=>({dataset:{}})};
    const noop=()=>{}, startStream=noop, paintFoundryFloor=noop, paintAgent=noop;
    const resetScope=noop, signal=noop, pilotNode=()=>({}), paintHandoffs=noop;
    const finishRetry=noop, bindAgentFrame=noop, refreshScope=noop;
    const stopStream=()=>{streamRevision++; resets++}, restartLoad=()=>meters++;
    const paintConnected=()=>{failures=0};
    const fetch=async()=>{if(++reads<4) throw Error("offline"); return Response.json({})};
    const clock=[], clearTimeout=noop;
    const setTimeout=(fn,delay)=>{if(delay!==3500) clock.push(fn); return fn};
    """
    checks = """
    (async()=>{
      await poll();
      await clock.shift()();
      assert.equal(failures,2);
      const retry=clock.shift();
      paused=true;
      retry();
      assert.equal(resets,0);
      paused=false;
      retry();
      await new Promise(setImmediate);
      assert.equal(failures,3);
      await clock.shift()();
      const counters = [resets,meters,reads,failures];
      assert.deepEqual(counters,[1,1,4,0]);
      console.log(JSON.stringify(counters));
    })();
    """
    completed = subprocess.run(
        [node],
        input=harness + source + checks,
        text=True,
        check=True,
        stdout=subprocess.PIPE,
    )
    assert json.loads(completed.stdout) == [1, 1, 4, 0]


def test_live_reconnect_replaces_pending_request_and_recovers(tmp_path):
    with _factory_scene(tmp_path, width=456, height=686) as (page, expect):
        page.evaluate("""() => {
          clearTimeout(timer);
          stopStream();
          poll=window.livePoll;
          failures=3;
          reconnect.hidden=false;
          isActive=false;
          idleTag="stale";
          paintFoundryFloor();
          window.reads=[];
          const native=window.fetch;
          window.fetch=(url,opts)=>{
            if(url==="/api/live/stream") return Promise.resolve(new Response("",{status:404}));
            if(url!=="/api/live") return native(url,opts);
            reads.push(opts);
            if(reads.length===1) return new Promise((_,reject)=>
              opts.signal.addEventListener("abort",()=>reject(new Error("cancelled"))));
            if(!window.onlineAgain) return Promise.reject(new Error("offline"));
            return Promise.resolve(Response.json({...base,restored:true}));
          };
          poll();
        }""")
        button = page.locator("#reconnect")
        button.click()
        expect(page.locator("#reconnect-help")).to_contain_text(
            "factory-live --root . --attach"
        )
        expect(page.locator("#reconnect-help")).to_be_visible()
        assert page.evaluate("""reads[0].signal.aborted &&
          reads[0].headers["If-None-Match"]==="stale" && !("If-None-Match" in reads[1].headers)""")
        page.evaluate("clearTimeout(timer); window.onlineAgain=true")
        button.click()
        expect(button).to_be_hidden()
        expect(page.locator("#reconnect-help")).to_be_hidden()
        expect(page.locator("#foundry-status-pill")).not_to_have_text("Disconnected")
        assert page.evaluate("latestLive.restored && !failures && !inFlight && !!timer")


def test_live_inline_script_is_fully_scanned_without_shell_false_positives(tmp_path):
    from factoryline.release_route_integrity import _inline_body
    from factoryline.security_sensors.fast_checks import captured_patterns

    page = (Path(__file__).parents[1] / "factoryline/studio_live.html").read_bytes()
    inline = _inline_body(page)
    assert inline is not None
    script = inline[1]
    target = tmp_path / "inline.js"
    for body, expected in (
        (script, 0),
        (script + b"\nchild_process.exec(userCommand);\n", 1),
    ):
        target.write_bytes(body)
        pins = {target.name: hashlib.sha256(body).hexdigest()}
        result = captured_patterns(tmp_path, pins, [])
        assert result["state"] == "OK" and result["files_scanned"] == 1
        assert result["omitted_count"] == 0 and result["lead_count"] == expected


def test_live_compact_counts_and_load_preserve_exact_readings(tmp_path):
    with _factory_scene(tmp_path, 456, 686) as (page, expect):
        page.evaluate("""() => {
          meterCell("session-used", 10596910370n);
          meterCell("session-base", 9999999n);
          meterCell("session-saved", -10000000n, "more");
          meterCell("lifetime-used", 9007199254740993n);
          exactMeter();
        }""")
        used = page.locator("#session-used")
        expect(used).to_have_text("10.6B")
        expect(used).to_have_attribute("title", "10,596,910,370")
        expect(page.locator("#session-base")).to_have_text("9,999,999")
        expect(page.locator("#session-saved")).to_have_text("-10M")
        expect(page.locator("#meter-exact")).to_contain_text("9,007,199,254,740,993")
        page.set_viewport_size({"width": 1140, "height": 800})
        page.evaluate('pilotNode("token-savings").style.width="690px"')
        expect(used).to_have_text("10,596,910,370")
        expect(page.locator("#meter-exact")).to_have_js_property("hidden", True)
        page.evaluate('pilotNode("token-savings").style.width="390px"')
        expect(used).to_have_text("10.6B")
        expect(page.locator("#meter-exact")).to_have_js_property("hidden", False)
        page.evaluate('meterCell("session-used",null)')
        expect(used).to_have_text("—")
        assert used.get_attribute("data-short") is None
        assert (
            page.evaluate("""() => ["cpu","ram"].map(key=>{
          const pill=pilotNode(key+"-value").closest(".cpu-panel");
          return [79,80,91,92,null].map(n=>{
            drawLoad(key,n);
            return [pill.dataset.pressure,pill.title.includes("High load"),
              getComputedStyle(pill).backgroundImage.includes("linear-gradient")];
          });
        })""")
            == [
                [
                    ["normal", False, False],
                    ["busy", False, True],
                    ["busy", False, True],
                    ["high", True, True],
                    ["unknown", False, False],
                ]
            ]
            * 2
        )


def test_live_week_card_and_station_credit_keep_scope(tmp_path):
    before = """window.copied = [];
      Object.defineProperty(navigator, "clipboard", {value: {
        writeText: async text => window.copied.push(text)
      }});"""
    with _factory_scene(tmp_path, 456, 786, before=before) as (page, expect):
        page.evaluate("""() => {
          window.week={...base.weekly,checks:5,passes:3,repairs:1};
          window.pairs={pairs:2,with_factory_tokens:"12",without_factory_tokens:"10",saved_tokens:"-2"};
          report(command("doctor","finished"),{weekly:week,token_savings:pairs});
        }""")
        expect(page.locator("#foundry-status-pill")).to_have_text("Doctor passed")
        expect(page.locator("#foundry-now-cooking")).to_have_text("No code check yet.")
        expect(page.locator("#foundry-floor")).to_have_attribute("data-sealed", "false")
        assert page.locator("#profile-copy").get_attribute("data-next") is not None
        page.locator("#foundry-stage-pills button").nth(2).hover()
        expect(page.locator("#stage-tip")).to_contain_text("with First Proof")
        page.evaluate('pilotNode("token-lab").open=true')
        page.locator("#copy-week").click()
        assert page.evaluate("copied") == [
            "Code Factory · Last 7 UTC days · up to 128 retained checks\n"
            "Checks 5 · Changes passed 3 · Repairs 1\n"
            "Project comparisons · 2 extra tokens across 2 pairs"
        ]
        assert page.evaluate("""weeklyCard({weekly:week, token_savings:{
          ...pairs,saved_tokens:"100"}}).endsWith("Comparison unavailable")""")
        page.evaluate("""() => {
          paint({...base, weekly:week, daily_check:{milestone:"checkpoint"}});
          pilotNode("copy-week").click();
        }""")
        expect(page.locator("#copy-week")).to_be_hidden()
        assert page.evaluate("copied.length") == 1
        page.evaluate("""() => {
          report({...command("scan","finished"),verdict:"PASS",receipt_sha256:"a".repeat(64),
                  observations:0,completed_files:7});
        }""")
        expect(page.locator("#foundry-status-pill")).to_have_text("Scan passed")
        page.evaluate("""() => {
          const failed={...command("scan","finished"),verdict:"INCOMPLETE",exit_code:4};
          report(failed,{weekly:week,latest_by_brick:{factory:failed},issue_history:[failed]});
        }""")
        expect(page.locator("#foundry-status-pill")).to_have_text("Needs attention")
        expect(page.locator("#copy-week")).to_be_hidden()
        assert page.locator("#profile-copy").get_attribute("data-next") is None


def test_live_check_profiles_copy_only_and_preserve_staged_rechecks(tmp_path):
    before = """window.copied = [];
      Object.defineProperty(navigator, "clipboard", {value: {
        writeText: async command => window.copied.push(command)
      }});
      if (!localStorage.getItem("cf.live.checkProfile"))
        localStorage.setItem("cf.live.checkProfile", "team; invalid");"""
    with _factory_scene(tmp_path, 456, 686, before=before) as (page, expect):
        header = page.locator("header.bar")
        group = header.get_by_role("group", name="Check profile")
        solo = group.get_by_role("button", name="Solo")
        team = group.get_by_role("button", name="Team")
        copy = header.locator("#profile-copy")
        scope = page.locator("#profile-scope")
        posts = []
        page.on(
            "request",
            lambda req: posts.append(req.url) if req.method == "POST" else None,
        )
        expect(solo).to_have_attribute("aria-pressed", "true")
        expect(scope).to_contain_text("Offline")
        copy.click()
        expect(copy).to_have_text("Copied")
        expect(scope).to_contain_text("Paste in terminal · Staged files")
        team.press("Space")
        expect(team).to_have_attribute("aria-pressed", "true")
        expect(solo).to_have_attribute("aria-pressed", "false")
        expect(scope).to_contain_text("origin/main")
        expect(scope).to_contain_text("270s")
        expect(copy).to_have_text("Copy check")
        copy.click()
        expect(copy).to_have_text("Copied")
        expect(scope).to_contain_text("Paste in terminal · Strict · origin/main")
        assert [s.split(" -- factory check ")[1] for s in page.evaluate("copied")] == [
            "--solo",
            "--team",
        ]
        assert page.evaluate("starterCommand('codex')").endswith("check --staged")
        assert page.evaluate("starterCommand('codex','abc')").endswith(
            "check --since abc"
        )
        page.reload()
        expect(team).to_have_attribute("aria-pressed", "true")
        page.evaluate("""() => {
            navigator.clipboard.writeText=()=>new Promise((_,reject)=>window.denyCopy=reject);
        }""")
        copy.click()
        solo.click()
        page.evaluate("window.denyCopy(new Error('late denial'))")
        expect(page.locator("#profile-command")).to_be_hidden()
        team.click()
        page.evaluate("""() => {
            navigator.clipboard.writeText=async command=>window.copied.push(command);
        }""")
        copy.click()
        expect(copy).to_have_text("Copied")
        page.evaluate("""() => {
            navigator.clipboard.writeText=async()=>{throw Error('denied')};
        }""")
        copy.click()
        field = page.locator("#profile-command")
        expect(field).to_be_focused()
        expect(copy).to_have_text("Copy check")
        assert copy.get_attribute("data-copied") is None
        assert field.input_value().endswith(" -- factory check --team")
        solo.press("Enter")
        expect(field).to_be_hidden()
        expect(field).to_have_value("")
        assert not posts


def test_live_check_profile_fits_and_survives_unavailable_storage(tmp_path):
    before = """Object.defineProperty(window, "localStorage", {
      get() {throw new Error("Storage unavailable")}
    });"""
    with _factory_scene(tmp_path, 534, 686, before=before) as (page, expect):
        for mode, theme, width in (
            ("factory", "dark", 534),
            ("balanced", "light", 390),
            ("senior", "dark", 320),
        ):
            page.set_viewport_size({"width": width, "height": 686})
            page.evaluate(
                "theme => document.documentElement.dataset.theme=theme", theme
            )
            page.locator(f'[data-cf-set-mode="{mode}"]').click()
            for profile in ("team", "solo"):
                button = page.locator(f'[data-check-profile="{profile}"]')
                button.click()
                expect(button).to_have_attribute("aria-pressed", "true")
                assert page.locator("header.bar #check-profile").evaluate(
                    """bar => {
                    const header=bar.closest("header").getBoundingClientRect();
                    const box=bar.getBoundingClientRect();
                    return bar.scrollWidth <= bar.clientWidth &&
                    box.top >= header.top && box.bottom <= header.bottom &&
                    box.left >= header.left && box.right <= Math.min(innerWidth,header.right) &&
                    [...bar.querySelectorAll('button')].every(b => {
                      const r = b.getBoundingClientRect();
                      return [-21,21].every(dy => b.contains(document.elementFromPoint(
                        r.x+r.width/2, r.y+r.height/2+dy)));
                    })}"""
                )


def test_live_factory_header_keeps_two_aligned_rows_at_534px(tmp_path):
    with _factory_scene(tmp_path, width=534, height=686) as (page, expect):
        expect(page.locator("#pause")).to_have_accessible_name("Pause updates")
        for theme, state in (("dark", "Connected"), ("light", "Disconnected")):
            result = page.evaluate(
                """([theme, state]) => {
              const h=document.querySelector("header.bar");
              document.documentElement.dataset.theme=theme;
              document.querySelector("#connection").textContent=state;
              document.querySelector("#reconnect").hidden=state!=="Disconnected";
              document.querySelector("#workflow-label").textContent="Long workspace label ".repeat(5);
              const rows=[...h.querySelectorAll("button,a,#connection")].filter(b=>b.offsetWidth)
                .map(b=>Math.round(b.getBoundingClientRect().top+b.offsetHeight/2));
              const top=id=>document.getElementById(id).getBoundingClientRect().top;
              return [h.offsetHeight,h.scrollWidth<=h.clientWidth,Math.max(...rows)-Math.min(...rows),
                top("factory-tools")===top("share-report-btn") && top("factory-tools")===top("theme-toggle")];
            }""",
                [theme, state],
            )
            assert result[0] <= 100 and result[1] and result[2] <= 50 and result[3], (
                result
            )


def test_live_compact_factory_header_and_visible_next_step(tmp_path):
    with _factory_scene(tmp_path, width=456, height=686) as (page, expect):
        expect(page.locator("#foundry-jump")).to_be_visible()
        sizes = page.evaluate("""() => {
          const header=document.querySelector("header.bar");
          const keys=[...header.querySelectorAll("button,#appforge-gallery")].filter(b=>b.offsetWidth);
          return [header.offsetHeight,Math.max(...keys.map(b=>b.offsetHeight)),
            document.querySelector(".foundry-top").offsetHeight];
        }""")
        assert sizes[0] <= 115 and sizes[1] <= 30 and 34 <= sizes[2] <= 38, sizes
        for state in ("idle", "cooking", "waiting", "sealed", "alert", "paused"):
            visible = page.evaluate(
                """state => {
              const floor=document.querySelector("#foundry-floor");
              for(const name of ["cooking","waiting","sealed","alert","paused"])
                floor.dataset[name]=String(state===name);
              return [...floor.querySelectorAll(".check-signal path")]
                .filter(p=>getComputedStyle(p).display!=="none").map(p=>p.dataset.signal);
            }""",
                state,
            )
            assert visible == [state]
        for width in (320, 360, 390, 456, 515, 768):
            page.set_viewport_size({"width": width, "height": 686})
            assert page.evaluate("""() => {
              const bar=document.querySelector(".foundry-top");
              const header=document.querySelector("header.bar");
              const lamp=document.querySelector("#connection").getBoundingClientRect();
              const adjacent=[...header.querySelectorAll("button,a")].filter(e=>e.offsetWidth);
              return adjacent.every(e=>{
                const r=e.getBoundingClientRect();
                return r.bottom<=lamp.top || r.top>=lamp.bottom || r.right<=lamp.left || r.left>=lamp.right;
              }) && [bar,header].every(e=>e.scrollWidth<=e.clientWidth)
                && document.documentElement.scrollWidth<=innerWidth;
            }"""), width


def test_live_factory_meter_restarts_reject_stale_samples(tmp_path):
    with _factory_scene(tmp_path, width=456, height=686) as (page, expect):
        page.locator("#pause").click()
        expect(page.locator("#foundry-now-cooking")).to_have_text(
            "Snapshot only · meters off"
        )
        resume = page.locator("#foundry-jump")
        expect(resume).to_have_text("Resume")
        resume.click()
        expect(page.locator("#pause")).to_contain_text("Pause")
        page.evaluate("""async () => {
          const original=window.fetch;
          const samples=[];
          window.fetch=(url,opts)=>url==="/api/live/cpu"
            ? new Promise(resolve=>samples.push({resolve,signal:opts.signal}))
            : original(url,opts);
          restartLoad();
          restartLoad();
          window.staleCancelled=samples[0].signal.aborted;
          samples[1].resolve(Response.json({cpu_percent:43,ram_percent:76}));
          window.lateLoad=()=>samples[0].resolve(Response.json({cpu_percent:1,ram_percent:2}));
        }""")
        expect(page.locator("#cpu-value")).to_have_text("43%")
        assert page.evaluate("staleCancelled")
        page.evaluate("lateLoad()")
        expect(page.locator("#ram-value")).to_have_text("76%")
        assert page.evaluate("""() => {
          paintOutputRate(null);
          paintOutputRate({age:"current",source:"codex",rate_at:Date.now()/1000,output_rate:11});
          return document.getElementById("rate-trace").points.length===2;
        }""")


def test_live_factory_file_rack_and_cpu_samples(tmp_path):
    from factoryline.live_activity import _scan_summary
    from factoryline.meter import live_deadline

    row = {"verdict": "PASS", "receipt_sha256": "b" * 64, "observations": 0}
    coverage = dict(complete=True, files_audited=19, files_discovered=19)
    row.update(live_deadline(row, coverage))
    assert _scan_summary(row)["completed_files"] == 19
    for invalid in (True, -1, 18, 2**31):
        counts = dict(coverage, files_audited=invalid)
        assert not live_deadline({"verdict": "PASS"}, counts)
    assert not live_deadline({"verdict": "BLOCK"}, coverage)
    with _factory_scene(tmp_path, width=456, height=686) as (page, expect):
        rack = page.locator("#rack-count")
        assert page.evaluate("""() => {
          const bar=document.querySelector(".foundry-top");
          const copy=bar.cloneNode(true);
          copy.querySelector("#foundry-status-pill").textContent="Disconnected";
          copy.querySelector("#foundry-now-cooking").textContent="Live updates stopped.";
          copy.querySelector("#foundry-jump").hidden=true;
          copy.querySelector("#foundry-handoff-chip").hidden=true;
          bar.after(copy);
          const fits=copy.offsetHeight>=22 && copy.offsetHeight<=24 &&
            copy.scrollWidth<=copy.clientWidth;
          copy.remove();
          const stages=[...document.querySelectorAll("#foundry-stage-pills > button")];
          return fits && stages.length===4 && stages.every(step=>
            step.offsetHeight>=38 && step.offsetHeight<=40 && step.scrollWidth<=step.clientWidth &&
            step.scrollHeight<=step.clientHeight);
        }""")
        expect(rack).to_have_text("0 files")
        page.evaluate(
            """row => {
          window.batch={...command("scan","finished"),...row};
          report(batch); report(batch);
        }""",
            row,
        )
        expect(rack).to_have_text("19 files")
        assert page.evaluate("sceneInput.files") == 19
        assert page.evaluate("sceneInput.landing") == 1
        assert page.evaluate("""() => {
          const next={...batch, started_at:new Date(Date.now()+100).toISOString()};
          report(next);report(next);
          paintOutputRate({age:"current",rate_at:Math.floor(Date.now()/1000),output_rate:32});
          return [sceneInput.landing,document.querySelector("#output-rate b").textContent];
        }""") == [2, "32"]
        for width in (515, 360):
            page.set_viewport_size({"width": width, "height": 686})
            assert page.evaluate("""() => {
              const meter=document.querySelector("#output-rate");
              const card=document.querySelector("#token-savings");
              // Each viewport gets its own series even if resizing crosses a second.
              paintOutputRate(null);
              const height=card.offsetHeight;
              const sample={age:"current",source:"codex",rate_at:Math.floor(Date.now()/1000)-2,output_rate:16};
              paintOutputRate(sample);
              sample.rate_at+=1;
              sample.output_rate=32;
              paintOutputRate(sample);
              paintOutputRate(sample);
              const points=document.querySelector("#rate-trace").points;
              return points.length===2 && points[0].y>points[1].y &&
                meter.getBoundingClientRect().bottom<=document.querySelector("#meter-table").getBoundingClientRect().top &&
                card.offsetHeight===height && card.scrollWidth<=card.clientWidth;
            }""")
        page.evaluate(
            "paintOutputRate({age:'current',rate_at:Date.now()/1000-31,output_rate:32})"
        )
        expect(page.locator("#output-rate b")).to_have_text("—")
        assert page.locator("#rate-trace").get_attribute("points") == ""
        page.set_viewport_size({"width": 456, "height": 686})
        readings = page.evaluate("""() => {
          paint({...base,project:"other",operations:[],daily_check:null});
          report({...batch,exit_code:2});
          drawLoad("cpu",0); drawLoad("cpu",61);
          drawLoad("ram",30); drawLoad("ram",49);
          const values=["cpu","ram"].map(k=>pilotNode(k+"-value").textContent);
          drawLoad("cpu",null);
          return [...values,pilotNode("cpu-value").textContent,
            ...["cpu","ram"].map(k=>!!pilotNode(k+"-trace").getAttribute("points"))];
        }""")
        expect(rack).to_have_text("0 files")
        assert page.evaluate("sceneInput.files") == 0
        assert readings == ["61%", "49%", "—", False, True]
        assert page.evaluate("""() => {
          const keys=[...document.querySelectorAll("#game-hud button,.cpu-panel")];
          const rects=keys.map(node=>node.getBoundingClientRect());
          return rects.length===4 && rects.every(r=>r.height<=29 &&
            r.right<=innerWidth && Math.abs(r.top-rects[0].top)<2);
        }""")


def test_live_factory_scan_result_flashes_once_and_routes_to_repair(tmp_path):
    with _factory_scene(tmp_path, width=456, height=686) as (page, expect):
        badge = page.locator("#scan-outcome")
        page.evaluate("""() => {
          const later=window.setTimeout;
          window.signTimers=[];
          window.setTimeout=(fn,ms,...args)=>{
            if(fn!==clearScanSign) return later(fn,ms,...args);
            signTimers.push({fn,ms});
          };
          window.scanDone={...command('scan','running'),elapsed_ms:45000};
          report(scanDone);
          Object.assign(scanDone,{status:'finished',verdict:'PASS',observations:0,receipt_sha256:'a'.repeat(64)});
          report(scanDone);
        }""")
        expect(badge).to_be_visible(timeout=1200)
        expect(badge).to_have_text("Scan passed")
        page.evaluate("report(scanDone)")
        assert page.evaluate("signTimers.map(t=>t.ms)") == [2500]
        page.evaluate("signTimers[0].fn()")
        expect(badge).to_be_hidden()
        page.evaluate("report(scanDone)")
        expect(badge).to_be_hidden()
        page.evaluate("""() => {
          const failed={...command('scan','finished'),exit_code:2,verdict:'BLOCK',observations:1,receipt_sha256:'b'.repeat(64)};
          report(failed,{issue_history:[failed],latest_by_brick:{factory:failed}});
        }""")
        expect(badge).to_have_text("Scan failed")
        expect(badge).to_be_visible()
        expect(page.locator("#foundry-jump")).to_have_text("Review repair")
        page.locator("#foundry-jump").click()
        expect(page.locator('.filters [data-filter="open"]')).to_have_attribute(
            "aria-pressed", "true"
        )
        page.evaluate("report(command('scan','running'))")
        expect(badge).to_be_hidden()
        for state in ["WARN", "INCOMPLETE", "STATIC_CLEAN", None]:
            page.evaluate(
                "v=>report({...command('scan','finished'),verdict:v,receipt_sha256:'c'.repeat(64)})",
                state,
            )
            expect(badge).to_be_hidden()
        page.evaluate("report({...command('scan','finished'),verdict:'PASS'})")
        expect(badge).to_be_hidden()


def test_live_factory_visibly_runs_every_machine_beside_an_open_issue(tmp_path):
    failed = {
        "brick": "factory",
        "action": "scan",
        "status": "finished",
        "verdict": "INCOMPLETE",
        "exit_code": 2,
        "elapsed_ms": 90000,
        "resolved": False,
        "target_sha256": "a" * 64,
        "started_at": "2026-01-01T00:00:00+00:00",
    }
    with _factory_scene(
        tmp_path,
        operations=[failed],
        latest_by_brick={"factory": failed},
        issue_history=[failed],
    ) as (page, expect):
        scene = _needs_webgl(page, expect)
        pill = page.locator("#foundry-status-pill")
        expect(pill).to_have_text("Needs attention")
        page.evaluate("report(command('check','running'))")
        expect(scene).to_have_attribute("data-motion", "running")
        # Work in progress leads. The open issue stays in the same line and in red.
        expect(pill).to_have_text("Working")
        expect(page.locator("#foundry-now-cooking")).to_contain_text("1 open issue")
        expect(page.locator("#foundry-floor")).to_have_attribute("data-alert", "true")
        expect(page.locator("#foundry-jump")).to_have_text("Review issues")
        page.wait_for_timeout(1500)
        changes = page.evaluate(_CANVAS_CHANGES)
        # All four machines must visibly move, excluding the rack and HUD.
        for machine in zip(*changes):
            assert sorted(machine)[2] > 150, changes
        page.evaluate("paint(base)")
        expect(pill).to_have_text("Needs attention")


@pytest.mark.parametrize(
    "state,color", [("REVIEWED", 33), ("ATTENTION", 31), ("COMPLETE", 32)]
)
def test_terminal_view_never_paints_a_reviewed_scan_green(
    tmp_path, monkeypatch, capsys, state, color
):
    from factoryline import cli_studio, live_activity

    def stop(_seconds):
        raise KeyboardInterrupt

    panel = {"bricks": {"factory": {"state": state}}, "situation": "IDLE"}
    monkeypatch.setattr(live_activity, "operations_panel", lambda *_a, **_k: panel)
    monkeypatch.setattr(cli_studio, "_attach_activity", lambda *_a: "url")
    monkeypatch.setattr(
        cli_studio, "_panel_lines", lambda *_a: ["title", f"Code Factory {state}"]
    )
    monkeypatch.setattr(cli_studio.sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(cli_studio.time, "sleep", stop)
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert cli_studio._terminal_view(tmp_path, tmp_path) == 0
    assert f"\033[{color}mCode Factory {state}\033[0m" in capsys.readouterr().out


def test_live_history_folds_old_empty_checks_and_reads_plainly(tmp_path):
    def row(minute, action, verdict=None, code=0):
        return {
            "brick": "factory",
            "action": action,
            "status": "finished",
            "verdict": verdict,
            "exit_code": code,
            "elapsed_ms": 1200,
            "started_at": f"2026-01-01T12:{minute:02d}:00+00:00",
        }

    rows = [row(59, "scan", "INCOMPLETE")]
    for minute in range(58, 40, -2):
        rows += [row(minute, "architecture"), row(minute - 1, "check", "NO_CHANGES")]
    rows.append(row(10, "scan", "BLOCK", 2))
    with _factory_scene(tmp_path, width=380, operations=rows) as (page, expect):
        history = page.locator("#operations")
        shown = history.locator("li.run:not([hidden])")
        # Six recent rows and the old failure. Nothing that needs action is folded.
        expect(shown).to_have_count(7)
        expect(shown.last.locator(".run-state")).to_have_text("Blocked")
        expect(shown.first.locator(".run-state")).to_have_text("Incomplete")
        # Each row says when it ran, in the reader's own time.
        when = page.evaluate(
            """stamp => new Date(stamp).toLocaleTimeString([],{hour:"numeric",minute:"2-digit"})""",
            rows[0]["started_at"],
        )
        expect(shown.first.locator(".run-meta")).to_contain_text(when)
        more = page.locator("#operations-more")
        expect(more).to_have_text("Show 13 earlier")
        more.click()
        expect(shown).to_have_count(len(rows))
        # The verdict stays on one line, and no text is cut off in a narrow pane.
        pill = page.locator("#operations .run-state", has_text="No staged changes")
        assert pill.first.evaluate("e => e.getBoundingClientRect().height") < 34
        assert (
            page.locator(".brick-description,.handoff-node").evaluate_all(
                "all => all.filter(e=>e.checkVisibility() && e.scrollWidth>e.clientWidth+1).map(e=>e.textContent)"
            )
            == []
        )


def test_live_history_folds_only_attempts_that_a_later_run_settled(tmp_path):
    def scan(minute, scope, verdict, alerts=0):
        return {
            "brick": "factory",
            "action": "scan",
            "status": "finished",
            "verdict": verdict,
            "exit_code": 2,
            "elapsed_ms": 90000,
            "observations": alerts,
            "target_sha256": scope * 64,
            "receipt_sha256": f"{minute:064x}",
            "started_at": f"2026-01-01T12:{minute:02d}:00+00:00",
        }

    rows = [scan(59, "b", "INCOMPLETE"), scan(50, "a", "BLOCK", 122)]
    rows += [scan(49, "a", "BLOCK", 122), scan(48, "a", "BLOCK", 7)]
    rows += [scan(minute, "a", "INCOMPLETE") for minute in range(40, 30, -1)]
    rows += [scan(20, "c", "INCOMPLETE"), scan(19, "d", "BLOCK", 3)]
    with _factory_scene(tmp_path, operations=rows, issue_history=rows) as (
        page,
        expect,
    ):
        shown = page.locator("#operations li.run:not([hidden])")
        # Ten timeouts of scope "a" ended in a finished scan. "c" and "d" never did.
        expect(shown).to_have_count(8)
        expect(shown.nth(6)).to_contain_text("Incomplete")
        expect(shown.nth(7)).to_contain_text("Blocked")
        # The same result found again says so. A different one stays its own issue.
        notes = page.locator("#operations li.run").evaluate_all(
            "all => all.map(e => e.textContent.includes('Newer result recorded'))"
        )
        assert notes == [False, False, True, False, *[True] * 10, False, False]
        # Folding tidies the list. It never settles an issue.
        assert page.evaluate("latestLive.issue_history.length") == len(rows)


def test_live_history_never_folds_an_open_check_for_a_run_that_checked_nothing(
    tmp_path,
):
    def check(minute, verdict, scope="a"):
        return {
            "brick": "factory",
            "action": "check",
            "status": "finished",
            "verdict": verdict,
            "exit_code": 0 if verdict == "NO_CHANGES" else 2,
            "elapsed_ms": 900,
            "target_sha256": scope * 64,
            "started_at": f"2026-01-01T12:{minute:02d}:00+00:00",
        }

    rows = [check(minute, "NO_CHANGES") for minute in range(40, 30, -1)]
    rows.append(check(20, "INCOMPLETE"))
    with _factory_scene(tmp_path, operations=rows) as (page, expect):
        shown = page.locator("#operations li.run:not([hidden])")
        expect(shown).to_have_count(7)
        expect(shown.last.locator(".run-state")).to_have_text("Incomplete")
        expect(shown.last).not_to_contain_text("Newer result")


def test_live_factory_shows_a_command_that_ended_between_frames(tmp_path):
    old = {
        "brick": "factory",
        "action": "scan",
        "status": "finished",
        "elapsed_ms": 400,
        "exit_code": 0,
        "started_at": "2026-01-01T00:00:00+00:00",
    }
    with _factory_scene(tmp_path, operations=[old]) as (page, expect):
        scene = _needs_webgl(page, expect)
        floor = page.locator("#foundry-floor")
        # Opening the page does not replay earlier work.
        expect(floor).to_have_attribute("data-line", "still")
        expect(scene).to_have_attribute("data-motion", "still")
        # Read the page and every drawn frame until the line stops.
        words, frames, lasted = page.evaluate("""async () => {
          const pin="b".repeat(64), floor=document.querySelector("#foundry-floor"), from=performance.now();
          scopePending=false; scopeData={state:"match",receipt:pin}; scopePoll=performance.now();
          window.done=command("check","finished");
          window.pass={daily_check:{verdict:"PASS",scope:"staged",receipt_bound:true,
            receipt_sha256:pin,milestone:"passed",lanes:1,elapsed_ms:5}};
          report(done,pass);
          const words=[floor.dataset.line,floor.dataset.cooking,
            document.querySelector("#foundry-status-pill").textContent,document.querySelector("#hud-seal").hidden];
          const frames=[];
          for (let seen=probe.frames; floor.dataset.line==="run"; await new Promise(requestAnimationFrame)) {
            if (probe.frames===seen) continue;
            seen=probe.frames;
            frames.push({...probe.read(),lamps:probe.stationLamps()});
          }
          return [words,frames,performance.now()-from];
        }""")
        # The words stay true, and the vault waits for the line to stop.
        assert words == ["run", "false", "Check passed", True]
        assert 2900 < lasted < 8000
        assert all(red > green for red, green, _ in frames[-1]["lamps"])
        _assert_every_machine_moves(frames)
        expect(floor).to_have_attribute("data-line", "still", timeout=4000)
        expect(page.locator("#hud-seal")).to_be_visible()
        # The same record in a later frame is history.
        page.evaluate("report(done,pass)")
        expect(floor).to_have_attribute("data-line", "still")
        expect(scene).to_have_attribute("data-motion", "still", timeout=12000)


@pytest.mark.parametrize(
    "status,exit_code", [("finished", 2), ("interrupted", None)], ids=["fail", "stop"]
)
def test_live_factory_never_runs_the_line_for_a_command_that_failed(
    tmp_path, status, exit_code
):
    with _factory_scene(tmp_path) as (page, expect):
        scene = _needs_webgl(page, expect)
        floor = page.locator("#foundry-floor")
        # A quick pass may still be on show when the failure arrives.
        page.evaluate("report(command('verify','finished'))")
        expect(floor).to_have_attribute("data-line", "run")
        page.evaluate(
            """([status,code]) => {
              const op={...command("check",status),exit_code:code,verdict:code===2?"BLOCK":null,
                started_at:new Date(Date.now()+1000).toISOString()};
              report(op,{latest_by_brick:{factory:op},issue_history:[op],daily_check:{verdict:"BLOCK",
                scope:"staged",milestone:"checkpoint",lanes:1,elapsed_ms:5}});
            }""",
            [status, exit_code],
        )
        expect(floor).to_have_attribute("data-alert", "true")
        assert floor.get_attribute("data-line") == "still"
        expect(scene).to_have_attribute("data-motion", "still", timeout=9000)
        pill = page.locator("#foundry-status-pill")
        expect(pill).to_have_text("Needs attention")
        # A waiting checkpoint must not repaint the failure as a pause.
        expect(floor).to_have_attribute("data-waiting", "true")
        assert pill.evaluate("""node => {
          const probe=document.createElement("i");
          probe.style.color="var(--danger)";
          node.append(probe);
          return getComputedStyle(probe).color===getComputedStyle(node).color;
        }""")


def test_live_factory_never_runs_the_line_for_a_command_that_never_ran(tmp_path):
    with _factory_scene(tmp_path) as (page, expect):
        floor = page.locator("#foundry-floor")
        for action, reason in (("command", "usage"), ("scan", None)):
            page.evaluate(
                """([action,reason]) => report({...command(action,"finished"),
                  exit_code:2,...(reason && {not_run:reason})})""",
                [action, reason],
            )
            assert floor.get_attribute("data-line") == "still", action
        page.evaluate("report(command('verify','finished'))")
        expect(floor).to_have_attribute("data-line", "run")


def test_live_factory_precision_scan_tracks_active_stage(tmp_path):
    with _factory_scene(tmp_path) as (page, expect):
        stages = page.locator("#foundry-stage-pills [data-stage]")

        def scans():
            return stages.evaluate_all("""buttons => buttons.filter(button =>
                getComputedStyle(button, "::before").animationName === "stage-scan"
            ).map(button => button.dataset.stage)""")

        assert scans() == []
        page.evaluate("report(command('check','running'))")
        assert scans() == ["security"]
        page.evaluate("""() => {
          const old={...command('scan','finished'),exit_code:2,verdict:'BLOCK'};
          report(command('scan','running'),{issue_history:[old],latest_by_brick:{factory:old}});
        }""")
        expect(page.locator("#foundry-floor")).to_have_attribute("data-alert", "true")
        assert scans() == ["security"]
        page.locator("#foundry-style-enterprise").click()
        assert scans() == []
        page.locator("#foundry-style-solo").click()
        assert scans() == ["security"]
        page.emulate_media(reduced_motion="reduce")
        assert scans() == []
        page.emulate_media(reduced_motion="no-preference")
        page.evaluate("report(command('verify','running'))")
        assert scans() == ["proof"]
        page.evaluate("report(command('verify','finished'))")
        assert scans() == []


def test_live_factory_other_settings_keep_the_line_still(tmp_path):
    with _factory_scene(tmp_path) as (page, expect):
        scene = _needs_webgl(page, expect)
        page.evaluate("report(command('build','running'))")
        expect(scene).to_have_attribute("data-motion", "running")
        page.locator("#foundry-style-enterprise").click()
        expect(scene).to_have_attribute("data-motion", "still")
        expect(page.locator("#foundry-status-pill")).to_have_text("Working")
        # Calm still shows the work through the lamps.
        assert max(page.evaluate("probe.stationLamps()")[2]) > 1
        page.locator("#foundry-style-solo").click()
        expect(scene).to_have_attribute("data-motion", "running")
        page.evaluate("""report(command('build','running'),{focus:{situation:"RUNNING",
          focus_brick:"factory",next_action:"WAIT_FOR_RESULT"}})""")
        expect(page.locator("#focus-step")).to_contain_text("Build in progress")
        page.locator("#pause").click()
        expect(scene).to_have_attribute("data-motion", "still", timeout=9000)
        expect(page.locator("#focus-step")).to_contain_text("Build was in progress")
        page.locator("#pause").click()
        expect(page.locator("#focus-step")).to_contain_text("Build in progress")
        for mode in ("balanced", "senior"):
            page.locator(f'[data-cf-set-mode="{mode}"]').click()
            page.wait_for_timeout(400)
            drawn = page.evaluate("probe.frames")
            page.evaluate("report(command('scan','running'))")
            page.wait_for_timeout(500)
            assert page.evaluate("probe.frames") == drawn


def test_live_factory_keeps_the_drawn_line_until_a_frame_is_finished(tmp_path):
    with _factory_scene(tmp_path, before="probe.hold=true") as (page, expect):
        page.evaluate("report(command('scan','running'))")
        scene = page.locator(".foundry-scene")
        if scene.get_attribute("data-render") == "flat":
            pytest.skip("The scene requires WebGL2")
        page.wait_for_function("probe.frames>0", timeout=20000)
        expect(scene).to_have_attribute("data-render", "pending")
        expect(page.locator(".foundry-scene canvas")).to_be_hidden()
        expect(page.locator(".foundry-flat")).to_be_visible()
        page.evaluate("probe.hold=false")
        expect(scene).to_have_attribute("data-render", "webgl")
        expect(page.locator(".foundry-scene canvas")).to_be_visible()
        expect(page.locator(".foundry-flat")).to_be_hidden()


def test_live_factory_drawn_line_runs_without_webgl(tmp_path):
    block = "HTMLCanvasElement.prototype.getContext=()=>null"
    with _factory_scene(tmp_path, before=block) as (page, expect):
        expect(page.locator(".foundry-scene")).to_have_attribute("data-render", "flat")
        page.evaluate("report(command('build','running'))")
        moving = """() => ["gear-cw","laser","press","shield-core","ingot-2"].filter(name =>
          document.querySelector(".foundry-"+name).getAnimations().some(a => a.playState==="running"))"""
        assert len(page.evaluate(moving)) == 5
        page.evaluate("paint(base)")
        assert not page.evaluate(moving)


_FACTORY_STRIP_STATES = """() => {
  const row=(brick,action,more)=>({brick,action,host:"claude",status:"finished",exit_code:1,elapsed_ms:95290,
    receipt_sha256:"d".repeat(64),target_sha256:"c".repeat(64),started_at:"2026-01-01T00:00:00Z",...more});
  const failed=(r,more={})=>paint({...base,operations:[r],issue_history:[r],latest_by_brick:{[r.brick]:r},
    focus:{situation:"ATTENTION",focus_brick:r.brick,next_action:"REVIEW_FAILURE"},...more});
  const gate=row("factory","architecture",{exit_code:0,started_at:"2026-01-01T00:00:03Z",heartbeat_at:"2026-01-01T00:00:04Z"});
  const op=row("factory","scan",{status:"running",exit_code:null});
  window.strip={
    timeout:()=>failed(row("factory","scan",{exit_code:5,verdict:"INCOMPLETE",observations:0,
      deadline:{phase:"Python import context",seconds:90,audited:0,total:476}})),
    blocked:()=>failed(row("factory","check",{exit_code:2,verdict:"BLOCK"})),
    forge:()=>failed(row("forge","verify-test-mutations")),
    stopped:()=>failed(row("factory","deep-audit",{status:"interrupted",exit_code:null}),
      {focus:{situation:"INTERRUPTED",focus_brick:"factory",next_action:"CHECK_RUN_STATE"}}),
    earlier:()=>{ const old=row("factory","verify-workers",{exit_code:2,heartbeat_at:"2026-01-01T00:00:02Z",receipt_sha256:undefined,target_sha256:undefined});
      failed(old,{operations:[gate,old]}); },
    running:()=>paint({...base,operations:[op],active_by_brick:{factory:op},
      focus:{situation:"RUNNING",focus_brick:"factory",next_action:"WAIT_FOR_RESULT"}}),
    waiting:()=>paint({...base,assembly:{available:true,status:"waiting_for_human",feature:"checkout"},
      focus:{situation:"CHECKPOINT",focus_brick:"factory",next_action:"ASK_HUMAN"}})
  };
}"""

_FACTORY_STRIP_READING = """async state => {
  strip[state]();
  // Buttons ease between colours, so read the colour they settle on.
  await Promise.all(document.querySelector("#focus-step").getAnimations().map(a => a.finished));
  const step=document.querySelector("#focus-step"), box=step.getBoundingClientRect(), lead=step.querySelector("strong");
  return {state,height:box.height,name:step.getAttribute("aria-label"),text:step.textContent,
    lead:lead.textContent,cut:lead.scrollWidth>lead.clientWidth,attention:step.dataset.attention,
    paint:getComputedStyle(step).borderTopColor+getComputedStyle(step).backgroundColor+getComputedStyle(step).borderLeftColor,
    size:Math.min(...[...step.children].map(el=>parseFloat(getComputedStyle(el).fontSize))),
    wide:document.documentElement.scrollWidth-innerWidth};
}"""


def _assert_one_row_strip(page, mode):
    names = page.evaluate("Object.keys(strip)")
    seen = {n: page.evaluate(_FACTORY_STRIP_READING, n) for n in names}
    for state in seen.values():
        assert state["height"] == pytest.approx(
            32.5 if mode == "factory" else 44, abs=0.1
        ), state
        assert not state["cut"] and state["size"] >= 12 and state["wide"] <= 0, state
        assert state["name"].startswith(state["lead"]), state
    assert seen["timeout"]["lead"] == "Scan timed out"
    assert "0 of 476 files" in seen["timeout"]["text"]
    assert "Timed out after 90s during Python import context" in seen["timeout"]["name"]
    assert "blocked" in seen["blocked"]["lead"]
    assert "exit 1" in seen["forge"]["text"]
    # A failure stays red. Work in progress is not.
    for state in ("timeout", "blocked", "forge", "stopped"):
        assert seen[state]["attention"] == "true"
        assert seen[state]["paint"] != seen["running"]["paint"]
    assert seen["running"]["lead"] == "Scan in progress"


@pytest.mark.parametrize("mode", ["factory", "balanced", "senior"])
def test_live_next_action_is_one_row_and_opens_the_whole_reason(tmp_path, mode):
    with _factory_scene(tmp_path, 410, 591, view="guided&panel=1") as (page, expect):
        page.evaluate(_FACTORY_STRIP_STATES)
        page.evaluate(
            f"""document.querySelector('[data-cf-set-mode="{mode}"]').click()"""
        )
        for width in (360, 410, 450, 1280):
            page.set_viewport_size({"width": width, "height": 591})
            _assert_one_row_strip(page, mode)
        page.set_viewport_size({"width": 410, "height": 591})
        page.evaluate("strip.timeout()")
        page.locator("#focus-step").click()
        detail = page.locator("#brick-detail")
        expect(detail).to_be_visible()
        for words in (
            "Timed out after 90s during Python import context",
            "0 of 476 Python files checked",
            "Retry the same scope after fixing the slow step",
        ):
            expect(detail).to_contain_text(words)
        page.evaluate("strip.waiting()")
        page.locator("#focus-step").click()
        expect(detail).to_contain_text("Review the human checkpoint before resuming")


def test_live_factory_panel_is_short_below_the_scene(tmp_path):
    read = """() => {
      const box=q=>document.querySelector(q).getBoundingClientRect();
      const rows=[...document.querySelectorAll(".brick-slot")].map(el=>el.querySelector(".brick").getBoundingClientRect());
      const gaps=rows.flatMap((r,i)=>i && r.top>=rows[i-1].bottom-1 ? [r.top-Math.max(...rows.slice(0,i).map(b=>b.bottom))] : []);
      const cards=[...document.querySelectorAll("#summary .stat-card:not(.stat-tokens)")];
      return {summary:box("#summary").height,cards:cards.map(el=>el.getBoundingClientRect().height),
        labels:cards.map(el=>el.querySelector(".stat-jump").getBoundingClientRect().height),
        clipped:cards.some(el=>el.scrollWidth>el.clientWidth),gaps,wide:document.documentElement.scrollWidth-innerWidth,
        pipeline:box(".pipeline-wrap").height,route:document.querySelector(".lane").hasAttribute("data-route")};
    }"""
    with _factory_scene(tmp_path, 410, 591, view="guided&panel=1") as (page, _):
        page.evaluate(_FACTORY_STRIP_STATES)
        for width in (360, 410, 450):
            page.set_viewport_size({"width": width, "height": 591})
            for state in ("timeout", "running"):
                page.evaluate("name => strip[name]()", state)
                page.wait_for_timeout(150)
                seen = page.evaluate(read)
                assert max(seen["cards"]) <= 52 and seen["summary"] <= 145, seen
                assert max(seen["labels"]) < 24 and not seen["clipped"], seen
                assert max(seen["gaps"]) <= 22 and seen["pipeline"] <= 440, seen
                assert seen["wide"] <= 0


def test_live_factory_failed_scan_page_is_short_and_keeps_every_detail(tmp_path):
    with _factory_scene(tmp_path, 410, 591, view="guided&panel=1") as (page, expect):
        page.evaluate(_FACTORY_STRIP_STATES)
        page.evaluate("strip.timeout()")
        remedy, more = page.locator("#brick-remedy"), page.locator("#brick-why")
        facts = "Timed out after 90s during Python import context."
        action = "Retry the same scope after fixing the slow step."
        expect(remedy).to_be_visible()
        assert page.evaluate("document.documentElement.scrollHeight") <= 2200
        # The strip has the facts, so this panel leads with the action and opens the rest.
        assert action in remedy.inner_text() and facts not in remedy.inner_text()
        more.press("Enter")
        expect(more).to_have_attribute("aria-expanded", "true")
        assert action in remedy.inner_text() and facts in remedy.inner_text()
        page.evaluate("strip.timeout()")
        assert facts in remedy.inner_text()
        more.press("Enter")
        assert facts not in remedy.inner_text()
        # The state of a brick stays inside the brick.
        for width in (360, 410, 450):
            page.set_viewport_size({"width": width, "height": 591})
            assert not page.evaluate("""() => [...document.querySelectorAll(".brick")].filter(brick => {
              const words=document.createRange(), box=brick.getBoundingClientRect();
              words.selectNodeContents(brick.querySelector(".brick-state"));
              return [...words.getClientRects()].some(r => r.right>box.right-3 || r.bottom>box.bottom-3);
            }).map(brick => brick.dataset.brick)""")


def test_live_factory_counters_fit_with_an_earlier_unverified_run(tmp_path):
    with _factory_scene(tmp_path, 410, 591, view="guided&panel=1") as (page, expect):
        counters = page.locator("#summary .stat-card:not(.stat-tokens)")
        assert (
            counters.evaluate_all("cards => cards.map(c => c.offsetHeight)") == [37] * 4
        )
        page.evaluate("""() => {
          const old={brick:"factory",action:"scan",status:"finished",exit_code:2,
            verdict:"INCOMPLETE",started_at:"2026-01-01T00:00:00Z",history_only:true};
          const show=paint;
          paint=() => show({...latestLive,issue_history:[old]});
          paint();
        }""")
        expect(page.locator("#prior-checks")).to_have_text("1 earlier run unverified")
        assert page.locator("#prior-checks").evaluate(
            "el => !getComputedStyle(el,'::before').content.includes('+')"
        )
        for width in (360, 410, 450, 768, 1280):
            page.set_viewport_size({"width": width, "height": 900})
            tile = page.evaluate("""() => {
              const card=document.getElementById("attention-card"), box=card.getBoundingClientRect();
              const rows=["#attention-count",".stat-label","#prior-checks"].map(q => card.querySelector(q).getBoundingClientRect());
              const prior=document.getElementById("prior-checks");
              card.scrollIntoView({block:"center"});
              const at=prior.getBoundingClientRect();
              let tap=0;
              while (tap<60 && document.elementFromPoint(at.x+at.width/2, at.y+tap+.5)===prior) tap++;
              // Narrow tiles draw a short label in place of the full text.
              const words=getComputedStyle(prior), short=getComputedStyle(prior,"::before");
              const drawn=words.fontSize!=="0px" || (short.display!=="none" && parseFloat(short.fontSize)>=12);
              return {height:box.height, tap, drawn,
                inside:rows.every(r => r.top>=box.top && r.bottom<=box.bottom && r.left>=box.left-1 && r.right<=box.right+1),
                stacked:rows.every((r,i) => !i || r.top>=rows[i-1].bottom-1)};
            }""")
            assert tile["inside"] and tile["stacked"] and tile["drawn"], (width, tile)
            if width <= 880:
                heights = counters.evaluate_all(
                    "cards => cards.map(c => c.offsetHeight)"
                )
                assert heights == [52] * 4, (width, heights)
            else:
                assert tile["height"] <= 110, (width, tile)
            assert tile["tap"] >= 44 or width > 880, (width, tile)


def test_live_factory_failure_keeps_the_whole_line_in_view(tmp_path):
    with _factory_scene(tmp_path, 410, 591, view="guided&panel=1") as (page, expect):
        scene = _needs_webgl(page, expect)
        page.evaluate(_FACTORY_STRIP_STATES)
        page.evaluate("strip.timeout()")
        for width, height in ((410, 591), (360, 800), (1280, 900)):
            page.set_viewport_size({"width": width, "height": height})
            page.wait_for_timeout(2500)
            expect(scene).to_have_attribute("data-motion", "still", timeout=9000)
            _assert_whole_line_in_view(page)
        # The failed station is red and the brightest lamp on the line.
        lamps = page.evaluate("probe.stationLamps()")
        assert lamps[1][0] > 2 * lamps[1][1]
        assert max(lamps[1]) == max(max(lamp) for lamp in lamps)


def test_live_factory_celebration_and_camera_follow_the_current_state(tmp_path):
    from factoryline.live_activity import live_view_snapshot
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    frame = live_view_snapshot(tmp_path)

    def respond(route):
        if "/activity" in route.request.url:
            route.fulfill(body=_activity_html("fixture"), content_type="text/html")
        else:
            live = route.request.url.endswith("/api/live")
            route.fulfill(json=frame if live else {})

    with api.sync_playwright() as motor:
        if not Path(motor.chromium.executable_path).is_file():
            pytest.skip("Live panel verification requires Chromium")
        with motor.chromium.launch() as browser:
            page = browser.new_page(viewport={"width": 380, "height": 800})
            # Count invalid camera matrices and the size of each drawn effect layer.
            page.add_init_script("""
              window.bad=0; window.drawn=[0];
              const gl=WebGL2RenderingContext.prototype;
              const matrix=gl.uniformMatrix4fv, data=gl.bufferData;
              gl.uniformMatrix4fv=function(...a){if([...a[2]].some(Number.isNaN))bad++;return matrix.apply(this,a)};
              gl.bufferData=function(...a){if(a[2]===gl.STREAM_DRAW)drawn.push(a[1].length);return data.apply(this,a)};
            """)
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.route("**/*", respond)
            page.goto("http://studio.test/activity?view=guided&panel=1")
            scene = page.locator(".foundry-scene")
            api.expect(scene).not_to_have_attribute("data-render", "pending")
            assert not errors
            if scene.get_attribute("data-render") != "webgl":
                pytest.skip("The scene requires WebGL2")
            page.evaluate("poll = () => {}")
            page.wait_for_timeout(900)
            page.evaluate("""() => {
              const pin="b".repeat(64);
              window.base=latestLive;
              window.op={brick:"factory",action:"proof",status:"running",elapsed_ms:9};
              window.run=()=>paint({...base,active_by_brick:{factory:op},operations:[op]});
              window.seal=()=>{
                scopePending=false; scopeData={state:"match",receipt:pin}; scopePoll=performance.now();
                paint({...base,daily_check:{verdict:"PASS",scope:"staged",receipt_bound:true,
                  receipt_sha256:pin,milestone:"passed",lanes:1,elapsed_ms:5}});
              };
            }""")
            # Leaving Factory with a frame pending must not poison the camera.
            page.evaluate("run()")
            for _ in range(5):
                for mode in ("balanced", "factory"):
                    page.locator(f'[data-cf-set-mode="{mode}"]').click()
                    page.wait_for_timeout(60)
            assert page.evaluate("bad") == 0

            # A new run ends the celebration within the next two drawn frames.
            burst, after = page.evaluate("""async () => {
              const until=async done=>{ while(!done()) await new Promise(requestAnimationFrame); };
              paint(base); seal();
              await until(()=>drawn.at(-1)>5000);
              const burst=drawn.at(-1), seen=drawn.length;
              run();
              await until(()=>drawn.length>=seen+2);
              return [burst, drawn.at(-1)];
            }""")
            assert after < burst / 2

            page.locator("#foundry-style-enterprise").click()
            page.evaluate("""() => {
              document.querySelector("#hud-seal").hidden=false;
              document.querySelector("[data-stage]").classList.add("level-up");
            }""")
            assert page.locator("#foundry-floor").evaluate("""el =>
              !el.getAnimations({subtree:true}).some(a =>
                ["hud-stamp","level-up"].includes(a.animationName))""")


def test_live_optimize_cpu_button_and_loopback_endpoints(tmp_path, monkeypatch):
    from factoryline import studio

    html = studio._activity_html("tok-123", "bind-123")
    assert 'id="optimize-cpu" type="button" hidden' in html
    assert "/api/live/optimize-cpu" in html
    assert "optimizeCpuBtn.hidden = true;" in html

    fake_dry = {
        "schema": "factory.doctor-cpu.v1",
        "mode": "dry_run",
        "authority": "local_user_opt_in",
        "platform": "win32",
        "platform_remediation_supported": True,
        "cpu_logical_count": 16,
        "recommended_max_workers": 5,
        "actions": [{"id": "windows_power_plan", "status": "planned"}],
        "warnings": [],
        "ok": True,
    }
    fake_applied = {
        **fake_dry,
        "mode": "applied",
        "actions": [{"id": "windows_power_plan", "status": "applied"}],
    }
    monkeypatch.setattr(
        "factoryline.policy_compiler.build_cpu_optimization_plan",
        lambda *, apply=False, root=None: fake_applied if apply else fake_dry,
    )

    class _DummyAssistant:
        def status(self, foreground=False):
            return {"active": True}

        def recheck(self):
            return True

    def _run_server(handler_base, assistant):
        token = "tok-cpu-test"
        cls = type(
            "TestLiveCpuHandler",
            (handler_base,),
            {"studio_root": tmp_path, "studio_token": token, "assistant": assistant},
        )
        srv = studio._LiveServer(("127.0.0.1", 0), cls)
        srv.workflow_scope = ""
        srv.daemon_threads = True
        srv.last_view = time.monotonic()
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, token, t

    # 1. Read-only viewer: GET reports needs_optimization=False, POST returns 405
    srv_ro, tok_ro, t_ro = _run_server(studio._ActivityHandler, None)
    try:
        c = HTTPConnection("127.0.0.1", srv_ro.server_port, timeout=10)
        c.request(
            "GET", "/api/live/optimize-cpu", headers={"X-Factory-Studio-Token": tok_ro}
        )
        r = c.getresponse()
        body = json.loads(r.read())
        assert r.status == 200
        assert body["assisted"] is False
        assert body["needs_optimization"] is False
        c.request(
            "POST",
            "/api/live/optimize-cpu",
            body=b"",
            headers={"X-Factory-Studio-Token": tok_ro},
        )
        r2 = c.getresponse()
        r2.read()
        assert r2.status == 405
        c.close()
    finally:
        srv_ro.shutdown()
        srv_ro.server_close()
        t_ro.join(timeout=3)

    # 2. Assisted viewer: GET reports needs_optimization=True, POST enforces origin/token and completes
    srv_as, tok_as, t_as = _run_server(
        studio._AssistedActivityHandler, _DummyAssistant()
    )
    try:
        host = f"127.0.0.1:{srv_as.server_port}"
        c = HTTPConnection("127.0.0.1", srv_as.server_port, timeout=10)
        c.request(
            "GET", "/api/live/optimize-cpu", headers={"X-Factory-Studio-Token": tok_as}
        )
        r = c.getresponse()
        body = json.loads(r.read())
        assert r.status == 200
        assert body["assisted"] is True
        assert body["needs_optimization"] is True

        # Missing Origin / Sec-Fetch-Site must be rejected with 403
        c.request(
            "POST",
            "/api/live/optimize-cpu",
            body=b"",
            headers={"X-Factory-Studio-Token": tok_as},
        )
        r_bad = c.getresponse()
        r_bad.read()
        assert r_bad.status == 403
        c.close()

        # Valid same-origin POST succeeds and marks completed=True, needs_optimization=False
        c2 = HTTPConnection("127.0.0.1", srv_as.server_port, timeout=10)
        c2.request(
            "POST",
            "/api/live/optimize-cpu",
            body=b"",
            headers={
                "Host": host,
                "Origin": f"http://{host}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Length": "0",
                "X-Factory-Studio-Token": tok_as,
            },
        )
        r_ok = c2.getresponse()
        ok_body = json.loads(r_ok.read())
        assert r_ok.status == 200
        assert ok_body["mode"] == "applied"
        assert ok_body["completed"] is True
        assert ok_body["needs_optimization"] is False
        c2.close()
    finally:
        srv_as.shutdown()
        srv_as.server_close()
        t_as.join(timeout=3)


@pytest.mark.parametrize("start", ["balanced", "senior"])
def test_live_icon_returns_to_the_main_factory_view(tmp_path, start):
    from factoryline import live_activity as live
    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    expect = api.expect
    payload = live.live_view_snapshot(tmp_path)
    url = "http://studio.test/activity?panel=1"
    with api.sync_playwright() as playwright:
        if not Path(playwright.chromium.executable_path).is_file():
            pytest.skip("Live icon verification requires Chromium")
        with playwright.chromium.launch() as browser:
            page = browser.new_page(
                viewport={"width": 620, "height": 740}, reduced_motion="reduce"
            )
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("http://studio.test/api/**", lambda r: r.fulfill(json=payload))
            page.route(
                url,
                lambda r: r.fulfill(body=_activity_html("t"), content_type="text/html"),
            )
            page.goto(url)
            page.locator(f'[data-cf-set-mode="{start}"]').click()
            page.evaluate(
                "toggleOpsDrawer(true); toggleRouterDrawer(true);"
                "document.querySelector('.brick').click(); scrollTo(0, 900)"
            )
            expect(page.locator("#brick-detail")).to_be_visible()

            home = page.get_by_role("link", name="Factory home")
            home.press("Enter")

            mode = page.locator('[data-cf-set-mode="factory"]')
            expect(mode).to_have_attribute("aria-pressed", "true")
            for panel in ("#ops-drawer", "#router-drawer", "#launch-drawer"):
                expect(page.locator(panel)).to_be_hidden()
            expect(page.locator("#brick-detail")).to_be_hidden()
            expect(home).to_be_focused()
            page.wait_for_function("scrollY === 0")
            assert page.url == url  # stays in place, so the panel settings survive
            assert errors == []


def test_agy_load_raises_on_corrupt_store_instead_of_wiping(tmp_path: Path):
    from factoryline.agui import AguiError, _AGY_STORE, _agy_load

    store = tmp_path / _AGY_STORE
    store.parent.mkdir(parents=True, exist_ok=True)
    store.write_text("{corrupt json", encoding="utf-8")
    with pytest.raises(AguiError) as exc:
        _agy_load(tmp_path)
    assert exc.value.code == "AGY_STORE_CORRUPT"


def test_webmcp_read_review_rejects_non_list_or_oversized_gaps():
    from factoryline.webmcp import read_review

    reasons = {"UNVERIFIED": "unverified"}
    bad_type = {
        "total": 0,
        "files": 2,
        "omitted": 0,
        "items": [],
        "gaps": {"UNVERIFIED": "not-a-list"},
    }
    assert read_review(bad_type, reasons) is None
    oversized = {
        "total": 0,
        "files": 2,
        "omitted": 0,
        "items": [],
        "gaps": {"UNVERIFIED": [1, 2, 1]},
    }
    assert read_review(oversized, reasons) is None


def test_share_preview_rejects_stale_labels_and_empty_audits():
    import re

    from factoryline.studio import _activity_html

    api = pytest.importorskip("playwright.sync_api")
    with api.sync_playwright() as pw:
        if not Path(pw.chromium.executable_path).is_file():
            pytest.skip("Live panel verification requires Chromium")
        with pw.chromium.launch() as browser:
            page = browser.new_page(viewport={"width": 390, "height": 844})
            page.route(
                "**/*",
                lambda r: r.fulfill(body=_activity_html("t"), content_type="text/html")
                if r.request.resource_type == "document"
                else r.abort(),
            )
            page.goto("http://127.0.0.1:12245/activity")
            page.locator("#share-report-btn").click()
            page.locator("#share-svg-preview svg").wait_for()
            text = page.get_by_role("textbox", name="Text to share")
            assert "NO CURRENT CHECK" in text.input_value()
            assert page.locator("#share-compose").is_hidden()
            assert page.locator("#share-modal").evaluate(
                "e=>e.scrollWidth<=e.clientWidth"
            )
            page.locator("#share-anon-toggle").uncheck()
            page.locator("#share-project-input").fill("TestProject")
            api.expect(text).to_have_value(re.compile("TestProject.*", re.DOTALL))
            page.eval_on_selector("#share-anon-toggle", "e=>e.checked=true")
            page.locator("#share-download-svg").click()
            api.expect(page.locator("#share-modal-status")).to_contain_text("changed")
            assert "TestProject" not in text.input_value()
            page.keyboard.press("Escape")
            page.locator("#share-report-btn").click()
            assert page.locator("#share-anon-toggle").is_checked()
            assert not page.locator("#share-project-input").input_value()


def test_live_gate_uses_the_recording_host_for_each_ide(monkeypatch):
    from factoryline import live_activity as live

    for name in ("FACTORY_LIVE_APP", "T3CODE_THREAD_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CODEX_THREAD_ID", "parent")
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "child")
    for host in live.HOSTS:
        if host == "terminal":
            continue
        monkeypatch.setenv("FACTORY_LIVE_HOST", host)
        assert live.client_app("terminal") == live.client_app(host), host
    monkeypatch.setenv("FACTORY_LIVE_APP", "shared-viewer")
    assert live.client_app("terminal") == "shared-viewer"


@pytest.mark.parametrize(
    "flags",
    [
        ["--staged"],
        ["--root", ".", "--staged"],
        ["--staged", "--root", "."],
        ["--staged", "--root", "other"],
        ["--staged", "--static-only"],
        ["--root", "."],
    ],
)
def test_live_recheck_staged_matches_only_same_root_and_profile(
    tmp_path, monkeypatch, flags
):
    from types import SimpleNamespace
    from factoryline import (
        cli_bootstrap as boot,
        cli_first_lap as lap,
        live_activity as live,
    )

    root = tmp_path.resolve()
    old, current = root / "old.json", root / "current.json"
    prior = {"staged_scope": {"kind": "git_index"}, "details": "x" * 250_000}
    prior["run_receipt_sha256"] = live.compat_sha(prior)
    snapshot = {
        "base": "a" * 40,
        "head": "b" * 40,
        "paths": ["x.py"],
        "change_sha256": "d" * 64,
    }
    report = dict(scope="pr", verdict="WARN", snapshot=snapshot, lanes=[_scan_lane()])
    report["receipt_sha256"] = live.compat_sha(report)
    live.write_live_record(old, prior)
    live.write_live_record(current, report)
    target = live.retry_target(root, "factory", "scan", ["scan", *flags])
    failure = dict(
        action="scan",
        target_sha256=live.compat_sha(target),
        receipt_sha256=prior["run_receipt_sha256"],
        heartbeat_at="2026-01-01T00:00:00Z",
    )
    success = dict(
        action="check",
        clean_commit=True,
        exit_code=0,
        receipt_sha256=report["receipt_sha256"],
        started_at="2026-01-02T00:00:00Z",
    )
    monkeypatch.setattr(boot, "_recheck_operations", lambda *_: [failure, success])
    monkeypatch.setattr(lap, "_check_snapshot", lambda *_: snapshot)
    opts = SimpleNamespace(host="codex", recheck_receipt=(old, current, "staged"))
    if "other" in flags or "--static-only" in flags or "--staged" not in flags:
        with pytest.raises(ValueError, match="original failure"):
            boot._recheck_input(root, root, opts, 0)
    else:
        assert boot._recheck_input(root, root, opts, 0)[2] == failure
        live.write_live_record(old, dict(prior, details="changed"))
        with pytest.raises(ValueError, match="digest mismatch"):
            boot._recheck_input(root, root, opts, 0)


def test_live_recheck_receipt_keeps_telemetry_small_and_rejects_bad_input(tmp_path):
    from factoryline import live_activity as live
    from factoryline.contract import MAX_RECEIPT_BYTES

    path = tmp_path / "receipt.json"
    for size in (65536, 65537, MAX_RECEIPT_BYTES, MAX_RECEIPT_BYTES + 1):
        path.write_bytes(b'{"x":1}' + b" " * (size - 7))
        assert live.live_record(path) == ({"x": 1} if size <= 65536 else {})
        assert live.live_record(path, receipt=True) == (
            {"x": 1} if size <= MAX_RECEIPT_BYTES else {}
        )
    path.write_bytes(b'{"x":1,"x":2}')
    assert live.live_record(path, receipt=True) == {}


def test_assembly_input_id_binds_checkout_and_complete_spec(tmp_path):
    from factoryline.receipt_index import assembly_input_id

    first, second = tmp_path / "first", tmp_path / "second"
    for checkout in (first, second):
        (checkout / "specs").mkdir(parents=True)
        (checkout / "specs" / "feature.md").write_bytes(b"a" * 65537)
    original = assembly_input_id(first, "feature")
    assert original and original != assembly_input_id(second, "feature")
    (first / "specs" / "feature.md").write_bytes(b"a" * 65536 + b"b")
    assert assembly_input_id(first, "feature") != original
    assert assembly_input_id(first, "missing") is None
    with pytest.raises(ValueError, match="explicit Assembly feature"):
        assembly_input_id(first, "../feature")


def test_assembly_scope_requires_current_binding_and_exact_invocation(tmp_path):
    from factoryline.receipt_index import (
        ASSEMBLY_FLAGS,
        assembly_input_id,
        assembly_scope,
    )

    spec = tmp_path / "specs" / "feature.md"
    spec.parent.mkdir()
    spec.write_text("v1")
    args = (
        "continue",
        "feature",
        *ASSEMBLY_FLAGS,
        assembly_input_id(tmp_path, "feature"),
    )
    scope = assembly_scope((tmp_path, args))
    preview = assembly_scope((tmp_path, (*args, "--dry-run")))
    assert scope and preview and scope != preview
    for invalid in (
        [],
        (tmp_path,),
        (tmp_path, list(args)),
        (tmp_path, args[:6]),
        (tmp_path, ("assemble", *args[1:])),
        (tmp_path, (*args[:2], "--bad", *args[3:])),
        (tmp_path, (*args, "--force")),
        (tmp_path, (*args[:6], "")),
        (tmp_path, ("continue", "../feature", *args[2:])),
    ):
        assert assembly_scope(invalid) is None
    spec.write_text("v2")
    assert assembly_scope((tmp_path, args)) is None
    assert (
        assembly_scope((tmp_path, (*args[:6], assembly_input_id(tmp_path, "feature"))))
        == scope
    )


@pytest.mark.parametrize(
    ("app", "amount", "reply"),
    [
        ("antigravity-0123456789ab", 0, None),
        ("antigravity-0123456789ab", None, "reply"),
        ("antigravity-0123456789a", None, None),
        ("other-session", None, None),
        ("codex-session", True, None),
        ("claude-session", 2**63, None),
        ("codex-session", -1, None),
    ],
)
def test_install_totals_invalid_observation_never_opens_storage(
    tmp_path, monkeypatch, app, amount, reply
):
    from factoryline import telemetry

    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    assert telemetry.install_totals(tmp_path, app, amount, reply=reply) is None
    assert not list(tmp_path.iterdir())


def test_live_workspace_meter_survives_readonly_shared_store(tmp_path, monkeypatch):
    from factoryline import live_activity as live, savings, telemetry

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    monkeypatch.setenv("CODEX_THREAD_ID", "meter-resume")
    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    monkeypatch.setattr(telemetry, "_cached_tokenizer", lambda: len)
    app = live.client_app("codex")
    monkeypatch.setenv("FACTORY_LIVE_APP", app)
    directory = live.live_directory(tmp_path, create=True)
    report = {"result": "private test value"}
    savings.record_context(directory, report, "one")
    shared = telemetry.install_totals(tmp_path / ".factoryline", app, None)
    assert shared["comparison"]["session"]["pairs"] == 1
    with monkeypatch.context() as m:
        m.setattr(
            telemetry,
            "_private_meter",
            lambda _p: (_ for _ in ()).throw(OSError("read only")),
        )
        import time

        time.sleep(0.012)
        savings.record_context(directory, report, "other")
    projection = savings.context_comparison(directory, 0, live.live_record)
    views = {"context_comparison": projection}
    telemetry.project_usage(app, views)
    latest = views["meter_totals"]["workspace_latest"]
    assert latest["brief"] == "5" and latest["workspace_only"]
    assert "private" not in json.dumps(latest)
    assert views["meter_totals"]["comparison"] == shared["comparison"]
    savings.record_context(directory, report, "other")
    telemetry._observed_meter.cache_clear()
    views = {"context_comparison": projection}
    telemetry.project_usage(app, views)
    assert "workspace_latest" not in views["meter_totals"]
    assert views["meter_totals"]["comparison"]["session"]["pairs"] == 2
    monkeypatch.setenv("FACTORY_AUTO_USAGE", "off")
    assert savings.context_comparison(directory, 0, live.live_record) is None


def test_live_workspace_brief_ignores_damaged_and_future_samples():
    from factoryline.meter import newest_local_brief

    latest = dict(at_ms=5000)
    row = dict(unit="tokens", brief=1, full=2)
    for stamp in (None, "bad", "2040-01-01T00:00:00Z", "1970-01-01T00:00:04Z"):
        assert newest_local_brief(latest, dict(row, created_at=stamp), 100) == latest


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_live_appforge_in_place_from_resumed_session(tmp_path, theme):
    from factoryline.live_activity import live_view_snapshot

    api = pytest.importorskip("playwright.sync_api")
    from factoryline.studio import _activity_html, _appforge_gallery_html
    from factoryline.appforge_design import appforge_gallery_snapshot

    base = "http://studio.test"
    url = f"{base}/activity/resume/{'a' * 64}?theme={theme}&panel=1"
    with api.sync_playwright() as pw:
        if not Path(pw.chromium.executable_path).is_file():
            pytest.skip("Live gallery requires Chromium")
        with pw.chromium.launch() as browser:
            page = browser.new_page(viewport={"width": 534, "height": 686})
            page.route("**/*", lambda r: r.abort())
            page.route(
                url,
                lambda r: r.fulfill(
                    content_type="text/html", body=_activity_html("sample-token")
                ),
            )
            page.route(
                base + "/api/live",
                lambda r: r.fulfill(json=live_view_snapshot(tmp_path)),
            )
            page.route(
                base + "/appforge?theme=" + theme,
                lambda r: r.fulfill(
                    content_type="text/html",
                    body=_appforge_gallery_html("gallery-only"),
                ),
            )
            page.route(
                base + "/api/appforge/gallery",
                lambda r: r.fulfill(json=appforge_gallery_snapshot(tmp_path))
                if r.request.headers.get("x-factory-studio-token") == "gallery-only"
                else r.fulfill(status=403),
            )
            page.goto(url)
            link = page.get_by_role("link", name="AppForge designs")
            dialog = page.get_by_role("dialog", name="AppForge designs")
            frame = page.frame_locator("#gallery-dialog iframe")
            api.expect(link).to_have_attribute("aria-haspopup", "dialog")
            for mode in ("click", "keyboard", "close"):
                if mode == "keyboard":
                    link.press("Enter")
                else:
                    link.click()
                api.expect(dialog).to_be_visible()
                api.expect(frame.locator("html")).to_have_attribute("data-theme", theme)
                api.expect(frame.locator("#status")).to_have_text("Ready to design")
                api.expect(page.locator("#gallery-page")).to_have_attribute(
                    "href", "/appforge?theme=" + theme
                )
                back = frame.get_by_role("link", name="Live activity")
                if mode == "click":
                    panel = frame.locator("#af-readiness-bar")
                    api.expect(panel).to_contain_text("0 of 9 passed")
                    api.expect(panel).to_contain_text("Set up AppForge")
                    rows = panel.locator(".stage-row")
                    api.expect(rows.first).to_be_hidden()
                    summary = panel.locator("summary")
                    api.expect(summary).to_have_text("All checks (15)")
                    summary.press("Enter")
                    api.expect(rows).to_have_count(15)
                    api.expect(rows.first).to_be_visible()
                    api.expect(panel.locator("ul").first.locator("li")).to_have_count(9)
                    api.expect(panel.locator("ul").last.locator("li")).to_have_count(6)
                    summary.press("Enter")
                    api.expect(rows.first).to_be_hidden()
                    back.click()
                elif mode == "keyboard":
                    back.press("Escape")
                else:
                    page.get_by_role("button", name="Close AppForge").click()
                api.expect(dialog).not_to_be_visible()
                api.expect(link).to_be_focused()
                assert page.url == url
                api.expect(page.locator("#gallery-dialog iframe")).to_have_count(0)
            page.route(
                base + "/appforge?theme=" + theme,
                lambda r: r.fulfill(status=503, body="offline"),
            )
            link.click()
            api.expect(page.locator("#gallery-status")).to_contain_text("unavailable")
            page.keyboard.press("Escape")
            api.expect(dialog).not_to_be_visible()
            link.click()
            close = page.get_by_role("button", name="Close AppForge")
            close.focus()
            close.press("j")
            page.keyboard.press("Escape")
            api.expect(dialog).not_to_be_visible()
            api.expect(link).to_be_focused()

            # The assisted viewer denies framing. Its link must navigate directly.
            page.route(
                base + "/api/live",
                lambda r: r.fulfill(
                    json=dict(live_view_snapshot(tmp_path), assistant={"state": "IDLE"})
                ),
            )
            page.unroute(base + "/appforge?theme=" + theme)
            page.route(
                base + "/appforge?theme=" + theme,
                lambda r: r.fulfill(
                    content_type="text/html",
                    body=_appforge_gallery_html("gallery-only"),
                    headers={"X-Frame-Options": "DENY"},
                ),
            )
            page.goto(url)
            api.expect(page.locator("#ops-mode-badge")).to_contain_text("Assisted")
            api.expect(link).not_to_have_attribute("aria-haspopup", "dialog")
            link.click()
            api.expect(page).to_have_url(base + "/appforge?theme=" + theme)
            api.expect(page.locator("#status")).to_have_text("Ready to design")
            sample = appforge_gallery_snapshot(tmp_path)
            readiness = sample["readiness"]
            readiness["dossier"]["done"] = 1
            for row, state in zip(readiness["stages"], ("done", "blocked", "stale")):
                row["state"] = state
            readiness["top_blockers"] = [
                {"stage": "design", "detail": "Review the layout"}
            ]
            page.route(
                base + "/api/appforge/gallery",
                lambda r: r.fulfill(json=sample),
            )
            page.set_viewport_size({"width": 340, "height": 660})
            page.reload()
            panel = page.locator("#af-readiness-bar")
            api.expect(panel.locator("strong")).to_have_text("1 of 9 passed")
            api.expect(panel.locator("li").first).to_be_hidden()
            api.expect(panel.get_by_text("Design is blocked.")).to_be_visible()
            api.expect(
                panel.get_by_text("Review the layout", exact=False)
            ).to_be_visible()
            api.expect(
                panel.get_by_text("needs a fresh check", exact=False)
            ).to_be_visible()
            assert panel.evaluate("(e) => e.scrollWidth <= e.clientWidth")
            panel.locator("summary").click()
            api.expect(panel.locator('li [data-state="stale"]')).to_have_text(
                "Out of date"
            )
            assert panel.evaluate("(e) => e.scrollWidth <= e.clientWidth")


def test_gallery_batch_requires_every_script_and_shell(tmp_path, monkeypatch):
    import shutil
    import time
    from hashlib import sha256
    from factoryline.workflow_audit import checked_markdown

    runner = shutil.which("node")
    if not runner:
        pytest.skip("Node unavailable")
    node = Path(runner).resolve()
    monkeypatch.setenv("FACTORY_STAGED_NODE", str(node))
    monkeypatch.setenv(
        "FACTORY_STAGED_NODE_SHA256", sha256(node.read_bytes()).hexdigest()
    )
    old = {
        "live.html": b'<style>p{color:red}</style><script type="application/x-factory-live">let i=0;</script>',
        "gallery.html": b"<style>p{color:red}</style><script>let i=1;</script>",
    }
    current = {
        k: v.replace(b"red", b"blue").replace(b"let", b"const") for k, v in old.items()
    }
    scope = {"kind": "git_index"}

    def capture(root, deadline, names, seen, predicate, label, *, prior=None):
        assert seen == scope
        return old if prior else current

    row = dict(
        omitted=0,
        text_integrity={"coverage": {"html": {"checked": 2, "failed": 0}}},
        file_policy={"state": "OBSERVED", "counts": {"html": 2}},
    )

    def check():
        row["file_policy"]["files"] = [
            dict(path=k, handling="html", sha256=sha256(v).hexdigest())
            for k, v in current.items()
        ]
        return checked_markdown(
            [".html"],
            list(current),
            row,
            "warn",
            {"staged_scope": scope},
            (tmp_path, time.monotonic() + 30),
            capture,
        )

    assert check() == []
    proof = row["document_checks"]
    assert proof["worker_credit"] is proof["executed"] is False
    assert proof["files"] == {k: sha256(v).hexdigest() for k, v in current.items()}
    for key, page in proof["pages"].items():
        assert (
            page["script_sha256"]
            == sha256(current[key].split(b">")[-2].split(b"<")[0]).hexdigest()
        )

    good = current["gallery.html"]
    for bad in (
        b"url(remote)",
        b"@import 'external'",
        b"</style><iframe>",
        b"u/**/rl(x)",
    ):
        current["gallery.html"] = good.replace(b"blue", bad)
        assert check() == [".html"] and "document_checks" not in row
    current["gallery.html"] = good.replace(b"const", b"const (")
    with pytest.raises(ValueError, match="Inline JavaScript syntax or identity"):
        check()
    assert "document_checks" not in row
    current["gallery.html"] = good
    old.pop("live.html")
    assert check() == [".html"] and "document_checks" not in row


def test_live_stream_resync_after_stalled_reader(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from factoryline import live_activity as live

    stop = threading.Event()
    observed = []
    state = {"count": 0, "verdict": "RUNNING", "saved_tokens": 0}

    def snapshot(root, *, context):
        assert root == tmp_path and context is False
        return json.dumps(state).encode(), f'"{state["count"]:064x}"'

    def flush():
        if len(observed) == 1:
            # Writes stall while the authoritative source advances independently.
            for n in range(1, 10_001):
                state.update(count=n, saved_tokens=n)
            state.update(verdict="BLOCK")
        else:
            stop.set()

    reader = SimpleNamespace(
        studio_root=tmp_path,
        server=SimpleNamespace(shutdown_event=stop),
        _shared_snapshot=snapshot,
        wfile=SimpleNamespace(write=observed.append, flush=flush),
    )
    monkeypatch.setattr(live, "wait_for_live_change", lambda gen, timeout: gen + 1)
    live._LiveTransport._stream_frames(reader)
    assert len(observed) == 2
    assert json.loads(observed[-1].split(b"data: ")[1]) == {
        "count": 10_000,
        "saved_tokens": 10_000,
        "verdict": "BLOCK",
    }


def test_live_meter_resync_is_bounded_and_keeps_zero(tmp_path):
    with _factory_scene(tmp_path, width=456, height=686) as (page, _):
        result = page.evaluate("""() => {
          const clock=Date.now;
          let time=clock();
          Date.now=()=>time;
          const cpu=pilotNode("cpu-value").parentElement;
          const rate=pilotNode("output-rate");
          const read=()=>[cpu.dataset.reading,rate.dataset.reading];
          try {
            drawLoad("cpu",null); paintOutputRate(null);
            const missing=read();
            for(let n=0;n<10000;n++) {
              time+=1;
              drawLoad("cpu",0);
              paintOutputRate({age:"current",source:"codex",rate_at:time/1000,output_rate:0});
            }
            const current=read(), count=[loadHistory.cpu.length,rateHistory.length];
            const zero=[pilotNode("cpu-value").textContent,rate.querySelector("b").textContent];
            const finite=!pilotNode("rate-trace").getAttribute("points").includes("NaN");
            time+=31000; ageLoad("cpu"); paintOutputRate(lastRate);
            const stale=read(), retained=pilotNode("cpu-value").textContent;
            time+=30000; ageLoad("cpu");
            const expired=cpu.dataset.reading;
            drawLoad("cpu",48);
            return {missing,current,zero,count,finite,stale,retained,expired,recovered:cpu.dataset.reading};
          } finally {Date.now=clock}
        }""")
        assert result == {
            "missing": ["missing", "missing"],
            "current": ["current", "current"],
            "zero": ["0%", "0"],
            "count": [31, 60],
            "finite": True,
            "stale": ["stale", "stale"],
            "retained": "0%",
            "expired": "missing",
            "recovered": "current",
        }


def test_live_stream_resync_rejects_oversize_and_partial_replays(tmp_path):
    with _factory_scene(tmp_path) as (page, _):
        observed = page.evaluate(r"""async () => {
          const original=window.fetch;
          stopStream();
          streamFailures=0;
          const terminal={...base,operations:[{...command("check","finished"),exit_code:2}],
            token_savings:{pairs:1,with_factory_tokens:"5",without_factory_tokens:"15",saved_tokens:"10"}};
          const snapshot="event: frame\nid: "+"a".repeat(64)+"\ndata: "+JSON.stringify(terminal)+"\n\n";
          const send=async payload=>{
            window.fetch=async()=>new Response(payload,{headers:{"Content-Type":"text/event-stream"}});
            await startStream();
            clearTimeout(streamReconnectTimer);
          };
          try {
            await send(snapshot);
            const revision=streamRevision;
            await send("x".repeat(4194305)+snapshot);
            await send('data: {"operations":[]}\n\n');
            const rejected=revision===streamRevision;
            await send(snapshot);
            return [rejected,streamFailures,latestLive.operations[0].exit_code,
              latestLive.token_savings.saved_tokens,streamRevision-revision];
          } finally {stopStream();window.fetch=original}
        }""")
        assert observed == [True, 4, 2, "10", 1]


def test_live_meters_resume_without_losing_or_replaying_samples(tmp_path):
    with _factory_scene(tmp_path, width=534, height=686) as (page, expect):
        observed = page.evaluate("""async () => {
          const originalFetch=window.fetch, originalNow=Date.now;
          const clock=originalNow();
          let now=clock;
          Date.now=()=>now;
          const pending=[];
          window.fetch=(url,opts)=>url==="/api/live/cpu"
            ? new Promise(resolve=>pending.push(resolve)) : originalFetch(url,opts);
          const change=hidden=>{
            Object.defineProperty(document,"hidden",{configurable:true,value:hidden});
            document.dispatchEvent(new Event("visibilitychange"));
          };
          const digits=()=>["cpu-value","ram-value"].map(k=>pilotNode(k).textContent)
            .concat(document.querySelector("#output-rate b").textContent);
          const finish=async payload=>{
            const current=loadRequest;
            pending.shift()(Response.json(payload));
            for(let tick=0; loadRequest===current && tick<50; tick++)
              await new Promise(resolve=>setTimeout(resolve,5));
            if(loadRequest===current) throw Error("meter did not settle");
          };
          drawLoad("cpu",18); drawLoad("ram",66);
          paintOutputRate({source:"codex",age:"current",rate_at:clock/1000,output_rate:28});
          change(true); now+=1000; change(false);
          const resumed=digits();
          await finish({ram_percent:68});
          const partial=digits();
          restartLoad();
          await finish({cpu_percent:32,ram_percent:70});
          const fresh=digits(), points=loadHistory.cpu.length;
          change(true); now+=61000; change(false);
          const expired=digits();
          await finish({cpu_percent:8,ram_percent:39});
          const recovered=digits();
          Date.now=originalNow;
          window.fetch=originalFetch;
          delete document.hidden;
          return {resumed,partial,fresh,points,expired,recovered};
        }""")
        assert observed == {
            "resumed": ["18%", "66%", "28"],
            "partial": ["18%", "68%", "28"],
            "fresh": ["32%", "70%", "28"],
            "points": 2,
            "expired": ["\u2014"] * 3,
            "recovered": ["8%", "39%", "\u2014"],
        }
        page.locator("#pause").click()
        for selector in ("#cpu-value", "#ram-value", "#output-rate b"):
            expect(page.locator(selector)).to_have_text("\u2014")


def test_live_strict_staged_scan_without_summary_is_incomplete(tmp_path, monkeypatch):
    from factoryline import live_activity as live

    monkeypatch.chdir(tmp_path)
    directory = live.live_directory(tmp_path, create=True)
    live.write_live_record(directory / "viewer.json", {"port": 4567})
    args = ["scan", "--root", ".", "--staged", "--json", "--require-complete"]

    def scan():
        live.record_scan_result(dict(state="INCOMPLETE", verdict="INCOMPLETE"))
        return 2

    monkeypatch.setattr(live, "_result_path", lambda *_: None)
    assert live.observe_client("codex", "factory", "scan", scan, arguments=args) == 2
    row = live.live_view_snapshot(tmp_path)["operations"][0]
    assert row["verdict"] == "INCOMPLETE"
    assert row["exit_code"] == 2 and "receipt_sha256" not in row


def test_live_staged_static_only_revalidates_exact_index(tmp_path, monkeypatch, capsys):
    import subprocess
    from functools import partial
    from factoryline.cli_first_lap import _watch_verify_blobs
    from copy import deepcopy
    from factoryline import (
        cli_bootstrap,
        cli_scan_delta,
        live_activity as live,
        compat_sha,
    )

    clean = partial(
        cli_scan_delta.staged_live_clean, live=live, verify_blobs=_watch_verify_blobs
    )

    def git(*args):
        subprocess.run(
            ["git", "-C", str(tmp_path), *args], capture_output=True, check=True
        )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FACTORY_LIVE_HOST", "codex")
    monkeypatch.setenv("FACTORY_LIVE_APP", "staged-scope")
    monkeypatch.delenv("FACTORY_LIVE_OPERATION", raising=False)
    git("init", "--template=")
    directory = live.live_directory(tmp_path, create=True)
    live.write_live_record(directory / "viewer.json", {"port": 4567})
    source = tmp_path / "app.py"
    source.write_bytes(b"def ready(): return True\n")
    (tmp_path / "README.md").write_bytes(b"# Proof\n")
    git("add", "--", "app.py", "README.md")
    args = ["scan", "--root", ".", "--staged", "--json"]
    assert cli_bootstrap.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["verdict"] == "INCOMPLETE" and result["gate"]["decision"] == "PASS"
    operation = live.live_view_snapshot(tmp_path)["operations"][0]
    assert (
        operation["verdict"] == "STATIC_CLEAN"
        and operation["full_scan_verdict"] == "INCOMPLETE"
    )
    assert clean(tmp_path, operation, result)
    source.write_bytes(b"def ready(): return False\n")
    assert clean(tmp_path, operation, result)
    assert not clean(tmp_path, {**operation, "target_sha256": "0" * 64}, result)
    assert not clean(tmp_path, operation, {**result, "run_receipt_sha256": "0" * 64})
    stale = {**result, "scan_sha256": "0" * 64}
    stale.pop("run_receipt_sha256")
    stale["run_receipt_sha256"] = compat_sha(stale)
    assert not clean(tmp_path, operation, stale)
    for change in (
        lambda r: r["staged_scope"]["excluded"].append("omitted.py"),
        lambda r: r["static_security"]["findings"].append({}),
        lambda r: r["file_policy"]["files"].pop(),
        lambda r: r["fast_checks"].pop("launch"),
        lambda r: r["fast_checks"]["patterns"].pop("observer"),
        lambda r: r["fast_checks"]["patterns"]["observer"].update(omitted_count=1),
        lambda r: r["fast_checks"]["patterns"].update(files_matched=False),
        lambda r: r["text_integrity"]["coverage"].pop("json"),
        lambda r: r["gate"].update(failing=False),
        lambda r: r["file_policy"].update(gaps=False),
        lambda r: r["fast_checks"]["patterns"].update(omitted=[{}]),
        lambda r: r["text_integrity"]["coverage"]["markdown"].update(checked=0),
        lambda r: r["text_integrity"]["unsupported_extensions"].append(".unknown"),
        lambda r: r["gate"]["semantic_coverage"].update(partial_lanes=["database"]),
        lambda r: r["staged_scope"]["captured"][0].update(sha256="0" * 64),
    ):
        bad = deepcopy(result)
        change(bad)
        bad.pop("run_receipt_sha256")
        bad["scan_sha256"] = compat_sha(
            {k: v for k, v in bad.items() if k not in ("scan_sha256", "timing")}
        )
        bad["run_receipt_sha256"] = compat_sha(bad)
        assert not clean(tmp_path, operation, bad)
    proof = cli_scan_delta._staged_language_proof
    from factoryline import first_lap

    sample = deepcopy(result)
    sample["text_integrity"]["unsupported_extensions"] = [".mjs"]

    def verify(other, paths, row, report, compiler):
        assert other == [".mjs"] and paths == ["run.mjs"]
        assert compiler == (tmp_path, 42) and report is sample
        return ["failed"]

    with monkeypatch.context() as patch:
        patch.setattr(first_lap, "staged_language_gaps", verify)
        assert not proof(tmp_path, 42, sample, ["run.mjs"])
        patch.setattr(first_lap, "staged_language_gaps", lambda *args: [])
        assert proof(tmp_path, 42, sample, ["run.mjs"])
        assert not proof(tmp_path, 42, sample, ["run.ts"])
    git("add", "--", "app.py")
    assert not clean(tmp_path, operation, result)
    assert cli_bootstrap.main([*args, "--require-complete"]) == 2
    strict = json.loads(capsys.readouterr().out)
    assert strict["verdict"] == "INCOMPLETE"
    assert (
        strict["staged_scope"]["change_sha256"]
        != result["staged_scope"]["change_sha256"]
    )
    assert live.live_view_snapshot(tmp_path)["operations"][0]["verdict"] == "INCOMPLETE"


def test_live_staged_js_requires_current_pinned_node_for_every_blob(
    tmp_path, monkeypatch, capsys
):
    import shutil
    import subprocess
    from factoryline import cli_bootstrap, live_activity as live

    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not installed")
    node = Path(node_bin).resolve()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FACTORY_LIVE_HOST", "codex")
    monkeypatch.setenv("FACTORY_LIVE_APP", "staged-js")
    monkeypatch.delenv("FACTORY_LIVE_OPERATION", raising=False)
    monkeypatch.setenv("FACTORY_STAGED_NODE", str(node))
    monkeypatch.delenv("FACTORY_STAGED_NODE_SHA256", raising=False)
    subprocess.run(["git", "init", "-q", "--template="], check=True)
    directory = live.live_directory(tmp_path, create=True)
    live.write_live_record(directory / "viewer.json", {"port": 4567})
    source = tmp_path / "app.mjs"
    source.write_bytes(b"export const ok = true;\n")
    (tmp_path / "util.cjs").write_bytes(b"module.exports = 12;\n")
    subprocess.run(["git", "add", "--", "app.mjs", "util.cjs"], check=True)

    def run(*extra):
        args = ["scan", "--root", ".", "--staged", "--json", *extra]
        assert cli_bootstrap.main(args) == (2 if extra else 0)
        result = json.loads(capsys.readouterr().out)
        assert result["verdict"] == "INCOMPLETE"
        assert result["worker_missing"] == {"javascript": 2}
        return live.live_view_snapshot(tmp_path)["operations"][0]["verdict"]

    assert run() == "INCOMPLETE"
    monkeypatch.setenv("FACTORY_STAGED_NODE_SHA256", "0" * 64)
    assert run() == "INCOMPLETE"
    monkeypatch.setenv(
        "FACTORY_STAGED_NODE_SHA256", hashlib.sha256(node.read_bytes()).hexdigest()
    )
    source.write_bytes(b"export const ok = ;\n")
    assert run() == "STATIC_CLEAN"
    assert run("--require-complete") == "INCOMPLETE"
    subprocess.run(["git", "add", "--", "app.mjs"], check=True)
    assert run() == "INCOMPLETE"
