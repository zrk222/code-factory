from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import hashlib
from pathlib import Path

import pytest

from factoryline import compat_sha as _sha
from factoryline.cli import main
from factoryline.deep_audit_loop import read_junit_report
from factoryline.graph_authorization import (
    GraphAuthorizationError,
    create_graph_authorization,
    run_authorized_reality_check,
    validate_graph_authorization,
)
from factoryline.graph_ops import (
    GRAPH_OPS_SCHEMA,
    graph_ops_html,
    graph_ops_impact,
    graph_ops_snapshot,
)
from factoryline.graph_portfolio import GRAPH_PORTFOLIO_SCHEMA, graph_portfolio_plan
from factoryline.reality_check import run_reality_check, write_reality_check_artifacts
from factoryline.external_evidence import import_external_runtime_bundle
from factoryline.product_missions import close_mission
from factoryline.proof_reuse import record_proof
from factoryline.run_admission import prepare_admission


def test_graph_ops_opens_forge_workflow_nodes_and_detects_missing_native_evidence(
    tmp_path,
):
    from factoryline.contract import Receipt
    from factoryline.graph_lineage import forge_workflow_nodes
    from factoryline import graph_forensics

    assert graph_forensics.forge_workflow_nodes is forge_workflow_nodes

    native = tmp_path / ".forge" / "example" / "receipts.jsonl"
    native.parent.mkdir(parents=True)
    phases = {"generate": "scaffold", "challenge": "challenge", "refine": "refine"}
    raw = []
    sources = {}
    for stage, phase in phases.items():
        event = {"phase": phase, "ts": "2026-12-04T11:00:00+00:00"}
        data = (json.dumps(event, sort_keys=True) + "\n").encode()
        raw.append(data)
        record = Receipt(
            "forgeline",
            stage,
            "example",
            True,
            outputs={
                "native_receipt": native.relative_to(tmp_path).as_posix(),
                "native_receipt_sha256": hashlib.sha256(data).hexdigest(),
                "native_evidence": event,
            },
        )
        sources[stage] = record.write(tmp_path).relative_to(tmp_path).as_posix()
    native.write_bytes(b"".join(raw))
    direct_nodes = list(forge_workflow_nodes(tmp_path))
    assert len(direct_nodes) == len(phases)
    assert {node["status"] for node in direct_nodes} == {"passed"}
    graph = graph_ops_snapshot(tmp_path)
    nodes = {
        node["source"]: node
        for node in graph["nodes"]
        if node["id"].startswith("forge-workflow:")
    }
    assert set(nodes) == set(sources.values())
    assert all(node["status"] == "passed" for node in nodes.values())
    native.write_bytes(b"".join(raw[1:]))
    graph = graph_ops_snapshot(tmp_path)
    nodes = {
        node["source"]: node
        for node in graph["nodes"]
        if node["id"].startswith("forge-workflow:")
    }
    assert nodes[sources["generate"]]["status"] == "unverified"
    assert nodes[sources["challenge"]]["status"] == "passed"


def _completed_mission(tmp_path: Path):
    from test_product_missions import _pipeline, _validation_for

    graph, slices, mission = _pipeline(tmp_path)
    evidence = tmp_path / "test-results.json"
    evidence.write_text('{"passed": true}\n', encoding="utf-8")
    validation = tmp_path / "validation.json"
    validation.write_text(
        json.dumps(_validation_for(mission, "builder", "verifier", evidence)),
        encoding="utf-8",
    )
    completion = close_mission(Path(mission["path"]), validation, tmp_path)
    return graph, slices, mission, completion


def test_graph_snapshot_keeps_unknown_context_cache_hits_unknown(
    tmp_path: Path, monkeypatch
):
    import factoryline.mission_control_status as mission_status

    monkeypatch.setattr(
        mission_status,
        "context_efficiency_status",
        lambda _root: {"state": "READY", "packet_count": 1, "cache_hits": None},
    )
    snapshot = graph_ops_snapshot(tmp_path)
    assert snapshot["facts"]["context_efficiency_cache_hits"] is None


def test_daily_action_validates_status_and_prioritizes_missing_evidence():
    import pytest
    from factoryline.mission_control_status import project_daily_action

    with pytest.raises(ValueError):
        project_daily_action({"state": "clean", "blockers": {}})
    with pytest.raises(ValueError):
        project_daily_action({"state": "blocked", "blockers": {"x": -1}})
    projected = project_daily_action(
        {"state": "evidence_missing", "blockers": {}},
        {"state": "INCOMPLETE", "error_code": "SCHEDULE_INPUT_INVALID"},
    )
    assert projected["audit_state"] == "INCOMPLETE"
    assert projected["primary_action"]["id"] == "repair_schedule_input"
    assert projected["execution"] == "NOT_RUN"
    assert not any(projected["authority"].values())


def test_daily_schedule_plan_is_bounded_read_only_and_candidate_bound(
    tmp_path, monkeypatch
):
    import json
    from factoryline import incremental_scheduler, proof_reuse
    from factoryline.mission_control_status import (
        daily_schedule_plan,
        project_daily_action,
    )

    manifest = {
        "schema": incremental_scheduler.SCHEMA,
        "plan_id": "daily-cli",
        "assurance_level": "isolated_worker",
        "changed_paths": ["src/a.py"],
        "dependency_closure": {"lint": ["src/a.py"]},
        "gates": [
            {"id": "lint", "depends_on": [], "side_effects": False, "proof": None}
        ],
    }
    manifest_path = tmp_path / "schedule.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    calls = []
    assert incremental_scheduler.plan_incremental is proof_reuse.plan_incremental
    actual = proof_reuse.plan_incremental

    def record(root, value, *, out=None):
        calls.append(out)
        return actual(root, value, out=out)

    monkeypatch.setattr(proof_reuse, "plan_incremental", record)
    planned = daily_schedule_plan(tmp_path, "schedule.json")
    assert calls == [None]
    assert planned["plan"]["counts"]["RUN"] == 1
    result = project_daily_action(
        {"state": "evidence_missing", "blockers": {}}, planned
    )
    assert result["audit_state"] == "PLAN_ONLY"
    assert result["execution"] == "NOT_RUN"
    assert result["primary_action"]["id"] == "run_required_checks"
    assert result["candidate"]["manifest_sha256"] == planned["manifest_sha256"]
    assert result["candidate"]["manifest_binding"] == "SUPPLIED_DIGEST_ONLY"
    assert str(tmp_path) not in json.dumps(result)
    assert not (tmp_path / ".factory" / "proof-plans").exists()
    rejected = daily_schedule_plan(tmp_path, "../outside.json")
    assert rejected["state"] == "INCOMPLETE"
    forged = dict(planned)
    forged["plan"] = {**planned["plan"], "plan_id": "forged"}
    import pytest

    with pytest.raises(ValueError, match="hashes"):
        project_daily_action({"state": "supervised_only", "blockers": {}}, forged)

    detached = json.loads(json.dumps(planned))
    detached["manifest_sha256"] = "0" * 64
    detached["runner"] = {"state": "PASS", "identity": "substituted"}
    projected = project_daily_action(
        {"state": "evidence_missing", "blockers": {}}, detached
    )
    assert projected["audit_state"] == "PLAN_ONLY"
    assert projected["execution"] == "NOT_RUN"
    assert projected["freshness"] == "PLAN_INPUTS_ONLY"
    assert projected["candidate"]["manifest_binding"] == "SUPPLIED_DIGEST_ONLY"


def test_daily_schedule_stability_uses_windows_cross_api_identity(tmp_path):
    from types import SimpleNamespace
    import stat

    from factoryline.mission_control_status import _daily_schedule_stable

    def file_stat(*, ctime):
        return SimpleNamespace(
            st_mode=stat.S_IFREG,
            st_dev=1,
            st_ino=2,
            st_size=2,
            st_mtime_ns=3,
            st_ctime_ns=ctime,
            st_file_attributes=0,
        )

    candidate = SimpleNamespace(
        lstat=lambda: file_stat(ctime=10),
        resolve=lambda: tmp_path / "schedule.json",
    )
    before = file_stat(ctime=10)
    opened_before = file_stat(ctime=20)
    opened_after = file_stat(ctime=20)
    assert _daily_schedule_stable(
        candidate,
        tmp_path,
        Path("schedule.json"),
        [],
        [],
        before,
        opened_before,
        opened_after,
        b"{}",
        windows=True,
    )
    changed_fd = file_stat(ctime=21)
    assert not _daily_schedule_stable(
        candidate,
        tmp_path,
        Path("schedule.json"),
        [],
        [],
        before,
        opened_before,
        changed_fd,
        b"{}",
        windows=True,
    )


def test_graph_ops_does_not_promote_legacy_claim_to_complete_evidence(
    tmp_path: Path,
):
    graph, slices, mission, _completion = _completed_mission(tmp_path)

    first = graph_ops_snapshot(tmp_path)
    second = graph_ops_snapshot(tmp_path)

    assert first["schema"] == GRAPH_OPS_SCHEMA
    assert first["graph_sha256"] == second["graph_sha256"]
    assert first["authority"] == {
        "execution": False,
        "approval": False,
        "publication": False,
        "deployment": False,
        "signing": False,
        "messaging": False,
        "credential": False,
        "connector": False,
    }
    assert "GRAPH_OPS_UNIFIED_READ_ONLY" in first["markers"]
    assert "GRAPH_OPS_SLICE_LINKS_EXACT" in first["markers"]
    assert "GRAPH_OPS_MISSION_EVIDENCE_LINKED" in first["markers"]
    assert "GRAPH_OPS_AGENTIC_CONTROL_READ_ONLY" in first["markers"]
    assert first["agentic_control"]["feature_count"] == 15
    assert first["facts"]["agentic_control_available"] is True
    kinds = {node["kind"] for node in first["nodes"]}
    assert {
        "product",
        "requirement",
        "slice",
        "mission",
        "completion",
        "agentic_control",
    } <= kinds

    edges = {
        (edge["source"], edge["target"], edge["relation"]) for edge in first["edges"]
    }
    project = graph["project"]
    selected_requirements = mission["slice"]["requirement_ids"]
    completion_id = f"completion:{mission['id']}"
    completion_node = next(
        node for node in first["nodes"] if node["id"] == completion_id
    )
    assert completion_node["status"] == "incomplete"
    assert completion_node["facts"]["integrity_valid"] is True
    assert completion_node["facts"]["complete"] is False
    for requirement_id in selected_requirements:
        assert (
            completion_id,
            f"requirement:{project}:{requirement_id}",
            "verifies",
        ) not in edges
    for item in slices["slices"]:
        current = f"slice:{project}:{item['id']}"
        for dependency in item["depends_on"]:
            assert (f"slice:{project}:{dependency}", current, "depends_on") in edges


def test_graph_ops_preserves_integrity_for_daily_incomplete_receipt(
    tmp_path, monkeypatch
):
    import factoryline.graph_ops as graph_ops

    mission_path = tmp_path / "mission.json"
    mission_path.write_text("{}", encoding="utf-8")
    completion_path = tmp_path / "completion.json"
    completion_path.write_text("{}", encoding="utf-8")
    mission = {
        "id": "daily-incomplete",
        "project": "sample",
        "slice": {"requirement_ids": ["REQ-1"]},
    }
    completion = {"status": "incomplete"}
    monkeypatch.setattr(
        graph_ops,
        "_verified_mission_completion",
        lambda *_args: (
            completion,
            "completion.json",
            {
                "valid": False,
                "integrity_valid": True,
                "complete": False,
                "errors": ["completion remains incomplete"],
            },
        ),
    )
    state = {
        "nodes": {},
        "edges": [],
        "edge_keys": set(),
        "truncated": False,
        "errors": [],
    }
    graph_ops._node(
        state,
        node_id="mission:daily-incomplete",
        kind="mission",
        label="daily-incomplete",
    )
    requirement = "requirement:sample:REQ-1"
    graph_ops._node(state, node_id=requirement, kind="requirement", label="REQ-1")
    graph_ops._append_mission_completion(
        state,
        tmp_path,
        mission_path,
        mission,
        "daily-incomplete",
        "mission:daily-incomplete",
        {("sample", "REQ-1"): requirement},
        set(),
    )
    node = state["nodes"]["completion:daily-incomplete"]
    assert node["status"] == "incomplete"
    assert node["facts"]["integrity_valid"] is True
    assert node["facts"]["complete"] is False
    assert not any(edge["relation"] == "verifies" for edge in state["edges"])


def test_graph_ops_marks_stale_proof_and_prioritizes_rerun_without_execution(
    tmp_path: Path,
):
    input_file = tmp_path / "input.txt"
    output_file = tmp_path / "output.txt"
    input_file.write_text("before", encoding="utf-8")
    output_file.write_text("green", encoding="utf-8")
    receipt = record_proof(
        tmp_path,
        {
            "name": "unit",
            "command": ["python", "-m", "pytest"],
            "read_only": True,
            "inputs": ["input.txt"],
            "outputs": ["output.txt"],
        },
        elapsed_ms=50,
    )
    plan_dir = tmp_path / ".factory" / "proof-plans"
    plan_dir.mkdir(parents=True)
    (plan_dir / "unit.json").write_text(
        json.dumps(
            {
                "schema": "factory.proof-plan.v1",
                "items": [
                    {
                        "gate": "unit",
                        "proof_key": receipt["proof_key"],
                        "disposition": "RUN",
                        "reason": "changed input",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    input_file.write_text("after", encoding="utf-8")

    snapshot = graph_ops_snapshot(tmp_path)

    proof = next(
        node
        for node in snapshot["nodes"]
        if node["id"] == f"proof:{receipt['proof_key']}"
    )
    assert proof["status"] == "stale"
    assert snapshot["facts"]["stale_proof_count"] == 1
    assert snapshot["recommendation"]["action"] == "rerun_invalid_proof"
    assert "GRAPH_OPS_PROOF_HASH_STATUS" in snapshot["markers"]


def test_graph_ops_projects_proof_delta_no_gain_halt_telemetry(tmp_path: Path):
    from test_continuity import _pipeline
    from test_e2e_proof import _candidate as make_candidate, _failure
    from factoryline.proof_delta import create_proof_delta, verify_proof_delta
    from factoryline.proof_delta_telemetry import build_proof_delta_telemetry

    mission = _pipeline(tmp_path)
    prior = make_candidate(tmp_path, "prior.json", mission, "a" * 64, "same.txt")
    repair = make_candidate(tmp_path, "repair.json", mission, "b" * 64, "same.txt")
    failure = _failure(tmp_path, mission)
    delta = tmp_path / ".factory" / "proof-deltas" / "halt.json"
    create_proof_delta(
        tmp_path,
        Path(mission["path"]),
        prior,
        repair,
        failure,
        mission["completion_contract"]["criteria"][0]["id"],
        delta,
    )

    snapshot = graph_ops_snapshot(tmp_path)

    assert snapshot["facts"]["proof_delta_no_gain_halt_count"] == 1
    assert snapshot["facts"]["proof_delta_telemetry_count"] == 1
    assert "GRAPH_OPS_PROOF_DELTA_TELEMETRY_READ_ONLY" in snapshot["markers"]
    assert "GRAPH_OPS_PROOF_DELTA_NO_GAIN_HALT" in snapshot["markers"]
    telemetry = snapshot["proof_delta_telemetry"][0]
    assert (
        build_proof_delta_telemetry(
            verify_proof_delta(tmp_path, delta), telemetry["proofDeltaSha256"]
        )
        == telemetry
    )
    assert telemetry["schema"] == "factory.graph-ops.proof-delta-telemetry.v1"
    assert telemetry["nodeId"] == "proof_delta_guard"
    assert telemetry["status"] == "NO_GAIN_HALT"
    assert telemetry["blocker"]["type"] == "STALE_EVIDENCE_OR_UNCHANGED_CANDIDATE"
    assert telemetry["blocker"]["candidateHash"] == "b" * 64
    assert telemetry["blocker"]["evidenceDigest"].startswith("sha256:")
    assert telemetry["proofDebt"]
    assert "modified implementation candidate" in telemetry["nextFactDerivedAction"]
    guard = next(
        node for node in snapshot["nodes"] if node["kind"] == "proof_delta_guard"
    )
    assert guard["facts"] == telemetry
    blocker = next(
        node for node in snapshot["nodes"] if node["kind"] == "proof_delta_blocker"
    )
    assert blocker["facts"]["candidateHash"] == "b" * 64
    assert any(
        edge["target"] == guard["id"] and edge["relation"] == "projects_telemetry"
        for edge in snapshot["edges"]
    )
    assert snapshot["authority"]["execution"] is False


def test_graph_impact_preserves_late_edges_and_checks_unprojected_inputs(
    tmp_path, monkeypatch
):
    from factoryline import graph_ops

    monkeypatch.setattr(graph_ops, "MAX_NODES", 10)
    files = [f"a{i}.txt" for i in range(20)] + ["z/last.txt"]
    (tmp_path / "z").mkdir()
    for name in files + ["output.txt"]:
        (tmp_path / name).write_text("before")
    record_proof(
        tmp_path,
        {
            "name": "wide",
            "command": ["python", "-m", "pytest"],
            "read_only": True,
            "inputs": files,
            "outputs": ["output.txt"],
        },
        elapsed_ms=10,
    )
    assert not graph_ops_snapshot(tmp_path)["complete"]
    impact = graph_ops_impact(tmp_path, ["z", "z/last.txt", "unrelated"])
    assert impact["complete"] and len(impact["verified_current_proofs"]) == 1
    assert impact["unmatched_changed_paths"] == ["unrelated"]
    (tmp_path / files[0]).write_text("drift")
    stale = graph_ops_impact(tmp_path, ["z/last.txt"])
    assert not stale["verified_current_proofs"] and len(stale["rerun_proofs"]) == 1
    assert not graph_ops_impact(tmp_path, files)["complete"]


def test_graph_ops_impact_maps_only_explicit_changed_input_edges_to_stale_reruns(
    tmp_path: Path, capsys
):
    input_file = tmp_path / "input.txt"
    output_file = tmp_path / "output.txt"
    unrelated = tmp_path / "unrelated.txt"
    input_file.write_text("before", encoding="utf-8")
    output_file.write_text("green", encoding="utf-8")
    unrelated.write_text("unchanged", encoding="utf-8")
    receipt = record_proof(
        tmp_path,
        {
            "name": "unit",
            "command": ["python", "-m", "pytest"],
            "read_only": True,
            "inputs": ["input.txt"],
            "outputs": ["output.txt"],
        },
        elapsed_ms=50,
    )
    plan_dir = tmp_path / ".factory" / "proof-plans"
    plan_dir.mkdir(parents=True)
    (plan_dir / "unit.json").write_text(
        json.dumps(
            {
                "schema": "factory.proof-plan.v1",
                "items": [
                    {
                        "gate": "unit",
                        "proof_key": receipt["proof_key"],
                        "disposition": "RUN",
                        "reason": "changed input",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    input_file.write_text("after", encoding="utf-8")

    impact = graph_ops_impact(tmp_path, ["input.txt", "unrelated.txt"])

    assert impact["marker"] == "GRAPH_OPS_IMPACT_EXACT"
    assert [item["proof_id"] for item in impact["matched_proofs"]] == [
        f"proof:{receipt['proof_key']}"
    ]
    assert [item["proof_id"] for item in impact["rerun_proofs"]] == [
        f"proof:{receipt['proof_key']}"
    ]
    assert impact["verified_current_proofs"] == []
    assert impact["matched_proofs"][0]["gates"] == ["unit"]
    assert impact["unmatched_changed_paths"] == ["unrelated.txt"]
    assert all(value is False for value in impact["authority"].values())

    code = main(
        ["graph", "impact", "--root", str(tmp_path), "--changed", "input.txt", "--json"]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert (
        payload["impact_sha256"]
        == graph_ops_impact(tmp_path, ["input.txt"])["impact_sha256"]
    )


def test_graph_ops_reports_compact_error_for_malformed_json(tmp_path: Path):
    proof_dir = tmp_path / ".factory" / "proofs"
    proof_dir.mkdir(parents=True)
    (proof_dir / "broken.json").write_text("{", encoding="utf-8")

    snapshot = graph_ops_snapshot(tmp_path)

    assert snapshot["complete"] is False
    assert snapshot["source_errors"] == [
        {"source": ".factory/proofs/broken.json", "code": "SOURCE_UNREADABLE"}
    ]


def test_graph_ops_projects_external_runtime_as_observed_read_only_evidence(
    tmp_path: Path,
):
    artifact = tmp_path / "runtime.txt"
    artifact.write_text("observed failure\n", encoding="utf-8")
    import hashlib

    bundle = tmp_path / "testsprite.json"
    bundle.write_text(
        json.dumps(
            {
                "schema": "factory.external-runtime-bundle.v1",
                "provider": "testsprite",
                "project_id": "approval-tracker",
                "test_id": "checkout-approval",
                "run_id": "run-graph",
                "snapshot_id": "snapshot-graph",
                "code_version": "commit-graph",
                "environment": {"fingerprint": "ci-node-22", "label": "ci"},
                "verdict": "failed",
                "failure_kind": "assertion",
                "first_failed_step": {"index": 1, "label": "submit"},
                "hypothesis": "persist failed",
                "recommended_fix": "inspect transaction",
                "artifacts": [
                    {
                        "path": "runtime.txt",
                        "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                        "kind": "runtime-log",
                    }
                ],
                "observed_at": "2026-08-24T12:00:00Z",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    import_external_runtime_bundle(tmp_path, bundle, "testsprite")

    snapshot = graph_ops_snapshot(tmp_path)

    node = next(
        item for item in snapshot["nodes"] if item["kind"] == "external_runtime"
    )
    assert node["status"] == "observed_external"
    assert node["facts"]["hypothesis"] == "persist failed"
    assert node["facts"]["authority"]["publication"] is False
    assert node["facts"]["execution"] is False
    assert snapshot["facts"]["external_runtime_count"] == 1
    assert snapshot["facts"]["external_runtime_failed_count"] == 1
    assert "GRAPH_OPS_EXTERNAL_RUNTIME_READ_ONLY" in snapshot["markers"]
    assert "GRAPH_OPS_EXTERNAL_RUNTIME_TRIAGE_READ_ONLY" in snapshot["markers"]
    assert snapshot["recommendation"]["action"] == "review_external_runtime_failure"
    assert snapshot["authority"]["execution"] is False

    artifact.write_text("tampered\n", encoding="utf-8")
    stale = graph_ops_snapshot(tmp_path)
    assert stale["recommendation"]["action"] == "refresh_external_runtime_evidence"
    assert "GRAPH_OPS_EXTERNAL_RUNTIME_TRIAGE_READ_ONLY" not in stale["markers"]


def test_graph_ops_projects_latest_forge_intent_trace_without_authority(tmp_path: Path):
    receipt_path = tmp_path / ".forge" / "intent-navigation" / "receipts.jsonl"
    receipt_path.parent.mkdir(parents=True)
    receipt_path.write_text(
        json.dumps({"phase": "review", "ts": "2026-08-24T12:00:00Z"})
        + "\n"
        + json.dumps(
            {
                "phase": "ship",
                "ts": "2026-08-24T12:01:00Z",
                "shipped": True,
                "intent_traceable": True,
                "intent_hash": "a" * 64,
                "obligations": "1/1",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    snapshot = graph_ops_snapshot(tmp_path)

    node = next(item for item in snapshot["nodes"] if item["kind"] == "intent_trace")
    assert node["status"] == "traceable"
    assert node["facts"]["intent_hash"] == "a" * 64
    assert node["facts"]["obligations"] == "1/1"
    assert node["facts"]["authority"]["execution"] is False
    assert snapshot["facts"]["intent_trace_count"] == 1
    assert snapshot["facts"]["intent_trace_traceable_count"] == 1
    assert "GRAPH_OPS_INTENT_TRACE_READ_ONLY" in snapshot["markers"]
    assert "GRAPH_OPS_INTENT_TRACE_FAIL_CLOSED" not in snapshot["markers"]


def test_graph_ops_fails_closed_for_untraceable_or_malformed_intent_receipts(
    tmp_path: Path,
):
    missing = tmp_path / ".forge" / "missing-intent" / "receipts.jsonl"
    missing.parent.mkdir(parents=True)
    missing.write_text(
        json.dumps({"phase": "ship", "shipped": True, "obligations": "1/1"}) + "\n",
        encoding="utf-8",
    )
    malformed = tmp_path / ".forge" / "malformed-intent" / "receipts.jsonl"
    malformed.parent.mkdir(parents=True)
    malformed.write_text(
        "not-json\n"
        + json.dumps(
            {
                "phase": "ship",
                "shipped": True,
                "intent_traceable": True,
                "intent_hash": "b" * 64,
                "obligations": "1/1",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    snapshot = graph_ops_snapshot(tmp_path)

    traces = [item for item in snapshot["nodes"] if item["kind"] == "intent_trace"]
    assert {item["status"] for item in traces} == {"untraceable"}
    assert snapshot["facts"]["intent_trace_traceable_count"] == 0
    assert snapshot["facts"]["intent_trace_untraceable_count"] == 2
    assert snapshot["facts"]["intent_trace_invalid_count"] == 1
    assert "GRAPH_OPS_INTENT_TRACE_FAIL_CLOSED" in snapshot["markers"]


def test_graph_ops_prefers_explicit_factoryline_adapter_over_legacy_forge_receipt(
    tmp_path: Path,
):
    feature = "adapter-feature"
    legacy = tmp_path / ".forge" / feature / "receipts.jsonl"
    legacy.parent.mkdir(parents=True)
    legacy_line = json.dumps(
        {"phase": "ship", "ts": "2026-08-24T12:01:00Z", "shipped": True}
    )
    legacy.write_text(
        json.dumps({"phase": "verify", "verified": True}) + "\n" + legacy_line + "\n",
        encoding="utf-8",
    )
    adapter_dir = tmp_path / "receipts"
    adapter_dir.mkdir(parents=True)
    adapter = {
        "module": "forgeline",
        "stage": "ship",
        "feature": feature,
        "ok": True,
        "ts": "2026-08-24T12:02:00Z",
        "outputs": {
            "intent_trace": {
                "schema": "factoryline.intent-trace.v1",
                "source": "forgeline-cli",
                "shipped": True,
                "intent_traceable": True,
                "intent_hash": "c" * 64,
                "obligations": "1/1",
                "forge_receipt_sha256": hashlib.sha256(
                    legacy_line.encode("utf-8")
                ).hexdigest(),
                "ts": "2026-08-24T12:01:00Z",
                "authority": {
                    key: False
                    for key in (
                        "execution",
                        "approval",
                        "publication",
                        "deployment",
                        "signing",
                        "messaging",
                        "credential",
                        "connector",
                    )
                },
                "execution": False,
            }
        },
    }
    (adapter_dir / f"forgeline-{feature}-ship-adapter.json").write_text(
        json.dumps(adapter), encoding="utf-8"
    )

    snapshot = graph_ops_snapshot(tmp_path)

    traces = [item for item in snapshot["nodes"] if item["kind"] == "intent_trace"]
    assert len(traces) == 1
    assert traces[0]["status"] == "traceable"
    assert traces[0]["facts"]["source_type"] == "factoryline_adapter"
    assert traces[0]["facts"]["preferred"] is True
    assert traces[0]["facts"]["provenance_status"] == "bound"
    assert traces[0]["facts"]["provenance_match"] is True
    assert (
        traces[0]["facts"]["forge_receipt_source"]
        == ".forge/adapter-feature/receipts.jsonl"
    )
    assert traces[0]["facts"]["forge_receipt_line"] == 2
    assert snapshot["facts"]["intent_trace_traceable_count"] == 1
    assert snapshot["facts"]["intent_trace_untraceable_count"] == 0
    assert snapshot["facts"]["intent_trace_binding_count"] == 1
    source = next(item for item in snapshot["nodes"] if item["kind"] == "intent_source")
    assert source["facts"]["source_path"] == ".forge/adapter-feature/receipts.jsonl"
    assert source["facts"]["line"] == 2
    assert (
        source["facts"]["sha256"] == traces[0]["facts"]["observed_forge_receipt_sha256"]
    )
    assert source["facts"]["authority"]["execution"] is False
    assert snapshot["facts"]["intent_trace_lineage_node_count"] == 1
    assert snapshot["facts"]["intent_trace_lineage_edge_count"] == 1
    assert {
        edge["relation"]
        for edge in snapshot["edges"]
        if edge["source"] == traces[0]["id"]
    } == {"bound_to_forge_line"}
    assert "GRAPH_OPS_INTENT_ADAPTER_BOUND" in snapshot["markers"]
    assert "GRAPH_OPS_INTENT_ADAPTER_LINEAGE" in snapshot["markers"]
    assert "GRAPH_OPS_INTENT_LINEAGE_EDGE" in snapshot["markers"]


def test_graph_ops_rejects_malformed_factoryline_adapter_without_legacy_fallback(
    tmp_path: Path,
):
    feature = "malformed-adapter"
    legacy = tmp_path / ".forge" / feature / "receipts.jsonl"
    legacy.parent.mkdir(parents=True)
    legacy.write_text(
        json.dumps(
            {
                "phase": "ship",
                "ts": "2026-08-24T12:01:00Z",
                "shipped": True,
                "intent_traceable": True,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    adapter_dir = tmp_path / "receipts"
    adapter_dir.mkdir(parents=True)
    (adapter_dir / f"forgeline-{feature}-ship-adapter.json").write_text(
        json.dumps(
            {
                "module": "forgeline",
                "stage": "ship",
                "feature": feature,
                "ok": True,
                "outputs": {
                    "intent_trace": {
                        "schema": "factoryline.intent-trace.v1",
                        "shipped": True,
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    snapshot = graph_ops_snapshot(tmp_path)

    traces = [item for item in snapshot["nodes"] if item["kind"] == "intent_trace"]
    assert len(traces) == 1
    assert traces[0]["status"] == "untraceable"
    assert snapshot["facts"]["intent_trace_traceable_count"] == 0
    assert snapshot["facts"]["intent_trace_invalid_count"] == 1
    assert snapshot["facts"]["intent_trace_unbound_count"] == 1
    assert not any(item["kind"] == "intent_source" for item in snapshot["nodes"])
    assert snapshot["facts"]["intent_trace_lineage_edge_count"] == 0
    assert "GRAPH_OPS_INTENT_TRACE_FAIL_CLOSED" in snapshot["markers"]
    assert "GRAPH_OPS_INTENT_ADAPTER_UNBOUND" in snapshot["markers"]


def test_graph_ops_marks_adapter_hash_mismatch_without_trusting_traceability(
    tmp_path: Path,
):
    feature = "mismatched-adapter"
    legacy = tmp_path / ".forge" / feature / "receipts.jsonl"
    legacy.parent.mkdir(parents=True)
    legacy_line = json.dumps(
        {
            "phase": "ship",
            "ts": "2026-08-24T12:01:00Z",
            "shipped": True,
            "intent_hash": "e" * 64,
            "obligations": "1/1",
        }
    )
    legacy.write_text(legacy_line + "\n", encoding="utf-8")
    adapter_dir = tmp_path / "receipts"
    adapter_dir.mkdir(parents=True)
    (adapter_dir / f"forgeline-{feature}-ship-adapter.json").write_text(
        json.dumps(
            {
                "module": "forgeline",
                "stage": "ship",
                "feature": feature,
                "ok": True,
                "outputs": {
                    "intent_trace": {
                        "schema": "factoryline.intent-trace.v1",
                        "source": "forgeline-cli",
                        "shipped": True,
                        "intent_traceable": True,
                        "intent_hash": "e" * 64,
                        "obligations": "1/1",
                        "forge_receipt_sha256": "f" * 64,
                        "authority": {
                            key: False
                            for key in (
                                "execution",
                                "approval",
                                "publication",
                                "deployment",
                                "signing",
                                "messaging",
                                "credential",
                                "connector",
                            )
                        },
                        "execution": False,
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    snapshot = graph_ops_snapshot(tmp_path)

    trace = next(item for item in snapshot["nodes"] if item["kind"] == "intent_trace")
    assert trace["status"] == "untraceable"
    assert trace["facts"]["provenance_status"] == "mismatch"
    assert trace["facts"]["provenance_match"] is False
    assert snapshot["facts"]["intent_trace_binding_mismatch_count"] == 1
    assert snapshot["recommendation"]["action"] == "repair_intent_trace_binding"
    assert "GRAPH_OPS_INTENT_ADAPTER_MISMATCH" in snapshot["markers"]
    assert not any(item["kind"] == "intent_source" for item in snapshot["nodes"])
    assert snapshot["facts"]["intent_trace_lineage_edge_count"] == 0


def test_graph_ops_marks_adapter_claim_mismatch_without_trusting_traceability(
    tmp_path: Path,
):
    feature = "claim-mismatch-adapter"
    legacy = tmp_path / ".forge" / feature / "receipts.jsonl"
    legacy.parent.mkdir(parents=True)
    legacy_line = json.dumps(
        {
            "phase": "ship",
            "ts": "2026-08-24T12:01:00Z",
            "shipped": True,
            "intent_hash": "e" * 64,
            "obligations": "1/1",
        }
    )
    legacy.write_text(legacy_line + "\n", encoding="utf-8")
    adapter_dir = tmp_path / "receipts"
    adapter_dir.mkdir(parents=True)
    (adapter_dir / f"forgeline-{feature}-ship-adapter.json").write_text(
        json.dumps(
            {
                "module": "forgeline",
                "stage": "ship",
                "feature": feature,
                "ok": True,
                "outputs": {
                    "intent_trace": {
                        "schema": "factoryline.intent-trace.v1",
                        "source": "forgeline-cli",
                        "shipped": True,
                        "intent_traceable": True,
                        "intent_hash": "d" * 64,
                        "obligations": "1/1",
                        "forge_receipt_sha256": hashlib.sha256(
                            legacy_line.encode("utf-8")
                        ).hexdigest(),
                        "authority": {
                            key: False
                            for key in (
                                "execution",
                                "approval",
                                "publication",
                                "deployment",
                                "signing",
                                "messaging",
                                "credential",
                                "connector",
                            )
                        },
                        "execution": False,
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    snapshot = graph_ops_snapshot(tmp_path)

    trace = next(item for item in snapshot["nodes"] if item["kind"] == "intent_trace")
    assert trace["status"] == "untraceable"
    assert trace["facts"]["provenance_status"] == "mismatch"
    assert (
        trace["facts"]["observed_forge_receipt_sha256"]
        == trace["facts"]["forge_receipt_sha256"]
    )
    assert snapshot["facts"]["intent_trace_binding_mismatch_count"] == 1
    assert snapshot["recommendation"]["action"] == "repair_intent_trace_binding"


def test_graph_ops_withholds_lineage_for_missing_forge_source(tmp_path: Path):
    feature = "missing-lineage-adapter"
    adapter_dir = tmp_path / "receipts"
    adapter_dir.mkdir(parents=True)
    (adapter_dir / f"forgeline-{feature}-ship-adapter.json").write_text(
        json.dumps(
            {
                "module": "forgeline",
                "stage": "ship",
                "feature": feature,
                "ok": True,
                "outputs": {
                    "intent_trace": {
                        "schema": "factoryline.intent-trace.v1",
                        "source": "forgeline-cli",
                        "shipped": True,
                        "intent_traceable": True,
                        "intent_hash": "e" * 64,
                        "obligations": "1/1",
                        "forge_receipt_sha256": "f" * 64,
                        "authority": {
                            key: False
                            for key in (
                                "execution",
                                "approval",
                                "publication",
                                "deployment",
                                "signing",
                                "messaging",
                                "credential",
                                "connector",
                            )
                        },
                        "execution": False,
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    snapshot = graph_ops_snapshot(tmp_path)

    trace = next(item for item in snapshot["nodes"] if item["kind"] == "intent_trace")
    assert trace["status"] == "untraceable"
    assert trace["facts"]["provenance_status"] == "missing"
    assert trace["facts"]["forge_receipt_source"] is None
    assert trace["facts"]["forge_receipt_line"] is None
    assert "GRAPH_OPS_INTENT_ADAPTER_UNBOUND" in snapshot["markers"]
    assert not any(item["kind"] == "intent_source" for item in snapshot["nodes"])
    assert snapshot["facts"]["intent_trace_lineage_edge_count"] == 0


def test_graph_ops_exposes_declared_gate_state_without_running_commands(tmp_path: Path):
    plan_dir = tmp_path / ".factory" / "proof-plans"
    plan_dir.mkdir(parents=True)
    (plan_dir / "blocked.json").write_text(
        json.dumps(
            {
                "schema": "factory.proof-plan.v1",
                "items": [
                    {
                        "gate": "integration",
                        "proof_key": "a" * 64,
                        "disposition": "BLOCK",
                        "reason": "not read-only",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    snapshot = graph_ops_snapshot(tmp_path)

    gate = next(node for node in snapshot["nodes"] if node["kind"] == "gate")
    assert gate["status"] == "BLOCK"
    assert snapshot["recommendation"]["action"] == "resolve_blocked_gate"
    assert "GRAPH_OPS_DECLARED_GATE_STATE" in snapshot["markers"]


def test_graph_ops_returns_partial_graph_for_oversized_artifact(tmp_path: Path):
    proof_dir = tmp_path / ".factory" / "proofs"
    proof_dir.mkdir(parents=True)
    (proof_dir / "too-large.json").write_bytes(b"x" * 1_048_577)

    snapshot = graph_ops_snapshot(tmp_path)

    assert snapshot["complete"] is False
    assert "GRAPH_OPS_PARTIAL_RESULT" in snapshot["markers"]
    assert snapshot["source_errors"][0]["code"] == "SOURCE_TOO_LARGE"


def test_graph_ops_cli_is_read_only_and_machine_readable(tmp_path: Path, capsys):
    before = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }

    code = main(["graph", "ops", "--root", str(tmp_path), "--json"])

    payload = json.loads(capsys.readouterr().out)
    after = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }
    assert code == 0
    assert payload["cli_marker"] == "GRAPH_OPS_CLI_READ_ONLY"
    assert payload["recommendation"]["action"] == "initialize_graph"
    assert before == after


def test_graph_ops_projects_release_workflow_before_a_named_feature_decision(
    tmp_path: Path, monkeypatch
):
    def blocked(_root: Path):
        return {
            "schema": "factory.release_integrity.v1",
            "marker": "RELEASE_INTEGRITY_FAILURE",
            "applicable": True,
            "ok": False,
            "checks": [{"id": "RELEASE_FAN_IN_EXACT", "passed": False}],
        }

    monkeypatch.setattr(
        "factoryline.mission_control_status._release_workflow_integrity", blocked
    )
    snapshot = graph_ops_snapshot(tmp_path)
    node = next(
        item for item in snapshot["nodes"] if item["kind"] == "release_decision"
    )

    assert node["status"] == "blocked"
    assert node["facts"]["state"] == "LOCAL_WORKFLOW_BLOCKED"
    assert node["facts"]["failed_check_ids"] == ["RELEASE_FAN_IN_EXACT"]
    assert node["facts"]["provider_state"] == "unobserved"
    assert node["facts"]["provider_contacted"] is False
    assert node["facts"]["next_action"] == "repair_release_workflow"
    assert all(value is False for value in node["facts"]["authority"].values())
    assert "GRAPH_OPS_RELEASE_DECISION_VISIBLE" in snapshot["markers"]
    assert "GRAPH_OPS_RELEASE_DECISION_WORKFLOW_BLOCKED" in snapshot["markers"]

    monkeypatch.setattr(
        "factoryline.mission_control_status._release_workflow_integrity",
        lambda _root: {
            "schema": "factory.release_integrity.v1",
            "marker": "RELEASE_INTEGRITY_READ_ONLY",
            "applicable": True,
            "ok": True,
            "checks": [],
            "failed_check_ids": [],
            "external_requirements": [
                "VSCE_PAT remains an unobserved protected-environment requirement."
            ],
        },
    )
    healthy = graph_ops_snapshot(tmp_path)
    healthy_node = next(
        item for item in healthy["nodes"] if item["kind"] == "release_decision"
    )
    assert healthy_node["facts"]["state"] == "FEATURE_DECISION_REQUIRED"
    assert healthy_node["facts"]["feature_required"] is True
    assert (
        healthy_node["facts"]["next_action"]
        == "factory release decision <feature> --root . --json"
    )
    assert healthy_node["facts"]["external_requirements"] == [
        "VSCE_PAT remains an unobserved protected-environment requirement."
    ]
    assert healthy_node["facts"]["provider_state"] == "unobserved"
    assert all(value is False for value in healthy_node["facts"]["authority"].values())
    assert healthy["release_decision"] == healthy_node["facts"]

    monkeypatch.setattr(
        "factoryline.mission_control_status._release_workflow_integrity",
        lambda _root: {
            "schema": "factory.release_integrity.v1",
            "marker": "RELEASE_INTEGRITY_NOT_APPLICABLE",
            "applicable": False,
            "ok": True,
            "checks": [],
            "failed_check_ids": [],
        },
    )
    absent = graph_ops_snapshot(tmp_path)
    absent_node = next(
        item for item in absent["nodes"] if item["kind"] == "release_decision"
    )
    assert absent_node["facts"]["state"] == "RELEASE_WORKFLOW_NOT_APPLICABLE"
    assert absent_node["facts"]["provider_state"] == "unobserved"
    assert "source" not in absent_node


def test_graph_ops_visual_template_is_accessible_and_uses_text_nodes_only():
    page = graph_ops_html("session-token")

    assert "GRAPH_OPS_VISUAL_ACCESSIBLE" in page
    assert "GRAPH_OPS_TEXT_NODE_RENDERING" in page
    assert "Proof observatory" in page
    assert "Evidence health" in page
    assert "health-donut" in page
    assert "renderObservatory" in page
    assert 'const endpoint="/api/graph-ops"' in page
    assert '"X-Factory-Studio-Token":sessionToken' in page
    assert 'id="graph-refresh"' in page
    assert 'id="graph-stop"' in page
    assert "GRAPH_REFRESH_MS=5000" in page
    assert "if(graphAutoRefresh&&!document.hidden)load();" in page
    assert "Memory Spine · proof-aware briefing" in page
    assert "Turn the diff into the next safe proof." in page
    assert 'id="memory-refresh"' in page
    assert 'id="agentic-control-summary"' in page
    assert "GRAPH_OPS_AGENTIC_CONTROL_READ_ONLY" in page
    assert "renderAgenticControl(payload)" in page
    assert 'id="agentic-control-task-cards"' in page
    assert 'id="team-refresh"' in page
    assert 'id="memory-auto-refresh"' in page
    assert 'id="memory-actions"' in page
    assert 'id="team-seats"' in page
    assert 'fetch("/api/developer-memory"' in page
    assert "renderDeveloperMemory(payload)" in page
    assert 'id="webmcp-status"' in page
    assert "FACTORY_WEBMCP_GRAPH_SUMMARY" in page
    assert "FACTORY_WEBMCP_REVENUE_STATUS" in page
    assert "FACTORY_WEBMCP_APPFORGE_STATUS" in page
    assert "FACTORY_WEBMCP_APPFORGE_MOBILE_EVIDENCE_STATUS" in page
    assert "factory.appforge_mobile_evidence_status" in page
    assert "FACTORY_WEBMCP_ORACLE_FIREWALL_STATUS" in page
    assert '"release_decision"' in page
    assert "FACTORY_WEBMCP_APPFORGE_ORACLE_STATUS" in page
    assert 'id="enterprise-runner-state"' in page
    assert "GRAPH_OPS_ENTERPRISE_RUNNER_ADMISSION_READ_ONLY" in page
    assert "FACTORY_WEBMCP_SAAS_PROOF_STATUS" in page
    assert "GRAPH_OPS_SAAS_PROOF_READ_ONLY" in page
    assert "annotations:{readOnlyHint:true,untrustedContentHint:true}" in page
    assert 'typeof context.registerTool!=="function"' in page
    assert (
        "await registerFactoryWebMcp();await registerMobileEvidenceWebMcp();})();load();loadDeveloperMemory();"
        in page
    )
    assert "Engineering Judgment · human-promoted contracts" in page
    assert 'id="judgment-panel"' in page
    assert 'id="judgment-cards"' in page
    assert 'id="copy-judgment"' in page
    assert 'id="validate-judgment"' in page
    assert 'id="promote-judgment"' in page
    assert "Promote or waive decision" in page
    assert 'disabled aria-describedby="judgment-lock"' in page
    assert (
        "factory judgment safety-case --root . --changed <path> --change-profile .factory/judgment/change-profile.json --json"
        in page
    )
    assert "renderJudgment(nodes)" in page
    assert (
        "cannot infer intent, promote or waive a decision, execute a repair, approve code, merge, publish, deploy, sign, message, or access credentials"
        in page
    )
    assert 'id="external-evidence-panel"' in page
    assert 'id="external-evidence-cards"' in page
    assert 'id="external-evidence-badge"' in page
    assert 'id="external-evidence-triage"' in page
    assert "GRAPH_OPS_EXTERNAL_RUNTIME_TRIAGE_UI" in page
    assert "REQ_EXT_TRIAGE_UI_COPY" in page
    assert "No automatic repair is available." in page
    assert "renderExternalEvidence(nodes,facts)" in page
    assert "Observed-only boundary." in page
    assert "GRAPH_OPS_EXTERNAL_RUNTIME_TEXT_NODE" in page
    assert "REQ_EXT_NAV_JUMP" in page
    assert "REQ_EXT_NAV_READ_ONLY" in page
    assert "REQ_EXT_NAV_MISSING" in page
    assert 'className="external-evidence-jump"' in page
    assert "Inspect node details" in page
    assert "scrollIntoView" in page
    assert "button.dataset.nodeId=node.id" in page
    assert 'id="intent-trace-panel"' in page
    assert 'id="intent-trace-cards"' in page
    assert "REQ_INTENT_TRACE_UI" in page
    assert "GRAPH_OPS_INTENT_TRACE_READ_ONLY" in page
    assert "GRAPH_OPS_INTENT_TRACE_FAIL_CLOSED" in page
    assert (
        "No local Forge ship receipt is present. Intent traceability is unverified."
        in page
    )
    assert "renderIntentTrace(nodes,facts)" in page
    assert "GRAPH_OPS_INTENT_LINEAGE_NAV_READ_ONLY" in page
    assert "No traversable Forge lineage" in page
    assert "Inspect source" in page
    assert "focusExternalNode(sourceNode)" in page
    assert "innerHTML" not in page
    assert "Observed project contributors" in page
    assert "not a verified identity-provider or billing-seat roster" in page
    assert "setInterval(()=>{if(memoryAutoRefresh)loadDeveloperMemory();},5000)" in page
    assert "textContent" in page
    assert "innerHTML" not in page
    assert "@media (max-width:768px)" in page
    assert "Read-only inspection." in page
    assert "Verified semantic time travel" in page
    assert 'id="forensics-panel"' in page
    assert 'id="prepare-recovery"' in page
    assert 'id="validate-recovery"' in page
    assert 'id="execute-recovery"' in page
    assert "Execute approved recovery" in page
    assert 'disabled aria-describedby="execution-lock"' in page
    assert "recovery.execute===false" in page
    assert "ProofSearch · Counterfactual Arena" in page
    assert 'id="candidate-arena"' in page
    assert 'id="copy-proofsearch"' in page
    assert 'id="export-proofsearch"' in page
    assert 'id="validate-proofsearch"' in page
    assert 'id="apply-proofsearch"' in page
    assert "Apply verified repair" in page
    assert "facts.apply===false" in page
    assert "Not measured" in page
    assert "Evidence Frontier · proof-guided loop" in page
    assert 'id="frontier-cards"' in page
    assert 'id="copy-frontier"' in page
    assert 'id="export-frontier"' in page
    assert 'id="validate-frontier"' in page
    assert 'id="run-frontier"' in page
    assert "Run next experiment" in page
    assert "execution_allowed===false" in page
    assert '"reality_check"' in page
    assert 'id="authorization-title"' in page
    assert 'id="authorize-selected"' in page
    assert 'id="run-authorized-reality"' in page
    assert '"/api/graph-ops-authorize"' in page
    assert '"/api/graph-ops-run"' in page
    assert "AUTHORIZE ${id}" in page
    assert "Portfolio Flight Plan" in page
    assert "Safe parallel waves" in page
    assert 'id="portfolio-run-wave"' in page
    assert 'id="portfolio-authorize-harness"' in page
    assert "GRAPH_OPS_PORTFOLIO_ADMISSION_READ_ONLY" in page
    assert "renderPortfolio(payload)" in page
    assert "Graph Ops cannot execute a wave" in page
    assert 'id="oracle-firewall-panel"' in page
    assert "Oracle Firewall · Shadow Oracle Loop" in page
    assert "Proof of the Oracle chain" in page
    assert (
        "Proof chain: source → obligation → forbidden behavior → gate → test → evidence → decision."
        in page
    )
    assert "E_ORACLE_WEAKENING" in page
    assert 'id="copy-oracle-init"' in page
    assert 'id="validate-oracle-boundary"' in page
    assert 'id="authorize-oracle-change"' in page
    assert "renderOracleFirewall(payload)" in page
    assert "factory.oracle_firewall_status" in page
    assert 'id="semantic-authority-panel"' in page
    assert "A message is not permission." in page
    assert "SEMANTIC_HANDOFF_PROOF_VISIBLE" in page
    assert "renderSemanticAuthority(payload)" in page
    assert "factory.semantic_authority_status" in page
    assert 'id="enterprise-enforcement-panel"' in page
    assert "An admitted receipt is not an executed action." in page
    assert "ENTERPRISE_PEP_REFERENCE_VISIBLE" in page
    assert "renderEnterpriseEnforcement(payload)" in page
    assert "enterprise_pep_reference" in page
    assert 'id="atomic-proof-panel"' in page
    assert 'id="copy-atomic-verify"' in page
    assert "factory atomic verify" in page
    assert "Atomic mechanics · independent proof bridge" in page
    assert "renderAtomicProofAdapter(payload)" in page
    assert "ATOMIC_MCP_READ_ONLY" in page
    assert "factory.appforge_oracle_status" in page
    assert "factory.appforge_device_reality_status" in page
    assert "factory.appforge_release_rehearsal_status" in page
    assert "factory.appforge_native_surface_status" in page
    assert "factory.appforge_surface_matrix_status" in page
    assert "factory.appforge_storefront_story_status" in page


def test_graph_ops_projects_sealed_admission_without_changing_its_base_graph(
    tmp_path: Path,
):
    from test_analysis_evidence import _passport, _request

    before = graph_ops_snapshot(tmp_path)
    packet = prepare_admission(tmp_path, _passport(tmp_path), _request(tmp_path))
    after = graph_ops_snapshot(tmp_path)

    assert after["base_graph_sha256"] == before["base_graph_sha256"]
    assert after["graph_sha256"] != before["graph_sha256"]
    assert "GRAPH_OPS_PORTFOLIO_ADMISSION_READ_ONLY" in after["markers"]
    assert after["portfolio"]["authority"]["execution"] is False
    assert after["admissions"] == {"count": 1, "sealed_count": 1, "invalid_count": 0}
    node = next(item for item in after["nodes"] if item["kind"] == "admission")
    assert node["facts"]["packet_sha256"] == packet["packet_sha256"]


def test_graph_ops_exposes_verified_proofsearch_winner_and_candidate_controls(
    tmp_path: Path,
):
    from test_e2e_proof import (
        _candidate_continuous_proof as _candidate,
        _plan_continuous_proof as _plan,
        _request,
    )
    from factoryline.proofsearch import evaluate_proofsearch

    plan = _plan(tmp_path)
    request = _request(
        tmp_path,
        plan,
        [
            _candidate(tmp_path, "winner", risk=2, lines=8),
            _candidate(tmp_path, "larger", risk=9, lines=40),
        ],
    )
    evaluation = tmp_path / ".factory" / "proofsearch" / "demo.evaluation.json"
    evaluate_proofsearch(tmp_path, request, evaluation)

    snapshot = graph_ops_snapshot(tmp_path)

    assert snapshot["facts"]["proofsearch_evaluation_count"] == 1
    assert snapshot["facts"]["proofsearch_candidate_count"] == 2
    assert snapshot["facts"]["proofsearch_winner_count"] == 1
    assert snapshot["recommendation"]["action"] == "review_verified_repair"
    assert "GRAPH_OPS_PROOFSEARCH_ARENA" in snapshot["markers"]
    assert "GRAPH_OPS_VERIFIED_REPAIR_LOCKED" in snapshot["markers"]
    winner = next(
        node
        for node in snapshot["nodes"]
        if node["kind"] == "repair_candidate" and node["status"] == "winner"
    )
    assert winner["label"] == "winner"
    decision = next(node for node in snapshot["nodes"] if node["kind"] == "proofsearch")
    assert decision["facts"]["apply"] is False
    assert all(value is False for value in decision["facts"]["authority"].values())


def test_graph_ops_projects_a_verified_evidence_frontier_without_execution(
    tmp_path: Path,
):
    from test_evidence_supply_line import _evaluation, _experiment, _request
    from factoryline.evidence_frontier import plan_evidence_frontier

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
    plan_evidence_frontier(tmp_path, request, frontier)

    snapshot = graph_ops_snapshot(tmp_path)

    assert snapshot["facts"]["evidence_frontier_count"] == 1
    assert snapshot["facts"]["evidence_frontier_ready_count"] == 1
    assert snapshot["recommendation"]["action"] == "review_evidence_frontier"
    assert "GRAPH_OPS_EVIDENCE_FRONTIER_READ_ONLY" in snapshot["markers"]
    decision = next(
        node for node in snapshot["nodes"] if node["kind"] == "evidence_frontier"
    )
    assert decision["facts"]["next_experiment"] == "targeted"
    assert all(value is False for value in decision["facts"]["authority"].values())
    experiment = next(
        node for node in snapshot["nodes"] if node["kind"] == "evidence_experiment"
    )
    assert experiment["status"] == "next"
    assert experiment["facts"]["execution_allowed"] is False


def test_graph_ops_projects_a_supervised_reality_check_without_rerunning_it(
    tmp_path: Path,
):
    from test_adoption_guide import _write
    from factoryline.reality_check import run_reality_check

    receipt = run_reality_check(tmp_path, _write(tmp_path))
    directory = tmp_path / ".factory" / "reality"
    directory.mkdir(parents=True)
    (directory / "approval.reality.json").write_text(
        json.dumps(receipt), encoding="utf-8"
    )

    snapshot = graph_ops_snapshot(tmp_path)

    assert snapshot["facts"]["reality_check_count"] == 1
    assert snapshot["facts"]["reality_check_verified_count"] == 1
    assert "GRAPH_OPS_REALITY_CHECK_SUPERVISED" in snapshot["markers"]
    node = next(node for node in snapshot["nodes"] if node["kind"] == "reality_check")
    assert node["status"] == "verified"
    assert node["facts"]["promise"] == "A manager can approve a request."


def test_graph_ops_projects_survival_cards_without_running_or_signing_them(
    tmp_path: Path,
):
    from test_operations_control_plane import _admission, _proposal
    from factoryline.gauntlet import run_gauntlet

    proposal = _proposal(tmp_path)
    run_gauntlet(tmp_path, proposal, _admission(tmp_path, proposal))
    before = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }

    snapshot = graph_ops_snapshot(tmp_path)
    after = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }

    assert before == after
    assert snapshot["facts"]["gauntlet_card_count"] == 1
    assert snapshot["facts"]["gauntlet_survived_count"] == 1
    assert "GRAPH_OPS_GAUNTLET_SURVIVAL_CARDS_READ_ONLY" in snapshot["markers"]
    card = next(node for node in snapshot["nodes"] if node["kind"] == "gauntlet")
    assert card["status"] == "survived"
    assert card["facts"]["continuity"] == {
        "bound": False,
        "record_count": 0,
        "binding_sha256": None,
    }
    assert all(
        value is False
        for key, value in card["facts"]["authority"].items()
        if key not in {"execution", "test_execution"}
    )


def test_graph_ops_projects_counterexamples_guardrails_and_temporal_resilience_read_only(
    tmp_path: Path,
):
    from test_audit_rule_search import _source as counterexample_source
    from test_audit_rule_search import (
        _manifest as guardrail_manifest,
        _principal as guardrail_principal,
        _store as guardrail_store,
    )
    from test_operations_control_plane import _steps as resilience_steps, _write_lineage
    from factoryline.counterexample import (
        compile_counterexample_plan,
        write_counterexample_plan,
    )
    from factoryline.guardrails import evaluate_guardrails
    from factoryline.graph_forensics import (
        compile_temporal_resilience_plan,
        write_temporal_resilience_plan,
    )

    source = tmp_path / "specs" / "checkout.counterexamples.json"
    source.parent.mkdir()
    source.write_text(json.dumps(counterexample_source()), encoding="utf-8")
    counterexample_out = tmp_path / ".factory" / "counterexamples" / "checkout.json"
    write_counterexample_plan(
        compile_counterexample_plan(tmp_path, source), counterexample_out
    )

    db = tmp_path / "continuity.sqlite3"
    guardrail_store(db)
    manifest = guardrail_manifest(tmp_path / "guardrails.json")
    evaluation = evaluate_guardrails(
        manifest,
        db,
        guardrail_principal("reader", ("reader",)),
        changed_paths=["src/checkout/submit.py"],
    )
    guardrail_out = tmp_path / ".factory" / "guardrails" / "checkout.json"
    guardrail_out.parent.mkdir(parents=True)
    guardrail_out.write_text(json.dumps(evaluation), encoding="utf-8")

    lineage = _write_lineage(
        tmp_path / ".factory" / "graph-runs" / "checkout.lineage.json",
        resilience_steps(),
    )
    resilience_out = tmp_path / ".factory" / "resilience" / "checkout.json"
    write_temporal_resilience_plan(
        compile_temporal_resilience_plan(tmp_path, lineage), resilience_out
    )
    before = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }

    snapshot = graph_ops_snapshot(tmp_path)
    after = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }

    assert before == after
    assert {"counterexample_plan", "guardrail_evaluation", "temporal_resilience"} <= {
        node["kind"] for node in snapshot["nodes"]
    }
    assert snapshot["facts"]["counterexample_verified_count"] == 1
    assert snapshot["facts"]["guardrail_active_count"] == 1
    assert snapshot["facts"]["guardrail_withheld_count"] == 1
    assert snapshot["facts"]["temporal_resilience_verified_count"] == 1
    assert {
        "GRAPH_OPS_COUNTEREXAMPLE_PROOFS_READ_ONLY",
        "GRAPH_OPS_GUARDRAIL_EVALUATIONS_REDACTED",
        "GRAPH_OPS_TEMPORAL_RESILIENCE_READ_ONLY",
    } <= set(snapshot["markers"])


def test_graph_ops_starts_with_plain_language_progressive_disclosure():
    html = (Path(__file__).parents[1] / "factoryline" / "graph_ops.html").read_text(
        encoding="utf-8"
    )

    start = html.index("GRAPH_OPS_START_HERE")
    specialized = html.index("GRAPH_OPS_SPECIALIZED_MODULES")
    assert start < specialized
    assert "What do you need to prove today?" in html
    assert "factory first-proof --root ." in html
    assert "Did the agent build what we asked for?" in html
    assert "Can we govern agent work without trusting its story?" in html
    assert "This guide runs nothing." in html
    assert "AppForge applies only when mobile delivery is explicitly in scope." in html


def test_graph_ops_junit_reader_reports_every_case_and_rejects_missing_cases(
    tmp_path: Path,
) -> None:
    report = tmp_path / ".factory" / "test-reports" / "pytest.xml"
    report.parent.mkdir(parents=True)
    report.write_text(
        '<testsuites><testsuite name="suite" tests="4" failures="1" errors="1" skipped="1">'
        '<testcase classname="suite" name="pass"/>'
        '<testcase classname="suite" name="fail"><failure message="bad assertion"/></testcase>'
        '<testcase classname="suite" name="error"><error message="setup broke"/></testcase>'
        '<testcase classname="suite" name="skip"><skipped message="unsupported"/></testcase>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    observed = read_junit_report(tmp_path)
    assert observed["state"] == "OBSERVED"
    assert observed["total_count"] == len(observed["cases"]) == 4
    assert observed["counts"] == {"passed": 1, "failed": 1, "error": 1, "skipped": 1}
    assert [case["status"] for case in observed["cases"]] == [
        "passed",
        "failed",
        "error",
        "skipped",
    ]
    assert observed["candidate_binding"] == "UNBOUND"

    report.write_text(
        report.read_text(encoding="utf-8").replace('tests="4"', 'tests="5"'),
        encoding="utf-8",
    )
    incomplete = read_junit_report(tmp_path)
    assert incomplete["state"] == "INCOMPLETE"
    assert incomplete["cases"] == []
    assert "Declared JUnit counts" in incomplete["reason"]

    report.write_text(
        '<testsuite tests="1"><testcase name="unknown" status="mystery"/></testsuite>',
        encoding="utf-8",
    )
    unknown = read_junit_report(tmp_path)
    assert unknown["state"] == "INCOMPLETE"
    assert unknown["cases"] == []
    assert "unrecognized status" in unknown["reason"]


def test_graph_ops_runtime_coverage_projection_omits_module_details(
    tmp_path: Path,
) -> None:
    from test_runtime_audit import _fixture, _write_report

    _write_report(tmp_path, _fixture(tmp_path))

    snapshot = graph_ops_snapshot(tmp_path)
    coverage = snapshot["runtime_coverage"]

    assert coverage["schema"] == "factory.runtime-coverage.v1"
    assert coverage["state"] == "OBSERVED"
    assert coverage["statements"]["percent"] == 200 / 3
    assert coverage["branches"]["percent"] == 50.0
    assert coverage["file_count"] == 1
    assert coverage["candidate_binding"] == "UNBOUND"
    assert "files" not in coverage


def test_graph_ops_runtime_coverage_absence_is_not_zero(tmp_path: Path) -> None:
    coverage = graph_ops_snapshot(tmp_path)["runtime_coverage"]

    assert coverage["state"] == "NOT_RUN"
    assert coverage["statements"] is None
    assert coverage["branches"] is None
    assert coverage["file_count"] is None


def test_graph_ops_runtime_coverage_ui_separates_metrics_and_uses_token_api() -> None:
    page = graph_ops_html("session-token")

    assert "Executed Python runtime coverage" in page
    assert "Runtime statement coverage" in page
    assert "Runtime branch coverage" in page
    assert "FORGELINE_STATIC_TEST_INTENT" in page
    assert "Candidate binding" in page
    assert "RUNTIME_COVERAGE_STATEMENT_BRANCH_SEPARATE" in page
    assert "fetch('/api/coverage-report'" in page
    assert "detail_truncated" in page
    assert "does not demonstrate test assertion quality" in page
    assert "innerHTML" not in page


def test_runtime_lane_and_trace_ui_execute_without_promoting_partial_results():
    import subprocess

    page = graph_ops_html("session-token")
    names = ("runtimeLaneSummary", "renderSourceTrace")
    functions = []
    for name in names:
        start = page.index(f"    function {name}(")
        end = page.index("\n    }", start) + len("\n    }")
        functions.append(page[start:end])
    script = (
        "\n".join(functions)
        + r"""
const assert=require('node:assert/strict');
const kinds=['stateful_invariant','tenant_isolation','failure_recovery','consumer_compatibility','migration_integrity','performance_regression'];
const full=kinds.map(lane=>({lane,state:'PASS'}));
assert.match(runtimeLaneSummary(full),/All six reported lanes/);
assert.match(runtimeLaneSummary(full),/not signer identity or freshness/);
assert.doesNotMatch(runtimeLaneSummary(full.slice(0,1)),/All six/);
assert.doesNotMatch(runtimeLaneSummary([...full.slice(0,5),full[0]]),/All six/);
assert.match(runtimeLaneSummary([]),/No self-hash/);
assert.match(runtimeLaneSummary([{lane:'tenant_isolation',state:'FAIL',remediation:'repair tenant boundary'}]),/repair tenant boundary/);
const element=()=>({children:[],appendChild(child){this.children.push(child)}});
global.document={createElement:element};
global.addText=(parent,text,tag)=>{const child={textContent:text,tag};parent.appendChild(child);return child};
const row=element();
renderSourceTrace(row,{provider:'python-stdlib-http.v1',observation_count:1,missing_binding_count:1,replay_matches:false,cleanup_confirmed:false,error:'E_TRACE_CAPTURE',observations:[{route_id:'<script>x</script>',path:'src/app.py',lines:[5,6]}],missing_bindings:[{route_id:'other',path:'src/other.py'}],claim_boundary:'Observed lines only',truncated:true});
const text=row.children[0].children.map(child=>child.textContent).join('\n');
assert.match(text,/lines 5, 6/);assert.match(text,/E_TRACE_CAPTURE/);
assert.match(text,/Missing request evidence: other/);
assert.match(text,/Replay observations: not established/);
assert.match(text,/Cleanup: not confirmed/);assert.match(text,/Display bounded/);
assert.match(text,/<script>x<\/script>/);assert.match(text,/Observed lines only/);
"""
    )
    assert "innerHTML" not in page
    result = subprocess.run(["node"], input=script, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def _prepared_reality(root: Path) -> str:
    from test_adoption_guide import _write

    receipt = run_reality_check(root, _write(root))
    write_reality_check_artifacts(receipt, root / ".factory" / "reality")
    return next(
        node["id"]
        for node in graph_ops_snapshot(root)["nodes"]
        if node["kind"] == "reality_check"
    )


def _payload(node_id: str, *, authorization_id: str = "run-approval") -> dict[str, str]:
    return {
        "action": "reality_check_execution",
        "id": authorization_id,
        "node_id": node_id,
        "approved_by": "release-owner",
        "rationale": "The declared intent needs one fresh local proof.",
        "expires_at": "2026-08-15T13:00:00Z",
        "confirmation": f"AUTHORIZE {authorization_id}",
    }


def test_graph_authorization_binds_a_verified_reality_check_and_consumes_once(
    tmp_path: Path,
):
    node_id = _prepared_reality(tmp_path)
    now = datetime(2026, 8, 15, 12, tzinfo=timezone.utc)
    result = create_graph_authorization(tmp_path, _payload(node_id), now=now)

    authorization = result["authorization"]
    assert result["marker"] == "GRAPH_OPS_HUMAN_AUTHORIZATION_RECORDED"
    assert authorization["binding"]["node_id"] == node_id
    assert authorization["authority"]["execution"] is True
    assert authorization["authority"]["repair"] is False
    assert validate_graph_authorization(authorization)["state"] == "approved"
    projected = graph_ops_snapshot(tmp_path)
    assert "GRAPH_OPS_HUMAN_AUTHORIZATIONS_PROJECTED" in projected["markers"]
    assert projected["facts"]["graph_authorization_approved_count"] == 1
    assert (
        next(node for node in projected["nodes"] if node["kind"] == "authorization")[
            "status"
        ]
        == "approved"
    )

    executed = run_authorized_reality_check(
        tmp_path, Path(result["path"]), now=now + timedelta(minutes=1)
    )
    assert executed["marker"] == "GRAPH_OPS_AUTHORIZED_REALITY_CHECK_EXECUTED"
    assert executed["receipt"]["marker"] == "REALITY_CHECK_VERIFIED"
    assert Path(executed["outputs"]["receipt"]).name.endswith(".reality.json")

    consumed = validate_graph_authorization(
        json.loads(Path(result["path"]).read_text(encoding="utf-8"))
    )
    assert consumed["state"] == "consumed"
    with pytest.raises(GraphAuthorizationError, match="unused Reality Check"):
        run_authorized_reality_check(
            tmp_path, Path(result["path"]), now=now + timedelta(minutes=2)
        )


def test_graph_authorization_requires_confirmation_and_rejects_changed_bound_receipt(
    tmp_path: Path,
):
    node_id = _prepared_reality(tmp_path)
    now = datetime(2026, 8, 15, 12, tzinfo=timezone.utc)
    denied = _payload(node_id, authorization_id="denied")
    denied["confirmation"] = "yes"
    with pytest.raises(GraphAuthorizationError, match="confirmation"):
        create_graph_authorization(tmp_path, denied, now=now)

    result = create_graph_authorization(
        tmp_path, _payload(node_id, authorization_id="stale"), now=now
    )
    source = Path(result["authorization"]["binding"]["source"])
    receipt_path = tmp_path / source
    receipt_path.write_text("{}", encoding="utf-8")
    with pytest.raises(GraphAuthorizationError, match="changed after approval"):
        run_authorized_reality_check(
            tmp_path, Path(result["path"]), now=now + timedelta(minutes=1)
        )


def test_graph_authorization_rejects_a_concurrent_execution_lock(tmp_path: Path):
    node_id = _prepared_reality(tmp_path)
    now = datetime(2026, 8, 15, 12, tzinfo=timezone.utc)
    result = create_graph_authorization(
        tmp_path, _payload(node_id, authorization_id="locked"), now=now
    )
    lock = Path(result["path"]).with_suffix(".json.lock")
    lock.write_text("in progress\n", encoding="utf-8")

    with pytest.raises(GraphAuthorizationError, match="already executing"):
        run_authorized_reality_check(
            tmp_path, Path(result["path"]), now=now + timedelta(minutes=1)
        )


def _snapshot(*, cycle: bool = False, complete: bool = True):
    edges = [
        {"source": "slice:a", "target": "slice:b", "relation": "depends_on"},
        {"source": "slice:a", "target": "slice:c", "relation": "depends_on"},
    ]
    if cycle:
        edges.append(
            {"source": "slice:c", "target": "slice:a", "relation": "depends_on"}
        )
    return {
        "complete": complete,
        "graph_sha256": "a" * 64,
        "nodes": [
            {"id": "slice:a", "kind": "slice", "status": "unknown"},
            {"id": "slice:b", "kind": "slice", "status": "current"},
            {"id": "slice:c", "kind": "slice", "status": "stale"},
        ],
        "edges": edges,
    }


def test_portfolio_returns_stable_structural_plan_and_shared_candidate():
    first = graph_portfolio_plan(_snapshot())
    second = graph_portfolio_plan(_snapshot())

    assert first["schema"] == GRAPH_PORTFOLIO_SCHEMA
    assert first["portfolio_sha256"] == second["portfolio_sha256"]
    assert first["verdict"] == "READY"
    assert first["critical_path"] == ["slice:a", "slice:b"]
    assert [item["node_id"] for item in first["shared_candidates"]] == ["slice:a"]
    assert [item["node_id"] for item in first["workset"]] == [
        "slice:a",
        "slice:b",
        "slice:c",
    ]
    assert first["workset"][1]["disposition"] == "REUSE_CANDIDATE"
    assert first["quantitative"]["critical_path_ms"] is None
    assert first["quantitative"]["time_saved_ms"] is None
    assert first["parallel_waves"] == [
        {"index": 1, "node_ids": ["slice:a"], "authority": "proposal_only"},
        {"index": 2, "node_ids": ["slice:b", "slice:c"], "authority": "proposal_only"},
    ]
    assert all(value is False for value in first["authority"].values())


def test_portfolio_uses_only_complete_valid_duration_sets_and_never_claims_savings():
    plan = graph_portfolio_plan(
        _snapshot(), {"slice:a": 10, "slice:b": 20, "slice:c": 7}
    )
    invalid = graph_portfolio_plan(_snapshot(), {"slice:a": 10})

    assert plan["quantitative"]["durations_measured"] is True
    assert plan["quantitative"]["critical_path_ms"] == 30
    assert plan["quantitative"]["time_saved_ms"] is None
    assert invalid["quantitative"]["durations_measured"] is False


def test_portfolio_blocks_cycle_and_incomplete_snapshot_without_workset():
    cycle = graph_portfolio_plan(_snapshot(cycle=True))
    incomplete = graph_portfolio_plan(_snapshot(complete=False))

    assert cycle["markers"] == ["GRAPH_PORTFOLIO_CYCLE_BLOCKED"]
    assert cycle["cycles"] == [["slice:a", "slice:c"]]
    assert cycle["workset"] == []
    assert incomplete["markers"] == ["GRAPH_PORTFOLIO_GRAPH_INCOMPLETE"]
    assert incomplete["workset"] == []


def test_portfolio_propagates_root_blocker_without_scheduling_descendants():
    snapshot = _snapshot()
    snapshot["nodes"][0]["status"] = "blocked"

    plan = graph_portfolio_plan(snapshot)

    assert [item["disposition"] for item in plan["workset"]] == [
        "BLOCK",
        "BLOCK",
        "BLOCK",
    ]
    assert plan["workset"][1]["blocked_by"] == ["slice:a"]
    assert plan["parallel_waves"] == []


def test_graph_portfolio_cli_is_machine_readable_and_never_executes(tmp_path, capsys):
    before = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }

    code = main(["graph", "portfolio", "--root", str(tmp_path), "--json"])

    payload = json.loads(capsys.readouterr().out)
    after = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }
    assert code == 0
    assert payload["cli_marker"] == "GRAPH_PORTFOLIO_CLI_READ_ONLY"
    assert all(value is False for value in payload["authority"].values())
    assert before == after


def test_expired_authorization_cannot_execute(tmp_path: Path) -> None:
    node_id = _prepared_reality(tmp_path)
    now = datetime(2026, 8, 15, 12, tzinfo=timezone.utc)
    result = create_graph_authorization(tmp_path, _payload(node_id), now=now)
    with pytest.raises(GraphAuthorizationError, match="expired"):
        run_authorized_reality_check(
            tmp_path, Path(result["path"]), now=now + timedelta(hours=1, minutes=1)
        )


def test_authorization_id_cannot_be_reused(tmp_path: Path) -> None:
    node_id = _prepared_reality(tmp_path)
    now = datetime(2026, 8, 15, 12, tzinfo=timezone.utc)
    create_graph_authorization(tmp_path, _payload(node_id), now=now)
    with pytest.raises(GraphAuthorizationError, match="already exists"):
        create_graph_authorization(tmp_path, _payload(node_id), now=now)


def test_authorization_path_cannot_escape_the_workspace(tmp_path: Path) -> None:
    node_id = _prepared_reality(tmp_path)
    now = datetime(2026, 8, 15, 12, tzinfo=timezone.utc)
    result = create_graph_authorization(tmp_path, _payload(node_id), now=now)
    outside = tmp_path.parent / "outside-authorization.json"
    outside.write_text(
        Path(result["path"]).read_text(encoding="utf-8"), encoding="utf-8"
    )
    with pytest.raises(GraphAuthorizationError, match="inside the workspace"):
        run_authorized_reality_check(tmp_path, outside, now=now + timedelta(minutes=1))
    with pytest.raises(GraphAuthorizationError):
        run_authorized_reality_check(
            tmp_path, Path("../outside-authorization.json"), now=now
        )


def test_repair_plan_authorization_cannot_execute_a_reality_check(
    tmp_path: Path,
) -> None:
    node_id = _prepared_reality(tmp_path)
    now = datetime(2026, 8, 15, 12, tzinfo=timezone.utc)
    result = create_graph_authorization(tmp_path, _payload(node_id), now=now)
    forged = json.loads(Path(result["path"]).read_text(encoding="utf-8"))
    forged["action"] = "repair_plan_review"
    forged["authority"] = {key: False for key in forged["authority"]}
    core = {key: forged[key] for key in forged if key != "authorization_sha256"}
    forged["authorization_sha256"] = _sha(core)
    forged_path = (
        tmp_path / ".factory" / "graph-ops" / "authorizations" / "forged-action.json"
    )
    forged_path.write_text(json.dumps(forged), encoding="utf-8")
    assert validate_graph_authorization(forged)["action"] == "repair_plan_review"
    with pytest.raises(GraphAuthorizationError, match="not an unused Reality Check"):
        run_authorized_reality_check(
            tmp_path, forged_path, now=now + timedelta(minutes=1)
        )


def test_failed_run_consumes_the_single_authorization(tmp_path: Path) -> None:
    node_id = _prepared_reality(tmp_path)
    now = datetime(2026, 8, 15, 12, tzinfo=timezone.utc)
    result = create_graph_authorization(tmp_path, _payload(node_id), now=now)
    # Sabotage the run environment without touching any hash-bound bytes:
    # the positive command writes proof.txt, so a directory at that path fails it.
    (tmp_path / "proof.txt").unlink()  # left over from the preparation run
    (tmp_path / "proof.txt").mkdir()
    executed = run_authorized_reality_check(
        tmp_path, Path(result["path"]), now=now + timedelta(minutes=1)
    )
    assert executed["receipt"]["ok"] is False
    consumed = validate_graph_authorization(
        json.loads(Path(result["path"]).read_text(encoding="utf-8"))
    )
    assert consumed["state"] == "consumed"
    # Repair the environment; the single authorization must still be gone.
    (tmp_path / "proof.txt").rmdir()
    with pytest.raises(GraphAuthorizationError, match="not an unused Reality Check"):
        run_authorized_reality_check(
            tmp_path, Path(result["path"]), now=now + timedelta(minutes=2)
        )


def test_graph_readers_stay_independent_of_writers_and_execution():
    import inspect
    from factoryline import (
        agent_contract,
        continuous_proof,
        evidence_frontier,
        graph_lineage,
        graph_ops,
    )
    from factoryline.architecture_guard import _module_imports_and_locals

    for reader in (
        agent_contract,
        continuous_proof,
        evidence_frontier,
        graph_lineage,
        graph_ops,
    ):
        imports, _ = _module_imports_and_locals(
            Path(inspect.getfile(reader)), "factoryline"
        )
        assert not imports & {
            "proofsearch",
            "session_recorder",
            "github_assurance_dossier",
        }, reader.__name__
