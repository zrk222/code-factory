from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import pytest
from factoryline.cli import main
from factoryline.continuity import (
    ContinuityError,
    ContinuityPrincipal,
    ContinuityStore,
    continuity_projection,
    principal_from_args,
    promote_continuity,
    recall_continuity,
    record_continuity,
)
from factoryline.graph_ops import graph_ops_html, graph_ops_snapshot
import hashlib
from factoryline.continuous_controls import (
    ControlsError,
    build_control_graph,
    continuous_controls_projection,
    create_exception,
    evaluate_controls,
    fleet_check,
    fleet_coverage,
    load_policy_pack,
    render_controls_review,
    verify_control_evaluation,
    write_control_evaluation,
    write_controls_dossier,
)
from io import BytesIO
from factoryline.control_plane import (
    ControlPlaneError,
    EvidenceStore,
    Principal,
    authorize,
)
from factoryline.control_api import ControlPlaneAPI
from factoryline.live_activity import LiveActivity, activity_snapshot, request_stop
from hashlib import sha256
from factoryline.mission_graph import (
    MissionGraphError,
    apply_mission_event,
    build_langgraph_adapter,
    export_mission_graph,
    init_mission_graph,
    langgraph_doctor,
    mission_graph_history,
    mission_graph_status,
    recommend_mission_route,
    verify_mission_graph,
)
from factoryline.product_missions import (
    close_mission,
    compile_product_prd,
    create_mission,
    decide_mission,
    plan_value_slices,
)
from factoryline.proof_delta import create_proof_delta
import subprocess
import time
from factoryline.audit_trace import build_audit_trace
from factoryline.control_plane import canonical_json
from factoryline.operations import (
    CanaryPolicy,
    OperationsError,
    TelemetryRecorder,
    connector_event,
    evaluate_canary,
    evaluate_judge_calibration,
    measured_span,
    rollback_receipt,
    vulnerability_response,
)
from factoryline.assembly import ModuleStatus
from factoryline.continuation import (
    ContinuationError,
    continue_assembly,
    resolve_feature,
    resolve_ssat,
)
from factoryline.run_metrics import public_metrics
import sys
from factoryline.fix_workflow import (
    FixWorkflowError,
    run_fix_workflow,
    run_repair_branch_comparison,
)
from factoryline.live_feedback import LiveFeedbackError, run_live_feedback
from factoryline.senior_assurance import _source_digest


PURPOSE = "delivery-review@1"
SCOPE = "repo:sha256:abc123"


def _principal(subject: str, roles: tuple[str, ...]) -> ContinuityPrincipal:
    return ContinuityPrincipal(
        subject=subject, tenant_id="tenant-a", roles=roles, purposes=(PURPOSE,)
    )


def _record(*, scope: str = SCOPE, expires_at: str | None = None) -> dict:
    return {
        "schema": "factory.continuity.record.v1",
        "tenant_id": "tenant-a",
        "record_type": "decision",
        "memory_ref": "memory://engineering/adr-0042",
        "purpose": {"id": "delivery-review", "version": "1"},
        "scope": {"repository_ref": scope},
        "evidence_refs": ["receipt:sha256:proof-001", "adr:0042"],
        "summary": "Prefer the verified migration path until the dependency contract changes.",
        "expires_at": expires_at
        or (datetime.now(timezone.utc) + timedelta(days=3)).isoformat(),
    }


def test_continuity_requires_independent_promotion_and_exact_scope_purpose(
    tmp_path: Path,
):
    store = ContinuityStore(tmp_path / "continuity.sqlite3")
    created = store.record(
        _principal("worker", ("writer",)),
        _record(),
        idempotency_key="intent-1",
        record_id="record-1",
    )
    assert created["status"] == "draft"

    before = store.recall(
        _principal("reader", ("reader",)),
        "tenant-a",
        purpose_ref=PURPOSE,
        scope_ref=SCOPE,
    )
    assert before["records"] == []

    with pytest.raises(ContinuityError) as self_promotion:
        store.promote(
            _principal("worker", ("promoter",)),
            "tenant-a",
            "record-1",
            reason="self review",
        )
    assert self_promotion.value.code == "E_SELF_PROMOTION"

    promoted = store.promote(
        _principal("reviewer", ("promoter",)),
        "tenant-a",
        "record-1",
        reason="receipt and ADR independently reviewed",
    )
    assert promoted["status"] == "verified"
    assert promoted["promoted_by"] == "reviewer"

    recalled = store.recall(
        _principal("reader", ("reader",)),
        "tenant-a",
        purpose_ref=PURPOSE,
        scope_ref=SCOPE,
    )
    assert recalled["marker"] == "CONTINUITY_RECALL_SCOPE_AND_PURPOSE_EXACT"
    assert [item["record_id"] for item in recalled["records"]] == ["record-1"]

    wrong_scope = store.recall(
        _principal("reader", ("reader",)),
        "tenant-a",
        purpose_ref=PURPOSE,
        scope_ref="repo:sha256:other",
    )
    assert wrong_scope["records"] == []
    wrong_purpose = ContinuityPrincipal(
        "reader", "tenant-a", ("reader",), ("incident-response@1",)
    )
    with pytest.raises(ContinuityError) as denied:
        store.recall(wrong_purpose, "tenant-a", purpose_ref=PURPOSE, scope_ref=SCOPE)
    assert denied.value.code == "E_PURPOSE_DENIED"


def test_continuity_rejects_content_store_and_conflicting_idempotency(tmp_path: Path):
    store = ContinuityStore(tmp_path / "continuity.sqlite3")
    payload = _record()
    payload["content"] = "do not put source or memory bodies in this ledger"
    with pytest.raises(ContinuityError) as forbidden:
        store.record(
            _principal("writer", ("writer",)), payload, idempotency_key="content"
        )
    assert forbidden.value.code == "E_CONTENT_STORE_FORBIDDEN"

    stable_payload = _record()
    saved = store.record(
        _principal("writer", ("writer",)),
        stable_payload,
        idempotency_key="stable",
        record_id="stable-record",
    )
    replay = store.record(
        _principal("writer", ("writer",)),
        stable_payload,
        idempotency_key="stable",
        record_id="stable-record",
    )
    assert replay["record_sha256"] == saved["record_sha256"]
    changed = _record(scope="repo:sha256:changed")
    with pytest.raises(ContinuityError) as conflict:
        store.record(
            _principal("writer", ("writer",)), changed, idempotency_key="stable"
        )
    assert conflict.value.code == "E_IDEMPOTENCY_CONFLICT"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema", "wrong.schema.v1"),
        ("tenant_id", ""),
        ("record_type", "unsupported"),
        ("memory_ref", ""),
        ("purpose", {"id": "delivery-review"}),
        ("scope", {}),
        ("evidence_refs", []),
        ("expires_at", "2020-01-01T00:00:00Z"),
    ],
)
def test_continuity_rejects_incomplete_metadata_before_any_record_or_audit_write(
    tmp_path: Path, field: str, value: object
):
    db_path = tmp_path / "continuity.sqlite3"
    store = ContinuityStore(db_path)
    payload = _record()
    payload[field] = value
    with pytest.raises(ContinuityError):
        store.record(
            _principal("writer", ("writer",)),
            payload,
            idempotency_key=f"invalid-{field}",
        )
    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT COUNT(*) FROM continuity_records").fetchone()[0] == 0
        assert (
            db.execute("SELECT COUNT(*) FROM continuity_audit_events").fetchone()[0]
            == 0
        )

    with pytest.raises(ContinuityError) as missing_idempotency:
        store.record(_principal("writer", ("writer",)), _record(), idempotency_key="")
    assert missing_idempotency.value.code == "E_IDEMPOTENCY_REQUIRED"


def test_continuity_record_rolls_back_when_the_audit_append_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    db_path = tmp_path / "continuity.sqlite3"
    store = ContinuityStore(db_path)

    def fail_audit(*_args, **_kwargs):
        raise RuntimeError("simulated audit storage failure")

    monkeypatch.setattr(store, "_audit", fail_audit)
    with pytest.raises(RuntimeError, match="simulated audit storage failure"):
        store.record(
            _principal("writer", ("writer",)), _record(), idempotency_key="rollback"
        )
    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT COUNT(*) FROM continuity_records").fetchone()[0] == 0
        assert (
            db.execute("SELECT COUNT(*) FROM continuity_audit_events").fetchone()[0]
            == 0
        )


def test_continuity_promotion_rejects_tenant_purpose_expiry_and_repeat_attempts(
    tmp_path: Path,
):
    db_path = tmp_path / "continuity.sqlite3"
    store = ContinuityStore(db_path)
    store.record(
        _principal("writer", ("writer",)),
        _record(),
        idempotency_key="promotion",
        record_id="promotion-record",
    )

    other_tenant = ContinuityPrincipal(
        "reviewer", "tenant-b", ("promoter",), (PURPOSE,)
    )
    with pytest.raises(ContinuityError) as denied_tenant:
        store.promote(
            other_tenant, "tenant-a", "promotion-record", reason="cross-tenant"
        )
    assert denied_tenant.value.code == "E_TENANT_BOUNDARY"

    wrong_purpose = ContinuityPrincipal(
        "reviewer", "tenant-a", ("promoter",), ("incident-response@1",)
    )
    with pytest.raises(ContinuityError) as denied_purpose:
        store.promote(
            wrong_purpose, "tenant-a", "promotion-record", reason="wrong-purpose"
        )
    assert denied_purpose.value.code == "E_PURPOSE_DENIED"

    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE continuity_records SET expires_at = ? WHERE record_id = ?",
            ("2020-01-01T00:00:00Z", "promotion-record"),
        )
        db.commit()
    with pytest.raises(ContinuityError) as expired:
        store.promote(
            _principal("reviewer", ("promoter",)),
            "tenant-a",
            "promotion-record",
            reason="expired",
        )
    assert expired.value.code == "E_RECORD_EXPIRED"

    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE continuity_records SET expires_at = ? WHERE record_id = ?",
            (_record()["expires_at"], "promotion-record"),
        )
        db.commit()
    store.promote(
        _principal("reviewer", ("promoter",)),
        "tenant-a",
        "promotion-record",
        reason="valid",
    )
    with pytest.raises(ContinuityError) as repeat:
        store.promote(
            _principal("second-reviewer", ("promoter",)),
            "tenant-a",
            "promotion-record",
            reason="again",
        )
    assert repeat.value.code == "E_ALREADY_PROMOTED"


def test_continuity_withholds_expired_records_and_detects_audit_tampering(
    tmp_path: Path,
):
    db_path = tmp_path / "continuity.sqlite3"
    store = ContinuityStore(db_path)
    store.record(
        _principal("writer", ("writer",)),
        _record(),
        idempotency_key="expires",
        record_id="expiring",
    )
    store.promote(
        _principal("reviewer", ("promoter",)), "tenant-a", "expiring", reason="reviewed"
    )
    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE continuity_records SET expires_at = ? WHERE record_id = ?",
            ("2020-01-01T00:00:00Z", "expiring"),
        )
        db.commit()
    recalled = store.recall(
        _principal("reader", ("reader",)),
        "tenant-a",
        purpose_ref=PURPOSE,
        scope_ref=SCOPE,
    )
    assert recalled["records"] == []
    assert recalled["withheld_expired_record_ids"] == ["expiring"]

    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE continuity_audit_events SET payload_json = ?",
            (json.dumps({"tampered": True}),),
        )
        db.commit()
    proof = store.prove(_principal("reader", ("reader",)), "tenant-a", "expiring")
    assert proof["audit"]["valid"] is False


def test_graph_ops_projects_redacted_continuity_metadata_without_writing(
    tmp_path: Path,
):
    db_path = tmp_path / ".factory" / "continuity.sqlite3"
    store = ContinuityStore(db_path)
    store.record(
        _principal("worker", ("writer",)),
        _record(),
        idempotency_key="graph",
        record_id="graph-record",
    )
    store.promote(
        _principal("reviewer", ("promoter",)),
        "tenant-a",
        "graph-record",
        reason="reviewed",
    )
    before = db_path.read_bytes()
    graph = graph_ops_snapshot(tmp_path)
    after = db_path.read_bytes()
    assert after == before
    assert "GRAPH_OPS_CONTINUITY_METADATA_READ_ONLY" in graph["markers"]
    assert graph["facts"]["continuity_verified_current_count"] == 1
    record = next(
        item for item in graph["nodes"] if item["id"] == "continuity:graph-record"
    )
    assert "memory_ref" not in record["facts"]
    assert "summary" not in record["facts"]
    assert graph["authority"]["publication"] is False
    page = graph_ops_html("local-token")
    assert "Factory Continuity · Decision Replay" in page
    assert "memory contents displayed" in page
    assert "promote-continuity" in page and "disabled" in page


def test_continuity_projection_is_bounded_redacted_and_principal_args_normalize(
    tmp_path: Path,
):
    db_path = tmp_path / ".factory" / "continuity.sqlite3"
    store = ContinuityStore(db_path)
    store.record(
        _principal("writer", ("writer",)),
        _record(),
        idempotency_key="projected",
        record_id="projected",
    )
    projection = continuity_projection(tmp_path)
    principal = principal_from_args(
        "reader", "tenant-a", ["reader", " reader "], [PURPOSE, " "]
    )
    assert principal.roles == ("reader",)
    assert principal.purposes == (PURPOSE,)
    assert projection["available"] is True
    assert projection["records"][0]["record_id"] == "projected"
    assert projection["records"][0]["effective_status"] == "draft"
    assert "memory_ref" not in projection["records"][0]
    assert "summary" not in projection["records"][0]


def test_top_level_continuity_adapters_keep_the_store_as_the_single_boundary(
    tmp_path: Path,
):
    store = ContinuityStore(tmp_path / "continuity.sqlite3")
    writer = _principal("writer", ("writer",))
    record = record_continuity(store, writer, _record(), "adapter-record")
    promoted = promote_continuity(
        store,
        _principal("reviewer", ("promoter",)),
        "tenant-a",
        record["record_id"],
        "reviewed",
    )
    recalled = recall_continuity(
        store, _principal("reader", ("reader",)), "tenant-a", PURPOSE, SCOPE
    )
    assert promoted["status"] == "verified"
    assert recalled["records"][0]["record_id"] == record["record_id"]


def test_cli_continuity_flow_is_local_and_explicit(tmp_path: Path, capsys):
    db = tmp_path / "continuity.sqlite3"
    payload = tmp_path / "record.json"
    payload.write_text(json.dumps(_record()), encoding="utf-8")
    assert main(["continuity", "init", "--db", str(db)]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "continuity",
                "record",
                str(payload),
                "--idempotency-key",
                "cli-1",
                "--record-id",
                "cli-record",
                "--db",
                str(db),
                "--tenant",
                "tenant-a",
                "--subject",
                "worker",
                "--roles",
                "writer",
                "--purposes",
                PURPOSE,
            ]
        )
        == 0
    )
    created = json.loads(capsys.readouterr().out)
    assert created["status"] == "draft"
    assert (
        main(
            [
                "continuity",
                "promote",
                "cli-record",
                "--reason",
                "independent review",
                "--db",
                str(db),
                "--tenant",
                "tenant-a",
                "--subject",
                "reviewer",
                "--roles",
                "promoter",
                "--purposes",
                PURPOSE,
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        main(
            [
                "continuity",
                "recall",
                "--purpose",
                PURPOSE,
                "--scope",
                SCOPE,
                "--db",
                str(db),
                "--tenant",
                "tenant-a",
                "--subject",
                "reader",
                "--roles",
                "reader",
                "--purposes",
                PURPOSE,
            ]
        )
        == 0
    )
    recalled = json.loads(capsys.readouterr().out)
    assert recalled["records"][0]["record_id"] == "cli-record"


def _digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _write(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


def _control(
    cid: str = "CTRL-001",
    *,
    threshold: int = 0,
    severity: str = "HIGH",
    provenance: str = "human_confirmed",
    evidence: list[str] | None = None,
) -> dict:
    return {
        "id": cid,
        "title": "No unsafe output",
        "description": "The output must not contain the forbidden behavior.",
        "forbidden_behavior": "unsafe output reaches production",
        "gate": {
            "id": f"gate-{cid}",
            "kind": "receipt",
            "threshold": {"operator": "lte", "value": threshold},
        },
        "test": {"id": f"test-{cid}", "kind": "independent_receipt"},
        "required_evidence": evidence or ["receipt"],
        "severity": severity,
        "provenance": {
            "kind": provenance,
            "source": "human policy",
            "source_sha256": "a" * 64,
        },
        "remediation": f"Supply a fresh receipt for {cid}",
    }


def _pack(
    *,
    controls: list[dict] | None = None,
    kind: str = "human_confirmed",
    author: str = "alice",
    approver: str = "bob",
    parent: dict | None = None,
) -> dict:
    return {
        "schema": "factory.policy-pack.v1",
        "pack_id": "team-baseline",
        "version": "1.0.0",
        "provenance": {
            "kind": kind,
            "source": "reviewed baseline",
            "source_sha256": "b" * 64,
        },
        "authorship": {"author": author},
        "approval": {
            "approver": approver,
            "decision": "approved",
            "approved_at": "2026-01-01T00:00:00Z",
            "approval_sha256": "c" * 64,
        },
        "parent": parent,
        "exception_policy": {"max_ttl_days": 30},
        "controls": controls or [_control()],
    }


def _sealed_receipt(root: Path, control_id: str = "CTRL-001") -> str:
    path = root / "evidence" / f"{control_id}.json"
    payload = {
        "control_id": control_id,
        "verdict": "PASS",
        "source": "independent-run",
        "generated_at": "2026-01-01T00:00:00Z",
    }
    envelope = dict(payload)
    envelope["receipt_sha256"] = _digest(payload)
    _write(path, envelope)
    return path.as_posix()


def test_provenance_and_inheritance_are_visible(tmp_path: Path) -> None:
    parent = tmp_path / "controls" / "parent.json"
    _write(parent, _pack(controls=[_control("CTRL-PARENT")]))
    child = tmp_path / "controls" / "child.json"
    _write(
        child,
        _pack(
            controls=[_control("CTRL-CHILD")],
            parent={
                "path": "parent.json",
                "sha256": hashlib.sha256(parent.read_bytes()).hexdigest(),
            },
        ),
    )
    resolved = load_policy_pack(tmp_path, "controls/child.json")
    assert resolved["status"] == "ENFORCED"
    assert resolved["inherited_control_ids"] == ["CTRL-PARENT"]
    assert {item["id"] for item in resolved["controls"]} == {
        "CTRL-PARENT",
        "CTRL-CHILD",
    }

    nested_parent = tmp_path / "org-parent.json"
    _write(nested_parent, _pack(controls=[_control("CTRL-ORG")]))
    nested_child = tmp_path / "controls" / "nested.json"
    _write(
        nested_child,
        _pack(
            controls=[],
            parent={
                "path": "../org-parent.json",
                "sha256": hashlib.sha256(nested_parent.read_bytes()).hexdigest(),
            },
        ),
    )
    assert "CTRL-ORG" in {
        item["id"]
        for item in load_policy_pack(tmp_path, "controls/nested.json")["controls"]
    }

    proposed = tmp_path / "controls" / "proposed.json"
    _write(proposed, _pack(kind="agent_proposed", author="agent", approver="agent"))
    assert load_policy_pack(tmp_path, "controls/proposed.json")["status"] == "ADVISORY"


def test_weakening_and_deletion_fail_closed(tmp_path: Path) -> None:
    parent = tmp_path / "controls" / "parent.json"
    _write(parent, _pack(controls=[_control(threshold=0)]))
    weakened = tmp_path / "controls" / "child.json"
    child = _pack(controls=[_control(threshold=5)])
    child["parent"] = {
        "path": "parent.json",
        "sha256": hashlib.sha256(parent.read_bytes()).hexdigest(),
    }
    _write(weakened, child)
    with pytest.raises(ControlsError, match="cannot weaken") as error:
        load_policy_pack(tmp_path, "controls/child.json")
    assert error.value.code == "E_CONTROL_WEAKENING"

    deleted = tmp_path / "controls" / "deleted.json"
    deleted_value = _pack(controls=[])
    deleted_value["parent"] = {
        "path": "parent.json",
        "sha256": hashlib.sha256(parent.read_bytes()).hexdigest(),
    }
    deleted_value["remove_controls"] = ["CTRL-001"]
    _write(deleted, deleted_value)
    with pytest.raises(ControlsError) as deleted_error:
        load_policy_pack(tmp_path, "controls/deleted.json")
    assert deleted_error.value.code == "E_CONTROL_DELETED"


def test_evaluation_blocks_without_evidence_and_reports_drift(tmp_path: Path) -> None:
    policy = tmp_path / "controls" / "policy.json"
    _write(policy, _pack())
    evaluation = evaluate_controls(
        tmp_path,
        "controls/policy.json",
        baseline={"effective_sha256": "d" * 64},
        event={"kind": "deployment", "actor": "agent", "commit": "abc"},
    )
    assert evaluation["decision"] == "REVIEW_REQUIRED"
    assert evaluation["coverage"]["blocked"] == 1
    assert evaluation["drift"]["state"] == "BLOCKED"
    assert evaluation["next_action"]["control_id"] == "CTRL-001"
    assert evaluation["authority"] == {
        "release": False,
        "merge": False,
        "deploy": False,
        "credentials": False,
    }
    passed = evaluate_controls(
        tmp_path, "controls/policy.json", evidence_paths=[_sealed_receipt(tmp_path)]
    )
    assert passed["controls"][0]["status"] == "PASSED"
    assert passed["decision"] == "READY_FOR_HUMAN_REVIEW"


def test_exception_sod_ttl_and_expiry(tmp_path: Path) -> None:
    policy = tmp_path / "controls" / "policy.json"
    _write(policy, _pack())
    evidence = tmp_path / "evidence.txt"
    evidence.write_text("approved compensating control\n", encoding="utf-8")
    exception = create_exception(
        tmp_path,
        "controls/policy.json",
        "CTRL-001",
        owner="ops",
        reason="hotfix",
        scope="release/123",
        ttl_days=7,
        evidence_path="evidence.txt",
        author="alice",
        approver="bob",
        out="controls/exception.json",
    )
    assert exception["status"] == "ACTIVE"
    assert exception["approval"]["approver"] == "bob"
    result = evaluate_controls(
        tmp_path, "controls/policy.json", exception_paths=["controls/exception.json"]
    )
    assert result["controls"][0]["status"] == "EXEMPT"
    with pytest.raises(ControlsError) as error:
        create_exception(
            tmp_path,
            "controls/policy.json",
            "CTRL-001",
            owner="ops",
            reason="bad",
            scope="all",
            ttl_days=31,
            evidence_path="evidence.txt",
            author="alice",
            approver="bob",
        )
    assert error.value.code == "E_EXCEPTION_TTL"


def test_graph_dossier_and_projection(tmp_path: Path) -> None:
    policy = tmp_path / "controls" / "policy.json"
    _write(policy, _pack())
    evaluation = evaluate_controls(tmp_path, "controls/policy.json")
    stored = write_control_evaluation(tmp_path, evaluation)
    graph = build_control_graph(evaluation)
    relations = [edge["relation"] for edge in graph["edges"]]
    assert relations[:6] == [
        "defines",
        "forbids",
        "guards",
        "challenged_by",
        "evidenced_by",
        "decides",
    ]
    assert graph["graph_sha256"]
    assert "One next action" in render_controls_review(evaluation)
    dossier = write_controls_dossier(tmp_path, evaluation)
    assert Path(tmp_path / dossier["json"]).is_file()
    projection = continuous_controls_projection(tmp_path)
    assert projection["evaluation_count"] == 1
    assert verify_control_evaluation(tmp_path, stored["path"])["verified"]


def test_fleet_coverage(tmp_path: Path) -> None:
    for name, pack in (
        ("one", _pack(controls=[_control("CTRL-001")])),
        ("two", _pack(controls=[_control("CTRL-002", provenance="agent_proposed")])),
        ("three", _pack(kind="agent_proposed")),
    ):
        _write(tmp_path / "repos" / name / "controls" / "policy.json", pack)
    fleet = {
        "schema": "factory.control-fleet.v1",
        "baseline_controls": ["CTRL-001", "CTRL-002"],
        "repositories": [
            {"id": "one", "path": "repos/one", "policy": "controls/policy.json"},
            {"id": "two", "path": "repos/two", "policy": "controls/policy.json"},
            {"id": "three", "path": "repos/three", "policy": "controls/policy.json"},
        ],
    }
    _write(tmp_path / "controls" / "fleet.json", fleet)
    rows = fleet_coverage(tmp_path)["repositories"]
    assert {
        row["id"]: (row["status"], row["enforced_count"], row["missing_baseline"])
        for row in rows
    } == {
        "one": ("ENFORCED", 1, ["CTRL-002"]),
        "two": ("ENFORCED", 0, ["CTRL-001"]),
        "three": ("ADVISORY", 0, ["CTRL-002"]),
    }


def test_fleet_check_schedules_risk_and_rejects_unbound_receipts(
    tmp_path, monkeypatch, capsys
):
    from factoryline import compat_sha
    from factoryline import assembly_process, repo_coordination

    projects = [
        {"id": name, "path": name, "policy": "policy.json", "risk": risk}
        for name, risk in (("low", "LOW"), ("high", "HIGH"), ("critical", "CRITICAL"))
    ]
    _write(
        tmp_path / "controls/fleet.json",
        {
            "schema": "factory.control-fleet.v1",
            "repositories": projects,
        },
    )
    snapshot = {
        "paths": ["local.py"],
        "head": "a" * 40,
        "base": "a" * 40,
        "change_sha256": "b" * 64,
    }
    monkeypatch.setattr(repo_coordination, "_check_snapshot", lambda *_: snapshot)
    # At this clock tick adding 30 then subtracting the same tick rounds up.
    # A coarse system clock can give both reads the identical value.
    import time

    monkeypatch.setattr(time, "monotonic", lambda: 239.08)
    scheduled = []

    def check_child(exe, argv, cwd, *, timeout, max_stream_bytes):
        assert argv[0:2] == ["-I", "-c"]
        assert argv[4:6] == ["check", "--root"]
        assert argv[7:] == ["--staged", "--json"]
        assert cwd != tmp_path and 0 < timeout <= 30 and max_stream_bytes > 0
        name = Path(argv[6]).name
        scheduled.append(name)
        observed = dict(snapshot, head="c" * 40) if name == "high" else snapshot
        receipt = {
            "schema": "factory.check.v1",
            "scope": "staged",
            "snapshot": observed,
            "release_approval": False,
            "verdict": "PASS",
        }
        receipt["receipt_sha256"] = compat_sha(receipt) if name != "low" else "f" * 64
        return {
            "reason": None,
            "cleanup_confirmed": True,
            "exit_code": 0,
            "stdout": json.dumps(receipt),
        }

    monkeypatch.setattr(assembly_process, "run_cli_detailed", check_child)
    args = ["controls", "fleet", "--root", str(tmp_path), "--check", "--workers", "1"]
    assert main([*args, "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert scheduled == ["critical", "high", "low"]
    good, stale, tampered = result["repositories"]
    assert good["verdict"] == "PASS" and len(good["receipt_sha256"]) == 64
    assert stale["verdict"] == tampered["verdict"] == "INCOMPLETE"
    assert stale["error_code"] == "E_FLEET_SNAPSHOT_MISMATCH"
    assert "receipt_sha256" not in stale and "receipt_sha256" not in tampered
    assert result.pop("report_sha256") == compat_sha(result)
    assert main(args) == 1
    terminal = capsys.readouterr().out
    assert "Fleet staged checks (3 repositories, 1 workers)" in terminal
    assert terminal.index("critical") < terminal.index("high") < terminal.index("low")


@pytest.mark.parametrize("duplicate", ["id", "path", "risk"])
def test_fleet_check_rejects_invalid_projects_before_scheduling(tmp_path, duplicate):
    first = {"id": "one", "path": "one", "policy": "policy.json"}
    second = {"id": "two", "path": "two", "policy": "policy.json"}
    second[duplicate] = {"id": "ONE", "path": "two/../one", "risk": []}[duplicate]
    _write(
        tmp_path / "controls/fleet.json",
        {
            "schema": "factory.control-fleet.v1",
            "repositories": [first, second],
        },
    )
    with pytest.raises(ControlsError) as error:
        fleet_check(tmp_path)
    assert error.value.code == "E_INVALID_FLEET"
    with pytest.raises(ControlsError) as error:
        fleet_check(tmp_path, budget=0)
    assert error.value.code == "E_FLEET_BUDGET"


def test_fleet_checkpoint_resume_history_and_authentication(
    tmp_path, monkeypatch, capsys
):
    from factoryline import continuous_controls as api
    from factoryline import repo_coordination

    root = tmp_path / "workspace"
    key = tmp_path / "key"
    key.write_bytes(bytes(range(32)))
    _write(
        root / "controls/fleet.json",
        {
            "schema": api.FLEET_SCHEMA,
            "repositories": [{"id": "app", "path": ".", "policy": "policy.json"}],
        },
    )
    current = {"runtime": "a", "source": "one", "exists": True}
    monkeypatch.setattr(api, "_fleet_queue_runtime", lambda *_: current["runtime"])
    monkeypatch.setattr(api, "_fleet_input_digest", lambda *_: current["source"])
    snapshots = []

    def snapshot(*_):
        snapshots.append(1)
        if not current["exists"]:
            raise ValueError("temporarily unavailable")
        return {"paths": [], "head": "c" * 40, "change_sha256": "d" * 64}

    monkeypatch.setattr(repo_coordination, "_check_snapshot", snapshot)
    args = ["controls", "fleet", "--root", str(root), "--state-key", str(key)]

    def invoke(*modes, status=0):
        assert main([*args, *modes, "--json"]) == status
        return json.loads(capsys.readouterr().out)

    assert invoke("--check", "--resume")["queue"]["fresh"] == 1
    assert invoke("--check", "--resume")["queue"]["reused"] == 1
    assert len(snapshots) == 2
    current["source"] = "two"
    assert invoke("--check", "--resume")["queue"]["fresh"] == 1
    current["runtime"] = "b"
    current["exists"] = False
    assert invoke("--check", "--resume", status=1)["queue"]["failed"] == 1
    current["exists"] = True
    assert invoke("--check", "--resume")["queue"]["fresh"] == 1
    history = invoke("--history")["history"]
    assert len(history) == 5 and history[-2]["failed"] == 1

    path, _, _ = api._fleet_queue_paths(root, "controls/fleet.json", key)
    with api._fleet_queue_lock(path.with_suffix(".lock")):
        assert (
            invoke("--check", "--resume", status=1)["error"]["code"] == "E_FLEET_BUSY"
        )
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["body"]["rows"]["app"]["verdict"] = "PASS"
    _write(path, raw)
    assert invoke("--history", status=1)["error"]["code"] == "E_FLEET_STATE_AUTH"


def test_fleet_checkpoint_survives_interrupted_run(tmp_path, monkeypatch):
    import time

    from factoryline import continuous_controls as api
    from factoryline import repo_coordination

    root = tmp_path / "fleet"
    key = tmp_path / "key"
    key.write_bytes(bytes(range(32)))
    _write(
        root / "controls/fleet.json",
        {
            "schema": api.FLEET_SCHEMA,
            "repositories": [
                {"id": name, "path": name, "policy": "p.json"} for name in ("a", "b")
            ],
        },
    )
    monkeypatch.setattr(api, "_fleet_queue_runtime", lambda *_: "runtime")
    monkeypatch.setattr(
        api, "_fleet_input_digest", lambda _, project, *_rest: project["id"]
    )
    monkeypatch.setattr(
        repo_coordination,
        "_check_snapshot",
        lambda *_: {"paths": [], "head": "", "change_sha256": "a" * 64},
    )
    save = api._fleet_queue_save

    def interrupt_after_first(*args):
        save(*args)
        raise KeyboardInterrupt

    monkeypatch.setattr(api, "_fleet_queue_save", interrupt_after_first)
    with pytest.raises(KeyboardInterrupt):
        api.fleet_check(root, workers=1, state_key=str(key))
    monkeypatch.setattr(api, "_fleet_queue_save", save)
    assert api.fleet_history(root, "controls/fleet.json", key)["checkpointed"] == 1
    path, secret, queue_id = api._fleet_queue_paths(root, "controls/fleet.json", key)
    old = api._fleet_queue_load(path, secret, queue_id)
    project = {"id": "a", "path": "a", "policy": "p.json", "risk": "MEDIUM"}
    (expired,) = api._fleet_queue_rows(
        root, time.monotonic() - 1, [project], 1, old, path, secret
    )
    assert (
        expired["verdict"] == "INCOMPLETE"
        and expired["error_code"] == "E_FLEET_DEADLINE"
    )
    assert (
        api._fleet_queue_load(path, secret, queue_id)["rows"]["a"]["verdict"]
        == "NO_CHANGES"
    )
    resumed = api.fleet_check(root, workers=1, state_key=str(key))
    assert [
        (row["id"], bool(row.get("reused"))) for row in resumed["repositories"]
    ] == [("a", True), ("b", False)]


def test_fleet_requires_nonzero_incomplete_status(tmp_path, monkeypatch):
    import time
    from factoryline import continuous_controls as api

    receipt = dict(
        schema="factory.check.v1",
        scope="staged",
        release_approval=False,
        verdict="INCOMPLETE",
    )
    child = dict(
        reason=None, cleanup_confirmed=True, stdout=json.dumps(receipt), exit_code=2
    )
    monkeypatch.setattr(api, "_fleet_isolated_child", lambda *a, **kw: child)
    assert api._fleet_check_receipt(tmp_path, time.monotonic() + 1) == receipt
    child["exit_code"] = 0
    with pytest.raises(api.ControlsError, match="unexpected staged check"):
        api._fleet_check_receipt(tmp_path, time.monotonic() + 1)


def test_fleet_runtime_uses_remaining_budget_in_isolated_child(tmp_path, monkeypatch):
    import math
    import time
    from factoryline import assembly_process, continuous_controls as api

    _write(tmp_path / "manifest.json", {"schema": api.FLEET_SCHEMA})
    calls = []

    def timeout(exe, argv, cwd, *, timeout, max_stream_bytes):
        assert argv[:2] == ["-I", "-c"]
        assert "_full_repository_scanner_identity" in argv[2]
        assert argv[3:] == [str(cwd)] and cwd != tmp_path
        assert 0 < timeout <= 2 + math.ulp(deadline) and max_stream_bytes == 4096
        calls.append(1)
        return {
            "reason": "stage timed out",
            "stdout": b"",
            "cleanup_confirmed": True,
            "exit_code": 1,
        }

    monkeypatch.setattr(assembly_process, "run_cli_detailed", timeout)
    deadline = time.monotonic() + 2
    with pytest.raises(ControlsError) as err:
        api._fleet_queue_runtime(tmp_path, "manifest.json", deadline)
    assert err.value.code == "E_FLEET_RUNTIME_IDENTITY"
    with pytest.raises(ValueError, match="Time budget exhausted"):
        api._fleet_queue_runtime(tmp_path, "manifest.json", time.monotonic() - 1)
    assert calls == [1]


def test_fleet_input_follows_staged_capture_factory_exclusions(tmp_path, monkeypatch):
    from factoryline import repo_coordination, continuous_controls as api

    oid = "a" * 40
    raw = f":000000 100644 {'0' * 40} {oid} A\0.factory/state.json\0:000000 100644 {'0' * 40} {oid} A\0sample.py\0".encode()
    snapshot = {
        "paths": [".factory/state.json", "sample.py"],
        "head": "",
        "change_sha256": hashlib.sha256(raw).hexdigest(),
    }
    monkeypatch.setattr(
        repo_coordination,
        "_check_git",
        lambda _, __, *args: raw if args[0] == "diff" else b"config",
    )
    monkeypatch.setattr(repo_coordination, "_check_snapshot", lambda *_: snapshot)

    def capture(directory, rows, deadline):
        assert rows == [("sample.py", oid)]
        return [("sample.py", "b" * 64)]

    monkeypatch.setattr(api, "_fleet_blob_hashes", capture)
    assert api._fleet_input_digest(tmp_path, {"policy": "missing.json"}, snapshot, 5)


def _operator(tenant: str = "tenant-a", subject: str = "operator") -> Principal:
    return Principal(subject=subject, tenant_id=tenant, roles=("operator",))


def _approver(tenant: str = "tenant-a", subject: str = "approver") -> Principal:
    return Principal(subject=subject, tenant_id=tenant, roles=("approver",))


def _admin(tenant: str = "tenant-a", subject: str = "admin") -> Principal:
    return Principal(subject=subject, tenant_id=tenant, roles=("admin",))


def _evidence(tenant: str = "tenant-a") -> dict:
    return {
        "schema": "factory.receipt.v2",
        "tenant_id": tenant,
        "subject_digest": "a" * 64,
        "policy_sha256": "b" * 64,
        "verdict": "VERIFIED",
        "stage": "compile",
    }


def test_contract_document_is_present():
    path = Path("specs/control-plane.md")
    assert path.exists()
    text = path.read_text(encoding="utf-8")
    assert "tenant boundary" in text
    assert "hash-link" in text


def test_tenant_scoped_evidence_round_trip(tmp_path):
    store = EvidenceStore(tmp_path / "evidence.sqlite3")
    record = store.put(_operator(), _evidence(), evidence_id="e-1")
    assert record["evidence_id"] == "e-1"
    assert record["payload_sha256"]
    assert store.get(_operator(), "tenant-a", "e-1")["payload"]["verdict"] == "VERIFIED"
    assert len(store.list(_operator(), "tenant-a")) == 1
    assert store.verify_audit(_operator(), "tenant-a")["valid"] is True


def test_cross_tenant_read_and_write_are_denied_before_access(tmp_path):
    store = EvidenceStore(tmp_path / "evidence.sqlite3")
    store.put(_operator(), _evidence(), evidence_id="e-1")
    with pytest.raises(ControlPlaneError, match="another tenant") as read_error:
        store.get(_operator(), "tenant-b", "e-1")
    assert read_error.value.code == "E_TENANT_BOUNDARY"
    with pytest.raises(ControlPlaneError) as write_error:
        store.put(_operator(), _evidence("tenant-b"), evidence_id="e-2")
    assert write_error.value.code == "E_TENANT_BOUNDARY"
    assert store.list(_operator(), "tenant-a")[0]["evidence_id"] == "e-1"


def test_unknown_role_is_denied(tmp_path):
    store = EvidenceStore(tmp_path / "evidence.sqlite3")
    with pytest.raises(ControlPlaneError) as error:
        store.put(Principal("guest", "tenant-a", ("unknown",)), _evidence())
    assert error.value.code == "E_ACTION_DENIED"


def test_repair_execute_grant_is_limited_to_operator_and_admin():
    authorize(_operator(), "repair.execute", "tenant-a")
    authorize(_admin(), "repair.execute", "tenant-a")
    for principal in (
        Principal("reader", "tenant-a", ("viewer",)),
        Principal("approver", "tenant-a", ("approver",)),
        Principal("platform", "*", ("platform_admin",)),
    ):
        with pytest.raises(ControlPlaneError) as error:
            authorize(principal, "repair.execute", "tenant-a")
        assert error.value.code == "E_ACTION_DENIED"


def test_approval_requires_distinct_approver_and_records_reason(tmp_path):
    store = EvidenceStore(tmp_path / "evidence.sqlite3")
    request = store.request_approval(
        _admin(),
        "tenant-a",
        store.put(_admin(), _evidence())["evidence_id"],
        "release candidate",
    )
    with pytest.raises(ControlPlaneError) as self_error:
        store.decide_approval(
            _admin(), "tenant-a", request["approval_id"], "approved", "I approve"
        )
    assert self_error.value.code == "E_SELF_APPROVAL"
    decided = store.decide_approval(
        _approver(),
        "tenant-a",
        request["approval_id"],
        "approved",
        "independent review complete",
    )
    assert decided["status"] == "approved"
    assert decided["approver"] == "approver"
    assert decided["decision_reason"] == "independent review complete"
    with pytest.raises(ControlPlaneError) as second_error:
        store.decide_approval(
            _approver("tenant-a", "second-approver"),
            "tenant-a",
            request["approval_id"],
            "rejected",
            "too late",
        )
    assert second_error.value.code == "E_ALREADY_DECIDED"


def test_cross_tenant_approval_is_denied(tmp_path):
    store = EvidenceStore(tmp_path / "evidence.sqlite3")
    evidence_id = store.put(_operator(), _evidence())["evidence_id"]
    request = store.request_approval(_operator(), "tenant-a", evidence_id, "review")
    with pytest.raises(ControlPlaneError) as error:
        store.decide_approval(
            _approver("tenant-b", "other"),
            "tenant-a",
            request["approval_id"],
            "approved",
            "bad",
        )
    assert error.value.code == "E_TENANT_BOUNDARY"


def test_audit_tampering_is_detected_without_cross_tenant_leak(tmp_path):
    db_path = tmp_path / "evidence.sqlite3"
    store = EvidenceStore(db_path)
    store.put(_operator(), _evidence(), evidence_id="e-1")
    store.put(_operator("tenant-b", "other"), _evidence("tenant-b"), evidence_id="e-2")
    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE audit_events SET payload_json = ? WHERE tenant_id = ?",
            (json.dumps({"changed": True}), "tenant-a"),
        )
        db.commit()
    result = store.verify_audit(_operator(), "tenant-a")
    assert result["valid"] is False
    assert result["events"] == 1
    assert all("tenant-b" not in error for error in result["errors"])


def test_cli_control_plane_round_trip(tmp_path, capsys):
    db = tmp_path / "control.sqlite3"
    payload = tmp_path / "receipt.json"
    payload.write_text(json.dumps(_evidence()), encoding="utf-8")
    assert main(["control", "init", "--db", str(db)]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "control",
                "evidence-put",
                str(payload),
                "--db",
                str(db),
                "--tenant",
                "tenant-a",
                "--subject",
                "ci",
                "--roles",
                "operator",
            ]
        )
        == 0
    )
    evidence = json.loads(capsys.readouterr().out)
    assert evidence["tenant_id"] == "tenant-a"
    assert (
        main(
            [
                "control",
                "audit-verify",
                "--db",
                str(db),
                "--tenant",
                "tenant-a",
                "--subject",
                "audit",
                "--roles",
                "viewer",
            ]
        )
        == 0
    )
    audit = json.loads(capsys.readouterr().out)
    assert audit["valid"] is True


def _api_call(app, method, path, *, body=None, subject=None, tenant=None, roles=None):
    captured = {}

    def start_response(status, headers):
        captured["status"] = status
        captured["headers"] = headers

    data = json.dumps(body).encode("utf-8") if body is not None else b""
    environ = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "CONTENT_LENGTH": str(len(data)),
        "wsgi.input": BytesIO(data),
    }
    if subject is not None:
        environ["HTTP_X_FACTORY_SUBJECT"] = subject
    if tenant is not None:
        environ["HTTP_X_FACTORY_TENANT"] = tenant
    if roles is not None:
        environ["HTTP_X_FACTORY_ROLES"] = roles
    result = b"".join(app(environ, start_response))
    return captured["status"], json.loads(result)


def test_rest_adapter_requires_identity_and_supports_approval_flow(tmp_path):
    app = ControlPlaneAPI(tmp_path / "api.sqlite3")
    status, health = _api_call(app, "GET", "/healthz")
    assert status == "200 OK" and health["ok"] is True
    status, denied = _api_call(app, "GET", "/v1/evidence")
    assert status == "400 Bad Request"
    assert denied["error"]["code"] == "E_IDENTITY_REQUIRED"
    status, evidence = _api_call(
        app,
        "POST",
        "/v1/evidence",
        body=_evidence(),
        subject="ci",
        tenant="tenant-a",
        roles="operator",
    )
    assert status == "201 Created"
    evidence_id = evidence["evidence_id"]
    status, request = _api_call(
        app,
        "POST",
        f"/v1/evidence/approvals/{evidence_id}",
        body={"reason": "release review"},
        subject="ci",
        tenant="tenant-a",
        roles="operator",
    )
    assert status == "201 Created"
    status, decided = _api_call(
        app,
        "POST",
        f"/v1/evidence/approvals/{request['approval_id']}/decision",
        body={"decision": "approved", "reason": "independent review"},
        subject="release-manager",
        tenant="tenant-a",
        roles="approver",
    )
    assert status == "200 OK" and decided["status"] == "approved"
    status, audit = _api_call(
        app, "GET", "/v1/audit", subject="audit", tenant="tenant-a", roles="viewer"
    )
    assert status == "200 OK" and audit["valid"] is True


def workflow_approval_setup(
    tmp_path, *, decision="approved", expires_at="2099-01-01T00:00:00+00:00"
):
    expected = dict(
        source_sha256="a" * 64,
        run_id="run-1",
        phase="planning",
        kind="approved_plan",
        artifact_sha256="b" * 64,
        verifier_id="approval-host",
    )
    store = EvidenceStore(tmp_path / "approvals.sqlite3")
    record = store.put(
        _operator(),
        dict(
            schema="factory.workflow-approval.v1",
            tenant_id="tenant-a",
            expires_at=expires_at,
            phase_evidence=expected,
        ),
    )
    approval = store.request_approval(
        _operator(), "tenant-a", record["evidence_id"], "Review bound plan"
    )
    if decision != "pending":
        store.decide_approval(
            _approver(),
            "tenant-a",
            approval["approval_id"],
            decision,
            "Independent review",
        )
    return store, approval["approval_id"], expected


def test_workflow_approval_verifier_survives_restart_and_exact_retry(tmp_path):
    store, approval_id, expected = workflow_approval_setup(tmp_path)

    def resolver(subject, tenant):
        return _approver(tenant, subject)

    verifier = EvidenceStore(store.path).workflow_approval_verifier(
        _operator(), "tenant-a", approval_id, resolve_principal=resolver
    )
    assert verifier(expected) == expected
    assert verifier(expected) == expected
    with sqlite3.connect(store.path) as db:
        assert (
            db.execute("SELECT count(*) FROM workflow_approval_uses").fetchone()[0] == 1
        )
        assert (
            db.execute(
                "SELECT count(*) FROM audit_events WHERE action='approval.workflow.consume'"
            ).fetchone()[0]
            == 1
        )
    assert store.verify_audit(_operator(), "tenant-a")["valid"]


def test_workflow_repair_dispatch_requires_authenticated_requester(tmp_path):
    store, approval_id, expected = workflow_approval_setup(tmp_path)
    other = Principal("other-operator", "tenant-a", ("operator",))
    verifier = store.workflow_approval_verifier(
        other,
        "tenant-a",
        approval_id,
        resolve_principal=lambda subject, tenant: _approver(tenant, subject),
        require_requester=True,
    )
    with pytest.raises(ControlPlaneError) as error:
        verifier(expected)
    assert error.value.code == "E_APPROVAL_REQUESTER"


@pytest.mark.parametrize("decision", ["pending", "rejected"])
def test_workflow_approval_requires_approved_decision(tmp_path, decision):
    store, approval_id, expected = workflow_approval_setup(tmp_path, decision=decision)
    verifier = store.workflow_approval_verifier(
        _operator(),
        "tenant-a",
        approval_id,
        resolve_principal=lambda s, t: _approver(t, s),
    )
    with pytest.raises(ControlPlaneError) as caught:
        verifier(expected)
    assert caught.value.code == "E_APPROVAL_REQUIRED"


@pytest.mark.parametrize(
    "expiry", ["2000-01-01T00:00:00+00:00", "2099-01-01", "invalid"]
)
def test_workflow_approval_rejects_expired_or_invalid_expiry(tmp_path, expiry):
    store, approval_id, expected = workflow_approval_setup(tmp_path, expires_at=expiry)
    verifier = store.workflow_approval_verifier(
        _operator(),
        "tenant-a",
        approval_id,
        resolve_principal=lambda s, t: _approver(t, s),
    )
    with pytest.raises(ControlPlaneError) as caught:
        verifier(expected)
    assert caught.value.code == "E_APPROVAL_EVIDENCE"


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_sha256", "c" * 64),
        ("run_id", "other-run"),
        ("artifact_sha256", "d" * 64),
        ("phase", "building"),
    ],
)
def test_workflow_approval_rejects_different_binding(tmp_path, field, value):
    store, approval_id, expected = workflow_approval_setup(tmp_path)
    verifier = store.workflow_approval_verifier(
        _operator(),
        "tenant-a",
        approval_id,
        resolve_principal=lambda s, t: _approver(t, s),
    )
    with pytest.raises(ControlPlaneError):
        verifier({**expected, field: value})
    with sqlite3.connect(store.path) as db:
        assert (
            db.execute("SELECT count(*) FROM workflow_approval_uses").fetchone()[0] == 0
        )


@pytest.mark.parametrize(
    "resolver",
    [
        lambda s, t: _operator(t, s),
        lambda s, t: _approver(t, "imposter"),
        lambda s, t: _approver("tenant-b", s),
        lambda s, t: None,
    ],
)
def test_workflow_approval_rechecks_current_identity_and_role(tmp_path, resolver):
    store, approval_id, expected = workflow_approval_setup(tmp_path)
    verifier = store.workflow_approval_verifier(
        _operator(), "tenant-a", approval_id, resolve_principal=resolver
    )
    with pytest.raises(ControlPlaneError):
        verifier(expected)


def test_workflow_approval_rejects_cross_tenant_and_missing_resolver(tmp_path):
    store, approval_id, expected = workflow_approval_setup(tmp_path)
    with pytest.raises(ControlPlaneError):
        store.workflow_approval_verifier(
            _operator(),
            "tenant-b",
            approval_id,
            resolve_principal=lambda s, t: _approver(t, s),
        )
    with pytest.raises(ControlPlaneError):
        store.workflow_approval_verifier(
            _operator(), "tenant-a", approval_id, resolve_principal=None
        )


def test_workflow_approval_corrupt_evidence_is_not_consumed(tmp_path):
    store, approval_id, expected = workflow_approval_setup(tmp_path)
    with sqlite3.connect(store.path) as db:
        db.execute("UPDATE evidence SET payload_json='null'")
    verifier = store.workflow_approval_verifier(
        _operator(),
        "tenant-a",
        approval_id,
        resolve_principal=lambda s, t: _approver(t, s),
    )
    with pytest.raises(ControlPlaneError) as caught:
        verifier(expected)
    assert caught.value.code == "E_APPROVAL_EVIDENCE"


def test_workflow_approval_concurrent_retry_records_one_consumption(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    store, approval_id, expected = workflow_approval_setup(tmp_path)

    def consume():
        reopened = EvidenceStore(store.path)
        verify = reopened.workflow_approval_verifier(
            _operator(),
            "tenant-a",
            approval_id,
            resolve_principal=lambda s, t: _approver(t, s),
        )
        return verify(expected)

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert list(workers.map(lambda _: consume(), range(2))) == [expected, expected]
    with sqlite3.connect(store.path) as db:
        assert (
            db.execute("SELECT count(*) FROM workflow_approval_uses").fetchone()[0] == 1
        )
        assert (
            db.execute(
                "SELECT count(*) FROM audit_events WHERE action='approval.workflow.consume'"
            ).fetchone()[0]
            == 1
        )


def test_workflow_approval_failed_audit_rolls_back_consumption(tmp_path, monkeypatch):
    store, approval_id, expected = workflow_approval_setup(tmp_path)
    original = store._audit

    def fail(*args, **kwargs):
        raise RuntimeError("interruption")

    monkeypatch.setattr(store, "_audit", fail)
    verify = store.workflow_approval_verifier(
        _operator(),
        "tenant-a",
        approval_id,
        resolve_principal=lambda s, t: _approver(t, s),
    )
    with pytest.raises(RuntimeError, match="interruption"):
        verify(expected)
    with sqlite3.connect(store.path) as db:
        assert (
            db.execute("SELECT count(*) FROM workflow_approval_uses").fetchone()[0] == 0
        )
    monkeypatch.setattr(store, "_audit", original)
    assert verify(expected) == expected


def test_workflow_approval_rejects_reused_fingerprint_and_revoked_role(tmp_path):
    store, approval_id, expected = workflow_approval_setup(tmp_path)
    verify = store.workflow_approval_verifier(
        _operator(),
        "tenant-a",
        approval_id,
        resolve_principal=lambda s, t: _approver(t, s),
    )
    assert verify(expected) == expected
    revoked = store.workflow_approval_verifier(
        _operator(),
        "tenant-a",
        approval_id,
        resolve_principal=lambda s, t: _operator(t, s),
    )
    with pytest.raises(ControlPlaneError) as caught:
        revoked(expected)
    assert caught.value.code == "E_ACTION_DENIED"
    with sqlite3.connect(store.path) as db:
        db.execute("UPDATE workflow_approval_uses SET fingerprint=?", ("c" * 64,))
    with pytest.raises(ControlPlaneError) as caught:
        verify(expected)
    assert caught.value.code == "E_APPROVAL_REPLAY"


def test_workflow_approval_changed_during_identity_resolution_is_fenced(tmp_path):
    store, approval_id, expected = workflow_approval_setup(tmp_path)

    def resolve(subject, tenant):
        with sqlite3.connect(store.path) as db:
            db.execute(
                "UPDATE approvals SET status='rejected' WHERE approval_id=?",
                (approval_id,),
            )
        return _approver(tenant, subject)

    verify = store.workflow_approval_verifier(
        _operator(), "tenant-a", approval_id, resolve_principal=resolve
    )
    with pytest.raises(ControlPlaneError) as caught:
        verify(expected)
    assert caught.value.code == "E_APPROVAL_CHANGED"
    with sqlite3.connect(store.path) as db:
        assert (
            db.execute("SELECT count(*) FROM workflow_approval_uses").fetchone()[0] == 0
        )


def test_live_activity_projects_current_stage_and_cooperative_stop(tmp_path):
    activity = LiveActivity(tmp_path, "run-123", "proof-review", 3)
    activity.start()
    activity.stage_started("forgeline", "verify-tests")

    current = activity_snapshot(tmp_path)
    assert current["available"] is True
    assert current["status"] == "active"
    assert current["current_stage"] == {
        "module": "forgeline",
        "stage": "verify-tests",
        "started_at": current["current_stage"]["started_at"],
    }
    assert current["elapsed_ms"] is not None

    result = request_stop(tmp_path)
    assert result["marker"] == "LIVE_ACTIVITY_STOP_REQUESTED"
    assert activity.heartbeat() is False

    activity.finish("halted", halted_at="forgeline:verify-tests")
    completed = activity_snapshot(tmp_path)
    assert completed["status"] == "halted"
    assert completed["halted_at"] == "forgeline:verify-tests"


def test_live_activity_marks_missing_heartbeats_stale_without_rewriting_receipt_state(
    tmp_path,
):
    activity = LiveActivity(tmp_path, "run-456", "sample", 1)
    activity.start()

    stale = activity_snapshot(tmp_path, stale_after_seconds=-1)
    assert stale["status"] == "stale"
    assert "LIVE_ACTIVITY_STALE" in stale["markers"]


PRD = """# Graph Runtime Fixture

## Actors
- Maintainer: owns the migration contract.

## Outcomes
- Preserve deterministic package behavior.

## Requirements
- REQ-COMPILE: The compiler must preserve deterministic package behavior.

## Acceptance
Scenario: Compile the migrated package
  Given a clean source tree
  When the package is compiled twice
  Then both artifact hashes are identical
"""


def _pipeline(tmp_path: Path, **budgets):
    tmp_path.mkdir(parents=True, exist_ok=True)
    prd = tmp_path / "PRD.md"
    prd.write_text(PRD, encoding="utf-8")
    graph = compile_product_prd(prd, tmp_path)
    slices = plan_value_slices(Path(graph["path"]), tmp_path)
    return create_mission(
        Path(slices["path"]),
        slices["slices"][0]["id"],
        tmp_path,
        "mission-owner",
        **budgets,
    )


def _receipt(tmp_path: Path, name: str, schema: str, mission_id: str, **values) -> Path:
    path = tmp_path / name
    path.write_text(
        json.dumps({"schema": schema, "mission_id": mission_id, **values}),
        encoding="utf-8",
    )
    return path


def _candidate_with_evidence(
    tmp_path: Path, name: str, mission: dict, diff_sha256: str, evidence_name: str
) -> Path:
    evidence = tmp_path / evidence_name
    evidence.write_text(f"evidence for {name}\n", encoding="utf-8")
    return _receipt(
        tmp_path,
        name,
        "factory.mission.candidate.v1",
        mission["id"],
        candidate={"diff_sha256": diff_sha256, "changed_paths": ["src/example.py"]},
        evidence=[
            {
                "path": evidence.name,
                "sha256": sha256(evidence.read_bytes()).hexdigest(),
                "kind": "test_result",
            }
        ],
    )


def _completion(tmp_path: Path, mission: dict, creator: str, verifier: str) -> Path:
    evidence = tmp_path / f"evidence-{creator}.json"
    evidence.write_text('{"passed":true}\n', encoding="utf-8")
    validation = tmp_path / f"validation-{creator}.json"
    validation.write_text(
        json.dumps(
            {
                "schema": "factory.mission.validation-input.v1",
                "creator_id": creator,
                "verifier_id": verifier,
                "verifier_context": [
                    "mission.json",
                    "candidate_diff",
                    "evidence_manifest",
                ],
                "adapter_attestation": {
                    "schema": "factory.verifier-attestation.v1",
                    "mission_digest": mission["mission_sha256"],
                    "contract_digest": "c" * 64,
                    "creator_id": creator,
                    "verifier_id": verifier,
                    "verifier_context": [
                        "mission.json",
                        "candidate_diff",
                        "evidence_manifest",
                    ],
                    "fresh_session": True,
                    "context_wall": "isolated",
                    "evidence_digest": "d" * 64,
                    "adapter_id": "test-adapter",
                },
                "criteria": [
                    {"id": item["id"], "passed": True, "evidence": [str(evidence)]}
                    for item in mission["completion_contract"]["criteria"]
                ],
            }
        ),
        encoding="utf-8",
    )
    return Path(close_mission(Path(mission["path"]), validation, tmp_path)["path"])


def test_mission_graph_history_returns_bound_ordered_events(tmp_path: Path):
    mission = _pipeline(tmp_path)
    initialized = init_mission_graph(Path(mission["path"]), tmp_path)

    history = mission_graph_history(Path(mission["path"]), tmp_path)

    assert history["schema"] == "factory.mission.graph.history.v1"
    assert history["mission_id"] == mission["id"]
    assert history["state"] == initialized["state"] == "planned"
    assert history["version"] == initialized["version"] == 0
    assert history["events"] == []
    assert history["chain_head"] == initialized["event_tip"]
    assert history["marker"] == "MISSION_GRAPH_HASH_CHAIN_BOUND"


@pytest.mark.parametrize("boundary", ["_thread", "_verify_chain"])
def test_mission_history_is_consistent_during_transition(
    tmp_path, monkeypatch, boundary
):
    from factoryline import mission_graph

    mission = _pipeline(tmp_path)
    path = Path(mission["path"])
    initial = init_mission_graph(path, tmp_path)
    approval = _approve(tmp_path, mission)
    original = getattr(mission_graph, boundary)

    def commit_after_read(*args):
        read = original(*args)
        monkeypatch.setattr(mission_graph, boundary, original)
        apply_mission_event(
            path, tmp_path, "approve", "mission-owner", "owner", "concurrent", approval
        )
        return read

    monkeypatch.setattr(mission_graph, boundary, commit_after_read)
    history = mission_graph_history(path, tmp_path)
    assert (history["version"], history["state"], history["chain_head"]) == (
        0,
        "planned",
        initial["event_tip"],
    )
    assert history["events"] == []
    after = mission_graph_history(path, tmp_path)
    assert after["version"] == 1 and after["state"] == "creator_running"
    (event,) = after["events"]
    assert event["event_sha256"] == after["chain_head"]


def _approve(tmp_path: Path, mission: dict) -> Path:
    return Path(
        decide_mission(
            Path(mission["path"]),
            tmp_path,
            owner="mission-owner",
            decision="approved_execution",
            rationale="The bounded plan is ready.",
        )["path"]
    )


def test_native_graph_rejects_legacy_claim_as_daily_completion(tmp_path: Path):
    import pytest
    from factoryline.mission_graph import MissionGraphError

    mission = _pipeline(tmp_path)
    initialized = init_mission_graph(Path(mission["path"]), tmp_path)
    assert initialized["state"] == "planned"
    assert initialized["marker"] == "MISSION_GRAPH_INITIALIZED"
    assert initialized["milestone_progress"]["total"] == len(
        mission["completion_contract"]["criteria"]
    )

    approved = apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "approve",
        "mission-owner",
        "owner",
        "approve-1",
        _approve(tmp_path, mission),
    )
    assert approved["state"] == "creator_running"
    candidate_1 = _candidate_with_evidence(
        tmp_path, "candidate-1.json", mission, "a" * 64, "candidate-1-evidence.txt"
    )
    apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "candidate_ready",
        "worker-1",
        "worker",
        "candidate-1",
        candidate_1,
    )
    failed = _receipt(
        tmp_path, "failed.json", "factory.mission.validation-failure.v1", mission["id"]
    )
    criterion_id = mission["completion_contract"]["criteria"][0]["id"]
    result = apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "validation_failed",
        "verifier-1",
        "validator",
        "failed-1",
        failed,
        {"criterion_id": criterion_id},
    )
    assert result["state"] == "correction_required"
    candidate_2 = _candidate_with_evidence(
        tmp_path, "candidate-2.json", mission, "b" * 64, "candidate-2-evidence.txt"
    )
    retry = tmp_path / ".factory" / "proof-deltas" / "retry.json"
    create_proof_delta(
        tmp_path,
        Path(mission["path"]),
        candidate_1,
        candidate_2,
        failed,
        criterion_id,
        retry,
    )
    result = apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "retry",
        "mission-owner",
        "owner",
        "retry-1",
        retry,
        {"fresh_context": True},
    )
    assert result["state"] == "creator_running"
    assert result["attempts"] == 2
    apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "candidate_ready",
        "worker-2",
        "worker",
        "candidate-2",
        candidate_2,
    )
    completion = _completion(tmp_path, mission, "worker-2", "verifier-2")
    with pytest.raises(MissionGraphError, match="integrity-valid but incomplete"):
        apply_mission_event(
            Path(mission["path"]),
            tmp_path,
            "validation_passed",
            "verifier-2",
            "validator",
            "passed-2",
            completion,
        )
    assert mission_graph_status(Path(mission["path"]), tmp_path)["state"] == (
        "independent_verification"
    )


def test_completion_gate_accepts_upstream_verified_complete_receipt(
    tmp_path, monkeypatch
):
    import factoryline.mission_graph as mission_graph

    mission = {"mission_sha256": "a" * 64}
    receipt = {
        "mission": {"mission_sha256": mission["mission_sha256"]},
        "verifier_id": "reviewer",
        "creator_id": "builder",
    }
    monkeypatch.setattr(
        mission_graph,
        "verify_mission_completion",
        lambda _path: {"valid": True, "complete": True, "errors": []},
    )
    mission_graph._completion_receipt(
        tmp_path / "completion.json", receipt, mission, "reviewer", "builder"
    )


def test_native_graph_rejects_replay_role_confusion_and_receipt_drift(tmp_path: Path):
    mission = _pipeline(tmp_path)
    decision = _approve(tmp_path, mission)
    first = apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "approve",
        "mission-owner",
        "owner",
        "same-key",
        decision,
    )
    duplicate = apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "approve",
        "mission-owner",
        "owner",
        "same-key",
        decision,
    )
    assert duplicate["marker"] == "MISSION_GRAPH_IDEMPOTENT"
    assert duplicate["version"] == first["version"]
    candidate = _receipt(
        tmp_path, "candidate.json", "factory.mission.candidate.v1", mission["id"]
    )
    with pytest.raises(MissionGraphError, match="MISSION_GRAPH_IDEMPOTENCY_CONFLICT"):
        apply_mission_event(
            Path(mission["path"]),
            tmp_path,
            "candidate_ready",
            "worker",
            "worker",
            "same-key",
            candidate,
        )
    apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "candidate_ready",
        "worker",
        "worker",
        "candidate",
        candidate,
    )
    failure = _receipt(
        tmp_path, "failure.json", "factory.mission.validation-failure.v1", mission["id"]
    )
    with pytest.raises(MissionGraphError, match="MISSION_GRAPH_VERIFIER_NOT_DISTINCT"):
        apply_mission_event(
            Path(mission["path"]),
            tmp_path,
            "validation_failed",
            "worker",
            "validator",
            "self-verify",
            failure,
            {"criterion_id": mission["completion_contract"]["criteria"][0]["id"]},
        )
    candidate.write_text(
        '{"schema":"factory.mission.candidate.v1","mission_id":"tampered"}',
        encoding="utf-8",
    )
    assert (
        verify_mission_graph(Path(mission["path"]), tmp_path)["marker"]
        == "MISSION_GRAPH_DRIFT"
    )


def test_native_budget_kill_switch_and_route_are_measured(tmp_path: Path):
    mission = _pipeline(tmp_path, max_cost_usd=1.0)
    apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "approve",
        "mission-owner",
        "owner",
        "approve",
        _approve(tmp_path, mission),
    )
    usage = _receipt(
        tmp_path,
        "usage.json",
        "factory.mission.usage.v1",
        mission["id"],
        evidence_class="measured",
        tokens=None,
        cost_usd=1.0,
        wall_seconds=2.0,
    )
    result = apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "usage_recorded",
        "worker",
        "worker",
        "usage",
        usage,
    )
    assert result["state"] == "budget_exhausted"
    assert result["marker"] == "MISSION_GRAPH_BUDGET_ENFORCED"
    candidate = _receipt(
        tmp_path, "candidate.json", "factory.mission.candidate.v1", mission["id"]
    )
    with pytest.raises(MissionGraphError, match="MISSION_GRAPH_TRANSITION_INVALID"):
        apply_mission_event(
            Path(mission["path"]),
            tmp_path,
            "candidate_ready",
            "worker",
            "worker",
            "candidate",
            candidate,
        )

    fresh = _pipeline(tmp_path / "route")
    route = recommend_mission_route(Path(fresh["path"]), tmp_path / "route", "high")
    assert route["tier"] == "frontier"
    assert route["provider_or_model"] is None
    assert route["marker"] == "MISSION_GRAPH_ROUTING_EXPLAINED"


def test_native_owner_can_pause_bind_a_plan_and_resume_fresh(tmp_path: Path):
    mission = _pipeline(tmp_path)
    apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "approve",
        "mission-owner",
        "owner",
        "approve",
        _approve(tmp_path, mission),
    )
    pause = _receipt(
        tmp_path, "pause.json", "factory.mission.human-interrupt.v1", mission["id"]
    )
    result = apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "pause",
        "mission-owner",
        "owner",
        "pause",
        pause,
    )
    assert result["state"] == "paused_for_review"
    plan = _receipt(
        tmp_path, "plan.json", "factory.mission.plan-revision.v1", mission["id"]
    )
    apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "plan_revised",
        "mission-owner",
        "owner",
        "plan",
        plan,
    )
    result = apply_mission_event(
        Path(mission["path"]),
        tmp_path,
        "resume",
        "mission-owner",
        "owner",
        "resume",
        plan,
        {"fresh_context": True},
    )
    assert result["state"] == "creator_running"
    assert result["creator_id"] is None
    assert result["plan_receipt"]["sha256"]
    exported = export_mission_graph(Path(mission["path"]), tmp_path)
    assert exported["marker"] == "MISSION_GRAPH_MERMAID_EXPORTED"
    assert Path(exported["path"]).is_file()


def test_langgraph_adapter_checkpoints_native_transition(tmp_path: Path):
    mission = _pipeline(tmp_path)
    doctor = langgraph_doctor()
    if not doctor["ready"]:
        pytest.skip("requires both langgraph and langgraph-checkpoint-sqlite")
    graph = build_langgraph_adapter(Path(mission["path"]), tmp_path)
    config = {"configurable": {"thread_id": mission["id"]}}
    result = graph.invoke(
        {
            "event": "approve",
            "actor": "mission-owner",
            "role": "owner",
            "idempotency_key": "langgraph-approve",
            "receipt_path": str(_approve(tmp_path, mission)),
            "payload": {},
        },
        config=config,
    )
    assert result["result"]["state"] == "creator_running"
    assert result["result"]["adapter_marker"] == "LANGGRAPH_ADAPTER_BOUND"
    assert graph.get_state(config).values["result"]["version"] == 1
    assert mission_graph_status(Path(mission["path"]), tmp_path)["version"] == 1


def _calibration_bundle(
    root: Path,
    *,
    case_labels: list[list[str]],
    predicted_labels: list[list[str]],
    annotations: list[list[list[str]]] | None = None,
    assignments: list[str] | None = None,
    predicted_at: str = "2026-10-11T00:00:00+00:00",
    abstain_predictions: bool = False,
) -> tuple[dict, dict[str, Path]]:
    source_dir = root / "src"
    source_dir.mkdir()
    source = source_dir / "sample.py"
    source.write_text("VALUE = 1\n", encoding="utf-8")
    for args in (
        ["init", "--quiet"],
        ["config", "user.name", "Calibration Test"],
        ["config", "user.email", "calibration@example.invalid"],
        ["add", "src/sample.py"],
        ["commit", "--quiet", "-m", "fixture"],
    ):
        subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)
    trace = build_audit_trace(
        root,
        changed_paths=["src/sample.py"],
        lane_states={"tests": "PASS"},
        steps=[
            {
                "step_id": "bound-source",
                "input": "sha256:" + hashlib.sha256(b"input").hexdigest(),
                "guard": "SOURCE_BOUND",
                "decision": "RECORD",
                "state": "PASS",
                "source_paths": ["src/sample.py"],
            }
        ],
    )
    bodies: dict[str, dict] = {
        "tool": {"version": "1"},
        "model": {"id": "review-model", "version": "1"},
        "prompt": {"version": "1", "template": "review"},
        "rubric": {"version": "1"},
        "policy": {"version": "1"},
    }
    identity_hashes = {
        role: hashlib.sha256(json.dumps(bodies[role]).encode("utf-8")).hexdigest()
        for role in ("model", "prompt", "rubric")
    }
    cases = []
    for index, _ in enumerate(case_labels):
        cases.append(
            {
                "case_id": f"case-{index}",
                "buggy_source": f"BUGGY_{index} = {index}\n",
                "fixed_source": f"FIXED_{index} = {index}\n",
                "judge_input": f"Review code sample {index}.",
            }
        )
    bodies["dataset"] = {
        "schema": "factory.judge-calibration.dataset.v1",
        "categories": ["risk"],
        "cases": cases,
    }
    split_names = assignments or ["holdout"] * len(cases)
    bodies["assignments"] = {
        "schema": "factory.judge-calibration.assignments.v1",
        "frozen_at": "2026-10-10T00:00:00+00:00",
        "splits": {f"case-{index}": split for index, split in enumerate(split_names)},
    }
    annotation_values = annotations or [[labels, labels] for labels in case_labels]
    annotation_rows = []
    for index, pair in enumerate(annotation_values):
        for annotator_id, labels in zip(("independent-a", "independent-b"), pair):
            annotation_rows.append(
                {
                    "case_id": f"case-{index}",
                    "annotator_id": annotator_id,
                    "labels": labels,
                    "abstained": False,
                }
            )
    bodies["annotations"] = {
        "schema": "factory.judge-calibration.annotations.v1",
        "annotators": ["independent-a", "independent-b"],
        "rows": annotation_rows,
    }
    judgments = []
    for index, labels in enumerate(predicted_labels):
        input_digest = hashlib.sha256(
            canonical_json(cases[index]["judge_input"])
        ).hexdigest()
        judgments.append(
            {
                "case_id": f"case-{index}",
                "predicted_at": predicted_at,
                "labels": [] if abstain_predictions else labels,
                "abstained": abstain_predictions,
                "input_sha256": input_digest,
                **{
                    f"{role}_sha256": digest for role, digest in identity_hashes.items()
                },
            }
        )
    bodies["judgments"] = {
        "schema": "factory.judge-calibration.judgments.v1",
        "rows": judgments,
    }
    bodies["adjudications"] = {
        "schema": "factory.judge-calibration.adjudications.v1",
        "rows": [
            {
                "case_id": f"case-{index}",
                "labels": labels,
                "abstained": False,
            }
            for index, labels in enumerate(case_labels)
        ],
    }
    paths = {"trace": root / "trace.json", "candidate": root / "candidate.json"}
    paths["trace"].write_text(json.dumps(trace), encoding="utf-8")
    paths["candidate"].write_text(json.dumps(trace["candidate"]), encoding="utf-8")
    artifact_paths: dict[str, Path] = {}
    artifact_descriptors = {}
    for role, body in bodies.items():
        path = root / f"{role}.json"
        path.write_text(json.dumps(body), encoding="utf-8")
        artifact_paths[role] = path
        artifact_descriptors[role] = {
            "path": path.name,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
    binding = {
        "schema": "factory.span-evaluation.binding-request.v1",
        "trace": {
            "path": paths["trace"].name,
            "sha256": hashlib.sha256(paths["trace"].read_bytes()).hexdigest(),
        },
        "candidate": {
            "path": paths["candidate"].name,
            "sha256": hashlib.sha256(paths["candidate"].read_bytes()).hexdigest(),
        },
        "sources": [
            {
                "path": "src/sample.py",
                "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            }
        ],
        "artifacts": artifact_descriptors,
        "applicability": {"model": "applicable"},
    }
    return binding, artifact_paths


def test_canary_promotes_only_after_policy_thresholds():
    good = evaluate_canary(
        artifact_digest="sha-good",
        environment="prod",
        metrics={"requests": 100, "error_rate": 0.0, "latency_p95_ms": 10},
    )
    assert good["decision"] == "PROMOTE"
    bad = evaluate_canary(
        artifact_digest="sha-bad",
        environment="prod",
        metrics={"requests": 100, "error_rate": 0.2, "latency_p95_ms": 10},
        previous_digest="sha-good",
        policy=CanaryPolicy(max_error_rate=0.01),
    )
    assert bad["decision"] == "ROLLBACK"
    receipt = rollback_receipt(
        bad, actor="release-manager", reason="error budget exceeded"
    )
    assert receipt["to_digest"] == "sha-good"


def test_telemetry_is_measured_and_errors_are_recorded():
    recorder = TelemetryRecorder("acme")
    with measured_span(recorder, "compile"):
        time.sleep(0.001)
    assert recorder.spans[0]["duration_ms"] >= 0
    with pytest.raises(RuntimeError):
        with measured_span(recorder, "failed"):
            raise RuntimeError("boom")
    assert recorder.spans[-1]["status"] == "ERROR"


def test_telemetry_nested_spans_retain_parent_and_snapshot_attributes():
    recorder = TelemetryRecorder("local")
    attributes = {"count": 1}
    with measured_span(recorder, "root") as root_id:
        with measured_span(recorder, "child", attributes=attributes):
            pass
    attributes["count"] = 9
    child, parent = recorder.spans
    assert child["parent_span_id"] == root_id == parent["span_id"]
    assert parent["parent_span_id"] is None
    assert child["attributes"] == {"count": 1}
    with measured_span(recorder, "next"):
        pass
    assert recorder.spans[-1]["parent_span_id"] is None


def test_telemetry_rejects_oversized_attributes_and_invalid_status():
    recorder = TelemetryRecorder("local")
    with pytest.raises(OperationsError, match="bound"):
        recorder.span("large", attributes={"data": "x" * 4096})
    with pytest.raises(OperationsError, match="status"):
        recorder.span("invalid", status="PASS")
    assert recorder.spans == []


def test_vulnerability_and_connector_outputs_are_digest_bound_and_redacted():
    response = vulnerability_response(
        vulnerability="CVE-1",
        severity="high",
        components=["pkg-a"],
        actions=["patch", "notify"],
    )
    assert response["severity"] == "HIGH" and response["response_sha256"]
    event = connector_event(
        target="siem",
        event_type="vulnerability.opened",
        tenant_id="acme",
        subject_digest="a" * 64,
        attributes={"severity": "HIGH"},
    )
    assert event["disclosure"] == "metadata-only"
    assert "raw_evidence" not in event
    with pytest.raises(OperationsError) as error:
        connector_event(
            target="email", event_type="x", tenant_id="acme", subject_digest="a"
        )
    assert error.value.code == "E_CONNECTOR_TARGET"


def test_judge_calibration_reports_confusion_per_split_and_raw_agreement(
    tmp_path: Path,
):
    truth = [["risk"], ["risk"], [], []]
    binding, _ = _calibration_bundle(
        tmp_path,
        case_labels=truth,
        predicted_labels=[["risk"], [], ["risk"], []],
        annotations=[[["risk"], ["risk"]], [["risk"], []], [[], []], [[], []]],
        assignments=["train", "dev", "holdout", "holdout"],
    )

    result = evaluate_judge_calibration(tmp_path, binding)

    assert result["state"] == "OBSERVED_LOCAL_METRICS"
    overall = result["per_category"]["risk"]["overall"]
    assert (overall["tp"], overall["fp"], overall["fn"], overall["tn"]) == (1, 1, 1, 1)
    assert result["split_sizes"] == {"train": 1, "dev": 1, "holdout": 2}
    assert result["per_category"]["risk"]["by_split"]["holdout"]["fp"] == 1
    assert result["per_category"]["risk"]["by_split"]["holdout"]["tn"] == 1
    assert result["raw_annotator_agreement"]["agreement"] == 0.75
    assert result["raw_annotator_agreement"]["cohen_kappa"] == 0.5
    assert result["human_adjudication_disagreements"] == ["case-1"]
    assert result["independence"] == "UNVERIFIED"
    assert result["judge_input_deidentification"] == "UNVERIFIED"
    assert result["holdout_input_exposure"] == "UNVERIFIED"
    assert result["authority"] == "none"
    receipt = {
        key: value for key, value in result.items() if key != "evaluation_sha256"
    }
    assert (
        result["evaluation_sha256"]
        == hashlib.sha256(canonical_json(receipt)).hexdigest()
    )


def test_judge_calibration_empty_negative_labels_and_all_abstentions_are_undefined(
    tmp_path: Path,
):
    binding, _ = _calibration_bundle(
        tmp_path,
        case_labels=[[], []],
        predicted_labels=[[], []],
        abstain_predictions=True,
    )

    result = evaluate_judge_calibration(tmp_path, binding)
    metrics = result["per_category"]["risk"]["overall"]

    assert result["state"] == "OBSERVED_LOCAL_METRICS"
    assert metrics["eligible"] == 2
    assert metrics["judged"] == 0
    assert metrics["coverage"] == 0
    assert metrics["abstentions"] == 2
    assert metrics["positive_abstentions"] == 0
    assert metrics["negative_abstentions"] == 2
    assert metrics["recall"] is None and metrics["precision"] is None
    assert result["raw_annotator_agreement"]["cohen_kappa"] is None
    assert (
        result["raw_annotator_agreement"]["kappa_undefined_reason"] == "constant_labels"
    )


def test_judge_calibration_rejects_cross_split_duplicate_evidence(tmp_path: Path):
    binding, paths = _calibration_bundle(
        tmp_path,
        case_labels=[["risk"], []],
        predicted_labels=[["risk"], []],
        assignments=["train", "holdout"],
    )
    dataset_path = paths["dataset"]
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    dataset["cases"][1]["buggy_source"] = dataset["cases"][0]["buggy_source"]
    dataset_path.write_text(json.dumps(dataset), encoding="utf-8")
    binding["artifacts"]["dataset"]["sha256"] = hashlib.sha256(
        dataset_path.read_bytes()
    ).hexdigest()

    result = evaluate_judge_calibration(tmp_path, binding)

    assert result["state"] == "INCOMPLETE"
    assert result["code"] == "E_CALIBRATION_CROSS_SPLIT_DUPLICATE"


def test_judge_calibration_rejects_prediction_before_split_freeze(tmp_path: Path):
    binding, _ = _calibration_bundle(
        tmp_path,
        case_labels=[["risk"]],
        predicted_labels=[["risk"]],
        predicted_at="2026-10-09T00:00:00+00:00",
    )

    result = evaluate_judge_calibration(tmp_path, binding)

    assert result["state"] == "INCOMPLETE"
    assert result["code"] == "E_CALIBRATION_SPLIT_NOT_FROZEN"


def test_judge_calibration_preserves_low_human_agreement_and_constant_kappa_reason(
    tmp_path: Path,
):
    binding, _ = _calibration_bundle(
        tmp_path,
        case_labels=[["risk"], []],
        predicted_labels=[["risk"], []],
        annotations=[[["risk"], []], [["risk"], []]],
    )
    result = evaluate_judge_calibration(tmp_path, binding)
    assert result["raw_annotator_agreement"]["agreement"] == 0
    assert result["raw_annotator_agreement"]["cohen_kappa"] == 0
    assert result["adjudicated_labels"] == [
        {"case_id": "case-0", "labels": ["risk"], "abstained": False},
        {"case_id": "case-1", "labels": [], "abstained": False},
    ]

    constant_root = tmp_path / "constant"
    constant_root.mkdir()
    constant_binding, _ = _calibration_bundle(
        constant_root,
        case_labels=[["risk"], ["risk"]],
        predicted_labels=[["risk"], ["risk"]],
    )
    constant = evaluate_judge_calibration(constant_root, constant_binding)
    assert constant["raw_annotator_agreement"]["cohen_kappa"] is None
    assert (
        constant["raw_annotator_agreement"]["kappa_undefined_reason"]
        == "constant_labels"
    )
    assert constant["independence"] == "UNVERIFIED"


def test_judge_calibration_rejects_stale_bound_artifact_bytes(tmp_path: Path):
    binding, paths = _calibration_bundle(
        tmp_path,
        case_labels=[["risk"]],
        predicted_labels=[["risk"]],
    )
    assignments = paths["assignments"]
    body = json.loads(assignments.read_text(encoding="utf-8"))
    body["splits"]["case-0"] = "train"
    assignments.write_text(json.dumps(body), encoding="utf-8")

    result = evaluate_judge_calibration(tmp_path, binding)

    assert result["state"] == "INCOMPLETE"
    assert result["errors"][0]["code"] == "TRACE_UNBOUND"


@pytest.mark.parametrize("role", ["model", "prompt", "rubric"])
def test_judge_calibration_rejects_prediction_identity_mismatch(
    tmp_path: Path, role: str
):
    binding, paths = _calibration_bundle(
        tmp_path,
        case_labels=[["risk"]],
        predicted_labels=[["risk"]],
    )
    judgments_path = paths["judgments"]
    judgments = json.loads(judgments_path.read_text(encoding="utf-8"))
    judgments["rows"][0][f"{role}_sha256"] = "0" * 64
    judgments_path.write_text(json.dumps(judgments), encoding="utf-8")
    binding["artifacts"]["judgments"]["sha256"] = hashlib.sha256(
        judgments_path.read_bytes()
    ).hexdigest()

    result = evaluate_judge_calibration(tmp_path, binding)

    assert result["state"] == "INCOMPLETE"
    assert result["code"] == "E_CALIBRATION_ARTIFACT_BINDING"


def _sampling_bundle(root):
    from test_analysis_evidence import _span_fixture

    request, _ = _span_fixture(root)
    binding = request["binding_request"]
    policy = {
        "schema": "factory.trace-sampling-policy.v1",
        "seed": "fixed-seed",
        "fractions": {"low": 1, "medium": 1, "high": 1},
        "max_cost_usd": 1,
        "max_latency_ms": 1000,
        "approval_reference": "approved-policy",
    }
    rows = [
        {
            "schema": "factory.trace-sampling-observation.v1",
            "trace_id": f"trace-{i}",
            "trace_sha256": hashlib.sha256(str(i).encode()).hexdigest(),
            "risk": risk,
            "estimated_cost_usd": 0.1,
            "estimated_latency_ms": 10,
            "actual_cost_usd": 0.1,
            "actual_latency_ms": 10,
            "scored": True,
        }
        for i, risk in enumerate(("low", "medium", "high"))
    ]
    population = {
        "schema": "factory.trace-sampling-population.v1",
        "window_id": "window-1",
        "eligible_count": 3,
        "traces": rows,
    }
    return binding, {"policy": policy, "sampling": population}


def _sampling_write(root, binding, bodies):
    for role, body in bodies.items():
        raw = canonical_json(body)
        (root / f"{role}.json").write_bytes(raw)
        binding["artifacts"][role] = {
            "path": f"{role}.json",
            "sha256": hashlib.sha256(raw).hexdigest(),
        }


def test_sampling_real_bound_population_preserves_denominators(tmp_path):
    from factoryline.operations import evaluate_trace_sampling

    binding, bodies = _sampling_bundle(tmp_path)
    _sampling_write(tmp_path, binding, bodies)
    result = evaluate_trace_sampling(tmp_path, binding)
    assert result["state"] == "OBSERVED_LOCAL_METRICS"
    assert (
        result["eligible"],
        result["selected"],
        result["scored"],
        result["unscored"],
    ) == (3, 3, 3, 0)
    assert all(
        item == {"eligible": 1, "scored": 1} for item in result["by_risk"].values()
    )
    assert result["population_completeness"] == "UNVERIFIED_OUTSIDE_SUPPLIED_WINDOW"
    assert result["authority"] == "none"


@pytest.mark.parametrize(
    "mutation,state",
    [
        ("denominator", "INCOMPLETE"),
        ("duplicate", "INCOMPLETE"),
        ("unknown", "INCOMPLETE"),
        ("budget", "FAIL"),
        ("overspend", "FAIL"),
        ("unscored", "INCOMPLETE"),
        ("unscored_overspend", "FAIL"),
    ],
)
def test_sampling_rejects_missing_usage_or_budget_bypass(tmp_path, mutation, state):
    from factoryline.operations import evaluate_trace_sampling

    binding, bodies = _sampling_bundle(tmp_path)
    population, policy = bodies["sampling"], bodies["policy"]
    if mutation == "denominator":
        population["eligible_count"] = 4
    elif mutation == "duplicate":
        population["traces"][1]["trace_id"] = "trace-0"
    elif mutation == "unknown":
        population["traces"][0]["actual_cost_usd"] = None
    elif mutation == "budget":
        policy["max_cost_usd"] = 0
    elif mutation == "overspend":
        population["traces"][0]["actual_cost_usd"] = 2
    elif mutation == "unscored_overspend":
        population["traces"][0]["actual_cost_usd"] = 2
        population["traces"][0]["scored"] = False
    else:
        population["traces"][0]["scored"] = False
    _sampling_write(tmp_path, binding, bodies)
    result = evaluate_trace_sampling(tmp_path, binding)
    assert result["state"] == state
    assert result["next_actions"]


def _rollout_bundle(root):
    from test_analysis_evidence import _span_fixture

    request, _ = _span_fixture(root)
    binding = request["binding_request"]
    commit = json.loads((root / "candidate.json").read_text())["commit"]
    bodies = {}
    for role, before, after in (
        ("deployment_control", "STAGED", "RUNNING"),
        ("killswitch_control", "ENABLED", "DISABLED"),
        ("rollback_control", "CANDIDATE", "BASELINE"),
    ):
        bodies[role] = {
            "schema": "factory.rollout-control-observation.v1",
            "control": role,
            "target": "authorized-staging",
            "candidate_commit": commit,
            "observed_at": "2026-10-12T10:10:00Z",
            "before": before,
            "after": after,
            "evidence_sha256": binding["sources"][0]["sha256"],
        }
    _sampling_write(root, binding, bodies)
    bodies["rollout"] = {
        "schema": "factory.rollout-evidence.v1",
        "mode": "live",
        "target": "authorized-staging",
        "candidate_commit": commit,
        "window_start": "2026-10-12T10:00:00Z",
        "window_end": "2026-10-12T11:00:00Z",
        "controls": {role: binding["artifacts"][role]["sha256"] for role in bodies},
        "randomization": None,
    }
    return binding, bodies


def test_rollout_evidence_bound_controls_do_not_authorize_promotion(tmp_path):
    from factoryline.operations import evaluate_rollout_evidence

    binding, bodies = _rollout_bundle(tmp_path)
    _sampling_write(tmp_path, binding, bodies)
    result = evaluate_rollout_evidence(tmp_path, binding)
    assert result["state"] == "OBSERVED_LOCAL_CONTROLS"
    assert result["randomization"] is None
    assert not result["promotion_authorized"]
    assert result["producer_authenticity"] == "UNVERIFIED"


@pytest.mark.parametrize(
    "mutation", ["offline", "target", "missing", "transition", "outside", "unbound"]
)
def test_rollout_evidence_rejects_missing_stale_or_offline_controls(tmp_path, mutation):
    from factoryline.operations import evaluate_rollout_evidence

    binding, bodies = _rollout_bundle(tmp_path)
    rollout, kill = bodies["rollout"], bodies["killswitch_control"]
    if mutation == "offline":
        rollout["mode"] = "replay"
    elif mutation == "target":
        kill["target"] = "different-target"
    elif mutation == "missing":
        rollout["controls"].pop("rollback_control")
    elif mutation == "transition":
        kill["after"] = "ENABLED"
    elif mutation == "outside":
        kill["observed_at"] = "2026-10-12T12:00:00Z"
    else:
        kill["evidence_sha256"] = "a" * 64
    _sampling_write(tmp_path, binding, bodies)
    if mutation not in {"offline", "missing"}:
        rollout["controls"]["killswitch_control"] = binding["artifacts"][
            "killswitch_control"
        ]["sha256"]
        _sampling_write(tmp_path, binding, bodies)
    assert evaluate_rollout_evidence(tmp_path, binding)["state"] == "INCOMPLETE"


def test_rollout_evidence_randomization_requires_sticky_unique_assignments():
    from factoryline.operations import _rollout_assignment, OperationsError

    seed = "cohort-seed"
    rows = []
    for index in range(100):
        unit = hashlib.sha256(str(index).encode()).hexdigest()
        rank = (
            int(hashlib.sha256(canonical_json([seed, unit])).hexdigest(), 16) / 2**256
        )
        rows.append(
            {"unit_sha256": unit, "arm": "treatment" if rank < 0.5 else "control"}
        )
    body = {
        "schema": "factory.rollout-randomization.v1",
        "seed": seed,
        "treatment_fraction": 0.5,
        "srm_alpha": 0.01,
        "assignments": rows,
    }
    result = _rollout_assignment(body)
    assert result["units"] == 100
    assert result["statistical_power"] is None
    rows[0]["arm"] = "control" if rows[0]["arm"] == "treatment" else "treatment"
    with pytest.raises(OperationsError):
        _rollout_assignment(body)


def test_fleet_empty_index_must_still_be_empty(tmp_path, monkeypatch):
    import time

    from factoryline import continuous_controls as api, repo_coordination

    empty = {"head": "a" * 40, "paths": [], "change_sha256": "b" * 64}
    snapshots = iter([empty, dict(empty, paths=["late.py"], change_sha256="c" * 64)])
    monkeypatch.setattr(
        repo_coordination, "_check_snapshot", lambda *_: next(snapshots)
    )
    row = api._fleet_check_project(tmp_path, time.monotonic() + 30, {"path": "."})
    assert row["verdict"] == "INCOMPLETE"
    assert row["error_code"] == "E_FLEET_INPUT_DRIFT"


@pytest.mark.parametrize("resume", [False, True])
def test_fleet_finalization_cannot_outlive_budget(tmp_path, monkeypatch, resume):
    from types import SimpleNamespace

    from factoryline import continuous_controls as api

    root = tmp_path / "project"
    key = tmp_path / "state.key"
    key.write_bytes(bytes(range(32)))
    _write(
        root / "controls/fleet.json",
        {
            "schema": api.FLEET_SCHEMA,
            "repositories": [{"id": "app", "path": ".", "policy": "policy.json"}],
        },
    )
    clock = [0]
    monkeypatch.setattr(api, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(api, "_fleet_queue_runtime", lambda *_: "a" * 64)
    monkeypatch.setattr(
        api, "_fleet_check_project", lambda *_: {"id": "app", "verdict": "NO_CHANGES"}
    )
    action = "_fleet_queue_save" if resume else "_check_fleet_manifest"
    original = getattr(api, action)

    def expire(*args):
        original(*args)
        if not resume or args[-1]["history"]:
            clock[0] = 30

    monkeypatch.setattr(api, action, expire)
    with pytest.raises(ControlsError) as err:
        api.fleet_check(root, budget=30, state_key=str(key) if resume else None)
    assert err.value.code == "E_FLEET_DEADLINE"
    if resume:
        assert api.fleet_history(root, "controls/fleet.json", key)["checkpointed"] == 1


@pytest.mark.parametrize("resume", [False, True])
def test_fleet_manifest_drift_blocks_results(tmp_path, monkeypatch, resume):
    from factoryline import continuous_controls as api

    root = tmp_path / "project"
    path = root / "controls/fleet.json"
    key = tmp_path / "state.key"
    key.write_bytes(bytes(range(32)))
    doc = {
        "schema": api.FLEET_SCHEMA,
        "repositories": [{"id": "app", "path": ".", "policy": "policy.json"}],
    }
    _write(path, doc)
    monkeypatch.setattr(api, "_fleet_queue_runtime", lambda *_: "a" * 64)

    def changed(_, deadline, project, checkpoint=None):
        _write(path, {**doc, "baseline_controls": ["new"]})
        return dict(project, verdict="INCOMPLETE")

    monkeypatch.setattr(api, "_fleet_check_project", changed)
    with pytest.raises(ControlsError) as err:
        api.fleet_check(root, state_key=str(key) if resume else None)
    assert err.value.code == "E_FLEET_INPUT_DRIFT"


# Consolidated tests from tests/test_continuity.py


def _release_contract_fixture(
    root, feature, required_stages, *, path=None, sources=(), candidate=None
):
    from factoryline.oracle_firewall import capture_intent_handoff, seal_oracle_contract
    from factoryline.release_contract import _sha

    agent = {
        "schema": "factory.agent-identity.v1",
        "subject": "release-owner",
        "provider": "local",
        "model": "test-reviewer",
    }
    brief = root / "brief.md"
    brief.write_text("Keep each required release gate traceable.", encoding="utf-8")
    handoff = capture_intent_handoff(
        root,
        brief,
        agent,
        "release",
        Path(f".factory/oracles/handoffs/{feature}.json"),
    )

    def rule(identifier, statement, **extra):
        return {
            "id": identifier,
            "statement": statement,
            "origin": "human_confirmed",
            "effect": "blocking",
            "source_id": "original-intent",
            "critical": True,
            **extra,
        }

    oracle_input = {
        "schema": "factory.oracle-contract-input.v1",
        "id": f"release-{feature}",
        "version": 1,
        "approved_by": "Release Owner",
        "approval_rationale": "A human reviewed the release boundary.",
        "scope_paths": ["."],
        "handoff": handoff["path"],
        "sources": list(sources),
        "requirements": [rule("intent", "Preserve the approved intent.")],
        "forbidden_behaviors": [rule("weaken", "Do not weaken a required gate.")],
        "gates": [
            rule(
                "proof",
                "A proof receipt is required.",
                comparison="present",
                value=True,
            )
        ],
        "exceptions": [
            {
                "id": "note",
                "statement": "A future policy note remains advisory.",
                "origin": "human_confirmed",
                "effect": "advisory",
                "source_id": "original-intent",
                "critical": False,
            }
        ],
        "negative_cases": [rule("negative", "A missing receipt cannot pass.")],
        "invariants": [rule("bound", "Evidence stays bound to this feature.")],
        "tests": [
            rule(
                "test",
                "The required proof test must run.",
                path="tests/test_release.py",
            )
        ],
    }
    source = root / "oracle-input.json"
    source.write_text(json.dumps(oracle_input), encoding="utf-8")
    oracle_path = Path(
        seal_oracle_contract(
            root, source, Path(f".factory/oracles/contracts/{feature}.json")
        )["path"]
    )
    oracle = json.loads((root / oracle_path).read_text(encoding="utf-8"))
    core = {
        "schema": "factory.release-contract.v1",
        "feature": feature,
        "oracle_contract": oracle_path.as_posix(),
        "oracle_contract_sha256": oracle["contract_sha256"],
        "required_stages": required_stages,
        "approved_by": "Release Owner",
    }
    if candidate is not None:
        core["candidate"] = candidate
    contract = {**core, "policy_digest": _sha(core)}
    destination = path or root / "custom" / f"{feature}.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(contract), encoding="utf-8")
    return destination, contract


@pytest.fixture
def package_intent(tmp_path):
    import subprocess

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q")
    (tmp_path / "app.py").write_text("print(1)\n", encoding="utf-8")
    git("add", "app.py")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=cf@example.invalid",
        "commit",
        "-qm",
        "app",
    )
    candidate = {"source_commit": git("rev-parse", "HEAD"), "source_version": "1.2.3"}
    package = tmp_path / "boardroom.aab"
    package.write_bytes(b"verified candidate artifact")
    manifest = tmp_path / "package.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "factory.release-package.v1",
                "candidate": candidate,
                "package": {
                    "path": package.name,
                    "sha256": hashlib.sha256(package.read_bytes()).hexdigest(),
                },
            }
        ),
        encoding="utf-8",
    )
    contract, _ = _release_contract_fixture(
        tmp_path,
        "feature",
        ["specline:strict"],
        candidate=candidate,
        sources=[
            {
                "id": "release-package",
                "origin": "human_confirmed",
                "path": manifest.name,
            }
        ],
    )
    directory = tmp_path / ".factory/continuation/feature"
    return contract, package, directory


def test_persisted_package_waits_and_resumes_exact_verified_intent(
    tmp_path, monkeypatch, capsys, package_intent
):
    from factoryline.cli import main
    from factoryline.continuation import persist_release_intent, persisted_intent_view

    contract, package, directory = package_intent
    run_id = "b" * 32
    phase = ["waiting_for_human", "completed"]
    artifact_bytes = package.read_bytes()
    package.unlink()

    def assembly(root, feature, *, release_contract_path):
        assert release_contract_path == contract
        competing = persist_release_intent(root, feature)
        assert competing["status"] == "BLOCKED" and "busy" in competing["detail"]
        status = phase.pop(0)
        if status == "completed":
            package.write_bytes(artifact_bytes)
        return {
            "status": status,
            "run_id": run_id,
            "paused_at": "architecture_approval",
        }

    def strict_release(root, feature, **args):
        assert args == {
            "strict_release": True,
            "release_contract_path": contract,
            "sequence_run_id": run_id,
        }
        return {
            "release_ready": True,
            "release_contract": json.loads(contract.read_text(encoding="utf-8")),
            "sequence": {"ok": True, "stages": [{"receipt_sha256": "c" * 64}]},
        }

    monkeypatch.setattr("factoryline.continuation.continue_assembly", assembly)
    monkeypatch.setattr("factoryline.verification.verify_feature", strict_release)
    argv = [
        "continue",
        "feature",
        "--persist-intent",
        "--root",
        str(tmp_path),
        "--summary-json",
    ]
    assert (
        main([*argv, "--release-contract", str(contract), "--package", str(package)])
        == 3
    )
    waiting = json.loads(capsys.readouterr().out)
    assert waiting["status"] == "WAITING_FOR_HUMAN"
    assert waiting["checkpoint"] == "architecture_approval"
    assert waiting["resume_argv"] == [
        "factory",
        "continue",
        "feature",
        "--persist-intent",
    ]
    assert (
        persisted_intent_view(tmp_path, "feature")["checkpoint"]
        == "architecture_approval"
    )
    assert persisted_intent_view(tmp_path, "feature")["run_id"] == run_id
    from factoryline.live_activity import LiveActivity
    from factoryline.studio import _ActivityHandler

    active = LiveActivity(tmp_path, run_id, "feature", 1)
    active.start()
    active.finish("waiting_for_human", paused_at="architecture_approval")
    status = _ActivityHandler._package_status(None, tmp_path)
    assert status["checkpoint"] == "architecture_approval"
    assert status["status"] == "WAITING_FOR_HUMAN"
    assert "resume_argv" not in status and "package" not in status
    assert not (directory / "deliverable").exists()

    assert main(argv) == 0
    ready = json.loads(capsys.readouterr().out)
    delivered = tmp_path / ready["package"]
    assert ready["status"] == "LOCAL_PACKAGE_READY"
    assert delivered.read_bytes() == package.read_bytes()
    assert json.loads((directory / "package-receipt.json").read_text()) == ready
    view = persisted_intent_view(tmp_path, "feature")
    assert view["package_sha256"] == ready["package_sha256"]
    assert view["sequence_receipts_sha256"] == ready["sequence_receipts_sha256"]
    assert "package" not in view
    assert (
        main(
            [
                "continue",
                "feature",
                "--root",
                str(tmp_path),
                "--intent-status",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out) == view
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out) == ready

    delivered.write_bytes(b"different release")
    assert persisted_intent_view(tmp_path, "feature") is None
    assert main(argv) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "BLOCKED"
    assert delivered.read_bytes() == b"different release"


def test_persisted_package_blocks_incomplete_release_and_changed_inputs(
    tmp_path, monkeypatch, package_intent
):
    from factoryline.continuation import persist_release_intent, persisted_intent_view

    contract, package, directory = package_intent
    calls = []

    def assembly(*args, **kwargs):
        calls.append(1)
        return {"status": "completed", "run_id": "b" * 32}

    monkeypatch.setattr("factoryline.continuation.continue_assembly", assembly)
    result = persist_release_intent(tmp_path, "feature", contract, package)
    assert result["status"] == "BLOCKED"
    assert "strict release" in result["detail"]
    assert "SEQUENCE_PLAN_MISSING" in result["detail"]
    assert not (directory / "completed-run.json").exists()
    assert (directory / "intent.json").is_file()
    assert not (directory / "deliverable").exists()

    copied_contract = contract.with_name("copied.json")
    copied_contract.write_bytes(contract.read_bytes())
    assert (
        persist_release_intent(tmp_path, "feature", copied_contract)["status"]
        == "BLOCKED"
    )
    alias = package.with_name("other.aab")
    alias.write_bytes(package.read_bytes())
    assert (
        persist_release_intent(tmp_path, "feature", package=alias)["status"]
        == "BLOCKED"
    )
    alias.unlink()
    try:
        alias.symlink_to(package)
    except OSError:
        pass
    else:
        result = persist_release_intent(tmp_path, "feature", package=alias)
        assert result["status"] == "BLOCKED" and "symbolic links" in result["detail"]
    package.write_bytes(b"different release")
    assert persist_release_intent(tmp_path, "feature")["status"] == "BLOCKED"
    assert persisted_intent_view(tmp_path, "feature") is None
    package.unlink()
    assert persist_release_intent(tmp_path, "feature")["status"] == "BLOCKED"
    assert calls == [1]


def test_persisted_package_rejects_missing_oracle_before_assembly(
    tmp_path, monkeypatch, package_intent
):
    from factoryline.continuation import persist_release_intent

    contract, package, directory = package_intent
    declared = json.loads(contract.read_text(encoding="utf-8"))
    (tmp_path / declared["oracle_contract"]).unlink()
    monkeypatch.setattr(
        "factoryline.continuation.continue_assembly",
        lambda *args, **kwargs: pytest.fail(
            "missing Oracle must block before Assembly"
        ),
    )
    assert (
        persist_release_intent(tmp_path, "feature", contract, package)["status"]
        == "BLOCKED"
    )
    assert not (directory / "intent.json").exists()


@pytest.mark.parametrize("staged", [True, False])
def test_persisted_package_refuses_dirty_candidate(tmp_path, package_intent, staged):
    import subprocess
    from factoryline.continuation import persist_release_intent

    contract, package, directory = package_intent
    (tmp_path / "app.py").write_text("print(2)\n", encoding="utf-8")
    if staged:
        subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    result = persist_release_intent(tmp_path, "feature", contract, package)
    assert result["status"] == "BLOCKED" and "tracked" in result["detail"]
    assert not (directory / "intent.json").exists()


def test_persisted_package_retries_delivery_from_completed_run(
    tmp_path, monkeypatch, package_intent
):
    from factoryline.continuation import persist_release_intent, persisted_intent_view

    contract, package, directory = package_intent
    artifact = package.read_bytes()
    package.unlink()
    run_id = "b" * 32
    monkeypatch.setattr(
        "factoryline.continuation.continue_assembly",
        lambda *args, **kwargs: {"status": "completed", "run_id": run_id},
    )
    monkeypatch.setattr(
        "factoryline.continuation._strict_package_evidence", lambda *args: "c" * 64
    )
    result = persist_release_intent(tmp_path, "feature", contract, package)
    assert result["status"] == "BLOCKED" and result["run_id"] == run_id
    assert (directory / "completed-run.json").exists()
    assert not (directory / "deliverable").exists()
    package.write_bytes(artifact)
    with monkeypatch.context() as drift:
        drift.setattr(
            "factoryline.continuation._strict_package_evidence", lambda *args: "d" * 64
        )
        changed = persist_release_intent(tmp_path, "feature")
        assert (
            changed["status"] == "BLOCKED" and "sequence changed" in changed["detail"]
        )
        assert not (directory / "deliverable").exists()
    monkeypatch.setattr(
        "factoryline.continuation.continue_assembly",
        lambda *args, **kwargs: pytest.fail("retry must reuse completed Assembly run"),
    )
    result = persist_release_intent(tmp_path, "feature")
    assert result["status"] == "LOCAL_PACKAGE_READY" and result["run_id"] == run_id
    checkpoint = directory / "completed-run.json"
    original = checkpoint.read_bytes()
    checkpoint.unlink()
    assert persisted_intent_view(tmp_path, "feature") is None
    assert persist_release_intent(tmp_path, "feature")["status"] == "BLOCKED"
    checkpoint.write_bytes(original)
    assert persist_release_intent(tmp_path, "feature") == result


def _pause_custom_contract(tmp_path, monkeypatch):
    from factoryline.assembly import assemble

    feature = "feature"
    contract_path, _ = _release_contract_fixture(tmp_path, feature, ["specline:strict"])
    modules = [
        ModuleStatus(name, name, True, "test")
        for name in ("specline", "forgeline", "hsf", "prestige")
    ]
    monkeypatch.setattr("factoryline.assembly.detect", lambda: modules)
    calls = []

    def run_cli(*args, **kwargs):
        calls.append(args)
        return True, ""

    monkeypatch.setattr("factoryline.assembly.run_cli", run_cli)
    (tmp_path / "specs").mkdir(exist_ok=True)
    (tmp_path / "context").mkdir(
        exist_ok=True
    )  # an initialised SpecLine project: bootstrap runs only `new`
    (tmp_path / "context" / "PROGRESS.md").write_text("# Progress\n", encoding="utf-8")
    report = assemble(
        tmp_path, feature, release_contract_path=Path("custom/feature.json")
    )
    assert report["paused_at"] == "author_spec"
    return contract_path, calls


def test_feature_inference_requires_exactly_one_candidate(tmp_path):
    with pytest.raises(ContinuationError) as error:
        resolve_feature(tmp_path, None)
    assert error.value.code == "FEATURE_SELECTION_REQUIRED"
    (tmp_path / "specs").mkdir(exist_ok=True)
    (tmp_path / "specs" / "only.md").write_text("# only", encoding="utf-8")
    assert resolve_feature(tmp_path, None) == ("only", True)
    (tmp_path / "specs" / "other.md").write_text("# other", encoding="utf-8")
    with pytest.raises(ContinuationError) as error:
        resolve_feature(tmp_path, None)
    assert error.value.candidates == ["only", "other"]


def test_assembly_and_resume_share_nested_and_legacy_contract_resolution(tmp_path):
    from factoryline.contract import _ssat_contract

    nested = tmp_path / "specs" / "ssat" / "feature.ssat.yaml"
    nested.parent.mkdir(parents=True)
    legacy = tmp_path / "feature.ssat.yaml"
    canonical = tmp_path / "specs" / legacy.name
    for candidate in (legacy, nested, canonical):
        candidate.write_text("schema: x", encoding="utf-8")
        assert resolve_ssat(tmp_path, "feature") == candidate
        assert _ssat_contract(tmp_path, "feature") == candidate
    assert resolve_ssat(tmp_path, "feat") is None


def test_ssat_resolution_prefers_specs_and_never_fuzzy_matches(tmp_path):
    (tmp_path / "specs").mkdir()
    expected = tmp_path / "specs" / "feature.ssat.yaml"
    expected.write_text("schema: x", encoding="utf-8")
    (tmp_path / "feature-old.ssat.yaml").write_text("schema: wrong", encoding="utf-8")
    assert resolve_ssat(tmp_path, "feature") == expected
    assert resolve_ssat(tmp_path, "missing") is None


def test_continue_writes_unknown_usage_receipt_and_safe_aggregate(
    tmp_path, monkeypatch
):
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "feature.md").write_text("# feature", encoding="utf-8")
    monkeypatch.setattr(
        "factoryline.continuation.assemble",
        lambda root, feature, dry_run=False: {
            "feature": feature,
            "root": str(root),
            "run_id": "run-1",
            "stages": [{"module": "specline", "stage": "strict", "status": "ok"}],
            "paused_at": "architecture_approval",
            "rollup": {},
            "dry_run": dry_run,
        },
    )
    result = continue_assembly(tmp_path, "feature")
    assert result["status"] == "waiting_for_human"
    assert result["next_action"]["command"] == "forge gate architected feature"
    receipt = json.loads(
        (tmp_path / ".factory" / "runs" / "run-1.json").read_text(encoding="utf-8")
    )
    assert receipt["usage"]["quality"] == "unknown"
    assert receipt["usage"]["tokens_in"] is None
    aggregate = public_metrics(tmp_path)
    assert aggregate["marker"] == "PUBLIC_METRICS_AGGREGATE_SAFE"
    assert aggregate["usage"]["quality"] == "unknown"
    assert aggregate["savings"]["tokens_saved"] is None
    encoded = json.dumps(aggregate)
    assert "feature" not in encoded
    assert str(tmp_path) not in encoded


def test_dry_run_does_not_write_receipt(tmp_path, monkeypatch):
    from factoryline.continuation import assembly_outcome

    monkeypatch.setattr(
        "factoryline.continuation.assemble",
        lambda root, feature, dry_run=False: {
            "feature": feature,
            "root": str(root),
            "run_id": "dry",
            "stages": [],
            "rollup": {},
            "dry_run": dry_run,
        },
    )
    result = continue_assembly(tmp_path, "feature", dry_run=True)
    assert (
        result["status"]
        == assembly_outcome({"dry_run": True}, "feature")["status"]
        == "planned"
    )
    assert not (tmp_path / ".factory" / "runs").exists()


def test_metrics_cli_writes_and_prints_one_public_metrics_snapshot(
    tmp_path, monkeypatch, capsys
):
    from factoryline import run_metrics
    from factoryline.cli import main

    reads = []
    load = run_metrics.load_run_receipts

    def count_reads(root):
        reads.append(root)
        return load(root)

    monkeypatch.setattr(run_metrics, "load_run_receipts", count_reads)
    output = tmp_path / "metrics.json"
    assert (
        main(["metrics", "--root", str(tmp_path), "--out", str(output), "--json"]) == 0
    )
    assert reads == [tmp_path]
    assert json.loads(capsys.readouterr().out) == json.loads(output.read_bytes())
    assert run_metrics.public_metrics_snapshot(tmp_path)["runs"] == 0


@pytest.mark.parametrize(
    ("stop", "dry_run", "status", "exit_code"),
    [
        ({}, False, "completed", 0),
        ({}, True, "planned", 0),
        ({"paused_at": "architecture_approval"}, False, "waiting_for_human", 3),
        ({"halted_at": "specline:strict"}, False, "halted", 1),
    ],
)
def test_print_continuation_report_and_continuation_summary_preserve_status(
    tmp_path, monkeypatch, capsys, stop, dry_run, status, exit_code
):
    from factoryline.cli import main

    stage = {
        "module": "specline",
        "stage": "strict",
        "status": "would-run" if dry_run else "failed" if exit_code == 1 else "ok",
        "evidence_complete": False,
        "intent_receipt": "receipts/intent.json",
    }
    monkeypatch.setattr(
        "factoryline.continuation.assemble",
        lambda root, feature, dry_run: {
            "feature": feature,
            "root": str(root),
            "run_id": "summary-fixture",
            "stages": [{**stage, "detail": "internal diagnostic"}],
            "dry_run": dry_run,
            **stop,
        },
    )
    argv = ["continue", "sample", "--root", str(tmp_path), "--summary-json"]
    if dry_run:
        argv.append("--dry-run")
    assert main(argv) == exit_code
    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "factory.assembly-continuation.summary.v1"
    assert result["status"] == status
    assert result["halted_at"] == stop.get("halted_at")
    assert result["paused_at"] == stop.get("paused_at")
    assert result["stages"] == [stage]
    run_receipt = tmp_path / ".factory" / "runs" / "summary-fixture.json"
    assert result["receipt"] == (None if dry_run else str(run_receipt))
    assert run_receipt.exists() is not dry_run
    if stop:
        assert result["next_action"]["requires_human"] is True
    if status == "waiting_for_human":
        assert result["next_action"]["resume_argv"][:3] == [
            "factory",
            "continue",
            "sample",
        ]
        assert result["next_action"]["resume_argv"][-1] == "--summary-json"


def test_compact_continuation_returns_structured_invalid_input(tmp_path, capsys):
    from factoryline.cli import main

    assert (
        main(["continue", "../escape", "--root", str(tmp_path), "--summary-json"]) == 2
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(captured.err)["code"] == "FEATURE_INVALID"
    assert not (tmp_path / ".factory" / "runs").exists()


def test_continuation_renderers_keep_full_diagnostics_available(capsys):
    from types import SimpleNamespace
    from factoryline.continuation import continuation_summary, print_continuation_report

    report = {
        "feature": "sample",
        "run_id": "summary-fixture",
        "status": "halted",
        "halted_at": "specline:strict",
        "next_action": {"label": "Review the failed check"},
        "stages": [{"stage": "strict", "status": "failed", "diagnostic": "hint"}],
    }
    summary = continuation_summary(report)
    assert summary["stages"] == [{"stage": "strict", "status": "failed"}]
    print_continuation_report(SimpleNamespace(json=True, summary_json=False), report)
    assert json.loads(capsys.readouterr().out) == report
    print_continuation_report(SimpleNamespace(json=False, summary_json=False), report)
    assert "next    : Review the failed check" in capsys.readouterr().out
    assert report["stages"][0]["diagnostic"] == "hint"


def test_continuation_rejects_invalid_usage_before_assembly(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli import main

    def must_not_assemble(*_args, **_kwargs):
        pytest.fail("invalid usage must not start an assembly")

    usage = tmp_path / "usage.json"
    usage.write_text('{"quality": "exact"}', encoding="utf-8")
    monkeypatch.setattr("factoryline.continuation.assemble", must_not_assemble)
    assert (
        main(
            [
                "continue",
                "sample",
                "--root",
                str(tmp_path),
                "--usage-json",
                str(usage),
                "--summary-json",
            ]
        )
        == 2
    )
    assert json.loads(capsys.readouterr().err)["code"] == "CONTINUATION_INPUT_INVALID"
    assert not (tmp_path / ".factory" / "runs").exists()


def test_custom_release_contract_survives_pause_and_resume(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli import main

    feature = "feature"
    outside = tmp_path.parent / f"{tmp_path.name}-external"
    outside.mkdir()
    contract_path, contract = _release_contract_fixture(
        tmp_path,
        feature,
        ["specline:strict"],
        path=outside / "feature.json",
    )
    modules = [
        ModuleStatus(name, name, True, "test")
        for name in ("specline", "forgeline", "hsf", "prestige")
    ]
    monkeypatch.setattr("factoryline.assembly.detect", lambda: modules)
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda *args, **kwargs: {
            "ok": True,
            "stdout": b"",
            "stderr": b"",
            "exit_code": 0,
            "cleanup_confirmed": True,
            "streams_closed": True,
            "output": "",
        },
    )
    monkeypatch.setattr(
        "factoryline.assembly.run_cli", lambda *args, **kwargs: (True, "")
    )

    assert (
        main(
            [
                "assemble",
                feature,
                "--root",
                str(tmp_path),
                "--release-contract",
                str(contract_path),
            ]
        )
        == 3
    )
    assemble_report = json.loads(capsys.readouterr().out)
    assert assemble_report["paused_at"] == "author_spec"
    assert assemble_report["status"] == "waiting_for_human"
    assert assemble_report["next_action"]["next_argv"][:3] == [
        "specline",
        "strict",
        feature,
    ]
    assert assemble_report["next_action"]["resume_argv"][:3] == [
        "factory",
        "continue",
        feature,
    ]
    assert assemble_report["release_contract_path"] == str(contract_path)

    (tmp_path / "specs").mkdir(exist_ok=True)
    (tmp_path / "specs" / f"{feature}.md").write_text("# Feature", encoding="utf-8")
    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [
            ModuleStatus(item.name, item.cli, item.name != "specline", item.role)
            for item in modules
        ],
    )
    assert main(["continue", feature, "--root", str(tmp_path), "--json"]) == 1
    continuation_report = json.loads(capsys.readouterr().out)
    assert continuation_report["halted_at"] == "specline:strict"
    assert continuation_report["next_action"]["next_argv"][:3] == [
        "specline",
        "strict",
        feature,
    ]
    checkpoints = list(
        (tmp_path / "receipts").glob(
            "factoryline-feature-continuation-release-checkpoint-*.json"
        )
    )
    assert len(checkpoints) == 2
    checkpoint = max(
        (json.loads(path.read_text(encoding="utf-8")) for path in checkpoints),
        key=lambda item: item["inputs"]["checkpoint"]["revision"],
    )
    assert checkpoint["inputs"]["checkpoint"]["state"] == "waiting_for_human"
    assert (
        checkpoint["inputs"]["checkpoint"]["policy_sha256"]
        == hashlib.sha256(contract_path.read_bytes()).hexdigest()
    )
    assert checkpoint["inputs"]["checkpoint"]["policy_path"] == {
        "kind": "absolute",
        "value": str(contract_path),
    }
    initial_receipt = next((tmp_path / "receipts").glob("specline-feature-new-*.json"))
    stage_receipt = json.loads(initial_receipt.read_text(encoding="utf-8"))
    assert (
        stage_receipt["inputs"]["release_contract_policy_digest"]
        == contract["policy_digest"]
    )
    assert str(contract_path) not in json.dumps(public_metrics(tmp_path))
    contract_path.unlink()
    outside.rmdir()


def test_resolve_continuation_release_contract_binds_policy_and_rejects_invalid(
    tmp_path,
):
    from factoryline.assembly import resolve_continuation_release_contract

    contract_path, contract = _release_contract_fixture(
        tmp_path, "feature", ["specline:strict"]
    )
    resolved_path, snapshot, digest = resolve_continuation_release_contract(
        tmp_path, "feature", Path("custom/feature.json")
    )
    assert resolved_path == contract_path
    assert snapshot["policy_digest"] == contract["policy_digest"]
    assert digest == hashlib.sha256(contract_path.read_bytes()).hexdigest()

    malformed_path = tmp_path / "custom" / "malformed.json"
    malformed_path.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError):
        resolve_continuation_release_contract(tmp_path, "other", malformed_path)


def test_assemble_cli_returns_report_and_structured_policy_error(tmp_path, monkeypatch):
    from factoryline.assembly import assemble_cli

    contract_path, _ = _release_contract_fixture(
        tmp_path, "feature", ["specline:strict"]
    )
    modules = [
        ModuleStatus(name, name, True, "test")
        for name in ("specline", "forgeline", "hsf", "prestige")
    ]
    monkeypatch.setattr("factoryline.assembly.detect", lambda: modules)
    report = assemble_cli(
        str(tmp_path),
        "feature",
        dry_run=True,
        release_contract_path=str(contract_path),
    )
    assert report["dry_run"] is True
    assert report["release_contract_path"] == str(contract_path)

    malformed = assemble_cli(
        tmp_path,
        "feature",
        dry_run=True,
        release_contract_path=tmp_path / "missing.json",
    )
    assert malformed["schema"] == "factory.release-contract.error.v1"
    assert malformed["code"] == "RELEASE_CONTRACT_INPUT_INVALID"


def test_continue_cli_normalizes_inputs_and_propagates_invalid_policy(
    tmp_path, monkeypatch
):
    from factoryline.continuation import continue_cli

    contract_path = tmp_path / "custom" / "policy.json"
    usage = {"tokens_in": 7}
    expected = {"status": "waiting_for_human"}
    observed = {}

    def capture(root, feature, **kwargs):
        observed.update(root=root, feature=feature, **kwargs)
        return expected

    monkeypatch.setattr("factoryline.continuation.continue_assembly", capture)
    result = continue_cli(str(tmp_path), "feature", True, usage, str(contract_path))
    assert result is expected
    assert observed == {
        "root": tmp_path,
        "feature": "feature",
        "dry_run": True,
        "usage": usage,
        "release_contract_path": contract_path,
    }

    monkeypatch.undo()
    malformed_path = tmp_path / "malformed.json"
    malformed_path.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError):
        continue_cli(tmp_path, "feature", True, None, malformed_path)


@pytest.mark.parametrize("change", ["missing", "stale"])
def test_resume_rejects_missing_or_changed_release_contract_before_stages(
    tmp_path, monkeypatch, change
):
    contract_path, calls = _pause_custom_contract(tmp_path, monkeypatch)
    if change == "missing":
        contract_path.unlink()
    else:
        contract_path.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="resume release contract"):
        continue_assembly(tmp_path, "feature")
    assert len(calls) == 1


def test_continue_rejects_rebound_contract_path_before_stages(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli import main

    contract_path, calls = _pause_custom_contract(tmp_path, monkeypatch)
    rebound_path = contract_path.with_name("rebound.json")
    rebound_path.write_bytes(contract_path.read_bytes())
    assert (
        main(
            [
                "continue",
                "feature",
                "--root",
                str(tmp_path),
                "--release-contract",
                str(contract_path),
                "--dry-run",
                "--json",
            ]
        )
        == 0
    )
    dry_run_report = json.loads(capsys.readouterr().out)
    assert dry_run_report["dry_run"] is True
    assert (
        main(
            [
                "continue",
                "feature",
                "--root",
                str(tmp_path),
                "--release-contract",
                str(rebound_path),
                "--json",
            ]
        )
        == 2
    )
    payload = json.loads(capsys.readouterr().err)
    assert payload["code"] == "CONTINUATION_INPUT_INVALID"
    assert "differs from the paused run" in payload["message"]
    assert str(tmp_path) not in payload["message"]
    assert len(calls) == 1


def test_assemble_rejects_missing_custom_contract_before_stages(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli import main

    calls = []
    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [ModuleStatus("specline", "specline", True, "test")],
    )
    monkeypatch.setattr(
        "factoryline.assembly.run_cli",
        lambda *args, **kwargs: calls.append(args) or (True, ""),
    )
    missing = tmp_path / "custom" / "missing.json"
    assert (
        main(
            [
                "assemble",
                "feature",
                "--root",
                str(tmp_path),
                "--release-contract",
                str(missing),
            ]
        )
        == 2
    )
    payload = json.loads(capsys.readouterr().err)
    assert payload["code"] == "RELEASE_CONTRACT_INPUT_INVALID"
    assert str(tmp_path) not in payload["message"]
    assert calls == []


def test_checkpoint_inventory_ambiguity_blocks_before_stages(tmp_path, monkeypatch):
    contract_path, calls = _pause_custom_contract(tmp_path, monkeypatch)
    original = next(
        (tmp_path / "receipts").glob(
            "factoryline-feature-continuation-release-checkpoint-*.json"
        )
    )
    duplicate = original.with_name(original.stem + "-duplicate.json")
    duplicate.write_bytes(original.read_bytes())
    with pytest.raises(ValueError, match="ambiguous"):
        continue_assembly(tmp_path, "feature")
    assert len(calls) == 1


def test_changed_policy_before_lock_acquisition_is_revalidated(tmp_path, monkeypatch):
    import factoryline.assembly as assembly

    contract_path, calls = _pause_custom_contract(tmp_path, monkeypatch)
    real_open = assembly.os.open
    changed = False

    def change_policy_before_lock(path, flags, mode=0o600, *, dir_fd=None):
        nonlocal changed
        if not changed and Path(path).name.startswith("assembly-"):
            assert mode == 0o600
            contract_path.write_text("{}", encoding="utf-8")
            changed = True
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(assembly.os, "open", change_policy_before_lock)
    with pytest.raises(ValueError, match="resume release contract"):
        continue_assembly(tmp_path, "feature")
    assert changed
    assert len(calls) == 1


def test_huge_checkpoint_revision_fails_without_unbounded_allocation(
    tmp_path, monkeypatch
):
    contract_path, calls = _pause_custom_contract(tmp_path, monkeypatch)
    checkpoint_path = next(
        (tmp_path / "receipts").glob(
            "factoryline-feature-continuation-release-checkpoint-*.json"
        )
    )
    receipt = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    receipt["inputs"]["checkpoint"]["revision"] = 10**12
    checkpoint_path.write_text(json.dumps(receipt), encoding="utf-8")
    with pytest.raises(ValueError, match="history is incomplete"):
        continue_assembly(tmp_path, "feature")
    assert len(calls) == 1


def test_release_contract_dry_run_preserves_workspace_state(tmp_path, monkeypatch):
    from factoryline.assembly import assemble

    feature = "feature"
    contract_path, _ = _release_contract_fixture(tmp_path, feature, ["specline:strict"])
    before = {
        path.relative_to(tmp_path).as_posix(): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }
    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [
            ModuleStatus(name, name, True, "test")
            for name in ("specline", "forgeline", "hsf", "prestige")
        ],
    )
    report = assemble(
        tmp_path, feature, dry_run=True, release_contract_path=contract_path
    )
    after = {
        path.relative_to(tmp_path).as_posix(): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }
    assert report["dry_run"] is True
    assert after == before


def _digest_continuation(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _live(tmp_path, *, command=None):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("value = 1\n", encoding="utf-8")
    return {
        "schema": "factory.live-feedback.v1",
        "live_id": "live-test",
        "contract_sha256": _digest_continuation("contract"),
        "changed_paths": ["src/app.py"],
        "checks": [
            {
                "id": "app-check",
                "paths": ["src/app.py"],
                "argv": command or [sys.executable, "check.py"],
                "expected_exit": 0,
                "timeout_seconds": 10,
                "max_output_bytes": 4096,
                "env": {"PYTHONIOENCODING": "utf-8"},
            },
            {
                "id": "unrelated-check",
                "paths": ["docs/guide.md"],
                "argv": [sys.executable, "check.py"],
                "expected_exit": 0,
                "timeout_seconds": 10,
                "max_output_bytes": 4096,
                "env": {},
            },
        ],
    }


def test_live_feedback_plans_only_affected_checks(tmp_path):
    (tmp_path / "check.py").write_text("print('ok')\n", encoding="utf-8")
    result = run_live_feedback(tmp_path, _live(tmp_path))
    assert result["mode"] == "plan"
    assert result["counts"] == {
        "PASS": 0,
        "FAIL": 0,
        "READY": 1,
        "SKIPPED": 1,
        "BLOCKED": 0,
    }
    assert result["checks"][0]["next_action"].startswith("Run the same manifest")


def test_live_feedback_executes_affected_check_in_replay_workspace(tmp_path):
    (tmp_path / "check.py").write_text("print('ok')\n", encoding="utf-8")
    result = run_live_feedback(tmp_path, _live(tmp_path), execute=True)
    assert result["counts"]["PASS"] == 1
    assert result["counts"]["SKIPPED"] == 1
    assert result["checks"][0]["receipt_sha256"]
    assert result["authority"] == "none"


def test_live_feedback_rejects_network_or_publication_commands(tmp_path):
    (tmp_path / "check.py").write_text("print('ok')\n", encoding="utf-8")
    with pytest.raises(LiveFeedbackError) as error:
        run_live_feedback(
            tmp_path, _live(tmp_path, command=["curl", "https://example.test"])
        )
    assert error.value.code == "E_LIVE_SIDE_EFFECT"


def _replay(root, name, exit_code, contract):
    source = root / name
    source.mkdir()
    (source / "run.py").write_text(
        f"import sys; sys.exit({exit_code})\n", encoding="utf-8"
    )
    source_sha, _ = _source_digest(source)
    return {
        "schema": "factory.replay-manifest.v1",
        "replay_id": name,
        "source_root": name,
        "source_sha256": source_sha,
        "dependencies_sha256": contract,
        "policy_sha256": contract,
        "input_files": [],
        "argv": [sys.executable, "run.py"],
        "expected_exit": exit_code,
        "timeout_seconds": 10,
        "max_output_bytes": 4096,
        "contract_sha256": contract,
    }


def test_fix_workflow_provides_one_repair_handoff(tmp_path):
    contract = _digest_continuation("contract")
    manifest = {
        "schema": "factory.repair-comparison.v1",
        "comparison_id": "fix-1",
        "contract_sha256": contract,
        "buggy": _replay(tmp_path, "buggy", 1, contract),
        "fixed": _replay(tmp_path, "fixed", 0, contract),
        "negative_controls": [_replay(tmp_path, "control", 1, contract)],
    }
    result = run_fix_workflow(tmp_path, manifest)
    assert result["schema"] == "factory.fix-workflow.v1"
    assert result["state"] == "PLAN_ONLY"
    assert result["reproduction"]["required"] is True
    assert "--execute" in result["next_action"]
    assert result["release_approval"] is False
    intervention = result["behavioral_intervention"]
    assert intervention["status"] == "NOT_EXECUTED"
    assert intervention["original"]["observed"] is False
    assert intervention["negative_control_counts"] == {
        "required": 1,
        "receipts_present": 0,
        "executed": 0,
        "observed": 0,
        "expected_failures_preserved": 0,
        "unexpected_outcomes": 0,
        "incomplete": 0,
        "unsupported": 0,
    }
    assert any(
        "Not detection-accuracy" in claim for claim in intervention["claim_boundary"]
    )


def _continuity_case(root, number=1):
    contract = _digest_continuation("continuity-contract")
    if number == 1:
        _replay(root, "original", 1, contract)
        _replay(root, "negative", 1, contract)
    fixed = _replay(root, f"candidate-{number}", 1, contract)
    source = root / fixed["source_root"] / "run.py"
    source.write_text(source.read_text() + f"# candidate {number}\n")
    fixed["source_sha256"] = _source_digest(source.parent)[0]
    fixed["expected_exit"] = 0

    # Reuse the identical original and negative-control manifests across rounds.
    def existing(name):
        value = dict(fixed, replay_id=name, source_root=name, expected_exit=1)
        value["source_sha256"] = _source_digest(root / name)[0]
        return value

    return {
        "schema": "factory.repair-comparison.v1",
        "comparison_id": f"round-{number}",
        "contract_sha256": contract,
        "buggy": existing("original"),
        "fixed": fixed,
        "negative_controls": [existing("negative")],
    }


def _continuity_attempt(root, manifest, prior, *, execute=True, max_rounds=3):
    path = root / f"attempt-{len(prior)}.json"
    receipt = run_fix_workflow(
        root,
        manifest,
        execute=execute,
        prior_attempts=prior,
        max_rounds=max_rounds,
        out=path,
    )
    reference = {
        "path": path.name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
    return receipt, [*prior, reference]


def test_fix_continuity_tracks_recurrence_and_stops_round_four(tmp_path, monkeypatch):
    history = []
    identities = None
    for number in range(1, 4):
        result, history = _continuity_attempt(
            tmp_path, _continuity_case(tmp_path, number), history
        )
        assert result["state"] == "FAIL"
        current = result["continuity"]
        assert current["executed_rounds_before"] == number - 1
        assert current["finding_ids"]
        if identities is not None:
            assert (
                current["finding_ids"] == current["recurring_finding_ids"] == identities
            )
        identities = current["finding_ids"]
    monkeypatch.setattr(
        "factoryline.senior_assurance.run_replay",
        lambda *a, **kw: pytest.fail("budget executed a replay"),
    )
    stopped = run_fix_workflow(
        tmp_path, _continuity_case(tmp_path, 4), execute=True, prior_attempts=history
    )
    assert stopped["state"] == "STEP_BACK"
    assert stopped["continuity"]["executed_this_round"] is False
    assert stopped["authority"] == "none" and stopped["release_approval"] is False


def test_fix_continuity_repeated_failed_candidate_does_not_execute(
    tmp_path, monkeypatch
):
    manifest = _continuity_case(tmp_path)
    previous, history = _continuity_attempt(tmp_path, manifest, [])
    monkeypatch.setattr(
        "factoryline.senior_assurance.run_replay",
        lambda *a, **kw: pytest.fail("unchanged candidate executed"),
    )
    stopped = run_fix_workflow(tmp_path, manifest, execute=True, prior_attempts=history)
    assert stopped["state"] == "NO_PROGRESS"
    assert stopped["findings"] == previous["findings"]
    assert (
        stopped["continuity"]["candidate_sha256"]
        == previous["continuity"]["candidate_sha256"]
    )


def test_fix_continuity_plan_does_not_consume_configurable_budget(tmp_path):
    manifest = _continuity_case(tmp_path)
    planned, history = _continuity_attempt(
        tmp_path, manifest, [], execute=False, max_rounds=1
    )
    assert planned["continuity"]["executed_this_round"] is False
    executed, _ = _continuity_attempt(tmp_path, manifest, history, max_rounds=1)
    assert executed["state"] == "FAIL"
    assert executed["continuity"]["executed_rounds_before"] == 0


@pytest.mark.parametrize(
    "corruption", ["hash", "duplicate", "reordered", "contract", "candidate", "escape"]
)
def test_fix_continuity_rejects_invalid_history_before_execution(
    tmp_path, monkeypatch, corruption
):
    manifest = _continuity_case(tmp_path)
    _, history = _continuity_attempt(tmp_path, manifest, [], execute=False)
    manifest2 = _continuity_case(tmp_path, 2)
    _, history = _continuity_attempt(tmp_path, manifest2, history, execute=False)
    if corruption == "hash":
        history[0]["sha256"] = "0" * 64
    elif corruption == "duplicate":
        history = [history[0], history[0]]
    elif corruption == "reordered":
        history.reverse()
    elif corruption == "escape":
        history[0]["path"] = "../outside.json"
    else:
        path = tmp_path / history[0]["path"]
        payload = json.loads(path.read_text())
        field = "binding_sha256" if corruption == "contract" else "candidate_sha256"
        payload["continuity"][field] = "0" * 64
        payload["receipt_sha256"] = _digest_continuation(
            {k: v for k, v in payload.items() if k != "receipt_sha256"}
        )
        path.write_text(json.dumps(payload))
        history[0]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    monkeypatch.setattr(
        "factoryline.senior_assurance.run_replay",
        lambda *a, **kw: pytest.fail("invalid history executed"),
    )
    with pytest.raises(FixWorkflowError, match="E_REPAIR_HISTORY"):
        run_fix_workflow(tmp_path, manifest2, execute=True, prior_attempts=history)


def test_fix_continuity_reads_at_most_one_byte_over_history_limit(
    tmp_path, monkeypatch
):
    from factoryline import fix_workflow

    path = tmp_path / "oversized-history.json"
    path.write_bytes(b"x" * (1_048_576 + 1))
    reference = {
        "path": path.name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
    original_open = Path.open
    requested_sizes = []

    class ReadProbe:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def read(self, size=-1):
            requested_sizes.append(size)
            return self.stream.read(size)

    def observed_open(candidate, *args, **kwargs):
        stream = original_open(candidate, *args, **kwargs)
        return ReadProbe(stream) if candidate == path else stream

    monkeypatch.setattr(Path, "open", observed_open)
    with pytest.raises(FixWorkflowError, match="history receipt is oversized"):
        fix_workflow._read_prior_attempt(tmp_path, reference)
    assert requested_sizes == [1_048_577]


def test_fix_workflow_summarizes_hash_bound_executed_intervention(tmp_path):
    contract = _digest_continuation("contract")
    manifest = {
        "schema": "factory.repair-comparison.v1",
        "comparison_id": "fix-executed",
        "contract_sha256": contract,
        "buggy": _replay(tmp_path, "buggy", 1, contract),
        "fixed": _replay(tmp_path, "fixed", 0, contract),
        "negative_controls": [_replay(tmp_path, "control", 1, contract)],
    }

    result = run_fix_workflow(tmp_path, manifest, execute=True)

    intervention = result["behavioral_intervention"]
    assert intervention["schema"] == "factory.behavioral-intervention-summary.v1"
    assert intervention["status"] == "OBSERVED"
    assert intervention["input_manifest_sha256"] == _digest_continuation(manifest)
    assert len(intervention["comparison_receipt_sha256"]) == 64
    assert intervention["what_broke"] == "REPRODUCED_EXPECTED_FAILURE"
    assert intervention["what_restored"] == "RESTORED_EXPECTED_SUCCESS"
    assert intervention["original"]["expected_outcome_observed"] is True
    assert intervention["original"]["observed_exit"] == 1
    assert intervention["repaired"]["expected_outcome_observed"] is True
    assert intervention["repaired"]["observed_exit"] == 0
    assert intervention["negative_control_counts"] == {
        "required": 1,
        "receipts_present": 1,
        "executed": 1,
        "observed": 1,
        "expected_failures_preserved": 1,
        "unexpected_outcomes": 0,
        "incomplete": 0,
        "unsupported": 0,
    }
    assert intervention["negative_controls"][0]["receipt_sha256"]
    assert intervention["negative_controls"][0]["observed_exit"] == 1
    assert result["authority"] == "none"
    assert result["release_approval"] is False


def _branch_manifest(tmp_path, *, branch_count=2, shared_contract=True):
    contract = _digest_continuation("same-contract")
    manifest = {
        "schema": "factory.repair-branch-comparison.v1",
        "comparison_id": "branch-batch",
        "contract_sha256": contract,
        "original": _replay(tmp_path, "branch-original", 1, contract),
        "negative_controls": [_replay(tmp_path, "branch-control", 1, contract)],
        "branches": [],
    }
    for index in range(branch_count):
        candidate_contract = (
            contract
            if shared_contract or index == 0
            else _digest_continuation("other-contract")
        )
        manifest["branches"].append(
            {
                "branch_id": f"branch-{index + 1}",
                "candidate": _replay(
                    tmp_path,
                    f"branch-candidate-{index + 1}",
                    0,
                    candidate_contract,
                ),
            }
        )
    return manifest


def test_repair_branch_comparison_plan_is_explicit_and_keeps_common_bindings(tmp_path):
    result = run_fix_workflow(tmp_path, _branch_manifest(tmp_path))
    assert result["schema"] == "factory.repair-branch-comparison-receipt.v1"
    assert result["state"] == "PLAN_ONLY"
    assert result["branch_count"] == 2
    assert result["candidate_selection"] is None
    assert result["promotion"] == "NONE"
    assert len({row["shared_binding_sha256"] for row in result["branches"]}) == 1
    assert all(row["status"] == "PLAN_ONLY" for row in result["branches"])
    assert all(row["raw_comparison"]["executed"] is False for row in result["branches"])
    assert result["release_approval"] is False


def test_public_repair_branch_api_plans_common_baseline_without_execution(tmp_path):
    manifest = _branch_manifest(tmp_path)

    result = run_repair_branch_comparison(tmp_path, manifest)

    assert result["state"] == "PLAN_ONLY"
    assert result["contract_sha256"] == manifest["contract_sha256"]
    assert result["candidate_selection"] is None
    assert result["promotion"] == "NONE"
    assert result["release_approval"] is False
    assert all(branch["status"] == "PLAN_ONLY" for branch in result["branches"])
    assert all(
        branch["raw_comparison"]["executed"] is False for branch in result["branches"]
    )
    assert all(
        branch["raw_comparison"]["state"] == "PLAN_ONLY"
        for branch in result["branches"]
    )


def test_repair_branch_comparison_preserves_raw_isolated_outcomes(tmp_path):
    result = run_fix_workflow(tmp_path, _branch_manifest(tmp_path), execute=True)
    assert result["state"] == "COMPARED"
    assert result["candidate_selection"] is None
    assert len(result["branches"]) == 2
    for row in result["branches"]:
        raw = row["raw_comparison"]
        assert row["status"] == "OBSERVED"
        assert raw["executed"] is True
        assert raw["original"]["observed_exit"] == 1
        assert raw["repaired"]["observed_exit"] == 0
        assert raw["negative_controls"][0]["observed_exit"] == 1
        assert raw["original"]["isolation"] == "fresh_temporary_workspace_and_process"
        assert raw["repaired"]["isolation"] == "fresh_temporary_workspace_and_process"
    assert result["authority"] == "none"
    assert result["promotion"] == result["application"] == "NONE"


def test_repair_branch_contract_mismatch_preflights_before_any_execution(
    monkeypatch, tmp_path
):
    from factoryline import fix_workflow

    calls = []
    original = fix_workflow.compare_repair

    def observe(*args, **kwargs):
        calls.append(kwargs.get("execute", False))
        return original(*args, **kwargs)

    monkeypatch.setattr(fix_workflow, "compare_repair", observe)
    with pytest.raises(FixWorkflowError, match="E_REPAIR_CONTRACT"):
        run_fix_workflow(
            tmp_path,
            _branch_manifest(tmp_path, shared_contract=False),
            execute=True,
        )
    assert calls
    assert True not in calls


def test_repair_branch_execution_failure_is_incomplete_not_plan_only(
    monkeypatch, tmp_path
):
    from factoryline import fix_workflow
    from factoryline.senior_assurance import SeniorAssuranceError

    def compare(_root, manifest, *, execute=False):
        if execute:
            raise SeniorAssuranceError(
                "E_REPLAY_INTERRUPTED", "replay did not complete"
            )
        return {
            "comparison_id": manifest["comparison_id"],
            "contract_sha256": manifest["contract_sha256"],
            "state": "PLAN_ONLY",
            "executed": False,
        }

    monkeypatch.setattr(fix_workflow, "compare_repair", compare)
    result = run_fix_workflow(tmp_path, _branch_manifest(tmp_path), execute=True)
    assert result["state"] == "INCOMPLETE"
    assert all(row["status"] == "INCOMPLETE" for row in result["branches"])
    assert all(
        row["raw_comparison"]["state"] == "INCOMPLETE" for row in result["branches"]
    )
    assert all(row["raw_comparison"]["executed"] is False for row in result["branches"])


def test_repair_branch_runner_failure_cannot_be_hidden_by_comparison_state(
    monkeypatch, tmp_path
):
    from factoryline import fix_workflow

    def compare(_root, _manifest, *, execute=False):
        return {
            "state": "FAIL" if execute else "PLAN_ONLY",
            "executed": execute,
        }

    monkeypatch.setattr(fix_workflow, "compare_repair", compare)
    monkeypatch.setattr(
        fix_workflow,
        "_behavioral_intervention",
        lambda *_args, **_kwargs: {"status": "INCOMPLETE"},
    )
    result = run_fix_workflow(tmp_path, _branch_manifest(tmp_path), execute=True)

    assert result["state"] == "INCOMPLETE"
    assert result["branches"][0]["comparison_state"] == "FAIL"
    assert result["branches"][0]["status"] == "INCOMPLETE"


def test_repair_branch_comparison_rejects_more_than_eight_candidates(
    monkeypatch, tmp_path
):
    from factoryline import fix_workflow

    monkeypatch.setattr(
        fix_workflow,
        "compare_repair",
        lambda *_args, **_kwargs: pytest.fail("must reject before comparison"),
    )
    manifest = {
        "schema": "factory.repair-branch-comparison.v1",
        "comparison_id": "too-many",
        "contract_sha256": _digest_continuation("contract"),
        "original": {},
        "negative_controls": [],
        "branches": [{"branch_id": f"b{i}", "candidate": {}} for i in range(9)],
    }
    with pytest.raises(FixWorkflowError, match="E_BRANCH_LIMIT"):
        run_fix_workflow(tmp_path, manifest, execute=True)


def test_repair_branch_existing_cli_defaults_to_plan_only(tmp_path, capsys):
    from factoryline.cli import main

    manifest = _branch_manifest(tmp_path)
    manifest_path = tmp_path / "repair-branches.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    exit_code = main(
        ["senior", "fix", str(manifest_path), "--root", str(tmp_path), "--json"]
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["state"] == "PLAN_ONLY"
    assert payload["mode"] == "plan"
    assert all(
        row["raw_comparison"]["executed"] is False for row in payload["branches"]
    )
    assert payload["candidate_selection"] is None


def test_repair_branch_existing_cli_executes_only_with_explicit_flag(tmp_path, capsys):
    from factoryline.cli import main

    manifest = _branch_manifest(tmp_path)
    manifest_path = tmp_path / "repair-branches.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    exit_code = main(
        [
            "senior",
            "fix",
            str(manifest_path),
            "--root",
            str(tmp_path),
            "--execute",
            "--json",
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["state"] == "COMPARED"
    assert payload["mode"] == "execute"
    assert all(row["raw_comparison"]["executed"] is True for row in payload["branches"])
    assert payload["candidate_selection"] is None
    assert payload["promotion"] == payload["application"] == "NONE"


def test_repair_branch_existing_cli_returns_nonzero_for_incomplete_execution(
    monkeypatch, tmp_path, capsys
):
    from factoryline import fix_workflow
    from factoryline.cli import main
    from factoryline.senior_assurance import SeniorAssuranceError

    def compare(_root, manifest, *, execute=False):
        if execute:
            raise SeniorAssuranceError(
                "E_REPLAY_INTERRUPTED", "replay did not complete"
            )
        return {
            "comparison_id": manifest["comparison_id"],
            "contract_sha256": manifest["contract_sha256"],
            "state": "PLAN_ONLY",
            "executed": False,
        }

    monkeypatch.setattr(fix_workflow, "compare_repair", compare)
    manifest_path = tmp_path / "repair-branches.json"
    manifest_path.write_text(json.dumps(_branch_manifest(tmp_path)), encoding="utf-8")

    exit_code = main(
        [
            "senior",
            "fix",
            str(manifest_path),
            "--root",
            str(tmp_path),
            "--execute",
            "--json",
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert payload["state"] == "INCOMPLETE"
    assert all(row["status"] == "INCOMPLETE" for row in payload["branches"])


def test_fix_workflow_marks_missing_replay_facts_unsupported(monkeypatch, tmp_path):
    from factoryline import fix_workflow

    monkeypatch.setattr(
        fix_workflow,
        "compare_repair",
        lambda *_args, **_kwargs: {
            "comparison_id": "incomplete-receipt",
            "contract_sha256": _digest_continuation("continuity-contract"),
            "receipt_sha256": _digest_continuation("comparison"),
            "executed": True,
            "state": "FAIL",
            "original": {"executed": True},
            "repaired": {"executed": True},
            "negative_controls": [{"executed": True}],
            "negative_controls_required": 1,
        },
    )
    result = fix_workflow.run_fix_workflow(
        tmp_path,
        _continuity_case(tmp_path),
        execute=True,
    )

    intervention = result["behavioral_intervention"]
    assert intervention["status"] == "UNSUPPORTED"
    assert intervention["original"]["status"] == "UNSUPPORTED"
    assert intervention["negative_control_counts"]["executed"] == 1
    assert intervention["negative_control_counts"]["unsupported"] == 1


@pytest.mark.parametrize("failure_reason", ["STDOUT_LIMIT_EXCEEDED", "STOP_REQUESTED"])
def test_fix_workflow_does_not_count_runner_stops_as_reproduced_failures(
    monkeypatch, tmp_path, failure_reason
):
    from factoryline import fix_workflow

    def receipt(expected, actual, state, reason=None):
        digest = _digest_continuation("receipt")
        return {
            "executed": True,
            "receipt_sha256": digest,
            "source_sha256": _digest_continuation("source"),
            "argv_sha256": _digest_continuation("argv"),
            "dependencies_sha256": _digest_continuation("dependencies"),
            "policy_sha256": _digest_continuation("policy"),
            "stdout_sha256": _digest_continuation("stdout"),
            "stderr_sha256": _digest_continuation("stderr"),
            "expected_exit": expected,
            "observed_exit": actual,
            "timed_out": False,
            "cleanup": True,
            "failure_reason": reason,
            "state": state,
        }

    monkeypatch.setattr(
        fix_workflow,
        "compare_repair",
        lambda *_args, **_kwargs: {
            "comparison_id": "runner-stopped",
            "contract_sha256": _digest_continuation("continuity-contract"),
            "receipt_sha256": _digest_continuation("comparison"),
            "executed": True,
            "state": "FAIL",
            "original": receipt(1, 1, "FAIL", failure_reason),
            "repaired": receipt(0, 0, "PASS"),
            "negative_controls": [receipt(1, 1, "PASS")],
            "negative_controls_required": 1,
        },
    )

    result = fix_workflow.run_fix_workflow(
        tmp_path,
        _continuity_case(tmp_path),
        execute=True,
    )

    intervention = result["behavioral_intervention"]
    assert intervention["status"] == "INCOMPLETE"
    assert intervention["original"]["status"] == "INCOMPLETE"
    assert intervention["original"]["observed"] is False
    assert intervention["original"]["expected_outcome_observed"] is False
    assert intervention["what_broke"] == "NOT_CONFIRMED"
    assert intervention["negative_control_counts"]["expected_failures_preserved"] == 1


@pytest.mark.parametrize(
    "cursor",
    [
        {},
        {"checkpoint_parent_revision": 0},
        {"checkpoint_parent_revision": 2},
        {"checkpoint_parent_revision": True},
        {"checkpoint_parent_revision": None},
    ],
)
def test_checkpoint_rejects_stale_parent_without_writing(tmp_path, monkeypatch, cursor):
    import factoryline.assembly as assembly

    path, calls = _pause_custom_contract(tmp_path, monkeypatch)
    snapshot, digest = assembly._read_release_contract(tmp_path, "feature", path)
    directory = tmp_path / "receipts"
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    with pytest.raises(ValueError, match="checkpoint changed during assembly"):
        assembly._write_release_checkpoint(
            tmp_path,
            "feature",
            "stale",
            path,
            snapshot,
            digest,
            {"paused_at": "author_spec", **cursor},
            dry_run=False,
        )
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before
    assert len(calls) == 1


@pytest.mark.parametrize(
    "field", ["policy_digest", "oracle_contract_sha256", "required_stages"]
)
def test_checkpoint_rejects_paused_policy_rebinding(tmp_path, monkeypatch, field):
    import factoryline.assembly as assembly

    path, _ = _pause_custom_contract(tmp_path, monkeypatch)
    snapshot, digest = assembly._read_release_contract(tmp_path, "feature", path)
    changed = dict(snapshot)
    changed[field] = ["forgeline:ship"] if field == "required_stages" else "0" * 64
    before = assembly._release_checkpoint_records(tmp_path, "feature")
    with pytest.raises(ValueError, match="checkpoint policy has changed"):
        assembly._write_release_checkpoint(
            tmp_path,
            "feature",
            "rebound",
            path,
            changed,
            digest,
            {"paused_at": "author_spec", "checkpoint_parent_revision": 1},
            dry_run=False,
        )
    assert assembly._release_checkpoint_records(tmp_path, "feature") == before


def test_checkpoint_atomic_retry_and_legacy_history(tmp_path, monkeypatch):
    import factoryline.assembly as assembly
    import factoryline.contract as contract

    path, _ = _pause_custom_contract(tmp_path, monkeypatch)
    snapshot, digest = assembly._read_release_contract(tmp_path, "feature", path)
    directory = tmp_path / "receipts"
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    report = {"paused_at": "author_spec", "checkpoint_parent_revision": 1}
    replace = contract.os.replace

    def fail_replace(*args):
        raise OSError("injected checkpoint commit failure")

    monkeypatch.setattr(contract.os, "replace", fail_replace)
    with pytest.raises(OSError, match="injected checkpoint"):
        assembly._write_release_checkpoint(
            tmp_path, "feature", "retry", path, snapshot, digest, report, dry_run=False
        )
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before
    monkeypatch.setattr(contract.os, "replace", replace)
    assembly._write_release_checkpoint(
        tmp_path, "feature", "retry", path, snapshot, digest, report, dry_run=False
    )
    records = assembly._release_checkpoint_records(tmp_path, "feature")
    latest = max(records, key=lambda row: row["revision"])
    assert (latest["revision"], latest["parent_revision"]) == (2, 1)
    assembly._validate_release_checkpoint_history(
        [
            {key: value for key, value in row.items() if key != "parent_revision"}
            for row in records
        ]
    )
    with pytest.raises(ValueError, match="checkpoint changed during assembly"):
        assembly._write_release_checkpoint(
            tmp_path, "feature", "retry", path, snapshot, digest, report, dry_run=False
        )
    assert assembly._release_checkpoint_records(tmp_path, "feature") == records


@pytest.mark.parametrize("state", ["STEP_BACK", "NO_PROGRESS"])
def test_fix_cli_stopped_summary_does_not_claim_execution(tmp_path, monkeypatch, state):
    from types import SimpleNamespace
    from factoryline import cli_deep_audit, fix_workflow

    monkeypatch.setattr(fix_workflow, "load_fix_json", lambda path: {})
    monkeypatch.setattr(
        fix_workflow,
        "run_fix_workflow",
        lambda *a, **k: {
            "state": state,
            "mode": "stopped",
            "next_action": "Step back; no repair replay was executed.",
        },
    )
    args = SimpleNamespace(
        root=str(tmp_path),
        manifest="unused.json",
        execute=True,
        prior_attempt=[],
        max_rounds=3,
        out=None,
    )
    result, code = cli_deep_audit._senior_fix(args)
    assert code == 1
    assert "Reproduced the failure" not in result["action_summary"]
    assert "no" in result["action_summary"].lower()


@pytest.mark.parametrize("invalid", ["escape", "oversized"])
def test_fix_cli_stopped_rejects_history_before_unbounded_read(
    tmp_path, monkeypatch, capsys, invalid
):
    from factoryline.cli import main
    from factoryline import fix_workflow

    path = tmp_path / "history.json"
    reference = path.name
    if invalid == "escape":
        path = tmp_path.parent / (tmp_path.name + "-outside.json")
        reference = "../" + path.name
    path.write_bytes(b"x" * (1_048_577 if invalid == "oversized" else 2))
    original_read = Path.read_bytes

    def bounded_only(candidate):
        if candidate.resolve() == path.resolve():
            pytest.fail("history must not use unbounded read_bytes before validation")
        return original_read(candidate)

    monkeypatch.setattr(Path, "read_bytes", bounded_only)
    monkeypatch.setattr(
        fix_workflow,
        "run_fix_workflow",
        lambda *a, **k: pytest.fail("invalid history reached replay workflow"),
    )
    code = main(
        [
            "senior",
            "fix",
            "unused.json",
            "--root",
            str(tmp_path),
            "--prior-attempt",
            reference,
            "--execute",
            "--json",
        ]
    )
    result = json.loads(capsys.readouterr().err)
    assert code == 2
    assert result["authority"] == "none"


@pytest.mark.parametrize(
    "old_behavior",
    ["assertion", "already_passes", "import_error"],
)
def test_incident_regression_requires_exact_committed_proof(tmp_path, old_behavior):
    import subprocess
    from time import monotonic

    from factoryline import compat_sha
    from factoryline.live_feedback import (
        load_incident_regression,
        verify_incident_regression,
    )

    root = tmp_path / "repo"
    root.mkdir()

    def git(*args):
        return (
            subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE)
            .decode()
            .strip()
        )

    git("init")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.invalid")
    source = root / "sample.py"
    test = root / "test_sample.py"
    old_source = {
        "assertion": "def answer(): return 1\n",
        "already_passes": "def answer(): return 2  # older\n",
        "import_error": "import fixture_missing_dependency_for_incident\ndef answer(): return 1\n",
    }
    source.write_text(old_source[old_behavior], encoding="utf-8")
    test.write_text("def test_answer(): pass\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "deployment")
    deployment = git("rev-parse", "HEAD")
    source.write_text("def answer(): return 2\n", encoding="utf-8")
    test.write_text(
        "from sample import answer\n\ndef test_answer(): assert answer() == 2\n",
        encoding="utf-8",
    )
    git("add", ".")
    git("commit", "-m", "revision")
    head = git("rev-parse", "HEAD")
    incident_path = tmp_path / "incident.json"
    raw = json.dumps(
        {
            "schema": "factory.incident-regression.v1",
            "incident_id": "INC-123",
            "deployment_revision": deployment,
            "affected_file": "sample.py",
            "test_nodeid": "test_sample.py::test_answer",
            "changed_function": "answer",
            "acceptance": "Check the answer for a handled request.",
        }
    ).encode()
    incident_path.write_bytes(raw)
    pin = hashlib.sha256(raw).hexdigest()
    incident = load_incident_regression(incident_path, pin)
    with pytest.raises(ValueError, match="digest"):
        load_incident_regression(incident_path, "0" * 64)
    subject = {
        "function": "sample.py:answer",
        "test": "test_sample.py::test_answer",
        "interpreter": sys.executable,
    }
    core = {
        "schema": "factory.first-proof.v1",
        "marker": "TEST_CAUGHT_BREAK",
        "demo": False,
        "subject": subject,
        "proof_receipt_sha256": "a" * 64,
    }
    snapshot = {
        "base": deployment,
        "head": head,
        "paths": ["sample.py", "test_sample.py"],
    }

    def verify(activation, *, context=None, time_limit=None):
        return verify_incident_regression(
            root,
            incident,
            activation,
            snapshot=context or snapshot,
            deadline=monotonic() + 150 if time_limit is None else time_limit,
        )

    activation = {**core, "receipt_sha256": compat_sha(core)}
    generated = root / ".factory/adoption/first-proof"
    generated.mkdir(parents=True)
    (generated / "activation.json").write_text("{}", encoding="utf-8")
    if old_behavior != "assertion":
        with pytest.raises(
            ValueError, match="Previous deployment module did not fail by assertion"
        ):
            verify(activation)
        assert incident_path.read_bytes() == raw
        return
    result = verify(activation)
    assert result["negative_control"]["incident_record_sha256"] == pin
    assert (
        result["negative_control"]["first_proof_activation_sha256"]
        == activation["receipt_sha256"]
    )
    assert result["negative_control"]["deployment_revision"] == deployment
    assert result["negative_control"]["snapshot_revision"] == head
    assert result["negative_control"]["current"]["outcome"] == "passed"
    assert (
        result["negative_control"]["deployment_module"]["outcome"] == "assertion_failed"
    )
    assert (
        result["negative_control"]["current"]["module_sha256"]
        != result["negative_control"]["deployment_module"]["module_sha256"]
    )
    assert result["state"] == "VERIFIED"
    assert result["incident_id"] == "INC-123" and result["record_sha256"] == pin
    assert result["first_proof_activation_sha256"] == activation["receipt_sha256"]
    assert "acceptance" not in result and incident_path.read_bytes() == raw
    with pytest.raises(ValueError, match="exact incident"):
        verify({**activation, "observed_at": "changed"})
    other = {**core, "subject": {**subject, "test": "test_sample.py::unrelated"}}
    with pytest.raises(ValueError, match="exact incident"):
        verify({**other, "receipt_sha256": compat_sha(other)})
    with pytest.raises(ValueError, match="contents have not changed"):
        verify(activation, context={**snapshot, "base": head})
    with pytest.raises(ValueError, match="deadline"):
        verify(activation, time_limit=monotonic() - 1)
    source.write_text("uncommitted drift\n", encoding="utf-8")
    with pytest.raises(ValueError, match="snapshot changed"):
        verify(activation)


def test_persisted_package_uses_real_strict_sequence_receipts(
    tmp_path, monkeypatch, capsys, package_intent
):
    from test_assembly import STAGES, _bound_ship_fixture

    from factoryline import verification
    from factoryline.cli import main
    from factoryline.contract import Receipt
    from factoryline.release_contract import _sha

    contract, package, _ = package_intent
    feature = "feature"
    run_id = "a" * 32
    policy = json.loads(contract.read_text(encoding="utf-8"))
    policy.pop("policy_digest")
    policy["required_stages"] = STAGES
    policy["policy_digest"] = _sha(policy)
    contract.write_text(json.dumps(policy), encoding="utf-8")

    ticks = iter(f"2026-11-23T08:00:{tick:02d}+00:00" for tick in range(60))
    monkeypatch.setattr(verification, "_now", lambda: next(ticks))
    manifest = verification.declare_sequence(tmp_path, feature, run_id, STAGES)
    ship_outputs = _bound_ship_fixture(tmp_path, feature, monkeypatch)
    for position, stage_id in enumerate(STAGES, 1):
        verification.record_intent(tmp_path, feature, run_id, position)
        module, stage = stage_id.split(":")
        receipt_path = Receipt(
            module,
            stage,
            feature,
            True,
            inputs={
                **verification.sequence_binding(manifest, position),
                "oracle_contract_sha256": policy["oracle_contract_sha256"],
                "release_contract_policy_digest": policy["policy_digest"],
            },
            outputs=ship_outputs if stage_id == "forgeline:ship" else {},
            ts=verification._now(),
        ).write(tmp_path)
        verification.record_outcome(tmp_path, feature, run_id, position, receipt_path)

    completed_runs = iter([{"status": "completed", "run_id": run_id}])
    monkeypatch.setattr(
        "factoryline.continuation.continue_assembly",
        lambda *args, **kwargs: next(completed_runs),
    )
    argv = [
        "continue",
        feature,
        "--root",
        str(tmp_path),
        "--persist-intent",
        "--summary-json",
    ]
    assert (
        main([*argv, "--release-contract", str(contract), "--package", str(package)])
        == 0
    )
    ready = json.loads(capsys.readouterr().out)
    assert ready["status"] == "LOCAL_PACKAGE_READY"
    assert ready["run_id"] == run_id
    delivered = tmp_path / ready["package"]
    assert delivered.read_bytes() == package.read_bytes()

    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out) == ready
    assert delivered.read_bytes() == package.read_bytes()

    from factoryline.live_activity import LiveActivity
    from factoryline.studio import _ActivityHandler

    activity = LiveActivity(tmp_path, run_id, feature, len(STAGES))
    activity.start()
    assert _ActivityHandler._package_status(None, tmp_path) == {"status": "UNVERIFIED"}
    activity.finish("completed")
    status = _ActivityHandler._package_status(None, tmp_path)
    assert (
        status["status"] == "LOCAL_PACKAGE_READY"
        and status["receipt"] == ready["state_sha256"]
    )
    other = LiveActivity(tmp_path, "b" * 32, feature, len(STAGES))
    other.start()
    other.finish("completed")
    assert _ActivityHandler._package_status(None, tmp_path) == {"status": "UNVERIFIED"}

    receipt_path.write_text("{}", encoding="utf-8")
    assert main(argv) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "BLOCKED"
    assert delivered.read_bytes() == package.read_bytes()


def test_intent_status_and_stop_hook_never_launch_stages(tmp_path, monkeypatch, capsys):
    import io
    import sys
    from factoryline.cli import main
    from factoryline import continuation

    flags = ["continue", "feature", "--root", str(tmp_path)]

    def forbidden(*args, **kwargs):
        pytest.fail("status must not run or persist the assembly")

    monkeypatch.setattr(continuation, "continue_assembly", forbidden)
    monkeypatch.setattr(continuation, "persist_release_intent", forbidden)
    assert continuation.intent_status(tmp_path, "feature") == {"state": "not_started"}
    assert main([*flags, "--intent-status", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"state": "not_started"}
    assert main([*flags, "--intent-status", "--persist-intent"]) == 2
    capsys.readouterr()
    assert not (tmp_path / ".factory" / "continuation" / "feature").exists()
    directory = tmp_path / ".factory" / "continuation" / "feature"
    directory.mkdir(parents=True)
    assert continuation.intent_status(tmp_path, "feature") == {"state": "stale"}

    def decide(active, **custom):
        event = dict(hook_event_name="Stop", stop_hook_active=active, cwd=str(tmp_path))
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({**event, **custom})))
        assert main([*flags, "--stop-hook"]) == 0
        return json.loads(capsys.readouterr().out)

    assert decide(False)["decision"] == "block"
    assert decide(True) == {}
    for status in ("WAITING_FOR_HUMAN", "LOCAL_PACKAGE_READY", "BLOCKED"):
        monkeypatch.setattr(
            continuation, "persisted_intent_view", lambda *args: dict(status=status)
        )
        response = decide(False, last_assistant_message="Not a directive")
        assert ("decision" in response) == (status == "BLOCKED")
        assert "Not a directive" not in str(response)
    with pytest.raises(ValueError, match="roots must match"):
        continuation._stop_decision(
            {},
            dict(hook_event_name="Stop", cwd=str(tmp_path.parent)),
            tmp_path,
            "feature",
        )
    with pytest.raises(ValueError):
        continuation.intent_status(tmp_path, "../other")


def test_polymath_handoff_binds_the_current_receipt_and_never_relays_user_text(
    tmp_path, monkeypatch, capsys
):
    from argparse import Namespace
    from factoryline import continuation, live_activity

    report = dict(
        receipt_sha256="a" * 64,
        receipt_bound=True,
        review=dict(
            priority="reliability",
            repair="hsf",
            next_action="untrusted",
            lenses={
                name: dict(state="limited")
                for name in (
                    "correctness",
                    "security",
                    "performance",
                    "ux",
                    "reliability",
                )
            },
        ),
    )
    context = dict(state="match", receipt="a" * 64)
    monkeypatch.setattr(live_activity, "_review_context", lambda root, check: context)
    monkeypatch.setattr(
        live_activity, "_workspace_operations", lambda root: ([], report)
    )
    result = continuation._polymath_handoff(tmp_path, "sample")
    assert "HSF" in result and "untrusted" not in result
    report["receipt_sha256"] = "b" * 64
    assert not continuation._polymath_handoff(tmp_path, "sample")
    context["state"] = "changed"
    report["receipt_sha256"] = context["receipt"]
    assert not continuation._polymath_handoff(tmp_path, "sample")
    args = Namespace(
        persist_intent=False,
        dry_run=False,
        package=None,
        release_contract=None,
        usage_json=None,
        feature="sample",
        root=tmp_path,
        stop_hook=False,
    )
    assert continuation.intent_readback(args) == 0
    assert json.loads(capsys.readouterr().out) == {"state": "not_started"}


@pytest.mark.parametrize(
    ("evidence", "message"),
    [
        ("missing", "evidence is missing"),
        ("unbound", "evidence is unverified"),
        ("failed", "request an authorized retest"),
    ],
)
def test_stop_hook_separates_audit_checkpoints_from_local_retries(
    tmp_path, monkeypatch, evidence, message
):
    from factoryline import cli_first_lap, continuation, live_activity as live
    from factoryline import repo_coordination as git

    lane = dict(lane="red_team", state="BLOCK", notes="PRIVATE_REPORT")
    if evidence == "failed":
        lane.update(verdict="failed", receipt_sha256="b" * 64)
    snapshot = dict(
        base="a" * 40, head="b" * 40, change_sha256="c" * 64, paths=["app.py"]
    )
    report = cli_first_lap._seal_check(
        dict(
            schema="factory.check.v1",
            task="fix",
            scope="pr",
            verdict="BLOCK",
            elapsed_ms=5,
            budget_seconds=10,
            snapshot=snapshot,
            security_controls=dict(missing_required=["red_team"]),
            lanes=[] if evidence == "missing" else [lane],
        )
    )
    monkeypatch.setattr(git, "_check_snapshot", lambda *_: snapshot)
    monkeypatch.setattr(git, "_check_git", lambda *_: b"b" * 40 + b"\nmain\n")
    with live.app_scope(live.client_app("claude")):
        op = live.LiveOperation(
            live.live_directory(tmp_path, create=True), "factory", "check", "claude"
        )
        monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
        live.record_daily_check(tmp_path, report)
        op.record(status="finished", exit_code=2)
    reads = []
    original = live._workspace_operations

    def read(root):
        reads.append(root)
        return original(root)

    monkeypatch.setattr(live, "_workspace_operations", read)
    event = dict(hook_event_name="Stop", cwd=str(tmp_path), stop_hook_active=False)
    view = dict(status="BLOCKED")

    def decide():
        return continuation._stop_decision(view, event, tmp_path, "sample")

    response = decide()
    assert response["decision"] == "block" and message in response["reason"]
    assert report["receipt_sha256"] in response["reason"]
    assert "Do not start an audit" in response["reason"]
    assert "--persist-intent" not in str(response) and "PRIVATE_REPORT" not in str(
        response
    )
    assert reads == [tmp_path]
    snapshot["change_sha256"] = "d" * 64
    assert "RED-TEAM" not in decide()["reason"]
    event["stop_hook_active"] = True
    assert decide() == {}
    assert reads == [tmp_path, tmp_path]
