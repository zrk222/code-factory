from __future__ import annotations

import json
from pathlib import Path
from factoryline.assembly import DEFAULT_CHAIN, assemble
import sys
import pytest
from factoryline.assurance import (
    AssuranceError,
    GateNode,
    RiskDAG,
    build_cyclonedx_sbom,
    build_evidence_graph,
    build_vex,
    private_challenge_manifest,
    run_constrained,
    verify_policy_mutations,
    verify_policy_command,
)
from factoryline.blueprint import (
    BlueprintError,
    access_profile,
    build_artifact_chain,
    blueprint_projection,
    librarian_promotion,
    recall_observations,
    reflect_observations,
    retain_observation,
    signal_intent_proposal,
    team_plan,
    verify_artifact_chain,
)
from factoryline.signal_loop import capture_signal
import hashlib
from factoryline.assembly import (
    CandidateLineageError,
    verify_candidate_lineage,
)
from factoryline.cli import main
from factoryline.deep_audit import execute_deep_audit
from factoryline.graph_forensics import seal_graph_lineage
from test_deep_audit import inputs
from test_oracle_firewall import _contract
import shutil
from factoryline import capability_packs
from factoryline.capability_packs import (
    BUILTIN_ROOT,
    CapabilityPackError,
    builtin_packs,
    compose_packs,
    install_pack,
    target_inventory,
    validate_pack,
)
from factoryline.assembly import _cdte_gate
from factoryline.continuation import _next_action
from factoryline.contract import Receipt
from factoryline.protocol import ASSEMBLY_STAGE_KEYS, BASE_REQUIRED_MODULES
from factoryline.verification import (
    declare_sequence,
    quarantine_sequence,
    record_intent,
    record_outcome,
    sequence_binding,
    verify_feature,
    verify_sequence,
)
from hashlib import sha256
from factoryline.target_compiler import (
    GENERATOR_ADAPTERS,
    TARGETS,
    TargetCompileError,
    create_target_from_prd,
    create_target_from_prompt,
)
from factoryline import app_builder
from factoryline.team_pilot import (
    TeamPilotError,
    evaluate_team_pilot_readiness,
    validate_team_pilot_manifest,
    validate_team_pilot_receipt,
    write_team_pilot_artifacts,
)
from factoryline.verifier_plane import (
    RESULT_SCHEMA,
    WORKER_RESULT_SCHEMA,
    VerifierPlaneError,
    create_verifier_session,
    evaluate_progress,
    verify_verifier_result,
)
from factoryline.graph_ops import graph_ops_snapshot
from factoryline.cdte import (
    BLOCKING_SEVERITIES,
    CDTEError,
    SCAN_SCHEMA,
    detect_conflicts,
    draft_adr,
    load_registry,
    normalize_constraints,
    public_cdte_report,
    record_scan,
    resolve_conflict,
)
import math
from factoryline.enterprise_receipts import EnterpriseReceiptError, canonical_json
import textwrap
from factoryline.capability_evidence import (
    CapabilityEvidenceError,
    audit_capability_evidence,
)


def test_stage_output_evidence_counts_duplicate_meter_once_and_uses_last_ship():
    from factoryline.assembly import _stage_output_evidence

    output = (
        'log {broken\n{"meter":{"tokens_in":-1}}\n'
        '{"receipt":{"meter":{"model_calls":1,"tokens_in":7,"tokens_out":1}}}\n'
        '{"shipped":false,"intent_traceable":false}\n'
        '{"meter":{"model_calls":1,"tokens_in":7,"tokens_out":1}}\n'
        '{"shipped":true,"intent_traceable":false}\n'
        '{"shipped":true,"intent_traceable":"unverified"}'
    )
    attribution, meter, ship = _stage_output_evidence(output, ship=True)
    assert attribution is None
    assert meter.tokens_in == 7
    assert ship == {"shipped": True, "intent_traceable": False}


def test_stage_output_evidence_keeps_conflicting_usage_unknown():
    from factoryline.assembly import _stage_output_evidence

    output = (
        '{"meter":{"model_calls":1,"tokens_in":7,"tokens_out":1}}'
        '{"receipt":{"meter":{"model_calls":2,"tokens_in":11,"tokens_out":4}}}'
        '{"meter":{"model_calls":1,"tokens_in":7,"tokens_out":1}}'
    )
    _, meter, _ = _stage_output_evidence(output, ship=False)
    assert meter is None


def _detailed_result(output, *, ok=True, exit_code=0, cleanup=True, streams=True):
    raw = output.encode("utf-8")
    return {
        "ok": ok,
        "output": output,
        "stdout": raw,
        "stderr": b"",
        "exit_code": exit_code,
        "cleanup_confirmed": cleanup,
        "streams_closed": streams,
        "reason": None if ok else "process failed",
    }


def _approved_spec(monkeypatch):
    monkeypatch.setattr("factoryline.assembly._current_spec_gate", lambda *_: True)


def test_assembly_existing_targets_require_named_opt_in_and_keep_gates(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace
    from factoryline.assembly import _plan_assembly_stage

    def plan(action):
        return _plan_assembly_stage(
            tmp_path,
            "sample",
            "forgeline",
            [action, "{f}", "{f}.ssat.yaml"],
            {"forgeline": SimpleNamespace(installed=True)},
            None,
            None,
        )

    monkeypatch.delenv("FACTORY_FORGE_ADOPT_EXISTING", raising=False)
    default = plan("architect")
    monkeypatch.setenv("FACTORY_FORGE_ADOPT_EXISTING", "other")
    assert plan("architect").args == default.args
    monkeypatch.setenv("FACTORY_FORGE_ADOPT_EXISTING", "sample")
    adopted = plan("architect")
    assert adopted.args == [*default.args, "--adopt-existing"]
    assert adopted.required == default.required
    assert "--adopt-existing" not in plan("review").args


def _forge_challenge_line(caught=True):
    row = {
        "phase": "verify_tests",
        "verified": True,
        "input_fingerprint": "b" * 64,
        "attribution": {
            "n_checked": 1,
            "n_passed": 1,
            "units": [
                {
                    "passed": True,
                    "evidence": "correctly failed on stub: result"
                    if caught
                    else "exempt",
                }
            ],
        },
    }
    row["h"] = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()[:12]
    return json.dumps(row) + "\n"


@pytest.mark.parametrize("count", [True, 1.0])
def test_assembly_rejects_untyped_challenge_counts(tmp_path, monkeypatch, count):
    from factoryline import assembly

    row = json.loads(_forge_challenge_line())["attribution"]
    for field in ("n_checked", "n_passed"):
        assert assembly._forge_mutants_killed({**row, field: count}) == 0
    challenge = {"passed": True, "mutants_killed": 1, "mutants_total": count}
    monkeypatch.setattr(assembly, "_prestige_source_challenge", lambda *_: challenge)
    action = {}
    ok, _ = assembly._record_prestige_challenge(tmp_path, None, action)
    assert not ok and action["state"] == "INCOMPLETE"


def _native_challenge(root, feature, caught=True):
    path = root / ".forge" / feature / "receipts.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_forge_challenge_line(caught), encoding="utf-8")


def _prestige_intake(root, feature, score=80):
    from factoryline.intake_grill import _PRESTIGE_ANSWERS, _PRESTIGE_PILLARS

    path = root / ".factory" / "prestige-intake" / f"{feature}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "project": feature,
                "answers": dict.fromkeys(_PRESTIGE_ANSWERS, "Reviewed"),
                "pillar_scores": dict.fromkeys(_PRESTIGE_PILLARS, score),
            }
        ),
        encoding="utf-8",
    )


def test_assembly_stage_order_accepts_legacy_receipts():
    from factoryline.protocol import assembly_stage_order

    legacy = assembly_stage_order("specline", "gate_plan")
    assert legacy == assembly_stage_order("specline", "gate-plan")
    assert legacy < assembly_stage_order("specline", "unregistered")


@pytest.mark.parametrize(
    "module,argv,expected",
    [
        ("specline", ["gate", "spec", "f"], "spec"),
        ("specline", ["gate", "plan", "f"], "plan"),
        ("specline", ["gate"], None),
        ("specline", ["strict", "f"], None),
        ("forgeline", ["gate", "architected", "f"], None),
    ],
)
def test_manual_gate_phase_distinguishes_approval_from_verification(
    module, argv, expected
):
    from factoryline.contract import manual_gate_phase

    assert manual_gate_phase(module, argv) == expected


def test_assembly_manual_gates_verify_existing_approvals_without_signing(
    tmp_path, monkeypatch
):
    from specline.gates import plan_identity, receipt_path, seal_receipt

    _installed(monkeypatch, spec_gate=False)
    spec = tmp_path / "specs" / "f.md"
    spec.parent.mkdir()
    spec.write_text("reviewed spec", encoding="utf-8")
    plan = tmp_path / "plans" / "f.md"
    plan.parent.mkdir()
    plan.write_text("reviewed plan", encoding="utf-8")
    progress = tmp_path / "context" / "PROGRESS.md"
    progress.parent.mkdir()
    progress.write_text("# Review history", encoding="utf-8")
    calls = []
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda *args, **kw: calls.append(args) or _detailed_result(""),
    )
    chain = [("specline", ["gate", phase, "{f}"]) for phase in ("spec", "plan")]
    fresh = assemble(tmp_path, "f", chain=chain)
    assert fresh["paused_at"] == "spec_approval"
    assert not calls
    assert progress.read_text() == "# Review history"

    spec_hash = hashlib.sha256(spec.read_bytes()).hexdigest()
    progress.write_text(
        f"# Review history\n- [2026-01-01 00:00] GATE spec f approver=Alice strict=True sha={spec_hash[:16]}",
        encoding="utf-8",
    )
    history = progress.read_bytes()
    partial = assemble(tmp_path, "f", chain=chain)
    assert partial["paused_at"] == "plan_approval"
    assert not calls
    assert progress.read_bytes() == history

    approval = receipt_path(tmp_path, "f")
    seal_receipt(
        approval,
        {
            "schema": "specline.plan-approval.v2",
            **plan_identity(tmp_path, "f"),
            "approver": "Bob",
            "strict": True,
            "authority": "local-integrity-only",
            "issued_at": "2026-01-01T00:00:00+00:00",
        },
    )
    approved_bytes = approval.read_bytes()
    progress.write_text("# Review history", encoding="utf-8")
    plan_only = assemble(tmp_path, "f", chain=chain)
    assert plan_only["paused_at"] == "spec_approval"
    assert approval.read_bytes() == approved_bytes
    assert not calls
    progress.write_bytes(history)
    for _ in range(2):
        result = assemble(tmp_path, "f", chain=chain)
        assert result.get("paused_at") is None and result.get("halted_at") is None
        gates = [
            row
            for row in result["stages"]
            if row.get("stage") in ("gate-spec", "gate-plan")
        ]
        assert [row["status"] for row in gates] == ["ok", "ok"]
        for row, signer in zip(gates, ("Alice", "Bob")):
            payload = json.loads((tmp_path / row["receipt"]).read_text())
            checked = payload["outputs"]["approval_verification"]
            assert checked["verification_principal"] == "factoryline:automation"
            assert checked["historical_approver"] == signer
            assert checked["current_approver"] is None
        assert progress.read_bytes() == history
        assert approval.read_bytes() == approved_bytes
    plan.write_text("changed plan", encoding="utf-8")
    assert assemble(tmp_path, "f", chain=chain)["paused_at"] == "plan_approval"
    spec.write_text("changed spec", encoding="utf-8")
    assert assemble(tmp_path, "f", chain=chain)["paused_at"] == "spec_approval"
    assert not calls
    assert approval.read_bytes() == approved_bytes


def test_assembly_rechecks_spec_gate_before_forge_dispatch(tmp_path, monkeypatch):
    _installed(monkeypatch, spec_gate=False)
    spec = tmp_path / "specs" / "feature.md"
    spec.parent.mkdir()
    spec.write_text("Approved draft", encoding="utf-8")
    progress = tmp_path / "context" / "PROGRESS.md"
    progress.parent.mkdir()
    digest = hashlib.sha256(spec.read_bytes()).hexdigest()[:16]
    spec_signoff = f"- [2026-01-01 00:00] GATE spec feature approver=Alice strict=True sha={digest}"
    progress.write_text(spec_signoff, encoding="utf-8")
    calls = []
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda *_a, **_kw: calls.append("forge") or _detailed_result(""),
    )
    chain = [("forgeline", ["verify-tests", "{f}", "{f}.ssat.yaml"])]
    assert (
        assemble(tmp_path, "feature", chain=chain)["halted_at"]
        == "forgeline:verify-tests"
    )
    assert calls == ["forge"]
    progress.write_text(
        f"- [2026-01-01 00:00] GATE plan feature approver=Bob tasks=1 sha={digest}",
        encoding="utf-8",
    )
    assert (
        assemble(tmp_path, "feature", chain=chain)["halted_at"] == "specline:gate-spec"
    )
    assert calls == ["forge"]
    progress.write_text(spec_signoff, encoding="utf-8")
    spec.write_text("Changed draft", encoding="utf-8")
    blocked = assemble(tmp_path, "feature", chain=chain)
    assert blocked["halted_at"] == "specline:gate-spec"
    assert (
        blocked["next_command"]
        == "specline gate spec feature --approver <reviewer> --root ."
    )
    assert calls == ["forge"]


@pytest.mark.parametrize("caught", [None, False, True])
def test_assembly_ship_requires_proven_planted_failure(tmp_path, monkeypatch, caught):
    _installed(monkeypatch)
    spec = tmp_path / "specs" / "f.md"
    spec.parent.mkdir()
    spec.write_text("Approved draft", encoding="utf-8")
    if caught is not None:
        _native_challenge(tmp_path, "f", caught)
    calls = []
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda *_a, **_kw: calls.append("ship") or _detailed_result(""),
    )
    report = assemble(tmp_path, "f", chain=[("forgeline", ["ship", "{f}"])])
    if caught:
        assert calls == ["ship"]
        assert report["stages"][-1]["status"] == "ok"
    else:
        assert calls == []
        assert report["halted_at"] == "forgeline:ship"
        assert report["stages"][-1]["marker"] == "FORGE_CHALLENGE_REQUIRED"


@pytest.mark.parametrize(
    "readiness, killed, halted",
    [(79, 1, "prestige:intake"), (80, 0, "prestige:score"), (80, 1, None)],
)
def test_assembly_prestige_gates_intake_and_mutations(
    tmp_path, monkeypatch, readiness, killed, halted
):
    _installed(monkeypatch)
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/f.md").write_text("# f", encoding="utf-8")
    (tmp_path / "smoke").mkdir()
    (tmp_path / "smoke/f.ui").write_text("<main>Save</main>", encoding="utf-8")
    _prestige_intake(tmp_path, "f", readiness)
    calls = []
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda *_a, **_kw: calls.append("score") or _detailed_result(""),
    )
    monkeypatch.setattr(
        "factoryline.assembly._prestige_source_challenge",
        lambda *_: {"passed": True, "mutants_total": 1, "mutants_killed": killed},
    )
    report = assemble(tmp_path, "f", chain=[("prestige", ["score", "smoke/{f}.ui"])])
    assert report.get("halted_at") == halted
    assert calls == (["score"] if readiness >= 80 else [])
    if halted is None:
        receipt = json.loads((tmp_path / report["stages"][-1]["receipt"]).read_text())
        assert receipt["outputs"]["design_challenge"]["mutants_killed"] == 1
        assert "intake" in receipt["inputs"]["source_inputs"]


@pytest.mark.parametrize("changed", [None, "ui", "intake"])
def test_assembly_rechecks_prestige_evidence_before_ship(
    tmp_path, monkeypatch, changed
):
    _installed(monkeypatch)
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/f.md").write_text("# f", encoding="utf-8")
    (tmp_path / "smoke").mkdir()
    ui = tmp_path / "smoke/f.ui"
    ui.write_text("<main>Original</main>", encoding="utf-8")
    _prestige_intake(tmp_path, "f")
    _native_challenge(tmp_path, "f")
    calls = []

    def run(_cli, args, *_rest, **_keywords):
        calls.append(args[0])
        if args[0] == "strict":
            if changed == "ui":
                ui.write_text("<main>Changed</main>", encoding="utf-8")
            elif changed == "intake":
                _prestige_intake(tmp_path, "f", 81)
        return _detailed_result("")

    monkeypatch.setattr("factoryline.assembly.run_cli_detailed", run)
    monkeypatch.setattr(
        "factoryline.assembly._prestige_source_challenge",
        lambda *_: {"passed": True, "mutants_total": 1, "mutants_killed": 1},
    )
    report = assemble(
        tmp_path,
        "f",
        chain=[
            ("prestige", ["score", "smoke/{f}.ui"]),
            ("specline", ["strict", "{f}"]),
            ("forgeline", ["ship", "{f}"]),
        ],
    )
    if changed:
        assert report["stages"][-1]["marker"] == "PRESTIGE_SHIP_EVIDENCE_REQUIRED"
        assert calls == ["score", "strict"]
    else:
        assert report.get("halted_at") is None
        assert calls == ["score", "strict", "ship"]


def test_default_chain_contains_conditional_prestige_gate():
    assert (
        "prestige",
        ["score", "smoke/{f}.ui", "--json", "--strict"],
    ) in DEFAULT_CHAIN


def test_assembly_marks_prestige_not_applicable_without_ui_scope(
    tmp_path: Path, monkeypatch
):
    class Present:
        installed = True

    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [
            type(
                "Module",
                (),
                {"name": name, "installed": True, "cli": name, "role": "test"},
            )()
            for name in ("specline", "forgeline", "hsf", "prestige")
        ],
    )
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "feature.md").write_text("# feature\n", encoding="utf-8")
    report = assemble(
        tmp_path,
        "feature",
        chain=[("prestige", ["score", "smoke/{f}.ui", "--json", "--strict"])],
    )
    assert report["stages"][0]["status"] == "skipped"
    assert report["stages"][0]["reason"] == "ui_scope_not_declared"


def test_assembly_fails_closed_when_release_contract_declares_missing_ui_scope(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [
            type(
                "Module",
                (),
                {"name": name, "installed": True, "cli": name, "role": "test"},
            )()
            for name in ("specline", "forgeline", "hsf", "prestige")
        ],
    )
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "feature.md").write_text("# feature\n", encoding="utf-8")
    contract = tmp_path / ".factory/release-contracts/feature.json"
    contract.parent.mkdir(parents=True)
    contract.write_text(
        json.dumps({"required_stages": ["prestige:score"]}), encoding="utf-8"
    )

    report = assemble(
        tmp_path,
        "feature",
        chain=[("prestige", ["score", "smoke/{f}.ui", "--json", "--strict"])],
    )

    assert report["stages"][0]["marker"] == "UI_SCOPE_REQUIRED_EVIDENCE_MISSING"
    assert report["halted_at"] == "prestige:score"


@pytest.mark.parametrize("outcome", ["undeclared", "pass", "fail", "invalid"])
def test_declared_prestige_states_retains_the_verdict(tmp_path, monkeypatch, outcome):
    _installed(monkeypatch)
    monkeypatch.setattr("factoryline.assembly.cli_command", lambda name: name)
    _prestige_intake(tmp_path, "feature")
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "feature.md").write_text("# feature\n", encoding="utf-8")
    (tmp_path / "smoke").mkdir()
    (tmp_path / "smoke" / "feature.ui").write_text(
        "<main>Save</main>", encoding="utf-8"
    )
    if outcome != "undeclared":
        contract = tmp_path / ".factory/release-contracts/feature.json"
        contract.parent.mkdir(parents=True)
        contract.write_text(
            json.dumps({"required_stages": ["prestige:states"]}), encoding="utf-8"
        )

    payload = {
        "filename": "feature.ui",
        "score": 80 if outcome == "fail" else 100,
        "threshold": 90,
        "passed": outcome != "fail",
        "findings_count": int(outcome == "fail"),
        "findings": [
            {
                "rule": "RULE-003",
                "message": "Review the undo path",
                "evidence": "heuristic",
            }
        ]
        if outcome == "fail"
        else [],
    }
    calls = []

    def run(cli, args, root, **kwargs):
        calls.append((cli, args))
        output = "invalid JSON" if outcome == "invalid" else json.dumps(payload)
        return _detailed_result(
            output, ok=outcome != "fail", exit_code=int(outcome == "fail")
        )

    monkeypatch.setattr("factoryline.assembly.run_cli_detailed", run)
    chain = [(module, args) for module, args in DEFAULT_CHAIN if args[0] == "states"]
    report = assemble(tmp_path, "feature", chain=chain)
    if outcome == "undeclared":
        assert calls == []
        assert report["stages"][0]["reason"] == "interaction_states_not_declared"
        return
    assert calls == [
        ("prestige", ["states", "smoke/feature.ui", "--json", "--threshold", "90"])
    ]
    (stage,) = report["stages"]
    assert stage["status"] == ("ok" if outcome == "pass" else "failed")
    if outcome == "invalid":
        assert stage["design_states"]["status"] == "unavailable"
        assert report["next_command"] == "prestige states --help"
    else:
        assert stage["design_states"]["score"] == payload["score"]
        assert stage["design_states"]["findings"] == payload["findings"]
    (saved,) = (tmp_path / "receipts").glob("prestige-feature-states-*.json")
    assert (
        json.loads(saved.read_text(encoding="utf-8"))["outputs"]["design_states"]
        == stage["design_states"]
    )


def test_assembly_preserves_explicit_unverified_forge_intent_status_in_standard_receipt(
    tmp_path: Path, monkeypatch
):
    class Module:
        def __init__(self, name: str):
            self.name = name
            self.installed = True
            self.cli = name
            self.role = "test"

    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [Module(name) for name in ("specline", "forgeline", "hsf", "prestige")],
    )
    ship_line = {
        "phase": "ship",
        "ts": "2026-08-24T12:01:00Z",
        "shipped": True,
        "intent_hash": "a" * 64,
        "obligations": "1/1",
    }
    forge_receipts = tmp_path / ".forge" / "adapter-feature" / "receipts.jsonl"
    forge_receipts.parent.mkdir(parents=True)
    forge_receipts.write_text(
        _forge_challenge_line() + json.dumps(ship_line) + "\n", encoding="utf-8"
    )
    _approved_spec(monkeypatch)
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "adapter-feature.md").write_text(
        "# adapter\n", encoding="utf-8"
    )
    cli_output = json.dumps(
        {
            "shipped": True,
            "intent_traceable": False,
            "meter": {"model_calls": 2, "tokens_in": 300, "tokens_out": 0},
            "intent_hash": "a" * 64,
            "obligations_met": "1/1",
        }
    )
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda *args, **kwargs: _detailed_result(cli_output),
    )

    report = assemble(
        tmp_path, "adapter-feature", chain=[("forgeline", ["ship", "{f}"])]
    )

    assert report["stages"][0]["status"] == "ok"
    receipts = list(
        (tmp_path / "receipts").glob("forgeline-adapter-feature-ship-*.json")
    )
    assert len(receipts) == 1
    payload = json.loads(receipts[0].read_text(encoding="utf-8"))
    adapter = payload["outputs"]["intent_trace"]
    assert adapter["schema"] == "factoryline.intent-trace.v1"
    assert adapter["intent_traceable"] is False
    assert adapter["shipped"] is True
    assert adapter["intent_hash"] == "a" * 64
    assert adapter["obligations"] == "1/1"
    assert len(adapter["forge_receipt_sha256"]) == 64
    assert adapter["authority"]["execution"] is False

    from factoryline.live_activity import live_view_snapshot
    from factoryline.verification import _hash

    row = live_view_snapshot(tmp_path)["assembly"]["recent_stages"][-1]
    (intent_path,) = tmp_path.rglob("0001.intent.json")
    assert row["receipt_sha256"] == _hash(payload)
    assert row["intent_sha256"] == _hash(json.loads(intent_path.read_bytes()))
    assert row["sequence_position"] == 1
    assert (row["model_calls"], row["tokens_in"], row["tokens_out"]) == (2, 300, 0)
    assert "receipt_path" not in row and "outputs" not in row


def test_assembly_omits_inferred_forge_intent_trace_when_cli_flag_is_missing(
    tmp_path: Path, monkeypatch
):
    class Module:
        def __init__(self, name: str):
            self.name = name
            self.installed = True
            self.cli = "forge" if name == "forgeline" else name
            self.role = "test"

    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [Module(name) for name in ("specline", "forgeline", "hsf", "prestige")],
    )
    _approved_spec(monkeypatch)
    forge_receipts = tmp_path / ".forge" / "missing-adapter" / "receipts.jsonl"
    forge_receipts.parent.mkdir(parents=True)
    forge_receipts.write_text(
        _forge_challenge_line() + json.dumps({"phase": "ship", "shipped": True}) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "missing-adapter.md").write_text(
        "# adapter\n", encoding="utf-8"
    )
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda *args, **kwargs: _detailed_result('{"shipped":true}'),
    )

    assemble(tmp_path, "missing-adapter", chain=[("forgeline", ["ship", "{f}"])])

    receipts = list(
        (tmp_path / "receipts").glob("forgeline-missing-adapter-ship-*.json")
    )
    payload = json.loads(receipts[0].read_text(encoding="utf-8"))
    assert "intent_trace" not in payload["outputs"]


def test_assembly_enrolls_and_records_detailed_cli_attempts(tmp_path, monkeypatch):
    class Module:
        def __init__(self, name):
            self.name = name
            self.installed = True
            self.cli = name
            self.role = "test"

    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [Module(name) for name in ("specline", "forgeline", "hsf", "prestige")],
    )
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "repeat.md").write_text("# repeat\n", encoding="utf-8")
    _approved_spec(monkeypatch)
    _native_challenge(tmp_path, "repeat")
    seen = []

    def run_detailed(*args, **kwargs):
        position = len(seen) + 1
        (directory,) = (tmp_path / ".factory/run-sequences/repeat").iterdir()
        assert (directory / "manifest.json").is_file()
        assert (directory / f"{position:04d}.intent.json").is_file()
        assert not (directory / f"{position:04d}.outcome.json").exists()
        receipts = list((tmp_path / "receipts").glob("forgeline-repeat-ship-*.json"))
        assert len(receipts) == len(seen) + 1
        enrolled_rows = [
            json.loads(path.read_text(encoding="utf-8")) for path in receipts
        ]
        enrolled = next(
            row
            for row in enrolled_rows
            if row["outputs"]["cli_action"]["action_id"]
            not in {action["action_id"] for action in seen}
        )
        assert enrolled["ok"] is False
        assert enrolled["outputs"]["cli_action"]["state"] == "ENROLLED"
        seen.append(enrolled["outputs"]["cli_action"])
        return _detailed_result("out", ok=True)

    monkeypatch.setattr("factoryline.assembly.run_cli_detailed", run_detailed)
    report = assemble(
        tmp_path,
        "repeat",
        chain=[("forgeline", ["ship", "{f}"]), ("forgeline", ["ship", "{f}"])],
    )
    assert report["sequence_recorded"] is True
    assert report["sequence_run_id"] == report["run_id"]
    sequence = verify_sequence(tmp_path, "repeat", report["sequence_run_id"], set())
    assert sequence["ok"]
    assert len(sequence["stages"]) == 2
    assert [row["status"] for row in report["stages"]] == ["ok", "ok"]
    assert [row["attempt"] for row in seen] == [1, 2]
    assert seen[0]["action_id"] != seen[1]["action_id"]
    receipts = list((tmp_path / "receipts").glob("forgeline-repeat-ship-*.json"))
    assert len(receipts) == 2
    for path in receipts:
        payload = json.loads(path.read_text(encoding="utf-8"))
        action = payload["outputs"]["cli_action"]
        assert payload["ok"] is True
        assert payload["run_id"] == action["action_id"]
        assert payload["outputs"]["assembly_run_id"] == report["run_id"]
        assert action["state"] == "COMPLETED"
        assert action["stdout_bytes"] == 3
        assert len(action["stdout_sha256"]) == 64
        assert action["stderr_bytes"] == 0
        assert action["cleanup_confirmed"] is True
        assert action["streams_closed"] is True
        assert "args" not in action


def _record_assembly_approvals(tmp_path, specs, feature):
    from specline.gates import plan_identity, receipt_path, seal_receipt

    progress = tmp_path / "context" / "PROGRESS.md"
    progress.parent.mkdir()
    digest = hashlib.sha256((specs / f"{feature}.md").read_bytes()).hexdigest()
    progress.write_text(
        f"# Progress\n- [2026-01-01 00:00] GATE spec {feature} approver=reviewer strict=True sha={digest[:16]}",
        encoding="utf-8",
    )
    # Native SpecLine approval receipts require a valid feature identifier.
    approval = None
    if " " not in feature:
        approval = receipt_path(tmp_path, feature)
        seal_receipt(
            approval,
            {
                "schema": "specline.plan-approval.v2",
                **plan_identity(tmp_path, feature),
                "approver": "reviewer",
                "strict": True,
                "authority": "local-integrity-only",
            },
        )
    return approval


def _check_invalidated_approvals(tmp_path, feature, pause, approval, calls):
    from factoryline.continuation import continue_assembly

    specs = tmp_path / "specs"
    if pause == "changed-spec":
        previous = (specs / f"{feature}.md").read_bytes()
        (specs / f"{feature}.md").write_bytes(previous + b" changed")
        blocked = continue_assembly(tmp_path, feature)
        assert blocked["halted_at"] == "sequence:resume"
        assert "inputs changed" in blocked["next_action"]["label"]
        assert "review" not in calls
        (specs / f"{feature}.md").write_bytes(previous)
    if pause == "approval-revoked":
        reviewed = approval.read_bytes()
        approval.unlink()
        blocked = continue_assembly(tmp_path, feature)
        assert blocked["paused_at"] == "plan_approval"
        assert "review" not in calls
        approval.write_bytes(reviewed)


@pytest.mark.parametrize(
    "feature, scoped_module, pause",
    [
        ("complete", None, None),
        ("Checkout API v2", None, None),
        ("ui", "prestige", None),
        ("decision", "hsf", None),
        ("resume", None, "unchanged"),
        ("resume", None, "changed-spec"),
        ("resume", None, "approval-revoked"),
        ("resume", None, "interrupted"),
        ("resume", None, "scope-change"),
    ],
)
def test_default_assembly_binds_whole_run_with_optional_scopes_absent(
    tmp_path, monkeypatch, feature, scoped_module, pause
):
    from types import SimpleNamespace

    _approved_spec(monkeypatch)
    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [
            SimpleNamespace(name=name, installed=name != scoped_module, cli=name)
            for name in ("specline", "forgeline", "hsf", "prestige")
        ],
    )
    specs = tmp_path / "specs"
    specs.mkdir()
    (specs / f"{feature}.md").write_text("# Complete", encoding="utf-8")
    (tmp_path / "plans").mkdir()
    (tmp_path / "plans" / f"{feature}.md").write_text(
        "# Approved Plan", encoding="utf-8"
    )
    approval = _record_assembly_approvals(tmp_path, specs, feature)
    (specs / f"{feature}.ssat.yaml").write_text("version: 1", encoding="utf-8")
    forge = tmp_path / ".forge" / feature
    forge.mkdir(parents=True)
    (forge / "state.json").write_text('{"state":"architected"}', encoding="utf-8")
    payload = {
        "shipped": True,
        "intent_traceable": True,
        "intent_hash": "a" * 64,
        "intent_evidence": {"sealed_hash": "a" * 64},
    }
    challenge = {"verified": True, "input_fingerprint": "b" * 64}
    from hashlib import sha256

    row = {
        **challenge,
        "phase": "verify_tests",
        "attribution": {
            "n_checked": 1,
            "n_passed": 1,
            "units": [
                {
                    "passed": True,
                    "evidence": "correctly failed on stub: expected result",
                }
            ],
        },
    }
    row["h"] = sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()[:12]
    (forge / "receipts.jsonl").write_text(
        json.dumps(row)
        + "\n"
        + json.dumps({**payload, "phase": "ship", "obligations": "1/1"})
        + "\n",
        encoding="utf-8",
    )

    if scoped_module:
        stage = "score" if scoped_module == "prestige" else "compile"
        Receipt(scoped_module, stage, feature, True).write(tmp_path)

    calls = []

    def detailed(_cli, args, *_args, **_kwargs):
        calls.append(args[0])
        if pause and args[0] == "architect":
            (forge / "state.json").write_text(
                '{"state":"scaffolded"}', encoding="utf-8"
            )
        output = {
            "ship": json.dumps({**payload, "obligations_met": "1/1"}),
            "verify-tests": json.dumps(challenge),
        }.get(args[0], "")
        return _detailed_result(output)

    monkeypatch.setattr("factoryline.assembly.run_cli_detailed", detailed)
    monkeypatch.setattr(
        "factoryline.contract._validated_forge_acceptance", lambda *_: True
    )
    report = assemble(tmp_path, feature)
    assert "gate" not in calls
    if approval is None:
        assert report["paused_at"] == "plan_approval"
        assert "architect" not in calls
        return
    if pause:
        from factoryline.continuation import continue_assembly

        assert report["paused_at"] == "implementation_fill", report
        original_id = report["run_id"]
        assert calls.count("architect") == 1 and "review" not in calls
        assert report["next_argv"][:4] == [
            "forge",
            "fill",
            feature,
            f"specs/{feature}.ssat.yaml",
        ]
        (forge / "state.json").write_text('{"state":"filled"}', encoding="utf-8")
        _check_invalidated_approvals(tmp_path, feature, pause, approval, calls)
        if pause == "interrupted":
            from factoryline.verification import quarantine_sequence

            active = verify_sequence(tmp_path, feature, original_id, set())
            position = active["missing_positions"][0]["position"]
            record_intent(tmp_path, feature, original_id, position)
            blocked = continue_assembly(tmp_path, feature)
            assert blocked["next_action"]["next_argv"][:5] == [
                "factory",
                "sequence",
                "quarantine",
                feature,
                original_id,
            ]
            assert "review" not in calls
            quarantine_sequence(
                tmp_path, feature, original_id, "Inspected interrupted review"
            )
            replacement = continue_assembly(tmp_path, feature)
            assert replacement["run_id"] != original_id
            evidence = verify_sequence(tmp_path, feature, original_id, set())
            assert evidence["quarantined"] and evidence["missing_positions"][0][
                "missing"
            ] == ["outcome"]
            assert not verify_feature(tmp_path, feature)["shippable"]
            return
        if pause == "scope-change":
            from factoryline.continuation import continuation_summary
            from factoryline.verification import quarantine_sequence

            ui = tmp_path / "smoke" / f"{feature}.ui"
            ui.parent.mkdir(exist_ok=True)
            ui.write_text("<main>New scope</main>", encoding="utf-8")
            blocked = continue_assembly(tmp_path, feature)
            assert blocked["halted_at"] == "sequence:manifest"
            assert all(
                stage["status"] != "resumed"
                for stage in continuation_summary(blocked)["stages"]
            )
            assert "review" not in calls
            quarantine_sequence(tmp_path, feature, original_id, "Reviewed scope change")
            assert verify_sequence(tmp_path, feature, original_id, set())["quarantined"]
            return
        report = continue_assembly(tmp_path, feature)
        assert report["run_id"] == original_id
        assert report["status"] == "completed"
        assert calls.count("architect") == calls.count("strict") == 1
        from factoryline.continuation import continuation_summary

        summary = continuation_summary(report)
        resumed = [row for row in summary["stages"] if row["status"] == "resumed"]
        strict = next(row for row in resumed if row["stage"] == "strict")
        receipt = Receipt.from_dict(
            json.loads((tmp_path / strict["receipt"]).read_bytes())
        )
        assert receipt.feature == feature and receipt.module == "specline"
        assert receipt.inputs["sequence_run_id"] == original_id
        assert verify_feature(tmp_path, feature, sequence_run_id=original_id)[
            "shippable"
        ]
    result = verify_feature(tmp_path, feature)

    if scoped_module:
        assert report["halted_at"] == f"{scoped_module}:{stage}"
        result = verify_feature(tmp_path, feature)
        assert result["whole_run"]["basis"] == report["run_id"]
        assert result["whole_run"]["status"] == "incomplete"
        assert not result["shippable"]
        return

    assert "halted_at" not in report
    assert "paused_at" not in report
    assert result["whole_run"]["basis"] == report["run_id"]
    assert result["whole_run"]["assured"] is True
    assert result["shippable"] is True, result["blockers"]


def test_assembly_cleanup_failure_does_not_mark_cli_action_success(
    tmp_path, monkeypatch
):
    class Module:
        def __init__(self, name):
            self.name = name
            self.installed = True
            self.cli = name
            self.role = "test"

    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [Module(name) for name in ("specline", "forgeline", "hsf", "prestige")],
    )
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "bad.md").write_text("# bad\n", encoding="utf-8")
    _approved_spec(monkeypatch)
    _native_challenge(tmp_path, "bad")
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda *args, **kwargs: _detailed_result(
            "out", ok=False, exit_code=0, cleanup=False
        ),
    )
    report = assemble(tmp_path, "bad", chain=[("forgeline", ["ship", "{f}"])])
    assert report["stages"][0]["status"] == "failed"
    path = next((tmp_path / "receipts").glob("forgeline-bad-ship-*.json"))
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["ok"] is False
    assert payload["outputs"]["cli_action"]["state"] == "INCOMPLETE"


def test_cli_action_rejects_malformed_detailed_result():
    from factoryline.assembly import _cli_action_result

    ok, facts = _cli_action_result({"ok": True, "exit_code": False, "stdout": "raw"})
    assert ok is False
    assert facts["state"] == "INCOMPLETE"
    assert facts["stdout_bytes"] is None
    assert facts["stdout_sha256"] is None


def test_cli_action_id_binds_release_binding():
    from factoryline.assembly import _AssemblyStage, _cli_action_id

    stage = _AssemblyStage(
        "forgeline", "forgeline", ["ship", "{f}"], "ship", "forgeline:ship", True, True
    )
    first = _cli_action_id("run", stage, 1, {"release": "a" * 64})
    changed = _cli_action_id("run", stage, 1, {"release": "b" * 64})

    assert first != changed


def _records():
    return [
        {
            "evidence_id": "root",
            "tenant_id": "acme",
            "stage": "strict",
            "verdict": "VERIFIED",
            "parent_ids": [],
        },
        {
            "evidence_id": "child",
            "tenant_id": "acme",
            "stage": "compile",
            "verdict": "VERIFIED",
            "parent_ids": ["root"],
        },
    ]


def test_evidence_graph_is_deterministic_and_rejects_cycles():
    first = build_evidence_graph(_records(), tenant_id="acme")
    second = build_evidence_graph(list(reversed(_records())), tenant_id="acme")
    assert first["graph_sha256"] == second["graph_sha256"]
    assert first["roots"] == ["root"] and first["heads"] == ["child"]
    cyclic = [
        {"evidence_id": "a", "tenant_id": "acme", "parent_ids": ["b"]},
        {"evidence_id": "b", "tenant_id": "acme", "parent_ids": ["a"]},
    ]
    with pytest.raises(AssuranceError) as error:
        build_evidence_graph(cyclic, tenant_id="acme")
    assert error.value.code == "E_GRAPH_CYCLE"


def test_risk_dag_selects_impacted_gates_and_dependencies():
    dag = RiskDAG(
        [
            GateNode("contract", 5, paths=("factoryline/",)),
            GateNode("tests", 3, depends_on=("contract",), paths=("tests/",)),
            GateNode("docs", 1, paths=("docs/",)),
        ]
    )
    plan = dag.plan(["tests/test_api.py"], minimum_risk=3)
    assert plan["selected"] == ["contract", "tests"]
    with pytest.raises(AssuranceError) as error:
        RiskDAG(
            [GateNode("a", 1, depends_on=("b",)), GateNode("b", 1, depends_on=("a",))]
        )
    assert error.value.code == "E_DAG_CYCLE"


def test_runner_contains_cwd_and_reports_process_boundary(tmp_path):
    result = run_constrained([sys.executable, "-c", "print('ok')"], root=tmp_path)
    assert result["ok"] is True
    assert result["isolation"] == "process-boundary"
    with pytest.raises(AssuranceError) as error:
        run_constrained([sys.executable, "-c", "print('no')"], root=tmp_path, cwd="..")
    assert error.value.code == "E_RUNNER_CWD"


def test_sbom_and_vex_are_sorted_and_hashed():
    sbom = build_cyclonedx_sbom(
        [
            {"name": "z", "version": "1"},
            {"name": "a", "version": "2"},
        ]
    )
    assert [item["name"] for item in sbom["components"]] == ["a", "z"]
    assert sbom["bom_sha256"]
    vex = build_vex(
        [{"vulnerability": "CVE-1", "component": "a", "status": "not_affected"}]
    )
    assert vex["entries"][0]["status"] == "not_affected"


def test_policy_mutation_challenge_detects_hollow_policy_and_private_manifest_hides_payload():
    policy = {
        "rules": [{"id": "tests", "required": True}, {"id": "review", "required": True}]
    }
    result = verify_policy_mutations(
        policy,
        lambda value: len(value["rules"]) == 2
        and all(rule.get("required") for rule in value["rules"]),
    )
    assert result["status"] == "VERIFIED"
    hollow = verify_policy_mutations(policy, lambda value: True)
    assert hollow["status"] == "HOLLOW_POLICY"
    manifest = private_challenge_manifest(
        "private", [{"input": "secret"}], tenant_id="acme"
    )
    assert "secret" not in str(manifest)
    assert manifest["challenge_count"] == 1


def test_policy_command_challenge_proves_default_shaped_policy_rules(tmp_path):
    script = tmp_path / "evaluate_policy.py"
    script.write_text(
        "import json, sys\n"
        "p = json.load(open(sys.argv[1], encoding='utf-8'))\n"
        "ok = p.get('release', {}).get('require_ci') is True and p.get('quality', {}).get('require_hollow_tests') is True\n"
        "raise SystemExit(0 if ok else 1)\n",
        encoding="utf-8",
    )
    policy = {
        "schema": "factory.policy.v1",
        "release": {"require_ci": True},
        "quality": {"require_hollow_tests": True},
    }
    verified = verify_policy_command(
        policy,
        [sys.executable, str(script), "{policy}"],
        root=tmp_path,
    )
    assert verified["status"] == "VERIFIED"
    hollow = verify_policy_command(
        policy,
        [sys.executable, "-c", "raise SystemExit(0)", "{policy}"],
        root=tmp_path,
    )
    assert hollow["status"] == "HOLLOW_POLICY"


def test_cli_verify_policy_writes_a_receipt(tmp_path, capsys):
    from factoryline.cli import main

    (tmp_path / "factory.policy.json").write_text(
        json.dumps({"release": {"require_ci": True}}), encoding="utf-8"
    )
    script = tmp_path / "evaluate.py"
    script.write_text(
        "import json, sys\n"
        "p = json.load(open(sys.argv[1], encoding='utf-8'))\n"
        "raise SystemExit(0 if p.get('release', {}).get('require_ci') is True else 1)\n",
        encoding="utf-8",
    )
    challenge = tmp_path / "policy.challenge.json"
    challenge.write_text(
        json.dumps(
            {"command": [sys.executable, str(script), "{policy}"], "timeout": 30}
        ),
        encoding="utf-8",
    )
    assert (
        main(["verify-policy", "--root", str(tmp_path), "--challenge", str(challenge)])
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "VERIFIED"
    assert (tmp_path / ".factory" / "policy-challenges" / "verify-policy.json").exists()


def _observation(**overrides):
    payload = {
        "source": "run-1",
        "source_digest": "a" * 64,
        "project": "factory",
        "subject": "release gate",
        "classification": "fact",
        "entities": ["cadence"],
        "tags": ["release"],
        "observed_at": "2026-09-22T12:00:00Z",
        "summary": "The release cadence gate is enforced during preflight.",
    }
    payload.update(overrides)
    return retain_observation(**payload)


def test_memory_retain_recall_reflect_and_librarian_promotion() -> None:
    observation = _observation()
    recalled = recall_observations([observation], project="factory", query="cadence")
    assert recalled["marker"] == "BLUEPRINT_MEMORY_RECALLED"
    assert len(recalled["matches"]) == 1
    reflection = reflect_observations([observation])
    assert reflection["projects"][0]["classes"] == {"fact": 1}
    gold = librarian_promotion(
        observation,
        reviewer="human-release-authority",
        stage="gold",
        source_digest="a" * 64,
        feedback="Confirmed against the release receipt.",
    )
    assert gold["stage"] == "gold"
    assert gold["human_approved"] is True


def test_librarian_rejects_source_drift_and_contested_gold() -> None:
    observation = _observation()
    with pytest.raises(BlueprintError, match="source digest"):
        librarian_promotion(
            observation,
            reviewer="reviewer",
            stage="silver",
            source_digest="b" * 64,
        )
    with pytest.raises(BlueprintError, match="contested"):
        librarian_promotion(
            observation,
            reviewer="reviewer",
            stage="gold",
            source_digest="a" * 64,
            contested=True,
        )


def test_signal_becomes_agent_proposed_intent_not_an_automatic_task(tmp_path) -> None:
    signal = capture_signal(
        tmp_path,
        source="sentry",
        title="Checkout timeout",
        body="Observed timeout in the checkout journey.",
        authorization="owner_supplied",
        outcomes=["Restore checkout completion"],
    )
    proposal = signal_intent_proposal(signal, owner="product-owner")
    assert proposal["status"] == "agent_proposed"
    assert proposal["requires_human_confirmation"] is True
    assert proposal["authority"]["create_intent"] is False


def test_access_profile_is_disjoint_and_explicitly_non_enforcing() -> None:
    profile = access_profile(
        workspace="repo",
        read_write=["src"],
        read_only=["reference"],
        masked=["strategy"],
    )
    assert profile["enforcement"] == "declaration_only"
    with pytest.raises(BlueprintError, match="disjoint"):
        access_profile(workspace="repo", read_write=["src"], masked=["src"])


def test_team_plan_is_typed_and_never_dispatches() -> None:
    plan = team_plan(
        plan_id="release-review",
        intent_digest="c" * 64,
        workers=[
            {
                "id": "planner",
                "kind": "bot",
                "model_tier": "frontier",
                "tools": ["spec"],
            },
            {
                "id": "builder",
                "kind": "subagent",
                "model_tier": "workhorse",
                "tools": ["edit"],
            },
        ],
        tasks=[
            {"id": "plan", "worker_id": "planner", "acceptance": "sealed plan exists"},
            {
                "id": "build",
                "worker_id": "builder",
                "dependencies": ["plan"],
                "acceptance": "candidate exists",
            },
        ],
    )
    assert plan["dispatcher"]["started"] is False
    assert all(value is False for value in plan["authority"].values())
    with pytest.raises(BlueprintError, match="worker_id"):
        team_plan(
            plan_id="bad",
            intent_digest="c" * 64,
            workers=[{"id": "planner", "model_tier": "frontier"}],
            tasks=[{"id": "build", "worker_id": "missing", "acceptance": "x"}],
        )


def test_projection_counts_only_hash_valid_receipts(tmp_path) -> None:
    directory = tmp_path / ".factory" / "blueprint"
    directory.mkdir(parents=True)
    (directory / "memory.json").write_text(
        __import__("json").dumps(_observation()), encoding="utf-8"
    )
    (directory / "bad.json").write_text("{}", encoding="utf-8")
    projection = blueprint_projection(tmp_path)
    assert projection["counts"]["factory.blueprint-memory.v1"] == 1
    assert projection["invalid_count"] == 1


def test_artifact_chain_binds_intent_spec_and_plan_and_detects_drift() -> None:
    chain = build_artifact_chain(
        intent="# Intent\nShip a safe checkout.",
        spec="# Spec\nThe checkout must be idempotent.",
        plan="# Plan\nRun the six audit lanes.",
        author="product-owner",
        project="checkout",
        intent_status="approved",
        files_changed=["src/checkout.py"],
        work_order=["implement", "audit", "review"],
        risks=["duplicate charge"],
        proof_of_completion=["pytest tests/test_checkout.py", "factory proof-review"],
    )
    verified = verify_artifact_chain(chain)
    assert verified["marker"] == "BLUEPRINT_ARTIFACT_CHAIN_VERIFIED"
    assert verified["lineage"] == "intent -> spec -> plan"
    assert all(value is False for value in verified["authority"].values())
    chain["documents"]["plan"]["text"] = "changed"
    with pytest.raises(BlueprintError, match="TAMPERED|drift"):
        verify_artifact_chain(chain)


def test_artifact_chain_requires_proof_contract() -> None:
    with pytest.raises(BlueprintError, match="required"):
        build_artifact_chain(
            intent="intent",
            spec="spec",
            plan="plan",
            author="owner",
            project="demo",
            files_changed=[],
            work_order=["build"],
            proof_of_completion=[],
        )


def _steps() -> list[dict]:
    return [
        {
            "sequence": 1,
            "superstep": 1,
            "node_id": "verify",
            "checkpoint_id": "cp-1",
            "reads": [],
            "writes": [],
            "evidence": [{"path": "evidence/verify.json", "sha256": "a" * 64}],
            "side_effects": [],
            "decision": {"route": "next", "reason": "candidate evidence checked"},
        }
    ]


def _manifest(
    root: Path, oracle: Path, candidate: str, deep: Path, graph: Path
) -> Path:
    rows = []
    for identifier, kind, path in (
        ("deep", "deep_audit", deep),
        ("graph", "graph_lineage", graph),
    ):
        rows.append(
            {
                "id": identifier,
                "kind": kind,
                "path": path.relative_to(root).as_posix(),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
    path = root / "continuity.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.candidate-lineage-input.v1",
                "id": "candidate-review",
                "candidate_sha256": candidate,
                "oracle_contract": {
                    "path": oracle.relative_to(root).as_posix(),
                    "contract_sha256": json.loads(oracle.read_text())[
                        "contract_sha256"
                    ],
                },
                "evidence": rows,
                "authority": "none",
            }
        ),
        encoding="utf-8",
    )
    return path


def _fixture(root: Path) -> tuple[Path, Path, Path, Path, str]:
    oracle = _contract(root)
    args, *_ = inputs(root, clean=True)
    audit = execute_deep_audit(*args)
    deep = Path(audit["receipt_path"])
    candidate = audit["receipt"]["candidate_sha256"]
    steps = root / "steps.json"
    steps.write_text(json.dumps(_steps()), encoding="utf-8")
    graph = root / "graph.json"
    seal_graph_lineage("run-1", "review", steps, graph, candidate_sha256=candidate)
    return (
        oracle,
        deep,
        graph,
        _manifest(root, oracle, candidate, deep, graph),
        candidate,
    )


def test_candidate_lineage_verifies_one_current_candidate(tmp_path: Path):
    _, _, _, manifest, candidate = _fixture(tmp_path)
    result = verify_candidate_lineage(tmp_path, manifest)
    assert result["marker"] == "CANDIDATE_LINEAGE_VERIFIED"
    assert result["candidate_sha256"] == candidate
    assert result["evidence_kinds"] == ["deep_audit", "graph_lineage"]
    assert result["release_approval"] is False
    assert all(value is False for value in result["authority"].values())


def test_cli_surfaces_continuity_receipt_without_authority(tmp_path: Path, capsys):
    _, _, _, manifest, _ = _fixture(tmp_path)
    assert (
        main(
            [
                "graph",
                "lineage-continuity",
                str(manifest),
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["marker"] == "CANDIDATE_LINEAGE_VERIFIED"
    assert payload["release_approval"] is False


def test_legacy_graph_is_readable_but_not_strictly_candidate_bound(tmp_path: Path):
    oracle, deep, _, _, candidate = _fixture(tmp_path)
    steps = tmp_path / "legacy-steps.json"
    steps.write_text(json.dumps(_steps()), encoding="utf-8")
    legacy = tmp_path / "legacy.json"
    seal_graph_lineage("run-legacy", "review", steps, legacy)
    manifest = _manifest(tmp_path, oracle, candidate, deep, legacy)
    with pytest.raises(CandidateLineageError) as raised:
        verify_candidate_lineage(tmp_path, manifest)
    assert raised.value.code == "E_CANDIDATE_LINEAGE_GRAPH"


def test_mixed_candidate_graph_fails_closed(tmp_path: Path):
    oracle, deep, _, _, candidate = _fixture(tmp_path)
    steps = tmp_path / "other-steps.json"
    steps.write_text(json.dumps(_steps()), encoding="utf-8")
    graph = tmp_path / "other.json"
    seal_graph_lineage("run-other", "review", steps, graph, candidate_sha256="b" * 64)
    manifest = _manifest(tmp_path, oracle, candidate, deep, graph)
    with pytest.raises(CandidateLineageError) as raised:
        verify_candidate_lineage(tmp_path, manifest)
    assert raised.value.code == "E_CANDIDATE_LINEAGE_GRAPH"


def test_stale_evidence_digest_and_incomplete_kinds_fail_closed(tmp_path: Path):
    oracle, deep, graph, manifest, _ = _fixture(tmp_path)
    payload = json.loads(manifest.read_text())
    payload["evidence"][0]["sha256"] = "c" * 64
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(CandidateLineageError) as raised:
        verify_candidate_lineage(tmp_path, manifest)
    assert raised.value.code == "E_CANDIDATE_LINEAGE_EVIDENCE"

    payload["evidence"] = [payload["evidence"][1]]
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(CandidateLineageError) as raised:
        verify_candidate_lineage(tmp_path, manifest)
    assert raised.value.code == "E_CANDIDATE_LINEAGE_EVIDENCE"


def test_oracle_authority_and_workspace_paths_fail_closed(tmp_path: Path):
    oracle, deep, graph, manifest, candidate = _fixture(tmp_path)
    payload = json.loads(manifest.read_text())
    payload["authority"] = {"publish": True}
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(CandidateLineageError) as raised:
        verify_candidate_lineage(tmp_path, manifest)
    assert raised.value.code == "E_CANDIDATE_LINEAGE_AUTHORITY"

    payload["authority"] = "none"
    payload["oracle_contract"]["path"] = "../outside.json"
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(CandidateLineageError) as raised:
        verify_candidate_lineage(tmp_path, manifest)
    assert raised.value.code == "E_CANDIDATE_LINEAGE_PATH"

    link = tmp_path / "oracle-link.json"
    try:
        link.symlink_to(oracle)
    except OSError:
        pytest.skip("symlink creation is unavailable on this Windows host")
    payload["oracle_contract"]["path"] = link.name
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(CandidateLineageError) as raised:
        verify_candidate_lineage(tmp_path, manifest)
    assert raised.value.code == "E_CANDIDATE_LINEAGE_PATH"


EXPECTED_TARGETS = {"agent-ui", "api", "cli", "mcp", "mobile", "web", "worker"}
EXPECTED_KINDS = {"target", "surface", "language", "capability", "data", "ops"}


def test_builtin_target_packs_are_signed_and_mutation_tested():
    packs = builtin_packs()
    assert len(packs) == 30
    assert {item["kind"] for item in packs} == EXPECTED_KINDS
    assert {
        item["target_kind"] for item in packs if item["kind"] == "target"
    } == EXPECTED_TARGETS
    for item in packs:
        result = validate_pack(Path(item["path"]))
        assert result["valid"] is True
        assert result["signature"]["verified"] is True
        assert result["mutations"]["attempted"] == 10
        assert result["mutations"]["rejected"] == 10


def test_target_inventory_is_derived_from_packs():
    inventory = target_inventory()
    assert set(inventory) == EXPECTED_TARGETS
    assert inventory["agent-ui"]["pack_id"] == "target-agent-ui"
    assert inventory["worker"]["entrypoint"] == "python -m worker.main"


def test_builtin_discovery_ignores_python_cache_directories(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    root = tmp_path / "builtin_packs"
    shutil.copytree(BUILTIN_ROOT / "target-worker", root / "target-worker")
    (root / "__pycache__").mkdir()
    monkeypatch.setattr(capability_packs, "BUILTIN_ROOT", root)

    packs = builtin_packs()

    assert [item["id"] for item in packs] == ["target-worker"]


def test_tampered_pack_fails_closed(tmp_path: Path):
    source = BUILTIN_ROOT / "target-worker"
    tampered = tmp_path / "target-worker"
    shutil.copytree(source, tampered)
    manifest = json.loads((tampered / "pack.yaml").read_text(encoding="utf-8"))
    manifest["summary"] = "tampered"
    (tampered / "pack.yaml").write_text(json.dumps(manifest), encoding="utf-8")

    result = validate_pack(tampered)

    assert result["valid"] is False
    assert any(
        "signed pack payload does not match current files" in item
        for item in result["errors"]
    )
    assert result["failure"]["causal_code"] == "PACK_VALIDATION_FAILED"


def test_pack_signatures_are_portable_across_text_line_endings(tmp_path: Path):
    source = BUILTIN_ROOT / "target-worker"
    copied = tmp_path / "target-worker"
    shutil.copytree(source, copied)
    for path in copied.rglob("*"):
        if not path.is_file() or path.name == "pack.signature.json":
            continue
        data = path.read_bytes()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        path.write_bytes(
            text.replace("\r\n", "\n")
            .replace("\r", "\n")
            .replace("\n", "\r\n")
            .encode("utf-8")
        )

    result = validate_pack(copied)

    assert result["valid"] is True
    assert result["signature"]["verified"] is True


def test_hollow_canary_manifest_is_rejected_before_install(tmp_path: Path):
    source = BUILTIN_ROOT / "target-web"
    broken = tmp_path / "target-web"
    shutil.copytree(source, broken)
    canaries = broken / "canaries" / "manifest.json"
    canaries.write_text(
        '{"schema":"factory.pack.canaries.v1","canaries":[]}', encoding="utf-8"
    )

    result = validate_pack(broken)

    assert result["valid"] is False
    assert "canary manifest must be non-empty" in result["errors"]


def test_pack_sub_manifest_with_a_foreign_schema_is_rejected(tmp_path: Path):
    source = BUILTIN_ROOT / "target-web"
    broken = tmp_path / "target-web"
    shutil.copytree(source, broken)
    goldens = broken / "goldens" / "manifest.json"
    payload = json.loads(goldens.read_text(encoding="utf-8"))
    goldens.write_text(
        json.dumps({**payload, "schema": "factory.pack.canaries.v1"}), encoding="utf-8"
    )

    result = validate_pack(broken, verify_signature=False, mutate=False)

    assert result["valid"] is False
    assert (
        "goldens/manifest.json schema must be factory.pack.goldens.v1"
        in result["errors"]
    )


def test_install_is_verified_and_refuses_implicit_replacement(tmp_path: Path):
    source = BUILTIN_ROOT / "target-mobile"
    result = install_pack(source, tmp_path)
    installed = tmp_path / ".factory" / "packs" / "target-mobile"
    assert result["marker"] == "PACK_INSTALLED_VERIFIED"
    assert installed.is_dir()
    assert validate_pack(installed)["valid"] is True

    with pytest.raises(CapabilityPackError, match="PACK_EXISTS"):
        install_pack(source, tmp_path)


def test_install_rejects_pack_id_path_escape(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    monkeypatch.setattr(
        capability_packs,
        "validate_pack",
        lambda *args, **kwargs: {
            "valid": True,
            "pack_id": "../escape",
            "version": "1.0.0",
            "signature": {"verified": True},
            "mutations": {"attempted": 5, "rejected": 5},
            "errors": [],
        },
    )
    with pytest.raises(CapabilityPackError, match="PACK_PATH_INVALID"):
        install_pack(BUILTIN_ROOT / "target-worker", tmp_path)
    assert not (tmp_path / ".factory" / "escape").exists()


def test_force_install_restores_previous_pack_when_swap_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    source = BUILTIN_ROOT / "target-worker"
    install_pack(source, tmp_path)
    destination = tmp_path / ".factory" / "packs" / "target-worker"
    sentinel = destination / "local-sentinel.txt"
    sentinel.write_text("previous-install", encoding="utf-8")
    original_replace = capability_packs.os.replace
    calls = 0

    def fail_final_swap(src, dst):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated final swap failure")
        return original_replace(src, dst)

    monkeypatch.setattr(capability_packs.os, "replace", fail_final_swap)
    with pytest.raises(CapabilityPackError) as caught:
        install_pack(source, tmp_path, force=True)
    assert caught.value.code == "PACK_INSTALL_FAILED"
    assert "PACK_ROLLBACK_RESTORED" in caught.value.markers
    assert sentinel.read_text(encoding="utf-8") == "previous-install"


def test_cli_lists_verified_packs(capsys: pytest.CaptureFixture[str]):
    assert main(["pack", "list"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["packs"]) == 30
    assert all(
        item["valid"] and item["signature"]["verified"] for item in payload["packs"]
    )


def test_pack_composition_is_hash_bound_and_has_no_execution_authority(tmp_path: Path):
    result = compose_packs(
        [
            BUILTIN_ROOT / "target-web",
            BUILTIN_ROOT / "surface-nextjs",
            BUILTIN_ROOT / "language-typescript",
            BUILTIN_ROOT / "capability-auth",
        ],
        tmp_path,
        name="review-portal",
    )

    assert result["marker"] == "PACK_COMPOSITION_VERIFIED"
    assert result["pack_count"] == 4
    assert result["target_kind"] == "web"
    assert result["authority"] == {
        "generate": False,
        "execute": False,
        "deploy": False,
        "publish": False,
    }
    assert len(result["composition_sha256"]) == 64
    assert Path(result["path"]).is_file()
    assert {item["id"] for item in result["packs"]} == {
        "target-web",
        "surface-nextjs",
        "language-typescript",
        "capability-auth",
    }


def test_pack_composition_rejects_incompatible_target(tmp_path: Path):
    with pytest.raises(CapabilityPackError, match="PACK_COMPOSITION_INCOMPATIBLE"):
        compose_packs(
            [
                BUILTIN_ROOT / "target-worker",
                BUILTIN_ROOT / "surface-expo",
            ],
            tmp_path,
        )


def test_pack_composition_preserves_existing_file_when_atomic_swap_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
):
    composition_root = tmp_path / ".factory" / "pack-compositions"
    composition_root.mkdir(parents=True)
    destination = composition_root / "api-stack.json"
    destination.write_text('{"previous": true}\n', encoding="utf-8")

    def fail_swap(_source, _destination):
        raise OSError("simulated composition swap failure")

    monkeypatch.setattr(capability_packs.os, "replace", fail_swap)
    with pytest.raises(CapabilityPackError) as caught:
        compose_packs(
            [
                BUILTIN_ROOT / "target-api",
                BUILTIN_ROOT / "language-python",
            ],
            tmp_path,
            name="api-stack",
            force=True,
        )

    assert caught.value.code == "PACK_COMPOSITION_WRITE_FAILED"
    assert "PACK_COMPOSITION_ROLLBACK_PRESERVED" in caught.value.markers
    assert destination.read_text(encoding="utf-8") == '{"previous": true}\n'
    assert not list(composition_root.glob(".api-stack.json.*.tmp"))


def test_pack_compose_cli_writes_review_plan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    assert (
        main(
            [
                "pack",
                "compose",
                str(BUILTIN_ROOT / "target-api"),
                str(BUILTIN_ROOT / "language-python"),
                str(BUILTIN_ROOT / "capability-auth"),
                "--root",
                str(tmp_path),
                "--name",
                "api-stack",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["target_kind"] == "api"
    assert "PACK_COMPOSITION_NO_EXECUTION_AUTHORITY" in payload["markers"]


"""Integration: the CDTE gate inside the assembly line.

These exercise `_cdte_gate` directly. Without them the gate's import and regex
paths are never executed by the suite, and a NameError would ship silently.
"""


def _write(root, feature, constraints):
    (root / "specs").mkdir(parents=True, exist_ok=True)
    (root / "specs" / f"{feature}.nfr.json").write_text(
        json.dumps({"constraints": constraints}), encoding="utf-8"
    )


CONFLICTING = [
    {
        "constraintId": "c-001",
        "category": "performance",
        "metric": "p95_latency_ms",
        "value": 50,
        "operator": "lt",
    },
    {
        "constraintId": "c-002",
        "category": "security",
        "metric": "field_level_encryption",
        "value": "aes-256",
    },
]
CLEAN = [
    {
        "constraintId": "c-001",
        "category": "scalability",
        "metric": "max_websocket_sessions",
        "value": 5000,
        "operator": "gte",
    },
]


def test_gate_is_skipped_when_no_constraints_file(tmp_path):
    """Additive by design: existing repos keep working untouched."""
    assert _cdte_gate(tmp_path, "checkout") is None


def test_gate_blocks_on_a_critical_conflict(tmp_path):
    _write(tmp_path, "checkout", CONFLICTING)
    outcome = _cdte_gate(tmp_path, "checkout")
    assert outcome["blocking"] is True
    assert outcome["stage"]["status"] == "blocked"
    assert outcome["stage"]["marker"] == "FAIL_CLOSED_ENGAGED"
    assert outcome["summary"]["requires_hitl_escalation"] is True


def test_gate_passes_a_clean_spec(tmp_path):
    _write(tmp_path, "checkout", CLEAN)
    outcome = _cdte_gate(tmp_path, "checkout")
    assert outcome["blocking"] is False
    assert outcome["stage"]["status"] == "ok"
    assert outcome["summary"]["conflicts"] == []


def test_gate_fails_closed_on_unreadable_declared_constraints(tmp_path):
    """A declared constraints file is an obligation, not an optional hint."""
    (tmp_path / "specs").mkdir(parents=True)
    (tmp_path / "specs" / "checkout.nfr.json").write_text("{not json", encoding="utf-8")
    outcome = _cdte_gate(tmp_path, "checkout")
    assert outcome["blocking"] is True
    assert outcome["stage"]["status"] == "blocked"
    assert outcome["stage"]["marker"] == "CDTE_INPUT_INVALID"


def test_gate_degrades_on_malformed_constraints(tmp_path):
    _write(tmp_path, "checkout", [{"category": "performance"}])  # no metric
    outcome = _cdte_gate(tmp_path, "checkout")
    assert outcome["blocking"] is True
    assert outcome["stage"]["status"] == "blocked"
    assert "CONSTRAINT_FIELD_MISSING" in outcome["stage"]["reason"]


def test_feature_names_are_sanitized_into_run_ids(tmp_path):
    """Feature names allow characters a run id does not; the gate must not
    raise RUN_ID_INVALID on a legitimate feature name."""
    _write(tmp_path, "Checkout API v2", CONFLICTING)
    outcome = _cdte_gate(tmp_path, "Checkout API v2")
    assert outcome["blocking"] is True
    assert outcome["summary"]["run_id"] == "checkout-api-v2"


def test_gate_is_rerunnable(tmp_path):
    """Assembly reruns constantly; the gate must not refuse its own receipt."""
    _write(tmp_path, "checkout", CONFLICTING)
    first = _cdte_gate(tmp_path, "checkout")
    second = _cdte_gate(tmp_path, "checkout")
    assert first["summary"]["conflicts"] == second["summary"]["conflicts"]


def test_continuation_offers_a_resolve_command(tmp_path):
    action = _next_action("nfr_conflict", "checkout")
    assert action["kind"] == "command"
    assert "cdte resolve" in action["command"]
    assert action["requires_human"] is True


# Synthetic whole-run evidence fixtures

STAGES = [f"{m}:{s}" for m, s in ASSEMBLY_STAGE_KEYS if m in BASE_REQUIRED_MODULES]


def digest(value):
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    ).hexdigest()


def put(path, value):
    path.write_text(json.dumps(value))


def _bound_ship_fixture(root, feature, monkeypatch):
    """Use exact native-line binding with an isolated SpecLine acceptance stub."""
    digest = "a" * 64
    native = root / ".forge" / feature / "receipts.jsonl"
    native.parent.mkdir(parents=True, exist_ok=True)
    trace = {"shipped": True, "intent_traceable": True, "intent_hash": digest}
    line = json.dumps({**trace, "phase": "ship"})
    native.write_text(line + "\n", encoding="utf-8")
    source = root / "acceptance-source.md"
    source.write_bytes(b"Approved intent")
    envelope = {
        "sealed_hash": digest,
        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
    }
    monkeypatch.setattr(
        "factoryline.contract._validated_forge_acceptance",
        lambda _, __, evidence, seal: evidence == envelope
        and seal == digest
        and hashlib.sha256(source.read_bytes()).hexdigest()
        == envelope["source_sha256"],
    )
    trace["forge_receipt_sha256"] = hashlib.sha256(line.encode()).hexdigest()
    return {"intent_trace": trace, "intent_evidence": envelope}


@pytest.fixture
def run(tmp_path, monkeypatch):
    import factoryline.verification as module

    # Deterministic producer clock. No trusted-clock claim.
    ticks = iter(f"2026-11-23T08:{i // 60:02d}:{i % 60:02d}+00:00" for i in range(1000))
    monkeypatch.setattr(module, "_now", lambda: next(ticks))
    manifest = declare_sequence(tmp_path, "sample", "run1", STAGES)
    directory = tmp_path / ".factory/run-sequences/sample/run1"
    receipts = []
    ship_outputs = _bound_ship_fixture(tmp_path, "sample", monkeypatch)
    for position, stage in enumerate(STAGES, 1):
        record_intent(tmp_path, "sample", "run1", position)
        owner, name = stage.split(":")
        outputs = ship_outputs if name == "ship" else {}
        receipt = Receipt(
            owner,
            name,
            "sample",
            True,
            inputs=sequence_binding(manifest, position),
            outputs=outputs,
            ts=module._now(),
        )
        path = receipt.write(tmp_path)
        receipts.append(path)
        record_outcome(tmp_path, "sample", "run1", position, path)
    return tmp_path, directory, receipts


def verify(run):
    return verify_feature(
        run[0], "sample", strict_sequence=True, sequence_run_id="run1"
    )


def test_live_receipt_check_binds_activity_to_disk_and_rejects_stale_records(run):
    import http.client
    from threading import Thread
    from http.server import ThreadingHTTPServer
    from factoryline.studio import _ActivityHandler
    from factoryline.live_activity import (
        LiveActivity,
        live_view_snapshot,
        check_live_stage,
        activity_identity,
    )

    root, directory, receipts = run
    assert activity_identity(root)["stage_records"] == "local.v1"
    job = LiveActivity(root, "run1", "sample", len(receipts))
    job.start()
    outcome = json.loads((directory / "0001.outcome.json").read_bytes())
    owner, name = outcome["stage"].split(":")
    job.stage_started(owner, name)
    job.stage_finished(owner, name, "ok", outcome=outcome)
    key = live_view_snapshot(root)["assembly"]["recent_stages"][0]["evidence_id"]
    assert check_live_stage(root, "../receipts/") == {"matches": False}
    handler = type(
        "Activity", (_ActivityHandler,), {"studio_root": root, "studio_token": "test"}
    )
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            connection = http.client.HTTPConnection(
                "127.0.0.1", server.server_port, timeout=4
            )
            headers = {"X-Factory-Stage": key}
            connection.request("GET", "/api/live/receipt", headers=headers)
            response = connection.getresponse()
            response.read()
            assert response.status == 403
            headers["X-Factory-Studio-Token"] = "test"
            connection.request("GET", "/api/live/receipt", headers=headers)
            assert json.loads(connection.getresponse().read()) == {"matches": True}
            connection.close()
        finally:
            server.shutdown()
            thread.join()
    raw = receipts[0].read_bytes()
    put(receipts[0], json.loads(raw) | {"ok": False})
    assert check_live_stage(root, key) == {"matches": False}
    receipts[0].write_bytes(raw)
    assert check_live_stage(root, key) == {"matches": True}
    LiveActivity(root, "run2", "sample", 1).start()
    assert check_live_stage(root, key) == {"matches": False}


def test_complete_positive_and_default(run):
    result = verify(run)
    assert result["shippable"] is True
    assert result["sequence"]["status"] == "passed"
    legacy = verify_feature(run[0], "sample")
    assert legacy["shippable"] is True
    assert legacy["sequence"]["status"] == "not_requested"
    assert legacy["whole_run"]["assured"] is True
    assert legacy["whole_run"]["basis"] == "run1"


@pytest.mark.parametrize(
    "changed", ["acceptance-source.md", ".forge/sample/receipts.jsonl"]
)
def test_current_ship_intent_blocks_changed_evidence(run, changed):
    (run[0] / changed).write_bytes(b"Changed")
    verdict = verify(run)
    assert not verdict["shippable"]
    assert not verdict["sequence"]["ok"]
    assert verdict["sequence"]["status"] == "stale"
    assert not verdict["whole_run"]["assured"]
    assert any(
        row["code"] == "INTENT_TRACE_STALE_OR_UNBOUND" for row in verdict["blockers"]
    )


def test_missing_stage3_intent_is_incomplete(run):
    (run[1] / "0003.intent.json").unlink()
    result = verify(run)
    assert not result["shippable"]
    assert result["sequence"]["status"] == "incomplete"
    assert result["sequence"]["missing_positions"] == [
        {"position": 3, "stage": STAGES[2], "missing": ["intent"]}
    ]


def test_missing_plan_is_unverifiable(run):
    (run[1] / "manifest.json").unlink()
    result = verify(run)
    assert not result["shippable"]
    assert result["sequence"]["status"] == "unverifiable"


def test_missing_plan_names_the_missing_plan_without_a_path(run):
    (run[1] / "manifest.json").unlink()
    sequence = verify(run)["sequence"]
    assert sequence["status"] == "unverifiable"
    assert sequence["blockers"] == [
        {"code": "SEQUENCE_PLAN_MISSING", "detail": "no declared plan for this run"}
    ]
    assert sequence["missing_positions"] == []
    assert str(run[0]) not in json.dumps(sequence)


def test_late_plan_even_with_rebound_hashes_is_unverifiable(run):
    manifest_path = run[1] / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["declared_at"] = "2026-11-23T08:00:02+00:00"
    put(manifest_path, manifest)
    # Rebind all hashes to avoid merely testing stale hash detection.
    for position, receipt_path in enumerate(run[2], 1):
        binding = sequence_binding(manifest, position)
        intent_path = run[1] / f"{position:04d}.intent.json"
        intent = json.loads(intent_path.read_text()) | binding
        put(intent_path, intent)
        native = json.loads(receipt_path.read_text())
        native["inputs"].update(binding)
        put(receipt_path, native)
        path = run[1] / f"{position:04d}.outcome.json"
        outcome = json.loads(path.read_text()) | binding
        outcome.update(intent_sha256=digest(intent), receipt_sha256=digest(native))
        put(path, outcome)
    result = verify(run)
    assert result["sequence"]["status"] == "unverifiable"
    assert "chronology" in result["sequence"]["blockers"][0]["detail"]


@pytest.mark.parametrize(
    "name,value",
    [
        ("sequence_run_id", "different"),
        ("sequence_position", 1),
        ("sequence_manifest_sha256", "0" * 64),
        ("feature", "other"),
        ("stage", "forgeline:ship"),
        ("schema", "other"),
        ("recorded_at", "not-a-date"),
        ("recorded_at", "2026-11-23T08:00:00"),
    ],
)
def test_bad_intent_rejected(run, name, value):
    path = run[1] / "0003.intent.json"
    put(path, json.loads(path.read_text()) | {name: value})
    assert verify(run)["sequence"]["status"] == "unverifiable"


@pytest.mark.parametrize(
    "mutation",
    [
        "missing",
        "hash",
        "intent_hash",
        "traversal",
        "other_stage",
        "failed",
        "binding",
        "timestamp",
    ],
)
def test_native_outcome_binding(run, mutation):
    path = run[1] / "0003.outcome.json"
    outcome = json.loads(path.read_text())
    native_path = run[2][2]
    native = json.loads(native_path.read_text())
    if mutation == "missing":
        native_path.unlink()
    elif mutation == "hash":
        native["outputs"]["changed"] = True
        put(native_path, native)
    elif mutation == "intent_hash":
        outcome["intent_sha256"] = "0" * 64
    elif mutation == "traversal":
        outcome["receipt_path"] = "../elsewhere.json"
    else:
        if mutation == "other_stage":
            native["stage"] = "not-declared"
        if mutation == "failed":
            native["ok"] = False
        if mutation == "binding":
            native["inputs"]["sequence_run_id"] = "run2"
        if mutation == "timestamp":
            native["ts"] = "2026-11-23T08:59:59+00:00"
        put(native_path, native)
        outcome["receipt_sha256"] = digest(native)
    put(path, outcome)
    result = verify(run)
    assert not result["shippable"]
    assert result["sequence"]["status"] == (
        "failed" if mutation == "failed" else "unverifiable"
    )


def test_missing_outcome_lists_position(run):
    (run[1] / "0003.outcome.json").unlink()
    assert verify(run)["sequence"]["missing_positions"][0]["missing"] == ["outcome"]


def test_extra_event_not_silently_ignored(run):
    put(run[1] / "9999.intent.json", {})
    assert verify(run)["sequence"]["status"] == "unverifiable"


def test_selected_run_never_falls_back_to_old_run(run):
    result = verify_feature(
        run[0], "sample", strict_sequence=True, sequence_run_id="run2"
    )
    assert not result["shippable"]
    assert result["sequence"]["status"] == "unverifiable"


def test_missing_run_id_fail_closed(run):
    result = verify_feature(run[0], "sample", strict_sequence=True)
    assert not result["shippable"]
    assert result["sequence"]["status"] == "unverifiable"


def test_plan_cannot_omit_required_gates(run):
    path = run[1] / "manifest.json"
    value = json.loads(path.read_text())
    value["stages"] = value["stages"][:2]
    put(path, value)
    assert "omits required" in verify(run)["sequence"]["blockers"][0]["detail"]


@pytest.mark.parametrize("identity", ["../escape", "/tmp/escape", "", "a/b", "."])
def test_safe_ids(tmp_path, identity):
    with pytest.raises(ValueError):
        declare_sequence(tmp_path, "f", identity, ["specline:strict"])


def test_writer_does_not_rewrite_plan_or_events(run):
    with pytest.raises(FileExistsError):
        declare_sequence(run[0], "sample", "run1", STAGES)
    with pytest.raises(FileExistsError):
        record_intent(run[0], "sample", "run1", 1)
    with pytest.raises(FileExistsError):
        record_outcome(run[0], "sample", "run1", 1, run[2][0])


def test_boolean_position_not_integer(run):
    path = run[1] / "0001.intent.json"
    put(path, json.loads(path.read_text()) | {"sequence_position": True})
    assert verify(run)["sequence"]["status"] == "unverifiable"


def test_symlink_event_rejected(run, tmp_path):
    path = run[1] / "0003.intent.json"
    target = tmp_path / "outside.json"
    target.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(target)
    assert verify(run)["sequence"]["status"] == "unverifiable"


def test_cli_strict_sequence(run, capsys):
    from factoryline.cli import main

    assert (
        main(
            [
                "verify",
                "sample",
                "--root",
                str(run[0]),
                "--strict-sequence",
                "--sequence-run-id",
                "run1",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["sequence"]["status"] == "passed"
    (run[1] / "0003.intent.json").unlink()
    assert (
        main(
            [
                "verify",
                "sample",
                "--root",
                str(run[0]),
                "--strict-sequence",
                "--sequence-run-id",
                "run1",
            ]
        )
        == 1
    )
    assert "SEQUENCE INCOMPLETE" in capsys.readouterr().out


def test_cli_sequence_output_names_missing_position_and_stage(run, capsys):
    from factoryline.cli import main

    (run[1] / "0003.intent.json").unlink()
    assert (
        main(
            [
                "verify",
                "sample",
                "--root",
                str(run[0]),
                "--strict-sequence",
                "--sequence-run-id",
                "run1",
            ]
        )
        == 1
    )
    assert (
        f"SEQUENCE INCOMPLETE - position 3 {STAGES[2]} missing intent"
        in capsys.readouterr().out
    )


def test_explicit_run_selection_implies_strict(run):
    (run[1] / "0003.intent.json").unlink()
    result = verify_feature(run[0], "sample", sequence_run_id="run1")
    assert result["strict_sequence"] is True
    assert not result["shippable"]


def test_selected_run_cannot_borrow_ship_intent(run):
    # Rewrite synthetic selected ship before rebinding its outcome, then add an
    # unrelated good ship. Legacy sees the good ship, strict must not borrow it.
    path = run[2][-1]
    native = json.loads(path.read_text())
    assert native["stage"] == "ship"
    native["outputs"] = {}
    put(path, native)
    outcome_path = run[1] / f"{len(STAGES):04d}.outcome.json"
    outcome = json.loads(outcome_path.read_text())
    outcome["receipt_sha256"] = digest(native)
    put(outcome_path, outcome)
    Receipt(
        "forgeline",
        "ship",
        "sample",
        True,
        outputs={"intent_trace": {"intent_traceable": True, "shipped": True}},
    ).write(run[0])
    default = verify_feature(run[0], "sample")
    assert not default["shippable"]
    assert default["whole_run"]["status"] == "superseded"
    assert not verify(run)["shippable"]
    assert any(b["code"] == "INTENT_TRACE_MISSING" for b in verify(run)["blockers"])


def test_empty_intent_cannot_pass_with_matching_hash(run):
    put(run[1] / "0003.intent.json", {})
    path = run[1] / "0003.outcome.json"
    outcome = json.loads(path.read_text())
    outcome["intent_sha256"] = digest({})
    put(path, outcome)
    assert verify(run)["sequence"]["status"] == "unverifiable"


def test_empty_outcome_cannot_pass(run):
    put(run[1] / "0003.outcome.json", {})
    assert verify(run)["sequence"]["status"] == "unverifiable"


def test_legacy_gate_only_without_recorded_plan(run):
    (run[1] / "manifest.json").unlink()
    run[1].rename(run[0] / "archived-run")
    result = verify_feature(run[0], "sample")
    assert result["shippable"]
    assert not result["whole_run"]["assured"]
    assert result["whole_run"]["status"] == "not_evaluated"


def test_newest_whole_plan_blocks_even_with_passing_latest_receipts(run):
    declare_sequence(run[0], "sample", "paused", STAGES)
    result = verify_feature(run[0], "sample")
    assert not result["shippable"]
    assert result["whole_run"]["basis"] == "paused"
    assert result["whole_run"]["status"] == "incomplete"
    assert len(result["whole_run"]["missing_positions"]) == len(STAGES)


def test_subset_does_not_displace_whole_basis(run):
    declare_sequence(run[0], "sample", "subset", STAGES[:1])
    result = verify_feature(run[0], "sample")
    assert result["shippable"]
    assert result["whole_run"]["basis"] == "run1"


def test_invalid_inventory_requires_visible_quarantine(run, capsys):
    from factoryline.cli import main

    directory = run[1].with_name("damaged")
    directory.mkdir()
    manifest = directory / "manifest.json"
    manifest.write_text("{")
    assert verify_feature(run[0], "sample")["whole_run"]["status"] == "unverifiable"
    assert (
        main(
            [
                "sequence",
                "quarantine",
                "sample",
                "damaged",
                "--root",
                str(run[0]),
                "--reason",
                "partially written manifest",
            ]
        )
        == 0
    )
    assert manifest.read_text() == "{"
    with pytest.raises(FileExistsError):
        quarantine_sequence(run[0], "sample", "damaged", "replace")
    with pytest.raises(ValueError, match="unverifiable run"):
        quarantine_sequence(run[0], "sample", "run1", "skip healthy basis")
    capped = verify_feature(run[0], "sample")
    assert capped["shippable"]
    assert capped["whole_run"]["recovered"] == ["damaged"]
    assert main(["verify", "sample", "--root", str(run[0])]) == 0
    assert "SEQUENCE RECOVERED" in capsys.readouterr().out
    put(directory / "quarantine.json", {})
    assert not verify_feature(run[0], "sample")["shippable"]


def test_quarantine_does_not_hide_superseding_native_receipts(run):
    root = run[0]
    declare_sequence(root, "sample", "damaged", STAGES)
    stage_module, stage_name = STAGES[0].split(":")
    Receipt(stage_module, stage_name, "sample", True).write(root)
    (run[1].with_name("damaged") / "manifest.json").unlink()
    quarantine_sequence(root, "sample", "damaged", "missing manifest")
    result = verify_feature(root, "sample")
    assert not result["shippable"]
    assert result["whole_run"]["status"] == "superseded"
    assert result["whole_run"]["recovered"] == ["damaged"]


def test_quarantine_without_older_basis_requires_fresh_run(run):
    root, directory, _ = run
    (directory / "manifest.json").unlink()
    quarantine_sequence(root, "sample", "run1", "missing manifest")
    result = verify_feature(root, "sample")
    assert not result["shippable"]
    assert result["whole_run"]["status"] == "incomplete"
    assert verify(run)["sequence"]["quarantined"] is True


def test_stray_run_inventory_entry_fails_closed(run):
    (run[1].parent / "unexpected.json").write_text("{}")
    result = verify_feature(run[0], "sample")
    assert not result["shippable"]
    assert result["whole_run"]["status"] == "unverifiable"


@pytest.mark.parametrize(
    "malformed",
    [" " * (1024 * 1024 + 1), "[" * 10000],
    ids=["oversized", "deeply-nested"],
)
def test_invalid_manifest_resource_bounds_fail_closed(run, malformed):
    (run[1] / "manifest.json").write_text(malformed, encoding="utf-8")
    result = verify_feature(run[0], "sample")
    assert not result["shippable"]
    assert result["whole_run"]["status"] == "unverifiable"


def test_existing_gate_only_receipts_accept_legacy_feature_name(tmp_path):
    feature = "Checkout API v2"
    for stage_id in STAGES:
        module, stage = stage_id.split(":")
        outputs = {"intent_trace": {"shipped": True, "intent_traceable": True}}
        Receipt(module, stage, feature, True, outputs=outputs).write(tmp_path)
    verdict = verify_feature(tmp_path, feature)
    assert verdict["shippable"]
    assert verdict["whole_run"]["status"] == "not_evaluated"


def test_new_scope_blocks_fallback_to_gate_only_after_whole_run(run):
    root, _, _ = run
    Receipt("prestige", "score", "sample", True).write(root)
    result = verify_feature(root, "sample")
    assert not result["shippable"]
    assert result["whole_run"]["status"] == "incomplete"


def test_mission_ship_handoff_preserves_release_supersession(run):
    from factoryline.specforge_promotion import _mission_ship_evidence
    from factoryline.verification import _now

    root, _, _ = run
    feature, run_id = "sample", "mission"
    manifest = declare_sequence(root, feature, run_id, ["forgeline:ship"])
    record_intent(root, feature, run_id, 1)
    trace = {"shipped": True, "intent_traceable": True, "intent_hash": "a" * 64}
    ship = Receipt(
        "forgeline",
        "ship",
        feature,
        True,
        ts=_now(),
        inputs=sequence_binding(manifest, 1),
        outputs={"intent_trace": trace},
    ).write(root)
    record_outcome(root, feature, run_id, 1, ship)

    verification = verify_feature(root, feature)
    assert not verification["shippable"]
    assert verification["whole_run"]["status"] == "superseded"
    assert _mission_ship_evidence(root, feature, trace)
    assert not _mission_ship_evidence(root, feature, {**trace, "intent_hash": "b" * 64})
    outcome = (
        root / ".factory" / "run-sequences" / feature / run_id / "0001.outcome.json"
    )
    outcome.unlink()
    assert not _mission_ship_evidence(root, feature, trace)


def _installed(
    monkeypatch, names=("specline", "forgeline", "hsf", "prestige"), *, spec_gate=True
):
    from types import SimpleNamespace

    monkeypatch.setattr(
        "factoryline.assembly.detect",
        lambda: [
            SimpleNamespace(name=name, installed=True, cli=name) for name in names
        ],
    )
    if spec_gate:
        _approved_spec(monkeypatch)


_FORGE_CHAIN = [
    ("forgeline", ["architect", "{f}", "{f}.ssat.yaml"]),
    ("forgeline", ["review", "{f}", "{f}.ssat.yaml"]),
    ("forgeline", ["arch-gate", "{f}", "{f}.ssat.yaml"]),
    ("forgeline", ["verify-tests", "{f}", "{f}.ssat.yaml"]),
]


@pytest.mark.parametrize(
    "state, history, skipped",
    [
        ("scaffolded", [], ["architect"]),
        ("filled", [], ["architect"]),
        ("reviewed", [], ["architect", "review"]),
        ("arch_gated", [], ["architect", "review", "arch-gate"]),
        ("tests_verified", [], ["architect", "review", "arch-gate"]),
        ("shipped", [], ["architect", "review", "arch-gate"]),
        ("blocked", [{"state": "blocked", "failed_gate": "review"}], ["architect"]),
        (
            "blocked",
            [{"state": "blocked", "failed_gate": "verify_tests"}],
            ["architect", "review", "arch-gate"],
        ),
        ("blocked", [{"state": "blocked", "note": "unknown"}], []),
    ],
)
def test_assembly_skips_forge_stages_the_run_is_already_past(
    tmp_path, monkeypatch, state, history, skipped
):
    from factoryline.assembly import _forge_stages_proven

    _installed(monkeypatch)
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "f.md").write_text("# f\n", encoding="utf-8")
    (tmp_path / "specs" / "f.ssat.yaml").write_text("name: f\n", encoding="utf-8")
    forge = tmp_path / ".forge" / "f"
    forge.mkdir(parents=True)
    (forge / "state.json").write_text(
        json.dumps({"state": state, "history": history}), encoding="utf-8"
    )
    ran = []
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda _cli, args, *_a, **_k: ran.append(args[0]) or _detailed_result(""),
    )
    report = assemble(tmp_path, "f", chain=_FORGE_CHAIN)
    rows = {row["stage"]: row for row in report["stages"]}
    assert [
        name
        for name, row in rows.items()
        if row.get("reason") == "forge_state_satisfied"
    ] == skipped
    assert all(
        rows[name]["marker"] == "FORGE_STAGE_ALREADY_SATISFIED" for name in skipped
    )
    if state != "scaffolded":
        assert ran == [
            name
            for name in ("architect", "review", "arch-gate", "verify-tests")
            if name not in skipped
        ]
    assert _forge_stages_proven(tmp_path, "f")[0] == state


def test_required_forge_stage_is_not_skipped_without_a_prior_passing_receipt(
    tmp_path, monkeypatch
):
    from factoryline.assembly import _prior_passing_receipt

    _installed(monkeypatch)
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "f.md").write_text("# f\n", encoding="utf-8")
    (tmp_path / "specs" / "f.ssat.yaml").write_text("name: f\n", encoding="utf-8")
    forge = tmp_path / ".forge" / "f"
    forge.mkdir(parents=True)
    (forge / "state.json").write_text(
        '{"state": "reviewed", "history": []}', encoding="utf-8"
    )
    contract = tmp_path / ".factory/release-contracts/f.json"
    contract.parent.mkdir(parents=True)
    contract.write_text(
        json.dumps({"required_stages": ["forgeline:review"]}), encoding="utf-8"
    )
    ran = []
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda _cli, args, *_a, **_k: ran.append(args[0]) or _detailed_result(""),
    )
    assemble(tmp_path, "f", chain=_FORGE_CHAIN[:2])
    assert ran == ["review"]
    assert (
        _prior_passing_receipt(tmp_path, "f", "forgeline", "review") is not None
    )  # the run above passed
    ran.clear()
    report = assemble(tmp_path, "f", chain=_FORGE_CHAIN[:2])
    assert ran == [] and report["stages"][1]["prior_receipt"].startswith(
        "receipts/forgeline-f-review-"
    )


def test_bootstrap_runs_specline_init_when_context_is_missing(tmp_path, monkeypatch):
    _installed(monkeypatch)
    calls = []

    def fake(_cli, args, cwd, **_kwargs):
        calls.append(list(args))
        if args[0] == "init":
            (cwd / "context").mkdir()
            (cwd / "context" / "PROGRESS.md").write_text(
                "# Progress\n", encoding="utf-8"
            )
        return True, ""

    monkeypatch.setattr("factoryline.assembly.run_cli", fake)
    report = assemble(tmp_path, "f")
    assert calls == [["init"], ["new", "f"]] and report["paused_at"] == "author_spec"
    for stage in report["stages"]:
        receipt = Receipt.from_dict(
            json.loads((tmp_path / stage["receipt"]).read_bytes())
        )
        assert (receipt.feature, receipt.module, receipt.stage) == (
            "f",
            stage["module"],
            stage["stage"],
        )
        assert receipt.outputs["assembly_run_id"] == report["run_id"]
    calls.clear()
    assemble(tmp_path, "g")
    assert calls == [["new", "g"]]


def test_assembly_intent_uses_one_manifest_and_outcome_rechecks(tmp_path, monkeypatch):
    from factoryline import verification

    feature, run_id = "sample", "manifest-read"
    stages = ["specline:strict"]
    verification.declare_sequence(tmp_path, feature, run_id, stages)
    reads = []
    manifest = verification._manifest

    def tracked_manifest(*args):
        directory, value = manifest(*args)
        reads.append(directory)
        return directory, value

    monkeypatch.setattr(verification, "_manifest", tracked_manifest)
    report = {}
    binding = verification._assembly_intent(
        tmp_path, feature, run_id, stages[0], report
    )
    assert binding is not None and len(reads) == 1
    directory = reads[0]
    intent = json.loads((directory / "0001.intent.json").read_bytes())
    assert all(intent[key] == value for key, value in binding.items())
    with pytest.raises(FileExistsError):
        record_intent(tmp_path, feature, run_id, 1)
    native = Receipt(
        module="specline", stage="strict", feature=feature, ok=True, inputs=binding
    ).write(tmp_path)
    path = directory / "manifest.json"
    value = json.loads(path.read_bytes())
    value["stages"].append("hsf:compile")
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(ValueError, match="execution-time sequence binding"):
        record_outcome(tmp_path, feature, run_id, 1, native)
    assert not (directory / "0001.outcome.json").exists()


@pytest.mark.parametrize("state", [None, "expanded", "scaffolded"])
def test_pause_hints_name_the_ssat_forge_reads(tmp_path, monkeypatch, state):
    _installed(monkeypatch)
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "f.md").write_text("# f\n", encoding="utf-8")
    (tmp_path / "specs" / "f.ssat.yaml").write_text("name: f\n", encoding="utf-8")
    if state:
        forge = tmp_path / ".forge" / "f"
        forge.mkdir(parents=True)
        (forge / "state.json").write_text(
            json.dumps({"state": state, "history": []}), encoding="utf-8"
        )

    def expand(*args, **kwargs):
        forge = tmp_path / ".forge" / "f"
        forge.mkdir(parents=True, exist_ok=True)
        (forge / "state.json").write_text('{"state":"expanded"}', encoding="utf-8")
        return True, ""

    monkeypatch.setattr("factoryline.assembly.run_cli", expand)
    report = assemble(tmp_path, "f", chain=_FORGE_CHAIN[:2])
    assert "specs/f.ssat.yaml --root ." in report["next_command"]


@pytest.mark.parametrize(
    "exit_ok,persisted,waiting",
    [
        (False, None, False),
        (False, "expanded", False),
        (True, None, False),
        (True, "blocked", False),
        (True, "expanded", True),
    ],
)
def test_architecture_pause_requires_confirmed_expansion(
    tmp_path, monkeypatch, exit_ok, persisted, waiting
):
    _installed(monkeypatch)
    specs = tmp_path / "specs"
    specs.mkdir()
    (specs / "f.md").write_text("# f\n", encoding="utf8")
    (specs / "f.ssat.yaml").write_text("name: f\n", encoding="utf8")

    def expand(_cli, args, root, **kwargs):
        assert args == ["expand", "f"]
        if persisted:
            path = root / ".forge/f/state.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"state": persisted}), encoding="utf8")
        return exit_ok, "result"

    monkeypatch.setattr("factoryline.assembly.run_cli", expand)
    report = assemble(tmp_path, "f", chain=_FORGE_CHAIN[:1])
    row = report["stages"][-1]
    assert row["stage"] == "expand"
    assert json.loads((tmp_path / row["receipt"]).read_bytes())["ok"] is waiting
    if waiting:
        assert (report["paused_at"], report["next_argv"][:3]) == (
            "architecture_approval",
            ["forge", "gate", "architected"],
        )
    else:
        assert (report["halted_at"], report.get("paused_at")) == (
            "forgeline:expand",
            None,
        )
        assert {"next_argv", "next_command"}.isdisjoint(report)


_TABLE_SPEC = """# Spec: f
## Decision logic (factory candidates)
| # | if | then |
|---|----|------|
| 1 | urgent == true | APPROVED: Page now |
| 2 | else | DENIED: Later |
"""


def test_stage_list_has_conditional_evidence_before_ship():
    from factoryline.protocol import (
        ASSEMBLY_STAGES,
        CONDITIONAL_STAGE_KEYS,
        REQUIRED_COMMANDS,
    )
    from factoryline.verification import BASE_REQUIRED

    assert len(set(ASSEMBLY_STAGE_KEYS)) == len(ASSEMBLY_STAGE_KEYS)
    assert ASSEMBLY_STAGE_KEYS[-3:] == (
        ("specline", "evidence"),
        ("hsf", "harness-check"),
        ("forgeline", "ship"),
    )
    assert ASSEMBLY_STAGES[-1][1][0] == "ship"
    assert ("specline", "evidence") in CONDITIONAL_STAGE_KEYS
    assert "evidence" not in BASE_REQUIRED["specline"]
    assert "handoff" in REQUIRED_COMMANDS["forgeline"]
    assert (
        "evidence" not in REQUIRED_COMMANDS["specline"]
    )  # published SpecLine 0.5.4 has no evidence command


def test_decision_source_prefers_legacy_spec_then_table(tmp_path):
    from factoryline.assembly import decision_source

    specs = tmp_path / "specs"
    specs.mkdir()
    assert decision_source(tmp_path, "f") is None
    (specs / "f.md").write_text(
        "# Spec\n## Decision logic\n| # | if | then |\n|---|----|------|\n",
        encoding="utf-8",
    )
    assert decision_source(tmp_path, "f") is None
    (specs / "f.md").write_text(_TABLE_SPEC, encoding="utf-8")
    assert decision_source(tmp_path, "f") == "decision_table"
    (specs / "f.yaml").write_text("workflow_spec: f\n", encoding="utf-8")
    assert decision_source(tmp_path, "f") == "hsf_spec"


def _decision_workspace(
    tmp_path, monkeypatch, probe_state, *, different_export=False, **probe
):
    _installed(monkeypatch)
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "f.md").write_text(_TABLE_SPEC, encoding="utf-8")
    if probe_state == "ready_to_compile":
        data = b"workflow_spec: f_decisions\n"
        decision = (
            tmp_path
            / "handoff"
            / f"f_decisions-{hashlib.sha256(data).hexdigest()[:16]}.yaml"
        )
        goldens = tmp_path / "goldens" / "f_decisions" / "cases.jsonl"
        decision.parent.mkdir()
        decision.write_bytes(data)
        goldens.parent.mkdir(parents=True)
        goldens.write_text("{}\n", encoding="utf-8")
        probe.update(
            hsf_spec=str(decision),
            goldens=str(goldens),
            hsf_spec_sha256=hashlib.sha256(data).hexdigest(),
        )
    compiled = {**probe, "state": "compiled", "compile": {"shipped": True}}
    if different_export:
        compiled["hsf_spec_sha256"] = "0" * 64
    probes, executed = [], []
    monkeypatch.setattr(
        "factoryline.assembly.run_cli",
        lambda _cli, args, *_a, **_k: probes.append(list(args))
        or (True, json.dumps({"state": probe_state, **probe})),
    )
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda cli, args, *_a, **_k: executed.append((cli, list(args)))
        or _detailed_result(json.dumps(compiled)),
    )
    report = assemble(tmp_path, "f", chain=[("hsf", ["compile", "specs/{f}.yaml"])])
    return report, probes, executed


def test_decision_table_without_goldens_pauses(tmp_path, monkeypatch):
    goldens = tmp_path.resolve() / "goldens" / "f_decisions" / "cases.jsonl"
    report, probes, executed = _decision_workspace(
        tmp_path, monkeypatch, "needs_goldens", goldens=str(goldens)
    )
    assert probes == [["handoff", "f", "specs/f.md", "--root", "."]] and executed == []
    assert report["paused_at"] == "decision_goldens"
    assert "goldens/f_decisions/cases.jsonl" in report["next_command"]


@pytest.mark.parametrize("different_export", [False, True])
def test_decision_table_with_goldens_compiles_under_the_hsf_stage_id(
    tmp_path, monkeypatch, different_export
):
    from factoryline.assembly import _hsf_compile_matches

    forge = _companion_launcher(tmp_path, monkeypatch, "forge")
    report, _, executed = _decision_workspace(
        tmp_path, monkeypatch, "ready_to_compile", different_export=different_export
    )
    assert executed == [(forge, ["handoff", "f", "specs/f.md", "--compile"])]
    assert (
        report["stages"][-1]["module"] == "hsf"
        and report["stages"][-1]["stage"] == "compile"
    )
    assert list((tmp_path / "receipts").glob("hsf-f-compile-*.json"))
    assert _hsf_compile_matches(tmp_path, Receipt("prestige", "score", "f", True), "")
    assert (report.get("halted_at") == "hsf:compile") is different_export


@pytest.mark.parametrize("edited_at_read", [False, True])
def test_hsf_decision_hash_binds_the_bytes_used_to_select_goldens(
    tmp_path, monkeypatch, edited_at_read
):
    from factoryline.contract import _stage_source_inputs

    root = tmp_path.resolve()
    original = b"workflow_spec: f_decisions\n"
    digest = hashlib.sha256(original).hexdigest()
    decision = root / "handoff" / f"f_decisions-{digest[:16]}.yaml"
    goldens = root / "goldens" / "f_decisions" / "cases.jsonl"
    spec = root / "specs" / "f.md"
    for path, raw in (
        (decision, original),
        (goldens, b"{}\n"),
        (spec, _TABLE_SPEC.encode()),
    ):
        path.parent.mkdir(parents=True)
        path.write_bytes(raw)

    def edit_on_read(reader):
        def read(path, *args, **kwargs):
            if edited_at_read and path == decision:
                path.write_bytes(original + b"# edited after export\n")
            return reader(path, *args, **kwargs)

        return read

    monkeypatch.setattr(Path, "read_text", edit_on_read(Path.read_text))
    monkeypatch.setattr(Path, "read_bytes", edit_on_read(Path.read_bytes))
    exported = {"decision": str(decision)}
    if edited_at_read:
        with pytest.raises(ValueError, match="does not match .* exported bytes"):
            _stage_source_inputs(root, "f", "hsf:compile", exported)
    else:
        bindings = _stage_source_inputs(root, "f", "hsf:compile", exported)
        assert bindings["decision"]["sha256"] == digest
        assert bindings["goldens"]["path"] == goldens.relative_to(root).as_posix()


def test_blocked_handoff_fails_the_stage(tmp_path, monkeypatch):
    report, _, executed = _decision_workspace(
        tmp_path,
        monkeypatch,
        "blocked",
        error={"code": "E_HANDOFF_EXPR", "message": "rule #1"},
    )
    assert executed == [] and report["halted_at"] == "hsf:compile"
    assert report["stages"][-1]["marker"] == "E_HANDOFF_EXPR"


def _companion_launcher(tmp_path, monkeypatch, name):
    scripts = tmp_path / "runtime"
    scripts.mkdir()
    entry = scripts / (name + (".exe" if sys.platform == "win32" else ""))
    entry.touch(mode=0o700)
    monkeypatch.setattr(sys, "argv", [str(scripts / "factory")])
    return str(entry)


def test_legacy_hsf_spec_still_compiles_directly(tmp_path, monkeypatch):
    hsf = _companion_launcher(tmp_path, monkeypatch, "hsf")
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "f.yaml").write_text("workflow_spec: f\n", encoding="utf-8")
    goldens = tmp_path / "goldens/f/cases.jsonl"
    goldens.parent.mkdir(parents=True)
    goldens.write_text("{}\n", encoding="utf-8")
    _installed(monkeypatch)
    executed = []
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda cli, args, *_a, **_k: executed.append((cli, list(args)))
        or _detailed_result(""),
    )
    (tmp_path / "specs" / "f.md").write_text("# f\n", encoding="utf-8")
    report = assemble(tmp_path, "f", chain=[("hsf", ["compile", "specs/{f}.yaml"])])
    assert executed == [(hsf, ["compile", "specs/f.yaml"])]
    assert not report.get("halted_at")
    from factoryline.verification import _stage_source_blockers

    snapshots = verify_sequence(tmp_path, "f", report["run_id"], {"hsf:compile"})[
        "stages"
    ]
    assert not _stage_source_blockers(tmp_path, "f", snapshots, strict=True)
    same = tmp_path / "alternate.jsonl"
    same.write_bytes(goldens.read_bytes())
    snapshots[0]["inputs"]["source_inputs"]["goldens"]["path"] = same.name
    assert _stage_source_blockers(tmp_path, "f", snapshots, strict=True)
    goldens.write_text('{"changed":true}\n', encoding="utf-8")
    assert {
        "code": "STAGE_INPUT_STALE_OR_UNBOUND",
        "detail": "Re-run hsf:compile on current source inputs.",
    } in verify_feature(tmp_path, "f")["blockers"]


@pytest.mark.parametrize(
    "module, args, stage, source",
    [
        ("prestige", ["score", "smoke/{f}.ui"], "prestige:score", "smoke/f.ui"),
        ("hsf", ["harness", "check"], "hsf:harness-check", "harness/harness.yaml"),
    ],
)
def test_prestige_and_hsf_harness_sources_are_rechecked(
    tmp_path, monkeypatch, module, args, stage, source
):
    from factoryline.verification import _stage_source_blockers

    _installed(monkeypatch)
    if module == "prestige":
        _prestige_intake(tmp_path, "f")
        monkeypatch.setattr(
            "factoryline.assembly._prestige_source_challenge",
            lambda *_: {"passed": True, "mutants_total": 1, "mutants_killed": 1},
        )
    ui = tmp_path / source
    ui.parent.mkdir()
    ui.write_text("<main>Original</main>", encoding="utf-8")
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/f.md").write_text("# f", encoding="utf-8")
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed", lambda *_a, **_kw: _detailed_result("")
    )
    report = assemble(tmp_path, "f", chain=[(module, args)])
    snapshots = verify_sequence(tmp_path, "f", report["run_id"], {stage})["stages"]
    assert len(snapshots) == 1 and snapshots[0]["status"] == "ok"
    assert not _stage_source_blockers(tmp_path, "f", snapshots, strict=True)
    ui.write_text("<main>Changed</main>", encoding="utf-8")
    assert {
        "code": "STAGE_INPUT_STALE_OR_UNBOUND",
        "detail": f"Re-run {stage} on current source inputs.",
    } in verify_feature(tmp_path, "f")["blockers"]


@pytest.mark.parametrize("declared", ["none", "contract_file", "release_contract"])
def test_evidence_stage_runs_only_when_declared(tmp_path, monkeypatch, declared):
    _installed(monkeypatch)
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "f.md").write_text("# f\n", encoding="utf-8")
    if declared == "contract_file":
        (tmp_path / ".factory").mkdir()
        (tmp_path / ".factory" / "workflow-audit-contract.json").write_text(
            "{}", encoding="utf-8"
        )
    if declared == "release_contract":
        contract = tmp_path / ".factory/release-contracts/f.json"
        contract.parent.mkdir(parents=True)
        contract.write_text(
            json.dumps({"required_stages": ["specline:evidence"]}), encoding="utf-8"
        )
    executed = []
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda cli, args, *_a, **_k: executed.append(list(args))
        or _detailed_result(""),
    )
    report = assemble(tmp_path, "f", chain=[("specline", ["evidence", "{f}"])])
    row = report["stages"][-1]
    if declared == "none":
        assert executed == [] and row["marker"] == "SPECLINE_EVIDENCE_NOT_APPLICABLE"
    elif declared == "contract_file":
        assert executed == [["evidence", "f"]] and row["status"] == "ok"
    else:
        assert executed == [] and report["halted_at"] == "specline:evidence"
        assert row["marker"] == "ACCEPTANCE_EVIDENCE_REQUIRED_MISSING"


def test_decision_table_makes_compile_and_evidence_contract_makes_evidence_required(
    tmp_path,
):
    from factoryline.verification import _required_stages

    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "f.md").write_text(_TABLE_SPEC, encoding="utf-8")
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory" / "workflow-audit-contract.json").write_text(
        "{}", encoding="utf-8"
    )
    required = _required_stages(tmp_path, "f", [])
    assert (
        "hsf" not in required and "evidence" not in required["specline"]
    )  # inputs alone add no requirement
    rows = [
        {"module": "hsf", "stage": "compile"},
        {"module": "specline", "stage": "evidence"},
    ]
    required = _required_stages(tmp_path, "f", rows)
    assert required["hsf"] == {"compile"} and "evidence" in required["specline"]
    assert _required_stages(tmp_path, "f", [], {"hsf:compile"})["hsf"] == {"compile"}


def test_forge_stage_skippable_reports_state_and_prior_receipt(tmp_path):
    from types import SimpleNamespace

    from factoryline.assembly import forge_stage_skippable

    forge = tmp_path / ".forge" / "f"
    forge.mkdir(parents=True)
    (forge / "state.json").write_text(
        '{"state": "reviewed", "history": []}', encoding="utf-8"
    )
    stage = SimpleNamespace(module="forgeline", name="review", required=False)
    assert forge_stage_skippable(tmp_path, "f", stage) == (True, "reviewed", None)
    assert forge_stage_skippable(
        tmp_path,
        "f",
        SimpleNamespace(module="forgeline", name="arch-gate", required=False),
    ) == (False, "reviewed", None)
    assert forge_stage_skippable(
        tmp_path, "f", SimpleNamespace(module="forgeline", name="smoke", required=False)
    ) == (False, None, None)
    assert (
        forge_stage_skippable(
            tmp_path,
            "f",
            SimpleNamespace(module="forgeline", name="review", required=True),
        )[0]
        is False
    )


@pytest.mark.parametrize(
    "declared, outcome", [("none", "skip"), ("pass", "ok"), ("fail", "halt")]
)
def test_harness_check_stage_runs_only_with_a_declared_harness(
    tmp_path, monkeypatch, declared, outcome
):
    from factoryline.protocol import receipt_stage

    assert receipt_stage("hsf", ["harness", "check"]) == "harness-check"
    _installed(monkeypatch)
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "f.md").write_text("# f\n", encoding="utf-8")
    if declared != "none":
        (tmp_path / "harness").mkdir()
        (tmp_path / "harness" / "harness.yaml").write_text(
            "harness: f\n", encoding="utf-8"
        )
    executed = []
    monkeypatch.setattr(
        "factoryline.assembly.run_cli_detailed",
        lambda cli, args, *_a, **_k: executed.append(list(args))
        or _detailed_result(
            '{"ok": true}',
            ok=declared != "fail",
            exit_code=0 if declared != "fail" else 1,
        ),
    )
    report = assemble(
        tmp_path, "f", chain=[("hsf", ["harness", "check", "--json", "--no-cache"])]
    )
    row = report["stages"][-1]
    if outcome == "skip":
        assert executed == [] and row["marker"] == "HSF_HARNESS_NOT_APPLICABLE"
        assert not list((tmp_path / "receipts").glob("hsf-f-harness-check-*.json"))
    elif outcome == "ok":
        assert (
            executed == [["harness", "check", "--json", "--no-cache"]]
            and row["status"] == "ok"
        )
        assert list((tmp_path / "receipts").glob("hsf-f-harness-check-*.json"))
    else:
        assert report["halted_at"] == "hsf:harness-check"


def test_harness_declaration_requires_harness_check_but_not_compile(tmp_path):
    from factoryline.verification import _required_stages

    (tmp_path / "harness").mkdir()
    (tmp_path / "harness" / "harness.yaml").write_text("harness: f\n", encoding="utf-8")
    Receipt("hsf", "harness-check", "f", True).write(tmp_path)
    from factoryline.assembly import rollup_receipts

    required = _required_stages(tmp_path, "f", rollup_receipts(tmp_path, "f")["stages"])
    assert required["hsf"] == {"harness-check"}


def test_heal_receipts_are_ingested_before_the_harness_check(tmp_path, monkeypatch):
    from factoryline.assembly import _ingest_heal_receipts

    (tmp_path / "harness" / "receipts").mkdir(parents=True)
    (tmp_path / "harness" / "receipts" / "heal-1.json").write_text(
        json.dumps(
            {
                "schema": "hsf.harness-heal.v2",
                "harness": "f",
                "status": "unhealthy",
                "rounds": [],
                "remaining_failures": ["unit"],
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "harness" / "receipts" / "heal-2.json").write_text(
        "not json", encoding="utf-8"
    )
    first = _ingest_heal_receipts(tmp_path, "f")
    assert len(first) == 1 and first[0].startswith("receipts/hsf-f-harness-heal-")
    assert _ingest_heal_receipts(tmp_path, "f") == []


def test_dry_run_first_run_names_missing_bricks_inputs_and_one_next_step(tmp_path):
    from factoryline.assembly import dry_run_first_run

    stages = [
        {
            "module": "specline",
            "stage": "strict",
            "status": "skipped",
            "reason": "specline not installed",
        },
        {
            "module": "forgeline",
            "stage": "architect",
            "status": "would-run",
            "cmd": "forge architect hello specs/hello.ssat.yaml",
        },
        {
            "module": "forgeline",
            "stage": "review",
            "status": "would-run",
            "cmd": "forge review hello specs/hello.ssat.yaml",
        },
    ]
    guide = dry_run_first_run(tmp_path, "hello", stages)
    assert guide["bricks_missing"] == ["specline"]
    assert guide["inputs_missing"] == [
        {"brick": "forgeline", "path": "specs/hello.ssat.yaml"}
    ]
    assert guide["next"].startswith(
        'python -m pip install "factoryline-code-factory[factory]=='
    )
    assert dry_run_first_run(tmp_path, "hello", stages[1:])["next"] == (
        "create specs/hello.ssat.yaml for forgeline"
    )
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/hello.ssat.yaml").write_text("x", encoding="utf-8")
    assert (
        dry_run_first_run(tmp_path, "hello", stages[1:])["next"]
        == "factory assemble hello"
    )


def test_dry_run_first_run_preserves_structured_path_boundaries(tmp_path):
    from unittest.mock import Mock

    from factoryline.assembly import (
        _AssemblyStage,
        _assembly_dry_run,
        dry_run_first_run,
    )

    input_path = "specs/review contract.ssat.yaml"
    report = {"stages": []}
    activity = Mock()
    for name in ("architect", "review"):
        stage = _AssemblyStage(
            "forgeline",
            "forge",
            [name, "feature", input_path],
            name,
            f"forgeline:{name}",
            False,
            True,
        )
        _assembly_dry_run(stage, report, activity)

    stages = report["stages"]
    assert stages[0]["argv"] == ["forge", "architect", "feature", input_path]
    guide = dry_run_first_run(tmp_path, "feature", stages)
    assert guide["inputs_missing"] == [{"brick": "forgeline", "path": input_path}]
    assert guide["next"] == f"create {input_path} for forgeline"

    (tmp_path / "specs").mkdir()
    (tmp_path / input_path).touch()
    assert dry_run_first_run(tmp_path, "feature", stages)["inputs_missing"] == []
    (tmp_path / input_path).unlink()
    assert dry_run_first_run(tmp_path, "feature", stages)["inputs_missing"] == [
        {"brick": "forgeline", "path": input_path}
    ]


def test_init_prints_the_layout_and_the_first_run_steps(tmp_path, capsys):
    from factoryline.contract import ensure_layout, print_layout_created

    ensure_layout(tmp_path)
    print_layout_created(tmp_path)
    out = capsys.readouterr().out
    assert "specs/" in out and "factory doctor" in out and "--dry-run" in out


def test_mobile_ship_plan_points_a_mobile_target_at_appforge(tmp_path):
    from factoryline.assembly import _mobile_ship_hint, dry_run_first_run

    assert _mobile_ship_hint(tmp_path) == {}
    (tmp_path / "target_manifest.json").write_text(
        json.dumps({"target_kind": "mobile"})
    )
    assert _mobile_ship_hint(tmp_path) == {
        "before_ship": "factory appforge next --root ."
    }
    assert dry_run_first_run(tmp_path, "x", [])["before_ship"].startswith(
        "factory appforge next"
    )
    (tmp_path / "target_manifest.json").write_text(json.dumps({"target_kind": "web"}))
    assert "before_ship" not in dry_run_first_run(tmp_path, "x", [])


def _codex_usage(session, incoming, outgoing):
    return json.dumps(
        {
            "method": "thread/tokenUsage/updated",
            "params": {
                "threadId": session,
                "tokenUsage": {
                    "total": {
                        "inputTokens": incoming,
                        "outputTokens": outgoing,
                        "totalTokens": incoming + outgoing,
                        "cachedInputTokens": 3,
                        "reasoningOutputTokens": 1,
                    }
                },
            },
        }
    ).encode()


def test_live_host_meter_tracks_distinct_sessions_across_tabs(tmp_path):
    from factoryline import live_activity as live

    assert live.live_view_snapshot(tmp_path)["host_usage"]["action"] == "connect"
    session = "sensitive-session-id"
    event = _codex_usage(session, 50, 5)
    with live.app_scope("first"):
        live.record_host_usage(tmp_path, "codex", event)
        first = live.live_view_snapshot(tmp_path)["host_usage"]
        assert first["sessions"] == 1 and first["tokens_in"] == "50"
    with live.app_scope("second"):
        live.record_host_usage(tmp_path, "codex", event)
        assert live.live_view_snapshot(tmp_path)["host_usage"] == first
        live.record_host_usage(tmp_path, "codex", _codex_usage(session, 100, 15))
        with pytest.raises(ValueError, match="order"):
            live.record_host_usage(tmp_path, "codex", event)
        live.record_host_usage(tmp_path, "codex", _codex_usage("other", 20, 7))
    totals = live.live_view_snapshot(tmp_path)["host_usage"]
    assert (totals["sessions"], totals["tokens_in"], totals["tokens_out"]) == (
        2,
        "120",
        "22",
    )


def test_live_host_meter_only_exposes_aggregate_counts(tmp_path):
    from factoryline import live_activity as live

    session = "sensitive-session-id"
    live.record_host_usage(tmp_path, "codex", _codex_usage(session, 50, 5))
    snapshot = live.live_view_snapshot(tmp_path)
    usage = snapshot["host_usage"]
    assert usage["action"] == "reported" and usage["updated_at"]
    assert snapshot["token_savings"]["saved_tokens"] is None
    assert snapshot["token_usage"]["tokens_in"] is None
    assert session not in json.dumps(snapshot)
    for path in (tmp_path / ".factory/live-usage").glob("*.json"):
        assert session not in path.read_text()
    other = tmp_path / "other"
    other.mkdir()
    assert live.live_view_snapshot(other)["host_usage"]["action"] == "connect"


def test_live_host_meter_claude_sums_cumulative_models_once(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli_studio import run_live
    from factoryline.live_activity import live_view_snapshot
    import io
    import sys

    counts = dict(
        inputTokens=50,
        outputTokens=4,
        cacheReadInputTokens=6,
        cacheCreationInputTokens=2,
    )
    row = dict(
        type="result", session_id="private", modelUsage={"one": counts, "two": counts}
    )
    command = ["--root", str(tmp_path), "--host", "claude", "--usage-stdin"]
    for _ in range(2):
        monkeypatch.setattr(
            sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(row).encode()))
        )
        assert run_live(command) == 0
    usage = live_view_snapshot(tmp_path)["host_usage"]
    assert (usage["sessions"], usage["tokens_in"], usage["tokens_out"]) == (
        1,
        "116",
        "8",
    )
    del row["modelUsage"]
    monkeypatch.setattr(
        sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(row).encode()))
    )
    assert run_live(command) == 2
    assert "private" not in capsys.readouterr().err
    assert live_view_snapshot(tmp_path)["host_usage"] == usage


@pytest.mark.parametrize("value", [True, -1, 1.5, "12", None])
def test_live_host_meter_rejects_tainted_counters(tmp_path, value):
    from factoryline.live_activity import record_host_usage, live_view_snapshot

    event = json.loads(_codex_usage("id", 12, 1))
    event["params"]["tokenUsage"]["total"]["inputTokens"] = value
    with pytest.raises(ValueError):
        record_host_usage(tmp_path, "codex", json.dumps(event).encode())
    assert live_view_snapshot(tmp_path)["host_usage"]["tokens_in"] is None


def test_live_host_meter_only_rereads_changed_sessions(tmp_path, monkeypatch):
    from factoryline import live_activity as live

    for session in ("a", "b"):
        live.record_host_usage(tmp_path, "codex", _codex_usage(session, 1, 2))
    reads = []
    original = live._host_record

    def observe(path):
        reads.append(path)
        return original(path)

    monkeypatch.setattr(live, "_host_record", observe)
    for _ in range(2):
        assert live.live_view_snapshot(tmp_path)["host_usage"]["tokens_in"] == "2"
    assert len(reads) == 2
    live.record_host_usage(tmp_path, "codex", _codex_usage("b", 122, 5))
    reads.clear()
    assert live.live_view_snapshot(tmp_path)["host_usage"]["tokens_in"] == "123"
    assert len(reads) == 1
    reads[0].unlink()
    assert live.live_view_snapshot(tmp_path)["host_usage"]["tokens_in"] == "1"


def test_live_host_meter_never_refreshes_old_or_invalid_reports(tmp_path):
    from factoryline.live_activity import record_host_usage, live_view_snapshot

    event = _codex_usage("id", 20, 5)
    record_host_usage(tmp_path, "codex", event)
    saved = next((tmp_path / ".factory/live-usage").glob("*.json"))
    row = json.loads(saved.read_bytes())
    row["updated_at"] = "2020-01-01T00:00:00Z"
    saved.write_text(json.dumps(row))
    record_host_usage(tmp_path, "codex", event)
    assert live_view_snapshot(tmp_path)["host_usage"]["action"] == "stale"
    saved.write_text("{}")
    invalid = live_view_snapshot(tmp_path)["host_usage"]
    assert invalid["action"] == "invalid" and invalid["tokens_in"] is None


def test_live_stage_meter_distinguishes_explicit_zero_unknown_and_exact(tmp_path):
    from factoryline.live_activity import live_view_snapshot
    from factoryline.meter import MeterLog, StageTiming

    log = MeterLog(tmp_path)

    def observe():
        return live_view_snapshot(tmp_path)["local_usage"]

    log.record(StageTiming("hsf", "compile", 1, 0, 0, 0, True))
    assert observe()["tokens_in"] is None
    log.record(
        StageTiming(
            "hsf",
            "compile",
            1,
            0,
            0,
            0,
            True,
            usage_reported=True,
            token_quality="exact",
        )
    )
    assert observe()["tokens_in"] == "0" and observe()["model_free"] == 1
    log.record(
        StageTiming(
            "forge",
            "check",
            1,
            1,
            55,
            4,
            True,
            usage_reported=True,
            token_quality="exact",
        )
    )
    log.record(
        StageTiming(
            "forge",
            "check",
            1,
            1,
            80,
            20,
            True,
            usage_reported=True,
            token_quality="estimated",
        )
    )
    with log.path.open("ab") as stream:
        stream.write(b'{}\n{"partial":')
    assert observe() == dict(
        measured=2, model_free=1, unknown=3, tokens_in="55", tokens_out="4"
    )


def test_live_stage_meter_does_not_coerce_missing_or_estimated_counts():
    from factoryline.assembly import _meter_block

    exact = dict(model_calls=1, tokens_in=12, tokens_out=4)
    assert _meter_block({"meter": exact}).tokens_in == 12
    for invalid in (
        {},
        {"tokens_in": 7},
        dict(exact, tokens_in=False),
        dict(exact, token_quality="estimated"),
    ):
        assert _meter_block({"meter": invalid}) is None


def test_live_host_meter_continuous_input_across_sessions(tmp_path, monkeypatch):
    import io
    import sys
    from factoryline.cli_studio import run_live
    from factoryline.live_activity import live_view_snapshot

    stream = b"\n".join(
        (
            _codex_usage("thread", 20, 5),
            _codex_usage("other", 30, 6),
            _codex_usage("thread", 40, 10),
        )
    )
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stream)))
    assert run_live(["--root", str(tmp_path), "--host", "codex", "--usage-stdin"]) == 0
    usage = live_view_snapshot(tmp_path)["host_usage"]
    assert (usage["sessions"], usage["tokens_in"], usage["tokens_out"]) == (
        2,
        "70",
        "16",
    )


def test_live_host_meter_concurrent_writers_do_not_overcount(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from factoryline.live_activity import record_host_usage, live_view_snapshot

    def record(i):
        try:
            record_host_usage(tmp_path, "codex", _codex_usage("same", i, i))
        except ValueError as exc:
            assert "out-of-order" in str(exc).lower()

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(record, [7, 5, 8, 10, 9, 10]))
    usage = live_view_snapshot(tmp_path)["host_usage"]
    assert (usage["sessions"], usage["tokens_in"], usage["tokens_out"]) == (
        1,
        "10",
        "10",
    )


def test_live_meter_first_unpaired_run_updates_in_same_refresh(tmp_path):
    from factoryline.live_activity import _live_run_usage
    from factoryline.run_metrics import write_run_receipt

    assert _live_run_usage(tmp_path, 1)["tokens_in"] is None
    usage = dict(quality="exact", model_calls=1, tokens_in=9, tokens_out=3)
    write_run_receipt(tmp_path, {"run_id": "one", "usage": usage})
    assert _live_run_usage(tmp_path, 1)["tokens_in"] == "9"


def test_live_weekly_checks_count_distinct_receipts_and_survive_rotation(tmp_path):
    import shutil
    from factoryline import compat_sha, live_activity as live

    directory = live.live_directory(tmp_path, create=True)

    def run(
        snapshot, verdict, elapsed, *, code=0, sealed=True, reused=False, repair=False
    ):
        operation = live.LiveOperation(
            directory, "factory", "check", "codex", target="fixed"
        )
        report = dict(
            schema="factory.check.v1",
            scope="staged",
            task="fix",
            verdict=verdict,
            elapsed_ms=elapsed,
            snapshot={"change_sha256": snapshot * 64},
            lanes=[],
            reused_scan=reused,
            actions=["PRIVATE"],
            review=dict(
                priority="correctness",
                repair="static",
                lenses=dict.fromkeys(
                    ("correctness", "security", "performance", "ux", "reliability"),
                    {"state": "attention"},
                ),
            ),
        )
        if repair:
            report["regression"] = dict(
                state="VERIFIED",
                patch_sha256="a" * 64,
                proof_sha256="b" * 64,
                rehearsal_sha256="c" * 64,
                contract_sha256="d" * 64,
            )
        report["receipt_sha256"] = compat_sha(report) if sealed else "a" * 64
        live.record_daily_check(tmp_path, report, operation=operation.path)
        operation.record(status="finished", exit_code=code)
        return report["receipt_sha256"]

    run("1", "PASS", 100)
    run("1", "PASS", 10, reused=True)
    run("1", "PASS", 10, reused=True)  # Same canonical receipt.
    run("3", "PASS", 2, sealed=False)
    run("3", "PASS", 2, code=1)
    run("2", "BLOCK", 50, code=2)
    before = run("2", "INCOMPLETE", 50, code=2)
    after = run("2", "PASS", 20, repair=True)
    run("2", "PASS", 20, repair=True)

    for path in directory.glob("operation-*"):
        path.unlink()
    checks = directory / "checks"
    entry = live.live_record(next(checks.glob("*.json")))
    entry["row"]["priority"] = {"unexpected": []}
    entry["sha256"] = compat_sha(entry["row"])
    live.write_live_record(
        checks / "operation-99999999999999999999-ffffffffffffffffffffffffffffffff.json",
        entry,
    )
    live._weekly_checks.cache_clear()
    weekly = live.live_view_snapshot(tmp_path)["weekly"]
    recovery = weekly.pop("last_recovery")
    assert recovery == dict(
        pinned_proposal=False,
        attempts=2,
        before=before,
        after=after,
        verdict="INCOMPLETE",
        before_ms=50,
        after_ms=20,
        guidance=live.REPAIR_ACTIONS["static"],
    )
    assert weekly == dict(
        checks=5,
        passes=2,
        streak=1,
        best_ms=10,
        repairs=1,
        boss_wins=1,
        repeat_priority="correctness",
        repeat_repair="static",
        repeat_count=2,
        saved_ms=None,
        pairs=0,
        days=[0, 0, 0, 0, 0, 0, 2],
        reused=1,
        retention=128,
        retention_days=7,
    )
    assert all("PRIVATE" not in path.read_text() for path in checks.glob("*.json"))
    assert live.live_view_snapshot(tmp_path / "other")["weekly"]["checks"] == 0
    with live.app_scope("claude"):
        assert live.live_view_snapshot(tmp_path)["weekly"]["checks"] == 0
    shutil.rmtree(checks)
    assert live.live_view_snapshot(tmp_path)["weekly"]["checks"] == 0


@pytest.mark.parametrize(
    "change", ["snapshot", "target", "overlap", "tampered", "pass"]
)
def test_live_recovery_memory_needs_matching_verified_retries(tmp_path, change):
    from factoryline import compat_sha, live_activity as live

    directory = live.live_directory(tmp_path, create=True)

    def start(label, value, passed=False):
        op = live.LiveOperation(directory, "factory", "check", "terminal", target=label)
        report = dict(
            schema="factory.check.v1",
            task="fix",
            scope="staged",
            verdict="PASS" if passed else "BLOCK",
            lanes=[],
            elapsed_ms=value,
            snapshot={
                "change_sha256": ("a" if change == "snapshot" and passed else "b") * 64
            },
        )
        if passed and change != "pass":
            report["regression"] = dict(
                state="VERIFIED",
                patch_sha256="a" * 64,
                proof_sha256="b" * 64,
                rehearsal_sha256="c" * 64,
                contract_sha256="d" * 64,
            )
        report["receipt_sha256"] = compat_sha(report)
        live.record_daily_check(tmp_path, report, operation=op.path)
        return op

    ok = start("one", 30, True) if change == "overlap" else None
    for elapsed in (10, 20):
        op = start("one", elapsed)
        if change == "tampered":
            path = op.path.with_suffix(".daily")
            data = live.live_record(path)
            data["elapsed_ms"] += 100
            live.write_live_record(path, data)
        op.record(status="finished", exit_code=2)
    ok = ok or start("two" if change == "target" else "one", 30, True)
    ok.record(status="finished", exit_code=0)
    weekly = live.live_view_snapshot(tmp_path)["weekly"]
    assert weekly["repairs"] == (change != "pass")
    assert weekly["boss_wins"] == 0
    assert "last_recovery" not in weekly


@pytest.mark.parametrize(
    "drift", [None, "prior", "contract", "patch", "rehearsal", "base"]
)
def test_live_recheck_only_closes_the_pinned_proposal(tmp_path, drift):
    from factoryline import compat_sha, live_activity as live

    directory = live.live_directory(tmp_path, create=True)

    paths = []

    def record(verdict, **fields):
        passed = verdict == "PASS"
        op = live.LiveOperation(
            directory, "factory", "check", "terminal", target=verdict
        )
        report = dict(
            schema="factory.check.v1",
            scope="pr",
            task="fix",
            verdict=verdict,
            elapsed_ms=30,
            lanes=[],
            **fields,
            snapshot={"base": "e" * 40, "change_sha256": ("b" if passed else "a") * 64},
        )
        if passed and drift == "base":
            report["snapshot"]["base"] = "f" * 40
        report["receipt_sha256"] = compat_sha(report)
        live.record_daily_check(tmp_path, report, operation=op.path)
        op.record(status="finished", exit_code=0 if passed else 2)
        paths.append(op.path)
        return report["receipt_sha256"]

    prior = record(
        "BLOCK",
        repair=dict(
            state="ACCEPTED_CANDIDATE",
            contract_sha256="a" * 64,
            patch_sha256="b" * 64,
            negative_control={"receipt_sha256": "c" * 64},
        ),
    )
    proof = dict(
        state="VERIFIED",
        prior_receipt_sha256=prior,
        contract_sha256="a" * 64,
        patch_sha256="b" * 64,
        rehearsal_sha256="c" * 64,
        proof_sha256="d" * 64,
    )
    if drift and drift != "base":
        proof["prior_receipt_sha256" if drift == "prior" else drift + "_sha256"] = (
            "f" * 64
        )
    after = record("PASS", regression=proof)
    frame = live.live_view_snapshot(tmp_path)
    assert frame["issue_history"][0]["resolved"] is (drift is None)
    if not drift:
        assert frame["issue_history"][0]["retry_receipt_sha256"] == after
        replay = frame["weekly"]["last_recovery"]
        assert replay["before"] == prior and replay["after"] == after
        assert replay["pinned_proposal"] is True
    else:
        assert "last_recovery" not in frame["weekly"]
    for path in paths:
        live._retire_operation(path, live.live_record(path))
    archived = live.live_view_snapshot(tmp_path)
    assert bool(archived["issue_history"]) is bool(drift)
    assert archived["weekly"] == frame["weekly"]


def test_live_weekly_savings_measures_only_equivalent_pairs(tmp_path):
    from datetime import datetime, timedelta, timezone
    from factoryline import live_activity as live
    from factoryline.savings import PAIR_SCHEMA

    directory = tmp_path / ".factory" / "savings"
    directory.mkdir(parents=True)
    now = datetime.now(timezone.utc)

    def pair(name, before, after, *, equivalent=True, age=0):
        live.write_live_record(
            directory / f"{name}.json",
            dict(
                schema=PAIR_SCHEMA,
                pair_id=name,
                created_at=(now - timedelta(days=age)).isoformat(),
                equivalence=dict(asserted=equivalent, evidence_sha256="a" * 64),
                baseline={"elapsed_ms": before},
                factory={"elapsed_ms": after},
            ),
        )

    pair("recent", 400, 100)
    pair("slower", 400, 800)
    pair("unpaired", 10000, 1, equivalent=False)
    pair("old", 10000, 1, age=7)
    pair("invalid", True, 1)
    weekly = live.live_view_snapshot(tmp_path)["weekly"]
    assert (weekly["pairs"], weekly["saved_ms"]) == (2, -100)


# Consolidated tests from tests/test_assembly.py


def test_windows_staging_promotion_retries_transient_access_denied(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    attempts = 0

    def deny_replace(*_args):
        raise PermissionError("Windows cannot replace a directory")

    def transient_rename(*_args):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            error = PermissionError("Windows file scan temporarily holds staging")
            error.winerror = 5
            raise error

    monkeypatch.setattr(app_builder.os, "name", "nt")
    monkeypatch.setattr(app_builder.os, "replace", deny_replace)
    monkeypatch.setattr(app_builder.os, "rename", transient_rename)
    monkeypatch.setattr(app_builder.time, "sleep", lambda _seconds: None)

    app_builder._promote_staging(tmp_path / "staging", tmp_path / "target")

    assert attempts == 2


@pytest.mark.parametrize("target", ["web", "agent-ui"])
def test_app_target_emits_only_final_proof(tmp_path, monkeypatch, target):
    from factoryline import target_compiler

    maps = []
    real_output_map = app_builder.write_output_map

    def record_output_map(*args, **kwargs):
        maps.append(kwargs.get("expected_paths"))
        return real_output_map(*args, **kwargs)

    def unexpected_forge_state(*_args):
        pytest.fail("target compilation should not initialize ForgeLine state")

    monkeypatch.setattr(app_builder, "write_output_map", record_output_map)
    monkeypatch.setattr(target_compiler, "write_output_map", record_output_map)
    monkeypatch.setattr(app_builder, "_forge_state", unexpected_forge_state)

    output = tmp_path / target
    create_target_from_prompt("Build a review workspace", target=target, out_dir=output)

    assert maps == [[".factory/target-compile-receipt.json"]]
    assert not (output / ".forge").exists()


@pytest.mark.parametrize("target", sorted(TARGETS))
def test_each_target_has_governance_proof_and_hashes(tmp_path: Path, target: str):
    output = tmp_path / target
    result = create_target_from_prompt(
        "Build a receipt review workspace with explicit approval boundaries.",
        target=target,
        out_dir=output,
        name=f"review-{target}",
        purpose="developer",
    )

    assert result["status"] == "compiled_blocked"
    assert result["target_kind"] == target
    assert "SOURCE_EXACTLY_ONE" in result["markers"]
    assert "COMPILE_RECEIPT_BOUND" in result["markers"]
    assert "OUTPUT_MERMAID_MAP_WRITTEN" in result["markers"]
    assert "TARGET_DEPLOYMENT_PROFILE_BOUND" in result["markers"]
    assert "TARGET_PACK_GENERATOR_DISPATCHED" in result["markers"]
    assert TARGETS[target]["generator_adapter"] in GENERATOR_ADAPTERS
    manifest = json.loads((output / "target_manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == "factory.target.v1"
    assert manifest["promotion"]["state"] == "blocked"
    assert manifest["privacy"]["network_egress"] == "not_granted"
    assert (
        manifest["deployment"]["selected_profile_id"]
        == TARGETS[target]["deployment_profiles"][0]["id"]
    )
    assert manifest["deployment"]["external_effects_authorized"] is False
    assert {"deploy", "publish", "sign", "external_message"}.issubset(
        manifest["approvals"]["required_for"]
    )

    receipt = json.loads(
        (output / ".factory" / "target-compile-receipt.json").read_text(
            encoding="utf-8"
        )
    )
    assert receipt["schema"] == "factory.target_compile_receipt.v1"
    assert (
        receipt["manifest_sha256"]
        == sha256((output / "target_manifest.json").read_bytes()).hexdigest()
    )
    for relative, expected in receipt["files"].items():
        assert sha256((output / relative).read_bytes()).hexdigest() == expected
    output_map = output / "docs" / "CODE_FACTORY_OUTPUT_MAP.md"
    map_text = output_map.read_text(encoding="utf-8")
    assert result["output_map"] == str(output_map)
    assert result["output_map_sha256"] == sha256(output_map.read_bytes()).hexdigest()
    assert receipt["output_map"] == {
        "path": "docs/CODE_FACTORY_OUTPUT_MAP.md",
        "sha256": result["output_map_sha256"],
    }
    assert "CODE_FACTORY_OUTPUT_MAP_V1" in map_text
    assert "flowchart TD" in map_text
    assert "Promotion: **compiled_blocked**" in map_text
    assert "## Optional sharing" in map_text
    share_section = map_text.split("## Optional sharing", maxsplit=1)[1]
    assert (
        "[Built with Code Factory](https://github.com/zrk222/code-factory)"
        in share_section
    )
    assert "does not post it, edit other files, or send output data" in share_section
    assert str(output) not in share_section
    assert "approval-tracker" not in share_section
    mapped = {
        line[3:-1]
        for line in map_text.splitlines()
        if line.startswith("- `") and line.endswith("`")
    }
    assert mapped == set(result["files"])
    assert ".factory/target-compile-receipt.json" in mapped

    assert (output / f"review-{target}.ssat.yaml").is_file()
    assert (output / "smoke" / f"review-{target}.json").is_file()
    assert (output / ".factory" / "target-architecture.mmd").is_file()
    assert 'pythonpath = ["."]' in (output / "pyproject.toml").read_text(
        encoding="utf-8"
    )
    workflow = (output / "docs" / "TARGET_WORKFLOW.md").read_text(encoding="utf-8")
    assert manifest["deployment"]["profile"]["verify"] in workflow
    assert manifest["deployment"]["profile"]["approval"] in workflow


def test_selected_external_deployment_profile_is_bound_but_not_authorized(
    tmp_path: Path,
):
    output = tmp_path / "web-external"
    result = create_target_from_prompt(
        "Build a review dashboard.",
        target="web",
        out_dir=output,
        name="review-dashboard",
        deployment_profile="split-hosting",
    )

    assert result["deployment"]["selected_profile_id"] == "split-hosting"
    assert result["deployment"]["external_effects_authorized"] is False
    assert "two external deploys" in result["deployment"]["profile"]["approval"]


def test_unknown_deployment_profile_fails_before_writing(tmp_path: Path):
    output = tmp_path / "invalid-route"
    with pytest.raises(TargetCompileError, match="DEPLOYMENT_PROFILE_UNSUPPORTED"):
        create_target_from_prompt(
            "Build a worker.",
            target="worker",
            out_dir=output,
            deployment_profile="mystery-cloud",
        )
    assert not output.exists()


def test_missing_pack_generator_fails_closed_before_promotion(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setitem(TARGETS["worker"], "generator_adapter", "missing-adapter")
    output = tmp_path / "missing-generator"

    with pytest.raises(TargetCompileError, match="PACK_GENERATOR_UNSUPPORTED"):
        create_target_from_prompt("Build a worker.", target="worker", out_dir=output)

    assert not output.exists()


def test_target_specific_runtime_shapes(tmp_path: Path):
    cli = tmp_path / "cli"
    create_target_from_prompt(
        "Build a receipt CLI.", target="cli", out_dir=cli, name="receipt-cli"
    )
    assert "def render" in (cli / "cli_app" / "main.py").read_text(encoding="utf-8")

    api = tmp_path / "api"
    create_target_from_prompt(
        "Build a receipt API.", target="api", out_dir=api, name="receipt-api"
    )
    api_source = (api / "backend" / "main.py").read_text(encoding="utf-8")
    assert '@app.post("/v1/echo")' in api_source
    assert "class EchoRequest" in api_source

    mcp = tmp_path / "mcp"
    create_target_from_prompt(
        "Build a receipt MCP server.", target="mcp", out_dir=mcp, name="receipt-mcp"
    )
    mcp_source = (mcp / "mcp_server" / "main.py").read_text(encoding="utf-8")
    assert 'method == "tools/list"' in mcp_source
    assert 'method == "tools/call"' in mcp_source

    worker = tmp_path / "worker"
    create_target_from_prompt(
        "Build a deterministic receipt worker.",
        target="worker",
        out_dir=worker,
        name="receipt-worker",
    )
    assert "def run_task" in (worker / "worker" / "main.py").read_text(encoding="utf-8")

    mobile = tmp_path / "mobile"
    create_target_from_prompt(
        "Build a mobile receipt inbox.",
        target="mobile",
        out_dir=mobile,
        name="receipt-mobile",
    )
    package = json.loads(
        (mobile / "mobile" / "package.json").read_text(encoding="utf-8")
    )
    assert package["dependencies"]["expo"] == "~57.0.0"
    assert package["dependencies"]["expo-status-bar"] == "~57.0.1"
    assert package["dependencies"]["react-native"] == "0.86.0"
    assert package["overrides"]["uuid"] == "11.1.1"
    assert package["devDependencies"]["expo-doctor"] == "1.20.1"
    assert package["devDependencies"]["typescript"] == "~6.0.3"
    app_config = json.loads(
        (mobile / "mobile" / "app.json").read_text(encoding="utf-8")
    )
    assert "newArchEnabled" not in app_config["expo"]
    assert not (mobile / "mobile" / "android").exists()
    assert not (mobile / "mobile" / "ios").exists()

    operator = tmp_path / "operator"
    create_target_from_prompt(
        "Build a supervised release operator.",
        target="agent-ui",
        out_dir=operator,
        name="release-operator",
    )
    backend = (operator / "backend" / "main.py").read_text(encoding="utf-8")
    assert '"approval_required": True' in backend
    assert '"executed": False' in backend
    assert (operator / "frontend" / "app" / "layout.tsx").is_file()


def test_non_empty_output_is_unchanged(tmp_path: Path):
    output = tmp_path / "existing"
    output.mkdir()
    sentinel = output / "service.ts"
    sentinel.write_text("export const intact = true;\n", encoding="utf-8")

    with pytest.raises(TargetCompileError, match="OUTPUT_EXISTS"):
        create_target_from_prompt("Build a worker.", target="worker", out_dir=output)

    assert sentinel.read_text(encoding="utf-8") == "export const intact = true;\n"
    assert list(output.iterdir()) == [sentinel]


def test_prd_is_the_single_bound_source(tmp_path: Path):
    prd = tmp_path / "PRD.md"
    prd.write_text(
        "# Audit Mobile\n\nBuild a governed audit inbox.\n", encoding="utf-8"
    )
    output = tmp_path / "audit-mobile"
    create_target_from_prd(prd, target="mobile", out_dir=output, name="audit-mobile")

    manifest = json.loads((output / "target_manifest.json").read_text(encoding="utf-8"))
    assert manifest["intent"]["source_kind"] == "prd"
    assert manifest["intent"]["source_sha256"] == sha256(prd.read_bytes()).hexdigest()


REQUIRED_KINDS = [
    "commercial_terms_review",
    "data_retention_decision",
    "deployment_security_review",
    "design_partner_selection",
    "support_and_incident_owner",
]


def _sha(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def _packaging(root: Path, *, team_purchasable: bool = False) -> None:
    docs = root / "docs"
    docs.mkdir(parents=True)
    payload = {
        "schema": "factory.commercial-packaging.v1",
        "governance": {
            "classification": "human_controlled",
            "automation_may_activate": False,
        },
        "current_verdict": "COMMERCIALIZATION_STAGED_NOT_SELLABLE",
        "tiers": {
            "team_proof_hub": {
                "availability": "design_partner_only",
                "purchasable": team_purchasable,
            }
        },
    }
    (docs / "COMMERCIAL_PACKAGING.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )


def _manifest_target_compiler(root: Path, **overrides: object) -> Path:
    _packaging(root)
    evidence: list[dict[str, str]] = []
    for kind in REQUIRED_KINDS:
        path = root / f"{kind}.json"
        path.write_text(json.dumps({"kind": kind, "reviewed": True}), encoding="utf-8")
        evidence.append({"kind": kind, "path": path.name, "sha256": _sha(path)})
    payload: dict[str, object] = {
        "schema": "factory.team-pilot-launch.v1",
        "pilot_id": "team-alpha",
        "owner": "pilot-owner",
        "partner_count": 3,
        "governance": "human_controlled",
        "delivery_mode": "customer_managed_reference",
        "evidence": evidence,
    }
    payload.update(overrides)
    path = root / "team-pilot.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_team_pilot_readiness_binds_all_required_evidence_and_writes_public_receipt(
    tmp_path: Path,
) -> None:
    manifest = _manifest_target_compiler(tmp_path)

    validated = validate_team_pilot_manifest(tmp_path, manifest)
    receipt = evaluate_team_pilot_readiness(tmp_path, manifest)

    assert [entry["kind"] for entry in validated["evidence"]] == REQUIRED_KINDS
    assert receipt["schema"] == "factory.team-pilot-readiness.v1"
    assert receipt["marker"] == "TEAM_PILOT_READY_FOR_OWNER_REVIEW"
    assert receipt["verdict"] == "READY_FOR_OWNER_REVIEW"
    assert receipt["commercial_boundary"]["purchasable"] is False
    assert receipt["authority"]["payment"] is False
    assert receipt["authority"]["marketplace_activation"] is False
    assert "does not accept a customer" in receipt["receipt_markdown"]
    assert validate_team_pilot_receipt(receipt) is receipt

    artifacts = write_team_pilot_artifacts(receipt, tmp_path / "packet")
    assert artifacts["marker"] == "TEAM_PILOT_ARTIFACTS_WRITTEN"
    assert set(artifacts["paths"]) == {"json", "markdown", "mermaid"}
    written = json.loads(Path(artifacts["paths"]["json"]).read_text(encoding="utf-8"))
    assert written["receipt_sha256"] == receipt["receipt_sha256"]


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        ({"partner_count": 4}, "E_TEAM_PILOT_PARTNER_CAP"),
        ({"partner_count": True}, "E_TEAM_PILOT_PARTNER_CAP"),
        ({"governance": "supervised"}, "E_TEAM_PILOT_GOVERNANCE"),
        ({"delivery_mode": "factory_managed"}, "E_TEAM_PILOT_DELIVERY_MODE"),
        ({"evidence": []}, "E_TEAM_PILOT_EVIDENCE_KIND"),
    ],
)
def test_team_pilot_manifest_fails_closed_on_scope_and_governance_errors(
    tmp_path: Path,
    overrides: dict[str, object],
    code: str,
) -> None:
    manifest = _manifest_target_compiler(tmp_path, **overrides)

    with pytest.raises(TeamPilotError) as exc:
        evaluate_team_pilot_readiness(tmp_path, manifest)

    assert exc.value.code == code


def _set_packaging_schema(root: Path, schema: str) -> None:
    packaging_path = root / "docs" / "COMMERCIAL_PACKAGING.json"
    packaging = json.loads(packaging_path.read_text(encoding="utf-8"))
    packaging["schema"] = schema
    packaging_path.write_text(json.dumps(packaging), encoding="utf-8")


def test_team_pilot_accepts_repository_v2_commercial_packaging(tmp_path: Path) -> None:
    manifest = _manifest_target_compiler(tmp_path)
    _set_packaging_schema(tmp_path, "factory.commercial-packaging.v2")

    receipt = evaluate_team_pilot_readiness(tmp_path, manifest)

    assert receipt["verdict"] == "READY_FOR_OWNER_REVIEW"


def test_team_pilot_rejects_unknown_commercial_packaging_schema(tmp_path: Path) -> None:
    manifest = _manifest_target_compiler(tmp_path)
    _set_packaging_schema(tmp_path, "factory.commercial-packaging.v9")

    with pytest.raises(TeamPilotError) as exc:
        evaluate_team_pilot_readiness(tmp_path, manifest)

    assert exc.value.code == "E_TEAM_PILOT_COMMERCIAL_BOUNDARY"


def test_team_pilot_rejects_digest_drift_and_workspace_escape_before_owner_review(
    tmp_path: Path,
) -> None:
    manifest = _manifest_target_compiler(tmp_path)
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    first = tmp_path / payload["evidence"][0]["path"]
    first.write_text("changed after review", encoding="utf-8")

    with pytest.raises(TeamPilotError) as exc:
        evaluate_team_pilot_readiness(tmp_path, manifest)
    assert exc.value.code == "E_TEAM_PILOT_EVIDENCE_DIGEST"

    manifest = _manifest_target_compiler(tmp_path / "escaped")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["evidence"][0]["path"] = "../outside.json"
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(TeamPilotError) as exc:
        evaluate_team_pilot_readiness(manifest.parent, manifest)
    assert exc.value.code == "E_TEAM_PILOT_EVIDENCE_PATH"


def test_team_pilot_rejects_commercial_boundary_drift_and_tampered_receipts(
    tmp_path: Path,
) -> None:
    manifest = _manifest_target_compiler(tmp_path)
    packaging_path = tmp_path / "docs" / "COMMERCIAL_PACKAGING.json"
    packaging = json.loads(packaging_path.read_text(encoding="utf-8"))
    packaging["tiers"]["team_proof_hub"]["purchasable"] = True
    packaging_path.write_text(json.dumps(packaging), encoding="utf-8")

    with pytest.raises(TeamPilotError) as exc:
        evaluate_team_pilot_readiness(tmp_path, manifest)
    assert exc.value.code == "E_TEAM_PILOT_COMMERCIAL_BOUNDARY"

    manifest = _manifest_target_compiler(tmp_path / "tampered")
    receipt = evaluate_team_pilot_readiness(manifest.parent, manifest)
    receipt["authority"]["payment"] = True
    with pytest.raises(TeamPilotError) as exc:
        validate_team_pilot_receipt(receipt)
    assert exc.value.code == "E_TEAM_PILOT_RECEIPT_INVALID"


def test_team_pilot_cli_is_json_safe_and_receipt_verifiable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = _manifest_target_compiler(tmp_path)

    code = main(
        [
            "team-pilot",
            "readiness",
            "--root",
            str(tmp_path),
            "--manifest",
            manifest.name,
            "--out-dir",
            str(tmp_path / "packet"),
            "--json",
        ]
    )
    output = json.loads(capsys.readouterr().out)
    receipt_path = Path(output["artifacts"]["paths"]["json"])
    assert code == 0
    assert output["receipt"]["marker"] == "TEAM_PILOT_READY_FOR_OWNER_REVIEW"

    code = main(["team-pilot", "verify", str(receipt_path), "--json"])
    verified = json.loads(capsys.readouterr().out)
    assert code == 0
    assert verified["receipt"]["verdict"] == "READY_FOR_OWNER_REVIEW"


def test_direct_app_scaffold_preserves_existing_output(tmp_path):
    dest = tmp_path / "app"
    dest.mkdir()
    marker = dest / "README.md"
    marker.write_text("keep", encoding="utf-8")
    with pytest.raises(app_builder.ScaffoldOutputExists, match="OUTPUT_EXISTS"):
        app_builder.app_from_prompt("Demo app", out_dir=dest)
    assert marker.read_text(encoding="utf-8") == "keep"
    assert list(tmp_path.iterdir()) == [dest]


def test_direct_app_scaffold_cleans_partial_generation(tmp_path, monkeypatch):
    def fail(*_args):
        raise RuntimeError("generation failed")

    monkeypatch.setattr(app_builder, "_backend_main", fail)
    dest = tmp_path / "app"
    with pytest.raises(RuntimeError, match="generation failed"):
        app_builder.app_from_prompt("Demo app", out_dir=dest)
    assert list(tmp_path.iterdir()) == []


def test_direct_app_scaffold_restores_empty_output_on_publish_failure(
    tmp_path, monkeypatch
):
    def fail(*_args):
        raise PermissionError("publish failed")

    monkeypatch.setattr(app_builder, "_promote_staging", fail)
    dest = tmp_path / "app"
    dest.mkdir()
    with pytest.raises(PermissionError, match="publish failed"):
        app_builder.app_from_prompt("Demo app", out_dir=dest)
    assert dest.is_dir() and not list(dest.iterdir())
    assert list(tmp_path.iterdir()) == [dest]


def _forge_ssat_api():
    ssat = pytest.importorskip("forgeline.ssat")
    if not hasattr(ssat, "parse_ssat"):
        pytest.skip("installed ForgeLine predates parse_ssat")
    return ssat


@pytest.mark.parametrize("target", sorted(TARGETS))
def test_generated_ssat_parses_and_has_no_erosion(tmp_path: Path, target: str):
    import yaml

    output = tmp_path / target
    create_target_from_prompt(
        "Build a receipt review workspace with explicit approval boundaries.",
        target=target,
        out_dir=output,
        name=f"review-{target}",
        purpose="developer",
    )
    raw = (output / f"review-{target}.ssat.yaml").read_bytes()
    document = yaml.safe_load(raw)
    assert all(invariant["scopes"] for invariant in document["invariants"])
    assert not (output / ".forge").exists()
    receipt = json.loads(
        (output / ".factory" / "target-compile-receipt.json").read_text(
            encoding="utf-8"
        )
    )
    assert receipt["forge"]["state"] == "not_started"
    ssat = _forge_ssat_api()
    assert ssat.check_erosion(ssat.parse_ssat(raw), output) == []


@pytest.mark.parametrize("target", ["web", "worker"])
def test_documented_forge_commands_reach_scaffolded(tmp_path: Path, target: str):
    import re
    import subprocess
    import sys

    _forge_ssat_api()
    output = tmp_path / target
    name = f"review-{target}"
    create_target_from_prompt(
        "Build a receipt review workspace with explicit approval boundaries.",
        target=target,
        out_dir=output,
        name=name,
        purpose="developer",
    )
    workflow = (output / "docs" / "TARGET_WORKFLOW.md").read_text(encoding="utf-8")
    commands = re.findall(r"^forge (.+)$", workflow, flags=re.M)
    assert [command.split()[0] for command in commands] == [
        "expand",
        "gate",
        "architect",
        "status",
    ]
    for command in commands:
        done = subprocess.run(
            [sys.executable, "-m", "forgeline.cli", *command.split()],
            cwd=output,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        assert done.returncode == 0, (command, done.stdout[-400:], done.stderr[-400:])
    assert json.loads(done.stdout)["state"] == "scaffolded"
    assert f"hsf harness init {name} --target {target}" in workflow
    assert f"hsf harness seed --from all --feature {name}" in workflow


def test_ssat_yaml_scopes_every_invariant_to_every_function():
    import yaml

    from factoryline.app_builder import NO_EVAL, NO_SECRET, ssat_module, ssat_yaml

    module = ssat_module(
        "svc",
        "svc/main.py",
        ["json"],
        [("run", ["x: int"], "int", "Run."), ("stop", [], "None", "Stop.")],
    )
    assert module["functions"][1] == {
        "name": "stop",
        "args": [],
        "returns": "None",
        "doc": "Stop.",
    }
    document = yaml.safe_load(ssat_yaml("svc", [module], [NO_EVAL, NO_SECRET]))
    assert [invariant["forbid_pattern"] for invariant in document["invariants"]] == [
        NO_EVAL[1],
        NO_SECRET[1],
    ]
    assert all(
        [scope["symbol"] for scope in invariant["scopes"]] == ["run", "stop"]
        for invariant in document["invariants"]
    )
    assert "&id" not in ssat_yaml("svc", [module], [NO_EVAL, NO_SECRET])


def test_mobile_workflow_prints_a_runnable_appforge_init(
    tmp_path: Path, monkeypatch, capsys
):
    import os
    import re
    import shlex
    import subprocess

    output = tmp_path / "mobile"
    create_target_from_prompt(
        "Build a receipt review workspace with explicit approval boundaries.",
        target="mobile",
        out_dir=output,
        name="review-mobile",
        purpose="developer",
    )
    workflow = (output / "docs" / "TARGET_WORKFLOW.md").read_text(encoding="utf-8")
    line = re.search(r"^factory (appforge init .+)$", workflow, flags=re.M).group(1)
    app = json.loads((output / "mobile" / "app.json").read_text(encoding="utf-8"))[
        "expo"
    ]
    assert app["ios"]["bundleIdentifier"] in line and app["version"] in line
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@e",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@e",
    }
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "target"]):
        subprocess.run(["git", *args], cwd=output, check=True, env=env)
    monkeypatch.chdir(output)
    assert main(shlex.split(line)) == 0, capsys.readouterr()
    receipt = json.loads(capsys.readouterr().out)
    assert (
        receipt["source_commit_derived"] is True
        and receipt["candidate"]["build_number"] == "1"
    )


# Consolidated tests from tests/test_assembly.py


def _sha_verifier_plane(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def _tree(path: Path) -> str:
    from factoryline.verifier_plane import _tree_digest

    return _tree_digest(path)


def _setup(tmp_path: Path) -> tuple[Path, dict, Path, Path, Path]:
    root = tmp_path / "repo"
    candidate = root / "candidate"
    bundle = root / "verification" / "checks.json"
    evidence = root / "evidence" / "tests.json"
    mission = root / "mission.json"
    candidate.mkdir(parents=True)
    bundle.parent.mkdir()
    evidence.parent.mkdir()
    (candidate / "main.py").write_text(
        "def approved():\n    return True\n", encoding="utf-8"
    )
    bundle.write_text('{"checks":["unit","policy"]}\n', encoding="utf-8")
    evidence.write_text('{"unit": "passed"}\n', encoding="utf-8")
    mission.write_text(
        json.dumps({"schema": "factory.mission.v1", "id": "checkout-proof"}),
        encoding="utf-8",
    )
    session = create_verifier_session(root, mission, candidate, [bundle], "owner-1")
    return root, session, candidate, bundle, evidence


def _worker(
    root: Path,
    session: dict,
    candidate: Path,
    *,
    worker_id: str = "worker-1",
    writes: list[str] | None = None,
) -> Path:
    path = root / "worker-result.json"
    path.write_text(
        json.dumps(
            {
                "schema": WORKER_RESULT_SCHEMA,
                "session_sha256": session["session_sha256"],
                "worker_id": worker_id,
                "candidate_tree_sha256": _tree(candidate),
                "declared_writes": writes if writes is not None else ["main.py"],
                "usage": {
                    "attempt": 1,
                    "wall_seconds": 12,
                    "tokens": 120,
                    "cost_usd": 0.01,
                },
                "failure_signature": "unit:previous-failure",
                "progress": {
                    "passed_checks": 2,
                    "failed_checks": 0,
                    "criteria_covered": 3,
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return path


def _verifier(
    root: Path,
    session: dict,
    worker: Path,
    bundle: Path,
    evidence: Path,
    *,
    verifier_id: str = "verifier-1",
    verdict: str = "passed",
    checks: list[dict] | None = None,
) -> Path:
    path = root / "verifier-result.json"
    path.write_text(
        json.dumps(
            {
                "schema": RESULT_SCHEMA,
                "session_sha256": session["session_sha256"],
                "worker_result_sha256": _sha_verifier_plane(worker),
                "verifier_id": verifier_id,
                "fresh_session": True,
                "context_wall": "isolated",
                "verifier_bundle_sha256": session["verifier_bundle_sha256"],
                "toolchain_sha256": "a" * 64,
                "evidence": [
                    {
                        "path": "evidence/tests.json",
                        "sha256": _sha_verifier_plane(evidence),
                    }
                ],
                "checks": checks
                if checks is not None
                else [{"id": "unit", "passed": True}, {"id": "policy", "passed": True}],
                "verdict": verdict,
                "harness_attestation": {
                    "runner": "external-supervised",
                    "network": "declared-deny",
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return path


def test_verifier_plane_binds_distinct_worker_bundle_and_evidence(
    tmp_path: Path,
) -> None:
    root, session, candidate, bundle, evidence = _setup(tmp_path)
    worker = _worker(root, session, candidate)
    verifier = _verifier(root, session, worker, bundle, evidence)

    result = verify_verifier_result(Path(session["path"]), worker, verifier, root)

    assert result["valid"] is True
    assert result["verdict"] == "passed"
    assert result["worker_id"] == "worker-1"
    assert result["verifier_id"] == "verifier-1"
    assert result["authority"] == {
        "merge": False,
        "publish": False,
        "deploy": False,
        "credentials": False,
    }
    assert "VERIFIER_HARNESS_ATTESTATION_BOUND" in result["markers"]


def test_verifier_plane_rejects_self_verification(tmp_path: Path) -> None:
    root, session, candidate, bundle, evidence = _setup(tmp_path)
    worker = _worker(root, session, candidate)
    verifier = _verifier(
        root, session, worker, bundle, evidence, verifier_id="worker-1"
    )

    with pytest.raises(VerifierPlaneError, match="VERIFIER_IDENTITY_DISTINCT"):
        verify_verifier_result(Path(session["path"]), worker, verifier, root)


def test_verifier_plane_rejects_verifier_bundle_drift(tmp_path: Path) -> None:
    root, session, candidate, bundle, evidence = _setup(tmp_path)
    worker = _worker(root, session, candidate)
    verifier = _verifier(root, session, worker, bundle, evidence)
    bundle.write_text('{"checks":["unit","policy","tampered"]}\n', encoding="utf-8")

    with pytest.raises(VerifierPlaneError, match="VERIFIER_BUNDLE_DRIFT"):
        verify_verifier_result(Path(session["path"]), worker, verifier, root)


def test_verifier_plane_rejects_candidate_path_escape(tmp_path: Path) -> None:
    root, session, candidate, bundle, evidence = _setup(tmp_path)
    worker = _worker(root, session, candidate, writes=["../verification/checks.json"])
    verifier = _verifier(root, session, worker, bundle, evidence)

    with pytest.raises(VerifierPlaneError, match="VERIFIER_PATH_REJECTED"):
        verify_verifier_result(Path(session["path"]), worker, verifier, root)


def test_verifier_plane_classifies_worker_rejection_for_the_cli(tmp_path: Path) -> None:
    root, session, candidate, bundle, evidence = _setup(tmp_path)
    worker = _worker(root, session, candidate, writes=["../verification/checks.json"])
    verifier = _verifier(root, session, worker, bundle, evidence)

    with pytest.raises(VerifierPlaneError) as caught:
        verify_verifier_result(Path(session["path"]), worker, verifier, root)

    assert caught.value.marker == "VERIFIER_WORKER_RESULT_REJECTED"


def test_verifier_plane_rejects_usage_above_the_bound_token_ceiling(
    tmp_path: Path,
) -> None:
    root, session, candidate, bundle, evidence = _setup(tmp_path)
    worker = _worker(root, session, candidate)
    payload = json.loads(worker.read_text(encoding="utf-8"))
    payload["usage"]["tokens"] = 100001
    worker.write_text(json.dumps(payload), encoding="utf-8")
    verifier = _verifier(root, session, worker, bundle, evidence)

    with pytest.raises(VerifierPlaneError, match="VERIFIER_BUDGET_EXCEEDED") as caught:
        verify_verifier_result(Path(session["path"]), worker, verifier, root)

    assert caught.value.marker == "VERIFIER_WORKER_RESULT_REJECTED"


def test_verifier_plane_rejects_an_overlong_verifier_identity(tmp_path: Path) -> None:
    root, session, candidate, bundle, evidence = _setup(tmp_path)
    worker = _worker(root, session, candidate)
    verifier = _verifier(root, session, worker, bundle, evidence, verifier_id="v" * 97)

    with pytest.raises(VerifierPlaneError, match="VERIFIER_INPUT_INVALID") as caught:
        verify_verifier_result(Path(session["path"]), worker, verifier, root)

    assert caught.value.marker == "VERIFIER_RESULT_REJECTED"


def test_verifier_plane_rejects_passed_verdict_with_failed_check(
    tmp_path: Path,
) -> None:
    root, session, candidate, bundle, evidence = _setup(tmp_path)
    worker = _worker(root, session, candidate)
    verifier = _verifier(
        root,
        session,
        worker,
        bundle,
        evidence,
        checks=[{"id": "unit", "passed": False}],
    )

    with pytest.raises(VerifierPlaneError, match="VERIFIER_VERDICT_INVALID"):
        verify_verifier_result(Path(session["path"]), worker, verifier, root)


def test_progress_stalls_on_repeated_signature_without_improvement() -> None:
    result = evaluate_progress(
        [
            {
                "attempt": 1,
                "failure_signature": "pytest:17",
                "progress": {
                    "passed_checks": 1,
                    "failed_checks": 2,
                    "criteria_covered": 1,
                },
            },
            {
                "attempt": 2,
                "failure_signature": "pytest:17",
                "progress": {
                    "passed_checks": 1,
                    "failed_checks": 2,
                    "criteria_covered": 1,
                },
            },
        ]
    )

    assert result["verdict"] == "stalled"
    assert result["owner_review_required"] is True
    assert result["markers"] == ["VERIFIER_PROGRESS_STALLED"]


def test_progress_continues_when_deterministic_check_count_improves() -> None:
    result = evaluate_progress(
        [
            {
                "attempt": 1,
                "failure_signature": "pytest:17",
                "progress": {
                    "passed_checks": 1,
                    "failed_checks": 2,
                    "criteria_covered": 1,
                },
            },
            {
                "attempt": 2,
                "failure_signature": "pytest:17",
                "progress": {
                    "passed_checks": 2,
                    "failed_checks": 1,
                    "criteria_covered": 2,
                },
            },
        ]
    )

    assert result["verdict"] == "continue"
    assert result["deterministic_progress"] is True


def test_verifier_cli_reports_stalled_progress_without_claiming_execution(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    attempts = tmp_path / "attempts.json"
    attempts.write_text(
        json.dumps(
            [
                {
                    "attempt": 1,
                    "failure_signature": "pytest:17",
                    "progress": {
                        "passed_checks": 1,
                        "failed_checks": 2,
                        "criteria_covered": 1,
                    },
                },
                {
                    "attempt": 2,
                    "failure_signature": "pytest:17",
                    "progress": {
                        "passed_checks": 1,
                        "failed_checks": 2,
                        "criteria_covered": 1,
                    },
                },
            ]
        ),
        encoding="utf-8",
    )

    code = main(["verifier", "progress", str(attempts), "--json"])

    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["verdict"] == "stalled"
    assert payload["next_action"] == "owner_review"


def test_verifier_cli_returns_zero_only_for_bound_evidence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, session, candidate, bundle, evidence = _setup(tmp_path)
    worker = _worker(root, session, candidate)
    verifier = _verifier(root, session, worker, bundle, evidence)

    code = main(
        [
            "verifier",
            "verify",
            session["path"],
            str(worker),
            str(verifier),
            "--root",
            str(root),
            "--json",
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["valid"] is True
    assert "VERIFIER_RESULT_BOUND" in payload["markers"]


def test_graph_ops_shows_bound_verifier_sessions_as_runtime_unattested(
    tmp_path: Path,
) -> None:
    root, session, _candidate, _bundle, _evidence = _setup(tmp_path)

    snapshot = graph_ops_snapshot(root)

    session_node = next(
        node for node in snapshot["nodes"] if node["kind"] == "verifier_session"
    )
    assert session_node["status"] == "runtime-unattested"
    assert snapshot["facts"]["verifier_session_count"] == 1
    assert (
        snapshot["recommendation"]["action"] == "collect_independent_verifier_evidence"
    )
    assert "GRAPH_OPS_VERIFIER_SESSIONS_READ_ONLY" in snapshot["markers"]
    assert session["session_sha256"][:24] in session_node["id"]


# Consolidated tests from tests/test_assembly.py


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def c(cid, category, metric, value=None, operator=None):
    return {
        "constraintId": cid,
        "category": category,
        "metric": metric,
        "value": value,
        "operator": operator,
    }


LATENCY = c("c-001", "performance", "p95_latency_ms", 50, "lt")
ENCRYPTION = c("c-002", "security", "field_level_encryption", "aes-256")
RESIDENCY = c("c-003", "compliance", "data_residency", "eu-only")
ROUTING = c("c-004", "infrastructure", "provider_routing", "multi-region")
SCALE = c("c-005", "scalability", "max_websocket_sessions", 5000, "gte")


# ---------------------------------------------------------------------------
# Registry integrity
# ---------------------------------------------------------------------------
def test_shipped_registry_is_valid():
    registry = load_registry()
    assert registry["schema"] == "factory.lethal-pairs.v1"
    assert len(registry["pairs"]) >= 4


@pytest.mark.parametrize(
    ("case_0", "case_1", "case_2", "case_3"),
    [
        pytest.param(
            "PAIR_PROOF_ASSUMPTIONS_REQUIRED",
            "formula",
            "modeled",
            "a - b",
            id="test_registry_rejects_modeled_proof_without_assumptions",
        ),
        pytest.param(
            "PAIR_PROOF_TIER_INVALID",
            "statement",
            "vibes",
            "trust me",
            id="test_registry_rejects_unknown_proof_tier",
        ),
    ],
)
def test_registry_rejects(case_0, case_1, case_2, case_3, tmp_path):
    bad = tmp_path / "r.json"
    bad.write_text(
        json.dumps(
            {
                "schema": "factory.lethal-pairs.v1",
                "version": 1,
                "pairs": [
                    {
                        "id": "p",
                        "severity": "high",
                        "left": {"category": "a", "metric": "m", "value_in": ["x"]},
                        "right": {"category": "b", "metric": "n", "value_in": ["y"]},
                        "proof": {"tier": case_2, case_1: case_3},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(CDTEError) as exc:
        load_registry(bad)
    assert exc.value.code == case_0


# ---------------------------------------------------------------------------
# Detection: deterministic, no model
# ---------------------------------------------------------------------------
def test_detects_latency_versus_encryption():
    found = detect_conflicts(normalize_constraints([LATENCY, ENCRYPTION]))
    assert [f["pair_id"] for f in found] == ["latency_vs_field_encryption"]
    assert found[0]["constraints"] == ["c-001", "c-002"]


def test_detects_structural_residency_conflict():
    found = detect_conflicts(normalize_constraints([RESIDENCY, ROUTING]))
    assert found[0]["proof"]["tier"] == "structural"
    assert found[0]["proof"]["quantified"] is False


def test_aligned_requirements_do_not_conflict():
    """The research's pass case: scalability plus an approved pattern."""
    assert (
        detect_conflicts(
            normalize_constraints(
                [SCALE, c("c-006", "infrastructure", "event_driven", "sqs-lambda")]
            )
        )
        == []
    )


def test_latency_above_threshold_does_not_trigger():
    relaxed = c("c-001", "performance", "p95_latency_ms", 250, "lt")
    assert detect_conflicts(normalize_constraints([relaxed, ENCRYPTION])) == []


def test_detection_is_deterministic_across_input_order():
    a = detect_conflicts(
        normalize_constraints([LATENCY, ENCRYPTION, RESIDENCY, ROUTING])
    )
    b = detect_conflicts(
        normalize_constraints([ROUTING, RESIDENCY, ENCRYPTION, LATENCY])
    )
    assert [x["pair_id"] for x in a] == [x["pair_id"] for x in b]
    assert a == b


def test_conflicts_sorted_by_severity():
    found = detect_conflicts(
        normalize_constraints([LATENCY, ENCRYPTION, RESIDENCY, ROUTING])
    )
    severities = [f["severity"] for f in found]
    assert severities == sorted(
        severities, key=["critical", "high", "medium", "low"].index
    )


def test_single_constraint_cannot_conflict_with_itself():
    """A registry pair both of whose sides match one constraint is a modelling
    error, not a contradiction."""
    weird = c("c-solo", "security", "access_model", "zero-trust")
    assert detect_conflicts(normalize_constraints([weird])) == []


def test_metric_and_category_are_canonicalized():
    messy = {
        "constraintId": "c-1",
        "category": " Performance ",
        "metric": "P95_Latency_MS",
        "value": 50,
    }
    found = detect_conflicts(normalize_constraints([messy, ENCRYPTION]))
    assert found, "canonicalization must not cause a silent miss"


# ---------------------------------------------------------------------------
# Constraint validation
# ---------------------------------------------------------------------------
def test_boolean_value_rejected():
    """bool is an int subclass; True would silently compare as 1."""
    with pytest.raises(CDTEError) as exc:
        normalize_constraints([c("c-1", "performance", "p95_latency_ms", True)])
    assert exc.value.code == "VALUE_INVALID"


def test_duplicate_constraint_ids_rejected():
    with pytest.raises(CDTEError) as exc:
        normalize_constraints([LATENCY, dict(LATENCY)])
    assert exc.value.code == "CONSTRAINT_ID_DUPLICATE"


def test_missing_metric_rejected():
    with pytest.raises(CDTEError) as exc:
        normalize_constraints([{"constraintId": "c-1", "category": "performance"}])
    assert exc.value.code == "CONSTRAINT_FIELD_MISSING"


# ---------------------------------------------------------------------------
# Proof discipline — the rule the product is built on
# ---------------------------------------------------------------------------
def test_modeled_proof_is_withheld_when_inputs_absent():
    """A modeled number without its inputs must be withheld, never estimated."""
    found = detect_conflicts(normalize_constraints([LATENCY, ENCRYPTION]))
    analysis = found[0]["proof"]
    assert analysis["tier"] == "modeled"
    assert analysis["withheld"] is True
    assert "not supplied" in analysis["withheld_reason"]
    assert analysis["quantified"] is False


def test_withheld_proof_still_reports_the_conflict():
    """Withholding quantification must not withhold the finding."""
    found = detect_conflicts(normalize_constraints([LATENCY, ENCRYPTION]))
    assert found[0]["pair_id"] == "latency_vs_field_encryption"
    assert found[0]["severity"] == "critical"


def test_structural_proof_carries_no_numbers():
    found = detect_conflicts(normalize_constraints([RESIDENCY, ROUTING]))
    analysis = found[0]["proof"]
    assert analysis["inputs"] == {}
    assert analysis["assumptions"] == []
    assert analysis["quantified"] is False


def test_modeled_proof_always_ships_assumptions(tmp_path):
    scan = record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION])
    analysis = scan["conflicts"][0]["incompatibility_analysis"]
    assert analysis["assumptions"], "a modeled tier must never ship without assumptions"


def test_evidence_binding_requires_a_real_file(tmp_path):
    with pytest.raises(CDTEError) as exc:
        record_scan(
            tmp_path, "run-a", [LATENCY, ENCRYPTION], evidence=tmp_path / "nope.json"
        )
    assert exc.value.code == "EVIDENCE_MISSING"


def test_evidence_binding_promotes_tier_and_hashes(tmp_path):
    bench = tmp_path / "bench.json"
    bench.write_text('{"encrypt_ms": 3.2}', encoding="utf-8")
    scan = record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION], evidence=bench)
    analysis = scan["conflicts"][0]["incompatibility_analysis"]
    assert analysis["tier"] == "measured"
    assert len(analysis["evidence_sha256"]) == 64


# ---------------------------------------------------------------------------
# Receipts and the fail-closed boundary
# ---------------------------------------------------------------------------
def test_scan_receipt_is_written_atomically(tmp_path):
    scan = record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION])
    written = json.loads(Path(scan["receipt"]).read_text(encoding="utf-8"))
    assert written["schema"] == SCAN_SCHEMA
    assert written["run_id"] == "run-a"


def test_critical_conflict_engages_fail_closed(tmp_path):
    scan = record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION])
    assert scan["requires_hitl_escalation"] is True
    assert scan["fail_closed"] is True
    assert "FAIL_CLOSED_ENGAGED" in scan["markers"]


def test_clean_spec_does_not_engage_fail_closed(tmp_path):
    scan = record_scan(tmp_path, "run-b", [SCALE])
    assert scan["requires_hitl_escalation"] is False
    assert "NO_LETHAL_PAIR_MATCHED" in scan["markers"]
    assert "FAIL_CLOSED_NOT_ENGAGED" in scan["markers"]


def test_all_blocking_severities_engage_the_boundary(tmp_path):
    """Guards against a severity being added to the registry that silently
    fails open because nobody updated BLOCKING_SEVERITIES."""
    assert BLOCKING_SEVERITIES == frozenset({"critical", "high"})
    registry = load_registry()
    for pair in registry["pairs"]:
        assert pair["severity"] in ("critical", "high", "medium", "low")


def test_scan_overwrite_refused_without_replace(tmp_path):
    record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION])
    with pytest.raises(CDTEError) as exc:
        record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION])
    assert exc.value.code == "SCAN_OVERWRITE_REFUSED"
    record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION], replace=True)


def test_invalid_run_id_rejected(tmp_path):
    with pytest.raises(CDTEError) as exc:
        record_scan(tmp_path, "Run A!", [LATENCY])
    assert exc.value.code == "RUN_ID_INVALID"


# ---------------------------------------------------------------------------
# Resolution and overrides
# ---------------------------------------------------------------------------
def test_override_without_expiry_is_refused(tmp_path):
    scan = record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION])
    with pytest.raises(CDTEError) as exc:
        resolve_conflict(
            tmp_path,
            "run-a",
            scan["conflicts"][0]["conflict_id"],
            decision="accept the risk",
            approved_by="rick",
            override=True,
        )
    assert exc.value.code == "OVERRIDE_EXPIRY_REQUIRED"


def test_override_requires_named_approver(tmp_path):
    scan = record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION])
    with pytest.raises(CDTEError) as exc:
        resolve_conflict(
            tmp_path,
            "run-a",
            scan["conflicts"][0]["conflict_id"],
            decision="accept",
            approved_by="  ",
            override=True,
            expires="2026-12-31",
        )
    assert exc.value.code == "APPROVER_REQUIRED"


def test_resolution_receipt_records_approver_and_expiry(tmp_path):
    scan = record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION])
    receipt = resolve_conflict(
        tmp_path,
        "run-a",
        scan["conflicts"][0]["conflict_id"],
        decision="Relax SLA to 250ms",
        approved_by="rick",
        override=True,
        expires="2026-12-31",
    )
    assert receipt["approved_by"] == "rick"
    assert receipt["expires"] == "2026-12-31"
    assert "OVERRIDE_RECORDED" in receipt["markers"]


def test_resolution_rejects_unknown_conflict(tmp_path):
    record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION])
    with pytest.raises(CDTEError) as exc:
        resolve_conflict(tmp_path, "run-a", "nope-99", decision="d", approved_by="a")
    assert exc.value.code == "CONFLICT_UNKNOWN"


# ---------------------------------------------------------------------------
# ADR drafting
# ---------------------------------------------------------------------------
def test_adr_is_drafted_with_tier_labelled(tmp_path):
    scan = record_scan(tmp_path, "run-a", [RESIDENCY, ROUTING])
    path = draft_adr(tmp_path, scan, scan["conflicts"][0]["conflict_id"], number=7)
    text = path.read_text(encoding="utf-8")
    assert "ADR-0007" in text
    assert "Structural incompatibility" in text
    # The template hard-wraps, so compare on collapsed whitespace.
    assert "CDTE did not measure this system" in " ".join(text.split())


def test_adr_for_modeled_conflict_states_it_is_a_model(tmp_path):
    bench = tmp_path / "b.json"
    bench.write_text("{}", encoding="utf-8")
    scan = record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION])
    path = draft_adr(tmp_path, scan, scan["conflicts"][0]["conflict_id"])
    text = path.read_text(encoding="utf-8")
    assert "Quantification withheld" in text


# ---------------------------------------------------------------------------
# Public report — disclosure boundary
# ---------------------------------------------------------------------------
def test_public_report_leaks_no_constraint_text(tmp_path):
    record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION])
    record_scan(tmp_path, "run-b", [RESIDENCY, ROUTING])
    blob = json.dumps(public_cdte_report(tmp_path))
    for secret in ("p95_latency_ms", "c-001", "run-a", "eu-only"):
        assert secret not in blob, f"public report leaked {secret}"


def test_public_report_counts_are_exact(tmp_path):
    record_scan(tmp_path, "run-a", [LATENCY, ENCRYPTION])
    record_scan(tmp_path, "run-b", [SCALE])
    report = public_cdte_report(tmp_path)
    assert report["scans"] == 2
    assert report["scans_fail_closed"] == 1
    assert report["fail_closed_rate"] == 0.5
    assert report["conflicts_total"] == 1
    assert report["quantification_withheld"] == 1


def test_public_report_on_empty_store(tmp_path):
    report = public_cdte_report(tmp_path)
    assert report["scans"] == 0
    assert report["fail_closed_rate"] is None
    assert report["quantification_withheld_rate"] is None


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "r1", "missing.json", "--json"],
        ["resolve", "r1", "c1", "--decision", "d", "--approved-by", "me", "--json"],
    ],
)
def test_cdte_refusals_honor_json(args, tmp_path, monkeypatch, capsys):
    from factoryline.cli import main

    monkeypatch.chdir(tmp_path)
    assert main(["cdte", *args]) == 2
    captured = capsys.readouterr()
    error = json.loads(captured.err)
    assert error["code"] and error["message"] and not captured.out


# Consolidated tests from tests/test_assembly.py


def test_write_atomic_json_preserves_target_on_replace_failure(tmp_path, monkeypatch):
    from factoryline.contract import write_atomic_json
    import factoryline.contract as contract

    target = tmp_path / "receipt.json"
    write_atomic_json(target, {"value": "original"}, durable=True)
    original = target.read_bytes()

    def fail_replace(*args):
        raise OSError("replacement unavailable")

    monkeypatch.setattr(contract.os, "replace", fail_replace)
    with pytest.raises(OSError, match="replacement unavailable"):
        write_atomic_json(target, {"value": "new"})
    assert target.read_bytes() == original
    assert list(tmp_path.glob("*.tmp")) == []


def test_receipt_stage_keeps_spec_and_plan_proof_keys_distinct():
    from factoryline.protocol import receipt_stage

    assert receipt_stage("specline", ["gate", "spec", "feature"]) == "gate-spec"
    assert receipt_stage("specline", ["gate", "plan", "feature"]) == "gate-plan"
    assert receipt_stage("forgeline", ["arch_gate", "feature"]) == "arch-gate"


@pytest.mark.parametrize(
    "value",
    [
        {"value": math.nan},
        {"value": math.inf},
        {"value": -math.inf},
        {"value": "\ud800"},
        {"value": object()},
    ],
)
def test_canonical_json_classifies_unsupported_values(value: object) -> None:
    with pytest.raises(EnterpriseReceiptError) as error:
        canonical_json(value)

    assert error.value.code == "E_INVALID_PAYLOAD"


@pytest.mark.parametrize(
    "value",
    [
        {"emoji": "🧪🔐"},
        {"combining": "e\u0301"},
        {"separators": "\u2028\u2029"},
        {"nul": "\u0000"},
    ],
)
def test_canonical_json_preserves_supported_unicode(value: object) -> None:
    encoded = canonical_json(value)

    assert canonical_json(json.loads(encoded)) == encoded


@pytest.mark.parametrize(
    "module_name",
    [
        "agentic_control",
        "agui",
        "appforge_mobile_evidence",
        "appforge_oracle",
        "appforge_submission_assurance",
        "audit_trace",
        "blueprint",
        "continuous_proof",
        "first_lap",
        "full_stack_ux_harness",
        "full_stack_ux_spec",
        "gauntlet",
        "intake_grill",
        "jetbrains_handshake",
        "junie_review",
        "junie_taxonomy",
        "learning_loop",
        "proof_review_workflow",
        "release_contract",
        "repair_sandbox",
        "repo_coordination",
        "service_boundaries",
        "verifier_plane",
    ],
)
def test_shared_canonical_preserves_bytes_errors_and_deletes_duplicate_bodies(
    module_name,
):
    import ast
    import importlib
    import inspect
    from factoryline import canonical_json_bytes

    module = importlib.import_module("factoryline." + module_name)
    assert module._canonical is canonical_json_bytes
    tree = ast.parse(inspect.getsource(module))
    assert not any(
        isinstance(n, ast.FunctionDef) and n.name == "_canonical" for n in tree.body
    )
    values = [
        None,
        True,
        0,
        -0.0,
        {"z": [1, None, False], "a": "é🧪"},
        {"\u2028": "\u0000"},
    ]
    for value in values:
        expected = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        assert module._canonical(value) == expected
    for value in [math.nan, math.inf, -math.inf, object(), "\ud800"]:
        try:
            json.dumps(
                value,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        except (ValueError, TypeError, UnicodeError) as original:
            with pytest.raises(type(original)):
                module._canonical(value)
        else:
            pytest.fail("negative control unexpectedly serialized")


@pytest.mark.parametrize(
    "module_name, profile, parameter",
    [
        ("adoption", "unicode", "value"),
        ("agent_license", "unicode", "value"),
        ("appforge_device_reality", "unicode", "value"),
        ("appforge_eas", "unicode", "value"),
        ("appforge_fastlane_capture", "unicode", "value"),
        ("appforge_native_surface", "unicode", "value"),
        ("appforge_quality_audit", "unicode", "value"),
        ("appforge_release_rehearsal", "unicode", "value"),
        ("appforge_storefront_story", "unicode", "value"),
        ("appforge_store_media", "unicode", "value"),
        ("appforge_submission_integrity", "unicode", "v"),
        ("audit_taxonomy", "strict", "value"),
        ("capability_packs", "ascii", "value"),
        ("change_review", "unicode", "value"),
        ("codex_metadata", "unicode", "value"),
        ("continuous_controls", "unicode", "value"),
        ("counterexample", "unicode", "value"),
        ("developer_memory", "unicode", "value"),
        ("e2e_proof", "unicode", "value"),
        ("evidence_frontier", "unicode", "value"),
        ("gauntlet_draft", "unicode", "value"),
        ("github_assurance_dossier", "unicode", "value"),
        ("github_plan_proof_review", "unicode", "value"),
        ("github_proof_review", "unicode", "value"),
        ("graph_authorization", "unicode", "value"),
        ("graph_forensics", "unicode", "value"),
        ("graph_ops", "unicode", "value"),
        ("graph_portfolio", "ascii", "value"),
        ("guardrails", "unicode", "value"),
        ("index_continuity", "unicode", "value"),
        ("intent_ledger", "unicode", "value"),
        ("journey_proof", "unicode", "value"),
        ("judgment", "ascii", "value"),
        ("loop_passport", "unicode", "value"),
        ("mcp_mrt", "unicode", "value"),
        ("migration", "ascii", "value"),
        ("oracle_firewall", "unicode", "value"),
        ("plan_proof_review", "unicode", "value"),
        ("prd_grill", "unicode", "value"),
        ("product_missions", "unicode", "value"),
        ("proof", "ascii", "payload"),
        ("proofsearch", "unicode", "value"),
        ("proof_continuity_ledger", "unicode", "value"),
        ("proof_delta_telemetry", "unicode", "value"),
        ("proof_reuse", "ascii", "value"),
        ("reality_check", "unicode", "value"),
        ("release_candidate", "strict", "value"),
        ("resilience", "unicode", "value"),
        ("revenueforge", "unicode", "value"),
        ("revenue_evidence", "unicode", "value"),
        ("revenue_integrity", "unicode", "value"),
        ("run_admission", "ascii", "value"),
        ("saas_proof", "unicode", "value"),
        ("semantic_authority", "unicode", "value"),
        ("session_recorder", "unicode", "value"),
        ("signal_loop", "ascii", "value"),
        ("team_pilot", "unicode", "value"),
        ("atomic_review_audit", "unicode", "value"),
        ("app_builder:_studio_json", "ascii", "value"),
        ("hosted_api:_json_bytes", "unicode", "value"),
        ("studio:_guided_canonical", "unicode", "value"),
    ],
)
def test_remaining_shared_encoder_keeps_byte_error_and_keyword_contract(
    module_name, profile, parameter
):
    import ast
    import importlib
    import inspect
    import factoryline

    module_name, _, symbol = module_name.partition(":")
    symbol = symbol or "_canonical"
    module = importlib.import_module("factoryline." + module_name)
    encoder = getattr(module, symbol)
    helpers = {
        "strict": factoryline.canonical_json_bytes,
        "unicode": factoryline.canonical_json_compat_bytes,
        "ascii": factoryline.canonical_ascii_json_compat_bytes,
    }
    encoders = [
        n
        for n in ast.parse(inspect.getsource(module)).body
        if isinstance(n, ast.FunctionDef) and n.name == symbol
    ]
    if parameter == "value":
        assert encoder is helpers[profile]
        assert encoders == []
    else:
        assert module._canonical_encode is helpers[profile]
        assert len(encoders) == 1 and len(encoders[0].body) == 1
        assert isinstance(encoders[0].body[0], ast.Return)
        assert ast.unparse(encoders[0].body[0].value.func) == "_canonical_encode"
    options = {
        "ensure_ascii": profile == "ascii",
        "sort_keys": True,
        "separators": (",", ":"),
        "allow_nan": profile != "strict",
    }
    values = [
        None,
        True,
        -0.0,
        {"z": [1, None], "a": "é🧪"},
        "\u2028\u0000",
        math.nan,
        math.inf,
        -math.inf,
        object(),
        "\ud800",
        {1: "a", "b": "c"},
    ]
    for value in values:
        try:
            expected = json.dumps(value, **options).encode("utf-8")
        except (ValueError, TypeError, UnicodeError) as original:
            with pytest.raises(type(original)):
                encoder(value)
            with pytest.raises(type(original)):
                encoder(**{parameter: value})
        else:
            assert encoder(value) == expected
            assert encoder(**{parameter: value}) == expected


# Consolidated tests from tests/test_assembly.py


def _manifest_capability_evidence(root: Path, test_body: str = "assert True\n") -> Path:
    (root / "implementation.py").write_text("VALUE = 1\n", encoding="utf-8")
    (root / "test_claim.py").write_text(
        "def test_claim():\n" + textwrap.indent(test_body, "    "), encoding="utf-8"
    )
    path = root / "claims.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.capability-evidence-manifest.v1",
                "capabilities": [
                    {
                        "id": "claim",
                        "maturity": "controlled_pilot",
                        "implementation": ["implementation.py"],
                        "tests": ["test_claim.py"],
                        "verify": {
                            "argv": ["python", "-m", "pytest", "-q", "test_claim.py"],
                            "timeout_seconds": 30,
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_structural_audit_hashes_files_without_execution_or_inflated_claim(
    tmp_path: Path,
):
    _manifest_capability_evidence(tmp_path)
    result = audit_capability_evidence(tmp_path, Path("claims.json"))
    assert result["marker"] == "CAPABILITY_EVIDENCE_BOUND"
    assert result["execution_count"] == 0
    assert len(result["claims"][0]["implementation"][0]["sha256"]) == 64
    assert "not independent battle-testing" in result["claim_boundary"]
    assert all(value is False for value in result["authority"].values())


def test_explicit_execution_reports_verified_only_for_zero_exit(tmp_path: Path):
    _manifest_capability_evidence(tmp_path)
    result = audit_capability_evidence(tmp_path, Path("claims.json"), execute=True)
    assert result["marker"] == "CAPABILITY_EVIDENCE_VERIFIED"
    assert result["execution_count"] == 1
    assert result["executions"][0]["passed"] is True


@pytest.mark.parametrize(
    ("path", "code"),
    [
        ("../outside.py", "E_CAPABILITY_EVIDENCE_PATH"),
        ("missing.py", "E_CAPABILITY_EVIDENCE_MISSING"),
    ],
)
def test_detached_evidence_fails_closed(tmp_path: Path, path: str, code: str):
    manifest = _manifest_capability_evidence(tmp_path)
    raw = json.loads(manifest.read_text(encoding="utf-8"))
    raw["capabilities"][0]["tests"] = [path]
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(CapabilityEvidenceError) as caught:
        audit_capability_evidence(tmp_path, Path("claims.json"))
    assert caught.value.code == code


def test_empty_evidence_fails_closed(tmp_path: Path):
    _manifest_capability_evidence(tmp_path)
    (tmp_path / "test_claim.py").write_bytes(b"")
    with pytest.raises(CapabilityEvidenceError) as caught:
        audit_capability_evidence(tmp_path, Path("claims.json"))
    assert caught.value.code == "E_CAPABILITY_EVIDENCE_HOLLOW"


def test_nonzero_verification_is_blocked(tmp_path: Path):
    _manifest_capability_evidence(tmp_path, "assert False\n")
    result = audit_capability_evidence(tmp_path, Path("claims.json"), execute=True)
    assert result["marker"] == "CAPABILITY_EVIDENCE_BLOCKED"
    assert result["ok"] is False
    assert result["executions"][0]["returncode"] == 1


def test_evidence_changed_during_verification_is_blocked(tmp_path: Path):
    _manifest_capability_evidence(
        tmp_path,
        "from pathlib import Path\nPath('implementation.py').write_text('VALUE = 2\\n')\n",
    )
    result = audit_capability_evidence(tmp_path, Path("claims.json"), execute=True)
    assert result["marker"] == "CAPABILITY_EVIDENCE_BLOCKED"
    assert result["executions"][0]["evidence_changed"] is True


def test_whole_manifest_is_validated_before_any_command_runs(
    tmp_path: Path, monkeypatch
):
    manifest = _manifest_capability_evidence(tmp_path)
    raw = json.loads(manifest.read_text(encoding="utf-8"))
    invalid = dict(raw["capabilities"][0], id="later", tests=["missing.py"])
    raw["capabilities"].append(invalid)
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    monkeypatch.setattr(
        "factoryline.capability_evidence.run_bounded_command",
        lambda *args, **kwargs: pytest.fail("command ran before validation completed"),
    )
    with pytest.raises(CapabilityEvidenceError) as caught:
        audit_capability_evidence(tmp_path, Path("claims.json"), execute=True)
    assert caught.value.code == "E_CAPABILITY_EVIDENCE_MISSING"


def test_cli_returns_stable_json_and_nonzero_for_failed_execution(
    tmp_path: Path, capsys
):
    _manifest_capability_evidence(tmp_path, "assert False\n")
    code = main(
        [
            "evidence-audit",
            "claims.json",
            "--root",
            str(tmp_path),
            "--execute",
            "--json",
        ]
    )
    result = json.loads(capsys.readouterr().out)
    assert code == 1
    assert result["marker"] == "CAPABILITY_EVIDENCE_BLOCKED"


def test_repository_manifest_binds_all_public_maturity_classes():
    root = Path(__file__).parents[1]
    result = audit_capability_evidence(root, Path("evidence/capability-evidence.json"))
    assert {item["maturity"] for item in result["claims"]} == {
        "locally_verified_core",
        "controlled_pilot",
        "reference_pilot",
        "candidate_bound_preflight",
    }


def test_oversized_verifier_output_is_bounded_and_blocks(tmp_path: Path):
    _manifest_capability_evidence(tmp_path, "print('x' * 9000000)\nassert False\n")
    result = audit_capability_evidence(tmp_path, Path("claims.json"), execute=True)
    execution = result["executions"][0]
    assert result["marker"] == "CAPABILITY_EVIDENCE_BLOCKED"
    assert execution["output_limit_exceeded"] is True
    assert execution["stdout_bytes"] > 8 * 1024 * 1024
    assert "x" * 100 not in json.dumps(execution)


def test_timeout_kills_descendant_that_inherits_streams(tmp_path: Path):
    manifest = _manifest_capability_evidence(
        tmp_path,
        "import subprocess, sys, time\nsubprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\ntime.sleep(30)\n",
    )
    raw = json.loads(manifest.read_text(encoding="utf-8"))
    raw["capabilities"][0]["verify"]["timeout_seconds"] = 1
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    started = __import__("time").monotonic()
    result = audit_capability_evidence(tmp_path, Path("claims.json"), execute=True)
    execution = result["executions"][0]
    assert execution["timed_out"] is True
    assert execution["cleanup_confirmed"] is True
    assert __import__("time").monotonic() - started < 10


def test_assemble_with_lock_closes_lock_fd_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from factoryline import assembly

    closed: list[int] = []
    real_close = assembly.os.close

    def track_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    monkeypatch.setattr(assembly.os, "close", track_close)
    monkeypatch.setattr(
        assembly,
        "_assemble_locked_state",
        lambda *_args, **_kwargs: {"ok": True},
    )
    result = assembly._assemble_with_lock(tmp_path, "fd-once", None, None, None, None)
    assert result == {"ok": True}
    assert len(closed) == 1


def test_write_atomic_json_retries_transient_permission_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from factoryline import contract

    real_replace = contract.os.replace
    attempts = 0

    def flaky_replace(src, dst):
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise PermissionError("transient reader lock")
        return real_replace(src, dst)

    monkeypatch.setattr(contract.os, "replace", flaky_replace)
    target = tmp_path / "state.json"
    contract.write_atomic_json(target, {"ok": True})
    assert attempts == 3
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}


def test_persistent_spawn_pool_resize_does_not_cancel_in_flight_futures(
    monkeypatch: pytest.MonkeyPatch,
):
    from factoryline import worker_budget

    shutdown_calls: list[dict[str, object]] = []

    class FakePool:
        def __init__(self, size: int, **_kwargs):
            self.size = size

        def shutdown(self, wait: bool = True, cancel_futures: bool = False):
            shutdown_calls.append(
                {"size": self.size, "wait": wait, "cancel_futures": cancel_futures}
            )

    monkeypatch.setattr("concurrent.futures.ProcessPoolExecutor", FakePool)
    monkeypatch.setattr(worker_budget, "_SPAWN_POOL", None)
    try:
        pool_small = worker_budget.persistent_spawn_pool(2)
        pool_large = worker_budget.persistent_spawn_pool(8)
        # A concurrent scan may still be between obtaining the pool and submitting.
        assert not shutdown_calls
        assert pool_large is pool_small and pool_large.size == 8
        worker_budget.retire_spawn_pool("old worker", expected=object())
        assert worker_budget.persistent_spawn_pool(2) is pool_large
        assert not shutdown_calls
    finally:
        worker_budget.retire_spawn_pool()


def test_verify_compiled_target_binds_inventory_and_ignores_project_cache(
    tmp_path, monkeypatch
):
    from factoryline import target_compiler as tc

    (tmp_path / ".factory").mkdir()
    source = tmp_path / "main.py"
    source.write_text("value = 1", encoding="utf-8")
    scan = tc.scan_enterprise_tree

    def trusted_scan(*args, **kwargs):
        assert kwargs.get("cache_path") is None
        return scan(*args, **kwargs)

    monkeypatch.setattr(tc, "scan_enterprise_tree", trusted_scan)
    before = tc.verify_compiled_target(tmp_path)
    assert before["verdict"] == "PASS"
    assert before["build_execution_verified"] is False
    source.write_text("value = 2", encoding="utf-8")
    after = tc.verify_compiled_target(tmp_path)
    assert before["verification_sha256"] != after["verification_sha256"]
    assert before["source_inventory_sha256"] != after["source_inventory_sha256"]
    assert (
        tc.verify_compiled_target(tmp_path, candidate_abi={"x": "int"})["verdict"]
        == "INCOMPLETE"
    )


def test_verify_compiled_target_rejects_missing_dependency_license_evidence(tmp_path):
    from factoryline.target_compiler import verify_compiled_target

    (tmp_path / "main.py").write_text("n = 2", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("demo==1.0", encoding="utf-8")
    for licenses in (None, [], [{"name": "other", "license": "MIT"}]):
        result = verify_compiled_target(tmp_path, package_licenses=licenses)
        assert result["verdict"] == "INCOMPLETE"
        assert result["unlicensed_packages"] == ["demo"]
    good = verify_compiled_target(
        tmp_path, package_licenses=[{"name": "demo", "license": "MIT"}]
    )
    assert good["verdict"] == "PASS"
    assert good["sbom"]["cyclonedx_components"] == 1
    assert good["sbom"]["spdx_packages"] == 1
    assert good["release_approval"] is False


def test_verify_compiled_target_ci_needs_sbom_and_licenses(tmp_path):
    from factoryline.target_compiler import _verify_enterprise_ci

    root = tmp_path / "target"
    root.mkdir()
    (root / "main.py").write_text("x=1", encoding="utf-8")
    (root / "requirements.txt").write_text("demo==1", encoding="utf-8")
    out = tmp_path / "result.json"
    with pytest.raises(ValueError, match="INCOMPLETE"):
        _verify_enterprise_ci(root, out)
    policy = root / ".cf-licenses.json"
    policy.write_text('[{"name":"demo","license":"MIT"}]', encoding="utf-8")
    _verify_enterprise_ci(root, out)
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["verdict"] == "PASS"
    assert result["spdx"]["packages"][0]["name"] == "demo"
    assert result["cyclonedx"]["components"][0]["name"] == "demo"
    policy.write_text('[{"name":"demo","license":"GPL-3.0-only"}]', encoding="utf-8")
    with pytest.raises(ValueError, match="BLOCK"):
        _verify_enterprise_ci(root, out)
