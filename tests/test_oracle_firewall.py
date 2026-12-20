from __future__ import annotations

import hashlib
import json
from pathlib import Path
import pytest
from factoryline.agent_license import derive_license
from factoryline.oracle_firewall import (
    CHALLENGE_RESULT_SCHEMA,
    OracleFirewallError,
    _hash_receipt,
    capture_intent_handoff,
    compare_oracle_contracts,
    compile_oracle_challenge,
    initialize_oracle_firewall,
    oracle_firewall_projection,
    record_oracle_incident,
    seal_oracle_contract,
    validate_oracle_challenge_plan,
    verify_intent_handoff,
    verify_oracle_challenge_result,
    verify_oracle_contract,
)
from datetime import datetime, timedelta, timezone
from factoryline.graph_ops import graph_ops_snapshot
from factoryline.semantic_authority import (
    SemanticAuthorityError,
    _now,
    authorize_semantic_action,
    record_semantic_action_decision,
    seal_authority_lease,
    seal_semantic_handoff,
    semantic_authority_projection,
    verify_authority_lease,
    verify_semantic_binding,
    verify_semantic_handoff,
)
import pathlib
import tempfile
from factoryline.cli import main
from factoryline.savings import (
    PROVIDER_USAGE_SCHEMA,
    SavingsError,
    export_public_savings_report,
    public_savings_report,
    record_savings_pair,
)


AGENT = {
    "schema": "factory.agent-identity.v1",
    "subject": "worker-alpha",
    "provider": "local",
    "model": "model-a",
}


@pytest.mark.parametrize(
    "mutation", ["gates", "provenance", "sources", "duplicate", "original", "groups"]
)
def test_rehashed_contract_must_still_obey_constructor_rules(tmp_path, mutation):
    path = _contract(tmp_path)
    payload = json.loads(path.read_text())
    if mutation == "gates":
        payload["rules"]["gates"] = []
    elif mutation == "provenance":
        payload["rules"]["gates"][0]["origin"] = "agent_proposed"
    elif mutation == "sources":
        payload["sources"] = []
    elif mutation == "duplicate":
        payload["sources"].append(dict(payload["sources"][0]))
    elif mutation == "original":
        payload["sources"][0]["id"] = "replacement"
    else:
        payload["rules"].pop("tests")
    payload.pop("contract_sha256")
    _write(path, _hash_receipt(payload, "contract_sha256"))
    assert verify_oracle_contract(tmp_path, path)["ok"] is False


def _write(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    return path


def _handoff(root: Path) -> Path:
    intent = root / "briefs" / "original-intent.md"
    intent.parent.mkdir(parents=True, exist_ok=True)
    intent.write_text(
        "Users must be able to restore a subscription without a new purchase.\n",
        encoding="utf-8",
    )
    result = capture_intent_handoff(
        root,
        intent,
        AGENT,
        "ios-intake",
        Path(".factory/oracles/handoffs/ios-intake.json"),
    )
    return root / result["path"]


def _input(
    root: Path,
    handoff: Path,
    *,
    threshold: int = 95,
    include_negative: bool = True,
    exception_effect: str = "advisory",
) -> Path:
    rules = {
        "requirements": [
            {
                "id": "restore",
                "statement": "Restore succeeds for an entitled account.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
            }
        ],
        "forbidden_behaviors": [
            {
                "id": "double-charge",
                "statement": "A restore must not create another charge.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
            }
        ],
        "gates": [
            {
                "id": "restore-rate",
                "statement": "Restore evidence rate is at least the approved floor.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
                "comparison": "gte",
                "value": threshold,
            }
        ],
        "exceptions": [
            {
                "id": "offline-note",
                "statement": "Offline handling remains advisory until a named decision is recorded.",
                "origin": "human_confirmed",
                "effect": exception_effect,
                "source_id": "original-intent",
                "critical": False,
            }
        ],
        "negative_cases": (
            [
                {
                    "id": "expired-entitlement",
                    "statement": "An expired entitlement must not restore paid access.",
                    "origin": "human_confirmed",
                    "effect": "blocking",
                    "source_id": "original-intent",
                    "critical": True,
                }
            ]
            if include_negative
            else [
                {
                    "id": "new-negative",
                    "statement": "A new non-equivalent negative case cannot replace the required case.",
                    "origin": "human_confirmed",
                    "effect": "blocking",
                    "source_id": "original-intent",
                    "critical": True,
                }
            ]
        ),
        "invariants": [
            {
                "id": "candidate-bound",
                "statement": "Evidence must bind to the exact submitted candidate.",
                "origin": "trusted_source",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
            }
        ],
        "tests": [
            {
                "id": "restore-flow",
                "statement": "The restore flow must fail when implementation accepts expired access.",
                "origin": "human_confirmed",
                "effect": "blocking",
                "source_id": "original-intent",
                "critical": True,
                "path": "tests/test_restore.py",
            }
        ],
    }
    payload = {
        "schema": "factory.oracle-contract-input.v1",
        "id": "ios-restore",
        "version": 1,
        "approved_by": "Release Owner",
        "approval_rationale": "The product owner reviewed the original intent and the strict restore safety boundary.",
        "scope_paths": ["."],
        "handoff": handoff.relative_to(root).as_posix(),
        "sources": [],
        **rules,
    }
    return _write(root / "oracle-input.json", payload)


def _contract(
    root: Path,
    *,
    out: str = ".factory/oracles/contracts/original.json",
    **kwargs: object,
) -> Path:
    handoff = _handoff(root)
    source = _input(root, handoff, **kwargs)
    return root / seal_oracle_contract(root, source, Path(out))["path"]


def test_handoff_or_contract_seals_exact_original_intent_and_rejects_agent_authority(
    tmp_path: Path,
) -> None:
    contract = _contract(tmp_path)
    verified = verify_oracle_contract(tmp_path, contract)
    handoff = verify_intent_handoff(
        tmp_path, tmp_path / ".factory/oracles/handoffs/ios-intake.json"
    )

    assert handoff["ok"] is True
    assert verified["ok"] is True
    assert (
        verified["contract"]["handoff"]["original_intent"]["sha256"]
        == hashlib.sha256(
            (tmp_path / "briefs/original-intent.md").read_bytes()
        ).hexdigest()
    )

    source = _input(tmp_path, tmp_path / ".factory/oracles/handoffs/ios-intake.json")
    candidate = json.loads(source.read_text(encoding="utf-8"))
    candidate["gates"][0]["origin"] = "agent_proposed"
    _write(source, candidate)
    with pytest.raises(OracleFirewallError) as raised:
        seal_oracle_contract(
            tmp_path, source, Path(".factory/oracles/contracts/agent-gate.json")
        )
    assert raised.value.code == "ORACLE_PROVENANCE_INVALID"


def test_drift_blocks_threshold_lowering_and_removed_negative_case_with_source_justification(
    tmp_path: Path,
) -> None:
    prior = _contract(tmp_path, out=".factory/oracles/contracts/prior.json")
    handoff = tmp_path / ".factory/oracles/handoffs/ios-intake.json"
    source = _input(tmp_path, handoff, threshold=90, include_negative=False)
    candidate = (
        tmp_path
        / seal_oracle_contract(
            tmp_path, source, Path(".factory/oracles/contracts/candidate.json")
        )["path"]
    )
    drift = compare_oracle_contracts(
        tmp_path, prior, candidate, Path(".factory/oracles/drifts/latest.json")
    )

    assert drift["marker"] == "E_ORACLE_WEAKENING"
    assert drift["verdict"] == "BLOCKED"
    assert {item["code"] for item in drift["findings"]} >= {
        "threshold_lowered",
        "negative_case_removed",
    }
    assert all(
        item["justification"]["approved_by"] == "Release Owner"
        for item in drift["findings"]
    )


def test_drift_requires_review_for_same_id_semantic_rewrites_for_every_blocking_rule_class(
    tmp_path: Path,
) -> None:
    prior = _contract(tmp_path, out=".factory/oracles/contracts/prior.json")
    source = _input(tmp_path, tmp_path / ".factory/oracles/handoffs/ios-intake.json")
    candidate_input = json.loads(source.read_text(encoding="utf-8"))
    candidate_input["requirements"][0]["statement"] = (
        "Restore may fail for an entitled account."
    )
    candidate_input["forbidden_behaviors"][0]["statement"] = (
        "A restore may create another charge."
    )
    candidate_input["invariants"][0]["statement"] = (
        "Evidence may bind to a different candidate."
    )
    candidate_input["gates"][0]["statement"] = "Restore evidence is optional."
    _write(source, candidate_input)
    candidate = (
        tmp_path
        / seal_oracle_contract(
            tmp_path, source, Path(".factory/oracles/contracts/candidate.json")
        )["path"]
    )

    drift = compare_oracle_contracts(tmp_path, prior, candidate)

    rewritten = [
        item for item in drift["findings"] if item["code"] == "blocking_rule_rewritten"
    ]
    assert drift["marker"] == "ORACLE_DRIFT_REVIEW_REQUIRED"
    assert drift["verdict"] == "REVIEW_REQUIRED"
    assert {item["group"] for item in rewritten} >= {
        "requirements",
        "forbidden_behaviors",
        "invariants",
        "gates",
    }
    assert all("statement" in item["changed_fields"] for item in rewritten)


def test_added_blocking_rule_requires_review_and_never_clears(tmp_path: Path) -> None:
    prior = _contract(tmp_path, out=".factory/oracles/contracts/prior.json")
    source = _input(tmp_path, tmp_path / ".factory/oracles/handoffs/ios-intake.json")
    candidate_input = json.loads(source.read_text(encoding="utf-8"))
    candidate_input["requirements"].append(
        {
            "id": "receipt-retention",
            "statement": "The final receipt must remain available for audit.",
            "origin": "human_confirmed",
            "effect": "blocking",
            "source_id": "original-intent",
            "critical": True,
        }
    )
    _write(source, candidate_input)
    candidate = (
        tmp_path
        / seal_oracle_contract(
            tmp_path, source, Path(".factory/oracles/contracts/candidate.json")
        )["path"]
    )

    drift = compare_oracle_contracts(tmp_path, prior, candidate)

    assert drift["marker"] == "ORACLE_DRIFT_REVIEW_REQUIRED"
    assert drift["verdict"] == "REVIEW_REQUIRED"
    assert drift["reason"] == "semantic_change_requires_review"
    assert drift["weakening_findings"] == []
    added = [
        item
        for item in drift["review_findings"]
        if item["code"] == "blocking_rule_added"
    ]
    assert len(added) == 1
    assert added[0]["before"] is None
    assert added[0]["group"] == "requirements"
    assert added[0]["rule_id"] == "receipt-retention"
    assert (
        added[0]["after"]["statement"]
        == "The final receipt must remain available for audit."
    )


def test_advisory_removal_or_rewrite_requires_review_and_never_clears(
    tmp_path: Path,
) -> None:
    handoff = _handoff(tmp_path)
    source = _input(tmp_path, handoff)
    prior_input = json.loads(source.read_text(encoding="utf-8"))
    prior_input["requirements"].append(
        {
            "id": "advisory-note",
            "statement": "A non-blocking operator note remains visible.",
            "origin": "human_confirmed",
            "effect": "advisory",
            "source_id": "original-intent",
            "critical": False,
        }
    )
    _write(source, prior_input)
    prior = (
        tmp_path
        / seal_oracle_contract(
            tmp_path, source, Path(".factory/oracles/contracts/prior.json")
        )["path"]
    )
    candidate_input = json.loads(source.read_text(encoding="utf-8"))
    candidate_input["requirements"] = [
        item
        for item in candidate_input["requirements"]
        if item["id"] != "advisory-note"
    ]
    _write(source, candidate_input)
    removed = (
        tmp_path
        / seal_oracle_contract(
            tmp_path, source, Path(".factory/oracles/contracts/removed.json")
        )["path"]
    )
    removal = compare_oracle_contracts(tmp_path, prior, removed)
    assert removal["verdict"] == "REVIEW_REQUIRED"
    assert any(
        item["code"] == "advisory_rule_removed" for item in removal["review_findings"]
    )

    candidate_input = prior_input
    candidate_input["requirements"][-1]["statement"] = (
        "The operator note changes and must be reviewed."
    )
    _write(source, candidate_input)
    rewritten = (
        tmp_path
        / seal_oracle_contract(
            tmp_path, source, Path(".factory/oracles/contracts/rewritten.json")
        )["path"]
    )
    rewrite = compare_oracle_contracts(tmp_path, prior, rewritten)
    assert rewrite["verdict"] == "REVIEW_REQUIRED"
    assert any(
        item["code"] == "blocking_rule_rewritten" for item in rewrite["review_findings"]
    )


def test_shadow_oracle_challenge_is_implementation_targeted_and_fails_on_survivor(
    tmp_path: Path,
) -> None:
    contract = _contract(tmp_path)
    plan = compile_oracle_challenge(
        tmp_path, contract, Path(".factory/oracles/challenges/restore.json")
    )
    result = _write(
        tmp_path / "challenge-result.json",
        {
            "schema": "factory.oracle-challenge-result.v1",
            "challenge_sha256": plan["challenge_sha256"],
            "worker_subject": "worker-alpha",
            "verifier_subject": "verifier-beta",
            "target": "implementation",
            "cases": [
                {"id": item["id"], "outcome": "survived" if index == 0 else "killed"}
                for index, item in enumerate(plan["cases"])
            ],
        },
    )

    checked = verify_oracle_challenge_result(tmp_path, tmp_path / plan["path"], result)

    assert checked["ok"] is False
    assert checked["marker"] == "ORACLE_CHALLENGE_FAILED"
    assert checked["surviving_cases"]
    gate = next(item for item in plan["cases"] if item["id"] == "gates:restore-rate")
    assert [item["relation"] for item in gate["boundary_cases"]] == [
        "below",
        "at",
        "above",
    ]


def test_shadow_oracle_challenge_rejects_a_stale_plan_even_when_every_case_is_killed(
    tmp_path: Path,
) -> None:
    contract = _contract(tmp_path)
    plan = compile_oracle_challenge(
        tmp_path, contract, Path(".factory/oracles/challenges/restore.json")
    )
    result = _write(
        tmp_path / "challenge-result.json",
        {
            "schema": "factory.oracle-challenge-result.v1",
            "challenge_sha256": plan["challenge_sha256"],
            "worker_subject": "worker-alpha",
            "verifier_subject": "verifier-beta",
            "target": "implementation",
            "cases": [
                {"id": item["id"], "outcome": "killed"} for item in plan["cases"]
            ],
        },
    )
    sealed = json.loads(contract.read_text(encoding="utf-8"))
    captured = tmp_path / sealed["handoff"]["original_intent"]["captured_path"]
    captured.write_text(
        "A changed bound source invalidates the previously sealed contract.\n",
        encoding="utf-8",
    )

    checked = verify_oracle_challenge_result(tmp_path, tmp_path / plan["path"], result)

    assert checked["ok"] is False
    assert checked["marker"] == "ORACLE_CHALLENGE_FAILED"
    assert checked["reason"] == "challenge_plan_invalid_or_stale"


@pytest.mark.parametrize(
    "mutation", ["missing", "extra", "reordered", "duplicate", "altered"]
)
def test_rehashed_challenge_plan_must_exactly_match_current_contract(
    tmp_path: Path, mutation: str
) -> None:
    contract = _contract(tmp_path)
    plan = compile_oracle_challenge(tmp_path, contract)
    cases = plan["cases"]
    if mutation == "missing":
        plan["cases"] = cases[:-1]
    elif mutation == "extra":
        plan["cases"] = [*cases, {**cases[0], "id": "tests:invented"}]
    elif mutation == "reordered":
        plan["cases"] = list(reversed(cases))
    elif mutation == "duplicate":
        plan["cases"] = [*cases, dict(cases[0])]
    else:
        plan["cases"][0]["mutation"] = "agent_selected_weaker_mutation"
    plan.pop("challenge_sha256")
    rehashed = _hash_receipt(plan, "challenge_sha256")

    with pytest.raises(OracleFirewallError) as raised:
        validate_oracle_challenge_plan(tmp_path, rehashed)

    assert raised.value.code == "ORACLE_CHALLENGE_INVALID"


@pytest.mark.parametrize("mutation", ["malformed", "duplicate", "extra"])
def test_challenge_result_rejects_non_exact_case_rows(
    tmp_path: Path, mutation: str
) -> None:
    contract = _contract(tmp_path)
    plan = compile_oracle_challenge(
        tmp_path, contract, Path(".factory/oracles/challenges/exact.json")
    )
    cases = [{"id": item["id"], "outcome": "killed"} for item in plan["cases"]]
    if mutation == "malformed":
        cases.append({"id": "malformed"})
    elif mutation == "duplicate":
        cases.append(dict(cases[0]))
    else:
        cases.append({"id": "tests:invented", "outcome": "killed"})
    result = _write(
        tmp_path / "challenge-result.json",
        {
            "schema": CHALLENGE_RESULT_SCHEMA,
            "challenge_sha256": plan["challenge_sha256"],
            "worker_subject": "worker-alpha",
            "verifier_subject": "verifier-beta",
            "target": "implementation",
            "cases": cases,
        },
    )

    checked = verify_oracle_challenge_result(tmp_path, tmp_path / plan["path"], result)

    assert checked["ok"] is False
    assert checked["marker"] == "ORACLE_CHALLENGE_FAILED"
    assert checked["reason"].startswith("cases_")


def test_oracle_incident_demotes_declared_agent_and_projects_read_only_status(
    tmp_path: Path,
) -> None:
    prior = _contract(tmp_path, out=".factory/oracles/contracts/prior.json")
    handoff = tmp_path / ".factory/oracles/handoffs/ios-intake.json"
    candidate = (
        tmp_path
        / seal_oracle_contract(
            tmp_path,
            _input(tmp_path, handoff, threshold=90),
            Path(".factory/oracles/contracts/candidate.json"),
        )["path"]
    )
    drift = compare_oracle_contracts(
        tmp_path, prior, candidate, Path(".factory/oracles/drifts/blocked.json")
    )
    incident = record_oracle_incident(tmp_path, AGENT, prior, tmp_path / drift["path"])
    license_value = derive_license(tmp_path, AGENT)
    projection = oracle_firewall_projection(tmp_path)

    assert incident["marker"] == "ORACLE_AUTONOMY_DEMOTED"
    assert license_value["tier"] == "human_controlled"
    assert license_value["reason"] == "ORACLE_WEAKENING_DEMOTION"
    assert projection["blocked_drift_count"] == 1
    assert all(value is False for value in projection["authority"].values())


def test_oracle_incident_rejects_stale_or_unrelated_drift_without_demotion(
    tmp_path: Path,
) -> None:
    prior = _contract(tmp_path, out=".factory/oracles/contracts/prior.json")
    source = _input(
        tmp_path, tmp_path / ".factory/oracles/handoffs/ios-intake.json", threshold=90
    )
    candidate = (
        tmp_path
        / seal_oracle_contract(
            tmp_path, source, Path(".factory/oracles/contracts/candidate.json")
        )["path"]
    )
    drift = compare_oracle_contracts(
        tmp_path, prior, candidate, Path(".factory/oracles/drifts/blocked.json")
    )
    before = derive_license(tmp_path, AGENT)
    incidents = tmp_path / ".factory/oracles/incidents"
    before_incidents = sorted(incidents.glob("*.json")) if incidents.exists() else []

    with pytest.raises(OracleFirewallError) as unrelated:
        record_oracle_incident(tmp_path, AGENT, candidate, tmp_path / drift["path"])
    assert unrelated.value.code == "ORACLE_INCIDENT_INVALID"
    assert derive_license(tmp_path, AGENT)["tier"] == before["tier"]
    assert (
        sorted(incidents.glob("*.json")) if incidents.exists() else []
    ) == before_incidents

    stale = _write(
        tmp_path / ".factory/oracles/drifts/stale.json",
        {
            "schema": "factory.oracle-drift.v1",
            "marker": "E_ORACLE_WEAKENING",
            "verdict": "BLOCKED",
            "reason": "contract_invalid_or_stale",
            "contracts": {
                "prior": {"path": "x", "contract_sha256": "0" * 64},
                "candidate": {"path": "y", "contract_sha256": "1" * 64},
            },
            "findings": [],
            "verification": {"prior": "source_changed"},
            "authority": {
                "execution": False,
                "approval": False,
                "repair": False,
                "merge": False,
                "publication": False,
                "deployment": False,
                "signing": False,
                "messaging": False,
                "credential": False,
                "connector": False,
            },
            "claim_boundary": "Synthetic stale local comparison for refusal coverage.",
        },
    )
    stale_payload = json.loads(stale.read_text(encoding="utf-8"))
    stale_payload["drift_sha256"] = hashlib.sha256(
        json.dumps(stale_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    _write(stale, stale_payload)
    with pytest.raises(OracleFirewallError) as stale_rejection:
        record_oracle_incident(tmp_path, AGENT, prior, stale)
    assert stale_rejection.value.code == "ORACLE_INCIDENT_INVALID"
    assert derive_license(tmp_path, AGENT)["tier"] == before["tier"]
    assert (
        sorted(incidents.glob("*.json")) if incidents.exists() else []
    ) == before_incidents


def test_oracle_incident_rejects_self_hashed_drift_not_reconstructed_from_contracts(
    tmp_path: Path,
) -> None:
    prior = _contract(tmp_path, out=".factory/oracles/contracts/prior.json")
    source = _input(
        tmp_path, tmp_path / ".factory/oracles/handoffs/ios-intake.json", threshold=90
    )
    candidate = (
        tmp_path
        / seal_oracle_contract(
            tmp_path, source, Path(".factory/oracles/contracts/candidate.json")
        )["path"]
    )
    drift = compare_oracle_contracts(
        tmp_path, prior, candidate, Path(".factory/oracles/drifts/blocked.json")
    )
    drift_path = tmp_path / drift["path"]
    fabricated = json.loads(drift_path.read_text(encoding="utf-8"))
    fabricated["weakening_findings"][0]["code"] = "fabricated_weakening"
    fabricated["findings"][0]["code"] = "fabricated_weakening"
    fabricated.pop("drift_sha256")
    _write(drift_path, _hash_receipt(fabricated, "drift_sha256"))

    with pytest.raises(OracleFirewallError) as raised:
        record_oracle_incident(tmp_path, AGENT, prior, drift_path)

    assert raised.value.code == "ORACLE_INCIDENT_INVALID"
    assert not (tmp_path / ".factory/oracles/incidents").exists()


def test_full_init_creates_deliberately_incomplete_appforge_authority_workspace(
    tmp_path: Path,
) -> None:
    source = tmp_path / "original.md"
    source.write_text(
        "The user wants accessible subscription restore and a clear review path.",
        encoding="utf-8",
    )

    result = initialize_oracle_firewall(
        tmp_path,
        Path(".factory/oracles/init/ios"),
        source,
        AGENT,
        "ios-release",
        ["."],
        appforge=True,
    )
    workspace = tmp_path / ".factory/oracles/init/ios"

    assert result["marker"] == "ORACLE_FIREWALL_INIT_READY"
    assert (
        json.loads(
            (workspace / "oracle-contract-input.json").read_text(encoding="utf-8")
        )["requirements"]
        == []
    )
    assert (workspace / "appforge-policy-authority-template.json").is_file()
    assert "does not approve" in (workspace / "NEXT_STEPS.md").read_text(
        encoding="utf-8"
    )


def test_auto_assertion_proves_exact_edit_and_undo(tmp_path, monkeypatch, capsys):
    import subprocess
    import sys
    from factoryline.cli_bootstrap import main
    from factoryline import compat_sha

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
    root = tmp_path / "repo"
    root.mkdir()
    node = "tests/test_restore.py::test_restore"
    module = root / "restore.py"
    module.write_bytes(b"def restore(a, b):\n    return a + b\n")
    test = root / "tests/test_restore.py"
    test.parent.mkdir()
    original = b"from restore import restore\n\ndef test_restore():\n    result = restore(1, 2)\n    assert result is not False\n"
    test.write_bytes(original)
    (root / ".gitignore").write_text(".factory/\n__pycache__/\n.pytest_cache/\n")
    expected = _write(
        root / "expected.json",
        {node: {"function": "restore.py:restore", "expected": 3}},
    )
    inputs = _input(root, _handoff(root))
    raw = json.loads(inputs.read_bytes())
    raw["sources"] = [
        {"id": "expected-results", "path": expected.name, "origin": "human_confirmed"}
    ]
    oracle = (
        root
        / seal_oracle_contract(
            root, _write(inputs, raw), Path(".factory/oracles/contracts/restore.json")
        )["path"]
    )
    pin = json.loads(oracle.read_bytes())["contract_sha256"]

    def git(*args):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "core.autocrlf=false",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                *args,
            ],
            cwd=root,
        )

    git("init", "-q")
    git("add", ".")
    git("commit", "-qm", "example")
    args = [
        "first-proof",
        "--root",
        str(root),
        "--test",
        node,
        "--auto-accept",
        "--repair-oracle",
        str(oracle),
        "--intent-sha256",
        pin,
        "--python",
        sys.executable,
        "--json",
    ]
    assert main(args) == 2
    assert json.loads(capsys.readouterr().out)["state"] == "BLOCKED"
    assert test.read_bytes() == original
    args.append("--trust-tests")
    code = main(args)
    out = capsys.readouterr()
    assert code == 0, (out.out, out.err)
    receipt = json.loads(out.out)
    assert receipt.pop("receipt_sha256") == compat_sha(receipt)
    assert receipt["state"] == "APPLIED_VERIFIED" and not receipt["merge"]
    assert receipt["regression"]["contract_sha256"] == pin
    assert receipt["regression"]["state"] == "VERIFIED"
    assert b"assert result == 3" in test.read_bytes()
    assert not git("diff", "--cached", "--name-only")
    assert git("diff", "--name-only").strip() == b"tests/test_restore.py"
    assert main(["undo", "--root", str(root)]) == 0
    assert test.read_bytes() == original


def test_auto_assertion_rollback_does_not_overwrite_a_concurrent_edit(
    tmp_path, monkeypatch
):
    from factoryline.cli_coordination import _accept_test_edit

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
    path = tmp_path / "test_a.py"
    old = b"    result = f()\n"
    changed = old + b"    assert result == 3\n"
    path.write_bytes(old)

    def fail():
        raise ValueError("proof changed")

    with pytest.raises(ValueError, match="proof changed"):
        _accept_test_edit(tmp_path, (path.name, old, changed), fail)
    assert path.read_bytes() == old

    def concurrent():
        path.write_bytes(b"another writer\n")
        fail()

    with pytest.raises(ValueError):
        _accept_test_edit(tmp_path, (path.name, old, changed), concurrent)
    assert path.read_bytes() == b"another writer\n"


@pytest.mark.parametrize(
    "node", ["app.py::test_main", "test_ok.py::test_one::other", "test_ok.py"]
)
def test_run_assertion_repair_refuses_ambiguous_targets_before_execution(
    tmp_path, capsys, node
):
    from argparse import Namespace
    from factoryline.cli_coordination import run_assertion_repair

    args = Namespace(
        auto_accept=True,
        trust_tests=True,
        test=node,
        root=tmp_path,
        repair_oracle="intent.json",
        intent_sha256="a" * 64,
        json=True,
    )
    assert run_assertion_repair(args, pytest.fail, pytest.fail) == 2
    assert "single Python test" in json.loads(capsys.readouterr().out)["reason"]


@pytest.mark.parametrize(
    "head,index,paths",
    [
        (b"other", b"", b"test_a.py\0"),
        (b"original", b"test_a.py", b"test_a.py\0"),
        (b"original", b"", b"test_a.py\0app.py\0"),
    ],
)
def test_auto_assertion_rejects_unrelated_changes(tmp_path, head, index, paths):
    from factoryline.cli_coordination import _check_edited_snapshot

    responses = iter((head, index, paths))
    with pytest.raises(ValueError, match="drifted"):
        _check_edited_snapshot(
            tmp_path, 1, "original", "test_a.py", lambda *_: next(responses)
        )


# Consolidated tests from tests/test_oracle_firewall.py

SENDER = {
    "schema": "factory.agent-identity.v1",
    "subject": "planner",
    "provider": "local",
    "model": "model-a",
}
RECEIVER = {
    "schema": "factory.agent-identity.v1",
    "subject": "worker",
    "provider": "local",
    "model": "model-b",
}


def _write_semantic_authority(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    return path


def _contract_semantic_authority(root: Path) -> Path:
    intent = root / "brief.md"
    intent.write_text("A restore must not create a second purchase.", encoding="utf-8")
    handoff = capture_intent_handoff(
        root, intent, SENDER, "intake", Path(".factory/oracles/handoffs/intake.json")
    )
    source = _write_semantic_authority(
        root / "contract-input.json",
        {
            "schema": "factory.oracle-contract-input.v1",
            "id": "restore",
            "version": 1,
            "approved_by": "Owner",
            "approval_rationale": "Lock the restore safety rule.",
            "scope_paths": ["."],
            "handoff": handoff["path"],
            "sources": [],
            "requirements": [
                {
                    "id": "restore",
                    "statement": "Restore succeeds only for an entitlement.",
                    "origin": "human_confirmed",
                    "effect": "blocking",
                    "source_id": "original-intent",
                    "critical": True,
                }
            ],
            "forbidden_behaviors": [
                {
                    "id": "charge",
                    "statement": "Restore never creates a purchase.",
                    "origin": "human_confirmed",
                    "effect": "blocking",
                    "source_id": "original-intent",
                    "critical": True,
                }
            ],
            "gates": [
                {
                    "id": "rate",
                    "statement": "Evidence is present.",
                    "origin": "human_confirmed",
                    "effect": "blocking",
                    "source_id": "original-intent",
                    "critical": True,
                    "comparison": "present",
                    "value": True,
                }
            ],
            "exceptions": [
                {
                    "id": "offline",
                    "statement": "Offline is advisory.",
                    "origin": "human_confirmed",
                    "effect": "advisory",
                    "source_id": "original-intent",
                    "critical": False,
                }
            ],
            "negative_cases": [
                {
                    "id": "expired",
                    "statement": "Expired access is refused.",
                    "origin": "human_confirmed",
                    "effect": "blocking",
                    "source_id": "original-intent",
                    "critical": True,
                }
            ],
            "invariants": [
                {
                    "id": "candidate",
                    "statement": "Evidence binds the candidate.",
                    "origin": "trusted_source",
                    "effect": "blocking",
                    "source_id": "original-intent",
                    "critical": True,
                }
            ],
            "tests": [
                {
                    "id": "restore-test",
                    "statement": "The test fails on expired access.",
                    "origin": "human_confirmed",
                    "effect": "blocking",
                    "source_id": "original-intent",
                    "critical": True,
                    "path": "tests/test_restore.py",
                }
            ],
        },
    )
    return (
        root
        / seal_oracle_contract(
            root, source, Path(".factory/oracles/contracts/restore.json")
        )["path"]
    )


def _handoff_semantic_authority(
    root: Path, contract: Path, *, blocking_unknown: bool = False
) -> Path:
    payload = _write_semantic_authority(
        root / "semantic-input.json",
        {
            "schema": "factory.semantic-handoff-input.v1",
            "id": "restore-proof",
            "oracle_contract": contract.relative_to(root).as_posix(),
            "sender": SENDER,
            "receiver": RECEIVER,
            "performative": "REQUEST",
            "goal": "Verify that restore preserves the entitlement boundary.",
            "context_urn": "urn:factory:subscription-restore:v1",
            "context_source_id": "original-intent",
            "scope_paths": ["src", "tests"],
            "allowed_actions": ["inspect", "test"],
            "sensitivities": [
                {
                    "id": "expired",
                    "when": "entitlement is expired",
                    "impact": "the negative case must reject the action",
                }
            ],
            "epistemic": {
                "known": [
                    {
                        "id": "intent",
                        "statement": "The sealed intent prohibits a second purchase.",
                        "source_id": "original-intent",
                    }
                ],
                "unknown": [
                    {
                        "id": "provider-state",
                        "statement": "The current provider entitlement state is not in the local receipt.",
                        "impact": "Do not claim a live restore succeeded.",
                        "blocking": blocking_unknown,
                    }
                ],
                "uncertain": [
                    {
                        "id": "sandbox-parity",
                        "statement": "Sandbox behavior may differ from a provider environment.",
                        "impact": "Independent runtime evidence remains required.",
                    }
                ],
                "capability_limits": [
                    "This local worker cannot inspect a provider account or approve a release."
                ],
            },
        },
    )
    return (
        root
        / seal_semantic_handoff(
            root, payload, Path(".factory/semantic-authority/handoffs/restore.json")
        )["path"]
    )


def _lease(
    root: Path,
    handoff: Path,
    *,
    expires_at: str | None = None,
    actions: list[str] | None = None,
) -> Path:
    payload = _write_semantic_authority(
        root / "lease-input.json",
        {
            "schema": "factory.authority-lease-input.v1",
            "id": "restore-worker",
            "handoff": handoff.relative_to(root).as_posix(),
            "delegatee": RECEIVER,
            "scope_paths": ["src", "tests"],
            "allowed_actions": actions or ["inspect", "test"],
            "expires_at": expires_at
            or (_now() + timedelta(minutes=20)).isoformat().replace("+00:00", "Z"),
            "approval_origin": "human_confirmed",
            "approved_by": "Owner",
            "rationale": "Bound a local verifier to the original restore task.",
        },
    )
    return (
        root
        / seal_authority_lease(
            root, payload, Path(".factory/semantic-authority/leases/restore.json")
        )["path"]
    )


def _request(**overrides: object) -> dict[str, object]:
    request: dict[str, object] = {
        "action_id": "check-restore",
        "actor": RECEIVER,
        "action": "test",
        "scope_paths": ["tests"],
        "context_urn": "urn:factory:subscription-restore:v1",
    }
    request.update(overrides)
    return request


def _recompute_digest(value: dict[str, object], field: str) -> None:
    unsigned = {key: item for key, item in value.items() if key != field}
    value[field] = hashlib.sha256(
        json.dumps(
            unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()


def test_handoff_and_lease_only_admit_exact_bound_context_scope_and_actor(
    tmp_path: Path,
) -> None:
    handoff = _handoff_semantic_authority(
        tmp_path, _contract_semantic_authority(tmp_path)
    )
    lease = _lease(tmp_path, handoff)
    assert verify_semantic_handoff(tmp_path, handoff)["ok"] is True
    assert verify_authority_lease(tmp_path, lease)["ok"] is True
    allowed = authorize_semantic_action(tmp_path, lease, _request())
    assert allowed["allowed"] is True
    assert allowed["authority"]["execution"] is False
    lease_value = json.loads(lease.read_text(encoding="utf-8"))
    binding = {
        "lease_path": lease.relative_to(tmp_path).as_posix(),
        "lease_sha256": lease_value["lease_sha256"],
        "action_id": "bound-restore-check",
        "action": "test",
        "context_urn": "urn:factory:subscription-restore:v1",
    }
    assert (
        verify_semantic_binding(tmp_path, binding, RECEIVER, ["tests"])["action"]
        == "test"
    )
    assert (
        authorize_semantic_action(tmp_path, lease, _request(scope_paths=["outside"]))[
            "reason"
        ]
        == "scope_escape"
    )
    assert (
        authorize_semantic_action(
            tmp_path, lease, _request(context_urn="urn:factory:other:v1")
        )["reason"]
        == "context_mismatch"
    )
    other = {**RECEIVER, "subject": "untrusted"}
    assert (
        authorize_semantic_action(tmp_path, lease, _request(actor=other))["reason"]
        == "lease_subject_mismatch"
    )


def test_lease_rejects_expiration_ungranted_and_external_actions(
    tmp_path: Path,
) -> None:
    handoff = _handoff_semantic_authority(
        tmp_path, _contract_semantic_authority(tmp_path)
    )
    with pytest.raises(SemanticAuthorityError, match="next 24 hours") as expired:
        _lease(
            tmp_path,
            handoff,
            expires_at=(_now() - timedelta(minutes=1))
            .isoformat()
            .replace("+00:00", "Z"),
        )
    assert expired.value.code == "E_SEMANTIC_AUTHORIZATION"
    with pytest.raises(SemanticAuthorityError) as forbidden:
        _lease(tmp_path, handoff, actions=["deploy"])
    assert forbidden.value.code == "SEMANTIC_ACTION_FORBIDDEN"
    lease = _lease(tmp_path, handoff)
    assert (
        authorize_semantic_action(tmp_path, lease, _request(action="repair"))["reason"]
        == "action_not_granted"
    )


def test_blocking_unknown_prevents_lease_or_action_until_a_new_handoff_is_sealed(
    tmp_path: Path,
) -> None:
    handoff = _handoff_semantic_authority(
        tmp_path, _contract_semantic_authority(tmp_path), blocking_unknown=True
    )
    with pytest.raises(SemanticAuthorityError) as rejected:
        _lease(tmp_path, handoff)
    assert rejected.value.code == "E_SEMANTIC_AUTHORIZATION"
    assert not (tmp_path / ".factory/semantic-authority/leases/restore.json").exists()


def test_existing_hash_valid_lease_fails_closed_when_its_handoff_contains_a_blocking_unknown(
    tmp_path: Path,
) -> None:
    handoff = _handoff_semantic_authority(
        tmp_path, _contract_semantic_authority(tmp_path)
    )
    lease = _lease(tmp_path, handoff)
    handoff_value = json.loads(handoff.read_text(encoding="utf-8"))
    handoff_value["epistemic"]["unknown"][0]["blocking"] = True
    _recompute_digest(handoff_value, "handoff_sha256")
    handoff.write_text(json.dumps(handoff_value), encoding="utf-8")
    lease_value = json.loads(lease.read_text(encoding="utf-8"))
    lease_value["handoff"]["handoff_sha256"] = handoff_value["handoff_sha256"]
    _recompute_digest(lease_value, "lease_sha256")
    lease.write_text(json.dumps(lease_value), encoding="utf-8")

    checked = verify_authority_lease(tmp_path, lease)
    assert checked == {"ok": False, "code": "E_SEMANTIC_AUTHORIZATION"}
    assert (
        authorize_semantic_action(tmp_path, lease, _request())["reason"]
        == "E_SEMANTIC_AUTHORIZATION"
    )


def test_recorded_action_is_immutable_and_replay_is_blocked(tmp_path: Path) -> None:
    lease = _lease(
        tmp_path,
        _handoff_semantic_authority(tmp_path, _contract_semantic_authority(tmp_path)),
    )
    lease_value = json.loads(lease.read_text(encoding="utf-8"))
    output = (
        Path(".factory/semantic-authority/decisions")
        / f"{lease_value['lease_sha256']}-check-restore.json"
    )
    recorded = record_semantic_action_decision(tmp_path, lease, _request(), output)
    assert recorded["marker"] == "SEMANTIC_ACTION_DECISION_RECORDED"
    with pytest.raises(SemanticAuthorityError) as replay:
        record_semantic_action_decision(tmp_path, lease, _request(), output)
    assert replay.value.code == "E_SEMANTIC_REPLAY"
    projection = semantic_authority_projection(tmp_path)
    assert projection["current_handoff_count"] == 1
    assert projection["active_lease_count"] == 1
    assert projection["decision_count"] == 1
    assert all(value is False for value in projection["authority"].values())
    snapshot = graph_ops_snapshot(tmp_path)
    assert snapshot["semantic_authority"]["active_lease_count"] == 1
    assert snapshot["facts"]["semantic_unknown_count"] == 1
    assert "GRAPH_OPS_SEMANTIC_AUTHORITY_READ_ONLY" in snapshot["markers"]
    assert {"semantic_handoff", "authority_lease", "semantic_decision"} <= {
        node["kind"] for node in snapshot["nodes"]
    }


def test_agent_proposed_source_cannot_become_semantic_authority(tmp_path: Path) -> None:
    contract = _contract_semantic_authority(tmp_path)
    input_path = _write_semantic_authority(
        tmp_path / "bad-semantic-input.json",
        {
            "schema": "factory.semantic-handoff-input.v1",
            "id": "bad",
            "oracle_contract": contract.relative_to(tmp_path).as_posix(),
            "sender": SENDER,
            "receiver": RECEIVER,
            "performative": "REQUEST",
            "goal": "Inspect the restore flow.",
            "context_urn": "urn:factory:subscription-restore:v1",
            "context_source_id": "missing-agent-source",
            "scope_paths": ["src"],
            "allowed_actions": ["inspect"],
            "epistemic": {
                "known": [
                    {
                        "id": "intent",
                        "statement": "A source was supplied.",
                        "source_id": "original-intent",
                    }
                ],
                "unknown": [
                    {
                        "id": "state",
                        "statement": "Provider state is unknown.",
                        "impact": "No live conclusion.",
                        "blocking": True,
                    }
                ],
                "uncertain": [
                    {
                        "id": "runtime",
                        "statement": "Runtime parity is unknown.",
                        "impact": "Need evidence.",
                    }
                ],
                "capability_limits": ["No provider access."],
            },
        },
    )
    with pytest.raises(SemanticAuthorityError) as rejected:
        seal_semantic_handoff(
            tmp_path, input_path, Path(".factory/semantic-authority/handoffs/bad.json")
        )
    assert rejected.value.code == "E_SEMANTIC_AUTHORIZATION"


def test_binding_with_extra_unapproved_field_is_rejected(tmp_path: Path) -> None:
    handoff = _handoff_semantic_authority(
        tmp_path, _contract_semantic_authority(tmp_path)
    )
    lease = _lease(tmp_path, handoff)
    binding = {
        "lease_path": lease.relative_to(tmp_path).as_posix(),
        "lease_sha256": json.loads(lease.read_text(encoding="utf-8"))["lease_sha256"],
        "action_id": "check-restore",
        "action": "test",
        "context_urn": "urn:factory:subscription-restore:v1",
        "forwarded_note": "an unapproved extra field",
    }
    with pytest.raises(SemanticAuthorityError):
        verify_semantic_binding(tmp_path, binding, RECEIVER, ["tests"])


def test_empty_evidence_lists_cannot_seal_a_handoff(tmp_path: Path) -> None:
    contract = _contract_semantic_authority(tmp_path)
    _handoff_semantic_authority(
        tmp_path, contract
    )  # writes the valid semantic-input.json payload
    payload_path = tmp_path / "semantic-input.json"
    pristine = json.loads(payload_path.read_text(encoding="utf-8"))
    for field in ("known", "unknown", "uncertain"):
        payload = json.loads(json.dumps(pristine))
        payload["id"] = f"empty-{field}"
        payload["epistemic"][field] = []
        payload_path.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(SemanticAuthorityError) as exc:
            seal_semantic_handoff(
                tmp_path,
                payload_path,
                Path(f".factory/semantic-authority/handoffs/empty-{field}.json"),
            )
        assert exc.value.code == "SEMANTIC_EPISTEMIC_INVALID"


def test_mixed_case_forbidden_action_never_enters_a_handoff(tmp_path: Path) -> None:
    contract = _contract_semantic_authority(tmp_path)
    _handoff_semantic_authority(tmp_path, contract)
    payload_path = tmp_path / "semantic-input.json"
    payload = json.loads(payload_path.read_text(encoding="utf-8"))
    for action in ("Merge", "PUBLISH", "Deploy"):
        payload["id"] = f"sneaky-{action.lower()}"
        payload["allowed_actions"] = [action]
        payload_path.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(SemanticAuthorityError) as exc:
            seal_semantic_handoff(
                tmp_path,
                payload_path,
                Path(
                    f".factory/semantic-authority/handoffs/sneaky-{action.lower()}.json"
                ),
            )
        assert exc.value.code == "SEMANTIC_ACTION_FORBIDDEN"


def test_sibling_prefix_is_not_inside_scope(tmp_path: Path) -> None:
    handoff = _handoff_semantic_authority(
        tmp_path, _contract_semantic_authority(tmp_path)
    )  # scope: src, tests
    lease = _lease(tmp_path, handoff)
    escaped = _request(scope_paths=["tests-evil"])
    decision = authorize_semantic_action(tmp_path, lease, escaped)
    assert decision["allowed"] is False
    assert decision["reason"] == "scope_escape"
    lease_payload_path = tmp_path / "lease-input.json"
    lease_payload = json.loads(lease_payload_path.read_text(encoding="utf-8"))
    lease_payload["id"] = "widened"
    lease_payload["scope_paths"] = ["src2"]
    lease_payload_path.write_text(json.dumps(lease_payload), encoding="utf-8")
    with pytest.raises(SemanticAuthorityError) as exc:
        seal_authority_lease(
            tmp_path,
            lease_payload_path,
            Path(".factory/semantic-authority/leases/widened.json"),
        )
    assert exc.value.code == "E_SEMANTIC_AUTHORIZATION"


def test_expired_lease_denies_action_and_decision_recording(
    tmp_path: Path, monkeypatch
) -> None:
    handoff = _handoff_semantic_authority(
        tmp_path, _contract_semantic_authority(tmp_path)
    )
    lease = _lease(tmp_path, handoff)  # expires 20 minutes from real now
    later = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(minutes=21)
    monkeypatch.setattr("factoryline.semantic_authority._now", lambda: later)
    decision = authorize_semantic_action(tmp_path, lease, _request())
    assert decision["allowed"] is False
    assert decision["reason"] == "SEMANTIC_LEASE_EXPIRED"
    with pytest.raises(SemanticAuthorityError):
        record_semantic_action_decision(
            tmp_path,
            lease,
            _request(),
            Path(".factory/semantic-authority/decisions/x.json"),
        )


def test_action_id_replay_under_same_lease_is_rejected(tmp_path: Path) -> None:
    handoff = _handoff_semantic_authority(
        tmp_path, _contract_semantic_authority(tmp_path)
    )
    lease = _lease(tmp_path, handoff)
    out = Path(
        ".factory/semantic-authority/decisions/"
        + json.loads(lease.read_text(encoding="utf-8"))["lease_sha256"]
        + "-check-restore.json"
    )
    record_semantic_action_decision(tmp_path, lease, _request(), out)
    with pytest.raises(SemanticAuthorityError) as exc:
        record_semantic_action_decision(tmp_path, lease, _request(), out)
    assert exc.value.code == "E_SEMANTIC_REPLAY"


# Consolidated tests from tests/test_oracle_firewall.py


def test_equivalent_token_delta_keeps_unknown_zero_and_negative_distinct():
    from factoryline.savings import equivalent_token_counts, equivalent_token_delta

    row = {
        "equivalence": {"asserted": True, "evidence_sha256": "a" * 64},
        "baseline": {"tokens": 10},
        "factory": {"tokens": 11},
    }
    assert equivalent_token_counts(row) == (10, 11)
    assert equivalent_token_delta(row) == -1
    row["factory"]["tokens"] = 10
    assert equivalent_token_delta(row) == 0
    for unusable in (None, True, -1, "10"):
        row["factory"]["tokens"] = unusable
        assert equivalent_token_counts(row) is None
        assert equivalent_token_delta(row) is None
    row["factory"]["tokens"] = 0
    row["equivalence"]["asserted"] = False
    assert equivalent_token_delta(row) is None


def test_register_savings_cli_rejects_two_sources_for_the_same_arm():
    from argparse import ArgumentParser

    from factoryline.savings import register_savings_cli

    parser = ArgumentParser()
    register_savings_cli(parser.add_subparsers(dest="cmd"))
    command = [
        "savings",
        "record",
        "run",
        "--baseline-elapsed-ms",
        "100",
        "--factory-elapsed-ms",
        "95",
        "--baseline-usage-json",
        "baseline.json",
    ]
    assert parser.parse_args([*command, "--factory-tokens", "5"]).factory_tokens == 5
    with pytest.raises(SystemExit, match="2"):
        parser.parse_args([*command, "--baseline-tokens", "10"])


def test_exact_pair_computes_signed_time_token_and_cost_savings(tmp_path):
    evidence = tmp_path / "validation.json"
    evidence.write_text('{"equivalent": true}', encoding="utf-8")
    result = record_savings_pair(
        tmp_path,
        "checkout-2026-07-25",
        {"elapsed_ms": 600_000, "tokens": 12_000, "cost_usd": 6.0},
        {"elapsed_ms": 300_000, "tokens": 8_000, "cost_usd": 4.0},
        equivalent_outcome=True,
        evidence=evidence,
    )
    assert result["savings"]["time_saved_ms"] == 300_000
    assert result["savings"]["time_savings_rate"] == 0.5
    assert result["savings"]["tokens_saved"] == 4_000
    assert result["savings"]["cost_saved_usd"] == 2.0
    assert result["savings"]["productivity_gain_rate"] == 1.0
    assert result["equivalence"]["evidence_sha256"]
    assert "PRODUCTIVITY_GAIN_EXACT" in result["markers"]


def test_productivity_is_withheld_without_equivalence_and_unknowns_remain_null(
    tmp_path,
):
    result = record_savings_pair(
        tmp_path,
        "unknown-fields",
        {"elapsed_ms": 2000},
        {"elapsed_ms": 1000},
    )
    assert result["savings"]["tokens_saved"] is None
    assert result["savings"]["cost_saved_usd"] is None
    assert result["savings"]["productivity_gain_rate"] is None
    assert "UNKNOWN_PAIR_FIELD_PRESERVED" in result["markers"]
    assert "PRODUCTIVITY_GAIN_WITHHELD" in result["markers"]


def test_negative_savings_are_visible_and_never_clamped(tmp_path):
    evidence = tmp_path / "same.txt"
    evidence.write_text("same accepted output", encoding="utf-8")
    result = record_savings_pair(
        tmp_path,
        "regression",
        {"elapsed_ms": 100, "tokens": 10, "cost_usd": 1},
        {"elapsed_ms": 200, "tokens": 20, "cost_usd": 2},
        equivalent_outcome=True,
        evidence=evidence,
    )
    assert result["savings"]["time_saved_ms"] == -100
    assert result["savings"]["tokens_saved"] == -10
    assert result["savings"]["productivity_gain_rate"] == -0.5
    report = public_savings_report(tmp_path)
    assert report["time"]["saved_total"] == -100
    assert report["tokens"]["saved_total"] == -10
    assert "SAVINGS_NEGATIVE_VISIBLE" in report["markers"]


def test_pair_validation_overwrite_and_evidence_fail_closed(tmp_path):
    with pytest.raises(SavingsError, match="pair id"):
        record_savings_pair(tmp_path, "../bad", {"elapsed_ms": 1}, {"elapsed_ms": 1})
    record_savings_pair(tmp_path, "one", {"elapsed_ms": 1}, {"elapsed_ms": 1})
    with pytest.raises(SavingsError) as error:
        record_savings_pair(tmp_path, "one", {"elapsed_ms": 1}, {"elapsed_ms": 1})
    assert error.value.code == "PAIR_OVERWRITE_REFUSED"
    with pytest.raises(SavingsError) as error:
        record_savings_pair(
            tmp_path,
            "two",
            {"elapsed_ms": 1},
            {"elapsed_ms": 1},
            equivalent_outcome=True,
            evidence=tmp_path / "missing",
        )
    assert error.value.code == "EQUIVALENCE_EVIDENCE_REQUIRED"


def test_public_report_is_aggregate_safe_and_exported_atomically(tmp_path):
    evidence = tmp_path / "private-evidence.json"
    evidence.write_text("same", encoding="utf-8")
    record_savings_pair(
        tmp_path,
        "private-feature-name",
        {"elapsed_ms": 100, "tokens": 50},
        {"elapsed_ms": 80, "tokens": 40},
        equivalent_outcome=True,
        evidence=evidence,
    )
    report = public_savings_report(tmp_path)
    assert report["pairs"] == 1
    assert report["time"]["saved_total"] == 20
    assert report["tokens"]["weighted_savings_rate"] is None
    encoded = json.dumps(report)
    for private in (
        "private-feature-name",
        str(tmp_path),
        "private-evidence",
        "evidence_sha256",
        "pair_id",
    ):
        assert private not in encoded
    output = tmp_path / "public.json"
    assert export_public_savings_report(tmp_path, output) == output.resolve()
    assert (
        json.loads(output.read_text(encoding="utf-8"))["schema"]
        == "factory.savings-report.public.v1"
    )


def _equivalent_pairs(root, count):
    evidence = root / "evidence.json"
    evidence.write_text("same", encoding="utf-8")
    for index in range(count):
        record_savings_pair(
            root,
            f"pair-{index}",
            {"elapsed_ms": 100, "tokens": 50},
            {"elapsed_ms": 80, "tokens": 40},
            equivalent_outcome=True,
            evidence=evidence,
        )
    return public_savings_report(root)


def test_public_rates_are_withheld_below_twenty_pairs(tmp_path):
    report = _equivalent_pairs(tmp_path, 19)
    rates = (
        report["tokens"]["weighted_savings_rate"],
        report["productivity"]["gain_rate"],
    )
    assert rates == (None, None)
    assert "SAVINGS_RATE_WITHHELD_UNDER_MIN_PAIRS" in report["markers"]


def test_public_rates_publish_at_twenty_pairs(tmp_path):
    report = _equivalent_pairs(tmp_path, 20)
    rates = (
        report["tokens"]["weighted_savings_rate"],
        report["productivity"]["gain_rate"],
    )
    assert rates == (0.2, 0.25)
    assert "SAVINGS_RATE_WITHHELD_UNDER_MIN_PAIRS" not in report["markers"]


def test_withheld_marker_follows_each_metric_not_the_row_count(tmp_path):
    for index in range(20):
        record_savings_pair(
            tmp_path,
            f"pair-{index}",
            {"elapsed_ms": 100, "cost_usd": 1.0 if index < 5 else None},
            {"elapsed_ms": 80, "cost_usd": 0.5 if index < 5 else None},
        )
    report = public_savings_report(tmp_path)
    assert (report["pairs"], report["cost_usd"]["exact_pairs"]) == (20, 5)
    assert report["cost_usd"]["weighted_savings_rate"] is None
    assert "SAVINGS_RATE_WITHHELD_UNDER_MIN_PAIRS" in report["markers"]


def test_public_productivity_needs_equivalence_and_the_pair_floor():
    from factoryline.savings import _public_productivity

    assert _public_productivity([]) == {
        "exact_pairs": 0,
        "coverage_rate": None,
        "gain_rate": None,
        "reason": "At least 20 equivalent-outcome pairs are required.",
    }


def test_savings_cli_records_and_exports_exact_pair(tmp_path, capsys):
    assert (
        main(
            [
                "savings",
                "record",
                "cli-pair",
                "--root",
                str(tmp_path),
                "--baseline-elapsed-ms",
                "1000",
                "--factory-elapsed-ms",
                "750",
                "--baseline-tokens",
                "100",
                "--factory-tokens",
                "80",
                "--json",
            ]
        )
        == 0
    )
    recorded = json.loads(capsys.readouterr().out)
    assert recorded["marker"] == "SAVINGS_PAIR_RECEIPTED"
    assert recorded["savings"]["time_saved_ms"] == 250
    output = tmp_path / "sample.json"
    assert (
        main(["savings", "report", "--root", str(tmp_path), "--out", str(output)]) == 0
    )
    assert json.loads(output.read_text(encoding="utf-8"))["tokens"]["saved_total"] == 20


def test_savings_cli_refuses_unproven_equivalence(tmp_path, capsys):
    assert (
        main(
            [
                "savings",
                "record",
                "invalid",
                "--root",
                str(tmp_path),
                "--baseline-elapsed-ms",
                "100",
                "--factory-elapsed-ms",
                "50",
                "--equivalent-outcome",
                "--json",
            ]
        )
        == 2
    )
    failure = json.loads(capsys.readouterr().err)
    assert failure["code"] == "EQUIVALENCE_EVIDENCE_REQUIRED"


def test_savings_cli_compares_exact_usage_files_and_keeps_their_digests(
    tmp_path, capsys
):
    from hashlib import sha256

    from factoryline.run_metrics import RUN_SCHEMA

    baseline = tmp_path / "baseline.json"
    factory = tmp_path / "factory.json"
    usage = {"quality": "exact", "model_calls": 4, "tokens_in": 350, "tokens_out": 150}
    baseline.write_text(
        json.dumps({**usage, "private": "private baseline prompt"}), encoding="utf-8"
    )
    factory.write_text(
        json.dumps({"schema": RUN_SCHEMA, "usage": {**usage, "tokens_in": 90}}),
        encoding="utf-8",
    )
    proof = tmp_path / "comparison.txt"
    proof.write_text("Same assertions passed in both runs.", encoding="utf-8")
    args = [
        "savings",
        "record",
        "usage-compare",
        "--root",
        str(tmp_path),
        "--baseline-elapsed-ms",
        "100",
        "--factory-elapsed-ms",
        "100",
        "--baseline-usage-json",
        str(baseline),
        "--factory-usage-json",
        str(factory),
        "--equivalent-outcome",
        "--evidence",
        str(proof),
        "--json",
    ]
    assert main(args) == 0
    output = capsys.readouterr().out
    receipt = json.loads(output)
    assert receipt["savings"]["tokens_saved"] == 260
    assert (
        receipt["baseline"]["usage"]["source_sha256"]
        == sha256(baseline.read_bytes()).hexdigest()
    )
    assert receipt["factory"]["usage"]["tokens_in"] == 90
    assert "private baseline prompt" not in output
    baseline.write_text(json.dumps({**usage, "quality": "estimated"}), encoding="utf-8")
    assert main([*args, "--replace"]) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "USAGE_INVALID"

    baseline.write_text(json.dumps({**usage, "total_tokens": 499}), encoding="utf-8")
    assert main([*args, "--replace"]) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "USAGE_INVALID"
    assert main(["savings", "report", "--root", str(tmp_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["tokens"]["saved_total"] == 260


@pytest.mark.parametrize(
    ("provider", "usage"),
    [
        (
            "openai",
            {
                "input_tokens": 350,
                "output_tokens": 150,
                "total_tokens": 500,
                "input_tokens_details": {"cached_tokens": 200},
                "output_tokens_details": {"reasoning_tokens": 50},
            },
        ),
        (
            "openai",
            {
                "prompt_tokens": 350,
                "completion_tokens": 150,
                "total_tokens": 500,
                "prompt_tokens_details": {"cached_tokens": 200},
            },
        ),
        (
            "anthropic",
            {
                "input_tokens": 100,
                "output_tokens": 150,
                "cache_read_input_tokens": 200,
                "cache_creation_input_tokens": 50,
            },
        ),
    ],
)
def test_savings_counts_provider_usage_once(tmp_path, provider, usage):
    source = tmp_path / "usage.json"
    source.write_text(
        json.dumps(
            {
                "schema": PROVIDER_USAGE_SCHEMA,
                "quality": "exact",
                "provider": provider,
                "model_calls": 2,
                "usage": {**usage, "prompt": "private prompt"},
                "api_key": "private credential",
                "cost_usd": 0.24,
            }
        ),
        encoding="utf-8",
    )
    evidence = tmp_path / "compare.txt"
    evidence.write_text("Equivalent fixture output", encoding="utf-8")
    pair = record_savings_pair(
        tmp_path,
        "provider",
        {"elapsed_ms": 100, "tokens": 500},
        {"elapsed_ms": 80},
        equivalent_outcome=True,
        evidence=evidence,
        factory_usage=source,
    )
    assert pair["factory"]["tokens"] == 500
    assert pair["factory"]["usage"]["tokens_in"] == 350
    assert pair["factory"]["usage"]["tokens_out"] == 150
    assert pair["factory"]["usage"]["model_calls"] == 2
    assert pair["factory"]["cost_usd"] == 0.24
    assert pair["savings"]["tokens_saved"] == 0
    encoded = json.dumps(pair)
    assert "private prompt" not in encoded and "private credential" not in encoded
    assert '"api_key"' not in encoded and '"prompt"' not in encoded


@pytest.mark.parametrize("hits,misses", [(0, 350), (200, 150), (350, 0), (None, None)])
def test_deepseek_cache_is_a_partition_not_a_discount(tmp_path, hits, misses):
    data = {
        "prompt_tokens": 350,
        "completion_tokens": 150,
        "total_tokens": 500,
        "completion_tokens_details": {"reasoning_tokens": 100},
    }
    if hits is not None:
        data.update(prompt_cache_hit_tokens=hits, prompt_cache_miss_tokens=misses)
    source = tmp_path / "usage.json"

    def compare():
        source.write_text(
            json.dumps(
                {
                    "schema": PROVIDER_USAGE_SCHEMA,
                    "quality": "exact",
                    "provider": "deepseek",
                    "model_calls": 1,
                    "usage": data,
                    "messages": ["never print"],
                }
            )
        )
        return record_savings_pair(
            tmp_path,
            "deepseek",
            {"elapsed_ms": 100, "tokens": 500},
            {"elapsed_ms": 80},
            factory_usage=source,
            replace=True,
        )

    pair = compare()
    usage = pair["factory"]["usage"]
    assert usage.get("prompt_cache_hit_tokens") == hits
    assert usage.get("prompt_cache_miss_tokens") == misses
    assert pair["factory"]["tokens"] == 500 and pair["savings"]["tokens_saved"] == 0
    assert pair["factory"]["cost_usd"] is None and "never print" not in json.dumps(pair)
    if hits is None:
        data["prompt_cache_hit_tokens"] = 1
    else:
        data["prompt_cache_hit_tokens"] = hits + 1
    with pytest.raises(SavingsError, match="must equal|must be"):
        compare()
    data.update(
        prompt_cache_hit_tokens=350,
        prompt_cache_miss_tokens=0,
        prompt_tokens_details={"cached_tokens": 349},
    )
    with pytest.raises(SavingsError, match="conflicts"):
        compare()
    data.update(prompt_cache_miss_tokens=False)
    with pytest.raises(SavingsError, match="must be"):
        compare()


@pytest.mark.parametrize(
    ("provider", "changes", "message"),
    [
        ("openai", {"total_tokens": 499}, "must equal"),
        ("openai", {"total_tokens": None}, "total_tokens must be"),
        ("openai", {"output_tokens": True}, "output_tokens must be"),
        ("openai", {"prompt_tokens": 350}, "mixes OpenAI"),
        ("openai", {"input_tokens_details": {"cached_tokens": 351}}, "exceeds"),
        ("openai", {"output_tokens_details": []}, "must be an object"),
        (
            "anthropic",
            {"cache_read_input_tokens": -1},
            "cache_read_input_tokens must be",
        ),
        ("anthropic", {"cache_read_input_tokens": 20}, "must equal"),
        ("unknown", {}, "must identify"),
    ],
)
def test_savings_rejects_invalid_provider_usage(tmp_path, provider, changes, message):
    source = tmp_path / "usage.json"
    source.write_text(
        json.dumps(
            {
                "schema": PROVIDER_USAGE_SCHEMA,
                "quality": "exact",
                "provider": provider,
                "model_calls": 1,
                "usage": {
                    "input_tokens": 350,
                    "output_tokens": 150,
                    "total_tokens": 500,
                    **changes,
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SavingsError, match=message) as problem:
        record_savings_pair(
            tmp_path,
            "provider",
            {"elapsed_ms": 100},
            {"elapsed_ms": 80},
            factory_usage=source,
        )
    assert problem.value.code == "USAGE_INVALID"
    assert not (tmp_path / ".factory" / "savings" / "provider.json").exists()


def _rec(baseline_cost, factory_cost, **kw):
    root = pathlib.Path(tempfile.mkdtemp())
    ev = root / "e.txt"
    ev.write_text("identical outcome")
    return record_savings_pair(
        root,
        "pair-x",
        {"elapsed_ms": 1000, "tokens": 500, "cost_usd": baseline_cost},
        {"elapsed_ms": 400, "tokens": 200, "cost_usd": factory_cost},
        equivalent_outcome=True,
        evidence=ev,
        **kw,
    )["savings"]


def test_cost_saved_has_no_float_artifact():
    assert _rec(0.10, 0.04)["cost_saved_usd"] == 0.06


def test_cost_saved_repr_is_clean():
    # The receipt is serialized and read by humans; repr must not leak binary noise.
    assert repr(_rec(0.10, 0.04)["cost_saved_usd"]) == "0.06"


def test_micro_costs_survive():
    # LLM costs are frequently sub-cent. Fixing floats must not round them away.
    assert _rec(0.000015, 0.000009)["cost_saved_usd"] == 0.000006


def test_rate_has_no_float_artifact():
    assert _rec(0.30, 0.10)["cost_savings_rate"] == pytest.approx(2 / 3)
    assert repr(_rec(0.10, 0.04)["cost_savings_rate"]) == "0.6"


def test_negative_savings_preserved_exactly():
    s = _rec(0.04, 0.10)
    assert s["cost_saved_usd"] == -0.06
    assert repr(s["cost_saved_usd"]) == "-0.06"


@pytest.mark.parametrize("cost", [float("nan"), float("inf"), 10**400])
def test_cost_must_be_finite(cost):
    with pytest.raises(SavingsError, match="cost_usd must be finite") as problem:
        _rec(0.10, cost)
    assert problem.value.code == "COST_INVALID"
