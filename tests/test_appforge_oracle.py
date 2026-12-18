"""Regression coverage for appforge oracle, appforge submission integrity."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from factoryline.appforge_oracle import (
    appforge_oracle_projection,
    verify_appforge_oracle_authority,
)
from factoryline.appforge_submission_integrity import (
    CONTRACT_SCHEMA,
    _sha,
    reconcile_capture_evidence,
    submission_integrity_projection,
    verify_submission_integrity,
)
from factoryline.oracle_firewall import capture_intent_handoff, seal_oracle_contract
from factoryline.revenueforge import RevenueForgeError

AGENT = {
    "schema": "factory.agent-identity.v1",
    "subject": "builder-alpha",
    "provider": "local",
    "model": "model-a",
}
CANDIDATE = {
    "bundle_identifier": "app.example.calm",
    "version": "1.0",
    "build_number": "42",
    "source_commit": "a" * 40,
}


@pytest.mark.parametrize("value", [[], None, 7, "receipt", True])
def test_projection_rejects_non_objects(tmp_path, value):
    _write(tmp_path / ".factory/appforge/bad-oracle-authority.json", value)
    result = appforge_oracle_projection(tmp_path)
    assert result["invalid_count"] == 1 and result["current_count"] == 0


@pytest.mark.parametrize("source", ["authority.json", "sources/apple-policy.md"])
def test_projection_rejects_changed_authority_sources(tmp_path, source):
    authority = _authority(tmp_path, _contract(tmp_path))
    verify_appforge_oracle_authority(
        tmp_path, authority, out=Path(".factory/appforge/oracle-authority.json")
    )
    (tmp_path / source).write_text("changed", encoding="utf-8")
    assert appforge_oracle_projection(tmp_path)["invalid_count"] == 1


def test_projection_rejects_oversized_receipt(tmp_path):
    path = tmp_path / ".factory/appforge/large-oracle-authority.json"
    path.parent.mkdir(parents=True)
    path.write_text(" " * 1_048_577)
    assert appforge_oracle_projection(tmp_path)["invalid_count"] == 1


def _write(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    return path


def _contract(root: Path) -> Path:
    original = root / "original.md"
    policy = root / "sources/apple-policy.md"
    original.write_text(
        "The app must make subscription restore clear and safe.", encoding="utf-8"
    )
    policy.parent.mkdir(parents=True, exist_ok=True)
    policy.write_text("Source-backed review policy snapshot.", encoding="utf-8")
    handoff = capture_intent_handoff(
        root,
        original,
        AGENT,
        "appforge-intake",
        Path(".factory/oracles/handoffs/appforge.json"),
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

    source = _write(
        root / "oracle-input.json",
        {
            "schema": "factory.oracle-contract-input.v1",
            "id": "appforge-review",
            "version": 1,
            "approved_by": "Release Owner",
            "approval_rationale": "The release owner checked user intent, policy source, and the candidate review gates.",
            "scope_paths": ["."],
            "handoff": handoff["path"],
            "sources": [
                {
                    "id": "apple-policy",
                    "origin": "trusted_source",
                    "path": "sources/apple-policy.md",
                }
            ],
            "requirements": [rule("restore", "Restore works for an entitled user.")],
            "forbidden_behaviors": [
                rule("double-charge", "Restore does not create a charge.")
            ],
            "gates": [
                rule(
                    "accessibility",
                    "Accessibility review is complete.",
                    comparison="present",
                    value=True,
                )
            ],
            "exceptions": [
                {
                    "id": "offline-note",
                    "statement": "Offline recovery needs a named future review.",
                    "origin": "human_confirmed",
                    "effect": "advisory",
                    "source_id": "original-intent",
                    "critical": False,
                }
            ],
            "negative_cases": [
                rule("expired", "Expired entitlements cannot restore access.")
            ],
            "invariants": [
                rule("candidate", "Evidence stays bound to the exact candidate.")
            ],
            "tests": [
                rule(
                    "restore-test",
                    "Restore test must fail when expired access is accepted.",
                    path="tests/test_restore.py",
                )
            ],
        },
    )
    return (
        root
        / seal_oracle_contract(
            root, source, Path(".factory/oracles/contracts/appforge.json")
        )["path"]
    )


def _authority(
    root: Path, contract: Path, candidate: dict[str, str] = CANDIDATE
) -> Path:
    return _write(
        root / "authority.json",
        {
            "schema": "factory.appforge.oracle-authority.v1",
            "contract_path": contract.relative_to(root).as_posix(),
            "candidate": candidate,
            "policy_sources": [{"source_id": "apple-policy"}],
            "human_reviewer": "Release Owner",
        },
    )


def test_appforge_authority_binds_candidate_and_named_policy_source(
    tmp_path: Path,
) -> None:
    receipt = verify_appforge_oracle_authority(
        tmp_path,
        _authority(tmp_path, _contract(tmp_path)),
        candidate=CANDIDATE,
        out=Path(".factory/appforge/oracle-authority.json"),
    )

    assert receipt["ok"] is True
    assert receipt["marker"] == "APPFORGE_ORACLE_AUTHORITY_READY"
    assert receipt["policy_sources"][0]["source_id"] == "apple-policy"
    assert appforge_oracle_projection(tmp_path)["current_count"] == 1


def test_appforge_authority_fails_closed_when_candidate_or_policy_authority_changes(
    tmp_path: Path,
) -> None:
    contract = _contract(tmp_path)
    receipt = verify_appforge_oracle_authority(
        tmp_path,
        _authority(tmp_path, contract),
        candidate={**CANDIDATE, "build_number": "43"},
    )

    assert receipt["ok"] is False
    assert receipt["marker"] == "APPFORGE_ORACLE_AUTHORITY_BLOCKED"
    assert any(
        item["code"] == "APPFORGE_ORACLE_CANDIDATE_MISMATCH"
        for item in receipt["findings"]
    )


def test_capture_reconciliation_accepts_complete_current_file_mapping(
    tmp_path: Path,
) -> None:
    candidate_path, candidate = _candidate(tmp_path)
    contract = _submission_contract(candidate)
    verify_submission_integrity(
        tmp_path,
        candidate_path,
        _submission_write(tmp_path / "contract.json", contract),
        Path("integrity.json"),
    )
    captures = []
    for row in contract["requirements"]:
        data = row["id"].encode()
        name = row["id"] + ".png"
        (tmp_path / name).write_bytes(data)
        captures.append(
            {
                "requirement_id": row["id"],
                "device": row["device"],
                "evidence_class": "native_signed_build",
                "path": name,
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    result = reconcile_capture_evidence(
        tmp_path,
        Path("integrity.json"),
        _submission_write(
            tmp_path / "evidence.json", {"candidate": candidate, "captures": captures}
        ),
        Path("out.json"),
    )
    assert result["ok"] is True
    assert result["finding_count"] == 0


@pytest.mark.parametrize(
    "change", ["empty", "duplicate", "source_changed", "source_missing"]
)
def test_capture_reconciliation_revalidates_original_requirements(
    tmp_path: Path, change: str
) -> None:
    candidate_path, candidate = _candidate(tmp_path)
    contract = _submission_write(
        tmp_path / "contract.json", _submission_contract(candidate)
    )
    result = verify_submission_integrity(
        tmp_path, candidate_path, contract, Path("integrity.json")
    )
    receipt = json.loads((tmp_path / "integrity.json").read_text())
    if change == "empty":
        receipt["requirements"] = []
    elif change == "duplicate":
        receipt["requirements"][1] = receipt["requirements"][0]
    elif change == "source_changed":
        value = _submission_contract(candidate)
        value["requirements"][0]["state"] = "different state"
        _submission_write(contract, value)
    else:
        contract.unlink()
    receipt.pop("receipt_sha256")
    receipt["receipt_sha256"] = _sha(receipt)
    _submission_write(tmp_path / result["path"], receipt)
    with pytest.raises(RevenueForgeError, match="candidate and contract"):
        reconcile_capture_evidence(
            tmp_path,
            Path("integrity.json"),
            _submission_write(
                tmp_path / "evidence.json", {"candidate": candidate, "captures": []}
            ),
            Path("out.json"),
        )
    assert not (tmp_path / "out.json").exists()


def _submission_write(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _candidate(root: Path) -> tuple[Path, dict[str, str]]:
    candidate = {
        "bundle_identifier": "com.example.proof",
        "version": "1.0",
        "build_number": "7",
        "source_commit": "a" * 40,
    }
    return _submission_write(
        root / "candidate.json",
        {"schema": "factory.appforge.release-candidate.v1", "candidate": candidate},
    ), candidate


def _submission_contract(candidate: dict[str, str]) -> dict[str, object]:
    rows = []
    for device, count in (("iphone", 10), ("ipad_13", 3)):
        for n in range(count):
            rows.append(
                {
                    "id": f"{device}-{n + 1}",
                    "device": device,
                    "journey": "onboard",
                    "state": f"state-{n + 1}",
                    "entrypoint": "launch",
                    "steps": ["launch", "continue"],
                    "evidence_class": "native_signed_build",
                    "layout_assertions": ["desktop_class_layout"]
                    if device == "ipad_13"
                    else [],
                }
            )
    return {
        "schema": CONTRACT_SCHEMA,
        "candidate": candidate,
        "requirements": rows,
        "approval": {
            "origin": "human_confirmed",
            "source": "approved screenshot brief",
        },
    }


def test_submission_integrity_requires_explicit_native_candidate_bound_10_plus_3(
    tmp_path: Path,
) -> None:
    candidate_path, candidate = _candidate(tmp_path)
    contract = _submission_write(
        tmp_path / "contract.json", _submission_contract(candidate)
    )
    receipt = verify_submission_integrity(
        tmp_path,
        candidate_path,
        contract,
        Path(".factory/appforge/submission-integrity.json"),
    )
    assert (
        receipt["ok"] is True
        and receipt["coverage"]["iphone"]["actual"] == 10
        and receipt["coverage"]["ipad_13"]["actual"] == 3
    )
    assert submission_integrity_projection(tmp_path)["current_count"] == 1


def test_submission_integrity_projection_skips_non_object_json(tmp_path: Path) -> None:
    path = tmp_path / ".factory" / "appforge" / "bad-submission-integrity.json"
    path.parent.mkdir(parents=True)
    path.write_text("[]", encoding="utf-8")
    projection = submission_integrity_projection(tmp_path)
    assert projection["current_count"] == 0 and projection["invalid_count"] == 1


def test_submission_integrity_blocks_loose_or_collateral_requirements_with_repairs(
    tmp_path: Path,
) -> None:
    candidate_path, candidate = _candidate(tmp_path)
    value = _submission_contract(candidate)
    value["requirements"] = value["requirements"][:-1]
    value["requirements"][0]["steps"] = []
    value["requirements"][1]["evidence_class"] = "web_preview"
    receipt = verify_submission_integrity(
        tmp_path,
        candidate_path,
        _submission_write(tmp_path / "loose.json", value),
        Path(".factory/appforge/blocked-submission-integrity.json"),
    )
    assert receipt["ok"] is False
    assert {item["code"] for item in receipt["findings"]} >= {
        "E_REQUIREMENT_LOOSE",
        "E_COLLATERAL_EVIDENCE_REJECTED",
        "E_CAPTURE_COVERAGE_MISSING",
    }
    assert receipt["repair_plan"]


def test_submission_integrity_requires_human_or_trusted_approval(
    tmp_path: Path,
) -> None:
    candidate_path, candidate = _candidate(tmp_path)
    value = _submission_contract(candidate)
    value["approval"] = {"origin": "agent_proposed", "source": "guess"}
    with pytest.raises(RevenueForgeError, match="human_confirmed"):
        verify_submission_integrity(
            tmp_path,
            candidate_path,
            _submission_write(tmp_path / "bad.json", value),
            Path(".factory/appforge/no.json"),
        )


def test_capture_reconciliation_blocks_missing_or_collateral_files(
    tmp_path: Path,
) -> None:
    candidate_path, candidate = _candidate(tmp_path)
    integrity = verify_submission_integrity(
        tmp_path,
        candidate_path,
        _submission_write(tmp_path / "contract.json", _submission_contract(candidate)),
        Path(".factory/appforge/integrity.json"),
    )
    image = tmp_path / "capture.png"
    image.write_bytes(b"native-candidate-capture")
    evidence = {
        "candidate": candidate,
        "captures": [
            {
                "requirement_id": "iphone-1",
                "device": "iphone",
                "evidence_class": "web_preview",
                "path": "capture.png",
                "sha256": "0" * 64,
            }
        ],
    }
    receipt = reconcile_capture_evidence(
        tmp_path,
        Path(integrity["path"]),
        _submission_write(tmp_path / "evidence.json", evidence),
        Path(".factory/appforge/reconciled.json"),
    )
    assert receipt["ok"] is False and {
        item["code"] for item in receipt["findings"]
    } >= {"E_CAPTURE_EVIDENCE_MISMATCH", "E_CAPTURE_EVIDENCE_MISSING"}
