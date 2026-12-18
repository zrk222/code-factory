from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import zipfile
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from uuid import uuid4
from xml.etree import ElementTree as ET

import pytest

from factoryline import compat_sha
from factoryline.appforge_device_reality import (
    ANDROID_OBSERVATION_SCHEMA,
    DEVICE_FIRST_PROOF_APPROVAL_SCHEMA,
    DEVICE_FIRST_PROOF_SCHEMA,
    PHYSICAL_RELEASE_MATRIX_SCHEMA,
    create_device_reality_intent_envelope,
    device_reality_projection,
    verify_device_first_proof,
    verify_device_reality,
    verify_physical_release_matrix,
    verify_physical_mutation_proofs,
)
from factoryline.cli import main
from factoryline.oracle_firewall import capture_intent_handoff, seal_oracle_contract
from factoryline.revenueforge import RevenueForgeError


CANDIDATE = {
    "bundle_identifier": "com.example.device",
    "version": "1.0.0",
    "build_number": "100",
    "source_commit": "a" * 40,
}
AGENT = {
    "schema": "factory.agent-identity.v1",
    "subject": "device-owner",
    "provider": "local",
    "model": "declared-model",
}


def _write(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _authority(tmp_path: Path) -> Path:
    intent = tmp_path / "original-intent.md"
    policy = tmp_path / "sources" / "ios-policy.md"
    intent.write_text("A user can restore access without a charge.", encoding="utf-8")
    policy.parent.mkdir(parents=True, exist_ok=True)
    policy.write_text("Reviewed policy snapshot.", encoding="utf-8")
    handoff = capture_intent_handoff(
        tmp_path,
        intent,
        AGENT,
        "device-reality",
        Path(".factory/oracles/handoffs/device-reality.json"),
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

    contract = _write(
        tmp_path / "oracle-input.json",
        {
            "schema": "factory.oracle-contract-input.v1",
            "id": "device-reality",
            "version": 1,
            "approved_by": "Release Owner",
            "approval_rationale": "The owner approved the release intent and device journeys.",
            "scope_paths": ["."],
            "handoff": handoff["path"],
            "sources": [
                {
                    "id": "ios-policy",
                    "origin": "trusted_source",
                    "path": "sources/ios-policy.md",
                }
            ],
            "requirements": [rule("restore", "An eligible user can restore access.")],
            "forbidden_behaviors": [
                rule("no-charge", "Restore never creates a charge.")
            ],
            "gates": [
                rule(
                    "device-proof",
                    "A supervised device observation is present.",
                    comparison="present",
                    value=True,
                )
            ],
            "exceptions": [
                {
                    "id": "future",
                    "statement": "Future hardware review is advisory.",
                    "origin": "human_confirmed",
                    "effect": "advisory",
                    "source_id": "original-intent",
                    "critical": False,
                }
            ],
            "negative_cases": [rule("expired", "Expired access cannot restore.")],
            "invariants": [rule("candidate", "Evidence remains candidate-bound.")],
            "tests": [
                rule(
                    "restore-test",
                    "The test fails if expired access restores.",
                    path="tests/test_restore.py",
                )
            ],
        },
    )
    sealed = seal_oracle_contract(
        tmp_path, contract, Path(".factory/oracles/contracts/device-reality.json")
    )
    return _write(
        tmp_path / "authority.json",
        {
            "schema": "factory.appforge.oracle-authority.v1",
            "contract_path": sealed["path"],
            "candidate": CANDIDATE,
            "policy_sources": [{"source_id": "ios-policy"}],
            "human_reviewer": "Release Owner",
        },
    )


def _envelope(tmp_path: Path) -> dict[str, object]:
    design = tmp_path / "user-design.md"
    design.write_text(
        "Use calm copy, a visible restore action, and a clear recovery state.",
        encoding="utf-8",
    )
    return create_device_reality_intent_envelope(
        tmp_path,
        _authority(tmp_path),
        design,
        [
            {
                "id": "restore",
                "expected_outcome": "Eligible access is restored.",
                "forbidden_outcome": "No new purchase is created.",
            },
            {
                "id": "expired",
                "expected_outcome": "Expired access stays blocked.",
                "forbidden_outcome": "Expired access is restored.",
            },
        ],
        ["phone_harness", "manual_physical_device"],
        Path(".factory/appforge/device-reality-intent.json"),
    )


def _evidence(tmp_path: Path, envelope: dict[str, object]) -> Path:
    first = tmp_path / "captures" / "restore.png"
    second = tmp_path / "captures" / "expired.png"
    first.parent.mkdir(parents=True, exist_ok=True)
    first.write_bytes(b"real-device-restored")
    second.write_bytes(b"real-device-expired")
    return _write(
        tmp_path / "device-evidence.json",
        {
            "schema": "factory.appforge.device-reality-evidence.v1",
            "candidate": CANDIDATE,
            "intent_envelope_sha256": envelope["envelope_sha256"],
            "user_design_input_sha256": envelope["user_design_input"]["sha256"],
            "supervision": {
                "approved_by": "Release Owner",
                "approved_at": "2026-09-02T12:00:00Z",
                "human_present": True,
            },
            "transport": {"kind": "phone_harness", "user_authorized": True},
            "captures": [
                {
                    "journey": "restore",
                    "path": "captures/restore.png",
                    "sha256": _sha(first),
                    "transport": "phone_harness",
                    "expected_outcome": "Eligible access is restored.",
                    "forbidden_outcome": "No new purchase is created.",
                    "outcome": "passed",
                },
                {
                    "journey": "expired",
                    "path": "captures/expired.png",
                    "sha256": _sha(second),
                    "transport": "phone_harness",
                    "expected_outcome": "Expired access stays blocked.",
                    "forbidden_outcome": "Expired access is restored.",
                    "outcome": "passed",
                },
            ],
        },
    )


def test_device_reality_gate_requires_a_hash_sealed_intent_envelope_and_supervised_capture(
    tmp_path: Path,
) -> None:
    envelope = _envelope(tmp_path)
    receipt = verify_device_reality(
        tmp_path,
        Path(envelope["path"]),
        _evidence(tmp_path, envelope),
        Path(".factory/appforge/device-reality.json"),
    )
    assert receipt["ok"] is True
    assert receipt["marker"] == "APPFORGE_DEVICE_REALITY_READY"
    assert receipt["transport"]["kind"] == "phone_harness"
    assert len(receipt["captures"]) == 2
    assert (
        device_reality_projection(tmp_path)["latest"]["receipt_sha256"]
        == receipt["receipt_sha256"]
    )


def test_device_reality_rejects_tampered_oracle_bound_intent_envelope(
    tmp_path: Path,
) -> None:
    envelope = _envelope(tmp_path)
    path = tmp_path / str(envelope["path"])
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["required_journeys"][0]["forbidden_outcome"] = (
        "Worker rewrote the intended negative case."
    )
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(RevenueForgeError, match="intent envelope hash is invalid"):
        verify_device_reality(
            tmp_path,
            Path(envelope["path"]),
            _evidence(tmp_path, envelope),
            Path(".factory/appforge/blocked.json"),
        )


def test_device_reality_fails_closed_on_scope_or_supervision_weakening(
    tmp_path: Path,
) -> None:
    envelope = _envelope(tmp_path)
    evidence = _evidence(tmp_path, envelope)
    payload = json.loads(evidence.read_text(encoding="utf-8"))
    payload["supervision"]["human_present"] = False
    payload["captures"] = payload["captures"][:1]
    evidence.write_text(json.dumps(payload), encoding="utf-8")
    receipt = verify_device_reality(
        tmp_path,
        Path(envelope["path"]),
        evidence,
        Path(".factory/appforge/blocked.json"),
    )
    assert receipt["ok"] is False
    assert {item["code"] for item in receipt["findings"]} >= {
        "APPFORGE_DEVICE_REALITY_SUPERVISION_REQUIRED",
        "APPFORGE_DEVICE_REALITY_JOURNEYS_INCOMPLETE",
    }


def test_device_reality_blocks_when_sealed_design_source_changes(
    tmp_path: Path,
) -> None:
    envelope = _envelope(tmp_path)
    (tmp_path / "user-design.md").write_text(
        "The worker weakened the reviewed design after sealing.", encoding="utf-8"
    )

    receipt = verify_device_reality(
        tmp_path,
        Path(envelope["path"]),
        _evidence(tmp_path, envelope),
        Path(".factory/appforge/stale-design.json"),
    )

    assert receipt["ok"] is False
    assert "APPFORGE_DEVICE_REALITY_DESIGN_SOURCE_STALE" in {
        item["code"] for item in receipt["findings"]
    }


def test_device_reality_cli_seals_then_verifies_only_workspace_scoped_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    authority = _authority(tmp_path)
    design = tmp_path / "design.md"
    design.write_text("The restore action is visible.", encoding="utf-8")
    journeys = _write(
        tmp_path / "journeys.json",
        {
            "required_journeys": [
                {
                    "id": "restore",
                    "expected_outcome": "Eligible access is restored.",
                    "forbidden_outcome": "No new purchase is created.",
                }
            ]
        },
    )
    assert (
        main(
            [
                "revenue",
                "device-reality-intent",
                "--root",
                str(tmp_path),
                "--oracle-authority",
                str(authority.relative_to(tmp_path)),
                "--design-input",
                "design.md",
                "--journeys",
                str(journeys.relative_to(tmp_path)),
                "--transport",
                "manual_physical_device",
                "--out",
                ".factory/appforge/cli-intent.json",
                "--json",
            ]
        )
        == 0
    )
    envelope = json.loads(capsys.readouterr().out)
    capture = tmp_path / "capture.png"
    capture.write_bytes(b"manual-device-capture")
    evidence = _write(
        tmp_path / "cli-evidence.json",
        {
            "schema": "factory.appforge.device-reality-evidence.v1",
            "candidate": CANDIDATE,
            "intent_envelope_sha256": envelope["envelope_sha256"],
            "user_design_input_sha256": envelope["user_design_input"]["sha256"],
            "supervision": {
                "approved_by": "Release Owner",
                "approved_at": "2026-09-02T12:00:00Z",
                "human_present": True,
            },
            "transport": {"kind": "manual_physical_device", "user_authorized": True},
            "captures": [
                {
                    "journey": "restore",
                    "path": "capture.png",
                    "sha256": _sha(capture),
                    "transport": "manual_physical_device",
                    "expected_outcome": "Eligible access is restored.",
                    "forbidden_outcome": "No new purchase is created.",
                    "outcome": "passed",
                }
            ],
        },
    )
    assert (
        main(
            [
                "revenue",
                "device-reality-gate",
                "--root",
                str(tmp_path),
                "--intent-envelope",
                ".factory/appforge/cli-intent.json",
                "--evidence",
                str(evidence.relative_to(tmp_path)),
                "--out",
                ".factory/appforge/cli-receipt.json",
                "--json",
            ]
        )
        == 0
    )
    assert (
        json.loads(capsys.readouterr().out)["marker"] == "APPFORGE_DEVICE_REALITY_READY"
    )


def _device_proof(
    tmp_path: Path,
    mutant_xml: str,
    *,
    oracle_match: bool = True,
    scope: Path | None = None,
    platform: str = "android",
    runner: str = "espresso",
    assertion: str = "expired-access-blocked",
) -> Path:
    def reference(path: Path) -> dict[str, str]:
        return {
            "path": path.relative_to(scope or tmp_path).as_posix(),
            "sha256": _sha(path),
        }

    def artifact(name: str, text: str) -> dict[str, str]:
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        return reference(path)

    extension = "ipa" if platform == "ios" else "apk"
    prefix = f"{platform} " if scope else ""
    binaries = [
        artifact(f"original.{extension}", f"{prefix}original"),
        artifact(f"mutant.{extension}", f"{prefix}mutant"),
    ]
    sources = [
        artifact("original.tar", "original source"),
        artifact("mutant.tar", "mutant source"),
    ]
    profile = {"candidate": CANDIDATE, "platform": platform, "runner": runner}
    approval = _write(
        tmp_path / "approval.json",
        {
            "schema": DEVICE_FIRST_PROOF_APPROVAL_SCHEMA,
            **profile,
            "approved_by": "Device tester",
            "approved_at": "2026-12-10T01:00:00+00:00",
            "test_classname": "RestoreJourney",
            "test_name": "expiredAccessStaysBlocked",
            "assertion": assertion,
            "baseline_binary_sha256": binaries[0]["sha256"],
            "mutant_binary_sha256": binaries[1]["sha256"],
            "baseline_source_sha256": sources[0]["sha256"],
            "mutant_source_sha256": sources[1]["sha256"],
            "oracles": {
                "accessibility_tree": artifact(
                    "approved-tree.json", '{"role":"button","name":"Restore"}'
                ),
            },
        },
    )
    device = {
        "device_id": "00008020-0011223344556677" if platform == "ios" else "lab-phone",
        "device_kind": "physical",
        "os_version": "15",
    }
    evidence = {
        "schema": DEVICE_FIRST_PROOF_SCHEMA,
        **profile,
        **device,
        "approval": reference(approval),
        "runs": [],
    }
    for index, phase in enumerate(("baseline", "mutant", "restore"), start=1):
        is_mutant = phase == "mutant"
        report = (
            f'<testsuite name="{phase}"><testcase classname="RestoreJourney" '
            f'name="expiredAccessStaysBlocked">{mutant_xml if is_mutant else ""}'
            "</testcase></testsuite>"
        )
        evidence["runs"].append(
            {
                **device,
                "phase": phase,
                "run_id": f"{platform}-{assertion}-{phase}",
                "started_at": f"2026-12-10T01:{index}0:00Z",
                "finished_at": f"2026-12-10T01:{index}1:00Z",
                "returncode": int(bool(is_mutant and mutant_xml)),
                "binary": binaries[int(is_mutant)],
                "source_snapshot": sources[int(is_mutant)],
                "report": artifact(f"{phase}.xml", report),
            }
        )
        if runner == "android-instrumentation":
            run = evidence["runs"][-1]
            binary_sha = run["binary"]["sha256"]
            transcript = artifact(
                f"{phase}-native.txt",
                "INSTRUMENTATION_CODE: -1\n"
                f"INSTRUMENTATION_RESULT: run_id={run['run_id']}\n"
                f"INSTRUMENTATION_RESULT: {assertion}={'failed' if run['returncode'] else 'passed'}\n",
            )
            run["native_observation"] = reference(
                _write(
                    tmp_path / f"{phase}-native.json",
                    {
                        "schema": ANDROID_OBSERVATION_SCHEMA,
                        "run_id": run["run_id"],
                        "device_id": run["device_id"],
                        "installed_before_sha256": binary_sha,
                        "installed_after_sha256": binary_sha,
                        "transcript": transcript,
                    },
                )
            )
    observed_tree = (
        '{"role":"button","name":"Restore"}'
        if oracle_match
        else '{"role":"button","name":""}'
    )
    evidence["runs"][-1]["oracles"] = {
        "accessibility_tree": artifact("observed-tree.json", observed_tree),
    }
    return _write(tmp_path / "device-first-proof.json", evidence)


@pytest.mark.parametrize(
    ("outcome", "status"),
    [
        ('<failure message="APPFORGE_ASSERTION:expired-access-blocked"/>', "CAUGHT"),
        ("", "MISSED"),
        ('<failure message="changed or wrong assertion"/>', "INCOMPLETE"),
        ('<error message="device disconnected"/>', "INCOMPLETE"),
        ("<skipped/>", "INCOMPLETE"),
    ],
)
def test_device_first_proof_reads_named_test_outcomes(
    tmp_path: Path, outcome: str, status: str
) -> None:
    manifest = _device_proof(tmp_path, outcome)
    receipt = verify_device_first_proof(
        tmp_path, manifest, expected_sha256=_sha(manifest)
    )
    assert receipt["status"] == status
    assert receipt["ok"] is (status == "CAUGHT")
    assert receipt["device"]["kind"] == "physical"
    assert receipt["runs"][0]["binary_sha256"] == receipt["runs"][2]["binary_sha256"]
    assert receipt["runs"][0]["source_sha256"] != receipt["runs"][1]["source_sha256"]
    assert receipt["oracles"]["accessibility_tree"]["matches"] is True


@pytest.mark.parametrize(
    "mutation",
    [
        "none",
        "run-id",
        "installed",
        "missing",
        "outcome",
        "conflicting-code",
        "duplicate-run",
    ],
)
def test_android_instrumentation_proof_replays_native_observation(tmp_path, mutation):
    from factoryline.appforge_device_reality import ANDROID_OBSERVATION_SCHEMA

    manifest = _device_proof(
        tmp_path, '<failure message="APPFORGE_ASSERTION:expired-access-blocked"/>'
    )
    evidence = json.loads(manifest.read_bytes())
    evidence["runner"] = "android-instrumentation"
    approval = tmp_path / evidence["approval"]["path"]
    _write(
        approval, {**json.loads(approval.read_bytes()), "runner": evidence["runner"]}
    )
    evidence["approval"]["sha256"] = _sha(approval)
    for run in evidence["runs"]:
        name = run["phase"]
        is_mutant = name == "mutant"
        outcome = "failed" if is_mutant and mutation != "outcome" else "passed"
        transcript = tmp_path / f"{name}-native.txt"
        extra = (
            {
                "conflicting-code": "INSTRUMENTATION_CODE: 0\n",
                "duplicate-run": f"INSTRUMENTATION_RESULT: run_id={run['run_id']}\n",
            }.get(mutation, "")
            if is_mutant
            else ""
        )
        transcript.write_text(
            "INSTRUMENTATION_CODE: -1\n"
            f"INSTRUMENTATION_RESULT: run_id={run['run_id']}\n"
            f"INSTRUMENTATION_RESULT: expired-access-blocked={outcome}\n" + extra,
            encoding="utf-8",
        )
        apk = run["binary"]["sha256"]
        observation = _write(
            tmp_path / f"{name}-native.json",
            {
                "schema": ANDROID_OBSERVATION_SCHEMA,
                "run_id": "wrong"
                if is_mutant and mutation == "run-id"
                else run["run_id"],
                "device_id": run["device_id"],
                "installed_before_sha256": apk,
                "installed_after_sha256": "0" * 64
                if is_mutant and mutation == "installed"
                else apk,
                "transcript": {"path": transcript.name, "sha256": _sha(transcript)},
            },
        )
        if not (is_mutant and mutation == "missing"):
            run["native_observation"] = {
                "path": observation.name,
                "sha256": _sha(observation),
            }
    _write(manifest, evidence)
    if mutation == "none":
        receipt = verify_device_first_proof(tmp_path, manifest)
        assert receipt["status"] == "CAUGHT"
        assert all(run.get("native_observation_sha256") for run in receipt["runs"])
    else:
        with pytest.raises(RevenueForgeError, match="Android|native observation"):
            verify_device_first_proof(tmp_path, manifest)


def test_device_first_proof_visual_oracle_mismatch_is_a_separate_blocker(
    tmp_path: Path,
) -> None:
    manifest = _device_proof(
        tmp_path,
        '<failure message="APPFORGE_ASSERTION:expired-access-blocked"/>',
        oracle_match=False,
    )
    receipt = verify_device_first_proof(tmp_path, manifest)
    assert receipt["status"] == "CAUGHT"
    assert receipt["ok"] is False
    assert receipt["oracles"]["accessibility_tree"]["matches"] is False


def test_device_first_proof_rejects_changed_report_and_manifest_digest(
    tmp_path: Path,
) -> None:
    manifest = _device_proof(tmp_path, "")
    with pytest.raises(RevenueForgeError, match="evidence digest differs"):
        verify_device_first_proof(tmp_path, manifest, expected_sha256="0" * 64)
    (tmp_path / "restore.xml").write_text("changed", encoding="utf-8")
    with pytest.raises(
        RevenueForgeError, match="restore.report artifact digest differs"
    ):
        verify_device_first_proof(tmp_path, manifest)


def test_device_first_proof_rejects_wrong_source_and_chronology(tmp_path: Path) -> None:
    manifest = _device_proof(tmp_path, "")
    proof = json.loads(manifest.read_text(encoding="utf-8"))
    original_source = proof["runs"][2]["source_snapshot"]
    proof["runs"][2]["source_snapshot"] = proof["runs"][1]["source_snapshot"]
    _write(manifest, proof)
    with pytest.raises(
        RevenueForgeError, match="restore device, source, or installed binary differs"
    ):
        verify_device_first_proof(tmp_path, manifest)
    proof["runs"][2]["source_snapshot"] = original_source
    proof["runs"][2]["started_at"] = proof["runs"][0]["started_at"]
    _write(manifest, proof)
    with pytest.raises(RevenueForgeError, match="restore timestamp order differs"):
        verify_device_first_proof(tmp_path, manifest)


@pytest.fixture
def physical_matrix(tmp_path):
    platforms = {}
    for platform, runner, raw_inventory in (
        (
            "ios",
            "xcuitest",
            "== Devices ==\nLab iPhone (15) (00008020-0011223344556677)\n"
            "== Simulators ==\niPhone Simulator (15) (F5C600E1-5387-40DD-885A-143B9087B68F)\n",
        ),
        (
            "android",
            "android-instrumentation",
            "List of devices attached\nlab-phone device usb:3-1 product:example model:Lab\n",
        ),
    ):
        folder = tmp_path / platform
        folder.mkdir()
        inventory = folder / "inventory.txt"
        inventory.write_text(raw_inventory, encoding="utf-8")
        journeys = ["upgrade", "offline", "accessibility", "rollback"]
        billing = platform == "ios"
        if billing:
            journeys.append("billing")
        proofs = {}
        for journey in journeys:
            evidence_folder = folder / journey
            evidence_folder.mkdir()
            manifest = _device_proof(
                evidence_folder,
                f'<failure message="APPFORGE_ASSERTION:{journey}"/>',
                scope=tmp_path,
                platform=platform,
                runner=runner,
                assertion=journey,
            )
            proofs[journey] = _ref(tmp_path, manifest)
        binary = json.loads(manifest.read_bytes())["runs"][0]["binary"]
        platforms[platform] = {
            "artifact": binary,
            "inventory": _ref(tmp_path, inventory),
            "billing": billing,
            "proofs": proofs,
        }
        if not billing:
            platforms[platform]["billing_exemption"] = {
                "reviewed_by": "Synthetic release reviewer",
                "reason": "No Android purchases",
            }
    matrix = {
        "schema": PHYSICAL_RELEASE_MATRIX_SCHEMA,
        "candidate": CANDIDATE,
        "platforms": platforms,
    }
    return _write(tmp_path / "physical-release.json", matrix)


@pytest.fixture
def billing_policy_sha256(physical_matrix):
    matrix = json.loads(physical_matrix.read_bytes())
    android = matrix["platforms"]["android"]
    return compat_sha(
        {
            "candidate": matrix["candidate"],
            "exemptions": {
                "android": {
                    **android["billing_exemption"],
                    "artifact_sha256": android["artifact"]["sha256"],
                },
            },
        }
    )


@pytest.fixture
def physical_mutation_proofs(tmp_path, physical_matrix, billing_policy_sha256):
    mutation = {
        "assertion": "release-mutation",
        "mutation_sha256": "e" * 64,
        "platforms": {},
    }
    proofs = {}
    for platform, runner in (
        ("android", "android-instrumentation"),
        ("ios", "xcuitest"),
    ):
        folder = tmp_path / f"{platform}-mutation"
        folder.mkdir()
        manifest = _device_proof(
            folder,
            '<failure message="APPFORGE_ASSERTION:release-mutation"/>',
            scope=tmp_path,
            platform=platform,
            runner=runner,
            assertion=mutation["assertion"],
        )
        evidence = json.loads(manifest.read_bytes())
        approval_path = tmp_path / evidence["approval"]["path"]
        approval = json.loads(approval_path.read_bytes())
        # The two platforms can use different source snapshots for the same mutation.
        for phase, file_name in enumerate(("original.tar", "mutant.tar")):
            source = folder / file_name
            source.write_text(f"{platform} source variant {phase}", encoding="utf-8")
            key = "mutant" if phase else "baseline"
            approval[f"{key}_source_sha256"] = _sha(source)
        for run in evidence["runs"]:
            run["source_snapshot"]["sha256"] = _sha(
                tmp_path / run["source_snapshot"]["path"]
            )
        approval["mutation_sha256"] = mutation["mutation_sha256"]
        _write(approval_path, approval)
        evidence["approval"] = _ref(tmp_path, approval_path)
        _write(manifest, evidence)
        proofs[platform] = _ref(tmp_path, manifest)
        mutation["platforms"][platform] = {
            field: approval[field]
            for field in ("baseline_source_sha256", "mutant_source_sha256")
        }
    return {
        "matrix_sha256": _sha(physical_matrix),
        "billing_policy_sha256": billing_policy_sha256,
        "candidate": CANDIDATE.copy(),
        "mutation": mutation,
        "proofs": proofs,
    }


def test_physical_mutation_same_identity_native_artifact_and_sources(
    tmp_path, physical_matrix, physical_mutation_proofs
):
    before = {path: _sha(path) for path in tmp_path.rglob("*") if path.is_file()}
    result = verify_physical_mutation_proofs(
        tmp_path, physical_matrix, **physical_mutation_proofs
    )
    assert result["ok"] and result["mutation"] == physical_mutation_proofs["mutation"]
    assert result["matrix_sha256"] == _sha(physical_matrix)
    assert set(result["platforms"]) == {"ios", "android"}
    assert (
        result["mutation"]["platforms"]["ios"]
        != result["mutation"]["platforms"]["android"]
    )
    assert before == {
        path: _sha(path) for path in tmp_path.rglob("*") if path.is_file()
    }


def _mutate_imported_physical_proof(tmp_path, args, scenario):
    manifest = tmp_path / args["proofs"]["ios"]["path"]
    evidence = json.loads(manifest.read_bytes())
    approval_path = tmp_path / evidence["approval"]["path"]
    approval = json.loads(approval_path.read_bytes())
    if scenario == "unapproved-mutation":
        del approval["mutation_sha256"]
    elif scenario == "virtual":
        evidence["device_kind"] = "virtual"
        for run in evidence["runs"]:
            run["device_kind"] = "virtual"
    elif scenario == "other-artifact":
        release = tmp_path / evidence["runs"][0]["binary"]["path"]
        release.write_text("different approved binary", encoding="utf-8")
        for run in (evidence["runs"][0], evidence["runs"][2]):
            run["binary"] = _ref(tmp_path, release)
        approval["baseline_binary_sha256"] = _sha(release)
    else:
        assert scenario == "missed"
        run = evidence["runs"][1]
        report = tmp_path / run["report"]["path"]
        report.write_text(
            report.read_text(encoding="utf-8").replace(
                '<failure message="APPFORGE_ASSERTION:release-mutation"/>', ""
            ),
            encoding="utf-8",
        )
        run["report"] = _ref(tmp_path, report)
        run["returncode"] = 0
    _write(approval_path, approval)
    evidence["approval"] = _ref(tmp_path, approval_path)
    _write(manifest, evidence)
    args["proofs"]["ios"] = _ref(tmp_path, manifest)


@pytest.mark.parametrize(
    "scenario",
    [
        "wrong-matrix",
        "wrong-candidate",
        "wrong-identity",
        "wrong-source",
        "wrong-assertion",
        "missing-platform",
        "unapproved-mutation",
        "virtual",
        "other-artifact",
        "missed",
    ],
)
def test_physical_mutation_proof_blocks_unbound_evidence(
    tmp_path, physical_matrix, physical_mutation_proofs, scenario
):
    args = physical_mutation_proofs
    if scenario == "wrong-matrix":
        args["matrix_sha256"] = "b" * 64
    elif scenario == "wrong-candidate":
        args["candidate"]["build_number"] = "101"
    elif scenario == "wrong-identity":
        args["mutation"]["mutation_sha256"] = "d" * 64
    elif scenario == "wrong-source":
        args["mutation"]["platforms"]["ios"]["mutant_source_sha256"] = "d" * 64
    elif scenario == "wrong-assertion":
        args["mutation"]["assertion"] = "other-mutation"
    elif scenario == "missing-platform":
        del args["proofs"]["android"]
    else:
        _mutate_imported_physical_proof(tmp_path, args, scenario)
    with pytest.raises(
        RevenueForgeError, match="physical matrix|mutation proof|mutation CAUGHT"
    ):
        verify_physical_mutation_proofs(tmp_path, physical_matrix, **args)


def test_physical_release_matrix_replays_both_platforms_read_only(
    tmp_path, physical_matrix, billing_policy_sha256, capsys
):
    before = {path: _sha(path) for path in tmp_path.rglob("*") if path.is_file()}
    expected = verify_physical_release_matrix(
        tmp_path, physical_matrix, billing_policy_sha256=billing_policy_sha256
    )
    assert before == {
        path: _sha(path) for path in tmp_path.rglob("*") if path.is_file()
    }
    assert (
        main(
            [
                "appforge",
                "physical-release-matrix",
                "--root",
                str(tmp_path),
                "--matrix",
                str(physical_matrix),
                "--billing-policy-sha256",
                billing_policy_sha256,
                "--json",
            ]
        )
        == 0
    )
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["marker"] == "APPFORGE_PHYSICAL_RELEASE_MATRIX_READY"
    assert set(receipt["platforms"]) == {"ios", "android"}
    assert set(receipt["platforms"]["ios"]["proofs"]) == {
        "upgrade",
        "offline",
        "accessibility",
        "billing",
        "rollback",
    }
    assert receipt == expected
    assert before == {
        path: _sha(path) for path in tmp_path.rglob("*") if path.is_file()
    }


@pytest.mark.parametrize(
    ("path", "mobile"),
    [
        ("apps/shop/android/app/src/main/Checkout.kt", True),
        ("products/shop/ios/Checkout.swift", True),
        ("apps/mobile/src/Checkout.tsx", True),
        ("packages/mobile/src/checkout.ts", True),
        ("products/Shop.xcodeproj/project.pbxproj", True),
        ("products/shop/AndroidManifest.xml", True),
        ("docs/mobile/checklist.md", False),
        ("apps/web/src/mobile-layout.tsx", False),
    ],
)
def test_daily_appforge_routes_nested_mobile_paths(tmp_path, path, mobile):
    from types import SimpleNamespace
    from factoryline.cli_first_lap import _daily_bricks

    args = SimpleNamespace(physical_matrix=None, since=None)
    report = {"snapshot": {"paths": [path]}, "actions": [], "lanes": []}
    assert _daily_bricks(args, tmp_path, 0, report, []) is mobile
    assert report["lanes"] == (
        [{"lane": "appforge", "state": "BLOCK"}] if mobile else []
    )
    if mobile:
        assert "clean revision" in report["actions"][0]


@pytest.mark.parametrize(
    ("case", "expected_action"),
    [
        ("current", None),
        ("stale", "different source commit"),
        ("missing", "referenced local evidence is missing"),
        ("invalid", "failed verification"),
        ("billing", "independently approved --billing-policy-sha256"),
    ],
)
def test_daily_appforge_gate_uses_fixed_guidance_without_exposing_payload(
    tmp_path, physical_matrix, billing_policy_sha256, case, expected_action
):
    from factoryline.cli_first_lap import _brick_packet

    head = CANDIDATE["source_commit"]
    private_text = "synthetic-private-evidence-value"
    matrix_path = physical_matrix
    if case == "stale":
        head = "b" * 40
    elif case == "missing":
        matrix_path = tmp_path / f"{private_text}.json"
    elif case == "invalid":
        physical_matrix.write_text(
            json.dumps({"schema": private_text}), encoding="utf-8"
        )
    elif case == "billing":
        billing_policy_sha256 = None
    packet = _brick_packet(
        tmp_path, [], False, head, str(matrix_path), billing_policy_sha256
    )
    lane = packet["lanes"][0]
    assert lane["state"] == ("PASS" if expected_action is None else "BLOCK")
    assert set(lane) == {"lane", "state", "receipt_sha256"}
    assert private_text not in json.dumps(packet)
    if expected_action:
        assert expected_action in packet["actions"][0]
    else:
        assert packet["actions"] == []


def _mutate_billing_policy(matrix, android, ios, mutation):
    if mutation == "unspecified-billing":
        del android["billing"]
    elif mutation == "missing-exemption":
        del android["billing_exemption"]
    elif mutation == "same-candidate-drift":
        matrix["candidate"]["source_commit"] = "b" * 40
    elif mutation == "exemption-drift":
        android["billing_exemption"]["reviewed_by"] = "Different reviewer"
    else:
        assert mutation == "exempt-artifact-drift"
        android["artifact"] = ios["artifact"]


def _mutate_physical_proof(tmp_path, android, ios, mutation):
    if mutation == "other-artifact":
        ios["artifact"] = android["artifact"]
    elif mutation == "changed-artifact":
        (tmp_path / android["artifact"]["path"]).write_bytes(b"new release package")
    elif mutation in {"emulator-inventory", "ios-simulator"}:
        row = android if mutation == "emulator-inventory" else ios
        inventory = tmp_path / row["inventory"]["path"]
        inventory.write_text(
            "List of devices attached\nemulator-5554 device product:sdk\n"
            if row is android
            else "== Devices ==\n== Simulators ==\nSimulator (15) (00008020-0011223344556677)",
            encoding="utf-8",
        )
        row["inventory"] = _ref(tmp_path, inventory)
    elif mutation == "wrong-journey":
        android["proofs"]["offline"] = android["proofs"]["upgrade"]
    else:
        assert mutation in {"virtual-run", "reported-pass"}
        path = tmp_path / ios["proofs"]["offline"]["path"]
        evidence = json.loads(path.read_bytes())
        if mutation == "virtual-run":
            evidence["device_kind"] = "virtual"
            for run in evidence["runs"]:
                run["device_kind"] = "virtual"
        else:
            run = evidence["runs"][1]
            report = tmp_path / run["report"]["path"]
            report.write_text(
                report.read_text(encoding="utf-8").replace(
                    '<failure message="APPFORGE_ASSERTION:offline"/>', ""
                ),
                encoding="utf-8",
            )
            run["report"] = _ref(tmp_path, report)
            run["returncode"] = 0
        _write(path, evidence)
        ios["proofs"]["offline"] = _ref(tmp_path, path)


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ("missing-platform", "both iOS and Android"),
        ("missing-journey", "these journeys"),
        ("unspecified-billing", "billing applicability"),
        ("missing-exemption", "billing exemption"),
        ("same-candidate-drift", "billing policy digest differs"),
        ("exemption-drift", "billing policy digest differs"),
        ("exempt-artifact-drift", "billing policy digest differs"),
        ("missing-policy-pin", "externally pinned billing policy"),
        ("other-artifact", "CAUGHT proof"),
        ("changed-artifact", "artifact digest differs"),
        ("emulator-inventory", "inventory is missing"),
        ("ios-simulator", "inventory is missing"),
        ("virtual-run", "CAUGHT proof"),
        ("wrong-journey", "CAUGHT proof"),
        ("reported-pass", "CAUGHT proof"),
    ],
)
def test_physical_release_matrix_fails_closed(
    tmp_path, physical_matrix, billing_policy_sha256, mutation, message
):
    matrix = json.loads(physical_matrix.read_bytes())
    android = matrix["platforms"]["android"]
    ios = matrix["platforms"]["ios"]
    if mutation == "missing-platform":
        del matrix["platforms"]["android"]
    elif mutation == "missing-journey":
        del android["proofs"]["rollback"]
    elif mutation in {
        "unspecified-billing",
        "missing-exemption",
        "same-candidate-drift",
        "exemption-drift",
        "exempt-artifact-drift",
    }:
        _mutate_billing_policy(matrix, android, ios, mutation)
    elif mutation == "missing-policy-pin":
        billing_policy_sha256 = None
    else:
        _mutate_physical_proof(tmp_path, android, ios, mutation)
    _write(physical_matrix, matrix)
    receipt = verify_physical_release_matrix(
        tmp_path, physical_matrix, billing_policy_sha256=billing_policy_sha256
    )
    assert receipt["ok"] is False
    assert message in receipt["findings"][0]["detail"]


@pytest.mark.parametrize(
    ("category", "payload", "error"),
    [
        ("screenshot", b"arbitrary image bytes", "invalid artifact format"),
        ("accessibility_tree", b'{"unrelated":"text"}', "invalid artifact format"),
    ],
)
def test_device_first_proof_rejects_matching_non_oracle_artifacts(
    tmp_path: Path, category: str, payload: bytes, error: str
) -> None:
    manifest = _device_proof(tmp_path, "")
    evidence = json.loads(manifest.read_text(encoding="utf-8"))
    approval_path = tmp_path / evidence["approval"]["path"]
    approval = json.loads(approval_path.read_text(encoding="utf-8"))
    artifact = tmp_path / "invalid-oracle.dat"
    artifact.write_bytes(payload)
    reference = {"path": artifact.name, "sha256": _sha(artifact)}
    approval["oracles"][category] = reference
    evidence["runs"][-1]["oracles"][category] = reference
    _write(approval_path, approval)
    evidence["approval"]["sha256"] = _sha(approval_path)
    _write(manifest, evidence)
    with pytest.raises(RevenueForgeError, match=error):
        verify_device_first_proof(tmp_path, manifest)


PACKAGE = "com.factoryline.deviceprooffixture"
RUNNER = "android-instrumentation"
ASSERTION = "deep-link-opens-release"
TEST_NAME = "deepLinkOpensRelease"
CONTROL_TEST = "launchRendersText"
MANIFEST = f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
  package="{PACKAGE}" android:versionCode="1" android:versionName="1.0.0">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35"/>
  <application android:label="AppForge device fixture">
    <activity android:name=".Surface" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="appforge-fixture" android:host="release"/>
      </intent-filter>
    </activity>
  </application>
  <instrumentation android:name=".Probe" android:targetPackage="{PACKAGE}"/>
</manifest>
"""
SURFACE = """package com.factoryline.deviceprooffixture;
import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;
public class Surface extends Activity {
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        TextView view = new TextView(this);
        view.setId(42);
        view.setText("HOST".equals(getIntent().getData().getHost()) ? "Release" : "Route missing");
        setContentView(view);
    }
}
"""
PROBE = """package com.factoryline.deviceprooffixture;
import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.widget.TextView;
public class Probe extends Instrumentation {
    private Bundle arguments;
    public void onCreate(Bundle args) { arguments = args; start(); }
    public void onStart() {
        Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse("appforge-fixture://release/access"))
            .setPackage(getTargetContext().getPackageName())
            .addCategory(Intent.CATEGORY_BROWSABLE)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        Activity activity = startActivitySync(intent);
        Bundle result = new Bundle();
        runOnMainSync(() -> result.putString(
            "display", ((TextView) activity.findViewById(42)).getText().toString()));
        String display = result.getString("display");
        result.putString("launch-renders-text", display.isEmpty() ? "failed" : "passed");
        result.putString("deep-link-opens-release", "Release".equals(display) ? "passed" : "failed");
        result.putString("run_id", arguments.getString("run_id"));
        finish(Activity.RESULT_OK, result);
    }
}
"""


def _run(*args: Path | str) -> str:
    result = subprocess.run(
        [str(arg) for arg in args], check=True, capture_output=True, timeout=90
    )
    return result.stdout.decode("utf-8", errors="replace").strip()


def _ref(root: Path, path: Path) -> dict[str, str]:
    return {
        "path": path.relative_to(root).as_posix(),
        "sha256": sha256(path.read_bytes()).hexdigest(),
    }


def _package(root: Path, sdk: Path, key: Path, phase: str, host: str):
    directory = root / phase
    directory.mkdir()
    tools = sdk / "build-tools/35.0.0"
    android = sdk / "platforms/android-35/android.jar"
    xml, surface, probe = (
        directory / name
        for name in ("AndroidManifest.xml", "Surface.java", "Probe.java")
    )
    sources = {
        xml: MANIFEST,
        surface: SURFACE.replace('"HOST"', f'"{host}"'),
        probe: PROBE,
    }
    for path, body in sources.items():
        path.write_text(body, encoding="utf-8")
    snapshot = _write(
        directory / "sources.json", {path.name: body for path, body in sources.items()}
    )
    classes = directory / "classes"
    classes.mkdir()
    _run(
        "javac",
        "-source",
        "8",
        "-target",
        "8",
        "-cp",
        android,
        "-d",
        classes,
        surface,
        probe,
    )
    _run(
        "java",
        "-cp",
        tools / "lib/d8.jar",
        "com.android.tools.r8.D8",
        "--lib",
        android,
        "--output",
        directory,
        *sorted(classes.rglob("*.class")),
    )
    apk = directory / "fixture.apk"
    aapt = "aapt.exe" if os.name == "nt" else "aapt"
    _run(tools / aapt, "package", "-f", "-M", xml, "-I", android, "-F", apk)
    with zipfile.ZipFile(apk, "a", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.write(directory / "classes.dex", "classes.dex")
    _run(
        "java",
        "-jar",
        tools / "lib/apksigner.jar",
        "sign",
        "--ks",
        key,
        "--ks-pass",
        "pass:fixture-only",
        apk,
    )
    return snapshot, apk


def _verify_installed_apk(serial: str, expected: str) -> str:
    installed = _run("adb", "-s", serial, "shell", "pm", "path", PACKAGE)
    match = re.fullmatch(
        rf"package:(/data/app/(?:~~[\w+=-]+/)?{re.escape(PACKAGE)}-[\w+=-]+/base\.apk)",
        installed,
        re.ASCII,
    )
    if match is None:
        raise ValueError("fixture package has no single on-device APK")
    digest = _run("adb", "-s", serial, "shell", "sha256sum", match[1]).split()[0]
    if digest != expected:
        raise ValueError("on-device APK digest differs from the approved build")
    return digest


def _junit(root: Path, phase: str, name: str, *, failed: bool = False) -> dict:
    suite = ET.Element("testsuite", name=phase, tests="1")
    test = ET.SubElement(suite, "testcase", classname=f"{PACKAGE}.Probe", name=name)
    if failed:
        ET.SubElement(test, "failure", message=f"APPFORGE_ASSERTION:{ASSERTION}")
    report = root / f"{phase}-{name}.xml"
    ET.ElementTree(suite).write(report, encoding="utf-8", xml_declaration=True)
    return _ref(root, report)


def _observe(
    root: Path, phase: str, inputs: tuple[Path, Path], device: dict
) -> tuple[dict, dict]:
    source, apk = inputs
    serial = device["device_id"]
    run_id = uuid4().hex
    started_at = datetime.now(timezone.utc).isoformat()
    _run("adb", "-s", serial, "install", "-r", str(apk))
    binary = _ref(root, apk)
    installed_before = _verify_installed_apk(serial, binary["sha256"])
    output = _run(
        "adb",
        "-s",
        serial,
        "shell",
        "am",
        "instrument",
        "-w",
        "-e",
        "run_id",
        run_id,
        f"{PACKAGE}/.Probe",
    )
    installed_after = _verify_installed_apk(serial, binary["sha256"])
    transcript = root / f"{phase}-instrumentation.txt"
    transcript.write_text(output + "\n", encoding="utf-8")
    lines = set(output.splitlines())
    displays = lines & {
        "INSTRUMENTATION_RESULT: display=Release",
        "INSTRUMENTATION_RESULT: display=Route missing",
    }
    if (
        len(displays) != 1
        or f"INSTRUMENTATION_RESULT: run_id={run_id}" not in lines
        or "INSTRUMENTATION_CODE: -1" not in lines
        or "INSTRUMENTATION_RESULT: launch-renders-text=passed" not in lines
    ):
        raise ValueError(
            f"{phase} instrumentation did not return the named observation"
        )
    failed = "INSTRUMENTATION_RESULT: display=Route missing" in displays
    native = _write(
        root / f"{phase}-native.json",
        {
            "schema": ANDROID_OBSERVATION_SCHEMA,
            "run_id": run_id,
            "device_id": serial,
            "installed_before_sha256": installed_before,
            "installed_after_sha256": installed_after,
            "transcript": _ref(root, transcript),
        },
    )
    checked = {
        "phase": phase,
        "run_id": run_id,
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "returncode": int(failed),
        "source_snapshot": _ref(root, source),
        "binary": binary,
        "native_observation": _ref(root, native),
        "report": _junit(root, phase, TEST_NAME, failed=failed),
        **device,
    }
    return checked, {
        **checked,
        "returncode": 0,
        "report": _junit(root, phase, CONTROL_TEST),
    }


def _record_proof(
    root: Path, name: str, context: dict, approval_path: Path, runs: tuple
) -> dict:
    manifest = _write(
        root / f"{name}-manifest.json",
        {
            "schema": DEVICE_FIRST_PROOF_SCHEMA,
            "approval": _ref(root, approval_path),
            "runs": runs,
            **context,
        },
    )
    receipt = verify_device_first_proof(
        root, manifest, expected_sha256=_ref(root, manifest)["sha256"]
    )
    _write(root / f"{name}-receipt.json", receipt)
    return receipt


def _android_fixture_main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"emulator-\d{4,5}", args.serial):
        parser.error("--serial must name a dedicated Android emulator")
    if _run("adb", "-s", args.serial, "shell", "getprop", "sys.boot_completed") != "1":
        parser.error("the selected emulator has not finished booting")
    if _run("adb", "-s", args.serial, "shell", "pm", "list", "packages", PACKAGE):
        parser.error("the fixture package already exists on the selected emulator")
    sdk = Path(os.environ["ANDROID_HOME"]).resolve()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=False)
    key = root / "fixture.p12"
    _run(
        "keytool",
        "-genkeypair",
        "-keystore",
        key,
        "-storepass",
        "fixture-only",
        "-keyalg",
        "RSA",
        "-keysize",
        "2048",
        "-alias",
        "fixture",
        "-dname",
        "CN=AppForge emulator fixture",
        "-validity",
        "2",
    )
    baseline = _package(root, sdk, key, "baseline", "release")
    mutant = _package(root, sdk, key, "mutant", "wrong-host")
    candidate = {
        "bundle_identifier": PACKAGE,
        "version": "1.0.0",
        "build_number": "1",
        "source_commit": _run("git", "rev-parse", "HEAD"),
    }
    context = {"candidate": candidate, "platform": "android", "runner": RUNNER}
    device = {
        "device_id": args.serial,
        "device_kind": "virtual",
        "os_version": _run(
            "adb", "-s", args.serial, "shell", "getprop", "ro.build.version.release"
        ),
    }
    approval = {
        "schema": DEVICE_FIRST_PROOF_APPROVAL_SCHEMA,
        "approved_by": "AppForge emulator fixture policy",
        "approved_at": datetime.now(timezone.utc).isoformat(),
        "test_classname": f"{PACKAGE}.Probe",
        "test_name": TEST_NAME,
        "assertion": ASSERTION,
        "baseline_source_sha256": _ref(root, baseline[0])["sha256"],
        "baseline_binary_sha256": _ref(root, baseline[1])["sha256"],
        "mutant_source_sha256": _ref(root, mutant[0])["sha256"],
        "mutant_binary_sha256": _ref(root, mutant[1])["sha256"],
        **context,
    }
    deep_link = _write(root / "deep-link-approval.json", approval)
    launch_only = _write(
        root / "launch-only-approval.json",
        {**approval, "test_name": CONTROL_TEST, "assertion": "launch-renders-text"},
    )
    try:
        pairs = [
            _observe(root, phase, build, device)
            for phase, build in (
                ("baseline", baseline),
                ("mutant", mutant),
                ("restore", baseline),
            )
        ]
    finally:
        _run("adb", "-s", args.serial, "uninstall", PACKAGE)
    checked, weak = zip(*pairs, strict=True)
    reference = {**context, **device}
    receipt = _record_proof(root, "deep-link", reference, deep_link, checked)
    control = _record_proof(root, "launch-only", reference, launch_only, weak)
    print(f"Android emulator deep-link fixture: {receipt['status']}")
    print(f"Android emulator launch-only control: {control['status']}")
    return 0 if receipt["ok"] and control["status"] == "MISSED" else 1


if __name__ == "__main__":
    raise SystemExit(_android_fixture_main())


def test_daily_appforge_implicit_matrix_checks_target_head(
    tmp_path, physical_matrix, billing_policy_sha256
):
    import time
    from types import SimpleNamespace
    from factoryline.cli_first_lap import _daily_bricks

    target = tmp_path / ".factory/appforge/physical-release-matrix.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(physical_matrix.read_bytes())
    args = SimpleNamespace(
        physical_matrix=None,
        billing_policy_sha256=billing_policy_sha256,
        since="base",
        task=None,
        agent=False,
    )
    for head, blocked in [(CANDIDATE["source_commit"], False), ("b" * 40, True)]:
        report = {
            "snapshot": {"head": head, "paths": ["apps/mobile/lib/example.dart"]},
            "lanes": [],
            "actions": [],
        }
        assert (
            _daily_bricks(args, tmp_path, time.monotonic() + 80, report, []) is blocked
        )
        assert report["lanes"][0]["state"] == ("BLOCK" if blocked else "PASS")
