from __future__ import annotations
import builtins
import errno
import hashlib
import json
import subprocess
import sys
import struct
import zlib
from pathlib import Path
import pytest
import factoryline.appforge_submission_assurance as assurance_module
from factoryline import contract
from factoryline.app_review_gate import RULES, verify_app_review_readiness
from factoryline.appforge_store_media import verify_store_media
from factoryline.appforge_submission_assurance import (
    _pdf,
    submission_assurance_projection,
    verify_submission_assurance,
)
from factoryline.appforge_quality_audit import (
    CONDITIONAL_CHECKS,
    DESIGN_CHECKS,
    STACK_CHECKS,
    verify_quality_audit,
)
from factoryline.revenueforge import RevenueForgeError
from factoryline.oracle_firewall import capture_intent_handoff, seal_oracle_contract
from factoryline.saas_proof import verify_saas_proof
from factoryline.saas_proof import _sha as _receipt_sha
from factoryline.appforge_native_surface import verify_native_surface
from factoryline.appforge_native_surface import (
    create_surface_matrix,
    surface_matrix_projection,
)
from factoryline.cli import main
from test_appforge_native_surface import _candidate, _contract, _evidence, _source

CANDIDATE = {
    "bundle_identifier": "com.example.assured",
    "version": "2.0.0",
    "build_number": "200",
    "source_commit": "b" * 40,
}


def _dossier_binding(root, path):
    return {
        "path": path.relative_to(root).as_posix(),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def _dossier_input(root, candidate, *, proof_path=None, previous=None):
    binaries = {"android": "e" * 64}
    lanes = {
        name: {
            "state": "missing",
            "candidate": candidate,
            "binaries": binaries,
            "artifact": None,
        }
        for name in assurance_module._DOSSIER_LANES
    }
    if proof_path:
        lanes["first_proof"].update(
            state="ready", artifact=_dossier_binding(root, proof_path)
        )
    return {
        "schema": assurance_module.DOSSIER_INPUT_SCHEMA,
        "candidate": candidate,
        "binaries": binaries,
        "lanes": lanes,
        "previous": _dossier_binding(root, previous) if previous else None,
    }


def test_dossier_rechecks_trusted_root_and_tracks_prior_ready_regression(
    tmp_path, capsys
):
    from factoryline import compat_sha

    proof = {
        "schema": "factory.first-proof.native.v1",
        "status": "CAUGHT",
        "candidate": CANDIDATE,
    }
    proof_path = _write(
        tmp_path / "proof.json", {**proof, "receipt_sha256": compat_sha(proof)}
    )
    old_input = _write(
        tmp_path / "previous-input.json",
        _dossier_input(tmp_path, CANDIDATE, proof_path=proof_path),
    )
    old = tmp_path / "previous.json"
    initial = assurance_module.appforge_dossier(tmp_path, old_input, out=old)
    assert initial["lanes"]["first_proof"]["state"] == "ready"
    candidate = {**CANDIDATE, "version": "2.1.0", "build_number": "201"}
    current_input = _write(
        tmp_path / "dossier-input.json",
        _dossier_input(tmp_path, candidate, previous=old),
    )
    current = tmp_path / "dossier.json"
    sealed = assurance_module.appforge_dossier(tmp_path, current_input, out=current)
    assert sealed["previous_root_sha256"] == initial["root_sha256"]
    assert sealed["regressions"] == ["first_proof"]
    assert (
        main(
            [
                "appforge",
                "dossier",
                str(current),
                "--root",
                str(tmp_path),
                "--expected-root",
                sealed["root_sha256"],
                "--json",
            ]
        )
        == 1
    )
    replay = json.loads(capsys.readouterr().out)
    assert replay["marker"] == "APPFORGE_DOSSIER_REVIEW_REQUIRED"
    assert replay["verification"] == "trusted_merkle_root"
    with pytest.raises(RevenueForgeError, match="independently trusted Merkle root"):
        assurance_module.appforge_dossier(tmp_path, current, expected_root="0" * 64)
    with pytest.raises(RevenueForgeError, match="verified Sigstore signature"):
        assurance_module.appforge_dossier(
            tmp_path,
            current,
            cert_identity="release@example.invalid",
            cert_oidc_issuer="https://issuer.example.invalid",
        )
    _write(old, {"unexpected": "changed"})
    with pytest.raises(RevenueForgeError, match="committed bytes"):
        assurance_module.appforge_dossier(
            tmp_path, current, expected_root=sealed["root_sha256"]
        )


def test_ready_dossier_verifies_after_relocation(tmp_path, capsys):
    import shutil

    from factoryline import compat_sha
    from factoryline.appforge_mobile_evidence import verify_mobile_evidence
    from factoryline.cli_studio import _run_decisions
    from factoryline.release_contract import _sha as policy_sha
    from factoryline.specforge_promotion import _sha as spec_sha
    from factoryline.studio import _decisions_in_force
    from test_appforge_mobile_evidence import (
        CANDIDATE as MOBILE,
        _mobile_release_workflow_fixture,
    )
    from test_continuation import _release_contract_fixture

    if shutil.which("hsf") is None:
        pytest.skip("native HSF is required to compile the dossier fixture")
    root = tmp_path / "publisher"
    root.mkdir()
    candidate, contract, evidence, _ = _mobile_release_workflow_fixture(root)
    mobile = Path(".factory/appforge/mobile-evidence.json")
    assert verify_mobile_evidence(root, candidate, contract, evidence, mobile)["ok"]
    policy, raw = _release_contract_fixture(
        root, "mobile-release", ["appforge:mobile-evidence"]
    )
    raw.pop("policy_digest")
    raw.update(
        candidate={
            "source_commit": MOBILE["source_commit"],
            "source_version": MOBILE["version"],
        },
        evidence={"appforge:mobile-evidence": mobile.as_posix()},
    )
    _write(policy, {**raw, "policy_digest": policy_sha(raw)})
    demo = Path(__file__).resolve().parents[1] / "examples/decision-tables"
    shutil.copytree(demo, root / "examples/decision-tables")
    assert _run_decisions(root, None) == 0
    capsys.readouterr()
    hsf = _decisions_in_force(root)[0]
    spec = json.loads((root / "spec.json").read_bytes())
    proof = {"schema": "factory.first-proof.native.v1", "status": "CAUGHT"}
    saas = {
        "schema": assurance_module.SAAS_PROOF_SCHEMA,
        "verdict": "verified",
        "release_candidate": MOBILE,
    }
    lane_paths = {
        "mobile": root / mobile,
        "release_contract": policy,
        "hsf": root / hsf["receipt"],
        "specline": root / "spec.json",
        "forgeline": _write(
            root / "forge.json",
            {
                "schema": "factory.forgeline.delivery-state.v1",
                "state": "verified",
                "intent_sha256": spec_sha(spec["intent"]),
                "gates": dict.fromkeys(spec["required_gates"], True),
            },
        ),
        "first_proof": _write(
            root / "proof.json", {**proof, "receipt_sha256": compat_sha(proof)}
        ),
        "saas": _write(
            root / "saas.json", {**saas, "receipt_sha256": _receipt_sha(saas)}
        ),
        "prestige": _write(
            root / "design.json",
            {
                "schema": "factory.prestige-workflow.v1",
                "passed": True,
                "findings": [],
                "source_challenge": {"passed": True},
            },
        ),
        "factoryline_sarif": _write(
            root / "audit.sarif",
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Code Factory"}},
                        "properties": {"state": "PASS", "verdict": "PASS"},
                        "invocations": [{"executionSuccessful": True}],
                        "results": [],
                    }
                ],
            },
        ),
    }
    binaries = {"android": _dossier_binding(root, root / "release.apk")["sha256"]}
    draft = _dossier_input(root, MOBILE)
    draft.update(
        binaries=binaries,
        lanes={
            name: {
                "candidate": MOBILE,
                "binaries": binaries,
                "state": "ready",
                "artifact": _dossier_binding(root, path),
            }
            for name, path in lane_paths.items()
        },
    )
    _write(root / "input.json", draft)
    sealed = assurance_module.appforge_dossier(
        root, Path("input.json"), out=Path("dossier.json")
    )
    assert not sealed["ok"]
    assert sealed["lanes"]["prestige"]["state"] == "blocked"
    relocated = tmp_path / "recipient"
    shutil.copytree(root, relocated)
    checked = assurance_module.appforge_dossier(
        relocated, Path("dossier.json"), expected_root=sealed["root_sha256"]
    )
    assert checked["marker"] == "APPFORGE_DOSSIER_REVIEW_REQUIRED"
    (relocated / "release.apk").write_bytes(b"tampered")
    with pytest.raises(RevenueForgeError, match="evidence or continuity differs"):
        assurance_module.appforge_dossier(
            relocated, Path("dossier.json"), expected_root=sealed["root_sha256"]
        )


def _prestige_packet_inputs(root, binaries):
    design = _write(
        root / "compiled-design.json",
        {
            "schema": "factory.appforge.design-director.v1",
            "marker": "APPFORGE_DESIGN_CONTRACT_COMPILED",
            "brief_sha256": "e" * 64,
            "prestige_selected_rules": ["reduce-motion"],
        },
    )
    binding = {
        "candidate": CANDIDATE,
        "binaries": binaries,
        "design_contract_sha256": _sha(design),
    }
    capture = _write(
        root / "native-motion-export.json", {"event": "reduce motion enabled"}
    )
    observation = _write(
        root / "motion.json",
        {
            "schema": assurance_module.MOBILE_PRESTIGE_OBSERVATION_SCHEMA,
            **binding,
            "rule": "reduce-motion",
            "status": "Pass",
            "artifact": _dossier_binding(root, capture),
        },
    )
    report = {
        "schema": assurance_module.MOBILE_PRESTIGE_SCHEMA,
        **binding,
        "user_design_input_sha256": "e" * 64,
        "selected_rules": ["reduce-motion"],
        "rules": {
            "reduce-motion": {
                "status": "Pass",
                "evidence": _dossier_binding(root, observation),
            }
        },
    }
    return design, observation, report


def test_submission_packet_replays_store_quality_privacy_and_matrix(
    tmp_path, monkeypatch
):
    from factoryline import appforge_device_reality, appforge_mobile_evidence

    _quality(tmp_path)
    _media(tmp_path)
    binaries = {"ios": "a" * 64, "android": "b" * 64}
    for name in ("media-contract.json", "media-evidence.json"):
        path = tmp_path / name
        _write(path, {**json.loads(path.read_bytes()), "intent_sha256": "e" * 64})
    for name in ("media-evidence.json", "quality-evidence.json"):
        path = tmp_path / name
        _write(path, {**json.loads(path.read_bytes()), "binaries": binaries})
    design, _, report = _prestige_packet_inputs(tmp_path, binaries)
    prestige = _write(tmp_path / "prestige.json", report)
    privacy = _write(
        tmp_path / "mobile.json",
        {
            "receipt_sha256": "c" * 64,
            "reports": [
                {
                    "platforms": [name],
                    "binary_sha256": pin,
                    "artifact_binding": "VERIFIED_ARTIFACT_BINDING",
                }
                for name, pin in binaries.items()
            ],
        },
    )
    matrix = _write(tmp_path / "matrix.json", {"test": "matrix fixture"})
    monkeypatch.setattr(
        appforge_mobile_evidence,
        "_bound_contract",
        lambda *_: {
            "candidate_reports_required": True,
            "user_design_input_sha256": "e" * 64,
        },
    )
    monkeypatch.setattr(
        appforge_mobile_evidence,
        "verify_mobile_evidence_receipt",
        lambda *_: {
            "ok": True,
            "candidate": CANDIDATE,
            "receipt_sha256": "c" * 64,
        },
    )
    matrix_result = {
        "ok": True,
        "candidate": CANDIDATE,
        "matrix_sha256": _sha(matrix),
        "receipt_sha256": "d" * 64,
        "platforms": {name: {"artifact_sha256": pin} for name, pin in binaries.items()},
    }
    monkeypatch.setattr(
        appforge_device_reality,
        "verify_physical_release_matrix",
        lambda *_, **__: matrix_result,
    )
    paths = {
        "design": design,
        "prestige": prestige,
        "privacy": privacy,
        "matrix": matrix,
        "store_contract": tmp_path / "media-contract.json",
        "store_evidence": tmp_path / "media-evidence.json",
        "quality_contract": tmp_path / "quality-contract.json",
        "quality_evidence": tmp_path / "quality-evidence.json",
    }
    manifest = _write(
        tmp_path / "packet-input.json",
        {
            "schema": assurance_module.SUBMISSION_PACKET_INPUT_SCHEMA,
            "candidate": CANDIDATE,
            "binaries": binaries,
            "billing_policy_sha256": None,
            "evidence": {
                name: _dossier_binding(tmp_path, path) for name, path in paths.items()
            },
        },
    )
    out = Path("packet.json")
    seal = assurance_module.appforge_submission_packet(tmp_path, manifest, out=out)
    assert seal["design_sha256"] == _sha(design)
    assert seal["authority"]["submission"] is False
    pin = seal["root_sha256"]
    original = (tmp_path / out).read_bytes()
    verified = assurance_module.appforge_submission_packet(
        tmp_path, out, expected_root=pin
    )
    assert verified["marker"] == "APPFORGE_SUBMISSION_PACKET_VERIFIED"
    assert (tmp_path / out).read_bytes() == original
    with pytest.raises(RevenueForgeError, match="independently trusted"):
        assurance_module.appforge_submission_packet(tmp_path, out)
    draft = _dossier_input(tmp_path, CANDIDATE)
    draft["binaries"] = binaries
    for lane in draft["lanes"].values():
        lane["binaries"] = binaries
    draft["lanes"]["prestige"].update(
        state="ready", artifact=_dossier_binding(tmp_path, prestige)
    )
    draft["submission_packet"] = {
        **_dossier_binding(tmp_path, tmp_path / out),
        "expected_root": pin,
    }
    dossier_input = _write(tmp_path / "dossier-input.json", draft)
    dossier_path = Path("dossier.json")
    dossier = assurance_module.appforge_dossier(
        tmp_path, dossier_input, out=dossier_path
    )
    assert not dossier["ok"] and dossier["lanes"]["prestige"]["state"] == "ready"
    replay = assurance_module.appforge_dossier(
        tmp_path, dossier_path, expected_root=dossier["root_sha256"]
    )
    assert replay["lanes"]["prestige"]["state"] == "ready"
    matrix_result["platforms"]["ios"]["artifact_sha256"] = "f" * 64
    with pytest.raises(RevenueForgeError, match="exact platform binaries"):
        assurance_module.appforge_submission_packet(tmp_path, out, expected_root=pin)
    matrix_result["platforms"]["ios"]["artifact_sha256"] = binaries["ios"]
    quality_artifact = next((tmp_path / "quality-artifacts").iterdir())
    content = quality_artifact.read_bytes()
    quality_artifact.write_bytes(b"stale")
    with pytest.raises(RevenueForgeError, match="quality gate did not pass"):
        assurance_module.appforge_submission_packet(tmp_path, out, expected_root=pin)
    quality_artifact.write_bytes(content)
    (tmp_path / "media" / "launch.png").write_bytes(b"stale")
    with pytest.raises(RevenueForgeError, match="store gate did not pass"):
        assurance_module.appforge_submission_packet(tmp_path, out, expected_root=pin)


def test_mobile_prestige_requires_passing_observation_or_current_trusted_waiver(
    tmp_path,
):
    from factoryline.enterprise_receipts import generate_key_material, sign_payload

    pytest.importorskip("cryptography")
    binaries = {"ios": "a" * 64, "android": "b" * 64}
    design, observation, report = _prestige_packet_inputs(tmp_path, binaries)
    compiled = json.loads(design.read_bytes())
    verify = assurance_module._verify_mobile_prestige
    rule = report["rules"]["reduce-motion"]
    original = json.loads(observation.read_bytes())
    _write(observation, {**original, "status": "Fail"})
    rule["evidence"] = _dossier_binding(tmp_path, observation)
    with pytest.raises(RevenueForgeError, match="observation does not pass"):
        verify(tmp_path, report, compiled, _sha(design), CANDIDATE, binaries, None)
    keys = tmp_path / "keys"
    generate_key_material(
        out_dir=keys, keyid="approver", identity="qa", issuer="offline"
    )
    trust_path = keys / "trust-root.json"
    trust = json.loads(trust_path.read_bytes())
    trust["keys"][0]["roles"] = ["prestige_waiver_approver"]
    _write(trust_path, trust)
    report["waiver_trust_root"] = _dossier_binding(tmp_path, trust_path)
    waiver = {
        "schema": assurance_module.PRESTIGE_WAIVER_SCHEMA,
        "candidate": CANDIDATE,
        "binaries": binaries,
        "design_contract_sha256": _sha(design),
        "rule": "reduce-motion",
        "evidence": rule["evidence"],
        "issued_at": "2020-01-01T00:00:00Z",
        "expires_at": "2099-01-01T00:00:00Z",
        "reason": "Approved for the fixed demonstration build.",
    }
    rule["status"] = "Waived"
    for expiry, rejection in (
        (waiver["expires_at"], None),
        (waiver["issued_at"], "current"),
    ):
        signed = sign_payload(
            {**waiver, "expires_at": expiry},
            payload_type=assurance_module.PRESTIGE_WAIVER_TYPE,
            private_key_path=keys / "approver.private.pem",
            keyid="approver",
            identity="qa",
            issuer="offline",
        )
        rule["waiver"] = _dossier_binding(
            tmp_path, _write(tmp_path / "waiver.json", signed)
        )
        with pytest.raises(RevenueForgeError, match="independently pinned"):
            verify(
                tmp_path, report, compiled, _sha(design), CANDIDATE, binaries, "0" * 64
            )
        if rejection:
            with pytest.raises(RevenueForgeError, match=rejection):
                verify(
                    tmp_path,
                    report,
                    compiled,
                    _sha(design),
                    CANDIDATE,
                    binaries,
                    _sha(trust_path),
                )
        else:
            audit = verify(
                tmp_path,
                report,
                compiled,
                _sha(design),
                CANDIDATE,
                binaries,
                _sha(trust_path),
            )
            assert audit["reduce-motion"] == {
                "signer": "qa",
                "issuer": "offline",
                "reason": waiver["reason"],
                "issued_at": waiver["issued_at"],
                "expires_at": expiry,
                "payload_sha256": signed["payload_sha256"],
            }


def test_appforge_outcomes_retain_unobserved_rows_and_rejection_misses(tmp_path):
    positive, missed, pending = "a" * 64, "b" * 64, "c" * 64
    plan = _write(
        tmp_path / "plan.json",
        {
            "schema": assurance_module.OUTCOME_PLAN_SCHEMA,
            "predictions": {positive: True, missed: False, pending: True},
        },
    )
    digest = _dossier_binding(tmp_path, plan)["sha256"]
    labels = _write(
        tmp_path / "labels.json",
        {
            "schema": assurance_module.OUTCOME_LABELS_SCHEMA,
            "plan_sha256": digest,
            "outcomes": {
                key: {"consent": True, "outcome": "rejected", "guidelines": ["2.1"]}
                for key in (positive, missed)
            },
        },
    )
    result = assurance_module.evaluate_appforge_outcomes(tmp_path, plan, labels, digest)
    assert result["registered"] == 3 and result["unobserved"] == 1
    assert result["recall"] == {"numerator": 1, "denominator": 2}
    assert result["missed_dossier_roots"] == [missed]
    with pytest.raises(RevenueForgeError, match="preregistered bytes"):
        assurance_module.evaluate_appforge_outcomes(tmp_path, plan, labels, "0" * 64)


AGENT = {
    "schema": "factory.agent-identity.v1",
    "subject": "assurance-owner",
    "provider": "local",
    "model": "declared-model",
}


def _write(path: Path, value: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _png(
    path: Path, width: int, height: int, *, color_type: int = 2, seed: bytes = b"\x00"
) -> Path:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
        )

    channels = 4 if color_type == 6 else 3
    raw = b"\x00" + (seed * width * channels)
    value = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value)
    return path


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_submission_assurance_core_imports_without_pdf_extra() -> None:
    script = """
import builtins
original = builtins.__import__
def guarded(name, *args, **kwargs):
    if name == 'reportlab' or name.startswith('reportlab.'):
        raise ImportError('blocked optional dependency')
    return original(name, *args, **kwargs)
builtins.__import__ = guarded
import factoryline.appforge_submission_assurance
"""
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr


def test_pdf_generation_reports_actionable_missing_extra(
    tmp_path: Path, monkeypatch
) -> None:
    original = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name == "reportlab" or name.startswith("reportlab."):
            raise ImportError("blocked optional dependency")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded)
    with pytest.raises(RevenueForgeError) as error:
        _pdf(tmp_path / "dossier.pdf", {})
    assert error.value.code == "APPFORGE_ASSURANCE_PDF_DEPENDENCY_MISSING"
    assert "factoryline-code-factory[pdf]" in str(error.value)


def _app_review(tmp_path: Path) -> Path:
    conditional = [key for key, _, mode, _, _ in RULES if mode == "conditional"]
    applicability = {
        key: {
            "status": "required",
            "reviewed_by": "Release Owner",
            "rationale": "This capability is present in the reviewed candidate.",
        }
        for key in conditional
    }
    contract = _write(
        tmp_path / "review-contract.json",
        {"candidate": CANDIDATE, "applicability": applicability},
    )
    evidence = _write(
        tmp_path / "review-evidence.json",
        {"candidate": CANDIDATE, "checks": {key: True for key, _, _, _, _ in RULES}},
    )
    verify_app_review_readiness(
        tmp_path, contract, evidence, Path(".factory/appforge/app-review.json")
    )
    return tmp_path / ".factory/appforge/app-review.json"


def _media(tmp_path: Path) -> Path:
    first, second = (
        _png(tmp_path / "media" / "launch.png", 10, 20),
        _png(tmp_path / "media" / "value.png", 10, 20, seed=b"\x01"),
    )
    intent = "a" * 64
    contract = _write(
        tmp_path / "media-contract.json",
        {
            "schema": "factory.appforge.store-media-contract.v1",
            "candidate": CANDIDATE,
            "intent_sha256": intent,
            "require_no_alpha": True,
            "media_sets": [
                {
                    "id": "iphone",
                    "min_count": 2,
                    "max_count": 2,
                    "accepted_dimensions": [{"width": 10, "height": 20}],
                    "required_journeys": ["launch", "value"],
                    "allowed_capture_sources": ["physical_device"],
                }
            ],
        },
    )
    evidence = _write(
        tmp_path / "media-evidence.json",
        {
            "schema": "factory.appforge.store-media-evidence.v1",
            "candidate": CANDIDATE,
            "intent_sha256": intent,
            "review": {
                "representative_confirmed_by": "Design Owner",
                "storyboard_confirmed_by": "Product Owner",
                "confirmed_at": "2026-08-31T12:00:00Z",
            },
            "captures": [
                {
                    "id": "launch",
                    "set_id": "iphone",
                    "path": "media/launch.png",
                    "sha256": _sha(first),
                    "route": "/",
                    "journey": "launch",
                    "capture_source": "physical_device",
                },
                {
                    "id": "value",
                    "set_id": "iphone",
                    "path": "media/value.png",
                    "sha256": _sha(second),
                    "route": "/value",
                    "journey": "value",
                    "capture_source": "physical_device",
                },
            ],
        },
    )
    verify_store_media(
        tmp_path, contract, evidence, Path(".factory/appforge/store-media.json")
    )
    return tmp_path / ".factory/appforge/store-media.json"


def test_completed_fastlane_return_replays_exact_store_media(tmp_path):
    from factoryline.appforge_eas import PROVIDER_RETURN_SCHEMA, verify_provider_return
    from factoryline.appforge_evidence_kit import CANDIDATE_SCHEMA
    from factoryline.appforge_fastlane_capture import create_fastlane_capture_contract
    from factoryline.revenueforge import RevenueForgeError
    from test_appforge_fastlane_capture import (
        _contract as capture_contract,
        _fastlane_sources,
        _receipts as capture_receipts,
        _sha as capture_hash,
    )

    _media(tmp_path)
    candidate = _write(
        tmp_path / "candidate.json",
        {"schema": CANDIDATE_SCHEMA, "candidate": CANDIDATE},
    )
    matrix, story, _ = capture_receipts(tmp_path, CANDIDATE)
    scenes = [
        {"set_id": "iphone", "capture_id": name, "journey": name}
        for name in ("launch", "value")
    ]
    story_content = json.loads(story.read_bytes())
    story_content["scenes"] = scenes
    story_content.pop("receipt_sha256")
    _write(story, {**story_content, "receipt_sha256": capture_hash(story_content)})
    _fastlane_sources(tmp_path, ["01-Launch", "02-Value"])
    sealed = tmp_path / "fastlane-return-preflight.json"
    preflight = create_fastlane_capture_contract(
        tmp_path,
        candidate,
        matrix,
        story,
        capture_contract(tmp_path, CANDIDATE, matrix, story, scenes),
        sealed,
    )
    binary = tmp_path / "app.ipa"
    binary.write_bytes(b"fixture build")

    def ref(path):
        return {"path": path.relative_to(tmp_path).as_posix(), "sha256": _sha(path)}

    returned = _write(
        tmp_path / "return.json",
        {
            "schema": PROVIDER_RETURN_SCHEMA,
            "candidate": CANDIDATE,
            "provider": "fastlane",
            "platform": "ios",
            "status": "completed",
            "run_id": "fixture-fastlane",
            "preflight_sha256": _sha(sealed),
            "identity": {"capture_mode": preflight["capture_mode"]},
            "binary": ref(binary),
            "artifacts": {
                "media_contract": ref(tmp_path / "media-contract.json"),
                "media_evidence": ref(tmp_path / "media-evidence.json"),
            },
        },
    )

    def check():
        return verify_provider_return(
            tmp_path,
            CANDIDATE,
            "fastlane:ios",
            ref(sealed),
            ref(returned),
            verified={},
            binaries={"ios": _sha(binary)},
        )

    assert check()["state"] == "BOUND"
    (tmp_path / "media/value.png").write_bytes(b"changed")
    with pytest.raises(RevenueForgeError, match="exact Fastlane scene set"):
        check()


def _saas(tmp_path: Path) -> Path:
    types = [
        "auth_success",
        "authorization_bound",
        "checkout_completed",
        "webhook_verified",
        "entitlement_granted",
        "feature_access",
    ]
    events = [
        {
            "id": f"e{index}",
            "provider_event_id": f"provider-{index}",
            "sequence": index,
            "type": event_type,
            "subject": "user",
            "tenant": "tenant",
            "role": "member",
            "sku": "pro",
            "entitlement": "pro",
            "verified": True,
            "issuer": "https://issuer.example"
            if event_type == "auth_success"
            else None,
            "audience": "app" if event_type == "auth_success" else None,
            "token_active": True if event_type == "auth_success" else None,
        }
        for index, event_type in enumerate(types, 1)
    ]
    contract = _write(
        tmp_path / "saas-contract.json",
        {
            "schema": "factory.saas-proof.contract.v1",
            "app_id": "assured",
            "release_candidate": CANDIDATE,
            "provider": {
                "name": "oidc",
                "protocol": "oidc",
                "flow": "authorization_code_pkce",
                "issuer": "https://issuer.example",
                "audience": "app",
                "pkce_required": True,
                "claims": {"subject": "sub", "tenant": "tenant", "roles": "roles"},
            },
            "promises": [{"id": "pro", "sku": "pro", "entitlement": "pro"}],
        },
    )
    evidence = _write(
        tmp_path / "saas-evidence.json",
        {
            "schema": "factory.saas-proof.evidence.v1",
            "app_id": "assured",
            "build_id": "200",
            "release_candidate": CANDIDATE,
            "events": events,
        },
    )
    verify_saas_proof(
        tmp_path, contract, evidence, Path(".factory/saas-proof/latest.json")
    )
    return tmp_path / ".factory/saas-proof/latest.json"


def _assurance_contract(tmp_path: Path) -> Path:
    authority = _oracle_authority(tmp_path)
    return _write(
        tmp_path / "assurance-contract.json",
        {
            "schema": "factory.appforge.submission-assurance-contract.v1",
            "candidate": CANDIDATE,
            "reviewer_packet": {
                "support_url": "https://example.com/support",
                "privacy_url": "https://example.com/privacy",
                "review_notes_sha256": "c" * 64,
                "reviewer_access_instructions_sha256": "d" * 64,
                "approved_by": "Release Owner",
                "approved_at": "2026-08-31T12:00:00Z",
            },
            "oracle_authority": {
                "required": True,
                "path": authority.relative_to(tmp_path).as_posix(),
            },
        },
    )


def _oracle_authority(tmp_path: Path) -> Path:
    intent = tmp_path / "original-intent.md"
    policy = tmp_path / "sources" / "apple-policy.md"
    intent.write_text(
        "The app must restore eligible subscriptions safely.", encoding="utf-8"
    )
    policy.parent.mkdir(parents=True, exist_ok=True)
    policy.write_text("Trusted policy snapshot.", encoding="utf-8")
    handoff = capture_intent_handoff(
        tmp_path,
        intent,
        AGENT,
        "appforge-assurance",
        Path(".factory/oracles/handoffs/appforge-assurance.json"),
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
        tmp_path / "oracle-contract-input.json",
        {
            "schema": "factory.oracle-contract-input.v1",
            "id": "appforge-assurance",
            "version": 1,
            "approved_by": "Release Owner",
            "approval_rationale": "The owner reviewed policy, intent, and the submission candidate.",
            "scope_paths": ["."],
            "handoff": handoff["path"],
            "sources": [
                {
                    "id": "apple-policy",
                    "origin": "trusted_source",
                    "path": "sources/apple-policy.md",
                }
            ],
            "requirements": [rule("restore", "Restore works for an eligible user.")],
            "forbidden_behaviors": [
                rule("double-charge", "Restore does not create another charge.")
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
                    "id": "offline",
                    "statement": "Offline recovery needs future review.",
                    "origin": "human_confirmed",
                    "effect": "advisory",
                    "source_id": "original-intent",
                    "critical": False,
                }
            ],
            "negative_cases": [rule("expired", "Expired access cannot restore.")],
            "invariants": [rule("candidate", "Evidence stays candidate-bound.")],
            "tests": [
                rule(
                    "restore-test",
                    "Restore test fails if expired access is accepted.",
                    path="tests/test_restore.py",
                )
            ],
        },
    )
    sealed = seal_oracle_contract(
        tmp_path, contract, Path(".factory/oracles/contracts/appforge-assurance.json")
    )
    return _write(
        tmp_path / "oracle-authority.json",
        {
            "schema": "factory.appforge.oracle-authority.v1",
            "contract_path": sealed["path"],
            "candidate": CANDIDATE,
            "policy_sources": [{"source_id": "apple-policy"}],
            "human_reviewer": "Release Owner",
        },
    )


def _quality(tmp_path: Path) -> Path:
    intent = "e" * 64
    contract = _write(
        tmp_path / "quality-contract.json",
        {
            "schema": "factory.appforge.quality-audit-contract.v1",
            "candidate": CANDIDATE,
            "user_design_input_sha256": intent,
            "conditional": {
                check: {
                    "status": "required",
                    "reviewed_by": "Release Owner",
                    "rationale": "The reviewed candidate includes subscriptions and restoration.",
                }
                for check in CONDITIONAL_CHECKS
            },
        },
    )
    checks = []
    for index, check_id in enumerate(
        (*DESIGN_CHECKS, *STACK_CHECKS, *CONDITIONAL_CHECKS)
    ):
        artifact = tmp_path / "quality-artifacts" / f"{index:02d}-{check_id}.txt"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text(f"passed {check_id}\n", encoding="utf-8")
        checks.append(
            {
                "id": check_id,
                "status": "passed",
                "artifact_path": artifact.relative_to(tmp_path).as_posix(),
                "artifact_sha256": _sha(artifact),
                "performed_by": "Release Owner",
                "performed_at": "2026-08-31T12:00:00Z",
            }
        )
    evidence = _write(
        tmp_path / "quality-evidence.json",
        {
            "schema": "factory.appforge.quality-audit-evidence.v1",
            "candidate": CANDIDATE,
            "user_design_input_sha256": intent,
            "design_review": {
                "reviewed_by": "Design Owner",
                "reviewed_at": "2026-08-31T12:00:00Z",
                "user_design_input_considered": True,
                "storyboard_sha256": "f" * 64,
            },
            "checks": checks,
        },
    )
    verify_quality_audit(
        tmp_path, contract, evidence, Path(".factory/appforge/quality-audit.json")
    )
    return tmp_path / ".factory/appforge/quality-audit.json"


def _disable_hard_links(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(*_args: object) -> None:
        raise OSError(errno.ENOTSUP, "hard links are unavailable")

    monkeypatch.setattr(contract.os, "link", unavailable)


@pytest.mark.parametrize("hard_links", [True, False])
def test_submission_dossier_only_emits_markdown_and_pdf_after_all_build_bound_gates_pass(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    hard_links: bool,
) -> None:
    if not hard_links:
        _disable_hard_links(monkeypatch)
    receipt = verify_submission_assurance(
        tmp_path,
        _assurance_contract(tmp_path),
        _app_review(tmp_path),
        _media(tmp_path),
        _saas(tmp_path),
        _quality(tmp_path),
        Path(".factory/appforge/submission-assurance.json"),
        Path(".factory/appforge/reports"),
    )
    assert receipt["marker"] == "APPFORGE_SUBMISSION_DOSSIER_READY"
    assert receipt["ok"] is True
    assert len(receipt["audit"]) == 5
    markdown = tmp_path / receipt["reports"]["markdown"]
    pdf = tmp_path / receipt["reports"]["pdf"]
    assert "Audited and passed" in markdown.read_text(encoding="utf-8")
    assert CANDIDATE["bundle_identifier"] in markdown.read_text(encoding="utf-8")
    assert pdf.read_bytes().startswith(b"%PDF-")
    saved = json.loads((tmp_path / receipt["path"]).read_bytes())
    assurance_module.verify_current_submission_assurance(tmp_path, saved, CANDIDATE)


def test_report_failure_cannot_unlock_rehearsal_and_can_retry_same_paths(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    from test_appforge_release_rehearsal import _profile
    from factoryline.appforge_evidence_kit import CANDIDATE_SCHEMA

    dossier = Path(".factory/appforge/submission-assurance.json")
    reports = Path(".factory/appforge/reports")
    quality = _quality(tmp_path)
    candidate = _write(
        tmp_path / "candidate.json",
        {"schema": CANDIDATE_SCHEMA, "candidate": CANDIDATE},
    )
    profile = _profile(tmp_path, CANDIDATE)
    assure = [
        "revenue",
        "submission-assurance",
        "--root",
        str(tmp_path),
        "--contract",
        str(_assurance_contract(tmp_path)),
        "--app-review",
        str(_app_review(tmp_path)),
        "--store-media",
        str(_media(tmp_path)),
        "--saas-proof",
        str(_saas(tmp_path)),
        "--quality-audit",
        str(quality),
        "--out",
        str(dossier),
        "--report-dir",
        str(reports),
        "--json",
    ]
    rehearse = [
        "revenue",
        "appforge-rehearse",
        "--root",
        str(tmp_path),
        "--candidate",
        str(candidate),
        "--submission-assurance",
        str(dossier),
        "--profile",
        str(profile),
        "--json",
    ]
    status = ["revenue", "appforge-status", "--root", str(tmp_path), "--json"]

    def fail_pdf(path: Path, _receipt: dict) -> None:
        path.write_bytes(b"interrupted")
        raise OSError("simulated PDF render failure")

    with monkeypatch.context() as patch:
        patch.setattr(assurance_module, "_pdf", fail_pdf)
        assert main(assure) == 2
        assert "simulated PDF render failure" in capsys.readouterr().err
    assert not (tmp_path / dossier).exists()
    assert not list((tmp_path / reports).glob("*"))
    assert main(rehearse) == 2
    capsys.readouterr()

    assert main(assure) == 0
    ready = json.loads(capsys.readouterr().out)
    assert ready["marker"] == "APPFORGE_SUBMISSION_DOSSIER_READY"
    assert len(ready["reports"]) == 2
    assert main(status) == 0
    assert json.loads(capsys.readouterr().out)["submission_assurance"]["latest"]["ok"]

    original = quality.read_bytes()
    failed = json.loads(original)
    failed.update(marker="APPFORGE_QUALITY_AUDIT_BLOCKED", ok=False)
    failed.pop("receipt_sha256")
    _write(quality, {**failed, "receipt_sha256": _receipt_sha(failed)})
    assert main(rehearse) == 2
    error = json.loads(capsys.readouterr().err)
    assert "UX, accessibility, and full-stack audit" in error["message"]
    assert "submission-assurance" in error["message"]
    assert main(status) == 0
    stale = json.loads(capsys.readouterr().out)["submission_assurance"]
    assert stale["latest"] is None
    assert (
        "UX, accessibility, and full-stack audit"
        in stale["blockers"][str(dossier.as_posix())]
    )

    quality.write_bytes(original)
    assert main(rehearse) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["external_ready_count"] == 0
    assert result["authority"]["execution"] is False
    assert main(status) == 0
    assert (
        json.loads(capsys.readouterr().out)["release_rehearsal"]["current_count"] == 1
    )

    (tmp_path / ready["reports"]["pdf"]).unlink()
    assert main(status) == 0
    projections = json.loads(capsys.readouterr().out)
    assert (
        "PDF report"
        in projections["submission_assurance"]["blockers"][dossier.as_posix()]
    )
    assert projections["release_rehearsal"]["current_count"] == 0
    assert main(rehearse) == 2
    assert "PDF report" in json.loads(capsys.readouterr().err)["message"]

    replacement = dossier.with_name("submission-assurance-retry.json")
    assure[assure.index("--out") + 1] = str(replacement)
    assure[assure.index("--report-dir") + 1] = str(reports / "retry")
    assert main(assure) == 0
    capsys.readouterr()
    assert main(status) == 0
    assert (
        json.loads(capsys.readouterr().out)["submission_assurance"]["latest"]["path"]
        == replacement.as_posix()
    )


@pytest.mark.parametrize("hard_links", [True, False])
def test_submission_dossier_blocks_candidate_mismatch_without_emitting_final_reports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    hard_links: bool,
) -> None:
    if not hard_links:
        _disable_hard_links(monkeypatch)
    saas = _saas(tmp_path)
    value = json.loads(saas.read_text(encoding="utf-8"))
    value["release_candidate"]["build_number"] = "wrong"
    value["receipt_sha256"] = _receipt_sha(
        {key: item for key, item in value.items() if key != "receipt_sha256"}
    )
    saas.write_text(json.dumps(value), encoding="utf-8")
    receipt = verify_submission_assurance(
        tmp_path,
        _assurance_contract(tmp_path),
        _app_review(tmp_path),
        _media(tmp_path),
        saas,
        _quality(tmp_path),
        Path(".factory/appforge/submission-assurance.json"),
        Path(".factory/appforge/reports"),
    )
    assert receipt["marker"] == "APPFORGE_SUBMISSION_DOSSIER_BLOCKED"
    assert receipt["ok"] is False
    assert any(
        item["code"] == "APPFORGE_ASSURANCE_CANDIDATE_MISMATCH"
        for item in receipt["findings"]
    )
    assert not (tmp_path / ".factory/appforge/reports").exists()


def test_portable_publication_does_not_replace_an_existing_receipt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _disable_hard_links(monkeypatch)
    target = tmp_path / "receipt.json"
    target.write_bytes(b"existing dossier")
    with pytest.raises(RevenueForgeError) as error:
        assurance_module._atomic_json(target, {"ok": True}, exclusive=True)
    assert error.value.code == "APPFORGE_ASSURANCE_OUTPUT_EXISTS"
    assert target.read_bytes() == b"existing dossier"
    assert list(tmp_path.iterdir()) == [target]


def test_submission_dossier_fails_closed_when_the_contract_requires_oracle_authority(
    tmp_path: Path,
) -> None:
    contract = _assurance_contract(tmp_path)
    payload = json.loads(contract.read_text(encoding="utf-8"))
    payload["oracle_authority"] = {
        "required": True,
        "path": "missing-oracle-authority.json",
    }
    contract.write_text(json.dumps(payload), encoding="utf-8")

    receipt = verify_submission_assurance(
        tmp_path,
        contract,
        _app_review(tmp_path),
        _media(tmp_path),
        _saas(tmp_path),
        _quality(tmp_path),
        Path(".factory/appforge/submission-assurance.json"),
        Path(".factory/appforge/reports"),
    )

    assert receipt["ok"] is False
    assert receipt["marker"] == "APPFORGE_SUBMISSION_DOSSIER_BLOCKED"
    assert any(item["gate"] == "Oracle authority" for item in receipt["findings"])
    assert any(
        item["code"] == "APPFORGE_ORACLE_INPUT_UNAVAILABLE"
        for item in receipt["findings"]
    )


def test_submission_dossier_binds_each_audit_digest_to_its_referenced_receipt(
    tmp_path: Path,
) -> None:
    contract = _assurance_contract(tmp_path)
    payload = json.loads(contract.read_text(encoding="utf-8"))
    contract.write_text(json.dumps(payload), encoding="utf-8")

    receipt = verify_submission_assurance(
        tmp_path,
        contract,
        _app_review(tmp_path),
        _media(tmp_path),
        _saas(tmp_path),
        _quality(tmp_path),
        Path(".factory/appforge/submission-assurance.json"),
        Path(".factory/appforge/reports"),
    )

    assert receipt["ok"] is True
    for item in receipt["audit"]:
        evidence = json.loads(
            (tmp_path / item["receipt_path"]).read_text(encoding="utf-8")
        )
        assert evidence["receipt_sha256"] == item["receipt_sha256"]
    oracle = receipt["oracle_authority"]
    oracle_audit = next(
        item for item in receipt["audit"] if item["name"] == "Oracle authority"
    )
    assert oracle_audit["receipt_path"] == oracle["path"]
    assert oracle_audit["receipt_sha256"] == oracle["receipt_sha256"]
    assert oracle["path"] != oracle["source_path"]
    assert (
        oracle["source_sha256"]
        == hashlib.sha256((tmp_path / oracle["source_path"]).read_bytes()).hexdigest()
    )


def test_store_media_rejects_truncated_or_alpha_pngs(tmp_path: Path) -> None:
    valid = _media(tmp_path)
    assert json.loads(valid.read_text(encoding="utf-8"))["ok"] is True
    alpha = _png(tmp_path / "media" / "alpha.png", 10, 20, color_type=6)
    evidence = json.loads(
        (tmp_path / "media-evidence.json").read_text(encoding="utf-8")
    )
    evidence["captures"][0].update({"path": "media/alpha.png", "sha256": _sha(alpha)})
    _write(tmp_path / "alpha-evidence.json", evidence)
    receipt = verify_store_media(
        tmp_path,
        tmp_path / "media-contract.json",
        tmp_path / "alpha-evidence.json",
        Path(".factory/appforge/alpha.json"),
    )
    assert receipt["ok"] is False
    assert any(
        item["code"] == "APPFORGE_MEDIA_ALPHA_REJECTED" for item in receipt["findings"]
    )


def test_store_media_hash_and_metadata_share_one_bounded_file_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from factoryline import appforge_store_media

    _media(tmp_path)
    reads: list[Path] = []
    original = Path.open

    def count_reads(path, mode="r", *args, **kwargs):
        if path.suffix == ".png" and mode == "rb":
            reads.append(path)
        return original(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", count_reads)
    contract = tmp_path / "media-contract.json"
    evidence = tmp_path / "media-evidence.json"
    ready = verify_store_media(
        tmp_path, contract, evidence, Path("verified-media.json")
    )
    assert ready["ok"] is True
    assert len(reads) == len(set(reads)) == 2

    monkeypatch.setattr(appforge_store_media, "MAX_MEDIA_BYTES", 8)
    blocked = verify_store_media(
        tmp_path, contract, evidence, Path("oversize-media.json")
    )
    assert blocked["ok"] is False
    assert any(
        item["code"] == "APPFORGE_MEDIA_FILE_TOO_LARGE" for item in blocked["findings"]
    )


def test_quality_audit_rejects_missing_user_design_confirmation_and_unbound_artifact(
    tmp_path: Path,
) -> None:
    _quality(tmp_path)
    evidence_path = tmp_path / "quality-evidence.json"
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    evidence["design_review"]["user_design_input_considered"] = False
    evidence["checks"][0]["artifact_sha256"] = "0" * 64
    _write(tmp_path / "quality-invalid-evidence.json", evidence)
    receipt = verify_quality_audit(
        tmp_path,
        tmp_path / "quality-contract.json",
        tmp_path / "quality-invalid-evidence.json",
        Path(".factory/appforge/quality-invalid.json"),
    )
    destination = tmp_path / ".factory/appforge/quality-invalid.json"
    assert destination.is_file()
    assert receipt["path"] == destination.relative_to(tmp_path).as_posix()
    saved = json.loads(destination.read_text(encoding="utf-8"))
    assert {**saved, "path": receipt["path"]} == receipt
    assert (
        verify_quality_audit(
            tmp_path,
            tmp_path / "quality-contract.json",
            tmp_path / "quality-invalid-evidence.json",
            None,
        )
        == saved
    )
    assert receipt["marker"] == "APPFORGE_QUALITY_AUDIT_BLOCKED"
    assert {item["code"] for item in receipt["findings"]} >= {
        "APPFORGE_QUALITY_USER_DESIGN_UNCONFIRMED",
        "APPFORGE_QUALITY_ARTIFACT_HASH_MISMATCH",
    }


def test_submission_projection_fails_closed_on_non_object_receipt(
    tmp_path: Path,
) -> None:
    path = tmp_path / ".factory" / "appforge" / "submission-assurance-malformed.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("[]", encoding="utf-8")

    projection = submission_assurance_projection(tmp_path)

    assert projection["latest"] is None
    assert projection["invalid_count"] == 1
    assert projection["marker"] == "APPFORGE_SUBMISSION_ASSURANCE_REVIEW_REQUIRED"


def test_surface_matrix_expands_the_exact_ready_native_surface_receipt(
    tmp_path: Path, capsys
) -> None:
    candidate = _candidate(tmp_path)
    source = _source(tmp_path)
    contract = _contract(tmp_path, source)
    evidence = _evidence(tmp_path, contract)
    verify_native_surface(
        tmp_path,
        candidate,
        contract,
        evidence,
        Path(".factory/appforge/native-surface.json"),
    )

    receipt = create_surface_matrix(
        tmp_path,
        candidate,
        Path(".factory/appforge/native-surface.json"),
        Path(".factory/appforge/surface-matrix.json"),
    )

    assert receipt["marker"] == "APPFORGE_SURFACE_MATRIX_WRITTEN"
    assert {item["configuration"] for item in receipt["scenarios"]} >= {
        "Split View / compact width",
        "Dynamic Type accessibility size",
        "VoiceOver",
    }
    assert all(
        item["required_evidence"] == "supervised physical-device capture"
        for item in receipt["scenarios"]
    )
    assert receipt["authority"]["device_access"] is False
    assert surface_matrix_projection(tmp_path)["current_count"] == 1
    assert (
        main(
            [
                "revenue",
                "appforge-surface-matrix",
                "--root",
                str(tmp_path),
                "--candidate",
                "candidate.json",
                "--native-surface",
                ".factory/appforge/native-surface.json",
                "--out",
                ".factory/appforge/cli-surface-matrix.json",
                "--json",
            ]
        )
        == 0
    )
    assert "APPFORGE_SURFACE_MATRIX_WRITTEN" in capsys.readouterr().out


def test_surface_matrix_rejects_unsealed_or_mismatched_native_surface(
    tmp_path: Path,
) -> None:
    candidate = _candidate(tmp_path)
    bad = tmp_path / "native.json"
    bad.write_text(
        json.dumps(
            {
                "schema": "factory.appforge.native-surface-receipt.v1",
                "marker": "APPFORGE_NATIVE_SURFACE_READY",
                "candidate": {},
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(RevenueForgeError, match="hash-valid, ready"):
        create_surface_matrix(
            tmp_path, candidate, bad, Path(".factory/appforge/surface-matrix.json")
        )


def test_surface_matrix_projection_excludes_tampered_receipt(tmp_path: Path) -> None:
    directory = tmp_path / ".factory" / "appforge"
    directory.mkdir(parents=True)
    (directory / "surface-matrix.json").write_text(
        json.dumps(
            {
                "schema": "factory.appforge.surface-matrix-receipt.v1",
                "receipt_sha256": "0" * 64,
            }
        ),
        encoding="utf-8",
    )
    projection = surface_matrix_projection(tmp_path)
    assert projection["current_count"] == 0
    assert projection["invalid_count"] == 1
