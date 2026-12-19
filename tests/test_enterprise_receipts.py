import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

import pytest

enterprise = pytest.importorskip("factoryline.enterprise_receipts")
from factoryline.enterprise_receipts import (  # noqa: E402
    DSSE_SCHEMA,
    REVOCATIONS_SCHEMA,
    REVOCATIONS_PAYLOAD_TYPE,
    EnterpriseReceiptError,
    canonical_json,
    generate_key_material,
    receipt_v2_from_v1,
    seal_receipt_v2,
    sign_payload,
    sign_policy_bundle,
    sign_revocations,
    verify_receipt_v2,
    verify_receipt_v2_envelope,
)


IDENTITY = (
    "https://github.com/example/factory/.github/workflows/proof.yml@refs/heads/main"
)


def test_differential_review_agreement_and_hash_binding():
    from factoryline.run_metrics import differential_review
    from factoryline.runtime_audit_common import canonical_bytes

    receipt = differential_review(
        {"vectors": [{"b": [1, None], "a": {"x": "é"}}, False]}
    )
    assert receipt["decision"] == "AGREEMENT"
    assert receipt["release_approval"] is False
    assert all(row["local_properties_and_replay"] for row in receipt["rows"])
    assert all(prop["auto_seal"] is False for prop in receipt["property_proposals"])
    digest = receipt.pop("receipt_sha256")
    assert hashlib.sha256(canonical_bytes(receipt)).hexdigest() == digest


def test_differential_review_records_smallest_external_disagreement():
    from factoryline.run_metrics import differential_review

    receipt = differential_review(
        {
            "vectors": [{"a": "large"}, 0],
            "external": {"reviewed-machine": ["wrong", "wrong"]},
        }
    )
    assert receipt["decision"] == "DISAGREEMENT"
    assert receipt["smallest_supplied_counterexample"] == 0
    observation = receipt["rows"][0]["observations"]["reviewed-machine"]
    assert observation == {"output": "wrong", "origin": "external-unverified"}


def test_differential_review_rejects_unapproved_implementation_and_nonfinite():
    from factoryline.run_metrics import BenchmarkError, differential_review

    with pytest.raises(BenchmarkError):
        differential_review({"implementations": ["powershell"], "vectors": [1]})
    with pytest.raises(BenchmarkError):
        differential_review({"vectors": [float("nan")]})


ISSUER = "https://token.actions.githubusercontent.com"


def test_require_commercial_issuer_binds_nested_content_not_key_order(monkeypatch):
    root = {"issuer": "sample", "keys": [{"id": "a", "public": "fixture"}]}
    canonical = b'{"issuer":"sample","keys":[{"id":"a","public":"fixture"}]}'
    monkeypatch.setattr(
        enterprise,
        "PINNED_COMMERCIAL_TRUST_DIGEST",
        hashlib.sha256(canonical).hexdigest(),
    )
    enterprise.require_commercial_issuer(
        {"keys": [{"public": "fixture", "id": "a"}], "issuer": "sample"}
    )
    root["keys"][0]["public"] = "different"
    for invalid in (root, None, [], "sample"):
        with pytest.raises(enterprise.CommercialEntitlementError) as error:
            enterprise.require_commercial_issuer(invalid)
        assert error.value.code == "E_TRUST_ROOT_UNPINNED"


def test_commercial_pin_matches_delivery_and_ignores_environment(monkeypatch):
    import re

    script = (
        Path(__file__).parents[1] / "deploy/entitlements/public/delivery.js"
    ).read_text(encoding="utf8")
    expected = re.search(r'const pin = "([0-9a-f]{64})";', script)[1]
    assert expected != "0" * 64
    monkeypatch.delenv("FACTORY_COMMERCIAL_TRUST_PIN", raising=False)
    monkeypatch.delenv("FACTORY_COMMERCIAL_ALLOW_UNPINNED", raising=False)
    assert enterprise.pinned_trust_root_digest() == expected
    monkeypatch.setenv("FACTORY_COMMERCIAL_TRUST_PIN", "1" * 64)
    monkeypatch.setenv("FACTORY_COMMERCIAL_ALLOW_UNPINNED", "1")
    assert enterprise.pinned_trust_root_digest() == expected
    monkeypatch.setattr(enterprise, "PINNED_COMMERCIAL_TRUST_DIGEST", "")
    assert not enterprise.pinned_trust_root_digest()


def _keys(tmp_path: Path) -> dict:
    return generate_key_material(
        out_dir=tmp_path / "keys",
        keyid="ci-main",
        identity=IDENTITY,
        issuer=ISSUER,
    )


def _receipt(*, policy_sha256: str | None = None) -> dict:
    value = {
        "schema": "factory.receipt.v2",
        "module": "factoryline",
        "stage": "verify",
        "feature": "checkout",
        "ok": True,
        "tenant_id": "example-tenant",
        "run_id": "run-001",
        "ts": "2026-07-12T00:00:00+00:00",
        "inputs": {"paths": ["src/checkout.py"]},
    }
    if policy_sha256:
        value["policy_sha256"] = policy_sha256
    return value


def _seal(
    tmp_path: Path, payload: dict | None = None, keys: dict | None = None
) -> tuple[Path, dict]:
    keys = keys or _keys(tmp_path)
    path = tmp_path / "receipt.v2.dsse.json"
    seal_receipt_v2(
        payload or _receipt(),
        private_key_path=Path(keys["private_key"]),
        keyid=keys["keyid"],
        identity=keys["identity"],
        issuer=keys["issuer"],
        out=path,
    )
    return path, keys


def _revocations_at(
    tmp_path: Path,
    keys: dict,
    generated_at: datetime,
    entries: list[dict] | None = None,
) -> Path:
    payload = {
        "schema": REVOCATIONS_SCHEMA,
        "generated_at": generated_at.isoformat(),
        "entries": entries or [],
    }
    envelope = sign_payload(
        payload,
        payload_type=REVOCATIONS_PAYLOAD_TYPE,
        private_key_path=Path(keys["private_key"]),
        keyid=keys["keyid"],
        identity=keys["identity"],
        issuer=keys["issuer"],
    )
    path = tmp_path / f"revocations-{generated_at.timestamp()}.dsse.json"
    path.write_bytes(canonical_json(envelope) + b"\n")
    return path


def test_canonical_json_and_dsse_envelope_are_stable(tmp_path):
    path, _ = _seal(tmp_path)
    envelope = json.loads(path.read_text(encoding="utf-8"))
    assert envelope["schema"] == DSSE_SCHEMA
    assert envelope["payloadType"] == "application/vnd.factory.receipt.v2+json"
    assert (
        envelope["payload_sha256"]
        == hashlib.sha256(
            base64.urlsafe_b64decode(envelope["payload"] + "==")
        ).hexdigest()
    )
    assert canonical_json({"b": 2, "a": 1}) == b'{"a":1,"b":2}'


def test_base64_decoder_accepts_standard_and_urlsafe_forms():
    assert enterprise._b64d("//8=", "payload") == b"\xff\xff"
    assert enterprise._b64d("__8", "payload") == b"\xff\xff"


def test_standard_padded_base64_envelope_verifies(tmp_path):
    path, keys = _seal(tmp_path)
    envelope = json.loads(path.read_text(encoding="utf-8"))

    payload = base64.urlsafe_b64decode(
        envelope["payload"] + "=" * (-len(envelope["payload"]) % 4)
    )
    signature_value = envelope["signatures"][0]["sig"]
    signature = base64.urlsafe_b64decode(
        signature_value + "=" * (-len(signature_value) % 4)
    )
    envelope["payload"] = base64.b64encode(payload).decode("ascii")
    envelope["signatures"][0]["sig"] = base64.b64encode(signature).decode("ascii")
    assert envelope["signatures"][0]["sig"].endswith("==")
    path.write_bytes(canonical_json(envelope) + b"\n")

    result = verify_receipt_v2(path, trust_root_path=Path(keys["trust_root"]))
    assert result["verdict"] == "VERIFIED"


def test_base64_decoder_rejects_noncanonical_pad_bits():
    with pytest.raises(EnterpriseReceiptError, match="E_INVALID_ENVELOPE"):
        enterprise._b64d("Zh", "payload")


@pytest.mark.parametrize("field", ["payload", "signature"])
def test_verification_rejects_ignored_base64_punctuation(tmp_path, field):
    path, keys = _seal(tmp_path)
    envelope = json.loads(path.read_text(encoding="utf-8"))
    if field == "payload":
        envelope["payload"] += "!!!!"
    else:
        envelope["signatures"][0]["sig"] += "!!!!"
    path.write_bytes(canonical_json(envelope) + b"\n")

    with pytest.raises(EnterpriseReceiptError, match="E_INVALID_ENVELOPE"):
        verify_receipt_v2(path, trust_root_path=Path(keys["trust_root"]))


def test_verification_rejects_duplicate_envelope_members(tmp_path):
    path, keys = _seal(tmp_path)
    encoded = canonical_json(json.loads(path.read_text(encoding="utf-8")))
    encoded = encoded.replace(
        b'"schema":"factory.dsse.envelope.v1"',
        b'"schema":"unsupported","schema":"factory.dsse.envelope.v1"',
        1,
    )
    path.write_bytes(encoded + b"\n")

    with pytest.raises(EnterpriseReceiptError, match="E_INVALID_JSON"):
        verify_receipt_v2(path, trust_root_path=Path(keys["trust_root"]))


def test_envelope_json_recursion_error_is_controlled(tmp_path):
    path = tmp_path / "deeply-nested.json"
    path.write_bytes(b"[" * 2000 + b"0" + b"]" * 2000)

    with pytest.raises(EnterpriseReceiptError, match="E_INVALID_JSON"):
        enterprise._read_json(path)


def test_signed_payload_json_recursion_error_is_controlled():
    payload = b"[" * 2000 + b"0" + b"]" * 2000

    with pytest.raises(EnterpriseReceiptError, match="E_INVALID_PAYLOAD"):
        enterprise._decode_envelope_payload(payload)


def test_verification_rejects_duplicate_members_in_signed_payload(tmp_path):
    path, keys = _seal(tmp_path)
    envelope = json.loads(path.read_text(encoding="utf-8"))
    payload_bytes = canonical_json(_receipt()).replace(
        b'"schema":"factory.receipt.v2"',
        b'"schema":"factory.receipt.v1","schema":"factory.receipt.v2"',
        1,
    )
    private_key = enterprise._load_private_key(Path(keys["private_key"]))
    signature = private_key.sign(
        enterprise.dsse_pae(envelope["payloadType"], payload_bytes)
    )
    envelope["payload"] = (
        base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode("ascii")
    )
    envelope["payload_sha256"] = hashlib.sha256(payload_bytes).hexdigest()
    envelope["signatures"][0]["sig"] = (
        base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    )
    path.write_bytes(canonical_json(envelope) + b"\n")

    with pytest.raises(EnterpriseReceiptError, match="E_INVALID_PAYLOAD"):
        verify_receipt_v2(path, trust_root_path=Path(keys["trust_root"]))


def test_valid_receipt_verifies_offline(tmp_path):
    path, keys = _seal(tmp_path)
    result = verify_receipt_v2(path, trust_root_path=Path(keys["trust_root"]))
    assert result["verdict"] == "VERIFIED"
    assert result["verification"] == "offline_dsse_ed25519"
    assert result["tenant_id"] == "example-tenant"
    assert result["revocation_status"] == "NOT_CHECKED"


def test_payload_mutation_fails_signature(tmp_path):
    path, keys = _seal(tmp_path)
    envelope = json.loads(path.read_text(encoding="utf-8"))
    payload = json.loads(base64.urlsafe_b64decode(envelope["payload"] + "=="))
    payload["ok"] = False
    raw = canonical_json(payload)
    envelope["payload"] = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    envelope["payload_sha256"] = hashlib.sha256(raw).hexdigest()
    path.write_text(json.dumps(envelope), encoding="utf-8")
    with pytest.raises(EnterpriseReceiptError, match="E_SIGNATURE_INVALID"):
        verify_receipt_v2(path, trust_root_path=Path(keys["trust_root"]))


def test_unknown_key_and_identity_mismatch_fail_closed(tmp_path):
    path, keys = _seal(tmp_path)
    root = json.loads(Path(keys["trust_root"]).read_text(encoding="utf-8"))
    root["keys"][0]["keyid"] = "different-key"
    Path(keys["trust_root"]).write_text(json.dumps(root), encoding="utf-8")
    with pytest.raises(EnterpriseReceiptError, match="E_UNKNOWN_KEY"):
        verify_receipt_v2(path, trust_root_path=Path(keys["trust_root"]))
    root["keys"][0]["keyid"] = "ci-main"
    root["keys"][0]["identity"] = "https://example.invalid/wrong"
    Path(keys["trust_root"]).write_text(json.dumps(root), encoding="utf-8")
    with pytest.raises(EnterpriseReceiptError, match="E_IDENTITY_MISMATCH"):
        verify_receipt_v2(path, trust_root_path=Path(keys["trust_root"]))


def test_policy_digest_is_bound_to_receipt(tmp_path):
    keys = _keys(tmp_path)
    policy = {"schema": "factory.policy.v1", "quality": {"min_goldens": 1.0}}
    policy_sha = hashlib.sha256(canonical_json(policy)).hexdigest()
    policy_path = tmp_path / "policy.dsse.json"
    sign_policy_bundle(
        policy,
        private_key_path=Path(keys["private_key"]),
        keyid=keys["keyid"],
        identity=keys["identity"],
        issuer=keys["issuer"],
        out=policy_path,
    )
    receipt_path, _ = _seal(tmp_path, _receipt(policy_sha256=policy_sha), keys)
    result = verify_receipt_v2(
        receipt_path,
        trust_root_path=Path(keys["trust_root"]),
        policy_bundle_path=policy_path,
    )
    assert result["policy_status"] == "VERIFIED"
    bad_receipt, _ = _seal(tmp_path, _receipt(policy_sha256="0" * 64), keys)
    with pytest.raises(EnterpriseReceiptError, match="E_POLICY_DIGEST_MISMATCH"):
        verify_receipt_v2(
            bad_receipt,
            trust_root_path=Path(keys["trust_root"]),
            policy_bundle_path=policy_path,
        )


def test_revocation_list_rejects_signer_at_receipt_time(tmp_path):
    keys = _keys(tmp_path)
    receipt_path, _ = _seal(tmp_path, _receipt(), keys)
    revocations_path = tmp_path / "revocations.dsse.json"
    sign_revocations(
        [
            {
                "keyid": keys["keyid"],
                "revoked_at": "2026-07-11T00:00:00+00:00",
                "reason": "key rotation",
            }
        ],
        private_key_path=Path(keys["private_key"]),
        keyid=keys["keyid"],
        identity=keys["identity"],
        issuer=keys["issuer"],
        out=revocations_path,
    )
    with pytest.raises(EnterpriseReceiptError, match="E_SIGNER_REVOKED"):
        verify_receipt_v2(
            receipt_path,
            trust_root_path=Path(keys["trust_root"]),
            revocations_path=revocations_path,
        )


def test_strict_verification_requires_a_revocation_snapshot(tmp_path):
    receipt_path, keys = _seal(tmp_path)
    with pytest.raises(EnterpriseReceiptError, match="E_REVOCATION_REQUIRED"):
        verify_receipt_v2(
            receipt_path,
            trust_root_path=Path(keys["trust_root"]),
            require_revocations=True,
        )


def test_strict_verification_reports_current_revocation_freshness(tmp_path):
    keys = _keys(tmp_path)
    receipt_path, _ = _seal(tmp_path, keys=keys)
    now = datetime(2026, 7, 12, 0, 0, 30, tzinfo=timezone.utc)
    revocations_path = _revocations_at(tmp_path, keys, now - timedelta(seconds=30))
    result = verify_receipt_v2(
        receipt_path,
        trust_root_path=Path(keys["trust_root"]),
        revocations_path=revocations_path,
        require_revocations=True,
        max_revocation_age_seconds=60,
        now=now,
    )
    assert result["revocation_status"] == "FRESH_CHECKED"
    assert result["revocation_freshness"] == "CURRENT"
    assert result["revocation_age_seconds"] == 30
    assert result["authority"] == "none"


@pytest.mark.parametrize(
    "generated_at, expected",
    [
        (datetime(2026, 7, 11, 22, 59, tzinfo=timezone.utc), "stale"),
        (datetime(2026, 7, 12, 0, 1, tzinfo=timezone.utc), "future"),
    ],
)
def test_strict_verification_rejects_stale_or_future_revocation_snapshot(
    tmp_path, generated_at, expected
):
    keys = _keys(tmp_path)
    receipt_path, _ = _seal(tmp_path, keys=keys)
    revocations_path = _revocations_at(tmp_path, keys, generated_at)
    with pytest.raises(EnterpriseReceiptError, match="E_REVOCATION_FRESHNESS") as error:
        verify_receipt_v2(
            receipt_path,
            trust_root_path=Path(keys["trust_root"]),
            revocations_path=revocations_path,
            require_revocations=True,
            max_revocation_age_seconds=3600,
            now=datetime(2026, 7, 12, 0, 0, tzinfo=timezone.utc),
        )
    assert expected in str(error.value)


def test_optional_revocations_are_checked_historically_but_not_claimed_current(
    tmp_path,
):
    keys = _keys(tmp_path)
    receipt_path, _ = _seal(tmp_path, keys=keys)
    revocations_path = _revocations_at(
        tmp_path, keys, datetime(2026, 1, 1, tzinfo=timezone.utc)
    )
    result = verify_receipt_v2(
        receipt_path,
        trust_root_path=Path(keys["trust_root"]),
        revocations_path=revocations_path,
        now=datetime(2026, 7, 12, tzinfo=timezone.utc),
    )
    assert result["revocation_status"] == "CHECKED"
    assert result["revocation_freshness"] == "NOT_ASSERTED"
    assert result["revocation_age_seconds"] is None


def test_malformed_revocation_entries_fail_closed(tmp_path):
    keys = _keys(tmp_path)
    receipt_path, _ = _seal(tmp_path, keys=keys)
    revocations_path = _revocations_at(
        tmp_path,
        keys,
        datetime(2026, 7, 12, tzinfo=timezone.utc),
        entries=[{"revoked_at": "not-a-timestamp"}],
    )
    with pytest.raises(EnterpriseReceiptError, match="E_INVALID_REVOCATIONS"):
        verify_receipt_v2(
            receipt_path,
            trust_root_path=Path(keys["trust_root"]),
            revocations_path=revocations_path,
            require_revocations=True,
            now=datetime(2026, 7, 12, 0, 0, tzinfo=timezone.utc),
        )


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize(
    "entry,revoked",
    [
        ({"keyid": "ci-main"}, True),
        ({"identity": IDENTITY}, True),
        ({"keyid": "other", "identity": IDENTITY}, True),
        ({"keyid": "ci-main", "identity": "other"}, True),
        ({"keyid": "other"}, False),
        ({"identity": "other"}, False),
        ({"keyid": "ci-main", "revoked_at": "2026-07-11T00:00:00Z"}, True),
        ({"keyid": "ci-main", "revoked_at": "2026-07-13T00:00:00Z"}, False),
    ],
)
def test_undated_revocations_are_unconditional_and_keep_scope_and_history(
    tmp_path, strict, entry, revoked
):
    keys = _keys(tmp_path)
    path, _ = _seal(tmp_path, keys=keys)
    now = datetime(2026, 7, 12, tzinfo=timezone.utc)
    revocations = _revocations_at(tmp_path, keys, now, [entry])
    before = revocations.read_bytes()
    if revoked:
        with pytest.raises(EnterpriseReceiptError, match="E_SIGNER_REVOKED"):
            verify_receipt_v2(
                path,
                Path(keys["trust_root"]),
                revocations_path=revocations,
                require_revocations=strict,
                now=now,
            )
    else:
        result = verify_receipt_v2(
            path,
            Path(keys["trust_root"]),
            revocations_path=revocations,
            require_revocations=strict,
            now=now,
        )
        assert result["verdict"] == "VERIFIED"
        assert result["revocation_status"] == ("FRESH_CHECKED" if strict else "CHECKED")
        assert result["authority"] == "none"
    assert revocations.read_bytes() == before


@pytest.mark.parametrize(
    "payload, expected",
    [
        (
            {"generated_at": "2026-07-12T00:00:00", "entries": []},
            "E_REVOCATION_FRESHNESS",
        ),
        (
            {
                "generated_at": "2026-07-12T00:00:00+00:00",
                "entries": [{"keyid": "ci-main", "revoked_at": "2026-07-11T00:00:00"}],
            },
            "E_INVALID_REVOCATIONS",
        ),
    ],
)
def test_revocation_timestamps_require_explicit_timezone(tmp_path, payload, expected):
    keys = _keys(tmp_path)
    receipt_path, _ = _seal(tmp_path, keys=keys)
    snapshot = {"schema": REVOCATIONS_SCHEMA, **payload}
    revocations_path = tmp_path / "naive-revocations.dsse.json"
    envelope = sign_payload(
        snapshot,
        payload_type=REVOCATIONS_PAYLOAD_TYPE,
        private_key_path=Path(keys["private_key"]),
        keyid=keys["keyid"],
        identity=keys["identity"],
        issuer=keys["issuer"],
    )
    revocations_path.write_bytes(canonical_json(envelope) + b"\n")
    with pytest.raises(EnterpriseReceiptError, match=expected):
        verify_receipt_v2(
            receipt_path,
            trust_root_path=Path(keys["trust_root"]),
            revocations_path=revocations_path,
            require_revocations=True,
            now=datetime(2026, 7, 12, 0, 0, tzinfo=timezone.utc),
        )


def test_v1_is_readable_but_not_enterprise_verified(tmp_path):
    path = tmp_path / "legacy.json"
    path.write_text(
        json.dumps({"schema": "factory.receipt.v1", "module": "hsf", "ok": True}),
        encoding="utf-8",
    )
    keys = _keys(tmp_path)
    result = verify_receipt_v2(path, trust_root_path=Path(keys["trust_root"]))
    assert result["verdict"] == "LEGACY_UNVERIFIED"


def test_only_exact_v1_schema_is_treated_as_a_legacy_receipt(tmp_path):
    path = tmp_path / "future.json"
    path.write_text(json.dumps({"schema": "factory.receipt.v10"}), encoding="utf-8")
    keys = _keys(tmp_path)

    with pytest.raises(EnterpriseReceiptError) as exc:
        verify_receipt_v2(path, trust_root_path=Path(keys["trust_root"]))

    assert exc.value.code == "E_INVALID_ENVELOPE"


def test_v1_conversion_binds_tenant(tmp_path):
    value = receipt_v2_from_v1(
        {
            "schema": "factory.receipt.v1",
            "module": "hsf",
            "stage": "compile",
            "feature": "f",
            "ok": True,
        },
        tenant_id="tenant-a",
    )
    assert value["schema"] == "factory.receipt.v2"
    assert value["tenant_id"] == "tenant-a"


def test_missing_private_key_is_closed(tmp_path):
    with pytest.raises(EnterpriseReceiptError, match="E_PRIVATE_KEY_UNAVAILABLE"):
        seal_receipt_v2(
            _receipt(),
            private_key_path=tmp_path / "missing.pem",
            keyid="k",
            identity=IDENTITY,
            issuer=ISSUER,
            out=tmp_path / "out.json",
        )


def test_cli_keygen_seal_and_verify(tmp_path, capsys):
    from factoryline.cli import main

    payload_path = tmp_path / "payload.json"
    payload_path.write_bytes(canonical_json(_receipt()) + b"\n")
    out = tmp_path / "envelope.json"
    assert (
        main(
            [
                "enterprise",
                "keygen",
                "--out-dir",
                str(tmp_path / "cli-keys"),
                "--keyid",
                "cli-key",
                "--identity",
                IDENTITY,
                "--issuer",
                ISSUER,
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "enterprise",
                "receipt-seal",
                str(payload_path),
                "--private-key",
                str(tmp_path / "cli-keys" / "cli-key.private.pem"),
                "--keyid",
                "cli-key",
                "--identity",
                IDENTITY,
                "--issuer",
                ISSUER,
                "--out",
                str(out),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "enterprise",
                "verify",
                str(out),
                "--trust-root",
                str(tmp_path / "cli-keys" / "trust-root.json"),
            ]
        )
        == 0
    )
    assert '"verdict": "VERIFIED"' in capsys.readouterr().out


def test_enterprise_workflow_uses_optional_extra_and_no_network_service():
    workflow = Path(".github/workflows/enterprise-receipts.yml").read_text(
        encoding="utf-8"
    )
    assert ".[dev,enterprise]" in workflow
    assert "offline-foundation" in workflow
    assert "tests/test_enterprise_receipts.py" in workflow


def test_verify_signed_document_binds_payload_and_rejects_tampering(tmp_path):
    from factoryline.enterprise_receipts import (
        verify_signed_document,
        RECEIPT_PAYLOAD_TYPE,
        RECEIPT_V2_SCHEMA,
    )

    path, keys = _seal(tmp_path)
    result = verify_signed_document(
        path,
        payload_type=RECEIPT_PAYLOAD_TYPE,
        schema=RECEIPT_V2_SCHEMA,
        trust_root_path=Path(keys["trust_root"]),
    )
    assert result["payload"] == _receipt()
    assert result["verification"] == "offline_dsse_ed25519"
    assert len(result["payload_sha256"]) == 64
    envelope = json.loads(path.read_text())
    envelope["payload"] = base64.urlsafe_b64encode(b"{} ").decode().rstrip("=")
    path.write_text(json.dumps(envelope))
    with pytest.raises(EnterpriseReceiptError):
        verify_signed_document(
            path,
            payload_type=RECEIPT_PAYLOAD_TYPE,
            schema=RECEIPT_V2_SCHEMA,
            trust_root_path=Path(keys["trust_root"]),
        )


def test_cli_verify_summary_is_compact_and_default_remains_full(tmp_path):
    import subprocess
    import sys

    path, keys = _seal(tmp_path)
    command = [
        sys.executable,
        "-m",
        "factoryline.cli",
        "enterprise",
        "verify",
        str(path),
        "--trust-root",
        keys["trust_root"],
    ]
    full = subprocess.run(command, capture_output=True, text=True, check=False)
    summary = subprocess.run(
        [*command, "--summary"], capture_output=True, text=True, check=False
    )
    assert full.returncode == summary.returncode == 0
    original = json.loads(full.stdout)
    compact = json.loads(summary.stdout)
    assert original == verify_receipt_v2(path, Path(keys["trust_root"]))
    assert compact == {
        "schema": original["schema"],
        "verdict": "VERIFIED",
        "verification": original["verification"],
        "path": str(path.resolve()),
    }
    assert len(summary.stdout.splitlines()) == 1
    assert len(summary.stdout) < len(full.stdout)
    assert "tenant_id" not in summary.stdout
    assert "receipt_sha256" not in summary.stdout
    assert not summary.stderr


@pytest.mark.parametrize("summary", [False, True])
@pytest.mark.parametrize(
    "failure,code",
    [
        ("signature", "E_SIGNATURE_INVALID"),
        ("trust", "E_UNKNOWN_KEY"),
        ("policy", "E_POLICY_REQUIRED"),
        ("required-revocations", "E_REVOCATION_REQUIRED"),
        ("revoked", "E_SIGNER_REVOKED"),
        ("expired-revocations", "E_REVOCATION_FRESHNESS"),
    ],
)
def test_cli_summary_preserves_verification_failures(
    tmp_path, capsys, summary, failure, code
):
    from factoryline.cli import main

    payload = _receipt(policy_sha256="0" * 64) if failure == "policy" else _receipt()
    path, keys = _seal(tmp_path, payload)
    command = ["enterprise", "verify", str(path), "--trust-root", keys["trust_root"]]
    if failure == "signature":
        envelope = json.loads(path.read_text())
        mutated = {**payload, "ok": False}
        raw = canonical_json(mutated)
        envelope["payload"] = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        envelope["payload_sha256"] = hashlib.sha256(raw).hexdigest()
        path.write_text(json.dumps(envelope), encoding="utf-8")
    elif failure == "trust":
        root = json.loads(Path(keys["trust_root"]).read_text())
        root["keys"][0]["keyid"] = "untrusted"
        Path(keys["trust_root"]).write_text(json.dumps(root), encoding="utf-8")
    elif failure == "required-revocations":
        command.append("--require-revocations")
    elif failure in {"revoked", "expired-revocations"}:
        now = datetime.now(timezone.utc)
        entries = (
            []
            if failure == "expired-revocations"
            else [{"keyid": keys["keyid"], "revoked_at": payload["ts"]}]
        )
        generated = now - timedelta(days=2) if not entries else now
        revocations = _revocations_at(tmp_path, keys, generated, entries)
        command.extend(["--revocations", str(revocations), "--require-revocations"])
    if summary:
        command.append("--summary")
    before = path.read_bytes()
    assert main(command) == 1
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert result["verdict"] == "ERROR"
    assert result["error"]["code"] == code
    assert result["error"]["message"]
    assert path.read_bytes() == before
    assert not captured.err
    if summary:
        assert result["path"] == str(path.resolve())
        assert len(captured.out.splitlines()) == 1
    else:
        assert set(result) == {"schema", "verdict", "error"}


def test_cli_summary_does_not_upgrade_legacy_evidence(tmp_path, capsys):
    from factoryline.cli import main

    path = tmp_path / "legacy.json"
    path.write_text('{"schema":"factory.receipt.v1"}', encoding="utf-8")
    assert (
        main(
            [
                "enterprise",
                "verify",
                str(path),
                "--trust-root",
                "unused.json",
                "--summary",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result == {
        "schema": "factory.enterprise.result.v1",
        "verdict": "LEGACY_UNVERIFIED",
        "path": str(path.resolve()),
    }


@pytest.mark.parametrize("command", ["receipt-seal", "policy-sign", "revocations-sign"])
@pytest.mark.parametrize(
    "bad_input", ["malformed", "duplicate", "nested-duplicate", "deep"]
)
def test_cli_rejects_ambiguous_or_unparseable_signing_input(
    tmp_path, capsys, command, bad_input
):
    from factoryline.cli import main

    raw = {
        "malformed": "{",
        "duplicate": '{"ok":false,' + json.dumps(_receipt())[1:],
        "nested-duplicate": json.dumps(_receipt()).replace(
            '"paths": ["src/checkout.py"]', '"scope":"a","scope":"b"'
        ),
        "deep": "[" * 2000 + "0" + "]" * 2000,
    }[bad_input]
    source = tmp_path / "input.json"
    source.write_text(raw, encoding="utf-8")
    out = tmp_path / "must-not-be-written.dsse.json"
    assert (
        main(
            [
                "enterprise",
                command,
                str(source),
                "--private-key",
                "unused.pem",
                "--keyid",
                "test",
                "--identity",
                IDENTITY,
                "--issuer",
                ISSUER,
                "--out",
                str(out),
            ]
        )
        == 1
    )
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert result["error"]["code"] == "E_INVALID_JSON"
    assert result["error"]["message"]
    assert result["verdict"] == "ERROR"
    assert not out.exists()
    assert not captured.err


def test_cli_revocations_sign_keeps_json_array_input(tmp_path, capsys):
    from factoryline.cli import main

    keys = _keys(tmp_path)
    source = tmp_path / "entries.json"
    source.write_text("[]", encoding="utf-8")
    out = tmp_path / "revocations.dsse.json"
    assert (
        main(
            [
                "enterprise",
                "revocations-sign",
                str(source),
                "--private-key",
                keys["private_key"],
                "--keyid",
                keys["keyid"],
                "--identity",
                keys["identity"],
                "--issuer",
                keys["issuer"],
                "--out",
                str(out),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["verdict"] == "SIGNED"
    assert json.loads(out.read_text())["payloadType"] == REVOCATIONS_PAYLOAD_TYPE


def test_mcp_receipt_uses_host_trust_root(tmp_path, monkeypatch):
    from factoryline.mcp_replay import verify_workspace_receipt

    path, keys = _seal(tmp_path)
    monkeypatch.delenv("FACTORY_MCP_RECEIPT_TRUST_ROOT", raising=False)
    assert verify_workspace_receipt(tmp_path, path.name)["status"] == "UNTRUSTED"
    monkeypatch.setenv("FACTORY_MCP_RECEIPT_TRUST_ROOT", keys["trust_root"])
    result = verify_workspace_receipt(tmp_path, path.name)
    assert result["status"] == "VERIFIED" and result["verified"]
    envelope = json.loads(path.read_text(encoding="utf-8"))
    envelope["signatures"][0]["sig"] = "A" * 86
    path.write_text(json.dumps(envelope), encoding="utf-8")
    assert verify_workspace_receipt(tmp_path, path.name)["status"] == "INVALID"


def test_verify_receipt_v2_envelope_rechecks_already_read_bytes(tmp_path):
    path, keys = _seal(tmp_path)
    trust = Path(keys["trust_root"])
    expected = verify_receipt_v2(path, trust_root_path=trust)
    envelope = json.loads(path.read_text(encoding="utf-8"))
    path.unlink()
    assert verify_receipt_v2_envelope(envelope, trust) == expected
    envelope["signatures"][0]["sig"] = "A" * 86
    with pytest.raises(EnterpriseReceiptError):
        verify_receipt_v2_envelope(envelope, trust)
