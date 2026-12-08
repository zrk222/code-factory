"""Tests for the Code Factory Stripe launch (2027-01-02).

Covers the launch policy, the scan gate (Basic: 2 full security scans a
month; paid seat: 100), the launch-default mode, seat-subject resolution,
the Stripe webhook signature and event mapping, and the license-key
activation round-trip against a local entitlement-service server.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from factoryline import enterprise_enforcement as cp
from factoryline.commercial_launch import (
    effective_commercial_mode,
    resolve_commercial_subject,
)
from factoryline.commercial_scans import admit_scan, scan_policy, settle_scan
from factoryline.enterprise_enforcement import CommercialAdmissionError
from factoryline.enterprise_ops import UsageLedger
from factoryline.enterprise_receipts import (
    generate_key_material,
    verify_entitlement_envelope,
)
from factoryline.entitlement_service import (
    EntitlementHTTPServer,
    ServiceConfig,
    ServiceState,
    activate_with_license_key,
    handle_stripe_event,
    verify_stripe_signature,
)

ROOT = Path(__file__).resolve().parents[1]
LAUNCH_T0 = datetime(2027, 2, 10, 12, 0, tzinfo=timezone.utc)
LAUNCH_PERIOD = "2027-02"


def _launch_policy_file(tmp_path, **allowance_overrides):
    raw = json.loads(json.dumps(cp.DEFAULT_POLICY))
    raw["allowances"].update(allowance_overrides)
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


def _scan_env(monkeypatch, tmp_path, **allowance_overrides):
    policy_path = _launch_policy_file(tmp_path, **allowance_overrides)
    monkeypatch.setenv("FACTORY_COMMERCIAL_HOME", str(tmp_path))
    monkeypatch.setenv("FACTORY_COMMERCIAL_MODE", "enforce")
    monkeypatch.setenv("FACTORY_COMMERCIAL_POLICY", str(policy_path))
    monkeypatch.setenv("FACTORY_COMMERCIAL_SUBJECT", "rick")
    return policy_path


def test_launch_policy_document_is_valid_and_priced():
    raw = json.loads((ROOT / "commercial-policy.v1.json").read_text(encoding="utf-8"))
    policy = cp.parse_policy(raw)
    assert policy.revision == "2026-12-08-stripe-launch"
    assert policy.activation is True
    assert policy.prelaunch_free_until.isoformat() == "2027-01-02"
    assert policy.seat_monthly_price == pytest.approx(12.95)
    assert raw["pricing"]["payment_provider"] == "stripe"
    assert policy.free_monthly_workflows == 5
    assert policy.paid_monthly_workflows == 100
    assert policy.free_monthly_scans == 2
    assert policy.paid_monthly_scans == 100


def test_scan_policy_derives_from_the_policy_document():
    policy = scan_policy()
    assert policy.free_monthly_workflows == 2
    assert policy.paid_monthly_workflows == 100
    assert policy.repair_reruns_per_workflow == 0
    custom = cp.parse_policy(
        dict(
            cp.DEFAULT_POLICY,
            allowances=dict(
                cp.DEFAULT_POLICY["allowances"],
                free_monthly_scans=5,
                paid_monthly_scans=50,
            ),
        )
    )
    derived = scan_policy(custom)
    assert derived.free_monthly_workflows == 5
    assert derived.paid_monthly_workflows == 50


def test_effective_mode_derives_from_policy_when_env_is_unset():
    assert (
        effective_commercial_mode(
            policy=cp.default_policy(),
            now=datetime(2027, 2, 15, tzinfo=timezone.utc),
            env={},
        )
        == "enforce"
    )
    assert (
        effective_commercial_mode(
            policy=cp.default_policy(),
            now=datetime(2026, 12, 8, tzinfo=timezone.utc),
            env={},
        )
        == "off"
    )
    inactive = cp.parse_policy(dict(cp.DEFAULT_POLICY, activation=False))
    assert (
        effective_commercial_mode(
            policy=inactive,
            now=datetime(2027, 2, 15, tzinfo=timezone.utc),
            env={},
        )
        == "off"
    )
    assert (
        effective_commercial_mode(env={"FACTORY_COMMERCIAL_MODE": "shadow"}) == "shadow"
    )
    assert (
        effective_commercial_mode(env={"FACTORY_COMMERCIAL_MODE": "bogus"}) == "off"
    )


def test_subject_resolution_prefers_env_then_git_then_login(monkeypatch):
    assert (
        resolve_commercial_subject(env={"FACTORY_COMMERCIAL_SUBJECT": "  rick@example.com "})
        == "rick@example.com"
    )

    class _Proc:
        returncode = 0
        stdout = "git-user@example.com\n"

    monkeypatch.setattr(
        "factoryline.commercial_launch.subprocess.run", lambda *a, **k: _Proc()
    )
    assert resolve_commercial_subject(env={}) == "git-user@example.com"

    def _boom(*a, **k):
        raise OSError("no git")

    monkeypatch.setattr("factoryline.commercial_launch.subprocess.run", _boom)
    import getpass

    assert resolve_commercial_subject(env={}) == getpass.getuser()


def _freeze_scan_clock(monkeypatch):
    """Run the scan path on the launch-era clock (2027-02-10)."""

    class _FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return LAUNCH_T0

    monkeypatch.setattr("factoryline.commercial_scans.datetime", _FrozenDatetime)


def test_scan_gate_allows_two_free_scans_then_refuses(monkeypatch, tmp_path):
    _scan_env(monkeypatch, tmp_path)
    _freeze_scan_clock(monkeypatch)
    root_a = tmp_path / "a"
    root_b = tmp_path / "b"
    root_c = tmp_path / "c"
    for root in (root_a, root_b, root_c):
        root.mkdir()
    for root in (root_a, root_b):
        admission = admit_scan(
            subject="rick", root=root, staged=False, deep=True,
            version="0.53.0", now=LAUNCH_T0,
        )
        assert admission is not None
        settle_scan(admission, outcome="completed")
    scan_state = UsageLedger(tmp_path / "scans").load(LAUNCH_T0)
    assert scan_state.used("rick", LAUNCH_PERIOD) == 2
    # scans never touch the workflow ledger
    assert UsageLedger(tmp_path).load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 0
    with pytest.raises(CommercialAdmissionError) as exc:
        admit_scan(
            subject="rick", root=root_c, staged=False, deep=True,
            version="0.53.0", now=LAUNCH_T0,
        )
    assert exc.value.code == "E_COMMERCIAL_UPGRADE_REQUIRED"
    assert "full security scans" in exc.value.message
    assert "full security scans" in exc.value.decision.reason


def test_scan_gate_tool_error_releases_and_idempotent_retry_replays(
    monkeypatch, tmp_path
):
    _scan_env(monkeypatch, tmp_path)
    _freeze_scan_clock(monkeypatch)
    root = tmp_path / "a"
    root.mkdir()
    first = admit_scan(
        subject="rick", root=root, staged=False, deep=True,
        version="0.53.0", now=LAUNCH_T0,
    )
    settle_scan(first, outcome="tool_error")
    assert UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 0
    second = admit_scan(
        subject="rick", root=root, staged=False, deep=True,
        version="0.53.0", now=LAUNCH_T0,
    )
    assert second.reservation.reservation_id == first.reservation.reservation_id
    settle_scan(second, outcome="completed")
    assert UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 1
    replay = admit_scan(
        subject="rick", root=root, staged=False, deep=True,
        version="0.53.0", now=LAUNCH_T0,
    )
    assert replay.reservation.reservation_id == first.reservation.reservation_id
    settle_scan(replay, outcome="completed")
    assert UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 1


def test_scan_gate_rolls_over_to_a_fresh_month(monkeypatch, tmp_path):
    _scan_env(monkeypatch, tmp_path)
    _freeze_scan_clock(monkeypatch)
    march = datetime(2027, 3, 1, 12, 0, tzinfo=timezone.utc)
    for index in (1, 2):
        root = tmp_path / f"r{index}"
        root.mkdir()
        admission = admit_scan(
            subject="rick", root=root, staged=False, deep=True,
            version="0.53.0", now=LAUNCH_T0,
        )
        settle_scan(admission, outcome="completed")
    assert UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 2
    root = tmp_path / "r3"
    root.mkdir()
    admission = admit_scan(
        subject="rick", root=root, staged=False, deep=True,
        version="0.53.0", now=march,
    )
    assert admission is not None
    settle_scan(admission, outcome="completed")
    assert UsageLedger(tmp_path / "scans").load(march).used("rick", "2027-03") == 1


def test_run_scan_refuses_before_dispatch_when_over_allowance(
    monkeypatch, tmp_path, capsys
):
    _scan_env(monkeypatch, tmp_path, free_monthly_scans=0)
    _freeze_scan_clock(monkeypatch)
    from factoryline import cli_first_lap

    calls = {"scans": 0}

    def _fake_scan(args):
        calls["scans"] += 1
        return {"schema": "factory.repo-scan.v1", "state": "PASS", "verdict": "PASS"}

    monkeypatch.setattr(cli_first_lap, "_workspace_scan", _fake_scan)
    args = argparse.Namespace(
        output_contract=False,
        pre_commit_config=False,
        root=str(tmp_path),
        staged=False,
        deep=True,
        sarif=False,
        json=True,
        require_complete=False,
        max_files=None,
        worker_config=None,
        check_deps=False,
        no_fast_checks=True,
    )
    assert cli_first_lap._run_scan(args) == 2
    assert calls["scans"] == 0
    assert "scan refused" in capsys.readouterr().err


def test_run_scan_counts_a_completed_scan_and_releases_a_tool_error(
    monkeypatch, tmp_path
):
    _scan_env(monkeypatch, tmp_path)
    _freeze_scan_clock(monkeypatch)
    from factoryline import cli_first_lap

    def _fake_scan(args):
        return {"schema": "factory.repo-scan.v1", "state": "PASS", "verdict": "PASS"}

    monkeypatch.setattr(cli_first_lap, "_workspace_scan", _fake_scan)
    args = argparse.Namespace(
        output_contract=False,
        pre_commit_config=False,
        root=str(tmp_path),
        staged=False,
        deep=True,
        sarif=False,
        json=True,
        require_complete=False,
        max_files=None,
        worker_config=None,
        check_deps=False,
        no_fast_checks=True,
    )
    assert cli_first_lap._run_scan(args) == 0
    assert UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 1

    def _boom(args):
        raise ValueError("boom")

    monkeypatch.setattr(cli_first_lap, "_workspace_scan", _boom)
    assert cli_first_lap._run_scan(args) == 2
    # the completed scan counted once; the tool error released its reservation
    assert UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 1


def test_stripe_signature_verification():
    secret = "whsec-test"
    payload = b'{"id": "evt_1", "type": "checkout.session.completed"}'
    timestamp = int(time.time())
    signed = f"{timestamp}.".encode("ascii") + payload
    signature = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    header = f"t={timestamp},v1={signature}"
    assert verify_stripe_signature(
        payload=payload, signature_header=header, secret=secret, now=float(timestamp)
    )
    assert verify_stripe_signature(
        payload=payload,
        signature_header=f"t={timestamp},v1=deadbeef,v1={signature}",
        secret=secret,
        now=float(timestamp),
    )
    assert not verify_stripe_signature(
        payload=b'{"id": "evt_2"}',
        signature_header=header,
        secret=secret,
        now=float(timestamp),
    )
    assert not verify_stripe_signature(
        payload=payload, signature_header=header, secret="whsec-wrong",
        now=float(timestamp),
    )
    assert not verify_stripe_signature(
        payload=payload, signature_header=header, secret=secret,
        now=float(timestamp) + 400,
    )
    assert not verify_stripe_signature(
        payload=payload, signature_header="", secret=secret, now=float(timestamp)
    )


def _service_config(tmp_path):
    material = generate_key_material(
        out_dir=tmp_path / "keys",
        keyid="launch-test",
        identity="launch-issuer",
        issuer="factoryline",
    )
    return ServiceConfig(
        signing_key_path=Path(material["private_key"]),
        keyid=material["keyid"],
        identity=material["identity"],
        issuer=material["issuer"],
        covered_min="0.52.0",
        covered_max="0.59.9",
        state_path=tmp_path / "service-state.json",
        webhook_secret="whsec-test",
    ), material


def _checkout_event(customer="cus_1", subject="rick@example.com"):
    return {
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": customer,
                "metadata": {"seat_subject": subject},
                "customer_details": {"email": subject},
            }
        },
    }


def _subscription_event(customer="cus_1", status="active", sub_id="sub_1"):
    return {
        "type": f"customer.subscription.{'created' if status == 'active' else 'updated'}",
        "data": {
            "object": {
                "id": sub_id,
                "customer": customer,
                "status": status,
                "current_period_start": 1790000000,
                "current_period_end": 1792592000,
                "items": {"data": [{"quantity": 2}]},
            }
        },
    }


def test_stripe_events_issue_and_revoke_entitlements(tmp_path):
    config, _material = _service_config(tmp_path)
    state = ServiceState(config.state_path)
    state.load()
    outcome = handle_stripe_event(_checkout_event(), config=config, state=state)
    assert outcome["handled"] is True
    assert outcome["license_key_issued"] is True
    assert state.subject_for("cus_1") == "rick@example.com"
    outcome = handle_stripe_event(
        _subscription_event(), config=config, state=state
    )
    assert outcome["handled"] is True
    envelope = state.entitlement_for("cus_1")
    assert envelope is not None
    entitlement = verify_entitlement_envelope(
        envelope, trust_root=config.effective_trust_root()
    )
    assert entitlement.subject == "rick@example.com"
    assert entitlement.seats == 2
    assert entitlement.covers(
        subject="rick@example.com",
        product="code-factory",
        version="0.53.0",
        now=datetime.fromtimestamp(1790000000 + 86400, tz=timezone.utc),
    )
    # a past-due update does not issue a new entitlement
    outcome = handle_stripe_event(
        _subscription_event(status="past_due"), config=config, state=state
    )
    assert outcome["handled"] is False
    assert state.entitlement_for("cus_1") is not None
    # deletion revokes the stored entitlement
    outcome = handle_stripe_event(
        {
            "type": "customer.subscription.deleted",
            "data": {"object": {"id": "sub_1", "customer": "cus_1"}},
        },
        config=config,
        state=state,
    )
    assert outcome["handled"] is True
    assert outcome["revoked"] is True
    assert state.entitlement_for("cus_1") is None
    # payment failures and unknown events are ignored, not retried
    assert handle_stripe_event(
        {"type": "invoice.payment_failed", "data": {"object": {}}},
        config=config,
        state=state,
    )["handled"] is False
    assert handle_stripe_event(
        {"type": "customer.updated", "data": {"object": {}}},
        config=config,
        state=state,
    )["handled"] is False
    # a subscription with no known subject issues nothing
    assert handle_stripe_event(
        _subscription_event(customer="cus_unknown"),
        config=config,
        state=state,
    )["handled"] is False


def test_license_key_activation_round_trip(monkeypatch, tmp_path):
    config, _material = _service_config(tmp_path)
    state = ServiceState(config.state_path)
    state.load()
    handle_stripe_event(_checkout_event(), config=config, state=state)
    handle_stripe_event(_subscription_event(), config=config, state=state)
    stored = json.loads(config.state_path.read_text(encoding="utf-8"))
    license_key = next(iter(stored["license_keys"]))
    config.port = 0
    server = EntitlementHTTPServer(config)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        url = f"http://127.0.0.1:{port}"
        payload = activate_with_license_key(service_url=url, license_key=license_key)
        entitlement = verify_entitlement_envelope(
            payload["envelope"], trust_root=payload["trust_root"]
        )
        assert entitlement.subject == "rick@example.com"
        import httpx

        with pytest.raises(httpx.HTTPStatusError):
            activate_with_license_key(service_url=url, license_key="nope")
    finally:
        server.shutdown()
        server.server_close()

    # the same key activates through the CLI and imports the entitlement
    monkeypatch.setenv("FACTORY_COMMERCIAL_HOME", str(tmp_path))
    from factoryline.cli_enterprise import run_commercial

    config.port = 0
    server = EntitlementHTTPServer(config)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        args = argparse.Namespace(
            commercial_cmd="activate",
            license_key=license_key,
            service_url=f"http://127.0.0.1:{port}",
        )
        assert run_commercial(args) == 0
    finally:
        server.shutdown()
        server.server_close()
    from factoryline.enterprise_receipts import load_entitlements

    loaded = load_entitlements(tmp_path)
    assert len(loaded) == 1
    assert loaded[0].subject == "rick@example.com"
    key_path = tmp_path / "license-key"
    assert key_path.exists()
    assert (key_path.stat().st_mode & 0o777) == 0o600
