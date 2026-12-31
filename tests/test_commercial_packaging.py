from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import time
from factoryline.entitlement_http_server import BILLING_TABLE, checked_connection
from factoryline.cli_bootstrap import (
    apply_launch_default_mode,
    effective_commercial_mode,
    resolve_commercial_subject,
)
from factoryline.cli_enterprise import (
    EntitlementHTTPServer,
    ServiceConfig,
    ServiceState,
    activate_with_license_key,
    handle_stripe_event,
    verify_stripe_signature,
)
from factoryline.enterprise_enforcement import admit_scan, scan_policy, settle_scan
import json
from pathlib import Path
from datetime import datetime, timezone
import pytest
from factoryline import enterprise_enforcement as cp
from datetime import timedelta
import multiprocessing
import os
import subprocess
import sys
import threading
from factoryline.enterprise_ops import (
    COMPLETED,
    REJECTED,
    TOOL_ERROR,
    CommercialUsageError,
    UsageLedger,
)
from factoryline.enterprise_receipts import (
    CommercialEntitlementError,
    covering_entitlement,
    import_entitlement,
    load_entitlements,
    sign_entitlement,
    verify_entitlement_envelope,
    version_in_range,
)
from factoryline.enterprise_receipts import generate_key_material
from factoryline.enterprise_enforcement import (
    CommercialAdmissionError,
    CommercialGate,
)
from factoryline.enterprise_enforcement import (
    commercial_mode,
    load_configured_policy,
    load_policy,
    default_policy,
)
from factoryline.enterprise_ops import default_home, LedgerState, Reservation
from factoryline.enterprise_receipts import entitlement_from_payload
from factoryline.cli_enterprise import add_commercial_parser, run_commercial
import argparse
import factoryline.release_candidate as candidate
from scripts import check_package_contents as contents
from scripts import prepare_release_contract
from test_adoption_guide import _intake
from test_supply_chain import _manifest, _write_zip
from factoryline import __version__
from factoryline.cli import (
    _interactive_update_check_allowed,
    _notify_interactive_update,
)
from factoryline.update_notifier import UpdateNotifierError
from factoryline.update_notifier import check_for_update as check_update_manifest
from factoryline.update_check import (
    _parse_version,
    check_for_update,
    render,
    user_cache_path,
)


UTF8 = "utf_8"
ROOT = Path(__file__).resolve().parent.parent


def test_commercial_mode_defaults_normalizes_and_rejects_unknown_values():
    assert commercial_mode({}) == "off"
    assert commercial_mode({"FACTORY_COMMERCIAL_MODE": " SHADOW "}) == "shadow"
    assert commercial_mode({"FACTORY_COMMERCIAL_MODE": "enforce"}) == "enforce"
    assert commercial_mode({"FACTORY_COMMERCIAL_MODE": "activate-billing"}) == "off"


def test_load_policy_and_load_configured_policy_retain_default_policy_monthly_limit(
    tmp_path,
):
    policy = default_policy()
    assert policy.activation is True
    assert policy.monthly_limit(False) == 15
    assert policy.monthly_limit(True) == 100
    assert policy.free_monthly_scans == 15
    assert policy.paid_monthly_scans == 100
    assert load_configured_policy({}) == policy
    path = tmp_path / "policy.json"
    raw = dict(cp.DEFAULT_POLICY, revision="explicit-local-only")
    path.write_text(json.dumps(raw), encoding="utf-8")
    assert load_policy(path).revision == cp.commercial_policy_revision(raw)
    assert (
        load_configured_policy({"FACTORY_COMMERCIAL_POLICY": str(path)}).activation
        is True
    )
    with pytest.raises(cp.CommercialPolicyError) as missing:
        load_policy(tmp_path / "absent.json")
    assert missing.value.code == "E_POLICY_IO"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(cp.CommercialPolicyError) as invalid:
        load_configured_policy({"FACTORY_COMMERCIAL_POLICY": str(path)})
    assert invalid.value.code == "E_POLICY_SCHEMA"


def test_effective_commercial_mode_uses_configured_policy_override(
    monkeypatch, tmp_path
):
    configured = dict(cp.DEFAULT_POLICY, prelaunch_free_until="2027-01-01")
    path = tmp_path / "launch-policy.json"
    configured["revision"] = cp.commercial_policy_revision(configured)
    path.write_text(json.dumps(configured), encoding="utf-8")
    monkeypatch.setenv("FACTORY_COMMERCIAL_POLICY", str(path))
    monkeypatch.delenv("FACTORY_COMMERCIAL_MODE", raising=False)
    moment = datetime(2027, 1, 1, tzinfo=timezone.utc)
    assert effective_commercial_mode(now=moment, env={}) == "enforce"

    # The same policy passed directly must still override the bundled launch date.
    monkeypatch.delenv("FACTORY_COMMERCIAL_POLICY")
    explicit = cp.parse_policy(configured)
    assert effective_commercial_mode(now=moment, env={}) == "off"
    assert effective_commercial_mode(policy=explicit, now=moment, env={}) == "enforce"


def test_launch_mode_replaces_blank_environment_default(monkeypatch):
    monkeypatch.setenv("FACTORY_COMMERCIAL_MODE", "  ")
    monkeypatch.setattr(
        "factoryline.cli_bootstrap.effective_commercial_mode", lambda: "enforce"
    )
    assert apply_launch_default_mode() == "enforce"


def test_bootstrap_launch_constants_match_bundled_policy():
    import factoryline.cli_bootstrap as bootstrap

    assert bootstrap._BUNDLED_LAUNCH == (
        cp.DEFAULT_POLICY["prelaunch_free_until"],
        cp.DEFAULT_POLICY["activation"],
    )


@pytest.mark.parametrize(
    "moment",
    [
        datetime(2026, 12, 12, tzinfo=timezone.utc),
        datetime(2027, 1, 1, 23, 59, tzinfo=timezone.utc),
        datetime(2027, 1, 2, tzinfo=timezone.utc),
        datetime(2027, 6, 1),
    ],
)
def test_bootstrap_bundled_mode_matches_full_resolver(monkeypatch, moment):
    monkeypatch.delenv("FACTORY_COMMERCIAL_POLICY", raising=False)
    assert effective_commercial_mode(now=moment, env={}) == (
        cp.effective_commercial_mode(now=moment, env={})
    )


def test_bootstrap_launch_default_skips_enterprise_import():
    script = (
        "import os, sys\n"
        "os.environ.pop('FACTORY_COMMERCIAL_POLICY', None)\n"
        "os.environ['FACTORY_COMMERCIAL_MODE'] = 'shadow'\n"
        "from factoryline import cli_bootstrap as b\n"
        "assert b.apply_launch_default_mode() == 'shadow'\n"
        "del os.environ['FACTORY_COMMERCIAL_MODE']\n"
        "assert b.apply_launch_default_mode() in {'off', 'enforce'}\n"
        "assert 'factoryline.enterprise_enforcement' not in sys.modules\n"
    )
    result = subprocess.run(
        [sys.executable, "-B", "-c", script],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr


def test_default_home_resolves_explicit_and_default_local_storage(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("FACTORY_COMMERCIAL_HOME", str(tmp_path / "local"))
    assert default_home() == tmp_path / "local"
    monkeypatch.delenv("FACTORY_COMMERCIAL_HOME")
    assert default_home() == Path.home() / ".factoryline" / "commercial"


def test_ledgerstate_counts_toward_allowance_reruns_used_and_find_original():
    original = Reservation(
        "original", "rick", "2027-02", "wf", "key", {}, None, status="finalized"
    )
    repair = Reservation(
        "repair", "rick", "2027-02", "wf-repair", "repair-key", {}, "wf"
    )
    state = LedgerState(reservations={"original": original, "repair": repair})
    assert state.counts_toward_allowance(original) is True
    assert state.counts_toward_allowance(repair) is False
    assert state.reruns_used("rick", "wf") == 1
    assert state.reruns_used("other", "wf") == 0
    assert state.find_original("rick", "wf") is original
    assert state.find_original("other", "wf") is None
    repair.status = "released"
    assert state.reruns_used("rick", "wf") == 0
    original.status = "open"
    assert state.find_original("rick", "wf") is None


def test_entitlement_from_payload_validates_explicit_version_and_seat_boundaries():
    entitlement = entitlement_from_payload(
        _commercial_entitlement_payload(), payload_sha256="test-digest"
    )
    assert entitlement.subject == "rick"
    assert entitlement.payload_sha256 == "test-digest"
    assert entitlement.version_max == "0.50.9"
    with pytest.raises(CommercialEntitlementError) as seats:
        entitlement_from_payload(
            _commercial_entitlement_payload(seats=True), payload_sha256="test-digest"
        )
    assert seats.value.code == "E_ENTITLEMENT_FIELD"
    with pytest.raises(CommercialEntitlementError) as versions:
        entitlement_from_payload(
            _commercial_entitlement_payload(covered_versions={"min": "0.49.0"}),
            payload_sha256="test-digest",
        )
    assert versions.value.code == "E_ENTITLEMENT_VERSIONS"


def test_add_commercial_parser_and_run_commercial_plan_usage_json(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.setenv("FACTORY_COMMERCIAL_HOME", str(tmp_path))
    monkeypatch.setenv("FACTORY_COMMERCIAL_MODE", "off")
    parser = argparse.ArgumentParser()
    add_commercial_parser(parser.add_subparsers(dest="cmd", required=True))
    assert run_commercial(parser.parse_args(["commercial", "plan", "--json"])) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["revision"] == cp.DEFAULT_POLICY["revision"]
    assert plan["activation"] is True
    assert plan["local_audits"] == "unlimited"
    assert plan["mode"] == "off"
    assert plan["effective_mode"] == "off"  # explicit FACTORY_COMMERCIAL_MODE wins
    assert plan["payment_provider"] == "stripe"
    assert plan["checkout_url"] is None  # no checkout advertised by default
    assert plan["price"]["monthly_promotion_through"] == "2027-04-30"
    assert plan["prelaunch_free_until"] == "2027-02-02"
    assert plan["price"]["effective_from"] == "2027-02-02"
    assert "2027-02-02 UTC" in plan["note"]
    assert plan["price"]["seat_annual"] == 139.95
    assert plan["price"]["solo_monthly"] == 6.95
    assert plan["price"]["solo_annual"] == 49.95
    assert plan["allowances"]["solo_monthly_workflows"] == 25
    assert plan["allowances"]["solo_monthly_scans"] == 25
    assert plan["allowances"]["free_monthly_workflows"] == 15
    assert plan["allowances"]["free_monthly_scans"] == 15
    assert plan["allowances"]["paid_monthly_scans"] == 100
    assert (
        run_commercial(
            parser.parse_args(["commercial", "usage", "--subject", "rick", "--json"])
        )
        == 0
    )
    usage = json.loads(capsys.readouterr().out)
    assert usage["subjects"] == {}
    assert usage["scan_clock_rollback_seen"] is False
    assert not (tmp_path / "usage-ledger.jsonl").exists()
    assert not (tmp_path / "scans" / "usage-ledger.jsonl").exists()
    with pytest.raises(SystemExit) as invalid:
        parser.parse_args(["commercial", "unknown"])
    assert invalid.value.code == 2


def _packaging() -> dict:
    return json.loads(
        (ROOT / "docs" / "COMMERCIAL_PACKAGING.json").read_text(encoding=UTF8)
    )


def test_commercial_packaging_marks_only_free_core_as_available():
    packaging = _packaging()

    assert packaging["schema"] == "factory.commercial-packaging.v2"
    assert packaging["governance"] == {
        "classification": "human_controlled",
        "commercial_activation_authority": [
            "product_owner",
            "chosen_billing_or_contracting_system",
        ],
        "automation_may_activate": False,
    }
    assert packaging["claim_boundary"] == {
        "state_marker": "COMMERCIAL_CAPABILITY_BOUNDARY_PRESERVED",
        "managed_service_claim": False,
        "compliance_certification_claim": False,
        "sso_or_scim_product_claim": False,
        "external_kms_claim": False,
        "sla_claim": False,
    }
    tiers = packaging["tiers"]
    assert tiers["free_core"]["availability"] == "available"
    assert tiers["free_core"]["state_marker"] == "COMMERCIAL_FREE_CORE_AVAILABLE"
    assert tiers["free_core"]["commercial_account_required"] is False
    assert tiers["team_proof_hub"]["availability"] == "design_partner_only"
    assert tiers["team_proof_hub"]["state_marker"] == "COMMERCIAL_TEAM_NOT_SELLABLE"
    assert tiers["team_proof_hub"]["purchasable"] is False
    assert tiers["team_proof_hub"]["pricing"] == {
        "state_marker": "COMMERCIAL_TEAM_PRICE_PROPOSED",
        "status": "proposed",
        "currency": "USD",
        "annual_commit_per_active_contributor_month": 20,
        "monthly_per_active_contributor": 24,
        "minimum_active_contributors": 3,
    }
    assert tiers["enterprise_assurance"]["availability"] == "discovery_only"
    assert (
        tiers["enterprise_assurance"]["state_marker"]
        == "COMMERCIAL_ENTERPRISE_DISCOVERY_ONLY"
    )
    assert tiers["enterprise_assurance"]["purchasable"] is False
    assert tiers["managed_proof_runner"]["availability"] == "not_offered"
    assert (
        tiers["managed_proof_runner"]["state_marker"]
        == "COMMERCIAL_MANAGED_RUNNER_NOT_OFFERED"
    )
    assert tiers["managed_proof_runner"]["purchasable"] is False
    assert packaging["promotion_trigger"]["minimum_selected_design_partners"] == 3
    assert packaging["design_partner_intake"] == {
        "state_marker": "COMMERCIAL_INTAKE_DISCOVERY_ONLY",
        "path": ".github/ISSUE_TEMPLATE/design-partner.yml",
        "acceptance_authority": False,
        "source_collection_authority": False,
        "contact_authority": False,
    }
    assert (
        packaging["separate_marketplace_plan"]
        == "docs/JETBRAINS_MONETIZATION_2027.json"
    )
    assert packaging["marketplace_reference"] == {
        "state_marker": "COMMERCIAL_MARKETPLACE_SEPARATE",
        "path": "docs/JETBRAINS_MONETIZATION_2027.json",
        "activation_authority": False,
        "revision_authority": False,
    }
    assert packaging["github_pricing_reference"] == {
        "state_marker": "COMMERCIAL_GITHUB_PRICE_SCHEDULED_NOT_ACTIVE",
        "path": "docs/GITHUB_MONETIZATION_2026.json",
        "activation_authority": False,
        "revision_authority": False,
    }
    assert packaging["open_vsx_pricing_reference"] == {
        "state_marker": "COMMERCIAL_OPEN_VSX_SERVICES_SCHEDULED_NOT_ACTIVE",
        "path": "docs/OPEN_VSX_MONETIZATION_2026.json",
        "activation_authority": False,
        "revision_authority": False,
    }
    assert packaging["current_verdict"] == "COMMERCIALIZATION_STAGED_NOT_SELLABLE"


def test_design_partner_intake_has_no_sales_or_source_collection_authority():
    guide = (ROOT / "docs" / "COMMERCIAL_PACKAGING.md").read_text(encoding=UTF8)
    intake = (ROOT / ".github" / "ISSUE_TEMPLATE" / "design-partner.yml").read_text(
        encoding=UTF8
    )

    assert "not purchasable today" in guide
    assert "planning hypothesis" in guide
    assert "purchase offer" in guide
    assert "human-controlled" in guide
    assert "There is no" in guide
    assert "customer support commitment" in guide
    assert (
        "does not accept a partner, create a contract, start a trial, or grant access"
        in intake
    )
    assert "Do not include source code, credentials, tokens, customer data" in intake
    assert "design-partner" in intake


def test_github_per_seat_plan_is_scheduled_but_not_active_or_enforced():
    plan = json.loads(
        (ROOT / "docs" / "GITHUB_MONETIZATION_2026.json").read_text(encoding=UTF8)
    )
    guide = (ROOT / "docs" / "GITHUB_MONETIZATION_2026.md").read_text(encoding=UTF8)
    readme = (ROOT / "README.md").read_text(encoding=UTF8)

    assert plan["schema"] == "factory.github-monetization-plan.v1"
    assert plan["offer"] == {
        "free_through": "2027-02-01T23:59:59Z",
        "paid_from": "2027-02-02",
        "price_per_named_seat_usd_month": 12.95,
        "price_per_named_seat_usd_year": 139.95,
        "price_status": "owner_approved_future_price_not_active",
        "billing_status": "not_configured",
        "checkout_status": "not_live",
        "taxes_and_currency_conversion": "must_be_shown_by_the_chosen_billing_or_contracting_system_before_purchase",
    }
    assert plan["scope"]["source_license"] == "MIT OR Apache-2.0 remains unchanged"
    assert plan["scope"]["repository_access"] == "not_restricted_by_this_plan"
    assert plan["scope"]["automatic_license_enforcement"] is False
    assert (
        plan["value_contract"]["state_marker"] == "GITHUB_ASSURANCE_SEAT_VALUE_DEFINED"
    )
    assert plan["value_contract"]["included_when_activated"] == [
        "commit-bound GitHub Proof Review Check and walkthrough",
        "human-approved Plan-to-Proof scope envelope and visible Proof Debt",
        "supplied-policy drift dossier bound to the exact commit and named expiring exceptions",
        "organization-authored policy bundles with named, expiring exception receipts",
        "exportable hash-bound evidence, attestations, and review packets",
        "customer-managed local evidence and no Code Factory source upload",
    ]
    assert "automatic merge" in plan["value_contract"]["does_not_include"][0]
    assert len(plan["activation_gates"]) == 6
    assert plan["current_verdict"] == "GITHUB_PER_SEAT_PRICE_SCHEDULED_NOT_ACTIVE"
    assert "$12.95 USD per named seat per month" in guide
    assert "The $12.95 Assurance Seat value contract" in guide
    assert "$5.95" not in guide
    assert "feature-by-feature availability matrix" in guide
    assert "not active yet" in guide
    assert "GitHub repository metadata cannot collect payment" in guide
    assert "Founding Proof Pro" not in readme
    assert "$5.95" not in readme
    assert "standard Proof Pro" not in readme
    assert "docs/COMMERCIAL_PACKAGING.md" in readme


def test_open_vsx_services_are_scheduled_without_paywalling_the_extension():
    plan = json.loads(
        (ROOT / "docs" / "OPEN_VSX_MONETIZATION_2026.json").read_text(encoding=UTF8)
    )
    guide = (ROOT / "docs" / "OPEN_VSX_MONETIZATION_2026.md").read_text(encoding=UTF8)
    adapter = (ROOT / "editors" / "vscode" / "README.md").read_text(encoding=UTF8)

    assert plan["schema"] == "factory.open-vsx-monetization-plan.v1"
    assert plan["registry_distribution"] == {
        "extension_price": 0,
        "extension_remains_free": True,
        "local_core_remains_free": True,
        "registry_account_required_for_local_core": False,
    }
    assert plan["schedule"] == {
        "all_shipped_capabilities_free_through": "2026-12-14T23:59:59-05:00",
        "optional_service_offers_may_start": "2026-12-15T00:00:00-05:00",
        "timezone": "America/Toronto",
    }
    assert plan["offers"]["proof_pro"]["price_usd_month"] == 9.0
    assert plan["offers"]["proof_pro"]["founding_price_usd_month"] == 12.95
    assert plan["offers"]["appforge_builder"]["price_usd_month"] == 24.0
    assert (
        plan["offers"]["team_assurance"]["monthly_price_usd_active_contributor"] == 24.0
    )
    assert len(plan["activation_gates"]) == 6
    assert all(
        gate["status"] == "pending_human" and gate["evidence"] is None
        for gate in plan["activation_gates"]
    )
    assert plan["authority"] == {
        "classification": "human_controlled",
        "automation_may_collect_payment": False,
        "automation_may_issue_entitlements": False,
        "automation_may_change_registry_access": False,
    }
    assert plan["current_verdict"] == "OPEN_VSX_OPTIONAL_SERVICES_SCHEDULED_NOT_ACTIVE"
    assert "extension and local proof core remain free" in guide
    assert "December 15" in adapter


"""Deterministic tests for the approved commercial policy decisions."""


ROOT = Path(__file__).resolve().parents[1]

COMMERCIAL_POLICY_NOW_PRELAUNCH = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
COMMERCIAL_POLICY_NOW_PAID_ERA = datetime(2027, 2, 15, 12, 0, tzinfo=timezone.utc)


def _reviewed_policy(raw):
    return dict(raw, revision=cp.commercial_policy_revision(raw))


def _commercial_policy_activated_policy(**overrides):
    raw = dict(cp.DEFAULT_POLICY)
    raw["activation"] = True
    raw["prelaunch_free_until"] = "2027-01-01"
    allowances = dict(raw["allowances"])
    allowances.update(overrides)
    raw["allowances"] = allowances
    return cp.parse_policy(_reviewed_policy(raw))


def _commercial_policy_inactive_policy():
    """An explicitly inactive policy (the bundled policy is active since launch)."""
    raw = dict(cp.DEFAULT_POLICY)
    raw["activation"] = False
    return cp.parse_policy(_reviewed_policy(raw))


def test_repo_policy_document_is_launch_policy_and_valid():
    raw = json.loads((ROOT / "commercial-policy.v1.json").read_text(encoding="utf-8"))
    policy = cp.parse_policy(raw)
    assert policy.activation is True
    assert policy.prelaunch_free_until.isoformat() == "2027-02-02"
    assert policy.seat_monthly_price == pytest.approx(12.95)
    assert policy.currency == "USD"
    assert policy.free_monthly_workflows == 15
    assert policy.paid_monthly_workflows == 100
    assert policy.free_monthly_scans == 15
    assert policy.paid_monthly_scans == 100
    assert policy.repair_reruns_per_workflow == 2
    assert policy.repair_rerun_window_days == 7


@pytest.mark.parametrize(
    ("utc_instant", "local_instant", "mode", "outcome"),
    [
        (
            "2027-02-01T23:59:59.999999Z",
            "2027-02-02T00:59:59.999999+01:00",
            "off",
            cp.PRELAUNCH_FREE,
        ),
        (
            "2027-02-02T00:00:00Z",
            "2027-02-01T19:00:00-05:00",
            "enforce",
            cp.UPGRADE_REQUIRED,
        ),
    ],
)
def test_bundled_core_launch_uses_the_utc_cutover(
    monkeypatch, utc_instant, local_instant, mode, outcome
):
    monkeypatch.delenv("FACTORY_COMMERCIAL_POLICY", raising=False)
    policy = cp.default_policy()
    for instant in (utc_instant, local_instant):
        now = datetime.fromisoformat(instant.replace("Z", "+00:00"))
        assert effective_commercial_mode(now=now, env={}) == mode
        assert cp.effective_commercial_mode(policy=policy, now=now, env={}) == mode
        decision = cp.decide(policy, now=now, used=999, entitlement_valid=False)
        assert decision.outcome == outcome
        assert decision.counts_against_allowance is False


def test_default_policy_is_free_before_2027_even_when_activated():
    policy = _commercial_policy_activated_policy()
    decision = cp.decide(
        policy, now=COMMERCIAL_POLICY_NOW_PRELAUNCH, used=999, entitlement_valid=False
    )
    assert decision.outcome == cp.PRELAUNCH_FREE
    assert decision.counts_against_allowance is False


def test_inactive_policy_is_free_regardless_of_date():
    policy = _commercial_policy_inactive_policy()
    decision = cp.decide(
        policy, now=COMMERCIAL_POLICY_NOW_PAID_ERA, used=999, entitlement_valid=False
    )
    assert decision.outcome == cp.PRELAUNCH_FREE


def test_free_allowance_then_hard_stop_without_overage():
    policy = _commercial_policy_activated_policy()
    for used in range(15):
        decision = cp.decide(
            policy,
            now=COMMERCIAL_POLICY_NOW_PAID_ERA,
            used=used,
            entitlement_valid=False,
        )
        assert decision.outcome == cp.ALLOW
        assert decision.remaining == 15 - used
    decision = cp.decide(
        policy, now=COMMERCIAL_POLICY_NOW_PAID_ERA, used=15, entitlement_valid=False
    )
    assert decision.outcome == cp.UPGRADE_REQUIRED
    assert decision.counts_against_allowance is False
    assert "no overage" in decision.reason


def test_paid_entitlement_raises_limit_to_100():
    policy = _commercial_policy_activated_policy()
    decision = cp.decide(
        policy, now=COMMERCIAL_POLICY_NOW_PAID_ERA, used=5, entitlement_valid=True
    )
    assert decision.outcome == cp.ALLOW
    assert decision.limit == 100
    decision = cp.decide(
        policy, now=COMMERCIAL_POLICY_NOW_PAID_ERA, used=100, entitlement_valid=True
    )
    assert decision.outcome == cp.UPGRADE_REQUIRED


def test_invalid_presented_entitlement_rejects_without_consuming():
    policy = _commercial_policy_activated_policy()
    decision = cp.decide(
        policy,
        now=COMMERCIAL_POLICY_NOW_PAID_ERA,
        used=0,
        entitlement_valid=False,
        entitlement_invalid_reason="E_INVALID_ENVELOPE: bad signature",
    )
    assert decision.outcome == cp.ENTITLEMENT_INVALID
    assert decision.counts_against_allowance is False


def test_eligible_rerun_is_included_and_free():
    policy = _commercial_policy_activated_policy()
    decision = cp.decide(
        policy,
        now=COMMERCIAL_POLICY_NOW_PAID_ERA,
        used=5,
        entitlement_valid=False,
        rerun=cp.RerunView(requested=True, eligible=True),
    )
    assert decision.outcome == cp.ALLOW_INCLUDED_RERUN
    assert decision.counts_against_allowance is False


def test_ineligible_rerun_falls_through_to_new_workflow():
    policy = _commercial_policy_activated_policy()
    decision = cp.decide(
        policy,
        now=COMMERCIAL_POLICY_NOW_PAID_ERA,
        used=1,
        entitlement_valid=False,
        rerun=cp.RerunView(
            requested=True, eligible=False, reason="repair window expired"
        ),
    )
    assert decision.outcome == cp.ALLOW
    assert "repair window expired" in decision.reason
    assert decision.counts_against_allowance is True


def test_period_is_utc_calendar_month():
    assert (
        cp.period_for(datetime(2026, 11, 30, 23, 59, tzinfo=timezone.utc)) == "2026-11"
    )
    assert cp.period_for(datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)) == "2026-12"


def test_policy_rejects_missing_fields_fail_closed():
    with pytest.raises(cp.CommercialPolicyError):
        cp.parse_policy({"schema": cp.COMMERCIAL_POLICY_SCHEMA})
    with pytest.raises(cp.CommercialPolicyError):
        cp.parse_policy({"schema": "wrong", "revision": "x"})
    raw = dict(cp.DEFAULT_POLICY)
    del raw["activation"]
    with pytest.raises(cp.CommercialPolicyError):
        cp.parse_policy(raw)


"""Tests for the atomic local commercial usage ledger."""


COMMERCIAL_USAGE_T0 = datetime(2027, 2, 10, 12, 0, tzinfo=timezone.utc)


def _commercial_usage_reserve(
    ledger, subject="rick", n=1, now=COMMERCIAL_USAGE_T0, limit=None, key_suffix=""
):
    return ledger.try_reserve(
        subject=subject,
        period="2027-02",
        workflow_id=f"wf-{n}",
        idempotency_key=f"key-{n}{key_suffix}",
        binding={"scope_digest": "s", "plan_digest": "p"},
        limit=limit,
        now=now,
    )


def _commercial_usage_process_reserve_last_slot(home, start, results, ordinal):
    try:
        ledger = UsageLedger(home)
        start.wait(timeout=15)
        reservation = ledger.try_reserve(
            subject="rick",
            period="2027-02",
            workflow_id=f"process-wf-{ordinal}",
            idempotency_key=f"process-key-{ordinal}",
            binding={"scope_digest": "s", "plan_digest": "p"},
            limit=1,
            now=COMMERCIAL_USAGE_T0,
        )
        results.put(("ok", reservation is not None))
    except BaseException as exc:
        results.put(("error", f"{type(exc).__name__}: {exc}"))
        raise


def test_reserve_finalize_counts(tmp_path):
    ledger = UsageLedger(tmp_path)
    reservation = _commercial_usage_reserve(ledger, limit=5)
    assert reservation is not None
    state = ledger.load(COMMERCIAL_USAGE_T0)
    assert state.used("rick", "2027-02") == 1  # open holds the slot
    ledger.settle(
        reservation.reservation_id, outcome=COMPLETED, now=COMMERCIAL_USAGE_T0
    )
    assert ledger.load(COMMERCIAL_USAGE_T0).used("rick", "2027-02") == 1


def test_tool_error_and_rejected_release_never_count(tmp_path):
    ledger = UsageLedger(tmp_path)
    for outcome in (TOOL_ERROR, REJECTED):
        reservation = _commercial_usage_reserve(
            ledger, n=1, limit=5, key_suffix=outcome
        )
        ledger.settle(
            reservation.reservation_id, outcome=outcome, now=COMMERCIAL_USAGE_T0
        )
    assert ledger.load(COMMERCIAL_USAGE_T0).used("rick", "2027-02") == 0


def test_idempotent_retry_returns_same_reservation(tmp_path):
    ledger = UsageLedger(tmp_path)
    first = _commercial_usage_reserve(ledger, limit=1)
    replay = ledger.try_reserve(
        subject="rick",
        period="2027-02",
        workflow_id="wf-1",
        idempotency_key="key-1",
        binding={},
        limit=1,
        now=COMMERCIAL_USAGE_T0,
    )
    assert replay.reservation_id == first.reservation_id
    assert replay.replayed is True
    assert ledger.load(COMMERCIAL_USAGE_T0).used("rick", "2027-02") == 1


def test_concurrent_reservations_never_exceed_limit(tmp_path):
    ledgers = [UsageLedger(tmp_path), UsageLedger(tmp_path)]
    results = []
    errors = []
    lock = threading.Lock()
    start = threading.Barrier(25, timeout=5)

    def worker(i):
        try:
            start.wait()
            reservation = _commercial_usage_reserve(
                ledgers[i % 2], n=i, now=COMMERCIAL_USAGE_T0, limit=5
            )
            with lock:
                results.append(reservation)
        except Exception as exc:
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(25)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert all(not thread.is_alive() for thread in threads)
    assert errors == []
    assert sum(1 for r in results if r is not None) == 5
    assert ledgers[0].load(COMMERCIAL_USAGE_T0).used("rick", "2027-02") == 5


def test_multiprocess_reservations_never_exceed_last_slot(tmp_path):
    context = multiprocessing.get_context("spawn")
    process_count = 8
    start = context.Barrier(process_count, timeout=15)
    results = context.Queue()
    processes = [
        context.Process(
            target=_commercial_usage_process_reserve_last_slot,
            args=(str(tmp_path), start, results, index),
        )
        for index in range(process_count)
    ]
    try:
        for process in processes:
            process.start()
        outcomes = [results.get(timeout=15) for _ in processes]
        for process in processes:
            process.join(timeout=5)
        assert all(not process.is_alive() for process in processes)
        assert all(process.exitcode == 0 for process in processes)
        assert all(kind == "ok" for kind, _ in outcomes), outcomes
        reservations = [value for _, value in outcomes]
        assert reservations.count(True) == 1
        assert reservations.count(False) == process_count - 1
        assert (
            UsageLedger(tmp_path).load(COMMERCIAL_USAGE_T0).used("rick", "2027-02") == 1
        )
        if os.name == "nt":
            assert (tmp_path / "usage-ledger.lock").stat().st_size == 1
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
            process.join(timeout=2)
        results.close()
        results.join_thread()


def test_lock_is_released_after_exception_inside_critical_section(tmp_path):
    first = UsageLedger(tmp_path)
    second = UsageLedger(tmp_path)
    with pytest.raises(RuntimeError, match="simulated failure"):
        with first._locked():
            raise RuntimeError("simulated failure")

    assert _commercial_usage_reserve(second, limit=1) is not None
    assert _commercial_usage_reserve(first, n=2, limit=1) is None


def test_lock_fails_closed_when_platform_lock_is_unavailable(tmp_path, monkeypatch):
    import factoryline.enterprise_ops as commercial_usage

    monkeypatch.setattr(commercial_usage, "_OS_NAME", "unsupported")
    monkeypatch.setattr(commercial_usage, "fcntl", None)
    ledger = UsageLedger(tmp_path)
    with pytest.raises(CommercialUsageError, match="E_LEDGER_LOCK_UNAVAILABLE"):
        with ledger._locked():
            pytest.fail("unsupported platforms must not enter an unlocked section")
    assert not ledger.path.exists()


def test_lock_acquisition_failure_does_not_reserve(tmp_path, monkeypatch):
    import factoryline.enterprise_ops as commercial_usage

    def fail_lock(*_args):
        raise OSError("simulated lock failure")

    if commercial_usage._OS_NAME == "nt":
        import msvcrt

        monkeypatch.setattr(msvcrt, "locking", fail_lock)
    elif commercial_usage.fcntl is not None:
        monkeypatch.setattr(commercial_usage.fcntl, "flock", fail_lock)
    else:
        pytest.skip("no native locking backend is available to fault-inject")

    ledger = UsageLedger(tmp_path)
    with pytest.raises(CommercialUsageError, match="E_LEDGER_LOCK_UNAVAILABLE"):
        _commercial_usage_reserve(ledger, limit=1)
    assert not ledger.path.exists()


def test_limit_recheck_refuses_over_allowance(tmp_path):
    ledger = UsageLedger(tmp_path)
    assert _commercial_usage_reserve(ledger, n=1, limit=1) is not None
    assert _commercial_usage_reserve(ledger, n=2, limit=1) is None


def test_crashed_open_reservation_expires_and_frees_slot(tmp_path):
    ledger = UsageLedger(tmp_path, ttl_seconds=60)
    reservation = _commercial_usage_reserve(ledger, limit=1)
    later = COMMERCIAL_USAGE_T0 + timedelta(hours=2)
    state = ledger.load(later)
    assert state.used("rick", "2027-02") == 0
    assert state.reservations[reservation.reservation_id].status == "expired"
    assert _commercial_usage_reserve(ledger, n=2, now=later, limit=1) is not None


def test_period_rollover_starts_fresh_count(tmp_path):
    ledger = UsageLedger(tmp_path)
    reservation = _commercial_usage_reserve(ledger, limit=1)
    ledger.settle(
        reservation.reservation_id, outcome=COMPLETED, now=COMMERCIAL_USAGE_T0
    )
    march = datetime(2027, 3, 1, 0, 0, tzinfo=timezone.utc)
    state = ledger.load(march)
    assert state.used("rick", "2027-02") == 1
    assert state.used("rick", "2027-03") == 0


def test_clock_rollback_never_extends_allowance(tmp_path):
    ledger = UsageLedger(tmp_path)
    reservation = _commercial_usage_reserve(ledger, limit=5)
    ledger.settle(
        reservation.reservation_id, outcome=COMPLETED, now=COMMERCIAL_USAGE_T0
    )
    earlier = COMMERCIAL_USAGE_T0 - timedelta(
        days=40
    )  # wall clock moved back across a period
    state = ledger.load(earlier)
    assert state.clock_rollback_seen is True
    # period math uses max(now, newest recorded), so February usage still shows
    assert state.effective_now(earlier) == COMMERCIAL_USAGE_T0


def test_export_is_read_only_and_reset_is_visible(tmp_path):
    ledger = UsageLedger(tmp_path)
    _commercial_usage_reserve(ledger, limit=5)
    dump = ledger.export(COMMERCIAL_USAGE_T0)
    assert len(dump["reservations"]) == 1
    assert ledger.load(COMMERCIAL_USAGE_T0).used("rick", "2027-02") == 1
    removed = ledger.reset()
    assert removed >= 1
    assert ledger.load(COMMERCIAL_USAGE_T0).used("rick", "2027-02") == 0
    assert ledger.reset() == 0


def test_settle_rejects_unknown_outcome_and_reservation(tmp_path):
    ledger = UsageLedger(tmp_path)
    reservation = _commercial_usage_reserve(ledger)
    with pytest.raises(CommercialUsageError):
        ledger.settle(
            reservation.reservation_id, outcome="defect_found", now=COMMERCIAL_USAGE_T0
        )
    with pytest.raises(CommercialUsageError):
        ledger.settle("nope", outcome=COMPLETED, now=COMMERCIAL_USAGE_T0)


def test_settle_is_idempotent(tmp_path):
    ledger = UsageLedger(tmp_path)
    reservation = _commercial_usage_reserve(ledger)
    ledger.settle(
        reservation.reservation_id, outcome=COMPLETED, now=COMMERCIAL_USAGE_T0
    )
    again = ledger.settle(
        reservation.reservation_id, outcome=TOOL_ERROR, now=COMMERCIAL_USAGE_T0
    )
    assert again.status == "finalized"
    assert ledger.load(COMMERCIAL_USAGE_T0).used("rick", "2027-02") == 1


"""Tests for offline signed commercial entitlements."""


COMMERCIAL_ENTITLEMENT_NOW = datetime(2027, 2, 10, 12, 0, tzinfo=timezone.utc)


def _commercial_entitlement_payload(**overrides):
    payload = {
        "schema": "factory.commercial.entitlement.v1",
        "entitlement_id": "ent-test-1",
        "subject": "rick",
        "product": "code-factory",
        "covered_versions": {"min": "0.49.0", "max": "0.50.9"},
        "seats": 1,
        "not_before": "2027-01-01T00:00:00+00:00",
        "not_after": "2027-12-31T23:59:59+00:00",
        "issued_at": "2026-11-21T00:00:00+00:00",
    }
    payload.update(overrides)
    return payload


def _pin_test_issuer(monkeypatch, root):
    from factoryline import enterprise_receipts as receipts

    monkeypatch.setattr(
        receipts,
        "PINNED_COMMERCIAL_TRUST_DIGEST",
        receipts._canonical_root_digest(root),
    )


@pytest.fixture()
def _commercial_entitlement_keys(tmp_path, monkeypatch):
    material = generate_key_material(
        out_dir=tmp_path / "_commercial_entitlement_keys",
        keyid="commercial-test",
        identity="commercial-issuer",
        issuer="factoryline",
    )
    _pin_test_issuer(monkeypatch, _commercial_entitlement_trust_root(material))
    return material


def _commercial_entitlement_sign(_commercial_entitlement_keys, payload):
    return sign_entitlement(
        payload,
        private_key_path=_commercial_entitlement_keys["private_key"],
        keyid=_commercial_entitlement_keys["keyid"],
        identity=_commercial_entitlement_keys["identity"],
        issuer=_commercial_entitlement_keys["issuer"],
    )


def _commercial_entitlement_trust_root(_commercial_entitlement_keys):
    return json.loads(
        Path(_commercial_entitlement_keys["trust_root"]).read_text(encoding="utf-8")
    )


def test_sign_and_verify_roundtrip(_commercial_entitlement_keys):
    envelope = _commercial_entitlement_sign(
        _commercial_entitlement_keys, _commercial_entitlement_payload()
    )
    entitlement = verify_entitlement_envelope(
        envelope,
        trust_root=_commercial_entitlement_trust_root(_commercial_entitlement_keys),
    )
    assert entitlement.subject == "rick"
    assert entitlement.covers(
        subject="rick",
        product="code-factory",
        version="0.50.0",
        now=COMMERCIAL_ENTITLEMENT_NOW,
    )


def test_tampered_payload_fails_verification(_commercial_entitlement_keys, tmp_path):
    envelope = _commercial_entitlement_sign(
        _commercial_entitlement_keys, _commercial_entitlement_payload()
    )
    other = _commercial_entitlement_sign(
        _commercial_entitlement_keys, _commercial_entitlement_payload(subject="mallory")
    )
    envelope["payload"] = other["payload"]  # swapped, signature no longer matches
    with pytest.raises(CommercialEntitlementError):
        verify_entitlement_envelope(
            envelope,
            trust_root=_commercial_entitlement_trust_root(_commercial_entitlement_keys),
        )


def test_wrong_trust_root_fails(_commercial_entitlement_keys, tmp_path):
    other = generate_key_material(
        out_dir=tmp_path / "other", keyid="k2", identity="i2", issuer="x"
    )
    envelope = _commercial_entitlement_sign(
        _commercial_entitlement_keys, _commercial_entitlement_payload()
    )
    with pytest.raises(CommercialEntitlementError):
        verify_entitlement_envelope(
            envelope, trust_root=_commercial_entitlement_trust_root(other)
        )


def test_open_ended_future_versions_are_not_issuable(_commercial_entitlement_keys):
    payload = _commercial_entitlement_payload()
    payload["covered_versions"] = {"min": "0.49.0", "max": None}
    with pytest.raises(CommercialEntitlementError) as exc:
        _commercial_entitlement_sign(_commercial_entitlement_keys, payload)
    assert exc.value.code == "E_ENTITLEMENT_VERSIONS"


def test_coverage_window_and_subject_and_version(_commercial_entitlement_keys):
    entitlement = verify_entitlement_envelope(
        _commercial_entitlement_sign(
            _commercial_entitlement_keys, _commercial_entitlement_payload()
        ),
        trust_root=_commercial_entitlement_trust_root(_commercial_entitlement_keys),
    )
    assert not entitlement.covers(
        subject="rick",
        product="code-factory",
        version="0.50.0",
        now=datetime(2028, 1, 1, tzinfo=timezone.utc),
    )
    assert not entitlement.covers(
        subject="someone-else",
        product="code-factory",
        version="0.50.0",
        now=COMMERCIAL_ENTITLEMENT_NOW,
    )
    assert not entitlement.covers(
        subject="rick",
        product="code-factory",
        version="0.51.0",
        now=COMMERCIAL_ENTITLEMENT_NOW,
    )
    assert not entitlement.covers(
        subject="rick",
        product="specline",
        version="0.50.0",
        now=COMMERCIAL_ENTITLEMENT_NOW,
    )


def test_version_in_range():
    assert version_in_range("0.50.0", "0.49.0", "0.50.9")
    assert not version_in_range("0.51.0", "0.49.0", "0.50.9")
    assert not version_in_range("0.48.9", "0.49.0", "0.50.9")


def test_commercial_seat_rechecks_issuer_at_every_entry(tmp_path, monkeypatch):
    from factoryline import enterprise_receipts as receipts

    keys = generate_key_material(
        out_dir=tmp_path / "keys",
        keyid="commercial-test",
        identity="commercial-issuer",
        issuer="factoryline",
    )
    root = _commercial_entitlement_trust_root(keys)
    digest = receipts._canonical_root_digest(root)
    envelope = _commercial_entitlement_sign(keys, _commercial_entitlement_payload())
    source = tmp_path / "payload.json"
    source.write_text(json.dumps(envelope), encoding="utf8")
    home = tmp_path / "buyer"
    with monkeypatch.context() as issuer:
        issuer.setattr(receipts, "PINNED_COMMERCIAL_TRUST_DIGEST", digest)
        receipts.import_entitlement(
            source, trust_root_path=keys["trust_root"], home=home
        )
        assert len(receipts.load_entitlements(home)) == 1
    monkeypatch.setenv("FACTORY_COMMERCIAL_TRUST_PIN", digest)
    monkeypatch.setenv("FACTORY_COMMERCIAL_ALLOW_UNPINNED", "1")
    assert receipts.load_entitlements(home) == []
    with pytest.raises(CommercialEntitlementError) as exc:
        receipts.import_entitlement(
            source, trust_root_path=keys["trust_root"], home=tmp_path / "other"
        )
    assert exc.value.code == "E_TRUST_ROOT_UNPINNED"
    assert not (tmp_path / "other").exists()
    gate = _commercial_gate_gate(tmp_path / "gate")
    ok, reason = gate._resolve_presented_entitlement(
        subject="rick",
        version="0.49.0",
        presented_envelope=envelope,
        presented_trust_root=root,
        effective_now=COMMERCIAL_GATE_T0,
    )
    assert not ok and "E_TRUST_ROOT_UNPINNED" in reason
    monkeypatch.setattr(receipts, "PINNED_COMMERCIAL_TRUST_DIGEST", "")
    with pytest.raises(CommercialEntitlementError) as missing:
        receipts.import_entitlement(
            source, trust_root_path=keys["trust_root"], home=home
        )
    assert missing.value.code == "E_TRUST_ROOT_UNPINNED"


def test_import_stores_and_reverifies(_commercial_entitlement_keys, tmp_path):
    envelope_path = tmp_path / "ent.json"
    envelope_path.write_text(
        json.dumps(
            _commercial_entitlement_sign(
                _commercial_entitlement_keys, _commercial_entitlement_payload()
            )
        ),
        encoding="utf-8",
    )
    home = tmp_path / "home"
    imported = import_entitlement(
        envelope_path,
        trust_root_path=_commercial_entitlement_keys["trust_root"],
        home=home,
    )
    assert imported.entitlement_id == "ent-test-1"
    loaded = load_entitlements(home)
    assert len(loaded) == 1
    covering = covering_entitlement(
        loaded,
        subject="rick",
        product="code-factory",
        version="0.50.0",
        now=COMMERCIAL_ENTITLEMENT_NOW,
    )
    assert covering is not None


def test_tampered_stored_copy_is_dropped(
    _commercial_entitlement_keys, tmp_path, monkeypatch
):
    from factoryline import enterprise_receipts as receipts

    envelope_path = tmp_path / "ent.json"
    envelope_path.write_text(
        json.dumps(
            _commercial_entitlement_sign(
                _commercial_entitlement_keys, _commercial_entitlement_payload()
            )
        ),
        encoding="utf-8",
    )
    home = tmp_path / "home"
    import_entitlement(
        envelope_path,
        trust_root_path=_commercial_entitlement_keys["trust_root"],
        home=home,
    )
    stored = next((home / "entitlements").glob("*.json"))
    assert len(load_entitlements(home)) == 1
    (stored.parent / "bad.json").write_bytes(b"\xff")
    (stored.parent / "truncated.json").write_text("{", encoding="utf-8")
    assert len(load_entitlements(home)) == 1
    tampered = json.loads(stored.read_text(encoding="utf-8"))
    tampered["payload_sha256"] = "0" * 64
    stored.write_text(json.dumps(tampered), encoding="utf-8")
    assert load_entitlements(home) == []

    # A partial store must short-circuit before reading any trust material.
    (home / receipts.TRUST_ROOT_FILENAME).unlink()
    monkeypatch.setattr(
        receipts,
        "_commercial_read_json",
        lambda path: pytest.fail(f"unexpected read: {path.name}"),
    )
    assert load_entitlements(home) == []


def test_conflicting_trust_root_is_refused(
    _commercial_entitlement_keys, tmp_path, monkeypatch
):
    envelope_path = tmp_path / "ent.json"
    envelope_path.write_text(
        json.dumps(
            _commercial_entitlement_sign(
                _commercial_entitlement_keys, _commercial_entitlement_payload()
            )
        ),
        encoding="utf-8",
    )
    home = tmp_path / "home"
    import_entitlement(
        envelope_path,
        trust_root_path=_commercial_entitlement_keys["trust_root"],
        home=home,
    )
    other = generate_key_material(
        out_dir=tmp_path / "other", keyid="k2", identity="i2", issuer="x"
    )
    other_envelope = sign_entitlement(
        _commercial_entitlement_payload(entitlement_id="ent-test-2"),
        private_key_path=other["private_key"],
        keyid=other["keyid"],
        identity=other["identity"],
        issuer=other["issuer"],
    )
    _pin_test_issuer(monkeypatch, _commercial_entitlement_trust_root(other))
    other_path = tmp_path / "ent2.json"
    other_path.write_text(json.dumps(other_envelope), encoding="utf-8")
    with pytest.raises(CommercialEntitlementError) as exc:
        import_entitlement(other_path, trust_root_path=other["trust_root"], home=home)
    assert exc.value.code == "E_TRUST_ROOT_CONFLICT"


def test_invalid_envelope_is_never_stored(_commercial_entitlement_keys, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": "factory.dsse.envelope.v1"}), encoding="utf-8")
    home = tmp_path / "home"
    with pytest.raises(CommercialEntitlementError):
        import_entitlement(
            bad, trust_root_path=_commercial_entitlement_keys["trust_root"], home=home
        )
    assert load_entitlements(home) == []


"""Tests for the commercial gate and its Proof Agent wiring.

The wired-route tests use fakes for the proof internals so the commercial
behavior is tested deterministically: refusal before dispatch, settlement on
completion and on internal error, and the invariant that quota state never
changes a proof result.
"""


COMMERCIAL_GATE_T0 = datetime(2027, 2, 10, 12, 0, tzinfo=timezone.utc)


def _commercial_gate_activated_policy(free=2):
    raw = dict(cp.DEFAULT_POLICY)
    raw["activation"] = True
    raw["allowances"] = dict(raw["allowances"], free_monthly_workflows=free)
    return cp.parse_policy(_reviewed_policy(raw))


def _commercial_gate_gate(tmp_path, **kwargs):
    kwargs.setdefault("policy", _commercial_gate_activated_policy())
    kwargs.setdefault("home", tmp_path)
    kwargs.setdefault("mode", "enforce")
    return CommercialGate(**kwargs)


def _commercial_gate_admit(gate, n=1, subject="rick", **kwargs):
    kwargs.setdefault("workflow_id", f"wf-{n}")
    kwargs.setdefault("idempotency_key", f"key-{n}")
    kwargs.setdefault("binding", {"scope_digest": "s", "plan_digest": "p"})
    kwargs.setdefault("now", COMMERCIAL_GATE_T0)
    return gate.admit(subject=subject, **kwargs)


def test_off_mode_is_fully_inert(tmp_path):
    gate = CommercialGate(
        policy=_commercial_gate_activated_policy(), home=tmp_path, mode="off"
    )
    admission = _commercial_gate_admit(gate)
    assert admission.decision.outcome == cp.DISABLED
    assert not (tmp_path / "usage-ledger.jsonl").exists()


def test_shadow_mode_computes_without_persisting_or_refusing(tmp_path):
    gate = CommercialGate(
        policy=_commercial_gate_activated_policy(free=0), home=tmp_path, mode="shadow"
    )
    admission = _commercial_gate_admit(gate)
    assert admission.decision.outcome == cp.UPGRADE_REQUIRED
    assert admission.admitted is True  # shadow never refuses
    assert not (tmp_path / "usage-ledger.jsonl").exists()


def test_enforce_prelaunch_policy_is_free(tmp_path):
    gate = CommercialGate(
        policy=_commercial_policy_inactive_policy(), home=tmp_path, mode="enforce"
    )
    admission = _commercial_gate_admit(gate)
    assert admission.decision.outcome == cp.PRELAUNCH_FREE
    assert admission.reservation is None


def test_enforce_allowance_then_upgrade_required(tmp_path):
    gate = _commercial_gate_gate(tmp_path)
    assert _commercial_gate_admit(gate, n=1).decision.outcome == cp.ALLOW
    assert _commercial_gate_admit(gate, n=2).decision.outcome == cp.ALLOW
    with pytest.raises(CommercialAdmissionError) as exc:
        _commercial_gate_admit(gate, n=3)
    assert exc.value.code == "E_COMMERCIAL_UPGRADE_REQUIRED"
    assert "no overage" in str(exc.value)


def test_enforce_invalid_presented_entitlement_rejected_free(tmp_path):
    gate = _commercial_gate_gate(tmp_path)
    with pytest.raises(CommercialAdmissionError) as exc:
        gate.admit(
            subject="rick",
            workflow_id="wf-x",
            idempotency_key="key-x",
            presented_envelope={"schema": "factory.dsse.envelope.v1"},
            presented_trust_root={"schema": "factory.trust.root.v1", "keys": []},
            now=COMMERCIAL_GATE_T0,
        )
    assert exc.value.code == "E_COMMERCIAL_ENTITLEMENT_INVALID"
    # rejected starts never consume allowance
    assert gate.ledger.load(COMMERCIAL_GATE_T0).used("rick", "2027-02") == 0


def test_settle_completed_counts_tool_error_releases(tmp_path):
    gate = _commercial_gate_gate(
        tmp_path, policy=_commercial_gate_activated_policy(free=2)
    )
    first = _commercial_gate_admit(gate, n=1)
    gate.settle(first, outcome="completed", now=COMMERCIAL_GATE_T0)
    second = _commercial_gate_admit(gate, n=2)
    gate.settle(second, outcome="tool_error", now=COMMERCIAL_GATE_T0)
    state = gate.ledger.load(COMMERCIAL_GATE_T0)
    assert state.used("rick", "2027-02") == 1
    third = _commercial_gate_admit(gate, n=3)  # the released slot is available again
    assert third.decision.outcome == cp.ALLOW


def test_retry_same_key_does_not_double_charge(tmp_path):
    gate = _commercial_gate_gate(
        tmp_path, policy=_commercial_gate_activated_policy(free=1)
    )
    first = _commercial_gate_admit(gate, n=1)
    gate.settle(first, outcome="completed", now=COMMERCIAL_GATE_T0)
    replay = _commercial_gate_admit(gate, n=1)
    assert replay.reservation.reservation_id == first.reservation.reservation_id
    assert gate.ledger.load(COMMERCIAL_GATE_T0).used("rick", "2027-02") == 1


def test_included_rerun_within_window_same_change(tmp_path):
    gate = _commercial_gate_gate(
        tmp_path, policy=_commercial_gate_activated_policy(free=1)
    )
    first = _commercial_gate_admit(gate, n=1)
    gate.settle(first, outcome="completed", now=COMMERCIAL_GATE_T0)
    rerun = gate.admit(
        subject="rick",
        workflow_id="wf-1-repair",
        idempotency_key="key-1-repair",
        binding={"scope_digest": "s", "plan_digest": "p", "candidate_digest": "new"},
        rerun_of="wf-1",
        now=COMMERCIAL_GATE_T0,
    )
    assert rerun.decision.outcome == cp.ALLOW_INCLUDED_RERUN
    gate.settle(rerun, outcome="completed", now=COMMERCIAL_GATE_T0)
    assert gate.ledger.load(COMMERCIAL_GATE_T0).used("rick", "2027-02") == 1


def test_rerun_scope_expansion_is_a_new_workflow(tmp_path):
    gate = _commercial_gate_gate(
        tmp_path, policy=_commercial_gate_activated_policy(free=5)
    )
    first = _commercial_gate_admit(gate, n=1)
    gate.settle(first, outcome="completed", now=COMMERCIAL_GATE_T0)
    expanded = gate.admit(
        subject="rick",
        workflow_id="wf-1-wide",
        idempotency_key="key-1-wide",
        binding={"scope_digest": "BIGGER", "plan_digest": "p"},
        rerun_of="wf-1",
        now=COMMERCIAL_GATE_T0,
    )
    assert expanded.decision.outcome == cp.ALLOW
    assert expanded.decision.counts_against_allowance is True


def test_rerun_window_expires_after_seven_days(tmp_path):
    from datetime import timedelta

    gate = _commercial_gate_gate(
        tmp_path, policy=_commercial_gate_activated_policy(free=5)
    )
    first = _commercial_gate_admit(gate, n=1)
    gate.settle(first, outcome="completed", now=COMMERCIAL_GATE_T0)
    late = gate.admit(
        subject="rick",
        workflow_id="wf-1-late",
        idempotency_key="key-1-late",
        binding={"scope_digest": "s", "plan_digest": "p"},
        rerun_of="wf-1",
        now=COMMERCIAL_GATE_T0 + timedelta(days=8),
    )
    assert late.decision.outcome == cp.ALLOW
    assert late.decision.counts_against_allowance is True


def test_rerun_slots_are_capped_at_two(tmp_path):
    gate = _commercial_gate_gate(
        tmp_path, policy=_commercial_gate_activated_policy(free=5)
    )
    first = _commercial_gate_admit(gate, n=1)
    gate.settle(first, outcome="completed", now=COMMERCIAL_GATE_T0)
    for i in (1, 2):
        rerun = gate.admit(
            subject="rick",
            workflow_id=f"wf-1-r{i}",
            idempotency_key=f"key-1-r{i}",
            binding={"scope_digest": "s", "plan_digest": "p"},
            rerun_of="wf-1",
            now=COMMERCIAL_GATE_T0,
        )
        assert rerun.decision.outcome == cp.ALLOW_INCLUDED_RERUN
        gate.settle(rerun, outcome="completed", now=COMMERCIAL_GATE_T0)
    third = gate.admit(
        subject="rick",
        workflow_id="wf-1-r3",
        idempotency_key="key-1-r3",
        binding={"scope_digest": "s", "plan_digest": "p"},
        rerun_of="wf-1",
        now=COMMERCIAL_GATE_T0,
    )
    assert third.decision.outcome == cp.ALLOW
    assert third.decision.counts_against_allowance is True


# --- Proof Agent wiring ----------------------------------------------------


def _commercial_gate_wire_fakes(monkeypatch, fail_dispatch=False):
    from factoryline import runtime_audit
    from factoryline import product_missions

    binding = {"binding_sha256": "b" * 64, "budgets": {"max_wall_seconds": 99999}}
    verification = {
        "payload_sha256": "a" * 64,
        "plan": {"candidate_sha256": "c" * 64},
    }
    receipt = {
        "lanes": [{"state": "COMPLETE"}],
        "decision": "READY_FOR_HUMAN_REVIEW",
        "receipt_sha256": "r" * 64,
        "repair_queue": [],
    }
    calls = {"dispatch": 0}

    monkeypatch.setattr(
        product_missions, "_mission_repair_snapshot", lambda *a, **k: binding
    )
    monkeypatch.setattr(
        runtime_audit, "verify_runtime_audit_plan", lambda *a, **k: verification
    )
    monkeypatch.setattr(runtime_audit, "_proof_agent_scope", lambda *a, **k: None)
    monkeypatch.setattr(runtime_audit, "_proof_agent_receipt", lambda *a, **k: receipt)

    def fake_execute(*a, **k):
        calls["dispatch"] += 1
        if fail_dispatch:
            raise RuntimeError("tool crashed")
        return {"receipt_path": "x", "receipt": receipt}

    monkeypatch.setattr(runtime_audit, "execute_runtime_audit", fake_execute)
    return calls


def _commercial_gate_run_proof_agent():
    from pathlib import Path

    from factoryline import runtime_audit

    return runtime_audit.execute_proof_agent(
        Path("plan.json"),
        Path("trust.json"),
        "t" * 64,
        Path("."),
        "env",
        Path("out"),
        mission_binding_path=Path("binding.json"),
        mission_root=Path("."),
        owner="rick",
        confirmation="RUN Proof Agent",
    )


def test_wiring_off_by_default_no_files(monkeypatch, tmp_path):
    monkeypatch.setenv("FACTORY_COMMERCIAL_HOME", str(tmp_path))
    monkeypatch.delenv("FACTORY_COMMERCIAL_MODE", raising=False)
    monkeypatch.delenv("FACTORY_COMMERCIAL_POLICY", raising=False)
    _commercial_gate_wire_fakes(monkeypatch)
    result = _commercial_gate_run_proof_agent()
    assert result["state"] == "PASS"
    assert not (tmp_path / "usage-ledger.jsonl").exists()


def test_wiring_enforce_counts_completed_runs(monkeypatch, tmp_path):
    policy_path = tmp_path / "policy.json"
    raw = dict(cp.DEFAULT_POLICY)
    raw["activation"] = True
    policy_path.write_text(json.dumps(_reviewed_policy(raw)), encoding="utf-8")
    monkeypatch.setenv("FACTORY_COMMERCIAL_HOME", str(tmp_path))
    monkeypatch.setenv("FACTORY_COMMERCIAL_MODE", "enforce")
    monkeypatch.setenv("FACTORY_COMMERCIAL_POLICY", str(policy_path))
    _commercial_gate_wire_fakes(monkeypatch)
    result = _commercial_gate_run_proof_agent()
    assert result["state"] == "PASS"
    ledger = UsageLedger(tmp_path)
    assert (
        ledger.load(COMMERCIAL_GATE_T0).used("rick", "2026-11") == 0
    )  # prelaunch free
    # activate-era clock: force a reservation directly to prove settlement path
    gate = CommercialGate(home=tmp_path, mode="enforce")
    admission = gate.admit(
        subject="rick",
        workflow_id="wf-direct",
        idempotency_key="key-direct",
        now=COMMERCIAL_GATE_T0,
    )
    gate.settle(admission, outcome="completed", now=COMMERCIAL_GATE_T0)
    assert ledger.load(COMMERCIAL_GATE_T0).used("rick", "2027-02") == 1


def test_wiring_refusal_happens_before_dispatch(monkeypatch, tmp_path):
    policy_path = tmp_path / "policy.json"
    raw = dict(cp.DEFAULT_POLICY)
    raw["activation"] = True
    raw["prelaunch_free_until"] = "2026-01-01"
    raw["allowances"] = dict(raw["allowances"], free_monthly_workflows=0)
    policy_path.write_text(json.dumps(_reviewed_policy(raw)), encoding="utf-8")
    monkeypatch.setenv("FACTORY_COMMERCIAL_HOME", str(tmp_path))
    monkeypatch.setenv("FACTORY_COMMERCIAL_MODE", "enforce")
    monkeypatch.setenv("FACTORY_COMMERCIAL_POLICY", str(policy_path))
    calls = _commercial_gate_wire_fakes(monkeypatch)

    from factoryline.runtime_audit_common import RuntimeAuditError

    with pytest.raises(RuntimeAuditError) as exc:
        _commercial_gate_run_proof_agent()
    assert exc.value.code == "E_COMMERCIAL_UPGRADE_REQUIRED"
    assert calls["dispatch"] == 0


def test_wiring_tool_error_releases_reservation(monkeypatch, tmp_path):
    policy_path = tmp_path / "policy.json"
    raw = dict(cp.DEFAULT_POLICY)
    raw["activation"] = True
    raw["prelaunch_free_until"] = "2026-01-01"
    policy_path.write_text(json.dumps(_reviewed_policy(raw)), encoding="utf-8")
    monkeypatch.setenv("FACTORY_COMMERCIAL_HOME", str(tmp_path))
    monkeypatch.setenv("FACTORY_COMMERCIAL_MODE", "enforce")
    monkeypatch.setenv("FACTORY_COMMERCIAL_POLICY", str(policy_path))
    _commercial_gate_wire_fakes(monkeypatch, fail_dispatch=True)
    real_now = datetime.now(timezone.utc)
    with pytest.raises(RuntimeError):
        _commercial_gate_run_proof_agent()
    ledger = UsageLedger(tmp_path)
    state = ledger.load(real_now)
    period = real_now.strftime("%Y-%m")
    assert state.used("rick", period) == 0


LAUNCH_T0 = datetime(2027, 2, 10, 12, 0, tzinfo=timezone.utc)
LAUNCH_PERIOD = "2027-02"


def _launch_policy_file(tmp_path, **allowance_overrides):
    raw = json.loads(json.dumps(cp.DEFAULT_POLICY))
    raw["allowances"].update(allowance_overrides)
    raw = _reviewed_policy(raw)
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


def test_bundled_allowance_requires_an_exact_revision(monkeypatch):
    from factoryline.enterprise_enforcement import default_policy

    assert default_policy().free_monthly_workflows == 15
    monkeypatch.setitem(cp.DEFAULT_POLICY, "revision", "legacy")
    with pytest.raises(cp.CommercialPolicyError, match="E_POLICY_REVISION"):
        default_policy()


def test_launch_policy_document_is_valid_and_priced():
    raw = json.loads((ROOT / "commercial-policy.v1.json").read_text(encoding="utf-8"))
    policy = cp.parse_policy(raw)
    assert raw == cp.DEFAULT_POLICY
    assert policy.revision == cp.commercial_policy_revision(raw)
    assert policy.activation is True
    assert policy.prelaunch_free_until.isoformat() == "2027-02-02"
    assert policy.seat_monthly_price == pytest.approx(12.95)
    assert raw["pricing"]["payment_provider"] == "stripe"
    assert policy == cp.default_policy()
    assert policy.seat_annual_price == 139.95
    assert policy.promotion_end.isoformat() == "2027-04-30"
    assert policy.free_monthly_workflows == 15
    assert policy.paid_monthly_workflows == 100
    assert policy.free_monthly_scans == 15
    assert policy.paid_monthly_scans == 100


def test_scan_policy_derives_from_the_policy_document():
    policy = scan_policy()
    assert policy.free_monthly_workflows == 15
    assert policy.paid_monthly_workflows == 100
    assert policy.repair_reruns_per_workflow == 0
    custom = cp.parse_policy(
        _reviewed_policy(
            dict(
                cp.DEFAULT_POLICY,
                allowances=dict(
                    cp.DEFAULT_POLICY["allowances"],
                    free_monthly_scans=5,
                    paid_monthly_scans=50,
                ),
            )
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
    inactive = cp.parse_policy(
        _reviewed_policy(dict(cp.DEFAULT_POLICY, activation=False))
    )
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
    assert effective_commercial_mode(env={"FACTORY_COMMERCIAL_MODE": "bogus"}) == "off"


def test_subject_resolution_prefers_env_then_git_then_login(monkeypatch):
    assert (
        resolve_commercial_subject(
            env={"FACTORY_COMMERCIAL_SUBJECT": "  rick@example.com "}
        )
        == "rick@example.com"
    )

    class _Proc:
        returncode = 0
        stdout = "git-user@example.com\n"

    monkeypatch.setattr("subprocess.run", lambda *a, **k: _Proc())
    assert resolve_commercial_subject(env={}) == "git-user@example.com"

    def _boom(*a, **k):
        raise OSError("no git")

    monkeypatch.setattr("subprocess.run", _boom)
    import getpass

    assert resolve_commercial_subject(env={}) == getpass.getuser()


def _freeze_scan_clock(monkeypatch):
    """Run the scan path on the launch-era clock (2027-02-10)."""

    class _FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return LAUNCH_T0

    monkeypatch.setattr("factoryline.enterprise_enforcement.datetime", _FrozenDatetime)


def test_scan_gate_allows_two_free_scans_then_refuses(monkeypatch, tmp_path):
    _scan_env(monkeypatch, tmp_path, free_monthly_scans=2)
    _freeze_scan_clock(monkeypatch)
    root_a = tmp_path / "a"
    root_b = tmp_path / "b"
    root_c = tmp_path / "c"
    for root in (root_a, root_b, root_c):
        root.mkdir()
    for root in (root_a, root_b):
        admission = admit_scan(
            subject="rick",
            root=root,
            staged=False,
            deep=True,
            version="0.53.0",
            now=LAUNCH_T0,
        )
        assert admission is not None
        settle_scan(admission, outcome="completed")
    scan_state = UsageLedger(tmp_path / "scans").load(LAUNCH_T0)
    assert scan_state.used("rick", LAUNCH_PERIOD) == 2
    # scans never touch the workflow ledger
    assert UsageLedger(tmp_path).load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 0
    with pytest.raises(CommercialAdmissionError) as exc:
        admit_scan(
            subject="rick",
            root=root_c,
            staged=False,
            deep=True,
            version="0.53.0",
            now=LAUNCH_T0,
        )
    assert exc.value.code == "E_COMMERCIAL_UPGRADE_REQUIRED"
    assert "full security scans" in exc.value.message
    assert "full security scans" in exc.value.decision.reason


def test_scan_gate_tool_error_releases_and_retry_counts_when_completed(
    monkeypatch, tmp_path
):
    _scan_env(monkeypatch, tmp_path)
    _freeze_scan_clock(monkeypatch)
    root = tmp_path / "a"
    root.mkdir()
    first = admit_scan(
        subject="rick",
        root=root,
        staged=False,
        deep=True,
        version="0.53.0",
        now=LAUNCH_T0,
    )
    settle_scan(first, outcome="tool_error")
    assert (
        UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 0
    )
    second = admit_scan(
        subject="rick",
        root=root,
        staged=False,
        deep=True,
        version="0.53.0",
        now=LAUNCH_T0,
    )
    assert second.reservation.reservation_id != first.reservation.reservation_id
    settle_scan(second, outcome="completed")
    assert (
        UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 1
    )
    next_scan = admit_scan(
        subject="rick",
        root=root,
        staged=False,
        deep=True,
        version="0.53.0",
        now=LAUNCH_T0,
    )
    assert next_scan.reservation.reservation_id != second.reservation.reservation_id
    settle_scan(next_scan, outcome="completed")
    assert (
        UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 2
    )


def test_scan_gate_rolls_over_to_a_fresh_month(monkeypatch, tmp_path):
    _scan_env(monkeypatch, tmp_path)
    _freeze_scan_clock(monkeypatch)
    march = datetime(2027, 3, 1, 12, 0, tzinfo=timezone.utc)
    for index in (1, 2):
        root = tmp_path / f"r{index}"
        root.mkdir()
        admission = admit_scan(
            subject="rick",
            root=root,
            staged=False,
            deep=True,
            version="0.53.0",
            now=LAUNCH_T0,
        )
        settle_scan(admission, outcome="completed")
    assert (
        UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 2
    )
    root = tmp_path / "r3"
    root.mkdir()
    admission = admit_scan(
        subject="rick",
        root=root,
        staged=False,
        deep=True,
        version="0.53.0",
        now=march,
    )
    assert admission is not None
    settle_scan(admission, outcome="completed")
    assert UsageLedger(tmp_path / "scans").load(march).used("rick", "2027-03") == 1


def test_local_scan_runs_when_explicit_scan_gate_is_exhausted(
    monkeypatch, tmp_path, capsys
):
    _scan_env(monkeypatch, tmp_path, free_monthly_scans=0)
    _freeze_scan_clock(monkeypatch)
    from factoryline import cli_first_lap

    calls = {"scans": 0}

    def _fake_scan(args, *, scan_scope=None):
        assert scan_scope == (None if args.staged else {"scope": "full"})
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
    assert cli_first_lap._run_scan(args) == 0
    assert calls["scans"] == 1
    assert "scan refused" not in capsys.readouterr().err
    assert (
        admit_scan(
            subject="rick",
            root=tmp_path,
            staged=True,
            deep=False,
            version="0.52.4",
        )
        is None
    )
    args.staged = True
    monkeypatch.setattr(cli_first_lap, "_scan_staged", _fake_scan)
    assert cli_first_lap._run_scan(args) == 0
    assert calls["scans"] == 2


def test_metered_scan_settles_once_and_status_never_spends(monkeypatch, tmp_path):
    from factoryline import cli_first_lap, enterprise_enforcement as billing
    from factoryline.cli_enterprise import run_metered_scan

    _scan_env(monkeypatch, tmp_path, free_monthly_scans=2)
    _freeze_scan_clock(monkeypatch)
    options = argparse.Namespace(root=str(tmp_path), deep=True, json=True)

    def status():
        return billing.commercial_status(now=LAUNCH_T0, version=__version__)["usage"]

    def completed(args, staged):
        assert args.deep and not staged
        return {"verdict": "BLOCKED"}, 2, True

    def failed(args, staged):
        raise OSError("read interrupted")

    assert status()["scans"]["used"] == 0
    monkeypatch.setattr(cli_first_lap, "_execute_scan_request", failed)
    with pytest.raises(OSError, match="read interrupted"):
        run_metered_scan(options, billing)
    assert status()["scans"]["used"] == 0
    monkeypatch.setattr(cli_first_lap, "_execute_scan_request", completed)
    assert run_metered_scan(options, billing) == 2
    after = status()
    assert after["scans"]["used"] == after["scans"]["remaining"] == 1
    assert after["workflows"]["used"] == 0
    assert status() == after


def test_local_scan_never_reserves_or_charges_even_on_error(monkeypatch, tmp_path):
    _scan_env(monkeypatch, tmp_path)
    _freeze_scan_clock(monkeypatch)
    from factoryline import cli_first_lap

    def _fake_scan(args, *, scan_scope):
        assert scan_scope == {"scope": "full"}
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
    assert (
        UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 0
    )

    def _boom(args, *, scan_scope):
        assert scan_scope == {"scope": "full"}
        raise ValueError("boom")

    monkeypatch.setattr(cli_first_lap, "_workspace_scan", _boom)
    assert cli_first_lap._run_scan(args) == 2
    # Neither a completed local audit nor a tool error spends an allowance.
    assert (
        UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 0
    )

    def _blocked(args, *, scan_scope):
        assert scan_scope == {"scope": "full"}
        return {
            "schema": "factory.repo-scan.v1",
            "state": "BLOCKED",
            "verdict": "BLOCKED",
            "static_security": {"state": "INVALID"},
        }

    monkeypatch.setattr(cli_first_lap, "_workspace_scan", _blocked)
    assert cli_first_lap._run_scan(args) == 2
    assert (
        UsageLedger(tmp_path / "scans").load(LAUNCH_T0).used("rick", LAUNCH_PERIOD) == 0
    )


def test_offline_scan_child_freezes_gc_survivors_only_during_the_scan():
    # The pytest worker may already own a frozen heap. Exercise both states
    # in a disposable interpreter without ever unfreezing the test runner.
    script = """
import gc, sys
from factoryline import cli_first_lap, worker_budget

hook = worker_budget._freeze_full_collection_survivors
callbacks = gc.callbacks.copy()
assert hook not in callbacks

def failing_scan(args):
    gc.collect()
    assert (hook in gc.callbacks) is not prefrozen
    assert gc.get_freeze_count() > 0
    raise RuntimeError("scan failed")

cli_first_lap._run_scan = failing_scan
sys.argv = ["scan-child", "scan", "--root", "."]
gc.unfreeze()
for prefrozen in (False, True):
    if prefrozen:
        gc.freeze()
    try:
        cli_first_lap._offline_scan_child()
    except RuntimeError as exc:
        assert str(exc) == "scan failed"
    else:
        raise AssertionError("lost the scan failure")
    assert gc.callbacks == callbacks
    assert bool(gc.get_freeze_count()) is prefrozen
"""
    result = subprocess.run(
        [sys.executable, "-B", "-c", script],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr


def test_unknown_stripe_event_keeps_external_event_name_out_of_logs(caplog):
    event_type = "unsupported.fixture.event"
    with caplog.at_level("DEBUG", logger="factoryline.commercial.entitlements"):
        outcome = handle_stripe_event({"type": event_type}, config=None, state=None)

    assert outcome == {"handled": False, "reason": "ignored"}
    assert "ignoring unrecognized Stripe event" in caplog.text
    assert event_type not in caplog.text


def test_service_exports_paid_statuses_through_cli():
    from factoryline.cli_enterprise import ISSUABLE_SUBSCRIPTION_STATUSES

    assert ISSUABLE_SUBSCRIPTION_STATUSES == {"active"}


def test_stripe_signature_verification():
    secret = secrets.token_hex(32)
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
        payload=payload,
        signature_header=header,
        secret="whsec-wrong",
        now=float(timestamp),
    )
    assert not verify_stripe_signature(
        payload=payload,
        signature_header=header,
        secret=secret,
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
        stripe_price_ids=frozenset({"price_cf_launch"}),
        stripe_payment_link="plink_full",
    ), material


def _checkout_event(customer="cus_1", subject="rick@example.com"):
    return {
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": customer,
                "mode": "subscription",
                "payment_status": "paid",
                "payment_link": "plink_full",
                "subscription": "sub_1",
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
                "items": {
                    "data": [
                        {
                            "price": {"id": "price_cf_launch"},
                            "quantity": 2,
                            "current_period_start": 1790000000,
                            "current_period_end": 1792592000,
                        }
                    ]
                },
            }
        },
    }


def test_stripe_events_issue_and_revoke_entitlements(tmp_path):
    config, _material = _service_config(tmp_path)
    state = ServiceState(config.state_path)
    state.load()
    outcome = handle_stripe_event(_checkout_event(), config=config, state=state)
    assert outcome["handled"] is True
    assert outcome["checkout_bound"] is True
    assert state.subject_for("cus_1") is None
    outcome = handle_stripe_event(_subscription_event(), config=config, state=state)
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
    assert (
        handle_stripe_event(
            {"type": "invoice.payment_failed", "data": {"object": {}}},
            config=config,
            state=state,
        )["handled"]
        is False
    )


def test_subscription_before_checkout_is_retryable_and_allowlisted(tmp_path):
    config, _material = _service_config(tmp_path)
    state = ServiceState(config.state_path)
    state.load()
    pending = handle_stripe_event(_subscription_event(), config=config, state=state)
    assert pending == {
        "handled": False,
        "reason": "missing_subject",
        "retryable": True,
    }
    handle_stripe_event(_checkout_event(), config=config, state=state)
    applied = handle_stripe_event(_subscription_event(), config=config, state=state)
    assert applied["handled"] is True

    unrelated = _subscription_event()
    unrelated["data"]["object"]["items"]["data"][0]["price"]["id"] = (
        "price_other_product"
    )
    ignored = handle_stripe_event(unrelated, config=config, state=state)
    assert ignored == {"handled": False, "reason": "unrecognized_price"}


def test_license_key_save_failure_rolls_back_memory(tmp_path, monkeypatch):
    config, _material = _service_config(tmp_path)
    state = ServiceState(config.state_path)
    state.load()

    def fail_save():
        raise OSError("disk full")

    monkeypatch.setattr(state, "_save_locked", fail_save)
    with pytest.raises(OSError, match="disk full"):
        state.mint_license_key(customer_id="cus_1", subject="rick@example.com")
    assert state.customer_for_license_key("unissued") is None
    assert state.subject_for("cus_1") is None
    assert (
        handle_stripe_event(
            {"type": "customer.updated", "data": {"object": {}}},
            config=config,
            state=state,
        )["handled"]
        is False
    )
    # a subscription with no known subject issues nothing
    assert (
        handle_stripe_event(
            _subscription_event(customer="cus_unknown"),
            config=config,
            state=state,
        )["handled"]
        is False
    )


def test_license_key_activation_round_trip(monkeypatch, tmp_path, capsys):
    config, _material = _service_config(tmp_path)
    state = ServiceState(config.state_path)
    state.load()
    handle_stripe_event(_checkout_event(), config=config, state=state)
    event = _subscription_event()
    moment = LAUNCH_T0
    item = event["data"]["object"]["items"]["data"][0]
    item.update(
        current_period_start=int(moment.timestamp()) - 30,
        current_period_end=int((moment + timedelta(days=30)).timestamp()),
    )
    handle_stripe_event(event, config=config, state=state)
    license_key = state.mint_license_key(
        customer_id="cus_1", subject="rick@example.com"
    )
    raw = config.state_path.read_bytes()
    assert license_key.encode() not in raw and b"rick@example.com" not in raw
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

    _pin_test_issuer(monkeypatch, config.effective_trust_root())
    # the same key activates through the CLI and imports the entitlement
    monkeypatch.setenv("FACTORY_COMMERCIAL_HOME", str(tmp_path))
    from factoryline.cli import main

    config.port = 0
    server = EntitlementHTTPServer(config)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        monkeypatch.chdir(tmp_path)
        assert (
            main(
                [
                    "commercial",
                    "activate",
                    "--service-url",
                    f"http://127.0.0.1:{port}",
                    "--",  # URL-safe keys can start with a dash.
                    license_key,
                ]
            )
            == 0
        )
        assert license_key not in capsys.readouterr().out
    finally:
        server.shutdown()
        server.server_close()
    from factoryline.enterprise_receipts import load_entitlements

    loaded = load_entitlements(tmp_path)
    assert len(loaded) == 1
    assert loaded[0].subject == "rick@example.com"
    assert not (tmp_path / "license-key").exists()

    monkeypatch.setenv("FACTORY_COMMERCIAL_SUBJECT", loaded[0].subject)
    monkeypatch.setenv("FACTORY_COMMERCIAL_MODE", "enforce")
    monkeypatch.setenv("FACTORY_COMMERCIAL_OFFLINE", "1")
    monkeypatch.delenv("FACTORY_COMMERCIAL_POLICY", raising=False)
    monkeypatch.setattr("factoryline.utc_now", lambda: moment)
    scan_args = dict(
        subject=loaded[0].subject,
        root=tmp_path,
        staged=False,
        deep=True,
        version="0.56.1",
        now=moment,
    )
    limit = cp.default_policy().paid_monthly_scans
    _freeze_scan_clock(monkeypatch)
    workspace = tmp_path / "scan-workspace"
    workspace.mkdir()
    (workspace / "example.py").write_text("def size(text):\n    return len(text)\n")
    command = ["commercial", "scan", "--root", str(workspace), "--json"]
    assert main(command) == 4
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["state"] == "INCOMPLETE"
    assert receipt["gate"]["decision"] == "BLOCKED"
    assert receipt["gate"]["reasons"] == ["incomplete_coverage"]
    assert receipt["schema"] == "factory.repo-scan.v1"
    with monkeypatch.context() as failure:
        failure.setattr(
            "factoryline.cli_first_lap._execute_scan_request",
            lambda *_: ({"state": "INVALID"}, 2, False),
        )
        assert main(command) == 2
        assert json.loads(capsys.readouterr().out)["state"] == "INVALID"
    for _ in range(limit - 1):
        settle_scan(admit_scan(**scan_args), outcome="completed")
    assert main(command) == 2
    refusal = json.loads(capsys.readouterr().out)
    assert refusal["decision"]["used"] == limit
    assert refusal["decision"]["remaining"] == 0
    assert "resets " in refusal["message"]
    with pytest.raises(CommercialAdmissionError) as exc:
        admit_scan(**scan_args)
    assert f"{limit}/{limit}" in exc.value.message
    assert cp.allowance_reset(cp.period_for(moment)) in exc.value.message
    assert main(["status", "--root", str(tmp_path), "--json"]) == 0
    status = json.loads(capsys.readouterr().out)["commercial"]
    assert status["seat"] == "full_suite"
    assert status["usage"]["scans"]["used"] == limit
    assert status["usage"]["scans"]["remaining"] == 0
    assert status["usage"]["workflows"]["used"] == 0
    assert loaded[0].subject not in json.dumps(status)


def test_subscription_requires_a_configured_code_factory_price(tmp_path):
    config, _material = _service_config(tmp_path)
    state = ServiceState(config.state_path)
    state.load()
    handle_stripe_event(_checkout_event(), config=config, state=state)
    event = _subscription_event()
    event["data"]["object"]["items"]["data"][0]["price"]["id"] = (
        "price_for_another_product"
    )
    outcome = handle_stripe_event(event, config=config, state=state)
    assert outcome == {"handled": False, "reason": "unrecognized_price"}
    assert state.entitlement_for("cus_1") is None


def test_webhook_returns_retryable_status_when_subscription_precedes_checkout(
    tmp_path,
):
    import httpx

    config, _material = _service_config(tmp_path)
    config.port = 0
    server = EntitlementHTTPServer(config)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        event = _subscription_event()
        payload = json.dumps(event).encode("utf-8")
        timestamp = int(time.time())
        signed = str(timestamp).encode("ascii") + b"." + payload
        signature = hmac.new(
            config.webhook_secret.encode("utf-8"), signed, hashlib.sha256
        ).hexdigest()
        response = httpx.post(
            f"http://127.0.0.1:{server.server_address[1]}/stripe-webhook",
            content=payload,
            headers={
                "Content-Type": "application/json",
                "Stripe-Signature": f"t={timestamp},v1={signature}",
            },
        )
        assert response.status_code == 503
        assert response.json()["reason"] == "missing_subject"
    finally:
        server.shutdown()
        server.server_close()


def test_scan_settlement_uses_the_admitting_policy_and_ledger(monkeypatch, tmp_path):
    _scan_env(monkeypatch, tmp_path)
    _freeze_scan_clock(monkeypatch)
    admission = admit_scan(
        subject="rick@example.com",
        root=tmp_path,
        staged=False,
        deep=True,
        version="0.52.4",
    )
    assert admission.decision.outcome == cp.ALLOW
    reservation_id = admission.reservation.reservation_id
    monkeypatch.setattr(
        cp,
        "_scan_gate",
        lambda **_kwargs: pytest.fail("settlement reloaded the current policy"),
    )
    settle_scan(admission, outcome="completed")
    state = UsageLedger(tmp_path / "scans").load(LAUNCH_T0)
    assert state.reservations[reservation_id].status == "finalized"
    assert state.used("rick@example.com", LAUNCH_PERIOD) == 1


@pytest.mark.parametrize("mode", ["off", "shadow", "enforce"])
@pytest.mark.parametrize("flags", [[], ["--static-only"], ["--deep"]])
def test_local_cli_audit_does_not_touch_commercial_services(
    monkeypatch, tmp_path, capsys, mode, flags
):
    from factoryline import assembly_process, cli_bootstrap

    monkeypatch.setenv("FACTORY_COMMERCIAL_MODE", mode)
    monkeypatch.setenv("FACTORY_COMMERCIAL_HOME", str(tmp_path / "billing"))
    monkeypatch.setattr(cp, "admit_scan", lambda **_: pytest.fail("local admission"))
    monkeypatch.setattr(
        cp, "settle_scan", lambda *a, **kw: pytest.fail("local settlement")
    )
    # The CLI now isolates analysis. Stub only that process boundary so the
    # admission and settlement traps still cover the real console path.
    calls = []

    def offline_scan(executable, argv, cwd, **options):
        assert "_scan_worker" in argv[2]
        request, _ = json.loads(argv[-1])
        assert Path(request["root"]) == tmp_path
        assert request["deep"] == ("--static-only" not in flags)
        calls.append(options["timeout"])
        result = {"schema": "factory.repo-scan.v1", "state": "PASS", "verdict": "PASS"}
        return {
            "ok": True,
            "reason": "",
            "stdout": json.dumps({"result": result, "stats": {}}).encode(),
        }

    monkeypatch.setattr(assembly_process, "run_cli_detailed", offline_scan)
    assert cli_bootstrap.main(["scan", str(tmp_path), "--json", *flags]) == 0
    assert calls == [270 if "--deep" in flags else 90]
    assert json.loads(capsys.readouterr().out)["verdict"] == "PASS"
    assert not (tmp_path / "billing").exists()


def test_activation_saves_binding_and_refresh_updates_expired_entitlement(
    monkeypatch, tmp_path, capsys
):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from factoryline.cli_enterprise import (
        DEFAULT_ENTITLEMENT_SERVICE_URL,
        refresh_entitlement_from_service,
    )
    from factoryline.enterprise_receipts import load_activation_binding

    home = tmp_path / "commercial"
    monkeypatch.setenv("FACTORY_COMMERCIAL_HOME", str(home))
    monkeypatch.setenv("FACTORY_COMMERCIAL_SUBJECT", "buyer@example.com")
    priv = Ed25519PrivateKey.generate()
    key_path = tmp_path / "issuer.pem"
    key_path.write_bytes(
        priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cfg = ServiceConfig(
        signing_key_path=key_path,
        keyid="k1",
        identity="issuer@example.com",
        issuer="issuer@example.com",
        covered_min="0.0.0",
        covered_max="9.9.9",
        state_path=tmp_path / "state.json",
        webhook_secret="whsec_test",
        host="127.0.0.1",
        port=0,
        stripe_price_ids=frozenset({"price_monthly"}),
        stripe_payment_link="plink_full",
    )
    _pin_test_issuer(monkeypatch, cfg.effective_trust_root())
    server = EntitlementHTTPServer(cfg)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        handle_stripe_event(
            {
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "customer": "cus_refresh_1",
                        "customer_email": "buyer@example.com",
                        "mode": "subscription",
                        "payment_status": "paid",
                        "payment_link": "plink_full",
                        "subscription": "sub_refresh_1",
                    }
                },
            },
            config=cfg,
            state=server.state,
        )
        license_key = server.state.mint_license_key(
            customer_id="cus_refresh_1", subject="buyer@example.com"
        )
        now_ts = int(datetime.now(timezone.utc).timestamp())
        handle_stripe_event(
            {
                "id": "evt_p1",
                "type": "customer.subscription.created",
                "created": now_ts,
                "data": {
                    "object": {
                        "id": "sub_refresh_1",
                        "customer": "cus_refresh_1",
                        "status": "active",
                        "items": {
                            "data": [
                                {
                                    "price": {"id": "price_monthly"},
                                    "quantity": 1,
                                    "current_period_start": now_ts - 3600,
                                    "current_period_end": now_ts + 86400,
                                }
                            ]
                        },
                    }
                },
            },
            config=cfg,
            state=server.state,
        )
        parser = argparse.ArgumentParser()
        add_commercial_parser(parser.add_subparsers(dest="cmd", required=True))
        assert (
            run_commercial(
                parser.parse_args(
                    [
                        "commercial",
                        "activate",
                        f"--license-key={license_key}",
                        "--service-url",
                        url,
                    ]
                )
            )
            == 0
        )
        activated_out = json.loads(capsys.readouterr().out)
        assert activated_out["refresh_saved"] is True
        assert activated_out["subject_alignment"]["aligned"] is True
        binding = load_activation_binding(home)
        assert binding is not None and binding["service_url"] == url

        # Renew period 2 via webhook and verify explicit refresh picks it up
        handle_stripe_event(
            {
                "id": "evt_p2",
                "type": "customer.subscription.updated",
                "created": now_ts + 10,
                "data": {
                    "object": {
                        "id": "sub_refresh_1",
                        "customer": "cus_refresh_1",
                        "status": "active",
                        "items": {
                            "data": [
                                {
                                    "price": {"id": "price_monthly"},
                                    "quantity": 1,
                                    "current_period_start": now_ts + 10,
                                    "current_period_end": now_ts + 31 * 86400,
                                }
                            ]
                        },
                    }
                },
            },
            config=cfg,
            state=server.state,
        )
        refreshed = refresh_entitlement_from_service(home=home)
        assert refreshed["refreshed"] is True
        assert refreshed["changed"] is True
        assert DEFAULT_ENTITLEMENT_SERVICE_URL
    finally:
        server.shutdown()
        server.server_close()


def test_auto_refresh_and_subject_alignment_doctor_and_proof_agent(
    monkeypatch, tmp_path, capsys
):
    from factoryline.enterprise_receipts import save_activation_binding
    from factoryline.runtime_audit import _commercial_admission

    keys = generate_key_material(
        out_dir=tmp_path / "keys", keyid="k1", identity="iss", issuer="iss"
    )
    home = tmp_path / "commercial"
    monkeypatch.setenv("FACTORY_COMMERCIAL_HOME", str(home))
    monkeypatch.setenv("FACTORY_COMMERCIAL_MODE", "enforce")
    _pin_test_issuer(monkeypatch, _commercial_entitlement_trust_root(keys))
    monkeypatch.setenv("FACTORY_COMMERCIAL_SUBJECT", "Alice <alice@co.com>")

    # 1. Angle-email display format matches canonical email entitlement
    now = datetime(2027, 2, 10, 12, 0, tzinfo=timezone.utc)
    past_env = sign_entitlement(
        {
            "schema": "factory.commercial.entitlement.v1",
            "entitlement_id": "ent-old",
            "subject": "alice@co.com",
            "product": "code-factory",
            "covered_versions": {"min": "0.0.0", "max": "9.9.9"},
            "seats": 1,
            "not_before": "2027-01-01T00:00:00+00:00",
            "not_after": "2027-02-01T00:00:00+00:00",
        },
        private_key_path=keys["private_key"],
        keyid="k1",
        identity="iss",
        issuer="iss",
    )
    ep = tmp_path / "old-ent.json"
    ep.write_text(json.dumps(past_env), encoding="utf-8")
    import_entitlement(ep, trust_root_path=keys["trust_root"], home=home)

    # Without activation binding or while offline, refuses cleanly with ENTITLEMENT_EXPIRED
    save_activation_binding(
        service_url="http://127.0.0.1:9999",
        license_key="lic-abc",
        subject="alice@co.com",
        entitlement_id="ent-old",
        not_after="2027-02-01T00:00:00+00:00",
        home=home,
    )
    monkeypatch.setenv("FACTORY_COMMERCIAL_OFFLINE", "1")
    gate = CommercialGate(policy=default_policy(), home=home, mode="enforce")
    with pytest.raises(CommercialAdmissionError) as exc_info:
        gate.admit(
            subject="Alice <alice@co.com>",
            workflow_id="wf-1",
            idempotency_key="k-1",
            version="0.52.6",
            now=now,
        )
    assert "factory commercial refresh" in exc_info.value.message

    # When auto-refresh succeeds, fresh entitlement is imported and gate admits cleanly
    monkeypatch.delenv("FACTORY_COMMERCIAL_OFFLINE", raising=False)
    fresh_env = sign_entitlement(
        {
            "schema": "factory.commercial.entitlement.v1",
            "entitlement_id": "ent-new",
            "subject": "alice@co.com",
            "product": "code-factory",
            "covered_versions": {"min": "0.0.0", "max": "9.9.9"},
            "seats": 1,
            "not_before": "2027-02-01T00:00:00+00:00",
            "not_after": "2027-03-01T00:00:00+00:00",
        },
        private_key_path=keys["private_key"],
        keyid="k1",
        identity="iss",
        issuer="iss",
    )

    def fake_refresh(*, service_url=None, license_key=None, home=None, timeout=10.0):
        assert timeout == 3.0
        fp = tmp_path / "fresh-ent.json"
        fp.write_text(json.dumps(fresh_env), encoding="utf-8")
        ent = import_entitlement(fp, trust_root_path=keys["trust_root"], home=home)
        return {"refreshed": True, "changed": True, "entitlement": ent.as_dict()}

    monkeypatch.setattr(cp, "refresh_entitlement_from_service", fake_refresh)
    admitted = gate.admit(
        subject="Alice <alice@co.com>",
        workflow_id="wf-1",
        idempotency_key="k-1",
        version="0.52.6",
        now=now,
    )
    assert admitted.decision.outcome == cp.ALLOW

    # 2. Mismatched subject -> UPGRADE_REQUIRED includes alignment hint & doctor catches it
    monkeypatch.setenv("FACTORY_COMMERCIAL_SUBJECT", "bob-other-login")
    parser = argparse.ArgumentParser()
    add_commercial_parser(parser.add_subparsers(dest="cmd", required=True))
    capsys.readouterr()
    assert run_commercial(parser.parse_args(["commercial", "doctor", "--json"])) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["subject"]["aligned"] is False
    assert any(issue["code"] == "SUBJECT_MISMATCH" for issue in doc["issues"])
    assert "lic-abc" not in json.dumps(doc)  # license_key never leaked in doctor output

    # 3. Proof Agent uses explicit FACTORY_COMMERCIAL_SUBJECT over owner when set
    monkeypatch.setenv("FACTORY_COMMERCIAL_SUBJECT", "alice@co.com")
    seen_subjects = []

    def capture_admit(self, **kwargs):
        seen_subjects.append(kwargs["subject"])
        return None

    monkeypatch.setattr(cp.CommercialGate, "admit", capture_admit)
    _commercial_admission(
        owner="local-display-owner",
        binding={"binding_sha256": "b" * 64},
        verification={"payload_sha256": "p" * 64},
    )
    assert seen_subjects == ["alice@co.com"]


def _commercial_lifecycle_fixture(**overrides):
    from factoryline import canonical_sha

    payload = _commercial_entitlement_payload(**overrides)
    return entitlement_from_payload(payload, payload_sha256=canonical_sha(payload))


def test_commercial_subject_alignment_respects_explicit_owner(tmp_path, monkeypatch):
    from factoryline import cli_bootstrap, enterprise_receipts

    subject = "Alice Cooper <ALICE@example.invalid>"
    entitlement = _commercial_lifecycle_fixture(subject=subject)
    monkeypatch.setattr(
        enterprise_receipts, "_git_user_email", lambda: "wrong@example.invalid"
    )
    monkeypatch.setattr(
        enterprise_receipts, "load_entitlements", lambda home: [entitlement]
    )
    assert (
        enterprise_receipts.normalize_commercial_subject("  Alice\tCooper  ")
        == "Alice Cooper"
    )

    explicit = cli_bootstrap.resolve_commercial_subject_info(
        env={"FACTORY_COMMERCIAL_SUBJECT": "alice@example.invalid"}, home=tmp_path
    )
    assert explicit["aligned"] and explicit["source"] == "env"
    assert explicit["entitlement_subjects"] == [subject]

    diagnostic = cli_bootstrap.resolve_commercial_subject_info(env={}, home=tmp_path)
    assert diagnostic["source"] == "git" and diagnostic["aligned"] is False
    assert "wrong@example.invalid" in diagnostic["warning"]
    assert subject in diagnostic["remediation"]


@pytest.mark.parametrize(
    ("relative_to_expiration", "status", "refresh"),
    [
        (-365, "not_yet_valid", False),
        (-10, "active", False),
        (-7, "expiring_soon", True),
        (1, "expired", True),
    ],
)
def test_entitlement_lifecycle_bounds_the_renewal_window(
    relative_to_expiration, status, refresh
):
    from factoryline.enterprise_receipts import entitlement_lifecycle

    entitlement = _commercial_lifecycle_fixture()
    now = entitlement.not_after + timedelta(days=relative_to_expiration)
    result = entitlement_lifecycle(entitlement, now=now)
    assert (result["status"], result["needs_refresh"]) == (status, refresh)


def test_mismatched_entitlement_for_ignores_expired_wrong_product_and_covered_seat():
    from factoryline.enterprise_receipts import mismatched_entitlement_for

    applicable = _commercial_lifecycle_fixture(subject="Other")
    expired = _commercial_lifecycle_fixture(
        subject="Other", not_after="2027-01-31T00:00:00+00:00"
    )
    unrelated = _commercial_lifecycle_fixture(
        subject="Other", product="another-product"
    )
    covered = _commercial_lifecycle_fixture(subject=" RICK ")
    args = {
        "subject": "Rick",
        "product": "code-factory",
        "version": "0.50.0",
        "now": COMMERCIAL_ENTITLEMENT_NOW,
    }
    assert mismatched_entitlement_for([expired, unrelated, covered], **args) is None
    assert (
        mismatched_entitlement_for([expired, unrelated, covered, applicable], **args)
        == applicable
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"mode": "payment", "payment_link": "plink_tip"},
        {"mode": "payment"},
        {"payment_status": "unpaid"},
        {"payment_link": "plink_tip"},
        {"payment_link": None},
        {"subscription": None},
    ],
)
def test_unrelated_or_unpaid_checkout_never_binds_or_reassigns(tmp_path, changes):
    cfg, _ = _service_config(tmp_path)
    state = ServiceState(cfg.state_path)
    state.load()
    event = _checkout_event(subject="stranger@example.org")
    event["data"]["object"].update(changes)
    assert not handle_stripe_event(event, config=cfg, state=state)["handled"]
    assert not cfg.state_path.exists()
    handle_stripe_event(_checkout_event(), config=cfg, state=state)
    handle_stripe_event(_subscription_event(), config=cfg, state=state)
    original = cfg.state_path.read_bytes()
    assert not handle_stripe_event(event, config=cfg, state=state)["handled"]
    assert original == cfg.state_path.read_bytes()


def test_checkout_binding_replay_price_and_deletion_tie(tmp_path):
    cfg, _ = _service_config(tmp_path)
    state = ServiceState(cfg.state_path)
    state.load()

    def apply(event):
        return handle_stripe_event(event, config=cfg, state=state)

    checkout = _checkout_event()
    checkout["data"]["object"]["metadata"]["seat_subject"] = "other@example.org"
    assert (
        apply(checkout) == apply(checkout) == {"handled": True, "checkout_bound": True}
    )
    assert (
        apply(_checkout_event(subject="other@example.org"))["reason"]
        == "conflicting_checkout"
    )
    assert apply(_subscription_event(sub_id="sub_wrong"))["retryable"]
    assert apply(_subscription_event(customer="cus_wrong"))["retryable"]
    wrong = _subscription_event()
    wrong["data"]["object"]["items"]["data"][0]["price"]["id"] = "price_unrelated"
    assert apply(wrong)["reason"] == "unrecognized_price"
    reloaded = ServiceState(cfg.state_path)
    reloaded.load()
    assert not reloaded._data["license_keys"]
    assert reloaded.checkout_subject("cus_1", "sub_1") == "rick@example.com"
    assert reloaded.checkout_subject("cus_other", "sub_1") is None
    assert reloaded.checkout_subject("cus_1", "sub_other") is None
    event = dict(_subscription_event(), created=42)
    assert apply(event)["handled"]
    assert state.subject_for("cus_1") == "rick@example.com"
    assert not apply(event)["handled"]
    assert apply(dict(event, type="customer.subscription.deleted"))["revoked"]
    assert not apply(event)["handled"]
    assert state.entitlement_for("cus_1") is None


def test_checkout_claim_is_time_limited_and_bound_to_one_seat(tmp_path):
    from factoryline import entitlement_http_server as billing

    state = ServiceState(tmp_path / "state")
    state.bind_checkout("cus_demo", "sub_demo", "a@example.invalid")
    session = "cs_live_" + "fixture" * 7
    obj = {"id": session, "customer": "cus_demo"}
    billing._prepare_delivery(state, obj, {"created": 1}, "sub_demo")
    d = state._data["delivery"]
    assert session not in str(d)
    assert d["digest"] == billing._checkout_digest(session, " A@example.invalid ")
    assert d["digest"] != billing._checkout_digest(session, "other@example.invalid")
    assert not billing._checkout_digest("cs_test_" + "f" * 64, "a@example.invalid")
    del d["digest"]
    billing._prepare_delivery(state, obj, {"created": 300}, "sub_demo")
    assert "digest" not in state._data["delivery"]


@pytest.fixture
def hosted_billing(tmp_path, monkeypatch):
    import base64
    from factoryline import entitlement_http_server as billing

    local, _ = _service_config(tmp_path)
    monkeypatch.setenv(
        "ISSUER_PEM_B64", base64.b64encode(local.signing_key_path.read_bytes()).decode()
    )
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_synthetic")
    monkeypatch.setenv("FULL_SUITE_LINK_ID", "plink_month")
    monkeypatch.setenv("FULL_SUITE_PRICE_ID", "price_month")
    monkeypatch.setenv("FULL_SUITE_ANNUAL_LINK_ID", "plink_year")
    monkeypatch.setenv("FULL_SUITE_ANNUAL_PRICE_ID", "price_year")
    config = billing._billing_config_for(tmp_path)
    state = billing._PostgresState(config.state_path)

    def apply(event):
        return billing._billing_reconcile(state, config, event)

    return state, config, apply


@pytest.mark.parametrize(
    "key,value",
    [
        ("LINK", None),
        ("PRICE", None),
        ("LINK", ""),
        ("PRICE", "  "),
        ("LINK", "plink_month"),
        ("PRICE", "price_month"),
        ("LINK", "price_year"),
        ("PRICE", "plink_year"),
    ],
)
def test_annual_config_fails_closed(hosted_billing, monkeypatch, key, value):
    from factoryline import entitlement_http_server as billing

    name = f"FULL_SUITE_ANNUAL_{key}_ID"
    if value is None:
        monkeypatch.delenv(name)
    else:
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("DATABASE_URL", "unused")
    statuses = []
    billing.app(
        {"PATH_INFO": "/stripe-webhook", "REQUEST_METHOD": "POST"},
        lambda status, headers: statuses.append(status),
    )
    assert statuses == ["503 Service Unavailable"]


def _seat_events(term="year"):
    checkout = dict(_checkout_event(), created=1)
    checkout["data"]["object"]["payment_link"] = f"plink_{term}"
    active = dict(_subscription_event(), created=2)
    obj = active["data"]["object"]
    obj["latest_invoice"] = "in_1"
    item = obj["items"]["data"][0]
    item.update(quantity=1, price={"id": f"price_{term}"})
    item["price"].update(
        currency="usd",
        unit_amount=13995 if term == "year" else 1295,
        recurring={"interval": term, "interval_count": 1},
    )
    if term == "year":
        item["current_period_end"] = item["current_period_start"] + 365 * 86400
    paid = _billing_event(
        "invoice.paid",
        {
            "customer": "cus_1",
            "subscription": "sub_1",
            "id": "in_1",
            "status": "paid",
            "amount_paid": 13995 if term == "year" else 1295,
            "currency": "usd",
        },
    )
    return checkout, active, paid


@pytest.mark.parametrize("term", ["year", "month"])
@pytest.mark.parametrize("bad", ["short", "currency", "price", "extra", "paged"])
def test_full_suite_requires_one_matching_paid_item(hosted_billing, term, bad):
    state, _, apply = hosted_billing
    checkout, active, paid = _seat_events(term)
    items = active["data"]["object"]["items"]
    invoice = paid["data"]["object"]
    if bad == "short":
        invoice["amount_paid"] -= 1
    elif bad == "currency":
        invoice["currency"] = "cad"
    elif bad == "price":
        items["data"][0]["price"]["unit_amount"] -= 1
    elif bad == "extra":
        items["data"].append({"price": {"id": "price_other"}, "quantity": 1})
    else:
        items["has_more"] = True
    for event in (checkout, paid, active):
        apply(event)
    assert state.entitlement_for("cus_1") is None


def test_same_second_initial_payment_recovers_only_matching_invoice(hosted_billing):
    state, _, apply = hosted_billing
    checkout, initial, paid = _seat_events()
    initial["data"]["object"]["status"] = "incomplete"
    updated = dict(_seat_events()[1], type="customer.subscription.updated")
    assert apply(initial) and apply(paid) and apply(checkout)
    assert state.entitlement_for("cus_1") is None
    assert apply(updated) and state.entitlement_for("cus_1")
    assert not apply(initial) and not apply(updated)
    assert apply(dict(updated, type="customer.subscription.deleted"))
    assert not apply(updated) and state.entitlement_for("cus_1") is None


def test_same_second_different_invoice_cannot_replace_pending(hosted_billing):
    state, _, apply = hosted_billing
    checkout, initial, paid = _seat_events()
    initial["data"]["object"].update(status="incomplete", latest_invoice="in_other")
    updated = dict(_seat_events()[1], type="customer.subscription.updated")
    assert apply(initial) and apply(paid) and apply(checkout)
    assert not apply(updated)
    assert state.entitlement_for("cus_1") is None


def test_key_cannot_switch_to_another_subscription(hosted_billing, monkeypatch):
    from factoryline import entitlement_http_server as billing

    state, config, apply = hosted_billing
    for event in _seat_events():
        apply(event)
    state._data["hosted_seat"] = {
        "customer_id": "cus_1",
        "subject": "other@example.invalid",
        "subscription": "sub_other",
    }
    monkeypatch.setattr(billing, "_activation_row", lambda db, key: (state._data,))
    assert billing._billing_activate(None, config, {"license_key": "k" * 43})[0] == 409


@pytest.mark.parametrize("term", ["year", "month"])
@pytest.mark.parametrize(
    "order", [(0, 1, 2), (1, 2, 0), (2, 0, 1), (0, 2, 1), (1, 0, 2), (2, 1, 0)]
)
def test_hosted_billing_binds_paid_seat_to_term(hosted_billing, term, order):
    from factoryline.enterprise_receipts import verify_entitlement_envelope

    state, config, apply = hosted_billing
    events = _seat_events(term)
    for index in order:
        assert state.entitlement_for("cus_1") is None
        assert apply(events[index])
    seat = verify_entitlement_envelope(
        state.entitlement_for("cus_1"), trust_root=config.effective_trust_root()
    )
    assert seat.seats == 1 and seat.subject == "rick@example.com"
    assert seat.not_after - seat.not_before == timedelta(
        days=365 if term == "year" else 30
    )
    assert not apply(events[1])
    assert apply(dict(events[1], type="customer.subscription.deleted"))
    assert not apply(dict(events[1], created=3))
    assert state.entitlement_for("cus_1") is None


@pytest.fixture
def solo_billing(hosted_billing, tmp_path, monkeypatch):
    from factoryline import entitlement_http_server as billing

    for suffix, term in [("", "month"), ("_ANNUAL", "year")]:
        monkeypatch.setenv(f"SOLO{suffix}_LINK_ID", f"plink_solo{term}")
        monkeypatch.setenv(f"SOLO{suffix}_PRICE_ID", f"price_solo{term}")
    return billing, hosted_billing[0], billing._billing_config_for(tmp_path)


def _solo_events(term):
    checkout, active, paid = _seat_events(term)
    checkout["data"]["object"]["payment_link"] = f"plink_solo{term}"
    item = active["data"]["object"]["items"]["data"][0]
    start = int(COMMERCIAL_GATE_T0.timestamp())
    amount = 695 if term == "month" else 4995
    item.update(
        current_period_start=start,
        current_period_end=start + (30 if term == "month" else 365) * 86400,
    )
    item["price"].update(
        id=f"price_solo{term}",
        currency="usd",
        unit_amount=amount,
        recurring={"interval": term, "interval_count": 1},
    )
    paid["data"]["object"].update(amount_paid=amount, currency="usd")
    return checkout, active, paid


@pytest.mark.parametrize("term", ["month", "year"])
def test_solo_signed_seat_preserves_basic_and_full_limits(
    solo_billing, term, tmp_path, monkeypatch
):
    from factoryline import enterprise_receipts as receipts

    billing, state, config = solo_billing
    checkout, active, paid = _solo_events(term)
    for event in (paid, active, checkout):
        assert state.entitlement_for("cus_1") is None
        assert billing._billing_reconcile(state, config, event)
    root = config.effective_trust_root()
    envelope = state.entitlement_for("cus_1")
    seat = receipts.verify_entitlement_envelope(envelope, trust_root=root)
    assert (seat.product, seat.seats) == ("code-factory-solo", 1)
    assert not seat.covers(
        subject=seat.subject,
        product=receipts.PRODUCT,
        version="0.54.0",
        now=COMMERCIAL_GATE_T0,
    )
    monkeypatch.setattr(
        receipts,
        "PINNED_COMMERCIAL_TRUST_DIGEST",
        receipts._canonical_root_digest(root),
    )
    for name, policy, free in [
        ("scans", scan_policy(), 15),
        ("workflows", cp.default_policy(), 15),
    ]:
        gate = _commercial_gate_gate(tmp_path / name, policy=policy)
        assert policy.monthly_limit(False) == free and policy.monthly_limit(True) == 100
        options = dict(
            subject=seat.subject,
            version="0.54.0",
            presented_envelope=envelope,
            presented_trust_root=root,
        )
        for n in range(25):
            assert _commercial_gate_admit(gate, n=n, **options).decision.limit == 25
        with pytest.raises(CommercialAdmissionError):
            _commercial_gate_admit(gate, n=25, **options)
    monkeypatch.setattr(cp, "load_entitlements", lambda home: [seat])
    assert (
        _commercial_gate_admit(
            _commercial_gate_gate(tmp_path / "import", policy=cp.default_policy()),
            subject=seat.subject,
            version="0.54.0",
        ).decision.limit
        == 25
    )
    assert billing._billing_reconcile(
        state, config, dict(active, type="customer.subscription.deleted")
    )
    assert state.entitlement_for("cus_1") is None


@pytest.mark.parametrize(
    "bad", ["currency", "interval", "quantity", "amount", "link", "price", "invoice"]
)
def test_solo_rejects_mismatched_seats(solo_billing, bad):
    billing, state, config = solo_billing
    checkout, active, paid = _solo_events("year")
    item = active["data"]["object"]["items"]["data"][0]
    if bad == "currency":
        item["price"]["currency"] = "cad"
    elif bad == "interval":
        item["price"]["recurring"]["interval"] = "month"
    elif bad == "quantity":
        item["quantity"] = 2
    elif bad == "amount":
        item["price"]["unit_amount"] = 695
    elif bad == "link":
        checkout["data"]["object"]["payment_link"] = "plink_year"
    elif bad == "invoice":
        paid["data"]["object"]["amount_paid"] = 1
    else:
        item["price"]["id"] = "price_month"
    for event in (checkout, active, paid):
        billing._billing_reconcile(state, config, event)
    assert state.entitlement_for("cus_1") is None


@pytest.mark.parametrize(
    "key,value",
    [
        ("SOLO_LINK_ID", "plink_month"),
        ("SOLO_ANNUAL_PRICE_ID", "price_solomonth"),
        ("SOLO_PRICE_ID", ""),
    ],
)
def test_solo_rejects_overlapping_configuration(
    solo_billing, tmp_path, monkeypatch, key, value
):
    monkeypatch.setenv(key, value)
    with pytest.raises(RuntimeError):
        solo_billing[0]._billing_config_for(tmp_path)


def test_hosted_billing_legacy_monthly_checkout(hosted_billing, monkeypatch, tmp_path):
    from factoryline import entitlement_http_server as billing

    state, _, apply = hosted_billing
    checkout, active, paid = _seat_events("month")
    monkeypatch.delenv("FULL_SUITE_ANNUAL_LINK_ID")
    monkeypatch.delenv("FULL_SUITE_ANNUAL_PRICE_ID")
    monthly = billing._billing_config_for(tmp_path)
    assert not billing._billing_reconcile(state, monthly, _seat_events()[0])
    assert billing._billing_reconcile(state, monthly, checkout)
    del state._data["checkout_links"]
    assert not apply(_seat_events()[0])
    assert apply(active) and apply(paid)
    assert state.entitlement_for("cus_1")


@pytest.mark.parametrize("term,other", [("year", "month"), ("month", "year")])
def test_hosted_billing_rejects_crossed_links_and_prices(hosted_billing, term, other):
    state, _, apply = hosted_billing
    checkout, _, paid = _seat_events(term)
    conflicting, active, _ = _seat_events(other)
    assert apply(active) and apply(paid) and apply(checkout)
    assert not apply(conflicting)
    assert state.entitlement_for("cus_1") is None


@pytest.mark.parametrize(
    "invalid",
    [
        {"unit_amount": 1295},
        {"currency": "cad"},
        {"recurring": {"interval": "month", "interval_count": 1}},
    ],
)
def test_annual_update_blocks_stale_issue(hosted_billing, invalid):
    state, _, apply = hosted_billing
    checkout, active, paid = _seat_events()
    assert apply(checkout) and apply(active)
    assert not apply(dict(active, type="customer.subscription.deleted", created=1))
    updated = dict(_seat_events()[1], created=3)
    updated["data"]["object"]["items"]["data"][0]["price"].update(invalid)
    assert apply(updated)
    assert not apply(active)
    assert apply(paid)
    assert state.entitlement_for("cus_1") is None
    assert apply(dict(active, created=4))
    assert state.entitlement_for("cus_1")


def test_hosted_billing_newer_unrelated_price_prevents_stale_issue(hosted_billing):
    state, _, apply = hosted_billing
    checkout, active, paid = _seat_events()
    updated = dict(_seat_events()[1], created=3)
    updated["data"]["object"]["items"]["data"][0]["price"]["id"] = "price_other"
    assert apply(checkout) and apply(updated)
    assert not apply(active)
    assert apply(paid)
    assert state.entitlement_for("cus_1") is None


@pytest.mark.parametrize("sandbox", [False, True])
def test_billing_sandbox_isolation(hosted_billing, sandbox, monkeypatch, tmp_path):
    import dataclasses
    from io import BytesIO
    from factoryline import entitlement_http_server as billing

    monkeypatch.setenv("STRIPE_SANDBOX", "true")
    assert billing._billing_config_for(tmp_path).sandbox is False
    state, live, _ = hosted_billing
    config = dataclasses.replace(live, sandbox=sandbox)
    if sandbox:
        assert billing._billing_handle_request({}, "/activate", config) == (
            403,
            {"error": "sandbox_requires_isolation"},
        )
    session = ("cs_test_" if sandbox else "cs_live_") + "a" * 48
    wrong = ("cs_live_" if sandbox else "cs_test_") + "a" * 48
    checkout = _seat_events("month")[0]
    checkout["data"]["object"]["id"] = session
    for mode in (True, False, None, 0, 1, "false"):
        raw = json.dumps(dict(checkout, livemode=mode)).encode()
        ts = str(int(time.time()))
        sig = hmac.new(
            config.webhook_secret.encode(), ts.encode() + b"." + raw, hashlib.sha256
        ).hexdigest()
        env = {
            "CONTENT_LENGTH": str(len(raw)),
            "wsgi.input": BytesIO(raw),
            "HTTP_STRIPE_SIGNATURE": f"t={ts},v1={sig}",
        }
        code, payload = billing._billing_payload(env, "/stripe-webhook", config)
        if mode is (not sandbox):
            assert code == 200 and billing._billing_reconcile(state, config, payload)
        else:
            assert (code, payload) == (400, {"error": "wrong_mode"})
    subject = state.checkout_subject("cus_1", "sub_1")
    assert state._data["delivery"]["digest"] == billing._checkout_digest(
        session, subject, sandbox=sandbox
    )
    assert (
        billing._billing_claim(None, config, {"session": wrong, "email": subject})[0]
        == 400
    )


def _billing_request(db, data, path="/stripe-webhook", *, bad=False):
    from factoryline import entitlement_http_server as billing
    from contextlib import nullcontext
    from unittest.mock import patch
    from io import BytesIO

    raw = json.dumps(data).encode()
    ts = str(int(time.time()))
    signature = hmac.new(
        b"whsec_smoke", ts.encode() + b"." + raw, hashlib.sha256
    ).hexdigest()
    env = {
        "PATH_INFO": path,
        "HTTP_ORIGIN": "https://code-factory-entitlements.vercel.app",
        "REQUEST_METHOD": "POST",
        "wsgi.input": BytesIO(raw),
        "CONTENT_LENGTH": str(len(raw)),
        "HTTP_STRIPE_SIGNATURE": f"t={ts},v1={signature if not bad else 'bad'}",
    }
    results = []
    with patch.object(
        billing, "_billing_session", return_value=nullcontext(checked_connection(db))
    ):
        body = billing.app(env, lambda status, headers: results.append(int(status[:3])))
    return results[0], json.loads(body[0])


def _billing_event(kind, values, ts=1):
    return {
        "livemode": True,
        "type": kind,
        "created": ts,
        "data": {"object": {"customer": "cus_test", **values}},
    }


def _billing_exercise(db, term="month"):
    from factoryline.enterprise_receipts import verify_entitlement_envelope

    annual = term == "year"
    amount = 13995 if annual else 1295
    seconds = (365 if annual else 30) * 86400
    now = int(time.time())
    obj = {
        "id": "sub_test",
        "status": "active",
        "latest_invoice": "in_1",
        "items": {
            "data": [
                {
                    "price": {
                        "id": "price_year" if annual else "price_test",
                        "currency": "usd",
                        "unit_amount": amount,
                        "recurring": {"interval": term, "interval_count": 1},
                    },
                    "quantity": 1,
                    "current_period_start": now - 30,
                    "current_period_end": now + seconds,
                }
            ]
        },
    }
    checkout = _billing_event(
        "checkout.session.completed",
        {
            "id": "cs_live_" + "fixture" * 7,
            "payment_link": "plink_year" if annual else "plink_test",
            "subscription": "sub_test",
            "customer_email": "buyer@example.invalid",
            "payment_status": "paid",
            "mode": "subscription",
        },
    )
    checkout["created"] = now
    claim = {
        "session": checkout["data"]["object"]["id"],
        "email": "buyer@example.invalid",
    }
    active = _billing_event("customer.subscription.created", obj)
    assert _billing_request(db, checkout, bad=True)[0] == 400
    assert _billing_request(db, dict(checkout, livemode=False))[0] == 400
    assert (
        _billing_request(
            db, _billing_event("checkout.session.completed", {"mode": "payment"})
        )[1]["handled"]
        is False
    )

    def invoice(name, sub="sub_test"):
        return _billing_event(
            "invoice.paid",
            {
                "status": "paid",
                "amount_paid": amount,
                "currency": "usd",
                "id": name,
                "parent": {"subscription_details": {"subscription": sub}},
            },
        )

    assert _billing_request(db, active)[1]["handled"]
    assert _billing_request(db, checkout)[1]["handled"]
    assert _billing_request(db, claim, "/claim")[0] == 409
    assert not _billing_request(db, active)[1]["handled"]
    assert _billing_request(db, invoice("in_other", "sub_other"))[1]["handled"]
    assert (
        checked_connection(db)
        .execute("SELECT key_hash FROM pg_temp.cf_billing_v1")
        .fetchone()[0]
        is None
    )
    assert _billing_request(db, invoice("in_1"))[1]["handled"]
    assert _billing_request(db, invoice("in_1"))[1]["handled"]
    stored = (
        checked_connection(db)
        .execute("SELECT payload FROM pg_temp.cf_billing_v1")
        .fetchone()[0]
    )
    assert not stored["license_keys"] and "token_hash" not in stored
    assert (
        _billing_request(db, {**claim, "email": "other@example.invalid"}, "/claim")[0]
        == 409
    )
    code, delivered = _billing_request(db, claim, "/claim")
    assert code == 200
    key = delivered["license_key"]
    digest, stored = (
        checked_connection(db)
        .execute("SELECT key_hash,payload FROM pg_temp.cf_billing_v1")
        .fetchone()
    )
    assert digest == hashlib.sha256(key.encode()).hexdigest()
    assert key not in json.dumps(stored)
    assert _billing_request(db, {"license_key": digest}, "/activate")[0] == 404
    assert _billing_request(db, checkout)[1]["handled"]
    assert _billing_request(db, claim, "/claim")[0] == 409

    def activate():
        return _billing_request(db, {"license_key": key}, "/activate")

    status, body = activate()
    assert status == 200 and key not in json.dumps(body)
    verified = verify_entitlement_envelope(
        body["envelope"], trust_root=body["trust_root"]
    )
    assert verified.subject == "buyer@example.invalid" and verified.seats == 1
    assert verified.not_after == datetime.fromtimestamp(now + seconds, timezone.utc)
    obj["items"]["data"][0].update(
        current_period_start=now, current_period_end=now + 2 * seconds
    )
    obj["latest_invoice"] = "in_2"
    assert _billing_request(
        db, _billing_event("customer.subscription.updated", obj, 2)
    )[1]["handled"]
    assert activate()[1]["envelope"] == body["envelope"]
    assert _billing_request(db, invoice("in_2"))[1]["handled"]
    assert activate()[1]["envelope"] != body["envelope"]
    assert _billing_request(
        db, _billing_event("customer.subscription.deleted", obj, 3)
    )[1]["handled"]
    assert not _billing_request(db, active)[1]["handled"]
    assert activate()[0] == 409


def test_sandbox_receiver_is_webhook_only(hosted_billing):
    from dataclasses import replace
    from io import BytesIO

    _, config, _ = hosted_billing
    with pytest.raises(ValueError, match="isolated"):
        _sandbox_receiver(None, config, {})
    checkout, statuses = {}, []
    receive = _sandbox_receiver(None, replace(config, sandbox=True), checkout)
    for path in ("/claim", "/activate", "/stripe-webhook"):
        env = {
            "PATH_INFO": path,
            "REQUEST_METHOD": "POST",
            "CONTENT_LENGTH": "2",
            "wsgi.input": BytesIO(b"{}"),
        }
        assert receive(env, lambda status, _: statuses.append(status)) == [b""]
    assert statuses == ["404 Not Found", "404 Not Found", "400 Bad Request"]
    assert checkout == {}


def _sandbox_receiver(db, config, checkout):
    """Accept only signed sandbox events. Never expose claim or activation over HTTP."""
    from factoryline import entitlement_http_server as billing

    if config.sandbox is not True or not config.webhook_secret.startswith("whsec_"):
        raise ValueError("An isolated sandbox and its listener secret are required")

    def receive(env, start):
        if env["REQUEST_METHOD"] != "POST" or env["PATH_INFO"] != "/stripe-webhook":
            start("404 Not Found", [])
            return [b""]
        status, event = billing._billing_payload(env, "/stripe-webhook", config)
        if status != 200:
            start("400 Bad Request", [])
            return [b""]
        with db.native.transaction():
            _, result = billing._billing_transaction(
                db, "/stripe-webhook", config, event
            )
        if (
            event["type"] == "checkout.session.completed"
            and result["handled"]
            and not checkout
        ):
            obj = event["data"]["object"]
            details = obj.get("customer_details") or {}
            checkout.update(
                session=obj["id"], email=details.get("email") or obj["customer_email"]
            )
        start("200 OK", [("Cache-Control", "no-store")])
        return [b"{}"]

    return receive


def _sandbox_delivery(db, config, checkout):
    """Redeem the expected paid test checkout once and verify the pinned seat."""
    from factoryline import entitlement_http_server as billing

    def call(path, body):
        return billing._billing_transaction(db, path, config, body)

    with db.native.transaction():
        status, key = call("/claim", checkout)
        if status == 409:
            return None
        assert status == 200 and call("/claim", checkout)[0] == 409
        status, result = call("/activate", key)
        assert status == 200
        seat = verify_entitlement_envelope(
            result["envelope"], trust_root=config.effective_trust_root()
        )
        assert seat.subject == checkout["email"].strip().casefold() and seat.seats == 1
        return key


def verify_stripe_sandbox():
    """Run against a disposable loopback PostgreSQL database and Stripe CLI."""
    from dataclasses import replace
    import tempfile
    from wsgiref.simple_server import WSGIRequestHandler, make_server
    from factoryline import entitlement_http_server as billing

    class Quiet(WSGIRequestHandler):
        timeout = 5

        def log_message(self, *args):
            pass

    if not __debug__:
        raise RuntimeError("Sandbox checks require assertions")
    monthly = os.environ["CF_TEST_MONTHLY_LINK"]
    prices = {
        monthly: os.environ["CF_TEST_MONTHLY_PRICE"],
        os.environ["CF_TEST_ANNUAL_LINK"]: os.environ["CF_TEST_ANNUAL_PRICE"],
    }
    assert len(prices) == len(set(prices.values())) == 2
    checkout = {}
    with (
        tempfile.TemporaryDirectory() as tmp,
        billing._billing_session(
            host="127.0.0.1",
            hostaddr="127.0.0.1",
            port=int(os.environ["CF_TEST_PGPORT"]),
            dbname="postgres",
            user=os.environ["CF_TEST_PGUSER"],
            password=os.environ["CF_TEST_PGPASSWORD"],
            connect_timeout=5,
            autocommit=True,
        ) as db,
    ):
        with db.native.transaction():
            checked_connection(db).execute("SET search_path TO pg_temp")
            checked_connection(db).execute(
                "CREATE TEMP TABLE cf_billing_v1 (customer text PRIMARY KEY, "
                "key_hash text UNIQUE, payload jsonb NOT NULL)"
            )
        config = replace(
            _service_config(Path(tmp))[0],
            sandbox=True,
            stripe_payment_link=monthly,
            hosted_prices=prices,
            stripe_price_ids=frozenset(prices.values()),
            webhook_secret=os.environ["CF_TEST_WEBHOOK_SECRET"],
        )
        with make_server(
            "127.0.0.1",
            18765,
            _sandbox_receiver(db, config, checkout),
            handler_class=Quiet,
        ) as server:
            server.timeout = 1
            deadline = time.monotonic() + 600
            key = None
            print(
                "Waiting for sandbox checkout, paid invoice and subscription.",
                flush=True,
            )
            while time.monotonic() < deadline:
                server.handle_request()
                if checkout and not key:
                    key = _sandbox_delivery(db, config, checkout)
                    if key:
                        print(
                            "One-time claim and signed activation passed. Cancel the test subscription.",
                            flush=True,
                        )
                if key:
                    with db.native.transaction():
                        if billing._billing_activate(db, config, key)[0] == 409:
                            print("Cancellation blocked reactivation. Sandbox only.")
                            return
    raise RuntimeError("Incomplete sandbox delivery or cancellation")


def verify_postgres_billing():
    """Require a dedicated database. Never write test rows to the persistent table."""
    from urllib.parse import urlsplit
    import certifi
    from factoryline import entitlement_http_server as billing

    if not __debug__:
        raise RuntimeError("Database checks require assertions")
    db_url = os.environ["DATABASE_URL"]
    assert (urlsplit(db_url).hostname or "").endswith(".neon.tech")
    with billing._billing_session(
        db_url,
        connect_timeout=8,
        sslmode="verify-full",
        sslrootcert=certifi.where(),
        prepare_threshold=None,
    ) as db:
        checked_connection(db).execute(BILLING_TABLE)
        checked_connection(db).execute(
            "CREATE INDEX IF NOT EXISTS cf_delivery_lookup ON cf_billing_v1 ((payload->'delivery'->>'digest'))"
        )
        _verify_billing_fixture(db)
    print(
        "PASS: PostgreSQL transaction, isolated synthetic signed checkout, tip isolation, out-of-order invoice, replay, single-use delivery, activation, renewal, cancellation. Temporary table dropped."
    )


def _verify_billing_fixture(db):
    import base64
    from unittest.mock import patch
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    checked_connection(db).execute(
        "CREATE TEMP TABLE cf_billing_v1 (customer text PRIMARY KEY, "
        "key_hash text UNIQUE, payload jsonb NOT NULL) ON COMMIT DROP"
    )
    assert (
        checked_connection(db)
        .execute(
            "SELECT to_regclass('cf_billing_v1')=to_regclass('pg_temp.cf_billing_v1')"
        )
        .fetchone()[0]
    )
    with patch.dict(
        os.environ,
        ISSUER_PEM_B64=base64.b64encode(private).decode(),
        FULL_SUITE_LINK_ID="plink_test",
        FULL_SUITE_PRICE_ID="price_test",
        FULL_SUITE_ANNUAL_LINK_ID="plink_year",
        FULL_SUITE_ANNUAL_PRICE_ID="price_year",
        STRIPE_WEBHOOK_SECRET="whsec_smoke",
    ):
        _billing_exercise(db)
        checked_connection(db).execute("TRUNCATE pg_temp.cf_billing_v1")
        _billing_exercise(db, "year")


def test_billing_rejects_unowned_handles_and_driver_options():
    from factoryline import entitlement_http_server as billing

    for handle in (None, _ReportDB, billing._BillingConnection(object())):
        with pytest.raises(TypeError, match="Inactive billing"):
            billing._activation_row(handle, "k" * 43)
    with pytest.raises(TypeError, match="connection options"):
        with billing._billing_session(cursor_factory=object):
            pytest.fail("custom cursor factory admitted")


@pytest.mark.skipif(
    not os.getenv("FACTORY_TEST_POSTGRES_DSN"), reason="requires disposable PostgreSQL"
)
def test_billing_native_transaction_isolation(monkeypatch):
    from types import SimpleNamespace
    from psycopg.conninfo import conninfo_to_dict
    from factoryline import entitlement_http_server as billing

    dsn = os.environ["FACTORY_TEST_POSTGRES_DSN"]
    options = conninfo_to_dict(dsn)
    assert options.get("dbname") == "cf_isolation_test"
    assert options.get("host") in {"127.0.0.1", "localhost", "::1"}
    assert options.get("hostaddr") in {None, "127.0.0.1", "::1"}
    driver = billing._billing_driver()
    for field in ("Connection", "Cursor", "connect"):
        attrs = dict(
            Connection=driver.Connection, Cursor=driver.Cursor, connect=driver.connect
        )
        attrs[field] = object
        with pytest.raises(RuntimeError, match="Invalid billing driver"):
            billing._verify_billing_driver(SimpleNamespace(**attrs))
    monkeypatch.setenv("DATABASE_URL", dsn)
    with billing._billing_session(dsn) as db:
        assert checked_connection(db) is db
        with billing._billing_session(dsn, autocommit=True) as other:
            with pytest.raises(TypeError, match="Inactive billing"):
                checked_connection(db)
            with pytest.raises(RuntimeError, match="Unsafe billing"):
                checked_connection(other)
            with other.native.transaction():
                assert checked_connection(other) is other
        _verify_billing_fixture(db)
    assert db.native.closed
    with pytest.raises(TypeError, match="Inactive billing"):
        checked_connection(db)


def test_local_state_migrates_once_and_rejects_tampering(tmp_path):
    from cryptography.fernet import InvalidToken

    path = tmp_path / "legacy.json"
    path.write_text(json.dumps({"subjects": {"person": "seat@example.org"}}))
    state = ServiceState(path)
    state.load()
    assert state.subject_for("person") == "seat@example.org"
    assert b"seat@example.org" not in path.read_bytes()
    ServiceState(path).load()
    path.write_bytes(b"{}")
    with pytest.raises(InvalidToken):
        ServiceState(path).load()


def test_checkout_logs_exclude_buyer_and_provider_ids(tmp_path, caplog):
    config, _ = _service_config(tmp_path)
    state = ServiceState(config.state_path)
    event = _subscription_event()
    with caplog.at_level("INFO", logger="factoryline.commercial.entitlements"):
        for row in (
            event,
            _checkout_event(),
            event,
            dict(event, type="customer.subscription.deleted"),
        ):
            handle_stripe_event(row, config=config, state=state)
    assert "Entitlement issued" in caplog.text
    assert all(
        value not in caplog.text for value in ("cus_1", "sub_1", "rick@example.com")
    )


def test_hosted_licence_delivery_contract():
    import re

    root = ROOT / "deploy" / "entitlements"
    routes = json.loads((root / "vercel.json").read_bytes())["routes"]
    for path in ("/activate", "/stripe-webhook", "/claim", "/health"):
        assert re.fullmatch(routes[0]["src"], path)
    for path in ("/delivery.html", "/delivery.js"):
        assert re.fullmatch(routes[1]["src"], path)
    headers = routes[1]["headers"]
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"
    assert "connect-src 'self'" in headers["Content-Security-Policy"]
    assert "psycopg[binary]" in (root / "requirements.txt").read_text()
    script = (root / "public/delivery.js").read_text(encoding="utf-8")
    html = (root / "public/delivery.html").read_text(encoding="utf-8")
    assert all(
        f'id="{name}"' in html for name in re.findall(r'el\("([^"]+)"\)', script)
    )
    assert script.index("history.replaceState") < script.index('fetch("/claim"')
    assert "localStorage" not in script and "sessionStorage" not in script
    assert "/delivery.html#session={CHECKOUT_SESSION_ID}" in (
        ROOT / "docs/commercial-model.md"
    ).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("key", "change"),
    [
        ("prelaunch_free_until", "2027-03-01"),
        ("pricing.seat_monthly", 28.5),
        ("pricing.effective_from", "2027-03-02"),
        ("allowances.paid_monthly_scans", 12),
    ],
)
def test_commercial_policy_revision_binds_all_terms(tmp_path, key, change):
    policy = json.loads((ROOT / "commercial-policy.v1.json").read_bytes())
    recorded = policy["revision"]
    assert isinstance(recorded, str) and recorded.startswith("sha256:")
    assert (
        cp.commercial_policy_revision(dict(reversed(list(policy.items())))) == recorded
    )
    parent, _, field = key.rpartition(".")
    (policy[parent] if parent else policy)[field] = change
    path = tmp_path / "terms.json"
    path.write_text(json.dumps(policy), encoding="utf8")
    with pytest.raises(cp.CommercialPolicyError) as failure:
        cp.load_policy(path)
    assert failure.value.code == "E_POLICY_REVISION"
    assert cp.parse_policy(_reviewed_policy(policy)).revision != recorded
    assert cp.parse_policy(dict(policy, revision="legacy")).revision != recorded


def test_commerce_redemption_harness_and_consumer_delivery_copy():
    from factoryline.entitlement_http_server import (
        COMMERCE_HARNESS_SCHEMA,
        verify_commerce_redemption_harness,
    )

    result = verify_commerce_redemption_harness()
    assert result["schema"] == COMMERCE_HARNESS_SCHEMA
    assert result["passed"] is True
    assert all(result["checks"].values())
    assert result["live_stripe_charge_verified"] is False
    assert len(result["live_operator_steps"]) >= 3

    html = (ROOT / "deploy/entitlements/public/delivery.html").read_text(
        encoding="utf-8"
    )
    script = (ROOT / "deploy/entitlements/public/delivery.js").read_text(
        encoding="utf-8"
    )
    assert "Basic stays free" in html
    assert "Solo" in html and "Full Suite" in html
    assert "unlimited" not in html.lower()
    assert "response.status === 429" in script
    assert "response.status === 503" in script


def test_post_launch_watch_snapshot_reports_health_regression_and_rejects_bad_scheme():
    import io
    import urllib.error
    from factoryline.entitlement_http_server import (
        POST_LAUNCH_WATCH_SCHEMA,
        post_launch_watch_snapshot,
    )

    class _Resp:
        def __init__(self, status: int):
            self.status = status

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    healthy = post_launch_watch_snapshot(
        "https://app.example.test/", opener=lambda req, timeout=4.0: _Resp(200)
    )
    assert healthy["schema"] == POST_LAUNCH_WATCH_SCHEMA
    assert healthy["verdict"] == "healthy"
    assert healthy["http_status"] == 200
    assert healthy["authority"]["read_only"] is True

    def _fail_500(req, timeout=4.0):
        raise urllib.error.HTTPError(
            req.full_url, 500, "Server Error", {}, io.BytesIO(b"")
        )

    down = post_launch_watch_snapshot(
        "https://app.example.test/checkout", last_commit="abc1234", opener=_fail_500
    )
    assert down["verdict"] == "down"
    assert "abc1234" in down["headline"]

    def _timeout(req, timeout=4.0):
        raise TimeoutError("timed out")

    unreachable = post_launch_watch_snapshot(
        "https://app.example.test/", last_commit="def5678", opener=_timeout
    )
    assert (
        unreachable["verdict"] == "down" and "TimeoutError" in unreachable["headline"]
    )

    with pytest.raises(ValueError, match="http://"):
        post_launch_watch_snapshot("file:///etc/passwd")


# Consolidated tests from tests/test_commercial_packaging.py


def test_source_manifest_keeps_docs_but_excludes_raster_previews(tmp_path, monkeypatch):
    from setuptools._distutils.filelist import FileList
    from setuptools._distutils.text_file import TextFile

    names = [
        "docs/START_HERE.md",
        "docs/coverage.json",
        "docs/evidence/label-key-exposed-20261125.json",
        "docs/assets/diagram.svg",
        "docs/assets/preview.png",
        "docs/assets/demo.gif",
        "deploy/deep-adapters/profiles/runtime.json",
        "deploy/deep-adapters/README.md",
        "factoryline/data/rules.json",
        "factoryline/builtin_packs/core/pack.yaml",
    ]
    for name in names:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture", encoding="utf-8")
    manifest = Path(__file__).parents[1] / "MANIFEST.in"
    monkeypatch.chdir(tmp_path)
    files = FileList()
    files.findall()
    # Match sdist's preprocessing before handing directives to FileList.
    template = TextFile(
        str(manifest), join_lines=True, lstrip_ws=True, collapse_join=True
    )
    try:
        for line in template.readlines():
            files.process_template_line(line)
    finally:
        template.close()
    selected = {Path(name).as_posix() for name in files.files}
    assert selected == set(names) - {
        "docs/assets/preview.png",
        "docs/assets/demo.gif",
        "docs/evidence/label-key-exposed-20261125.json",
    }


def _dist(tmp_path: Path, *, sdist_extra=(), wheel_extra=(), drop=()) -> Path:
    import tarfile
    import zipfile

    dist = tmp_path / "dist"
    dist.mkdir()
    licenses = ("LICENSE", "LICENSE-APACHE", "LICENSE-MIT", "NOTICE")
    stem = "factoryline_code_factory-1.0.0rc1"
    sdist_names = ["PKG-INFO", "factoryline/__init__.py", *licenses, *sdist_extra]
    with tarfile.open(dist / f"{stem}.tar.gz", "w:gz") as archive:
        for name in sdist_names:
            if name in drop:
                continue
            source = tmp_path / "payload"
            source.write_text("x", encoding="utf-8")
            archive.add(source, arcname=f"{stem}/{name}")
    wheel_names = [
        "factoryline/__init__.py",
        f"{stem}.dist-info/METADATA",
        *(f"{stem}.dist-info/licenses/{name}" for name in licenses),
        *wheel_extra,
    ]
    with zipfile.ZipFile(dist / f"{stem}-py3-none-any.whl", "w") as archive:
        for name in wheel_names:
            archive.writestr(name, "x")
    return dist


def test_package_contents_accept_the_allowlisted_archives(tmp_path):
    assert contents.check_dist(_dist(tmp_path)) == []
    assert contents.main([str(tmp_path / "dist")]) == 0


@pytest.mark.parametrize(
    "case,expected",
    [
        ({"sdist_extra": ("evidence/run.json",)}, "unexpected sdist entry evidence"),
        ({"sdist_extra": ("plans/next.md",)}, "unexpected sdist entry plans"),
        ({"sdist_extra": ("docs/.env",)}, "forbidden file docs/.env"),
        ({"sdist_extra": ("deploy/id_ed25519",)}, "forbidden file deploy/id_ed25519"),
        (
            {"sdist_extra": ("plugins/x/node_modules/a.js",)},
            "forbidden folder in plugins/x/node_modules/a.js",
        ),
        ({"wheel_extra": ("tests/test_x.py",)}, "unexpected wheel entry tests"),
        (
            {"wheel_extra": ("factoryline/__pycache__/a.cpython-312.pyc",)},
            "forbidden folder in factoryline/__pycache__/a.cpython-312.pyc",
        ),
        ({"drop": ("LICENSE-APACHE",)}, "missing LICENSE-APACHE"),
    ],
)
def test_package_contents_reject_unlisted_or_unsafe_entries(tmp_path, case, expected):
    problems = contents.check_dist(_dist(tmp_path, **case))
    assert expected in problems
    assert contents.main([str(tmp_path / "dist")]) == 1


def test_release_archive_member_types_and_paths(tmp_path):
    import stat
    import tarfile
    import zipfile

    dist = _dist(tmp_path)
    sdist = next(dist.glob("*.tar.gz"))
    with tarfile.open(sdist, "w:gz") as archive:
        directory = tarfile.TarInfo(sdist.name[:-7] + "/LICENSE")
        directory.type = tarfile.DIRTYPE
        archive.addfile(directory)
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE):
            entry = tarfile.TarInfo(sdist.name[:-7] + "/docs/" + kind.decode())
            entry.type = kind
            entry.linkname = "README.md"
            archive.addfile(entry)
    with zipfile.ZipFile(next(dist.glob("*.whl")), "a") as archive:
        entry = zipfile.ZipInfo("factoryline/link")
        entry.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(entry, "README.md")
        archive.writestr("factoryline/../elsewhere", "")
        archive.writestr("factoryline/.GIT/config", "")
        raw = zipfile.ZipInfo("factoryline/other")
        raw.filename = "factoryline/other\\path"
        archive.writestr(raw, "")
    problems = contents.check_dist(dist)
    assert "missing LICENSE" in problems
    assert sum("unsupported member" in p for p in problems) == 4
    assert sum("unsafe path" in p for p in problems) == 2
    assert "forbidden folder in factoryline/.GIT/config" in problems


def test_package_contents_require_exactly_one_wheel_and_sdist(tmp_path):
    dist = _dist(tmp_path)
    next(dist.glob("*.tar.gz")).unlink()
    assert contents.check_dist(dist) == [
        "expected one wheel and one sdist, found 1 and 0"
    ]


def test_candidate_tag_must_match_package_version(tmp_path, monkeypatch):
    monkeypatch.setattr(
        candidate, "source_snapshot", lambda root: {"version": "0.46.9"}
    )
    with pytest.raises(ValueError, match="source package version"):
        candidate.release_candidate_preflight(
            tmp_path, Path("contract.json"), candidate_tag="v0.46.8"
        )


def test_editor_candidate_tag_must_match_editor_version(tmp_path, monkeypatch):
    monkeypatch.setattr(
        candidate,
        "source_snapshot",
        lambda root: {
            "version": "0.47.0",
            "platform_versions": {"vscode": "1.1.0", "intellij": "1.1.0"},
        },
    )
    with pytest.raises(ValueError, match="channel source version"):
        candidate.release_candidate_preflight(
            tmp_path,
            Path("contract.json"),
            candidate_tag="vscode-v1.0.1",
            channel="vscode",
        )


def _write_exception_policy(root: Path, enabled: bool) -> None:
    policy = json.loads(
        (Path(__file__).parents[1] / "release-train.json").read_text(encoding="utf-8")
    )
    policy["cadence"]["exceptions_enabled"] = enabled
    (root / "release-train.json").write_text(json.dumps(policy), encoding="utf-8")


@pytest.fixture(autouse=True)
def _eligible_release_cadence(monkeypatch, tmp_path: Path) -> None:
    # Historical identity fixtures run in isolated roots with exceptions explicitly enabled.
    _write_exception_policy(tmp_path, True)
    monkeypatch.setattr(
        candidate,
        "release_cadence_status",
        lambda _root: {
            "available": True,
            "admission": True,
            "state": "eligible",
            "release_train_status": "valid",
            "reason": "fixture cadence admitted",
        },
    )
    monkeypatch.setattr(
        candidate,
        "evaluate_architecture_health",
        lambda _root, *, strict=False: {
            "decision": "HEALTHY",
            "regressions": [],
            "baseline_debt": [],
        },
    )


def _source(root: Path, *, version: str = "0.46.3") -> None:
    (root / "factoryline").mkdir(parents=True)
    (root / "pyproject.toml").write_text(
        f'[project]\nversion = "{version}"\n', encoding="utf-8"
    )
    (root / "factoryline" / "__init__.py").write_text(
        f'__version__ = "{version}"\n', encoding="utf-8"
    )


@pytest.mark.parametrize(
    ("version", "explicit_source", "expected_source"),
    [
        ("0.49.6", None, "docs/RELEASE_NOTES_0.46.3.md"),
        ("0.49.7", None, "CHANGELOG.md"),
        ("0.50.0", None, "CHANGELOG.md"),
        ("0.49.7", "docs/approved.md", "docs/approved.md"),
    ],
)
def test_prepare_release_contract_captures_the_selected_intent(
    tmp_path, monkeypatch, version, explicit_source, expected_source
):
    _source(tmp_path, version=version)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    (tmp_path / "docs").mkdir()
    for source in (
        "CHANGELOG.md",
        "docs/RELEASE_NOTES_0.46.3.md",
        "docs/approved.md",
    ):
        (tmp_path / source).write_text(f"Release intent: {source}", encoding="utf-8")
    args = [
        "prepare_release_contract.py",
        "--root",
        str(tmp_path),
        "--feature",
        f"release-v{version}",
        "--out",
        "contract.json",
        "--approved-by",
        "release-owner",
    ]
    if explicit_source:
        args.extend(["--source", explicit_source])
    monkeypatch.setattr("sys.argv", args)

    assert prepare_release_contract.main() == 0
    release = json.loads((tmp_path / "contract.json").read_text(encoding="utf-8"))
    oracle = json.loads(
        (tmp_path / release["oracle_contract"]).read_text(encoding="utf-8")
    )
    intent = oracle["handoff"]["original_intent"]
    assert release["candidate"]["source_version"] == version
    assert intent["provided_path"] == expected_source
    assert (
        intent["sha256"]
        == hashlib.sha256((tmp_path / expected_source).read_bytes()).hexdigest()
    )


def test_prepare_release_contract_does_not_fall_back_to_legacy_notes_for_a_new_version(
    tmp_path, monkeypatch
):
    _source(tmp_path, version="0.49.7")
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "RELEASE_NOTES_0.46.3.md").write_text(
        "Historical release intent", encoding="utf-8"
    )
    with pytest.raises(ValueError, match=r"intent source is unavailable.*CHANGELOG"):
        prepare_release_contract.prepare(
            tmp_path,
            feature="release-v0.49.7",
            out=Path("contract.json"),
            approved_by="release-owner",
        )
    assert not (tmp_path / ".factory").exists()


def _contract(root: Path, *, version: str = "0.46.3", commit: str = "a" * 40) -> Path:
    path = root / "contract.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-contract.v1",
                "feature": "release",
                "candidate": {"source_version": version, "source_commit": commit},
            }
        ),
        encoding="utf-8",
    )
    return path


def test_stale_python_artifact_is_rejected(monkeypatch, tmp_path: Path) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.2-py3-none-any.whl").write_bytes(
        b"old"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir]
    )

    assert result["ok"] is False
    assert any(
        item["code"] == "E_RELEASE_ARTIFACT_VERSION_MISMATCH"
        for item in result["blockers"]
    )
    assert result["marker"] == "RELEASE_CANDIDATE_PREFLIGHT_BLOCKED"


def test_matching_artifact_and_source_binding_pass(monkeypatch, tmp_path: Path) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir]
    )

    assert result["ok"] is True
    assert result["marker"] == "RELEASE_CANDIDATE_PREFLIGHT_PASS"
    assert result["facts"]["artifact_versions_match"] is True
    assert result["artifacts"]["artifacts"][0]["platform"] == "python"
    assert result["supply_chain"]["status"] == "NOT_REQUESTED"


@pytest.mark.parametrize("case", ["matching", "missing", "different_digest"])
def test_supply_chain_proof_covers_selected_artifact(monkeypatch, tmp_path, case):
    version = "0.46.4"
    _source(tmp_path, version=version)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    proof, _ = _manifest(tmp_path)
    now = datetime.now(timezone.utc)
    proof["issued_at"] = (now - timedelta(minutes=5)).isoformat()
    proof["expires_at"] = (now + timedelta(hours=1)).isoformat()
    manifest = tmp_path / "supply-chain.json"
    manifest.write_text(json.dumps(proof), encoding="utf-8")
    proved_path = "dist/factoryline-0.46.4.whl"
    if case == "missing":
        _write_zip(tmp_path, "dist/factoryline-extra-0.46.4.whl")
    if case == "different_digest":
        proved_bytes = (tmp_path / proved_path).read_bytes()
        _write_zip(tmp_path, proved_path, b"selected bytes")
        scan = candidate._scan_artifacts

        def scan_before_replacement(*args):
            inventory = scan(*args)
            (tmp_path / proved_path).write_bytes(proved_bytes)
            return inventory

        monkeypatch.setattr(candidate, "_scan_artifacts", scan_before_replacement)

    result = candidate.release_candidate_preflight(
        tmp_path,
        _contract(tmp_path, version=version),
        [tmp_path / "dist"],
        supply_chain_manifest=manifest,
    )

    assert result["facts"]["artifact_versions_match"] is True
    if case == "matching":
        assert result["ok"] is True
        assert result["supply_chain"]["decision"] == "PASS"
    else:
        assert result["ok"] is False
        assert result["supply_chain"]["decision"] == "BLOCKED"
        assert [item["code"] for item in result["supply_chain"]["blockers"]] == [
            "E_SUPPLY_CHAIN_RELEASE_ARTIFACT_BINDING"
        ]


def test_missing_artifact_inventory_fails_closed(monkeypatch, tmp_path: Path) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [tmp_path / "empty"]
    )

    assert result["ok"] is False
    assert any(
        item["code"] == "E_RELEASE_ARTIFACT_MISSING" for item in result["blockers"]
    )


def test_source_commit_mismatch_blocks_before_candidate_pass(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "b" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir]
    )

    assert result["ok"] is False
    assert any(
        item["code"] == "RELEASE_CONTRACT_SOURCE_MISMATCH"
        for item in result["blockers"]
    )


def test_release_cadence_hold_blocks_candidate_preflight(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    monkeypatch.setattr(
        candidate,
        "release_cadence_status",
        lambda _root: {
            "available": True,
            "admission": False,
            "state": "rate_limited",
            "release_train_status": "valid",
            "next_eligible_at": "2026-10-10T02:49:36Z",
            "reason": "4 tags are inside the rolling budget.",
        },
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir]
    )

    assert result["ok"] is False
    assert result["facts"]["release_cadence_admissible"] is False
    assert any(
        item["code"] == "E_RELEASE_CADENCE_BLOCKED" for item in result["blockers"]
    )
    assert any(
        item["id"] == "RELEASE_CADENCE_ADMISSION" and not item["passed"]
        for item in result["checks"]
    )


def test_cadence_exception_overrides_only_valid_cooldown() -> None:
    cadence = {
        "release_train_status": "valid",
        "available": True,
        "admission": False,
        "state": "cooldown",
        "recent_count": 2,
        "max_releases_30d": 4,
        "reason": "The minimum 7-day interval has not elapsed.",
    }

    admitted, check, blocker = candidate._cadence_admission(
        cadence, {"candidate_tag": "v0.48.1"}
    )

    assert admitted is True
    assert check["passed"] is True
    assert blocker is None


@pytest.mark.parametrize(
    "cadence",
    [
        {
            "release_train_status": "valid",
            "available": True,
            "admission": False,
            "state": "rate_limited",
            "recent_count": 4,
            "max_releases_30d": 4,
            "reason": "The rolling 30-day release limit was reached.",
        },
        {
            "release_train_status": "invalid",
            "available": True,
            "admission": False,
            "state": "cooldown",
            "recent_count": 2,
            "max_releases_30d": 4,
            "reason": "Invalid release train configuration.",
        },
        {
            "release_train_status": "valid",
            "available": False,
            "admission": False,
            "state": "unknown",
            "reason": "Cadence evidence is unavailable.",
        },
        {
            "release_train_status": "valid",
            "available": True,
            "admission": False,
            "state": "cooldown",
            "recent_count": 4,
            "max_releases_30d": 4,
            "reason": "Inconsistent cooldown state at monthly cap.",
        },
    ],
)
def test_cadence_exception_does_not_override_other_blocks(cadence) -> None:
    exception = {"candidate_tag": "v0.56.6"}
    admitted, check, blocker = candidate._cadence_admission(cadence, exception)

    assert admitted is False
    assert check["passed"] is False
    assert blocker["code"] == "E_RELEASE_CADENCE_BLOCKED"

    # A valid cooldown must distinguish an absent exception from an approved one.
    cooldown = {
        "release_train_status": "valid",
        "available": True,
        "admission": False,
        "state": "cooldown",
        "recent_count": 3,
        "max_releases_30d": 4,
        "reason": "The minimum interval has not elapsed.",
    }
    allowed, audit, issue = candidate._cadence_admission(cooldown, exception)
    assert allowed is True and issue is None
    assert audit["passed"] is True
    assert exception["candidate_tag"] in audit["evidence"]
    allowed, audit, issue = candidate._cadence_admission(cooldown, None)
    assert allowed is False and audit["passed"] is False
    assert issue["code"] == "E_RELEASE_CADENCE_BLOCKED"


def test_monthly_cap_exception_overrides_only_exact_vscode_candidate() -> None:
    cadence = {
        "release_train_status": "valid",
        "available": True,
        "admission": False,
        "state": "rate_limited",
        "recent_count": 4,
        "max_releases_30d": 4,
        "reason": "4 version tags are inside the rolling 30-day budget of 4.",
    }
    exception = {
        "channel": "vscode",
        "version": "1.1.4",
        "candidate_tag": "vscode-v1.1.4+build.1",
        "monthly_cap_exception": True,
    }

    admitted, check, blocker = candidate._cadence_admission(cadence, exception)

    assert admitted is True
    assert check["passed"] is True
    assert blocker is None


@pytest.mark.parametrize(
    "exception",
    [
        {
            "channel": "core",
            "version": "0.48.1",
            "candidate_tag": "v0.48.1",
            "monthly_cap_exception": True,
        },
        {
            "channel": "vscode",
            "version": "1.1.4",
            "candidate_tag": "vscode-v1.1.4",
            "monthly_cap_exception": True,
        },
        {
            "channel": "jetbrains",
            "version": "1.1.4",
            "candidate_tag": "jetbrains-v1.1.4",
            "monthly_cap_exception": True,
        },
    ],
)
def test_monthly_cap_exception_does_not_apply_to_other_candidates(exception) -> None:
    cadence = {
        "release_train_status": "valid",
        "available": True,
        "admission": False,
        "state": "rate_limited",
        "recent_count": 4,
        "max_releases_30d": 4,
    }

    admitted, check, blocker = candidate._cadence_admission(cadence, exception)

    assert admitted is False
    assert check["passed"] is False
    assert blocker["code"] == "E_RELEASE_CADENCE_BLOCKED"

    # Keep the same monthly cap and opt-in flag, changing only candidate identity.
    approved = dict(
        exception,
        channel="vscode",
        version="1.1.4",
        candidate_tag="vscode-v1.1.4+build.1",
    )
    admitted, check, blocker = candidate._cadence_admission(cadence, approved)
    assert admitted is True and blocker is None
    assert check["passed"] is True
    assert approved["candidate_tag"] in check["evidence"]


def test_vscode_cadence_exception_is_bound_to_v114_run_attempt(
    tmp_path: Path, monkeypatch
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "vscode",
                "version": "1.1.4",
                "candidate_tag": "vscode-v1.1.4",
                "source_commit": "a" * 40,
                "requesting_actor": "zrk222",
                "reason": "Approved one-time VS Code release exception.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": "vscode-marketplace",
                "environment_authorized": True,
                "publish_enabled": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_ACTOR", "zrk222")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    source = {
        "commit": "a" * 40,
        "platform_versions": {"vscode": "1.1.4"},
    }
    contract = {"approved_by": "zrk222"}

    result = candidate._cadence_exception_payload(
        tmp_path, path, source, "vscode", "vscode-v1.1.4", contract
    )

    assert result["workflow_run_attempt"] == "2"
    assert result["candidate_tag"] == "vscode-v1.1.4"
    assert result["monthly_cap_exception"] is False

    # Only the approved +build.1 tag can claim the 1.1.4 monthly exception.
    record = json.loads(path.read_text(encoding="utf-8"))
    record["monthly_cap_exception"] = True
    path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(ValueError, match="monthly cap exception is restricted"):
        candidate._cadence_exception_payload(
            tmp_path, path, source, "vscode", "vscode-v1.1.4", contract
        )


def test_disabled_release_policy_rejects_otherwise_valid_exception(
    tmp_path: Path, monkeypatch
) -> None:
    _write_exception_policy(tmp_path, False)
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "core",
                "version": "0.48.1",
                "candidate_tag": "v0.48.1",
                "source_commit": "a" * 40,
                "requesting_actor": "zrk222",
                "reason": "Valid historical exception fixture for test.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": "pypi",
                "environment_authorized": True,
                "publish_enabled": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    cadence = {
        "release_train_status": "valid",
        "available": True,
        "admission": False,
        "state": "cooldown",
        "recent_count": 2,
        "max_releases_30d": 4,
        "reason": "The minimum 7-day interval has not elapsed.",
    }

    exception, error, admitted, blocker, checks, blockers = (
        candidate._cadence_candidate_preflight(
            tmp_path,
            cadence,
            path,
            {"version": "0.48.1", "commit": "a" * 40},
            "core",
            "v0.48.1",
            {"approved_by": "zrk222"},
        )
    )

    assert exception is None
    assert "disabled by policy" in error
    assert admitted is False
    assert blocker["code"] == "E_RELEASE_CADENCE_BLOCKED"
    exception_check = next(
        item for item in checks if item["id"] == "RELEASE_CADENCE_EXCEPTION"
    )
    assert exception_check["passed"] is False
    assert any(
        item["code"] == "E_RELEASE_CADENCE_EXCEPTION_INVALID" for item in blockers
    )


@pytest.mark.parametrize(
    ("channel", "version", "tag", "environment"),
    [
        ("core", "0.50.0", "v0.50.0", "pypi"),
        ("vscode", "1.3.6", "vscode-v1.3.6", "openvsx"),
        ("vscode", "1.3.6", "vscode-v1.3.6", "vscode-marketplace"),
        ("jetbrains", "1.3.6", "jetbrains-v1.3.6", "jetbrains-marketplace"),
        ("core", "0.48.2", "v0.48.2", "pypi"),
        ("core", "0.49.5", "v0.49.5", "pypi"),
        ("core", "0.49.6", "v0.49.6", "pypi"),
        ("vscode", "1.3.3", "vscode-v1.3.3", "openvsx"),
        ("vscode", "1.3.3", "vscode-v1.3.3", "vscode-marketplace"),
        ("jetbrains", "1.3.4", "jetbrains-v1.3.4", "jetbrains-marketplace"),
        ("vscode", "1.3.2", "vscode-v1.3.2", "openvsx"),
        ("vscode", "1.3.2", "vscode-v1.3.2", "vscode-marketplace"),
        ("jetbrains", "1.3.2", "jetbrains-v1.3.2", "jetbrains-marketplace"),
        ("vscode", "1.2.0", "vscode-v1.2.0", "openvsx"),
        ("vscode", "1.2.0", "vscode-v1.2.0", "vscode-marketplace"),
        ("vscode", "1.2.1", "vscode-v1.2.1", "openvsx"),
        ("vscode", "1.2.1", "vscode-v1.2.1", "vscode-marketplace"),
        ("jetbrains", "1.2.0", "jetbrains-v1.2.0", "jetbrains-marketplace"),
    ],
)
def test_exact_current_version_opt_in_allows_disabled_policy_monthly_cap(
    tmp_path: Path, monkeypatch, channel, version, tag, environment
) -> None:
    _write_exception_policy(tmp_path, False)
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    value = {
        "schema": "factory.release-cadence-exception.v1",
        "channel": channel,
        "version": version,
        "candidate_tag": tag,
        "source_commit": "a" * 40,
        "requesting_actor": "zrk222",
        "reason": "Owner approved this exact current-version exception.",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(minutes=30)).isoformat(),
        "workflow_run_id": "12345",
        "workflow_run_attempt": "2",
        "environment": environment,
        "environment_authorized": True,
        "publish_enabled": True,
        "monthly_cap_exception": True,
        "one_time_version_opt_in": version,
    }
    if version in {"0.49.6", "1.3.3", "1.3.4", "0.50.0", "1.3.6"}:
        value["owner_request_record"] = {
            "request": "published now",
            "recorded_at": issued.isoformat(),
            "scope": [
                "core 0.49.6",
                "VS Code/Open VSX 1.3.3",
                "JetBrains 1.3.4",
            ],
            "candidate_sha": "a" * 40,
        }
        if version in {"0.50.0", "1.3.6"}:
            value["owner_request_record"]["scope"] = [
                "core 0.50.0",
                "VS Code/Open VSX 1.3.6",
                "JetBrains 1.3.6",
            ]
    path.write_text(json.dumps(value), encoding="utf-8")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_ACTOR", "zrk222")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    source = {
        "version": version if channel == "core" else None,
        "commit": "a" * 40,
        "platform_versions": {
            "vscode": version if channel == "vscode" else None,
            "intellij": version if channel == "jetbrains" else None,
        },
    }

    validated = candidate._cadence_exception_payload(
        tmp_path, path, source, channel, tag, {"approved_by": "zrk222"}
    )
    admitted, _, blocker = candidate._cadence_admission(
        {
            "release_train_status": "valid",
            "available": True,
            "admission": False,
            "state": "rate_limited",
            "max_releases_30d": 4,
            "recent_count": 4,
        },
        validated,
    )
    assert admitted is True
    assert blocker is None

    for field, altered in [
        ("source_commit", "b" * 40),
        ("candidate_tag", tag + "+other"),
        ("version", "9.9.9"),
        ("channel", "other"),
        ("environment", "other"),
        ("requesting_actor", "other-user"),
        ("environment_authorized", False),
        ("publish_enabled", False),
        ("workflow_run_attempt", "3"),
        ("workflow_run_id", "99999"),
        ("expires_at", (issued - timedelta(minutes=1)).isoformat()),
        ("expires_at", (issued + timedelta(hours=2)).isoformat()),
        ("one_time_version_opt_in", "9.9.9"),
    ]:
        changed = {**value, field: altered}
        path.write_text(json.dumps(changed), encoding="utf-8")
        with pytest.raises(ValueError):
            candidate._cadence_exception_payload(
                tmp_path, path, source, channel, tag, {"approved_by": "zrk222"}
            )
    path.write_text(json.dumps(value), encoding="utf-8")

    if version in {"0.49.6", "1.3.3", "1.3.4", "0.50.0", "1.3.6"}:
        for request_record in [
            None,
            {**value["owner_request_record"], "request": "unrecorded"},
            {**value["owner_request_record"], "candidate_sha": "b" * 40},
            {**value["owner_request_record"], "scope": ["core only"]},
        ]:
            changed = {**value, "owner_request_record": request_record}
            path.write_text(json.dumps(changed), encoding="utf-8")
            with pytest.raises(ValueError, match="owner request"):
                candidate._cadence_exception_payload(
                    tmp_path, path, source, channel, tag, {"approved_by": "zrk222"}
                )
        path.write_text(json.dumps(value), encoding="utf-8")

    monkeypatch.setenv("GITHUB_ACTOR", "other-user")
    with pytest.raises(ValueError, match="requires owner dispatch"):
        candidate._cadence_exception_payload(
            tmp_path, path, source, channel, tag, {"approved_by": "zrk222"}
        )
    monkeypatch.setenv("GITHUB_ACTOR", "zrk222")
    value.pop("one_time_version_opt_in")
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(ValueError, match="disabled by policy"):
        candidate._cadence_exception_payload(
            tmp_path, path, source, channel, tag, {"approved_by": "zrk222"}
        )


@pytest.mark.parametrize("policy_text", ["{", '{"cadence": {}}'])
def test_malformed_release_exception_policy_fails_closed(
    tmp_path: Path, policy_text: str, monkeypatch
) -> None:
    (tmp_path / "release-train.json").write_text(policy_text, encoding="utf-8")
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "core",
                "version": "0.48.1",
                "candidate_tag": "v0.48.1",
                "source_commit": None,
                "requesting_actor": None,
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError, match="policy is unavailable or invalid|must declare boolean"
    ):
        candidate._cadence_exception_payload(
            tmp_path, path, {"version": "0.48.1"}, "core", "v0.48.1", None
        )


def test_vscode_cadence_exception_rejects_other_candidate_or_run(
    tmp_path: Path, monkeypatch
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    value = {
        "schema": "factory.release-cadence-exception.v1",
        "channel": "vscode",
        "version": "1.1.4",
        "candidate_tag": "vscode-v1.1.4",
        "source_commit": "a" * 40,
        "requesting_actor": "zrk222",
        "reason": "Approved one-time VS Code release exception.",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(minutes=30)).isoformat(),
        "workflow_run_id": "12345",
        "workflow_run_attempt": "2",
        "environment": "vscode-marketplace",
        "environment_authorized": True,
        "publish_enabled": True,
    }
    path.write_text(json.dumps(value), encoding="utf-8")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")

    with pytest.raises(
        ValueError, match="not bound to this GitHub Actions run attempt"
    ):
        candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"commit": "a" * 40, "platform_versions": {"vscode": "1.1.4"}},
            "vscode",
            "vscode-v1.1.4",
            {"approved_by": "zrk222"},
        )

    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    with pytest.raises(ValueError, match="restricted to"):
        candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"commit": "a" * 40, "platform_versions": {"vscode": "1.1.3"}},
            "vscode",
            "vscode-v1.1.3",
            {"approved_by": "zrk222"},
        )


def test_pypi_cadence_exception_is_bound_to_core_v0481_run_attempt(
    tmp_path: Path, monkeypatch
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "core",
                "version": "0.48.1",
                "candidate_tag": "v0.48.1",
                "source_commit": "b" * 40,
                "requesting_actor": "zrk222",
                "reason": "Approved one-time PyPI release exception.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": "pypi",
                "environment_authorized": True,
                "publish_enabled": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    source = {"version": "0.48.1", "commit": "b" * 40}
    contract = {"approved_by": "zrk222"}

    result = candidate._cadence_exception_payload(
        tmp_path, path, source, "core", "v0.48.1", contract
    )

    assert result["channel"] == "core"
    assert result["version"] == "0.48.1"
    assert result["candidate_tag"] == "v0.48.1"
    assert result["workflow_run_id"] == "12345"
    assert result["workflow_run_attempt"] == "2"


def test_pypi_cadence_exception_rejects_other_core_version_tag_or_environment(
    tmp_path: Path, monkeypatch
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    value = {
        "schema": "factory.release-cadence-exception.v1",
        "channel": "core",
        "version": "0.48.1",
        "candidate_tag": "v0.48.1",
        "source_commit": "b" * 40,
        "requesting_actor": "zrk222",
        "reason": "Approved one-time PyPI release exception.",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(minutes=30)).isoformat(),
        "workflow_run_id": "12345",
        "workflow_run_attempt": "2",
        "environment": "pypi",
        "environment_authorized": True,
        "publish_enabled": True,
    }
    path.write_text(json.dumps(value), encoding="utf-8")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    with pytest.raises(ValueError, match="does not match the candidate identity"):
        candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"version": "0.48.2", "commit": "b" * 40},
            "core",
            "v0.48.2",
            {"approved_by": "zrk222"},
        )

    with pytest.raises(
        ValueError, match="requires successful protected authorization for pypi"
    ):
        value["environment"] = "openvsx"
        path.write_text(json.dumps(value), encoding="utf-8")
        candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"version": "0.48.1", "commit": "b" * 40},
            "core",
            "v0.48.1",
            {"approved_by": "zrk222"},
        )


@pytest.mark.parametrize(
    ("channel", "version", "tag", "environment", "source"),
    [
        ("vscode", "1.1.4", "vscode-v1.1.4", "openvsx", {"vscode": "1.1.4"}),
        (
            "jetbrains",
            "1.1.4",
            "jetbrains-v1.1.4",
            "jetbrains-marketplace",
            {"intellij": "1.1.4"},
        ),
    ],
)
def test_editor_cadence_exception_accepts_exact_candidates(
    tmp_path: Path, monkeypatch, channel, version, tag, environment, source
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    value = {
        "schema": "factory.release-cadence-exception.v1",
        "channel": channel,
        "version": version,
        "candidate_tag": tag,
        "source_commit": "c" * 40,
        "requesting_actor": "zrk222",
        "reason": "Approved one-time editor release exception.",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(minutes=30)).isoformat(),
        "workflow_run_id": "12345",
        "workflow_run_attempt": "2",
        "environment": environment,
        "environment_authorized": True,
        "publish_enabled": True,
    }
    path.write_text(json.dumps(value), encoding="utf-8")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    source = {"commit": "c" * 40, "platform_versions": source}
    if channel == "core":
        source["version"] = version
    result = candidate._cadence_exception_payload(
        tmp_path, path, source, channel, tag, {"approved_by": "zrk222"}
    )
    assert result["candidate_tag"] == tag


@pytest.mark.parametrize("environment", ["openvsx", "vscode-marketplace"])
def test_monthly_cap_exception_payload_is_bound_to_vscode_build_one(
    tmp_path: Path, monkeypatch, environment
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "vscode",
                "version": "1.1.4",
                "candidate_tag": "vscode-v1.1.4+build.1",
                "source_commit": "e" * 40,
                "requesting_actor": "zrk222",
                "reason": "Owner approved the monthly cap exception.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": environment,
                "environment_authorized": True,
                "publish_enabled": True,
                "monthly_cap_exception": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    result = candidate._cadence_exception_payload(
        tmp_path,
        path,
        {"commit": "e" * 40, "platform_versions": {"vscode": "1.1.4"}},
        "vscode",
        "vscode-v1.1.4+build.1",
        {"approved_by": "zrk222"},
    )

    assert result["candidate_tag"] == "vscode-v1.1.4+build.1"
    assert result["monthly_cap_exception"] is True


def test_monthly_cap_receipt_flag_rejects_wrong_tag(
    tmp_path: Path, monkeypatch
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "vscode",
                "version": "1.1.4",
                "candidate_tag": "vscode-v1.1.4",
                "source_commit": "f" * 40,
                "requesting_actor": "zrk222",
                "reason": "Owner approved the monthly cap exception.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": "openvsx",
                "environment_authorized": True,
                "publish_enabled": True,
                "monthly_cap_exception": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    with pytest.raises(ValueError, match="monthly cap exception is restricted"):
        candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"commit": "f" * 40, "platform_versions": {"vscode": "1.1.4"}},
            "vscode",
            "vscode-v1.1.4",
            {"approved_by": "zrk222"},
        )


@pytest.mark.parametrize(
    ("core_version", "owner_request"),
    [
        ("0.51.0", "bypass cadence and publish"),
        ("0.52.0", "package and release for GH and pypi now"),
        ("0.52.1", "Approve the 0.52.1 exception"),
        ("0.52.2", "Approve the 0.52.2 exception"),
        ("0.52.3", "APPROVED"),
        ("0.52.5", "APPROVE ALL EXCEPTIONS TO 0.52.5 RELEASES"),
        (
            "0.52.6",
            "publish the new release 0.52.6 with all upgrades and polish included with optimized held-out recall/precision",
        ),
        ("0.52.7", "Cut 0.52.7 to ship the merged wave"),
        ("0.52.8", "expedite 0.52.8 to get the fixed constraint published"),
        ("0.52.9", "Publish Code Factory 0.52.9 with a one-time cadence exception"),
        (
            "0.52.10",
            "Publish 0.52.10 with the integrated fixes and a one-time cadence exception",
        ),
        ("0.52.11", "Approve the v0.52.11 core-only exception"),
        (
            "0.52.12",
            "Publish 0.52.12 with a one-time core-only cadence exception, keeping all tests and signing",
        ),
        (
            "0.53.0",
            "Approve the v0.53.0 core-only cadence exception for GitHub and PyPI",
        ),
        (
            "0.53.1",
            "Approve the v0.53.1 core-only exception",
        ),
        (
            "0.54.0",
            "Approve the v0.54.0 core-only exception",
        ),
        (
            "0.54.1",
            "Approve the v0.54.1 core-only exception",
        ),
        (
            "0.54.2",
            "Publish 0.54.2 with a one-time core-only exception after all checks and signing pass",
        ),
        (
            "0.55.0",
            "WHEN DONE ALL REMAINING TASKS, MERGE ALL AND PUBLISH 0.55.0 RELEASE WITH MY EXCEPTION APPROAL FOR GH/PYPI/META MUSE/HF AND REST ON FRIDAY TO ALL OTHER PLATFORMS",
        ),
        (
            "0.56.0",
            "EXCEPTION IS APPROVED FOR 0.56.0 WHEN ALL PRS ARE MERGED",
        ),
        (
            "0.56.1",
            "these speed up fixes and all claude unpublished work, needs to be all included in 0.56.1 and approved exception for this",
        ),
        (
            "0.56.3",
            "Approve v0.56.3 core and 2.1.1 editor cadence exceptions as zrk222",
        ),
        ("0.56.4", "approed"),
        ("0.56.5", "Approve these exact cadence exceptions as zrk222"),
        (
            "0.56.6",
            "Approve v0.56.6 and 2.1.6 for VS Code, Open VSX and JetBrains, including one-time cadence exceptions as zrk222",
        ),
        (
            "0.56.7",
            "Keep the original tag and approve a one-time v0.56.7 core cadence exception for the corrected release",
        ),
    ],
)
def test_core_cadence_exception_is_owner_source_and_run_bound(
    tmp_path: Path, monkeypatch, core_version: str, owner_request: str
) -> None:
    _write_exception_policy(tmp_path, False)
    issued = datetime.now(timezone.utc)
    commit = "c" * 40
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "core",
                "version": core_version,
                "candidate_tag": f"v{core_version}",
                "source_commit": commit,
                "requesting_actor": "zrk222",
                "reason": f"Owner approved the one-time core {core_version} cadence exception.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": "pypi",
                "environment_authorized": True,
                "publish_enabled": True,
                "monthly_cap_exception": True,
                "one_time_version_opt_in": core_version,
                "owner_request_record": {
                    "request": owner_request,
                    "recorded_at": issued.isoformat(),
                    "scope": [f"core {core_version}"],
                    "candidate_sha": commit,
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_ACTOR", "zrk222")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    def load(version=core_version, sha=commit):
        return candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"version": version, "commit": sha},
            "core",
            f"v{version}",
            {"approved_by": "zrk222"},
        )

    result = load()
    assert result["one_time_version_opt_in"] == core_version
    cadence = {
        "release_train_status": "valid",
        "available": True,
        "admission": False,
        "state": "rate_limited",
        "max_releases_30d": 4,
        "recent_count": 5,
    }
    assert candidate._cadence_admission(cadence, result)[0] is True
    assert (
        candidate._cadence_admission({**cadence, "available": False}, result)[0]
        is False
    )
    with pytest.raises(ValueError, match="candidate identity"):
        load(sha="d" * 40)
    with pytest.raises(ValueError, match="exact approved"):
        load(version="0.53.2")
    monkeypatch.setenv("GITHUB_ACTOR", "other")
    with pytest.raises(ValueError, match="owner dispatch"):
        load()
    monkeypatch.setenv("GITHUB_ACTOR", "zrk222")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "3")
    with pytest.raises(ValueError, match="run attempt"):
        load()


def test_cadence_exception_rejects_expired_candidate(
    tmp_path: Path, monkeypatch
) -> None:
    issued = datetime.now(timezone.utc) - timedelta(hours=2)
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "core",
                "version": "0.48.1",
                "candidate_tag": "v0.48.1",
                "source_commit": "d" * 40,
                "requesting_actor": "zrk222",
                "reason": "Approved one-time PyPI release exception.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": "pypi",
                "environment_authorized": True,
                "publish_enabled": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    with pytest.raises(ValueError, match="not currently valid"):
        candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"version": "0.48.1", "commit": "d" * 40},
            "core",
            "v0.48.1",
            {"approved_by": "zrk222"},
        )


def test_architecture_health_debt_blocks_candidate_preflight(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    monkeypatch.setattr(
        candidate,
        "evaluate_architecture_health",
        lambda _root, *, strict=False: {
            "decision": "BLOCKED",
            "regressions": [{"code": "E_ARCH_CLI_LINES_GROWTH"}],
            "baseline_debt": [],
        },
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir]
    )

    assert result["ok"] is False
    assert result["facts"]["architecture_health_admissible"] is False
    assert any(
        item["code"] == "E_RELEASE_ARCHITECTURE_HEALTH_BLOCKED"
        for item in result["blockers"]
    )


def test_missing_architecture_policy_fails_candidate_preflight(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )

    def _missing_policy(_root: Path, *, strict: bool = False) -> dict[str, object]:
        raise candidate.ArchitectureHealthError("architecture policy is missing")

    monkeypatch.setattr(candidate, "evaluate_architecture_health", _missing_policy)
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir]
    )

    assert result["ok"] is False
    assert result["architecture_health"]["regressions"][0]["code"] == (
        "E_ARCH_POLICY_UNAVAILABLE"
    )


def test_requested_active_metadata_is_part_of_candidate_decision(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )
    progress = tmp_path / "Progress.md"
    progress.write_text(
        "[2026-09-06 10:00] event\n[2026-09-06 09:00] event\n", encoding="utf-8"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir], [progress]
    )

    assert result["ok"] is False
    assert result["facts"]["ledger_drift"] is True
    assert any(item["code"] == "E_METADATA_LEDGER_ORDER" for item in result["blockers"])


def test_release_preflight_can_require_authoritative_intake(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )
    intake_path, _ = _intake(tmp_path)

    result = candidate.release_candidate_preflight(
        tmp_path,
        _contract(tmp_path),
        [artifact_dir],
        intake_parameters=intake_path,
        require_intake=True,
    )

    assert result["ok"] is True
    assert result["facts"]["intake_binding_verified"] is True
    assert result["intake_parameters"]["marker"] == "INTAKE_BINDING_VERIFIED"


def test_release_preflight_strict_mode_blocks_without_intake(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir], require_intake=True
    )

    assert result["ok"] is False
    assert any(
        item["code"] == "E_INTAKE_BINDING_REQUIRED" for item in result["blockers"]
    )


def test_changelog_prs_use_exact_committed_release_and_merge_history(tmp_path):
    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(tmp_path), *args], text=True
        ).strip()

    git("init", "-q")
    git("config", "user.name", "Release Test")
    git("config", "user.email", "release@example.invalid")
    git("config", "commit.gpgsign", "false")
    file = tmp_path / "CHANGELOG.md"
    valid = "## 1.0.0 (2026-12-19)\n\n- Fix startup (#850).\n"
    file.write_text(valid + "\n## 0.9.0 (2026-12-15)\n- Older (#5).\n", encoding="utf8")
    git("add", "CHANGELOG.md")
    git("commit", "-qm", "fix: startup (#850)")
    commit = git("rev-parse", "HEAD")
    file.write_text(valid.replace("#850", "#85"), encoding="utf8")
    git("commit", "-qam", "docs: mention #85 while investigating")
    assert candidate.verify_changelog_prs_in_commit(tmp_path, "1.0.0", commit)[
        "referenced_prs"
    ] == ["#850"]
    file.write_text(valid, encoding="utf8")
    result = candidate.verify_changelog_prs_in_commit(tmp_path, "1.0.0")
    assert not result["ok"] and result["missing_prs"] == ["#85"]
    assert not candidate.verify_changelog_prs_in_commit(tmp_path, "1.0.0", "--all")[
        "ok"
    ]
    for broken in (
        valid * 2,
        valid.replace("12-19", "02-30"),
        valid.replace("1.0.0", "1.0.0-rc1"),
        valid.split("- Fix")[0],
    ):
        file.write_text(broken, encoding="utf8")
        git("commit", "-qam", "docs: invalid release entry")
        assert not candidate.verify_changelog_prs_in_commit(tmp_path, "1.0.0")["ok"]


def test_release_notes_separate_candidates_and_pin_publish_step():
    notes = "## 1.2.3rc1 (2026-12-19)\n- Preview.\n\n## 1.2.3 (2026-12-20)\n- Stable."
    assert candidate._release_notes(notes, "1.2.3rc1") == "- Preview."
    assert candidate._release_notes(notes, "1.2.3") == "- Stable."
    workflow = (
        Path(__file__).resolve().parents[1] / ".github/workflows/publish.yml"
    ).read_text("utf8")
    step = workflow.split("Verify changelog at the exact release commit", 1)[1].split(
        "\n      - ", 1
    )[0]
    assert "steps.candidate.outputs.commit" in step
    assert "verify_changelog_prs_in_commit(" in step and 'if not result["ok"]:' in step


# Consolidated tests from tests/test_commercial_packaging.py


def test_version_comparison_orders_correctly():
    assert _parse_version("0.26.0") > _parse_version("0.24.2")
    assert _parse_version("0.10.0") > _parse_version("0.9.9")


def test_non_numeric_suffix_is_dropped_not_guessed():
    """A wrong ordering here would tell someone to downgrade."""
    assert _parse_version("1.2.3rc1") == (1, 2, 3)
    assert _parse_version("1.2.dev") == (1, 2)


def test_offline_returns_unavailable_and_does_not_raise(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise OSError("no network")

    monkeypatch.setattr("urllib.request.urlopen", boom)
    result = check_for_update(tmp_path, force=True)
    assert result["status"] == "unavailable"
    assert "not an error" in result["note"]


def test_result_never_carries_an_install_side_effect(tmp_path, monkeypatch):
    """The action is a string for a human to run, never something executed."""
    monkeypatch.setattr(
        "urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(OSError())
    )
    result = check_for_update(tmp_path, force=True)
    assert result["action"] is None
    assert "never installs" in result["note"] or "not an error" in result["note"]


def test_ahead_of_index_is_reported_plainly(tmp_path, monkeypatch):
    class FakeResponse:
        def read(self, _limit):
            return json.dumps({"info": {"version": "0.0.1"}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResponse())
    result = check_for_update(tmp_path, force=True)
    assert result["status"] == "ahead_of_index"
    assert "never published" in result["note"]


def test_render_tells_the_user_nothing_changed(tmp_path, monkeypatch):
    class FakeResponse:
        def read(self, _limit):
            return json.dumps({"info": {"version": "99.0.0"}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResponse())
    text = render(check_for_update(tmp_path, force=True))
    assert "--upgrade factoryline-code-factory==99.0.0" in text
    assert "Nothing was changed" in text


def test_upgrade_command_targets_the_running_environment(tmp_path, monkeypatch):
    """A bare pip may belong to another environment than the one running factory."""
    import sys

    from factoryline import update_check

    monkeypatch.setattr(update_check, "_has_pip", lambda: True)
    action = update_check._make_result("99.0.0", "now", cached=False)["action"]
    assert action == (
        f'"{sys.executable}" -m pip install --upgrade factoryline-code-factory==99.0.0'
    )
    monkeypatch.setattr(update_check, "_has_pip", lambda: False)
    action = update_check._make_result("99.0.0", "now", cached=False)["action"]
    assert update_check._upgrade_command("99.0.0") == action
    assert action == (
        f'uv pip install --python "{sys.executable}" '
        "--upgrade factoryline-code-factory==99.0.0"
    )


def test_pip_probe_asks_only_the_path_finder(monkeypatch):
    """Other finders react to a pip lookup: setuptools' shim switches itself off."""
    from importlib.machinery import PathFinder

    from factoryline import update_check

    asked = []

    class Recorder:
        def find_spec(self, name, path=None, target=None):
            asked.append(name)

    monkeypatch.delitem(sys.modules, "pip", raising=False)
    monkeypatch.setattr(sys, "meta_path", [Recorder(), *sys.meta_path])

    assert update_check._has_pip() is (PathFinder.find_spec("pip") is not None)
    assert "pip" not in asked


def test_pip_probe_keeps_setuptools_importable_in_the_same_process():
    """On Python < 3.12 a meta-path pip lookup made the next setuptools import fail."""
    from importlib.machinery import PathFinder

    if PathFinder.find_spec("setuptools") is None:
        pytest.skip("setuptools is not installed")
    script = (
        "from factoryline.update_check import _upgrade_command\n"
        "_upgrade_command('99.0.0')\n"
        "import setuptools\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr


def test_update_check_uses_project_cache_for_explicit_command_and_reuses_it(
    tmp_path, monkeypatch
):
    calls = []

    class FakeResponse:
        def read(self, _limit):
            calls.append("network")
            return json.dumps({"info": {"version": "99.0.0"}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResponse())
    first = check_for_update(tmp_path, force=True)
    second = check_for_update(tmp_path)
    assert first["status"] == second["status"] == "update_available"
    assert first["cached"] is False
    assert second["cached"] is True
    assert calls == ["network"]


def test_cache_is_rejected_when_timestamp_is_naive(tmp_path, monkeypatch):
    cache_path = tmp_path / ".factory" / "update-check.json"
    cache_path.parent.mkdir()
    cache_path.write_text(
        json.dumps(
            {
                "package": "factoryline-code-factory",
                "installed": __version__,
                "latest": "99.0.0",
                "status": "update_available",
                "checked_at": "2026-09-26T12:00:00",
            }
        ),
        encoding="utf-8",
    )
    calls = []

    class FakeResponse:
        def read(self, _limit):
            calls.append("network")
            return json.dumps({"info": {"version": __version__}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResponse())
    result = check_for_update(tmp_path)
    assert result["status"] == "current"
    assert result["cached"] is False
    assert calls == ["network"]


def test_unavailable_result_is_cached_for_a_day_without_repeated_timeout(
    tmp_path, monkeypatch
):
    calls = []

    def unavailable(*_args, **_kwargs):
        calls.append("network")
        raise OSError("offline")

    monkeypatch.setattr("urllib.request.urlopen", unavailable)
    first = check_for_update(tmp_path, force=True)
    second = check_for_update(tmp_path)
    assert first["status"] == second["status"] == "unavailable"
    assert first["cached"] is False
    assert second["cached"] is True
    assert calls == ["network"]


def test_overlong_cached_version_is_ignored_safely(tmp_path, monkeypatch):
    cache_path = tmp_path / ".factory" / "update-check.json"
    cache_path.parent.mkdir()
    cache_path.write_text(
        json.dumps(
            {
                "package": "factoryline-code-factory",
                "installed": __version__,
                "latest": "9" * 5_000,
                "status": "update_available",
                "checked_at": "2026-09-26T12:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    calls = []

    class FakeResponse:
        def read(self, _limit):
            calls.append("network")
            return json.dumps({"info": {"version": __version__}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResponse())
    result = check_for_update(tmp_path)
    assert result["status"] == "current"
    assert result["cached"] is False
    assert calls == ["network"]


def test_user_cache_is_outside_project_and_uses_platform_location(tmp_path):
    windows = user_cache_path(
        environ={"LOCALAPPDATA": str(tmp_path / "local")},
        system="Windows",
        home=tmp_path,
    )
    linux = user_cache_path(
        environ={"XDG_CACHE_HOME": str(tmp_path / "xdg")},
        system="Linux",
        home=tmp_path,
    )
    assert windows == tmp_path / "local" / "CodeFactory" / "cache" / "update-check.json"
    assert linux == tmp_path / "xdg" / "code-factory" / "update-check.json"


class _TTY:
    def isatty(self):
        return True


class _Pipe:
    def isatty(self):
        return False


def test_automatic_update_check_is_limited_to_successful_human_cli_runs():
    tty = _TTY()
    assert _interactive_update_check_allowed(
        ["audit"], stdin=tty, stderr=tty, environ={}
    )
    for argv, environment, input_stream, error_stream in (
        (["audit", "--json"], {}, tty, tty),
        (["version"], {}, tty, tty),
        (["studio"], {}, tty, tty),
        (["mcp", "serve"], {}, tty, tty),
        (["audit"], {"CI": "true"}, tty, tty),
        (["audit"], {"FACTORY_DISABLE_UPDATE_CHECK": "1"}, tty, tty),
        (["audit"], {}, _Pipe(), tty),
    ):
        assert not _interactive_update_check_allowed(
            argv, stdin=input_stream, stderr=error_stream, environ=environment
        )
    assert _interactive_update_check_allowed(
        ["audit"], stdin=tty, stderr=tty, environ={}
    )


def test_automatic_notice_prints_to_stderr_and_never_runs_on_failure(monkeypatch):
    from io import StringIO

    class TTYBuffer(StringIO):
        def isatty(self):
            return True

    output = TTYBuffer()
    latest = {
        "status": "update_available",
        "installed": "0.46.9",
        "latest": "99.0.0",
        "action": "pip install --upgrade factoryline-code-factory==99.0.0",
    }
    monkeypatch.setattr(
        "factoryline.update_check.check_for_update", lambda **kwargs: latest
    )
    monkeypatch.setattr(
        "factoryline.update_check.render", lambda result: "UPDATE NOTICE"
    )
    # This test covers output behavior; CI suppression is covered separately.
    # GitHub Actions sets CI/GITHUB_ACTIONS, which must not affect this seam.
    monkeypatch.setattr(
        "factoryline.cli._interactive_update_check_allowed", lambda *_args: True
    )
    monkeypatch.setattr("factoryline.cli.sys.stderr", output)
    monkeypatch.setattr("factoryline.cli.sys.stdin", TTYBuffer())
    _notify_interactive_update(["audit"], 0)
    assert output.getvalue() == "UPDATE NOTICE\n"
    output.seek(0)
    output.truncate(0)
    _notify_interactive_update(["audit"], 1)
    assert output.getvalue() == ""


def test_cli_main_runs_notice_after_successful_dispatch_only(monkeypatch):
    import factoryline.cli as cli

    checks = []
    monkeypatch.setattr(cli, "_dispatch", lambda _argv: 0)
    monkeypatch.setattr(
        cli,
        "_notify_interactive_update",
        lambda argv, code: checks.append((argv, code)),
    )
    monkeypatch.setattr(
        "factoryline.ops_telemetry.is_read_only_command", lambda _argv: True
    )
    assert cli.main(["doctor"]) == 0
    assert checks == [(["doctor"], 0)]

    monkeypatch.setattr(cli, "_dispatch", lambda _argv: 1)
    assert cli.main(["doctor"]) == 1
    assert checks == [(["doctor"], 0), (["doctor"], 1)]


def _update_manifest():
    return {
        "schema": "factory.update-manifest.v1",
        "channel": "stable",
        "releases": [
            {
                "version": "0.46.9",
                "released_at": "2026-09-22T00:00:00Z",
                "summary": "Blueprint artifact-chain receipts.",
            },
            {
                "version": "0.46.7",
                "released_at": "2026-09-19T00:00:00Z",
                "summary": "Previous release.",
            },
        ],
    }


def test_update_notice_is_deterministic_and_authority_free() -> None:
    notice = check_update_manifest("0.46.7", _update_manifest())

    assert notice["marker"] == "UPDATE_AVAILABLE"

    assert notice["latest_version"] == "0.46.9"

    assert all(value is False for value in notice["authority"].values())

    assert check_update_manifest("0.46.9", _update_manifest())["marker"] == "UP_TO_DATE"


def test_update_manifest_rejects_wrong_channel_or_invalid_version() -> None:
    with pytest.raises(UpdateNotifierError, match="channel"):
        check_update_manifest("0.46.7", {**_update_manifest(), "channel": "nightly"})

    with pytest.raises(UpdateNotifierError, match="semantic version"):
        check_update_manifest("latest", _update_manifest())


def test_update_command_uses_local_manifest_and_refuses_missing_file(tmp_path, capsys):
    from factoryline.cli import main

    path = tmp_path / "manifest.json"
    args = [
        "update",
        "--manifest",
        str(path),
        "--installed-version",
        "0.46.7",
        "--json",
    ]
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)["marker"] == "UPDATE_CHECK_REFUSED"
    path.write_text(json.dumps(_update_manifest()), encoding="utf8")
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["marker"] == "UPDATE_AVAILABLE"


def test_update_fast_path_and_mcp_validate_once_with_identical_output(
    tmp_path, monkeypatch, capsys
):
    from unittest.mock import Mock
    from factoryline import cli, mcp, update_notifier as notices

    path = tmp_path / "releases.json"
    manifest = _update_manifest()
    manifest["releases"].reverse()
    path.write_text(json.dumps(manifest), encoding="utf8")
    args = ["update", "--manifest", str(path), "--installed-version", "0.46.7"]
    assert vars(cli.group_parser("update").parse_args(args)) == vars(
        cli._build_parser().parse_args(args)
    )
    monkeypatch.setattr(
        cli, "_build_parser", lambda *a, **kw: pytest.fail("full parser used")
    )
    validate = Mock(wraps=notices.validate_manifest)
    monkeypatch.setattr(notices, "validate_manifest", validate)
    assert cli.main([*args, "--json"]) == 0
    notice = json.loads(capsys.readouterr().out)
    assert notice["latest_version"] == "0.46.9"
    assert validate.call_count == 1
    reply = mcp._update_status(
        tmp_path, {"manifest_path": path.name, "installed_version": "0.46.7"}
    )
    assert reply["notice"] == notice
    assert validate.call_count == 2
    manifest["releases"][0]["version"] = "invalid"
    path.write_text(json.dumps(manifest), encoding="utf8")
    with pytest.raises(UpdateNotifierError):
        notices.read_manifest(path)
    assert cli.main([*args, "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["marker"] == "UPDATE_CHECK_REFUSED"


def test_update_interactive_guidance_preserves_pipe_marker(
    tmp_path, monkeypatch, capsys
):
    import sys
    from factoryline.update_notifier import run
    from factoryline.cli import group_parser

    path = tmp_path / "releases.json"
    args = group_parser("update").parse_args(
        ["update", "--manifest", str(path), "--installed-version", "0.46.7"]
    )
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    assert run(args) == 1
    assert "--manifest" in capsys.readouterr().out
    path.write_text(json.dumps(_update_manifest()), encoding="utf8")
    assert run(args) == 0
    output = capsys.readouterr().out
    assert "0.46.7" in output and "0.46.9" in output
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    assert run(args) == 0
    assert capsys.readouterr().out == "UPDATE_AVAILABLE\n"


def test_check_manifest_file_rejects_duplicates_even_below_latest_version(tmp_path):
    from factoryline.update_notifier import check_manifest_file

    manifest = _update_manifest()
    manifest["releases"].append(manifest["releases"][-1])
    path = tmp_path / "releases.json"
    path.write_text(json.dumps(manifest), encoding="utf8")
    with pytest.raises(UpdateNotifierError, match="unique"):
        check_manifest_file("0.46.7", path)


class _ReportDB:
    """Exercise conflict handling locally using the same unique keys as PostgreSQL."""

    def __init__(self):
        self.db = self._open()

    @staticmethod
    def _open():
        db = sqlite3.connect(":memory:")
        db.execute(
            "CREATE TABLE cf_billing_v1(customer TEXT PRIMARY KEY, key_hash TEXT UNIQUE, payload TEXT)"
        )
        return db

    def _run(self, operation, args):
        """Exercise the report operations locally without substituting a driver."""
        db = self.db
        if type(db) is not sqlite3.Connection:
            raise TypeError("expected SQLite report fixture")
        if not {"customer", "key_hash", "payload"} <= {
            row[1] for row in db.execute("PRAGMA table_info(cf_billing_v1)")
        }:
            raise AssertionError("incomplete report schema")
        if operation == "insert":
            return db.execute(
                "INSERT INTO cf_billing_v1(customer,key_hash,payload) VALUES (?,?,?) "
                "ON CONFLICT(customer) DO NOTHING",
                args,
            )
        if operation == "revoke":
            return db.execute(
                "INSERT INTO cf_billing_v1(customer,key_hash,payload) VALUES (?,?,?) "
                "ON CONFLICT(customer) DO UPDATE SET key_hash=NULL, payload=excluded.payload",
                args,
            )
        if operation == "load":
            return db.execute(
                "SELECT payload FROM cf_billing_v1 WHERE key_hash=?", args
            )
        if operation == "bind":
            return db.execute(
                "UPDATE cf_billing_v1 SET payload=? WHERE key_hash=?", args
            )
        raise AssertionError("unexpected report SQL")

    def store(self, order, key, payload):
        self._run("revoke" if key is None else "insert", (order, key, payload))

    def load(self, key):
        return self._run("load", (key,)).fetchone()

    def bind(self, payload, key):
        self._run("bind", (payload, key))

    def rows(self):
        db = self.db
        if type(db) is not sqlite3.Connection:
            raise TypeError("expected SQLite report fixture")
        if not {"customer", "key_hash", "payload"} <= {
            row[1] for row in db.execute("PRAGMA table_info(cf_billing_v1)")
        }:
            raise AssertionError("incomplete report schema")
        return db.execute("SELECT * FROM cf_billing_v1").fetchall()


@pytest.fixture
def report_order(tmp_path, monkeypatch):
    from factoryline import entitlement_http_server as billing

    monkeypatch.setenv("CF_REPORT_LINK_ID", "plink_report")
    config = billing._make_harness_config(tmp_path)
    db = _ReportDB()
    monkeypatch.setattr(billing, "_report_store", _ReportDB.store)
    monkeypatch.setattr(billing, "_report_load", _ReportDB.load)
    monkeypatch.setattr(billing, "_report_bind", _ReportDB.bind)
    buyer = dict(
        session="cs_test_" + "a" * 30,
        email="Buyer@example.test",
        summary_sha256="a" * 64,
        report_sha256="f" * 64,
    )
    obj = dict(
        id=buyer["session"],
        customer_details={"email": buyer["email"]},
        mode="payment",
        payment_status="paid",
        amount_total=2900,
        currency="usd",
        payment_link="plink_report",
        payment_intent="pi_report",
    )

    def send(kind="checkout.session.completed", **fields):
        event = dict(type=kind, created=1700000000, data=dict(object={**obj, **fields}))
        return billing._billing_transaction(db, "/stripe-webhook", config, event)[1][
            "handled"
        ]

    def get(**fields):
        return billing._billing_transaction(db, "/report", config, {**buyer, **fields})

    monkeypatch.setattr(billing.time, "time", lambda: 1700000010)
    return get, send, db, config


def test_launch_report_rejects_unproven_storage(report_order, monkeypatch):
    get, _, adapter, _ = report_order
    with monkeypatch.context() as change:
        change.setattr(adapter, "db", object())
        with pytest.raises(TypeError, match="expected SQLite report fixture"):
            get()
    adapter.db.close()
    adapter.db = sqlite3.connect(":memory:")
    try:
        with pytest.raises(AssertionError, match="incomplete report schema"):
            get()
    finally:
        adapter.db.close()


def test_launch_report_binding_and_expiry(report_order, monkeypatch):
    from factoryline import entitlement_http_server as billing
    from factoryline.enterprise_receipts import verify_signed_document_value

    get, send, db, config = report_order
    assert get()[0] == 409
    assert send()
    assert get(email="other@example.test")[0] == 409
    assert get(session="cs_live_" + "a" * 30)[0] == 400
    assert get(summary_sha256="hi")[0] == 400
    status, result = get(email="buyer@example.test")
    assert status == 200 and "license_key" not in result
    receipt = result["receipt"]
    signed = verify_signed_document_value(
        receipt,
        payload_type="application/vnd.factory.launch-report.v1+json",
        schema="factory.launch-report.v1",
        trust_root=config.effective_trust_root(),
    )["payload"]
    assert signed["summary_sha256"] == "a" * 64 and signed["report_sha256"] == "f" * 64
    assert signed["expires"] == 1700604800
    assert send("checkout.session.async_payment_succeeded")
    assert get()[0] == 200
    assert get(summary_sha256="c" * 64)[0] == 409
    assert get(report_sha256="d" * 64)[0] == 409
    assert "buyer@" not in str(db.rows()).lower()
    monkeypatch.setattr(billing.time, "time", lambda: 1700604799)
    assert get()[0] == 200
    monkeypatch.setattr(billing.time, "time", lambda: 1700604800)
    assert get()[0] == 409


@pytest.mark.parametrize(
    "fields",
    [
        dict(amount_total=2899),
        dict(amount_total=2901),
        dict(currency="cad"),
        dict(payment_status="unpaid"),
        dict(payment_link="plink_tip"),
        dict(payment_intent=None),
        dict(customer_details={}),
        dict(mode="subscription"),
        dict(id="cs_live_" + "x" * 32),
    ],
)
def test_launch_report_invalid_order(report_order, fields):
    get, send, *_ = report_order
    assert not send(**fields)
    assert get()[0] == 409


@pytest.mark.parametrize("kind", ["charge.refunded", "charge.dispute.created"])
@pytest.mark.parametrize("early", [False, True])
def test_launch_report_reversal_is_final(report_order, kind, early):
    get, send, *_ = report_order
    if not early:
        assert send() and get()[0] == 200
    assert send(kind, mode=None)
    send()
    assert get()[0] == 409


def test_launch_report_checkout_rejects_foreign_origin_and_links(
    report_order, monkeypatch
):
    import io
    from factoryline import entitlement_http_server as billing

    *_, config = report_order
    assert (
        billing._billing_payload(
            {"CONTENT_LENGTH": "2", "wsgi.input": io.BytesIO(b"{}")}, "/report", config
        )[0]
        == 403
    )
    env = dict(PATH_INFO="/report", REQUEST_METHOD="GET")
    for url in (
        "https://buy.stripe.com/test_fake",
        "https://buy.stripe.com.evil.test/foo",
    ):
        monkeypatch.setenv("CF_REPORT_LINK_URL", url)
        assert billing._billing_dispatch(env)[0] == 503
