"""Bounded, lazily loaded enterprise receipt and enforcement CLI."""

from __future__ import annotations

import argparse
import os
import json
import logging
import sys
from importlib import import_module
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from datetime import datetime, timezone
from . import __version__

if TYPE_CHECKING:
    from .entitlement_http_server import ServiceConfig


COMMAND_GROUP = "enterprise"
OWNER = "enterprise-controls-maintainers"


def add_parser(sub: Any) -> None:
    """Register enterprise commands without importing signing engines."""
    s = sub.add_parser(
        "enterprise", help="create and verify offline Receipt v2 evidence"
    )
    enterprise_sub = s.add_subparsers(required=True, dest="enterprise_cmd")
    audit = enterprise_sub.add_parser(
        "tenant-isolation-audit",
        help="execute pinned tests in a development checkout with pytest and sign the result",
    )
    audit.add_argument(
        "--postgres-test-port",
        type=int,
        help="Also test row-level isolation on a disposable local cf_isolation_test database. Creates test rows and a test role.",
    )
    audit.add_argument("--json", action="store_true", help="emit JSON evidence")
    keygen = enterprise_sub.add_parser(
        "keygen", help="generate Ed25519 key material and a local trust root"
    )
    keygen.add_argument("--out-dir", required=True)
    keygen.add_argument("--keyid", required=True)
    keygen.add_argument("--identity", required=True)
    keygen.add_argument("--issuer", required=True)
    seal = enterprise_sub.add_parser(
        "receipt-seal", help="sign a Receipt v2 payload into a DSSE envelope"
    )
    seal.add_argument("payload")
    seal.add_argument("--private-key", required=True)
    seal.add_argument("--keyid", required=True)
    seal.add_argument("--identity", required=True)
    seal.add_argument("--issuer", required=True)
    seal.add_argument("--out", required=True)
    verify = enterprise_sub.add_parser(
        "verify", help="verify Receipt v2, policy, and revocation evidence offline"
    )
    verify.add_argument("envelope")
    verify.add_argument("--trust-root", required=True)
    verify.add_argument("--policy-bundle")
    verify.add_argument("--revocations")
    verify.add_argument(
        "--summary",
        action="store_true",
        help="print a compact verification verdict and evidence path",
    )
    verify.add_argument(
        "--require-revocations",
        action="store_true",
        help="require a signed current revocation snapshot",
    )
    verify.add_argument(
        "--max-revocation-age",
        type=int,
        default=86400,
        help="maximum revocation snapshot age in seconds",
    )
    policy = enterprise_sub.add_parser(
        "policy-sign", help="sign a policy JSON document into a policy bundle"
    )
    policy.add_argument("policy")
    policy.add_argument("--private-key", required=True)
    policy.add_argument("--keyid", required=True)
    policy.add_argument("--identity", required=True)
    policy.add_argument("--issuer", required=True)
    policy.add_argument("--out", required=True)
    revocations = enterprise_sub.add_parser(
        "revocations-sign", help="sign a revocation entries JSON array"
    )
    revocations.add_argument("entries")
    revocations.add_argument("--private-key", required=True)
    revocations.add_argument("--keyid", required=True)
    revocations.add_argument("--identity", required=True)
    revocations.add_argument("--issuer", required=True)
    revocations.add_argument("--out", required=True)
    enforcement_identity = enterprise_sub.add_parser(
        "workload-identity-seal",
        help="sign a local workload identity reference document",
    )
    enforcement_identity.add_argument("payload")
    enforcement_identity.add_argument("--private-key", required=True)
    enforcement_identity.add_argument("--keyid", required=True)
    enforcement_identity.add_argument("--identity", required=True)
    enforcement_identity.add_argument("--issuer", required=True)
    enforcement_identity.add_argument("--out", required=True)
    enforcement_policy = enterprise_sub.add_parser(
        "enforcement-policy-seal", help="sign a tenant-bound PEP reference policy"
    )
    enforcement_policy.add_argument("payload")
    enforcement_policy.add_argument("--private-key", required=True)
    enforcement_policy.add_argument("--keyid", required=True)
    enforcement_policy.add_argument("--identity", required=True)
    enforcement_policy.add_argument("--issuer", required=True)
    enforcement_policy.add_argument("--out", required=True)
    enforcement_revocations = enterprise_sub.add_parser(
        "workload-revocations-seal", help="sign workload identity revocations"
    )
    enforcement_revocations.add_argument("entries")
    enforcement_revocations.add_argument("--private-key", required=True)
    enforcement_revocations.add_argument("--keyid", required=True)
    enforcement_revocations.add_argument("--identity", required=True)
    enforcement_revocations.add_argument("--issuer", required=True)
    enforcement_revocations.add_argument("--out", required=True)
    enforcement_authorize = enterprise_sub.add_parser(
        "authorize",
        help="record a local non-executing enterprise PEP reference decision",
    )
    enforcement_authorize.add_argument("request")
    enforcement_authorize.add_argument("--root", default=".")
    enforcement_authorize.add_argument("--workload-identity", required=True)
    enforcement_authorize.add_argument("--policy", required=True)
    enforcement_authorize.add_argument("--trust-root", required=True)
    enforcement_authorize.add_argument("--workload-revocations")
    enforcement_authorize.add_argument("--out", required=True)
    runner_admission = enterprise_sub.add_parser(
        "runner-admission-seal",
        help="seal one non-executing, decision-bound runner argv packet",
    )
    runner_admission.add_argument("payload")
    runner_admission.add_argument("--root", default=".")
    runner_admission.add_argument("--out", required=True)


def _read_json(path: str | Path, *, object_array: bool = False) -> Any:
    from .enterprise_receipts import EnterpriseReceiptError, _json_loads

    try:
        value = _json_loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(value, dict) and not (
            object_array
            and isinstance(value, list)
            and all(isinstance(item, dict) for item in value)
        ):
            raise ValueError("expected a JSON object or a permitted array of objects")
        return value
    except (OSError, ValueError, RecursionError) as exc:
        raise EnterpriseReceiptError("E_INVALID_JSON", str(exc)) from exc


def _signed_result(out: str | Path, signed: dict[str, Any]) -> dict[str, str]:
    return {
        "schema": "factory.enterprise.result.v1",
        "verdict": "SIGNED",
        "path": str(Path(out).resolve()),
        "payload_type": signed["payloadType"],
    }


def _run_receipt_command(
    a: Any,
    *,
    generate_key_material: Any,
    seal_receipt_v2: Any,
    verify_receipt_v2: Any,
    sign_policy_bundle: Any,
    sign_revocations: Any,
) -> tuple[bool, Any]:
    """Run one command from the Receipt v2 command family."""
    if a.enterprise_cmd == "keygen":
        result = generate_key_material(
            out_dir=Path(a.out_dir),
            keyid=a.keyid,
            identity=a.identity,
            issuer=a.issuer,
        )
        return True, result
    if a.enterprise_cmd == "receipt-seal":
        signed = seal_receipt_v2(
            _read_json(a.payload),
            private_key_path=Path(a.private_key),
            keyid=a.keyid,
            identity=a.identity,
            issuer=a.issuer,
            out=Path(a.out),
        )
        return True, _signed_result(a.out, signed)
    if a.enterprise_cmd == "verify":
        result = verify_receipt_v2(
            Path(a.envelope),
            trust_root_path=Path(a.trust_root),
            policy_bundle_path=Path(a.policy_bundle) if a.policy_bundle else None,
            revocations_path=Path(a.revocations) if a.revocations else None,
            require_revocations=a.require_revocations,
            max_revocation_age_seconds=a.max_revocation_age,
        )
        return True, result
    if a.enterprise_cmd == "policy-sign":
        signed = sign_policy_bundle(
            _read_json(a.policy),
            private_key_path=Path(a.private_key),
            keyid=a.keyid,
            identity=a.identity,
            issuer=a.issuer,
            out=Path(a.out),
        )
        return True, _signed_result(a.out, signed)
    if a.enterprise_cmd == "revocations-sign":
        signed = sign_revocations(
            _read_json(a.entries, object_array=True),
            private_key_path=Path(a.private_key),
            keyid=a.keyid,
            identity=a.identity,
            issuer=a.issuer,
            out=Path(a.out),
        )
        return True, _signed_result(a.out, signed)
    return False, None


def _run_enforcement_seal_command(
    a: Any,
    *,
    sign_workload_identity: Any,
    sign_enforcement_policy: Any,
    sign_workload_revocations: Any,
) -> tuple[bool, Any]:
    """Run one command that signs an enforcement reference artifact."""
    if a.enterprise_cmd == "workload-identity-seal":
        signed = sign_workload_identity(
            _read_json(a.payload),
            private_key_path=Path(a.private_key),
            keyid=a.keyid,
            identity=a.identity,
            issuer=a.issuer,
            out=Path(a.out),
        )
        return True, _signed_result(a.out, signed)
    if a.enterprise_cmd == "enforcement-policy-seal":
        signed = sign_enforcement_policy(
            _read_json(a.payload),
            private_key_path=Path(a.private_key),
            keyid=a.keyid,
            identity=a.identity,
            issuer=a.issuer,
            out=Path(a.out),
        )
        return True, _signed_result(a.out, signed)
    if a.enterprise_cmd == "workload-revocations-seal":
        signed = sign_workload_revocations(
            _read_json(a.entries, object_array=True),
            private_key_path=Path(a.private_key),
            keyid=a.keyid,
            identity=a.identity,
            issuer=a.issuer,
            out=Path(a.out),
        )
        return True, _signed_result(a.out, signed)
    return False, None


def _dispatch_enterprise_command(a: Any, engines: dict[str, Any]) -> Any:
    """Dispatch commands across separately bounded enterprise engine families."""
    if a.enterprise_cmd == "tenant-isolation-audit":
        from .hosted_control import _tenant_isolation_audit

        return _tenant_isolation_audit(postgres_test_port=a.postgres_test_port)
    matched, result = _run_receipt_command(
        a,
        generate_key_material=engines["generate_key_material"],
        seal_receipt_v2=engines["seal_receipt_v2"],
        verify_receipt_v2=engines["verify_receipt_v2"],
        sign_policy_bundle=engines["sign_policy_bundle"],
        sign_revocations=engines["sign_revocations"],
    )
    if matched:
        return result
    matched, result = _run_enforcement_seal_command(
        a,
        sign_workload_identity=engines["sign_workload_identity"],
        sign_enforcement_policy=engines["sign_enforcement_policy"],
        sign_workload_revocations=engines["sign_workload_revocations"],
    )
    if matched:
        return result
    if a.enterprise_cmd == "runner-admission-seal":
        return engines["prepare_runner_admission"](
            Path(a.root), Path(a.payload), Path(a.out)
        )
    return engines["record_enterprise_decision"](
        Path(a.root),
        _read_json(a.request),
        Path(a.out),
        workload_identity_path=Path(a.workload_identity),
        policy_path=Path(a.policy),
        trust_root_path=Path(a.trust_root),
        revocations_path=Path(a.workload_revocations)
        if a.workload_revocations
        else None,
    )


def _enterprise_error(
    exc: Exception, engine_errors: tuple[type[Exception], ...]
) -> dict[str, str]:
    if isinstance(exc, engine_errors):
        return {"code": cast(Any, exc).code, "message": cast(Any, exc).message}
    return {"code": "E_INPUT", "message": str(exc)}


def run(args: Any) -> int | None:
    """Execute one enterprise command and render its deterministic receipt."""
    a = args
    if a.cmd == "enterprise":
        summary = a.enterprise_cmd == "verify" and getattr(a, "summary", False)
        from .enterprise_receipts import (
            EnterpriseReceiptError,
            generate_key_material,
            seal_receipt_v2,
            sign_policy_bundle,
            sign_revocations,
            verify_receipt_v2,
        )
        from .enterprise_enforcement import (
            EnterpriseEnforcementError,
            record_enterprise_decision,
            sign_enforcement_policy,
            sign_workload_identity,
            sign_workload_revocations,
        )
        from .enterprise_runner_admission import (
            EnterpriseRunnerAdmissionError,
            prepare_runner_admission,
        )

        engine_errors = (
            EnterpriseReceiptError,
            EnterpriseEnforcementError,
            EnterpriseRunnerAdmissionError,
        )
        engines = {
            "generate_key_material": generate_key_material,
            "seal_receipt_v2": seal_receipt_v2,
            "verify_receipt_v2": verify_receipt_v2,
            "sign_policy_bundle": sign_policy_bundle,
            "sign_revocations": sign_revocations,
            "sign_workload_identity": sign_workload_identity,
            "sign_enforcement_policy": sign_enforcement_policy,
            "sign_workload_revocations": sign_workload_revocations,
            "prepare_runner_admission": prepare_runner_admission,
            "record_enterprise_decision": record_enterprise_decision,
        }
        try:
            result = _dispatch_enterprise_command(a, engines)
        except (*engine_errors, json.JSONDecodeError, OSError) as exc:
            error = _enterprise_error(exc, engine_errors)
            result = {
                "schema": "factory.enterprise.result.v1",
                "verdict": "ERROR",
                "error": error,
            }
            if summary:
                result["path"] = str(Path(a.envelope).resolve())
            print(
                json.dumps(
                    result,
                    indent=None if summary else 2,
                    separators=(",", ":") if summary else None,
                )
            )
            return 1
        if summary:
            result = {
                key: result[key]
                for key in ("schema", "verdict", "verification")
                if key in result
            }
            result["path"] = str(Path(a.envelope).resolve())
        print(
            json.dumps(
                result,
                indent=None if summary else 2,
                separators=(",", ":") if summary else None,
                sort_keys=True,
            )
        )
        return 0
    return None


COMMERCIAL_COMMAND_GROUP = "commercial"
COMMERCIAL_OWNER = "commercial-model-maintainers"


def add_commercial_parser(sub: Any) -> None:
    """Register commercial commands without importing the gate at parse time."""
    s = sub.add_parser(
        "commercial",
        help="show the approved commercial policy, local usage and entitlements",
    )
    commercial_sub = s.add_subparsers(required=True, dest="commercial_cmd")

    scan = commercial_sub.add_parser(
        "scan", help="run an explicitly metered workspace scan"
    )
    scan.add_argument("--root", default=".")
    scan.add_argument("--json", action="store_true", help="emit the scan receipt")
    scan.add_argument("--deep", action="store_true")

    plan = commercial_sub.add_parser(
        "plan", help="show the configured commercial policy and activation state"
    )
    plan.add_argument(
        "--policy", help="policy JSON path (defaults to the bundled policy)"
    )
    plan.add_argument(
        "--json",
        action="store_true",
        help="accepted for compatibility; output is always JSON",
    )

    usage = commercial_sub.add_parser(
        "usage", help="show local allowance usage for the current period"
    )
    usage.add_argument("--subject", help="show only this seat subject")
    usage.add_argument("--json", action="store_true")

    export = commercial_sub.add_parser(
        "export", help="export the local usage ledger as JSON (read-only, always free)"
    )
    export.add_argument("--out", help="write to this path instead of stdout")

    reset = commercial_sub.add_parser(
        "reset",
        help="explicitly delete the local usage ledgers (visible soft-counter reset)",
    )
    reset.add_argument("--yes", action="store_true", help="confirm the reset")

    import_cmd = commercial_sub.add_parser(
        "import-entitlement",
        help="verify and store one issuer-signed commercial entitlement offline",
    )
    import_cmd.add_argument("envelope")
    import_cmd.add_argument("--trust-root", required=True)

    entitlements = commercial_sub.add_parser(
        "entitlements", help="list imported entitlements and their current validity"
    )
    entitlements.add_argument("--subject", help="check coverage for this seat subject")
    entitlements.add_argument("--version", default="0.0.0")
    entitlements.add_argument("--json", action="store_true")

    activate = commercial_sub.add_parser("activate", help="redeem a seat token")
    key = activate.add_mutually_exclusive_group(required=True)
    key.add_argument("token", nargs="?", help="seat token issued at checkout")
    key.add_argument("--license-key")
    activate.add_argument("--service-url", help="override the token service URL")
    activate.add_argument(
        "--no-save-refresh",
        action="store_true",
        help="do not store activation binding for automatic/CLI renewal refresh",
    )

    refresh = commercial_sub.add_parser(
        "refresh",
        help="refresh an imported entitlement from the entitlement service after billing renewal",
    )
    refresh.add_argument(
        "--license-key",
        default=None,
        help="license key override (defaults to $FACTORY_LICENSE_KEY or saved activation binding)",
    )
    refresh.add_argument(
        "--service-url",
        default=None,
        help="entitlement service URL override (defaults to $FACTORY_ENTITLEMENT_SERVICE_URL or saved activation binding)",
    )
    refresh.add_argument("--json", action="store_true")

    doctor = commercial_sub.add_parser(
        "doctor",
        help="diagnose commercial seat subject alignment, trust-root pin, and renewal state",
    )
    doctor.add_argument("--json", action="store_true")

    founding = commercial_sub.add_parser("founding", help="local registration only")
    founding.add_argument("founding_cmd", choices=("claim", "status", "verify"))
    founding.add_argument("--seat-file", help="local registration path")
    founding.add_argument("--json", action="store_true")

    serve = commercial_sub.add_parser(
        "serve",
        help="run the Stripe webhook / entitlement service (operator only)",
    )
    serve.add_argument("--host", default=None)
    serve.add_argument("--port", type=int, default=None)
    serve.add_argument("--state-path", default=None)


def _print_commercial(payload: Any, as_json: bool) -> int:
    if as_json or not isinstance(payload, str):
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(payload)
    return 0


def _commercial_plan_payload(args: Any, policy_mod: Any) -> dict:
    policy = (
        policy_mod.load_policy(args.policy)
        if getattr(args, "policy", None)
        else policy_mod.default_policy()
    )
    return {
        "revision": policy.revision,
        "activation": policy.activation,
        "mode": policy_mod.commercial_mode(),
        "effective_mode": policy_mod.effective_commercial_mode(),
        "local_audits": "unlimited",
        "prelaunch_free_until": policy.prelaunch_free_until.isoformat(),
        "payment_provider": "stripe",
        "checkout_url": os.environ.get("FACTORY_CHECKOUT_URL"),
        "price": {
            "currency": policy.currency,
            "seat_monthly": policy.seat_monthly_price,
            "solo_monthly": policy.solo_monthly_price,
            "solo_annual": policy.solo_annual_price,
            "seat_annual": policy.seat_annual_price,
            "monthly_promotion_through": (
                policy.promotion_end.isoformat() if policy.promotion_end else None
            ),
            "effective_from": policy.price_effective_from.isoformat(),
        },
        "allowances": {
            "free_monthly_workflows": policy.free_monthly_workflows,
            "solo_monthly_workflows": policy.solo_monthly_workflows,
            "solo_monthly_scans": policy.solo_monthly_scans,
            "paid_monthly_workflows": policy.paid_monthly_workflows,
            "free_monthly_scans": policy.free_monthly_scans,
            "paid_monthly_scans": policy.paid_monthly_scans,
            "repair_reruns_per_workflow": policy.repair_reruns_per_workflow,
            "repair_rerun_window_days": policy.repair_rerun_window_days,
        },
        "note": (
            "Local CLI audits are unlimited. Scan allowances apply only to explicit "
            "commercial admissions. Reading plans and results stays free. "
            f"Basic stays free. Allowances start {policy.prelaunch_free_until.isoformat()} UTC, "
            "and over allowance is a hard stop with an upgrade path, never a bill"
        ),
    }


def _commercial_entitlements_payload(
    args: Any, now: datetime, product: str, load_entitlements: Any
) -> dict:
    from .enterprise_receipts import (
        resolve_commercial_subject_info,
        SOLO_PRODUCT,
        entitlement_lifecycle,
        load_activation_binding,
    )

    rows = []
    for entitlement in load_entitlements():
        row = {
            **entitlement.as_dict(),
            **entitlement_lifecycle(entitlement, now=now),
        }
        if args.subject:
            row["covers_subject_now"] = entitlement.covers(
                subject=args.subject,
                product=SOLO_PRODUCT
                if entitlement.product == SOLO_PRODUCT
                else product,
                version=args.version,
                now=now,
            )
        rows.append(row)
    alignment = resolve_commercial_subject_info()
    return {
        "entitlements": rows,
        "count": len(rows),
        "resolved_subject": alignment["subject"],
        "refresh_configured": load_activation_binding() is not None,
        "subject_alignment_warnings": (
            [alignment["warning"]] if alignment.get("warning") else []
        ),
    }


def _commercial_usage_payload(args: Any, now: datetime, policy: Any) -> dict:
    state = policy.UsageLedger().load(now)
    scan_state = policy.UsageLedger(policy.scan_home()).load(now)
    period = policy.period_for(state.effective_now(now))
    subjects = sorted(
        {
            reservation.subject
            for reservation in list(state.reservations.values())
            + list(scan_state.reservations.values())
            if reservation.period == period
            and (args.subject is None or reservation.subject == args.subject)
        }
    )
    return {
        "period": period,
        "clock_rollback_seen": state.clock_rollback_seen,
        "scan_clock_rollback_seen": scan_state.clock_rollback_seen,
        "subjects": {
            subject: {
                "used": state.used(subject, period),
                "scans_used": scan_state.used(subject, period),
            }
            for subject in subjects
        },
    }


def _import_service_activation_payload(
    payload: dict[str, Any],
    *,
    service_url: str,
    license_key: str,
    home: str | Path | None = None,
    save_binding: bool = True,
) -> tuple[Any, bool]:
    import tempfile

    from .enterprise_receipts import import_entitlement, save_activation_binding

    with tempfile.TemporaryDirectory() as tmp:
        envelope_path = Path(tmp) / "entitlement.json"
        trust_root_path = Path(tmp) / "trust-root.json"
        envelope_path.write_text(json.dumps(payload["envelope"]), encoding="utf-8")
        trust_root_path.write_text(json.dumps(payload["trust_root"]), encoding="utf-8")
        entitlement = import_entitlement(
            envelope_path, trust_root_path=trust_root_path, home=home
        )
    saved = False
    if save_binding:
        save_activation_binding(
            service_url=service_url,
            license_key=license_key,
            subject=entitlement.subject,
            entitlement_id=entitlement.entitlement_id,
            not_after=entitlement.not_after.isoformat(),
            home=home,
        )
        saved = True
    return entitlement, saved


def _latest_entitlement_not_after(home: str | Path | None = None) -> str | None:
    from .enterprise_receipts import load_entitlements

    items = load_entitlements(home)
    if not items:
        return None
    return max(items, key=lambda item: item.not_after).not_after.isoformat()


def _resolve_refresh_credentials(
    service_url: str | None,
    license_key: str | None,
    home: str | Path | None,
) -> tuple[str, str]:
    """Resolve activation service URL and license key from args, env, or saved binding."""
    from .enterprise_enforcement import DEFAULT_ENTITLEMENT_SERVICE_URL
    from .enterprise_receipts import load_activation_binding

    binding = load_activation_binding(home) or {}
    url_candidates = (
        (service_url or "").strip(),
        os.environ.get("FACTORY_ENTITLEMENT_SERVICE_URL", "").strip(),
        str(binding.get("service_url") or "").strip(),
        DEFAULT_ENTITLEMENT_SERVICE_URL,
    )
    key_candidates = (
        (license_key or "").strip(),
        os.environ.get("FACTORY_LICENSE_KEY", "").strip(),
        str(binding.get("license_key") or "").strip(),
    )
    resolved_url = next(
        (v for v in url_candidates if v), DEFAULT_ENTITLEMENT_SERVICE_URL
    )
    resolved_key = next((v for v in key_candidates if v), "")
    if not resolved_key:
        raise ValueError(
            "no license key configured for refresh; run `factory commercial "
            "activate --license-key <key> --service-url <url>` first"
        )
    return resolved_url, resolved_key


def refresh_entitlement_from_service(
    *,
    service_url: str | None = None,
    license_key: str | None = None,
    home: str | Path | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Redeem the saved or supplied license key to import any renewed entitlement."""
    from .enterprise_enforcement import _import_service_activation_payload, activate_with_license_key
    from .enterprise_receipts import resolve_commercial_subject_info

    resolved_url, resolved_key = _resolve_refresh_credentials(
        service_url, license_key, home
    )
    previous_not_after = _latest_entitlement_not_after(home)
    payload = activate_with_license_key(
        service_url=resolved_url, license_key=resolved_key, timeout=timeout
    )
    entitlement, _ = _import_service_activation_payload(
        payload,
        service_url=resolved_url,
        license_key=resolved_key,
        home=home,
        save_binding=True,
    )
    new_not_after = entitlement.not_after.isoformat()
    alignment = resolve_commercial_subject_info(home=home)
    return {
        "refreshed": True,
        "changed": previous_not_after != new_not_after,
        "previous_not_after": previous_not_after,
        "entitlement": entitlement.as_dict(),
        "subject_alignment": alignment,
    }


def _print_activation_service_error(service_url: str, exc: Exception) -> None:
    status = getattr(getattr(exc, "response", None), "status_code", None)
    if status == 404:
        print("unknown license key; check the key the operator sent you")
    elif status == 409:
        print(
            "no active subscription entitlement yet; the subscription may "
            "not be active — try again after the first payment clears"
        )
    else:
        print(f"could not reach the entitlement service at {service_url}: {exc}")
        print(
            "the service is deployed by the operator; see "
            "docs/commercial-model.md launch checklist"
        )


def _commercial_activate(args: Any) -> int:
    """Redeem a license key against the entitlement service and import it."""
    from .enterprise_enforcement import (
        DEFAULT_ENTITLEMENT_SERVICE_URL,
        _import_service_activation_payload,
        activate_with_license_key,
    )
    from .enterprise_receipts import resolve_commercial_subject_info

    default_url = (
        "https://code-factory-entitlements.vercel.app"
        if getattr(args, "token", None)
        else DEFAULT_ENTITLEMENT_SERVICE_URL
    )
    service_url = (
        args.service_url
        or os.environ.get("FACTORY_ENTITLEMENT_SERVICE_URL")
        or default_url
    )
    license_key = (args.license_key or args.token).strip()
    try:
        payload = activate_with_license_key(
            service_url=service_url, license_key=license_key
        )
    except Exception as exc:
        _print_activation_service_error(service_url, exc)
        return 2
    entitlement, refresh_saved = _import_service_activation_payload(
        payload,
        service_url=service_url,
        license_key=license_key,
        save_binding=not getattr(args, "no_save_refresh", False),
    )
    alignment = resolve_commercial_subject_info()
    if not alignment["aligned"]:
        print(
            f"warning: {alignment['warning']} {alignment['remediation']}",
            file=sys.stderr,
        )
    _print_commercial(
        {
            "activated": entitlement.as_dict(),
            "refresh_saved": refresh_saved,
            "subject_alignment": alignment,
        },
        True,
    )
    return 0


def _commercial_refresh(args: Any) -> int:
    """Refresh an imported entitlement using explicit flags or the saved binding."""
    from .enterprise_enforcement import (
        DEFAULT_ENTITLEMENT_SERVICE_URL,
        refresh_entitlement_from_service,
    )

    try:
        result = refresh_entitlement_from_service(
            service_url=args.service_url, license_key=args.license_key
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except Exception as exc:
        binding_url = (
            args.service_url
            or os.environ.get("FACTORY_ENTITLEMENT_SERVICE_URL")
            or DEFAULT_ENTITLEMENT_SERVICE_URL
        )
        _print_activation_service_error(binding_url, exc)
        return 2
    alignment = result.get("subject_alignment") or {}
    if not alignment.get("aligned", True):
        print(
            f"warning: {alignment['warning']} {alignment['remediation']}",
            file=sys.stderr,
        )
    _print_commercial(result, True)
    return 0


def _commercial_doctor_payload(now: datetime) -> dict[str, Any]:
    from .enterprise_enforcement import effective_commercial_mode
    from .enterprise_receipts import (
        resolve_commercial_subject_info,
        entitlement_lifecycle,
        load_activation_binding,
        load_entitlements,
        pinned_trust_root_digest,
    )

    alignment = resolve_commercial_subject_info()
    binding = load_activation_binding()
    pinned_digest = pinned_trust_root_digest()
    rows = [
        {
            **item.as_dict(),
            **entitlement_lifecycle(item, now=now),
        }
        for item in load_entitlements()
    ]
    issues: list[dict[str, str]] = []
    if not pinned_digest:
        issues.append(
            {
                "code": "E_TRUST_ROOT_UNPINNED",
                "message": "No commercial trust-root pin configured; offline imports will fail closed.",
                "remediation": "Install a trusted Code Factory release with a commercial issuer pin.",
            }
        )
    if not alignment["aligned"]:
        issues.append(
            {
                "code": "SUBJECT_MISMATCH",
                "message": str(alignment["warning"]),
                "remediation": str(alignment["remediation"]),
            }
        )
    if any(row.get("needs_refresh") for row in rows):
        issues.append(
            {
                "code": "ENTITLEMENT_REFRESH_DUE",
                "message": "One or more imported entitlements are expired or expiring within 7 days.",
                "remediation": (
                    "Run `factory commercial refresh`."
                    if binding is not None
                    else "Run `factory commercial activate --service-url <url> --license-key <key>`."
                ),
            }
        )
    return {
        "schema": "factory.commercial.doctor.v1",
        "effective_mode": effective_commercial_mode(),
        "trust_root_pinned": bool(pinned_digest),
        "subject": alignment,
        "refresh_binding": {
            "configured": binding is not None,
            "service_url": binding.get("service_url") if binding else None,
            "subject": binding.get("subject") if binding else None,
            "not_after": binding.get("not_after") if binding else None,
            "updated_at": binding.get("updated_at") if binding else None,
        },
        "entitlements": rows,
        "issues": issues,
        "healthy": not issues,
        "next_action": issues[0]["remediation"]
        if issues
        else "Commercial configuration looks healthy.",
    }


def _commercial_doctor(args: Any, now: datetime) -> int:
    payload = _commercial_doctor_payload(now)
    if getattr(args, "json", False):
        _print_commercial(payload, True)
        return 0
    print(f"mode          : {payload['effective_mode']}")
    subj = payload["subject"]
    print(
        f"seat subject  : {subj['subject']} (source: {subj['source']}, aligned: {subj['aligned']})"
    )
    rb = payload["refresh_binding"]
    print(
        f"refresh       : {'configured -> ' + str(rb['service_url']) if rb['configured'] else 'not configured'}"
    )
    print(f"entitlements  : {len(payload['entitlements'])} imported")
    for issue in payload["issues"]:
        print(f"  [{issue['code']}] {issue['message']} -> {issue['remediation']}")
    print(f"next          : {payload['next_action']}")
    return 0


def _commercial_serve(args: Any) -> int:
    """Run the Stripe webhook / entitlement service (operator only)."""
    from .entitlement_http_server import ServiceConfig

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    try:
        config = ServiceConfig.from_env()
    except ValueError as exc:
        print(str(exc))
        return 2
    if args.host:
        config.host = args.host
    if args.port is not None:
        config.port = args.port
    if args.state_path:
        config.state_path = Path(args.state_path)
    print(f"entitlement service listening on {config.host}:{config.port}")
    run_service(config)
    return 0


def _commercial_ledger_command(args: Any, now: datetime) -> int:
    from .enterprise_enforcement import scan_home
    from .enterprise_ops import UsageLedger

    if args.commercial_cmd == "export":
        payload = json.dumps(UsageLedger().export(now), indent=2, sort_keys=True)
        if getattr(args, "out", None):
            Path(args.out).write_text(payload + "\n", encoding="utf-8")
            print(args.out)
        else:
            print(payload)
        return 0
    if not args.yes:
        print("reset requires --yes; this visibly deletes the local usage ledgers")
        return 2
    removed = UsageLedger().reset()
    scan_removed = UsageLedger(scan_home()).reset()
    _print_commercial(
        {"reset": True, "events_removed": removed, "scan_events_removed": scan_removed},
        True,
    )
    return 0


def run_metered_scan(options, billing):
    """Use the ordinary bounded scanner only after the explicit quota gate admits it."""
    root = Path(options.root).resolve()
    if not root.is_dir():
        print("Commercial scan requires a workspace directory.", file=sys.stderr)
        return 2
    argv = ["scan", "--root", str(root), "--json"]
    if options.deep:
        argv.append("--deep")
    scanner = import_module(".cli_first_lap", __package__)
    parser = argparse.ArgumentParser()
    scanner.add_scan_parser(parser.add_subparsers(dest="cmd"))
    args = parser.parse_args(argv)
    try:
        admission = billing.admit_scan(
            subject=billing.resolve_commercial_subject(),
            root=root,
            staged=False,
            deep=args.deep,
            version=__version__,
        )
    except billing.CommercialAdmissionError as exc:
        error = {
            "code": exc.code,
            "message": exc.message,
            "decision": exc.decision.as_dict() if exc.decision else None,
        }
        print(json.dumps(error) if options.json else exc.message)
        return 2
    completed = False
    try:
        result, code, completed = scanner._execute_scan_request(args, False)
        _print_commercial(
            result if options.json else result.get("verdict", "INCOMPLETE"),
            options.json,
        )
        return code
    finally:
        billing.settle_scan(
            admission, outcome="completed" if completed else "tool_error"
        )


def _dispatch_commercial_cmd(args: Any, now: datetime, policy_mod: Any) -> int:
    cmd = args.commercial_cmd
    if cmd == "scan":
        return run_metered_scan(args, policy_mod)
    if cmd == "founding":
        data, code = policy_mod.founding_record(args.founding_cmd, args.seat_file, now)
        _print_commercial(data if args.json else data["message"], args.json)
        return code
    handlers = {
        "plan": lambda: _print_commercial(
            _commercial_plan_payload(args, policy_mod), True
        ),
        "usage": lambda: _print_commercial(
            _commercial_usage_payload(args, now, policy_mod),
            True,
        ),
        "export": lambda: _commercial_ledger_command(args, now),
        "reset": lambda: _commercial_ledger_command(args, now),
        "import-entitlement": lambda: _print_commercial(
            {
                "imported": policy_mod.import_entitlement(
                    args.envelope, trust_root_path=args.trust_root
                ).as_dict()
            },
            True,
        ),
        "entitlements": lambda: _print_commercial(
            _commercial_entitlements_payload(
                args, now, policy_mod.PRODUCT, policy_mod.load_entitlements
            ),
            True,
        ),
        "activate": lambda: _commercial_activate(args),
        "refresh": lambda: _commercial_refresh(args),
        "doctor": lambda: _commercial_doctor(args, now),
        "serve": lambda: _commercial_serve(args),
    }
    handler = handlers.get(cmd)
    if handler is None:
        print(f"unknown commercial command {cmd}")
        return 2
    return handler()


def run_commercial(args: Any) -> int:
    """Execute one commercial command."""
    now = datetime.now(timezone.utc)
    from . import enterprise_enforcement as policy_mod

    try:
        return _dispatch_commercial_cmd(args, now, policy_mod)
    except (
        policy_mod.CommercialPolicyError,
        policy_mod.CommercialEntitlementError,
        policy_mod.CommercialUsageError,
    ) as exc:
        print(str(exc))
        return 2


def run_service(config: ServiceConfig) -> None:
    """Serve the webhook + activation endpoints (implementation lazily loaded)."""
    from .entitlement_http_server import run_service as _serve

    _serve(config)


def __getattr__(name: str):
    """Keep service imports compatible without loading them for CLI startup."""
    if name in {
        "DEFAULT_ENTITLEMENT_SERVICE_URL",
        "activate_with_license_key",
        "refresh_entitlement_from_service",
    }:
        from . import enterprise_enforcement as _enforcement

        return getattr(_enforcement, name)
    if name in {
        "EntitlementHTTPServer",
        "ServiceConfig",
        "ServiceState",
        "handle_stripe_event",
        "verify_stripe_signature",
        "SIGNATURE_TOLERANCE_SECONDS",
        "MAX_BODY_BYTES",
        "ISSUABLE_SUBSCRIPTION_STATUSES",
        "_Handler",
    }:
        from . import entitlement_http_server as _http

        return getattr(_http, name)
    raise AttributeError(name)
