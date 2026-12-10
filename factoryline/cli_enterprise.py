"""Bounded, lazily loaded enterprise receipt and enforcement CLI."""

from __future__ import annotations

import hashlib
import os
import hmac
import json
import logging
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast
from datetime import datetime, timezone

COMMAND_GROUP = "enterprise"
OWNER = "enterprise-controls-maintainers"


def add_parser(sub: Any) -> None:
    """Register enterprise commands without importing signing engines."""
    s = sub.add_parser(
        "enterprise", help="create and verify offline Receipt v2 evidence"
    )
    enterprise_sub = s.add_subparsers(required=True, dest="enterprise_cmd")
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


"""Bounded, lazily loaded commercial policy, usage and entitlement CLI.

These commands inspect the approved commercial model and local usage state.
`activate` redeems a Stripe-issued license key against the entitlement
service (the only network path in this group); `serve` runs that service
for the operator. There is no checkout, telemetry or purchase path here —
checkout happens on Stripe's page.
"""


COMMERCIAL_COMMAND_GROUP = "commercial"
COMMERCIAL_OWNER = "commercial-model-maintainers"
DEFAULT_ENTITLEMENT_SERVICE_URL = os.environ.get(
    "FACTORY_ENTITLEMENT_SERVICE_URL", "http://127.0.0.1:8765"
)


def add_commercial_parser(sub: Any) -> None:
    """Register commercial commands without importing the gate at parse time."""
    s = sub.add_parser(
        "commercial",
        help="show the approved commercial policy, local usage and entitlements",
    )
    commercial_sub = s.add_subparsers(required=True, dest="commercial_cmd")

    plan = commercial_sub.add_parser(
        "plan", help="show the configured commercial policy and activation state"
    )
    plan.add_argument(
        "--policy", help="policy JSON path (defaults to the bundled policy)"
    )
    plan.add_argument("--json", action="store_true")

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

    activate = commercial_sub.add_parser(
        "activate",
        help="redeem a Stripe license key and import the issued entitlement",
    )
    activate.add_argument("--license-key", required=True)
    activate.add_argument(
        "--service-url",
        default=None,
        help="entitlement service URL (default: $FACTORY_ENTITLEMENT_SERVICE_URL or http://127.0.0.1:8765)",
    )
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

    serve = commercial_sub.add_parser(
        "serve",
        help="run the Stripe webhook / entitlement service (operator only)",
    )
    serve.add_argument("--host", default=None)
    serve.add_argument("--port", type=int, default=None)
    serve.add_argument("--state-path", default=None)


def _print_commercial(payload: Any, as_json: bool) -> None:
    if as_json or not isinstance(payload, str):
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(payload)


def _commercial_plan_payload(args: Any, policy_mod: Any, commercial_mode: Any) -> dict:
    from .cli_bootstrap import effective_commercial_mode

    policy = (
        policy_mod.load_policy(args.policy)
        if getattr(args, "policy", None)
        else policy_mod.default_policy()
    )
    return {
        "revision": policy.revision,
        "activation": policy.activation,
        "mode": commercial_mode(),
        "effective_mode": effective_commercial_mode(),
        "prelaunch_free_until": policy.prelaunch_free_until.isoformat(),
        "payment_provider": "stripe",
        "checkout_url": os.environ.get("FACTORY_CHECKOUT_URL"),
        "price": {
            "currency": policy.currency,
            "seat_monthly": policy.seat_monthly_price,
            "effective_from": policy.price_effective_from.isoformat(),
        },
        "allowances": {
            "free_monthly_workflows": policy.free_monthly_workflows,
            "paid_monthly_workflows": policy.paid_monthly_workflows,
            "free_monthly_scans": policy.free_monthly_scans,
            "paid_monthly_scans": policy.paid_monthly_scans,
            "repair_reruns_per_workflow": policy.repair_reruns_per_workflow,
            "repair_rerun_window_days": policy.repair_rerun_window_days,
        },
        "note": "reading plans and results is always free; nothing is charged before 2027-01-02, and over allowance is a hard stop with an upgrade path, never a bill",
    }


def _commercial_entitlements_payload(
    args: Any, now: datetime, product: str, load_entitlements: Any
) -> dict:
    from .cli_bootstrap import resolve_commercial_subject_info
    from .enterprise_receipts import entitlement_lifecycle, load_activation_binding

    rows = []
    for entitlement in load_entitlements():
        row = {
            **entitlement.as_dict(),
            **entitlement_lifecycle(entitlement, now=now),
        }
        if args.subject:
            row["covers_subject_now"] = entitlement.covers(
                subject=args.subject,
                product=product,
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


def _commercial_usage_payload(
    args: Any, now: datetime, ledger_type: Any, policy: Any
) -> dict:
    from .enterprise_enforcement import scan_home

    state = ledger_type().load(now)
    scan_state = ledger_type(scan_home()).load(now)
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
    from .cli_bootstrap import resolve_commercial_subject_info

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
    from .cli_bootstrap import resolve_commercial_subject_info

    service_url = (
        args.service_url
        or os.environ.get("FACTORY_ENTITLEMENT_SERVICE_URL")
        or DEFAULT_ENTITLEMENT_SERVICE_URL
    )
    license_key = (args.license_key or "").strip()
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
    from .cli_bootstrap import (
        effective_commercial_mode,
        resolve_commercial_subject_info,
    )
    from .enterprise_receipts import (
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
    if not pinned_digest and os.environ.get("FACTORY_COMMERCIAL_ALLOW_UNPINNED") != "1":
        issues.append(
            {
                "code": "E_TRUST_ROOT_UNPINNED",
                "message": "No commercial trust-root pin configured; offline imports will fail closed.",
                "remediation": "Set FACTORY_COMMERCIAL_TRUST_PIN to the operator's trust-root SHA-256.",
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


def _dispatch_commercial_cmd(
    args: Any,
    now: datetime,
    policy_mod: Any,
    commercial_mode: Any,
    product: str,
    import_entitlement: Any,
    load_entitlements: Any,
    usage_ledger: Any,
) -> int:
    cmd = args.commercial_cmd
    handlers = {
        "plan": lambda: (
            _print_commercial(
                _commercial_plan_payload(args, policy_mod, commercial_mode), True
            ),
            0,
        )[1],
        "usage": lambda: (
            _print_commercial(
                _commercial_usage_payload(args, now, usage_ledger, policy_mod), True
            ),
            0,
        )[1],
        "export": lambda: _commercial_ledger_command(args, now),
        "reset": lambda: _commercial_ledger_command(args, now),
        "import-entitlement": lambda: (
            _print_commercial(
                {
                    "imported": import_entitlement(
                        args.envelope, trust_root_path=args.trust_root
                    ).as_dict()
                },
                True,
            ),
            0,
        )[1],
        "entitlements": lambda: (
            _print_commercial(
                _commercial_entitlements_payload(args, now, product, load_entitlements),
                True,
            ),
            0,
        )[1],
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
    from .enterprise_enforcement import CommercialPolicyError, commercial_mode
    from .enterprise_receipts import (
        PRODUCT,
        CommercialEntitlementError,
        import_entitlement,
        load_entitlements,
    )
    from .enterprise_ops import CommercialUsageError, UsageLedger

    try:
        return _dispatch_commercial_cmd(
            args,
            now,
            policy_mod,
            commercial_mode,
            PRODUCT,
            import_entitlement,
            load_entitlements,
            UsageLedger,
        )
    except (
        CommercialPolicyError,
        CommercialEntitlementError,
        CommercialUsageError,
    ) as exc:
        print(str(exc))
        return 2


logger = logging.getLogger("factoryline.commercial.entitlements")

SIGNATURE_TOLERANCE_SECONDS = 300
MAX_BODY_BYTES = 1_048_576
ISSUABLE_SUBSCRIPTION_STATUSES = frozenset({"active", "trialing"})


# ---------------------------------------------------------------------------
# Stripe webhook signature verification (stdlib only, no `stripe` package)
# ---------------------------------------------------------------------------


def verify_stripe_signature(
    *,
    payload: bytes,
    signature_header: str,
    secret: str,
    tolerance_seconds: int = SIGNATURE_TOLERANCE_SECONDS,
    now: float | None = None,
) -> bool:
    """Verify a Stripe webhook signature header.

    Stripe sends ``t=<timestamp>,v1=<hex hmac>`` (possibly several ``v1``
    values). The signed payload is ``<timestamp>.<raw body>`` and the key
    is the webhook endpoint secret. Rejects stale timestamps outside the
    tolerance and any header without a matching signature. Constant-time
    comparison throughout.
    """
    if not signature_header or not secret:
        return False
    parts = [part.strip().partition("=") for part in signature_header.split(",")]
    timestamp = next(
        (
            value
            for key, separator, value in reversed(parts)
            if key == "t" and separator
        ),
        None,
    )
    signatures = [value for key, separator, value in parts if key == "v1" and separator]
    if timestamp is None or not signatures:
        return False
    try:
        timestamp_value = int(timestamp)
    except ValueError:
        return False
    moment = time.time() if now is None else now
    if abs(moment - timestamp_value) > tolerance_seconds:
        return False
    signed = f"{timestamp}.".encode("ascii") + payload
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in signatures)


# ---------------------------------------------------------------------------
# Service state (license keys + issued entitlements, one JSON file)
# ---------------------------------------------------------------------------


@dataclass
class ServiceConfig:
    """Everything the service needs, from environment or explicit args."""

    signing_key_path: Path
    keyid: str
    identity: str
    issuer: str
    covered_min: str
    covered_max: str
    state_path: Path
    webhook_secret: str
    trust_root: dict[str, Any] | None = None
    host: str = "127.0.0.1"
    port: int = 8765
    stripe_price_ids: frozenset[str] = frozenset()

    @classmethod
    def from_env(cls) -> "ServiceConfig":
        """Build from the environment; fail closed on every missing value."""
        missing = []
        values: dict[str, str] = {}
        for name in (
            "FACTORY_ENTITLEMENT_SIGNING_KEY_PATH",
            "FACTORY_ENTITLEMENT_KEYID",
            "FACTORY_ENTITLEMENT_IDENTITY",
            "FACTORY_ENTITLEMENT_ISSUER",
            "FACTORY_ENTITLEMENT_COVERED_MIN",
            "FACTORY_ENTITLEMENT_COVERED_MAX",
            "FACTORY_ENTITLEMENT_STRIPE_PRICE_IDS",
            "STRIPE_WEBHOOK_SECRET",
        ):
            value = os.environ.get(name, "").strip()
            if not value:
                missing.append(name)
            values[name] = value
        if missing:
            raise ValueError(
                "entitlement service is not configured; set: " + ", ".join(missing)
            )
        trust_root: dict[str, Any] | None = None
        trust_root_path = os.environ.get(
            "FACTORY_ENTITLEMENT_TRUST_ROOT_PATH", ""
        ).strip()
        if trust_root_path:
            trust_root = json.loads(Path(trust_root_path).read_text(encoding="utf-8"))
        stripe_price_ids = frozenset(
            price_id.strip()
            for price_id in values["FACTORY_ENTITLEMENT_STRIPE_PRICE_IDS"].split(",")
            if price_id.strip()
        )
        if not stripe_price_ids:
            raise ValueError(
                "FACTORY_ENTITLEMENT_STRIPE_PRICE_IDS must contain at least one price ID"
            )
        state_path = Path(
            os.environ.get(
                "FACTORY_ENTITLEMENT_STATE_PATH",
                os.path.expanduser("~/.factoryline/entitlement-service-state.json"),
            )
        )
        return cls(
            signing_key_path=Path(values["FACTORY_ENTITLEMENT_SIGNING_KEY_PATH"]),
            keyid=values["FACTORY_ENTITLEMENT_KEYID"],
            identity=values["FACTORY_ENTITLEMENT_IDENTITY"],
            issuer=values["FACTORY_ENTITLEMENT_ISSUER"],
            covered_min=values["FACTORY_ENTITLEMENT_COVERED_MIN"],
            covered_max=values["FACTORY_ENTITLEMENT_COVERED_MAX"],
            state_path=state_path,
            webhook_secret=values["STRIPE_WEBHOOK_SECRET"],
            trust_root=trust_root,
            host=os.environ.get("FACTORY_ENTITLEMENT_HOST", "127.0.0.1"),
            port=int(os.environ.get("FACTORY_ENTITLEMENT_PORT", "8765")),
            stripe_price_ids=stripe_price_ids,
        )

    def effective_trust_root(self) -> dict[str, Any]:
        """The trust root clients install, from config or derived from the key."""
        if self.trust_root is not None:
            return self.trust_root
        from .enterprise_receipts import TRUST_ROOT_SCHEMA

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        private_bytes = self.signing_key_path.read_bytes()
        private_key = serialization.load_pem_private_key(private_bytes, password=None)
        assert isinstance(private_key, Ed25519PrivateKey)
        import base64

        public_b64 = (
            base64.urlsafe_b64encode(
                private_key.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw
                )
            )
            .decode("ascii")
            .rstrip("=")
        )
        return {
            "schema": TRUST_ROOT_SCHEMA,
            "version": 1,
            "keys": [
                {
                    "keyid": self.keyid,
                    "algorithm": "ed25519",
                    "public_key": public_b64,
                    "identity": self.identity,
                    "issuer": self.issuer,
                }
            ],
        }


class ServiceState:
    """Atomic JSON store: license keys and entitlements by Stripe customer."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._data: dict[str, Any] = {
            "license_keys": {},
            "entitlements": {},
            "subjects": {},
        }

    def load(self) -> None:
        """Load stored records and initialize the tables used by the service."""
        with self._lock:
            if self.path.exists():
                self._data = json.loads(self.path.read_text(encoding="utf-8"))
            self._data.setdefault("license_keys", {})
            self._data.setdefault("entitlements", {})
            self._data.setdefault("subjects", {})
            self._data.setdefault("subscription_state", {})

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(self._data, indent=2, sort_keys=True), encoding="utf-8"
        )
        os.replace(tmp, self.path)

    def mint_license_key(self, *, customer_id: str, subject: str) -> str:
        """Mint (or update and return the existing) license key for a customer."""
        from .enterprise_receipts import normalize_commercial_subject

        clean_subject = normalize_commercial_subject(subject)
        with self._lock:
            for key, record in self._data["license_keys"].items():
                if record.get("customer_id") == customer_id:
                    if clean_subject and record.get("subject") != clean_subject:
                        previous = self._data
                        candidate = dict(previous)
                        candidate["license_keys"] = dict(previous["license_keys"])
                        candidate["subjects"] = dict(previous["subjects"])
                        updated = dict(record)
                        updated["subject"] = clean_subject
                        candidate["license_keys"][key] = updated
                        candidate["subjects"][customer_id] = clean_subject
                        self._data = candidate
                        try:
                            self._save_locked()
                        except BaseException:
                            self._data = previous
                            raise
                    return key
            key = secrets.token_urlsafe(32)
            previous = self._data
            candidate = dict(previous)
            candidate["license_keys"] = dict(previous["license_keys"])
            candidate["subjects"] = dict(previous["subjects"])
            candidate["license_keys"][key] = {
                "customer_id": customer_id,
                "subject": clean_subject,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            candidate["subjects"][customer_id] = clean_subject
            self._data = candidate
            try:
                self._save_locked()
            except BaseException:
                self._data = previous
                raise
            return key

    def record_subject(self, *, customer_id: str, subject: str) -> None:
        """Persist the named seat subject associated with a Stripe customer."""
        with self._lock:
            self._data["subjects"][customer_id] = subject
            self._save_locked()

    def subject_for(self, customer_id: str) -> str | None:
        """Look up the seat subject recorded for a Stripe customer."""
        with self._lock:
            return self._data["subjects"].get(customer_id)

    def store_entitlement(
        self,
        *,
        customer_id: str,
        envelope: dict[str, Any],
        subscription_id: str | None = None,
    ) -> None:
        """Persist the issued entitlement envelope (v2: keyed by subscription)."""
        with self._lock:
            key = subscription_id or customer_id
            self._data["entitlements"][key] = {
                "customer_id": customer_id,
                "envelope": envelope,
            }
            self._save_locked()

    def entitlement_for(self, customer_id: str) -> dict[str, Any] | None:
        """Read the active entitlement envelope for a customer.

        Scans subscription-keyed records first (v2 model); falls back to the
        legacy customer-keyed map for previously stored state.
        """
        active = self.active_entitlements_for(customer_id)
        if active is not None:
            return active
        with self._lock:
            value = self._data["entitlements"].get(customer_id)
            if isinstance(value, dict) and "envelope" not in value:
                return dict(value)
            return None

    def revoke_entitlement(self, *, customer_id: str) -> bool:
        """Remove the stored entitlement and report whether a record existed."""
        with self._lock:
            if customer_id in self._data["entitlements"]:
                del self._data["entitlements"][customer_id]
                self._save_locked()
                return True
            return False

    def customer_for_license_key(self, license_key: str) -> dict[str, Any] | None:
        """Resolve an activation key to a copy of its stored customer record."""
        with self._lock:
            record = self._data["license_keys"].get(license_key)
            return dict(record) if isinstance(record, dict) else None

    # -- subscription state machine: ordering + tombstones (deletion wins) --
    def subscription_state(self, subscription_id: str) -> dict[str, Any]:
        """Return a copy of the ordering state for one subscription id."""
        with self._lock:
            rows = self._data.setdefault("subscription_state", {})
            row = rows.get(subscription_id)
            return dict(row) if isinstance(row, dict) else {}

    def is_stale_subscription_event(
        self, subscription_id: str, created: int | None
    ) -> bool:
        """True when this event must not change entitlements (replay/out-of-order).

        Rules (deletion wins):
          - any event older or equal to the recorded watermark is stale;
          - once a subscription is deleted, no later *older* active event may
            restore it (tombstone check is inside the atomic apply).
        """
        if created is None:
            return False
        with self._lock:
            row = self._data.setdefault("subscription_state", {}).get(subscription_id)
            if not isinstance(row, dict):
                return False
            watermark = row.get("last_event_created")
            if isinstance(watermark, int) and created <= watermark:
                return True
            return False

    def _subscription_event_row_locked(
        self, subscription_id: str, customer_id: str
    ) -> tuple[dict[str, Any], int]:
        rows = self._data.setdefault("subscription_state", {})
        row = rows.setdefault(
            subscription_id,
            {
                "last_event_created": -1,
                "deleted": False,
                "customer_id": customer_id,
            },
        )
        return row, int(row.get("last_event_created") or -1)

    @staticmethod
    def _subscription_event_rejection(
        row: dict[str, Any],
        *,
        created: int | None,
        watermark: int,
        kind: str,
        envelope: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        active = kind == "active"
        if active and row.get("deleted"):
            if created is None or created <= int(row.get("deleted_created") or 0):
                return {"applied": False, "reason": "deletion_wins"}
        if created is not None and created <= watermark:
            return {"applied": False, "reason": "stale_event"}
        if active and envelope is None:
            return {"applied": False, "reason": "missing_envelope"}
        return None

    def _store_subscription_event_locked(
        self,
        row: dict[str, Any],
        *,
        subscription_id: str,
        customer_id: str,
        created: int | None,
        watermark: int,
        envelope: dict[str, Any],
    ) -> dict[str, Any]:
        row["last_event_created"] = created if created is not None else watermark
        row["deleted"] = False
        row["customer_id"] = customer_id
        self._data["entitlements"][subscription_id] = {
            "customer_id": customer_id,
            "envelope": envelope,
        }
        self._save_locked()
        return {"applied": True, "reason": "entitlement_stored"}

    def _delete_subscription_event_locked(
        self,
        row: dict[str, Any],
        *,
        subscription_id: str,
        created: int | None,
        watermark: int,
    ) -> dict[str, Any]:
        row["last_event_created"] = created if created is not None else watermark
        row["deleted"] = True
        row["deleted_created"] = created if created is not None else watermark
        removed = self._data["entitlements"].pop(subscription_id, None) is not None
        self._save_locked()
        return {
            "applied": True,
            "reason": "revoked_by_subscription",
            "revoked": removed,
        }

    def apply_subscription_event(
        self,
        *,
        subscription_id: str,
        created: int | None,
        customer_id: str,
        kind: str,
        envelope: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Atomically apply one subscription event.

        kind in {"active", "deleted"}. Returns {"applied": bool, "reason": ...}.
        Serializes all webhook state changes under one lock: a late, older
        "active" update after a deletion can never restore the entitlement.
        """
        with self._lock:
            row, watermark = self._subscription_event_row_locked(
                subscription_id, customer_id
            )
            rejection = self._subscription_event_rejection(
                row,
                created=created,
                watermark=watermark,
                kind=kind,
                envelope=envelope,
            )
            if rejection is not None:
                return rejection
            if kind == "active":
                return self._store_subscription_event_locked(
                    row,
                    subscription_id=subscription_id,
                    customer_id=customer_id,
                    created=created,
                    watermark=watermark,
                    envelope=envelope,
                )
            return self._delete_subscription_event_locked(
                row,
                subscription_id=subscription_id,
                created=created,
                watermark=watermark,
            )

    def active_entitlements_for(self, customer_id: str) -> dict[str, Any] | None:
        """Active envelope for a customer (any non-deleted subscription)."""
        with self._lock:
            rows = self._data.setdefault("subscription_state", {})
            for sub_id, record in self._data.get("entitlements", {}).items():
                if record.get("customer_id") == customer_id:
                    state = rows.get(sub_id) or {}
                    if not state.get("deleted"):
                        return dict(record.get("envelope") or {})
            return None


# ---------------------------------------------------------------------------
# Event handling (pure over the parsed event; the HTTP layer only verifies)
# ---------------------------------------------------------------------------


def _iso(epoch_seconds: int | float) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat()


def _customer_id(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    if isinstance(value, dict):
        candidate = value.get("id")
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


def _log_value(value: Any) -> str:
    """Escape line breaks before untrusted event values reach text logs."""
    return str(value).replace("\r", "\\r").replace("\n", "\\n")


def _stripe_price_id(item: dict[str, Any]) -> str | None:
    """Return the price identifier from a current or legacy Stripe item."""
    for key in ("price", "plan"):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, dict):
            item_id = value.get("id")
            if isinstance(item_id, str) and item_id.strip():
                return item_id.strip()
    return None


def _matched_subscription_item(
    subscription: dict[str, Any], allowed_price_ids: frozenset[str]
) -> tuple[dict[str, Any] | None, str | None]:
    """Select exactly one allowlisted paid item; reject ambiguous bundles."""
    if not allowed_price_ids:
        return None, "price_allowlist_unconfigured"
    items = (subscription.get("items") or {}).get("data") or []
    matches = [
        item
        for item in items
        if isinstance(item, dict) and _stripe_price_id(item) in allowed_price_ids
    ]
    if not matches:
        return None, "unrecognized_price"
    if len(matches) != 1:
        return None, "ambiguous_price_items"
    return matches[0], None


def _subscription_period(
    subscription: dict[str, Any], item: dict[str, Any]
) -> tuple[int, int] | None:
    """Read Basil item periods, retaining compatibility with legacy payloads."""
    try:
        start = int(item["current_period_start"])
        end = int(item["current_period_end"])
    except (KeyError, TypeError, ValueError):
        start = end = 0
    if start <= 0 or end <= start:
        try:
            start = int(subscription["current_period_start"])
            end = int(subscription["current_period_end"])
        except (KeyError, TypeError, ValueError):
            return None
    return (start, end) if start > 0 and end > start else None


def _subscription_seats(item: dict[str, Any]) -> int | None:
    """Derive seat count from the allowlisted recurring item quantity."""
    quantity = item.get("quantity")
    if isinstance(quantity, bool):
        return None
    try:
        seats = int(quantity)
    except (TypeError, ValueError):
        return None
    return seats if seats >= 1 else None


def _subscription_issue_context(
    obj: dict[str, Any], config: ServiceConfig, state: ServiceState
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Validate an issuable subscription before signing any entitlement."""
    status = (obj.get("status") or "").lower()
    if status not in ISSUABLE_SUBSCRIPTION_STATUSES:
        logger.info(
            "subscription %s is not issuable; no entitlement issued",
            _log_value(obj.get("id")),
        )
        return None, {"handled": False, "reason": "status_not_issuable"}
    item, item_error = _matched_subscription_item(obj, config.stripe_price_ids)
    if item_error:
        logger.info(
            "subscription %s was not issued an entitlement (%s)",
            _log_value(obj.get("id")),
            item_error,
        )
        return None, {"handled": False, "reason": item_error}
    from .enterprise_receipts import normalize_commercial_subject

    customer_id = _customer_id(obj.get("customer"))
    subject = state.subject_for(customer_id) if customer_id else None
    if customer_id and not subject:
        sub_meta = obj.get("metadata") or {}
        sub_subject = normalize_commercial_subject(
            str(sub_meta.get("seat_subject") or "")
        )
        if sub_subject:
            state.record_subject(customer_id=customer_id, subject=sub_subject)
            subject = sub_subject
    if not customer_id or not subject:
        logger.warning(
            "subscription %s has no known subject; retrying",
            _log_value(obj.get("id")),
        )
        return None, {"handled": False, "reason": "missing_subject", "retryable": True}
    period = _subscription_period(obj, item)
    seats = _subscription_seats(item)
    if period is None:
        logger.warning(
            "subscription %s lacks a billing period; ignored", _log_value(obj.get("id"))
        )
        return None, {"handled": False, "reason": "missing_period"}
    if seats is None:
        logger.warning(
            "subscription %s has no valid quantity on its allowlisted item",
            _log_value(obj.get("id")),
        )
        return None, {"handled": False, "reason": "invalid_quantity"}
    return {
        "customer_id": customer_id,
        "subject": subject,
        "subscription_id": str(obj.get("id") or ""),
        "period_start": period[0],
        "period_end": period[1],
        "seats": seats,
    }, None


def _handle_checkout_completed(
    obj: dict[str, Any], state: ServiceState
) -> dict[str, Any]:
    from .enterprise_receipts import normalize_commercial_subject

    customer_id = _customer_id(obj.get("customer"))
    metadata = obj.get("metadata") or {}
    details = obj.get("customer_details") or {}
    subject = normalize_commercial_subject(
        str(
            metadata.get("seat_subject")
            or details.get("email")
            or obj.get("customer_email")
            or ""
        )
    )
    if not customer_id or not subject:
        logger.warning("checkout.session.completed without customer/subject; ignored")
        return {"handled": False, "reason": "missing_customer_or_subject"}
    state.mint_license_key(customer_id=customer_id, subject=subject)
    logger.info("license key minted for customer %s", _log_value(customer_id))
    return {"handled": True, "license_key_issued": True}


def _handle_subscription_changed(
    event: dict[str, Any],
    event_type: str,
    obj: dict[str, Any],
    config: ServiceConfig,
    state: ServiceState,
) -> dict[str, Any]:
    context, rejection = _subscription_issue_context(obj, config, state)
    if rejection is not None:
        return rejection
    assert context is not None
    from .enterprise_receipts import PRODUCT, sign_entitlement

    period_start, period_end = context["period_start"], context["period_end"]
    subscription_id, customer_id = context["subscription_id"], context["customer_id"]
    entitlement = {
        "schema": "factory.commercial.entitlement.v1",
        "entitlement_id": f"ent-{subscription_id}-{period_start}",
        "subject": context["subject"],
        "product": PRODUCT,
        "covered_versions": {"min": config.covered_min, "max": config.covered_max},
        "seats": context["seats"],
        "not_before": _iso(period_start),
        "not_after": _iso(period_end),
        "issued_at": datetime.now(timezone.utc).isoformat(),
    }
    envelope = sign_entitlement(
        entitlement,
        private_key_path=str(config.signing_key_path),
        keyid=config.keyid,
        identity=config.identity,
        issuer=config.issuer,
    )
    created = event.get("created")
    created_int = int(created) if isinstance(created, (int, float)) else None
    applied = state.apply_subscription_event(
        subscription_id=subscription_id or customer_id,
        created=created_int,
        customer_id=customer_id,
        kind="active",
        envelope=envelope,
    )
    if not applied.get("applied"):
        logger.info(
            "subscription %s %s event not applied (%s)",
            _log_value(subscription_id),
            _log_value(event_type),
            applied.get("reason"),
        )
        return {"handled": False, "reason": applied.get("reason")}
    logger.info(
        "entitlement issued for customer %s (%d seat(s), %s..%s)",
        _log_value(customer_id),
        entitlement["seats"],
        entitlement["not_before"],
        entitlement["not_after"],
    )
    return {"handled": True, "entitlement_id": entitlement["entitlement_id"]}


def _handle_subscription_deleted(
    event: dict[str, Any], obj: dict[str, Any], state: ServiceState
) -> dict[str, Any]:
    customer_id = _customer_id(obj.get("customer"))
    if not customer_id:
        return {"handled": False, "reason": "missing_customer"}
    subscription_id = str(obj.get("id") or customer_id)
    created = event.get("created")
    created_int = int(created) if isinstance(created, (int, float)) else None
    outcome = state.apply_subscription_event(
        subscription_id=subscription_id,
        created=created_int,
        customer_id=customer_id,
        kind="deleted",
    )
    logger.info(
        "subscription %s deleted for %s; outcome=%s",
        _log_value(subscription_id),
        _log_value(customer_id),
        outcome,
    )
    return {"handled": True, **outcome}


def handle_stripe_event(
    event: dict[str, Any], *, config: ServiceConfig, state: ServiceState
) -> dict[str, Any]:
    """Apply one verified Stripe event; unknown and unresolvable events are ignored."""
    event_type = event.get("type") or ""
    payload = event.get("data") or {}
    obj = payload.get("object") or {}
    if event_type == "checkout.session.completed":
        return _handle_checkout_completed(obj, state)
    if event_type in {"customer.subscription.created", "customer.subscription.updated"}:
        return _handle_subscription_changed(event, event_type, obj, config, state)
    if event_type == "customer.subscription.deleted":
        return _handle_subscription_deleted(event, obj, state)
    logger.debug("ignoring Stripe event %s", event_type)
    return {"handled": False, "reason": "ignored"}


def activate_with_license_key(
    *, service_url: str, license_key: str, timeout: float = 10.0
) -> dict[str, Any]:
    """Fetch an envelope + trust root from the service (client side)."""
    import httpx

    url = service_url.rstrip("/") + "/activate"
    response = httpx.post(url, json={"license_key": license_key}, timeout=timeout)
    response.raise_for_status()
    payload = response.json()
    if (
        not isinstance(payload, dict)
        or "envelope" not in payload
        or "trust_root" not in payload
    ):
        raise ValueError(
            "entitlement service returned an unexpected activation payload"
        )
    return payload


# ---------------------------------------------------------------------------
# HTTP server (stdlib only)
# ---------------------------------------------------------------------------


def run_service(config: ServiceConfig) -> None:
    """Serve the webhook + activation endpoints (implementation lazily loaded)."""
    from .entitlement_http_server import run_service as _serve

    _serve(config)


def __getattr__(name: str):
    """Back-compat: EntitlementHTTPServer/_Handler live in the lazy module."""
    if name in {"EntitlementHTTPServer", "_Handler"}:
        from . import entitlement_http_server as _http

        return getattr(_http, name)
    raise AttributeError(name)
