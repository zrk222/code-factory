"""Bounded, lazily loaded enterprise receipt and enforcement CLI."""

from __future__ import annotations

import json
import os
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
LICENSE_KEY_FILENAME = "license-key"
DEFAULT_ENTITLEMENT_SERVICE_URL = "http://127.0.0.1:8765"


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
    from .commercial_launch import effective_commercial_mode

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
    rows = []
    for entitlement in load_entitlements():
        row = entitlement.as_dict()
        if args.subject:
            row["covers_subject_now"] = entitlement.covers(
                subject=args.subject,
                product=product,
                version=args.version,
                now=now,
            )
        rows.append(row)
    return {"entitlements": rows, "count": len(rows)}


def _commercial_usage_payload(
    args: Any, now: datetime, ledger_type: Any, policy: Any
) -> dict:
    from .commercial_scans import scan_home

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


def _commercial_activate(args: Any) -> int:
    """Redeem a license key against the entitlement service and import it."""
    import tempfile

    from .entitlement_service import activate_with_license_key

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
        return 2
    from .enterprise_receipts import import_entitlement

    with tempfile.TemporaryDirectory() as tmp:
        envelope_path = Path(tmp) / "entitlement.json"
        trust_root_path = Path(tmp) / "trust-root.json"
        envelope_path.write_text(
            json.dumps(payload["envelope"]), encoding="utf-8"
        )
        trust_root_path.write_text(
            json.dumps(payload["trust_root"]), encoding="utf-8"
        )
        entitlement = import_entitlement(
            envelope_path, trust_root_path=trust_root_path
        )
    from .enterprise_ops import default_home

    key_path = default_home() / LICENSE_KEY_FILENAME
    key_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(license_key + "\n")
    _print_commercial(
        {
            "activated": entitlement.as_dict(),
            "license_key_stored": str(key_path),
        },
        True,
    )
    return 0


def _commercial_serve(args: Any) -> int:
    """Run the Stripe webhook / entitlement service (operator only)."""
    import logging

    from .entitlement_service import ServiceConfig, run_service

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


def run_commercial(args: Any) -> int:
    """Execute one commercial command."""
    now = datetime.now(timezone.utc)
    from . import enterprise_enforcement as policy_mod
    from .enterprise_enforcement import commercial_mode
    from .enterprise_receipts import (
        PRODUCT,
        CommercialEntitlementError,
        import_entitlement,
        load_entitlements,
    )
    from .enterprise_enforcement import CommercialPolicyError
    from .enterprise_ops import CommercialUsageError, UsageLedger
    from .commercial_scans import scan_home

    try:
        if args.commercial_cmd == "plan":
            _print_commercial(
                _commercial_plan_payload(args, policy_mod, commercial_mode), True
            )
            return 0

        if args.commercial_cmd == "usage":
            _print_commercial(
                _commercial_usage_payload(args, now, UsageLedger, policy_mod),
                True,
            )
            return 0

        if args.commercial_cmd == "export":
            payload = json.dumps(UsageLedger().export(now), indent=2, sort_keys=True)
            if getattr(args, "out", None):
                from pathlib import Path

                Path(args.out).write_text(payload + "\n", encoding="utf-8")
                print(args.out)
            else:
                print(payload)
            return 0

        if args.commercial_cmd == "reset":
            if not args.yes:
                print(
                    "reset requires --yes; this visibly deletes the local usage ledgers"
                )
                return 2
            removed = UsageLedger().reset()
            scan_removed = UsageLedger(scan_home()).reset()
            _print_commercial(
                {"reset": True, "events_removed": removed, "scan_events_removed": scan_removed},
                True,
            )
            return 0

        if args.commercial_cmd == "import-entitlement":
            entitlement = import_entitlement(
                args.envelope, trust_root_path=args.trust_root
            )
            _print_commercial({"imported": entitlement.as_dict()}, True)
            return 0

        if args.commercial_cmd == "entitlements":
            _print_commercial(
                _commercial_entitlements_payload(args, now, PRODUCT, load_entitlements),
                True,
            )
            return 0

        if args.commercial_cmd == "activate":
            return _commercial_activate(args)

        if args.commercial_cmd == "serve":
            return _commercial_serve(args)

        print(f"unknown commercial command {args.commercial_cmd}")
        return 2
    except (
        CommercialPolicyError,
        CommercialEntitlementError,
        CommercialUsageError,
    ) as exc:
        print(str(exc))
        return 2
