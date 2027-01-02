"""CLI parsers and handlers for receipts, policy verification, compliance, privacy, CI, and loop."""

from __future__ import annotations

import json
import sys
from functools import lru_cache
from importlib import import_module
from pathlib import Path
from typing import Any

_UNHANDLED = object()


@lru_cache(maxsize=64)
def _lazy(module: str, symbol: str):
    return getattr(import_module(f".{module}", __package__), symbol)


def add_receipt_parsers(sub: Any) -> None:
    """Register `override`, `receipt`, and `verify-receipts`."""
    s = sub.add_parser(
        "override",
        help="record an owned, expiring exception without hiding a failed gate",
    )
    s.add_argument("issue")
    s.add_argument("--root", default=".")
    s.add_argument("--reason", required=True)
    s.add_argument("--approved-by", required=True)
    s.add_argument("--expires", default=None)
    s.add_argument("--json", action="store_true")

    s = sub.add_parser(
        "receipt", help="sign or verify factory receipts with Sigstore identity"
    )
    receipt_sub = s.add_subparsers(required=True, dest="receipt_cmd")
    receipt_sign = receipt_sub.add_parser(
        "sign", help="keylessly sign a receipt with Sigstore"
    )
    receipt_sign.add_argument("path")
    receipt_sign.add_argument("--overwrite", action="store_true")
    receipt_sign.add_argument("--timeout", type=int, default=300)
    receipt_verify = receipt_sub.add_parser(
        "verify", help="verify receipt bytes and expected OIDC identity"
    )
    receipt_verify.add_argument("path")
    receipt_verify.add_argument("--cert-identity", required=True)
    receipt_verify.add_argument("--cert-oidc-issuer", required=True)
    receipt_verify.add_argument("--timeout", type=int, default=300)
    receipt_status = receipt_sub.add_parser(
        "status",
        help="report signature presence or UNSIGNED without claiming verification",
    )
    receipt_status.add_argument("path")
    receipt_status.add_argument(
        "--compare",
        metavar="PATH",
        help="compare recorded scope and provenance offline without verifying signatures",
    )

    s = sub.add_parser(
        "verify-receipts", help="challenge the offline Receipt v2 verification chain"
    )
    s.add_argument("--root", default=".")
    s.add_argument("--out")
    s.add_argument("--json", action="store_true")


def add_policy_parsers(sub: Any) -> None:
    """Register `verify-policy`, `compliance`, `privacy`, `loop`, and `ci`."""
    s = sub.add_parser(
        "verify-policy",
        help="prove a policy evaluator catches every delete/invert mutation",
    )
    s.add_argument("--root", default=".")
    s.add_argument("--policy", default="factory.policy.json")
    s.add_argument(
        "--challenge",
        required=True,
        help="JSON manifest with argv command containing {policy}",
    )
    s.add_argument(
        "--out", help="receipt output; defaults under .factory/policy-challenges"
    )

    s = sub.add_parser(
        "compliance", help="export versioned non-certifying compliance evidence"
    )
    compliance_sub = s.add_subparsers(required=True, dest="compliance_cmd")
    compliance_sub.add_parser("packs", help="list available control packs")
    compliance_export = compliance_sub.add_parser(
        "export", help="write an OSCAL-shaped assessment"
    )
    compliance_export.add_argument("pack")
    compliance_export.add_argument("evidence")
    compliance_export.add_argument("--tenant", required=True)
    compliance_export.add_argument("--out", required=True)
    compliance_export.add_argument(
        "--controls", help="reviewed customer control JSON array"
    )

    s = sub.add_parser(
        "privacy",
        help="create selective-disclosure proofs and report optional backend status",
    )
    privacy_sub = s.add_subparsers(required=True, dest="privacy_cmd")
    privacy_sub.add_parser("status", help="report BBS and zkVM backend availability")
    privacy_merkle = privacy_sub.add_parser(
        "merkle", help="write a one-leaf Merkle disclosure"
    )
    privacy_merkle.add_argument("leaves")
    privacy_merkle.add_argument("--disclose", required=True)
    privacy_merkle.add_argument("--out", required=True)

    _lazy("cli_runtime_proof", "add_loop_parser")(sub)

    s = sub.add_parser("ci", help="write an opt-in GitHub PR-comment workflow")
    ci_sub = s.add_subparsers(required=True, dest="ci_cmd")
    ci_init = ci_sub.add_parser("init", help="write the opt-in PR-comment workflow")
    ci_init.add_argument(
        "--feature", required=True, help="feature whose proof evidence it verifies"
    )
    ci_init.add_argument("--out", default=".github/workflows/factory-proof.yml")


def _run_override(a) -> int:
    payload = _lazy("guardrails", "record_override")(
        Path(a.root),
        a.issue,
        reason=a.reason,
        approved_by=a.approved_by,
        expires=a.expires,
    )
    print(
        json.dumps(payload, indent=2)
        if a.json
        else f"override receipt written: {payload['path']}"
    )
    return 0


def _run_receipt(a) -> int:
    return _lazy("cli_authority", "run_receipt")(a)


def _run_verify_receipts(a) -> int:
    error_type = _lazy("enterprise_receipts", "EnterpriseReceiptError")
    schema = _lazy("signed_receipts", "MUTATION_GATE_SCHEMA")
    try:
        result = _lazy("signed_receipts", "verify_receipt_mutations")(
            Path(a.root), Path(a.out) if a.out else None
        )
    except (error_type, OSError) as exc:
        code = exc.code if isinstance(exc, error_type) else "E_INPUT"
        message = exc.message if isinstance(exc, error_type) else str(exc)
        print(
            json.dumps(
                {
                    "schema": schema,
                    "passed": False,
                    "error": {"code": code, "message": message},
                },
                indent=2,
            )
        )
        return 1
    if a.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"{result['marker']}: {result['rejected']}/{result['attempted']} receipt mutations rejected; receipt={result['path']}"
        )
    return 0 if result["passed"] else 1


def _run_verify_policy(a) -> int:
    root = Path(a.root)
    try:
        policy = json.loads((root / a.policy).read_text(encoding="utf-8"))
        challenge = json.loads(Path(a.challenge).read_text(encoding="utf-8"))
        result = _lazy("assurance", "verify_policy_command")(
            policy,
            challenge.get("command"),
            root=root,
            cwd=str(challenge.get("cwd", ".")),
            timeout=int(challenge.get("timeout", 60)),
        )
        out = (
            Path(a.out)
            if a.out
            else root / ".factory" / "policy-challenges" / "verify-policy.json"
        )
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    except (
        _lazy("assurance", "AssuranceError"),
        OSError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        error = {
            "code": getattr(exc, "code", "E_INPUT"),
            "message": getattr(exc, "message", str(exc)),
        }
        print(
            json.dumps(
                {
                    "schema": "factory.policy.verify.v1",
                    "verdict": "ERROR",
                    "error": error,
                },
                indent=2,
            )
        )
        return 1
    print(json.dumps(result | {"receipt_path": str(out)}, indent=2, sort_keys=True))
    return 0 if result["status"] == "VERIFIED" else 1


def _run_compliance(a) -> int:
    try:
        if a.compliance_cmd == "packs":
            print(
                json.dumps(
                    {
                        "schema": "factory.compliance.packs.v1",
                        "packs": sorted(_lazy("compliance", "CONTROL_PACKS")),
                    },
                    indent=2,
                )
            )
            return 0
        evidence = json.loads(Path(a.evidence).read_text(encoding="utf-8"))
        controls = (
            json.loads(Path(a.controls).read_text(encoding="utf-8"))
            if a.controls
            else None
        )
        result = _lazy("compliance", "build_oscal_assessment")(
            a.pack, tenant_id=a.tenant, evidence=evidence, custom_controls=controls
        )
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(
            json.dumps(result, indent=2, sort_keys=True), encoding="utf-8"
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(
            json.dumps(
                {
                    "schema": "factory.compliance.result.v1",
                    "verdict": "ERROR",
                    "error": {"code": "E_INPUT", "message": str(exc)},
                },
                indent=2,
            )
        )
        return 1
    except Exception as exc:
        error = {
            "code": getattr(exc, "code", "E_COMPLIANCE"),
            "message": getattr(exc, "message", str(exc)),
        }
        print(
            json.dumps(
                {
                    "schema": "factory.compliance.result.v1",
                    "verdict": "ERROR",
                    "error": error,
                },
                indent=2,
            )
        )
        return 1
    print(
        json.dumps(
            {
                "schema": "factory.compliance.result.v1",
                "verdict": "WRITTEN",
                "path": str(Path(a.out).resolve()),
            },
            indent=2,
        )
    )
    return 0


def _run_privacy(a) -> int:
    try:
        if a.privacy_cmd == "status":
            print(
                json.dumps(
                    {
                        "schema": "factory.privacy.status.v1",
                        "bbs": _lazy("privacy", "bbs_status")(),
                        "zkvm": _lazy("privacy", "zkvm_pilot_status")(),
                    },
                    indent=2,
                )
            )
            return 0
        leaves = json.loads(Path(a.leaves).read_text(encoding="utf-8"))
        result = _lazy("privacy", "merkle_disclosure")(leaves, a.disclose)
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(
            json.dumps(result, indent=2, sort_keys=True), encoding="utf-8"
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(
            json.dumps(
                {
                    "schema": "factory.privacy.result.v1",
                    "verdict": "ERROR",
                    "error": {"code": "E_INPUT", "message": str(exc)},
                },
                indent=2,
            )
        )
        return 1
    except Exception as exc:
        error = {
            "code": getattr(exc, "code", "E_PRIVACY"),
            "message": getattr(exc, "message", str(exc)),
        }
        print(
            json.dumps(
                {
                    "schema": "factory.privacy.result.v1",
                    "verdict": "ERROR",
                    "error": error,
                },
                indent=2,
            )
        )
        return 1
    print(
        json.dumps(
            {
                "schema": "factory.privacy.result.v1",
                "verdict": "WRITTEN",
                "path": str(Path(a.out).resolve()),
            },
            indent=2,
        )
    )
    return 0


def _run_ci(a) -> int:
    path = Path(a.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_lazy("guardrails", "ci_template")(a.feature), encoding="utf-8")
    print(f"GitHub PR-comment workflow written: {path}")
    return 0


def _loop_action(a) -> tuple[dict, int]:
    if a.loop_cmd == "init":
        return (
            _lazy("loop_passport", "init_loop")(
                Path(a.root), a.loop_id, a.owner, force=a.force
            ),
            0,
        )
    if a.loop_cmd == "validate":
        result = _lazy("loop_passport", "validate_manifest")(Path(a.manifest))
        return result, 0 if result["valid"] else 1
    if a.loop_cmd == "passport":
        result = _lazy("loop_passport", "build_loop_passport")(
            Path(a.root), Path(a.manifest)
        )
        return result, 0 if result["verdict"] == "VERIFIED" else 1
    if a.loop_cmd == "verify":
        result = _lazy("loop_passport", "verify_loop_passport")(Path(a.passport))
        return result, 0 if result["valid"] else 1
    result = _lazy("loop_passport", "evaluate_budget")(
        Path(a.root), Path(a.manifest), Path(a.usage)
    )
    return result, 0 if result["ok"] else 1


def _run_loop(a) -> int:
    if a.loop_cmd == "runtime":
        return _lazy("cli_runtime_proof", "run_loop_runtime")(a)
    try:
        result, code = _loop_action(a)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        result = {
            "schema": "factory.loop.result.v1",
            "verdict": "ERROR",
            "error": {"code": "E_INPUT", "message": str(exc)},
        }
        code = 1
    if a.json:
        print(json.dumps(result, indent=2))
    elif code == 0:
        print(f"Loop Passport: {result.get('verdict', 'WRITTEN')}")
        for name, path in result.get("paths", {}).items():
            print(f"  {name:<8}: {path}")
    else:
        print(json.dumps(result, indent=2), file=sys.stderr)
    return code


_ROUTES = {
    "override": _run_override,
    "receipt": _run_receipt,
    "verify-receipts": _run_verify_receipts,
    "verify-policy": _run_verify_policy,
    "compliance": _run_compliance,
    "privacy": _run_privacy,
    "ci": _run_ci,
    "loop": _run_loop,
}


def run(a: Any, p: Any = None):
    """Dispatch receipt, policy, compliance, privacy, CI, and loop commands."""
    handler = _ROUTES.get(a.cmd)
    return handler(a) if handler is not None else _UNHANDLED
