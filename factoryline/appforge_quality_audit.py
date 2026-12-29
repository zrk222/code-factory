"""Strict, evidence-bound iOS experience and full-stack quality audit.

This is deliberately an evidence verifier, not an AI aesthetic scorer. It
requires an exact candidate, named reviewer confirmation that user design input
was considered, and hash-bound artifacts for each strict design, accessibility,
and runtime lane. Unknown or not-applicable-without-review blocks the receipt.
"""

from __future__ import annotations

from .contract import bounded_text, require_candidate_identity
from .revenue_evidence import read_receipt, receipt_paths, receipts_by_age

from .contract import write_atomic_json

from datetime import datetime
from pathlib import Path
from typing import Any
import base64
import hashlib
import json
import re

from .revenueforge import _artifact_local, _artifact_json
from .revenueforge import AUTHORITY, RevenueForgeError
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha


CONTRACT_SCHEMA = "factory.appforge.quality-audit-contract.v1"
EVIDENCE_SCHEMA = "factory.appforge.quality-audit-evidence.v1"
RECEIPT_SCHEMA = "factory.appforge.quality-audit-receipt.v1"
MAX_BYTES = 1_048_576
CANDIDATE_KEYS = ("bundle_identifier", "version", "build_number", "source_commit")
DESIGN_CHECKS = (
    "device_specific_layout",
    "visual_hierarchy",
    "typography_and_readability",
    "color_semantics_and_contrast",
    "loading_empty_error_states",
    "touch_targets_and_gesture_alternatives",
    "dark_mode_and_dynamic_type",
    "reduced_motion_and_feedback",
    "accessibility_common_task_matrix",
    "ipad_adaptive_layout",
)
STACK_CHECKS = (
    "signed_archive_and_clean_build",
    "unit_and_integration_tests",
    "ui_automation",
    "physical_device_smoke",
    "backend_review_environment",
    "authentication_and_authorization",
    "network_failure_recovery",
    "privacy_sdk_and_processor_inventory",
    "performance_budget",
    "observability_and_rollback",
    "dependency_and_secret_scan",
)
CONDITIONAL_CHECKS = ("purchase_and_restore",)


def _text(value: object, field: str, *, limit: int = 500) -> str:
    return bounded_text(
        value,
        field,
        limit=limit,
        error_type=RevenueForgeError,
        code="APPFORGE_QUALITY_AUDIT_INVALID",
    )


def _digest(value: object, field: str) -> str:
    result = _text(value, field, limit=64).lower()
    if len(result) != 64 or any(
        character not in "0123456789abcdef" for character in result
    ):
        raise RevenueForgeError(
            "APPFORGE_QUALITY_AUDIT_INVALID", f"{field} must be a SHA-256 hex digest"
        )
    return result


def _candidate(value: object, field: str) -> dict[str, str]:
    return require_candidate_identity(
        value,
        field,
        CANDIDATE_KEYS,
        text_fn=_text,
        error_type=RevenueForgeError,
        code="APPFORGE_QUALITY_CANDIDATE_INVALID",
        limit=200,
    )


def _timestamp(value: object, field: str) -> str:
    result = _text(value, field, limit=60)
    try:
        datetime.fromisoformat(result.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RevenueForgeError(
            "APPFORGE_QUALITY_AUDIT_INVALID", f"{field} must be RFC3339"
        ) from exc
    return result


def _local(root: Path, path: Path, *, exists: bool = True) -> Path:
    return _artifact_local(root, path, "APPFORGE_QUALITY", exists)


def _read_json(root: Path, path: Path, schema: str) -> tuple[dict[str, Any], str]:
    source = _local(root, path)
    return _artifact_json(
        source,
        "APPFORGE_QUALITY",
        MAX_BYTES,
        schema=schema,
        large_message="input exceeds 1 MiB",
        include_digest=True,
    )


def _atomic(path: Path, payload: dict[str, Any]) -> None:
    write_atomic_json(path, payload, ensure_ascii=True)


def _requirements(
    contract: dict[str, Any],
) -> tuple[dict[str, dict[str, str]], list[dict[str, str]]]:
    classifications = contract.get("conditional")
    if not isinstance(classifications, dict):
        raise RevenueForgeError(
            "APPFORGE_QUALITY_CONDITIONAL_UNREVIEWED",
            "conditional must classify each conditional check",
        )
    required = {item: {"kind": "design"} for item in DESIGN_CHECKS}
    required.update({item: {"kind": "stack"} for item in STACK_CHECKS})
    skipped: list[dict[str, str]] = []
    for item in CONDITIONAL_CHECKS:
        classification = classifications.get(item)
        if not isinstance(classification, dict) or classification.get("status") not in {
            "required",
            "not_applicable",
        }:
            raise RevenueForgeError(
                "APPFORGE_QUALITY_CONDITIONAL_UNREVIEWED",
                f"conditional.{item} must be reviewed",
            )
        reviewer = _text(
            classification.get("reviewed_by"), f"conditional.{item}.reviewed_by"
        )
        rationale = _text(
            classification.get("rationale"), f"conditional.{item}.rationale"
        )
        if len(rationale) < 20:
            raise RevenueForgeError(
                "APPFORGE_QUALITY_CONDITIONAL_UNREVIEWED",
                f"conditional.{item}.rationale must contain at least 20 characters",
            )
        if classification["status"] == "required":
            required[item] = {"kind": "conditional"}
        else:
            skipped.append(
                {"id": item, "reviewed_by": reviewer, "rationale": rationale}
            )
    return required, skipped


def _binding_findings(
    expected: dict[str, str],
    observed: dict[str, str],
    intent: str,
    evidence: dict[str, Any],
    findings: list[dict[str, str]],
) -> None:
    if observed != expected:
        findings.append(
            {
                "code": "APPFORGE_QUALITY_CANDIDATE_MISMATCH",
                "detail": "quality evidence is not bound to the reviewed candidate",
            }
        )
    evidence_intent = _digest(
        evidence.get("user_design_input_sha256"),
        "evidence.user_design_input_sha256",
    )
    if evidence_intent != intent:
        findings.append(
            {
                "code": "APPFORGE_QUALITY_USER_INTENT_MISMATCH",
                "detail": "quality evidence is not bound to the confirmed user design input",
            }
        )


def _design_review_summary(
    evidence: dict[str, Any], findings: list[dict[str, str]]
) -> dict[str, Any] | None:
    review = evidence.get("design_review")
    if (
        not isinstance(review, dict)
        or review.get("user_design_input_considered") is not True
    ):
        findings.append(
            {
                "code": "APPFORGE_QUALITY_USER_DESIGN_UNCONFIRMED",
                "detail": "a named reviewer must confirm that the supplied user design input was considered",
            }
        )
        return None
    return {
        "reviewed_by": _text(review.get("reviewed_by"), "design_review.reviewed_by"),
        "reviewed_at": _timestamp(
            review.get("reviewed_at"), "design_review.reviewed_at"
        ),
        "user_design_input_considered": True,
        "storyboard_sha256": _digest(
            review.get("storyboard_sha256"), "design_review.storyboard_sha256"
        ),
    }


def _check_identity(
    item: object,
    required: dict[str, dict[str, str]],
    seen: set[str],
    findings: list[dict[str, str]],
) -> str | None:
    if not isinstance(item, dict):
        findings.append(
            {
                "code": "APPFORGE_QUALITY_CHECK_INVALID",
                "detail": "every check must be an object",
            }
        )
        return None
    check_id = str(item.get("id") or "").strip()
    if check_id not in required:
        findings.append(
            {
                "code": "APPFORGE_QUALITY_CHECK_UNRECOGNIZED",
                "detail": f"{check_id or 'unnamed'} is not required by this contract",
            }
        )
        return None
    if check_id in seen:
        findings.append(
            {
                "code": "APPFORGE_QUALITY_CHECK_DUPLICATE",
                "detail": f"{check_id} appears more than once",
            }
        )
        return None
    seen.add(check_id)
    return check_id


def _passed_check(
    workspace: Path,
    item: dict[str, Any],
    check_id: str,
    kind: str,
    findings: list[dict[str, str]],
) -> dict[str, str] | None:
    if item.get("status") != "passed":
        findings.append(
            {
                "code": "APPFORGE_QUALITY_CHECK_UNPROVEN",
                "detail": f"{check_id} is not passed",
            }
        )
        return None
    try:
        artifact = _local(
            workspace,
            Path(
                _text(
                    item.get("artifact_path"),
                    f"checks.{check_id}.artifact_path",
                    limit=700,
                )
            ),
        )
        digest = _digest(
            item.get("artifact_sha256"), f"checks.{check_id}.artifact_sha256"
        )
        if hashlib.sha256(artifact.read_bytes()).hexdigest() != digest:
            raise RevenueForgeError(
                "APPFORGE_QUALITY_ARTIFACT_HASH_MISMATCH",
                f"{check_id} artifact does not match declared SHA-256",
            )
        return {
            "id": check_id,
            "kind": kind,
            "artifact_path": artifact.relative_to(workspace).as_posix(),
            "artifact_sha256": digest,
            "performed_by": _text(
                item.get("performed_by"), f"checks.{check_id}.performed_by"
            ),
            "performed_at": _timestamp(
                item.get("performed_at"), f"checks.{check_id}.performed_at"
            ),
        }
    except RevenueForgeError as error:
        findings.append(
            {
                "code": getattr(error, "code", "APPFORGE_QUALITY_EVIDENCE_INVALID"),
                "detail": str(error),
            }
        )
        return None


def _collect_check_evidence(
    workspace: Path,
    supplied: object,
    required: dict[str, dict[str, str]],
    findings: list[dict[str, str]],
) -> tuple[list[dict[str, str]], set[str]]:
    if not isinstance(supplied, list) or len(supplied) > 100:
        raise RevenueForgeError(
            "APPFORGE_QUALITY_EVIDENCE_INVALID",
            "checks must contain at most 100 objects",
        )
    passed: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in supplied:
        check_id = _check_identity(item, required, seen, findings)
        if check_id is None:
            continue
        check = _passed_check(
            workspace, item, check_id, required[check_id]["kind"], findings
        )
        if check is not None:
            passed.append(check)
    return passed, seen


def _missing_check_findings(
    required: dict[str, dict[str, str]],
    seen: set[str],
    findings: list[dict[str, str]],
) -> None:
    for check_id in required:
        if check_id not in seen:
            findings.append(
                {
                    "code": "APPFORGE_QUALITY_CHECK_MISSING",
                    "detail": f"{check_id} has no passed, hash-bound evidence",
                }
            )


def _quality_receipt_core(
    expected: dict[str, str],
    intent: str,
    contract_digest: str,
    evidence_digest: str,
    review_summary: dict[str, Any] | None,
    passed: list[dict[str, str]],
    skipped: list[dict[str, str]],
    findings: list[dict[str, str]],
) -> dict[str, Any]:
    return {
        "schema": RECEIPT_SCHEMA,
        "marker": "APPFORGE_QUALITY_AUDIT_READY"
        if not findings
        else "APPFORGE_QUALITY_AUDIT_BLOCKED",
        "ok": not findings,
        "action_summary": "Verify exact-candidate user-design review, strict iOS experience/accessibility checks, and full-stack release evidence; never infer a visual result, run a device, upload, submit, or claim Apple approval.",
        "candidate": expected,
        "user_design_input_sha256": intent,
        "contract_sha256": contract_digest,
        "evidence_sha256": evidence_digest,
        "design_review": review_summary,
        "checks_passed": sorted(passed, key=lambda item: item["id"]),
        "not_applicable": skipped,
        "findings": findings,
        "authority": {
            **AUTHORITY,
            "device_execution": False,
            "testflight_upload": False,
            "app_review_submit": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "hash-bound supplied local artifacts only; not a substitute for physical-device assistive-technology testing, backend uptime verification, App Store Connect state, Apple policy certification, submission, or approval.",
    }


_VALUE_STEPS = (
    "install",
    "OB1_hook_viewed",
    "OB2_problem_selected",
    "OB3_solution_experienced",
    "first_true_action",
)
_OFFER_STEPS = ("OB5_paywall_presented", "free_trial_start", "purchase")
_JOURNEY_STEPS = (
    *_VALUE_STEPS,
    "signup_completed",
    "OB4_socialproof_viewed",
    *_OFFER_STEPS,
    "OB6_referral_prompted",
)


def _journey_require(valid: bool, reason: str) -> None:
    if not valid:
        raise RevenueForgeError("APPFORGE_ONBOARDING_INVALID", reason)


def _journey_number(value: object, lower: int, upper: int) -> bool:
    return type(value) is int and lower <= value <= upper


def _journey_offer(offer: object) -> None:
    _journey_require(
        isinstance(offer, dict)
        and set(offer) == {"sku", "currency", "price_minor", "trial_days", "period"},
        "Supply the reviewed offer terms only.",
    )
    _journey_require(
        isinstance(offer["sku"], str)
        and bool(re.fullmatch(r"[A-Za-z0-9._-]{1,128}", offer["sku"]))
        and isinstance(offer["currency"], str)
        and bool(re.fullmatch(r"[A-Z]{3}", offer["currency"]))
        and offer["period"] in ("week", "month", "quarter", "year", "lifetime")
        and _journey_number(offer["price_minor"], 1, 10**12)
        and _journey_number(offer["trial_days"], 0, 366),
        "Review the plan, currency, price in minor units, billing period and trial length.",
    )


def _journey_policy(policy, required):
    _journey_require(
        isinstance(policy, dict)
        and set(policy)
        in ({"steps", "max_interactions"}, {"steps", "max_interactions", "offer"}),
        "Declare a reviewed onboarding sequence and interaction limit.",
    )
    steps = policy["steps"]
    _journey_require(
        isinstance(steps, list)
        and len(steps) <= len(_JOURNEY_STEPS)
        and steps[: len(_VALUE_STEPS)] == list(_VALUE_STEPS)
        and steps == [s for s in _JOURNEY_STEPS if s in steps],
        "Start with install, hook, problem, successful solution and first value. Check milestone order.",
    )
    _journey_require(
        _journey_number(policy["max_interactions"], 1, 3),
        "First value must be reachable in one to three interactions.",
    )
    paid = _OFFER_STEPS[0] in steps
    _journey_require(
        paid == ("offer" in policy)
        and (paid or not set(steps).intersection(_OFFER_STEPS)),
        "An offer and its paywall must be reviewed together before trial or purchase.",
    )
    if paid:
        _journey_offer(policy["offer"])
        _journey_require(
            "purchase_and_restore" in required
            and (("free_trial_start" in steps) == (policy["offer"]["trial_days"] > 0))
            and ("free_trial_start" in steps or "purchase" in steps),
            "Require purchase and restore proof and check trial eligibility.",
        )
    return steps


def _journey_step(row, step, policy, previous):
    extra = {
        "OB3_solution_experienced": "completed_success",
        "first_true_action": "interaction_count",
    }
    field = "offer" if step in _OFFER_STEPS else extra.get(step)
    fields = {"event", "at_ms"}
    if field:
        fields.add(field)
    _journey_require(
        isinstance(row, dict) and set(row) == fields and row["event"] == step,
        f"Check the order and allowed fields for {step}. Omit personal and transaction identifiers.",
    )
    _journey_require(
        _journey_number(row["at_ms"], previous + 1, 2**53 - 1),
        f"Use increasing, nonnegative elapsed milliseconds for {step}.",
    )
    if field == "offer":
        _journey_offer(row[field])
        _journey_require(
            row[field] == policy["offer"],
            f"Offer differs from reviewed terms at {step}.",
        )
    elif field == "completed_success":
        _journey_require(
            row[field] is True,
            "Demonstrate a successful solution before counting value.",
        )
    elif field == "interaction_count":
        _journey_require(
            _journey_number(row[field], 1, policy["max_interactions"]),
            "Check the number of interactions before first value.",
        )
    return row["at_ms"]


def _journey_summary(contract, evidence, required, findings):
    """Validate one local test journey, never collect or infer production conversions."""
    if "onboarding" not in contract and "onboarding" not in evidence:
        return {}
    try:
        policy = contract.get("onboarding")
        steps = _journey_policy(policy, required)
        rows = evidence.get("onboarding")
        _journey_require(
            isinstance(rows, list) and len(rows) == len(steps),
            "Supply exactly one observation per reviewed onboarding milestone.",
        )
        previous = -1
        for row, step in zip(rows, steps, strict=True):
            previous = _journey_step(row, step, policy, previous)
        if "free_trial_start" in steps and "purchase" in steps:
            elapsed = (
                rows[steps.index("purchase")]["at_ms"]
                - rows[steps.index("free_trial_start")]["at_ms"]
            )
            _journey_require(
                elapsed >= policy["offer"]["trial_days"] * 86_400_000,
                "Paid conversion precedes the end of the recorded trial.",
            )
        value = rows[len(_VALUE_STEPS) - 1]
        return {
            "onboarding": {
                "milestones": len(rows),
                "observed_steps": steps,
                "interactions": value["interaction_count"],
                "time_to_value_ms": value["at_ms"] - rows[0]["at_ms"],
                "trace_sha256": _sha(rows),
            }
        }
    except RevenueForgeError as error:
        findings.append({"code": error.code, "detail": str(error)})
        return {}


def verify_quality_audit(
    root: Path, contract_path: Path, evidence_path: Path, out_path: Path | None
) -> dict[str, Any]:
    """Verify strict candidate-bound design, accessibility, and full-stack evidence."""
    workspace = Path(root).resolve()
    contract, contract_digest = _read_json(workspace, contract_path, CONTRACT_SCHEMA)
    evidence, evidence_digest = _read_json(workspace, evidence_path, EVIDENCE_SCHEMA)
    expected = _candidate(contract.get("candidate"), "contract.candidate")
    observed = _candidate(evidence.get("candidate"), "evidence.candidate")
    intent = _digest(
        contract.get("user_design_input_sha256"), "contract.user_design_input_sha256"
    )
    required, skipped = _requirements(contract)
    findings: list[dict[str, str]] = []
    _binding_findings(expected, observed, intent, evidence, findings)
    review_summary = _design_review_summary(evidence, findings)
    passed, seen = _collect_check_evidence(
        workspace, evidence.get("checks"), required, findings
    )
    _missing_check_findings(required, seen, findings)
    journey = _journey_summary(contract, evidence, required, findings)
    core = _quality_receipt_core(
        expected,
        intent,
        contract_digest,
        evidence_digest,
        review_summary,
        passed,
        skipped,
        findings,
    )
    if core["ok"]:
        core.update(journey)
    core["receipt_sha256"] = _sha(core)
    if out_path is None:
        return core
    destination = _local(workspace, out_path, exists=False)
    _atomic(destination, core)
    return {**core, "path": destination.relative_to(workspace).as_posix()}


def quality_audit_projection(
    root: Path, *, inventory: tuple[Path, ...] | None = None
) -> dict[str, Any]:
    """Read only hash-valid quality-audit receipts without granting release authority."""
    workspace = Path(root).resolve()
    current: list[dict[str, Any]] = []
    invalid: list[str] = []
    for path in receipts_by_age(
        receipt_paths(workspace, "quality-audit*.json", inventory)
    )[-100:]:
        try:
            value = read_receipt(workspace, path)
            supplied = value.pop("receipt_sha256", None)
            valid = (
                value.get("schema") == RECEIPT_SCHEMA
                and isinstance(supplied, str)
                and _sha(value) == supplied
            )
            if valid:
                current.append(
                    {
                        "path": path.relative_to(workspace).as_posix(),
                        "marker": value.get("marker"),
                        "ok": value.get("ok"),
                        "receipt_sha256": supplied,
                    }
                )
            else:
                invalid.append(path.relative_to(workspace).as_posix())
        except (
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            TypeError,
            ValueError,
        ):
            invalid.append(path.relative_to(workspace).as_posix())
    return {
        "schema": "factory.appforge.quality-audit-projection.v1",
        "marker": "APPFORGE_QUALITY_AUDIT_READ_ONLY",
        "current_count": len(current),
        "invalid_count": len(invalid),
        "latest": current[-1] if current else None,
        "invalid": invalid,
        "authority": AUTHORITY,
        "claim_boundary": "hash-verified local quality audit status only; not a visual certification, physical-device result, or App Review approval.",
    }


LAUNCH_CHECK_SCHEMA = "factory.launch-check.v1"
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "stripe_secret_key",
        re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
        "A live Stripe secret key is visible in browser code; anyone can charge or refund your customers.",
    ),
    (
        "openai_or_anthropic_key",
        re.compile(r"\b(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,})\b"),
        "An AI provider API key is exposed in client code; attackers can run up your API bill.",
    ),
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "An AWS access key is hardcoded in your app; attackers can access your cloud resources.",
    ),
    (
        "private_key_pem",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "A private signing key is committed in your source code.",
    ),
    (
        "db_url_with_password",
        re.compile(
            r"\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql)://[^/\s:@]+:[^/\s@]+@"
        ),
        "A database password is written directly in source code instead of a server environment variable.",
    ),
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
)
_PUBLIC_SECRET_ENV_RE = re.compile(
    r"\b(?:VITE|NEXT_PUBLIC|REACT_APP)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE(?:_KEY)?|PASSWORD|API_KEY)\b"
)
_SQL_CREATE_TABLE_RE = re.compile(
    r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:(?:\"public\"|public)\.)?\"?([A-Za-z_][A-Za-z0-9_]*)\"?",
    re.I,
)
_SQL_ENABLE_RLS_RE = re.compile(
    r"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?:(?:\"public\"|public)\.)?\"?([A-Za-z_][A-Za-z0-9_]*)\"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b",
    re.I,
)
_SQL_OPEN_POLICY_RE = re.compile(
    r"\bCREATE\s+POLICY\b[^;]*\bON\s+(?:(?:\"public\"|public)\.)?\"?([A-Za-z_][A-Za-z0-9_]*)\"?[^;]*\bFOR\s+(INSERT|UPDATE|DELETE|ALL)\b[^;]*(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)",
    re.I | re.S,
)
_FB_OPEN_RULE_RE = re.compile(
    r"\ballow\s+(?:read\s*,\s*write|write|read|create|update|delete)[^:;]*:\s*if\s+true\b",
    re.I,
)
_FB_TEST_EXPIRY_RE = re.compile(
    r"\ballow\s+[^:;]*:\s*if\s+request\.time\s*<\s*timestamp\.date\b", re.I
)
_RTDB_OPEN_RE = re.compile(r'"\.(read|write)"\s*:\s*(?:true|"true")')
_NEXT_MUTATION_RE = re.compile(
    r"\bexport\s+(?:async\s+)?function\s+(POST|PUT|PATCH|DELETE)\b"
)
_AUTH_GUARD_RE = re.compile(
    r"\b(?:getServerSession|getSession|auth\(|getUser|verifyIdToken|authorization|bearer|x-api-key|createRouteHandlerClient|currentUser|requireAuth|jwt\.verify)\b",
    re.I,
)
_DANGEROUS_HTML_RE = re.compile(
    r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+)\}\}"
)


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def is_launch_client_path(rel: str) -> bool:
    """Return True when a repo-relative path ships to or executes in the browser."""
    low = rel.lower()
    if any(
        tok in low for tok in ("/api/", "server/", "backend/", "supabase/functions/")
    ):
        return False
    return low.endswith((".tsx", ".jsx", ".vue", ".svelte", ".html")) or low.startswith(
        ("src/", "app/", "pages/", "components/", "public/")
    )


def _jwt_role(token: str) -> str | None:
    try:
        payload = token.split(".")[1]
        padded = payload + "=" * (-len(payload) % 4)
        data = json.loads(
            base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        )
        role = data.get("role")
        return str(role) if isinstance(role, str) else None
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError, IndexError):
        return None


def launch_finding(
    finding_id: str,
    *,
    category: str,
    blocker: bool,
    title: str,
    consequence: str,
    where: str,
    fix_label: str,
    fix_preview: str,
    undoable: bool,
) -> dict[str, Any]:
    """Construct a plain-English, consequence-first Launch Check finding."""
    return {
        "id": finding_id,
        "category": category,
        "blocker": blocker,
        "severity_label": "Must fix before launch" if blocker else "Worth reviewing",
        "title": title,
        "consequence": consequence,
        "where": where,
        "fix_label": fix_label,
        "fix_preview": fix_preview,
        "undoable": undoable,
    }


def _scan_client_bundle_secrets(rel: str, text: str) -> list[dict[str, Any]]:
    if not is_launch_client_path(rel):
        return []
    findings: list[dict[str, Any]] = []
    for key_id, pattern, consequence in _SECRET_PATTERNS:
        match = pattern.search(text)
        if match:
            line = _line_number(text, match.start())
            findings.append(
                launch_finding(
                    f"client_secret_{key_id}",
                    category="secrets",
                    blocker=True,
                    title="Private API key or password exposed in browser code",
                    consequence=consequence,
                    where=f"{rel}:{line}",
                    fix_label="Move this key to a server-only environment variable and rotate it",
                    fix_preview=f"# Remove literal secret at {rel}:{line}; load from server env only.",
                    undoable=False,
                )
            )
    for match in _JWT_RE.finditer(text):
        if _jwt_role(match.group(0)) == "service_role":
            line = _line_number(text, match.start())
            findings.append(
                launch_finding(
                    "client_supabase_service_role",
                    category="secrets",
                    blocker=True,
                    title="Supabase admin (service_role) key shipped to the browser",
                    consequence="Anyone visiting your site can bypass every database permission and read or wipe all user data.",
                    where=f"{rel}:{line}",
                    fix_label="Replace with the public anon key on the client and rotate the service_role key",
                    fix_preview=f"# Never expose service_role JWT in {rel}:{line}; use anon key + Row Level Security.",
                    undoable=False,
                )
            )
            break
    env_match = _PUBLIC_SECRET_ENV_RE.search(text)
    if env_match:
        line = _line_number(text, env_match.start())
        var = env_match.group(0)
        findings.append(
            launch_finding(
                "public_secret_env_prefix",
                category="secrets",
                blocker=True,
                title=f"Secret variable {var} is bundled into the public frontend",
                consequence=f"Variables starting with VITE_/NEXT_PUBLIC_/REACT_APP_ are copied directly into the user's browser, exposing {var}.",
                where=f"{rel}:{line}",
                fix_label="Move this call into a server API route and drop the public prefix",
                fix_preview=f"# Rename {var} on the server without VITE_/NEXT_PUBLIC_ prefix.",
                undoable=False,
            )
        )
    return findings


def _scan_supabase_sql_rules(rel: str, text: str) -> list[dict[str, Any]]:
    if not rel.lower().endswith(".sql"):
        return []
    findings: list[dict[str, Any]] = []
    rls_enabled = {m.group(1).lower() for m in _SQL_ENABLE_RLS_RE.finditer(text)}
    seen_tables: set[str] = set()
    for match in _SQL_CREATE_TABLE_RE.finditer(text):
        table = match.group(1)
        if table.lower() in rls_enabled or table.lower() in seen_tables:
            continue
        seen_tables.add(table.lower())
        line = _line_number(text, match.start())
        findings.append(
            launch_finding(
                f"supabase_rls_missing_{table.lower()}",
                category="database",
                blocker=True,
                title=f"Database table '{table}' is open to the public internet",
                consequence=f"Row Level Security is turned off on '{table}', so any visitor using your site's public key can read or modify every row.",
                where=f"{rel}:{line}",
                fix_label=f"Turn on Row Level Security for '{table}'",
                fix_preview=f'ALTER TABLE public."{table}" ENABLE ROW LEVEL SECURITY;',
                undoable=True,
            )
        )
    for match in _SQL_OPEN_POLICY_RE.finditer(text):
        table, action = match.group(1), match.group(2).upper()
        line = _line_number(text, match.start())
        findings.append(
            launch_finding(
                f"supabase_permissive_policy_{table.lower()}",
                category="database",
                blocker=True,
                title=f"Database policy lets anyone {action.lower()} rows in '{table}'",
                consequence=f"A USING(true) / WITH CHECK(true) policy on '{table}' allows unauthenticated visitors to tamper with other users' data.",
                where=f"{rel}:{line}",
                fix_label=f"Restrict '{table}' policy to signed-in owners (auth.uid())",
                fix_preview=f'-- Replace true with (auth.uid() = user_id) on public."{table}"',
                undoable=True,
            )
        )
    return findings


def _scan_firebase_rules(rel: str, text: str) -> list[dict[str, Any]]:
    name = rel.rsplit("/", 1)[-1].lower()
    if name not in {"firestore.rules", "storage.rules", "database.rules.json"}:
        return []
    findings: list[dict[str, Any]] = []
    if name == "database.rules.json":
        match = _RTDB_OPEN_RE.search(text)
        if match:
            line = _line_number(text, match.start())
            findings.append(
                launch_finding(
                    "firebase_rtdb_public",
                    category="database",
                    blocker=True,
                    title="Firebase Realtime Database is wide open to the public",
                    consequence="Anyone on the internet can read or overwrite your entire Firebase database without signing in.",
                    where=f"{rel}:{line}",
                    fix_label="Require signed-in users in database.rules.json",
                    fix_preview='{ "rules": { ".read": "auth != null", ".write": "auth != null" } }',
                    undoable=True,
                )
            )
        return findings
    match = _FB_OPEN_RULE_RE.search(text) or _FB_TEST_EXPIRY_RE.search(text)
    if match:
        line = _line_number(text, match.start())
        findings.append(
            launch_finding(
                f"firebase_rules_open_{name.replace('.', '_')}",
                category="database",
                blocker=True,
                title=f"Firebase {name} is still in wide-open test mode",
                consequence="Anyone on the internet can read, change, or delete data covered by this rule without logging in.",
                where=f"{rel}:{line}",
                fix_label=f"Lock {name} to authenticated owners",
                fix_preview="allow read, write: if request.auth != null && request.auth.uid == userId;",
                undoable=True,
            )
        )
    return findings


def _scan_jsts_api_and_xss(rel: str, text: str) -> list[dict[str, Any]]:
    low = rel.lower()
    if not low.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs")):
        return []
    findings: list[dict[str, Any]] = []
    if is_launch_client_path(rel) and "auth.admin" in text:
        line = _line_number(text, text.index("auth.admin"))
        findings.append(
            launch_finding(
                "client_supabase_auth_admin",
                category="auth",
                blocker=True,
                title="Admin user-management call placed in browser code",
                consequence="Admin auth operations must run on the server; calling them in browser code requires exposing admin credentials.",
                where=f"{rel}:{line}",
                fix_label="Move supabase.auth.admin call into a server API route",
                fix_preview=f"# Move auth.admin logic out of {rel}:{line} into a server route.",
                undoable=False,
            )
        )
    xss = _DANGEROUS_HTML_RE.search(text)
    if xss and not xss.group(1).strip().startswith(('"', "'")):
        line = _line_number(text, xss.start())
        findings.append(
            launch_finding(
                "react_dangerous_html",
                category="security",
                blocker=False,
                title="Unescaped HTML rendered directly into the page",
                consequence="If this text comes from a user or database, attackers can inject scripts and hijack user accounts.",
                where=f"{rel}:{line}",
                fix_label="Render plain text or sanitize with DOMPurify before inserting HTML",
                fix_preview="dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(content) }}",
                undoable=True,
            )
        )
    if "/api/" in f"/{low}" and low.rsplit("/", 1)[-1].startswith("route."):
        mut = _NEXT_MUTATION_RE.search(text)
        if mut and not _AUTH_GUARD_RE.search(text):
            line = _line_number(text, mut.start())
            findings.append(
                launch_finding(
                    f"next_api_unauth_{mut.group(1).lower()}",
                    category="auth",
                    blocker=False,
                    title=f"API route accepts {mut.group(1)} requests without an obvious login check",
                    consequence="If this endpoint writes to your database or triggers paid APIs, strangers can call it directly without signing in.",
                    where=f"{rel}:{line}",
                    fix_label="Verify the user's session at the top of the handler",
                    fix_preview="const session = await getServerSession(); if (!session) return Response.json({ error: 'Unauthorized' }, { status: 401 });",
                    undoable=True,
                )
            )
    return findings


def scan_launch_file_security(
    rel: str, text: str, *, is_supabase: bool = False
) -> list[dict[str, Any]]:
    """Run deep JS/TS client-bundle secret, Supabase RLS, Firebase rules, and auth checks on one file."""
    findings = _scan_client_bundle_secrets(rel, text)
    if is_supabase:
        findings.extend(_scan_supabase_sql_rules(rel, text))
    findings.extend(_scan_firebase_rules(rel, text))
    findings.extend(_scan_jsts_api_and_xss(rel, text))
    return findings


def _launch_case_findings(case):
    from tempfile import TemporaryDirectory
    from .security_sensors.fast_checks import _launch_section

    if case["sensor"] == "file":
        findings = scan_launch_file_security(
            case["path"], case["text"], is_supabase=True
        )
        return sorted(item["id"] for item in findings)
    if case["sensor"] != "env" or case["path"] not in {
        ".env",
        ".env.local",
        ".env.production",
    }:
        raise ValueError("Unsupported seeded environment fixture")
    with TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / case["path"]).write_text(case["text"], encoding="utf-8")
        (root / ".gitignore").write_text(case["gitignore"], encoding="utf-8")
        section, findings = _launch_section(root)
        if section["state"] != "OK" or section["files_checked"] != 1:
            raise ValueError("Fixture was not fully collected")
        return sorted(item["rule_id"] for item in findings)


def translate_launch_report(
    stack: dict[str, Any],
    findings: list[dict[str, Any]],
    *,
    skipped_files: int = 0,
    live_url: str | None = None,
) -> dict[str, Any]:
    """Translate raw audit signals into a plain-English, zero-jargon Launch Report."""
    blockers = [f for f in findings if f.get("blocker")]
    warnings = [f for f in findings if not f.get("blocker")]
    partial = skipped_files or not stack["source_file_count"]
    verdict, headline = _launch_verdict(blockers, warnings, partial)
    checked = [
        f"Checked {stack['source_file_count']} app and config files for leaked API keys, passwords, and open database rules.",
        f"Checked {len(stack['routes'])} discovered app route(s) and environment variable references.",
    ]
    not_checked = []
    if not live_url:
        not_checked.append(
            "We couldn't click through your live app in a real browser yet because no running preview URL was provided."
        )
    if not stack["has_tests"]:
        not_checked.append(
            "Your app has no automated tests yet — preview and add the generated starter smoke test so future edits don't break pages silently."
        )
    if not stack["source_file_count"]:
        not_checked.append(
            "No app or configuration files were checked. Check the workspace path."
        )
    if skipped_files:
        not_checked.append(
            f"Skipped {skipped_files} input(s) due to size or count limits, links, or unreadable data."
        )
    not_checked.append(
        "We couldn't inspect your live hosting dashboard settings (Vercel/Netlify/Supabase project secrets) from local files alone."
    )
    return {
        "schema": LAUNCH_CHECK_SCHEMA,
        "coverage": "INCOMPLETE" if partial else "OK",
        "skipped_files": skipped_files,
        "verdict": verdict,
        "headline": headline,
        "blocker_count": len(blockers),
        "warning_count": len(warnings),
        "blockers": blockers,
        "warnings": warnings,
        "stack": stack,
        "no_tests_detected": not stack["has_tests"],
        "what_we_checked": checked,
        "what_we_could_not_check": not_checked,
        "authority": {
            "auto_apply": False,
            "workspace_modified": False,
            "publish": False,
            "deploy": False,
        },
    }


def _launch_verdict(blockers, warnings, partial):
    if blockers:
        noun = "blocker" if len(blockers) == 1 else "blockers"
        return "not_ready", f"Not ready to launch — {len(blockers)} {noun}"
    if partial:
        return "review", "Launch Check incomplete — review coverage before launch"
    if warnings:
        noun = "thing" if len(warnings) == 1 else "things"
        return "review", f"Almost ready — {len(warnings)} {noun} to review"
    return "ready", "Ready to launch"
