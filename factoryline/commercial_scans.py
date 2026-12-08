"""Metered full-security-scan admissions for the Basic free tier.

Counting units (owner decision, December 8, 2026; policy revision
``2026-12-08-stripe-launch``):

- ``workflow`` — one Proof Agent run (``execute_proof_agent``) that reaches a
  terminal result. Basic: 5 per person per UTC calendar month. Paid seat:
  100 per month. Each workflow includes 2 repair reruns for the same change
  within 7 days (existing semantics).
- ``scan`` — one ``factory scan`` invocation that executes analysis (deep or
  ``--static-only``, workspace or ``--staged``, any output format). Basic: 2
  per person per UTC calendar month. Paid seat: 100 per month. A scan that
  completes — even with blocking findings or an incomplete verdict — counts
  once. A scan that fails with a tool error, and a rejected start, never
  counts. Interface-only invocations (``--output-contract``,
  ``--pre-commit-config``) run no analysis and are never counted.
- ``first-proof`` is deliberately unmetered: it is the free top-of-funnel
  check (one mutation against one test), not a complete proof workflow.
- Reading and exporting results is always free.

Scans are metered in a separate ledger (``~/.factoryline/commercial/scans``)
from proof workflows (``~/.factoryline/commercial``), because the ledger is
a single-unit counter. The scan policy is the bundled policy with the
workflow allowances replaced by the policy's own scan allowances
(``free_monthly_scans`` / ``paid_monthly_scans``).

The ledger is soft local enforcement: a determined user can reset it
(``factory commercial reset --yes`` clears both ledgers; it is explicit and
visible). The paid seat itself is not forgeable — it is a signed DSSE
Ed25519 entitlement issued by the entitlement service — but usage counts
are local until a hosted metering service exists.
"""

from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .enterprise_enforcement import (
    CommercialAdmissionError,
    CommercialGate,
    Policy,
    default_home,
    load_configured_policy,
)
from .enterprise_ops import UsageLedger


SCAN_LEDGER_SUBDIR = "scans"


def scan_policy(policy: Policy | None = None) -> Policy:
    """The scan policy: bundled policy with scan allowances in place.

    The scan limits are policy fields (``free_monthly_scans`` /
    ``paid_monthly_scans``), read from the same policy document as the
    workflow limits (the bundled policy, or ``FACTORY_COMMERCIAL_POLICY``
    when set). The derived policy reuses the workflow allowance
    slots because the gate and ledger are single-unit counters; the scan
    ledger is separate, so the two units never mix.
    """
    base = policy if policy is not None else load_configured_policy()
    return replace(
        base,
        free_monthly_workflows=base.free_monthly_scans,
        paid_monthly_workflows=base.paid_monthly_scans,
        repair_reruns_per_workflow=0,
    )


def scan_home(home: str | Path | None = None) -> Path:
    """The scan ledger home (a subdir of the commercial home)."""
    base = Path(home) if home is not None else default_home()
    return base / SCAN_LEDGER_SUBDIR


def _scan_gate(*, mode: str) -> CommercialGate:
    return CommercialGate(
        policy=scan_policy(),
        ledger=UsageLedger(scan_home()),
        home=default_home(),
        mode=mode,
    )


def _scan_message(reason: str) -> str:
    """Render a workflow-worded refusal reason for a scan refusal."""
    return reason.replace("workflows", "full security scans").replace(
        "workflow", "full security scan"
    )


def scan_workflow_id(*, root: Path, staged: bool, deep: bool, period: str) -> str:
    """Stable scan identity for idempotency: same scan retried replays."""
    raw = f"{period}|{root}|staged={staged}|deep={deep}".encode("utf-8")
    return f"scan:{hashlib.sha256(raw).hexdigest()[:16]}"


def scan_idempotency_key(*, root: Path, staged: bool, deep: bool, period: str) -> str:
    """Idempotency key for one scan shape on one workspace in one period.

    A retry of the same scan in the same UTC calendar month replays under
    one reservation instead of consuming another scan. The period is part
    of the key on purpose: the ledger replays idempotency keys across
    periods, so a key without the period would let one January scan cover
    every later month.
    """
    raw = f"{period}|{root}|staged={staged}|deep={deep}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def admit_scan(
    *,
    subject: str,
    root: Path,
    staged: bool,
    deep: bool,
    version: str,
    now: datetime | None = None,
) -> Any | None:
    """Admit one full security scan, or return None when metering is off.

    Returns the admission (with a reservation in enforce mode) or None when
    the commercial gate is disabled. Raises ``CommercialAdmissionError`` on
    ``UPGRADE_REQUIRED`` / ``ENTITLEMENT_INVALID``; the refusal message is
    worded for scans. Callers refuse the start before any analysis runs.
    """
    from .commercial_launch import effective_commercial_mode
    from .enterprise_ops import period_for

    moment = now if now is not None else datetime.now(timezone.utc)
    mode = effective_commercial_mode(now=moment)
    if mode == "off":
        return None
    period = period_for(moment)
    gate = _scan_gate(mode=mode)
    try:
        return gate.admit(
            subject=subject,
            workflow_id=scan_workflow_id(root=root, staged=staged, deep=deep, period=period),
            idempotency_key=scan_idempotency_key(root=root, staged=staged, deep=deep, period=period),
            binding={
                "scan_root": str(root),
                "staged": staged,
                "deep": deep,
            },
            version=version,
            now=moment,
        )
    except CommercialAdmissionError as exc:
        decision = exc.decision
        if decision is not None:
            decision = replace(decision, reason=_scan_message(decision.reason))
        raise CommercialAdmissionError(
            exc.code, _scan_message(exc.message), decision
        ) from exc


def settle_scan(admission: Any | None, *, outcome: str) -> None:
    """Settle a scan admission at its terminal result; never raises.

    ``completed`` counts against the allowance; ``tool_error`` and
    ``rejected`` release the reservation. Never call this mid-scan.
    """
    if admission is None:
        return
    try:
        gate = _scan_gate(mode="enforce")
        gate.settle(admission, outcome=outcome, now=datetime.now(timezone.utc))
    except Exception:
        pass
