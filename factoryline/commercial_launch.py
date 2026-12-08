"""Launch-default commercial mode and seat-subject resolution.

Code Factory monetization starts January 2, 2027 (owner decision, December 8,
2026): the full suite is US$12.95 per seat per month via Stripe, and Basic
stays free with 5 proof workflows plus 2 full security scans per person per
calendar month (UTC).

Two behaviours live here so the commercial gate itself stays env-driven:

- Effective mode. ``FACTORY_COMMERCIAL_MODE`` always wins when it is set.
  When it is not set, the mode is derived from the bundled commercial policy:
  ``enforce`` once the policy is active and the launch date has passed, else
  ``off``. ``apply_launch_default_mode`` is called by the ``factory`` entry
  point before dispatch, so the shipped CLI enforces automatically from the
  launch date without any operator flag. Before the launch date it changes
  nothing. Library and test callers that construct ``CommercialGate`` directly
  keep the old behaviour (explicit mode, default ``off``).
- Seat subject. The paid seat belongs to a named human. The subject resolves
  from ``FACTORY_COMMERCIAL_SUBJECT`` first, then the local git user email
  (best effort, so it usually matches the email used at Stripe checkout),
  then the operating-system login name. It is a local label for the free
  tier; a paid seat must match the subject named on its signed entitlement.
"""

from __future__ import annotations

import getpass
import os
import subprocess
from datetime import datetime, timezone
from typing import Any

_MODES = frozenset({"off", "shadow", "enforce"})


def effective_commercial_mode(
    *,
    policy: Any | None = None,
    now: datetime | None = None,
    env: dict[str, str] | None = None,
) -> str:
    """Resolve the commercial mode for this run.

    An explicitly set ``FACTORY_COMMERCIAL_MODE`` wins (normalized; an
    unknown value falls back to ``off``, matching ``commercial_mode``).
    Otherwise the mode follows the bundled policy: ``enforce`` once the
    policy is active and the launch date has passed, ``off`` before that.
    """
    selected = os.environ if env is None else env
    raw = selected.get("FACTORY_COMMERCIAL_MODE")
    if raw is not None and raw.strip():
        mode = raw.strip().lower()
        return mode if mode in _MODES else "off"
    if policy is None:
        from .enterprise_enforcement import default_policy

        policy = default_policy()
    moment = now if now is not None else datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    if policy.activation and moment.date() >= policy.prelaunch_free_until:
        return "enforce"
    return "off"


def apply_launch_default_mode() -> str:
    """Apply the launch-derived mode as an environment default.

    Only sets ``FACTORY_COMMERCIAL_MODE`` when the operator has not set it
    and the derived mode is not ``off``. Returns the mode in effect after
    this call. Safe to call on every CLI invocation: before the launch date
    it changes nothing.
    """
    mode = effective_commercial_mode()
    if mode != "off":
        os.environ.setdefault("FACTORY_COMMERCIAL_MODE", mode)
    return os.environ.get("FACTORY_COMMERCIAL_MODE", "off")


def resolve_commercial_subject(*, env: dict[str, str] | None = None) -> str:
    """Resolve the human seat subject for local metering.

    Order: ``FACTORY_COMMERCIAL_SUBJECT`` (explicit), the local git user
    email (best effort, usually the checkout email), the operating-system
    login name. Never empty: the login name is the last resort.
    """
    selected = os.environ if env is None else env
    explicit = (selected.get("FACTORY_COMMERCIAL_SUBJECT") or "").strip()
    if explicit:
        return explicit
    try:
        proc = subprocess.run(
            ["git", "config", "user.email"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        email = (proc.stdout or "").strip()
        if proc.returncode == 0 and email:
            return email
    except Exception:
        pass
    return getpass.getuser()
