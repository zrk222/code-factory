"""Claim and verify a local founding seat before metering starts.

A founding claim is deliberately small: no checkout, no account, no email. It
writes one hash-bound JSON receipt on the machine that claimed it, using the
dates from the commercial policy that shipped in this build. A later licence
check can read that receipt and honour the free year; nothing here charges
anyone or grants anything on its own.
"""

from __future__ import annotations

import json
import os
import platform
import secrets
from datetime import date, datetime, timezone
from importlib import metadata
from pathlib import Path

from . import compat_sha

SCHEMA = "factory.founding-seat.v1"
SEAT_FILENAME = "founding-seat.json"
ENV_OVERRIDE = "FACTORY_FOUNDING_SEAT"
FREE_MONTHS = 12


class FoundingSeatError(ValueError):
    """A claim that cannot be recorded, with a plain-language reason."""


def seat_path(override: str | Path | None = None) -> Path:
    """Where the claim lives: one file per user, never inside the project."""
    if override:
        return Path(override).expanduser()
    env = os.environ.get(ENV_OVERRIDE)
    if env:
        return Path(env).expanduser()
    return Path.home() / ".factoryline" / SEAT_FILENAME


def package_version() -> str:
    try:
        return metadata.version("factoryline-code-factory")
    except metadata.PackageNotFoundError:
        return "unknown"


def policy_facts() -> dict:
    """Dates and prices straight from the commercial policy in this build."""
    from .enterprise_enforcement import (
        DEFAULT_POLICY,
        commercial_policy_revision,
        parse_policy,
    )

    policy = parse_policy(DEFAULT_POLICY)
    return {
        "claim_deadline": policy.prelaunch_free_until.isoformat(),
        "price_effective_from": policy.price_effective_from.isoformat(),
        "currency": policy.currency,
        "seat_monthly": policy.seat_monthly_price,
        "seat_annual": policy.seat_annual_price,
        "policy_revision": commercial_policy_revision(DEFAULT_POLICY),
    }


def _utc(now: datetime | None) -> datetime:
    moment = now or datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc) if moment.tzinfo else moment.replace(
        tzinfo=timezone.utc
    )


def _plus_months(day: date, months: int) -> date:
    month = day.month - 1 + months
    year = day.year + month // 12
    month = month % 12 + 1
    for candidate in (day.day, 30, 29, 28):
        try:
            return date(year, month, min(candidate, day.day))
        except ValueError:
            continue
    return date(year, month, 28)


def _digest(receipt: dict) -> str:
    body = {key: value for key, value in receipt.items() if key != "claim_sha256"}
    return compat_sha(body)


def _read(path: Path) -> dict | None:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return raw if isinstance(raw, dict) else None


def verify(path: str | Path | None = None) -> dict:
    """Read the receipt and say plainly whether it still holds."""
    target = seat_path(path)
    receipt = _read(target)
    if receipt is None:
        return {
            "schema": SCHEMA,
            "state": "MISSING",
            "path": str(target),
            "receipt": None,
        }
    if receipt.get("schema") != SCHEMA or not receipt.get("claim_sha256"):
        return {
            "schema": SCHEMA,
            "state": "INVALID",
            "path": str(target),
            "receipt": receipt,
            "reason": "not a founding-seat receipt",
        }
    if _digest(receipt) != receipt["claim_sha256"]:
        return {
            "schema": SCHEMA,
            "state": "TAMPERED",
            "path": str(target),
            "receipt": receipt,
            "reason": "the receipt changed after it was written",
        }
    free_until = date.fromisoformat(str(receipt["free_until"]))
    state = "ACTIVE" if date.today() <= free_until else "EXPIRED"
    return {
        "schema": SCHEMA,
        "state": state,
        "path": str(target),
        "receipt": receipt,
    }


def claim(
    path: str | Path | None = None,
    *,
    now: datetime | None = None,
    facts: dict | None = None,
) -> dict:
    """Write the founding-seat receipt once, and never silently extend it."""
    target = seat_path(path)
    moment = _utc(now)
    facts = facts or policy_facts()
    deadline = date.fromisoformat(facts["claim_deadline"])
    existing = verify(target)
    if existing["state"] in ("ACTIVE", "EXPIRED"):
        return {**existing, "action": "already-claimed"}
    if existing["state"] in ("INVALID", "TAMPERED"):
        raise FoundingSeatError(
            f"{target} exists but is not a founding-seat receipt this build can "
            "honour; move it aside and claim again"
        )
    if moment.date() >= deadline:
        raise FoundingSeatError(
            f"founding claims closed on {deadline.isoformat()}; metering starts that day"
        )
    receipt = {
        "schema": SCHEMA,
        "seat_id": "fnd-" + secrets.token_hex(16),
        "claimed_at": moment.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "claim_deadline": facts["claim_deadline"],
        "free_until": _plus_months(moment.date(), FREE_MONTHS).isoformat(),
        "policy_revision": facts["policy_revision"],
        "package_version": package_version(),
        "platform": platform.system(),
        "entitlement": (
            "one named seat on the paid plan, free for twelve months from claimed_at"
        ),
    }
    receipt["claim_sha256"] = _digest(receipt)
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = target.with_name(target.name + ".tmp")
    staging.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(staging, target)
    return {
        "schema": SCHEMA,
        "state": "ACTIVE",
        "action": "claimed",
        "path": str(target),
        "receipt": receipt,
    }


def _money(amount: float, currency: str) -> str:
    symbol = {"USD": "$", "EUR": "€", "GBP": "£"}.get(currency, currency + " ")
    return f"{symbol}{amount:,.2f}"


def render_claim(result: dict, facts: dict) -> str:
    receipt = result["receipt"]
    money = _money(facts["seat_monthly"], facts["currency"])
    annual = _money(facts["seat_annual"], facts["currency"])
    lines = [
        "Founding seat claimed.",
        "",
        f"  Seat        {receipt['seat_id']}",
        f"  Claimed     {receipt['claimed_at'][:10]} (before metering starts on {facts['claim_deadline']})",
        f"  Free until  {receipt['free_until']} (twelve months)",
        f"  Receipt     {result['path']}",
        "",
        "What this entitles you to: one named seat, free for twelve months from the",
        f"claim date, on the paid plan that starts metering on {facts['claim_deadline']}",
        f"({money} a month or {annual} a year). Nothing is charged and there is no checkout.",
        "",
        "What it does not do: it is not an account, a licence key, a card or an email",
        "signup. The receipt is a local file, so a licence check can honour it only",
        "where that file is. It covers one person, it does not transfer to another",
        f"person, and it ends on {receipt['free_until']}.",
        "",
        "Keep the file if you change machines, and do not edit it: the claim digest",
        "covers every field.",
    ]
    if result["action"] == "already-claimed":
        lines[0] = "Founding seat already claimed."
        lines.insert(1, "")
        lines.insert(
            2,
            "This machine already holds a claim, so nothing changed and the free year"
            " was not restarted.",
        )
    return "\n".join(lines)


def render_status(result: dict, facts: dict) -> str:
    receipt = result.get("receipt") or {}
    state = result["state"]
    if state == "MISSING":
        return (
            f"No founding seat claimed on this machine ({result['path']}).\n"
            f"Claim before {facts['claim_deadline']} with: factory commercial founding claim"
        )
    head = {
        "ACTIVE": "Founding seat active.",
        "EXPIRED": "Founding seat expired.",
        "TAMPERED": "Founding seat receipt changed after it was written.",
        "INVALID": "Founding seat receipt is not one this build can honour.",
    }.get(state, f"Founding seat {state.lower()}.")
    lines = [
        head,
        "",
        f"  Seat        {receipt.get('seat_id', '?')}",
        f"  Claimed     {str(receipt.get('claimed_at', '?'))[:10]}",
        f"  Free until  {receipt.get('free_until', '?')}",
        f"  Receipt     {result['path']}",
    ]
    if result.get("reason"):
        lines += ["", f"  {result['reason']}"]
    return "\n".join(lines)


def run_founding(args) -> int:
    """Entry point for `factory commercial founding ...`."""
    command = getattr(args, "founding_cmd", "status") or "status"
    facts = policy_facts()
    try:
        if command == "claim":
            result = claim(getattr(args, "seat_file", None), facts=facts)
            text = render_claim(result, facts)
        else:
            result = verify(getattr(args, "seat_file", None))
            text = render_status(result, facts)
    except FoundingSeatError as exc:
        print(f"code-factory: {exc}")
        return 2
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(text)
    return 0 if result["state"] in ("ACTIVE", "EXPIRED", "MISSING") else 2
