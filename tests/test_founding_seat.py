"""Tests for the founding-seat claim (`factory commercial founding claim`)."""

from __future__ import annotations

import json
from datetime import date, datetime, timezone
from types import SimpleNamespace

import pytest

from factoryline import founding_seat
from factoryline.enterprise_enforcement import DEFAULT_POLICY, parse_policy


def test_claim_writes_a_verifiable_local_receipt(tmp_path):
    target = tmp_path / "founding-seat.json"
    result = founding_seat.claim(target)
    assert result["action"] == "claimed"
    assert result["state"] == "ACTIVE"
    assert target.is_file()

    receipt = json.loads(target.read_text(encoding="utf-8"))
    assert receipt["schema"] == founding_seat.SCHEMA
    assert receipt["seat_id"].startswith("fnd-")
    assert receipt["claim_sha256"] == founding_seat._digest(receipt)
    assert founding_seat.verify(target)["state"] == "ACTIVE"


def test_claim_dates_come_from_the_shipped_policy(tmp_path):
    facts = founding_seat.policy_facts()
    policy = parse_policy(DEFAULT_POLICY)
    assert facts["claim_deadline"] == policy.prelaunch_free_until.isoformat()
    assert facts["policy_revision"] == DEFAULT_POLICY["revision"]

    result = founding_seat.claim(tmp_path / "seat.json")
    assert result["receipt"]["claim_deadline"] == facts["claim_deadline"]
    assert result["receipt"]["policy_revision"] == facts["policy_revision"]


def test_claim_gives_twelve_months_and_never_restarts(tmp_path):
    target = tmp_path / "seat.json"
    first = founding_seat.claim(target, now=datetime(2026, 12, 23, tzinfo=timezone.utc))
    assert first["receipt"]["free_until"] == "2027-12-23"

    second = founding_seat.claim(target, now=datetime(2027, 1, 20, tzinfo=timezone.utc))
    assert second["action"] == "already-claimed"
    assert second["receipt"]["seat_id"] == first["receipt"]["seat_id"]
    assert second["receipt"]["free_until"] == first["receipt"]["free_until"]


def test_claim_refuses_after_the_deadline(tmp_path):
    deadline = date.fromisoformat(founding_seat.policy_facts()["claim_deadline"])
    late = datetime(deadline.year, deadline.month, deadline.day, tzinfo=timezone.utc)
    with pytest.raises(founding_seat.FoundingSeatError, match="closed"):
        founding_seat.claim(tmp_path / "seat.json", now=late)


def test_tampered_receipt_is_reported_and_not_replaced(tmp_path):
    target = tmp_path / "seat.json"
    founding_seat.claim(target)
    receipt = json.loads(target.read_text(encoding="utf-8"))
    receipt["free_until"] = "2030-01-01"
    target.write_text(json.dumps(receipt), encoding="utf-8")

    assert founding_seat.verify(target)["state"] == "TAMPERED"
    with pytest.raises(founding_seat.FoundingSeatError, match="move it aside"):
        founding_seat.claim(target)


def test_missing_receipt_is_not_an_error(tmp_path):
    result = founding_seat.verify(tmp_path / "nothing.json")
    assert result["state"] == "MISSING"
    assert result["receipt"] is None


def test_expired_receipt_stays_readable(tmp_path):
    target = tmp_path / "seat.json"
    founding_seat.claim(target, now=datetime(2026, 12, 23, tzinfo=timezone.utc))
    receipt = json.loads(target.read_text(encoding="utf-8"))
    receipt["free_until"] = "2000-01-01"
    receipt["claim_sha256"] = founding_seat._digest(receipt)
    target.write_text(json.dumps(receipt), encoding="utf-8")

    result = founding_seat.verify(target)
    assert result["state"] == "EXPIRED"
    assert founding_seat.claim(target)["action"] == "already-claimed"


def test_leap_day_claim_lands_on_a_real_date():
    assert founding_seat._plus_months(date(2028, 2, 29), 12) == date(2029, 2, 28)


def test_seat_file_can_come_from_the_environment(tmp_path, monkeypatch):
    target = tmp_path / "elsewhere.json"
    monkeypatch.setenv(founding_seat.ENV_OVERRIDE, str(target))
    assert founding_seat.seat_path() == target


def test_cli_claim_prints_one_receipt(tmp_path, capsys):
    args = SimpleNamespace(
        founding_cmd="claim",
        seat_file=str(tmp_path / "seat.json"),
        json=True,
    )
    assert founding_seat.run_founding(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == "ACTIVE"
    assert payload["receipt"]["schema"] == founding_seat.SCHEMA


def test_cli_text_says_what_it_does_not_grant(tmp_path, capsys):
    args = SimpleNamespace(
        founding_cmd="claim", seat_file=str(tmp_path / "seat.json"), json=False
    )
    founding_seat.run_founding(args)
    text = capsys.readouterr().out
    assert "Founding seat claimed." in text
    assert "not an account, a licence key, a card or an email" in text
    assert "twelve months" in text
