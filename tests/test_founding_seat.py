"""Local founding registrations never authorize paid access."""

import argparse
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from factoryline import cli_enterprise as cli, enterprise_enforcement as policy

NOW = datetime(2026, 12, 23, 9, 6, 39, tzinfo=timezone.utc)


def call(path, cmd="claim", now=NOW):
    return policy.founding_record(cmd, path, now)


def test_local_only(tmp_path, monkeypatch):
    target = tmp_path / "seat.json"
    monkeypatch.setenv("FACTORY_FOUNDING_SEAT", str(target))
    first, code = call(None)
    assert code == 0 and first["state"] == "RECORDED"
    receipt = first["receipt"]
    assert receipt["authority"] == first["authority"] == "none"
    assert receipt["policy_revision"] == policy.DEFAULT_POLICY["revision"]
    assert receipt["claim_deadline"] == policy.DEFAULT_POLICY["prelaunch_free_until"]
    assert receipt["expires_at"] == "2027-12-23T09:06:39+00:00"
    again, code = call(target, now=NOW + timedelta(days=1))
    assert code == 0 and again["state"] == "CURRENT" and again["receipt"] == receipt
    expiry = datetime.fromisoformat(receipt["expires_at"])
    assert call(target, "verify", expiry - timedelta(microseconds=1))[1] == 0
    for cmd in ["claim", "verify", "status"]:
        result, code = call(target, cmd, expiry)
        assert result["state"] == "EXPIRED" and result["receipt"] == receipt
        assert code == (0 if cmd == "status" else 2)


def test_concurrent_registration(tmp_path):
    target = tmp_path / "seat"
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(call, [target] * 4))
    assert sum(r["state"] == "RECORDED" for r, c in results) == 1
    assert all(c == 0 and r["receipt"] == results[0][0]["receipt"] for r, c in results)


@pytest.mark.parametrize(
    "data", [b"unrelated", b"{}", b"[]", b"null", b"x" * 4097, b"\xff"]
)
def test_existing_data_untouched(tmp_path, data):
    target = tmp_path / "seat"
    target.write_bytes(data)
    result, code = call(target)
    assert result["state"] == "INVALID" and code == 2
    assert target.read_bytes() == data and result["receipt"] is None


@pytest.mark.parametrize(
    "key",
    [
        "expires_at",
        "claim_deadline",
        "claimed_at",
        "policy_revision",
        "seat_id",
        "authority",
        "claim_sha256",
    ],
)
def test_edited_record(tmp_path, key):
    path = tmp_path / "seat"
    receipt = call(path)[0]["receipt"]
    receipt[key] = "changed"
    path.write_bytes(policy.canonical_json(receipt))
    assert call(path, "verify")[1] == 2
    assert call(path)[1] == 2
    assert json.loads(path.read_bytes()) == receipt


def test_deadline_and_leap_day(tmp_path):
    path = tmp_path / "seat"
    deadline = datetime.fromisoformat(
        policy.DEFAULT_POLICY["prelaunch_free_until"]
    ).replace(tzinfo=timezone.utc)
    assert call(path, now=deadline)[0]["state"] == "CLOSED"
    assert not path.exists()
    leap = NOW.replace(year=2024, month=2, day=29)
    assert call(path, now=leap)[0]["receipt"]["expires_at"].startswith("2025-02-28")


def test_real_commercial_dispatch(tmp_path, monkeypatch, capsys):
    class Clock:
        @staticmethod
        def now(tz):
            return NOW

    monkeypatch.setattr(cli, "datetime", Clock)
    parser = argparse.ArgumentParser()
    cli.add_commercial_parser(parser.add_subparsers())
    for cmd, expected, state in [
        ("verify", 2, "MISSING"),
        ("status", 0, "MISSING"),
        ("claim", 0, "RECORDED"),
        ("verify", 0, "CURRENT"),
    ]:
        args = parser.parse_args(
            [
                "commercial",
                "founding",
                cmd,
                "--seat-file",
                str(tmp_path / "seat"),
                "--json",
            ]
        )
        assert cli.run_commercial(args) == expected
        result = json.loads(capsys.readouterr().out)
        assert result["state"] == state and result["authority"] == "none"
        assert "No paid access granted" in result["message"]
