from __future__ import annotations

import datetime as _dt
import json as _json

import pytest

from factoryline import the_janitor_core as _janitor
from factoryline.update_notifier import UpdateNotifierError, check_for_update


def _manifest():
    return {
        "schema": "factory.update-manifest.v1",
        "channel": "stable",
        "releases": [
            {
                "version": "0.46.9",
                "released_at": "2026-09-22T00:00:00Z",
                "summary": "Blueprint artifact-chain receipts.",
            },
            {
                "version": "0.46.7",
                "released_at": "2026-09-19T00:00:00Z",
                "summary": "Previous release.",
            },
        ],
    }


def test_update_notice_is_deterministic_and_authority_free() -> None:
    notice = check_for_update("0.46.7", _manifest())

    assert notice["marker"] == "UPDATE_AVAILABLE"

    assert notice["latest_version"] == "0.46.9"

    assert all(value is False for value in notice["authority"].values())

    assert check_for_update("0.46.9", _manifest())["marker"] == "UP_TO_DATE"


def test_update_manifest_rejects_wrong_channel_or_invalid_version() -> None:
    with pytest.raises(UpdateNotifierError, match="channel"):
        check_for_update("0.46.7", {**_manifest(), "channel": "nightly"})

    with pytest.raises(UpdateNotifierError, match="semantic version"):
        check_for_update("latest", _manifest())


# ---------------------------------------------------------------------------
# The Janitor (factoryline.the_janitor_core) — defensive hygiene core tests.
# Appended to this existing module per file-ceiling policy (one new module,
# tests live here). Covers: blame fields, leads-not-findings, sweep
# no-delete-without-flag, 90-day rotation boundary, IR phase order +
# human_required on revoke, receipt stability.
# ---------------------------------------------------------------------------


def _make_repo(tmp_path):
    (tmp_path / "a.py").write_text('token = "ghp_' + "x" * 36 + '"\n', encoding="utf-8")
    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")
    _janitor._run_git(tmp_path, "init")
    _janitor._run_git(tmp_path, "add", "-A")
    _janitor._run_git(
        tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "seed"
    )


def test_janitor_blame_has_core_fields(tmp_path):
    _make_repo(tmp_path)
    result = _janitor.blame(tmp_path)
    assert result["schema"] == "factory.janitor.blame.v1"
    assert isinstance(result["remotes"], list)
    for entry in result["traced"]:
        assert {
            "file",
            "introduced_by",
            "introduced_at",
            "introducing_commit",
            "touch_commits",
        } <= set(entry)


def test_janitor_guard_returns_leads_not_findings(tmp_path):
    _make_repo(tmp_path)
    leads = _janitor.guard(tmp_path)
    assert isinstance(leads, list)
    for lead in leads:
        assert "basis" in lead and lead["basis"]
        assert "kind" in lead
        # Lead shape check: suspicion record carries no verdict field
        assert "severity" not in lead and "verdict" not in lead


def test_janitor_sweep_no_delete_without_flag(tmp_path):
    victim = tmp_path / "stale.pid"
    victim.write_text("123", encoding="utf-8")
    before = victim.read_text()
    _janitor.sweep(tmp_path)  # default: manifest only
    assert victim.exists() and victim.read_text() == before
    manifest = _janitor.sweep(tmp_path)
    assert manifest["deletion_executed"] is False
    assert any(c["path"].endswith("stale.pid") for c in manifest["candidate_files"])
    # explicit flag flips executed bit
    done = _janitor.sweep(tmp_path, execute=True)
    assert done["deletion_executed"] is True
    assert not victim.exists()


def test_janitor_rotation_90day_boundary():
    now = _dt.datetime(2026, 12, 6, 12, 0, 0)
    keys = [
        {
            "identity": "edge-89d",
            "created": "2026-09-08T12:00:00",
            "source": "t",
        },  # 89 days -> HOLD
        {
            "identity": "edge-90d",
            "created": "2026-09-07T12:00:00",
            "source": "t",
        },  # 90 days -> ROTATE
        {"identity": "no-date", "created": None, "source": "t"},
    ]
    out = _janitor.rotation_check(keys, now)
    by_id = {r["identity"]: r for r in out}
    assert by_id["edge-89d"]["recommendation"] == "HOLD"
    assert by_id["edge-89d"]["within_policy"] is True
    assert by_id["edge-90d"]["recommendation"] == "ROTATE"
    assert by_id["edge-90d"]["within_policy"] is False
    assert by_id["no-date"]["recommendation"] == "UNKNOWN_AGE"


def test_janitor_ir_phase_order_and_human_revoke():
    plan = _janitor.ir_phases({"leads": [1, 2], "severity": "HIGH"})
    orders = [p["order"] for p in plan]
    names = [p["name"] for p in plan]
    assert orders == sorted(orders) == [1, 2, 3, 4]
    assert names == ["guard", "revoke", "sweep", "rotate"]
    revoke = next(p for p in plan if p["name"] == "revoke")
    assert revoke["human_required"] is True and revoke["reversible"] is False
    others = [p for p in plan if p["name"] != "revoke"]
    assert all(not p["human_required"] for p in others)


def test_janitor_receipt_payload_stable_and_signable():
    obj = {"b": 2, "a": [1, 3]}
    r1 = _janitor.receipt_payload(obj)
    r2 = _janitor.receipt_payload(obj)
    assert r1["payload_digest"] == r2["payload_digest"]
    # canonical form must parse back
    _json.loads(r1["signable_input"])
    assert r1["schema"] == "factory.janitor.receipt.v1"


def test_janitor_guard_respects_validator_shapes(tmp_path):
    # code ABOUT keys (validators) must not become leads
    p = tmp_path / "validator.py"
    p.write_text(
        'assert blob.contains("-----BEGIN PRIVATE KEY-----")\n', encoding="utf-8"
    )
    _janitor._run_git(tmp_path, "add", "-A")
    _janitor._run_git(
        tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "v"
    )
    assert _janitor.guard(tmp_path) == []
