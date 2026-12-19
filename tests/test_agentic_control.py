from __future__ import annotations

import subprocess
import json
import hashlib
from pathlib import Path

import pytest
from factoryline.cli import main
from factoryline.agentic_control import (
    AgenticControlError,
    audit_model_route_policy,
    audit_a2a_agent_card,
    agentic_control_projection,
    build_extended_assurance_receipt,
    compare_agentic_control_drift,
    compile_reusable_workflow,
    create_route_trace,
    create_sandbox_boundary,
    create_typed_handoff,
    load_cookbook_recipe,
    list_cookbook_recipes,
    new_swimlane_event,
    route_model,
    verify_model_route,
    verify_model_route_policy_audit,
    verify_route_trace,
    verify_reusable_workflow,
    verify_sandbox_boundary,
    verify_swimlane,
    verify_typed_handoff,
    verify_extended_assurance_receipt,
    verify_agentic_control_drift,
    create_capability_registry,
    verify_capability_registry,
    create_task_card,
    transition_task_card,
    verify_task_card,
    project_task_board,
    verify_task_board,
    bind_task_card_handoff,
    verify_task_card_handoff,
    align_candidate_to_task,
    candidate_digest_for_paths,
    verify_candidate_alignment,
    create_task_evidence,
    verify_task_evidence,
    complete_task_with_evidence,
    SENIOR_CONTROL_SLICES,
    build_senior_control_bundle,
    verify_senior_control_bundle,
    create_orchestrator_plan,
    verify_orchestrator_plan,
)


def _coordinator_identity(nonce="a" * 32, pid=123):
    return dict(
        pid=pid,
        creation="boot:123",
        runtime_sha256="b" * 64,
        session_nonce=nonce,
        workspace_sha256="c" * 64,
    )


def test_coordinator_store_admission_and_immutable_binding(tmp_path):
    from factoryline.agentic_control import CoordinatorRequestStore

    store = CoordinatorRequestStore(tmp_path)
    nonce, request, seal, run = "a" * 32, "d" * 32, "e" * 64, "f" * 32
    owner = _coordinator_identity()
    store.acquire(owner, 300, 10)
    assert store.admit(nonce, request, seal, owner)["created"] is True
    assert store.admit(nonce, request, seal, owner)["created"] is False
    with pytest.raises(AgenticControlError):
        store.admit(nonce, request, seal, _coordinator_identity(pid=124))
    with pytest.raises(AgenticControlError):
        store.admit(nonce, request, "0" * 64, owner)
    worker = _coordinator_identity(pid=456)
    bound = store.bind(nonce, request, seal, run, worker)
    assert store.bind(nonce, request, seal, run, worker) == bound
    for other_run in ("0" * 32, "f" * 64):
        with pytest.raises(AgenticControlError):
            store.bind(nonce, request, seal, other_run, worker)
    with pytest.raises(AgenticControlError):
        store.bind(nonce, request, seal, run, owner)
    assert (
        store.finish(nonce, request, seal, run, "COMPLETE", True)["state"] == "COMPLETE"
    )
    with pytest.raises(AgenticControlError):
        store.finish(nonce, request, seal, run, "INCOMPLETE", False)
    other = "1" * 32
    store.release(owner)
    store.acquire(_coordinator_identity(other), 300, 10)
    assert store.admit(other, request, seal, _coordinator_identity(other))["created"]
    assert store.read(other, request)["run_id"] is None
    assert store.read(nonce, request)["run_id"] == run


def test_coordinator_store_corruption_and_concurrent_admission(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from factoryline.agentic_control import CoordinatorRequestStore

    store = CoordinatorRequestStore(tmp_path)
    args = ("a" * 32, "d" * 32, "e" * 64, _coordinator_identity())
    store.acquire(args[3], 300, 10)

    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(lambda _: store.admit(*args), range(8)))
    assert sum(row["created"] for row in rows) == 1
    assert all(row["request_sha256"] == args[2] for row in rows)
    assert (
        store.path == tmp_path / ".factory/deep-runs/requests/coordinator-metadata.json"
    )
    with store._connect() as db:
        db[args[0] + ":" + args[1]][0] = "{}"
    with pytest.raises(AgenticControlError, match="metadata hash differs"):
        store.read(args[0], args[1])


def test_coordinator_store_serializes_metadata_path_validation(tmp_path, monkeypatch):
    from factoryline.agentic_control import CoordinatorRequestStore

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    original = store._paths
    lock_observations = []

    def checked_paths():
        lock_observations.append(store._metadata_lock._is_owned())
        original()

    monkeypatch.setattr(store, "_paths", checked_paths)
    lease = store.acquire(owner, 300, 10)
    store._lease_cache = None
    assert store.check_owner(owner, 20) == lease
    assert lock_observations and all(lock_observations)


def _absent_only(*dead):
    return lambda pid, creation: pid in dead


def test_coordinator_store_launch_identity_binds_the_worker(tmp_path):
    from factoryline.agentic_control import CoordinatorRequestStore

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    nonce, request, seal = "a" * 32, "d" * 32, "e" * 64
    store.acquire(owner, 300, 10)
    store.admit(nonce, request, seal, owner)
    launch = {"pid": 456, "creation": "boot:123"}
    assert store.launched(nonce, request, seal, launch)["launch_identity"] == launch
    assert store.launched(nonce, request, seal, launch)["launch_identity"] == launch
    for bad in (
        {"pid": 457, "creation": "boot:123"},
        {"pid": 456},
        {"pid": True, "creation": "x"},
        {"pid": 456, "creation": ""},
    ):
        with pytest.raises(AgenticControlError):
            store.launched(nonce, request, seal, bad)
    with pytest.raises(AgenticControlError, match="launched child"):
        store.bind(nonce, request, seal, "f" * 32, _coordinator_identity(pid=457))
    bound = store.bind(nonce, request, seal, "f" * 32, _coordinator_identity(pid=456))
    assert bound["state"] == "RUNNING" and bound["launch_identity"] == launch
    with pytest.raises(AgenticControlError, match="immutable"):
        store.launched(nonce, request, seal, {"pid": 9, "creation": "boot:9"})


@pytest.mark.parametrize(
    "dead,child",
    [
        ((), None),
        ((123,), None),
        ((123,), "launch"),
        ((123, 456), "launch"),
        ((123,), "worker"),
        ((123, 456), "worker"),
    ],
)
def test_coordinator_restart_keeps_unconfirmed_history_blocking(tmp_path, dead, child):
    from factoryline.agentic_control import CoordinatorRequestStore

    old, new = _coordinator_identity(), _coordinator_identity("1" * 32, pid=789)
    store = CoordinatorRequestStore(tmp_path, process_absent=_absent_only(*dead))
    store.acquire(old, 1, 10)
    store.admit("a" * 32, "d" * 32, "e" * 64, old)
    if child is not None:
        store.launched("a" * 32, "d" * 32, "e" * 64, {"pid": 456, "creation": "c"})
    if child == "worker":
        worker = _coordinator_identity(pid=456) | {"creation": "c"}
        store.bind("a" * 32, "d" * 32, "e" * 64, "f" * 32, worker)
    result = store.reconcile_expired(11)
    assert result["reconciled"] == 1
    assert result["retired_lease"] is (123 in dead)
    if 123 not in dead:
        with pytest.raises(AgenticControlError) as error:
            store.acquire(new, 300, 12)
        assert error.value.code == "E_COORDINATOR_OWNER"
        return
    store.acquire(new, 300, 12)
    row = store.read("a" * 32, "d" * 32)
    assert row["state"] == "INCOMPLETE" and row["cleanup_confirmed"] is False
    with pytest.raises(AgenticControlError) as error:
        store.admit("1" * 32, "2" * 32, "e" * 64, new)
    assert error.value.code == "E_COORDINATOR_BUSY"
    assert store.read("a" * 32, "d" * 32) == row


def test_coordinator_restart_retires_expired_lease_without_request_history(tmp_path):
    from factoryline.agentic_control import CoordinatorRequestStore

    old = _coordinator_identity()
    new = _coordinator_identity("1" * 32, pid=789)
    store = CoordinatorRequestStore(tmp_path, process_absent=_absent_only(123))
    store.acquire(old, 1, 10)
    result = store.reconcile_expired(11)
    assert result["observed"] == 0 and result["retired_lease"] is True
    store.acquire(new, 300, 12)
    with store._connect() as db:
        assert set(db) == {"lease"}


def test_coordinator_legacy_row_hash_validates_without_rewriting(tmp_path):
    from factoryline.agentic_control import CoordinatorRequestStore

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    nonce, request, seal = "a" * 32, "d" * 32, "e" * 64
    store.acquire(owner, 300, 10)
    current = store.admit(nonce, request, seal, owner)
    legacy = {key: value for key, value in current.items() if key != "created"}
    legacy.pop("launch_identity")
    key = nonce + ":" + request
    with store._connect() as db:
        store._save(db, key, legacy)
    stored_before = store.path.read_bytes()

    observed = store.read(nonce, request)
    assert observed["launch_identity"] is None
    assert observed["cleanup_confirmed"] is None
    assert store.reconcile_expired(11)["reconciled"] == 0
    assert store.path.read_bytes() == stored_before

    # A genuine state transition writes a new-schema row with its own valid hash.
    store.reconcile_expired(311)
    raw = json.loads(store.path.read_text(encoding="utf-8"))
    encoded, seal_hash = raw["rows"][key]
    upgraded = json.loads(encoded)
    from factoryline.agentic_control import _sha

    assert upgraded["launch_identity"] is None
    assert upgraded["cleanup_confirmed"] is False
    assert seal_hash == _sha(upgraded)
    assert store.read(nonce, request)["cleanup_confirmed"] is False


def test_coordinator_live_owner_keeps_expired_lease_and_history(tmp_path):
    import os
    from factoryline.agentic_control import CoordinatorRequestStore
    from factoryline.assembly_process import (
        _process_creation_identity,
        _process_identity_absent,
    )

    creation = _process_creation_identity(os.getpid())
    if creation is None:
        pytest.skip("native process identity unsupported")
    owner = _coordinator_identity() | {"pid": os.getpid(), "creation": creation}
    store = CoordinatorRequestStore(tmp_path, process_absent=_process_identity_absent)
    store.acquire(owner, 1, 10)
    store.admit("a" * 32, "d" * 32, "e" * 64, owner)
    assert store.reconcile_expired(11)["retired_lease"] is False
    with pytest.raises(AgenticControlError) as error:
        store.acquire(_coordinator_identity("1" * 32, pid=789), 300, 12)
    assert error.value.code == "E_COORDINATOR_OWNER"


def test_coordinator_cached_lease_detects_any_ledger_byte_change(tmp_path):
    from factoryline.agentic_control import CoordinatorRequestStore
    from factoryline.deep_audit_io import read_run_json, write_run_json

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    store.acquire(owner, 300, 10)
    calls = []
    original = store._connect
    store._connect = lambda: calls.append(1) or original()
    for _ in range(20):
        assert store.check_owner(owner, 11)["expires_monotonic"] == 310
    assert calls == []
    snapshot = read_run_json(store.path.parent, store.path.name)
    del snapshot["rows"]["lease"]
    write_run_json(store.path.parent, store.path.name, snapshot)
    with pytest.raises(AgenticControlError, match="exact current owner"):
        store.check_owner(owner, 11)
    assert calls == [1]
    assert store._cached_lease() == (True, None)


def test_coordinator_new_session_compacts_settled_history(tmp_path):
    from factoryline.agentic_control import CoordinatorRequestStore

    store = CoordinatorRequestStore(tmp_path, process_absent=_absent_only(123))
    store.HISTORY_ROWS = 3
    old = _coordinator_identity()
    store.acquire(old, 300, 10)
    for index in range(5):
        request = f"{index:032x}"
        store.admit("a" * 32, request, "e" * 64, old)
        store.abandon("a" * 32, request, "e" * 64, True)
    store.release(old)
    new = _coordinator_identity("1" * 32, pid=789)
    store.acquire(new, 300, 10)
    with store._connect() as db:
        assert set(db) == {"lease"}
    store.release(new)
    again = _coordinator_identity("2" * 32, pid=790)
    store.acquire(again, 300, 10)
    store.admit("2" * 32, "d" * 32, "e" * 64, again)
    with store._connect() as db:
        assert len(db) == 2


def test_coordinator_compaction_never_drops_unconfirmed_cleanup(tmp_path):
    from factoryline.agentic_control import CoordinatorRequestStore

    store = CoordinatorRequestStore(tmp_path, process_absent=_absent_only(123, 456))
    store.HISTORY_ROWS = 1
    old = _coordinator_identity()
    store.acquire(old, 300, 10)
    unconfirmed = store.admit("a" * 32, "d" * 32, "e" * 64, old)
    store.abandon("a" * 32, "d" * 32, "e" * 64, False)
    settled = dict(
        {key: value for key, value in unconfirmed.items() if key != "created"},
        session_nonce="2" * 32,
        request_id="3" * 32,
        owner_identity=_coordinator_identity("2" * 32),
        state="INCOMPLETE",
        cleanup_confirmed=True,
    )
    unconfirmed_key = "a" * 32 + ":" + "d" * 32
    settled_key = "2" * 32 + ":" + "3" * 32
    with store._connect() as db:
        store._save(db, settled_key, settled)
    store.release(old)

    new = _coordinator_identity("1" * 32, pid=789)
    store.acquire(new, 300, 12)
    with store._connect() as db:
        assert unconfirmed_key in db
        assert settled_key not in db
    with pytest.raises(AgenticControlError) as error:
        store.admit("1" * 32, "4" * 32, "e" * 64, new)
    assert error.value.code == "E_COORDINATOR_BUSY"


def test_coordinator_store_rejects_copied_rows_and_changed_lease(tmp_path):
    from factoryline.agentic_control import CoordinatorRequestStore

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    store.acquire(owner, 300, 10)
    store.admit("a" * 32, "d" * 32, "e" * 64, owner)
    copied = "a" * 32 + ":" + "0" * 32
    with store._connect() as db:
        db[copied] = list(db["a" * 32 + ":" + "d" * 32])
    with pytest.raises(AgenticControlError, match="key binding"):
        store.read("a" * 32, "0" * 32)
    from factoryline.deep_audit_io import read_run_json, write_run_json

    snapshot = read_run_json(store.path.parent, store.path.name)
    del snapshot["rows"][copied]
    write_run_json(store.path.parent, store.path.name, snapshot)
    store.acquire(owner, 300, 10)
    assert store.check_owner(owner, 11)["expires_monotonic"] == 310
    for clock in (float("nan"), float("inf"), 10**400, True, -1):
        with pytest.raises(AgenticControlError):
            store.check_owner(owner, clock)
        with pytest.raises(AgenticControlError):
            store.acquire(owner, 300, clock)
    with pytest.raises(AgenticControlError):
        store.check_owner(owner, 310)
    with pytest.raises(AgenticControlError):
        store.check_owner(_coordinator_identity(pid=124), 11)
    with store._connect() as db:
        del db["lease"]
    with pytest.raises(AgenticControlError):
        store.check_owner(owner, 11)
    replacement = store.acquire(_coordinator_identity(pid=124), 300, 10)
    with pytest.raises(AgenticControlError):
        store.check_owner(owner, 11)
    replacement["extra"] = "forbidden"
    from factoryline.agentic_control import _canonical, _sha

    with store._connect() as db:
        db["lease"] = [_canonical(replacement).decode(), _sha(replacement)]
    with pytest.raises(AgenticControlError, match="invalid lease shape"):
        store.check_owner(_coordinator_identity(pid=124), 11)


def test_coordinator_store_owned_lease(tmp_path):
    from factoryline.agentic_control import CoordinatorRequestStore

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    assert store.acquire(owner, 300, 10)["expires_monotonic"] == 310
    assert store.acquire(owner, 1, 11)["expires_monotonic"] == 12
    with pytest.raises(AgenticControlError):
        store.acquire(owner, 300, 12)
    with pytest.raises(AgenticControlError):
        store.acquire(_coordinator_identity(pid=124), 300, 1000)
    with pytest.raises(AgenticControlError):
        store.release(_coordinator_identity(pid=124))
    for ttl in (True, 0, 3601):
        with pytest.raises(AgenticControlError):
            store.acquire(owner, ttl, 10)
    store.release(owner)
    assert store.acquire(_coordinator_identity(pid=124), 3600, 20)


def test_coordinator_store_serializes_requests_and_abandons_without_replay(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from factoryline.agentic_control import CoordinatorRequestStore

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    nonce, seal = "a" * 32, "e" * 64
    with pytest.raises(AgenticControlError):
        store.admit(nonce, "1" * 32, seal, owner)
    store.acquire(owner, 300, 10)

    def admit(request):
        try:
            return store.admit(nonce, request, seal, owner)
        except AgenticControlError as error:
            return error.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(admit, ("1" * 32, "2" * 32)))
    assert outcomes.count("E_COORDINATOR_BUSY") == 1
    admitted = next(row for row in outcomes if isinstance(row, dict))
    request = admitted["request_id"]
    assert store.admit(nonce, request, seal, owner)["created"] is False
    row = store.abandon(nonce, request, seal, True)
    assert row["state"] == "INCOMPLETE" and row["run_id"] is None
    assert store.admit(nonce, request, seal, owner)["created"] is False
    with pytest.raises(AgenticControlError):
        store.bind(nonce, request, seal, "f" * 32, owner)
    with pytest.raises(AgenticControlError):
        store.abandon(nonce, request, seal, True)
    fresh = store.admit(nonce, "3" * 32, seal, owner)
    store.bind(nonce, fresh["request_id"], seal, "f" * 32, owner)
    with pytest.raises(AgenticControlError):
        store.abandon(nonce, fresh["request_id"], seal, True)


def test_coordinator_store_reads_one_snapshot_per_transaction(tmp_path, monkeypatch):
    from factoryline.agentic_control import CoordinatorRequestStore
    from factoryline import deep_audit_io

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    nonce, seal = "a" * 32, "e" * 64
    store.acquire(owner, 300, 10)
    original = deep_audit_io.read_run_json
    calls = []

    def traced(*args):
        calls.append(args)
        return original(*args)

    monkeypatch.setattr(deep_audit_io, "read_run_json", traced)
    counts = []
    for index in range(21):
        calls.clear()
        request = f"{index:032x}"
        store.admit(nonce, request, seal, owner)
        counts.append(len(calls))
        store.bind(nonce, request, seal, f"{index + 100:032x}", owner)
        store.finish(nonce, request, seal, f"{index + 100:032x}", "COMPLETE", True)
    assert counts == [1] * 21


def test_coordinator_store_busy_validates_all_sealed_rows(tmp_path):
    from factoryline.agentic_control import CoordinatorRequestStore

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    nonce, request, seal = "a" * 32, "d" * 32, "e" * 64
    store.acquire(owner, 300, 10)
    store.admit(nonce, request, seal, owner)
    store.abandon(nonce, request, seal, False)
    with pytest.raises(AgenticControlError) as error:
        store.admit(nonce, "0" * 32, seal, owner)
    assert error.value.code == "E_COORDINATOR_BUSY"
    with store._connect() as db:
        db[nonce + ":" + "1" * 32] = list(db[nonce + ":" + request])
    with pytest.raises(AgenticControlError, match="key binding"):
        store.admit(nonce, "0" * 32, seal, owner)


def _coordinator_metadata_snapshot(store):
    from factoryline.deep_audit_io import read_run_json

    return (
        read_run_json(store.path.parent, store.path.name)
        if store.path.exists()
        else {"rows": {}}
    )


@pytest.mark.parametrize("now,expected", [(10, 0), (309.999, 0), (310, 1), (311, 1)])
def test_coordinator_reconcile_expiry_endpoint_and_idempotence(tmp_path, now, expected):
    from factoryline.agentic_control import CoordinatorRequestStore

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    store.acquire(owner, 300, 10)
    original = store.admit("a" * 32, "d" * 32, "e" * 64, owner)
    before = _coordinator_metadata_snapshot(store)
    result = store.reconcile_expired(now)
    assert result["reconciled"] == expected
    assert result["observed"] == 1
    assert result["phase"] == "expired-run-reconciliation"
    assert result["authority"] == "none"
    after = _coordinator_metadata_snapshot(store)
    if not expected:
        assert after == before
        assert result["before_sha256"] == result["after_sha256"]
    else:
        current = store.read("a" * 32, "d" * 32)
        assert current == {
            key: value for key, value in original.items() if key != "created"
        } | dict(state="INCOMPLETE", cleanup_confirmed=False)
        assert before["rows"]["lease"] == after["rows"]["lease"]
        with pytest.raises(AgenticControlError):
            store.acquire(owner, 300, now)
        repeated = store.reconcile_expired(now + 1)
        assert repeated["reconciled"] == 0
        assert repeated["before_sha256"] == result["after_sha256"]
        assert _coordinator_metadata_snapshot(store) == after


def test_coordinator_reconcile_without_lease_is_readonly(tmp_path):
    from factoryline.agentic_control import CoordinatorRequestStore

    store = CoordinatorRequestStore(tmp_path)
    before = _coordinator_metadata_snapshot(store)
    assert store.reconcile_expired(100)["reconciled"] == 0
    assert _coordinator_metadata_snapshot(store) == before


def test_coordinator_reconcile_preserves_bound_worker_and_terminal_other_owner(
    tmp_path,
):
    from factoryline.agentic_control import CoordinatorRequestStore

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    store.acquire(owner, 1, 10)
    store.admit("a" * 32, "d" * 32, "e" * 64, owner)
    bound = store.bind(
        "a" * 32, "d" * 32, "e" * 64, "f" * 32, _coordinator_identity(pid=456)
    )
    terminal = dict(
        bound, request_id="1" * 32, state="COMPLETE", cleanup_confirmed=True
    )
    other = dict(
        bound,
        session_nonce="2" * 32,
        request_id="3" * 32,
        owner_identity=_coordinator_identity("2" * 32),
        worker_identity=_coordinator_identity("2" * 32, pid=456),
    )
    with store._connect() as db:
        store._save(db, "a" * 32 + ":" + "1" * 32, terminal)
        store._save(db, "2" * 32 + ":" + "3" * 32, other)
    result = store.reconcile_expired(11)
    assert result["reconciled"] == 1 and result["observed"] == 3
    assert store.read("a" * 32, "d" * 32) == bound | dict(
        state="INCOMPLETE", cleanup_confirmed=False
    )
    assert store.read("a" * 32, "1" * 32) == terminal
    assert store.read("2" * 32, "3" * 32) == other


@pytest.mark.parametrize("damage", ["copied_key", "hash", "shape"])
def test_coordinator_reconcile_bad_history_rolls_back(tmp_path, damage):
    from factoryline.agentic_control import CoordinatorRequestStore

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    store.acquire(owner, 1, 10)
    row = store.admit("a" * 32, "d" * 32, "e" * 64, owner)
    with store._connect() as db:
        if damage == "copied_key":
            db["a" * 32 + ":" + "f" * 32] = list(db["a" * 32 + ":" + "d" * 32])
        elif damage == "hash":
            db["a" * 32 + ":" + "d" * 32][1] = "0" * 64
        else:
            del row["created"]
            row["request_id"] = "f" * 32
            row["unexpected"] = True
            store._save(db, "a" * 32 + ":" + "f" * 32, row)
    before = _coordinator_metadata_snapshot(store)
    with pytest.raises(AgenticControlError):
        store.reconcile_expired(11)
    assert _coordinator_metadata_snapshot(store) == before


def test_coordinator_store_preserves_real_git_inventory_and_workflow_db(tmp_path):
    from factoryline.agentic_control import CoordinatorRequestStore
    from factoryline.deep_audit_io import inventory_candidate

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    source = tmp_path / "app.py"
    source.write_text("print('fixture')\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    before = inventory_candidate(tmp_path)
    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    assert not (tmp_path / ".factory/workflow-runtime").exists()
    store.acquire(owner, 300, 10)
    assert (
        inventory_candidate(tmp_path)["candidate_sha256"] == before["candidate_sha256"]
    )
    store.admit("a" * 32, "d" * 32, "e" * 64, owner)
    assert (
        inventory_candidate(tmp_path)["candidate_sha256"] == before["candidate_sha256"]
    )
    store.bind("a" * 32, "d" * 32, "e" * 64, "f" * 32, owner)
    assert (
        inventory_candidate(tmp_path)["candidate_sha256"] == before["candidate_sha256"]
    )
    store.finish("a" * 32, "d" * 32, "e" * 64, "f" * 32, "COMPLETE", True)
    store.release(owner)
    after = inventory_candidate(tmp_path)
    assert before["state"] == after["state"] == "COMPLETE"
    assert before["candidate_sha256"] == after["candidate_sha256"]
    # A tracked collision must block rather than silently disappear.
    subprocess.run(["git", "add", "-f", str(store.path)], cwd=tmp_path, check=True)
    with pytest.raises(AgenticControlError, match="tracked deep-run collision"):
        store.acquire(owner, 300, 10)


def test_coordinator_store_rejects_case_aliased_tracked_control_path(
    tmp_path, monkeypatch
):
    from factoryline.agentic_control import CoordinatorRequestStore
    import factoryline.deep_audit_io as io

    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(
        io, "_git_names", lambda *args: {".FACTORY/DEEP-RUNS/requests/user.json"}
    )
    store = CoordinatorRequestStore(tmp_path)
    with pytest.raises(AgenticControlError, match="tracked deep-run collision"):
        store.acquire(_coordinator_identity(), 300, 10)
    assert not store.path.exists()


def test_coordinator_store_never_touches_existing_workflow_database(tmp_path):
    import sqlite3
    from factoryline.agentic_control import CoordinatorRequestStore

    path = tmp_path / ".factory/workflow-runtime/runtime.sqlite3"
    path.parent.mkdir(parents=True)
    with sqlite3.connect(path) as database:
        database.execute("CREATE TABLE user_data (value TEXT)")
        database.execute("INSERT INTO user_data VALUES ('preserve original')")
    original = path.read_bytes()
    store = CoordinatorRequestStore(tmp_path)
    store.acquire(_coordinator_identity(), 300, 10)
    store.release(_coordinator_identity())
    assert path.read_bytes() == original


def test_coordinator_store_rejects_reparse_directory(tmp_path, monkeypatch):
    import types
    from factoryline.agentic_control import CoordinatorRequestStore

    store = CoordinatorRequestStore(tmp_path)
    original = Path.lstat

    def lstat(path):
        value = original(path)
        if path == store.path.parent:
            return types.SimpleNamespace(
                st_mode=value.st_mode, st_file_attributes=0x400
            )
        return value

    monkeypatch.setattr(Path, "lstat", lstat)
    with pytest.raises(AgenticControlError, match="linked"):
        store.acquire(_coordinator_identity(), 300, 10)


def test_coordinator_store_atomic_failure_and_stale_lock(tmp_path, monkeypatch):
    from factoryline.agentic_control import CoordinatorRequestStore
    from factoryline import deep_audit_io
    from factoryline.graph_authorization import _authorization_lock

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    store.acquire(owner, 300, 10)
    before = store.path.read_bytes()

    def fail_replace(*args):
        raise OSError("synthetic atomic replace failure")

    with monkeypatch.context() as patch:
        patch.setattr(deep_audit_io.os, "replace", fail_replace)
        with pytest.raises(OSError):
            store.admit("a" * 32, "d" * 32, "e" * 64, owner)
    assert store.path.read_bytes() == before
    with _authorization_lock(store.path):
        # Heartbeats verify unchanged ledger bytes without contending for the lock.
        assert store.check_owner(owner, 11)["owner_identity"] == owner
        with pytest.raises(AgenticControlError) as error:
            CoordinatorRequestStore(tmp_path).check_owner(owner, 11)
        assert error.value.code == "E_COORDINATOR_BUSY"
    lock = store.path.with_suffix(".json.lock")
    lock.write_text("unknown crashed owner", encoding="utf-8")
    with pytest.raises(AgenticControlError):
        store.acquire(owner, 300, 11)
    assert lock.read_text() == "unknown crashed owner"


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "dangling"])
def test_coordinator_store_rejects_linked_metadata(tmp_path, kind):
    import os
    from factoryline.agentic_control import CoordinatorRequestStore

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    store.acquire(owner, 300, 10)
    target = tmp_path / "linked-copy.json"
    if kind == "hardlink":
        os.link(store.path, target)
    else:
        original = store.path.read_bytes()
        store.path.unlink()
        if kind == "symlink":
            target.write_bytes(original)
        try:
            store.path.symlink_to(target)
        except OSError:
            pytest.skip("native symlink permission unavailable")
    with pytest.raises(AgenticControlError, match="linked"):
        store.check_owner(owner, 11)


def test_coordinator_store_crossprocess_lock_is_fail_closed(tmp_path):
    import sys
    from factoryline.agentic_control import CoordinatorRequestStore
    from factoryline.graph_authorization import _authorization_lock

    store, owner = CoordinatorRequestStore(tmp_path), _coordinator_identity()
    store.acquire(owner, 300, 10)
    code = (
        "import sys;from factoryline.agentic_control import CoordinatorRequestStore,AgenticControlError;"
        "s=CoordinatorRequestStore(sys.argv[1]);\n"
        "try:s.reconcile_expired(11)\n"
        "except AgenticControlError as e:print(e.code)\n"
    )
    with _authorization_lock(store.path):
        result = subprocess.run(
            [sys.executable, "-c", code, str(tmp_path)],
            capture_output=True,
            text=True,
            check=True,
        )
    assert result.stdout.strip() == "E_COORDINATOR_BUSY"


SHA = "a" * 64


def _valid_agent_card() -> dict[str, object]:
    return {
        "protocolVersion": "0.3.0",
        "name": "Example verifier",
        "description": "Validates submitted evidence declarations.",
        "url": "https://agents.example.test/a2a",
        "preferredTransport": "JSONRPC",
        "version": "1.2.3",
        "capabilities": {"streaming": False, "pushNotifications": False},
        "securitySchemes": {"access": {"type": "http", "scheme": "bearer"}},
        "security": [{"access": []}],
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "skills": [
            {
                "id": "verify-evidence",
                "name": "Verify evidence",
                "description": "Checks an evidence bundle structure.",
                "tags": ["verification", "evidence"],
            }
        ],
    }


def test_a2a_agent_card_audit_is_structural_and_never_claims_trust() -> None:
    card = _valid_agent_card()

    result = audit_a2a_agent_card(card)

    assert result["valid"] is True
    assert result["card_sha256"] == audit_a2a_agent_card(card)["card_sha256"]
    assert result["trust_checks"] == {
        "publisher_identity_verified": False,
        "endpoint_reached": False,
        "behavior_verified": False,
    }
    assert all(value is False for value in result["authority"].values())


def test_a2a_agent_card_audit_reports_endpoint_security_and_skill_drift() -> None:
    card = _valid_agent_card()
    card["url"] = "http://agents.example.test/a2a"
    card["security"] = [{"missing": []}]
    card["skills"] = [card["skills"][0], dict(card["skills"][0])]

    result = audit_a2a_agent_card(card)

    codes = {finding["code"] for finding in result["findings"]}
    assert result["valid"] is False
    assert "E_A2A_CARD_ENDPOINT" in codes
    assert "E_A2A_CARD_SECURITY" in codes
    assert "E_A2A_CARD_SKILLS" in codes


def test_a2a_card_audit_cli_reads_declaration_without_contacting_agent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "agent-card.json"
    path.write_text(json.dumps(_valid_agent_card()), encoding="utf-8")

    assert main(["agent", "card-audit", str(path), "--json"]) == 0

    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "factory.a2a-agent-card-audit.v1"
    assert result["valid"] is True
    assert result["trust_checks"]["endpoint_reached"] is False


def test_model_route_is_deterministic_and_tiered() -> None:
    route = route_model("routine", latency_budget_ms=1000)
    assert route["tier"] == "lightweight"
    assert verify_model_route(route)["route_sha256"] == route["route_sha256"]
    assert route_model("standard")["tier"] == "workhorse"
    assert route_model("critical", risk="critical")["tier"] == "frontier"
    assert route_model("standard") == route_model("standard")


def test_model_route_receipt_rejects_tampering_and_unknown_tiers() -> None:
    route = route_model("standard")
    tampered = dict(route, tier="frontier")
    with pytest.raises(AgenticControlError, match="digest"):
        verify_model_route(tampered)
    with pytest.raises(AgenticControlError, match="model_tier"):
        create_orchestrator_plan(
            {
                "goal": "route a bounded repair",
                "intent_digest": SHA,
                "capability_registry_sha256": SHA,
                "workflow_ids": ["workflow:repair"],
                "recipe_names": ["quality-audit"],
                "task_ids": ["task:repair"],
                "model_tier": "unbounded",
                "stop_condition": "stop at missing approval",
                "approval_required": True,
            }
        )


def test_model_route_policy_audit_binds_current_rule_and_rejects_tampering() -> None:
    audit = audit_model_route_policy(route_model("routine", latency_budget_ms=1000))
    assert audit["status"] == "MATCH"
    assert verify_model_route_policy_audit(audit) == audit
    with pytest.raises(AgenticControlError, match="digest"):
        verify_model_route_policy_audit({**audit, "audit_sha256": "0" * 64})


def test_cookbook_catalog_loads_only_the_requested_recipe() -> None:
    names = list_cookbook_recipes()
    assert names == sorted(set(names))
    assert "pr-review" in names
    recipe = load_cookbook_recipe("pr-review")
    assert recipe["name"] == "pr-review"
    assert recipe["marker"] == "COOKBOOK_CONTEXT_LAZY"


def test_capability_registry_is_hash_bound_and_cannot_grant_authority() -> None:
    registry = create_capability_registry(
        "factory-core",
        "1.0.0",
        [
            {
                "id": "planner",
                "role": "planner",
                "risk_class": "medium",
                "allowed_tools": ["factory plan verify"],
                "forbidden_tools": ["git push"],
                "allowed_paths": ["plans/", "specs/"],
                "model_tier": "frontier",
                "stop_condition": "Stop after a reviewed plan is emitted.",
                "approval_required": True,
                "required_evidence": ["intent", "plan"],
            }
        ],
    )
    assert (
        verify_capability_registry(registry)["registry_sha256"]
        == registry["registry_sha256"]
    )
    assert all(value is False for value in registry["authority"].values())
    tampered = dict(registry)
    tampered["capabilities"] = [
        dict(registry["capabilities"][0], allowed_tools=["git push"])
    ]
    with pytest.raises(AgenticControlError, match="digest"):
        verify_capability_registry(tampered)


def test_task_card_lease_checkpoint_and_completion_are_deterministic() -> None:
    registry = create_capability_registry(
        "factory-core",
        "1.0.0",
        [
            {
                "id": "builder",
                "role": "builder",
                "risk_class": "high",
                "allowed_tools": ["factory build"],
                "forbidden_tools": ["git push"],
                "allowed_paths": ["src/"],
                "model_tier": "workhorse",
                "stop_condition": "Stop when the bounded change is ready for verification.",
                "approval_required": True,
                "required_evidence": ["test"],
            }
        ],
    )
    card = create_task_card(
        "task-1",
        "wf-1",
        "builder",
        registry["registry_sha256"],
        SHA,
        allowed_paths=["src/"],
        stop_condition="Stop at verification.",
        next_action="Run the declared checks.",
        created_at="2026-09-21T00:00:00Z",
    )
    leased = transition_task_card(
        card, "leased", lease_id="lease-1", lease_expires_at="2026-09-21T01:00:00Z"
    )
    running = transition_task_card(leased, "running")
    checkpointed = transition_task_card(running, "checkpointed", checkpoint_digest=SHA)
    verifying_without_evidence = transition_task_card(checkpointed, "verifying")
    with pytest.raises(AgenticControlError, match="evidence"):
        transition_task_card(verifying_without_evidence, "completed")
    verifying = transition_task_card(checkpointed, "verifying", evidence_digest=SHA)
    handoff = create_typed_handoff(
        "wf-1",
        "build",
        "planner",
        "builder",
        SHA,
        SHA,
        allowed_paths=["src/"],
        next_action="Build.",
        created_at="2026-09-21T00:00:00Z",
    )
    alignment = align_candidate_to_task(verifying, handoff, SHA, ["src/app.py"])
    evidence = create_task_evidence(
        verifying, SHA, SHA, "pytest", "independent-verifier", alignment=alignment
    )
    completed = complete_task_with_evidence(verifying, evidence, alignment)
    assert verify_task_card(completed)["state"] == "completed"
    malformed = dict(completed, unexpected="metadata")
    malformed["task_sha256"] = hashlib.sha256(
        json.dumps(
            {
                key: value
                for key, value in malformed.items()
                if key not in {"task_sha256", "marker"}
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    with pytest.raises(AgenticControlError, match="fields are not exact"):
        verify_task_card(malformed)
    with pytest.raises(AgenticControlError, match="cannot move"):
        transition_task_card(completed, "running")


def test_task_board_projects_dependencies_and_rejects_cycles() -> None:
    base = {
        "workflow_id": "wf-1",
        "capability_id": "builder",
        "registry_sha256": SHA,
        "intent_digest": SHA,
        "allowed_paths": ["src/"],
        "stop_condition": "Stop at verification.",
        "next_action": "Run the declared checks.",
        "created_at": "2026-09-21T00:00:00Z",
    }
    first = create_task_card("task-1", **base, dependencies=())
    second = create_task_card("task-2", **base, dependencies=("task-1",))
    board = project_task_board([second, first])
    assert board["lanes"]["ready"] == ["task-1"]
    assert board["lanes"]["triage"] == ["task-2"]
    assert board["dispatcher"] == {"poll_interval_seconds": 60, "started": False}
    assert verify_task_board(board)["board_sha256"] == board["board_sha256"]

    completed = transition_task_card(
        first, "leased", lease_id="lease-1", lease_expires_at="2026-09-21T01:00:00Z"
    )
    completed = transition_task_card(completed, "running")
    completed = transition_task_card(completed, "verifying", evidence_digest=SHA)
    handoff = create_typed_handoff(
        "wf-1",
        "build",
        "planner",
        "builder",
        SHA,
        SHA,
        allowed_paths=["src/"],
        next_action="Build.",
        created_at="2026-09-21T00:00:00Z",
    )
    alignment = align_candidate_to_task(completed, handoff, SHA, ["src/app.py"])
    evidence = create_task_evidence(
        completed, SHA, SHA, "pytest", "independent-verifier", alignment=alignment
    )
    completed = complete_task_with_evidence(completed, evidence, alignment)
    ready_board = project_task_board([completed, second])
    assert ready_board["lanes"]["done"] == ["task-1"]
    assert ready_board["lanes"]["ready"] == ["task-2"]

    cycle_a = create_task_card("cycle-a", **base, dependencies=("cycle-b",))
    cycle_b = create_task_card("cycle-b", **base, dependencies=("cycle-a",))
    with pytest.raises(AgenticControlError, match="cycle"):
        project_task_board([cycle_a, cycle_b])


def test_task_handoff_binding_preserves_original_intent_and_scope() -> None:
    card = create_task_card(
        "task-bind",
        "wf-bind",
        "builder",
        SHA,
        SHA,
        allowed_paths=["src/", "tests/"],
        dependencies=(),
        stop_condition="Stop at verification.",
        next_action="Run the declared checks.",
        created_at="2026-09-21T00:00:00Z",
    )
    handoff = create_typed_handoff(
        "wf-bind",
        "build",
        "planner",
        "builder",
        SHA,
        SHA,
        allowed_paths=["src/"],
        next_action="Build only the approved scope.",
        created_at="2026-09-21T00:00:00Z",
    )
    binding = bind_task_card_handoff(card, handoff)
    assert binding["scope_verdict"] == "WITHIN_TASK_SCOPE"
    assert (
        verify_task_card_handoff(binding)["binding_sha256"] == binding["binding_sha256"]
    )

    wrong_intent = create_typed_handoff(
        "wf-bind",
        "build",
        "planner",
        "builder",
        "b" * 64,
        SHA,
        allowed_paths=["src/"],
        next_action="Build only the approved scope.",
        created_at="2026-09-21T00:00:00Z",
    )
    with pytest.raises(AgenticControlError, match="intent"):
        bind_task_card_handoff(card, wrong_intent)


def test_candidate_alignment_rejects_scope_drift() -> None:
    card = create_task_card(
        "task-candidate",
        "wf-candidate",
        "builder",
        SHA,
        SHA,
        allowed_paths=["src/"],
        dependencies=(),
        stop_condition="Stop at verification.",
        next_action="Run the declared checks.",
        created_at="2026-09-21T00:00:00Z",
    )
    handoff = create_typed_handoff(
        "wf-candidate",
        "build",
        "planner",
        "builder",
        SHA,
        SHA,
        allowed_paths=["src/"],
        next_action="Build only the approved scope.",
        created_at="2026-09-21T00:00:00Z",
    )
    receipt = align_candidate_to_task(card, handoff, SHA, ["src/app.py"])
    assert verify_candidate_alignment(receipt)["scope_verdict"] == "ALIGNED"
    with pytest.raises(AgenticControlError, match="scope"):
        align_candidate_to_task(card, handoff, SHA, ["docs/README.md"])


def test_task_evidence_binds_verifier_and_controls_completion() -> None:
    card = create_task_card(
        "task-evidence",
        "wf-evidence",
        "builder",
        SHA,
        SHA,
        allowed_paths=["src/"],
        dependencies=(),
        stop_condition="Stop at verification.",
        next_action="Run the declared checks.",
        created_at="2026-09-21T00:00:00Z",
    )
    leased = transition_task_card(
        card,
        "leased",
        lease_id="lease-evidence",
        lease_expires_at="2026-09-21T01:00:00Z",
    )
    running = transition_task_card(leased, "running")
    verifying = transition_task_card(running, "verifying")
    handoff = create_typed_handoff(
        "wf-evidence",
        "build",
        "planner",
        "builder",
        SHA,
        SHA,
        allowed_paths=["src/"],
        next_action="Build.",
        created_at="2026-09-21T00:00:00Z",
    )
    alignment = align_candidate_to_task(verifying, handoff, SHA, ["src/app.py"])
    evidence = create_task_evidence(
        verifying,
        SHA,
        SHA,
        "pytest",
        "independent-verifier",
        source_paths=["tests/"],
        alignment=alignment,
    )
    assert verify_task_evidence(evidence)["outcome"] == "passed"
    assert (
        complete_task_with_evidence(verifying, evidence, alignment)["state"]
        == "completed"
    )
    failed = create_task_evidence(
        verifying,
        SHA,
        SHA,
        "pytest",
        "independent-verifier",
        outcome="failed",
    )
    with pytest.raises(AgenticControlError, match="failed evidence"):
        complete_task_with_evidence(verifying, failed, alignment)


def test_senior_control_bundle_requires_all_six_slices(tmp_path) -> None:
    import json

    def receipt(name: str) -> dict:
        payload = {
            "candidate_hash": SHA,
            "evidence_digest": SHA,
            "outcome": "passed",
            "authority": {"merge": False},
        }
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return {
            "receipt_path": path.name,
            "receipt_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }

    slices = {
        name: {
            "status": "PASSED",
            "evidence_digest": SHA,
            "source": f"engine:{name}",
            **receipt(name),
        }
        for name in SENIOR_CONTROL_SLICES
    }
    bundle = build_senior_control_bundle(SHA, slices)
    assert bundle["readiness"] == "READY_FOR_HUMAN_REVIEW"
    assert bundle["blocking_slices"] == []
    assert (
        verify_senior_control_bundle(bundle, tmp_path)["bundle_sha256"]
        == bundle["bundle_sha256"]
    )

    blocked = dict(slices)
    blocked["policy_simulation"] = {
        "status": "BLOCKED",
        "evidence_digest": None,
        "source": "policy-engine",
        "receipt_path": None,
        "receipt_sha256": None,
    }
    blocked_bundle = build_senior_control_bundle(SHA, blocked)
    assert blocked_bundle["readiness"] == "BLOCKED"
    assert blocked_bundle["blocking_slices"] == ["policy_simulation"]
    with pytest.raises(AgenticControlError, match="six"):
        build_senior_control_bundle(
            SHA, {name: slices[name] for name in SENIOR_CONTROL_SLICES[:-1]}
        )

    with pytest.raises(AgenticControlError, match="receipt-backed"):
        verify_senior_control_bundle(bundle)


def test_completion_requires_alignment_and_handoff_scope_is_narrowest(tmp_path) -> None:
    card = create_task_card(
        "task-strict",
        "wf-strict",
        "builder",
        SHA,
        SHA,
        allowed_paths=["src/", "tests/"],
        dependencies=(),
        stop_condition="Stop.",
        next_action="Verify.",
        created_at="2026-09-21T00:00:00Z",
    )
    handoff = create_typed_handoff(
        "wf-strict",
        "build",
        "planner",
        "builder",
        SHA,
        SHA,
        allowed_paths=["src/"],
        next_action="Build.",
        created_at="2026-09-21T00:00:00Z",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src/app.py").write_text("value = 1\n", encoding="utf-8")
    candidate_hash = candidate_digest_for_paths(tmp_path, ["src/app.py"])
    alignment = align_candidate_to_task(
        card, handoff, candidate_hash, ["src/app.py"], candidate_root=tmp_path
    )
    with pytest.raises(AgenticControlError, match="scope"):
        align_candidate_to_task(card, handoff, candidate_hash, ["tests/test_app.py"])
    leased = transition_task_card(
        card, "leased", lease_id="lease-strict", lease_expires_at="2026-09-21T01:00:00Z"
    )
    running = transition_task_card(leased, "running")
    verifying = transition_task_card(running, "verifying")
    alignment = align_candidate_to_task(
        verifying, handoff, candidate_hash, ["src/app.py"], candidate_root=tmp_path
    )
    evidence = create_task_evidence(
        verifying,
        candidate_hash,
        SHA,
        "pytest",
        "independent-verifier",
        alignment=alignment,
    )
    assert (
        complete_task_with_evidence(verifying, evidence, alignment)["state"]
        == "completed"
    )


def test_typed_handoff_is_hash_bound_and_secret_free() -> None:
    packet = create_typed_handoff(
        "release-1",
        "plan",
        "planner",
        "builder",
        SHA,
        SHA,
        allowed_paths=["src/app.py"],
        next_action="Build only the approved scope.",
        created_at="2026-09-17T00:00:00+00:00",
    )
    assert verify_typed_handoff(packet)["handoff_sha256"] == packet["handoff_sha256"]
    assert "prompt" not in packet and all(
        value is False for value in packet["authority"].values()
    )
    packet["next_action"] = "Changed"
    with pytest.raises(AgenticControlError, match="digest"):
        verify_typed_handoff(packet)


def test_route_trace_binds_route_workflow_handoff_and_swimlanes() -> None:
    route = route_model("standard", risk="medium", token_budget=8000)
    workflow = compile_reusable_workflow(
        "route-workflow", [{"stage": "scout", "recipe": "first-proof"}]
    )
    handoff = create_typed_handoff(
        "route-workflow",
        "scout",
        "planner",
        "builder",
        "a" * 64,
        "b" * 64,
        next_action="inspect the repository",
        created_at="2026-09-17T00:00:00+00:00",
    )
    event = new_swimlane_event(
        "route-workflow",
        "stateful_workflows",
        "scout",
        "started",
        sequence=0,
    )
    trace = create_route_trace(route, workflow, handoff, [event])
    assert verify_route_trace(trace)["trace_id"] == trace["trace_id"]

    tampered = dict(trace)
    tampered["event_count"] = 2
    with pytest.raises(AgenticControlError, match="digest"):
        verify_route_trace(tampered)


def test_control_drift_receipt_blocks_removed_feature_and_detects_tampering(
    tmp_path,
) -> None:
    baseline = agentic_control_projection(tmp_path)
    current = agentic_control_projection(tmp_path)
    current["features"].pop("route_tracing")
    receipt = compare_agentic_control_drift(baseline, current)
    assert receipt["verdict"] == "BLOCKED"
    assert any(
        item["code"] == "AGENTIC_FEATURE_REMOVED" for item in receipt["findings"]
    )
    assert verify_agentic_control_drift(receipt)["verdict"] == "BLOCKED"

    tampered = dict(receipt)
    tampered["verdict"] = "CLEAR"
    with pytest.raises(AgenticControlError, match="digest"):
        verify_agentic_control_drift(tampered)


def test_control_drift_requires_review_for_added_feature(tmp_path) -> None:
    baseline = agentic_control_projection(tmp_path)
    current = agentic_control_projection(tmp_path)
    current["features"]["new_feature"] = {"status": "available"}
    receipt = compare_agentic_control_drift(baseline, current)
    assert receipt["verdict"] == "REVIEW_REQUIRED"
    assert receipt["summary"]["review_required"] == 1


def test_swimlane_chain_detects_order_and_tampering() -> None:
    first = new_swimlane_event("wf", "build", "build", "started", sequence=0)
    second = new_swimlane_event(
        "wf",
        "verify",
        "verify",
        "passed",
        sequence=1,
        previous_event_digest=first["event_digest"],
        artifact_digest=SHA,
        elapsed_ms=12,
    )
    assert verify_swimlane([first, second])["events"] == 2
    second["status"] = "failed"
    with pytest.raises(AgenticControlError, match="digest"):
        verify_swimlane([first, second])


def test_cookbook_is_lazy_and_bounded() -> None:
    recipe = load_cookbook_recipe("pr-review")
    assert recipe["name"] == "pr-review"
    assert "raw_prompt" not in recipe
    with pytest.raises(AgenticControlError, match="unknown"):
        load_cookbook_recipe("does-not-exist")


def test_reusable_workflow_requires_order_and_digest() -> None:
    manifest = compile_reusable_workflow(
        "review",
        [
            {"stage": "scout", "recipe": "first-proof"},
            {"stage": "plan", "recipe": "pr-review"},
            {"stage": "review", "recipe": "pr-review"},
        ],
    )
    assert (
        verify_reusable_workflow(manifest)["workflow_sha256"]
        == manifest["workflow_sha256"]
    )
    with pytest.raises(AgenticControlError, match="order"):
        compile_reusable_workflow(
            "bad",
            [
                {"stage": "review", "recipe": "pr-review"},
                {"stage": "plan", "recipe": "pr-review"},
            ],
        )


def test_sandbox_boundary_is_read_only_and_pinned(tmp_path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "README.md").write_text("ok\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "README.md"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(tmp_path),
            "-c",
            "user.email=test@example.com",
            "-c",
            "user.name=test",
            "commit",
            "-qm",
            "init",
        ],
        check=True,
    )
    head = subprocess.check_output(
        ["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True
    ).strip()
    boundary = create_sandbox_boundary(tmp_path, expected_head_sha=head)
    assert verify_sandbox_boundary(boundary)["merge"] == "human_confirmation_required"
    assert (tmp_path / "README.md").read_text(encoding="utf-8") == "ok\n"
    boundary["merge"] = "allowed"
    with pytest.raises(AgenticControlError, match="digest"):
        verify_sandbox_boundary(boundary)


def test_projection_exposes_all_six_controls_without_authority(tmp_path) -> None:
    projection = agentic_control_projection(tmp_path)
    assert len(projection["features"]) == 15
    assert all(value is False for value in projection["authority"].values())


def test_orchestrator_plan_is_typed_and_human_gated() -> None:
    plan = create_orchestrator_plan(
        {
            "goal": "route a bounded repair through independent verification",
            "intent_digest": SHA,
            "capability_registry_sha256": SHA,
            "workflow_ids": ["workflow:repair"],
            "recipe_names": ["quality-audit"],
            "task_ids": ["task:repair"],
            "model_tier": "workhorse",
            "stop_condition": "stop when evidence is stale or approval is missing",
            "approval_required": True,
        }
    )
    assert verify_orchestrator_plan(plan)["status"] == "PLANNED"
    tampered = dict(plan)
    tampered["approval_required"] = False
    with pytest.raises(AgenticControlError, match="digest"):
        verify_orchestrator_plan(tampered)


def test_orchestrator_plan_cli_writes_a_sealed_plan(tmp_path, capsys) -> None:
    request = tmp_path / "request.json"
    request.write_text(
        json.dumps(
            {
                "goal": "compile a bounded route",
                "intent_digest": SHA,
                "capability_registry_sha256": SHA,
                "workflow_ids": ["workflow:demo"],
                "recipe_names": ["demo"],
                "task_ids": ["task:demo"],
                "model_tier": "lightweight",
                "stop_condition": "stop at missing approval",
                "approval_required": True,
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "plan.json"
    assert main(["agent", "plan", str(request), "--out", str(out), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "factory.orchestrator-plan.v1"
    assert json.loads(out.read_text(encoding="utf-8"))["plan_id"] == payload["plan_id"]


def test_agent_route_cli_emits_hash_bound_receipt(capsys) -> None:
    assert (
        main(
            [
                "agent",
                "route",
                "routine",
                "--risk",
                "low",
                "--latency-budget-ms",
                "1000",
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "factory.model-route.v1"
    assert verify_model_route(payload)["tier"] == "lightweight"


def test_extended_assurance_is_opt_in_and_receipt_v2_compatible() -> None:
    skipped = build_extended_assurance_receipt(
        "demo", extended_assurance=False, timestamp="2026-09-17T00:00:00+00:00"
    )
    assert skipped["ok"] is True
    assert all(
        item["status"] == "NOT_REQUESTED" for item in skipped["extended_lanes"].values()
    )
    evidence = {
        "supply_chain_provenance": {
            "source_sha256": SHA,
            "builder_id": "ci-build-1",
            "artifact_sha256": SHA,
            "dependencies_sha256": SHA,
            "challenge": {"provenance_mutation_rejected": True},
        },
        "semantic_robustness": {
            "cases": [
                {
                    "case_id": "empty-input",
                    "expected": "reject",
                    "observed": "reject",
                    "matched": True,
                }
            ],
            "challenge": {"mutations_attempted": 3, "mutations_caught": 3},
        },
    }
    receipt = build_extended_assurance_receipt(
        "demo",
        extended_assurance=True,
        evidence=evidence,
        timestamp="2026-09-17T00:00:00+00:00",
    )
    assert receipt["schema"] == "factory.receipt.v2"
    assert verify_extended_assurance_receipt(receipt)["ok"] is True


def test_extended_assurance_blocks_required_missing_evidence() -> None:
    receipt = build_extended_assurance_receipt(
        "demo",
        extended_assurance=True,
        evidence={},
        required_lanes=("supply_chain_provenance", "semantic_robustness"),
        timestamp="2026-09-17T00:00:00+00:00",
    )
    assert receipt["ok"] is False
    assert set(receipt["blocking_lanes"]) == {
        "supply_chain_provenance",
        "semantic_robustness",
    }
    assert verify_extended_assurance_receipt(receipt)["ok"] is False


def test_extended_assurance_challenges_cannot_be_weakened() -> None:
    supply = {
        "source_sha256": SHA,
        "builder_id": "ci-build-1",
        "artifact_sha256": SHA,
        "dependencies_sha256": SHA,
        "challenge": {"provenance_mutation_rejected": False},
    }
    semantic = {
        "cases": [
            {"case_id": "x", "expected": "ok", "observed": "ok", "matched": True}
        ],
        "challenge": {"mutations_attempted": 2, "mutations_caught": 1},
    }
    receipt = build_extended_assurance_receipt(
        "demo",
        extended_assurance=True,
        evidence={"supply_chain_provenance": supply, "semantic_robustness": semantic},
        required_lanes=("supply_chain_provenance", "semantic_robustness"),
        timestamp="2026-09-17T00:00:00+00:00",
    )
    assert receipt["ok"] is False
    assert set(receipt["blocking_lanes"]) == set(
        ("supply_chain_provenance", "semantic_robustness")
    )


def test_extended_assurance_cli_emits_receipt_v2(tmp_path) -> None:
    evidence = tmp_path / "evidence.json"
    evidence.write_text(json.dumps({}), encoding="utf-8")
    run = subprocess.run(
        [
            "python",
            "-m",
            "factoryline.cli",
            "agent",
            "extended",
            "demo",
            "--root",
            str(tmp_path),
            "--evidence",
            str(evidence),
            "--extended-assurance",
            "--required-lane",
            "supply_chain_provenance",
            "--required-lane",
            "semantic_robustness",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0
    payload = json.loads(run.stdout)
    assert payload["schema"] == "factory.receipt.v2"
    assert payload["ok"] is False


def test_agent_card_private_stages_respect_complexity_limit():
    import ast
    import inspect
    import textwrap
    import factoryline.agentic_control as module

    for name, value in vars(module).items():
        if not (
            name.startswith("_a2a_") or name == "audit_a2a_agent_card"
        ) or not callable(value):
            continue
        tree = ast.parse(textwrap.dedent(inspect.getsource(value)))
        count = 1
        for node in ast.walk(tree):
            if isinstance(
                node,
                (
                    ast.If,
                    ast.For,
                    ast.While,
                    ast.ExceptHandler,
                    ast.With,
                    ast.Assert,
                    ast.IfExp,
                ),
            ):
                count += 1
            elif isinstance(node, ast.BoolOp):
                count += len(node.values) - 1
        assert count <= 10, (name, count)


@pytest.fixture
def workflow_source():
    return {
        "provider": "github",
        "account": "account-1",
        "repository": "owner/repo",
        "kind": "issue",
        "external_id": "17",
        "revision": 1,
        "head_sha": None,
        "state": "open",
        "title": "Fix boundary",
    }


def workflow_store(root, clock=None, **options):
    from factoryline.agentic_control import WorkflowEventStore

    return WorkflowEventStore(
        root, [("github", "account-1", "owner/repo")], clock=clock, **options
    )


@pytest.fixture
def local_workflow_source(workflow_source):
    return {
        **workflow_source,
        "provider": "factoryline",
        "account": "local",
        "kind": "mission",
        "external_id": "a" * 64,
        "head_sha": "b" * 40,
    }


def local_workflow_store(root, clock=None):
    from factoryline.agentic_control import WorkflowEventStore

    return WorkflowEventStore(
        root, [("factoryline", "local", "owner/repo")], clock=clock
    )


def test_local_mission_intake_deduplicates_across_restart(
    tmp_path, local_workflow_source
):
    store = local_workflow_store(tmp_path)
    source = {**local_workflow_source, "head_sha": "b" * 64}
    first = store.intake("mission-open", source)
    assert first["status"] == "created"
    assert first["item"]["source"] == source

    reopened = local_workflow_store(tmp_path)
    replay = reopened.intake("mission-open", source)
    assert replay["status"] == "duplicate"
    assert replay["item"] == first["item"]
    assert not any(replay["authority"].values())
    key = replay["item"]["source_key"]
    assert len(reopened.history(key)["events"]) == 1

    with pytest.raises(AgenticControlError) as error:
        reopened.intake("mission-open", {**source, "external_id": "c" * 64})
    assert error.value.code == "E_WORKFLOW_EVENT_REUSE"
    with pytest.raises(AgenticControlError) as error:
        reopened.intake("mission-changed", {**source, "head_sha": "d" * 64})
    assert error.value.code == "E_WORKFLOW_REVISION"
    assert reopened.get(key) == first["item"]


def test_local_mission_missing_source_cannot_claim(tmp_path, local_workflow_source):
    store = local_workflow_store(tmp_path)
    key = store.intake("mission-open", local_workflow_source)["item"]["source_key"]
    missing = store.intake(
        "mission-missing",
        {**local_workflow_source, "state": "missing", "revision": 2, "head_sha": None},
    )["item"]
    assert missing["source_key"] == key
    assert missing["phase"] == "source_missing"
    assert store.intake("late-open", local_workflow_source)["status"] == "stale"
    with pytest.raises(AgenticControlError) as error:
        store.claim(key, "worker-a")
    assert error.value.code == "E_WORKFLOW_PHASE"


@pytest.mark.parametrize(
    "change",
    [
        {"account": "another"},
        {"repository": "other/repo"},
        {"repository": "owner/repo "},
        {"provider": "github"},
        {"kind": "issue"},
        {"external_id": "not-a-job-digest"},
        {"head_sha": "b" * 41},
        {"head_sha": int("1" * 40)},
        {"head_sha": None},
        {"state": "missing"},
        {"state": "closed"},
        {"state": "merged"},
        {"revision": True},
        {"authority": "do-not-store"},
    ],
)
def test_local_mission_source_rejects_mismatches(
    tmp_path, local_workflow_source, change
):
    with pytest.raises(AgenticControlError) as error:
        local_workflow_store(tmp_path).intake(
            "mission-open", {**local_workflow_source, **change}
        )
    assert error.value.code == "E_WORKFLOW_SOURCE"


def test_existing_remote_scope_does_not_imply_local_opt_in(
    tmp_path, local_workflow_source
):
    from factoryline.agentic_control import WorkflowEventStore

    store = workflow_store(tmp_path)
    with pytest.raises(AgenticControlError) as error:
        store.intake("mission-open", local_workflow_source)
    assert error.value.code == "E_WORKFLOW_SOURCE"
    with pytest.raises(AgenticControlError) as error:
        WorkflowEventStore(
            tmp_path,
            [
                ("github", "account-1", "owner/repo"),
                ("factoryline", "local", "owner/repo"),
            ],
        )
    assert error.value.code == "E_WORKFLOW_SCOPE"
    with pytest.raises(AgenticControlError) as error:
        WorkflowEventStore(tmp_path, [("factoryline", "account-1", "owner/repo")])
    assert error.value.code == "E_WORKFLOW_SCOPE"
    assert "exact local mission scope" in str(error.value)


def test_runtime_source_events_survive_store_restart_and_duplicate(
    tmp_path, workflow_source
):
    store = workflow_store(tmp_path)
    first = store.intake("delivery-one", workflow_source)
    restarted = workflow_store(tmp_path)
    duplicate = restarted.intake("delivery-one", workflow_source)
    assert first["status"] == "created"
    assert duplicate["status"] == "duplicate"
    assert duplicate["item"] == first["item"]
    assert not any(duplicate["authority"].values())
    assert duplicate["item"]["phase"] == "intake"


def test_runtime_duplicate_event_cannot_change_source_bytes(tmp_path, workflow_source):
    store = workflow_store(tmp_path)
    store.intake("delivery-one", workflow_source)
    with pytest.raises(AgenticControlError) as error:
        store.intake("delivery-one", {**workflow_source, "title": "different"})
    assert error.value.code == "E_WORKFLOW_EVENT_REUSE"


def test_runtime_source_revisions_do_not_roll_back(tmp_path, workflow_source):
    store = workflow_store(tmp_path)
    newer = store.intake("delivery-two", {**workflow_source, "revision": 2})
    stale = store.intake("delivery-old", workflow_source)
    assert stale["status"] == "stale"
    assert stale["item"] == newer["item"]
    with pytest.raises(AgenticControlError) as error:
        store.intake(
            "delivery-conflict", {**workflow_source, "revision": 2, "title": "changed"}
        )
    assert error.value.code == "E_WORKFLOW_REVISION"


@pytest.mark.parametrize(
    "change",
    [
        {"account": "another"},
        {"repository": "other/repo"},
        {"provider": "gitlab"},
        {"revision": True},
        {"revision": -1},
        {"head_sha": "bad"},
        {"state": "approved"},
        {"kind": "comment"},
        {"state": "merged"},
        {"token": "must-not-store"},
    ],
)
def test_runtime_source_requires_scoped_exact_adapter_observation(
    tmp_path, workflow_source, change
):
    with pytest.raises(AgenticControlError):
        workflow_store(tmp_path).intake("delivery-one", {**workflow_source, **change})


def test_runtime_account_switch_needs_explicit_migration(tmp_path):
    from factoryline.agentic_control import WorkflowEventStore

    workflow_store(tmp_path)
    with pytest.raises(AgenticControlError) as error:
        WorkflowEventStore(tmp_path, [("github", "another", "owner/repo")])
    assert error.value.code == "E_WORKFLOW_SCOPE"


def test_runtime_owner_expiry_is_not_proof_of_termination(tmp_path, workflow_source):
    clock = [100.0]
    store = workflow_store(tmp_path, lambda: clock[0])
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    claimed = store.claim(key, "worker-a", ttl=1)["item"]
    clock[0] = 200.0
    with pytest.raises(AgenticControlError) as error:
        workflow_store(tmp_path, lambda: clock[0]).claim(key, "worker-b")
    assert error.value.code == "E_WORKFLOW_RECOVERY_REQUIRED"
    with pytest.raises(AgenticControlError):
        store.heartbeat(key, "worker-a", claimed["epoch"])
    for state in ("live", "unknown"):
        result = store.reconcile_run(
            key,
            lambda run: {"run_id": run["id"], "handle": run["handle"], "state": state},
        )
        assert result["item"]["run"]["id"] == claimed["run"]["id"]
        assert result["status"] == state


@pytest.mark.parametrize("state", ["terminal", "missing"])
def test_runtime_authoritative_terminal_observation_retires_owner(
    tmp_path, workflow_source, state
):
    store = workflow_store(tmp_path)
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    first = store.claim(key, "worker-a")["item"]
    retired = store.reconcile_run(
        key, lambda run: {"run_id": run["id"], "handle": run["handle"], "state": state}
    )
    assert retired["item"]["run"] is None
    assert retired["item"]["phase"] == "triage"
    second = store.claim(key, "worker-b")["item"]
    assert second["epoch"] > first["epoch"]
    with pytest.raises(AgenticControlError) as error:
        store.heartbeat(key, "worker-a", first["epoch"])
    assert error.value.code == "E_WORKFLOW_FENCED"


def test_runtime_new_head_fences_owner_until_retirement(tmp_path, workflow_source):
    store = workflow_store(tmp_path)
    source = {**workflow_source, "kind": "pull_request", "head_sha": "a" * 40}
    key = store.intake("delivery-one", source)["item"]["source_key"]
    first = store.claim(key, "worker-a")["item"]
    store.heartbeat(key, "worker-a", first["epoch"], handle="provider-run-1")
    changed = store.intake(
        "delivery-two", {**source, "revision": 2, "head_sha": "b" * 40}
    )
    assert changed["item"]["phase"] == "retirement_required"
    with pytest.raises(AgenticControlError):
        store.claim(key, "worker-b")
    with pytest.raises(AgenticControlError):
        store.heartbeat(key, "worker-a", first["epoch"])
    store.reconcile_run(
        key,
        lambda run: {"run_id": run["id"], "handle": run["handle"], "state": "terminal"},
    )
    assert store.get(key)["phase"] == "intake"
    assert store.claim(key, "worker-b")["item"]["source"]["head_sha"] == "b" * 40


def test_runtime_reconciliation_rechecks_ownership_after_probe(
    tmp_path, workflow_source
):
    store = workflow_store(tmp_path)
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    store.claim(key, "worker-a")

    def observer(run):
        workflow_store(tmp_path).intake(
            "delivery-two", {**workflow_source, "revision": 2}
        )
        return {"run_id": run["id"], "handle": run["handle"], "state": "terminal"}

    with pytest.raises(AgenticControlError) as error:
        store.reconcile_run(key, observer)
    assert error.value.code == "E_WORKFLOW_FENCED"
    assert store.get(key)["run"] is not None


@pytest.mark.parametrize("state", ["closed", "merged", "missing"])
def test_runtime_external_state_never_certifies_cf_completion(
    tmp_path, workflow_source, state
):
    source = {
        **workflow_source,
        "kind": "pull_request",
        "head_sha": "a" * 40,
        "state": state,
    }
    store = workflow_store(tmp_path)
    item = store.intake("delivery-one", source)["item"]
    assert item["phase"] != "completed"
    with pytest.raises(AgenticControlError):
        store.claim(item["source_key"], "worker-a")


def test_runtime_handle_cannot_be_replaced(tmp_path, workflow_source):
    store = workflow_store(tmp_path)
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    item = store.claim(key, "worker-a")["item"]
    store.heartbeat(key, "worker-a", item["epoch"], handle="run-1")
    with pytest.raises(AgenticControlError):
        store.heartbeat(key, "worker-a", item["epoch"], handle="run-2")
    with pytest.raises(AgenticControlError):
        store.reconcile_run(
            key,
            lambda run: {"run_id": run["id"], "handle": "other", "state": "terminal"},
        )


def test_runtime_retry_budget_cannot_be_bypassed_by_reopening_store(
    tmp_path, workflow_source
):
    key = workflow_store(tmp_path).intake("delivery-one", workflow_source)["item"][
        "source_key"
    ]
    for _ in range(3):
        store = workflow_store(tmp_path)
        store.claim(key, "worker-a")
        store.reconcile_run(
            key,
            lambda run: {
                "run_id": run["id"],
                "handle": run["handle"],
                "state": "missing",
            },
        )
    with pytest.raises(AgenticControlError) as error:
        workflow_store(tmp_path).claim(key, "worker-b")
    assert error.value.code == "E_WORKFLOW_RETRY"


def test_runtime_stored_hash_drift_is_rejected(tmp_path, workflow_source):
    import sqlite3

    store = workflow_store(tmp_path)
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    with sqlite3.connect(store.path) as db:
        db.execute("UPDATE items SET sha=? WHERE key=?", ("0" * 64, key))
    with pytest.raises(AgenticControlError) as error:
        store.get(key)
    assert error.value.code == "E_WORKFLOW_INTEGRITY"


def test_runtime_two_processes_cannot_claim_same_item(tmp_path, workflow_source):
    import sys

    store = workflow_store(tmp_path)
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    script = """import json,sys
from factoryline.agentic_control import WorkflowEventStore,AgenticControlError
store=WorkflowEventStore(sys.argv[1], [('github','account-1','owner/repo')])
try:
 store.claim(sys.argv[2],sys.argv[3]); print('CLAIMED')
except AgenticControlError as e:
 print(e.code)
"""
    workers = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(tmp_path), key, owner],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for owner in ("worker-a", "worker-b")
    ]
    outputs = [worker.communicate(timeout=15) for worker in workers]
    assert all(worker.returncode == 0 for worker in workers), outputs
    assert sorted(out.strip() for out, _ in outputs) == [
        "CLAIMED",
        "E_WORKFLOW_RECOVERY_REQUIRED",
    ]
    assert workflow_store(tmp_path).get(key)["run"]["owner"] in {"worker-a", "worker-b"}


def test_runtime_interrupted_event_write_rolls_back_atomically(
    tmp_path, workflow_source, monkeypatch
):
    import sqlite3

    store = workflow_store(tmp_path)
    original = store._write

    def fail_after_write(db, item, action):
        original(db, item, action)
        raise RuntimeError("simulated interruption")

    monkeypatch.setattr(store, "_write", fail_after_write)
    with pytest.raises(RuntimeError, match="simulated interruption"):
        store.intake("delivery-one", workflow_source)
    with sqlite3.connect(store.path) as db:
        assert db.execute("SELECT count(*) FROM items").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM ingress").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM journal").fetchone()[0] == 0
    monkeypatch.setattr(store, "_write", original)
    assert store.intake("delivery-one", workflow_source)["status"] == "created"


def test_runtime_linked_storage_is_rejected(tmp_path, monkeypatch):
    import stat
    from types import SimpleNamespace
    from factoryline.agentic_control import _runtime_path

    directory = tmp_path / ".factory"
    directory.mkdir()
    original = Path.lstat

    def fake_junction(path, *args, **kwargs):
        if path == directory:
            return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", fake_junction)
    with pytest.raises(AgenticControlError) as error:
        _runtime_path(tmp_path)
    assert error.value.code == "E_WORKFLOW_PATH"


class _IncidentTestDriver:
    def __init__(
        self,
        *,
        state="missing",
        handle=None,
        launch_error=False,
        accepted_on_error=True,
        lookup_error=False,
    ):
        self.state = state
        self.handle = handle
        self.launch_error = launch_error
        self.accepted_on_error = accepted_on_error
        self.lookup_error = lookup_error
        self.launches = []

    def lookup(self, action_intent_id, intent):
        if self.lookup_error:
            raise OSError("simulated driver lookup failure")
        return {
            "action_intent_sha256": action_intent_id,
            "state": self.state,
            "handle": self.handle,
            "authoritative": self.state != "unknown",
        }

    def launch(self, run_id, action_intent_id, intent):
        self.launches.append((run_id, action_intent_id, intent))
        if self.launch_error:
            if self.accepted_on_error:
                self.handle = self.handle or "incident-handle-1"
                self.state = "live"
            else:
                self.handle = None
                self.state = "missing"
            raise OSError("simulated disconnect after accepted launch")
        self.handle = self.handle or "incident-handle-1"
        self.state = "live"
        return self.handle


def _incident_supervisor(tmp_path, driver, clock=None, *, store_factory=workflow_store):
    from factoryline.agentic_control import DurableIncidentDriver, INCIDENT_PHASES

    return DurableIncidentDriver(
        store_factory(tmp_path, clock),
        {"local-test": driver},
        authorizer=lambda owner, intent: owner == "worker-a",
        phase_verifiers={
            phase: {"test-verifier": lambda evidence: evidence}
            for phase in INCIDENT_PHASES
        },
        source_observer=lambda source: source,
    )


def _incident_success_evidence(
    item, result_sha256="3" * 64, outcome="succeeded", verifier_id="test-verifier"
):
    run = item["last_run"]
    binding = run["driver_binding"]
    return {
        "run_id": run["id"],
        "action_intent_sha256": binding["action_intent_sha256"],
        "source_sha256": binding["source_sha256"],
        "policy_sha256": binding["policy_sha256"],
        "outcome": outcome,
        "result_sha256": result_sha256,
        "verifier_id": verifier_id,
    }


def _launch_incident_phase(supervisor, key, **changes):
    arguments = {
        "owner": "worker-a",
        "phase": "detect",
        "driver_id": "local-test",
        "policy_sha256": "1" * 64,
        "action_sha256": "2" * 64,
    }
    arguments.update(changes)
    return supervisor.launch_phase(key, **arguments)


def _claim_proof_dispatch(supervisor, source, phase="verify"):
    store = supervisor.store
    item = store.intake("proof-request", source)["item"]
    key = item["source_key"]
    _, binding = supervisor._intent(item, phase, "1" * 64, "2" * 64, "local-test")
    claimed = store.claim(key, "worker-a", ttl=1, driver_binding=binding)["item"]
    return key, claimed["run"], binding


def test_proof_dispatch_reservation_fences_concurrent_requests_and_replacement_claims(
    tmp_path, local_workflow_source
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    def clock():
        return 100.0

    supervisor = _incident_supervisor(
        tmp_path, _IncidentTestDriver(), clock, store_factory=local_workflow_store
    )
    key, run, binding = _claim_proof_dispatch(supervisor, local_workflow_source)
    intent = binding["action_intent_sha256"]
    reopened = local_workflow_store(tmp_path, clock)
    start = Barrier(2, timeout=5)

    def reserve(store):
        start.wait()
        try:
            return store.reserve_factory_proof_dispatch(
                key, "worker-a", run["id"], intent
            )["status"]
        except AgenticControlError as error:
            return error.code

    with ThreadPoolExecutor(max_workers=2) as executor:
        statuses = list(executor.map(reserve, [supervisor.store, reopened]))
    assert sorted(statuses) == ["E_WORKFLOW_PROOF_DISPATCH_RESERVED", "reserved"]
    assert reopened.get(key)["run"]["proof_dispatch_reserved"] is True

    absent = reopened.reconcile_run(
        key,
        lambda current: {"run_id": current["id"], "handle": None, "state": "missing"},
    )["item"]
    assert (
        absent["run"] is None and absent["last_run"]["proof_dispatch_reserved"] is True
    )
    replacement = reopened.claim(key, "worker-a", driver_binding=binding)["item"]["run"]
    with pytest.raises(AgenticControlError) as error:
        reopened.reserve_factory_proof_dispatch(
            key, "worker-a", replacement["id"], intent
        )
    assert error.value.code == "E_WORKFLOW_PROOF_DISPATCH_RESERVED"
    reservations = [
        row
        for row in reopened.history(key)["events"]
        if row["action"] == "proof_dispatch_reserved"
    ]
    assert len(reservations) == 1
    assert reservations[0]["item"]["run"]["id"] == run["id"]


def test_factory_dispatch_reserves_one_bound_phase_and_rejects_replays(
    tmp_path, local_workflow_source
):
    store = local_workflow_store(tmp_path, lambda: 100.0)
    supervisor = _incident_supervisor(
        tmp_path,
        _IncidentTestDriver(),
        lambda: 100.0,
        store_factory=local_workflow_store,
    )
    key, run, binding = _claim_proof_dispatch(supervisor, local_workflow_source)
    intent = binding["action_intent_sha256"]

    reserved = store.reserve_factory_dispatch(
        key, "worker-a", run["id"], intent, "verify"
    )
    assert reserved["status"] == "reserved"
    assert reserved["item"]["run"]["proof_dispatch_reserved"] is True
    events = store.history(key)["events"]
    matching = [
        event for event in events if event["action"] == "proof_dispatch_reserved"
    ]
    assert len(matching) == 1
    assert matching[0]["item"]["run"]["id"] == run["id"]
    assert (
        matching[0]["item"]["run"]["driver_binding"]["action_intent_sha256"] == intent
    )

    for owner, replay_intent, code in (
        ("worker-a", intent, "E_WORKFLOW_PROOF_DISPATCH_RESERVED"),
        ("worker-b", intent, "E_WORKFLOW_FENCED"),
        ("worker-a", "b" * 64, "E_WORKFLOW_PROOF_DISPATCH"),
    ):
        with pytest.raises(AgenticControlError) as error:
            store.reserve_factory_dispatch(
                key, owner, run["id"], replay_intent, "verify"
            )
        assert error.value.code == code

    after = store.history(key)["events"]
    assert [event["action"] for event in after] == [event["action"] for event in events]
    assert store.get(key)["run"]["proof_dispatch_reserved"] is True


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ("remote", "E_WORKFLOW_PROOF_DISPATCH"),
        ("other-phase", "E_WORKFLOW_PROOF_DISPATCH"),
        ("wrong-run", "E_WORKFLOW_PROOF_DISPATCH"),
        ("wrong-intent", "E_WORKFLOW_PROOF_DISPATCH"),
        ("wrong-owner", "E_WORKFLOW_FENCED"),
        ("source-changed", "E_WORKFLOW_FENCED"),
        ("expired", "E_WORKFLOW_RECOVERY_REQUIRED"),
    ],
)
def test_proof_dispatch_rejects_unbound_or_stale_runs(
    tmp_path, local_workflow_source, workflow_source, change, code
):
    clock = [100.0]
    remote = change == "remote"
    source = workflow_source if remote else local_workflow_source
    supervisor = _incident_supervisor(
        tmp_path,
        _IncidentTestDriver(),
        lambda: clock[0],
        store_factory=workflow_store if remote else local_workflow_store,
    )
    key, run, binding = _claim_proof_dispatch(
        supervisor, source, "detect" if change == "other-phase" else "verify"
    )
    store = supervisor.store
    if change == "source-changed":
        store.intake("new-head", {**source, "revision": 2, "head_sha": "c" * 40})
    if change == "expired":
        clock[0] = run["expires_at"]
    with pytest.raises(AgenticControlError) as error:
        store.reserve_factory_proof_dispatch(
            key,
            "worker-b" if change == "wrong-owner" else "worker-a",
            "a" * 64 if change == "wrong-run" else run["id"],
            "b" * 64 if change == "wrong-intent" else binding["action_intent_sha256"],
        )
    assert error.value.code == code
    assert not any(
        row["action"] == "proof_dispatch_reserved"
        for row in store.history(key)["events"]
    )


def test_incident_driver_persists_hash_bound_checkpoint_across_restart(
    tmp_path, workflow_source
):
    store = workflow_store(tmp_path)
    key = store.intake("incident-detect", workflow_source)["item"]["source_key"]
    driver = _IncidentTestDriver()
    launched = _launch_incident_phase(_incident_supervisor(tmp_path, driver), key)
    assert launched["status"] == "launched"
    assert len(driver.launches) == 1
    binding = launched["item"]["run"]["driver_binding"]
    assert binding["action_intent_sha256"] == driver.launches[0][1]

    driver.state = "terminal"
    supervisor = _incident_supervisor(tmp_path, driver)
    terminal = _launch_incident_phase(supervisor, key)
    assert terminal["status"] == "retired"
    checkpoint = _incident_supervisor(tmp_path, driver).checkpoint(
        key, "worker-a", "detect", _incident_success_evidence(terminal["item"])
    )
    assert checkpoint["status"] == "checkpointed"
    saved = workflow_store(tmp_path).get(key)["incident"]["checkpoints"][0]
    assert saved["phase"] == "detect"
    assert saved["source_sha256"] == binding["source_sha256"]
    assert saved["policy_sha256"] == "1" * 64
    assert saved["action_sha256"] == "2" * 64
    assert saved["result_sha256"] == "3" * 64
    assert saved["owner_epoch"] == launched["item"]["run"]["epoch"]


@pytest.mark.parametrize("local", [False, True], ids=["github-issue", "local-mission"])
def test_incident_driver_recovers_launch_crash_without_duplicate_launch(
    tmp_path, workflow_source, local_workflow_source, local
):
    store_factory = local_workflow_store if local else workflow_store
    source = local_workflow_source if local else workflow_source
    key = store_factory(tmp_path).intake("incident-crash", source)["item"]["source_key"]
    driver = _IncidentTestDriver(launch_error=True)
    uncertain = _launch_incident_phase(
        _incident_supervisor(tmp_path, driver, store_factory=store_factory), key
    )
    assert uncertain["status"] == "unknown"
    assert len(driver.launches) == 1
    assert store_factory(tmp_path).get(key)["run"]["handle"] is None

    driver.launch_error = False
    recovered = _launch_incident_phase(
        _incident_supervisor(tmp_path, driver, store_factory=store_factory), key
    )
    assert recovered["status"] == "live"
    assert len(driver.launches) == 1
    assert store_factory(tmp_path).get(key)["run"]["handle"] == "incident-handle-1"


def test_incident_driver_recovers_handle_persistence_crash_after_lease_expiry(
    tmp_path, workflow_source, monkeypatch
):
    store = workflow_store(tmp_path, lambda: 100.0)
    key = store.intake("incident-handle-crash", workflow_source)["item"]["source_key"]
    driver = _IncidentTestDriver()
    from factoryline.agentic_control import WorkflowEventStore

    original_heartbeat = WorkflowEventStore.heartbeat

    def interrupted_heartbeat(self, *args, **kwargs):
        raise OSError("simulated crash after driver returned its handle")

    monkeypatch.setattr(WorkflowEventStore, "heartbeat", interrupted_heartbeat)
    uncertain = _launch_incident_phase(
        _incident_supervisor(tmp_path, driver, lambda: 100.0), key, ttl=1
    )
    assert uncertain["status"] == "unknown"
    assert len(driver.launches) == 1
    assert workflow_store(tmp_path, lambda: 100.0).get(key)["run"]["handle"] is None

    monkeypatch.setattr(WorkflowEventStore, "heartbeat", original_heartbeat)
    recovered = _launch_incident_phase(
        _incident_supervisor(tmp_path, driver, lambda: 102.0), key, ttl=1
    )
    assert recovered["status"] == "live"
    assert len(driver.launches) == 1
    assert workflow_store(tmp_path, lambda: 102.0).get(key)["run"]["handle"] == (
        "incident-handle-1"
    )


def test_incident_driver_never_launches_a_claim_expired_during_authorization(
    tmp_path, local_workflow_source
):
    clock = [100.0]
    supervisor = _incident_supervisor(
        tmp_path,
        _IncidentTestDriver(),
        lambda: clock[0],
        store_factory=local_workflow_store,
    )
    store = supervisor.store
    driver = supervisor.drivers["local-test"]
    key = store.intake("expire-before-launch", local_workflow_source)["item"][
        "source_key"
    ]
    expire_first_claim = True

    def authorize(owner, _intent):
        nonlocal expire_first_claim
        run = store.get(key)["run"]
        if expire_first_claim and run is not None:
            clock[0] = run["expires_at"]
            expire_first_claim = False
        return owner == "worker-a"

    supervisor.authorizer = authorize
    expired = _launch_incident_phase(supervisor, key, ttl=1)
    assert expired["status"] == "unknown"
    claim = expired["item"]["run"]
    assert claim["expires_at"] == clock[0] and claim["handle"] is None
    assert driver.launches == []

    driver.state = "unknown"
    assert _launch_incident_phase(supervisor, key)["item"]["run"] == claim
    assert driver.launches == []
    driver.state = "missing"
    absent = _launch_incident_phase(supervisor, key)
    assert absent["status"] == "retired" and absent["item"]["run"] is None
    assert driver.launches == []

    retried = _launch_incident_phase(supervisor, key)
    assert retried["status"] == "launched"
    assert len(driver.launches) == 1
    run_id, intent_id, _ = driver.launches[0]
    assert run_id != claim["id"]
    assert intent_id == claim["driver_binding"]["action_intent_sha256"]


def test_incident_driver_unknown_lookup_never_launches_and_missing_retry_is_bounded(
    tmp_path, workflow_source
):
    store = workflow_store(tmp_path)
    key = store.intake("incident-unknown", workflow_source)["item"]["source_key"]
    driver = _IncidentTestDriver(state="unknown", accepted_on_error=False)
    supervisor = _incident_supervisor(tmp_path, driver)
    unknown = _launch_incident_phase(supervisor, key)
    assert unknown["status"] == "unknown"
    assert driver.launches == []

    driver.lookup_error = True
    transport_error = _launch_incident_phase(supervisor, key)
    assert transport_error["status"] == "unknown"
    assert driver.launches == []
    driver.lookup_error = False
    driver.state = "missing"
    driver.launch_error = True
    first = _launch_incident_phase(supervisor, key)
    assert first["status"] == "unknown"
    assert len(driver.launches) == 1
    absent = _launch_incident_phase(supervisor, key)
    assert absent["status"] == "retired"
    assert len(driver.launches) == 1
    driver.launch_error = False
    retried = _launch_incident_phase(supervisor, key)
    assert retried["status"] == "launched"
    assert len(driver.launches) == 2


def test_incident_driver_fences_other_owner_and_rejects_changed_intent(
    tmp_path, workflow_source
):
    from factoryline.agentic_control import AgenticControlError

    store = workflow_store(tmp_path)
    key = store.intake("incident-fence", workflow_source)["item"]["source_key"]
    driver = _IncidentTestDriver()
    supervisor = _incident_supervisor(tmp_path, driver)
    supervisor.authorizer = lambda owner, intent: owner in {"worker-a", "worker-b"}
    _launch_incident_phase(supervisor, key)
    with pytest.raises(AgenticControlError) as error:
        _launch_incident_phase(supervisor, key, owner="worker-b")
    assert error.value.code == "E_WORKFLOW_FENCED"
    with pytest.raises(AgenticControlError) as intent_error:
        _launch_incident_phase(supervisor, key, policy_sha256="4" * 64)
    assert intent_error.value.code == "E_INCIDENT_INTENT"
    assert len(driver.launches) == 1


@pytest.mark.parametrize("outcome", ["failed", "cancelled"])
def test_incident_checkpoint_rejects_failed_or_unregistered_outcome(
    tmp_path, workflow_source, outcome
):
    from factoryline.agentic_control import AgenticControlError

    key = workflow_store(tmp_path).intake("incident-failed", workflow_source)["item"][
        "source_key"
    ]
    driver = _IncidentTestDriver()
    supervisor = _incident_supervisor(tmp_path, driver)
    _launch_incident_phase(supervisor, key)
    driver.state = "terminal"
    terminal = _launch_incident_phase(supervisor, key)
    with pytest.raises(AgenticControlError) as failed:
        supervisor.checkpoint(
            key,
            "worker-a",
            "detect",
            _incident_success_evidence(terminal["item"], outcome=outcome),
        )
    assert failed.value.code == "E_INCIDENT_EVIDENCE"
    with pytest.raises(AgenticControlError) as unregistered:
        supervisor.checkpoint(
            key,
            "worker-a",
            "detect",
            _incident_success_evidence(terminal["item"], verifier_id="fake-verifier"),
        )
    assert unregistered.value.code == "E_INCIDENT_TRUST"
    assert workflow_store(tmp_path).get(key).get("incident") is None


def test_incident_checkpoint_requires_fresh_source_and_success_verifier(
    tmp_path, workflow_source
):
    from factoryline.agentic_control import (
        AgenticControlError,
        DurableIncidentDriver,
        INCIDENT_PHASES,
    )

    key = workflow_store(tmp_path).intake("incident-source", workflow_source)["item"][
        "source_key"
    ]
    driver = _IncidentTestDriver()
    base = _incident_supervisor(tmp_path, driver)
    _launch_incident_phase(base, key)
    driver.state = "terminal"
    terminal = _launch_incident_phase(base, key)
    evidence = _incident_success_evidence(terminal["item"])

    changed_source = {**workflow_source, "revision": 2, "title": "Changed source"}
    stale = DurableIncidentDriver(
        workflow_store(tmp_path),
        {"local-test": driver},
        authorizer=lambda owner, intent: True,
        phase_verifiers={
            phase: {"test-verifier": lambda expected: expected}
            for phase in INCIDENT_PHASES
        },
        source_observer=lambda source: changed_source,
    )
    with pytest.raises(AgenticControlError) as stale_error:
        stale.checkpoint(key, "worker-a", "detect", evidence)
    assert stale_error.value.code == "E_INCIDENT_SOURCE"

    def verify_exact_result(expected):
        if expected["result_sha256"] != "3" * 64:
            return {**expected, "outcome": "failed"}
        return expected

    rejecting = DurableIncidentDriver(
        workflow_store(tmp_path),
        {"local-test": driver},
        authorizer=lambda owner, intent: True,
        phase_verifiers={
            phase: {"test-verifier": verify_exact_result} for phase in INCIDENT_PHASES
        },
        source_observer=lambda source: source,
    )
    with pytest.raises(AgenticControlError) as forged:
        rejecting.checkpoint(
            key,
            "worker-a",
            "detect",
            _incident_success_evidence(terminal["item"], result_sha256="9" * 64),
        )
    assert forged.value.code == "E_INCIDENT_EVIDENCE"
    assert workflow_store(tmp_path).get(key).get("incident") is None


def test_incident_launch_requires_current_caller_authorization(
    tmp_path, workflow_source
):
    from factoryline.agentic_control import (
        AgenticControlError,
        DurableIncidentDriver,
        INCIDENT_PHASES,
    )

    key = workflow_store(tmp_path).intake("incident-auth", workflow_source)["item"][
        "source_key"
    ]
    driver = _IncidentTestDriver()
    denied = DurableIncidentDriver(
        workflow_store(tmp_path),
        {"local-test": driver},
        authorizer=lambda owner, intent: False,
        phase_verifiers={
            phase: {"test-verifier": lambda expected: expected}
            for phase in INCIDENT_PHASES
        },
        source_observer=lambda source: source,
    )
    with pytest.raises(AgenticControlError) as error:
        _launch_incident_phase(denied, key)
    assert error.value.code == "E_INCIDENT_AUTHORITY"
    assert driver.launches == []
    assert workflow_store(tmp_path).get(key)["run"] is None


def test_incident_driver_rechecks_permission_after_lookup_before_launch(
    tmp_path, workflow_source
):
    from factoryline.agentic_control import (
        DurableIncidentDriver,
        AgenticControlError,
        INCIDENT_PHASES,
    )

    key = workflow_store(tmp_path).intake("incident-revoked-lookup", workflow_source)[
        "item"
    ]["source_key"]
    driver = _IncidentTestDriver()
    permitted = [True]

    def lookup_and_revoke(action_intent_id, intent):
        value = {
            "action_intent_sha256": action_intent_id,
            "state": "missing",
            "handle": None,
            "authoritative": True,
        }
        permitted[0] = False
        return value

    driver.lookup = lookup_and_revoke
    supervisor = DurableIncidentDriver(
        workflow_store(tmp_path),
        {"local-test": driver},
        authorizer=lambda owner, intent: permitted[0],
        phase_verifiers={
            phase: {"test-verifier": lambda expected: expected}
            for phase in INCIDENT_PHASES
        },
        source_observer=lambda source: source,
    )
    with pytest.raises(AgenticControlError) as error:
        _launch_incident_phase(supervisor, key)
    assert error.value.code == "E_INCIDENT_AUTHORITY"
    assert driver.launches == []
    assert workflow_store(tmp_path).get(key)["run"] is None


def test_incident_checkpoint_rechecks_revoked_permission_before_commit(
    tmp_path, workflow_source
):
    from factoryline.agentic_control import (
        DurableIncidentDriver,
        AgenticControlError,
        INCIDENT_PHASES,
    )

    key = workflow_store(tmp_path).intake(
        "incident-revoked-checkpoint", workflow_source
    )["item"]["source_key"]
    driver = _IncidentTestDriver()
    permitted = [True]

    def verify_then_revoke(expected):
        permitted[0] = False
        return expected

    supervisor = DurableIncidentDriver(
        workflow_store(tmp_path),
        {"local-test": driver},
        authorizer=lambda owner, intent: permitted[0],
        phase_verifiers={
            phase: {
                "test-verifier": verify_then_revoke
                if phase == "detect"
                else lambda expected: expected
            }
            for phase in INCIDENT_PHASES
        },
        source_observer=lambda source: source,
    )
    _launch_incident_phase(supervisor, key)
    driver.state = "terminal"
    terminal = _launch_incident_phase(supervisor, key)
    evidence = _incident_success_evidence(terminal["item"])
    with pytest.raises(AgenticControlError) as error:
        supervisor.checkpoint(key, "worker-a", "detect", evidence)
    assert error.value.code == "E_INCIDENT_AUTHORITY"
    persisted = workflow_store(tmp_path).get(key)
    assert persisted.get("incident") is None
    assert persisted["attempts"] == 1


def test_incident_driver_enforces_six_checkpoints_and_stops_at_review(
    tmp_path, workflow_source
):
    from factoryline.agentic_control import INCIDENT_PHASES

    store = workflow_store(tmp_path)
    key = store.intake("incident-phases", workflow_source)["item"]["source_key"]
    driver = _IncidentTestDriver()
    for index, phase in enumerate(INCIDENT_PHASES):
        driver.state = "missing"
        driver.handle = None
        supervisor = _incident_supervisor(tmp_path, driver)
        launched = _launch_incident_phase(
            supervisor,
            key,
            phase=phase,
            action_sha256=hashlib.sha256(phase.encode()).hexdigest(),
        )
        assert launched["status"] == "launched"
        driver.state = "terminal"
        terminal = _launch_incident_phase(
            _incident_supervisor(tmp_path, driver),
            key,
            phase=phase,
            action_sha256=hashlib.sha256(phase.encode()).hexdigest(),
        )
        assert terminal["status"] == "retired"
        result = _incident_supervisor(tmp_path, driver).checkpoint(
            key,
            "worker-a",
            phase,
            _incident_success_evidence(
                terminal["item"],
                hashlib.sha256(f"evidence-{index}".encode()).hexdigest(),
            ),
        )
    assert result["status"] == "pending_review"
    assert len(result["item"]["incident"]["checkpoints"]) == 6
    assert len(driver.launches) == 6


def github_intake_payload():
    return {
        "number": 172,
        "html_url": "https://github.com/owner/repo/pull/172",
        "base": {"repo": {"full_name": "owner/repo"}},
        "head": {"sha": "a" * 40},
        "state": "open",
        "merged": False,
        "updated_at": "2026-10-11T09:00:00Z",
        "title": "Review candidate",
    }


def test_sync_github_workflow_source_reads_bound_pr_and_deduplicates(
    tmp_path, monkeypatch
):
    from factoryline.agentic_control import sync_github_workflow_source

    calls = []

    def read(endpoint):
        calls.append(endpoint)
        return {"login": "account-1"} if endpoint == "user" else github_intake_payload()

    monkeypatch.setattr("factoryline.agentic_control._github_runtime_read", read)
    store = workflow_store(tmp_path)
    result = sync_github_workflow_source(store, "owner/repo", 172, kind="pull_request")
    assert result["item"]["source"]["head_sha"] == "a" * 40
    assert result["item"]["source"]["revision"] > 0
    assert (
        sync_github_workflow_source(store, "owner/repo", 172, kind="pull_request")[
            "status"
        ]
        == "duplicate"
    )
    assert calls == ["user", "repos/owner/repo/pulls/172"] * 2
    assert not any(result["authority"].values())


@pytest.mark.parametrize(
    "change",
    [
        {"html_url": "https://github.com/other/repo/pull/172"},
        {"number": True},
        {"updated_at": "2026-10-11T09:00:00"},
        {"head": None},
        {"head": {"sha": None}},
        {"base": {"repo": {"full_name": "other/repo"}}},
    ],
)
def test_sync_github_workflow_source_rejects_provider_mismatch(
    tmp_path, monkeypatch, change
):
    from factoryline.agentic_control import sync_github_workflow_source

    payload = {**github_intake_payload(), **change}
    monkeypatch.setattr(
        "factoryline.agentic_control._github_runtime_read",
        lambda endpoint: {"login": "account-1"} if endpoint == "user" else payload,
    )
    with pytest.raises(AgenticControlError):
        sync_github_workflow_source(
            workflow_store(tmp_path), "owner/repo", 172, kind="pull_request"
        )


def test_sync_github_workflow_source_rejects_account_before_repo_read(
    tmp_path, monkeypatch
):
    from factoryline.agentic_control import sync_github_workflow_source

    calls = []

    def read(endpoint):
        calls.append(endpoint)
        return {"login": "other-account"}

    monkeypatch.setattr("factoryline.agentic_control._github_runtime_read", read)
    with pytest.raises(AgenticControlError):
        sync_github_workflow_source(workflow_store(tmp_path), "owner/repo", 172)
    assert calls == ["user"]


def finish_workflow_phase(store, key):
    from factoryline.agentic_control import _sha

    claim = store.claim(key, "worker-a")["item"]
    run = claim["run"]
    store.heartbeat(key, "worker-a", run["epoch"], handle="driver:" + run["id"])
    store.reconcile_run(
        key,
        lambda current: dict(
            run_id=current["id"], handle=current["handle"], state="terminal"
        ),
    )
    kind = {
        "triage": "triage",
        "planning": "approved_plan",
        "building": "isolated_build",
        "auditing": "six_lane_audit",
        "reviewing": "independent_review",
    }[claim["phase"]]
    return dict(
        source_sha256=_sha(claim["source"]),
        run_id=run["id"],
        phase=claim["phase"],
        kind=kind,
        artifact_sha256="b" * 64,
        verifier_id="trusted-host",
    )


def test_runtime_advance_requires_each_verified_phase_and_never_merges(
    tmp_path, workflow_source
):
    store = workflow_store(tmp_path)
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    seen = []

    def verify(value):
        seen.append(value["kind"])
        return value

    store = workflow_store(
        tmp_path,
        phase_verifiers={"trusted-host": verify},
        source_observer=lambda source: source,
    )
    for target in ("planning", "building", "auditing", "reviewing", "ready_for_merge"):
        evidence = finish_workflow_phase(store, key)
        result = store.advance(key, target, evidence)
        assert result["item"]["phase"] == target
        assert result["item"]["attempts"] == 0
        assert not any(result["authority"].values())
        store = workflow_store(
            tmp_path,
            phase_verifiers={"trusted-host": verify},
            source_observer=lambda source: source,
        )
    assert seen == [
        "triage",
        "approved_plan",
        "isolated_build",
        "six_lane_audit",
        "independent_review",
    ]
    with pytest.raises(AgenticControlError):
        store.advance(key, "merged", evidence)


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_sha256", "c" * 64),
        ("run_id", "wrong-run"),
        ("phase", "planning"),
        ("kind", "approved_plan"),
        ("artifact_sha256", "bad"),
    ],
)
def test_runtime_advance_rejects_mismatched_evidence(
    tmp_path, workflow_source, field, value
):
    store = workflow_store(tmp_path)
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    evidence = {**finish_workflow_phase(store, key), field: value}
    with pytest.raises(AgenticControlError):
        store.advance(key, "planning", evidence)
    assert store.get(key)["phase"] == "triage"


def test_runtime_advance_rejects_absent_or_unverified_run(tmp_path, workflow_source):
    store = workflow_store(
        tmp_path,
        phase_verifiers={"trusted-host": lambda value: {**value, "kind": "invented"}},
        source_observer=lambda source: source,
    )
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    evidence = finish_workflow_phase(store, key)
    with pytest.raises(AgenticControlError):
        store.advance(key, "planning", evidence)
    run = store.claim(key, "worker-b")["item"]["run"]
    store.reconcile_run(
        key,
        lambda current: dict(
            run_id=current["id"], handle=current["handle"], state="missing"
        ),
    )
    with pytest.raises(AgenticControlError):
        store.advance(
            key,
            "planning",
            {**evidence, "run_id": run["id"]},
        )


def test_runtime_advance_fences_source_change_during_verification(
    tmp_path, workflow_source
):
    store = workflow_store(tmp_path)
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    evidence = finish_workflow_phase(store, key)

    def verify(supplied):
        store.intake("delivery-two", {**workflow_source, "revision": 2})
        return supplied

    store = workflow_store(
        tmp_path,
        phase_verifiers={"trusted-host": verify},
        source_observer=lambda source: source,
    )
    with pytest.raises(AgenticControlError) as error:
        store.advance(key, "planning", evidence)
    assert error.value.code == "E_WORKFLOW_FENCED"


def test_runtime_advance_without_registered_host_verifier_is_rejected(
    tmp_path, workflow_source
):
    store = workflow_store(tmp_path)
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    evidence = finish_workflow_phase(store, key)
    with pytest.raises(AgenticControlError) as error:
        store.advance(key, "planning", evidence)
    assert error.value.code == "E_WORKFLOW_TRUST"


def test_runtime_advance_remote_drift_without_ingress_is_reconciled(
    tmp_path, workflow_source
):
    store = workflow_store(
        tmp_path,
        phase_verifiers={"trusted-host": lambda value: value},
        source_observer=lambda source: {
            **source,
            "revision": 2,
            "title": "Changed remotely",
        },
    )
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    evidence = finish_workflow_phase(store, key)
    with pytest.raises(AgenticControlError) as error:
        store.advance(key, "planning", evidence)
    assert error.value.code == "E_WORKFLOW_FENCED"
    assert store.get(key)["source"]["revision"] == 2


def test_runtime_advance_live_run_cannot_use_previous_phase_evidence(
    tmp_path, workflow_source
):
    store = workflow_store(
        tmp_path,
        phase_verifiers={"trusted-host": lambda value: value},
        source_observer=lambda source: source,
    )
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    evidence = finish_workflow_phase(store, key)
    store.claim(key, "worker-b")
    with pytest.raises(AgenticControlError):
        store.advance(key, "planning", evidence)
    assert store.get(key)["run"]["owner"] == "worker-b"


def test_runtime_advance_requires_bound_handle_and_run_source(
    tmp_path, workflow_source
):
    from factoryline.agentic_control import _sha

    store = workflow_store(
        tmp_path,
        phase_verifiers={"trusted-host": lambda value: value},
        source_observer=lambda source: source,
    )
    key = store.intake("delivery-one", workflow_source)["item"]["source_key"]
    item = store.claim(key, "worker-a")["item"]
    run = item["run"]
    assert run["source_sha256"] == _sha(workflow_source)
    store.reconcile_run(
        key, lambda current: dict(run_id=current["id"], handle=None, state="terminal")
    )
    evidence = dict(
        source_sha256=_sha(workflow_source),
        run_id=run["id"],
        phase="triage",
        kind="triage",
        artifact_sha256="b" * 64,
        verifier_id="trusted-host",
    )
    with pytest.raises(AgenticControlError):
        store.advance(key, "planning", evidence)


@pytest.mark.parametrize("registry", [{}, {"host": None}, []])
def test_runtime_host_verifier_registration_rejects_invalid_registry(
    tmp_path, registry
):
    with pytest.raises(AgenticControlError) as error:
        workflow_store(tmp_path, phase_verifiers=registry)
    assert error.value.code == "E_WORKFLOW_TRUST"


def test_github_runtime_transport_forces_host_and_hides_provider_errors(monkeypatch):
    from factoryline.agentic_control import _github_runtime_read
    from types import SimpleNamespace

    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(
            returncode=1, stdout="", stderr="sensitive provider response"
        )

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(AgenticControlError) as error:
        _github_runtime_read("user")
    assert "sensitive" not in str(error.value)
    assert calls[0][0] == ["gh", "api", "--hostname", "github.com", "user"]
    assert calls[0][1]["timeout"] == 30


@pytest.mark.parametrize(
    "repository,number,kind",
    [
        ("../repo", 172, "issue"),
        ("owner/repo", True, "issue"),
        ("owner/repo", 0, "issue"),
        ("owner/repo", 172, "merge"),
    ],
)
def test_sync_github_workflow_source_bad_selector_never_reads_provider(
    tmp_path, monkeypatch, repository, number, kind
):
    from factoryline.agentic_control import sync_github_workflow_source

    def unexpected(endpoint):
        pytest.fail("invalid selector must not query provider")

    monkeypatch.setattr("factoryline.agentic_control._github_runtime_read", unexpected)
    with pytest.raises(AgenticControlError):
        sync_github_workflow_source(
            workflow_store(tmp_path), repository, number, kind=kind
        )


def test_sync_github_workflow_source_malformed_account_fails_closed(
    tmp_path, monkeypatch
):
    from factoryline.agentic_control import sync_github_workflow_source

    monkeypatch.setattr(
        "factoryline.agentic_control._github_runtime_read",
        lambda endpoint: {"login": []},
    )
    with pytest.raises(AgenticControlError):
        sync_github_workflow_source(workflow_store(tmp_path), "owner/repo", 172)


def test_runtime_history_pages_across_restart_without_replay(tmp_path, workflow_source):
    store = workflow_store(tmp_path)
    key = store.intake("first", workflow_source)["item"]["source_key"]
    store.intake("second", {**workflow_source, "revision": 2, "title": "Updated"})
    first = workflow_store(tmp_path).history(key, limit=1)
    second = workflow_store(tmp_path).history(key, after=first["next_cursor"], limit=1)
    assert first["has_more"] and not second["has_more"]
    assert first["events"][0]["item"]["source"]["revision"] == 1
    assert second["events"][0]["item"]["source"]["revision"] == 2
    assert second["next_cursor"] > first["next_cursor"]
    assert not any(first["authority"].values())
    assert store.get(key)["run"] is None
    assert store.history(key, after=second["next_cursor"])["events"] == []


@pytest.mark.parametrize(
    "options",
    [
        {"limit": 0},
        {"limit": 101},
        {"limit": True},
        {"after": -1},
        {"after": True},
        {"after": 2**63},
    ],
)
def test_runtime_history_rejects_invalid_pagination(tmp_path, workflow_source, options):
    store = workflow_store(tmp_path)
    key = store.intake("first", workflow_source)["item"]["source_key"]
    with pytest.raises(AgenticControlError, match="cursor|limit"):
        store.history(key, **options)


@pytest.mark.parametrize("payload", ["{}", "not json"])
def test_runtime_history_rejects_corrupt_snapshot(tmp_path, workflow_source, payload):
    import sqlite3

    store = workflow_store(tmp_path)
    key = store.intake("first", workflow_source)["item"]["source_key"]
    with sqlite3.connect(store.path) as db:
        db.execute("UPDATE journal SET payload=?", (payload,))
    with pytest.raises(AgenticControlError) as caught:
        store.history(key)
    assert caught.value.code == "E_WORKFLOW_INTEGRITY"


def test_runtime_history_does_not_include_other_items(tmp_path, workflow_source):
    store = workflow_store(tmp_path)
    key = store.intake("first", workflow_source)["item"]["source_key"]
    store.intake("other", {**workflow_source, "external_id": "18"})
    assert len(store.history(key)["events"]) == 1


@pytest.mark.parametrize("payload", ["not json", "[]", "null"])
def test_runtime_history_rejects_corrupt_current_item(
    tmp_path, workflow_source, payload
):
    import sqlite3

    store = workflow_store(tmp_path)
    key = store.intake("first", workflow_source)["item"]["source_key"]
    with sqlite3.connect(store.path) as db:
        db.execute("UPDATE items SET payload=?", (payload,))
    with pytest.raises(AgenticControlError) as caught:
        store.history(key)
    assert caught.value.code == "E_WORKFLOW_INTEGRITY"


def test_runtime_phase_uses_durable_control_plane_approval_after_restart(
    tmp_path, workflow_source
):
    from factoryline.control_plane import EvidenceStore, Principal

    store = workflow_store(
        tmp_path,
        phase_verifiers={"trusted-host": lambda v: v},
        source_observer=lambda s: s,
    )
    key = store.intake("first", workflow_source)["item"]["source_key"]
    triage = finish_workflow_phase(store, key)
    store.advance(key, "planning", triage)
    plan = finish_workflow_phase(store, key)
    controls = EvidenceStore(tmp_path / "approval.sqlite3")
    operator = Principal("operator", "tenant", ("operator",))
    approver = Principal("reviewer", "tenant", ("approver",))
    record = controls.put(
        operator,
        dict(
            schema="factory.workflow-approval.v1",
            tenant_id="tenant",
            expires_at="2099-01-01T00:00:00+00:00",
            phase_evidence=plan,
        ),
    )
    request = controls.request_approval(
        operator, "tenant", record["evidence_id"], "Review plan"
    )
    controls.decide_approval(
        approver, "tenant", request["approval_id"], "approved", "Reviewed bound plan"
    )
    reopened = EvidenceStore(controls.path)
    verifier = reopened.workflow_approval_verifier(
        operator,
        "tenant",
        request["approval_id"],
        resolve_principal=lambda subject, tenant: approver,
    )
    restarted = workflow_store(
        tmp_path,
        phase_verifiers={"trusted-host": verifier},
        source_observer=lambda s: s,
    )
    assert restarted.advance(key, "building", plan)["item"]["phase"] == "building"
    assert workflow_store(tmp_path).get(key)["last_run"] is None
    with pytest.raises(AgenticControlError):
        restarted.advance(key, "building", plan)
    assert reopened.verify_audit(operator, "tenant")["valid"]


def _session(path: Path, *entries: dict) -> Path:
    path.write_text(
        "".join(json.dumps(row) + "\n" for row in entries), encoding="utf-8"
    )
    return path


def _prompt(text: str) -> dict:
    return {"type": "user", "message": {"role": "user", "content": text}}


def _said(text: str) -> dict:
    return {
        "type": "assistant",
        "message": {"role": "assistant", "content": [{"type": "text", "text": text}]},
    }


def _tool(tool_id: str, name: str, result: str = "ok", error=False, **inputs) -> list:
    use = {"type": "tool_use", "id": tool_id, "name": name, "input": inputs}
    outcome = {
        "type": "tool_result",
        "tool_use_id": tool_id,
        "content": result,
        "is_error": error,
    }
    return [
        {"type": "assistant", "message": {"role": "assistant", "content": [use]}},
        {"type": "user", "message": {"role": "user", "content": [outcome]}},
    ]


def _stop_gate(tmp_path, capsys, monkeypatch, transcript, active=False, **extra):
    import io

    event = {
        "hook_event_name": "Stop",
        "cwd": str(tmp_path),
        "transcript_path": str(transcript),
        "stop_hook_active": active,
        **extra,
    }
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
    assert main(["agent", "stop-gate"]) == 0
    return json.loads(capsys.readouterr().out)


def test_stop_gate_blocks_a_done_claim_after_an_unverified_edit(
    tmp_path, capsys, monkeypatch
) -> None:
    transcript = _session(
        tmp_path / "session.jsonl",
        _prompt("fix the parser"),
        *_tool("t1", "Edit", file_path=str(tmp_path / "app.py")),
        _said("Fixed the bug, and all tests pass."),
    )
    decision = _stop_gate(tmp_path, capsys, monkeypatch, transcript)
    assert decision["decision"] == "block"
    assert "tests pass" in decision["reason"] and "app.py" in decision["reason"]
    assert "factory check" in decision["reason"]
    newest = _stop_gate(
        tmp_path,
        capsys,
        monkeypatch,
        transcript,
        last_assistant_message="It should work now.",
    )
    assert "should work" in newest["reason"]


@pytest.mark.parametrize(
    "claim",
    [
        "All fixed and verified.",
        "That resolves the issue.",
        "Ship it.",
        "All green!",
        "Looks good to me.",
        "The fix addresses the problem.",
    ],
)
def test_stop_gate_rechecks_success_language_after_later_edit(
    tmp_path, capsys, monkeypatch, claim
):
    transcript = _session(
        tmp_path / "session.jsonl",
        _prompt("fix the parser"),
        *_tool("t1", "Bash", "12 passed in 0.4s", command="python -m pytest -q"),
        *_tool("t2", "Edit", file_path="app.py"),
        _said(claim),
    )
    decision = _stop_gate(tmp_path, capsys, monkeypatch, transcript)
    assert decision.get("decision") == "block"
    assert "app.py" in decision["reason"]
    for message in (
        "I have not verified this.",
        "Ship it?",
        "Do not ship it.",
        "If all green, ship it.",
        "All green?",
        "The note says `Ship it`.",
    ):
        assert (
            _stop_gate(
                tmp_path,
                capsys,
                monkeypatch,
                transcript,
                last_assistant_message=message,
            )
            == {}
        )


def test_stop_gate_allows_a_claim_verified_after_the_last_edit(
    tmp_path, capsys, monkeypatch
) -> None:
    transcript = _session(
        tmp_path / "session.jsonl",
        _prompt("fix the parser"),
        *_tool("t1", "Edit", file_path="app.py"),
        *_tool("t2", "Bash", "12 passed in 0.4s", command="python -m pytest -q"),
        _said("Fixed the bug; all tests pass."),
    )
    assert _stop_gate(tmp_path, capsys, monkeypatch, transcript) == {}


@pytest.mark.parametrize(
    ("steps", "problem"),
    [
        (_tool("t2", "Bash", "Exit code 1", True, command="pytest"), "failed"),
        (
            _tool("t2", "Bash", "1 failed, 11 passed", command="pytest -q | tail -1"),
            "failed",
        ),
        (
            _tool("t2", "Bash", "started", command="npm test", run_in_background=True),
            "nothing has verified",
        ),
        (
            _tool("t2", "Bash", "8 passed", command="go test ./...")
            + _tool("t3", "Bash", command="sed -i 's/a/b/' app.go"),
            "nothing has verified",
        ),
        (
            _tool("t2", "Bash", "8 passed", command="cargo test")
            + _tool("t3", "Write", file_path="src/lib.rs"),
            "src/lib.rs",
        ),
    ],
)
def test_stop_gate_rejects_failed_background_or_stale_verification(
    tmp_path, capsys, monkeypatch, steps, problem
) -> None:
    transcript = _session(
        tmp_path / "session.jsonl",
        _prompt("fix it"),
        *_tool("t1", "Edit", file_path="app.py"),
        *steps,
        _said("Done. The fix is verified."),
    )
    decision = _stop_gate(tmp_path, capsys, monkeypatch, transcript)
    assert decision["decision"] == "block" and problem in decision["reason"]


@pytest.mark.parametrize(
    ("edits", "message"),
    [
        (
            _tool("t1", "Edit", file_path="app.py"),
            "I changed the parser but haven't run the tests yet.",
        ),
        (
            _tool("t1", "Edit", file_path="app.py"),
            "Here is the old log:\n```\nall tests pass\n```\nI have not rerun them.",
        ),
        (_tool("t1", "Write", file_path="README.md"), "Done, the docs are updated."),
        ([], "Yes, the tests pass on main according to CI."),
    ],
)
def test_stop_gate_allows_honest_reports_docs_and_no_edits(
    tmp_path, capsys, monkeypatch, edits, message
) -> None:
    transcript = _session(
        tmp_path / "session.jsonl", _prompt("status?"), *edits, _said(message)
    )
    assert _stop_gate(tmp_path, capsys, monkeypatch, transcript) == {}


def test_stop_gate_never_loops_and_reports_what_it_could_not_check(
    tmp_path, capsys, monkeypatch
) -> None:
    transcript = _session(
        tmp_path / "session.jsonl",
        _prompt("fix it"),
        *_tool("t1", "MultiEdit", file_path="app.py"),
        _said("All checks pass and it is ready to merge."),
    )
    again = _stop_gate(tmp_path, capsys, monkeypatch, transcript, active=True)
    assert set(again) == {"systemMessage"} and "unverified" in again["systemMessage"]
    missing = _stop_gate(tmp_path, capsys, monkeypatch, tmp_path / "gone.jsonl")
    assert (
        set(missing) == {"systemMessage"}
        and "could not read" in (missing["systemMessage"])
    )
    monkeypatch.setenv("FACTORY_STOP_GATE", "off")
    assert _stop_gate(tmp_path, capsys, monkeypatch, transcript) == {}


def test_stop_gate_install_merges_project_settings_once(tmp_path, capsys) -> None:
    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir()
    other = {"hooks": [{"type": "command", "command": "echo stop"}]}
    settings.write_text(
        json.dumps({"model": "opus", "hooks": {"Stop": [other]}}), encoding="utf-8"
    )
    for installed in (True, False):
        assert main(["agent", "stop-gate", "--install", "--root", str(tmp_path)]) == 0
        result = json.loads(capsys.readouterr().out)
        assert result["installed"] is installed
    data = json.loads(settings.read_text(encoding="utf-8"))
    assert data["model"] == "opus" and data["hooks"]["Stop"][0] == other
    commands = [
        hook["command"]
        for group in data["hooks"]["Stop"]
        for hook in group["hooks"]
        if "stop-gate" in hook["command"]
    ]
    assert len(commands) == 1 and data["hooks"]["Stop"][1]["hooks"][0]["timeout"] > 0


def test_stop_gate_ignores_edits_outside_the_project(
    tmp_path, capsys, monkeypatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    transcript = _session(
        tmp_path / "session.jsonl",
        _prompt("remember this"),
        *_tool("t1", "Write", file_path=str(tmp_path / "memory" / "notes.py")),
        _said("Done, I saved the note."),
    )
    assert _stop_gate(project, capsys, monkeypatch, transcript) == {}


def test_stop_gate_install_without_path_repairs_duplicates_and_switches_launchers(
    tmp_path, monkeypatch
):
    from factoryline.cli_agent import _install_stop_gate

    settings = tmp_path / ".claude/settings.json"
    monkeypatch.setenv("PATH", "")
    first = _install_stop_gate(tmp_path)
    assert first["installed"]
    initial = settings.read_bytes()
    for _ in range(2):
        rerun = _install_stop_gate(tmp_path)
        assert not rerun["installed"] and not rerun["updated"]
        assert settings.read_bytes() == initial
    gate = json.loads(initial)["hooks"]["Stop"][0]
    custom = {"type": "command", "command": "echo agent stop-gate"}
    mixed = {"hooks": [custom, {**gate["hooks"][0], "timeout": 60}]}
    settings.write_text(json.dumps({"hooks": {"Stop": [mixed, gate, gate]}}))
    monkeypatch.setattr(
        "shutil.which", lambda _: str(tmp_path / "tool bin/factory.exe")
    )
    fixed = _install_stop_gate(tmp_path)
    assert fixed["updated"] and not fixed["installed"]
    hooks = json.loads(settings.read_bytes())["hooks"]["Stop"]
    assert hooks == [
        {
            "hooks": [
                custom,
                {"type": "command", "command": fixed["command"], "timeout": 60},
            ]
        }
    ]
    monkeypatch.setattr("shutil.which", lambda _: None)
    assert _install_stop_gate(tmp_path)["updated"]
    assert json.loads(settings.read_bytes())["hooks"]["Stop"] == [mixed]


def test_stop_gate_install_repairs_a_stale_command(tmp_path, capsys) -> None:
    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir()
    stale = {"type": "command", "command": '"old/factory" agent stop-gate'}
    settings.write_text(
        json.dumps({"hooks": {"Stop": [{"hooks": [stale]}]}}), encoding="utf-8"
    )
    assert main(["agent", "stop-gate", "--install", "--root", str(tmp_path)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["installed"], result["updated"]) == (False, True)
    hooks = json.loads(settings.read_text(encoding="utf-8"))["hooks"]["Stop"]
    assert len(hooks) == 1 and hooks[0]["hooks"][0]["command"] == result["command"]


def test_stop_gate_claim_and_tool_classifiers_directly(tmp_path) -> None:
    from factoryline import cli_agent

    assert cli_agent._claims(
        "Fixed the parser. All tests pass.\n```\nready to merge\n```"
    ) == ["All tests pass", "Fixed"]
    assert cli_agent._claims("Tests are not passing yet; nothing is fixed.") == []
    assert cli_agent._claims("It `should work` once merged.") == []
    results = {"v": (False, "3 passed"), "f": (False, "2 failed, 1 passed")}
    verify = {"id": "v", "name": "Bash", "input": {"command": "uv run pytest -q"}}
    failed = {"id": "f", "name": "Bash", "input": {"command": "pytest | tail -1"}}
    assert cli_agent._tool_event(verify, results) == (
        "verify",
        "`uv run pytest -q`",
        True,
    )
    assert cli_agent._tool_event(failed, results)[2] is False
    unknown = {"id": "x", "name": "Bash", "input": {"command": "pytest"}}
    assert cli_agent._tool_event(unknown, results)[2] is False
    for command in ("git status 2>&1", "ls > /dev/null", "rg -n 'a -> b'"):
        assert (
            cli_agent._tool_event({"name": "Bash", "input": {"command": command}}, {})
            is None
        )
    for command in ("sed -i s/a/b/ x.py", "echo hi > x.py", "git checkout -- x.py"):
        event = cli_agent._tool_event(
            {"name": "Bash", "input": {"command": command}}, {}
        )
        assert event[0] == "edit"
    note = {"name": "PowerShell", "input": {"command": "Set-Content a.ps1 'x'"}}
    assert cli_agent._tool_event(note, {})[0] == "edit"
    root = tmp_path.resolve()
    assert cli_agent._code_edit(("edit", "Edit", str(root / "app.py")), root)
    assert not cli_agent._code_edit(("edit", "Edit", str(root / "README.md")), root)
    assert not cli_agent._code_edit(("edit", "Edit", str(root.parent / "x.py")), root)
    assert cli_agent._code_edit(("edit", "Bash `rm x`", ""), root)
    events = [("edit", "Edit app.py", "app.py"), ("verify", "`pytest`", False)]
    assert "failed" in cli_agent._unverified(events, root)
    assert cli_agent._unverified([*events, ("verify", "`pytest`", True)], root) is None


def test_stop_gate_blocks_done_while_hollow_mutants_survive(
    tmp_path, capsys, monkeypatch
) -> None:
    import factoryline.cli_deep_audit as cda

    run = {"survivors": [{"mutant_id": "0" * 16}], "survivor_count": 1}
    run.update(base="main", merge_base="abc")
    monkeypatch.setattr(cda, "read_hollow_run", lambda root: run)
    monkeypatch.setattr(cda, "_lane_merge_base", lambda root, base: (base, "abc"))
    transcript = _session(
        tmp_path / "session.jsonl", _prompt("status?"), _said("All done, tests pass.")
    )
    decision = _stop_gate(tmp_path, capsys, monkeypatch, transcript)
    assert decision["decision"] == "block"
    assert "1 surviving mutant" in decision["reason"]
    assert "factory.verify_fix" in decision["reason"]
    honest = _session(
        tmp_path / "honest.jsonl",
        _prompt("status?"),
        _said("One mutant still survives."),
    )
    assert _stop_gate(tmp_path, capsys, monkeypatch, honest) == {}
    monkeypatch.setattr(cda, "_lane_merge_base", lambda root, base: (base, "other"))
    assert _stop_gate(tmp_path, capsys, monkeypatch, transcript) == {}
    monkeypatch.setattr(cda, "_lane_merge_base", lambda root, base: (base, "abc"))
    run["survivors"] = []
    assert _stop_gate(tmp_path, capsys, monkeypatch, transcript) == {}
