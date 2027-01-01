import sys
import threading
import time
from types import SimpleNamespace
import json

import pytest
import factoryline.assembly_process as assembly_process
from factoryline.assembly_process import run_cli, run_cli_detailed
import ast
import textwrap
from factoryline.credential_role_constructor_provider import binding_dominates
import os
import signal
from pathlib import Path
from factoryline.assembly_process import MAX_STREAM_BYTES


def test_staged_worker_closes_all_pipes_after_shutdown(monkeypatch):
    from io import BytesIO, TextIOWrapper

    worker = assembly_process._StagedScanWorker()
    worker._proc = object()
    worker._unit = SimpleNamespace(close=lambda: None)
    worker._streams = pipes = (TextIOWrapper(BytesIO()), TextIOWrapper(BytesIO()))
    monkeypatch.setattr(assembly_process, "_stop", lambda proc, unit: True)
    stderr = BytesIO(b"diagnostic")
    assembly_process._drain_quietly(stderr)
    worker.close()
    worker.close()
    assert all(stream.closed for stream in (*pipes, stderr))


@pytest.mark.skipif(
    os.name != "nt" and sys.platform != "linux", reason="native identity unsupported"
)
def test_started_observer_matches_native_child_output_once(tmp_path):
    observed = []
    # A Windows venv launcher spawns another process with a different PID.
    native = getattr(sys, "_base_executable", None) or sys.executable
    payload = b"stdin-sentinel-939:\x00\xff\n"
    stdin_seen = []
    with pytest.raises(TypeError, match="stdin_bytes must be bytes"):
        run_cli_detailed(
            native,
            ["-c", "pass"],
            tmp_path,
            stdin_bytes="text",
            started_observer=observed.append,
            timeout=5,
        )
    assert not observed
    result = run_cli_detailed(
        native,
        [
            "-c",
            "import os, sys, time; print(os.getpid(), flush=True); "
            "sys.stderr.buffer.write(sys.stdin.buffer.read()); time.sleep(0.3)",
        ],
        tmp_path,
        started_observer=observed.append,
        stdin_bytes=payload,
        stderr_line=stdin_seen.append,
        timeout=5,
    )
    assert result["ok"] and result["streams_closed"]
    assert result["exit_code"] == 0
    assert stdin_seen == [payload]
    assert result["stderr"] == payload
    assert len(observed) == 1
    assert set(observed[0]) == {"pid", "creation"}
    assert observed[0]["pid"] == int(result["stdout"])
    assert observed[0]["creation"] is not None


@pytest.mark.parametrize("failure", ["callback", "missing_identity", "identity_error"])
def test_started_observer_failure_cleans_owned_child_and_streams(
    monkeypatch, tmp_path, failure
):
    observed, finished = [], []
    finish = assembly_process._finish_and_close

    def capture_finish(child, unit, readers, outputs, reason):
        result = finish(child, unit, readers, outputs, reason)
        finished.append(
            (child.poll(), result, [reader.is_alive() for reader in readers])
        )
        return result

    def observer(context):
        observed.append(context)
        if failure == "callback":
            raise ValueError("observer rejected")

    if failure == "missing_identity":
        monkeypatch.setattr(
            assembly_process, "_process_creation_identity", lambda pid: None
        )
    elif failure == "identity_error":

        def broken_identity(pid):
            raise ValueError("identity unreadable")

        monkeypatch.setattr(
            assembly_process, "_process_creation_identity", broken_identity
        )
    monkeypatch.setattr(assembly_process, "_finish_and_close", capture_finish)
    with pytest.raises((ValueError, RuntimeError)):
        run_cli_detailed(
            sys.executable,
            [
                "-c",
                "import sys,time; print('out',flush=True); print('err',file=sys.stderr,flush=True); time.sleep(30)",
            ],
            tmp_path,
            started_observer=observer,
        )
    assert len(finished) == 1
    exit_code, result, readers_alive = finished[0]
    assert exit_code is not None and result["cleanup_confirmed"]
    assert result["streams_closed"] and not any(readers_alive)
    assert len(observed) == (0 if failure == "identity_error" else 1)
    if failure == "missing_identity":
        assert observed[0]["creation"] is None


def test_started_observer_default_never_queries_identity(monkeypatch, tmp_path):
    def unexpected(pid):
        raise AssertionError("default launch must not query process creation")

    monkeypatch.setattr(assembly_process, "_process_creation_identity", unexpected)
    result = run_cli_detailed(sys.executable, ["-c", "print('unchanged')"], tmp_path)
    assert result["ok"]
    assert result["stdout"].splitlines() == [b"unchanged"]


@pytest.mark.parametrize("pid", [True, False, 0, -1, 2**32, 1.0, "1", None])
def test_coordinator_creation_identity_invalid_pid(pid):
    assert assembly_process._process_creation_identity(pid) is None
    assert assembly_process._windows_process_creation_identity(pid) is None


def _identity_api(monkeypatch, *, waits=(258, 258), ticks=123, opened=99, got=True):
    events = []
    wait_values = iter(waits)

    def get_times(handle, creation, *others):
        events.append("times")
        creation._obj.dwLowDateTime = ticks & 0xFFFFFFFF
        creation._obj.dwHighDateTime = ticks >> 32
        return got

    def wait(handle, timeout):
        assert handle == opened and timeout == 0
        events.append("wait")
        return next(wait_values)

    def open_process(access, inherit, pid):
        assert access == 0x00101000 and inherit is False and pid == 42
        events.append("open")
        return opened

    api = SimpleNamespace(
        OpenProcess=open_process,
        WaitForSingleObject=wait,
        GetProcessTimes=get_times,
        CloseHandle=lambda handle: events.append("close") or True,
    )
    monkeypatch.setattr(assembly_process, "_windows_identity_api", lambda: api)
    return api, events


def test_coordinator_windows_creation_identity_order_and_high_bits(monkeypatch):
    _, events = _identity_api(monkeypatch, ticks=2**40 + 123)
    assert assembly_process._windows_process_creation_identity(42) == (
        "windows:42:000001000000007b"
    )
    assert events == ["open", "wait", "times", "wait", "close"]


@pytest.mark.parametrize(
    "options,expected",
    [
        ({"opened": 0}, ["open"]),
        ({"waits": (0,)}, ["open", "wait", "close"]),
        ({"waits": (0xFFFFFFFF,)}, ["open", "wait", "close"]),
        ({"got": False}, ["open", "wait", "times", "close"]),
        ({"waits": (258, 0)}, ["open", "wait", "times", "wait", "close"]),
        ({"ticks": 0}, ["open", "wait", "times", "wait", "close"]),
    ],
)
def test_coordinator_windows_creation_identity_fail_closed(
    monkeypatch, options, expected
):
    _, events = _identity_api(monkeypatch, **options)
    assert assembly_process._windows_process_creation_identity(42) is None
    assert events == expected


@pytest.mark.parametrize(
    "operation", ["WaitForSingleObject", "GetProcessTimes", "CloseHandle"]
)
def test_coordinator_windows_creation_identity_exception_closes(monkeypatch, operation):
    api, events = _identity_api(monkeypatch)

    def fail(*args):
        events.append(operation)
        raise OSError("unreadable native observation")

    setattr(api, operation, fail)
    assert assembly_process._windows_process_creation_identity(42) is None
    assert events[-1] == ("CloseHandle" if operation == "CloseHandle" else "close")


def test_coordinator_windows_identity_api_and_close_failures(monkeypatch):
    api, _ = _identity_api(monkeypatch)
    api.CloseHandle = lambda handle: False
    assert assembly_process._windows_process_creation_identity(42) is None

    def unavailable():
        raise AttributeError("native API unavailable")

    monkeypatch.setattr(assembly_process, "_windows_identity_api", unavailable)
    assert assembly_process._windows_process_creation_identity(42) is None


@pytest.mark.skipif(os.name != "nt", reason="native Windows creation controls")
def test_coordinator_native_windows_creation_identity():
    import subprocess

    api = assembly_process._windows_identity_api()
    for name in [
        "OpenProcess",
        "WaitForSingleObject",
        "GetProcessTimes",
        "CloseHandle",
    ]:
        assert getattr(api, name).argtypes and getattr(api, name).restype

    first = assembly_process._process_creation_identity(os.getpid())
    assert first and first == assembly_process._process_creation_identity(os.getpid())
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        creationflags=assembly_process.WINDOWS_CREATE_NO_WINDOW,
    )
    try:
        identity = assembly_process._process_creation_identity(child.pid)
        assert identity and identity != first
        assert identity == assembly_process._process_creation_identity(child.pid)
    finally:
        child.terminate()
        child.wait(timeout=10)
    assert assembly_process._process_creation_identity(child.pid) is None


@pytest.mark.parametrize("state", ["Z", "X", "x", "RS", "?"])
def test_coordinator_linux_identity_rejects_dead_or_unknown_state(state):
    text = f"42 (command (with) parentheses) {state} " + "0 " * 18 + "123"
    assert assembly_process._linux_stat_start_ticks(text, 42) is None


def test_coordinator_linux_stat_identity_parser():
    text = "42 (command (with) parentheses) S " + "0 " * 18 + "123"
    assert assembly_process._linux_stat_start_ticks(text, 42) == "123"
    assert assembly_process._linux_stat_start_ticks(text, 43) is None
    for malformed in ["", "42 bad", "42 (x) S", text[:-3] + "-12", text[:-3] + "000"]:
        assert assembly_process._linux_stat_start_ticks(malformed, 42) is None


def test_coordinator_linux_identity_stability_and_errors(monkeypatch):
    monkeypatch.setattr(assembly_process.os, "name", "posix")
    monkeypatch.setattr(assembly_process.sys, "platform", "linux")
    values = iter(["linux:boot:42:123", "linux:boot:42:124"])
    monkeypatch.setattr(
        assembly_process, "_linux_creation_observation", lambda pid: next(values)
    )
    assert assembly_process._process_creation_identity(42) is None

    def fail(pid):
        raise PermissionError("unreadable")

    monkeypatch.setattr(assembly_process, "_linux_creation_observation", fail)
    assert assembly_process._process_creation_identity(42) is None
    monkeypatch.setattr(assembly_process.sys, "platform", "darwin")
    assert assembly_process._process_creation_identity(42) is None


def test_coordinator_linux_boot_identity_and_bounded_reads(monkeypatch, tmp_path):
    boot = "12345678-1234-1234-1234-123456789abc"
    stat = "42 (x) S " + "0 " * 18 + "123"
    monkeypatch.setattr(
        assembly_process,
        "_bounded_identity_text",
        lambda path, limit: boot if path.name == "boot_id" else stat,
    )
    assert assembly_process._linux_creation_observation(42) == f"linux:{boot}:42:123"
    boot = "not-a-boot-id"
    assert assembly_process._linux_creation_observation(42) is None
    boot = "zzzzzzzz-1234-1234-1234-123456789abc"
    assert assembly_process._linux_creation_observation(42) is None


def test_coordinator_identity_read_is_bounded(tmp_path):
    path = tmp_path / "identity"
    path.write_text("abc", encoding="ascii")
    assert assembly_process._bounded_identity_text(path, 3) == "abc"
    with pytest.raises(ValueError, match="oversized"):
        assembly_process._bounded_identity_text(path, 2)


@pytest.mark.skipif(sys.platform != "linux", reason="native Linux creation controls")
def test_coordinator_native_linux_creation_identity():
    import subprocess

    first = assembly_process._process_creation_identity(os.getpid())
    assert first and first == assembly_process._process_creation_identity(os.getpid())
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert assembly_process._process_creation_identity(child.pid) not in (
            None,
            first,
        )
    finally:
        child.terminate()
        child.wait(timeout=10)
    assert assembly_process._process_creation_identity(child.pid) is None


def test_success_preserves_both_streams(tmp_path):
    ok, output = run_cli(
        sys.executable,
        ["-c", "import sys; print('proof'); print('error', file=sys.stderr)"],
        tmp_path,
    )
    assert ok
    assert "proof" in output and "error" in output


def test_detailed_result_contains_cleanup_receipt(tmp_path):
    result = run_cli_detailed(sys.executable, ["-c", "print('proof')"], tmp_path)
    assert result["ok"] is True
    assert result["cleanup_confirmed"] is True
    assert result["streams_closed"] is True
    assert result["exit_code"] == 0
    assert result["reason"] is None
    assert "proof" in result["output"]


def test_child_phase_telemetry_preserves_detailed_result(tmp_path):
    from factoryline.ops_telemetry import _phase_telemetry

    command = ["-c", "print('phase-safe')"]
    expected = run_cli_detailed(sys.executable, command, tmp_path)
    with _phase_telemetry(0) as telemetry:
        observed = run_cli_detailed(sys.executable, command, tmp_path)
    fields = (
        "ok",
        "output",
        "stdout",
        "stderr",
        "cleanup_confirmed",
        "streams_closed",
        "reason",
        "exit_code",
    )
    assert {field: observed[field] for field in fields} == {
        field: expected[field] for field in fields
    }
    phases = {phase["phase"]: phase for phase in telemetry.snapshot()["phases"]}
    assert {"child_launch", "child_wait", "child_cleanup"} <= phases.keys()
    assert all(phases[name]["completed"] == 1 for name in phases)
    assert str(tmp_path) not in str(telemetry.snapshot())


def test_child_wait_error_keeps_cleanup_and_hides_error_from_telemetry(
    tmp_path, monkeypatch
):
    from factoryline.ops_telemetry import _phase_telemetry

    def fail_wait(*args, **kwargs):
        raise RuntimeError("PRIVATE CHILD ARGUMENT")

    monkeypatch.setattr(assembly_process, "_monitor", fail_wait)
    with _phase_telemetry(0) as telemetry:
        with pytest.raises(RuntimeError, match="PRIVATE CHILD ARGUMENT"):
            run_cli_detailed(
                sys.executable, ["-c", "import time; time.sleep(30)"], tmp_path
            )
    phases = {phase["phase"]: phase for phase in telemetry.snapshot()["phases"]}
    assert phases["child_wait"]["incomplete"] == 1
    assert phases["child_cleanup"]["completed"] == 1
    assert "PRIVATE CHILD ARGUMENT" not in str(telemetry.snapshot())


def test_lifecycle_receipt_overhead_is_measured_outside_receipt(
    tmp_path, capsys, monkeypatch
):
    from factoryline import provenance
    from factoryline.cli import main

    monkeypatch.chdir(tmp_path)
    started = time.perf_counter_ns()
    expected_exit = main(["plan"])
    baseline_elapsed_ns = time.perf_counter_ns() - started
    expected_output = capsys.readouterr().out

    started = time.perf_counter_ns()
    observed_exit = provenance.main(["plan"])
    observed_elapsed_ns = time.perf_counter_ns() - started
    observed_output = capsys.readouterr().out

    assert observed_exit == expected_exit == 0
    assert observed_output == expected_output
    assert baseline_elapsed_ns >= 0 and observed_elapsed_ns >= 0
    receipts = list((tmp_path / ".factory" / "ops" / "lifecycle").glob("*.json"))
    assert len(receipts) == 2
    measured = [
        path
        for path in receipts
        if "phase_telemetry" in path.read_text(encoding="utf-8")
    ]
    assert len(measured) == 1


def test_detailed_timeout_keeps_cleanup_receipt_explicit(tmp_path):
    result = run_cli_detailed(
        sys.executable, ["-c", "import time; time.sleep(30)"], tmp_path, timeout=0.2
    )
    assert result["ok"] is False
    assert result["cleanup_confirmed"] is True
    assert result["streams_closed"] is True
    assert result["reason"] == "stage timed out"
    assert "timed out" in result["output"]


def test_detailed_launch_failure_cannot_claim_cleanup(tmp_path):
    result = run_cli_detailed(str(tmp_path / "missing-cli"), [], tmp_path)
    assert result["ok"] is False
    assert result["cleanup_confirmed"] is False
    assert result["streams_closed"] is False
    assert result["reason"] == "launch failed"
    # Callers decode stdout/stderr before checking ok; the shape must match.
    assert (result["stdout"], result["stderr"]) == (b"", b"")


def test_meter_capture_of_a_missing_command_reports_instead_of_crashing(
    tmp_path, capsys
):
    from factoryline.cli import main

    code = main(
        [
            "meter",
            "--root",
            str(tmp_path),
            "--capture",
            "--",
            str(tmp_path / "no-such-cmd"),
        ]
    )
    assert code != 0


def test_cleanup_accepts_later_confirmed_empty_state_after_terminate_failure(
    monkeypatch,
):
    class Child:
        pid = 100

        def poll(self):
            return 0

    unit = assembly_process._CleanupUnit(pgid=100)
    termination_requests = []
    monkeypatch.setattr(assembly_process, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(assembly_process, "_posix_group_status", lambda pgid: True)
    monkeypatch.setattr(assembly_process, "_posix_processes", lambda: {})
    monkeypatch.setattr(
        assembly_process,
        "_terminate_unit",
        lambda child, cleanup: termination_requests.append((child, cleanup)) or False,
    )

    assert assembly_process._unit_status(Child(), unit) is True
    assert assembly_process._escaped_descendant_status(unit) is True
    assert assembly_process._await_cleanup(Child(), unit, terminate=True) is True
    assert len(termination_requests) == 1


@pytest.mark.parametrize(
    "snapshots,confirmed",
    [
        ([None, True], True),
        ([None, False], False),
        ([None, None, True], True),
        ([None, None, False], False),
        ([None, None], False),
        ([False], False),
    ],
)
def test_cleanup_requires_positive_descendant_snapshot(
    monkeypatch, snapshots, confirmed
):
    pending = list(snapshots)
    clock = SimpleNamespace(
        monotonic=lambda: 0.0 if pending else assembly_process.CLEANUP_TIMEOUT_SECONDS,
        sleep=lambda _: None,
    )
    monkeypatch.setattr(assembly_process, "time", clock)
    monkeypatch.setattr(assembly_process, "_unit_status", lambda *_: True)
    monkeypatch.setattr(
        assembly_process, "_escaped_descendant_status", lambda _: pending.pop(0)
    )
    unit = assembly_process._CleanupUnit(pgid=100)
    assert assembly_process._await_cleanup(None, unit, terminate=False) is confirmed
    assert not pending


@pytest.mark.parametrize(
    "group_status,expected", [(False, False), (None, False), (True, True)]
)
def test_cleanup_rejects_live_or_unknown_bound_group(
    monkeypatch, group_status, expected
):
    class Child:
        pid = 100

        def poll(self):
            return 0

    unit = assembly_process._CleanupUnit(pgid=100)
    monotonic_values = iter([0, 1])
    monkeypatch.setattr(assembly_process, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(
        assembly_process, "_posix_group_status", lambda pgid: group_status
    )
    monkeypatch.setattr(assembly_process, "_posix_processes", lambda: {})
    monkeypatch.setattr(assembly_process, "CLEANUP_TIMEOUT_SECONDS", 0)
    monkeypatch.setattr(
        assembly_process.time, "monotonic", lambda: next(monotonic_values)
    )
    monkeypatch.setattr(assembly_process.time, "sleep", lambda _: None)

    assert assembly_process._await_cleanup(Child(), unit, terminate=False) is expected


def test_unbound_windows_cleanup_uses_bounded_tree_fallback(monkeypatch):
    calls = []
    proc = assembly_process
    child = SimpleNamespace(pid=17, poll=lambda: 0, wait=lambda timeout: 0)
    monkeypatch.setattr(proc, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(
        proc.subprocess, "run", lambda args, **kw: calls.append((args, kw))
    )
    proc._emergency_terminate(child)
    assert proc._terminate_unit(child, proc._CleanupUnit(pgid=17)) is False
    assert len(calls) == 2
    for argv, options in calls:
        assert argv == ["taskkill", "/PID", "17", "/T", "/F"]
        assert options["timeout"] == proc.CLEANUP_TIMEOUT_SECONDS
        assert options["creationflags"] == proc.WINDOWS_CREATE_NO_WINDOW
        assert options["stdout"] == options["stderr"] == proc.subprocess.DEVNULL


@pytest.mark.parametrize(("late_total", "listed"), [(3, 2), (2, 1)])
def test_windows_cleanup_rejects_incomplete_snapshot(monkeypatch, late_total, listed):
    """A late child or truncated PID list invalidates even a signalled snapshot."""
    terminated = []
    api = SimpleNamespace(
        TerminateJobObject=lambda *_: terminated.append(True) or True,
        WaitForSingleObject=lambda *_: 0,
    )
    child = SimpleNamespace(pid=10, poll=lambda: 0)
    monkeypatch.setattr(assembly_process, "MEMBER_LIST_SETTLE_SECONDS", 0.05)
    unit = assembly_process._CleanupUnit(pgid=10, job_handle=123)

    def query(job, kind, value):
        assert job == 123
        if kind == 1:
            value.counts[1] = late_total if terminated else 2
        else:
            assert kind == 3
            value.assigned, value.listed = 2, listed
            value.pids[:2] = [10, 11]

    monkeypatch.setattr(assembly_process, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(
        assembly_process.ctypes, "WinDLL", lambda *_: api, raising=False
    )
    monkeypatch.setattr(assembly_process, "_windows_job_query", query)
    monkeypatch.setattr(assembly_process, "_windows_open_member", lambda k, j, pid: pid)
    monkeypatch.setattr(assembly_process, "_windows_identity_api", lambda: api)
    assert assembly_process._terminate_unit(child, unit)
    assert assembly_process._unit_status(child, unit) is None


@pytest.mark.parametrize("unsettled", ["unlisted", "refused", "joining"])
@pytest.mark.parametrize(("bad_reads", "members"), [(3, [10]), (None, None)])
def test_windows_snapshot_waits_for_settled_membership(
    monkeypatch, unsettled, bad_reads, members
):
    """A member can be unlisted, refuse access or join while the job is read."""
    reads, opened, closed = [], [], []

    def bad(kind):
        return unsettled == kind and (bad_reads is None or len(reads) <= bad_reads)

    def query(job, kind, value):
        if kind == 1:
            value.counts[1] = 1 + (len(reads) if bad("joining") else 9)
            return
        reads.append(job)
        value.assigned, value.listed = 1 + bad("unlisted"), 1
        value.pids[0] = 10

    def open_member(kernel32, job, pid):
        if bad("refused"):
            raise OSError("access denied")
        opened.append(pid)
        return pid

    api = SimpleNamespace(CloseHandle=closed.append)
    monkeypatch.setattr(assembly_process, "MEMBER_LIST_SETTLE_SECONDS", 0.2)
    monkeypatch.setattr(assembly_process, "_windows_job_query", query)
    monkeypatch.setattr(assembly_process, "_windows_open_member", open_member)
    monkeypatch.setattr(assembly_process, "_windows_identity_api", lambda: api)
    monkeypatch.setattr(
        assembly_process, "os", SimpleNamespace(name="nt", getpid=os.getpid)
    )
    unit = assembly_process._CleanupUnit(pgid=10, job_handle=123)
    assembly_process._windows_snapshot(unit, assembly_process._windows_job_counts(123))
    assert unit.members == members and len(reads) > 1
    assert len(opened) - len(closed) == len(members or [])


def test_windows_snapshot_closes_each_handle_once_when_counts_fail(monkeypatch):
    """A second close could hit a handle that another thread was just given."""
    closed = []
    api = SimpleNamespace(CloseHandle=closed.append)
    monkeypatch.setattr(assembly_process, "_windows_job_counts", lambda job: None)
    monkeypatch.setattr(assembly_process, "_windows_job_members", lambda job: [77])
    monkeypatch.setattr(assembly_process, "_windows_identity_api", lambda: api)
    unit = assembly_process._CleanupUnit(pgid=10, job_handle=123)
    assembly_process._windows_snapshot(unit, (1, 1))
    assert unit.members is None and closed == [77]


def test_windows_exited_root_observes_remaining_member(monkeypatch):
    child = SimpleNamespace(poll=lambda: 0)
    unit = assembly_process._CleanupUnit(pgid=10, job_handle=123)
    api = SimpleNamespace(WaitForSingleObject=lambda *_: 258)

    def query(job, kind, value):
        assert job == 123 and kind == 1
        value.counts[1] = 2

    monkeypatch.setattr(assembly_process, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(assembly_process, "_windows_job_query", query)
    monkeypatch.setattr(assembly_process, "_windows_job_members", lambda job: [11])
    monkeypatch.setattr(assembly_process, "_windows_identity_api", lambda: api)
    assert assembly_process._unit_status(child, unit) is False


@pytest.mark.skipif(os.name != "nt", reason="native Windows Job Object members")
def test_windows_cleanup_waits_for_descendants_to_finish_exiting(tmp_path):
    api = assembly_process._windows_identity_api()
    parent = (
        "import subprocess,sys,time;"
        "p=subprocess.Popen([sys.executable,'-I','-c','import time;time.sleep(60)']);"
        "print(p.pid,flush=True);time.sleep(60)"
    )
    for _ in range(5):
        child, unit, error = assembly_process._launch(
            sys.executable, ["-I", "-c", parent], tmp_path
        )
        assert error is None
        descendant = None
        try:
            pids = []
            reader = threading.Thread(
                target=lambda pipe=child.stdout, out=pids: out.append(
                    pipe.readline(32)
                ),
                daemon=True,
            )
            reader.start()
            reader.join(timeout=5)
            assert not reader.is_alive() and pids[0].strip().isdigit()
            descendant = api.OpenProcess(0x00100000, False, int(pids[0]))
            assert descendant and api.WaitForSingleObject(descendant, 0) != 0
            assert assembly_process._stop(child, unit) is True
            assert api.WaitForSingleObject(descendant, 0) == 0
        finally:
            assembly_process._stop(child, unit)
            unit.close()
            child.stdout.close()
            child.stderr.close()
            if descendant:
                api.CloseHandle(descendant)
    assert unit.members == []


@pytest.mark.skipif(os.name != "nt", reason="native Windows Job Object members")
def test_windows_cleanup_stays_unconfirmed_when_job_members_are_unreadable(
    monkeypatch, tmp_path
):
    child, unit, error = assembly_process._launch(
        sys.executable, ["-I", "-c", "import time;time.sleep(60)"], tmp_path
    )
    assert error is None

    def refuse(*_args):
        raise OSError("access denied")

    monkeypatch.setattr(assembly_process, "_windows_open_member", refuse)
    monkeypatch.setattr(assembly_process, "CLEANUP_TIMEOUT_SECONDS", 1.0)
    try:
        assert assembly_process._stop(child, unit) is False
        assert child.poll() is not None
        monkeypatch.undo()
        monkeypatch.setattr(assembly_process, "CLEANUP_TIMEOUT_SECONDS", 0.2)
        assert assembly_process._await_cleanup(child, unit, terminate=False) is False
        assembly_process._terminate_unit(child, unit)
        assert assembly_process._unit_status(child, unit) is None
    finally:
        unit.close()
        child.stdout.close()
        child.stderr.close()


@pytest.mark.parametrize(
    "process_snapshot",
    [{101: assembly_process._PosixProcess(101, 1, 101, "escaped")}, None],
)
def test_cleanup_rejects_live_or_unknown_escaped_descendant(
    monkeypatch, process_snapshot
):
    class Child:
        pid = 100

        def poll(self):
            return 0

    unit = assembly_process._CleanupUnit(pgid=100)
    unit.observed_descendants[101] = "escaped"
    monkeypatch.setattr(assembly_process, "CLEANUP_TIMEOUT_SECONDS", 0)
    monkeypatch.setattr(assembly_process, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(assembly_process, "_posix_group_status", lambda pgid: True)
    monkeypatch.setattr(assembly_process, "_posix_processes", lambda: process_snapshot)

    assert assembly_process._unit_status(Child(), unit) is True
    assert assembly_process._escaped_descendant_status(unit) is (
        False if process_snapshot is not None else None
    )
    assert assembly_process._await_cleanup(Child(), unit, terminate=False) is False


def test_every_workflow_limits_the_default_token():
    import yaml

    workflows = sorted(Path(".github/workflows").glob("*.y*ml"))
    assert workflows
    for path in workflows:
        granted = yaml.safe_load(path.read_text(encoding="utf-8"))["permissions"]
        writes = {name for name, level in granted.items() if level == "write"}
        # The registry workflow has one job, which signs in with its own identity.
        assert writes <= ({"id-token"} if path.name == "mcp-registry.yml" else set())


def test_intellij_retries_do_not_reuse_a_failed_dependency_lookup():
    # Gradle stores a failed verifier download in its configuration cache, so a
    # retry that reads the cache fails again without contacting the repository.
    workflow = Path(".github/workflows/intellij-plugin.yml").read_text(encoding="utf-8")
    calls = [line for line in workflow.splitlines() if "./gradlew " in line]
    assert len(calls) == 3
    assert [line for line in calls if "--no-configuration-cache" not in line] == []


def test_observed_posix_descendant_outside_cleanup_group_blocks_receipt(monkeypatch):
    unit = assembly_process._CleanupUnit(pgid=100)
    snapshot = {
        100: assembly_process._PosixProcess(100, 1, 100, "root"),
        101: assembly_process._PosixProcess(101, 100, 101, "escaped"),
    }
    monkeypatch.setattr(assembly_process, "_posix_processes", lambda: snapshot)
    monkeypatch.setattr(assembly_process.os, "name", "posix")
    assembly_process._observe_descendants(SimpleNamespace(pid=100), unit)
    assert unit.observed_descendants == {101: "escaped"}
    assert assembly_process._escaped_descendant_status(unit) is False


@pytest.mark.parametrize(
    "output,expected",
    [
        ("1 0 0 Ss\n101 1 100 Z+\n102 1 100 Z\n", True),
        ("101 1 100 Z\n102 1 100 S+\n", False),
        ("101 1 100 Z\ninvalid\n", None),
        ("101 1 100 R\n101 1 100 Z\n", None),
        ("101 1 101 S\n", None),
        ("", None),
        (None, None),
    ],
)
def test_darwin_group_requires_positive_zombie_only_snapshot(
    monkeypatch, output, expected
):
    monkeypatch.setattr(assembly_process.sys, "platform", "darwin")
    monkeypatch.setattr(assembly_process, "_posix_group_members", lambda pgid: None)
    monkeypatch.setattr(
        assembly_process,
        "os",
        SimpleNamespace(name="posix", killpg=lambda pgid, sig: None),
    )

    def snapshot(command, **kwargs):
        assert command == ["ps", "-axo", "pid=,ppid=,pgid=,stat="]
        return SimpleNamespace(returncode=int(output is None), stdout=output)

    monkeypatch.setattr(assembly_process.subprocess, "run", snapshot)
    assert assembly_process._posix_group_status(100) is expected


def test_posix_snapshot_accepts_host_owned_zero_process_group(monkeypatch):
    class _Result:
        returncode = 0
        stdout = "    1     0     0 Sun Sep  6 00:00:00 2026\n  100     1   100 Sun Sep  6 00:00:00 2026\n"

    monkeypatch.setattr(assembly_process.os, "name", "posix")
    monkeypatch.setattr(
        assembly_process.subprocess, "run", lambda *args, **kwargs: _Result()
    )
    snapshot = assembly_process._posix_processes()
    assert snapshot is not None
    assert snapshot[1].pgid == 0
    assert snapshot[100].pgid == 100


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_output_overflow_cannot_pass(tmp_path, stream):
    ok, output = run_cli(
        sys.executable,
        ["-c", f"import sys; sys.{stream}.write('x'*100000)"],
        tmp_path,
        max_stream_bytes=1024,
    )
    assert not ok
    assert "output limit" in output
    assert len(output) < 1400


def test_monitor_rechecks_stream_failure_at_completion(monkeypatch):
    failed = assembly_process.threading.Event()

    class _Child:
        def poll(self):
            failed.set()
            return 0

    class _Reader:
        def is_alive(self):
            return False

    monkeypatch.setattr(assembly_process, "_observe_descendants", lambda *_: None)
    reason = assembly_process._monitor(
        _Child(),
        object(),
        [_Reader()],
        failed,
        None,
        time.monotonic() + 10,
    )

    assert reason == "output limit exceeded or stream read failed"


@pytest.mark.parametrize("cancel", [False, True])
def test_deadline_and_cancellation_are_bounded(tmp_path, cancel):
    start = time.monotonic()
    ok, output = run_cli(
        sys.executable,
        ["-c", "import time; time.sleep(30)"],
        tmp_path,
        timeout=0.2,
        heartbeat=(lambda: False) if cancel else None,
    )
    assert not ok
    assert ("stop requested" if cancel else "timed out") in output
    assert time.monotonic() - start < 10


def test_nonzero_exit_and_invalid_bytes(tmp_path):
    ok, output = run_cli(
        sys.executable,
        ["-c", "import sys; sys.stdout.buffer.write(b'\\xff'); sys.exit(3)"],
        tmp_path,
    )
    assert not ok and "\ufffd" in output


def test_heartbeat_exception_is_not_success(tmp_path):
    def broken():
        raise RuntimeError("monitor failed")

    with pytest.raises(RuntimeError, match="monitor failed"):
        run_cli(
            sys.executable,
            ["-c", "import time; time.sleep(30)"],
            tmp_path,
            heartbeat=broken,
        )


def test_missing_cli_is_failure(tmp_path):
    assert run_cli(str(tmp_path / "missing-cli"), [], tmp_path)[0] is False


@pytest.mark.parametrize("deadline", [float("nan"), float("inf"), 0, -1])
def test_invalid_deadlines_cannot_disable_bounds(tmp_path, deadline):
    with pytest.raises(ValueError):
        run_cli(sys.executable, ["-c", "pass"], tmp_path, timeout=deadline)


def test_inherited_pipe_does_not_hang_caller(tmp_path):
    # A short-lived descendant inherits pipes after its parent exits. Even if
    # Windows cannot find that exited parent, caller cleanup remains bounded.
    code = "import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time; time.sleep(1)'])"
    start = time.monotonic()
    ok, output = run_cli(sys.executable, ["-c", code], tmp_path, timeout=0.2)
    assert not ok and "timed out" in output
    assert time.monotonic() - start < 10


def test_windows_child_is_bound_before_resume(monkeypatch, tmp_path):
    events = []

    class Child:
        pid = 42
        _handle = 99

    monkeypatch.setattr(assembly_process.os, "name", "nt")
    monkeypatch.setattr(
        assembly_process.subprocess,
        "Popen",
        lambda *args, **kwargs: (events.append(("launch", kwargs)) or Child()),
    )
    monkeypatch.setattr(
        assembly_process,
        "_windows_job",
        lambda child: (events.append("job") or (7, None)),
    )
    monkeypatch.setattr(
        assembly_process,
        "_resume_windows_process",
        lambda child: (events.append("resume") or (True, None)),
    )

    child, unit, error = assembly_process._launch("worker", [], tmp_path)

    assert error is None
    assert child is not None and unit is not None
    assert events[0][0] == "launch"
    assert events[0][1]["creationflags"] & assembly_process.WINDOWS_CREATE_SUSPENDED
    assert events[1:] == ["job", "resume"]


def test_windows_resume_failure_returns_non_success(monkeypatch, tmp_path):
    events = []

    class Child:
        pid = 42
        _handle = 99

        def poll(self):
            return None

        def kill(self):
            events.append("kill")

    monkeypatch.setattr(assembly_process.os, "name", "nt")
    monkeypatch.setattr(
        assembly_process.subprocess, "Popen", lambda *args, **kwargs: Child()
    )
    monkeypatch.setattr(
        assembly_process,
        "_windows_job",
        lambda child: (events.append("job") or (7, None)),
    )
    monkeypatch.setattr(
        assembly_process,
        "_resume_windows_process",
        lambda child: (False, "resume failed"),
    )
    monkeypatch.setattr(
        assembly_process,
        "_terminate_unit",
        lambda child, unit: events.append("terminate") or True,
    )
    monkeypatch.setattr(
        assembly_process._CleanupUnit, "close", lambda self: events.append("close")
    )

    child, unit, error = assembly_process._launch("worker", [], tmp_path)

    assert child is None and unit is None
    assert error == "resume failed"
    assert events == ["job", "terminate", "close"]


def test_shared_measure_call_facade_preserves_return_and_records_phase():
    from factoryline.ops_telemetry import _phase_telemetry

    with _phase_telemetry(0) as telemetry:
        value = assembly_process._measure_call("source_parse", lambda item: item, 17)

    assert value == 17
    phases = {item["phase"]: item for item in telemetry.snapshot()["phases"]}
    assert phases["source_parse"]["calls"] == 1
    assert phases["source_parse"]["completed"] == 1


"""Source-only ordering controls for branch-local response evidence."""


@pytest.mark.parametrize(
    "body,expected",
    [
        ("data = {}\nassert data", True),
        ("if condition:\n    data = {}\n    assert data", True),
        ("data = {}\nif condition:\n    assert data", True),
        ("if condition:\n    pass\nelse:\n    data = {}\n    assert data", True),
        ("if condition:\n    data = {}\nassert data", False),
        ("if condition:\n    data = {}\nelse:\n    assert data", False),
        ("assert data\ndata = {}", False),
        ("for item in items:\n    data = {}\nassert data", False),
        ("while condition:\n    data = {}\nassert data", False),
        ("try:\n    data = {}\nexcept Exception:\n    pass\nassert data", False),
        ("try:\n    data = {}\n    assert data\nexcept Exception:\n    pass", True),
        ("data = {}\ndef inner():\n    assert data", False),
        ("def inner():\n    data = {}\nassert data", False),
        ("data = {}\nclass Inner:\n    assert data", False),
    ],
)
def test_binding_order_requires_the_same_execution_branch(body, expected):
    tree = ast.parse("def outer():\n" + textwrap.indent(body, "    "))
    scope = tree.body[0]
    parents = {
        id(child): node
        for node in ast.walk(tree)
        for child in ast.iter_child_nodes(node)
    }
    binding = next(node for node in ast.walk(scope) if isinstance(node, ast.Assign))
    use = next(node for node in ast.walk(scope) if isinstance(node, ast.Assert))
    before = ast.dump(tree, include_attributes=True)
    assert binding_dominates(binding, use, parents, scope) is expected
    assert ast.dump(tree, include_attributes=True) == before


def test_assignment_cannot_prove_its_own_rhs_and_malformed_parents_fail_closed():
    tree = ast.parse("def outer():\n    data = source(data)\n")
    scope = tree.body[0]
    binding = scope.body[0]
    use = binding.value
    parents = {
        id(child): node
        for node in ast.walk(tree)
        for child in ast.iter_child_nodes(node)
    }
    assert not binding_dominates(binding, use, parents, scope)
    assert not binding_dominates(binding, use, {}, scope)
    assert not binding_dominates(binding, use, parents, tree)
    assert not binding_dominates(binding, use, {id(use): use}, scope)


@pytest.mark.parametrize(
    ("change", "event", "expected"),
    [
        ("README.md", "pull_request", "docs-only"),
        ("docs/OVERVIEW.md", "pull_request", "docs-only"),
        ("docs/START_HERE.md", "pull_request", "docs-only"),
        ("all", "pull_request", "docs-only"),
        ("other-doc", "pull_request", "full"),
        ("source", "pull_request", "full"),
        ("mixed", "pull_request", "full"),
        ("rename", "pull_request", "full"),
        ("mode", "pull_request", "full"),
        ("add", "pull_request", "full"),
        ("delete", "pull_request", "full"),
        ("empty", "pull_request", "full"),
        ("bad-base", "pull_request", None),
        ("wrong-head", "pull_request", None),
        ("README.md", "push", "full"),
    ],
)
def test_ci_classifies_actual_git_diff(tmp_path, change, event, expected):
    import re
    import subprocess
    import yaml

    jobs = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())["jobs"]
    scope = next(
        step
        for step in jobs["registered-recall-scope"]["steps"]
        if step.get("id") == "scope"
    )
    program = re.search(
        r"<<'(?P<end>\w+)'\n(?P<code>.*?)\n(?P=end)\b", scope["run"], re.S
    )["code"]

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q")
    git("config", "user.email", "ci-test@example.invalid")
    git("config", "user.name", "CI scope fixture")
    git("config", "commit.gpgsign", "false")
    allowed = ("README.md", "docs/OVERVIEW.md", "docs/START_HERE.md")
    for name in (*allowed, "docs/OTHER.md", "entry.py"):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        if (name, change) != ("docs/START_HERE.md", "add"):
            path.write_bytes(f"Original {name}\n".encode())
    git("add", ".")
    git("commit", "-qm", "baseline")
    base = git("rev-parse", "HEAD")

    edits = {
        "all": allowed,
        "other-doc": ("docs/OTHER.md",),
        "source": ("entry.py",),
        "mixed": ("README.md", "entry.py"),
        "add": ("docs/START_HERE.md",),
        **{name: (name,) for name in allowed},
    }
    for name in edits.get(change, ()):
        (tmp_path / name).write_bytes(b"Edited content\n")
    if change == "rename":
        git("mv", "README.md", "docs/RENAMED.md")
    if change == "delete":
        git("rm", "docs/START_HERE.md")
    git("add", "--all")
    if change == "mode":
        git("update-index", "--chmod=+x", "README.md")
    git("commit", "-q", "--allow-empty", "-m", "candidate")
    head = git("rev-parse", "HEAD")
    result = subprocess.run(
        [sys.executable, "-", "0" * 40 if change == "bad-base" else base],
        input=program,
        cwd=tmp_path,
        env={
            **os.environ,
            "BASE_SHA": base,
            "GITHUB_EVENT_NAME": event,
            "GITHUB_SHA": base if change == "wrong-head" else head,
        },
        text=True,
        capture_output=True,
        check=False,
        timeout=10,
    )
    if expected is None:
        assert result.returncode != 0 and result.stdout == ""
    else:
        assert result.returncode == 0, result.stderr
        assert result.stdout.splitlines() == [f"test_scope={expected}"]


def _validated_shard_upload(steps, test_step):
    index = steps.index(test_step)
    validation, upload = steps[index + 1 : index + 3]
    assert validation == {
        "name": "Validate shard test results",
        "run": "python scripts/write_ci_runtime_coverage.py validate-junit pytest-results.xml",
    }
    assert upload["uses"].startswith("actions/upload-artifact@")
    return upload


_UBUNTU_312_SHARDS = 4


def test_ci_runs_native_python_matrix_on_all_supported_host_families() -> None:
    import yaml

    workflow = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
    jobs = yaml.safe_load(workflow)["jobs"]
    runner = "${{ matrix.os == 'macos-latest' && 'macos-15-intel' || matrix.os }}"
    primary = jobs["primary-test-shards"]
    macos = jobs["macos-test"]
    assert primary["runs-on"] == "ubuntu-latest"
    assert primary["strategy"]["matrix"] == {"shard": [1, 2, 3, 4]}
    assert primary["timeout-minutes"] == 25
    assert "if" not in primary and "needs" not in primary
    runtime = next(
        step for step in primary["steps"] if step.get("id") == "runtime-tests"
    )
    assert runtime["run"] == (
        "python -m pytest -p pytest_asyncio.plugin -p xdist.plugin -p pytest_cov.plugin "
        "-p scripts.write_ci_runtime_coverage "
        "-q -n 3 --dist=worksteal --factory-ci-shard=${{ matrix.shard }}/4 --factory-ci-shard-seed=113 "
        "--junitxml=.factory/test-reports/pytest.xml --durations=20 "
        "--cov=factoryline --cov-branch --cov-report="
    )
    assert "primary-test-shards" in jobs["test"]["needs"]
    for platform, count in (("ubuntu", _UBUNTU_312_SHARDS), ("windows", 8)):
        strategy = jobs[platform + "-shards"]["strategy"]
        matrix = strategy["matrix"]
        assert len(matrix["python"]) * len(matrix["shard"]) == count
        assert strategy["fail-fast"] is False
        assert strategy["max-parallel"] == (
            "${{ github.event_name == 'push' && %d || %d }}" % (count // 2, count)
        )
    assert macos["name"] == "test (macos-latest, 3.12)"
    assert macos["runs-on"] == "ubuntu-slim"
    assert set(macos["needs"]) == {"registered-recall-scope", "macos-shards"}
    assert "strategy" not in macos
    macos_shards = jobs["macos-shards"]
    assert macos_shards["runs-on"] == "macos-15-intel"
    assert macos_shards["timeout-minutes"] == 25
    assert macos_shards["strategy"] == {
        "fail-fast": False,
        "matrix": {"shard": [1, 2, 3, 4]},
    }
    assert macos_shards["name"] == "macOS Python 3.12 shard ${{ matrix.shard }}/4"
    macos_tests = [
        step
        for step in macos_shards["steps"]
        if "python -m pytest" in step.get("run", "")
    ]
    assert len(macos_tests) == 1
    checksum_setup = next(
        step
        for step in macos_shards["steps"]
        if step.get("name") == "Use GNU checksum tools for release verification tests"
    )
    assert macos_shards["steps"].index(checksum_setup) < macos_shards["steps"].index(
        macos_tests[0]
    )
    assert checksum_setup["timeout-minutes"] == 3
    script = checksum_setup["run"]
    assert '[[ "$(uname -m)" == x86_64 ]]' in script
    assert "brew " not in script
    assert script.index("command -v gsha256sum") < script.index("curl ")
    assert (
        "https://conda.anaconda.org/conda-forge/osx-64/coreutils-9.12-had63097_0.conda"
        in script
    )
    assert "a0e582dc00ea2ea7d7952e18758a4b40bfd941685a751b11109fbb4fcd65e217" in script
    assert (
        script.index("shasum -a 256 -c -")
        < script.index("unzip -p")
        < script.index("chmod")
    )
    assert "bin/sha256sum" in script
    assert '"$checksum" --version' in script
    assert 'echo "$gnubin" >> "$GITHUB_PATH"' not in checksum_setup["run"]
    assert 'ln -s "$checksum" "$checksums/sha256sum"' in checksum_setup["run"]
    assert 'echo "$checksums" >> "$GITHUB_PATH"' in checksum_setup["run"]
    assert "if" not in macos_tests[0]
    assert macos_tests[0]["run"].strip() == (
        "python -m pytest -p scripts.write_ci_runtime_coverage "
        "-n 4 -q --dist=worksteal --factory-ci-shard=${{ matrix.shard }}/4 "
        "--factory-ci-shard-seed=237 --junitxml=pytest-results.xml --durations=20"
    )
    upload = _validated_shard_upload(macos_shards["steps"], macos_tests[0])
    assert upload["if"] == "always()"
    assert upload["with"]["overwrite"] is True
    assert (
        upload["with"]["name"] == "pytest-macos-latest-3.12-shard-${{ matrix.shard }}"
    )
    assert upload["with"]["path"] == "pytest-results.xml"
    assert upload["with"]["if-no-files-found"] == "error"
    assert jobs["native-process-parity"]["runs-on"] == runner
    assert "native-process-parity:" in workflow
    assert "os: [ubuntu-latest, macos-latest]" in workflow
    assert "native-process-parity-${{ matrix.os }}" in workflow
    assert "--junitxml=native-process-parity.junit.xml" in workflow


@pytest.mark.parametrize(
    "present", [(1, 2, 3, 4), (2, 3, 4), (1, 3, 4), (1, 2, 4), (1, 2, 3), ()]
)
def test_macos_shard_report_requires_all_artifacts(tmp_path, present):
    import subprocess
    import sys
    from xml.etree import ElementTree

    import yaml

    job = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())["jobs"][
        "macos-test"
    ]
    step = next(
        step
        for step in job["steps"]
        if step.get("name") == "Preserve the combined macOS test report"
    )
    script = step["run"].split("<<'PYTHON'", 1)[1].rsplit("PYTHON", 1)[0]
    for number in present:
        folder = (
            tmp_path
            / "macos-shard-reports"
            / f"pytest-macos-latest-3.12-shard-{number}"
        )
        folder.mkdir(parents=True)
        (folder / "pytest-results.xml").write_text(
            f'<testsuites><testsuite tests="1"><testcase name="case-{number}"/></testsuite></testsuites>',
            encoding="utf-8",
        )

    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    report = tmp_path / "pytest-results.xml"
    if len(present) == 4:
        assert result.returncode == 0, result.stderr
        assert [
            case.get("name") for case in ElementTree.parse(report).iter("testcase")
        ] == ["case-1", "case-2", "case-3", "case-4"]
    else:
        assert result.returncode != 0
        assert not report.exists()


def _runner_retry(tmp_path, jobs, tip="a" * 40, refusal=None, **run):
    """Run the workflow's own script against fake GitHub responses."""
    import shutil
    import subprocess

    import yaml

    if not shutil.which("node"):
        pytest.skip("Node runs the workflow script")
    text = Path(".github/workflows/ci-runner-retry.yml").read_text(encoding="utf-8")
    step = yaml.safe_load(text)["jobs"]["retry"]["steps"][0]
    event = {
        "id": 7,
        "path": ".github/workflows/ci.yml",
        "conclusion": "failure",
        "run_attempt": 1,
        "head_branch": "main",
        "head_sha": "a" * 40,
        "head_repository": {"id": 1},
        **run,
    }
    data = json.dumps({"run": event, "jobs": jobs, "tip": tip, "refusal": refusal})
    program = f"""
    const input = {data};
    const reruns = [];
    const actions = {{reRunWorkflowFailedJobs: async args => reruns.push(args.run_id)}};
    const repos = {{getBranch: async () => {{
      if (typeof input.tip === "number") throw Object.assign(new Error("branch lookup"), {{status: input.tip}});
      return {{data: {{commit: {{sha: input.tip}}}}}};
    }}}};
    const github = {{paginate: async () => input.jobs, rest: {{actions, repos}}}};
    const core = {{info() {{}}, notice() {{}}}};
    if (input.refusal) actions.reRunWorkflowFailedJobs = async () => {{
      throw Object.assign(new Error(input.refusal[1]), {{status: input.refusal[0]}});
    }};
    const context = {{repo: {{owner: 'o', repo: 'r'}},
      payload: {{workflow_run: input.run, repository: {{id: 1}}}}}};
    (async () => {{ {step["with"]["script"]} }})().then(
      () => console.log(JSON.stringify(reruns)));
    """
    path = tmp_path / "retry.cjs"
    path.write_text(program, encoding="utf-8")
    done = subprocess.run(
        ["node", str(path)], capture_output=True, text=True, timeout=20, check=True
    )
    return json.loads(done.stdout)


def _ci_job(name, conclusion="failure", runner=5, steps=3):
    return {
        "name": name,
        "conclusion": conclusion,
        "runner_id": runner,
        "steps": [{}] * steps,
    }


_UNSERVED = _ci_job("macOS Python 3.12 shard 2/2", "cancelled", 0, 0)
_MAC_SUMMARY = _ci_job("test (macos-latest, 3.12)")


def test_runner_retry_skips_deleted_branch_but_propagates_api_failures(tmp_path):
    import subprocess

    jobs = [_UNSERVED, _MAC_SUMMARY]
    assert _runner_retry(tmp_path, jobs, tip=404) == []
    for status in (403, 500):
        with pytest.raises(subprocess.CalledProcessError):
            _runner_retry(tmp_path, jobs, tip=status)


def test_runner_retry_reruns_only_jobs_that_never_started(tmp_path):
    single = _ci_job("macOS Python 3.12 shard 1/1", "cancelled", 0, 0)
    assert _runner_retry(tmp_path, [single, _MAC_SUMMARY]) == [7]
    passed = _ci_job("macOS Python 3.12 shard 1/2", "success")
    assert _runner_retry(tmp_path, [passed, _UNSERVED, _MAC_SUMMARY]) == [7]
    assert _runner_retry(tmp_path, [_UNSERVED, _MAC_SUMMARY], run_attempt=2) == [7]


@pytest.mark.parametrize(
    ("jobs", "changes"),
    [
        ([_MAC_SUMMARY], {}),
        ([_UNSERVED, _MAC_SUMMARY, _ci_job("candidate-quality")], {}),
        ([_UNSERVED, _MAC_SUMMARY, _ci_job("Windows Python 3.12 shard 1/4")], {}),
        ([_UNSERVED, _MAC_SUMMARY, _ci_job("test (ubuntu-latest, 3.12)")], {}),
        ([_ci_job("macOS Python 3.12 shard 1/2", "cancelled"), _MAC_SUMMARY], {}),
        ([_ci_job("macOS Python 3.12 shard 1/2"), _UNSERVED, _MAC_SUMMARY], {}),
        ([_UNSERVED, _MAC_SUMMARY], {"tip": "b" * 40}),
        ([_UNSERVED, _MAC_SUMMARY], {"run_attempt": 3}),
        ([_UNSERVED, _MAC_SUMMARY], {"conclusion": "cancelled"}),
        ([_UNSERVED, _MAC_SUMMARY], {"head_repository": {"id": 2}}),
        ([_UNSERVED, _MAC_SUMMARY], {"path": ".github/workflows/other.yml"}),
    ],
)
def test_runner_retry_leaves_real_failures_and_stale_runs_alone(
    tmp_path, jobs, changes
):
    assert _runner_retry(tmp_path, jobs, **changes) == []


def test_runner_retry_accepts_only_a_run_that_was_already_restarted(tmp_path):
    import subprocess

    jobs = [_UNSERVED, _MAC_SUMMARY]
    running = "This workflow is already running - https://docs.github.com/rest"
    assert _runner_retry(tmp_path, jobs, refusal=(403, running)) == []
    for refusal in (
        (403, "Resource not accessible by integration"),
        (500, running),
    ):
        with pytest.raises(subprocess.CalledProcessError):
            _runner_retry(tmp_path, jobs, refusal=refusal)


def test_runner_retry_never_checks_out_code():
    import yaml

    text = Path(".github/workflows/ci-runner-retry.yml").read_text(encoding="utf-8")
    job = yaml.safe_load(text)["jobs"]["retry"]
    assert yaml.safe_load(text)["permissions"] == {}
    assert job["permissions"] == {"actions": "write", "contents": "read"}
    assert [step["uses"].split("@")[0] for step in job["steps"]] == [
        "actions/github-script"
    ]


def test_ci_preserves_all_protected_status_identities():
    import yaml

    workflows = Path(".github/workflows")

    def jobs(name):
        return yaml.safe_load((workflows / name).read_text())["jobs"]

    ci = jobs("ci.yml")
    assert ci["windows-test"]["strategy"]["fail-fast"] is False
    scope = ci["registered-recall-scope"]
    assert scope["runs-on"] == "ubuntu-slim"
    assert scope["steps"][0]["with"]["persist-credentials"] is False
    assert {
        ci[name].get("name", name)
        for name in (
            "candidate-quality",
            "five-brick-prooflab",
            "package-contract",
            "test",
            "macos-test",
        )
    } == {
        "candidate-quality",
        "five-brick-prooflab",
        "package-contract",
        "test (ubuntu-latest, 3.11)",
        "test (macos-latest, 3.12)",
    }
    for name, required_versions in (
        ("ubuntu-test", {"3.12"}),
        ("windows-test", {"3.11", "3.12"}),
    ):
        job = ci[name]
        labels = {
            job["name"].replace("${{ matrix.python }}", version)
            for version in job["strategy"]["matrix"]["python"]
        }
        assert {
            f"test ({name.removesuffix('-test')}-latest, {v})"
            for v in required_versions
        } <= labels
    for workflow, identity in (
        ("factory-pr-proof-review.yml", "advisory-proof-review"),
        ("enterprise-receipts.yml", "offline-foundation"),
        ("hosted-adapter.yml", "postgres-integration"),
        ("repository-scope-guard.yml", "repository-scope-guard"),
        ("intellij-plugin.yml", "test-package-verify"),
        ("intellij-plugin.yml", "test-package"),
        ("vscode-extension.yml", "test-package"),
    ):
        assert jobs(workflow)[identity].get("name", identity) == identity


def _run_ci_verdicts(step, rows, tmp_path):
    """One Bash startup per job, one isolated subshell per case."""
    import shlex
    import shutil
    import subprocess

    bash = shutil.which("bash")
    if os.name == "nt":
        git_exec = subprocess.check_output(["git", "--exec-path"], text=True).strip()
        bash = str(Path(git_exec).parents[2] / "bin" / "bash.exe")
    assert bash is not None
    commands = []
    for row in rows:
        assert row.keys() == step["env"].keys()
        values = shlex.join([f"{k}={v}" for k, v in row.items()])
        commands.append(
            f"(\nexport {values}\n{step['run']}\n)\n" + r"""printf '\0%s\0' "$?" """
        )
    result = subprocess.run(
        [bash, "--noprofile", "--norc", "-s"],
        cwd=tmp_path,
        env={**os.environ, **dict.fromkeys(step["env"], "")},
        input="\n".join(commands).replace("\r\n", "\n").encode(),
        capture_output=True,
        check=True,
        timeout=10,
    )
    fields = result.stdout.decode().split("\0")
    assert len(fields) == 2 * len(rows) + 1 and not fields[-1], result.stderr
    return [
        (int(fields[i + 1]), fields[i].strip()) for i in range(0, len(fields) - 1, 2)
    ]


def test_macos_shards_install_only_the_matching_shared_wheel(tmp_path):
    import hashlib
    import yaml

    workflows = Path(".github/workflows")
    jobs = yaml.safe_load((workflows / "ci.yml").read_bytes())["jobs"]
    builder, shards = jobs["macos-wheel"], jobs["macos-shards"]
    assert builder["needs"] == "registered-recall-scope"
    assert "outputs.test_scope == 'full'" in builder["if"]
    assert set(shards["needs"]) == {"registered-recall-scope", "macos-wheel"}
    assert "needs.macos-wheel.result == 'success'" in shards["if"]
    assert builder["runs-on"] == shards["runs-on"] == "macos-15-intel"
    pin, setup, build, upload = builder["steps"]
    digest = pin["run"].split("--hash=sha256:")[1].split("'")[0]
    assert (
        len(digest) == 64
        and "#sha256=" + digest in (workflows / "publish.yml").read_text()
    )
    assert setup["with"]["cache-dependency-path"] == "intel.txt"
    assert "--require-hashes" in build["run"] and "checkout" not in str(builder)
    assert upload["with"]["if-no-files-found"] == "error"
    assert upload["with"]["retention-days"] == 30
    download, install = shards["steps"][3:5]
    assert (
        download["with"]["artifact-ids"] == "${{ needs.macos-wheel.outputs.artifact }}"
    )
    assert install["env"] == {
        "EXPECTED_SHA256": "${{ needs.macos-wheel.outputs.sha256 }}"
    }
    # Exercise the real guard in Bash without installing anything.
    setup_shell = "RUNNER_TEMP=$PWD\npython() { echo installed; }\n"
    if os.name == "nt":
        setup_shell += 'shasum() { sha256sum "$3"; }\n'
    step = dict(install, run=setup_shell + install["run"])
    folder = tmp_path / "intel"
    folder.mkdir()
    wheel = folder / "cryptography-51.0.1-cp312-abi3-macosx_10_12_x86_64.whl"
    good = {"EXPECTED_SHA256": hashlib.sha256(b"candidate").hexdigest()}
    assert _run_ci_verdicts(step, [good], tmp_path) == [(1, "")]
    wheel.write_bytes(b"candidate")
    rows = [good, {"EXPECTED_SHA256": "0" * 64}, {"EXPECTED_SHA256": ""}]
    assert _run_ci_verdicts(step, rows, tmp_path) == [
        (0, "installed"),
        (1, ""),
        (1, ""),
    ]
    wheel.with_name(wheel.name.replace("cp312", "cp311")).write_bytes(b"other")
    assert _run_ci_verdicts(step, [good], tmp_path) == [(1, "")]


@pytest.mark.parametrize("job_name", ["ubuntu-test", "windows-test", "macos-test"])
def test_ci_requires_same_run_scope_and_shard_verdicts(tmp_path, job_name):
    import yaml

    job = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())["jobs"][job_name]
    step = job["steps"][0]
    assert job["if"] == "${{ always() }}"
    assert step["env"]["SCOPE_RESULT"] == "${{ needs.registered-recall-scope.result }}"
    assert step["env"]["TEST_SCOPE"] == (
        "${{ needs.registered-recall-scope.outputs.test_scope }}"
    )
    assert not step.get("if") and not step.get("continue-on-error")
    cases = {
        ("success", "full", "success"): True,
        ("success", "docs-only", "skipped"): True,
        ("success", "", "success"): False,
        ("success", "garbage", "skipped"): False,
        ("failure", "docs-only", "skipped"): False,
        ("cancelled", "docs-only", "skipped"): False,
        ("", "full", "success"): False,
    }
    cases.update(
        {
            ("success", "full", "skipped"): False,
            ("success", "full", "cancelled"): False,
            ("success", "full", "failure"): False,
            ("success", "full", ""): False,
            ("success", "docs-only", "success"): False,
        }
    )
    messages = {
        "ubuntu-test": (
            "Ubuntu shards omitted for allowlisted prose-only changes.",
            "Ubuntu shard results do not match the verified test scope.",
        ),
        "windows-test": (
            "Windows shards omitted for allowlisted prose-only changes.",
            "Windows shard results do not match the verified test scope.",
        ),
        "macos-test": (
            "macOS shards omitted for allowlisted prose-only changes.",
            "macOS shard results do not match the verified test scope.",
        ),
    }
    omitted, rejected = messages[job_name]
    rows = [
        dict(SCOPE_RESULT=result, TEST_SCOPE=scope, SHARD_RESULT=shard)
        for result, scope, shard in cases
    ]
    results = _run_ci_verdicts(step, rows, tmp_path)
    for (case, passed), (code, output) in zip(cases.items(), results, strict=True):
        scope = case[1]
        assert code == (0 if passed else 1), (case, output)
        expected_output = (
            (omitted if scope == "docs-only" else "") if passed else rejected
        )
        assert output == expected_output


def test_ci_checks_reviewed_sources_before_secondary_runners(tmp_path):
    import subprocess
    import sys

    import yaml

    jobs = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())["jobs"]
    scope = jobs["registered-recall-scope"]
    step = next(
        s for s in scope["steps"] if s.get("name") == "Check reviewed isolation sources"
    )
    assert not step.get("continue-on-error") and "if" not in step
    for platform in ("macos", "ubuntu", "windows"):
        guard = jobs[f"{platform}-shards"]["if"]
        assert "scope.result == 'success' &&" in guard
        assert "scope.outputs.test_scope == 'full'" in guard
    script = step["run"].split("\n", 1)[1].rsplit("\nPY", 1)[0]
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "tests").mkdir()
    from factoryline.hosted_control import _ISOLATION_PINS

    for name in ["factoryline/hosted_control.py", *_ISOLATION_PINS]:
        (tmp_path / name).write_bytes(Path(name).read_bytes())
    command = [sys.executable, "-I", "-c", script]
    subprocess.run(command, cwd=tmp_path, check=True)
    changed = "tests/test_meta_connector_api.py"
    (tmp_path / changed).write_bytes(b"changed")
    result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode and changed in result.stderr


def test_ci_parallel_quality_retains_signed_janitor_and_recall_verdict(tmp_path):
    import yaml

    jobs = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())["jobs"]
    work, gate = jobs["candidate-quality-work"], jobs["candidate-quality"]
    assert "needs" not in work and "if" not in work
    assert set(gate["needs"]) == {
        "candidate-quality-work",
        "registered-recall-scope",
        "registered-recall-retention",
    }
    assert gate["if"] == "${{ always() }}"
    janitor = next(
        step for step in work["steps"] if "signed ForgeLine" in step.get("name", "")
    )
    assert "ops janitor guard --ci" in janitor["run"]
    assert "--signing-key" in janitor["run"] and "--receipt-out" in janitor["run"]
    assert "ops janitor verify" in janitor["run"] and "--public-key" in janitor["run"]
    assert not janitor.get("if") and not janitor.get("continue-on-error")
    step = gate["steps"][0]
    assert step["env"] == {
        "QUALITY_RESULT": "${{ needs.candidate-quality-work.result }}",
        "SCOPE_RESULT": "${{ needs.registered-recall-scope.result }}",
        "REPLAY": "${{ needs.registered-recall-scope.outputs.replay }}",
        "RETENTION_RESULT": "${{ needs.registered-recall-retention.result }}",
    }
    cases = (
        ("success", "success", "false", "skipped", True),
        ("success", "success", "true", "success", True),
        ("success", "success", "true", "skipped", False),
        ("success", "success", "true", "failure", False),
        ("success", "success", "true", "cancelled", False),
        ("success", "success", "false", "success", False),
        ("success", "success", "", "skipped", False),
        ("success", "failure", "false", "skipped", False),
        ("failure", "success", "false", "skipped", False),
        ("cancelled", "success", "false", "skipped", False),
        ("", "success", "false", "skipped", False),
    )
    rows = [dict(zip(step["env"], case[:-1], strict=True)) for case in cases]
    results = _run_ci_verdicts(step, rows, tmp_path)
    for case, (code, output) in zip(cases, results, strict=True):
        passed = case[-1]
        assert code == (0 if passed else 1), (case, output)
        assert output == (
            ""
            if passed
            else "Candidate quality or registered recall retention did not pass."
        )


def test_candidate_quality_gate_keeps_attribution_floor_and_python_cap() -> None:
    workflow = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "report['attribution']['rate'] >= 0.9985" in workflow
    assert "max_python_files'] == 476" in workflow
    assert "max_core_modules'] == 142" in workflow
    assert "<= 476" in workflow


@pytest.mark.parametrize(
    ("os", "versions", "count"),
    [("windows", ["3.11", "3.12"], 4), ("ubuntu", ["3.12"], _UBUNTU_312_SHARDS)],
)
def test_ci_shards_keep_all_profiles_and_existing_bounds(os, versions, count) -> None:
    import yaml

    jobs = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())["jobs"]
    # Ubuntu 3.11 runs in the separate primary shards.
    shards = jobs[f"{os}-shards"]
    assert shards["runs-on"] == f"{os}-latest"
    assert shards["strategy"]["matrix"] == {
        "python": versions,
        "shard": list(range(1, count + 1)),
    }
    assert shards["timeout-minutes"] == 20
    steps = {step.get("name"): step for step in shards["steps"]}
    shard = steps["Test shard"]
    command = shard["run"]
    assert "--dist=worksteal" in command.split()
    assert "--upgrade pip" not in steps["Install"]["run"]
    preflight = steps["Preflight scanner source contracts"]
    assert preflight["if"] == (
        "matrix.shard == 2" if os == "ubuntu" else "matrix.shard == 1"
    )
    assert "--factory-ci-shard=${{ matrix.shard }}/" + str(count) in command
    assert command.count("-p scripts.write_ci_runtime_coverage ") == 1
    seed = {"ubuntu": 166, "windows": 64}[os]
    assert command.split().count(f"--factory-ci-shard-seed={seed}") == 1
    assert "--deselect" not in command and "--ignore" not in command
    assert "Preflight public Node intake" not in steps
    assert "env" not in shard or "PYTEST_ADDOPTS" not in shard.get("env", {})
    upload = _validated_shard_upload(shards["steps"], shard)
    assert upload == steps["Upload test results and timing evidence"]
    assert upload["if"] == "always()"
    assert upload["with"]["name"] == (
        f"pytest-{os}-latest-${{{{ matrix.python }}}}-shard-"
        "${{ matrix.shard }}-attempt-${{ github.run_attempt }}"
    )
    assert upload["with"]["path"].strip() == "pytest-results.xml"
    assert upload["with"]["if-no-files-found"] == "error"
    gate = jobs[f"{os}-test"]
    assert gate["name"] == "test (" + os + "-latest, ${{ matrix.python }})"
    assert set(gate["needs"]) == {f"{os}-shards", "registered-recall-scope"}
    assert gate["if"] == "${{ always() }}"
    assert gate["strategy"]["matrix"]["python"] == versions
    assert gate["steps"][0]["env"]["SHARD_RESULT"] == (
        "${{ needs." + os + "-shards.result }}"
    )
    if os == "ubuntu":
        assert steps["Preflight symlinked Python 3.12 runtime"]["if"] == (
            "matrix.python == '3.12' && matrix.shard == 1"
        )


@pytest.mark.parametrize(
    ("count", "seed"),
    [
        (2, ""),
        (4, ""),
        (4, "87"),
        (4, "35"),
        (2, "35"),
        (2, "27"),
        (4, "99"),
        (4, "113"),
        (4, "237"),
        (_UBUNTU_312_SHARDS, "166"),
        (4, "64"),
    ],
)
def test_ci_shards_assign_every_node_exactly_once(count, seed) -> None:
    from types import SimpleNamespace
    from conftest import pytest_collection_modifyitems

    nodes = [
        SimpleNamespace(nodeid=f"tests/test_{index}.py::test_case[boundary-{index}]")
        for index in range(513)
    ]
    partitions = []
    for number in range(1, count + 1):
        selected = list(nodes)
        config = SimpleNamespace(
            getoption={
                "--factory-ci-shard": (number, count),
                "--factory-ci-shard-seed": seed,
            }.__getitem__,
            hook=SimpleNamespace(pytest_deselected=lambda **kwargs: None),
        )
        pytest_collection_modifyitems(config, selected)
        partitions.append({item.nodeid for item in selected})
    assert all(partitions)
    assert set.union(*partitions) == {item.nodeid for item in nodes}
    assert sum(map(len, partitions)) == len(nodes)


def test_ci_shard_exports_only_the_successful_controller_count(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from scripts.write_ci_runtime_coverage import pytest_sessionfinish

    env = tmp_path / "env"
    monkeypatch.setenv("GITHUB_ENV", str(env))
    config = SimpleNamespace(getoption=lambda option: (1, 4), workerinput={})
    session = SimpleNamespace(config=config, testscollected=17)
    pytest_sessionfinish(session, 0)
    del config.workerinput
    pytest_sessionfinish(session, 1)
    pytest_sessionfinish(session, 0)
    config.getoption = lambda option: None
    pytest_sessionfinish(session, 0)
    assert env.read_text(encoding="utf-8") == "FACTORY_SHARD_COLLECTED=17\n"


def test_ci_shard_seed_113_is_limited_to_ubuntu_primary_coverage() -> None:
    import yaml

    jobs = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())["jobs"]
    seeded = [
        (job, step["name"])
        for job, settings in jobs.items()
        for step in settings.get("steps", [])
        if "--factory-ci-shard-seed=113" in step.get("run", "")
    ]
    assert seeded == [
        ("primary-test-shards", "Test with runtime statement and branch coverage")
    ]


@pytest.mark.skipif(
    os.name == "nt", reason="native POSIX parity executes in Linux/macOS CI"
)
def test_native_timeout_returns_closed_receipt(tmp_path) -> None:
    result = run_cli_detailed(
        sys.executable, ["-c", "import time; time.sleep(30)"], tmp_path, timeout=1
    )
    assert result["ok"] is False
    assert result["reason"] == "stage timed out"
    assert result["cleanup_confirmed"] is True
    assert result["streams_closed"] is True


@pytest.mark.skipif(
    os.name == "nt", reason="native POSIX parity executes in Linux/macOS CI"
)
def test_native_output_limit_returns_closed_receipt(tmp_path) -> None:
    code = f"import sys; sys.stdout.buffer.write(b'x' * {MAX_STREAM_BYTES + 1})"
    result = run_cli_detailed(sys.executable, ["-c", code], tmp_path, timeout=10)
    assert result["ok"] is False
    assert result["reason"] == "output limit exceeded or stream read failed"
    assert result["cleanup_confirmed"] is True
    assert result["streams_closed"] is True


@pytest.mark.skipif(
    os.name == "nt", reason="native POSIX parity executes in Linux/macOS CI"
)
def test_native_cancellation_returns_closed_receipt(tmp_path) -> None:
    result = run_cli_detailed(
        sys.executable,
        ["-c", "import time; time.sleep(30)"],
        tmp_path,
        timeout=10,
        heartbeat=lambda: False,
    )
    assert result["ok"] is False
    assert result["reason"] == "stop requested through the local Studio"
    assert result["cleanup_confirmed"] is True
    assert result["streams_closed"] is True


@pytest.mark.skipif(
    os.name == "nt", reason="native POSIX parity executes in Linux/macOS CI"
)
def test_native_surviving_child_is_unconfirmed(tmp_path) -> None:
    """A child that starts a new session is known but outside our cleanup unit."""
    pid_file = tmp_path / "escaped-child.pid"
    child = (
        "import os,pathlib,sys,time; os.setsid(); "
        "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()), encoding='utf-8'); time.sleep(30)"
    )
    parent = (
        "import pathlib,subprocess,sys,time; "
        "subprocess.Popen([sys.executable, '-c', sys.argv[2], sys.argv[1]], "
        "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(30)"
    )
    result = run_cli_detailed(
        sys.executable, ["-c", parent, str(pid_file), child], tmp_path, timeout=1
    )
    assert result["ok"] is False
    assert result["reason"] == "stage timed out"
    assert result["cleanup_confirmed"] is False
    assert "cleanup could not be confirmed" in result["output"]

    deadline = time.monotonic() + 2
    while not pid_file.is_file() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert pid_file.is_file()
    escaped_pid = int(pid_file.read_text(encoding="utf-8"))
    try:
        os.kill(escaped_pid, 0)
    finally:
        try:
            os.kill(escaped_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


@pytest.mark.skipif(sys.platform != "linux", reason="native Linux identity only")
def test_coordinator_linux_absence_proves_exit_and_keeps_live_process():
    import subprocess

    own = assembly_process._process_creation_identity(os.getpid())
    assert assembly_process._process_identity_absent(os.getpid(), own) is False
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        identity = assembly_process._process_creation_identity(child.pid)
        assert assembly_process._process_identity_absent(child.pid, identity) is False
    finally:
        child.terminate()
        child.wait(timeout=10)
    assert assembly_process._process_identity_absent(child.pid, identity) is True


def _linux_absence(monkeypatch, *, boot="b" * 8, stat=None):
    monkeypatch.setattr(assembly_process.sys, "platform", "linux")

    def read(path, limit):
        if "boot_id" in str(path):
            return boot
        if stat is None:
            raise FileNotFoundError(path)
        if isinstance(stat, BaseException):
            raise stat
        return stat

    monkeypatch.setattr(assembly_process, "_bounded_identity_text", read)


@pytest.mark.parametrize(
    "options,expected",
    [
        ({}, True),
        ({"boot": "c" * 8, "stat": "42 (x) S " + "0 " * 18 + "7"}, True),
        ({"stat": "42 (x) S " + "0 " * 18 + "8"}, True),
        ({"stat": "42 (x) Z " + "0 " * 18 + "7"}, True),
        ({"stat": "42 (x) S " + "0 " * 18 + "7"}, False),
        ({"stat": "43 (x) S " + "0 " * 18 + "8"}, False),
        ({"stat": "42 (x) S"}, False),
        ({"stat": PermissionError("unreadable")}, False),
    ],
)
def test_coordinator_linux_absence_is_proof_only(monkeypatch, options, expected):
    _linux_absence(monkeypatch, **options)
    recorded = "linux:" + "b" * 8 + ":42:7"
    assert assembly_process._process_identity_absent(42, recorded) is expected


@pytest.mark.parametrize(
    "pid,creation",
    [
        (True, "linux:b:42:7"),
        (0, "linux:b:0:7"),
        (42, None),
        (42, ""),
        (42, "x" * 257),
        (42, "linux:b:43:7"),
        (42, "linux:b:42"),
        (42, "linux:b:42:x"),
        (42, "boot:123"),
    ],
)
def test_coordinator_absence_rejects_unverifiable_records(monkeypatch, pid, creation):
    _linux_absence(monkeypatch, boot="b")
    assert assembly_process._process_identity_absent(pid, creation) is False


def _absence_api(monkeypatch, *, opened=99, error=87, ticks=123, wait=258, got=True):
    events = []

    def get_times(handle, creation, *others):
        events.append("times")
        creation._obj.dwLowDateTime = ticks & 0xFFFFFFFF
        creation._obj.dwHighDateTime = ticks >> 32
        return got

    api = SimpleNamespace(
        OpenProcess=lambda access, inherit, pid: events.append("open") or opened,
        WaitForSingleObject=lambda handle, timeout: events.append("wait") or wait,
        GetProcessTimes=get_times,
        CloseHandle=lambda handle: events.append("close") or True,
    )
    monkeypatch.setattr(assembly_process.os, "name", "nt")
    monkeypatch.setattr(assembly_process, "_windows_identity_api", lambda: api)
    monkeypatch.setattr(assembly_process, "_windows_last_error", lambda: error)
    return events


@pytest.mark.parametrize(
    "options,expected,events",
    [
        ({"opened": 0, "error": 87}, True, ["open"]),
        ({"opened": 0, "error": 5}, False, ["open"]),
        ({"ticks": 124}, True, ["open", "times", "close"]),
        ({"wait": 0}, True, ["open", "times", "wait", "close"]),
        ({"wait": 258}, False, ["open", "times", "wait", "close"]),
        ({"got": False}, False, ["open", "times", "close"]),
    ],
)
def test_coordinator_windows_absence_is_proof_only(
    monkeypatch, options, expected, events
):
    observed = _absence_api(monkeypatch, **options)
    recorded = f"windows:42:{123:016x}"
    assert assembly_process._process_identity_absent(42, recorded) is expected
    assert observed == events


def test_coordinator_windows_absence_close_failure_is_unproven(monkeypatch):
    events = _absence_api(monkeypatch, ticks=124)
    api = assembly_process._windows_identity_api()
    api.CloseHandle = lambda handle: False
    assert (
        assembly_process._process_identity_absent(42, f"windows:42:{123:016x}") is False
    )
    assert events == ["open", "times"]


def test_native_matrix_and_core_share_companion_python_floor():
    import tomllib

    project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]
    assert project["requires-python"] == ">=3.11"
    workflow = Path(".github/workflows/audit-benchmark.yml").read_text(encoding="utf-8")
    assert '["3.11","3.12","3.13"]' in workflow
    assert '"3.10"' not in workflow


def test_release_workflow_never_touches_the_shared_actions_cache() -> None:
    import yaml

    publish = Path(".github/workflows/publish.yml").read_text(encoding="utf-8")
    trusted_refs = {
        "main",
        "${{ github.sha }}",
        "${{ needs.guard.outputs.candidate_commit }}",
    }
    for name, job in yaml.safe_load(publish)["jobs"].items():
        for step in job.get("steps", []):
            uses, options = step.get("uses", ""), step.get("with") or {}
            assert "actions/cache" not in uses, name
            assert not {"cache", "cache-dependency-path"} & set(options), (name, uses)
            if "setup-gradle" in uses:
                assert options.get("cache-disabled") is True, name
            if "actions/checkout" in uses and "ref" in options:
                assert options["ref"] in trusted_refs, (name, options["ref"])
    assert 'git merge-base --is-ancestor "$candidate_commit" origin/main' in publish


def test_first_proof_install_input_selects_only_fixed_commands(tmp_path):
    import yaml

    workflow = Path(".github/workflows/first-proof-action.yml")
    steps = yaml.safe_load(workflow.read_text())["jobs"]["first-proof"]["steps"]
    step = next(s for s in steps if s.get("if") == "inputs.install-command != ''")
    assert step.get("env") == {"INSTALL_COMMAND": "${{ inputs.install-command }}"}
    assert "${{" not in step["run"]
    # Record the exact argv without installing anything or contacting a registry.
    step["run"] = "python() { printf '<%s>' \"$@\"; }\n" + step["run"]
    prefix = "python -m pip install "
    rows = [
        "--upgrade pytest",
        '-e ".[test]"',
        "-r requirements.txt",
        "pytest && echo unexpected",
        "pytest\necho unexpected",
        "$(echo pytest)",
        "-r ../other.txt",
    ]
    results = _run_ci_verdicts(
        step, [{"INSTALL_COMMAND": prefix + r} for r in rows], tmp_path
    )
    assert results[:3] == [
        (0, "<-I><-m><pip><install><--upgrade><pytest>"),
        (0, "<-I><-m><pip><install><-e><.[test]>"),
        (0, "<-I><-m><pip><install><-r><requirements.txt>"),
    ]
    assert results[3:] == [(2, "")] * 4


@pytest.mark.parametrize(
    "marker,ok,status,expected",
    [
        ("TEST_CAUGHT_BREAK", True, 0, "CAUGHT"),
        ("HOLLOW_TEST_DETECTED", False, 0, "MISSED"),
        ("HOLLOW_TEST_DETECTED", False, 1, "MISSED"),
        ("HOLLOW_TEST_DETECTED", False, 2, "CHECK_FAILED"),
        ("TEST_CAUGHT_BREAK", True, 1, "CHECK_FAILED"),
        ("TEST_CAUGHT_BREAK", False, 0, "CHECK_FAILED"),
        ("TEST_CAUGHT_BREAK", True, 2, "CHECK_FAILED"),
        ("skip", None, 0, "NOTHING_TO_CHECK"),
        ("skip", None, 2, "CHECK_FAILED"),
    ],
)
def test_first_proof_action(tmp_path, marker, ok, status, expected):
    import subprocess

    path = (
        Path(__file__).resolve().parents[1] / ".github/workflows/first-proof-action.yml"
    )
    proof, comment = path.read_text().split("\n  comment:\n")
    assert "pull-requests: write" not in proof and "GH_TOKEN" not in proof
    assert "actions/checkout" not in comment and "pull-requests: write" in comment
    assert "head.repo.full_name == github.repository" in comment
    script = textwrap.dedent(proof.split("<<'PY'\n")[1].split("\n          PY\n")[0])
    payload, card, output, summary = [
        tmp_path / n for n in ("result", "card", "out", "summary")
    ]
    data = {
        "activation": {
            "schema": "factory.first-proof.v1",
            "demo": False,
            "marker": marker,
        },
        "proof": {"ok": ok},
    }
    if marker == "skip":
        data = {"schema": "factory.first-proof.skipped.v1"}
    payload.write_text(json.dumps(data))
    card.write_text("<!-- factoryline-first-proof -->\nverdict=fake")
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            script,
            payload,
            str(status),
            card,
            output,
            summary,
        ],
        check=True,
    )
    rows = output.read_text().splitlines()
    assert rows[0] == f"verdict={expected}"
    if expected == "CHECK_FAILED":
        assert len(rows) == 1
    else:
        assert (
            len(rows) == 2
            and json.loads(rows[1].removeprefix("card=")) == card.read_text()
        )
