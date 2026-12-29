"""Capture bounded CLI output and verify cleanup of POSIX groups or Windows jobs.

Escaped descendants may evade observation. This is not a sandbox.
"""

from __future__ import annotations

import atexit
from contextvars import ContextVar
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
import multiprocessing
import tokenize
import hashlib
import json
import ctypes
from ctypes import wintypes
import errno
import os
import math
import signal
import subprocess
import sys
import tempfile
import threading
import time
from base64 import b64encode
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Callable

from . import file_sha256 as _file_sha, sha256_hex
from importlib.machinery import ExtensionFileLoader
from itertools import islice
import io

MAX_STREAM_BYTES = 4_194_304
CLEANUP_TIMEOUT_SECONDS = 10.0
MEMBER_LIST_SETTLE_SECONDS = 1.0
READ_CHUNK_BYTES = 65_536
PROCESS_SNAPSHOT_TIMEOUT_SECONDS = 1.0
PROCESS_SNAPSHOT_INTERVAL_SECONDS = 0.25
_ISSUE_CONTROL_ENV = frozenset(
    {
        "FACTORY_GITHUB_TOKEN",
        "FACTORY_JIRA_EMAIL",
        "FACTORY_JIRA_TOKEN",
        "FACTORY_LINEAR_TOKEN",
    }
)


_WINDOWS_ERRORS = (AttributeError, OSError, TypeError, ValueError)


def _valid_pid(pid):
    return type(pid) is int and 0 < pid <= 0xFFFFFFFF


def _process_creation_identity(pid) -> str | None:
    """Observe creation identity, never signalling or authorizing later PID use."""
    if not _valid_pid(pid):
        return None
    if os.name == "nt":
        return _windows_process_creation_identity(pid)
    if sys.platform != "linux":
        return None
    try:
        first = _linux_creation_observation(pid)
        return first if first == _linux_creation_observation(pid) else None
    except (OSError, UnicodeError, ValueError):
        return None


def _process_identity_absent(pid, creation) -> bool:
    """Prove a recorded process exited; any ambiguity is False and never signals."""
    if not _valid_pid(pid):
        return False
    if not isinstance(creation, str) or not 1 <= len(creation) <= 256:
        return False
    try:
        if creation.startswith("linux:") and sys.platform == "linux":
            return _linux_identity_absent(pid, creation.split(":"))
        if creation.startswith("windows:") and os.name == "nt":
            return _windows_identity_absent(pid, creation.split(":"))
    except (AttributeError, OSError, TypeError, UnicodeError, ValueError):
        return False
    return False


def _linux_identity_absent(pid: int, parts: list[str]) -> bool:
    if len(parts) != 4 or parts[2] != str(pid) or not parts[3].isdecimal():
        return False
    boot = _bounded_identity_text(Path("/proc/sys/kernel/random/boot_id"), 64)
    if boot != parts[1]:
        return True  # A different boot proves every recorded process ended.
    try:
        text = _bounded_identity_text(Path(f"/proc/{pid}/stat"), 4096)
    except FileNotFoundError:
        return True
    fields = _linux_stat_fields(text, pid)
    if not fields or not fields[19].isdecimal():
        return False
    # A later start time proves PID reuse; Z/X proves the recorded process exited.
    return fields[19] != parts[3] or fields[0] in {"Z", "X", "x"}


def _windows_last_error() -> int:
    return ctypes.get_last_error()


def _windows_creation_ticks(kernel32, handle) -> int | None:
    times = [wintypes.FILETIME() for _ in range(4)]
    if not kernel32.GetProcessTimes(handle, *map(ctypes.byref, times)):
        return None
    return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime


def _windows_identity_absent(pid: int, parts: list[str]) -> bool:
    if len(parts) != 3 or parts[1] != str(pid) or len(parts[2]) != 16:
        return False
    kernel32 = _windows_identity_api()
    handle = kernel32.OpenProcess(0x00101000, False, pid)
    if not handle:
        return _windows_last_error() == 87  # ERROR_INVALID_PARAMETER: no such PID.
    try:
        ticks = _windows_creation_ticks(kernel32, handle)
        if ticks is None:
            return False
        if f"{ticks:016x}" != parts[2]:
            return True
        return kernel32.WaitForSingleObject(handle, 0) == 0  # Signalled: exited.
    finally:
        if not kernel32.CloseHandle(handle):
            raise OSError("process absence handle closure failed")


def _bounded_identity_text(path: Path, limit: int) -> str:
    with path.open("r", encoding="ascii") as stream:
        text = stream.read(limit + 1)
    if len(text) > limit:
        raise ValueError("oversized identity observation")
    return text.strip()


def _linux_stat_fields(text: str, pid: int) -> list[str]:
    opening, closing = text.find("("), text.rfind(")")
    if opening < 1 or closing <= opening or text[:opening].strip() != str(pid):
        return []
    fields = text[closing + 1 :].split()
    return fields if len(fields) >= 20 else []


def _linux_stat_start_ticks(text: str, pid: int) -> str | None:
    fields = _linux_stat_fields(text, pid)
    if not fields or fields[0] not in set("RSDTtWPI"):
        return None
    ticks = fields[19]
    return ticks if ticks.isascii() and ticks.isdecimal() and int(ticks) > 0 else None


def _linux_creation_observation(pid: int) -> str | None:
    boot = _bounded_identity_text(Path("/proc/sys/kernel/random/boot_id"), 64)
    groups = boot.split("-")
    if [len(group) for group in groups] != [8, 4, 4, 4, 12]:
        return None
    if any(char not in "0123456789abcdef" for char in boot.replace("-", "")):
        return None
    ticks = _linux_stat_start_ticks(
        _bounded_identity_text(Path(f"/proc/{pid}/stat"), 4096), pid
    )
    return f"linux:{boot}:{pid}:{ticks}" if ticks is not None else None


def _windows_identity_api():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [
        ctypes.POINTER(wintypes.FILETIME)
    ] * 4
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    return kernel32


def _windows_process_creation_identity(pid) -> str | None:
    if not _valid_pid(pid):
        return None
    try:
        kernel32 = _windows_identity_api()
        handle = kernel32.OpenProcess(0x00101000, False, pid)
        if not handle:
            return None
        try:
            return _windows_opened_creation_identity(kernel32, handle, pid)
        finally:
            if not kernel32.CloseHandle(handle):
                raise OSError("process identity handle closure failed")
    except _WINDOWS_ERRORS:
        return None


def _windows_opened_creation_identity(kernel32, handle, pid: int) -> str | None:
    if kernel32.WaitForSingleObject(handle, 0) != 258:
        return None
    ticks = _windows_creation_ticks(kernel32, handle)
    if ticks is None or kernel32.WaitForSingleObject(handle, 0) != 258:
        return None
    return f"windows:{pid}:{ticks:016x}" if ticks else None


WINDOWS_CREATE_SUSPENDED = 0x00000004
# The Windows-only subprocess constants are absent on POSIX Python builds.
# Keep their documented values available for deterministic cross-platform
# tests that exercise the Windows branch without importing a Windows runtime.
WINDOWS_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
WINDOWS_CREATE_NEW_PROCESS_GROUP = getattr(
    subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200
)


@dataclass(frozen=True)
class _PosixProcess:
    pid: int
    ppid: int
    pgid: int
    identity: str


class _CleanupUnit:
    """OS-owned process tree."""

    def __init__(
        self,
        *,
        pgid: int,
        job_handle: int | None = None,
        setup_error: str | None = None,
    ) -> None:
        self.pgid = pgid
        self.job_handle = job_handle
        self.setup_error = setup_error
        self.observed_descendants: dict[int, str] = {}
        self.last_descendant_observation = 0.0
        self.members: list[int] | None = []
        self.snapshot_total: int | None = None

    def close(self) -> None:
        if os.name != "nt" or self.job_handle is None:
            return
        members, self.members = self.members or [], []
        try:
            _close_windows_handles([*members, self.job_handle])
        except (AttributeError, OSError):
            pass  # Best effort. The caller already has a fail-closed result.
        finally:
            self.job_handle = None


def _windows_job(child: subprocess.Popen) -> tuple[int | None, str | None]:
    if os.name != "nt":
        return None, None
    try:
        kernel32 = _windows_identity_api()
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            wintypes.INT,
            wintypes.LPVOID,
            wintypes.DWORD,
        ]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

        class BasicLimitInformation(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class ExtendedLimitInformation(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimitInformation),
                ("IoInfo", ctypes.c_ulonglong * 6),
                ("MemoryLimitsAndPeaks", ctypes.c_size_t * 4),
            ]

        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            return None, f"CreateJobObjectW failed: {ctypes.get_last_error()}"
        value = ExtendedLimitInformation()
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE backs up explicit termination.
        value.BasicLimitInformation.LimitFlags = 0x00002000
        if not kernel32.SetInformationJobObject(
            handle, 9, ctypes.byref(value), ctypes.sizeof(value)
        ):
            step = "SetInformationJobObject"
        elif not kernel32.AssignProcessToJobObject(handle, child._handle):
            step = "AssignProcessToJobObject"
        else:
            return handle, None
        error = ctypes.get_last_error()
        kernel32.CloseHandle(handle)
        return None, f"{step} failed: {error}"
    except _WINDOWS_ERRORS as error:
        return None, f"Windows Job Object setup failed: {error}"


def _resume_windows_process(child: subprocess.Popen) -> tuple[bool, str | None]:
    """Resume only after job binding. Popen retains the process handle, not the thread."""
    if os.name != "nt":
        return True, None
    try:
        ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        resume = ntdll.NtResumeProcess
        resume.argtypes = [ctypes.c_void_p]
        resume.restype = ctypes.c_long
        status = int(resume(child._handle))
    except _WINDOWS_ERRORS as error:
        return False, f"Windows suspended-process resume unavailable: {error}"
    if status != 0:
        return False, f"NtResumeProcess failed: NTSTATUS {status}"
    return True, None


def _proc_group_member(entry: Path, pgid: int) -> tuple[int | None, bool]:
    if not entry.name.isdigit():
        return None, True
    try:
        text = (entry / "stat").read_text(encoding="ascii")
        close = text.rfind(")")
        if close < 0:
            return None, False
        fields = text[close + 2 :].split()
        # After the comm field: state, ppid, pgrp, session, ...
        if len(fields) < 3:
            return None, False
        if int(fields[2]) != pgid or fields[0] == "Z":
            return None, True
        return int(entry.name), True
    except (OSError, UnicodeDecodeError, ValueError, IndexError):
        return None, False


def _posix_group_members(pgid: int) -> set[int] | None:
    """Return live PIDs in *pgid*, or ``None`` when enumeration is unavailable."""
    proc = Path("/proc")
    if not proc.is_dir():
        return None
    try:
        entries = list(proc.iterdir())
    except OSError:
        return None
    members: set[int] = set()
    for entry in entries:
        pid, complete = _proc_group_member(entry, pgid)
        if not complete:
            return None
        if pid is not None:
            members.add(pid)
    return members


def _posix_group_status(pgid: int) -> bool | None:
    members = _posix_group_members(pgid)
    if members is not None:
        return not members
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return None
    except OSError as error:
        return True if error.errno == errno.ESRCH else None
    return False


def _parse_posix_processes(output: str) -> dict[int, _PosixProcess] | None:
    observed: dict[int, _PosixProcess] = {}
    try:
        for line in output.splitlines():
            fields = line.split(maxsplit=3)
            if len(fields) != 4:
                return None
            pid, ppid, pgid = (int(value) for value in fields[:3])
            # Keep Linux pgid=0 rows (e.g. container PID 1) for lineage tracing.
            if pid <= 0 or ppid < 0 or pgid < 0 or not fields[3]:
                return None
            observed[pid] = _PosixProcess(pid, ppid, pgid, fields[3])
    except ValueError:
        return None
    return observed


def _posix_processes() -> dict[int, _PosixProcess] | None:
    if os.name == "nt":
        return None
    try:
        result = subprocess.run(
            ["ps", "-axo", "pid=,ppid=,pgid=,lstart="],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=PROCESS_SNAPSHOT_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return _parse_posix_processes(result.stdout)


def _known_descendants(
    child_pid: int,
    processes: dict[int, _PosixProcess],
    observed_descendants: dict[int, str],
) -> set[int]:
    known = {child_pid}
    for pid, identity in observed_descendants.items():
        item = processes.get(pid)
        if item is not None and item.identity == identity:
            known.add(pid)
    return known


def _observe_process_tree(
    processes: dict[int, _PosixProcess],
    known: set[int],
    observed_descendants: dict[int, str],
) -> None:
    while True:
        additions = [
            item
            for item in processes.values()
            if item.pid not in known and item.ppid in known
        ]
        if not additions:
            return
        for item in additions:
            observed_descendants[item.pid] = item.identity
            known.add(item.pid)


def _observe_descendants(
    child: subprocess.Popen, unit: _CleanupUnit, *, force: bool = False
) -> None:
    """Record descendants while their parentage still proves invocation ownership."""
    now = time.monotonic()
    if (
        not force
        and now - unit.last_descendant_observation < PROCESS_SNAPSHOT_INTERVAL_SECONDS
    ):
        return
    unit.last_descendant_observation = now
    processes = _posix_processes()
    if processes is None:
        return
    known = _known_descendants(child.pid, processes, unit.observed_descendants)
    _observe_process_tree(processes, known, unit.observed_descendants)


def _escaped_descendant_status(unit: _CleanupUnit) -> bool | None:
    """Detect surviving descendants outside the group."""
    if os.name == "nt" or not unit.observed_descendants:
        return True
    processes = _posix_processes()
    if processes is None:
        return None
    for pid, identity in unit.observed_descendants.items():
        item = processes.get(pid)
        if item is not None and item.identity == identity and item.pgid != unit.pgid:
            return False
    return True


class _JobAccounting(ctypes.Structure):
    # counts: page faults, total, active and terminated processes.
    _fields_ = [("times", ctypes.c_longlong * 4), ("counts", ctypes.c_uint32 * 4)]


class _JobMembers(ctypes.Structure):
    _fields_ = [
        ("assigned", ctypes.c_uint32),
        ("listed", ctypes.c_uint32),
        ("pids", ctypes.c_size_t * 1024),
    ]


def _windows_job_query(job_handle: int | None, kind: int, value) -> None:
    if os.name != "nt" or job_handle is None:
        raise OSError("no Job Object")
    query = ctypes.WinDLL("kernel32").QueryInformationJobObject
    job, size = ctypes.c_void_p(job_handle), ctypes.sizeof(value)
    if not query(job, kind, ctypes.byref(value), size, None):
        raise OSError("unreadable Job Object")


def _windows_job_counts(job_handle: int | None) -> tuple[int, int] | None:
    try:
        _windows_job_query(job_handle, 1, value := _JobAccounting())
        return value.counts[1], value.counts[2]
    except _WINDOWS_ERRORS:
        return None


def _windows_open_member(kernel32, job_handle: int, pid: int) -> int | None:
    """Return None for exited or replaced members."""
    handle = kernel32.OpenProcess(0x00101000, False, pid)
    if not handle and ctypes.get_last_error() == 87:  # no such process
        return None
    inside, job = ctypes.c_int(), ctypes.c_void_p(job_handle)
    known = handle and kernel32.IsProcessInJob(
        ctypes.c_void_p(handle), job, ctypes.byref(inside)
    )
    if known and inside.value:
        return handle
    if handle:
        kernel32.CloseHandle(handle)
    if not known:
        raise OSError("job member cannot be observed")
    return None


def _close_windows_handles(handles: list[int] | None) -> None:
    for handle in handles or ():
        _windows_identity_api().CloseHandle(handle)


def _windows_job_members(job_handle: int) -> list[int] | None:
    """Retain handles because active counts can fall before processes signal."""
    members: list[int] = []
    try:
        _windows_job_query(job_handle, 3, value := _JobMembers())
        if value.assigned != value.listed or value.listed > len(value.pids):
            return None
        kernel32 = _windows_identity_api()
        for pid in value.pids[: value.listed]:
            if handle := _windows_open_member(kernel32, job_handle, pid):
                members.append(handle)
        return members
    except _WINDOWS_ERRORS:
        _close_windows_handles(members)
        return None


def _windows_snapshot(unit: _CleanupUnit, counts: tuple[int, int] | None) -> None:
    """Bind handles once, when no member is joining or leaving.

    Rereading is safe only before termination: a member that leaves by itself
    signals before Windows unlists it, but a terminated one can still be running.
    """
    if unit.snapshot_total is not None or unit.members is None:
        return
    deadline = time.monotonic() + MEMBER_LIST_SETTLE_SECONDS
    while counts is not None and unit.job_handle is not None:
        unit.snapshot_total = counts[0]
        unit.members = _windows_job_members(unit.job_handle)
        counts = _windows_job_counts(unit.job_handle)
        if unit.members is not None and counts and counts[0] == unit.snapshot_total:
            return
        members, unit.members = unit.members, None
        _close_windows_handles(members)
        if time.monotonic() >= deadline:
            return
        time.sleep(0.001)
    unit.members = None


def _windows_members_exited(members: list[int] | None) -> bool | None:
    if not members:
        return None if members is None else True
    wait = _windows_identity_api().WaitForSingleObject
    return all(wait(handle, 0) == 0 for handle in members)


def _drain(
    stream, output: bytearray, failed: threading.Event, limit: int, on_line=None
) -> None:
    try:
        read = stream.read if on_line is None else stream.readline
        while chunk := read(READ_CHUNK_BYTES if on_line is None else limit + 1):
            if (
                on_line
                and len(chunk) <= limit
                and chunk.endswith(b"\n")
                and on_line(chunk)
            ):
                continue
            remaining = limit - len(output)
            output.extend(chunk[:remaining])
            if len(chunk) > remaining:
                failed.set()
                break
    except (OSError, ValueError):
        failed.set()
    finally:
        stream.close()


def _taskkill_tree(pid: int) -> None:
    """Fallback for an unbound Windows child. Exit remains unconfirmed."""
    subprocess.run(
        ["taskkill", "/PID", str(pid), "/T", "/F"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=CLEANUP_TIMEOUT_SECONDS,
        creationflags=WINDOWS_CREATE_NO_WINDOW,
        check=False,
    )


def _emergency_terminate(child: subprocess.Popen) -> None:
    try:
        if os.name == "nt":
            _taskkill_tree(child.pid)
        else:
            os.killpg(child.pid, signal.SIGKILL)
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        child.wait(timeout=CLEANUP_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        try:
            child.kill()
        except OSError:
            pass


def _launch(
    cli: str,
    args: list[str],
    cwd: Path,
    *,
    env: dict[str, str] | None = None,
    stdin: BinaryIO | int = subprocess.DEVNULL,
) -> tuple[subprocess.Popen | None, _CleanupUnit | None, str | None]:
    options = (
        {
            "creationflags": WINDOWS_CREATE_NO_WINDOW
            | WINDOWS_CREATE_NEW_PROCESS_GROUP
            | WINDOWS_CREATE_SUSPENDED
        }
        if os.name == "nt"
        else {"start_new_session": True}
    )
    try:
        child = subprocess.Popen(
            [cli, *args],
            cwd=str(cwd),
            env=env,
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **options,
        )
    except OSError:
        return None, None, f"{cli} unavailable or could not be started"
    unit = _CleanupUnit(pgid=child.pid)
    if os.name == "nt":
        handle, error = _windows_job(child)
        if handle is None:
            _emergency_terminate(child)
            return None, None, error or "Windows Job Object setup failed"
        unit.job_handle = handle
        resumed, resume_error = _resume_windows_process(child)
        if not resumed:
            _terminate_unit(child, unit)
            unit.close()
            return None, None, resume_error or "Windows suspended-process resume failed"
    return child, unit, None


def _unit_status(child: subprocess.Popen, unit: _CleanupUnit) -> bool | None:
    if child.poll() is None:
        return False
    if os.name == "nt":
        counts = _windows_job_counts(unit.job_handle)
        if counts is None:
            return None
        if counts[1]:
            return False
        if counts[0] > 1:
            _windows_snapshot(unit, counts)
        if unit.snapshot_total is not None and counts[0] != unit.snapshot_total:
            # A child joined after enumeration. Its exit was never observed.
            return None
        return _windows_members_exited(unit.members)
    return _posix_group_status(unit.pgid)


def _terminate_unit(child: subprocess.Popen, unit: _CleanupUnit) -> bool:
    clean = True
    # Capture children that called setsid before killing the group erases parentage.
    _observe_descendants(child, unit, force=True)
    try:
        if os.name == "nt":
            if unit.job_handle is not None:
                kernel32 = ctypes.WinDLL("kernel32")  # load before the snapshot
                _windows_snapshot(unit, _windows_job_counts(unit.job_handle))
                if not kernel32.TerminateJobObject(ctypes.c_void_p(unit.job_handle), 1):
                    clean = False
            else:
                _taskkill_tree(child.pid)
                clean = False
        else:
            status = _posix_group_status(unit.pgid)
            if status is not True:
                os.killpg(unit.pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except (OSError, subprocess.TimeoutExpired, TypeError, ValueError):
        clean = False
    try:
        if child.poll() is None:
            child.kill()
    except OSError:
        clean = False
    return clean


def _await_cleanup(
    child: subprocess.Popen, unit: _CleanupUnit, *, terminate: bool
) -> bool:
    if terminate:
        _terminate_unit(child, unit)
    deadline = time.monotonic() + CLEANUP_TIMEOUT_SECONDS
    while True:
        status = _unit_status(child, unit)
        escaped = _escaped_descendant_status(unit)
        if escaped is not True:
            return False
        if status is True:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.01)


def _stop(child: subprocess.Popen, unit: _CleanupUnit | None = None) -> bool:
    cleanup = unit or _CleanupUnit(pgid=child.pid)
    status = _unit_status(child, cleanup)
    return _await_cleanup(child, cleanup, terminate=status is not True)


def _measure_call(name: str, operation: Callable, *args, **kwargs):
    from .ops_telemetry import _measure_call as measure

    return measure(name, operation, *args, **kwargs)


def _cleanup_after_wait_error(child, unit) -> None:
    _stop(child, unit)
    unit.close()


def _finish_and_close(child, unit, readers, outputs, reason):
    try:
        return _finish_result(child, unit, readers, outputs, reason)
    finally:
        unit.close()


def _wait_briefly(child, readers, quantum: float = 0.01) -> None:
    if child.poll() is None:
        try:
            child.wait(timeout=quantum)
        except subprocess.TimeoutExpired:
            pass
        return
    alive = next((reader for reader in readers if reader.is_alive()), None)
    if alive is not None:
        alive.join(timeout=quantum)


def _monitor(child, unit, readers, failed, heartbeat, deadline: float) -> str:
    while True:
        _observe_descendants(child, unit)
        if failed.is_set():
            return "output limit exceeded or stream read failed"
        if heartbeat is not None and heartbeat() is False:
            return "stop requested through the local Studio"
        if time.monotonic() >= deadline:
            return "stage timed out"
        if child.poll() is not None and not any(
            reader.is_alive() for reader in readers
        ):
            if failed.is_set():
                return "output limit exceeded or stream read failed"
            return "stage timed out" if time.monotonic() >= deadline else ""
        _wait_briefly(child, readers)


def _observe_started_child(observer, child, unit, readers, outputs) -> None:
    if observer is None:
        return
    try:
        creation = _process_creation_identity(child.pid)
        observer({"pid": child.pid, "creation": creation})
        if creation is None:
            raise RuntimeError("started process creation identity unavailable")
    except BaseException:
        _measure_call(
            "child_cleanup",
            _finish_and_close,
            child,
            unit,
            readers,
            outputs,
            "started observer failed",
        )
        raise


def _capture(value: bytes | str | None) -> bytes:
    if value is None:
        return b""
    return value.encode("utf-8", errors="replace") if isinstance(value, str) else value


def proof_child_environment() -> dict[str, str]:
    """Strip issue controls from proof subprocesses."""
    return {
        key: value
        for key, value in os.environ.items()
        if key.upper() not in _ISSUE_CONTROL_ENV
    }


def _run_command_with_output(
    argv: list[str], *, cwd: Path, timeout_seconds: int
) -> tuple[dict[str, Any], bytes, bytes]:
    started = time.perf_counter_ns()
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd),
            shell=False,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
            env=proof_child_environment(),
        )
        stdout, stderr = _capture(completed.stdout), _capture(completed.stderr)
        status = "completed"
        exit_code: int | None = completed.returncode
    except subprocess.TimeoutExpired as exc:
        stdout, stderr = _capture(exc.stdout), _capture(exc.stderr)
        status, exit_code = "timed_out", None
    except OSError as exc:
        stdout, stderr = (
            b"",
            f"E2E_COMMAND_ERROR: {exc}".encode("utf-8", errors="replace"),
        )
        status, exit_code = "spawn_error", None
    duration_ms = (time.perf_counter_ns() - started) // 1_000_000
    result = {
        "argv": list(argv),
        "status": status,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "stdout_sha256": sha256_hex(stdout),
        "stderr_sha256": sha256_hex(stderr),
    }
    return result, stdout, stderr


def run_captured_command(
    argv: list[str], *, cwd: Path, timeout_seconds: int
) -> tuple[dict[str, Any], dict[str, str]]:
    """Run a no-shell command and return receipt facts plus Base64-encoded streams."""
    result, stdout, stderr = _run_command_with_output(
        argv, cwd=cwd, timeout_seconds=timeout_seconds
    )
    return result, {
        "stdout": b64encode(stdout).decode("ascii"),
        "stderr": b64encode(stderr).decode("ascii"),
    }


def run_supervised_command(
    argv: list[str], *, cwd: Path, timeout_seconds: int
) -> dict[str, Any]:
    """Run one caller-approved no-shell argv and return bounded, log-free facts."""
    result, _, _ = _run_command_with_output(
        argv, cwd=cwd, timeout_seconds=timeout_seconds
    )
    return {
        "exit_code": result["exit_code"],
        "timed_out": result["status"] == "timed_out",
        "launch_error": result["status"] == "spawn_error",
        "stdout_sha256": result["stdout_sha256"],
        "stderr_sha256": result["stderr_sha256"],
    }


def _feed_stdin(stream: BinaryIO, data: bytes, failed: threading.Event) -> None:
    try:
        with stream:
            if stream.write(data) != len(data):
                failed.set()
    except (OSError, ValueError):
        failed.set()


def _validated_launch_options(
    timeout: float, max_stream_bytes: int, stdin_bytes: bytes | None
) -> dict[str, int]:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("positive finite execution deadline required")
    if type(max_stream_bytes) is not int or max_stream_bytes <= 0:
        raise ValueError("positive execution bounds required")
    if stdin_bytes is not None and not isinstance(stdin_bytes, bytes):
        raise TypeError("stdin_bytes must be bytes")
    return {} if stdin_bytes is None else {"stdin": subprocess.PIPE}


def run_cli_detailed(
    cli: str,
    args: list[str],
    cwd: Path,
    *,
    heartbeat: Callable[[], bool] | None = None,
    timeout: float = 300,
    max_stream_bytes: int = MAX_STREAM_BYTES,
    env: dict[str, str] | None = None,
    started_observer: Callable[[dict[str, object]], None] | None = None,
    stderr_line: Callable[[bytes], bool] | None = None,
    stdin_bytes: bytes | None = None,
) -> dict[str, object]:
    """Verify root, streams and observed members. Identity or observer errors trigger cleanup."""
    input_options = _validated_launch_options(timeout, max_stream_bytes, stdin_bytes)
    deadline = time.monotonic() + timeout
    child, unit, launch_error = _measure_call(
        "child_launch", _launch, cli, args, cwd, env=env, **input_options
    )
    if child is None or unit is None:
        return {
            "ok": False,
            "output": launch_error or f"{cli} unavailable or could not be started",
            # Same keys as a finished run: several callers decode these first.
            "stdout": b"",
            "stderr": b"",
            "cleanup_confirmed": False,
            "streams_closed": False,
            "reason": "launch failed",
            "exit_code": None,
        }
    outputs = [bytearray(), bytearray()]
    failed = threading.Event()
    readers = [
        threading.Thread(
            target=_drain,
            args=(stream, output, failed, max_stream_bytes, handler),
            daemon=True,
        )
        for stream, output, handler in zip(
            (child.stdout, child.stderr), outputs, (None, stderr_line)
        )
    ]
    if stdin_bytes is not None:
        readers.append(
            threading.Thread(
                target=_feed_stdin, args=(child.stdin, stdin_bytes, failed), daemon=True
            )
        )
    for reader in readers:
        reader.start()
    _observe_started_child(started_observer, child, unit, readers, outputs)
    try:
        reason = _measure_call(
            "child_wait",
            _monitor,
            child,
            unit,
            readers,
            failed,
            heartbeat,
            deadline,
        )
    except BaseException:
        _measure_call("child_cleanup", _cleanup_after_wait_error, child, unit)
        raise
    return _measure_call(
        "child_cleanup",
        _finish_and_close,
        child,
        unit,
        readers,
        outputs,
        reason,
    )


def run_cli(
    cli: str,
    args: list[str],
    cwd: Path,
    *,
    heartbeat: Callable[[], bool] | None = None,
    timeout: float = 300,
    max_stream_bytes: int = MAX_STREAM_BYTES,
) -> tuple[bool, str]:
    """Capture a CLI result with finite memory and finite failure cleanup waits."""
    result = run_cli_detailed(
        cli,
        args,
        cwd,
        heartbeat=heartbeat,
        timeout=timeout,
        max_stream_bytes=max_stream_bytes,
    )
    return bool(result["ok"]), str(result["output"])


def _finish_result(
    child, unit: _CleanupUnit, readers, outputs, reason: str
) -> dict[str, object]:
    """Bound cleanup and never return success without observable tree exit."""
    cleanup_confirmed = _stop(child, unit)
    reader_deadline = time.monotonic() + 2
    for reader in readers:
        reader.join(timeout=max(0, reader_deadline - time.monotonic()))
    streams_closed = not any(reader.is_alive() for reader in readers)
    output = b"".join(outputs).decode("utf-8", errors="replace")
    cleanup_confirmed = cleanup_confirmed and streams_closed
    if not cleanup_confirmed:
        output = "factory process cleanup could not be confirmed\n" + output
    if reason:
        output = f"factory {reason}\n" + output
    return {
        "ok": not reason and cleanup_confirmed and child.returncode == 0,
        "output": output,
        "stdout": bytes(outputs[0]),
        "stderr": bytes(outputs[1]),
        "cleanup_confirmed": cleanup_confirmed,
        "streams_closed": streams_closed,
        "reason": reason or None,
        "exit_code": child.returncode,
    }


_WORKER_RSS_LIMIT = 300 * 1024 * 1024
_STAGED_WORKER_SCRIPT = (
    # Ignore stale bytecode even for a same-size replacement within one second.
    "import sys\n"
    "sys.dont_write_bytecode=True;sys.pycache_prefix=sys.executable\n"
    "sys.path.insert(0,sys.argv.pop(1))\n"
    "from factoryline.cli_first_lap import add_scan_parser,_run_scan\n"
    "from factoryline.first_lap import _serve_staged_scan\n"
    "_serve_staged_scan(add_scan_parser,_run_scan)\n"
)

_WORKER_REPLY_LIMIT = 16 * 1024 * 1024 + 4096


def _remaining(deadline):
    from .repo_coordination import _remaining as remaining

    return remaining(deadline)


def _watch_entries(folder, deadline):
    with os.scandir(folder) as entries:
        for item in sorted(entries, key=lambda e: e.name):
            if item.name == "__pycache__":
                continue
            _remaining(deadline)
            info = item.stat(follow_symlinks=False)
            if item.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("Cannot reuse a scan with linked package files.")
            if not (item.is_file() or item.is_dir()):
                raise ValueError("Unsupported entry in scanner package.")
            yield item, info.st_size


def _source_digest(path, deadline):
    with open(path, "rb") as stream:
        file_hash = hashlib.sha256()
        while block := stream.read(131072):
            _remaining(deadline)
            file_hash.update(block)
        return file_hash.digest()


def _watch_package(folder, digest, deadline, batch_hash=None):
    entries = _watch_entries(folder, deadline)
    while batch := list(islice(entries, 32)):
        # Bound the read-ahead even on large workstations. Stream larger files.
        small = [e.path for e, size in batch if e.is_file() and size <= 262144]
        hashes = batch_hash(small) if batch_hash else {}
        if batch_hash and len(hashes) != len(small):
            raise ValueError("Cannot read every scanner package file.")
        for item, size in batch:
            _remaining(deadline)
            digest.update(
                (b"D" if item.is_dir() else b"F") + os.fsencode(item.name) + b"\0"
            )
            if item.is_dir():
                _watch_package(item.path, digest, deadline, batch_hash)
                digest.update(b"\0")
            elif batch_hash and size <= 262144:
                digest.update(bytes.fromhex(hashes[item.path]))
            else:
                digest.update(_source_digest(item.path, deadline))


def _scanner_stamp(folder, deadline):
    from importlib.util import find_spec
    from . import worker_budget as budget

    digest = hashlib.sha256()
    try:
        spec = find_spec("_cf_fast")
    except (ValueError, ImportError):
        spec = None
    use_native = (
        spec
        and isinstance(spec.loader, ExtensionFileLoader)
        and not budget._NATIVE_ACCEL_FAILED
    )
    if use_native:
        digest.update(_source_digest(spec.origin, deadline))
    _watch_package(
        folder, digest, deadline, budget.fast_sha256_files if use_native else None
    )
    if use_native and budget._NATIVE_ACCEL_FAILED:
        raise ValueError("Native hashing failed. Retry the staged check with Python.")
    return digest.hexdigest()


def _drain_quietly(stream) -> None:
    try:
        while stream.read(65536):
            pass
    except (OSError, ValueError):
        pass


def _read_reply(streams, root, deadline):
    writer, reader = streams
    box: list[str] = []

    def exchange():
        try:
            writer.write(json.dumps({"root": str(root)}, separators=(",", ":")) + "\n")
            writer.flush()
            box.append(reader.readline(_WORKER_REPLY_LIMIT))
        except (OSError, ValueError):
            return

    io_thread = threading.Thread(target=exchange, daemon=True)
    io_thread.start()
    io_thread.join(timeout=max(0, deadline - time.monotonic()))
    return (not io_thread.is_alive(), box[0] if box else "")


def _worker_result(reason: str, cleanup: bool, reply: dict | None = None) -> dict:
    reply = reply or {}
    return {
        "reason": reason,
        "cleanup_confirmed": cleanup,
        "exit_code": int(reply["exit_code"]) if "exit_code" in reply else None,
        "stdout": str(reply.get("stdout", "")),
        "stderr": str(reply.get("stderr", "")),
    }


class _StagedScanWorker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._unit: _CleanupUnit | None = None
        self._streams: tuple[Any, Any] | None = None
        self._key: tuple[str, ...] | None = None

    def close(self) -> None:
        with self._lock:
            self._kill_locked()

    def _kill_locked(self) -> bool:
        proc, unit, streams = self._proc, self._unit, self._streams
        self._proc = self._unit = self._streams = self._key = None
        if proc is None or unit is None:
            return True
        try:
            stopped = _stop(proc, unit)
            if stopped and streams:
                try:
                    streams[0].close()
                except (OSError, ValueError):
                    pass
            return stopped
        finally:
            unit.close()

    def _start_locked(self, package: Path, key: tuple[str, ...]) -> bool:
        child, unit, _error = _launch(
            sys.executable,
            ["-I", "-c", _STAGED_WORKER_SCRIPT, str(package)],
            package,
            stdin=subprocess.PIPE,
        )
        if child is None or unit is None:
            return False
        threading.Thread(
            target=_drain_quietly, args=(child.stderr,), daemon=True
        ).start()
        self._proc, self._unit, self._key = child, unit, key
        self._streams = (
            io.TextIOWrapper(child.stdin, encoding="utf-8", write_through=True),
            io.TextIOWrapper(child.stdout, encoding="utf-8", errors="replace"),
        )
        return True

    def _ensure_locked(self, package: Path, deadline: float) -> bool:
        key = (
            sys.executable,
            str(package),
            os.environ.get("FACTORY_SENSOR_ENGINE", ""),
            os.environ.get("FACTORY_SCAN_CACHE_DIR", ""),
            _scanner_stamp(package / "factoryline", deadline),
        )
        if self._proc is not None and self._proc.poll() is None and self._key == key:
            return True
        if not self._kill_locked():
            raise ValueError("Staged worker cleanup unconfirmed.")
        return self._start_locked(package, key)

    def _result_locked(self, reply):
        if not isinstance(reply, dict):
            if not self._kill_locked():
                return _worker_result("Staged worker cleanup unconfirmed.", False)
            return None
        peak = reply.get("peak")
        if not (type(peak) is int and 0 < peak <= _WORKER_RSS_LIMIT):
            if not self._kill_locked():
                return _worker_result(
                    "Staged worker cleanup unconfirmed.", False, reply
                )
        return _worker_result("", True, {"exit_code": 1, **reply})

    def run_staged(
        self, root: Path, package: Path, deadline: float
    ) -> dict[str, Any] | None:
        from .repo_coordination import CheckDeadline

        if not self._lock.acquire(timeout=max(0, deadline - time.monotonic())):
            raise CheckDeadline("Staged worker is busy. Retry the check.")
        try:
            try:
                if not self._ensure_locked(package, deadline):
                    return None
            except CheckDeadline:
                raise
            except (OSError, ValueError):
                self._kill_locked()
                raise
            finished, line = _read_reply(self._streams, root, deadline)
            if not finished or time.monotonic() >= deadline:
                return _worker_result("stage timed out", self._kill_locked())
            try:
                reply = (
                    json.loads(line) if 0 < len(line) < _WORKER_REPLY_LIMIT else None
                )
            except ValueError:
                reply = None
            return self._result_locked(reply)
        finally:
            self._lock.release()


_STAGED_SCAN_WORKER = _StagedScanWorker()
atexit.register(_STAGED_SCAN_WORKER.close)


_CHILD_LAUNCH = "import sys;sys.path.insert(0,sys.argv.pop(1));"
_SCAN_LAUNCH = _CHILD_LAUNCH + (
    "import gc;"
    "sys.implementation.name=='cpython' and sys.version_info<(3,14) "
    "and gc.get_threshold()==(700,10,10) and gc.set_threshold(20000,50,50);"
)


def _spawn_check_child(root, deadline, command, flags, package, run_cli_detailed):
    if (
        command == "scan"
        and flags == ("--staged",)
        and getattr(run_cli_detailed, "__module__", None)
        == "factoryline.assembly_process"
    ):
        child = _STAGED_SCAN_WORKER.run_staged(root, package, deadline)
        if child is not None:
            return child
    launch = _CHILD_LAUNCH
    if command == "scan":
        # Only disposable offline scans retain the syntax snapshot.
        if flags == ("--static-only",) or flags[:1] == ("--staged",):
            launch = _SCAN_LAUNCH
        # Give prefetch and checkpoints the parent's remaining window without
        # starting a nested supervisor or resetting time spent on Assembly.
        if flags == ("--static-only",) and os.name == "nt":
            flags = (*flags, "--check-deadline", str(deadline))
        launch += "from factoryline.cli_first_lap import _offline_scan_child;sys.exit(_offline_scan_child())"
    else:
        launch += "from factoryline.cli_bootstrap import main;sys.exit(main())"
    return run_cli_detailed(
        sys.executable,
        [
            "-I",
            "-c",
            launch,
            str(package),
            command,
            "--root",
            str(root),
            "--json",
            *flags,
        ],
        package,
        timeout=_remaining(deadline),
        max_stream_bytes=16 * 1024 * 1024,
    )


def _pinned_staged_node(root, *extra_paths, tool="NODE"):
    """Verify external compiler paths and pins."""
    key = f"FACTORY_STAGED_{tool}"
    node = Path(os.environ.get(key, ""))
    if any(
        not p.is_absolute() or p.resolve().is_relative_to(root.resolve())
        for p in (*extra_paths, node)
    ):
        raise ValueError(
            f"Set trusted absolute compiler and {'Node' if tool == 'NODE' else tool} paths outside the project."
        )
    if tool in ("PHP", "BASH") and any(p.is_symlink() for p in (node, *node.parents)):
        raise ValueError(f"Use a direct {tool} compiler path.")
    node = node.resolve(strict=True)
    pin = os.environ.get(key + "_SHA256")
    if not node.is_file() or not pin or _file_sha(node) != pin:
        raise ValueError(f"Check the trusted {key}_SHA256 pin.")
    return node, pin


def staged_lane_matches(names, blobs, result):
    """Match a passing lane to every staged blob."""
    return (
        isinstance(result, dict)
        and type(result.get("checked")) is int
        and result.get("state") == "PASS"
        and result["checked"] == len(names) == len(blobs)
        and blobs.keys() == set(names)
        and result.get("inputs") == {p: sha256_hex(b) for p, b in blobs.items()}
    )


def _staged_compiler(tool, pin, args, target, deadline, error, *, raw=None):
    result = run_cli_detailed(
        str(tool),
        args,
        target,
        env={k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ},
        stdin_bytes=raw,
        timeout=min(10, _remaining(deadline)),
        max_stream_bytes=4096,
    )
    if not result["ok"] or not result["cleanup_confirmed"] or _file_sha(tool) != pin:
        raise ValueError(error)
    return result


def _syntax_units(blobs, tool, pin, deadline):
    """Reuse only successful isolated syntax checks under one pinned invocation."""
    checked = set()
    for index, (name, raw) in enumerate(blobs.items()):
        suffix = Path(name).suffix.lower()
        key = (suffix, raw)
        if key in checked:
            if _file_sha(tool) != pin:
                raise ValueError("Staged syntax checker changed.")
            _remaining(deadline)
            continue
        yield index, name, suffix, raw
        checked.add(key)


def _check_staged_bash(blobs, root, deadline):
    """Check index syntax only, without claiming portability."""

    bash, pin = _pinned_staged_node(root, tool="BASH")
    with tempfile.TemporaryDirectory(prefix="cf-bash-") as folder:
        target = Path(folder).resolve()
        for index, name, suffix, raw in _syntax_units(blobs, bash, pin, deadline):
            if (
                suffix not in (".sh", ".bash")
                or not 0 < len(raw) <= 262144
                or b"\0" in raw
            ):
                raise ValueError("Invalid or oversized staged Bash input.")
            flags = ["--noprofile", "--norc"]
            if suffix == ".sh":
                flags.append("--posix")
            if index and _file_sha(bash) != pin:
                raise ValueError("Staged Bash executable changed.")
            error = f"Staged Bash syntax or identity check failed for {name}."
            result = _staged_compiler(
                bash, pin, [*flags, "-n", "-s"], target, deadline, error, raw=raw
            )
            if result["stdout"] or result["stderr"]:
                raise ValueError(error)
    inputs = {name: sha256_hex(raw) for name, raw in blobs.items()}
    return dict(
        state="PASS",
        inputs=inputs,
        checked=len(inputs),
        bash_sha256=pin,
        profile="bash-syntax-posix-for-sh",
        worker_credit=False,
    )


def _lint_staged_php(raw, root, deadline):
    php, pin = _pinned_staged_node(root, tool="PHP")
    with tempfile.TemporaryDirectory(prefix="cf-php-") as folder:
        target = Path(folder).resolve()
        unit = target / "unit.php"
        unit.write_bytes(raw)
        error = "Staged PHP syntax or identity check failed."
        result = _staged_compiler(
            php, pin, ["-n", "-l", "unit.php"], target, deadline, error
        )
        expected = b"No syntax errors detected in unit.php"
        if result["stdout"].strip() != expected or _file_sha(unit) != sha256_hex(raw):
            raise ValueError(error)
    return pin


def _run_staged_node(node, pin, target, deadline, args, error, expected=None):
    flags = [
        "--permission",
        f"--allow-fs-read={target}",
        "--no-global-search-paths",
        "--no-addons",
        "--max-old-space-size=256",
    ]
    child = _staged_compiler(node, pin, flags + args, target, deadline, error)
    if expected is not None and child["stdout"] != expected:
        raise ValueError(error)


# Only file-local sensors cross this boundary. No worker receives the project
# model, or the authority to report that a file or a workspace passed.
_LOCAL_SENSORS = ContextVar("scan_local_sensors", default=None)
_SENSOR_BATCH_BYTES = 256 * 1024
_SENSOR_RESULT_BYTES = 4 * 1024 * 1024


def _sensor_slots(profile, count, reserved, cap, model_workers=0):
    """One CPU for the parent. Allow 192 MiB per bounded single-file child."""
    free = profile["worker_budget_mib"] - profile["reserved_mib"]
    # Leave the captured project and any whole-model worker their own budget.
    memory = max(0, free - reserved * (1 + model_workers)) // 192
    cpu = max(0, profile["effective_cpus"] - 1)
    if (busy := profile.get("busy_percent")) is not None:
        cpu = min(cpu, max(0, (100 - busy) * profile["effective_cpus"] // 100))
    tasks = profile.get("task_slots")
    if tasks is not None:
        cpu = min(cpu, max(0, tasks - 4))
    if profile.get("override") is not None:
        cap = min(cap, profile["override"])
    available = min(8, cpu, cap) - model_workers
    return max(0, min(count // 16, available, memory))


def _sensor_tag(digest):
    # The callable resolves its own process's ruleset, never a supplied tag.
    return digest("local-python-v1", [])


def _local_sensor_batch(batch, prompts, ffi, digest):
    """Run just the local Python checks, without retaining a second worker LRU."""
    rows = []
    remaining = _SENSOR_BATCH_BYTES
    for relative, raw in batch:
        try:
            codec, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
            text = raw.decode(codec)
            hits = prompts(text, relative)
            if len(hits) > 512:
                continue
            hits.extend(ffi(text, relative))
            if len(hits) > 512:
                continue
            payload = json.dumps(hits, separators=(",", ":")).encode()
            size = len(payload) + len(relative.encode()) + 32
            if size <= remaining:
                rows.append((relative, hashlib.sha256(text.encode()).digest(), payload))
                remaining -= size
        except (SyntaxError, LookupError, RecursionError, UnicodeError, ValueError):
            continue
    return os.getpid(), _sensor_tag(digest), rows


def _sensor_batches(root, files):
    batch, used = [], 0
    for path, raw in sorted(files.items(), key=lambda kv: -len(kv[1])):
        if not 0 < len(raw) <= 1024 * 1024:
            continue
        if batch and (used + len(raw) > 512 * 1024 or len(batch) == 12):
            yield batch
            batch, used = [], 0
        batch.append((path.relative_to(root).as_posix(), raw))
        used += len(raw)
    if batch:
        yield batch


class _SensorWindow:
    """A single producer retains only bounded, completed per-file payloads."""

    def __init__(self, pool, slots, deadline, stop_workers):
        self.pool, self.slots = pool, slots
        self.deadline, self.stop_workers = deadline, stop_workers
        self.cancel = threading.Event()
        self.stopping = False
        self.lock = threading.Lock()
        self.ready, self.used = {}, set()
        self.remaining = _SENSOR_RESULT_BYTES

    def retain(self, result):
        pid, version, batch = result
        with self.lock:
            for name, sha, payload in batch:
                size = len(payload) + len(name.encode()) + 32
                if size > self.remaining or len(self.ready) >= 4096:
                    self.remaining = 0
                    return
                self.remaining -= size
                self.ready[name] = pid, version, sha, payload

    def run(self, batches, checks):
        pending = set()
        try:
            while not self.cancel.is_set() and time.monotonic() < self.deadline:
                while self.remaining and len(pending) < self.slots:
                    batch = next(batches, None)
                    if not batch or self.cancel.is_set():
                        break
                    pending.add(self.pool.submit(_local_sensor_batch, batch, *checks))
                if not pending:
                    break
                done, pending = wait(pending, timeout=0.05, return_when=FIRST_COMPLETED)
                for task in done:
                    self.retain(task.result())
        except Exception:  # noqa: BLE001 - abandon speculation on worker failure
            pass
        finally:
            self.retire(pending)

    def stop_once(self):
        # Scope exit may race the coordinator while it is already stopping.
        with self.lock:
            if self.stopping:
                return
            self.stopping = True
        self.stop_workers(self.pool)

    def retire(self, pending):
        for task in pending:
            task.cancel()
        if any(not task.done() for task in pending):
            self.stop_once()
        self.pool.shutdown(wait=False, cancel_futures=True)


def _finish_sensors(window, thread, token, stats):
    try:
        window.cancel.set()
        if thread.ident is not None:
            thread.join(timeout=0.25)
            if thread.is_alive():
                window.stop_once()
        else:
            window.retire(())
        stats["sensor_processes"] = len(window.used)
    finally:
        _LOCAL_SENSORS.reset(token)


def _local_sensor_slots(files, stats, budget):
    if len(files) < 64 or not all(type(raw) is bytes for raw in files.values()):
        return 0
    if budget.spawn_pool_failure() or multiprocessing.current_process().daemon:
        return 0
    size = sum(map(len, files.values()))
    if not 1024 * 1024 <= size <= 32 * 1024 * 1024:
        return 0
    reserved = max(512, (size + 16383) // 16384)
    limit = budget._positive_env_int("FACTORY_SCAN_WORKERS") or 8
    capacity = getattr(budget._SPAWN_POOL, "_max_workers", 0)
    if stats.get("worker_prefetch") in ("pending", "ready"):
        capacity = max(capacity, 1)
    return _sensor_slots(
        budget.cpu_kernel_profile(), len(files), reserved, limit, capacity
    )


def prepare_local_sensors(root, files, stats, owner, sensors):
    """Overlap a bounded file-local pass with the parent's cross-file work."""
    budget, stack = owner.worker_state.budget, owner._MODEL_TASKS.get()
    if not stack or not stats or _LOCAL_SENSORS.get() is not None:
        return
    deadline = stats.get("_scan_deadline") or 0
    if deadline - budget.monotonic() < 30:
        return
    try:
        slots = _local_sensor_slots(files, stats, budget)
        if slots < 2:
            return
        checks = (
            sensors.scan_prompt_injection_and_bidi,
            sensors.scan_python_ast_ffi,
            sensors._cache_entry_digest,
        )
        stop = owner._ScanDrainTimeout().stop_workers
        pool = ProcessPoolExecutor(
            slots, mp_context=multiprocessing.get_context("spawn")
        )
        window = _SensorWindow(pool, slots, deadline, stop)
        thread = threading.Thread(
            target=window.run, args=(_sensor_batches(root, files), checks), daemon=True
        )
        token = _LOCAL_SENSORS.set(window)
        stack.callback(_finish_sensors, window, thread, token, stats)
        thread.start()
        stats["sensor_slots"] = slots
        budget.scan_progress(phase=f"Python local sensors ({slots} processes)")
    except (RuntimeError, OSError, ValueError):
        return


def _take_sensor_rows(state, relative, text, sensors):
    with state.lock:
        result = state.ready.pop(relative, None)
    if result is None:
        return None
    try:
        pid, version, sha, payload = result
        if version != _sensor_tag(sensors._cache_entry_digest):
            return None
        if sha != hashlib.sha256(text.encode()).digest():
            return None
        rows = json.loads(payload)
        if isinstance(rows, list) and all(
            sensors._valid_cached_finding(r, relative) for r in rows
        ):
            state.used.add(pid)
            return rows
    except Exception:  # noqa: BLE001 - an optional worker cannot replace a check
        pass
    return None


def local_sensor_findings(path, relative, tree, text, sensors):
    """Reuse validated findings for these exact bytes or scan the source locally."""
    state = _LOCAL_SENSORS.get()
    if state is not None and text is not None:
        rows = _take_sensor_rows(state, relative, text, sensors)
        if rows is not None:
            return sensors._enterprise_rows(relative, rows)
    return sensors.enterprise_security_findings(path, relative, tree, text)
