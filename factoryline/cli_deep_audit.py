"""Bounded, lazily loaded deep, runtime, and senior-audit CLI."""

from __future__ import annotations

import ast
import hashlib
import base64
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from .cli_foundations import add_deep_audit_parser as add_parser  # noqa: F401 - compatibility
from .runtime_audit_common import RuntimeAuditError

COMMAND_GROUP = "deep-audit"
OWNER = "senior-audit-maintainers"


def serve_deep_audit_coordinator(
    root, lease_seconds, session_nonce, input_stream, output_stream
) -> dict:
    """Serve owned signed audits; fresh children wait for verified acknowledgement."""
    import time
    from .agentic_control import CoordinatorRequestStore
    from .assembly_process import _process_identity_absent

    root = Path(root).resolve(strict=True)
    ttl = 300 if lease_seconds is None else lease_seconds
    if type(ttl) is not int or not 1 <= ttl <= 3600:
        raise ValueError("coordinator lease must be an integer from 1 through 3600")
    _coordinator_hex(session_nonce, 32)
    owner = _coordinator_owner(root, session_nonce)
    # Recovery may retire only leases/history whose processes are proven exited.
    store = CoordinatorRequestStore(root, process_absent=_process_identity_absent)
    store.reconcile_expired(time.monotonic())
    lease = store.acquire(owner, ttl, time.monotonic())
    context = dict(store=store, owner=owner, ttl=ttl, stop=False, job=None, root=root)
    context["expires_at"] = lease["expires_monotonic"]
    last = _coordinator_result("OBSERVED", execution_available=False)
    try:
        while not context["stop"]:
            try:
                raw = _coordinator_readline(input_stream, context)
            except (ValueError, OSError) as error:
                last = _coordinator_result(
                    "INCOMPLETE", code=getattr(error, "code", "E_COORDINATOR_INPUT")
                )
                _coordinator_emit(output_stream, last)
                break
            if not raw:
                break
            try:
                request = _coordinator_line(raw)
                last = dispatch_deep_audit_request(root, request, owner, context)
                _coordinator_renew(context, activity=True)
            except (ValueError, TypeError, KeyError, OSError) as error:
                last = _coordinator_result(
                    "INCOMPLETE", code=getattr(error, "code", "E_COORDINATOR_REQUEST")
                )
            _coordinator_emit(output_stream, last)
            if len(_coordinator_encoded(raw)) > 65536:
                break
    finally:
        if _coordinator_shutdown(context):
            store.release(owner)
        else:
            last = _coordinator_result("INCOMPLETE", code="E_COORDINATOR_CLEANUP")
            _coordinator_emit(output_stream, last)
    return last


def _coordinator_emit(stream, value):
    stream.write(json.dumps(value, sort_keys=True) + "\n")
    stream.flush()


def _coordinator_readline(stream, context):
    import io
    import time
    from .agentic_control import AgenticControlError

    buffer = context.setdefault("input_buffer", bytearray())
    while True:
        _coordinator_renew(context)
        if time.monotonic() >= context["expires_at"]:
            raise AgenticControlError(
                "E_COORDINATOR_LEASE_EXPIRED", "input lease expired"
            )
        if isinstance(stream, (io.BytesIO, io.StringIO)):
            return stream.readline(65537)
        if not isinstance(stream, io.FileIO):
            raise ValueError(
                "coordinator input requires exclusive unbuffered ownership"
            )
        end = buffer.find(b"\n") + 1
        if end or len(buffer) >= 65537:
            end = end or len(buffer)
            line = bytes(buffer[:end])
            del buffer[:end]
            return line
        chunk = _coordinator_input_chunk(stream.fileno(), 65537 - len(buffer), context)
        if chunk is None:
            continue
        if not chunk:
            line = bytes(buffer)
            buffer.clear()
            return line
        buffer.extend(chunk)


def _coordinator_renew(context, activity=False):
    """Renew the exact live owner while auditing or on accepted requests.

    Idle sessions still expire one TTL after their last request. Renewal never
    revives an expired lease; contention is retried on the next poll.
    """
    import time
    from .agentic_control import AgenticControlError

    ttl, job = context.get("ttl"), context.get("job")
    active = job is not None and job["thread"].is_alive()
    now = time.monotonic()
    if ttl is None or context["stop"] or not (activity or active):
        return
    if now >= context["expires_at"] or context["expires_at"] - now > ttl / 2:
        return
    try:
        lease = context["store"].acquire(context["owner"], ttl, now)
    except AgenticControlError:
        return
    context["expires_at"] = lease["expires_monotonic"]


def _coordinator_input_chunk(fd, capacity, context):
    import os
    import stat
    import time

    if stat.S_ISREG(os.fstat(fd).st_mode):
        return os.read(fd, min(capacity, 4096))
    if os.name == "nt":
        available = _coordinator_windows_pipe_bytes(fd)
        if available < 0:
            return b""
        if available:
            return os.read(fd, min(available, capacity, 4096))
        time.sleep(min(0.05, max(0, context["expires_at"] - time.monotonic())))
        return None
    import select

    remaining = max(0, context["expires_at"] - time.monotonic())
    try:
        ready, _, _ = select.select([fd], [], [], min(0.05, remaining))
    except InterruptedError:
        return None
    return os.read(fd, min(capacity, 4096)) if ready else None


def _coordinator_windows_pipe_bytes(fd):
    import ctypes
    import msvcrt
    from ctypes import wintypes

    handle = wintypes.HANDLE(msvcrt.get_osfhandle(fd))
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetFileType.argtypes = [wintypes.HANDLE]
    kernel.GetFileType.restype = wintypes.DWORD
    if kernel.GetFileType(handle) != 3:  # FILE_TYPE_PIPE, not an interactive console.
        raise ValueError("coordinator input requires a pipe or regular file")
    kernel.PeekNamedPipe.argtypes = [
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.LPVOID,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    kernel.PeekNamedPipe.restype = wintypes.BOOL
    available = wintypes.DWORD()
    if kernel.PeekNamedPipe(handle, None, 0, None, ctypes.byref(available), None):
        return available.value
    error = ctypes.get_last_error()
    if error in (109, 233):  # Broken/disconnected pipe means EOF.
        return -1
    raise OSError(error, "coordinator input pipe observation failed")


def dispatch_deep_audit_request(
    root, request, owner_identity, execution_context
) -> dict:
    """Validate intent and live ownership before any admission or process creation."""
    _coordinator_request(root, request)
    _coordinator_check_owner(root, request, owner_identity, execution_context)
    execution_context.setdefault("root", Path(root))
    if request["operation"] == "stop":
        execution_context["stop"] = True
        clean = _coordinator_shutdown(execution_context)
        return _coordinator_result(
            "STOPPED" if clean else "INCOMPLETE",
            request_id=request["request_id"],
            cleanup_confirmed=clean,
        )
    if request["operation"] == "status":
        return _coordinator_status(request, execution_context)
    return _coordinator_admit(root, request, owner_identity, execution_context)


def _coordinator_result(state, **fields):
    return dict(
        schema="factory.deep-audit-coordinator.v1",
        state=state,
        authority="none",
        release_approval=False,
        **fields,
    )


def _coordinator_hex(value, length):
    if (
        not isinstance(value, str)
        or len(value) != length
        or any(c not in "0123456789abcdef" for c in value)
    ):
        raise ValueError("invalid coordinator identity")


def _coordinator_line(raw):
    from .deep_audit_io import strict_json

    encoded = _coordinator_encoded(raw)
    if not isinstance(encoded, bytes) or not 1 <= len(encoded) <= 65536:
        raise ValueError("coordinator line exceeds byte boundary")
    return strict_json(encoded)


def _coordinator_encoded(raw):
    return raw.encode("utf-8") if isinstance(raw, str) else raw


def _coordinator_request(root, request):
    if not isinstance(request, dict):
        raise ValueError("coordinator request must be an object")
    required = {"version", "operation", "workspace", "session_nonce", "request_id"}
    operation = request.get("operation")
    if not isinstance(operation, str) or operation not in {"audit", "status", "stop"}:
        raise ValueError("unknown coordinator operation")
    _coordinator_envelope(request, required, operation)
    for key in ("session_nonce", "request_id"):
        _coordinator_hex(request[key], 32)
    if not isinstance(request["workspace"], str) or request["workspace"] != str(
        Path(root).resolve(strict=True)
    ):
        raise ValueError("coordinator workspace differs")
    if operation == "audit":
        _coordinator_payload_shape(request["payload"])


def _coordinator_envelope(request, required, operation):
    allowed = required | ({"payload"} if operation == "audit" else set())
    if (
        set(request) != allowed
        or type(request["version"]) is not int
        or request["version"] != 1
    ):
        raise ValueError("invalid coordinator request schema")


def _coordinator_payload(root, payload):
    from .deep_audit_io import local_file

    _coordinator_payload_shape(payload)
    for name in ("manifest", "authorization", "trust_root"):
        local_file(Path(root), payload[name])


def _coordinator_payload_shape(payload):
    from .deep_audit_io import relative_path

    expected = {
        "manifest",
        "manifest_sha256",
        "authorization",
        "trust_root",
        "trust_root_sha256",
    }
    if not isinstance(payload, dict) or set(payload) != expected:
        raise ValueError("coordinator audit payload must bind the existing signed scan")
    for name in ("manifest_sha256", "trust_root_sha256"):
        _coordinator_hex(payload[name], 64)
    for name in ("manifest", "authorization", "trust_root"):
        relative_path(payload[name])


def _coordinator_python_executable():
    if os.name == "nt" and sys.prefix != sys.base_prefix:
        return sys._base_executable
    return sys.executable


def _coordinator_worker_launch():
    executable = _coordinator_python_executable()
    # A Windows venv redirector spawns a second PID. Start the real interpreter
    # with Python's own venv marker so the observed PID is the signed worker.
    env = (
        {**os.environ, "__PYVENV_LAUNCHER__": sys.executable}
        if executable != sys.executable
        else None
    )
    return executable, env


def _coordinator_runtime_identity():
    # Bind loaded bodies, not merely a source file which could change after import.
    # Marshal encodings can change reference flags after first execution; only
    # normalized executable code fields belong in this in-process identity.
    from . import (
        agentic_control,
        assembly_process,
        deep_audit,
        deep_audit_attestation,
        deep_audit_contract,
        deep_audit_io,
        deep_audit_sarif,
        enterprise_receipts,
        ops_telemetry,
        runtime_audit_common,
        runtime_audit_process,
    )

    modules = (
        sys.modules[__name__],
        deep_audit,
        deep_audit_attestation,
        deep_audit_contract,
        deep_audit_io,
        agentic_control,
        assembly_process,
        runtime_audit_process,
        deep_audit_sarif,
        enterprise_receipts,
        runtime_audit_common,
        ops_telemetry,
    )
    loaded = [_coordinator_loaded_identity(module) for module in modules]
    paths = dict.fromkeys((sys.executable, _coordinator_python_executable()))
    executables = [
        [str(Path(path).resolve()), hashlib.sha256(Path(path).read_bytes()).hexdigest()]
        for path in paths
    ]
    identity = [sys.version, executables, loaded]
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


def _coordinator_loaded_identity(module):
    entries = []
    for name, value in sorted(vars(module).items()):
        if getattr(value, "__module__", None) != module.__name__:
            continue
        members = vars(value).items() if isinstance(value, type) else [("", value)]
        for member, body in sorted(members):
            body = getattr(body, "__func__", body)
            if hasattr(body, "__code__"):
                entries.append(
                    (name + "." + member, _coordinator_callable_identity(body))
                )
    return [module.__name__, entries]


def _coordinator_callable_identity(body):
    return [
        _coordinator_code_identity(body.__code__),
        _coordinator_constant(body.__defaults__),
        _coordinator_constant(body.__kwdefaults__),
        [_coordinator_constant(cell.cell_contents) for cell in body.__closure__ or ()],
    ]


def _coordinator_code_identity(code):
    return [
        code.co_code.hex(),
        code.co_argcount,
        code.co_posonlyargcount,
        code.co_kwonlyargcount,
        code.co_flags,
        code.co_names,
        code.co_varnames,
        code.co_freevars,
        code.co_cellvars,
        getattr(code, "co_exceptiontable", b"").hex(),
        [_coordinator_constant(value) for value in code.co_consts],
    ]


def _coordinator_constant(value):
    from types import CodeType

    if isinstance(value, CodeType):
        return ["code", _coordinator_code_identity(value)]
    if isinstance(value, tuple):
        return ["tuple", [_coordinator_constant(item) for item in value]]
    if isinstance(value, (set, frozenset)):
        return [
            type(value).__name__,
            sorted(json.dumps(_coordinator_constant(item)) for item in value),
        ]
    if isinstance(value, dict):
        return [
            "dict",
            sorted(
                (str(key), _coordinator_constant(item)) for key, item in value.items()
            ),
        ]
    if isinstance(value, list):
        return ["list", [_coordinator_constant(item) for item in value]]
    if hasattr(value, "__code__"):
        return [
            "callable",
            value.__module__,
            value.__qualname__,
            _coordinator_code_identity(value.__code__),
        ]
    if isinstance(value, type):
        return ["type", value.__module__, value.__qualname__]
    if type(value).__module__ == "dataclasses":
        return ["dataclasses", type(value).__name__, repr(value)]
    if type(value) not in (
        str,
        int,
        float,
        bool,
        bytes,
        complex,
        type(None),
        type(Ellipsis),
    ):
        raise ValueError("unsupported loaded coordinator constant")
    return [type(value).__name__, repr(value)]


def _coordinator_owner(root, session_nonce, runtime_sha256=None):
    import os
    from .assembly_process import _process_creation_identity

    creation = _process_creation_identity(os.getpid())
    if creation is None:
        raise ValueError("coordinator process creation identity is unavailable")
    return dict(
        pid=os.getpid(),
        creation=creation,
        session_nonce=session_nonce,
        runtime_sha256=runtime_sha256 or _coordinator_runtime_identity(),
        workspace_sha256=hashlib.sha256(
            str(Path(root).resolve(strict=True)).encode()
        ).hexdigest(),
    )


def _coordinator_check_owner(root, request, owner, context):
    import time

    expiry = context.get("expires_at")
    if type(expiry) not in (int, float) or not 0 < expiry < float("inf"):
        raise ValueError("invalid coordinator expiry")
    # Cheap native identity per request; loaded-runtime hashing is reserved for
    # admission and handshake preflight, which compare it to owner exactly.
    runtime = owner.get("runtime_sha256") if isinstance(owner, dict) else None
    if (
        owner != _coordinator_owner(root, request["session_nonce"], runtime)
        or context.get("stop") is not False
        or time.monotonic() >= expiry
    ):
        raise ValueError("coordinator owner is missing, stale or differs")
    context["store"].check_owner(owner, time.monotonic())


def _coordinator_identity_view(snapshot):
    """Signed/package/runtime identity without the per-call source inventory digest."""
    return {key: value for key, value in snapshot.items() if key != "inventory_sha256"}


def _coordinator_preflight(root, payload, inventory=True):
    from .deep_audit_contract import load_execution_manifest
    from .deep_audit_attestation import verify_execution_authorization
    from .deep_audit_io import (
        inventory_candidate,
        local_file,
        digest,
        _full_repository_scanner_identity,
    )

    _coordinator_payload(root, payload)
    paths = {
        name: local_file(root, payload[name])
        for name in ("manifest", "authorization", "trust_root")
    }
    plan = load_execution_manifest(
        paths["manifest"],
        payload["manifest_sha256"],
        candidate_root=root,
    )
    _, authorization = verify_execution_authorization(
        plan,
        payload["manifest_sha256"],
        paths["authorization"],
        paths["trust_root"],
        payload["trust_root_sha256"],
        return_envelope_sha256=True,
    )
    if not inventory:
        # Source drift is still rejected by the admission and post-ACK full
        # inventories and by the signed scan's own snapshot comparison.
        return dict(
            scanner_sha256=_full_repository_scanner_identity(),
            candidate_sha256=plan["candidate_sha256"],
            plan_sha256=digest(plan),
            authorization_sha256=authorization,
            runtime_sha256=_coordinator_runtime_identity(),
        )
    inventory = inventory_candidate(root)
    bound_plan = load_execution_manifest(
        paths["manifest"],
        payload["manifest_sha256"],
        inventory=inventory,
        candidate_root=root,
    )
    if bound_plan != plan:
        raise ValueError("signed execution plan changed during preflight")
    if (
        inventory["state"] != "COMPLETE"
        or inventory["candidate_sha256"] != plan["candidate_sha256"]
    ):
        raise ValueError("signed candidate inventory differs")
    return dict(
        scanner_sha256=_full_repository_scanner_identity(),
        candidate_sha256=inventory["candidate_sha256"],
        inventory_sha256=digest(inventory),
        plan_sha256=digest(plan),
        authorization_sha256=authorization,
        runtime_sha256=_coordinator_runtime_identity(),
    )


def _coordinator_status(request, context):
    fields = dict(request_id=request["request_id"], execution_available=False)
    if (job := context.get("job")) is not None:
        row = context["store"].read(request["session_nonce"], job["request_id"])
        fields.update(
            audit_request_id=row["request_id"],
            audit_state=row["state"],
            run_id=row["run_id"],
            cleanup_confirmed=row["cleanup_confirmed"],
            phase_timings=job.get("phase_timings"),
        )
    return _coordinator_result("OBSERVED", **fields)


def _coordinator_admit(root, request, owner, context):
    import threading
    from .agentic_control import AgenticControlError
    from .deep_audit_io import digest

    seal = digest(request)
    try:
        row = context["store"].read(request["session_nonce"], request["request_id"])
    except AgenticControlError as exc:
        if getattr(exc, "code", None) != "E_COORDINATOR_REQUEST":
            raise
    else:
        if row["request_sha256"] != seal:
            raise AgenticControlError(
                "E_COORDINATOR_REQUEST", "request identifier is already bound"
            )
        if row["owner_identity"] != owner:
            raise AgenticControlError("E_COORDINATOR_OWNER", "request owner differs")
        return _coordinator_result(
            row["state"],
            request_id=row["request_id"],
            run_id=row["run_id"],
            cleanup_confirmed=row["cleanup_confirmed"],
        )

    active = context.get("job")
    if (
        active is not None
        and active["thread"].is_alive()
        and active["request_id"] != request["request_id"]
    ):
        raise AgenticControlError(
            "E_COORDINATOR_BUSY", "retained request is still active"
        )
    snapshot = _coordinator_preflight(root, request["payload"])
    if snapshot["runtime_sha256"] != owner["runtime_sha256"]:
        raise ValueError("loaded runtime differs")
    _coordinator_live_lease(root, request, owner, context)
    row = context["store"].admit(
        request["session_nonce"], request["request_id"], seal, owner
    )
    if not row["created"]:
        return _coordinator_result(
            row["state"], request_id=row["request_id"], run_id=row["run_id"]
        )
    job = dict(
        request_id=request["request_id"],
        request_sha256=seal,
        snapshot=snapshot,
        cancel=threading.Event(),
        observed=None,
        run_id=None,
        cleanup_confirmed=False,
        acknowledged=False,
        launch_attempted=False,
    )
    thread = threading.Thread(
        target=_coordinator_execute,
        args=(root, request, owner, context, job),
        daemon=True,
    )
    job["thread"] = thread
    context["job"] = job
    try:
        thread.start()
    except RuntimeError:
        context["store"].abandon(
            request["session_nonce"], request["request_id"], seal, True
        )
        job["cleanup_confirmed"] = True
        raise
    return _coordinator_result("ADMITTED", request_id=request["request_id"])


def _coordinator_control_directory(root):
    import tempfile
    import stat

    current = Path(root).resolve(strict=True)
    for name in (".factory", "deep-runs", "requests"):
        current /= name
        current.mkdir(mode=0o700, exist_ok=True)
        info = current.lstat()
        if (
            current.is_symlink()
            or getattr(info, "st_file_attributes", 0) & 0x400
            or not stat.S_ISDIR(info.st_mode)
        ):
            raise ValueError("linked coordinator control directory")
    return Path(tempfile.mkdtemp(prefix="coordinator-", dir=current))


def _coordinator_control_path(root, directory):
    from .runtime_audit_process import path_chain_has_no_links

    base = Path(root).resolve(strict=True)
    path = Path(directory)
    if path.parent != base / ".factory/deep-runs/requests" or not path.name.startswith(
        "coordinator-"
    ):
        raise ValueError("invalid coordinator control path")
    if not path_chain_has_no_links(base, path) or not path.is_dir():
        raise ValueError("unverified coordinator control path")
    return path


def _coordinator_write(root, directory, name, value):
    from .deep_audit_io import write_run_json

    write_run_json(_coordinator_control_path(root, directory), name, value)


def _coordinator_read(root, directory, name):
    from .deep_audit_io import read_run_json

    return read_run_json(_coordinator_control_path(root, directory), name)


def _coordinator_bootstrap():
    package = str(Path(__file__).resolve().parent.parent)
    return (
        "import sys;sys.path.insert(0," + repr(package) + ");"
        "from factoryline.cli_deep_audit import _coordinator_worker;"
        "_coordinator_worker(sys.argv[1],sys.argv[2],sys.argv[3])"
    )


def _coordinator_worker_args(root, directory, config):
    from .deep_audit_io import canonical_bytes

    raw = canonical_bytes(config)
    if len(raw) > 8192:
        raise ValueError("coordinator transient argument budget exceeded")
    args = [
        "-I",
        "-c",
        _coordinator_bootstrap(),
        str(root),
        str(directory),
        base64.urlsafe_b64encode(raw).decode("ascii"),
    ]
    if sum(len(arg) + 3 for arg in args) > 30000:
        raise ValueError("coordinator native command boundary exceeded")
    return args


def _coordinator_execute(root, request, owner, context, job):
    from .ops_telemetry import _phase_telemetry

    with _phase_telemetry(0) as telemetry:
        try:
            _coordinator_execute_job(root, request, owner, context, job)
        finally:
            snapshot = telemetry.snapshot()
            job["phase_timings"] = {
                key: snapshot[key]
                for key in ("status", "phases", "dropped_calls", "dropped_phase_names")
            }
            if not snapshot["phases"]:
                job["phase_timings"]["status"] = "not_observed"


def _coordinator_execute_job(root, request, owner, context, job):
    import time
    from .assembly_process import CLEANUP_TIMEOUT_SECONDS, run_cli_detailed

    directory, result = None, None
    try:
        # Start with a full renewal window so the ACK deadline is not near expiry.
        _coordinator_renew(context, activity=True)
        directory = _coordinator_control_directory(root)
        job["directory"] = directory
        config = dict(
            request=request,
            request_sha256=job["request_sha256"],
            snapshot=job["snapshot"],
            expires_at=context["expires_at"],
        )
        args = _coordinator_worker_args(root, directory, config)
        _coordinator_check_owner(root, request, owner, context)
        remaining = context["expires_at"] - time.monotonic()
        if remaining <= 0:
            raise ValueError("coordinator lease expired before launch")
        job["launch_attempted"] = True
        executable, child_env = _coordinator_worker_launch()
        result = run_cli_detailed(
            executable,
            args,
            root,
            timeout=remaining + CLEANUP_TIMEOUT_SECONDS,
            env=child_env,
            started_observer=lambda facts: _coordinator_launched(
                request, context, job, facts
            ),
            heartbeat=lambda: _coordinator_heartbeat(
                root, request, owner, context, job
            ),
        )
        job["cleanup_confirmed"] = (
            result["cleanup_confirmed"] is True
            and result["streams_closed"] is True
            and not job.get("cancel_hard_kill")
            and (not job["acknowledged"] or result["exit_code"] == 0)
        )
    except (ValueError, OSError, KeyError, TypeError, RuntimeError):
        job["cleanup_confirmed"] = not job["launch_attempted"]
    finally:
        _coordinator_settle(root, request, context, job, directory, result)


def _coordinator_launched(request, context, job, facts):
    # Persist the observed child before monitoring so crash recovery can prove
    # its exit; failure propagates and run_cli_detailed cleans up the launch.
    job.update(observed=facts)
    if facts.get("creation") is not None:
        context["store"].launched(
            request["session_nonce"],
            request["request_id"],
            job["request_sha256"],
            dict(facts),
        )


def _coordinator_settle(root, request, context, job, directory, result):
    try:
        phase = "lineage"
        _coordinator_bind_interrupted(root, request, context, job)
        phase = "completion_evidence"
        complete = _coordinator_completed(root, job, result)
        phase = "control_cleanup"
        if directory is not None and job["cleanup_confirmed"]:
            _coordinator_remove_control(root, directory)
        phase = "terminal_metadata"
        if job["run_id"] is None:
            _coordinator_record_failure(request, context, job)
        else:
            context["store"].finish(
                request["session_nonce"],
                request["request_id"],
                job["request_sha256"],
                job["run_id"],
                "COMPLETE" if complete else "INCOMPLETE",
                job["cleanup_confirmed"],
            )
    except (ValueError, OSError, KeyError, TypeError, RuntimeError) as error:
        job["failure_phase"] = phase
        job["failure_code"] = type(error).__name__
        job["cleanup_confirmed"] = False
        _coordinator_record_failure(request, context, job)


def _coordinator_bind_interrupted(root, request, context, job):
    # Preserve observed lineage after owned termination; this never writes ACK
    # or authorizes execution based on a dead or reused PID.
    directory = job.get("directory")
    if (
        job["run_id"] is not None
        or not job["cleanup_confirmed"]
        or directory is None
        or not (directory / "handshake.json").exists()
    ):
        return
    handshake = _coordinator_read(root, directory, "handshake.json")
    _coordinator_verify_handshake(request, job, handshake)
    row = context["store"].read(request["session_nonce"], request["request_id"])
    observed = job["observed"]
    expected = dict(
        row["owner_identity"], pid=observed["pid"], creation=observed["creation"]
    )
    if observed["creation"] is None or handshake["worker_identity"] != expected:
        raise ValueError("interrupted worker lineage differs")
    context["store"].bind(
        request["session_nonce"],
        request["request_id"],
        job["request_sha256"],
        handshake["run_id"],
        expected,
    )
    job["run_id"] = handshake["run_id"]


def _coordinator_worker(root, directory, encoded):
    """Fixed fresh child entry; no caller-selected executable or run UUID."""
    import time
    from .deep_audit import scan_deep_audit
    from .deep_audit_io import local_file, digest, strict_json

    root = Path(root).resolve(strict=True)
    if not isinstance(encoded, str) or len(encoded) > 10924:
        raise ValueError("worker transient argument budget exceeded")
    config = strict_json(base64.b64decode(encoded, altchars=b"-_", validate=True))
    if set(config) != {"request", "request_sha256", "snapshot", "expires_at"}:
        raise ValueError("worker input fields differ")
    request = config["request"]
    _coordinator_request(root, request)
    if digest(request) != config["request_sha256"]:
        raise ValueError("worker request differs")
    identity = _coordinator_preflight(root, request["payload"], inventory=False)
    if identity != _coordinator_identity_view(config["snapshot"]):
        raise ValueError("worker source or runtime differs")
    if time.monotonic() >= config["expires_at"]:
        raise ValueError("worker lease expired")
    payload = request["payload"]
    result = scan_deep_audit(
        root,
        local_file(root, payload["manifest"]),
        payload["manifest_sha256"],
        authorization=local_file(root, payload["authorization"]),
        trust_root=local_file(root, payload["trust_root"]),
        trust_root_sha256=payload["trust_root_sha256"],
        emit=lambda event: _coordinator_worker_event(root, directory, config, event),
    )
    _coordinator_write(
        root,
        directory,
        "done.json",
        dict(
            run_id=result["run_id"],
            analysis_complete=result.get("analysis_complete") is True,
        ),
    )


def _coordinator_worker_event(root, directory, config, event):
    import time
    from .deep_audit_io import digest

    if event["kind"] != "run_started":
        return
    request = config["request"]
    identity = _coordinator_owner(root, request["session_nonce"])
    handshake = dict(
        worker_identity=identity,
        run_id=event["run_id"],
        request_id=request["request_id"],
        request_sha256=config["request_sha256"],
        snapshot=config["snapshot"],
    )
    _coordinator_hex(event["run_id"], 32)
    _coordinator_write(root, directory, "handshake.json", handshake)
    while time.monotonic() < config["expires_at"]:
        if (Path(directory) / "ack.json").exists():
            ack = _coordinator_read(root, directory, "ack.json")
            if ack != dict(handshake_sha256=digest(handshake)):
                raise ValueError("worker acknowledgement differs")
            if _coordinator_preflight(root, request["payload"]) != config["snapshot"]:
                raise ValueError("worker inputs drifted before execution")
            if time.monotonic() >= config["expires_at"]:
                raise ValueError("worker lease expired before execution")
            return
        time.sleep(0.05)
    raise ValueError("worker acknowledgement lease expired")


def _coordinator_heartbeat(root, request, owner, context, job):
    import time
    from .agentic_control import AgenticControlError
    from .assembly_process import CLEANUP_TIMEOUT_SECONDS

    try:
        if job["cancel"].is_set():
            return _coordinator_cancel_grace(job, time.monotonic())
        _coordinator_live_lease(root, request, owner, context)
        if job["acknowledged"]:
            return True
        directory = job["directory"]
        if not (directory / "handshake.json").exists():
            return True
        return _coordinator_handshake(root, request, owner, context, job)
    except (ValueError, OSError, KeyError, TypeError) as error:
        # Retained-state readers can briefly hold the metadata lock. Retry
        # before ACK only, within the current lease, without authorizing work.
        if (
            isinstance(error, AgenticControlError)
            and error.code == "E_COORDINATOR_BUSY"
            and not job["acknowledged"]
            and not job["cancel"].is_set()
            and not context["stop"]
            and time.monotonic() < context["expires_at"]
        ):
            return True
        _coordinator_begin_cancel(root, job, CLEANUP_TIMEOUT_SECONDS)
        return _coordinator_cancel_grace(job, time.monotonic())


def _coordinator_cancel_grace(job, now):
    if job.get("cancel_hard_kill") or now >= job.get("cancel_deadline", 0):
        if job.get("acknowledged"):
            job["cancel_hard_kill"] = True
        return False
    return True


def _coordinator_begin_cancel(root, job, grace_seconds):
    import time

    job["cancel"].set()
    if "cancel_deadline" in job:
        return
    job["cancel_deadline"] = time.monotonic() + grace_seconds
    if not job.get("acknowledged") or not job.get("run_id"):
        job["cancel_deadline"] = 0
        return
    try:
        from .deep_audit import cancel_deep_run

        result = cancel_deep_run(root, job["run_id"])
        if result.get("state") not in {
            "CANCELLATION_REQUESTED",
            "ALREADY_STOPPED",
        }:
            job["cancel_hard_kill"] = True
    except Exception:
        job["cancel_hard_kill"] = True


def _coordinator_live_lease(root, request, owner, context):
    import os
    import time
    from .assembly_process import _process_creation_identity

    if (
        context["stop"]
        or time.monotonic() >= context["expires_at"]
        or owner["pid"] != os.getpid()
        or owner["creation"] != _process_creation_identity(owner["pid"])
        or owner["session_nonce"] != request["session_nonce"]
        or request["workspace"] != str(root)
    ):
        raise ValueError("coordinator live ownership differs")
    context["store"].check_owner(owner, time.monotonic())


def _coordinator_handshake(root, request, owner, context, job):
    from .assembly_process import _process_creation_identity
    from .deep_audit_io import digest

    handshake = _coordinator_read(root, job["directory"], "handshake.json")
    worker = handshake["worker_identity"]
    observed = job["observed"]
    expected = dict(owner, pid=observed["pid"], creation=observed["creation"])
    if worker != expected or observed["creation"] is None:
        raise ValueError("worker native identity differs")
    if _process_creation_identity(observed["pid"]) != observed["creation"]:
        raise ValueError("worker native identity is stale")
    _coordinator_verify_handshake(request, job, handshake)
    # Package/runtime hashing without a second source inventory inside the
    # heartbeat; the worker's post-ACK full preflight still gates every lane.
    identity = _coordinator_preflight(root, request["payload"], inventory=False)
    if identity != _coordinator_identity_view(job["snapshot"]):
        raise ValueError("signed inputs or runtime drifted")
    _coordinator_live_lease(root, request, owner, context)
    row = context["store"].bind(
        request["session_nonce"],
        request["request_id"],
        job["request_sha256"],
        handshake["run_id"],
        worker,
    )
    job["run_id"] = row["run_id"]
    # Mark possible execution before publishing ACK to the independently running child.
    job["acknowledged"] = True
    _coordinator_write(
        root, job["directory"], "ack.json", dict(handshake_sha256=digest(handshake))
    )
    return True


def _coordinator_verify_handshake(request, job, handshake):
    expected = {"worker_identity", "run_id", "request_id", "request_sha256", "snapshot"}
    if set(handshake) != expected:
        raise ValueError("worker handshake fields differ")
    _coordinator_hex(handshake["run_id"], 32)
    if (
        handshake["request_id"],
        handshake["request_sha256"],
        handshake["snapshot"],
    ) != (request["request_id"], job["request_sha256"], job["snapshot"]):
        raise ValueError("worker handshake binding differs")


def _coordinator_completed(root, job, result):
    if (
        job["run_id"] is None
        or result is None
        or result["exit_code"] != 0
        or not job["cleanup_confirmed"]
        or not job["acknowledged"]
    ):
        return False
    done = _coordinator_read(root, job["directory"], "done.json")
    if set(done) != {"run_id", "analysis_complete"} or done["run_id"] != job["run_id"]:
        raise ValueError("worker completion run differs")
    from .deep_audit import deep_run_status

    evidence = deep_run_status(root, job["run_id"])
    if any("CLEANUP" in str(gap.get("code", "")) for gap in evidence.get("gaps", [])):
        raise ValueError("owned audit resource cleanup is incomplete")
    return (
        done["analysis_complete"] is True and evidence.get("analysis_complete") is True
    )


def _coordinator_record_failure(request, context, job):
    store = context["store"]
    args = (request["session_nonce"], request["request_id"], job["request_sha256"])
    if job["run_id"] is None:
        store.abandon(*args, job["cleanup_confirmed"])
    else:
        store.finish(*args, job["run_id"], "INCOMPLETE", job["cleanup_confirmed"])


def _coordinator_remove_control(root, directory):
    import time
    from .assembly_process import CLEANUP_TIMEOUT_SECONDS

    deadline = time.monotonic() + CLEANUP_TIMEOUT_SECONDS
    while True:
        try:
            _coordinator_unlink_control(root, directory)
            return
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.01)


def _coordinator_unlink_control(root, directory):
    directory = _coordinator_control_path(root, directory)
    from .deep_audit_io import local_file

    for name in ("handshake.json", "ack.json", "done.json"):
        path = directory / name
        if path.exists() or path.is_symlink():
            local_file(directory, name).unlink()
    directory.rmdir()


def _coordinator_cancel(context):
    job = context.get("job")
    if job is not None:
        from .assembly_process import CLEANUP_TIMEOUT_SECONDS

        _coordinator_begin_cancel(context.get("root"), job, CLEANUP_TIMEOUT_SECONDS)


def _coordinator_shutdown(context):
    from .assembly_process import CLEANUP_TIMEOUT_SECONDS

    _coordinator_cancel(context)
    job = context.get("job")
    if job is None:
        return True
    job["thread"].join(timeout=CLEANUP_TIMEOUT_SECONDS * 2)
    return not job["thread"].is_alive() and job["cleanup_confirmed"] is True


def _run_control(args: Any, root: Path) -> dict:
    from .deep_audit import (
        cancel_deep_run,
        deep_run_status,
        pause_deep_run,
        playback_deep_run,
    )

    actions = {
        "progress": deep_run_status,
        "cancel": cancel_deep_run,
        "pause": pause_deep_run,
    }
    if args.deep_cmd == "playback":
        return playback_deep_run(root, args.run_id, after=args.after, limit=args.limit)
    return actions[args.deep_cmd](root, args.run_id)


def _run_execution(args: Any) -> int:
    from .deep_audit import (
        execution_repairs,
        scan_deep_audit,
    )
    from .deep_audit_attestation import verify_execution_review
    from .deep_audit_io import inventory_candidate

    root = Path(args.root).resolve()
    try:
        if args.deep_cmd == "inventory":
            result = inventory_candidate(root)
        elif args.deep_cmd == "scan":

            def event(value: dict) -> None:
                print(json.dumps(value, sort_keys=True), flush=True)

            result = scan_deep_audit(
                root,
                Path(args.manifest),
                args.manifest_sha256,
                authorization=Path(args.authorization),
                trust_root=Path(args.trust_root),
                trust_root_sha256=args.trust_root_sha256,
                request_file=Path(args.request_file) if args.request_file else None,
                resume=args.resume,
                emit=event if args.events else None,
            )
            if args.events:
                event({"kind": "final_result", "result": result})
                return 1
        elif args.deep_cmd in {"progress", "cancel", "pause", "playback"}:
            result = _run_control(args, root)
        elif args.deep_cmd == "repairs":
            result = execution_repairs(root, args.run_id, before_run=args.before_run)
        else:
            result = verify_execution_review(
                root,
                args.run_id,
                Path(args.attestation),
                Path(args.invocation),
                Path(args.trust_root),
                args.trust_root_sha256,
            )
        return _emit(
            result,
            0
            if result["state"]
            in {
                "COMPLETE",
                "READY_FOR_HUMAN_REVIEW",
                "CANCELLATION_REQUESTED",
                "PAUSE_REQUESTED",
                "OBSERVED",
                "ALREADY_STOPPED",
            }
            else 1,
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return _emit(
            {
                "state": "INCOMPLETE",
                "code": getattr(exc, "code", "E_DEEP_EXECUTION"),
                "message": str(exc),
                "authority": "none",
                "release_approval": False,
            },
            2,
        )


def _emit(result: dict[str, Any], code: int) -> int:
    if "agent_actions" not in result:
        receipt = result.get("receipt")
        if isinstance(receipt, dict) and isinstance(receipt.get("agent_actions"), list):
            result["agent_actions"] = receipt["agent_actions"]
        elif isinstance(result.get("repair_queue"), list):
            result["agent_actions"] = result["repair_queue"]
        elif result.get("state") in {"INCOMPLETE", "FAIL", "NOT_RUN"} or code != 0:
            result["agent_actions"] = [
                {
                    "id": "deep-audit-report-incomplete",
                    "measurement_id": result.get("code", "deep_audit_execution"),
                    "priority": "P1",
                    "agent_role": "audit_orchestrator_agent",
                    "action": "Resolve the reported deep-audit execution or evidence issue, then rerun the same command against the candidate.",
                    "evidence_to_attach": "Exact command, candidate SHA, runner/tool versions, complete stdout/stderr, and hash-bound output receipt.",
                    "stop_condition": "Keep the audit INCOMPLETE until the command succeeds and its result is bound to the intended candidate.",
                }
            ]
        else:
            result["agent_actions"] = []
    print(
        json.dumps(result, indent=2, sort_keys=True),
        file=sys.stderr if code == 2 else sys.stdout,
    )
    return code


def _deep_compare(args: Any, root: Path, compare: Any) -> tuple[dict[str, Any], int]:
    result = compare(
        root,
        args.before,
        args.after,
        before_attestation=args.before_attestation,
        after_attestation=args.after_attestation,
        trust_root_path=Path(args.trust_root) if args.trust_root else None,
        require_attestation=args.require_attestation,
        max_age_seconds=args.max_age_seconds,
    )
    result["action_summary"] = (
        "Compared signed deep-audit observations; no analyzer or repair ran."
    )
    return result, 0 if result["state"] == "approval_required" else 1


def _deep_status(root: Path, status: Any) -> tuple[dict[str, Any], int]:
    result = status(root)
    result["action_summary"] = "Read local deep-audit evidence."
    return result, 0 if result["state"] == "READY_FOR_HUMAN_REVIEW" else 1


def _deep_attestation(args: Any, root: Path, verify: Any) -> tuple[dict[str, Any], int]:
    result = verify(
        root,
        Path(args.attestation),
        Path(args.trust_root),
        Path(args.receipt),
        max_age_seconds=args.max_age_seconds,
    )
    result["action_summary"] = (
        "Verified one offline DSSE deep-audit attestation; no analyzer or repair ran."
    )
    return result, 0 if result["state"] == "VERIFIED" else 1


def _deep_evaluate(args: Any, root: Path, execute: Any) -> tuple[dict[str, Any], int]:
    result = execute(
        Path(args.plan), Path(args.trust_root), args.trust_root_sha256, root
    )
    result["action_summary"] = (
        "Evaluated signed reports and saved a review receipt; no analyzer or repair ran."
    )
    code = 0 if result["receipt"]["decision"] == "READY_FOR_HUMAN_REVIEW" else 1
    return result, code


_BLADE_GRAMMARS = {
    "win32": (
        "tree_sitter_{}.dll",
        {
            "blade": "c44425f281da96827394caa2a0e6ffd8c92f0c2725b814c42da20802201b4987",
            "php": "a16ce607cd36da597e13b734f44aab31ac829b6c6d9dd20247cc77fdfe66df28",
        },
    ),
    "linux": (
        "libtree_sitter_{}.so",
        {
            "blade": "d5432387e8554aec42d032eb86c7d49bd61cd892a5877407aa4f6a8c72fe44e2",
            "php": "efe4a8875a59ca7933e24bb70355de5c0679282686fbdc5628edde284a320768",
        },
    ),
}


def _read_blade_input(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise RuntimeAuditError(
            "E_BLADE_INPUT", f"Expected a regular file: {path.name}"
        )
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise RuntimeAuditError(
            "E_BLADE_INPUT", f"File exceeds its byte limit: {path.name}"
        )
    return raw


def _stage_blade_grammars(grammar_dir, sandbox, host, grammar_limit):
    names, identities = _BLADE_GRAMMARS[host]
    for kind, expected in identities.items():
        name = names.format(kind)
        observed = _read_blade_input(grammar_dir / name, grammar_limit)
        if hashlib.sha256(observed).hexdigest() != expected:
            raise RuntimeAuditError("E_BLADE_GRAMMAR", f"{kind} parser digest differs")
        if host == "win32":
            (sandbox / name).write_bytes(observed)
    return identities


def _blade_runtime() -> str:
    import sys
    from importlib.metadata import PackageNotFoundError, version
    from platform import machine

    if sys.platform not in _BLADE_GRAMMARS or machine().lower() not in {
        "amd64",
        "x86_64",
    }:
        raise RuntimeAuditError(
            "E_BLADE_PLATFORM", "Blade parser supports Windows and Linux x86-64"
        )
    try:
        runtime = version("tree-sitter")
    except PackageNotFoundError:
        runtime = None
    if runtime != "0.27.0":
        raise RuntimeAuditError(
            "E_BLADE_RUNTIME",
            "Install the Blade extra for tree-sitter 0.27.0 on Python 3.11 or later",
        )
    return runtime


def blade_structure(source: Path, grammar_dir: Path) -> dict:
    """Analyze a bounded source snapshot in a fresh parser process."""
    import sys
    from tempfile import TemporaryDirectory

    from .deep_audit_contract import _adapter_command_failed
    from .deep_audit_io import strict_json
    from .runtime_audit_process import run_bounded_command

    if not source.name.lower().endswith(".blade.php"):
        raise RuntimeAuditError("E_BLADE_INPUT", "Expected a .blade.php template")
    runtime = _blade_runtime()
    size_limit = 1024 * 1024
    raw = _read_blade_input(source, size_limit)
    try:
        raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise RuntimeAuditError(
            "E_BLADE_ENCODING",
            f"Save {source.name} as UTF-8. Invalid byte at offset {error.start}.",
        ) from error
    source_digest = hashlib.sha256(raw).hexdigest()
    grammar_dir = grammar_dir.resolve()
    with TemporaryDirectory(prefix="factory-blade-") as temporary:
        sandbox = Path(temporary)
        (sandbox / "source").write_bytes(raw)
        identities = _stage_blade_grammars(
            grammar_dir, sandbox, sys.platform, 8 * size_limit
        )
        output = sandbox / "report.json"
        command = [
            sys.executable,
            "-I",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "from factoryline.cli_deep_audit import _run_blade_parser; _run_blade_parser(sys.argv[2])",
            str(Path(__file__).resolve().parent.parent),
            str(sandbox if sys.platform == "win32" else grammar_dir),
        ]
        facts = run_bounded_command(command, sandbox, 15, sandbox, stdout_path=output)
        if _adapter_command_failed(facts, [0], float("inf")):
            raise RuntimeAuditError(
                "E_BLADE_PARSE", "Bounded Blade parser process failed"
            )
        result = strict_json(_read_blade_input(output, size_limit))
    if (
        result.get("source_sha256") != source_digest
        or _read_blade_input(source, size_limit) != raw
    ):
        raise RuntimeAuditError(
            "E_BLADE_SOURCE_DRIFT", "Template bytes changed during analysis"
        )
    return {**result, "grammar_sha256": identities, "tree_sitter_version": runtime}


def _blade_php_expression(parser, raw: bytes):
    program = parser.parse(b"<?= " + raw + b" ?>").root_node
    nodes = [node for node in program.named_children if node.type != "comment"]
    if program.has_error or [node.type for node in nodes] != [
        "php_tag",
        "expression_statement",
        "text_interpolation",
    ]:
        return None
    statement, closing = nodes[1:]
    if (
        closing.start_byte == len(raw) + 5
        and [node.type for node in closing.named_children] == ["php_end_tag"]
        and all(node.type != ";" for node in statement.children)
    ):
        return statement.named_children[0]
    return None


def blade_view_graph(source: Path, views_root: Path, grammar_dir: Path) -> dict:
    """Follow literal Blade view dependencies within an explicitly supplied root."""
    from collections import deque

    from .deep_audit_io import digest, local_file

    root = views_root.resolve(strict=True)
    entry = source.absolute().relative_to(root).as_posix()
    local_file(root, entry)
    pending = deque([entry])
    queued = {entry}
    templates = {}
    unresolved = []
    while pending:
        relative = pending.popleft()
        try:
            path = local_file(root, relative)
            parsed = blade_structure(path, grammar_dir)
        except (OSError, RuntimeAuditError) as error:
            unresolved.append(
                {"path": relative, "reason": getattr(error, "code", "E_BLADE_INPUT")}
            )
            continue
        templates[relative] = parsed
        unresolved.extend(
            _queue_blade_views(relative, parsed["references"], pending, queued)
        )
    for relative, parsed in templates.items():
        current = local_file(root, relative)
        if (
            hashlib.sha256(_read_blade_input(current, 1024 * 1024)).hexdigest()
            != parsed["source_sha256"]
        ):
            raise RuntimeAuditError(
                "E_BLADE_SOURCE_DRIFT", f"{relative} changed during analysis"
            )
    complete = not unresolved and all(
        parsed["state"] == "STRUCTURE_OBSERVED" for parsed in templates.values()
    )
    result = {
        "schema": "factory.blade-view-graph.v1",
        "state": "STRUCTURE_OBSERVED" if complete else "INCOMPLETE",
        "scope": "Blade syntax and literal include/extends dependencies under the supplied view root",
        "authority": "none",
        "entry": entry,
        "templates": templates,
        "include_bindings": list(_blade_include_links(templates)),
        "unresolved": unresolved,
    }
    return {**result, "graph_sha256": digest(result)}


def _queue_blade_views(relative, references, pending, queued):
    for reference in references:
        target = reference["target"]
        if target in queued:
            continue
        if target is not None and len(queued) < 128:
            queued.add(target)
            pending.append(target)
            continue
        yield {
            "path": relative,
            "start_byte": reference["start_byte"],
            "reason": "UNRESOLVED_VIEW" if target is None else "VIEW_GRAPH_LIMIT",
        }


def _blade_include_links(templates):
    echo_indices = {
        path: _blade_echo_index(parsed["echoes"]) for path, parsed in templates.items()
    }
    for path, parsed in templates.items():
        for reference in parsed["references"]:
            target = reference["target"]
            if target not in templates or "props" not in reference:
                continue
            for prop in reference["props"]:
                yield {
                    "caller": path,
                    "caller_source_sha256": parsed["source_sha256"],
                    "callee": target,
                    "callee_source_sha256": templates[target]["source_sha256"],
                    "argument": prop,
                    "direct_echo_indices": echo_indices[target].get(prop["name"], []),
                }


def _blade_echo_index(echoes):
    indexed = {}
    for index, echo in enumerate(echoes):
        if "variable" in echo:
            indexed.setdefault(echo["variable"], []).append(index)
    return indexed


def _blade_explicit_props(expression, raw, origin):
    """Record a literal PHP data argument only when every key is unambiguous."""
    elements = [node for node in expression.named_children if node.type != "comment"]
    if len(elements) != 2:
        return None
    (view, data) = (node.named_children for node in elements)
    if len(view) != 1 or len(data) != 1 or data[0].type != "array_creation_expression":
        return None
    props = {}
    for element in data[0].named_children:
        if element.type == "comment":
            continue
        children = [node for node in element.named_children if node.type != "comment"]
        if element.type != "array_element_initializer" or len(children) != 2:
            return None
        key, value = children
        match = re.fullmatch(
            rb"""(['"])([A-Za-z_][A-Za-z0-9_]*)\1""", raw[key.start_byte : key.end_byte]
        )
        if match is None or match[2] in props:
            return None
        start, end = value.start_byte, value.end_byte
        props[match[2]] = {
            "name": match[2].decode("ascii"),
            "start_byte": origin + start,
            "end_byte": origin + end,
            "expression_sha256": hashlib.sha256(raw[start:end]).hexdigest(),
        }
    return list(props.values())


def _blade_view_reference(node, raw, parser):
    directive = raw[node.start_byte : node.end_byte]
    if directive not in {
        b"@include",
        b"@includeIf",
        b"@includeWhen",
        b"@includeUnless",
        b"@includeFirst",
        b"@extends",
        b"@component",
        b"@each",
    }:
        return None
    target = None
    props = None
    end = node.end_byte
    parameter = node.next_named_sibling
    if (
        parameter is not None
        and parameter.type == "parameter"
        and raw[end : parameter.start_byte].lstrip() == b"("
    ):
        end = parameter.end_byte
        if directive in {b"@include", b"@extends"}:
            arguments = raw[parameter.start_byte : end]
            match = re.match(
                rb"""\s*(['"])([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)\1(?=\s*(?:,|$))""",
                arguments,
            )
            wrapped = b"[" + arguments + b"]"
            expression = _blade_php_expression(parser, wrapped) if match else None
            if expression is not None:
                target = match[2].decode("ascii").replace(".", "/") + ".blade.php"
                if directive == b"@include":
                    props = _blade_explicit_props(
                        expression, b"<?= " + wrapped + b" ?>", parameter.start_byte - 5
                    )
    reference = {
        "directive": directive.decode("ascii"),
        "target": target,
        "start_byte": node.start_byte,
        "end_byte": end,
        "line": node.start_point.row + 1,
        "reference_sha256": hashlib.sha256(raw[node.start_byte : end]).hexdigest(),
    }
    if props is not None:
        reference["props"] = props
    return reference


def _run_blade_parser(grammar_dir: str) -> None:
    import ctypes
    import sys
    from contextlib import ExitStack
    from tree_sitter import Language, Parser

    names, identities = _BLADE_GRAMMARS[sys.platform]
    libraries = {}
    # Keep both descriptor numbers live until both libraries are loaded.
    with ExitStack() as assets:
        for kind, expected in identities.items():
            path = Path(grammar_dir) / names.format(kind)
            stream = assets.enter_context(path.open("rb"))
            if hashlib.sha256(stream.read(8 * 1024 * 1024 + 1)).hexdigest() != expected:
                raise RuntimeAuditError(
                    "E_BLADE_GRAMMAR", f"{kind} parser digest differs"
                )
            # On Linux the descriptor keeps the verified file identity across
            # path replacements and honors the tool volume's execute policy.
            library_path = (
                f"/proc/self/fd/{stream.fileno()}"
                if sys.platform == "linux"
                else str(path)
            )
            libraries[kind] = ctypes.CDLL(library_path)
    capsule = ctypes.pythonapi.PyCapsule_New
    capsule.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p]
    capsule.restype = ctypes.py_object
    parsers = {}
    for kind, library in libraries.items():
        symbol = getattr(library, f"tree_sitter_{kind}")
        symbol.argtypes, symbol.restype = [], ctypes.c_void_p
        parsers[kind] = Parser(
            Language(capsule(symbol(), b"tree_sitter.Language", None))
        )
    raw = Path("source").read_bytes()
    tree = parsers["blade"].parse(raw)
    issues = [{"reason": "BLADE_PARSE_ERROR"}] if tree.root_node.has_error else []
    pending = [tree.root_node]
    echoes = []
    references = []
    while pending:
        node = pending.pop()
        if node.type in {"comment", "verbatim"}:
            continue
        if node.type == "php_statement":
            _record_blade_echo(node, raw, parsers["php"], echoes, issues)
        elif node.type == "directive":
            reference = _blade_view_reference(node, raw, parsers["php"])
            if reference is not None:
                references.append(reference)
        else:
            pending.extend(reversed(node.named_children))
        if len(echoes) + len(references) + len(issues) >= 4000:
            raise RuntimeAuditError("E_BLADE_LIMIT", "Blade element limit exceeded")
    print(
        json.dumps(
            {
                "schema": "factory.blade-structure.v1",
                "state": "INCOMPLETE" if issues else "STRUCTURE_OBSERVED",
                "scope": "Blade template syntax and active echo expression spans",
                "source_sha256": hashlib.sha256(raw).hexdigest(),
                "echoes": echoes,
                "references": references,
                "issues": issues,
                "authority": "none",
            }
        )
    )


def _record_blade_echo(node, raw, parser, echoes, issues):
    segment = raw[node.start_byte : node.end_byte]
    opener = next((mark for mark in (b"{{", b"{!!") if segment.startswith(mark)), None)
    if opener is None:
        issues.append(
            {"reason": "UNMODELED_PHP_STATEMENT", "start_byte": node.start_byte}
        )
        return
    closer = b"}}" if opener == b"{{" else b"!!}"
    if not segment.endswith(closer) or len(segment) < len(opener) + len(closer):
        issues.append(
            {"reason": "UNBOUND_PHP_EXPRESSION", "start_byte": node.start_byte}
        )
        return
    interior = segment[len(opener) : -len(closer)]
    leading = len(interior) - len(interior.lstrip())
    start = node.start_byte + len(opener) + leading
    end = node.start_byte + len(opener) + len(interior.rstrip())
    fragments = [child for child in node.named_children if child.type == "php_only"]
    if len(fragments) != 1:
        issues.append({"reason": "UNBOUND_PHP_EXPRESSION", "start_byte": start})
        return
    fragment = fragments[0]
    chunk = raw[fragment.start_byte : fragment.end_byte]
    if (
        fragment.start_byte + len(chunk) - len(chunk.lstrip()),
        fragment.start_byte + len(chunk.rstrip()),
    ) != (start, end):
        issues.append({"reason": "UNBOUND_PHP_EXPRESSION", "start_byte": start})
        return
    expression = _blade_php_expression(parser, raw[start:end])
    if expression is None:
        issues.append(
            {"reason": "PHP_EXPRESSION_ERROR", "start_byte": start, "end_byte": end}
        )
        return
    echo = {
        "mode": "escaped" if opener == b"{{" else "raw",
        "start_byte": start,
        "end_byte": end,
        "line": node.start_point.row + interior.count(b"\n", 0, leading) + 1,
        "expression_sha256": hashlib.sha256(raw[start:end]).hexdigest(),
    }
    variable = re.fullmatch(rb"\$([A-Za-z_][A-Za-z0-9_]*)", raw[start:end])
    if expression.type == "variable_name" and variable:
        echo["variable"] = variable[1].decode("ascii")
    echoes.append(echo)


def _run_deep(args: Any) -> int:
    if args.deep_cmd == "coordinator":
        return _run_coordinator(args)
    if args.deep_cmd == "blade-structure":
        try:
            result = (
                blade_structure(args.source, args.grammar_dir)
                if args.views_root is None
                else blade_view_graph(args.source, args.views_root, args.grammar_dir)
            )
        except (OSError, ValueError, RuntimeAuditError) as exc:
            return _emit(
                {
                    "state": "INCOMPLETE",
                    "authority": "none",
                    "code": getattr(exc, "code", "E_BLADE_INPUT"),
                    "message": str(exc),
                },
                2,
            )
        return _emit(result, 0 if result["state"] == "STRUCTURE_OBSERVED" else 2)
    if args.deep_cmd in {
        "inventory",
        "scan",
        "progress",
        "cancel",
        "pause",
        "playback",
        "review",
        "repairs",
    }:
        return _run_execution(args)
    from .deep_audit import deep_audit_status, execute_deep_audit
    from .deep_audit_attestation import (
        DeepAuditAttestationError,
        verify_deep_audit_attestation,
    )
    from .repair_loop import compare_deep_audit_repairs

    try:
        root = Path(args.root).resolve()
        if args.deep_cmd == "compare":
            result, code = _deep_compare(args, root, compare_deep_audit_repairs)
        elif args.deep_cmd == "status":
            result, code = _deep_status(root, deep_audit_status)
        elif args.deep_cmd == "attestation":
            result, code = _deep_attestation(args, root, verify_deep_audit_attestation)
        else:
            result, code = _deep_evaluate(args, root, execute_deep_audit)
    except (
        DeepAuditAttestationError,
        RuntimeAuditError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
    ) as exc:
        return _emit(
            {
                "code": getattr(exc, "code", "E_DEEP_AUDIT"),
                "message": str(exc),
                "authority": "none",
            },
            2,
        )
    return _emit(result, code)


def _run_coordinator(args: Any) -> int:
    """Hand exclusive raw stdin to the existing foreground coordinator."""
    import io
    from .agentic_control import AgenticControlError

    try:
        stream = getattr(sys.stdin, "buffer", None)
        stream = getattr(stream, "raw", stream)
        if not isinstance(stream, io.FileIO):
            raise ValueError("exclusive raw stdin pipe or file required")
        result = serve_deep_audit_coordinator(
            Path(args.root), args.lease_seconds, args.session_nonce, stream, sys.stdout
        )
        return 0 if result["state"] in {"OBSERVED", "STOPPED"} else 1
    except (AgenticControlError, ValueError, TypeError, KeyError, OSError) as error:
        _coordinator_emit(
            sys.stdout,
            _coordinator_result(
                "INCOMPLETE",
                code=getattr(error, "code", "E_COORDINATOR_INPUT"),
                execution_available=False,
            ),
        )
        return 2


def _run_runtime(args: Any) -> int:
    if args.runtime_audit_cmd == "mutation-diff":
        return _run_mutation_diff(args)
    from .runtime_audit import execute_runtime_audit, runtime_audit_status
    from .runtime_audit_contract import verify_runtime_audit_plan

    root = Path(args.root).resolve()
    try:
        if args.runtime_audit_cmd == "status":
            result = runtime_audit_status(root)
            code = 0 if result["state"] in {"NOT_RUN", "READY_FOR_HUMAN_REVIEW"} else 1
        elif args.runtime_audit_cmd == "inspect":
            result = verify_runtime_audit_plan(
                Path(args.plan),
                Path(args.trust_root),
                args.trust_root_sha256,
                root,
                args.environment_sha256,
                require_intake=args.require_intake,
            )
            result = {
                **result,
                "plan": {
                    "id": result["plan"]["id"],
                    "candidate_sha256": result["plan"]["candidate_sha256"],
                    "lanes": [item["kind"] for item in result["plan"]["lanes"]],
                },
                "action_summary": "Verified the signed audit authority and exact six-lane execution contract; no command ran.",
            }
            code = 0
        else:
            result = execute_runtime_audit(
                Path(args.plan),
                Path(args.trust_root),
                args.trust_root_sha256,
                root,
                args.environment_sha256,
                Path(args.out),
                require_intake=args.require_intake,
                max_parallelism=args.max_parallelism,
            )
            code = 0 if result["receipt"]["decision"] == "READY_FOR_HUMAN_REVIEW" else 1
    except (RuntimeAuditError, OSError, ValueError, KeyError, TypeError) as exc:
        return _emit(
            {
                "schema": "factory.runtime-audit.error.v1",
                "code": getattr(exc, "code", "E_RUNTIME_AUDIT"),
                "message": str(exc),
                "authority": "none",
            },
            2,
        )
    return _emit(result, code)


def _run_mutation_diff(args: Any) -> int:
    from .runtime_attestation import inspect_local_mutation_diff

    try:
        result = inspect_local_mutation_diff(Path(args.root), args.capture)
    except RuntimeAuditError as exc:
        return _emit(
            {
                "schema": "factory.runtime-audit.error.v1",
                "code": exc.code,
                "message": exc.message,
                "authority": "none",
            },
            2,
        )
    if args.json:
        return _emit(result, 0)
    # Paths are JSON escaped; diff bytes are never rendered as terminal controls.
    print("HISTORICAL HASH_VERIFIED UNSIGNED; currentness NOT_CHECKED; authority none")
    print("production=" + json.dumps(result["production_path"], ensure_ascii=True))
    print("test=" + json.dumps(result["test_path"], ensure_ascii=True))
    print("production.diff sha256=" + result["diff_sha256"])
    raw = base64.b64decode(result["diff_base64"])
    lines = raw[:8192].splitlines(keepends=True)
    print("diff preview (JSON-escaped byte values, not decoded Unicode):")
    for line in lines[:80]:
        print(json.dumps(line.decode("latin-1"), ensure_ascii=True))
    if len(raw) > 8192 or len(lines) > 80:
        print("[PREVIEW TRUNCATED: use --json for full base64 bytes]")
    return 0


def _senior_action(
    result: dict[str, Any], summary: str, code: int
) -> tuple[dict[str, Any], int]:
    result["action_summary"] = summary
    return result, code


def _optional_output(args: Any) -> Path | None:
    return Path(args.out) if args.out else None


def _senior_attest(args: Any) -> tuple[dict[str, Any], int]:
    from .independent_execution import verify_signed_execution_attestation

    result = verify_signed_execution_attestation(
        Path(args.receipt),
        Path(args.trust_root),
        candidate_sha256=args.candidate_sha256,
        plan_sha256=args.plan_sha256,
    )
    return _senior_action(
        result,
        "Verified an independently collected execution attestation; no command ran and release authority stayed disabled.",
        0,
    )


def _senior_boundary(args: Any) -> tuple[dict[str, Any], int]:
    from .runtime_attestation import verify_signed_runtime_attestation

    result = verify_signed_runtime_attestation(
        Path(args.receipt),
        Path(args.trust_root),
        candidate_sha256=args.candidate_sha256,
        plan_sha256=args.plan_sha256,
        environment_sha256=args.environment_sha256,
    )
    return _senior_action(
        result,
        "Verified an independently collected runtime boundary; no command ran and release authority stayed disabled.",
        0,
    )


def _senior_benchmark(args: Any) -> tuple[dict[str, Any], int]:
    from .benchmark_lab import evaluate_benchmark, load_benchmark_json
    from .senior_assurance import RECALL_SCHEMA, evaluate_source_bound_recall

    if getattr(args, "confirmation_dir", None) is not None:
        from .run_metrics import confirmation_accounting

        result = confirmation_accounting(
            Path(args.manifest),
            Path(args.observations),
            Path(args.confirmation_dir),
            out=_optional_output(args),
        )
        return result, 0

    manifest = load_benchmark_json(Path(args.manifest))
    observations = load_benchmark_json(Path(args.observations))
    recall = manifest.get("schema") == RECALL_SCHEMA
    evaluate = evaluate_source_bound_recall if recall else evaluate_benchmark
    result = evaluate(manifest, observations, out=_optional_output(args))
    code = 0 if result["decision"] in {"PASS", "MEASURED"} else 1
    summary = (
        "Evaluated frozen recall captures against the supplied truth manifest."
        if recall
        else "Evaluated supplied buggy/fixed benchmark observations; no replay command ran."
    )
    return _senior_action(
        result,
        summary,
        code,
    )


def _senior_schedule(args: Any) -> tuple[dict[str, Any], int]:
    from .incremental_scheduler import load_schedule_json, plan_incremental

    result = plan_incremental(
        Path(args.root).resolve(),
        load_schedule_json(Path(args.manifest)),
        out=_optional_output(args),
    )
    code = 1 if result["counts"]["BLOCK"] else 0
    return _senior_action(
        result, "Planned dependency-aware proof routing; no gate command ran.", code
    )


def _senior_shadow(args: Any) -> tuple[dict[str, Any], int]:
    from .incremental_scheduler import compare_shadow, load_schedule_json

    result = compare_shadow(
        load_schedule_json(Path(args.incremental)),
        load_schedule_json(Path(args.full)),
        out=_optional_output(args),
    )
    code = 0 if result["shadow_equivalent"] else 1
    return _senior_action(
        result,
        "Compared supplied incremental and full obligations/findings; no plan ran.",
        code,
    )


def _senior_replay(args: Any) -> tuple[dict[str, Any], int]:
    from .senior_assurance import load_assurance_json, run_replay

    result = run_replay(
        Path(args.root).resolve(),
        load_assurance_json(Path(args.manifest)),
        execute=args.execute,
        out=_optional_output(args),
    )
    summary = (
        "Replayed the declared candidate in a fresh process workspace; no release authority was granted."
        if args.execute
        else "Validated a contract-bound replay plan; no candidate command ran."
    )
    code = 0 if result["state"] in {"PLAN_ONLY", "PASS"} else 1
    return _senior_action(result, summary, code)


def _senior_repair(args: Any) -> tuple[dict[str, Any], int]:
    from .senior_assurance import compare_repair, load_assurance_json

    result = compare_repair(
        Path(args.root).resolve(),
        load_assurance_json(Path(args.manifest)),
        execute=args.execute,
        out=_optional_output(args),
    )
    summary = (
        "Compared original, repaired, and negative-control executions; release authority stayed disabled."
        if args.execute
        else "Validated a repair comparison; no candidate command ran."
    )
    code = 0 if result["state"] in {"PLAN_ONLY", "PASS"} else 1
    return _senior_action(result, summary, code)


def _senior_live(args: Any) -> tuple[dict[str, Any], int]:
    from .live_feedback import load_live_json, run_live_feedback

    result = run_live_feedback(
        Path(args.root).resolve(),
        load_live_json(Path(args.manifest)),
        execute=args.execute,
        changed_paths=args.changed,
        out=_optional_output(args),
    )
    summary = (
        "Ran affected checks in fresh temporary workspaces; no source or release action ran."
        if args.execute
        else "Planned affected checks and next feedback actions; no command ran."
    )
    failed = result["counts"]["FAIL"] or result["counts"]["BLOCKED"]
    return _senior_action(result, summary, 1 if failed else 0)


def _prior_fix_refs(root: Path, paths: list[str]) -> list[dict[str, str]]:
    from .fix_workflow import _repair_history_path, FixWorkflowError
    import hashlib

    refs = []
    for name in paths:
        path = _repair_history_path(root, {"path": name, "sha256": ""})
        with path.open("rb") as stream:
            raw = stream.read(1_048_577)
        if len(raw) > 1_048_576:
            raise FixWorkflowError("E_REPAIR_HISTORY", "history receipt is oversized")
        refs.append({"path": name, "sha256": hashlib.sha256(raw).hexdigest()})
    return refs


def _senior_fix(args: Any) -> tuple[dict[str, Any], int]:
    from .fix_workflow import load_fix_json, run_fix_workflow

    root = Path(args.root).resolve()
    prior = _prior_fix_refs(root, args.prior_attempt)

    result = run_fix_workflow(
        Path(args.root).resolve(),
        load_fix_json(Path(args.manifest)),
        execute=args.execute,
        prior_attempts=prior,
        max_rounds=args.max_rounds,
        out=_optional_output(args),
    )
    summary = (
        "Reproduced the failure and compared the repair with negative controls; release authority stayed disabled."
        if args.execute
        else "Validated the reproduce-and-repair workflow; no candidate command ran."
    )
    if result["state"] in {"STEP_BACK", "NO_PROGRESS"}:
        summary = f"Repair stopped: {result['state']}; no candidate command ran."
    complete_branch_comparison = (
        result.get("state") == "COMPARED"
        and bool(result.get("branches"))
        and all(
            row.get("status") == "OBSERVED"
            and row.get("raw_comparison", {}).get("executed") is True
            for row in result["branches"]
        )
    )
    code = (
        0
        if result["state"] in {"PLAN_ONLY", "PASS"} or complete_branch_comparison
        else 1
    )
    return _senior_action(result, summary, code)


def _senior_reuse(args: Any) -> tuple[dict[str, Any], int]:
    from .senior_assurance import explain_evidence_reuse, load_assurance_json

    result = explain_evidence_reuse(
        Path(args.root).resolve(),
        load_assurance_json(Path(args.manifest)),
        out=_optional_output(args),
    )
    code = 1 if result["counts"]["BLOCK"] else 0
    return _senior_action(
        result,
        "Explained exact evidence reuse and fail-closed reruns; no gate command ran.",
        code,
    )


def _senior_brief(args: Any) -> tuple[dict[str, Any], int]:
    from .senior_assurance import failure_brief, load_assurance_json

    receipt_path = Path(args.receipt)
    receipt = load_assurance_json(receipt_path)
    result = failure_brief(
        receipt,
        receipt_path=receipt_path.as_posix(),
        receipt_sha256=hashlib.sha256(receipt_path.read_bytes()).hexdigest(),
        out=_optional_output(args),
    )
    return _senior_action(
        result,
        "Built an evidence-linked failure briefing; no repair or release action ran.",
        0,
    )


def _senior_incident(args: Any) -> tuple[dict[str, Any], int]:
    from .senior_assurance import build_incident_regression_packet, load_assurance_json

    result = build_incident_regression_packet(
        Path(args.root).resolve(), load_assurance_json(Path(args.manifest))
    )
    if args.out:
        destination = Path(args.out)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(result, sort_keys=True) + "\n", encoding="utf-8"
        )
    return _senior_action(
        result, "Prepared an exposed regression; nothing executed.", 0
    )


def _senior_command(args: Any) -> tuple[dict[str, Any], int]:
    handlers = {
        "attest": _senior_attest,
        "boundary": _senior_boundary,
        "benchmark": _senior_benchmark,
        "schedule": _senior_schedule,
        "shadow": _senior_shadow,
        "replay": _senior_replay,
        "repair": _senior_repair,
        "live": _senior_live,
        "fix": _senior_fix,
        "incident": _senior_incident,
        "reuse": _senior_reuse,
        "brief": _senior_brief,
    }
    return handlers.get(args.senior_cmd, _senior_brief)(args)


def _run_senior(args: Any) -> int:
    from .benchmark_lab import BenchmarkError
    from .fix_workflow import FixWorkflowError
    from .incremental_scheduler import SchedulerError
    from .independent_execution import ExecutionAttestationError
    from .live_feedback import LiveFeedbackError
    from .senior_assurance import SeniorAssuranceError

    try:
        result, code = _senior_command(args)
    except (
        SeniorAssuranceError,
        FixWorkflowError,
        LiveFeedbackError,
        ExecutionAttestationError,
        BenchmarkError,
        SchedulerError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        json.JSONDecodeError,
    ) as exc:
        return _emit(
            {
                "schema": "factory.senior.error.v1",
                "code": getattr(exc, "code", "E_SENIOR_INPUT"),
                "message": str(exc),
                "authority": "none",
                "release_approval": False,
            },
            2,
        )
    return _emit(result, code)


def run(args: Any) -> int:
    """Dispatch deep, runtime, and senior audit commands lazily."""
    if args.cmd == "deep-audit":
        return _run_deep(args)
    if args.cmd == "runtime-audit":
        return _run_runtime(args)
    return _run_senior(args)


# --- factory check --lanes: three diff-scoped lanes ------------------------
# Lint/types, then anti-hollow tests, then security, each on changed files
# only. External tools are optional: a missing one is a clear skip, and a
# failure only under --strict. CF's own sabotage lane, oracle audit and fast
# checks keep each stage useful when nothing extra is installed.

LANES_SCHEMA = "factory.check-lanes.v1"
_LANE_TITLES = {
    "lint": "Lint and types",
    "hollow": "Anti-hollow",
    "security": "Security",
}
_LANE_TARGET_SECONDS = {"lint": 5, "hollow": 20, "security": 60}
_LANE_TOOL_TIMEOUT = {"lint": 60, "hollow": 300, "security": 300}
_LANE_PY = frozenset({".py"})
_LANE_JS = frozenset({".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"})
_LANE_TS = frozenset({".ts", ".tsx", ".mts", ".cts"})
_LANE_MIN_DIFF_COVERAGE = 80
_LANE_COVERAGE_REPORTS = (
    "coverage.xml",
    "coverage/cobertura-coverage.xml",
    "coverage/lcov.info",
    "lcov.info",
)
_LANE_ORACLE_CODES = {
    "QUALITY_HOLLOW_TEST": "fail",
    "QUALITY_WEAK_TEST_ORACLE": "warn",
    "QUALITY_UNKNOWN_TEST_ORACLE": "warn",
}
_LANE_FAILING = frozenset({"fail", "error"})
_LANE_DEFAULT_BASE = "origin/main"
_LANE_BLOCK_FIELDS = ("body", "orelse", "finalbody", "handlers")
_LANE_MUTMUT_NATIVE = os.name != "nt"
_LANE_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_LANE_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_LANE_TEST_NAME = re.compile(r"(^test_.*\.py$|_test\.py$|\.(test|spec)\.[cm]?[jt]sx?$)")
_LANE_HOOK_FILES = (
    "lefthook.yml",
    "lefthook.yaml",
    ".lefthook.yml",
    ".lefthook.yaml",
    ".config/lefthook.yml",
    ".config/lefthook.yaml",
)
_LANE_OTHER_HOOK_FILES = (
    "lefthook.toml",
    "lefthook.json",
    ".lefthook.toml",
    ".lefthook.json",
)
_LANE_HOOKS = (
    (
        "pre-commit",
        "factory-check-lint",
        "factory check --lanes lint --since HEAD",
    ),
    (
        "pre-push",
        "factory-check-hollow",
        "factory check --lanes hollow",
    ),
)
# Runs pytest with a line tracer: sys.monitoring on 3.12+, sys.settrace before.
_LANE_LINE_TRACER = """
import json, os, sys, threading
targets = {os.path.normcase(p) for p in json.loads(sys.argv[1])}
out, args, seen, names = sys.argv[2], sys.argv[3:], {}, {}
def keep(filename):
    if filename not in names:
        names[filename] = os.path.normcase(os.path.realpath(filename or "?"))
    return names[filename]
mon, tool = getattr(sys, "monitoring", None), None
for candidate in (mon.COVERAGE_ID, mon.PROFILER_ID, mon.OPTIMIZER_ID) if mon else ():
    try:
        mon.use_tool_id(candidate, "factory-lanes")
        tool = candidate
        break
    except ValueError:
        continue
if tool is not None:
    def on_line(code, line):
        path = keep(code.co_filename)
        if path in targets:
            seen.setdefault(path, set()).add(line)
        return mon.DISABLE
    mon.register_callback(tool, mon.events.LINE, on_line)
    mon.set_events(tool, mon.events.LINE)
else:
    def local(frame, event, arg):
        if event == "line":
            seen.setdefault(keep(frame.f_code.co_filename), set()).add(frame.f_lineno)
        return local
    def tracer(frame, event, arg):
        return local if keep(frame.f_code.co_filename) in targets else None
    sys.settrace(tracer)
    threading.settrace(tracer)
import pytest
code = pytest.main(args)
with open(out, "w", encoding="utf-8") as handle:
    json.dump({path: sorted(lines) for path, lines in seen.items()}, handle)
sys.exit(int(code))
"""


def _lane_git(root: Path, *args: str) -> str:
    import subprocess

    done = subprocess.run(
        ["git", "-c", "core.quotePath=false", *args],
        cwd=root,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    if done.returncode:
        raise ValueError(done.stderr.strip() or f"git {args[0]} failed")
    return done.stdout


def _lane_changed_lines(patch: str) -> dict[str, set[int]]:
    """Map each file in a ``git diff -U0`` patch to its added line numbers."""
    changed: dict[str, set[int]] = {}
    current = None
    for line in patch.splitlines():
        if line.startswith("+++ "):
            target = _lane_unquote(line[4:].rstrip("\t"))
            current = target[2:] if target.startswith("b/") else None
            if current:
                changed.setdefault(current, set())
        elif current and (match := _LANE_HUNK.match(line)):
            start, count = int(match[1]), int(match[2] or 1)
            changed[current].update(range(start, start + count))
    return changed


def _lane_unquote(name: str) -> str:
    """Undo Git's C-style quoting of names with quotes or control characters."""
    if len(name) > 1 and name[0] == name[-1] == '"':
        import codecs

        return codecs.escape_decode(name[1:-1].encode("utf-8"))[0].decode("utf-8")
    return name


def _lane_merge_base(root: Path, base: str) -> tuple[str, str]:
    """The merge base; the default base falls back to origin/HEAD, then upstream."""
    refs = [base]
    if base == _LANE_DEFAULT_BASE:
        refs += ["origin/HEAD", "@{upstream}"]
    for ref in refs:
        try:
            return ref, _lane_git(root, "merge-base", ref, "HEAD").strip()
        except ValueError as exc:
            error = exc
    raise ValueError(f"cannot compare with {base}: {error}")


def _lane_diff(root: Path, base: str) -> dict:
    """Changed files and lines from the merge base to the working tree."""
    base, merge_base = _lane_merge_base(root, base)
    diff_args = ("--diff-filter=ACMR", "--no-renames", merge_base)
    names = _lane_git(root, "diff", "--name-only", "-z", *diff_args).split("\0")
    untracked = _lane_git(root, "ls-files", "-z", "--others", "--exclude-standard")
    names += untracked.split("\0")
    files = sorted({name for name in names if name and (root / name).is_file()})
    lines = _lane_changed_lines(_lane_git(root, "diff", "-U0", *diff_args))
    # A file missing from the patch is untracked, so new in full (None).
    return {
        "base": base,
        "merge_base": merge_base,
        "files": files,
        "lines": {name: lines.get(name) for name in files},
    }


def _lane_is_test(name: str) -> bool:
    parts = name.split("/")
    in_test_dir = any(part in {"tests", "test", "__tests__"} for part in parts[:-1])
    return in_test_dir or bool(_LANE_TEST_NAME.search(parts[-1]))


def _lane_tool(root: Path, name: str) -> str | None:
    """Prefer the project's own copy (node_modules, .venv), then PATH."""
    import shutil

    folders = (
        root / "node_modules" / ".bin",
        root / ".venv" / ("Scripts" if os.name == "nt" else "bin"),
    )
    suffixes = (".cmd", ".exe", "") if os.name == "nt" else ("",)
    for folder in folders:
        for suffix in suffixes:
            candidate = folder / f"{name}{suffix}"
            if candidate.is_file():
                return str(candidate)
    return shutil.which(name)


def _lane_step(name: str, state: str, detail: str, seconds=0.0, tool=None) -> dict:
    return {
        "name": name,
        "tool": tool,
        "state": state,
        "detail": detail,
        "seconds": round(seconds, 2),
    }


def _lane_missing(name: str, package: str) -> dict:
    return _lane_step(name, "skip", f"not installed - install {package} to enable")


def _lane_na(name: str, detail: str) -> dict:
    return _lane_step(name, "n/a", detail)


def _lane_tail(text: str, lines: int = 12) -> str:
    text = _LANE_ANSI.sub("", text)
    kept = [row for row in text.strip().splitlines() if row.strip()][-lines:]
    return "\n".join(kept)[-1500:] or "no output"


def _lane_exec(ctx: dict, name: str, argv: list[str], ok=(0,), env=None) -> dict:
    """Run one tool under the bounded runner and map its exit code."""
    import time

    from .assembly_process import run_cli_detailed

    tool = Path(argv[0]).stem
    started = time.monotonic()
    result = run_cli_detailed(
        argv[0],
        argv[1:],
        ctx["root"],
        timeout=ctx["timeout"],
        max_stream_bytes=512 * 1024,
        env=env,
    )
    seconds = time.monotonic() - started
    output = (result["stdout"] + result["stderr"]).decode("utf-8", "replace")
    ctx["last_output"] = result["stdout"].decode("utf-8", "replace")
    ctx["last_exit"] = result.get("exit_code")
    if result.get("reason") or result.get("exit_code") is None:
        reason = result.get("reason") or result.get("output") or "did not start"
        return _lane_step(name, "error", f"{tool} {reason}", seconds, tool)
    if result["exit_code"] in ok:
        return _lane_step(name, "pass", "no problems found", seconds, tool)
    return _lane_step(name, "fail", _lane_tail(output), seconds, tool)


def _lane_ranges(numbers) -> list[tuple[int, int]]:
    ranges: list[list[int]] = []
    for number in sorted(numbers):
        if ranges and number == ranges[-1][1] + 1:
            ranges[-1][1] = number
        else:
            ranges.append([number, number])
    return [(start, end) for start, end in ranges]


def _lane_read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ""


# Stage 1: fast feedback -----------------------------------------------------


def _lane_wants(ctx: dict, unit: str) -> bool:
    """Whether a unit was selected (``--lanes``, ``--skip`` or factory.toml)."""
    return ctx.get("units") is None or unit in ctx["units"]


def _lane_units(ctx: dict, units) -> list[dict]:
    """Run only the selected (unit, runner) pairs; each runner returns steps."""
    return [step for unit, run in units if _lane_wants(ctx, unit) for step in run()]


def _lane_ruff(ctx: dict) -> list[dict]:
    wanted = [unit for unit in ("lint", "format") if _lane_wants(ctx, unit)]
    ruff = _lane_tool(ctx["root"], "ruff") if wanted else None
    if not wanted or ruff is None:
        return [_lane_missing("lint", "ruff")] if wanted else []
    files = ["--force-exclude", *ctx["py"]]
    steps = (
        [_lane_exec(ctx, "lint", [ruff, "check", "--output-format=concise", *files])]
        if "lint" in wanted
        else []
    )
    if "format" in wanted and _lane_ruff_formats(ctx["root"]):
        steps.append(_lane_exec(ctx, "format", [ruff, "format", "--check", *files]))
    return steps


def _lane_fast(ctx: dict) -> list[dict]:
    py, js = bool(ctx["py"]), bool(ctx["js"])
    steps = _lane_ruff(ctx) if py else []
    steps += _lane_units(
        ctx,
        (
            ("types", lambda: [_lane_python_types(ctx)] if py else []),
            ("lint", lambda: [_lane_js_lint(ctx)] if js else []),
            ("types", lambda: [_lane_tsc(ctx)] if js else []),
        ),
    )
    detail = (
        "no selected check applies" if py or js else "no Python or TS/JS files changed"
    )
    return steps or [_lane_na("lint", detail)]


def _lane_ruff_formats(root: Path) -> bool:
    """Only projects that configure ruff format are held to it."""
    if "[tool.ruff.format]" in _lane_read(root / "pyproject.toml"):
        return True
    return any("[format]" in _lane_read(root / n) for n in ("ruff.toml", ".ruff.toml"))


def _lane_type_checker(root: Path) -> str:
    """pyright unless the project declares mypy."""
    pyproject = _lane_read(root / "pyproject.toml")
    if (root / "pyrightconfig.json").is_file() or "[tool.pyright]" in pyproject:
        return "pyright"
    declared = (
        (root / "mypy.ini").is_file()
        or (root / ".mypy.ini").is_file()
        or "[tool.mypy]" in pyproject
        or "[mypy]" in _lane_read(root / "setup.cfg")
    )
    return "mypy" if declared else "pyright"


def _lane_python_types(ctx: dict) -> dict:
    checker = _lane_type_checker(ctx["root"])
    exe = _lane_tool(ctx["root"], checker)
    if exe is None:
        return _lane_missing("types", checker)
    extra = [] if checker == "pyright" else ["--follow-imports=silent"]
    return _lane_exec(ctx, "types", [exe, *extra, *ctx["py"]])


def _lane_js_lint(ctx: dict) -> dict:
    root = ctx["root"]
    biome = _lane_tool(root, "biome")
    if biome:
        argv = [biome, "check", "--no-errors-on-unmatched", *ctx["js"]]
        return _lane_exec(ctx, "lint", argv)
    eslint = _lane_tool(root, "eslint")
    if eslint:
        step = _lane_exec(ctx, "lint", [eslint, *ctx["js"]])
        if ctx.get("last_exit") == 2:  # eslint: configuration problem
            return _lane_step("lint", "skip", "eslint has no usable config - add one")
        return step
    return _lane_missing("lint", "@biomejs/biome (or eslint)")


def _lane_tsc(ctx: dict) -> dict:
    root = ctx["root"]
    typed = [name for name in ctx["js"] if Path(name).suffix in _LANE_TS]
    if not typed:
        return _lane_na("types", "no TypeScript files changed")
    tsc = _lane_tool(root, "tsc")
    if tsc is None:
        return _lane_missing("types", "typescript")
    # A tsconfig.json decides its own file set; otherwise check the diff only.
    if (root / "tsconfig.json").is_file():
        return _lane_exec(ctx, "types", [tsc, "--noEmit", "-p", "tsconfig.json"])
    return _lane_exec(ctx, "types", [tsc, "--noEmit", *typed])


# Stage 2: anti-hollow -------------------------------------------------------


def _lane_anti_hollow(ctx: dict) -> list[dict]:
    return _lane_units(
        ctx,
        (
            ("coverage", lambda: [_lane_coverage(ctx)]),
            ("mutation", lambda: _lane_mutation(ctx)),
            ("oracles", lambda: [_lane_oracles(ctx)]),
        ),
    )


def _lane_sources(ctx: dict, key: str) -> list[str]:
    return [name for name in ctx[key] if not _lane_is_test(name)]


def _lane_coverage(ctx: dict) -> dict:
    root = ctx["root"]
    if not _lane_sources(ctx, "py") and not _lane_sources(ctx, "js"):
        return _lane_na("diff coverage", "no changed source files")
    report = next(
        (name for name in _LANE_COVERAGE_REPORTS if (root / name).is_file()), None
    )
    tool = _lane_tool(root, "diff-cover") if report else None
    if report and tool:
        argv = [tool, report, f"--compare-branch={ctx['merge_base']}"]
        argv.append(f"--fail-under={_LANE_MIN_DIFF_COVERAGE}")
        return _lane_exec(ctx, "diff coverage", argv)
    if _lane_sources(ctx, "py"):
        return _lane_derived_coverage(ctx)
    return _lane_missing("diff coverage", "diff-cover and write a coverage report")


def _lane_related_tests(ctx: dict, sources: list[str]) -> list[str]:
    """Changed tests plus test_<name>.py / <name>_test.py for changed modules."""
    tests = {name for name in ctx["py"] if _lane_is_test(name)}
    wanted = set()
    for name in sources:
        stem = Path(name).stem
        wanted |= {f"test_{stem}.py", f"{stem}_test.py"}
    for name in _lane_git(ctx["root"], "ls-files", "*.py").splitlines():
        if name.rsplit("/", 1)[-1] in wanted and (ctx["root"] / name).is_file():
            tests.add(name)
    return sorted(name for name in tests if name.endswith(".py"))


def _lane_python(root: Path) -> str:
    """The project's own .venv interpreter when present, else this one."""
    folder = "Scripts" if os.name == "nt" else "bin"
    for name in ("python.exe", "python") if os.name == "nt" else ("python",):
        candidate = root / ".venv" / folder / name
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def _lane_executable_lines(path: Path) -> set[int]:
    import types

    lines: set[int] = set()
    pending = [compile(_lane_read(path), str(path), "exec")]
    while pending:
        code = pending.pop()
        lines.update(line for _, _, line in code.co_lines() if line)
        pending.extend(c for c in code.co_consts if isinstance(c, types.CodeType))
    return lines


def _lane_derived_coverage(ctx: dict) -> dict:
    """Trace the related tests and keep only the changed executable lines."""
    import tempfile

    sources = _lane_sources(ctx, "py")
    tests = _lane_related_tests(ctx, sources)
    if not tests:
        detail = "no related test file found for the changed code"
        return _lane_step("diff coverage", "warn", detail)
    root = ctx["root"]
    targets = [os.path.normcase(os.path.realpath(root / name)) for name in sources]
    with tempfile.TemporaryDirectory(prefix="factory-lanes-") as folder:
        out = Path(folder) / "lines.json"
        python = _lane_python(root)
        argv = [python, "-c", _LANE_LINE_TRACER, json.dumps(targets)]
        argv += [str(out), "-q", "-x", "-p", "no:cacheprovider", *tests]
        step = _lane_exec(ctx, "diff coverage", argv)
        step["tool"] = "pytest + line tracer"
        if "No module named 'pytest'" in step["detail"]:
            return _lane_missing("diff coverage", f"pytest for {python}")
        if step["state"] != "pass":
            step["detail"] = "related tests did not pass: " + step["detail"]
            return step
        executed = json.loads(out.read_text(encoding="utf-8"))
    return _lane_coverage_verdict(ctx, sources, targets, executed, step)


def _lane_coverage_verdict(ctx, sources, targets, executed, step) -> dict:
    measured = covered = 0
    missed = []
    for name, target in zip(sources, targets):
        try:
            executable = _lane_executable_lines(ctx["root"] / name)
        except (SyntaxError, ValueError):
            continue
        changed = ctx["lines"].get(name)
        wanted = executable if changed is None else executable & changed
        hit = wanted & set(executed.get(target, ()))
        measured, covered = measured + len(wanted), covered + len(hit)
        missed += [f"{name}:{a}-{b}" for a, b in _lane_ranges(wanted - hit)]
    if not measured:
        return _lane_na("diff coverage", "no changed executable lines")
    percent = f"{100 * covered / measured:.4g}%"
    detail = f"{percent} of {measured} changed lines ran under the related tests"
    if covered * 100 >= measured * _LANE_MIN_DIFF_COVERAGE:
        return {**step, "detail": detail}
    shown = ", ".join(missed[:6]) + (" ..." if len(missed) > 6 else "")
    detail += f" (need {_LANE_MIN_DIFF_COVERAGE}%); never ran: {shown}"
    return {**step, "state": "fail", "detail": detail}


def _lane_changed_functions(ctx: dict, name: str) -> list[tuple]:
    """(class, function, first line, last line) for functions the diff touches."""
    try:
        tree = ast.parse(_lane_read(ctx["root"] / name), filename=name)
    except (SyntaxError, ValueError):
        return []
    changed = ctx["lines"].get(name)
    found, pending = [], [(node, None) for node in tree.body]
    while pending:
        node, owner = pending.pop()
        if isinstance(node, ast.ClassDef):
            pending += [(child, node.name) for child in node.body]
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            first = min([node.lineno, *(d.lineno for d in node.decorator_list)])
            span = range(first, (node.end_lineno or node.lineno) + 1)
            if changed is None or changed.intersection(span):
                found.append((owner, node.name, span.start, span.stop - 1))
        else:
            # Functions defined inside if/try/with blocks still count.
            for field in _LANE_BLOCK_FIELDS:
                value = getattr(node, field, None)
                if isinstance(value, list):
                    pending += [(child, owner) for child in value]
    return sorted(found, key=lambda row: row[2])


def _lane_mutation(ctx: dict) -> list[dict]:
    """mutmut / StrykerJS on changed functions; CF sabotage when neither runs."""
    steps, missing = [], []
    for key, runner, package in (
        ("py", _lane_mutmut, "mutmut"),
        ("js", _lane_stryker, "@stryker-mutator/core"),
    ):
        sources = _lane_sources(ctx, key)
        if not sources:
            continue
        step = runner(ctx, sources)
        if step is None:
            missing.append(package)
        else:
            steps.append(step)
    if missing:
        steps.append(_lane_sabotage(ctx, missing))
    return steps or [_lane_na("mutation", "no changed source functions")]


def _lane_mutmut_targets(ctx: dict, sources: list[str]) -> list[tuple]:
    """(name glob, file, mangled function, first line) per changed function."""
    targets = []
    for name in sources:
        module = ".".join(Path(name).with_suffix("").parts).removeprefix("src.")
        for owner, function, first, _ in _lane_changed_functions(ctx, name):
            mangled = f"x\u01c1{owner}\u01c1{function}" if owner else f"x_{function}"
            targets.append((f"{module}.{mangled}__mutmut_*", name, mangled, first))
    return targets


def _lane_mutmut_patterns(ctx: dict, sources: list[str]) -> list[str]:
    """mutmut 3 mutant names for the changed functions (class methods use ǁ)."""
    return [target[0] for target in _lane_mutmut_targets(ctx, sources)]


def _lane_mutmut(ctx: dict, sources: list[str]) -> dict | None:
    exe = _lane_tool(ctx["root"], "mutmut")
    # mutmut refuses native Windows; CF's sabotage lane covers that case.
    if exe is None or not _LANE_MUTMUT_NATIVE:
        return None
    targets = _lane_mutmut_targets(ctx, sources)
    patterns = [target[0] for target in targets]
    if not patterns:
        return _lane_na("mutation", "no changed Python functions")
    step = _lane_exec(ctx, "mutation", [exe, "run", *patterns])
    if step["state"] != "pass":
        return step
    results = _lane_exec(ctx, "mutation", [exe, "results"])
    if results["state"] != "pass":
        return results
    output = ctx.get("last_output", "")
    return _lane_mutmut_verdict(step, output, patterns, ctx["root"], targets)


def _lane_mutmut_verdict(
    step: dict, output: str, patterns: list[str], root=None, targets=()
) -> dict:
    import fnmatch

    names = [row.split(":", 1)[0].strip() for row in output.splitlines()]
    survived = [
        name
        for name, row in zip(names, output.splitlines())
        if "survived" in row and any(fnmatch.fnmatchcase(name, p) for p in patterns)
    ]
    if not survived:
        return {**step, "detail": "every mutant of the changed functions was killed"}
    shown = ", ".join(survived[:5]) + (" ..." if len(survived) > 5 else "")
    detail = f"{len(survived)} mutant(s) survived, so a test would miss them: {shown}"
    found = _lane_mutmut_survivors(Path(root), survived, targets) if root else []
    return {**step, "state": "fail", "detail": detail, "survivors": found}


def _lane_stryker(ctx: dict, sources: list[str]) -> dict | None:
    import time

    exe = _lane_tool(ctx["root"], "stryker")
    if exe is None:
        return None
    targets = []
    for name in sources:
        changed = ctx["lines"].get(name)
        if changed is None:
            targets.append(name)
        else:
            targets += [f"{name}:{a}-{b}" for a, b in _lane_ranges(changed)]
    # The command runner cannot see which tests changed, so incremental
    # results would replay stale survivors; run those projects in full.
    incremental = _lane_stryker_runner(ctx["root"]) != "command"
    argv = [exe, "run", *(["--incremental"] if incremental else [])]
    argv += ["--mutate", ",".join(targets), "--reporters", "json,clear-text"]
    started = time.time()
    step = _lane_exec(ctx, "mutation", argv)
    if step["state"] != "pass":
        return step
    return _lane_stryker_verdict(ctx, step, started)


def _lane_stryker_runner(root: Path) -> str | None:
    try:
        config = json.loads(_lane_read(root / "stryker.config.json") or "{}")
    except ValueError:
        return None
    return config.get("testRunner") if isinstance(config, dict) else None


def _lane_stryker_verdict(ctx: dict, step: dict, started: float = 0.0) -> dict:
    report = ctx["root"] / "reports" / "mutation" / "mutation.json"
    try:
        if report.stat().st_mtime < started - 1:
            raise ValueError("stale report")
        payload = json.loads(report.read_text(encoding="utf-8"))
        files = payload["files"]
        alive = [
            f"{name}:{mutant['location']['start']['line']}"
            for name, row in files.items()
            for mutant in row.get("mutants", ())
            if mutant.get("status") in {"Survived", "NoCoverage"}
        ]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {**step, "state": "error", "detail": "no readable Stryker JSON report"}
    if not alive:
        return {**step, "detail": "every mutant of the changed lines was killed"}
    detail = f"{len(alive)} mutant(s) survived: " + ", ".join(alive[:5])
    try:
        found = _lane_stryker_survivors(payload)
    except (KeyError, TypeError, ValueError, AttributeError):
        found = []  # records are extra detail; the verdict above stands
    return {**step, "state": "fail", "detail": detail, "survivors": found}


def _lane_sabotage(ctx: dict, missing: list[str]) -> dict:
    """CF's red-team sabotage lane: break one changed function, expect a red test."""
    import importlib.util

    from .redteam_bridge import lane_sabotage

    argv = [sys.executable, "-m", "factoryline.cli", "first-proof"]
    argv += ["--root", str(ctx["root"]), "--since", ctx["merge_base"], "--json"]
    python = _lane_python(ctx["root"])
    if python != sys.executable or importlib.util.find_spec("pytest"):
        # Naming the interpreter skips first-proof's own (slower) discovery.
        argv += ["--python", python]
    # Run the same FactoryLine source as this process, not an installed copy.
    source = str(Path(__file__).resolve().parent.parent)
    path = os.pathsep.join(filter(None, (source, os.environ.get("PYTHONPATH"))))
    env = {**os.environ, "PYTHONPATH": path}
    step = _lane_exec(ctx, "mutation", argv, ok=(0, 1), env=env)
    step["tool"] = "factory first-proof (sabotage lane)"
    why = " and ".join(missing) + " not available (install to enable); "
    if step["state"] == "error":
        step["detail"] = why + step["detail"]
        return step
    try:
        payload = json.loads(ctx.get("last_output", "").strip() or "null")
    except ValueError:
        payload = None
    lane = lane_sabotage(payload)
    state = {"pass": "pass", "fail": "fail"}.get(lane["verdict"], "warn")
    detail = why + "used CF's sabotage lane: " + lane["detail"]
    found = _lane_sabotage_survivors(payload)
    return {**step, "state": state, "detail": detail, "survivors": found}


# Hollow-lane survivors ------------------------------------------------------
# Structured records of surviving mutants, cached per workspace in the user
# cache folder (never in the repository) for `factory mcp serve --profile hollow`.

HOLLOW_SCHEMA = "factory.hollow-run.v1"
HOLLOW_RERUN = "factory check --lanes hollow --json"
_HOLLOW_KEEP = 50  # survivor records kept per run; the count stays exact
_HOLLOW_MAX_FIX_ATTEMPTS = 3
_HOLLOW_HIDDEN = ("__pycache__", ".")
_HOLLOW_UNFINISHED = frozenset({"error", "warn", "skip"})
_HOLLOW_SUMMARY = (
    "mutant_id",
    "tool",
    "file",
    "symbol",
    "line",
    "fix_attempts",
    "circuit_open",
)


class HollowUnavailable(ValueError):
    """No current hollow-lane run to answer from; rerun the lane."""


def _lane_survivor(tool, file, symbol, line, mutation, diff="", tests=()) -> dict:
    """One surviving mutant; its id ignores tests, so it holds while tests change."""
    key = "\0".join((tool, file, symbol, str(line), mutation))
    return {
        "mutant_id": hashlib.sha256(key.encode("utf-8")).hexdigest()[:16],
        "tool": tool,
        "file": file,
        "symbol": symbol,
        "line": int(line or 0),
        "mutation": mutation,
        "unified_diff": diff,
        "covering_tests": sorted({test for test in tests if test}),
    }


def _lane_unified(file: str, old: list[str], new: list[str]) -> str:
    import difflib

    lines = difflib.unified_diff(old, new, f"a/{file}", f"b/{file}", lineterm="", n=1)
    return "\n".join(lines) + "\n" if old != new else ""


def _lane_mutmut_diff(root: Path, file: str, mutant: str, mangled: str) -> str:
    """A mutant against its original, read from mutmut's mutants/ copy."""
    source = _lane_read(root / "mutants" / file)
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return ""
    wanted, bodies = {mutant, f"{mangled}__mutmut_orig"}, {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name in wanted and node.body:
                segment = ast.get_source_segment(source, node) or ""
                bodies[node.name] = segment.splitlines()[1:]
    old, new = bodies.get(f"{mangled}__mutmut_orig"), bodies.get(mutant)
    return _lane_unified(file, old, new) if old and new else ""


def _lane_mutmut_survivors(root: Path, names: list[str], targets) -> list[dict]:
    import fnmatch

    try:
        stats = json.loads(_lane_read(root / "mutants" / "mutmut-stats.json") or "{}")
        covering = dict(stats.get("tests_by_mangled_function_name") or {})
    except (ValueError, AttributeError, TypeError):
        covering = {}
    rows = []
    for name in names[:_HOLLOW_KEEP]:
        match = [row for row in targets if fnmatch.fnmatchcase(name, row[0])]
        if not match:
            continue
        _, file, mangled, line = match[0]
        symbol = ".".join(mangled.split("\u01c1")[1:]) or mangled.removeprefix("x_")
        diff = _lane_mutmut_diff(root, file, name.rsplit(".", 1)[-1], mangled)
        tests = covering.get(name.rsplit("__mutmut_", 1)[0]) or ()
        rows.append(_lane_survivor("mutmut", file, symbol, line, name, diff, tests))
    return rows


def _lane_stryker_tests(report: dict) -> dict:
    tests = {}
    for path, row in (report.get("testFiles") or {}).items():
        for test in (row or {}).get("tests") or ():
            start = ((test.get("location") or {}).get("start") or {}).get("line", 0)
            end = ((test.get("location") or {}).get("end") or {}).get("line", start)
            node = f"{path}::{test.get('name', test.get('id'))}"
            tests[test.get("id")] = (node, path, start, end)
    return tests


def _lane_stryker_survivor(name: str, lines: list[str], mutant: dict, tests) -> dict:
    start = mutant["location"]["start"]
    end = mutant["location"].get("end") or {**start, "column": start.get("column", 1)}
    old = lines[start["line"] - 1 : end["line"]]
    joined = "\n".join(old)
    cut = sum(len(line) + 1 for line in old[:-1]) + end["column"] - 1
    replacement = str(mutant.get("replacement", ""))
    new = (joined[: start["column"] - 1] + replacement + joined[cut:]).split("\n")
    known = [tests[test] for test in mutant.get("coveredBy") or () if test in tests]
    mutation = f"{mutant.get('mutatorName', 'mutation')}: {replacement}"
    diff = _lane_unified(name, old, new) if old else ""
    row = _lane_survivor("stryker", name, "", start["line"], mutation, diff)
    row["covering_tests"] = sorted({test[0] for test in known})
    row["test_locations"] = [
        {"test_node_id": node, "file": path, "start_line": a, "end_line": b}
        for node, path, a, b in sorted(set(known))
    ]
    return row


def _lane_stryker_survivors(report: dict) -> list[dict]:
    tests, rows = _lane_stryker_tests(report), []
    for name, row in report["files"].items():
        lines = str(row.get("source", "")).splitlines()
        for mutant in row.get("mutants", ()):
            if mutant.get("status") in {"Survived", "NoCoverage"}:
                rows.append(_lane_stryker_survivor(name, lines, mutant, tests))
    return rows[:_HOLLOW_KEEP]


def _lane_sabotage_survivors(payload: object) -> list[dict]:
    """The sabotage lane's missed break, when First Proof found a hollow test."""
    act = payload.get("activation") if isinstance(payload, dict) else None
    if not isinstance(act, dict) or act.get("demo") is not False:
        return []
    if act.get("marker") != "HOLLOW_TEST_DETECTED":
        return []
    subject = act.get("subject") if isinstance(act.get("subject"), dict) else {}
    mutation = (
        subject.get("mutation") if isinstance(subject.get("mutation"), dict) else {}
    )
    file, _, symbol = str(subject.get("function", "")).partition(":")
    line = int(mutation.get("line") or 0)
    old, new = str(mutation.get("original", "")), str(mutation.get("broken", ""))
    diff = f"--- a/{file}\n+++ b/{file}\n@@ -{line} +{line} @@\n-{old}\n+{new}\n"
    what = f"{old.strip()} -> {new.strip()}"
    test = [str(subject["test"])] if subject.get("test") else []
    return [_lane_survivor("sabotage", file, symbol, line, what, diff, test)]


def _hollow_snapshot(root: Path, merge_base: str, files) -> str:
    """Contents of the changed and covering files, plus their folders' file names."""
    digest, folders = hashlib.sha256(merge_base.encode("utf-8")), set()
    for name in sorted(set(files)):
        folders.add((Path(root) / name).parent)
        digest.update(f"\0{name}\0{_hollow_file_sha(root, name)}".encode("utf-8"))
    for folder in sorted(folders):
        try:
            names = sorted(
                n for n in os.listdir(folder) if not n.startswith(_HOLLOW_HIDDEN)
            )
        except OSError:
            names = []
        digest.update(("\0" + "/".join(names)).encode("utf-8"))
    return digest.hexdigest()


def _hollow_cache(root: Path) -> Path:
    from .ops_telemetry import _provenance_cache_dir

    tag = hashlib.sha256(str(Path(root).resolve()).encode("utf-8")).hexdigest()[:16]
    return _provenance_cache_dir() / f"hollow-{tag}.json"


def read_hollow_run(root: Path) -> dict | None:
    """The workspace's latest hollow-lane run, or None."""
    try:
        run = json.loads(_hollow_cache(root).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return run if isinstance(run, dict) and run.get("schema") == HOLLOW_SCHEMA else None


def _hollow_file_sha(root: Path, name: str) -> str:
    """Content hash; a line-ending-only change (an editor's revert) is no edit."""
    try:
        data = (Path(root) / name).read_bytes().replace(b"\r\n", b"\n")
    except OSError:
        return "-"
    return hashlib.sha256(data).hexdigest()


def _hollow_attempts(survivors: list[dict], previous: dict, attempt: bool):
    """Failed test-fix attempts per surviving mutant; only verify_fix reruns count."""
    earlier, counts, rows = previous.get("fix_attempts", {}), {}, []
    for row in survivors:
        count = int(earlier.get(row["mutant_id"], 0)) + int(attempt)
        counts[row["mutant_id"]] = count
        circuit = count >= _HOLLOW_MAX_FIX_ATTEMPTS
        rows.append({**row, "fix_attempts": count, "circuit_open": circuit})
    return rows, counts


def _record_hollow_run(ctx: dict, stage: dict) -> dict:
    """Cache this hollow run for the MCP hollow loop; return a short summary."""
    from datetime import datetime, timezone

    root, steps = ctx["root"], stage["steps"]
    survivors = [row for step in steps for row in step.get("survivors", ())]
    mutation = [step for step in steps if step["name"] == "mutation"]
    complete = bool(mutation) and all(
        s["state"] not in _HOLLOW_UNFINISHED for s in mutation
    )
    sources = [name for name in ctx["files"] if name in ctx["py"] + ctx["js"]]
    previous = read_hollow_run(root) or {}
    if previous.get("merge_base") != ctx["merge_base"]:
        previous = {}
    tests = {test.split("::")[0] for row in survivors for test in row["covering_tests"]}
    files = sorted(set(ctx["files"]) | tests)
    ids = {row["mutant_id"] for row in survivors}
    rows, attempts = _hollow_attempts(
        survivors, previous, ctx.get("hollow_attempt", False)
    )
    earlier = {row["mutant_id"] for row in previous.get("survivors", ())}
    run = {
        "schema": HOLLOW_SCHEMA,
        "root": str(root),
        "base": ctx["base"],
        "merge_base": ctx["merge_base"],
        "snapshot_sha": _hollow_snapshot(root, ctx["merge_base"], files),
        "files": files,
        "production": {
            name: _hollow_file_sha(root, name)
            for name in sources
            if not _lane_is_test(name)
        },
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "state": stage["state"],
        "complete": complete,
        "verdict": stage["verdict"],
        "survivor_count": len(survivors),
        "survivors": rows[:_HOLLOW_KEEP],
        "killed": sorted(earlier - ids) if complete else [],
        "fix_attempts": attempts,
    }
    try:
        cache = _hollow_cache(root)
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(run, indent=1), encoding="utf-8")
    except OSError as exc:
        return {"snapshot_sha": run["snapshot_sha"], "cached": False, "error": str(exc)}
    return {
        "snapshot_sha": run["snapshot_sha"],
        "survivors": len(survivors),
        "cached": True,
    }


def _hollow_current(root: Path) -> tuple[dict, str]:
    run = read_hollow_run(root)
    if run is None:
        raise HollowUnavailable(
            f"No hollow-lane run for this workspace yet. Run `{HOLLOW_RERUN}` first."
        )
    return run, _hollow_snapshot(root, run["merge_base"], run["files"])


def _hollow_next(state: str, rows: list[dict]) -> str:
    stuck = [row["mutant_id"] for row in rows if row["circuit_open"]]
    if stuck:
        return (
            f"{len(stuck)} mutant(s) survived {_HOLLOW_MAX_FIX_ATTEMPTS} fix attempts "
            f"({', '.join(stuck)}): stop and ask a human."
        )
    return {
        "incomplete": "The mutation step did not finish; install mutmut or StrykerJS, "
        f"or read the verdict, then rerun `{HOLLOW_RERUN}`.",
        "stale": "Files changed since this run. Call factory.verify_fix with this "
        "snapshot_sha to rerun the hollow lane.",
        "survivors": "Call factory.mutant_diff for each mutant_id, strengthen the "
        "covering tests only, then call factory.verify_fix.",
    }.get(state, "No surviving mutants in the changed functions.")


def hollow_status(root: Path) -> dict:
    """factory.hollow_status: the latest hollow run, and whether it is still current."""
    run, current = _hollow_current(root)
    rows = [{key: row[key] for key in _HOLLOW_SUMMARY} for row in run["survivors"]]
    stale = current != run["snapshot_sha"]
    state = "stale" if stale else "survivors" if rows else "clean"
    state = state if run["complete"] or rows else "incomplete"
    return {
        "schema": "factory.hollow-status.v1",
        "state": state,
        "snapshot_sha": run["snapshot_sha"],
        "stale": stale,
        "observed_at": run["observed_at"],
        "verdict": run["verdict"],
        "survivor_count": run["survivor_count"],
        "survivors": rows,
        "killed": run["killed"],
        "next_action": _hollow_next(state, rows),
    }


def hollow_mutant(root: Path, mutant_id: str, snapshot_sha: str) -> dict:
    """factory.mutant_diff: one survivor's diff and tests, for a current snapshot."""
    run, current = _hollow_current(root)
    if snapshot_sha != run["snapshot_sha"] or current != snapshot_sha:
        raise HollowUnavailable(
            "That snapshot is no longer current. Call factory.hollow_status for the "
            "latest snapshot_sha, or factory.verify_fix if you changed tests."
        )
    row = next((r for r in run["survivors"] if r["mutant_id"] == mutant_id), None)
    if row is None:
        raise HollowUnavailable(
            f"{mutant_id} is not a survivor of this run. Call factory.hollow_status."
        )
    tests = ", ".join(row["covering_tests"]) or f"a test that calls {row['file']}"
    return {
        "schema": "factory.hollow-mutant.v1",
        "snapshot_sha": snapshot_sha,
        **row,
        "instruction": f"Change tests only: make {tests} fail on this mutant. "
        f"Do not edit {row['file']}; factory.verify_fix refuses production changes.",
    }


def hollow_verify(root: Path, snapshot_sha: str, mutant_ids=None) -> dict:
    """factory.verify_fix: refuse production edits, rerun the lane, report kills."""
    run = read_hollow_run(root)
    if run is None or run["snapshot_sha"] != snapshot_sha:
        raise HollowUnavailable(
            "That snapshot is not the latest hollow run. Call factory.hollow_status."
        )
    changed = [
        name
        for name, sha in run["production"].items()
        if _hollow_file_sha(root, name) != sha
    ]
    if changed:
        raise HollowUnavailable(
            f"Production file(s) changed since the hollow run: {', '.join(changed)}. "
            "factory.verify_fix accepts test-only fixes: revert those edits, or "
            f"rerun `{HOLLOW_RERUN}` to start a new run."
        )
    wanted = set(mutant_ids or [row["mutant_id"] for row in run["survivors"]])
    result = run_lanes(root, run["base"], ["hollow"], attempt=True)
    after = read_hollow_run(root) or {"survivors": [], "snapshot_sha": None}
    alive = {row["mutant_id"]: row for row in after["survivors"]}
    surviving = [
        {k: alive[i][k] for k in _HOLLOW_SUMMARY} for i in sorted(wanted & set(alive))
    ]
    state = "survivors" if alive else "killed"
    return {
        "schema": "factory.hollow-verify.v1",
        "state": state,
        "snapshot_sha": after["snapshot_sha"],
        "previous_snapshot_sha": snapshot_sha,
        "verdict": result["verdict"],
        "seconds": result["seconds"],
        "killed": sorted(wanted - set(alive)),
        "surviving": surviving,
        "new_survivors": sorted(
            set(alive) - {r["mutant_id"] for r in run["survivors"]}
        ),
        "next_action": _hollow_next(state, list(alive.values())),
    }


def _lane_oracles(ctx: dict) -> dict:
    """CF's review-audit oracle checks, on changed test functions only."""
    from . import review_audits

    tests = [name for name in ctx["py"] if _lane_is_test(name)]
    if not tests:
        return _lane_na("hollow tests", "no changed Python tests to audit")
    root, found = ctx["root"], []
    for name in tests:
        spans = [range(a, b + 1) for *_, a, b in _lane_changed_functions(ctx, name)]
        try:
            tree = ast.parse(_lane_read(root / name), filename=name)
            rows = review_audits._security_scan_tree(root, root / name, tree)
        except (SyntaxError, ValueError, RecursionError):
            continue
        found += [
            (_LANE_ORACLE_CODES[row["code"]], f"{name}:{row.get('line')}", row)
            for row in rows
            if row.get("code") in _LANE_ORACLE_CODES
            and any(row.get("line") in span for span in spans)
        ]
    tool = "factory review audits"
    if not found:
        detail = f"{len(tests)} changed test file(s) assert on results"
        return _lane_step("hollow tests", "pass", detail, tool=tool)
    state = "fail" if any(level == "fail" for level, *_ in found) else "warn"
    shown = "; ".join(f"{where} {row['code']}" for _, where, row in found[:5])
    return _lane_step("hollow tests", state, shown, tool=tool)


# Stage 3: security ----------------------------------------------------------


def _lane_security(ctx: dict) -> list[dict]:
    return _lane_units(
        ctx,
        (
            ("semgrep", lambda: [_lane_semgrep(ctx)]),
            ("fast-checks", lambda: [_lane_fast_checks(ctx)]),
        ),
    )


def _lane_semgrep(ctx: dict) -> dict:
    root = ctx["root"]
    exe = _lane_tool(root, "semgrep")
    if exe is None:
        return _lane_missing("semgrep", "semgrep")
    argv = [exe, "scan", "--baseline-commit", ctx["merge_base"], "--error", "--quiet"]
    for config in (".semgrep.yml", ".semgrep.yaml", ".semgrep"):
        if (root / config).exists():
            argv += ["--config", config]
            break
    return _lane_exec(ctx, "semgrep", argv)


def _lane_fast_checks(ctx: dict) -> dict:
    import time

    from . import sha256_hex
    from .security_sensors.fast_checks import run_fast_checks

    if not ctx["files"]:
        return _lane_na("fast checks", "no changed files")
    root, started = ctx["root"], time.monotonic()
    captured = {name: sha256_hex((root / name).read_bytes()) for name in ctx["files"]}
    report = run_fast_checks(root, patterns=True, deps=False, captured=captured)
    seconds, tool = time.monotonic() - started, "factory fast checks"
    rows = report.get("findings") or []
    if not rows:
        detail = f"no findings in {len(captured)} changed file(s)"
        return _lane_step("fast checks", "pass", detail, seconds, tool)
    shown = "; ".join(
        f"{row.get('path')}:{row.get('line')} {row.get('rule_id')}" for row in rows[:5]
    )
    state = "fail" if any(r.get("severity") == "error" for r in rows) else "warn"
    return _lane_step("fast checks", state, shown, seconds, tool)


# Orchestration, output, receipt and hooks ------------------------------------

_LANE_RUNNERS = {
    "lint": _lane_fast,
    "hollow": _lane_anti_hollow,
    "security": _lane_security,
}


def _lane_stage(stage: str, steps: list[dict], seconds: float, strict: bool) -> dict:
    """One plain-English verdict for a stage from its step states."""
    title, target = _LANE_TITLES[stage], _LANE_TARGET_SECONDS[stage]
    skipped = [s for s in steps if s["state"] == "skip"]
    failed = [s for s in steps if s["state"] in _LANE_FAILING]
    failed += skipped if strict else []
    verdict = f"{title} {'failed' if failed else 'passed'} in {seconds:.1f} s"
    verdict += f" (target under {target} s)"
    if failed:
        reasons = [
            f"{s['name']} {'skipped (--strict)' if s['state'] == 'skip' else s['state']}"
            for s in failed
        ]
        verdict += ": " + ", ".join(reasons)
    elif skipped:
        verdict += f"; {len(skipped)} check(s) skipped"
    if seconds > target:
        verdict += f". Over the {target} s target"
    return {
        "stage": stage,
        "title": title,
        "state": "fail" if failed else "pass",
        "seconds": round(seconds, 2),
        "target_seconds": target,
        "over_target": seconds > target,
        "verdict": verdict + ".",
        "steps": steps,
    }


def _lane_not_run(stage: str, blocked: str) -> dict:
    title = _LANE_TITLES[stage]
    return {
        "stage": stage,
        "title": title,
        "state": "not-run",
        "seconds": 0,
        "target_seconds": _LANE_TARGET_SECONDS[stage],
        "over_target": False,
        "verdict": f"{title} did not run because {blocked} failed.",
        "steps": [],
    }


def lane_context(root: Path, base: str) -> dict:
    """The diff every stage reads: changed files, lines and their languages."""
    root = Path(root).resolve()
    diff = _lane_diff(root, base)
    files = diff["files"]
    return {
        **diff,
        "root": root,
        "timeout": _LANE_TOOL_TIMEOUT["lint"],
        "py": [name for name in files if Path(name).suffix in _LANE_PY],
        "js": [name for name in files if Path(name).suffix in _LANE_JS],
    }


def _lane_run_stages(ctx: dict, stages, strict: bool) -> list[dict]:
    """Each selected stage in order; a failed stage blocks the later ones."""
    import time

    results, blocked = [], None
    for stage, runner in _LANE_RUNNERS.items():
        if stages and stage not in stages:
            continue
        if blocked:
            results.append(_lane_not_run(stage, blocked))
            continue
        ctx["timeout"], started = _LANE_TOOL_TIMEOUT[stage], time.monotonic()
        steps = runner(ctx)
        record = _lane_stage(stage, steps, time.monotonic() - started, strict)
        results.append(record)
        blocked = record["title"] if record["state"] == "fail" else None
    return results


def _lane_hollow_record(ctx: dict, results: list[dict]) -> dict:
    """Cache a hollow run for the MCP loop; partial runs keep the last full one."""
    hollow = [r for r in results if r["stage"] == "hollow" and r["state"] != "not-run"]
    if not hollow or not _lane_wants(ctx, "mutation"):
        return {}
    return {"hollow": _record_hollow_run(ctx, hollow[0])}


def run_lanes(
    root: Path, base: str, stages=None, strict=False, attempt=False, units=None
) -> dict:
    """Run the selected diff-scoped gates in order and stop after a failure."""
    import time

    began = time.monotonic()
    ctx = {**lane_context(root, base), "hollow_attempt": attempt}
    ctx["units"] = frozenset(units) if units else None
    results = _lane_run_stages(ctx, stages, strict)
    failed = any(record["state"] == "fail" for record in results)
    return {
        **_lane_hollow_record(ctx, results),
        "schema": LANES_SCHEMA,
        "base": base,
        "merge_base": ctx["merge_base"],
        "changed_files": ctx["files"],
        "strict": strict,
        "units": sorted(ctx["units"]) if ctx["units"] else "all",
        "verdict": "FAIL" if failed else "PASS",
        "seconds": round(time.monotonic() - began, 2),
        "stages": results,
    }


def _lane_render(result: dict) -> str:
    lines = [
        f"factory check lanes: {len(result['changed_files'])} changed file(s) "
        f"since {result['base']} ({result['merge_base'][:12]})"
    ]
    for stage in result["stages"]:
        lines.append(stage["verdict"])
        for step in stage["steps"]:
            detail = step["detail"].replace("\n", "\n           ")
            lines.append(f"  {step['state']:>7}  {step['name']}: {detail}")
    if result.get("units", "all") != "all":
        lines.append(f"Selected units: {', '.join(result['units'])}")
    lines.append(f"Verdict: {result['verdict']} in {result['seconds']:.1f} s")
    if result.get("receipt"):
        lines.append(f"Receipt: {result['receipt']['path']}")
    return "\n".join(lines)


def _lane_receipt_path(root: Path, relative: str) -> Path:
    path = (root / relative).resolve()
    inside = path.is_relative_to(root) and ".git" not in path.relative_to(root).parts
    if not inside or path.suffix != ".json":
        raise ValueError("--receipt must be a .json path in the workspace, not .git")
    if path.exists():
        try:
            schema = json.loads(path.read_text(encoding="utf-8")).get("schema")
        except (OSError, ValueError, AttributeError):
            schema = None
        if schema != "factory.check-lanes.receipt.v1":
            raise ValueError(f"{relative} exists and is not a check-lanes receipt")
    return path


def _lane_write_receipt(root: Path, relative: str, result: dict) -> dict:
    from . import canonical_sha, sha256_hex

    path = _lane_receipt_path(root, relative)
    body = {
        **result,
        "schema": "factory.check-lanes.receipt.v1",
        "head": _lane_git(root, "rev-parse", "HEAD").strip(),
        "file_sha256": {
            name: sha256_hex((root / name).read_bytes())
            for name in result["changed_files"]
            if (root / name).is_file()
        },
    }
    body["sha256"] = canonical_sha(body)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"path": path.relative_to(root).as_posix(), "sha256": body["sha256"]}


def _lane_lines(text: str, newline: str) -> list[str]:
    """Split on the file's own newline only, unlike str.splitlines()."""
    lines = text.split(newline) if text else []
    return lines[:-1] if lines and lines[-1] == "" else lines


def _lane_hook_block(lines: list[str], text: str, hook: str):
    """Start and end line of a top-level block-style ``hook:`` key."""
    header = re.compile(rf"^{re.escape(hook)}\s*:\s*(#.*)?$")
    start = next((i for i, line in enumerate(lines) if header.match(line)), None)
    if start is None:
        if re.search(rf"(?m)^{re.escape(hook)}\s*:", text):
            raise ValueError(f"{hook} uses inline YAML; add the job by hand")
        return None
    later = range(start + 1, len(lines))
    end = next(
        (j for j in later if lines[j].strip() and not lines[j][0].isspace()),
        len(lines),
    )
    return start, end


def _lane_hook_insert(text: str, hook: str, name: str, command: str) -> str:
    """Add one command under ``hook.commands`` without touching other lines."""
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = _lane_lines(text, newline)
    block = _lane_hook_block(lines, text, hook)
    if block is None:
        gap = [""] if lines and lines[-1].strip() else []
        added = [f"{hook}:", "  commands:", f"    {name}:", f"      run: {command}"]
        return newline.join(lines + gap + added) + newline
    start, end = block
    body = [j for j in range(start + 1, end) if lines[j].strip()]
    depth = {j: len(lines[j]) - len(lines[j].lstrip()) for j in body}
    indent = min(depth.values(), default=2)
    commands = re.compile(rf"^ {{{indent}}}commands\s*:\s*(#.*)?$")
    at = next((j for j in body if commands.match(lines[j])), None)
    if at is None:
        pad = " " * indent
        new = [f"{pad}commands:", f"{pad * 2}{name}:", f"{pad * 3}run: {command}"]
        lines[start + 1 : start + 1] = new
    else:
        child = next((depth[j] for j in body if j > at and depth[j] > indent), None)
        child = child or indent * 2
        step = max(child - indent, 2)
        new = [f"{' ' * child}{name}:", f"{' ' * (child + step)}run: {command}"]
        lines[at + 1 : at + 1] = new
    return newline.join(lines) + newline


def _lane_hook_config(root: Path) -> Path:
    for name in _LANE_HOOK_FILES:
        if (root / name).is_file():
            return root / name
    for name in _LANE_OTHER_HOOK_FILES:
        if (root / name).is_file():
            raise ValueError(f"{name} is not YAML; add the jobs to it by hand")
    return root / _LANE_HOOK_FILES[0]


def _lane_yaml(text: str, name: str):
    import yaml

    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"{name} is not valid YAML: {exc}") from exc


def _lane_hook_merge(before: dict, original: str) -> tuple[dict, str, list[str]]:
    """Add each missing job to the parsed config and to its text."""
    import copy

    expected, text, added = copy.deepcopy(before), original, []
    for hook, name, command in _LANE_HOOKS:
        section = expected.get(hook)
        section = section if isinstance(section, dict) else {}
        commands = section.get("commands")
        commands = commands if isinstance(commands, dict) else {}
        if name in commands:
            continue
        expected[hook] = {**section, "commands": {**commands, name: {"run": command}}}
        text = _lane_hook_insert(text, hook, name, command)
        added.append(f"{hook}.{name}")
    return expected, text, added


def install_lane_hooks(root: Path) -> dict:
    """Merge the two jobs into any existing Lefthook config; never overwrite it."""
    root = Path(root).resolve()
    path = _lane_hook_config(root)
    # Bytes, not read_text: universal newlines would hide CRLF line endings.
    original = path.read_bytes().decode("utf-8") if path.is_file() else ""
    before = _lane_yaml(original, path.name) or {}
    if not isinstance(before, dict):
        raise ValueError(f"{path.name} is not a YAML mapping")
    expected, text, added = _lane_hook_merge(before, original)
    # The edit must add exactly our jobs; anything else means a layout we
    # cannot edit safely, so the file is left as it was.
    if added and _lane_yaml(text, path.name) != expected:
        raise ValueError(
            f"{path.name} could not be merged safely; add the jobs by hand"
        )
    if added:
        path.write_text(text, encoding="utf-8", newline="")
    return {
        "schema": "factory.check-hooks.v1",
        "path": path.relative_to(root).as_posix(),
        "added": added,
        "state": "UPDATED" if added else "UNCHANGED",
        "next_action": "run `lefthook install` to activate the hooks",
    }


def _lane_hooks_text(result: dict) -> str:
    text = f"{result['path']}: {result['state'].lower()}"
    text += "".join(f"\n  added {job}" for job in result["added"])
    return text + f"\nNext: {result['next_action']}"


def _lane_print(text: str, stream=None) -> None:
    """Print tool output on any console encoding instead of crashing."""
    stream = stream or sys.stdout
    encoding = getattr(stream, "encoding", None) or "utf-8"
    print(text.encode(encoding, "replace").decode(encoding), file=stream)


_LANE_UNITS = {
    "lint": ("lint", "format", "types"),
    "hollow": ("coverage", "mutation", "oracles"),
    "security": ("semgrep", "fast-checks"),
}
_LANE_CHOICES = "; ".join(f"{lane} = {','.join(u)}" for lane, u in _LANE_UNITS.items())


def _lane_names(value: object, source: str) -> set[str]:
    """Lane or unit names from a comma list or a TOML list, expanded to units."""
    names = value.split(",") if isinstance(value, str) else value
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        raise ValueError(f"{source} must list lane or unit names")
    names = [name.strip() for name in names if name.strip()]
    known = {unit for units in _LANE_UNITS.values() for unit in units}
    unknown = sorted(set(names) - known - set(_LANE_UNITS))
    if unknown:
        raise ValueError(
            f"unknown lane {','.join(unknown)!r} in {source}; "
            f"choose from {_LANE_CHOICES}"
        )
    return {unit for name in names for unit in _LANE_UNITS.get(name, (name,))}


def _lane_defaults(root: Path) -> dict:
    """The team default from factory.toml [check]: lanes and skip lists."""
    file = Path(root) / "factory.toml"
    if not file.is_file():
        return {}
    if sys.version_info >= (3, 11):
        import tomllib
    else:  # pragma: no cover - Python 3.10 ships tomli as a dependency
        import tomli as tomllib

    try:
        check = tomllib.loads(file.read_text(encoding="utf-8-sig")).get("check", {})
    except (tomllib.TOMLDecodeError, UnicodeError) as exc:
        raise ValueError(f"factory.toml is not valid TOML: {exc}") from exc
    if not isinstance(check, dict) or set(check) - {"lanes", "skip"}:
        raise ValueError("factory.toml [check] supports lanes and skip")
    return check


def _lane_selection(args: Any) -> tuple[list[str], list[str]] | None:
    """(lanes, units) to run; None means hooks only. Flags win over factory.toml."""
    if not (args.diff or args.lanes):
        return None
    defaults = _lane_defaults(Path(args.root)) if hasattr(args, "root") else {}
    picked = args.lanes or defaults.get("lanes", list(_LANE_UNITS))
    skip = getattr(args, "skip", None)
    skip = defaults.get("skip", []) if skip is None else skip
    units = _lane_names(picked, "--lanes") - _lane_names(skip, "--skip")
    if not units:
        raise ValueError(f"nothing left to run; choose from {_LANE_CHOICES}")
    lanes = [lane for lane, own in _LANE_UNITS.items() if units.intersection(own)]
    return lanes, sorted(units)


def _lane_outcome(args: Any, root: Path) -> tuple[dict | None, dict | None]:
    """Install hooks and/or run the lanes; a None result means hooks only."""
    selection = _lane_selection(args)
    if selection is None and not args.install_hooks:
        raise ValueError("give --diff, --lanes or --install-hooks")
    hooks = install_lane_hooks(root) if args.install_hooks else None
    if selection is None:
        return None, hooks
    lanes, units = selection
    full = units == sorted(u for own in _LANE_UNITS.values() for u in own)
    base = args.since or _LANE_DEFAULT_BASE
    result = run_lanes(root, base, lanes, args.strict, units=None if full else units)
    if hooks:
        result["hooks"] = hooks
    if args.receipt:
        result["receipt"] = _lane_write_receipt(root, args.receipt, result)
    return result, hooks


def _lane_output(args: Any, result: dict | None, hooks: dict | None) -> str:
    if args.json:
        return json.dumps(hooks if result is None else result, indent=2)
    if result is None:
        return _lane_hooks_text(hooks)
    text = _lane_render(result)
    return _lane_hooks_text(hooks) + "\n" + text if hooks else text


def run_check_lanes(args: Any) -> int:
    """Entry point for ``factory check --diff``, ``--lanes`` and ``--install-hooks``."""
    root = Path(args.root).resolve()
    try:
        result, hooks = _lane_outcome(args, root)
    except (OSError, ValueError, ImportError) as exc:
        message = json.dumps(
            {"schema": "factory.check-lanes.error.v1", "message": str(exc)}
        )
        _lane_print(message if args.json else f"check lanes failed: {exc}", sys.stderr)
        return 2
    _lane_print(_lane_output(args, result, hooks))
    return 0 if result is None or result["verdict"] == "PASS" else 1
