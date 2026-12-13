from __future__ import annotations

import json
import hashlib
import os
from contextlib import contextmanager
from pathlib import Path
import sys
import time

import pytest
from typing import Any

from factoryline.enterprise_ops import (
    EnterpriseOpsError,
    _execute_runner,
    evaluate_required_checks,
    evaluate_sla,
    export_evidence,
    export_otel,
    push_otel,
    initialize_workspace,
    outcome_summary,
    provision_identity,
    put_evidence,
    record_outcome,
    run_proof,
    verify_workspace,
    workspace_status,
)


def _init(tmp_path: Path) -> Path:
    initialize_workspace(tmp_path, "acme", "owner@example.com")
    return tmp_path


def test_workspace_identity_and_evidence_are_tenant_bound(tmp_path: Path):
    root = _init(tmp_path)
    provision_identity(
        root, "acme", "operator@example.com", "operator", actor="owner@example.com"
    )
    evidence = put_evidence(
        root,
        "acme",
        "operator@example.com",
        {"schema": "factory.test.v1", "tenant_id": "acme", "verdict": "PASS"},
    )
    assert evidence["marker"] == "EVIDENCE_RECORDED"
    assert evidence["eops_marker"] == "EOPS_EVIDENCE_READY"
    assert verify_workspace(root)["eops_marker"] == "EOPS_EVIDENCE_READY"
    assert verify_workspace(root)["valid"] is True
    with pytest.raises(EnterpriseOpsError, match="tenant"):
        put_evidence(
            root,
            "other",
            "operator@example.com",
            {"schema": "factory.test.v1", "tenant_id": "other"},
        )


def test_suspended_identity_is_denied_before_mutation(tmp_path: Path):
    root = _init(tmp_path)
    provision_identity(
        root,
        "acme",
        "operator@example.com",
        "operator",
        actor="owner@example.com",
        status="suspended",
    )
    with pytest.raises(EnterpriseOpsError) as error:
        put_evidence(
            root,
            "acme",
            "operator@example.com",
            {"schema": "factory.test.v1", "tenant_id": "acme"},
        )
    assert error.value.code == "E_IDENTITY_INACTIVE"
    assert verify_workspace(root)["evidence"] == 0


def test_evidence_tamper_is_detected(tmp_path: Path):
    root = _init(tmp_path)
    put_evidence(
        root,
        "acme",
        "owner@example.com",
        {"schema": "factory.test.v1", "tenant_id": "acme", "verdict": "PASS"},
    )
    db = root / ".factory" / "ops" / "evidence.db"
    import sqlite3

    with sqlite3.connect(db) as connection:
        connection.execute(
            "UPDATE evidence SET payload_json = ?",
            ('{"schema":"factory.test.v1","tenant_id":"acme","verdict":"FAIL"}',),
        )
    result = verify_workspace(root)
    assert result["marker"] == "OPS_WORKSPACE_TAMPERED"
    assert any("payload hash mismatch" in item for item in result["errors"])


def test_process_runner_requires_explicit_boundary_and_is_labelled(tmp_path: Path):
    root = _init(tmp_path)
    with pytest.raises(EnterpriseOpsError) as error:
        run_proof(root, [sys.executable, "-c", "print('ok')"], backend="process")
    assert error.value.code == "E_RUNNER_ISOLATION_REQUIRED"
    receipt = run_proof(
        root,
        [
            sys.executable,
            "-c",
            "import sys; print('out'); print('err', file=sys.stderr)",
        ],
        backend="process",
        allow_process_boundary=True,
    )
    assert receipt["marker"] == "RUNNER_NOT_ISOLATED"
    assert receipt["eops_marker"] == "EOPS_RUNNER_READY"
    assert receipt["status"] == "passed"
    assert receipt["authority"]["deploy"] is False
    assert receipt["output"] == f"out{os.linesep}\nerr{os.linesep}"
    assert receipt["output_complete"] is True
    stdout = f"out{os.linesep}".encode()
    stderr = f"err{os.linesep}".encode()
    assert receipt["process_facts"]["stdout_bytes"] == len(stdout)
    assert receipt["process_facts"]["stderr_bytes"] == len(stderr)
    assert (
        receipt["process_facts"]["stdout_sha256"] == hashlib.sha256(stdout).hexdigest()
    )
    assert (
        receipt["process_facts"]["stderr_sha256"] == hashlib.sha256(stderr).hexdigest()
    )
    assert receipt["process_facts"]["cleanup_confirmed"] is True
    assert receipt["process_facts"]["capture_cleanup_confirmed"] is True
    assert receipt["process_facts"]["capture_limit_bytes_per_stream"] == 8 * 1024 * 1024
    assert receipt["container_cleanup"] == "NOT_APPLICABLE"


def test_docker_unavailable_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    root = _init(tmp_path)
    monkeypatch.setattr("factoryline.enterprise_ops.shutil.which", lambda name: None)
    with pytest.raises(EnterpriseOpsError) as error:
        run_proof(root, ["python", "-c", "print('ok')"], backend="docker")
    assert error.value.code == "E_RUNNER_BACKEND_UNAVAILABLE"


@pytest.mark.parametrize("length,status", [(1024, "passed"), (1025, "incomplete")])
def test_proof_runner_truncated_output_cannot_pass(
    tmp_path, monkeypatch, length, status
):
    root = _init(tmp_path)
    monkeypatch.setattr(
        "factoryline.enterprise_ops._execute_runner",
        lambda *args: {
            "facts": {
                "exit_code": 0,
                "timed_out": False,
                "launch_error": False,
                "output_limit_exceeded": False,
                "cleanup_confirmed": True,
            },
            "stdout": "x" * length,
            "stderr": "",
            "capture_cleanup_confirmed": True,
            "capture_read_complete": True,
        },
    )
    receipt = run_proof(
        root,
        ["python", "-c", "pass"],
        backend="process",
        allow_process_boundary=True,
        output_limit=1024,
    )
    assert receipt["status"] == status
    assert receipt["output_truncated"] is (length > 1024)
    assert receipt["output_complete"] is (length <= 1024)


def test_process_runner_output_overflow_is_bounded_and_incomplete(tmp_path: Path):
    root = _init(tmp_path)
    command = (
        "import sys; chunk=b'x'*65536; "
        "[sys.stdout.buffer.write(chunk) for _ in range(129)]"
    )
    receipt = run_proof(
        root,
        [sys.executable, "-c", command],
        backend="process",
        allow_process_boundary=True,
        timeout_seconds=30,
    )
    facts = receipt["process_facts"]
    assert receipt["status"] == "incomplete"
    assert facts["output_limit_exceeded"] is True
    assert facts["stdout_bytes"] > facts["capture_limit_bytes_per_stream"]
    assert len(facts["stdout_sha256"]) == 64
    if not facts["cleanup_confirmed"]:
        print("process_facts=" + json.dumps(facts, sort_keys=True))
    assert facts["cleanup_confirmed"] is True, facts
    assert facts["capture_cleanup_confirmed"] is True
    assert receipt["output_complete"] is False
    assert not list((root / ".factory" / "ops").glob(".proof-capture-*"))


def test_reader_join_uses_one_cleanup_deadline_and_preserves_unknown_cleanup(
    monkeypatch,
):
    import factoryline.runtime_audit_process as runtime_process

    class Reader:
        def __init__(self, finishes_at):
            self.finishes_at = finishes_at
            self.join_timeouts = []

        def join(self, timeout):
            self.join_timeouts.append(timeout)
            if clock[0] < self.finishes_at:
                clock[0] = min(self.finishes_at, clock[0] + timeout)

        def is_alive(self):
            return clock[0] < self.finishes_at

    clock = [0.0]
    monkeypatch.setattr(runtime_process.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(runtime_process.time, "sleep", lambda duration: None)
    monkeypatch.setattr(
        runtime_process.assembly_process, "CLEANUP_TIMEOUT_SECONDS", 10.0
    )
    cleanup_calls = []
    monkeypatch.setattr(
        runtime_process, "_stop", lambda child: cleanup_calls.append(child) or True
    )
    child = object()
    readers = [Reader(5.0), Reader(11.0)]

    cleanup, closed = runtime_process._join_stream_readers(child, readers, False)

    assert cleanup is False
    assert closed is False
    assert cleanup_calls == [child]
    assert readers[0].join_timeouts == [10.0, 0.0]
    assert readers[1].join_timeouts == [5.0, 0.0]

    clock[0] = 0.0
    ready_readers = [Reader(2.0), Reader(4.0)]
    cleanup, closed = runtime_process._join_stream_readers(child, ready_readers, True)
    assert cleanup is True
    assert closed is True
    assert cleanup_calls == [child]


@contextmanager
def _ready_timeout_child(root, monkeypatch):
    """Test output retention after readiness; startup deadline is tested separately."""
    from factoryline import runtime_audit_process as runtime_process

    ready = root / "child-ready"
    argv = [
        sys.executable,
        "-I",
        "-S",
        "-c",
        "import time; from pathlib import Path; print('started', flush=True); "
        f"Path({str(ready)!r}).write_text('ready'); time.sleep(30)",
    ]
    environment = os.environ.copy()
    child = runtime_process._launch(argv, root, environment)
    unit = runtime_process._cleanup_unit(child)
    handed_off = False
    try:
        readiness_deadline = time.monotonic() + 10
        while not ready.exists() and child.poll() is None:
            assert time.monotonic() < readiness_deadline, "fixture child never ready"
            time.sleep(0.01)
        assert ready.exists() and child.poll() is None

        def handoff(actual, cwd, env):
            nonlocal handed_off
            assert actual == argv and cwd == root and env == environment
            assert not handed_off and child.poll() is None
            handed_off = True
            return child

        with monkeypatch.context() as launch_patch:
            launch_patch.setattr(runtime_process, "_launch", handoff)
            yield argv
        assert handed_off
    finally:
        # Restore the launch surface before cleaning the real owned process.
        try:
            try:
                if child.poll() is None:
                    runtime_process._stop(child)
            finally:
                child.wait(timeout=10)
        finally:
            try:
                try:
                    if child.stdout is not None:
                        child.stdout.close()
                finally:
                    if child.stderr is not None:
                        child.stderr.close()
            finally:
                if unit is not None:
                    unit.close()


def test_process_runner_timeout_is_not_a_pass(tmp_path: Path, monkeypatch):
    root = _init(tmp_path)
    with _ready_timeout_child(root, monkeypatch) as argv:
        receipt = run_proof(
            root,
            argv,
            backend="process",
            allow_process_boundary=True,
            timeout_seconds=1,
        )
    assert receipt["status"] == "timeout"
    assert receipt["process_facts"]["timed_out"] is True
    assert receipt["process_facts"]["cleanup_confirmed"] is True
    assert receipt["output"].startswith("started")
    assert receipt["output_complete"] is False


def test_bounded_runner_delivers_binary_stdin_and_closes_it(tmp_path):
    from factoryline.runtime_audit_process import run_bounded_command

    payload = b"first\x00second\x00"
    target = tmp_path / "stdout.bin"
    facts = run_bounded_command(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())",
        ],
        tmp_path,
        10,
        tmp_path,
        stdout_path=target,
        stdin_data=payload,
    )
    assert target.read_bytes() == payload
    assert (facts["exit_code"], facts["cleanup_confirmed"]) == (0, True)


def test_bounded_runner_refuses_oversized_stdin_before_capture(tmp_path, monkeypatch):
    from factoryline import runtime_audit_process

    monkeypatch.setattr(runtime_audit_process, "MAX_OUTPUT", 8)
    target = tmp_path / "stdout.bin"
    with pytest.raises(
        runtime_audit_process.RuntimeAuditError,
        match="E_NATIVE_BUDGET.*command input exceeds byte budget",
    ):
        runtime_audit_process.run_bounded_command(
            [sys.executable, "-c", "pass"],
            tmp_path,
            10,
            tmp_path,
            stdout_path=target,
            stdin_data=b"oversized input",
        )
    assert not target.exists()


def test_process_runner_deadline_is_established_before_launch(tmp_path, monkeypatch):
    """A slow unprepared launch consumes the signed wall deadline."""
    from factoryline import enterprise_ops as ops
    from types import SimpleNamespace

    root = _init(tmp_path)
    clock = [100.0]
    child = SimpleNamespace(poll=lambda: 0, stdout=None, stderr=None)
    argv = [sys.executable, "-c", "pass"]
    monkeypatch.setattr(ops.time, "monotonic", lambda: clock[0])

    def delayed_launch(actual, cwd, environment):
        assert actual == argv and cwd == root and environment == os.environ.copy()
        clock[0] = 102.0
        return child

    def observe_deadline(
        actual, facts, timeout, deadline, started, stdout, stderr, cancel
    ):
        assert actual is child and timeout == 1 and cancel is None
        assert deadline == 101.0 and started == 102.0
        assert deadline < started
        stdout.close()
        stderr.close()
        return {**facts, "timed_out": True, "cleanup_confirmed": True}

    monkeypatch.setattr(ops._runtime_process, "_launch", delayed_launch)
    monkeypatch.setattr(ops._runtime_process, "_run_child_bounded", observe_deadline)
    execution = ops._execute_runner(argv, root, timeout_seconds=1)
    assert execution["facts"]["timed_out"] is True
    assert execution["capture_cleanup_confirmed"] is True


@pytest.mark.parametrize(
    "fact_changes,cleanup,read_complete,expected",
    [
        ({"output_limit_exceeded": True}, True, True, "incomplete"),
        ({"output_limit_exceeded": True, "exit_code": 120}, True, True, "incomplete"),
        ({"cleanup_confirmed": False}, True, True, "incomplete"),
        ({}, False, True, "incomplete"),
        ({}, True, False, "incomplete"),
    ],
)
def test_runner_terminal_facts_gate_green_status(
    tmp_path, monkeypatch, fact_changes, cleanup, read_complete, expected
):
    root = _init(tmp_path)
    facts = {
        "exit_code": 0,
        "timed_out": False,
        "launch_error": False,
        "output_limit_exceeded": False,
        "cleanup_confirmed": True,
    }
    facts.update(fact_changes)
    monkeypatch.setattr(
        "factoryline.enterprise_ops._execute_runner",
        lambda *args: {
            "facts": facts,
            "stdout": "ok\n",
            "stderr": "",
            "capture_cleanup_confirmed": cleanup,
            "capture_read_complete": read_complete,
        },
    )
    receipt = run_proof(
        root,
        [sys.executable, "-c", "pass"],
        backend="process",
        allow_process_boundary=True,
    )
    assert receipt["status"] == expected


def test_aborted_docker_cli_does_not_claim_container_cleanup(tmp_path, monkeypatch):
    root = _init(tmp_path)
    monkeypatch.setattr(
        "factoryline.enterprise_ops._runner_argv",
        lambda *args: (
            ["docker", "run", "--rm", "image", "command"],
            {"backend": "docker", "isolation": "container"},
        ),
    )
    monkeypatch.setattr(
        "factoryline.enterprise_ops._execute_runner",
        lambda *args: {
            "facts": {
                "exit_code": 0,
                "timed_out": True,
                "launch_error": False,
                "output_limit_exceeded": False,
                "cleanup_confirmed": True,
            },
            "stdout": "",
            "stderr": "",
            "capture_cleanup_confirmed": True,
            "capture_read_complete": True,
        },
    )
    receipt = run_proof(
        root,
        ["command"],
        backend="docker",
        timeout_seconds=1,
    )
    assert receipt["status"] == "timeout"
    assert receipt["container_cleanup"] == "NOT_INDEPENDENTLY_VERIFIED"


def test_spawn_error_does_not_disclose_absolute_path(tmp_path: Path):
    root = _init(tmp_path)
    missing = tmp_path / "missing-proof-executable.exe"
    with pytest.raises(EnterpriseOpsError) as error:
        run_proof(
            root,
            [str(missing)],
            backend="process",
            allow_process_boundary=True,
        )
    assert error.value.code == "E_RUNNER_EXECUTION"
    assert str(tmp_path) not in str(error.value)


def test_runner_rejects_capture_root_symlink_before_creating_outside(
    tmp_path: Path,
):
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    try:
        (workspace / ".factory").symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlinks are unavailable: {exc}")

    with pytest.raises(EnterpriseOpsError) as error:
        _execute_runner([sys.executable, "-c", "pass"], workspace, 1)

    assert error.value.code == "E_RUNNER_CAPTURE"
    assert not (outside / "ops").exists()


def test_required_checks_reject_truncated_passed_receipt(tmp_path):
    root = _init(tmp_path)
    (root / "src.py").write_text("value = 1\n")
    receipt = root / "proof.json"
    receipt.write_text(
        json.dumps(
            {
                "status": "passed",
                "output_truncated": True,
                "changed_paths": ["src.py"],
            }
        )
    )
    result = evaluate_required_checks(root, ["src.py"], proof_receipts=["proof.json"])
    assert result["decision"] == "REVIEW_REQUIRED"
    assert result["missing"] == ["src.py"]


def test_required_checks_report_missing_and_ready(tmp_path: Path):
    root = _init(tmp_path)
    changed = root / "src.py"
    changed.write_text("print('x')", encoding="utf-8")
    missing = evaluate_required_checks(root, ["src.py"])
    assert missing["decision"] == "REVIEW_REQUIRED"
    assert missing["eops_marker"] == "EOPS_CHECK_READY"
    receipt = root / "receipt.json"
    receipt.write_text(
        json.dumps(
            {
                "verified": True,
                "changed_paths": ["src.py"],
                "created_at": "2999-01-01T00:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    ready = evaluate_required_checks(root, ["src.py"], proof_receipts=[str(receipt)])
    assert ready["decision"] == "READY_FOR_HUMAN_REVIEW"
    assert ready["authority"]["merge"] is False


def test_outcomes_are_hash_linked_and_otel_export_is_metadata_only(tmp_path: Path):
    root = _init(tmp_path)
    record_outcome(
        root,
        "acme",
        "owner@example.com",
        service="api",
        environment="prod",
        result="deployed",
        duration_ms=42,
        deployed=True,
    )
    record_outcome(
        root,
        "acme",
        "owner@example.com",
        service="api",
        environment="prod",
        result="rolled_back",
        duration_ms=12,
        rollback=True,
    )
    summary = outcome_summary(root)
    assert summary["integrity"]["valid"] is True
    assert summary["deployments"] == 1
    assert summary["rollbacks"] == 1
    assert (
        record_outcome(
            root,
            "acme",
            "owner@example.com",
            service="api",
            environment="prod",
            result="success",
            duration_ms=1,
        )["eops_marker"]
        == "EOPS_OUTCOME_READY"
    )
    exported = export_otel(root, root / "otel.json")
    assert exported["events"] == 3
    assert "prompts" in exported["disclosure"]


def _one_outcome_root(tmp_path: Path) -> Path:
    root = _init(tmp_path)
    record_outcome(
        root,
        "acme",
        "owner@example.com",
        service="api",
        environment="prod",
        result="deployed",
        duration_ms=42,
        deployed=True,
    )
    return root


def _loopback_collector(received: list, reply: bytes = b"") -> Any:
    import http.server

    class Collector(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append((self.path, json.loads(body)))
            self.send_response(200)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            return None

    return http.server.HTTPServer(("127.0.0.1", 0), Collector)


def test_otel_push_posts_only_resource_spans_to_v1_traces(tmp_path: Path):
    import threading

    root, received = _one_outcome_root(tmp_path), []
    server = _loopback_collector(received)
    thread = threading.Thread(target=server.handle_request)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}"
    pushed = push_otel(root, root / "otel.json", url)
    thread.join(5)
    server.server_close()
    assert (pushed["marker"], pushed["status"]) == ("OTEL_EXPORT_PUSHED", 200)
    assert [(path, set(body)) for path, body in received] == [
        ("/v1/traces", {"resourceSpans"})
    ]


def _push_once(root: Path, reply: bytes = b"") -> tuple[Any, list]:
    import threading

    received: list = []
    server = _loopback_collector(received, reply)
    thread = threading.Thread(target=server.handle_request)
    thread.start()
    try:
        return push_otel(
            root, root / "otel.json", f"http://127.0.0.1:{server.server_port}"
        ), received
    finally:
        thread.join(5)
        server.server_close()


def test_otel_push_to_loopback_ignores_an_environment_proxy(tmp_path, monkeypatch):
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    pushed, received = _push_once(_one_outcome_root(tmp_path))
    assert pushed["status"] == 200 and len(received) == 1


def test_otel_push_fails_when_the_collector_rejects_spans(tmp_path: Path):
    from factoryline.enterprise_ops import _otlp_rejected_spans

    reply = json.dumps({"partialSuccess": {"rejectedSpans": "1"}}).encode()
    with pytest.raises(EnterpriseOpsError) as error:
        _push_once(_one_outcome_root(tmp_path), reply)
    assert error.value.code == "E_OTEL_PUSH_FAILED"
    assert (_otlp_rejected_spans(b""), _otlp_rejected_spans(b"not json")) == (0, 0)


def test_otel_spans_carry_otlp_ids_and_end_time(tmp_path: Path):
    root = _one_outcome_root(tmp_path)
    exported = export_otel(root, root / "otel.json")
    span = exported["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    assert (len(span["traceId"]), len(span["spanId"])) == (32, 16)
    assert span["endTimeUnixNano"] - span["startTimeUnixNano"] == 42_000_000
    assert (span["kind"], span["status"]["code"]) == (1, 1)  # OTLP/JSON integer enums


def test_otel_push_fails_instead_of_following_a_redirect(tmp_path: Path):
    import http.server
    import threading

    from factoryline.enterprise_ops import _RefuseRedirect

    class Redirector(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/elsewhere")
            self.end_headers()

        def log_message(self, *args):
            return None

    root = _one_outcome_root(tmp_path)
    server = http.server.HTTPServer(("127.0.0.1", 0), Redirector)
    thread = threading.Thread(target=server.handle_request)
    thread.start()
    with pytest.raises(EnterpriseOpsError) as error:
        push_otel(root, root / "otel.json", f"http://127.0.0.1:{server.server_port}")
    thread.join(5)
    server.server_close()
    assert error.value.code == "E_OTEL_PUSH_FAILED"
    assert _RefuseRedirect().redirect_request(None, None, 302, "", {}, "x") is None


def test_otlp_traces_url_appends_the_traces_path_once():
    from factoryline.enterprise_ops import _otlp_endpoint_parts, _otlp_traces_url

    assert (
        _otlp_endpoint_parts("https://collector.example.com").hostname
        == "collector.example.com"
    )

    base = "https://collector.example.com:4318"
    assert _otlp_traces_url(base + "/") == base + "/v1/traces"
    assert _otlp_traces_url(base + "/v1/traces") == base + "/v1/traces"


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://collector.example.com",
        "https://user:pw@collector.example.com",
        "https://collector.example.com/?token=x",
        "https:///v1/traces",
        "https://[::1/v1/traces",
    ],
)
def test_otel_push_rejects_unsafe_endpoints(tmp_path: Path, endpoint: str):
    root = _one_outcome_root(tmp_path)
    with pytest.raises(EnterpriseOpsError) as error:
        push_otel(root, root / "otel.json", endpoint)
    assert error.value.code == "E_OTEL_ENDPOINT_INVALID"


def test_sla_requires_all_seven_explicit_gates(tmp_path: Path):
    root = _init(tmp_path)
    proposed = evaluate_sla(root)
    assert proposed["status"] == "PROPOSED"
    assert proposed["eops_marker"] == "EOPS_SLA_READY"
    assert len(proposed["missing_gates"]) == 7
    manifest = {
        "gates": {
            name: {"verified": True, "evidence": f"receipt-{name}"}
            for name in proposed["gates"]
        }
    }
    manifest["gates"]["signed_acceptance"]["signature_sha256"] = "a" * 64
    path = tmp_path / "sla.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    ready = evaluate_sla(root, path)
    assert ready["status"] == "READY_FOR_CONTRACT"
    assert ready["active"] is False


def test_export_and_status_keep_authority_explicit(tmp_path: Path):
    root = _init(tmp_path)
    output = export_evidence(root, tmp_path / "evidence-export.json")
    assert output["marker"] == "OPS_EXPORT_WRITTEN"
    status = workspace_status(root)
    assert status["marker"] == "OPS_STATUS_READY"
    assert status["eops_marker"] == "EOPS_GOLDEN_READY"
    assert set(status["markers"]) == {
        "EOPS_EVIDENCE_READY",
        "EOPS_IDENTITY_READY",
        "EOPS_RUNNER_READY",
        "EOPS_CHECK_READY",
        "EOPS_OUTCOME_READY",
        "EOPS_SLA_READY",
        "EOPS_GOLDEN_READY",
    }
    assert status["checks"]["decision"] == "NOT_EVALUATED"
    assert status["authority"]["merge"] is False
    assert status["authority"]["sla_activation"] is False


# ---------------------------------------------------------------------------
# Entitlement webhook hardening (ordering, deletion-wins, sub-scoped revoke,
# trust-root pinning) — review-driven regression coverage.
# ---------------------------------------------------------------------------


def _state(tmp_path):
    from factoryline.cli_enterprise import ServiceState

    st = ServiceState(tmp_path / "state.json")
    st.load()
    return st


def _env(envelope_id: str = "e1"):
    return {
        "schema": "factory.commercial.entitlement.v1",
        "entitlement_id": envelope_id,
        "payload": {},
        "signatures": [],
    }


def test_late_active_after_deletion_never_restores(tmp_path):
    st = _state(tmp_path)
    # deletion at t=200
    r = st.apply_subscription_event(
        subscription_id="sub_A", created=200, customer_id="cus_1", kind="deleted"
    )
    assert r["applied"] is True
    # late ACTIVE update created at t=100 arrives after: must be refused
    r = st.apply_subscription_event(
        subscription_id="sub_A",
        created=100,
        customer_id="cus_1",
        kind="active",
        envelope=_env(),
    )
    assert r["applied"] is False and r["reason"] == "deletion_wins"
    assert st.entitlement_for("cus_1") is None


def test_stale_replay_of_older_active_is_ignored(tmp_path):
    st = _state(tmp_path)
    assert st.apply_subscription_event(
        subscription_id="sub_A",
        created=100,
        customer_id="cus_1",
        kind="active",
        envelope=_env("v1"),
    )["applied"]
    # replay of an older event must not overwrite newer state
    r = st.apply_subscription_event(
        subscription_id="sub_A",
        created=50,
        customer_id="cus_1",
        kind="active",
        envelope=_env("v0"),
    )
    assert r["applied"] is False and r["reason"] == "stale_event"
    assert st.entitlement_for("cus_1")["entitlement_id"] == "v1"


def test_newer_active_after_deletion_restores(tmp_path):
    st = _state(tmp_path)
    st.apply_subscription_event(
        subscription_id="sub_A", created=200, customer_id="cus_1", kind="deleted"
    )
    r = st.apply_subscription_event(
        subscription_id="sub_A",
        created=300,
        customer_id="cus_1",
        kind="active",
        envelope=_env("v2"),
    )
    assert r["applied"] is True
    assert st.entitlement_for("cus_1")["entitlement_id"] == "v2"


def test_revocation_is_subscription_scoped_not_customer(tmp_path):
    st = _state(tmp_path)
    st.apply_subscription_event(
        subscription_id="sub_A",
        created=10,
        customer_id="cus_1",
        kind="active",
        envelope=_env("A"),
    )
    st.apply_subscription_event(
        subscription_id="sub_B",
        created=11,
        customer_id="cus_1",
        kind="active",
        envelope=_env("B"),
    )
    # deleting sub A must NOT revoke the still-active sub B
    r = st.apply_subscription_event(
        subscription_id="sub_A", created=12, customer_id="cus_1", kind="deleted"
    )
    assert r["applied"] is True
    active = st.entitlement_for("cus_1")
    assert active is not None and active["entitlement_id"] == "B"


def test_service_state_helpers_persist_subject_and_entitlement_lifecycle(tmp_path):
    st = _state(tmp_path)
    st.record_subject(customer_id="cus_1", subject="owner@example.test")
    envelope = _env("active")
    st.store_entitlement(
        customer_id="cus_1", subscription_id="sub_1", envelope=envelope
    )
    assert st.subject_for("cus_1") == "owner@example.test"
    assert st.active_entitlements_for("cus_1") == envelope

    st.apply_subscription_event(
        subscription_id="sub_1",
        created=100,
        customer_id="cus_1",
        kind="active",
        envelope=envelope,
    )
    assert st.subscription_state("sub_1")["last_event_created"] == 100
    assert st.is_stale_subscription_event("sub_1", 100)
    assert not st.is_stale_subscription_event("sub_1", 101)

    st.store_entitlement(customer_id="cus_legacy", envelope=_env("legacy"))
    assert st.revoke_entitlement(customer_id="cus_legacy")
    assert not st.revoke_entitlement(customer_id="cus_missing")
    assert st.entitlement_for("cus_legacy") is None

    reloaded = _state(tmp_path)
    assert reloaded.subject_for("cus_1") == "owner@example.test"
    assert reloaded.active_entitlements_for("cus_1") == envelope


def test_cli_enterprise_service_delegates_to_http_server(monkeypatch):
    from types import SimpleNamespace

    from factoryline import cli_enterprise, entitlement_http_server

    config = SimpleNamespace(host="127.0.0.1", port=0)
    received = []
    monkeypatch.setattr(
        entitlement_http_server, "run_service", lambda value: received.append(value)
    )

    cli_enterprise.run_service(config)

    assert received == [config]


def test_entitlement_http_server_closes_after_keyboard_interrupt(monkeypatch):
    from types import SimpleNamespace

    from factoryline import entitlement_http_server

    instances = []

    class InterruptedServer:
        def __init__(self, config):
            self.config = config
            self.closed = False
            instances.append(self)

        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            self.closed = True

    monkeypatch.setattr(
        entitlement_http_server, "EntitlementHTTPServer", InterruptedServer
    )
    entitlement_http_server.run_service(SimpleNamespace(host="127.0.0.1", port=0))

    assert len(instances) == 1
    assert instances[0].closed


def test_scan_home_and_scan_workflow_id_are_stable_and_scope_aware(tmp_path):
    from factoryline.enterprise_enforcement import scan_home, scan_workflow_id

    root = tmp_path / "workspace"
    expected_home = tmp_path / "commercial" / "scans"
    assert scan_home(tmp_path / "commercial") == expected_home

    identity = scan_workflow_id(root=root, staged=True, deep=False, period="2026-12")
    assert identity == scan_workflow_id(
        root=root, staged=True, deep=False, period="2026-12"
    )
    assert identity != scan_workflow_id(
        root=root, staged=False, deep=False, period="2026-12"
    )
    assert identity != scan_workflow_id(
        root=root, staged=True, deep=True, period="2026-12"
    )
    assert identity != scan_workflow_id(
        root=root, staged=True, deep=False, period="2027-01"
    )


def test_concurrent_out_of_order_delivery_keeps_deletion_wins(tmp_path):
    import threading

    st = _state(tmp_path)
    results = []

    def deliver(kind, created):
        results.append(
            st.apply_subscription_event(
                subscription_id="sub_A",
                created=created,
                customer_id="cus_1",
                kind=kind,
                envelope=_env(f"v{created}") if kind == "active" else None,
            )
        )

    threads = [
        threading.Thread(target=deliver, args=("deleted", 200)),
        threading.Thread(target=deliver, args=("active", 100)),
        threading.Thread(target=deliver, args=("active", 150)),
        threading.Thread(target=deliver, args=("active", 120)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # regardless of arrival order, the t=200 deletion wins over all older actives
    assert st.entitlement_for("cus_1") is None
    applied_active = [
        r
        for r in results
        if r.get("applied") and r.get("reason") == "entitlement_stored"
    ]
    # no older active may survive the tombstone
    for _ in applied_active:
        assert st.entitlement_for("cus_1") is None


def test_import_entitlement_rejects_unpinned_trust_root(tmp_path, monkeypatch):
    import json

    from factoryline.enterprise_receipts import (
        CommercialEntitlementError,
        import_entitlement,
    )

    envelope = tmp_path / "env.json"
    root = tmp_path / "root.json"
    envelope.write_text(json.dumps({"x": 1}), encoding="utf-8")
    root.write_text(json.dumps({"keys": []}), encoding="utf-8")

    # An unrecognized root must fail even without any environment settings.
    monkeypatch.delenv("FACTORY_COMMERCIAL_ALLOW_UNPINNED", raising=False)
    monkeypatch.delenv("FACTORY_COMMERCIAL_TRUST_PIN", raising=False)
    try:
        import_entitlement(envelope, trust_root_path=root, home=tmp_path / "h")
        raise AssertionError("expected E_TRUST_ROOT_UNPINNED")
    except CommercialEntitlementError as exc:
        assert exc.code == "E_TRUST_ROOT_UNPINNED"

    # a supplied root != pin must be rejected even with a pin configured
    monkeypatch.setenv("FACTORY_COMMERCIAL_TRUST_PIN", "0" * 64)
    try:
        import_entitlement(envelope, trust_root_path=root, home=tmp_path / "h")
        raise AssertionError("expected E_TRUST_ROOT_UNPINNED for mismatch")
    except CommercialEntitlementError as exc:
        assert exc.code == "E_TRUST_ROOT_UNPINNED"


def test_precommit_hook_uses_staged_unmetered_scan():
    from factoryline.cli_first_lap import _precommit_configuration

    config = _precommit_configuration()
    assert "factory scan --staged --sarif" in config
    assert "--static-only" not in config


def test_subject_matching_is_case_and_space_insensitive():
    from factoryline.enterprise_receipts import subject_matches

    assert subject_matches("User@Example.COM ", "user@example.com")
    assert subject_matches("user@example.com", " USER@example.com")
    assert not subject_matches("a@example.com", "b@example.com")


def test_expired_entitlement_is_diagnosed_separately(tmp_path):
    from datetime import datetime, timedelta, timezone

    from factoryline import enterprise_receipts as er

    now = datetime.now(timezone.utc)
    ent = er.Entitlement(
        entitlement_id="ent-1",
        subject="a@example.com",
        product=er.PRODUCT,
        version_min="0.0.0",
        version_max="99.99.99",
        seats=1,
        not_before=now - timedelta(days=40),
        not_after=now - timedelta(days=1),
        payload_sha256="x",
    )
    found = er.expired_entitlement_for(
        [ent], subject="A@example.com ", product=er.PRODUCT, version="0.52.4"
    )
    assert found is not None
    covering = er.covering_entitlement(
        [ent], subject="a@example.com", product=er.PRODUCT, version="0.52.4", now=now
    )
    assert covering is None
