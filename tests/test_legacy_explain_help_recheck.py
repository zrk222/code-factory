"""TDD & negative-control tests for historical `factory scan --explain` help misclassification."""

from __future__ import annotations

import json
from pathlib import Path
import sys

from factoryline import SCAN_LEGEND
from factoryline import cli_studio, ide_playbook, live_activity as live


def _make_legacy_explain_row(
    root: Path,
    *,
    host: str = "codex",
    argv: list[str] | None = None,
    **overrides,
) -> dict:
    args = ["scan", "--explain"] if argv is None else argv
    target = live.compat_sha(live.retry_target(root, "factory", "scan", args))
    row = {
        "schema": live.OPERATION_SCHEMA,
        "brick": "factory",
        "action": "scan",
        "host": host,
        "status": "finished",
        "started_at": "2025-12-21T12:00:22.203111+00:00",
        "target_sha256": target,
        "heartbeat_at": "2025-12-21T12:00:22.360276+00:00",
        "elapsed_ms": 156,
        "exit_code": 0,
        "verdict": "INCOMPLETE",
    }
    row.update(overrides)
    return row


def test_legacy_scan_explain_is_legacy_explain_row_rejects_ambiguous_identity(tmp_path):
    from factoryline.proof_delta_telemetry import is_legacy_explain_row

    row = _make_legacy_explain_row(tmp_path)
    assert is_legacy_explain_row(row, tmp_path)
    for patch in ({"exit_code": False}, {"host": "  "}, {"exit_code": 0.0}):
        assert not is_legacy_explain_row({**row, **patch}, tmp_path)


def _patch_explain_runner(
    monkeypatch, *, stdout: str = SCAN_LEGEND + "\n", rc: int = 0
):
    code = (
        "import sys; sys.stdout.reconfigure(encoding='utf-8'); "
        f"sys.stdout.write({stdout!r}); sys.exit({rc})"
    )
    monkeypatch.setattr(
        cli_studio, "_live_argv", lambda brick, arguments: [sys.executable, "-c", code]
    )


def _clear_live_caches() -> None:
    live._display_operation.cache_clear()
    with live._WORKSPACE_OPS_LOCK:
        live._WORKSPACE_OPS_CACHE.clear()


def test_legacy_scan_explain_recheck_retires_open_failure_and_keeps_visible_as_help(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("FACTORY_LIVE_HOST", "codex")
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    root = tmp_path.resolve()
    directory = live.live_directory(root, create=True)
    op_path = (
        directory
        / "operation-01797854422203111400-00000edb450e64cc-713248f6854a433e8eb944e2ca213335.json"
    )
    legacy_row = _make_legacy_explain_row(root)
    live.write_live_record(op_path, legacy_row)
    original_bytes = op_path.read_bytes()

    _clear_live_caches()
    before = ide_playbook._first_open(live, root)
    assert before is not None
    assert "ended INCOMPLETE" in before[1]

    _patch_explain_runner(monkeypatch)
    rc = cli_studio._run_live_operation(
        root, directory, ["factory", "scan", "--explain"], "codex"
    )
    assert rc == 0

    # Original historical operation file MUST remain byte-for-byte untouched
    assert op_path.read_bytes() == original_bytes

    rechecks = list(directory.glob("recheck-*.json"))
    assert len(rechecks) == 1
    recheck_doc = json.loads(rechecks[0].read_text(encoding="utf-8"))
    assert recheck_doc["schema"] == "factory.live-recheck.v1"
    assert recheck_doc["scope"] == "help-explain"
    assert recheck_doc["command"] == ["scan", "--explain"]
    assert recheck_doc["release_approval"] is False
    assert recheck_doc["target_sha256"] == legacy_row["target_sha256"]

    _clear_live_caches()
    assert ide_playbook._first_open(live, root) is None

    events, _ = live._workspace_operations(
        root, strict=True, locate=lambda _: directory
    )
    legacy_views = [
        e for e in events if e.get("started_at") == legacy_row["started_at"]
    ]
    assert len(legacy_views) == 1
    view = legacy_views[0]
    assert view["action"] == "help"
    assert view["legacy_action"] == "scan"
    assert view.get("verdict") is None
    assert view["rechecked_scope"] == "help-explain"
    assert view["release_approval"] is False

    # Confirm no success stamp or approval in command activity or pulse color
    activity = live._command_activity(events)
    assert view.get("history_only") is True
    assert view.get("resolved") is False
    assert view.get("verdict") != "PASS"
    assert activity["latest_by_brick"].get("factory") is not view
    assert live._pulse_color(op_path, view) == "unknown"


def test_legacy_scan_explain_negative_controls_fail_closed_and_stay_open(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("FACTORY_LIVE_HOST", "codex")
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    _patch_explain_runner(monkeypatch)

    cases = [
        ("with_receipt", {"receipt_sha256": "a" * 64}),
        ("with_zero_observations", {"observations": 0}),
        ("with_findings", {"observations": 3}),
        ("with_deadline", {"deadline": {"budget_seconds": 90}}),
        ("with_policy_gaps", {"policy_gaps": {"tool_cache": 1}}),
        ("with_extra_field", {"unexpected_flag": True}),
        ("nonzero_exit", {"exit_code": 2}),
        ("block_verdict", {"verdict": "BLOCK"}),
        ("interrupted_status", {"status": "interrupted"}),
        ("different_host", {"host": "claude"}),
        ("other_scan_target", {"argv": ["scan", "--root", "."]}),
        ("explain_dot_scan", {"argv": ["scan", ".", "--explain"]}),
        ("explain_static_only", {"argv": ["scan", "--explain", "--static-only"]}),
        (
            "explain_json_real_scan",
            {
                "argv": ["scan", "--explain", "--json"],
                "receipt_sha256": "b" * 64,
                "observations": 0,
            },
        ),
    ]
    for name, overrides in cases:
        ws = (tmp_path / name).resolve()
        ws.mkdir()
        directory = live.live_directory(ws, create=True)
        argv = overrides.pop("argv", None)
        row = _make_legacy_explain_row(ws, argv=argv, **overrides)
        op_path = directory / "operation-0001.json"
        live.write_live_record(op_path, row)

        rc = cli_studio._run_live_operation(
            ws, directory, ["factory", "scan", "--explain"], "codex"
        )
        assert rc == 0
        assert not list(directory.glob("recheck-*.json")), (
            f"{name} must not bind recheck"
        )

        _clear_live_caches()
        found = ide_playbook._first_open(live, ws)
        assert found is not None, f"{name} must remain an open failure"


def test_legacy_scan_explain_rejects_failed_or_wrong_output_rerun(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("FACTORY_LIVE_HOST", "codex")
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    for label, stdout, rc_out in (
        ("nonzero_rc", SCAN_LEGEND + "\n", 1),
        ("wrong_stdout", "not the scan legend\n", 0),
        ("empty_stdout", "", 0),
    ):
        ws = (tmp_path / label).resolve()
        ws.mkdir()
        directory = live.live_directory(ws, create=True)
        live.write_live_record(
            directory / "operation-0001.json", _make_legacy_explain_row(ws)
        )
        _patch_explain_runner(monkeypatch, stdout=stdout, rc=rc_out)

        rc = cli_studio._run_live_operation(
            ws, directory, ["factory", "scan", "--explain"], "codex"
        )
        assert rc == rc_out
        assert not list(directory.glob("recheck-*.json")), (
            f"{label} must not write recheck"
        )
        _clear_live_caches()
        assert ide_playbook._first_open(live, ws) is not None


def test_legacy_scan_explain_rejects_forged_tampered_or_cross_workspace_recheck(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("FACTORY_LIVE_HOST", "codex")
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    _patch_explain_runner(monkeypatch)

    # First produce a legitimate recheck in ws_a
    ws_a = (tmp_path / "ws_a").resolve()
    ws_a.mkdir()
    dir_a = live.live_directory(ws_a, create=True)
    op_a = dir_a / "operation-0001.json"
    row_a = _make_legacy_explain_row(ws_a)
    live.write_live_record(op_a, row_a)
    assert (
        cli_studio._run_live_operation(
            ws_a, dir_a, ["factory", "scan", "--explain"], "codex"
        )
        == 0
    )
    recheck_a = next(dir_a.glob("recheck-*.json"))
    valid_doc = json.loads(recheck_a.read_text(encoding="utf-8"))
    rerun_file_a = dir_a / valid_doc["rerun_file"]
    assert rerun_file_a.is_file()

    # 1. Calling _rechecked_scope without workspace root/loader must fail closed
    assert live._rechecked_scope(row_a, lambda _: valid_doc) == {}

    # 2. Cross-workspace copy of recheck sidecar must fail closed in ws_b
    ws_b = (tmp_path / "ws_b").resolve()
    ws_b.mkdir()
    dir_b = live.live_directory(ws_b, create=True)
    row_b = _make_legacy_explain_row(ws_b)
    live.write_live_record(dir_b / "operation-0001.json", row_b)
    live.write_live_record(
        dir_b / f"recheck-{live._recheck_key(row_b)}.json", valid_doc
    )
    live.write_live_record(
        dir_b / valid_doc["rerun_file"],
        json.loads(rerun_file_a.read_text(encoding="utf-8")),
    )
    _clear_live_caches()
    assert ide_playbook._first_open(live, ws_b) is not None

    # 3. Missing referenced rerun operation file must fail closed
    rerun_backup = rerun_file_a.read_bytes()
    rerun_file_a.unlink()
    _clear_live_caches()
    assert ide_playbook._first_open(live, ws_a) is not None

    # 4. Rerun file pointing to unrelated `factory --help` (no target_sha256) must fail closed
    unrelated = json.loads(rerun_backup.decode("utf-8"))
    unrelated.pop("target_sha256", None)
    live.write_live_record(rerun_file_a, unrelated)
    _clear_live_caches()
    assert ide_playbook._first_open(live, ws_a) is not None

    # 5. Rerun file older than historical event must fail closed
    older = json.loads(rerun_backup.decode("utf-8"))
    older["started_at"] = "2024-01-01T00:00:00+00:00"
    older["heartbeat_at"] = "2024-01-01T00:00:01+00:00"
    live.write_live_record(rerun_file_a, older)
    _clear_live_caches()
    assert ide_playbook._first_open(live, ws_a) is not None

    # 6. Restore rerun file, tamper release_approval=True (even re-hashed) -> must fail closed
    rerun_file_a.write_bytes(rerun_backup)
    tampered = dict(valid_doc)
    tampered.pop("receipt_sha256", None)
    tampered["release_approval"] = True
    tampered["receipt_sha256"] = live.compat_sha(tampered)
    live.write_live_record(recheck_a, tampered)
    _clear_live_caches()
    assert ide_playbook._first_open(live, ws_a) is not None

    # 7. Path traversal in rerun_file -> must fail closed
    trav = dict(valid_doc)
    trav.pop("receipt_sha256", None)
    trav["rerun_file"] = "../escape.json"
    trav["receipt_sha256"] = live.compat_sha(trav)
    live.write_live_record(recheck_a, trav)
    _clear_live_caches()
    assert ide_playbook._first_open(live, ws_a) is not None

    # 8. Restore valid sidecar -> cleanly retired again
    live.write_live_record(recheck_a, valid_doc)
    _clear_live_caches()
    assert ide_playbook._first_open(live, ws_a) is None


def test_legacy_scan_explain_real_bootstrap_subprocess_and_nonliteral_command_rejected(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("FACTORY_LIVE_HOST", "codex")
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    engine_root = str(Path(__file__).resolve().parents[1])

    # Non-literal command (`scan --explain --json`) MUST NOT write a help-explain sidecar
    ws_nonlit = (tmp_path / "nonlit").resolve()
    ws_nonlit.mkdir()
    dir_nonlit = live.live_directory(ws_nonlit, create=True)
    live.write_live_record(
        dir_nonlit / "operation-0001.json", _make_legacy_explain_row(ws_nonlit)
    )
    _patch_explain_runner(monkeypatch)
    rc_nonlit = cli_studio._run_live_operation(
        ws_nonlit, dir_nonlit, ["factory", "scan", "--explain", "--json"], "codex"
    )
    assert rc_nonlit == 0
    assert not list(dir_nonlit.glob("recheck-*.json"))
    _clear_live_caches()
    assert ide_playbook._first_open(live, ws_nonlit) is not None

    # Real cli_bootstrap.main(["scan", "--explain"]) subprocess retires cleanly
    ws_real = (tmp_path / "real").resolve()
    ws_real.mkdir()
    dir_real = live.live_directory(ws_real, create=True)
    live.write_live_record(
        dir_real / "operation-0001.json", _make_legacy_explain_row(ws_real)
    )
    monkeypatch.setattr(
        cli_studio,
        "_live_argv",
        lambda brick, arguments: [
            sys.executable,
            "-I",
            "-B",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "from factoryline.cli_bootstrap import main; sys.exit(main(sys.argv[2:]))",
            engine_root,
            *arguments,
        ],
    )
    rc_real = cli_studio._run_live_operation(
        ws_real, dir_real, ["factory", "scan", "--explain"], "codex"
    )
    assert rc_real == 0
    assert len(list(dir_real.glob("recheck-*.json"))) == 1
    _clear_live_caches()
    assert ide_playbook._first_open(live, ws_real) is None
