"""Offline Doctor probe and automation contracts."""

from contextlib import closing
import json
import os
import sqlite3
import subprocess
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from factoryline import (
    cli_setup,
    cli_setup_plan,
    cli,
    update_check,
    runtime_audit_policy as policy,
)
from factoryline import update_check as probes


def test_probe_survivability_partition_hint(tmp_path, monkeypatch):
    monkeypatch.setattr(probes, "_effective_ram_mib", lambda: (2048, "cgroup"))
    monkeypatch.setattr(probes, "_count_tracked_python_files", lambda _: 422)
    check = probes.probe_scan_survivability(
        tmp_path, can_fork_fn=lambda: True, scan_workers_fn=lambda _: 1
    )
    assert check["status"] == "warn"
    assert "--partition 1/7" in check["remediation"]
    assert check["details"]["recommended_partitions"] == 7
    assert check["details"]["ram_source"] == "cgroup"
    assert check["details"]["effective_scan_workers"] == 1
    json.dumps(check)


def test_probe_clean_non_git_workspace(tmp_path):
    assert probes.probe_scan_survivability(tmp_path)["status"] == "info"
    assert probes.probe_bounded_scan_smoke(tmp_path)["status"] == "info"


def test_probe_hygiene_missing_root_and_permissions(tmp_path, monkeypatch):
    assert probes.probe_factory_hygiene(tmp_path / "missing")["status"] == "fail"
    assert probes.probe_factory_hygiene(tmp_path)["status"] == "ok"
    assert not (tmp_path / ".factory").exists()
    monkeypatch.setattr(os, "access", lambda *a: False)
    assert probes.probe_factory_hygiene(tmp_path, strict=False)["status"] == "fail"


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "reparse"])
def test_probe_hygiene_links(tmp_path, monkeypatch, kind):
    folder = tmp_path / ".factory"
    folder.mkdir()
    target = tmp_path / "outside"
    target.write_bytes(b"outside")
    entry = folder / "telemetry.db"
    if kind == "reparse":
        entry.touch()
        original = type(entry).lstat

        def lstat(path):
            if path == entry:
                return SimpleNamespace(
                    st_mode=original(path).st_mode, st_file_attributes=0x400
                )
            return original(path)

        monkeypatch.setattr(type(entry), "lstat", lstat)
    else:
        try:
            (os.link if kind == "hardlink" else os.symlink)(target, entry)
        except (NotImplementedError, PermissionError):
            pytest.skip("Link creation unavailable in this sandbox")
    check = probes.probe_factory_hygiene(tmp_path, strict=False)
    assert check["status"] == "fail"
    assert kind in check["details"]["anomalies"][0]
    assert target.read_bytes() == b"outside"


@pytest.mark.parametrize("elapsed,status", [(0.6, "ok"), (2.0, "transient")])
def test_probe_hygiene_inventory_deadline(tmp_path, monkeypatch, elapsed, status):
    folder = tmp_path / ".factory"
    folder.mkdir()
    (folder / "record").touch()
    if status == "ok":
        with closing(sqlite3.connect(folder / "state.db")) as db:
            db.execute("CREATE TABLE example (x INTEGER)")
    clock = SimpleNamespace(now=0.0)
    monkeypatch.setattr(probes, "time", SimpleNamespace(monotonic=lambda: clock.now))
    original = probes._state_batch

    def slow_batch(entries):
        clock.now += elapsed
        return original(entries)

    monkeypatch.setattr(probes, "_state_batch", slow_batch)
    check = probes.probe_factory_hygiene(tmp_path)
    assert check["status"] == status
    if status == "ok":
        assert check["details"]["checked_dbs"] == 1
    else:
        assert "inventory timed out" in check["summary"]


@pytest.mark.parametrize(
    "kind,reason",
    [("entries", "10,000 entries"), ("db", "64 MiB"), ("wal", "64 MiB combined")],
)
def test_probe_hygiene_fixed_limits(tmp_path, monkeypatch, kind, reason):
    folder = tmp_path / ".factory"
    folder.mkdir()
    if kind == "entries":
        monkeypatch.setattr(probes, "_MAX_STATE_ENTRIES", 1)
        (folder / "one").touch()
        (folder / "two").touch()
    else:
        monkeypatch.setattr(probes, "_MAX_SNAPSHOT_BYTES", 2)
        (folder / "state.db").write_bytes(b"abc" if kind == "db" else b"ab")
        if kind == "wal":
            (folder / "state.db-wal").write_bytes(b"c")
    check = probes.probe_factory_hygiene(tmp_path)
    assert check["status"] == "fail"
    assert reason in check["summary"]
    assert "Back up" in check["remediation"]


def test_probe_hygiene_rollback_journal_is_transient(tmp_path):
    folder = tmp_path / ".factory"
    folder.mkdir()
    (folder / "state.db").touch()
    journal = folder / "state.db-journal"
    journal.write_bytes(b"active")
    check = probes.probe_factory_hygiene(tmp_path)
    assert check["status"] == "transient"
    assert "rollback journal active" in check["summary"]
    assert journal.read_bytes() == b"active"


def test_probe_hygiene_sqlite_read_only(tmp_path):
    folder = tmp_path / ".factory"
    folder.mkdir()
    path = folder / "telemetry.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE sample (x INTEGER)")
    before = path.read_bytes()
    check = probes.probe_factory_hygiene(tmp_path)
    assert check["status"] == "ok"
    assert check["details"]["checked_dbs"] == 1
    assert path.read_bytes() == before
    assert list(folder.iterdir()) == [path]
    path.write_bytes(b"not a database")
    assert probes.probe_factory_hygiene(tmp_path)["status"] == "fail"


def test_probe_hygiene_live_wal(tmp_path):
    folder = tmp_path / ".factory"
    folder.mkdir()
    with closing(sqlite3.connect(folder / "live.db")) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE sample (x INTEGER)")
        before = {p.name: p.read_bytes() for p in folder.iterdir()}
        assert probes.probe_factory_hygiene(tmp_path)["status"] == "ok"
        assert {p.name: p.read_bytes() for p in folder.iterdir()} == before


def test_probe_runner_and_lanes(tmp_path, monkeypatch):
    monkeypatch.setattr(probes, "_tracked_sources", lambda *_: ["src.ts"])
    (tmp_path / "src.ts").touch()
    monkeypatch.setattr(probes.shutil, "which", lambda _: None)
    monkeypatch.setattr(probes.importlib.util, "find_spec", lambda _: None)
    check = probes.probe_test_runner_and_lanes(tmp_path)
    assert check["status"] == "warn"
    assert "--python" in check["remediation"]
    assert check["details"]["lanes"]["js_ts"] == "optional_untested_no_node"
    monkeypatch.setattr(probes.importlib.util, "find_spec", lambda _: object())
    monkeypatch.setattr(probes.shutil, "which", lambda _: "node")
    assert probes.probe_test_runner_and_lanes(tmp_path)["status"] == "ok"


def test_probe_smoke_bound_and_partial(tmp_path, monkeypatch):
    names = [f"source{i}.py" for i in range(4)]
    monkeypatch.setattr(probes, "_tracked_sources", lambda *_: names)
    for name in names:
        (tmp_path / name).write_text("pass", encoding="utf-8")
    assert probes.probe_bounded_scan_smoke(tmp_path)["details"]["files"] == 3

    def run(root, selected):
        assert root == tmp_path.resolve() and selected == names[:3]
        return {"files": len(selected), "complete": True}

    assert probes.probe_bounded_scan_smoke(tmp_path, run)["status"] == "ok"
    for result in ({"files": 2}, {"files": 3, "complete": False}):
        assert (
            probes.probe_bounded_scan_smoke(tmp_path, lambda *_: result)["status"]
            == "fail"
        )

    def crash(*args):
        raise MemoryError

    assert probes.probe_bounded_scan_smoke(tmp_path, crash)["status"] == "fail"
    names.clear()
    assert probes.probe_bounded_scan_smoke(tmp_path)["status"] == "info"


def test_doctor_hook_lifecycle(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "config", "core.hooksPath", "custom hooks"], cwd=tmp_path, check=True
    )
    directory = tmp_path / "custom hooks"
    directory.mkdir()
    hook = directory / "pre-commit"
    user = b"#!/bin/sh\nexit 0\n# preserve bytes\xff"
    hook.write_bytes(user)
    if os.name != "nt":
        hook.chmod(0o644)
        with pytest.raises(ValueError):
            cli_setup_plan.install_doctor_git_hooks(tmp_path)
        assert hook.read_bytes() == user
    hook.chmod(0o755)
    original_mode = hook.stat().st_mode
    names = {"pre-commit", "pre-push", "post-checkout", "post-merge"}
    install = cli_setup_plan.install_doctor_git_hooks
    verify = cli_setup_plan.verify_doctor_git_hooks
    remove = cli_setup_plan.uninstall_doctor_git_hooks
    assert install(tmp_path) == dict.fromkeys(names, "installed")
    assert verify(tmp_path) == install(tmp_path) == dict.fromkeys(names, "current")
    data = hook.read_bytes()
    assert data.index(b"-I -m factoryline.cli doctor") < data.index(b"exit 0")
    assert b"--auto-repair" in data
    assert remove(tmp_path)["pre-commit"] == "stripped_block"
    assert hook.read_bytes() == user and hook.stat().st_mode == original_mode
    assert list(directory.iterdir()) == [hook]
    install(tmp_path, auto_repair=False)
    assert all(
        (directory / name).read_bytes().count(b"--no-auto-repair") == 1
        for name in names
    )
    with pytest.raises(ValueError):
        verify(tmp_path)
    hook.write_bytes(hook.read_bytes().replace(b"--strict", b"--changed"))
    for operation in (verify, install, remove):
        with pytest.raises(ValueError):
            operation(tmp_path)
    assert b"--changed" in hook.read_bytes()


def test_doctor_cli_api_defaults_and_legacy_upgrade(tmp_path, capsys):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    cmd = ["doctor", "--root", str(tmp_path), "--json"]
    cli_setup_plan.install_doctor_git_hooks(tmp_path)
    assert cli.main([*cmd, "--verify-hooks"]) == 0
    capsys.readouterr()
    pre = tmp_path / ".git/hooks/pre-commit"
    command = (
        cli_setup_plan._doctor_command("pre-commit", None, True).rsplit(
            " --managed-hook", 1
        )[0]
        + " --json"
    )
    original = b"#!/bin/sh\necho user-hook\n"
    legacy = cli_setup_plan._doctor_block("pre-commit", command, 0o755)
    pre.write_bytes(original.replace(b"echo", legacy + b"echo"))
    pre.chmod(0o755)  # Match the original permissions recorded in the legacy block.
    old = pre.read_bytes()
    assert cli.main([*cmd, "--install-hooks"]) == 2
    assert "--uninstall-hooks" in json.loads(capsys.readouterr().out)["remediation"]
    assert pre.read_bytes() == old
    assert cli.main([*cmd, "--uninstall-hooks"]) == 0
    assert pre.read_bytes() == original
    assert cli.main([*cmd, "--install-hooks"]) == 0
    assert cli_setup_plan.verify_doctor_git_hooks(tmp_path)["pre-commit"] == "current"


@pytest.mark.parametrize("key", ["TIKTOKEN_CACHE_DIR", "DATA_GYM_CACHE_DIR"])
def test_doctor_empty_cache_disables_implicit_lookup(monkeypatch, key):
    monkeypatch.delenv("TIKTOKEN_CACHE_DIR", raising=False)
    monkeypatch.delenv("DATA_GYM_CACHE_DIR", raising=False)
    monkeypatch.setenv(key, "")
    monkeypatch.setattr(policy.importlib.util, "find_spec", lambda _: object())
    monkeypatch.setattr(
        policy.tempfile, "gettempdir", lambda: pytest.fail("cache disabled")
    )
    assert not policy._meter_input()
    assert not policy._repair_meter()


@pytest.mark.parametrize("flags", [[], ["--auto-repair"], ["--no-auto-repair"]])
def test_doctor_cli_hook_round_trip(tmp_path, capsys, flags):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    hooks = tmp_path / ".git/hooks"
    hooks.mkdir(exist_ok=True)
    pre = hooks / "pre-commit"
    original = b"#!/bin/sh\nexit 0\n"
    pre.write_bytes(original)
    pre.chmod(0o755)
    cmd = ["doctor", "--root", str(tmp_path), "--json", *flags]
    assert cli.main([*cmd, "--verify-hooks"]) == 2
    assert json.loads(capsys.readouterr().out)["overall_status"] == "blocked"
    for action in ("install", "verify", "install"):
        assert cli.main([*cmd, f"--{action}-hooks"]) == 0
        assert set(json.loads(capsys.readouterr().out)) == set(
            cli_setup_plan._DOCTOR_HOOKS
        )
    for name in cli_setup_plan._DOCTOR_HOOKS:
        data = (hooks / name).read_text()
        assert "--managed-hook" in data and "--json" not in data
        assert ("--no-auto-repair" in data) == ("--no-auto-repair" in flags)
    assert cli.main([*cmd, "--uninstall-hooks"]) == 0
    assert pre.read_bytes() == original
    assert not (hooks / "pre-push").exists()


@pytest.mark.parametrize(
    "event", ["missing", "mixed", "incompatible", "unreachable", "transient", "unsafe"]
)
def test_doctor_managed_hook_keeps_real_blocks(tmp_path, monkeypatch, capsys, event):
    check = SimpleNamespace(
        installed=event not in {"missing", "mixed"},
        version=None,
        ok=False,
        package="optional",
        cli_reachable=event != "unreachable",
    )
    checks = [(check, dict(ok=False, transient=event == "transient"))] * 4
    if event == "mixed":
        compatible = SimpleNamespace(
            installed=True, ok=True, version="1", package="present"
        )
        checks[0] = compatible, dict(ok=True, provenance_ok=True)
    monkeypatch.setattr(cli, "_doctor_checks", lambda **_: ([], checks))
    monkeypatch.setattr(cli_setup, "_doctor_probes", lambda *_: [])
    if event == "unsafe":
        (tmp_path / ".factory").write_bytes(b"unsafe")
    cmd = ["doctor", "--strict", "--root", str(tmp_path), "--managed-hook"]
    expected = {
        "missing": 0,
        "mixed": 0,
        "incompatible": 1,
        "unreachable": 1,
        "transient": 3,
        "unsafe": 2,
    }
    assert cli.main(cmd) == expected[event]
    output = capsys.readouterr()
    if event in {"missing", "mixed"}:
        assert not (output.out + output.err).strip()
        assert cli_setup._addon_probe(checks, {"ok": True})["status"] == "warn"
    else:
        assert "Doctor" in output.out + output.err
    assert cli.main([*cmd, "--json"]) == expected[event]
    structured = capsys.readouterr()
    assert not structured.err
    result = json.loads(structured.out)
    assert result["scope"] == "managed_hook"
    assert result["ok"] is (expected[event] == 0)
    assert result["release_authority"] is False


@pytest.mark.parametrize(
    "platform,relative",
    [
        ("win32", "Local/Temp/data-gym-cache"),
        ("darwin", "Library/Caches/data-gym-cache"),
        ("linux", "xdg/data-gym-cache"),
    ],
)
def test_doctor_meter_native_cache(tmp_path, monkeypatch, platform, relative):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(policy, "sys", SimpleNamespace(platform=platform))
    for name in ("TIKTOKEN_CACHE_DIR", "DATA_GYM_CACHE_DIR", "FACTORY_AUTO_USAGE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    wanted = tmp_path / relative
    wanted.mkdir(parents=True)
    monkeypatch.setattr(
        policy, "_meter_input", lambda: os.getenv("TIKTOKEN_CACHE_DIR") == str(wanted)
    )
    with policy.doctor_environment():
        assert policy._repair_meter()
        assert os.environ["TIKTOKEN_CACHE_DIR"] == str(wanted)
    assert "TIKTOKEN_CACHE_DIR" not in os.environ
    monkeypatch.setattr(policy, "_meter_input", lambda: False)
    assert not policy._repair_meter()
    assert "TIKTOKEN_CACHE_DIR" not in os.environ


@pytest.mark.parametrize("additional", [None, "janitor", "scan_survivability"])
def test_doctor_git_hook_missing_runner_only(tmp_path, monkeypatch, capsys, additional):
    def advice(*args):
        rows = [probes._probe("runner_and_lanes", "warn", "pytest missing", {})]
        if additional:
            rows.append(
                probes._probe(
                    additional, "warn", "another warning", {"state": "unavailable"}
                )
            )
        return rows, False

    monkeypatch.setattr(policy, "_advice", advice)
    monkeypatch.setattr(cli, "_doctor_checks", lambda **_: ([], []))
    monkeypatch.setattr(cli_setup, "_doctor_probes", lambda *_: [])
    cmd = ["doctor", "--strict", "--no-auto-repair", "--root", str(tmp_path)]
    assert cli.main([*cmd, "--managed-hook"]) == int(bool(additional))
    assert "Doctor" in capsys.readouterr().err
    assert cli.main([*cmd, "--json"]) == 1


@pytest.mark.parametrize("quiet", [False, True])
def test_doctor_hook_result_preserves_blockers_and_quiet_mode(capsys, quiet):
    for code, probe, status, expected in (
        (0, "runner_and_lanes", "ok", 0),
        (1, "runner_and_lanes", "warn", 0),
        (1, "janitor", "warn", 1),
        (2, "database", "fail", 2),
        (3, "addons", "transient", 3),
    ):
        report = {
            "overall_status": status,
            "checks": [{"probe_id": probe, "status": status}],
        }
        outcome = {"exit_code": code, "report": report}
        assert cli_setup_plan.doctor_hook_result(outcome, quiet=quiet) == expected
        output = capsys.readouterr()
        assert not output.out
        assert bool(output.err) == bool(code and not quiet)
        if output.err:
            assert ("optional test runner" if not expected else status) in output.err


def test_doctor_hook_refuses_unsafe_targets(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    hook = tmp_path / ".git/hooks/pre-push"
    hook.parent.mkdir(exist_ok=True)
    hook.write_bytes(b"#!/usr/bin/env python\nprint('user')\n")
    install = cli_setup_plan.install_doctor_git_hooks
    with pytest.raises(ValueError):
        install(tmp_path)
    assert not hook.with_name("pre-commit").exists()
    with pytest.raises(ValueError):
        install(tmp_path, hook_names=("../outside",))
    subprocess.run(
        ["git", "config", "core.hooksPath", "../outside"], cwd=tmp_path, check=True
    )
    with pytest.raises(ValueError):
        install(tmp_path)


def test_doctor_hook_templates():
    workflow = cli_setup.doctor_ci_template()
    assert "shell: bash" in workflow and "sleep" not in workflow
    assert workflow.count("doctor --strict --probe-scan --json") == 1
    assert "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1" in workflow
    assert "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0" in workflow
    task = json.loads(cli_setup.doctor_ide_template())["tasks"][0]
    assert task["type"] == "process" and task["runOptions"]["runOn"] == "folderOpen"
    assert task["args"] == ["-I", "-m", "factoryline.cli", "doctor"]


def test_doctor_registry_metadata(monkeypatch):
    probe = update_check.probe_online_registry_drift
    url = "https://pypi.org/pypi/factoryline-code-factory/json"

    class Registry:
        status = 200
        payload = b'{"info":{"name":"factoryline-code-factory","version":"1.2.3"}}'

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def geturl(self):
            return url

        def open(self, request, timeout):
            assert request.full_url == url and timeout <= 5
            assert not request.has_header("Authorization")
            return self

        def read(self, size):
            assert size == update_check.MAX_RESPONSE_BYTES + 1
            return self.payload

    registry = Registry()

    def opener(proxy, redirect):
        assert proxy.proxies == {}
        assert (
            redirect.redirect_request(None, None, 302, "", {}, "https://other") is None
        )
        return registry

    monkeypatch.setattr(update_check.urllib.request, "build_opener", opener)
    assert probe("1.2.3")["status"] == "ok"
    assert probe("1.2.4")["status"] == "warn"
    for payload in (b"{}", b"private", b"x" * (update_check.MAX_RESPONSE_BYTES + 1)):
        registry.payload = payload
        result = probe("1.2.3")
        assert result["status"] == "warn" and "private" not in str(result)


def test_doctor_registry_failure_classification(monkeypatch):
    def reject(*_):
        raise failure

    monkeypatch.setattr(update_check.urllib.request, "build_opener", reject)
    for code in (302, 404, 429, 500, 503):
        failure = update_check.urllib.error.HTTPError("private", code, "", {}, None)
        result = update_check.probe_online_registry_drift("1.2.3")
        assert result["status"] == ("transient" if code in (429, 500, 503) else "warn")
        assert "private" not in str(result)
    failure = TimeoutError("private")
    assert update_check.probe_online_registry_drift("1.2.3")["status"] == "transient"


def test_doctor_worker_sample(tmp_path, monkeypatch):
    names = ["long.py", "empty.py", "c.py", "a.py", "b.py"]
    monkeypatch.setattr(update_check, "_tracked_sources", lambda *_: names)
    for name in names:
        (tmp_path / name).write_bytes(b"pass")
    (tmp_path / "empty.py").write_bytes(b"")
    (tmp_path / "long.py").write_bytes(b"pass\npass")
    assert update_check._smoke_candidates(tmp_path) == ["a.py", "b.py", "c.py"]
    result = update_check.probe_bounded_scan_smoke(
        tmp_path, update_check._worker_sample
    )
    assert result["status"] == "ok" and result["details"]["files"] == 3
    assert result["details"]["mode"] == "worker"
    assert "smallest" in result["details"]["selection"]
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(names)
    (tmp_path / "a.py").write_bytes(b"(")
    result = update_check.probe_bounded_scan_smoke(
        tmp_path, update_check._worker_sample
    )
    assert result["status"] == "fail" and result["details"]["files"] == 0
    with pytest.raises(ValueError):
        update_check._worker_sample(tmp_path, ["../outside.py"])


@pytest.mark.parametrize(
    ("states", "strict", "expected"),
    [
        (("ok", "info"), True, 0),
        (("warn",), False, 0),
        (("warn",), True, 1),
        (("transient", "warn"), False, 3),
        (("fail", "transient", "warn"), True, 2),
    ],
)
def test_doctor_exit_precedence(states, strict, expected):
    checks = [dict(status=state) for state in states]
    assert policy._decision(checks, strict)[0] == expected
    assert policy._decision(checks[::-1], strict)[0] == expected


def _pressure(workers=4):
    return probes._probe(
        "scan_survivability",
        "warn",
        "Tight memory",
        dict(recommended_partitions=7, effective_scan_workers=workers),
        "Partition the scan.",
    )


def test_doctor_cache_drift_and_blocker(tmp_path, monkeypatch):
    git = tmp_path / ".git"
    git.mkdir()
    head = git / "HEAD"
    head.write_text("one")
    cache = tmp_path / "advice.json"
    monkeypatch.setattr(policy, "_cache_location", lambda root: cache)
    monkeypatch.setattr(probes, "probe_scan_survivability", lambda root: _pressure())
    events = []
    bus = policy.DoctorHookRegistry()
    bus.on("on_resource_pressure", lambda e, p: events.append(e))
    bus.on("on_resource_pressure", lambda e, p: p["report"].clear())
    bus.on("on_resource_pressure", lambda e, p: 1 / 0)

    def run(**kw):
        return policy.preflight_doctor_trigger(
            tmp_path, command_name="scan", hooks=bus, **kw
        )

    first = run()
    assert first["report"]["hook_errors"] == 1
    assert not first["cached"] and run()["cached"]
    assert events == ["on_resource_pressure"]
    head.write_text("new revision")
    assert not run()["cached"]
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "2")
    assert not run()["cached"]
    assert not run(core_version="another")["cached"]
    cache.write_text("{}")
    assert not run()["cached"] and run()["cached"]
    (tmp_path / ".factory").write_bytes(b"unsafe")
    assert run()["exit_code"] == 2


def test_doctor_repair_bounded_verified_scoped(tmp_path, monkeypatch):
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "4")
    calls = []

    def scan(root):
        calls.append(root)
        return _pressure(int(os.environ["FACTORY_SCAN_WORKERS"]))

    monkeypatch.setattr(probes, "probe_scan_survivability", scan)
    with policy.doctor_environment():
        result = policy._janitor_repairs(
            tmp_path, ["on_resource_pressure"] * 3, [_pressure()]
        )
        assert len(result) == len(calls) == 1
        assert result[0]["verified"] and not result[0]["resolved"]
        assert os.environ["FACTORY_SCAN_WORKERS"] == "1"
    assert os.environ["FACTORY_SCAN_WORKERS"] == "4"
    monkeypatch.setattr(probes, "probe_scan_survivability", lambda root: _pressure())
    failed = policy._janitor_repairs(tmp_path, ["on_resource_pressure"], [_pressure()])
    assert not failed[0]["verified"] and os.environ["FACTORY_SCAN_WORKERS"] == "4"


def test_doctor_failed_repair_waits_for_matching_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(probes, "user_cache_path", lambda: tmp_path / "cache/index")
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "4")
    seen = []

    def attempt(root):
        seen.append(root)
        return _pressure(4)

    monkeypatch.setattr(probes, "probe_scan_survivability", attempt)
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    observer = probes._probe("observer", "info", "", {"scopes": ["a" * 64]})
    janitor = probes._probe("janitor", "info", "", {"verified_receipts": 0})

    def check(root):
        scans = [_pressure(), observer, janitor]
        result = policy._janitor_repairs(root, ["on_resource_pressure"], scans)
        assert scans[0]["status"] == "warn"
        assert os.environ["FACTORY_SCAN_WORKERS"] == "4"
        return result

    assert check(first)[0]["verified"] is False
    assert not check(first)
    (first / "unrelated.txt").write_text("unrelated")
    assert not check(first)
    assert check(second)
    assert not check(first)
    assert seen == [first, second]
    observer["details"]["scopes"] = ["b" * 64]
    assert check(first) and not check(first)
    janitor["status"] = "warn"
    janitor["details"]["verified_receipts"] = 1
    assert not check(first)
    janitor["status"] = "info"
    assert check(first)
    assert seen == [first, second, first, first]
    assert all(
        p.stat().st_size == 32 for p in (tmp_path / "cache").glob("*.limit_workers")
    )


def test_doctor_meter_retries_only_after_rank_change(tmp_path, monkeypatch):
    from factoryline.telemetry import _RANK_FILE

    for name in ("TIKTOKEN_CACHE_DIR", "DATA_GYM_CACHE_DIR", "FACTORY_AUTO_USAGE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(probes, "user_cache_path", lambda: tmp_path / "cache/index")
    monkeypatch.setattr(policy, "_meter_caches", lambda: iter([tmp_path]))
    calls = []
    monkeypatch.setattr(policy, "_repair_meter", lambda: calls.append(1) or False)
    pending = probes._probe("token_meter", "info", "", {"state": "unavailable"})
    for _ in range(2):
        assert (
            policy._janitor_repairs(tmp_path, ["on_meter_unavailable"], [pending]) == []
        )
    assert calls == [1]
    assert "changed repair evidence" in pending["remediation"]
    (tmp_path / _RANK_FILE).write_bytes(b"replacement")
    assert policy._janitor_repairs(tmp_path, ["on_meter_unavailable"], [pending]) == []
    assert calls == [1, 1]
    assert pending["details"]["state"] == "unavailable"


def test_doctor_negative_marker_cannot_grant_success(tmp_path, monkeypatch):
    monkeypatch.setattr(probes, "user_cache_path", lambda: tmp_path / "cache/index")
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "4")
    monkeypatch.setattr(probes, "probe_scan_survivability", lambda _: _pressure(4))
    event = ["on_resource_pressure"]
    with policy.doctor_environment():
        failed = policy._janitor_repairs(tmp_path, event, [_pressure()])
        assert not failed[0]["verified"]
        unchanged = _pressure()
        assert not policy._janitor_repairs(tmp_path, event, [unchanged])
        assert unchanged["status"] == "warn"
        assert "Partition" in unchanged["remediation"]
        assert policy._decision([unchanged], True) == (1, "degraded")
        monkeypatch.setattr(probes, "probe_scan_survivability", lambda _: _pressure(1))
        other = _pressure(3)
        assert policy._janitor_repairs(tmp_path, event, [other])[0]["verified"]
    assert os.getenv("FACTORY_SCAN_WORKERS") == "4"
    with policy.doctor_environment():
        assert policy._janitor_repairs(tmp_path, event, [_pressure()])[0]["verified"]


def test_doctor_repair_meter_does_not_override_operator(tmp_path, monkeypatch):
    monkeypatch.delenv("TIKTOKEN_CACHE_DIR", raising=False)
    monkeypatch.delenv("DATA_GYM_CACHE_DIR", raising=False)
    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(policy, "_meter_age", lambda: None)
    monkeypatch.setattr(
        policy, "_meter_input", lambda: bool(os.getenv("TIKTOKEN_CACHE_DIR"))
    )
    before = policy._meter()
    assert before["details"]["state"] == "unavailable"
    with policy.doctor_environment():
        result = policy._janitor_repairs(tmp_path, ["on_meter_unavailable"], [before])
        assert result[0]["verified"] and result[0]["resolved"]
    assert "TIKTOKEN_CACHE_DIR" not in os.environ
    monkeypatch.setenv("DATA_GYM_CACHE_DIR", "explicit")
    assert not policy._repair_meter()
    assert "TIKTOKEN_CACHE_DIR" not in os.environ
    monkeypatch.setenv("FACTORY_AUTO_USAGE", "off")
    assert policy._meter()["details"]["state"] == "disabled"


def test_doctor_hook_cannot_register_workspace_commands(tmp_path, monkeypatch):
    folder = tmp_path / ".factory"
    folder.mkdir()
    commands = folder / "doctor_hooks.json"
    marker = tmp_path / "executed"
    commands.write_text(
        json.dumps(
            {
                "on_resource_pressure": [
                    [sys.executable, "-c", f"open({str(marker)!r},'w')"]
                ]
            }
        )
    )
    assert (
        policy._janitor_repairs(tmp_path, ["on_resource_pressure"], [_pressure()]) == []
    )
    assert not marker.exists()
    commands.write_text(json.dumps({"on_resource_pressure": ["limit_workers"]}))
    assert policy._repair_names(tmp_path, "on_resource_pressure") == "limit_workers"


def test_doctor_meter_stale_read_only(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(policy, "_meter_input", lambda: True)
    monkeypatch.delenv("FACTORY_AUTO_USAGE", raising=False)
    monkeypatch.setenv("FACTORY_LIVE_APP", "codex-local")
    db = tmp_path / ".factoryline" / "usage-v1.sqlite3"
    db.parent.mkdir()
    session = policy.hashlib.sha256(b"codex-local").hexdigest()
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE TABLE brief_latest(session TEXT, at_ms INTEGER)")
        conn.execute("INSERT INTO brief_latest VALUES (?,1)", (session,))
        conn.commit()
    before = db.read_bytes()
    meter = policy._meter()
    assert meter["details"]["state"] == "stale"
    assert policy._events([meter], "ready") == ["on_meter_unavailable"]
    assert db.read_bytes() == before
    monkeypatch.setenv("FACTORY_LIVE_APP", "codex-other")
    assert policy._meter_age() is None


@pytest.mark.parametrize(
    "result",
    [
        {"ok": True},
        {"ok": False, "reason": "incompatible"},
        {"ok": False, "reason": "temporarily unavailable"},
        TimeoutError(),
        BlockingIOError(),
    ],
)
def test_doctor_canary_single_observation(result):
    calls = []

    def run(module):
        calls.append(module)
        if isinstance(result, OSError):
            raise result
        return result

    observed = policy.retry_canary(run, "module")
    assert calls == ["module"]
    if isinstance(result, OSError) or result.get("reason") == "temporarily unavailable":
        assert observed["transient"] and not observed["ok"]
    else:
        assert observed == result


def test_doctor_inventory_no_canary_no_network(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_workflow_canary", lambda _: pytest.fail("canary"))
    monkeypatch.setattr(
        probes, "probe_online_registry_drift", lambda _: pytest.fail("network")
    )
    assert cli.main(["doctor", "--root", str(tmp_path), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["workflow_ok"] is None and result["schema_version"] == "doctor.v2"
    assert all(m["workflow"]["inventory"] for m in result["modules"])
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("command", ["check", "scan", "first-proof"])
def test_doctor_preflight_blocks_before_dispatch(tmp_path, command, monkeypatch):
    (tmp_path / ".factory").write_bytes(b"unsafe")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_dispatch", lambda _: pytest.fail("unsafe dispatch"))
    assert cli.main([command]) == 2
    assert (tmp_path / ".factory").read_bytes() == b"unsafe"


def test_doctor_observer_janitor_same_scope(tmp_path, monkeypatch, capsys):
    from factoryline import cli_ops, live_activity

    monkeypatch.setattr(
        cli_ops,
        "janitor_workspace_summary",
        lambda root: dict(
            state="ready",
            records=[{"kind": "guard"}],
            rejected=1,
            next_action="Recheck local evidence.",
        ),
    )
    row = dict(
        brick="factory",
        action="scan",
        status="finished",
        exit_code=2,
        started_at="2026-12-26T12:00:00Z",
        verdict="BLOCK",
        scope_sha256="c" * 64,
    )
    monkeypatch.setattr(
        live_activity, "_workspace_operations", lambda *a, **kw: ([row, row], None)
    )
    monkeypatch.setattr(live_activity, "_command_activity", lambda rows: None)
    args = ["ops", "janitor", "doctor", "--root", str(tmp_path), "--json"]
    assert cli.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    facts = {c["probe_id"]: c["details"] for c in result["checks"]}
    assert facts["janitor"]["rejected"] == 1
    assert facts["observer"]["count"] == 1
    assert not result["diagnosis"]["release_authority"]
    assert cli.main(args) == 0
    assert result["diagnosis"] == json.loads(capsys.readouterr().out)["diagnosis"]
    row["resolved"] = True
    assert cli_setup._observer(tmp_path)["details"]["count"] == 0


@pytest.mark.parametrize("command", ["check", "scan", "first-proof"])
@pytest.mark.parametrize("kind", ["corrupt", "linked"])
def test_doctor_hook_rechecks_nested_state(tmp_path, command, kind, monkeypatch):
    folder = tmp_path / ".factory" / "nested"
    folder.mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_dispatch", lambda _: pytest.fail("unsafe dispatch"))
    if kind == "linked":
        user = tmp_path / "data"
        user.write_bytes(b"unchanged")
        os.link(user, folder / "state")
    else:
        (folder / "corrupt.sqlite3").write_bytes(b"broken")
    assert cli.main([command]) == 2


def test_doctor_hook_shared_evidence_blocks_unobserved_repair(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("FACTORY_DOCTOR_AUTO_REPAIR", "1")
    monkeypatch.setattr(
        cli_setup,
        "_observer",
        lambda _: probes._probe("observer", "transient", "History unavailable", {}),
    )
    monkeypatch.setattr(
        policy, "_janitor_repairs", lambda *_: pytest.fail("unsafe repair")
    )
    assert (
        cli_setup.command_preflight(
            tmp_path, "check", lambda: pytest.fail("unsafe dispatch")
        )
        == 3
    )
    assert "History unavailable" in capsys.readouterr().err
    assert cli.main(["doctor", "--root", str(tmp_path), "--brief"]) == 3
    result = json.loads(capsys.readouterr().out)
    assert result["next_action"]["owner"] == "verification"
    assert result["next_action"]["cause"] == "observer_temporary"
    assert not result["release_authority"]


def test_doctor_hook_repairs_restore_after_concurrent_failure(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "6")
    monkeypatch.setenv("TIKTOKEN_CACHE_DIR", "original")
    entered, started, release = Event(), Event(), Event()

    def run(first):
        if not first:
            started.set()
        with policy.doctor_environment():
            if first:
                os.environ.update(
                    FACTORY_SCAN_WORKERS="1", TIKTOKEN_CACHE_DIR="temporary"
                )
                entered.set()
                assert release.wait(5)
                raise RuntimeError("cancelled")
            return os.getenv("FACTORY_SCAN_WORKERS"), os.getenv("TIKTOKEN_CACHE_DIR")

    with ThreadPoolExecutor(max_workers=2) as pool:
        a = pool.submit(run, True)
        assert entered.wait(5)
        b = pool.submit(run, False)
        assert started.wait(5)
        release.set()
        with pytest.raises(RuntimeError, match="cancelled"):
            a.result(5)
        assert b.result(5) == ("6", "original")
    assert os.environ["FACTORY_SCAN_WORKERS"] == "6"
    assert os.environ["TIKTOKEN_CACHE_DIR"] == "original"


def test_doctor_probe_sinks_real_and_brief(tmp_path, monkeypatch, capsys):
    args = ["doctor", "--probe-sinks", "--root", str(tmp_path)]
    monkeypatch.setattr(
        probes, "probe_online_registry_drift", lambda *_: pytest.fail("network")
    )
    assert cli.main([*args, "--json"]) == 0
    full = capsys.readouterr().out
    data = json.loads(full)
    funnel = next(row for row in data["checks"] if row["probe_id"] == "sink_funnel")
    assert funnel["status"] == "ok"
    facts = funnel["details"]
    assert facts["scope"] == "synthetic"
    assert facts["exact"] == facts["controls_checked"] == 3
    assert facts["control_flags"] == facts["unobserved"] == 0
    assert len(facts["cases"]) == 6
    assert cli.main([*args, "--brief"]) == 0
    brief = capsys.readouterr().out
    result = json.loads(brief)
    assert result["checks"]["sink_funnel"] == "ok"
    assert len(brief) < len(full)
    assert not result["release_authority"] and "modules" not in result


@pytest.mark.parametrize(
    "mode",
    [
        "lost",
        "offset",
        "duplicate",
        "false_positive",
        "temporary",
        "bad_result",
        "retry",
    ],
)
def test_doctor_probe_sinks_preserve_verdict_and_evidence(tmp_path, mode):
    sources = {src: (rule, flag) for rule, flag, src in cli_setup._sink_sources()}
    calls = []

    def scan(root, path, tree, *, security_only, source_text):
        assert security_only and root == tmp_path
        rule, positive = sources[source_text]
        calls.append(source_text)
        if mode == "temporary" or (mode == "retry" and len(calls) == 1):
            raise BlockingIOError()
        if mode == "bad_result":
            return [{}]
        if mode == "lost" or (not positive and mode != "false_positive"):
            return []
        return [dict(code=rule, line=4 if mode == "offset" else 5)] * (
            2 if mode == "duplicate" else 1
        )

    row = cli_setup._sink_probe(tmp_path, scan, automatic=True)
    facts = row["details"]
    assert row["status"] == {"temporary": "transient", "retry": "transient"}.get(
        mode, "fail"
    )
    assert facts["retries"] == 0
    assert facts["missing"] == (3 if mode == "lost" else 0)
    assert facts["off_line"] == (3 if mode == "offset" else 0)
    assert facts["control_flags"] == (3 if mode == "false_positive" else 0)
    assert len(calls) == len(set(calls)) == 6
    assert facts["unobserved"] == {"temporary": 6, "bad_result": 6, "retry": 1}.get(
        mode, 0
    )


def test_doctor_hook_cached_ide_result_never_overrides_hygiene(tmp_path, monkeypatch):
    from factoryline import cli_agent

    now = 1_700_000_000_000_000_000
    monkeypatch.setattr(policy, "time", SimpleNamespace(time_ns=lambda: now))
    cache = tmp_path / "personal" / "cache.json"
    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.setattr(probes, "user_cache_path", lambda: cache)
    calls = []

    def doctor(*args):
        calls.append(args)
        return {"ok": True, "url": None}

    monkeypatch.setattr(cli_agent, "_run_cf_doctor", doctor)
    assert cli_agent._ensure_doctor(root, "codex")[0] is False
    assert cli_agent._ensure_doctor(root, "junie")[0] is True
    marker = cli_agent._doctor_marker(root)
    assert marker.stat().st_mtime_ns == now
    now += 300_000_000_000
    assert cli_agent._ensure_doctor(root, "junie")[0] is False
    assert len(calls) == 2
    os.utime(marker, ns=(now + 1_000_000,) * 2)
    assert cli_agent._ensure_doctor(root, "cursor")[0] is False
    assert len(calls) == 3
    (root / ".factory").write_text("invalid")
    fresh, result = cli_agent._ensure_doctor(root, "copilot")
    assert not fresh and not result["ok"] and len(calls) == 3
    assert "Unsafe workspace" in result["detail"]


def test_doctor_hook_cached_check_rejects_state_drift(tmp_path, monkeypatch, capsys):
    from factoryline import cli_bootstrap

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".factory").write_text("invalid")
    monkeypatch.setattr(cli_bootstrap, "_repeatable", lambda *a: True)
    rules = SimpleNamespace(
        probe_factory_hygiene=probes.probe_factory_hygiene,
        _open_failure=lambda *a: None,
        _repeat_guard=lambda *a: True,
        _note_not_run=lambda: None,
    )
    monkeypatch.setattr(cli_bootstrap, "_agent_rules", lambda: rules)
    assert (
        cli_bootstrap._gated(["check", "--json"], lambda: pytest.fail("dispatch")) == 2
    )
    output = capsys.readouterr()
    assert not output.out and "Unsafe workspace" in output.err


def test_doctor_probe_mcp_context_stops_before_unsafe_state(tmp_path, monkeypatch):
    from factoryline import mcp, agui

    (tmp_path / ".factory").write_text("invalid")
    monkeypatch.setattr(
        agui, "antigravity_panel", lambda *_: pytest.fail("unsafe read")
    )
    brief = mcp._context_brief(tmp_path, {})
    assert brief["workspace_hygiene"] == "fail" and not any(brief["authority"].values())
    assert "doctor --strict --brief" in brief["next_action"]
    assert "blocking_findings" not in brief


def test_doctor_hook_cache_warm_no_reprobe(tmp_path, monkeypatch):
    monkeypatch.setattr(
        policy, "_cache_location", lambda _: tmp_path / "cache" / "probe.json"
    )

    def run():
        return policy.preflight_doctor_trigger(tmp_path, command_name="check")

    assert not run()["cached"]
    monkeypatch.setattr(
        probes, "probe_scan_survivability", lambda *_: pytest.fail("extra inventory")
    )
    monkeypatch.setattr(
        probes,
        "probe_test_runner_and_lanes",
        lambda *_: pytest.fail("extra runner probe"),
    )
    for _ in range(10):
        result = run()
        assert result["cached"] and result["report"]["checks"][0]["details"]["strict"]


@pytest.mark.parametrize("command", ["check", "first-proof", "scan"])
def test_doctor_hook_matches_last_root(tmp_path, monkeypatch, command):
    clean, broken = tmp_path / "clean", tmp_path / "broken"
    clean.mkdir()
    broken.mkdir()
    (broken / ".factory").mkdir()
    (broken / ".factory" / "telemetry.db").write_bytes(b"invalid")
    monkeypatch.setattr(cli, "_dispatch", lambda *_: pytest.fail("unsafe dispatch"))
    assert cli.main([command, "--root", str(clean), f"--root={broken}"]) == 2


def test_doctor_hook_uses_isolated_python(tmp_path, monkeypatch):
    from factoryline import cli_agent

    shadow = tmp_path / "factoryline"
    shadow.mkdir()
    (shadow / "__init__.py").write_text(
        "from pathlib import Path\nPath('shadow-loaded').touch()\n"
    )
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    probe_script = (
        "import json, sys, importlib.util; "
        "module = importlib.util.find_spec('factoryline'); "
        "module and __import__('factoryline'); "
        "print(json.dumps({'ok':sys.flags.isolated == 1}))"
    )
    monkeypatch.setattr(cli_agent, "_LIVE_SCRIPT", probe_script)
    assert cli_agent._run_cf_doctor(tmp_path)["ok"] is True
    assert not (tmp_path / "shadow-loaded").exists()


def test_doctor_polyglot_temp_alias_is_bound_before_sampling(tmp_path, monkeypatch):
    workspace = tmp_path / "source"
    workspace.mkdir()
    (workspace / "example.rs").write_bytes(b"fn main() {}")
    temp = tmp_path / "temporary"
    temp.mkdir()
    alias = temp / ".." / temp.name
    monkeypatch.setattr(cli_setup.tempfile, "gettempdir", lambda: str(alias))
    create = cli_setup.tempfile.TemporaryDirectory

    def checked(*, dir):
        assert dir == temp.resolve()
        return create(dir=dir)

    monkeypatch.setattr(cli_setup.tempfile, "TemporaryDirectory", checked)
    samples, leads = cli_setup._polyglot_smoke(workspace, cli, {"rust": ["example.rs"]})
    assert set(samples) == {"rust"} and not leads
    assert not list(temp.iterdir())
    monkeypatch.setattr(
        cli_setup.tempfile, "gettempdir", lambda: str(alias / ".." / "source")
    )
    with pytest.raises(ValueError, match="external"):
        cli_setup._polyglot_smoke(workspace, cli, {"rust": ["example.rs"]})


def test_doctor_probe_polyglot_all_groups_offline(tmp_path, monkeypatch):
    from factoryline.protocol import POLYGLOT_SUFFIXES

    names = []
    for group, extensions in POLYGLOT_SUFFIXES.items():
        for extension in extensions:
            name = group + extension
            (tmp_path / name).write_text(
                "# sample\n" if group in ("shell", "ruby") else "// sample\n"
            )
            names.append(name)
    monkeypatch.setattr(probes, "_tracked_sources", lambda *_: names)
    inventory = cli_setup._polyglot_probe(tmp_path, cli, False)
    assert inventory["status"] == "info"
    assert inventory["details"]["tracked"] == {
        k: len(v) for k, v in POLYGLOT_SUFFIXES.items()
    }
    real = cli_setup._polyglot_probe(tmp_path, cli, True)
    assert real["status"] == "ok", real
    facts = real["details"]
    assert set(facts["samples"]) == set(POLYGLOT_SUFFIXES)
    assert facts["worker_coverage_verified"] is False
    assert not facts["unsampled"] and not facts["leads"]
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(names)


@pytest.mark.parametrize(
    "change", ["missing", "partial", "oversize", "hash", "unexpected"]
)
def test_doctor_probe_polyglot_rejects_incomplete(tmp_path, monkeypatch, change):
    from factoryline.security_sensors import fast_checks

    path = tmp_path / "sample.rs"
    path.write_bytes(b"x" * 131073 if change == "oversize" else b"// sample\n")
    monkeypatch.setattr(probes, "_tracked_sources", lambda *_: [path.name])
    real = fast_checks.check_file_policy

    def modified(*args, **kwargs):
        report = real(*args, **kwargs)
        if change == "missing":
            report["files"].clear()
        if change == "partial":
            report["gaps"] = ["incomplete"]
        if change == "hash":
            report["files"][0]["sha256"] = "f" * 64
        if change == "unexpected":
            report["files"].append(report["files"][0])
        return report

    injected = SimpleNamespace(_lazy_import=lambda module, name: modified)
    actual = cli_setup._polyglot_probe(tmp_path, injected, True)
    assert actual["status"] == "fail"
    assert actual["details"]["worker_coverage_verified"] is False


def test_doctor_probe_codeql_never_runs_local_binary(tmp_path, monkeypatch):
    binary = tmp_path / "codeql.exe"
    binary.write_bytes(b"untrusted")
    monkeypatch.setattr(probes.shutil, "which", lambda name: str(binary))
    facts = {"details": {"python": 1, "tracked": {"javascript": 1, "php": 1}}}
    report = cli_setup._codeql_probe(tmp_path, cli, facts)
    assert report["status"] == "warn"
    assert report["details"] == dict(
        location="workspace_or_relative",
        profiles=["javascript", "python"],
        executed=False,
        coverage_verified=False,
    )
    monkeypatch.setattr(probes.shutil, "which", lambda name: None)
    assert (
        cli_setup._codeql_probe(tmp_path, cli, facts)["details"]["location"] == "absent"
    )


@pytest.mark.parametrize("dialect", ["sqlite", "postgres", "other", "duplicate"])
def test_doctor_probe_database_contract_offline(tmp_path, dialect):
    path = tmp_path / "factory.database.json"
    text = json.dumps(
        dict(schema="factory.database-context-config.v1", dialect=dialect)
    )
    if dialect == "duplicate":
        text = text[:-1] + ',"dialect":"sqlite"}'
    path.write_text(text)
    result = cli_setup._database_probe(tmp_path, cli)
    assert result["status"] == ("ok" if dialect in ("sqlite", "postgres") else "fail")
    assert not result["details"]["connected"]
    assert path.read_text() == text


def test_doctor_probe_workers_signature_is_never_execution(tmp_path, capsys):
    code = cli.main(
        ["doctor", "--worker-config", "missing.json", "--json", "--root", str(tmp_path)]
    )
    report = json.loads(capsys.readouterr().out)
    assert code == report["exit_code"] == 2
    row = next(r for r in report["checks"] if r["probe_id"] == "worker_plan")
    assert row["status"] == "fail"
    assert row["details"]["executed"] is False
    assert row["details"]["coverage_verified"] is False


def test_doctor_hook_parallel_coordination_in_order(tmp_path, monkeypatch):
    from threading import Barrier

    ready = Barrier(2, timeout=5)

    def coordinated(name):
        ready.wait()
        return name

    monkeypatch.setattr(cli_setup, "_observer", lambda root: coordinated("observer"))
    monkeypatch.setattr(cli_setup, "_janitor", lambda root: coordinated("janitor"))
    assert cli_setup._coordination(tmp_path) == ("observer", "janitor")


def test_doctor_hook_cached_advice_emits_fresh_observer_fault(tmp_path, monkeypatch):
    monkeypatch.setattr(policy, "_cache_location", lambda _: tmp_path / "advisory.json")
    calls = []
    bus = policy.DoctorHookRegistry()
    bus.on("on_observer_transient", lambda event, payload: calls.append(event))

    def run(extra):
        return policy.preflight_doctor_trigger(
            tmp_path, command_name="check", extra=extra, hooks=bus
        )

    run([])
    result = run([probes._probe("observer", "transient", "No history", {})])
    assert result["cached"] and result["exit_code"] == 3
    assert calls == ["on_observer_transient"]


def test_doctor_hook_cached_ide_rechecks_trust(tmp_path, monkeypatch):
    from factoryline import cli_agent

    root = tmp_path / "repo"
    root.mkdir()
    cache = tmp_path / "personal" / "cache.json"
    monkeypatch.setattr(probes, "user_cache_path", lambda: cache)
    monkeypatch.setattr(cli_agent, "_run_cf_doctor", lambda *_: dict(ok=True, url=None))
    pin = tmp_path / "operator.pub"
    monkeypatch.setenv("FACTORY_JANITOR_PUBLIC_KEY", str(pin))
    old = cli_agent._doctor_marker(root)
    monkeypatch.delenv("FACTORY_JANITOR_PUBLIC_KEY")
    assert old != cli_agent._doctor_marker(root)
    monkeypatch.setenv("FACTORY_JANITOR_PUBLIC_KEY", str(pin))
    assert cli_agent._ensure_doctor(root)[1]["ok"]
    pin.write_text("invalid")
    fresh, result = cli_agent._ensure_doctor(root)
    assert not fresh and not result["ok"]


def test_doctor_probe_git_from_project_never_executed(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    fake = tmp_path / "git"
    fake.write_bytes(b"untrusted")
    monkeypatch.setattr(probes.shutil, "which", lambda _: str(fake))
    monkeypatch.setattr(
        probes.subprocess,
        "Popen",
        lambda *_a, **_kw: pytest.fail("workspace executable"),
    )
    with pytest.raises(OSError):
        probes._tracked_sources(tmp_path)


def test_doctor_recovery_default_and_opt_out(tmp_path, monkeypatch):
    from factoryline.cli_studio import _local_check_policy
    from factoryline.runtime_audit_policy import recovery_enabled

    monkeypatch.delenv("FACTORY_DOCTOR_AUTO_REPAIR", raising=False)
    assert recovery_enabled(tmp_path)
    assert cli_setup._automatic(SimpleNamespace(), tmp_path)
    assert not cli_setup._automatic(SimpleNamespace(auto_repair=False), tmp_path)
    _local_check_policy(tmp_path, ("human_approval", False))
    assert not recovery_enabled(tmp_path)
    assert not cli_setup._automatic(SimpleNamespace(auto_repair=True), tmp_path)
    _local_check_policy(tmp_path, ("auto_resolve_safe", True))
    assert not recovery_enabled(tmp_path)
    _local_check_policy(tmp_path, ("auto_resolve_safe", False))
    assert recovery_enabled(tmp_path)
    monkeypatch.setenv("FACTORY_DOCTOR_AUTO_REPAIR", "0")
    assert not recovery_enabled(tmp_path)
    monkeypatch.delenv("FACTORY_DOCTOR_AUTO_REPAIR")
    (tmp_path / ".factory/live-policy/checks.json").write_text("broken")
    assert not recovery_enabled(tmp_path)


@pytest.mark.parametrize("initial,disabled", [(3, False), (3, True), (2, False)])
def test_doctor_no_blind_retry(tmp_path, monkeypatch, initial, disabled, capsys):
    calls = []
    dispatched = []

    def check(*args, **kw):
        calls.append(kw["auto_repair"])
        state = "transient" if initial == 3 else "fail"
        return dict(
            exit_code=initial if len(calls) == 1 else 0,
            report=dict(checks=[dict(status=state, summary="test")], repairs=[]),
        )

    monkeypatch.setattr(policy, "preflight_doctor_trigger", check)
    monkeypatch.delenv("FACTORY_DOCTOR_AUTO_REPAIR", raising=False)
    if disabled:
        monkeypatch.setenv("FACTORY_DOCTOR_AUTO_REPAIR", "0")
    result = policy.automatic_doctor(
        tmp_path, "check", lambda: dispatched.append(True) or 0
    )
    assert result == initial
    assert calls == [not disabled]
    assert not dispatched
    assert "Verify recovery" in capsys.readouterr().err


def test_doctor_restart_verifies_changed_contract(tmp_path, monkeypatch):
    from factoryline import assembly

    monkeypatch.delenv("FACTORY_DOCTOR_AUTO_REPAIR", raising=False)
    path = tmp_path / ".factory/release-contracts/demo.json"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"{}")
    digest = assembly.hashlib.sha256(path.read_bytes()).hexdigest()
    old = dict(
        policy_sha256=digest,
        required_stages=["forge:review"],
        _failed_stage="forge:review",
    )
    monkeypatch.setattr(assembly, "_load_release_checkpoint", lambda *_: old)
    assembly._save_failed_policy(tmp_path, "demo", path, digest)
    assert assembly._mission_restart(tmp_path, "demo", None) == {}
    path.write_bytes(b'{"candidate":{}}')
    result = assembly._mission_restart(tmp_path, "demo", None)
    assert result["restart_failed"].read_bytes() == b"{}"
    assert result["release_contract_path"] == path
    monkeypatch.setenv("FACTORY_DOCTOR_AUTO_REPAIR", "0")
    assert not assembly._mission_restart(tmp_path, "demo", None)
    monkeypatch.delenv("FACTORY_DOCTOR_AUTO_REPAIR")
    old["_failed_stage"] = None
    assert not assembly._mission_restart(tmp_path, "demo", None)


def test_doctor_inventory_does_not_grant_workflow_proof(tmp_path, monkeypatch):
    from factoryline import mcp_setup

    mods, checks = cli_setup.doctor_inventory()
    assert len(mods) == len(checks) > 0
    assert all(info["inventory"] and not info["ok"] for _, info in checks)
    assert mcp_setup.workspace_hygiene_status(tmp_path) == "ok"
    monkeypatch.setattr(update_check.shutil, "which", lambda _: None)
    assert update_check.codeql_location(tmp_path) == "absent"
    assert "temporarily" in policy.version_fault({"timed_out": True})
    assert policy.version_fault({"stderr": "bad version"}) == "version command failed"


def test_doctor_local_git_observations(tmp_path, monkeypatch):
    from factoryline import cli_wrap

    edit = ("edit", "Edit", "src/sample.js")
    assert not cli_wrap.repo_untouched(lambda *_: b"", edit, tmp_path)
    monkeypatch.setattr(cli_wrap, "_check_git", lambda *_: b"")
    assert cli_wrap.js_edits(tmp_path, [edit], lambda *_: True) == {"src/sample.js": 0}


def test_run_doctor_reports_broken_process_without_disclosure(
    tmp_path, monkeypatch, capsys
):
    def broken(*_):
        raise subprocess.SubprocessError("private-output")

    monkeypatch.setattr(cli_setup, "_doctor_action", broken)
    assert (
        cli_setup.run_doctor(cli, True, True, True, SimpleNamespace(root=tmp_path)) == 2
    )
    report = json.loads(capsys.readouterr().out)
    assert report["error"] == "SubprocessError" and "private-output" not in str(report)


@pytest.mark.parametrize(
    "fork,count,limit,failed,expected",
    [
        (False, 426, 7, None, 4),
        (False, 426, 2, None, 2),
        (False, 426, 4, "startup", 1),
        (False, 3, 4, None, 1),
        (True, 426, 7, None, 7),
        (True, 4, 1, None, 1),
    ],
)
def test_doctor_reports_machine_admission(
    tmp_path, monkeypatch, fork, count, limit, failed, expected
):
    guide = dict(effective_cpus=8, process_pool=limit, state="READY")
    monkeypatch.setattr(
        probes.worker_budget,
        "machine_guidance",
        lambda path: guide if path == tmp_path else None,
    )
    monkeypatch.setattr(probes.worker_budget, "spawn_pool_failure", lambda: failed)
    monkeypatch.setattr(probes, "_effective_ram_mib", lambda: (16384, "host"))
    monkeypatch.setattr(probes, "_count_tracked_python_files", lambda path: count)
    result = probes.probe_scan_survivability(tmp_path, can_fork_fn=lambda: fork)
    details = result["details"]
    assert details["machine_guidance"] == guide
    assert details["effective_scan_workers"] == expected
    assert details["cpu_count"] == 8
    assert "up to" in result["summary"]
