"""Update notifier — reports, never installs."""

from __future__ import annotations

from factoryline import __version__

import json

import pytest

from factoryline.cli import (
    _interactive_update_check_allowed,
    _notify_interactive_update,
)
from factoryline.update_notifier import UpdateNotifierError
from factoryline.update_notifier import check_for_update as check_update_manifest
from factoryline.update_check import (
    _parse_version,
    check_for_update,
    render,
    user_cache_path,
)


def test_version_comparison_orders_correctly():
    assert _parse_version("0.26.0") > _parse_version("0.24.2")
    assert _parse_version("0.10.0") > _parse_version("0.9.9")


def test_non_numeric_suffix_is_dropped_not_guessed():
    """A wrong ordering here would tell someone to downgrade."""
    assert _parse_version("1.2.3rc1") == (1, 2, 3)
    assert _parse_version("1.2.dev") == (1, 2)


def test_offline_returns_unavailable_and_does_not_raise(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise OSError("no network")

    monkeypatch.setattr("urllib.request.urlopen", boom)
    result = check_for_update(tmp_path, force=True)
    assert result["status"] == "unavailable"
    assert "not an error" in result["note"]


def test_result_never_carries_an_install_side_effect(tmp_path, monkeypatch):
    """The action is a string for a human to run, never something executed."""
    monkeypatch.setattr(
        "urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(OSError())
    )
    result = check_for_update(tmp_path, force=True)
    assert result["action"] is None
    assert "never installs" in result["note"] or "not an error" in result["note"]


def test_ahead_of_index_is_reported_plainly(tmp_path, monkeypatch):
    class FakeResponse:
        def read(self, _limit):
            return json.dumps({"info": {"version": "0.0.1"}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResponse())
    result = check_for_update(tmp_path, force=True)
    assert result["status"] == "ahead_of_index"
    assert "never published" in result["note"]


def test_render_tells_the_user_nothing_changed(tmp_path, monkeypatch):
    class FakeResponse:
        def read(self, _limit):
            return json.dumps({"info": {"version": "99.0.0"}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResponse())
    text = render(check_for_update(tmp_path, force=True))
    assert "--upgrade factoryline-code-factory==99.0.0" in text
    assert "Nothing was changed" in text


def test_upgrade_command_targets_the_running_environment(tmp_path, monkeypatch):
    """A bare pip may belong to another environment than the one running factory."""
    import sys

    from factoryline import update_check

    monkeypatch.setattr(update_check, "_has_pip", lambda: True)
    action = update_check._make_result("99.0.0", "now", cached=False)["action"]
    assert action == (
        f'"{sys.executable}" -m pip install --upgrade factoryline-code-factory==99.0.0'
    )
    monkeypatch.setattr(update_check, "_has_pip", lambda: False)
    action = update_check._make_result("99.0.0", "now", cached=False)["action"]
    assert update_check._upgrade_command("99.0.0") == action
    assert action == (
        f'uv pip install --python "{sys.executable}" '
        "--upgrade factoryline-code-factory==99.0.0"
    )


def test_update_check_uses_project_cache_for_explicit_command_and_reuses_it(
    tmp_path, monkeypatch
):
    calls = []

    class FakeResponse:
        def read(self, _limit):
            calls.append("network")
            return json.dumps({"info": {"version": "99.0.0"}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResponse())
    first = check_for_update(tmp_path, force=True)
    second = check_for_update(tmp_path)
    assert first["status"] == second["status"] == "update_available"
    assert first["cached"] is False
    assert second["cached"] is True
    assert calls == ["network"]


def test_cache_is_rejected_when_timestamp_is_naive(tmp_path, monkeypatch):
    cache_path = tmp_path / ".factory" / "update-check.json"
    cache_path.parent.mkdir()
    cache_path.write_text(
        json.dumps(
            {
                "package": "factoryline-code-factory",
                "installed": __version__,
                "latest": "99.0.0",
                "status": "update_available",
                "checked_at": "2026-09-26T12:00:00",
            }
        ),
        encoding="utf-8",
    )
    calls = []

    class FakeResponse:
        def read(self, _limit):
            calls.append("network")
            return json.dumps({"info": {"version": __version__}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResponse())
    result = check_for_update(tmp_path)
    assert result["status"] == "current"
    assert result["cached"] is False
    assert calls == ["network"]


def test_unavailable_result_is_cached_for_a_day_without_repeated_timeout(
    tmp_path, monkeypatch
):
    calls = []

    def unavailable(*_args, **_kwargs):
        calls.append("network")
        raise OSError("offline")

    monkeypatch.setattr("urllib.request.urlopen", unavailable)
    first = check_for_update(tmp_path, force=True)
    second = check_for_update(tmp_path)
    assert first["status"] == second["status"] == "unavailable"
    assert first["cached"] is False
    assert second["cached"] is True
    assert calls == ["network"]


def test_overlong_cached_version_is_ignored_safely(tmp_path, monkeypatch):
    cache_path = tmp_path / ".factory" / "update-check.json"
    cache_path.parent.mkdir()
    cache_path.write_text(
        json.dumps(
            {
                "package": "factoryline-code-factory",
                "installed": __version__,
                "latest": "9" * 5_000,
                "status": "update_available",
                "checked_at": "2026-09-26T12:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    calls = []

    class FakeResponse:
        def read(self, _limit):
            calls.append("network")
            return json.dumps({"info": {"version": __version__}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResponse())
    result = check_for_update(tmp_path)
    assert result["status"] == "current"
    assert result["cached"] is False
    assert calls == ["network"]


def test_user_cache_is_outside_project_and_uses_platform_location(tmp_path):
    windows = user_cache_path(
        environ={"LOCALAPPDATA": str(tmp_path / "local")},
        system="Windows",
        home=tmp_path,
    )
    linux = user_cache_path(
        environ={"XDG_CACHE_HOME": str(tmp_path / "xdg")},
        system="Linux",
        home=tmp_path,
    )
    assert windows == tmp_path / "local" / "CodeFactory" / "cache" / "update-check.json"
    assert linux == tmp_path / "xdg" / "code-factory" / "update-check.json"


class _TTY:
    def isatty(self):
        return True


class _Pipe:
    def isatty(self):
        return False


def test_automatic_update_check_is_limited_to_successful_human_cli_runs():
    tty = _TTY()
    assert _interactive_update_check_allowed(
        ["audit"], stdin=tty, stderr=tty, environ={}
    )
    for argv, environment, input_stream, error_stream in (
        (["audit", "--json"], {}, tty, tty),
        (["version"], {}, tty, tty),
        (["studio"], {}, tty, tty),
        (["mcp", "serve"], {}, tty, tty),
        (["audit"], {"CI": "true"}, tty, tty),
        (["audit"], {"FACTORY_DISABLE_UPDATE_CHECK": "1"}, tty, tty),
        (["audit"], {}, _Pipe(), tty),
    ):
        assert not _interactive_update_check_allowed(
            argv, stdin=input_stream, stderr=error_stream, environ=environment
        )
    assert _interactive_update_check_allowed(
        ["audit"], stdin=tty, stderr=tty, environ={}
    )


def test_automatic_notice_prints_to_stderr_and_never_runs_on_failure(monkeypatch):
    from io import StringIO

    class TTYBuffer(StringIO):
        def isatty(self):
            return True

    output = TTYBuffer()
    latest = {
        "status": "update_available",
        "installed": "0.46.9",
        "latest": "99.0.0",
        "action": "pip install --upgrade factoryline-code-factory==99.0.0",
    }
    monkeypatch.setattr(
        "factoryline.update_check.check_for_update", lambda **kwargs: latest
    )
    monkeypatch.setattr(
        "factoryline.update_check.render", lambda result: "UPDATE NOTICE"
    )
    # This test covers output behavior; CI suppression is covered separately.
    # GitHub Actions sets CI/GITHUB_ACTIONS, which must not affect this seam.
    monkeypatch.setattr(
        "factoryline.cli._interactive_update_check_allowed", lambda *_args: True
    )
    monkeypatch.setattr("factoryline.cli.sys.stderr", output)
    monkeypatch.setattr("factoryline.cli.sys.stdin", TTYBuffer())
    _notify_interactive_update(["audit"], 0)
    assert output.getvalue() == "UPDATE NOTICE\n"
    output.seek(0)
    output.truncate(0)
    _notify_interactive_update(["audit"], 1)
    assert output.getvalue() == ""


def test_cli_main_runs_notice_after_successful_dispatch_only(monkeypatch):
    import factoryline.cli as cli

    checks = []
    monkeypatch.setattr(cli, "_dispatch", lambda _argv: 0)
    monkeypatch.setattr(
        cli,
        "_notify_interactive_update",
        lambda argv, code: checks.append((argv, code)),
    )
    monkeypatch.setattr(
        "factoryline.ops_telemetry.is_read_only_command", lambda _argv: True
    )
    assert cli.main(["doctor"]) == 0
    assert checks == [(["doctor"], 0)]

    monkeypatch.setattr(cli, "_dispatch", lambda _argv: 1)
    assert cli.main(["doctor"]) == 1
    assert checks == [(["doctor"], 0), (["doctor"], 1)]


def _update_manifest():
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
    notice = check_update_manifest("0.46.7", _update_manifest())

    assert notice["marker"] == "UPDATE_AVAILABLE"

    assert notice["latest_version"] == "0.46.9"

    assert all(value is False for value in notice["authority"].values())

    assert check_update_manifest("0.46.9", _update_manifest())["marker"] == "UP_TO_DATE"


def test_update_manifest_rejects_wrong_channel_or_invalid_version() -> None:
    with pytest.raises(UpdateNotifierError, match="channel"):
        check_update_manifest("0.46.7", {**_update_manifest(), "channel": "nightly"})

    with pytest.raises(UpdateNotifierError, match="semantic version"):
        check_update_manifest("latest", _update_manifest())


def test_update_command_uses_local_manifest_and_refuses_missing_file(tmp_path, capsys):
    from factoryline.cli import main

    path = tmp_path / "manifest.json"
    args = [
        "update",
        "--manifest",
        str(path),
        "--installed-version",
        "0.46.7",
        "--json",
    ]
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)["marker"] == "UPDATE_CHECK_REFUSED"
    path.write_text(json.dumps(_update_manifest()), encoding="utf8")
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["marker"] == "UPDATE_AVAILABLE"


def test_update_fast_path_and_mcp_validate_once_with_identical_output(
    tmp_path, monkeypatch, capsys
):
    from unittest.mock import Mock
    from factoryline import cli, mcp, update_notifier as notices

    path = tmp_path / "releases.json"
    manifest = _update_manifest()
    manifest["releases"].reverse()
    path.write_text(json.dumps(manifest), encoding="utf8")
    args = ["update", "--manifest", str(path), "--installed-version", "0.46.7"]
    assert vars(cli.group_parser("update").parse_args(args)) == vars(
        cli._build_parser().parse_args(args)
    )
    monkeypatch.setattr(
        cli, "_build_parser", lambda *a, **kw: pytest.fail("full parser used")
    )
    validate = Mock(wraps=notices.validate_manifest)
    monkeypatch.setattr(notices, "validate_manifest", validate)
    assert cli.main([*args, "--json"]) == 0
    notice = json.loads(capsys.readouterr().out)
    assert notice["latest_version"] == "0.46.9"
    assert validate.call_count == 1
    reply = mcp._update_status(
        tmp_path, {"manifest_path": path.name, "installed_version": "0.46.7"}
    )
    assert reply["notice"] == notice
    assert validate.call_count == 2
    manifest["releases"][0]["version"] = "invalid"
    path.write_text(json.dumps(manifest), encoding="utf8")
    with pytest.raises(UpdateNotifierError):
        notices.read_manifest(path)
    assert cli.main([*args, "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["marker"] == "UPDATE_CHECK_REFUSED"


def test_update_interactive_guidance_preserves_pipe_marker(
    tmp_path, monkeypatch, capsys
):
    import sys
    from factoryline.update_notifier import run
    from factoryline.cli import group_parser

    path = tmp_path / "releases.json"
    args = group_parser("update").parse_args(
        ["update", "--manifest", str(path), "--installed-version", "0.46.7"]
    )
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    assert run(args) == 1
    assert "--manifest" in capsys.readouterr().out
    path.write_text(json.dumps(_update_manifest()), encoding="utf8")
    assert run(args) == 0
    output = capsys.readouterr().out
    assert "0.46.7" in output and "0.46.9" in output
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    assert run(args) == 0
    assert capsys.readouterr().out == "UPDATE_AVAILABLE\n"


def test_check_manifest_file_rejects_duplicates_even_below_latest_version(tmp_path):
    from factoryline.update_notifier import check_manifest_file

    manifest = _update_manifest()
    manifest["releases"].append(manifest["releases"][-1])
    path = tmp_path / "releases.json"
    path.write_text(json.dumps(manifest), encoding="utf8")
    with pytest.raises(UpdateNotifierError, match="unique"):
        check_manifest_file("0.46.7", path)
