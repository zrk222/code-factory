from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from factoryline import review_integrity, test_callback_closure
from factoryline.review_audits import security_scan


@pytest.mark.parametrize(
    ("setup", "mutation", "decorator"),
    [
        (
            "class RunOnCreate(click.Command):\n"
            "    def __init__(self, *args, callback, **kwargs):\n"
            "        callback()\n"
            "        super().__init__(*args, callback=callback, **kwargs)\n",
            "",
            "@click.command('cli', RunOnCreate)",
        ),
        (
            "def eager():\n    def wrap(fn):\n        fn()\n        return fn\n"
            "    return wrap\nclick.command = eager\n",
            "",
            "@click.command()",
        ),
        (
            "def eager():\n    def wrap(fn):\n        fn()\n        return fn\n"
            "    return wrap\n",
            "    monkeypatch.setattr(click, 'command', eager)\n",
            "@click.command()",
        ),
        (
            "def eager():\n    def wrap(fn):\n        fn()\n        return fn\n"
            "    return wrap\nclick.argument = eager\n",
            "",
            "@click.command()\n    @click.argument('arg')",
        ),
        (
            "from unittest.mock import patch as replace\n"
            "def eager():\n    def wrap(fn):\n        fn()\n        return fn\n"
            "    return wrap\nreplace('click.argument', eager).start()\n",
            "",
            "@click.command()\n    @click.argument('arg')",
        ),
        (
            "def eager():\n    def wrap(fn):\n        fn()\n        return fn\n"
            "    return wrap\nproviders = [click]\n"
            "providers[0].command = eager\n",
            "",
            "@click.command()",
        ),
        (
            "def eager():\n    def wrap(fn):\n        fn()\n        return fn\n"
            "    return wrap\nclick.__dict__['command'] = eager\n",
            "",
            "@click.command()",
        ),
        (
            "def eager():\n    def wrap(fn):\n        fn()\n        return fn\n"
            "    return wrap\nprovider = click.command\n"
            "provider.__code__ = eager.__code__\n",
            "",
            "@click.command()",
        ),
    ],
)
def test_uncertain_click_provider_or_callback_is_not_diagnosed(
    tmp_path, setup, mutation, decorator
):
    source = (
        "import click\n"
        + setup
        + "\ndef test_cli(monkeypatch):\n"
        + mutation
        + "    "
        + decorator
        + "\n    def cli(arg=None):\n        assert compute() == 7\n"
    )
    (tmp_path / "test_cli.py").write_text(source, encoding="utf-8")
    report = security_scan(tmp_path, cache_enabled=False)
    assert "QUALITY_WEAK_TEST_ORACLE" not in report["finding_counts"]


def test_ordinary_tests_skip_click_module_walk(tmp_path, monkeypatch):
    walks = []
    monkeypatch.setattr(
        review_integrity, "_click_provider_escapes", lambda *args: walks.append(args)
    )
    (tmp_path / "test_smoke.py").write_text(
        "def test_smoke(): compute()\n", encoding="utf-8"
    )
    report = security_scan(tmp_path, cache_enabled=False)
    assert report["audit_coverage"]["files_audited"] == 1
    assert walks == []


@pytest.mark.parametrize(
    "body",
    [
        "if False:\n        runner.invoke(cli, catch_exceptions=False)",
        "if True:\n        pass\n    else:\n        runner.invoke(cli, catch_exceptions=False)",
        "while False:\n        runner.invoke(cli, catch_exceptions=False)",
        "return\n    runner.invoke(cli, catch_exceptions=False)",
        "raise ValueError()\n    runner.invoke(cli, catch_exceptions=False)",
        "if flag:\n        return\n        runner.invoke(cli, catch_exceptions=False)",
    ],
    ids=[
        "if-false",
        "dead-else",
        "while-false",
        "after-return",
        "after-raise",
        "branch-local-return",
    ],
)
def test_unreachable_command_references_retain_local_weak_warning(tmp_path, body):
    source = (
        "import click\nfrom click.testing import CliRunner\n"
        "def test_behavior():\n"
        "    @click.command()\n    def cli():\n        assert compute() == 7\n"
        "    runner = CliRunner()\n    " + body + "\n"
    )
    (tmp_path / "test_cli.py").write_text(source, encoding="utf-8")
    report = security_scan(tmp_path, cache_enabled=False)
    weak = [
        item
        for item in report["findings"]
        if item["code"] == "QUALITY_WEAK_TEST_ORACLE"
    ]
    assert len(weak) == 1
    assert weak[0]["severity"] == "MEDIUM"
    assert "only referenced in statically unreachable code" in weak[0]["message"]
    assert weak[0]["facts"]["whole_test_oracle"] == "UNASSESSED"
    assert "QUALITY_HOLLOW_TEST" not in report["finding_counts"]


@pytest.mark.parametrize(
    "body",
    [
        "if flag:\n        runner.invoke(cli, catch_exceptions=False)",
        "if True:\n        runner.invoke(cli, catch_exceptions=False)",
        "while flag:\n        runner.invoke(cli, catch_exceptions=False)",
        "try:\n        return\n    finally:\n        runner.invoke(cli, catch_exceptions=False)",
        "try:\n        raise ValueError()\n    except ValueError:\n        runner.invoke(cli, catch_exceptions=False)",
        "if False:\n        pass\n    else:\n        runner.invoke(cli, catch_exceptions=False)",
        "if False:\n        runner.invoke(cli, catch_exceptions=False)\n    capture(cli)",
        "if False:\n        runner.invoke(cli, catch_exceptions=False)\n    inspect(locals())",
        "def later():\n        runner.invoke(cli, catch_exceptions=False)\n    register(later)",
    ],
    ids=[
        "dynamic-if",
        "live-if",
        "dynamic-loop",
        "finally",
        "except",
        "live-else",
        "escape",
        "reflection",
        "closure",
    ],
)
def test_live_or_escaped_command_references_remain_conservative(tmp_path, body):
    (tmp_path / "test_cli.py").write_text(
        "import click\nfrom click.testing import CliRunner\n"
        "def test_behavior():\n"
        "    @click.command()\n    def cli():\n        assert compute() == 7\n"
        "    runner = CliRunner()\n    " + body + "\n",
        encoding="utf-8",
    )
    report = security_scan(tmp_path, cache_enabled=False)
    assert "QUALITY_WEAK_TEST_ORACLE" not in report["finding_counts"]


def test_dead_reference_helper_binds_native_cache_epoch(tmp_path, monkeypatch):
    from factoryline import review_audits as scanner

    helper = test_callback_closure._reference_is_unreachable
    assert helper in test_callback_closure.CACHE_HELPERS
    before = scanner._oracle_context_cache_key(tmp_path, [], {})

    def replacement(*args):
        return False

    monkeypatch.setattr(helper, "__code__", replacement.__code__)
    assert scanner._oracle_context_cache_key(tmp_path, [], {}) != before


_OPT_IN_SHARD_CONFTEST = """import pytest


def pytest_addoption(parser):
    parser.addoption("--shard", type=int, default=None)


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config, items):
    \"\"\"Keep one shard.\"\"\"
    shard = config.getoption("--shard")
    if shard is None:
        return
    items[:] = items[:shard]
"""


def _collection_identity(root, conftest, config):
    from factoryline.pytest_collection_audit import _pytest_collection_config

    (root / "conftest.py").write_text(conftest, encoding="utf-8")
    (root / "pyproject.toml").write_text(config, encoding="utf-8")
    (root / "test_example.py").write_text("def test_a(): assert 1\n", encoding="utf-8")
    return _pytest_collection_config(root, allow_unknown=True)[1]


def test_opt_in_shard_hook_and_disabled_plugins_keep_default_collection(tmp_path):
    config = (
        "[tool.pytest.ini_options]\n"
        'addopts = ["-p", "no:faker", "-p", "no:langsmith_plugin", "-p", "no:cacheprovider"]\n'
    )
    identity = _collection_identity(tmp_path, _OPT_IN_SHARD_CONFTEST, config)
    assert identity.get("collection_state") != "UNKNOWN"
    assert identity["python_functions"] == ["test"]
    # The inert hook stays bound to its exact source and visible in the report.
    (row,) = identity["inactive_collection_hook_sources"]
    raw = (tmp_path / "conftest.py").read_bytes()
    assert row["path"] == "conftest.py"
    assert row["names"] == ["pytest_collection_modifyitems"]
    assert row["options"] == ["--shard"]
    assert row["sha256"] == hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize(
    "flags",
    [
        '["-p", "no:python"]',
        '["-p", "no:main"]',
        '["-p", "no:unittest"]',
        '["-p", "no:conftest"]',
        '["-p", "no:funcmanage"]',
        '["-p", "no:session"]',
        '["-p", "no:capturemanager"]',
        "\"'--shard=1'\"",
        '"\'--shard=1"',
        '["-p", "no:"]',
        '["-p", "faker"]',
        '["-p"]',
        '["-pno:python"]',
        '["-p", "no:faker", "--shard=1"]',
        '["--shard", "1"]',
        '["--sha=1"]',
        '["@flags.txt"]',
    ],
)
def test_collection_flags_that_can_change_selection_stay_unknown(tmp_path, flags):
    config = f"[tool.pytest.ini_options]\naddopts = {flags}\n"
    identity = _collection_identity(tmp_path, _OPT_IN_SHARD_CONFTEST, config)
    assert identity["collection_state"] == "UNKNOWN"


@pytest.mark.parametrize(
    "before, after",
    [
        ("default=None", "default=1"),
        (", default=None", ""),
        ('addoption("--shard"', 'addoption("--other"'),
        ("if shard is None:", "if shard is not None:"),
        ("        return\n", "        items.clear()\n        return\n"),
        ("    shard = config", "    items.clear()\n    shard = config"),
        ("(config, items)", "(config, items=[].clear())"),
        ("trylast=True", "wrapper=items()"),
        ("@pytest.hookimpl(trylast=True)", "@wrap"),
        (
            "def pytest_collection_modifyitems",
            "async def pytest_collection_modifyitems",
        ),
        ("import pytest\n", "import pytest\npytest_plugins = ['x']\n"),
        ("import pytest\n", "import pytest\ndef pytest_itemcollected(item): pass\n"),
        (
            "import pytest\n",
            "import pytest\ndef pytest_configure(config): config.option.shard = 1\n",
        ),
        (
            "import pytest\n",
            "import pytest\ndef pytest_configure(config): vars(config)\n",
        ),
        ("import pytest\n", "import pytest\nNAME = '--shard'\n"),
        (
            "parser.addoption(",
            "parser.addini('x', 'y')\n    parser = other\n    parser.addoption(",
        ),
    ],
)
def test_collection_hook_without_an_inactive_proof_stays_unknown(
    tmp_path, before, after
):
    assert before in _OPT_IN_SHARD_CONFTEST
    conftest = _OPT_IN_SHARD_CONFTEST.replace(before, after, 1)
    identity = _collection_identity(tmp_path, conftest, "[tool.pytest.ini_options]\n")
    assert identity["collection_state"] == "UNKNOWN"


@pytest.mark.parametrize(
    "extra",
    [
        "def _drop(config, items): items.clear()\npytest_collection_modifyitems = _drop",
        "from helper import drop as pytest_collection_modifyitems",
        "from helper import *",
        "def _d(config, items): pass\npytest_collection_modifyitems.__code__ = _d.__code__",
        "from helper import add as pytest_addoption",
        "import helper as pytest",
        "from helper import pytest",
        "import pytest.helper as pytest",
        "pytest = object()",
        "pytest.hookimpl = print",
        "if True:\n    del pytest_addoption",
        "from helper import f\ndef pytest_sessionstart(session): f(session.config)",
        "import sys\nsys.modules['pytest'] = None",
    ],
)
def test_replaced_hook_names_keep_the_collection_unknown(tmp_path, extra):
    conftest = f"{_OPT_IN_SHARD_CONFTEST}\n{extra}\n"
    identity = _collection_identity(tmp_path, conftest, "[tool.pytest.ini_options]\n")
    assert identity["collection_state"] == "UNKNOWN"


def test_quoted_ini_option_keeps_the_hook_unknown(tmp_path):
    (tmp_path / "pytest.ini").write_text(
        '[pytest]\naddopts = "--shard=1"\n', encoding="utf-8"
    )
    identity = _collection_identity(tmp_path, _OPT_IN_SHARD_CONFTEST, "")
    assert identity["path"] == "pytest.ini"
    assert identity["collection_state"] == "UNKNOWN"


def test_second_conftest_that_touches_options_keeps_the_hook_unknown(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "conftest.py").write_text(
        "def pytest_configure(config): config.option.shard = 1\n", encoding="utf-8"
    )
    identity = _collection_identity(
        tmp_path, _OPT_IN_SHARD_CONFTEST, "[tool.pytest.ini_options]\n"
    )
    assert identity["collection_state"] == "UNKNOWN"


def test_this_repository_has_a_known_pytest_collection():
    from factoryline.pytest_collection_audit import _pytest_collection_config

    root = Path(__file__).resolve().parents[1]
    files = [root / "tests" / "conftest.py"]
    identity = _pytest_collection_config(root, files, allow_unknown=True)[1]
    assert identity.get("collection_state") != "UNKNOWN"
