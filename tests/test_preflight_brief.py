import os
import json
import subprocess

import pytest

from factoryline.mcp_replay import factory_preflight_brief

TARGET = "factoryline/leaf.py"


@pytest.fixture
def repo(tmp_path):
    for folder in ("factoryline", "tests", "docs/evidence"):
        (tmp_path / folder).mkdir(parents=True)
    (tmp_path / TARGET).write_text("# line\n" * 980)
    (tmp_path / "factoryline/caller.py").write_text("from .leaf import run\nrun()\n")
    (tmp_path / "tests/test_leaf.py").write_text("raise RuntimeError()\n")
    for args in (
        ["init"],
        ["add", "."],
        [
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "commit",
            "-m",
            "fixture",
        ],
    ):
        subprocess.run(["git", *args], cwd=tmp_path, check=True)
    return tmp_path


def test_brief(repo):
    first = factory_preflight_brief(repo, [TARGET])
    prefix, digest = first["brief_sha"].split(":")
    assert prefix == "sha256" and len(bytes.fromhex(digest)) == 32
    target = first["targets"][0]
    assert target["grade_scope"] == "lines"
    assert target["headroom_lines"] == 20
    assert target["edit_guidance"] == "hook_only_extract_logic_to_leaf"
    assert target["one_hop_callers"] == ["factoryline/caller.py:2 (run)"]
    assert first["recommended_tests"] == ["pytest -q tests/test_leaf.py"]
    second = factory_preflight_brief(repo, [TARGET])
    assert second["cached"] and second["brief_sha"] == first["brief_sha"]
    assert json.dumps(second) == json.dumps(factory_preflight_brief(repo, [TARGET]))
    (repo / TARGET).write_text("# other\n" * 980)
    assert factory_preflight_brief(repo, [TARGET])["brief_sha"] != first["brief_sha"]


def test_recall(repo):
    first = factory_preflight_brief(repo, [TARGET])
    manifest = repo / "docs/evidence/recall-registered-exposed-161-manifest.json"
    warning = dict(recall_id="example", applies_to=TARGET, summary="Keep the caller")
    manifest.write_text(
        json.dumps({"recall_warnings": [warning, dict(warning, applies_to="other.py")]})
    )
    brief = factory_preflight_brief(repo, [TARGET])
    assert brief["brief_sha"] != first["brief_sha"]
    assert brief["recall_warnings"] == [warning]
    assert factory_preflight_brief(repo, [TARGET], 0, 0)["recall_warnings"] == []


def test_escape(repo):
    with pytest.raises(ValueError):
        factory_preflight_brief(repo, ["../outside.py"])


def test_caller_edit_with_restored_mtime_is_not_cached(repo):
    caller = repo / "factoryline/caller.py"
    prior = factory_preflight_brief(repo, [TARGET])
    stamp = caller.stat()
    caller.write_bytes(caller.read_bytes().replace(b".leaf", b".next"))
    os.utime(caller, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    current = factory_preflight_brief(repo, [TARGET])
    assert not current["cached"]
    assert current["brief_sha"] != prior["brief_sha"]
    assert current["targets"][0]["one_hop_callers"] == []
