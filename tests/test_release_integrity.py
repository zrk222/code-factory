"""Regression coverage for release integrity, release decision."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import runpy
import struct
import subprocess
import tempfile
import textwrap
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

import pytest

import factoryline.mission_control_status as mission_control
import factoryline.release_integrity as decision
from factoryline import release_candidate as candidate
from factoryline.cli import main
from factoryline.mcp import dispatch
from factoryline.release_integrity import (
    release_decision_card,
    release_workflow_decision_projection,
    render_release_decision_card,
)
from scripts.jetbrains_marketplace_measurement import (
    BASELINE_SCHEMA,
    MEASUREMENT_SCHEMA,
    BaselineError,
    build_measurement,
    load_baseline,
)
from scripts.jetbrains_release_artifact import (
    ArtifactError,
    create_manifest,
    verify_manifest,
)

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/publish.yml"


def _snippet(marker, workflow=WORKFLOW):
    assert workflow.resolve().parent == WORKFLOW.parent
    text = workflow.read_text(encoding="utf-8")
    section = text.split(marker, 1)[1]
    source = textwrap.dedent(
        section.split("<<'PY'\n", 1)[1].split("\n          PY", 1)[0]
    )

    def run_step():
        # Execute the checked-in step as a script, with the test's patched API.
        with tempfile.TemporaryDirectory() as tmp:
            step = Path(tmp) / "workflow_step.py"
            step.write_text(source, encoding="utf-8")
            runpy.run_path(str(step), run_name="__main__")

    return run_step


@pytest.mark.parametrize(
    "profile,python_version,platform,eligible",
    [
        ("dev,enterprise,hosted", "3.12.16", "Linux-6.11", True),
        (None, "3.12.16", "Linux-6.11", False),
        ("dev,enterprise,hosted", "3.11.9", "Linux-6.11", False),
        ("dev,enterprise,hosted", "3.12.16", "Windows-11", False),
    ],
)
def test_publish_reuses_only_matching_signed_python_profile(
    tmp_path, monkeypatch, profile, python_version, platform, eligible
):
    from factoryline import signed_receipts

    def fetch(commit, directory):
        assert commit == "c" * 40
        assert directory == tmp_path / "ci-release-evidence"
        return {
            "environment": {
                "tests": {
                    "test_profile": profile,
                    "python": python_version,
                    "platform": platform,
                }
            }
        }

    monkeypatch.setattr(signed_receipts, "fetch_ci_receipt", fetch)
    monkeypatch.setenv("CANDIDATE_COMMIT", "c" * 40)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    run_step = _snippet(
        "- name: Require attested clean-runner evidence for this commit"
    )
    run_step()
    assert output.read_text() == f"release_tests_verified={str(eligible).lower()}\n"


@pytest.mark.parametrize(
    "tag,actor,exception,core_only,accepted",
    [
        ("v0.49.5", "zrk222", "v0.49.5", "false", True),
        ("v0.49.5", "zrk222", "", "false", False),
        ("v0.49.5", "other-user", "v0.49.5", "false", False),
        ("v0.49.6", "zrk222", "v0.49.5", "false", False),
        ("v0.49.4", "zrk222", "v0.49.5", "false", False),
        ("v0.52.8", "zrk222", "v0.52.8", "true", True),
        ("v0.52.8", "zrk222", "v0.52.8", "false", False),
        ("v0.52.9", "zrk222", "v0.52.8", "true", False),
        ("v0.52.9", "zrk222", "v0.52.9", "true", True),
        ("v0.52.9", "zrk222", "", "true", False),
        ("v0.52.9", "zrk222", "v0.52.9", "false", False),
        ("v0.52.9", "other-user", "v0.52.9", "true", False),
        ("v0.52.10", "zrk222", "v0.52.9", "true", False),
        ("v0.52.10", "zrk222", "v0.52.10", "true", True),
        ("v0.52.10", "zrk222", "v0.52.10", "false", False),
        ("v0.52.10", "other-user", "v0.52.10", "true", False),
        ("v0.52.10", "zrk222", "", "true", False),
        ("v0.52.11", "zrk222", "v0.52.10", "true", False),
        ("v0.52.11", "zrk222", "v0.52.11", "true", True),
        ("v0.52.11", "zrk222", "v0.52.11", "false", False),
        ("v0.52.11", "other-user", "v0.52.11", "true", False),
        ("v0.52.11", "zrk222", "", "true", False),
        ("v0.52.12", "zrk222", "v0.52.11", "true", False),
        ("v0.52.12", "zrk222", "v0.52.12", "true", True),
        ("v0.52.12", "zrk222", "v0.52.12", "false", False),
        ("v0.52.12", "other-user", "v0.52.12", "true", False),
        ("v0.52.12", "zrk222", "", "true", False),
        ("v0.52.13", "zrk222", "v0.52.12", "true", False),
        ("v0.53.0", "zrk222", "v0.52.12", "true", False),
        ("v0.53.0", "zrk222", "v0.53.0", "true", True),
        ("v0.53.0", "zrk222", "v0.53.0", "false", False),
        ("v0.53.0", "other-user", "v0.53.0", "true", False),
        ("v0.53.0", "zrk222", "", "true", False),
        ("v0.53.1", "zrk222", "v0.53.0", "true", False),
        ("v0.53.1", "zrk222", "v0.53.1", "true", True),
        ("v0.53.1", "zrk222", "v0.53.1", "false", False),
        ("v0.53.1", "other-user", "v0.53.1", "true", False),
        ("v0.53.1", "zrk222", "", "true", False),
        ("v0.54.0", "zrk222", "v0.53.1", "true", False),
        ("v0.54.0", "zrk222", "v0.54.0", "true", True),
        ("v0.54.0", "zrk222", "v0.54.0", "false", False),
        ("v0.54.0", "other-user", "v0.54.0", "true", False),
        ("v0.54.0", "zrk222", "", "true", False),
        ("v0.54.1", "zrk222", "v0.54.0", "true", False),
        ("v0.53.2", "zrk222", "v0.53.1", "true", False),
        ("v0.54.1", "zrk222", "v0.54.0", "true", False),
        ("v0.54.1", "zrk222", "v0.54.1", "true", True),
        ("v0.54.2", "zrk222", "v0.54.2", "true", True),
        ("v0.55.0", "zrk222", "v0.55.0", "true", True),
        ("v0.56.0", "zrk222", "v0.56.0", "true", True),
        ("v0.56.1", "zrk222", "v0.56.1", "true", True),
        ("v0.56.2", "zrk222", "v0.56.2", "true", True),
        ("v0.56.3", "zrk222", "v0.56.3", "true", True),
        ("v0.56.4", "zrk222", "v0.56.4", "true", True),
        ("v0.56.5", "zrk222", "v0.56.5", "true", True),
        ("v0.56.6", "zrk222", "v0.56.6", "true", True),
        ("v0.56.7", "zrk222", "v0.56.7", "true", True),
        ("v0.56.8", "zrk222", "v0.56.8", "true", True),
        ("v0.54.1", "zrk222", "v0.54.1", "false", False),
        ("v0.54.2", "zrk222", "v0.54.2", "false", False),
        ("v0.55.0", "zrk222", "v0.55.0", "false", False),
        ("v0.56.0", "zrk222", "v0.56.0", "false", False),
        ("v0.56.1", "zrk222", "v0.56.1", "false", False),
        ("v0.56.2", "zrk222", "v0.56.2", "false", False),
        ("v0.56.3", "zrk222", "v0.56.3", "false", False),
        ("v0.56.4", "zrk222", "v0.56.4", "false", False),
        ("v0.56.5", "zrk222", "v0.56.5", "false", False),
        ("v0.56.6", "zrk222", "v0.56.6", "false", False),
        ("v0.56.7", "zrk222", "v0.56.7", "false", False),
        ("v0.56.8", "zrk222", "v0.56.8", "false", False),
        ("v0.54.1", "other-user", "v0.54.1", "true", False),
        ("v0.54.2", "other-user", "v0.54.2", "true", False),
        ("v0.55.0", "other-user", "v0.55.0", "true", False),
        ("v0.56.0", "other-user", "v0.56.0", "true", False),
        ("v0.56.1", "other-user", "v0.56.1", "true", False),
        ("v0.56.2", "other-user", "v0.56.2", "true", False),
        ("v0.56.3", "other-user", "v0.56.3", "true", False),
        ("v0.56.4", "other-user", "v0.56.4", "true", False),
        ("v0.56.5", "other-user", "v0.56.5", "true", False),
        ("v0.56.6", "other-user", "v0.56.6", "true", False),
        ("v0.56.7", "other-user", "v0.56.7", "true", False),
        ("v0.56.8", "other-user", "v0.56.8", "true", False),
        ("v0.54.1", "zrk222", "", "true", False),
        ("v0.54.2", "zrk222", "", "true", False),
        ("v0.55.0", "zrk222", "", "true", False),
        ("v0.56.0", "zrk222", "", "true", False),
        ("v0.56.1", "zrk222", "", "true", False),
        ("v0.56.2", "zrk222", "", "true", False),
        ("v0.56.3", "zrk222", "", "true", False),
        ("v0.56.4", "zrk222", "", "true", False),
        ("v0.56.5", "zrk222", "", "true", False),
        ("v0.56.6", "zrk222", "", "true", False),
        ("v0.56.7", "zrk222", "", "true", False),
        ("v0.56.8", "zrk222", "", "true", False),
        ("v0.54.2", "zrk222", "v0.54.1", "true", False),
        ("v0.55.0", "zrk222", "v0.54.2", "true", False),
        ("v0.56.0", "zrk222", "v0.54.2", "true", False),
        ("v0.56.1", "zrk222", "v0.54.2", "true", False),
        ("v0.55.1", "zrk222", "v0.55.0", "true", False),
        ("v0.56.1", "zrk222", "v0.56.0", "true", False),
        ("v0.56.2", "zrk222", "v0.56.1", "true", False),
        ("v0.56.3", "zrk222", "v0.56.2", "true", False),
        ("v0.56.4", "zrk222", "v0.56.3", "true", False),
        ("v0.56.5", "zrk222", "v0.56.4", "true", False),
        ("v0.56.6", "zrk222", "v0.56.4", "true", False),
        ("v0.56.7", "zrk222", "v0.56.4", "true", False),
        ("v0.56.8", "zrk222", "v0.56.4", "true", False),
        ("v0.53.2", "zrk222", "v0.53.2", "true", False),
        ("v0.52.13", "zrk222", "v0.52.13", "true", False),
        ("v0.52.3", "zrk222", "v0.52.3", "true", False),
        ("v0.52.4", "zrk222", "v0.52.4", "true", False),
    ],
)
@pytest.mark.parametrize("recent_count", [1, 4])
def test_publish_guard_limits_exact_historical_approvals(
    tmp_path, monkeypatch, tag, actor, exception, core_only, accepted, recent_count
):
    monkeypatch.chdir(tmp_path)
    now = datetime.now(timezone.utc)
    Path("release-train.json").write_text(
        json.dumps(
            {
                "cadence": {
                    "effective_at": (now - timedelta(days=31)).isoformat(),
                    "max_releases_30d": 4,
                    "minimum_days_between_releases": 7,
                }
            }
        )
    )
    Path("release-history.json").write_text(
        json.dumps(
            [
                [
                    {
                        "draft": False,
                        "published_at": (now - timedelta(days=1)).isoformat(),
                    }
                ]
                * recent_count
            ]
        )
    )
    for key, value in {
        "RUNNER_TEMP": str(tmp_path),
        "RELEASE_TAG": tag,
        "CADENCE_EXCEPTION_TAG": exception,
        "CORE_ONLY": core_only,
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "GITHUB_ACTOR": actor,
    }.items():
        monkeypatch.setenv(key, value)
    run_step = _snippet(
        "- name: Enforce cadence using actual GitHub publication timestamps"
    )
    if accepted:
        run_step()
        assert (tmp_path / "output").read_text() == f"exception_tag={tag}\n"
    else:
        with pytest.raises(SystemExit):
            run_step()


def test_publish_0495_protected_exception_round_trips_exact_source_run(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    Path(".factory").mkdir()
    Path("contract.json").write_text(json.dumps({"approved_by": "zrk222"}))
    Path("release-train.json").write_text(
        json.dumps({"cadence": {"exceptions_enabled": False}})
    )
    for key, value in {
        "RELEASE_CONTRACT_PATH": "contract.json",
        "RELEASE_TAG": "v0.49.5",
        "CADENCE_EXCEPTION_TAG": "v0.49.5",
        "GITHUB_ACTOR": "zrk222",
        "GITHUB_ACTIONS": "true",
        "GITHUB_RUN_ID": "12345",
        "GITHUB_RUN_ATTEMPT": "2",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(subprocess, "check_output", lambda *args, **kwargs: "a" * 40)
    run_step = _snippet(
        "- name: Require sealed release candidate preflight before external publication"
    )
    run_step()
    path = Path(".factory/core-cadence-exception.json")
    result = candidate._cadence_exception_payload(
        tmp_path,
        path,
        {"version": "0.49.5", "commit": "a" * 40},
        "core",
        "v0.49.5",
        {"approved_by": "zrk222"},
    )
    assert result["monthly_cap_exception"] is True
    assert result["one_time_version_opt_in"] == "0.49.5"
    assert result["workflow_run_attempt"] == "2"
    assert result["source_commit"] == "a" * 40
    text = WORKFLOW.read_text(encoding="utf-8")
    assert (
        '"$RELEASE_TAG" == "v0.49.5" || "$RELEASE_TAG" == "v0.49.6" '
        "]]; then source_args=(--source CHANGELOG.md)" in text
    )
    assert "signed_receipts fetch-ci" in text
    assert "environment: pypi" in text
    assert "cadence_exception_tag:" in text


@pytest.mark.parametrize(
    "tag,actor,opt_in,accepted",
    [
        ("v0.49.6", "zrk222", "true", True),
        ("v0.49.6", "zrk222", "false", False),
        ("v0.49.6", "other-user", "true", False),
        ("v0.49.5", "zrk222", "true", False),
        ("v0.49.7", "zrk222", "true", False),
    ],
)
@pytest.mark.parametrize("recent_count", [1, 4])
@pytest.mark.parametrize("opt_in_version", ["0.49.6", "0.50.0", "0.50.1"])
def test_publish_0496_guard_keeps_cooldown_cap_and_exact_owner(
    tmp_path, monkeypatch, tag, actor, opt_in, accepted, recent_count, opt_in_version
):
    tag = "v" + opt_in_version if tag == "v0.49.6" else tag
    monkeypatch.chdir(tmp_path)
    now = datetime.now(timezone.utc)
    Path("release-train.json").write_text(
        json.dumps(
            {
                "cadence": {
                    "effective_at": (now - timedelta(days=31)).isoformat(),
                    "max_releases_30d": 4,
                    "minimum_days_between_releases": 7,
                }
            }
        )
    )
    Path("release-history.json").write_text(
        json.dumps(
            [
                [
                    {
                        "draft": False,
                        "published_at": (now - timedelta(days=1)).isoformat(),
                    }
                ]
                * recent_count
            ]
        )
    )
    for key, value in {
        "RUNNER_TEMP": str(tmp_path),
        "RELEASE_TAG": tag,
        "CADENCE_EXCEPTION_TAG": "v" + opt_in_version if opt_in == "true" else "",
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "GITHUB_ACTOR": actor,
        "CORE_ONLY": "true",
    }.items():
        monkeypatch.setenv(key, value)
    run_step = _snippet(
        "- name: Enforce cadence using actual GitHub publication timestamps"
    )
    if accepted:
        run_step()
    else:
        with pytest.raises(SystemExit):
            run_step()


@pytest.mark.parametrize(
    "version",
    [
        "0.49.6",
        "0.50.0",
        "0.50.1",
        "0.52.5",
        "0.52.6",
        "0.52.8",
        "0.52.9",
        "0.52.10",
        "0.52.11",
        "0.52.12",
        "0.53.0",
        "0.53.1",
        "0.54.0",
        "0.54.1",
        "0.54.2",
        "0.55.0",
        "0.56.0",
        "0.56.1",
        "0.56.2",
        "0.56.3",
        "0.56.4",
        "0.56.5",
        "0.56.6",
        "0.56.7",
        "0.56.8",
    ],
)
def test_publish_core_exception_record_binds_request_and_candidate_sha(
    tmp_path, monkeypatch, version
):
    monkeypatch.chdir(tmp_path)
    Path(".factory").mkdir()
    Path("contract.json").write_text(json.dumps({"approved_by": "zrk222"}))
    Path("release-train.json").write_text(
        json.dumps({"cadence": {"exceptions_enabled": False}})
    )
    for key, value in {
        "RELEASE_CONTRACT_PATH": "contract.json",
        "RELEASE_TAG": "v" + version,
        "CADENCE_EXCEPTION_TAG": "v" + version,
        "GITHUB_ACTOR": "zrk222",
        "GITHUB_ACTIONS": "true",
        "GITHUB_RUN_ID": "12345",
        "GITHUB_RUN_ATTEMPT": "2",
        "CORE_ONLY": "true",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(subprocess, "check_output", lambda *args, **kwargs: "c" * 40)
    run_step = _snippet(
        "- name: Require sealed release candidate preflight before external publication"
    )
    run_step()
    path = Path(".factory/core-cadence-exception.json")
    value = json.loads(path.read_text(encoding="utf-8"))
    result = candidate._cadence_exception_payload(
        tmp_path,
        path,
        {"version": version, "commit": "c" * 40},
        "core",
        "v" + version,
        {"approved_by": "zrk222"},
    )
    assert result["monthly_cap_exception"] is True
    assert result["one_time_version_opt_in"] == version
    if version.startswith("0.56."):
        _check_core_exception_limits(tmp_path, path, result, monkeypatch)
    record = value["owner_request_record"]
    if version == "0.50.1":
        assert record["request"] == "apply to this one"
        assert record["scope"] == ["core 0.50.1"]
        monkeypatch.setenv("CORE_ONLY", "false")
        with pytest.raises(SystemExit, match="core-only"):
            run_step()
    elif version in {
        "0.52.5",
        "0.52.6",
        "0.52.8",
        "0.52.9",
        "0.52.10",
        "0.52.11",
        "0.52.12",
        "0.53.0",
        "0.53.1",
        "0.54.0",
        "0.54.1",
        "0.54.2",
        "0.55.0",
        "0.56.0",
        "0.56.1",
        "0.56.2",
        "0.56.3",
        "0.56.4",
        "0.56.5",
        "0.56.6",
        "0.56.7",
        "0.56.8",
    }:
        expected_requests = {
            "0.52.5": "APPROVE ALL EXCEPTIONS TO 0.52.5 RELEASES",
            "0.52.6": "publish the new release 0.52.6 with all upgrades and polish included with optimized held-out recall/precision",
            "0.52.8": "expedite 0.52.8 to get the fixed constraint published",
            "0.52.9": "Publish Code Factory 0.52.9 with a one-time cadence exception",
            "0.52.10": "Publish 0.52.10 with the integrated fixes and a one-time cadence exception",
            "0.52.11": "Approve the v0.52.11 core-only exception",
            "0.52.12": "Publish 0.52.12 with a one-time core-only cadence exception, keeping all tests and signing",
            "0.53.0": "Approve the v0.53.0 core-only cadence exception for GitHub and PyPI",
            "0.53.1": "Approve the v0.53.1 core-only exception",
            "0.54.0": "Approve the v0.54.0 core-only exception",
            "0.54.1": "Approve the v0.54.1 core-only exception",
            "0.54.2": "Publish 0.54.2 with a one-time core-only exception after all checks and signing pass",
            "0.55.0": "WHEN DONE ALL REMAINING TASKS, MERGE ALL AND PUBLISH 0.55.0 RELEASE WITH MY EXCEPTION APPROAL FOR GH/PYPI/META MUSE/HF AND REST ON FRIDAY TO ALL OTHER PLATFORMS",
            "0.56.0": "EXCEPTION IS APPROVED FOR 0.56.0 WHEN ALL PRS ARE MERGED",
            "0.56.1": "these speed up fixes and all claude unpublished work, needs to be all included in 0.56.1 and approved exception for this",
            "0.56.2": "Approve v0.56.2 core cadence exception as zrk222",
            "0.56.3": "Approve v0.56.3 core and 2.1.1 editor cadence exceptions as zrk222",
            "0.56.4": "approed",
            "0.56.5": "Approve these exact cadence exceptions as zrk222",
            "0.56.6": "Approve v0.56.6 and 2.1.6 for VS Code, Open VSX and JetBrains, including one-time cadence exceptions as zrk222",
            "0.56.7": "Keep the original tag and approve a one-time v0.56.7 core cadence exception for the corrected release",
            "0.56.8": "Approve the one-time core v0.56.8 cadence exception as zrk222",
        }
        assert record["request"] == expected_requests[version]
        assert record["scope"] == [f"core {version}"]
        text = WORKFLOW.read_text(encoding="utf-8")
        assert text.count(f'"{version}":') == 1
        train = json.loads(
            (WORKFLOW.parents[2] / "release-train.json").read_text(encoding="utf-8")
        )
        registered = [
            item
            for item in train["cadence"]["one_time_exceptions"]
            if item.get("candidate_tag") == f"v{version}"
        ]
        assert len(registered) == 1
        assert registered[0]["owner_request"] == record["request"]
    else:
        assert record["request"] == "published now"
    assert value["owner_request_record"]["candidate_sha"] == "c" * 40
    assert value["source_commit"] == "c" * 40
    assert "signed_receipts fetch-ci" in WORKFLOW.read_text(encoding="utf-8")


def _check_core_exception_limits(root, path, result, monkeypatch):
    """Exercise the actual publisher output against the admission and replay guards."""
    cadence = {
        "release_train_status": "valid",
        "available": True,
        "admission": False,
        "state": "rate_limited",
        "max_releases_30d": 4,
        "recent_count": 5,
    }
    assert candidate._cadence_admission(cadence, result)[0] is True
    assert (
        candidate._cadence_admission({**cadence, "available": False}, result)[0]
        is False
    )

    def load(version=result["one_time_version_opt_in"], sha="c" * 40):
        return candidate._cadence_exception_payload(
            root,
            path,
            {"version": version, "commit": sha},
            "core",
            f"v{version}",
            {"approved_by": "zrk222"},
        )

    with pytest.raises(ValueError, match="candidate identity"):
        load(sha="d" * 40)
    with pytest.raises(ValueError, match="exact approved"):
        load(version="0.53.2")
    for key, value, error in (
        ("GITHUB_ACTOR", "other", "owner dispatch"),
        ("GITHUB_RUN_ATTEMPT", "3", "run attempt"),
    ):
        with monkeypatch.context() as change:
            change.setenv(key, value)
            with pytest.raises(ValueError, match=error):
                load()


@pytest.mark.parametrize(
    "workflow_name,channel,environment,version",
    [
        (publisher, "vscode", publisher, version)
        for publisher in ("openvsx", "vscode-marketplace")
        for version in ("1.3.6", "1.5.1", "2.0.0", "2.1.1", "2.1.5", "2.1.6")
    ]
    + [
        ("jetbrains-marketplace", "jetbrains", "jetbrains-marketplace", version)
        for version in ("1.3.6", "1.5.1", "2.0.0", "2.1.1", "2.1.2", "2.1.5", "2.1.6")
    ],
)
def test_editor_dispatch_receipt_matches_runtime_policy(
    tmp_path, monkeypatch, workflow_name, channel, environment, version
):
    workflow = WORKFLOW.with_name(workflow_name + ".yml")
    marker = "- name: Require the sealed candidate preflight"
    run_step = _snippet(marker, workflow)
    monkeypatch.chdir(tmp_path)
    Path(".factory").mkdir()
    Path("contract.json").write_text(json.dumps({"approved_by": "zrk222"}))
    Path("release-train.json").write_text(
        json.dumps({"cadence": {"exceptions_enabled": False}})
    )
    if version in {"1.5.1", "2.0.0", "2.1.1", "2.1.2", "2.1.5", "2.1.6"}:
        Path("release-train.json").write_bytes(
            (WORKFLOW.parents[2] / "release-train.json").read_bytes()
        )
    tag = channel + "-v" + version
    if tag == "vscode-v2.1.6":
        tag += "+build.1"
    for key, value in {
        "EXCEPTION_VERSION": version,
        "EXCEPTION_REASON": "Exact owner-approved release",
        "RELEASE_REF": tag,
        "RELEASE_CONTRACT_PATH": "contract.json",
        "GITHUB_ACTOR": "zrk222",
        "GITHUB_ACTIONS": "true",
        "GITHUB_RUN_ID": "12345",
        "GITHUB_RUN_ATTEMPT": "2",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(subprocess, "check_output", lambda *args, **kwargs: "d" * 40)
    run_step()
    result = candidate._cadence_exception_payload(
        tmp_path,
        Path(".factory/release-cadence-exception.json"),
        {
            "commit": "d" * 40,
            "platform_versions": {"vscode": version, "intellij": version},
        },
        channel,
        tag,
        {"approved_by": "zrk222"},
    )
    payload = json.loads(Path(".factory/release-cadence-exception.json").read_text())
    assert payload["environment"] == environment
    assert payload["candidate_tag"] == tag
    if tag == "vscode-v2.1.6+build.1":
        for stale in ("vscode-v2.1.6", "vscode-v2.1.6+build.2"):
            with pytest.raises(ValueError):
                candidate._exception_environments(
                    tmp_path,
                    dict(
                        channel=channel,
                        version=version,
                        candidate_tag=stale,
                        requesting_actor="zrk222",
                    ),
                    dict(payload, candidate_tag=stale),
                )
    assert result["one_time_version_opt_in"] == version
    assert result["source_commit"] == "d" * 40

    if version == "2.1.2":
        assert payload["owner_request_record"]["scope"] == ["JetBrains 2.1.2"]
        assert (
            payload["owner_request_record"]["request"]
            == "Approve JetBrains-only 2.1.2 and its one-time cadence exception as zrk222"
        )
        for market in ("openvsx", "vscode-marketplace"):
            with pytest.raises(ValueError):
                candidate._exception_environments(
                    tmp_path,
                    dict(
                        channel="vscode",
                        version=version,
                        candidate_tag="vscode-v2.1.2",
                        requesting_actor="zrk222",
                    ),
                    dict(payload, environment=market),
                )

    if version in {"1.5.1", "2.0.0", "2.1.1", "2.1.2", "2.1.5", "2.1.6"}:
        monthly = version in {"2.1.1", "2.1.2", "2.1.5", "2.1.6"}
        assert result["monthly_cap_exception"] is monthly
        cooldown = dict(
            release_train_status="valid",
            available=True,
            admission=False,
            state="cooldown",
            max_releases_30d=4,
            recent_count=1,
        )
        assert candidate._cadence_admission(cooldown, result)[0]
        assert (
            candidate._cadence_admission(
                dict(cooldown, state="rate_limited", recent_count=4), result
            )[0]
            is monthly
        )
        for change in (
            {"monthly_cap_exception": "true" if monthly else True},
            {"owner_request_record": {}},
            {"environment": "pypi"},
            {"one_time_version_opt_in": "1.5.2"},
            {"source_commit": "a" * 40},
        ):
            path = Path(".factory/release-cadence-exception.json")
            path.write_text(json.dumps({**payload, **change}))
            with pytest.raises(ValueError):
                candidate._cadence_exception_payload(
                    tmp_path,
                    path,
                    {
                        "commit": "d" * 40,
                        "platform_versions": {"vscode": version, "intellij": version},
                    },
                    channel,
                    tag,
                    {"approved_by": "zrk222"},
                )


@pytest.fixture
def reuse_api(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    run_id, commit = "41191118611", "a" * 40
    now = datetime.now(timezone.utc)
    started = (now - timedelta(hours=1)).isoformat()
    created = (now - timedelta(minutes=45)).isoformat()
    completed = (now - timedelta(minutes=30)).isoformat()
    run = {
        "id": int(run_id),
        "run_attempt": 1,
        "head_sha": commit,
        "head_branch": "main",
        "event": "workflow_dispatch",
        "path": ".github/workflows/publish.yml",
        "status": "completed",
        "repository": {"full_name": "owner/repo", "id": 123},
        "head_repository": {"full_name": "owner/repo", "id": 123},
    }
    names = [
        "require a draft release tag",
        "validate Python release artifacts",
        "validate VS Code release artifact",
        "validate JetBrains release artifact",
    ]
    jobs = [
        {
            "id": index + 1,
            "name": name,
            "run_id": int(run_id),
            "run_attempt": 1,
            "head_sha": commit,
            "head_branch": "main",
            "status": "completed",
            "conclusion": "success",
            "started_at": started,
            "completed_at": completed,
        }
        for index, name in enumerate(names)
    ]
    artifacts = [
        {
            "id": index + 100,
            "name": f"release-{channel}-v0.49.5",
            "size_in_bytes": 100,
            "expired": False,
            "digest": "sha256:" + "b" * 64,
            "created_at": created,
            "expires_at": (now + timedelta(days=1)).isoformat(),
            "workflow_run": {
                "id": int(run_id),
                "head_sha": commit,
                "head_branch": "main",
                "repository_id": 123,
                "head_repository_id": 123,
            },
        }
        for index, channel in enumerate(("python", "vscode", "intellij"))
    ]
    data = {
        "run": run,
        "jobs": [{"total_count": 4, "jobs": jobs}],
        "artifacts": [{"total_count": 3, "artifacts": artifacts}],
    }
    for key, value in {
        "GITHUB_REPOSITORY": "owner/repo",
        "VALIDATED_RUN_ID": run_id,
        "CANDIDATE_COMMIT": commit,
        "RELEASE_TAG": "v0.49.5",
        "GITHUB_OUTPUT": str(tmp_path / "outputs"),
    }.items():
        monkeypatch.setenv(key, value)

    def api(argv, **kwargs):
        assert argv[:2] == ["gh", "api"]
        endpoint = argv[-1]
        key = (
            "jobs"
            if "/jobs?" in endpoint
            else "artifacts"
            if "/artifacts?" in endpoint
            else "run"
        )
        return json.dumps(data[key])

    monkeypatch.setattr(subprocess, "check_output", api)
    return data


def test_exact_green_validation_run_can_be_reused(reuse_api, tmp_path):
    _snippet("- name: Verify exact prior validation producers before reuse")()
    outputs = dict(
        line.split("=", 1) for line in (tmp_path / "outputs").read_text().splitlines()
    )
    assert outputs["run_id"] == "41191118611"
    receipt = json.loads(outputs["receipt"])
    digest = receipt.pop("receipt_sha256")
    assert (
        digest
        == hashlib.sha256(
            json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    )
    assert len(receipt["jobs"]) == 4
    assert len(receipt["artifacts"]) == 3
    assert receipt["source_commit"] == "a" * 40


@pytest.mark.parametrize(
    "fault",
    [
        "repository",
        "head-repository",
        "source",
        "branch",
        "event",
        "workflow",
        "status",
        "attempt",
        "failed-job",
        "running-job",
        "job-source",
        "job-attempt",
        "missing-job",
        "duplicate-job",
        "duplicate-job-id",
        "missing-artifact",
        "duplicate-artifact",
        "duplicate-artifact-id",
        "expired",
        "expires-at",
        "digest",
        "empty",
        "oversize",
        "artifact-source",
        "artifact-run",
        "before-producer",
        "after-producer",
        "jobs-pagination",
        "artifacts-pagination",
    ],
)
def test_reuse_rejects_unbound_or_incomplete_producers(reuse_api, fault):
    jobs, artifacts = (
        reuse_api["jobs"][0]["jobs"],
        reuse_api["artifacts"][0]["artifacts"],
    )
    changes = {
        "repository": (("run", "repository", "full_name"), "other/repo"),
        "head-repository": (("run", "head_repository", "full_name"), "fork/repo"),
        "source": (("run", "head_sha"), "c" * 40),
        "branch": (("run", "head_branch"), "feature"),
        "event": (("run", "event"), "pull_request"),
        "workflow": (("run", "path"), ".github/workflows/other.yml"),
        "status": (("run", "status"), "in_progress"),
        "attempt": (("run", "run_attempt"), 0),
        "failed-job": (("jobs", 0, "jobs", 1, "conclusion"), "failure"),
        "running-job": (("jobs", 0, "jobs", 1, "status"), "in_progress"),
        "job-source": (("jobs", 0, "jobs", 1, "head_sha"), "c" * 40),
        "job-attempt": (("jobs", 0, "jobs", 1, "run_attempt"), 2),
        "missing-job": (("jobs", 0, "jobs", 1, "name"), "missing"),
        "duplicate-job": (("jobs",), [{"total_count": 5, "jobs": [*jobs, jobs[1]]}]),
        "duplicate-job-id": (("jobs", 0, "jobs", 1, "id"), jobs[0]["id"]),
        "missing-artifact": (("artifacts", 0, "artifacts", 0, "name"), "missing"),
        "duplicate-artifact": (
            ("artifacts",),
            [{"total_count": 4, "artifacts": [*artifacts, artifacts[0]]}],
        ),
        "duplicate-artifact-id": (
            ("artifacts", 0, "artifacts", 1, "id"),
            artifacts[0]["id"],
        ),
        "expired": (("artifacts", 0, "artifacts", 0, "expired"), True),
        "expires-at": (
            ("artifacts", 0, "artifacts", 0, "expires_at"),
            "2000-01-01T00:00:00Z",
        ),
        "digest": (("artifacts", 0, "artifacts", 0, "digest"), ""),
        "empty": (("artifacts", 0, "artifacts", 0, "size_in_bytes"), 0),
        "oversize": (
            ("artifacts", 0, "artifacts", 0, "size_in_bytes"),
            512 * 1024 * 1024 + 1,
        ),
        "artifact-source": (
            ("artifacts", 0, "artifacts", 0, "workflow_run", "head_sha"),
            "c" * 40,
        ),
        "artifact-run": (("artifacts", 0, "artifacts", 0, "workflow_run", "id"), 999),
        "before-producer": (
            ("artifacts", 0, "artifacts", 0, "created_at"),
            "2000-01-01T00:00:00Z",
        ),
        "after-producer": (
            ("artifacts", 0, "artifacts", 0, "created_at"),
            "2099-01-01T00:00:00Z",
        ),
        "jobs-pagination": (("jobs", 0, "total_count"), 100),
        "artifacts-pagination": (("artifacts", 0, "total_count"), 100),
    }
    route, replacement = changes[fault]
    target = reuse_api
    for key in route[:-1]:
        target = target[key]
    target[route[-1]] = copy.deepcopy(replacement)
    with pytest.raises(SystemExit):
        _snippet("- name: Verify exact prior validation producers before reuse")()


@pytest.mark.parametrize("run_id", ["", "0", "1;exit", "../1", "-1", "123\n456"])
def test_reuse_rejects_invalid_run_id_before_api(reuse_api, monkeypatch, run_id):
    monkeypatch.setenv("VALIDATED_RUN_ID", run_id)
    monkeypatch.setattr(
        subprocess,
        "check_output",
        lambda *args, **kwargs: pytest.fail("API must not run"),
    )
    with pytest.raises(SystemExit):
        _snippet("- name: Verify exact prior validation producers before reuse")()


def test_ci_and_release_share_the_pinned_recall_gate():
    import yaml

    directory = WORKFLOW.parent
    ci = yaml.safe_load((directory / "ci.yml").read_text())["jobs"]
    release = yaml.safe_load(WORKFLOW.read_text())["jobs"]
    replay = yaml.safe_load((directory / "registered-recall.yml").read_text())
    job = replay["jobs"]["replay"]
    assert replay["permissions"] == {"contents": "read"}
    assert "if" not in job and "continue-on-error" not in job
    assert job["timeout-minutes"] == 35
    assert job["runs-on"] == "windows-latest"
    pr = ci["registered-recall-retention"]
    gate = release["validate_recall"]
    assert pr["uses"] == gate["uses"] == "./.github/workflows/registered-recall.yml"
    assert pr["with"]["candidate_sha"] == "${{ github.sha }}"
    assert (
        gate["with"]["candidate_sha"] == "${{ needs.guard.outputs.candidate_commit }}"
    )
    assert "registered-recall.yml" in ci["registered-recall-scope"]["steps"][1]["run"]
    assert "if" not in gate and "secrets" not in gate
    steps = job["steps"]
    assert steps[0]["with"]["persist-credentials"] is False
    assert "inputs.candidate_sha" in steps[0]["with"]["ref"]
    assert "$actual -cne $env:CANDIDATE" in steps[1]["run"]
    check = steps[-2]
    assert "if" not in check and "continue-on-error" not in check
    # PRs score with the reviewed base's harness and verifier, not the candidate's.
    assert pr["with"]["trusted_sha"] == (
        "${{ github.event.pull_request.base.sha || github.event.before }}"
    )
    trusted = next(step for step in steps if step.get("id") == "scripts")
    assert trusted["env"]["TRUSTED"] == "${{ inputs.trusted_sha }}"
    assert "git worktree add --detach" in trusted["run"]
    assert check["env"]["RECALL_SCRIPTS"] == "${{ steps.scripts.outputs.dir }}"
    assert "'verify_registered_recall.mjs')" in check["run"]
    assert "'recall_harness.mjs') score" in check["run"]
    assert "node scripts/" not in check["run"]
    assert "$receipt.summary.verified_bindings -ne 161" in check["run"]
    assert "receipt_sha256" in check["run"] and "source_commit" in check["run"]
    assert steps[-1]["with"]["if-no-files-found"] == "error"
    assert "binding.json" in steps[-1]["with"]["path"]
    uploads = steps[-1]["with"]["path"].splitlines()
    assert {path.rsplit("/", 1)[-1] for path in uploads} == {
        "execution.json",
        "binding.json",
        "receipt.json",
    }
    script = check["run"]
    diagnostic = script.index("SaveExecution $status")
    assert script.index("'recall_harness.mjs') score") < diagnostic
    assert diagnostic < script.index("if ($status -ne 0)")
    assert script.index("if ($status -ne 0)") < script.index(
        "'verify_registered_recall.mjs')"
    )
    assert "score_sha256" in script and "coverage_incomplete" in script

    root = directory.parent.parent
    request = json.loads(
        (root / "evidence/core-proof-review-request.json").read_bytes()
    )
    retention = next(
        g for g in request["gates"] if g["name"] == "core-release-and-q9-results"
    )
    assert (
        "tests/test_release_integrity.py::test_ci_and_release_share_the_pinned_recall_gate"
        in retention["command"]
    )
    suites = {
        "scripts/recall_harness.test.mjs",
        "scripts/recall_codeql_pairs.test.mjs",
        "scripts/recall_observer.test.mjs",
    }
    workers = yaml.safe_load((directory / "worker-verification.yml").read_bytes())
    selector = workers["jobs"]["selector-controls"]["steps"]
    assert suites <= {arg for step in selector for arg in step.get("run", "").split()}
    verifier = "scripts/verify_registered_recall.test.mjs"
    assert any(verifier in step.get("run", "").split() for step in steps)
    for suite in suites | {verifier}:
        assert {suite, suite.replace(".test.mjs", ".mjs")} <= set(retention["inputs"])


def test_reuse_wiring_preserves_protected_normal_and_isolated_recovery_paths():
    import yaml

    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    fresh = "needs.guard.outputs.verified_reuse_run_id == ''"
    assert (
        f"needs.guard.result == 'success' && {fresh} &&"
        in jobs["validate_python"]["if"]
    )
    for name in ("validate_vscode", "validate_intellij"):
        assert jobs[name]["if"] == f"${{{{ !inputs.core_only && {fresh} }}}}"
    publisher = jobs["prepare_release"]
    assert "environment" not in publisher
    assert jobs["publish_pypi"]["environment"] == "pypi"
    assert (
        "!cancelled()" in publisher["if"]
        and "needs.guard.result == 'success'" in publisher["if"]
    )
    assert all(
        f"needs.{name}.result == 'success'" in publisher["if"]
        for name in ("validate_python", "validate_vscode", "validate_intellij")
    )
    downloads = [
        step
        for step in publisher["steps"]
        if "actions/download-artifact@" in step.get("uses", "")
    ]
    assert len(downloads) == 3
    assert downloads[0].get("if") is None
    assert all(step["if"] == "${{ !inputs.core_only }}" for step in downloads[1:])
    assert all(
        step["with"]["run-id"]
        == "${{ needs.guard.outputs.verified_reuse_run_id || github.run_id }}"
        and step["with"]["github-token"] == "${{ github.token }}"
        for step in downloads
    )
    scripts = "\n".join(step.get("run", "") for step in publisher["steps"])
    assert 'git merge-base --is-ancestor "$TOOLING_SHA" origin/main' in scripts
    assert 'git archive "$TOOLING_SHA"' in scripts
    assert "python -m pip install ." in scripts
    assert "python -I -m factoryline.cli release preflight" in scripts
    assert "python -m factoryline.cli release preflight" in scripts
    assert "--metadata-path context/PROGRESS.md" in scripts
    assert scripts.index("Downloaded artifact files differ") < scripts.index(
        "preflight_args=("
    )


def test_core_only_dispatch_requires_python_success_and_excludes_editor_artifacts():
    import yaml

    workflow = yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    option = workflow["on"]["workflow_dispatch"]["inputs"]["core_only"]
    assert (option["type"], option["default"]) == ("boolean", "false")
    jobs = workflow["jobs"]
    publisher = jobs["prepare_release"]
    assert (
        "inputs.core_only && needs.validate_python.result == 'success' "
        "&& needs.validate_vscode.result == 'skipped' "
        "&& needs.validate_intellij.result == 'skipped'" in publisher["if"]
    )
    assert (
        "!inputs.core_only && (needs.guard.outputs.verified_reuse_run_id"
        in publisher["if"]
    )
    guard = next(
        step for step in jobs["guard"]["steps"] if step.get("id") == "candidate"
    )
    assert '[[ "$CORE_ONLY" == "true" && -n "$VALIDATED_RUN_ID" ]]' in guard["run"]
    steps = {step.get("name"): step for step in publisher["steps"]}
    preflight = steps[
        "Require sealed release candidate preflight before external publication"
    ]
    upload = next(
        s
        for s in jobs["sign_release"]["steps"]
        if s.get("name") == "Attach distributions to GitHub release"
    )
    for step, statement in (
        (preflight, "preflight_args+=(--artifact-dir release-bundle/editors)"),
        (upload, "editor_assets=(release-bundle/editors/*)"),
    ):
        assert step["env"]["CORE_ONLY"] == "${{ inputs.core_only }}"
        assert (
            f'if [[ "$CORE_ONLY" != "true" ]]; then\n  {statement}\nfi' in step["run"]
        )
    assert 'release-bundle/python/* "${editor_assets[@]}"' in upload["run"]


@pytest.fixture
def recovery_bytes(tmp_path, monkeypatch):
    from factoryline import codex_metadata

    workspace = tmp_path / "candidate"
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    runner = tmp_path / "runner"
    tooling = runner / "release-tooling/factoryline/codex_metadata.py"
    tooling.parent.mkdir(parents=True)
    tooling.write_bytes(b"pinned checker source")
    installed = tmp_path / "installed/codex_metadata.py"
    installed.parent.mkdir()
    installed.write_bytes(tooling.read_bytes())
    monkeypatch.setattr(codex_metadata, "__file__", str(installed))
    receipt = {"repository": "owner/repo", "source_commit": "a" * 40, "artifacts": []}
    archives, metadata = {}, {}
    for index, (channel, name) in enumerate(
        (("python", "core.whl"), ("vscode", "editor.vsix"), ("intellij", "idea.zip"))
    ):
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as bundle:
            bundle.writestr(name, b"validated package bytes")
        archives[index] = raw.getvalue()
        artifact = {
            "id": index,
            "name": channel,
            "channel": channel,
            "digest": "sha256:" + hashlib.sha256(archives[index]).hexdigest(),
            "size_in_bytes": len(archives[index]),
            "created_at": "created",
            "expires_at": "expires",
        }
        receipt["artifacts"].append(artifact)
        metadata[index] = {**artifact, "expired": False}
        destination = (
            workspace
            / "release-bundle"
            / ("python" if channel == "python" else "editors")
            / name
        )
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(b"validated package bytes")
    receipt["receipt_sha256"] = hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    for key, value in {
        "REUSE_RECEIPT": json.dumps(receipt),
        "CANDIDATE_COMMIT": "a" * 40,
        "GITHUB_REPOSITORY": "owner/repo",
        "RUNNER_TEMP": str(runner),
        "TOOLING_SHA": "c" * 40,
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(
        subprocess,
        "check_output",
        lambda argv, **kwargs: json.dumps(metadata[int(argv[-1].rsplit("/", 1)[1])]),
    )

    def download(argv, *, stdout, check):
        assert check is True and argv[:2] == ["gh", "api"]
        stdout.write(archives[int(argv[-1].split("/")[-2])])

    monkeypatch.setattr(subprocess, "run", download)
    return workspace, installed, archives, metadata


@pytest.mark.parametrize(
    "fault", [None, "archive", "file", "tooling", "extra", "live-metadata", "expanded"]
)
def test_recovery_checks_actual_bytes_and_isolated_tooling(
    recovery_bytes, monkeypatch, fault
):
    workspace, installed, archives, metadata = recovery_bytes
    if fault == "archive":
        archives[0] = b"changed archive bytes"
    elif fault == "file":
        (workspace / "release-bundle/python/core.whl").write_bytes(
            b"changed file bytes"
        )
    elif fault == "tooling":
        installed.write_bytes(b"wrong checker")
    elif fault == "extra":
        (workspace / "release-bundle/python/extra.whl").write_bytes(b"unaccounted")
    elif fault == "live-metadata":
        metadata[0]["digest"] = "sha256:" + "f" * 64
    elif fault == "expanded":
        original = zipfile.ZipFile.infolist

        def oversized(bundle):
            rows = original(bundle)
            rows[0].file_size = 128 * 1024 * 1024 + 1
            return rows

        monkeypatch.setattr(zipfile.ZipFile, "infolist", oversized)
    run_step = _snippet(
        "- name: Bind recovered artifact bytes and installed tooling before preflight"
    )
    if fault is not None:
        with pytest.raises(SystemExit):
            run_step()
    else:
        run_step()
        receipt = json.loads(
            (workspace / "release-bundle/release-recovery.json").read_text()
        )
        assert receipt["tooling_commit"] == "c" * 40
        assert receipt["archive_bytes_and_extracted_files_verified"] is True
        assert (
            receipt["installed_metadata_sha256"]
            == hashlib.sha256(installed.read_bytes()).hexdigest()
        )


def test_build_provenance_creates_missing_editable_build_directory(
    tmp_path, monkeypatch
):
    import runpy

    import setuptools

    monkeypatch.setattr(setuptools, "setup", lambda **kwargs: None)
    hooks = runpy.run_path(str(Path(__file__).resolve().parents[1] / "setup.py"))
    target = tmp_path / "editable-build" / "factoryline" / "_build_provenance.py"
    assert not target.parent.exists()
    for commit in ("a" * 40, None):
        hooks["write_provenance"](target, commit)
        assert runpy.run_path(str(target))["SOURCE_COMMIT"] == commit


def test_egg_info_find_sources_preserves_optional_exclusions(tmp_path, monkeypatch):
    import runpy

    import setuptools

    monkeypatch.setattr(setuptools, "setup", lambda **kwargs: None)
    hooks = runpy.run_path(str(Path(__file__).resolve().parents[1] / "setup.py"))
    monkeypatch.chdir(tmp_path)
    keep = (
        "docs/evidence/summary.json",
        "docs/evidence/labels-codex-exposed-20261125-receipt.json",
        "docs/evidence/label-packet-exposed-20261125-summary.json",
        "plugins/example/hook.py",
    )
    drop = (
        "docs/evidence/recall-evaluation-raw.json",
        "docs/evidence/label-packet-exposed-20261125.json",
        "docs/evidence/recall-exposed-replay-index-20261126.json",
        "plugins/example/__pycache__/hook.cpython-311.pyc",
        "plugins/example/old.pyo",
        "plugins/example/old.pyd",
    )
    for name in keep + drop:
        path = Path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture", encoding="utf-8")
    Path("MANIFEST.in").write_text("recursive-include docs *.json\ngraft plugins\n")
    for pass_number in range(2):
        dist = setuptools.Distribution({"name": "example", "version": "1.0.0"})
        dist.script_name = "setup.py"
        command = hooks["egg_info"](dist)
        command.ensure_finalized()
        Path(command.egg_info).mkdir(exist_ok=True)
        command.find_sources()
        sources = Path(command.egg_info, "SOURCES.txt").read_text().splitlines()
        assert set(keep).issubset(sources)
        assert set(drop).isdisjoint(sources)
        assert sources == [Path(p).as_posix() for p in command.filelist.files]
        if pass_number == 0:
            for name in drop:
                Path(name).unlink()


@pytest.mark.parametrize("skip_build", [False, True])
@pytest.mark.parametrize("temp_name", ["plain", "sandbox.{request-id}", "$BUILD_ROOT"])
def test_wheel_excludes_stale_modules_and_data_without_deleting_caches(
    tmp_path, monkeypatch, skip_build, temp_name
):
    import setuptools
    from setuptools import build_meta

    scratch = tmp_path / temp_name
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    setup = setuptools.setup
    builds = []

    def build_fixture(**kwargs):
        dist = setup(
            name="wheel-isolation-control",
            version="1.0.0",
            packages=["factoryline"],
            options={
                "build": {"build_lib": str(tmp_path / "build/lib")},
                "bdist_wheel": {
                    "bdist_dir": str(tmp_path / "old-stage"),
                    "skip_build": skip_build,
                },
            },
            **kwargs,
        )
        builds.append(Path(dist.get_command_obj("build").build_base))
        return dist

    monkeypatch.setattr(setuptools, "setup", build_fixture)
    script = Path(__file__).resolve().parents[1] / "setup.py"
    (tmp_path / "setup.py").write_bytes(script.read_bytes())
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "factoryline"
    source.mkdir()
    (source / "__init__.py").write_bytes(b"VALUE = 42\n")
    stale = []
    for directory in (
        tmp_path / "build/lib/factoryline",
        tmp_path / "old-stage/factoryline",
    ):
        directory.mkdir(parents=True)
        for name in ("retired.py", "retired.json"):
            path = directory / name
            path.write_bytes(b"STALE_SENTINEL")
            stale.append(path)
    build_meta.build_wheel(str(tmp_path / "dist"))
    wheels = list((tmp_path / "dist").glob("*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0]) as wheel:
        assert not any("retired" in name for name in wheel.namelist())
        assert wheel.read("factoryline/__init__.py") == b"VALUE = 42\n"
    assert all(path.read_bytes() == b"STALE_SENTINEL" for path in stale)
    assert (source / "__init__.py").read_bytes() == b"VALUE = 42\n"
    assert len(builds) == 1 and not builds[0].exists()
    assert not list(tmp_path.rglob("factoryline-wheel-*"))


def test_wheel_owned_scratch_is_cleaned_after_build_failure(tmp_path, monkeypatch):
    import runpy

    import setuptools
    from setuptools.command.bdist_wheel import bdist_wheel as parent

    commands = {}
    monkeypatch.setattr(setuptools, "setup", lambda **kwargs: commands.update(kwargs))
    runpy.run_path(str(Path(__file__).resolve().parents[1] / "setup.py"))
    monkeypatch.chdir(tmp_path)
    distribution = setuptools.Distribution(
        dict(name="wheel-failure-control", **commands)
    )
    command = distribution.get_command_obj("bdist_wheel")
    observed = []

    def fail(self):
        observed.append(Path(self.bdist_dir).parent)
        assert observed[-1].is_dir()
        raise RuntimeError("declared build failure")

    monkeypatch.setattr(parent, "run", fail)
    with pytest.raises(RuntimeError, match="declared build failure"):
        command.run()
    assert len(observed) == 1 and not observed[0].exists()


def test_vscode_136_preflight_shell_uses_actual_workspace_root(tmp_path):
    import os
    import re
    import shutil

    import yaml

    workflow = WORKFLOW.with_name("vscode-marketplace.yml")
    payload = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    steps = [step for job in payload["jobs"].values() for step in job.get("steps", [])]
    step = next(
        s for s in steps if s.get("name") == "Require the sealed candidate preflight"
    )
    assert step["working-directory"] == "${{ github.workspace }}"
    branch = (
        step["run"]
        .split('elif [[ "$EXCEPTION_VERSION" == "1.3.6" ]]; then', 1)[1]
        .split("elif", 1)[0]
    )
    command = next(line.strip() for line in branch.splitlines() if "node -p" in line)
    assert re.fullmatch(r'test "\$\(node -p ".+"\)" = 1\.3\.6', command)
    manifest = tmp_path / "editors" / "vscode" / "package.json"
    manifest.parent.mkdir(parents=True)
    bash = (
        str(
            Path(os.environ.get("ProgramFiles", "C:/Program Files"))
            / "Git/bin/bash.exe"
        )
        if os.name == "nt"
        else shutil.which("bash")
    )
    assert bash is not None
    assert Path(bash).is_file()
    for version, accepted in (("1.3.6", True), ("1.3.5", False)):
        manifest.write_text(json.dumps({"version": version}), encoding="utf-8")
        result = subprocess.run(
            [bash, "-c", command], cwd=tmp_path, capture_output=True
        )
        assert (result.returncode == 0) is accepted


def _integrity(*, ok: bool) -> dict[str, object]:
    checks = [
        {"id": "RELEASE_FAN_IN_EXACT", "passed": ok, "evidence": "fan-in is exact"},
        {
            "id": "OPENVSX_AUTHORIZATION_EARLY",
            "passed": True,
            "evidence": "authorization is early",
        },
    ]
    return {
        "ok": ok,
        "marker": "RELEASE_INTEGRITY_READ_ONLY" if ok else "RELEASE_INTEGRITY_FAILURE",
        "checks": checks,
        "external_requirements": ["protected provider credentials remain external"],
    }


def _verification(*, release_ready: bool) -> dict[str, object]:
    return {
        "release_ready": release_ready,
        "shippable": release_ready,
        "release_contract": {
            "marker": "RELEASE_CONTRACT_VALID"
            if release_ready
            else "RELEASE_CONTRACT_ORACLE_BLOCKED"
        },
        "blockers": []
        if release_ready
        else [
            {
                "code": "RECEIPT_POLICY_BINDING_MISMATCH",
                "detail": "verify:strict is not bound to the current policy",
            },
            {
                "code": "RELEASE_CONTRACT_ORACLE_BLOCKED",
                "detail": "sealed Oracle binding is stale",
            },
        ],
        "next_action": "recreate current strict local receipts",
    }


def test_release_decision_prioritizes_workflow_failure_and_never_runs_feature_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = {
        path.relative_to(tmp_path).as_posix(): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }
    monkeypatch.setattr(decision, "release_integrity", lambda _: _integrity(ok=False))

    def _unexpected(*_args, **_kwargs):
        raise AssertionError(
            "feature verification must not run behind a workflow failure"
        )

    monkeypatch.setattr(decision, "verify_feature", _unexpected)
    card = release_decision_card(tmp_path, "payments")

    assert card["schema"] == "factory.release-decision-card.v1"
    assert card["state"] == "LOCAL_WORKFLOW_BLOCKED"
    assert card["local_evidence"]["evaluated"] is False
    assert card["blockers"] == [
        {
            "source": "release_integrity",
            "code": "RELEASE_FAN_IN_EXACT",
            "detail": "fan-in is exact",
        }
    ]
    assert "not a provider rejection" in card["explanation"]
    assert all(value is False for value in card["authority"].values())
    assert {
        path.relative_to(tmp_path).as_posix(): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    } == before


def test_release_workflow_projection_is_read_only_and_requires_feature_evidence() -> (
    None
):
    blocked = release_workflow_decision_projection(
        {
            "applicable": True,
            "ok": False,
            "marker": "RELEASE_INTEGRITY_FAILURE",
            "checks": [
                {
                    "id": "RELEASE_FAN_IN_EXACT",
                    "passed": False,
                    "evidence": "fan-in missing",
                }
            ],
        }
    )
    assert blocked["marker"] == "RELEASE_DECISION_GRAPH_READ_ONLY"
    assert blocked["facts"]["state"] == "LOCAL_WORKFLOW_BLOCKED"
    assert blocked["facts"]["failed_check_ids"] == ["RELEASE_FAN_IN_EXACT"]
    assert blocked["facts"]["provider_state"] == "unobserved"
    assert all(value is False for value in blocked["facts"]["authority"].values())

    healthy = release_workflow_decision_projection(
        {
            "applicable": True,
            "ok": True,
            "marker": "RELEASE_INTEGRITY_READ_ONLY",
            "checks": [],
        }
    )
    assert healthy["facts"]["state"] == "FEATURE_DECISION_REQUIRED"
    assert healthy["facts"]["feature_required"] is True
    assert (
        healthy["facts"]["next_action"]
        == "factory release decision <feature> --root . --json"
    )

    absent = release_workflow_decision_projection(
        {"applicable": False, "ok": True, "checks": []}
    )
    assert absent["facts"]["state"] == "RELEASE_WORKFLOW_NOT_APPLICABLE"
    assert absent["source"] is None


def test_release_decision_requires_a_local_contract_before_feature_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(decision, "release_integrity", lambda _: _integrity(ok=True))

    def _unexpected(*_args, **_kwargs):
        raise AssertionError(
            "missing contracts must not be verified as if they existed"
        )

    monkeypatch.setattr(decision, "verify_feature", _unexpected)
    card = release_decision_card(tmp_path, "payments")

    assert card["state"] == "LOCAL_EVIDENCE_MISSING"
    assert card["blockers"][0]["code"] == "RELEASE_CONTRACT_MISSING"
    assert card["next_action"]["action"] == "create_or_restore_release_contract"
    assert card["external_gates"][0]["state"] == "unobserved"


def test_release_decision_reports_ordered_local_evidence_blockers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / ".factory" / "release-contracts" / "payments.json"
    path.parent.mkdir(parents=True)
    path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(decision, "release_integrity", lambda _: _integrity(ok=True))
    monkeypatch.setattr(
        decision,
        "verify_feature",
        lambda *_args, **_kwargs: _verification(release_ready=False),
    )

    card = release_decision_card(tmp_path, "payments")

    assert card["state"] == "LOCAL_EVIDENCE_BLOCKED"
    assert [item["code"] for item in card["blockers"]] == [
        "RECEIPT_POLICY_BINDING_MISMATCH",
        "RELEASE_CONTRACT_ORACLE_BLOCKED",
    ]
    assert card["next_action"]["action"] == "repair_local_evidence_chain"
    assert "not a provider rejection" in render_release_decision_card(card)


def test_release_decision_exposes_local_pass_without_external_provider_claim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / ".factory" / "release-contracts" / "payments.json"
    path.parent.mkdir(parents=True)
    path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(decision, "release_integrity", lambda _: _integrity(ok=True))
    monkeypatch.setattr(
        decision,
        "verify_feature",
        lambda *_args, **_kwargs: _verification(release_ready=True),
    )

    card = release_decision_card(tmp_path, "payments")

    assert card["state"] == "EXTERNAL_GATES_UNOBSERVED"
    assert card["local_evidence"]["whole_run_assured"] is False
    assert card["local_evidence"]["whole_run_basis"] is None
    assert card["blockers"] == []
    assert card["external_gates"][0]["id"] == "PROVIDER_STATE_UNOBSERVED"
    assert "does not contact a provider" in card["claim_boundary"]
    assert all(value is False for value in card["authority"].values())


def test_release_decision_never_hides_an_unexplained_local_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / ".factory" / "release-contracts" / "payments.json"
    path.parent.mkdir(parents=True)
    path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(decision, "release_integrity", lambda _: _integrity(ok=True))
    monkeypatch.setattr(
        decision,
        "verify_feature",
        lambda *_args, **_kwargs: {
            "release_ready": False,
            "shippable": False,
            "release_contract": {"marker": "RELEASE_CONTRACT_VALID"},
            "blockers": [],
            "next_action": "inspect strict verification",
        },
    )

    card = release_decision_card(tmp_path, "payments")

    assert card["state"] == "LOCAL_EVIDENCE_BLOCKED"
    assert card["blockers"] == [
        {
            "source": "strict_release_verification",
            "code": "LOCAL_RELEASE_NOT_READY",
            "detail": "strict local verification returned release_ready=false without an individual blocker",
        }
    ]


@pytest.mark.parametrize(
    "feature", ["Payments", "-payments", "payment space", "x" * 65]
)
def test_release_decision_rejects_unbounded_or_ambiguous_feature_ids(
    tmp_path: Path, feature: str
) -> None:
    with pytest.raises(ValueError, match="feature must use"):
        release_decision_card(tmp_path, feature)


def test_release_decision_cli_and_mcp_expose_the_same_local_missing_contract_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setattr(decision, "release_integrity", lambda _: _integrity(ok=True))
    monkeypatch.setattr(
        "factoryline.cli.release_decision_card", decision.release_decision_card
    )

    assert (
        main(["release", "decision", "payments", "--root", str(tmp_path), "--json"])
        == 1
    )
    cli = json.loads(capsys.readouterr().out)
    response = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "factory.release_decision",
                "arguments": {"feature": "payments"},
            },
        },
        tmp_path,
    )
    mcp = json.loads(response["result"]["content"][0]["text"])

    assert cli["state"] == "LOCAL_EVIDENCE_MISSING"
    assert mcp["marker"] == "MCP_RELEASE_DECISION_READ_ONLY"
    assert mcp["card"] == cli
    rejected = dispatch(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "factory.release_decision", "arguments": {}},
        },
        tmp_path,
    )
    assert rejected["error"]["data"]["marker"] == "RELEASE_DECISION_INPUT_REJECTED"


def test_mission_control_prioritizes_declared_release_workflow_repair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        mission_control,
        "_release_workflow_integrity",
        lambda _: {
            "schema": "factory.release_integrity.v1",
            "marker": "RELEASE_INTEGRITY_FAILURE",
            "applicable": True,
            "ok": False,
            "checks": [
                {
                    "id": "RELEASE_FAN_IN_EXACT",
                    "passed": False,
                    "evidence": "fan-in missing",
                }
            ],
            "failed_check_ids": ["RELEASE_FAN_IN_EXACT"],
        },
    )

    status = mission_control.mission_control_status(tmp_path)

    assert status["blockers"]["release_workflow_blocked"] == 1
    assert status["human_control_plane"]["next_action"] == "repair_release_workflow"
    assert status["evidence"]["release_workflow_integrity"]["failed_check_ids"] == [
        "RELEASE_FAN_IN_EXACT"
    ]


# --- Merged from test_jetbrains_release_artifact.py; test definitions and fixtures retained ---


COMMIT = "a" * 40
ROOT = Path(__file__).resolve().parent.parent


def test_intellij_workflow_cancels_superseded_commits_on_same_ref() -> None:
    workflow = (
        Path(__file__).parents[1] / ".github" / "workflows" / "intellij-plugin.yml"
    ).read_text(encoding="utf-8")
    assert "branches: [main]" in workflow
    assert "pull_request:" in workflow
    assert "group: intellij-plugin-${{ github.ref }}" in workflow
    assert (
        "group: intellij-plugin-${{ github.event.pull_request.head.sha" not in workflow
    )
    assert "cancel-in-progress: true" in workflow


def _write_plugin_archive(
    path: Path,
    *,
    plugin_id: str = "app.factoryline",
    version: str = "0.7.2",
    duplicate_manifest: bool = False,
    extra_plugin_jar: bool = False,
    plugin_compression: int = ZIP_DEFLATED,
) -> None:
    plugin_jar = io.BytesIO()
    with ZipFile(plugin_jar, "w", plugin_compression) as jar:
        manifest = f"""<idea-plugin>
                <id>{plugin_id}</id>
                <name>FactoryLine AI Proof</name>
                <version>{version}</version>
            </idea-plugin>"""
        jar.writestr("META-INF/plugin.xml", manifest)
        if duplicate_manifest:
            jar.writestr("META-INF/plugin.xml", manifest)
    with ZipFile(path, "w", ZIP_DEFLATED) as distribution:
        distribution.writestr(
            "factoryline-intellij/lib/factoryline-intellij.jar", plugin_jar.getvalue()
        )
        if extra_plugin_jar:
            distribution.writestr(
                "factoryline-intellij/lib/extra-plugin.jar", plugin_jar.getvalue()
            )


def test_manifest_round_trip_binds_archive_and_release_inputs(tmp_path: Path) -> None:
    archive = tmp_path / "factoryline-intellij.zip"
    manifest_path = tmp_path / "manifest.json"
    _write_plugin_archive(archive)

    manifest = create_manifest(
        archive, release_ref="jetbrains-v0.7.2", commit=COMMIT, channel="default"
    )
    manifest_path.write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")

    assert (
        verify_manifest(
            archive,
            manifest_path,
            release_ref="jetbrains-v0.7.2",
            commit=COMMIT,
            channel="default",
        )
        == manifest
    )
    assert manifest["plugin"] == {
        "id": "app.factoryline",
        "name": "FactoryLine AI Proof",
        "version": "0.7.2",
    }


def test_manifest_accepts_immutable_ci_retry_build_metadata(tmp_path: Path) -> None:
    archive = tmp_path / "factoryline-intellij.zip"
    _write_plugin_archive(archive, version="0.8.16")

    manifest = create_manifest(
        archive,
        release_ref="jetbrains-v0.8.16+ci.2",
        commit=COMMIT,
        channel="default",
    )

    assert manifest["plugin"]["version"] == "0.8.16"
    assert manifest["release"]["ref"] == "jetbrains-v0.8.16+ci.2"


def test_manifest_rejects_tampered_archive(tmp_path: Path) -> None:
    archive = tmp_path / "factoryline-intellij.zip"
    manifest_path = tmp_path / "manifest.json"
    _write_plugin_archive(archive)
    manifest = create_manifest(
        archive, release_ref="jetbrains-v0.7.2", commit=COMMIT, channel="default"
    )
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    archive.write_bytes(archive.read_bytes() + b"tampered")

    with pytest.raises(ArtifactError, match="does not match"):
        verify_manifest(
            archive,
            manifest_path,
            release_ref="jetbrains-v0.7.2",
            commit=COMMIT,
            channel="default",
        )


def test_manifest_rejects_duplicate_outer_archive_paths(tmp_path: Path) -> None:
    archive = tmp_path / "factoryline-intellij.zip"
    _write_plugin_archive(archive)

    with pytest.warns(UserWarning, match="Duplicate name"):
        with ZipFile(archive, "a", ZIP_DEFLATED) as distribution:
            distribution.writestr(
                "factoryline-intellij/lib/factoryline-intellij.jar", b"duplicate"
            )

    with pytest.raises(ArtifactError, match="duplicate archive paths"):
        create_manifest(
            archive, release_ref="jetbrains-v0.7.2", commit=COMMIT, channel="default"
        )


def test_manifest_rejects_nested_duplicate_archive_paths(tmp_path: Path) -> None:
    archive = tmp_path / "factoryline-intellij.zip"
    with pytest.warns(UserWarning, match="Duplicate name"):
        _write_plugin_archive(archive, duplicate_manifest=True)

    with pytest.raises(ArtifactError, match="duplicate archive paths"):
        create_manifest(
            archive, release_ref="jetbrains-v0.7.2", commit=COMMIT, channel="default"
        )


def test_manifest_requires_one_plugin_manifest(tmp_path: Path) -> None:
    archive = tmp_path / "factoryline-intellij.zip"
    _write_plugin_archive(archive, extra_plugin_jar=True)

    with pytest.raises(ArtifactError, match="more than one plugin.xml manifest"):
        create_manifest(
            archive, release_ref="jetbrains-v0.7.2", commit=COMMIT, channel="default"
        )


def test_manifest_reads_all_outer_entries_and_rejects_bad_crc(tmp_path: Path) -> None:
    archive = tmp_path / "factoryline-intellij.zip"
    _write_plugin_archive(archive)
    with ZipFile(archive, "a", ZIP_STORED) as distribution:
        distribution.writestr("factoryline-intellij/extra.bin", b"unvalidated payload")
    with ZipFile(archive) as distribution:
        info = distribution.getinfo("factoryline-intellij/extra.bin")
        data_offset = (
            info.header_offset + 30 + len(info.filename.encode()) + len(info.extra)
        )
    damaged = bytearray(archive.read_bytes())
    damaged[data_offset] ^= 0x01
    archive.write_bytes(damaged)

    with pytest.raises(ArtifactError, match="CRC failure|full ZIP integrity read"):
        create_manifest(
            archive, release_ref="jetbrains-v0.7.2", commit=COMMIT, channel="default"
        )


def test_manifest_reads_nested_jar_entries_and_rejects_bad_crc(tmp_path: Path) -> None:
    archive = tmp_path / "factoryline-intellij.zip"
    _write_plugin_archive(archive, plugin_compression=ZIP_STORED)
    with ZipFile(archive) as distribution:
        jar_bytes = distribution.read(
            "factoryline-intellij/lib/factoryline-intellij.jar"
        )
    nested = bytearray(jar_bytes)
    with ZipFile(io.BytesIO(jar_bytes)) as plugin_jar:
        info = plugin_jar.getinfo("META-INF/plugin.xml")
        filename_length, extra_length = struct.unpack_from(
            "<HH", nested, info.header_offset + 26
        )
        data_offset = info.header_offset + 30 + filename_length + extra_length
    nested[data_offset] ^= 0x01
    with ZipFile(archive, "w", ZIP_DEFLATED) as distribution:
        distribution.writestr(
            "factoryline-intellij/lib/factoryline-intellij.jar", bytes(nested)
        )

    with pytest.raises(ArtifactError, match="CRC failure|full ZIP integrity read"):
        create_manifest(
            archive, release_ref="jetbrains-v0.7.2", commit=COMMIT, channel="default"
        )


@pytest.mark.parametrize(
    ("release_ref", "commit", "channel"),
    [
        ("main", COMMIT, "default"),
        ("v0.22.0", COMMIT, "default"),
        ("jetbrains-v0.7.2", "short", "default"),
        ("jetbrains-v0.7.2", COMMIT, "bad channel"),
    ],
)
def test_manifest_rejects_mutable_or_malformed_inputs(
    tmp_path: Path, release_ref: str, commit: str, channel: str
) -> None:
    archive = tmp_path / "factoryline-intellij.zip"
    _write_plugin_archive(archive)

    with pytest.raises(ArtifactError):
        create_manifest(
            archive, release_ref=release_ref, commit=commit, channel=channel
        )


def test_manifest_rejects_wrong_plugin_identity(tmp_path: Path) -> None:
    archive = tmp_path / "factoryline-intellij.zip"
    _write_plugin_archive(archive, plugin_id="example.untrusted")

    with pytest.raises(ArtifactError, match="Expected plugin id"):
        create_manifest(
            archive,
            release_ref="jetbrains-v0.7.2",
            commit=COMMIT,
            channel="default",
        )


def test_manifest_rejects_tag_plugin_version_mismatch(tmp_path: Path) -> None:
    archive = tmp_path / "factoryline-intellij.zip"
    _write_plugin_archive(archive, version="0.7.0")

    with pytest.raises(ArtifactError, match="does not match plugin version"):
        create_manifest(
            archive,
            release_ref="jetbrains-v0.7.2",
            commit=COMMIT,
            channel="default",
        )


# Keep IntelliJ workflow and Marketplace contract checks beside the release artifact.


def test_intellij_required_checks_are_emitted_for_every_pull_request() -> None:
    workflow = (ROOT / ".github" / "workflows" / "intellij-plugin.yml").read_text(
        encoding="utf-8"
    )

    assert "  pull_request:\n  workflow_dispatch:" in workflow
    assert "  changes:" in workflow
    assert "  test-package-verify:\n    needs: changes\n    if:" in workflow
    assert "  test-package:\n    needs: [changes, test-package-verify]" in workflow
    assert "  compatibility:\n    needs: [changes, test-package-verify]" in workflow
    assert "No IntelliJ source or workflow changes." in workflow
    assert (
        "defaults:\n      run:\n        working-directory: editors/intellij"
        not in workflow
    )
    assert workflow.count("working-directory: editors/intellij") == 4


def test_intellij_heavy_validation_is_scoped_without_suppressing_required_statuses() -> (
    None
):
    workflow = (ROOT / ".github" / "workflows" / "intellij-plugin.yml").read_text(
        encoding="utf-8"
    )

    assert (
        '--no-renames --name-only "$BASE_SHA" "$HEAD_SHA" -- editors/intellij/'
        in workflow
    )
    verify, package = workflow.split("  test-package-verify:\n", 1)[1].split(
        "  test-package:\n", 1
    )
    package, compatibility = package.split("  compatibility:\n", 1)
    assert (
        "needs.changes.result != 'success' || needs.changes.outputs.intellij != 'false'"
        in verify
    )
    assert (
        "needs.changes.result != 'success' || needs.changes.outputs.intellij != 'true'"
        in verify
    )
    assert "needs.test-package-verify.result != 'skipped'" in package
    assert 'test "$VERIFY_RESULT" = "success"' in package
    assert "    if: needs.changes.outputs.intellij == 'true'\n" in compatibility
    assert "paths:" not in workflow.split("jobs:", maxsplit=1)[0]


def test_marketplace_measurement_reports_only_observed_download_movement() -> None:
    baseline = {
        "schema": BASELINE_SCHEMA,
        "recorded_at": "2026-08-04T05:00:00Z",
        "plugin_id": 33009,
        "downloads": 46,
        "listed_version": "0.7.1",
    }
    plugin = {
        "downloads": 53,
        "version": "0.8.4",
        "pricingModel": "FREE",
        "approve": False,
        "hasUnapprovedUpdate": True,
    }

    result = build_measurement(baseline, plugin)

    assert result["schema"] == MEASUREMENT_SCHEMA
    assert result["download_delta"] == 7
    assert result["download_delta_state"] == "observed"
    assert result["conversion_rate"] is None
    assert result["causal_uplift"] is None
    assert (
        result["conversion_rate_state"]
        == "unavailable_without_marketplace_impressions_or_page_views"
    )
    assert (
        result["causal_uplift_state"]
        == "unavailable_without_a_controlled_experiment_or_attribution_data"
    )


def test_marketplace_measurement_requires_a_well_formed_baseline(
    tmp_path: Path,
) -> None:
    invalid = tmp_path / "baseline.json"
    invalid.write_text(
        json.dumps({"schema": BASELINE_SCHEMA, "plugin_id": 33009, "downloads": -1})
    )

    with pytest.raises(BaselineError, match="BASELINE_DOWNLOADS_INVALID"):
        load_baseline(invalid)
