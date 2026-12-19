from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import factoryline.release_candidate as candidate
from scripts import check_package_contents as contents
from scripts import prepare_release_contract
from test_intake_admission import _intake
from test_supply_chain import _manifest, _write_zip


def test_source_manifest_keeps_docs_but_excludes_raster_previews(tmp_path, monkeypatch):
    from setuptools._distutils.filelist import FileList

    names = [
        "docs/START_HERE.md",
        "docs/coverage.json",
        "docs/assets/diagram.svg",
        "docs/assets/preview.png",
        "docs/assets/demo.gif",
        "deploy/deep-adapters/profiles/runtime.json",
        "deploy/deep-adapters/README.md",
        "factoryline/data/rules.json",
        "factoryline/builtin_packs/core/pack.yaml",
    ]
    for name in names:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture", encoding="utf-8")
    manifest = (Path(__file__).parents[1] / "MANIFEST.in").read_text(encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    files = FileList()
    files.findall()
    for line in manifest.splitlines():
        files.process_template_line(line)
    selected = {Path(name).as_posix() for name in files.files}
    assert selected == set(names) - {"docs/assets/preview.png", "docs/assets/demo.gif"}


def _dist(tmp_path: Path, *, sdist_extra=(), wheel_extra=(), drop=()) -> Path:
    import tarfile
    import zipfile

    dist = tmp_path / "dist"
    dist.mkdir()
    licenses = ("LICENSE", "LICENSE-APACHE", "LICENSE-MIT", "NOTICE")
    stem = "factoryline_code_factory-1.0.0rc1"
    sdist_names = ["PKG-INFO", "factoryline/__init__.py", *licenses, *sdist_extra]
    with tarfile.open(dist / f"{stem}.tar.gz", "w:gz") as archive:
        for name in sdist_names:
            if name in drop:
                continue
            source = tmp_path / "payload"
            source.write_text("x", encoding="utf-8")
            archive.add(source, arcname=f"{stem}/{name}")
    wheel_names = [
        "factoryline/__init__.py",
        f"{stem}.dist-info/METADATA",
        *(f"{stem}.dist-info/licenses/{name}" for name in licenses),
        *wheel_extra,
    ]
    with zipfile.ZipFile(dist / f"{stem}-py3-none-any.whl", "w") as archive:
        for name in wheel_names:
            archive.writestr(name, "x")
    return dist


def test_package_contents_accept_the_allowlisted_archives(tmp_path):
    assert contents.check_dist(_dist(tmp_path)) == []
    assert contents.main([str(tmp_path / "dist")]) == 0


@pytest.mark.parametrize(
    "case,expected",
    [
        ({"sdist_extra": ("evidence/run.json",)}, "unexpected sdist entry evidence"),
        ({"sdist_extra": ("plans/next.md",)}, "unexpected sdist entry plans"),
        ({"sdist_extra": ("docs/.env",)}, "forbidden file docs/.env"),
        ({"sdist_extra": ("deploy/id_ed25519",)}, "forbidden file deploy/id_ed25519"),
        (
            {"sdist_extra": ("plugins/x/node_modules/a.js",)},
            "forbidden folder in plugins/x/node_modules/a.js",
        ),
        ({"wheel_extra": ("tests/test_x.py",)}, "unexpected wheel entry tests"),
        (
            {"wheel_extra": ("factoryline/__pycache__/a.cpython-312.pyc",)},
            "forbidden folder in factoryline/__pycache__/a.cpython-312.pyc",
        ),
        ({"drop": ("LICENSE-APACHE",)}, "missing LICENSE-APACHE"),
    ],
)
def test_package_contents_reject_unlisted_or_unsafe_entries(tmp_path, case, expected):
    problems = contents.check_dist(_dist(tmp_path, **case))
    assert expected in problems
    assert contents.main([str(tmp_path / "dist")]) == 1


def test_release_archive_member_types_and_paths(tmp_path):
    import stat
    import tarfile
    import zipfile

    dist = _dist(tmp_path)
    sdist = next(dist.glob("*.tar.gz"))
    with tarfile.open(sdist, "w:gz") as archive:
        directory = tarfile.TarInfo(sdist.name[:-7] + "/LICENSE")
        directory.type = tarfile.DIRTYPE
        archive.addfile(directory)
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE):
            entry = tarfile.TarInfo(sdist.name[:-7] + "/docs/" + kind.decode())
            entry.type = kind
            entry.linkname = "README.md"
            archive.addfile(entry)
    with zipfile.ZipFile(next(dist.glob("*.whl")), "a") as archive:
        entry = zipfile.ZipInfo("factoryline/link")
        entry.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(entry, "README.md")
        archive.writestr("factoryline/../elsewhere", "")
        archive.writestr("factoryline/.GIT/config", "")
        raw = zipfile.ZipInfo("factoryline/other")
        raw.filename = "factoryline/other\\path"
        archive.writestr(raw, "")
    problems = contents.check_dist(dist)
    assert "missing LICENSE" in problems
    assert sum("unsupported member" in p for p in problems) == 4
    assert sum("unsafe path" in p for p in problems) == 2
    assert "forbidden folder in factoryline/.GIT/config" in problems


def test_package_contents_require_exactly_one_wheel_and_sdist(tmp_path):
    dist = _dist(tmp_path)
    next(dist.glob("*.tar.gz")).unlink()
    assert contents.check_dist(dist) == [
        "expected one wheel and one sdist, found 1 and 0"
    ]


def test_candidate_tag_must_match_package_version(tmp_path, monkeypatch):
    monkeypatch.setattr(
        candidate, "source_snapshot", lambda root: {"version": "0.46.9"}
    )
    with pytest.raises(ValueError, match="source package version"):
        candidate.release_candidate_preflight(
            tmp_path, Path("contract.json"), candidate_tag="v0.46.8"
        )


def test_editor_candidate_tag_must_match_editor_version(tmp_path, monkeypatch):
    monkeypatch.setattr(
        candidate,
        "source_snapshot",
        lambda root: {
            "version": "0.47.0",
            "platform_versions": {"vscode": "1.1.0", "intellij": "1.1.0"},
        },
    )
    with pytest.raises(ValueError, match="channel source version"):
        candidate.release_candidate_preflight(
            tmp_path,
            Path("contract.json"),
            candidate_tag="vscode-v1.0.1",
            channel="vscode",
        )


def _write_exception_policy(root: Path, enabled: bool) -> None:
    policy = json.loads(
        (Path(__file__).parents[1] / "release-train.json").read_text(encoding="utf-8")
    )
    policy["cadence"]["exceptions_enabled"] = enabled
    (root / "release-train.json").write_text(json.dumps(policy), encoding="utf-8")


@pytest.fixture(autouse=True)
def _eligible_release_cadence(monkeypatch, tmp_path: Path) -> None:
    # Historical identity fixtures run in isolated roots with exceptions explicitly enabled.
    _write_exception_policy(tmp_path, True)
    monkeypatch.setattr(
        candidate,
        "release_cadence_status",
        lambda _root: {
            "available": True,
            "admission": True,
            "state": "eligible",
            "release_train_status": "valid",
            "reason": "fixture cadence admitted",
        },
    )
    monkeypatch.setattr(
        candidate,
        "evaluate_architecture_health",
        lambda _root, *, strict=False: {
            "decision": "HEALTHY",
            "regressions": [],
            "baseline_debt": [],
        },
    )


def _source(root: Path, *, version: str = "0.46.3") -> None:
    (root / "factoryline").mkdir(parents=True)
    (root / "pyproject.toml").write_text(
        f'[project]\nversion = "{version}"\n', encoding="utf-8"
    )
    (root / "factoryline" / "__init__.py").write_text(
        f'__version__ = "{version}"\n', encoding="utf-8"
    )


@pytest.mark.parametrize(
    ("version", "explicit_source", "expected_source"),
    [
        ("0.49.6", None, "docs/RELEASE_NOTES_0.46.3.md"),
        ("0.49.7", None, "CHANGELOG.md"),
        ("0.50.0", None, "CHANGELOG.md"),
        ("0.49.7", "docs/approved.md", "docs/approved.md"),
    ],
)
def test_prepare_release_contract_captures_the_selected_intent(
    tmp_path, monkeypatch, version, explicit_source, expected_source
):
    _source(tmp_path, version=version)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    (tmp_path / "docs").mkdir()
    for source in (
        "CHANGELOG.md",
        "docs/RELEASE_NOTES_0.46.3.md",
        "docs/approved.md",
    ):
        (tmp_path / source).write_text(f"Release intent: {source}", encoding="utf-8")
    args = [
        "prepare_release_contract.py",
        "--root",
        str(tmp_path),
        "--feature",
        f"release-v{version}",
        "--out",
        "contract.json",
        "--approved-by",
        "release-owner",
    ]
    if explicit_source:
        args.extend(["--source", explicit_source])
    monkeypatch.setattr("sys.argv", args)

    assert prepare_release_contract.main() == 0
    release = json.loads((tmp_path / "contract.json").read_text(encoding="utf-8"))
    oracle = json.loads(
        (tmp_path / release["oracle_contract"]).read_text(encoding="utf-8")
    )
    intent = oracle["handoff"]["original_intent"]
    assert release["candidate"]["source_version"] == version
    assert intent["provided_path"] == expected_source
    assert (
        intent["sha256"]
        == hashlib.sha256((tmp_path / expected_source).read_bytes()).hexdigest()
    )


def test_prepare_release_contract_does_not_fall_back_to_legacy_notes_for_a_new_version(
    tmp_path, monkeypatch
):
    _source(tmp_path, version="0.49.7")
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "RELEASE_NOTES_0.46.3.md").write_text(
        "Historical release intent", encoding="utf-8"
    )
    with pytest.raises(ValueError, match=r"intent source is unavailable.*CHANGELOG"):
        prepare_release_contract.prepare(
            tmp_path,
            feature="release-v0.49.7",
            out=Path("contract.json"),
            approved_by="release-owner",
        )
    assert not (tmp_path / ".factory").exists()


def _contract(root: Path, *, version: str = "0.46.3", commit: str = "a" * 40) -> Path:
    path = root / "contract.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-contract.v1",
                "feature": "release",
                "candidate": {"source_version": version, "source_commit": commit},
            }
        ),
        encoding="utf-8",
    )
    return path


def test_stale_python_artifact_is_rejected(monkeypatch, tmp_path: Path) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.2-py3-none-any.whl").write_bytes(
        b"old"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir]
    )

    assert result["ok"] is False
    assert any(
        item["code"] == "E_RELEASE_ARTIFACT_VERSION_MISMATCH"
        for item in result["blockers"]
    )
    assert result["marker"] == "RELEASE_CANDIDATE_PREFLIGHT_BLOCKED"


def test_matching_artifact_and_source_binding_pass(monkeypatch, tmp_path: Path) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir]
    )

    assert result["ok"] is True
    assert result["marker"] == "RELEASE_CANDIDATE_PREFLIGHT_PASS"
    assert result["facts"]["artifact_versions_match"] is True
    assert result["artifacts"]["artifacts"][0]["platform"] == "python"
    assert result["supply_chain"]["status"] == "NOT_REQUESTED"


@pytest.mark.parametrize("case", ["matching", "missing", "different_digest"])
def test_supply_chain_proof_covers_selected_artifact(monkeypatch, tmp_path, case):
    version = "0.46.4"
    _source(tmp_path, version=version)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    proof, _ = _manifest(tmp_path)
    now = datetime.now(timezone.utc)
    proof["issued_at"] = (now - timedelta(minutes=5)).isoformat()
    proof["expires_at"] = (now + timedelta(hours=1)).isoformat()
    manifest = tmp_path / "supply-chain.json"
    manifest.write_text(json.dumps(proof), encoding="utf-8")
    proved_path = "dist/factoryline-0.46.4.whl"
    if case == "missing":
        _write_zip(tmp_path, "dist/factoryline-extra-0.46.4.whl")
    if case == "different_digest":
        proved_bytes = (tmp_path / proved_path).read_bytes()
        _write_zip(tmp_path, proved_path, b"selected bytes")
        scan = candidate._scan_artifacts

        def scan_before_replacement(*args):
            inventory = scan(*args)
            (tmp_path / proved_path).write_bytes(proved_bytes)
            return inventory

        monkeypatch.setattr(candidate, "_scan_artifacts", scan_before_replacement)

    result = candidate.release_candidate_preflight(
        tmp_path,
        _contract(tmp_path, version=version),
        [tmp_path / "dist"],
        supply_chain_manifest=manifest,
    )

    assert result["facts"]["artifact_versions_match"] is True
    if case == "matching":
        assert result["ok"] is True
        assert result["supply_chain"]["decision"] == "PASS"
    else:
        assert result["ok"] is False
        assert result["supply_chain"]["decision"] == "BLOCKED"
        assert [item["code"] for item in result["supply_chain"]["blockers"]] == [
            "E_SUPPLY_CHAIN_RELEASE_ARTIFACT_BINDING"
        ]


def test_missing_artifact_inventory_fails_closed(monkeypatch, tmp_path: Path) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [tmp_path / "empty"]
    )

    assert result["ok"] is False
    assert any(
        item["code"] == "E_RELEASE_ARTIFACT_MISSING" for item in result["blockers"]
    )


def test_source_commit_mismatch_blocks_before_candidate_pass(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "b" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir]
    )

    assert result["ok"] is False
    assert any(
        item["code"] == "RELEASE_CONTRACT_SOURCE_MISMATCH"
        for item in result["blockers"]
    )


def test_release_cadence_hold_blocks_candidate_preflight(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    monkeypatch.setattr(
        candidate,
        "release_cadence_status",
        lambda _root: {
            "available": True,
            "admission": False,
            "state": "rate_limited",
            "release_train_status": "valid",
            "next_eligible_at": "2026-10-10T02:49:36Z",
            "reason": "4 tags are inside the rolling budget.",
        },
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir]
    )

    assert result["ok"] is False
    assert result["facts"]["release_cadence_admissible"] is False
    assert any(
        item["code"] == "E_RELEASE_CADENCE_BLOCKED" for item in result["blockers"]
    )
    assert any(
        item["id"] == "RELEASE_CADENCE_ADMISSION" and not item["passed"]
        for item in result["checks"]
    )


def test_cadence_exception_overrides_only_valid_cooldown() -> None:
    cadence = {
        "release_train_status": "valid",
        "available": True,
        "admission": False,
        "state": "cooldown",
        "recent_count": 2,
        "max_releases_30d": 4,
        "reason": "The minimum 7-day interval has not elapsed.",
    }

    admitted, check, blocker = candidate._cadence_admission(
        cadence, {"candidate_tag": "v0.48.1"}
    )

    assert admitted is True
    assert check["passed"] is True
    assert blocker is None


@pytest.mark.parametrize(
    "cadence",
    [
        {
            "release_train_status": "valid",
            "available": True,
            "admission": False,
            "state": "rate_limited",
            "recent_count": 4,
            "max_releases_30d": 4,
            "reason": "The rolling 30-day release limit was reached.",
        },
        {
            "release_train_status": "invalid",
            "available": True,
            "admission": False,
            "state": "cooldown",
            "recent_count": 2,
            "max_releases_30d": 4,
            "reason": "Invalid release train configuration.",
        },
        {
            "release_train_status": "valid",
            "available": False,
            "admission": False,
            "state": "unknown",
            "reason": "Cadence evidence is unavailable.",
        },
        {
            "release_train_status": "valid",
            "available": True,
            "admission": False,
            "state": "cooldown",
            "recent_count": 4,
            "max_releases_30d": 4,
            "reason": "Inconsistent cooldown state at monthly cap.",
        },
    ],
)
def test_cadence_exception_does_not_override_other_blocks(cadence) -> None:
    admitted, check, blocker = candidate._cadence_admission(
        cadence, {"candidate_tag": "v0.48.1"}
    )

    assert admitted is False
    assert check["passed"] is False
    assert blocker["code"] == "E_RELEASE_CADENCE_BLOCKED"


def test_monthly_cap_exception_overrides_only_exact_vscode_candidate() -> None:
    cadence = {
        "release_train_status": "valid",
        "available": True,
        "admission": False,
        "state": "rate_limited",
        "recent_count": 4,
        "max_releases_30d": 4,
        "reason": "4 version tags are inside the rolling 30-day budget of 4.",
    }
    exception = {
        "channel": "vscode",
        "version": "1.1.4",
        "candidate_tag": "vscode-v1.1.4+build.1",
        "monthly_cap_exception": True,
    }

    admitted, check, blocker = candidate._cadence_admission(cadence, exception)

    assert admitted is True
    assert check["passed"] is True
    assert blocker is None


@pytest.mark.parametrize(
    "exception",
    [
        {
            "channel": "core",
            "version": "0.48.1",
            "candidate_tag": "v0.48.1",
            "monthly_cap_exception": True,
        },
        {
            "channel": "vscode",
            "version": "1.1.4",
            "candidate_tag": "vscode-v1.1.4",
            "monthly_cap_exception": True,
        },
        {
            "channel": "jetbrains",
            "version": "1.1.4",
            "candidate_tag": "jetbrains-v1.1.4",
            "monthly_cap_exception": True,
        },
    ],
)
def test_monthly_cap_exception_does_not_apply_to_other_candidates(exception) -> None:
    cadence = {
        "release_train_status": "valid",
        "available": True,
        "admission": False,
        "state": "rate_limited",
        "recent_count": 4,
        "max_releases_30d": 4,
    }

    admitted, check, blocker = candidate._cadence_admission(cadence, exception)

    assert admitted is False
    assert check["passed"] is False
    assert blocker["code"] == "E_RELEASE_CADENCE_BLOCKED"


def test_vscode_cadence_exception_is_bound_to_v114_run_attempt(
    tmp_path: Path, monkeypatch
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "vscode",
                "version": "1.1.4",
                "candidate_tag": "vscode-v1.1.4",
                "source_commit": "a" * 40,
                "requesting_actor": "zrk222",
                "reason": "Approved one-time VS Code release exception.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": "vscode-marketplace",
                "environment_authorized": True,
                "publish_enabled": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_ACTOR", "zrk222")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    source = {
        "commit": "a" * 40,
        "platform_versions": {"vscode": "1.1.4"},
    }
    contract = {"approved_by": "zrk222"}

    result = candidate._cadence_exception_payload(
        tmp_path, path, source, "vscode", "vscode-v1.1.4", contract
    )

    assert result["workflow_run_attempt"] == "2"
    assert result["candidate_tag"] == "vscode-v1.1.4"


def test_disabled_release_policy_rejects_otherwise_valid_exception(
    tmp_path: Path, monkeypatch
) -> None:
    _write_exception_policy(tmp_path, False)
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "core",
                "version": "0.48.1",
                "candidate_tag": "v0.48.1",
                "source_commit": "a" * 40,
                "requesting_actor": "zrk222",
                "reason": "Valid historical exception fixture for test.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": "pypi",
                "environment_authorized": True,
                "publish_enabled": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    cadence = {
        "release_train_status": "valid",
        "available": True,
        "admission": False,
        "state": "cooldown",
        "recent_count": 2,
        "max_releases_30d": 4,
        "reason": "The minimum 7-day interval has not elapsed.",
    }

    exception, error, admitted, blocker, checks, blockers = (
        candidate._cadence_candidate_preflight(
            tmp_path,
            cadence,
            path,
            {"version": "0.48.1", "commit": "a" * 40},
            "core",
            "v0.48.1",
            {"approved_by": "zrk222"},
        )
    )

    assert exception is None
    assert "disabled by policy" in error
    assert admitted is False
    assert blocker["code"] == "E_RELEASE_CADENCE_BLOCKED"
    exception_check = next(
        item for item in checks if item["id"] == "RELEASE_CADENCE_EXCEPTION"
    )
    assert exception_check["passed"] is False
    assert any(
        item["code"] == "E_RELEASE_CADENCE_EXCEPTION_INVALID" for item in blockers
    )


@pytest.mark.parametrize(
    ("channel", "version", "tag", "environment"),
    [
        ("core", "0.50.0", "v0.50.0", "pypi"),
        ("vscode", "1.3.6", "vscode-v1.3.6", "openvsx"),
        ("vscode", "1.3.6", "vscode-v1.3.6", "vscode-marketplace"),
        ("jetbrains", "1.3.6", "jetbrains-v1.3.6", "jetbrains-marketplace"),
        ("core", "0.48.2", "v0.48.2", "pypi"),
        ("core", "0.49.5", "v0.49.5", "pypi"),
        ("core", "0.49.6", "v0.49.6", "pypi"),
        ("vscode", "1.3.3", "vscode-v1.3.3", "openvsx"),
        ("vscode", "1.3.3", "vscode-v1.3.3", "vscode-marketplace"),
        ("jetbrains", "1.3.4", "jetbrains-v1.3.4", "jetbrains-marketplace"),
        ("vscode", "1.3.2", "vscode-v1.3.2", "openvsx"),
        ("vscode", "1.3.2", "vscode-v1.3.2", "vscode-marketplace"),
        ("jetbrains", "1.3.2", "jetbrains-v1.3.2", "jetbrains-marketplace"),
        ("vscode", "1.2.0", "vscode-v1.2.0", "openvsx"),
        ("vscode", "1.2.0", "vscode-v1.2.0", "vscode-marketplace"),
        ("vscode", "1.2.1", "vscode-v1.2.1", "openvsx"),
        ("vscode", "1.2.1", "vscode-v1.2.1", "vscode-marketplace"),
        ("jetbrains", "1.2.0", "jetbrains-v1.2.0", "jetbrains-marketplace"),
    ],
)
def test_exact_current_version_opt_in_allows_disabled_policy_monthly_cap(
    tmp_path: Path, monkeypatch, channel, version, tag, environment
) -> None:
    _write_exception_policy(tmp_path, False)
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    value = {
        "schema": "factory.release-cadence-exception.v1",
        "channel": channel,
        "version": version,
        "candidate_tag": tag,
        "source_commit": "a" * 40,
        "requesting_actor": "zrk222",
        "reason": "Owner approved this exact current-version exception.",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(minutes=30)).isoformat(),
        "workflow_run_id": "12345",
        "workflow_run_attempt": "2",
        "environment": environment,
        "environment_authorized": True,
        "publish_enabled": True,
        "monthly_cap_exception": True,
        "one_time_version_opt_in": version,
    }
    if version in {"0.49.6", "1.3.3", "1.3.4", "0.50.0", "1.3.6"}:
        value["owner_request_record"] = {
            "request": "published now",
            "recorded_at": issued.isoformat(),
            "scope": [
                "core 0.49.6",
                "VS Code/Open VSX 1.3.3",
                "JetBrains 1.3.4",
            ],
            "candidate_sha": "a" * 40,
        }
        if version in {"0.50.0", "1.3.6"}:
            value["owner_request_record"]["scope"] = [
                "core 0.50.0",
                "VS Code/Open VSX 1.3.6",
                "JetBrains 1.3.6",
            ]
    path.write_text(json.dumps(value), encoding="utf-8")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_ACTOR", "zrk222")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    source = {
        "version": version if channel == "core" else None,
        "commit": "a" * 40,
        "platform_versions": {
            "vscode": version if channel == "vscode" else None,
            "intellij": version if channel == "jetbrains" else None,
        },
    }

    validated = candidate._cadence_exception_payload(
        tmp_path, path, source, channel, tag, {"approved_by": "zrk222"}
    )
    admitted, _, blocker = candidate._cadence_admission(
        {
            "release_train_status": "valid",
            "available": True,
            "admission": False,
            "state": "rate_limited",
            "max_releases_30d": 4,
            "recent_count": 4,
        },
        validated,
    )
    assert admitted is True
    assert blocker is None

    for field, altered in [
        ("source_commit", "b" * 40),
        ("candidate_tag", tag + "+other"),
        ("version", "9.9.9"),
        ("channel", "other"),
        ("environment", "other"),
        ("requesting_actor", "other-user"),
        ("environment_authorized", False),
        ("publish_enabled", False),
        ("workflow_run_attempt", "3"),
        ("workflow_run_id", "99999"),
        ("expires_at", (issued - timedelta(minutes=1)).isoformat()),
        ("expires_at", (issued + timedelta(hours=2)).isoformat()),
        ("one_time_version_opt_in", "9.9.9"),
    ]:
        changed = {**value, field: altered}
        path.write_text(json.dumps(changed), encoding="utf-8")
        with pytest.raises(ValueError):
            candidate._cadence_exception_payload(
                tmp_path, path, source, channel, tag, {"approved_by": "zrk222"}
            )
    path.write_text(json.dumps(value), encoding="utf-8")

    if version in {"0.49.6", "1.3.3", "1.3.4", "0.50.0", "1.3.6"}:
        for request_record in [
            None,
            {**value["owner_request_record"], "request": "unrecorded"},
            {**value["owner_request_record"], "candidate_sha": "b" * 40},
            {**value["owner_request_record"], "scope": ["core only"]},
        ]:
            changed = {**value, "owner_request_record": request_record}
            path.write_text(json.dumps(changed), encoding="utf-8")
            with pytest.raises(ValueError, match="owner request"):
                candidate._cadence_exception_payload(
                    tmp_path, path, source, channel, tag, {"approved_by": "zrk222"}
                )
        path.write_text(json.dumps(value), encoding="utf-8")

    monkeypatch.setenv("GITHUB_ACTOR", "other-user")
    with pytest.raises(ValueError, match="requires owner dispatch"):
        candidate._cadence_exception_payload(
            tmp_path, path, source, channel, tag, {"approved_by": "zrk222"}
        )
    monkeypatch.setenv("GITHUB_ACTOR", "zrk222")
    value.pop("one_time_version_opt_in")
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(ValueError, match="disabled by policy"):
        candidate._cadence_exception_payload(
            tmp_path, path, source, channel, tag, {"approved_by": "zrk222"}
        )


@pytest.mark.parametrize("policy_text", ["{", '{"cadence": {}}'])
def test_malformed_release_exception_policy_fails_closed(
    tmp_path: Path, policy_text: str, monkeypatch
) -> None:
    (tmp_path / "release-train.json").write_text(policy_text, encoding="utf-8")
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "core",
                "version": "0.48.1",
                "candidate_tag": "v0.48.1",
                "source_commit": None,
                "requesting_actor": None,
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError, match="policy is unavailable or invalid|must declare boolean"
    ):
        candidate._cadence_exception_payload(
            tmp_path, path, {"version": "0.48.1"}, "core", "v0.48.1", None
        )


def test_vscode_cadence_exception_rejects_other_candidate_or_run(
    tmp_path: Path, monkeypatch
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    value = {
        "schema": "factory.release-cadence-exception.v1",
        "channel": "vscode",
        "version": "1.1.4",
        "candidate_tag": "vscode-v1.1.4",
        "source_commit": "a" * 40,
        "requesting_actor": "zrk222",
        "reason": "Approved one-time VS Code release exception.",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(minutes=30)).isoformat(),
        "workflow_run_id": "12345",
        "workflow_run_attempt": "2",
        "environment": "vscode-marketplace",
        "environment_authorized": True,
        "publish_enabled": True,
    }
    path.write_text(json.dumps(value), encoding="utf-8")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")

    with pytest.raises(
        ValueError, match="not bound to this GitHub Actions run attempt"
    ):
        candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"commit": "a" * 40, "platform_versions": {"vscode": "1.1.4"}},
            "vscode",
            "vscode-v1.1.4",
            {"approved_by": "zrk222"},
        )

    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    with pytest.raises(ValueError, match="restricted to"):
        candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"commit": "a" * 40, "platform_versions": {"vscode": "1.1.3"}},
            "vscode",
            "vscode-v1.1.3",
            {"approved_by": "zrk222"},
        )


def test_pypi_cadence_exception_is_bound_to_core_v0481_run_attempt(
    tmp_path: Path, monkeypatch
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "core",
                "version": "0.48.1",
                "candidate_tag": "v0.48.1",
                "source_commit": "b" * 40,
                "requesting_actor": "zrk222",
                "reason": "Approved one-time PyPI release exception.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": "pypi",
                "environment_authorized": True,
                "publish_enabled": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    source = {"version": "0.48.1", "commit": "b" * 40}
    contract = {"approved_by": "zrk222"}

    result = candidate._cadence_exception_payload(
        tmp_path, path, source, "core", "v0.48.1", contract
    )

    assert result["channel"] == "core"
    assert result["version"] == "0.48.1"
    assert result["candidate_tag"] == "v0.48.1"
    assert result["workflow_run_id"] == "12345"
    assert result["workflow_run_attempt"] == "2"


def test_pypi_cadence_exception_rejects_other_core_version_tag_or_environment(
    tmp_path: Path, monkeypatch
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    value = {
        "schema": "factory.release-cadence-exception.v1",
        "channel": "core",
        "version": "0.48.1",
        "candidate_tag": "v0.48.1",
        "source_commit": "b" * 40,
        "requesting_actor": "zrk222",
        "reason": "Approved one-time PyPI release exception.",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(minutes=30)).isoformat(),
        "workflow_run_id": "12345",
        "workflow_run_attempt": "2",
        "environment": "pypi",
        "environment_authorized": True,
        "publish_enabled": True,
    }
    path.write_text(json.dumps(value), encoding="utf-8")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    with pytest.raises(ValueError, match="does not match the candidate identity"):
        candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"version": "0.48.2", "commit": "b" * 40},
            "core",
            "v0.48.2",
            {"approved_by": "zrk222"},
        )

    with pytest.raises(
        ValueError, match="requires successful protected authorization for pypi"
    ):
        value["environment"] = "openvsx"
        path.write_text(json.dumps(value), encoding="utf-8")
        candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"version": "0.48.1", "commit": "b" * 40},
            "core",
            "v0.48.1",
            {"approved_by": "zrk222"},
        )


@pytest.mark.parametrize(
    ("channel", "version", "tag", "environment", "source"),
    [
        ("vscode", "1.1.4", "vscode-v1.1.4", "openvsx", {"vscode": "1.1.4"}),
        (
            "jetbrains",
            "1.1.4",
            "jetbrains-v1.1.4",
            "jetbrains-marketplace",
            {"intellij": "1.1.4"},
        ),
    ],
)
def test_editor_cadence_exception_accepts_exact_candidates(
    tmp_path: Path, monkeypatch, channel, version, tag, environment, source
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    value = {
        "schema": "factory.release-cadence-exception.v1",
        "channel": channel,
        "version": version,
        "candidate_tag": tag,
        "source_commit": "c" * 40,
        "requesting_actor": "zrk222",
        "reason": "Approved one-time editor release exception.",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(minutes=30)).isoformat(),
        "workflow_run_id": "12345",
        "workflow_run_attempt": "2",
        "environment": environment,
        "environment_authorized": True,
        "publish_enabled": True,
    }
    path.write_text(json.dumps(value), encoding="utf-8")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    source = {"commit": "c" * 40, "platform_versions": source}
    if channel == "core":
        source["version"] = version
    result = candidate._cadence_exception_payload(
        tmp_path, path, source, channel, tag, {"approved_by": "zrk222"}
    )
    assert result["candidate_tag"] == tag


@pytest.mark.parametrize("environment", ["openvsx", "vscode-marketplace"])
def test_monthly_cap_exception_payload_is_bound_to_vscode_build_one(
    tmp_path: Path, monkeypatch, environment
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "vscode",
                "version": "1.1.4",
                "candidate_tag": "vscode-v1.1.4+build.1",
                "source_commit": "e" * 40,
                "requesting_actor": "zrk222",
                "reason": "Owner approved the monthly cap exception.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": environment,
                "environment_authorized": True,
                "publish_enabled": True,
                "monthly_cap_exception": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    result = candidate._cadence_exception_payload(
        tmp_path,
        path,
        {"commit": "e" * 40, "platform_versions": {"vscode": "1.1.4"}},
        "vscode",
        "vscode-v1.1.4+build.1",
        {"approved_by": "zrk222"},
    )

    assert result["candidate_tag"] == "vscode-v1.1.4+build.1"
    assert result["monthly_cap_exception"] is True


def test_monthly_cap_receipt_flag_rejects_wrong_tag(
    tmp_path: Path, monkeypatch
) -> None:
    issued = datetime.now(timezone.utc)
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "vscode",
                "version": "1.1.4",
                "candidate_tag": "vscode-v1.1.4",
                "source_commit": "f" * 40,
                "requesting_actor": "zrk222",
                "reason": "Owner approved the monthly cap exception.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": "openvsx",
                "environment_authorized": True,
                "publish_enabled": True,
                "monthly_cap_exception": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    with pytest.raises(ValueError, match="monthly cap exception is restricted"):
        candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"commit": "f" * 40, "platform_versions": {"vscode": "1.1.4"}},
            "vscode",
            "vscode-v1.1.4",
            {"approved_by": "zrk222"},
        )


@pytest.mark.parametrize(
    ("core_version", "owner_request"),
    [
        ("0.51.0", "bypass cadence and publish"),
        ("0.52.0", "package and release for GH and pypi now"),
        ("0.52.1", "Approve the 0.52.1 exception"),
        ("0.52.2", "Approve the 0.52.2 exception"),
        ("0.52.3", "APPROVED"),
        ("0.52.5", "APPROVE ALL EXCEPTIONS TO 0.52.5 RELEASES"),
        (
            "0.52.6",
            "publish the new release 0.52.6 with all upgrades and polish included with optimized held-out recall/precision",
        ),
        ("0.52.7", "Cut 0.52.7 to ship the merged wave"),
        ("0.52.8", "expedite 0.52.8 to get the fixed constraint published"),
        ("0.52.9", "Publish Code Factory 0.52.9 with a one-time cadence exception"),
        (
            "0.52.10",
            "Publish 0.52.10 with the integrated fixes and a one-time cadence exception",
        ),
        ("0.52.11", "Approve the v0.52.11 core-only exception"),
        (
            "0.52.12",
            "Publish 0.52.12 with a one-time core-only cadence exception, keeping all tests and signing",
        ),
        (
            "0.53.0",
            "Approve the v0.53.0 core-only cadence exception for GitHub and PyPI",
        ),
        (
            "0.53.1",
            "Approve the v0.53.1 core-only exception",
        ),
        (
            "0.54.0",
            "Approve the v0.54.0 core-only exception",
        ),
        (
            "0.54.1",
            "Approve the v0.54.1 core-only exception",
        ),
        (
            "0.54.2",
            "Publish 0.54.2 with a one-time core-only exception after all checks and signing pass",
        ),
    ],
)
def test_core_cadence_exception_is_owner_source_and_run_bound(
    tmp_path: Path, monkeypatch, core_version: str, owner_request: str
) -> None:
    _write_exception_policy(tmp_path, False)
    issued = datetime.now(timezone.utc)
    commit = "c" * 40
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "core",
                "version": core_version,
                "candidate_tag": f"v{core_version}",
                "source_commit": commit,
                "requesting_actor": "zrk222",
                "reason": f"Owner approved the one-time core {core_version} cadence exception.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": "pypi",
                "environment_authorized": True,
                "publish_enabled": True,
                "monthly_cap_exception": True,
                "one_time_version_opt_in": core_version,
                "owner_request_record": {
                    "request": owner_request,
                    "recorded_at": issued.isoformat(),
                    "scope": [f"core {core_version}"],
                    "candidate_sha": commit,
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_ACTOR", "zrk222")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    def load(version=core_version, sha=commit):
        return candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"version": version, "commit": sha},
            "core",
            f"v{version}",
            {"approved_by": "zrk222"},
        )

    result = load()
    assert result["one_time_version_opt_in"] == core_version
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
    with pytest.raises(ValueError, match="candidate identity"):
        load(sha="d" * 40)
    with pytest.raises(ValueError, match="exact approved"):
        load(version="0.53.2")
    monkeypatch.setenv("GITHUB_ACTOR", "other")
    with pytest.raises(ValueError, match="owner dispatch"):
        load()
    monkeypatch.setenv("GITHUB_ACTOR", "zrk222")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "3")
    with pytest.raises(ValueError, match="run attempt"):
        load()


def test_cadence_exception_rejects_expired_candidate(
    tmp_path: Path, monkeypatch
) -> None:
    issued = datetime.now(timezone.utc) - timedelta(hours=2)
    path = tmp_path / "exception.json"
    path.write_text(
        json.dumps(
            {
                "schema": "factory.release-cadence-exception.v1",
                "channel": "core",
                "version": "0.48.1",
                "candidate_tag": "v0.48.1",
                "source_commit": "d" * 40,
                "requesting_actor": "zrk222",
                "reason": "Approved one-time PyPI release exception.",
                "issued_at": issued.isoformat(),
                "expires_at": (issued + timedelta(minutes=30)).isoformat(),
                "workflow_run_id": "12345",
                "workflow_run_attempt": "2",
                "environment": "pypi",
                "environment_authorized": True,
                "publish_enabled": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    with pytest.raises(ValueError, match="not currently valid"):
        candidate._cadence_exception_payload(
            tmp_path,
            path,
            {"version": "0.48.1", "commit": "d" * 40},
            "core",
            "v0.48.1",
            {"approved_by": "zrk222"},
        )


def test_architecture_health_debt_blocks_candidate_preflight(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    monkeypatch.setattr(
        candidate,
        "evaluate_architecture_health",
        lambda _root, *, strict=False: {
            "decision": "BLOCKED",
            "regressions": [{"code": "E_ARCH_CLI_LINES_GROWTH"}],
            "baseline_debt": [],
        },
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir]
    )

    assert result["ok"] is False
    assert result["facts"]["architecture_health_admissible"] is False
    assert any(
        item["code"] == "E_RELEASE_ARCHITECTURE_HEALTH_BLOCKED"
        for item in result["blockers"]
    )


def test_missing_architecture_policy_fails_candidate_preflight(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )

    def _missing_policy(_root: Path, *, strict: bool = False) -> dict[str, object]:
        raise candidate.ArchitectureHealthError("architecture policy is missing")

    monkeypatch.setattr(candidate, "evaluate_architecture_health", _missing_policy)
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir]
    )

    assert result["ok"] is False
    assert result["architecture_health"]["regressions"][0]["code"] == (
        "E_ARCH_POLICY_UNAVAILABLE"
    )


def test_requested_active_metadata_is_part_of_candidate_decision(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )
    progress = tmp_path / "Progress.md"
    progress.write_text(
        "[2026-09-06 10:00] event\n[2026-09-06 09:00] event\n", encoding="utf-8"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir], [progress]
    )

    assert result["ok"] is False
    assert result["facts"]["ledger_drift"] is True
    assert any(item["code"] == "E_METADATA_LEDGER_ORDER" for item in result["blockers"])


def test_release_preflight_can_require_authoritative_intake(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )
    intake_path, _ = _intake(tmp_path)

    result = candidate.release_candidate_preflight(
        tmp_path,
        _contract(tmp_path),
        [artifact_dir],
        intake_parameters=intake_path,
        require_intake=True,
    )

    assert result["ok"] is True
    assert result["facts"]["intake_binding_verified"] is True
    assert result["intake_parameters"]["marker"] == "INTAKE_BINDING_VERIFIED"


def test_release_preflight_strict_mode_blocks_without_intake(
    monkeypatch, tmp_path: Path
) -> None:
    _source(tmp_path)
    monkeypatch.setattr(candidate, "_git_head", lambda _root: "a" * 40)
    monkeypatch.setattr(
        candidate,
        "verify_release_contract",
        lambda *args: {"ok": True, "marker": "RELEASE_CONTRACT_VALID"},
    )
    artifact_dir = tmp_path / "candidate"
    artifact_dir.mkdir()
    (artifact_dir / "factoryline_code_factory-0.46.3-py3-none-any.whl").write_bytes(
        b"new"
    )

    result = candidate.release_candidate_preflight(
        tmp_path, _contract(tmp_path), [artifact_dir], require_intake=True
    )

    assert result["ok"] is False
    assert any(
        item["code"] == "E_INTAKE_BINDING_REQUIRED" for item in result["blockers"]
    )


def test_changelog_prs_use_exact_committed_release_and_merge_history(tmp_path):
    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(tmp_path), *args], text=True
        ).strip()

    git("init", "-q")
    git("config", "user.name", "Release Test")
    git("config", "user.email", "release@example.invalid")
    git("config", "commit.gpgsign", "false")
    file = tmp_path / "CHANGELOG.md"
    valid = "## 1.0.0 (2026-12-19)\n\n- Fix startup (#850).\n"
    file.write_text(valid + "\n## 0.9.0 (2026-12-15)\n- Older (#5).\n", encoding="utf8")
    git("add", "CHANGELOG.md")
    git("commit", "-qm", "fix: startup (#850)")
    commit = git("rev-parse", "HEAD")
    file.write_text(valid.replace("#850", "#85"), encoding="utf8")
    git("commit", "-qam", "docs: mention #85 while investigating")
    assert candidate.verify_changelog_prs_in_commit(tmp_path, "1.0.0", commit)[
        "referenced_prs"
    ] == ["#850"]
    file.write_text(valid, encoding="utf8")
    result = candidate.verify_changelog_prs_in_commit(tmp_path, "1.0.0")
    assert not result["ok"] and result["missing_prs"] == ["#85"]
    assert not candidate.verify_changelog_prs_in_commit(tmp_path, "1.0.0", "--all")[
        "ok"
    ]
    for broken in (
        valid * 2,
        valid.replace("12-19", "02-30"),
        valid.replace("1.0.0", "1.0.0-rc1"),
        valid.split("- Fix")[0],
    ):
        file.write_text(broken, encoding="utf8")
        git("commit", "-qam", "docs: invalid release entry")
        assert not candidate.verify_changelog_prs_in_commit(tmp_path, "1.0.0")["ok"]


def test_release_notes_separate_candidates_and_pin_publish_step():
    notes = "## 1.2.3rc1 (2026-12-19)\n- Preview.\n\n## 1.2.3 (2026-12-20)\n- Stable."
    assert candidate._release_notes(notes, "1.2.3rc1") == "- Preview."
    assert candidate._release_notes(notes, "1.2.3") == "- Stable."
    workflow = (
        Path(__file__).resolve().parents[1] / ".github/workflows/publish.yml"
    ).read_text("utf8")
    step = workflow.split("Verify changelog at the exact release commit", 1)[1].split(
        "\n      - ", 1
    )[0]
    assert "steps.candidate.outputs.commit" in step
    assert "verify_changelog_prs_in_commit(" in step and 'if not result["ok"]:' in step
