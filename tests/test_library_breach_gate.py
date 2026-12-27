"""Hermetic tests for the OSV dependency gate: OSV is replaced by a fake fetch,
so nothing here touches the network."""

import json

import pytest

from factoryline.security_sensors import library_breaches as lb


@pytest.mark.parametrize(
    "expression",
    [
        "MIT OR",
        "(MIT OR GPL-3.0-only",
        "MIT OR GPL-3.0-only)",
        "MIT GPL-3.0-only",
        "MIT OR @Apache-2.0",
        "MIT OR Apache-2.0 WITH",
        "MIT OR Apache-2.0 WITH Imaginary-exception",
    ],
)
def test_invalid_spdx_expression_is_incomplete(expression):
    compliance = lb.evaluate_license_compliance(
        [{"name": "dependency", "license": expression}]
    )
    assert compliance["verdict"] == "INCOMPLETE"


@pytest.mark.parametrize(
    "metadata",
    [
        {"state": "BLOCK"},
        {"status": "INCOMPLETE"},
        {"findings": {"severity": "error"}},
        {"findings": [None]},
        {"findings": [{}]},
        {"findings": [{"level": None}]},
        {"findings": [{"severity": "high"}]},
        {"findings": [{"severity": "warning", "level": "error"}]},
    ],
)
def test_ci_evidence_rejects_inconsistent_or_malformed_pass(tmp_path, metadata):
    report = tmp_path / "evidence.json"
    report.write_text(json.dumps({"verdict": "PASS", **metadata}), encoding="utf-8")
    with pytest.raises(ValueError):
        lb.verify_ci_evidence_json(report)


def test_ci_evidence_accepts_consistent_pass(tmp_path):
    report = tmp_path / "evidence.json"
    evidence = {"state": "OK", "verdict": "PASS", "findings": [{"level": "warning"}]}
    report.write_text(json.dumps(evidence), encoding="utf-8")
    assert lb.verify_ci_evidence_json(report) == evidence


@pytest.mark.parametrize(
    ("filename", "text"),
    [
        (
            "Cargo.lock",
            '[[package]]\nname = "ok"\nversion = "1.0.0"\n[[package]]\nname = "bad"',
        ),
        (
            "poetry.lock",
            '[[package]]\nname = "ok"\nversion = "1.0.0"\n[[package]]\nversion = "1.0.0"',
        ),
        ("go.sum", "github.com/pkg/errors v0.9.1 h1:abc=\nbroken entry"),
    ],
)
def test_partial_lockfile_has_no_verified_pin(tmp_path, filename, text):
    path = tmp_path / filename
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        lb.parse_manifest(path)
    report = lb.check_manifests([path], fetch=fake_osv())
    assert not report["manifest_sha256"]
    assert not lb.gate(report, fail_closed=True)


def test_spdx_sbom_includes_required_creation_and_package_metadata():
    sbom = lb.generate_spdx_sbom({"checked": [{"name": "example", "license": "MIT"}]})
    assert sbom["creationInfo"]["created"].endswith("Z")
    assert sbom["creationInfo"]["creators"] == ["Tool: Code Factory"]
    package = sbom["packages"][0]
    assert package["licenseDeclared"] == "MIT"
    assert package["copyrightText"] == "NOASSERTION"
    assert package["filesAnalyzed"] is False


@pytest.fixture(autouse=True)
def _clear_cache():
    lb._CACHE.clear()
    yield
    lb._CACHE.clear()


def fake_osv(vulnerable=()):
    calls = []

    def fetch(queries):
        calls.append(len(queries))
        return [
            {"vulns": [{"id": "GHSA-test-0001"}]}
            if (q["package"]["name"], q["version"]) in vulnerable
            else {}
            for q in queries
        ]

    fetch.calls = calls
    return fetch


@pytest.mark.parametrize(
    "response",
    [None, [], False, {"error": "partial"}, {"vulns": None}, {"vulns": [{}]}],
)
def test_invalid_osv_row_cannot_be_cached_as_clean(response):
    pairs = [("PyPI", "tool", "1.0")]
    first = lb.check_dependencies(pairs, fetch=lambda q: [response])
    assert first["unknown_count"] == 1 and not lb.gate(first, fail_closed=True)
    retry = fake_osv()
    assert lb.gate(lb.check_dependencies(pairs, fetch=retry), fail_closed=True)
    assert retry.calls == [1]


@pytest.mark.parametrize(
    "content", ["# empty", "-r hidden.in\nhelper==1", "helper==1\n???"]
)
def test_uncovered_manifest_cannot_borrow_another_result(tmp_path, content):
    valid = tmp_path / "requirements.txt"
    valid.write_text("example==1\n")
    other = tmp_path / "requirements-ci.txt"
    other.write_text(content)
    report = lb.check_manifests([valid, other], fetch=fake_osv())
    assert not lb.gate(report, fail_closed=True)
    assert str(other) not in report["manifest_sha256"]
    assert set(report["manifest_sha256"]) == {str(valid)}


@pytest.mark.parametrize("name", ["package.json", "pyproject.toml", "notes.txt"])
def test_unknown_manifest_format_never_reaches_lookup_or_earns_a_pin(tmp_path, name):
    path = tmp_path / name
    path.write_bytes(b"private-label==1.0\n")
    fetch = fake_osv()
    report = lb.check_manifests([path], fetch=fetch)
    assert report["manifests"] == [str(path)]
    assert not fetch.calls and not report["checked"] and not report["manifest_sha256"]
    assert not lb.gate(report, fail_closed=True)
    with pytest.raises(ValueError, match="unsupported"):
        lb.parse_manifest(path)


def test_scan_inventories_nested_dependency_inputs_without_worker_credit(tmp_path):
    from factoryline.adoption import run_repo_scan

    sub = tmp_path / "service"
    sub.mkdir()
    (sub / "Requirements-CI.txt").write_bytes(b"helper==1\n")
    (sub / "composer.lock").write_bytes(b'{"packages":[],"packages-dev":[]}\n')
    (sub / "requirements-dev.txt.bak").write_bytes(b"private-label==1.0\n")
    result = run_repo_scan(tmp_path, deep=True)
    lane = next(
        row
        for row in result["deep_audit"]["lanes"]
        if row["measurement_id"] == "dependencies_and_supply_chain"
    )
    assert lane["result"]["manifests"] == [
        "service/Requirements-CI.txt",
        "service/composer.lock",
    ]
    assert lane["state"] == "NOT_MEASURED"
    assert result["local_inputs"]["dependencies"]["discovered"] == 2
    assert result["local_inputs"]["dependencies"]["authority"] == "none"


@pytest.mark.parametrize("case", ["complete", "partial", "drift", "missing_path"])
def test_signed_dependency_worker_projection(tmp_path, case):
    from factoryline.repo_scan_lanes import (
        _deep_audit_report,
        _lane,
        _supply_chain_lane,
    )

    (tmp_path / "requirements.lock").write_text("helper==1\n")
    supply = _supply_chain_lane(tmp_path)
    paths = ["other.lock" if case == "missing_path" else "requirements.lock"]
    worker = {
        "family": "dependencies",
        "state": "OBSERVED",
        "gaps": [],
        "report_sha256": "a" * 64,
        "coverage_sha256": "b" * 64,
        "challenge_sha256": "c" * 64,
        "covered_paths": paths,
        "source_accounting": {
            "state": "COMPLETE",
            "required_paths": paths,
            "measured_paths": paths,
            "missing_paths": [],
            "report_sha256": "a" * 64,
            "errors": [],
        },
    }
    workers = [dict(worker, engine="syft")]
    if case != "partial":
        workers.append(dict(worker, engine="osv", obligations=["advisory"]))
    execution = {
        "candidate_sha256": "d" * 64,
        "manifest_sha256": "e" * 64,
        "gaps": [{"code": "CANDIDATE_DRIFT"}] if case == "drift" else [],
        "lanes": workers,
    }
    lanes = [supply]
    for name, result in (
        ("native_worker_execution", execution),
        ("runtime_coverage", {}),
    ):
        lanes.append(
            _lane(
                name,
                state="NOT_APPLICABLE",
                applicable=False,
                result=result,
                basis="",
                next_action="",
            )
        )
    report = _deep_audit_report(lanes, 0, [])
    assert report["state"] == "INCOMPLETE"
    assert report["coverage"]["measured"] == 0
    if case in {"drift", "missing_path"}:
        assert supply["state"] == "NOT_MEASURED"
        assert report["coverage"]["unmeasured"] == 1
    else:
        assert supply["state"] == "REVIEW_REQUIRED"
        assert report["coverage"]["review_required"] == 1
        assert supply["result"]["missing_evidence"] == (
            ["osv", "build_provenance"] if case == "partial" else ["build_provenance"]
        )
    assert supply["next_action"] in report["next_actions"]


def test_missing_or_non_version_lock_entries_are_never_sent(tmp_path):
    npm = tmp_path / "package-lock.json"
    npm.write_text(
        json.dumps(
            {
                "packages": {
                    "node_modules/a": {},
                    "node_modules/b": {"version": "file:private"},
                }
            }
        )
    )
    pip = tmp_path / "Pipfile.lock"
    pip.write_text(json.dumps({"default": {"loose": {"version": ">=1.0"}}}))
    fetch = fake_osv()
    report = lb.check_manifests([npm, pip], fetch=fetch)
    assert not fetch.calls and report["unpinned_count"] == 3
    assert not lb.gate(report, fail_closed=True)
    assert "file:private" not in json.dumps(report)


def test_pipfile_manifest_feeds_only_pinned_packages_to_the_advisory_lookup(tmp_path):
    manifest = tmp_path / "Pipfile.lock"
    source = '{"default":{"example":{"version":"==1.2.3"}},"develop":{"loose":{"version":""}}}'
    manifest.write_text(source, encoding="utf-8")
    expected = [("PyPI", "example", "1.2.3"), ("PyPI", "loose", "")]
    assert lb.parse_pipfile_lock(source) == expected
    assert lb.parse_manifest(manifest) == expected
    fetch = fake_osv()
    report = lb.check_manifests([manifest], fetch=fetch)
    assert fetch.calls == [1]
    assert report["unpinned_count"] == 1


def test_requirements_parsing_handles_hashes_extras_markers_and_ranges():
    text = (
        "# comment\n-e .[hosted]\n"
        "coverage==7.16.1 --hash=sha256:abc\n"
        "flask[async]==2.0.1 ; python_version > '3'\n"
        "requests>=2.0\nbare\nwild==1.0.*\n"
    )
    got = {n: v for _, n, v in lb.parse_requirements(text)}
    assert got == {
        "coverage": "7.16.1",
        "flask": "2.0.1",
        "requests": "",
        "bare": "",
        "wild": "",
    }


def test_package_lock_strips_prefix_not_characters():
    lock = json.dumps(
        {
            "packages": {
                "": {"name": "root"},
                "node_modules/a": {"version": "1.0.0"},
                "node_modules/x/node_modules/@s/node_modules_y": {"version": "2.0.0"},
                "node_modules/node_modules-x": {"version": "3.0.0"},
                "node_modules/linked": {"link": True},
            }
        }
    )
    got = {n: v for _, n, v in lb.parse_package_lock(lock)}
    assert got == {
        "a": "1.0.0",
        "@s/node_modules_y": "2.0.0",
        "node_modules-x": "3.0.0",
    }


def test_package_lock_v1_dependencies_fallback():
    lock = json.dumps(
        {
            "dependencies": {
                "a": {"version": "1", "dependencies": {"b": {"version": "2"}}}
            }
        }
    )
    assert sorted(lb.parse_package_lock(lock)) == [("npm", "a", "1"), ("npm", "b", "2")]


def test_breach_clean_batching_and_cache():
    fetch = fake_osv({("bad", "1.0")})
    pairs = [("PyPI", "bad", "1.0"), ("PyPI", "good", "2.0"), ("PyPI", "good", "2.0")]
    report = lb.check_dependencies(pairs, fetch=fetch)
    assert fetch.calls == [2]  # one batch, duplicates removed
    assert [c["status"] for c in report["checked"]] == ["BREACH", "CLEAN"]
    assert report["breaches"][0]["vuln_ids"] == ["GHSA-test-0001"]
    assert lb.gate(report) is False
    lb.check_dependencies(pairs, fetch=fetch)  # second run served from cache
    assert fetch.calls == [2]


def test_chunking(monkeypatch):
    monkeypatch.setattr(lb, "OSV_CHUNK", 2)
    fetch = fake_osv()
    lb.check_dependencies([("npm", f"p{i}", "1") for i in range(5)], fetch=fetch)
    assert fetch.calls == [2, 2, 1]


def test_osv_failure_is_unknown_and_fail_closed_gate_fails():
    def boom(_):
        raise OSError("offline")

    report = lb.check_dependencies([("PyPI", "x", "1")], fetch=boom)
    assert report["checked"][0]["status"] == "UNKNOWN"
    assert lb.gate(report) is True  # default: advisory
    assert lb.gate(report, fail_closed=True) is False
    assert lb.gate(report, unknown_is_failure=True) is False  # old name


def test_unpinned_is_never_reported_clean():
    fetch = fake_osv()
    report = lb.check_dependencies([("PyPI", "loose", "")], fetch=fetch)
    assert report["checked"][0]["status"] == "UNPINNED"
    assert fetch.calls == []
    assert lb.gate(report, fail_closed=True) is False


def test_wrong_length_osv_answer_is_unknown_not_clean():
    report = lb.check_dependencies(
        [("PyPI", "a", "1"), ("PyPI", "b", "1")], fetch=lambda q: [{}]
    )
    assert {c["status"] for c in report["checked"]} == {"UNKNOWN"}


def test_over_cap_is_reported_not_dropped():
    report = lb.check_dependencies(
        [("PyPI", f"p{i}", "1") for i in range(3)], max_pkgs=1, fetch=fake_osv()
    )
    assert [c["status"] for c in report["checked"]] == ["CLEAN", "UNKNOWN", "UNKNOWN"]


def test_discover_skips_build_dirs_only_below_the_scanned_root(tmp_path):
    # Nix-style and CI checkouts often live under /build/...; only skip
    # vendored or build folders inside the project, not above it.
    root = tmp_path / "build" / "app"
    (root / "dist").mkdir(parents=True)
    (root / "requirements.txt").write_text("ok==1.0\n")
    (root / "dist" / "requirements.txt").write_text("ok==1.0\n")
    assert lb.discover_manifests(root) == [root / "requirements.txt"]


def test_discover_and_cli_exit_codes(tmp_path, monkeypatch, capsys):
    (tmp_path / "requirements.txt").write_text("bad==1.0\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "package-lock.json").write_text("{}")
    assert [p.name for p in lb.discover_manifests(tmp_path)] == ["requirements.txt"]
    monkeypatch.setattr(lb, "_http_fetch", fake_osv({("bad", "1.0")}))
    assert lb.main([str(tmp_path)]) == 1
    capsys.readouterr()
    empty = tmp_path / "empty"
    empty.mkdir()
    assert lb.main([str(empty)]) == 0
    assert lb.main([str(empty), "--fail-closed"]) == 2
