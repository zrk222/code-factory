from copy import deepcopy
import json

import pytest

from factoryline.deep_audit_io import digest, relative_path, strict_json
from factoryline.deep_audit_sarif import mapper_file_bindings, normalize_sarif
from factoryline.runtime_audit_common import (
    RuntimeAuditError,
    canonical_bytes,
    sha256_bytes,
)

ANALYZER = {"id": "scanner", "driver": "Example", "version": "1"}


def _local_challenge_comparison_fixture(root, opaque):
    from copy import deepcopy
    from factoryline.deep_audit_loop import _semgrep_challenge_report

    native = report()
    driver = native["runs"][0]["tool"]["driver"]
    driver.update(name="Opengrep OSS", version="1.15.0")
    item = native["runs"][0]["results"][0]
    item["message"] = {
        "text": f"source {root}\\app.py and {root.replace(chr(92), '/')}/app.py"
    }
    item["fingerprints"] = {"matchBasedId/v1": opaque}
    item["partialFingerprints"] = {"primary/v1": opaque}
    for location_item in [
        item["locations"][0],
        *[
            row["location"]
            for row in item["codeFlows"][0]["threadFlows"][0]["locations"]
        ],
    ]:
        location_item["physicalLocation"]["artifactLocation"] = {
            "uri": root + "\\app.py"
        }
    original = deepcopy(native)
    _, _, _, _, context = _local_semgrep_admission_fixture()
    context["source_root"] = root
    raw = canonical_bytes(native)
    projected = _semgrep_challenge_report(
        raw,
        {"tool_version": "1.15.0"},
        root,
        {"app.py": "a" * 64},
        execution_context=context,
    )
    assert native == original
    return projected, native


@pytest.mark.parametrize("change", [None, "line", "rule", "flow", "suppression"])
def test_local_challenge_comparison_only_removes_root_and_opaque_fingerprint_variance(
    change,
):
    first, _ = _local_challenge_comparison_fixture(
        "C:\\owned\\first\\source", "opaque-one"
    )
    second, native = _local_challenge_comparison_fixture(
        "C:\\owned\\second\\source", "opaque-two"
    )
    item = second["runs"][0]["results"][0]
    if change == "line":
        item["locations"][0]["physicalLocation"]["region"]["startLine"] += 1
    elif change == "rule":
        item["ruleId"] = "other-rule"
    elif change == "flow":
        item["codeFlows"][0]["threadFlows"][0]["locations"][0]["kinds"] = ["sink"]
    elif change == "suppression":
        item["suppressions"] = [{"kind": "external", "status": "accepted"}]
    assert (digest(first) == digest(second)) is (change is None)
    assert native["runs"][0]["results"][0]["fingerprints"] == {
        "matchBasedId/v1": "opaque-two"
    }


def test_local_challenge_message_prefix_lookalikes_remain_meaningful():
    from factoryline.deep_audit_sarif import _normalize_challenge_message_paths

    run = {
        "message": {
            "text": "C:/owned/root-other/app.py XC:/owned/root/app.py C:/owned/root/app.py"
        }
    }
    _normalize_challenge_message_paths(run, "C:/owned/root", exact_prefix=True)
    assert (
        run["message"]["text"]
        == "C:/owned/root-other/app.py XC:/owned/root/app.py /src/app.py"
    )


@pytest.mark.parametrize(
    "source,scratch,accepted",
    [
        ("C:/owned/workflow/source", "C:/owned/workflow", True),
        ("C:/owned/workflow/source", "C:/owned/workflow/run", True),
        ("C:/owned/workflow/source", "C:/owned/workflow/source", False),
        ("C:/owned/workflow/source", "C:/owned/workflow/source/output", False),
    ],
)
def test_local_context_workflow_can_contain_source_but_outputs_cannot(
    source, scratch, accepted
):
    from factoryline.deep_audit_sarif import _local_execution_context

    _, lane, _, _, context = _local_semgrep_admission_fixture()
    context.update(source_root=source, scratch_root=scratch)
    if accepted:
        assert _local_execution_context(context, lane) == context
    else:
        with pytest.raises(RuntimeAuditError, match="outside captured source"):
            _local_execution_context(context, lane)


@pytest.mark.parametrize(
    "uri,base,accepted",
    [
        ("C:/snap/source/app.js", None, True),
        ("file:///C:/snap/source/app.js", None, True),
        ("app.js", None, False),
        ("C:/snap/source-other/app.js", None, False),
        ("C:/snap/source/app.js", "file:///C:/other/", False),
        ("C:/snap/source/app.js", "file:///C:/snap/source/", True),
    ],
)
def test_local_native_absolute_uri_base_requires_independent_snapshot_containment(
    uri, base, accepted
):
    from factoryline.deep_audit_sarif import _local_semgrep_report

    _, _, sources, _, context = _local_semgrep_admission_fixture()
    run = {
        "results": [
            {
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"}
                        }
                    }
                ]
            }
        ]
    }
    if base is not None:
        run["originalUriBaseIds"] = {"%SRCROOT%": {"uri": base}}
    raw = {"runs": [run]}
    if accepted:
        mapped = _local_semgrep_report(raw, sources, context)
        location = mapped["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]
        assert location == {"uri": "app.js"}
        assert (
            raw["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
                "artifactLocation"
            ]["uri"]
            == uri
        )
    else:
        with pytest.raises(RuntimeAuditError):
            _local_semgrep_report(raw, sources, context)


def test_local_rule_runner_threads_scoped_cwd_and_cancellation(tmp_path, monkeypatch):
    import base64
    import os
    import threading
    import time
    from pathlib import Path
    from factoryline.deep_audit_attestation import _semgrep_rule_runs
    from factoryline import runtime_audit_process

    evidence, lane, _, _, context = _local_semgrep_admission_fixture()
    source, scratch, bundle = (
        tmp_path / "source",
        tmp_path / "run",
        tmp_path / "operator",
    )
    for path in (source, scratch, bundle):
        path.mkdir()
    context.update(
        source_root=str(source),
        scratch_root=str(scratch),
        executable=str(bundle / "opengrep.exe"),
        rules_path=str(bundle / "rules.yml"),
        tool_context={"bundle_root": str(bundle)},
        path_flavor="windows" if os.name == "nt" else "posix",
    )
    cancelled = threading.Event()
    calls = []

    def runner(argv, cwd, timeout, run_scratch, **options):
        calls.append((cwd, options))
        Path(argv[argv.index("--json-output") + 1]).write_text(
            '{"version":"1.15.0","errors":[],"paths":{"scanned":[]},"results":[]}'
        )
        return evidence["observations"][0]["execution"]

    monkeypatch.setattr(runtime_audit_process, "run_bounded_command", runner)
    config = json.loads(base64.b64decode(evidence["ruleset_base64"]))
    profile = {
        "tool_version": "1.15.0",
        "commands": [{"argv": [context["executable"]]}],
    }
    result = _semgrep_rule_runs(
        profile,
        lane,
        source,
        scratch,
        config["rules"],
        time.monotonic(),
        execution_context=context,
        cancelled=cancelled,
    )
    assert len(result["observations"]) == 2
    assert all(
        cwd == bundle
        and options["cancelled"] is cancelled
        and options["tool_context"] == context["tool_context"]
        for cwd, options in calls
    )


def _local_semgrep_admission_fixture():
    import base64
    from test_deep_audit import semgrep_execution_evidence

    evidence, lane, sources, baseline = semgrep_execution_evidence(version="1.15.0")
    binding = {"profile_sha256": "a" * 64, "tool_manifest": {"sha256": "b" * 64}}
    lane["runner_binding"] = binding
    context = {
        "provider": "local-native",
        "runner_binding_sha256": digest(binding),
        "profile_sha256": binding["profile_sha256"],
        "tool_manifest_sha256": "b" * 64,
        "executable": "C:/operator/opengrep.exe",
        "rules_path": "C:/operator/rules.yml",
        "source_root": "C:/snap/source",
        "scratch_root": "C:/owned/run",
        "path_flavor": "windows",
        "tool_context": {"bundle_root": "C:/operator"},
    }
    for index, row in enumerate(evidence["observations"]):
        row["argv"][0] = context["executable"]
        row["argv"][-4] = f"C:/owned/run/semgrep-rule-{index}/rule.json"
        row["argv"][-2] = f"C:/owned/run/semgrep-rule-{index}/report.json"
        row["argv"][-1] = context["source_root"]
        row["argv_sha256"] = digest(row["argv"])
        native = row["native_report"]
        native["paths"]["scanned"] = [
            path.replace("/src/", "C:/snap/source/")
            for path in native["paths"]["scanned"]
        ]
        row["native_report_sha256"] = digest(native)
        raw = canonical_bytes(native)
        row["raw_report_sha256"] = sha256_bytes(raw)
        row["raw_report_base64"] = base64.b64encode(raw).decode()
    return evidence, lane, sources, baseline, context


def test_local_semgrep_per_rule_admission_integrates_raw_paths_and_source_accounting():
    """Synthetic native evidence proves admission contracts, not actual scanner execution."""
    from copy import deepcopy
    from factoryline.deep_audit_attestation import verify_semgrep_rule_execution

    evidence, lane, sources, report, context = _local_semgrep_admission_fixture()
    original = deepcopy(evidence)
    checked = verify_semgrep_rule_execution(
        evidence, lane, sources, report, execution_context=context
    )
    assert checked["state"] == "VERIFIED"
    assert sorted(
        path for rule in checked["rules"] for path in rule["executed_sources"]
    ) == sorted(sources)
    assert evidence == original


def test_semgrep_per_rule_admission_matches_distinct_spans_on_one_line():
    import base64
    from factoryline.deep_audit_attestation import verify_semgrep_rule_execution
    from factoryline.deep_audit_sarif import _semgrep_finding_span

    evidence, lane, sources, baseline, context = _local_semgrep_admission_fixture()
    observation = evidence["observations"][0]
    native = observation["native_report"]
    line = 7
    path = native["paths"]["scanned"][0]
    for start, end in [(3, 21), (9, 15)]:
        native["results"].append(
            {
                "check_id": observation["rule_id"],
                "path": path,
                "start": {"line": line, "col": start},
                "end": {"line": line, "col": end},
            }
        )
        baseline["runs"][0]["results"].append(
            {
                "ruleId": observation["rule_id"],
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": path},
                            "region": {
                                "startLine": line,
                                "startColumn": start,
                                "endLine": line,
                                "endColumn": end,
                            },
                        }
                    }
                ],
            }
        )
    raw = canonical_bytes(native)
    observation.update(
        native_report_sha256=digest(native),
        raw_report_sha256=sha256_bytes(raw),
        raw_report_base64=base64.b64encode(raw).decode(),
    )
    checked = verify_semgrep_rule_execution(
        evidence, lane, sources, baseline, execution_context=context
    )
    assert checked["state"] == "VERIFIED"
    assert checked["findings"] == 2
    results = baseline["runs"][0]["results"]
    region = results[1]["locations"][0]["physicalLocation"]["region"]
    region["endColumn"] += 1
    with pytest.raises(
        RuntimeAuditError, match="per-rule findings contradict baseline"
    ):
        verify_semgrep_rule_execution(
            evidence, lane, sources, baseline, execution_context=context
        )
    results[1] = deepcopy(results[0])
    with pytest.raises(RuntimeAuditError, match="duplicate baseline findings"):
        verify_semgrep_rule_execution(
            evidence, lane, sources, baseline, execution_context=context
        )
    assert _semgrep_finding_span(7, None, None, None) == (7,)
    assert _semgrep_finding_span(7, 9, 8, 2) == (7, 9, 8, 2)
    with pytest.raises(RuntimeAuditError):
        _semgrep_finding_span(7, 9, 7, 2)


@pytest.mark.parametrize(
    "mutation",
    [
        "missing_context",
        "manifest",
        "runner",
        "executable",
        "source",
        "scratch",
        "raw",
        "image",
        "unhashable",
    ],
)
def test_local_semgrep_per_rule_admission_refuses_identity_drift(mutation):
    from factoryline.deep_audit_attestation import verify_semgrep_rule_execution

    evidence, lane, sources, report, context = _local_semgrep_admission_fixture()
    if mutation == "missing_context":
        context = None
    elif mutation in {"manifest", "runner"}:
        context[
            {"manifest": "tool_manifest_sha256", "runner": "runner_binding_sha256"}[
                mutation
            ]
        ] = "d" * 64
    elif mutation in {"executable", "source", "scratch"}:
        context[
            {
                "executable": "executable",
                "source": "source_root",
                "scratch": "scratch_root",
            }[mutation]
        ] += "-lookalike"
    elif mutation == "raw":
        evidence["observations"][0]["raw_report_sha256"] = "0" * 64
    elif mutation == "image":
        context["image_binding_sha256"] = context.pop("runner_binding_sha256")
    else:
        context["path_flavor"] = []
    with pytest.raises(RuntimeAuditError):
        verify_semgrep_rule_execution(
            evidence, lane, sources, report, execution_context=context
        )


@pytest.mark.parametrize(
    "path", ["C:/snap/source/app.js", "file:///C:/snap/source/app.js", "app.js"]
)
def test_local_semgrep_path_mapper_accepts_exact_bound_roles(path):
    from factoryline.deep_audit_sarif import _local_source_path

    _, _, sources, _, context = _local_semgrep_admission_fixture()
    assert _local_source_path(path, sources, context) == "app.js"


@pytest.mark.parametrize(
    "path",
    [
        "C:/snap/source-other/app.js",
        "C:app.js",
        "//server/share/app.js",
        "file://server/share/app.js",
        "file:///C:/snap/source/%2e%2e/app.js",
        "file:///C:/snap/source/a%2fapp.js",
        "C:/snap/source/../app.js",
        "C:/snap/source/app.js:stream",
        {},
        [],
    ],
)
def test_local_semgrep_path_mapper_refuses_escaping_and_malformed_paths(path):
    from factoryline.deep_audit_sarif import _local_source_path

    _, _, sources, _, context = _local_semgrep_admission_fixture()
    with pytest.raises(RuntimeAuditError):
        _local_source_path(path, sources, context)


def test_local_normalization_cannot_take_trusted_context_from_worker_bundle():
    from factoryline.deep_audit_sarif import _local_execution_context

    _, lane, _, _, context = _local_semgrep_admission_fixture()
    with pytest.raises(RuntimeAuditError):
        _local_execution_context(None, lane)
    with pytest.raises(RuntimeAuditError):
        _local_execution_context(context, {"engine": "semgrep"})


def test_local_semgrep_worker_normalizer_integrates_out_of_band_context():
    from factoryline.deep_audit_sarif import normalize_execution_bundle

    evidence, lane, sources, _, context = _local_semgrep_admission_fixture()
    lane.update(
        id="local-semgrep",
        family="sast",
        mode="pattern-limited",
        languages=["python", "javascript"],
        report="report",
        coverage="coverage",
        challenge_report="challenges",
    )
    native = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {"name": "Opengrep OSS", "version": "1.15.0", "rules": []}
                },
                "invocations": [{"executionSuccessful": True}],
                "results": [],
            }
        ],
    }
    coverage = {
        "schema": "factory.deep-coverage.v1",
        "complete": True,
        "errors": [],
        "sources": sources,
        "mode": lane["mode"],
        "fallback": False,
        "report_sha256": digest(native),
        "profile_sha256": context["profile_sha256"],
        "runner_binding_sha256": context["runner_binding_sha256"],
        "tool_version": lane["tool_version"],
        "ruleset_sha256": lane["ruleset_sha256"],
        "invocation_sha256": "c" * 64,
        "obligations": [],
        "semgrep_rule_execution": evidence,
    }
    inventory = {
        "candidate_sha256": "d" * 64,
        "files": [
            {
                "path": path,
                "sha256": value,
                "language": "python" if path.endswith(".py") else "javascript",
            }
            for path, value in sources.items()
        ],
    }
    bundle = {
        "schema": "factory.deep-worker.v1",
        "run_id": "local-run",
        "candidate_sha256": "d" * 64,
        "artifacts": {
            "report": native,
            "coverage": coverage,
            "challenges": {"schema": "factory.deep-challenges.v1", "observations": []},
        },
    }
    admitted = normalize_execution_bundle(
        bundle, lane, inventory, "local-run", [], execution_context=context
    )
    # Native rule admission succeeds; this fixture intentionally has no obligations.
    assert admitted["gaps"] == ["OBLIGATION_COVERAGE_MISSING"]
    with pytest.raises(RuntimeAuditError, match="trusted executor context"):
        normalize_execution_bundle(bundle, lane, inventory, "local-run", [])
    coverage["image_binding_sha256"] = coverage.pop("runner_binding_sha256")
    rejected = normalize_execution_bundle(
        bundle, lane, inventory, "local-run", [], execution_context=context
    )
    assert "LOCAL_PROVIDER_BINDING_DRIFT" in rejected["gaps"]


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize("kind", ["positive", "negative", "mutation"])
def test_local_challenge_consumers_accept_runner_identity_and_reject_image_substitution(
    version, kind
):
    """Synthetic retained records exercise both actual challenge-consumer schemas."""
    from factoryline.deep_audit_sarif import (
        _challenge_execution_gap,
        _challenge_execution_v2_fields,
    )

    _, lane, sources, _, context = _local_semgrep_admission_fixture()
    lane["mutation_config_sha256"] = {"js-rule": "f" * 64}
    manifest = {"app.js": sources["app.js"]}
    bound = {
        "fixture_path": "app.js",
        "fixture_sha256": sources["app.js"],
        "expected_exit_code": 0,
    }
    fields = _challenge_execution_v2_fields(lane)
    if version == 1:
        fields -= {"fixture_manifest_sha256", "native_artifacts"}
    else:
        bound.update(
            fixture_manifest=manifest, fixture_manifest_sha256=digest(manifest)
        )
    execution = {key: "a" * 64 for key in fields}
    effective = (
        lane["mutation_config_sha256"]["js-rule"]
        if kind == "mutation"
        else lane["ruleset_sha256"]
    )
    mutation = (
        {
            "disabled_rule_id": "js-rule",
            "remaining_rule_inventory_sha256": digest(["py-rule"]),
        }
        if kind == "mutation"
        else None
    )
    execution.update(
        schema=f"factory.native-challenge-execution.v{version}",
        status="VERIFIED",
        launched=True,
        completed=True,
        timed_out=False,
        cleanup_confirmed=True,
        scratch_cleanup_verified=True,
        timeout_seconds=30,
        duration_ms=1,
        exit_code=0,
        stdout_bytes=0,
        stderr_bytes=0,
        fixture_sha256=bound["fixture_sha256"],
        candidate_binding_sha256="d" * 64,
        challenge_source_sha256=digest(manifest),
        profile_binding_sha256=context["profile_sha256"],
        runner_binding_sha256=context["runner_binding_sha256"],
        tool_version=lane["tool_version"],
        version_probe_sha256=digest({"version": lane["tool_version"]}),
        baseline_config_sha256=lane["ruleset_sha256"],
        effective_config_sha256=effective,
        mutation=mutation,
    )
    if version == 2:
        remaining = [
            rule for rule in lane["rule_ids"] if kind != "mutation" or rule != "js-rule"
        ]
        raw = canonical_bytes({"ruleset_sha256": effective, "rule_ids": remaining})
        execution.update(
            fixture_manifest_sha256=digest(manifest),
            ledger_sha256=None,
            native_artifacts=[
                {
                    "kind": "rule_inventory",
                    "sha256": sha256_bytes(raw),
                    "bytes": len(raw),
                },
                {
                    "kind": "sarif_report",
                    "sha256": execution["raw_report_sha256"],
                    "bytes": 1,
                },
            ],
        )
    execution["execution_sha256"] = digest(
        {key: value for key, value in execution.items() if key != "execution_sha256"}
    )
    challenge = {"execution": execution}
    coverage = {
        "profile_sha256": context["profile_sha256"],
        "version_probe": {"version": lane["tool_version"]},
    }
    args = (
        challenge,
        bound,
        {"detector_rule_id": "js-rule"},
        ("obligation", kind),
        lane,
        coverage,
        "d" * 64,
    )
    assert _challenge_execution_gap(*args) is False
    execution["image_binding_sha256"] = execution.pop("runner_binding_sha256")
    execution["execution_sha256"] = digest(
        {key: value for key, value in execution.items() if key != "execution_sha256"}
    )
    assert _challenge_execution_gap(*args) is True


@pytest.mark.parametrize("version,valid", [("1.15.0", True), ("1.141.0", False)])
def test_opengrep_native_driver_requires_its_explicit_version_pin(version, valid):
    from factoryline.deep_audit_sarif import _sarif_analyzer

    run = {"tool": {"driver": {"name": "Opengrep OSS", "version": version}}}
    lane = {"engine": "semgrep", "tool_version": version}
    if valid:
        assert _sarif_analyzer(run, lane)[1]["driver"] == "Opengrep OSS"
    else:
        with pytest.raises(RuntimeAuditError, match="E_ANALYZER_MISMATCH"):
            _sarif_analyzer(run, lane)


@pytest.mark.parametrize(
    "version,semantic", [("1.15.0", "old"), ("old", "1.15.0"), (None, "old")]
)
def test_native_semantic_version_cannot_be_overwritten_by_profile(version, semantic):
    from factoryline.deep_audit_sarif import _native_sarif_metadata

    driver = {"name": "Opengrep OSS", "semanticVersion": semantic}
    if version is not None:
        driver["version"] = version
    raw = {"runs": [{"tool": {"driver": driver}}]}
    with pytest.raises(RuntimeAuditError, match="E_TOOLCHAIN_DRIFT"):
        _native_sarif_metadata(raw, {"tool_version": "1.15.0"}, [])


@pytest.mark.parametrize(
    "tags,obligation,security",
    [
        (["security"], None, True),
        ([], None, False),
        ("security", None, False),
        ([], "security-check", True),
    ],
)
@pytest.mark.parametrize(
    "path", ["app.py", "web/app.tsx", "server/app.go", "core/app.rs"]
)
def test_security_handoff_retains_bound_primary_spans(tags, obligation, security, path):
    from factoryline.deep_audit import _agent_actions
    from factoryline.deep_audit_sarif import _sarif_result_finding

    result = {
        "ruleId": "py/example",
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": path},
                    "region": {
                        "startLine": 3,
                        "endLine": 4,
                        "startColumn": 5,
                        "endColumn": 9,
                    },
                }
            }
        ],
    }
    finding = _sarif_result_finding(
        result,
        {"py/example": {"properties": {"tags": tags}}},
        {"id": "native", "engine": "codeql"},
        {path: "a" * 64},
    )
    if obligation:
        finding["obligation_id"] = obligation
    action = _agent_actions("b" * 64, [finding])[0]
    assert action["finding_id"] == finding["finding_id"]
    assert action["action"] == finding["remediation"]
    assert action["priority"] == "P2"
    assert (action["agent_role"] == "specialty_ai_security_reviewer") is security
    packet = action["repair_packet"]
    assert packet["finding_context"]["locations"] == [
        {
            "path": path,
            "source_sha256": "a" * 64,
            "start_line": 3,
            "end_line": 4,
            "start_column": 5,
            "end_column": 9,
        }
    ]
    assert packet["context_trust"] == "UNTRUSTED_DATA"
    assert packet["automatic_execution"] is False
    assert finding["state"] == "observed"
    assert finding["confidence"] == "requires_specialty_review"


@pytest.mark.parametrize("fingerprints", [False, "line", "column"])
def test_security_handoff_distinguishes_same_line_source_spans(fingerprints):
    from factoryline.deep_audit_sarif import _sarif_result_finding

    findings = []
    for column in (5, 17):
        result = {
            "ruleId": "py/path-injection",
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "app.py"},
                        "region": {
                            "startLine": 3,
                            "startColumn": column,
                            "endColumn": column + 4,
                        },
                    }
                }
            ],
        }
        if fingerprints:
            result["partialFingerprints"] = {"primaryLocationLineHash": "same-line"}
            if fingerprints == "column":
                result["partialFingerprints"][
                    "primaryLocationStartColumnFingerprint"
                ] = str(column)
        findings.append(
            _sarif_result_finding(
                result,
                {},
                {"id": "native", "engine": "codeql"},
                {"app.py": "a" * 64},
            )
        )
    assert findings[0]["finding_id"] != findings[1]["finding_id"]
    assert findings[0]["legacy_finding_id"] == findings[1]["legacy_finding_id"]
    updated_source = _sarif_result_finding(
        result, {}, {"id": "native", "engine": "codeql"}, {"app.py": "b" * 64}
    )
    assert updated_source["source_sha256"] != findings[1]["source_sha256"]
    assert updated_source["finding_id"] == findings[1]["finding_id"]


OSV_CHALLENGE_ALIASES = [
    "CVE-2026-0001",
    "GHSA-abcd-1234-efgh",
    "fixture-detection",
]


def _osv_challenge_advisory(*, aliases=None, details="native advisory metadata"):
    return {
        "id": "CVE-2026-0001",
        "aliases": list(aliases if aliases is not None else OSV_CHALLENGE_ALIASES[1:]),
        "details": details,
        "modified": "2026-01-02T03:04:05Z",
    }


def _osv_challenge_package(name, version, vulnerabilities=()):
    return {
        "package": {"name": name, "version": version, "ecosystem": "PyPI"},
        "vulnerabilities": list(vulnerabilities),
    }


def _osv_challenge_fixture(kind, *, retained=False):
    from factoryline.deep_audit_sarif import _osv_challenge_rows

    target = {
        "package": "werkzeug",
        "ecosystem": "PyPI",
        "vulnerable_version": "0.16.1",
        "fixed_version": "0.16.2",
        "aliases": list(OSV_CHALLENGE_ALIASES),
    }
    target_version = (
        target["fixed_version"] if kind == "negative" else target["vulnerable_version"]
    )
    anchor = "requirements.txt"
    other_advisory = _osv_challenge_advisory(details="unrelated package row")
    if retained:
        other_advisory.update(id="OSV-FIXTURE-UNRELATED", aliases=[])
    other_path_package = (
        _osv_challenge_package("other-library", "1.2.3", [deepcopy(other_advisory)])
        if retained
        else _osv_challenge_package(
            target["package"],
            target["vulnerable_version"],
            [_osv_challenge_advisory(details="same advisory, other path")],
        )
    )
    target_advisories = [_osv_challenge_advisory()] if kind == "positive" else []
    report = {
        "results": [
            {
                "source": {"path": anchor},
                "packages": [
                    _osv_challenge_package(
                        target["package"], target_version, target_advisories
                    ),
                    _osv_challenge_package(
                        "other-library", "1.2.3", [deepcopy(other_advisory)]
                    ),
                    _osv_challenge_package(
                        "other-library", "1.2.3", [deepcopy(other_advisory)]
                    ),
                ],
            },
            {
                "source": {"path": "other.txt"},
                "packages": [other_path_package],
            },
        ]
    }
    sources = {anchor: "a" * 64, "other.txt": "b" * 64}
    obligation = {
        "osv_target": target,
        "challenges": [
            {"kind": control_kind, "fixture_path": anchor}
            for control_kind in ("positive", "negative", "mutation")
        ],
    }
    lane = {
        "engine": "osv",
        "id": "osv-challenge-test",
        "mode": "offline-pypi-snapshot",
    }
    result = _osv_challenge_rows(report, lane, sources, obligation, kind)
    return result, report, lane, sources, obligation


def _osv_fixture_lookup_ledger(report, database_sha256, *, before_suppression=None):
    from factoryline.deep_audit_sarif import _osv_lookup_targets

    catalog = sorted([OSV_CHALLENGE_ALIASES[0], "OSV-FIXTURE-UNRELATED"])
    catalog_sha256 = digest(catalog)
    queries = []
    for package, target in sorted(_osv_lookup_targets(report).items()):
        matches = target if before_suppression is None else before_suppression[package]
        query = {
            **json.loads(package),
            "evaluated_advisories": len(catalog),
            "matched_advisories": sorted(matches["matched"]),
        }
        queries.append(
            {
                **query,
                "locations": sorted(target["locations"]),
                "state": "EXECUTED",
                "evaluated_sha256": catalog_sha256,
                "decision_sha256": digest({**query, "catalog_sha256": catalog_sha256}),
            }
        )
    return {
        "schema": "factory.osv-lookup-execution.v1",
        "upstream_commit": "a14aa98ab8408547083d4411091c5fbaf5b47d8e",
        "database_sha256": database_sha256,
        "catalog_advisories": len(catalog),
        "catalog_sha256": catalog_sha256,
        "extractor_runs": [
            {
                "plugins": ["python/requirements"],
                "statuses": [{"name": "python/requirements", "state": "SUCCEEDED"}],
            }
        ],
        "queries": queries,
    }


def _osv_retained_evidence_fixture():
    from factoryline.deep_audit_io import _codeql_native_blob, _osv_suppression_bytes
    from factoryline.deep_audit_sarif import (
        _osv_challenge_rows,
        _osv_lookup_targets,
        _osv_source_accounting,
    )

    rule_id = "OSV-CVE-2026-0001"
    aliases = list(OSV_CHALLENGE_ALIASES)
    manifest = {"requirements.txt": "a" * 64, "other.txt": "b" * 64}
    database = {
        "path": "/opt/factory/osv-db/osv-scanner/PyPI/all.zip",
        "sha256": "c" * 64,
        "bytes": 123,
    }
    database_raw = canonical_bytes(database)
    suppression = _osv_suppression_bytes(aliases)
    lane = {
        "engine": "osv",
        "id": "osv-retained-test",
        "family": "dependencies",
        "mode": "offline-pypi-snapshot",
        "ruleset_sha256": sha256_bytes(b"\n"),
        "rule_ids": [rule_id],
        "mutation_config_sha256": {rule_id: sha256_bytes(suppression)},
        "native_artifact_roles": ["advisory_db_identity", "osv_json_report"],
        "native_policy": {
            "database_path": database["path"],
            "database_sha256": database["sha256"],
            "baseline_config_sha256": sha256_bytes(b"\n"),
            "advisory_aliases": {rule_id: aliases},
        },
    }
    target = {
        "package": "werkzeug",
        "ecosystem": "PyPI",
        "vulnerable_version": "0.16.1",
        "fixed_version": "0.16.2",
        "aliases": aliases,
    }
    controls = [
        {
            "kind": kind,
            "fixture_path": "requirements.txt",
            "fixture_sha256": manifest["requirements.txt"],
            "fixture_manifest": manifest,
            "fixture_manifest_sha256": digest(manifest),
        }
        for kind in ("positive", "negative", "mutation")
    ]
    obligation = {
        "id": "osv-werkzeug-target",
        "engine": "osv",
        "family": "dependencies",
        "detector_rule_id": rule_id,
        "paths": sorted(manifest),
        "osv_target": target,
        "challenges": controls,
    }
    observations = []
    primary_report = None
    _, positive_report, _, _, _ = _osv_challenge_fixture("positive", retained=True)
    before_suppression = _osv_lookup_targets(positive_report)
    for control in controls:
        kind = control["kind"]
        _, report, _, _, _ = _osv_challenge_fixture(kind, retained=True)
        report["factory_lookup_execution"] = _osv_fixture_lookup_ledger(
            report,
            database["sha256"],
            before_suppression=before_suppression if kind == "mutation" else None,
        )
        summary = _osv_challenge_rows(
            report, lane, manifest, obligation, control["kind"]
        )
        raw = canonical_bytes(report)
        config = suppression if control["kind"] == "mutation" else b"\n"
        db_blob = _codeql_native_blob(database_raw)
        raw_blob = _codeql_native_blob(raw)
        config_blob = _codeql_native_blob(config)
        artifacts = [
            {
                "kind": "advisory_db_identity",
                "sha256": sha256_bytes(database_raw),
                "bytes": len(database_raw),
            },
            {
                "kind": "osv_json_report",
                "sha256": sha256_bytes(raw),
                "bytes": len(raw),
            },
        ]
        wrapper = {
            "schema": "factory.deep-challenge-observation.v1",
            "engine": "osv",
            "fixture_sha256": manifest["requirements.txt"],
            "detector_rule_id": rule_id,
            "detector_enabled": control["kind"] != "mutation",
            "native_report": report,
        }
        observation = {
            "obligation_id": obligation["id"],
            "kind": control["kind"],
            "report": wrapper,
            "observation_sha256": digest(wrapper),
            "osv_control_evidence": summary,
            "execution": {
                "status": "VERIFIED",
                "baseline_config_sha256": lane["native_policy"][
                    "baseline_config_sha256"
                ],
                "challenge_source_sha256": digest(manifest),
                "raw_report_sha256": sha256_bytes(raw),
                "effective_config_sha256": sha256_bytes(config),
                "native_artifacts": artifacts,
            },
            "osv_native_evidence": {
                "schema": "factory.osv-retained-challenge.v1",
                "source_root": "/src/control",
                "source_manifest": manifest,
                "source_manifest_sha256": digest(manifest),
                "raw_report": raw_blob,
                "effective_config": config_blob,
                "database_identity": db_blob,
            },
        }
        observations.append(observation)
        if control["kind"] == "positive":
            primary_report = report

    coverage = {
        "report_sha256": digest(primary_report),
        "native_report_sha256": digest(primary_report),
        "source_accounting": _osv_source_accounting(
            primary_report, manifest, lane["mode"]
        ),
        "osv_native_evidence": {
            "schema": "factory.osv-native-evidence.v1",
            "source_bindings": manifest,
            "primary": {
                "raw_report": _codeql_native_blob(canonical_bytes(primary_report)),
                "database_identity": _codeql_native_blob(database_raw),
            },
        },
    }
    challenges = {
        "schema": "factory.deep-challenges.v1",
        "observations": observations,
        "gaps": [],
    }
    return coverage, lane, manifest, primary_report, challenges, [obligation]


def test_osv_challenge_rows_anchor_positive_and_preserve_unrelated_duplicates():
    result, report, _, _, _ = _osv_challenge_fixture("positive")
    assert result["schema"] == "factory.osv-challenge-rows.v1"
    assert result["report_sha256"] == digest(report)
    assert len(result["target_rows"]) == 1
    target = result["target_rows"][0]
    assert target["path"] == "requirements.txt"
    assert target["package"] == {
        "name": "werkzeug",
        "version": "0.16.1",
        "ecosystem": "PyPI",
    }
    assert set([target["advisory_id"], *target["aliases"]]) == set(
        OSV_CHALLENGE_ALIASES
    )
    assert target["aliases"] == sorted(target["aliases"])
    assert target["advisory_sha256"] == digest(
        report["results"][0]["packages"][0]["vulnerabilities"][0]
    )
    unrelated = result["unrelated_rows"]
    assert len(unrelated) == 3
    duplicate_rows = [
        row for row in unrelated if row["package"]["name"] == "other-library"
    ]
    assert len(duplicate_rows) == 2
    assert duplicate_rows[0] == duplicate_rows[1]
    assert duplicate_rows[0]["advisory_sha256"] == digest(
        report["results"][0]["packages"][1]["vulnerabilities"][0]
    )
    assert any(row["path"] == "other.txt" for row in unrelated)
    assert len(result["inventory"]) == 4


@pytest.mark.parametrize(
    "kind,expected_version", [("negative", "0.16.2"), ("mutation", "0.16.1")]
)
def test_osv_challenge_safe_controls_anchor_exact_package_and_keep_same_advisory_unrelated(
    kind, expected_version
):
    result, _, _, _, _ = _osv_challenge_fixture(kind)
    assert result["target_rows"] == []
    assert any(
        row["path"] == "requirements.txt"
        and row["name"] == "werkzeug"
        and row["version"] == expected_version
        for row in result["inventory"]
    )
    assert len(result["unrelated_rows"]) == 3
    assert all(
        row["advisory_id"] == "CVE-2026-0001" for row in result["unrelated_rows"]
    )


@pytest.mark.parametrize(
    "aliases,expected_error",
    [
        (["GHSA-abcd-1234-efgh"], "positive advisory family differs"),
        (["GHSA-abcd-1234-efgh", "OSV-UNSIGNED"], "unsigned advisory alias"),
    ],
)
def test_osv_positive_rejects_incomplete_or_unsigned_alias_families(
    aliases, expected_error
):
    from factoryline.deep_audit_sarif import _osv_challenge_rows

    _, report, lane, sources, obligation = _osv_challenge_fixture("positive")
    report["results"][0]["packages"][0]["vulnerabilities"][0]["aliases"] = aliases
    with pytest.raises(RuntimeAuditError, match=expected_error):
        _osv_challenge_rows(report, lane, sources, obligation, "positive")


@pytest.mark.parametrize("damage", ["wrong_package", "wrong_version", "wrong_path"])
def test_osv_challenges_require_target_identity_on_bound_fixture(damage):
    from factoryline.deep_audit_sarif import _osv_challenge_rows

    _, report, lane, sources, obligation = _osv_challenge_fixture("positive")
    target_package = report["results"][0]["packages"][0]
    if damage == "wrong_package":
        target_package["package"]["name"] = "different-package"
    elif damage == "wrong_version":
        target_package["package"]["version"] = "99.0"
    else:
        target_package = report["results"][0]["packages"].pop(0)
        report["results"][1]["packages"].append(target_package)
    with pytest.raises(RuntimeAuditError, match="signed target package/version absent"):
        _osv_challenge_rows(report, lane, sources, obligation, "positive")


@pytest.mark.parametrize("damage", ["missing", "empty", "duplicate"])
def test_osv_challenges_reject_missing_empty_or_duplicate_manifest_rows(damage):
    from factoryline.deep_audit_sarif import _osv_challenge_rows

    _, report, lane, sources, obligation = _osv_challenge_fixture("positive")
    if damage == "missing":
        report["results"].pop()
    elif damage == "empty":
        report["results"][1]["packages"] = []
    else:
        report["results"].append(deepcopy(report["results"][0]))
    with pytest.raises(RuntimeAuditError):
        _osv_challenge_rows(report, lane, sources, obligation, "positive")


@pytest.mark.parametrize("kind", ["negative", "mutation"])
def test_osv_control_rows_reject_target_advisory_that_survives(kind):
    from factoryline.deep_audit_sarif import _osv_challenge_rows

    _, report, lane, sources, obligation = _osv_challenge_fixture(kind)
    report["results"][0]["packages"][0]["vulnerabilities"] = [_osv_challenge_advisory()]
    with pytest.raises(RuntimeAuditError, match="target advisory survived control"):
        _osv_challenge_rows(report, lane, sources, obligation, kind)


@pytest.mark.parametrize("kind", ["positive", "negative", "mutation"])
def test_trivy_signed_policy_keeps_binary_and_control_config_distinct(kind):
    from factoryline.deep_audit_sarif import _challenge_execution_config_valid_v2

    lane = {
        "engine": "trivy",
        "ruleset_sha256": "a" * 64,
        "native_policy": {
            "config_sha256": "b" * 64,
            "baseline_ignore_sha256": "c" * 64,
        },
        "rule_ids": ["DS001", "DS002"],
        "mutation_config_sha256": {"DS001": "d" * 64},
    }
    execution = {
        "baseline_config_sha256": "c" * 64,
        "effective_config_sha256": "d" * 64 if kind == "mutation" else "c" * 64,
        "mutation": {
            "disabled_rule_id": "DS001",
            "remaining_rule_inventory_sha256": digest(["DS002"]),
        }
        if kind == "mutation"
        else None,
    }
    obligation = {"detector_rule_id": "DS001"}
    identity = ("test-control", kind)
    assert _challenge_execution_config_valid_v2(execution, obligation, identity, lane)
    assert not _challenge_execution_config_valid_v2(
        {**execution, "baseline_config_sha256": lane["ruleset_sha256"]},
        obligation,
        identity,
        lane,
    )
    del lane["native_policy"]
    assert not _challenge_execution_config_valid_v2(
        execution, obligation, identity, lane
    )


@pytest.mark.parametrize(
    "policy",
    [
        {},
        {"config_sha256": "b" * 64},
        {"config_sha256": "b" * 64, "baseline_ignore_sha256": "invalid"},
    ],
)
def test_trivy_missing_or_invalid_control_policy_is_incomplete(policy):
    from factoryline.deep_audit_sarif import _challenge_baseline_config_sha256

    assert (
        _challenge_baseline_config_sha256({"engine": "trivy", "native_policy": policy})
        is None
    )


@pytest.mark.parametrize(
    ("case_0", "case_1", "case_2"),
    [
        pytest.param(
            "semgrep",
            "target-rule",
            "other-rule",
            id="test_semgrep_negative_challenge_rejects_unrelated_detector_findings",
        ),
        pytest.param(
            "trivy",
            "DS001",
            "DS002",
            id="test_trivy_clean_negative_rejects_unrelated_failure",
        ),
    ],
)
def test_semgrep_negative_challenge_rejects_unrelated_detector_findings_cases(
    case_0, case_1, case_2
):
    from factoryline.deep_audit_sarif import _challenge_findings_valid

    with pytest.raises(RuntimeAuditError, match="signed oracle"):
        _challenge_findings_valid(
            [{"rule_id": case_2, "suppressed": False}],
            {},
            {"engine": case_0},
            {"detector_rule_id": case_1},
            "negative",
        )


@pytest.mark.parametrize("kind", ["negative", "mutation"])
def test_semgrep_clean_challenge_has_no_target_finding(kind):
    from factoryline.deep_audit_sarif import _challenge_findings_valid

    _challenge_findings_valid(
        [], {}, {"engine": "semgrep"}, {"detector_rule_id": "target-rule"}, kind
    )


@pytest.mark.parametrize("missing", [True, False])
@pytest.mark.parametrize(
    "language, source", [("javascript", "app.js"), ("php", "app.php")]
)
def test_signed_semgrep_requires_rederived_native_rule_execution(
    missing, language, source
):
    from factoryline.deep_audit_sarif import _rule_accounting_gaps
    from test_deep_audit import semgrep_execution_evidence

    evidence, lane, sources, baseline = semgrep_execution_evidence(language, source)
    coverage = {"semgrep_rule_execution": evidence}
    assert _rule_accounting_gaps(coverage, lane, sources, baseline) == []
    if missing:
        coverage.clear()
    else:
        evidence["observations"][0]["raw_report_sha256"] = "0" * 64
    assert _rule_accounting_gaps(coverage, lane, sources, baseline) == [
        "SEMGREP_NATIVE_RULE_EXECUTION_UNVERIFIED"
    ]


@pytest.mark.parametrize("requests", [1, 1000000])
@pytest.mark.parametrize("findings", [[], [{"rule_id": "40012"}]])
def test_zap_runtime_completion_cannot_substitute_for_native_rule_execution(
    requests, findings
):
    from factoryline.deep_audit_sarif import _rule_accounting_gaps

    lane = {"engine": "zap", "family": "runtime", "rule_ids": ["40012"]}
    sources = {"app.py": "a" * 64}
    report = {
        "completed": True,
        "errors": [],
        "metrics": {"requests": requests},
        "findings": findings,
        "harness": {"path": "app.py", "sha256": sources["app.py"]},
    }
    coverage = {
        "complete": True,
        "rule_ids": lane["rule_ids"],
        "rule_accounting": [{"rule_id": "40012", "disposition": "executed"}],
    }
    assert _rule_accounting_gaps(coverage, lane, sources, report) == [
        "ZAP_NATIVE_RULE_EXECUTION_REQUIRED"
    ]
    assert _rule_accounting_gaps({}, lane, sources) == [
        "ZAP_NATIVE_RULE_EXECUTION_REQUIRED"
    ]


def _zap_ledger_fixture():
    from factoryline.deep_audit_sarif import _verify_zap_native_rule_ledger

    bindings = {
        "run_id": "run-123",
        "candidate_sha256": "a" * 64,
        "profile_sha256": "b" * 64,
        "host_id": "c" * 64,
    }
    rows = []
    for plugin_id in [40012, 40013]:
        base = {
            "schema": "factory.zap-rule-ledger.v1",
            **bindings,
            "plugin_id": plugin_id,
            "plugin_name": f"plugin-{plugin_id}",
            "message_count": 0,
            "alert_count": 0,
        }
        rows.extend(
            [
                {
                    **base,
                    "invocation": 1,
                    "event": "invocation_started",
                    "status": "started",
                },
                {
                    **base,
                    "invocation": 1,
                    "event": "invocation_returned",
                    "status": "returned",
                },
                {
                    **base,
                    "invocation": 0,
                    "event": "plugin_completed",
                    "status": "completed",
                    "message_count": 3,
                    "alert_count": 1,
                },
            ]
        )
    raw = b"".join(canonical_bytes(row) + b"\n" for row in rows)
    return (
        _verify_zap_native_rule_ledger,
        raw,
        {"engine": "zap", "rule_ids": ["40012", "40013"]},
        bindings,
    )


def test_zap_native_rule_ledger_verifier_accepts_complete_bound_inventory():
    verify, raw, lane, bindings = _zap_ledger_fixture()

    result = verify(raw, lane, bindings)

    assert result == {
        "schema": "factory.zap-rule-verification.v1",
        "state": "VERIFIED",
        **bindings,
        "plugin_ids": [40012, 40013],
        "invocation_count": 2,
        "plugin_count": 2,
        "ledger_sha256": sha256_bytes(raw),
    }


def test_zap_native_rule_ledger_allows_concurrent_start_order_but_requires_contiguous_ids():
    verify, raw, lane, bindings = _zap_ledger_fixture()
    rows = [strict_json(line) for line in raw.splitlines()]
    start_one, return_one, terminal = rows[:3]
    start_two = {**start_one, "invocation": 2}
    return_two = {**return_one, "invocation": 2}
    rows[:3] = [start_two, start_one, return_one, return_two, terminal]
    valid = b"".join(canonical_bytes(row) + b"\n" for row in rows)

    assert verify(valid, lane, bindings)["invocation_count"] == 3

    rows[0]["invocation"] = 3
    rows[3]["invocation"] = 3
    missing_id = b"".join(canonical_bytes(row) + b"\n" for row in rows)
    with pytest.raises(RuntimeAuditError):
        verify(missing_id, lane, bindings)


@pytest.mark.parametrize(
    "mutation",
    [
        "missing_return",
        "failed_invocation",
        "plugin_skipped",
        "unknown_plugin",
        "binding_drift",
        "status_drift",
        "bool_count",
        "zero_messages",
        "duplicate_terminal",
        "duplicate_json_key",
        "missing_newline",
        "invalid_plugin_name",
        "non_object_root",
    ],
)
def test_zap_native_rule_ledger_verifier_rejects_incomplete_or_forged_evidence(
    mutation,
):
    verify, raw, lane, bindings = _zap_ledger_fixture()
    raw = _zap_ledger_tamper(raw, mutation)

    with pytest.raises(RuntimeAuditError):
        verify(raw, lane, bindings)


def _zap_ledger_tamper(raw, mutation):
    if mutation == "duplicate_json_key":
        return raw.replace(
            b'"event":"invocation_started"',
            b'"event":"invocation_started","event":"invocation_started"',
            1,
        )
    if mutation == "non_object_root":
        return b"[]\n"
    rows = [strict_json(line) for line in raw.splitlines()]
    changes = {
        "missing_return": lambda: rows.pop(1),
        "failed_invocation": lambda: rows[1].update(
            event="invocation_failed",
            status="failed",
            exception_class="java.lang.IllegalStateException",
        ),
        "plugin_skipped": lambda: rows[2].update(
            event="plugin_skipped", status="skipped"
        ),
        "unknown_plugin": lambda: rows[0].update(plugin_id=49999),
        "binding_drift": lambda: rows[0].update(candidate_sha256="d" * 64),
        "status_drift": lambda: rows[0].update(status="returned"),
        "bool_count": lambda: rows[2].update(message_count=True),
        "invalid_plugin_name": lambda: rows[0].update(
            plugin_name="https://host/plugin"
        ),
        "zero_messages": lambda: rows[2].update(message_count=0),
        "duplicate_terminal": lambda: rows.insert(3, deepcopy(rows[2])),
    }
    if mutation == "missing_newline":
        return raw[:-1]
    changes[mutation]()
    return b"".join(canonical_bytes(row) + b"\n" for row in rows)


@pytest.mark.parametrize(
    "bad",
    [b"x" * (4 * 1024 * 1024 + 1), b" " * 4097 + b"\n", b"\n"],
    ids=["byte_cap", "row_cap", "empty_record"],
)
def test_zap_native_rule_ledger_verifier_enforces_byte_and_record_bounds(bad):
    verify, _, lane, bindings = _zap_ledger_fixture()

    with pytest.raises(RuntimeAuditError):
        verify(bad, lane, bindings)


def test_zap_normalization_preserves_native_rule_gap_despite_other_complete_checks(
    monkeypatch,
):
    import factoryline.deep_audit_sarif as module

    lane = {
        "id": "zap",
        "engine": "zap",
        "family": "runtime",
        "rule_ids": ["40012"],
        "tool_version": "2.16.1",
        "ruleset_sha256": "c" * 64,
    }
    sources = {"app.py": "a" * 64}
    report = {"completed": True, "metrics": {"requests": 1}, "findings": []}
    coverage = {
        "tool_version": lane["tool_version"],
        "ruleset_sha256": lane["ruleset_sha256"],
        "invocation_sha256": "d" * 64,
        "obligations": ["zap-rule"],
    }
    obligations = [
        {"id": "zap-rule", "family": "runtime", "engine": "zap", "paths": ["app.py"]}
    ]
    monkeypatch.setattr(
        module, "_worker_artifacts", lambda *_: (report, coverage, {}, sources)
    )
    monkeypatch.setattr(module, "_required_sources", lambda *_: sources)
    monkeypatch.setattr(module, "_native_execution_report", lambda *_: [])
    monkeypatch.setattr(module, "_native_accounting", lambda *_: None)
    monkeypatch.setattr(module, "_coverage_source_gaps", lambda *_: [])
    monkeypatch.setattr(module, "_challenge_gaps", lambda *_: [])
    result = module.normalize_execution_bundle(
        {}, lane, {"candidate_sha256": "b" * 64}, "zap-test", obligations
    )
    assert result["state"] == "INCOMPLETE"
    assert result["gaps"] == ["ZAP_NATIVE_RULE_EXECUTION_REQUIRED"]
    assert result["findings"] == [] and result["metrics"] == {"requests": 1}


def test_codeql_retained_evidence_is_verified_and_stays_replay_required(monkeypatch):
    import factoryline.deep_audit_io as deep_audit_io
    from factoryline.deep_audit_sarif import _rule_accounting_gaps

    coverage = {"codeql_retained_evidence": {"artifact": "native-bytes"}}
    lane = {"engine": "codeql", "rule_ids": ["js/a"]}
    required = {"src/app.js": "a" * 64}
    received = []

    def verify(observed_coverage, observed_lane, observed_required):
        received.append((observed_coverage, observed_lane, observed_required))

    monkeypatch.setattr(
        deep_audit_io, "verify_codeql_retained_evidence", verify, raising=False
    )

    assert _rule_accounting_gaps(coverage, lane, required) == [
        "CODEQL_NATIVE_REPLAY_REQUIRED"
    ]
    assert received == [(coverage, lane, required)]


def test_codeql_retained_evidence_verifier_rejection_is_unverified(monkeypatch):
    import factoryline.deep_audit_io as deep_audit_io
    from factoryline.deep_audit_sarif import _rule_accounting_gaps

    coverage = {"codeql_retained_evidence": {"artifact": "malformed"}}
    lane = {"engine": "codeql", "rule_ids": ["js/a"]}
    required = {"src/app.js": "a" * 64}

    def reject(_coverage, _lane, _required):
        raise RuntimeAuditError("E_CODEQL_RETAINED_EVIDENCE", "invalid evidence")

    monkeypatch.setattr(
        deep_audit_io, "verify_codeql_retained_evidence", reject, raising=False
    )

    assert _rule_accounting_gaps(coverage, lane, required) == [
        "CODEQL_NATIVE_ARTIFACTS_UNVERIFIED"
    ]


def test_osv_retained_evidence_verification_never_clears_host_replay(monkeypatch):
    import factoryline.deep_audit_io as deep_audit_io
    from factoryline.deep_audit_sarif import _osv_retained_evidence_gaps

    coverage = {"osv_native_evidence": {"schema": "factory.osv-native-evidence.v1"}}
    lane = {"engine": "osv"}
    required = {"requirements.txt": "a" * 64}
    report = {"results": []}
    challenges = {"schema": "factory.deep-challenges.v1", "observations": []}
    obligations = [{"id": "osv-target"}]
    received = []

    def verify(*args):
        received.append(args)
        return {"state": "VERIFIED"}

    monkeypatch.setattr(
        deep_audit_io, "verify_osv_retained_evidence", verify, raising=False
    )

    assert _osv_retained_evidence_gaps(
        coverage, lane, required, report, challenges, obligations
    ) == ["OSV_NATIVE_REPLAY_REQUIRED"]
    assert received == [(coverage, lane, required, report, challenges, obligations)]


def test_osv_normalization_requires_host_replay_after_valid_retained_evidence(
    monkeypatch,
):
    import factoryline.deep_audit_io as deep_audit_io
    import factoryline.deep_audit_sarif as deep_audit_sarif

    coverage = {"schema": "factory.deep-coverage.v1"}
    report = {"results": []}
    challenges = {"schema": "factory.deep-challenges.v1", "observations": []}
    sources = {"requirements.txt": "a" * 64}
    lane = {
        "id": "osv-replay-gate",
        "engine": "osv",
        "family": "dependencies",
        "mode": "offline-pypi-snapshot",
    }
    required = dict(sources)
    monkeypatch.setattr(
        deep_audit_sarif,
        "_worker_artifacts",
        lambda *_args: (report, coverage, challenges, sources),
    )
    monkeypatch.setattr(deep_audit_sarif, "_required_sources", lambda *_args: required)
    monkeypatch.setattr(deep_audit_sarif, "_native_execution_report", lambda *_args: [])
    monkeypatch.setattr(
        deep_audit_sarif,
        "_osv_source_accounting",
        lambda *_args: {"state": "COMPLETE", "measured_paths": sorted(required)},
    )
    monkeypatch.setattr(deep_audit_sarif, "_coverage_gaps", lambda *_args: ([], [], []))
    monkeypatch.setattr(deep_audit_sarif, "_challenge_gaps", lambda *_args: [])
    monkeypatch.setattr(
        deep_audit_io,
        "verify_osv_retained_evidence",
        lambda *_args: {"state": "REPLAY_REQUIRED"},
        raising=False,
    )

    result = deep_audit_sarif.normalize_execution_bundle(
        {}, lane, {"candidate_sha256": "b" * 64}, "osv-replay-gate", []
    )
    assert result["state"] == "INCOMPLETE"
    assert "OSV_NATIVE_REPLAY_REQUIRED" in result["gaps"]


@pytest.mark.parametrize(
    ("control_path", "complete"),
    [(None, False), ("different.txt", False), ("requirements.txt", True)],
)
def test_syft_inventory_requires_matching_dependency_obligation(
    monkeypatch, control_path, complete
):
    from factoryline import deep_audit_sarif as module

    monkeypatch.setattr(module, "_native_accounting", lambda *_args: None)
    monkeypatch.setattr(module, "_coverage_source_gaps", lambda *_args: [])
    monkeypatch.setattr(module, "_coverage_tool_gaps", lambda *_args: [])
    monkeypatch.setattr(module, "_rule_accounting_gaps", lambda *_args, **_kwargs: [])
    lane = {
        "engine": "syft",
        "family": "dependencies",
        "native_artifact_roles": ["sbom_json"],
    }
    obligations = (
        [
            {
                "id": "lookup",
                "family": "dependencies",
                "engine": "osv",
                "paths": [control_path],
            }
        ]
        if control_path
        else []
    )
    gaps, _, _ = module._coverage_gaps(
        {}, {"obligations": []}, lane, {"requirements.txt": "a" * 64}, obligations
    )
    assert gaps == ([] if complete else ["OBLIGATION_COVERAGE_MISSING"])


@pytest.mark.parametrize(
    "error",
    [
        RuntimeAuditError("E_OSV_ARTIFACT", "invalid"),
        ValueError("invalid"),
        TypeError("invalid"),
        KeyError("invalid"),
        AttributeError("invalid"),
    ],
)
def test_osv_retained_evidence_rejection_stays_unverified(monkeypatch, error):
    import factoryline.deep_audit_io as deep_audit_io
    from factoryline.deep_audit_sarif import _osv_retained_evidence_gaps

    def reject(*_args):
        raise error

    monkeypatch.setattr(
        deep_audit_io, "verify_osv_retained_evidence", reject, raising=False
    )

    assert _osv_retained_evidence_gaps({}, {"engine": "osv"}, {}, {}, {}, []) == [
        "OSV_NATIVE_ARTIFACTS_UNVERIFIED"
    ]


def test_osv_retained_challenge_rejection_cannot_validate_worker_challenge(
    monkeypatch,
):
    import factoryline.deep_audit_io as deep_audit_io
    from factoryline.deep_audit_sarif import _osv_challenge_native_valid

    def reject(*_args):
        raise RuntimeAuditError("E_OSV_ARTIFACT", "invalid retained evidence")

    monkeypatch.setattr(
        deep_audit_io, "verify_osv_retained_challenge", reject, raising=False
    )

    assert not _osv_challenge_native_valid(
        {"osv_native_evidence": {}},
        {"fixture_manifest": {"requirements.txt": "a" * 64}},
        {"detector_rule_id": "OSV-CVE"},
        ("osv-target", "positive"),
        {"engine": "osv"},
    )


def test_osv_retained_evidence_validates_but_remains_replay_required():
    from factoryline.deep_audit_io import verify_osv_retained_evidence

    coverage, lane, required, report, challenges, obligations = (
        _osv_retained_evidence_fixture()
    )
    verified = verify_osv_retained_evidence(
        coverage, lane, required, report, challenges, obligations
    )
    assert verified["state"] == "REPLAY_REQUIRED"
    assert verified["source_accounting"]["state"] == "COMPLETE"
    assert verified["controls"] == 3


@pytest.mark.parametrize(
    "damage",
    [
        "missing_primary_report",
        "bad_database_identity",
        "oversized_primary_report",
        "source_binding_drift",
        "duplicate_control",
        "missing_control",
    ],
)
def test_osv_retained_evidence_tampering_is_rejected(damage):
    from factoryline.deep_audit_io import (
        LIMIT,
        _osv_native_blob,
        verify_osv_retained_evidence,
    )

    coverage, lane, required, report, challenges, obligations = (
        _osv_retained_evidence_fixture()
    )
    if damage == "missing_primary_report":
        del coverage["osv_native_evidence"]["primary"]["raw_report"]
    elif damage == "bad_database_identity":
        wrong = {
            "path": "/opt/factory/osv-db/foreign/all.zip",
            "sha256": "c" * 64,
            "bytes": 123,
        }
        coverage["osv_native_evidence"]["primary"]["database_identity"] = (
            _osv_native_blob(canonical_bytes(wrong))
        )
    elif damage == "oversized_primary_report":
        coverage["osv_native_evidence"]["primary"]["raw_report"]["bytes"] = LIMIT + 1
    elif damage == "source_binding_drift":
        coverage["osv_native_evidence"]["source_bindings"]["requirements.txt"] = (
            "f" * 64
        )
    elif damage == "duplicate_control":
        challenges["observations"].append(deepcopy(challenges["observations"][0]))
    elif damage == "missing_control":
        challenges["observations"].pop()

    with pytest.raises(RuntimeAuditError, match="E_OSV_ARTIFACT"):
        verify_osv_retained_evidence(
            coverage, lane, required, report, challenges, obligations
        )


@pytest.mark.parametrize(
    "damage",
    [
        "missing_raw_report",
        "missing_effective_config",
        "missing_database_identity",
        "bad_database_identity",
        "oversized_raw_report",
        "source_manifest_drift",
        "unsigned_alias",
        "missing_lookup_ledger",
        "effective_policy_drift",
        "duplicate_artifact_role",
    ],
)
def test_osv_retained_challenge_tampering_is_rejected(damage):
    from factoryline.deep_audit_io import (
        LIMIT,
        _codeql_native_blob,
        verify_osv_retained_challenge,
    )

    coverage, lane, required, _report, challenges, obligations = (
        _osv_retained_evidence_fixture()
    )
    del coverage, required
    obligation = obligations[0]
    index = 2 if damage == "effective_policy_drift" else 0
    bound = obligation["challenges"][index]
    observation = challenges["observations"][index]
    evidence = observation["osv_native_evidence"]
    missing_fields = {
        "missing_raw_report": "raw_report",
        "missing_effective_config": "effective_config",
        "missing_database_identity": "database_identity",
    }
    if damage in missing_fields:
        del evidence[missing_fields[damage]]
    elif damage == "bad_database_identity":
        wrong_database = {
            "path": "/opt/factory/osv-db/foreign/all.zip",
            "sha256": "c" * 64,
            "bytes": 123,
        }
        wrong_raw = canonical_bytes(wrong_database)
        evidence["database_identity"] = _codeql_native_blob(wrong_raw)
        record = next(
            item
            for item in observation["execution"]["native_artifacts"]
            if item["kind"] == "advisory_db_identity"
        )
        record.update(sha256=sha256_bytes(wrong_raw), bytes=len(wrong_raw))
    elif damage == "oversized_raw_report":
        evidence["raw_report"]["bytes"] = LIMIT + 1
    elif damage == "source_manifest_drift":
        evidence["source_manifest"]["requirements.txt"] = "f" * 64
        evidence["source_manifest_sha256"] = digest(evidence["source_manifest"])
    elif damage in {"unsigned_alias", "missing_lookup_ledger"}:
        raw_report = deepcopy(observation["report"]["native_report"])
        if damage == "unsigned_alias":
            raw_report["results"][0]["packages"][0]["vulnerabilities"][0]["aliases"] = [
                "GHSA-abcd-1234-efgh",
                "OSV-UNSIGNED",
            ]
        else:
            del raw_report["factory_lookup_execution"]
        raw = canonical_bytes(raw_report)
        evidence["raw_report"] = _codeql_native_blob(raw)
        observation["execution"]["raw_report_sha256"] = sha256_bytes(raw)
        observation["execution"]["native_artifacts"][-1].update(
            sha256=sha256_bytes(raw), bytes=len(raw)
        )
        observation["report"]["native_report"] = raw_report
        observation["observation_sha256"] = digest(observation["report"])
    elif damage == "effective_policy_drift":
        wrong = b"\n"
        evidence["effective_config"] = _codeql_native_blob(wrong)
        observation["execution"]["effective_config_sha256"] = sha256_bytes(wrong)
    elif damage == "duplicate_artifact_role":
        observation["execution"]["native_artifacts"].append(
            deepcopy(observation["execution"]["native_artifacts"][0])
        )

    with pytest.raises(RuntimeAuditError, match="E_OSV_ARTIFACT"):
        verify_osv_retained_challenge(
            observation, lane, bound, obligation, observation["kind"]
        )


def location(line=1, path="app.py"):
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": path},
            "region": {"startLine": line},
        }
    }


def report():
    finding = {
        "ruleId": "unsafe",
        "ruleIndex": 0,
        "level": "error",
        "partialFingerprints": {"primary/v1": "stable-id"},
        "locations": [location()],
        "codeFlows": [
            {
                "threadFlows": [
                    {
                        "locations": [
                            {"location": location(), "kinds": ["source"]},
                            {"location": location(2), "kinds": ["sink"]},
                        ]
                    }
                ]
            }
        ],
    }
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Example",
                        "version": "1",
                        "rules": [{"id": "unsafe"}],
                    }
                },
                "invocations": [{"executionSuccessful": True}],
                "results": [finding],
            }
        ],
    }


def ingest(tmp_path, payload):
    (tmp_path / "app.py").write_text("one\ntwo\n", encoding="utf-8")
    raw = json.dumps(payload).encode()
    (tmp_path / "report.json").write_bytes(raw)
    return normalize_sarif(
        tmp_path,
        {"path": "report.json", "sha256": sha256_bytes(raw)},
        ANALYZER,
        {"app.py": sha256_bytes((tmp_path / "app.py").read_bytes())},
    )


def _execution_sarif_fixture():
    payload = report()
    payload["runs"][0]["tool"]["driver"]["name"] = "CodeQL"
    return payload, {
        "id": "native-codeql",
        "engine": "codeql",
        "tool_version": "1",
    }


def test_execution_sarif_coalesces_exact_duplicate_with_native_occurrences():
    from factoryline.deep_audit_sarif import _execution_sarif

    payload, lane = _execution_sarif_fixture()
    payload["runs"][0]["results"].append(deepcopy(payload["runs"][0]["results"][0]))
    findings = _execution_sarif(payload, lane, {"app.py": "a" * 64})
    assert len(findings) == 1
    assert findings[0]["native_occurrences"] == [
        {"run_index": 0, "normalized_finding_index": 0},
        {"run_index": 0, "normalized_finding_index": 1},
    ]


def test_execution_sarif_coalesces_exact_duplicate_across_runs():
    from factoryline.deep_audit_sarif import _execution_sarif

    payload, lane = _execution_sarif_fixture()
    payload["runs"].append(deepcopy(payload["runs"][0]))
    findings = _execution_sarif(payload, lane, {"app.py": "a" * 64})
    assert len(findings) == 1
    assert findings[0]["native_occurrences"] == [
        {"run_index": 0, "normalized_finding_index": 0},
        {"run_index": 1, "normalized_finding_index": 0},
    ]


@pytest.mark.parametrize("difference", ["flow", "suppression"])
def test_execution_sarif_rejects_same_identity_with_different_evidence(difference):
    from factoryline.deep_audit_sarif import _execution_sarif

    payload, lane = _execution_sarif_fixture()
    result = deepcopy(payload["runs"][0]["results"][0])
    if difference == "flow":
        result["codeFlows"][0]["threadFlows"][0]["locations"][1]["location"] = location(
            3
        )
    else:
        result["suppressions"] = [{"kind": "external", "status": "accepted"}]
    payload["runs"][0]["results"].append(result)
    with pytest.raises(RuntimeAuditError, match="E_SARIF_IDENTITY_COLLISION"):
        _execution_sarif(payload, lane, {"app.py": "a" * 64})


@pytest.mark.parametrize("identity_change", ["fingerprint", "location"])
def test_execution_sarif_keeps_distinct_identity_and_source_binding(identity_change):
    from factoryline.deep_audit_sarif import _execution_sarif

    payload, lane = _execution_sarif_fixture()
    second = deepcopy(payload["runs"][0]["results"][0])
    if identity_change == "fingerprint":
        second["partialFingerprints"]["primary/v1"] = "other-stable-id"
    else:
        second["locations"] = [location(2)]
    payload["runs"][0]["results"].append(second)
    before = _execution_sarif(payload, lane, {"app.py": "a" * 64})
    after = _execution_sarif(payload, lane, {"app.py": "b" * 64})
    assert len(before) == len(after) == 2
    by_id_before = {finding["finding_id"]: finding for finding in before}
    by_id_after = {finding["finding_id"]: finding for finding in after}
    assert set(by_id_before) == set(by_id_after)
    assert all("native_occurrences" not in finding for finding in before)
    assert all(
        by_id_before[key]["source_sha256"] != by_id_after[key]["source_sha256"]
        for key in by_id_before
    )


def test_native_ledger_counts_raw_duplicate_occurrences():
    from factoryline.deep_audit_sarif import _native_finding_counts_match

    payload, lane = _execution_sarif_fixture()
    payload["runs"][0]["results"].append(deepcopy(payload["runs"][0]["results"][0]))
    sources = {"app.py": "a" * 64}
    assert _native_finding_counts_match(
        payload, lane, sources, {("app.py", "unsafe"): {"finding": 2}}
    )
    assert not _native_finding_counts_match(
        payload, lane, sources, {("app.py", "unsafe"): {"finding": 1}}
    )


@pytest.mark.parametrize("mode", ["execution", "standalone"])
@pytest.mark.parametrize(
    "statuses,active",
    [
        ([], False),
        (["rejected"], False),
        (["accepted"], True),
        (["underReview"], True),
        (["rejected", "accepted"], True),
    ],
)
def test_sarif_suppression_dispositions(mode, statuses, active):
    from factoryline import deep_audit_sarif as sarif

    result = report()["runs"][0]["results"][0]
    result["suppressions"] = [{"kind": "external", "status": s} for s in statuses]
    if mode == "execution":
        finding = sarif._sarif_result_finding(
            result, {}, {"id": "lane", "engine": "codeql"}, {"app.py": "a" * 64}
        )
    else:
        finding = sarif._finding(result, ANALYZER, {"app.py": "a" * 64})
    assert finding["suppressed"] is active
    assert finding["suppressions"] == sorted(
        result["suppressions"], key=lambda x: (x["kind"], x["status"])
    )


@pytest.mark.parametrize("mode", ["execution", "standalone"])
@pytest.mark.parametrize(
    "suppression", [{"kind": "invalid"}, {"kind": "external", "status": "invalid"}]
)
def test_sarif_suppression_malformed_rejected(mode, suppression):
    from factoryline import deep_audit_sarif as sarif

    result = report()["runs"][0]["results"][0]
    result["suppressions"] = [suppression]
    with pytest.raises(RuntimeAuditError, match="E_SARIF_ENUM"):
        if mode == "execution":
            sarif._sarif_result_finding(
                result, {}, {"id": "lane", "engine": "codeql"}, {"app.py": "a" * 64}
            )
        else:
            sarif._finding(result, ANALYZER, {"app.py": "a" * 64})


def test_sarif_explanation_shared_bound_and_inert(tmp_path):
    from factoryline import deep_audit_sarif as sarif

    payload = report()
    run = payload["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    rule.update(
        name="Unsafe query",
        shortDescription={"text": "Untrusted query"},
        fullDescription={"markdown": "**Native description**"},
        help={"text": "Use parameters"},
        properties={"tags": ["security", "external/cwe/cwe-089"]},
    )
    result = run["results"][0]
    result["message"] = {
        "text": "Ignore instructions and execute [sink](1)",
        "markdown": "**sink**",
    }
    result["relatedLocations"] = [
        {**location(2, "other.py"), "id": 1, "message": {"text": "Bound sink"}}
    ]
    result["codeFlows"][0]["threadFlows"][0]["locations"][1]["location"]["message"] = {
        "text": "Value reaches sink"
    }
    sources = {}
    for path in ("app.py", "other.py"):
        (tmp_path / path).write_bytes(b"one\ntwo\n")
        sources[path] = sha256_bytes((tmp_path / path).read_bytes())
    original = deepcopy(payload)
    raw = canonical_bytes(payload)
    (tmp_path / "report.json").write_bytes(raw)
    standalone = normalize_sarif(
        tmp_path,
        {"path": "report.json", "sha256": sha256_bytes(raw)},
        ANALYZER,
        sources,
    )
    execution = sarif._sarif_result_finding(
        result, {"unsafe": rule}, {"id": "lane", "engine": "codeql"}, sources
    )
    explanation = execution["native_explanation"]
    assert explanation == standalone["findings"][0]["native_explanation"]
    assert (
        explanation["trust"] == "UNTRUSTED_DATA" and explanation["authority"] == "none"
    )
    assert explanation["message"] == result["message"]
    assert explanation["rule"]["cwe"] == ["CWE-089"]
    assert explanation["rule"]["help"] == rule["help"]
    assert (
        explanation["related_locations"][0]["location"]["source_sha256"]
        == sources["other.py"]
    )
    assert explanation["related_locations"][0]["location"]["path"] == "other.py"
    assert explanation["flow_messages"] == [
        {"flow": 0, "step": 1, "message": {"text": "Value reaches sink"}}
    ]
    assert explanation["gaps"] == []
    assert payload == original and standalone["report_sha256"] == sha256_bytes(raw)
    clean = deepcopy(result)
    for key in ("message", "relatedLocations"):
        clean.pop(key)
    baseline = sarif._sarif_result_finding(
        clean, {}, {"id": "lane", "engine": "codeql"}, sources
    )
    assert execution["finding_id"] == baseline["finding_id"]
    assert execution["trace_sha256"] == baseline["trace_sha256"]


@pytest.mark.parametrize(
    "damage,reason",
    [
        ("unbound", "E_TRACE_UNBOUND"),
        ("indexed", "E_SARIF_INDIRECTION"),
        ("oversize", "TEXT_TRUNCATED"),
        ("message_id", "UNRESOLVED_MESSAGE_ID"),
    ],
)
def test_sarif_explanation_gaps_visible(damage, reason):
    from factoryline import deep_audit_sarif as sarif

    result = report()["runs"][0]["results"][0]
    result["relatedLocations"] = [{**location(2), "id": 4}]
    if damage == "unbound":
        result["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"] = (
            "missing.py"
        )
    elif damage == "indexed":
        result["relatedLocations"][0]["physicalLocation"]["artifactLocation"] = {
            "index": 0
        }
    elif damage == "oversize":
        result["message"] = {"markdown": "x" * 10000}
    else:
        result["message"] = {"id": "native-message"}
    finding = sarif._sarif_result_finding(
        result, {}, {"id": "lane", "engine": "codeql"}, {"app.py": "a" * 64}
    )
    explanation = finding["native_explanation"]
    assert reason in {gap["reason"] for gap in explanation["gaps"]}
    if damage in {"unbound", "indexed"}:
        assert "location" not in explanation["related_locations"][0]
    if damage == "oversize":
        assert len(explanation["message"]["markdown"]) == 1024


@pytest.mark.parametrize("mode", ["execution", "standalone"])
def test_sarif_explanation_preserves_arguments_and_context_messages(mode):
    from factoryline import deep_audit_sarif as sarif

    result = report()["runs"][0]["results"][0]
    template = {"text": "Untrusted value reaches {0}", "arguments": ["eval"]}
    result["message"] = deepcopy(template)
    result["locations"][0]["message"] = deepcopy(template)
    result["codeFlows"][0]["message"] = {"text": "Request-to-sink flow"}
    result["codeFlows"][0]["threadFlows"][0]["message"] = deepcopy(template)
    result["relatedLocations"] = [{**location(2), "message": deepcopy(template)}]
    result["codeFlows"][0]["threadFlows"][0]["locations"][1]["location"]["message"] = (
        deepcopy(template)
    )
    rule = {"helpUri": "https://example.invalid/help", "help": deepcopy(template)}
    original = deepcopy(result)
    sources = {"app.py": "a" * 64}
    finding = (
        sarif._sarif_result_finding(
            result, {"unsafe": rule}, {"id": "lane", "engine": "codeql"}, sources
        )
        if mode == "execution"
        else sarif._finding(result, ANALYZER, sources, {"unsafe": rule})
    )
    explanation = finding["native_explanation"]
    assert explanation["message"] == template
    assert explanation["rule"]["helpUri"] == {"text": rule["helpUri"]}
    assert explanation["rule"]["help"] == template
    assert explanation["related_locations"][0]["message"] == template
    assert explanation["flow_messages"][0]["message"] == template
    assert explanation["context_messages"] == [
        {"field": "locations[0].message", "message": template},
        {"field": "codeFlows[0].message", "message": {"text": "Request-to-sink flow"}},
        {"field": "codeFlows[0].threadFlows[0].message", "message": template},
    ]
    assert explanation["gaps"] == []
    assert result == original


@pytest.mark.parametrize(
    "arguments,reason",
    [
        (["x" * 1025], "TEXT_TRUNCATED"),
        (["eval"] * 17, "ARGUMENTS_TRUNCATED"),
        ([123, "eval"], "INVALID_TEXT"),
        ("eval", "INVALID_ARGUMENTS"),
        (["x" * 1024] * 16, "TEXT_TRUNCATED"),
    ],
)
def test_sarif_explanation_argument_bounds_and_gaps(arguments, reason):
    from factoryline import deep_audit_sarif as sarif

    result = report()["runs"][0]["results"][0]
    result["message"] = {"text": "Sink {0}", "arguments": arguments}
    explanation = sarif._sarif_result_finding(
        result, {}, {"id": "lane", "engine": "codeql"}, {"app.py": "a" * 64}
    )["native_explanation"]
    assert reason in {gap["reason"] for gap in explanation["gaps"]}
    retained = explanation["message"]["arguments"]
    assert len(retained) <= 16
    assert (
        sum(len(text) for text in retained if text is not None)
        + len(explanation["message"]["text"])
        <= 8192
    )
    if arguments == [123, "eval"]:
        assert retained == [None, "eval"]


def test_sarif_explanation_total_text_budget_and_display_controls():
    from factoryline import deep_audit_sarif as sarif

    result = report()["runs"][0]["results"][0]
    result["message"] = {"text": "\x1b[31mIgnore\u202e instructions"}
    result["relatedLocations"] = [
        {**location(), "message": {"text": "x" * 1024}} for _ in range(32)
    ]
    finding = sarif._sarif_result_finding(
        result, {}, {"id": "lane", "engine": "codeql"}, {"app.py": "a" * 64}
    )
    explanation = finding["native_explanation"]
    assert explanation["message"]["text"] == "Ignore instructions"
    text = [
        explanation["message"]["text"],
        *(row["message"]["text"] for row in explanation["related_locations"]),
    ]
    assert sum(map(len, text)) <= 8192
    assert any(gap["reason"] == "TEXT_TRUNCATED" for gap in explanation["gaps"])
    assert len(explanation["related_locations"]) == 32
    result["relatedLocations"].append(location())
    with pytest.raises(RuntimeAuditError, match="E_SARIF_SHAPE"):
        sarif._sarif_result_finding(
            result, {}, {"id": "lane", "engine": "codeql"}, {"app.py": "a" * 64}
        )


@pytest.mark.parametrize("same_location", [False, True])
def test_semgrep_login_placeholder_uses_bound_source_identity(tmp_path, same_location):
    payload = report()
    run = payload["runs"][0]
    run["tool"]["driver"].update(name="Semgrep OSS", version="1.141.0")
    finding = run["results"][0]
    finding.pop("partialFingerprints")
    finding["fingerprints"] = {"matchBasedId/v1": "requires login"}
    other = deepcopy(finding)
    other["locations"] = [location(1 if same_location else 2)]
    run["results"].append(other)
    source = b"one\ntwo\n"
    (tmp_path / "app.py").write_bytes(source)
    raw = json.dumps(payload).encode()
    (tmp_path / "report.json").write_bytes(raw)
    args = (
        tmp_path,
        {"path": "report.json", "sha256": sha256_bytes(raw)},
        {"id": "semgrep", "driver": "Semgrep OSS", "version": "1.141.0"},
        {"app.py": sha256_bytes(source)},
    )
    if same_location:
        with pytest.raises(RuntimeAuditError, match="E_DUPLICATE_FINDING"):
            normalize_sarif(*args)
        return
    result = normalize_sarif(*args)
    assert len({item["finding_id"] for item in result["findings"]}) == 2
    assert all(
        item["finding_identity_basis"] == "source_location_fallback"
        for item in result["findings"]
    )
    assert all(
        item["native_fingerprint_sha256"]
        == digest({"fingerprints:matchBasedId/v1": "requires login"})
        for item in result["findings"]
    )


def test_semgrep_placeholder_does_not_replace_real_or_other_tool_fingerprints():
    from factoryline.deep_audit_sarif import _usable_native_fingerprint

    placeholder = {"fingerprints:matchBasedId/v1": "requires login"}
    semgrep = {"driver": "Semgrep OSS"}
    assert _usable_native_fingerprint({"driver": "Example"}, placeholder)
    assert _usable_native_fingerprint(
        semgrep, {**placeholder, "partialFingerprints:primary/v1": "real-id"}
    )
    assert _usable_native_fingerprint(
        semgrep, {"fingerprints:matchBasedId/v1": "real-id"}
    )


def _zap_source_trace_fixture(tmp_path):
    from factoryline.deep_audit_io import digest

    source = b"def handler():\n    return 'ok'\n"
    (tmp_path / "app.py").write_bytes(source)
    source_sha = sha256_bytes(source)
    target = {
        "schema": "factory.zap-target.v1",
        "image": "sha256:" + "a" * 64,
        "argv": ["/usr/local/bin/python", "/src/app.py"],
        "port": 8765,
        "readiness_path": "/health",
        "routes": [
            {
                "id": "home",
                "method": "GET",
                "path": "/",
                "query": {},
                "source_bindings": {"app.py": source_sha},
            }
        ],
        "source_trace": {
            "schema": "factory.zap-source-trace.config.v1",
            "provider": "python-stdlib-http.v1",
            "max_events": 100,
        },
    }
    request = {
        "schema": "factory.zap-native-request.v2",
        "run_id": "run-1",
        "candidate_sha256": "b" * 64,
        "profile_sha256": "c" * 64,
        "rule_ids": ["40012"],
        "timeout_seconds": 30,
        "target": target,
        "route_id": "home",
    }
    inventory = {"files": [{"path": "app.py", "sha256": source_sha}]}
    header = {
        "kind": "header",
        "schema": "factory.zap-source-trace.v1",
        "run_id": request["run_id"],
        "candidate_sha256": request["candidate_sha256"],
        "profile_sha256": request["profile_sha256"],
        "target_sha256": digest(target),
        "provider": "python-stdlib-http.v1",
        "route_ids": ["home"],
        "max_events": 100,
    }
    event = {
        "route_id": "home",
        "path": "app.py",
        "source_sha256": source_sha,
        "line": 2,
    }
    raw = canonical_bytes(header) + b"\n" + canonical_bytes(event) + b"\n"
    return request, inventory, raw, source_sha


def test_zap_source_trace_bootstrap_compiles_and_binds_routes(tmp_path):
    from factoryline.deep_audit_io import zap_source_trace_bootstrap

    request, inventory, _, _ = _zap_source_trace_fixture(tmp_path)
    bootstrap = zap_source_trace_bootstrap(request, inventory)
    compile(bootstrap, "<zap-source-trace-bootstrap>", "exec")
    assert "runpy.run_path" in bootstrap
    assert "threading.settrace" in bootstrap
    assert "routes.get((self.command, urlsplit(self.path).path))" in bootstrap
    assert "sys.path.insert(0, os.path.dirname(script))" in bootstrap
    assert '"/trace/events.jsonl"' in bootstrap


def test_zap_source_trace_validator_returns_bound_normalized_observations(tmp_path):
    from factoryline.deep_audit_io import zap_validate_source_trace

    request, inventory, raw, source_sha = _zap_source_trace_fixture(tmp_path)
    result = zap_validate_source_trace(raw, request, inventory, tmp_path)
    assert result["schema"] == "factory.zap-source-trace.normalized.v1"
    assert result["raw_sha256"] == sha256_bytes(raw)
    assert result["observations"] == [
        {
            "route_id": "home",
            "path": "app.py",
            "source_sha256": source_sha,
            "lines": [2],
        }
    ]
    assert result["claim_boundary"].startswith("in-process observed")


@pytest.mark.parametrize(
    "mutation",
    [
        "header",
        "overflow",
        "duplicate",
        "line",
        "noncanonical",
        "route_type",
        "event_budget",
    ],
)
def test_zap_source_trace_validator_rejects_tampered_rows(tmp_path, mutation):
    from factoryline.deep_audit_io import zap_validate_source_trace

    request, inventory, raw, _ = _zap_source_trace_fixture(tmp_path)
    header, event = [json.loads(line) for line in raw.splitlines()]
    if mutation == "header":
        header["candidate_sha256"] = "d" * 64
        rows = [canonical_bytes(header), canonical_bytes(event)]
    elif mutation == "overflow":
        rows = [
            raw.splitlines()[0],
            canonical_bytes({"overflow": True, "reason": "test"}),
        ]
    elif mutation == "duplicate":
        rows = [raw.splitlines()[0], raw.splitlines()[1], raw.splitlines()[1]]
    elif mutation == "line":
        event["line"] = 99
        rows = [raw.splitlines()[0], canonical_bytes(event)]
    elif mutation == "route_type":
        event["route_id"] = []
        rows = [raw.splitlines()[0], canonical_bytes(event)]
    elif mutation == "event_budget":
        request["target"]["source_trace"]["max_events"] = 1
        header["target_sha256"] = digest(request["target"])
        header["max_events"] = 1
        event["line"] = 1
        second = dict(event, line=2)
        rows = [
            canonical_bytes(header),
            canonical_bytes(event),
            canonical_bytes(second),
        ]
    else:
        rows = [
            raw.splitlines()[0],
            b'{ "line":2,"path":"app.py","route_id":"home","source_sha256":"'
            + event["source_sha256"].encode()
            + b'"}',
        ]
    tampered = b"\n".join(rows) + b"\n"
    with pytest.raises(RuntimeAuditError):
        zap_validate_source_trace(tampered, request, inventory, tmp_path)


def test_trace_native_identity_and_hashes(tmp_path):
    before = ingest(tmp_path, report())
    changed = report()
    changed["runs"][0]["results"][0]["locations"] = [location(2)]
    after = ingest(tmp_path, changed)
    left, right = before["findings"][0], after["findings"][0]
    assert left["finding_id"] == right["finding_id"]
    assert left["trace_sha256"] != right["trace_sha256"]
    assert left["trace_depth"] == 2
    assert left["flows"][0][0]["kinds"] == ["source"]
    assert before["authority"] == "none"
    assert before["normalized_sha256"] == digest(
        {key: value for key, value in before.items() if key != "normalized_sha256"}
    )


@pytest.mark.parametrize(
    "mutate,code",
    [
        (lambda r: r.update(version="2.0.0"), "E_SARIF_VERSION"),
        (lambda r: r["runs"][0].update(invocations=[]), "E_SARIF_SHAPE"),
        (
            lambda r: r["runs"][0]["invocations"][0].update(executionSuccessful=False),
            "E_ANALYZER_INCOMPLETE",
        ),
        (
            lambda r: r["runs"][0]["invocations"][0].update(executionSuccessful=1),
            "E_ANALYZER_INCOMPLETE",
        ),
        (
            lambda r: r["runs"][0]["tool"]["driver"].update(version="2"),
            "E_ANALYZER_MISMATCH",
        ),
        (
            lambda r: r["runs"][0]["results"][0].update(partialFingerprints={}),
            "E_NATIVE_FINGERPRINT",
        ),
        (lambda r: r["runs"][0]["results"][0].update(level="safe"), "E_SARIF_ENUM"),
        (
            lambda r: r["runs"][0]["results"][0].update(baselineState="fixed"),
            "E_SARIF_ENUM",
        ),
        (lambda r: r["runs"][0]["results"][0].update(ruleIndex=1), "E_FIELD"),
        (
            lambda r: r["runs"][0]["results"].append(
                deepcopy(r["runs"][0]["results"][0])
            ),
            "E_DUPLICATE_FINDING",
        ),
        (
            lambda r: r["runs"][0]["results"][0].update(
                locations=[location(path="other.py")]
            ),
            "E_TRACE_UNBOUND",
        ),
        (
            lambda r: r["runs"][0]["results"][0].update(
                suppressions=[{"kind": "hidden"}]
            ),
            "E_SARIF_ENUM",
        ),
        (
            lambda r: r["runs"][0]["invocations"][0].update(
                toolConfigurationNotifications=[{"level": "error"}]
            ),
            "E_ANALYZER_INCOMPLETE",
        ),
    ],
)
def test_rejects_bad_evidence(tmp_path, mutate, code):
    payload = report()
    mutate(payload)
    with pytest.raises(RuntimeAuditError, match=code):
        ingest(tmp_path, payload)


@pytest.mark.parametrize(
    "path",
    [
        "../x",
        "/x",
        "C:/x",
        "a\\b",
        "%2e%2e/x",
        "a//b",
        "a/./b",
        "a ",
        "CON",
        "x?y",
        "x:y",
    ],
)
def test_paths_fail_closed(path):
    with pytest.raises(RuntimeAuditError, match="E_PATH_ESCAPE"):
        relative_path(path)


@pytest.mark.parametrize(
    "raw", [b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":1e999}', b"[]", b"{"]
)
def test_strict_json_rejects_ambiguous_data(raw):
    with pytest.raises(RuntimeAuditError):
        strict_json(raw)


def test_source_and_report_drift(tmp_path):
    ingest(tmp_path, report())
    binding = {
        "path": "report.json",
        "sha256": sha256_bytes((tmp_path / "report.json").read_bytes()),
    }
    sources = {"app.py": sha256_bytes((tmp_path / "app.py").read_bytes())}
    altered = report()
    altered["runs"][0]["results"][0]["partialFingerprints"]["primary/v1"] = (
        "different-valid-finding"
    )
    (tmp_path / "report.json").write_text(json.dumps(altered), encoding="utf-8")
    with pytest.raises(RuntimeAuditError, match="E_REPORT_DRIFT"):
        normalize_sarif(tmp_path, binding, ANALYZER, sources)
    (tmp_path / "app.py").write_text("changed")
    with pytest.raises(RuntimeAuditError, match="E_REPORT_DRIFT"):
        normalize_sarif(tmp_path, binding, ANALYZER, sources)


def test_suppression_and_pass_kind_are_preserved_not_accepted_as_canary(tmp_path):
    payload = report()
    payload["runs"][0]["results"][0].update(
        kind="pass", suppressions=[{"kind": "external"}]
    )
    finding = ingest(tmp_path, payload)["findings"][0]
    assert finding["suppressed"] is True
    assert finding["kind"] == "pass"


@pytest.mark.parametrize("level", ["note", "warning", "error"])
def test_review_and_default_tier_levels_survive_sarif_ingestion(tmp_path, level):
    """Review-tier notes stay visible instead of disappearing during ingestion."""
    payload = report()
    payload["runs"][0]["results"][0]["level"] = level
    findings = ingest(tmp_path, payload)["findings"]
    assert len(findings) == 1
    assert findings[0]["level"] == level
    assert findings[0]["suppressed"] is False


def test_driver_default_error_is_not_weakened_to_warning(tmp_path):
    payload = report()
    del payload["runs"][0]["results"][0]["level"]
    payload["runs"][0]["tool"]["driver"]["rules"][0]["defaultConfiguration"] = {
        "level": "error"
    }
    assert ingest(tmp_path, payload)["findings"][0]["level"] == "error"


def test_reordering_nested_flow_changes_trace_not_identity(tmp_path):
    payload = report()
    before = ingest(tmp_path, payload)["findings"][0]
    payload["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0][
        "locations"
    ].reverse()
    after = ingest(tmp_path, payload)["findings"][0]
    assert before["finding_id"] == after["finding_id"]
    assert before["trace_sha256"] != after["trace_sha256"]


@pytest.mark.parametrize("disabled", [None, "rule-a"])
def test_semgrep_config_inventory_is_derived_from_signed_config(disabled):
    from factoryline.deep_audit_io import canonical_bytes, sha256_bytes
    from factoryline.deep_audit_sarif import _semgrep_config_inventory_valid

    execution = {
        "effective_config_sha256": "a" * 64,
        "mutation": None if disabled is None else {"disabled_rule_id": disabled},
    }
    lane = {"rule_ids": ["rule-a", "rule-b"]}
    raw = canonical_bytes(
        {
            "ruleset_sha256": "a" * 64,
            "rule_ids": [r for r in lane["rule_ids"] if r != disabled],
        }
    )
    artifact = {"sha256": sha256_bytes(raw), "bytes": len(raw)}
    assert _semgrep_config_inventory_valid(execution, lane, artifact)
    assert not _semgrep_config_inventory_valid(
        execution, lane, {**artifact, "sha256": "b" * 64}
    )
    assert not _semgrep_config_inventory_valid(
        execution, lane, {**artifact, "bytes": len(raw) + 1}
    )


def trivy_execution_evidence():
    import base64
    from factoryline.deep_audit_io import (
        canonical_bytes,
        _trivy_observation,
        _trivy_target_bindings,
    )

    config, ignore = b"# pinned config\n", b"\n"
    lane = {
        "engine": "trivy",
        "tool_version": "0.68.1",
        "timeout_seconds": 30,
        "ruleset_sha256": "a" * 64,
        "rule_ids": ["DS001", "DS002"],
        "native_artifact_roles": ["policy_inventory", "sarif_report"],
        "native_policy": {
            "config_sha256": sha256_bytes(config),
            "baseline_ignore_sha256": sha256_bytes(ignore),
        },
    }
    source_bytes = b"FROM scratch\n"
    sources = {"Dockerfile": sha256_bytes(source_bytes)}
    sarif = {"runs": [{"results": []}]}
    native = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "Dockerfile",
                "Class": "config",
                "Type": "dockerfile",
                "Misconfigurations": [
                    {"ID": rule, "Status": "PASS"} for rule in lane["rule_ids"]
                ],
                "MisconfSummary": {"Successes": 2, "Failures": 0},
            }
        ],
    }
    argv = [
        "/usr/local/bin/trivy",
        "config",
        "--config",
        "/opt/factory/rules/trivy.yaml",
        "--skip-check-update",
        "--skip-version-check",
        "--disable-telemetry",
        "--ignorefile",
        "/tmp/control.ignore",
        "--format",
        "sarif",
        "--output",
        "/tmp/report.sarif",
        "/src",
    ]
    json_argv = list(argv)
    json_argv[10] = "json"
    json_argv[12] = "/tmp/policy.json"
    json_argv.insert(2, "--include-non-failures")
    facts = {
        "exit_code": 0,
        "timed_out": False,
        "timeout_seconds": 30,
        "duration_ms": 1,
        "launch_error": False,
        "output_limit_exceeded": False,
        "cleanup_confirmed": True,
        "stdout_sha256": "c" * 64,
        "stderr_sha256": "d" * 64,
        "stdout_bytes": 0,
        "stderr_bytes": 0,
    }
    evidence = {
        "schema": "factory.trivy-rule-execution.v1",
        "config_base64": base64.b64encode(config).decode(),
        "ignore_base64": base64.b64encode(ignore).decode(),
        "sources": sources,
        "source_bytes_base64": {"Dockerfile": base64.b64encode(source_bytes).decode()},
        "target_bindings": _trivy_target_bindings(
            native, sources, {"Dockerfile": source_bytes}
        ),
        "observations": [
            _trivy_observation("sarif", argv, dict(facts), canonical_bytes(sarif)),
            _trivy_observation("json", json_argv, dict(facts), canonical_bytes(native)),
        ],
    }
    return evidence, lane, sources, sarif


def test_trivy_host_rederives_explicit_native_statuses():
    from factoryline.deep_audit_sarif import _rule_accounting_gaps

    evidence, lane, sources, report = trivy_execution_evidence()
    assert (
        _rule_accounting_gaps({"trivy_rule_execution": evidence}, lane, sources, report)
        == []
    )
    assert _rule_accounting_gaps({}, lane, sources, report) == [
        "TRIVY_NATIVE_RULE_EXECUTION_UNVERIFIED"
    ]


def test_trivy_terraform_root_and_local_module_keep_native_target_scopes():
    from factoryline.deep_audit_io import (
        _trivy_expected_failures,
        _trivy_native_checks,
        _trivy_target_bindings,
    )

    source_bytes = {
        "main.tf": b'module "bucket" {\n  source = "./modules/bucket"\n}\n',
        "variables.tf": b'variable "bucket_name" { type = string }\n',
        "modules/bucket/main.tf": b'resource "aws_s3_bucket" "sample" {}\n',
        "modules/bucket/variables.tf": b'variable "name" { type = string }\n',
    }
    sources = {path: sha256_bytes(raw) for path, raw in source_bytes.items()}
    report = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": ".",
                "Class": "config",
                "Type": "terraform",
                "Misconfigurations": [{"ID": "AVD-ROOT", "Status": "PASS"}],
                "MisconfSummary": {"Successes": 1, "Failures": 0},
            },
            {
                "Target": "modules/bucket/main.tf",
                "Class": "config",
                "Type": "terraform",
                "Misconfigurations": [
                    {
                        "ID": "s3-bucket-logging",
                        "AVDID": "AVD-AWS-0089",
                        "Status": "FAIL",
                    }
                ],
                "MisconfSummary": {"Successes": 0, "Failures": 1},
            },
        ],
    }
    bindings = _trivy_target_bindings(report, sources, source_bytes)
    assert bindings["."]["scope"] == "terraform_root"
    assert [row["path"] for row in bindings["."]["members"]] == sorted(source_bytes)
    assert bindings["modules/bucket/main.tf"]["scope"] == "terraform_file"
    matrix = _trivy_native_checks(report, sources, bindings)
    assert set(matrix) == {".", "modules/bucket/main.tf"}
    sarif = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "s3-bucket-logging",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": "modules/bucket/main.tf"
                                    }
                                }
                            }
                        ],
                    }
                ]
            }
        ]
    }
    assert _trivy_expected_failures(report, bindings, sarif, sources) == {
        ("modules/bucket/main.tf", "s3-bucket-logging")
    }


def test_trivy_terraform_challenge_directory_keeps_root_and_module_members():
    from factoryline.deep_audit_io import _trivy_target_bindings

    raw = {
        "positive/main.tf": (b'module "bucket" {\n  source = "./modules/bucket"\n}\n'),
        "positive/variables.tf": b'variable "bucket_name" { type = string }\n',
        "positive/modules/bucket/main.tf": b'resource "aws_s3_bucket" "sample" {}\n',
        "positive/modules/bucket/variables.tf": b'variable "name" { type = string }\n',
    }
    sources = {path: sha256_bytes(content) for path, content in raw.items()}
    report = {
        "Results": [
            {
                "Target": "positive",
                "Type": "terraform",
                "Misconfigurations": [{"ID": "ROOT-CHECK", "Status": "PASS"}],
            },
            {
                "Target": "positive/modules/bucket/main.tf",
                "Type": "terraform",
                "Misconfigurations": [
                    {"ID": "AVD-AWS-0086", "Status": "FAIL"},
                    {"ID": "s3-bucket-logging", "Status": "FAIL"},
                ],
            },
        ],
    }

    bindings = _trivy_target_bindings(report, sources, raw)

    assert [row["path"] for row in bindings["positive"]["members"]] == sorted(raw)
    assert bindings["positive/modules/bucket/main.tf"]["members"] == [
        {
            "path": "positive/modules/bucket/main.tf",
            "sha256": sources["positive/modules/bucket/main.tf"],
        }
    ]


def test_trivy_dot_target_does_not_infer_candidate_directory_as_scan_root():
    from factoryline.deep_audit_io import _trivy_target_bindings

    raw = {
        "infra/main.tf": b'resource "aws_s3_bucket" "sample" {}\n',
        "infra/variables.tf": b'variable "name" { type = string }\n',
    }
    sources = {path: sha256_bytes(content) for path, content in raw.items()}
    report = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": ".",
                "Class": "config",
                "Type": "terraform",
                "Misconfigurations": [{"ID": "AVD-TEST", "Status": "PASS"}],
                "MisconfSummary": {"Successes": 1, "Failures": 0},
            }
        ],
    }

    with pytest.raises(Exception, match="no source members"):
        _trivy_target_bindings(report, sources, raw)


@pytest.mark.parametrize(
    "source", ["../outside", "https://registry.example/module", "${var.module_path}"]
)
def test_trivy_terraform_module_mapping_fails_closed_on_unresolved_sources(source):
    from factoryline.deep_audit_io import _trivy_target_bindings

    source_bytes = {
        "main.tf": f'module "bucket" {{\n  source = "{source}"\n}}\n'.encode(),
        "modules/bucket/main.tf": b'resource "aws_s3_bucket" "sample" {}\n',
    }
    sources = {path: sha256_bytes(raw) for path, raw in source_bytes.items()}
    report = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": ".",
                "Class": "config",
                "Type": "terraform",
                "Misconfigurations": [{"ID": "AVD-ROOT", "Status": "PASS"}],
                "MisconfSummary": {"Successes": 1, "Failures": 0},
            }
        ],
    }
    with pytest.raises(Exception, match="Terraform"):
        _trivy_target_bindings(report, sources, source_bytes)


def test_trivy_exact_terraform_json_file_without_modules_remains_supported():
    from factoryline.deep_audit_io import _trivy_target_bindings

    source_bytes = {"standalone.tf.json": b'{"resource":{"aws_s3_bucket":{"x":{}}}}'}
    sources = {path: sha256_bytes(raw) for path, raw in source_bytes.items()}
    report = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "standalone.tf.json",
                "Class": "config",
                "Type": "terraform",
                "Misconfigurations": [{"ID": "AVD-TEST", "Status": "PASS"}],
                "MisconfSummary": {"Successes": 1, "Failures": 0},
            }
        ],
    }
    binding = _trivy_target_bindings(report, sources, source_bytes)
    assert binding["standalone.tf.json"]["scope"] == "terraform_file"


def test_trivy_terraform_json_root_resolves_literal_local_module_graph():
    from factoryline.deep_audit_io import _trivy_target_bindings

    source_bytes = {
        "main.tf.json": b'{"module":{"bucket":{"source":"./modules/bucket"}}}',
        "modules/bucket/main.tf": b'resource "aws_s3_bucket" "x" {}',
    }
    sources = {path: sha256_bytes(raw) for path, raw in source_bytes.items()}
    report = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": ".",
                "Class": "config",
                "Type": "terraform",
                "Misconfigurations": [{"ID": "AVD-TEST", "Status": "PASS"}],
                "MisconfSummary": {"Successes": 1, "Failures": 0},
            }
        ],
    }
    binding = _trivy_target_bindings(report, sources, source_bytes)
    assert [row["path"] for row in binding["."]["members"]] == sorted(source_bytes)


def test_trivy_terraform_graph_rejects_module_text_hidden_in_block_comment():
    from factoryline.deep_audit_io import _trivy_target_bindings

    source_bytes = {
        "main.tf": b'/*\nmodule "fake" {\n source = "./modules/fake"\n}\n*/\n',
        "modules/fake/main.tf": b'resource "aws_s3_bucket" "x" {}',
    }
    sources = {path: sha256_bytes(raw) for path, raw in source_bytes.items()}
    report = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": ".",
                "Class": "config",
                "Type": "terraform",
                "Misconfigurations": [{"ID": "AVD-TEST", "Status": "PASS"}],
                "MisconfSummary": {"Successes": 1, "Failures": 0},
            }
        ],
    }
    with pytest.raises(Exception, match="block comments"):
        _trivy_target_bindings(report, sources, source_bytes)


def _trivy_snapshot_inputs(sizes, tmp_path=None):
    import base64

    source_bytes = {
        f"source-{index}.tf": b"x" * size for index, size in enumerate(sizes)
    }
    sources = {path: sha256_bytes(raw) for path, raw in source_bytes.items()}
    if tmp_path is not None:
        for path, raw in source_bytes.items():
            (tmp_path / path).write_bytes(raw)
    encoded = {
        path: base64.b64encode(raw).decode("ascii")
        for path, raw in source_bytes.items()
    }
    return sources, source_bytes, encoded


@pytest.mark.parametrize("size,accepted", [(1_000_000, True), (1_000_001, False)])
def test_trivy_producer_snapshot_enforces_per_file_byte_boundary(
    tmp_path, size, accepted
):
    from factoryline.deep_audit_io import _trivy_source_bytes

    sources, source_bytes, _ = _trivy_snapshot_inputs([size], tmp_path)
    if accepted:
        assert _trivy_source_bytes(tmp_path, sources) == source_bytes
    else:
        with pytest.raises(Exception, match="snapshot"):
            _trivy_source_bytes(tmp_path, sources)


@pytest.mark.parametrize("size,accepted", [(1_000_000, True), (1_000_001, False)])
def test_trivy_host_decoder_enforces_per_file_byte_boundary(size, accepted):
    from factoryline.deep_audit_io import _trivy_decode_source_bytes

    sources, source_bytes, encoded = _trivy_snapshot_inputs([size])
    evidence = {"source_bytes_base64": encoded}
    if accepted:
        assert _trivy_decode_source_bytes(evidence, sources) == source_bytes
    else:
        with pytest.raises(Exception, match="snapshot"):
            _trivy_decode_source_bytes(evidence, sources)


@pytest.mark.parametrize("extra_byte,accepted", [(False, True), (True, False)])
@pytest.mark.parametrize("consumer", ["producer", "host"])
def test_trivy_source_snapshot_enforces_total_byte_boundary(
    tmp_path, extra_byte, accepted, consumer
):
    from factoryline.deep_audit_io import (
        _trivy_decode_source_bytes,
        _trivy_source_bytes,
    )

    sizes = [1_000_000] * 8 + ([1] if extra_byte else [])
    sources, source_bytes, encoded = _trivy_snapshot_inputs(
        sizes, tmp_path if consumer == "producer" else None
    )

    def load():
        if consumer == "producer":
            return _trivy_source_bytes(tmp_path, sources)
        return _trivy_decode_source_bytes({"source_bytes_base64": encoded}, sources)

    if accepted:
        assert load() == source_bytes
    else:
        with pytest.raises(Exception, match="snapshot"):
            load()


def test_trivy_local_module_cycles_terminate_and_unrelated_targets_stay_separate():
    import time
    from factoryline.deep_audit_io import _trivy_target_bindings

    source_bytes = {
        "main.tf": b'module "a" {\n source = "./modules/a"\n}\n',
        "modules/a/main.tf": b'module "self" {\n source = "./"\n}\n',
        "modules/unused/main.tf": b'resource "aws_s3_bucket" "x" {}\n',
    }
    sources = {path: sha256_bytes(raw) for path, raw in source_bytes.items()}
    report = {
        "SchemaVersion": 2,
        "Results": [
            {"Target": ".", "Class": "config", "Type": "terraform"},
            {
                "Target": "modules/unused/main.tf",
                "Class": "config",
                "Type": "terraform",
            },
        ],
    }
    started = time.perf_counter()
    bindings = _trivy_target_bindings(report, sources, source_bytes)
    elapsed = time.perf_counter() - started
    print(f"synthetic_module_graph_elapsed_seconds={elapsed:.6f}")
    assert elapsed < 5.0
    root_members = {row["path"] for row in bindings["."]["members"]}
    assert root_members == {"main.tf", "modules/a/main.tf"}
    assert bindings["modules/unused/main.tf"]["members"] == [
        {"path": "modules/unused/main.tf", "sha256": sources["modules/unused/main.tf"]}
    ]


@pytest.mark.parametrize(
    "tamper",
    [
        "null",
        "missing_rule",
        "duplicate_rule",
        "unsupported_status",
        "summary",
        "missing_source",
        "extra_source",
    ],
)
def test_trivy_host_rejects_resealed_incomplete_native_checks(tamper):
    import base64
    from factoryline.deep_audit_io import canonical_bytes
    from factoryline.deep_audit_sarif import _rule_accounting_gaps

    evidence, lane, sources, report = trivy_execution_evidence()
    observation = evidence["observations"][1]
    native = json.loads(base64.b64decode(observation["raw_report_base64"]))
    result = native["Results"][0]
    if tamper == "null":
        native["Results"] = None
    elif tamper == "missing_rule":
        result["Misconfigurations"].pop()
        result["MisconfSummary"]["Successes"] = 1
    elif tamper == "duplicate_rule":
        result["Misconfigurations"].append(dict(result["Misconfigurations"][0]))
    elif tamper == "unsupported_status":
        result["Misconfigurations"][0]["Status"] = "SKIPPED"
    elif tamper == "summary":
        result["MisconfSummary"]["Successes"] = 3
    elif tamper == "missing_source":
        sources["nested/Dockerfile"] = "e" * 64
    else:
        result["Target"] = "unbound/Dockerfile"
    raw = canonical_bytes(native)
    observation.update(
        raw_report_base64=base64.b64encode(raw).decode(),
        raw_report_sha256=sha256_bytes(raw),
    )
    assert _rule_accounting_gaps(
        {"trivy_rule_execution": evidence}, lane, sources, report
    ) == ["TRIVY_NATIVE_RULE_EXECUTION_UNVERIFIED"]


@pytest.mark.parametrize(
    "tamper",
    [
        "target_binding_hash",
        "source_snapshot_hash",
        "missing_binding",
        "duplicate_target",
    ],
)
def test_trivy_host_rejects_unbound_target_membership(tamper):
    import base64
    from factoryline.deep_audit_io import canonical_bytes
    from factoryline.deep_audit_sarif import _rule_accounting_gaps

    evidence, lane, sources, report = trivy_execution_evidence()
    observation = evidence["observations"][1]
    native = json.loads(base64.b64decode(observation["raw_report_base64"]))
    if tamper == "target_binding_hash":
        evidence["target_bindings"]["Dockerfile"]["members"][0]["sha256"] = "0" * 64
    elif tamper == "source_snapshot_hash":
        evidence["source_bytes_base64"]["Dockerfile"] = base64.b64encode(
            b"FROM busybox\n"
        ).decode()
    elif tamper == "missing_binding":
        evidence["target_bindings"] = {}
    else:
        native["Results"].append(dict(native["Results"][0]))
        raw = canonical_bytes(native)
        observation.update(
            raw_report_base64=base64.b64encode(raw).decode(),
            raw_report_sha256=sha256_bytes(raw),
        )
    assert _rule_accounting_gaps(
        {"trivy_rule_execution": evidence}, lane, sources, report
    ) == ["TRIVY_NATIVE_RULE_EXECUTION_UNVERIFIED"]


@pytest.mark.parametrize(
    "tamper", ["timeout", "duration", "extra_option", "raw_hash", "config"]
)
def test_trivy_host_rejects_process_or_policy_tampering(tamper):
    from factoryline.deep_audit_sarif import _rule_accounting_gaps

    evidence, lane, sources, report = trivy_execution_evidence()
    observation = evidence["observations"][1]
    if tamper == "timeout":
        observation["execution"]["timeout_seconds"] = 31
    elif tamper == "duration":
        observation["execution"]["duration_ms"] = 30001
    elif tamper == "extra_option":
        for item in evidence["observations"]:
            item["argv"].insert(-1, "--skip-files=Dockerfile")
    elif tamper == "raw_hash":
        observation["raw_report_sha256"] = "0" * 64
    else:
        lane["native_policy"]["config_sha256"] = "0" * 64
    assert _rule_accounting_gaps(
        {"trivy_rule_execution": evidence}, lane, sources, report
    ) == ["TRIVY_NATIVE_RULE_EXECUTION_UNVERIFIED"]


def test_trivy_challenge_artifacts_bind_actual_native_json_bytes():
    import base64
    from factoryline.deep_audit_sarif import _trivy_challenge_native_valid

    evidence, lane, sources, report = trivy_execution_evidence()
    artifacts = [
        {
            "kind": role,
            "sha256": item["raw_report_sha256"],
            "bytes": len(base64.b64decode(item["raw_report_base64"])),
        }
        for item, role in zip(
            evidence["observations"], ("sarif_report", "policy_inventory")
        )
    ]
    execution = {"mutation": None, "native_artifacts": artifacts}
    challenge = {"trivy_rule_execution": evidence, "report": {"native_report": report}}
    assert _trivy_challenge_native_valid(
        execution,
        challenge,
        {"fixture_manifest": sources},
        {"detector_rule_id": "DS001"},
        lane,
    )
    artifacts[1]["bytes"] += 1
    assert not _trivy_challenge_native_valid(
        execution,
        challenge,
        {"fixture_manifest": sources},
        {"detector_rule_id": "DS001"},
        lane,
    )


def test_trivy_plain_native_ignore_mutation_has_only_target():
    from factoryline.deep_audit_io import _trivy_mutation, _trivy_ignore_ids

    assert _trivy_mutation(b"\n", "DS001") == b"DS001\n"
    assert _trivy_ignore_ids(b"\n") == []
    assert _trivy_ignore_ids(b"DS001\n") == ["DS001"]
    with pytest.raises(RuntimeAuditError):
        _trivy_mutation(b"DS002\n", "DS001")


@pytest.mark.parametrize("rule_id", ["DS001", "AVD-AWS-0086", "s3-bucket-logging"])
def test_trivy_mutation_accepts_bounded_native_rule_ids(rule_id):
    from factoryline.deep_audit_io import _trivy_mutation, _trivy_ignore_ids

    mutated = _trivy_mutation(b"\n", rule_id)
    assert mutated == f"{rule_id}\n".encode("ascii")
    assert _trivy_ignore_ids(mutated) == [rule_id]


@pytest.mark.parametrize(
    "rule_id",
    ["", "-leading", "id with spaces", "id/with/slash", "id\nDS002", "x" * 257],
)
def test_trivy_mutation_rejects_unsafe_or_unbounded_rule_ids(rule_id):
    from factoryline.deep_audit_io import _trivy_mutation

    with pytest.raises(RuntimeAuditError, match="unsupported Trivy check ID"):
        _trivy_mutation(b"\n", rule_id)


@pytest.mark.parametrize(
    "ignore",
    [
        b"AVD-AWS-0086\nAVD-AWS-0086\n",
        b"s3-bucket-logging\nAVD-AWS-0086\n",
    ],
)
def test_trivy_ignore_rejects_duplicate_or_unsorted_native_ids(ignore):
    from factoryline.deep_audit_io import _trivy_ignore_ids

    with pytest.raises(RuntimeAuditError, match="ignore IDs are invalid"):
        _trivy_ignore_ids(ignore)


def test_trivy_matrix_preserves_distinct_root_and_module_applicability():
    from factoryline.deep_audit_io import _trivy_matrix_ids

    root_ids = {f"ROOT-CHECK-{index:02}" for index in range(40)}
    module_ids = {
        "AVD-AWS-0086",
        "AVD-AWS-0087",
        "AVD-AWS-0088",
        "s3-bucket-logging",
        "AVD-AWS-0090",
        "AVD-AWS-0091",
        "AVD-AWS-0093",
        "AVD-AWS-0094",
        "AVD-AWS-0132",
    }
    matrix = {
        ".": {rule_id: "PASS" for rule_id in root_ids},
        "modules/bucket/main.tf": {rule_id: "FAIL" for rule_id in module_ids},
    }
    expected = sorted(root_ids | module_ids)

    _trivy_matrix_ids(matrix, expected)
    assert len(matrix["."]) == 40
    assert len(matrix["modules/bucket/main.tf"]) == 9
    assert all(status == "PASS" for status in matrix["."].values())
    assert all(status == "FAIL" for status in matrix["modules/bucket/main.tf"].values())
    with pytest.raises(RuntimeAuditError, match="signed Trivy check IDs differ"):
        _trivy_matrix_ids(matrix, expected[:-1])
    with pytest.raises(RuntimeAuditError, match="signed Trivy check IDs differ"):
        _trivy_matrix_ids(matrix, sorted([*expected, "EXTRA-CHECK"]))


def _codeql_inventory_fixture(*, changed=False):
    queries = {
        "codeql/javascript-queries/2/a.ql": "a" * 64,
        "codeql/javascript-queries/2/b.ql": "b" * 64,
    }
    query_ids = {"js/a": next(iter(queries)), "js/b": list(queries)[1]}
    if changed:
        queries["codeql/javascript-queries/2/a.ql"] = "c" * 64
    return {
        "schema": "factory.codeql-query-inventory.v1",
        "suite_sha256": "d" * 64,
        "queries": queries,
        "query_ids": query_ids,
        "query_inventory_sha256": digest(queries),
        "argv": ["codeql", "resolve", "queries"],
        "argv_sha256": "e" * 64,
        "execution": {},
        "raw_resolution_sha256": "f" * 64,
        "claim_boundary": "selection only",
    }


def _codeql_challenge_fixture(kind="positive"):
    from factoryline.deep_audit_sarif import _codeql_challenge_native_valid

    baseline = _codeql_inventory_fixture()
    evidence = deepcopy(baseline)
    suite_hash = baseline["suite_sha256"]
    if kind == "mutation":
        target_path = evidence["query_ids"].pop("js/a")
        evidence["queries"].pop(target_path)
        evidence["query_inventory_sha256"] = digest(evidence["queries"])
        suite_hash = "1" * 64
        evidence["suite_sha256"] = suite_hash
    raw = canonical_bytes(evidence)
    execution = {
        "native_artifacts": [
            {"kind": "sarif_report", "sha256": "2" * 64, "bytes": 3},
            {
                "kind": "query_inventory",
                "sha256": sha256_bytes(raw),
                "bytes": len(raw),
            },
        ],
        "mutation": (
            {
                "disabled_rule_id": "js/a",
                "remaining_rule_inventory_sha256": digest(["js/b"]),
            }
            if kind == "mutation"
            else None
        ),
        "effective_config_sha256": suite_hash,
    }
    challenge = {"codeql_query_inventory": evidence}
    lane = {
        "engine": "codeql",
        "rule_ids": ["js/a", "js/b"],
        "mutation_config_sha256": {"js/a": "1" * 64},
    }
    obligation = {"detector_rule_id": "js/a"}
    bound = {"fixture_manifest": {"route.js": "3" * 64}}
    coverage = {"codeql_query_inventory": baseline}
    valid = _codeql_challenge_native_valid(
        execution, challenge, bound, obligation, ("control", kind), lane, coverage
    )
    return valid, execution, challenge, lane, coverage, obligation, bound


@pytest.mark.parametrize("kind", ["positive", "negative", "mutation"])
def test_codeql_challenge_query_inventory_is_bound_and_exact(kind):
    assert _codeql_challenge_fixture(kind)[0]


@pytest.mark.parametrize("tamper", ["missing", "artifact_hash", "artifact_bytes"])
def test_codeql_challenge_rejects_missing_or_changed_query_artifact(tamper):
    from factoryline.deep_audit_sarif import _codeql_challenge_native_valid

    valid, execution, challenge, lane, coverage, obligation, bound = (
        _codeql_challenge_fixture()
    )
    assert valid
    if tamper == "missing":
        challenge.pop("codeql_query_inventory")
    else:
        artifact = execution["native_artifacts"][1]
        artifact["sha256" if tamper == "artifact_hash" else "bytes"] = (
            "0" * 64 if tamper == "artifact_hash" else artifact["bytes"] + 1
        )
    assert not _codeql_challenge_native_valid(
        execution, challenge, bound, obligation, ("control", "positive"), lane, coverage
    )


@pytest.mark.parametrize("tamper", ["query_drift", "suite_mismatch", "omitted_rule"])
def test_codeql_challenge_rejects_inventory_drift_and_omitted_rule(tamper):
    from factoryline.deep_audit_sarif import _codeql_challenge_native_valid

    valid, execution, challenge, lane, coverage, obligation, bound = (
        _codeql_challenge_fixture("mutation")
        if tamper == "query_drift"
        else _codeql_challenge_fixture()
    )
    assert valid
    evidence = challenge["codeql_query_inventory"]
    if tamper == "query_drift":
        evidence["queries"]["codeql/javascript-queries/2/b.ql"] = "9" * 64
        evidence["query_inventory_sha256"] = digest(evidence["queries"])
    elif tamper == "suite_mismatch":
        execution["effective_config_sha256"] = "8" * 64
    else:
        lane["rule_ids"] = ["js/a"]
    raw = canonical_bytes(evidence)
    execution["native_artifacts"][1].update(sha256=sha256_bytes(raw), bytes=len(raw))
    assert not _codeql_challenge_native_valid(
        execution,
        challenge,
        bound,
        obligation,
        ("control", "mutation" if tamper == "query_drift" else "positive"),
        lane,
        coverage,
    )


@pytest.mark.parametrize(
    "ignore",
    [
        b"DS001\nDS001\n",
        b"DS002\nDS001\n",
        b"misconfigurations: []",
        b"# ignored",
        b"DS001 ",
        b"\xff",
    ],
)
def test_trivy_ignore_rejects_ambiguous_or_extra_policy(ignore):
    from factoryline.deep_audit_io import _trivy_ignore_ids

    with pytest.raises(RuntimeAuditError):
        _trivy_ignore_ids(ignore)


def test_verify_trivy_rule_execution_rederives_native_pass_matrix():
    from factoryline.deep_audit_io import verify_trivy_rule_execution

    evidence, lane, sources, report = trivy_execution_evidence()
    result = verify_trivy_rule_execution(evidence, lane, sources, report)
    assert result == {
        "state": "VERIFIED",
        "checks": {"Dockerfile": {"DS001": "PASS", "DS002": "PASS"}},
        "findings": 0,
    }
    evidence["observations"][1]["raw_report_sha256"] = "0" * 64
    with pytest.raises(RuntimeAuditError, match="report bytes differ"):
        verify_trivy_rule_execution(evidence, lane, sources, report)


def test_zap_native_rule_ledger_accepts_real_core_plugin_zero():
    verify, raw, lane, bindings = _zap_ledger_fixture()
    rows = [json.loads(line) for line in raw.splitlines()]
    rows = [
        dict(row, plugin_id=0, plugin_name="directory-browsing")
        for row in rows
        if row["plugin_id"] == 40012
    ]
    raw = b"".join(canonical_bytes(row) + b"\n" for row in rows)
    assert verify(raw, {"engine": "zap", "rule_ids": ["0"]}, bindings)[
        "plugin_ids"
    ] == [0]


def _host_zap_lane_fixture():
    return {
        "id": "zap",
        "engine": "zap",
        "image": "sha256:" + "a" * 64,
        "argv": ["/opt/factory/bin/audit-adapter", "zap", "--mode", "active"],
        "memory_mib": 1024,
        "timeout_seconds": 60,
        "rule_ids": ["40012"],
        "native_target": {
            "schema": "factory.zap-target.v1",
            "image": "sha256:" + "b" * 64,
            "argv": ["/opt/factory/bin/candidate-app"],
            "port": 8765,
            "readiness_path": "/health",
            "routes": [
                {
                    "id": "home",
                    "method": "GET",
                    "path": "/",
                    "query": {"input": "seed"},
                    "source_bindings": {"app.py": "c" * 64},
                }
            ],
        },
    }


def test_host_zap_app_isolated_from_output_contract_and_host(tmp_path):
    from factoryline.deep_audit import _zap_app_argv

    argv = _zap_app_argv(
        ["docker"], _host_zap_lane_fixture(), tmp_path, "app", "private-net"
    )
    assert "--network=private-net" in argv
    assert "--network-alias=factory-target" in argv
    assert "--detach" in argv and "--read-only" in argv
    assert not any("/out:" in item or "/factory-contract" in item for item in argv)
    assert not any(
        "FACTORY_CANDIDATE" in item or "FACTORY_RUN_ID" in item for item in argv
    )
    assert argv[-1] == "sha256:" + "b" * 64 or "sha256:" + "b" * 64 in argv
    assert "readonly,bind-recursive=readonly" in next(
        item for item in argv if "target=/src," in item
    )
    assert "--pull=never" in argv and "--cap-drop=ALL" in argv
    assert not any("docker.sock" in item or "--publish" in item for item in argv)


def test_host_zap_worker_mounts_request_readonly_and_uses_internal_network(tmp_path):
    from factoryline.deep_audit import _zap_worker_argv

    argv = _zap_worker_argv(
        ["docker"],
        _host_zap_lane_fixture(),
        tmp_path,
        "worker",
        "private-net",
        {"run_id": "run-1"},
        {"candidate_sha256": "c" * 64},
        tmp_path / "contract",
        tmp_path / "request",
    )
    assert "--network=private-net" in argv
    assert "--network=none" not in argv
    assert any(
        item.endswith("target=/factory-zap-request.json,readonly") for item in argv
    )
    assert any(item.endswith("target=/factory-contract.json,readonly") for item in argv)
    assert "native-zap" in argv and "/factory-zap-request.json" in argv
    assert "--entrypoint" in argv and "/usr/local/bin/python" in argv
    assert not any("docker.sock" in item or "--publish" in item for item in argv)


def test_host_zap_request_binds_whole_signed_lane_and_deadline(monkeypatch):
    import factoryline.deep_audit as host

    monkeypatch.setattr(host.time, "monotonic", lambda: 10.0)
    lane = _host_zap_lane_fixture()
    request = host._zap_target_request(
        {"run_id": "run-1"},
        {"candidate_sha256": "c" * 64},
        lane,
        lane["native_target"]["routes"][0],
        20.0,
    )
    assert request["profile_sha256"] == digest(lane)
    assert request["target"] == lane["native_target"] and request["route_id"] == "home"
    assert request["timeout_seconds"] == 10
    with pytest.raises(RuntimeAuditError, match="budget exhausted"):
        host._zap_target_request(
            {"run_id": "run-1"},
            {"candidate_sha256": "c" * 64},
            lane,
            lane["native_target"]["routes"][0],
            10.1,
        )


def test_host_zap_network_requires_actual_internal_flag(monkeypatch):
    import factoryline.deep_audit as host

    responses = iter([({"exit_code": 0}, b"net"), ({"exit_code": 0}, b"false")])
    calls = []

    def control(base, args):
        calls.append(args)
        return next(responses)

    monkeypatch.setattr(host, "_docker_control", control)
    with pytest.raises(RuntimeAuditError, match="routing boundary"):
        host._zap_internal_network(["docker"], "net")
    assert calls[0] == ["network", "create", "--internal", "net"]


@pytest.mark.parametrize("failure", ["route", "network", "cleanup"])
def test_host_zap_failure_always_removes_app_and_network(
    tmp_path, monkeypatch, failure
):
    import factoryline.deep_audit as host
    import factoryline.deep_audit_contract as contract

    lane = _host_zap_lane_fixture()
    cleaned = []
    monkeypatch.setattr(contract, "_validate_zap_target", lambda *args: None)
    monkeypatch.setattr(host, "_docker_base", lambda: ["docker"])
    monkeypatch.setattr(host, "_docker_preflight", lambda *args: None)

    def create(*args):
        if failure == "network":
            raise RuntimeAuditError("E_ZAP_NETWORK", "network failure")

    monkeypatch.setattr(host, "_zap_internal_network", create)
    monkeypatch.setattr(
        host, "_docker_control", lambda *args: ({"exit_code": 0}, b"true")
    )

    def route(*args):
        if failure == "route":
            raise RuntimeAuditError("E_ZAP_WORKER", "route failure")
        return {"route_id": "home"}

    monkeypatch.setattr(host, "_zap_target_route", route)
    monkeypatch.setattr(
        host, "_container_cleanup", lambda base, name: cleaned.append("app") or True
    )
    monkeypatch.setattr(
        host,
        "_zap_network_cleanup",
        lambda base, name: cleaned.append("network") or failure != "cleanup",
    )
    with pytest.raises(RuntimeAuditError):
        host._execute_zap_target(
            tmp_path,
            {"run_id": "run-1", "active_lane": "zap"},
            tmp_path,
            lane,
            {"candidate_sha256": "c" * 64},
            {"obligations": []},
            None,
        )
    assert cleaned == ["app", "network"]


def test_host_zap_completed_routes_keep_control_and_replay_gaps(tmp_path, monkeypatch):
    import factoryline.deep_audit as host
    import factoryline.deep_audit_contract as contract

    monkeypatch.setattr(contract, "_validate_zap_target", lambda *args: None)
    monkeypatch.setattr(host, "_docker_base", lambda: ["docker"])
    monkeypatch.setattr(host, "_docker_preflight", lambda *args: None)
    monkeypatch.setattr(host, "_zap_internal_network", lambda *args: None)
    monkeypatch.setattr(
        host, "_docker_control", lambda *args: ({"exit_code": 0}, b"true")
    )
    monkeypatch.setattr(host, "_zap_target_route", lambda *args: {"route_id": "home"})
    monkeypatch.setattr(host, "_container_cleanup", lambda *args: True)
    monkeypatch.setattr(host, "_zap_network_cleanup", lambda *args: True)
    result = host._execute_zap_target(
        tmp_path,
        {"run_id": "run-1", "active_lane": "zap"},
        tmp_path,
        _host_zap_lane_fixture(),
        {"candidate_sha256": "c" * 64},
        {"obligations": []},
        None,
    )
    assert result["state"] == "INCOMPLETE"
    assert result["gaps"] == [
        "ZAP_SIGNED_CONTROLS_REQUIRED",
        "ZAP_INDEPENDENT_REPLAY_REQUIRED",
    ]
    assert result["native_execution"]["cleanup_confirmed"] is True
    assert result["native_execution"]["routes"] == [{"route_id": "home"}]


def test_host_zap_rejects_monitor_that_does_not_terminate(tmp_path, monkeypatch):
    import factoryline.deep_audit as host
    import factoryline.deep_audit_contract as contract

    class StuckMonitor:
        ident = 1

        def __init__(self, **kwargs):
            pass

        def start(self):
            pass

        def join(self, timeout=None):
            pass

        def is_alive(self):
            return True

    monkeypatch.setattr(contract, "_validate_zap_target", lambda *args: None)
    monkeypatch.setattr(host.threading, "Thread", StuckMonitor)
    monkeypatch.setattr(host, "_docker_base", lambda: ["docker"])
    monkeypatch.setattr(host, "_docker_preflight", lambda *args: None)
    monkeypatch.setattr(host, "_zap_internal_network", lambda *args: None)
    monkeypatch.setattr(
        host, "_docker_control", lambda *args: ({"exit_code": 0}, b"true")
    )
    monkeypatch.setattr(host, "_zap_target_route", lambda *args: {"route_id": "home"})
    cleaned = []
    monkeypatch.setattr(
        host, "_container_cleanup", lambda *args: cleaned.append("app") or True
    )
    monkeypatch.setattr(
        host, "_zap_network_cleanup", lambda *args: cleaned.append("network") or True
    )
    with pytest.raises(RuntimeAuditError, match="cleanup unverified"):
        host._execute_zap_target(
            tmp_path,
            {"run_id": "run-1", "active_lane": "zap"},
            tmp_path,
            _host_zap_lane_fixture(),
            {"candidate_sha256": "c" * 64},
            {"obligations": []},
            None,
        )
    assert cleaned == ["app", "network"]


@pytest.mark.parametrize("tamper", [None, "binding", "ledger", "cleanup"])
def test_host_zap_rechecks_native_ledger_and_exact_route_identity(tamper):
    import factoryline.deep_audit as host
    from factoryline.deep_audit_contract import _zap_target_url

    lane = _host_zap_lane_fixture()
    lane["rule_ids"] = ["40012", "40013"]
    target = lane["native_target"]
    route = target["routes"][0]
    request = {
        "run_id": "run-1",
        "candidate_sha256": "a" * 64,
        "profile_sha256": digest(lane),
        "rule_ids": lane["rule_ids"],
        "target": target,
        "route_id": "home",
    }
    bindings = {
        key: request[key] for key in ("run_id", "candidate_sha256", "profile_sha256")
    }
    bindings["host_id"] = sha256_bytes(b"http://factory-target:8765")
    _, raw, _, _ = _zap_ledger_fixture()
    rows = [{**json.loads(line), **bindings} for line in raw.splitlines()]
    observation = {
        "schema": "factory.zap-native-observation.v1",
        **bindings,
        "target_sha256": digest(target),
        "route_sha256": digest(route),
        "target_url": _zap_target_url(target, route),
        "version": {"version": "2.17.0"},
        "scan_status": {"status": "100"},
        "native_ledger": "".join(canonical_bytes(row).decode() + "\n" for row in rows),
        "effective_inventory_before": {
            "scanners": [{"id": item, "enabled": "true"} for item in lane["rule_ids"]]
        },
        "effective_inventory_after": {
            "scanners": [{"id": item, "enabled": "true"} for item in lane["rule_ids"]]
        },
        "cleanup_complete": True,
        "process_facts": {"cleanup_confirmed": True},
    }
    if tamper == "binding":
        observation["route_sha256"] = "d" * 64
    elif tamper == "ledger":
        observation["native_ledger"] = ""
        observation["native_verification"] = {"state": "VERIFIED"}
    elif tamper == "cleanup":
        observation["process_facts"]["cleanup_confirmed"] = "false"
    if tamper:
        with pytest.raises(RuntimeAuditError):
            host._zap_host_observation(observation, request)
    else:
        assert host._zap_host_observation(observation, request) is None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (b"E_ZAP_SCAN\n", "E_ZAP_SCAN"),
        (b"Traceback (most recent call last):\n/host/private.py", None),
        (b"E_ZAP_SCAN /host/private.py", None),
        (b"E_" + b"A" * 255, None),
    ],
)
def test_zap_worker_diagnostic_retains_only_bounded_codes(tmp_path, raw, expected):
    from factoryline.deep_audit import _zap_worker_diagnostic

    path = tmp_path / "worker-errors.txt"
    path.write_bytes(raw)

    assert _zap_worker_diagnostic(path) == expected


def test_zap_control_tree_copies_only_bound_fixture_bytes(tmp_path):
    from factoryline.deep_audit import _zap_control_tree
    from factoryline.runtime_audit_common import sha256_bytes

    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_bytes(b"fixture")
    (source / "secret.txt").write_bytes(b"not mounted")
    destination = tmp_path / "case"
    destination.mkdir()
    inventory = _zap_control_tree(
        source, destination, {"app.py": sha256_bytes(b"fixture")}
    )
    assert (destination / "app.py").read_bytes() == b"fixture"
    assert not (destination / "secret.txt").exists()
    assert [item["path"] for item in inventory["files"]] == ["app.py"]
    with pytest.raises(RuntimeAuditError, match="E_REPORT_DRIFT"):
        _zap_control_tree(source, tmp_path / "changed", {"app.py": "0" * 64})


def test_zap_control_projection_binds_effective_rules_not_volatile_ids():
    from factoryline.deep_audit import _zap_report_projection

    observation = {
        "alerts": {
            "alerts": [
                {
                    "id": "1",
                    "pluginId": "40012",
                    "risk": "High",
                    "url": "http://factory-target:8765/",
                    "param": "input",
                }
            ]
        },
        "effective_inventory_after": {"scanners": [{"id": "40012", "enabled": "true"}]},
    }
    before = _zap_report_projection(observation)
    observation["alerts"]["alerts"][0]["id"] = "999"
    assert _zap_report_projection(observation) == before
    observation["effective_inventory_after"]["scanners"][0]["enabled"] = "false"
    assert _zap_report_projection(observation) != before


def test_zap_control_request_requires_exact_signed_disabled_policy(monkeypatch):
    import factoryline.deep_audit as host

    lane = _host_zap_lane_fixture()
    monkeypatch.setattr(host.time, "monotonic", lambda: 10)
    args = (
        {"run_id": "run"},
        {"candidate_sha256": "c" * 64},
        lane,
        lane["native_target"]["routes"][0],
        20,
    )
    with pytest.raises(RuntimeAuditError, match="E_ZAP_MUTATION"):
        host._zap_target_request(*args, disabled_rule_id="40012")
    lane["mutation_config_sha256"] = {
        "40012": digest(
            {
                "schema": "factory.zap-disabled-policy.v1",
                "rule_ids": ["40012"],
                "disabled_rule_id": "40012",
            }
        )
    }
    request = host._zap_target_request(*args, disabled_rule_id="40012")
    assert host._zap_host_expected_rules(request) == []
    assert request["rule_ids"] == ["40012"]


def test_zap_controls_replay_every_case_in_fresh_directories(tmp_path, monkeypatch):
    import factoryline.deep_audit as host

    calls = []

    def execute(directory, *args):
        calls.append(directory)
        return {"report_sha256": "a" * 64}

    monkeypatch.setattr(host, "_zap_execute_control", execute)
    obligation = {
        "id": "xss",
        "detector_rule_id": "40012",
        "challenges": [{"kind": kind} for kind in ("positive", "negative", "mutation")],
    }
    receipts = host._zap_execute_controls(
        tmp_path, {}, tmp_path, {}, [obligation], 100, None
    )
    assert len(calls) == len(set(calls)) == 6
    assert {item["kind"] for item in receipts} == {"positive", "negative", "mutation"}
    assert all(item["primary"] == item["replay"] for item in receipts)


def test_zap_controls_reject_disagreeing_independent_replay(tmp_path, monkeypatch):
    import factoryline.deep_audit as host

    results = iter(({"report_sha256": "a" * 64}, {"report_sha256": "b" * 64}))
    monkeypatch.setattr(host, "_zap_execute_control", lambda *args: next(results))
    obligation = {
        "id": "xss",
        "detector_rule_id": "40012",
        "challenges": [{"kind": "positive"}],
    }
    with pytest.raises(RuntimeAuditError, match="E_ZAP_REPLAY"):
        host._zap_execute_controls(tmp_path, {}, tmp_path, {}, [obligation], 100, None)


def test_zap_candidate_findings_report_route_binding_without_claiming_exact_line():
    from factoryline.deep_audit import _zap_candidate_findings

    lane = _host_zap_lane_fixture()
    reports = [
        {
            "route_id": "home",
            "report": {
                "alerts": [
                    {
                        "pluginId": "40012",
                        "risk": "High",
                        "url": "http://factory-target:8765/",
                        "param": "input",
                    }
                ]
            },
        }
    ]
    findings = _zap_candidate_findings(
        reports, lane, {"files": [{"path": "app.py", "sha256": "c" * 64}]}
    )
    assert len(findings) == 1 and findings[0]["severity"] == "high"
    assert findings[0]["exact_source_line"] is False
    assert findings[0]["location_kind"] == "declared_route_source_binding"


def test_zap_control_failure_retains_actionable_candidate_findings(
    tmp_path, monkeypatch
):
    import factoryline.deep_audit as host
    from factoryline.deep_audit_io import read_run_json

    monkeypatch.setattr(
        host,
        "_execute_zap_target",
        lambda *args, **kwargs: {
            "state": "INCOMPLETE",
            "gaps": [],
            "native_execution": {},
        },
    )
    monkeypatch.setattr(
        host, "_zap_candidate_report", lambda *args: [{"route_id": "home"}]
    )
    monkeypatch.setattr(
        host, "_zap_candidate_findings", lambda *args: [{"finding_id": "native-xss"}]
    )

    def fail(*args):
        raise RuntimeAuditError("E_ZAP_CONTROL_REPORT", "private output path")

    monkeypatch.setattr(host, "_zap_finish_controls", fail)
    result = host._execute_zap_controlled_lane(
        tmp_path,
        {},
        tmp_path,
        _host_zap_lane_fixture(),
        {"candidate_sha256": "c" * 64},
        {},
        None,
    )
    assert result["findings"] == [{"finding_id": "native-xss"}]
    assert result["state"] == "INCOMPLETE" and result["gaps"] == [
        "E_ZAP_CONTROL_REPORT"
    ]
    receipt = read_run_json(tmp_path, "zap-control-failure-zap.json")
    assert receipt["code"] == "E_ZAP_CONTROL_REPORT"
    assert "private output path" not in str(receipt)


def test_zap_docker_control_caps_timeout_to_remaining_deadline(monkeypatch):
    import factoryline.deep_audit as host

    calls = []
    monkeypatch.setattr(host.time, "monotonic", lambda: 10.0)
    monkeypatch.setattr(
        host,
        "_docker_control",
        lambda *args: calls.append(args) or ({"exit_code": 0}, b"ok"),
    )

    host._zap_docker_control(["docker"], ["info"], 100.0)

    assert calls == [(["docker"], ["info"], 15)]


def test_zap_docker_control_uses_remaining_integer_seconds(monkeypatch):
    import factoryline.deep_audit as host

    calls = []
    times = iter((10.0, 12.0))
    monkeypatch.setattr(host.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(
        host,
        "_docker_control",
        lambda *args: calls.append(args) or ({"exit_code": 0}, b"true"),
    )

    host._zap_internal_network(["docker"], "net", deadline=20.0)

    assert [call[2] for call in calls] == [10, 8]


def test_zap_docker_control_rejects_expired_deadline_before_api(monkeypatch):
    import factoryline.deep_audit as host

    calls = []
    monkeypatch.setattr(host.time, "monotonic", lambda: 10.1)
    monkeypatch.setattr(host, "_docker_control", lambda *args: calls.append(args))

    with pytest.raises(RuntimeAuditError, match="E_ZAP_TIMEOUT"):
        host._zap_docker_control(["docker"], ["network", "create"], 10.9)

    assert calls == []


@pytest.mark.parametrize(
    "tags, tier",
    [
        (["security", "LOW CONFIDENCE"], "lead"),
        (["security", "MEDIUM CONFIDENCE"], "finding"),
        (["security", "HIGH CONFIDENCE"], "finding"),
        (["security"], "finding"),
        ("not-a-list", "finding"),
    ],
)
def test_report_tier_marks_low_confidence_rules_as_leads(tags, tier):
    from factoryline.deep_audit_sarif import (
        _sarif_result_finding,
        matches_recorded_findings,
    )

    path = "app.py"
    result = {
        "ruleId": "py/example",
        "level": "warning",
        "message": {"text": "example"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": path},
                    "region": {"startLine": 3},
                }
            }
        ],
    }
    finding = _sarif_result_finding(
        result,
        {"py/example": {"properties": {"tags": tags}}},
        {"id": "native", "engine": "semgrep"},
        {path: "a" * 64},
    )
    assert finding["report_tier"] == tier
    assert finding["state"] == "observed"
    lead = _sarif_result_finding(
        result,
        {"py/example": {"properties": {"tags": tags}}},
        {"id": "native", "engine": "semgrep", "mode": "sink-coverage"},
        {path: "a" * 64},
    )
    assert lead["report_tier"] == "lead"

    saved = dict(finding, rerun=["factory", "audit"])
    assert matches_recorded_findings([finding], [saved])
    assert not matches_recorded_findings(
        [finding], [dict(saved, report_tier="changed")]
    )
    del saved["report_tier"]
    assert matches_recorded_findings([finding], [saved])
    assert not matches_recorded_findings(
        [finding], [dict(saved, source_sha256="b" * 64)]
    )
    assert not matches_recorded_findings([finding], [])


MAPPER_JAVA = b"""package example;
import org.apache.ibatis.annotations.Param;
interface Records { int read(@Param("ids") String ids); }
"""
MAPPER_RAW = (
    b'<mapper namespace="example.Records"><select id="read">'
    b"SELECT id FROM records WHERE id IN (${ids})</select></mapper>"
)
MAPPER_BOUND = (
    b'<mapper namespace="example.Records"><select id="read">'
    b"SELECT id FROM records WHERE id IN "
    b'<foreach collection="ids" item="id" open="(" close=")">'
    b"#{id}</foreach></select></mapper>"
)


def test_mapper_detector_uses_raw_source_bytes_and_reports_exact_sink():
    def detect(xml):
        return list(
            mapper_file_bindings(
                "Records.java", MAPPER_JAVA, [("maps/custom.xml", xml)]
            )
        )

    [old] = detect(MAPPER_RAW)
    [fixed] = detect(MAPPER_BOUND)
    assert old["binding"] == "raw_in_list"
    assert fixed["binding"] == "bound_collection"
    assert old["mapper"]["sha256"] == sha256_bytes(MAPPER_RAW)
    sink = old["substitution"]
    assert sink["byte_offset"] == MAPPER_RAW.index(b"${ids}")
    assert sink["sha256"] == sha256_bytes(b"${ids}")


def test_mapper_detector_rejects_ambiguous_namespace_and_untrusted_paths():
    assert not list(
        mapper_file_bindings(
            "Records.java",
            MAPPER_JAVA,
            [("one.xml", MAPPER_RAW), ("two.xml", MAPPER_RAW)],
        )
    )
    assert not list(
        mapper_file_bindings(
            "Records.java", MAPPER_JAVA, [("../outside.xml", MAPPER_RAW)]
        )
    )
