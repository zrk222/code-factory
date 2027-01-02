from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

import factoryline.architecture_health as architecture_health
import factoryline.architecture_guard as architecture_guard
from factoryline.architecture_guard import (
    SIZE_COVERAGE_MAX_BYTES,
    SIZE_COVERAGE_MAX_LINES,
    default_policy_guard_is_pinned,
    file_size_guard_is_pinned,
    is_code_factory_root,
)
from factoryline.architecture_health import (
    _cadence_projection,
    collect_architecture_health,
    evaluate_architecture_health,
    release_cadence_status,
)
from factoryline.cli import main


def _policy(path: Path, **budgets: int | float) -> Path:
    payload = {
        "schema": "factory.architecture-policy.v1",
        "baseline": {},
        "budgets": {
            "max_markdown_files": budgets.get("markdown", 2),
            "max_python_files": budgets.get("python", 2),
            "max_markdown_python_ratio": budgets.get("ratio", 2.0),
            "max_cli_lines": budgets.get("cli", 5),
            "max_core_modules": budgets.get("core", 2),
        },
        "review_thresholds": {
            "markdown_python_ratio": 1.5,
            "cli_lines": 5000,
            "core_modules": 150,
        },
        "release": {
            "max_releases_30d": 4,
            "minimum_days_between_releases": 7,
            "effective_at": "2026-09-01T00:00:00Z",
            "exception_requires": "human-release-authority",
            "requires_changelog_entry": False,
        },
        "file_size_guard": {
            "required": True,
            "required_paths": [path.name],
            "files": {
                path.name: {
                    "max_lines": 10000,
                    "max_bytes": 10_000_000,
                    "rationale": "Keep the temporary test policy bounded.",
                }
            },
        },
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_script_and_evidence_metrics_enforce_growth_without_counting_script_tests(
    tmp_path: Path,
) -> None:
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "runner.mjs").write_bytes(b"step();\r\nstep();\r\n")
    (scripts / "runner.test.mjs").write_bytes(b"assert(true);\n" * 10)
    evidence = tmp_path / "docs" / "evidence"
    evidence.mkdir(parents=True)
    (evidence / "receipt.json").write_bytes(b"{}\r\n")
    policy = _policy(tmp_path / "architecture-policy.json")
    data = json.loads(policy.read_text(encoding="utf-8"))
    data["budgets"].update(
        max_production_script_lines=1,
        max_production_script_module_lines=1,
        max_evidence_tree_bytes=2,
    )
    policy.write_text(json.dumps(data), encoding="utf-8")

    metrics = architecture_health._script_and_evidence_metrics(
        tmp_path,
        ["scripts/runner.mjs", "scripts/runner.test.mjs", "docs/evidence/receipt.json"],
    )
    assert metrics == {
        "production_script_lines": 2,
        "largest_production_script_lines": 2,
        "evidence_tree_bytes": 3,
    }
    result = evaluate_architecture_health(tmp_path, policy)
    assert {
        "E_ARCH_PRODUCTION_SCRIPT_LINES_GROWTH",
        "E_ARCH_LARGEST_PRODUCTION_SCRIPT_LINES_GROWTH",
        "E_ARCH_EVIDENCE_TREE_BYTES_GROWTH",
    } <= {row["code"] for row in result["regressions"]}


def test_health_collects_files_and_excludes_package_init(tmp_path: Path) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "__init__.py").write_text(
        "__version__ = '1.0.0'\n", encoding="utf-8"
    )
    (tmp_path / "factoryline" / "one.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# readme\n", encoding="utf-8")
    metrics = collect_architecture_health(tmp_path)["metrics"]
    assert metrics["markdown_files"] == 1
    assert metrics["python_files"] == 2
    assert metrics["core_modules"] == 1
    assert metrics["version"] == "1.0.0"
    assert metrics["module_domains"] == {"manifest_missing": 1}


def test_evaluation_shares_one_request_inventory_with_size_guard(monkeypatch, tmp_path):
    policy = _policy(tmp_path / "policy.json")
    tracked = [policy]
    calls = []
    original_guard = architecture_health.evaluate_file_size_guard

    def discover(root):
        calls.append(root)
        return tracked

    def guard(root, policy, *, tracked_paths, finding):
        assert tracked_paths is tracked
        return original_guard(
            root, policy, tracked_paths=tracked_paths, finding=finding
        )

    monkeypatch.setattr(architecture_health, "_tracked_files", discover)
    monkeypatch.setattr(architecture_health, "evaluate_file_size_guard", guard)
    result = evaluate_architecture_health(tmp_path, policy)
    assert calls == [tmp_path.resolve()]
    assert result["metrics"]["tracked_files"] == 1
    assert result["metrics"]["file_size_guard"]["enforced"] is True


def test_public_health_requests_refresh_changed_inventory(monkeypatch, tmp_path):
    policy = _policy(tmp_path / "policy.json")
    source = tmp_path / "new.py"
    source.write_text("pass\n", encoding="utf-8")
    tracked = [policy]
    calls = []

    def discover(root):
        calls.append(root)
        return list(tracked)

    monkeypatch.setattr(architecture_health, "_tracked_files", discover)
    before = evaluate_architecture_health(tmp_path, policy)
    tracked.append(source)
    after = evaluate_architecture_health(tmp_path, policy)
    assert before["metrics"]["python_files"] == 0
    assert after["metrics"]["python_files"] == 1
    assert len(calls) == 2
    collect_architecture_health(tmp_path)
    release_cadence_status(tmp_path)
    assert len(calls) == 4


def test_reentrant_evaluation_keeps_inventories_request_local(monkeypatch, tmp_path):
    policy = _policy(tmp_path / "policy.json")
    source = tmp_path / "nested.py"
    source.write_text("pass\n", encoding="utf-8")
    calls = []
    nested = []

    def discover(root):
        calls.append(root)
        if len(calls) == 1:
            nested.append(evaluate_architecture_health(root, policy))
            return [policy]
        return [policy, source]

    monkeypatch.setattr(architecture_health, "_tracked_files", discover)
    outer = evaluate_architecture_health(tmp_path, policy)
    assert len(calls) == 2
    assert outer["metrics"]["python_files"] == 0
    assert nested[0]["metrics"]["python_files"] == 1


def test_evaluation_observes_git_index_changes_between_requests(tmp_path):
    import subprocess

    policy = _policy(tmp_path / "policy.json")
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "policy.json"], check=True)
    before = evaluate_architecture_health(tmp_path, policy)
    (tmp_path / "new.py").write_text("pass\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "new.py"], check=True)
    after = evaluate_architecture_health(tmp_path, policy)
    assert before["metrics"]["python_files"] == 0
    assert after["metrics"]["python_files"] == 1
    assert after["metrics"]["tracked_files"] == before["metrics"]["tracked_files"] + 1


def test_health_blocks_budget_regression_but_keeps_debt_separate(
    tmp_path: Path,
) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "cli.py").write_text(
        "\n".join(["pass"] * 6), encoding="utf-8"
    )
    (tmp_path / "factoryline" / "one.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# readme\n", encoding="utf-8")
    result = evaluate_architecture_health(
        tmp_path, _policy(tmp_path / "policy.json", cli=5)
    )
    assert result["decision"] == "BLOCKED"
    assert any(
        item["code"] == "E_ARCH_CLI_LINES_GROWTH" for item in result["regressions"]
    )
    assert not any(item["blocking"] for item in result["baseline_debt"])


def test_file_size_guard_reports_measurements_and_blocks_file_growth(
    tmp_path: Path,
) -> None:
    source_dir = tmp_path / "factoryline"
    source_dir.mkdir()
    target = source_dir / "large_module.py"
    target.write_text("pass\npass\npass\n", encoding="utf-8")
    policy = _policy(tmp_path / "policy.json", cli=10)
    payload = json.loads(policy.read_text(encoding="utf-8"))
    payload["file_size_guard"] = {
        "required": True,
        "required_paths": ["factoryline/large_module.py"],
        "files": {
            "factoryline/large_module.py": {
                "max_lines": 2,
                "max_bytes": 100,
                "rationale": "Freeze this module until responsibilities are split.",
            }
        },
    }
    policy.write_text(json.dumps(payload), encoding="utf-8")

    blocked = evaluate_architecture_health(tmp_path, policy)

    measured = blocked["metrics"]["file_size_guard"]["files"][
        "factoryline/large_module.py"
    ]
    assert blocked["metrics"]["file_size_guard"]["enforced"] is True
    assert measured == {
        "lines": 3,
        "bytes": len(b"pass\npass\npass\n"),
        "max_lines": 2,
        "max_bytes": 100,
        "remaining_lines": -1,
        "remaining_bytes": 100 - len(b"pass\npass\npass\n"),
    }
    assert any(
        finding["code"] == "E_ARCH_FILE_LINES_GROWTH"
        for finding in blocked["regressions"]
    )

    target.write_text("pass\npass\n", encoding="utf-8")
    within_budget = evaluate_architecture_health(tmp_path, policy)
    assert (
        within_budget["metrics"]["file_size_guard"]["files"][
            "factoryline/large_module.py"
        ]["remaining_lines"]
        == 0
    )
    assert not any(
        finding["code"] == "E_ARCH_FILE_LINES_GROWTH"
        for finding in within_budget["regressions"]
    )

    target.write_text("p" * 120 + "\npass\n", encoding="utf-8")
    byte_growth = evaluate_architecture_health(tmp_path, policy)
    assert not any(
        finding["code"] == "E_ARCH_FILE_LINES_GROWTH"
        for finding in byte_growth["regressions"]
    )
    assert any(
        finding["code"] == "E_ARCH_FILE_BYTES_GROWTH"
        for finding in byte_growth["regressions"]
    )


def test_file_size_guard_rejects_escaping_policy_paths(tmp_path: Path) -> None:
    (tmp_path / "factoryline").mkdir()
    policy = _policy(tmp_path / "policy.json", cli=10)
    payload = json.loads(policy.read_text(encoding="utf-8"))
    payload["file_size_guard"] = {
        "required": True,
        "required_paths": ["../outside.py"],
        "files": {
            "../outside.py": {
                "max_lines": 10,
                "max_bytes": 100,
                "rationale": "This path must be rejected.",
            }
        },
    }
    policy.write_text(json.dumps(payload), encoding="utf-8")

    result = evaluate_architecture_health(tmp_path, policy)

    assert any(
        finding["code"] == "E_ARCH_FILE_SIZE_POLICY_INVALID"
        for finding in result["regressions"]
    )


def test_file_size_guard_cannot_be_removed_from_policy(tmp_path: Path) -> None:
    (tmp_path / "factoryline").mkdir()
    policy = _policy(tmp_path / "policy.json", cli=10)
    payload = json.loads(policy.read_text(encoding="utf-8"))
    payload.pop("file_size_guard")
    policy.write_text(json.dumps(payload), encoding="utf-8")

    result = evaluate_architecture_health(tmp_path, policy)

    assert result["decision"] == "BLOCKED"
    assert "E_ARCH_FILE_SIZE_POLICY_INVALID" in {
        finding["code"] for finding in result["regressions"]
    }


def test_file_size_guard_blocks_when_required_path_budget_is_removed(
    tmp_path: Path,
) -> None:
    policy = _policy(tmp_path / "policy.json", cli=10)
    payload = json.loads(policy.read_text(encoding="utf-8"))
    payload["file_size_guard"] = {
        "required": True,
        "required_paths": ["factoryline/one.py", "factoryline/two.py"],
        "files": {
            "factoryline/one.py": {
                "max_lines": 1,
                "max_bytes": 5,
                "rationale": "Keep this temporary module bounded.",
            }
        },
    }
    policy.write_text(json.dumps(payload), encoding="utf-8")

    result = evaluate_architecture_health(tmp_path, policy)

    assert result["decision"] == "BLOCKED"
    assert "E_ARCH_FILE_SIZE_POLICY_INVALID" in {
        finding["code"] for finding in result["regressions"]
    }


def test_self_guard_blocks_when_path_and_budget_are_both_removed(
    tmp_path: Path,
) -> None:
    root = Path(architecture_health.__file__).resolve().parents[1]
    payload = json.loads(
        (root / "architecture-policy.json").read_text(encoding="utf-8")
    )
    missing = "factoryline/graph_ops.py"
    payload["file_size_guard"]["required_paths"].remove(missing)
    payload["file_size_guard"]["files"].pop(missing)
    altered_policy = tmp_path / "architecture-policy.json"
    altered_policy.write_text(json.dumps(payload), encoding="utf-8")

    result = evaluate_architecture_health(root, altered_policy)

    assert result["decision"] == "BLOCKED"
    assert "E_ARCH_FILE_SIZE_POLICY_INVALID" in {
        finding["code"] for finding in result["regressions"]
    }


def test_large_tracked_modules_cannot_be_omitted_from_size_guard(
    tmp_path: Path, monkeypatch
) -> None:
    from factoryline.architecture_guard import file_size_report

    source = tmp_path / "factoryline"
    source.mkdir()
    (source / "architecture_health.py").write_text("pass\n", encoding="utf-8")
    line_target = source / "nested" / "line_heavy.py"
    line_target.parent.mkdir()
    line_target.write_text("x\n" * (SIZE_COVERAGE_MAX_LINES + 1), encoding="utf-8")
    byte_target = source / "byte_heavy.py"
    byte_target.write_bytes(b"x" * (SIZE_COVERAGE_MAX_BYTES + 1))
    unreadable_target = source / "unreadable.py"
    unreadable_target.write_bytes(b"\xff")
    init_target = source / "nested" / "__init__.py"
    init_target.write_text("x\n" * (SIZE_COVERAGE_MAX_LINES + 1), encoding="utf-8")
    missing_target = source / "missing.py"
    outside_target = tmp_path.parent / "factoryline" / "escape.py"
    policy_path = _policy(tmp_path / "policy.json")
    policy = json.loads(policy_path.read_text(encoding="utf-8"))

    monkeypatch.setattr(architecture_guard, "file_size_guard_is_pinned", lambda _: True)
    monkeypatch.setattr(
        architecture_guard, "default_policy_guard_is_pinned", lambda _: True
    )
    tracked_paths = [
        policy_path,
        source / "architecture_health.py",
        line_target,
        byte_target,
        unreadable_target,
        init_target,
        missing_target,
        outside_target,
    ]

    report, findings = file_size_report(
        tmp_path,
        policy,
        tracked_paths=tracked_paths,
        finding=architecture_health._finding,
    )

    assert report["coverage_thresholds"] == {
        "max_lines": 6_000,
        "max_bytes": 240_000,
    }
    assert {gap["path"] for gap in report["coverage_gaps"]} == {
        "factoryline/nested/line_heavy.py",
        "factoryline/byte_heavy.py",
        "factoryline/unreadable.py",
        "factoryline/nested/__init__.py",
        "factoryline/missing.py",
        outside_target.as_posix(),
    }
    assert any(
        finding["code"] == "E_ARCH_FILE_SIZE_COVERAGE_GAP" for finding in findings
    )


def test_size_guard_discovery_thresholds_are_pinned(monkeypatch) -> None:
    root = Path(__file__).resolve().parents[1]
    guard = json.loads((root / "architecture-policy.json").read_text())[
        "file_size_guard"
    ]

    assert SIZE_COVERAGE_MAX_LINES == 6_000
    assert SIZE_COVERAGE_MAX_BYTES == 240_000
    assert file_size_guard_is_pinned(guard)
    monkeypatch.setattr(
        architecture_guard,
        "SIZE_COVERAGE_MAX_LINES",
        SIZE_COVERAGE_MAX_LINES + 1,
    )
    assert not file_size_guard_is_pinned(guard)


def test_self_guard_blocks_when_file_size_ceiling_is_raised(tmp_path: Path) -> None:
    root = Path(architecture_health.__file__).resolve().parents[1]
    payload = json.loads(
        (root / "architecture-policy.json").read_text(encoding="utf-8")
    )
    payload["file_size_guard"]["files"]["factoryline/cli.py"]["max_lines"] += 1
    altered_policy = tmp_path / "architecture-policy.json"
    altered_policy.write_text(json.dumps(payload), encoding="utf-8")

    result = evaluate_architecture_health(root, altered_policy)

    assert result["decision"] == "BLOCKED"
    assert "E_ARCH_FILE_SIZE_POLICY_INVALID" in {
        finding["code"] for finding in result["regressions"]
    }


def test_self_guard_applies_to_installed_cli_targeting_checkout(
    tmp_path: Path, monkeypatch
) -> None:
    root = Path(architecture_health.__file__).resolve().parents[1]
    monkeypatch.setattr(
        architecture_health,
        "__file__",
        str(tmp_path / "site-packages" / "factoryline" / "architecture_health.py"),
    )
    payload = json.loads(
        (root / "architecture-policy.json").read_text(encoding="utf-8")
    )
    payload["file_size_guard"]["files"]["factoryline/graph_ops.py"]["max_bytes"] += 1
    altered_policy = tmp_path / "architecture-policy.json"
    altered_policy.write_text(json.dumps(payload), encoding="utf-8")

    result = evaluate_architecture_health(root, altered_policy)

    assert result["decision"] == "BLOCKED"
    assert "E_ARCH_FILE_SIZE_POLICY_INVALID" in {
        finding["code"] for finding in result["regressions"]
    }


def test_self_guard_detects_checkout_with_single_quoted_toml_identity(
    tmp_path: Path,
) -> None:
    source_root = Path(architecture_health.__file__).resolve().parents[1]
    root = tmp_path / "checkout"
    root.mkdir()
    (root / "pyproject.toml").write_text(
        "[project]\nname = 'factoryline-code-factory'\n", encoding="utf-8"
    )
    payload = json.loads(
        (source_root / "architecture-policy.json").read_text(encoding="utf-8")
    )
    (root / "architecture-policy.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    payload["file_size_guard"] = {
        "required": True,
        "required_paths": ["factoryline/cli.py"],
        "files": {
            "factoryline/cli.py": {
                "max_lines": 999999,
                "max_bytes": 999999999,
            }
        },
    }
    altered = tmp_path / "alternate-policy.json"
    altered.write_text(json.dumps(payload), encoding="utf-8")

    result = evaluate_architecture_health(root, altered)

    assert result["decision"] == "BLOCKED"
    assert "E_ARCH_FILE_SIZE_POLICY_INVALID" in {
        finding["code"] for finding in result["regressions"]
    }


def test_self_guard_requires_pinned_default_policy_when_override_is_used(
    tmp_path: Path,
) -> None:
    source_root = Path(architecture_health.__file__).resolve().parents[1]
    root = tmp_path / "checkout"
    (root / "factoryline").mkdir(parents=True)
    (root / "factoryline/architecture_health.py").write_text("", encoding="utf-8")
    (root / "pyproject.toml").write_text(
        '[project]\nname = "factoryline-code-factory"\n', encoding="utf-8"
    )
    alternate = tmp_path / "alternate-policy.json"
    alternate.write_bytes((source_root / "architecture-policy.json").read_bytes())

    result = evaluate_architecture_health(root, alternate)

    assert result["decision"] == "BLOCKED"
    assert "E_ARCH_FILE_SIZE_POLICY_INVALID" in {
        finding["code"] for finding in result["regressions"]
    }


def test_self_guard_detects_pinned_default_policy_after_identity_files_change(
    tmp_path: Path,
) -> None:
    source_root = Path(architecture_health.__file__).resolve().parents[1]
    root = tmp_path / "checkout"
    root.mkdir()
    (root / "pyproject.toml").write_text(
        '[project]\nname = "renamed-project"\n', encoding="utf-8"
    )
    (root / "architecture-policy.json").write_bytes(
        (source_root / "architecture-policy.json").read_bytes()
    )
    alternate = tmp_path / "alternate-policy.json"
    payload = json.loads(
        (source_root / "architecture-policy.json").read_text(encoding="utf-8")
    )
    payload["file_size_guard"]["files"]["factoryline/cli.py"]["max_lines"] += 1
    alternate.write_text(json.dumps(payload), encoding="utf-8")

    result = evaluate_architecture_health(root, alternate)

    assert result["decision"] == "BLOCKED"
    assert "E_ARCH_FILE_SIZE_POLICY_INVALID" in {
        finding["code"] for finding in result["regressions"]
    }


def test_file_size_guard_normalizes_crlf_before_counting_bytes(
    tmp_path: Path,
) -> None:
    source_dir = tmp_path / "factoryline"
    source_dir.mkdir()
    target = source_dir / "large_module.py"
    target.write_bytes(b"pass\r\npass\r\n")
    policy = _policy(tmp_path / "policy.json", cli=10)
    payload = json.loads(policy.read_text(encoding="utf-8"))
    payload["file_size_guard"] = {
        "required": True,
        "required_paths": ["factoryline/large_module.py"],
        "files": {
            "factoryline/large_module.py": {
                "max_lines": 2,
                "max_bytes": len(b"pass\npass\n"),
                "rationale": "Line-ending conversion must not count as source growth.",
            }
        },
    }
    policy.write_text(json.dumps(payload), encoding="utf-8")

    result = evaluate_architecture_health(tmp_path, policy)

    measured = result["metrics"]["file_size_guard"]["files"][
        "factoryline/large_module.py"
    ]
    assert measured["lines"] == 2
    assert measured["bytes"] == len(b"pass\npass\n")
    assert "E_ARCH_FILE_BYTES_GROWTH" not in {
        finding["code"] for finding in result["regressions"]
    }


def test_health_exposes_core_and_specialist_module_domains(tmp_path: Path) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "appforge_demo.py").write_text(
        "pass\n", encoding="utf-8"
    )
    (tmp_path / "factoryline" / "contract.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "architecture-boundaries.json").write_text(
        json.dumps(
            {
                "schema": "factory.module-boundaries.v1",
                "defaultDomain": "core",
                "domains": {"appforge": ["factoryline/appforge_*.py"]},
            }
        ),
        encoding="utf-8",
    )
    domains = collect_architecture_health(tmp_path)["metrics"]["module_domains"]
    assert domains == {"appforge": 1, "core": 1}


def test_specialist_modules_do_not_count_against_core_surface_budget(
    tmp_path: Path,
) -> None:
    (tmp_path / "factoryline").mkdir()
    for name in ("cli_demo.py", "appforge_demo.py", "contract.py"):
        (tmp_path / "factoryline" / name).write_text("pass\n", encoding="utf-8")
    (tmp_path / "architecture-boundaries.json").write_text(
        json.dumps(
            {
                "schema": "factory.module-boundaries.v1",
                "defaultDomain": "core",
                "domains": {
                    "appforge": ["factoryline/appforge_*.py"],
                    "cli_surfaces": ["factoryline/cli_*.py"],
                },
            }
        ),
        encoding="utf-8",
    )
    metrics = collect_architecture_health(tmp_path)["metrics"]
    assert metrics["total_factoryline_modules"] == 3
    assert metrics["core_modules"] == 1
    assert metrics["module_domains"] == {
        "appforge": 1,
        "cli_surfaces": 1,
        "core": 1,
    }


def test_malformed_boundary_manifest_is_blocking(tmp_path: Path) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "cli.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "architecture-boundaries.json").write_text(
        "{not-json", encoding="utf-8"
    )
    result = evaluate_architecture_health(
        tmp_path, _policy(tmp_path / "policy.json", cli=2)
    )
    assert result["decision"] == "BLOCKED"
    assert any(
        item["code"] == "E_ARCH_BOUNDARY_MANIFEST_INVALID"
        for item in result["regressions"]
    )


def test_boundary_manifest_with_owners_validates_specialist_contract(
    tmp_path: Path,
) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "appforge_demo.py").write_text(
        "pass\n", encoding="utf-8"
    )
    (tmp_path / "architecture-boundaries.json").write_text(
        json.dumps(
            {
                "schema": "factory.module-boundaries.v1",
                "defaultDomain": "core",
                "domains": {"appforge": ["factoryline/appforge_*.py"]},
                "owners": {"appforge": "appforge-maintainers"},
                "experimental": ["factoryline/appforge_demo.py"],
            }
        ),
        encoding="utf-8",
    )
    domains = collect_architecture_health(tmp_path)["metrics"]["module_domains"]
    assert domains == {"appforge": 1, "core": 0}


def test_boundary_manifest_missing_declared_owner_is_blocking(tmp_path: Path) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "appforge_demo.py").write_text(
        "pass\n", encoding="utf-8"
    )
    (tmp_path / "architecture-boundaries.json").write_text(
        json.dumps(
            {
                "schema": "factory.module-boundaries.v1",
                "defaultDomain": "core",
                "domains": {"appforge": ["factoryline/appforge_*.py"]},
                "owners": {},
            }
        ),
        encoding="utf-8",
    )
    result = evaluate_architecture_health(
        tmp_path, _policy(tmp_path / "policy.json", cli=2)
    )
    assert result["decision"] == "BLOCKED"
    assert any(
        item["code"] == "E_ARCH_BOUNDARY_MANIFEST_INVALID"
        for item in result["regressions"]
    )


def test_release_policy_requires_exact_changelog_heading(tmp_path: Path) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "__init__.py").write_text(
        '__version__ = "1.2.3"\n', encoding="utf-8"
    )
    (tmp_path / "factoryline" / "cli.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "architecture-boundaries.json").write_text(
        json.dumps(
            {
                "schema": "factory.module-boundaries.v1",
                "defaultDomain": "core",
                "domains": {},
            }
        ),
        encoding="utf-8",
    )
    policy = _policy(tmp_path / "policy.json", cli=2)
    value = json.loads(policy.read_text(encoding="utf-8"))
    value["release"]["requires_changelog_entry"] = True
    policy.write_text(json.dumps(value), encoding="utf-8")
    result = evaluate_architecture_health(tmp_path, policy)
    assert result["decision"] == "BLOCKED"
    assert any(
        item["code"] == "E_ARCH_RELEASE_CHANGELOG_MISSING"
        for item in result["regressions"]
    )
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## 1.2.3\n", encoding="utf-8"
    )
    assert evaluate_architecture_health(tmp_path, policy)["decision"] == "HEALTHY"


def test_architecture_health_cli_emits_machine_readable_receipt(
    capsys, tmp_path: Path
) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "cli.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "architecture-boundaries.json").write_text(
        json.dumps(
            {
                "schema": "factory.module-boundaries.v1",
                "defaultDomain": "core",
                "domains": {},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "architecture-policy.json").write_text(
        json.dumps(
            {
                "schema": "factory.architecture-policy.v1",
                "baseline": {},
                "budgets": {
                    "max_markdown_files": 1,
                    "max_python_files": 2,
                    "max_markdown_python_ratio": 2.0,
                    "max_cli_lines": 2,
                    "max_core_modules": 2,
                },
                "review_thresholds": {
                    "markdown_python_ratio": 1.5,
                    "cli_lines": 5000,
                    "core_modules": 150,
                },
                "release": {"max_releases_30d": 4},
                "file_size_guard": {
                    "required": True,
                    "required_paths": ["architecture-policy.json"],
                    "files": {
                        "architecture-policy.json": {
                            "max_lines": 10000,
                            "max_bytes": 10_000_000,
                            "rationale": "Keep the temporary test policy bounded.",
                        }
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    assert main(["architecture", "health", "--root", str(tmp_path), "--json"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["schema"] == "factory.architecture-health.v1"
    assert output["decision"] == "HEALTHY"


def test_expiring_exact_acceptance_can_clear_intentional_measured_growth(
    tmp_path: Path,
) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "cli.py").write_text(
        "\n".join(["pass"] * 6), encoding="utf-8"
    )
    (tmp_path / "factoryline" / "one.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# readme\n", encoding="utf-8")
    (tmp_path / "architecture-boundaries.json").write_text(
        json.dumps(
            {
                "schema": "factory.module-boundaries.v1",
                "defaultDomain": "core",
                "domains": {},
            }
        ),
        encoding="utf-8",
    )
    policy = _policy(tmp_path / "policy.json", cli=5, core=0)
    value = json.loads(policy.read_text(encoding="utf-8"))
    value["review_thresholds"]["cli_lines"] = 5
    value["accepted_debt"] = {
        "decision_id": "ARCH-TEST-1",
        "owner": "reviewer",
        "expires_at": "2099-01-01T00:00:00+00:00",
        "reason": "Temporary acceptance while the bounded extraction slice lands.",
        "codes": [
            "E_ARCH_CLI_LINES_GROWTH",
            "E_ARCH_CORE_MODULES_GROWTH",
            "ARCH_CLI_MONOLITH",
        ],
        "metrics": {"cli_lines": 6, "core_modules": 2},
    }
    policy.write_text(json.dumps(value), encoding="utf-8")
    result = evaluate_architecture_health(tmp_path, policy)
    assert result["decision"] == "HEALTHY"
    assert not result["regressions"]
    assert {item["code"] for item in result["accepted_regressions"]} == {
        "E_ARCH_CLI_LINES_GROWTH",
        "E_ARCH_CORE_MODULES_GROWTH",
    }
    assert {item["code"] for item in result["accepted_baseline_debt"]} == {
        "ARCH_CLI_MONOLITH"
    }


def test_stale_acceptance_is_retired_when_its_finding_no_longer_exists(
    tmp_path: Path,
) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "cli.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# readme\n", encoding="utf-8")
    (tmp_path / "architecture-boundaries.json").write_text(
        json.dumps(
            {
                "schema": "factory.module-boundaries.v1",
                "defaultDomain": "core",
                "domains": {},
            }
        ),
        encoding="utf-8",
    )
    policy = _policy(tmp_path / "policy.json", cli=10, core=2)
    value = json.loads(policy.read_text(encoding="utf-8"))
    value["accepted_debt"] = {
        "decision_id": "ARCH-RETIRED-1",
        "owner": "reviewer",
        "expires_at": "2099-01-01T00:00:00+00:00",
        "reason": "A previous command-surface regression was accepted while it was active.",
        "codes": ["E_ARCH_CLI_LINES_GROWTH"],
        "metrics": {"cli_lines": 99},
    }
    policy.write_text(json.dumps(value), encoding="utf-8")

    result = evaluate_architecture_health(tmp_path, policy)

    assert result["decision"] == "HEALTHY"
    assert not result["regressions"]
    assert result["accepted_debt"] is None


def test_active_acceptance_with_stale_measurement_still_blocks(
    tmp_path: Path,
) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "cli.py").write_text(
        "\n".join(["pass"] * 6), encoding="utf-8"
    )
    (tmp_path / "README.md").write_text("# readme\n", encoding="utf-8")
    (tmp_path / "architecture-boundaries.json").write_text(
        json.dumps(
            {
                "schema": "factory.module-boundaries.v1",
                "defaultDomain": "core",
                "domains": {},
            }
        ),
        encoding="utf-8",
    )
    policy = _policy(tmp_path / "policy.json", cli=5, core=2)
    value = json.loads(policy.read_text(encoding="utf-8"))
    value["accepted_debt"] = {
        "decision_id": "ARCH-STALE-MEASURE-1",
        "owner": "reviewer",
        "expires_at": "2099-01-01T00:00:00+00:00",
        "reason": "The current CLI growth was reviewed against its measured value.",
        "codes": ["E_ARCH_CLI_LINES_GROWTH"],
        "metrics": {"cli_lines": 5},
    }
    policy.write_text(json.dumps(value), encoding="utf-8")

    result = evaluate_architecture_health(tmp_path, policy)

    assert result["decision"] == "BLOCKED"
    assert "E_ARCH_ACCEPTANCE_INVALID" in {
        item["code"] for item in result["regressions"]
    }


def test_protocol_modules_are_classified_under_their_owned_boundary(
    tmp_path: Path,
) -> None:
    package = tmp_path / "factoryline"
    package.mkdir()
    for name in ("mcp_setup.py", "mcp_mrt.py", "webmcp.py", "ordinary.py"):
        (package / name).write_text("pass\n", encoding="utf-8")
    (tmp_path / "architecture-boundaries.json").write_text(
        json.dumps(
            {
                "schema": "factory.module-boundaries.v1",
                "defaultDomain": "core",
                "domains": {
                    "agent_protocols": ["factoryline/mcp*.py", "factoryline/webmcp.py"]
                },
                "owners": {"agent_protocols": "agent-protocols-maintainers"},
            }
        ),
        encoding="utf-8",
    )

    snapshot = collect_architecture_health(tmp_path)

    assert snapshot["metrics"]["module_domains"] == {"agent_protocols": 3, "core": 1}
    assert snapshot["metrics"]["core_modules"] == 1


def test_repository_classifies_mcp_transport_helpers_as_agent_protocols() -> None:
    root = Path(__file__).resolve().parents[1]
    paths = [
        "factoryline/mcp.py",
        "factoryline/mcp_setup.py",
        "factoryline/mcp_mrt.py",
        "factoryline/mcp_replay.py",
        "factoryline/webmcp.py",
    ]

    _counts, assignments = architecture_health._module_classification(root, paths)

    assert set(assignments.values()) == {"agent_protocols"}


def test_required_documentation_index_blocks_unclassified_markdown(
    tmp_path: Path,
) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "docs").mkdir()
    (tmp_path / "factoryline" / "cli.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# readme\n", encoding="utf-8")
    (tmp_path / "docs" / "guide.md").write_text("# guide\n", encoding="utf-8")
    policy = _policy(tmp_path / "policy.json")
    value = json.loads(policy.read_text(encoding="utf-8"))
    value["documentation"] = {"require_index": True}
    policy.write_text(json.dumps(value), encoding="utf-8")
    (tmp_path / "docs" / "DOCUMENTATION_INDEX.json").write_text(
        json.dumps(
            {
                "schema": "factory.documentation-index.v1",
                "canonical": [
                    {
                        "path": "docs/guide.md",
                        "executable": "factoryline/cli.py",
                    }
                ],
                "coverage": [{"glob": "README.md", "status": "canonical"}],
                "rules": {
                    "canonical_paths_must_exist": True,
                    "canonical_entries_require_executable_or_decision": True,
                },
            }
        ),
        encoding="utf-8",
    )
    result = evaluate_architecture_health(tmp_path, policy)
    assert result["decision"] == "BLOCKED"
    assert any(
        item["code"] == "E_ARCH_DOCUMENTATION_INDEX_INVALID"
        for item in result["regressions"]
    )


def test_required_release_train_validates_channels_and_states(tmp_path: Path) -> None:
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "__init__.py").write_text(
        '__version__ = "1.0.0"\n', encoding="utf-8"
    )
    (tmp_path / "factoryline" / "cli.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## 1.0.0\n", encoding="utf-8"
    )
    (tmp_path / "architecture-boundaries.json").write_text(
        json.dumps(
            {
                "schema": "factory.module-boundaries.v1",
                "defaultDomain": "core",
                "domains": {},
            }
        ),
        encoding="utf-8",
    )
    policy = _policy(tmp_path / "policy.json")
    value = json.loads(policy.read_text(encoding="utf-8"))
    value["release"]["requires_changelog_entry"] = True
    value["release"]["require_train"] = True
    policy.write_text(json.dumps(value), encoding="utf-8")
    (tmp_path / "release-train.json").write_text(
        json.dumps(
            {
                "schema": "factory.release-train.v1",
                "train_id": "test",
                "owner": "reviewer",
                "channels": [
                    {
                        "id": "core",
                        "version_source": "factoryline/__init__.py",
                        "changelog": "CHANGELOG.md",
                        "artifact": "dist/*.whl",
                    }
                ],
                "cadence": {
                    "max_releases_30d": 4,
                    "minimum_days_between_releases": 7,
                    "effective_at": "2026-09-01T00:00:00Z",
                    "exception_requires": "human-release-authority",
                    "requires_changelog_entry": True,
                },
                "publication_states": [
                    "prepared",
                    "verified",
                    "uploaded",
                    "processing",
                    "published",
                    "pending_review",
                    "blocked",
                    "not_configured",
                ],
            }
        ),
        encoding="utf-8",
    )
    result = evaluate_architecture_health(tmp_path, policy)
    assert result["decision"] == "HEALTHY"
    assert result["metrics"]["release_train"] == {
        "status": "valid",
        "channels": 1,
        "cadence": {
            "scope": "per_channel",
            "max_releases_30d": 4,
            "minimum_days_between_releases": 7,
            "effective_at": "2026-09-01T00:00:00Z",
            "exception_requires": "human-release-authority",
            "requires_changelog_entry": True,
        },
    }


def test_release_cadence_projects_a_forward_freeze_without_rewriting_history() -> None:
    now = datetime(2026, 9, 21, tzinfo=timezone.utc)
    releases = [
        ("v0.46.7", datetime(2026, 9, 19, tzinfo=timezone.utc)),
        ("v0.46.6", datetime(2026, 9, 18, tzinfo=timezone.utc)),
        ("v0.46.5", datetime(2026, 9, 14, tzinfo=timezone.utc)),
        ("v0.46.4", datetime(2026, 9, 9, tzinfo=timezone.utc)),
        ("v0.46.3", datetime(2026, 9, 6, tzinfo=timezone.utc)),
    ]
    result = _cadence_projection(releases, now=now)
    assert result["state"] == "rate_limited"
    assert result["admission"] is False
    assert result["latest_tag"] == "v0.46.7"
    assert result["next_eligible_at"] == "2026-10-09T00:00:00.000001Z"

    boundary = _cadence_projection(
        releases,
        now=datetime(2026, 10, 9, tzinfo=timezone.utc),
    )
    assert boundary["admission"] is False
    after_boundary = _cadence_projection(
        releases,
        now=datetime(2026, 10, 9, 0, 0, 0, 1, tzinfo=timezone.utc),
    )
    assert after_boundary["admission"] is True


def test_release_cadence_starts_from_policy_adoption_without_erasing_history() -> None:
    effective = datetime(2026, 9, 21, 15, 1, 54, tzinfo=timezone.utc)
    releases = [
        (f"v0.46.{index}", datetime(2026, 9, index + 1, tzinfo=timezone.utc))
        for index in range(5)
    ]

    result = _cadence_projection(
        releases,
        now=datetime(2026, 9, 24, tzinfo=timezone.utc),
        effective_at=effective,
    )

    assert result["state"] == "no_tags"
    assert result["admission"] is True
    assert result["recent_count"] == 0
    assert result["pre_policy_release_count"] == 5
    assert result["effective_at"] == "2026-09-21T15:01:54Z"

    before_effective = _cadence_projection(
        releases,
        now=datetime(2026, 9, 21, 15, 1, 53, tzinfo=timezone.utc),
        effective_at=effective,
    )
    assert before_effective["state"] == "not_yet_effective"
    assert before_effective["admission"] is False
    assert before_effective["next_eligible_at"] == "2026-09-21T15:01:54Z"


def test_release_cadence_fails_closed_when_policy_and_train_diverge(
    monkeypatch, tmp_path: Path
) -> None:
    (tmp_path / "architecture-policy.json").write_text(
        json.dumps(
            {
                "release": {
                    "max_releases_30d": 5,
                    "minimum_days_between_releases": 7,
                    "exception_requires": "human-release-authority",
                    "requires_changelog_entry": True,
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "release-train.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(
        architecture_health,
        "_tracked_files",
        lambda root: [root / "architecture-policy.json", root / "release-train.json"],
    )
    monkeypatch.setattr(
        architecture_health,
        "_release_train",
        lambda *_args: {
            "status": "valid",
            "cadence": {
                "scope": "per_channel",
                "max_releases_30d": 4,
                "minimum_days_between_releases": 7,
                "exception_requires": "human-release-authority",
                "requires_changelog_entry": True,
            },
        },
    )

    result = release_cadence_status(tmp_path)

    assert result["available"] is False
    assert result["admission"] is False
    assert result["state"] == "release_policy_mismatch"


def test_release_cadence_excludes_only_bound_candidate(tmp_path, monkeypatch):
    from datetime import datetime, timezone
    from types import SimpleNamespace

    cadence = {
        "max_releases_30d": 4,
        "minimum_days_between_releases": 7,
        "effective_at": "2026-09-01T00:00:00Z",
        "exception_requires": "human-release-authority",
        "requires_changelog_entry": True,
    }
    (tmp_path / "architecture-policy.json").write_text(json.dumps({"release": cadence}))
    monkeypatch.setattr(architecture_health, "_tracked_files", lambda root: [])
    monkeypatch.setattr(
        architecture_health,
        "_release_train",
        lambda *args: {"status": "valid", "cadence": cadence},
    )

    def git(argv, **kwargs):
        if "rev-parse" in argv:
            return SimpleNamespace(
                stdout="a" * 40
                if argv[-1] in {"HEAD", "refs/tags/v0.46.9^{commit}"}
                else "b" * 40
            )
        return SimpleNamespace(
            stdout="v0.46.8\t2026-09-10T00:00:00+00:00\nv0.46.9\t2026-09-25T00:00:00+00:00\n"
        )

    monkeypatch.setattr(architecture_health.subprocess, "run", git)
    now = datetime(2026, 9, 25, 12, tzinfo=timezone.utc)
    assert not release_cadence_status(tmp_path, now)["admission"]
    result = release_cadence_status(tmp_path, now, candidate_tag="v0.46.9")
    assert result["admission"]
    assert result["recent_count"] == 1
    assert result["excluded_candidate_tag"] == "v0.46.9"
    with pytest.raises(ValueError, match="checked-out commit"):
        release_cadence_status(tmp_path, now, candidate_tag="v0.46.8")
    with pytest.raises(ValueError, match="vMAJOR"):
        release_cadence_status(tmp_path, now, candidate_tag="--all")


def test_editor_cadence_is_measured_from_its_own_tags(tmp_path, monkeypatch):
    from datetime import datetime, timezone
    from types import SimpleNamespace

    cadence = {
        "max_releases_30d": 4,
        "minimum_days_between_releases": 7,
        "effective_at": "2026-09-01T00:00:00Z",
        "exception_requires": "human-release-authority",
        "requires_changelog_entry": True,
    }
    (tmp_path / "architecture-policy.json").write_text(json.dumps({"release": cadence}))
    monkeypatch.setattr(architecture_health, "_tracked_files", lambda root: [])
    monkeypatch.setattr(
        architecture_health,
        "_release_train",
        lambda *args: {"status": "valid", "cadence": cadence},
    )

    def git(argv, **kwargs):
        if "refs/tags/vscode-v*" in argv:
            return SimpleNamespace(stdout="")
        if "refs/tags/jetbrains-v*" in argv:
            return SimpleNamespace(
                stdout="jetbrains-v0.9.6\t2026-09-10T00:00:00+00:00\n"
            )
        return SimpleNamespace(stdout="v0.46.9\t2026-09-26T00:00:00+00:00\n")

    monkeypatch.setattr(architecture_health.subprocess, "run", git)
    now = datetime(2026, 9, 28, tzinfo=timezone.utc)
    assert not release_cadence_status(tmp_path, now)["admission"]
    assert release_cadence_status(tmp_path, now, channel="vscode")["admission"]
    assert release_cadence_status(tmp_path, now, channel="jetbrains")["admission"]


def test_cadence_selects_exact_channel_tags_and_keeps_version_suffixes(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace

    cadence = {
        "scope": "per_channel",
        "max_releases_30d": 4,
        "minimum_days_between_releases": 7,
        "effective_at": "2026-09-21T15:01:54Z",
        "exception_requires": "human-release-authority",
        "requires_changelog_entry": True,
    }
    (tmp_path / "architecture-policy.json").write_text(json.dumps({"release": cadence}))
    monkeypatch.setattr(architecture_health, "_tracked_files", lambda root: [])
    monkeypatch.setattr(
        architecture_health,
        "_release_train",
        lambda *args: {"status": "valid", "cadence": cadence},
    )

    core_tags = (
        "v0.46.4+openvsxfix\t2026-09-15T00:00:00+00:00\n"
        "v0.46.9\t2026-09-26T05:53:51+00:00\n"
        "vscode-v1.0.2\t2026-09-30T17:42:41+00:00\n"
    )
    vscode_tags = "vscode-v1.0.2\t2026-09-30T17:42:41+00:00\n"
    jetbrains_tags = "jetbrains-v1.0.2\t2026-09-30T17:42:41+00:00\n"

    def git(argv, **kwargs):
        if "refs/tags/vscode-v*" in argv:
            return SimpleNamespace(stdout=vscode_tags)
        if "refs/tags/jetbrains-v*" in argv:
            return SimpleNamespace(stdout=jetbrains_tags)
        return SimpleNamespace(stdout=core_tags)

    monkeypatch.setattr(architecture_health.subprocess, "run", git)
    now = datetime(2026, 9, 30, 18, tzinfo=timezone.utc)

    core = release_cadence_status(tmp_path, now)
    vscode = release_cadence_status(tmp_path, now, channel="vscode")
    jetbrains = release_cadence_status(tmp_path, now, channel="jetbrains")

    assert core["latest_tag"] == "v0.46.9"
    assert core["pre_policy_release_count"] == 1
    assert core["recent_count"] == 1
    assert core["next_eligible_at"] == "2026-10-03T05:53:51Z"
    assert vscode["latest_tag"] == "vscode-v1.0.2"
    assert jetbrains["latest_tag"] == "jetbrains-v1.0.2"


def test_architecture_guard_recognizes_repo_and_rejects_policy_drift():
    root = Path(__file__).resolve().parents[1]
    policy = json.loads((root / "architecture-policy.json").read_text())
    guard = policy["file_size_guard"]

    assert is_code_factory_root(root)
    assert file_size_guard_is_pinned(guard)
    assert default_policy_guard_is_pinned(root)

    existing_caps = {
        "factoryline/architecture_health.py": (1414, 50993),
        "factoryline/audit_taxonomy.py": (814, 49071),
        "factoryline/audit_trace.py": (709, 24995),
        "factoryline/benchmark_lab.py": (521, 20093),
        "factoryline/cli.py": (4932, 182806),
        "factoryline/github_account_overview.py": (821, 27663),
        "factoryline/graph_ops.py": (5842, 220566),
        "factoryline/junie_review.py": (1879, 81706),
        "factoryline/junie_taxonomy.py": (910, 38638),
        "factoryline/mcp.py": (4556, 196619),
    }
    assert {
        path: (guard["files"][path]["max_lines"], guard["files"][path]["max_bytes"])
        for path in existing_caps
    } == existing_caps
    assert {
        path: (guard["files"][path]["max_lines"], guard["files"][path]["max_bytes"])
        for path in guard["required_paths"]
        if path.startswith("factoryline/deep_audit")
    } == {
        "factoryline/deep_audit.py": (6000, 240000),
        "factoryline/deep_audit_attestation.py": (6000, 240000),
        "factoryline/deep_audit_contract.py": (6000, 240000),
        "factoryline/deep_audit_io.py": (2000, 80000),
        "factoryline/deep_audit_loop.py": (6000, 240000),
        "factoryline/deep_audit_sarif.py": (6000, 240000),
    }

    changed = json.loads(json.dumps(guard))
    first_file = next(iter(changed["files"].values()))
    first_file["max_lines"] += 1
    assert not file_size_guard_is_pinned(changed)


def test_large_module_coverage_gaps_detects_unpinned_production_and_respects_inventory(
    tmp_path,
):
    from factoryline.architecture_guard import (
        large_module_coverage_gaps,
        SIZE_COVERAGE_MAX_LINES,
    )

    production = tmp_path / "factoryline" / "large.py"
    production.parent.mkdir()
    production.write_bytes(b"# line\r\n" * (SIZE_COVERAGE_MAX_LINES + 1))
    test_file = tmp_path / "tests" / "large.py"
    test_file.parent.mkdir()
    test_file.write_bytes(production.read_bytes())
    gaps = large_module_coverage_gaps(tmp_path, [production, test_file], set())
    assert gaps == [
        {
            "path": "factoryline/large.py",
            "lines": SIZE_COVERAGE_MAX_LINES + 1,
            "bytes": len(b"# line\n") * (SIZE_COVERAGE_MAX_LINES + 1),
        }
    ]
    assert (
        large_module_coverage_gaps(tmp_path, [production], {"factoryline/large.py"})
        == []
    )


def test_large_module_coverage_gaps_fails_closed_for_missing_or_outside_production(
    tmp_path,
):
    from factoryline.architecture_guard import large_module_coverage_gaps

    missing = tmp_path / "factoryline" / "missing.py"
    outside = tmp_path.parent / "factoryline" / "outside.py"
    gaps = large_module_coverage_gaps(tmp_path, [missing, outside], set())
    assert gaps[0] == {"path": "factoryline/missing.py", "error": "unreadable"}
    assert gaps[1]["error"] == "outside_root"


def test_scanner_and_capture_file_limits_are_pinned_before_growth():
    import json
    from factoryline.architecture_guard import file_size_guard_is_pinned

    policy = json.loads(
        (Path(__file__).resolve().parents[1] / "architecture-policy.json").read_text()
    )["file_size_guard"]
    expected = {
        "factoryline/review_integrity.py": (5000, 180000),
        "factoryline/runtime_audit_runner.py": (1300, 53000),
        "factoryline/runtime_audit_common.py": (2000, 76000),
        "factoryline/change_review.py": (1400, 56000),
        "factoryline/review_audits.py": (5997, 225000),
    }
    for name, (lines, size) in expected.items():
        assert name in policy["required_paths"]
        assert policy["files"][name]["max_lines"] == lines
        assert policy["files"][name]["max_bytes"] == size
    assert file_size_guard_is_pinned(policy)
    policy["files"]["factoryline/runtime_audit_runner.py"]["max_lines"] += 1
    assert not file_size_guard_is_pinned(policy)


def test_trace_and_jev_file_limits_are_pinned_before_growth():
    root = Path(__file__).resolve().parents[1]
    guard = json.loads((root / "architecture-policy.json").read_text())[
        "file_size_guard"
    ]
    caps = {
        "factoryline/analysis_evidence.py": (2000, 72000),
        "factoryline/jev_classifier.py": (1300, 51000),
        "factoryline/operations.py": (1300, 46000),
        "scripts/evaluate_jev.mjs": (1100, 63000),
        "scripts/evaluate_jev.test.mjs": (1100, 65000),
    }
    assert file_size_guard_is_pinned(guard)
    for name, expected in caps.items():
        budget = guard["files"][name]
        assert (budget["max_lines"], budget["max_bytes"]) == expected
        text = (root / name).read_text(encoding="utf-8")
        assert len(text.splitlines()) <= expected[0]
        assert len(text.encode("utf-8")) <= expected[1]
        drift = json.loads(json.dumps(guard))
        drift["files"][name]["max_lines"] += 1
        assert not file_size_guard_is_pinned(drift)


def test_log_flow_reader_has_predeclared_pinned_small_module_budget():
    root = Path(__file__).resolve().parents[1]
    policy = json.loads((root / "architecture-policy.json").read_text())
    guard = policy["file_size_guard"]
    name = "factoryline/audit_log_flow.py"
    assert policy["budgets"]["max_python_files"] == 476
    assert name in guard["required_paths"]
    budget = guard["files"][name]
    assert (budget["max_lines"], budget["max_bytes"]) == (400, 18000)
    assert file_size_guard_is_pinned(guard)
    text = (root / name).read_text(encoding="utf-8")
    assert len(text.splitlines()) <= 400
    assert len(text.encode()) <= 18000
    drift = json.loads(json.dumps(guard))
    drift["files"][name]["max_lines"] += 1
    assert not file_size_guard_is_pinned(drift)
    guard["required_paths"].remove(name)
    guard["files"].pop(name)
    assert not file_size_guard_is_pinned(guard)


@pytest.mark.parametrize("count, blocked", [(133, False), (134, True)])
def test_core_module_limit_includes_133_and_rejects_134(count, blocked):
    root = Path(__file__).resolve().parents[1]
    policy = json.loads((root / "architecture-policy.json").read_text())
    metrics = {"core_modules": count, "markdown_python_ratio": 1.0}
    findings = architecture_health._budget_regressions(metrics, policy["budgets"])
    assert [item["code"] for item in findings] == (
        ["E_ARCH_CORE_MODULES_GROWTH"] if blocked else []
    )


def test_implementation_audit_budget_uses_owner_approved_inventory_ceilings():
    root = Path(__file__).resolve().parents[1]
    policy = json.loads((root / "architecture-policy.json").read_text())
    guard = policy["file_size_guard"]
    name = "factoryline/implementation_audit.py"
    assert policy["budgets"]["max_python_files"] == 476
    assert policy["budgets"]["max_core_modules"] == 133
    assert name in guard["required_paths"]
    assert (guard["files"][name]["max_lines"], guard["files"][name]["max_bytes"]) == (
        800,
        32000,
    )
    assert file_size_guard_is_pinned(guard)
    module = (root / name).read_text(encoding="utf-8")
    assert len(module.splitlines()) <= 800
    assert len(module.encode("utf-8")) <= 32000
    drift = json.loads(json.dumps(guard))
    drift["files"][name]["max_bytes"] += 1
    assert not file_size_guard_is_pinned(drift)
    drift = json.loads(json.dumps(guard))
    drift["required_paths"].remove(name)
    drift["files"].pop(name)
    assert not file_size_guard_is_pinned(drift)


def test_import_coupling_oversized_guard_changelog_and_precommit_hooks(tmp_path):
    import yaml
    from factoryline.architecture_guard import (
        find_oversized_tracked_files,
        measure_import_coupling,
    )
    from factoryline.release_candidate import verify_changelog_prs_in_commit

    root = Path(__file__).resolve().parents[1]
    hooks = yaml.safe_load(
        (root / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    )
    assert {h["id"] for h in hooks} >= {
        "code-factory-scan",
        "code-factory-janitor",
        "code-factory-first-proof",
        "code-factory-check",
    }

    report = {}
    coupling = measure_import_coupling(root / "factoryline", report=report)
    # A regression from D to F must not look like an improvement.
    assert report["counts"]["D"] + report["counts"]["F"] <= 60
    assert coupling["module_count"] > 100
    assert 0 < coupling["function_local_imports"] <= 3033
    assert 1 <= coupling["largest_import_cycle"] <= 25

    big = tmp_path / "scratch.json"
    big.write_bytes(b"x" * 6_000_000)
    assert (
        find_oversized_tracked_files(tmp_path, [big], max_bytes=5_000_000)[0]["path"]
        == "scratch.json"
    )
    img = tmp_path / "shot.png"
    img.write_bytes(b"x" * 6_000_000)
    assert find_oversized_tracked_files(tmp_path, [img], max_bytes=5_000_000) == []

    cl_res = verify_changelog_prs_in_commit(root, "0.52.6", "HEAD")
    assert cl_res["version"] == "0.52.6"
    assert cl_res["referenced_prs"]


def test_coupling_includes_subpackages_and_keys_cache_by_import_context(tmp_path):
    package = tmp_path / "pkg"
    for part in ("left", "right"):
        folder = package / part
        folder.mkdir(parents=True)
        (folder / "__init__.py").write_text("from . import worker\n")
        (folder / "worker.py").write_text("def f():\n    from . import local\n")
    (package / "left/generated.py").mkdir()  # A suffix alone does not make a module.
    (package / "left/local.py").write_text("from .. import api\n")
    (package / "right/local.py").write_text("import pkg.right.worker\n")
    (package / "api.py").write_text("from pkg.left.worker import f\n")
    report = {}
    stats = architecture_guard.measure_import_coupling(package, report=report)
    assert stats == {
        "module_count": 7,
        "largest_import_cycle": 3,
        "function_local_imports": 2,
    }
    assert report["modules"]["left.worker"]["cycle_size"] == 3
    assert report["modules"]["right.worker"]["cycle_size"] == 2
    assert architecture_guard.measure_import_coupling(package) == stats


def test_coupling_counts_nested_import_statements_once_and_detects_alias_edges(
    tmp_path,
):
    package = tmp_path / "pkg"
    package.mkdir()
    (package / "a.py").write_text(
        "async def outer():\n"
        "    def inner():\n"
        "        try:\n"
        "            import pkg.b.child as child, os\n"
        "        except ImportError:\n"
        "            from . import b as fallback\n"
        "        finally:\n"
        "            import unrelated\n"
        "    match 0:\n"
        "        case 0: from pkg import b\n"
    )
    (package / "b.py").write_text("from pkg import c as sibling\n")
    (package / "c.py").write_text("from . import a\n")
    assert architecture_guard.measure_import_coupling(package) == {
        "module_count": 3,
        "largest_import_cycle": 3,
        "function_local_imports": 4,
    }
    (package / "a.py").write_text("import pkg.b.child as child\n")
    assert (
        architecture_guard.measure_import_coupling(package)["largest_import_cycle"] == 3
    )
    (package / "a.py").write_text("from ..b import unrelated\nimport pkg2.b\n")
    assert (
        architecture_guard.measure_import_coupling(package)["largest_import_cycle"] == 1
    )


_WRAPPER = "from importlib import import_module\ndef _late(name):\n    return import_module(f'pkg.{name}')\n"
_IMPORTER = "from importlib import import_module\n"


@pytest.mark.parametrize(
    ("body", "helper", "cycle"),
    [
        # Entry-only code never runs on import; its import-time branches do.
        ("if __name__ == '__main__':\n    from . import a\n", "", 1),
        ("if '__main__' == __name__:\n    import pkg.a\n", "", 1),
        ("if __name__ != '__main__':\n    from . import a\n", "", 2),
        ("if __name__ == '__main__':\n    pass\nelse:\n    from . import a\n", "", 2),
        # Literal dynamic imports, however the importer is reached or called.
        ("import importlib\nX = importlib.import_module('pkg.a')\n", "", 2),
        (
            "import importlib\nX = importlib.import_module('.a', package=__package__)\n",
            "",
            2,
        ),
        (
            "from importlib import import_module\nX = import_module('.a', __package__)\n",
            "",
            2,
        ),
        ("from importlib import import_module as load\nX = load('pkg.a')\n", "", 2),
        ("import importlib\nX = importlib.import_module(name='pkg.a')\n", "", 2),
        ("import importlib as il\nload = il.import_module\nX = load('pkg.a')\n", "", 2),
        ("def f():\n    return __import__('pkg.a', fromlist=['x'])\n", "", 2),
        # Not imports of this package.
        ("import importlib\nX = importlib.import_module('pkg2.a')\n", "", 1),
        (
            "from importlib import import_module\nX = import_module('.a', 'other')\n",
            "",
            1,
        ),
        (
            "from importlib import import_module\ndef f(n):\n    return import_module(n)\n",
            "",
            1,
        ),
        (
            "def import_module(name):\n    return name\nX = import_module('pkg.a')\n",
            "",
            1,
        ),
        (
            "import importlib\nimport_module = print\nX = import_module('pkg.a')\n",
            "",
            1,
        ),
        (
            "from importlib import import_module\n"
            "if __name__ == '__main__':\n"
            "    import_module('pkg.a')\n",
            "",
            1,
        ),
        # Both branches of != : its body runs on import, its else only as a program.
        ("if __name__ != '__main__':\n    pass\nelse:\n    from . import a\n", "", 1),
        ("if __name__ != '__main__':\n    import pkg.a\nelse:\n    pass\n", "", 2),
        # A literal package= counts only when it names this package.
        ("import importlib\nX = importlib.import_module('.a', package='pkg')\n", "", 2),
        (
            "import importlib\nX = importlib.import_module('.a', package='pkg2')\n",
            "",
            1,
        ),
        # Names resolve lexically: shadowing is per scope, not per module.
        (
            "from importlib import import_module as load\ndef f(load):\n    return load('pkg.a')\n",
            "",
            1,
        ),
        ("import importlib as il\nil = object()\nil.import_module('pkg.a')\n", "", 1),
        (
            "from importlib import import_module as load\n"
            "def f():\n    return load('pkg.a')\n"
            "def g():\n    load = 1\n",
            "",
            2,
        ),
        (
            "def f():\n    from importlib import import_module as go\n    return go('pkg.a')\n",
            "",
            2,
        ),
        ("from other import import_module\nimport_module('pkg.a')\n", "", 1),
        (
            "import importlib\nX = [importlib for importlib in ()]\nimportlib.import_module('pkg.a')\n",
            "",
            2,
        ),
        (
            "import importlib\ndef f(importlib):\n    return [importlib.import_module('pkg.a') for _ in ()]\n",
            "",
            1,
        ),
        ("import importlib.util\nX = importlib.import_module('pkg.a')\n", "", 2),
        (
            "import importlib\nclass C:\n    importlib = None\n    def m(self):\n        return importlib.import_module('pkg.a')\n",
            "",
            2,
        ),
        (
            "load = None\ndef f():\n    global load\n    from importlib import import_module as load\nload('pkg.a')\n",
            "",
            1,
        ),
        # Helpers that wrap a dynamic import count where they are bound.
        (_WRAPPER + "X = _late('a')\n", "", 2),
        ("from .c import _late\nX = _late('a')\n", _WRAPPER, 2),
        ("from . import c\nX = c._late('a')\n", _WRAPPER, 2),
        ("def _late(name):\n    return name\nX = _late('a')\n", _WRAPPER, 1),
        (
            "def outer():\n    "
            + _WRAPPER.replace("\n", "\n    ")
            + "return _late\nX = outer()('a')\n",
            "",
            1,
        ),
        (
            "from .c import other\nX = other('a')\n",
            _WRAPPER + "def other(n):\n    return n\n",
            1,
        ),
        # An unaliased dotted import binds the package root on both scan paths.
        ("import pkg.c\nX = pkg.c._late('a')\n", _WRAPPER, 2),
        ("import pkg.c\ndef f():\n    return pkg.c._late('a')\n", _WRAPPER, 2),
        ("import pkg.c as w\nX = w._late('a')\n", _WRAPPER, 2),
        ("import pkg\nimport pkg.c\nX = pkg.c._late('a')\n", _WRAPPER, 2),
        (_IMPORTER + "import pkg.c\nX = pkg.c._late('a')\n", _WRAPPER, 2),
        (_IMPORTER + "import pkg.c as w\nX = w._late('a')\n", _WRAPPER, 2),
        # Parenthesised, spaced and rebound module references reach the wrapper.
        ("import pkg.c\nX = (pkg.c._late)('a')\n", _WRAPPER, 2),
        ("from . import c as w\nX = (w._late)('a')\n", _WRAPPER, 2),
        ("from . import c\nX = c ._late('a')\n", _WRAPPER, 2),
        ("from . import c\nm = c\nX = m._late('a')\n", _WRAPPER, 2),
        ("import pkg.c\nm = pkg.c\nX = m._late('a')\n", _WRAPPER, 2),
        ("from . import c\nm = c\nm = None\nX = m._late('a')\n", _WRAPPER, 1),
        # One statement binds left to right; a nested import keeps its own scope.
        ("import pkg.c, os as pkg\nX = pkg.c._late('a')\n", _WRAPPER, 1),
        ("import os as pkg, pkg.c\nX = pkg.c._late('a')\n", _WRAPPER, 2),
        ("from . import c as w, x as w\nX = w._late('a')\n", _WRAPPER, 1),
        ("from . import x as w, c as w\nX = w._late('a')\n", _WRAPPER, 2),
        (
            "import pkg.c\ndef f():\n    import pkg.d as pkg\nX = pkg.c._late('a')\n",
            _WRAPPER,
            2,
        ),
        (
            "import pkg.c\ndef f():\n    import pkg.d as pkg\n    return pkg.c._late('a')\n",
            _WRAPPER,
            1,
        ),
        # Shadowing the root name, or an unrelated function, adds no edge.
        ("import pkg.c\npkg = None\nX = pkg.c._late('a')\n", _WRAPPER, 1),
        ("import pkg.c\ndef f(pkg):\n    return pkg.c._late('a')\n", _WRAPPER, 1),
        (_IMPORTER + "import pkg.c\npkg = None\nX = pkg.c._late('a')\n", _WRAPPER, 1),
        (
            "import pkg.c\nX = pkg.c.other('a')\n",
            _WRAPPER + "def other(n):\n    return n\n",
            1,
        ),
    ],
)
def test_coupling_counts_dynamic_imports_and_wrappers_but_not_entry_code(
    tmp_path, body, helper, cycle
):
    package = tmp_path / "pkg"
    package.mkdir()
    (package / "a.py").write_text("from . import b\n")
    (package / "b.py").write_text(body)
    if helper:
        (package / "c.py").write_text(helper)
    measured = architecture_guard.measure_import_coupling(package)
    assert measured["largest_import_cycle"] == cycle


@pytest.mark.parametrize(
    ("body", "cycle"),
    [
        ("from . import _late\nX = _late('a')\n", 2),
        ("import pkg\nX = pkg._late('a')\n", 2),
        ("from pkg import _late\nX = _late('a')\n", 2),
        ("from . import _late\n_late = None\nX = _late('a')\n", 1),
    ],
)
def test_coupling_counts_wrappers_in_the_package_initializer(tmp_path, body, cycle):
    package = tmp_path / "pkg"
    package.mkdir()
    (package / "__init__.py").write_text(_WRAPPER)
    (package / "a.py").write_text("from . import b\n")
    (package / "b.py").write_text(body)
    measured = architecture_guard.measure_import_coupling(package)
    assert measured["largest_import_cycle"] == cycle


@pytest.mark.parametrize(("helper", "cycle"), [(_WRAPPER, 2), ("", 1)])
def test_alias_chains_resolve_each_name_once_per_depth(
    tmp_path, monkeypatch, helper, cycle
):
    chain = "".join(
        f"{target} = {source}\n" * 8 for source, target in zip("spqrt", "pqrtu")
    )
    package = tmp_path / "pkg"
    package.mkdir()
    (package / "a.py").write_text("from . import b\n")
    (package / "b.py").write_text(f"from . import c as s\n{chain}X = u._late('a')\n")
    (package / "c.py").write_text(helper)
    calls = []
    meaning = architecture_guard._meaning

    def counted(*args):
        calls.append(args)
        return meaning(*args)

    monkeypatch.setattr(architecture_guard, "_meaning", counted)
    source = (package / "b.py").read_bytes()
    architecture_guard._parse_module_imports(source, package / "b.py", "pkg")
    assert len(calls) < 200  # 8 bindings per name over 5 links, not 8 ** 5
    monkeypatch.setattr(architecture_guard, "_meaning", meaning)
    measured = architecture_guard.measure_import_coupling(package)
    assert measured["largest_import_cycle"] == cycle


def test_module_comparison_blocks_grade_trades_and_new_debt(tmp_path):
    base = tmp_path / "old" / "demo"
    new = tmp_path / "new" / "demo"
    for root in (base, new):
        root.mkdir(parents=True)
        for name in ("first", "second"):
            large = (name == "first") == (root == base)
            (root / f"{name}.py").write_bytes(b"#\n" * (1000 + large))
    current = {}
    architecture_guard.measure_import_coupling(new, report=current)
    assert architecture_guard.module_regressions(new, current) == []
    assert architecture_guard.module_regressions(base, current) == [
        "second.lines A -> B (1000 -> 1001)"
    ]
    (new / "extra.py").write_bytes(b"#\n" * 4001)
    architecture_guard.measure_import_coupling(new, report=current)
    assert "extra introduced at grade D" in architecture_guard.module_regressions(
        base, current
    )
    with pytest.raises(ValueError, match="both package"):
        architecture_guard.module_regressions(tmp_path / "absent", current)


def test_module_regressions_ratchets_cycle_size_even_within_one_grade(tmp_path):
    base, new = tmp_path / "base", tmp_path / "new"
    for root, size in ((base, 2), (new, 3)):
        root.mkdir()
        for i in range(size):
            (root / f"m{i}.py").write_text(
                f"from . import m{(i + 1) % size}\n", encoding="utf-8"
            )
    current = {}
    architecture_guard.measure_import_coupling(new, report=current)
    assert architecture_guard.module_regressions(base, current) == [
        "m0.cycle_size B -> B (2 -> 3)",
        "m1.cycle_size B -> B (2 -> 3)",
    ]
    architecture_guard.measure_import_coupling(base, report=current)
    assert architecture_guard.module_regressions(new, current) == []


def test_function_local_imports_cannot_grow(tmp_path):
    base, new = tmp_path / "old", tmp_path / "new"
    for root, count in ((base, 1), (new, 2)):
        root.mkdir()
        body = "def run():\n" + "    import os\n" * count
        (root / "m.py").write_text(body, encoding="utf-8")
    current = {}
    architecture_guard.measure_import_coupling(new, report=current)
    assert architecture_guard.module_regressions(new, current) == []
    assert architecture_guard.module_regressions(base, current) == [
        "function-local imports grew 1 -> 2"
    ]
    policy = Path(__file__).resolve().parents[1] / "architecture-policy.json"
    budgets = json.loads(policy.read_bytes())["budgets"]
    limit = budgets["max_function_local_imports"]
    assert limit == 3033
    for value, codes in (
        (limit, []),
        (limit + 1, ["E_ARCH_FUNCTION_LOCAL_IMPORTS_GROWTH"]),
    ):
        reasons = architecture_health._budget_regressions(
            {"function_local_imports": value, "markdown_python_ratio": 0}, budgets
        )
        assert [item["code"] for item in reasons] == codes


def test_coupling_refuses_unparseable_input(tmp_path):
    (tmp_path / "broken.py").write_text("def broken(:\n")
    with pytest.raises(ValueError, match="broken.py"):
        architecture_guard.measure_import_coupling(tmp_path)


def test_import_cache_tracks_exact_content_and_live_membership(tmp_path, monkeypatch):
    import os
    from collections import OrderedDict
    from unittest.mock import Mock

    guard = architecture_guard
    parse = Mock(wraps=guard._parse_module_imports)
    monkeypatch.setattr(guard, "_parse_module_imports", parse)
    monkeypatch.setattr(guard, "_IMPORT_CACHE", OrderedDict())
    root = tmp_path / "demo"
    root.mkdir()
    a = root / "a.py"
    b = root / "b.py"
    a.write_bytes(b"import demo.b\n")
    b.write_bytes(b"from . import a\n")
    stamp = a.stat()
    expected = guard.measure_import_coupling(root)
    assert expected["largest_import_cycle"] == 2
    assert guard.measure_import_coupling(root) == expected
    assert parse.call_count == 2

    a.write_bytes(b"import demo.c\n")
    os.utime(a, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert guard.measure_import_coupling(root)["largest_import_cycle"] == 1
    b.rename(root / "c.py")
    assert guard.measure_import_coupling(root) == expected
    assert parse.call_count == 3
    renamed = root.rename(tmp_path / "other")
    assert guard.measure_import_coupling(renamed)["largest_import_cycle"] == 1
    assert parse.call_count == 5

    broken = renamed / "a.py"
    for source, error in [(b"import (", ValueError), (b"\xff", UnicodeDecodeError)]:
        broken.write_bytes(source)
        with pytest.raises(error):
            guard.measure_import_coupling(renamed)
    broken.write_bytes(b"import other.c\n")
    assert guard.measure_import_coupling(renamed) == expected


def test_import_cache_is_bounded_under_parallel_reads(tmp_path, monkeypatch):
    from collections import OrderedDict
    from concurrent.futures import ThreadPoolExecutor

    guard = architecture_guard
    monkeypatch.setattr(guard, "_IMPORT_CACHE_LIMIT", 2)
    monkeypatch.setattr(guard, "_IMPORT_CACHE", OrderedDict())
    paths = [tmp_path / f"m{i}.py" for i in range(8)]
    for path in paths:
        path.write_text(f"def f(): from . import {path.stem}\n")
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(
            pool.map(lambda p: guard._module_imports_and_locals(p, "demo"), paths * 4)
        )
    assert results == [(frozenset({p.stem}), 1) for p in paths] * 4
    assert len(guard._IMPORT_CACHE) == 2


def test_legacy_native_provenance_names_remain_discoverable():
    from factoryline import provenance, source_provenance

    exported = {name for name in vars(source_provenance) if not name.startswith("_")}
    assert exported <= set(dir(provenance))
    assert exported <= set(provenance.__all__)
    assert provenance.NativeOraclePayload is source_provenance.NativeOraclePayload


def test_modularity_grades_cycle_boundaries_and_incomplete_package(tmp_path):
    report = {}
    architecture_guard.measure_import_coupling(tmp_path, report=report)
    assert report["grade"] == "INCOMPLETE"
    (tmp_path / "a.py").write_text("def run():\n    from . import b\n")
    (tmp_path / "b.py").write_text("from . import a")
    (tmp_path / "c.py").write_text("#\n" * 2001)
    architecture_guard.measure_import_coupling(tmp_path, report=report)
    rows = report["modules"]
    assert rows["a"]["grade"] == rows["b"]["grade"] == "B"
    assert rows["a"]["cycle_size"] == 2 and rows["a"]["local_imports"] == 1
    assert rows["b"]["fan_in"] == rows["a"]["fan_out"] == 1
    assert rows["c"]["drivers"] == ["lines"]
    assert report["grade"] == "C" and report["counts"]["C"] == 1
    policy = json.loads(
        (Path(__file__).resolve().parents[1] / "architecture-policy.json").read_bytes()
    )
    assert policy["budgets"]["max_import_cycle"] == 25
    for name, bounds in report["limits"].items():
        for grade, bound in bounds.items():
            sample = dict(lines=1, cycle_size=1, fan_out=0)
            sample[name] = bound
            assert architecture_guard._dimension_grades(sample)[name] == grade
            sample[name] += 1
            assert architecture_guard._dimension_grades(sample)[name] > grade
    for size, grade in [(1, "A"), (5, "B"), (25, "C"), (40, "D"), (41, "F")]:
        assert (
            architecture_guard._dimension_grades(
                dict(lines=1, cycle_size=size, fan_out=0)
            )["cycle_size"]
            == grade
        )
        reasons = architecture_health._budget_regressions(
            {"largest_import_cycle": size, "markdown_python_ratio": 0},
            policy["budgets"],
        )
        assert bool(reasons) == (size > 25)


@pytest.mark.parametrize(
    "size, blocked", [(25, False), (26, True), (40, True), (41, True)]
)
def test_local_import_ring_respects_cycle_limit(tmp_path, size, blocked):
    for i in range(size):
        (tmp_path / f"m{i}.py").write_text(
            f"def run():\n    from . import m{(i + 1) % size}\n", encoding="utf-8"
        )
    policy = Path(__file__).resolve().parents[1] / "architecture-policy.json"
    metrics = architecture_guard.measure_import_coupling(tmp_path)
    assert metrics["largest_import_cycle"] == metrics["function_local_imports"] == size
    reasons = architecture_health._budget_regressions(
        {**metrics, "markdown_python_ratio": 0},
        json.loads(policy.read_bytes())["budgets"],
    )
    expected = [("E_ARCH_LARGEST_IMPORT_CYCLE_GROWTH", True)] if blocked else []
    assert [(item["code"], item["blocking"]) for item in reasons] == expected


def test_read_only_evidence_does_not_import_its_executors():
    """Catch reverse edges even when they move inside a function."""
    from factoryline.architecture_guard import _parse_module_imports

    root = Path(__file__).resolve().parents[1] / "factoryline"
    excluded = {
        "analysis_evidence": {"audit_trace", "graph_ops"},
        "operations": {"benchmark_lab"},
        "senior_assurance": {"benchmark_lab", "deep_audit_io"},
        "run_metrics": {"review_audits", "benchmark_lab", "deep_audit_io"},
        "ops_telemetry": {"run_metrics"},
        "telemetry": {"ops_telemetry", "run_metrics"},
        "runtime_audit_common": {"deep_audit_io", "senior_assurance"},
        "review_integrity": {"change_review", "graph_ops"},
        "review_audits": {"audit_rule_search", "jev_classifier"},
        "context_efficiency": {"audit_rule_search", "jev_classifier"},
        "audit_action_refs": {"mission_control_status"},
        "runtime_audit_runner": {"pytest_readiness"},
        "deep_audit_contract": {"deep_audit_attestation", "deep_audit"},
        "intake_parameters": {"product_missions"},
        "intake_grill": {"product_missions", "intent_quality"},
        "prd_grill": {"intent_quality", "review_audits", "intake_grill"},
        "counterexample": {"intent_quality"},
        "reality_check": {"intent_quality"},
        "gauntlet": {"intent_quality"},
        "intent_ledger": {"intent_quality"},
        "verification": {"assembly"},
        "release_contract": {"cli_ops"},
        "e2e_proof": {"cli_ops", "adoption", "repo_scan_lanes"},
    }
    for name, forbidden in excluded.items():
        path = root / f"{name}.py"
        edges, _ = _parse_module_imports(path.read_bytes(), path, "factoryline")
        assert edges and not edges.intersection(forbidden), (name, edges & forbidden)


@pytest.mark.parametrize("limit,description", [(1, "AT LIMIT"), (2, "WITHIN LIMITS")])
def test_architecture_summary_separates_grade_from_limits(
    tmp_path, capsys, limit, description
):
    package = tmp_path / "factoryline"
    package.mkdir()
    (package / "tiny.py").write_text("value = 1\n", encoding="utf-8")
    _policy(tmp_path / "architecture-policy.json", core=limit)
    (tmp_path / "architecture-boundaries.json").write_text(
        json.dumps(
            {
                "schema": "factory.module-boundaries.v1",
                "defaultDomain": "core",
                "domains": {"tools": ["factoryline/tool_*.py"]},
                "owners": {"tools": "tools-team"},
                "experimental": [],
            }
        ),
        encoding="utf-8",
    )
    argv = ["architecture", "health", "--root", str(tmp_path), "--strict"]
    assert main(argv) == 0
    headline = capsys.readouterr().out.splitlines()[0]
    assert f"Budget decision {description}" in headline
    assert "Package grade" in headline and "HEALTHY" not in headline
    assert main([*argv, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "HEALTHY"


def test_architecture_summary_and_d_share_budget(tmp_path, capsys):
    package = tmp_path / "factoryline"
    package.mkdir()
    (package / "large.py").write_text("# line\n" * 4001, encoding="utf-8")
    path = _policy(tmp_path / "architecture-policy.json")
    policy = json.loads(path.read_bytes())
    policy["budgets"].update(max_d_module_ratio=0.142, max_core_modules=1)
    path.write_text(json.dumps(policy), encoding="utf-8")
    argv = ["architecture", "health", "--root", str(tmp_path), "--strict"]
    assert main(argv) == 1
    text = capsys.readouterr().out
    assert "Budget decision BLOCKED" in text and "Package grade D" in text
    assert "A 0  B 0  C 0  D 1  F 0" in text and "large  lines=4001" in text
    assert "core_modules  1/1  AT LIMIT" in text
    assert main([*argv, "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["metrics"]["d_module_ratio"] == 1
    assert "max_core_modules" in report["metrics"]["at_capacity"]
    assert "E_ARCH_D_MODULE_RATIO" in {i["code"] for i in report["regressions"]}


def test_architecture_summary_never_reports_healthy_over_grade_f_package():
    from factoryline.cli_foundations import _architecture_summary

    base_report = {
        "decision": "HEALTHY",
        "metrics": {
            "at_capacity": [],
            "d_module_ratio": 0.05,
            "core_modules": 134,
            "modularity": {
                "grade": "F",
                "counts": {"A": 10, "B": 0, "C": 0, "D": 0, "F": 1},
                "modules": {
                    "cli": {
                        "grade": "F",
                        "lines": 4829,
                        "fan_out": 73,
                        "drivers": ["lines", "fan_out"],
                    }
                },
            },
        },
        "policy": {"budgets": {"max_core_modules": 140, "max_d_module_ratio": 0.142}},
        "regressions": [],
        "baseline_debt": [],
        "next_action": "Architecture budgets are within policy.",
    }
    headline_degraded = _architecture_summary(base_report).splitlines()[0]
    assert "Budget decision DEGRADED (GRADE F)" in headline_degraded
    assert (
        "HEALTHY" not in headline_degraded and "WITHIN LIMITS" not in headline_degraded
    )

    base_report["metrics"]["at_capacity"] = ["max_core_modules"]
    headline_limit = _architecture_summary(base_report).splitlines()[0]
    assert "Budget decision AT LIMIT (GRADE F)" in headline_limit
    assert "HEALTHY" not in headline_limit


def test_repository_evidence_specialists_have_owned_contracts():
    root = Path(__file__).resolve().parents[1]
    manifest = json.loads((root / "architecture-boundaries.json").read_bytes())
    expected = {
        "source_provenance": "verification",
        "database_context_audit": "verification",
        "security_effect_audit": "verification",
        "graph_lineage": "graph_ops",
    }
    paths = {f"factoryline/{name}.py": domain for name, domain in expected.items()}
    counts, assignments = architecture_health._module_classification(root, list(paths))
    assert assignments == paths and not counts["core"]
    assert all(
        (root / path).is_file() and manifest["owners"][domain]
        for path, domain in paths.items()
    )


def test_import_cache_rejects_malformed_keys_edges_and_counts():
    from factoryline.architecture_guard import _parse_disk_import_entry as parse

    key = "pkg:" + "ab" * 32
    good = [["child"], 1]
    assert parse(key, good) == (
        ("pkg", bytes.fromhex("ab" * 32)),
        (frozenset({"child"}), 1),
    )
    for bad in ("pkg:00", "pkg:" + "gg" * 32, "pkg:" + "  " * 32, key[3:]):
        assert parse(bad, good) is None
    for bad_row in ([[None], 1], [[""], 0], [[], -1], [[], True]):
        assert parse(key, bad_row) is None


def test_import_coupling_disk_cache_reuses_and_invalidates_on_edit(
    tmp_path, monkeypatch
):
    from factoryline import architecture_guard as ag

    pkg = tmp_path / "demo_pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "alpha.py").write_text("from . import beta\n", encoding="utf-8")
    (pkg / "beta.py").write_text("X = 1\n", encoding="utf-8")
    cache_file = tmp_path / "imports-cache.json"
    monkeypatch.setattr(ag, "_import_disk_cache_path", lambda: cache_file)
    monkeypatch.setattr(ag, "_DISK_CACHE_LOADED", False)
    monkeypatch.setattr(ag, "_DISK_CACHE_DIRTY", False)
    with ag._IMPORT_LOCK:
        ag._IMPORT_CACHE.clear()

    first = ag.measure_import_coupling(pkg)
    assert first["largest_import_cycle"] == 1 and cache_file.is_file()

    # Simulate fresh process reading from disk cache without re-parsing unchanged files.
    monkeypatch.setattr(ag, "_DISK_CACHE_LOADED", False)
    with ag._IMPORT_LOCK:
        ag._IMPORT_CACHE.clear()
    second = ag.measure_import_coupling(pkg)
    assert second == first

    # Editing 1 byte to form a cycle must invalidate by SHA-256 and detect cycle_size == 2.
    (pkg / "beta.py").write_text("from . import alpha\n", encoding="utf-8")
    third = ag.measure_import_coupling(pkg)
    assert third["largest_import_cycle"] == 2


def test_tracked_file_sizes_is_the_single_stat_pass(tmp_path, monkeypatch):
    from factoryline import architecture_health as health
    from factoryline.architecture_guard import (
        find_oversized_tracked_files,
        tracked_file_sizes,
    )

    present = tmp_path / "a.py"
    present.write_bytes(b"x" * 7)
    missing = tmp_path / "gone.py"
    sizes = tracked_file_sizes([present, missing])
    assert sizes == {present: 7}

    # Given sizes, neither consumer touches the disk again.
    real_stat, real_exists = Path.stat, Path.exists

    def guarded(real):
        def inner(self, *args, **kwargs):
            if tmp_path in self.parents:
                raise AssertionError(f"unexpected disk access: {self}")
            return real(self, *args, **kwargs)

        return inner

    monkeypatch.setattr(Path, "stat", guarded(real_stat))
    monkeypatch.setattr(Path, "exists", guarded(real_exists))
    assert health._relative_tracked_paths(tmp_path, [present, missing], sizes) == [
        "a.py"
    ]
    assert find_oversized_tracked_files(
        tmp_path, [present, missing], max_bytes=5, sizes=sizes
    ) == [{"path": "a.py", "bytes": 7, "max_bytes": 5}]


def test_hot_yaml_readers_use_the_libyaml_loaders():
    root = Path(__file__).resolve().parents[1] / "factoryline"
    for name in (
        "appforge_eas",
        "revenueforge",
        "studio_evidence",
        "workflow_audit",
        "full_stack_ux_spec",
    ):
        source = (root / f"{name}.py").read_text(encoding="utf-8")
        assert "yaml.safe_load(" not in source, name
        assert "Loader=yaml.BaseLoader" not in source, name
        assert "(yaml.SafeLoader)" not in source, name


_YAML_READER_PROBE = r"""
import json, sys

if sys.argv[1] == "python":
    sys.modules["yaml._yaml"] = None  # PyYAML then loads without its C parser
import yaml
from factoryline import full_stack_ux_spec as spec, read_yaml

fast = yaml.__with_libyaml__
base = yaml.CSafeLoader if fast else yaml.SafeLoader
plain = yaml.CBaseLoader if fast else yaml.BaseLoader


class Replaced(base):
    pass


Replaced.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, spec._construct_unique_mapping
)


def outcome(read, raw):
    try:
        return repr(read(raw))
    except Exception as error:
        return f"{type(error).__name__}: {error}"


cases = json.load(sys.stdin)
rows = [
    [
        outcome(lambda raw: yaml.load(raw, Loader=Replaced), raw),
        outcome(spec.read_unique_yaml, raw),
        outcome(lambda raw: yaml.load(raw, Loader=base), raw),
        outcome(read_yaml, raw),
        outcome(lambda raw: yaml.load(raw, Loader=plain), raw),
        outcome(lambda raw: read_yaml(raw, strings_only=True), raw),
    ]
    for raw in cases
]
used = []
yaml.load = yaml.compose = lambda raw, Loader: used.append(Loader.__name__)
read_yaml("a: 1")
read_yaml("a: 1", strings_only=True)
spec.read_unique_yaml("a: 1")
print(json.dumps({"fast": fast, "rows": rows, "used": used}))
"""


@pytest.mark.parametrize("parser", ["libyaml", "python"])
def test_yaml_readers_match_the_loaders_they_replaced(parser):
    cases = [
        "a: [1, 2.5, true, null, 2026-12-23]\nb: {c: 'x'}\n",
        "",
        "- &x {a: 1}\n- *x\n",
        "&x [*x]\n",
        "a: 1\na: 2\n",
        "1: a\n0x1: b\n",
        "a: {b: 1, b: 2}\n",
        "base: &b {a: 1}\nuse:\n  <<: *b\n",
        "? [a]\n: 1\n",
        "a: 1\n---\nb: 2\n",
        "a: [\n",
        "!!python/object/apply:os.getcwd []\n",
        "!custom {a: 1}\n",
    ]
    result = subprocess.run(
        [sys.executable, "-c", _YAML_READER_PROBE, parser],
        input=json.dumps(cases),
        capture_output=True,
        text=True,
        cwd=Path(__file__).resolve().parents[1],
        timeout=60,
        check=True,
    )
    probe = json.loads(result.stdout)
    if parser == "libyaml" and not probe["fast"]:
        pytest.skip("PyYAML was built without libyaml")
    prefix = "C" if parser == "libyaml" else ""
    assert probe["fast"] is (parser == "libyaml")
    assert probe["used"] == [f"{prefix}{n}Loader" for n in ("Safe", "Base", "Safe")]
    for raw, (unique, unique_now, safe, safe_now, text, text_now) in zip(
        cases, probe["rows"], strict=True
    ):
        assert unique_now == unique, raw
        assert safe_now == safe, raw
        assert text_now == text, raw
    by_case = dict(zip(cases, probe["rows"], strict=True))
    assert "DUPLICATE_KEY" in str(by_case["a: 1\na: 2\n"][1]) or "duplicate" in str(
        by_case["a: 1\na: 2\n"][1]
    )
    unsafe = by_case["!!python/object/apply:os.getcwd []\n"]
    assert unsafe[1].startswith("ConstructorError")
    assert unsafe[3].startswith("ConstructorError")
