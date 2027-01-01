from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import textwrap

import pytest

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - exercised by the Python 3.10 CI lane
    import tomli as tomllib
from pathlib import Path

from factoryline import __version__
from factoryline.release_integrity import _python_package_data_check


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("environment", ["vscode-marketplace", "openvsx"])
def test_vscode_cadence_rejects_monthly_cap_for_non_opt_in_tag(
    tmp_path, monkeypatch, environment
):
    from datetime import datetime, timedelta, timezone

    from factoryline.release_candidate import _cadence_exception_payload

    (tmp_path / "release-train.json").write_text(
        json.dumps({"cadence": {"exceptions_enabled": True}}), encoding="utf-8"
    )
    issued = datetime.now(timezone.utc)
    tag = "vscode-v1.1.4"
    source = {"commit": "a" * 40, "platform_versions": {"vscode": "1.1.4"}}
    receipt = {
        "schema": "factory.release-cadence-exception.v1",
        "channel": "vscode",
        "version": "1.1.4",
        "candidate_tag": tag,
        "source_commit": source["commit"],
        "requesting_actor": "zrk222",
        "reason": "Test editor release without the monthly override.",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(minutes=30)).isoformat(),
        "workflow_run_id": "12345",
        "workflow_run_attempt": "2",
        "environment": environment,
        "environment_authorized": True,
        "publish_enabled": True,
    }
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_ACTOR", "zrk222")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    path = tmp_path / "exception.json"
    args = tmp_path, path, source, "vscode", tag, {"approved_by": "zrk222"}
    path.write_text(json.dumps(receipt), encoding="utf-8")
    assert _cadence_exception_payload(*args)["monthly_cap_exception"] is False

    # A valid workflow attempt does not grant the build-specific monthly exception.
    receipt["monthly_cap_exception"] = True
    path.write_text(json.dumps(receipt), encoding="utf-8")
    with pytest.raises(ValueError, match="monthly cap exception is restricted"):
        _cadence_exception_payload(*args)


def test_codeql_actions_share_one_immutable_release():
    workflow = (ROOT / ".github/workflows/codeql.yml").read_text(encoding="utf-8")
    refs = re.findall(r"uses: github/codeql-action/([^@\s]+)@([^\s]+)", workflow)
    assert {"init", "analyze"} <= {action for action, _ in refs}
    commits = {commit for _, commit in refs}
    assert len(commits) == 1
    assert re.fullmatch(r"[0-9a-f]{40}", commits.pop())


def test_assembly_dev_and_proof_review_use_the_factory_spec_pin():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    extras = project["project"]["optional-dependencies"]
    spec = next(
        pin for pin in extras["factory"] if pin.startswith("code-factory-1-spec==")
    )
    assert spec in extras["dev"]
    assert spec not in project["project"]["dependencies"]
    workflow = (ROOT / ".github/workflows/factory-pr-proof-review.yml").read_text(
        encoding="utf-8"
    )
    assert '"assembly-brick-gates": "code-factory-1-spec"' in workflow


def test_mypy_transfer_checker_is_pinned_in_the_dev_extra():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert "mypy==2.1.0" in project["project"]["optional-dependencies"]["dev"]


def test_support_sla_is_explicitly_proposed_until_activation_evidence_exists():
    policy = json.loads(
        (ROOT / "docs" / "SUPPORT_SLA_POLICY.json").read_text(encoding="utf-8")
    )
    assert policy["schema"] == "factory.support-sla.v1"
    assert policy["status"] == "proposed"
    assert policy["effective"] is False
    assert policy["community"]["response_target"] is None
    assert policy["enterprise"]["contract_required"] is True
    assert len(policy["activation_evidence"]) >= 5


def test_public_audit_condition_count_is_recomputed_from_source():
    module_path = ROOT / "scripts" / "audit_condition_inventory.py"
    spec = importlib.util.spec_from_file_location(
        "audit_condition_inventory", module_path
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.inventory()
    assert result["mandatory_audit_lanes"] == 6
    assert "FACTORY_SCAN_WORKERS" not in module._markers("runtime_audit_performance.py")
    assert "FACTORY_SCAN_CACHE_DIR" not in module._markers(
        "runtime_audit_performance.py"
    )
    assert result["lane_specific_rejection_conditions"] == 88
    for codes in result["lane_condition_codes"].values():
        assert {"BEGIN", "COMMIT", "ROLLBACK"}.isdisjoint(codes)
    from factoryline.audit_rule_search import _inventory

    advisory_metadata = {
        "O_BINARY",
        "CLEAN",
        "NO_SOURCES",
        "QUALITY_PRODUCTION_MOCK",
        "COMPLETE",
        "NOT_APPLICABLE",
        "CONSTANT",
        "HIGH",
        "SQLI_SQLALCHEMY_TEXT",
        "SQLI_DYNAMIC_EXECUTE",
        "SECURITY_SQL_INJECTION",
        "MEDIUM",
        "UNKNOWN_REVIEW_REQUIRED",
    }
    stateful = set(result["lane_condition_codes"]["stateful workflows"])
    search_codes = {rule["rejectionCondition"] for rule in _inventory()}
    assert advisory_metadata.isdisjoint(stateful | search_codes)
    assert "STATEFUL_INVARIANT_VIOLATION" in stateful & search_codes
    assert result["crosscutting_rejection_conditions"] == len(
        set().union(
            *(
                {
                    code
                    for code in module._markers(name)
                    if code.startswith(module.REJECTION_PREFIXES)
                }
                for name in module.CROSSCUT_MODULES
            )
        )
    )
    assert result["total_coded_rejection_conditions"] == (
        result["lane_specific_rejection_conditions"]
        + result["crosscutting_rejection_conditions"]
    )
    assert "E_POLICY" in result["crosscutting_condition_codes"]
    process_codes = {
        code
        for code in module._markers("runtime_audit_process.py")
        if code.startswith(module.REJECTION_PREFIXES)
    }
    assert process_codes == {
        "E_ARTIFACT_QUOTA",
        "E_EXECUTION_AUTHORIZATION",
        "E_GO_CACHE",
        "E_MUTATION_INPUT",
        "E_MUTATION_OUTPUT",
        "E_MUTATION_TEMP",
        "E_NATIVE_BUDGET",
        "E_NATIVE_CONTEXT",
        "E_OUTPUT_ESCAPE",
        "E_POLYGLOT_CAPTURE",
    }
    assert "runtime_audit_process.py" in module.CROSSCUT_MODULES
    assert not module.NON_CONDITION_MODULES
    assert process_codes <= set(result["crosscutting_condition_codes"])
    assert "E_CONTEXT_CONFIG" in result["crosscutting_condition_codes"]
    assert {
        "E_PROOF_BUDGET",
        "E_PROOF_COMMAND_SCOPE",
        "E_PROOF_CONFIRMATION",
        "E_PROOF_POLICY",
        "E_PROOF_PROFILE",
        "E_PROOF_RECEIPT_DRIFT",
        "E_PROOF_SCOPE",
    } <= set(result["crosscutting_condition_codes"])
    assert "E_DOCTOR_PREFLIGHT" in result["crosscutting_condition_codes"]
    assert result["crosscutting_rejection_conditions"] == 112
    assert result["total_coded_rejection_conditions"] == 200
    claim = module.public_claim(result)
    breakdown = module.public_breakdown(result)
    for relative in ("docs/LLM_PRODUCT_CARD.md", "docs/AUDIT_CONDITION_INVENTORY.md"):
        content = (ROOT / relative).read_text(encoding="utf-8")
        assert claim in content
        assert breakdown in content
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "[Audit condition inventory](docs/AUDIT_CONDITION_INVENTORY.md)" in readme
    assert claim not in readme
    for relative in (
        "docs/RELEASE_NOTES_0.46.3.md",
        "docs/RELEASE_NOTES_0.46.4.md",
    ):
        # Release notes retain the source counts that were true for those
        # releases; current inventory changes must not rewrite history.
        content = (ROOT / relative).read_text(encoding="utf-8")
        assert "6 mandatory audit lanes. 141 coded rejection conditions." in content
        assert "81 lane-specific and 60 cross-cutting" in content
    inventory_doc = (ROOT / "docs/AUDIT_CONDITION_INVENTORY.md").read_text(
        encoding="utf-8"
    )
    assert claim in inventory_doc
    assert breakdown in inventory_doc
    assert module.markdown_table(result) in inventory_doc


def _match(path: Path, pattern: str) -> str:
    match = re.search(pattern, path.read_text(encoding="utf-8"), re.MULTILINE)
    assert match, f"missing expected metadata in {path.name}"
    return match.group(1)


def test_publication_versions_and_citation_are_synchronized():
    pyproject_version = _match(ROOT / "pyproject.toml", r'^version = "([^"]+)"$')
    package_version = _match(
        ROOT / "factoryline" / "__init__.py", r'^__version__ = "([^"]+)"$'
    )
    citation_version = _match(ROOT / "CITATION.cff", r"^version: ([^\s]+)$")

    assert pyproject_version == package_version == citation_version
    archive = json.loads((ROOT / ".zenodo.json").read_text(encoding="utf-8"))
    assert archive["version"] == pyproject_version
    citation = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
    assert not re.search(r"^date-released:", citation, re.MULTILINE)
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "0.46.9 - 2026-09-25 (release candidate; publication gated)" in changelog

    descriptor = json.loads((ROOT / "mcp" / "server.json").read_text(encoding="utf-8"))
    package = descriptor["packages"][0]
    assert descriptor["version"] == pyproject_version
    assert package["version"] == pyproject_version
    assert (
        package["runtimeArguments"][0]["value"]
        == f"factoryline-code-factory=={pyproject_version}"
    )


def test_pypi_storefront_has_identity_and_canonical_links():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]

    identity = [{"name": "Richard Katz"}, {"email": "rkatz22@gmail.com"}]
    assert project["authors"] == identity
    assert project["maintainers"] == identity
    assert project["urls"] == {
        "Homepage": "https://github.com/zrk222/code-factory",
        "Documentation": "https://github.com/zrk222/code-factory#readme",
        "Source": "https://github.com/zrk222/code-factory",
        "Issues": "https://github.com/zrk222/code-factory/issues",
        "Changelog": "https://github.com/zrk222/code-factory/releases",
    }
    assert (
        project["description"]
        == "Audit code locally, challenge tests and assemble features with security checks, SARIF review and evidence tied to each change."
    )
    assert {
        "mvp",
        "mcp",
        "model-context-protocol",
        "cursor",
        "opencode",
        "graph-ops",
        "prd-grill",
        "verifier-plane",
        "proof-debt",
        "ai-governance",
        "design-review",
        "ui-quality",
        "gauntlet",
        "e2e-testing",
        "survival-card",
    }.issubset(project["keywords"])


def test_python_wheel_data_is_explicit_and_does_not_depend_on_package_discovery():
    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    options = metadata["tool"]["setuptools"]

    assert _python_package_data_check(ROOT)["passed"] is True
    assert {
        "data/cf-plan-intake/SKILL.md",
        "data/cf-plan-intake/agents/openai.yaml",
        "data/janitor/specs/janitor-rotation.yml",
        "data/janitor/goldens/janitor_rotation/cases.jsonl",
        "studio_janitor.html",
        "studio_activity.html",
        "studio_live.html",
        "studio_integrations.html",
        "appforge_gallery.html",
    }.issubset(options["package-data"]["factoryline"])


def test_release_workflow_preserves_literal_triggers_without_libyaml():
    import sys

    from factoryline.release_integrity import _fan_in_context

    workflows = [
        "on:\n  workflow_dispatch: {}\nconcurrency:\n  cancel-in-progress: false\n",
        "jobs: [",
        "jobs: {}\n---\njobs: {}",
    ]
    # Exercise PyYAML's real import fallback without modifying the shared loader.
    probe = """
import json, sys
sys.modules["yaml._yaml"] = None
sys.path.insert(0, sys.argv[1])
import yaml
from factoryline.release_integrity import _fan_in_context
print(json.dumps([yaml.__with_libyaml__, [_fan_in_context(s) for s in json.load(sys.stdin)]]))
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", probe, str(ROOT)],
        input=json.dumps(workflows),
        text=True,
        stdout=subprocess.PIPE,
        timeout=15,
        check=True,
    )
    accelerated, contexts = json.loads(result.stdout)
    assert accelerated is False
    assert contexts == json.loads(json.dumps([_fan_in_context(s) for s in workflows]))
    fallback, malformed, multiple = contexts
    assert fallback["triggers"] == {"workflow_dispatch": {}}
    assert fallback["document"]["concurrency"]["cancel-in-progress"] == "false"
    assert malformed["document"] == {}
    assert multiple["document"] == {}


def test_release_integrity_rejects_unlisted_studio_asset(tmp_path: Path) -> None:
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for asset in (
        "data/cf-plan-intake/SKILL.md",
        "data/cf-plan-intake/agents/openai.yaml",
        "studio_audit.js",
        "mutation_registry.html",
        "mutation_proof.mjs",
        "studio_live.html",
        "studio_integrations.html",
        "appforge_gallery.html",
    ):
        missing = project.replace(f', "{asset}"', "")
        (tmp_path / "pyproject.toml").write_text(missing, encoding="utf-8")
        result = _python_package_data_check(tmp_path)
        assert result["id"] == "PYTHON_PACKAGE_DATA_EXPLICIT"
        assert result["passed"] is False


def test_public_ctas_are_outcome_led_and_preserve_proof_boundaries():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    vscode_package = json.loads(
        (ROOT / "editors" / "vscode" / "package.json").read_text(encoding="utf-8")
    )
    vscode_readme = (ROOT / "editors" / "vscode" / "README.md").read_text(
        encoding="utf-8"
    )
    intellij_plugin = (
        ROOT
        / "editors"
        / "intellij"
        / "src"
        / "main"
        / "resources"
        / "META-INF"
        / "plugin.xml"
    ).read_text(encoding="utf-8")
    intellij_readme = (ROOT / "editors" / "intellij" / "README.md").read_text(
        encoding="utf-8"
    )
    concise_readme = " ".join(readme.split())

    value = "Catch AI-generated tests that could never fail — before review."
    assert "Your tests pass. Would they catch a broken feature?" in concise_readme
    assert (
        "uvx --python 3.11 --from factoryline-code-factory factory first-proof"
        in concise_readme
    )
    assert "keeps your source and release decisions local" in concise_readme
    assert "Software certification requires a separate assessment" in concise_readme
    assert "factory --help" in concise_readme
    assert "factory guide" in concise_readme
    assert "[repository self-audit receipt]" in concise_readme
    assert "[Release channels and publication evidence]" in concise_readme
    assert "143 coded rejection conditions" not in concise_readme
    assert "Founding Proof Pro at $5.95" not in concise_readme
    assert (
        vscode_package["description"]
        == "Review AI code changes in your editor. Find missing test evidence and draft a check that can catch a broken feature with Code Factory."
    )
    assert {
        "mvp",
        "mcp",
        "graph-ops",
        "proof-debt",
        "ai-governance",
        "design-review",
        "ui-quality",
    }.issubset(vscode_package["keywords"])
    assert {"code review", "test quality", "static analysis", "python"}.issubset(
        vscode_package["keywords"]
    )
    opening = vscode_readme.split("## VS Code", 1)[0]
    assert opening.index("Prove a Test Can Fail") < opening.index("Scan Current File")
    assert "Opening it runs no tests" in opening
    assert "treat the file as unchecked" in opening
    for title in (
        "FactoryLine: Scan Current File",
        "FactoryLine: Prove a Test Can Fail",
    ):
        assert title in opening
        assert title in {
            item["title"] for item in vscode_package["contributes"]["commands"]
        }
    assert "See the code, the finding, and the evidence together." in vscode_readme
    assert "inspect what was checked before deciding what to repair" in " ".join(
        vscode_readme.split()
    )
    assert value in intellij_readme
    assert "FactoryLine keeps that decision with you." in intellij_readme
    for content in (vscode_readme, intellij_readme):
        assert "Graph Ops" in content
    assert "Review AI changes with evidence in view" in intellij_plugin
    assert "separately configured local FactoryLine runtime" in intellij_plugin
    assert "You control applying changes, merging, and publishing." in intellij_plugin
    assert "Checks are bounded and do not certify a repository." in intellij_plugin
    assert 'width="40"' in (
        ROOT
        / "editors"
        / "intellij"
        / "src"
        / "main"
        / "resources"
        / "META-INF"
        / "pluginIcon.svg"
    ).read_text(encoding="utf-8")
    assert 'height="40"' in (
        ROOT
        / "editors"
        / "intellij"
        / "src"
        / "main"
        / "resources"
        / "META-INF"
        / "pluginIcon_dark.svg"
    ).read_text(encoding="utf-8")
    assert "Star Code Factory" in vscode_readme
    assert "Star Code Factory" in intellij_readme
    for content in (vscode_readme, intellij_readme):
        assert "PRD Grill" in content
        assert "factory prd grill" in content
        assert "Proof Debt" in content
    operations = (ROOT / "docs" / "ENTERPRISE_TEAMS_OPERATIONS.md").read_text(
        encoding="utf-8"
    )
    assert "Vibe coding / solo work" in operations
    assert "Professional teams" in operations
    assert "Design is a first-class review lane" in operations
    assert "Prestige Design Review" in operations
    assert "does not silently call a model" in operations


def test_github_discovery_assets_and_community_drafts_are_reviewable_only():
    guide = (ROOT / "docs" / "GITHUB_DISCOVERY.md").read_text(encoding="utf-8")
    preview = ROOT / "docs" / "assets" / "github-social-preview-1280x640.png"

    with preview.open("rb") as handle:
        assert handle.read(8) == b"\x89PNG\r\n\x1a\n"
        assert struct.unpack(">I", handle.read(4)) == (13,)
        assert handle.read(4) == b"IHDR"
        width, height = struct.unpack(">II", handle.read(8))
    assert (width, height) == (1280, 640)
    assert "Settings → General → Social preview" in guide
    assert "to verify the live preview" in guide
    assert "Show HN" in guide
    assert "Indie Hackers" in guide
    assert (
        "Catch AI-generated tests that could never fail and review AI code with local"
        in guide
    )
    assert "proof." in guide
    assert "code-generation" in guide
    assert "r/devops" in guide
    assert "r/platformengineering" in guide
    assert "r/sre" in guide
    assert "r/kubernetes" in guide
    assert "Code Factory does not submit, vote on, or coordinate votes" in guide


def test_prestige_review_is_the_same_example_across_public_previews():
    from xml.etree import ElementTree

    report = "docs/assets/prestige-design-review.pdf"
    preview = "docs/PREVIEW.md"
    assert (ROOT / report).read_bytes().startswith(b"%PDF-")
    for path in ("docs/OVERVIEW.md", preview):
        page = (ROOT / path).read_text(encoding="utf-8")
        assert f"]({report.removeprefix('docs/')})" in page
        for name in (
            "FactoryLine",
            "ForgeLine",
            "SpecLine",
            "HSF",
            "Prestige",
            "AppForge",
            "RED-TEAM",
        ):
            assert name in page
    base = "https://github.com/zrk222/code-factory/blob/main/"
    plugin = ROOT / "editors/intellij/src/main/resources/META-INF/plugin.xml"
    surfaces = [ElementTree.parse(plugin).findtext("description")]
    surfaces.extend(
        (ROOT / path).read_text(encoding="utf-8")
        for path in (
            "README.md",
            "deploy/huggingface/README.md",
            "deploy/huggingface/index.html",
            "editors/intellij/README.md",
            "editors/vscode/README.md",
        )
    )
    for surface in surfaces:
        assert base + report in surface
        assert base + preview in surface


def test_live_preview_pages_share_the_same_labelled_screenshot():
    asset = "assets/code-factory-live.png"
    assert (ROOT / "docs" / asset).read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    movie = (ROOT / "docs/assets/code-factory-in-action.png").read_bytes()
    assert movie.startswith(b"\x89PNG\r\n\x1a\n") and len(movie) < 1_048_576
    assert b"acTL" in movie and movie.count(b"fcTL") > 1
    for name in ("README", "docs/OVERVIEW", "docs/PREVIEW", "docs/PRODUCT_VISUALS"):
        page = (ROOT / f"{name}.md").read_text(encoding="utf-8")
        path = asset if name.startswith("docs/") else f"docs/{asset}"
        assert f'src="{path}"' in page and f'href="{path}"' in page
        assert f'srcset="{path.replace("live.png", "in-action.png")}"' in page
        assert "(prefers-reduced-motion: no-preference)" in page
        assert "Live capture · Codex to ForgeLine" in page
        assert 'alt="Code Factory Live shows Codex handing QA to ForgeLine' in page


def test_github_demo_pages_link_the_same_playable_image_and_verified_proof_card():
    from factoryline.adoption import verify_proof_card

    docs = ROOT / "docs"
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    overview = (docs / "OVERVIEW.md").read_text(encoding="utf-8")
    demo = (docs / "assets/first-proof-live-demo.gif").read_bytes()
    assert demo.startswith(b"GIF89a") and len(demo) <= 500_000
    assert "(docs/assets/first-proof-live-demo.gif)" in readme
    assert "(assets/first-proof-live-demo.gif)" in overview
    assert "docs/OVERVIEW.md#run-the-demo-yourself" in readme
    assert "## Run the demo yourself" in overview
    assert "(assets/first-proof-demo-proof-card.json)" in overview
    card = json.loads((docs / "assets/first-proof-demo-proof-card.json").read_bytes())
    assert verify_proof_card(card)["hollow_test_detected"] is True


def test_release_isolates_clean_room_signing_and_pypi_from_project_execution():
    import yaml

    workflows = ROOT / ".github/workflows"
    jobs = yaml.safe_load((workflows / "publish.yml").read_bytes())["jobs"]
    clean = yaml.safe_load((workflows / "release.yml").read_bytes())
    assert clean[True].keys() == {"workflow_call"}
    assert clean["permissions"] == {"contents": "read", "actions": "read"}
    assert jobs["verify_clean_room"]["uses"] == "./.github/workflows/release.yml"
    assert jobs["prepare_release"]["permissions"] == {
        "contents": "read",
        "actions": "read",
    }
    assert "environment" not in jobs["prepare_release"]
    assert jobs["publish_pypi"]["environment"] == "pypi"
    assert jobs["publish_pypi"]["permissions"] == {
        "contents": "read",
        "actions": "read",
        "id-token": "write",
    }
    assert "verify_clean_room" in jobs["sign_release"]["needs"]
    assert "sign_release" in jobs["publish_pypi"]["needs"]
    assert "publish_pypi" in jobs["publish"]["needs"]
    assert jobs["publish"]["permissions"] == {"contents": "write"}
    for job in ("verify_clean_room", "sign_release", "publish_pypi", "publish"):
        assert "pip install ." not in str(jobs[job])
    for steps in (clean["jobs"]["smoke"]["steps"], jobs["publish_pypi"]["steps"]):
        script = "\n".join(step.get("run", "") for step in steps)
        assert "sha256sum --check --strict SHA256SUMS.txt" in script
        assert "MANIFEST_SHA256" in script
        assert not any("actions/checkout@" in step.get("uses", "") for step in steps)
    assert "factory check --help" in str(clean)
    assert "factory --version" in str(clean)


def test_publish_workflow_uses_trusted_publishing_without_stored_credentials():
    workflow = (ROOT / ".github" / "workflows" / "publish.yml").read_text(
        encoding="utf-8"
    )

    assert "permissions:\n  contents: read" in workflow
    assert "  validate_python:" in workflow
    assert "  validate_vscode:" in workflow
    assert "  validate_intellij:" in workflow
    assert "  publish:" in workflow
    assert "workflow_dispatch:" in workflow
    assert "release_tag:" in workflow
    assert (
        "needs: [guard, validate_python, validate_vscode, validate_intellij, validate_recall]"
        in workflow
    )
    assert "ref: ${{ needs.guard.outputs.candidate_commit }}" in workflow
    assert 'git merge-base --is-ancestor "$candidate_commit" origin/main' in workflow
    assert "must exist and remain a draft" in workflow
    assert "environment: pypi" in workflow
    assert "id-token: write" in workflow
    assert "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce" in workflow
    assert (
        "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9" in workflow
    )
    assert (
        "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333" in workflow
    )
    assert "actions/setup-node@v4" not in workflow
    assert (
        "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
        not in workflow
    )
    assert "actions/download-artifact@v4" not in workflow
    assert "packages-dir: release-bundle/python/" in workflow
    assert (
        "pypa/gh-action-pypi-publish@dc37677b2e1c63e2034f94d8a5b11f265b73ba33"
        in workflow
    )
    assert "attestations: true" in workflow
    assert (
        "gradle/actions/setup-gradle@e8fca55a592a1b6a1217db26eec54c8faaf5aceb"
        in workflow
    )
    assert ".[dev,enterprise,hosted]" in workflow
    assert "name: release-python-${{ needs.guard.outputs.release_tag }}" in workflow
    assert "name: release-vscode-${{ needs.guard.outputs.release_tag }}" in workflow
    assert "name: release-intellij-${{ needs.guard.outputs.release_tag }}" in workflow
    assert (
        'gh release edit "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" --draft=false'
        in workflow
    )
    assert workflow.index("environment: pypi") < workflow.index("gh release edit")
    assert "github.event.release.tag_name" not in workflow
    assert "path: release-bundle/python" in workflow
    assert "path: release-bundle/editors" in workflow
    for forbidden in (
        "PYPI_TOKEN",
        "API_TOKEN",
        "user: __token__",
        "password:",
    ):
        assert forbidden not in workflow


def test_native_and_video_dependency_locks_match_patched_declarations():
    from packaging.version import Version

    rust = ROOT / "examples/security-sensors-rust"
    manifest = tomllib.loads((rust / "Cargo.toml").read_text(encoding="utf-8"))
    locked = tomllib.loads((rust / "Cargo.lock").read_text(encoding="utf-8"))
    pyo3 = manifest["dependencies"]["pyo3"]["version"]
    assert Version(pyo3) >= Version("0.29.3")
    assert [p["version"] for p in locked["package"] if p["name"] == "pyo3"] == [pyo3]

    video = ROOT / "videos/code-factory-proof-of-survival/remotion"
    video_manifest = json.loads((video / "package.json").read_bytes())
    declared = video_manifest["dependencies"]
    packages = json.loads((video / "package-lock.json").read_bytes())["packages"]
    assert packages[""]["dependencies"] == declared
    for name in ("remotion", "@remotion/cli", "@remotion/renderer"):
        assert (
            packages[f"node_modules/{name}"]["version"]
            == declared[name]
            == declared["remotion"]
        )
    ws = packages["node_modules/ws"]["version"]
    # npm preserves the renderer's original dependency even when its scoped
    # override selects a patched version. Check both sides of that resolution.
    renderer = f"@remotion/renderer@{declared['@remotion/renderer']}"
    requested = packages["node_modules/@remotion/renderer"]["dependencies"]["ws"]
    assert requested == "8.23.0"
    assert video_manifest["overrides"][renderer]["ws"] == ws == "8.23.4"
    assert all(
        Version(row["version"]) >= Version("8.23.4")
        for path, row in packages.items()
        if path.endswith("/node_modules/ws") or path == "node_modules/ws"
    )


def test_vscode_supply_chain_is_patched_and_audited_before_tests():
    package = json.loads(
        (ROOT / "editors" / "vscode" / "package.json").read_text(encoding="utf-8")
    )
    lock = json.loads(
        (ROOT / "editors" / "vscode" / "package-lock.json").read_text(encoding="utf-8")
    )

    assert package["scripts"]["audit"] == "node scripts/audit-lockfile.mjs"
    auditor = (ROOT / "editors/vscode/scripts/audit-lockfile.mjs").read_text(
        encoding="utf-8"
    )
    assert (
        "'scan', 'source', '-L', resolve('package-lock.json'), '--config', config"
        in auditor
    )
    assert "verifyBinary(bytes, asset[1])" in auditor
    assert "requireSuccessfulScan(spawnSync" in auditor
    assert "--omit" not in auditor
    assert package["overrides"] == {
        "brace-expansion": "5.1.6",
        "minimatch": "11.0.31",
        "@azure/msal-node": "7.1.1",
        "tinyglobby": "$tinyglobby",
    }
    assert lock["packages"]["node_modules/minimatch"]["version"] == "11.0.31"
    assert all(
        package["version"] == "11.0.31"
        for path, package in lock["packages"].items()
        if path.endswith("node_modules/minimatch")
    )
    assert lock["packages"]["node_modules/@azure/msal-node"]["version"] == "7.1.1"
    assert lock["packages"]["node_modules/brace-expansion"]["version"] == "5.1.6"
    assert lock["packages"]["node_modules/@vscode/vsce"]["version"] == "4.1.1"
    assert package["devDependencies"]["tinyglobby"] == "file:../packaging-glob"
    assert (
        lock["packages"]["node_modules/tinyglobby"]["name"] == "@factoryline/vsce-glob"
    )
    assert lock["packages"]["node_modules/glob"]["version"] == "15.0.20"
    assert not any(path.endswith("/picomatch") for path in lock["packages"])
    assert (ROOT / "editors/vscode/.npmrc").read_text().strip() == "install-links=true"
    assert "node_modules/braces" not in lock["packages"]
    assert "dependencies" not in package

    for relative in (
        "ci.yml",
        "vscode-extension.yml",
        "publish.yml",
        "openvsx.yml",
        "vscode-marketplace.yml",
    ):
        workflow = (ROOT / ".github" / "workflows" / relative).read_text(
            encoding="utf-8"
        )
        install = workflow.index("npm ci")
        assert "npm ci --no-audit" in workflow
        audit = workflow.index("npm run audit", install)
        tests = workflow.index("npm test", audit)
        assert install < audit < tests


def test_scheduled_hsf_checkout_pins_the_protected_event_before_execution():
    import yaml

    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/hsf-scheduled-decision.yml").read_text(
            encoding="utf-8"
        )
    )
    job = workflow["jobs"]["decision"]
    assert "github.ref_protected" in job["if"]
    assert "github.ref == 'refs/heads/main'" in job["if"]
    assert "pull_request" not in job["if"]
    checkout, pin, _, install, decision = job["steps"]
    assert checkout["with"] == {"ref": "refs/heads/main", "persist-credentials": False}
    assert pin["run"] == 'test "$(git rev-parse HEAD)" = "$GITHUB_SHA"'
    assert "pip install" in install["run"]
    assert "--structured-only" in decision["run"]


def test_automatic_core_publication_keeps_existing_release_gates():
    bridge = (ROOT / ".github/workflows/publish-from-tag.yml").read_text(
        encoding="utf-8"
    )
    publisher = (ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8")
    assert "github.event.sender.login == 'zrk222'" in bridge
    assert "github.triggering_actor == 'zrk222'" in bridge
    assert (
        "github.event.created && !github.event.deleted && !github.event.forced"
        in bridge
    )
    assert "core_0522_cadence_exception" not in bridge
    assert "core_0523_cadence_exception" not in bridge
    binding = publisher.index('"$candidate_commit" == "$APPROVED_SOURCE_SHA"')
    assert publisher.index('"$GITHUB_REF" == "refs/heads/main"') < binding
    assert binding < publisher.index("Require attested clean-runner evidence")
    assert binding < publisher.index("Enforce cadence using actual GitHub publication")
    assert "environment: pypi" in publisher
    require_sha = '"$CORE_ONLY" != "true" || -z "$APPROVED_SOURCE_SHA"'
    assert publisher.index(require_sha) < binding
    registry = publisher.split("  publish_mcp_registry:", 1)[1]
    assert "uses: ./.github/workflows/mcp-registry.yml" in registry
    assert "candidate_sha: ${{ needs.guard.outputs.candidate_commit }}" in registry
    assert "needs: [guard, publish]" in registry
    assert "if: ${{ needs.guard.outputs.release_tag != 'v0.55.0' }}" in registry


def test_offline_app_is_bound_to_the_validated_release_wheel():
    import yaml

    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8")
    )
    validate = workflow["jobs"]["validate_python"]["steps"]
    publish = [
        step
        for job in ("prepare_release", "sign_release", "publish_pypi", "publish")
        for step in workflow["jobs"][job]["steps"]
    ]
    gate = next(
        step
        for step in validate
        if step.get("name") == "Build and smoke the offline six-brick application"
    )
    assert gate["if"] == "${{ needs.guard.outputs.app_archive != '' }}"
    jobs = workflow["jobs"]
    intel = jobs["intel_dependency"]
    assert intel["needs"] == ["guard"]
    assert intel["if"] == gate["if"]
    assert jobs["validate_python"]["needs"] == ["guard", "intel_dependency"]
    assert "needs.intel_dependency.result == 'success'" in jobs["validate_python"]["if"]
    assert "needs.intel_dependency.result == 'skipped'" in jobs["validate_python"]["if"]
    assert intel["permissions"] == {}
    assert "macos-15-intel" in intel["runs-on"]
    build = intel["steps"][1]["run"]
    assert build.index("shasum -a 256 -c -") < build.index("tar -xzf")
    assert "cryptography-51.0.1.tar.gz#sha256=" in build
    assert "key.public_key().verify(" in build
    assert validate[validate.index(gate) - 1]["with"]["artifact-ids"] == (
        "${{ needs.intel_dependency.outputs.artifact }}"
    )
    assert 'git show "$GITHUB_SHA:scripts/build_factory_app.sh"' in gate["run"]
    assert "cryptography-51.0.1-*-macosx_11_0_x86_64.whl" in gate["run"]
    assert "scripts/build_factory_app.sh dist/*.whl" in gate["run"]
    bundle = (ROOT / "scripts/build_factory_app.sh").read_text(encoding="utf-8")
    assert (
        '"pytest==9.0.2"'
        in bundle.split('"download",', 1)[1].split("], check=True)", 1)[0]
    )
    assert 'extra.append("colorama==0.4.6")' in bundle
    assert r"\npytest==9.0.2\n" in bundle.split('app / "requirements.txt"', 1)[1]
    assert "factory doctor --strict --json" in gate["run"]
    assert (
        jobs["validate_python"]["outputs"]["app_sha256"]
        == "${{ steps.app.outputs.sha256 }}"
    )
    assert 'sha256sum -- "dist/$APP_ARCHIVE"' in gate["run"]
    assert gate["run"].index("factory appforge --help") < gate["run"].index(
        "sha256sum -- "
    )

    parser_setup = next(
        step
        for step in validate
        if step.get("name") == "Install the pinned TypeScript parser for the app smoke"
    )
    assert validate.index(parser_setup) < validate.index(gate)
    assert parser_setup["if"] == gate["if"]
    assert "typescript@5.9.3" in parser_setup["run"]
    assert 'NODE_PATH="$RUNNER_TEMP/factory-app-parser/node_modules"' in gate["run"]
    assert "factory appforge --help" in gate["run"]

    assert '"dist/$APP_ARCHIVE"' in gate["run"]
    split = next(
        step
        for step in publish
        if step.get("name")
        == "Separate the validated application archive from PyPI distributions"
    )
    assert split["if"] == gate["if"]
    assert 'mv -- "release-bundle/python/$APP_ARCHIVE"' in split["run"]
    asset = "release-bundle/app/$APP_ARCHIVE"
    sign = next(
        step for step in publish if step.get("name", "").startswith("Sign and verify")
    )
    assert asset in sign["run"]
    assert "!= wheel.read_bytes()" in sign["run"]
    assert (
        sign["env"]["APP_SHA256"] == "${{ needs.validate_python.outputs.app_sha256 }}"
    )
    assert sign["run"].index("sha256sum --check --status") < sign["run"].index(
        "!= wheel.read_bytes()"
    )

    assert "--sign release-bundle/attestations" in sign["run"]
    assert sign["run"].index("!= wheel.read_bytes()") < sign["run"].index("--sign ")
    preflight = next(step for step in validate if "--preflight" in step.get("run", ""))
    assert validate.index(preflight) < validate.index(gate)
    assert 'git show "$GITHUB_SHA:scripts/sign_release.sh"' in preflight["run"]
    assert any(
        step.get("with", {}).get("subject-path")
        == "release-bundle/app/${{ needs.guard.outputs.app_archive }}"
        for step in publish
    )
    attach = next(
        step
        for step in publish
        if step.get("name") == "Attach distributions to GitHub release"
    )
    assert asset in attach["run"]
    assert ' "${app_assets[@]}" ' in attach["run"]
    publisher = next(
        step
        for step in publish
        if step.get("name") == "Publish package distributions to PyPI"
    )
    assert publisher["with"]["packages-dir"] == "release-bundle/python/"
    recheck = publish[publish.index(publisher) - 1]
    assert recheck["name"] == "Recheck the exact draft tag before PyPI publication"
    assert '== "$EXPECTED_COMMIT"' in recheck["run"]
    assert "--json isDraft" not in recheck["run"]
    assert jobs["sign_release"]["environment"] == "pypi"
    before, after = attach["run"].split("gh release upload")
    assert "--json isDraft" in before and "--json isDraft" in after
    contract = next(
        step
        for step in publish
        if step.get("name")
        == "Retain the prepared release contract as a review artifact"
    )
    assert contract["with"]["include-hidden-files"] is True


@pytest.mark.parametrize(
    "change", ["clean", "wheel", "sdist", "manifest", "extra", "ignored", "both"]
)
def test_release_clean_room_binds_exact_files_and_rejects_replacement(tmp_path, change):
    import hashlib
    import yaml

    workflows = ROOT / ".github/workflows"
    jobs = yaml.safe_load((workflows / "publish.yml").read_bytes())["jobs"]
    steps = yaml.safe_load((workflows / "release.yml").read_bytes())["jobs"]["smoke"][
        "steps"
    ]
    seal = next(
        s["run"] for s in jobs["prepare_release"]["steps"] if s.get("id") == "seal"
    )
    consumers = (steps, jobs["sign_release"]["steps"], jobs["publish_pypi"]["steps"])
    scripts = [
        next(s["run"] for s in commands if "MANIFEST_SHA256" in s.get("env", {}))
        for commands in consumers
    ]
    # Execute one shared gate for all three consumers. Signing and PyPI also
    # move the checksum out of the distributions directory after validation.
    verify = scripts[0]
    assert all(script == verify + "mv SHA256SUMS.txt ..\n" for script in scripts[1:])
    package = tmp_path / "python"
    package.mkdir()
    wheel, source = package / "demo.whl", package / "demo.tar.gz"
    wheel.write_bytes(b"wheel")
    source.write_bytes(b"source")
    manifest, outputs = tmp_path / "SHA256SUMS.txt", tmp_path / "out"
    shell = [_workflow_bash(), "-c"]
    env = dict(os.environ, GITHUB_OUTPUT="../out")
    subprocess.run([*shell, seal], cwd=package, env=env, check=True)
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    assert outputs.read_text().strip() == f"sha256={digest}"
    if change in {"wheel", "both"}:
        wheel.write_bytes(b"other")
    if change == "both":
        subprocess.run([*shell, seal], cwd=package, env=env, check=True)
    if change == "manifest":
        manifest.write_bytes(b"")
    if change == "sdist":
        source.unlink()
    if change in {"extra", "ignored"}:
        (package / ".extra").write_bytes(b"other")
    if change == "ignored":
        verify = "GLOBIGNORE=.extra\n" + verify
        seal = "GLOBIGNORE=.extra\n" + seal
        rejected = subprocess.run([*shell, seal], cwd=package, env=env)
        assert rejected.returncode != 0
    result = subprocess.run(
        [*shell, verify], cwd=package, env=dict(env, MANIFEST_SHA256=digest)
    )
    assert (result.returncode == 0) == (change == "clean")


def _workflow_bash():
    bash = shutil.which("bash")
    if os.name == "nt":
        git_bash = (
            Path(os.environ.get("ProgramFiles", "C:/Program Files"))
            / "Git/bin/bash.exe"
        )
        bash = str(git_bash) if git_bash.is_file() else None
    if bash is None or shutil.which("git") is None:
        pytest.skip("Git and Bash are required for offline workflow execution")

    return bash


@pytest.mark.parametrize(
    ("tag", "core_only", "sha_match", "reuse", "accepted", "bundled"),
    [
        ("v0.52.6", "true", None, "", True, False),
        ("v0.52.7", "true", None, "", False, False),
        ("v0.52.7", "true", True, "", True, False),
        ("v0.52.8", "true", True, "", True, True),
        ("v0.52.9", "true", True, "", True, True),
        ("v0.52.10", "true", True, "", True, True),
        ("v1.0.0", "true", True, "", True, True),
        ("v0.52.9", "true", None, "", False, False),
        ("v0.52.10", "true", None, "", False, False),
        ("v0.52.9", "true", False, "", False, False),
        ("v0.52.10", "true", False, "", False, False),
        ("v0.52.9", "true", True, "123", False, False),
        ("v0.52.10", "true", True, "123", False, False),
        ("v0.52.9", "false", True, "", False, False),
        ("v0.52.10", "false", True, "", False, False),
        ("v0.052.9", "true", True, "", False, False),
    ],
)
def test_publication_guard_derives_archive_from_validated_source(
    tmp_path, tag, core_only, sha_match, reuse, accepted, bundled
):
    import yaml

    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8")
    )
    guard = next(
        step
        for step in workflow["jobs"]["guard"]["steps"]
        if step.get("id") == "candidate"
    )
    commit = "a" * 40
    output = tmp_path / "guard-output"
    stub = """
gh() { echo true; }
git() {
  case "$1" in
    rev-parse) printf '%s\\n' "$GITHUB_SHA" ;;
    merge-base) return 0 ;;
    *) return 1 ;;
  esac
}
"""
    result = subprocess.run(
        [_workflow_bash(), "-c", stub + guard["run"]],
        cwd=tmp_path,
        env={
            **os.environ,
            "GITHUB_REPOSITORY": "zrk222/code-factory",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_SHA": commit,
            "GITHUB_OUTPUT": output.name,
            "RELEASE_TAG": tag,
            "CORE_ONLY": core_only,
            "APPROVED_SOURCE_SHA": ""
            if sha_match is None
            else commit
            if sha_match
            else "b" * 40,
            "VALIDATED_RUN_ID": reuse,
        },
        text=True,
        capture_output=True,
    )
    assert (result.returncode == 0) is accepted, result.stderr
    if accepted:
        archive = f"code-factory-app-{tag}.zip" if bundled else ""
        assert output.read_text(encoding="utf-8").splitlines() == [
            f"commit={commit}",
            f"tag={tag}",
            f"app_archive={archive}",
        ]
    else:
        assert not output.exists()


def test_tag_dispatch_script_with_git_and_stubbed_actions_api(tmp_path):
    bash = _workflow_bash()
    source, checkout = tmp_path / "source", tmp_path / "checkout"
    source.mkdir()

    def git(*args, cwd=source):
        return subprocess.check_output(["git", *args], cwd=cwd, text=True).strip()

    git("init", "-b", "main")
    git("config", "user.name", "Release fixture")
    git("config", "user.email", "release@example.invalid")
    git("commit", "--allow-empty", "-m", "candidate")
    commit = git("rev-parse", "HEAD")
    git("tag", "-a", "v1.2.3", "-m", "Ordinary tag")
    git("tag", "-a", "v1.2.4", "-m", "Code Factory publication: core")
    git("tag", "v1.2.5")
    git("checkout", "-b", "other")
    git("commit", "--allow-empty", "-m", "outside protected main")
    other_commit = git("rev-parse", "HEAD")
    git("tag", "-a", "v1.2.6", "-m", "Code Factory publication: core")
    git("checkout", "main")
    git("clone", str(source), str(checkout))

    workflow = (ROOT / ".github/workflows/publish-from-tag.yml").read_text(
        encoding="utf-8"
    )
    script = textwrap.dedent(workflow.split("        run: |\n", 1)[1])
    stub = """gh() {
      if [[ "$*" == *"--method POST"* ]]; then
        printf 'POST %s\\n' "$*" >&2
        echo 123
      else
        printf '%s\\n' "$EXISTING_RELEASE_RUN"
      fi
    }
    """

    def dispatch(tag, *, candidate=commit, after=None, existing=""):
        ref = f"refs/tags/{tag}"
        return subprocess.run(
            [bash, "-c", stub + "\n" + script],
            cwd=checkout,
            text=True,
            capture_output=True,
            env={
                **os.environ,
                "GITHUB_REF": ref,
                "GITHUB_SHA": candidate,
                "EVENT_AFTER": after or git("rev-parse", ref),
                "GITHUB_REPOSITORY": "zrk222/code-factory",
                "EXISTING_RELEASE_RUN": existing,
            },
        )

    for tag in ("v1.2.3", "v1.2.5"):
        outcome = dispatch(tag)
        assert outcome.returncode == 0, outcome.stderr
        assert "POST " not in outcome.stderr

    moved = dispatch("v1.2.4", after="0" * 40)
    assert moved.returncode != 0
    assert "does not match the fetched tag" in moved.stderr
    assert "POST " not in moved.stderr

    wrong_event_commit = dispatch("v1.2.4", candidate=other_commit)
    assert wrong_event_commit.returncode != 0
    assert "does not match the fetched tag" in wrong_event_commit.stderr
    assert "POST " not in wrong_event_commit.stderr

    unmerged = dispatch("v1.2.6", candidate=other_commit)
    assert unmerged.returncode != 0
    assert "outside protected main" in unmerged.stderr
    assert "POST " not in unmerged.stderr

    duplicate = dispatch("v1.2.4", existing=f"Publish core v1.2.4 at {commit}")
    assert duplicate.returncode == 0, duplicate.stderr
    assert "POST " not in duplicate.stderr

    approved = dispatch("v1.2.4")
    assert approved.returncode == 0, approved.stderr
    assert "publish.yml/dispatches -f ref=main" in approved.stderr
    assert f"inputs[approved_source_sha]={commit}" in approved.stderr
    assert "inputs[core_only]=true" in approved.stderr
    assert "(run 123)" in approved.stdout


def test_openvsx_workflow_seals_a_tested_immutable_candidate_before_manual_publish():
    workflow = (ROOT / ".github" / "workflows" / "openvsx.yml").read_text(
        encoding="utf-8"
    )

    assert "workflow_dispatch:" in workflow
    assert "release_ref:" in workflow
    assert "publish:" in workflow
    assert "Require an immutable release tag" in workflow
    assert "git tag --points-at HEAD" in workflow
    assert "npm ci" in workflow
    assert "npm run audit" in workflow
    assert "npm test" in workflow
    assert (
        workflow.index("npm ci")
        < workflow.index("npm run audit")
        < workflow.index("npm test")
    )
    # Keep the package name bound to the checked-out manifest while using
    # shell-safe quoting (the former nested escaped command broke bash
    # parsing on the protected release runner).
    assert 'version="$(node -p "require(\'./package.json\').version")"' in workflow
    assert "factoryline-vscode-${version}.vsix" in workflow
    assert 'sha256sum "${packages[0]}"' in workflow
    assert "environment: openvsx" in workflow
    assert "if: inputs.publish == true" in workflow
    assert "  authorize:" in workflow
    assert (
        "Require the scoped Open VSX publisher token before candidate work" in workflow
    )
    assert "needs: [authorize, attested-source]" in workflow
    assert "ref: main" in workflow
    assert "git merge-base --is-ancestor" in workflow
    assert "inputs.publish == false || needs.authorize.result == 'success'" in workflow
    assert "needs: [authorize, validate, attested-source]" in workflow
    assert "secrets.OPENVSX_TOKEN" in workflow
    assert "ovsx@1.1.0 publish" in workflow
    assert "OPENVSX_TOKEN is required" in workflow
    assert workflow.index(
        "Require the scoped Open VSX publisher token before candidate work"
    ) < workflow.index("Install, audit, test, and package")


def test_marketplace_workflow_uses_current_gradle_action_and_scoped_secret():
    workflow = (ROOT / ".github" / "workflows" / "jetbrains-marketplace.yml").read_text(
        encoding="utf-8"
    )

    assert "  validate:" in workflow
    assert "  publish:" in workflow
    assert "needs: [validate, attested-source]" in workflow
    assert "environment: jetbrains-marketplace" in workflow
    assert (
        "gradle/actions/setup-gradle@e8fca55a592a1b6a1217db26eec54c8faaf5aceb"
        in workflow
    )
    assert "gradle/actions/setup-gradle@v4" not in workflow
    assert "secrets.JETBRAINS_MARKETPLACE_TOKEN" in workflow
    assert "Test, verify, and check Marketplace package metadata" in workflow
    assert "jetbrains_release_artifact.py" in workflow
    assert (
        "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9" in workflow
    )
    assert (
        "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333" in workflow
    )
    assert "factorylineMarketplaceArchive" in workflow
    assert "Publish verified plugin update" in workflow
    assert workflow.count("chmod +x gradlew") == 3


def test_intellij_workflow_avoids_duplicate_feature_branch_runs():
    workflow = (ROOT / ".github" / "workflows" / "intellij-plugin.yml").read_text(
        encoding="utf-8"
    )

    assert "push:\n    branches: [main]" in workflow
    assert "pull_request:" in workflow
    assert "group: intellij-" in workflow
    assert "cancel-in-progress: true" in workflow
    assert "for attempt in 1 2 3" in workflow
    assert "sleep 20" in workflow


def test_intellij_compatibility_reuses_verified_package_with_cached_dependencies():
    workflow = (ROOT / ".github" / "workflows" / "intellij-plugin.yml").read_text(
        encoding="utf-8"
    )
    gradle = (ROOT / "editors" / "intellij" / "build.gradle.kts").read_text(
        encoding="utf-8"
    )
    package_job = workflow.split("  compatibility:", maxsplit=1)[0]

    assert (
        workflow.count(
            "gradle/actions/setup-gradle@e8fca55a592a1b6a1217db26eec54c8faaf5aceb"
        )
        == 2
    )
    assert "Build, verify, and preflight plugin package" in package_job
    assert "Package verification attempt $attempt failed" in package_job
    assert package_job.count("for attempt in 1 2 3") == 1
    assert (
        "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333" in workflow
    )
    assert "name: factoryline-intellij-plugin" in workflow
    assert "Resolve verified plugin archive" in workflow
    assert 'test "${#archives[@]}" -eq 1' in workflow
    assert "factorylineVerificationArchive" in workflow
    assert (
        "./gradlew buildPlugin verifyPlugin -PfactorylineVerificationProduct"
        not in workflow
    )
    assert 'tasks.named<VerifyPluginTask>("verifyPlugin")' in gradle
    assert "archiveFile.set(file(archive))" in gradle


def test_python_ci_matrix_caches_package_downloads():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    assert "python-version: ${{ matrix.python }}\n          cache: pip" in workflow


def test_vscode_marketplace_workflow_seals_the_candidate_and_requires_a_scoped_secret():
    workflow = (ROOT / ".github" / "workflows" / "vscode-marketplace.yml").read_text(
        encoding="utf-8"
    )

    assert "environment: vscode-marketplace" in workflow
    assert "secrets.VSCE_PAT" in workflow
    assert "VSCE_PAT is required in the vscode-marketplace environment." in workflow
    assert "sha256sum --check SHA256SUMS.txt" in workflow
    assert (
        "mapfile -t packages < <(find . -maxdepth 1 -type f -name 'factoryline-vscode-*.vsix' -print)"
        in workflow
    )
    assert 'test "${#packages[@]}" -eq 1' in workflow
    assert (
        'package.get("publisher"), package.get("name"), package.get("version")'
        in workflow
    )
    assert '--packagePath "$VSCODE_VSIX_PATH"' in workflow
    assert "--oidc" not in workflow
    package = json.loads(
        (ROOT / "editors" / "vscode" / "package.json").read_text(encoding="utf-8")
    )
    assert package["devDependencies"]["@vscode/vsce"] == "4.1.1"
    assert "./editors/vscode/node_modules/.bin/vsce publish" in workflow
    publisher_install = workflow.index("Install and audit locked publisher")
    publish = workflow.index("Publish verified VSIX to Visual Studio Marketplace")
    assert publisher_install < publish
    assert "npm ci --no-audit --ignore-scripts" in workflow[publisher_install:publish]
    assert "npm run audit" in workflow[publisher_install:publish]
    assert "npx --yes @vscode/vsce" not in workflow


def test_vscode_release_workflows_pin_the_audited_npm_client():
    for workflow_name in (
        "vscode-extension.yml",
        "vscode-marketplace.yml",
        "openvsx.yml",
        "publish.yml",
    ):
        workflow = (ROOT / ".github" / "workflows" / workflow_name).read_text(
            encoding="utf-8"
        )
        assert "npm install --global npm@10.9.4" in workflow, workflow_name


def test_hosted_release_and_editor_versions_are_declared():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]
    vscode = json.loads(
        (ROOT / "editors" / "vscode" / "package.json").read_text(encoding="utf-8")
    )
    vscode_lock = json.loads(
        (ROOT / "editors" / "vscode" / "package-lock.json").read_text(encoding="utf-8")
    )
    vscode_readme = (ROOT / "editors" / "vscode" / "README.md").read_text(
        encoding="utf-8"
    )
    release_channels = (ROOT / "docs" / "RELEASE_CHANNELS.md").read_text(
        encoding="utf-8"
    )
    gradle = (ROOT / "editors" / "intellij" / "build.gradle.kts").read_text(
        encoding="utf-8"
    )
    hosted_workflow = (ROOT / ".github" / "workflows" / "hosted-adapter.yml").read_text(
        encoding="utf-8"
    )

    for dependencies in (
        project["dependencies"],
        project["optional-dependencies"]["enterprise"],
    ):
        assert [d for d in dependencies if d.startswith("cryptography")] == [
            "cryptography>=51.0.1,<52"
        ]
    assert project["version"] == __version__
    assert f"factoryline-code-factory=={project['version']}" in release_channels
    assert vscode["version"] == "2.1.6"
    assert "hosted" in project["optional-dependencies"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", vscode["version"])
    assert vscode_lock["version"] == vscode["version"]
    assert vscode_lock["packages"][""]["version"] == vscode["version"]
    assert f"VS Code {vscode['version']}" in vscode_readme
    assert f"Code Factory core {project['version']}" in vscode_readme
    assert f"factoryline-vscode-{vscode['version']}.vsix" in vscode_readme
    assert (
        _match(ROOT / "editors" / "vscode" / "CHANGELOG.md", r"^## ([^ ]+) - ")
        == vscode["version"]
    )
    assert f"factoryline-vscode-{vscode['version']}.vsix" in release_channels
    intellij_version = _match(
        ROOT / "editors" / "intellij" / "build.gradle.kts", r'^version = "([^"]+)"$'
    )
    assert re.fullmatch(r"\d+\.\d+\.\d+", intellij_version)
    assert intellij_version == "2.1.6"
    assert f"factoryline-intellij-{intellij_version}.zip" in release_channels
    assert f"jetbrains-v{intellij_version}" in release_channels
    assert f'version = "{intellij_version}"' in gradle
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"**Code Factory {__version__}**" in readme
    assert "docs/RELEASE_CHANNELS.md" in readme
    assert "docs/commercial-model.md" in readme
    normalized = " ".join(readme.split())
    assert "The full `[factory]` install requires Python 3.11+" in normalized
    overview = (ROOT / "docs/OVERVIEW.md").read_text(encoding="utf-8")
    assert "## The seven bricks" in readme
    assert "### Install the six local bricks offline" in release_channels
    assert '<span id="install-all-six-bricks-offline"></span>' in release_channels
    assert (
        readme.count("docs/RELEASE_CHANNELS.md#install-the-six-local-bricks-offline")
        == 2
    )
    assert "RED-TEAM is an optional hosted service" in release_channels
    for page in (readme, overview):
        normalized_page = " ".join(page.split())
        assert "Five Python distributions provide six local bricks" in normalized_page
        assert "Python 3.10 cannot install this release" in normalized_page
        for name in (
            "FactoryLine",
            "SpecLine",
            "ForgeLine",
            "HSF",
            "Prestige",
            "AppForge",
            "RED-TEAM",
        ):
            assert re.search(rf"^\| \*\*[^|]*{name}[^|]*\*\*", page, re.M)
    assert "docs/RECALL_PRECISION.md" in readme
    for listing in (readme, vscode_readme, release_channels):
        for superseded in ("0/161", "88.24%", "15/91", "114/161", "116/161"):
            assert superseded not in listing
    editor_copy = " ".join(vscode_readme.split())
    assert "configure the native workers you need" in editor_copy
    assert "Install the CLI separately" in editor_copy
    assert f"factoryline-intellij-{intellij_version}.zip" in release_channels
    assert "FACTORY_TEST_POSTGRES_DSN" in hosted_workflow
    assert f"`factoryline-code-factory=={__version__}`" in release_channels
    assert f"Core {__version__}" in release_channels
    assert "bundles the local recall observer" in release_channels


def test_postgres_retry_keeps_one_pinned_image_and_the_real_integration():
    import yaml

    for workflow, name, database in (
        ("hosted-adapter", "postgres-integration", "factory"),
        ("tenant-isolation", "local-evidence", "cf_isolation_test"),
    ):
        path = ROOT / f".github/workflows/{workflow}.yml"
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert config["permissions"] == {"contents": "read"}
        job = config["jobs"][name]
        assert not job.get("continue-on-error") and "services" not in job
        steps = job["steps"]
        assert steps[0]["with"]["persist-credentials"] is False
        assert steps[1]["id"] == "postgres"
        assert steps[1]["run"] == f"bash scripts/ci_postgres.sh {database}"
        assert steps[1]["timeout-minutes"] == 5
        assert not any(step.get("continue-on-error") for step in steps)
        assert (
            steps[-1]["if"] == "${{ always() && steps.postgres.outcome == 'success' }}"
        )
        assert steps[-1]["run"] == "docker rm -fv cf-ci-postgres"
        consumer = next(step for step in steps if "TEST_PORT" in step.get("env", {}))
        assert consumer["env"]["TEST_PORT"] == "${{ steps.postgres.outputs.port }}"
        assert "${TEST_PORT:?}" in consumer["run"]
        if name == "postgres-integration":
            assert "tests/test_hosted_postgres.py" in consumer["run"]
            assert "FACTORY_META_TEST_DATABASE" in consumer["run"]
            assert "FACTORY_TEST_POSTGRES_DSN" in consumer["run"]
        else:
            assert "tenant-isolation-audit --postgres-test-port" in consumer["run"]
            assert steps[-2]["with"]["if-no-files-found"] == "error"


def _run_postgres_stub(tmp_path, script, failed, health, address):
    stub = """
    timeout() {
      [[ "$1 $2 $3 $4 $5" == "-k 5s 45s docker pull" ]] || exit 2
      shift 3
      "$@"
    }
    sleep() { :; }
    docker() {
      echo "$*" >> calls
      case "$1" in
        pull) pulls=$((pulls + 1)); (( pulls > failed )) ;;
        run) [[ $POSTGRES_DB == factory && $POSTGRES_USER == postgres && $health != launch-error ]] ;;
        inspect) echo "$health" ;;
        port) echo "$address" ;;
        rm) : ;;
        *) exit 2 ;;
      esac
    }
    pulls=0
    set -- factory
    """
    return subprocess.run(
        [_workflow_bash(), "--noprofile", "--norc", "-s"],
        cwd=tmp_path,
        input=(stub + script).encode(),
        env={
            **os.environ,
            "failed": str(failed),
            "health": health,
            "address": address,
            "GITHUB_OUTPUT": "output",
            "selected": "untrusted",
        },
        capture_output=True,
        timeout=15,
    )


@pytest.mark.parametrize(
    ("failed", "health", "address", "success"),
    [
        (0, "healthy", "127.0.0.1:41827", True),
        (0, "healthy", "127.0.0.1:65535", True),
        (2, "healthy", "127.0.0.1:41827", True),
        (3, "healthy", "127.0.0.1:41827", False),
        (1, "launch-error", "127.0.0.1:41827", False),
        (1, "unhealthy", "127.0.0.1:41827", False),
        (1, "starting", "127.0.0.1:41827", False),
        (1, "healthy", "0.0.0.0:41827", False),
        (1, "healthy", "127.0.0.1:65536", False),
    ],
)
def test_postgres_registry_fallback_and_cleanup(
    tmp_path, failed, health, address, success
):
    script = (ROOT / "scripts/ci_postgres.sh").read_text(encoding="utf-8")
    result = _run_postgres_stub(tmp_path, script, failed, health, address)
    assert (result.returncode == 0) == success, result.stderr
    calls = (tmp_path / "calls").read_text().splitlines()
    image = "library/postgres:17@sha256:2c8b5bd9fc09bfde001dd6a6f7cd19294a20be098d555b64c945a1de8a233a49"
    registries = ["mirror.gcr.io", "public.ecr.aws/docker", "docker.io"]
    pulls = [f"pull {registry}/{image}" for registry in registries[: failed + 1]]
    assert calls[: len(pulls)] == pulls
    output = tmp_path / "output"
    if failed == 3:
        assert calls == pulls
    else:
        run = calls[len(pulls)]
        assert run.startswith("run --pull=never -d --name cf-ci-postgres ")
        assert run.endswith(pulls[-1].removeprefix("pull "))
        assert "-p 127.0.0.1::5432" in run
        assert "pg_isready -h 127.0.0.1 -U postgres -d factory" in run
        assert "--health-interval 5s --health-timeout 5s --health-retries 12" in run
        assert (calls[-1] == "rm -fv cf-ci-postgres") is not success
        if health == "starting":
            assert sum(call.startswith("inspect ") for call in calls) == 45
    if success:
        assert output.read_text() == f"port={address.rsplit(':', 1)[1]}\n"
    else:
        assert not output.exists()


@pytest.mark.parametrize("address", ["0.0.0.0:5432", "127.0.0.1:0", "127.0.0.1:65536"])
def test_postgres_rejects_bad_endpoints_without_implicit_errexit(tmp_path, address):
    # A conditional function call makes Bash ignore errexit, exposing implicit
    # arithmetic guards that older shells also let through.
    script = (ROOT / "scripts/ci_postgres.sh").read_text(encoding="utf-8")
    guarded = "start() {\n" + script + "\n}\nstart factory || exit $?\n"
    result = _run_postgres_stub(tmp_path, guarded, 0, "healthy", address)
    assert result.returncode == 1, result.stderr
    assert (tmp_path / "calls").read_text().endswith("rm -fv cf-ci-postgres\n")
    assert not (tmp_path / "output").exists()


def test_postgres_rejects_missing_image_pin_before_registry_access(tmp_path):
    script = (ROOT / "scripts/ci_postgres.sh").read_text(encoding="utf-8")
    unpinned = script.replace("@sha256:", "@", 1)
    result = _run_postgres_stub(tmp_path, unpinned, 0, "healthy", "127.0.0.1:5432")
    assert result.returncode == 2, result.stderr
    assert not (tmp_path / "calls").exists()


def test_wheel_resources_are_specific_and_generated_bytecode_is_excluded():
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    assert '"builtin_packs/**/*"' not in project
    assert '"builtin_packs/**/*.json"' in project
    assert '"builtin_packs/**/*.yaml"' in project
    assert "[tool.setuptools.exclude-package-data]" in project
    assert '"**/__pycache__/*"' in project
    data_files = tomllib.loads(project)["tool"]["setuptools"]["data-files"]
    assert set(data_files["share/code-factory/t3"]) == {
        "scripts/cf-proof.ts",
        "scripts/t3_checkpoint_projection.mjs",
        "t3.json",
    }
    observer_files = data_files["share/code-factory/recall"]
    assert set(observer_files) == {
        "scripts/recall_observer.mjs",
        "scripts/recall_harness.mjs",
        "scripts/recall_coverage.mjs",
        "scripts/recall_losses.mjs",
        "scripts/lead_hunter_cli.mjs",
        "scripts/lead_hunter.mjs",
        "scripts/hunt_sources.mjs",
        "scripts/lead_router_cli.mjs",
        "scripts/lead_router.mjs",
        "scripts/sink_coverage_cli.mjs",
        "scripts/sink_coverage.mjs",
    }
    assert set(data_files["share/code-factory/deploy/deep-adapters/rules"]) == {
        "deploy/deep-adapters/rules/semgrep-pattern-limited.yml",
        "deploy/deep-adapters/rules/semgrep-sink-coverage.yml",
    }
    assert set(data_files["share/code-factory/deploy/deep-adapters/hunter"]) == {
        "deploy/deep-adapters/hunter/hunter.md",
        "deploy/deep-adapters/hunter/confirm.md",
        "deploy/deep-adapters/hunter/falsify.md",
    }
    shipped = {Path(path).name for path in observer_files}
    for path in observer_files:
        imports = re.findall(
            r"""from ['"]\./([^'"]+\.mjs)['"]""",
            (ROOT / path).read_text(encoding="utf-8"),
        )
        assert set(imports) <= shipped, path


def test_jetbrains_listing_is_outcome_led_and_first_proof_is_discoverable():
    plugin_xml = (
        ROOT
        / "editors"
        / "intellij"
        / "src"
        / "main"
        / "resources"
        / "META-INF"
        / "plugin.xml"
    ).read_text(encoding="utf-8")
    gradle_path = ROOT / "editors" / "intellij" / "build.gradle.kts"
    changelog_path = ROOT / "editors" / "intellij" / "CHANGELOG.md"
    plugin_version = _match(gradle_path, r'^version = "([^"]+)"$')
    latest_changelog_version = _match(changelog_path, r"^## ([^ ]+) - ")
    screenshot_brief = (
        ROOT / "docs" / "JETBRAINS_MARKETPLACE_SCREENSHOTS.md"
    ).read_text(encoding="utf-8")

    assert "<id>app.factoryline</id>" in plugin_xml
    assert "<name>FactoryLine AI Proof</name>" in plugin_xml
    description = re.search(
        r"<description><!\[CDATA\[(.*?)\]\]></description>", plugin_xml, re.S
    )
    assert description is not None
    description = description.group(1)
    assert "Review AI changes with evidence in view" in description
    assert "Review AI code changes before you merge." in description
    assert "Android Studio" in description
    for action in ("Review Current Diff", "Review This File"):
        assert action in description
        assert f'text="{action}"' in plugin_xml
    assert "FactoryLine is free." in description
    assert latest_changelog_version == plugin_version
    assert f"Local evidence in {plugin_version}" in description
    assert f"<strong>{plugin_version}:</strong>" in plugin_xml
    assert "Tools | FactoryLine | Run First Proof" in description
    assert "local setup demonstration, not a repository assessment" in description
    assert "does not upload project source or receipts" in description
    assert "separately configured local FactoryLine runtime" in description
    assert "Junie is optional." in description
    assert "You control applying changes, merging, and publishing." in description
    assert "Checks are bounded and do not certify a repository." in description
    assert 'href="https://github.com/zrk222/code-factory"' in description
    assert 'href="https://github.com/zrk222/code-factory/issues"' in description
    assert "Graph Ops to inspect evidence and choose the next action" in description
    assert 'id="app.factoryline.intellij.firstProof"' in plugin_xml
    assert "Run First Proof" in plugin_xml
    assert 'id="app.factoryline.intellij.openGraphOps"' in plugin_xml
    assert "Unified Graph Ops" in plugin_xml
    assert 'id="app.factoryline.intellij.openGuardian"' in plugin_xml
    assert "Open Guardian Core" in plugin_xml
    assert 'id="app.factoryline.intellij.openAppForge"' in plugin_xml
    assert "Open AppForge Mission Control" in plugin_xml
    assert "Use real plugin UI, not concept art." in screenshot_brief
    assert "1280x800" in screenshot_brief


def test_intellij_source_uses_supported_choice_dialog_api_with_safe_defaults():
    actions = (
        ROOT
        / "editors"
        / "intellij"
        / "src"
        / "main"
        / "kotlin"
        / "app"
        / "factoryline"
        / "intellij"
        / "FactoryLineActions.kt"
    ).read_text(encoding="utf-8")

    assert "Messages.showChooseDialog" not in actions
    assert actions.count("Messages.showDialog(") >= 4
    assert "risks, 1, Messages.getQuestionIcon()" in actions
    assert (
        'FactoryLineExecutionConfirmation.confirm(project, "Prepare Repair Scope")'
        in actions
    )


def test_intellij_build_uses_the_gradle_9_5_compatible_kotlin_plugin_line():
    settings = (ROOT / "editors" / "intellij" / "settings.gradle.kts").read_text(
        encoding="utf-8"
    )
    build = (ROOT / "editors" / "intellij" / "build.gradle.kts").read_text(
        encoding="utf-8"
    )

    assert 'id("org.jetbrains.kotlin.jvm") version "2.4.10"' in settings
    assert 'id("org.jetbrains.kotlin.jvm") version "2.1.20"' not in settings
    assert "jvmDefault.set(JvmDefaultMode.NO_COMPATIBILITY)" in build


def test_marketplace_acquisition_kit_uses_real_product_assets_and_observed_metrics_only():
    kit = (ROOT / "docs" / "JETBRAINS_MARKETPLACE_ACQUISITION_KIT.md").read_text(
        encoding="utf-8"
    )
    baseline = json.loads(
        (ROOT / "docs" / "JETBRAINS_MARKETPLACE_MEASUREMENT.json").read_text(
            encoding="utf-8"
        )
    )

    assert "Catch AI-generated tests that could never fail — before review." in kit
    assert "Run First Proof" in kit
    assert "factory mvp" in kit
    assert "Graph Ops" in kit
    assert "conversion rate" in kit
    assert "causal uplift" in kit
    assert "deliberately leaves" in kit
    assert baseline == {
        "schema": "factory.jetbrains-marketplace-baseline.v1",
        "recorded_at": "2026-08-04T05:00:00Z",
        "source": "https://plugins.jetbrains.com/api/plugins/33009",
        "plugin_id": 33009,
        "downloads": 46,
        "listed_version": "0.7.1",
        "listing_status": "MARKETPLACE_UPDATE_PENDING",
        "measurement_boundary": {
            "download_delta": "publicly observable",
            "conversion_rate": "unavailable_without_Marketplace_impressions_or_page_views",
            "causal_uplift": "unavailable_without_attribution_or_a_controlled_experiment",
            "productivity_or_savings": "not a_Marketplace_download_metric",
        },
    }
    assets = ROOT / "docs" / "assets" / "marketplace"
    for name in ("factory-studio-mvp-1280x800.png", "graph-ops-studio-1280x800.png"):
        assert (assets / name).is_file(), name


def test_jetbrains_price_is_owner_locked_reproducible_and_not_claimed_live():
    sample = json.loads(
        (ROOT / "docs" / "JETBRAINS_PRICING_BENCHMARK.json").read_text(encoding="utf-8")
    )
    prices = [entry["monthly_price"] for entry in sample["comparables"]]

    average = sum(prices) / len(prices)
    assert round(average, 2) == sample["sample_average"]
    assert sample["owner_approved_monthly_price"] == 12.95
    assert sample["owner_approved_annual_price"] == 139.95
    assert (
        round((average - sample["owner_approved_monthly_price"]) / average, 10)
        == sample["discount_from_sample_average"]
    )
    assert sample["status"] == "owner_approved_future_price_not_active_on_marketplace"
    assert sample["free_through"] == "2026-12-31"


def test_jetbrains_paid_launch_is_complete_but_cannot_activate_early():
    plan = json.loads(
        (ROOT / "docs" / "JETBRAINS_MONETIZATION_2027.json").read_text(encoding="utf-8")
    )
    runbook = (ROOT / "docs" / "JETBRAINS_MONETIZATION_2027.md").read_text(
        encoding="utf-8"
    )
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    active_xml = (
        ROOT
        / "editors"
        / "intellij"
        / "src"
        / "main"
        / "resources"
        / "META-INF"
        / "plugin.xml"
    ).read_text(encoding="utf-8")
    staged_xml = (
        ROOT
        / "editors"
        / "intellij"
        / "monetization"
        / "plugin-product-descriptor-2027.xml"
    ).read_text(encoding="utf-8")

    assert plan["offer"]["founding_proof_pro"]["monthly_price_usd"] == 12.95
    assert plan["offer"]["founding_proof_pro"]["annual_price_usd"] == 139.95
    assert plan["offer"]["proof_pro"]["monthly_price_usd"] == 9.0
    assert plan["offer"]["proof_pro"]["annual_price_usd"] == 90.0
    assert plan["offer"]["appforge_builder"]["monthly_price_usd"] == 24.0
    assert plan["offer"]["paid_from"] == "2027-01-01"
    assert plan["plugin"]["current_free_version"] == "0.9.1"
    assert plan["paid_descriptor"] == {
        "product_code": "PFACTORYLINE",
        "product_code_status": "proposed_not_registered",
        "release_date": "20270101",
        "release_version": "20271",
        "optional": True,
        "active_descriptor_contains_product_descriptor": False,
        "staging_template": "editors/intellij/monetization/plugin-product-descriptor-2027.xml",
    }
    assert "<product-descriptor" not in active_xml
    assert "$12.95" not in active_xml and "$139.95" not in active_xml
    assert (
        "$5.95 USD per named seat/month or $60 USD per named seat/year"
        not in active_xml
    )
    assert (
        "Optional paid features are not active in this Marketplace build" in active_xml
    )
    assert "star Code Factory" not in active_xml
    assert not (
        ROOT
        / "editors"
        / "intellij"
        / "src"
        / "main"
        / "kotlin"
        / "app"
        / "factoryline"
        / "intellij"
        / "FactoryLineGitHubStarPrompt.kt"
    ).exists()
    assert "Founding Proof Pro at $5.95" not in readme
    assert 'code="PFACTORYLINE"' in staged_xml
    assert 'release-date="20270101"' in staged_xml
    assert 'release-version="20271"' in staged_xml
    assert 'optional="true"' in staged_xml
    assert len(plan["activation_gates"]) == 9
    assert plan["current_verdict"] == "MONETIZATION_GATE_BLOCKED"
    for phrase in (
        "licensed",
        "active-trial",
        "expired-trial",
        "unlicensed",
        "offline",
        "uninitialized-facade",
    ):
        assert phrase in runbook


def test_jetbrains_publication_workflow_blocks_an_occupied_binary_update_slot():
    workflow = (ROOT / ".github" / "workflows" / "jetbrains-marketplace.yml").read_text(
        encoding="utf-8"
    )

    assert "Require an open Marketplace binary-update slot" in workflow
    assert "scripts/jetbrains_marketplace_status.py" in workflow
    assert "--plugin-id 33009 --require-upload-slot --json" in workflow
    assert "guardianReleaseGate" in workflow
    assert "verify sealed candidate" in workflow
    assert "Restore Gradle wrapper execute permission" in workflow
    assert "needs: [authorize, validate, compatibility, attested-source]" in workflow


def test_jetbrains_reviewer_and_growth_docs_keep_external_approval_and_reviews_honest():
    reviewer = (ROOT / "docs" / "JETBRAINS_REVIEWER_SUMMARY.md").read_text(
        encoding="utf-8"
    )
    compliance = (
        ROOT / "docs" / "JETBRAINS_MARKETPLACE_COMPLIANCE_0_8_19.md"
    ).read_text(encoding="utf-8")
    growth = (ROOT / "docs" / "JETBRAINS_POST_RELEASE_GROWTH.md").read_text(
        encoding="utf-8"
    )

    assert "Guardian Core" in reviewer
    assert "manual review" in reviewer
    assert "external" in compliance
    assert "guardianReleaseGate" in compliance
    assert "prepared, not executed" in growth
    assert "honest Marketplace review" in growth
    assert "no Marketplace-review prompt" in growth
    assert "fabricated" in growth


def test_ci_builds_checks_and_smokes_the_installable_package():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    assert "permissions:\n  contents: read" in workflow
    assert "package-contract:" in workflow
    assert "python -m build" in workflow
    assert "python -m twine check dist/*" in workflow
    assert "python -m pip install dist/*.whl" in workflow
    assert "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce" in workflow
    assert (
        "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9" in workflow
    )


def test_zenodo_metadata_and_visual_evidence_are_publicly_archivable():
    metadata = json.loads((ROOT / ".zenodo.json").read_text(encoding="utf-8"))

    assert metadata["upload_type"] == "software"
    assert metadata["access_right"] == "open"
    assert metadata["creators"] == [{"name": "Katz, Richard"}]
    assert (
        metadata["related_identifiers"][0]["identifier"]
        == "https://github.com/zrk222/code-factory"
    )
    assert "publication_date" not in metadata
    assert "TypeScript" in metadata["description"]
    assert "Ruby, Go and PHP" in metadata["description"]
    assert "541 annotated synthetic findings" in metadata["description"]
    assert "Blade runtime fixtures" in metadata["description"]
    assert "114 of 161" not in metadata["description"]
    assert (
        "40-case held-out model review in which the precision gates passed and the second pass missed its recall target"
        in metadata["description"]
    )
    assert "Expertise.ai" not in metadata["description"]
    assert "conceptual visual walkthrough" not in metadata["description"]
    assert "prd-grill" in metadata["keywords"]
    assert "verifier-plane" in metadata["keywords"]
    assert "github-pull-request" in metadata["keywords"]
    assert "proof-review" in metadata["keywords"]
    assert "plan-to-proof-review" in metadata["keywords"]
    assert "design-review" in metadata["keywords"]
    assert "langgraph-assurance" in metadata["keywords"]
    editor = json.loads(
        (ROOT / "editors" / "vscode" / "package.json").read_text(encoding="utf-8")
    )
    assert f"editor adapters target {editor['version']}" in metadata["description"]
    assert "541 annotated synthetic findings" in metadata["description"]
    assert "116 of 161" not in metadata["description"]
    assert "gauntlet" in metadata["keywords"]
    assert "survival-card" in metadata["keywords"]

    assets = ROOT / "docs" / "assets"
    for name in (
        "verify-policy.gif",
        "factoryline-logo-480.png",
        "factory-editor-control-room.svg",
        "operational-proof-loop-1600x900.png",
        "operational-proof-loop.svg",
        "prd-to-app-factory.svg",
        "product-missions.svg",
        "signal-loop.svg",
    ):
        assert (assets / name).is_file(), name
    for retired in (
        "code-factory-proof-first.png",
        "code-factory-quickstart-cover-v0171.png",
        "code-factory-quickstart-v0171.mp4",
        "factory-studio-control-room.png",
        "factory-studio-control-room-1080.png",
    ):
        assert not (assets / retired).exists(), retired
    assert not (assets / "how-it-works").exists()
    assert (ROOT / "docs" / "PRODUCT_VISUALS.md").is_file()
    assert not (ROOT / "docs" / "HOW_IT_WORKS_VISUAL.md").exists()

    operational_loop = assets / "operational-proof-loop-1600x900.png"
    with operational_loop.open("rb") as handle:
        assert handle.read(8) == b"\x89PNG\r\n\x1a\n"
        assert struct.unpack(">I", handle.read(4)) == (13,)
        assert handle.read(4) == b"IHDR"
        assert struct.unpack(">II", handle.read(8)) == (1600, 900)

    visual_guide = (ROOT / "docs" / "PRODUCT_VISUALS.md").read_text(encoding="utf-8")
    assert "Operational proof loop" in visual_guide
    assert "editorial workflow diagram" in visual_guide

    source_manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "recursive-include docs *.md *.svg *.json" in source_manifest
    assert not re.search(
        r"^recursive-include docs .*\*\.(?:png|gif)", source_manifest, re.M
    )
    assert "graph_ops.html" in (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    for path in (
        ROOT / "PUBLICATION_GUIDE.md",
        ROOT / "docs" / "ARCHITECTURE.md",
        ROOT / "docs" / "JETBRAINS_CONTROL_ROOM.md",
    ):
        assert "```mermaid" in path.read_text(encoding="utf-8"), path.name

    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    for entry in (
        "include .zenodo.json",
        "include CITATION.cff",
        "recursive-include docs *.md *.svg",
        "*.json",
    ):
        assert entry in manifest

    for generated_tree in (
        "editors/vscode/node_modules",
        "editors/vscode/dist",
        "editors/intellij/.gradle",
        "editors/intellij/.intellijPlatform",
        "editors/intellij/.kotlin",
        "editors/intellij/build",
    ):
        assert f"prune {generated_tree}" in manifest


def test_release_core_matches_registry_browser_and_muse():
    from factoryline.live_activity import viewer_template
    from factoryline.webmcp import webmcp_manifest

    registry = json.loads((ROOT / "mcp/server.json").read_bytes())
    package = registry["packages"][0]
    assert registry["version"] == package["version"] == __version__
    assert f"factoryline-code-factory=={__version__}" in [
        arg.get("value") for arg in package["runtimeArguments"]
    ]
    assert webmcp_manifest()["core_version"] == __version__
    live = viewer_template("studio_live.html", "test")
    assert f"core_version:{json.dumps(__version__)}" in live
    assert "/*__LIVE_CORE__*/" not in live
    plugin = ROOT / "plugins/muse-code-factory-audit/.muse-plugin/plugin.json"
    assert (
        f"Code Factory {__version__} " in json.loads(plugin.read_bytes())["description"]
    )
    guide = (ROOT / "docs/MCP_REGISTRY.md").read_text(encoding="utf8")
    muse = guide.split("## Muse Code plugin catalog", 1)[1].split("\n## ", 1)[0]
    assert f"factoryline-code-factory=={__version__}" in muse
    assert "factory.capabilities.core_version" in muse


def test_muse_prestige_input_matches_the_public_page():
    page = ROOT / "public/meta-connector/index.html"
    snapshot = ROOT / "smoke/meta-connector-rest-v1.ui"
    plugin = ROOT / "plugins/muse-code-factory-audit/.muse-plugin/plugin.json"
    version = json.loads(plugin.read_bytes())["version"]
    channels = (ROOT / "docs/RELEASE_CHANNELS.md").read_text(encoding="utf-8")
    assert f"| Muse | {version} candidate." in channels
    # Keep the published download pinned until the candidate is accepted.
    asset = "https://github.com/zrk222/code-factory/releases/download/v0.55.0/code-factory-build-audit-2.0.2.zip"
    assert channels.count(asset) == 1
    assert page.read_text(encoding="utf-8").count(asset) == 2
    assert snapshot.read_bytes() == page.read_bytes(), (
        "Refresh the Prestige snapshot from public/meta-connector/index.html"
    )


def test_api_cost_examples_use_observed_deltas_and_separate_billing_modes():
    from datetime import datetime

    baseline = json.loads((ROOT / "docs/CF_EDITOR_CHECKPOINT.json").read_bytes())
    before = baseline["editors"]["codex"]["install"]
    page = (ROOT / "docs/SAVINGS_TRACKER.md").read_text(encoding="utf8")
    section = page.split("## API cost estimates\n", 1)[1].split("\n## ", 1)[0]
    stamp = "2026-12-30T01:25:22+00:00"
    elapsed = (
        datetime.fromisoformat(stamp) - datetime.fromisoformat(baseline["utc"])
    ).total_seconds()
    assert elapsed == 307238 and before[1] - before[2] == before[3]
    count, full, brief = 1590, 60396990, 457871
    fewer = full - brief
    growth = fewer - before[3]
    monthly = growth * 30 * 86400 / elapsed
    assert (
        f"| Dec 30, 2026 at 01:25:22 | {count:,} | {full:,} | {brief:,} | {fewer:,} |"
        in section
    )
    assert f"{count - before[0]} distinct reports" in section
    assert f"{growth:,}" in section and f"{monthly:,.0f} fewer report tokens" in section
    assert f"{fewer / full:.2%} shorter" in section
    for rate, mode in [
        (2, "Sol, short input"),
        (8, "Astra, short input"),
        (16, "Astra, long input"),
        (40, "Astra, long input written to a 12-hour cache"),
    ]:
        prices = " | ".join(f"${n * rate / 1e6:,.2f}" for n in (fewer, growth, monthly))
        assert f"{mode} | ${rate} | {prices} |" in section
    assert "https://developers.openai.com/api/docs/pricing" in section
    assert "qualifying long-context cache writes" in section
    assert "Subscription quotas and reset periods vary" in section
    assert "does not read invoices" in section
    for name in (
        "README.md",
        "docs/PREVIEW.md",
        "docs/OVERVIEW.md",
        "editors/vscode/README.md",
        "editors/intellij/README.md",
        "deploy/huggingface/README.md",
    ):
        text = (ROOT / name).read_text(encoding="utf8")
        assert f"{fewer:,} fewer tokens" in text
        assert f"could save **${fewer * 2 / 1e6:.2f}**" in text
        assert "Subscription quotas vary" in text
        assert "SAVINGS_TRACKER.md#api-cost-estimates" in text


def test_editor_brief_sample_reconciles_shared_reports_and_public_copy():
    sample = json.loads((ROOT / "docs/CF_CONTEXT_SAMPLE.json").read_bytes())["editors"]
    assert sample["schema"] == "factory.live-report-sample.v1"
    assert sample["whole_session_tokens_saved"] is sample["cost_saved_usd"] is None
    assert sample["observed_at_utc"].endswith("Z")
    rows, totals = sample["pairs"], sample["summary"]
    assert set(totals) == {"Codex", "Claude Code", "Shared", "Combined"}
    for row in rows:
        assert set(row) == {"editors", "full_tokens", "brief_tokens"}
        assert row["editors"] in (["Codex"], ["Claude Code"], ["Codex", "Claude Code"])
        assert min(row["full_tokens"], row["brief_tokens"]) > 0
    for name, total in totals.items():
        selected = [
            r
            for r in rows
            if name == "Combined"
            or name in r["editors"]
            or (name == "Shared" and len(r["editors"]) == 2)
        ]
        full = sum(r["full_tokens"] for r in selected)
        brief = sum(r["brief_tokens"] for r in selected)
        assert total == dict(
            reports=len(selected),
            full_tokens=full,
            brief_tokens=brief,
            tokens_omitted=full - brief,
            reduction_percent=round(100 * (full - brief) / full, 1),
        )
    unique = totals["Combined"]
    assert totals["Codex"]["reports"] + totals["Claude Code"]["reports"] == (
        unique["reports"] + totals["Shared"]["reports"]
    )
    assert unique["tokens_omitted"] == (
        totals["Codex"]["tokens_omitted"]
        + totals["Claude Code"]["tokens_omitted"]
        - totals["Shared"]["tokens_omitted"]
    )
    for filename in (
        "README.md",
        "docs/OVERVIEW.md",
        "docs/PREVIEW.md",
        "docs/SAVINGS_TRACKER.md",
        "deploy/huggingface/README.md",
        "CHANGELOG.md",
    ):
        copy = (ROOT / filename).read_text(encoding="utf-8")
        assert f"{unique['tokens_omitted']:,}" in copy
        assert f"{unique['reduction_percent']:.1f}%" in copy
        assert f"{unique['full_tokens']:,}" in copy
        assert f"{unique['brief_tokens']:,}" in copy
        assert "model tokens" in copy and "receipt" in copy.lower()


def test_context_sample_reconciles_unique_reports_and_public_previews():
    sample = json.loads((ROOT / "docs/CF_CONTEXT_SAMPLE.json").read_bytes())
    rows = sample["reports"]
    assert sample["whole_session_tokens_saved"] is sample["cost_saved_usd"] is None
    assert len({r["full_sha256"] for r in rows}) == len(rows) == 3
    assert [row["verdict"] for row in rows] == ["HEALTHY", "HEALTHY", "BLOCK"]
    start, end = sample["period_utc"]
    for row in rows:
        assert start < row["created_at"] < end
        assert row["full_tokens"] - row["brief_tokens"] == row["tokens_omitted"]
        assert all(
            re.fullmatch("[0-9a-f]{64}", row[k])
            for k in ("full_sha256", "brief_sha256")
        )
    totals = sample["totals"]
    assert totals == {
        k: sum(r[k] for r in rows)
        for k in ("full_tokens", "brief_tokens", "tokens_omitted")
    }
    for name in (
        "README.md",
        "docs/PREVIEW.md",
        "docs/OVERVIEW.md",
        "docs/SAVINGS_TRACKER.md",
    ):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert f"{totals['tokens_omitted']:,}" in text
        assert (
            "SAVINGS_TRACKER.md#tracked-session" in text or "## Tracked session" in text
        )


def test_both_top_tens_and_release_copy_match_the_measured_context_sample():
    sample = json.loads((ROOT / "docs/CF_CONTEXT_SAMPLE.json").read_bytes())
    counts = sample["totals"]
    saved = f"{counts['tokens_omitted']:,}"
    url = "https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session"
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for audience in ("beginners", "senior engineers"):
        section = readme.split(f"### 10 reasons for {audience}\n")[1].split("\n### ")[0]
        assert re.findall(r"^(\d+)\. ", section, re.M) == [str(i) for i in range(1, 11)]
        reasons = [line for line in section.splitlines() if saved in line]
        assert len(reasons) == 1 and url in reasons[0]
        assert "three" in reasons[0].lower() and "tokens" in reasons[0]
    for path in (
        "docs/RELEASE_CHANNELS.md",
        "editors/intellij/src/main/resources/META-INF/plugin.xml",
        "editors/vscode/README.md",
        "deploy/huggingface/README.md",
        "docs/MCP_REGISTRY.md",
        "docs/T3_CODE.md",
    ):
        text = (ROOT / path).read_text(encoding="utf-8")
        assert saved in text and url in text, path


def test_codex_usage_sample_is_privacy_safe_and_does_not_invent_savings():
    sample = json.loads(
        (ROOT / "docs" / "CODEX_USAGE_SAMPLE.json").read_text(encoding="utf-8")
    )

    assert sample["scope"]["assembly_invocations"] == 19
    assert (
        sum(sample["assembly_invocations"][key] for key in ("real", "help", "dry_run"))
        == 19
    )
    assert sample["token_counters"]["attribution"] == "not_attributable_to_code_factory"
    assert sample["productivity_claims"]["quality"] == "unknown"
    assert sample["productivity_claims"]["time_saved_seconds"] is None
    assert sample["productivity_claims"]["tokens_saved"] is None
    assert all(value is False for value in sample["privacy"].values())


def test_release_history_lives_in_the_changelog_not_the_landing_page() -> None:
    """Keep version provenance without making the README a release archive."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

    assert "[Changelog](CHANGELOG.md)" in readme
    assert "## New in 0.25.0:" not in readme
    assert "## New in 0.24.0:" not in readme
    for version in (
        "0.24.0",
        "0.25.0",
        "0.26.0",
        "0.27.0",
        "0.28.0",
        "0.28.2",
        "0.29.0",
        "0.30.0",
        "0.31.0",
    ):
        assert version in changelog


def test_habituation_essay_is_explicit_about_its_evidence_boundary() -> None:
    essay = (ROOT / "docs" / "HABITUATION_ESSAY.md").read_text(encoding="utf-8")

    assert "Treat it as a hypothesis, not a verdict" in essay
    assert "blocking policy is even eligible" in essay
    assert "does not rank people, compare teams, transmit observations" in essay


PACKAGE = ROOT / "factoryline"


def _public_callables() -> list[tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef]]:
    result = []
    for path in sorted(PACKAGE.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        nodes = list(tree.body)
        for owner in tree.body:
            if isinstance(owner, ast.ClassDef) and not owner.name.startswith("_"):
                nodes.extend(owner.body)
        for node in nodes:
            if isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) and not node.name.startswith("_"):
                result.append((path, node))
    return result


def test_every_public_function_and_method_has_a_meaningful_docstring() -> None:
    missing = []
    for path, node in _public_callables():
        docstring = ast.get_docstring(node)
        if docstring is None or len(" ".join(docstring.split())) < 20:
            missing.append(f"{path.relative_to(ROOT)}:{node.lineno}:{node.name}")

    assert missing == [], "PUBLIC_API_DOCSTRINGS_COMPLETE missing:\n" + "\n".join(
        missing
    )


def test_public_callable_inventory_respects_private_class_boundary(
    tmp_path, monkeypatch
):
    import sys

    (tmp_path / "sample.py").write_text(
        "def exposed(): pass\n"
        "def _internal(): pass\n"
        "class Public:\n    def method(self): pass\n    def _hidden(self): pass\n"
        "class _Private:\n    def implementation(self): pass\n"
    )
    monkeypatch.setattr(sys.modules[__name__], "PACKAGE", tmp_path)
    assert [node.name for _, node in _public_callables()] == ["exposed", "method"]


def test_fail_closed_public_surfaces_document_refusal_semantics() -> None:
    required = {
        "factoryline/enterprise_receipts.py": {
            "validate_receipt_v2": "EnterpriseReceiptError",
            "sign_payload": "EnterpriseReceiptError",
            "seal_receipt_v2": "EnterpriseReceiptError",
            "verify_receipt_v2": "EnterpriseReceiptError",
            "sign_policy_bundle": "EnterpriseReceiptError",
            "sign_revocations": "EnterpriseReceiptError",
            "generate_key_material": "EnterpriseReceiptError",
        },
        "factoryline/migration.py": {
            "assess_migration_readiness": "MigrationError",
            "verify_migration_readiness": "structured invalid",
            "build_repository_context": "MigrationError",
            "verify_repository_context": "structured invalid",
        },
        "factoryline/habituation.py": {
            "normalize_review": "HabituationError",
            "record_review": "HabituationError",
            "record_calibration": "HabituationError",
            "blind_spot_sample": "HabituationError",
            "record_resample_outcome": "HabituationError",
            "evaluate_gate": "HabituationError",
        },
        "factoryline/cdte.py": {
            "normalize_constraint": "CDTEError",
            "normalize_constraints": "CDTEError",
            "load_registry": "CDTEError",
            "record_scan": "CDTEError",
            "resolve_conflict": "CDTEError",
            "draft_adr": "CDTEError",
            "bind_evidence": "CDTEError",
        },
        "factoryline/signed_receipts.py": {
            "validate_receipt": "SignedReceiptError",
            "resolve_sigstore_command": "SignedReceiptError",
            "sign_receipt": "SignedReceiptError",
            "verify_receipt": "SignedReceiptError",
        },
    }
    # Parse the package once. Re-running _public_callables for every module
    # turns this repository-wide validation into quadratic work as public
    # modules grow, which made the deterministic gate needlessly slow.
    found: dict[str, dict[str, str]] = {}
    for path, node in _public_callables():
        module = path.relative_to(ROOT).as_posix()
        found.setdefault(module, {})[node.name] = ast.get_docstring(node) or ""

    failures = []
    for path, callables in required.items():
        for name, phrase in callables.items():
            if phrase.lower() not in found[path][name].lower():
                failures.append(f"{path}:{name} must document {phrase}")

    assert failures == [], "\n".join(failures)


def test_security_configuration_size_guard_is_pinned_without_raising_prior_limits():
    from factoryline.architecture_guard import file_size_guard_is_pinned

    root = Path(__file__).resolve().parents[1]
    policy = json.loads((root / "architecture-policy.json").read_text())
    guard = policy["file_size_guard"]
    assert policy["budgets"]["max_python_files"] == 476
    assert guard["files"]["factoryline/security_configuration.py"]["max_lines"] == 300
    assert file_size_guard_is_pinned(guard)
    guard["files"]["factoryline/security_configuration.py"]["max_lines"] += 1
    assert not file_size_guard_is_pinned(guard)


def test_unreleased_notes_are_unique_and_internal_links_resolve():
    raw = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert raw.count("\n## Unreleased\n") == 1
    notes = raw.split("\n## Unreleased\n", 1)[1].split("\n## ", 1)[0]
    bullets = [line for line in notes.splitlines() if line.startswith("- ")]
    assert len(bullets) == len(set(bullets))
    for target in re.findall(r"\]\(([^)]+)\)", notes):
        path = target.split("#", 1)[0]
        if path and ":" not in path:
            assert (ROOT / path).is_file(), target


def test_readme_highlights_match_latest_released_changelog():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    version = re.search(r"^## (\d+\.\d+\.\d+) \(", changelog, re.M)
    assert version and version[1] == __version__
    release = changelog[version.end() :].split("\n## ", 1)[0]
    highlights = readme.split("## What changed\n", 1)[1].split("\n## ", 1)[0]
    assert highlights.strip().startswith(f"**Code Factory {__version__}**")
    assert f"/releases/tag/v{__version__})" in highlights
    bullets = [line for line in release.splitlines() if line.startswith("- **")]
    assert bullets
    assert highlights.split("- [Changelog]")[0].strip().splitlines()[2:] == bullets


def test_both_release_paths_require_the_same_production_signer():
    import yaml

    for name in ("publish", "attest-release"):
        workflow = (ROOT / f".github/workflows/{name}.yml").read_text(encoding="utf-8")
        job = yaml.safe_load(workflow)["jobs"][
            "sign_release" if name == "publish" else "attest"
        ]
        assert job["permissions"]["attestations"] == "write"
        steps = job["steps"]
        sign = next(
            step for step in steps if step.get("name", "").startswith("Sign and verify")
        )
        assert 'git show "$GITHUB_SHA:scripts/sign_release.sh"' in sign["run"]
        assert 'bash "$RUNNER_TEMP/sign_release.sh" --sign ' in sign["run"]
        assert sign["env"]["CERT_IDENTITY"].endswith(f"/{name}.yml@refs/heads/main")
        assert (
            sign["env"]["CERT_OIDC_ISSUER"]
            == "https://token.actions.githubusercontent.com"
        )
        provenance = next(
            step for step in steps if step.get("uses", "").startswith("actions/attest@")
        )
        assert steps.index(sign) < steps.index(provenance)
        assert "continue-on-error" not in sign

    script = (ROOT / "scripts/sign_release.sh").read_text(encoding="utf-8")
    assert 'read_embedded("root.json", repository)' in script
    assert "updater.download_target(info)" in script
    assert "signing_config_rekor_v2.v0.2.json" in script
    assert script.count('sigstore --trust-config "$trust_config"') == 2
    assert "--rekor-version 2" in script
    assert (
        '--cert-identity "$CERT_IDENTITY" --cert-oidc-issuer "$CERT_OIDC_ISSUER"'
        in script
    )


@pytest.mark.parametrize(
    "failure",
    [
        "none",
        "trust",
        "sign",
        "verify",
        "missing",
        "stale",
        "ref",
        "empty",
        "preflight",
    ],
)
def test_signing_failures_stop_before_success(tmp_path, failure):
    # Replace only the temporary interpreter. Exercise the real shell orchestration offline.
    bash = _workflow_bash()
    script = (ROOT / "scripts/sign_release.sh").read_text(encoding="utf-8")
    (tmp_path / "run.sh").write_bytes(script.encode())
    (tmp_path / "wheel").write_bytes(b"dist")
    (tmp_path / "signer").write_bytes(b"""#!/usr/bin/env bash
case "$*" in
  *"pip install"*) exit 0 ;;
  *" sign "*) echo sign; [[ "$FAIL" != sign ]] || exit 1; [[ "$FAIL" == empty ]] || echo signed > "$8" ;;
  *" verify identity "*) echo verify; [[ "$FAIL" != verify ]] ;;
  *) echo trust; [[ "$FAIL" != trust ]] ;;
esac
""")
    command = """
python() { mkdir -p "$4/bin"; cp signer "$4/bin/python"; chmod +x "$4/bin/python"; }
export RUNNER_TEMP="$PWD" CERT_IDENTITY=id CERT_OIDC_ISSUER=issuer GITHUB_REF=refs/heads/main
[[ "$FAIL" != ref ]] || GITHUB_REF=refs/heads/branch
if [[ "$FAIL" == stale ]]; then mkdir out; echo bad > out/wheel.sigstore.json; fi
set -- --sign out wheel
if [[ "$FAIL" == preflight ]]; then set -- --preflight; fi
if [[ "$FAIL" == missing ]]; then set -- "$@" missing; fi
source run.sh
"""
    env = {**os.environ, "FAIL": failure}
    if os.name == "nt":
        # Git Bash searches the inherited developer PATH for every fixture process.
        git = Path(bash).parent.parent
        system = Path(os.environ["SystemRoot"])
        env["PATH"] = os.pathsep.join(
            str(path)
            for path in (git / "bin", git / "usr/bin", system / "System32", system)
        )
    result = subprocess.run(
        [bash, "-c", command],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert (result.returncode == 0) == (failure in {"none", "preflight"}), result.stderr
    assert ("SIGSTORE_VERIFIED=" in result.stdout) == (failure == "none")
    assert ("sign" in result.stdout.splitlines()) == (
        failure in {"none", "sign", "verify", "empty"}
    )
    assert ("verify" in result.stdout.splitlines()) == (failure in {"none", "verify"})


def test_q9_model_addendum_preserves_workload_and_qualification() -> None:
    import hashlib
    import math

    evidence = Path("docs/evidence")
    addendum = json.loads(
        (evidence / "heldout-recall-results-20261212-q9-model.json").read_bytes()
    )
    hosted_name = "heldout-recall-results-20261211-q9-ci.json"
    hosted_bytes = (evidence / hosted_name).read_bytes()
    assert addendum["sha256"][hosted_name] == hashlib.sha256(hosted_bytes).hexdigest()
    assert all(
        re.fullmatch(r"[0-9a-f]{64}", digest) for digest in addendum["sha256"].values()
    )
    registered = json.loads(hosted_bytes)["cohorts"]["q9"]["registered"]
    assert addendum["registered"] == registered

    workload = addendum["workload"]
    first, caller, falsifier = (
        workload[stage] for stage in ("first_pass", "caller_pass", "falsifier")
    )
    assert sum(first.values()) == workload["hunter_review_lines"] == 995
    assert sum(caller.values()) == first["unclear"]
    assert (
        first["tp"] + caller["tp"]
        == workload["single_tier_lines"]
        == sum(falsifier.values())
        == 200
    )
    assert falsifier["tp"] == workload["hunter_consensus_lines"] == 88
    unique = workload["hunter_consensus_lines"] + workload["router_confirmed_lines"]
    unique -= workload["hunter_router_overlap_lines"]
    assert unique == workload["combined_unique_lines"] == 93
    assert workload["combined_unique_lines_per_registered_case"] == round(
        unique / registered, 4
    )

    recall = addendum["recall"]
    precision = addendum["precision"]
    adjudicated = precision["combined_adjudicated"]
    assert recall["union_leads"]["hits"] == 85
    assert recall["hunter_consensus"]["hits"] == 24
    assert adjudicated["hits"] == 92
    assert adjudicated["of"] == precision["labels_drawn"] == unique
    assert all(result["of"] == registered for result in recall.values())
    for result in [*recall.values(), adjudicated]:
        total = result["of"]
        observed = result["hits"] / total
        z = 1.959963984540054
        center = observed + z**2 / (2 * total)
        margin = z * math.sqrt(
            observed * (1 - observed) / total + z**2 / (4 * total**2)
        )
        divisor = 1 + z**2 / total
        assert result["rate"] == round(observed, 4)
        assert result["wilson95"] == [
            round((center - margin) / divisor, 4),
            round((center + margin) / divisor, 4),
        ]

    qualification = addendum["qualification"]
    assert recall["hunter_consensus"]["rate"] < qualification["recall_target"]
    assert (
        adjudicated["wilson95"][0]
        < qualification["precision_target"]
        < adjudicated["rate"]
    )
    assert precision["human_audit_completed"] == 0
    assert precision["human_audit_required"] == 60
    assert qualification["status"] == "unverified"
    assert qualification["billed_cost"] is qualification["time_savings"] is None


def test_q9_hosted_receipt_preserves_qualification_boundary() -> None:
    import hashlib

    evidence = Path("docs/evidence")
    registration = (evidence / "fresh-test-plan-q9.json").read_text(encoding="utf-8")
    plan = json.loads(registration)
    receipt = json.loads(
        (evidence / "heldout-recall-results-20261211-q9-ci.json").read_bytes()
    )
    assert (
        receipt["registration_sha256"]
        == hashlib.sha256(registration.encode("utf-8")).hexdigest()
    )
    assert (
        receipt["engine"]["sha256"]
        == plan["runner"]["engine_sha256_allowed"]["linux_opengrep_2_1_0"]
    )
    for name, cohort in (("q9", "cohort"), ("postcutoff", "post_cutoff_cohort")):
        actual = receipt["cohorts"][name]
        registered = plan[cohort]["registered"]
        assert actual["registered"] == registered
        assert actual["strict_fix_hunk_recall"]["static_union"]["cases"] == registered
        assert sum(actual["arm_outcomes"]["sink_coverage"].values()) == registered
    claims = receipt["qualification"]
    assert claims["confirmed_line_precision"] is None
    assert claims["human_audit_verified"] is None
    assert claims["target_precision"] == 0.98
    sample = receipt["model_packet_subsample"]
    assert 0 < sample["cases"] < receipt["cohorts"]["q9"]["registered"]
    for lane in sample["lanes"].values():
        assert 0 < lane["subsample_items"] <= sample["per_lane_item_cap"]
        assert lane["subsample_items"] < lane["full_items"]
        assert re.fullmatch(r"[0-9a-f]{64}", lane["subsample_sha256"])


def _wilson_entries(node: object) -> list[dict]:
    if isinstance(node, dict):
        found = [node] if {"hits", "of", "rate", "wilson95"} <= node.keys() else []
        return found + [e for value in node.values() for e in _wilson_entries(value)]
    if isinstance(node, list):
        return [e for value in node for e in _wilson_entries(value)]
    return []


def test_q9_offline_aggregate_is_derived_from_committed_receipts() -> None:
    import hashlib
    import math

    evidence = Path("docs/evidence")
    aggregate = json.loads(
        (evidence / "q9-offline-aggregate-20261212.json").read_bytes()
    )
    assert aggregate["inputs_sha256_normalization"] == "LF line endings"
    for name, digest in aggregate["inputs_sha256"].items():
        data = (evidence / name).read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(data).hexdigest() == digest
    hosted = json.loads(
        (evidence / "heldout-recall-results-20261211-q9-ci.json").read_bytes()
    )
    model = json.loads(
        (evidence / "heldout-recall-results-20261212-q9-model.json").read_bytes()
    )

    entries = _wilson_entries(aggregate)
    assert len(entries) > 40
    z = 1.959963984540054
    for entry in entries:
        total = entry["of"]
        observed = entry["hits"] / total
        centre = observed + z**2 / (2 * total)
        margin = z * math.sqrt(
            observed * (1 - observed) / total + z**2 / (4 * total**2)
        )
        divisor = 1 + z**2 / total
        assert entry["rate"] == round(observed, 4)
        assert entry["wilson95"] == [
            round((centre - margin) / divisor, 4),
            round((centre + margin) / divisor, 4),
        ]

    q9 = hosted["cohorts"]["q9"]
    for name, cohort in (
        ("q9", q9),
        ("postcutoff", hosted["cohorts"]["postcutoff"]),
        ("repository_disjoint", q9["repository_disjoint"]),
    ):
        rows = aggregate["static"][name]
        assert {row["registered"]["of"] for row in rows.values()} == {
            cohort["registered"]
        }
        assert {row["scored"]["of"] for row in rows.values()} == {cohort["scored"]}
        for key, row in rows.items():
            metric, arm = key.split(".")
            assert row["registered"]["hits"] == cohort[metric][arm]["hits"]

    for lane, row in aggregate["model_recall"].items():
        assert row["registered"]["hits"] == model["recall"][lane]["hits"]
        assert row["registered"]["of"] == model["recall"][lane]["of"]
    assert aggregate["denominators"]["model_scored_denominator_valid"] is False

    precision = aggregate["precision"]
    assert precision["independent_estimate"] is None
    assert precision["human_audit_completed"] == 0
    assert (
        precision["original_adjudication"]["hits"]
        == model["precision"]["combined_adjudicated"]["hits"]
    )
    assert (
        precision["labeller_agreement_lower_bound"]["hits"]
        == model["precision"]["both_labellers_tp"]
    )
    assert aggregate["capped_subsample"]["used_by_registered_metrics"] is False
    assert aggregate["capped_subsample"]["hunter_v5_matches_full_packet"] is True
    assert aggregate["gaps"]["billed_cost"] is None
    assert aggregate["verdict"]["status"] == "unverified"


def test_q9_chance_control_is_bound_to_registered_lead_counts() -> None:
    evidence = Path("docs/evidence")
    chance = json.loads((evidence / "q9-chance-control-20261213.json").read_bytes())
    model = json.loads(
        (evidence / "heldout-recall-results-20261212-q9-model.json").read_bytes()
    )
    hosted = json.loads(
        (evidence / "heldout-recall-results-20261211-q9-ci.json").read_bytes()
    )
    manifest = json.loads(
        (evidence / "heldout-recall-manifest-20261210-q9.json").read_bytes()
    )

    source = chance["source"]
    assert source["sha256"] == model["sha256"][source["file"]]
    assert source["manifest_cases_sha256"] == manifest["cases_sha256"]
    assert source["registered"] == model["registered"] == len(manifest["cases"])
    assert source["in_repository"] is False
    assert (
        source["evaluation_rows"] + source["rows_without_evaluation"]
        == source["registered"]
    )
    assert chance["authority"] == "none"
    assert chance["qualification"] == "unverified"

    arms = chance["arms"]
    assert arms["union"]["hunk"]["hits"] == model["recall"]["union_leads"]["hits"]
    static = hosted["cohorts"]["q9"]
    for arm in ("baseline", "sink_coverage"):
        hunk_hits = static["strict_fix_hunk_recall"][arm]["hits"]
        deleted_hits = static["deleted_line_recall"][arm]["hits"]
        assert arms[arm]["hunk"]["hits"] == hunk_hits
        assert arms[arm]["deleted_line"]["hits"] == deleted_hits

    doc = Path("docs/RECALL_PRECISION.md").read_text(encoding="utf-8")
    assert "(evidence/q9-chance-control-20261213.json)" in doc
    labels = {
        "baseline": "Baseline",
        "sink_coverage": "Sink coverage",
        "hunter": "Hunter leads",
        "union": "Union leads",
    }
    for arm, rules in arms.items():
        for rule in ("hunk", "deleted_line"):
            row = rules[rule]
            total, hits, expected = row["of"], row["hits"], row["chance_expected"]
            assert total == source["registered"]
            assert 0 <= expected <= hits <= total
            assert row["above_chance"] == round(hits - expected, 1)
            corrected = (hits - expected) / (total - expected)
            assert abs(row["chance_corrected_rate"] - corrected) < 0.002
            low, high = row["chance_corrected_bootstrap95"]
            assert low <= row["chance_corrected_rate"] <= high
            assert 0 < row["p_one_sided"] < 0.001
        if arm in labels:
            hunk, deleted = rules["hunk"], rules["deleted_line"]
            assert (
                f"| {labels[arm]} | {hunk['hits']}/{total} | "
                f"{hunk['chance_expected']} | {deleted['hits']}/{total} | "
                f"{deleted['chance_expected']} |"
            ) in doc


def test_sponsorship_uses_only_the_one_time_tip():
    import yaml

    tip = "https://buy.stripe.com/4gM00d8LP0Bn2F20O95Ne00"
    funding = yaml.safe_load((ROOT / ".github/FUNDING.yml").read_text(encoding="utf-8"))
    extension = json.loads(
        (ROOT / "editors/vscode/package.json").read_text(encoding="utf-8")
    )
    assert funding == {"custom": [tip]}
    assert extension["sponsor"] == {"url": tip}
    assert tip not in (ROOT / "README.md").read_text(encoding="utf-8")


def test_optional_bridge_previews_are_scoped_to_the_separate_service():
    from xml.etree import ElementTree
    from factoryline.redteam_bridge import EXPECTED_TOOLS_V2, FREE_FULL_PASSES

    guide = (ROOT / "docs/EXTERNAL_RUNTIME_EVIDENCE.md").read_text(encoding="utf-8")
    assert FREE_FULL_PASSES == 2
    offer = "Free basic audit and two free deep reports per agent key."
    assert "25-tool MCP security suite" in guide
    assert "limit misuse" in guide and "authorized reviews" in guide
    assert offer in guide
    for name in ("studio_live.html", "studio_activity.html"):
        page = (ROOT / "factoryline" / name).read_text(encoding="utf8")
        assert "25-tool MCP security suite" in page
        assert "limit misuse" in page and "authorized reviews" in page.lower()
        assert offer in page and "Request Pro access" in page
        before, _, after = page.partition("<footer")
        footer, _, script = after.partition("</footer>")
        assert "mailto:rick@sudhi.app" in before
        assert "mailto:rick@sudhi.app" in script
        assert "rkatz22@gmail.com" not in page
        assert "buy.stripe.com" not in before + script
        assert "Like Code Factory?" in footer and "Star on GitHub" in footer
        assert 'href="https://github.com/zrk222/code-factory"' in footer
        assert 'href="https://buy.stripe.com/4gM00d8LP0Bn2F20O95Ne00"' in footer
        assert footer.count('rel="noopener noreferrer"') == 2
        assert (
            "Leave a one-time tip" in footer
            and "Tips do not grant Pro access" in footer
        )
    for doc in ("README.md", "docs/OVERVIEW.md", "deploy/huggingface/README.md"):
        assert "mailto:rick@sudhi.app" in (ROOT / doc).read_text(encoding="utf8")
    assert guide.count("mailto:rick@sudhi.app") == 2
    assert "### RED-TEAM bridge" in guide
    assert f"the {len(EXPECTED_TOOLS_V2)} required" in guide
    assert "--allow-remote" in guide and "loopback" in guide
    for path in (
        "README.md",
        "docs/OVERVIEW.md",
        "docs/AGENT_EXPERIENCE.md",
        "docs/T3_CODE.md",
        "editors/vscode/README.md",
        "editors/intellij/README.md",
        "deploy/huggingface/README.md",
        "deploy/huggingface/index.html",
        "plugins/code-factory-langgraph/README.md",
        "plugins/code-factory-opencode/README.md",
        "plugins/code-factory-session-recorder/README.md",
        "plugins/code-factory-deepseek-harness/README.md",
        "editors/intellij/src/main/resources/META-INF/plugin.xml",
        "plugins/code-factory-devin/.devin-plugin/plugin.json",
        "plugins/muse-code-factory-audit/.muse-plugin/plugin.json",
        ".zenodo.json",
        ".claude-plugin/marketplace.json",
    ):
        text = (ROOT / path).read_text(encoding="utf-8")
        if path.endswith(".json"):
            manifest = json.loads(text)
            text = manifest["description"]
            if ".devin-plugin" in path:
                assert 60 <= len(text) <= 130
                assert "25-tool MCP security suite" in text
                text += " " + manifest["setup"]["notice"]
        else:
            if path.endswith(".xml"):
                text = ElementTree.fromstring(text).findtext("description")
            assert "EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge" in text, path
        assert "RED-TEAM bridge" in text, path
        assert "optional" in text.lower() and "private" in text.lower(), path
        assert "25-tool MCP security suite" in text, path
        assert offer in text, path
        assert (
            "limit misuse" in text.lower() and "authorized reviews" in text.lower()
        ), path


def test_full_suite_checkout_terms_are_distinct_from_tips_and_pro():
    for page in ("README.md", "docs/commercial-model.md"):
        text = (ROOT / page).read_text(encoding="utf-8")
        assert (page != "README.md") == (
            "[Subscribe monthly · US$12.95](https://buy.stripe.com/6oUaERfadgAldjG54p5Ne01)"
            in text
        )
        assert (page != "README.md") == (
            "[Subscribe annually · US$139.95](https://buy.stripe.com/5kQ5kxgeh3Nzbby0O95Ne02)"
            in text
        )
        assert "Subscriptions bill immediately and renew automatically" in text
        assert (
            "allowance starts February 2, 2027 at 00:00 UTC" in text
            and "4% currency conversion fee" in text
            and "within 30 minutes" in text
            and "Live licence redemption has not yet been verified" in text
        )
    assert (
        "buy.stripe.com"
        not in (ROOT / "README.md")
        .read_text(encoding="utf-8")
        .split("### RED-TEAM ·", 1)[1]
        .split("## Built-in", 1)[0]
    )


def test_published_python_text_has_no_utf8_decoded_as_windows_punctuation():
    """Catch damaged UI copy and CLI separators before building distributions."""
    broken = []
    for source in sorted((ROOT / "factoryline").rglob("*.py")):
        text = source.read_text(encoding="utf-8")
        if text.isascii():
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if not any(
                marker in line
                for marker in ("\xc3", "\xc2", "\xe2\u20ac", "\xf0\u0178")
            ):
                continue
            try:
                restored = line.encode("cp1252").decode("utf-8")
            except UnicodeError:
                continue
            if restored != line:
                broken.append(f"{source.relative_to(ROOT)}:{number}")
    assert not broken, broken
