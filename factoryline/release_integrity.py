"""Read-only checks for Code Factory release workflow topology."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import subprocess
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from . import read_yaml
from .release_route_integrity import _needs_include, release_route_checks
from .verification import verify_feature, _whole_run_projection


SCHEMA = "factory.release_integrity.v1"
FORGELINE_REASSESSMENT_VERSION = "0.10.8"
REASSESSMENT_SCHEMA = "factory.forgeline_reassessment.v1"
REASSESSMENT_POLICY_FILES = (
    "architecture-policy.json",
    "architecture-boundaries.json",
    ".factory/repository-scope.json",
    "pyproject.toml",
    "CONTRIBUTING.md",
    "docs/RELEASE_CHANNELS.md",
)
AUTHORITY = {
    "execution": False,
    "approval": False,
    "repair": False,
    "merge": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


def _read_workflow(root: Path, name: str) -> str:
    path = Path(root) / ".github" / "workflows" / name
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


def _read_source(root: Path, relative: str) -> str:
    try:
        return (Path(root) / relative).read_text(encoding="utf-8")
    except OSError:
        return ""


def _job(workflow: str, name: str) -> str:
    match = re.search(rf"(?m)^  {re.escape(name)}:\n", workflow)
    if match is None:
        return ""
    start = match.end()
    next_job = re.search(r"(?m)^  [A-Za-z_][A-Za-z0-9_-]*:\n", workflow[start:])
    return workflow[start : start + next_job.start()] if next_job else workflow[start:]


def _check(check_id: str, passed: bool, evidence: str) -> dict[str, Any]:
    return {"id": check_id, "passed": passed, "evidence": evidence}


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _sequence(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _checkout_uses_requested_tag(job: Any) -> bool:
    if not isinstance(job, dict):
        return False
    steps = job.get("steps", [])
    if not isinstance(steps, list):
        return False
    return any(
        isinstance(step, dict)
        and step.get("uses")
        == "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
        and isinstance(step.get("with"), dict)
        and step["with"].get("ref") == "${{ needs.guard.outputs.candidate_commit }}"
        for step in steps
    )


def _python_selects_protected_candidate(job: dict) -> bool:
    steps = _sequence(job.get("steps"))
    if len(steps) < 2 or not isinstance(steps[1], dict):
        return False
    checkout = {
        "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "with": {
            "ref": "${{ github.sha }}",
            "fetch-depth": "0",
            "persist-credentials": "false",
        },
    }
    select = {
        "name": "Select verified release source",
        "env": {"CANDIDATE_COMMIT": "${{ needs.guard.outputs.candidate_commit }}"},
        "run": (
            "set -euo pipefail\n"
            'if [[ "$GITHUB_REF" != "refs/heads/main" || ! "$CANDIDATE_COMMIT" =~ ^[a-f0-9]{40}$ ]]; then\n'
            '  echo "Expected a commit from protected main." >&2\n'
            "  exit 1\n"
            "fi\n"
            'git merge-base --is-ancestor "$CANDIDATE_COMMIT" HEAD\n'
            'git switch --detach "$CANDIDATE_COMMIT"\n'
        ),
    }
    return steps[:2] == [checkout, select]


def _validator_has_tagged_artifact(job: Any, artifact_name: str) -> bool:
    if not isinstance(job, dict):
        return False
    steps = job.get("steps", [])
    if not isinstance(steps, list):
        return False
    return any(
        isinstance(step, dict)
        and step.get("uses")
        == "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
        and isinstance(step.get("with"), dict)
        and step["with"].get("name") == artifact_name
        for step in steps
    )


def _fan_in_context(workflow: str) -> dict[str, Any]:
    try:
        document = read_yaml(workflow, strings_only=True)
    except yaml.YAMLError:
        document = None

    document = _mapping(document)
    triggers = _mapping(document.get("on"))
    dispatch = _mapping(triggers.get("workflow_dispatch"))
    inputs = _mapping(dispatch.get("inputs"))
    release_tag_input = _mapping(inputs.get("release_tag"))
    jobs = _mapping(document.get("jobs"))
    validator_names = ("validate_python", "validate_vscode", "validate_intellij")
    validator_jobs = [jobs.get(name, {}) for name in validator_names]
    guard = _mapping(jobs.get("guard"))
    guard_outputs = _mapping(guard.get("outputs"))
    guarded_archive = "release_tag" in guard_outputs
    tag_selector = (
        "${{ needs.guard.outputs.release_tag }}"
        if guarded_archive
        else "${{ inputs.release_tag }}"
    )
    artifact_names = tuple(
        f"release-{channel}-{tag_selector}"
        for channel in ("python", "vscode", "intellij")
    )
    publish_job = jobs.get("prepare_release", {})
    publish_steps = _sequence(publish_job.get("steps", []))
    guard_steps = guard.get("steps", []) if isinstance(guard, dict) else []
    guard_script = "\n".join(
        step.get("run", "") for step in guard_steps if isinstance(step, dict)
    )
    publish_permissions = _mapping(publish_job.get("permissions", {}))
    downloaded_artifacts = [
        step.get("with", {}).get("name")
        for step in publish_steps
        if isinstance(step, dict)
        and step.get("uses")
        == "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"
        and isinstance(step.get("with"), dict)
    ]
    return {
        "document": document,
        "triggers": triggers,
        "release_tag_input": release_tag_input,
        "jobs": jobs,
        "validator_names": validator_names,
        "validator_jobs": validator_jobs,
        "artifact_names": artifact_names,
        "publish_job": publish_job,
        "publish_steps": publish_steps,
        "guard": guard,
        "guard_script": guard_script,
        "guarded_archive": guarded_archive,
        "publish_permissions": publish_permissions,
        "downloaded_artifacts": downloaded_artifacts,
    }


def _dispatch_rules_pass(context: dict[str, Any]) -> bool:
    document = context["document"]
    triggers = context["triggers"]
    release_tag_input = context["release_tag_input"]
    return (
        set(triggers) == {"workflow_dispatch"}
        and document.get("concurrency", {}).get("group") == "publish-release-train"
        and document.get("concurrency", {}).get("cancel-in-progress") == "false"
        and release_tag_input.get("required") == "true"
        and release_tag_input.get("type") == "string"
    )


def _guard_rules_pass(context: dict[str, Any]) -> bool:
    guard = context["guard"]
    guard_script = context["guard_script"]
    return (
        isinstance(guard, dict)
        and '[[ "$GITHUB_REF" == "refs/heads/main" ]]' in guard_script
        and (
            r'[[ "$RELEASE_TAG" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc[1-9][0-9]*)?$ ]]'
            if context["guarded_archive"]
            else r'[[ "$RELEASE_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc[1-9][0-9]*)?$ ]]'
        )
        in guard_script
        and 'gh release view "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" --json isDraft --jq \'.isDraft\''
        in guard_script
        and '[[ "$is_draft" == "true" ]]' in guard_script
        and 'git merge-base --is-ancestor "$candidate_commit" origin/main'
        in guard_script
        and 'item["published_at"]' in guard_script
        and guard.get("outputs", {}).get("candidate_commit")
        == "${{ steps.candidate.outputs.commit }}"
    )


def _validator_jobs_pass(context: dict[str, Any]) -> bool:
    jobs = context["jobs"]
    names = context["validator_names"]
    artifacts = context["artifact_names"]
    guarded_archive = context["guarded_archive"]
    if guarded_archive and not _archive_dependency_passes(context):
        return False
    return set(jobs) >= {"guard", *names, "publish"} and all(
        isinstance(job, dict)
        and job.get("needs")
        == (
            ["guard", "intel_dependency"]
            if guarded_archive and name == "validate_python"
            else ["guard"]
        )
        and (
            _checkout_uses_requested_tag(job)
            or (name == "validate_python" and _python_selects_protected_candidate(job))
        )
        and _validator_has_tagged_artifact(job, artifact)
        for name, job, artifact in zip(
            names, context["validator_jobs"], artifacts, strict=True
        )
    )


def _archive_dependency_passes(context: dict[str, Any]) -> bool:
    jobs = context["jobs"]
    intel = _mapping(jobs.get("intel_dependency"))
    python_job = _mapping(jobs.get("validate_python"))
    outputs = _mapping(context["guard"].get("outputs"))
    return (
        outputs.get("release_tag") == "${{ steps.candidate.outputs.tag }}"
        and outputs.get("app_archive") == "${{ steps.candidate.outputs.app_archive }}"
        and intel.get("needs") == ["guard"]
        and intel.get("if") == "${{ needs.guard.outputs.app_archive != '' }}"
        and intel.get("permissions") == {}
        and intel.get("outputs", {}).get("artifact")
        == "${{ steps.upload.outputs.artifact-id }}"
        and python_job.get("if")
        == (
            "${{ !cancelled() && needs.guard.result == 'success' "
            "&& needs.guard.outputs.verified_reuse_run_id == '' "
            "&& ((needs.guard.outputs.app_archive != '' && needs.intel_dependency.result == 'success' "
            "&& needs.intel_dependency.outputs.artifact != '') "
            "|| (needs.guard.outputs.app_archive == '' && needs.intel_dependency.result == 'skipped')) }}"
        )
    )


def _recall_gate_passes(context: dict[str, Any]) -> bool:
    """Require exact-source retention even for artifact reuse and core-only releases."""
    return context["jobs"].get("validate_recall") == {
        "needs": ["guard"],
        "permissions": {"contents": "read"},
        "uses": "./.github/workflows/registered-recall.yml",
        "with": {"candidate_sha": "${{ needs.guard.outputs.candidate_commit }}"},
    } and context["publish_job"].get("if") == (
        "${{ !cancelled() && needs.guard.result == 'success' && needs.validate_recall.result == 'success' "
        "&& ((inputs.core_only && needs.validate_python.result == 'success' "
        "&& needs.validate_vscode.result == 'skipped' && needs.validate_intellij.result == 'skipped') "
        "|| (!inputs.core_only && (needs.guard.outputs.verified_reuse_run_id != '' "
        "|| (needs.validate_python.result == 'success' && needs.validate_vscode.result == 'success' "
        "&& needs.validate_intellij.result == 'success')))) }}"
    )


def _publish_job_passes(context: dict[str, Any]) -> bool:
    jobs = context["jobs"]
    prepare = context["publish_job"]
    sign = _mapping(jobs.get("sign_release"))
    pypi = _mapping(jobs.get("publish_pypi"))
    publish = _mapping(jobs.get("publish"))
    verify = _mapping(jobs.get("verify_clean_room"))
    return (
        prepare.get("needs")
        == ["guard", *context["validator_names"], "validate_recall"]
        and _recall_gate_passes(context)
        and context["publish_permissions"] == {"contents": "read", "actions": "read"}
        and _checkout_uses_requested_tag(prepare)
        and context["downloaded_artifacts"] == list(context["artifact_names"])
        and verify
        == {
            "needs": ["prepare_release"],
            "if": "${{ !cancelled() && needs.prepare_release.result == 'success' }}",
            "permissions": {"contents": "read", "actions": "read"},
            "uses": "./.github/workflows/release.yml",
            "with": {
                "artifact_id": "${{ needs.prepare_release.outputs.package_id }}",
                "manifest_sha256": "${{ needs.prepare_release.outputs.manifest_sha256 }}",
            },
        }
        and _release_publication_dependencies(sign, pypi, publish)
        and _checkout_uses_requested_tag(sign)
        and _publish_tag_guards_pass(sign.get("steps", []), publish.get("steps", []))
        and _pypi_steps_pass(pypi.get("steps", []))
    )


def _release_publication_dependencies(sign: dict, pypi: dict, publish: dict) -> bool:
    return (
        sign.get("needs")
        == ["guard", "validate_python", "prepare_release", "verify_clean_room"]
        and sign.get("if")
        == "${{ !cancelled() && needs.guard.result == 'success' && needs.prepare_release.result == 'success' && needs.verify_clean_room.result == 'success' }}"
        and sign.get("environment") == "pypi"
        and sign.get("permissions")
        == {
            "contents": "write",
            "actions": "read",
            "attestations": "write",
            "id-token": "write",
        }
        and pypi.get("needs") == ["guard", "prepare_release", "sign_release"]
        and pypi.get("if")
        == "${{ !cancelled() && needs.guard.result == 'success' && needs.prepare_release.result == 'success' && needs.sign_release.result == 'success' }}"
        and pypi.get("environment") == "pypi"
        and pypi.get("permissions")
        == {"contents": "read", "actions": "read", "id-token": "write"}
        and publish.get("needs") == ["guard", "publish_pypi"]
        and publish.get("if")
        == "${{ !cancelled() && needs.guard.result == 'success' && needs.publish_pypi.result == 'success' }}"
        and publish.get("permissions") == {"contents": "write"}
    )


def _publish_tag_guards_pass(sign_steps: list[Any], publish_steps: list[Any]) -> bool:
    for steps, action in (
        (sign_steps, "gh release upload"),
        (
            publish_steps,
            'gh release edit "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" --draft=false',
        ),
    ):
        step = next((item for item in steps if action in str(item.get("run", ""))), {})
        if not _tag_guard_precedes(step, action):
            return False
    return True


def _pypi_steps_pass(steps: list[Any]) -> bool:
    if len(steps) != 4:
        return False
    download, verify, guard, publish = steps
    return (
        download.get("uses")
        == "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"
        and download.get("with", {}).get("artifact-ids")
        == "${{ needs.prepare_release.outputs.package_id }}"
        and verify.get("env", {}).get("MANIFEST_SHA256")
        == "${{ needs.prepare_release.outputs.manifest_sha256 }}"
        and "sha256sum --check --strict SHA256SUMS.txt" in verify.get("run", "")
        and _tag_guard_precedes(guard, "", standalone=True)
        and publish.get("uses")
        == "pypa/gh-action-pypi-publish@dc37677b2e1c63e2034f94d8a5b11f265b73ba33"
        and publish.get("with")
        == {"packages-dir": "release-bundle/python/", "attestations": "true"}
        and all("continue-on-error" not in step and "if" not in step for step in steps)
    )


def _clean_room_passes(workflow: str) -> bool:
    return (
        "workflow_call:" in workflow
        and "workflow_dispatch:" not in workflow
        and "id-token:" not in workflow
        and "contents: read" in workflow
        and "actions: read" in workflow
        and "artifact-ids: ${{ inputs.artifact_id }}" in workflow
        and "MANIFEST_SHA256: ${{ inputs.manifest_sha256 }}" in workflow
        and "sha256sum --check --strict SHA256SUMS.txt" in workflow
        and 'sha256sum -- "${wheels[0]}" "${sources[0]}" | cmp - SHA256SUMS.txt'
        in workflow
        and "python -I -m venv" in workflow
        and "-I -m pip install --disable-pip-version-check dist/python/*.whl"
        in workflow
        and "/smoke/bin/factory check --help" in workflow
        and "continue-on-error" not in workflow
    )


def _fan_in_check(workflow: str, clean_room: str) -> dict[str, Any]:
    """Check the reviewed, draft-first publication path and its artifact fan-in."""
    context = _fan_in_context(workflow)
    passed = (
        _dispatch_rules_pass(context)
        and _guard_rules_pass(context)
        and _validator_jobs_pass(context)
        and _publish_job_passes(context)
        and _clean_room_passes(clean_room)
    )
    return _check(
        "RELEASE_FAN_IN_EXACT",
        passed,
        "draft-only dispatch, immutable tag builds, exact artifact fan-in, protected PyPI publish, and delayed public release",
    )


def _tag_guard_precedes(step: dict, action: str, *, standalone: bool = False) -> bool:
    script = str(step.get("run", ""))
    fetch = 'git fetch --no-tags origin "refs/tags/${RELEASE_TAG}"'
    comparison = (
        '[[ "$(git rev-parse \'FETCH_HEAD^{commit}\')" == "$EXPECTED_COMMIT" ]] || {'
    )
    if 'git -C "$RUNNER_TEMP/verify-tag" fetch' in script:
        fetch = 'git -C "$RUNNER_TEMP/verify-tag" fetch --quiet --depth=1 --no-tags "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY.git" "refs/tags/$RELEASE_TAG"'
        comparison = '[[ "$(git -C "$RUNNER_TEMP/verify-tag" rev-parse \'FETCH_HEAD^{commit}\')" == "$EXPECTED_COMMIT" ]] || {'
    return (
        fetch in script
        and comparison in script
        and "exit 1" in script
        and script.index(fetch) < script.index(comparison) < script.index("exit 1")
        and (standalone or script.index("exit 1") < script.index(action))
        and step.get("env", {}).get("EXPECTED_COMMIT")
        == "${{ needs.guard.outputs.candidate_commit }}"
    )


def _candidate_preflight_marker(publish: str, marker: str) -> bool:
    return bool(publish) and marker in publish


def _candidate_contract_path_required(publish: str) -> bool:
    return (
        "RELEASE_CONTRACT_PATH" in publish
        and 'test -n "$RELEASE_CONTRACT_PATH"' in publish
        and 'test -f "$RELEASE_CONTRACT_PATH"' in publish
    )


def _candidate_preflight_command_bound(publish: str, command: str) -> bool:
    return (
        command in publish
        and '--contract "$RELEASE_CONTRACT_PATH"' in publish
        and "--artifact-dir release-bundle/python" in publish
        and "--artifact-dir release-bundle/editors" in publish
        and "--metadata-path context/PROGRESS.md" in publish
    )


def _candidate_preflight_ordered(publish: str, marker: str) -> bool:
    try:
        gate_index = publish.index(marker)
        upload_index = publish.index(
            "Seal Python release files separately from installers"
        )
        pypi_index = publish.index("id: packages")
    except ValueError:
        gate_index = upload_index = pypi_index = -1
    ordered = (
        gate_index >= 0
        and upload_index >= 0
        and pypi_index >= 0
        and gate_index < upload_index
        and gate_index < pypi_index
    )
    no_bypass = ordered and "continue-on-error" not in publish[gate_index:upload_index]
    return ordered and no_bypass


def _candidate_preflight_check(workflow: str) -> dict[str, Any]:
    """Require the release owner to supply a sealed candidate receipt before upload.

    A green language-specific build is not a release identity proof.  The
    publication job must therefore fail closed when the protected environment
    has not supplied a workspace-contained release contract, and it must run
    the exact candidate preflight before the first external upload step.
    """
    publish = _job(workflow, "prepare_release")
    marker = "Require sealed release candidate preflight before external publication"
    command = "python -m factoryline.cli release preflight"
    passed = (
        _candidate_preflight_marker(publish, marker)
        and _candidate_contract_path_required(publish)
        and _candidate_preflight_command_bound(publish, command)
        and _candidate_preflight_ordered(publish, marker)
    )
    return _check(
        "RELEASE_CANDIDATE_PREFLIGHT_REQUIRED",
        passed,
        "sealed source/commit/artifact preflight is mandatory before external release upload",
    )


def _partition_check(workflow: str) -> dict[str, Any]:
    python_job = _job(workflow, "validate_python")
    vscode_job = _job(workflow, "validate_vscode")
    intellij_job = _job(workflow, "validate_intellij")
    passed = (
        all(
            value in python_job
            for value in (
                "python -m pytest -q",
                "python -m build",
                "python -m twine check dist/*",
                "Clean wheel smoke",
            )
        )
        and all(
            value in vscode_job
            for value in ("npm ci", "npm run audit", "npm test", "vsce package")
        )
        and all(
            value in intellij_job
            for value in (
                "./gradlew check guardianReleaseGate",
                "setup-java",
                "setup-gradle",
            )
        )
        and "npm ci" not in python_job + intellij_job
        and "./gradlew" not in python_job + vscode_job
    )
    return _check(
        "RELEASE_VALIDATION_PARTITIONED",
        passed,
        "language-specific validation stays in its own job",
    )


def _openvsx_authorization_passes(authorize: str) -> bool:
    return (
        "if: inputs.publish == true" in authorize
        and "environment: openvsx" in authorize
        and "Require the scoped Open VSX publisher token before candidate work"
        in authorize
    )


def _openvsx_dependency_passes(validate: str, publish: str) -> bool:
    return (
        _needs_include(validate, {"authorize"})
        and "inputs.publish == false || needs.authorize.result == 'success'" in validate
        and _needs_include(publish, {"authorize", "validate"})
        and "needs.authorize.result == 'success'" in publish
    )


def _blank_exception_refused(gate: str) -> bool:
    """A reason without a version must stop, never fall back to an older release."""
    return bool(
        re.search(
            r'elif \[\[ -z "\$EXCEPTION_VERSION" \]\]; then\n'
            r'\s+echo "A cadence exception must name its exact version\." >&2\n'
            r"\s+exit 1\n",
            gate,
        )
    )


def _openvsx_preflight_passes(workflow: str, validate: str, publish: str) -> bool:
    exception_guard = validate.find("Validate one-time cadence exception request")
    preflight_step = validate.find("Require the sealed candidate preflight")
    exception_gate = validate[exception_guard:preflight_step]
    preflight_gate = validate[preflight_step:]
    return (
        "release_contract:" in workflow
        and "cadence_exception_reason:" in workflow
        and 0 <= exception_guard < preflight_step
        and 'test "$PUBLISH" = true' in exception_gate
        and _blank_exception_refused(exception_gate)
        and "1.1.4" not in workflow
        and 'test "${#EXCEPTION_REASON}" -ge 12 && test "${#EXCEPTION_REASON}" -le 500'
        in exception_gate
        and (
            'if [[ -n "$EXCEPTION_REASON" ]]; then' in preflight_gate
            or 'if [[ -n "$EXCEPTION_REASON" || -n "$EXCEPTION_VERSION" ]]; then'
            in preflight_gate
        )
        and "GITHUB_RUN_ID: ${{ github.run_id }}" in preflight_gate
        and "GITHUB_RUN_ATTEMPT: ${{ github.run_attempt }}" in preflight_gate
        and "exception_args=(--cadence-exception .factory/release-cadence-exception.json)"
        in preflight_gate
        and '"${exception_args[@]}"' in preflight_gate
        and '"workflow_run_attempt": os.environ["GITHUB_RUN_ATTEMPT"]' in preflight_gate
        and "python -m factoryline.cli release preflight" in validate
        and "--metadata-path context/PROGRESS.md" in validate
        and "scripts/verify_release_preflight.py" in validate
        and "scripts/verify_release_preflight.py" in publish
        and "openvsx-preflight.json" in publish
    )


def _openvsx_check(workflow: str) -> dict[str, Any]:
    authorize = _job(workflow, "authorize")
    validate = _job(workflow, "validate")
    publish = _job(workflow, "publish")
    passed = (
        _openvsx_authorization_passes(authorize)
        and _openvsx_dependency_passes(validate, publish)
        and "OPENVSX_TOKEN" in authorize
        and _openvsx_preflight_passes(workflow, validate, publish)
    )
    return _check(
        "OPENVSX_AUTHORIZATION_EARLY",
        passed,
        "protected publication is authorized before candidate validation",
    )


def _pypi_check(workflow: str) -> dict[str, Any]:
    publish = _job(workflow, "publish_pypi")
    passed = (
        "environment: pypi" in publish
        and "id-token: write" in publish
        and "PYPI_TOKEN" not in workflow
    )
    return _check(
        "PYPI_TRUSTED_PUBLISHING",
        passed,
        "PyPI uses protected OIDC without a stored PyPI token",
    )


def _jetbrains_check(workflow: str) -> dict[str, Any]:
    guard = "Require an open Marketplace binary-update slot"
    passed = (
        guard in workflow
        and "--require-upload-slot" in workflow
        and workflow.index(guard)
        < workflow.index("actions/setup-java@de7274f081f381c8f8158605e0321c36c376e2e6")
        and workflow.index(guard)
        < workflow.index(
            "gradle/actions/setup-gradle@e8fca55a592a1b6a1217db26eec54c8faaf5aceb"
        )
    )
    return _check(
        "JETBRAINS_APPROVAL_GUARD",
        passed,
        "an occupied Marketplace binary-update slot blocks before Java or Gradle setup",
    )


def _intellij_compatibility_check(root: Path) -> dict[str, Any]:
    actions = _read_source(
        root,
        "editors/intellij/src/main/kotlin/app/factoryline/intellij/FactoryLineActions.kt",
    )
    settings = _read_source(root, "editors/intellij/settings.gradle.kts")
    build = _read_source(root, "editors/intellij/build.gradle.kts")
    passed = (
        "Messages.showChooseDialog" not in actions
        and actions.count("Messages.showDialog(") >= 4
        and all(
            value in actions
            for value in (
                "options, 0, Messages.getQuestionIcon()",
                "graphEvents, 0, Messages.getQuestionIcon()",
                "roles, 0, Messages.getQuestionIcon()",
                "risks, 1, Messages.getQuestionIcon()",
            )
        )
        and 'FactoryLineExecutionConfirmation.confirm(project, "Prepare Repair Scope")'
        in actions
        and 'id("org.jetbrains.kotlin.jvm") version "2.4.10"' in settings
        and "jvmDefault.set(JvmDefaultMode.NO_COMPATIBILITY)" in build
    )
    return _check(
        "INTELLIJ_COMPATIBILITY_DECLARED",
        passed,
        "supported chooser calls and Kotlin JVM-default configuration are declared",
    )


def _huggingface_metadata_check(root: Path) -> dict[str, Any]:
    workflow = _read_workflow(root, "huggingface-space.yml")
    readme = _read_source(root, "deploy/huggingface/README.md")
    match = re.search(r"(?m)^short_description:\s*(.+)$", readme)
    short_description = match.group(1).strip().strip("\"'") if match else ""
    validate = "Validate static Space metadata before remote upload"
    passed = (
        bool(match)
        and len(short_description) <= 60
        and "python scripts/huggingface_space_metadata.py --readme deploy/huggingface/README.md --json"
        in workflow
        and workflow.index(validate)
        < workflow.index("Install Hugging Face CLI")
        < workflow.index("Publish static Space")
    )
    return _check(
        "HUGGINGFACE_METADATA_PREFLIGHT",
        passed,
        "Space-card metadata is bounded before remote upload",
    )


def _python_package_data_check(root: Path) -> dict[str, Any]:
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib

    required = [
        "builtin_packs/**/*.json",
        "builtin_packs/**/*.yaml",
        "data/*.json",
        "data/cf-plan-intake/SKILL.md",
        "data/cf-plan-intake/agents/openai.yaml",
        "hosted_console.html",
        "graph_ops.html",
        "studio_audit.js",
        "mutation_registry.html",
        "mutation_proof.mjs",
        "studio_live.html",
        "studio_integrations.html",
        "antigravity_live.html",
        "appforge_gallery.html",
        "data/janitor/specs/janitor-rotation.yml",
        "data/janitor/goldens/janitor_rotation/cases.jsonl",
        "studio_janitor.html",
        "studio_activity.html",
    ]
    try:
        package = tomllib.loads(_read_source(root, "pyproject.toml"))["tool"][
            "setuptools"
        ]
        data = sorted(package["package-data"]["factoryline"])
        passed = (
            package["include-package-data"] is False
            and data == sorted(required)
            and sorted(package["exclude-package-data"]["factoryline"])
            == ["**/*.py[cod]", "**/__pycache__/*"]
        )
    except (KeyError, TypeError, tomllib.TOMLDecodeError):
        passed = False
    return _check(
        "PYTHON_PACKAGE_DATA_EXPLICIT",
        passed,
        "wheel package data is explicit, source formats are allowlisted, and bytecode is excluded",
    )


def _checks(root: Path) -> list[dict[str, Any]]:
    publish = _read_workflow(root, "publish.yml")
    openvsx = _read_workflow(root, "openvsx.yml")
    return [
        _fan_in_check(publish, _read_workflow(root, "release.yml")),
        _candidate_preflight_check(publish),
        _partition_check(publish),
        _openvsx_check(openvsx),
        *release_route_checks(root),
        _pypi_check(publish),
        _jetbrains_check(_read_workflow(root, "jetbrains-marketplace.yml")),
        _intellij_compatibility_check(root),
        _huggingface_metadata_check(root),
        _python_package_data_check(root),
    ]


def release_integrity(root: Path) -> dict[str, Any]:
    """Inspect declared release safety boundaries without running a workflow."""
    workspace = Path(root).resolve()
    checks = _checks(workspace)
    failures = [item["id"] for item in checks if not item["passed"]]
    ok = not failures
    return {
        "schema": SCHEMA,
        "marker": "RELEASE_INTEGRITY_READ_ONLY" if ok else "RELEASE_INTEGRITY_FAILURE",
        "markers": ["RELEASE_INTEGRITY_READ_ONLY"]
        + ([] if ok else ["RELEASE_INTEGRITY_FAILURE"]),
        "root": str(workspace),
        "ok": ok,
        "checks": checks,
        "failed_check_ids": failures,
        "next_action": {
            "action": "review_external_publish_gates"
            if ok
            else "repair_release_workflow",
            "reason": "workflow topology is complete"
            if ok
            else "required workflow boundaries are missing",
        },
        "external_requirements": [
            "Open VSX publication still requires OPENVSX_TOKEN in the protected openvsx environment.",
            "Visual Studio Marketplace publication still requires VSCE_PAT in the protected vscode-marketplace environment.",
            "JetBrains publication still requires JETBRAINS_MARKETPLACE_TOKEN in the protected jetbrains-marketplace environment.",
            "JetBrains publication still requires Marketplace approval to clear before a new update.",
            "Hugging Face Space publication still requires the configured HF_TOKEN GitHub Actions secret.",
        ],
        "authority": AUTHORITY,
    }


def render_release_integrity(result: dict[str, Any]) -> str:
    """Render the exact local integrity result without implying publication readiness."""
    state = (
        "ready for external-gate review" if result["ok"] else "workflow repair required"
    )
    lines = [f"release integrity: {state}"]
    lines.extend(
        f"- {'PASS' if item['passed'] else 'FAIL'} {item['id']}: {item['evidence']}"
        for item in result["checks"]
    )
    lines.append(f"next: {result['next_action']['action']}")
    lines.append(
        "authority: no execution, publication, credential, or approval authority"
    )
    return "\n".join(lines)


def _resolve_git_base(root: Path, base: str) -> tuple[str | None, str | None]:
    try:
        resolved = subprocess.run(
            ["git", "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"],
            cwd=root,
            capture_output=True,
            timeout=10,
            check=False,
        )
        oid = resolved.stdout.decode("ascii").strip()
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        return None, "Git history could not be inspected."
    if resolved.returncode or not re.fullmatch(r"[a-fA-F0-9]{40,64}", oid):
        return None, "Git base does not resolve to one commit."
    return oid, None


def _git_evidence_delta(root: Path, oid: str) -> tuple[bytes, str | None]:
    try:
        result = subprocess.run(
            [
                "git",
                "diff",
                "--name-status",
                "--no-renames",
                "-z",
                oid,
                "--",
                "evidence/self-audit",
            ],
            cwd=root,
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        return b"", "Git history could not be inspected."
    if result.returncode or len(result.stdout) > 1_000_000:
        return b"", "Git delta is unavailable or exceeds the review bound."
    return result.stdout, None


def _changed_evidence_paths(output: bytes) -> tuple[list[tuple[str, str]], str | None]:
    if not output:
        return [], None
    try:
        parts = output.decode("utf-8").rstrip("\0").split("\0")
    except UnicodeError:
        return [], "Git delta contains a non-UTF-8 path."
    if len(parts) % 2:
        return [], "Git delta has an unexpected name-status shape."
    changed = [
        (status, path)
        for status, path in zip(parts[::2], parts[1::2])
        if re.search(r"\d{4}-\d{2}-\d{2}.*\.json$", path)
    ]
    return changed, None


def _review_git_delta(
    root: Path, base: str
) -> tuple[list[tuple[str, str]], str | None, str | None]:
    """Read a bounded Git delta without interpreting file content as instructions."""
    if not isinstance(base, str) or not base or len(base) > 200 or "\0" in base:
        return [], None, "Git base is missing or invalid."
    oid, error = _resolve_git_base(root, base)
    if error:
        return [], None, error
    output, error = _git_evidence_delta(root, oid)
    if error:
        return [], oid, error
    changed, error = _changed_evidence_paths(output)
    return changed, oid, error


def _retired_evidence_digests(root: Path) -> tuple[dict[str, str], str | None]:
    """Read explicit hash receipts for historical self-audits retired from the tree."""
    path = root / ".factory" / "evidence-retirement.json"
    try:
        if path.stat().st_size > 64_000:
            return {}, "Evidence retirement manifest exceeds the review bound."
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}, None
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}, "Evidence retirement manifest is unreadable or invalid JSON."
    if (
        not isinstance(payload, dict)
        or payload.get("schema") != "factory.evidence_retirement.v1"
    ):
        return {}, "Evidence retirement manifest has an unsupported schema."
    entries = payload.get("retirements")
    if not isinstance(entries, list) or len(entries) > 32:
        return {}, "Evidence retirement manifest has an invalid retirement list."
    result: dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256", "reason"}:
            return (
                {},
                "Evidence retirement entries must declare path, sha256, and reason.",
            )
        relative = entry["path"]
        digest = entry["sha256"]
        reason = entry["reason"]
        if (
            not isinstance(relative, str)
            or not re.fullmatch(
                r"evidence/self-audit/[^/]*\d{4}-\d{2}-\d{2}[^/]*\.json", relative
            )
            or not isinstance(digest, str)
            or not re.fullmatch(r"[a-f0-9]{64}", digest)
            or not isinstance(reason, str)
            or not reason.strip()
            or len(reason) > 500
            or relative in result
        ):
            return (
                {},
                "Evidence retirement entry is malformed, duplicated, or out of scope.",
            )
        result[relative] = digest
    return result, None


def _git_blob_sha256(
    root: Path, oid: str, relative: str
) -> tuple[str | None, str | None]:
    try:
        result = subprocess.run(
            ["git", "show", f"{oid}:{relative}"],
            cwd=root,
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, "Historical evidence blob could not be read."
    if result.returncode or len(result.stdout) > 2_000_000:
        return (
            None,
            "Historical evidence blob is unavailable or exceeds the review bound.",
        )
    return hashlib.sha256(result.stdout).hexdigest(), None


def _fresh_reassessment_date(root: Path, relative: str) -> str | None:
    reassessment_date = _reassessment_date_from_path(relative)
    if reassessment_date is None:
        return None
    return _verify_fresh_reassessment(root, relative, reassessment_date)


def _reassessment_date_from_path(relative: str) -> str | None:
    match = re.search(r"(\d{4}-\d{2}-\d{2})[^/]*\.json$", relative)
    if not match or not relative.startswith("evidence/self-audit/"):
        return None
    reassessment_date = match.group(1)
    try:
        parsed_date = date.fromisoformat(reassessment_date)
        if parsed_date.isoformat() != reassessment_date or parsed_date > date.today():
            return None
    except ValueError:
        return None
    return reassessment_date


def _verify_fresh_reassessment(
    root: Path, relative: str, reassessment_date: str
) -> str | None:
    path = root / relative
    try:
        with path.open("rb") as stream:
            raw = stream.read(2_000_001)
        if len(raw) > 2_000_000:
            return None
        payload = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    if not _valid_reassessment_envelope(payload):
        return None
    report = payload["report"]
    source_digest = _source_snapshot_digest(
        root, report["metrics"]["scope"]["code_files"]
    )
    if source_digest is None or source_digest != payload.get("source_sha256"):
        return None
    measured = _run_forgeline_reassessment(root)
    if measured is None:
        return None
    try:
        matches = _canonical_json(measured) == _canonical_json(report)
    except (TypeError, ValueError):
        return None
    if not matches:
        return None
    return reassessment_date


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _source_snapshot_digest(root: Path, code_files: list[str]) -> str | None:
    paths = set(code_files)
    paths.update(REASSESSMENT_POLICY_FILES)
    digest = hashlib.sha256()
    total_bytes = 0
    for relative in sorted(paths):
        if (
            not isinstance(relative, str)
            or not relative
            or Path(relative).is_absolute()
            or ".." in relative.replace("\\", "/").split("/")
        ):
            return None
        path = root / relative
        try:
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
                return None
            raw_size = resolved.stat().st_size
            total_bytes += raw_size
            if raw_size > 50_000_000 or total_bytes > 500_000_000:
                return None
            # Git's text checkout may use CRLF on Windows and LF in CI. Bind
            # canonical text bytes so the same committed source is portable.
            content = resolved.read_bytes().replace(b"\r\n", b"\n")
            size = len(content)
            if size > 50_000_000:
                return None
            path_hash = hashlib.sha256(content)
        except OSError:
            return None
        digest.update(os.fsencode(relative))
        digest.update(b"\0")
        digest.update(size.to_bytes(8, "big"))
        digest.update(path_hash.digest())
    return digest.hexdigest()


def _run_forgeline_reassessment(root: Path) -> dict[str, Any] | None:
    try:
        provenance_result = subprocess.run(
            ["forge", "--version", "--json"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        provenance = json.loads(provenance_result.stdout)
        if (
            provenance_result.returncode != 0
            or not isinstance(provenance, dict)
            or provenance.get("package") != "code-factory-2-forge"
            or provenance.get("version") != FORGELINE_REASSESSMENT_VERSION
            or provenance.get("identity_complete") is not True
        ):
            return None
        result = subprocess.run(
            ["forge", "qa", "--repo-wide", "--root", str(root), "--strict"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return None
    if result.returncode != 0 or len(result.stdout.encode("utf-8")) > 2_000_000:
        return None
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None
    return report if _valid_quality_reassessment(report) else None


def _finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _valid_reassessment_metrics(metrics: Any) -> bool:
    if not isinstance(metrics, dict):
        return False
    scope = metrics.get("scope")
    if not isinstance(scope, dict) or scope.get("kind") != "repo_wide":
        return False
    code_files = scope.get("code_files")
    if (
        not isinstance(code_files, list)
        or not code_files
        or any(not isinstance(item, str) or not item for item in code_files)
        or len(set(code_files)) != len(code_files)
    ):
        return False
    if not _valid_reassessment_quality_flags(metrics):
        return False
    for key in ("coverage_intent", "doc_ratio"):
        value = metrics.get(key)
        if not _finite_number(value) or not 0 <= value <= 1:
            return False
    if not _valid_reassessment_scores(metrics):
        return False
    complexity = metrics.get("max_complexity")
    if not isinstance(complexity, int) or isinstance(complexity, bool):
        return False
    return 0 <= complexity <= 10


def _valid_reassessment_quality_flags(metrics: dict[str, Any]) -> bool:
    return (
        metrics.get("skipped_paths") == []
        and metrics.get("complexity_policy") == "hard"
        and metrics.get("coverage_assessment") == "measured"
        and metrics.get("behavioral_proof_status") == "available"
    )


def _valid_reassessment_scores(metrics: dict[str, Any]) -> bool:
    for key in ("composite", "security_score"):
        value = metrics.get(key)
        if not _finite_number(value) or not 95 <= value <= 100:
            return False
    return True


def _valid_reassessment_units(units: Any, checked: int, passed: int) -> bool:
    if not isinstance(units, list) or len(units) != checked:
        return False
    unit_passes = 0
    for unit in units:
        if not isinstance(unit, dict) or unit.get("stage") != "qa_audit":
            return False
        unit_id = unit.get("unit")
        if not isinstance(unit_id, str) or not unit_id:
            return False
        if not isinstance(unit.get("passed"), bool):
            return False
        if not isinstance(unit.get("evidence"), str) or not unit["evidence"].strip():
            return False
        failure_class = unit.get("failure_class")
        if failure_class is not None and (
            not isinstance(failure_class, str) or not failure_class
        ):
            return False
        unit_passes += unit["passed"]
    return unit_passes == passed


def _valid_reassessment_attribution(attribution: Any) -> bool:
    if not isinstance(attribution, dict) or attribution.get("stage") != "qa_audit":
        return False
    checked = attribution.get("n_checked")
    passed = attribution.get("n_passed")
    if not isinstance(checked, int) or isinstance(checked, bool) or checked <= 0:
        return False
    if (
        not isinstance(passed, int)
        or isinstance(passed, bool)
        or not 0 <= passed <= checked
    ):
        return False
    if not _valid_reassessment_units(attribution.get("units"), checked, passed):
        return False
    rate = attribution.get("rate")
    return (
        _finite_number(rate)
        and 0 <= rate <= 1
        and math.isclose(rate, passed / checked, rel_tol=0, abs_tol=1e-9)
    )


def _valid_quality_reassessment(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    if payload.get("grade") != "A" or payload.get("passed") is not True:
        return False
    return (
        payload.get("findings") == []
        and _valid_reassessment_metrics(payload.get("metrics"))
        and _valid_reassessment_attribution(payload.get("attribution"))
    )


def _valid_reassessment_envelope(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    tool = payload.get("tool")
    return (
        payload.get("schema") == REASSESSMENT_SCHEMA
        and isinstance(tool, dict)
        and tool.get("package") == "code-factory-2-forge"
        and tool.get("version") == FORGELINE_REASSESSMENT_VERSION
        and tool.get("identity_complete") is True
        and isinstance(payload.get("source_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", payload["source_sha256"]) is not None
        and _valid_quality_reassessment(payload.get("report"))
    )


def _validate_historical_evidence_changes(
    root: Path,
    base_oid: str | None,
    historical: list[tuple[str, str]],
    retirements: dict[str, str],
) -> tuple[list[dict[str, str]], list[dict[str, str]], list[str]]:
    findings: list[dict[str, str]] = []
    retired: list[dict[str, str]] = []
    gaps: list[str] = []
    reassessment_dates: list[str] = []
    retired_dates: list[str] = []
    for status, relative in historical:
        if status == "A":
            fresh_date = _fresh_reassessment_date(root, relative)
            if fresh_date:
                reassessment_dates.append(fresh_date)
            continue
        expected_digest = retirements.get(relative)
        if status == "D" and expected_digest is not None and base_oid is not None:
            actual_digest, error = _git_blob_sha256(root, base_oid, relative)
            if error:
                gaps.append(error)
            elif actual_digest == expected_digest:
                retired.append({"path": relative, "sha256": actual_digest or ""})
                date_match = re.search(r"(\d{4}-\d{2}-\d{2})[^/]*\.json$", relative)
                if date_match:
                    retired_dates.append(date_match.group(1))
                retirements.pop(relative)
                continue
            else:
                findings.append(
                    {
                        "code": "EVIDENCE_RETIREMENT_DIGEST_MISMATCH",
                        "path": relative,
                        "action": "Retain the original evidence or correct the hash-only retirement record.",
                    }
                )
                retirements.pop(relative)
                continue
        findings.append(
            {
                "code": "HISTORICAL_EVIDENCE_MUTATED",
                "path": relative,
                "action": "Restore the historical receipt or retire it with an exact base-blob SHA-256 record and a new dated reassessment.",
            }
        )
        retirements.pop(relative, None)
    if retirements:
        findings.append(
            {
                "code": "UNMATCHED_EVIDENCE_RETIREMENT",
                "path": ".factory/evidence-retirement.json",
                "action": "Remove retirement entries that do not exactly match a deleted historical evidence blob.",
            }
        )
    if retired and (
        not reassessment_dates
        or max(reassessment_dates) <= max(retired_dates, default="0000-00-00")
    ):
        findings.append(
            {
                "code": "EVIDENCE_RETIREMENT_WITHOUT_REASSESSMENT",
                "path": "evidence/self-audit",
                "action": "Add a valid, newer dated ForgeLine reassessment when retiring historical audit evidence.",
            }
        )
    return findings, retired, gaps


def _release_review_conflict(root: Path) -> tuple[bool, str | None]:
    documents = []
    for relative in ("CONTRIBUTING.md", "docs/RELEASE_CHANNELS.md"):
        path = root / relative
        try:
            if path.stat().st_size > 1_000_000:
                return False, f"{relative} exceeds the review bound."
            documents.append(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError):
            return False, f"{relative} could not be read."
    combined = "\n".join(documents)
    requires = bool(
        re.search(
            r"\b(?:every|each|all)\s+(?:public\s+)?releases?\s+requires?\s+approval\s+by\s+"
            r"(?:a\s+)?human\s+other\s+than\b|(?<!longer )(?<!not )\brequires?\s+(?:a\s+)?second\s+human\b",
            combined,
            re.IGNORECASE,
        )
    )
    waives = bool(
        re.search(
            r"\bno\s+longer\s+require\s+(?:a\s+)?second\s+human\b",
            combined,
            re.IGNORECASE,
        )
    )
    return requires and waives, None


def review_regression_audit(root: Path, base: str) -> dict[str, Any]:
    """Catch dated-evidence rewrites and conflicting release-review rules in a PR."""
    workspace = Path(root).resolve()
    historical, base_oid, git_error = _review_git_delta(workspace, base)
    conflict, document_error = _release_review_conflict(workspace)
    retirements, retirement_error = _retired_evidence_digests(workspace)
    findings, retired, retirement_gaps = _validate_historical_evidence_changes(
        workspace, base_oid, historical, retirements
    )
    if conflict:
        findings.append(
            {
                "code": "RELEASE_REVIEW_POLICY_CONFLICT",
                "path": "CONTRIBUTING.md; docs/RELEASE_CHANNELS.md",
                "action": "Align both documents with the selected reviewer and provider gates.",
            }
        )
    gaps = [
        item
        for item in (git_error, document_error, retirement_error, *retirement_gaps)
        if item
    ]
    return {
        "schema": "factory.review-regression-audit.v1",
        "state": "INCOMPLETE" if gaps else "BLOCKED" if findings else "CLEAN",
        "base": base,
        "root": str(workspace),
        "findings": findings,
        "retired_evidence": retired,
        "gaps": gaps,
        "scope": "Dated self-audit JSON history, hash-verified evidence retirement, and two release-review documents; text matching is bounded.",
        "behavioral_checks": "Muse receipt freshness, ignored-policy binding, HMAC tampering, and on-demand lifecycle require adversarial tests in tests/test_langchain_plugin.py; this static check does not execute them.",
        "authority": "Read-only diagnostic; no approval, merge, publication, or security certification.",
    }


# Read-only, deterministic explanation of a local release decision.
#
# This section deliberately composes existing release-workflow and strict evidence
# validators.  It has no provider client, credential path, process execution, or
# repair authority.  In particular, a local block is never evidence that an
# external marketplace or provider rejected a release.
DECISION_SCHEMA = "factory.release-decision-card.v1"
MARKER = "RELEASE_DECISION_CARD_READ_ONLY"
_FEATURE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
DECISION_AUTHORITY = {
    "execution": False,
    "approval": False,
    "repair": False,
    "merge": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


def _feature_id(value: object) -> str:
    if not isinstance(value, str) or _FEATURE.fullmatch(value) is None:
        raise ValueError(
            "feature must use 1-64 lowercase letters, digits, dots, underscores, or hyphens"
        )
    return value


def _external_gates(integrity: dict[str, Any]) -> list[dict[str, str]]:
    requirements = integrity.get("external_requirements", [])
    rows = [
        {
            "id": "PROVIDER_STATE_UNOBSERVED",
            "state": "unobserved",
            "detail": "No provider was contacted; this local card cannot prove rejection, acceptance, publication, processing, deployment, or approval.",
        }
    ]
    if isinstance(requirements, list):
        rows.extend(
            {
                "id": f"DECLARED_EXTERNAL_REQUIREMENT_{index:02d}",
                "state": "unobserved",
                "detail": str(requirement),
            }
            for index, requirement in enumerate(requirements, start=1)
            if isinstance(requirement, str)
        )
    return rows


def _base_card(
    workspace: Path, feature: str, integrity: dict[str, Any]
) -> dict[str, Any]:
    passed = [
        str(item.get("id"))
        for item in integrity.get("checks", [])
        if item.get("passed") is True
    ]
    failed = [
        str(item.get("id"))
        for item in integrity.get("checks", [])
        if item.get("passed") is False
    ]
    return {
        "schema": DECISION_SCHEMA,
        "marker": MARKER,
        "root": str(workspace),
        "feature": feature,
        "workflow_integrity": {
            "ok": integrity.get("ok") is True,
            "marker": str(integrity.get("marker", "RELEASE_INTEGRITY_FAILURE")),
            "failed_check_ids": failed,
            "passing_check_ids": passed,
        },
        "external_gates": _external_gates(integrity),
        "authority": dict(DECISION_AUTHORITY),
        "claim_boundary": (
            "This card is a read-only local classification. It does not contact a provider or prove a provider rejection, "
            "publication, processing, deployment, signing, approval, or availability."
        ),
    }


def _workflow_blockers(integrity: dict[str, Any]) -> list[dict[str, str]]:
    return [
        {
            "source": "release_integrity",
            "code": str(item.get("id")),
            "detail": str(item.get("evidence", "workflow check failed")),
        }
        for item in integrity.get("checks", [])
        if item.get("passed") is False
    ]


def release_workflow_decision_projection(integrity: dict[str, Any]) -> dict[str, Any]:
    """Describe the release-workflow boundary before a feature is selected.

    This is the shared, read-only precursor to :func:`release_decision_card`.
    A healthy static workflow still requires a named feature's strict local
    evidence, and no result in this projection observes a provider.
    """
    applicable = integrity.get("applicable") is True
    workflow_ok = integrity.get("ok") is True
    failed_check_ids = [blocker["code"] for blocker in _workflow_blockers(integrity)]
    external_requirements = [
        str(item)
        for item in integrity.get("external_requirements", [])
        if isinstance(item, str)
    ]
    marker = str(integrity.get("marker", "RELEASE_INTEGRITY_NOT_APPLICABLE"))
    if not applicable:
        state, status, label = (
            "RELEASE_WORKFLOW_NOT_APPLICABLE",
            "not_applicable",
            "Release decision · no declared workflow",
        )
        next_action, feature_required, source = (
            "select_or_declare_release_workflow",
            False,
            None,
        )
    elif not workflow_ok:
        state, status, label = (
            "LOCAL_WORKFLOW_BLOCKED",
            "blocked",
            "Release decision · local workflow blocked",
        )
        next_action, feature_required, source = (
            "repair_release_workflow",
            False,
            ".github/workflows/publish.yml",
        )
    else:
        state, status, label = (
            "FEATURE_DECISION_REQUIRED",
            "feature_required",
            "Release decision · choose feature",
        )
        next_action, feature_required, source = (
            "factory release decision <feature> --root . --json",
            True,
            ".github/workflows/publish.yml",
        )
    return {
        "marker": "RELEASE_DECISION_GRAPH_READ_ONLY",
        "id": "release-decision:workflow",
        "kind": "release_decision",
        "label": label,
        "source": source,
        "status": status,
        "facts": {
            "state": state,
            "workflow_marker": marker,
            "workflow_ok": workflow_ok if applicable else None,
            "failed_check_ids": failed_check_ids,
            "external_requirements": external_requirements,
            "provider_state": "unobserved",
            "provider_contacted": False,
            "feature_required": feature_required,
            "next_action": next_action,
            "authority": dict(DECISION_AUTHORITY),
            "execution": False,
            "repair": False,
            "merge": False,
        },
    }


def _verification_blockers(result: dict[str, Any]) -> list[dict[str, str]]:
    rows = [
        {
            "source": "strict_release_verification",
            "code": str(item.get("code", "LOCAL_EVIDENCE_BLOCKED")),
            "detail": str(item.get("detail", "local release evidence is not ready")),
        }
        for item in result.get("blockers", [])
        if isinstance(item, dict)
    ]
    return sorted(rows, key=lambda item: (item["source"], item["code"], item["detail"]))


def _next_action(action: str, reason: str) -> dict[str, str]:
    return {"action": action, "reason": reason, "authority": "human-controlled"}


def release_decision_card(root: Path, feature: str) -> dict[str, Any]:
    """Classify one feature's local release state without causing side effects."""
    feature_id = _feature_id(feature)
    workspace = Path(root).resolve()
    integrity = release_integrity(workspace)
    card = _base_card(workspace, feature_id, integrity)
    contract_path = workspace / ".factory" / "release-contracts" / f"{feature_id}.json"

    if integrity.get("ok") is not True:
        card.update(
            {
                "state": "LOCAL_WORKFLOW_BLOCKED",
                "classification": "local_workflow_failure",
                "headline": "A declared local release-workflow boundary failed before feature evidence was evaluated.",
                "explanation": "This is not a provider rejection. Repair the named local workflow boundary, then re-run the local decision card.",
                "local_evidence": {
                    "evaluated": False,
                    "release_ready": None,
                    "contract_path": contract_path.relative_to(workspace).as_posix(),
                    "contract_marker": "NOT_EVALUATED",
                },
                "blockers": _workflow_blockers(integrity),
                "next_action": _next_action(
                    "repair_release_workflow",
                    "Static release workflow integrity is not OK.",
                ),
            }
        )
        return card

    if not contract_path.is_file():
        card.update(
            {
                "state": "LOCAL_EVIDENCE_MISSING",
                "classification": "local_evidence_missing",
                "headline": "No strict local release contract exists for this feature.",
                "explanation": "This is not a provider rejection. Create or restore the exact Oracle-bound local release contract before requesting a release decision.",
                "local_evidence": {
                    "evaluated": False,
                    "release_ready": False,
                    "contract_path": contract_path.relative_to(workspace).as_posix(),
                    "contract_marker": "RELEASE_CONTRACT_MISSING",
                },
                "blockers": [
                    {
                        "source": "strict_release_verification",
                        "code": "RELEASE_CONTRACT_MISSING",
                        "detail": f"required local release contract is missing: {contract_path.relative_to(workspace).as_posix()}",
                    }
                ],
                "next_action": _next_action(
                    "create_or_restore_release_contract",
                    "The strict local contract is absent.",
                ),
            }
        )
        return card

    result = verify_feature(
        workspace, feature_id, strict_release=True, release_contract_path=contract_path
    )
    release_contract = result.get("release_contract", {})
    marker = (
        str(release_contract.get("marker", "RELEASE_CONTRACT_INVALID"))
        if isinstance(release_contract, dict)
        else "RELEASE_CONTRACT_INVALID"
    )
    local_evidence = {
        "evaluated": True,
        "release_ready": result.get("release_ready") is True,
        "shippable": result.get("shippable") is True,
        "contract_path": contract_path.relative_to(workspace).as_posix(),
        "contract_marker": marker,
        **_whole_run_projection(result),
        "blocker_count": len(result.get("blockers", [])),
    }
    if result.get("release_ready") is not True:
        blockers = _verification_blockers(result)
        if not blockers:
            blockers = [
                {
                    "source": "strict_release_verification",
                    "code": "LOCAL_RELEASE_NOT_READY",
                    "detail": "strict local verification returned release_ready=false without an individual blocker",
                }
            ]
        card.update(
            {
                "state": "LOCAL_EVIDENCE_BLOCKED",
                "classification": "local_evidence_failure",
                "headline": "Strict local release evidence is incomplete, failed, stale, or not bound to its current policy.",
                "explanation": "This is not a provider rejection. Repair the ordered local evidence blockers and re-run the strict verifier.",
                "local_evidence": local_evidence,
                "blockers": blockers,
                "next_action": _next_action(
                    "repair_local_evidence_chain",
                    str(result.get("next_action", "local evidence must be repaired")),
                ),
            }
        )
        return card

    card.update(
        {
            "state": "EXTERNAL_GATES_UNOBSERVED",
            "classification": "local_evidence_complete_external_state_unobserved",
            "headline": "Declared local workflow and strict feature evidence pass; external provider state remains unobserved.",
            "explanation": "No provider was contacted. This is not a publication, processing, deployment, or approval claim.",
            "local_evidence": local_evidence,
            "blockers": [],
            "next_action": _next_action(
                "review_external_publish_gates",
                "A named human must inspect each external provider gate separately.",
            ),
        }
    )
    return card


def render_release_decision_card(card: dict[str, Any]) -> str:
    """Render a concise local-only decision explanation for human operators."""
    lines = [f"release decision: {card['state']}", f"why: {card['headline']}"]
    lines.append(f"boundary: {card['explanation']}")
    for blocker in card.get("blockers", []):
        lines.append(f"- {blocker['source']} {blocker['code']}: {blocker['detail']}")
    lines.append(f"next: {card['next_action']['action']}")
    lines.append("provider state: unobserved; no provider rejection is inferred")
    lines.append(
        "authority: no execution, approval, repair, merge, publication, deployment, signing, messaging, credential, or connector authority"
    )
    return "\n".join(lines)
