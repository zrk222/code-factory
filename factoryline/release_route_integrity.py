"""Preflight validation for protected release routes and review evidence."""

from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any
import yaml

from . import read_yaml
from .assembly_process import _pinned_staged_node, _run_staged_node
from . import repo_coordination as git
from .revenueforge import AUTHORITY as _CR_RECEIPT_AUTHORITY, RevenueForgeError


def _check(check_id: str, passed: bool, evidence: str) -> dict[str, Any]:
    return {"id": check_id, "passed": passed, "evidence": evidence}


def _workflow(root: Path, name: str) -> str:
    try:
        return (
            (Path(root) / ".github" / "workflows" / name)
            .read_bytes()
            .decode()
            .replace("\r\n", "\n")
        )
    except (OSError, UnicodeDecodeError):
        return ""


def _job(workflow: str, name: str) -> str:
    match = re.search(rf"(?m)^  {re.escape(name)}:\n", workflow)
    if match is None:
        return ""
    start = match.end()
    next_job = re.search(r"(?m)^  [A-Za-z_][A-Za-z0-9_-]*:\n", workflow[start:])
    return workflow[start : start + next_job.start()] if next_job else workflow[start:]


def _needs_include(job: str, required: set[str]) -> bool:
    """Require dependency edges regardless of harmless ordering or extra gates."""
    try:
        value = read_yaml(job)
    except yaml.YAMLError:
        return False
    if not isinstance(value, dict):
        return False
    needs = value.get("needs", [])
    needs = [needs] if isinstance(needs, str) else needs
    return (
        isinstance(needs, list)
        and all(isinstance(item, str) for item in needs)
        and required.issubset(needs)
    )


def _vscode_marketplace_authorization_check(workflow: str) -> dict[str, Any]:
    authorize = _job(workflow, "authorize")
    validate = _job(workflow, "validate")
    publish = _job(workflow, "publish")
    passed = (
        "if: inputs.publish == true" in authorize
        and "environment: vscode-marketplace" in authorize
        and "VSCE_PAT" in authorize
        and _needs_include(validate, {"authorize"})
        and "inputs.publish == false || needs.authorize.result == 'success'" in validate
        and _needs_include(publish, {"authorize", "validate"})
        and "needs.authorize.result == 'success'" in publish
    )
    return _check(
        "VSCODE_MARKETPLACE_AUTHORIZATION_EARLY",
        passed,
        "protected VS Code Marketplace authorization is required before candidate validation",
    )


def _vscode_marketplace_candidate_check(workflow: str) -> dict[str, Any]:
    validate = _job(workflow, "validate")
    publish = _job(workflow, "publish")
    passed = _vscode_candidate_preflight(
        workflow, validate
    ) and _vscode_candidate_publish(publish)
    return _check(
        "VSCODE_MARKETPLACE_CANDIDATE_SEALED",
        passed,
        "VS Code Marketplace publish verifies the sealed VSIX checksum and declared identity",
    )


def _vscode_candidate_preflight(workflow: str, validate: str) -> bool:
    return (
        "release_contract:" in workflow
        and "Require the sealed candidate preflight" in validate
        and "python -m factoryline.cli release preflight" in validate
        and "--metadata-path context/PROGRESS.md" in validate
        and "scripts/verify_release_preflight.py" in validate
        and "sha256sum" in validate
        and "publisher=zrk222" in validate
        and "extension=factoryline-vscode" in validate
    )


def _vscode_candidate_publish(publish: str) -> bool:
    return (
        "sha256sum --check SHA256SUMS.txt" in publish
        and "test -f manifest.txt" in publish
        and "mapfile -t packages < <(find . -maxdepth 1 -type f -name 'factoryline-vscode-*.vsix' -print)"
        in publish
        and 'test "${#packages[@]}" -eq 1' in publish
        and "release-preflight.json" in publish
        and "grep -Fx 'publisher=zrk222' manifest.txt" in publish
        and "grep -Fx 'extension=factoryline-vscode' manifest.txt" in publish
        and 'python - "$vsix"' in publish
        and 'package.get("publisher"), package.get("name"), package.get("version")'
        in publish
        and "VSCODE_VSIX_PATH=vscode-marketplace-candidate/${vsix#./}" in publish
        and '--packagePath "$VSCODE_VSIX_PATH"' in publish
        and _vscode_locked_publisher(publish)
    )


def _vscode_locked_publisher(publish: str) -> bool:
    try:
        steps = read_yaml(publish)["steps"]
        install, command = next(
            (left, right)
            for left, right in zip(steps, steps[1:])
            if left.get("name") == "Install and audit locked publisher"
        )
    except (yaml.YAMLError, KeyError, TypeError, AttributeError, StopIteration):
        return False
    return install == {
        "name": "Install and audit locked publisher",
        "working-directory": "editors/vscode",
        "run": (
            "npm install --global npm@10.9.4\n"
            "npm ci --no-audit --ignore-scripts\n"
            "npm run audit\n"
        ),
    } and (
        isinstance(command, dict)
        and command.get("name") == "Publish verified VSIX to Visual Studio Marketplace"
        and isinstance(command.get("run"), str)
        and "./editors/vscode/node_modules/.bin/vsce publish" in command.get("run", "")
        and command.get("continue-on-error", False) is False
    )


def _jetbrains_marketplace_authorization_check(root: Path) -> dict[str, Any]:
    workflow = _workflow(root, "jetbrains-marketplace.yml")
    authorize = _job(workflow, "authorize")
    validate = _job(workflow, "validate")
    publish = _job(workflow, "publish")
    passed = _jetbrains_authorization_preflight(workflow, authorize, validate) and (
        "scripts/verify_release_preflight.py" in publish
        and _needs_include(publish, {"authorize", "validate", "compatibility"})
        and "release-preflight.json" in publish
    )
    return _check(
        "JETBRAINS_MARKETPLACE_AUTHORIZATION_EARLY",
        passed,
        "protected JetBrains Marketplace authorization is required before candidate validation",
    )


def _jetbrains_authorization_preflight(
    workflow: str, authorize: str, validate: str
) -> bool:
    return (
        "environment: jetbrains-marketplace" in authorize
        and "JETBRAINS_MARKETPLACE_TOKEN" in authorize
        and 'test -n "$PUBLISH_TOKEN"' in authorize
        and "release_contract:" in workflow
        and _needs_include(validate, {"authorize"})
        and "python -m factoryline.cli release preflight" in validate
        and "--metadata-path context/PROGRESS.md" in validate
        and "scripts/verify_release_preflight.py" in validate
    )


def _action_blocks(workflow: str, action: str) -> list[str]:
    pattern = rf"(?ms)^      - uses: {re.escape(action)}\n(?:(?!^      - ).)*"
    return re.findall(pattern, workflow)


def _jetbrains_jdk21_check(root: Path) -> dict[str, Any]:
    workflows = (
        _workflow(root, "intellij-plugin.yml"),
        _workflow(root, "jetbrains-marketplace.yml"),
    )
    blocks = [
        block
        for workflow in workflows
        for block in _action_blocks(
            workflow, "actions/setup-java@de7274f081f381c8f8158605e0321c36c376e2e6"
        )
    ]
    versions = [
        re.findall(r'(?m)^          java-version:\s*["\']?([^\s#"\']+)', block)
        for block in blocks
    ]
    passed = bool(blocks) and all(items == ["21"] for items in versions)
    return _check(
        "JETBRAINS_JDK21_EXACT",
        passed,
        "every declared IntelliJ Gradle Java setup step pins Java 21",
    )


def _huggingface_space_authorization_check(root: Path) -> dict[str, Any]:
    workflow = _workflow(root, "huggingface-space.yml")
    token_check = 'test -n "$HF_TOKEN"'
    candidate_markers = (
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
        "Validate static Space metadata before remote upload",
        "Install Hugging Face CLI",
        "api.upload_folder(",
    )
    passed = (
        "HF_TOKEN: ${{ secrets.HF_TOKEN }}" in workflow
        and token_check in workflow
        and "HF_TOKEN is required before Hugging Face Space candidate work." in workflow
        and all(marker in workflow for marker in candidate_markers)
        and workflow.index(token_check)
        < min(workflow.index(marker) for marker in candidate_markers)
    )
    return _check(
        "HUGGINGFACE_AUTHORIZATION_EARLY",
        passed,
        "Hugging Face credential admission is declared before Space candidate work",
    )


def release_route_checks(root: Path) -> list[dict[str, Any]]:
    """Return declared route checks without inspecting credentials or providers."""
    vscode_marketplace = _workflow(root, "vscode-marketplace.yml")
    return [
        _vscode_marketplace_authorization_check(vscode_marketplace),
        _vscode_marketplace_candidate_check(vscode_marketplace),
        _jetbrains_marketplace_authorization_check(root),
        _jetbrains_jdk21_check(root),
        _huggingface_space_authorization_check(root),
    ]


def _cr_receipt_sha(v: object) -> str:
    return sha256(
        json.dumps(v, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _cr_receipt_read(root: Path, path: Path) -> tuple[dict[str, Any], Path]:
    p = path.resolve() if path.is_absolute() else (root / path).resolve()
    try:
        p.relative_to(root)
    except ValueError as e:
        raise RevenueForgeError(
            "REVIEW_INTEGRITY_PATH_REJECTED", "paths must remain inside the workspace"
        ) from e
    try:
        v = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise RevenueForgeError(
            "REVIEW_INTEGRITY_INPUT_INVALID", "inputs must be JSON objects"
        ) from e
    if not isinstance(v, dict):
        raise RevenueForgeError(
            "REVIEW_INTEGRITY_INPUT_INVALID", "inputs must be JSON objects"
        )
    return v, p


def _cr_receipt_write(root: Path, path: Path, core: dict[str, Any]) -> dict[str, Any]:
    target = path.resolve() if path.is_absolute() else (root / path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    result = {**core, "receipt_sha256": _cr_receipt_sha(core)}
    fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".receipt.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return {**result, "path": target.relative_to(root).as_posix()}


def _cr_receipt_base(
    kind: str, ok: bool, findings: list[str], sources: dict[str, str]
) -> dict[str, Any]:
    return {
        "schema": f"factory.review-integrity.{kind}-receipt.v1",
        "marker": f"REVIEW_{kind.upper()}_READY"
        if ok
        else f"REVIEW_{kind.upper()}_BLOCKED",
        "ok": ok,
        "findings": findings,
        "sources": sources,
        "authority": {
            **_CR_RECEIPT_AUTHORITY,
            "execution": False,
            "release": False,
            "policy_override": False,
        },
        "claim_boundary": "Local deterministic metadata validation only; not semantic code understanding, environment execution, signature verification, or release approval.",
    }


def _cr_receipt_instant(value: object) -> datetime | None:
    """Parse a timezone-aware ISO-8601 instant or return None for ambiguous timestamp input."""
    if not isinstance(value, str) or "T" not in value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _cr_receipt_validate_intent_contract(contract: dict[str, Any]) -> None:
    if (
        set(contract) != {"schema", "approved_paths", "forbidden_terms", "approval"}
        or contract.get("schema") != "factory.intent-diff-contract.v1"
        or not isinstance(contract.get("approved_paths"), list)
    ):
        raise RevenueForgeError(
            "INTENT_DIFF_CONTRACT_INVALID",
            "contract needs approved_paths, forbidden_terms, and human/trusted approval",
        )


def _cr_receipt_validate_diff_manifest(manifest: dict[str, Any]) -> None:
    if (
        set(manifest)
        != {"schema", "base_sha", "head_sha", "changed_paths", "added_text"}
        or manifest.get("schema") != "factory.diff-manifest.v1"
        or not isinstance(manifest.get("changed_paths"), list)
        or not isinstance(manifest.get("added_text"), str)
    ):
        raise RevenueForgeError(
            "INTENT_DIFF_MANIFEST_INVALID", "diff manifest must be explicit and bounded"
        )


def _cr_receipt_intent_authority_findings(contract: dict[str, Any]) -> list[str]:
    approval = contract["approval"]
    if not isinstance(approval, dict) or approval.get("origin") not in {
        "human_confirmed",
        "trusted_source",
    }:
        return ["E_INTENT_AUTHORITY_MISSING"]
    return []


def _cr_receipt_scope_allows_path(path: object, approved_paths: list[Any]) -> bool:
    if not isinstance(path, str):
        return False
    return any(
        scope == "." or path == scope or path.startswith(scope.rstrip("/") + "/")
        for scope in approved_paths
    )


def _cr_receipt_intent_scope_findings(
    contract: dict[str, Any], manifest: dict[str, Any]
) -> list[str]:
    findings: list[str] = []
    for path in manifest["changed_paths"]:
        if not _cr_receipt_scope_allows_path(path, contract["approved_paths"]):
            findings.append("E_INTENT_SCOPE_DRIFT:" + str(path))
    return findings


def _cr_receipt_forbidden_term_findings(
    contract: dict[str, Any], manifest: dict[str, Any]
) -> list[str]:
    added_text = manifest["added_text"].lower()
    return [
        "E_INTENT_FORBIDDEN_BEHAVIOR:" + term
        for term in contract.get("forbidden_terms", [])
        if isinstance(term, str) and term and term.lower() in added_text
    ]


def _cr_receipt_intent_diff_core(
    root: Path,
    contract_path: Path,
    diff_path: Path,
    contract: dict[str, Any],
    manifest: dict[str, Any],
    findings: list[str],
) -> dict[str, Any]:
    core = _cr_receipt_base(
        "intent_diff",
        not findings,
        findings,
        {
            "contract": contract_path.relative_to(root).as_posix(),
            "diff": diff_path.relative_to(root).as_posix(),
        },
    )
    core.update(
        {
            "action_summary": "Compare a declared diff against human-approved scope and forbidden behaviors before review promotion.",
            "base_sha": manifest["base_sha"],
            "head_sha": manifest["head_sha"],
            "repair_plan": [
                "Remove or separately approve the out-of-scope path or forbidden behavior."
                for _ in findings
            ],
        }
    )
    return core


def verify_intent_diff(
    root: Path, contract_path: Path, diff_path: Path, out: Path
) -> dict[str, Any]:
    """Fail closed when a declared change exceeds approved intent or forbidden behavior."""
    root = Path(root).resolve()
    c, cp = _cr_receipt_read(root, contract_path)
    d, dp = _cr_receipt_read(root, diff_path)
    _cr_receipt_validate_intent_contract(c)
    find = _cr_receipt_intent_authority_findings(c)
    _cr_receipt_validate_diff_manifest(d)
    find.extend(_cr_receipt_intent_scope_findings(c, d))
    find.extend(_cr_receipt_forbidden_term_findings(c, d))
    core = _cr_receipt_intent_diff_core(root, cp, dp, c, d, find)
    return _cr_receipt_write(root, out, core)


def _cr_receipt_validate_freshness_manifest(manifest: dict[str, Any]) -> None:
    if (
        set(manifest)
        != {"schema", "current_commit", "environment_sha256", "now", "receipts"}
        or manifest.get("schema") != "factory.receipt-freshness-manifest.v1"
        or not isinstance(manifest.get("receipts"), list)
    ):
        raise RevenueForgeError(
            "RECEIPT_FRESHNESS_MANIFEST_INVALID",
            "manifest needs current commit, environment digest, time, and receipts",
        )


def _cr_receipt_freshness_metadata_valid(receipt: object) -> bool:
    return isinstance(receipt, dict) and set(receipt) == {
        "id",
        "commit",
        "environment_sha256",
        "expires_at",
        "nonce",
    }


def _cr_receipt_freshness_expired(
    receipt: dict[str, Any], manifest: dict[str, Any]
) -> bool:
    expires_at, manifest_now = (
        _cr_receipt_instant(receipt["expires_at"]),
        _cr_receipt_instant(manifest["now"]),
    )
    current_now = datetime.now(timezone.utc)
    reference_now = (
        max(current_now, manifest_now) if manifest_now is not None else current_now
    )
    return (
        not isinstance(receipt["nonce"], str)
        or not receipt["nonce"]
        or expires_at is None
        or manifest_now is None
        or expires_at <= reference_now
    )


def _cr_receipt_freshness_receipt_findings(
    receipt: object, manifest: dict[str, Any], seen: set[Any]
) -> list[str]:
    if not _cr_receipt_freshness_metadata_valid(receipt):
        return ["E_RECEIPT_METADATA_LOOSE"]
    if receipt["id"] in seen:
        return ["E_RECEIPT_REPLAY:" + str(receipt["id"])]
    seen.add(receipt["id"])
    findings = []
    if receipt["commit"] != manifest["current_commit"]:
        findings.append("E_RECEIPT_STALE_COMMIT:" + str(receipt["id"]))
    if receipt["environment_sha256"] != manifest["environment_sha256"]:
        findings.append("E_RECEIPT_ENVIRONMENT_DRIFT:" + str(receipt["id"]))
    if _cr_receipt_freshness_expired(receipt, manifest):
        findings.append("E_RECEIPT_EXPIRED:" + str(receipt["id"]))
    return findings


def _cr_receipt_freshness_core(
    root: Path, path: Path, manifest: dict[str, Any], findings: list[str]
) -> dict[str, Any]:
    core = _cr_receipt_base(
        "freshness",
        not findings,
        findings,
        {"manifest": path.relative_to(root).as_posix()},
    )
    core.update(
        {
            "action_summary": "Reject stale, replayed, expired, or environment-mismatched release-critical receipts.",
            "receipt_count": len(manifest["receipts"]),
            "repair_plan": [
                "Re-run the exact gate for the current commit and environment with a new expiry and nonce."
                for _ in findings
            ],
        }
    )
    return core


def verify_receipt_freshness(
    root: Path, manifest_path: Path, out: Path
) -> dict[str, Any]:
    """Reject release receipts that are stale, replayed, expired, or environment mismatched."""
    root = Path(root).resolve()
    manifest, source = _cr_receipt_read(root, manifest_path)
    _cr_receipt_validate_freshness_manifest(manifest)
    seen: set[Any] = set()
    findings = []
    for receipt in manifest["receipts"]:
        findings.extend(_cr_receipt_freshness_receipt_findings(receipt, manifest, seen))
    core = _cr_receipt_freshness_core(root, source, manifest, findings)
    return _cr_receipt_write(root, out, core)


def _cr_receipt_validate_policy_pack(pack: dict[str, Any]) -> None:
    if (
        set(pack) != {"schema", "owner", "version", "approval", "rules"}
        or pack.get("schema") != "factory.team-policy-pack.v1"
        or not isinstance(pack.get("rules"), list)
    ):
        raise RevenueForgeError(
            "TEAM_POLICY_PACK_INVALID", "pack needs human-owned versioned rules"
        )


def _cr_receipt_policy_identity_findings(pack: dict[str, Any]) -> list[str]:
    valid = (
        isinstance(pack.get("owner"), str)
        and bool(pack["owner"].strip())
        and isinstance(pack.get("version"), str)
        and bool(pack["version"].strip())
    )
    return [] if valid else ["E_POLICY_OWNER_OR_VERSION_MISSING"]


def _cr_receipt_policy_approval_findings(pack: dict[str, Any]) -> list[str]:
    approval = pack.get("approval")
    if not isinstance(approval, dict) or approval.get("origin") not in {
        "human_confirmed",
        "trusted_source",
    }:
        return ["E_POLICY_AGENT_OWNED"]
    return []


def _cr_receipt_policy_rule_valid(rule: object) -> bool:
    return (
        isinstance(rule, dict)
        and set(rule) == {"id", "requirement", "gate"}
        and all(isinstance(rule[key], str) and rule[key] for key in rule)
    )


def _cr_receipt_policy_rule_findings(pack: dict[str, Any]) -> list[str]:
    rules = pack["rules"]
    if not rules or not all(_cr_receipt_policy_rule_valid(rule) for rule in rules):
        return ["E_POLICY_RULE_LOOSE"]
    return []


def _cr_receipt_policy_core(
    root: Path, path: Path, pack: dict[str, Any], findings: list[str]
) -> dict[str, Any]:
    core = _cr_receipt_base(
        "policy_pack",
        not findings,
        findings,
        {"pack": path.relative_to(root).as_posix()},
    )
    core.update(
        {
            "action_summary": "Verify a human-owned, versioned team policy pack before it is selected as a review baseline.",
            "owner": pack.get("owner"),
            "version": pack.get("version"),
            "rule_count": len(pack["rules"]),
            "repair_plan": [
                "Have the designated human/trusted owner approve explicit rule-to-gate mappings."
                for _ in findings
            ],
        }
    )
    return core


def verify_policy_pack(root: Path, pack_path: Path, out: Path) -> dict[str, Any]:
    """Verify that a selected team policy pack is explicit, versioned, and human owned."""
    root = Path(root).resolve()
    p, pp = _cr_receipt_read(root, pack_path)
    _cr_receipt_validate_policy_pack(p)
    find = _cr_receipt_policy_identity_findings(p)
    find.extend(_cr_receipt_policy_approval_findings(p))
    find.extend(_cr_receipt_policy_rule_findings(p))
    core = _cr_receipt_policy_core(root, pp, p, find)
    return _cr_receipt_write(root, out, core)


def _document_fully_checked(row, total, kind="markdown", handling=None):
    """Both text checks must have read every document and reported nothing."""
    integrity = row.get("text_integrity") or {}
    structure = row.get("file_policy") or {}
    text = integrity.get("coverage", {}).get(kind, {})
    counted = {text.get("checked"), structure.get("counts", {}).get(handling or kind)}
    problems = (
        text.get("failed"),
        integrity.get("omitted_count"),
        structure.get("gaps"),
        structure.get("leads"),
        row["omitted"],
    )
    return counted == {total} and not any(problems)


def _inline_body(page):
    """Recognize one complete classic script. Ambiguous HTML stays unverified."""
    data = page.lower()
    if data.count(b"<script") != 1 or data.count(b"</script") != 1:
        return None
    before, _, tail = page.partition(b"<script")
    attrs, _, tail = tail.partition(b">")
    body, close, after = tail.partition(b"</script>")
    if attrs not in (b"", b' type="application/x-factory-live"') or not close:
        return None
    if not body.strip() or len(page) > 1_048_576 or b"\x00" in body:
        return None
    return (before, attrs, after), body


def _same_inline_markup(old, new):
    """Permit a style change only inside one existing, self-contained style block."""
    if old == new:
        return True
    if old[1:] != new[1:] or new[1] not in (b"", b' type="application/x-factory-live"'):
        return False
    before, style, after = new[0].partition(b"<style>")
    css, end, tail = after.partition(b"</style>")
    if not style or not end or b"</" in css:
        return False
    css = re.sub(rb"/\*.*?\*/", b"", css, flags=re.S)
    if re.search(rb"\\|/\*|@import|(?:url|expression|image-set)\s*\(", css, re.I):
        return False
    return all(
        header.count(style) == header.count(end) == 1
        and header.partition(style)[0] == before
        and header.partition(end)[2] == tail
        for header in (old[0], new[0])
    )


def _verify_inline_script(raw, prior, compiler):
    """Compile the whole inline script and verify the surrounding markup."""
    if not os.environ.get("FACTORY_STAGED_NODE_SHA256") or not os.environ.get(
        "FACTORY_STAGED_NODE"
    ):
        return None
    old, new = _inline_body(prior), _inline_body(raw)
    if not old or not new or not _same_inline_markup(old[0], new[0]):
        return None
    from .security_sensors.fast_checks import captured_patterns

    root, deadline = compiler
    body = new[1]
    digest = sha256(body).hexdigest()
    node, pin = _pinned_staged_node(root)
    with tempfile.TemporaryDirectory(prefix="cf-script-") as folder:
        target = Path(folder).resolve()
        (target / "inline.js").write_bytes(body)
        report = captured_patterns(target, {"inline.js": digest}, [])
        if (
            report.get("state") != "OK"
            or report.get("files_scanned") != 1
            or report.get("omitted_count") != 0
            or report.get("lead_count") != 0
        ):
            return None
        # Only this fixed verifier runs. vm.Script compiles in Script grammar
        # without invoking the staged program or enabling CommonJS top-level return.
        verifier = (
            "const b=require('node:fs').readFileSync('inline.js');"
            "new (require('node:vm').Script)(b.toString('utf8'));"
            "process.stdout.write(require('node:crypto').createHash('sha256').update(b).digest('hex'))"
        )
        _run_staged_node(
            node,
            pin,
            target,
            deadline,
            ["-e", verifier],
            "Inline JavaScript syntax or identity check failed.",
            digest.encode("ascii"),
        )
    return dict(
        script_sha256=digest, node_sha256=pin, patterns=report, worker_credit=False
    )


def _distinct_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate acceptance field")
    return fields


_PANEL_ROOT = "editors/antigravity/"
_PANEL_SOURCE = _PANEL_ROOT + "src/panel.html"
_PANEL_BUNDLE = "factoryline/antigravity_live.html"
_PANEL_RECEIPT = _PANEL_ROOT + "panel.sha256.json"
_PANEL_FILES = {_PANEL_SOURCE, _PANEL_BUNDLE, _PANEL_RECEIPT}
_PANEL_INPUTS = ("src/panel.js", "package-lock.json", "build.mjs")


def _panel_objects(root, deadline, diff):
    """Pin the modified pair and receipt, plus unchanged stage-zero build inputs."""
    names = [_PANEL_ROOT + name for name in _PANEL_INPUTS]
    raw = git._check_git(root, deadline, "ls-files", "--stage", "-z", "--", *names)
    objects = {}
    for entry in raw.rstrip(b"\0").split(b"\0"):
        meta, _, path = entry.partition(b"\t")
        name = path.decode("utf8")
        if name not in names or not re.fullmatch(rb"100644 [0-9a-f]{40,64} 0", meta):
            return {}
        objects[name] = meta.split()[1]
    fields = diff.split(b"\0")
    for meta, path in zip(fields[:-1:2], fields[1::2], strict=True):
        name = path.decode("utf8")
        if name in names:
            return {}
        if name in _PANEL_FILES:
            mode, current, old, new, status = meta.split()
            if (mode, current, status) != (b":100644", b"100644", b"M"):
                return {}
            objects[name], objects["prior/" + name] = new, old
    return objects


def _panel_blobs(root, deadline, scope):
    """Read nine immutable objects in one bounded Git process. Never run build scripts."""
    raw = git._check_git(root, deadline, *git._INDEX_DIFF)
    if sha256(raw).hexdigest() != scope.get("change_sha256"):
        raise ValueError("Staged panel snapshot changed.")
    objects = _panel_objects(root, deadline, raw)
    if len(objects) != 9:
        return {}
    blobs = {}
    with git._blob_reader(root, deadline, "--batch-command") as proc:
        rows = [(k, v.decode("ascii")) for k, v in objects.items()]
        sizes = git._blob_sizes(proc, rows, deadline, 1_048_576, 9 * 1_048_576)
        for oid, header in git._blob_responses(proc, sizes, "contents", deadline):
            size = sizes[oid]
            if header != f"{oid} blob {size}\n".encode("ascii"):
                raise ValueError("Panel Git metadata changed.")
            data = proc.stdout.read(size)
            if len(data) != size or proc.stdout.read(1) != b"\n":
                raise ValueError("Truncated panel Git blob.")
            blobs[oid] = data
    if raw != git._check_git(root, deadline, *git._INDEX_DIFF):
        raise ValueError("Staged panel snapshot changed.")
    return {k: blobs[oid] for k, oid in rows}


class _PanelStyle(HTMLParser):
    """Reject style lookalikes in comments, attributes and script data."""

    css = None

    def handle_data(self, data):
        if self.cdata_elem == "style":
            self.css = data.encode()


def _panel_styles(blobs, inputs):
    """Recompute the build receipt without executing any project scripts."""
    normalized = {k: v.replace(b"\r\n", b"\n") for k, v in blobs.items()}
    source, bundle = normalized[_PANEL_SOURCE], normalized[_PANEL_BUNDLE]
    expected = {
        "inputs": {"src/panel.html": sha256(source).hexdigest(), **inputs},
        "output": sha256(bundle).hexdigest(),
    }
    if normalized[_PANEL_RECEIPT] != (json.dumps(expected, indent=2) + "\n").encode():
        return None
    styles, fixed = [], []
    for page in (source, bundle):
        if page.count(b"<style>") != 1 or page.count(b"</style>") != 1:
            return None
        before, _, body = page.partition(b"<style>")
        style, end, after = body.partition(b"</style>")
        parser = _PanelStyle()
        try:
            parser.feed(page.decode())
            parser.close()
        except (ValueError, AssertionError):
            return None
        if not end or b"<" in style or parser.css != style:
            return None
        styles.append(style)
        fixed.append((before, after))
    return (fixed, styles[0].split(b"\n")) if styles[0] == styles[1] else None


def _panel_selectors_only(old, new):
    """Only narrowing existing hover styles for pressed/selected controls is covered."""
    if not old or not new or old[0] != new[0] or len(old[1]) != len(new[1]):
        return False
    changed = False
    for left, right in zip(old[1], new[1], strict=True):
        if left == right:
            continue
        match = re.fullmatch(
            rb'(\s*button:hover:not\(:disabled),\s*\[aria-(?:pressed|selected)="true"\]'
            rb"(\)\s*\{\s*(?:background(?:-color)?|color)\s*:[^{};]+;?\s*\}\s*)",
            right,
        )
        if not match or left != match[1] + match[2]:
            return False
        changed = True
    return changed


def _panel_coverage(row):
    policy = row.get("file_policy") or {}
    coverage = (row.get("text_integrity") or {}).get("coverage", {})
    if (
        policy.get("state") != "OBSERVED"
        or policy.get("gaps") != 0
        or policy.get("leads") != []
    ):
        return False
    return all(
        coverage.get(k) == dict(matched=n, checked=n, failed=0)
        and _document_fully_checked(row, n, k)
        for k, n in (("html", 2), ("json", 1))
    )


def _checked_panel(paths, row, scope, compiler):
    candidates = [p for p in paths if Path(p).suffix.lower() in {".html", ".json"}]
    if (
        not scope
        or sorted(candidates) != sorted(_PANEL_FILES)
        or not _panel_coverage(row)
    ):
        return False
    try:
        blobs = _panel_blobs(*compiler, scope)
    except git._BatchCommandUnavailable:
        return False
    if not blobs:
        return False
    current = {k: blobs[k] for k in candidates}
    files = {name: sha256(raw).hexdigest() for name, raw in current.items()}
    expected = [
        (f.get("path"), f.get("handling"), f.get("sha256"))
        for f in row["file_policy"].get("files", [])
        if f.get("handling") in {"html", "json"}
    ]
    if len(expected) != 3 or any(
        (n, Path(n).suffix[1:], files[n]) not in expected for n in candidates
    ):
        return False
    captured = {item["path"]: item["sha256"] for item in scope["captured"]}
    if any(captured.get(n) != files[n] for n in candidates):
        raise ValueError("Staged panel content changed.")
    prior = {k: blobs["prior/" + k] for k in candidates}
    pins = {
        k: sha256(blobs[_PANEL_ROOT + k].replace(b"\r\n", b"\n")).hexdigest()
        for k in _PANEL_INPUTS
    }
    if not _panel_selectors_only(
        _panel_styles(prior, pins), _panel_styles(current, pins)
    ):
        return False
    row["document_checks"] = {
        "files": files,
        "prior_files": {name: sha256(blob).hexdigest() for name, blob in prior.items()},
        "build_inputs": {
            "src/panel.html": sha256(
                current[_PANEL_SOURCE].replace(b"\r\n", b"\n")
            ).hexdigest(),
            **pins,
        },
        "checks": ["text_integrity", "html", "panel_sha256", "hover_exclusion_only"],
        "executed": False,
    }
    return True


def _review_source_oid(compiler, name):
    if not re.fullmatch(r"(?:[\w.-]+/)*[\w.-]+\.py", name) or ".." in Path(name).parts:
        raise ValueError("Unsupported review target")
    data = git._check_git(
        *compiler, "--literal-pathspecs", "ls-files", "--stage", "-z", "--", name
    )
    meta, _, path = data.partition(b"\t")
    if path != name.encode() + b"\0" or not re.fullmatch(
        rb"100(?:644|755) [0-9a-f]{40,64} 0", meta
    ):
        raise ValueError("Review target must be a single regular index file")
    return meta.split()[1].decode("ascii")


def _staged_review_checks(raw, compiler, review):
    """Evaluate the same bounded policy against index blobs without importing project code."""
    objects, cache = {}, {}

    def read(name):
        oid = objects[name] = _review_source_oid(compiler, name)
        size = int(git._check_git(*compiler, "cat-file", "-s", oid))
        if not 0 < size <= review.MAX_BYTES:
            raise ValueError("Unsupported review target size")
        data = git._check_git(*compiler, "cat-file", "blob", oid)
        if len(data) != size:
            raise ValueError("Incomplete review target")
        return data, {"path": name, "sha256": sha256(data).hexdigest()}

    if len(raw) > review.MAX_BYTES:
        return {}
    policy = json.loads(raw, object_pairs_hook=_distinct_fields)
    patterns, guards = review._prepare(read, policy, cache)
    results = review._run(patterns, guards, "all")
    if (
        not patterns
        or not guards
        or any(r["state"] != "no_structural_findings" for r in results)
    ):
        return {}
    if any(_review_source_oid(compiler, k) != v for k, v in objects.items()):
        return {}
    return {name: binding["sha256"] for name, (_, binding) in cache.items()}


def _checked_review_policy(name, row, scope, compiler, capture, *, review):
    policy = row.get("file_policy") or {}
    if (
        not scope
        or policy.get("state") != "OBSERVED"
        or not _document_fully_checked(row, 1, "json")
    ):
        return False
    raw = capture(*compiler, [name], scope, None, "review policy")[name]
    digest = sha256(raw).hexdigest()
    pins = [
        (f.get("path"), f.get("sha256"))
        for f in policy.get("files", [])
        if f.get("handling") == "json"
    ]
    if pins != [(name, digest)]:
        return False
    try:
        sources = _staged_review_checks(raw, compiler, review)
    except (ValueError, SyntaxError, RecursionError):
        return False
    if (
        not sources
        or raw != capture(*compiler, [name], scope, None, "review policy")[name]
    ):
        return False
    row["review_policy_checks"] = {
        "files": {name: digest},
        "sources": sources,
        "checks": ["json", "patterns", "guard-paths"],
        "executed": False,
    }
    row["document_checks"] = row["review_policy_checks"]
    return True
