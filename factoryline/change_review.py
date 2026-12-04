"""Deterministic, analysis-only change review over existing Factory evidence."""

from __future__ import annotations


from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any

from .attribution import requirement_coverage
from .graph_ops import graph_ops_impact
from .proof import git_changed_paths, risk_for_paths
from .review_audits import ReviewAuditError, audit_code
from .revenueforge import AUTHORITY as _CR_RECEIPT_AUTHORITY, RevenueForgeError
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha
from . import atomic_text as _atomic_text
from . import CodedError


CHANGE_REVIEW_SCHEMA = "factory.change_review.v1"
REPOSITORY_SCOPE_SCHEMA = "factory.repository_scope.v1"
REPOSITORY_SCOPE_REVIEW_SCHEMA = "factory.repository_scope_review.v1"
REPOSITORY_SCOPE_DECISION_SCHEMA = "factory.repository_scope_decision.v1"
REPOSITORY_SCOPE_DECISION_PATH = ".factory/repository-scope-decisions.json"
# The PR delivery workflow analyzes release-sized source, docs, and media changes
# in one exact packet. Keep a firm cap so review rendering remains bounded, while
# accepting broad repository cleanup and multi-surface releases without silently
# dropping paths.
MAX_CHANGED_PATHS = 500
AUTHORITY = {
    "execution": False,
    "approval": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


class ChangeReviewError(CodedError):
    """A rejected local change-review input."""


class RepositoryScopeError(CodedError):
    """A malformed scope policy or unavailable changed-path source."""


def _scope_policy_path(value: object) -> str:
    if not isinstance(value, str):
        raise RepositoryScopeError("SCOPE_PATH_INVALID", "changed path must be text")
    path = value.replace("\\", "/").strip().removeprefix("./")
    if (
        not path
        or path.startswith("/")
        or re.match(r"^[A-Za-z]:/", path)
        or any(part in {"", ".", ".."} for part in path.split("/"))
    ):
        raise RepositoryScopeError(
            "SCOPE_PATH_INVALID", "changed paths must be safe workspace-relative paths"
        )
    return path


def _scope_segment(value: object) -> str:
    if not isinstance(value, str) or not value.strip() or "/" in value or "\\" in value:
        raise RepositoryScopeError(
            "SCOPE_POLICY_INVALID", "blocked_path_segments must contain path segments"
        )
    segment = _normalize_scope_name(value)
    if not segment or segment in {".", ".."}:
        raise RepositoryScopeError(
            "SCOPE_POLICY_INVALID", "blocked path segment is invalid"
        )
    return segment


def _normalize_scope_name(value: str) -> str:
    """Normalize separators, including camel-case product names in filenames."""
    split_words = re.sub(r"([A-Z])([A-Z][a-z])", r"\1-\2", value)
    split_words = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", split_words)
    return re.sub(r"[^a-z0-9]+", "-", split_words.casefold()).strip("-")


def _validate_scope_policy(value: object) -> dict[str, Any]:
    if (
        not isinstance(value, dict)
        or set(value)
        != {"schema", "allowed_top_level_directories", "blocked_path_segments"}
        or value.get("schema") != REPOSITORY_SCOPE_SCHEMA
        or not isinstance(value.get("allowed_top_level_directories"), list)
        or not isinstance(value.get("blocked_path_segments"), list)
    ):
        raise RepositoryScopeError(
            "SCOPE_POLICY_INVALID",
            f"policy must contain schema {REPOSITORY_SCOPE_SCHEMA}, allowed_top_level_directories, and blocked_path_segments",
        )
    allowed = [_scope_segment(item) for item in value["allowed_top_level_directories"]]
    if len(allowed) != len(set(allowed)):
        raise RepositoryScopeError(
            "SCOPE_POLICY_INVALID", "allowed_top_level_directories must be unique"
        )
    segments = [_scope_segment(item) for item in value["blocked_path_segments"]]
    if len(segments) != len(set(segments)):
        raise RepositoryScopeError(
            "SCOPE_POLICY_INVALID", "blocked_path_segments must be unique"
        )
    return {
        "schema": REPOSITORY_SCOPE_SCHEMA,
        "allowed_top_level_directories": allowed,
        "blocked_path_segments": segments,
    }


def _read_scope_decisions(root: Path, ref: str | None) -> dict[str, Any]:
    """Read candidate evidence records; records never override the trusted policy."""
    try:
        if ref:
            result = subprocess.run(
                ["git", "show", f"{ref}:{REPOSITORY_SCOPE_DECISION_PATH}"],
                cwd=root,
                check=True,
                capture_output=True,
                text=True,
            )
            raw = result.stdout
        else:
            raw = (root / REPOSITORY_SCOPE_DECISION_PATH).read_text(encoding="utf-8")
        record = json.loads(raw)
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        raise RepositoryScopeError(
            "SCOPE_DECISION_UNAVAILABLE",
            "scope decision record is unavailable or invalid",
        ) from exc
    if (
        not isinstance(record, dict)
        or set(record) != {"schema", "decisions"}
        or record.get("schema") != REPOSITORY_SCOPE_DECISION_SCHEMA
        or not isinstance(record.get("decisions"), list)
    ):
        raise RepositoryScopeError(
            "SCOPE_DECISION_INVALID", "scope decision record has an invalid schema"
        )
    seen: set[str] = set()
    for decision in record["decisions"]:
        if not isinstance(decision, dict) or set(decision) != {
            "top_level_directory",
            "rationale",
            "evidence",
        }:
            raise RepositoryScopeError(
                "SCOPE_DECISION_INVALID",
                "each scope decision must name a directory, rationale, and evidence",
            )
        directory = _scope_segment(decision["top_level_directory"])
        rationale, evidence = decision["rationale"], decision["evidence"]
        if (
            directory in seen
            or not isinstance(rationale, str)
            or not rationale.strip()
            or not isinstance(evidence, list)
            or not evidence
            or any(not isinstance(item, str) or not item.strip() for item in evidence)
        ):
            raise RepositoryScopeError(
                "SCOPE_DECISION_INVALID",
                "scope decisions require unique directories, a rationale, and non-empty evidence references",
            )
        seen.add(directory)
    return record


def _read_scope_policy(
    root: Path, policy_path: str, policy_ref: str | None
) -> dict[str, Any]:
    relative = _scope_policy_path(policy_path)
    if policy_ref:
        if policy_ref.startswith("-") or any(char in policy_ref for char in "\r\n\0"):
            raise RepositoryScopeError("SCOPE_POLICY_INVALID", "policy ref is invalid")
        try:
            result = subprocess.run(
                ["git", "show", f"{policy_ref}:{relative}"],
                cwd=root,
                check=True,
                capture_output=True,
                text=True,
            )
        except (OSError, subprocess.CalledProcessError) as exc:
            raise RepositoryScopeError(
                "SCOPE_POLICY_UNAVAILABLE",
                f"cannot read {relative} from trusted policy ref {policy_ref}",
            ) from exc
        raw = result.stdout
    else:
        candidate = (root / relative).resolve()
        if not candidate.is_relative_to(root):
            raise RepositoryScopeError(
                "SCOPE_POLICY_INVALID", "policy path must remain inside the repository"
            )
        try:
            raw = candidate.read_text(encoding="utf-8")
        except OSError as exc:
            raise RepositoryScopeError(
                "SCOPE_POLICY_UNAVAILABLE", f"cannot read scope policy: {exc}"
            ) from exc
    try:
        value = json.loads(raw)
        if (
            policy_ref
            and isinstance(value, dict)
            and set(value) == {"schema", "blocked_path_segments"}
        ):
            value["allowed_top_level_directories"] = _trusted_tree_directories(
                root, policy_ref
            )
        return _validate_scope_policy(value)
    except json.JSONDecodeError as exc:
        raise RepositoryScopeError(
            "SCOPE_POLICY_INVALID", "scope policy is not valid JSON"
        ) from exc


def _trusted_tree_directories(root: Path, ref: str) -> list[str]:
    """Derive legacy allowlists only from directories in the trusted base tree."""
    directories = subprocess.run(
        ["git", "ls-tree", "-d", "--name-only", "-z", ref],
        cwd=root,
        check=True,
        capture_output=True,
    ).stdout
    return sorted(
        {_scope_segment(os.fsdecode(path)) for path in directories.split(b"\0") if path}
    )


def _git_scope_paths(root: Path, base: str, head: str) -> list[str]:
    _validate_scope_refs(base, head)
    result = _run_scope_diff(root, base, head)
    return _parse_scope_diff(result.stdout)


def _validate_scope_refs(base: str, head: str) -> None:
    for name, value in (("base", base), ("head", head)):
        if (
            not value
            or value.startswith("-")
            or any(char in value for char in "\r\n\0")
        ):
            raise RepositoryScopeError(
                f"SCOPE_{name.upper()}_INVALID", f"{name} ref is invalid"
            )


def _run_scope_diff(root: Path, base: str, head: str) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            [
                "git",
                "diff",
                "--name-status",
                "-z",
                "--find-renames",
                "--find-copies-harder",
                base,
                head,
            ],
            cwd=root,
            check=True,
            capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RepositoryScopeError(
            "SCOPE_DIFF_UNAVAILABLE", f"cannot compare changes with {base}"
        ) from exc


def _parse_scope_diff(output: bytes) -> list[str]:
    try:
        fields = output.decode("utf-8", errors="strict").split("\0")
    except UnicodeDecodeError as exc:
        raise RepositoryScopeError(
            "SCOPE_DIFF_INVALID", "Git returned a path that is not valid UTF-8"
        ) from exc
    paths: list[str] = []
    index = 0
    while index < len(fields) and fields[index]:
        status = fields[index]
        index += 1
        if status.startswith(("R", "C")):
            if index + 1 >= len(fields):
                raise RepositoryScopeError(
                    "SCOPE_DIFF_INVALID", "Git returned a truncated rename record"
                )
            source_path = fields[index]
            index += 1
            path = fields[index]
            index += 1
            paths.append(source_path)
        else:
            if index >= len(fields):
                raise RepositoryScopeError(
                    "SCOPE_DIFF_INVALID", "Git returned a truncated path record"
                )
            path = fields[index]
            index += 1
            if status.startswith("D"):
                continue
        if status.startswith(("A", "M", "R", "C", "T")):
            paths.append(path)
    return paths


def _matches_scope_segment(path: str, blocked: set[str]) -> str | None:
    segments = path.split("/")
    if segments and "products" in blocked:
        root = _normalize_scope_name(segments[0])
        if root == "products":
            return "products"
    for segment in segments:
        normalized = _normalize_scope_name(segment)
        compact = normalized.replace("-", "")
        tokens = normalized.split("-")
        for candidate in sorted(blocked, key=lambda value: (-len(value), value)):
            if candidate == "products":
                continue
            if candidate.replace("-", "") in compact:
                return candidate
            blocked_tokens = candidate.split("-")
            if any(
                tokens[index : index + len(blocked_tokens)] == blocked_tokens
                for index in range(len(tokens) - len(blocked_tokens) + 1)
            ):
                return candidate
    return None


def _scope_blocked_paths(
    paths: list[str], policy: dict[str, Any]
) -> list[dict[str, str]]:
    blocked = set(policy["blocked_path_segments"])
    allowed = set(policy["allowed_top_level_directories"])
    findings = []
    for path in paths:
        match = _matches_scope_segment(path, blocked)
        if match is None and "/" in path:
            top = _normalize_scope_name(path.split("/", 1)[0])
            if top not in allowed:
                match = f"unapproved-top-level:{top}"
        if match is not None:
            findings.append({"path": path, "matched_segment": match})
    return findings


def _scope_decision_status(
    workspace: Path,
    policy_path: str,
    base: str | None,
    policy_ref: str | None,
    head: str | None,
) -> str:
    if base is None or policy_ref is None:
        return "not_applicable"
    baseline = _read_scope_policy(workspace, policy_path, base)
    candidate = _read_scope_policy(workspace, policy_path, head or "HEAD")
    additions = set(candidate["allowed_top_level_directories"]) - set(
        baseline["allowed_top_level_directories"]
    )
    if not additions:
        return "not_applicable"
    record = _read_scope_decisions(workspace, head or "HEAD")
    recorded = {item["top_level_directory"] for item in record["decisions"]}
    missing = sorted(additions - recorded)
    if missing:
        raise RepositoryScopeError(
            "SCOPE_DECISION_MISSING",
            f"new allowed directories lack evidence decisions: {', '.join(missing)}",
        )
    return "evidence_recorded_pending_trusted_merge"


def check_repository_scope(
    root: Path,
    *,
    policy_path: str = ".factory/repository-scope.json",
    policy_ref: str | None = None,
    base: str | None = None,
    head: str | None = None,
    changed_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Compare added or modified paths against a repository's trusted path policy."""
    workspace = Path(root).resolve()
    if changed_paths is None:
        if base is None:
            raise RepositoryScopeError(
                "SCOPE_DIFF_UNAVAILABLE", "provide changed paths or a base ref"
            )
        raw_paths = _git_scope_paths(workspace, base, head or "HEAD")
    else:
        raw_paths = changed_paths
    paths = sorted({_scope_policy_path(path) for path in raw_paths})
    policy = _read_scope_policy(workspace, policy_path, policy_ref)
    allowed_directories = set(policy["allowed_top_level_directories"])
    blocked_paths = _scope_blocked_paths(paths, policy)
    decision_status = _scope_decision_status(
        workspace, policy_path, base, policy_ref, head
    )
    state = "blocked" if blocked_paths else "clear"
    return {
        "schema": REPOSITORY_SCOPE_REVIEW_SCHEMA,
        "marker": "REPOSITORY_SCOPE_BLOCKED"
        if blocked_paths
        else "REPOSITORY_SCOPE_CLEAR",
        "state": state,
        "base": base,
        "head": head or ("HEAD" if base is not None else None),
        "policy_path": policy_path.replace("\\", "/"),
        "policy_ref": policy_ref,
        "policy_sha256": _sha(policy).lower(),
        "allowed_top_level_directories": sorted(allowed_directories),
        "scope_decisions": decision_status,
        "changed_paths": paths,
        "blocked_paths": blocked_paths,
        "next_action": (
            {
                "action": "remove_or_rehome_unrelated_product_files",
                "paths": [item["path"] for item in blocked_paths],
                "reason": "These paths match a product boundary reserved by the trusted repository policy.",
            }
            if blocked_paths
            else {
                "action": "continue_review",
                "reason": "No changed path matched a reserved product boundary.",
            }
        ),
        "authority": {
            "execution": False,
            "approval": False,
            "merge": False,
            "publication": False,
            "deployment": False,
            "credential": False,
        },
        "scope_limits": [
            "This check classifies paths only; it cannot determine semantic relevance from file contents.",
            "Deletions are allowed so a change can remove files outside the repository's product boundary.",
            "Trusted enforcement requires the checker and policy to come from the protected base revision.",
        ],
    }


def _changed_path(value: str) -> str:
    path = str(value).replace("\\", "/").strip()
    path = path.removeprefix("./")
    if (
        not path
        or path.startswith("/")
        or re.match(r"^[A-Za-z]:/", path)
        or any(part == ".." for part in path.split("/"))
    ):
        raise ChangeReviewError(
            "CHANGED_PATH_INVALID",
            "changed paths must be non-empty workspace-relative paths without parent traversal",
        )
    return path.rstrip("/")


def _resolve_changed_paths(
    root: Path, base: str, changed: list[str] | None
) -> tuple[str, list[str]]:
    if changed:
        source = "explicit"
        raw_paths = changed
    else:
        source = "git"
        try:
            raw_paths = git_changed_paths(root, base)
        except RuntimeError as exc:
            raise ChangeReviewError("DIFF_BASE_UNAVAILABLE", str(exc)) from exc
    normalized = sorted({_changed_path(value) for value in raw_paths})
    if not normalized:
        raise ChangeReviewError("NO_CHANGED_PATHS", "no changed paths were found")
    if len(normalized) > MAX_CHANGED_PATHS:
        raise ChangeReviewError(
            "CHANGED_PATH_LIMIT",
            f"at most {MAX_CHANGED_PATHS} changed paths are supported",
        )
    return source, normalized


def _finding(kind: str, severity: str, message: str, **facts: Any) -> dict[str, Any]:
    return {"kind": kind, "severity": severity, "message": message, "facts": facts}


def _findings(
    impact: dict[str, Any], coverage: dict[str, Any], risk: dict[str, Any]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    unmatched = list(impact["unmatched_changed_paths"])
    if unmatched:
        path = unmatched[0]
        finding = _finding(
            "unmatched_changed_path",
            "blocking",
            "This changed path has no explicit Graph Ops proof-input edge.",
            path=path,
        )
        findings.append(finding)
        return findings, {
            "action": "bind_changed_path_to_proof",
            "reason": finding["message"],
            "path": path,
        }

    for proof in impact["rerun_proofs"]:
        findings.append(
            _finding(
                "stale_proof",
                "required",
                "A declared proof input changed after the proof was recorded.",
                proof_id=proof["proof_id"],
                gates=proof["gates"],
            )
        )
    if findings:
        first = findings[0]
        return findings, {
            "action": "rerun_stale_proof",
            "reason": first["message"],
            "proof_id": first["facts"]["proof_id"],
        }

    if not coverage["ok"]:
        uncovered = list(coverage["uncovered"])
        finding = _finding(
            "coverage_incomplete",
            "required",
            "Requirement coverage is absent or incomplete; the review keeps that gap explicit.",
            uncovered=uncovered,
        )
        findings.append(finding)
        return findings, {
            "action": "complete_requirement_coverage",
            "reason": finding["message"],
            "requirements": uncovered,
        }

    stages = list(risk["rerun_stages"])
    if stages:
        finding = _finding(
            "policy_rerun_plan",
            "review",
            "Existing risk-diff policy recommends a plan-only validation sequence.",
            stages=stages,
        )
        findings.append(finding)
        return findings, {
            "action": "review_rerun_plan",
            "reason": finding["message"],
            "stage": stages[0],
        }

    finding = _finding(
        "ready_for_human_review",
        "info",
        "No declared proof, coverage, or policy gap was found.",
    )
    findings.append(finding)
    return findings, {"action": "review_packet", "reason": finding["message"]}


def _unproven_claims(impact: dict[str, Any], coverage: dict[str, Any]) -> list[str]:
    claims: list[str] = []
    for path in impact["unmatched_changed_paths"]:
        claims.append(f"No explicit proof-input edge is declared for `{path}`.")
    for proof in impact["rerun_proofs"]:
        claims.append(f"Proof `{proof['label']}` is stale and has not been rerun.")
    if not coverage["ok"]:
        for requirement in coverage["uncovered"]:
            claims.append(f"Requirement coverage is unproven for `{requirement}`.")
    for error in impact["source_errors"]:
        claims.append(
            f"Graph source `{error['source']}` is unavailable: `{error['code']}`."
        )
    return claims or [
        "No release, quality, or productivity outcome is claimed by this analysis-only review."
    ]


def _repository_scope_review(
    workspace: Path, changed_paths: list[str]
) -> dict[str, Any]:
    policy = workspace / ".factory" / "repository-scope.json"
    try:
        return check_repository_scope(workspace, changed_paths=changed_paths)
    except RepositoryScopeError as exc:
        if (
            exc.code == "SCOPE_POLICY_UNAVAILABLE"
            and not policy.exists()
            and not policy.is_symlink()
        ):
            return {
                "schema": "factory.repository_scope_review.v1",
                "state": "not_configured",
                "policy_path": ".factory/repository-scope.json",
                "blocked_paths": [],
            }
        return {
            "schema": "factory.repository_scope_review.error.v1",
            "state": "unavailable",
            "policy_path": ".factory/repository-scope.json",
            "error": {"code": exc.code, "message": str(exc)},
            "blocked_paths": [],
        }


def _apply_repository_scope_finding(
    scope: dict[str, Any], findings: list[dict[str, Any]], next_action: dict[str, Any]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if scope["state"] == "blocked":
        blocked = scope["blocked_paths"]
        finding = _finding(
            "repository_scope_violation",
            "blocking",
            "Changed paths cross a reserved repository product boundary.",
            paths=[item["path"] for item in blocked],
            matches=blocked,
        )
        return [finding, *findings], {
            "action": "remove_or_rehome_unrelated_product_files",
            "reason": finding["message"],
            "paths": [item["path"] for item in blocked],
        }
    if scope["state"] == "unavailable":
        finding = _finding(
            "repository_scope_unavailable",
            "blocking",
            "The configured repository scope policy could not be verified.",
            error=scope["error"],
        )
        return [finding, *findings], {
            "action": "repair_repository_scope_policy",
            "reason": finding["message"],
            "policy_path": scope["policy_path"],
        }
    return findings, next_action


def _apply_code_audit(
    workspace: Path,
    audit_policy: str | None,
    findings: list[dict[str, Any]],
    next_action: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    policy_path = audit_policy or ".factory/review-audits.json"
    code_audits: dict[str, Any] = {
        "state": "not_configured",
        "unconfigured_tools": ["patterns", "guard-paths"],
    }
    if audit_policy is not None or (workspace / policy_path).exists():
        try:
            code_audits = audit_code(workspace, policy_path)
        except ReviewAuditError as exc:
            raise ChangeReviewError(exc.code, str(exc)) from exc
        for item in code_audits["findings"]:
            findings.append(
                _finding(item["code"], "review", item["message"], audit=item)
            )
        if code_audits["state"] == "incomplete":
            findings.append(
                _finding(
                    "code_audit_incomplete",
                    "review",
                    "Code audit coverage has unresolved analysis gaps.",
                )
            )
    if (
        code_audits["state"] != "no_structural_findings"
        and next_action["action"] == "review_packet"
    ):
        findings = [
            finding
            for finding in findings
            if finding["kind"] != "ready_for_human_review"
        ]
        next_action = {
            "action": "review_code_audit",
            "reason": "Resolve pattern, guard-path or analysis-gap findings.",
        }
    return code_audits, findings, next_action


def _mermaid_label(value: object) -> str:
    text = re.sub(r"[^A-Za-z0-9._/: -]+", "?", str(value)).strip()
    return (text or "unknown")[:96]


def _review_mermaid(
    changed_paths: list[str], impact: dict[str, Any], findings: list[dict[str, Any]]
) -> str:
    lines = ["flowchart LR", '  REVIEW["Diff-to-Proof Review"]']
    for index, path in enumerate(changed_paths, 1):
        node = f"C{index}"
        lines.append(f'  {node}["Changed: {_mermaid_label(path)}"]')
        lines.append(f"  {node} --> REVIEW")
    for index, proof in enumerate(impact["rerun_proofs"], 1):
        node = f"P{index}"
        lines.append(f'  {node}["Rerun: {_mermaid_label(proof["label"])}"]')
        lines.append(f"  REVIEW --> {node}")
    for index, path in enumerate(impact["unmatched_changed_paths"], 1):
        node = f"U{index}"
        lines.append(f'  {node}["Unmatched: {_mermaid_label(path)}"]')
        lines.append(f"  REVIEW --> {node}")
    for index, finding in enumerate(findings, 1):
        node = f"F{index}"
        lines.append(f'  {node}["{_mermaid_label(finding["kind"])}"]')
        lines.append(f"  REVIEW --> {node}")
    return "\n".join(lines) + "\n"


def _review_markdown(review: dict[str, Any]) -> str:
    changed = "\n".join(f"- `{path}`" for path in review["changed_paths"])
    findings = "\n".join(
        f"- **{item['severity']}** `{item['kind']}` — {item['message']}"
        for item in review["findings"]
    )
    stages = review["risk"]["rerun_stages"]
    stage_lines = (
        "\n".join(
            f"- `{item['module']}:{item['stage']}` — {'; '.join(item['reasons'])}"
            for item in stages
        )
        or "- No policy rerun stage was selected."
    )
    claims = "\n".join(f"- {claim}" for claim in review["unproven_claims"])
    return "\n".join(
        [
            "# Diff-to-Proof Review",
            "",
            f"Review SHA-256: `{review['review_sha256']}`",
            "",
            "## Changed paths",
            "",
            changed,
            "",
            "## Fact-derived next action",
            "",
            f"- `{review['next_action']['action']}` — {review['next_action']['reason']}",
            "",
            "## Findings",
            "",
            findings,
            "",
            "## Plan-only rerun stages",
            "",
            stage_lines,
            "",
            "## Unproven claims",
            "",
            claims,
            "",
            "## Authority boundary",
            "",
            "Analysis only. No command was executed. This review cannot merge, publish, deploy, sign, send messages, access credentials, or grant connectors.",
            "",
        ]
    )


def review_change(
    root: Path,
    base: str = "main",
    changed: list[str] | None = None,
    audit_policy: str | None = None,
) -> dict:
    """Compile a deterministic change review without executing a gate or writing files."""
    workspace = Path(root).resolve()
    input_source, changed_paths = _resolve_changed_paths(workspace, base, changed)
    impact = graph_ops_impact(workspace, changed_paths)
    coverage = requirement_coverage(workspace)
    risk = risk_for_paths(changed_paths)
    findings, next_action = _findings(impact, coverage, risk)
    repository_scope = _repository_scope_review(workspace, changed_paths)
    findings, next_action = _apply_repository_scope_finding(
        repository_scope, findings, next_action
    )
    code_audits, findings, next_action = _apply_code_audit(
        workspace, audit_policy, findings, next_action
    )
    scope_claims = [
        f"Repository scope policy blocks `{item['path']}` (reserved segment `{item['matched_segment']}`)."
        for item in repository_scope["blocked_paths"]
    ]
    if repository_scope["state"] == "unavailable":
        scope_claims.append(
            "Repository scope policy is configured but could not be verified."
        )
    core = {
        "schema": CHANGE_REVIEW_SCHEMA,
        "markers": [
            "DIFF_TO_PROOF_REVIEW_V1",
            "DIFF_TO_PROOF_INPUTS_EXACT",
            "DIFF_TO_PROOF_GRAPH_IMPACT_EXACT",
            "DIFF_TO_PROOF_COVERAGE_GAPS_EXPLICIT",
            "DIFF_TO_PROOF_RERUN_PLAN_EXACT",
            "DIFF_TO_PROOF_MERMAID_EXPORTED",
            "DIFF_TO_PROOF_ARTIFACTS_OPTIONAL",
            "DIFF_TO_PROOF_NO_EXECUTION",
        ]
        + (
            ["DIFF_TO_PROOF_UNMATCHED_PRIORITY"]
            if impact["unmatched_changed_paths"]
            else []
        )
        + (
            ["DIFF_TO_PROOF_REPOSITORY_SCOPE_ENFORCED"]
            if repository_scope["state"] != "not_configured"
            else []
        ),
        "root": str(workspace),
        "base": base,
        "input_source": input_source,
        "changed_paths": changed_paths,
        "impact": impact,
        "coverage": coverage,
        "risk": risk,
        "code_audits": code_audits,
        "repository_scope": repository_scope,
        "findings": findings,
        "next_action": next_action,
        "unproven_claims": _unproven_claims(impact, coverage)
        + scope_claims
        + [
            f"Pattern and guard-path audit state: {code_audits['state']}; no runtime correctness or release approval is implied."
        ],
        "authority": AUTHORITY,
        "scope_limits": [
            "The review analyzes existing local facts and never executes a gate or replay plan.",
            "Risk recommendations are plan-only and do not prove a test has run.",
            "Missing coverage, unmatched paths, stale proofs, and source errors remain explicit.",
            "Repository product-boundary checks are path-based and run when a workspace scope policy exists.",
        ],
    }
    review_sha256 = _sha(core)
    review = {**core, "review_sha256": review_sha256}
    review["mermaid"] = _review_mermaid(changed_paths, impact, findings)
    review["review_markdown"] = _review_markdown(review)
    return review


def write_review_artifacts(review: dict, out_dir: Path) -> dict:
    """Write optional local review artifacts below an explicit caller-selected directory."""
    if review.get("schema") != CHANGE_REVIEW_SCHEMA or not review.get("review_sha256"):
        raise ChangeReviewError(
            "REVIEW_INVALID", "a valid change-review payload is required"
        )
    destination = Path(out_dir).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    stem = f"change-review-{review['review_sha256'][:12]}"
    payload = {
        key: value
        for key, value in review.items()
        if key not in {"review_markdown", "mermaid", "artifacts"}
    }
    json_path = destination / f"{stem}.json"
    markdown_path = destination / f"{stem}.md"
    mermaid_path = destination / f"{stem}.mmd"
    paths = {"json": json_path, "markdown": markdown_path, "mermaid": mermaid_path}
    digests = {
        "json": _atomic_text(
            json_path,
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        ),
        "markdown": _atomic_text(markdown_path, review["review_markdown"]),
        "mermaid": _atomic_text(mermaid_path, review["mermaid"]),
    }
    return {
        "marker": "DIFF_TO_PROOF_ARTIFACTS_WRITTEN",
        "paths": {name: str(path) for name, path in paths.items()},
        "sha256": digests,
    }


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


def review_specline_diff(root: Path, feature: str, base: str) -> dict:
    """Compare the committed PR delta with the file scope of an approved SpecLine plan."""
    try:
        from specline.gates import require_plan_approval
    except ImportError as error:
        raise ValueError(
            "SpecLine 0.6 or later is required to verify the approved plan bytes"
        ) from error
    from specline.plan_lint import parse_tasks

    root = root.resolve()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", feature):
        raise ValueError("invalid SpecLine feature")
    if not re.fullmatch(r"[a-f0-9]{40}", base):
        raise ValueError("intent base must be a Git commit SHA")
    approval = require_plan_approval(root, feature)
    head = (
        subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            timeout=15,
        )
        .decode("ascii")
        .strip()
    )
    spec, plan = f"specs/{feature}.md", f"plans/{feature}.md"
    for relative in (spec, plan):
        path = root / relative
        if not path.resolve().is_relative_to(root):
            raise ValueError(f"SpecLine input escapes the project: {relative}")
        committed = subprocess.check_output(
            ["git", "show", f"{head}:{relative}"], cwd=root, timeout=15
        )
        if committed.replace(b"\r\n", b"\n") != path.read_bytes().replace(
            b"\r\n", b"\n"
        ):
            raise ValueError(
                f"approved intent input differs from the PR revision: {relative}"
            )
    tasks = parse_tasks(root / plan)
    if not tasks or require_plan_approval(root, feature) != approval:
        raise ValueError(
            "approved SpecLine change scope is missing or changed during review"
        )
    allowed = {
        spec,
        plan,
        *(_changed_path(path) for task in tasks for path in task["files"]),
    }
    raw = subprocess.check_output(
        ["git", "diff", "--name-only", "--no-renames", "-z", f"{base}...{head}", "--"],
        cwd=root,
        timeout=15,
    )
    observed = sorted(path for path in raw.decode("utf-8").split("\0") if path)
    unmatched = sorted(set(observed) - allowed)
    return {
        "schema": "factory.specline-intent-diff.v1",
        "feature": feature,
        "base": base,
        "head": head,
        "ok": not unmatched,
        "approval_seal": approval["seal"],
        "changed_paths": observed,
        "unmatched_changed_paths": unmatched,
        "findings": [
            {"path": path, "reason": "No approved SpecLine task declares this file"}
            for path in unmatched
        ],
        "scope": "file attribution to approved SpecLine tasks",
    }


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
