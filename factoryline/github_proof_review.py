"""Evidence-bound GitHub pull-request review payloads.

This module deliberately has no network or subprocess dependency.  It turns an
already-local Diff-to-Proof Review into a stable GitHub Check/comment payload;
the opt-in workflow is the separate, supervised delivery adapter.
"""

from __future__ import annotations


from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any

from .change_review import AUTHORITY as CHANGE_REVIEW_AUTHORITY
from .change_review import CHANGE_REVIEW_SCHEMA, review_change
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha
from . import atomic_text as _atomic_text
from . import CodedError


GITHUB_PROOF_REVIEW_SCHEMA = "factory.github_proof_review.v1"
_COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")
_REVIEW_CORE_KEYS = frozenset(
    {
        "schema",
        "markers",
        "root",
        "base",
        "input_source",
        "changed_paths",
        "impact",
        "coverage",
        "risk",
        "findings",
        "next_action",
        "unproven_claims",
        "authority",
        "scope_limits",
    }
)
_REVIEW_RENDERED_KEYS = frozenset(
    {"review_sha256", "mermaid", "review_markdown", "artifacts"}
)
_REVIEW_OPTIONAL_CORE_KEYS = frozenset({"code_audits", "repository_scope"})
_PATH_PREFIXES = (
    ("specs/", "contracts"),
    ("requirements/", "contracts"),
    ("tests/", "tests"),
    ("test/", "tests"),
    (".github/", "delivery"),
    ("deploy/", "delivery"),
    ("infra/", "delivery"),
    ("docs/", "docs"),
    ("factoryline/", "implementation"),
    ("src/", "implementation"),
    ("lib/", "implementation"),
    ("app/", "implementation"),
    ("services/", "implementation"),
    ("editors/", "implementation"),
    ("packages/", "implementation"),
    ("scripts/", "implementation"),
)
AUTHORITY = {
    "execution": False,
    "approval": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
    "source_write": False,
    "test_execution": False,
    "repair": False,
}


class GitHubProofReviewError(CodedError):
    """A rejected GitHub Proof Review input."""


def _reject(message: str) -> None:
    raise GitHubProofReviewError("GITHUB_PROOF_REVIEW_INPUT_INVALID", message)


def _valid_review_paths_and_markers(review: dict[str, Any]) -> bool:
    return not (
        not isinstance(review["markers"], list)
        or not all(isinstance(marker, str) for marker in review["markers"])
        or "DIFF_TO_PROOF_REVIEW_V1" not in review["markers"]
        or not all(
            isinstance(review[key], str)
            for key in ("root", "base", "input_source", "mermaid", "review_markdown")
        )
        or not isinstance(review["changed_paths"], list)
        or not all(isinstance(path, str) and path for path in review["changed_paths"])
    )


def _valid_review_findings(review: dict[str, Any]) -> bool:
    return isinstance(review["findings"], list) and not any(
        not isinstance(finding, dict)
        or not all(
            isinstance(finding.get(key), str) for key in ("kind", "severity", "message")
        )
        for finding in review["findings"]
    )


def _valid_review_analysis(review: dict[str, Any]) -> bool:
    return (
        all(
            isinstance(review[key], dict)
            for key in ("impact", "coverage", "risk", "next_action")
        )
        and all(
            isinstance(review["next_action"].get(key), str)
            for key in ("action", "reason")
        )
        and _valid_review_findings(review)
    )


def _valid_review_claims_and_limits(review: dict[str, Any]) -> bool:
    return (
        isinstance(review["unproven_claims"], list)
        and all(isinstance(claim, str) for claim in review["unproven_claims"])
        and review["authority"] == CHANGE_REVIEW_AUTHORITY
        and isinstance(review["scope_limits"], list)
        and all(isinstance(limit, str) for limit in review["scope_limits"])
    )


def _valid_code_audit_binding(binding: object) -> bool:
    return (
        isinstance(binding, dict)
        and set(binding) == {"path", "sha256", "bytes"}
        and isinstance(binding["path"], str)
        and bool(binding["path"])
        and isinstance(binding["sha256"], str)
        and len(binding["sha256"]) == 64
        and all(char in "0123456789abcdef" for char in binding["sha256"])
        and isinstance(binding["bytes"], int)
        and 0 < binding["bytes"] <= 1_000_000
    )


def _audit_record(value: object) -> dict[str, Any]:
    if (
        not isinstance(value, dict)
        or value.get("schema") != "factory.code-review-audits.v1"
    ):
        _reject("the code-audit lane has an invalid schema")
    return value


def _validate_audit_header(value: dict[str, Any]) -> set[str]:
    expected_keys = {
        "schema",
        "tool",
        "state",
        "policy",
        "sources",
        "results",
        "findings",
        "unconfigured_tools",
        "governance",
        "authority",
        "limits",
        "audit_sha256",
    }
    if set(value) != expected_keys:
        _reject("the code-audit lane is incomplete or contains unsupported fields")
    if value.get("authority") != {
        "execution": False,
        "approval": False,
        "publication": False,
        "deployment": False,
    }:
        _reject("the code-audit lane cannot grant authority")
    if (
        value.get("tool") not in {"all", "patterns", "guard-paths"}
        or value.get("governance") != "human_controlled"
    ):
        _reject("the code-audit lane has an invalid tool or governance boundary")
    states = {"incomplete", "findings", "no_structural_findings"}
    if not isinstance(value.get("state"), str) or value["state"] not in states:
        _reject("the code-audit lane has an invalid state")
    return states


def _validate_audit_sources(value: object) -> list[dict[str, Any]]:
    if (
        not isinstance(value, list)
        or not 1 <= len(value) <= 64
        or not all(_valid_code_audit_binding(item) for item in value)
    ):
        _reject("the code-audit source bindings are invalid")
    if len({item["path"] for item in value}) != len(value):
        _reject("the code-audit source bindings must be unique")
    return value


def _valid_audit_result(result: object, states: set[str]) -> bool:
    return not (
        not isinstance(result, dict)
        or not isinstance(result.get("rule_id"), str)
        or not result["rule_id"]
        or result.get("tool") not in {"patterns", "guard-paths"}
        or result.get("state") not in states
        or not isinstance(result.get("findings"), list)
    )


def _validate_audit_results(value: object, states: set[str]) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value or len(value) > 128:
        _reject("the code-audit results are missing or exceed the bound")
    for result in value:
        if not _valid_audit_result(result, states):
            _reject("the code-audit result shape is invalid")
    return value


def _validate_audit_findings(
    value: object, results: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        _reject("the code-audit findings are invalid")
    flattened = [item for result in results for item in result["findings"]]
    if value != flattened:
        _reject("the code-audit finding summary does not match inspected results")
    return value


def _validate_unconfigured_tools(value: object) -> list[str]:
    if not isinstance(value, list) or any(
        item not in {"patterns", "guard-paths"} for item in value
    ):
        _reject("the code-audit unconfigured-tool summary is invalid")
    return value


def _validate_audit_limits(value: object) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(item, str) and item for item in value)
    ):
        _reject("the code-audit scope limits are invalid")
    return value


def _derived_audit_state(
    missing_tools: list[str],
    results: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> str:
    return (
        "incomplete"
        if missing_tools or any(result["state"] == "incomplete" for result in results)
        else "findings"
        if findings
        else "no_structural_findings"
    )


def _validate_audit_state(value: dict[str, Any], derived_state: str) -> None:
    if value["state"] != derived_state:
        _reject("the code-audit state contradicts its inspected evidence")


def _validate_audit_digest(value: dict[str, Any]) -> None:
    core = {key: item for key, item in value.items() if key != "audit_sha256"}
    if (
        value.get("audit_sha256")
        != sha256(json.dumps(core, sort_keys=True).encode()).hexdigest()
    ):
        _reject("the code-audit SHA-256 does not match its facts")


def _valid_repository_scope(value: object, changed_paths: list[str]) -> bool:
    if not isinstance(value, dict) or value.get("state") not in {
        "not_configured",
        "clear",
        "blocked",
        "unavailable",
    }:
        return False
    state = value["state"]
    if state == "not_configured":
        return (
            value.get("schema") == "factory.repository_scope_review.v1"
            and value.get("policy_path") == ".factory/repository-scope.json"
            and value.get("blocked_paths") == []
        )
    if state == "unavailable":
        error = value.get("error")
        return (
            value.get("schema") == "factory.repository_scope_review.error.v1"
            and value.get("policy_path") == ".factory/repository-scope.json"
            and isinstance(error, dict)
            and all(isinstance(error.get(key), str) for key in ("code", "message"))
            and value.get("blocked_paths") == []
        )
    blocked = value.get("blocked_paths")
    matches_valid = isinstance(blocked, list) and all(
        isinstance(item, dict)
        and isinstance(item.get("path"), str)
        and item["path"] in changed_paths
        and isinstance(item.get("matched_segment"), str)
        for item in blocked
    )
    return (
        value.get("schema") == "factory.repository_scope_review.v1"
        and value.get("changed_paths") == changed_paths
        and matches_valid
        and (bool(blocked) if state == "blocked" else not blocked)
    )


def _review_envelope(review: object) -> dict[str, Any]:
    if not isinstance(review, dict) or review.get("schema") != CHANGE_REVIEW_SCHEMA:
        _reject("a factory.change_review.v1 payload is required")
    if set(review) - (
        _REVIEW_CORE_KEYS | _REVIEW_RENDERED_KEYS | _REVIEW_OPTIONAL_CORE_KEYS
    ):
        _reject("the change-review payload contains unsupported fields")
    if not _REVIEW_CORE_KEYS.issubset(review) or not _REVIEW_RENDERED_KEYS - {
        "artifacts"
    } <= set(review):
        _reject("the change-review payload is incomplete")
    return review


def _valid_review(review: object) -> dict[str, Any]:
    review = _review_envelope(review)
    if (
        not _valid_review_paths_and_markers(review)
        or not _valid_review_analysis(review)
        or not _valid_review_claims_and_limits(review)
    ):
        _reject(
            "the change-review payload has an invalid field shape or authority boundary"
        )
    core = {key: review[key] for key in _REVIEW_CORE_KEYS}
    if "code_audits" in review:
        _valid_code_audits(review["code_audits"])
        core["code_audits"] = review["code_audits"]
    if "repository_scope" in review:
        if not _valid_repository_scope(
            review["repository_scope"], review["changed_paths"]
        ):
            _reject("the repository-scope review does not match changed paths")
        core["repository_scope"] = review["repository_scope"]
    expected = _sha(core)
    if review.get("review_sha256") != expected:
        _reject("the change-review SHA-256 does not match its canonical facts")
    return review


def _valid_code_audits(value: object) -> None:
    if value == {
        "state": "not_configured",
        "unconfigured_tools": ["patterns", "guard-paths"],
    }:
        return
    audit = _audit_record(value)
    states = _validate_audit_header(audit)
    if not _valid_code_audit_binding(audit.get("policy")):
        _reject("the code-audit policy binding is invalid")
    _validate_audit_sources(audit.get("sources"))
    results = _validate_audit_results(audit.get("results"), states)
    findings = _validate_audit_findings(audit.get("findings"), results)
    missing_tools = _validate_unconfigured_tools(audit.get("unconfigured_tools"))
    _validate_audit_limits(audit.get("limits"))
    _validate_audit_state(audit, _derived_audit_state(missing_tools, results, findings))
    _validate_audit_digest(audit)


def _valid_head_sha(head_sha: str) -> str:
    value = str(head_sha)
    if not _COMMIT_SHA.fullmatch(value):
        raise GitHubProofReviewError(
            "GITHUB_PROOF_REVIEW_HEAD_SHA_INVALID",
            "head SHA must be exactly 40 lowercase hexadecimal characters",
        )
    return value


def _cohort_for(path: str) -> str:
    for prefix, cohort in _PATH_PREFIXES:
        if path.startswith(prefix):
            return cohort
    return "other"


def _path_cohorts(paths: list[str]) -> list[dict[str, Any]]:
    grouped: dict[str, list[str]] = {}
    for path in paths:
        grouped.setdefault(_cohort_for(path), []).append(path)
    return [
        {
            "id": cohort,
            "label": cohort.replace("_", " ").title(),
            "paths": sorted(items),
        }
        for cohort, items in sorted(grouped.items())
    ]


def _list_or_none(items: list[Any], render) -> str:
    return "\n".join(f"- {render(item)}" for item in items) if items else "- None."


def _walkthrough(core: dict[str, Any]) -> str:
    cohorts = _list_or_none(
        core["path_cohorts"],
        lambda cohort: f"**{cohort['label']}** — "
        + ", ".join(f"`{path}`" for path in cohort["paths"]),
    )
    findings = _list_or_none(
        core["findings"],
        lambda finding: f"**{finding['severity']}** `{finding['kind']}` — {finding['message']}",
    )
    claims = _list_or_none(core["unproven_claims"], str)
    disabled = ", ".join(
        key.replace("_", " ") for key, value in core["authority"].items() if not value
    )
    return "\n".join(
        [
            "<!-- factoryline-proof-review -->",
            f"## 🔎 Proof Review · {_review_headline(core)}",
            "",
            _review_summary(core),
            "",
            f"**Next:** {core['next_action']['reason']}",
            "",
            *(["### Findings", "", findings, ""] if core["findings"] else []),
            "<details><summary>Proof details · scope, hashes and authority</summary>",
            "",
            f"Commit: `{core['head_sha']}`",
            f"Diff-to-Proof Review SHA-256: `{core['review_sha256']}`",
            f"Proof Review SHA-256: `{core['payload_sha256']}`",
            "",
            "#### Changed-scope walkthrough",
            "",
            cohorts,
            "",
            "#### Fact-derived next action",
            "",
            f"- `{core['next_action']['action']}` — {core['next_action']['reason']}",
            "",
            "#### Unproven claims",
            "",
            claims,
            "",
            "#### Authority boundary",
            "",
            f"Advisory only. This payload has no {disabled} authority. It does not use CodeRabbit credentials, interpret AI comments as proof, approve, merge, or modify source.",
            "",
            "#### Diff-to-Proof map",
            "",
            "```mermaid",
            core["mermaid"].rstrip(),
            "```",
            "",
            "</details>",
            "",
        ]
    )


def _review_headline(core: dict[str, Any]) -> str:
    severities = [str(finding.get("severity", "")) for finding in core["findings"]]
    blocking = sum(
        1 for level in severities if level in {"blocking", "high", "critical"}
    )
    if blocking:
        return (
            f"{blocking} blocking {'finding' if blocking == 1 else 'findings'} to fix"
        )
    review = sum(1 for level in severities if level == "review")
    if review:
        return f"no blockers · {review} {'item' if review == 1 else 'items'} to review"
    return "no blockers · nothing to review"


def _review_summary(core: dict[str, Any]) -> str:
    counts = [
        f"{len(cohort['paths'])} {cohort['label'].lower()}"
        for cohort in core["path_cohorts"]
    ]
    total = sum(len(cohort["paths"]) for cohort in core["path_cohorts"])
    files = f"{total} changed {'file' if total == 1 else 'files'}"
    detail = f" ({', '.join(counts)})" if counts else ""
    return (
        f"Checked {files}{detail} against this repository's review policy. "
        "Advisory only: nothing was approved, merged or changed."
    )


def _payload_core(payload: dict[str, Any]) -> dict[str, Any]:
    excluded = {"payload_sha256", "check", "github_comment", "artifacts"}
    return {key: value for key, value in payload.items() if key not in excluded}


def _valid_payload(payload: object) -> dict[str, Any]:
    if (
        not isinstance(payload, dict)
        or payload.get("schema") != GITHUB_PROOF_REVIEW_SCHEMA
    ):
        raise GitHubProofReviewError(
            "GITHUB_PROOF_REVIEW_INPUT_INVALID",
            "a valid GitHub Proof Review payload is required",
        )
    core = _payload_core(payload)
    if payload.get("payload_sha256") != _sha(core):
        raise GitHubProofReviewError(
            "GITHUB_PROOF_REVIEW_INPUT_INVALID",
            "the GitHub Proof Review SHA-256 does not match its canonical facts",
        )
    expected_walkthrough = _walkthrough(
        {**core, "payload_sha256": payload["payload_sha256"]}
    )
    expected_check = {
        "name": "FactoryLine / Proof Review",
        "head_sha": core.get("head_sha"),
        "status": "completed",
        "conclusion": "neutral",
        "output": {
            "title": "Evidence-bound proof walkthrough",
            "summary": expected_walkthrough,
        },
    }
    if (
        payload.get("github_comment") != expected_walkthrough
        or payload.get("check") != expected_check
    ):
        raise GitHubProofReviewError(
            "GITHUB_PROOF_REVIEW_INPUT_INVALID",
            "the GitHub Proof Review delivery fields do not match its canonical facts",
        )
    return payload


def validate_github_proof_review_payload(payload: object) -> dict[str, Any]:
    """Validate one rendered local proof-review payload for downstream evidence joins."""
    return _valid_payload(payload)


def render_github_proof_review(review: object, head_sha: str) -> dict[str, Any]:
    """Render a deterministic, advisory-only GitHub payload from trusted local facts."""
    source = _valid_review(review)
    commit = _valid_head_sha(head_sha)
    core = {
        "schema": GITHUB_PROOF_REVIEW_SCHEMA,
        "markers": [
            "GITHUB_PROOF_REVIEW_V1",
            "GITHUB_PROOF_REVIEW_SHA_BOUND",
            "GITHUB_PROOF_REVIEW_COHORTS_EXACT",
            "GITHUB_PROOF_REVIEW_CHECK_ADVISORY",
            "GITHUB_PROOF_REVIEW_WALKTHROUGH_EXACT",
            "GITHUB_PROOF_REVIEW_ARTIFACTS_OPTIONAL",
            "GITHUB_PROOF_REVIEW_LOCAL_ONLY",
            "GITHUB_PROOF_REVIEW_WORKFLOW_SCOPED",
        ],
        "head_sha": commit,
        "source_review_schema": source["schema"],
        "review_sha256": source["review_sha256"],
        "changed_paths": list(source["changed_paths"]),
        "path_cohorts": _path_cohorts(source["changed_paths"]),
        "findings": list(source["findings"]),
        "next_action": dict(source["next_action"]),
        "unproven_claims": list(source["unproven_claims"]),
        "mermaid": source["mermaid"],
        "authority": AUTHORITY,
        "scope_limits": [
            "The local renderer does not call a network service or execute a test, repair, or command.",
            "The workflow delivers only an advisory Check and one stable pull-request comment.",
            "CodeRabbit and other AI-review comments remain separate from deterministic FactoryLine evidence.",
        ],
    }
    payload_sha256 = _sha(core)
    walkthrough_core = {**core, "payload_sha256": payload_sha256}
    walkthrough = _walkthrough(walkthrough_core)
    check = {
        "name": "FactoryLine / Proof Review",
        "head_sha": commit,
        "status": "completed",
        "conclusion": "neutral",
        "output": {
            "title": "Evidence-bound proof walkthrough",
            "summary": walkthrough,
        },
    }
    return {
        **walkthrough_core,
        "check": check,
        "github_comment": walkthrough,
    }


def compile_github_proof_review(
    root: Path,
    base: str = "main",
    changed: list[str] | None = None,
    head_sha: str = "",
) -> dict[str, Any]:
    """Compile the current local review then render its GitHub delivery payload."""
    return render_github_proof_review(
        review_change(Path(root), base=base, changed=changed), head_sha
    )


def write_github_proof_review_artifacts(
    payload: dict[str, Any], out_dir: Path
) -> dict[str, Any]:
    """Write optional JSON and Markdown payload artifacts below one explicit directory."""
    payload = _valid_payload(payload)
    destination = Path(out_dir).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    stem = f"github-proof-review-{payload['payload_sha256'][:12]}"
    json_path = destination / f"{stem}.json"
    markdown_path = destination / f"{stem}.md"
    serializable = {key: value for key, value in payload.items() if key != "artifacts"}
    paths = {"json": json_path, "markdown": markdown_path}
    digests = {
        "json": _atomic_text(
            json_path,
            json.dumps(serializable, ensure_ascii=False, indent=2, sort_keys=True)
            + "\n",
        ),
        "markdown": _atomic_text(markdown_path, payload["github_comment"]),
    }
    return {
        "marker": "GITHUB_PROOF_REVIEW_ARTIFACTS_WRITTEN",
        "paths": {name: str(path) for name, path in paths.items()},
        "sha256": digests,
    }


# ---------------------------------------------------------------------------
# First Proof pull-request comment: a plain-language story of what First Proof
# did to the code this PR changed, which deliberate breaks the tests caught,
# which one slipped through, and the smallest next step. Receipts stay in a
# collapsed section. Share links carry only counts, never repository names,
# paths, code or identities.

FIRST_PROOF_COMMENT_MARKER = "<!-- factoryline-first-proof -->"
FIRST_PROOF_PROJECT_URL = "https://github.com/zrk222/code-factory"
FIRST_PROOF_EXPLAINER_URL = "https://github.com/zrk222/code-factory/blob/main/docs/FIRST_USE.md#first-proof-on-github"
_SHIELD = "https://img.shields.io/badge/"


def _inline(value: object, limit: int = 120, *, nowrap: bool = False) -> str:
    """Render repository text as inline code that cannot break the table."""
    text = " ".join(str(value).split())[:limit].replace("|", "\\|")
    text = text.replace(" ", "\u00a0") if nowrap else text
    return f"`` {text} ``" if "`" in text else f"`{text}`"


def _badge(label: str, message: str, color: str, logo: str = "") -> str:
    from urllib.parse import quote

    def part(text: str) -> str:
        return quote(text.replace("-", "--").replace("_", "__"), safe="")

    suffix = (
        f"?style=for-the-badge&logo={logo}&logoColor=white"
        if logo
        else "?style=flat-square"
    )
    return f"{_SHIELD}{part(label)}-{part(message)}-{color}{suffix}"


def _strength(caught: int, total: int) -> tuple[str, str]:
    percent = round(100 * caught / total) if total else 0
    color = "2ea44f" if percent == 100 else "d29922" if percent >= 50 else "cf222e"
    return f"{percent}%", color


def first_proof_share_links(caught: int, total: int) -> dict[str, str]:
    """One-click share URLs whose text holds only counts and the project link."""
    from urllib.parse import quote

    if total and caught == total:
        text = (
            f"My tests caught all {total} deliberate "
            f"{'break' if total == 1 else 'breaks'} First Proof made in my latest PR. "
            "It breaks your code on purpose to see which tests notice."
        )
    else:
        text = (
            f"First Proof broke my code on purpose: my tests caught {caught} of {total}. "
            "Now I know exactly which test to strengthen."
        )
    url = FIRST_PROOF_PROJECT_URL
    return {
        "text": text,
        "x": f"https://x.com/intent/post?text={quote(text)}&url={quote(url, safe='')}",
        "linkedin": f"https://www.linkedin.com/sharing/share-offsite/?url={quote(url, safe='')}",
        "bluesky": f"https://bsky.app/intent/compose?text={quote(text + ' ' + url)}",
        "reddit": f"https://www.reddit.com/submit?url={quote(url, safe='')}&title={quote(text)}",
    }


def _first_proof_row(row: dict[str, Any]) -> str:
    mutation = row.get("mutation") or {}
    path, _, function = str(row.get("function", "")).rpartition(":")
    test = str(row.get("test", "")).rpartition("::")[2] or row.get("test", "")
    caught = row.get("outcome") == "caught"
    icon, result = ("✅", "Caught") if caught else ("❌", "**Still passed**")
    return (
        f"| {icon} | {_inline(function or row.get('function', ''))}<br><sub>{_inline(path)} · line {mutation.get('line', '?')}</sub>"
        f" | {_inline(mutation.get('original', ''), nowrap=True)}<br>↓ {_inline(mutation.get('broken', ''), nowrap=True)}"
        f" | {_inline(test)} | {result} |"
    )


def _first_proof_missed(
    row: dict[str, Any], suggestion: dict[str, str] | None
) -> list[str]:
    mutation = row.get("mutation") or {}
    function = str(row.get("function", "")).rpartition(":")[2]
    lines = [
        "### ❌ What slipped through",
        "",
        "```diff",
        f"- {mutation.get('original', '')}",
        f"+ {mutation.get('broken', '')}",
        "```",
        "",
        f"With line {mutation.get('line', '?')} of {_inline(function)} broken like this, "
        f"{_inline(row.get('test', ''))} **still passed**. A real bug on this line "
        "could ship the same way.",
        "",
    ]
    if row.get("test_has_assertion") is False:
        lines.append(
            "> **Why:** this test has no assertion, so it can only fail by crashing."
        )
    else:
        lines.append(
            "> **Why:** the test runs this line but never checks the value it produces. "
            "Assert the exact result, ideally right at the boundary."
        )
    lines.append("")
    if suggestion:
        lines += [
            f"**Suggested fix** in {_inline(suggestion['file'])}:",
            "",
            "```diff",
            suggestion["diff"].rstrip(),
            "```",
            "",
        ]
    return lines


def _partition_trials(activation):
    caught, missed = [], []
    for row in activation.get("tried") or []:
        if isinstance(row, dict):
            (caught if row.get("outcome") == "caught" else missed).append(row)
    return caught, missed


def _retry_base(since):
    # Keep the ref in a copyable shell command a single argument.
    return (
        since
        if since and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_./~^-]*", since)
        else "origin/main"
    )


def _trial_heading(caught: int, total: int) -> list[str]:
    missed = total - caught
    strength, color = _strength(caught, total)
    if missed:
        title = (
            f"## 🧪 First Proof · {missed} of {total} deliberate "
            f"{'break' if total == 1 else 'breaks'} slipped past your tests"
        )
    else:
        title = f"## 🛡️ First Proof · your tests caught every deliberate break ({caught}/{total})"
    return [
        title,
        "",
        f"![Test strength]({_badge('test strength', strength, color)}) "
        f"![Caught]({_badge('caught', f'{caught} of {total}', '2ea44f' if not missed else '57606a')})",
        "",
    ]


def render_first_proof_comment(
    result: dict[str, Any] | None,
    *,
    since: str | None = None,
    suggestion: dict[str, str] | None = None,
    share: bool = True,
    skipped_reason: str | None = None,
) -> str:
    """Turn one First Proof result into a pull-request comment people can act on."""
    header = [FIRST_PROOF_COMMENT_MARKER]
    scope = f" (compared with {_inline(since)})" if since else ""
    activation = (result or {}).get("activation") or {}
    successes, missed = _partition_trials(activation)
    tried = missed + successes
    if skipped_reason or not tried:
        return "\n".join(
            header
            + [
                "## 🧪 First Proof · project proof skipped"
                if skipped_reason
                else "## 🧪 First Proof · nothing to check in this PR",
                "",
                skipped_reason
                or "No test calls a Python function this PR changed"
                f"{scope}, so there was nothing to break on purpose.",
                "",
                "First Proof checks pytest tests that call a function defined in this repository. "
                f"[How First Proof works]({FIRST_PROOF_EXPLAINER_URL})",
                "",
            ]
        )
    total, caught = len(tried), len(successes)
    lines = (
        header
        + _trial_heading(caught, total)
        + [
            f"> First Proof tried a deliberate break in each listed function{scope}, then re-ran the test "
            "that covers it. **A good test fails when the code breaks.** Your files were not changed.",
            "",
            "| | Function | What we broke | Test | Result |",
            "|---|---|---|---|---|",
            *map(_first_proof_row, tried),
            "",
        ]
    )
    if missed:
        lines += _first_proof_missed(missed[0], suggestion)
        lines += [
            "**Next:** strengthen the test, then re-check this branch:",
            "",
            "```sh",
            f"factory first-proof --since {_retry_base(since)}",
            "```",
            "",
        ]
    else:
        lines += [
            "The tests listed above caught the breaks we tried. "
            "That is what a test that guards behaviour looks like.",
            "",
        ]
    if share:
        links = first_proof_share_links(caught, total)
        lines += [
            "<sub>Share your result (only the counts above, never your code or repo):</sub><br>"
            f"[![Share on X]({_badge('share on', 'X', '000000', 'x')})]({links['x']}) "
            f"[![Share on LinkedIn]({_badge('share on', 'LinkedIn', '0A66C2', 'linkedin')})]({links['linkedin']}) "
            f"[![Share on Bluesky]({_badge('share on', 'Bluesky', '1185FE', 'bluesky')})]({links['bluesky']}) "
            f"[![Share on Reddit]({_badge('share on', 'Reddit', 'FF4500', 'reddit')})]({links['reddit']})",
            "",
        ]
    return "\n".join(lines + _trial_details(activation, tried))


def _trial_details(activation, tried):
    limits = [f"- {_inline(limit)}" for limit in activation.get("scope_limits") or []]
    receipts = [
        f"- {_inline(row.get('function', ''))}: receipt `{str(row.get('receipt_sha256', ''))[:16]}…`"
        for row in tried
    ]
    return [
        "<details><summary>How this works · proof details</summary>",
        "",
        "First Proof makes one small, deterministic change to a line your test executes "
        "(for example `>=` becomes `<`) and runs that test on a temporary copy. "
        "If the test still passes, it never checked that behaviour.",
        "",
        "**Built for** first-time testers through professional teams shipping with AI agents: "
        "a red-team check on every PR that names the one test to strengthen, so you spend "
        "less review time and fewer agent round-trips getting tests that really guard your code.",
        "",
        *limits,
        "",
        "**Receipts**",
        "",
        *receipts,
        "",
        f"[Read the 2-minute explainer]({FIRST_PROOF_EXPLAINER_URL}) · "
        f"[Code Factory]({FIRST_PROOF_PROJECT_URL})",
        "",
        "</details>",
        "",
    ]
