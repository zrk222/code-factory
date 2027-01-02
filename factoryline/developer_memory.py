"""Deterministic next-proof and observed-team projection for local workspaces.

This module intentionally composes existing evidence rather than creating a
second memory store or another agent authority.  It may read local Git history
to attribute observed contributors, but Git authors are not identity-provider
members, licensed seats, or review approvers.
"""

from __future__ import annotations


from pathlib import Path
import subprocess
from typing import Any

from .change_review import AUTHORITY as CHANGE_REVIEW_AUTHORITY
from .change_review import ChangeReviewError, review_change
from .continuity import continuity_projection
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha
import json
import sqlite3
from .contract import MODULES
from .continuity import (
    ContinuityError,
    ContinuityPrincipal,
    _authorize,
    _is_expired,
    _sha as _continuity_sha,
    ContinuityStore,
)
from .deep_audit_io import bound_bytes, local_file


DEVELOPER_MEMORY_BRIEF_SCHEMA = "factory.developer-memory-brief.v1"
MAX_ACTIONS = 50
MAX_TEAM_SEATS = 50
_GIT_TIMEOUT_SECONDS = 5
_BASE_MARKERS = [
    "DEVELOPER_MEMORY_BRIEF_V1",
    "DEVELOPER_MEMORY_REDACTED_CONTINUITY",
    "DEVELOPER_MEMORY_STUDIO_CACHED",
    "DEVELOPER_MEMORY_VISUAL_EXPLAINED",
]


def _safe_text(value: object, *, limit: int = 240) -> str:
    return " ".join(str(value).replace("\x00", " ").split())[:limit]


def _git_author_rows(
    root: Path, paths: list[str] | None = None
) -> tuple[list[tuple[str, str, str]], str | None]:
    """Read bounded local Git author facts without changing the repository."""
    command = ["git", "-C", str(root), "log", "--all", "--format=%aN%x1f%aE%x1f%aI"]
    if paths:
        command.extend(["--", *paths[:MAX_ACTIONS]])
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_GIT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired):
        return [], "LOCAL_GIT_HISTORY_UNAVAILABLE"
    if completed.returncode != 0:
        return [], "LOCAL_GIT_HISTORY_UNAVAILABLE"
    rows: list[tuple[str, str, str]] = []
    for line in completed.stdout.splitlines():
        fields = line.split("\x1f")
        if len(fields) != 3:
            continue
        name, email, committed_at = (_safe_text(field, limit=160) for field in fields)
        if name and email and committed_at:
            rows.append((name, email, committed_at))
    return rows, None


def _seat_id(name: str, email: str) -> str:
    return f"git-{_sha({'name': name, 'email': email})[:16]}"


def _seat_counts(rows: list[tuple[str, str, str]]) -> dict[str, dict[str, Any]]:
    seats: dict[str, dict[str, Any]] = {}
    for name, email, committed_at in rows:
        seat_id = _seat_id(name, email)
        seat = seats.setdefault(
            seat_id,
            {
                "seat_id": seat_id,
                "display_name": name,
                "commit_count": 0,
                "most_recent_commit_at": committed_at,
            },
        )
        seat["commit_count"] += 1
        if committed_at > seat["most_recent_commit_at"]:
            seat["most_recent_commit_at"] = committed_at
    return seats


def _team_attribution(root: Path, changed_paths: list[str]) -> dict[str, Any]:
    """Summarize local Git contributors, never an organization or billing roster."""
    all_rows, error = _git_author_rows(root)
    if error:
        return {
            "available": False,
            "source": {
                "kind": "local_git_history",
                "directory_connected": False,
                "roster_completeness": "unavailable",
            },
            "seats": [],
            "changed_path_attribution": {
                "available": False,
                "contributor_seat_ids": [],
                "error": error,
            },
            "scope_limits": [
                "No local Git history was available; no contributor or seat is inferred."
            ],
        }
    selected_rows, selected_error = (
        _git_author_rows(root, changed_paths) if changed_paths else ([], None)
    )
    all_counts = _seat_counts(all_rows)
    selected_counts = _seat_counts(selected_rows) if selected_error is None else {}
    seats = []
    for seat in all_counts.values():
        selected = selected_counts.get(seat["seat_id"], {})
        seats.append(
            {
                "seat_id": seat["seat_id"],
                "display_name": seat["display_name"],
                "contribution": {
                    "all_ref_commit_count": seat["commit_count"],
                    "selected_path_commit_count": selected.get("commit_count", 0),
                    "most_recent_commit_at": seat["most_recent_commit_at"],
                },
            }
        )
    seats.sort(
        key=lambda item: (
            -item["contribution"]["all_ref_commit_count"],
            item["display_name"].casefold(),
            item["seat_id"],
        )
    )
    return {
        "available": True,
        "marker": "DEVELOPER_MEMORY_TEAM_ATTRIBUTION_LOCAL_GIT",
        "source": {
            "kind": "local_git_history",
            "directory_connected": False,
            "roster_completeness": "observed_contributors_only",
            "scope": "all local Git refs",
        },
        "seats": seats[:MAX_TEAM_SEATS],
        "truncated": len(seats) > MAX_TEAM_SEATS,
        "changed_path_attribution": {
            "available": selected_error is None,
            "scope": "aggregate across the selected changed paths; not per-path authorship",
            "contributor_seat_ids": sorted(selected_counts),
            "error": selected_error,
        },
        "scope_limits": [
            "Observed Git contributors are not a verified identity-provider or billing-seat roster.",
            "Git authorship is evidence of local commits, not approval, ownership, productivity, or review attribution.",
        ],
    }


def _redacted_continuity(root: Path) -> dict[str, Any]:
    projection = continuity_projection(root)
    facts = projection.get("facts") if isinstance(projection.get("facts"), dict) else {}
    records = (
        projection.get("records") if isinstance(projection.get("records"), list) else []
    )
    return {
        "available": projection.get("available") is True,
        "facts": {
            "record_count": facts.get("record_count", 0),
            "draft_count": facts.get("draft_count", 0),
            "verified_current_count": facts.get("verified_current_count", 0),
            "expired_count": facts.get("expired_count", 0),
        },
        "record_ids": [
            item.get("record_id")
            for item in records
            if isinstance(item, dict) and isinstance(item.get("record_id"), str)
        ],
        "truncated": projection.get("truncated") is True,
        "error": projection.get("error"),
        "redaction": "memory references, summaries, scope values, and recalled bodies are withheld",
    }


def _action(
    *,
    action_id: str,
    kind: str,
    severity: str,
    title: str,
    what_changed: str,
    why_it_matters: str,
    do_this_next: str,
    review_sha256: str | None,
    contributor_seat_ids: list[str],
    **evidence: Any,
) -> dict[str, Any]:
    return {
        "id": action_id,
        "kind": kind,
        "severity": severity,
        "title": title,
        "what_changed": what_changed,
        "why_it_matters": why_it_matters,
        "do_this_next": do_this_next,
        "evidence": {"review_sha256": review_sha256, **evidence},
        "contributor_seat_ids": contributor_seat_ids,
        "authority": {
            "execute": False,
            "approve": False,
            "publish": False,
            "deploy": False,
        },
    }


def _review_action_context(
    review: dict[str, Any], team: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], str | None, list[str]]:
    impact = review.get("impact") if isinstance(review.get("impact"), dict) else {}
    coverage = (
        review.get("coverage") if isinstance(review.get("coverage"), dict) else {}
    )
    risk = review.get("risk") if isinstance(review.get("risk"), dict) else {}
    review_sha256 = (
        review.get("review_sha256")
        if isinstance(review.get("review_sha256"), str)
        else None
    )
    contributor_ids = list(
        (team.get("changed_path_attribution") or {}).get("contributor_seat_ids") or []
    )
    return impact, coverage, risk, review_sha256, contributor_ids


def _scope_gap_actions(
    impact: dict[str, Any], review_sha256: str | None, contributor_ids: list[str]
) -> list[dict[str, Any]]:
    unmatched = impact.get("unmatched_changed_paths")
    if not isinstance(unmatched, list):
        return []
    return [
        _action(
            action_id=f"scope-gap:{path}",
            kind="bind_changed_path_to_proof",
            severity="blocking",
            title="Bind this change to a proof",
            what_changed=path,
            why_it_matters="No declared Graph Ops proof-input edge covers this changed path.",
            do_this_next="Declare the path as a proof input, then request a fresh Diff-to-Proof review.",
            review_sha256=review_sha256,
            contributor_seat_ids=contributor_ids,
            changed_path=path,
        )
        for path in unmatched
        if isinstance(path, str)
    ]


def _stale_proof_actions(
    impact: dict[str, Any], review_sha256: str | None, contributor_ids: list[str]
) -> list[dict[str, Any]]:
    reruns = impact.get("rerun_proofs")
    if not isinstance(reruns, list):
        return []
    actions: list[dict[str, Any]] = []
    for proof in reruns:
        if not isinstance(proof, dict) or not isinstance(proof.get("proof_id"), str):
            continue
        gates = proof.get("gates") if isinstance(proof.get("gates"), list) else []
        proof_id = proof["proof_id"]
        actions.append(
            _action(
                action_id=f"stale-proof:{proof_id}",
                kind="rerun_stale_proof",
                severity="required",
                title="Rerun a stale proof",
                what_changed=f"Declared input changed after proof {proof_id} was recorded.",
                why_it_matters="A green result from older inputs is not evidence for this current change.",
                do_this_next="Run the declared proof through its normal approved workflow; this brief does not execute it.",
                review_sha256=review_sha256,
                contributor_seat_ids=contributor_ids,
                proof_id=proof_id,
                gates=gates,
            )
        )
    return actions


def _coverage_gap_action(
    coverage: dict[str, Any], review_sha256: str | None, contributor_ids: list[str]
) -> dict[str, Any] | None:
    if coverage.get("ok") is not False:
        return None
    uncovered = coverage.get("uncovered")
    if not isinstance(uncovered, list):
        uncovered = []
    return _action(
        action_id="coverage-gap",
        kind="complete_requirement_coverage",
        severity="required",
        title="Close declared requirement coverage",
        what_changed=f"{len(uncovered)} requirement coverage gap(s) remain.",
        why_it_matters="Coverage gaps prevent a reviewer from tracing the changed behavior to evidence.",
        do_this_next="Bind the missing requirement(s) to an explicit slice, mission, and proof before approval.",
        review_sha256=review_sha256,
        contributor_seat_ids=contributor_ids,
        requirement_ids=uncovered,
    )


def _risk_plan_action(
    risk: dict[str, Any], review_sha256: str | None, contributor_ids: list[str]
) -> dict[str, Any] | None:
    stages = risk.get("rerun_stages")
    if not isinstance(stages, list) or not stages:
        return None
    return _action(
        action_id="risk-plan",
        kind="review_rerun_plan",
        severity="review",
        title="Review the policy-selected rerun plan",
        what_changed=f"{len(stages)} validation stage(s) are recommended by current risk policy.",
        why_it_matters="The policy plan is a recommendation, not evidence that the stages ran.",
        do_this_next="Review the ordered validation plan and approve execution through the normal human-controlled flow.",
        review_sha256=review_sha256,
        contributor_seat_ids=contributor_ids,
        rerun_stages=stages,
    )


def _review_packet_action(
    review_sha256: str | None, contributor_ids: list[str]
) -> dict[str, Any]:
    return _action(
        action_id="review-packet",
        kind="review_packet",
        severity="ready",
        title="Prepare the human review packet",
        what_changed="No declared proof, coverage, or policy gap was found in the available local inputs.",
        why_it_matters="This is not a claim that quality or release readiness has been proven.",
        do_this_next="Review the evidence packet with a named human reviewer before any consequential action.",
        review_sha256=review_sha256,
        contributor_seat_ids=contributor_ids,
    )


def _actions_from_review(
    review: dict[str, Any], team: dict[str, Any]
) -> list[dict[str, Any]]:
    impact, coverage, risk, review_sha256, contributor_ids = _review_action_context(
        review, team
    )
    actions = _scope_gap_actions(impact, review_sha256, contributor_ids)
    actions.extend(_stale_proof_actions(impact, review_sha256, contributor_ids))
    for action in (
        _coverage_gap_action(coverage, review_sha256, contributor_ids),
        _risk_plan_action(risk, review_sha256, contributor_ids),
    ):
        if action is not None:
            actions.append(action)
    if not actions:
        actions.append(_review_packet_action(review_sha256, contributor_ids))
    return actions[:MAX_ACTIONS]


def _markers(
    *,
    explicit: bool,
    unavailable: bool,
    has_scope_gap: bool,
    has_stale_proof: bool,
    team_available: bool,
) -> list[str]:
    markers = list(_BASE_MARKERS)
    if explicit:
        markers.append("DEVELOPER_MEMORY_CHANGE_REVIEW_EXACT")
    if has_scope_gap:
        markers.append("DEVELOPER_MEMORY_SCOPE_GAP_ACTION")
    if has_stale_proof:
        markers.append("DEVELOPER_MEMORY_STALE_PROOF_ACTIONS")
    if team_available:
        markers.append("DEVELOPER_MEMORY_TEAM_ATTRIBUTION_LOCAL_GIT")
    if unavailable:
        markers.append("DEVELOPER_MEMORY_UNAVAILABLE_EXPLICIT")
    return markers


def developer_memory_brief(
    root: Path, base: str = "main", changed: list[str] | None = None
) -> dict[str, Any]:
    """Return a read-only evidence brief; it never runs a proof or mutates memory."""
    workspace = Path(root).resolve()
    try:
        review = review_change(workspace, base=base, changed=changed)
    except ChangeReviewError as exc:
        team = _team_attribution(workspace, [])
        action = _action(
            action_id="change-review-unavailable",
            kind="change_review_unavailable",
            severity="blocking",
            title="Inspect the change set before acting",
            what_changed="The local change set could not be determined.",
            why_it_matters="Without exact changed paths, the system cannot honestly select a proof, coverage gap, or risk plan.",
            do_this_next="Supply explicit workspace-relative changed paths or repair the local Git base, then refresh this brief.",
            review_sha256=None,
            contributor_seat_ids=[],
            failure_code=exc.code,
        )
        core = {
            "schema": DEVELOPER_MEMORY_BRIEF_SCHEMA,
            "markers": _markers(
                explicit=False,
                unavailable=True,
                has_scope_gap=False,
                has_stale_proof=False,
                team_available=team["available"],
            ),
            "root": str(workspace),
            "base": base,
            "change_review": {
                "available": False,
                "failure_code": exc.code,
                "message": str(exc),
                "input_source": "unavailable",
                "changed_paths": [],
            },
            "actions": [action],
            "next_action": {"action": action["kind"], "id": action["id"]},
            "continuity": _redacted_continuity(workspace),
            "team": team,
            "authority": {
                **CHANGE_REVIEW_AUTHORITY,
                "external_effects": False,
                "memory_recall": False,
                "team_directory": False,
            },
            "presentation": {
                "marker": "DEVELOPER_MEMORY_VISUAL_EXPLAINED",
                "layout": "evidence-flow",
                "action_fields": [
                    "what_changed",
                    "why_it_matters",
                    "do_this_next",
                    "evidence",
                ],
                "execution_controls": False,
            },
            "scope_limits": [
                "No change, proof, productivity, token, or cost claim is inferred when diff inspection is unavailable.",
                "This brief does not execute, approve, publish, deploy, or recall memory bodies.",
            ],
        }
    else:
        changed_paths = review["changed_paths"]
        team = _team_attribution(workspace, changed_paths)
        actions = _actions_from_review(review, team)
        impact = review["impact"]
        core = {
            "schema": DEVELOPER_MEMORY_BRIEF_SCHEMA,
            "markers": _markers(
                explicit=review.get("input_source") == "explicit",
                unavailable=False,
                has_scope_gap=bool(impact.get("unmatched_changed_paths")),
                has_stale_proof=bool(impact.get("rerun_proofs")),
                team_available=team["available"],
            ),
            "root": str(workspace),
            "base": review["base"],
            "change_review": {
                "available": True,
                "input_source": review["input_source"],
                "changed_paths": changed_paths,
                "review_sha256": review["review_sha256"],
                "unproven_claims": review["unproven_claims"],
            },
            "actions": actions,
            "next_action": {"action": actions[0]["kind"], "id": actions[0]["id"]},
            "continuity": _redacted_continuity(workspace),
            "team": team,
            "authority": {
                **CHANGE_REVIEW_AUTHORITY,
                "external_effects": False,
                "memory_recall": False,
                "team_directory": False,
            },
            "presentation": {
                "marker": "DEVELOPER_MEMORY_VISUAL_EXPLAINED",
                "layout": "evidence-flow",
                "action_fields": [
                    "what_changed",
                    "why_it_matters",
                    "do_this_next",
                    "evidence",
                ],
                "execution_controls": False,
            },
            "scope_limits": [
                "The brief is analysis only; it does not run a proof or grant approval.",
                "Continuity content is withheld; only redacted counts and record IDs are shown.",
                "Observed Git contributors are not verified project seats, approvers, or owners.",
            ],
        }
    return {**core, "brief_sha256": _sha(core)}


# Governed evidence recall over the existing continuity ledger; never gate authority.
def _record_integrity(record):
    keys = (
        "schema",
        "tenant_id",
        "record_type",
        "memory_ref",
        "memory_ref_sha256",
        "purpose_ref",
        "scope_ref",
        "scope_ref_sha256",
        "evidence_refs",
        "evidence_sha256",
        "summary",
        "expires_at",
        "idempotency_key",
    )
    if _continuity_sha({key: record[key] for key in keys}) != record["record_sha256"]:
        raise ValueError("record_digest_changed")
    if record["created_by"] == record["promoted_by"] or not record["promoted_by"]:
        raise ValueError("independent_promotion_missing")


def _evidence(root, references):
    if not references:
        raise ValueError("evidence_missing")
    bindings = []
    for reference in references:
        prefix, sha, path = reference.split(":", 2)
        if (
            prefix != "sha256"
            or len(sha) != 64
            or any(c not in "0123456789abcdef" for c in sha)
        ):
            raise ValueError("evidence_binding_invalid")
        binding = {"path": path, "sha256": sha}
        bound_bytes(root, binding)
        bindings.append(binding)
    return bindings


def _admit(root, row):
    record = ContinuityStore._row(row)
    if record["status"] != "verified":
        raise ValueError(record["status"])
    if _is_expired(record["expires_at"]):
        raise ValueError("expired")
    _record_integrity(record)
    bindings = _evidence(root, record["evidence_refs"])
    return {
        "record_id": record["record_id"],
        "record_type": record["record_type"],
        "summary": record["summary"],
        "record_sha256": record["record_sha256"],
        "evidence": bindings,
        "usage": "untrusted_reference_not_instruction",
        "influence_sha256": _continuity_sha(
            {"record": record["record_sha256"], "evidence": bindings}
        ),
    }


def _audit_events(connection: sqlite3.Connection, tenant):
    events = connection.execute(
        "SELECT * FROM continuity_audit_events WHERE tenant_id=? ORDER BY sequence LIMIT 10001",
        (tenant,),
    ).fetchall()
    if len(events) > 10000:
        raise ContinuityError("E_MEMORY_LIMIT", "audit chain exceeds bound")
    previous, latest = "", {}
    for event in events:
        try:
            payload = json.loads(event["payload_json"])
        except (json.JSONDecodeError, TypeError) as exc:
            raise ContinuityError(
                "E_MEMORY_AUDIT", "local audit payload is malformed"
            ) from exc
        body = {
            "schema": "factory.continuity.audit.v1",
            **{
                key: event[key]
                for key in (
                    "sequence",
                    "tenant_id",
                    "action",
                    "actor",
                    "record_id",
                    "previous_hash",
                    "created_at",
                )
            },
            "payload": payload,
        }
        if (
            event["previous_hash"] != previous
            or _continuity_sha(body) != event["event_hash"]
        ):
            raise ContinuityError("E_MEMORY_AUDIT", "local audit chain changed")
        previous = event["event_hash"]
        latest[event["record_id"]] = body
    return latest


def _select(root, rows, latest):
    accepted, excluded = [], []
    for row in rows:
        try:
            event = latest[row["record_id"]]
            if (
                event["action"] != "continuity.promote"
                or event["actor"] != row["promoted_by"]
                or event["payload"]["record_sha256"] != row["record_sha256"]
            ):
                raise ValueError("promotion_event_mismatch")
            accepted.append(_admit(root, row))
        except (ValueError, KeyError, TypeError, OSError, ContinuityError):
            excluded.append(
                {
                    "record_id": row["record_id"],
                    "reason": "not_current_independently_promoted_or_evidence_invalid",
                }
            )
    return accepted, excluded


def _recall_queries(queries, limit):
    if queries is None and limit is None:
        return None
    from .audit_rule_search import _tokens

    if (
        not isinstance(queries, list)
        or not 1 <= len(queries) <= 8
        or any(
            type(query) is not str
            or not 1 <= len(query) <= 512
            or any(ord(char) < 32 or ord(char) == 127 for char in query)
            or not _tokens(query)
            for query in queries
        )
    ):
        raise ValueError("recall requires 1..8 printable, token-bearing queries")
    limit = 5 if limit is None else limit
    if type(limit) is not int or not 1 <= limit <= 20:
        raise ValueError("recall limit must be an integer in 1..20")
    return [query.strip() for query in queries], limit


# Question words and articles never establish a topic match (as in WizeMe's hop
# tokens); they still contribute to BM25F scores, which stay unchanged.
_FILLER = frozenset(
    "a an and are as at be been both but by did do does for from had has have how"
    " i in is it me my of on or our that the their them then there they this to"
    " was were what when where which who why with you your".split()
)


def _recall_rankings(records, queries):
    from .audit_rule_search import _bm25_scores_batch, _tokens

    documents = [
        {
            "ruleId": row["record_id"],
            "name": row["record_id"],
            "description": row["summary"],
            "sourceModule": " ".join(item["path"] for item in row["evidence"]),
        }
        for row in records
    ]
    words = {
        doc["ruleId"]: set(
            _tokens([doc["name"], doc["description"], doc["sourceModule"]])
        )
        for doc in documents
    }
    rankings = []
    for query, scores in zip(
        queries, _bm25_scores_batch(documents, queries, fielded=True)
    ):
        content = set(_tokens(query)) - _FILLER
        rankings.append(
            sorted(
                (
                    key
                    for key, score in scores.items()
                    if score > 0 and content & words[key]
                ),
                key=lambda key: (-scores[key], key),
            )
        )
    return rankings


def _balanced_recall(records, selection):
    queries, limit = selection
    rankings = _recall_rankings(records, queries)
    # Admitted evidence is hash-current, so equal paths mean equal bytes.
    evidence = {
        row["record_id"]: frozenset(item["path"] for item in row.get("evidence", ()))
        for row in records
    }
    selected, cited = [], set()
    for _ in range(limit):
        before = len(selected)
        for ranked in rankings:
            fresh = (key for key in ranked if key not in selected)
            key = next(
                (key for key in fresh if evidence[key] not in cited), None
            ) or next((key for key in ranked if key not in selected), None)
            if len(selected) < limit and key is not None:
                selected.append(key)
                cited.add(evidence[key])
        if len(selected) in {before, limit}:
            break
    per_query = [[key for key in selected if key in ranked] for ranked in rankings]
    by_id = {row["record_id"]: row for row in records}
    hops = [
        {
            "query_sha256": _continuity_sha(query),
            "matched": len(ranked),
            "selected_record_ids": per_query[index],
            "gap": None
            if per_query[index]
            else ("budget_exhausted" if ranked else "no_admissible_lexical_match"),
        }
        for index, (query, ranked) in enumerate(zip(queries, rankings))
    ]
    trace = {
        "schema": "factory.evidence-recall-selection.v1",
        "method": "trust-first-bm25f-round-robin",
        "limit": limit,
        "admissible": len(records),
        "matched": len(set().union(*map(set, rankings))),
        "queries": hops,
        "status": "PARTIAL_CONTEXT"
        if any(hop["gap"] for hop in hops)
        else "MATCHED_CONTEXT",
        "authority": "none",
        "claim_boundary": "Lexical context matches, not semantic completeness, defect recall or proof authority.",
    }
    return [by_id[key] for key in selected], {
        **trace,
        "selection_sha256": _continuity_sha(trace),
    }


def recall_engineering_memory(
    root: Path,
    principal: ContinuityPrincipal,
    tenant_id: str,
    purpose_ref: str,
    scope_ref: str,
    *,
    queries: list[str] | None = None,
    limit: int | None = None,
) -> dict:
    """Recall current exact-scope evidence metadata without writing, promoting or authenticating identities."""
    _authorize(principal, "continuity.read", tenant_id, purpose_ref)
    selection = _recall_queries(queries, limit)
    root = Path(root).resolve()
    path = local_file(root, ".factory/continuity.sqlite3")
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("BEGIN")
        rows = connection.execute(
            "SELECT * FROM continuity_records WHERE tenant_id=? AND purpose_ref=? AND scope_ref=? ORDER BY record_id LIMIT 1001",
            (tenant_id, purpose_ref, scope_ref),
        ).fetchall()
        if len(rows) > 1000:
            raise ContinuityError("E_MEMORY_LIMIT", "recall exceeds bounded snapshot")
        accepted, excluded = _select(root, rows, _audit_events(connection, tenant_id))
    finally:
        connection.close()
    retrieval = {}
    if selection is not None:
        accepted, trace = _balanced_recall(accepted, selection)
        retrieval["retrieval"] = trace
    result = {
        "schema": "factory.engineering-evidence-memory.v1",
        "records": accepted,
        "excluded": excluded,
        "influence_edges": [
            {
                "source": evidence["sha256"],
                "target": record["record_sha256"],
                "relation": "supports_recalled_reference",
            }
            for record in accepted
            for evidence in record["evidence"]
        ],
        "scope_sha256": _continuity_sha(
            {"tenant": tenant_id, "purpose": purpose_ref, "scope": scope_ref}
        ),
        "authority": "none",
        "governance": "human_controlled",
        "action_summary": "Recheck promoted memory evidence and expose its influence; never change a gate.",
        "limits": "Local unsigned ledger and declared identities; hashes do not establish truth or authentication. Evidence is checked at read time, not locked afterward.",
        **retrieval,
    }
    return {**result, "influence_sha256": _continuity_sha(result)}


def _route(sender, receiver):
    if sender not in MODULES or receiver not in MODULES or sender == receiver:
        raise ContinuityError(
            "E_HANDOFF_ROUTE", "distinct registered assembly modules required"
        )


def _packet(memory, sender, receiver):
    _route(sender, receiver)
    body = {
        "schema": "factory.knowledge-handoff.v1",
        "sender": sender,
        "receiver": receiver,
        "scope_sha256": memory["scope_sha256"],
        "influence_sha256": memory["influence_sha256"],
        "record_digests": sorted({r["record_sha256"] for r in memory["records"]}),
        "evidence_digests": sorted(
            {e["sha256"] for r in memory["records"] for e in r["evidence"]}
        ),
        "excluded": memory["excluded"],
        "authority": "none",
        "action_summary": "Transfer reference fingerprints; receiving module must revalidate locally.",
    }
    return {**body, "packet_sha256": _continuity_sha(body)}


def create_knowledge_handoff(root, principal, tenant, purpose, scope, sender, receiver):
    """Create a deterministic packet without transporting summaries or evidence contents."""
    _route(sender, receiver)
    return _packet(
        recall_engineering_memory(root, principal, tenant, purpose, scope),
        sender,
        receiver,
    )


def receive_knowledge_handoff(
    root, principal, tenant, purpose, scope, sender, receiver, packet
):
    """Verify the expected route and current evidence before exposing reference data."""
    _route(sender, receiver)
    current = recall_engineering_memory(root, principal, tenant, purpose, scope)
    if packet != _packet(current, sender, receiver):
        raise ContinuityError(
            "E_HANDOFF_STALE_OR_INVALID",
            "packet differs from current authorized evidence or route",
        )
    return {
        "schema": "factory.knowledge-received.v1",
        "sender": sender,
        "receiver": receiver,
        "packet_sha256": packet["packet_sha256"],
        "memory": current,
        "authority": "none",
        "action_summary": "Revalidated local references; no execution or gate approval granted.",
    }
