"""Consistent causal summaries for human and automated correction loops."""

from __future__ import annotations

from collections import Counter
from contextvars import ContextVar
import hashlib
import json
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable

from . import canonical_sha


def _automatic(point, action):
    return point, action, True


def _manual(point, action):
    return point, action, False


_GUIDANCE: dict[str, tuple[str, str, bool]] = {
    "SOURCE_INVALID": _automatic(
        "signal capture",
        "Use one of the source values listed by `factory signal capture --help`.",
    ),
    "SOURCE_EXACTLY_ONE": _automatic(
        "target source contract",
        "Provide one prompt or one --prd path, never both or neither.",
    ),
    "TARGET_UNSUPPORTED": _automatic(
        "target capability selection",
        "Choose a target returned by factory targets or install a compatible signed target pack.",
    ),
    "TRIGGER_UNSUPPORTED": _automatic(
        "target trigger contract",
        "Choose a trigger returned by factory create --help.",
    ),
    "OUTPUT_EXISTS": _automatic(
        "target output safety",
        "Choose an empty output directory; existing source is never overwritten by target compilation.",
    ),
    "AUTHORIZATION_INVALID": _automatic(
        "signal provenance",
        "Supply the reviewed capture authorization; do not infer connector entitlement.",
    ),
    "TITLE_INVALID": _automatic(
        "signal input contract",
        "Provide a non-empty title of at most 240 characters.",
    ),
    "BODY_INVALID": _automatic(
        "signal input contract",
        "Provide non-empty UTF-8 body data within the 65,536-byte limit.",
    ),
    "SEVERITY_INVALID": _automatic(
        "signal input contract",
        "Set severity to an integer from 1 through 5.",
    ),
    "SIGNAL_QUEUE_INVALID": _manual(
        "signal queue verification",
        "Preserve the invalid queue for diagnosis, then rebuild it from verified signal receipts.",
    ),
    "OPINION_DOCK_LINE_BUDGET": _manual(
        "Opinion Dock verification",
        "Consolidate or retire rules until the rendered dock is at most 2,000 lines, then verify again.",
    ),
    "OWNER_MISMATCH": _manual(
        "owner authorization",
        "Use the recorded Opinion Dock owner or obtain an explicit owner-authored correction or decision.",
    ),
    "RULE_INVALID": _automatic(
        "Opinion Dock rule contract",
        "Repair the rule fields, bounded weight, action, and match terms before retrying.",
    ),
    "RATIONALE_INVALID": _automatic(
        "owner decision contract",
        "Provide a concise non-empty rationale within the documented limit.",
    ),
    "HANDS_OFF_RULE_ENFORCED": _manual(
        "architecture guardrail",
        "Leave the change blocked or obtain a named Product Owner override with rationale.",
    ),
    "OWNER_DECISION_REQUIRED": _manual(
        "signal promotion",
        "Record an approved Product Owner decision before promotion.",
    ),
    "OWNER_REQUIRED": _automatic(
        "mission ownership",
        "Provide the recorded mission owner before creating or deciding the mission.",
    ),
    "DECISION_INVALID": _automatic(
        "approval decision contract",
        "Choose an allowed approve, defer, or reject decision and retry.",
    ),
    "ARTIFACT_EXISTS": _manual(
        "atomic artifact write",
        "Reuse the identical artifact, choose a new output, or pass explicit `--force` after reviewing the replacement.",
    ),
    "ARTIFACT_INVALID": _automatic(
        "artifact parsing",
        "Repair or regenerate the malformed artifact from its verified source.",
    ),
    "SCHEMA_INVALID": _automatic(
        "artifact schema verification",
        "Regenerate the artifact with the expected schema version; do not coerce it silently.",
    ),
    "HASH_INVALID": _automatic(
        "artifact integrity verification",
        "Restore the original bound artifact or invalidate downstream receipts and regenerate them.",
    ),
    "PRODUCT_GRAPH_GAPS": _manual(
        "Product Graph compilation",
        "Add testable requirements and at least one Gherkin acceptance scenario to the PRD.",
    ),
    "MISSION_BUDGET_INVALID": _automatic(
        "mission budget contract",
        "Lower the requested iterations, wall time, tokens, or cost to the published hard ceiling.",
    ),
    "MISSION_INPUT_DRIFT": _automatic(
        "mission input verification",
        "Restore the bound inputs or create a new mission and invalidate receipts derived from the changed files.",
    ),
    "MISSION_DECISION_OWNER_MISMATCH": _manual(
        "mission execution approval",
        "Use the mission owner or create a separately reviewed mission with the correct owner.",
    ),
    "VALIDATION_OUTSIDE_ROOT": _automatic(
        "validation provenance",
        "Move the validation manifest beneath the mission workspace and retry.",
    ),
    "EVIDENCE_OUTSIDE_ROOT": _automatic(
        "evidence provenance",
        "Use evidence files beneath the mission workspace so hashes are locally reviewable.",
    ),
    "EVIDENCE_MISSING": _automatic(
        "completion evidence",
        "Produce the missing deterministic evidence file, then run independent verification again.",
    ),
    "VERIFIER_IDENTITY_DISTINCT": _manual(
        "independent verification",
        "Assign a verifier identity distinct from the creator and rerun from the bounded review context.",
    ),
    "CREATOR_VERIFIER_CONTEXT_WALL": _automatic(
        "verifier context boundary",
        "Remove creator-private context and provide only the allowed mission, diff, and evidence inputs.",
    ),
    "NO_FINISH_CONTRACT": _automatic(
        "mission completion",
        "Pass every declared criterion exactly once with non-empty local evidence; do not weaken the criteria.",
    ),
    "E_INPUT": _automatic(
        "CLI input",
        "Correct the referenced path or JSON input and retry the same command.",
    ),
    "PACK_JSON_INVALID": _automatic(
        "capability pack parsing",
        "Repair the named structured pack file and rerun pack validation.",
    ),
    "PACK_VALIDATION_FAILED": _automatic(
        "capability pack verification",
        "Repair the first structural, signature, golden, canary, UX-state, or mutation failure and validate again.",
    ),
    "PACK_SIGNATURE_INVALID": _manual(
        "capability pack trust",
        "Restore the signed bytes or obtain a new reviewed signature from a trusted pack publisher.",
    ),
    "PACK_BUILTINS_MISSING": _automatic(
        "installed package data",
        "Reinstall a complete wheel containing factoryline/builtin_packs and rerun factory pack list.",
    ),
    "PACK_EXISTS": _manual(
        "capability pack installation",
        "Keep the installed pack or retry with explicit --force after reviewing the signed replacement.",
    ),
    "PACK_PATH_INVALID": _automatic(
        "capability pack installation boundary",
        "Use a simple pack id with no path separators or traversal components.",
    ),
    "PACK_BACKUP_EXISTS": _manual(
        "capability pack recovery",
        "Inspect and recover the named backup before another installation attempt.",
    ),
    "PACK_INSTALL_FAILED": _manual(
        "capability pack atomic installation",
        "Inspect the causal filesystem error; the prior install was restored when PACK_ROLLBACK_RESTORED is present.",
    ),
    "HOLLOW_PACK_VALIDATOR": _manual(
        "capability pack mutation proof",
        "Strengthen the structural validator until every declared pack mutation is rejected.",
    ),
    "MIGRATION_READINESS_INPUT": _automatic(
        "migration readiness contract",
        "Declare every readiness lane with an argv command and local executable evidence.",
    ),
    "MIGRATION_AGENT_NOT_READY": _manual(
        "migration readiness gate",
        "Run and attach proof for every missing or unverified readiness lane before creating a migration mission.",
    ),
    "MIGRATION_READINESS_DRIFT": _automatic(
        "migration readiness evidence",
        "Restore the bound evidence or regenerate the readiness receipt from current executable proof.",
    ),
    "MIGRATION_EVIDENCE_OUTSIDE_ROOT": _automatic(
        "migration evidence boundary",
        "Move the evidence beneath the repository root and regenerate its receipt.",
    ),
    "BROWSER_FLOW_INVALID": _automatic(
        "computer-control verification",
        "Rerun the declared browser flow with a fresh verifier until URL, click bound, assertions, and artifact hashes all pass.",
    ),
    "REPOSITORY_CONTEXT_GIT_REQUIRED": _automatic(
        "AutoWiki and Lore source",
        "Run inside a Git worktree so context can be generated from tracked files, ADRs, and commit history.",
    ),
    "FEEDBACK_INPUT_INVALID": _automatic(
        "outcome feedback contract",
        "Provide a mission id, metric, observed value, target, and local measured evidence.",
    ),
    "LEARNING_TASK_INVALID": _automatic(
        "learning task contract",
        "Provide a stable task id, recorded owner, and concrete objective.",
    ),
    "MILESTONE_CONTRACT_INVALID": _automatic(
        "milestone contract",
        "Declare ordered milestones with unique ids and one or more id-bearing criteria.",
    ),
    "MILESTONE_UNKNOWN": _automatic(
        "milestone selection",
        "Choose a milestone declared by the bound learning task.",
    ),
    "MILESTONE_ORDER_BLOCKED": _manual(
        "milestone gate",
        "Promote valid evidence for each preceding milestone before continuing.",
    ),
    "INSTRUCTION_CANDIDATE_INVALID": _automatic(
        "instruction candidate",
        "Provide a worker identity and a bounded unique instruction list.",
    ),
    "OUTCOME_OUTSIDE_ROOT": _automatic(
        "learning provenance",
        "Move worker outcome evidence beneath the task workspace before proposing instructions.",
    ),
    "VALIDATOR_IDENTITY_DISTINCT": _manual(
        "independent learning validation",
        "Assign a validator distinct from the worker that proposed the instruction candidate.",
    ),
    "MILESTONE_VALIDATION_INCOMPLETE": _automatic(
        "milestone validation",
        "Validate every criterion exactly once with passing, hash-bound evidence.",
    ),
    "PROMOTER_IDENTITY_DISTINCT": _manual(
        "instruction promotion authority",
        "Use three distinct identities for worker, validator, and recorded human owner.",
    ),
    "WORKER_ID_INVALID": _automatic(
        "fresh worker packet",
        "Provide a non-empty identity for the new isolated worker.",
    ),
    "SEARCH_VARIANT_INVALID": _automatic(
        "learning search policy",
        "Choose ASHA, Hyperband, or BOHB explicitly.",
    ),
    "SEARCH_SPACE_INVALID": _automatic(
        "six-dimension search contract",
        "Declare one or more non-empty candidate lists under the published d1-d6 dimensions.",
    ),
    "SEARCH_BUDGET_INVALID": _automatic(
        "learning search budget",
        "Use positive bounded resources, concurrency, samples, grace period, and reduction factor.",
    ),
}


def explain_failure(
    code: str, reason: str, *, errors: Iterable[str] = ()
) -> dict[str, Any]:
    """Return one stable causal summary shared by humans and coding loops."""
    point, next_action, auto_correctable = _GUIDANCE.get(
        code,
        (
            "workflow verification",
            "Inspect the causal code and evidence, repair the earliest failed stage, then rerun that stage.",
            False,
        ),
    )
    evidence = [str(item) for item in errors if str(item)]
    return {
        "schema": "factory.failure_summary.v1",
        "point_of_failure": point,
        "causal_code": code,
        "why": reason,
        "evidence": evidence,
        "auto_correctable": auto_correctable,
        "next_action": next_action,
        "loop_instruction": "Repair the earliest causal failure only; preserve stronger gates and rerun the failed stage before continuing.",
    }


_CI_PREFIX = re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]+Z ?|\x1b\[[0-9;]*[A-Za-z]")
# (kind, pattern, fold): fold=False keeps digits that identify the failure
# (test node ids, rule codes); only hashes and UUIDs are folded there.
_CI_KEYS = (
    ("pytest", re.compile(r"^FAILED (\S+)"), False),
    ("assertion", re.compile(r"^E\s+(\w*(?:Error|Exception)\b.*)"), True),
    ("exception", re.compile(r"^(\w+(?:Error|Exception): .*)$"), True),
    ("node-test", re.compile(r"^not ok \d+ - (.+)$"), False),
    ("format", re.compile(r"^Would reformat: (\S+)"), False),
    ("lint", re.compile(r"^(\S+\.\w+):\d+:\d+: ([A-Z]+\d+)"), False),
)
_CI_IDS = (
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f-]{27}\b"), "U"),
    (re.compile(r"\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{7,64}\b"), "H"),
    (re.compile(r"\\"), "/"),
)
# Counts, sizes, durations and line numbers vary run to run; short integers
# such as HTTP statuses or version suffixes stay.
_CI_NUMBERS = re.compile(r"\b\d+\.\d+(?:\.\d+)*\b|\b\d{4,}\b")
_CI_JOB_NOISE = re.compile(
    r"\((?:[\w.-]+, )*[\w.-]+\)|\b(?:windows|ubuntu|macos)(?:-latest)?\b|python \d[\d.]*|shard \d+/\d+",
    re.IGNORECASE,
)
_CI_EXIT = re.compile(r"^##\[error\]Process completed with exit code")


def _ci_normal(text: str, fold: bool = True) -> str:
    for pattern, replacement in _CI_IDS:
        text = pattern.sub(replacement, text)
    if fold:
        text = _CI_NUMBERS.sub("N", text)
    return " ".join(text.split())[:240]


def _ci_section(lines: list[str]) -> list[str]:
    """The failing step's output: from its group header to the step's exit error."""
    errors = [i for i, line in enumerate(lines) if line.startswith("##[error]")]
    exits = [i for i in errors if _CI_EXIT.match(lines[i])]
    end = (exits or errors or [len(lines)])[0]
    start = max(
        (i for i in range(end) if lines[i].startswith("##[endgroup]")), default=0
    )
    return lines[start:end]


def _ci_keys(lines: list[str]) -> tuple[set[str], str | None]:
    keys, kind = set(), None
    for line in lines:
        for name, pattern, fold in _CI_KEYS:
            if match := pattern.match(line):
                keys.add(_ci_normal(" ".join(match.groups()), fold))
                kind = kind or name
                break
    if not keys:
        tail = [line for line in lines if line and not line.startswith("##[")]
        keys = {_ci_normal(line) for line in tail[-3:]}
        kind = "tail" if keys else None
    return keys, kind


def ci_failure_signature(
    log: str, workflow: str, job: str, step: str
) -> dict[str, Any]:
    """Normalise one failed CI job into a content-only signature; volatile ids and counts are folded."""
    lines = [_CI_PREFIX.sub("", line).strip() for line in log.splitlines()]
    keys, kind = _ci_keys(_ci_section(lines))
    identity = {
        "workflow": workflow,
        "job": " ".join(_CI_JOB_NOISE.sub("", job).split()),
        "step": _ci_normal(" ".join(_CI_JOB_NOISE.sub("", step).split())),
    }
    ordered = sorted(keys)
    return {
        "schema": "factory.ci-failure-signature.v1",
        **identity,
        "kind": kind,
        "keys": ordered[:12],
        "key_count": len(ordered),
        "signature_sha256": _ci_sha({**identity, "keys": ordered}),
        "family_sha256": _ci_sha({**identity, "kind": kind}),
    }


def _ci_sha(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _hex64(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _verified_fix_receipt(receipt: Any) -> bool:
    """An executed, passing fix-workflow receipt with its reproduction and repair evidence bound.

    The receipt is self-hashed, not signed: this proves completeness and
    internal consistency, so recalled repairs remain leads for a human.
    """
    if (
        not isinstance(receipt, dict)
        or receipt.get("schema") != "factory.fix-workflow.v1"
    ):
        return False
    core = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
    reproduction = receipt.get("reproduction") or {}
    repair = receipt.get("repair") or {}
    return (
        receipt.get("marker") == "FIX_WORKFLOW_RECEIPT"
        and (receipt.get("mode"), receipt.get("state")) == ("execute", "PASS")
        and reproduction.get("observed") is True
        and _hex64(reproduction.get("receipt_sha256"))
        and _hex64(receipt.get("contract_sha256"))
        and _hex64(repair.get("candidate_receipt_sha256"))
        and receipt.get("receipt_sha256") == canonical_sha(core)
    )


_CI_INDEX_MAX_BYTES = 16 * 1024 * 1024


def _ci_index(index: Path) -> tuple[list[dict[str, Any]], bool]:
    """Read the hash-chained index; any edited, reordered or foreign line breaks it."""
    if not index.is_file():
        return [], True
    if index.stat().st_size > _CI_INDEX_MAX_BYTES:
        return [], False
    entries, previous = [], ""
    for line in index.read_text(encoding="utf-8").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            return entries, False
        core = {key: value for key, value in entry.items() if key != "entry_sha256"}
        if entry.get("previous_sha256") != previous or entry.get(
            "entry_sha256"
        ) != _ci_sha(core):
            return entries, False
        entries.append(entry)
        previous = entry["entry_sha256"]
    return entries, True


def remember_ci_repair(
    index: Path,
    signature: dict[str, Any],
    receipt: Any,
    receipt_path: str | None = None,
) -> dict[str, Any]:
    """Append a failure signature with its executed, passing fix receipt; anything else is refused."""
    if not _verified_fix_receipt(receipt):
        raise ValueError(
            "fix receipt is not an executed, passing fix-workflow receipt with bound reproduction and repair evidence"
        )
    if not signature.get("kind"):
        raise ValueError("an empty failure signature cannot be remembered")
    entries, intact = _ci_index(index)
    if not intact:
        raise ValueError(
            "the failure index is not an intact hash chain; refusing to extend it"
        )
    for entry in entries:
        if (entry["signature_sha256"], entry["fix_receipt_sha256"]) == (
            signature["signature_sha256"],
            receipt["receipt_sha256"],
        ):
            return entry
    core = {
        "signature_sha256": signature["signature_sha256"],
        "family_sha256": signature["family_sha256"],
        "fix_receipt_sha256": receipt["receipt_sha256"],
        "fix_id": receipt.get("fix_id"),
        "fix_receipt_path": receipt_path,
        "previous_sha256": entries[-1]["entry_sha256"] if entries else "",
    }
    entry = {**core, "entry_sha256": _ci_sha(core)}
    index.parent.mkdir(parents=True, exist_ok=True)
    with index.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def triage_ci_failure(index: Path, signature: dict[str, Any]) -> dict[str, Any]:
    """Recall earlier recorded repairs for this signature; the result is a lead for a human, never an action."""
    entries, intact = _ci_index(index)
    exact = [
        e for e in entries if e["signature_sha256"] == signature["signature_sha256"]
    ]
    family = [e for e in entries if e["family_sha256"] == signature["family_sha256"]]
    known = bool(exact) and intact and bool(signature.get("kind"))
    return {
        "schema": "factory.ci-failure-triage.v1",
        "signature": signature,
        "status": "KNOWN_FAILURE" if known else "REQUIRES_HUMAN_ATTENTION",
        "index_intact": intact,
        "recorded_repairs": exact if known else [],
        "similar_repairs": [e for e in family if e not in exact][:5],
        "authority": "none",
        "next_action": "Re-run the recalled fix workflow against this failure before applying anything."
        if known
        else "Diagnose the failure; record the executed, passing fix receipt so the next recurrence is recalled.",
    }


def nothing_staged(git, root, deadline) -> str:
    """Tell an empty check what to do next, from the working tree."""
    try:
        changed = len(git(root, deadline, "status", "--porcelain").splitlines())
    except ValueError:  # a slow or unreadable status only shortens the hint
        return "Nothing staged. No checks ran."
    if changed:
        hint = f"{changed} changed file(s) are not staged. Run git add, then factory check."
    else:
        hint = "To check committed work, run factory check --since <base branch>."
    return f"Nothing staged. No checks ran. {hint}"


def _queue_signal(pr):
    nodes = pr["commits"]["nodes"]
    ref = pr["headRef"]
    if not ref or len(nodes) != 1:
        return "UNVERIFIED"
    commit = nodes[0]["commit"]
    if not pr["headRefOid"] == ref["target"]["oid"] == commit["oid"]:
        return "UNVERIFIED"
    checks = (commit["statusCheckRollup"] or {}).get("state")
    if checks in {"ERROR", "FAILURE"}:
        return "FIX_CHECKS"
    state = pr["mergeStateStatus"]
    if state == "DIRTY":
        return "CONFLICT"
    if checks in {"PENDING", "EXPECTED"}:
        return "WATCH"
    if checks != "SUCCESS":
        return "UNVERIFIED"
    if pr["reviewDecision"] not in (None, "APPROVED"):
        return "REVIEW"
    if not pr["autoMergeRequest"]:
        return "MANUAL"
    return {"BEHIND": "WAIT_BASE", "CLEAN": "VERIFY", "BLOCKED": "REVIEW"}.get(
        state, "UNVERIFIED"
    )


_QUEUE_LANDING = {"VERIFY", "WATCH", "WAIT_BASE"}
_QUEUE_MAY_LAND = {"VERIFY", "WATCH", "REVIEW", "FORK", "UNVERIFIED"}
_QUEUE_CARRIED = _QUEUE_LANDING | {"FIX_CHECKS", "CONFLICT", "REVIEW", "MANUAL"}


def _queue_contents(pr):
    """Return the PR's commits, or none when the list lacks its own head."""
    rows = (pr.get("contents") or {"nodes": []})["nodes"]
    commits = {row["commit"]["oid"] for row in rows}
    return commits if pr["headRefOid"] in commits else set()


def _queue_lands(item, pr):
    """Report whether a PR can merge without another push, review or approval."""
    return (
        item["auto"]
        and item["action"] in _QUEUE_LANDING
        and pr["reviewDecision"] in (None, "APPROVED")
    )


def _queue_flag_rejected(items, prs):
    """Name each PR with requested changes on every PR that would ship its head."""
    rejected = [
        n for n in sorted(prs) if prs[n]["reviewDecision"] == "CHANGES_REQUESTED"
    ]
    for m, pr in prs.items():
        contents = _queue_contents(pr) if rejected else set()
        held = [n for n in rejected if n != m and items[n]["head_sha"] in contents]
        if held:
            items[m].update(
                warning="BUNDLE_HAS_REQUESTED_CHANGES", requested_changes=held
            )


def _queue_waits(item):
    """A bundle with requested changes needs that review, not another CI run."""
    return item["action"] == "WAIT_BASE" and "requested_changes" not in item


def _queue_carry(items, prs):
    """Mark PRs whose exact head a landing PR already contains.

    An unlisted commit only hides a match, so truncated history never invents one.
    """
    _queue_flag_rejected(items, prs)
    landing = [n for n, pr in prs.items() if _queue_lands(items[n], pr)]
    contents = {n: _queue_contents(prs[n]) for n in landing}
    carried = {}
    for n, item in items.items():
        head = item["head_sha"]
        holders = [
            m
            for m in landing
            if m != n
            and head in contents[m]
            and (items[m]["head_sha"] != head or m < n)
        ]
        rejected = prs[n]["reviewDecision"] == "CHANGES_REQUESTED"
        if holders and not rejected and item["action"] in _QUEUE_CARRIED:
            # The widest holder is the bundle; a holder inside it lands with it.
            carried[n] = max(holders, key=lambda m: (len(contents[m]), -m))
            _queue_warn_squash(holders, items, prs)
    for n, holder in carried.items():
        items[n].update(action="CARRIED", carried_by=holder)
    return Counter(carried.values())


def _queue_warn_squash(holders, items, prs):
    """Any holder may merge first, so each one needs a merge commit."""
    for m in holders:
        if prs[m]["autoMergeRequest"].get("mergeMethod") not in (None, "MERGE"):
            items[m].setdefault("warning", "BUNDLE_NEEDS_MERGE_COMMIT")


def _queue_files(pr):
    """Return every changed path, or None when the list may miss one.

    GitHub lists a renamed file by its new path only.
    """
    files = pr.get("files")
    if not files or files["totalCount"] != len(files["nodes"]):
        return None
    if any(row.get("changeType") == "RENAMED" for row in files["nodes"]):
        return None
    paths = {row["path"] for row in files["nodes"]}
    return paths if all(isinstance(p, str) and p for p in paths) else None


def _queue_claimed(items, prs):
    """Collect files of PRs that may merge first, or None when any is unknown."""
    claimed = set()
    for n, item in items.items():
        if not item["auto"] or item["action"] not in _QUEUE_MAY_LAND:
            continue
        paths = _queue_files(prs[n])
        if item["action"] == "UNVERIFIED" or paths is None:
            return None
        claimed |= paths
    return claimed


def _queue_batch(items, prs):
    """Pick green, behind PRs that share no file, so one CI run can test them all."""
    waiting = [n for n in sorted(items) if _queue_waits(items[n])]
    claimed = _queue_claimed(items, prs)
    if claimed is None:
        return []
    batch = []
    for n in waiting:
        paths = _queue_files(prs[n])
        if paths and claimed.isdisjoint(paths):
            batch.append(n)
            claimed |= paths
    return batch if len(batch) > 1 else []


# What the database check could not follow, not something it found wrong. Unread
# files, parse errors, limits, conflicts and any new kind stay out of this list.
_UNTRACED_DATABASE_GAPS = {
    "database_dialect_confirmation_required",
    "python_connection_alias_unsupported",
    "python_connection_escape_schema_unknown",
    "python_connection_escaped_schema_unproven",
    "python_connection_method_unsupported",
    "python_dynamic_or_unwrapped_sql",
    "python_execute_argument_effect_unproven",
    "python_execute_comprehension_scope_unsupported",
    "python_execute_nested_scope_unsupported",
    "python_execute_receiver_unproven",
    "python_execute_target_changed_during_arguments",
    "python_executed_non_query_unsupported",
    "python_guarded_schema_effect_unknown",
    "query_table_unresolved",
}


def only_untraced_database_gaps(database: dict) -> bool:
    """Both scan entry points must preserve evidence of a local schema mismatch."""
    kinds = {gap.partition(":")[0] for gap in database.get("gaps") or []}
    if not kinds or kinds - _UNTRACED_DATABASE_GAPS:
        return False
    if "query_table_unresolved" not in kinds:
        return True
    return not (
        database.get("tables")
        or database.get("operations")
        or any(
            query.get("local_schema_miss") for query in database.get("queries") or []
        )
    )


def untraced_database_details(database: dict) -> list[str]:
    """Return the gaps when every one is an untraced detail, else nothing.

    Once some schema was read, a query on a missing table may be a real mistake.
    """
    gaps = database.get("gaps") or []
    discovery = database.get("discovery") or {}
    if (
        database.get("status") != "INCOMPLETE"
        or discovery.get("inventory_complete") is not True
        or discovery.get("python_sources_complete") is not True
        or not only_untraced_database_gaps(database)
    ):
        return []
    return list(gaps)


def _every_source_was_read(result):
    unread = ("parse_errors", "unreadable_sources", "oversized_sources")
    coverage = result.get("audit_coverage") or {}
    return coverage.get("complete") is True and not any(map(result.get, unread))


def evidence_is_settled(result, collection_authoritative):
    """Rule out every other cause of an incomplete report by name.

    The report state keeps one cause, so a database gap could hide another.
    """
    oracle = result.get("oracle_context") or {}
    collection = oracle.get("pytest_collection") or {}
    tenant = (result.get("tenant_read_contract") or {}).get("configuration") or {}
    return (
        tenant.get("state") == "loaded"
        and collection.get("capture_state") == "stable_pre_post"
        and collection_authoritative(collection)
        and collection_authoritative(oracle.get("static_pytest_collection"))
        and _every_source_was_read(result)
    )


def print_database_notes(report: dict) -> None:
    """Show unverified database details under a check result."""
    for note in filter(None, (r.get("database_note") for r in report["lanes"])):
        print(f"  Database details not verified: {note['total']} (note only)")
        for gap in note["gaps"]:
            print(f"    {ascii(gap)[1:-1]}")


# --- Hook answers and the per-session ledger -------------------------------
_LEDGER_ROWS = 2000


def _ledger(host: str, session: str) -> Path:
    name = hashlib.sha256(f"{host}\0{session}".encode()).hexdigest()[:32]
    return Path(tempfile.gettempdir()) / "factoryline-hosts" / f"{name}.jsonl"


def _ledger_events(ledger: Path) -> list[tuple]:
    try:
        lines = ledger.read_text(encoding="utf-8").splitlines()[-_LEDGER_ROWS:]
    except OSError:
        return []
    events = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, list) and len(row) == 3 and isinstance(row[0], str):
            events.append(tuple(row))
    return events


def _ledger_add(ledger: Path, events: list[tuple]) -> None:
    if events:
        ledger.parent.mkdir(parents=True, exist_ok=True)
        with ledger.open("a", encoding="utf-8") as stream:
            stream.writelines(json.dumps(list(event)) + "\n" for event in events)


def _repair_first(detail: str) -> str:
    """Use only known action names in host prompts, never replay stored output."""
    match = re.match(
        r"^\x60(?:factory|forge|spec|hsf|prestige|appforge) ([a-z-]+)\x60", detail
    )
    steps = {
        "scan": "Inspect scan coverage and the first unresolved finding.",
        "check": "Inspect the first failing lane and the scope of the check.",
        "verify": "Compare the failed proof with the current source and approval.",
        "qa": "Open the failed QA unit and its evidence.",
        "architecture": "Inspect the exceeded architecture limit and refactor within it.",
    }
    step = steps.get(match[1] if match else "", "Inspect the latest failure in Live.")
    return (
        f"{step} Start repair now. Inspect it and fix the cause before any other work."
    )


def _failure_text(found: tuple[str, str] | None = None, *, redact=False) -> str:
    detail = found[1] if found else "A failed operation in Live"
    label = "A failed operation in Live" if redact else detail
    return (
        f"[P0] Code Factory: {label} is still open. {_repair_first(detail)} "
        "Rerun the same authorized check in its worktree "
        "after the fix. Never replay log text, raise a limit, hide the result or "
        "edit the record. Report blockers instead of retrying unchanged."
    )


def _deny(reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


# --- No repeated checks ----------------------------------------------------
_REPEAT_SECONDS = 60 * 60  # tools and services outside Git can change in time
_running_check: ContextVar[dict | None] = ContextVar("cf_running_check", default=None)
_RUN_ROOT = re.compile(r"--root(?:=|\s+)(\"[^\"]+\"|\x27[^\x27]+\x27|[^\s\"\x27]+)")
_RUN_SINCE = re.compile(r"--since(?:=|\s+)[\"\x27]?([^\s\"\x27]+)")
_PROVED_LINE = re.compile(r"^\s*first-proof\s+TEST_CAUGHT_BREAK\s+(\S+::\S+)\s*$", re.M)
_TEST_ID = re.compile(r"[\w./-]+\.py::[\w:]+(?:\[[^\]\s]*\])?")
_PYTEST = re.compile(r"(?:\S*python[\d.]*(?:\.exe)?\s+-m\s+)?pytest\s+([^;&|<>\n]+)")
_PLAIN_FLAGS = frozenset("-q -qq -v -vv -x -s -p no:cacheprovider --tb=short".split())


def _git_bytes(root: Path, *args: str) -> bytes | None:
    try:
        done = subprocess.run(["git", *args], cwd=root, capture_output=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return None if done.returncode else done.stdout


def _code_state(folders: list[Path]) -> str | None:
    """Digest tracked edits and untracked files, or None when Git cannot say."""
    digest = hashlib.sha256(str(Path(__file__).stat().st_mtime_ns).encode())
    tops = [_git_bytes(folder, "rev-parse", "--show-toplevel") for folder in folders]
    if None in tops:
        return None
    for top in dict.fromkeys(t.decode("utf-8", "replace").strip() for t in tops if t):
        root = Path(top)
        others = _git_bytes(root, "ls-files", "--others", "--exclude-standard", "-z")
        head = _git_bytes(root, "rev-parse", "HEAD")
        changes = _git_bytes(root, "diff", "HEAD", "--binary")
        staged = _git_bytes(root, "diff", "--cached", "--binary")
        if None in (others, head, changes, staged):
            return None
        for part in (top.encode(), head, changes, staged, others):
            digest.update(f"{len(part)}\0".encode() + part)
        for name in filter(None, others.decode("utf-8", "replace").split("\0")):
            try:
                info = (root / name).stat()
            except OSError:
                return None
            digest.update(f"{info.st_size}:{info.st_mtime_ns}\0".encode())
    return digest.hexdigest()


def _run_identity(event: dict[str, Any]) -> tuple[Path, str, str] | None:
    """Return this session's run ledger, the command's key and the code state."""
    folder = Path(str(event.get("cwd") or ".")).resolve()
    command = " ".join(str(event["tool_input"]["command"]).split())
    roots = [] if "argv" in event else _RUN_ROOT.findall(command)
    named = [folder / m.strip('"\x27') for m in roots]
    state = _code_state(list(dict.fromkeys([folder, *(p.resolve() for p in named)])))
    # A base such as origin/main can move while the command stays the same.
    bases = [
        _git_bytes(
            (named or [folder])[0], "rev-parse", "--verify", f"{base}^{{commit}}"
        )
        for base in _RUN_SINCE.findall(command)
    ]
    if state is None or None in bases:
        return None
    state = hashlib.sha256(b"\0".join([state.encode(), *bases])).hexdigest()
    identity = json.dumps(event["argv"]) if "argv" in event else command
    key = hashlib.sha256(f"{folder}\0{identity}".encode()).hexdigest()[:24]
    return _ledger("claude-runs", str(event.get("session_id") or folder)), key, state


def _selected_tests(command: str) -> set[str]:
    """The tests a plain pytest command names. Any other option may change the run."""
    found = _PYTEST.fullmatch(command.strip())
    words = [w.strip('"\x27') for w in found[1].split()] if found else []
    names = {w.replace("\\", "/") for w in words if w not in _PLAIN_FLAGS}
    return names if all(_TEST_ID.fullmatch(name) for name in names) else set()


def _proved_tests(output: str) -> list[str]:
    """Tests a check names in its own First Proof lane as caught, never a mention."""
    try:
        report = json.JSONDecoder().raw_decode(output, output.index("{"))[0]
        lanes = [lane for lane in report["lanes"] if isinstance(lane, dict)]
    except (ValueError, LookupError, TypeError, RecursionError):
        return _PROVED_LINE.findall(output)
    caught = [n for n in lanes if n.get("state") == "TEST_CAUGHT_BREAK"]
    return [str(n["test"]) for n in caught if n.get("test")]


def _repeat_guard(event: dict[str, Any], name: str | None) -> dict[str, Any]:
    """Refuse a check that already has its answer for this exact code."""
    if not name or not (run := _run_identity(event)):
        return {}
    (ledger, key, state), now = run, time.time()
    history = _ledger_events(ledger)
    fresh = {
        event_name
        for kind, event_name, when in history
        if kind == "answered" and _fresh_answer(event_name, when, now)
    }
    tests = _selected_tests(str(event["tool_input"]["command"]))
    if f"{key}:{state}" in fresh:
        event["prior"] = _prior_result(history, f"{key}:{state}", now)
        return _deny(
            f"Code Factory: this {name} run already finished on this exact code. Use "
            "that result. Run it again after the code changes."
        )
    if tests and all(f"{test}:{state}" in fresh for test in tests):
        return _deny(
            "Code Factory: `factory check` already ran these tests on this exact code "
            "and they passed. Use that result."
        )
    event["started_key"] = f"{key}:{state}"
    _ledger_add(ledger, [("started", event["started_key"], now)])
    return {}


def _fresh_answer(name, when, now):
    return (
        isinstance(name, str)
        and type(when) in (int, float)
        and 0 <= now - when < _REPEAT_SECONDS
    )


def _prior_result(history, key, now):
    """Only return a pointer from the same ledger write as the latest answer."""
    for kind, value, when in reversed(history):
        if not _fresh_answer(value, when, now):
            continue
        if kind == "answered" and value == key:
            break
        if kind == "receipt" and value.startswith(key + ":"):
            prior = value[len(key) + 1 :]
            if re.fullmatch(r"(PASS|WARN):[0-9a-f]{64}", prior):
                return prior.split(":")
    return None


def _unchanged_message(as_json, prior=None):
    text = "This check already finished on this exact code. Use that result."
    report = {
        "schema": "factory.check-unchanged.v1",
        "verdict": "UNCHANGED",
        "actions": [text],
        "release_approval": False,
    }
    if prior:
        report.update(prior_verdict=prior[0], prior_receipt_sha256=prior[1])
        text += f" Prior {prior[0]} receipt {prior[1]}."
    return json.dumps(report, sort_keys=True) if as_json else f"UNCHANGED  {text}"


def _completed_warning(output):
    try:
        report = json.loads(output)
    except (ValueError, RecursionError):
        lines = output.strip().splitlines()
        return bool(lines and re.match(r"WARN\b", lines[0])) and all(
            not line or line[0].isspace() for line in lines[1:]
        )
    return isinstance(report, dict) and report.get("verdict") == "WARN"


def _remember_run(event: dict[str, Any], name: str | None, passed: Any) -> None:
    """Record a finished foreground check, unless the code changed while it ran."""
    inputs, response = event.get("tool_input") or {}, event.get("tool_response")
    output = response.get("stdout") if isinstance(response, dict) else response
    output, cf = str(output or ""), str(name).split()[0] in ("factory", "forge")
    if not name or inputs.get("run_in_background") or "|" in str(inputs["command"]):
        return
    if not passed(name, output, response) and not (cf and _completed_warning(output)):
        return
    if not (run := _run_identity(event)):
        return
    ledger, key, state = run
    begun = [n for k, n, _ in _ledger_events(ledger) if k == "started"]
    if f"{key}:{state}" not in begun or (
        "argv" in event and event.get("started_key") != f"{key}:{state}"
    ):
        return
    names = [key, *(_proved_tests(output) if cf else ())]
    now = time.time()
    rows = [("answered", f"{n}:{state}", now) for n in names]
    if "argv" in event and (prior := event.get("reported")):
        rows.append(("receipt", f"{key}:{state}:{prior[0]}:{prior[1]}", now))
    _ledger_add(ledger, rows)
