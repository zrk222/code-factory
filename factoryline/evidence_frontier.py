"""Deterministic next-evidence selection for verified repair candidates.

Evidence Frontier consumes a sealed ProofSearch evaluation and ranks supplied
experiment hypotheses by the number of viable candidate pairs they can
separate. It never generates code, executes commands, or changes a workspace.
"""

from __future__ import annotations


import ast
from collections import Counter
from heapq import nsmallest
from itertools import chain, combinations
from keyword import iskeyword
from pathlib import Path
from typing import Any
import hashlib
import json
import re

import tempfile
from . import read_bounded
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _digest
from . import CodedError


def _relevance(text, names):
    if not text.strip() or text.lstrip().startswith("#"):
        return 0
    words = set(re.findall(r"[A-Za-z_]\w{3,}", text))
    score = sum(min(4, names[w]) for w in words if "_" in w or w.lower() != w)
    definition = re.match(r"(?:async\s+def|def|class)\s+(\w+)", text.strip())
    if definition and names[definition[1]]:
        score += 20
    return min(35, score)


def _span_scores(files, issue, anchors):
    names = Counter(re.findall(r"[A-Za-z_]\w{3,}", issue))
    # Short names are often prose, so require explicit call syntax.
    names.update(re.findall(r"\b([A-Za-z_]\w{0,2})\s*\(", issue))
    rank = Counter()
    for name, body in files.items():
        for n, text in enumerate(body, 1):
            if value := _relevance(text, names):
                rank[name, n] = value
        for path, line in anchors:
            if path == name and 1 <= line <= len(body):
                rank[name, line] += 100
    return rank.most_common()


def _admit_tied_file(chosen, loc, weight):
    """At the cutoff, trade a repeated file for an unseen file of equal relevance."""
    if weight >= 100 or any(site[0] == loc[0] for site, _ in chosen):
        return
    counts = Counter(site[0] for site, _ in chosen)
    for i, (site, score) in reversed(list(enumerate(chosen))):
        if score == weight and counts[site[0]] > 1:
            chosen.pop(i)
            chosen.append((loc, weight))
            return


def rank_source_spans(files, issue, anchors):
    """Rank up to six distinct source sites by issue terms and explicit anchors."""
    chosen = []
    for loc, weight in _span_scores(files, issue, anchors):
        if len(chosen) == 6:
            if weight < chosen[-1][1]:
                break
            _admit_tied_file(chosen, loc, weight)
            continue
        if weight < 100 and any(
            f == loc[0] and abs(n - loc[1]) < 8 for (f, n), _ in chosen
        ):
            continue
        chosen.append((loc, weight))
    return [site for site, _ in chosen]


def advisory_source_locations(judgment, files):
    """Collect source-bound locations after judgment schema validation."""
    if judgment["verdict"] != "BLOCK":
        return set()
    return {
        (f["file"], f["line"])
        for f in judgment["findings"]
        if 1 <= f["line"] <= len(files.get(f["file"], ()))
        and files[f["file"]][f["line"] - 1].strip()
    }


def _trace_sites(validated, primary_paths):
    """Each reviewer contributes at most one suggestion per source-bound line."""
    sites = set()
    for finding in validated.values():
        evidence = finding.get("counterexample")
        trace = evidence and evidence.get("trace")
        if isinstance(trace, list):
            sites.update(
                (site["file"], site["line"])
                for site in trace
                if primary_paths is None or site["file"] in primary_paths
            )
    return sites


def candidate_review_routes(
    packet, review_digests, candidate_sets, confirmed, validated, *, primary_paths=None
):
    """Select at most six unresolved locations without exposing peer judgments."""
    primary = Counter(loc for group in candidate_sets for loc in group - confirmed)
    traces = [_trace_sites(group, primary_paths) - confirmed for group in validated]
    shared = Counter()
    for left, right in zip(traces[::2], traces[1::2], strict=True):
        shared.update(left & right)
    # Reserve up to two slots for corroborated traces, even at maximum primary fan-out.
    extra = shared.keys() - primary.keys()
    reserve = sorted(extra, key=lambda loc: (-shared[loc], loc))[:2]
    ranked = sorted(primary, key=lambda loc: (-primary[loc], -shared[loc], loc))
    selected = ranked[: 6 - len(reserve)] + reserve
    remaining = set().union(*traces) - primary.keys() - set(reserve)
    selected.extend(sorted(remaining)[: 6 - len(selected)])
    routes = [dict(file=path, line=line) for path, line in selected]
    return routes, hashlib.sha256(
        _canonical([packet, review_digests, routes])
    ).hexdigest()


REQUEST_SCHEMA = "factory.evidence-frontier-request.v1"
EVALUATION_SCHEMA = "factory.proofsearch-evaluation.v1"
FRONTIER_SCHEMA = "factory.evidence-frontier.v1"
MAX_SOURCE_BYTES = 2_097_152
MAX_EXPERIMENTS = 64
MAX_ELAPSED_MS = 1_000_000
_SHA = re.compile(r"^[0-9a-f]{64}$")
_OUTCOMES = frozenset({"pass", "fail", "unknown"})
_KINDS = frozenset({"inspection", "mutation", "replay", "test"})
_AUTHORITY = {
    "code_generation": False,
    "command_execution": False,
    "workspace_mutation": False,
    "test_mutation": False,
    "checkpoint_mutation": False,
    "approval": False,
    "merge": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


class EvidenceFrontierError(CodedError):
    """Closed, user-correctable Evidence Frontier contract failure."""


class ProofSearchError(CodedError):
    """A closed, user-correctable ProofSearch contract failure."""


def _read(source: Path, error, prefix: str, field: str = "") -> bytes:
    if source.is_file():
        with source.open("rb") as handle:
            data = read_bounded(handle, MAX_SOURCE_BYTES)
        if len(data) <= MAX_SOURCE_BYTES:
            return data
    if field:
        raise error(f"{prefix}_EVIDENCE_UNREADABLE", f"{field} is missing or too large")
    raise error(
        f"{prefix}_SOURCE_UNREADABLE", "source is missing or exceeds 2097152 bytes"
    )


def _document(source: Path | bytes, error, prefix: str) -> dict[str, Any]:
    try:
        data = (
            source if isinstance(source, bytes) else _read(Path(source), error, prefix)
        )
        value = json.loads(data.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise error(
            f"{prefix}_SOURCE_UNREADABLE", "source must be readable JSON"
        ) from exc
    if not isinstance(value, dict):
        raise error(f"{prefix}_SOURCE_INVALID", "source root must be one object")
    return value


def _load(path: Path) -> dict[str, Any]:
    return _document(Path(path), EvidenceFrontierError, "EVIDENCE_FRONTIER")


def _load_search(path: Path) -> dict[str, Any]:
    return _document(Path(path), ProofSearchError, "PROOFSEARCH")


def _parse_search(data: bytes) -> dict[str, Any]:
    return _document(data, ProofSearchError, "PROOFSEARCH")


def _bound_bytes(root, relative, expected, field, error, prefix) -> bytes:
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise error(f"{prefix}_PATH_INVALID", f"{field} escapes the workspace")
    data = _read(path, error, prefix, field)
    if hashlib.sha256(data).hexdigest() != expected:
        raise error(
            f"{prefix}_EVIDENCE_HASH_MISMATCH", f"{field} SHA-256 does not match"
        )
    return data


def _proof_bytes(root: Path, relative: str, expected: str, field: str) -> bytes:
    return _bound_bytes(
        root, relative, expected, field, ProofSearchError, "PROOFSEARCH"
    )


def _frontier_bytes(root: Path, relative: str, expected: str, field: str) -> bytes:
    return _bound_bytes(
        root, relative, expected, field, EvidenceFrontierError, "EVIDENCE_FRONTIER"
    )


def _write(payload: dict[str, Any], out: Path) -> None:
    destination = Path(out)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            json.dump(payload, handle, ensure_ascii=False, sort_keys=True, indent=2)
            handle.write("\n")
            temporary = Path(handle.name)
        temporary.replace(destination)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def verify_proofsearch_evaluation(root: Path, evaluation_path: Path) -> dict[str, Any]:
    """Verify a sealed evaluation and every referenced local evidence hash."""
    return _verify_evaluation(Path(root).resolve(), _load_search(evaluation_path))


def _verify_evaluation(workspace: Path, value: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    if value.get("schema") != EVALUATION_SCHEMA:
        errors.append(f"schema must be {EVALUATION_SCHEMA}")
    if value.get("authority") != _AUTHORITY or value.get("apply") is not False:
        errors.append("authority boundary is invalid")
    for candidate in value.get("candidates", []):
        try:
            _proof_bytes(
                workspace,
                candidate["patch"]["path"],
                candidate["patch"]["sha256"],
                "candidate.patch",
            )
            for proof in candidate["proofs"]:
                _proof_bytes(
                    workspace,
                    proof["receipt"]["path"],
                    proof["receipt"]["sha256"],
                    "candidate.proof.receipt",
                )
        except (KeyError, TypeError, ProofSearchError) as exc:
            errors.append(str(exc))
    core = {
        key: value.get(key)
        for key in (
            "schema",
            "plan_sha256",
            "winner",
            "candidates",
            "savings",
            "decision",
            "apply",
            "authority",
        )
    }
    calculated = _digest(core)
    if value.get("evaluation_sha256") != calculated:
        errors.append("evaluation_sha256 does not match canonical evaluation content")
    marker = (
        "PROOFSEARCH_EVALUATION_VERIFIED"
        if not errors
        else "PROOFSEARCH_EVALUATION_INVALID"
    )
    return {
        "schema": "factory.proofsearch-verification.v1",
        "valid": not errors,
        "errors": sorted(set(errors)),
        "evaluation_sha256": calculated,
        "winner": value.get("winner"),
        "marker": marker,
        "markers": [marker, "PROOFSEARCH_AUTHORITY_RETAINED"],
    }


def _text(value: object, field: str, maximum: int = 320) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_SOURCE_INVALID",
            f"{field} must be non-empty and at most {maximum} characters",
        )
    return value.strip()


def _relative(value: object, field: str) -> str:
    path = _text(value, field).replace("\\", "/").removeprefix("./").rstrip("/")
    if (
        not path
        or path.startswith("/")
        or path.startswith("../")
        or "/../" in path
        or re.match(r"^[A-Za-z]:", path)
    ):
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_PATH_INVALID", f"{field} must be workspace-relative"
        )
    return path


def _integer(value: object, field: str, maximum: int) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 <= value <= maximum
    ):
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_SOURCE_INVALID",
            f"{field} must be an integer from 0 through {maximum}",
        )
    return value


def _sha(value: object, field: str) -> str:
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_SOURCE_INVALID",
            f"{field} must be a lowercase SHA-256 digest",
        )
    return value


def _evaluation(
    root: Path, raw: object
) -> tuple[dict[str, Any], dict[str, str], list[str]]:
    if not isinstance(raw, dict) or set(raw) != {"path", "sha256"}:
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_REQUEST_INVALID",
            "evaluation must contain exactly path and sha256",
        )
    path = _relative(raw.get("path"), "evaluation.path")
    digest = _sha(raw.get("sha256"), "evaluation.sha256")
    # Hash, verify and rank the same snapshot even if the file is replaced.
    value = _parse_search(_frontier_bytes(root, path, digest, "evaluation"))
    verification = _verify_evaluation(root, value)
    if verification.get("valid") is not True:
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_EVALUATION_INVALID",
            "evaluation must be a current verified ProofSearch receipt",
        )
    candidates = value.get("candidates")
    if not isinstance(candidates, list):
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_EVALUATION_INVALID", "evaluation candidates are invalid"
        )
    eligible = sorted(
        _text(item.get("candidate_id"), "evaluation.candidate_id", 120)
        for item in candidates
        if isinstance(item, dict) and item.get("eligible") is True
    )
    if not 2 <= len(eligible) <= 12 or len(set(eligible)) != len(eligible):
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_ELIGIBLE_CANDIDATES_REQUIRED",
            "evaluation must contain 2 through 12 unique eligible candidates",
        )
    return value, {"path": path, "sha256": digest}, eligible


def _measurement(root: Path, raw: object, experiment_id: str) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) != {"elapsed_ms", "receipt"}:
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_EXPERIMENT_INVALID",
            f"{experiment_id}.measurement must contain exactly elapsed_ms and receipt",
        )
    receipt = raw.get("receipt")
    if not isinstance(receipt, dict) or set(receipt) != {"path", "sha256"}:
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_EXPERIMENT_INVALID",
            f"{experiment_id}.measurement.receipt must contain exactly path and sha256",
        )
    path = _relative(receipt.get("path"), f"{experiment_id}.measurement.receipt.path")
    digest = _sha(receipt.get("sha256"), f"{experiment_id}.measurement.receipt.sha256")
    _frontier_bytes(root, path, digest, f"{experiment_id}.measurement.receipt")
    return {
        "elapsed_ms": _integer(
            raw.get("elapsed_ms"),
            f"{experiment_id}.measurement.elapsed_ms",
            MAX_ELAPSED_MS,
        ),
        "receipt": {"path": path, "sha256": digest},
    }


def _experiment(
    root: Path, raw: object, eligible: list[str], seen: set[str]
) -> dict[str, Any]:
    if not isinstance(raw, dict) or set(raw) != {
        "experiment_id",
        "kind",
        "description",
        "predictions",
        "measurement",
    }:
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_EXPERIMENT_INVALID",
            "experiment must contain exactly experiment_id, kind, description, predictions, and measurement",
        )
    experiment_id = _text(raw.get("experiment_id"), "experiment_id", 120)
    if experiment_id in seen:
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_EXPERIMENT_DUPLICATE",
            f"duplicate experiment_id: {experiment_id}",
        )
    seen.add(experiment_id)
    kind = _text(raw.get("kind"), f"{experiment_id}.kind", 32)
    if kind not in _KINDS:
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_EXPERIMENT_INVALID",
            f"{experiment_id}.kind must be one of {', '.join(sorted(_KINDS))}",
        )
    predictions = raw.get("predictions")
    if not isinstance(predictions, dict) or set(predictions) != set(eligible):
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_PREDICTION_INVALID",
            f"{experiment_id}.predictions must contain exactly the eligible candidate identifiers",
        )
    normalized = {candidate_id: predictions[candidate_id] for candidate_id in eligible}
    if any(value not in _OUTCOMES for value in normalized.values()):
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_PREDICTION_INVALID",
            f"{experiment_id}.predictions values must be pass, fail, or unknown",
        )
    pairs = list(combinations(eligible, 2))
    separated = sum(
        normalized[left] != "unknown"
        and normalized[right] != "unknown"
        and normalized[left] != normalized[right]
        for left, right in pairs
    )
    return {
        "experiment_id": experiment_id,
        "kind": kind,
        "description": _text(raw.get("description"), f"{experiment_id}.description"),
        "predictions": normalized,
        "measurement": _measurement(root, raw.get("measurement"), experiment_id),
        "separation_count": separated,
        "candidate_pair_count": len(pairs),
    }


def _rank(experiment: dict[str, Any]) -> tuple[object, ...]:
    measurement = experiment["measurement"]
    return (
        -experiment["separation_count"],
        measurement is None,
        measurement["elapsed_ms"] if measurement else 0,
        experiment["experiment_id"],
    )


def _core(
    evaluation: dict[str, str],
    eligible: list[str],
    maximum: int,
    experiments: list[dict[str, Any]],
) -> dict[str, Any]:
    ordered = sorted(experiments, key=_rank)
    for position, experiment in enumerate(ordered, 1):
        experiment["rank"] = position
    chosen = ordered[0] if ordered and ordered[0]["separation_count"] > 0 else None
    return {
        "schema": FRONTIER_SCHEMA,
        "evaluation": evaluation,
        "eligible_candidate_ids": eligible,
        "max_experiments": maximum,
        "experiments": ordered,
        "next_experiment": chosen["experiment_id"] if chosen else None,
        "decision": "next_experiment_selected"
        if chosen
        else "no_discriminating_experiment",
        "savings": {
            "elapsed_ms": None,
            "tokens": None,
            "cost_usd": None,
            "productivity": None,
            "evidence": "unavailable",
        },
        "authority": _AUTHORITY,
    }


def plan_evidence_frontier(root: Path, request_path: Path, out: Path) -> dict[str, Any]:
    """Seal a non-executing next-evidence recommendation from local receipts."""
    workspace = Path(root).resolve()
    request = _load(request_path)
    if request.get("schema") != REQUEST_SCHEMA:
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_REQUEST_INVALID", f"schema must be {REQUEST_SCHEMA}"
        )
    evaluation_value, evaluation, eligible = _evaluation(
        workspace, request.get("evaluation")
    )
    maximum = _integer(
        request.get("max_experiments"), "max_experiments", MAX_EXPERIMENTS
    )
    if maximum < 1:
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_REQUEST_INVALID",
            "max_experiments must be from 1 through 64",
        )
    raw_experiments = request.get("experiments")
    if (
        not isinstance(raw_experiments, list)
        or not 1 <= len(raw_experiments) <= maximum
    ):
        raise EvidenceFrontierError(
            "EVIDENCE_FRONTIER_EXPERIMENT_COUNT",
            "experiments must contain 1 through max_experiments items",
        )
    seen: set[str] = set()
    experiments = [
        _experiment(workspace, item, eligible, seen) for item in raw_experiments
    ]
    core = _core(evaluation, eligible, maximum, experiments)
    chosen = core["next_experiment"]
    marker = (
        "EVIDENCE_FRONTIER_NEXT_EXPERIMENT_SELECTED"
        if chosen
        else "EVIDENCE_FRONTIER_NO_DISCRIMINATING_EXPERIMENT"
    )
    payload = {
        **core,
        "frontier_sha256": _digest(core),
        "marker": marker,
        "markers": [
            marker,
            "EVIDENCE_FRONTIER_PREDICTIONS_UNVERIFIED",
            "EVIDENCE_FRONTIER_AUTHORITY_RETAINED",
            "EVIDENCE_FRONTIER_SAVINGS_UNMEASURED",
        ],
    }
    _write(payload, out)
    return {**payload, "path": str(Path(out))}


def verify_evidence_frontier(root: Path, frontier_path: Path) -> dict[str, Any]:
    """Verify a sealed frontier and its current ProofSearch evaluation binding."""
    workspace = Path(root).resolve()
    value = _load(frontier_path)
    errors: list[str] = []
    if value.get("schema") != FRONTIER_SCHEMA:
        errors.append(f"schema must be {FRONTIER_SCHEMA}")
    if value.get("authority") != _AUTHORITY:
        errors.append("authority boundary is invalid")
    try:
        _, evaluation, eligible = _evaluation(workspace, value.get("evaluation"))
        maximum = _integer(
            value.get("max_experiments"), "max_experiments", MAX_EXPERIMENTS
        )
        experiments = value.get("experiments")
        if not isinstance(experiments, list) or not 1 <= len(experiments) <= maximum:
            raise EvidenceFrontierError(
                "EVIDENCE_FRONTIER_EXPERIMENT_COUNT",
                "experiments must contain 1 through max_experiments items",
            )
        seen: set[str] = set()
        rebuilt = [
            _experiment(
                workspace,
                {
                    key: item.get(key)
                    for key in (
                        "experiment_id",
                        "kind",
                        "description",
                        "predictions",
                        "measurement",
                    )
                },
                eligible,
                seen,
            )
            for item in experiments
            if isinstance(item, dict)
        ]
        if (
            len(rebuilt) != len(experiments)
            or value.get("eligible_candidate_ids") != eligible
        ):
            raise EvidenceFrontierError(
                "EVIDENCE_FRONTIER_SOURCE_INVALID",
                "frontier candidates or experiments are invalid",
            )
        core = _core(evaluation, eligible, maximum, rebuilt)
        if value.get("frontier_sha256") != _digest(core):
            errors.append("frontier_sha256 does not match canonical frontier content")
    except EvidenceFrontierError as exc:
        errors.append(f"{exc.code}: {exc}")
    marker = "EVIDENCE_FRONTIER_VERIFIED" if not errors else "EVIDENCE_FRONTIER_INVALID"
    return {
        "schema": "factory.evidence-frontier-verification.v1",
        "valid": not errors,
        "errors": sorted(set(errors)),
        "frontier_sha256": value.get("frontier_sha256"),
        "next_experiment": value.get("next_experiment"),
        "marker": marker,
        "markers": [marker, "EVIDENCE_FRONTIER_AUTHORITY_RETAINED"],
    }


_ISSUE_STOP = frozenset(
    "the and for with from this that there when then does have has should "
    "would could result results expected actual error problem issue using use "
    "code test tests example return value values function method class file "
    "line version python true false none".split()
)
_BEHAVIOR_NODES = (
    ast.If,
    ast.Compare,
    ast.Return,
    ast.Raise,
    ast.Call,
    ast.Assign,
    ast.AugAssign,
    ast.AnnAssign,
    ast.BoolOp,
    ast.BinOp,
    ast.Subscript,
)
_NAMED_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _issue_words(text):
    """Keep complete identifiers and their component words for issue relevance."""
    words = set()
    for token in re.findall(r"[A-Za-z_]\w*|\d+", text):
        split = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", token).split()
        words.add(token.casefold())
        words.update(x.casefold() for part in split for x in part.split("_"))
    return {
        w for w in words if len(w) > 2 and w not in _ISSUE_STOP and not iskeyword(w)
    }


def _scope_relevance(node, issue_words):
    if not isinstance(node, _NAMED_SCOPES):
        return 0
    if node.name.casefold() in issue_words:
        return 18
    return 8 if len(_issue_words(node.name) & issue_words) >= 2 else 0


def _direct_calls(scope):
    pending = list(ast.iter_child_nodes(scope))
    while pending:
        node = pending.pop()
        if isinstance(node, _NAMED_SCOPES):
            continue
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                yield node.func.id
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in {"self", "cls"}
            ):
                yield node.func.attr
        pending.extend(ast.iter_child_nodes(node))


def _local_helpers(tree, words):
    """Prefer unique local definitions reached from a named relevant scope."""
    definitions = [node for node in ast.walk(tree) if isinstance(node, _NAMED_SCOPES)]
    counts = Counter(node.name for node in definitions)
    return {
        name
        for node in definitions
        if _scope_relevance(node, words)
        for name in _direct_calls(node)
        if counts[name] == 1
    }


def _causal_file(body, issue_words, reported, path, imports):
    terms = [_issue_words(line) & issue_words for line in body]
    common = Counter(word for line in terms for word in line)
    weights = {
        word: min(8, max(1, len(body) // (1 + count))) for word, count in common.items()
    }
    lexical = [sum(weights[w] for w in hits) for hits in terms]
    try:
        tree = ast.parse("\n".join(body))
    except (SyntaxError, ValueError, RecursionError):
        return {}
    if imports is not None:
        _rank_imports(path, tree, imports)
    helpers = _local_helpers(tree, issue_words)
    scores = {}
    pending = [(tree, 0)]
    while pending:
        node, inherited = pending.pop()
        scope = inherited
        if isinstance(node, _NAMED_SCOPES):
            scope = max(
                _scope_relevance(node, issue_words), 9 if node.name in helpers else 0
            )
        pending.extend((child, scope) for child in ast.iter_child_nodes(node))
        if isinstance(node, _BEHAVIOR_NODES):
            line = node.lineno
            relevance = lexical[line - 1] + scope + (40 if line in reported else 0)
            if relevance:
                bonus = (
                    4 if isinstance(node, (ast.Compare, ast.Return, ast.Raise)) else 2
                )
                scores[line] = max(scores.get(line, 0), relevance + bonus)
    return scores


_REPORTED_LINE = re.compile(
    r"""(?:File ["']([^"']+\.py)["'], line (\d{1,7})(?!\d)|([\w./\\-]+\.py):(\d{1,7})(?!\d))"""
)


def _reported_locations(files, issue):
    """Use explicit issue traceback lines only when the source path resolves uniquely."""
    locations = {}
    for traceback, line, citation, number in _REPORTED_LINE.findall(issue):
        path = (traceback or citation).replace("\\", "/")
        hits = (
            [path]
            if path in files
            else [name for name in files if path.endswith("/" + name)]
        )
        if len(hits) == 1:
            locations.setdefault(hits[0], set()).add(int(line or number))
    return locations


def rank_causal_source_sites(files, issue, *, imports=None):
    """Rank source-only executable locations. Sites guide review, never confirm it."""
    words = _issue_words(issue)
    reported = _reported_locations(files, issue)
    ranked = (
        (score, name, line)
        for name, body in files.items()
        for line, score in _causal_file(
            body, words, reported.get(name, ()), name, imports
        ).items()
    )
    candidates = [
        (name, line)
        for _, name, line in nsmallest(
            48, ranked, key=lambda row: (-row[0], row[1], row[2])
        )
    ]
    diverse = []
    for name, line in candidates:
        if not any(f == name and abs(n - line) < 5 for f, n in diverse):
            diverse.append((name, line))
        if len(diverse) == 4:
            break
    diverse.extend(site for site in candidates if site not in diverse)
    return diverse[:6]


_DYNAMIC_CALLS = {"eval", "exec", "open", "compile", "input", "__import__", "system"}


def _fixture_args(call, namespaces, bound):
    """Recognize a symbolic invocation, without resolving or executing its target."""
    target = call.func
    if isinstance(target, ast.Name):
        if target.id in bound or target.id in _DYNAMIC_CALLS:
            raise ValueError
    elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
        qualifier = target.value.id
        if target.attr.startswith("_") or target.attr in _DYNAMIC_CALLS:
            raise ValueError
        if target.attr[0].isupper():
            namespaces.add(qualifier)
        elif qualifier not in namespaces:
            raise ValueError
    else:
        raise ValueError
    keys = {k.arg for k in call.keywords}
    if None in keys or len(keys) != len(call.keywords):
        raise ValueError
    return call.args + [k.value for k in call.keywords]


def _data_references(values):
    names = set()
    for n in chain.from_iterable(map(ast.walk, values)):
        if isinstance(n, ast.Name):
            names.add(n.id)
        elif isinstance(n, ast.Constant):
            if n.value is Ellipsis:
                raise ValueError
        elif isinstance(n, ast.Dict):
            if None in n.keys:
                raise ValueError
        elif isinstance(n, ast.UnaryOp):
            if type(getattr(n.operand, "value", None)) not in (int, float, complex):
                raise ValueError
        elif not isinstance(n, (ast.List, ast.Tuple, ast.Load, ast.USub, ast.UAdd)):
            raise ValueError
    return names


def _item_owner(target, bound):
    """Check the assignment against the declared local container, without executing it."""
    if not isinstance(target, ast.Subscript) or not isinstance(
        target.slice, ast.Constant
    ):
        raise ValueError
    match target.value:
        case ast.Attribute(value=ast.Name(id=name), attr=key) if not key.startswith(
            "_"
        ):
            if isinstance(bound.get(name), ast.Call):
                return name
        case ast.Name(id=name):
            value = bound.get(name)
            if isinstance(value, (ast.Call, ast.Dict)):
                return name
            index = target.slice.value
            if (
                isinstance(value, ast.List)
                and type(index) is int
                and index < len(value.elts)
            ):
                return name
    raise ValueError


def _fixture_step(stmt, namespaces, bound, last):
    """Allow a fresh local, a final call, or a final item change on local state."""
    if isinstance(stmt, ast.Expr) and last and isinstance(stmt.value, ast.Call):
        return None, _data_references(_fixture_args(stmt.value, namespaces, bound))
    if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1:
        raise ValueError
    target = stmt.targets[0]
    if last:
        owner = _item_owner(target, bound)
        return None, {owner} | _data_references([stmt.value, target.slice])
    if not isinstance(target, ast.Name):
        raise ValueError
    value = stmt.value
    if not isinstance(value, ast.Call):
        return target.id, _data_references([value])
    if not value.args and not value.keywords:
        raise ValueError
    return target.id, _data_references(_fixture_args(value, namespaces, bound))


def concrete_fixture(statements):
    """Require every symbolic setup binding to feed a single final observation."""
    if not 2 <= len(statements) <= 6:
        return False
    if sum(1 for stmt in statements for _ in ast.walk(stmt)) > 128:
        return False
    bound, used, namespaces = {}, set(), set()
    try:
        for stmt in statements:
            name, refs = _fixture_step(stmt, namespaces, bound, stmt is statements[-1])
            if not refs <= bound.keys() or name in bound:
                return False
            used.update(refs)
            if name:
                value = stmt.value
                bound[name] = bound[value.id] if isinstance(value, ast.Name) else value
    except ValueError:
        return False
    return used == bound.keys() and not namespaces.intersection(bound)


def read_review_file(root, name, limit):
    """Read a bounded, nonempty workspace file without accepting path aliases."""
    if Path(name).anchor or ".." in Path(name).parts:
        raise ValueError("Expected a relative workspace path")
    path = root / name
    if not path.is_relative_to(root) or path.resolve() != path or not path.is_file():
        raise ValueError("Expected a regular workspace file")
    with path.open("rb") as stream:
        raw = read_bounded(stream, limit)
    if not raw.strip() or len(raw) > limit or b"\0" in raw:
        raise ValueError("Missing or oversized review input")
    return raw


def load_review_sources(root, names):
    """Bind the explicit primary files to their exact bytes and source lines."""
    if not 1 <= len(names) <= 12:
        raise ValueError("Specify one to twelve source files")
    files, bindings = {}, {}
    remaining = 4 * 1024 * 1024
    for name in names:
        path = Path(name)
        if path.is_absolute() or path.suffix != ".py" or ".." in path.parts:
            raise ValueError("Expected relative Python source")
        key = path.as_posix()
        if key in files:
            raise ValueError("Duplicate source")
        raw = read_review_file(root, key, remaining)
        remaining -= len(raw)
        files[key] = [line.decode("utf-8") for line in raw.splitlines()]
        bindings[key] = hashlib.sha256(raw).hexdigest()
    return files, bindings


def _local_imports(node, package):
    if isinstance(node, ast.Import):
        for alias in node.names:
            yield alias.asname or alias.name.split(".")[0], alias.name
        return
    if not isinstance(node, ast.ImportFrom) or node.level > len(package):
        return
    parts = package[: len(package) + 1 - node.level] if node.level else []
    module = ".".join(parts + ([node.module] if node.module else []))
    for alias in node.names:
        name = alias.asname or alias.name
        yield name, module
        yield name, f"{module}.{alias.name}"


def _production_module(parts):
    return all(
        p.isidentifier()
        and p not in {"test", "tests", "fixtures", "conftest"}
        and not p.startswith("test_")
        and not p.endswith("_test")
        for p in parts
    )


def _import_uses(tree, package):
    uses, bases, bindings = Counter(), set(), []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            uses[node.id] += 1
        elif isinstance(node, ast.ClassDef):
            for base in node.bases:
                bases.update(n.id for n in ast.walk(base) if isinstance(n, ast.Name))
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            bindings.extend(_local_imports(node, package))
    for name, module in bindings:
        if name in uses:
            yield module.split("."), (name in bases, uses[name])


def _rank_imports(path, tree, ranks):
    """Reuse the primary AST. Prefer contracts inherited by local classes."""
    parts = path.removesuffix(".py").split("/")
    prefix = parts.pop(0) + "/" if parts[0] in {"src", "lib"} else ""
    if len(parts) < 2 or not _production_module(parts):
        return
    for segments, rank in _import_uses(tree, parts[:-1]):
        if segments[0] == parts[0] and _production_module(segments):
            stem = prefix + "/".join(segments)
            ranks[stem] = max(rank, ranks.get(stem, (False, 0)))


def _import_file(root, stem, files, remaining):
    for key in (stem + "/__init__.py", stem + ".py"):
        path = root / key
        if key in files:
            break
        # resolve() walks the entire path on Windows. Only do it once,
        # inside read_review_file, after filtering out absent candidates.
        if path.is_file():
            if 0 < path.stat().st_size <= remaining:
                return key, read_review_file(root, key, remaining)
            break
    return None


def load_review_context(root, files, imports):
    """At most 32 direct module candidates, five whole files and 160 kB."""
    context, digests = {}, {}
    remaining = 160_000
    for stem in nsmallest(
        32, imports or (), key=lambda k: (-int(imports[k][0]), -imports[k][1], k)
    ):
        if len(context) == 5 or not remaining:
            break
        item = _import_file(root, stem, files, remaining)
        if item:
            name, raw = item
            context[name] = [line.decode("utf-8") for line in raw.splitlines()]
            digests[name] = hashlib.sha256(raw).hexdigest()
            remaining -= len(raw)
    return context, digests
