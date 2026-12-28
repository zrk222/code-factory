#!/usr/bin/env python3
"""Recall diagnostics for exposed Q15 and heldout_v1 records.

Classifies every missed case into:
  1. file_skipped    - target file never scanned, truncated, timed out, or errored
  2. line_offset     - confirmed the right file, missed the target lines
  3. verifier_killed - discovery generated a lead on target file, verifier dropped it
  4. no_lead         - target file scanned cleanly, discovery generated zero leads

Stdlib-only (Python 3.11+), zero factoryline/ core-module footprint.
"""

from __future__ import annotations

import argparse
from collections import Counter
import csv
from dataclasses import asdict, dataclass
import json
from decimal import Decimal
import hashlib
from pathlib import Path
from typing import Any, Mapping, Sequence

BUCKETS = ("file_skipped", "line_offset", "verifier_killed", "no_lead")

_SKIPS = {
    "timeout",
    "timed_out",
    "budget_exceeded",
    "truncated",
    "skipped",
    "error",
    "crash",
    "unsupported_language",
    "omitted",
    "too_large",
    "file_skipped",
}


_BUCKET_LEVER = {
    "file_skipped": "Scan budget / prep cache / file-size & language coverage",
    "line_offset": "Check finding attribution against the patch",
    "verifier_killed": "Review rejected leads and reproduce witnesses",
    "no_lead": "Inspect discovery coverage",
}


@dataclass(slots=True, frozen=True)
class FindingRef:
    file: str
    lines: tuple[int, ...]
    rule: str
    status: str
    reason: str


@dataclass(slots=True, frozen=True)
class GroundTruthTarget:
    file: str
    lines: tuple[int, ...]


@dataclass(slots=True, frozen=True)
class CaseAutopsy:
    cohort: str
    case_id: str
    repo: str
    hit: bool
    bucket: str
    sub_reason: str
    gt_files: tuple[str, ...]
    gt_lines: tuple[int, ...]
    confirmed_lines_in_file: tuple[int, ...]
    lead_lines_in_file: tuple[int, ...]
    nearest_delta: int | None
    drop_reasons: tuple[str, ...]
    target_locations: tuple[str, ...]
    confirmed_locations: tuple[str, ...]
    lead_locations: tuple[str, ...]


def _norm_path(raw: str) -> str:
    cleaned = str(raw or "").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _paths_match(a: str, b: str) -> bool:
    # Inputs are repository-relative. A suffix match can join unrelated packages.
    return bool(a and b and _norm_path(a) == _norm_path(b))


def _first_present(
    mapping: Mapping[str, Any], keys: Sequence[str], default: Any = None
) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return default


def _to_int_lines(val: Any) -> list[int]:
    if val is None or isinstance(val, bool):
        return []
    if isinstance(val, int):
        return [val] if val > 0 else []
    if isinstance(val, str):
        return _parse_line_string(val)
    if isinstance(val, (list, tuple, set)):
        out: list[int] = []
        for item in val:
            out.extend(_to_int_lines(item))
        return sorted(set(out))
    if isinstance(val, Mapping):
        return _parse_line_mapping(val)
    return []


def _parse_line_string(text: str) -> list[int]:
    out: list[int] = []
    for part in text.replace(";", ",").split(","):
        tok = part.strip()
        if "-" in tok:
            lo, _, hi = tok.partition("-")
            if lo.strip().isdigit() and hi.strip().isdigit():
                a, b = int(lo.strip()), int(hi.strip())
                if 0 < a <= b and (b - a) <= 500:
                    out.extend(range(a, b + 1))
                else:
                    raise ValueError("Invalid or oversized line range")
        elif tok.isdigit() and int(tok) > 0:
            out.append(int(tok))
    return sorted(set(out))


def _parse_line_mapping(obj: Mapping[str, Any]) -> list[int]:
    start = _first_present(obj, ("start_line", "line_start", "start", "line", "lineno"))
    end = _first_present(obj, ("end_line", "line_end", "end"))
    if type(start) is int and start > 0:
        if end is not None:
            if type(end) is not int or not start <= end <= start + 500:
                raise ValueError("Invalid or oversized line range")
            return list(range(start, end + 1))
        return [start]
    return _to_int_lines(_first_present(obj, ("lines", "patched_lines", "bug_lines")))


def _load_json_or_jsonl(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".jsonl":
        data = [json.loads(line) for line in text.splitlines() if line.strip()]
    else:
        data = json.loads(text)
        if isinstance(data, dict):
            data = _first_present(
                data,
                ("cases", "results", "records", "items", "evaluations", "samples"),
                [data],
            )
    if (
        not isinstance(data, list)
        or not data
        or not all(isinstance(r, dict) for r in data)
    ):
        raise ValueError(f"{path}: expected nonempty case records")
    return data


def load_artifact_rows(path: Path) -> list[dict]:
    if path.is_file():
        return _load_json_or_jsonl(path)
    if not path.is_dir():
        raise ValueError(f"Missing cohort {path}")
    # Never recurse into adjacent packets or sealed subdirectories.
    files = sorted(
        p
        for p in path.iterdir()
        if p.suffix in (".json", ".jsonl") and p.is_file() and not p.is_symlink()
    )
    if not files:
        raise ValueError(f"No case files in {path}")
    return [row for p in files for row in _load_json_or_jsonl(p)]


def _extract_case_id(row: Mapping[str, Any], index: int) -> str:
    value = _first_present(
        row, ("case_id", "id", "instance_id", "sample_id", "ghsa", "name")
    )
    if type(value) not in (str, int) or not str(value).strip():
        raise ValueError(
            f"Missing case id at row {index + 1}. Supply per-case results."
        )
    return str(value).strip()


def _extract_findings(raw: Any) -> list[FindingRef]:
    if not isinstance(raw, list):
        raise ValueError("Expected an array of locations")
    out: list[FindingRef] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise ValueError("Invalid location")
        fpath = _norm_path(
            str(
                _first_present(
                    item, ("file", "path", "rel_path", "rel_posix", "filename"), ""
                )
            )
        )
        lines = _to_int_lines(
            _first_present(
                item, ("lines", "line", "lineno", "start_line", "line_number")
            )
        )
        if "end_line" in item or not lines:
            lines = _parse_line_mapping(item)
        if not fpath or not lines:
            raise ValueError("A finding must name its file and positive line")
        rule = str(
            _first_present(item, ("rule", "rule_id", "check", "kind", "category"), "")
        )
        status = str(
            _first_present(item, ("status", "verdict", "tier", "decision"), "")
        )
        reason = str(
            _first_present(
                item,
                (
                    "drop_reason",
                    "dismiss_reason",
                    "verifier_reason",
                    "reason",
                    "witness_kind",
                ),
                "",
            )
        )
        out.append(FindingRef(fpath, tuple(lines), rule, status, reason))
    return out


def _extract_gt_targets(
    row: Mapping[str, Any],
    gt_override: Mapping[str, Any] | None,
) -> list[GroundTruthTarget]:
    src = gt_override if gt_override is not None else row
    if isinstance(src.get("deleted_lines"), dict):
        return [
            GroundTruthTarget(_norm_path(f), tuple(_to_int_lines(v)))
            for f, v in src["deleted_lines"].items()
        ]
    raw_targets = _first_present(
        src,
        ("ground_truth", "expected", "targets", "patched_locations", "gt_locations"),
    )
    if isinstance(raw_targets, list):
        targets: list[GroundTruthTarget] = []
        for entry in raw_targets:
            if isinstance(entry, Mapping):
                fp = _norm_path(
                    str(_first_present(entry, ("file", "path", "rel_path"), ""))
                )
                lns = _to_int_lines(
                    _first_present(entry, ("lines", "patched_lines", "line"), entry)
                )
                if fp:
                    targets.append(GroundTruthTarget(fp, tuple(lns)))
        if targets:
            return targets
    if isinstance(raw_targets, Mapping):
        fp = _norm_path(
            str(_first_present(raw_targets, ("file", "path", "rel_path"), ""))
        )
        lns = _to_int_lines(
            _first_present(raw_targets, ("lines", "patched_lines", "line"), raw_targets)
        )
        if fp:
            return [GroundTruthTarget(fp, tuple(lns))]

    fp = _norm_path(
        str(
            _first_present(
                src,
                (
                    "target_file",
                    "gt_file",
                    "patched_file",
                    "expected_file",
                    "file",
                    "rel_path",
                ),
                "",
            )
        )
    )
    lns = _to_int_lines(
        _first_present(
            src,
            (
                "gt_lines",
                "patched_lines",
                "expected_lines",
                "target_lines",
                "bug_lines",
                "gt_line",
            ),
        )
    )
    return [GroundTruthTarget(fp, tuple(lns))] if fp else []


def _nearest_delta(targets, findings):
    # Take the minimum *after* joining on file, including multi-file fixes.
    return min(
        (
            line - actual
            for t in targets
            for f in findings
            if t.file == f.file
            for actual in t.lines
            for line in f.lines
        ),
        key=lambda x: (abs(x), x),
        default=None,
    )


def _skip_reason(row, targets):
    for flag in sorted(_SKIPS):
        if row.get(flag) is True:
            return flag
    if row.get("error") or row.get("skip_reason"):
        return "error" if row.get("error") else "skip_reason"
    status = str(row.get("status", "")).lower()
    if status in _SKIPS:
        return status
    paths = {t.file for t in targets}
    skipped = _first_present(
        row, ("skipped_files", "remaining_files", "unscanned_files"), []
    )
    if paths.intersection(map(_norm_path, skipped)):
        return "listed_in_skipped_files"
    return _coverage_reason(row, paths)


def _coverage_reason(row, paths):
    states = {
        _norm_path(k): str(v).lower() for k, v in row.get("file_status", {}).items()
    }
    if any(states.get(p) in _SKIPS for p in paths):
        return "target_file_incomplete"
    inventory = _first_present(
        row, ("scanned_files", "audited_files", "analyzed_files")
    )
    if inventory is None:
        return None
    if not isinstance(inventory, list) or not all(
        isinstance(p, str) for p in inventory
    ):
        raise ValueError("Invalid file inventory")
    if not paths.issubset(map(_norm_path, inventory)):
        return "absent_from_scanned_files"
    return ""


def _matching_findings(
    targets: Sequence[GroundTruthTarget],
    findings: Sequence[FindingRef],
) -> list[FindingRef]:
    return [f for f in findings if any(_paths_match(t.file, f.file) for t in targets)]


def _extract_leads_and_confirmed(
    row: Mapping[str, Any],
) -> tuple[list[FindingRef], list[FindingRef]]:
    confirmed = _extract_findings(
        _first_present(
            row,
            (
                "confirmed_findings",
                "confirmed",
                "findings",
                "alerts",
                "final_findings",
                "blocks",
            ),
            [],
        )
    )
    leads = _extract_findings(
        _first_present(
            row,
            (
                "leads",
                "raw_leads",
                "candidate_leads",
                "candidates",
                "unfiltered_findings",
            ),
            [],
        )
    )
    dropped = _extract_findings(
        _first_present(
            row,
            (
                "dropped_leads",
                "rejected_leads",
                "dismissed_leads",
                "verifier_rejected",
                "abstains",
            ),
            [],
        )
    )
    return confirmed, leads + dropped


def _coordinates(items):
    return tuple(sorted({f"{r.file}:{n}" for r in items for n in r.lines}))


def classify_case(
    cohort: str,
    row: Mapping[str, Any],
    index: int,
    *,
    gt_override: Mapping[str, Any] | None = None,
    line_tolerance: int = 0,
) -> CaseAutopsy:
    case_id = _extract_case_id(row, index)
    repo = str(_first_present(row, ("repo", "repository", "project"), ""))
    targets = _extract_gt_targets(row, gt_override)
    confirmed, all_leads = _extract_leads_and_confirmed(row)
    gt_files = tuple(t.file for t in targets)
    gt_lines = tuple(sorted({ln for t in targets for ln in t.lines}))

    if not targets or not all(t.file and t.lines for t in targets):
        raise ValueError(f"{case_id}: missing target locations")
    cf = _matching_findings(targets, confirmed)
    leads = _matching_findings(targets, all_leads)
    delta = _nearest_delta(targets, cf)
    hit = delta is not None and abs(delta) <= line_tolerance
    if not line_tolerance and row.get("confirmed_hit", hit) is not hit:
        raise ValueError(f"{case_id}: verdict disagrees with target coordinates")
    bucket, reason, distance = _decision(
        row, targets, hit, delta, leads, line_tolerance
    )
    return CaseAutopsy(
        cohort,
        case_id,
        repo,
        hit,
        bucket,
        reason,
        gt_files,
        gt_lines,
        tuple(sorted({line for f in cf for line in f.lines})),
        tuple(sorted({line for f in leads for line in f.lines})),
        distance,
        tuple(sorted({f.reason for f in leads if f.reason})),
        _coordinates(targets),
        _coordinates(cf),
        _coordinates(leads),
    )


def _decision(row, targets, hit, delta, leads, tolerance):
    if hit:
        return "hit", "confirmed", delta
    skip = _skip_reason(row, targets)
    if skip:
        return "file_skipped", skip, None
    if delta is not None:
        return "line_offset", "same_file", delta
    if leads:
        nearest = _nearest_delta(targets, leads)
        return (
            "verifier_killed",
            ("exact_line" if abs(nearest) <= tolerance else "same_file"),
            nearest,
        )
    if skip is None or not any(
        key in row
        for key in (
            "leads",
            "raw_leads",
            "candidate_leads",
            "candidates",
            "unfiltered_findings",
        )
    ):
        raise ValueError(
            "Cannot infer no_lead without a file inventory and an explicit lead list"
        )
    return "no_lead", "target_scanned_no_recorded_lead", None


def summarize_cohort(
    name: str, items: Sequence[CaseAutopsy], target_recall: float
) -> dict[str, Any]:
    total = len(items)
    hits = sum(1 for x in items if x.hit)
    misses = [x for x in items if not x.hit]
    counts = Counter(x.bucket for x in misses)
    recall = (hits / total) if total else 0.0
    needed_hits = int(Decimal(str(target_recall)) * total) + 1
    gap_cases = max(0, needed_hits - hits)

    bucket_stats: dict[str, dict[str, Any]] = {}
    for b in BUCKETS:
        cnt = counts.get(b, 0)
        bucket_stats[b] = {
            "count": cnt,
            "share_of_misses_pct": round((100.0 * cnt / len(misses)), 1)
            if misses
            else 0.0,
            "recall_if_recovered_pct": round((100.0 * (hits + cnt) / total), 1)
            if total
            else 0.0,
            "lever": _BUCKET_LEVER[b],
        }

    top_drop_reasons = Counter(
        r for x in misses if x.bucket == "verifier_killed" for r in x.drop_reasons
    ).most_common(5)
    top_skip_reasons = Counter(
        x.sub_reason for x in misses if x.bucket == "file_skipped"
    ).most_common(5)

    return {
        "cohort": name,
        "total": total,
        "hits": hits,
        "misses": len(misses),
        "recall_pct": round(100.0 * recall, 1),
        "target_recall_pct": round(100.0 * target_recall, 1),
        "cases_needed_for_target": gap_cases,
        "buckets": bucket_stats,
        "top_drop_reasons": top_drop_reasons,
        "top_skip_reasons": top_skip_reasons,
    }


def render_report(
    summaries: Sequence[dict[str, Any]],
    all_cases: Sequence[CaseAutopsy],
    top_n: int,
) -> str:
    lines: list[str] = []
    for s in summaries:
        lines.append(
            f"{s['cohort']} | Recall: {s['hits']}/{s['total']} ({s['recall_pct']}%) "
            f"| Misses: {s['misses']} "
            f"| Need >{s['target_recall_pct']}%: +{s['cases_needed_for_target']} cases"
        )
        lines.append(
            f"{'Bucket':<18} {'Misses':>6} {'% Misses':>9} {'Best case %':>16}"
            "  Next check"
        )
        lines.append("-" * 92)
        ranked = sorted(
            s["buckets"].items(), key=lambda kv: kv[1]["count"], reverse=True
        )
        for bucket, info in ranked:
            lines.append(
                f"{bucket:<18} {info['count']:>6d} "
                f"{info['share_of_misses_pct']:>8.1f}% "
                f"{info['recall_if_recovered_pct']:>15.1f}%  {info['lever']}"
            )
        if s["top_drop_reasons"]:
            lines.append(f"  Top verifier drop reasons: {s['top_drop_reasons']}")
        if s["top_skip_reasons"]:
            lines.append(f"  Top file skip reasons:     {s['top_skip_reasons']}")
        lines.append("")

    if top_n > 0:
        lines.append(f"=== SAMPLE MISSES (up to {top_n} per bucket) ===")
        for b in BUCKETS:
            sample = [c for c in all_cases if c.bucket == b][:top_n]
            if not sample:
                continue
            lines.append(
                f"\n[{b}] ({sum(1 for c in all_cases if c.bucket == b)} total)"
            )
            for c in sample:
                lines.append(
                    f"  - {c.cohort}:{c.case_id} ({c.repo or '-'}) "
                    f"file={c.gt_files[:1]} gt={list(c.gt_lines[:6])} "
                    f"conf={list(c.confirmed_lines_in_file[:6])} "
                    f"leads={list(c.lead_lines_in_file[:6])} "
                    f"sub={c.sub_reason} reasons={list(c.drop_reasons[:2])}"
                )
    return "\n".join(lines)


def _write_csv(out_path: Path, cases: Sequence[CaseAutopsy]) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "cohort",
        "case_id",
        "repo",
        "hit",
        "bucket",
        "sub_reason",
        "gt_files",
        "gt_lines",
        "confirmed_lines_in_file",
        "lead_lines_in_file",
        "nearest_delta",
        "drop_reasons",
        "target_locations",
        "confirmed_locations",
        "lead_locations",
    ]
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for c in cases:
            row = asdict(c)
            for k, values in row.items():
                if isinstance(values, tuple):
                    row[k] = ";".join(map(str, values))
            writer.writerow(
                {
                    k: (
                        "'" + v
                        if isinstance(v, str)
                        and v.lstrip().startswith(("=", "+", "-", "@"))
                        else v
                    )
                    for k, v in row.items()
                }
            )


def _inspect_keys(cohorts: Sequence[tuple[str, Path]]) -> None:
    for name, path in cohorts:
        rows = load_artifact_rows(path)
        key_counts = Counter(k for r in rows for k in r.keys())
        print(f"[{name}] {len(rows)} rows from {path}")
        for k, cnt in key_counts.most_common(25):
            print(f"  {k:<28s} ({cnt}/{len(rows)})")


def _index(rows):
    out = {}
    for i, row in enumerate(rows):
        key = _extract_case_id(row, i)
        if key in out:
            raise ValueError(f"Duplicate case {key}")
        out[key] = row
    return out


def _analyse(name, rows, gt, tolerance):
    positive = [
        r
        for r in rows
        if r.get("is_control") is not True and r.get("kind") != "gold_repair"
    ]
    if not positive:
        raise ValueError(f"{name}: no positives")
    _index(rows)
    if gt and set(_index(positive)) != set(gt):
        raise ValueError("Outcome and ground-truth case IDs differ")
    return [
        classify_case(
            name,
            r,
            i,
            gt_override=gt.get(_extract_case_id(r, i)),
            line_tolerance=tolerance,
        )
        for i, r in enumerate(positive)
    ]


def _aggregate(name, row, target):
    """Aggregate hunk counts cannot identify individual file misses."""
    m = row["primary"]["M1_v4"]
    funnel = row["funnel"]["v4"]
    lead, hits, total = funnel["lead_cases"], m["hits"], m["of"]
    if (
        not 0 <= hits <= lead <= total
        or total <= 0
        or hits != funnel["confirmed_cases"]
        or row["M1_del"]["v4"]["hits"] not in range(hits + 1)
        or sum(funnel["lost"].values()) != lead - hits
        or row["cases_without_evaluation_row"]
    ):
        raise ValueError("Inconsistent Q15 funnel")
    return dict(
        cohort=name,
        scope="aggregate_only",
        metric="old-side fix-hunk with CWE family",
        total=total,
        hits=hits,
        misses=total - hits,
        lead_hits=lead,
        stage_losses=funnel["lost"],
        without_matching_hunk_lead=total - lead,
        deleted_line_hits=row["M1_del"]["v4"]["hits"],
        cases_needed_for_target=max(0, int(Decimal(str(target)) * total) + 1 - hits),
        case_buckets=None,
        required_artifacts=row["artifacts_sha256"],
    )


def _report(args, cohorts):
    gt = _index(load_artifact_rows(args.ground_truth)) if args.ground_truth else {}
    summaries, all_cases, aggregates = [], [], []
    for name, path in cohorts:
        rows = load_artifact_rows(path)
        if len(rows) == 1 and "M1_v4" in rows[0].get("primary", {}):
            a = _aggregate(name, rows[0], args.target_recall)
            aggregates.append(a)
            print(f"{name} aggregate only. {a['hits']}/{a['total']} hunk hits.")
            continue
        items = _analyse(name, rows, gt, args.line_tolerance)
        all_cases.extend(items)
        summaries.append(summarize_cohort(name, items, args.target_recall))
    print(render_report(summaries, all_cases, args.top))
    return dict(
        summaries=summaries,
        aggregates=aggregates,
        cases=[asdict(r) for r in all_cases],
        line_tolerance=args.line_tolerance,
        threshold="strictly above target",
        scope="Upper bounds only. Cohorts and scoring rules stay separate.",
        input_sha256={
            k: hashlib.sha256(p.read_bytes()).hexdigest()
            for k, p in cohorts
            if p.is_file()
        },
    ), all_cases


def _run_self_test() -> int:
    sample_rows = [
        {
            "case_id": "c_hit",
            "repo": "demo",
            "target_file": "a/auth.py",
            "gt_lines": [42],
            "scanned_files": ["a/auth.py"],
            "confirmed_findings": [
                {"file": "a/auth.py", "line": 42, "rule": "auth.bypass"}
            ],
        },
        {
            "case_id": "c_skip",
            "repo": "demo",
            "target_file": "b/big.py",
            "gt_lines": [10],
            "timed_out": True,
            "scanned_files": ["a/auth.py"],
            "confirmed_findings": [],
        },
        {
            "case_id": "c_offset",
            "repo": "demo",
            "target_file": "c/sql.py",
            "gt_lines": [25],
            "scanned_files": ["c/sql.py"],
            "confirmed_findings": [
                {"file": "c/sql.py", "line": 31, "rule": "sql.sink"}
            ],
        },
        {
            "case_id": "c_killed",
            "repo": "demo",
            "target_file": "d/lock.py",
            "gt_lines": [88],
            "scanned_files": ["d/lock.py"],
            "confirmed_findings": [],
            "leads": [
                {
                    "file": "d/lock.py",
                    "line": 88,
                    "reason": "unwitnessed_prose_dismissal",
                }
            ],
        },
        {
            "case_id": "c_nolead",
            "repo": "demo",
            "target_file": "e/cache.py",
            "gt_lines": [14],
            "scanned_files": ["e/cache.py"],
            "confirmed_findings": [],
            "leads": [],
        },
    ]
    results = [classify_case("self_test", r, i) for i, r in enumerate(sample_rows)]
    got = {r.case_id: r.bucket for r in results}
    expected = {
        "c_hit": "hit",
        "c_skip": "file_skipped",
        "c_offset": "line_offset",
        "c_killed": "verifier_killed",
        "c_nolead": "no_lead",
    }
    assert got == expected, f"Mismatch: {got} != {expected}"
    summary = summarize_cohort("self_test", results, target_recall=0.80)
    print(render_report([summary], results, top_n=2))
    print("\nSELF-TEST PASSED (all 4 miss buckets + hit verified).")
    return 0


def _parse_cohort_arg(raw: str) -> tuple[str, Path]:
    if "=" in raw:
        name, _, path_str = raw.partition("=")
        return name.strip(), Path(path_str.strip())
    p = Path(raw.strip())
    return p.stem, p


def _validate(parser, args, cohorts):
    if args.line_tolerance < 0 or not 0 <= args.target_recall < 1 or args.top < 0:
        parser.error(
            "Expected nonnegative line tolerance and sample size, 0 <= target < 1"
        )
    if len(dict(cohorts)) != len(cohorts) or any(not name for name, _ in cohorts):
        parser.error("Use a unique nonempty name for each cohort")
    inputs = {p.resolve() for _, p in cohorts}
    for _, path in cohorts:
        if path.is_dir():
            inputs.update(item.resolve() for item in path.iterdir())
    if args.ground_truth:
        inputs.add(args.ground_truth.resolve())
    for output in (args.json_out, args.csv_out):
        if output and (output.resolve() in inputs or output.is_symlink()):
            parser.error("Results require distinct paths separate from inputs")
        if output:
            inputs.add(output.resolve())


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Recall diagnostics for exposed Q15 and heldout_v1 records."
    )
    parser.add_argument(
        "--cohort",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="JSON or JSONL file or directory. Repeat for each cohort.",
    )
    parser.add_argument(
        "--ground-truth",
        type=Path,
        default=None,
        help="Optional separate GT JSON/JSONL keyed by case_id.",
    )
    parser.add_argument(
        "--line-tolerance",
        type=int,
        default=0,
        help="Allowed +/- line delta for exact hit (default: 0).",
    )
    parser.add_argument(
        "--target-recall",
        type=float,
        default=0.80,
        help="Target ben-2 recall floor (default: 0.80).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=5,
        help="Sample misses printed per bucket (default: 5).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Write full structured autopsy JSON.",
    )
    parser.add_argument(
        "--csv-out", type=Path, default=None, help="Write per-case CSV triage sheet."
    )
    parser.add_argument(
        "--inspect-keys",
        action="store_true",
        help="Print observed JSON keys per cohort and exit.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in 4-bucket verification and exit.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()
    if not args.cohort:
        parser.error("Provide at least one --cohort NAME=PATH (or run --self-test).")

    cohorts = [_parse_cohort_arg(c) for c in args.cohort]
    if args.inspect_keys:
        _inspect_keys(cohorts)
        return 0

    _validate(parser, args, cohorts)
    try:
        payload, all_cases = _report(args, cohorts)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        parser.error(str(exc))
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if args.csv_out:
        _write_csv(args.csv_out, all_cases)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
