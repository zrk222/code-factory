"""Score advisory lint or a separate, issue-guided local functional review."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evals.run_detector_outcomes import manifest, sha  # noqa: E402
from evals import build_dataset as lab  # noqa: E402


def _localized(case, row):
    deleted = case["deleted_lines"]
    return [f for f in row["findings"] if f["line"] in deleted.get(f["file"], [])]


def _cleared(matches, row):
    follow = row.get("recheck", {})
    if follow.get("status") != "COMPLETE":
        return False
    remaining = {(f["file"], f["rule_id"]) for f in follow["findings"]}
    return any((f["file"], f["rule_id"]) not in remaining for f in matches)


def summarize(cases, rows):
    indexed = {r["case_id"]: r for r in rows}
    if len(indexed) != len(rows) or indexed.keys() - {c["case_id"] for c in cases}:
        raise ValueError("Duplicate or unexpected case_id")
    pos = [c for c in cases if c["kind"] == "original"]
    neg = [c for c in cases if c["kind"] == "gold_repair"]
    missing = len(cases) - len(rows)
    errors = sum(r["status"] == "ERROR" for r in rows)
    incomplete = sum(r["status"] not in ("COMPLETE", "ERROR") for r in rows)
    metrics = dict(
        missing=missing,
        errors=errors,
        incomplete=incomplete,
        confirmed_rate=None,
        false_positive_rate=None,
        line_hit_rate=None,
    )
    result = dict(
        decision="NOT_SCORED",
        positives=len(pos),
        controls=len(neg),
        metrics=metrics,
        independent=False,
        confirmed_recall=None,
        scope="Changed Python files only. Lint is advisory. Neither a diagnostic nor its disappearance confirms the reported bug.",
    )
    if missing or errors or incomplete or not pos or not neg:
        return result
    hits = cleared = 0
    for c in pos:
        row = indexed[c["case_id"]]
        matches = _localized(c, row)
        hits += bool(matches)
        cleared += _cleared(matches, row)

    def noisy(key):
        return bool(indexed[key]["findings"])

    flagged = sum(noisy(c["case_id"]) for c in neg)
    metrics.update(
        line_hits=hits,
        rule_disappeared_after_repair=cleared,
        original_any_diagnostic_count=sum(noisy(c["case_id"]) for c in pos),
        control_any_diagnostic_count=flagged,
        matched_originals_with_diagnostics=sum(noisy(c["repair_of"]) for c in neg),
        line_hit_rate=hits / len(pos),
        control_any_diagnostic_rate=flagged / len(neg),
    )
    result["decision"] = "SMOKE_ONLY" if len(cases) != 140 else "LOCAL_ONLY"
    return result


SOURCE_SETS = {
    10: "3af777348b9c77d4f0d0f1adb573b334a8ca4898105a1e0ec3998dbad1b5cfd3",
    140: "fa2e20852f6dfafc1e197b55a5563cdd08da99b33419e2ca9a1cf2abdd1eb87a",
}


def read_rows(path):
    with path.open("rb") as stream:
        raw = stream.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("Oversized outcome table")
    return [
        json.loads(line, object_pairs_hook=lab._swe_fields) for line in raw.splitlines()
    ], sha(raw)


def check_sources(rows):
    bindings = {r["case_id"]: r["source_sha256"] for r in rows}
    if sha(lab.canonical_bytes(bindings)) != SOURCE_SETS.get(len(rows)):
        raise ValueError("Unexpected input versions")


def _validate_lint(record, paths):
    findings = record["findings"]
    if (
        record["status"] != "COMPLETE"
        or not isinstance(findings, list)
        or type(record["exit_code"]) is not int
        or record["exit_code"] != int(bool(findings))
    ):
        raise ValueError("Inconsistent lint completion")
    for f in findings:
        if (
            type(f["line"]) is not int
            or f["line"] < 1
            or not isinstance(f["rule_id"], str)
            or not f["rule_id"]
            or f["file"] not in paths
        ):
            raise ValueError("Invalid diagnostic location")


def check_lint(cases, rows, detector):
    originals = {
        c["case_id"]: c["deleted_lines"] for c in cases if c["kind"] == "original"
    }
    indexed = {r["case_id"]: r for r in rows}
    for case in cases:
        row = indexed[case["case_id"]]
        if row["manifest_sha256"] != lab.SWE_PIN or row["detector_sha256"] != detector:
            raise ValueError("Detector or manifest mismatch")
        key = case.get("repair_of", case["case_id"])
        _validate_lint(row, originals[key])
        if "repair_of" in case:
            follow = indexed[key].get("recheck")
            if follow and any(row[k] != v for k, v in follow.items()):
                raise ValueError("Control disagrees with paired rerun")
        elif row["findings"]:
            if "recheck" not in row:
                raise ValueError("Missing recheck")
            _validate_lint(row["recheck"], originals[key])
    check_sources(rows)


def predictions(rows, keys):
    indexed = {}
    for row in rows:
        token = row["packet"]
        if token in indexed or token not in keys:
            raise ValueError("Duplicate or unexpected review packet")
        verdict = row["verdict"]
        if verdict not in ("PRESENT", "ABSENT", "UNCLEAR") or not row["reason"].strip():
            raise ValueError("Invalid or unexplained verdict")
        locations = row["locations"]
        if (
            not isinstance(locations, list)
            or (verdict == "PRESENT") != bool(locations)
            or len(locations) > 3
        ):
            raise ValueError("A positive review needs 1–3 locations")
        indexed[token] = (verdict, _review_lines(locations, keys[token]["lines"]))
    if indexed.keys() != keys.keys():
        raise ValueError("Incomplete model review")
    return indexed


def _review_lines(locations, limits):
    result = set()
    for location in locations:
        path, line = location["file"], location["line"]
        if (
            type(line) is not int
            or not isinstance(path, str)
            or not 1 <= line <= limits.get(path, 0)
            or (path, line) in result
        ):
            raise ValueError("Invalid or duplicate review location")
        result.add((path, line))
    return result


def functional(cases, keys, first, second):
    """Two votes on the same issue, plus separately reported exact localization."""
    a, b = predictions(first, keys), predictions(second, keys)
    lookup = {c["case_id"]: c for c in cases}
    counts = {"original": 0, "gold_repair": 0}
    yes = counts.copy()
    unclear = counts.copy()
    overlap = 0
    disagree = 0
    for token, key in keys.items():
        case = lookup[key["case_id"]]
        group = case["kind"]
        counts[group] += 1
        av, al = a[token]
        bv, bl = b[token]
        unclear[group] += int("UNCLEAR" in (av, bv))
        disagree += av != bv
        if av == bv == "PRESENT":
            yes[group] += 1
            if group == "original":
                overlap += any(
                    n in case["deleted_lines"].get(p, []) for p, n in al & bl
                )
    n, m = counts["original"], counts["gold_repair"]
    return dict(
        decision="SMOKE_ONLY" if n != 100 else "LOCAL_ONLY",
        independent=False,
        positives=n,
        controls=m,
        scope="Issue-guided static review on changed Python files. Both reviewers must identify the reported defect. Strict hits also require an identical deleted line. Unclear cases stay in the denominator. Same model family, no execution, no independent verification.",
        metrics=dict(
            originals_both_present=yes["original"],
            controls_both_present=yes["gold_repair"],
            issue_agreement_recall=yes["original"] / n,
            control_positive_rate=yes["gold_repair"] / m,
            exact_line_hits=overlap,
            exact_line_rate=overlap / n,
            disagreements=disagree,
            unclear=unclear,
            missing=0,
            errors=0,
            confirmed_recall=None,
            false_positive_rate=None,
        ),
    )


def score_reviews(args, cases):
    keys, digest = read_rows(args.outcomes)
    if digest != args.join_sha256 or len(keys) != len(cases):
        raise ValueError("Wrong key pin or number of packets")
    check_sources(keys)
    pins = {
        10: "70738bd861c0dc801a4849ae1a6c51dabeaf03078c32d843e1c47ba4e0949dbf",
        140: "0b27cc93b5818d35027879769960ad25e980fea7b928dd48141b1ebd8a0c838a",
    }
    if lab._packet_pin(keys) != pins.get(len(keys)):
        raise ValueError("Changed issue or line mapping")
    by_token = {k["packet"]: k for k in keys}
    if len(by_token) != len(keys) or any(
        k["manifest_sha256"] != lab.SWE_PIN for k in keys
    ):
        raise ValueError("Invalid packet mapping")
    first, first_sha = read_rows(args.reviews[0])
    second, second_sha = read_rows(args.reviews[1])
    if first_sha == second_sha or sorted(first, key=lambda r: r["packet"]) == sorted(
        second, key=lambda r: r["packet"]
    ):
        raise ValueError("Identical reviews cannot establish agreement")
    result = functional(cases, by_token, first, second)
    result.update(join_sha256=digest, review_sha256=[first_sha, second_sha])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=lab.SWE_PATH)
    parser.add_argument(
        "--outcomes",
        type=Path,
        required=True,
        help="Lint table or private functional join file",
    )
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--reviews", type=Path, nargs=2)
    parser.add_argument("--join-sha256")
    parser.add_argument("--detector-sha256")
    args = parser.parse_args()
    cases = manifest(args.manifest)
    if args.smoke:
        cases = cases[:7] + cases[100:103]
    if args.reviews:
        receipt = score_reviews(args, cases)
        receipt["lane"] = "functional"
    else:
        if not args.detector_sha256 or not re.fullmatch(
            "[a-f0-9]{64}", args.detector_sha256
        ):
            parser.error("Supply --detector-sha256 from the trusted lint run")
        rows, digest = read_rows(args.outcomes)
        receipt = summarize(cases, rows)
        if receipt["decision"] != "NOT_SCORED":
            check_lint(cases, rows, args.detector_sha256)
        receipt.update(
            lane="lint", outcomes_sha256=digest, detector_sha256=args.detector_sha256
        )
    receipt.update(
        manifest_sha256=lab.SWE_PIN, scorer_sha256=sha(Path(__file__).read_bytes())
    )
    receipt["receipt_sha256"] = sha(lab.canonical_bytes(receipt))
    with args.out.open("xb") as out:
        out.write(lab.canonical_bytes(receipt) + b"\n")
    print(json.dumps(receipt, indent=2))
    return int(receipt["decision"] == "NOT_SCORED")


if __name__ == "__main__":
    raise SystemExit(main())
