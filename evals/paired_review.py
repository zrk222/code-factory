"""Replay the exposed SWE panel with every changed Python file and an explicit functional witness."""

from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evals import (
    build_dataset as lab,
    run_detector_outcomes as runner,
    score_benchmark as score,
)  # noqa: E402

FULL_SOURCE = "7de76541e1c0133800b2b9e2f1bc40199f8074383f990e157870314d2ec8c70f"
FULL_PACKET_PIN = "e3647bdf9a856ec9e5d99d9aeca8efaf9ad2d9707989d463b88ef1fd444ed553"
RUBRIC = (
    "Only the reported non-security functional issue. Read issue and relevant source as text. "
    "PRESENT requires concrete triggering input, expected behavior, and predicted failing behavior grounded "
    "in one to three responsible lines. ABSENT if the implementation handles the case. "
    "UNCLEAR if insufficient context, environmental assumptions or security scope. No test execution. "
    "Both PRESENT for issue detection. Also require same deleted line for localization. "
    "All unclear and disagreement rows retained. No authority to block."
)


def _expanded(cases, patches):
    gaps = lab._scope_gaps(cases, {k: v.decode() for k, v in patches.items()})
    originals = {}
    for case in cases[:100]:
        key = case["case_id"]
        paths = case["deleted_lines"] | dict.fromkeys(gaps.get(key, []), [])
        originals[key] = dict(case, deleted_lines=paths)
    return originals


def prepare_panel(args, cases):
    """Verify the original 117 bindings and all supplementary files before creating packets."""
    with ThreadPoolExecutor(max_workers=4) as pool:
        data, patches = runner.inputs(args, cases, pool)
        originals = _expanded(cases, patches)
        extra = [
            (case, p)
            for k, case in originals.items()
            for p in case["deleted_lines"]
            if p.endswith(".py") and (k, p) not in data
        ]
        for key, name, raw in pool.map(
            lambda t: runner.fetch(args.cache_dir, *t), extra
        ):
            data[key, name] = raw
    bindings = sorted([i, p, "ok", runner.sha(raw)] for (i, p), raw in data.items())
    if runner.sha(json.dumps(bindings, separators=(",", ":")).encode()) != FULL_SOURCE:
        raise ValueError("Changed extended scope")
    runner.review_packets(args, cases, (data, patches), originals)
    if lab._packet_pin(score.read_rows(args.out)[0]) != FULL_PACKET_PIN:
        raise ValueError("Expanded panel differs from the frozen mapping")


def _check_witness(row):
    if row["verdict"] != "PRESENT":
        return
    for field in ("input", "expected", "actual"):
        if not isinstance(row.get(field), str) or not row[field].strip():
            raise ValueError("Missing functional witness")
    if row["expected"].strip().casefold() == row["actual"].strip().casefold():
        raise ValueError("Identical expected and predicted behavior")


def _sensitivity(cases, keys, first, second):
    affected = {
        r["packet"] for r in first + second if r.get("possible_cross_packet_read")
    }
    if (
        runner.sha(lab.canonical_bytes(sorted(affected)))
        != "a1aea3a89480f6917e31330d2c8a47ac6d85de668dad62ea449ee9d4003d27ab"
    ):
        raise ValueError("Missing or changed original exposure disclosure")
    remaining = {k: v for k, v in keys.items() if k not in affected}
    result = score.functional(
        cases,
        remaining,
        [r for r in first if r["packet"] in remaining],
        [r for r in second if r["packet"] in remaining],
    )
    result["excluded_packets"] = len(affected)
    result["reason"] = (
        "One batch searched outside its source assignment. Label access was not reported. Exclude the entire batch only for sensitivity."
    )
    return result


def _expanded_keys(cases, join, join_digest):
    rows, digest = score.read_rows(join)
    if digest != join_digest or len(rows) != len(cases):
        raise ValueError("Unpinned or partial packet key")
    if lab._packet_pin(rows) != FULL_PACKET_PIN:
        raise ValueError("Changed expanded source, issue or line mapping")
    keys = {r["packet"]: r for r in rows}
    if len(keys) != len(rows) or {r["case_id"] for r in rows} != {
        c["case_id"] for c in cases
    }:
        raise ValueError("Duplicate or unexpected case key")
    if any(r["manifest_sha256"] != lab.SWE_PIN for r in rows):
        raise ValueError("Wrong manifest")
    return keys


def replay_review(cases, join, join_digest, files):
    """A predicted counterexample is not a reproduced failure."""
    keys = _expanded_keys(cases, join, join_digest)
    sets = [score.read_rows(f) for f in files]
    for reviews, _ in sets:
        for row in reviews:
            _check_witness(row)
    (first, a), (second, b) = sets
    if sorted(first, key=lambda r: r["packet"]) == sorted(
        second, key=lambda r: r["packet"]
    ):
        raise ValueError("Duplicate review")
    receipt = score.functional(cases, keys, first, second)
    receipt["isolation"] = "UNVERIFIED"
    assignment = runner.sha(
        lab.canonical_bytes({k["case_id"]: token for token, k in keys.items()})
    )
    if assignment == "4952abfd788532db81e533b202d23ade213a6b872f95dd0ea5cb607df3cd30c8":
        receipt["sensitivity"] = _sensitivity(cases, keys, first, second)
        receipt["isolation"] = "POSSIBLE_CROSS_PACKET_READ"
    receipt["packet_pin"] = FULL_PACKET_PIN
    receipt.update(
        lane="functional-witness",
        exposed_panel=True,
        blocking_authority=False,
        execution_verified=False,
        source_pin=FULL_SOURCE,
        manifest_sha256=lab.SWE_PIN,
        join_sha256=join_digest,
        review_sha256=[a, b],
        rubric=RUBRIC,
        scorer_sha256=runner.sha(Path(score.__file__).read_bytes()),
        adapter_sha256=runner.sha(Path(__file__).read_bytes()),
    )
    receipt["receipt_sha256"] = runner.sha(lab.canonical_bytes(receipt))
    return receipt


def main():
    """Prepare a fresh private join or replay two completed review tables."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--dataset", type=Path)
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument("--packets", type=Path)
    parser.add_argument("--key", type=Path)
    parser.add_argument("--key-sha256")
    parser.add_argument("--reviews", type=Path, nargs=2)
    args = parser.parse_args()
    cases = runner.manifest(lab.SWE_PATH)
    if args.dataset and args.cache_dir and args.packets:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        return prepare_panel(args, cases)
    if not all([args.key, args.key_sha256, args.reviews]):
        parser.error(
            "Supply dataset, cache and packets or a pinned key and two reviews"
        )
    result = replay_review(cases, args.key, args.key_sha256, args.reviews)
    with args.out.open("xb") as f:
        f.write(lab.canonical_bytes(result) + b"\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
