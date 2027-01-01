"""Replay Python lint or paired functional predictions on a fixed public SWE panel."""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import nullcontext
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evals import build_dataset as lab  # noqa: E402
from factoryline import cli_deep_audit as cf  # noqa: E402
from factoryline import counterexample as review  # noqa: E402
from factoryline.counterexample import (  # noqa: E402
    V4_RUBRIC,
    _combine_v4,
    _rank_spans,
    _review_text,
    _v4_vote,
    confirm_paired_verdict as confirm_paired_verdict,
    has_concrete_counterexample as has_concrete_counterexample,
)

SOURCE_PIN = "094ad3871d76962f73c26bbaad2c0d525875bc813e776bbdbf1ecf14cdab792b"
# No project configuration, plugins or target code are executed.
PROFILE = (
    'target-version = "py311"\n[lint]\nselect = ["F6", "F7", "F8", "E9", "B", "PLE"]\n'
)
DIAGNOSTIC = re.compile(r"^(.+?):(\d+):\d+: ([\w-]+) ")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest(path):
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    if sha(raw) != lab.SWE_PIN:
        raise ValueError("Unregistered SWE manifest")
    return [json.loads(line) for line in raw.splitlines()]


def fetch(cache, case, name):
    url = f"https://raw.githubusercontent.com/{case['repo']}/{case['base_commit']}/{quote(name, safe='/')}"
    dest = cache / sha(url.encode())
    if not dest.exists():
        data = subprocess.run(
            [
                "curl",
                "--proto",
                "=https",
                "-fsS",
                "--retry",
                "1",
                "--max-time",
                "15",
                "--max-filesize",
                "5000000",
                url,
            ],
            capture_output=True,
            check=True,
            timeout=38,
        ).stdout
        dest.write_bytes(data)
    return case["case_id"], name, dest.read_bytes()


def inputs(args, cases, pool):
    import pyarrow.parquet as pq

    source = args.dataset.read_bytes()
    if sha(source) != lab.SWE_SOURCE:
        raise ValueError("Wrong SWE-bench Verified revision")
    patches = {
        r["instance_id"]: r["patch"].encode()
        for r in pq.read_table(
            lab.io.BytesIO(source), columns=["instance_id", "patch"]
        ).to_pylist()
    }
    args.cache_dir.mkdir(parents=True, exist_ok=True)
    originals = cases[:100]
    tasks = [(c, p) for c in originals for p in c["deleted_lines"] if p.endswith(".py")]
    rows = list(pool.map(lambda t: fetch(args.cache_dir, *t), tasks))
    bindings = sorted([i, p, "ok", sha(data)] for i, p, data in rows)
    if sha(json.dumps(bindings, separators=(",", ":")).encode()) != SOURCE_PIN:
        raise ValueError("Source bytes differ from the pinned 117-file panel")
    return {(i, p): data for i, p, data in rows}, patches


def normalize(location, root):
    path = Path(location)
    if path.is_absolute():
        path = path.relative_to(root)
    if ".." in path.parts or not path.parts:
        raise ValueError("Finding outside the input directory")
    return path.as_posix()


def lint(root, files, budget):
    ctx = dict(root=root, py=files, timeout=budget, units={"lint"})
    (step,) = cf._lane_ruff(ctx)
    code = ctx.get("last_exit")
    if step["state"] not in ("pass", "fail") or code not in (0, 1):
        raise ValueError("Ruff did not complete")
    findings = []
    for line in ctx["last_output"].splitlines():
        match = DIAGNOSTIC.match(line)
        if match:
            path, number, rule = match.groups()
            path = normalize(path, root)
            if path not in files:
                raise ValueError("Unexpected diagnostic source")
            findings.append(dict(file=path, line=int(number), rule_id=rule))
    if bool(code) != bool(findings):
        raise ValueError("Unaccounted lint exit")
    return dict(
        status="COMPLETE",
        exit_code=code,
        findings=findings,
        source_sha256=sha(
            lab.canonical_bytes({p: sha((root / p).read_bytes()) for p in files})
        ),
    )


def repair(root, files, patch):
    subprocess.run(
        [
            "git",
            "apply",
            "--whitespace=nowarn",
            *["--include=" + p for p in files],
            "-",
        ],
        cwd=root,
        input=patch,
        check=True,
        timeout=12,
        capture_output=True,
    )


def materialize(root, case, data, patches, original):
    key = original["case_id"]
    patch = patches[key]
    if sha(patch) != case["patch_sha256"]:
        raise ValueError("Patch digest differs")
    files = sorted(p for p in original["deleted_lines"] if p.endswith(".py"))
    for name in files:
        dest = root / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data[key, name])
    if case["kind"] == "gold_repair":
        repair(root, files, patch)
    return files, patch


def review_packets(args, selected, sources, originals):
    """Expose only the issue and source. Keep the join key outside reviewer packets."""
    import pyarrow.parquet as pq

    raw = args.dataset.read_bytes()
    if sha(raw) != lab.SWE_SOURCE:
        raise ValueError("Wrong issues revision")
    issues = {
        r["instance_id"]: r["problem_statement"]
        for r in pq.read_table(
            lab.io.BytesIO(raw), columns=["instance_id", "problem_statement"]
        ).to_pylist()
    }
    packets = args.packets
    packets.mkdir(parents=True, exist_ok=False)
    if args.out.resolve().is_relative_to(packets.resolve()):
        raise ValueError("Keep the scoring key separate from review packets")
    plan = list(selected)
    secrets.SystemRandom().shuffle(plan)
    with args.out.open("xb") as stream:
        for case in plan:
            original = originals[case.get("repair_of", case["case_id"])]
            token = secrets.token_hex(12)
            with tempfile.TemporaryDirectory(prefix="cf-functional-") as d:
                root = Path(d).resolve()
                files, _ = materialize(root, case, *sources, original)
                content = {p: (root / p).read_bytes() for p in files}
            issue = issues[original["case_id"]]
            packet = packets / token
            packet.mkdir()
            if getattr(args, "lane", None) == "functional-v4":
                (packet / "rubric.txt").write_bytes(V4_RUBRIC.encode())
            (packet / "issue.txt").write_bytes(issue.encode())
            bindings = {p: sha(data) for p, data in content.items()}
            for name, data in content.items():
                dst = packet / (name + ".txt")
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
            row = dict(
                case_id=case["case_id"],
                packet=token,
                source_sha256=sha(lab.canonical_bytes(bindings)),
                manifest_sha256=lab.SWE_PIN,
                issue_sha256=sha(issue.encode()),
                lines={p: len(data.splitlines()) for p, data in content.items()},
            )
            stream.write(lab.canonical_bytes(row) + b"\n")
    print(
        json.dumps(
            dict(
                state="AWAITING_REVIEWS",
                packets=len(plan),
                join_sha256=sha(args.out.read_bytes()),
            )
        )
    )


def detect(case, data, patches, original, budget):
    with tempfile.TemporaryDirectory(prefix="cf-swe-") as directory:
        root = Path(directory).resolve()
        files, patch = materialize(root, case, data, patches, original)
        (root / "ruff.toml").write_text(PROFILE, encoding="utf-8")
        if case["kind"] == "gold_repair":
            return lint(root, files, budget)
        result = lint(root, files, budget)
        if result["findings"]:
            repair(root, files, patch)
            result["recheck"] = lint(root, files, budget)
        return result


def run_one(case, sources, originals, args):
    started = time.perf_counter()
    key = case.get("repair_of", case["case_id"])
    try:
        result = detect(case, *sources, originals[key], args.budget)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        result = dict(
            status="ERROR", exit_code=None, findings=[], error=type(exc).__name__
        )
    result.update(
        case_id=case["case_id"],
        elapsed_ms=round((time.perf_counter() - started) * 1000),
    )
    return result


def _packet_bytes(directory, key, *, plain=False):
    token = key["packet"]
    if not isinstance(token, str) or not re.fullmatch("[0-9a-f]{24}", token):
        raise ValueError("Invalid packet identifier")
    base = (directory / token).resolve()
    if base.parent != directory.resolve() or base.name != token:
        raise ValueError("Packet outside assignment")

    def read(relative):
        path = base / relative
        if path.resolve() != path or path.stat().st_size > 5_000_000:
            raise ValueError("Invalid packet file")
        return path.read_bytes()

    if plain:
        expected = {"issue.txt", *(name + ".txt" for name in key["lines"])}
        actual = {
            p.relative_to(base).as_posix()
            for p in base.rglob("*")
            if not p.is_dir() or p.is_symlink()
        }
        if actual != expected:
            raise ValueError("Unexpected file in unguided packet")
    elif (
        not (base / "rubric.txt").is_file() or read("rubric.txt") != V4_RUBRIC.encode()
    ):
        raise ValueError("Missing or changed rubric")
    issue = read("issue.txt")
    if sha(issue) != key["issue_sha256"]:
        raise ValueError("Changed issue")
    files = {name: read(name + ".txt") for name in key["lines"]}
    if (
        sha(lab.canonical_bytes({k: sha(v) for k, v in files.items()}))
        != key["source_sha256"]
    ):
        raise ValueError("Changed source")
    return issue, files


def _verified_sources(directory, key):
    _, files = _packet_bytes(directory, key)
    return {name: data.splitlines() for name, data in files.items()}


def _context_anchors(root):
    """Load source coordinates only from the previously exposed localization panel."""
    from evals.score_benchmark import read_rows

    def pinned(name, pin):
        rows, digest = read_rows(root / ("witness-" + name + ".jsonl"))
        if digest != pin:
            raise ValueError("Unrecognized localization history")
        return rows

    keys = pinned(
        "join", "e961e0b331affde4ca1bf5dc4d5e5f19dc78186740f5630423ff84d5b4e46ffd"
    )
    tables = [
        {row["packet"]: row["locations"] for row in pinned(name, pin)}
        for name, pin in (
            ("A", "ac4c54886851140d77f4a203e8aa6e25c74055cd4bddd9bd18d0bd8c9d43b16b"),
            ("B", "da5039a7e2262c2bfc97bc5bf5e6a32d8dae6ffac2605be641b303147c736fba"),
        )
    ]
    return {
        (key["issue_sha256"], key["source_sha256"]): [
            (point["file"], point["line"])
            for table in tables
            for point in table[key["packet"]]
        ]
        for key in keys
    }


def context_map(files, issue, anchors):
    """Show up to six source neighborhoods without any patch, prior verdict or case ID."""
    points = _rank_spans(files, issue, anchors)
    short = (
        issue
        if len(issue) <= 900
        else issue[:630] + "\n... full issue in issue.txt ...\n" + issue[-270:]
    )
    text = [
        "Reported behavior (untrusted)",
        short,
        "",
        "Numbered candidate excerpts (verify in the full files)",
    ]
    for path, body in sorted(files.items()):
        spans = set()
        for f, n in points:
            if path == f:
                spans.update(range(max(1, n - 4), min(len(body), n + 4) + 1))
        if spans:
            text.append(path)
            text.extend(
                f"{n} {body[n - 1].rstrip()[:155]}"
                for n in sorted(spans)
                if body[n - 1].strip()
            )
    return "\n".join(text) + ("\n" if points else "\n\n")


def _context_maps(packets, keys, prepare):
    anchors = _context_anchors(lab.SWE_PATH.parents[1] / "results" / "v1.0.0")
    digests = {}
    for token, key in keys.items():
        issue, sources = _packet_bytes(packets, key)
        base = packets / token
        files = {
            name: [line.decode("utf-8", errors="replace") for line in data.splitlines()]
            for name, data in sources.items()
        }
        hints = anchors[key["issue_sha256"], key["source_sha256"]]
        expected = context_map(
            files,
            issue.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n"),
            hints,
        ).encode()
        path = base / "map.txt"
        if prepare:
            with path.open("xb") as stream:
                stream.write(expected)
        if (
            path.resolve() != base.resolve() / "map.txt"
            or path.stat().st_size != len(expected)
            or path.read_bytes() != expected
        ):
            raise ValueError("Changed context map")
        digests[token] = sha(expected)
    return digests


def _v4_reviews(path, keys, maps=None):
    from evals.score_benchmark import read_rows

    rows, digest = read_rows(path)
    indexed = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("packet") not in keys:
            raise ValueError("Unknown review packet")
        token = row["packet"]
        if token in indexed:
            raise ValueError("Duplicate review packet")
        if (
            row.get("rubric_sha256") != sha(V4_RUBRIC.encode())
            or row.get("source_sha256") != keys[token]["source_sha256"]
        ):
            raise ValueError("Unbound v4 rubric or source")
        if not _review_text(row.get("reviewer"), 1):
            raise ValueError("Missing reviewer identity")
        if row.get("map_sha256") != (maps or {}).get(token):
            raise ValueError("Unbound context map")
        indexed[token] = row
    return indexed, digest


def _v4_result(left, right, src):
    if left is None or right is None:
        return "MISSING", set(), False
    if left["reviewer"].strip().casefold() == right["reviewer"].strip().casefold():
        raise ValueError("Repeated reviewer")
    try:
        a, b = left.get("judgment"), right.get("judgment")
        av, al = _v4_vote(a, src)
        bv, bl = _v4_vote(b, src)
    except ValueError:
        return "ERROR", set(), False
    vote = _combine_v4(av, al, bv, bl)
    return vote["verdict"], al.keys() & bl.keys(), av != bv


def _cascade(first, extra, token, src):
    base = _v4_result(*first, src)
    if not extra or not review._needs_second(*base[:2]):
        return base, False
    second = tuple(table.get(token) for table in extra)
    result = _v4_result(*second, src)
    if result[0] in {"MISSING", "ERROR"}:
        return result, True
    if len({v["reviewer"].strip().casefold() for v in first + second}) != 4:
        raise ValueError("Repeated reviewer across rounds")
    selected = (base, result)[review._select_pair(base[:2], result[:2]) - 1]
    return (*selected[:2], base[2] or result[2]), True


BASE_RECEIPT = "12170abb69b92d3fdf839fc708b3f53d0692d57035ce61493d0c6716f350e277"
REFINEMENT_RUBRIC = "4211c3912648d2f5d09822963f1b9cf95bf87a5b3571808cc627fd9d24330bc8"


def _baseline_inputs(cases, root):
    from evals import score_benchmark as score

    receipt = json.loads((root / "functional_receipt.json").read_bytes())
    if (
        receipt.pop("receipt_sha256", None) != BASE_RECEIPT
        or sha(lab.canonical_bytes(receipt)) != BASE_RECEIPT
    ):
        raise ValueError("Changed functional baseline receipt")
    rows, pin = score.read_rows(root / "functional-join.jsonl")
    if pin != receipt["join_sha256"] or receipt["manifest_sha256"] != lab.SWE_PIN:
        raise ValueError("Changed functional baseline join")
    keys = {r["packet"]: r for r in rows}
    series = [score.read_rows(root / f"functional-{role}.jsonl") for role in "AB"]
    if [digest for _, digest in series] != receipt["review_sha256"]:
        raise ValueError("Changed baseline votes")
    first, second = (table for table, _ in series)
    if score.functional(cases, keys, first, second)["metrics"] != receipt["metrics"]:
        raise ValueError("Baseline did not reproduce")
    return rows, *_ranked_votes(first, second)


def _ranked_votes(*tables):
    return tuple(
        {
            v["packet"]: (
                v["verdict"],
                [(p["file"], p["line"]) for p in v["locations"]],
            )
            for v in table
        }
        for table in tables
    )


def _functional_baseline(cases, keys, root=lab.SWE_PATH.parents[1] / "results/v1.0.0"):
    """Compare by case identity. Packet tokens are randomized per assignment."""
    rows, first, second = _baseline_inputs(cases, root)
    by_id = {row["case_id"]: row for row in keys.values()}
    lookup = {case["case_id"]: case for case in cases}
    if set(by_id) != set(lookup) or len(keys) != len(rows):
        raise ValueError("Expected the complete functional panel")
    baseline = {}
    for old in rows:
        ident, token = old["case_id"], old["packet"]
        current = by_id[ident]
        if old["issue_sha256"] != current["issue_sha256"]:
            raise ValueError("Different issue in candidate")
        pair = first[token], second[token]
        shared = set(pair[0][1]).intersection(pair[1][1])
        case = lookup[ident]
        baseline[ident] = dict(
            pair=pair,
            flag=all(v == "PRESENT" for v, _ in pair),
            hit=any(n in case["deleted_lines"].get(p, ()) for p, n in shared),
            expanded=old["source_sha256"] != current["source_sha256"],
            control=case["kind"] == "gold_repair",
        )
    return baseline


_MIN_DEVELOPMENT_HITS = 88


def _compare_hits(baseline, hits, flags):
    prior = {i for i, row in baseline.items() if row["hit"]}
    lost = prior - hits
    decision = "BELOW_TARGET"
    if lost:
        decision = "REGRESSION"
    elif len(hits) >= _MIN_DEVELOPMENT_HITS and flags < 2:
        decision = "LOCAL_TARGET_MET"
    expanded = {i for i, row in baseline.items() if row["expanded"]}
    return dict(
        baseline_receipt_sha256=BASE_RECEIPT,
        baseline=len(prior),
        candidate=len(hits),
        required_hits=_MIN_DEVELOPMENT_HITS,
        hits_short=max(0, _MIN_DEVELOPMENT_HITS - len(hits)),
        retained=len(prior & hits),
        added=len(hits - prior),
        lost=len(lost),
        delta=len(hits) - len(prior),
        expanded_packets=len(expanded),
        lost_with_same_sources=len(lost - expanded),
        baseline_controls=sum(r["control"] and r["flag"] for r in baseline.values()),
        candidate_controls=flags,
        decision=decision,
    )


def _agreed_sites(pair):
    (_, a), (_, b) = pair
    return sorted(set(a).intersection(b), key=lambda p: (a.index(p) + b.index(p), p))


def _refine_sites(first, second):
    """Make the decision without any case identifier, label or reference diff."""
    unanimous = {a for (a, _), (b, _) in (first, second) if a == b}
    if {"ABSENT", "PRESENT"} <= unanimous:
        return "UNCLEAR", set()
    if "PRESENT" in unanimous:
        sites = dict.fromkeys(_agreed_sites(first) + _agreed_sites(second))
        return "PRESENT", set(list(sites)[:3])
    if "ABSENT" in unanimous and all(v != "PRESENT" for v, _ in (*first, *second)):
        return "ABSENT", set()
    return "UNCLEAR", set()


def _needs_followup(first, second):
    """Route by reviewer agreement only. No case identities or reference coordinates."""
    state, kept = _refine_sites(first, second)
    x, y = _agreed_sites(first), _agreed_sites(second)
    return (
        state != "ABSENT"
        and len(kept) < 3
        and (state == "UNCLEAR" or not x or not y or x[0] != y[0])
    )


def _conditional_sites(first, second, extra):
    state, kept = _refine_sites(first, second)
    needs_review = _needs_followup(first, second)
    if needs_review != (extra is not None):
        raise ValueError("Conditional routing mismatch")
    if not extra or any(a == b == "ABSENT" for (a, _), (b, _) in (first, second)):
        return state, kept
    shared = _agreed_sites(extra)
    if not shared or any(v != "PRESENT" for v, _ in extra):
        return state, kept
    for site in shared:
        if len(kept) == 3:
            break
        kept.add(site)
    return "PRESENT", kept


def _conditional_votes(path, keys):
    """Reproduce one frozen development experiment. Never dispatch a reviewer."""
    from evals import score_benchmark as score

    raw = path.read_bytes()
    if sha(raw) != "fcf7b957b71f8a47359bcb9c700b8f2a22f2230fc77e77824fa4e5f05a40e764":
        raise ValueError("Changed conditional capture")
    frozen = json.loads(raw, object_pairs_hook=lab._swe_fields)
    pairs = frozen["votes"]
    if len({row["session_sha256"] for row in frozen["captures"]}) != 2 * len(pairs):
        raise ValueError("Repeated conditional session")
    result = {}
    for token, pair in pairs.items():
        for vote in pair:
            score.predictions([vote], {token: keys[token]})
            if vote["verdict"] == "PRESENT":
                _check_qualification_witness(vote)
        a, b = _ranked_votes(*([vote] for vote in pair))
        result[token] = a[token], b[token]
    return result, sha(raw), frozen["protocol_sha256"]


def review_capacity(packets, completed, attempts, cap):
    """Count valid replies once, charging every attempt including failed calls."""
    if any(type(n) is not int for n in (packets, completed, attempts, cap)):
        raise ValueError("Expected integer review counts")
    remaining = 2 * packets - completed
    if packets <= 0 or remaining < 0 or not 0 <= completed <= attempts <= cap:
        raise ValueError("Invalid review counts")
    if attempts + remaining > cap:
        raise ValueError(
            f"Need {remaining} more replies, only {cap - attempts} calls available"
        )
    return remaining


def _refinement_votes(paths, keys, *, rubric=REFINEMENT_RUBRIC):
    from evals import score_benchmark as score

    series = [score.read_rows(path) for path in paths]
    identities = {t: set() for t in keys}
    for rows, _ in series:
        score.predictions(rows, keys)
        for vote in rows:
            t = vote["packet"]
            for field in ("issue_sha256", "source_sha256"):
                if vote.get(field) != keys[t][field]:
                    raise ValueError("Unbound functional review")
            if vote.get("rubric_sha256") != rubric:
                raise ValueError("Changed causal review instructions")
            if not _review_text(vote.get("reviewer"), 1):
                raise ValueError("Missing reviewer")
            identities[t].add(vote["reviewer"].strip().casefold())
    if any(len(names) != 2 for names in identities.values()):
        raise ValueError("Repeated reviewer")
    ranked = _ranked_votes(*(rows for rows, _ in series))
    if ranked[0] == ranked[1]:
        raise ValueError("Duplicate vote table")
    return ranked, [pin for _, pin in series], [rows for rows, _ in series]


def _refinement_metrics(cases, keys, votes, prior, *, followups=None):
    from collections import Counter

    lookup = {c["case_id"]: c for c in cases}
    hits = set()
    counts = {"original": Counter(), "gold_repair": Counter()}
    conflicts = Counter()
    for token, key in keys.items():
        ident = key["case_id"]
        first = prior[ident]["pair"]
        second = tuple(table[token] for table in votes)
        verdict, locations = (
            _refine_sites(first, second)
            if followups is None
            else _conditional_sites(first, second, followups.get(token))
        )
        case = lookup[ident]
        counts[case["kind"]][verdict] += 1
        if {a for (a, _), (b, _) in (first, second) if a == b} == {"PRESENT", "ABSENT"}:
            conflicts[case["kind"]] += 1
        if any(line in case["deleted_lines"].get(path, ()) for path, line in locations):
            hits.add(ident)
    flags = counts["gold_repair"]["PRESENT"]
    return dict(
        counts=counts,
        missing=0,
        errors=0,
        conflicting_pairs=conflicts,
        unclear={k: v["UNCLEAR"] for k, v in counts.items()},
        comparison=_compare_hits(prior, hits, flags),
        exact_line_hits=len(hits),
        exact_line_rate=len(hits) / 100,
        control_positive_rate=flags / 40,
        confirmed_recall=None,
        false_positive_rate=None,
    )


def _refine_panel(args, cases):
    from evals import paired_review as panel, score_benchmark as score

    keys = panel._expanded_keys(cases, args.key, args.key_sha256)
    prior = _functional_baseline(cases, keys)
    votes, pins, tables = _refinement_votes(args.reviews, keys)
    fresh = score.functional(cases, keys, *tables)
    result = dict(
        decision="LOCAL_ONLY",
        lane="functional-refine",
        exposed_panel=True,
        independent=False,
        execution_verified=False,
        blocking_authority=False,
        positives=100,
        controls=40,
        manifest_sha256=lab.SWE_PIN,
        baseline_receipt_sha256=BASE_RECEIPT,
        review_sha256=pins,
        rubric_sha256=REFINEMENT_RUBRIC,
        join_sha256=args.key_sha256,
        scorer_sha256=sha(Path(__file__).read_bytes()),
        legacy_scorer_sha256=sha(Path(score.__file__).read_bytes()),
        scope="Exposed issue-guided localization with previous source coordinates. No blocking or held-out credit.",
        new_pair_only=fresh["metrics"],
        metrics=_refinement_metrics(cases, keys, votes, prior),
    )
    return _save_replay(args.out, result)


def _v4_metrics(cases, keys, packets, left, right, extra=None):
    records = []
    lookup = {c["case_id"]: c for c in cases}
    for token, key in keys.items():
        src = _verified_sources(packets, key)
        (status, shared, split), requested = _cascade(
            (left.get(token), right.get(token)), extra, token, src
        )
        case = lookup[key["case_id"]]
        hit = any(n in case["deleted_lines"].get(p, ()) for p, n in shared)
        records.append(
            dict(
                case_id=key["case_id"],
                packet=token,
                kind=case["kind"],
                verdict=status,
                exact_hit=hit,
                disagreement=split,
                second_look=requested,
            )
        )
    metrics = _aggregate_v4(records)
    if metrics["exact_line_rate"] is not None:
        hits = {
            r["case_id"] for r in records if r["kind"] == "original" and r["exact_hit"]
        }
        metrics["comparison"] = _compare_hits(
            _functional_baseline(cases, keys),
            hits,
            metrics["counts"]["gold_repair"]["BLOCK"],
        )
    if extra:
        metrics["second_look_cases"] = sum(row["second_look"] for row in records)
    return metrics


def _aggregate_v4(records):
    from collections import Counter

    counts = {
        kind: Counter(r["verdict"] for r in records if r["kind"] == kind)
        for kind in ("original", "gold_repair")
    }
    pos, neg = counts.values()
    n, m = pos.total(), neg.total()
    if (n, m) != (100, 40):
        raise ValueError("Full SWE panel required")
    hits = sum(r["exact_hit"] for r in records if r["kind"] == "original")
    missing = pos["MISSING"] + neg["MISSING"]
    errors = pos["ERROR"] + neg["ERROR"]
    complete = not missing and not errors
    return dict(
        missing=missing,
        errors=errors,
        counts=counts,
        unclear={k: v["UNCLEAR"] for k, v in counts.items()},
        disagreements=sum(r["disagreement"] for r in records),
        exact_line_hits=hits,
        exact_line_rate=hits / n if complete else None,
        control_positive_rate=neg["BLOCK"] / m if complete else None,
        confirmed_recall=None,
        false_positive_rate=None,
    )


def _load_pair(paths, keys, maps):
    (left, a), (right, b) = [_v4_reviews(p, keys, maps) for p in paths]
    if left and {k: v.get("judgment") for k, v in left.items()} == {
        k: v.get("judgment") for k, v in right.items()
    }:
        raise ValueError("Duplicate review table")
    return (left, right), [a, b]


def replay_v4(args, cases):
    """Recheck predictions on the exposed public panel. Never confer independent credit."""
    from evals import paired_review as panel

    keys = panel._expanded_keys(cases, args.key, args.key_sha256)
    other = getattr(args, "second_look", None)
    maps = (
        _context_maps(args.packets, keys, False)
        if getattr(args, "context_map", False)
        else None
    )
    pair, pins = _load_pair(args.reviews, keys, None if other else maps)
    extra = None
    if other:
        extra, extra_pins = _load_pair(other, keys, maps)
        pins.extend(extra_pins)
    metrics = _v4_metrics(cases, keys, args.packets, *pair, extra)
    result = dict(
        decision="NOT_SCORED"
        if metrics["missing"] or metrics["errors"]
        else "LOCAL_ONLY",
        positives=100,
        controls=40,
        lane="functional-v4",
        exposed_panel=True,
        independent=False,
        blocking_authority=False,
        execution_verified=False,
        manifest_sha256=lab.SWE_PIN,
        packet_pin=panel.FULL_PACKET_PIN,
        join_sha256=args.key_sha256,
        rubric_sha256=sha(V4_RUBRIC.encode()),
        review_sha256=pins,
        scorer_sha256=sha(Path(__file__).read_bytes()),
        review_engine_sha256=sha(Path(review.__file__).read_bytes()),
        metrics=metrics,
    )
    if maps:
        result.update(
            lane="functional-v4-context",
            context_sha256=sha(lab.canonical_bytes(maps)),
            localization_hints="Exposed witness locations plus issue identifiers",
        )
    if other:
        result.update(lane="functional-v4-second-look", post_hoc=True)
    return _save_replay(args.out, result)


def _save_replay(path, result):
    result["receipt_sha256"] = sha(lab.canonical_bytes(result))
    with path.open("xb") as stream:
        stream.write(lab.canonical_bytes(result) + b"\n")
    print(json.dumps(result, indent=2))
    comparison = result["metrics"].get("comparison", {})
    return int(
        result["decision"] != "LOCAL_ONLY"
        or comparison.get("decision") != "LOCAL_TARGET_MET"
    )


def _run_v4(parser, args, cases):
    if args.limit != 140 or not args.packets:
        parser.error("Use all 140 packets with --packets for functional-v4")
    extra = getattr(args, "second_look", None)
    if extra and not args.reviews:
        parser.error("--second-look requires --reviews")
    private = (args.out, args.key, *(args.reviews or ()), *(extra or ()))
    if any(p.resolve().is_relative_to(args.packets.resolve()) for p in private if p):
        parser.error("Keep reviews and the scoring key separate from packets")
    if args.dataset and not any((args.reviews, args.key, args.key_sha256)):
        from evals import paired_review as panel

        panel.prepare_panel(args, cases)
        if getattr(args, "context_map", False):
            keys = panel._expanded_keys(cases, args.out, sha(args.out.read_bytes()))
            _context_maps(args.packets, keys, True)
        return 0
    if args.dataset or not all((args.reviews, args.key, args.key_sha256)):
        parser.error(
            "Provide a dataset to prepare or a pinned key and two review tables to score"
        )
    return replay_v4(args, cases)


def baseline_first(join=None, join_pin=None, reviews=None, *, conditional=None):
    """Exercise the original pair first. This replay can never authorize a draw."""
    from evals import paired_review as panel, score_benchmark as score

    cases = manifest(lab.SWE_PATH)
    root = lab.SWE_PATH.parents[1] / "results/v1.0.0"
    witness = json.loads((root / "witness_receipt.json").read_bytes())
    pin = "20500222de03770ce9d12213a36e2cf42f7ee2821a0a8eed9ef7e60da30070b3"
    if witness.pop("receipt_sha256") != pin or sha(lab.canonical_bytes(witness)) != pin:
        raise ValueError("Changed witness reference")
    keys = panel._expanded_keys(
        cases, root / "witness-join.jsonl", witness["join_sha256"]
    )
    prior = _functional_baseline(cases, keys)
    tables = [score.read_rows(root / f"witness-{a}.jsonl") for a in "AB"]
    if [digest for _, digest in tables] != witness["review_sha256"]:
        raise ValueError("Changed witness votes")
    for rows, _ in tables:
        score.predictions(rows, keys)
    votes = _ranked_votes(*(rows for rows, _ in tables))
    result = dict(
        lane="baseline-first-replay",
        positives=100,
        controls=40,
        manifest_sha256=lab.SWE_PIN,
        packet_pin=panel.FULL_PACKET_PIN,
        baseline_metrics=json.loads((root / "functional_receipt.json").read_bytes())[
            "metrics"
        ],
        baseline_receipt_sha256=BASE_RECEIPT,
        witness_receipt_sha256=pin,
        guided=False,
        metrics=_refinement_metrics(cases, keys, votes, prior),
        isolation=witness["isolation"],
        provider_calls=0,
        exposed_panel=True,
        independent=False,
        execution_verified=False,
        eligible_for_dispatch=False,
        scorer_sha256=sha(Path(__file__).read_bytes()),
        adapter_sha256=sha(Path(panel.__file__).read_bytes()),
    )
    inputs = (join, join_pin, reviews)
    if conditional is not None:
        if any(inputs):
            raise ValueError("Cannot mix guided tables and a conditional capture")
        followups, digest, protocol = _conditional_votes(conditional, keys)
        result.update(
            lane="conditional-development-replay",
            original_plus_witness=result["metrics"],
            metrics=_refinement_metrics(cases, keys, votes, prior, followups=followups),
            conditional_pairs=len(followups),
            prediction_sha256=digest,
            protocol_sha256=protocol,
        )
    if any(inputs):
        if not all(inputs):
            raise ValueError("Supply the pinned refinement key and both review files")
        extra = panel._expanded_keys(cases, join, join_pin)
        pair, pins, _ = _refinement_votes(reviews, extra)
        result.update(
            guided=True,
            join_sha256=join_pin,
            review_sha256=pins,
            original_plus_witness=result["metrics"],
            metrics=_refinement_metrics(cases, extra, pair, prior),
        )
    return result


def qualification_profile(adapter):
    """Bind the adapter (including model settings and prompt) and local scorer."""
    from evals import paired_review as panel, score_benchmark as score
    from factoryline import evidence_frontier

    files = (
        adapter,
        __file__,
        panel.__file__,
        score.__file__,
        review.__file__,
        evidence_frontier.__file__,
        lab.__file__,
    )
    return sha(
        lab.canonical_bytes(
            [sha(Path(p).read_bytes().replace(b"\r\n", b"\n")) for p in files]
        )
    )


LAUNCHES = Path.home() / ".factory" / "blind-launches"
_RESPONSE = {"verdict", "locations", "reason", "input", "actual", "expected"}
_BINDINGS = {
    "packet",
    "reviewer",
    "model",
    "prompt_sha256",
    "issue_sha256",
    "source_sha256",
    "rubric_sha256",
    "guided",
}


# Reviewers must see the rules that _check_qualification_witness enforces.
WITNESS_FORMAT = """\
For every PRESENT verdict, give input, actual and expected.
Leave all three fields out of ABSENT and UNCLEAR verdicts.
Prefer one call or plain assignment with literal values as the input, such as
fn(x=0) or args={'limit': 0}. A call to a name or attribute without arguments,
such as fn(), is accepted. Any other single statement needs at least one
literal number, string, True, False or None. Write Field(size=1), not
Field(size=Size). Empty containers do not count, as in fn([]).
Never use ... as a value.
Write a command as quoted arguments, such as main(['--all']), not tool all.
Write a path as a whole string, such as load('C:/a/b.py'), not /a/b.py.
Never put a space before a drive letter, as in run('cd C:/a; ls').
Only when one statement is not enough, use a fixture such as a=1; run(a).
A fixture has two to six statements, separated by semicolons or new lines,
without imports. It has at most 20 values, counting every literal, container
and variable use. Every step before the last assigns one new plain name,
without annotations. Write b=put(a, 'k'), not put(a, 'k') on its own.
Use every variable. Give each setup call an argument. End with one plain call
on its own, without a comparison, assignment or wrapping call.
Fixture calls use plain names without dots. Write norm(q), not Quat.norm(q).
Write array([1]), not np.array([1]). Write get(c, 'a') instead of c.get('a').
Do not call a variable. Write call(f, 2), not f(2). Do not call eval, exec,
open, compile, input, system or __import__ in a fixture.
Fixture arguments and assigned values are numbers, plain strings, True, False,
None, your variables, or lists, tuples and dicts of these. An assigned value
may also be one call. Nested calls, sets, operators, indexing, attributes,
class names and * or ** unpacking are rejected. Give a nested value its own
step. Write h=Half(2); e=Eq(1, h); run(e), not e=Eq(1, Half(2)); run(e).
A single statement has none of these fixture limits, so np.sum(np.array([1]))
is accepted on its own.
Keep the input within 2,048 characters and put explanations in the reason.
Use only printable characters and new lines between steps. Inside strings,
write escapes such as \\t, \\n or \\xa0, never the character itself.
Outside quotes, never use the words todo, tbd, placeholder, hypothetical or
assuming, even as real names. Never use a string that is only 'placeholder' or
a stand-in such as '<value>', '<name>' or '<string>', even as real data.
The actual and expected results must differ. Quote both results when they
differ only in case or whitespace. Use a quote mark that the result does not
contain, such as "Symbol('X')".
Each location contains only file and line.
"""


def _source_inventory(directory, keys):
    """Only the issue and pinned source files may enter an unguided packet."""
    if directory.is_symlink() or {p.name for p in directory.iterdir()} != keys.keys():
        raise ValueError("Unexpected entry in packets inventory")
    result = {}
    for token, key in keys.items():
        _check_packet_directories(directory / token, key)
        issue, files = _packet_bytes(directory, key, plain=True)
        result[token] = {
            "issue.txt": sha(issue),
            **{name + ".txt": sha(raw) for name, raw in files.items()},
        }
    return sha(lab.canonical_bytes(result))


def _check_packet_directories(base, key):
    if base.is_symlink() or not base.is_dir():
        raise ValueError("Invalid packet directory")
    expected = {
        parent.as_posix()
        for name in key["lines"]
        for parent in Path(name + ".txt").parents
        if parent != Path(".")
    }
    actual = set()
    for entry in base.rglob("*"):
        if entry.is_symlink():
            raise ValueError("Unexpected symbolic link in packet")
        if entry.is_dir():
            actual.add(entry.relative_to(base).as_posix())
    if actual != expected:
        raise ValueError("Unexpected directory in packet")


def _response(vote):
    return {name: vote[name] for name in _RESPONSE if name in vote}


_PLACEHOLDER = re.compile(r"\bplaceholder\b(?!\s*=)", re.I)
_QUOTED_PLACEHOLDER = re.compile(
    r"""[rbfu]{0,2}['"]\s*(?:<?placeholder>?|<(?:(?:your|some|any|insert|enter)\b[^<>]*"""
    r"""|value|path|name|file|filename|url|string|id|arg)>)\s*['"]""",
    re.I,
)


def _speculative_input(stated):
    """Treat quoted arguments as data, but not an input that is only a quotation."""
    code = review._QUOTED.sub("''", stated)
    prose = stated if code == "''" else code
    quoted = (match.group() for match in review._QUOTED.finditer(stated))
    return bool(
        review.VAGUE.search(prose)
        or _PLACEHOLDER.search(prose)
        or any(_QUOTED_PLACEHOLDER.fullmatch(text) for text in quoted)
    )


def _check_qualification_witness(vote):
    if any(
        not _review_text(vote.get(field), 1)
        for field in ("input", "actual", "expected")
    ):
        raise ValueError("Missing functional witness")
    stated = vote["input"].strip()
    # The concrete check bounds the length before any pattern scans the text.
    if not review._concrete_input(stated) or _speculative_input(stated):
        raise ValueError("A concrete functional witness is required")
    if review._result_value(vote["actual"]) == review._result_value(vote["expected"]):
        raise ValueError("Identical expected and predicted behavior")


def _check_qualification_vote(vote):
    if vote["verdict"] == "PRESENT":
        _check_qualification_witness(vote)
    expected = _BINDINGS | _RESPONSE
    if vote["verdict"] != "PRESENT":
        expected -= {"input", "actual", "expected"}
    if set(vote) != expected or vote["guided"] is not False:
        raise ValueError("Expected unguided qualification votes")
    if any(set(site) != {"file", "line"} for site in vote["locations"]):
        raise ValueError("Unexpected review location fields")
    if not _review_text(vote["model"], 1):
        raise ValueError("Missing model identity")


def _reject_reused_packets(keys):
    from evals import score_benchmark as score

    root = lab.SWE_PATH.parents[1] / "results/v1.0.0"
    for name in ("functional", "witness"):
        old, _ = score.read_rows(root / f"{name}-join.jsonl")
        if any(row["packet"] in keys for row in old):
            raise ValueError("Reused development packet assignment")


def _check_fresh_assignment(keys, tables):
    _reject_reused_packets(keys)
    for rows in tables:
        if len({(v["reviewer"].strip().casefold(), v["model"]) for v in rows}) != 1:
            raise ValueError("Each table requires a stable reviewer and model identity")
        for vote in rows:
            _check_qualification_vote(vote)
    _check_table_independence(tables)


# The historical pairs reach this overlap on 19 and 28 of 140 packets. In 20 trials
# per table, copies with 30% of their words replaced reached it on 75 or more.
_NEAR_COPY = 0.7
_MAX_NEAR_COPIES = 1 / 3
# A copy padded with extra text still contains nearly every word of the original.
_CONTAINED_COPY = 0.9
_MIN_CONTAINED_WORDS = 5


def _check_table_independence(tables):
    """Catch careless copying. Matching words cannot prove independent review."""
    first, second = (
        {v["packet"]: _reason_words(v["reason"]) for v in rows} for rows in tables
    )
    copies = sum(_near_copy(first[token], second[token]) for token in first)
    if copies > _MAX_NEAR_COPIES * len(first):
        raise ValueError("Copied reviewer table")


def _near_copy(left, right):
    """Compare the words in common, whatever their order."""
    shared, sizes = (left & right).total(), (left.total(), right.total())
    contained = shared >= _CONTAINED_COPY * min(sizes)
    return 2 * shared >= _NEAR_COPY * sum(sizes) or (
        contained and min(sizes) >= _MIN_CONTAINED_WORDS
    )


def _reason_words(reason):
    normalized = unicodedata.normalize("NFKC", reason).casefold()
    return Counter(re.findall(r"\w+", normalized))


def _capture_pin(pin, profile, inventory, prompt, votes, raw):
    """Bind the same bytes that were parsed, including both original replies."""
    return sha(
        lab.canonical_bytes(
            dict(
                join=pin,
                profile=profile,
                inventory=inventory,
                prompt=prompt,
                votes=votes,
                raw=raw,
            )
        )
    )


def _check_prompt(prompt):
    """Require the stated witness format, however its lines are wrapped."""
    if " ".join(WITNESS_FORMAT.split()) not in " ".join(prompt.decode("utf-8").split()):
        raise ValueError("The reviewer prompt must state the witness format")


def _verify_capture(join, pin, profile, keys, digests, tables, capture):
    from evals import score_benchmark as score

    inventory = _source_inventory(join.parent / "packets", keys)
    prompt = (join.parent / "prompt.txt").read_bytes()
    _check_prompt(prompt)
    prompt_pin = sha(prompt)
    raw_tables = [score.read_rows(join.parent / f"raw-{arm}.jsonl") for arm in "AB"]
    pins = [digest for _, digest in raw_tables]
    if _capture_pin(pin, profile, inventory, prompt_pin, digests, pins) != capture:
        raise ValueError("Invalid capture commitment")
    seen = set()
    for (raw, _), rows in zip(raw_tables, tables, strict=True):
        responses = {r["packet"]: r for r in raw}
        if len(responses) != len(raw) or responses.keys() != keys.keys():
            raise ValueError("Duplicate or missing raw review")
        for vote in rows:
            _check_response(vote, responses[vote["packet"]], prompt_pin, seen)
    return inventory


def _check_response(vote, raw, prompt, seen):
    if set(raw) != {"packet", "request_id", "model", "prompt_sha256", "response"}:
        raise ValueError("Unexpected raw review fields")
    request = raw["request_id"]
    if not _review_text(request, 1) or request != request.strip() or request in seen:
        raise ValueError("Repeated or missing provider response ID")
    seen.add(request)
    if (
        vote["prompt_sha256"] != prompt
        or raw["prompt_sha256"] != prompt
        or raw["model"] != vote["model"]
    ):
        raise ValueError("Changed reviewer model or prompt")
    if lab.canonical_bytes(raw["response"]) != lab.canonical_bytes(_response(vote)):
        raise ValueError("Changed raw reviewer response")


_CONDITIONAL_PROMPTS = {
    "primary": "Trace the reported behavior. Rank exact causal lines before their callers.",
    "witness": "Check the reported contract against concrete values. Trace the first divergence.",
    "followup": "Independently check the source for the reported defect and its closest cause.",
}


def _round_prompt(phase):
    return (
        _CONDITIONAL_PROMPTS[phase]
        + "\nUse only the reported issue and numbered Python source as data. Never run "
        "code or use tools. The code may already be repaired. Trace a minimal input to "
        "the observed result and check whether a later operation corrects it. "
        "Return one JSON object with a review field containing verdict, reason and "
        "locations. PRESENT means the reported failure still occurs. ABSENT means "
        "the code handles this case correctly. Use UNCLEAR only if necessary evidence "
        "is missing. For PRESENT rank one to three exact {file,line} locations whose "
        "own expressions cause the failure. Use the supplied file names and line numbers. "
        "Otherwise give an empty locations list. Exclude unrelated issues.\n"
        + WITNESS_FORMAT
        + "\nFor this review the output schema restricts input to one Python call on "
        "one line with a literal argument. Quote commands and paths. Explain required "
        "setup in the reason. Include input, actual and expected only for PRESENT."
    ).encode()


def _conditional_context(join, pin, adapter):
    from evals import paired_review as panel

    cases = manifest(lab.SWE_PATH)
    keys = panel._expanded_keys(cases, join, pin)
    _reject_reused_packets(keys)
    header = dict(
        schema="cf.conditional-qualification.v1",
        profile=qualification_profile(adapter),
        join=pin,
        inventory=_source_inventory(join.parent / "packets", keys),
        prompts={p: sha(_round_prompt(p)) for p in _CONDITIONAL_PROMPTS},
        reserved_reviews=6 * len(keys),
    )
    return cases, keys, header


def _conditional_vote(key, arm, token, raw, prompt, seen, sessions):
    from evals import score_benchmark as score

    session = raw.get("session_id")
    if (
        not _review_text(session, 1)
        or session != session.strip()
        or session in sessions
    ):
        raise ValueError("Missing or repeated review session")
    sessions.add(session)
    if (
        raw["packet"] != token
        or not isinstance(raw["response"], dict)
        or set(raw["response"]) - _RESPONSE
    ):
        raise ValueError("Unexpected conditional response")
    vote = dict(
        raw["response"],
        packet=token,
        reviewer=arm,
        model=raw["model"],
        guided=False,
        prompt_sha256=prompt,
        issue_sha256=key["issue_sha256"],
        source_sha256=key["source_sha256"],
        rubric_sha256=key["profile"],
    )
    _check_response(
        vote, {k: v for k, v in raw.items() if k != "session_id"}, prompt, seen
    )
    score.predictions([vote], {token: key})
    _check_qualification_vote(vote)
    return vote


def _fresh_round(phase, keys, exchange, seen, sessions):
    prompt = _round_prompt(phase)
    prompt_pin = sha(prompt)
    tables = ([], [])
    for token in sorted(keys):
        for arm, rows in zip("AB", tables, strict=True):
            raw = exchange(phase, arm, token, prompt)
            vote = _conditional_vote(
                keys[token], arm, token, raw, prompt_pin, seen, sessions
            )
            if rows and vote["model"] != rows[0]["model"]:
                raise ValueError("Changed reviewer model during collection")
            rows.append(vote)
    _check_table_independence(tables)
    ranked = _ranked_votes(*tables)
    if phase != "followup" and ranked[0] == ranked[1]:
        raise ValueError("Duplicate vote table")
    return tables


def _by_packet(tables):
    left, right = _ranked_votes(*tables)
    return {t: (a, right[t]) for t, a in left.items()}


def _fresh_rounds(keys, profile, exchange):
    """Only opaque IDs, source limits and reviewer votes participate in routing."""
    public = {
        t: {k: row[k] for k in ("lines", "source_sha256", "issue_sha256")}
        | {"profile": profile}
        for t, row in keys.items()
    }
    seen, sessions = set(), set()
    rounds = []
    for phase in ("primary", "witness"):
        tables = _fresh_round(phase, public, exchange, seen, sessions)
        if rounds:
            for a in rounds[0]:
                for b in tables:
                    _check_table_independence((a, b))
        rounds.append(tables)
    first, second = map(_by_packet, rounds)
    routed = {t: k for t, k in public.items() if _needs_followup(first[t], second[t])}
    extra = {}
    if routed:
        follow = _fresh_round("followup", routed, exchange, seen, sessions)
        for pair in rounds:
            for table in pair:
                for arm in follow:
                    _check_table_independence(
                        ([v for v in table if v["packet"] in routed], arm)
                    )
        extra = _by_packet(follow)
    return first, second, extra


def collect_conditional(join, pin, adapter, journal, review, *, cap):
    """Trusted coordinator. One isolated provider request per callback, no retries."""
    _, keys, header = _conditional_context(join, pin, adapter)
    review_capacity(3 * len(keys), 0, 0, cap)
    digest = hashlib.sha256()
    with journal.open("xb") as stream:

        def write(record):
            data = lab.canonical_bytes(record) + b"\n"
            stream.write(data)
            stream.flush()
            digest.update(data)

        def exchange(phase, arm, token, prompt):
            write([phase, arm, token])
            raw = review(phase, arm, token, prompt)
            write(raw)
            return raw

        write(header)
        _fresh_rounds(keys, header["profile"], exchange)
        if _conditional_context(join, pin, adapter)[2] != header:
            raise ValueError("Changed conditional inputs")
        write({"complete": True})
    return digest.hexdigest()


def _read_conditional(journal, capture, keys, header):
    data = journal.read_bytes()
    if sha(data) != capture:
        raise ValueError("Invalid conditional capture commitment")
    records = iter(data.splitlines())

    def take():
        raw = next(records, None)
        if raw is None:
            raise ValueError("Incomplete conditional capture")
        return json.loads(raw, object_pairs_hook=lab._swe_fields)

    def exchange(phase, arm, token, prompt):
        if take() != [phase, arm, token]:
            raise ValueError("Changed conditional review route")
        return take()

    if take() != header:
        raise ValueError("Changed conditional inputs")
    rounds = _fresh_rounds(keys, header["profile"], exchange)
    if (
        lab.canonical_bytes(take()) != lab.canonical_bytes({"complete": True})
        or next(records, None) is not None
    ):
        raise ValueError("Unexpected conditional reviews")
    return rounds


def conditional_qualification(join, pin, adapter, journal, capture):
    """Recompute fresh predictions first. Use archived hits only to measure retention."""
    cases, keys, header = _conditional_context(join, pin, adapter)
    first, second, extra = _read_conditional(journal, capture, keys, header)
    prior = _functional_baseline(cases, keys)
    current = {
        row["case_id"]: dict(prior[row["case_id"]], pair=first[t])
        for t, row in keys.items()
    }
    votes = [{t: pair[i] for t, pair in second.items()} for i in range(2)]
    metrics = _refinement_metrics(cases, keys, votes, current, followups=extra)
    comparison = metrics["comparison"]
    flags = 0
    uncertain = Counter()
    kinds = {c["case_id"]: c["kind"] for c in cases}
    for t, key in keys.items():
        kind = kinds[key["case_id"]]
        states = {v for v, _ in (*first[t], *second[t], *extra.get(t, ()))}
        flags += kind == "gold_repair" and "PRESENT" in states
        outcome, _ = _conditional_sites(first[t], second[t], extra.get(t))
        uncertain[kind] += "UNCLEAR" in states or outcome == "UNCLEAR"
    return dict(
        lane="conditional-development-qualification",
        **header,
        capture_sha256=capture,
        positives=100,
        controls=40,
        recorded_reviews=4 * len(keys) + 2 * len(extra),
        routed_packets=len(extra),
        any_control_flags=flags,
        any_unclear=dict(uncertain),
        metrics=metrics,
        comparison=comparison,
        eligible_for_registration=comparison["baseline"] == 83
        and comparison["decision"] == "LOCAL_TARGET_MET"
        and flags <= 1
        and uncertain["original"] <= 5
        and uncertain["gold_repair"] <= 1,
        eligible_for_dispatch=False,
        independent=False,
        exposed_panel=True,
        historical_predictions_used=False,
        execution_verified=False,
        provider_calls=0,
    )


def _conditional_preflight(args):
    if not all(
        (args.key, args.key_sha256, args.adapter, args.journal, args.capture_sha256)
    ) or any(
        v is not None
        for v in (
            args.reviews,
            args.launch_sha256,
            args.alignment_receipt,
            args.alignment_sha256,
        )
    ):
        raise ValueError(
            "Conditional qualification requires a pinned journal, key and adapter only"
        )
    result = conditional_qualification(
        args.key, args.key_sha256, args.adapter, args.journal, args.capture_sha256
    )
    _write_report(result, args.out)
    return int(not result["eligible_for_registration"])


def _qualification(join, pin, files, adapter, capture):
    """Recompute from two complete current vote tables, never a summary or past hints."""
    if not join or not pin or not files or len(files) != 2:
        raise ValueError(
            "Blind qualification requires a pinned key and two complete vote tables"
        )
    from evals import paired_review as panel, score_benchmark as score

    cases = manifest(lab.SWE_PATH)
    keys = panel._expanded_keys(cases, join, pin)
    prior = _functional_baseline(cases, keys)
    profile = qualification_profile(adapter)
    ranked, digests, tables = _refinement_votes(files, keys, rubric=profile)
    _check_fresh_assignment(keys, tables)
    inventory = _verify_capture(join, pin, profile, keys, digests, tables, capture)
    fresh = score.functional(cases, keys, *tables)["metrics"]
    hits = set()
    split_controls = 0
    lookup = {c["case_id"]: c for c in cases}
    for token, row in keys.items():
        case = lookup[row["case_id"]]
        a, b = (table[token] for table in ranked)
        if case["kind"] == "gold_repair":
            split_controls += (a[0] == "PRESENT") != (b[0] == "PRESENT")
        shared = _agreed_sites((a, b))
        if case["kind"] == "original" and any(
            line in case["deleted_lines"].get(path, ()) for path, line in shared
        ):
            hits.add(case["case_id"])
    fresh["one_sided_controls"] = split_controls
    comparison = _compare_hits(prior, hits, fresh["controls_both_present"])
    if (
        comparison["baseline"] != 83
        or comparison["candidate"] != fresh["exact_line_hits"]
    ):
        raise ValueError("Baseline or exact-line accounting mismatch")
    return dict(
        lane="development-qualification",
        capture_sha256=capture,
        inventory_sha256=inventory,
        reviewers=[
            dict(reviewer=t[0]["reviewer"], model=t[0]["model"]) for t in tables
        ],
        prompt_sha256=tables[0][0]["prompt_sha256"],
        positives=100,
        controls=40,
        baseline_receipt_sha256=BASE_RECEIPT,
        adapter_sha256=sha(adapter.read_bytes()),
        profile_sha256=profile,
        manifest_sha256=lab.SWE_PIN,
        join_sha256=pin,
        review_sha256=digests,
        metrics=fresh,
        comparison=comparison,
        eligible_for_dispatch=comparison["decision"] == "LOCAL_TARGET_MET"
        and split_controls + fresh["controls_both_present"] <= 1
        and fresh["unclear"]["original"] <= 5
        and fresh["unclear"]["gold_repair"] <= 1,
        independent=False,
        exposed_panel=True,
        execution_verified=False,
        provider_calls=0,
    )


def _adapter_status(child, digest):
    if child["reason"] == "stage timed out":
        return "TIMEOUT"
    # An unconfirmed cleanup is reported separately. It cannot undo a submission.
    if child["reason"] or child["exit_code"] != 0:
        return "FAILED"
    try:
        ack = json.loads(child["stdout"], object_pairs_hook=lab._swe_fields)
    except (ValueError, UnicodeError):
        return "INVALID_ACK"
    if ack != dict(status="ACCEPTED", request_sha256=digest):
        return "INVALID_ACK"
    return "ACCEPTED"


def _run_handoff(code, request, digest, budget):
    from factoryline.assembly_process import run_cli_detailed

    status, cleaned = "INTERRUPTED", False
    try:
        with tempfile.TemporaryDirectory(prefix="cf-request-") as temporary:
            work = Path(temporary)
            (work / "request.json").write_bytes(request)
            child = run_cli_detailed(
                sys.executable,
                ["-I", "-B", "-", "--run-frozen", digest],
                stdin_bytes=code,
                cwd=work,
                timeout=budget,
                max_stream_bytes=65536,
            )
            status = _adapter_status(child, digest)
        cleaned = child["cleanup_confirmed"]
    except OSError:
        # Keep any known status even if Windows still has handles on the working tree.
        pass
    return dict(request_sha256=digest, status=status, cleanup_confirmed=cleaned)


def _reserve(directory, request, sources):
    """Claim every original file. A refused attempt releases only its own claims."""
    ledger = LAUNCHES / "sources"
    ledger.mkdir(mode=0o700, parents=True, exist_ok=True)
    held, created = [], False
    try:
        if directory.exists():
            raise FileExistsError
        for source in sorted(sources):
            with (ledger / source).open("xb") as claim:
                held.append(ledger / source)
                claim.write(directory.name.encode("ascii"))
        directory.mkdir(mode=0o700)
        created = True
        (directory / "request.json").write_bytes(request)
    except OSError as exc:
        for path in held:
            path.unlink(missing_ok=True)
        if created:
            (directory / "request.json").unlink(missing_ok=True)
            directory.rmdir()
        if isinstance(exc, FileExistsError):
            raise ValueError("Review capture or blind panel already consumed") from exc
        raise


def _launch_once(report, code, alignment, budget, sources):
    """Reserve both evidence and the panel across an operator's worktrees."""
    if not re.fullmatch("[0-9a-f]{64}", alignment or "") or not 1 <= budget <= 60:
        raise ValueError(
            "Expected a pinned custodian alignment commitment and a bounded deadline"
        )
    if not sources:
        raise ValueError("Expected original source claims for the blind panel")
    directory = LAUNCHES / report["capture_sha256"]
    request = lab.canonical_bytes(
        dict(
            qualification=report,
            alignment_sha256=alignment,
            nonce=secrets.token_hex(16),
        )
    )
    digest = sha(request)
    _reserve(directory, request, sources)
    # Any escaping error leaves the submission unknown, so never call it a failure.
    result = dict(request_sha256=digest, status="INTERRUPTED", cleanup_confirmed=False)
    try:
        result = _run_handoff(code, request, digest, budget)
    finally:
        (directory / "result.json").write_bytes(lab.canonical_bytes(result))
    return result


def _trusted_code(adapter, report, trusted_sha256):
    code = adapter.read_bytes()
    if (
        adapter.suffix != ".py"
        or report["adapter_sha256"] != trusted_sha256
        or sha(code) != trusted_sha256
        or report["profile_sha256"] != qualification_profile(adapter)
    ):
        raise ValueError("Changed or untrusted adapter")
    return code


def run_qualified_blind(
    join,
    pin,
    files,
    adapter,
    trusted_sha256,
    *,
    capture=None,
    alignment=None,
    alignment_receipt=None,
    budget=30,
    out=None,
):
    """A claim covers submission only. The study requires its own outcomes."""
    adapter = adapter.resolve(strict=True)
    try:
        report = _qualification(join, pin, files, adapter, capture)
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid blind qualification evidence: {exc}") from exc
    if not report["eligible_for_dispatch"]:
        raise ValueError(f"Blind qualification failed: {report['comparison']}")
    code = _trusted_code(adapter, report, trusted_sha256)
    if alignment_receipt is None:
        raise ValueError("Missing custodian alignment receipt")
    report["panel_sha256"], sources = lab.verify_blind_alignment(
        alignment_receipt, alignment
    )
    report["alignment_sha256"] = alignment
    with out.open("xb") if out is not None else nullcontext() as stream:
        report["provider_calls"] = None
        report["launch"] = _launch_once(report, code, alignment, budget, sources)
        if stream is not None:
            _emit_report(report, stream)
    if report["launch"]["status"] != "ACCEPTED":
        raise ValueError(
            f"Launch {report['launch']['status']}. Check the durable attempt before retrying"
        )
    return report


def _write_report(report, out):
    with out.open("xb") as stream:
        _emit_report(report, stream)


def _emit_report(report, stream):
    report["receipt_sha256"] = sha(lab.canonical_bytes(report))
    stream.write(lab.canonical_bytes(report) + b"\n")
    print(json.dumps(report, indent=2))


def _preflight(parser, args):
    if any(
        (
            args.dataset,
            args.packets,
            args.context_map,
            args.second_look,
            args.limit != 140,
            args.manifest != lab.SWE_PATH,
        )
    ):
        parser.error(
            "Preflight requires the full development panel without hints or downloads"
        )
    inputs = args.key, args.key_sha256, args.reviews
    try:
        if args.lane == "qualify-conditional":
            return _conditional_preflight(args)
        if args.lane == "baseline-first":
            if args.adapter or args.launch_sha256 is not None:
                parser.error("Historical replay cannot start an adapter")
            result = baseline_first(*inputs, conditional=args.conditional_replay)
        elif not args.adapter:
            parser.error("Supply the trusted review adapter")
        elif args.launch_sha256 is not None:
            run_qualified_blind(
                *inputs,
                args.adapter,
                args.launch_sha256,
                capture=args.capture_sha256,
                alignment=args.alignment_sha256,
                alignment_receipt=args.alignment_receipt,
                budget=args.budget,
                out=args.out,
            )
            return 0
        else:
            result = _qualification(*inputs, args.adapter, args.capture_sha256)
        _write_report(result, args.out)
        return int(args.lane == "qualify-blind" and not result["eligible_for_dispatch"])
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
        parser.error(str(exc))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=lab.SWE_PATH)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cache-dir", type=Path, default=Path("evals/.repo-cache"))
    parser.add_argument("--dataset", type=Path)
    parser.add_argument(
        "--lane",
        choices=(
            "lint",
            "functional",
            "functional-v4",
            "functional-refine",
            "baseline-first",
            "qualify-blind",
            "qualify-conditional",
        ),
        required=True,
    )
    parser.add_argument("--key", type=Path)
    parser.add_argument("--journal", type=Path, help="Frozen conditional review events")
    parser.add_argument("--key-sha256")
    parser.add_argument("--reviews", type=Path, nargs=2)
    parser.add_argument("--second-look", type=Path, nargs=2)
    parser.add_argument(
        "--context-map",
        action="store_true",
        help="Show source around prior exposed localization hints (functional-v4 only)",
    )
    parser.add_argument(
        "--packets", type=Path, help="New directory for masked functional reviews"
    )
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=4)
    parser.add_argument("--limit", type=int, choices=(10, 140), default=140)
    parser.add_argument("--budget", type=int, choices=range(1, 61), default=30)
    parser.add_argument(
        "--adapter", type=Path, help="Trusted Python review adapter for qualification"
    )
    parser.add_argument(
        "--launch-sha256",
        help="Run the adapter only after checking this operator pin and all qualifying votes",
    )
    parser.add_argument(
        "--capture-sha256", help="Externally pinned development capture"
    )
    parser.add_argument(
        "--alignment-receipt",
        type=Path,
        help="Custodian-only source coordinates receipt",
    )
    parser.add_argument(
        "--alignment-sha256", help="Custodian commitment to the aligned blind panel"
    )
    parser.add_argument(
        "--conditional-replay",
        type=Path,
        help="Frozen follow-up votes for the exposed baseline-first experiment only",
    )
    args = parser.parse_args()
    if args.conditional_replay and args.lane != "baseline-first":
        parser.error("Conditional replay is restricted to baseline-first")
    if args.journal and args.lane != "qualify-conditional":
        parser.error("Conditional journal requires qualify-conditional")
    if args.lane in ("baseline-first", "qualify-blind", "qualify-conditional"):
        return _preflight(parser, args)
    if args.adapter or args.launch_sha256 is not None:
        parser.error("Adapter options require the qualify-blind lane")
    return _run_panel(parser, args)


def _run_panel(parser, args):
    cases = manifest(args.manifest)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.lane == "functional-v4":
        return _run_v4(parser, args, cases)
    if args.lane == "functional-refine":
        if not all((args.key, args.key_sha256, args.reviews)) or any(
            (
                args.packets,
                args.dataset,
                args.context_map,
                args.second_look,
                args.limit != 140,
            )
        ):
            parser.error(
                "Supply only the full expanded key, its digest and two review tables"
            )
        return _refine_panel(args, cases)
    if not args.dataset or any(
        (args.key, args.key_sha256, args.reviews, args.context_map, args.second_look)
    ):
        parser.error("Supply --dataset without v4 scoring options")
    return _run_detector(parser, args, cases)


def _run_detector(parser, args, cases):
    originals = {c["case_id"]: c for c in cases[:100]}
    selected = cases if args.limit == 140 else cases[:7] + cases[100:103]
    if args.lane == "functional":
        if not args.packets:
            parser.error("Use --packets for functional review")
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            return review_packets(args, selected, inputs(args, cases, pool), originals)
    if args.packets:
        parser.error("--packets requires --lane functional")
    return _run_lint(parser, args, cases, selected, originals)


def _run_lint(parser, args, cases, selected, originals):
    exe = shutil.which("ruff")
    if not exe:
        parser.error("Install Ruff first")
    identity = {
        p.name: sha(p.read_bytes())
        for p in (Path(__file__), Path(cf.__file__), Path(exe))
    }
    identity["manifest"] = lab.SWE_PIN
    identity["profile"] = sha(PROFILE.encode())
    identity["sources"] = SOURCE_PIN
    detector = sha(lab.canonical_bytes(identity))
    failures = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        sources = inputs(args, cases, pool)
        with args.out.open("xb") as stream:
            for row in pool.map(
                lambda c: run_one(c, sources, originals, args), selected
            ):
                row.update(detector_sha256=detector, manifest_sha256=lab.SWE_PIN)
                failures += row["status"] != "COMPLETE"
                stream.write(lab.canonical_bytes(row) + b"\n")
                stream.flush()
            os.fsync(stream.fileno())
    print(
        json.dumps(
            dict(
                total=len(selected),
                errors=failures,
                detector=identity,
                outcomes_sha256=sha(args.out.read_bytes()),
            )
        )
    )
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
