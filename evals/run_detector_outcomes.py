"""Replay Python lint or paired functional predictions on a fixed public SWE panel."""

from __future__ import annotations

import argparse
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


def _packet_bytes(directory, key):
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

    if not (base / "rubric.txt").is_file() or read("rubric.txt") != V4_RUBRIC.encode():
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
            name: data.decode("utf-8", errors="replace").splitlines()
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
                packet=token,
                kind=case["kind"],
                verdict=status,
                exact_hit=hit,
                disagreement=split,
                second_look=requested,
            )
        )
    metrics = _aggregate_v4(records)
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
    result["receipt_sha256"] = sha(lab.canonical_bytes(result))
    with args.out.open("xb") as stream:
        stream.write(lab.canonical_bytes(result) + b"\n")
    print(json.dumps(result, indent=2))
    return int(result["decision"] == "NOT_SCORED")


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=lab.SWE_PATH)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cache-dir", type=Path, default=Path("evals/.repo-cache"))
    parser.add_argument("--dataset", type=Path)
    parser.add_argument(
        "--lane", choices=("lint", "functional", "functional-v4"), required=True
    )
    parser.add_argument("--key", type=Path)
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
    args = parser.parse_args()
    cases = manifest(args.manifest)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.lane == "functional-v4":
        return _run_v4(parser, args, cases)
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
