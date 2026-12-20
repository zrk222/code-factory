"""Replay CF's Python correctness lint unit on a fixed public SWE regression panel."""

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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=lab.SWE_PATH)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cache-dir", type=Path, default=Path("evals/.repo-cache"))
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--lane", choices=("lint", "functional"), required=True)
    parser.add_argument(
        "--packets", type=Path, help="New directory for masked functional reviews"
    )
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=4)
    parser.add_argument("--limit", type=int, choices=(10, 140), default=140)
    parser.add_argument("--budget", type=int, choices=range(1, 61), default=30)
    args = parser.parse_args()
    cases = manifest(args.manifest)
    originals = {c["case_id"]: c for c in cases[:100]}
    selected = cases if args.limit == 140 else cases[:7] + cases[100:103]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.lane == "functional":
        if not args.packets:
            parser.error("Use --packets for functional review")
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            return review_packets(args, selected, inputs(args, cases, pool), originals)
    if args.packets:
        parser.error("--packets requires --lane functional")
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
