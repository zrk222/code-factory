"""Rank measured functional test gaps on pinned Git revisions, without checking them out.

Default inventory mode runs no repository code. Execution requires explicit trust
and a named pytest node or a reviewed JS/TS mutant manifest. Use a sandbox.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
import time

PACKAGE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGE))
from factoryline import adoption as cf, compat_sha as digest  # noqa: E402
from factoryline.assembly_process import _spawn_check_child, run_cli_detailed  # noqa: E402
from factoryline.cli_assurance import _Window  # noqa: E402
from factoryline.cli_first_lap import _check_digest  # noqa: E402
from factoryline.repo_coordination import CheckDeadline  # noqa: E402

PROJECTS = ("litellm", "pydantic-ai", "langgraph", "hono", "ai")
SAFE = re.compile(r"[\w./ -]+")
BOUNDARY = re.compile(r"(?:<=|>=|!=|==|<|>|\band\b|\bor\b|\+ 1|- 1|&&|\|\|)")


def _path(value):
    parts = value.split("/")
    if not SAFE.fullmatch(value) or any(s in {"", "..", ".", ".git"} for s in parts):
        raise ValueError("unsafe path")
    return PurePosixPath(value).as_posix()


def _commits(root, count):
    if not (root / ".git").exists() or not root.is_dir():
        raise ValueError("missing repository")
    argv = [
        "git",
        "--no-replace-objects",
        "-c",
        "core.fsmonitor=false",
        "log",
        "--no-merges",
        f"-n{count}",
        "--format=%H %P",
        "HEAD",
        "--",
    ]
    result = subprocess.run(
        argv,
        cwd=root,
        capture_output=True,
        check=True,
        timeout=8,
        env=_git_environment(),
        stdin=subprocess.DEVNULL,
    )
    rows = []
    for line in result.stdout.decode("ascii").splitlines():
        ids = line.split()
        if not all(re.fullmatch("[a-f0-9]{40}(?:[a-f0-9]{24})?", oid) for oid in ids):
            raise ValueError("Invalid revision")
        if len(ids) in (1, 2):
            rows.append((ids[1] if len(ids) == 2 else None, ids[0]))
    return rows


def _git_environment():
    import os

    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(
        GIT_NO_LAZY_FETCH="1",
        GIT_TERMINAL_PROMPT="0",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
    )
    return env


def _python_result(payload, node, code):
    act = payload["activation"]
    _check_digest(act, "receipt_sha256")
    proof = cf.validate_e2e_proof_receipt(payload["proof"])
    expected = {
        "HOLLOW_E2E_TEST": "HOLLOW_TEST_DETECTED",
        "E2E_PROOF_PASS": "TEST_CAUGHT_BREAK",
    }
    subject = act["subject"]
    if (
        act.get("demo") is not False
        or act["schema"] != cf.FIRST_PROOF_SCHEMA
        or act["marker"] != expected[proof["marker"]]
        or act["marker"] != {0: "TEST_CAUGHT_BREAK", 1: "HOLLOW_TEST_DETECTED"}[code]
        or subject["test"] != node
        or act["proof_receipt_sha256"] != proof["receipt_sha256"]
    ):
        raise ValueError("unbound proof")
    item = subject["mutation"]
    source = _path(subject["function"].rsplit(":", 1)[0])
    line = item["line"]
    if type(line) is not int or line < 1 or item["original"] == item["broken"]:
        raise ValueError("invalid mutation")
    return dict(
        result="MISSED" if code else "CAUGHT",
        file=source,
        line=line,
        proof_sha256=proof["receipt_sha256"],
        mutation_sha256=digest(item),
        boundary=bool(BOUNDARY.search(item["original"])),
    )


def _literal_location(root, manifest, name):
    """Locate only one literal match. Never infer a line for a general regex."""
    _, data = cf._read_reviewed_typescript_manifest(root / manifest)
    (mutant,) = data["mutants"]
    if mutant["path"] != name:
        raise ValueError("manifest target mismatch")
    pattern = mutant["replace_regex"]
    if not re.fullmatch(r"[\w <>=!&-]+", pattern) or mutant["replacement"] == pattern:
        return None, False
    text = (root / name).read_text(encoding="utf8")
    start = text.find(pattern)
    if start < 0 or text.find(pattern, start + 1) >= 0:
        return None, False
    return text.count("\n", 0, start) + 1, bool(BOUNDARY.search(pattern))


def _typescript_result(root, payload, manifest, code):
    body = {k: v for k, v in payload.items() if k != "receipt_path"}
    _check_digest(body, "receipt_sha256")
    name = _path(body["source_path"])
    if (
        body["schema"] != "factory.first-proof.typescript.v1"
        or body["manifest_path"] != manifest
        or body["status"] != {0: "CAUGHT", 1: "MISSED"}[code]
    ):
        raise ValueError("incomplete typescript trial")
    for path, key in ((name, "source_sha256"), (manifest, "manifest_sha256")):
        if hashlib.sha256((root / path).read_bytes()).hexdigest() != body[key]:
            raise ValueError("stale trial")
    line, boundary = _literal_location(root, manifest, name)
    return dict(
        result=body["status"],
        file=name,
        line=line,
        proof_sha256=body["receipt_sha256"],
        mutation_sha256=body["manifest_sha256"],
        boundary=boundary,
    )


def _run_probe(root, deadline, args):
    if args.test:
        flags = ["--test", args.test, "--python", str(args.python.resolve(strict=True))]
    else:
        flags = ["--typescript-manifest", args.typescript_manifest]
    child = _spawn_check_child(
        root, deadline, "first-proof", flags, PACKAGE, run_cli_detailed
    )
    if child["reason"] == "stage timed out":
        return dict(
            state="TIMEOUT",
            phase="first-proof",
            cleanup_confirmed=child["cleanup_confirmed"] is True,
        )
    if child["reason"] or not child["cleanup_confirmed"]:
        raise ValueError("proof interrupted")
    code = child["exit_code"]
    if type(code) is not int or code not in (0, 1):
        raise ValueError("invalid proof exit")
    payload = json.loads(child["stdout"])
    if args.test:
        return _python_result(payload, args.test, code)
    return _typescript_result(root, payload, args.typescript_manifest, code)


def _scope(window, head, probe, changed, trial):
    path, line = trial["file"], trial["line"]
    if line is None:
        return None
    if line in changed.get(path, ()):
        return "source"
    if probe in changed and window.paths(head) == {probe}:
        return "test-only"
    return None


def _measure(window, head, probe, args):
    diff = window.git("diff", *cf._FIRST_PROOF_DIFF_ARGS, window.base, head, "--")
    changed = cf._first_proof_parse_diff(diff.decode("utf-8"))
    record = dict(
        diff_sha256=hashlib.sha256(diff).hexdigest(), changed_files=len(changed)
    )
    root = window.snapshot(head)
    if not (root / probe).is_file():
        return dict(record, state="MISSING_PROBE")
    binding = hashlib.sha256((root / probe).read_bytes()).hexdigest()
    trial = _run_probe(root, window.deadline, args)
    if trial.get("state") == "TIMEOUT":
        return dict(record, **trial)
    if trial["line"] is None:
        return dict(
            record, state="UNVERIFIED_LOCATION", proof_sha256=trial["proof_sha256"]
        )
    scope = _scope(window, head, probe, changed, trial)
    if not scope:
        return dict(record, state="OUT_OF_SCOPE", proof_sha256=trial["proof_sha256"])
    score = 50 + 30 * trial["boundary"] + 10 * (1 <= len(changed) <= 3)
    return dict(
        record,
        **trial,
        state=trial["result"],
        scope=scope,
        selector_sha256=digest(args.test or args.typescript_manifest),
        survivors=int(trial["result"] == "MISSED"),
        probe_sha256=binding,
        source_sha256=hashlib.sha256((root / trial["file"]).read_bytes()).hexdigest(),
        rank=score if trial["result"] == "MISSED" else 0,
    )


def _base(window, parent, head):
    if parent:
        return parent
    header = window.git("cat-file", "commit", head).partition(b"\n\n")[0]
    if b"\nparent " in header:
        raise ValueError("Missing parent history")
    return window.git("mktree").decode().strip()


def _attempt(root, pair, probe, args, window):
    start = time.monotonic()
    parent, head = pair
    try:
        window.deadline = start + args.budget
        window.base = _base(window, parent, head)
        if args.trust_tests:
            result = _measure(window, head, probe, args)
        else:
            paths = sorted(window.paths(head))
            result = dict(
                state="INVENTORY_ONLY",
                changed_files=len(paths),
                paths_sha256=digest(paths),
            )
    except (CheckDeadline, subprocess.TimeoutExpired, TimeoutError):
        result = dict(state="TIMEOUT", phase="history")
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as exc:
        result = dict(state="INCOMPLETE", reason=type(exc).__name__)
    return dict(
        result,
        repo=root.name,
        commit=head,
        parent=parent,
        elapsed_ms=round(1000 * (time.monotonic() - start)),
    )


def _apply_window(root, pairs, probe, args):
    with tempfile.TemporaryDirectory(prefix="cf-history-") as loc:
        window = _Window(root, Path(loc), pairs[0][1], args.budget)
        return [_attempt(root, pair, probe, args, window) for pair in pairs]


def _history(root, probe, args):
    try:
        pairs = _commits(root, args.commits)
    except (OSError, ValueError, subprocess.SubprocessError):
        return [
            dict(
                repo=root.name,
                state="UNAVAILABLE",
                reason="Missing or unreadable Git checkout",
            )
        ]
    if not pairs:
        return [dict(repo=root.name, state="NO_PARENT_PAIR")]
    try:
        if args.trust_tests:
            return [
                row
                for pair in pairs
                for row in _apply_window(root, [pair], probe, args)
            ]
        return _apply_window(root, pairs, probe, args)
    except (OSError, ValueError, subprocess.SubprocessError, TimeoutError):
        return [
            dict(
                repo=root.name,
                state="INCOMPLETE",
                reason="History setup or cleanup failed",
            )
        ]


def _repairs(rows):
    missed = {(r["repo"], r["commit"]): r for r in rows if r["state"] == "MISSED"}
    match = ("file", "source_sha256", "selector_sha256", "line", "mutation_sha256")
    repaired = {}
    for row in rows:
        if row["state"] != "CAUGHT" or row["scope"] != "test-only":
            continue
        key = row["repo"], row["parent"]
        prior = missed.get(key)
        if (
            prior
            and prior["probe_sha256"] != row["probe_sha256"]
            and all(prior[k] == row[k] for k in match)
        ):
            repaired[key] = dict(
                repo=row["repo"],
                before=row["parent"],
                after=row["commit"],
                missed=prior["proof_sha256"],
                caught=row["proof_sha256"],
            )
    return repaired


def _report(rows, top):
    repaired = _repairs(rows)
    seen = set()
    ranked = []
    for row in sorted(rows, key=lambda r: -r.get("rank", 0)):
        if row["state"] != "MISSED" or (row["repo"], row["commit"]) in repaired:
            continue
        identity = (
            row["repo"],
            row["source_sha256"],
            row["file"],
            row["probe_sha256"],
            row["mutation_sha256"],
        )
        if identity not in seen:
            seen.add(identity)
            ranked.append(row)
    lines = [
        "# First Proof review queue",
        "",
        "One probe per revision. A miss is a test gap. Full-suite survival and upstream acceptance remain unverified.",
        "",
        "| Rank | Repository | Commit | Location | Evidence |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in ranked[:top]:
        loc = f"{r['file']}:{r['line'] or 'manifest'}"
        lines.append(
            f"| {r['rank']} | {r['repo']} | {r['commit'][:12]} | `{loc}` | {r['proof_sha256'][:12]} |"
        )
    counts = {
        state: sum(r["state"] == state for r in rows)
        for state in sorted({s["state"] for s in rows})
    }
    lines.extend(["", "## Coverage", "", *(f"- {k} — {v}" for k, v in counts.items())])
    unavailable = [r["repo"] for r in rows if r["state"] == "UNAVAILABLE"]
    lines.extend(f"- UNAVAILABLE — {repo}" for repo in unavailable)
    for row in rows:
        if row["state"] == "TIMEOUT":
            suffix = (
                " (cleanup unconfirmed)"
                if row.get("cleanup_confirmed") is False
                else ""
            )
            lines.append(
                f"- TIMEOUT — {row['repo']} {row['commit'][:12]} · {row['phase']}{suffix}"
            )
    lines.extend(
        f"- Repaired — {r['repo']} {r['before'][:12]} → {r['after'][:12]}"
        for r in repaired.values()
    )
    report = dict(
        schema="factory.functional-history.v1",
        counts=counts,
        rows=rows,
        candidates=ranked,
        repairs=list(repaired.values()),
        unavailable=unavailable,
        measured=sum(counts.get(k, 0) for k in ("CAUGHT", "MISSED")),
        full_suite_verified=False,
        upstream_merges=0,
        release_authority=False,
    )
    return dict(report, receipt_sha256=digest(report)), "\n".join(lines) + "\n"


def main(argv=None):
    """Inventory by default. Only an explicit test selection can execute code."""
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--workspace", type=Path, default=Path.home() / "cf-dogfood")
    p.add_argument(
        "--repo",
        action="append",
        help="Direct child repository name. Repeat to select more.",
    )
    p.add_argument("--commits", type=int, default=10)
    p.add_argument("--budget", type=int, default=30)
    p.add_argument("--top", type=int, default=15)
    p.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="A new report directory outside the repositories",
    )
    p.add_argument(
        "--trust-tests",
        action="store_true",
        help="Trust code in every selected revision, including test configuration. This is not a sandbox.",
    )
    p.add_argument("--python", type=Path, default=Path(sys.executable))
    group = p.add_mutually_exclusive_group()
    group.add_argument(
        "--test", help="Explicit pytest node, relative to repository root"
    )
    group.add_argument(
        "--typescript-manifest",
        help="Reviewed JS/TS mutant manifest relative to repository root",
    )
    args = p.parse_args(argv)
    if not (
        1 <= args.commits <= 100 and 1 <= args.top <= 100 and 1 <= args.budget <= 90
    ):
        p.error("Use 1-100 revisions, 1-100 results and a 1-90 second budget")
    if args.trust_tests != bool(args.test or args.typescript_manifest) or (
        args.trust_tests and not args.repo
    ):
        p.error("Execution requires --trust-tests, --repo and one explicit probe")
    return _batch(args)


def _batch(args):
    probe = _path(
        args.test.split("::")[0]
        if args.test
        else args.typescript_manifest or "inventory"
    )
    roots = []
    for repo in dict.fromkeys(args.repo or PROJECTS):
        if not re.fullmatch(r"[\w-][\w.-]*", repo):
            raise ValueError("Expected repository basename")
        root = (args.workspace / repo).resolve()
        if (
            root.parent != args.workspace.resolve()
            or args.out_dir.resolve().is_relative_to(root)
        ):
            raise ValueError("Unsafe repository or output location")
        roots.append(root)
    args.out_dir.mkdir(parents=True, exist_ok=False)
    with ThreadPoolExecutor(
        max_workers=1 if args.trust_tests else min(3, len(roots))
    ) as pool:
        batches = pool.map(lambda root: _history(root, probe, args), roots)
        rows = [r for group in batches for r in group]
    report, markdown = _report(rows, args.top)
    (args.out_dir / "dogfood_candidates.json").write_bytes(
        json.dumps(report, indent=2, sort_keys=True).encode() + b"\n"
    )
    (args.out_dir / "dogfood_candidates.md").write_text(markdown, encoding="utf-8")
    print(json.dumps(report["counts"]))
    return 2 if set(report["counts"]) - {"CAUGHT", "MISSED", "INVENTORY_ONLY"} else 0


if __name__ == "__main__":
    raise SystemExit(main())
