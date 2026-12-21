"""Freeze public SWE-bench regression inputs or evaluate an externally pinned outcome table."""

from __future__ import annotations
import ast
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from factoryline.runtime_audit_common import canonical_bytes  # noqa: E402

SWE_PATH = Path(__file__).resolve().parent / "datasets/swe_verified_v1.jsonl"
SWE_SOURCE = "a45b1fe4e2f0c8390b2b2938ac83e92ed5979000856808f3679c07812e9e6dcd"
SWE_PIN = "ae55b322a4fbc1f6bf25406e9f72ca70909341cab34bee898eb02257cf65776a"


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


def _context_ranks(path, source):
    parts = path.removesuffix(".py").split("/")
    if not path.endswith(".py") or not all(p.isidentifier() for p in parts):
        raise ValueError("Expected a package-relative Python source path")
    prefix = parts.pop(0) + "/" if len(parts) > 2 and parts[0] in {"src", "lib"} else ""
    nodes = list(ast.walk(ast.parse(source)))
    uses = Counter(
        n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
    )
    bases = {
        n.id
        for c in nodes
        if isinstance(c, ast.ClassDef)
        for base in c.bases
        for n in ast.walk(base)
        if isinstance(n, ast.Name)
    }
    for node in nodes:
        for name, module in _local_imports(node, parts[:-1]):
            segments = module.split(".")
            if (
                name in uses
                and segments[0] == parts[0]
                and _production_module(segments)
            ):
                yield prefix + "/".join(segments), (name in bases, uses[name])


def _production_module(parts):
    return all(
        p.isidentifier()
        and p not in {"test", "tests", "fixtures", "conftest"}
        and not p.startswith("test_")
        and not p.endswith("_test")
        for p in parts
    )


def import_context(
    primary: dict[str, bytes], snapshot, *, max_files=5, max_bytes=160_000
):
    """Select direct dependencies from an in-memory snapshot, never import or execute them.

    Keep auxiliary files separate from primary review locations. Rank inherited
    contracts first, then used bindings. Read complete files or skip them.
    """
    ranks = {}
    for path, source in primary.items():
        for stem, rank in _context_ranks(path, source):
            ranks[stem] = max(rank, ranks.get(stem, (False, 0)))
    result = {}
    for stem in sorted(ranks, key=lambda k: (-int(ranks[k][0]), -ranks[k][1], k)):
        if len(result) >= max_files:
            break
        for name in (stem + "/__init__.py", stem + ".py"):
            if name in primary:
                break
            content = snapshot.get(name)
            if content is not None:
                if 0 < len(content) <= max_bytes:
                    result[name] = content
                    max_bytes -= len(content)
                break
    return result


def _packet_pin(rows):
    mapping = {
        r["case_id"]: [r["source_sha256"], r["issue_sha256"], r["lines"]] for r in rows
    }
    if len(mapping) != len(rows):
        raise ValueError("Duplicate packet binding")
    return hashlib.sha256(canonical_bytes(mapping)).hexdigest()


def _hunk(line, path):
    match = re.match(r"@@ -(\d+)(?:,(\d+))? \+\d+(?:,(\d+))? @@", line)
    if not match:
        raise ValueError("invalid hunk")
    start, old, new = map(int, match.groups("1"))
    if old and (not start or not path):
        raise ValueError("missing original")
    return start, old, new


def _consume(line, start, old, new, body, deleted):
    if not line or line[0] not in " +-":
        raise ValueError("invalid diff body")
    if line[0] == "-":
        deleted.append(len(body))
    if line[0] != "+":
        body.append(line[1:])
        old -= 1
        start += 1
    new -= line[0] != "-"
    if min(old, new) < 0:
        raise ValueError("invalid hunk counts")
    return start, old, new


def _old_hunks(patch):
    """Keep the entire preimage, including context, independent of predictions."""
    path = None
    start = old = new = 0
    body, deleted = [], []
    for line in patch.split("\n"):
        if line.startswith("\\ No newline"):
            continue
        if old or new:
            start, old, new = _consume(line, start, old, new, body, deleted)
            if not old and not new and body:
                yield path, start - len(body), body, deleted
        elif line.startswith("diff --git "):
            path = None
        elif line.startswith("--- "):
            path = line[6:] if line.startswith("--- a/") else None
        elif line.startswith("@@"):
            start, old, new = _hunk(line, path)
            body, deleted = [], []
    if old or new:
        raise ValueError("truncated hunk")


def _swe_lines(patch):
    """Reproduce historical panels which used the unadjusted patch coordinates."""
    result = {}
    for path, start, _, offsets in _old_hunks(patch):
        if offsets:
            result.setdefault(path, []).extend(start + i for i in offsets)
    return result


def _locate_preimage(lines, start, body):
    at = start - 1
    if lines[at : at + len(body)] == body:
        return start
    matches = (
        i + 1
        for i, text in enumerate(lines)
        if text == body[0] and lines[i : i + len(body)] == body
    )
    found = next(matches, None)
    if found is None or next(matches, None) is not None:
        raise ValueError("missing or ambiguous preimage")
    return found


def aligned_deletions(patch, originals):
    """For new panels, bind old-side Python lines to source before sealing."""
    result, sources, last = {}, {}, {}
    for path, start, body, offsets in _old_hunks(patch):
        if not path.endswith(".py"):
            continue
        if path not in sources:
            if path not in originals:
                raise ValueError("missing original source")
            sources[path] = originals[path].decode("utf-8").split("\n")
            if sources[path][-1] == "":
                sources[path].pop()
        first = _locate_preimage(sources[path], start, body)
        if first <= last.get(path, 0):
            raise ValueError("overlapping or reordered preimages")
        last[path] = first + len(body) - 1
        if offsets:
            result.setdefault(path, []).extend(first + i for i in offsets)
    return result


def _swe_freeze(source):
    import pyarrow.parquet as pq

    raw = source.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SWE_SOURCE:
        raise ValueError("unexpected SWE-bench Verified parquet")
    groups = {}
    for row in pq.read_table(io.BytesIO(raw)).to_pylist():
        lines = _swe_lines(row["patch"])
        if lines and json.loads(row["FAIL_TO_PASS"]):
            groups.setdefault(row["repo"], []).append(
                dict(
                    case_id=row["instance_id"],
                    repo=row["repo"],
                    base_commit=row["base_commit"],
                    patch_sha256=hashlib.sha256(row["patch"].encode()).hexdigest(),
                    deleted_lines=lines,
                    kind="original",
                )
            )
    cases = _select_cases(groups)
    payload = b"".join(canonical_bytes(case) + b"\n" for case in cases)
    if hashlib.sha256(payload).hexdigest() != SWE_PIN:
        raise ValueError("unexpected cohort " + hashlib.sha256(payload).hexdigest())
    SWE_PATH.parent.mkdir(parents=True, exist_ok=True)
    SWE_PATH.write_bytes(payload)


def _select_cases(groups):
    for group in groups.values():
        group.sort(
            key=lambda r: hashlib.sha256(("42:" + r["case_id"]).encode()).digest()
        )
    selected = {}
    while len(selected) < 100:
        if not any(groups.values()):
            raise ValueError("insufficient unique bases")
        for repo in sorted(groups):
            if groups[repo]:
                case = groups[repo].pop()
                selected.setdefault(case["base_commit"], case)
                if len(selected) == 100:
                    break
    cases = list(selected.values())
    for case in cases[:40]:
        cases.append(
            dict(
                case,
                case_id=case["case_id"] + "-repaired",
                repair_of=case["case_id"],
                kind="gold_repair",
                deleted_lines={},
            )
        )
    return cases


def _swe_fields(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate outcome field")
    return dict(pairs)


def _verified_sources(directory, sources):
    if not isinstance(sources, dict) or not sources:
        raise ValueError("missing original digests")
    data = {}
    for path, digest in sources.items():
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("invalid source pin")
        file = directory / digest
        if file.resolve() != file or not file.is_file():
            raise ValueError("expected a regular pinned source")
        data[path] = file.read_bytes()
        if hashlib.sha256(data[path]).hexdigest() != digest:
            raise ValueError("source changed")
    return data


def _coordinate_input(line, existing):
    row = json.loads(line, object_pairs_hook=_swe_fields)
    if not isinstance(row, dict) or set(row) != {"case_id", "patch", "sources"}:
        raise ValueError("expected only case_id, patch and sources")
    key = row["case_id"]
    if not isinstance(key, str) or not key.strip() or key in existing:
        raise ValueError("invalid or duplicate case")
    if not isinstance(row["patch"], str):
        raise ValueError("expected a textual patch")
    return key, row


def preflight_coordinates(manifest, pin):
    """Custodian-only label preparation. No reviewer locations or outcomes."""
    raw = manifest.read_bytes()
    if not raw or hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("empty or changed input manifest")
    targets, drift = {}, []
    directory = manifest.resolve().parent
    for line in raw.splitlines():
        key, row = _coordinate_input(line, targets)
        sources = _verified_sources(directory, row["sources"])
        targets[key] = aligned_deletions(row["patch"], sources)
        if not targets[key]:
            raise ValueError("no original Python deletion to score")
        declared = _swe_lines(row["patch"])
        if any(declared[p] != lines for p, lines in targets[key].items()):
            drift.append(key)
    return dict(
        schema="factory.source-coordinates.v1",
        targets=targets,
        drifted_cases=drift,
        input_sha256=pin,
        scored=False,
    )


def _valid_record(row):
    fields = {
        "manifest_sha256",
        "case_id",
        "confirmed",
        "independent",
        "evidence_sha256",
        "detector_sha256",
    }
    if not isinstance(row, dict) or set(row) != fields:
        return False
    return (
        row["independent"] is True
        and row["manifest_sha256"] == SWE_PIN
        and type(row["confirmed"]) is bool
        and isinstance(row["case_id"], str)
        and all(
            isinstance(row[k], str) and re.fullmatch("[a-f0-9]{64}", row[k])
            for k in ("evidence_sha256", "detector_sha256")
        )
    )


def _validated_hits(records, cases):
    hits = {}
    evidence = set()
    for row in records:
        if (
            not _valid_record(row)
            or row["case_id"] not in cases
            or row["case_id"] in hits
            or row["evidence_sha256"] in evidence
            or row["detector_sha256"] != records[0]["detector_sha256"]
        ):
            raise ValueError("invalid or duplicate independent outcome")
        hits[row["case_id"]] = row["confirmed"]
        evidence.add(row["evidence_sha256"])
    if len(hits) != 140:
        raise ValueError("incomplete independent outcomes")
    return hits


def swe_receipt(outcomes, expected_sha256=None):
    """Compute rates without claiming a locally supplied digest proves independence."""
    manifest = SWE_PATH.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(manifest).hexdigest() != SWE_PIN:
        raise ValueError("changed SWE manifest")
    cases = [json.loads(line)["case_id"] for line in manifest.splitlines()]
    receipt = dict(
        dataset="princeton-nlp/SWE-bench_Verified@c104f840cc67f8b6eec6f759ebc8b2693d585d4a",
        split="test",
        parquet_sha256=SWE_SOURCE,
        manifest_sha256=SWE_PIN,
        positives=100,
        controls=40,
        missing=140,
        metrics=dict(
            confirmed_recall=None,
            false_positive_rate=None,
            incomplete=0,
            errors=0,
            missing=140,
        ),
        false_positive_rate=None,
        decision="NOT_SCORED",
        reason="No independent detector outcomes supplied.",
        claim_boundary="Public regression cases only. Controls apply the gold patch for the same regression. No general cleanliness, CVE, or release claim. Independent attestation required and not established by this receipt.",
    )
    if outcomes is None:
        return receipt
    with outcomes.open("rb") as f:
        raw = f.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("oversized outcome table")
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("missing or mismatched independent outcome pin")
    records = [
        json.loads(line, object_pairs_hook=_swe_fields) for line in raw.splitlines()
    ]
    hits = _validated_hits(records, cases)
    tp = sum(hits[key] for key in cases[:100])
    fp = sum(hits[key] for key in cases[100:])
    return dict(
        receipt,
        missing=0,
        metrics=dict(
            confirmed_recall=tp / 100,
            false_positive_rate=fp / 40,
            incomplete=0,
            errors=0,
            missing=0,
        ),
        false_positive_rate=fp / 40,
        outcomes_sha256=hashlib.sha256(raw).hexdigest(),
        detector_sha256=records[0]["detector_sha256"],
        decision="UNVERIFIED" if tp > 80 and fp < 2 else "FAIL",
        threshold_met=tp > 80 and fp < 2,
        independently_verified=False,
        reason="Requires >80% confirmed and <5% matched false positives.",
    )


def _scope_gaps(cases, patches):
    """Count omitted files without returning any extra source or modifying the sample."""
    gaps = {}
    for case in cases:
        key = case.get("repair_of", case["case_id"])
        if key in gaps:
            continue
        patch = patches[key]
        if hashlib.sha256(patch.encode()).hexdigest() != case["patch_sha256"]:
            raise ValueError("Unexpected patch")
        changed = {
            line[6:]
            for line in patch.splitlines()
            if line.startswith("+++ b/") and line.endswith(".py")
        }
        gaps[key] = sorted(changed - set(case["deleted_lines"]))
    return {
        case["case_id"]: gaps[case.get("repair_of", case["case_id"])]
        for case in cases
        if gaps[case.get("repair_of", case["case_id"])]
    }


def _audit_context(source):
    import pyarrow.parquet as pq

    raw = source.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SWE_SOURCE:
        raise ValueError("Unknown source for packet audit")
    table = pq.read_table(io.BytesIO(raw), columns=["instance_id", "patch"])
    patches = {r["instance_id"]: r["patch"] for r in table.to_pylist()}
    manifest = SWE_PATH.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(manifest).hexdigest() != SWE_PIN:
        raise ValueError("Unknown manifest for packet audit")
    cases = [json.loads(line) for line in manifest.splitlines()]
    gaps = _scope_gaps(cases, patches)
    return dict(
        manifest_sha256=SWE_PIN,
        parquet_sha256=SWE_SOURCE,
        cases=len(cases),
        missing_python_context=gaps,
        decision="INCOMPLETE" if gaps else "SCOPE_MATCH",
        scope="Only compares Python patch destinations with packet paths. No test execution or defect confirmation.",
        blocking_authority=False,
    )


def _write_coordinates(args, parser):
    if not args.out or not args.input_sha256:
        parser.error("--align requires --input-sha256 and a private --out file")
    receipt = preflight_coordinates(args.align, args.input_sha256)
    with args.out.open("xb") as dest:
        dest.write(canonical_bytes(receipt) + b"\n")
    counts = dict(cases=len(receipt["targets"]), drift=len(receipt["drifted_cases"]))
    print(json.dumps(counts))
    return 0


def main():
    """Build the frozen set or evaluate a complete reviewer table in a new file."""
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--dataset", type=Path)
    modes.add_argument(
        "--audit-context",
        type=Path,
        help="Report omitted Python patch destinations without changing the frozen panel",
    )
    modes.add_argument("--outcomes", type=Path)
    modes.add_argument("--align", type=Path, help="private preflight before review")
    parser.add_argument("--input-sha256")
    parser.add_argument("--outcomes-sha256")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.align:
        return _write_coordinates(args, parser)
    if args.dataset:
        _swe_freeze(args.dataset)
    receipt = (
        _audit_context(args.audit_context)
        if args.audit_context
        else swe_receipt(args.outcomes, args.outcomes_sha256)
    )
    if args.out:
        with args.out.open("xb") as dest:
            dest.write(canonical_bytes(receipt) + b"\n")
    print(json.dumps(receipt, indent=2))
    if args.audit_context:
        return 2 if receipt["missing_python_context"] else 0
    return 0 if args.dataset else 1


if __name__ == "__main__":
    raise SystemExit(main())
