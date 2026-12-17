"""Entry shim: python -m factoryline.security_sensors [--sarif] [TARGET_DIR]
Defaults to CWD. Deterministic, no network. Reuses deep_audit_sarif seam for
normalization when available; falls back to core.to_sarif otherwise."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .. import canonical_sha, is_sha256_hex, sha256_hex
from .core import EXT_LANG, scan_tree, to_sarif

# Same exposed development manifest as scripts/recall_observer.mjs.
_EXPOSED = "bb7a28c66c7062256851933a1e746c1fb33327021e53294d3a2e6e10d04deb60"


def _old_sources(row):
    pin = {key: row[key] for key in ("advisory", "input_sha256", "evidence_sha256")}
    evidence = row["evidence"]
    if canonical_sha([pin, evidence]) != row["observation_sha256"]:
        raise ValueError("Observer evidence changed")
    for source in evidence["review_sources"]:
        if source.get("side") != "old" or source.get("state") != "pattern_capture":
            continue
        path = source["path"].replace(chr(92), "/")
        if not is_sha256_hex(source["sha256"]) or not is_sha256_hex(
            source["sarif_sha256"]
        ):
            raise ValueError("Missing capture digest")
        if lang := EXT_LANG.get(Path(path).suffix.lower()):
            yield sha256_hex(path.encode()), source["sha256"], lang


def _observer_sources(path, digest):
    from ..enterprise_receipts import _json_loads

    with Path(path).open("rb") as handle:
        raw = handle.read(16_000_001)
    if len(raw) > 16_000_000 or sha256_hex(raw) != digest:
        raise ValueError("Observer report is oversized or differs from its pin")
    report = _json_loads(raw)
    if (
        report["schema"] != "factory.recall-observations.v1"
        or report["manifest_sha256"] != _EXPOSED
        or report["review_coverage"]["authority"] != "review_only"
        or not is_sha256_hex(report["pattern_context_sha256"])
        or not is_sha256_hex(report["source_score_sha256"])
    ):
        raise ValueError("Expected a pinned exposed Observer pattern review")
    sources = {item for row in report["observations"] for item in _old_sources(row)}
    if not sources:
        raise ValueError("No eligible old-side pattern captures")
    return sources


def _review_summary(packet, sources, digest):
    counts, matched = {}, set()
    for _, _, lang in sources:
        counts.setdefault(lang, {"eligible": 0, "checked": 0, "leads": 0})[
            "eligible"
        ] += 1
    for row in packet["files"]:
        key = (row["path_sha256"], row["source_sha256"], row["language"])
        if key not in sources or key in matched:
            raise ValueError("Source differs from pinned old-side context")
        matched.add(key)
        totals = counts[row["language"]]
        totals["checked"] += 1
        totals["leads"] += len({(r["line"], r["rule_id"]) for r in row["leads"]})
    return {
        "schema": "factory.recall-sensor-review.v1",
        "authority": "review_only",
        "state": "OK"
        if packet["state"] == "OK" and matched == sources
        else "INCOMPLETE",
        "observer_sha256": digest,
        "sensor_sha256": canonical_sha(packet),
        "ruleset_sha256": packet["ruleset_sha256"],
        "omitted_count": packet["omitted_count"],
        "by_language": counts,
    }


def _review(root, args):
    if args.sarif or args.cache or args.exclude:
        raise ValueError("Observer review requires a complete uncached capture")
    sources = _observer_sources(*args.observer)
    packet = scan_tree(root, engine=args.engine)["observer"]
    result = _review_summary(packet, sources, args.observer[1])
    print(json.dumps(result, sort_keys=True))
    return 0 if result["state"] == "OK" else 2


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="security_sensors")
    ap.add_argument(
        "target", nargs="?", default=".", help="directory to scan (default: cwd)"
    )
    ap.add_argument(
        "--sarif",
        action="store_true",
        help="emit SARIF 2.1.0 instead of the native findings JSON",
    )
    ap.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="directory name to skip (repeatable), e.g. --exclude tests",
    )
    ap.add_argument(
        "--cache",
        metavar="FILE",
        help="JSON cache file: skip files whose content hash is unchanged",
    )
    ap.add_argument("--engine", choices=["auto", "python", "rust"], default="auto")
    ap.add_argument(
        "--observer",
        nargs=2,
        metavar=("REPORT", "SHA256"),
        help="compare local files with pinned old-side captures in the exposed Observer review",
    )
    args = ap.parse_args(argv)

    root = Path(args.target).resolve()
    if not root.is_dir():
        print(json.dumps({"error": f"not a directory: {root}"}))
        return 2
    try:
        if args.observer:
            return _review(root, args)
        report = scan_tree(
            root,
            engine=args.engine,
            exclude=set(args.exclude) or None,
            cache_path=Path(args.cache) if args.cache else None,
        )
    except (
        OSError,
        KeyError,
        TypeError,
        AttributeError,
        RuntimeError,
        ValueError,
    ) as exc:
        message = (
            "Check Observer pins, old-side bytes and engine."
            if args.observer
            else str(exc)
        )
        print(json.dumps({"error": message, "state": "INCOMPLETE"}))
        return 2
    if args.sarif:
        try:
            from ..deep_audit_sarif import normalize_sarif  # house seam

            sarif = normalize_sarif(
                root, to_sarif(report), {"name": "code-factory-security-sensors"}, {}
            )
        except Exception:
            sarif = to_sarif(report)
        json.dump(sarif, sys.stdout, indent=1)
    else:
        json.dump(report, sys.stdout, indent=1)
    return 2 if report.get("omitted") else 0


if __name__ == "__main__":
    raise SystemExit(main())
