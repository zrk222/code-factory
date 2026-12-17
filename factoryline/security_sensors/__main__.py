"""Entry shim: python -m factoryline.security_sensors [--sarif] [TARGET_DIR]
Defaults to CWD. Deterministic, no network. Reuses deep_audit_sarif seam for
normalization when available; falls back to core.to_sarif otherwise."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import scan_tree, to_sarif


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
    args = ap.parse_args(argv)

    root = Path(args.target).resolve()
    if not root.is_dir():
        print(json.dumps({"error": f"not a directory: {root}"}))
        return 2
    try:
        report = scan_tree(
            root,
            engine=args.engine,
            exclude=set(args.exclude) or None,
            cache_path=Path(args.cache) if args.cache else None,
        )
    except (RuntimeError, ValueError) as exc:
        print(json.dumps({"error": str(exc), "state": "INCOMPLETE"}))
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
