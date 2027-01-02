"""Orchestrator and pure CLI entry helper for 2027 App Store & Google Play preflight."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from .preflight_checks import CHECK_HANDLERS, collect_project_files

DEFAULT_RULES_PATH = (
    Path(__file__).resolve().parent / "rules" / "store_preflight_2027.json"
)


def load_rules(rules_path: Path | str | None = None) -> dict[str, Any]:
    """Load the declarative JSON store preflight rule catalog."""
    target = Path(rules_path) if rules_path is not None else DEFAULT_RULES_PATH
    data = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != "1":
        raise ValueError("Invalid store preflight rules schema_version")
    return data


def _compute_verdict(
    findings: list[dict[str, Any]],
    unevaluated: list[str],
    strict: bool,
) -> tuple[str, int]:
    blocked = sum(1 for f in findings if f["severity"] == "BLOCKED")
    upcoming = sum(1 for f in findings if f["severity"] == "WARNING_UPCOMING")
    if blocked > 0:
        return "PREFLIGHT_BLOCKED", 2
    if strict and (upcoming > 0 or unevaluated):
        return "PREFLIGHT_BLOCKED", 2
    if unevaluated:
        return "PREFLIGHT_PARTIAL", 4
    return "PREFLIGHT_PASS", 0


def _receipt_sha(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _day(value):
    if value is None:
        return datetime.now(timezone.utc).date()
    if type(value) is date:
        return value
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\d", value):
        raise ValueError("Expected YYYY-MM-DD")
    return date.fromisoformat(value)


def _context(root, platform, category, artifact, vitals, rules, day):
    if platform not in ("ios", "android", "both") or category not in ("app", "game"):
        raise ValueError("Invalid platform or category")
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Expected a directory")
    missing = []
    files = collect_project_files(root, missing)
    ios = (".swift", ".m", ".mm", ".xcprivacy", "Podfile", ".ts", ".dart")
    if platform != "android" and not any(k.endswith(ios) for k in files):
        missing.append("ios_source")
    return dict(
        root=root,
        platform=platform,
        category=category,
        rules=rules,
        as_of=day,
        files=files,
        unevaluated_lanes=missing,
        artifact_path=Path(artifact) if artifact else None,
        vitals_json=Path(vitals) if vitals else None,
    )


def _evaluate(ctx):
    issues = []
    passed = 0
    rules = ctx["rules"]
    if rules["check_kinds"] != list(CHECK_HANDLERS):
        raise ValueError("Incomplete or unrecognized check catalog")
    for kind in rules["check_kinds"]:
        platform, handler = CHECK_HANDLERS[kind]
        if ctx["platform"] != "both" and platform not in ("both", ctx["platform"]):
            continue
        before = len(ctx["unevaluated_lanes"])
        rows = list(handler(ctx))
        if not rows and len(ctx["unevaluated_lanes"]) == before:
            passed += 1
        issues.extend(rows)
    for issue in issues:
        issue["store_citation"] = next(
            value
            for key, value in rules["citations"].items()
            if issue["rule_id"].startswith(key)
        )
        issue["evidence"] = issue["message"]
    return issues, passed


def _summary(findings, passed):
    levels = [item["severity"] for item in findings]
    return dict(
        total=len(findings),
        blockers=levels.count("BLOCKED"),
        upcoming_warnings=levels.count("WARNING_UPCOMING"),
        passed_checks=passed,
    )


def _report(ctx, strict):
    findings, passed = _evaluate(ctx)
    missing = sorted(set(ctx["unevaluated_lanes"]))
    verdict, code = _compute_verdict(findings, missing, strict)
    summary = _summary(findings, passed)
    core = dict(
        schema_version="1",
        rules_version=ctx["rules"]["rules_version"],
        as_of_date=ctx["as_of"].isoformat(),
        platform=ctx["platform"],
        category=ctx["category"],
        strict=strict,
        verdict=verdict,
        exit_code=code,
        semantic_coverage="partial" if missing else "complete",
        unevaluated_lanes=missing,
        summary=summary,
        findings=findings,
        rules_sha256=_receipt_sha(ctx["rules"]),
    )
    return {**core, "receipt_sha256": _receipt_sha(core)}


def run_store_preflight(
    root,
    platform="both",
    artifact_path=None,
    category="app",
    vitals_json=None,
    rules_path=None,
    as_of_date=None,
    strict=False,
):
    """Evaluate local project evidence against the selected catalog."""
    if type(strict) is not bool:
        raise ValueError("Expected boolean strict mode")
    ctx = _context(
        root,
        platform,
        category,
        artifact_path,
        vitals_json,
        load_rules(rules_path),
        _day(as_of_date),
    )
    return _report(ctx, strict)


def run_appforge_preflight_argv(argv: list[str] | None = None) -> int:
    """Run preflight from CLI arguments without launching build tools."""
    fields = vars(_arguments(argv))
    fields.pop("json")
    try:
        report = run_store_preflight(
            artifact_path=fields.pop("artifact"),
            as_of_date=fields.pop("as_of"),
            rules_path=fields.pop("rules"),
            **fields,
        )
    except (KeyError, ValueError, OSError, TypeError, re.error, RecursionError):
        print("Invalid AppForge inputs or rules.", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return report["exit_code"]


def _arguments(argv):
    parser = argparse.ArgumentParser(prog="factory appforge preflight")
    parser.add_argument("--root", default=".")
    parser.add_argument(
        "--platform", choices=("ios", "android", "both"), default="both"
    )
    parser.add_argument("--artifact", default=None)
    parser.add_argument("--category", choices=("app", "game"), default="app")
    parser.add_argument("--vitals-json", default=None)
    parser.add_argument("--rules", default=None)
    parser.add_argument("--as-of", default=None)
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--json", action="store_true")
    return parser.parse_args(argv)
