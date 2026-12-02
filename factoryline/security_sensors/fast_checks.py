"""Fast built-in checks for `factory scan`: pattern leads and dependency advisories.

Advisory only. Results are attached under `fast_checks` next to the scan
envelope; they never change the scan state, verdict or exit code, and they are
not covered by `run_receipt_sha256`. Any failure here becomes an ERROR entry
instead of breaking the scan.

Network: the dependency check sends package ecosystem, name and version to
api.osv.dev only when the lookup is explicitly requested and a manifest exists.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import library_breaches as lb
from .core import iter_source_files, scan_tree

SCHEMA = "factory.fast-checks.v1"
MAX_SENSOR_FILES = 10000
_ORDER = {"error": 0, "warning": 1, "note": 2}
LIMITS = [
    "Advisory: these checks do not change the scan state, verdict or exit code and are not covered by the run receipt.",
    "Pattern checks read one line at a time (PHP, JS/TS, Ruby, Go). They do not follow data between lines, and their precision has not been measured. Treat them as leads.",
    "The dependency check finds known advisories for exactly pinned versions. Unpinned requirements are listed, not judged. It does not check your own code.",
]


def _sensor_section(root: Path) -> tuple[dict, list[dict]]:
    count = sum(1 for _ in iter_source_files(root))
    if count > MAX_SENSOR_FILES:
        return {
            "state": "SKIPPED",
            "reason": f"{count} files exceeds {MAX_SENSOR_FILES}",
        }, []
    report = scan_tree(root)
    rows = [
        {
            "source": "pattern",
            "rule_id": f["rule_id"],
            "severity": f["level"],
            "path": f["uri"],
            "line": f["line"],
            "message": f["message"],
            "cwe": f["cwe"],
        }
        for f in report["findings"]
    ]
    return {
        "state": "OK",
        "files_scanned": report["files_scanned"],
        "finding_count": len(rows),
    }, rows


def _dependency_section(root: Path) -> tuple[dict, list[dict]]:
    manifests = lb.discover_manifests(root)
    if not manifests:
        return {"state": "NO_MANIFESTS"}, []
    report = lb.check_manifests(manifests)
    rows = [
        {
            "source": "dependency",
            "rule_id": "DEP-KNOWN-ADVISORY",
            "severity": "error",
            "path": "",
            "line": 0,
            "message": f"{b['name']} {b['version']} ({b['ecosystem']}) has known advisories: "
            + ", ".join(b["vuln_ids"][:5])
            + (" ..." if len(b["vuln_ids"]) > 5 else ""),
        }
        for b in report["breaches"]
    ]
    return {
        "state": "OK" if not report["unknown_count"] else "PARTIAL",
        "manifests": [Path(m).relative_to(root).as_posix() for m in manifests],
        "checked_count": report["checked_count"],
        "breach_count": len(report["breaches"]),
        "unknown_count": report["unknown_count"],
        "unpinned_count": report["unpinned_count"],
        "source": report["source"],
    }, rows


def run_fast_checks(
    root: Path, *, patterns: bool = True, deps: bool = False
) -> dict[str, Any]:
    root = Path(root).resolve()
    out: dict[str, Any] = {
        "schema": SCHEMA,
        "authority": "advisory",
        "receipt_bound": False,
        "limits": LIMITS,
    }
    rows: list[dict] = []
    for key, enabled, section in (
        ("patterns", patterns, _sensor_section),
        ("dependencies", deps, _dependency_section),
    ):
        if not enabled:
            out[key] = {"state": "SKIPPED", "reason": "disabled by flag"}
            continue
        try:
            out[key], found = section(root)
            rows.extend(found)
        except Exception as exc:  # advisory lane must never break the scan
            out[key] = {"state": "ERROR", "message": str(exc)[:120]}
    rows.sort(
        key=lambda r: (_ORDER.get(r["severity"], 3), r["path"], r["line"], r["rule_id"])
    )
    out["findings"] = rows
    return out


def format_dependency_checks(dependencies: dict) -> str:
    state = dependencies.get("state")
    if state in ("OK", "PARTIAL"):
        return (
            f"deps     : {dependencies['checked_count']} packages from {len(dependencies['manifests'])} manifest(s): "
            f"{dependencies['breach_count']} with known advisories, {dependencies['unknown_count']} unknown, "
            f"{dependencies['unpinned_count']} unpinned"
            + (" (OSV unreachable for some)" if dependencies["unknown_count"] else "")
        )
    if state == "NO_MANIFESTS":
        return "deps     : no requirements or lockfiles found"
    if state == "ERROR":
        return f"deps     : check failed ({dependencies.get('message', '')})"
    return ""


def format_fast_checks(fc: dict, limit: int = 20) -> list[str]:
    """Human-readable lines for the scan report."""
    lines = []
    patterns = fc.get("patterns", {})
    state = patterns.get("state")
    if state == "OK":
        lines.append(
            f"fast     : {patterns['finding_count']} pattern leads in {patterns['files_scanned']} PHP/JS/TS/Ruby/Go files (single-line checks, precision not measured)"
        )
    elif state in ("SKIPPED", "ERROR"):
        detail = patterns.get("reason") or patterns.get("message", "")
        lines.append(f"fast     : pattern checks {state.lower()} ({detail})")
    dependency_line = format_dependency_checks(fc.get("dependencies", {}))
    if dependency_line:
        lines.append(dependency_line)
    for row in fc.get("findings", [])[:limit]:
        where = f"{row['path']}:{row['line']}" if row["path"] else "dependency"
        lines.append(
            f"  {row['severity'].upper()} {row['rule_id']} {where} - {row['message']}"
        )
    extra = len(fc.get("findings", [])) - limit
    if extra > 0:
        lines.append(f"  (+{extra} more; use --json for all)")
    if fc.get("findings"):
        lines.append("fast     : advisory only; does not change the exit code.")
    return lines
