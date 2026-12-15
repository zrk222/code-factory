"""Fast built-in checks for `factory scan`: pattern leads and dependency advisories.

Advisory only. Results are attached under `fast_checks` next to the scan
envelope; they never change the scan state, verdict or exit code, and they are
not covered by `run_receipt_sha256`. Any failure here becomes an ERROR entry
instead of breaking the scan.

Network: the dependency check sends package ecosystem, name and version to
api.osv.dev only when the lookup is explicitly requested and a manifest exists.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from itertools import islice
from pathlib import Path
import json
import re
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

_TEXT_KINDS = {
    ".json": "json",
    ".toml": "toml",
    ".html": "html",
    ".htm": "html",
    ".md": "markdown",
    ".markdown": "markdown",
}
_CONFLICT = re.compile(r"(?m)^(?:<{7}|>{7}|\|{7})(?:[ \t]|\r?$)")


def _reject_json_constant(value: str) -> None:
    raise ValueError("Nonstandard JSON constant")


def _staged_text_problem(raw: bytes, kind: str, toml) -> tuple[int, str] | None:
    try:
        text = raw.decode("utf-8-sig" if kind != "toml" else "utf-8")
    except UnicodeDecodeError as exc:
        return raw.count(b"\n", 0, exc.start) + 1, "Save as valid UTF-8."
    if "\0" in text:
        return text.count("\n", 0, text.index("\0")) + 1, "Remove the NUL byte."
    if marker := _CONFLICT.search(text):
        return text.count(
            "\n", 0, marker.start()
        ) + 1, "Resolve the merge conflict markers."
    try:
        if kind == "json":
            json.loads(text, parse_constant=_reject_json_constant)
        elif kind == "toml":
            toml.loads(text)
    except (ValueError, RecursionError) as exc:
        return getattr(
            exc, "lineno", None
        ) or 1, f"Fix {kind.upper()} syntax or parser limits."
    return None


def _toml_parser():
    try:
        import tomllib as toml
    except ImportError:  # Python 3.10
        try:
            import tomli as toml
        except ImportError:
            return None
    return toml


def check_staged_text(root: Path, paths: list[str], limit: int) -> dict:
    """Check captured files offline. HTML and Markdown get text integrity only."""
    toml = _toml_parser()
    coverage = {
        kind: dict(matched=0, checked=0, failed=0)
        for kind in dict.fromkeys(_TEXT_KINDS.values())
    }
    findings = []
    unsupported = set()
    checked = 0
    for name in paths:
        suffix = Path(name).suffix.lower()
        kind = _TEXT_KINDS.get(suffix)
        if not kind:
            if suffix != ".py":
                unsupported.add(suffix or "(no extension)")
            continue
        row = coverage[kind]
        row["matched"] += 1
        if checked >= limit or (kind == "toml" and toml is None):
            continue
        checked += 1
        row["checked"] += 1
        if problem := _staged_text_problem((root / name).read_bytes(), kind, toml):
            line, guidance = problem
            row["failed"] += 1
            findings.append(
                {
                    "category": kind,
                    "severity": "error",
                    "code": "STAGED_TEXT_INTEGRITY",
                    "path": name,
                    "line": line,
                    "message": guidance + " Restage the correction.",
                }
            )
    return {
        "coverage": coverage,
        "unsupported_extensions": sorted(unsupported),
        "findings": findings,
        "omitted_count": sum(
            row["matched"] - row["checked"] for row in coverage.values()
        ),
        "toml_parser_available": toml is not None,
    }


def _sensor_cache_path(root: Path) -> Path | None:
    factory_dir = root / ".factory"
    if not factory_dir.is_dir():
        return None
    cache_dir = factory_dir / "cache"
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    return cache_dir / "security-sensors.v1.json"


def _sensor_section(root: Path) -> tuple[dict, list[dict]]:
    files = list(islice(iter_source_files(root), MAX_SENSOR_FILES + 1))
    if len(files) > MAX_SENSOR_FILES:
        return {
            "state": "SKIPPED",
            "reason": f">{MAX_SENSOR_FILES} files exceeds {MAX_SENSOR_FILES}",
        }, []
    report = scan_tree(root, cache_path=_sensor_cache_path(root), files=files)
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
        "files_matched": len(files),
        "files_scanned": report["files_scanned"],
        "cache_hits": report.get("cache_hits", 0),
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


def _run_section_safe(section, root: Path) -> tuple[dict, list[dict]]:
    try:
        return section(root)
    except Exception as exc:  # advisory lane must never break the scan
        return {"state": "ERROR", "message": str(exc)[:120]}, []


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
    enabled_sections = []
    for key, enabled, section in (
        ("patterns", patterns, _sensor_section),
        ("dependencies", deps, _dependency_section),
    ):
        if not enabled:
            out[key] = {"state": "SKIPPED", "reason": "disabled by flag"}
        else:
            enabled_sections.append((key, section))
    if len(enabled_sections) > 1:
        with ThreadPoolExecutor(max_workers=len(enabled_sections)) as pool:
            futures = [
                (key, pool.submit(_run_section_safe, section, root))
                for key, section in enabled_sections
            ]
            for key, future in futures:
                section_out, found = future.result()
                out[key] = section_out
                rows.extend(found)
    else:
        for key, section in enabled_sections:
            section_out, found = _run_section_safe(section, root)
            out[key] = section_out
            rows.extend(found)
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
