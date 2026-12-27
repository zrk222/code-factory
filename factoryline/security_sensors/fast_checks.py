"""Local, bounded policy and integrity checks plus optional advisory sensors.

The file policy and staged integrity ledger are covered by the scan receipt.
Pattern leads feed the scan gate. Dependency leads remain advisory.
Workspace fast_checks observations stay outside run_receipt_sha256.

Network: the dependency check sends package ecosystem, name and version to
api.osv.dev only when the lookup is explicitly requested and a manifest exists.
"""

from __future__ import annotations

from collections import Counter, OrderedDict
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache, partial
from html.parser import HTMLParser
from io import StringIO
from itertools import chain, islice
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import RLock
from xml.parsers import expat
import ast
import codecs
import csv
import hashlib
import hmac
import json
import os
import plistlib
import posixpath
import re
import time
from typing import Any

from .. import runtime_audit_common as _runtime_audit_common
from ..protocol import POLYGLOT_SUFFIXES, _scan_auth_key, polyglot_language
from ..runtime_audit_process import (
    git_inventory_names,
    source_language,
)
from .library_breaches import format_dependency_checks as format_dependency_checks
from . import library_breaches as lb, staged_source_problem
from .core import (
    EXT_LANG,
    shell_launcher,
    _disk_cache_file_lock,
    iter_source_files,
    scan_tree,
    _workflow_structure,
    _scan_work,
)
from ..launch_check_audit import (
    _client_rows,
    _env_rows,
    _gitignored,
    _ignore_rules,
    _launch_inputs,
    _launch_summary,
    _private_env_name as _private_env_name,
    _launch_env_finding as _launch_env_finding,
    _rls_rows,
    _render_launch_pr_comment as _render_launch_pr_comment,
    _text_format_policy,
    _txt_format_tag,
    standalone_launch_check as standalone_launch_check,
    _launch_text as _launch_text,
    _launch_paths as _launch_paths,
    launch_headline as launch_headline,
)
from ..polyglot_policy_audit import (
    _JS_IMPORT_EXTS,
    _POLICY_RULES,
    _policy_code_analyze,
    _requirements_policy,
    _policy_option,
)
from .. import canonical_sha
from .. import compat_sha
from .. import sha256_hex

SCHEMA = "factory.fast-checks.v1"
MAX_SENSOR_FILES = 10000
_ORDER = {"error": 0, "warning": 1, "note": 2}
LIMITS = [
    "Advisory: these checks do not change the scan state, verdict or exit code and are not covered by the run receipt.",
    "Pattern checks read one line at a time (PHP, JS/TS, Ruby, Go, Kotlin, Rust, shell, PowerShell). They do not follow data between lines, and their precision has not been measured. Treat them as leads.",
    "The dependency check finds known advisories for exactly pinned versions. Unpinned requirements are listed, not judged. It does not check your own code.",
]

_TEXT_KINDS = {
    **{ext: "source" for group in POLYGLOT_SUFFIXES.values() for ext in group},
    ".json": "json",
    ".toml": "toml",
    ".xml": "xml",
    ".html": "html",
    ".htm": "html",
    ".md": "markdown",
    ".markdown": "markdown",
}
_WORKFLOW = re.compile(r"\.github/workflows/[^/]+\.ya?ml", re.IGNORECASE)
_GITLAB_TEMPLATE = re.compile(r"(?:.*/)?gitlab-ci-[^/]+\.ya?ml", re.IGNORECASE)
_CONFLICT = re.compile(r"(?m)^(?:<{7}|>{7}|\|{7})(?:[ \t]|\r?$)")


def _reject_json_constant(value: str) -> None:
    raise ValueError("Nonstandard JSON constant")


def _text_kind(name: str) -> str | None:
    """Other YAML may be a template, so only workflow files are parsed strictly."""
    path = name.replace("\\", "/")
    if _WORKFLOW.fullmatch(path) or _GITLAB_TEMPLATE.fullmatch(path):
        return "workflow"
    return _TEXT_KINDS.get(Path(name).suffix.lower())


def _policy_yaml_documents(text: str):
    """Compose YAML nodes with C libyaml when available, without instantiating objects."""
    import yaml

    try:
        if yaml.__with_libyaml__:
            return list(yaml.compose_all(text, Loader=yaml.CSafeLoader))
        return list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError:
        raise ValueError("invalid YAML") from None


def _check_workflow(text: str, name: str = "") -> None:
    """Reject invalid YAML, repeated keys and invalid GitHub or GitLab template structure."""
    documents = _policy_yaml_documents(text)
    for _ in _yaml_policy_nodes(documents):
        pass
    _workflow_structure(documents, _GITLAB_TEMPLATE.fullmatch(name.replace("\\", "/")))


def _staged_text_problem(
    raw: bytes, kind: str, toml, name: str = ""
) -> tuple[int, str] | None:
    try:
        text = raw.decode("utf-8-sig" if kind != "toml" else "utf-8")
    except UnicodeDecodeError as exc:
        return raw.count(b"\n", 0, exc.start) + 1, "Save as valid UTF-8."
    if "\0" in text:
        return text.count("\n", 0, text.index("\0")) + 1, "Remove the NUL byte."
    if marker := _CONFLICT.search(text):
        line = text.count("\n", 0, marker.start()) + 1
        return line, "Resolve the merge conflict markers."
    try:
        if kind == "json":
            json.loads(text, parse_constant=_reject_json_constant)
        elif kind == "toml":
            toml.loads(text)
        elif kind == "xml":
            _policy_xml(text)
        elif kind == "workflow":
            _check_workflow(text, name)
        elif kind == "source":
            return staged_source_problem(text, name)
    except (ValueError, RecursionError) as exc:
        line = getattr(exc, "lineno", None) or 1
        return line, f"Fix {kind.upper()} syntax or parser limits."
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


def _staged_limit(kind, checked, limit, toml):
    if checked >= limit:
        return "budget"
    return "missing_parser" if kind == "toml" and toml is None else None


def check_staged_text(root: Path, paths: list[str], limit: int) -> dict:
    """Keep source integrity distinct from syntax, document policy and native checks."""
    toml = _toml_parser()
    coverage = {
        kind: dict(matched=0, checked=0, failed=0)
        for kind in dict.fromkeys([*_TEXT_KINDS.values(), "workflow"])
    }
    findings = []
    unsupported = set()
    omitted = []
    scheduled: list[tuple[str, str]] = []
    for name in paths:
        suffix = Path(name).suffix.lower()
        kind = _text_kind(name)
        if kind in {None, "source"} and suffix != ".py":
            unsupported.add(suffix or "(no extension)")
        if not kind:
            continue
        row = coverage[kind]
        row["matched"] += 1
        if reason := _staged_limit(kind, len(scheduled), limit, toml):
            omitted.append(
                {"path": name, "reason_code": reason, "reason": _POLICY_REASONS[reason]}
            )
            continue
        row["checked"] += 1
        scheduled.append((name, kind))

    def inspect_one(item):
        name, kind = item
        return _staged_text_problem((root / name).read_bytes(), kind, toml, name)

    problems = _scan_work(inspect_one, scheduled, len(scheduled), 16, 12)
    for (name, kind), problem in zip(scheduled, problems, strict=True):
        if problem:
            line, guidance = problem
            coverage[kind]["failed"] += 1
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
        "omitted": omitted,
        "omitted_count": len(omitted),
        "toml_parser_available": toml is not None,
    }


def _sensor_cache_path(root: Path) -> Path | None:
    factory_dir = root / ".factory"
    if not factory_dir.is_dir():
        return None
    cache_dir = factory_dir / "cache"
    try:
        if cache_dir.resolve() != cache_dir:
            return None
        cache_dir.mkdir(parents=True, exist_ok=True)
    except (OSError, RuntimeError):
        return None
    return cache_dir / "security-sensors.v1.json"


def _captured_scan(root, files, sources):
    expected = {sha256_hex(name.encode()): sources[name] for name in files}
    report = scan_tree(root, files=(root / name for name in files))
    seen = set()
    for row in report["observer"]["files"]:
        path = row["path_sha256"]
        if path in seen or expected.get(path) != row["source_sha256"]:
            raise ValueError("Pattern input differs from the captured snapshot")
        seen.add(path)
    if len(seen) + len(report["omitted"]) != len(expected):
        raise ValueError("Pattern input coverage differs from the captured snapshot")
    return report


def _pattern_inputs(root, sources):
    return [
        name
        for name, digest in sources.items()
        if Path(name).suffix.lower() in EXT_LANG
        or shell_launcher(root, root / name, digest or "")
    ]


def _sensor_section(root: Path, captured=None) -> tuple[dict, list[dict]]:
    unreadable = []
    if captured is None:
        files = list(
            islice(iter_source_files(root, omitted=unreadable), MAX_SENSOR_FILES + 1)
        )
    else:
        files = _pattern_inputs(root, captured)
    if len(files) > MAX_SENSOR_FILES:
        return {
            "state": "SKIPPED",
            "reason": f">{MAX_SENSOR_FILES} files exceeds {MAX_SENSOR_FILES}",
        }, []
    report = (
        scan_tree(root, cache_path=_sensor_cache_path(root), files=files)
        if captured is None
        else _captured_scan(root, files, captured)
    )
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
    omitted = [
        {**item, "reason": _POLICY_REASONS[item["reason_code"]]}
        for item in unreadable + report.get("omitted", [])
    ]
    state = "INCOMPLETE" if omitted else "OK"
    return {
        "state": state,
        "observer": {
            **report["observer"],
            "state": state,
            "omitted_count": len(omitted),
        },
        "omitted": omitted,
        "files_matched": len(files),
        "engine": report["engine"],
        "files_scanned": report["files_scanned"],
        "cache_hits": report.get("cache_hits", 0),
        "finding_count": len(rows),
    }, rows


def captured_patterns(stage, sources, excluded):
    """Review only already captured, hash-bound Janitor bytes. No cache or network."""

    files = sources
    missed = sum(
        not Path(name).suffix or Path(name).suffix.lower() in EXT_LANG
        for name in excluded
    )
    try:
        files = _pattern_inputs(stage, sources)
        if not files and not missed:
            return {}
        report = _captured_scan(stage, files, sources)
        observed = report["observer"]
    except (OSError, RuntimeError, ValueError):
        return {
            "authority": "review_only",
            "state": "INCOMPLETE",
            "reason": "sensor_input_or_engine",
            "omitted_count": len(files) + missed,
        }
    missed += observed["omitted_count"]
    return {
        "authority": "review_only",
        "state": "INCOMPLETE" if missed else "OK",
        "ruleset_sha256": observed["ruleset_sha256"],
        "observations_sha256": canonical_sha(observed),
        "engine": report["engine"],
        "files_scanned": report["files_scanned"],
        "omitted_count": missed,
        "lead_count": report["finding_count"],
        "by_language": report["by_language"],
    }


def _dependency_section(root: Path) -> tuple[dict, list[dict]]:
    if not (manifests := lb.discover_manifests(root)):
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
        "state": "OK"
        if not report["unknown_count"]
        and len(report["manifest_sha256"]) == len(manifests)
        else "PARTIAL",
        "manifest_sha256": {
            Path(p).relative_to(root).as_posix(): pin
            for p, pin in report["manifest_sha256"].items()
        },
        "manifests": [Path(m).relative_to(root).as_posix() for m in manifests],
        "checked_count": report["checked_count"],
        "breach_count": len(report["breaches"]),
        "unknown_count": report["unknown_count"],
        "unpinned_count": report["unpinned_count"],
        "source": report["source"],
    }, rows


def _launch_section(root: Path, names=None) -> tuple[dict, list[dict]]:
    """Open Supabase tables, browser-exposed secrets and unignored env files."""
    files, omitted, supabase = _launch_inputs(root, names, MAX_SENSOR_FILES)
    rls, tables = _rls_rows(files["sql"]) if supabase else ([], 0)
    staged = names is not None
    ignored, unreadable, tracked = _gitignored(root)
    rows = rls + [
        row
        for rel, text in files["env"]
        for row in _env_rows(rel, text, ignored, staged, not staged and tracked(rel))
    ]
    omitted += len(unreadable)
    rows += [row for rel, text in files["client"] for row in _client_rows(rel, text)]
    return {
        "state": "INCOMPLETE" if omitted else "OK",
        "supabase": supabase,
        "tables_checked": tables,
        "files_checked": sum(len(group) for group in files.values()),
        "omitted_count": omitted,
        "finding_count": len(rows),
    }, rows


def _run_section_safe(section, root: Path) -> tuple[dict, list[dict]]:
    try:
        return section(root)
    except Exception as exc:  # advisory lane must never break the scan
        return {"state": "ERROR", "message": str(exc)[:120]}, []


def run_fast_checks(
    root: Path,
    *,
    patterns: bool = True,
    deps: bool = False,
    captured: dict | None = None,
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
        (
            "patterns",
            patterns,
            _sensor_section
            if captured is None
            else partial(_sensor_section, captured=captured),
        ),
        ("dependencies", deps, _dependency_section),
        (
            "launch",
            patterns,
            _launch_section
            if captured is None
            else partial(_launch_section, names=list(captured)),
        ),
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


def _pattern_summary(patterns, limit):
    lines = []
    state = patterns.get("state")
    if state == "OK" and patterns.get("files_matched") == 0:
        return [
            "fast     : no eligible files for the pattern lane (Python is checked separately)"
        ]
    if state == "OK":
        lines.append(
            f"fast     : {patterns['finding_count']} pattern leads in {patterns['files_scanned']} files (single-line checks, precision not measured)"
        )
    elif state == "INCOMPLETE":
        lines.append(
            f"fast     : incomplete · checked {patterns['files_scanned']}/{patterns['files_matched']} pattern files"
        )
        for gap in patterns["omitted"][:limit]:
            lines.append(f"  {ascii(gap['path'])} · {gap['reason']}")
        if len(patterns["omitted"]) > limit:
            lines.append("  See --json for all omitted files.")
    elif state in ("SKIPPED", "ERROR"):
        detail = patterns.get("reason") or patterns.get("message", "")
        lines.append(f"fast     : pattern checks {state.lower()} ({detail})")
    observed = Counter(
        row["language"] for row in patterns.get("observer", {}).get("files", [])
    )
    for language, count in sorted(observed.items()):
        name = "JavaScript/TypeScript" if language == "ts_js" else language
        lines.append(f"  {name} · built-in patterns checked {count} file(s)")
    return lines


def _display_level(row):
    """Keep machine severity and proof inputs intact when grouping test harness noise."""
    if (
        row["rule_id"] == "TSJS-EVAL-001"
        and row.get("source") == "pattern"
        and re.search(r"\.(?:test|spec)\.[cm]?[jt]sx?\Z", row["path"])
        and os.environ.get("FACTORY_TEST_EVAL_LEVEL", "info") == "info"
    ):
        return "INFO"
    if row.get("source") == "pattern":
        from ..precision_memory import file_role

        if file_role(row["path"]) in {"test", "fixture"} and row["severity"] == "error":
            return "MEDIUM"
        return {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}.get(
            row["severity"], row["severity"].upper()
        )
    return row["severity"].upper()


def format_fast_checks(fc: dict, limit: int = 20) -> list[str]:
    """Human-readable lines for the scan report."""
    lines = _launch_summary(fc.get("launch", {}), fc.get("findings", []))
    lines += _pattern_summary(fc.get("patterns", {}), limit)
    dependency_line = format_dependency_checks(fc.get("dependencies", {}))
    if dependency_line:
        lines.append(dependency_line)
    for row in fc.get("findings", [])[:limit]:
        where = f"{row['path']}:{row['line']}" if row["path"] else "dependency"
        lines.append(
            f"  {_display_level(row)} {row['rule_id']} {where} - {row['message']}"
        )
    extra = len(fc.get("findings", [])) - limit
    if extra > 0:
        lines.append(f"  (+{extra} more; use --json for all)")
    if any(row.get("source") == "pattern" for row in fc.get("findings", [])):
        lines.append(
            "fast     : pattern findings feed the gate. Dependency leads are advisory."
        )
    elif fc.get("findings"):
        lines.append("fast     : advisory only; does not change the exit code.")
    return lines


# An offline configuration policy pass. No project modules, plugins or build scripts run.
_POLICY_MAX = 1_048_576
_POLICY_TOTAL = 32 * _POLICY_MAX
_POLICY_TEXT = {
    "duplicate_id": "An HTML ID is repeated. Give each element a unique ID.",
    "duplicate_attribute": "An HTML attribute is repeated. Keep one intended value.",
    "frame_title": "Give the inline frame a descriptive title.",
    "credential": "Remove and rotate this credential. Documents are public text.",
    "open_fence": "Close the Markdown code block with the matching fence.",
    "sensitive_field": "Review a populated sensitive field. Remove or mask it before sharing the export.",
    "duplicate_transaction": "Repeated transaction ID in the same account and currency. Check for duplicate imports.",
    "missing_transaction": "Blank transaction ID. Supply an identifier before checking for duplicates.",
    "invalid_amount": "Check the amount. Use plain decimal notation with up to six fractional digits.",
    "amount_mismatch": "Gross minus fee differs from net. Check the source entries and fee convention.",
    "partial_record": "Missing or structured financial fields. Check the export columns and scalar types.",
    "journal_entry": "Check the journal ID and enter one nonzero debit or credit per line.",
    "unbalanced_journal": "Debits and credits differ within a journal and currency. Verify the complete export.",
    "debuggable": "Review release debug settings. Confirm the production build disables debugging.",
    "transport": "Review the transport policy. Confirm certificate checks and encrypted transport in the shipped build.",
    "direction": "Review Unicode direction controls in the original file before approving it.",
}
_POLICY_CONTROL = re.compile("[\u202a-\u202e\u2066-\u2069]")
_CODE_KINDS = frozenset(
    "javascript typescript java kotlin go rust swift c cpp csharp ruby php shell powershell configuration dart scala objective-c".split()
)
_POLICY_KINDS = {
    ".dart": "dart",
    ".scala": "scala",
    ".m": "objective-c",
    ".mm": "objective-c",
    ".env": "configuration",
    ".conf": "configuration",
    ".npmrc": "configuration",
    ".properties": "configuration",
    ".bat": "powershell",
    ".cmd": "powershell",
}
_ARCHIVES = (
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"\x1f\x8b",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a",
)


def _policy_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate setting")
    return result


def _policy_mapping(data):
    todo = [data]
    seen = set()
    while todo:
        value = todo.pop()
        if not isinstance(value, (dict, list)) or id(value) in seen:
            continue
        seen.add(id(value))
        if isinstance(value, list):
            todo.extend(value)
            continue
        for key, child in value.items():
            if isinstance(child, (bool, int, str)) and (
                rule := _policy_option(key, child)
            ):
                yield rule, None
            todo.append(child)


def _policy_yaml(text):
    yield from _yaml_policy_nodes(_policy_yaml_documents(text))


def _yaml_policy_nodes(documents):
    for root in documents:
        todo = [root]
        seen = set()
        while todo:
            node = todo.pop()
            if node is None or id(node) in seen:
                continue
            seen.add(id(node))
            if node.id == "sequence":
                todo.extend(node.value)
            elif node.id == "mapping":
                yield from _policy_yaml_items(node, todo)


def _policy_yaml_items(node, todo):
    keys = set()
    for key, value in node.value:
        if key.id != "scalar" or key.value in keys:
            raise ValueError("ambiguous YAML key")
        keys.add(key.value)
        if value.id == "scalar" and (rule := _policy_option(key.value, value.value)):
            yield rule, key.start_mark.line + 1
        todo.append(value)


def _policy_xml(text):
    parser = expat.ParserCreate()
    result = []

    def reject(*args):
        raise ValueError("unsupported XML declaration")

    def element(name, attrs):
        for key, value in attrs.items():
            if rule := _policy_option(key, value):
                result.append((rule, parser.CurrentLineNumber))

    parser.StartDoctypeDeclHandler = reject
    parser.StartElementHandler = element
    try:
        parser.Parse(text, True)
    except expat.ExpatError:
        raise ValueError("invalid XML") from None
    return result


_PRIVATE_FIELDS = frozenset(
    "ssn socialsecuritynumber socialinsurancenumber taxid taxidnumber taxidentifier "
    "bankaccount bankaccountnumber accountnumber routingnumber iban cardnumber "
    "creditcardnumber cvv cvc password privatekey accesstoken apikey".split()
)
_RECORD_FIELDS = _PRIVATE_FIELDS.union(
    "account accountid currency transactionid journalid debit credit gross fee net amount".split()
)
_CREDENTIAL_FIELDS = {"password", "privatekey", "accesstoken", "apikey"}
_MASKED = re.compile(r"(?:[*•xX#]{3,}(?:[ -]?\d{1,4})?)")
_AMOUNT_SET = {"gross", "fee", "net"}
_JOURNAL_SET = {"journalid", "debit", "credit"}


def _populated(key, value):
    if not value or value.casefold() == "[redacted]":
        return False
    if key in _CREDENTIAL_FIELDS:
        return not re.fullmatch(r"[*•]{4,}", value)
    return not _MASKED.fullmatch(value)


def _record_applicable(keys):
    return bool(set(keys) - {"account", "accountid", "currency"})


@lru_cache(maxsize=4096)
def _record_field(name):
    key = re.sub(r"[\s_./-]", "", name.casefold())
    if key not in _RECORD_FIELDS:
        # Exports abbreviate "number": "Card No", "Account #", "Routing Num".
        key = re.sub(r"(?:no|num|nbr|#)$", "number", key)
    return key if key in _RECORD_FIELDS else ""


# Optional sign, one currency symbol, and comma thousands groups: "$1,234.50".
_AMOUNT_TEXT = re.compile(
    r"([+-]?)[$€£¥]?([0-9]{1,3}(?:,[0-9]{3})+|[0-9]{1,18})(?:\.([0-9]{1,6}))?"
)


def _amount(value):
    """Parse fixed-point units exactly. Never round an export to cents.

    Accounting negatives "(5.00)" are accepted; a comma decimal such as
    "1.234,50" is ambiguous and stays invalid.
    """
    text = value.strip()
    bracketed = len(text) > 2 and text[0] == "(" and text[-1] == ")"
    match = _AMOUNT_TEXT.fullmatch(text[1:-1].strip() if bracketed else text)
    if not match or (bracketed and match.group(1)):
        return None
    sign, whole, fraction = match.groups()
    whole = whole.replace(",", "")
    if len(whole) > 18:
        return None
    units = int(whole) * 1_000_000 + int((fraction or "").ljust(6, "0"))
    return -units if bracketed or sign == "-" else units


def _reconcile(fields, journals, line):
    if _AMOUNT_SET <= fields.keys():
        gross, fee, net = (_amount(fields[k]) for k in ("gross", "fee", "net"))
        if None in (gross, fee, net):
            yield "invalid_amount", line
        elif gross - fee != net:
            yield "amount_mismatch", line
    elif _AMOUNT_SET.intersection(fields):
        yield "partial_record", line
    if "amount" in fields and _amount(fields["amount"]) is None:
        yield "invalid_amount", line
    if _JOURNAL_SET <= fields.keys():
        yield from _journal_entry(fields, journals, line)
    elif _JOURNAL_SET.intersection(fields):
        yield "partial_record", line


def _journal_entry(fields, journals, line):
    key = fields["journalid"], fields.get("currency", "").upper()
    debit, credit = (_amount(fields[k] or "0") for k in ("debit", "credit"))
    if (
        not key[0]
        or None in (debit, credit)
        or min(debit, credit) < 0
        or bool(debit) == bool(credit)
    ):
        journals[key] = None
        yield "journal_entry", line
    elif journals.get(key, ()) is not None:
        balance, first = journals.get(key, (0, line))
        journals[key] = balance + debit - credit, first


def _review_record(fields, seen, journals, line):
    if any(_populated(k, fields[k]) for k in _PRIVATE_FIELDS.intersection(fields)):
        yield "sensitive_field", line
    if None in fields.values():
        yield "partial_record", line
        return
    if "transactionid" in fields:
        scope = tuple(
            fields.get(k, "") for k in ("accountid", "account", "accountnumber")
        )
        key = scope, fields.get("currency", "").upper(), fields["transactionid"]
        if "journalid" in fields:
            # Journal lines share a transaction id; only an identical line repeats.
            key += tuple(fields.get(k, "") for k in ("journalid", "debit", "credit"))
        if not fields["transactionid"]:
            yield "missing_transaction", line
        elif key in seen:
            yield "duplicate_transaction", line
        seen.add(key)
    yield from _reconcile(fields, journals, line)


def _record_signals(records, row):
    seen, journals = set(), {}
    count = 0
    for line, fields in records:
        count += 1
        yield from _review_record(fields, seen, journals, line)
    for entry in journals.values():
        if entry and entry[0]:
            yield "unbalanced_journal", entry[1]
    if count:
        row["records_checked"] = row.get("records_checked", 0) + count


def _table_records(reader, headers, columns, row, cred_rows):
    try:
        for values in reader:
            if not values:
                continue
            if len(values) != len(headers):
                row.setdefault("line", reader.line_num)
                continue
            if columns:
                yield reader.line_num, {key: values[i].strip() for i, key in columns}
            else:
                cred_rows[0] += 1
                if any(_DOCUMENT_CREDENTIAL.search(v) for v in values):
                    cred_rows[1].append(("credential", reader.line_num))
    except csv.Error:
        row.setdefault("line", reader.line_num)


def _table_policy(text, suffix, row):
    reader = csv.reader(
        StringIO(text, newline=""),
        delimiter="," if suffix == ".csv" else "\t",
        strict=True,
    )
    try:
        headers = next(reader, [])
    except csv.Error as exc:
        raise ValueError("table shape") from exc
    columns = [
        (i, key) for i, name in enumerate(headers) if (key := _record_field(name))
    ]
    if len({key for _, key in columns}) != len(columns):
        raise ValueError("duplicate setting")
    if not _record_applicable(key for _, key in columns):
        columns = []
    cred_rows: list[Any] = [0, []]
    records = _table_records(reader, headers, columns, row, cred_rows)
    if columns:
        return "records", _record_signals(records, row)
    for _ in records:
        pass
    if cred_rows[0]:
        row["rules_checked"] = cred_rows[0]
        return "table", cred_rows[1]
    return "text_integrity", ()


def _bounded_signals(pairs, signals, row, kind):
    """Bound output separately from validation of the captured record stream."""
    if kind not in {"records", "json", "text_integrity", "table"}:
        signals.extend(islice(pairs, 33))
        return kind, signals
    try:
        for pair in pairs:
            if len(signals) < 33:
                signals.append(pair)
    except ValueError as exc:
        return _policy_parse_reason(exc), signals
    if "line" in row:
        return "table_shape", signals
    if kind == "records" and not row.get("records_checked"):
        return "empty_table", signals
    return kind, signals


def _json_fields(obj):
    fields = {}
    for name, value in obj.items():
        key = _record_field(name)
        if not key:
            continue
        if key in fields:
            raise ValueError("duplicate setting")
        if isinstance(value, (list, dict, bool)):
            fields[key] = "[structured]" if key in _PRIVATE_FIELDS else None
            continue
        fields[key] = "" if value is None else str(value).strip()
    return fields if fields and _record_applicable(fields) else {}


def _json_records(data, row, *, include_root=True):
    # Sibling records in one array or one keyed object are one export, so
    # duplicates among them are found. Never join unrelated containers.
    if include_root and isinstance(data, dict) and (fields := _json_fields(data)):
        yield from _record_signals([(None, fields)], row)
    todo = [data]
    while todo:
        value = todo.pop()
        if isinstance(value, dict):
            children = list(value.values())
        elif isinstance(value, list):
            children = value
        else:
            continue
        records = [
            (None, f)
            for item in children
            if isinstance(item, dict) and (f := _json_fields(item))
        ]
        yield from _record_signals(records, row)
        todo.extend(item for item in children if isinstance(item, (dict, list)))


def _json_lines_policy(text, row):
    """Validate through EOF even when the visible lead limit is reached."""
    if not text:
        raise ValueError("empty JSON Lines input")
    seen, journals = set(), {}
    for number, line in enumerate(text.removesuffix("\n").split("\n"), 1):
        data = _parse_policy_json(line)
        if isinstance(data, dict) and (fields := _json_fields(data)):
            yield from _review_record(fields, seen, journals, number)
            row["records_checked"] = row.get("records_checked", 0) + 1
        rules = chain(
            _policy_mapping(data), _json_records(data, row, include_root=False)
        )
        for rule, _ in rules:
            yield rule, number
    for entry in journals.values():
        if entry and entry[0]:
            yield "unbalanced_journal", entry[1]


def _parse_policy_json(text):
    return json.loads(
        text,
        object_pairs_hook=_policy_pairs,
        parse_constant=_reject_json_constant,
        parse_float=str,
    )


def _json_policy(text, suffix, row):
    data = _parse_policy_json(text)
    if suffix == ".sarif" and not (
        isinstance(data, dict)
        and data.get("version") in ("2.0.0", "2.1.0")
        and isinstance(data.get("runs"), list)
        and all(isinstance(run, dict) for run in data["runs"])
    ):
        raise ValueError("invalid SARIF envelope")
    rules = _policy_mapping(data)
    if suffix == ".json":
        rules = chain(rules, _json_records(data, row))
    return "json", rules


_DOCUMENT_CREDENTIAL = re.compile(
    r"(?<![0-9A-Za-z])(?:AKIA|ASIA)(?![0-9A-Z]{9}EXAMPLE(?![0-9A-Za-z]))"
    r"[0-9A-Z]{16}(?![0-9A-Za-z])"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
)
_MD_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def _markdown_policy(text):
    """Track CommonMark backtick and tilde fences without interpreting code."""
    check_cred = "AKIA" in text or "ASIA" in text or "PRIVATE KEY" in text
    check_fence = "```" in text or "~~~" in text
    if not check_cred and not check_fence:
        return
    opened = None
    for number, line in enumerate(text.splitlines(), 1):
        if check_cred and _DOCUMENT_CREDENTIAL.search(line):
            yield "credential", number
        if not check_fence or ("`" not in line and "~" not in line):
            continue
        match = _MD_FENCE.match(line)
        if not match:
            continue
        fence, tail = match.groups()
        if opened:
            if fence.startswith(opened[0]) and not tail.strip(" \t"):
                opened = None
        elif fence[0] != "`" or "`" not in tail:
            opened = fence, number
    if opened:
        yield "open_fence", opened[1]


def _html_policy(text):
    """Read markup only. Do not load assets or evaluate scripts."""
    signals, seen = [], set()

    class Document(HTMLParser):
        def handle_starttag(self, tag, attrs):
            if len(signals) >= 33:
                return
            line = self.getpos()[0]
            fields = dict(attrs)
            if len(fields) != len(attrs):
                signals.append(("duplicate_attribute", line))
            if tag == "iframe" and not (fields.get("title") or "").strip():
                signals.append(("frame_title", line))
            if key := fields.get("id"):
                if key in seen:
                    signals.append(("duplicate_id", line))
                seen.add(key)

    parser = Document()
    try:
        parser.feed(text)
        parser.close()
    except AssertionError as exc:
        raise ValueError("invalid markup") from exc
    if parser.cdata_elem:
        raise ValueError("unterminated raw text")
    return signals


def _policy_toml(text):
    if parser := _toml_parser():
        return "toml", _policy_mapping(parser.loads(text))
    return "missing_parser", ()


def _policy_checks(text, language, suffix, row):
    if suffix in {".html", ".htm"}:
        return "html", _html_policy(text)
    if suffix in {".md", ".markdown"}:
        return "markdown", _markdown_policy(text)
    if suffix in {".csv", ".tsv"}:
        return _table_policy(text, suffix, row)
    if suffix in {".json", ".ipynb", ".sarif"}:
        return _json_policy(text, suffix, row)
    if suffix == ".gitignore":
        row["rules_checked"] = sum(1 for _ in _ignore_rules(text))
        return "gitignore", ()
    if suffix == ".toml":
        return _policy_toml(text)
    if suffix in {".yaml", ".yml", ".cff"}:
        return "yaml", _policy_yaml(text)
    if suffix in {".xml", ".csproj", ".props", ".targets", ".svg"}:
        return "xml", _policy_xml(text)
    return _source_policy(text, language, row)


def _source_policy(text, language, row):
    if language in _CODE_KINDS:
        code_signals, xref = _policy_code_analyze(text, language)
        if xref:
            row["_xref"] = xref
        return "literal_policy", code_signals
    return "text_integrity", ()


_POLICY_REASONS = {
    "interpreter": "Missing or conflicting shell interpreter. Check the shebang and file extension.",
    "unsupported_dependency": "Unsupported or incomplete dependency declaration. Check with the project package manager.",
    "table_shape": "Inconsistent columns or invalid quoting. Check the delimiter and export the table again.",
    "no_records": "No recognized data records. Check field names and supply a supported export.",
    "empty_table": "No data records to review. Supply an export with at least one record.",
    "ambiguous": "Duplicate or non-scalar map key. Use unique scalar keys.",
    "complex": "Parser nesting limit reached. Simplify the nested input.",
    "symbols": "More than 1,024 local constants in one scope. Review the file separately.",
    "too_many": "Only the first 32 signals per file and 256 per scan are retained. Review remaining settings separately.",
    "doctype": "XML declares a DTD. This offline reader does not resolve document types.",
    "syntax": "The structured document could not be parsed. Check the named format and syntax.",
    "archive": "Archive container. Scan a reviewed, unpacked workspace separately.",
    "binary": "Binary content or NUL byte. Verify the artifact with a format-specific tool.",
    "encoding": "Text cannot be decoded as UTF-8 or BOM-marked Unicode. Check the encoding.",
    "text_integrity": "No matching structural policy. Only text integrity was checked.",
    "missing_parser": "TOML parser unavailable. Install the project dependencies.",
    "oversize": "File exceeds the 1 MiB local policy limit. Review it separately.",
    "budget": "File count limit reached. Narrow the scan or raise --max-files within its supported range.",
    "byte_budget": "32 MiB file-policy budget reached. Scan a smaller directory.",
    "missing": "Path disappeared before capture. Retry on a stable snapshot.",
    "permission": "Read permission denied. Verify access before retrying.",
    "nonregular": "Not a regular file. Review its source separately.",
    "linked": "Link or reparse point. Check the original within its trusted workspace.",
    "changed": "Size or identity changed during capture. Retry on stable files.",
    "read_error": "The operating system could not read the file. Check its availability.",
    "deleted": "Deleted from the index. No staged bytes remain.",
    "submodule": "Git submodule. Check the referenced repository separately.",
    "reserved": "Generated .factory state is excluded from project inputs.",
    "index_size": "Blob exceeds the Git index capture limit. Review the file separately.",
    "excluded": "Directory excluded by workspace scope. Its contents were not inventoried.",
    "tool_cache": "Generated tool cache with no tracked file. Its contents were not checked.",
    "python_lane": "Delegated to the separately reported Python lane.",
    "python_limit": "The Python lane stopped before parsing because its file count limit was exceeded.",
    "python_size": "The Python source exceeds its analyzer byte limit.",
    "python_syntax": "The Python parser rejected this file. Correct the syntax before rechecking.",
    "python_read": "The Python analyzer could not read this source. Check encoding and permissions.",
    "python_scope": "The Python analyzer did not return a matching source binding. Check eligibility and scan errors.",
    "truncated": "The inventory reached its path limit. Narrow the workspace.",
}


def _policy_gap(code):
    return {
        "handling": "unavailable",
        "reason": _POLICY_REASONS[code],
        "reason_code": code,
    }


def _policy_bytes(root, name, size):
    try:
        path = root / name
        if not path.is_relative_to(root) or ".." in Path(name).parts:
            return _policy_gap("linked")
        raw = _runtime_audit_common._bounded_file(path, root=root)
    except (OSError, _runtime_audit_common.RuntimeAuditError) as exc:
        cause = exc.__cause__ or exc
        if isinstance(cause, FileNotFoundError):
            return _policy_gap("missing")
        if isinstance(cause, PermissionError):
            return _policy_gap("permission")
        if getattr(exc, "code", "") == "E_CHALLENGE_PATH":
            return _policy_gap("linked")
        if "changed" in str(exc):
            return _policy_gap("changed")
        if "regular file" in str(exc):
            return _policy_gap("nonregular")
        return _policy_gap("read_error")
    return raw if len(raw) == size else _policy_gap("changed")


def _policy_plist(raw):
    try:
        parsed = plistlib.loads(raw)
    except (
        plistlib.InvalidFileException,
        TypeError,
        IndexError,
        OSError,
        expat.ExpatError,
    ) as exc:
        raise ValueError("invalid plist") from exc
    return list(islice(_policy_mapping(parsed), 33))


_POLICY_CACHE_SCHEMA = "factory.file-policy-cache.v2"
_POLICY_CACHE_FINGERPRINT = hashlib.sha256(
    json.dumps(
        [_POLICY_CACHE_SCHEMA, "polyglot-xref-v6", sorted(_POLICY_RULES.items())],
        separators=(",", ":"),
    ).encode("utf-8")
).hexdigest()
_POLICY_MEM_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_POLICY_MEM_LOCK = RLock()
_POLICY_MEM_LIMIT = 4096
_POLICY_DISK_LIMIT = 8192
_POLICY_SPECIAL_NAMES = frozenset(
    "dockerfile makefile justfile procfile gemfile .npmrc .vscodeignore "
    "manifest.in env.example .gitignore .gitattributes .dockerignore "
    ".editorconfig license license-apache license-mit sha256sums sha256sums.txt notice "
    "authors codeowners requirements.txt poetry.lock uv.lock package-lock.json "
    "yarn.lock go.mod go.sum cargo.lock composer.lock packages.config packages.lock.json".split()
)


def _policy_cache_key(name: str, digest: str) -> str:
    path = Path(name)
    base = path.name.lower()
    ext = path.suffix.lower() or base
    special = (
        base
        if base in _POLICY_SPECIAL_NAMES
        or base.startswith(("requirements-", "license-"))
        else _txt_format_tag(base)
    )
    return f"{ext}:{special}:{digest}"


def _policy_cache_path(root: Path) -> Path | None:
    """Never consume a project-supplied parse cache or share it between roots."""
    if os.environ.get("FACTORY_SCAN_CACHE_DIR", "").strip().lower() in {
        "0",
        "false",
        "off",
        "none",
    }:
        return None
    try:
        workspace = root.resolve(strict=True)
        if not (workspace / ".factory").is_dir():
            return None
        cache_dir = Path.home() / ".cache" / "factoryline" / "file-policy"
        if cache_dir.resolve() != cache_dir or cache_dir.is_relative_to(workspace):
            return None
        cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name != "nt":
            info = cache_dir.stat()
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                return None
    except (OSError, RuntimeError):
        return None
    return cache_dir / (hashlib.sha256(os.fsencode(workspace)).hexdigest() + ".json")


def _policy_auth_tag(root: Path, entries: dict) -> str:
    workspace = root.resolve(strict=True)
    key = _scan_auth_key(workspace)
    if key is None:
        raise ValueError("No trusted file policy cache key")
    message = json.dumps(
        [_POLICY_CACHE_SCHEMA, _POLICY_CACHE_FINGERPRINT, str(workspace), entries],
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    return hmac.digest(key, message, "sha256").hex()


def _load_policy_disk_cache(
    cache_path: Path | None, root: Path
) -> dict[str, dict[str, Any]]:
    if cache_path is None or cache_path.is_symlink() or not cache_path.is_file():
        return {}
    try:
        with cache_path.open("rb") as stream:
            raw = stream.read((16 << 20) + 1)
        if len(raw) > 16 << 20:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if (
            isinstance(data, dict)
            and data.get("schema") == _POLICY_CACHE_SCHEMA
            and data.get("fingerprint") == _POLICY_CACHE_FINGERPRINT
            and isinstance(data.get("entries"), dict)
            and isinstance(data.get("auth_tag"), str)
            and hmac.compare_digest(
                data["auth_tag"], _policy_auth_tag(root, data["entries"])
            )
        ):
            return data["entries"]
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    return {}


def _save_policy_disk_cache(
    cache_path: Path | None, updates: dict[str, dict[str, Any]], root: Path
) -> None:
    if cache_path is None or not updates or cache_path.is_symlink():
        return
    try:
        with _disk_cache_file_lock(cache_path) as locked:
            if not locked:
                return
            existing = _load_policy_disk_cache(cache_path, root)
            existing.update(updates)
            bounded = dict(list(existing.items())[-_POLICY_DISK_LIMIT:])
            payload = json.dumps(
                {
                    "schema": _POLICY_CACHE_SCHEMA,
                    "fingerprint": _POLICY_CACHE_FINGERPRINT,
                    "entries": bounded,
                    "auth_tag": _policy_auth_tag(root, bounded),
                },
                separators=(",", ":"),
            )
            with NamedTemporaryFile(
                "w",
                encoding="utf-8",
                dir=cache_path.parent,
                prefix=".cf-fp-",
                delete=False,
            ) as handle:
                tmp = Path(handle.name)
                handle.write(payload)
                handle.flush()
            try:
                for delay in (0.005, 0.015, 0.04, 0.0):
                    try:
                        tmp.replace(cache_path)
                        break
                    except OSError as exc:
                        if (
                            getattr(exc, "winerror", None) not in (5, 32, 33)
                            or not delay
                        ):
                            raise
                        time.sleep(delay)
            finally:
                tmp.unlink(missing_ok=True)
    except (OSError, ValueError, TypeError, RecursionError):
        pass


def _policy_format_cached(
    raw: bytes, name: str, disk_cache: dict[str, dict[str, Any]] | None
) -> tuple[dict[str, Any], str | None, dict[str, Any] | None]:
    digest = hashlib.sha256(raw).hexdigest()
    ckey = _policy_cache_key(name, digest)
    with _POLICY_MEM_LOCK:
        hit = _POLICY_MEM_CACHE.get(ckey)
        if hit is not None:
            _POLICY_MEM_CACHE.move_to_end(ckey)
            return {**hit, "sha256": digest}, None, None
    if disk_cache is not None and isinstance(disk_cache.get(ckey), dict):
        entry = disk_cache[ckey]
        if (
            isinstance(entry.get("kind"), str)
            and isinstance(entry.get("language"), str)
            and isinstance(entry.get("signals"), list)
        ):
            with _POLICY_MEM_LOCK:
                _POLICY_MEM_CACHE[ckey] = entry
                _POLICY_MEM_CACHE.move_to_end(ckey)
                while len(_POLICY_MEM_CACHE) > _POLICY_MEM_LIMIT:
                    _POLICY_MEM_CACHE.popitem(last=False)
            return {**entry, "sha256": digest}, None, None

    probe: dict[str, Any] = {}
    error = None
    try:
        kind, raw_signals = _policy_format(raw, name, probe)
        signals = [[rule, line] for rule, line in raw_signals]
    except UnicodeError:
        kind, signals = "encoding", []
    except (ValueError, RecursionError, OverflowError, re.error) as exc:
        code = _policy_parse_reason(exc)
        err_line = getattr(exc, "lineno", None)
        kind, signals = "invalid", []
        error = [code, err_line if isinstance(err_line, int) else None]

    extras = {
        k: probe[k] for k in ("records_checked", "rules_checked", "line") if k in probe
    }
    entry: dict[str, Any] = {
        "kind": kind,
        "language": probe.get("language", "unknown"),
        "signals": signals,
        "error": error,
        "extras": extras,
        "xref": probe.get("_xref"),
    }
    with _POLICY_MEM_LOCK:
        _POLICY_MEM_CACHE[ckey] = entry
        _POLICY_MEM_CACHE.move_to_end(ckey)
        while len(_POLICY_MEM_CACHE) > _POLICY_MEM_LIMIT:
            _POLICY_MEM_CACHE.popitem(last=False)
    return {**entry, "sha256": digest}, ckey, entry


def _resolve_relative_path(origin: str, spec: str) -> str | None:
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(origin), spec))
    if joined == ".." or joined.startswith("../") or joined.startswith("/"):
        return None
    return joined


def _policy_exports(
    inspected: list[tuple[dict[str, Any], dict[str, Any] | None]],
) -> tuple[
    dict[str, dict[str, str]],
    dict[str, dict[str, str]],
    dict[str, dict[str, str | None]],
]:
    js_exports: dict[str, dict[str, str]] = {}
    sh_exports: dict[str, dict[str, str]] = {}
    kt_pkg_exports: dict[str, dict[str, str | None]] = {}

    for row, parsed in inspected:
        xref = (parsed or {}).get("xref") or {}
        lang = xref.get("lang")
        exports = xref.get("exports") or {}
        if not exports:
            continue
        if lang == "js":
            js_exports[row["path"]] = exports
        elif lang == "shell":
            sh_exports[row["path"]] = exports
        elif lang == "kotlin":
            pkg = xref.get("package", "")
            bucket = kt_pkg_exports.setdefault(pkg, {})
            for sym, val in exports.items():
                if sym in bucket and bucket[sym] != val:
                    bucket[sym] = None
                else:
                    bucket[sym] = val
    return js_exports, sh_exports, kt_pkg_exports


def _js_policy_value(
    origin: str, xref: dict[str, Any], ref: str, exports: dict[str, dict[str, str]]
) -> str | None:
    if "." in ref:
        namespace, member = ref.split(".", 1)
        spec = (xref.get("ns_imports") or {}).get(namespace)
        if not spec:
            return None
    elif binding := (xref.get("imports") or {}).get(ref):
        spec, member = binding
    else:
        return None
    base = _resolve_relative_path(origin, spec)
    if base:
        for ext in _JS_IMPORT_EXTS:
            target = exports.get(base + ext, {})
            if member in target:
                return target[member]
    return None


def _kotlin_import_value(
    qualified: str, exports: dict[str, dict[str, str | None]]
) -> str | None:
    # Try package.Sym and package.Object.Sym splits.
    parts = qualified.split(".")
    for index in (len(parts) - 1, len(parts) - 2):
        if index < 0:
            continue
        target = exports.get(".".join(parts[:index]), {})
        symbol = ".".join(parts[index:])
        if symbol in target:
            return target[symbol]
    return None


def _kotlin_policy_value(
    xref: dict[str, Any], ref: str, exports: dict[str, dict[str, str | None]]
) -> str | None:
    imports = xref.get("imports") or {}
    local = exports.get(xref.get("package", ""), {})
    resolved = None
    if qualified := imports.get(ref):
        resolved = _kotlin_import_value(qualified, exports)
    elif "." in ref:
        obj, member = ref.split(".", 1)
        if imported := imports.get(obj):
            package, _, name = imported.rpartition(".")
            resolved = exports.get(package, {}).get(f"{name}.{member}")
        else:
            resolved = local.get(ref)
    if resolved is not None:
        return resolved
    for package in xref.get("wildcards") or ():
        value = exports.get(package, {}).get(ref)
        if value is not None:
            return value
    return local.get(ref)


def _shell_policy_values(
    origin: str, xref: dict[str, Any], exports: dict[str, dict[str, str]]
) -> dict[str, str]:
    values: dict[str, str] = {}
    for source in xref.get("sources") or ():
        candidate = _resolve_relative_path(origin, source)
        if candidate and candidate in exports:
            values.update(exports[candidate])
            continue
        path = posixpath.normpath(source)
        if path != ".." and not path.startswith(("../", "/")) and path in exports:
            values.update(exports[path])
    return values


def _merge_policy_signals(parsed: dict[str, Any], extra: list[list[Any]]) -> None:
    if not extra:
        return
    existing = list(parsed["signals"])
    seen = {(r, ln) for r, ln in existing}
    for item in extra:
        pair = (item[0], item[1])
        if pair not in seen:
            seen.add(pair)
            existing.append(item)
    existing.sort(key=lambda item: (item[1] or 0, item[0]))
    parsed["signals"] = existing[:33]


def _resolve_policy_xrefs(
    inspected: list[tuple[dict[str, Any], dict[str, Any] | None]],
) -> None:
    """Resolve bounded 1-hop cross-file immutable boolean constants for JS, Kotlin, and shell."""
    js_exports, sh_exports, kt_pkg_exports = _policy_exports(inspected)
    if not (js_exports or sh_exports or kt_pkg_exports):
        return

    for row, parsed in inspected:
        if not parsed or parsed.get("error"):
            continue
        xref = parsed.get("xref")
        if not xref or not xref.get("pending"):
            continue
        lang = xref.get("lang")
        origin = row["path"]
        extra: list[list[Any]] = []
        sourced = (
            _shell_policy_values(origin, xref, sh_exports)
            if lang == "shell" and sh_exports
            else {}
        )
        if not {"shell": sourced, "js": js_exports, "kotlin": kt_pkg_exports}.get(lang):
            continue
        for line_no, key, ref in xref["pending"]:
            if lang == "js":
                resolved = _js_policy_value(origin, xref, ref, js_exports)
            elif lang == "kotlin":
                resolved = _kotlin_policy_value(xref, ref, kt_pkg_exports)
            else:
                resolved = sourced.get(ref)
            if resolved is not None and (rule := _policy_option(key, resolved)):
                extra.append([rule, line_no])
        _merge_policy_signals(parsed, extra)


def _apply_policy_result(
    row: dict[str, Any], parsed: dict[str, Any], leads: list[dict[str, Any]]
) -> None:
    row["sha256"] = parsed["sha256"]
    row["language"] = parsed["language"]
    for key, val in parsed.get("extras", {}).items():
        row[key] = val
    if err := parsed.get("error"):
        code, err_line = err
        row.update(handling="invalid", reason_code=code, reason=_POLICY_REASONS[code])
        if isinstance(err_line, int):
            row["line"] = err_line
        return
    kind = parsed["kind"]
    signals = parsed["signals"]
    row["handling"] = "invalid" if kind in {"table_shape", "ambiguous"} else kind
    if kind in _POLICY_REASONS:
        row.update(reason_code=kind, reason=_POLICY_REASONS[kind])
    available = min(32, 256 - len(leads))
    if len(signals) > available:
        row["truncated"] = True
        row.setdefault("reason_code", "too_many")
        row.setdefault("reason", _POLICY_REASONS["too_many"])
    for rule, line in signals[:available]:
        leads.append(
            {
                "path": row["path"],
                "status": "lead",
                "code": "POLICY_" + rule.upper(),
                "message": _POLICY_TEXT[rule],
                "sha256": row["sha256"],
                **({"line": line} if line else {}),
            }
        )


def _policy_format(raw, name, row):
    row["sha256"] = hashlib.sha256(raw).hexdigest()
    path = Path(name)
    ext = path.suffix.lower() or path.name.lower()
    language = _POLICY_KINDS.get(ext) or source_language(name, raw)
    row["language"] = language
    if ext == ".plist":
        return "plist", _policy_plist(raw)
    if raw.startswith(_ARCHIVES) or raw[257:262] == b"ustar":
        return "archive", ()
    if ext == ".png":
        from ..appforge_store_media import _png_info

        if not raw.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"):
            raise ValueError("invalid PNG signature or first chunk")
        _png_info(path, raw)
        return "png_container", ()
    for prefix, encoding in (
        (codecs.BOM_UTF32_LE, "utf-32"),
        (codecs.BOM_UTF32_BE, "utf-32"),
        (codecs.BOM_UTF16_LE, "utf-16"),
        (codecs.BOM_UTF16_BE, "utf-16"),
    ):
        if raw.startswith(prefix):
            break
    else:
        if b"\0" in raw or raw.startswith(
            (b"%PDF-", b"\xff\xd8\xff", b"\x89PNG", b"\x7fELF")
        ):
            return "binary", ()
        encoding = "utf-8-sig"
    text = raw.decode(encoding)
    kind, pairs = _named_policy(path.name.lower(), text, language, ext, row)
    controls = _POLICY_CONTROL.search(text)
    signals = (
        [("direction", 1 + text.count("\n", 0, controls.start()))] if controls else []
    )
    return _bounded_signals(pairs, signals, row, kind)


def _named_policy(name, text, language, ext, row):
    if ext == ".jsonl":
        return "json", _json_lines_policy(text, row)
    if name == "requirements.txt" or (
        name.startswith("requirements-") and ext == ".txt"
    ):
        return _requirements_policy(text, row)
    if name == "cargo.lock":
        return lb._cargo_lock_policy(text, row, _toml_parser, _policy_mapping)
    if name == "composer.lock":
        return lb._composer_lock_policy(text, row, _parse_policy_json, _policy_mapping)
    if matched := _text_format_policy(
        name,
        text,
        ext,
        row,
        (
            _policy_yaml,
            _markdown_policy,
            _html_policy,
            _policy_xml,
            _DOCUMENT_CREDENTIAL,
        ),
    ):
        return matched
    if ext == ".txt" and len(text) <= 65536:
        if matched := _structured_text_policy(text, row):
            return matched
    return _policy_checks(text, language, ext, row)


def _structured_text_policy(text, row):
    """Recognize Python modules and titled prose only after named formats decline."""
    if re.search(r"^(?:from |import )", text, re.M) and re.search(
        r"^(?:async )?def ", text, re.M
    ):
        return _python_text_policy(text, row)

    lines = text.splitlines()
    if (
        len(lines) < 3
        or lines[1].strip()
        or not re.fullmatch(r"[^\W\d_][\w -]{0,79}", lines[0])
    ):
        return None
    body = [line.strip() for line in lines[2:] if line.strip()]
    if not body or not body[-1].endswith((".", "!", "?")):
        return None
    if not all(
        line[0].isalpha() and re.fullmatch(r"[\w ,.!?;:'’() -]+", line) for line in body
    ):
        return None
    row["rules_checked"] = len(body) + 1
    return "titled_prose", _markdown_policy(text)


def _python_text_policy(text, row):
    try:
        module = ast.parse(text)
        # The parser accepts some invalid scopes, including a module-level return.
        compile(module, "<policy text>", "exec", dont_inherit=True)
    except SyntaxError as exc:
        error = ValueError("invalid Python source")
        error.lineno = exc.lineno
        raise error from None
    if not any(isinstance(node, (ast.Import, ast.ImportFrom)) for node in module.body):
        return None
    if not any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        for node in module.body
    ):
        return None
    row["rules_checked"] = len(module.body)
    return "python_source_text", _markdown_policy(text)


def _policy_parse_reason(exc):
    if isinstance(exc, (RecursionError, OverflowError)):
        return "complex"
    return {
        "policy symbols": "symbols",
        "table shape": "table_shape",
        "duplicate setting": "ambiguous",
        "ambiguous YAML key": "ambiguous",
        "unsupported XML declaration": "doctype",
    }.get(str(exc), "syntax")


def _python_file_reasons(inputs, static):
    audit = static.get("python_ast_security", static)
    bindings = {
        row.get("path"): row.get("sha256")
        for row in audit.get("sources", [])
        if isinstance(row, dict)
    }
    codes = {
        "QUALITY_SYNTAX_ERROR": "python_syntax",
        "SECURITY_SOURCE_TOO_LARGE": "python_size",
        "SECURITY_SOURCE_UNREADABLE": "python_read",
    }
    errors = {
        row["path"]: codes[row["code"]]
        for row in audit.get("findings", [])
        if row.get("code") in codes and row.get("path")
    }
    coverage = audit.get("audit_coverage", {})
    stopped = coverage.get("files_attempted") == 0 and (
        coverage.get("files_discovered") or 0
    ) > (coverage.get("limit") or 0)
    _apply_python_coverage(
        inputs, bindings, errors, "python_limit" if stopped else "python_scope"
    )


def _apply_python_coverage(inputs, bindings, errors, fallback):
    for entry in inputs:
        path = entry["path"]
        if not path.lower().endswith(".py") or entry.get("reason_code"):
            continue
        if digest := bindings.get(path):
            entry["sha256"] = digest
        entry["reason_code"] = errors.get(path) or (
            "python_lane" if digest else fallback
        )


_TOOL_CACHES = tuple(
    ".forge/qa-cache .mypy_cache .ruff_cache .pytest_cache .hypothesis .tox .nox htmlcov .gradle".split()
)
_UNCHECKED_HANDLING = frozenset({"excluded", "python_lane"})
_OPAQUE_SUFFIXES = tuple(
    ".png .jpg .jpeg .gif .webp .ico .pdf .mp4 .mp3 .wav .mov .webm .zip .gz .tar .tgz .7z .rar .jar .whl .vsix .db .sqlite .woff .woff2 .ttf .otf .pyc .so .dll .exe .class".split()
)


def _tracked_names(root):
    """Names in this repository's own Git index, or None when Git cannot tell."""
    # A staged snapshot has no index of its own.
    if not os.path.lexists(root / ".git"):
        return None
    try:
        return {name.casefold() for name in git_inventory_names(root, True)}
    except (OSError, ValueError):
        return None


def _is_tracked(name, tracked):
    """Git lists a submodule as one name, so a listed parent also counts."""
    low = name.casefold()
    if low in tracked:
        return True
    idx = low.rfind("/")
    while idx > 0:
        if low[:idx] in tracked:
            return True
        idx = low.rfind("/", 0, idx)
    return False


def _exclude_tool_caches(inputs, tracked):
    """Leave a root cache out only when Git confirms that it tracks nothing there."""
    if tracked is None:
        return

    def inside(folder, name):
        return name.startswith(folder + "/")

    # Git lists a submodule as one name, so a listed parent also counts as tracked.
    unused = [
        folder
        for folder in _TOOL_CACHES
        if not any(inside(folder, n) or inside(n, folder + "/") for n in tracked)
    ]
    for row in inputs:
        if any(inside(folder, row["path"]) for folder in unused):
            row.setdefault("reason_code", "tool_cache")


def _policy_skip(row, remaining, byte_limit):
    if row.get("reason_code"):
        return row["reason_code"]
    if row["path"].lower().endswith(".py"):
        return "python_lane"
    if row["bytes"] > _POLICY_MAX:
        return "oversize"
    if remaining <= 0:
        return "budget"
    if row["bytes"] > byte_limit:
        return "byte_budget"
    return None


def check_file_policy(
    root: Path,
    inputs: list[dict],
    limit: int,
    *,
    static=None,
    records_required=False,
    disable_rule=None,
    polyglot_only=False,
) -> dict:
    """Describe precisely the captured file policy, never native-worker credit."""
    tracked = None
    if static is not None:
        inputs = [dict(row) for row in inputs]
        _python_file_reasons(inputs, static)
        tracked = _tracked_names(root)
        _exclude_tool_caches(inputs, tracked)
    return _policy_rows(
        root,
        inputs,
        limit,
        _POLICY_TOTAL,
        [],
        [],
        records_required=records_required,
        tracked=tracked,
        disable_rule=disable_rule,
        polyglot_only=polyglot_only,
    )


def _policy_batch(inputs, remaining, byte_limit, files, tracked):
    # Keep the same file and byte ceilings. Generated reports must not starve
    # source checks merely because their directory sorts before the code. Tracked
    # files go before untracked ones of the same kind, small before bulky, and
    # binary files wait until the text has been checked.
    ordered = sorted(
        inputs,
        key=lambda r: (
            tracked is not None and not _is_tracked(r["path"], tracked),
            r["path"].lower().endswith(_OPAQUE_SUFFIXES),
            not polyglot_language(r["path"]),
            r.get("bytes", 0),
            r["path"],
        ),
    )
    to_inspect: list[dict[str, Any]] = []
    for src in ordered:
        row = dict(src)
        files.append(row)
        if reason := _policy_skip(row, remaining, byte_limit):
            handling = "excluded" if reason == "tool_cache" else reason
            row.update(
                handling=handling, reason=_POLICY_REASONS[reason], reason_code=reason
            )
            continue
        remaining -= 1
        byte_limit -= row["bytes"]
        to_inspect.append(row)
    return to_inspect


def _mutation_ruleset(root, lane, configs, disable_rule):
    if lane.get("engine") != "gitleaks" or lane.get("family") != "secrets":
        return None
    mutations = lane.get("mutation_config_sha256")
    if not isinstance(mutations, dict) or "private-key" not in mutations:
        return None
    source = configs.get(lane.get("ruleset_sha256"))
    if not source:
        return None
    raw = _policy_bytes(root, source["path"], source["bytes"])
    if not isinstance(raw, bytes) or sha256_hex(raw) != lane["ruleset_sha256"]:
        return None
    if sha256_hex(disable_rule(raw, "private-key")) != mutations["private-key"]:
        return None
    del mutations["private-key"]
    return lane["ruleset_sha256"]


def _verify_rule_digest(root, row, parsed, configs, disable_rule):
    """Recompute from both current files outside the single-file cache."""
    raw = _policy_bytes(root, row["path"], row["bytes"])
    if not isinstance(raw, bytes) or sha256_hex(raw) != parsed["sha256"]:
        return parsed
    if b"\x00" in raw:
        return parsed
    try:
        data = _parse_policy_json(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        return parsed
    if not isinstance(data, dict) or data.get("schema") != "factory.deep-execution.v2":
        return parsed
    lanes = data.get("lanes")
    if not isinstance(lanes, list) or len(lanes) > 64:
        return parsed
    try:
        for lane in lanes:
            if isinstance(lane, dict) and (
                verified := _mutation_ruleset(root, lane, configs, disable_rule)
            ):
                rules = chain(_policy_mapping(data), _json_records(data, {}))
                remaining = list(islice(rules, 33))
                row["verified_rule_config_sha256"] = verified
                return {**parsed, "signals": remaining}
    except (
        ValueError,
        TypeError,
        RecursionError,
        _runtime_audit_common.RuntimeAuditError,
    ):
        pass
    return parsed


def _resolve_digest_records(root, inspected, disable_rule):
    configs = {p["sha256"]: r for r, p in inspected if p and p.get("kind") == "toml"}
    if not configs:
        return
    for i, (row, parsed) in enumerate(inspected):
        signals = parsed.get("signals") if parsed and parsed["kind"] == "json" else None
        if not signals or len(signals) > 32 or not row["path"].endswith(".json"):
            continue
        if all(rule == "sensitive_field" for rule, _ in signals):
            checked = _verify_rule_digest(root, row, parsed, configs, disable_rule)
            inspected[i] = (row, checked)


def _policy_rows(
    root,
    inputs,
    remaining,
    byte_limit,
    files,
    leads,
    *,
    records_required=False,
    tracked=None,
    disable_rule=None,
    polyglot_only=False,
):
    to_inspect = _policy_batch(inputs, remaining, byte_limit, files, tracked)
    if polyglot_only:
        # Allocate the normal budget first. A preview cannot widen the scan scope.
        def candidate(row):
            return polyglot_language(row["path"]) or not Path(row["path"]).suffix

        files[:] = filter(candidate, files)
        to_inspect = list(filter(candidate, to_inspect))

    cache_path = _policy_cache_path(root) if to_inspect else None
    results = _read_policy_batch(
        root, to_inspect, _load_policy_disk_cache(cache_path, root)
    )
    disk_updates: dict[str, dict[str, Any]] = {}
    inspected = []
    for row, parsed, ckey, entry in results:
        if ckey is not None and entry is not None:
            disk_updates[ckey] = entry
        if "handling" in parsed and "sha256" not in parsed:
            row.update(parsed)
            inspected.append((row, None))
        else:
            inspected.append((row, parsed))

    _resolve_policy_xrefs(inspected)
    if disable_rule:
        _resolve_digest_records(root, inspected, disable_rule)
    for row, parsed in inspected:
        if parsed is not None:
            _apply_policy_result(row, parsed, leads)
        if (
            records_required
            and not row.get("records_checked")
            and not row.get("reason_code")
        ):
            row.update(reason_code="no_records", reason=_POLICY_REASONS["no_records"])
    _save_policy_disk_cache(cache_path, disk_updates, root)
    return policy_receipt(sorted(files, key=lambda r: r["path"]), leads)


def _read_policy_batch(root, to_inspect, disk_cache):
    def read_chunk(chunk: list[dict[str, Any]]):
        out = []
        for row in chunk:
            raw = _policy_bytes(root, row["path"], row["bytes"])
            if isinstance(raw, dict):
                out.append((row, raw, None, None))
            else:
                parsed, ckey, entry = _policy_format_cached(
                    raw, row["path"], disk_cache
                )
                out.append((row, parsed, ckey, entry))
        return out

    if len(to_inspect) >= 16:
        workers = max(2, min(12, os.cpu_count() or 4, (len(to_inspect) + 7) // 8))
        chunk_size = max(8, min(32, (len(to_inspect) + workers - 1) // workers))
        chunks = [
            to_inspect[i : i + chunk_size]
            for i in range(0, len(to_inspect), chunk_size)
        ]
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = [item for batch in pool.map(read_chunk, chunks) for item in batch]
    else:
        results = read_chunk(to_inspect)

    return results


def policy_receipt(files, leads):
    """Bind the policy ledger including every omission. No authority is inherited."""

    counts = dict(Counter(r["handling"] for r in files))
    gaps = sum(
        "reason" in r and r["handling"] not in _UNCHECKED_HANDLING for r in files
    )
    caches = {
        folder: _POLICY_REASONS["tool_cache"]
        for folder in _TOOL_CACHES
        for r in files
        if r.get("reason_code") == "tool_cache" and r["path"].startswith(folder + "/")
    }
    data = {
        "schema": "factory.file-policy.v1",
        "scope_exclusions": {
            ".factory": _POLICY_REASONS["reserved"],
            ".git": "Repository internals are outside working file scope.",
            **caches,
        },
        "limits": {
            "bytes_per_file": _POLICY_MAX,
            "total_bytes": _POLICY_TOTAL,
            "leads_per_file": 32,
            "total_leads": 256,
        },
        "total": len(files),
        "files": files,
        "counts": counts,
        "gaps": gaps,
        "leads": leads,
        "independent_review": False,
        "state": "INCOMPLETE" if gaps else "REVIEW" if leads else "OBSERVED",
    }
    return {**data, "digest": compat_sha(data)}


def index_policy(root, policy, packets, omitted, limit):
    """Account for Git entries that cannot be materialized into the snapshot."""
    rows = [r for r in policy["files"] if not r.get("directory")]
    known = {r["path"] for r in rows}
    missing = [
        {"path": entry["path"], "bytes": (root / entry["path"]).stat().st_size}
        for entry in packets
        if entry["path"] not in known
    ]
    if not omitted and not missing and len(rows) == len(policy["files"]):
        return policy
    consumed = [r for r in rows if "sha256" in r and r["handling"] != "python_lane"]
    available = _POLICY_TOTAL - sum(r["bytes"] for r in consumed)
    return _policy_rows(
        root,
        omitted + missing,
        limit - len(consumed),
        available,
        rows,
        list(policy["leads"]),
    )
