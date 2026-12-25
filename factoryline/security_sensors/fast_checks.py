"""Local, bounded policy and integrity checks plus optional advisory sensors.

The file policy and staged integrity ledger are covered by the scan receipt.
Separate fast_checks pattern and dependency leads remain advisory and
outside run_receipt_sha256.

Network: the dependency check sends package ecosystem, name and version to
api.osv.dev only when the lookup is explicitly requested and a manifest exists.
"""

from __future__ import annotations

from collections import Counter, OrderedDict
from concurrent.futures import ThreadPoolExecutor
from functools import cache, lru_cache, partial
from html.parser import HTMLParser
from io import StringIO
from itertools import chain, islice
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import RLock
from xml.parsers import expat
import base64
import codecs
import csv
import hashlib
import json
import os
import plistlib
import posixpath
import re
import stat
import time
from typing import Any

from .. import runtime_audit_common as _runtime_audit_common
from ..protocol import POLYGLOT_SUFFIXES, polyglot_language
from ..runtime_audit_process import git_inventory_names, source_language
from ..worker_budget import optimal_worker_count, ordered_work
from . import library_breaches as lb, staged_source_problem
from .core import (
    EXT_LANG,
    _disk_cache_file_lock,
    iter_source_files,
    scan_tree,
    _workflow_structure,
)
from .. import canonical_sha
from .. import compat_sha
from .. import read_bounded, sha256_hex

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
        return list(
            yaml.compose_all(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        )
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
    checked = 0
    for name in paths:
        suffix = Path(name).suffix.lower()
        kind = _text_kind(name)
        if kind in {None, "source"} and suffix != ".py":
            unsupported.add(suffix or "(no extension)")
        if not kind:
            continue
        row = coverage[kind]
        row["matched"] += 1
        if reason := _staged_limit(kind, checked, limit, toml):
            omitted.append(
                {"path": name, "reason_code": reason, "reason": _POLICY_REASONS[reason]}
            )
            continue
        checked += 1
        row["checked"] += 1
        scheduled.append((name, kind))

    def inspect_one(item: tuple[str, str]) -> tuple[str, str, tuple[int, str] | None]:
        name, kind = item
        return (
            name,
            kind,
            _staged_text_problem((root / name).read_bytes(), kind, toml, name),
        )

    workers = (
        optimal_worker_count(
            "io_bound", items=len(scheduled), env_var="FACTORY_SCAN_WORKERS", cap=12
        )
        if len(scheduled) >= 16
        else 1
    )
    results = (
        ordered_work(inspect_one, scheduled, workers)
        if workers > 1
        else map(inspect_one, scheduled)
    )
    for name, kind, problem in results:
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


def _sensor_section(root: Path, captured=None) -> tuple[dict, list[dict]]:
    unreadable = []
    if captured is None:
        files = list(
            islice(iter_source_files(root, omitted=unreadable), MAX_SENSOR_FILES + 1)
        )
    else:
        files = [name for name in captured if Path(name).suffix.lower() in EXT_LANG]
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

    files = [name for name in sources if Path(name).suffix.lower() in EXT_LANG]
    missed = sum(Path(name).suffix.lower() in EXT_LANG for name in excluded)
    if not files and not missed:
        return {}
    try:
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


# Launch Check: plain-English blockers that generated apps often ship with.
_LAUNCH_SKIP = frozenset(
    "node_modules .git dist build vendor .venv __pycache__ .factory".split()
)
_LAUNCH_MAX_BYTES = 1_048_576
_ENV_TEMPLATES = (".example", ".sample", ".template", ".dist")
_CLIENT_SUFFIXES = frozenset(
    {ext for ext, lang in EXT_LANG.items() if lang == "ts_js"}
    | {".vue", ".svelte", ".astro"}
)
_PUBLIC_PREFIX = (
    r"(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)"
)
_PUBLIC_NAME = re.compile(rf"^{_PUBLIC_PREFIX}\w+$")
_SECRET_NAME = re.compile(
    rf"^{_PUBLIC_PREFIX}\w*?(?:SERVICE_ROLE|SECRET|PRIVATE_KEY|PASSWORD)\w*$"
)
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*?)\s*$")
_CLIENT_PUBLIC_HINT = re.compile(
    r"(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)"
)
_CLIENT_ENV = re.compile(
    rf"(?:process\.env|import\.meta\.env)(?:\??\.|\??\[\s*['\"])((?:{_PUBLIC_PREFIX[1:-1]})\w+)"
)
_CLIENT_DESTRUCTURE = re.compile(
    r"\{([^{}]*)\}\s*=\s*(?:process\.env|import\.meta\.env)\b",
    re.S,
)
_CLIENT_DESTRUCTURE_KEY = re.compile(
    rf"(?:^|[,{{])\s*((?:{_PUBLIC_PREFIX[1:-1]})\w+)\b"
)
_CLIENT_CODE_TOKEN = re.compile(
    r"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)"
    r"|(?P<env>(?:process\.env|import\.meta\.env)\s*(?:\?\.)?\s*\[\s*['\"][^'\"\n]+['\"]\s*\])"
    r"|'(?:\\.|[^'\\\n])*(?:'|\Z)|\"(?:\\.|[^\"\\\n])*(?:\"|\Z)|\x60(?:\\[\s\S]|[^\x60\\])*(?:\x60|\Z)"
)
_JWT = re.compile(r"eyJ[\w-]+\.([\w-]+)\.[\w-]*")
_STRIPE_SECRET = re.compile(r"\b(?:sk|rk)_(?:live|test)_\w{8,}")
_SQL_NAME = r'(?:"[^"]+"|\w+)(?:\s*\.\s*(?:"[^"]+"|\w+))?'
_SQL_COMMENT = re.compile(r"--[^\n]*|/\*.*?\*/", re.S)
_SQL_TABLE = re.compile(
    rf"\b(?:(create)\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?({_SQL_NAME})"
    rf"|(drop)\s+table\s+(?:if\s+exists\s+)?({_SQL_NAME})"
    rf"|alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({_SQL_NAME})\s+"
    r"(enable|disable)\s+row\s+level\s+security)",
    re.I,
)


def _launch_row(rule, rel, line, message, severity="error", **extra) -> dict:
    cwe = {"LAUNCH-RLS-001": "862", "LAUNCH-KEY-002": "200"}.get(rule, "538")
    return {
        "source": "launch",
        "rule_id": rule,
        "severity": severity,
        "path": rel,
        "line": line,
        "message": message,
        "cwe": cwe,
        **extra,
    }


def _private_env_name(name: str) -> bool:
    return not name.endswith(_ENV_TEMPLATES) and bool(
        re.fullmatch(r"\.env(?:\.[A-Za-z0-9_-]+)*", name)
    )


def _launch_kind(rel: str) -> str | None:
    name = rel.rsplit("/", 1)[-1]
    suffix = os.path.splitext(name)[1].lower()
    if suffix == ".sql":
        return "sql"
    if name.startswith(".env"):
        return "env"
    return "client" if suffix in _CLIENT_SUFFIXES else None


def _launch_text(path: Path, limit: int = _LAUNCH_MAX_BYTES) -> str | None:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        with path.open("rb") as stream:
            data = read_bounded(stream, limit)
        return data.decode("utf-8-sig") if len(data) <= limit else None
    except (OSError, UnicodeError):
        return None


def _launch_paths(root, skip, errors, *, hidden=True):
    """Prune before descending and account for directories we could not inspect."""
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    root_str = os.fspath(root)
    root_prefix = root_str.rstrip("\\/") + os.sep

    def descend(folder_str: str, name: str) -> bool:
        if name in skip or (not hidden and name.startswith(".")):
            return False
        try:
            info = os.lstat(os.path.join(folder_str, name))
            if stat.S_ISDIR(info.st_mode) and not (
                getattr(info, "st_file_attributes", 0) & reparse_flag
            ):
                return True
        except OSError:
            pass
        errors.append(None)
        return False

    for current, dirs, files in os.walk(root, onerror=errors.append):
        cur_str = os.fspath(current)
        dirs[:] = sorted(d for d in dirs if descend(cur_str, d))
        if cur_str == root_str:
            prefix = ""
        elif cur_str.startswith(root_prefix):
            prefix = cur_str[len(root_prefix) :].replace("\\", "/") + "/"
        else:
            rel = Path(cur_str).relative_to(root).as_posix()
            prefix = "" if rel == "." else rel + "/"
        for name in sorted(files):
            yield prefix + name


def _launch_inputs(root: Path, names) -> tuple[dict, int, bool]:
    errors = []
    if names is None:
        names = _launch_paths(root, _LAUNCH_SKIP, errors, hidden=False)
    relevant = sorted((n, kind) for n in names if (kind := _launch_kind(n)) is not None)
    files: dict[str, list[tuple[str, str]]] = {"sql": [], "env": [], "client": []}
    omitted = len(errors) + max(0, len(relevant) - MAX_SENSOR_FILES)
    batch = relevant[:MAX_SENSOR_FILES]
    if len(batch) >= 16:
        workers = optimal_worker_count(
            "io_bound", items=len(batch), env_var="FACTORY_SCAN_WORKERS", cap=12
        )
        loaded = ordered_work(
            lambda item: (item[0], item[1], _launch_text(root / item[0])),
            batch,
            workers,
        )
    else:
        loaded = ((rel, kind, _launch_text(root / rel)) for rel, kind in batch)
    for rel, kind, text in loaded:
        if text is None:
            omitted += 1
        else:
            files[kind].append((rel, text))
    manifest = _launch_text(root / "package.json")
    if manifest is None and (root / "package.json").exists():
        omitted += 1
    supabase = '"@supabase/' in (manifest or "") or any(
        f"/{rel}".find("/supabase/") >= 0 for rel, _ in relevant
    )
    return files, omitted, supabase


def _sql_table(name: str) -> str:
    parts = [part.strip() for part in name.split(".")]
    parts = [p[1:-1] if p.startswith('"') else p.lower() for p in parts]
    return ".".join(parts if len(parts) == 2 else ["public", *parts])


def _creates_table(text: str) -> bool:
    clean = _SQL_COMMENT.sub("", text)
    return any(match[1] for match in _SQL_TABLE.finditer(clean))


def _rls_rows(sql_files: list[tuple[str, str]]) -> tuple[list[dict], int]:
    """Track each public table across migrations in path order."""
    tables: dict[str, list] = {}
    created: set[str] = set()
    migrations = [f for f in sql_files if "supabase/migrations/" in f"/{f[0]}"]
    others = [f for f in sql_files if f not in migrations]
    # Migrations that create tables are the history; alter-only ones are later steps.
    history = any(_creates_table(text) for _rel, text in migrations)
    for rel, text in migrations if history else others + migrations:
        clean = _SQL_COMMENT.sub(lambda m: "\n" * m[0].count("\n"), text)
        line, position = 1, 0
        for match in _SQL_TABLE.finditer(clean):
            line += clean.count("\n", position, match.start())
            position = match.start()
            if match[1]:
                name = _sql_table(match[2])
                created.add(name)
                tables[name] = [rel, line, False]
            elif match[3]:
                tables.pop(_sql_table(match[4]), None)
            elif (name := _sql_table(match[5])) in tables:
                tables[name][2] = match[6].lower() == "enable"
    rows = [
        _launch_row(
            "LAUNCH-RLS-001",
            rel,
            line,
            f"Anyone with your app's public key can read and change the {name} "
            "table, because row level security is never turned on for it. Add "
            f"`alter table {name} enable row level security;` and policies that "
            "say who may read and write it.",
            table=name,
        )
        for name, (rel, line, enabled) in tables.items()
        if not enabled and name.startswith("public.")
    ]
    return rows, sum(name.startswith("public.") for name in created)


def _service_role(value: str) -> bool:
    for match in _JWT.finditer(value):
        payload = match[1] + "=" * (-len(match[1]) % 4)
        try:
            data = json.loads(base64.urlsafe_b64decode(payload))
        except ValueError:
            continue
        if isinstance(data, dict) and data.get("role") == "service_role":
            return True
    return False


def _exposed_secret(name: str, value: str) -> str | None:
    if not _PUBLIC_NAME.match(name):
        return None
    if _STRIPE_SECRET.search(value):
        return "a Stripe secret key"
    if _service_role(value):
        return "a Supabase service-role key"
    return "a secret" if _SECRET_NAME.match(name) else None


def _key_message(name: str, kind: str, reader: str) -> str:
    prefix = _PUBLIC_NAME.match(name)[1]
    return (
        f"{reader} {name}, which holds {kind}, but the {prefix} prefix builds it "
        "into the browser bundle, so every visitor can read it. Use a server-only "
        "variable instead and rotate the key."
    )


def _env_warning(rel: str, name: str, staged: bool) -> str:
    base = rel.rsplit("/", 1)[-1]
    if staged:
        return (
            f"{rel} holds server keys such as {name} and is staged for commit, so "
            f"they would be pushed to GitHub. Run `git rm --cached {rel}`, add "
            f"{base} to .gitignore and rotate any key that was already pushed."
        )
    return (
        f"{rel} holds server keys such as {name}, but .gitignore does not cover "
        f"it, so they would be pushed to GitHub. Add {base} to .gitignore and "
        "rotate any key that was already pushed."
    )


def _env_rows(
    rel: str, text: str, ignored, staged: bool = False, tracked: bool = False
) -> list[dict]:
    rows, server_line, server_name = [], 0, ""
    for number, line in enumerate(text.splitlines(), 1):
        match = None if line.lstrip().startswith("#") else _ENV_LINE.match(line)
        if not match:
            continue
        name, value = match[1], match[2].strip("'\"")
        if kind := _exposed_secret(name, value):
            message = _key_message(name, kind, "This file sets")
            rows.append(_launch_row("LAUNCH-KEY-002", rel, number, message))
        elif value and not server_line and not _PUBLIC_NAME.match(name):
            server_line, server_name = number, name
    if server_line and not rel.endswith(_ENV_TEMPLATES):
        rows.extend(
            _env_exposure(rel, server_line, server_name, ignored, staged, tracked)
        )
    return rows


def _mask_client_code(text: str) -> str:
    """Strip comments and non-index string literals while preserving line numbers."""

    def replace(match: re.Match[str]) -> str:
        if match["env"]:
            return match["env"]
        raw = match.group(0)
        newlines = raw.count("\n")
        return "\n" * newlines if newlines else " "

    return _CLIENT_CODE_TOKEN.sub(replace, text)


def _client_rows(rel: str, text: str) -> list[dict]:
    if (
        "process.env" not in text and "import.meta.env" not in text
    ) or not _CLIENT_PUBLIC_HINT.search(text):
        return []
    masked = _mask_client_code(text)
    if (
        "process.env" not in masked and "import.meta.env" not in masked
    ) or not _CLIENT_PUBLIC_HINT.search(masked):
        return []
    hits: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()
    for match in _CLIENT_ENV.finditer(masked):
        name = match[1]
        if _SECRET_NAME.match(name):
            line = masked.count("\n", 0, match.start()) + 1
            key = (line, name)
            if key not in seen:
                seen.add(key)
                hits.append(key)
    for block in _CLIENT_DESTRUCTURE.finditer(masked):
        body = block[1]
        base_pos = block.start(1)
        for item in _CLIENT_DESTRUCTURE_KEY.finditer(body):
            name = item[1]
            if _SECRET_NAME.match(name):
                line = masked.count("\n", 0, base_pos + item.start(1)) + 1
                key = (line, name)
                if key not in seen:
                    seen.add(key)
                    hits.append(key)
    hits.sort()
    return [
        _launch_row(
            "LAUNCH-KEY-002",
            rel,
            number,
            _key_message(name, "a secret", "Browser code reads"),
        )
        for number, name in hits
    ]


def _glob_char(pattern: str, i: int) -> tuple[str, int]:
    char = pattern[i]
    if char in "*?":
        return ("[^/]*" if char == "*" else "[^/]"), i + 1
    if char == "\\" and i + 1 < len(pattern):
        return re.escape(pattern[i + 1]), i + 2
    end = pattern.find("]", i + 2)
    if char == "[" and end > 0:
        body = pattern[i + 1 : end].replace("\\", "\\\\").replace("[", "\\[")
        return "[" + ("^" + body[1:] if body[0] in "!^" else body) + "]", end + 1
    return re.escape(char), i + 1


def _glob_regex(pattern: str) -> re.Pattern:
    """Git wildmatch: * and ? stop at /, **/ spans zero or more folders."""
    out, i = [], 0
    while i < len(pattern):
        whole = i == 0 or pattern[i - 1] == "/"
        if whole and pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif whole and pattern[i:] == "**":
            out.append(".*")
            i += 2
        else:
            part, i = _glob_char(pattern, i)
            out.append(part)
    return re.compile("".join(out))


def _ignore_rule(line: str):
    line = line.rstrip()
    if not line or line.startswith("#"):
        return None
    negate = line.startswith("!")
    pattern = line[negate:]
    directory = pattern.endswith("/")
    pattern = pattern.rstrip("/")
    return negate, "/" in pattern, directory, _glob_regex(pattern.lstrip("/"))


def _ignore_state(path: str, is_dir: bool, layers) -> bool | None:
    """Last matching rule wins; deeper .gitignore files come later."""
    state = None
    for base, rules in layers:
        if base and not path.startswith(base + "/"):
            continue
        rel = path[len(base) + 1 :] if base else path
        for negate, anchored, directory, regex in rules:
            if (is_dir or not directory) and regex.fullmatch(
                rel if anchored else rel.rsplit("/", 1)[-1]
            ):
                state = not negate
    return state


def _launch_env_finding(rel: str, *, tracked: bool = False) -> dict:
    if tracked:
        return dict(
            id="tracked_env",
            category="secrets",
            blocker=True,
            severity_label="Must fix before launch",
            title=f"Secret file '{rel}' is tracked by Git",
            consequence="Ignore rules do not remove files from the Git index.",
            where=rel,
            fix_label="Untrack the file and rotate any exposed keys",
            fix_preview="Use git rm --cached to keep the local file. Keep its path ignored.",
            undoable=False,
        )
    return dict(
        id="unignored_env",
        category="secrets",
        blocker=True,
        severity_label="Must fix before launch",
        title=f"Secret file '{rel}' is not protected by .gitignore",
        consequence="Pushing to GitHub will expose your private keys.",
        where=rel,
        fix_label="Add .env files to .gitignore",
        fix_preview=f"{Path(rel).name}\n",
        undoable=True,
    )


def _env_exposure(rel, line, name, ignored, staged, tracked):
    covered = not staged and ignored(rel)
    if covered and not tracked:
        return []
    message = (
        f"{rel} is tracked by Git. Ignore rules cannot remove it from the index. "
        "Untrack the file, keep it ignored and rotate any exposed keys."
        if tracked
        else _env_warning(rel, name, staged)
    )
    return [
        _launch_row(
            "LAUNCH-ENV-003",
            rel,
            line,
            message,
            "warning",
            tracked=tracked,
            already_ignored=covered,
        )
    ]


def _ignore_rules(text):
    if text is None:
        raise ValueError("unreadable ignore rules")
    return filter(None, map(_ignore_rule, text.splitlines()))


def _gitignored(root: Path, *, captured=None) -> tuple[Any, set[str], Any]:
    """Git's ignore check for one path, with nested .gitignore files."""
    rules_by_folder: dict[str, list] = {}
    unreadable: set[str] = set()

    def rules(folder: str) -> list:
        if folder not in rules_by_folder:
            path = root / folder / ".gitignore"
            if captured is not None:
                text = captured.get(path.relative_to(root).as_posix(), "")
            else:
                text = _launch_text(path) if path.exists() else ""
            try:
                rules_by_folder[folder] = list(_ignore_rules(text))
            except (ValueError, re.error):
                unreadable.add(f"{folder}/.gitignore".lstrip("/"))
                rules_by_folder[folder] = []
        return rules_by_folder[folder]

    def ignored(rel: str) -> bool:
        parts = rel.split("/")
        folders = ["/".join(parts[:end]) for end in range(len(parts))]
        layers = [(folder, rules(folder)) for folder in folders]
        if any(_ignore_state(folder, True, layers) for folder in folders[1:]):
            return True
        return bool(_ignore_state(rel, False, layers))

    @cache
    def index():
        if not any(os.path.lexists(p / ".git") for p in (root, *root.parents)):
            return set()
        try:
            return git_inventory_names(root, True, pathspecs=(".env*", "*/.env*"))
        except (ValueError, OSError):
            unreadable.add(".git/index")
            return set()

    return ignored, unreadable, lambda rel: rel in index()


def _launch_section(root: Path, names=None) -> tuple[dict, list[dict]]:
    """Open Supabase tables, browser-exposed secrets and unignored env files."""
    files, omitted, supabase = _launch_inputs(root, names)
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


def format_dependency_checks(dependencies: dict) -> str:
    state = dependencies.get("state")
    if state in ("OK", "PARTIAL"):
        return (
            f"deps     : {dependencies['checked_count']} packages from {len(dependencies['manifests'])} manifest(s): "
            f"{dependencies['breach_count']} with known advisories, {dependencies['unknown_count']} unknown, "
            f"{dependencies['unpinned_count']} unpinned"
            + (" (OSV unreachable for some)" if dependencies["unknown_count"] else "")
            + (
                " (manifest coverage incomplete)"
                if len(dependencies.get("manifest_sha256", dependencies["manifests"]))
                != len(dependencies["manifests"])
                else ""
            )
        )
    if state == "NO_MANIFESTS":
        return "deps     : no requirements or lockfiles found"
    if state == "ERROR":
        return f"deps     : check failed ({dependencies.get('message', '')})"
    return ""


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
    return lines


def launch_headline(fc: dict | None) -> str | None:
    """The scan headline when Launch Check found blockers other lanes do not judge."""
    launch = (fc or {}).get("launch") or {}
    count = launch.get("finding_count", 0)
    partial = launch.get("state") in {"INCOMPLETE", "ERROR"}
    if not count:
        return (
            "Launch Check incomplete. See coverage limits below." if partial else None
        )
    suffix = " Launch Check incomplete." if partial else ""
    return f"{count} problem{'s' if count != 1 else ''} to fix before you launch your app; see launch below.{suffix}"


def _launch_summary(launch: dict, rows: list[dict]) -> list[str]:
    state = launch.get("state")
    if state == "ERROR":
        return [f"launch   : could not run ({launch.get('message', 'error')})."]
    if state not in {"OK", "INCOMPLETE"}:
        return []
    count = sum(row["source"] == "launch" for row in rows)
    text = (
        f"{count} problem{'s' if count != 1 else ''} to fix before you launch your app."
        if count
        else "no open Supabase tables or browser-exposed keys found."
    )
    lines = [f"launch   : {text}"]
    if state == "INCOMPLETE":
        lines.append(
            f"launch   : {launch['omitted_count']} file(s) or folders skipped "
            "(size or count limit, linked path, or unreadable input)."
        )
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
    if fc.get("findings"):
        lines.append("fast     : advisory only; does not change the exit code.")
    return lines


# An offline configuration policy pass. No project modules, plugins or build scripts run.
_POLICY_MAX = 1_048_576
_POLICY_TOTAL = 32 * _POLICY_MAX
_POLICY_RULES = {
    "rejectunauthorized": False,
    "verifyssl": False,
    "sslverify": False,
    "strictssl": False,
    "curloptsslverifypeer": False,
    "checkcertificaterevocationlist": False,
    "insecureskipverify": True,
    "dangeracceptinvalidcerts": True,
    "skipsslverification": True,
    "allowinsecureprotocol": True,
    "isallowinsecureprotocol": True,
    "nsallowsarbitraryloads": True,
    "usescleartexttraffic": True,
    "debuggable": True,
}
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
_POLICY_HINT_TOKENS = (
    "unauthorized",
    "ssl",
    "verifypeer",
    "curlopt",
    "revocation",
    "insecure",
    "invalid",
    "cleartext",
    "debuggable",
    "arbitrary",
)


def _has_policy_key_hint(text: str) -> bool:
    low = text.lower()
    return any(tok in low for tok in _POLICY_HINT_TOKENS)


_XREF_HINT_TOKENS = (
    "export",
    "import",
    "require",
    "package ",
    "readonly",
    "declare",
    "typeset",
    "source ",
    "exports.",
)


def _has_shell_xref_hint(text: str) -> bool:
    return (
        "readonly" in text
        or "declare" in text
        or "typeset" in text
        or "source " in text
        or "source\t" in text
        or "\n. " in text
        or text.startswith(". ")
        or "; . " in text
        or ";. " in text
    )


_HASH_COMMENT_LANGS = frozenset({"shell", "powershell", "ruby", "php", "configuration"})
_NESTED_COMMENT_LANGS = frozenset({"kotlin", "rust", "swift"})
_JS_LANGS = frozenset({"javascript", "typescript"})
_XREF_LANGS = frozenset({"javascript", "typescript", "kotlin", "shell"})
_BOOL_LITERALS = frozenset({"true", "false", "0", "1"})
_BLOCK_MARK = re.compile(r"/\*|\*/")
_JS_REGEX_BODY = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\n])*\]|[^/\\\n])+/[a-z]*")
_REGEX_PRECEDE_KW = frozenset(
    "return case throw in of typeof void delete await yield new else do".split()
)
_CONTROL_KW = frozenset("if elif while for switch when with synchronized catch".split())
_FUNC_PARAMS_BEFORE_BRACE = re.compile(
    r"(?:(\b[A-Za-z_]\w*)\s*)?\(([^()]{1,200})\)\s*(?:=>|:\s*[A-Za-z0-9_<>,?.|\s]{1,60})?\s*\Z"
)
_PARAM_MODIFIERS = frozenset(
    "val var final readonly public private protected internal".split()
)
_POLICY_TOKENS_HASH = re.compile(
    r"""(?P<skip>//[^\n]*|/\*.*?(?:\*/|\Z)|\#[^\n]*|"""
    r"""'(?:\\.|[^'\\])*(?:'|\Z)|"(?:\\.|[^"\\])*(?:"|\Z)|\x60(?:\\.|[^\x60\\])*(?:\x60|\Z))"""
    r"""|(?P<brace>[{}])"""
    r"""|(?<![a-z0-9_-])(?P<mut>(?:let|var)\s+(?P<mkey>[a-z_][a-z0-9_-]*)(?![a-z0-9_-]))"""
    r"""|(?<![a-z0-9_-])(?P<decl>(?:const\s+val|const|val|final))\s+(?:(?:boolean|bool|int)\s+)?"""
    r"""(?P<dkey>[a-z_][a-z0-9_-]*)(?![a-z0-9_-])(?:\s*:\s*[a-z_][a-z0-9_.<>?|]{0,32})?\s*=(?!=)\s*"""
    r"""(?P<dval>[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?|0|1)\b(?=\s*[,;)}\]\n]|\s*\Z)"""
    r"""|(?<![a-z0-9_-])(?P<key>[a-z_][a-z0-9_-]*)(?![a-z0-9_-])\s*(?P<sep>=>|=(?!=)|:|\()\s*"""
    r"""(?P<value>[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?|0|1)\b(?=\s*[,;)}\]\n]|\s*\Z)""",
    re.I | re.S,
)
_POLICY_TOKENS_CLIQUE = re.compile(
    r"""(?P<block>/\*)|(?P<skip>//[^\n]*|"""
    r"""'(?:\\.|[^'\\])*(?:'|\Z)|"(?:\\.|[^"\\])*(?:"|\Z)|\x60(?:\\.|[^\x60\\])*(?:\x60|\Z))"""
    r"""|(?P<brace>[{}])"""
    r"""|(?<![a-z0-9_-])(?P<mut>(?:let|var)\s+(?P<mkey>[a-z_][a-z0-9_-]*)(?![a-z0-9_-]))"""
    r"""|(?<![a-z0-9_-])(?P<decl>(?:const\s+val|const|val|final))\s+(?:(?:boolean|bool|int)\s+)?"""
    r"""(?P<dkey>[a-z_][a-z0-9_-]*)(?![a-z0-9_-])(?:\s*:\s*[a-z_][a-z0-9_.<>?|]{0,32})?\s*=(?!=)\s*"""
    r"""(?P<dval>[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?|0|1)\b(?=\s*[,;)}\]\n]|\s*\Z)"""
    r"""|(?<![a-z0-9_-])(?P<key>[a-z_][a-z0-9_-]*)(?![a-z0-9_-])\s*(?P<sep>=>|=(?!=)|:|\()\s*"""
    r"""(?P<value>[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?|0|1)\b(?=\s*[,;)}\]\n]|\s*\Z)""",
    re.I | re.S,
)
_POLICY_TOKENS_JS = re.compile(
    r"""(?P<skip>//[^\n]*|/\*.*?(?:\*/|\Z)|\x60(?:\\.|[^\x60\\])*(?:\x60|\Z))"""
    r"""|(?P<qprop>(?:"(?P<dqkey>[a-z_][a-z0-9_-]*)"|'(?P<sqkey>[a-z_][a-z0-9_-]*)')\s*:\s*"""
    r"""(?P<qval>[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?|0|1)\b(?:\s+as\s+const\b)?(?=\s*[,;)}\]\n]|\s*\Z))"""
    r"""|(?P<qstr>'(?:\\.|[^'\\])*(?:'|\Z)|"(?:\\.|[^"\\])*(?:"|\Z))"""
    r"""|(?P<slash>/)"""
    r"""|(?P<brace>[{}])"""
    r"""|(?<![a-z0-9_-])(?P<mut>(?:let|var)\s+(?P<mkey>[a-z_][a-z0-9_-]*)(?![a-z0-9_-]))"""
    r"""|(?<![a-z0-9_-])(?P<decl>const)\s+(?P<dkey>[a-z_][a-z0-9_-]*)(?![a-z0-9_-])"""
    r"""(?:\s*:\s*[a-z_][a-z0-9_.<>?|]{0,32})?\s*=(?!=)\s*"""
    r"""(?P<dval>[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?|0|1)\b(?:\s+as\s+const\b)?(?=\s*[,;)}\]\n]|\s*\Z)"""
    r"""|(?<![a-z0-9_-])(?P<key>[a-z_][a-z0-9_-]*)(?![a-z0-9_-])\s*(?P<sep>=>|=(?!=)|:|\()\s*"""
    r"""(?P<value>[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?|0|1)\b(?:\s+as\s+const\b)?(?=\s*[,;)}\]\n]|\s*\Z)""",
    re.I | re.S,
)
_DECL_BOOL_COUNT = re.compile(
    r"\b(?:const|val|final)\b[^\n=;]{1,80}=\s*(?:true|false|0|1)\b", re.I
)
_BRACES_ONLY = re.compile(r"[{}]")
_POLICY_TOKENS_KOTLIN = re.compile(
    r"""(?P<skip>//[^\n]*|/\*[^/*]*(?:\*(?!/)[^/*]*|/(?!\*)[^/*]*)*\*/|\"\"\"[\s\S]*?(?:\"\"\"|\Z)|\x60[^\x60\n]*\x60|"""
    r"""'(?:\\.|[^'\\\n])*(?:'|\Z)|"(?:\\.|[^"\\])*(?:"|\Z))"""
    r"""|(?P<block>/\*)"""
    r"""|(?P<brace>[{}])"""
    r"""|(?<![a-z0-9_-])(?P<mut>var\s+(?P<mkey>[a-z_][a-z0-9_-]*)(?![a-z0-9_-]))"""
    r"""|(?<![a-z0-9_-])(?P<decl>(?:const\s+val|const|val))\s+(?P<dkey>[a-z_][a-z0-9_-]*)(?![a-z0-9_-])"""
    r"""(?:\s*:\s*[a-z_][a-z0-9_.<>?]{0,32})?\s*=(?!=)\s*"""
    r"""(?P<dval>[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?|0|1)\b(?=\s*[,;)}\]\n]|\s*\Z)"""
    r"""|(?<![a-z0-9_-])(?P<key>[a-z_][a-z0-9_-]*)(?![a-z0-9_-])\s*(?P<sep>=(?!=)|:|\()\s*"""
    r"""(?P<value>[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?|0|1)\b(?=\s*[,;)}\]\n]|\s*\Z)""",
    re.I | re.S,
)
_POLICY_TOKENS = _POLICY_TOKENS_HASH
_JS_EXPORT_CONST = re.compile(
    r"\bexport\s+const\s+([A-Za-z_]\w*)(?:\s*:\s*[A-Za-z_][\w.<>?|]{0,32})?\s*=\s*(true|false|0|1)\b",
    re.I,
)
_JS_EXPORT_LIST = re.compile(r"\bexport\s*\{([^}]+)\}")
_JS_CJS_PROP = re.compile(
    r"\b(?:module\.)?exports\.([A-Za-z_]\w*)\s*=\s*(true|false|0|1)\b",
    re.I,
)
_JS_CJS_OBJ = re.compile(r"\bmodule\.exports\s*=\s*\{([^}]+)\}", re.S)
_JS_IMPORT_NAMED = re.compile(
    r"""\bimport\s*\{([^}]+)\}\s*from\s*['"](\.[^'"]+)['"]""",
    re.S,
)
_JS_IMPORT_NS = re.compile(
    r"""\bimport\s*\*\s*as\s+([A-Za-z_]\w*)\s+from\s*['"](\.[^'"]+)['"]"""
)
_JS_REQ_NAMED = re.compile(
    r"""\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*\(\s*['"](\.[^'"]+)['"]\s*\)""",
    re.S,
)
_JS_REQ_NS = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*require\s*\(\s*['"](\.[^'"]+)['"]\s*\)"""
)
_KT_PACKAGE = re.compile(r"(?m)^\s*package\s+([A-Za-z_][\w.]*)")
_KT_IMPORT = re.compile(
    r"(?m)^\s*import\s+([A-Za-z_][\w.*]*)(?:\s+as\s+([A-Za-z_]\w*))?"
)
_KT_EXPORT_VAL = re.compile(
    r"(?m)^\s*(?:(private|internal|public)\s+)?(?:const\s+)?val\s+([A-Za-z_]\w*)"
    r"(?:\s*:\s*[A-Za-z_][\w.<>?]{0,32})?\s*=\s*(true|false|0|1)\b",
    re.I,
)
_KT_OBJECT = re.compile(
    r"\b(?:(private)\s+)?object\s+([A-Za-z_]\w*)\s*\{([^{}]*)\}",
    re.S,
)
_SH_HEREDOC = re.compile(
    r"<<(-?)\s*(?:'([^'\n]+)'|\"([^\"\n]+)\"|\\?([A-Za-z_][A-Za-z0-9_-]*))"
)
_SH_ASSIGN_TOKEN = re.compile(
    r"""^([A-Za-z_][A-Za-z0-9_]*)=("(?:\\.|[^"\\])*"|'[^']*'|[^\s;|&()]+)$"""
)
_SH_VAR_REF = re.compile(r"^\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})$")
_SH_SOURCE_CMD = re.compile(
    r"""^(?:source|\.)\s+(?:'([^']+)'|"([^"]+)"|([^\s;|&()#]+))(?:\s|$)"""
)
_SH_PREFIX_WORDS = frozenset(
    {"export", "readonly", "local", "declare", "typeset", "env"}
)
_JS_IMPORT_EXTS = (
    "",
    ".js",
    ".ts",
    ".mjs",
    ".cjs",
    ".mts",
    ".cts",
    ".jsx",
    ".tsx",
    "/index.js",
    "/index.ts",
    "/index.mjs",
    "/index.cjs",
)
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
}
_ARCHIVES = (
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"\x1f\x8b",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a",
)


@lru_cache(maxsize=4096)
def _normalize_policy_key(key: str) -> str:
    return key.rsplit(":", 1)[-1].lower().replace("_", "").replace("-", "")


def _policy_option(key, value):
    normalized = _normalize_policy_key(str(key))
    if normalized not in _POLICY_RULES:
        return None
    setting = {"true": True, "false": False, "1": True, "0": False}.get(
        str(value).lower()
    )
    if setting is _POLICY_RULES[normalized]:
        return "debuggable" if normalized == "debuggable" else "transport"
    return None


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


def _skip_nested_block(text: str, start: int) -> int:
    depth = 1
    for mark in _BLOCK_MARK.finditer(text, start):
        depth += 1 if mark[0] == "/*" else -1
        if not depth:
            return mark.end()
    return len(text)


def _can_precede_js_regex(text: str, pos: int) -> bool:
    before = text[max(0, pos - 40) : pos].rstrip()
    if not before:
        return True
    last = before[-1]
    if last in "(=[{,;:!?&|^~+-*%<>":
        return True
    word = re.search(r"([A-Za-z_]\w*)\Z", before)
    return bool(word and word[1] in _REGEX_PRECEDE_KW)


def _is_ternary_colon(text: str, key_start: int) -> bool:
    prefix = text[max(0, key_start - 80) : key_start].rstrip()
    while prefix.endswith("."):
        prefix = re.sub(r"[A-Za-z0-9_$]+\s*\??\.\Z", "", prefix).rstrip()
        if prefix.endswith("."):
            break
    return prefix.endswith("?") and not prefix.endswith("?.")


def _extract_brace_params(text: str, brace_pos: int) -> dict[str, None]:
    window = text[max(0, brace_pos - 220) : brace_pos]
    if ")" not in window:
        return {}
    match = _FUNC_PARAMS_BEFORE_BRACE.search(window)
    if not match or (match[1] and match[1].lower() in _CONTROL_KW):
        return {}
    params: dict[str, None] = {}
    for raw_item in match[2].split(","):
        head = raw_item.split("=", 1)[0].split(":", 1)[0].strip()
        if not head:
            continue
        tokens = [
            tok
            for tok in re.findall(r"[A-Za-z_]\w*", head)
            if tok.lower() not in _PARAM_MODIFIERS
        ]
        if tokens:
            params[tokens[-1]] = None
    return params


def _scope_lookup(
    scopes: list[dict[str, str | None]], name: str
) -> tuple[bool, str | None]:
    for frame in reversed(scopes):
        if name in frame:
            return True, frame[name]
    return False, None


def _strip_shell_heredocs(lines: list[str]) -> list[str]:
    out: list[str] = []
    pending: list[tuple[str, bool]] = []
    for line in lines:
        if pending:
            delim, strip_tabs = pending[0]
            candidate = line.lstrip("\t") if strip_tabs else line
            out.append("")
            if candidate == delim:
                pending.pop(0)
            continue
        out.append(line)
        if "<<" not in line:
            continue
        uncommented = _strip_shell_comment(line)
        for m in _SH_HEREDOC.finditer(uncommented):
            delim = m[2] or m[3] or m[4]
            if delim:
                pending.append((delim, bool(m[1])))
    return out


def _strip_shell_comment(line: str) -> str:
    in_sq = in_dq = escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_sq:
            escaped = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            if idx == 0 or line[idx - 1] in " \t;|&()":
                return line[:idx]
    return line


def _split_shell_segments(line: str) -> list[str]:
    segments: list[str] = []
    buf: list[str] = []
    in_sq = in_dq = escaped = False
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_sq:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
            i += 1
            continue
        if not in_sq and not in_dq:
            if ch in ";|&":
                if buf:
                    segments.append("".join(buf).strip())
                    buf.clear()
                i += 2 if i + 1 < n and line[i + 1] == ch and ch in "|&" else 1
                continue
        buf.append(ch)
        i += 1
    if buf:
        segments.append("".join(buf).strip())
    return [seg for seg in segments if seg]


def _shell_words(segment: str) -> list[str]:
    words: list[str] = []
    buf: list[str] = []
    in_sq = in_dq = escaped = False
    for ch in segment:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and not in_sq:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
            continue
        if ch in " \t" and not in_sq and not in_dq:
            if buf:
                words.append("".join(buf))
                buf.clear()
            continue
        buf.append(ch)
    if buf:
        words.append("".join(buf))
    return words


def _unquote_shell_value(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
        return raw[1:-1]
    return raw


def _policy_shell_analyze(text: str) -> tuple[list[tuple[str, int]], dict | None]:
    if (
        not _has_policy_key_hint(text)
        and not _has_shell_xref_hint(text)
        and text.count("{") <= 128
    ):
        return [], None
    raw_lines = text.splitlines()
    cleaned_lines = _strip_shell_heredocs(raw_lines) if "<<" in text else raw_lines
    scopes: list[dict[str, str | None]] = [{}]
    exports: dict[str, str] = {}
    sources: list[str] = []
    pending: list[list] = []
    signals: list[tuple[str, int]] = []
    for line_no, raw_line in enumerate(cleaned_lines, 1):
        if (
            "=" not in raw_line
            and "{" not in raw_line
            and "}" not in raw_line
            and "source" not in raw_line
            and ". " not in raw_line
            and ".\t" not in raw_line
        ):
            continue
        line = (
            _strip_shell_comment(raw_line).strip()
            if "#" in raw_line
            else raw_line.strip()
        )
        if not line:
            continue
        for seg in _split_shell_segments(line):
            for lead in (
                "if ",
                "elif ",
                "while ",
                "until ",
                "then ",
                "do ",
                "else ",
                "! ",
            ):
                while seg.startswith(lead):
                    seg = seg[len(lead) :].lstrip()
            if not seg:
                continue
            if seg == "{":
                if len(scopes) > 128:
                    raise RecursionError
                scopes.append({})
                continue
            if seg == "}":
                if len(scopes) > 1:
                    scopes.pop()
                continue
            if seg.startswith(
                ("[ ", "[[ ", "test ", "[\t", "[[\t", "test\t")
            ) or seg in {"[", "[[", "test"}:
                continue
            if src_match := _SH_SOURCE_CMD.match(seg):
                target = src_match[1] or src_match[2] or src_match[3]
                if target and not any(ch in target for ch in "$`*?[]"):
                    if len(sources) < 64:
                        sources.append(target)
                continue
            words = _shell_words(seg)
            if not words:
                continue
            idx = 0
            readonly = False
            saw_prefix = False
            while idx < len(words):
                w = words[idx]
                if w in _SH_PREFIX_WORDS:
                    saw_prefix = True
                    if w == "readonly":
                        readonly = True
                    idx += 1
                    while (
                        idx < len(words)
                        and words[idx].startswith("-")
                        and len(words[idx]) > 1
                    ):
                        if "r" in words[idx][1:]:
                            readonly = True
                        idx += 1
                    continue
                break
            while idx < len(words):
                tok = words[idx]
                if tok == "{":
                    if len(scopes) > 128:
                        raise RecursionError
                    scopes.append({})
                    idx += 1
                    continue
                if tok == "}":
                    if len(scopes) > 1:
                        scopes.pop()
                    idx += 1
                    continue
                assign = _SH_ASSIGN_TOKEN.match(tok)
                if not assign:
                    break
                key, raw_val = assign[1], assign[2]
                val = _unquote_shell_value(raw_val)
                val_low = val.lower()
                if val_low in _BOOL_LITERALS:
                    if readonly:
                        if len(scopes[-1]) >= 1024:
                            raise ValueError("policy symbols")
                        scopes[-1][key] = val_low
                        if len(scopes) == 1 and len(exports) < 256:
                            exports[key] = val_low
                    else:
                        scopes[-1][key] = None
                        if len(scopes) == 1:
                            exports.pop(key, None)
                    if rule := _policy_option(key, val_low):
                        signals.append((rule, line_no))
                elif ref := _SH_VAR_REF.match(val):
                    ref_name = ref[1] or ref[2]
                    found, resolved = _scope_lookup(scopes, ref_name)
                    if found:
                        if resolved is not None:
                            if readonly and len(scopes[-1]) < 1024:
                                scopes[-1][key] = resolved
                                if len(scopes) == 1 and len(exports) < 256:
                                    exports[key] = resolved
                            if rule := _policy_option(key, resolved):
                                signals.append((rule, line_no))
                        else:
                            scopes[-1][key] = None
                    elif (
                        _normalize_policy_key(key) in _POLICY_RULES
                        and len(pending) < 256
                    ):
                        pending.append([line_no, key, ref_name])
                else:
                    scopes[-1][key] = None
                    if len(scopes) == 1:
                        exports.pop(key, None)
                idx += 1
                if not saw_prefix:
                    continue
    xref = (
        {
            "lang": "shell",
            "exports": exports,
            "sources": sources,
            "pending": pending,
        }
        if (exports or sources or pending)
        else None
    )
    return signals, xref


_KT_COMMENT_RAW = re.compile(r'//[^\n]*|/\*|"""[\s\S]*?(?:"""|\Z)')
_JS_COMMENT_RE = re.compile(r"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)")
_KT_BOOL_VAL_HINT = re.compile(r"\bval\b[^\n=]{0,80}=\s*(?:true|false|0|1)\b", re.I)


def _strip_js_comments_for_xref(text: str) -> str:
    if "//" not in text and "/*" not in text:
        return text
    return _JS_COMMENT_RE.sub(lambda m: "\n" * m[0].count("\n"), text)


def _extract_js_xref(
    text: str, top_consts: dict[str, str], pending: list[list]
) -> dict | None:
    exports: dict[str, str] = {}
    imports: dict[str, list[str]] = {}
    ns_imports: dict[str, str] = {}
    has_export = "export" in text or "exports." in text or "module.exports" in text
    has_import = "import" in text or "require(" in text or "require (" in text
    if has_export or has_import:
        clean = _strip_js_comments_for_xref(text)
        if has_export:
            for m in _JS_EXPORT_CONST.finditer(clean):
                if len(exports) < 256:
                    exports[m[1]] = m[2].lower()
            if top_consts and "export" in clean:
                for m in _JS_EXPORT_LIST.finditer(clean):
                    for part in m[1].split(","):
                        pieces = [p.strip() for p in re.split(r"\bas\b", part.strip())]
                        if pieces and pieces[0] in top_consts and len(exports) < 256:
                            exports[pieces[-1]] = top_consts[pieces[0]]
            if "exports." in clean:
                for m in _JS_CJS_PROP.finditer(clean):
                    if len(exports) < 256:
                        exports[m[1]] = m[2].lower()
            if "module.exports" in clean:
                for m in _JS_CJS_OBJ.finditer(clean):
                    for part in m[1].split(","):
                        item = part.strip()
                        if not item:
                            continue
                        if ":" in item:
                            k, v = (p.strip() for p in item.split(":", 1))
                            v_low = v.lower()
                            if v_low in _BOOL_LITERALS and len(exports) < 256:
                                exports[k] = v_low
                            elif v in top_consts and len(exports) < 256:
                                exports[k] = top_consts[v]
                        elif item in top_consts and len(exports) < 256:
                            exports[item] = top_consts[item]
        if has_import:
            for m in _JS_IMPORT_NAMED.finditer(clean):
                spec = m[2]
                for part in m[1].split(","):
                    pieces = [
                        p.strip()
                        for p in re.split(r"\bas\b", part.strip())
                        if p.strip()
                    ]
                    if pieces:
                        imports[pieces[-1]] = [spec, pieces[0]]
            for m in _JS_IMPORT_NS.finditer(clean):
                ns_imports[m[1]] = m[2]
            if "require" in clean:
                for m in _JS_REQ_NAMED.finditer(clean):
                    spec = m[2]
                    for part in m[1].split(","):
                        pieces = [p.strip() for p in part.split(":", 1) if p.strip()]
                        if pieces:
                            imports[pieces[-1]] = [spec, pieces[0]]
                for m in _JS_REQ_NS.finditer(clean):
                    ns_imports[m[1]] = m[2]
    if not (exports or imports or ns_imports or pending):
        return None
    return {
        "lang": "js",
        "exports": exports,
        "imports": imports,
        "ns_imports": ns_imports,
        "pending": pending,
    }


def _strip_kotlin_comments_and_raw(text: str) -> str:
    if "//" not in text and "/*" not in text and '"""' not in text:
        return text
    parts: list[str] = []
    pos = 0
    while m := _KT_COMMENT_RAW.search(text, pos):
        parts.append(text[pos : m.start()])
        val = m[0]
        end = _skip_nested_block(text, m.end()) if val == "/*" else m.end()
        parts.append("\n" * text.count("\n", m.start(), end))
        pos = end
    parts.append(text[pos:])
    return "".join(parts)


def _extract_kotlin_xref(text: str, pending: list[list]) -> dict | None:
    has_val = bool(_KT_BOOL_VAL_HINT.search(text))
    has_import = "import " in text
    if not has_val and not pending and not has_import:
        return None
    clean = _strip_kotlin_comments_and_raw(text)
    pkg_m = _KT_PACKAGE.search(clean) if "package " in clean else None
    package = pkg_m[1] if pkg_m else ""
    exports: dict[str, str] = {}
    imports: dict[str, str] = {}
    wildcards: list[str] = []
    if has_import:
        for m in _KT_IMPORT.finditer(clean):
            target, alias = m[1], m[2]
            if target.endswith(".*"):
                wildcards.append(target[:-2])
            else:
                local = alias or target.rsplit(".", 1)[-1]
                imports[local] = target
    if has_val:
        for m in _KT_EXPORT_VAL.finditer(clean):
            if m[1] == "private":
                continue
            if len(exports) < 256:
                exports[m[2]] = m[3].lower()
        if "object " in clean:
            for obj in _KT_OBJECT.finditer(clean):
                if obj[1] == "private":
                    continue
                obj_name = obj[2]
                for m in _KT_EXPORT_VAL.finditer(obj[3]):
                    if m[1] == "private":
                        continue
                    if len(exports) < 256:
                        exports[f"{obj_name}.{m[2]}"] = m[3].lower()
    if not (exports or imports or wildcards or pending):
        return None
    return {
        "lang": "kotlin",
        "package": package,
        "exports": exports,
        "imports": imports,
        "wildcards": wildcards,
        "pending": pending,
    }


def _max_brace_depth_exceeded(text: str, limit: int = 128) -> bool:
    if text.count("{") <= limit:
        return False
    depth = 0
    for ch in _BRACES_ONLY.findall(text):
        if ch == "{":
            depth += 1
            if depth > limit:
                return True
        elif depth > 0:
            depth -= 1
    return False


def _policy_code_analyze(
    text: str, language: str = ""
) -> tuple[list[tuple[str, int]], dict | None]:
    """Review literal options, lexical immutable aliases, and bounded cross-file hooks."""
    if language == "shell":
        return _policy_shell_analyze(text)
    has_key_hint = _has_policy_key_hint(text)
    is_js = language in _JS_LANGS
    is_kt = language == "kotlin"
    if not has_key_hint:
        decl_mentions = text.count("const") + text.count("val") + text.count("final")
        low_decl_count = (
            decl_mentions < 1024 or len(_DECL_BOOL_COUNT.findall(text)) < 1024
        )
        if not _max_brace_depth_exceeded(text, 128) and low_decl_count:
            if is_js:
                if "export" in text or "exports." in text or "module.exports" in text:
                    clean = _strip_js_comments_for_xref(text)
                    top_c = {
                        m[1]: m[2].lower()
                        for m in re.finditer(
                            r"\bconst\s+([A-Za-z_]\w*)(?:\s*:\s*[A-Za-z_][\w.<>?|]{0,32})?\s*=\s*(true|false|0|1)\b",
                            clean,
                            re.I,
                        )
                    }
                    return [], _extract_js_xref(text, top_c, [])
                return [], None
            if is_kt:
                return [], _extract_kotlin_xref(text, [])
            return [], None

    if is_js:
        pattern = _POLICY_TOKENS_JS
    elif is_kt:
        pattern = _POLICY_TOKENS_KOTLIN
    elif language in _HASH_COMMENT_LANGS:
        pattern = _POLICY_TOKENS_HASH
    else:
        pattern = _POLICY_TOKENS_CLIQUE

    nested_comments = language in _NESTED_COMMENT_LANGS
    can_xref = language in _XREF_LANGS
    has_xref_import = can_xref and (
        ("import" in text or "require" in text) if is_js else True
    )
    scopes: list[dict[str, str | None]] = [{}]
    const_count = 0
    top_consts: dict[str, str] = {}
    pending: list[list] = []
    signals: list[tuple[str, int]] = []
    pos = text.find("\n") + 1 if text.startswith("#!") and "\n" in text else 0
    last, line = 0, 1
    end_pos = len(text)
    finditer = pattern.finditer

    while pos < end_pos:
        jumped = False
        for match in finditer(text, pos):
            pos = match.end()
            lg = match.lastgroup
            if lg == "skip" or lg == "qstr":
                continue
            if lg == "block":
                if nested_comments:
                    pos = _skip_nested_block(text, pos)
                else:
                    close = text.find("*/", pos)
                    pos = close + 2 if close >= 0 else end_pos
                jumped = True
                break
            if lg == "slash":
                if _can_precede_js_regex(text, match.start()):
                    if rx := _JS_REGEX_BODY.match(text, match.start()):
                        pos = rx.end()
                        jumped = True
                        break
                continue
            if lg == "brace":
                if match.group(0) == "{":
                    if len(scopes) > 128:
                        raise RecursionError
                    scopes.append(
                        _extract_brace_params(text, match.start())
                        if (const_count or has_xref_import)
                        else {}
                    )
                elif len(scopes) > 1:
                    scopes.pop()
                continue
            if lg == "mut" or lg == "mkey":
                scopes[-1][match["mkey"]] = None
                continue
            if lg == "dval" or lg == "decl":
                key = match["dkey"]
                value = match["dval"]
                decl = match["decl"]
                sep = "="
            elif lg == "qval" or lg == "qprop":
                key = match["dqkey"] or match["sqkey"]
                value = match["qval"]
                decl = None
                sep = ":"
            else:
                key = match["key"]
                if not key:
                    continue
                value = match["value"]
                decl = None
                sep = match["sep"]
            if sep == ":" and not decl and _is_ternary_colon(text, match.start()):
                continue
            if decl:
                val_low = value.lower()
                if val_low in _BOOL_LITERALS:
                    if len(scopes[-1]) >= 1024:
                        raise ValueError("policy symbols")
                    scopes[-1][key] = val_low
                    const_count += 1
                    if len(scopes) == 1 and len(top_consts) < 256:
                        top_consts[key] = val_low
                else:
                    found_rhs, resolved_rhs = _scope_lookup(scopes, value)
                    if found_rhs and resolved_rhs is not None:
                        if len(scopes[-1]) >= 1024:
                            raise ValueError("policy symbols")
                        scopes[-1][key] = resolved_rhs
                        const_count += 1
                        if len(scopes) == 1 and len(top_consts) < 256:
                            top_consts[key] = resolved_rhs
                    else:
                        scopes[-1][key] = None
            else:
                if key in scopes[-1] and sep == "=":
                    scopes[-1][key] = None
            val_low = value.lower()
            if val_low in _BOOL_LITERALS:
                resolved = val_low
            else:
                found, resolved = _scope_lookup(scopes, value)
                if not found:
                    if (
                        can_xref
                        and _normalize_policy_key(key) in _POLICY_RULES
                        and len(pending) < 256
                    ):
                        line += text.count("\n", last, match.start())
                        last = match.start()
                        pending.append([line, key, value])
                    resolved = None
            if resolved is not None and (rule := _policy_option(key, resolved)):
                line += text.count("\n", last, match.start())
                last = match.start()
                signals.append((rule, line))
        if not jumped:
            break

    xref = None
    if is_js:
        xref = _extract_js_xref(text, top_consts, pending)
    elif is_kt:
        xref = _extract_kotlin_xref(text, pending)
    return signals, xref


def _policy_code(text, language: str = ""):
    """Review literal options and simple immutable aliases in lexical brace scopes."""
    signals, _xref = _policy_code_analyze(text, language)
    yield from signals


def _policy_assignment(match, symbols):
    key, value = match["key"], match["value"]
    if key in symbols:
        symbols.pop(key)
    if match["decl"] and value.lower() in {"true", "false", "0", "1"}:
        if len(symbols) >= 1024:
            raise ValueError("policy symbols")
        symbols[key] = value
    return _policy_option(key, symbols.get(value, value))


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


def _table_records(reader, headers, columns, row):
    try:
        for values in reader:
            if not values:
                continue
            if len(values) != len(headers):
                row.setdefault("line", reader.line_num)
                continue
            if columns:
                yield reader.line_num, {key: values[i].strip() for i, key in columns}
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
    records = _table_records(reader, headers, columns, row)
    return "records" if columns else "text_integrity", _record_signals(records, row)


def _bounded_signals(pairs, signals, row, kind):
    """Bound output separately from validation of the captured record stream."""
    if kind not in {"records", "json", "text_integrity"}:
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


def _json_records(data, row):
    # Sibling records in one array or one keyed object are one export, so
    # duplicates among them are found. Never join unrelated containers.
    if isinstance(data, dict) and (fields := _json_fields(data)):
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


def _json_policy(text, suffix, row):
    data = json.loads(
        text,
        object_pairs_hook=_policy_pairs,
        parse_constant=_reject_json_constant,
        parse_float=str,
    )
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
    if suffix in {".json", ".ipynb"}:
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
    if language in _CODE_KINDS:
        code_signals, xref = _policy_code_analyze(text, language)
        if xref:
            row["_xref"] = xref
        return "literal_policy", code_signals
    return "text_integrity", ()


_POLICY_REASONS = {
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


_POLICY_CACHE_SCHEMA = "factory.file-policy-cache.v1"
_POLICY_CACHE_FINGERPRINT = hashlib.sha256(
    json.dumps(
        [_POLICY_CACHE_SCHEMA, "polyglot-xref-v1", sorted(_POLICY_RULES.items())],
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
    ".editorconfig license license-apache license-mit sha256sums notice "
    "authors codeowners requirements.txt poetry.lock uv.lock package-lock.json "
    "yarn.lock go.mod go.sum cargo.lock packages.config packages.lock.json".split()
)


def _policy_cache_key(name: str, digest: str) -> str:
    path = Path(name)
    base = path.name.lower()
    ext = path.suffix.lower() or base
    special = base if base in _POLICY_SPECIAL_NAMES else ""
    return f"{ext}:{special}:{digest}"


def _policy_cache_path(root: Path) -> Path | None:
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
    return cache_dir / "file-policy.v1.json"


def _load_policy_disk_cache(cache_path: Path | None) -> dict[str, dict[str, Any]]:
    if cache_path is None or cache_path.is_symlink() or not cache_path.is_file():
        return {}
    try:
        if cache_path.stat().st_size > 16 * 1024 * 1024:
            return {}
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        if (
            isinstance(data, dict)
            and data.get("schema") == _POLICY_CACHE_SCHEMA
            and data.get("fingerprint") == _POLICY_CACHE_FINGERPRINT
            and isinstance(data.get("entries"), dict)
        ):
            return data["entries"]
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    return {}


def _save_policy_disk_cache(
    cache_path: Path | None, updates: dict[str, dict[str, Any]]
) -> None:
    if cache_path is None or not updates or cache_path.is_symlink():
        return
    try:
        with _disk_cache_file_lock(cache_path) as locked:
            if not locked:
                return
            existing = _load_policy_disk_cache(cache_path)
            existing.update(updates)
            bounded = dict(list(existing.items())[-_POLICY_DISK_LIMIT:])
            payload = json.dumps(
                {
                    "schema": _POLICY_CACHE_SCHEMA,
                    "fingerprint": _POLICY_CACHE_FINGERPRINT,
                    "entries": bounded,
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
    except OSError:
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


def _resolve_policy_xrefs(
    inspected: list[tuple[dict[str, Any], dict[str, Any] | None]],
) -> None:
    """Resolve bounded 1-hop cross-file immutable boolean constants for JS, Kotlin, and shell."""
    js_exports: dict[str, dict[str, str]] = {}
    sh_exports: dict[str, dict[str, str]] = {}
    kt_pkg_exports: dict[str, dict[str, str | None]] = {}

    for row, parsed in inspected:
        if not parsed:
            continue
        xref = parsed.get("xref")
        if not xref:
            continue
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
        if lang == "js" and js_exports:
            imports = xref.get("imports") or {}
            ns_imports = xref.get("ns_imports") or {}
            for line_no, key, ref in xref["pending"]:
                resolved = None
                if "." in ref:
                    ns, member = ref.split(".", 1)
                    if spec := ns_imports.get(ns):
                        base = _resolve_relative_path(origin, spec)
                        if base:
                            for ext in _JS_IMPORT_EXTS:
                                target = base + ext
                                if (
                                    target in js_exports
                                    and member in js_exports[target]
                                ):
                                    resolved = js_exports[target][member]
                                    break
                elif binding := imports.get(ref):
                    spec, orig = binding
                    base = _resolve_relative_path(origin, spec)
                    if base:
                        for ext in _JS_IMPORT_EXTS:
                            target = base + ext
                            if target in js_exports and orig in js_exports[target]:
                                resolved = js_exports[target][orig]
                                break
                if resolved is not None and (rule := _policy_option(key, resolved)):
                    extra.append([rule, line_no])
        elif lang == "kotlin" and kt_pkg_exports:
            pkg = xref.get("package", "")
            imports = xref.get("imports") or {}
            wildcards = xref.get("wildcards") or []
            for line_no, key, ref in xref["pending"]:
                resolved = None
                if fq := imports.get(ref):
                    # Try package.Sym and package.Object.Sym splits.
                    parts = fq.split(".")
                    for split_idx in (len(parts) - 1, len(parts) - 2):
                        if split_idx < 0:
                            continue
                        tpkg = ".".join(parts[:split_idx])
                        tsym = ".".join(parts[split_idx:])
                        if tpkg in kt_pkg_exports and tsym in kt_pkg_exports[tpkg]:
                            resolved = kt_pkg_exports[tpkg][tsym]
                            break
                elif "." in ref:
                    obj, member = ref.split(".", 1)
                    if fq_obj := imports.get(obj):
                        parts = fq_obj.split(".")
                        tpkg = ".".join(parts[:-1])
                        tsym = f"{parts[-1]}.{member}"
                        if tpkg in kt_pkg_exports and tsym in kt_pkg_exports[tpkg]:
                            resolved = kt_pkg_exports[tpkg][tsym]
                    elif pkg in kt_pkg_exports and ref in kt_pkg_exports[pkg]:
                        resolved = kt_pkg_exports[pkg][ref]
                if resolved is None:
                    for wpkg in wildcards:
                        if wpkg in kt_pkg_exports and ref in kt_pkg_exports[wpkg]:
                            val = kt_pkg_exports[wpkg][ref]
                            if val is not None:
                                resolved = val
                                break
                if (
                    resolved is None
                    and pkg in kt_pkg_exports
                    and ref in kt_pkg_exports[pkg]
                ):
                    resolved = kt_pkg_exports[pkg][ref]
                if resolved is not None and (rule := _policy_option(key, resolved)):
                    extra.append([rule, line_no])
        elif lang == "shell" and sh_exports:
            sourced_vals: dict[str, str] = {}
            for src_path in xref.get("sources") or ():
                cand = _resolve_relative_path(origin, src_path)
                if cand and cand in sh_exports:
                    sourced_vals.update(sh_exports[cand])
                else:
                    norm = posixpath.normpath(src_path)
                    if (
                        norm != ".."
                        and not norm.startswith("../")
                        and not norm.startswith("/")
                        and norm in sh_exports
                    ):
                        sourced_vals.update(sh_exports[norm])
            if sourced_vals:
                for line_no, key, ref in xref["pending"]:
                    if ref in sourced_vals and (
                        rule := _policy_option(key, sourced_vals[ref])
                    ):
                        extra.append([rule, line_no])

        if extra:
            existing = list(parsed["signals"])
            seen = {(r, ln) for r, ln in existing}
            for item in extra:
                pair = (item[0], item[1])
                if pair not in seen:
                    seen.add(pair)
                    existing.append(item)
            existing.sort(key=lambda item: (item[1] or 0, item[0]))
            parsed["signals"] = existing[:33]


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
    kind, pairs = _policy_checks(text, language, ext, row)
    controls = _POLICY_CONTROL.search(text)
    signals = (
        [("direction", 1 + text.count("\n", 0, controls.start()))] if controls else []
    )
    return _bounded_signals(pairs, signals, row, kind)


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


def _policy_inspect(root, row, leads):
    raw = _policy_bytes(root, row["path"], row["bytes"])
    if isinstance(raw, dict):
        row.update(raw)
        return
    try:
        kind, signals = _policy_format(raw, row["path"], row)
    except UnicodeError:
        kind, signals = "encoding", ()
    except (ValueError, RecursionError, OverflowError, re.error) as exc:
        code = _policy_parse_reason(exc)
        row.update(handling="invalid", reason_code=code, reason=_POLICY_REASONS[code])
        if isinstance(getattr(exc, "lineno", None), int):
            row["line"] = exc.lineno
        return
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


_TOOL_CACHES = (".forge/qa-cache", ".mypy_cache", ".ruff_cache", ".pytest_cache")
_UNCHECKED_HANDLING = frozenset({"excluded", "python_lane"})
_OPAQUE_SUFFIXES = tuple(
    ".png .jpg .jpeg .gif .webp .ico .pdf .mp4 .zip .gz .jar .whl .vsix .db .sqlite .woff2".split()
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
    root: Path, inputs: list[dict], limit: int, *, static=None, records_required=False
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
    )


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
):
    # Keep the same file and byte ceilings. Generated reports must not starve
    # source checks merely because their directory sorts before the code. Tracked
    # files go before untracked ones of the same kind, small before bulky, and
    # binary files wait until the text has been checked.
    ordered = sorted(
        inputs,
        key=lambda r: (
            not polyglot_language(r["path"]),
            r["path"].lower().endswith(_OPAQUE_SUFFIXES),
            tracked is not None and not _is_tracked(r["path"], tracked),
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

    cache_path = _policy_cache_path(root) if to_inspect else None
    disk_cache = _load_policy_disk_cache(cache_path) if cache_path else None
    disk_updates: dict[str, dict[str, Any]] = {}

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

    inspected: list[tuple[dict[str, Any], dict[str, Any] | None]] = []
    for row, parsed, ckey, entry in results:
        if ckey is not None and entry is not None:
            disk_updates[ckey] = entry
        if "handling" in parsed and "sha256" not in parsed:
            row.update(parsed)
            inspected.append((row, None))
        else:
            inspected.append((row, parsed))

    _resolve_policy_xrefs(inspected)

    for row, parsed in inspected:
        if parsed is not None:
            _apply_policy_result(row, parsed, leads)
        if (
            records_required
            and not row.get("records_checked")
            and not row.get("reason_code")
        ):
            row.update(reason_code="no_records", reason=_POLICY_REASONS["no_records"])

    if disk_updates and cache_path is not None:
        _save_policy_disk_cache(cache_path, disk_updates)

    return policy_receipt(sorted(files, key=lambda r: r["path"]), leads)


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


def _is_standalone_test_file(rel: str, name: str) -> bool:
    low = rel.lower()
    return (
        low.startswith(("test/", "tests/"))
        or ".test." in low
        or name.startswith("test_")
    )


def _standalone_summary(files, tests, blockers, skipped):
    n = len(blockers)
    partial = skipped or not files
    headline = (
        "Launch Check incomplete — review coverage before launch"
        if partial
        else "Ready to launch"
    )
    limits = [
        "Live preview URL and hosted dashboard secrets cannot be checked locally."
    ]
    if partial:
        limits.append(
            f"Checked {files} files. Skipped {skipped} input(s) due to limits, links, or unreadable data."
        )
    return dict(
        schema="factory.launch-check.v1",
        coverage="INCOMPLETE" if partial else "OK",
        skipped_files=skipped,
        verdict="not_ready" if n else "review" if partial else "ready",
        headline=f"Not ready to launch — {n} blocker(s)" if n else headline,
        blocker_count=n,
        warning_count=0,
        blockers=blockers,
        warnings=[],
        stack=dict(
            stacks=[],
            has_tests=bool(tests),
            test_file_count=tests,
            source_file_count=files,
            routes=[],
        ),
        no_tests_detected=not tests,
        what_we_checked=[
            f"Checked {files} local workspace files and .gitignore secret protection."
        ],
        what_we_could_not_check=limits,
        authority=dict(
            auto_apply=False, workspace_modified=False, publish=False, deploy=False
        ),
    )


def standalone_launch_check(root: Path) -> dict:
    """Bounded read-only local Launch Check fallback when no-tests lane is standalone."""
    ws = Path(root).resolve()
    ignored, unreadable, tracked = _gitignored(ws)
    errors, blockers = [], []
    files = tests = skipped = 0
    for rel in _launch_paths(ws, _LAUNCH_SKIP | {"venv"}, errors):
        name = rel.rsplit("/", 1)[-1]
        if _is_standalone_test_file(rel, name) and not name.startswith(".env"):
            tests += 1
        elif files >= 256:
            skipped += 1
        else:
            files += 1
            if _private_env_name(name) and (tracked(rel) or not ignored(rel)):
                blockers.append(_launch_env_finding(rel, tracked=tracked(rel)))
    return _standalone_summary(
        files, tests, blockers, skipped + len(errors) + len(unreadable)
    )


def _launch_row_lines(items: list[dict], heading: str, md_cell) -> list[str]:
    if not items:
        return []
    out = [
        f"### {heading}",
        "",
        "| What will happen | Where | Suggested fix |",
        "| --- | --- | --- |",
    ]
    for item in items[:12]:
        title = md_cell(str(item.get("title") or "Issue"))
        consequence = md_cell(str(item.get("consequence") or ""))
        where = md_cell(str(item.get("where") or "workspace"))
        fix = md_cell(str(item.get("fix_label") or "Review before launch"))
        out.append(f"| **{title}** — {consequence} | `{where}` | {fix} |")
    out.append("")
    return out


def _launch_header_lines(
    report: dict, app_name: str | None, md_cell, marker
) -> list[str]:
    verdict = str(report.get("verdict") or "review")
    icon = {"ready": "READY", "not_ready": "NOT READY"}.get(verdict, "REVIEW")
    headline = str(report.get("headline") or "Launch Check summary")
    title = f"{app_name} — {headline}" if app_name else headline
    lines = [marker, f"## [{icon}] Launch Check: {md_cell(title)}", ""]
    tags = [md_cell(s) for s in ((report.get("stack") or {}).get("stacks") or [])]
    if tags:
        lines.append(f"**Detected stack:** {', '.join(tags)}")
    if report.get("no_tests_detected"):
        lines.append(
            "**Tests:** No automated tests were found yet — this check still ran full static, secret, and database-rule checks."
        )
    lines.append("")
    return lines


def _launch_bullet_section(heading: str, items: list, md_cell) -> list[str]:
    return [f"### {heading}", *(f"- {md_cell(item)}" for item in items[:6]), ""]


def _render_launch_pr_comment(
    report: dict,
    *,
    md_cell,
    marker,
    smoke: dict | None = None,
    app_name: str | None = None,
) -> str:
    """Render a plain-English, zero-jargon sticky GitHub PR Launch Check comment."""
    blockers = list(report.get("blockers") or [])
    warnings = list(report.get("warnings") or [])
    lines = _launch_header_lines(report, app_name, md_cell, marker)
    lines.extend(_launch_row_lines(blockers, "Must fix before launch", md_cell))
    lines.extend(_launch_row_lines(warnings, "Worth reviewing", md_cell))
    if not blockers and not warnings:
        lines.extend(
            ["No launch blockers or warnings were found in the checked files.", ""]
        )
    if smoke and smoke.get("target_path"):
        lines.extend(
            [
                "### Starter smoke test ready to preview",
                f"Add `{md_cell(str(smoke['target_path']))}` and run `{md_cell(str(smoke.get('run_command') or ''))}` to guard desktop & mobile (`390x844`) routes.",
                "",
            ]
        )
    for heading, key in (
        ("What we checked", "what_we_checked"),
        ("What we couldn't check", "what_we_could_not_check"),
    ):
        items = list(report.get(key) or [])
        lines.extend(_launch_bullet_section(heading, items, md_cell))
    lines.append(
        "_Proof report generated read-only by Code Factory. Fixes are never applied or deployed without your approval, and every applied fix can be undone._\n"
    )
    return "\n".join(lines)
