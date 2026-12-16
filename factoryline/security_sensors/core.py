"""Polyglot security sensors — lean core.

One regex+context engine, four data-driven rule tables (PHP/TS-JS/Ruby/Go),
findings shaped for deep_audit_sarif normalization. No new frameworks: reuses
factoryline evidence conventions (path + line + snippet + ruleId + CWE).
Deterministic: sorted walk, no network, no subprocess.
"""

from __future__ import annotations

import hashlib
import json
import os
from itertools import chain, islice
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Iterator

# Each rule: rule_id, severity, cwe, message, pattern; optional `unless` is a
# regex that suppresses the finding when it matches the same line (e.g. an
# integer cast on the input). Single-line regex only: no data flow, so input
# assigned to a variable first is outside this rule's coverage.
RULES: dict[str, list[dict]] = {
    "php": [
        dict(
            rule_id="PHP-EVAL-001",
            severity="error",
            cwe="95",
            message="PHP eval on potentially untrusted input",
            pattern=r"\beval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
        ),
        dict(
            rule_id="PHP-SQLI-002",
            severity="error",
            cwe="89",
            message="SQL string built by direct superglobal interpolation",
            pattern=r"(SELECT|INSERT|UPDATE|DELETE)[^;\n]{0,200}\$_(GET|POST|REQUEST)",
            unless=r"\b(intval|floatval|absint|prepare|real_escape_string|quote)\s*\(|\((int|float)\)",
        ),
        dict(
            rule_id="PHP-UNSERIALIZE-003",
            severity="warning",
            cwe="502",
            message="unserialize() on request input (object injection)",
            pattern=r"\bunserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
        ),
        dict(
            rule_id="PHP-XSS-004",
            severity="warning",
            cwe="79",
            message="superglobal echoed without htmlspecialchars",
            pattern=r"echo\s+\$_(GET|POST|REQUEST|SERVER\['PHP_SELF'\])",
        ),
        dict(
            rule_id="PHP-CMD-005",
            severity="error",
            cwe="78",
            message="shell command composed from request input",
            pattern=r"(shell_exec|system|passthru|exec)\s*\([^)]*\$_(GET|POST|REQUEST)",
        ),
        dict(
            rule_id="PHP-INCL-006",
            severity="error",
            cwe="98",
            message="dynamic include/require of request-controlled path (RFI/LFI)",
            pattern=r"(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST)",
        ),
        dict(
            rule_id="PHP-CRYPTO-007",
            severity="warning",
            cwe="327",
            message="weak hash (md5/sha1) used on password-ish variable",
            pattern=r"\b(md5|sha1)\s*\(\s*\$(passwd|password|pwd|hash)",
        ),
        dict(
            rule_id="PHP-EXTRACT-008",
            severity="warning",
            cwe="15",
            message="extract() on superglobal enables variable overwrite",
            pattern=r"\bextract\s*\(\s*\$_(GET|POST|REQUEST)",
        ),
    ],
    "ts_js": [
        dict(
            rule_id="TSJS-EVAL-001",
            severity="error",
            cwe="95",
            message="eval/Function constructor on dynamic input",
            pattern=r"\b(eval\s*\(|new\s+Function\s*\()",
        ),
        dict(
            rule_id="TSJS-DHI-002",
            severity="warning",
            cwe="79",
            message="dangerouslySetInnerHTML with non-static value",
            pattern=r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html:\s*(?!['\"]).",
        ),
        dict(
            rule_id="TSJS-SHELL-003",
            severity="error",
            cwe="78",
            message="child_process with shell:true invites injection",
            pattern=r"(exec|spawn)s?(Sync)?\s*\([^)]*shell\s*:\s*true",
        ),
        dict(
            rule_id="TSJS-PROTO-004",
            severity="warning",
            cwe="1321",
            message="recursive merge without __proto__ guard (prototype pollution)",
            pattern=r"\b(deepMerge|deepClone|deepExtend|mergeDeep)\b",
        ),
        dict(
            rule_id="TSJS-JWT-005",
            severity="error",
            cwe="347",
            message="JWT verification accepting arbitrary algorithms",
            pattern=r"jwt\.verify\s*\([^)]*algorithms\s*:\s*\[\s*['\"]none",
        ),
        dict(
            rule_id="TSJS-RE-DOS-006",
            severity="note",
            cwe="1333",
            message="nested quantifier regex on possibly user input (ReDoS)",
            pattern=r"['\"][^'\"]{0,40}(\+\+|\*)\+[^'\"]{0,40}['\"]",
        ),
    ],
    "ruby": [
        dict(
            rule_id="RB-OPEN-001",
            severity="error",
            cwe="78",
            message="Kernel#open with interpolated input (command injection)",
            pattern=r"(?:^|[^\w.])open\s*\(\s*[\"'](?:\s*\||[^\"']*#\{)",
        ),
        dict(
            rule_id="RB-YAML-002",
            severity="error",
            cwe="502",
            message="YAML.load without safe mode (object deserialization)",
            pattern=r"\bYAML\.load(?:[\s(]|$)",
        ),
        dict(
            rule_id="RB-SQLI-003",
            severity="error",
            cwe="89",
            message="string-interpolated ActiveRecord where/order",
            pattern=r"\.(where|order|pluck)\s*\(\s*[\"'][^\"']*#\{",
        ),
        dict(
            rule_id="RB-ERB-004",
            severity="warning",
            cwe="79",
            message="raw/ERB output escaped=false",
            pattern=r"\.html_safe\b|\braw\s*\(?\s*params\b",
        ),
        dict(
            rule_id="RB-TLS-005",
            severity="warning",
            cwe="295",
            message="TLS verification disabled on Net::HTTP",
            pattern=r"verify_mode\s*=\s*OpenSSL::SSL::VERIFY_NONE",
        ),
    ],
    "go": [
        dict(
            rule_id="GO-TEMPL-001",
            severity="error",
            cwe="79",
            message="text/template used where HTML escaping needed",
            pattern=r"text/template",
        ),
        dict(
            rule_id="GO-TIMEOUT-002",
            severity="warning",
            cwe="400",
            message="http.Server without ReadHeaderTimeout (Slowloris)",
            pattern=r"http\.Server\s*\{(?![^}]*ReadHeaderTimeout)",
        ),
        dict(
            rule_id="GO-MD5-003",
            severity="warning",
            cwe="327",
            message="md5 for credential digest",
            pattern=r"crypto/md5",
        ),
        dict(
            rule_id="GO-SQLI-004",
            severity="error",
            cwe="89",
            message="SQL built with fmt.Sprintf",
            pattern=r"fmt\.Sprintf\s*\(\s*['\"`]?\s*(SELECT|INSERT|UPDATE|DELETE)",
        ),
        dict(
            rule_id="GO-EXEC-005",
            severity="warning",
            cwe="78",
            message="sh -c composition from variables",
            pattern=r"exec\.Command\s*\(\s*['\"]sh['\"'],\s*['\"]-c['\"]",
        ),
    ],
}

EXT_LANG = {
    ".php": "php",
    ".phtml": "php",
    ".inc": "php",
    ".ts": "ts_js",
    ".cts": "ts_js",
    ".mts": "ts_js",
    ".tsx": "ts_js",
    ".js": "ts_js",
    ".jsx": "ts_js",
    ".mjs": "ts_js",
    ".cjs": "ts_js",
    ".rb": "ruby",
    ".gemspec": "ruby",
    ".erb": "ruby",
    ".go": "go",
}


@dataclass(slots=True)
class Finding:
    rule_id: str
    level: str  # SARIF level: error | warning | note
    cwe: str
    message: str
    uri: str
    line: int
    snippet: str
    sha256: str  # evidence binding, house convention

    def evidence_digest(self) -> str:
        blob = f"{self.uri}:{self.line}:{self.rule_id}:{self.snippet}".encode()
        return hashlib.sha256(blob).hexdigest()


def iter_source_files(
    root: Path,
    exclude: set[str] | None = None,
    *,
    omitted: list[dict] | None = None,
) -> Iterator[Path]:
    skip_parts = {
        "node_modules",
        ".git",
        "dist",
        "build",
        "vendor",
        ".venv",
        "__pycache__",
        ".factory",
    }
    if exclude:
        skip_parts |= {e.strip("/") for e in exclude}
    root_path = Path(root)

    def failed(exc):
        if omitted is None:
            raise exc
        name = Path(exc.filename or root_path)
        rel = (
            name.relative_to(root_path).as_posix()
            if name.is_relative_to(root_path)
            else "."
        )
        omitted.append({"path": rel, "reason_code": _read_failure(exc)})

    for current, dirs, filenames in os.walk(root_path, topdown=True, onerror=failed):
        dirs[:] = sorted(d for d in dirs if d not in skip_parts)
        base = Path(current)
        for name in sorted(filenames):
            ext = os.path.splitext(name)[1].lower()
            if ext in EXT_LANG:
                yield base / name


def _scan_text(text: str, lang: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    rules = RULES.get(lang, [])
    if not rules:
        return findings
    for lineno, line in enumerate(text.splitlines(), 1):
        for rule in rules:
            if rule["_re"].search(line) and not (
                rule["_unless"] and rule["_unless"].search(line)
            ):
                snippet = line.strip()[:240]
                f = Finding(
                    rule_id=rule["rule_id"],
                    level=rule["severity"],
                    cwe=rule["cwe"],
                    message=rule["message"],
                    uri=rel,
                    line=lineno,
                    snippet=snippet,
                    sha256="",
                )
                f.sha256 = f.evidence_digest()
                findings.append(f)
    return findings


def scan_file(path: Path, lang: str, root: Path | None = None) -> list[Finding]:
    # A single-file caller has no coverage ledger. Propagate read failures.
    text = path.read_text(encoding="utf-8-sig")
    if "\0" in text:
        raise ValueError("Expected source text, received binary content")
    rel = (
        str(Path(path).relative_to(root)).replace("\\", "/")
        if root and str(path).startswith(str(root))
        else path.as_posix()
    )
    return _scan_text(text, lang, rel)


def _scan_one_cached(
    path: Path, root: Path, cache: dict | None
) -> tuple[str, str, list[Finding], bool, str | None]:
    rel = path.relative_to(root).as_posix()
    try:
        if path.is_symlink():
            return rel, "", [], False, "linked"
        raw = path.read_bytes()
    except OSError as exc:
        return rel, "", [], False, _read_failure(exc)
    if b"\0" in raw:
        return rel, "", [], False, "binary"
    digest = hashlib.sha256(raw).hexdigest() if cache is not None else ""
    hit = _matching_findings(cache, rel, digest)
    if hit is not None:
        return rel, digest, hit, True, None
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return rel, "", [], False, "encoding"
    found = _scan_text(text, EXT_LANG[path.suffix.lower()], rel)
    return rel, digest, found, False, None


def _read_failure(exc):
    if isinstance(exc, PermissionError):
        return "permission"
    if isinstance(exc, FileNotFoundError):
        return "missing"
    return "read_error"


def _matching_findings(cache, rel, digest):
    hit = cache.get(rel) if isinstance(cache, dict) else None
    if not isinstance(hit, dict) or hit.get("sha256") != digest:
        return None
    try:
        if isinstance(hit["findings"], list):
            return [Finding(**row) for row in hit["findings"]]
    except (KeyError, TypeError):
        pass
    return None


def _scan_files_python(
    root: Path, files: Iterable[Path], cache: dict | None
) -> tuple[list[Finding], dict, int, int, list[dict]]:
    from ..worker_budget import optimal_worker_count, ordered_work

    source = iter(files)
    first = list(islice(source, 32))
    workers = (
        optimal_worker_count(
            "io_bound", items=len(first), env_var="FACTORY_SCAN_WORKERS", cap=16
        )
        if len(first) == 32
        else 1
    )
    scanned = ordered_work(
        lambda path: _scan_one_cached(path, root, cache), chain(first, source), workers
    )
    findings: list[Finding] = []
    count = 0
    cached_files: dict = {}
    cache_hits = 0
    omitted = []
    for rel, digest, found, is_hit, problem in scanned:
        if problem:
            omitted.append({"path": rel, "reason_code": problem})
            continue
        count += 1
        if is_hit:
            cache_hits += 1
        if digest:
            cached_files[rel] = {
                "sha256": digest,
                "findings": [asdict(f) for f in found],
            }
        findings.extend(found)
    return findings, cached_files, cache_hits, count, omitted


def scan_tree(
    root: Path,
    exclude: set[str] | None = None,
    engine: str = "auto",
    cache_path: Path | None = None,
    *,
    files: Iterable[Path] | None = None,
) -> dict:
    """engine: 'auto' (= python) | 'python' | 'rust' (experimental, opt-in).
    The Rust engine uses a separate copy of the rules that is NOT kept in
    sync with RULES (no lookarounds, no `unless`), so it can disagree with
    the Python engine. It is never selected automatically.
    cache_path: optional JSON file of per-file results keyed by content hash;
    unchanged files are not rescanned (Python engine only)."""
    root = root.resolve()
    if engine == "rust":
        from . import sensors_rs as _rs  # built wheel (sensors_rs.pyd)

        report = dict(_rs.scan_tree_py(str(root), sorted(exclude) if exclude else None))
        report["by_language"] = _by_language(report["findings"])
        return report
    cache = _load_cache(cache_path) if cache_path else None
    unreadable = []
    source = (
        files
        if files is not None
        else iter_source_files(root, exclude, omitted=unreadable)
    )
    findings, cached_files, cache_hits, count, omitted = _scan_files_python(
        root, source, cache
    )
    if cache_path:
        _save_cache(
            cache_path, {"ruleset": _ruleset_fingerprint(), "files": cached_files}
        )
    findings = _dedupe_sorted(findings)
    return {
        "schema": "factory.security-sensor-findings.v1",
        "root": str(root),
        "files_scanned": count,
        "omitted": unreadable + omitted,
        "cache_hits": cache_hits,
        "finding_count": len(findings),
        "engine": "python",
        "by_language": _by_language(findings),
        "findings": [_finding_dict(f, root) for f in findings],
    }


_LEVEL_ORDER = {"error": 0, "warning": 1, "note": 2}


def _dedupe_sorted(findings: list[Finding]) -> list[Finding]:
    """Drop exact duplicates (same file, line, rule); order by severity, then
    file, line and rule so output and SARIF are stable and errors come first."""
    unique = {(f.uri, f.line, f.rule_id): f for f in findings}
    return sorted(
        unique.values(),
        key=lambda f: (_LEVEL_ORDER.get(f.level, 3), f.uri, f.line, f.rule_id),
    )


def _ruleset_fingerprint() -> str:
    blob = json.dumps(
        {
            lang: [(r["rule_id"], r["pattern"], r.get("unless")) for r in rules]
            for lang, rules in sorted(RULES.items())
        },
        sort_keys=True,
    )
    return hashlib.sha256(b"utf8-sig-strict-v1:" + blob.encode()).hexdigest()


def _load_cache(cache_path: Path | None) -> dict:
    """Per-file results keyed by content hash. Any ruleset change, corrupt file
    or schema mismatch discards the whole cache (never serves stale findings)."""
    if not cache_path:
        return {}
    try:
        data = json.loads(Path(cache_path).read_text(encoding="utf-8"))
        if data.get("ruleset") == _ruleset_fingerprint():
            return data["files"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return {}


def _save_cache(cache_path: Path, data: dict) -> None:
    try:
        Path(cache_path).write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
    except OSError:
        pass  # a cache that cannot be written only costs speed


def _by_language(findings) -> dict:
    counts = dict.fromkeys(EXT_LANG.values(), 0)
    for item in findings:
        path = item["uri"] if isinstance(item, dict) else item.uri
        if lang := EXT_LANG.get(Path(path).suffix.lower()):
            counts[lang] += 1
    return counts


def _finding_dict(f: Finding, root: Path) -> dict:
    d = asdict(f)
    d["uri"] = (
        str(Path(f.uri).relative_to(root)).replace("\\", "/")
        if str(f.uri).startswith(str(root))
        else f.uri
    )
    # rebind digest to the relativized form so both engines agree byte-for-byte
    d["sha256"] = hashlib.sha256(
        f"{d['uri']}:{d['line']}:{d['rule_id']}:{d['snippet']}".encode()
    ).hexdigest()
    return d


def to_sarif(report: dict) -> dict:
    rules_by_lang = {}
    for lang, rules in RULES.items():
        for r in rules:
            rules_by_lang[r["rule_id"]] = r
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "code-factory-security-sensors",
                        "informationUri": "https://github.com/zrk222/code-factory",
                        "rules": [
                            {
                                "id": rid,
                                "shortDescription": {"text": r["message"]},
                                "properties": {"cwe": r["cwe"]},
                            }
                            for rid, r in sorted(rules_by_lang.items())
                        ],
                    }
                },
                "invocations": [{"executionSuccessful": not report.get("omitted")}],
                "properties": {"omitted": report.get("omitted", [])},
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": f["level"],
                        "message": {"text": f["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f["uri"]},
                                    "region": {"startLine": f["line"]},
                                }
                            }
                        ],
                    }
                    for f in report["findings"]
                ],
            }
        ],
    }


def compile_patterns() -> None:
    """Called once at import by callers; keeps RULES declarative."""
    import re

    for rules in RULES.values():
        for r in rules:
            r["_re"] = re.compile(r["pattern"])
            r["_unless"] = re.compile(r["unless"]) if r.get("unless") else None


compile_patterns()
