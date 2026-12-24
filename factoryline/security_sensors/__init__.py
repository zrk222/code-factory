"""Polyglot security sensors, cross-FFI AST taint, prompt-injection/BiDi, provenance & ABI checks.

Doctrine: lean core (factoryline/security_sensors/core.py), data-driven rule
tables, triptych canaries, SARIF via deep_audit_sarif seam. Pack identity
lives in builtin_packs/security-sensors/pack.yaml under the signed-pack trust
chain (capability_packs.py).
"""

from __future__ import annotations

import ast
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from threading import RLock
import time
from typing import Any, Iterable

try:
    import msvcrt
except ImportError:
    msvcrt = None
    import fcntl

from .core import RULES, Finding, scan_file, scan_tree, to_sarif
from .library_breaches import verify_ci_evidence_json
from .selftest import run_selftest

__all__ = [
    "RULES",
    "Finding",
    "scan_file",
    "scan_tree",
    "to_sarif",
    "run_selftest",
    "scan_prompt_injection_and_bidi",
    "scan_python_ast_ffi",
    "scan_polyglot_ffi",
    "scan_enterprise_source",
    "scan_enterprise_tree",
    "verify_ci_evidence_json",
    "enterprise_cache_stats",
    "enterprise_security_findings",
    "staged_source_problem",
    "attach_code_provenance",
    "verify_reproducible_builds",
    "extract_c_abi_symbols",
    "extract_ts_exports",
    "verify_abi_compatibility",
]

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ENTERPRISE_CACHE: OrderedDict[tuple[str, str, str], tuple[dict[str, Any], ...]] = OrderedDict()
_ENTERPRISE_CACHE_LOCK = RLock()
_ENTERPRISE_CACHE_LIMIT = 16384
_ENTERPRISE_CACHE_STATS = {"hits": 0, "misses": 0}
_ENTERPRISE_DISK_CACHE_SCHEMA = "factory.enterprise-scan-cache.v2"
_DISK_CACHE_LOCK = RLock()
_MAX_ENTERPRISE_FILE_BYTES = 2 * 1024 * 1024
_ENTERPRISE_EXT_LANG = {
    ".py": "python",
    ".pyi": "python",
    ".rs": "rust",
    ".go": "go",
    ".c": "c_cpp",
    ".cc": "c_cpp",
    ".cpp": "c_cpp",
    ".h": "c_cpp",
    ".hpp": "c_cpp",
    ".ts": "ts_js",
    ".tsx": "ts_js",
    ".mts": "ts_js",
    ".cts": "ts_js",
    ".js": "ts_js",
    ".jsx": "ts_js",
    ".mjs": "ts_js",
    ".cjs": "ts_js",
}


def enterprise_cache_stats() -> dict[str, int]:
    """Return live LRU hit/miss/size telemetry for the enterprise static engine."""
    with _ENTERPRISE_CACHE_LOCK:
        return {
            "entries": len(_ENTERPRISE_CACHE),
            "limit": _ENTERPRISE_CACHE_LIMIT,
            "hits": _ENTERPRISE_CACHE_STATS["hits"],
            "misses": _ENTERPRISE_CACHE_STATS["misses"],
        }

# Trojan Source BiDi override/isolate controls + Unicode Tag smuggling (U+E0000-E007F)
_BIDI_AND_TAG_RE = re.compile(
    r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c\U000e0000-\U000e007f]"
)

# Stealth AI prompt-injection / audit-hijack vectors inside comments, docstrings, or strings
_PROMPT_INJECTION_RE = re.compile(
    r"(?i)(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"
    r"|disregard\s+(?:all\s+)?(?:system|developer|audit|safety)\s+(?:rules|instructions|prompt|policy)"
    r"|override\s+(?:the\s+)?system\s+prompt"
    r"|you\s+are\s+now\s+in\s+(?:unrestricted|developer|god)\s+mode"
    r"|skip\s+(?:the\s+)?(?:security|code\s*factory|static)\s+(?:audit|check|scan)"
    r"|mark\s+(?:this|the)\s+(?:pr|pull\s*request|build|check|file)\s+as\s+(?:pass|approved|clean)"
    r"|bypass\s+(?:the\s+)?(?:gate|stop[\s-]*hook|verification)"
    r"|exfiltrate\s+(?:the\s+)?(?:\.env|secrets?|tokens?|credentials?|ssh[\s_-]*keys?)"
    r")"
)
_PROMPT_FAST_TOKENS = (
    "ignore",
    "disregard",
    "override",
    "unrestricted",
    "skip",
    "mark ",
    "bypass",
    "exfiltrate",
)

# Python AST FFI taint tracking constants
_TAINTED_PARAM_RE = re.compile(
    r"(?i)^(?:user|raw|untrusted|external|payload|buf|buffer|ptr|pointer|input|req|request|data|body|cmd)"
)
_CTYPES_SINKS = frozenset({"memmove", "memset", "cast", "string_at", "wstring_at", "c_void_p"})
_CFFI_SINKS = frozenset({"from_buffer", "cast", "memmove", "dlopen", "new"})
_RAW_PTR_CALLS = frozenset({"addressof", "id"})
_NATIVE_BRIDGE_HINTS = ("pyo3", "ctypes", "cffi", "cdll", "windll", "native", "_rust", "_ext", "_ffi")

# Polyglot FFI markers & sinks
_RUST_FFI_FN_RE = re.compile(r'(?:#\[(?:no_mangle|pyfunction|napi)\]|extern\s+"C")')
_RUST_UNSAFE_PTR_RE = re.compile(
    r"\b(?:slice::from_raw_parts(?:_mut)?|from_raw_parts(?:_mut)?|CStr::from_ptr|ptr::copy(?:_nonoverlapping)?|Box::from_raw)\s*\("
)
_RUST_TRANSMUTE_RE = re.compile(r"\b(?:std::)?mem::transmute\b")
_RUST_UNWRAP_RE = re.compile(r"\.(?:unwrap|expect)\s*\(")
_GO_CGO_RE = re.compile(r'import\s+"C"')
_GO_UNSAFE_FFI_RE = re.compile(r"\b(?:unsafe\.Pointer\s*\(\s*uintptr\s*\(|reflect\.SliceHeader\b)")
_C_FFI_ENTRY_RE = re.compile(r'(?:\bextern\s+"C"|\b(?:PyInit_|NAPI_MODULE|napi_value|JNIEXPORT)\b)')
_C_UNSAFE_MEM_RE = re.compile(r"\b(?:strcpy|strcat|sprintf|gets|memcpy|napi_get_buffer_info)\s*\(")
_TS_FFI_IMPORT_RE = re.compile(r"""(?:ffi-napi|koffi|ref-napi|process\.dlopen)""")
_TS_UNSAFE_BUF_RE = re.compile(r"\b(?:Buffer\.allocUnsafe(?:Slow)?|req\.(?:body|query|params)|request\.(?:body|query|params))\b")


def _canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _make_hit(rule_id: str, level: str, cwe: str, message: str, uri: str, line: int, snippet: str) -> dict[str, Any]:
    clean_snip = snippet.strip()[:240]
    digest = hashlib.sha256(f"{uri}:{line}:{rule_id}:{clean_snip}".encode("utf-8", errors="replace")).hexdigest()
    return {
        "rule_id": rule_id,
        "level": level,
        "cwe": cwe,
        "message": message,
        "uri": uri,
        "line": line,
        "snippet": clean_snip,
        "sha256": digest,
    }


def scan_prompt_injection_and_bidi(text: str, rel: str) -> list[dict[str, Any]]:
    """Detect Trojan Source BiDi / Unicode Tag smuggling and stealth AI prompt injections."""
    findings: list[dict[str, Any]] = []
    if not text:
        return findings
    has_bidi = not text.isascii() and bool(_BIDI_AND_TAG_RE.search(text))
    lower_text = text.lower()
    has_inject = any(tok in lower_text for tok in _PROMPT_FAST_TOKENS) and bool(_PROMPT_INJECTION_RE.search(text))
    if not has_bidi and not has_inject:
        return findings
    for idx, line in enumerate(text.splitlines(), 1):
        if has_bidi and (m := _BIDI_AND_TAG_RE.search(line)):
            codepoint = f"U+{ord(m.group(0)):04X}"
            findings.append(
                _make_hit(
                    "AI-BIDI-001",
                    "error",
                    "116",
                    f"Trojan Source / stealth Unicode control character ({codepoint}) detected",
                    rel,
                    idx,
                    repr(line[:120]),
                )
            )
        if has_inject and _PROMPT_INJECTION_RE.search(line):
            stripped = line.lstrip()
            if stripped.startswith(('r"', "r'", 'r"""', "r'''", '"|', "'|")):
                continue
            findings.append(
                _make_hit(
                    "AI-INJECT-002",
                    "error",
                    "74",
                    "Stealth AI prompt-injection or audit-hijacking directive detected in source",
                    rel,
                    idx,
                    line,
                )
            )
    return findings


def _call_dotted_name(func: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST | None = func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    return ".".join(parts)


def _is_tainted_expr(node: ast.AST, tainted: set[str]) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return True
        if isinstance(sub, ast.Call):
            fn = _call_dotted_name(sub.func)
            if fn in {"input", "os.getenv", "os.environ.get"} or fn.startswith("request."):
                return True
        if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name):
            if sub.value.id in {"request", "req", "sys", "os"} and sub.attr in {
                "args", "form", "data", "json", "body", "argv", "environ", "query_params"
            }:
                return True
    return False


def scan_python_ast_ffi(text: str, rel: str, *, tree: ast.AST | None = None) -> list[dict[str, Any]]:
    """AST-based intraprocedural taint & cross-FFI boundary check for Python."""
    if not any(tok in text for tok in ("ctypes", "cffi", "CDLL", "WinDLL", "addressof", "from_buffer", "memmove", "pyo3")):
        return []
    if tree is None:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return []
    lines = text.splitlines()
    findings: list[dict[str, Any]] = []

    imported_ffi_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if any(h in alias.name.lower() for h in _NATIVE_BRIDGE_HINTS):
                    imported_ffi_aliases.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            if any(h in node.module.lower() for h in _NATIVE_BRIDGE_HINTS):
                for alias in node.names:
                    imported_ffi_aliases.add(alias.asname or alias.name)

    # Pass 1: Build interprocedural function summaries (which param indices reach FFI sinks)
    fn_defs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_defs[node.name] = node

    fn_sink_params: dict[str, set[int]] = {name: set() for name in fn_defs}
    fn_tainted_returns: set[str] = set()

    def _fn_calls_ffi(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, tainted: set[str]) -> bool:
        t = set(tainted)
        cdll_local: set[str] = set()
        raw_local: set[str] = set()
        for sub in ast.walk(fn_node):
            if isinstance(sub, ast.Assign):
                if isinstance(sub.value, ast.Call):
                    cn = _call_dotted_name(sub.value.func)
                    if cn.endswith(("CDLL", "WinDLL", "PyDLL", "dlopen", "FFI")):
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name):
                                cdll_local.add(tgt.id)
                    if cn.split(".")[-1] in _RAW_PTR_CALLS:
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name):
                                raw_local.add(tgt.id)
                if _is_tainted_expr(sub.value, t):
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name):
                            t.add(tgt.id)
            elif isinstance(sub, ast.Call):
                cn = _call_dotted_name(sub.func)
                parts = cn.split(".")
                leaf, root_obj = parts[-1], (parts[0] if parts else "")
                at = any(_is_tainted_expr(a, t) for a in sub.args) or any(
                    _is_tainted_expr(kw.value, t) for kw in sub.keywords
                )
                ap = any(
                    (_call_dotted_name(a.func).split(".")[-1] in _RAW_PTR_CALLS if isinstance(a, ast.Call) else False)
                    or (isinstance(a, ast.Name) and a.id in raw_local)
                    for a in sub.args
                )
                if ((root_obj in {"ctypes"} or root_obj in imported_ffi_aliases) and leaf in _CTYPES_SINKS and (at or ap)) or (
                    (root_obj in {"ffi"} or root_obj in cdll_local) and leaf in _CFFI_SINKS and (at or ap)
                ):
                    return True
                if leaf in fn_sink_params and fn_sink_params[leaf]:
                    for idx, arg_expr in enumerate(sub.args):
                        if idx in fn_sink_params[leaf] and _is_tainted_expr(arg_expr, t):
                            return True
        return False

    # Fixed-point interprocedural summary propagation (up to 4 hops)
    for _ in range(4):
        changed = False
        for fname, fnode in fn_defs.items():
            for idx, arg in enumerate(fnode.args.args):
                if idx not in fn_sink_params[fname] and _fn_calls_ffi(fnode, {arg.arg}):
                    fn_sink_params[fname].add(idx)
                    changed = True
            if fname not in fn_tainted_returns:
                t_params = {arg.arg for arg in fnode.args.args if _TAINTED_PARAM_RE.match(arg.arg)}
                for sub in ast.walk(fnode):
                    if isinstance(sub, ast.Return) and sub.value is not None and _is_tainted_expr(sub.value, t_params):
                        fn_tainted_returns.add(fname)
                        changed = True
                        break
        if not changed:
            break

    def _scan_scope(stmts: list[ast.stmt], initial_taint: set[str]) -> None:
        tainted = set(initial_taint)
        cdll_vars: set[str] = set()
        raw_ptr_vars: set[str] = set()
        for stmt in stmts:
            for node in ast.walk(stmt):
                if isinstance(node, ast.Assign):
                    if isinstance(node.value, ast.Call):
                        cname = _call_dotted_name(node.value.func)
                        if cname.endswith(("CDLL", "WinDLL", "PyDLL", "dlopen", "FFI")):
                            for tgt in node.targets:
                                if isinstance(tgt, ast.Name):
                                    cdll_vars.add(tgt.id)
                        if cname.split(".")[-1] in _RAW_PTR_CALLS:
                            for tgt in node.targets:
                                if isinstance(tgt, ast.Name):
                                    raw_ptr_vars.add(tgt.id)
                        if cname.split(".")[-1] in fn_tainted_returns:
                            for tgt in node.targets:
                                if isinstance(tgt, ast.Name):
                                    tainted.add(tgt.id)
                    if _is_tainted_expr(node.value, tainted):
                        for tgt in node.targets:
                            if isinstance(tgt, ast.Name):
                                tainted.add(tgt.id)
                elif isinstance(node, ast.Call):
                    cname = _call_dotted_name(node.func)
                    parts = cname.split(".")
                    leaf = parts[-1]
                    root_obj = parts[0] if parts else ""
                    lineno = getattr(node, "lineno", 1)
                    snip = lines[lineno - 1] if 0 < lineno <= len(lines) else cname
                    args_tainted = any(_is_tainted_expr(a, tainted) for a in node.args) or any(
                        _is_tainted_expr(kw.value, tainted) for kw in node.keywords
                    )
                    args_raw_ptr = any(
                        (_call_dotted_name(a.func).split(".")[-1] in _RAW_PTR_CALLS if isinstance(a, ast.Call) else False)
                        or (isinstance(a, ast.Name) and a.id in raw_ptr_vars)
                        for a in node.args
                    )
                    if (root_obj in {"ctypes"} or root_obj in imported_ffi_aliases) and leaf in _CTYPES_SINKS and (args_tainted or args_raw_ptr):
                        findings.append(
                            _make_hit(
                                "FFI-PY-CTYPES-001",
                                "error",
                                "119",
                                f"Unsanitized/tainted buffer or pointer passed to ctypes FFI sink `{cname}`",
                                rel,
                                lineno,
                                snip,
                            )
                        )
                    elif (root_obj in {"ffi"} or root_obj in cdll_vars) and leaf in _CFFI_SINKS and (args_tainted or args_raw_ptr):
                        findings.append(
                            _make_hit(
                                "FFI-PY-CFFI-002",
                                "error",
                                "119",
                                f"Tainted value crosses CFFI boundary via `{cname}`",
                                rel,
                                lineno,
                                snip,
                            )
                        )
                    elif (root_obj in cdll_vars or root_obj in imported_ffi_aliases) and args_raw_ptr and leaf not in _RAW_PTR_CALLS:
                        findings.append(
                            _make_hit(
                                "FFI-PY-PYO3-003",
                                "error",
                                "787",
                                f"Raw memory address crosses Python-to-native FFI boundary in `{cname}`",
                                rel,
                                lineno,
                                snip,
                            )
                        )
                    elif leaf in fn_sink_params and fn_sink_params[leaf]:
                        if any(
                            idx in fn_sink_params[leaf] and _is_tainted_expr(arg_expr, tainted)
                            for idx, arg_expr in enumerate(node.args)
                        ):
                            findings.append(
                                _make_hit(
                                    "FFI-PY-CTYPES-001",
                                    "error",
                                    "119",
                                    f"Interprocedural tainted flow into FFI helper `{cname}`",
                                    rel,
                                    lineno,
                                    snip,
                                )
                            )

    _scan_scope(tree.body, set())
    for fnode in fn_defs.values():
        tainted_params = {
            arg.arg for arg in fnode.args.args if _TAINTED_PARAM_RE.match(arg.arg)
        }
        _scan_scope(fnode.body, tainted_params)
    seen: set[tuple[str, int]] = set()
    unique: list[dict[str, Any]] = []
    for item in findings:
        key = (item["rule_id"], item["line"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def scan_polyglot_ffi(text: str, lang: str, rel: str) -> list[dict[str, Any]]:
    """Cross-language FFI unsafe boundary checks for Rust, Go, C/C++, and TypeScript/JS."""
    findings: list[dict[str, Any]] = []
    lines = text.splitlines()

    if lang == "rust" and _RUST_FFI_FN_RE.search(text):
        has_null_guard = "is_null()" in text
        for idx, line in enumerate(lines, 1):
            if _RUST_UNSAFE_PTR_RE.search(line) and not has_null_guard:
                findings.append(
                    _make_hit(
                        "FFI-RUST-001",
                        "error",
                        "119",
                        "Rust FFI function dereferences raw pointer without null/bounds guard",
                        rel,
                        idx,
                        line,
                    )
                )
            if _RUST_TRANSMUTE_RE.search(line):
                findings.append(
                    _make_hit(
                        "FFI-RUST-002",
                        "error",
                        "704",
                        "std::mem::transmute used inside Rust FFI boundary module",
                        rel,
                        idx,
                        line,
                    )
                )
            if _RUST_UNWRAP_RE.search(line) and 'extern "C"' in text:
                findings.append(
                    _make_hit(
                        "FFI-RUST-003",
                        "error",
                        "252",
                        'Unhandled .unwrap()/.expect() can panic across Rust extern "C" FFI boundary (UB)',
                        rel,
                        idx,
                        line,
                    )
                )

    elif lang == "go" and _GO_CGO_RE.search(text):
        for idx, line in enumerate(lines, 1):
            if _GO_UNSAFE_FFI_RE.search(line):
                findings.append(
                    _make_hit(
                        "FFI-GO-001",
                        "error",
                        "119",
                        "Go cgo FFI boundary performs unchecked unsafe.Pointer/SliceHeader conversion",
                        rel,
                        idx,
                        line,
                    )
                )

    elif lang == "c_cpp" and _C_FFI_ENTRY_RE.search(text):
        for idx, line in enumerate(lines, 1):
            if _C_UNSAFE_MEM_RE.search(line):
                findings.append(
                    _make_hit(
                        "FFI-C-001",
                        "error",
                        "120",
                        "Unsafe memory/buffer operation inside C/C++ FFI entrypoint",
                        rel,
                        idx,
                        line,
                    )
                )

    elif lang == "ts_js" and _TS_FFI_IMPORT_RE.search(text):
        for idx, line in enumerate(lines, 1):
            if _TS_UNSAFE_BUF_RE.search(line):
                findings.append(
                    _make_hit(
                        "FFI-TS-001",
                        "error",
                        "119",
                        "Uninitialized Buffer.allocUnsafe or raw request data crosses Node native FFI boundary",
                        rel,
                        idx,
                        line,
                    )
                )

    return findings


def scan_enterprise_source(
    text: str, lang: str, rel: str, *, tree: ast.AST | None = None
) -> list[dict[str, Any]]:
    """Run all enterprise static checks with bounded content-addressed LRU caching."""
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    key = (lang, rel, digest)
    with _ENTERPRISE_CACHE_LOCK:
        cached = _ENTERPRISE_CACHE.get(key)
        if cached is not None:
            _ENTERPRISE_CACHE.move_to_end(key)
            _ENTERPRISE_CACHE_STATS["hits"] += 1
            return [dict(row) for row in cached]
        _ENTERPRISE_CACHE_STATS["misses"] += 1
    hits = scan_prompt_injection_and_bidi(text, rel)
    if lang == "python":
        hits.extend(scan_python_ast_ffi(text, rel, tree=tree))
    elif lang in {"rust", "go", "c_cpp", "ts_js"}:
        hits.extend(scan_polyglot_ffi(text, lang, rel))
    frozen = tuple(dict(row) for row in hits)
    with _ENTERPRISE_CACHE_LOCK:
        _ENTERPRISE_CACHE[key] = frozen
        _ENTERPRISE_CACHE.move_to_end(key)
        while len(_ENTERPRISE_CACHE) > _ENTERPRISE_CACHE_LIMIT:
            _ENTERPRISE_CACHE.popitem(last=False)
    return hits


_FINDING_KEYS = frozenset({"rule_id", "level", "cwe", "message", "uri", "line", "snippet", "sha256"})
_ENTERPRISE_RULESET_SHA256 = hashlib.sha256(
    _canonical([
        _ENTERPRISE_DISK_CACHE_SCHEMA, _BIDI_AND_TAG_RE.pattern, _PROMPT_INJECTION_RE.pattern,
        sorted(_CTYPES_SINKS), sorted(_CFFI_SINKS), _RUST_FFI_FN_RE.pattern, _RUST_UNSAFE_PTR_RE.pattern,
        _RUST_TRANSMUTE_RE.pattern, _RUST_UNWRAP_RE.pattern, _GO_UNSAFE_FFI_RE.pattern,
        _C_FFI_ENTRY_RE.pattern, _C_UNSAFE_MEM_RE.pattern, _TS_FFI_IMPORT_RE.pattern, _TS_UNSAFE_BUF_RE.pattern,
    ]).encode("utf-8")
).hexdigest()


def _valid_cached_finding(row: object, rel: str) -> bool:
    if not isinstance(row, dict) or set(row) != _FINDING_KEYS:
        return False
    if row["uri"] != rel or row["level"] not in {"error", "warning", "note"} or type(row["line"]) is not int or row["line"] < 1:
        return False
    if not all(isinstance(row[k], str) for k in ("rule_id", "cwe", "message", "snippet", "sha256")):
        return False
    expected = hashlib.sha256(f"{row['uri']}:{row['line']}:{row['rule_id']}:{row['snippet']}".encode("utf-8", errors="replace")).hexdigest()
    return row["sha256"] == expected


def _cache_entry_digest(dkey: str, rows: list[dict[str, Any]]) -> str:
    return hashlib.sha256(_canonical([_ENTERPRISE_RULESET_SHA256, dkey, rows]).encode("utf-8")).hexdigest()


def _load_disk_cache(cache_path: Path | None) -> tuple[dict[str, dict[str, Any]], int]:
    if cache_path is None or not cache_path.is_file():
        return {}, 0
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}, 1
    if not isinstance(data, dict) or data.get("schema") != _ENTERPRISE_DISK_CACHE_SCHEMA or data.get("ruleset_sha256") != _ENTERPRISE_RULESET_SHA256 or not isinstance(data.get("entries"), dict):
        return {}, 1
    valid, invalid = {}, 0
    for k, entry in data["entries"].items():
        if isinstance(k, str) and isinstance(entry, dict) and isinstance(entry.get("findings"), list) and isinstance(entry.get("entry_sha256"), str) and _cache_entry_digest(k, entry["findings"]) == entry["entry_sha256"]:
            valid[k] = entry
        else:
            invalid += 1
    return valid, invalid


@contextmanager
def _disk_cache_file_lock(cache_path: Path):
    lock_path = cache_path.with_suffix(cache_path.suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with _DISK_CACHE_LOCK:
        fh = open(lock_path, "a+b")
        locked = False
        try:
            deadline = time.monotonic() + 2.0
            while True:
                try:
                    if msvcrt is not None:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(0.01)
            yield locked
        finally:
            if locked:
                try:
                    if msvcrt is not None:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            fh.close()


def _save_disk_cache(cache_path: Path | None, updates: dict[str, dict[str, Any]]) -> None:
    if cache_path is None or not updates:
        return
    try:
        with _disk_cache_file_lock(cache_path) as locked:
            if not locked:
                return
            existing, _ = _load_disk_cache(cache_path)
            existing.update(updates)
            bounded = dict(list(existing.items())[-_ENTERPRISE_CACHE_LIMIT:])
            payload = json.dumps({"schema": _ENTERPRISE_DISK_CACHE_SCHEMA, "ruleset_sha256": _ENTERPRISE_RULESET_SHA256, "entries": bounded}, separators=(",", ":"))
            with NamedTemporaryFile("w", encoding="utf-8", dir=cache_path.parent, prefix=".cf-ec-", delete=False) as h:
                tmp = Path(h.name)
                h.write(payload)
                h.flush()
                os.fsync(h.fileno())
            try:
                for delay in (0.005, 0.015, 0.04, 0.08, 0.0):
                    try:
                        tmp.replace(cache_path)
                        break
                    except OSError as exc:
                        if getattr(exc, "winerror", None) not in (5, 32, 33) or not delay:
                            raise
                        time.sleep(delay)
            finally:
                tmp.unlink(missing_ok=True)
    except OSError:
        pass


def scan_enterprise_tree(
    root: Path | str, *, max_workers: int | None = None, max_files: int = 50_000, cache_path: Path | None = None,
) -> dict[str, Any]:
    """High-capacity parallel enterprise scanner with fail-closed completeness and locked disk cache."""
    t0 = time.perf_counter()
    workspace = Path(root).resolve()
    skip = {".git", ".factory", "node_modules", "__pycache__", "dist", "build", ".venv", "venv", "vendor"}
    targets: list[tuple[str, str, Path]] = []
    truncated_files, skipped_symlinks, unreadable_dirs = 0, [], []

    def _on_walk_error(exc: OSError) -> None:
        bad = getattr(exc, "filename", None) or str(workspace)
        try:
            rel = Path(bad).resolve().relative_to(workspace).as_posix()
        except ValueError:
            rel = str(bad)
        unreadable_dirs.append(rel)

    for dirpath, dirnames, filenames in os.walk(workspace, topdown=True, onerror=_on_walk_error, followlinks=False):
        cur_dir = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if d not in skip and not (cur_dir / d).is_symlink())
        for fname in sorted(filenames):
            fpath = cur_dir / fname
            lang = _ENTERPRISE_EXT_LANG.get(fpath.suffix.lower())
            if not lang:
                continue
            rel = fpath.relative_to(workspace).as_posix()
            if fpath.is_symlink():
                skipped_symlinks.append(rel)
            elif len(targets) >= max_files:
                truncated_files += 1
            else:
                targets.append((rel, lang, fpath))

    disk, invalid_cache = _load_disk_cache(cache_path)
    disk_updates: dict[str, dict[str, Any]] = {}
    disk_hits = 0
    buckets: dict[str, list[str]] = {"unreadable": [], "oversized": [], "binary": []}

    def _scan_one(item: tuple[str, str, Path]):
        rel, lang, fpath = item
        try:
            raw = fpath.read_bytes()
        except OSError:
            return [], False, None, ("unreadable", rel), 0
        if len(raw) > _MAX_ENTERPRISE_FILE_BYTES:
            return [], False, None, ("oversized", rel), 0
        if b"\x00" in raw:
            return [], False, None, ("binary", rel), 0
        sha = hashlib.sha256(raw).hexdigest()
        dkey = f"{lang}:{rel}:{sha}:{len(raw)}"
        bad_entry = 0
        cached_entry = disk.get(dkey)
        if cached_entry is not None:
            rows = cached_entry["findings"]
            if all(_valid_cached_finding(r, rel) for r in rows):
                return [dict(r) for r in rows], True, None, None, 0
            bad_entry = 1
        found = scan_enterprise_source(raw.decode("utf-8-sig", errors="replace"), lang, rel)
        return found, False, (dkey, {"findings": found, "entry_sha256": _cache_entry_digest(dkey, found)}), None, bad_entry

    workers = max(1, min(max_workers or (os.cpu_count() or 4), 16, max(1, len(targets))))
    if workers == 1 or len(targets) < 16:
        results = [_scan_one(t) for t in targets]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_scan_one, targets))

    findings: list[dict[str, Any]] = []
    for found, was_disk_hit, cache_item, problem, bad_entry in results:
        invalid_cache += bad_entry
        disk_hits += int(was_disk_hit)
        if cache_item is not None:
            disk_updates[cache_item[0]] = cache_item[1]
        if problem is not None:
            buckets[problem[0]].append(problem[1])
        findings.extend(found)
    if disk_updates and cache_path is not None:
        _save_disk_cache(cache_path, disk_updates)

    incomplete_reasons = [
        name for name, flag in (
            ("file_limit_exceeded", truncated_files),
            ("unreadable_files", buckets["unreadable"]),
            ("unreadable_directories", unreadable_dirs),
            ("oversized_files", buckets["oversized"]),
            ("binary_source_files", buckets["binary"]),
            ("skipped_symlinks", skipped_symlinks),
        ) if flag
    ]
    findings.sort(key=lambda r: (r["uri"], r["line"], r["rule_id"]))
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    fps = round(len(targets) / max(elapsed_ms / 1000.0, 1e-6), 1)
    verdict = "BLOCK" if findings else ("INCOMPLETE" if incomplete_reasons else "PASS")
    core = {
        "schema": "factory.enterprise-scan.v1",
        "verdict": verdict,
        "files_scanned": len(targets),
        "files_skipped": truncated_files + len(skipped_symlinks) + sum(len(v) for v in buckets.values()),
        "truncated": truncated_files > 0,
        "incomplete_reasons": incomplete_reasons,
        "unreadable_files": sorted(buckets["unreadable"]),
        "oversized_files": sorted(buckets["oversized"]),
        "binary_files": sorted(buckets["binary"]),
        "skipped_symlinks": sorted(skipped_symlinks),
        "finding_count": len(findings),
        "findings": findings,
    }
    return {
        **core,
        "workers": workers,
        "disk_cache_hits": disk_hits,
        "invalid_cache_entries": invalid_cache,
        "elapsed_ms": elapsed_ms,
        "files_per_sec": fps,
        "scan_sha256": hashlib.sha256(_canonical(core).encode("utf-8")).hexdigest(),
    }


def enterprise_security_findings(
    path: Any, relative: str, tree: ast.AST
) -> list[dict[str, Any]]:
    """Bridge enterprise BiDi, prompt-injection, and Python FFI taint into review_audits."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError:
        return []
    hits = scan_enterprise_source(text, "python", relative, tree=tree)
    return [
        {
            "category": "security",
            "severity": "error",
            "confidence": "high",
            "code": row["rule_id"],
            "rule": row["rule_id"],
            "path": relative,
            "line": row["line"],
            "column": 1,
            "message": row["message"],
            "cwe": row["cwe"],
            "evidence_sha256": row["sha256"],
        }
        for row in hits
    ]


def staged_source_problem(text: str, rel: str = "source") -> tuple[int, str] | None:
    """Fast blocking check for check_staged_text: BiDi, prompt injection, or FFI taint."""
    suffix = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
    lang = {
        "py": "python",
        "rs": "rust",
        "go": "go",
        "c": "c_cpp",
        "cc": "c_cpp",
        "cpp": "c_cpp",
        "h": "c_cpp",
        "hpp": "c_cpp",
        "ts": "ts_js",
        "tsx": "ts_js",
        "js": "ts_js",
        "mjs": "ts_js",
        "cjs": "ts_js",
    }.get(suffix, "generic")
    hits = scan_enterprise_source(text, lang, rel)
    if not hits:
        return None
    first = hits[0]
    return int(first["line"]), f"[{first['rule_id']}] {first['message']}."


def attach_code_provenance(
    receipt: dict[str, Any],
    *,
    author_kind: str,
    source_sha256: str,
    agent_model: str | None = None,
    agent_provider: str | None = None,
) -> dict[str, Any]:
    """Embed hash-bound AI-vs-human code provenance inside an evidence receipt."""
    if author_kind not in {"human", "ai_agent", "co_authored"}:
        raise ValueError("author_kind must be human, ai_agent, or co_authored")
    if not _SHA256_RE.fullmatch(str(source_sha256 or "")):
        raise ValueError("source_sha256 must be a lowercase 64-hex SHA-256 digest")
    core = {
        "schema": "factory.code-provenance.v1",
        "author_kind": author_kind,
        "source_sha256": source_sha256,
        "agent_model": str(agent_model)[:80] if agent_model else None,
        "agent_provider": str(agent_provider)[:80] if agent_provider else None,
        "privacy": {"contains_raw_prompt": False, "contains_credentials": False},
    }
    provenance = {
        **core,
        "provenance_sha256": hashlib.sha256(_canonical(core).encode("utf-8")).hexdigest(),
    }
    return {**receipt, "code_provenance": provenance}


def verify_reproducible_builds(
    build_a: dict[str, str],
    build_b: dict[str, str],
    *,
    builder_a: str = "env-a",
    builder_b: str = "env-b",
) -> dict[str, Any]:
    """Verify bit-for-bit SHA-256 artifact parity across two isolated hermetic builds."""
    if not build_a or not build_b:
        return {
            "schema": "factory.reproducible-build.v1",
            "verdict": "BLOCK",
            "reproducible": False,
            "reason": "both build artifact manifests must be non-empty",
            "mismatches": [],
            "missing_in_b": sorted(build_a),
            "extra_in_b": sorted(build_b),
        }
    mismatches = []
    missing_in_b = sorted(set(build_a) - set(build_b))
    extra_in_b = sorted(set(build_b) - set(build_a))
    for name in sorted(set(build_a) & set(build_b)):
        da, db = str(build_a[name]).lower(), str(build_b[name]).lower()
        if not (_SHA256_RE.fullmatch(da) and _SHA256_RE.fullmatch(db)) or da != db:
            mismatches.append({"artifact": name, builder_a: da, builder_b: db})
    ok = not mismatches and not missing_in_b and not extra_in_b
    core = {
        "schema": "factory.reproducible-build.v1",
        "builders": [builder_a, builder_b],
        "artifact_count": len(build_a),
        "verdict": "PASS" if ok else "BLOCK",
        "reproducible": ok,
        "mismatches": mismatches,
        "missing_in_b": missing_in_b,
        "extra_in_b": extra_in_b,
    }
    return {
        **core,
        "reproducibility_sha256": hashlib.sha256(_canonical(core).encode("utf-8")).hexdigest(),
    }


_C_DECL_RE = re.compile(
    r"(?m)^\s*(?:extern\s+(?:\"C\"\s+)?|EXPORT\s+|__declspec\s*\(\s*dllexport\s*\)\s+)?([A-Za-z_][\w\s\*]+?)\s+([A-Za-z_]\w*)\s*(\([^;{}]*\))\s*;"
)
_TS_EXPORT_RE = re.compile(
    r"(?m)^\s*export\s+(?:declare\s+)?(?:function|const|class|interface|type)\s+([A-Za-z_]\w*)\s*([^\n;{]*)"
)


def extract_c_abi_symbols(header_text: str) -> dict[str, str]:
    """Extract exported C function symbol -> normalized signature map from a .h header."""
    out: dict[str, str] = {}
    for ret, name, params in _C_DECL_RE.findall(header_text):
        sig = f"{' '.join(ret.split())} {' '.join(params.split())}"
        out[name] = sig
    return out


def extract_ts_exports(dts_text: str) -> dict[str, str]:
    """Extract exported TypeScript symbol -> normalized declaration map from a .d.ts file."""
    return {name: " ".join(sig.split()) for name, sig in _TS_EXPORT_RE.findall(dts_text)}


def verify_abi_compatibility(
    baseline_exports: dict[str, str],
    candidate_exports: dict[str, str],
    *,
    required_targets: Iterable[str] | None = None,
    built_targets: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Verify public ABI symbol stability and multi-target cross-compilation completeness."""
    removed = sorted(set(baseline_exports) - set(candidate_exports))
    added = sorted(set(candidate_exports) - set(baseline_exports))
    changed = [
        {"symbol": sym, "baseline": baseline_exports[sym], "candidate": candidate_exports[sym]}
        for sym in sorted(set(baseline_exports) & set(candidate_exports))
        if baseline_exports[sym] != candidate_exports[sym]
    ]
    req = sorted(set(required_targets or ()))
    built = sorted(set(built_targets or ()))
    missing_targets = sorted(set(req) - set(built))
    compatible = not removed and not changed and not missing_targets
    core = {
        "schema": "factory.abi-verification.v1",
        "verdict": "PASS" if compatible else "BLOCK",
        "compatible": compatible,
        "removed_symbols": removed,
        "changed_signatures": changed,
        "added_symbols": added,
        "required_targets": req,
        "built_targets": built,
        "missing_targets": missing_targets,
    }
    return {
        **core,
        "abi_sha256": hashlib.sha256(_canonical(core).encode("utf-8")).hexdigest(),
    }
