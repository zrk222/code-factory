"""Polyglot security sensors, cross-FFI AST taint, prompt-injection/BiDi, provenance & ABI checks.

Rules live in core.py and its data table. The signed pack identity lives in
builtin_packs/security-sensors/pack.yaml (capability_packs.py).
"""

from __future__ import annotations

import ast
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from tempfile import NamedTemporaryFile
from threading import RLock
import time
import tokenize
from typing import Any, Iterable

from .. import fast_ast_nodes
from .core import RULES, Finding, scan_file, scan_tree, to_sarif, _disk_cache_file_lock
from .library_breaches import (
    attach_code_provenance,
    verify_ci_evidence_json,
    verify_abi_compatibility,
    verify_reproducible_builds,
    extract_c_abi_symbols,
    extract_ts_exports,
)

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

_ENTERPRISE_CACHE: OrderedDict[tuple[str, str, str], tuple[dict[str, Any], ...]] = (
    OrderedDict()
)
_ENTERPRISE_CACHE_LOCK = RLock()
_ENTERPRISE_CACHE_LIMIT = 16384
_ENTERPRISE_CACHE_STATS = {"hits": 0, "misses": 0}
_ENTERPRISE_DISK_CACHE_SCHEMA = "factory.enterprise-scan-cache.v2"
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


def run_selftest() -> dict:
    from .selftest import run_selftest as run

    return run()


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
_CTYPES_SINKS = frozenset(
    {"memmove", "memset", "cast", "string_at", "wstring_at", "c_void_p"}
)
_CFFI_SINKS = frozenset({"from_buffer", "cast", "memmove", "dlopen", "new"})
_RAW_PTR_CALLS = frozenset({"addressof", "id"})
_NATIVE_BRIDGE_HINTS = (
    "pyo3",
    "ctypes",
    "cffi",
    "cdll",
    "windll",
    "native",
    "_rust",
    "_ext",
    "_ffi",
)

# Polyglot FFI markers & sinks
_RUST_FFI_FN_RE = re.compile(r'(?:#\[(?:no_mangle|pyfunction|napi)\]|extern\s+"C")')
_RUST_UNSAFE_PTR_RE = re.compile(
    r"\b(?:slice::from_raw_parts(?:_mut)?|from_raw_parts(?:_mut)?|CStr::from_ptr|ptr::copy(?:_nonoverlapping)?|Box::from_raw)\s*\("
)
_RUST_TRANSMUTE_RE = re.compile(r"\b(?:std::)?mem::transmute\b")
_RUST_UNWRAP_RE = re.compile(r"\.(?:unwrap|expect)\s*\(")
_GO_CGO_RE = re.compile(r'import\s+"C"')
_GO_UNSAFE_FFI_RE = re.compile(
    r"\b(?:unsafe\.Pointer\s*\(\s*uintptr\s*\(|reflect\.SliceHeader\b)"
)
_C_FFI_ENTRY_RE = re.compile(
    r'(?:\bextern\s+"C"|\b(?:PyInit_|NAPI_MODULE|napi_value|JNIEXPORT)\b)'
)
_C_UNSAFE_MEM_RE = re.compile(
    r"\b(?:strcpy|strcat|sprintf|gets|memcpy|napi_get_buffer_info)\s*\("
)
_TS_FFI_IMPORT_RE = re.compile(r"""(?:ffi-napi|koffi|ref-napi|process\.dlopen)""")
_TS_UNSAFE_BUF_RE = re.compile(
    r"\b(?:Buffer\.allocUnsafe(?:Slow)?|req\.(?:body|query|params)|request\.(?:body|query|params))\b"
)


def _canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _make_hit(
    rule_id: str, level: str, cwe: str, message: str, uri: str, line: int, snippet: str
) -> dict[str, Any]:
    clean_snip = snippet.strip()[:240]
    digest = hashlib.sha256(
        f"{uri}:{line}:{rule_id}:{clean_snip}".encode("utf-8", errors="replace")
    ).hexdigest()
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


def _has_prompt_injection(text: str) -> bool:
    lower_text = text.lower()
    return any(tok in lower_text for tok in _PROMPT_FAST_TOKENS) and bool(
        _PROMPT_INJECTION_RE.search(text)
    )


def scan_prompt_injection_and_bidi(text: str, rel: str) -> list[dict[str, Any]]:
    """Detect Trojan Source BiDi / Unicode Tag smuggling and stealth AI prompt injections."""
    findings: list[dict[str, Any]] = []
    has_bidi = not text.isascii() and bool(_BIDI_AND_TAG_RE.search(text))
    has_inject = _has_prompt_injection(text)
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
            if fn in {"input", "os.getenv", "os.environ.get"} or fn.startswith(
                "request."
            ):
                return True
        if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name):
            if sub.value.id in {"request", "req", "sys", "os"} and sub.attr in {
                "args",
                "form",
                "data",
                "json",
                "body",
                "argv",
                "environ",
                "query_params",
            }:
                return True
    return False


def _ffi_import_aliases(tree: ast.AST) -> set[str]:
    aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases.update(
                alias.asname or alias.name.split(".")[0]
                for alias in node.names
                if any(hint in alias.name.lower() for hint in _NATIVE_BRIDGE_HINTS)
            )
        elif isinstance(node, ast.ImportFrom) and node.module:
            if any(hint in node.module.lower() for hint in _NATIVE_BRIDGE_HINTS):
                aliases.update(alias.asname or alias.name for alias in node.names)
    return aliases


class _PythonFFIScope:
    def __init__(
        self, initial_taint: set[str], aliases: set[str], tainted_returns: set[str]
    ):
        self.tainted = set(initial_taint)
        self.aliases = aliases
        self.tainted_returns = tainted_returns
        self.handles: set[str] = set()
        self.raw_pointers: set[str] = set()

    def _assign(self, node: ast.Assign) -> None:
        names = {target.id for target in node.targets if isinstance(target, ast.Name)}
        if isinstance(node.value, ast.Call):
            name = _call_dotted_name(node.value.func)
            leaf = name.rsplit(".", 1)[-1]
            if name.endswith(("CDLL", "WinDLL", "PyDLL", "dlopen", "FFI")):
                self.handles.update(names)
            if leaf in _RAW_PTR_CALLS:
                self.raw_pointers.update(names)
            if leaf in self.tainted_returns:
                self.tainted.update(names)
        if _is_tainted_expr(node.value, self.tainted):
            self.tainted.update(names)

    def calls(self, nodes: Iterable[ast.AST]) -> Iterable[ast.Call]:
        for node in nodes:
            if isinstance(node, ast.Assign):
                self._assign(node)
            elif isinstance(node, ast.Call):
                yield node

    def _is_raw_pointer(self, arg: ast.AST) -> bool:
        if isinstance(arg, ast.Call):
            return _call_dotted_name(arg.func).rsplit(".", 1)[-1] in _RAW_PTR_CALLS
        return isinstance(arg, ast.Name) and arg.id in self.raw_pointers

    def direct_sink(
        self, call: ast.Call, name: str, *, include_native: bool
    ) -> str | None:
        parts = name.split(".")
        root, leaf = parts[0], parts[-1]
        raw = any(self._is_raw_pointer(arg) for arg in call.args)
        unsafe = (
            raw
            or any(_is_tainted_expr(arg, self.tainted) for arg in call.args)
            or any(_is_tainted_expr(kw.value, self.tainted) for kw in call.keywords)
        )
        if (
            unsafe
            and leaf in _CTYPES_SINKS
            and (root == "ctypes" or root in self.aliases)
        ):
            return "ctypes"
        if unsafe and leaf in _CFFI_SINKS and (root == "ffi" or root in self.handles):
            return "cffi"
        if (
            include_native
            and raw
            and leaf not in _RAW_PTR_CALLS
            and (root in self.handles or root in self.aliases)
        ):
            return "native"
        return None

    def helper_sink(
        self, call: ast.Call, name: str, sink_params: dict[str, set[int]]
    ) -> bool:
        indices = sink_params.get(name.rsplit(".", 1)[-1])
        if not indices:
            return False
        return any(
            index in indices and _is_tainted_expr(arg, self.tainted)
            for index, arg in enumerate(call.args)
        )


def _fn_calls_ffi(
    fn_nodes: list[ast.AST],
    param: str,
    aliases: set[str],
    sink_params: dict[str, set[int]],
) -> bool:
    scope = _PythonFFIScope({param}, aliases, set())
    for call in scope.calls(fn_nodes):
        name = _call_dotted_name(call.func)
        if scope.direct_sink(call, name, include_native=False) or scope.helper_sink(
            call, name, sink_params
        ):
            return True
    return False


def _ffi_tainted_params(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    return {arg.arg for arg in node.args.args if _TAINTED_PARAM_RE.match(arg.arg)}


def _tree_has_ffi_call_candidate(nodes: list[ast.AST], aliases: set[str]) -> bool:
    handle_suffixes = ("CDLL", "WinDLL", "PyDLL", "dlopen", "FFI")
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        name = _call_dotted_name(node.func)
        if not name:
            continue
        parts = name.split(".")
        root, leaf = parts[0], parts[-1]
        if (
            leaf in _CTYPES_SINKS
            or leaf in _CFFI_SINKS
            or root in aliases
            or name.endswith(handle_suffixes)
        ):
            return True
    return False


def _summarize_python_ffi(
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    fn_nodes: dict[str, list[ast.AST]],
    aliases: set[str],
) -> tuple[dict[str, set[int]], set[str]]:
    sink_params: dict[str, set[int]] = {name: set() for name in functions}
    tainted_returns: set[str] = set()
    # Preserve the four-pass bound and propagate each summary as it is found.
    for _ in range(4):
        changed = False
        for name, node in functions.items():
            nodes = fn_nodes[name]
            for index, arg in enumerate(node.args.args):
                if index not in sink_params[name] and _fn_calls_ffi(
                    nodes, arg.arg, aliases, sink_params
                ):
                    sink_params[name].add(index)
                    changed = True
            if name not in tainted_returns:
                params = _ffi_tainted_params(node)
                if any(
                    isinstance(sub, ast.Return)
                    and sub.value is not None
                    and _is_tainted_expr(sub.value, params)
                    for sub in nodes
                ):
                    tainted_returns.add(name)
                    changed = True
        if not changed:
            break
    return sink_params, tainted_returns


_PYTHON_FFI_RULES = {
    "ctypes": (
        "FFI-PY-CTYPES-001",
        "119",
        "Unsanitized/tainted buffer or pointer passed to ctypes FFI sink",
    ),
    "cffi": ("FFI-PY-CFFI-002", "119", "Tainted value crosses CFFI boundary via"),
    "native": (
        "FFI-PY-PYO3-003",
        "787",
        "Raw memory address crosses Python-to-native FFI boundary in",
    ),
    "helper": (
        "FFI-PY-CTYPES-001",
        "119",
        "Interprocedural tainted flow into FFI helper",
    ),
}


def _scan_python_ffi_scope(
    stmts: list[ast.stmt],
    scope: _PythonFFIScope,
    sink_params: dict[str, set[int]],
    lines: list[str],
    rel: str,
    findings: dict[tuple[str, int], dict[str, Any]],
) -> None:
    for call in scope.calls(node for stmt in stmts for node in ast.walk(stmt)):
        name = _call_dotted_name(call.func)
        sink = scope.direct_sink(call, name, include_native=True)
        if sink is None and scope.helper_sink(call, name, sink_params):
            sink = "helper"
        if sink is None:
            continue
        rule, cwe, message = _PYTHON_FFI_RULES[sink]
        lineno = getattr(call, "lineno", 1)
        key = (rule, lineno)
        if key not in findings:
            snippet = lines[lineno - 1] if 0 < lineno <= len(lines) else name
            findings[key] = _make_hit(
                rule, "error", cwe, f"{message} `{name}`", rel, lineno, snippet
            )


def scan_python_ast_ffi(
    text: str, rel: str, *, tree: ast.AST | None = None
) -> list[dict[str, Any]]:
    """AST-based intraprocedural taint & cross-FFI boundary check for Python."""
    if not any(
        tok in text
        for tok in (
            "ctypes",
            "cffi",
            "CDLL",
            "WinDLL",
            "addressof",
            "from_buffer",
            "memmove",
            "pyo3",
        )
    ):
        return []
    if tree is None:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return []
    all_nodes = fast_ast_nodes(tree)
    aliases = _ffi_import_aliases(tree)
    if not _tree_has_ffi_call_candidate(all_nodes, aliases):
        return []
    functions = {
        node.name: node
        for node in all_nodes
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    fn_nodes = {name: fast_ast_nodes(node) for name, node in functions.items()}
    sink_params, tainted_returns = _summarize_python_ffi(functions, fn_nodes, aliases)
    lines = text.splitlines()
    findings: dict[tuple[str, int], dict[str, Any]] = {}
    scope = _PythonFFIScope(set(), aliases, tainted_returns)
    _scan_python_ffi_scope(tree.body, scope, sink_params, lines, rel, findings)
    for node in functions.values():
        scope = _PythonFFIScope(_ffi_tainted_params(node), aliases, tainted_returns)
        _scan_python_ffi_scope(node.body, scope, sink_params, lines, rel, findings)
    return list(findings.values())


_POLYGLOT_FFI_RULES = {
    "go": (
        _GO_CGO_RE,
        _GO_UNSAFE_FFI_RE,
        "FFI-GO-001",
        "119",
        "Go cgo FFI boundary performs unchecked unsafe.Pointer/SliceHeader conversion",
    ),
    "c_cpp": (
        _C_FFI_ENTRY_RE,
        _C_UNSAFE_MEM_RE,
        "FFI-C-001",
        "120",
        "Unsafe memory/buffer operation inside C/C++ FFI entrypoint",
    ),
    "ts_js": (
        _TS_FFI_IMPORT_RE,
        _TS_UNSAFE_BUF_RE,
        "FFI-TS-001",
        "119",
        "Uninitialized Buffer.allocUnsafe or raw request data crosses Node native FFI boundary",
    ),
}


def _scan_rust_ffi(text: str, rel: str) -> list[dict[str, Any]]:
    if not _RUST_FFI_FN_RE.search(text):
        return []
    has_null_guard = "is_null()" in text
    has_extern_c = 'extern "C"' in text
    findings = []
    for idx, line in enumerate(text.splitlines(), 1):
        if not has_null_guard and _RUST_UNSAFE_PTR_RE.search(line):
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
        if has_extern_c and _RUST_UNWRAP_RE.search(line):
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
    return findings


def scan_polyglot_ffi(text: str, lang: str, rel: str) -> list[dict[str, Any]]:
    """Cross-language FFI unsafe boundary checks for Rust, Go, C/C++, and TypeScript/JS."""
    if lang == "rust":
        return _scan_rust_ffi(text, rel)
    rule = _POLYGLOT_FFI_RULES.get(lang)
    if rule is None:
        return []
    marker, sink, rule_id, cwe, message = rule
    if not marker.search(text):
        return []
    return [
        _make_hit(rule_id, "error", cwe, message, rel, idx, line)
        for idx, line in enumerate(text.splitlines(), 1)
        if sink.search(line)
    ]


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


_FINDING_KEYS = frozenset(
    {"rule_id", "level", "cwe", "message", "uri", "line", "snippet", "sha256"}
)
_ENTERPRISE_RULESET_SHA256 = hashlib.sha256(
    _canonical(
        [
            _ENTERPRISE_DISK_CACHE_SCHEMA,
            "ffi-summary-2",
            _BIDI_AND_TAG_RE.pattern,
            _PROMPT_INJECTION_RE.pattern,
            sorted(_CTYPES_SINKS),
            sorted(_CFFI_SINKS),
            _RUST_FFI_FN_RE.pattern,
            _RUST_UNSAFE_PTR_RE.pattern,
            _RUST_TRANSMUTE_RE.pattern,
            _RUST_UNWRAP_RE.pattern,
            _GO_UNSAFE_FFI_RE.pattern,
            _C_FFI_ENTRY_RE.pattern,
            _C_UNSAFE_MEM_RE.pattern,
            _TS_FFI_IMPORT_RE.pattern,
            _TS_UNSAFE_BUF_RE.pattern,
        ]
    ).encode("utf-8")
).hexdigest()


def _valid_cached_finding(row: object, rel: str) -> bool:
    if not isinstance(row, dict) or set(row) != _FINDING_KEYS:
        return False
    if (
        row["uri"] != rel
        or row["level"] not in ("error", "warning", "note")
        or type(row["line"]) is not int
        or row["line"] < 1
    ):
        return False
    if not all(
        isinstance(row[k], str)
        for k in ("rule_id", "cwe", "message", "snippet", "sha256")
    ):
        return False
    expected = hashlib.sha256(
        f"{row['uri']}:{row['line']}:{row['rule_id']}:{row['snippet']}".encode(
            "utf-8", errors="replace"
        )
    ).hexdigest()
    return row["sha256"] == expected


def _cache_entry_digest(dkey: str, rows: list[dict[str, Any]]) -> str:
    return hashlib.sha256(
        _canonical([_ENTERPRISE_RULESET_SHA256, dkey, rows]).encode("utf-8")
    ).hexdigest()


def _load_disk_cache(cache_path: Path | None) -> tuple[dict[str, dict[str, Any]], int]:
    if cache_path is None or not cache_path.is_file():
        return {}, 0
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}, 1
    if (
        not isinstance(data, dict)
        or data.get("schema") != _ENTERPRISE_DISK_CACHE_SCHEMA
        or data.get("ruleset_sha256") != _ENTERPRISE_RULESET_SHA256
        or not isinstance(data.get("entries"), dict)
    ):
        return {}, 1
    valid, invalid = {}, 0
    for k, entry in data["entries"].items():
        if (
            isinstance(k, str)
            and isinstance(entry, dict)
            and isinstance(entry.get("findings"), list)
            and isinstance(entry.get("entry_sha256"), str)
            and _cache_entry_digest(k, entry["findings"]) == entry["entry_sha256"]
        ):
            valid[k] = entry
        else:
            invalid += 1
    return valid, invalid


def _save_disk_cache(
    cache_path: Path | None, updates: dict[str, dict[str, Any]]
) -> None:
    if cache_path is None or not updates:
        return
    try:
        with _disk_cache_file_lock(cache_path) as locked:
            if not locked:
                return
            existing, _ = _load_disk_cache(cache_path)
            existing.update(updates)
            bounded = dict(list(existing.items())[-_ENTERPRISE_CACHE_LIMIT:])
            payload = json.dumps(
                {
                    "schema": _ENTERPRISE_DISK_CACHE_SCHEMA,
                    "ruleset_sha256": _ENTERPRISE_RULESET_SHA256,
                    "entries": bounded,
                },
                separators=(",", ":"),
            )
            with NamedTemporaryFile(
                "w",
                encoding="utf-8",
                dir=cache_path.parent,
                prefix=".cf-ec-",
                delete=False,
            ) as h:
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


def _enterprise_inventory(workspace, max_files):
    skip = {
        ".git",
        ".factory",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
        ".venv",
        "venv",
        "vendor",
    }
    targets: list[tuple[str, str, Path]] = []
    truncated_files, skipped_symlinks, unreadable_dirs = 0, [], []

    def _on_walk_error(exc: OSError) -> None:
        bad = getattr(exc, "filename", None) or str(workspace)
        try:
            rel = Path(bad).resolve().relative_to(workspace).as_posix()
        except ValueError:
            rel = "."
        unreadable_dirs.append(rel)

    for dirpath, dirnames, filenames in os.walk(
        workspace, topdown=True, onerror=_on_walk_error, followlinks=False
    ):
        cur_dir = Path(dirpath)
        pending = [d for d in dirnames if d not in skip]
        links = {d for d in pending if (cur_dir / d).is_symlink()}
        skipped_symlinks.extend(
            (cur_dir / d).relative_to(workspace).as_posix() for d in links
        )
        dirnames[:] = sorted(set(pending) - links)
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

    return targets, truncated_files, skipped_symlinks, unreadable_dirs


def _read_enterprise_file(path: Path) -> bytes | None:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise OSError("enterprise source is not a regular file")
    if before.st_size > _MAX_ENTERPRISE_FILE_BYTES:
        return None
    flags = os.O_RDONLY
    for flag in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY"):
        flags |= getattr(os, flag, 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise OSError("enterprise source changed before read")
        return stream.read(_MAX_ENTERPRISE_FILE_BYTES + 1)


def _scan_one(item: tuple[str, str, Path], *, disk):
    rel, lang, fpath = item
    try:
        raw = _read_enterprise_file(fpath)
    except OSError:
        return [], False, None, ("unreadable", rel), 0, None
    if raw is None or len(raw) > _MAX_ENTERPRISE_FILE_BYTES:
        return [], False, None, ("oversized", rel), 0, None
    if b"\x00" in raw:
        return [], False, None, ("binary", rel), 0, None
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return [], False, None, ("invalid_utf8", rel), 0, None
    sha = hashlib.sha256(raw).hexdigest()
    dkey = f"{lang}:{rel}:{sha}:{len(raw)}"
    bad_entry = 0
    cached_entry = disk.get(dkey)
    if cached_entry is not None:
        rows = cached_entry["findings"]
        if all(_valid_cached_finding(r, rel) for r in rows):
            return [dict(r) for r in rows], True, None, None, 0, sha
        bad_entry = 1
    found = scan_enterprise_source(text, lang, rel)
    return (
        found,
        False,
        (dkey, {"findings": found, "entry_sha256": _cache_entry_digest(dkey, found)}),
        None,
        bad_entry,
        sha,
    )


def _scan_enterprise_targets(targets, max_workers, disk):
    scan = partial(_scan_one, disk=disk)
    workers = max(
        1, min(max_workers or (os.cpu_count() or 4), 16, max(1, len(targets)))
    )
    if workers == 1 or len(targets) < 16:
        results = [scan(t) for t in targets]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(scan, targets))
    return results, workers


def scan_enterprise_tree(
    root: Path | str,
    *,
    max_workers: int | None = None,
    max_files: int = 50_000,
    cache_path: Path | None = None,
) -> dict[str, Any]:
    """High-capacity parallel enterprise scanner with fail-closed completeness and locked disk cache."""
    t0 = time.perf_counter()
    workspace = Path(root).resolve()
    targets, truncated_files, skipped_symlinks, unreadable_dirs = _enterprise_inventory(
        workspace, max_files
    )
    disk, invalid_cache = _load_disk_cache(cache_path)
    disk_updates: dict[str, dict[str, Any]] = {}
    disk_hits = 0
    buckets: dict[str, list[str]] = {
        "unreadable": [],
        "oversized": [],
        "binary": [],
        "invalid_utf8": [],
    }

    results, workers = _scan_enterprise_targets(targets, max_workers, disk)

    findings: list[dict[str, Any]] = []
    inventory = []
    for target, (found, was_disk_hit, cache_item, problem, bad_entry, sha) in zip(
        targets, results
    ):
        invalid_cache += bad_entry
        disk_hits += int(was_disk_hit)
        if cache_item is not None:
            disk_updates[cache_item[0]] = cache_item[1]
        if problem is not None:
            buckets[problem[0]].append(problem[1])
        else:
            inventory.append((target[0], sha))
        findings.extend(found)
    if disk_updates and cache_path is not None:
        _save_disk_cache(cache_path, disk_updates)

    skipped = sum(len(v) for v in buckets.values())
    scanned = len(targets) - skipped
    incomplete_reasons = [
        name
        for name, flag in (
            ("file_limit_exceeded", truncated_files),
            ("no_source_files_scanned", not scanned),
            ("invalid_utf8", buckets["invalid_utf8"]),
            ("unreadable_files", buckets["unreadable"]),
            ("unreadable_directories", unreadable_dirs),
            ("oversized_files", buckets["oversized"]),
            ("binary_source_files", buckets["binary"]),
            ("skipped_symlinks", skipped_symlinks),
        )
        if flag
    ]
    findings.sort(key=lambda r: (r["uri"], r["line"], r["rule_id"]))
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    fps = round(scanned / max(elapsed_ms / 1000.0, 1e-6), 1)
    verdict = "BLOCK" if findings else ("INCOMPLETE" if incomplete_reasons else "PASS")
    core = {
        "schema": "factory.enterprise-scan.v1",
        "verdict": verdict,
        "files_scanned": scanned,
        "source_inventory_sha256": hashlib.sha256(
            _canonical(sorted(inventory)).encode("utf-8")
        ).hexdigest(),
        "files_skipped": truncated_files + len(skipped_symlinks) + skipped,
        "truncated": truncated_files > 0,
        "incomplete_reasons": incomplete_reasons,
        "unreadable_files": sorted(buckets["unreadable"]),
        "oversized_files": sorted(buckets["oversized"]),
        "binary_files": sorted(buckets["binary"]),
        "invalid_utf8_files": sorted(buckets["invalid_utf8"]),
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
    path: Any, relative: str, tree: ast.AST, text: str | None = None
) -> list[dict[str, Any]]:
    """Bridge enterprise BiDi, prompt-injection, and Python FFI taint into review_audits."""
    if text is None:
        try:
            with tokenize.open(path) as source:
                text = source.read()
        except OSError:
            return []
    hits = scan_enterprise_source(text, "python", relative, tree=tree)
    return _enterprise_rows(relative, hits)


def _enterprise_rows(relative, hits):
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
    lang = _ENTERPRISE_EXT_LANG.get(Path(rel).suffix.lower(), "generic")
    hits = scan_enterprise_source(text, lang, rel)
    if not hits:
        return None
    first = hits[0]
    return int(first["line"]), f"[{first['rule_id']}] {first['message']}."
