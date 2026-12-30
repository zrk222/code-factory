"""Deterministic offline Polyglot rules and source-bound SARIF observations."""

from __future__ import annotations

import ast
import hashlib
import io
import time
from contextlib import contextmanager
from threading import RLock
import json
import os
import re
import tokenize
from functools import lru_cache, partial
from itertools import chain, islice
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Iterator

from ..runtime_audit_process import regular_target_within, source_language
from ..the_janitor_core import add_js_credential_findings
from ..the_janitor_core import scan_credentials_shared as scan_credentials_shared

try:
    import msvcrt
except ImportError:
    msvcrt = None
    import fcntl

_DISK_CACHE_LOCK = RLock()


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


_error = partial(dict, severity="error")
_warning = partial(dict, severity="warning")
_JS_TRIVIA = r"(?:\s|/\*(?:[^*\n]|\*(?!/))*\*/)*"
_JS_JOIN = _JS_TRIVIA + r"\+" + _JS_TRIVIA

RULES: dict[str, list[dict]] = {
    "python": [
        _warning(
            rule_id="PY-OPEN-REDIRECT-001",
            cwe="601",
            message="redirect target is read directly from request input",
            pattern=(
                r"\b(?:redirect|RedirectResponse|HttpResponseRedirect)\s*\(\s*"
                r"request\s*\.\s*(?:args|GET|query_params)\s*"
                r"(?:\.\s*get\s*\(|\[)"
            ),
            unless=r"^\s*#",
        ),
        _warning(
            rule_id="PY-XSS-002",
            cwe="79",
            message="request input passed directly to a raw HTML marker",
            pattern=(
                r"\b(?:mark_safe|Markup)\s*\(\s*request\s*\.\s*"
                r"(?:args|GET|query_params|form)\s*(?:\.\s*get\s*\(|\[)"
            ),
            unless=r"^\s*#",
        ),
        _error(
            rule_id="PY-CMD-003",
            cwe="78",
            message="dynamic command string passed to a shell execution sink",
            pattern=(
                r"\b(?:os\.(?:system|popen)|subprocess\.(?:run|Popen|call|"
                r"check_call|check_output))\s*\("
            ),
            unless=r"^\s*#",
        ),
        _warning(
            rule_id="PY-TLS-004",
            cwe="295",
            message="Python HTTP client or SSL context disables certificate checks",
            pattern=(
                r"\b(?:requests|httpx)\.(?:get|post|put|patch|delete|request)"
                r"\s*\([^)\n]*\bverify\s*=\s*(?:False|0)\b|"
                r"\bssl\._create_unverified_context\s*\("
            ),
            unless=r"^\s*#",
        ),
    ],
    "php": [
        _error(
            rule_id="PHP-EVAL-001",
            cwe="95",
            message="PHP eval on potentially untrusted input",
            pattern=r"\beval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
        ),
        _error(
            rule_id="PHP-SQLI-002",
            cwe="89",
            message="SQL string built by direct superglobal interpolation",
            pattern=r"(SELECT|INSERT|UPDATE|DELETE)[^;\n]{0,200}\$_(GET|POST|REQUEST)",
            unless=r"\b(intval|floatval|absint|prepare|real_escape_string|quote)\s*\(|\((int|float)\)",
        ),
        _warning(
            rule_id="PHP-UNSERIALIZE-003",
            cwe="502",
            message="unserialize() on request input (object injection)",
            pattern=r"\bunserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
        ),
        _warning(
            rule_id="PHP-XSS-004",
            cwe="79",
            message="superglobal echoed without htmlspecialchars",
            pattern=r"echo\s+\$_(GET|POST|REQUEST|SERVER\['PHP_SELF'\])",
        ),
        _error(
            rule_id="PHP-CMD-005",
            cwe="78",
            message="shell command composed from request input",
            pattern=r"\b(?:shell_exec|system|passthru|exec|proc_open|popen)\s*\([^)]*\$_(GET|POST|REQUEST)",
            unless=r"\bescapeshellarg\s*\(",
        ),
        _error(
            rule_id="PHP-INCL-006",
            cwe="98",
            message="dynamic include/require of request-controlled path (RFI/LFI)",
            pattern=r"(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST)",
        ),
        _warning(
            rule_id="PHP-CRYPTO-007",
            cwe="327",
            message="weak hash (md5/sha1) used on password-ish variable",
            pattern=r"\b(md5|sha1)\s*\(\s*\$(passwd|password|pwd|hash)",
        ),
        _warning(
            rule_id="PHP-EXTRACT-008",
            cwe="15",
            message="extract() on superglobal enables variable overwrite",
            pattern=r"\bextract\s*\(\s*\$_(GET|POST|REQUEST)",
        ),
        _warning(
            rule_id="PHP-TLS-009",
            cwe="295",
            message="cURL certificate or hostname verification disabled",
            prefilter=r"(?i)CURLOPT_SSL_(?:VERIFYPEER|VERIFYHOST)",
            pattern=r"(?i)\bCURLOPT_SSL_(?:VERIFYPEER|VERIFYHOST)\b\s*(?:=>|,)\s*(?:false|0)\b",
        ),
    ],
    "ts_js": [
        _error(
            rule_id="TSJS-EVAL-001",
            cwe="95",
            message="eval/Function constructor on dynamic input",
            pattern=r"\b(eval\s*\(|new\s+Function\s*\()",
        ),
        _error(
            rule_id="TSJS-SQLI-007",
            cwe="89",
            message="SQL built with a dynamic value. Bind parameters separately.",
            prefilter=r"(?i)\b(?:select|insert|update|delete|with)\b",
            pattern=(
                r"(?i)(?:[=(:,]|return\s+)\s*(?P<q>[\x22\x27\x60])"
                r"\s*(?:select|insert|update|delete|with)\b"
                # A later, unrelated string on the same line cannot supply the plus.
                r"(?:(?!(?P=q))[^\\\n]|\\.){0,512}?"
                rf"(?:\$\{{|(?P=q){_JS_JOIN}"
                rf"""(?:(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\x60(?:[^\x60\\]|\\.)*\x60){_JS_JOIN}){{0,170}}"""
                r"(?:[\w$({]|\x60(?:[^\x60\\]|\\.){0,512}?\$\{))"
            ),
            unless=r"^\s*(?://|/\*|\*)",
        ),
        _warning(
            rule_id="TSJS-DHI-002",
            prefilter="dangerouslySetInnerHTML",
            cwe="79",
            message="dangerouslySetInnerHTML with non-static value",
            pattern=r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html:\s*(?!['\"]).",
        ),
        _error(
            rule_id="TSJS-SHELL-003",
            cwe="78",
            unless=r"^\s*(?://|/\*|\*)",
            message="dynamic command string passed to a shell execution sink",
            pattern=(
                r"\bexec(?:Sync)?\s*\(\s*(?:[A-Za-z_$][\w$]*|"
                r"`[^`\n]*\$\{[^}]+\}|['\"][^'\"\n]*['\"]\s*\+)|"
                r"\bspawn(?:Sync)?\s*\([^)]*\bshell\s*:\s*true"
            ),
        ),
        _warning(
            rule_id="TSJS-TLS-008",
            cwe="295",
            message="Node TLS verification is explicitly disabled",
            prefilter="rejectUnauthorized",
            pattern=r"\brejectUnauthorized\s*:\s*(?:false|0)\b",
        ),
        _warning(
            rule_id="TSJS-PROTO-004",
            cwe="1321",
            message="recursive merge without __proto__ guard (prototype pollution)",
            pattern=r"\b(deepMerge|deepClone|deepExtend|mergeDeep)\b",
        ),
        _error(
            rule_id="TSJS-JWT-005",
            cwe="347",
            message="JWT verification accepting arbitrary algorithms",
            pattern=r"jwt\.verify\s*\([^)]*algorithms\s*:\s*\[\s*['\"]none",
        ),
        dict(
            rule_id="TSJS-RE-DOS-006",
            severity="note",
            cwe="1333",
            message="nested quantifier regex on possibly user input (ReDoS)",
            pattern=r"['\"/][^'\"\n]{0,60}\([^()'\"\n]{0,40}[^()'\"\s+*][+*]\)[+*]",
        ),
    ],
    "ruby": [
        _error(
            rule_id="RB-OPEN-001",
            cwe="78",
            message="Kernel#open with interpolated input (command injection)",
            pattern=r"(?:^|[^\w.])open\s*\(\s*[\"'](?:\s*\||[^\"']*#\{)",
        ),
        _error(
            rule_id="RB-YAML-002",
            cwe="502",
            message="YAML.load without safe mode (object deserialization)",
            pattern=r"\bYAML\.load(?:[\s(]|$)",
        ),
        _error(
            rule_id="RB-SQLI-003",
            cwe="89",
            message="string-interpolated ActiveRecord where/order",
            pattern=r"\.(where|order|pluck)\s*\(\s*[\"'][^\"']*#\{",
        ),
        _warning(
            rule_id="RB-ERB-004",
            cwe="79",
            message="raw/ERB output escaped=false",
            pattern=r"\.html_safe\b|\braw\s*\(?\s*params\b",
        ),
        _warning(
            rule_id="RB-TLS-005",
            cwe="295",
            message="TLS verification disabled on Net::HTTP",
            pattern=r"verify_mode\s*=\s*OpenSSL::SSL::VERIFY_NONE",
        ),
        _error(
            rule_id="RB-CMD-006",
            cwe="78",
            message="dynamic command string passed to a shell execution sink",
            pattern=(
                r"(?:^|[^\w.])(?:system|exec|spawn|IO\.popen)\s*\(\s*(?:"
                r"[A-Za-z_]\w*|params\s*(?:\[[^\]\n]+\]|\.\w+)|"
                r"['\"][^'\"\n]*#\{)"
            ),
            unless=r"^\s*#",
        ),
    ],
    "go": [
        _error(
            rule_id="GO-TEMPL-001",
            cwe="79",
            message="text/template used where HTML escaping needed",
            pattern=r"text/template",
        ),
        _warning(
            rule_id="GO-TIMEOUT-002",
            prefilter=r"http\.Server",
            cwe="400",
            message="http.Server without ReadHeaderTimeout (Slowloris)",
            pattern=r"http\.Server\s*\{(?![^}]*ReadHeaderTimeout)",
        ),
        _warning(
            rule_id="GO-MD5-003",
            cwe="327",
            message="md5 for credential digest",
            pattern=r"crypto/md5",
        ),
        _error(
            rule_id="GO-SQLI-004",
            cwe="89",
            message="SQL built with fmt.Sprintf",
            pattern=r"fmt\.Sprintf\s*\(\s*['\"`]?\s*(SELECT|INSERT|UPDATE|DELETE)",
        ),
        _warning(
            rule_id="GO-EXEC-005",
            cwe="78",
            message="dynamic command passed to a shell process",
            pattern=r"\bexec\.Command(?:Context)?\s*\(\s*sh\s*,\s*-c\s*,\s*[A-Za-z][A-Za-z0-9_]*",
        ),
        _warning(
            rule_id="GO-TLS-006",
            cwe="295",
            message="Go TLS client skips certificate verification",
            prefilter="InsecureSkipVerify",
            pattern=r"\bInsecureSkipVerify\s*:\s*true\b",
        ),
    ],
}


def _configuration_rule(rule_id, message, anchor, pattern, *, cwe="295"):
    return dict(
        rule_id=rule_id,
        message=message,
        prefilter=anchor,
        pattern=pattern,
        severity="warning",
        cwe=cwe,
        unless=r"^\s*(?://|#)",
    )


def _shell_command(tool, option):
    # Stop at a command boundary. A single required separator avoids
    # backtracking over long runs of whitespace in generated scripts.
    return (
        r"(?m)(?:^|(?<=[;|&({]))[ \t]*(?:(?:if|then|do|!|sudo|command)[ \t]+)*"
        rf"(?:/[^ \t\n;|&()]*/)?{tool}[ \t](?:[^;|&()\n]*?[ \t])?"
        rf"(?:{option})(?=[ \t;|&)\n]|$)"
    )


RULES.update(
    {
        "java": [
            _error(
                rule_id="JAVA-CMD-001",
                cwe="78",
                message="dynamic string passed to Runtime.exec",
                prefilter="Runtime",
                pattern=r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*[A-Za-z_$][\w$]*",
                unless=r"\.exec\s*\(\s*_\s*\)",
            ),
            _warning(
                rule_id="JAVA-TLS-002",
                cwe="295",
                message="Java hostname verifier unconditionally accepts peers",
                prefilter="HostnameVerifier",
                pattern=r"\b(?:setDefaultHostnameVerifier|setHostnameVerifier)\s*\([^;\n]*->\s*true\b",
            ),
        ],
        "csharp": [
            _error(
                rule_id="CS-CMD-001",
                cwe="78",
                message="dynamic process name or command passed to Process.Start",
                prefilter="Process",
                pattern=r"\bProcess(?:StartInfo)?\s*\.\s*Start\s*\(\s*[A-Za-z_]\w*|\bProcessStartInfo\s*\(\s*[A-Za-z_]\w*",
                unless=r"\bProcess(?:StartInfo)?\s*\.\s*Start\s*\(\s*_|\bProcessStartInfo\s*\(\s*_",
            ),
            _warning(
                rule_id="CS-TLS-002",
                cwe="295",
                message="C# TLS certificate callback unconditionally accepts peers",
                prefilter="CertificateValidationCallback",
                pattern=r"\b(?:ServerCertificateValidationCallback|ServerCertificateCustomValidationCallback)\s*=\s*(?:\([^)]*\)|[A-Za-z_]\w*)\s*=>\s*true\b",
            ),
        ],
        "swift": [
            _error(
                rule_id="SW-CMD-001",
                cwe="78",
                message="dynamic command passed to a shell process",
                prefilter="Process",
                pattern=r"\bProcess\.launchedProcess\s*\(\s*launchPath\s*:\s*/bin/(?:sh|bash)\s*,\s*arguments\s*:\s*\[\s*-c\s*,\s*[A-Za-z][A-Za-z0-9_]*",
            ),
            _warning(
                rule_id="SW-TLS-002",
                cwe="295",
                message="Swift trust evaluator explicitly disables certificate checks",
                prefilter="DisabledTrustEvaluator",
                pattern=r"\bDisabledTrustEvaluator\s*\(|\bcertificateVerification\s*=\s*\.none\b|\bkCFStreamSSLValidatesCertificateChain\s*:\s*(?:false|0)\b",
            ),
        ],
        "c": [
            _error(
                rule_id="CC-CMD-001",
                cwe="78",
                message="dynamic command passed to a shell execution function",
                prefilter=r"\b(?:system|popen)\b",
                pattern=r"\b(?:system|popen)\s*\(\s*[A-Za-z_]\w*",
                unless=r"\b(?:system|popen)\s*\(\s*_",
            ),
            _warning(
                rule_id="CC-TLS-002",
                cwe="295",
                message="libcurl certificate verification disabled",
                prefilter="CURLOPT_SSL_",
                pattern=r"\bCURLOPT_SSL_(?:VERIFYPEER|VERIFYHOST)\s*,\s*(?:0|0L)\b",
            ),
        ],
        "cpp": [
            _error(
                rule_id="CC-CMD-001",
                cwe="78",
                message="dynamic command passed to a shell execution function",
                prefilter=r"\b(?:system|popen)\b",
                pattern=r"\b(?:system|popen)\s*\(\s*[A-Za-z_]\w*",
                unless=r"\b(?:system|popen)\s*\(\s*_",
            ),
            _warning(
                rule_id="CC-TLS-002",
                cwe="295",
                message="libcurl certificate verification disabled",
                prefilter="CURLOPT_SSL_",
                pattern=r"\bCURLOPT_SSL_(?:VERIFYPEER|VERIFYHOST)\s*,\s*(?:0|0L)\b",
            ),
        ],
        "kotlin": [
            _error(
                rule_id="KT-CMD-003",
                cwe="78",
                message="dynamic string passed to Runtime.exec",
                prefilter="Runtime",
                pattern=r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*[A-Za-z_$][\w$]*",
                unless=r"\.exec\s*\(\s*_\s*\)",
            ),
            _warning(
                rule_id="KT-TLS-004",
                cwe="295",
                message="Kotlin hostname verifier unconditionally accepts peers",
                prefilter="HostnameVerifier",
                pattern=r"\b(?:HostnameVerifier|setDefaultHostnameVerifier|setHostnameVerifier)\s*(?:\([^)]*\)\s*)?(?:\{\s*[^}\n]*?->\s*true|=\s*\{[^}\n]*?->\s*true)\b",
            ),
            _configuration_rule(
                "KT-WEBVIEW-001",
                "WebView debugging explicitly enabled",
                "WebView",
                r"\bWebView\s*\.\s*setWebContentsDebuggingEnabled\s*\(\s*true\s*(?:,\s*)?\)",
                cwe="489",
            ),
            _configuration_rule(
                "KT-REPO-002",
                "Gradle repository permits insecure transport",
                "isAllowInsecureProtocol",
                r"\bisAllowInsecureProtocol\s*=\s*true[ \t]*(?=[;\n}]|$)",
                cwe="319",
            ),
        ],
        "rust": [
            _configuration_rule(
                "RS-CMD-003",
                "dynamic command passed to a shell process",
                "Command",
                r"\bCommand\s*::\s*new\s*\(\s*(?:sh|bash)\s*\)\s*\.arg\s*\(\s*-c\s*\)\s*\.arg\s*\(\s*[A-Za-z][A-Za-z0-9_]*",
                cwe="78",
            ),
            _configuration_rule(
                "RS-CERT-001",
                "HTTP client accepts invalid certificates",
                r"\.",
                r"\.\s*danger_accept_invalid_certs\s*\(\s*true\s*(?:,\s*)?\)",
            ),
            _configuration_rule(
                "RS-HOST-002",
                "HTTP client accepts mismatched hostnames",
                r"\.",
                r"\.\s*danger_accept_invalid_hostnames\s*\(\s*true\s*(?:,\s*)?\)",
            ),
        ],
        "shell": [
            _configuration_rule(
                "SH-CMD-003",
                "dynamic command passed to eval or a shell -c invocation",
                "eval",
                r"(?m)(?:^|[;|&])\s*(?:eval\s+|(?:sh|bash)\s+-c\s+)(?:\$\w+|\$\{[^}]+\}|\$\()",
                cwe="78",
            ),
            _configuration_rule(
                "SH-CURL-001",
                "curl bypasses certificate verification",
                "curl",
                _shell_command("curl", r"--insecure|-[a-jl-zA-Z]*k[a-zA-Z]*"),
            ),
            _configuration_rule(
                "SH-WGET-002",
                "wget bypasses certificate verification",
                "wget",
                _shell_command("wget", r"--no-check-certificate"),
            ),
        ],
        "powershell": [
            _configuration_rule(
                "PS-CMD-002",
                "dynamic command passed to Invoke-Expression",
                r"(?i)invoke-expression|iex",
                r"(?i)\b(?:Invoke-Expression|iex)\s+\$(?:[A-Za-z_]\w*|env:[A-Za-z_]\w*)\b",
                cwe="78",
            ),
            _configuration_rule(
                "PS-CERT-001",
                "PowerShell web request skips certificate checks",
                r"(?i)invoke-|iwr|irm|\[",
                r"(?im)(?:(?:^|(?<=[=;|({]))[ \t]*(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)"
                r"[ \t](?:[^;|\n]*?[ \t])?-SkipCertificateCheck(?::\$true)?(?=[ \t;|)\n]|$)"
                r"|\[(?:System\.)?Net\.ServicePointManager\]\s*::\s*ServerCertificateValidationCallback"
                r"\s*=\s*\{\s*(?:return\s+)?\$true\s*(?:;\s*)?\})",
            ),
        ],
    }
)

EXT_LANG = {
    suffix: lang
    for lang, extensions in (
        ("python", ".py .pyw"),
        ("java", ".java"),
        ("swift", ".swift"),
        ("c", ".c"),
        ("cpp", ".cc .cpp .cxx .c++"),
        ("csharp", ".cs"),
        ("kotlin", ".kt .kts"),
        ("rust", ".rs"),
        ("shell", ".sh .bash .zsh"),
        ("powershell", ".ps1 .psm1 .psd1"),
        ("php", ".php .phtml .inc"),
        ("ts_js", ".ts .cts .mts .tsx .js .jsx .mjs .cjs"),
        ("ruby", ".rb .gemspec .erb"),
        ("go", ".go"),
    )
    for suffix in extensions.split()
}


def sensor_language(name: str, raw: bytes, suffix_kind: str | None) -> str | None:
    """Never assign a shell detector when the launcher names another interpreter."""
    if suffix_kind not in {None, "shell", "powershell"}:
        return suffix_kind
    if suffix_kind and not raw.startswith(b"#!"):
        return suffix_kind
    kind = source_language(name, raw)
    if kind in {"shell", "powershell"} and suffix_kind in {None, kind}:
        return kind
    return None


def shell_launcher(root: Path, path: Path, expected: str | None = None) -> bool:
    """Identify extensionless shell scripts without executing or following them."""
    if path.suffix:
        return False
    if not regular_target_within(root, path.absolute()):
        raise OSError(None, "Unsafe launcher path", str(path))
    with path.open("rb") as stream:
        header = stream.readline(4097)
        # Verify even a negative classification: an edit may remove the shebang.
        if expected is not None:
            digest = hashlib.sha256(header)
            for block in iter(lambda: stream.read(65536), b""):
                digest.update(block)
            if digest.hexdigest() != expected:
                raise ValueError("Launcher differs from the captured snapshot")
    if len(header) > 4096 and header.startswith(b"#!"):
        raise OSError(None, "Unbounded launcher directive", str(path))
    return sensor_language(path.name, header, None) is not None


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
    skip_parts = set(
        "node_modules .git dist build vendor .venv __pycache__ .factory".split()
    )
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
            path = base / name
            try:
                if path.suffix.lower() in EXT_LANG or shell_launcher(root_path, path):
                    yield path
            except OSError as exc:
                failed(exc)


@lru_cache(maxsize=16)
def _compiled_filter(patterns):
    from .sensors_rs import CompiledPatterns

    return CompiledPatterns(list(patterns))


_C_TOKEN = re.compile(
    r'//[^\n]*|/\*|"""[\s\S]*?(?:"""|\Z)|\br(?P<raw>#{0,255})"[\s\S]*?(?:"(?P=raw)|\Z)'
    r"""|"(?:\\[\s\S]|[^"\\])*(?:"|\Z)|'(?:\\.|[^'\\\n])'"""
)
_BLOCK = re.compile(r"/\*|\*/")
_SH_TOKEN = re.compile(r"""(?<!\S)#[^\n]*|'[^']*'|"(?:\\[\s\S]|[^"\\])*"|\\[^\n]""")
_PS_TOKEN = re.compile(
    r"""(?m)<#[\s\S]*?(?:#>|\Z)|#[^\n]*|@(?P<q>['"])[ \t]*\n[\s\S]*?(?:^(?P=q)@|\Z)"""
    r"""|'(?:''|[^'])*'|"(?:`[\s\S]|[^"`])*"|`[^\n]"""
)


def _block_end(text, start):
    depth = 1
    for mark in _BLOCK.finditer(text, start):
        depth += 1 if mark[0] == "/*" else -1
        if not depth:
            return mark.end()
    return len(text)


def _mask_config(text, lang):
    """Keep physical line numbers. A literal is an operand, never whitespace."""
    token = {"shell": _SH_TOKEN, "powershell": _PS_TOKEN}.get(lang, _C_TOKEN)
    parts, offset = [], 0
    while match := token.search(text, offset):
        parts.append(text[offset : match.start()])
        value = match[0]
        offset = _block_end(text, match.end()) if value == "/*" else match.end()
        if (
            lang == "shell"
            and value[0] in "'\""
            and re.fullmatch(
                r"--insecure|--no-check-certificate|-[a-zA-Z]+", value[1:-1]
            )
        ):
            parts.append(value[1:-1])
        elif (
            lang == "shell"
            and value[0] == '"'
            and re.search(r"\$(?:\w+|\{[^}]+\}|\()", value)
        ):
            parts.append(value[1:-1])
        elif (
            lang == "rust" and value[0] in "'\"" and value[1:-1] in {"sh", "bash", "-c"}
        ):
            parts.append(value[1:-1])
        elif (
            lang == "go"
            and value[0] in "'\""
            and value[1:-1] in {"sh", "bash", "-c", "text/template"}
        ):
            parts.append(value[1:-1])
        elif (
            lang == "swift"
            and value[0] in "'\""
            and value[1:-1] in {"/bin/sh", "/bin/bash", "-c"}
        ):
            parts.append(value[1:-1])
        else:
            parts.append(" " if value.startswith(("//", "/*", "#", "<#")) else " _ ")
        parts.append("\n" * text.count("\n", match.start(), offset))
    parts.append(text[offset:])
    return "".join(parts)


def _join_commands(lines, marker):
    """Join explicit continuations only. Keep the command's original row."""
    start, pending = 0, []
    for index, line in enumerate(lines):
        if not pending:
            start = index
        if line.endswith(marker):
            pending.append(line[:-1])
        elif pending:
            lines[start] = "".join(pending) + line
            pending.clear()
        else:
            continue
        lines[index] = ""
    if pending:
        lines[start] = "".join(pending)


_PS_TABLE = re.compile(r"(?im)^[ \t]*\$(\w+)\s*=\s*@\{([^{}]*)\}")
_PS_SKIP = re.compile(
    r"(?im)(?:^|;)[ \t]*SkipCertificateCheck\s*=\s*\$true[ \t]*(?=;|$)"
)
_PS_USE = re.compile(r"(?i)@(\w+)\b")
_PS_WRITE = re.compile(r"(?i)\$(\w+)(?:\.\w+|\[[^\]\n]*\])?\s*[+]?=")


def _expand_literal_switches(lines):
    """Only follow a simple local hashtable into an explicit request command."""
    tables = {}
    text = "\n".join(lines)
    line, pos = 0, 0
    for match in _PS_TABLE.finditer(text):
        line += text.count("\n", pos, match.end())
        pos = match.end()
        if _PS_SKIP.search(match[2]):
            tables[line] = match[1].casefold()
    active = set()
    for i, value in enumerate(lines):
        for write in _PS_WRITE.finditer(value):
            active.discard(write[1].casefold())
        if active and "@" in value:
            lines[i] = _PS_USE.sub(
                lambda m: "-SkipCertificateCheck"
                if m[1].casefold() in active
                else m[0],
                value,
            )
        if i in tables:
            active.add(tables[i])
        if value.strip() == "}" and i not in tables:
            active.clear()


def _config_rows(lines, lang):
    visible = _mask_config("\n".join(lines), lang).split("\n")
    if lang == "shell":
        _join_commands(visible, "\\")
        visible = [re.sub(r"(?<!\S)--[ \t]+[^;|&\n]*", " ", row) for row in visible]
    elif lang == "powershell":
        _join_commands(visible, "`")
        _expand_literal_switches(visible)
    return visible


def _config_hits(lines, lang, rules, native, cached):
    # A cached hit identifies the anchor only. Always reconstruct its context.
    visible = _config_rows(lines, lang)
    if cached is None and native is not None:
        cached = native.matching_lines(visible)
    if cached == []:
        return
    allowed = set(cached) if cached is not None else None
    code = "\n".join(visible)
    for rule in rules:
        index, offset, prior = 0, 0, -1
        for hit in rule["_re"].finditer(code):
            index += code.count("\n", offset, hit.start())
            offset = hit.start()
            if index == prior or (allowed is not None and index not in allowed):
                continue
            unless = rule.get("_unless")
            if unless is None or not unless.search(visible[index]):
                yield index, rule
                prior = index


def _line_hits(lines, rules, native, cached):
    if cached is None and native is not None:
        cached = native.matching_lines(lines)
    for index in range(len(lines)) if cached is None else cached:
        line = lines[index]
        for rule in rules:
            if rule["_re"].search(line) and not (
                rule["_unless"] and rule["_unless"].search(line)
            ):
                yield index, rule


def _dynamic_shell_call(node: ast.Call) -> bool:
    receiver = node.func
    if not isinstance(receiver, ast.Attribute) or not isinstance(
        receiver.value, ast.Name
    ):
        return False
    module, method = receiver.value.id, receiver.attr
    kwargs = {kw.arg: kw.value for kw in node.keywords}
    command = (
        node.args[0]
        if node.args
        else kwargs.get("args" if module == "subprocess" else "command")
    )
    if command is None or isinstance(command, ast.Constant):
        return False
    if module == "os":
        return method in ("system", "popen")
    shell = kwargs.get("shell")
    return (
        module == "subprocess"
        and method in ("run", "Popen", "call", "check_call", "check_output")
        and isinstance(shell, ast.Constant)
        and shell.value in (True, 1)
    )


def _python_shell_hits(text, hits):
    """Use the actual call boundary, including keyword arguments on later lines."""
    shell_lines = None
    for index, rule in hits:
        if rule["rule_id"] == "PY-CMD-003":
            if shell_lines is None:
                try:
                    tree = ast.parse(text)
                except (SyntaxError, ValueError, RecursionError):
                    # A parse failure is handled by the Python coverage lane.
                    shell_lines = set()
                else:
                    shell_lines = {
                        call.lineno - 1
                        for call in ast.walk(tree)
                        if isinstance(call, ast.Call) and _dynamic_shell_call(call)
                    }
            if index not in shell_lines:
                continue
        yield index, rule


def _mask_python_noncode(text: str) -> list[str]:
    """Mask Python comments and strings while preserving line numbers."""
    chars = list(text)
    starts = [0]
    for line in text.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type not in {tokenize.STRING, tokenize.COMMENT}:
                continue
            start = starts[token.start[0] - 1] + token.start[1]
            end = starts[token.end[0] - 1] + token.end[1]
            for index in range(start, end):
                if chars[index] != "\n":
                    chars[index] = " "
    except (IndentationError, tokenize.TokenError):
        return text.splitlines()
    return "".join(chars).splitlines()


def _ruby_match_is_code(line: str, position: int) -> bool:
    quote = None
    escaped = False
    for char in line[:position]:
        if quote is not None:
            if escaped:
                escaped = False
            elif char == chr(92):
                escaped = True
            elif char == quote:
                quote = None
        elif char == "#":
            return False
        elif char in {"'", '"', chr(96)}:
            quote = char
    return quote is None


def _ruby_command_is_code(line: str, rule) -> bool:
    for match in rule["_re"].finditer(line):
        sink = re.search(r"\b(?:system|exec|spawn|IO\.popen)\b", match[0])
        if sink and _ruby_match_is_code(line, match.start() + sink.start()):
            return True
    return False


def _scan_text(
    text: str, lang: str, rel: str, native=None, cached=None
) -> list[Finding]:
    findings: list[Finding] = []
    rules = RULES.get(lang, [])
    if rules and cached != []:
        lines = text.splitlines()
        if cached is not None and any(i >= len(lines) for i in cached):
            cached = None
        if lang in {
            "kotlin",
            "rust",
            "shell",
            "powershell",
            "java",
            "csharp",
            "c",
            "cpp",
            "swift",
            "go",
        }:
            hits = sorted(
                _config_hits(lines, lang, rules, native, cached), key=lambda hit: hit[0]
            )
        else:
            pattern_lines = _mask_python_noncode(text) if lang == "python" else lines
            hits = _line_hits(pattern_lines, rules, native, cached)
            if lang == "python":
                hits = _python_shell_hits(text, hits)
            if lang == "ruby":
                hits = [
                    (index, rule)
                    for index, rule in hits
                    if rule["rule_id"] != "RB-CMD-006"
                    or _ruby_command_is_code(lines[index], rule)
                ]
            if lang in {"php", "ts_js"}:
                from ..polyglot_policy_audit import contextual_pattern_hits

                hits = contextual_pattern_hits(lines, hits, lang, rules)
        for index, rule in hits:
            f = Finding(
                rule_id=rule["rule_id"],
                level=rule["severity"],
                cwe=rule["cwe"],
                message=rule["message"],
                uri=rel,
                line=index + 1,
                snippet=lines[index].strip()[:240],
                sha256="",
            )
            f.sha256 = f.evidence_digest()
            findings.append(f)
    from . import scan_enterprise_source

    for row in scan_enterprise_source(text, lang, rel):
        findings.append(Finding(**row))
    if lang == "ts_js":
        add_js_credential_findings(text, rel, findings, Finding)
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
    path: Path, root: Path, cache: dict | None, filters=None
) -> tuple[str, str, list[Finding], bool, str | None, str]:
    rel = path.relative_to(root).as_posix()
    try:
        if path.is_symlink() or path.resolve() != path:
            return rel, "", [], False, "linked", ""
        raw = path.read_bytes()
    except OSError as exc:
        return rel, "", [], False, _read_failure(exc), ""
    if b"\0" in raw:
        return rel, "", [], False, "binary", ""
    digest = hashlib.sha256(raw).hexdigest()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return rel, "", [], False, "encoding", ""
    lang = sensor_language(rel, raw, EXT_LANG.get(path.suffix.lower()))
    if not lang:
        return rel, "", [], False, "interpreter", ""
    hit = _cached_lines(cache, rel, digest)
    found = _scan_text(text, lang, rel, filters[lang] if filters else None, hit)
    return rel, digest, found, hit is not None, None, lang


def _read_failure(exc):
    if isinstance(exc, PermissionError):
        return "permission"
    if isinstance(exc, FileNotFoundError):
        return "missing"
    return "read_error"


def _line_binding(rel, digest, indices):
    return hashlib.sha256(json.dumps([rel, digest, indices]).encode()).hexdigest()


def _cached_lines(cache, rel, digest):
    hit = cache.get(rel) if isinstance(cache, dict) else None
    if not isinstance(hit, dict):
        return None
    indices = hit.get("lines")
    if not isinstance(indices, list) or any(
        type(i) is not int or i < 0 for i in indices
    ):
        return None
    if hit.get("binding") == _line_binding(rel, digest, indices):
        return indices
    return None


def _observation(rel, digest, found, lang):
    return {
        "path_sha256": hashlib.sha256(rel.encode("utf8")).hexdigest(),
        "source_sha256": digest,
        "language": lang,
        "leads": [{"rule_id": f.rule_id, "line": f.line, "cwe": f.cwe} for f in found],
    }


def _scan_work(fn, items, size, threshold, cap):
    from ..worker_budget import optimal_worker_count, ordered_work

    if size < threshold:
        return map(fn, items)
    workers = optimal_worker_count(
        "io_bound", items=size, env_var="FACTORY_SCAN_WORKERS", cap=cap
    )
    return ordered_work(fn, items, workers)


def _scan_files_python(
    root: Path, files: Iterable[Path], cache: dict | None, filters=None
) -> tuple[list[Finding], dict, int, list[dict], list[dict]]:
    source = iter(files)
    first = list(islice(source, 32))

    def scan(path):
        if filters:
            return _scan_one_cached(path, root, cache, filters)
        return _scan_one_cached(path, root, cache)

    scanned = _scan_work(scan, chain(first, source), len(first), 32, 16)
    findings: list[Finding] = []
    observed = []
    cached_files: dict = {}
    cache_hits = 0
    omitted = []
    for rel, digest, found, is_hit, problem, lang in scanned:
        if problem:
            omitted.append({"path": rel, "reason_code": problem})
            continue
        observed.append(_observation(rel, digest, found, lang))
        if is_hit:
            cache_hits += 1
        if cache is not None:
            indices = sorted({f.line - 1 for f in found})
            cached_files[rel] = {
                "binding": _line_binding(rel, digest, indices),
                "lines": indices,
            }
        findings.extend(found)
    # Git and directory walks visit identical nested files in different orders.
    observed.sort(key=lambda row: row["path_sha256"])
    if any(
        a["path_sha256"] == b["path_sha256"] for a, b in zip(observed, observed[1:])
    ):
        raise ValueError("Duplicate sensor input path")
    return findings, cached_files, cache_hits, observed, omitted


def scan_tree(
    root: Path,
    exclude: set[str] | None = None,
    engine: str = "auto",
    cache_path: Path | None = None,
    *,
    files: Iterable[Path] | None = None,
) -> dict:
    """Rust selects candidate lines. Both paths apply the same Python rules and guards."""
    root = root.resolve()
    filters = _engine_filters(engine)
    fingerprint = _ruleset_fingerprint()
    backend = "sensors-rs" if filters else "python"
    profile = _cache_profile(backend, fingerprint) if cache_path else None
    cache = _load_cache(cache_path, profile) if profile else None
    unreadable = []
    source = (
        files
        if files is not None
        else iter_source_files(root, exclude, omitted=unreadable)
    )
    findings, cached_files, cache_hits, observed, omitted = _scan_files_python(
        root, source, cache, filters
    )
    if profile and cache_path and cached_files != cache:
        _save_cache(cache_path, {**profile, "files": cached_files})
    findings = _dedupe_sorted(findings)
    return {
        "schema": "factory.security-sensor-findings.v1",
        "root": str(root),
        "files_scanned": len(observed),
        "observer": {
            "schema": "factory.sensor-observations.v1",
            "authority": "review_only",
            "ruleset_sha256": fingerprint,
            "files": observed,
            "omitted_count": len(unreadable) + len(omitted),
            "state": "INCOMPLETE" if unreadable or omitted else "OK",
        },
        "omitted": unreadable + omitted,
        "cache_hits": cache_hits,
        "finding_count": len(findings),
        "engine": backend,
        "by_language": _by_language(observed),
        "findings": [_finding_dict(f, root) for f in findings],
    }


def _engine_filters(engine):
    if engine == "auto":
        engine = os.environ.get("FACTORY_SENSOR_ENGINE") or "python"
    if engine == "python":
        return None
    if engine != "rust":
        raise ValueError("Expected python or rust sensor engine")
    try:
        return {
            lang: _compiled_filter(
                tuple(r.get("prefilter", r["pattern"]) for r in rules)
            )
            for lang, rules in RULES.items()
        }
    except ImportError:
        raise RuntimeError(
            "Install the matching factoryline-sensors-rs 0.2 extension or select the Python engine."
        ) from None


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
            lang: [{k: v for k, v in r.items() if not k.startswith("_")} for r in rules]
            for lang, rules in sorted(RULES.items())
        },
        sort_keys=True,
    )
    rules = json.dumps([5, EXT_LANG, blob], sort_keys=True)
    return hashlib.sha256(rules.encode()).hexdigest()


@lru_cache(maxsize=2)
def _scanner_digest(backend):
    """Fingerprint the installed scanner once for its process lifetime."""
    source = Path(__file__)
    digest = hashlib.sha256(source.read_bytes())
    digest.update((source.parents[1] / "polyglot_policy_audit.py").read_bytes())
    digest.update((source.parents[1] / "the_janitor_core.py").read_bytes())
    if backend == "sensors-rs":
        from . import sensors_rs

        digest.update(Path(sensors_rs.__file__).read_bytes())
    return digest.hexdigest()


def _cache_profile(backend, fingerprint):
    try:
        return dict(
            engine=backend, ruleset=fingerprint, scanner=_scanner_digest(backend)
        )
    except (OSError, TypeError):
        return None


def save_sensor_identity():
    """Save feedback never reuses a result across engine or rule changes."""
    engine = os.environ.get("FACTORY_SENSOR_ENGINE") or "python"
    return engine, _ruleset_fingerprint(), _scan_text


def _load_cache(cache_path: Path | None, profile: dict) -> dict:
    """Per-file results keyed by content hash. Any ruleset change, corrupt file
    or schema mismatch discards the whole cache (never serves stale findings)."""
    if not cache_path or cache_path.is_symlink():
        return {}
    try:
        if cache_path.stat().st_size > 16 * 1024 * 1024:
            return {}
        data = json.loads(Path(cache_path).read_text(encoding="utf-8"))
        if all(data.get(key) == value for key, value in profile.items()) and isinstance(
            data.get("files"), dict
        ):
            return data["files"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        pass
    return {}


def _save_cache(cache_path: Path, data: dict) -> None:
    try:
        from ..contract import write_atomic_json

        if not cache_path.is_symlink():
            write_atomic_json(cache_path, data)
    except OSError:
        pass  # a cache that cannot be written only costs speed


def _by_language(findings) -> dict:
    counts = dict.fromkeys(EXT_LANG.values(), 0)
    for item in findings:
        if isinstance(item, dict) and "leads" in item:
            counts[item["language"]] += len(item["leads"])
            continue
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
    rules_by_lang = {r["rule_id"]: r for rules in RULES.values() for r in rules}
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
    for rules in RULES.values():
        for r in rules:
            r["_re"] = re.compile(r["pattern"])
            r["_unless"] = re.compile(r["unless"]) if r.get("unless") else None


compile_patterns()


def _gitlab_job_has_script(job):
    if job.id != "mapping":
        return False
    script = next((val for key, val in job.value if key.value == "script"), None)
    if script is None:
        return False
    lines = script.value if script.id == "sequence" else [script]
    return bool(lines) and all(
        line.id == "scalar"
        and line.tag == "tag:yaml.org,2002:str"
        and line.value.strip()
        for line in lines
    )


def _workflow_structure(documents, gitlab):
    if len(documents) != 1:
        raise ValueError("expected one workflow")
    root = documents[0]
    if gitlab:
        if root.id != "mapping" or not any(
            _gitlab_job_has_script(job) for _, job in root.value
        ):
            raise ValueError("GitLab template needs a job with script commands")
        return
    keys = {key.value for key, _ in root.value} if root and root.id == "mapping" else ()
    if not {"on", "jobs"} <= set(keys):
        raise ValueError("workflow needs on and jobs")
