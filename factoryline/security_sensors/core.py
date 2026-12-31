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
from functools import lru_cache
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


# This wheel resource contains only declarative patterns. Both scanner engines
# consume the same inventory and bind its contents into the ruleset fingerprint.
_RULE_PATH = Path(__file__).parents[1] / "data" / "security-sensor-rules.json"
RULES: dict[str, list[dict]] = json.loads(_RULE_PATH.read_bytes())

EXT_LANG = {
    suffix: lang
    for lang, extensions in (
        ("python", ".py .pyw"),
        ("java", ".java"),
        ("swift", ".swift"),
        ("c", ".c .h"),
        ("cpp", ".cc .cpp .cxx .c++ .hpp"),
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
_GO_TOKEN = re.compile(_C_TOKEN.pattern + r"|`[^`]*(?:`|\Z)")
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


def _command_operand(value, lang):
    if value.startswith(("//", "/*")):
        return " "
    literal = value[1:-1]
    if literal in {"sh", "bash", "/bin/sh", "/bin/bash", "-c"}:
        return f'"{literal}"'
    if lang == "go" and literal == "text/template":
        return literal
    if lang == "kotlin" and re.search(r"(?<!\\)(?:\\\\)*\$(?:\w|\{)", literal):
        return " interpolated "
    if lang == "swift" and re.search(r"(?<!\\)(?:\\\\)*\\\(", literal):
        return " interpolated "
    return " _ "


def _mask_config(text, lang):
    """Keep physical line numbers. A literal is an operand, never whitespace."""
    token = {"shell": _SH_TOKEN, "powershell": _PS_TOKEN, "go": _GO_TOKEN}.get(
        lang, _C_TOKEN
    )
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
        elif lang in {"go", "java", "kotlin", "swift", "rust"}:
            parts.append(_command_operand(value, lang))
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
            anchor = hit.start("anchor") if hit.lastgroup == "anchor" else hit.start()
            index += code.count("\n", offset, anchor)
            offset = anchor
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
                shell = rule["rule_id"] == "TSJS-SHELL-003"
                if shell and _regex_use(lines, index, rule):
                    continue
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


def _direct_request_value(node):
    if isinstance(node, ast.Subscript):
        source = node.value
    elif (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
    ):
        source = node.func.value
    else:
        return False
    return (
        isinstance(source, ast.Attribute)
        and source.attr in {"args", "GET", "POST", "query_params", "form"}
        and isinstance(source.value, ast.Name)
        and source.value.id == "request"
    )


def _raw_html_return(statement):
    if not isinstance(statement, ast.Return) or not isinstance(
        statement.value, ast.JoinedStr
    ):
        return False
    parts = statement.value.values
    return any(
        isinstance(part, ast.Constant) and re.search(r"<[A-Za-z]", part.value)
        for part in parts
    ) and any(
        isinstance(part, ast.FormattedValue) and _direct_request_value(part.value)
        for part in parts
    )


def _web_handler(fn):
    return any(
        isinstance(item, ast.Call)
        and isinstance(item.func, ast.Attribute)
        and item.func.attr in {"route", "get", "post", "put", "patch", "delete"}
        for item in fn.decorator_list
    )


def _python_context_rows(text, shell, html):
    """Share a single parse and traversal. Nested scopes own their return values."""
    commands, returns = set(), set()
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return commands, returns
    pending = [(tree, False)]
    while pending:
        node, handler = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            handler = html and _web_handler(node)
        elif isinstance(node, ast.ClassDef):
            handler = False
        elif shell and isinstance(node, ast.Call) and _dynamic_shell_call(node):
            commands.add(node.lineno - 1)
        elif handler and _raw_html_return(node):
            returns.add(node.lineno - 1)
        pending.extend((child, handler) for child in ast.iter_child_nodes(node))
    return commands, returns


def _python_hits(text, hits, rules, cached):
    # Literal masking hides f-string expressions from the line prefilter.
    combined = list(hits)
    shell = any(rule["rule_id"] == "PY-CMD-003" for _, rule in combined)
    html = all(token in text for token in ("@", "request", "return", "<"))
    if not (shell or html):
        return combined
    commands, rows = _python_context_rows(text, shell, html)
    if shell:
        combined = [
            (i, r) for i, r in combined if r["rule_id"] != "PY-CMD-003" or i in commands
        ]
    if cached is not None:
        rows.intersection_update(cached)
    if not rows:
        return combined
    rows.difference_update(i for i, rule in combined if rule["rule_id"] == "PY-XSS-002")
    for rule in rules:
        if rule["rule_id"] == "PY-XSS-002":
            combined.extend((i, rule) for i in sorted(rows))
    return sorted(combined, key=lambda hit: hit[0])


def _mask_python_noncode(text: str) -> list[str]:
    """Mask Python comments and strings while preserving line numbers."""
    parts, cursor = [], 0
    starts = [0]
    for line in text.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type not in {tokenize.STRING, tokenize.COMMENT}:
                continue
            start = starts[token.start[0] - 1] + token.start[1]
            end = starts[token.end[0] - 1] + token.end[1]
            parts.append(text[cursor:start])
            parts.append("\n".join(" " * len(s) for s in text[start:end].split("\n")))
            cursor = end
    except (IndentationError, tokenize.TokenError):
        return text.splitlines()
    parts.append(text[cursor:])
    return "".join(parts).splitlines()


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


def _js_regex_binding(text, name, index):
    """Require a single literal declaration and exactly one use anywhere in the file."""
    from ..polyglot_policy_audit import _JS_REGEX_BODY, _JS_TEXT, _can_precede_js_regex

    if text.count(name) != 2 or re.search(r"\b(?:with|eval)\s*\(|(?<!\\)\\u", text):
        return False
    declaration = re.search(r"(?m)^[ \t]*const[ \t]+" + name + r"\s*=\s*(?=/)", text)
    if not declaration or text.count("\n", 0, declaration.end()) > index:
        return False
    depth, pos = 0, text.find("\n") + 1 if text.startswith("#!") else 0
    while (token := _JS_TEXT.search(text, pos)) and token.start() <= declaration.end():
        code = text[pos : token.start()]
        depth += code.count("{") - code.count("}")
        pos = token.end()
        if token[0] != "/" or not _can_precede_js_regex(text, token.start()):
            continue
        literal = _JS_REGEX_BODY.match(text, token.start())
        if not literal:
            return False
        if token.start() == declaration.end():
            return depth == 0 and text[literal.end() :].lstrip().startswith(";")
        pos = literal.end()
    return False


def _regex_use(lines, index, rule):
    before = "\n".join(lines[:index]).rstrip()
    for match in rule["_re"].finditer(lines[index]):
        prefix = before[-1:] + "\n" + lines[index][: match.start()]
        receiver = re.search(r"(?:[;={}]|\breturn)\s*([A-Za-z_]\w*)\s*\.\s*\Z", prefix)
        if not receiver or not match[0].startswith("exec("):
            return False
        if not _js_regex_binding("\n".join(lines), receiver[1], index):
            return False
    return True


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
                hits = _python_hits(text, hits, rules, cached)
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


def _pattern_workers(count):
    """File-local work needs no copy of the project's Python syntax model."""
    import multiprocessing

    from .. import worker_budget as budget

    stats = budget._SCAN_STATS.get() or {}
    if (
        count < 128
        or stats.get("phase") != "fast checks"
        or multiprocessing.current_process().daemon
        or budget.spawn_pool_failure()
    ):
        return 0
    deadline = stats.get("_scan_deadline")
    if deadline is None and budget._SCAN_PROGRESS.get() is None:
        return 0
    if deadline is not None and deadline - budget.monotonic() < 5:
        return 0
    from ..capability_evidence import _sensor_slots

    cap = budget._positive_env_int("FACTORY_SCAN_WORKERS") or 8
    # Idle model processes already count against available memory. Only
    # outstanding work competes for CPUs once the Python phase has returned.
    pool = budget._SPAWN_POOL
    models = getattr(pool, "_max_workers", 0)
    pending = getattr(pool, "_pending_work_items", None)
    if pending is not None:
        models = min(models, len(pending))
    slots = _sensor_slots(budget.cpu_kernel_profile(), count, 0, cap, models)
    return slots if slots >= 2 else 0


def _pattern_batch(root, entries, identity):
    if identity != (_scanner_digest("python"), _ruleset_fingerprint()):
        return None
    return os.getpid(), [_scan_one_cached(path, root, hit) for path, hit in entries]


def _pattern_windows(root, files, cache, slots, stats):
    """Bound in-flight work and return verified batches in original input order."""
    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor

    identity = _scanner_digest("python"), _ruleset_fingerprint()
    processes = set()
    with ProcessPoolExecutor(
        max_workers=slots, mp_context=multiprocessing.get_context("spawn")
    ) as executor:
        pending = []
        for start in range(0, len(files), 4):
            entries = []
            for path in files[start : start + 4]:
                rel = path.relative_to(root).as_posix()
                hit = {rel: cache[rel]} if cache and rel in cache else None
                entries.append((path, hit))
            expected = [path.relative_to(root).as_posix() for path, _ in entries]
            task = executor.submit(_pattern_batch, root, entries, identity)
            pending.append((task, expected))
            if len(pending) >= 2 * slots:
                yield from _pattern_results(pending.pop(0), processes, stats)
        for task in pending:
            yield from _pattern_results(task, processes, stats)


def _pattern_results(batch, processes, stats):
    task, expected = batch
    result = task.result()
    if result is None or [row[0] for row in result[1]] != expected:
        raise RuntimeError("Pattern worker or file coverage mismatch")
    pid, rows = result
    processes.add(pid)
    stats["pattern_processes"] = len(processes)
    return rows


def _pattern_capacity(files, filters):
    if (
        filters
        or not isinstance(files, list)
        or not (slots := _pattern_workers(len(files)))
    ):
        return 0
    # Avoid spawn overhead on small projects. This is only a scheduling hint.
    size = 0
    for path in files:
        try:
            size += path.lstat().st_size
        except OSError:
            continue
        if size >= 1024 * 1024:
            return slots
    return 0


def _pattern_rows(root, files, cache, scan, filters):
    from ..worker_budget import _SCAN_STATS

    stats = _SCAN_STATS.get()
    slots = _pattern_capacity(files, filters)
    if stats is not None and isinstance(files, list) and len(files) >= 128:
        stats.update(pattern_slots=slots, pattern_processes=0)
    if slots and stats is not None:
        consumed = 0
        try:
            for row in _pattern_windows(root, files, cache, slots, stats):
                consumed += 1
                yield row
            return
        except (OSError, RuntimeError):
            # Drain before replaying only the unreported suffix in the parent.
            stats["pattern_fallback"] = True
            files = files[consumed:]
    source = iter(files)
    first = list(islice(source, 32))
    yield from _scan_work(scan, chain(first, source), len(first), 32, 16)


def _scan_files_python(
    root: Path, files: Iterable[Path], cache: dict | None, filters=None
) -> tuple[list[Finding], dict, int, list[dict], list[dict]]:
    def scan(path):
        if filters:
            return _scan_one_cached(path, root, cache, filters)
        return _scan_one_cached(path, root, cache)

    scanned = _pattern_rows(root, files, cache, scan, filters)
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
    rules = json.dumps([6, EXT_LANG, blob], sort_keys=True)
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
