"""Offline configuration analysis and cross-file facts for source languages."""

from __future__ import annotations
import re
from bisect import bisect_right
from functools import lru_cache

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

_POLICY_HINT_TOKENS = (
    "unauthorized ssl verifypeer curlopt revocation insecure invalid cleartext debuggable arbitrary"
).split()


def _has_policy_key_hint(text: str) -> bool:
    low = text.lower()
    return any(tok in low for tok in _POLICY_HINT_TOKENS)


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
# Escapes, character classes and ordinary characters have disjoint first bytes.
_JS_REGEX_BODY = re.compile(
    r"/(?:\\[^\r\n\u2028\u2029]|\[(?:\\[^\r\n\u2028\u2029]|[^\]\\\r\n\u2028\u2029])*\]|[^/\\\[\r\n\u2028\u2029])+/[a-z]*"
)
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
_JS_IMPORT_EXTS = ("", *".js .ts .mjs .cjs .mts .cts .jsx .tsx".split()) + tuple(
    "/index" + suffix for suffix in (".js", ".ts", ".mjs", ".cjs")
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


def _shell_segments(text):
    raw_lines = text.splitlines()
    cleaned_lines = _strip_shell_heredocs(raw_lines) if "<<" in text else raw_lines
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
            if seg.startswith(
                ("[ ", "[[ ", "test ", "[\t", "[[\t", "test\t")
            ) or seg in {"[", "[[", "test"}:
                continue
            yield line_no, seg


def _shell_scope(tok, scopes):
    if tok == "{":
        if len(scopes) > 128:
            raise RecursionError
        scopes.append({})
    elif tok == "}":
        if len(scopes) > 1:
            scopes.pop()
    else:
        return False
    return True


def _shell_prefix(words):
    idx = 0
    readonly = False
    while idx < len(words) and words[idx] in _SH_PREFIX_WORDS:
        readonly |= words[idx] == "readonly"
        idx += 1
        while idx < len(words) and words[idx].startswith("-") and len(words[idx]) > 1:
            readonly |= "r" in words[idx][1:]
            idx += 1
    return idx, readonly


def _shell_assignments(seg, scopes, sources):
    if _shell_scope(seg, scopes):
        return
    if src_match := _SH_SOURCE_CMD.match(seg):
        target = src_match[1] or src_match[2] or src_match[3]
        if target and not any(ch in target for ch in "$`*?[]"):
            if len(sources) < 64:
                sources.append(target)
        return
    words = _shell_words(seg)
    idx, readonly = _shell_prefix(words)
    for tok in words[idx:]:
        if _shell_scope(tok, scopes):
            continue
        assign = _SH_ASSIGN_TOKEN.match(tok)
        if not assign:
            break
        yield assign[1], _unquote_shell_value(assign[2]), readonly


def _store_constant(scopes, exports, key, value):
    if len(scopes[-1]) >= 1024:
        raise ValueError("policy symbols")
    scopes[-1][key] = value
    if len(scopes) == 1 and len(exports) < 256:
        exports[key] = value


def _shell_value(key, val, readonly, scopes, exports, pending, line_no):
    literal = val.lower()
    if literal in _BOOL_LITERALS and readonly:
        _store_constant(scopes, exports, key, literal)
        return literal
    if ref := _SH_VAR_REF.match(val):
        name = ref[1] or ref[2]
        found, resolved = _scope_lookup(scopes, name)
        if not found:
            if _normalize_policy_key(key) in _POLICY_RULES and len(pending) < 256:
                pending.append([line_no, key, name])
        elif resolved is None:
            scopes[-1][key] = None
        elif readonly and len(scopes[-1]) < 1024:
            _store_constant(scopes, exports, key, resolved)
        return resolved
    scopes[-1][key] = None
    if len(scopes) == 1:
        exports.pop(key, None)
    return literal if literal in _BOOL_LITERALS else None


def _policy_shell_analyze(text: str) -> tuple[list[tuple[str, int]], dict | None]:
    if (
        not _has_policy_key_hint(text)
        and not _has_shell_xref_hint(text)
        and text.count("{") <= 128
    ):
        return [], None
    scopes: list[dict[str, str | None]] = [{}]
    exports: dict[str, str] = {}
    sources: list[str] = []
    pending: list[list] = []
    signals: list[tuple[str, int]] = []
    for line_no, seg in _shell_segments(text):
        for key, val, readonly in _shell_assignments(seg, scopes, sources):
            value = _shell_value(key, val, readonly, scopes, exports, pending, line_no)
            if value is not None and (rule := _policy_option(key, value)):
                signals.append((rule, line_no))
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


def _js_object_exports(clean, top_consts, exports):
    if "module.exports" not in clean:
        return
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


def _js_exports(clean, top_consts, exports):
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
    _js_object_exports(clean, top_consts, exports)


def _js_imports(clean, imports, ns_imports):
    for m in _JS_IMPORT_NAMED.finditer(clean):
        spec = m[2]
        for part in m[1].split(","):
            pieces = [p.strip() for p in re.split(r"\bas\b", part.strip()) if p.strip()]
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
            _js_exports(clean, top_consts, exports)
        if has_import:
            _js_imports(clean, imports, ns_imports)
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


def _kotlin_exports(clean, exports, prefix=""):
    for m in _KT_EXPORT_VAL.finditer(clean):
        if m[1] != "private" and len(exports) < 256:
            exports[prefix + m[2]] = m[3].lower()


def _kotlin_imports(clean, imports, wildcards):
    for m in _KT_IMPORT.finditer(clean):
        target, alias = m[1], m[2]
        if target.endswith(".*"):
            wildcards.append(target[:-2])
        else:
            local = alias or target.rsplit(".", 1)[-1]
            imports[local] = target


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
        _kotlin_imports(clean, imports, wildcards)
    if has_val:
        _kotlin_exports(clean, exports)
        if "object " in clean:
            for obj in _KT_OBJECT.finditer(clean):
                if obj[1] != "private":
                    _kotlin_exports(obj[3], exports, obj[2] + ".")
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


def _needs_policy_scan(text):
    if _has_policy_key_hint(text):
        return True
    decl_mentions = text.count("const") + text.count("val") + text.count("final")
    low_decl_count = decl_mentions < 1024 or len(_DECL_BOOL_COUNT.findall(text)) < 1024
    return _max_brace_depth_exceeded(text, 128) or not low_decl_count


def _policy_exports(text, is_js, is_kt):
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


def _policy_pattern(language):
    if language in _JS_LANGS:
        return _POLICY_TOKENS_JS
    if language == "kotlin":
        return _POLICY_TOKENS_KOTLIN
    return (
        _POLICY_TOKENS_HASH
        if language in _HASH_COMMENT_LANGS
        else _POLICY_TOKENS_CLIQUE
    )


def _policy_matches(text, language):
    pattern = _policy_pattern(language)
    nested_comments = language in _NESTED_COMMENT_LANGS
    pos = text.find("\n") + 1 if text.startswith("#!") and "\n" in text else 0
    end_pos = len(text)
    finditer = pattern.finditer

    while pos < end_pos:
        jumped = False
        for match in finditer(text, pos):
            lg = match.lastgroup
            if lg in ("skip", "qstr"):
                continue
            if lg == "block":
                pos = _block_end(text, match.end(), nested_comments)
                jumped = True
                break
            if lg == "slash":
                if _can_precede_js_regex(text, match.start()):
                    if rx := _JS_REGEX_BODY.match(text, match.start()):
                        pos = rx.end()
                        jumped = True
                        break
                continue
            yield match
        if not jumped:
            break


def _block_end(text, pos, nested):
    if nested:
        return _skip_nested_block(text, pos)
    close = text.find("*/", pos)
    return close + 2 if close >= 0 else len(text)


def _policy_binding(text, match, scopes, track_params):
    lg = match.lastgroup
    if lg == "brace":
        if match.group(0) == "{":
            if len(scopes) > 128:
                raise RecursionError
            scopes.append(
                _extract_brace_params(text, match.start()) if track_params else {}
            )
        elif len(scopes) > 1:
            scopes.pop()
        return None
    if lg == "mut" or lg == "mkey":
        scopes[-1][match["mkey"]] = None
        return None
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
            return None
        value = match["value"]
        decl = None
        sep = match["sep"]
    if sep == ":" and not decl and _is_ternary_colon(text, match.start()):
        return None
    return key, value, decl, sep


def _bind_policy_constant(scopes, top_consts, key, value, decl, sep):
    if not decl:
        if key in scopes[-1] and sep == "=":
            scopes[-1][key] = None
        return False
    resolved = value.lower()
    if resolved not in _BOOL_LITERALS:
        found, resolved = _scope_lookup(scopes, value)
        if not found or resolved is None:
            scopes[-1][key] = None
            return False
    _store_constant(scopes, top_consts, key, resolved)
    return True


def _policy_events(text, language, top_consts):
    is_js = language in _JS_LANGS
    can_xref = language in _XREF_LANGS
    has_xref_import = can_xref and (
        ("import" in text or "require" in text) if is_js else True
    )
    scopes: list[dict[str, str | None]] = [{}]
    const_count = 0
    for match in _policy_matches(text, language):
        binding = _policy_binding(text, match, scopes, const_count or has_xref_import)
        if not binding:
            continue
        key, value, _, _ = binding
        const_count += _bind_policy_constant(scopes, top_consts, *binding)
        resolved = value.lower()
        if resolved not in _BOOL_LITERALS:
            found, resolved = _scope_lookup(scopes, value)
            if not found:
                if can_xref and _normalize_policy_key(key) in _POLICY_RULES:
                    yield match.start(), None, key, value
                continue
        if resolved is not None and (rule := _policy_option(key, resolved)):
            yield match.start(), rule, key, value


def _policy_code_analyze(
    text: str, language: str = ""
) -> tuple[list[tuple[str, int]], dict | None]:
    """Review literal options, lexical immutable aliases, and bounded cross-file hooks."""
    if language == "shell":
        return _policy_shell_analyze(text)
    is_js = language in _JS_LANGS
    is_kt = language == "kotlin"
    if not _needs_policy_scan(text):
        return _policy_exports(text, is_js, is_kt)
    top_consts: dict[str, str] = {}
    pending: list[list] = []
    signals: list[tuple[str, int]] = []
    last, line = 0, 1
    for start, rule, key, value in _policy_events(text, language, top_consts):
        line += text.count("\n", last, start)
        last = start
        if rule:
            signals.append((rule, line))
        elif len(pending) < 256:
            pending.append([line, key, value])
    xref = None
    if is_js:
        xref = _extract_js_xref(text, top_consts, pending)
    elif is_kt:
        xref = _extract_kotlin_xref(text, pending)
    return signals, xref


_QUOTED = r"""'(?:\\.|[^'\\])*+'|"(?:\\.|[^"\\])*+"|\x60(?:\\.|[^\x60\\])*+\x60"""
_COMMENTS = r"//[^\n]*|/\*.*?\*/"
_JS_TEXT = re.compile(_COMMENTS + "|" + _QUOTED + r"""|['"\x60/]""", re.S)
_PHP_TEXT = re.compile(
    _COMMENTS + "|#[^\n]*|" + _QUOTED + r"""|['"\x60]|<<<|\?>|/\*""", re.S
)


def _closed_tokens(text, php):
    """Stop at ambiguous syntax rather than treating subsequent code as data."""
    tokens = _PHP_TEXT if php else _JS_TEXT
    pos = 0
    while token := tokens.search(text, pos):
        value = token[0]
        if value == "/":
            regex = _JS_REGEX_BODY.match(text, token.start())
            if not regex or not _can_precede_js_regex(text, token.start()):
                return
            pos = regex.end()
            continue
        if len(value) == 1 or value in {"/*", "<<<", "?>"}:
            return
        pos = token.end()
        yield token


def _literal_spans(text, php):
    """Only closed, non-interpolated literals can provide example context."""
    if php and "<?" in text and not text.lstrip().startswith(("<?php", "<?=")):
        # A URL or comment marker in markup says nothing about later PHP code.
        return
    for token in _closed_tokens(text, php):
        value = token[0]
        if php:
            if "?>" in value or value.startswith("#["):
                return
            if value.startswith(("//", "/*", "#")) or (
                value.startswith("'") and _data_position(text, token.start())
            ):
                yield token.span()
        elif value.startswith("`"):
            if "${" in value:
                if not _SIMPLE_TEMPLATE.fullmatch(value):
                    return
            elif _data_position(text, token.start()):
                yield token.span()


_SIMPLE_TEMPLATE = re.compile(
    r"\x60(?:[^$\x60\\]|\\.|\$(?!\{)|\$\{[^{}`'\x22/\\]*\})*+\x60", re.S
)


def _data_position(text, start):
    return (
        text[max(0, start - 120) : start].rstrip().endswith(("=", ":", "[", ",", "=>"))
    )


def _all_in_data(matches, offset, spans):
    # Rules can visit different columns of one row in any order.
    for match in matches:
        start = offset + match.start()
        slot = bisect_right(spans, (start, float("inf"))) - 1
        if slot < 0 or spans[slot][1] < offset + match.end():
            return False
    return True


_PHP_VAR = r"\$[a-zA-Z_][a-zA-Z_0-9]*"
_PHP_COPY = re.compile(
    rf"({_PHP_VAR})\s*=\s*({_PHP_VAR})(?:\s*\[\s*(?:\x00|\d+|{_PHP_VAR})\s*\])*"
)
_PHP_LITERAL = re.compile(rf"({_PHP_VAR})\s*=\s*(?:\x00|\d+|true|false|null)", re.I)
_PHP_EVAL = re.compile(rf"(?i:(?:return\s+)?(eval))\s*\(\s*({_PHP_VAR})\s*\)")
_PHP_INPUTS = frozenset({"$_GET", "$_POST", "$_REQUEST", "$_COOKIE"})


def _php_statements(text):
    """Preserve line numbers but keep quotes, comments and uncertain syntax out of code."""
    text = re.sub(r"\A(\s*)<\?php\b", r"\1", text, flags=re.I)
    pieces, start = [], 0
    for token in _PHP_TEXT.finditer(text):
        pieces.append(text[start : token.start()])
        value = token[0]
        if value == "?>" or (value.startswith(("//", "#")) and "?>" in value):
            pieces.append(";")
            break
        if value in {"'", '"', "\x60", "/*", "<<<"}:
            break
        pieces.append(
            (" " if value.startswith(("/", "#")) else "\0") + "\n" * value.count("\n")
        )
        start = token.end()
    else:
        pieces.append(text[start:])
    line = start = 0
    masked = "".join(pieces)
    for part in re.finditer(r"[;{}]", masked):
        code = masked[start : part.start()]
        start = part.end()
        prefix = code[: len(code) - len(code.lstrip())]
        if part[0] != ";":
            yield line, None
        elif code.strip():
            yield line + prefix.count("\n"), code.strip()
        line += code.count("\n")


def _php_eval_aliases(lines):
    """Follow exact local assignments in straight-line code, stopping at unknown effects."""
    text = "\n".join(lines)
    if "eval" not in text.lower() or "$_" not in text:
        return set()
    aliases, sinks = set(_PHP_INPUTS), set()
    for line, statement in _php_statements(text):
        if statement is None:
            aliases = set(_PHP_INPUTS)
        elif copy := _PHP_COPY.fullmatch(statement):
            dest, source = copy.groups()
            if source in aliases:
                aliases.add(dest)
            else:
                aliases.discard(dest)
        elif literal := _PHP_LITERAL.fullmatch(statement):
            aliases.discard(literal[1])
        else:
            call = _PHP_EVAL.fullmatch(statement)
            if call and call[2] in aliases and call[2] not in _PHP_INPUTS:
                sinks.add(line + statement[: call.start(1)].count("\n"))
            aliases.intersection_update(_PHP_INPUTS)
    return sinks


def contextual_pattern_hits(lines, hits, lang, rules=()):
    """Retain quoted examples for review without mistaking them for live calls."""
    if lang == "php" and rules:
        indirect = _php_eval_aliases(lines)
        if indirect:
            rule = next(r for r in rules if r["rule_id"] == "PHP-EVAL-001")
            # Native line filtering has no information about preceding assignments.
            hits = [(i, r) for i, r in hits if i not in indirect or r is not rule]
            yield from ((i, rule) for i in sorted(indirect))
    spans = None
    row = offset = 0
    for index, rule in hits:
        if rule["rule_id"] in {
            "TSJS-SQLI-007",
            "PHP-INCL-006",
            "PHP-CMD-005",
            "PHP-EVAL-001",
        }:
            if spans is None:
                spans = list(_literal_spans("\n".join(lines), lang == "php"))
            while row < index:
                offset += len(lines[row]) + 1
                row += 1
            if _all_in_data(rule["_re"].finditer(lines[index]), offset, spans):
                rule = dict(
                    rule,
                    severity="warning",
                    message="Quoted example or comment. " + rule["message"],
                )
        yield index, rule


_REQUIREMENT_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_REQUIREMENT_EXTRAS = rf"\[{_REQUIREMENT_NAME}(?:,{_REQUIREMENT_NAME})*\]"
_REQUIREMENT = re.compile(
    rf"(?:\.{_REQUIREMENT_EXTRAS}|{_REQUIREMENT_NAME}(?:{_REQUIREMENT_EXTRAS})?"
    r"(?:\s*(?:==|!=|>=|<=|>|<)\s*[0-9]+(?:\.[0-9]+)*)?)"
    r"(?:\s+--hash=sha256:[0-9a-f]{64})*"
)


def _requirements_policy(text, row):
    """Check the local subset only. Never follow includes or fetch packages."""
    count, buf, start = 0, "", 0
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if not buf:
            start = number
        if line.endswith("\\"):
            buf = f"{buf} {line[:-1].strip()}".strip()
            continue
        full, buf = f"{buf} {line}".strip(), ""
        if not _REQUIREMENT.fullmatch(full):
            row["line"] = start
            return "unsupported_dependency", ()
        count += 1
    if buf:
        row["line"] = start
        return "unsupported_dependency", ()
    row["rules_checked"] = count
    return "requirements", ()
