import os
import stat
import time

__version__ = "0.56.1"

import ast
import hashlib
import json as _json
from datetime import datetime as _datetime, timezone as _timezone
from pathlib import Path as _Path


SCAN_LEGEND = """Scan scope · Python static analysis, advisory local patterns and configured workers.
Run factory adopt --verify-workers to check the signed plan. Use factory scan . --explain to scan.
Default exits · 0=no blocking checks, 1=--fail-on findings, 2=blocked, invalid, high findings or unmet strict policy, 3=entitlement, 5=deadline.
With --detailed-exit-codes · 0=PASS, 1=FINDINGS, 2=BLOCKED, 3=ENTITLEMENT, 4=INCOMPLETE, 5=BUDGET."""


def _local_display(env):
    import sys

    if any(
        env.get(k)
        for k in (
            "CI",
            "SSH_CONNECTION",
            "SSH_CLIENT",
            "VSCODE_REMOTE_NAME",
            "GITHUB_ACTIONS",
            "SSH_TTY",
            "CODESPACES",
            "PYTEST_CURRENT_TEST",
            "T3CODE_THREAD_ID",
            "VSCODE_AGENT_FOLDER",
            "FACTORY_LIVE_OPERATION",
        )
    ):
        return False
    if env.get("CLAUDE_CODE_REMOTE") in ("true", "1"):
        return False
    return sys.platform in ("win32", "darwin") or bool(
        env.get("DISPLAY") or env.get("WAYLAND_DISPLAY")
    )


def _shell_host(env, editor_host):
    """Match local shell integrations without importing any IDE or browser SDK."""

    if env.get("CLAUDECODE") == "1" or env.get("CLAUDE_CODE_SESSION_ID"):
        return "claude"
    if env.get("OPENCODE") or env.get("OPENCODE_SESSION_ID"):
        return "opencode"
    if env.get("DEEPSEEK_SESSION_ID"):
        return "deepseek"
    return editor_host(env)


def _editor_host(env):
    if env.get("TERMINAL_EMULATOR", "").startswith("JetBrains"):
        return "jetbrains"
    if (
        env.get("CURSOR_TRACE_ID")
        or env.get("TERM_PROGRAM") == "cursor"
        or "cursor" in env.get("VSCODE_GIT_ASKPASS_NODE", "").lower()
    ):
        return "cursor"
    if env.get("TERM_PROGRAM") == "vscode":
        return "vscode"
    return None


def check_exit_code(verdict: str) -> int:
    """Only completed advisory outcomes and an explicit no-op may exit zero."""
    return 0 if verdict in ("PASS", "WARN", "NO_CHANGES") else 2


def canonical_json_bytes(value: object) -> bytes:
    """Strict UTF-8 receipt encoding shared by byte-equivalent producers."""
    return _json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def canonical_json_compat_bytes(value: object) -> bytes:
    """Preserve existing UTF-8 receipt bytes, including legacy non-finite values."""
    return _json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=True
    ).encode("utf-8")


def canonical_ascii_json_compat_bytes(value: object) -> bytes:
    """Preserve existing ASCII-escaped receipt bytes and non-finite handling."""
    return _json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=True
    ).encode("utf-8")


def sha256_hex(value: bytes) -> str:
    """Hex SHA-256 of raw bytes."""
    return hashlib.sha256(value).hexdigest()


def canonical_sha(value: object) -> str:
    """Hex SHA-256 of strict canonical JSON."""
    return sha256_hex(canonical_json_bytes(value))


def canonical_or_bytes_sha(value: object) -> str:
    """Hex SHA-256 of raw bytes, or of strict canonical JSON for other values."""
    return sha256_hex(
        value if isinstance(value, bytes) else canonical_json_bytes(value)
    )


def compat_sha(value: object) -> str:
    """Hex SHA-256 of legacy-compatible UTF-8 canonical JSON."""
    return sha256_hex(canonical_json_compat_bytes(value))


def ascii_compat_sha(value: object) -> str:
    """Hex SHA-256 of legacy-compatible ASCII canonical JSON."""
    return sha256_hex(canonical_ascii_json_compat_bytes(value))


def read_bounded(stream, limit: int) -> bytes:
    """Read up to limit + 1 bytes, sizing the initial allocation to a regular file.

    Retain the overflow byte even when the file grows after fstat. Callers
    still check the size, identity and digest before using the result.
    """

    try:
        info = os.fstat(stream.fileno())
    except (OSError, ValueError, AttributeError):
        return stream.read(limit + 1)
    if not stat.S_ISREG(info.st_mode):
        return stream.read(limit + 1)
    raw = stream.read(min(info.st_size, limit) + 1)
    if len(raw) > info.st_size and len(raw) <= limit:
        raw += stream.read(limit + 1 - len(raw))
    return raw


def file_sha256(path) -> str:
    """Hex SHA-256 of a file, streamed in 1 MiB chunks."""
    digest = hashlib.sha256()
    with _Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_text(path, content: str) -> str:
    """Replace a UTF-8 text file through a sibling temporary and return its digest."""
    encoded = content.encode("utf-8")
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_bytes(encoded)
    temporary.replace(path)
    return sha256_hex(encoded)


def is_sha256_hex(value: object) -> bool:
    """True for a lowercase 64-character hexadecimal digest string."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def utc_now() -> _datetime:
    """Timezone-aware current UTC time."""
    return _datetime.now(_timezone.utc)


def utc_iso() -> str:
    """Current UTC time as ISO-8601 with microseconds and +00:00."""
    return utc_now().isoformat()


def utc_stamp() -> str:
    """Current UTC time as second-precision ISO-8601 with a Z suffix."""
    return utc_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")


def node_span(node):
    """Source span of an AST node as [lineno, col, end_lineno, end_col]."""
    return [
        getattr(node, key, None)
        for key in ("lineno", "col_offset", "end_lineno", "end_col_offset")
    ]


_WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {
        f"{device}{digit}"
        for device in ("COM", "LPT")
        for digit in "123456789\xb9\xb2\xb3"
    }
)


def windows_reserved_segment(part: str) -> bool:
    """Match PureWindowsPath.is_reserved() for one segment without its 3.13 deprecation cost."""
    stem = part.partition(".")[0].partition(":")[0].rstrip(" ")
    return stem.upper() in _WINDOWS_RESERVED_NAMES


_ORIG_AST_WALK = ast.walk
_ORIG_ITER_CHILD_NODES = ast.iter_child_nodes
_ORIG_ITER_FIELDS = ast.iter_fields


def fast_ast_nodes(tree, *, limit=None) -> list | None:
    """Walk breadth first, refusing over-budget trees as soon as nodes are queued."""
    if limit is not None and limit < 1:
        return None
    if (
        ast.walk is not _ORIG_AST_WALK
        or ast.iter_child_nodes is not _ORIG_ITER_CHILD_NODES
        or ast.iter_fields is not _ORIG_ITER_FIELDS
    ):
        return _instrumented_nodes(tree, limit)
    return _walk_syntax(tree, limit)


def _instrumented_nodes(tree, limit):
    nodes = []
    for node in ast.walk(tree):
        if limit is not None and len(nodes) >= limit:
            return None
        nodes.append(node)
    return nodes


def _walk_syntax(tree, limit, parents=None):
    # Keep repeated nodes and the last parent of each shared node, like ast.walk.
    ast_cls, list_cls = ast.AST, list
    nodes = [tree]
    append = nodes.append
    if limit is None:
        if parents is None:
            return _walk_unbounded(nodes, append, ast_cls, list_cls)
        return _walk_with_parents(nodes, append, parents, ast_cls, list_cls)
    if parents is None:
        return _walk_bounded(nodes, append, limit, ast_cls, list_cls)
    for parent in nodes:
        for child in ast.iter_child_nodes(parent):
            if len(nodes) >= limit:
                return None
            append(child)
            parents[id(child)] = parent
    return nodes


_FIELD_MISSING = object()


def _walk_bounded(nodes, append, limit, ast_cls, list_cls):
    missing = _FIELD_MISSING
    for parent in nodes:
        ndict = parent.__dict__
        for field in parent._fields:
            val = ndict.get(field, missing)
            if val is missing:
                val = getattr(parent, field, None)
            if isinstance(val, ast_cls):
                if len(nodes) >= limit:
                    return None
                append(val)
            elif isinstance(val, list_cls):
                for child in val:
                    if isinstance(child, ast_cls):
                        if len(nodes) >= limit:
                            return None
                        append(child)
    return nodes


def _walk_unbounded(nodes, append, ast_cls, list_cls):
    missing = _FIELD_MISSING
    for parent in nodes:
        ndict = parent.__dict__
        for field in parent._fields:
            val = ndict.get(field, missing)
            if val is missing:
                val = getattr(parent, field, None)
            if isinstance(val, ast_cls):
                append(val)
            elif isinstance(val, list_cls):
                for child in val:
                    if isinstance(child, ast_cls):
                        append(child)
    return nodes


def _walk_with_parents(nodes, append, parents, ast_cls, list_cls):
    missing = _FIELD_MISSING
    for parent in nodes:
        ndict = parent.__dict__
        for field in parent._fields:
            val = ndict.get(field, missing)
            if val is missing:
                val = getattr(parent, field, None)
            if isinstance(val, ast_cls):
                append(val)
                parents[id(val)] = parent
            elif isinstance(val, list_cls):
                for child in val:
                    if isinstance(child, ast_cls):
                        append(child)
                        parents[id(child)] = parent
    return nodes


def _fresh_tree_index(tree):
    """Read syntax once in breadth-first order, ignoring any analysis sidecars."""
    if (
        ast.iter_child_nodes is not _ORIG_ITER_CHILD_NODES
        or ast.iter_fields is not _ORIG_ITER_FIELDS
    ):
        nodes, parents = [tree], {}
        for parent in nodes:
            for child in ast.iter_child_nodes(parent):
                nodes.append(child)
                parents[id(child)] = parent
        return tuple(nodes), parents
    parents = {}
    return tuple(_walk_syntax(tree, None, parents)), parents


def tree_index(tree):
    """Cached (nodes, parents-by-id) for a scope-bound tree; rebinding resets the index."""
    index = getattr(tree, "_security_tree_index", None)
    if index is None:
        index = _fresh_tree_index(tree)
        tree._security_tree_index = index
    return index


def read_yaml(raw, *, strings_only=False):
    """Read plain YAML data, with the ~10x faster C parser where PyYAML has it."""
    import yaml

    if strings_only:
        if yaml.__with_libyaml__:
            return yaml.load(raw, Loader=yaml.CBaseLoader)
        return yaml.load(raw, Loader=yaml.BaseLoader)
    if yaml.__with_libyaml__:
        return yaml.load(raw, Loader=yaml.CSafeLoader)
    return yaml.load(raw, Loader=yaml.SafeLoader)


class CodedError(ValueError):
    """Fail-closed validation error carrying a stable machine-readable code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class CodedMessageError(CodedError):
    """Coded validation error that also keeps the bare message."""

    def __init__(self, code: str, message: str):
        super().__init__(code, message)
        self.message = message


class PrefixedCodedError(ValueError):
    """Coded validation error whose text is prefixed with its code."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class CodedRuntimeError(RuntimeError):
    """Coded runtime failure that keeps the bare message."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class PrefixedCodedRuntimeError(RuntimeError):
    """Coded runtime failure whose text is prefixed with its code."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _source_call_signature(function):
    """Describe captured Python parameters without evaluating source tokens."""
    from inspect import Parameter, Signature

    if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        raise ValueError("SOURCE_SIGNATURE_UNKNOWN")
    args = function.args
    positional = [*args.posonlyargs, *args.args]
    defaults = dict(
        zip(
            (n.arg for n in positional),
            [Parameter.empty] * (len(positional) - len(args.defaults)) + args.defaults,
        )
    )
    defaults.update(
        (n.arg, d) for n, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None
    )

    def parameter(node, kind):
        return Parameter(
            node.arg,
            kind,
            default=defaults.get(node.arg, Parameter.empty),
            annotation=node.annotation or Parameter.empty,
        )

    parameters = [
        parameter(n, kind)
        for kind, nodes in (
            (Parameter.POSITIONAL_ONLY, args.posonlyargs),
            (Parameter.POSITIONAL_OR_KEYWORD, args.args),
            (Parameter.KEYWORD_ONLY, args.kwonlyargs),
        )
        for n in nodes
    ]
    if args.vararg:
        parameters.insert(
            len(positional), parameter(args.vararg, Parameter.VAR_POSITIONAL)
        )
    if args.kwarg:
        parameters.append(parameter(args.kwarg, Parameter.VAR_KEYWORD))
    return Signature(parameters)


def _bind_source_call(
    call, function, receiver=None, previous=None, *, apply_defaults=True
):
    """Associate AST tokens only; this proves neither execution nor safe effects."""
    if (
        not isinstance(call, ast.Call)
        or any(isinstance(n, ast.Starred) for n in call.args)
        or any(n.arg is None for n in call.keywords)
    ):
        raise ValueError("SOURCE_ARGUMENT_EXPANSION_UNKNOWN")
    previous = {} if previous is None else previous

    def value(node):
        return previous.get(node.id, node) if isinstance(node, ast.Name) else node

    keywords = {n.arg: value(n.value) for n in call.keywords}
    if len(keywords) != len(call.keywords):
        raise ValueError("SOURCE_ARGUMENT_DUPLICATE_KEYWORD")
    try:
        bound = _source_call_signature(function).bind(
            *([receiver] if receiver is not None else []),
            *(value(n) for n in call.args),
            **keywords,
        )
        if apply_defaults:
            bound.apply_defaults()
        return bound.arguments
    except (TypeError, ValueError) as exc:
        raise ValueError("SOURCE_ARGUMENT_BINDING_UNKNOWN") from exc


def _source_binding_helpers():
    return (_source_call_signature, _bind_source_call)


def _replace_with_retry(
    src: str | os.PathLike[str], dst: str | os.PathLike[str]
) -> None:
    for attempt in range(8):
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            if (
                not (
                    isinstance(exc, PermissionError)
                    or getattr(exc, "winerror", None) in (5, 32, 33)
                )
                or attempt == 7
            ):
                raise
            time.sleep(0.01 * (attempt + 1))
