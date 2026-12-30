import os
import re
import stat
import time

__version__ = "0.56.7"

import ast
import hashlib
import json as _json
from datetime import datetime as _datetime, timezone as _timezone
from pathlib import Path as _Path, PurePosixPath
from functools import lru_cache


SCAN_LEGEND = """Scan scope · Python static analysis, advisory local patterns and configured workers.
Run factory adopt --verify-workers to check the signed plan. Use factory scan . --explain to scan.
Default exits · 0=no blocking checks, 1=--fail-on findings, 2=blocked, invalid, high findings or unmet strict policy, 3=entitlement, 5=deadline.
With --detailed-exit-codes · 0=PASS, 1=FINDINGS, 2=BLOCKED, 3=ENTITLEMENT, 4=INCOMPLETE, 5=BUDGET."""


def _local_display(env):
    from .guardrails import _local_display as check

    return check(env)


def _shell_host(env, editor_host):
    from .guardrails import _shell_host as detect

    return detect(env, editor_host)


def _editor_host(env):
    from .guardrails import _editor_host as detect

    return detect(env)


def check_exit_code(verdict: str) -> int:
    """Exit zero for PASS, WARN or NO_CHANGES."""
    return 0 if verdict in ("PASS", "WARN", "NO_CHANGES") else 2


def canonical_json_bytes(value: object) -> bytes:
    """Strict UTF-8 receipt encoding."""
    return _json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def canonical_json_compat_bytes(value: object) -> bytes:
    """Legacy UTF-8 encoding allows non-finite values."""
    return _json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=True
    ).encode("utf-8")


def canonical_ascii_json_compat_bytes(value: object) -> bytes:
    """Preserve legacy ASCII receipt encoding."""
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
    """Hash bytes directly or encode as strict JSON."""
    return sha256_hex(
        value if isinstance(value, bytes) else canonical_json_bytes(value)
    )


def compat_sha(value: object) -> str:
    """Hash legacy UTF-8 JSON."""
    return sha256_hex(canonical_json_compat_bytes(value))


def ascii_compat_sha(value: object) -> str:
    """Hash legacy ASCII JSON."""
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


def review_policy_path(root: _Path, explicit: str | None = None) -> str | None:
    """Select an input without ever falling back past a broken local policy."""
    if explicit is not None:
        return explicit
    for name in (".factory/review-audits.json", "review-audits.json"):
        try:
            (root / name).lstat()
        except FileNotFoundError:
            continue
        except OSError:
            # Let the bounded policy reader report the inaccessible input.
            return name
        return name
    return None


def file_sha256(path) -> str:
    """Stream SHA-256 in 1 MiB chunks."""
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
    """Check for 64 lowercase hex digits."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def utc_now() -> _datetime:
    """Timezone-aware current UTC time."""
    return _datetime.now(_timezone.utc)


def utc_iso() -> str:
    """ISO UTC with microseconds and +00:00."""
    return utc_now().isoformat()


def utc_stamp() -> str:
    """ISO UTC seconds with Z suffix."""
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


# Exact paths shared by Git's local policy and both untracked-file inventories.
# Slim audit workers also consume this policy without the Git integration.
LIVE_RECEIPT = re.compile(
    r"\.factory/live(?:-[0-9a-f]{24})?/(?:recheck-[0-9a-f]{64}|"
    r"checks/operation-[0-9]{20}-(?:[0-9a-f]{16}-)?[0-9a-f]{32})\.json"
)
_GOVERNOR_SESSION = "governor_state/" + "[0-9a-f]" * 16 + ".json"
_GOVERNOR_DATABASES = tuple(
    db + suffix
    for db in ("ontology.sqlite3", "shadow_ledger.sqlite3")
    for suffix in ("", "-wal", "-shm", "-journal")
)
GOVERNOR_OUTPUTS = (_GOVERNOR_SESSION, *_GOVERNOR_DATABASES)
PRIVATE_MCP_PATH = re.compile(
    r"(?:^|/)\.factory/(?:mcp\.json|\.mcp\.json\.[^/]+\.tmp)\Z", re.I
)
PRIVATE_MCP_RULES = b"/mcp.json\n/.mcp.json.*.tmp\n"


def is_governor_output(name: str) -> bool:
    """Match untracked Governor state by exact workspace-relative Git path."""
    if not name.startswith(".factory/"):
        return False
    from fnmatch import fnmatchcase

    relative = name.removeprefix(".factory/")
    return relative in _GOVERNOR_DATABASES or fnmatchcase(relative, _GOVERNOR_SESSION)


def windows_reserved_segment(part: str) -> bool:
    """Match PureWindowsPath.is_reserved() for one segment without its 3.13 deprecation cost."""
    stem = part.partition(".")[0].partition(":")[0].rstrip(" ")
    return stem.upper() in _WINDOWS_RESERVED_NAMES


_ORIG_AST_WALK = ast.walk
_ORIG_ITER_CHILD_NODES = ast.iter_child_nodes
_ORIG_ITER_FIELDS = ast.iter_fields


@lru_cache(maxsize=1)
def _ast_runtime():
    from . import worker_budget

    return worker_budget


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
    if limit is None or type(limit) is int and limit <= 2**62:
        nodes = _ast_runtime().native_ast_result("fast_ast_nodes", tree, limit)
        if nodes is not None:
            return nodes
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
    native = _ast_runtime().native_ast_result("fast_tree_index", tree)
    if native is not None:
        return native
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


def _is_test_path(directories: set[str], name: str) -> bool:
    return bool(
        directories & {"test", "tests", "__tests__"}
        or (
            name == "conftest.py"
            or name.startswith("test_")
            or name.endswith("_test.py")
            or re.search(r"\.(?:test|spec)\.[cm]?[jt]sx?\Z", name)
        )
    )


@lru_cache(maxsize=4096)
def file_role(relative: str) -> str:
    """Classify repository paths conservatively for finding review and display."""
    path = PurePosixPath(relative.replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts or ":" in relative:
        return "product"
    directories = set(path.parts[:-1])
    if directories & {"fixture", "fixtures", "__fixtures__"}:
        return "fixture"
    if _is_test_path(directories, path.name):
        return "test"
    if directories & {"doc", "docs"} or path.suffix in {".md", ".rst"}:
        return "docs"
    if "generated" in directories or path.name.endswith(
        (".generated.py", ".generated.js")
    ):
        return "generated"
    return "product"
