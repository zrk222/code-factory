__version__ = "0.54.2"

import ast
import hashlib
import json as _json
import sys as _sys
from datetime import datetime as _datetime, timezone as _timezone
from importlib import import_module as _import_module
from operator import itemgetter as _itemgetter
from pathlib import Path as _Path
from types import ModuleType as _ModuleType


SCAN_LEGEND = """Scan scope · Python static analysis, advisory local patterns and configured workers.
Run factory adopt --verify-workers to check the signed plan. Use factory scan . --explain to scan.
Default exits · 0=no blocking checks, 1=--fail-on findings, 2=blocked, invalid, high findings or unmet strict policy, 3=entitlement.
With --detailed-exit-codes · 0=PASS, 1=FINDINGS, 2=BLOCKED, 3=ENTITLEMENT, 4=INCOMPLETE, 5=BUDGET."""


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
    import os
    import stat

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


def fast_ast_nodes(tree) -> list:
    """Return all AST nodes in breadth-first order using direct _fields/__dict__."""
    if (
        ast.walk is not _ORIG_AST_WALK
        or ast.iter_child_nodes is not _ORIG_ITER_CHILD_NODES
    ):
        return list(ast.walk(tree))
    ast_cls, list_cls = ast.AST, list
    nodes = [tree]
    for parent in nodes:
        ndict = parent.__dict__
        for field in parent._fields:
            val = ndict.get(field)
            if isinstance(val, list_cls):
                for child in val:
                    if isinstance(child, ast_cls):
                        nodes.append(child)
            elif isinstance(val, ast_cls):
                nodes.append(val)
    return nodes


def _fresh_tree_index(tree):
    """Read syntax once in breadth-first order, ignoring any analysis sidecars."""
    if ast.iter_child_nodes is not _ORIG_ITER_CHILD_NODES:
        nodes, parents = [tree], {}
        for parent in nodes:
            for child in ast.iter_child_nodes(parent):
                nodes.append(child)
                parents[id(child)] = parent
        return tuple(nodes), parents
    ast_cls, list_cls = ast.AST, list
    nodes, parents = [tree], {}
    # The growing list is also the queue. Keep repeated occurrences and the
    # last parent for shared nodes, as in the original ast.walk projection.
    for parent in nodes:
        ndict = parent.__dict__
        for field in parent._fields:
            val = ndict.get(field)
            if isinstance(val, list_cls):
                for child in val:
                    if isinstance(child, ast_cls):
                        nodes.append(child)
                        parents[id(child)] = parent
            elif isinstance(val, ast_cls):
                nodes.append(val)
                parents[id(val)] = parent
    return tuple(nodes), parents


def tree_index(tree):
    """Cached (nodes, parents-by-id) for a scope-bound tree; rebinding resets the index."""
    index = getattr(tree, "_security_tree_index", None)
    if index is None:
        index = _fresh_tree_index(tree)
        tree._security_tree_index = index
    return index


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


def _live_module(module):
    """Resolve a module name, waiting while another thread still initializes it.

    A plain sys.modules lookup could return a half-built namespace; the import
    system's per-module lock (re-entrant for the importing thread) prevents it.
    """
    if not isinstance(module, str):
        return module
    found = _sys.modules.get(module)
    if found is None or getattr(
        getattr(found, "__spec__", None), "_initializing", False
    ):
        found = _import_module(module)
    return found


def _namespace(module):
    module = _live_module(module)
    return module.__name__, module.__dict__


def _keep(value, kind):
    return kind is None or (
        callable(value) if kind is callable else isinstance(value, kind)
    )


def _plain_values(modules, prefix, kind, own):
    """One pass per namespace for unordered value inventories (the hot path)."""
    found = []
    for module in modules:
        owner, namespace = _namespace(module)
        if prefix and kind is callable:
            values = [
                v for k, v in namespace.items() if k.startswith(prefix) and callable(v)
            ]
        elif prefix:
            values = [
                v
                for k, v in namespace.items()
                if k.startswith(prefix) and _keep(v, kind)
            ]
        elif kind is callable and own:
            values = [
                v
                for v in namespace.values()
                if callable(v) and getattr(v, "__module__", None) == owner
            ]
        elif kind is callable:
            values = [v for v in namespace.values() if callable(v)]
        else:
            values = (
                list(namespace.values())
                if kind is None
                else [v for v in namespace.values() if isinstance(v, kind)]
            )
        if own and not (kind is callable and not prefix):
            values = [v for v in values if getattr(v, "__module__", None) == owner]
        found += values
    return tuple(found)


def module_helpers(
    modules,
    prefix=(),
    *,
    names=(),
    own=False,
    ordered=False,
    kind=callable,
    form="values",
):
    """Read a helper inventory from live module namespaces.

    Cache epochs list the helpers whose patching must invalidate a cache. The
    namespace is read on every call, so monkeypatches stay visible, and each
    inventory names its modules here, so a refactor that moves a helper can see
    and update the inventory instead of silently dropping the helper from it.
    kind is callable, a type for isinstance, or None for no value filter;
    form is "values", "names" or "items".
    """
    if isinstance(modules, (str, _ModuleType)):
        modules = (modules,)
    if form == "values" and not (names or ordered):
        return _plain_values(modules, prefix, kind, own)
    found = []
    for module in modules:
        module = _live_module(module)
        owner = module.__name__
        # One atomic C-level copy: a concurrent delete cannot fail the lookup,
        # and patches made before the call stay visible.
        snapshot = vars(module).copy()
        if prefix:
            pairs = [
                (k, v)
                for k, v in snapshot.items()
                if k.startswith(prefix) or k in names
            ]
        elif names and ordered:
            pairs = [(k, snapshot[k]) for k in names if k in snapshot]
        elif names:
            pairs = [(k, v) for k, v in snapshot.items() if k in names]
        else:
            pairs = list(snapshot.items())
        if kind is callable:
            pairs = [pair for pair in pairs if callable(pair[1])]
        elif kind is not None:
            pairs = [pair for pair in pairs if isinstance(pair[1], kind)]
        if own:
            pairs = [
                pair for pair in pairs if getattr(pair[1], "__module__", None) == owner
            ]
        if ordered:
            pairs.sort(key=_itemgetter(0))
        found += pairs
    if form == "items":
        return tuple(found)
    return tuple(map(_itemgetter(0 if form == "names" else 1), found))


_REQUIRED = object()


def module_values(module, names, default=_REQUIRED):
    """Resolve named helpers in a live module namespace on every call."""
    namespace = _namespace(module)[1]
    if default is _REQUIRED:
        return tuple(namespace[name] for name in names)
    return tuple(namespace.get(name, default) for name in names)
