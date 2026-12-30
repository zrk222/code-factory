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
_PLAIN_CONST_TYPES = (str, int, float, bool, bytes, type(None))


def _walk_bounded(nodes, append, limit, ast_cls, list_cls):
    missing, const_cls = _FIELD_MISSING, ast.Constant
    for parent in nodes:
        if not (fields := parent._fields):
            continue
        ndict, ptype = parent.__dict__, type(parent)
        if ptype is const_cls and _plain_const_ast(parent, ndict):
            continue
        for field in fields:
            val = ndict.get(field, missing)
            if val is missing:
                val = getattr(parent, field, None)
            if type(val) is str or val is None:
                continue
            if not _walk_bounded_children(val, nodes, append, limit, ast_cls, list_cls):
                return None
    return nodes


def _walk_unbounded(nodes, append, ast_cls, list_cls):
    missing, const_cls, name_cls = _FIELD_MISSING, ast.Constant, ast.Name
    for parent in nodes:
        if not (fields := parent._fields):
            continue
        ndict, ptype = parent.__dict__, type(parent)
        if ptype is name_cls and _fast_name_ast(ndict, ast_cls):
            append(ndict["ctx"])
            continue
        if ptype is const_cls and _plain_const_ast(parent, ndict):
            continue
        for field in fields:
            val = ndict.get(field, missing)
            if val is missing:
                val = getattr(parent, field, None)
            if type(val) is str or val is None:
                continue
            if isinstance(val, ast_cls):
                append(val)
            elif isinstance(val, list_cls):
                _append_ast_list(val, append, ast_cls)
    return nodes


def _walk_with_parents(nodes, append, parents, ast_cls, list_cls):
    missing, const_cls = _FIELD_MISSING, ast.Constant
    for parent in nodes:
        if not (fields := parent._fields):
            continue
        ndict = parent.__dict__
        if type(parent) is const_cls and _plain_const_ast(parent, ndict):
            continue
        for field in fields:
            val = ndict.get(field, missing)
            if val is missing:
                val = getattr(parent, field, None)
            if type(val) is str or val is None:
                continue
            if isinstance(val, ast_cls):
                append(val)
                parents[id(val)] = parent
            elif isinstance(val, list_cls):
                _append_parent_list(val, parent, append, parents, ast_cls)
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


import inspect as _inspect
import threading as _threading
from collections.abc import Mapping
from types import MappingProxyType
from weakref import WeakKeyDictionary


def tree_index(tree):
    """Cached (nodes, parents-by-id) for a scope-bound tree; rebinding resets the index."""
    index = getattr(tree, "_security_tree_index", None)
    if index is None:
        index = _fresh_tree_index(tree)
        tree._security_tree_index = index
    return index


def _fast_name_ast(ndict, ast_cls):
    return (
        "_fields" not in ndict
        and type(ndict.get("id")) is str
        and isinstance(ndict.get("ctx"), ast_cls)
    )


def _append_ast_list(val, append, ast_cls):
    for child in val:
        if isinstance(child, ast_cls):
            append(child)


def _append_parent_list(val, parent, append, parents, ast_cls):
    for child in val:
        if isinstance(child, ast_cls):
            append(child)
            parents[id(child)] = parent


def _plain_const_ast(parent, ndict):
    return (
        type(parent) is ast.Constant
        and "_fields" not in ndict
        and type(ndict.get("value")) in _PLAIN_CONST_TYPES
        and ndict.get("kind") is None
    )


def _walk_bounded_children(val, nodes, append, limit, ast_cls, list_cls):
    if isinstance(val, ast_cls):
        if len(nodes) >= limit:
            return False
        append(val)
    elif isinstance(val, list_cls):
        for child in val:
            if isinstance(child, ast_cls):
                if len(nodes) >= limit:
                    return False
                append(child)
    return True


class _BoundedParents(Mapping):
    """Thread-safe immutable LRU parent view for a verified tree in large scans."""

    def __init__(self, tree, cache, lock):
        self.tree, self.cache, self._lock = tree, cache, lock

    def _parents(self):
        with self._lock:
            cached = self.cache.get(self.tree)
            if cached is not None:
                self.cache[self.tree] = self.cache.pop(self.tree)
                return cached
            if len(self.cache) >= 24:
                del self.cache[next(iter(self.cache))]
            cached = MappingProxyType(_fresh_tree_index(self.tree)[1])
            self.cache[self.tree] = cached
            return cached

    def copy(self):
        return dict(self._parents())

    def __getitem__(self, key):
        return self._parents()[key]

    def __contains__(self, key):
        return key in self._parents()

    def get(self, key, default=None):
        return self._parents().get(key, default)

    def keys(self):
        return self._parents().keys()

    def values(self):
        return self._parents().values()

    def items(self):
        return self._parents().items()

    def __iter__(self):
        return iter(self._parents())

    def __len__(self):
        return len(self._parents())


def _index_source_tree(index, path, tree, epoch):
    """Index parent pointers without pinning all 400+ parent maps in RAM at once."""
    owned_large = (
        epoch is not None
        and epoch.active
        and epoch.index is index
        and tree in epoch.owned
        and len(index.snapshots) > 16
    )
    if owned_large:
        ivars = vars(index)
        cache = ivars.setdefault("_parent_cache", {})
        lock = ivars.setdefault("_parent_lock", _threading.Lock())
        with lock:
            cache.pop(tree, None)
        index.parents[path] = _BoundedParents(tree, cache, lock)
        return
    nodes, parents = _fresh_tree_index(tree)
    index.parents[path] = parents
    if epoch and epoch.active and epoch.index is index:
        if ast.walk is _ORIG_AST_WALK and tree in epoch.owned:
            if len(epoch.provider_walks) < 12:
                if epoch.provider_walks.setdefault(tree, nodes) is nodes:
                    epoch.provider_parents[tree] = parents.copy()


_SCOPE_SIDECARS = (
    "_security_flow_cache",
    "_security_flow_fast",
    "_security_flow_final",
    "_security_tree_index",
    "_security_sanitizer_provider_cache",
)


def release_tree_sidecars(tree):
    """Drop heavy scope-level caches after a file finishes scanning (O(scopes), not O(nodes))."""
    if not isinstance(tree, ast.Module):
        return
    scope_cls = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    stack = [tree]
    while stack:
        node = stack.pop()
        ndict = node.__dict__
        for key in _SCOPE_SIDECARS:
            ndict.pop(key, None)
        body = ndict.get("body")
        if type(body) is list:
            for stmt in body:
                if isinstance(stmt, scope_cls):
                    stack.append(stmt)


_FRESH_AST_PROVENANCE: WeakKeyDictionary = WeakKeyDictionary()
_COMPUTED_FP_TREES: WeakKeyDictionary = WeakKeyDictionary()


def mark_computed_fp(tree, fingerprint):
    """Record that _uncached_structural_ast_fingerprint computed fingerprint on tree."""
    if type(tree) is ast.Module and isinstance(fingerprint, str):
        _COMPUTED_FP_TREES[tree] = fingerprint


def record_fresh_ast(tree, digest, fingerprint):
    """Bind a stock-parsed AST only when its structural fingerprint was computed in-process."""
    if (
        type(tree) is ast.Module
        and isinstance(digest, str)
        and isinstance(fingerprint, str)
        and _COMPUTED_FP_TREES.get(tree) == fingerprint
    ):
        _FRESH_AST_PROVENANCE[tree] = (digest, fingerprint)


def fresh_ast_matches(tree, digest, index, epoch, uncached_fp_fn):
    """Recompute structural digest live so in-place AST mutations always fail closed."""
    if uncached_fp_fn is None or type(tree) is not ast.Module:
        return False
    entry = _FRESH_AST_PROVENANCE.get(tree)
    if entry is None or entry[0] != digest:
        return False
    return uncached_fp_fn(tree) == entry[1]


def _push_call_arg_children(cur, recv, refl, stack, ast_cls, list_cls):
    ndict = cur.__dict__
    if "_fields" in ndict or ast.iter_child_nodes is not _ORIG_ITER_CHILD_NODES:
        for child in ast.iter_child_nodes(cur):
            stack.append((child, recv, refl))
        return
    for field in cur._fields:
        val = ndict.get(field)
        if isinstance(val, ast_cls):
            stack.append((val, recv, refl))
        elif type(val) is list_cls:
            for item in val:
                if isinstance(item, ast_cls):
                    stack.append((item, recv, refl))


def fast_provider_call_args(nodes):
    """Top-down O(calls) equivalent of _provider_call_argument over ast.Name/Attribute."""
    out = set()
    ast_cls, list_cls = ast.AST, list
    call_cls, name_attr = ast.Call, (ast.Name, ast.Attribute)
    attr_cls = ast.Attribute
    for node in nodes:
        if not isinstance(node, call_cls):
            continue
        stack = [(arg, False, False) for arg in node.args]
        stack.extend((kw.value, False, False) for kw in node.keywords)
        while stack:
            cur, recv, refl = stack.pop()
            if isinstance(cur, call_cls):
                continue
            if isinstance(cur, name_attr) and (not recv or refl):
                out.add(id(cur))
            if isinstance(cur, attr_cls) and "_fields" not in cur.__dict__:
                val = cur.value
                if isinstance(val, ast_cls):
                    is_refl = refl or (
                        isinstance(cur.attr, str) and cur.attr.startswith("__")
                    )
                    stack.append((val, True, is_refl))
            else:
                _push_call_arg_children(cur, recv, refl, stack, ast_cls, list_cls)
    return out


def provider_event_nodes(nodes, parents, event_types, call_arg_fn, stock_call_arg):
    """Exact event filter using top-down O(calls) arg discovery when unpatched."""
    can_fast = (
        call_arg_fn is stock_call_arg
        and ast.iter_child_nodes is _ORIG_ITER_CHILD_NODES
        and ast.iter_fields is _ORIG_ITER_FIELDS
        and (not nodes or id(nodes[0]) not in parents)
    )
    call_args = fast_provider_call_args(nodes) if can_fast else None
    if call_args is not None:
        return tuple(
            node
            for node in nodes
            if isinstance(node, event_types)
            or (
                isinstance(node, (ast.Attribute, ast.Subscript))
                and isinstance(node.ctx, (ast.Store, ast.Del))
            )
            or (isinstance(node, (ast.Name, ast.Attribute)) and id(node) in call_args)
        )
    return tuple(
        node
        for node in nodes
        if isinstance(node, event_types)
        or (
            isinstance(node, (ast.Attribute, ast.Subscript))
            and isinstance(node.ctx, (ast.Store, ast.Del))
        )
        or (isinstance(node, (ast.Name, ast.Attribute)) and call_arg_fn(node, parents))
    )


def snapshot_tree_matches(
    index, path, tree, raw, digest, stock_parse, match_fn, stock_match, fp_mod, stock_fp
):
    """Verify snapshot bytes/AST using proven-fresh digest before falling back to re-parse."""
    if not (
        index.bounded
        and isinstance(tree, ast.Module)
        and isinstance(raw, bytes)
        and len(raw) <= 1_000_000
        and index.inventory.get(path) == digest
        and getattr(tree, "_oracle_source_sha256", None) == digest
    ):
        return False
    if (
        ast.parse is stock_parse
        and match_fn is stock_match
        and fp_mod.structural_ast_fingerprint is stock_fp
        and fresh_ast_matches(
            tree,
            digest,
            index,
            fp_mod._FINGERPRINT_EPOCH.get(),
            fp_mod._uncached_structural_ast_fingerprint,
        )
    ):
        return True
    return match_fn(raw, tree)


_CODE_OBJ_TYPE = type((lambda: None).__code__)
_STOCK_INSPECT_GETSOURCE = _inspect.getsource


def _stable_const_repr(val):
    vt = type(val)
    if vt in (str, int, float, complex, bool, bytes, bytearray, type(None)):
        return repr((vt.__name__, val))
    if vt in (tuple, list):
        items = [_stable_const_repr(x) for x in val]
        return None if any(x is None for x in items) else f"{vt.__name__}({items!r})"
    if vt in (frozenset, set):
        items = [_stable_const_repr(x) for x in val]
        return (
            None
            if any(x is None for x in items)
            else f"{vt.__name__}({sorted(items)!r})"
        )
    if vt is dict:
        pairs = [(_stable_const_repr(k), _stable_const_repr(v)) for k, v in val.items()]
        return (
            None
            if any(k is None or v is None for k, v in pairs)
            else f"dict({sorted(pairs)!r})"
        )
    code = getattr(val, "__code__", None)
    if type(code) is _CODE_OBJ_TYPE:
        sub = []
        return "|".join(sub) if _code_fingerprint(code, sub) else None
    return None


def _code_fingerprint(code, parts):
    parts.append(
        repr(
            (
                code.co_name,
                code.co_argcount,
                code.co_posonlyargcount,
                code.co_kwonlyargcount,
                code.co_flags,
                code.co_code,
                code.co_names,
                code.co_varnames,
                code.co_freevars,
                code.co_cellvars,
            )
        )
    )
    for const in code.co_consts:
        if type(const) is _CODE_OBJ_TYPE:
            if not _code_fingerprint(const, parts):
                return False
        else:
            enc = _stable_const_repr(const)
            if enc is None:
                return False
            parts.append(enc)
    return True


def _fn_fast_identity(fn, files):
    code = getattr(fn, "__code__", None)
    if type(code) is not _CODE_OBJ_TYPE:
        return None
    sub = [str(getattr(fn, "__module__", "")), str(getattr(fn, "__qualname__", ""))]
    d1 = _stable_const_repr(getattr(fn, "__defaults__", None))
    d2 = _stable_const_repr(getattr(fn, "__kwdefaults__", None))
    if d1 is None or d2 is None or not _code_fingerprint(code, sub):
        return None
    sub.extend((d1, d2))
    fname = code.co_filename
    if fname and fname not in files:
        try:
            files[fname] = hashlib.sha256(_Path(fname).read_bytes()).hexdigest()
        except OSError:
            return None
    return "\x1f".join(sub)


def fast_code_identity(functions, extra, inspect_mod, digest_fn):
    """Hash compiled bytecode + defining file digests without 376x inspect.getsource()."""
    stock_inspect = getattr(inspect_mod, "getsource", None) is _STOCK_INSPECT_GETSOURCE
    parts, files = ["v3"], {}
    for fn in functions:
        fast = _fn_fast_identity(fn, files) if stock_inspect else None
        parts.append(fast if fast is not None else inspect_mod.getsource(fn))
    parts.extend(sorted(files.values()))
    parts.append(extra)
    return digest_fn("\0".join(parts).encode("utf-8", "surrogatepass")).hexdigest()


_SAFE_BODY_LIT_RE = re.compile(
    rb"(?i)(?:select|insert|update|delete|create|alter|drop|table|pragma|sqlite|postgres|http://|https://|secret|token|password|api[_-]?key|begin\s+private|\{|\})"
)


def _safe_print_arg(stmt, lines):
    if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
        return None
    call = stmt.value
    if not (
        isinstance(call.func, ast.Name)
        and call.func.id == "print"
        and not call.keywords
        and len(call.args) == 1
        and isinstance(call.args[0], ast.Constant)
        and type(call.args[0].value) is str
    ):
        return None
    arg = call.args[0]
    if arg.lineno != arg.end_lineno:
        return None
    seg = lines[arg.lineno - 1][arg.col_offset : arg.end_col_offset]
    val_bytes = arg.value.encode("utf-8", "replace")
    return (
        None
        if _SAFE_BODY_LIT_RE.search(seg) or _SAFE_BODY_LIT_RE.search(val_bytes)
        else (arg.lineno, arg.col_offset, arg.end_col_offset, b'""')
    )


def _fn_body_stmts(fn):
    stack = list(fn.body)
    skip = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    while stack:
        stmt = stack.pop()
        if isinstance(stmt, skip):
            continue
        yield stmt
        for attr in ("body", "orelse", "finalbody"):
            sub = getattr(stmt, attr, None)
            if isinstance(sub, list):
                stack.extend(sub)
        for handler in getattr(stmt, "handlers", ()) or ():
            stack.extend(handler.body)


def _body_literal_spans(tree, data):
    """Safe literal-only spans inside undecorated function bodies (non-return, non-SQL/secret)."""
    if (
        b"coding:" in data
        or b"coding=" in data
        or b"\r" in data.replace(b"\r\n", b"")
        or data.startswith(b"\xef\xbb\xbf")
    ):
        return []
    lines, spans = data.split(b"\n"), []
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef) or fn.decorator_list:
            continue
        for stmt in _fn_body_stmts(fn):
            if isinstance(stmt, ast.Return) and stmt in fn.body:
                vals = (
                    ast.iter_child_nodes(stmt.value)
                    if isinstance(stmt.value, ast.BinOp)
                    else (stmt.value,)
                )
                for node in vals:
                    if isinstance(node, ast.Constant) and type(node.value) is int:
                        spans.append(
                            (node.lineno, node.col_offset, node.end_col_offset, b"?")
                        )
            elif hit := _safe_print_arg(stmt, lines):
                spans.append(hit)
    return spans


def _node_shadows_print(node):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name == "print"
    if isinstance(node, ast.arg):
        return node.arg == "print"
    if isinstance(node, ast.Name):
        return (
            node.id == "print" and isinstance(node.ctx, (ast.Store, ast.Del))
        ) or node.id in {"builtins", "__builtins__"}
    if isinstance(node, ast.Attribute):
        return node.attr == "print" and isinstance(node.ctx, (ast.Store, ast.Del))
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        if (getattr(node, "module", None) or "").partition(".")[0] == "builtins":
            return True
        return any(
            (a.asname or a.name.partition(".")[0]) in {"print", "builtins", "*"}
            or a.name.partition(".")[0] == "builtins"
            for a in node.names
        )
    if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return node.name == "print"
    return isinstance(node, ast.MatchMapping) and node.rest == "print"


def _print_is_shadowed(tree):
    return any(_node_shadows_print(node) for node in fast_ast_nodes(tree))


def _repo_mutates_print_builtin(snapshots):
    for tree in snapshots.values():
        if not isinstance(tree, ast.Module):
            continue
        for node in fast_ast_nodes(tree):
            if isinstance(node, ast.Attribute) and node.attr == "print":
                if isinstance(node.ctx, (ast.Store, ast.Del)):
                    return True
            elif isinstance(node, ast.Name) and node.id in {"builtins", "__builtins__"}:
                return True
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                if (getattr(node, "module", None) or "").partition(".")[
                    0
                ] == "builtins" or any(
                    a.name.partition(".")[0] == "builtins" for a in node.names
                ):
                    return True
    return False


def _mask_spans(data, spans):
    lines = data.split(b"\n")
    changed = False
    for line, start, end, repl in sorted(spans, reverse=True):
        raw = lines[line - 1]
        if repl == b"?" and not raw[start:end].isdigit():
            continue
        lines[line - 1] = raw[:start] + repl + raw[end:]
        changed = True
    return hashlib.sha256(b"\n".join(lines)).hexdigest() if changed else None


def _tree_has_safe_edit_candidate(tree):
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef) or fn.decorator_list:
            continue
        for stmt in _fn_body_stmts(fn):
            if isinstance(stmt, ast.Return) and stmt in fn.body:
                return True
            if (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Call)
                and isinstance(stmt.value.func, ast.Name)
                and stmt.value.func.id == "print"
                and not stmt.value.keywords
                and len(stmt.value.args) == 1
                and isinstance(stmt.value.args[0], ast.Constant)
                and type(stmt.value.args[0].value) is str
            ):
                return True
    return False


def safe_edit_shapes(root, retained, snapshots, reader=None):
    """Bind every byte except proven-inert return digits or unshadowed print string literals."""
    shapes = {}
    if not snapshots:
        return shapes
    allow_prt = not _repo_mutates_print_builtin(snapshots)
    items = retained.items() if retained else snapshots.items()
    for path, item in items:
        tree = snapshots.get(path) if retained else item
        if tree is None or path.name == "__init__.py":
            continue
        rel = path.relative_to(root).as_posix()
        if retained:
            data = item
        else:
            if reader is None or not _tree_has_safe_edit_candidate(tree):
                continue
            data = reader(root, rel)
            expected = getattr(tree, "_oracle_source_sha256", None)
            if (
                not isinstance(data, bytes)
                or not expected
                or hashlib.sha256(data).hexdigest() != expected
            ):
                continue
        spans = _body_literal_spans(tree, data)
        if not spans:
            continue
        ret_spans = [s for s in spans if s[3] == b"?"]
        prt_spans = (
            [s for s in spans if s[3] == b'""']
            if allow_prt and not _print_is_shadowed(tree)
            else []
        )
        ret_h = _mask_spans(data, ret_spans) if ret_spans else None
        prt_h = _mask_spans(data, prt_spans) if prt_spans else None
        if ret_h or prt_h:
            shapes[rel] = (ret_h, prt_h)
    return shapes


def _loop_for_sets(loop):
    if not isinstance(loop, (ast.For, ast.AsyncFor)):
        return set(), set()
    reads = {
        n.id
        for n in ast.walk(loop.iter)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
    }
    targets = {
        n.id
        for n in ast.walk(loop.target)
        if isinstance(n, ast.Name)
        and isinstance(n.ctx, ast.Store)
        and n.id not in reads
    }
    return reads, targets


def _loop_node_step(n, written, targets, reads, stack):
    if isinstance(n, (ast.For, ast.AsyncFor)):
        targets.update(
            t.id
            for t in ast.walk(n.target)
            if isinstance(t, ast.Name) and isinstance(t.ctx, ast.Store)
        )
    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        written.add(n.name)
        return 0
    if isinstance(n, ast.Name):
        (written if isinstance(n.ctx, (ast.Store, ast.Del)) else reads).add(n.id)
    elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name:
        written.add(n.name)
    elif isinstance(n, ast.MatchMapping) and n.rest:
        written.add(n.rest)
    stack.extend(ast.iter_child_nodes(n))
    return int(isinstance(n, (ast.Call, ast.Subscript, ast.Attribute)))


def _loop_subtree_stats(loop):
    reads, targets = _loop_for_sets(loop)
    written, rhs, nested = set(), 0, False
    stack = [*loop.body, *([loop.test] if isinstance(loop, ast.While) else ())]
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.Global, ast.Nonlocal)):
            return None
        nested = nested or isinstance(n, (ast.For, ast.AsyncFor, ast.While))
        rhs += _loop_node_step(n, written, targets, reads, stack)
    return written, targets, reads, rhs, nested


def loop_can_exhaust(loop, scope):
    """Return False only when _security_fixpoint_loop_findings provably converges in < 64 passes."""
    if ast.iter_child_nodes is not _ORIG_ITER_CHILD_NODES:
        return True
    stats = _loop_subtree_stats(loop)
    if stats is None:
        return True
    written, for_targets, reads, rhs, nested = stats
    if nested:
        return True
    carried = (written - for_targets) & reads
    if not carried:
        return False
    params = len(getattr(scope, "_security_parameter_names", ()))
    return (6 + len(carried) * (6 + params + rhs)) >= 64


_FP_EMPTY_EMITTERS = {ast.Load: "Load()", ast.Store: "Store()", ast.Del: "Del()"}
_FP_DUMP_OPTS = dict.fromkeys(
    {"show_empty"} & (ast.dump.__kwdefaults__ or {}).keys(), True
)
_FP_SHOW_NONE = "kind=None" in ast.dump(
    ast.Constant(value=0, kind=None), **_FP_DUMP_OPTS
)


def _fp_loc_tail(ndict):
    try:
        eln, eco = ndict["end_lineno"], ndict["end_col_offset"]
        if eln is None or eco is None:
            return None
        return f", lineno={ndict['lineno']!r}, col_offset={ndict['col_offset']!r}, end_lineno={eln!r}, end_col_offset={eco!r})"
    except KeyError:
        return None


def _fp_ctx_str(ndict):
    ctx_v = ndict.get("ctx")
    ctx_s = None if ctx_v is None else _FP_EMPTY_EMITTERS.get(type(ctx_v))
    if ctx_s is None:
        return None
    ctx_d = ctx_v.__dict__
    return None if ("_fields" in ctx_d or "_attributes" in ctx_d) else ctx_s


def _fp_emit_name(ndict, emit) -> bool:
    try:
        eln, eco, name_id, ctx_v = (
            ndict["end_lineno"],
            ndict["end_col_offset"],
            ndict["id"],
            ndict["ctx"],
        )
        ctx_s = _FP_EMPTY_EMITTERS.get(type(ctx_v))
        if (
            eln is None
            or eco is None
            or type(name_id) is not str
            or ctx_s is None
            or "_fields" in ctx_v.__dict__
            or "_attributes" in ctx_v.__dict__
        ):
            return False
        emit(
            f"Name(id={name_id!r}, ctx={ctx_s}, lineno={ndict['lineno']!r}, "
            f"col_offset={ndict['col_offset']!r}, end_lineno={eln!r}, end_col_offset={eco!r})"
        )
        return True
    except KeyError:
        return False


def _fp_emit_constant(ndict, emit) -> bool:
    try:
        eln, eco, val = ndict["end_lineno"], ndict["end_col_offset"], ndict["value"]
        if eln is None or eco is None or isinstance(val, (ast.AST, list)):
            return False
        kind = ndict.get("kind")
        extra = "" if kind is None and not _FP_SHOW_NONE else f", kind={kind!r}"
        emit(
            f"Constant(value={val!r}{extra}, lineno={ndict['lineno']!r}, "
            f"col_offset={ndict['col_offset']!r}, end_lineno={eln!r}, end_col_offset={eco!r})"
        )
        return True
    except KeyError:
        return False
