"""Security effect contracts, AST traversal and lexical scope helpers."""

import ast
from functools import lru_cache
import re
from types import MappingProxyType
from . import _ORIG_ITER_CHILD_NODES, _ORIG_ITER_FIELDS
from urllib.parse import urlsplit

HTTP_CLIENT_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request"}
)
TLS_VERIFY_PROVIDERS = frozenset(
    ("httpx.Client", "httpx.AsyncClient", "httpx.stream")
    + tuple(f"{m}.{k}" for m in ("requests", "httpx") for k in HTTP_CLIENT_METHODS)
)
TLS_CALL_PROVIDERS = TLS_VERIFY_PROVIDERS | frozenset(
    ("ssl._create_unverified_context", "ssl.wrap_socket")
)
SHELL_EXECUTION_CALLS = frozenset(
    "os.system subprocess.run subprocess.Popen subprocess.call subprocess.check_call subprocess.check_output".split()
)
SECURITY_CALL_NAMES = (
    TLS_CALL_PROVIDERS
    | SHELL_EXECUTION_CALLS
    | frozenset(
        "eval exec builtins.eval builtins.exec pickle.load pickle.loads _pickle.load _pickle.loads dill.load dill.loads yaml.load yaml.unsafe_load yaml.full_load ruamel.yaml.YAML.load ruamel.yaml.YAML.load_all hashlib.md5 hashlib.new".split()
    )
)

SECURITY_EFFECT_WITNESS_SCHEMA = "factory.security.effect-witness.v1"
SECURITY_EFFECT_CONTRACTS = MappingProxyType(
    {
        "SECURITY_PATH_TRAVERSAL": MappingProxyType(
            {
                "source_role": "untrusted_request_filename",
                "consumer_role": "flask_file_storage_save",
                "effect_kind": "path_escape",
                "effect_facts": MappingProxyType(
                    {
                        "provider_id": "werkzeug.FileStorage.save",
                        "path_composition": ("os.path.join", "raw_string_concat"),
                        "destination_relation": "escape_capable",
                        "normalized_counterexample_relation": "outside_intended_base",
                        "normalization_profile": "python_os_path",
                        "intended_base_span": None,
                    }
                ),
                "effect_variants": MappingProxyType(
                    {
                        "direct_filename": MappingProxyType(
                            {
                                "effect_kind": "unbounded_upload_target",
                                "effect_facts": MappingProxyType(
                                    {
                                        "provider_id": "werkzeug.FileStorage.save",
                                        "path_composition": "direct_filename",
                                        "destination_relation": "attacker_selected_path",
                                        "normalized_counterexample_relation": "absolute_or_parent_relative_path",
                                        "normalization_profile": "python_os_path",
                                        "intended_base_span": None,
                                    }
                                ),
                            }
                        )
                    }
                ),
            }
        ),
        "SECURITY_TLS_VERIFY_DISABLED": MappingProxyType(
            {
                "source_role": "tls_verification_configuration",
                "consumer_role": "known_tls_client_request",
                "effect_kind": "tls_peer_authentication_bypass",
                "effect_facts": MappingProxyType(
                    {
                        "provider_id": (
                            "httpx.AsyncClient",
                            "httpx.Client",
                            "httpx.stream",
                            "urllib.request.urlopen",
                            *(
                                f"{module}.{method}"
                                for module in ("httpx", "requests")
                                for method in sorted(HTTP_CLIENT_METHODS)
                            ),
                        ),
                        "verification_setting": ("literal_false", "unverified_context"),
                        "transport_relation": ("static_https", "https_capable"),
                        "https_operation_span": None,
                    }
                ),
            }
        ),
        "SECURITY_LOG_INJECTION": MappingProxyType(
            {
                "source_role": "newline_capable_untrusted_text",
                "consumer_role": "line_delimited_log",
                "effect_kind": "log_record_boundary_injection",
                "effect_facts": MappingProxyType(
                    {
                        "provider_id": tuple(
                            f"logging.{level}"
                            for level in (
                                "debug",
                                "info",
                                "warning",
                                "error",
                                "critical",
                                "exception",
                                "log",
                            )
                        ),
                        "newline_capability": "CR_LF",
                        "neutralization": "none",
                        "consumer_format": "%(message)s",
                        "consumer_config_path": None,
                        "consumer_config_sha256": None,
                        "consumer_config_span": None,
                        "consumer_handler_id": (
                            "logging.FileHandler",
                            "logging.StreamHandler",
                            "logging.handlers.RotatingFileHandler",
                            "logging.handlers.TimedRotatingFileHandler",
                            "logging.handlers.WatchedFileHandler",
                        ),
                        "consumer_handler_span": None,
                        "consumer_handler_key": None,
                        "consumer_logger_id": None,
                        "consumer_call_level": (
                            "debug",
                            "info",
                            "warning",
                            "error",
                            "critical",
                        ),
                        "consumer_effective_level": (
                            "NOTSET",
                            "DEBUG",
                            "INFO",
                            "WARNING",
                            "ERROR",
                            "CRITICAL",
                        ),
                        "consumer_formatter_id": "logging.Formatter",
                        "consumer_formatter_span": None,
                        "consumer_formatter_key": None,
                        "activation_path": None,
                        "activation_sha256": None,
                        "activation_span": None,
                    }
                ),
            }
        ),
    }
)


_AUTH_CALLS = frozenset({"requests.auth.HTTPBasicAuth", "httpx.BasicAuth"})

_HTTP_PROVIDERS = frozenset(
    f"{module}.{method}"
    for module in ("requests", "httpx")
    for method in HTTP_CLIENT_METHODS
)


def _basic_auth_password(call, raw):
    if raw not in _AUTH_CALLS:
        return None
    if len(call.args) == 2 and not call.keywords:
        return call.args[1]
    if call.args or sorted(item.arg for item in call.keywords) != [
        "password",
        "username",
    ]:
        return None
    return next(item.value for item in call.keywords if item.arg == "password")


def _url_password(node):
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return ""
    try:
        parsed = urlsplit(node.value)
        if parsed.scheme not in {"http", "https"} or not parsed.username:
            return ""
        return parsed.password or ""
    except (ValueError, UnicodeError):
        return ""


def _authorization_header_value(headers):
    exact_keys = {}
    for key, value in zip(headers.keys, headers.values):
        if (
            key is None
            or not isinstance(key, ast.Constant)
            or not isinstance(key.value, str)
        ):
            return None
        exact_keys[key.value] = value
    selected = None
    for key, value in exact_keys.items():
        if key.casefold() == "authorization":
            selected = value
    return selected


def _provider_path_conflicts(path, attribute, selected):
    effective = path if attribute == "*" else path + "." + attribute
    return (
        effective == selected
        or effective.startswith(selected + ".")
        or selected.startswith(effective + ".")
    )


def _yaml_consumer_call(node, parents):
    child = node
    parent = parents.get(id(child))
    while parent is not None and not isinstance(parent, ast.Call):
        if isinstance(parent, ast.keyword):
            child = parent.value
            parent = parents.get(id(parent))
            continue
        child = parent
        parent = parents.get(id(parent))
    call = parent
    return (call, child) if isinstance(call, ast.Call) else (None, child)


def _yaml_consumer_slot_present(call, child):
    return any(
        item.arg in {"Loader", "Dumper"} and item.value is child
        for item in call.keywords
    ) or any(index < len(call.args) and call.args[index] is child for index in (1, 2))


def _yaml_consumer_module(call, parents):
    module = call
    while id(module) in parents:
        module = parents[id(module)]
    return module if isinstance(module, ast.Module) else None


def _yaml_consumer_binding(call, child, aliases, canonicalize):
    canonical = canonicalize(call, aliases)
    if canonical in {"yaml.load", "yaml.load_all"} and not yaml_load_call_signature(
        call
    ):
        return None
    parameter = _YAML_TYPED_CONSUMER_SLOTS.get(canonical)
    if parameter is None or len({item.arg for item in call.keywords}) != len(
        call.keywords
    ):
        return None
    if any(item.arg is None for item in call.keywords):
        return None
    keyword = next((item for item in call.keywords if item.arg == parameter[0]), None)
    if keyword is not None:
        if len(call.args) > parameter[1] or keyword.value is not child:
            return None
    elif len(call.args) <= parameter[1] or call.args[parameter[1]] is not child:
        return None
    return canonical


def _yaml_readonly_builtin(node, parents):
    """Name the builtin that only reads this direct argument, and the read's call."""
    call = parents.get(id(node))
    if (
        not isinstance(call, ast.Call)
        or not isinstance(call.func, ast.Name)
        or call.keywords
        or any(isinstance(argument, ast.Starred) for argument in call.args)
    ):
        return None, None
    name, count = call.func.id, len(call.args)
    if name in {"isinstance", "issubclass"}:
        return (name, call) if count == 2 and call.args[1] is node else (None, None)
    if name != "getattr" or count not in {2, 3} or call.args[1] is node:
        return None, None
    attribute = call.args[1]
    constant = isinstance(attribute, ast.Constant) and type(attribute.value) is str
    return (name, call) if constant else (None, None)


def _reflection_reads_names_only(call, parents):
    """Iterating or searching vars(subject) sees names and cannot rebind one."""
    if (
        not isinstance(call, ast.Call)
        or not isinstance(call.func, ast.Name)
        or call.func.id != "vars"
        or len(call.args) != 1
        or call.keywords
        or isinstance(call.args[0], ast.Starred)
    ):
        return False
    parent = parents.get(id(call))
    if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)):
        return parent.iter is call
    return (
        isinstance(parent, ast.Compare)
        and len(parent.ops) == 1
        and isinstance(parent.ops[0], (ast.In, ast.NotIn))
        and parent.comparators[0] is call
    )


def _yaml_getattr_reads_flag(call):
    """The libyaml flag is a plain value, so reading it exposes no loader."""
    return call.args[1].value == "__with_libyaml__" and (
        len(call.args) == 2 or isinstance(call.args[2], ast.Constant)
    )


_BUILTIN_PATCH_CALLS = frozenset(
    "setattr __setattr__ setitem __setitem__ setdefault patch object".split()
)


def _constant_in(node, values):
    return isinstance(node, ast.Constant) and node.value in values


def _replaces_builtin(node, name):
    """Match a write that can replace a builtin through a module or namespace."""
    if isinstance(node, ast.Attribute):
        return node.attr == name and not isinstance(node.ctx, ast.Load)
    if isinstance(node, ast.Subscript):
        return not isinstance(node.ctx, ast.Load) and _constant_in(node.slice, {name})
    if isinstance(node, ast.Dict):
        return any(_constant_in(key, {name}) for key in node.keys)
    if not isinstance(node, ast.Call):
        return False
    if any(keyword.arg == name for keyword in node.keywords):
        return True
    called = getattr(node.func, "attr", getattr(node.func, "id", None))
    targets = {name, f"builtins.{name}"}
    values = [*node.args, *(keyword.value for keyword in node.keywords)]
    return called in _BUILTIN_PATCH_CALLS and any(
        _constant_in(value, targets) for value in values
    )


_NAMESPACE_READERS = frozenset(
    "dict dir getattr hasattr id isinstance len list set sorted type".split()
)
_NAMESPACE_READ_METHODS = frozenset(
    "__contains__ __getitem__ copy get items keys values".split()
)


def _called_name(call):
    return getattr(call.func, "attr", getattr(call.func, "id", None))


def _is_text(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _builtins_reference(node, aliases):
    """Recognize the builtins module by import, implicit name or module lookup."""
    if isinstance(node, ast.Name):
        return node.id in aliases and isinstance(node.ctx, ast.Load)
    if isinstance(node, ast.Attribute):
        return node.attr in {"builtins", "__builtins__"}
    if isinstance(node, ast.Subscript):
        return _constant_in(node.slice, {"builtins"})
    return (
        isinstance(node, ast.Call)
        and _called_name(node) in {"import_module", "__import__"}
        and bool(node.args)
        and _constant_in(node.args[0], {"builtins"})
    )


def _namespace_method_is_opaque(call, method):
    if method in _NAMESPACE_READ_METHODS:
        return False
    if not isinstance(call, ast.Call):
        return True
    if method != "update":
        return not (call.args and _is_text(call.args[0]))
    return any(keyword.arg is None for keyword in call.keywords) or not all(
        isinstance(value, ast.Dict) and all(map(_is_text, value.keys))
        for value in call.args
    )


def _namespace_use_is_opaque(node, parents):
    """Say whether a namespace dictionary may be written under an unread name."""
    parent = parents.get(id(node))
    if isinstance(parent, ast.Subscript) and parent.value is node:
        return not isinstance(parent.ctx, ast.Load) and not _is_text(parent.slice)
    if isinstance(parent, ast.Attribute):
        return _namespace_method_is_opaque(parents.get(id(parent)), parent.attr)
    if isinstance(parent, ast.Call):
        return _called_name(parent) not in _NAMESPACE_READERS
    return not isinstance(parent, (ast.Compare, ast.For, ast.comprehension, ast.Expr))


def _builtins_call_is_opaque(call, node, parents):
    called = _called_name(call)
    if called == "vars":
        return _namespace_use_is_opaque(call, parents)
    if called in _NAMESPACE_READERS:
        return False
    following = call.args[call.args.index(node) + 1 :] if node in call.args else []
    return not (following and _is_text(following[0]))


def _builtins_use_is_opaque(node, parents):
    """Fail closed when the builtins module escapes or is written dynamically."""
    parent = parents.get(id(node))
    if isinstance(parent, ast.Attribute):
        if parent.attr == "__dict__":
            return _namespace_use_is_opaque(parent, parents)
        return parent.attr in {"__setattr__", "__delattr__"}
    if isinstance(parent, ast.Call) and parent.func is not node:
        return _builtins_call_is_opaque(parent, node, parents)
    if isinstance(parent, ast.Subscript):
        return _namespace_use_is_opaque(node, parents)
    if isinstance(parent, ast.keyword):
        return True
    return not isinstance(parent, (ast.Compare, ast.Expr))


def _patches_built_name(node):
    """Match a patch call whose dotted builtins target is assembled at runtime."""
    return (
        isinstance(node, ast.Call)
        and _called_name(node) in _BUILTIN_PATCH_CALLS
        and any(
            isinstance(value, (ast.BinOp, ast.JoinedStr))
            and any(
                _is_text(part) and part.value.startswith("builtins")
                for part in ast.walk(value)
            )
            for value in [*node.args, *(keyword.value for keyword in node.keywords)]
        )
    )


def _writes_builtins_opaquely(nodes):
    aliases = {"__builtins__"} | {
        item.asname or item.name
        for node in nodes
        if isinstance(node, ast.Import)
        for item in node.names
        if item.name == "builtins"
    }
    parents = None
    for node in nodes:
        if _patches_built_name(node):
            return True
        if _builtins_reference(node, aliases):
            if parents is None:
                parents = {
                    id(child): parent
                    for parent in nodes
                    for child in ast.iter_child_nodes(parent)
                }
            if _builtins_use_is_opaque(node, parents):
                return True
    return False


def _writes_module_opaquely(node):
    """Match a write to this module's namespace under a name that is not literal."""
    if not isinstance(node, ast.Call):
        return False
    called = _called_name(node)
    if called in {"setattr", "__setattr__"}:
        return not any(_is_text(value) for value in node.args[:2])
    if called != "update" or not isinstance(node.func, ast.Attribute):
        return False
    return _namespace_method_is_opaque(node, called) and any(
        getattr(part, "attr", None) == "__dict__"
        or getattr(part, "id", None) in {"globals", "locals", "vars"}
        for part in ast.walk(node.func.value)
    )


_STOCK_RE_SEARCH = re.search
_STOCK_AST_PARSE = ast.parse


@lru_cache(maxsize=64)
def _builtin_replace_regex(name):
    word = re.escape(name.encode())
    return re.compile(rb"builtins|\.\s*%b\b|\b%b\s*=|\b%b['\"]" % (word, word, word))


def _verified_snapshot_ast(owner, data, digest, cache=None, verified_tree_fn=None):
    """Reuse a snapshot AST only via a verified-fingerprint callback when ast.parse is stock."""
    if ast.parse is not _STOCK_AST_PARSE or not callable(verified_tree_fn):
        return None
    return verified_tree_fn(owner, data, digest, cache)


def _nodes_replace_builtin(nodes, name):
    return any(_replaces_builtin(node, name) for node in nodes) or (
        _writes_builtins_opaquely(nodes)
    )


def source_replaces_builtin(data, name):
    """Parse only sources whose text can name the builtin or its module."""
    if re.search is _STOCK_RE_SEARCH:
        matched = _builtin_replace_regex(name).search(data)
    else:
        word = re.escape(name.encode())
        matched = re.search(
            rb"builtins|\.\s*%b\b|\b%b\s*=|\b%b['\"]" % (word, word, word), data
        )
    if not matched:
        return False
    try:
        tree = ast.parse(data)
    except (SyntaxError, ValueError, RecursionError):
        return True
    return _nodes_replace_builtin(list(ast.walk(tree)), name)


_STOCK_SOURCE_REPLACES_BUILTIN = source_replaces_builtin


def _scan_source_replaces_builtin(
    owner, data, name, digest, cache=None, verified_tree_fn=None
):
    if re.search is _STOCK_RE_SEARCH and ast.parse is _STOCK_AST_PARSE:
        if not _builtin_replace_regex(name).search(data):
            return False
        tree = _verified_snapshot_ast(owner, data, digest, cache, verified_tree_fn)
        if tree is not None:
            return _nodes_replace_builtin(list(ast.walk(tree)), name)
    return source_replaces_builtin(data, name)


def scan_replaces_builtin(
    owner, name, sha256_fn, replaces_fn, *, verified_tree_fn=None
):
    """Check every captured source, reusing verified ASTs when unpatched."""
    context = getattr(owner, "_security_source_context", None)
    sources = context[1] if isinstance(context, tuple) and len(context) == 2 else None
    if not isinstance(sources, dict):
        return False
    shared = getattr(owner, "_security_oracle_context", None)
    cache = shared.get("_security_provider_mutation_cache") if shared else None
    return _captured_builtin_replaced(
        owner, sources, name, sha256_fn, replaces_fn, cache, verified_tree_fn
    )


def _captured_builtin_replaced(
    owner, sources, name, sha256_fn, replaces_fn, cache, verified_tree_fn=None
):
    for path, source in sources.items():
        if not str(path).lower().endswith(".py"):
            continue
        data = source.encode() if isinstance(source, str) else source
        if not isinstance(data, bytes):
            return True
        digest = sha256_fn(data).hexdigest()
        key = ("replaces_builtin", name, digest)
        replaced = cache.get(key) if isinstance(cache, dict) else None
        if replaced is None:
            replaced = (
                _scan_source_replaces_builtin(
                    owner, data, name, digest, cache, verified_tree_fn
                )
                if replaces_fn is _STOCK_SOURCE_REPLACES_BUILTIN
                else replaces_fn(data, name)
            )
            if isinstance(cache, dict) and len(cache) < 4096:
                cache[key] = replaced
        if replaced:
            return True
    return False


def has_mutable_env(environment, value_cls):
    """Report whether structural flow must track containers or indexed bindings."""
    return any(
        isinstance(v, value_cls)
        and (v.container_id or v.items or (type(k) is tuple and len(k) == 2))
        for k, v in environment.items()
    )


def walk_load_attributes(expression):
    """Yield attribute reads beneath an expression without recursive traversal."""
    ast_cls, list_cls, pending = ast.AST, list, [expression]
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            yield node
        ndict = node.__dict__
        for fname in node._fields:
            val = ndict.get(fname)
            if isinstance(val, list_cls):
                pending.extend(i for i in val if isinstance(i, ast_cls))
            elif isinstance(val, ast_cls):
                pending.append(val)


def _module_may_shadow_builtin(module, name):
    """Cover the implicit bindings that the shared identity proof does not read."""
    return any(
        isinstance(node, ast.alias)
        and node.name == "*"
        or name in (getattr(node, "name", None), getattr(node, "rest", None))
        or _replaces_builtin(node, name)
        or _writes_module_opaquely(node)
        for node in ast.walk(module)
    )


def yaml_load_call_signature(call):
    """Validate the modeled PyYAML load/load_all call binding without guessing defaults."""
    return isinstance(call, ast.Call) and _yaml_load_signature_shape(call)


def _yaml_load_signature_shape(call):
    if any(isinstance(argument, ast.Starred) for argument in call.args):
        return False
    names = [keyword.arg for keyword in call.keywords]
    return (
        all(name is not None for name in names)
        and len(names) == len(set(names))
        and all(name in {"stream", "Loader"} for name in names)
        and len(call.args) <= 2
        and not (call.args and "stream" in names)
        and not (len(call.args) > 1 and "Loader" in names)
        and bool(call.args or "stream" in names)
    )


_YAML_TYPED_CONSUMER_SLOTS = MappingProxyType(
    {
        "yaml.load": ("Loader", 1),
        "yaml.load_all": ("Loader", 1),
        "yaml.compose": ("Loader", 1),
        "yaml.compose_all": ("Loader", 1),
        "yaml.parse": ("Loader", 1),
        "yaml.scan": ("Loader", 1),
        "yaml.dump": ("Dumper", 2),
        "yaml.dump_all": ("Dumper", 2),
    }
)


_AST_DUMP = ast.dump
_DUMP_OPTIONS = dict.fromkeys(
    {"show_empty"} & (_AST_DUMP.__kwdefaults__ or {}).keys(), True
)
_LOCATION = ("lineno", "col_offset", "end_lineno", "end_col_offset")
_SHOW_NONE = "kind=None" in _AST_DUMP(ast.Constant(value=0, kind=None), **_DUMP_OPTIONS)


def bounded_ast_text(node):
    """Match the runtime dump contract on the fingerprint's <=128-node leaves."""
    if ast.dump is _AST_DUMP:
        try:
            return _compact_ast_text(node)
        except (KeyError, AttributeError):
            # Partial, hand-built trees can lack fields and source locations.
            pass
    return ast.dump(node, include_attributes=True, **_DUMP_OPTIONS)


_MISSING = object()
_STDLIB_AST_MODS = frozenset({"ast", "_ast"})
_AST_CLASS_META: dict[
    type, tuple[str, str, tuple[str, ...], bool, bool, frozenset[str]]
] = {}


def _compact_ast_text(node):
    if isinstance(node, list):
        return "[" + ", ".join(map(_compact_ast_text, node)) + "]"
    if not isinstance(node, ast.AST):
        return repr(node)
    t, ndict = type(node), node.__dict__
    if "_fields" not in ndict and "_attributes" not in ndict:
        meta = _AST_CLASS_META.get(t)
        if meta is None and t.__module__ in _STDLIB_AST_MODS:
            fields, attrs = t._fields, t._attributes
            defaults = frozenset(f for f in fields if getattr(t, f, _MISSING) is None)
            meta = (
                t.__name__,
                t.__name__ + "()",
                fields,
                bool(attrs),
                attrs == _LOCATION,
                defaults,
            )
            _AST_CLASS_META[t] = meta
        if meta is not None:
            return _standard_ast_text(node, ndict, meta)
    return ast.dump(node, include_attributes=True, **_DUMP_OPTIONS)


def _standard_ast_text(node, ndict, meta, _missing=_MISSING, _show_none=_SHOW_NONE):
    cls_name, empty_repr, fields, has_attrs, is_loc, none_defaults = meta
    if not fields and not has_attrs:
        return empty_repr
    if has_attrs:
        if not is_loc:
            return ast.dump(node, include_attributes=True, **_DUMP_OPTIONS)
        end_lineno = getattr(node, "end_lineno", None)
        end_col_offset = getattr(node, "end_col_offset", None)
        if (
            end_lineno is None
            or end_col_offset is None
            or not {"lineno", "col_offset"} <= ndict.keys()
        ):
            return ast.dump(node, include_attributes=True, **_DUMP_OPTIONS)
    parts = []
    parts_append = parts.append
    for name in fields:
        value = ndict.get(name, _missing)
        if value is _missing:
            value = getattr(node, name)
        if value is None and not _show_none and name in none_defaults:
            continue
        parts_append(name + "=" + _compact_ast_text(value))
    if has_attrs:
        lineno = ndict["lineno"]
        col_offset = ndict["col_offset"]
        parts_append(
            f"lineno={lineno!r}, col_offset={col_offset!r}, "
            f"end_lineno={end_lineno!r}, end_col_offset={end_col_offset!r}"
        )
    return cls_name + "(" + ", ".join(parts) + ")"


def _node_subtree_total(node, sizes: dict[int, int]) -> int:
    total = 1
    ast_cls, list_cls = ast.AST, list
    ndict = node.__dict__
    for field in node._fields:
        val = ndict.get(field)
        if isinstance(val, list_cls):
            for item in val:
                if isinstance(item, ast_cls):
                    total += sizes[id(item)]
                    if total > 128:
                        return 129
        elif isinstance(val, ast_cls):
            total += sizes[id(val)]
            if total > 128:
                return 129
    return total


def _queue_unmeasured_children(node, sizes: dict[int, int], stack: list) -> None:
    ast_cls, list_cls = ast.AST, list
    ndict = node.__dict__
    for field in node._fields:
        val = ndict.get(field)
        if isinstance(val, list_cls):
            for item in val:
                if isinstance(item, ast_cls) and id(item) not in sizes:
                    stack.append((item, False))
        elif isinstance(val, ast_cls) and id(val) not in sizes:
            stack.append((val, False))


def _subtree_ast_sizes(root) -> dict[int, int]:
    """Iterative postorder, preserving repeated children and rejecting cycles."""
    if not isinstance(root, ast.AST):
        return {}
    sizes, active = {}, set()
    stack = [(root, False)]
    while stack:
        node, done = stack.pop()
        nid = id(node)
        if done:
            active.remove(nid)
            total = 1
            for child in ast.iter_child_nodes(node):
                total += sizes[id(child)]
                if total >= 129:
                    break
            sizes[nid] = min(total, 129)
        elif nid not in sizes:
            if nid in active:
                return {}
            active.add(nid)
            stack.append((node, True))
            stack.extend(
                (c, False) for c in ast.iter_child_nodes(node) if id(c) not in sizes
            )
    return sizes


def _set_direct_security_parents(parent, _AST, _list) -> list:
    children = []
    ndict = parent.__dict__
    if "_fields" in ndict:
        for child in _direct_ast_children(parent, _AST, _list):
            child.__dict__["_security_parent"] = parent
            children.append(child)
        return children
    for field in parent._fields:
        val = ndict.get(field)
        if isinstance(val, _list):
            for child in val:
                if isinstance(child, _AST):
                    child.__dict__["_security_parent"] = parent
                    children.append(child)
        elif isinstance(val, _AST):
            val.__dict__["_security_parent"] = parent
            children.append(val)
    return children


def _bind_security_parents(tree: ast.AST, nodes=None) -> None:
    _AST, _list = ast.AST, list
    if nodes is not None:
        for parent in nodes:
            _set_direct_security_parents(parent, _AST, _list)
        return
    stack = [tree]
    while stack:
        stack.extend(_set_direct_security_parents(stack.pop(), _AST, _list))


def _direct_ast_children(node: ast.AST, ast_cls=ast.AST, list_cls=list):
    ndict = node.__dict__
    for field in node._fields:
        val = ndict.get(field)
        if isinstance(val, list_cls):
            for child in val:
                if isinstance(child, ast_cls):
                    yield child
        elif isinstance(val, ast_cls):
            yield val


def _security_ast_span_contains(node, container):
    return (container.lineno, container.col_offset) <= (
        node.lineno,
        node.col_offset,
    ) and (node.end_lineno, node.end_col_offset) <= (
        container.end_lineno,
        container.end_col_offset,
    )


def _record_security_scope_call(node, scope, shadowed, flow_statement) -> None:
    node._security_shadowed_names = shadowed
    node._security_lexical_scope = scope
    node._security_flow_statement = flow_statement
    calls = getattr(scope, "_security_calls_by_statement", None)
    if calls is None:
        calls = {}
        scope._security_calls_by_statement = calls
    calls.setdefault(id(flow_statement), []).append(node)


def _function_annotations(node):
    args = node.args
    values = [
        arg.annotation for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]
    ]
    values.extend(arg.annotation for arg in (args.vararg, args.kwarg) if arg)
    if getattr(node, "returns", None) is not None:
        values.append(node.returns)
    return [value for value in values if value is not None]


def _security_scope_nonlocal_names(scope):
    return _security_scope_declared_names(scope, ast.Nonlocal)


def _security_scope_declared_names(scope, declaration):
    body = getattr(scope, "body", [])
    pending = list(body) if isinstance(body, list) else [body]
    names = set()
    skip = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
    while pending:
        node = pending.pop()
        if not isinstance(node, ast.AST) or isinstance(node, ast.expr):
            continue
        if node is not scope and isinstance(node, skip):
            continue
        if isinstance(node, declaration):
            names.update(node.names)
            continue
        ndict = node.__dict__
        # ExceptHandler and match_case expose their suites through body too.
        for field in ("body", "orelse", "finalbody", "handlers", "cases"):
            if type(items := ndict.get(field)) is list:
                pending.extend(items)
    return names


def _security_module_scope(scope):
    pending = [scope]
    while pending:
        current = pending.pop()
        if isinstance(current, ast.Module):
            return current
        parent = getattr(current, "_security_parent_scope", None)
        if parent is not None:
            pending.append(parent)
        class_scope = getattr(current, "_security_class_scope", None)
        if class_scope is not None:
            pending.append(class_scope)
    return None


def _iter_ast_nodes(node: ast.AST):
    """Walk one AST without allocating or repeating ``ast.walk`` inventories."""
    pending = [node]
    while pending:
        child = pending.pop()
        yield child
        pending.extend(_direct_ast_children(child))


_ORACLE_REF_SKIP = (ast.Load, ast.Store, ast.Del, ast.Constant)


def _push_oracle_ref_children(node, nd, append, ast_cls, list_cls):
    for field in node._fields:
        val = nd.get(field)
        if type(val) is list_cls or isinstance(val, list_cls):
            for item in val:
                if isinstance(item, ast_cls):
                    append(item)
        elif isinstance(val, ast_cls):
            append(val)


def _oracle_ref_name(node, nd, aliases, refs, append, ast_cls, skip_t):
    nid = nd.get("id")
    refs.add(nid)
    if (al := aliases.get(nid)) is not None:
        refs.add(al)
    ctx = nd.get("ctx")
    if isinstance(ctx, ast_cls) and (
        type(ctx) not in skip_t or "_fields" in getattr(ctx, "__dict__", ())
    ):
        append(ctx)


def _oracle_body_layout(body, scope, skip: tuple) -> tuple[list, dict] | None:
    """Build the body and lineage together for ordinary parser output."""
    if type(body) is not list:
        return None
    nodes, parents = [], {}
    for statement in body:
        if not _append_oracle_statement(statement, scope, skip, nodes, parents):
            return None
    return nodes, parents


def _append_oracle_statement(statement, scope, skip, nodes, parents) -> bool:
    # Discover children in field order so shared Load/operator nodes keep
    # the same last parent as the ancestor map. Reverse postorder restores
    # source order without walking the fields a second time.
    lineage = parents[id(statement)] = (
        ((scope, statement),) if scope is not None else ()
    )
    pending = [(statement, lineage)]
    pop, push = pending.pop, pending.append
    reversed_nodes = []
    ast_type = ast.AST
    while pending:
        parent, ancestors = pop()
        if ancestors is None or isinstance(parent, skip):
            reversed_nodes.append(parent)
            continue
        fields = parent._fields
        if type(fields) not in (tuple, list):
            return False
        push((parent, None))
        values = parent.__dict__
        for key in fields:
            value = values.get(key)
            if isinstance(value, ast_type):
                lineage = parents[id(value)] = (*ancestors, (parent, value))
                push((value, lineage))
            elif type(value) is list:
                for child in value:
                    if isinstance(child, ast_type):
                        lineage = parents[id(child)] = (*ancestors, (parent, child))
                        push((child, lineage))
            elif isinstance(value, list):
                return False
    nodes.extend(reversed(reversed_nodes))
    return True


def _collect_oracle_refs_stock(
    root: ast.AST, aliases: dict[str, str]
) -> set[str | None]:
    refs: set[str | None] = set()
    stack = [root]
    pop, append = stack.pop, stack.append
    name_t, alias_t, skip_t = ast.Name, ast.alias, _ORACLE_REF_SKIP
    ast_cls, list_cls = ast.AST, list
    while stack:
        node = pop()
        nt = type(node)
        nd = node.__dict__ if hasattr(node, "__dict__") else None
        plain = nd is not None and "_fields" not in nd
        if (
            plain
            and nt in skip_t
            and (
                nt is not ast.Constant
                or not isinstance(nd.get("value"), (ast_cls, list_cls))
            )
        ):
            continue
        if plain and nt is name_t:
            _oracle_ref_name(node, nd, aliases, refs, append, ast_cls, skip_t)
            continue
        if isinstance(node, name_t):
            refs.add(node.id)
            refs.add(aliases.get(node.id))
        elif isinstance(node, alias_t):
            refs.add(node.name.partition(".")[0])
        if plain:
            _push_oracle_ref_children(node, nd, append, ast_cls, list_cls)
        else:
            stack.extend(_direct_ast_children(node))
    return refs


def _collect_oracle_refs(root: ast.AST, aliases: dict[str, str]) -> set[str | None]:
    """Collect identifier and alias roots referenced inside an oracle helper."""
    if (
        ast.iter_child_nodes is _ORIG_ITER_CHILD_NODES
        and ast.iter_fields is _ORIG_ITER_FIELDS
    ):
        return _collect_oracle_refs_stock(root, aliases)
    refs: set[str | None] = set()
    pending = [root]
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Name):
            refs.add(node.id)
            refs.add(aliases.get(node.id))
        elif isinstance(node, ast.alias):
            refs.add(node.name.partition(".")[0])
        pending.extend(ast.iter_child_nodes(node))
    return refs


def _binding_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return node.id
    if isinstance(node, ast.arg):
        return node.arg
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name
    if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return node.name
    if isinstance(node, ast.MatchMapping):
        return node.rest
    return None


def _collect_import_bound_names(node: ast.AST, names: set[str]) -> None:
    is_import = isinstance(node, ast.Import)
    for item in node.names:
        if item.name == "*":
            names.add("*")
        else:
            names.add(
                item.asname or (item.name.split(".")[0] if is_import else item.name)
            )


def _security_call_leaf(node):
    return node.func.attr if isinstance(node.func, ast.Attribute) else ""


def _declaration_bindings(nodes, names):
    return {
        node
        for node in nodes
        if _binding_name(node) in names
        or isinstance(node, ast.alias)
        and (node.asname or node.name.split(".")[0]) in names
        or isinstance(node, (ast.Global, ast.Nonlocal))
        and names.intersection(node.names)
    }


def _source_span(node):
    """Source span as [lineno, col, end_lineno, end_col]; the same as ``node_span``."""
    return [
        getattr(node, key, None)
        for key in ("lineno", "col_offset", "end_lineno", "end_col_offset")
    ]


def _exact_source_call(source_bytes, node):
    """Return the source call only when its complete AST and span match."""
    try:
        tree = ast.parse(source_bytes)
    except (SyntaxError, ValueError, TypeError, RecursionError):
        return None
    matches = [
        item
        for item in ast.walk(tree)
        if isinstance(item, ast.Call) and _source_span(item) == _source_span(node)
    ]
    if len(matches) != 1 or ast.dump(matches[0]) != ast.dump(node):
        return None
    return tree, matches[0]


def _native_span(node):
    span = _source_span(node)
    if (
        any(type(value) is not int for value in span)
        or span[0] < 1
        or min(span[1], span[3]) < 0
        or tuple(span[:2]) > tuple(span[2:])
    ):
        return None
    return span
