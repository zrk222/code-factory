"""Local AST proofs for callback isolation and database handle lifetimes."""

from __future__ import annotations

import ast
from contextlib import contextmanager
from contextvars import ContextVar
from hashlib import sha256
from pathlib import Path
from . import _bind_source_call as bind_source_call
import re


def _outside_callback(node, callback):
    yield node
    if node is callback:
        for field, value in ast.iter_fields(node):
            if field == "body":
                continue
            values = value if isinstance(value, list) else [value]
            for child in values:
                if isinstance(child, ast.AST):
                    yield from _outside_callback(child, callback)
        return
    for child in ast.iter_child_nodes(node):
        yield from _outside_callback(child, callback)


def _has_callback_escape(nodes, callback):
    reflective = {"locals", "globals", "vars", "eval", "exec", "getattr"}
    return any(
        isinstance(node, ast.Name)
        and node.id in reflective
        and isinstance(node.ctx, ast.Load)
        or isinstance(node, (ast.Global, ast.Nonlocal))
        and callback.name in node.names
        for node in nodes
    )


def _reference_is_unreachable(node, parents):
    while node in parents:
        parent = parents[node]
        if isinstance(parent, ast.If) and isinstance(parent.test, ast.Constant):
            value = parent.test.value
            dead = (
                parent.body
                if value is False
                else parent.orelse
                if value is True
                else ()
            )
            if node in dead:
                return True
        if (
            isinstance(parent, ast.While)
            and isinstance(parent.test, ast.Constant)
            and parent.test.value is False
            and node in parent.body
        ):
            return True
        for field in ("body", "orelse", "finalbody"):
            statements = getattr(parent, field, ())
            if isinstance(statements, list) and node in statements:
                previous = statements[: statements.index(node)]
                if any(isinstance(stmt, (ast.Return, ast.Raise)) for stmt in previous):
                    return True
        node = parent
    return False


def _callback_is_referenced(nodes, callback):
    parents = {
        child: parent for parent in nodes for child in ast.iter_child_nodes(parent)
    }
    return any(
        isinstance(node, ast.Name)
        and node.id == callback.name
        and isinstance(node.ctx, ast.Load)
        and not _reference_is_unreachable(node, parents)
        for node in nodes
    )


def uninvoked_callback_reason(test, is_command, has_oracle):
    """Return the local command callback and a reason when assertion-bearing code is never invoked or only reached through unreachable code."""
    for callback in test.body:
        if not isinstance(callback, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        visible = list(_outside_callback(test, callback))
        if _has_callback_escape(visible, callback):
            continue
        if not is_command(callback) or not has_oracle(callback):
            continue
        if _callback_is_referenced(visible, callback):
            continue
        unreachable = any(
            isinstance(node, ast.Name)
            and node.id == callback.name
            and isinstance(node.ctx, ast.Load)
            for node in visible
        )
        reason = (
            "local command callback with assertions is only referenced in statically unreachable code"
            if unreachable
            else "local command callback with assertions is never invoked or referenced"
        )
        return callback, reason
    return None


def _click_provider_node_escapes(node, roots, commands, calls, parents):
    if isinstance(node, ast.Name):
        if isinstance(node.ctx, (ast.Store, ast.Del)) and node.id in roots | commands:
            return True
        parent = parents.get(node)
        if (
            isinstance(node.ctx, ast.Load)
            and node.id in roots
            and (not isinstance(parent, ast.Attribute) or parent not in calls)
        ):
            return True
        if (
            isinstance(node.ctx, ast.Load)
            and node.id in commands
            and (not isinstance(parent, ast.Call) or parent.func is not node)
        ):
            return True
    if isinstance(node, ast.Attribute):
        root = ast.unparse(node.value).split(".", 1)[0]
        if root in roots and isinstance(node.ctx, (ast.Store, ast.Del)):
            return True
        if (
            root in roots
            and isinstance(node.ctx, ast.Load)
            and (node not in calls or node.attr.startswith("__"))
        ):
            return True
    return isinstance(node, ast.Call) and any(
        isinstance(arg, ast.Constant)
        and isinstance(arg.value, str)
        and arg.value.startswith("click.")
        for arg in [*node.args, *(kw.value for kw in node.keywords)]
    )


def _default_click_command(callback, aliases, audits):
    if not callback.decorator_list:
        return False
    decorator = callback.decorator_list[0]
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    return (
        audits._resolved_ast_name(target, aliases) == "click.command"
        and (
            not isinstance(decorator, ast.Call)
            or not decorator.args
            and not decorator.keywords
        )
        and audits._propagating_click_decorators(callback, aliases)
    )


CACHE_HELPERS = (
    _outside_callback,
    _has_callback_escape,
    _reference_is_unreachable,
    _callback_is_referenced,
    uninvoked_callback_reason,
    _click_provider_node_escapes,
    _default_click_command,
)


SELECTION_HOOK = "pytest_collection_modifyitems"
# Plugins shipped with pytest. Disabling one can change what is collected.
_PYTEST_BUILTIN_PLUGINS = frozenset(
    (
        "assertion cacheprovider capture capturemanager conftest debugging doctest faulthandler "
        "fixtures funcmanage helpconfig junitxml legacypath logging main mark monkeypatch nodes "
        "nose pastebin pytester pytester_assertions python python_path recwarn "
        "reports runner setuponly setupplan skipping stepwise subtests terminal "
        "terminalreporter terminalprogress session pytestconfig threadexception tmpdir unittest unraisableexception "
        "warnings config lfplugin nfplugin pytester_assertions python_api aiohttp anyio asyncio "
        "asyncio_cooperative tornado tornasync trio twisted"
    ).split()
)


def disables_external_plugin(flag, selection):
    """An absent external plugin leaves pytest's own collection rules in force."""
    if (flag, selection) == ("-p", "no:cacheprovider"):
        return True
    match = re.fullmatch(r"no:([A-Za-z][A-Za-z0-9_-]*)", selection)
    return (
        flag == "-p"
        and match is not None
        and match[1] not in _PYTEST_BUILTIN_PLUGINS
        and match[1].replace("-", "_").removeprefix("pytest_")
        not in _PYTEST_BUILTIN_PLUGINS
    )


def _may_spell(flag, option):
    """Match the option and any long prefix of it that argparse might accept."""
    name = flag.partition("=")[0]
    return name.startswith("--") and option.startswith(name)


def split_inactive_collection_hooks(hooks, trees, flags):
    """Separate hooks that return at once unless an unset opt-in option is given.

    The proof covers the project's own configuration, as the rest of this module
    does. Flags typed on a command line are outside it. Any doubt keeps the hook.
    """
    active, inactive = [], []
    for hook in hooks:
        option = (
            _opt_in_collection_option(trees[hook["path"]])
            if hook["path"] in trees
            and hook.get("names") == [SELECTION_HOOK]
            and hook.get("pytest_plugins") is False
            else None
        )
        # A shortened spelling or an @file could also set the option.
        if (
            option is None
            or flags is None
            or any(f.startswith("@") or _may_spell(f, option) for f in flags)
            or not _option_is_untouched(option, hook["path"], trees)
        ):
            active.append(hook)
        else:
            inactive.append({**hook, "options": [option]})
    return active, inactive


def _opt_in_collection_option(tree):
    """Return the option whose default leaves the only collection hook inert."""
    named = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    ]
    hooks = [node for node in named if node.name == SELECTION_HOOK]
    adders = [node for node in named if node.name == "pytest_addoption"]
    if len(hooks) != 1 or len(adders) != 1:
        return None
    if _rebinds_hook_names(tree):
        return None
    hook, adder = hooks[0], adders[0]
    if not all(
        type(node) is ast.FunctionDef and node in tree.body for node in (hook, adder)
    ):
        return None
    if not _plain_hook_signature(hook, {"config", "items"}) or not all(
        _literal_hookimpl(item) for item in hook.decorator_list
    ):
        return None
    option = _returns_when_option_unset(hook)
    if option is None or adder.decorator_list:
        return None
    if not _plain_hook_signature(adder, {"parser"}):
        return None
    return option if _registers_unset_option(adder, option) else None


def _rebinds_hook_names(tree):
    """Whether any code could replace or alter the two hooks or pytest itself."""
    hooks = {SELECTION_HOOK, "pytest_addoption"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and (
            node.id in hooks
            or (node.id == "pytest" and not isinstance(node.ctx, ast.Load))
        ):
            return True
        if (
            isinstance(node, ast.Attribute)
            and not isinstance(node.ctx, ast.Load)
            and ast.unparse(node.value).split(".")[0] == "pytest"
        ):
            return True
        if isinstance(node, (ast.Import, ast.ImportFrom)) and any(
            alias.name == "*"
            or (alias.asname or alias.name.split(".")[0]) in hooks | {"pytest"}
            and not (isinstance(node, ast.Import) and alias.name == "pytest")
            for alias in node.names
        ):
            return True
    return False


def _plain_hook_signature(node, names):
    args = node.args
    return (
        {arg.arg for arg in args.args} == names
        and not any((args.posonlyargs, args.kwonlyargs, args.defaults))
        and args.vararg is None
        and args.kwarg is None
    )


def _literal_hookimpl(node):
    """Accept ordering markers only; a wrapper runs around other hooks."""
    return (
        isinstance(node, ast.Call)
        and ast.unparse(node.func) == "pytest.hookimpl"
        and not node.args
        and all(
            keyword.arg in {"tryfirst", "trylast"}
            and isinstance(keyword.value, ast.Constant)
            for keyword in node.keywords
        )
    )


def _returns_when_option_unset(hook):
    """Match `x = config.getoption("--opt")` then `if x is None: return`."""
    body = hook.body[1:] if ast.get_docstring(hook) is not None else hook.body
    if len(body) < 2:
        return None
    assign, guard = body[:2]
    if not (
        isinstance(assign, ast.Assign)
        and len(assign.targets) == 1
        and isinstance(assign.targets[0], ast.Name)
        and isinstance(assign.value, ast.Call)
        and ast.unparse(assign.value.func) == "config.getoption"
        and len(assign.value.args) == 1
        and not assign.value.keywords
        and isinstance(assign.value.args[0], ast.Constant)
    ):
        return None
    option = assign.value.args[0].value
    if not isinstance(option, str) or not re.fullmatch(r"--[a-z][a-z0-9-]*", option):
        return None
    if not (
        isinstance(guard, ast.If)
        and ast.unparse(guard.test) == f"{assign.targets[0].id} is None"
        and len(guard.body) == 1
        and isinstance(guard.body[0], ast.Return)
        and guard.body[0].value is None
    ):
        return None
    return option


def _registers_unset_option(adder, option):
    """Require straight-line registration of the option with an explicit None."""
    matches = 0
    for index, statement in enumerate(adder.body):
        if index == 0 and ast.get_docstring(adder) is not None:
            continue
        call = statement.value if isinstance(statement, ast.Expr) else None
        if (
            not isinstance(call, ast.Call)
            or ast.unparse(call.func) != "parser.addoption"
            or any(keyword.arg is None for keyword in call.keywords)
        ):
            return False
        names = [arg.value for arg in call.args if isinstance(arg, ast.Constant)]
        if option not in names:
            continue
        keywords = {keyword.arg: keyword.value for keyword in call.keywords}
        default = keywords.get("default")
        if (
            len(call.args) != 1
            or not set(keywords) <= {"type", "default", "help", "metavar"}
            or not isinstance(default, ast.Constant)
            or default.value is not None
        ):
            return False
        matches += 1
    return matches == 1


_OPTION_NAMESPACE_NAMES = frozenset(
    {
        "__dict__",
        "delattr",
        "eval",
        "exec",
        "getattr",
        "globals",
        "invocation_params",
        "known_args_namespace",
        "option",
        "pytest_cmdline_parse",
        "pytest_cmdline_preparse",
        "pytest_configure",
        "pytest_load_initial_conftests",
        "setattr",
        "vars",
    }
)


def _option_is_untouched(option, owner, trees):
    """No conftest may name the option elsewhere or reach the parsed options."""
    dest = option[2:].replace("-", "_")
    for path, tree in trees.items():
        uses = 0
        for node in ast.walk(tree):
            name = (
                node.id
                if isinstance(node, ast.Name)
                else node.attr
                if isinstance(node, ast.Attribute)
                else getattr(node, "name", None)
            )
            if name in _OPTION_NAMESPACE_NAMES:
                return False
            # `session.config` can reach a helper module this proof never reads.
            if isinstance(node, ast.Attribute) and node.attr in ("config", "modules"):
                return False
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value == dest:
                    return False
                uses += node.value == option
        if uses != (2 if path == owner else 0):
            return False
    return True


_PREFETCHED_SOURCE_ASTS: ContextVar[dict | None] = ContextVar(
    "prefetched_source_asts", default=None
)
_STOCK_ARA_AST_PARSE = ast.parse


@contextmanager
def scan_prefetched_trees():
    """Hold single-use verified ASTs parsed during pytest collection within one scan."""
    store: dict = {}
    token = _PREFETCHED_SOURCE_ASTS.set(store)
    try:
        yield store
    finally:
        store.clear()
        _PREFETCHED_SOURCE_ASTS.reset(token)


def record_prefetched_tree(path, raw: bytes, digest: str, tree) -> None:
    """Record a freshly parsed AST for same-scan reuse only when ast.parse is stock."""
    store = _PREFETCHED_SOURCE_ASTS.get()
    if (
        store is not None
        and ast.parse is _STOCK_ARA_AST_PARSE
        and type(tree) is ast.Module
        and isinstance(raw, bytes)
        and isinstance(digest, str)
        and len(store) < 2048
        and sha256(raw).hexdigest() == digest
    ):
        store[path] = (raw, digest, tree)


def take_prefetched_tree(path, raw: bytes, digest: str, stock_parse_ok: bool):
    """Consume a verified same-scan AST once when exact bytes, digest, and parser match."""
    store = _PREFETCHED_SOURCE_ASTS.get()
    if store is None:
        return None
    entry = store.pop(path, None)
    if (
        stock_parse_ok
        and entry is not None
        and entry[1] == digest
        and entry[0] == raw
        and type(entry[2]) is ast.Module
    ):
        return entry[2]
    return None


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


def _db_sqlite_borrowed(call, escaped, claims, depth=0):
    """Follow a borrowed connection into closed, nonescaping local operations."""
    if (
        not claims
        or depth >= 8
        or len(escaped) != 1
        or not isinstance(call.func, ast.Name)
    ):
        return False
    functions, parents, managers = claims["local"]
    fn = functions.get(call.func.id)
    if not fn:
        return False
    name = _db_sqlite_borrowed_parameter(fn, call, escaped)
    if not name or _db_sqlite_deferred_borrow(fn, name):
        return False
    tx = bool(fn.decorator_list)
    if tx:
        match fn.decorator_list, parents.get(call):
            case [ast.Name(key)], ast.withitem(_, None) if key in managers:
                pass
            case _:
                return False
    memo = claims.setdefault("closed_borrows", {})
    key = fn, name, depth
    if key not in memo:
        uses = [n for n in ast.walk(fn) if isinstance(n, ast.Name) and n.id == name]
        memo[key] = bool(uses) and all(
            _db_sqlite_closed_use(n, claims, tx, depth) for n in uses
        )
    return memo[key]


def _db_sqlite_deferred_borrow(fn, name):
    deferred = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
    for node in ast.walk(fn):
        if node is not fn and isinstance(node, deferred):
            return True
        if isinstance(node, ast.GeneratorExp) and any(
            isinstance(n, ast.Name) and n.id == name for n in ast.walk(node)
        ):
            return True
        if isinstance(node, (ast.Yield, ast.YieldFrom)) and not fn.decorator_list:
            return True
    return False


def _db_sqlite_borrowed_parameter(fn, call, escaped):
    try:
        bound = bind_source_call(call, fn, apply_defaults=False)
    except (TypeError, ValueError):
        return None
    if any(not isinstance(value, (ast.Name, ast.Constant)) for value in bound.values()):
        return None
    names = [
        key
        for key, value in bound.items()
        if isinstance(value, ast.Name) and value.id in escaped
    ]
    return names[0] if len(names) == 1 else None


def _db_sqlite_closed_use(node, claims, tx, depth):
    parents = claims["local"][1]
    parent = parents[node]
    if isinstance(parent, ast.keyword):
        parent = parents[parent]
    if tx and (
        isinstance(parent, ast.Yield)
        or getattr(parent, "attr", None) == "in_transaction"
    ):
        return True
    if isinstance(parent, ast.Call):
        return _db_sqlite_borrowed(parent, {node.id}, claims, depth + 1)
    stmt = parents.get(parent)
    match stmt:
        case ast.Call(
            ast.Attribute(_, "execute"), [ast.Constant(str() as sql), *params], []
        ) if stmt in claims["receivers"] and (
            not params or claims["statements"].get(stmt)
        ):
            return _db_sqlite_consumed(stmt, sql, parents, tx)
    return False


def _db_sqlite_consumed(stmt, sql, parents, tx):
    result = parents.get(stmt)
    if tx:
        return isinstance(result, ast.Expr) and sql in {
            "BEGIN IMMEDIATE",
            "COMMIT",
            "ROLLBACK",
        }
    if isinstance(result, ast.Expr) and ";" not in sql:
        return sql == "PRAGMA journal_mode=WAL" or sql.lstrip().startswith(
            ("UPDATE ", "INSERT ", "DELETE ")
        )
    if not (
        sql.lstrip().startswith("SELECT ")
        or sql in {"PRAGMA journal_mode", "PRAGMA journal_mode=WAL"}
    ):
        return False
    match parents.get(result):
        case ast.Call(ast.Attribute(_, "fetchone" | "fetchall") as fetch, [], []):
            return result is fetch
    return False


def _db_plain_sqlite_table(stmt, exp):
    return (
        isinstance(stmt, exp.Create)
        and stmt.kind == "TABLE"
        and not any(
            value for key, value in stmt.args.items() if key not in {"kind", "this"}
        )
        and isinstance(stmt.this, exp.Schema)
        and isinstance(stmt.this.this, exp.Table)
        and isinstance(stmt.this.this.this, exp.Identifier)
        and len(stmt.this.this.parts) == 1
        and bool(stmt.this.expressions)
        and all(
            isinstance(column, exp.ColumnDef) and not column.constraints
            for column in stmt.this.expressions
        )
    )


def _db_sqlite_control(text, path, digest, line, queries):
    """Record literal SQLite controls that never add or remove table columns."""
    pattern = (
        r"\s*(?:PRAGMA\s+(quick_check\s*\(\s*1\s*\)|integrity_check|"
        r"wal_checkpoint\s*\(\s*TRUNCATE\s*\)|index_(?:info|list)\s*\(\s*[A-Za-z_]\w*\s*\))"
        r"|DROP\s+INDEX\s+IF\s+EXISTS\s+([A-Za-z_]\w*))\s*;?\s*"
    )
    if probe := re.fullmatch(pattern, text, re.I | re.ASCII):
        source = dict(
            kind="sqlite_execute", path=path, sha256=digest, line=line, statement=1
        )
        op = "drop_index" if probe[2] else probe[1].split("(")[0].strip().lower()
        idx = {"index": probe[2]} if probe[2] else {}
        queries.append(dict(operation=op, tables=[], columns=[], source=source, **idx))
        return True
    return re.fullmatch(
        r"\s*(?:PRAGMA\s+(?:foreign_keys\s*=\s*ON|journal_mode(?:\s*=\s*WAL)?|"
        r"mmap_size\s*=\s*[0-9]{1,9}|optimize|database_list|data_version|user_version(?:\s*=\s*[0-9]{1,10})?|synchronous\s*=\s*(?:NORMAL|FULL)|"
        r"trusted_schema\s*=\s*OFF|query_only\s*=\s*ON|temp_store\s*=\s*MEMORY|max_page_count\s*=\s*[1-9][0-9]{0,8}|"
        r"busy_timeout\s*=\s*[0-9]{1,10}|table_info\s*\(\s*[A-Za-z_][A-Za-z_0-9]*\s*\))|"
        r"BEGIN(?:\s+IMMEDIATE)?)\s*;?\s*",
        text,
        re.IGNORECASE,
    )


def _db_python_module_name(path):
    parts = Path(path).with_suffix("").parts
    return ".".join(parts[:-1] if parts and parts[-1] == "__init__" else parts)


def _db_python_import_module(current, node):
    if node.level:
        base = current.split(".")[: -node.level]
        suffix = node.module.split(".") if node.module else []
        return ".".join(base + suffix)
    return node.module or ""


def _db_sqlite_mutated(parents):
    mutated = {}
    for node in parents:
        match node:
            case ast.Attribute(_, name, ast.Store() | ast.Del()):
                mutated[name] = None if name in mutated else node
            case ast.Call(ast.Name("setattr" | "delattr"), [_, ast.Constant(attr), *_]):
                mutated[attr] = None
            case ast.Call(ast.Name("setattr" | "delattr"), [ast.Name("self"), *_]):
                scope = node
                while scope in parents and not isinstance(scope, ast.ClassDef):
                    scope = parents[scope]
                mutated[getattr(scope, "name", None)] = None
            case ast.Call(ast.Name("setattr" | "delattr")):
                mutated[None] = None
    return mutated


def _db_sqlite_fts5(text, error):
    """Project only plain FTS5 fields plus SQLite's addressable hidden columns."""
    match = re.fullmatch(
        r"\s*CREATE\s+VIRTUAL\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?([a-z_]\w*)"
        r"\s+USING\s+fts5\s*\(\s*((?:[a-z_]\w*\s*,\s*)+)"
        r"tokenize\s*=\s*'(unicode61|trigram)'\s*\)\s*;?\s*",
        text,
        re.I | re.ASCII,
    )
    if not match:
        raise error("unsupported SQLite virtual table")
    guard, name, fields, _ = match.groups()
    names = [item.strip() for item in fields.split(",")[:-1]]
    unique = {item.lower() for item in [*names, name, "rowid", "rank"]}
    if len(unique) != len(names) + 3 or name.lower().startswith("sqlite_"):
        raise error("invalid SQLite virtual table")
    columns = ", ".join(f"{item} TEXT" for item in names)
    return f"CREATE TABLE {guard or ''}{name} ({columns}, rowid INTEGER, {name} TEXT, rank REAL)"


def _db_sqlite_dsn_fallback(fn, methods, symbols, shadowed, api):
    """A URL-only branch may dispatch to a different engine before the file opener."""
    match fn.body[-2:]:
        case [
            ast.If(ast.Call(ast.Name(test), [ast.Name(arg)], []), [ast.Return()], []),
            ast.Return(ast.Call(_, [ast.Name(path)], _) as call),
        ] if path == arg:
            guard = methods.get(("", test))
            if (
                not guard
                or guard.decorator_list
                or not api._db_python_sqlite_connect(call, symbols, shadowed)
            ):
                return False
            match guard.body[-1]:
                case ast.Return(
                    ast.Call(
                        ast.Attribute(ast.Name(name), "startswith"),
                        [ast.Tuple(values)],
                        [],
                    )
                ):
                    return (
                        len(guard.args.args) == 1
                        and guard.args.args[0].arg == name
                        and all(
                            isinstance(n, ast.Constant) and str(n.value).endswith("://")
                            for n in values
                        )
                    )
    return False


def _db_ddl_factory(call, owner, ctx, depth=0):
    """Follow only explicit local factories to a SQLite connection."""
    symbols, shadowed, methods, provider, api = ctx
    if api._db_python_sqlite_connect(call, symbols, shadowed):
        return True
    if depth >= 3 or not isinstance(call, ast.Call):
        return False
    match call:
        case ast.Call(ast.Name(name)):
            owner = ""
        case ast.Call(ast.Attribute(ast.Name("self"), name)) if owner:
            pass
        case _:
            return False
    fn = methods.get((owner, name))
    if fn is None or not provider._db_sqlite_callable(fn, symbols, shadowed):
        return False
    nodes, assignments, _, names = provider._db_sqlite_scope(api, fn)
    if names.intersection(symbols):
        return False
    exits = [n.value for n in nodes if isinstance(n, (ast.Return, ast.Yield))]
    if len(exits) != 1:
        return _db_sqlite_dsn_fallback(fn, methods, symbols, shadowed, api)
    origin = exits[0]
    if isinstance(origin, ast.Name) and origin.id in assignments:
        origin = assignments[origin.id].value
    return _db_ddl_factory(origin, owner, ctx, depth + 1)


def _db_ddl_receiver(call, assignments, parents):
    match call.func.value:
        case ast.Call() as opener:
            return opener
        case ast.Name(name):
            if stmt := assignments.get(name):
                return stmt.value if stmt.lineno < call.lineno else None
            block = parents[call]
            while block in parents and not isinstance(block, ast.FunctionDef):
                if isinstance(block, ast.With):
                    for item in block.items:
                        if getattr(item.optional_vars, "id", None) == name:
                            return item.context_expr
                block = parents[block]
    return None


def _db_ddl_statements(
    nodes, owner, assignments, names, parents, constants, ctx, unsafe
):
    provider = ctx[3]
    for call in nodes:
        match call:
            case ast.Call(ast.Attribute(_, "execute" | "executescript"), [arg], []):
                if getattr(
                    call.func.value, "id", None
                ) in unsafe or not provider._db_sqlite_declaration_path(call, parents):
                    continue
                opener = _db_ddl_receiver(call, assignments, parents)
                if not opener or not _db_ddl_factory(opener, owner, ctx):
                    continue
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    yield arg.value
                elif isinstance(arg, ast.Name):
                    yield from (
                        provider._db_sqlite_loop(call, names, constants, parents) or ()
                    )


def _db_selected_ddl(tree, iq, api, provider):
    """Only file-backed SQLite declarations in the captured provider can be shared."""
    symbols, shadowed = iq._db_python_symbols(tree)
    if any(api._db_python_sqlite_module_safety(tree)[:2]):
        return []
    parents = {c: n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
    if not _db_shareable_targets(parents):
        return []
    assignments = provider._db_sqlite_assignments(api, parents, set())
    constants = provider._db_sqlite_constants(tree, assignments)
    methods = {(o, f.name): f for o, f in provider._db_sqlite_methods(api, tree)}
    ctx = symbols, shadowed, methods, provider, api
    sql = []
    for (owner, _), fn in methods.items():
        nodes, assigned, _, names = provider._db_sqlite_scope(api, fn)
        if names.intersection(symbols) or not provider._db_sqlite_callable(
            fn, symbols, shadowed
        ):
            continue
        writes, unsafe = set(), set()
        for node in nodes:
            if isinstance(node, ast.Name) and isinstance(
                node.ctx, (ast.Store, ast.Del)
            ):
                (unsafe if node.id in writes else writes).add(node.id)
        texts = _db_ddl_statements(
            nodes, owner, assigned, names, parents, constants, ctx, unsafe
        )
        sql.extend(
            s for s in texts if re.match(r"(?i)^\s*CREATE\s+(?:VIRTUAL\s+)?TABLE\b", s)
        )
    return sql


def _db_shareable_targets(nodes):
    for value in (n.value for n in nodes if isinstance(n, ast.Constant)):
        text = value.decode(errors="ignore") if isinstance(value, bytes) else value
        if isinstance(text, str) and text.startswith((":memory:", "file:")):
            return False
    return True


def _db_target(raw, iq, cache):
    """Never pair a literal file with a dynamic, different, or mixed target."""
    key = ("sqlite_target", raw)
    if key not in cache:
        try:
            cache[key] = iq.database_context_audit._db_sqlite_file(ast.parse(raw), iq)
        except (SyntaxError, ValueError):
            return False
    return cache[key]


def _db_captured_ddl_modules(seed, selected, iq):
    """Bind only local or directly imported captured declarations, never disk substitutes."""
    imports = iq._static_imports(selected.__contains__, seed, selected[seed], None)
    return {
        path: (raw, sha256(raw).hexdigest())
        for path in (seed, *imports)
        if isinstance(raw := selected[path], bytes)
        and len(raw) <= iq._MAX_SINGLE_BYTES
        and re.search(rb"(?i)\bCREATE\s+(?:VIRTUAL\s+)?TABLE\b", raw)
    }


def _db_sqlite_guard_safe(tree, tree_meta, nodes, verified=None):
    """Reject shadowed type checks and customized SQLite result rows."""
    if "text_factory" in tree_meta(tree)[5]:
        return False
    for node in nodes(tree):
        match node:
            case ast.Attribute(_, "row_factory", ast.Store() | ast.Del()) if (
                node is not verified
            ):
                return False
            case ast.Name("__builtins__") | ast.Name("type", ast.Store() | ast.Del()):
                return False
            case (
                ast.arg("type")
                | ast.alias("type" | "builtins" | "*")
                | ast.alias(_, "type")
            ):
                return False
            case ast.MatchMapping(rest="type") | ast.AST(name="type"):
                return False
    return True
