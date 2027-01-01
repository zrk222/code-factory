"""Static database evidence from Python bindings, ORM declarations and SQL schema facts."""

import ast
from contextvars import ContextVar
from copy import deepcopy
from .test_callback_closure import (
    _db_sqlite_control as _db_sqlite_control,
    _db_sqlite_guard_safe as _db_sqlite_guard_base,
    _db_sqlite_fts5 as _db_sqlite_fts5,
    _db_python_module_name as _db_python_module_name,
    _db_python_import_module as _db_python_import_module,
)
import hashlib
import json
import re
import weakref

from . import (
    _ORIG_ITER_CHILD_NODES,
    _ORIG_ITER_FIELDS,
    _bind_source_call,
    fast_ast_nodes,
    migration as migration,
)
from .atomic_review_audit import db_module_name_facts
from .migration import (
    _db_apply_column_constraint as _db_apply_column_constraint,
    _db_column_check_fact as _db_column_check_fact,
    _db_column_fact as _db_column_fact,
    _db_constraint_fact as _db_constraint_fact,
    _db_create_table as _db_create_table,
    _db_empty_table,
    _db_ident as _db_ident,
    _db_index_fact as _db_index_fact,
    _db_reference_fact as _db_reference_fact,
    _db_remove_column as _db_remove_column,
    _db_rename_column as _db_rename_column,
    _db_rename_table as _db_rename_table,
    _db_index_name as _db_index_name,
    _db_table_constraint_references as _db_table_constraint_references,
    _db_table_name,
    _db_valid_create_items as _db_valid_create_items,
    _db_validate_autoincrement as _db_validate_autoincrement,
    _db_validate_index_columns as _db_validate_index_columns,
)
from bisect import bisect_right
from functools import partial


_DB_PROJECTION = ContextVar("db_projection", default=None)
_DB_EXEC_ATTRS = frozenset({"execute", "executemany", "executescript"})
_CLEAN_DB_TREES: weakref.WeakSet = weakref.WeakSet()


def _db_register_clean_tree(tree) -> None:
    if type(tree) is ast.Module:
        _CLEAN_DB_TREES.add(tree)


def _db_discard_clean_tree(tree) -> None:
    if isinstance(tree, ast.Module):
        _CLEAN_DB_TREES.discard(tree)


def _db_is_clean_tree(tree) -> bool:
    return type(tree) is ast.Module and tree in _CLEAN_DB_TREES


def _db_module_nodes(tree):
    """Reuse breadth-first order only inside one synchronous source projection."""
    scope = _DB_PROJECTION.get()
    if scope is None or not isinstance(tree, ast.Module):
        return tuple(fast_ast_nodes(tree))
    if tree in scope.nodes:
        return scope.nodes[tree]
    nodes = tuple(fast_ast_nodes(tree))
    if len(nodes) <= scope.remaining:
        scope.nodes[tree] = nodes
        scope.remaining -= len(nodes)
    return nodes


_DB_MIGRATION_ATTRS = frozenset(
    {"create_table", "add_column", "drop_table", "create_index"}
)
_DB_EXPORT_UNSAFE_CALLS = frozenset(
    {"exec", "eval", "globals", "locals", "vars", "__import__", "setattr", "delattr"}
)
_DB_EXPORT_UNSAFE_ATTRS = frozenset(
    "connect Row Path contextmanager ArgumentParser parse_args add_argument".split()
)


def _db_scan_attr_meta(node, store_del, store_del_attrs):
    attr = node.attr
    has_exec = attr in _DB_EXEC_ATTRS
    has_refl = False
    if isinstance(node.ctx, store_del):
        store_del_attrs.add(attr)
        has_refl = attr in _DB_EXPORT_UNSAFE_ATTRS
    return has_exec, has_refl


def _db_scan_call_or_sub(node, writes):
    if isinstance(node, ast.Call):
        fn = node.func
        name = getattr(fn, "id", None) or getattr(fn, "attr", None)
        if name in {"setattr", "delattr", "object"} and len(node.args) >= 2:
            if isinstance(key := node.args[1], ast.Constant) and isinstance(
                key.value, str
            ):
                writes.add(key.value)
        return name in _DB_MIGRATION_ATTRS and isinstance(fn, ast.Attribute), (
            isinstance(fn, ast.Name) and name in _DB_EXPORT_UNSAFE_CALLS
        )
    match node:
        case ast.Subscript(
            ast.Attribute(_, "__dict__" | "modules"), key, ast.Store() | ast.Del()
        ):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                writes.add(key.value)
            return False, True
    return False, False


def _db_tree_meta(tree, *, nodes=None):
    """Return compact per-tree DB index cached inside the active DB projection."""
    scope = _DB_PROJECTION.get()
    meta_map = getattr(scope, "meta", None) if scope is not None else None
    if meta_map is not None and tree in meta_map:
        return meta_map[tree]
    if nodes is None:
        nodes = _db_module_nodes(tree)
    has_execute = has_migration = has_reflection = False
    import_froms, all_imports, store_del_attrs = [], [], set()
    attr_cls, imp_cls, imp_from_cls = ast.Attribute, ast.Import, ast.ImportFrom
    call_or_sub = (ast.Call, ast.Subscript)
    store_del = (ast.Store, ast.Del)
    for node in nodes:
        if isinstance(node, attr_cls):
            ex, rf = _db_scan_attr_meta(node, store_del, store_del_attrs)
            has_execute |= ex
            has_reflection |= rf
        if isinstance(node, call_or_sub):
            mg, rf = _db_scan_call_or_sub(node, store_del_attrs)
            has_migration |= mg
            has_reflection |= rf
        if isinstance(node, imp_from_cls):
            import_froms.append(node)
            all_imports.append(node)
        elif isinstance(node, imp_cls):
            all_imports.append(node)
    entry = (
        has_execute,
        tuple(import_froms),
        tuple(all_imports),
        has_migration,
        has_reflection,
        frozenset(store_del_attrs),
    )
    if meta_map is not None and isinstance(tree, ast.AST):
        meta_map[tree] = entry
    return entry


def _db_mark_field_context(path, tree=None):
    scope = _DB_PROJECTION.get()
    if scope is not None and hasattr(scope, "has_field_ctx"):
        scope.has_field_ctx.add(path)
    _db_discard_clean_tree(tree)


def _db_mark_callee_context(path, tree=None):
    scope = _DB_PROJECTION.get()
    if scope is not None and hasattr(scope, "has_callee_ctx"):
        scope.has_callee_ctx.add(path)
    _db_discard_clean_tree(tree)


def _db_clear_callee_contexts(tree):
    if _db_is_clean_tree(tree):
        return
    for node in _db_module_nodes(tree):
        if isinstance(node, ast.Call):
            node.__dict__.pop("_db_callee_context", None)


def _db_collect_call_functions(rows, symbols_fn, connect_fn, resource_fn):
    functions = {}
    for module, path, tree in rows:
        _db_clear_callee_contexts(tree)
        digest = getattr(tree, "_db_source_sha256", None)
        if not isinstance(digest, str):
            continue
        funcs = [
            n
            for n in tree.body
            if isinstance(n, ast.FunctionDef) and not n.decorator_list
        ]
        if not funcs:
            continue
        symbols, shadowed = symbols_fn(tree)
        has_sqlite = any(str(v).startswith("sqlite3") for v in symbols.values())
        has_execute = _db_tree_meta(tree)[0]
        if not has_sqlite and not has_execute:
            continue
        nodes = _db_module_nodes(tree) if has_sqlite else None
        counts = {}
        for node in funcs:
            connect = connect_fn(node, symbols, shadowed, nodes) if has_sqlite else None
            if connect is None and (
                not has_execute or not resource_fn(node, tree, counts)
            ):
                continue
            functions[module, node.name] = (node, path, digest, tree, module, connect)
    return functions


def _db_sqlite_type_tokens(statements, sqlglot, text):
    """Preserve original SQLite type tokens before SQLGlot normalizes them."""

    tokens = sqlglot.Dialect.get_or_raise("sqlite").tokenize(text)
    starts = [token.start for token in tokens]
    for statement in statements:
        if statement is None:
            continue
        for column in statement.find_all(sqlglot.exp.ColumnDef):
            end = column.this.meta.get("end")
            if not isinstance(end, int):
                continue
            index = bisect_right(starts, end)
            if index + 1 < len(tokens):
                follows = tokens[index + 1].token_type.name
                column.meta["sqlite_exact_integer_type"] = (
                    tokens[index].text.upper() == "INTEGER"
                    and follows in _SQLITE_INTEGER_BOUNDARIES
                )


_SQLITE_INTEGER_BOUNDARIES = frozenset(
    "PRIMARY_KEY NOT NULL UNIQUE CHECK REFERENCES CONSTRAINT COLLATE DEFAULT".split()
)


def _db_read_statement(
    statement,
    exp,
    path,
    digest,
    index,
    dialect,
    tables,
    operations,
    queries,
    gaps,
    *,
    line=None,
):
    loc = {"path": path, "sha256": digest, "statement": index}
    if line is not None:
        loc["line"] = line
    if isinstance(statement, exp.Command):
        gaps.append("sql_command_fallback:" + path)
    elif isinstance(statement, exp.Create):
        if statement.kind == "INDEX" and isinstance(statement.this, exp.Index):
            index = statement.this
            index_name = _db_index_name(index, exp, path, dialect, gaps)
            table_name = _db_table_name(index.args.get("table"), dialect)
            if table_name not in tables:
                gaps.append("index_table_unresolved:" + str(table_name))
            else:
                table = tables[table_name]
                fact = _db_index_fact(
                    index, index_name, statement, exp, dialect, table, loc, gaps
                )
                # A PRAGMA column guard proves columns without enumerating indexes.
                table.setdefault("indexes", []).append(fact)
            operations.append(
                {"op": "create_index", "table": table_name, "source": loc}
            )
        elif statement.kind == "TABLE" and isinstance(statement.this, exp.Schema):
            _db_create_table(statement, exp, dialect, loc, tables, operations, gaps)
        else:
            gaps.append("unsupported_create:" + path)
    elif isinstance(statement, exp.Alter):
        _db_alter(statement, exp, dialect, loc, tables, operations, gaps)
    elif isinstance(statement, exp.Drop):
        _db_drop_statement(statement, exp, dialect, loc, tables, operations, gaps)
    elif isinstance(statement, (exp.Select, exp.Insert, exp.Update, exp.Delete)):
        _db_query(statement, exp, dialect, loc, queries, gaps)
    else:
        gaps.append("unsupported_statement:" + path)


def _db_alter(statement, exp, dialect, loc, tables, operations, gaps):
    name = _db_table_name(statement.this, dialect)
    table = tables.get(name)
    actions = statement.args.get("actions") or []
    if table is None or not actions:
        gaps.append("alter_target_unresolved:" + loc["path"])
        return
    for action in actions:
        _db_alter_action(
            action, exp, dialect, loc, name, table, tables, operations, gaps
        )


def _db_alter_action(action, exp, dialect, loc, name, table, tables, operations, gaps):
    if isinstance(action, exp.ColumnDef):
        if not isinstance(action.this, exp.Identifier) or not action.this.name.strip():
            gaps.append("malformed_alter_column:" + loc["path"])
            return
        column_name = _db_ident(action.this, dialect)
        if any(column["name"] == column_name for column in table["columns"]):
            gaps.append("alter_add_column_duplicate:" + loc["path"])
            return
        _db_column_fact(action, exp, dialect, table, loc, gaps)
        operations.append(
            {"op": "add_column", "table": name, "column": column_name, "source": loc}
        )
    elif isinstance(action, exp.Drop) and action.args.get("kind") == "COLUMN":
        for column in action.args.get("tables") or []:
            column_name = _db_ident(column.this, dialect)
            if not any(item["name"] == column_name for item in table["columns"]):
                gaps.append("alter_drop_column_unresolved:" + loc["path"])
                continue
            _db_remove_column(table, column_name, tables)
            operations.append(
                dict(op="drop_column", table=name, column=column_name, source=loc)
            )
    elif isinstance(action, exp.RenameColumn):
        old = _db_ident(action.this.this, dialect)
        new = _db_ident(action.args["to"].this, dialect)
        names = {column["name"] for column in table["columns"]}
        if old not in names or new in names:
            gaps.append("rename_column_target_invalid:" + loc["path"])
            return
        _db_rename_column(table, old, new, name, tables)
        change = {"op": "rename_column", "table": name, "from": old, "to": new}
        operations.append(dict(change, source=loc))
    elif isinstance(action, exp.AlterRename) and isinstance(action.this, exp.Table):
        _db_rename_table(
            name, _db_table_name(action.this, dialect), tables, operations, loc, gaps
        )
    else:
        gaps.append("alter_semantics_incomplete:" + loc["path"])


def _db_drop_statement(statement, exp, dialect, loc, tables, operations, gaps):
    kind = statement.args.get("kind")
    targets = statement.args.get("tables") or []
    if kind == "TABLE":
        for target in targets:
            name = _db_table_name(target, dialect)
            if name not in tables and not statement.args.get("exists"):
                gaps.append("drop_table_target_unresolved:" + loc["path"])
            tables.pop(name, None)
            operations.append({"op": "drop_table", "table": name, "source": loc})
    elif kind == "INDEX":
        target = _db_ident(targets[0], dialect) if targets else None
        found = False
        for table in tables.values():
            before = len(table["indexes"])
            table["indexes"] = [
                index for index in table["indexes"] if index["name"] != target
            ]
            found = found or len(table["indexes"]) != before
        if not found:
            gaps.append("drop_index_target_unresolved:" + loc["path"])
        operations.append({"op": "drop_index", "index": target, "source": loc})
    else:
        gaps.append("unsupported_drop:" + loc["path"])


def _db_insert_targets(target, exp, dialect, path, gaps):
    # SQLGlot stores an aliased destination's target list on its TableAlias.
    table, names = target, ()
    if isinstance(target, exp.Schema):
        table, names = target.this, target.expressions
    elif isinstance(table, exp.Table) and (alias := table.args.get("alias")):
        names = alias.args.get("columns") or ()
    valid = all(isinstance(n, exp.Identifier) and n.name for n in names)
    if not valid or not isinstance(table, exp.Table) or not table.name:
        gaps.append("unsupported_insert_target:" + path)
        return []
    owner = _db_table_name(table, dialect)
    fields = (_db_ident(n, dialect) for n in names)
    return [dict(table=owner, name=n, insert_dialect=dialect) for n in fields]


def _db_query_wildcards(statement, exp, dialect, alias_map, path, gaps):
    columns = []
    for item in statement.expressions:
        if isinstance(item, exp.Star):
            targets = sorted(set(alias_map.values()))
        elif isinstance(item, exp.Column) and isinstance(item.this, exp.Star):
            if item.table not in alias_map:
                gaps.append("unresolved_query_qualifier:" + path)
                continue
            targets = [alias_map[item.table]]
        else:
            continue
        columns.extend(dict(table=t, name="*", wildcard=True) for t in targets)
    return columns


def _db_qualified_subquery(stmt, inner, exp):
    """Flatten only disjoint, explicitly qualified SQLite scopes."""
    if isinstance(stmt, exp.Insert):
        if inner.parent is not stmt or not isinstance(stmt.this, exp.Table):
            return False
    elif isinstance(stmt, exp.Select):
        if not isinstance(inner.parent.parent, exp.In) or len(inner.expressions) != 1:
            return False
    else:
        return False
    tables = list(stmt.find_all(exp.Table))
    owners = {t.name: t.find_ancestor(exp.Select) for t in tables if not t.alias}
    if len(owners) != len(tables) or not all(owners):
        return False
    if any(p.is_star for p in inner.expressions + stmt.expressions):
        return False
    return all(
        owners.get(c.table, False) is c.find_ancestor(exp.Select)
        for c in stmt.find_all(exp.Column)
    )


def _db_query_scope_gap(statement, exp, dialect):
    if statement.find(exp.CTE):
        return "unsupported_cte_scope:"
    nested = [s for s in statement.find_all(exp.Select) if s is not statement]
    if isinstance(statement, exp.Delete) and len(nested) == 1:
        tables = list(statement.find_all(exp.Table))
        if len(tables) == 2 and tables[0] == tables[1] and not tables[0].alias:
            return None
    if dialect == "sqlite" and len(nested) == 1:
        if _db_qualified_subquery(statement, nested[0], exp):
            return None
    return "unsupported_nested_query_scope:" if nested else None


def _db_query(statement, exp, dialect, loc, queries, gaps):
    path, operation = loc["path"], type(statement).__name__.lower()
    queries.append(row := dict(operation=operation, tables=[], columns=[], source=loc))
    if gap := _db_query_scope_gap(statement, exp, dialect):
        gaps.append(gap + path)
        return
    alias_map = {}
    for table in (t for t in statement.find_all(exp.Table) if t.name):
        relation = _db_table_name(table, dialect)
        if alias_map.setdefault(table.alias_or_name, relation) != relation:
            gaps.append("ambiguous_query_alias:" + path)
            return
    row["tables"] = tables = sorted(set(alias_map.values()))
    single = tables[0] if len(tables) == 1 else None
    if isinstance(statement, exp.Insert):
        columns = _db_insert_targets(statement.this, exp, dialect, path, gaps)
        if statement.args.get("conflict") and single:
            alias_map.setdefault("excluded", single)
    else:
        columns = _db_query_wildcards(statement, exp, dialect, alias_map, path, gaps)
    for column in statement.find_all(exp.Column):
        if not column.name or isinstance(column.this, exp.Star):
            continue
        qualifier = column.table
        if qualifier and dialect == "postgres" and qualifier.lower() == "excluded":
            qualifier = _db_insert_key(column.args["table"].sql(), dialect)
        target = alias_map.get(qualifier) if qualifier else single
        if target is None:
            reason = "qualifier" if column.table else "column_scope"
            gaps.append(f"unresolved_query_{reason}:" + path)
            continue
        columns.append({"table": target, "name": _db_ident(column.this, dialect)})
    row["columns"] = sorted(columns, key=lambda x: (x["table"], x["name"]))


def _db_python_resolve(node, symbols, shadowed):
    if isinstance(node, ast.Name):
        return symbols.get(node.id) if node.id not in shadowed else None
    if isinstance(node, ast.Attribute):
        parent = _db_python_resolve(node.value, symbols, shadowed)
        return parent + "." + node.attr if parent else None
    return None


def _db_python_call(node, qualified, symbols, shadowed):
    return (
        isinstance(node, ast.Call)
        and _db_python_resolve(node.func, symbols, shadowed) == qualified
    )


def _db_python_sqlite_connect(node, symbols, shadowed):
    """Exclude sqlite connection factories and unpacked options with unknown provenance."""
    return (
        _db_python_call(node, "sqlite3.connect", symbols, shadowed)
        and 1 <= len(node.args) <= 5
        and all(not isinstance(arg, ast.Starred) for arg in node.args)
        and all(kw.arg in _SQLITE_CONNECT_OPTIONS for kw in node.keywords)
    )


_SQLITE_CONNECT_OPTIONS = frozenset(
    "timeout detect_types isolation_level check_same_thread cached_statements uri".split()
)


def _db_python_private_memory(node):
    """Only the exact SQLite private in-memory database excludes external schema."""
    return bool(
        node.args
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == ":memory:"
    )


def _db_python_sqlite_path_kind(value):
    """Distinguish a literal private DB, literal filename, and unknown target."""
    if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
        return "unknown"
    if value.value == ":memory:":
        return "memory"
    if value.value.startswith("file:"):
        return "unknown"
    return "file"


def _db_python_context_path_kind(call, marker):
    fields = marker.split(":")
    mode = fields[2]
    if mode == "fixed":
        return "memory"
    if not mode.isdigit() or len(fields) < 5:
        return "unknown"
    index = int(mode)
    name, default = fields[3:5]
    matches = [kw.value for kw in call.keywords if kw.arg == name]
    if any(kw.arg is None for kw in call.keywords) or len(matches) > 1:
        return "unknown"
    if len(call.args) > index:
        return "unknown" if matches else _db_python_sqlite_path_kind(call.args[index])
    if matches:
        return _db_python_sqlite_path_kind(matches[0])
    return default if default in {"memory", "file"} else "unknown"


def _db_python_context_name_stable(name, nodes):
    defs, mutated, has_star = db_module_name_facts(
        nodes, _DB_PROJECTION.get(), _db_python_import_names
    )
    return not has_star and defs.get(name, 0) == 1 and name not in mutated


def _db_python_contextmanagers(tree, symbols, shadowed):
    """Prove only the fixed, nonescaping same-module SQLite yield wrapper."""
    definitions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and len(node.decorator_list) == 1
        and _db_python_resolve(node.decorator_list[0], symbols, shadowed)
        == "contextlib.contextmanager"
    ]
    result = {}
    if not definitions:
        return result
    nodes = _db_module_nodes(tree)
    if any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id in {"exec", "eval", "globals", "locals", "vars", "__import__"}
        for n in nodes
    ):
        return result
    for node in definitions:
        name = node.name
        if not _db_python_context_name_stable(name, nodes):
            continue
        value = _db_python_contextmanager_descriptor(node, symbols, shadowed)
        if value is not None:
            result[name] = value
    return result


def _db_python_contextmanager_descriptor(node, symbols, shadowed):
    body = node.body
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    if (
        len(body) not in {2, 4}
        or not isinstance(body[0], ast.Assign)
        or len(body[0].targets) != 1
        or not isinstance(body[0].targets[0], ast.Name)
    ):
        return None
    target = body[0].targets[0].id
    if not _db_python_sqlite_connect(
        body[0].value, symbols, shadowed
    ) or target in _db_python_argument_names(node.args):
        return None
    if len(body) == 4:
        setting, pragma = body[1:3]
        if not (
            isinstance(setting, ast.Assign)
            and len(setting.targets) == 1
            and isinstance(setting.targets[0], ast.Attribute)
            and isinstance(setting.targets[0].value, ast.Name)
            and setting.targets[0].value.id == target
            and setting.targets[0].attr == "row_factory"
            and _db_python_resolve(setting.value, symbols, shadowed) == "sqlite3.Row"
            and isinstance(pragma, ast.Expr)
            and isinstance(pragma.value, ast.Call)
            and isinstance(pragma.value.func, ast.Attribute)
            and isinstance(pragma.value.func.value, ast.Name)
            and pragma.value.func.value.id == target
            and pragma.value.func.attr == "execute"
            and len(pragma.value.args) == 1
            and not pragma.value.keywords
            and isinstance(pragma.value.args[0], ast.Constant)
            and pragma.value.args[0].value == "PRAGMA foreign_keys=ON"
        ):
            return None
    block = body[-1]
    if (
        not isinstance(block, ast.Try)
        or block.handlers
        or block.orelse
        or len(block.body) != 1
        or len(block.finalbody) != 1
    ):
        return None
    yielded = block.body[0]
    closed = block.finalbody[0]
    if not (
        isinstance(yielded, ast.Expr)
        and isinstance(yielded.value, ast.Yield)
        and isinstance(yielded.value.value, ast.Name)
        and yielded.value.value.id == target
        and isinstance(closed, ast.Expr)
        and isinstance(closed.value, ast.Call)
        and not closed.value.args
        and not closed.value.keywords
        and isinstance(closed.value.func, ast.Attribute)
        and closed.value.func.attr == "close"
        and isinstance(closed.value.func.value, ast.Name)
        and closed.value.func.value.id == target
    ):
        return None
    return _db_python_contextmanager_argument(node, body)


def _db_python_contextmanager_argument(node, body):
    argument = body[0].value.args[0]
    parameters = node.args.posonlyargs + node.args.args
    parameter_name, default = "-", "unknown"
    if isinstance(argument, ast.Constant) and argument.value == ":memory:":
        memory = "fixed"
    elif isinstance(argument, ast.Name) and argument.id in [
        arg.arg for arg in parameters
    ]:
        index = [arg.arg for arg in parameters].index(argument.id)
        memory = str(index)
        parameter_name = argument.id
        first_default = len(parameters) - len(node.args.defaults)
        if index >= first_default:
            default = _db_python_sqlite_path_kind(
                node.args.defaults[index - first_default]
            )
        else:
            default = "missing"
    else:
        memory = "unknown"
    return (
        f"__sqlite_contextmanager__:{node.lineno}:{memory}:{parameter_name}:{default}"
    )


def _db_python_guarded_contextmanagers(tree, symbols, shadowed):
    """Prove a simple session/guard/receiver chain, without proving its schema."""
    if not any(
        isinstance(n, ast.FunctionDef) and len(n.decorator_list) == 1 for n in tree.body
    ):
        return {}
    nodes = _db_module_nodes(tree)
    if any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id in {"exec", "eval", "globals", "locals", "vars", "__import__"}
        for n in nodes
    ):
        return {}

    definitions = [
        n
        for n in tree.body
        if isinstance(n, ast.FunctionDef)
        and _db_python_guard_stable(n, symbols, shadowed, nodes)
    ]
    passthrough = {}
    for node in definitions:
        index = _db_python_guard_passthrough(node)
        if index is not None:
            passthrough[node.name] = index

    result = {}
    for node in definitions:
        descriptor = _db_python_guard_descriptor(node, symbols, passthrough)
        if descriptor is not None:
            result[node.name] = descriptor
    return result


def _db_python_guard_passthrough(node):
    params = node.args.posonlyargs + node.args.args
    statements = _db_python_context_body(node)
    if (
        len(statements) != 1
        or not isinstance(statements[0], ast.With)
        or len(statements[0].items) != 1
    ):
        return None
    item = statements[0].items[0]
    if item.optional_vars is not None or not isinstance(item.context_expr, ast.Name):
        return None
    name = item.context_expr.id
    if name not in [p.arg for p in params]:
        return None
    yields = []
    for statement in statements[0].body:
        if isinstance(statement, ast.ImportFrom):
            continue
        if not isinstance(statement, ast.Expr):
            break
        if (
            isinstance(statement.value, ast.Yield)
            and isinstance(statement.value.value, ast.Name)
            and statement.value.value.id == name
        ):
            yields.append(statement)
            continue
        if not (
            isinstance(statement.value, ast.Call)
            and isinstance(statement.value.func, ast.Name)
            and all(
                isinstance(a, (ast.Name, ast.Constant)) for a in statement.value.args
            )
            and all(
                k.arg and isinstance(k.value, (ast.Name, ast.Constant))
                for k in statement.value.keywords
            )
        ):
            break
    else:
        if len(yields) == 1 and not any(
            isinstance(n, ast.Name)
            and n.id == name
            and isinstance(n.ctx, (ast.Store, ast.Del))
            for n in ast.walk(node)
        ):
            return [p.arg for p in params].index(name)

    return None


def _db_python_guard_descriptor(node, symbols, passthrough):
    statements = _db_python_context_body(node)
    if (
        len(statements) != 1
        or not isinstance(statements[0], ast.With)
        or len(statements[0].items) != 1
    ):
        return None
    outer = statements[0]
    item = outer.items[0]
    if not (
        isinstance(item.optional_vars, ast.Name)
        and isinstance(item.context_expr, ast.Call)
        and isinstance(item.context_expr.func, ast.Name)
    ):
        return None
    if item.context_expr.keywords or not all(
        isinstance(a, (ast.Name, ast.Constant)) for a in item.context_expr.args
    ):
        return None
    receiver = item.optional_vars.id
    session = symbols.get(item.context_expr.func.id, "")
    if (
        not isinstance(session, str)
        or not session.startswith("__sqlite_contextmanager__:")
        or len(outer.body) != 1
        or not isinstance(outer.body[0], ast.With)
    ):
        return None
    inner = outer.body[0]
    if (
        len(inner.items) != 1
        or inner.items[0].optional_vars is not None
        or not isinstance(inner.items[0].context_expr, ast.Call)
    ):
        return None
    call = inner.items[0].context_expr
    if not isinstance(call.func, ast.Name) or call.func.id not in passthrough:
        return None
    if call.keywords or not all(
        isinstance(a, (ast.Name, ast.Constant)) for a in call.args
    ):
        return None
    index = passthrough[call.func.id]
    if (
        len(call.args) <= index
        or not isinstance(call.args[index], ast.Name)
        or call.args[index].id != receiver
    ):
        return None
    if (
        len(inner.body) != 1
        or not isinstance(inner.body[0], ast.Expr)
        or not isinstance(inner.body[0].value, ast.Yield)
        or not isinstance(inner.body[0].value.value, ast.Name)
        or inner.body[0].value.value.id != receiver
    ):
        return None
    return _db_python_guard_mode(node, session, item)


def _db_python_guard_mode(node, session, item):
    mode, name, default = "unknown", "-", "unknown"
    parts = session.split(":")
    if parts[2] == "fixed":
        mode = "fixed"
    elif parts[2].isdigit() and len(item.context_expr.args) > int(parts[2]):
        value = item.context_expr.args[int(parts[2])]
        params = node.args.posonlyargs + node.args.args
        names = [p.arg for p in params]
        if isinstance(value, ast.Name) and value.id in names:
            index = names.index(value.id)
            mode, name = str(index), value.id
            first_default = len(params) - len(node.args.defaults)
            default = (
                _db_python_sqlite_path_kind(node.args.defaults[index - first_default])
                if index >= first_default
                else "missing"
            )
        elif _db_python_sqlite_path_kind(value) == "memory":
            mode = "fixed"
    return f"__sqlite_contextmanager__:{node.lineno}:{mode}:{name}:{default}:guarded"


def _db_python_context_body(node):
    statements = node.body
    if (
        statements
        and isinstance(statements[0], ast.Expr)
        and isinstance(statements[0].value, ast.Constant)
        and isinstance(statements[0].value.value, str)
    ):
        return statements[1:]
    return statements


def _db_python_guard_stable(node, symbols, shadowed, nodes):
    name = node.name
    if (
        len(node.decorator_list) != 1
        or _db_python_resolve(node.decorator_list[0], symbols, shadowed)
        != "contextlib.contextmanager"
    ):
        return False
    return _db_python_context_name_stable(name, nodes)


_SQLITE_DRIVERS = frozenset({"sqlite", "sqlite_memory", "sqlite_uncertain"})


def _db_python_escaped_receivers(value, connections, drivers=_SQLITE_DRIVERS):
    """Find driver receiver, bound-method or cursor escapes in finite containers."""
    pending, escaped = [value], set()
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.Tuple, ast.List, ast.Set, ast.Dict, ast.Starred)):
            pending.extend(ast.iter_child_nodes(node))
            continue
        match node:
            case ast.Call(ast.Attribute(owner, "cursor")) | ast.Attribute(owner):
                node = owner
        if isinstance(node, ast.Name) and connections.get(node.id) in drivers:
            escaped.add(node.id)
    return escaped


def _db_python_control_flow_branches(node):
    """Group uncertain control-flow paths so their binding facts stay isolated."""
    if isinstance(node, (ast.If, ast.While)):
        return [[node.test], node.body, node.orelse]
    if isinstance(node, (ast.For, ast.AsyncFor)):
        return [[node.iter], node.body, node.orelse]
    if isinstance(node, (ast.Try, getattr(ast, "TryStar", ast.Try))):
        branches = [node.body]
        branches.extend(
            ([handler.type] if handler.type else []) + handler.body
            for handler in node.handlers
        )
        if node.orelse:
            branches.append(node.orelse)
        if node.finalbody:
            branches.append(node.finalbody)
        return branches
    if isinstance(node, ast.Match):
        branches = [[node.subject]]
        branches.extend(
            ([case.guard] if case.guard else []) + case.body for case in node.cases
        )
        return branches
    return None


def _db_python_invalidate_names(names, engines, connections, sql_bindings):
    """Forget tracked facts whenever a lexical name is rebound or shadowed."""
    names = set(names)
    owners = {f"psycopg_cursor:{name}" for name in names}
    names.update(n for n, driver in connections.items() if driver in owners)
    scoped_key = ("sqlite_receiver_schemas",)
    schemas = dict(sql_bindings.get(scoped_key, {}))
    escaped_key = ("sqlite_escaped_receivers",)
    escaped = set(sql_bindings.get(escaped_key, set()))
    for name in names:
        engines.pop(name, None)
        connections.pop(name, None)
        sql_bindings.pop(name, None)
        if name in sql_bindings.get(("sqlite_conditional_ddl",), {}):
            sql_bindings.pop(("sqlite_conditional_ddl",))
        schemas.pop(name, None)
        escaped.discard(name)
    if scoped_key in sql_bindings:
        sql_bindings[scoped_key] = schemas
    if escaped_key in sql_bindings:
        sql_bindings[escaped_key] = escaped


def _db_python_forget_escaped_schema(names, sql_bindings):
    """Forwarding cannot rebind the local receiver, but its schema may mutate."""
    sql_bindings.pop(("sqlite_conditional_ddl",), None)
    schemas = dict(sql_bindings.get(("sqlite_receiver_schemas",), {}))
    escaped = set(sql_bindings.get(("sqlite_escaped_receivers",), set()))
    for name in names:
        schemas.pop(name, None)
        escaped.add(name)
    sql_bindings[("sqlite_receiver_schemas",)] = schemas
    sql_bindings[("sqlite_escaped_receivers",)] = escaped


def _db_python_invalidate_nested_bindings(node, engines, connections, sql_bindings):
    """Invalidate every same-scope write before evaluating uncertain control flow."""
    if not (engines or connections or sql_bindings):
        return
    names, wildcard = _db_python_write_names(node)
    if wildcard:
        names.update(engines)
        names.update(connections)
        names.update(sql_bindings)
    _db_python_invalidate_names(names, engines, connections, sql_bindings)


def _db_python_write_names(node):
    """Collect same-scope writes while skipping nested execution scopes."""
    collector = _DBPythonWriteCollector()
    collector.visit(node)
    return collector.names, collector.wildcard


class _DBPythonWriteCollector(ast.NodeVisitor):
    """Visit binding writes without treating nested scopes as current locals."""

    def __init__(self):
        self.names = set()
        self.wildcard = False

    def visit_Name(self, node):
        """Record names written or deleted in this lexical scope."""
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.names.add(node.id)

    def visit_Import(self, node):
        """Record local names introduced by a plain import statement."""
        self.names.update(_db_python_import_names(node))

    def visit_ImportFrom(self, node):
        """Record imported names and whether a wildcard obscures bindings."""
        self.names.update(_db_python_import_names(node))
        self.wildcard |= any(alias.name == "*" for alias in node.names)

    def visit_FunctionDef(self, node):
        """Inspect the function name and expressions evaluated in its outer scope."""
        self.names.add(node.name)
        expressions = node.decorator_list + node.args.defaults
        expressions.extend(value for value in node.args.kw_defaults if value)
        args = node.args
        fixed = args.posonlyargs + args.args + args.kwonlyargs
        for arg in (*fixed, args.vararg, args.kwarg):
            if arg and arg.annotation:
                expressions.append(arg.annotation)
        if node.returns:
            expressions.append(node.returns)
        for expression in expressions:
            self.visit(expression)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        """Inspect the class name, decorators, bases and keywords."""
        self.names.add(node.name)
        for expr in (*node.decorator_list, *node.bases, *node.keywords):
            self.visit(expr)

    def visit_Lambda(self, node):
        """Inspect only lambda defaults evaluated in the surrounding scope."""
        expressions = node.args.defaults + node.args.kw_defaults
        for expression in expressions:
            if expression:
                self.visit(expression)

    def visit_ListComp(self, node):
        """Comprehension targets bind inside their own scope."""
        for generator in node.generators:
            self.visit(generator.iter)
            for condition in generator.ifs:
                self.visit(condition)
        expressions = (
            (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
        )
        for expression in expressions:
            self.visit(expression)

    visit_SetComp = visit_DictComp = visit_GeneratorExp = visit_ListComp

    def visit_ExceptHandler(self, node):
        """Record exception and pattern targets."""
        if node.name:
            self.names.add(node.name)
        self.generic_visit(node)

    visit_MatchAs = visit_MatchStar = visit_ExceptHandler

    def visit_MatchMapping(self, node):
        if node.rest:
            self.names.add(node.rest)
        self.generic_visit(node)


def _db_python_argument_names(arguments):
    """Collect all parameter names that shadow module-level connection facts."""
    fixed = arguments.posonlyargs + arguments.args + arguments.kwonlyargs
    return {a.arg for a in (*fixed, arguments.vararg, arguments.kwarg) if a}


def _db_python_import_names(node):
    """Return names introduced by an import for conservative symbol shadowing."""
    if isinstance(node, ast.Import):
        return {alias.asname or alias.name.split(".")[0] for alias in node.names}
    if isinstance(node, ast.ImportFrom):
        return {alias.asname or alias.name for alias in node.names if alias.name != "*"}
    return set()


def _db_python_plain_cm_arg(value):
    return (
        isinstance(value, ast.Name)
        or isinstance(value, ast.Constant)
        and isinstance(value.value, str)
        or isinstance(value, ast.Attribute)
        and getattr(value, "_db_proven_plain_field", False)
    )


def _db_python_with_bindings(
    statement, symbols, shadowed, *, items=None, connections=None
):
    """Map simple with targets to drivers proven by their context expressions."""
    bindings = {}
    for item in statement.items if items is None else items:
        target, expr = item.optional_vars, item.context_expr
        if (
            _db_python_call(expr, "contextlib.closing", symbols, shadowed)
            and len(expr.args) == 1
            and not expr.keywords
            and not isinstance(expr.args[0], ast.Starred)
        ):
            expr = expr.args[0]
        driver = None
        if isinstance(statement, ast.With) and isinstance(target, ast.Name):
            if _db_python_sqlite_connect(expr, symbols, shadowed):
                driver = (
                    "sqlite_memory" if _db_python_private_memory(expr) else "sqlite"
                )
            elif (
                isinstance(expr, ast.Call)
                and isinstance(expr.func, ast.Name)
                and isinstance(symbols.get(expr.func.id), str)
                and symbols[expr.func.id].startswith("__sqlite_contextmanager__:")
                and expr.func.id not in shadowed
                and int(symbols[expr.func.id].split(":")[1]) < expr.lineno
                and all(_db_python_plain_cm_arg(arg) for arg in expr.args)
                and all(
                    kw.arg is not None and _db_python_plain_cm_arg(kw.value)
                    for kw in expr.keywords
                )
            ):
                kind = _db_python_context_path_kind(expr, symbols[expr.func.id])
                driver = {
                    "memory": "sqlite_memory",
                    "unknown": "sqlite_uncertain",
                }.get(kind, "sqlite")
            else:
                driver = _db_python_pg_driver(
                    expr, symbols, shadowed, connections or {}
                )
        for name in _db_python_target_names(target):
            bindings[name] = driver
    return bindings


def _db_python_target_names(target):
    """Return local names assigned by a with optional target."""
    if target is None:
        return set()
    return {
        node.id
        for node in ast.walk(target)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    }


def _db_python_register_assignment(
    statement, name, symbols, shadowed, engines, connections
):
    engines.pop(name, None)
    connections.pop(name, None)
    if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
        return
    if not isinstance(value := statement.value, ast.Call):
        return
    if _db_python_call(value, "sqlalchemy.create_engine", symbols, shadowed):
        engines[name] = "sqlalchemy"
    elif _db_python_sqlite_connect(value, symbols, shadowed):
        connections[name] = (
            "sqlite_memory" if _db_python_private_memory(value) else "sqlite"
        )
    elif _db_python_connection_call(value, "connect", engines):
        connections[name] = "sqlalchemy"
    elif driver := _db_python_pg_driver(value, symbols, shadowed, connections):
        if not isinstance(statement, ast.Assign) or len(statement.targets) == 1:
            connections[name] = driver


def _db_python_pg_driver(value, symbols, shadowed, connections):
    """Require an unmodified native constructor and no injected cursor factories."""
    if not isinstance(value, ast.Call):
        return None
    qualified = _db_python_resolve(value.func, symbols, shadowed)
    if qualified in {"psycopg.connect", "psycopg2.connect"}:
        unsafe = {None, "connection_factory", "cursor_factory", "factory"}
        if (
            len(value.args) <= 1
            and not any(isinstance(a, ast.Starred) for a in value.args)
            and not any(k.arg in unsafe for k in value.keywords)
        ):
            return qualified.split(".")[0]
    if _db_python_connection_call(value, "cursor", connections):
        driver = connections[value.func.value.id]
        if driver in {"psycopg", "psycopg2"} and not value.args and not value.keywords:
            return "psycopg_cursor:" + value.func.value.id
    return None


def _db_python_connection_call(value, method, known):
    return (
        isinstance(value.func, ast.Attribute)
        and value.func.attr == method
        and isinstance(value.func.value, ast.Name)
        and value.func.value.id in known
    )


def _db_assignment_targets(statement):
    if isinstance(statement, ast.Assign):
        targets = statement.targets
    elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
        targets = [statement.target]
    else:
        return []
    return sorted(
        {name for target in targets for name in _db_python_target_names(target)}
    )


def _db_python_plain_path_fields(cls, init, path_name):
    fields = set()
    for statement in init.body:
        if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
            continue
        target, value = statement.targets[0], statement.value
        if (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Name)
            and target.value.id == "self"
            and isinstance(value, ast.Call)
            and isinstance(value.func, ast.Name)
            and value.func.id == path_name
            and len(value.args) == 1
            and isinstance(value.args[0], ast.Name)
            and not value.keywords
        ):
            fields.add(target.attr)
    for field in tuple(fields):
        if any(
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and n.name == field
            or isinstance(n, (ast.Assign, ast.AnnAssign))
            and any(
                isinstance(t, ast.Name) and t.id == field
                for t in (n.targets if isinstance(n, ast.Assign) else [n.target])
            )
            for n in cls.body
        ):
            fields.remove(field)
            continue
        stores = [
            n
            for n in ast.walk(cls)
            if isinstance(n, ast.Attribute)
            and isinstance(n.value, ast.Name)
            and n.value.id == "self"
            and n.attr == field
            and isinstance(n.ctx, (ast.Store, ast.Del))
        ]
        if len(stores) != 1:
            fields.remove(field)
    return fields


def _db_python_class_witnesses(rows, provider, class_name, import_module):
    """Accept direct captured constructors with effect-free argument expressions."""
    witnesses = []
    for module, path, tree in rows:
        digest = getattr(tree, "_db_source_sha256", None)
        if not isinstance(digest, str):
            continue
        aliases = {class_name} if module == provider else set()
        for node in tree.body:
            if (
                isinstance(node, ast.ImportFrom)
                and import_module(module, node) == provider
            ):
                aliases.update(
                    a.asname or a.name for a in node.names if a.name == class_name
                )
        if not aliases:
            continue
        nodes = _db_module_nodes(tree)
        if any(
            isinstance(n, ast.Name)
            and n.id in aliases
            and isinstance(n.ctx, (ast.Store, ast.Del))
            or isinstance(n, ast.arg)
            and n.arg in aliases
            for n in nodes
        ):
            continue
        parents = {
            child: parent for parent in nodes for child in ast.iter_child_nodes(parent)
        }
        for call in nodes:
            if _db_python_class_witness_accepted(call, aliases, parents, tree):
                witnesses.append({"path": path, "sha256": digest, "call": call})
    return witnesses


def _db_python_class_witness_accepted(call, aliases, parents, tree):
    if not (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and call.func.id in aliases
    ) or any(k.arg is None for k in call.keywords):
        return False
    scope = parents.get(call)
    while scope is not None and not isinstance(
        scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)
    ):
        scope = parents.get(scope)
    return all(
        _db_python_constructor_arg_safe(a, scope, tree) for a in call.args
    ) and all(
        _db_python_constructor_arg_safe(k.value, scope, tree) for k in call.keywords
    )


def _db_python_constructor_arg_safe(value, scope, tree):
    if isinstance(value, ast.Constant):
        return True
    if not (
        isinstance(value, ast.Attribute)
        and isinstance(value.value, ast.Name)
        and isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        return False
    namespace = value.value.id
    assignments = [
        n
        for n in ast.walk(scope)
        if isinstance(n, ast.Assign)
        and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Name)
        and n.targets[0].id == namespace
    ]
    if len(assignments) != 1:
        return False
    parsed = assignments[0].value
    if not (
        isinstance(parsed, ast.Call)
        and isinstance(parsed.func, ast.Attribute)
        and parsed.func.attr == "parse_args"
        and isinstance(parsed.func.value, ast.Name)
        and not parsed.args
        and not parsed.keywords
    ):
        return False
    parser = parsed.func.value.id
    definitions = [
        n
        for n in ast.walk(scope)
        if isinstance(n, ast.Assign)
        and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Name)
        and n.targets[0].id == parser
    ]
    if len(definitions) != 1:
        return False
    constructor = definitions[0].value
    if not (
        isinstance(constructor, ast.Call)
        and isinstance(constructor.func, ast.Attribute)
        and constructor.func.attr == "ArgumentParser"
        and isinstance(constructor.func.value, ast.Name)
    ):
        return False
    argparse_alias = constructor.func.value.id
    if (
        sum(
            isinstance(n, ast.Import)
            and any(
                a.name == "argparse" and (a.asname or a.name) == argparse_alias
                for a in n.names
            )
            for n in tree.body
        )
        != 1
    ):
        return False
    if not _db_python_argparse_proven(
        scope, tree, namespace, parser, argparse_alias, value
    ):
        return False
    return _db_python_argparse_option(
        scope, parser, value, definitions[0].lineno, assignments[0].lineno
    )


def _db_python_argparse_option(scope, parser, value, parser_line, parse_line):
    for n in ast.walk(scope):
        if not (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and isinstance(n.func.value, ast.Name)
            and n.func.value.id == parser
            and n.func.attr == "add_argument"
            and n.args
        ):
            continue
        flag = n.args[0]
        if (
            isinstance(flag, ast.Constant)
            and isinstance(flag.value, str)
            and flag.value.lstrip("-").replace("-", "_") == value.attr
            and parser_line < n.lineno < parse_line < value.lineno
        ):
            keywords = {k.arg: k.value for k in n.keywords}
            if len(keywords) != len(n.keywords) or "action" in keywords:
                return False
            if "dest" in keywords and not (
                isinstance(keywords["dest"], ast.Constant)
                and keywords["dest"].value == value.attr
            ):
                return False
            if "default" in keywords and not _db_python_safe_path_default(
                keywords["default"]
            ):
                return False
            return any(
                k.arg == "type"
                and isinstance(k.value, ast.Name)
                and k.value.id == "Path"
                for k in n.keywords
            )
    return False


def _db_python_argparse_proven(scope, tree, namespace, parser, argparse_alias, value):
    """Reject rebound/escaped argparse bindings and namespace field writes."""
    nodes = tuple(ast.walk(scope))
    parents = {
        child: parent for parent in nodes for child in ast.iter_child_nodes(parent)
    }
    return (
        _db_python_argparse_origin_safe(tree, argparse_alias)
        and _db_python_argparse_locals_safe(nodes, namespace, parser)
        and _db_python_argparse_uses_safe(nodes, parents, namespace, parser)
    )


def _db_python_argparse_origin_safe(tree, argparse_alias):
    if (
        sum(
            isinstance(n, ast.ImportFrom)
            and n.module == "pathlib"
            and any(
                a.name == "Path" and (a.asname or a.name) == "Path" for a in n.names
            )
            for n in tree.body
        )
        != 1
    ):
        return False
    for n in ast.walk(tree):
        if (
            isinstance(n, ast.Name)
            and n.id in {"Path", argparse_alias}
            and isinstance(n.ctx, (ast.Store, ast.Del))
            or isinstance(n, ast.arg)
            and n.arg in {"Path", argparse_alias}
            or isinstance(n, (ast.FunctionDef, ast.ClassDef))
            and n.name in {"Path", argparse_alias}
        ):
            return False
    return True


def _db_python_argparse_locals_safe(nodes, namespace, parser):
    for name in (namespace, parser):
        if (
            sum(
                isinstance(n, ast.Name)
                and n.id == name
                and isinstance(n.ctx, ast.Store)
                for n in nodes
            )
            != 1
        ):
            return False
        if any(isinstance(n, ast.arg) and n.arg == name for n in nodes):
            return False
    return True


def _db_python_argparse_uses_safe(nodes, parents, namespace, parser):
    for n in nodes:
        if (
            not isinstance(n, ast.Name)
            or not isinstance(n.ctx, ast.Load)
            or n.id not in {namespace, parser}
        ):
            continue
        parent = parents.get(n)
        if (
            not isinstance(parent, ast.Attribute)
            or parent.value is not n
            or not isinstance(parent.ctx, ast.Load)
        ):
            return False
        if n.id == namespace and parent.attr == "__dict__":
            return False
        if n.id == parser:
            call = parents.get(parent)
            if parent.attr not in {"add_argument", "parse_args", "error"} or not (
                isinstance(call, ast.Call) and call.func is parent
            ):
                return False
    return True


def _db_python_safe_path_default(value):
    if isinstance(value, ast.Constant):
        return isinstance(value.value, str) or value.value is None
    if isinstance(value, ast.Name):
        return value.id == "__file__"
    if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div):
        return _db_python_safe_path_default(
            value.left
        ) and _db_python_safe_path_default(value.right)
    if isinstance(value, ast.Attribute) and value.attr == "parent":
        return _db_python_safe_path_default(value.value)
    if isinstance(value, ast.Call) and not value.keywords:
        if (
            isinstance(value.func, ast.Name)
            and value.func.id == "Path"
            and len(value.args) == 1
        ):
            return _db_python_safe_path_default(value.args[0])
        if (
            isinstance(value.func, ast.Attribute)
            and value.func.attr == "resolve"
            and not value.args
        ):
            return _db_python_safe_path_default(value.func.value)
    return False


def _db_python_constructor_called_methods(init, call):
    params = init.args.posonlyargs + init.args.args
    defaults = (
        {
            p.arg: d.value
            for p, d in zip(params[-len(init.args.defaults) :], init.args.defaults)
            if isinstance(d, ast.Constant)
        }
        if init.args.defaults
        else {}
    )
    for index, value in enumerate(call.args, 1):
        if index < len(params):
            defaults[params[index].arg] = (
                value.value if isinstance(value, ast.Constant) else None
            )
    for keyword in call.keywords:
        defaults[keyword.arg] = (
            keyword.value.value if isinstance(keyword.value, ast.Constant) else None
        )
    called, pending = set(), list(init.body)
    while pending:
        node = pending.pop()
        if isinstance(node, ast.If):
            if isinstance(node.test, ast.Name) and defaults.get(node.test.id) is True:
                pending.extend(node.body)
            elif (
                isinstance(node.test, ast.Name) and defaults.get(node.test.id) is False
            ):
                pending.extend(node.orelse)
        elif (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Attribute)
            and isinstance(node.value.func.value, ast.Name)
            and node.value.func.value.id == "self"
            and not node.value.args
            and not node.value.keywords
        ):
            called.add(node.value.func.attr)
    return called


def _db_fast_parents(nodes):
    if (
        ast.iter_child_nodes is not _ORIG_ITER_CHILD_NODES
        or ast.iter_fields is not _ORIG_ITER_FIELDS
    ):
        return {
            child: parent for parent in nodes for child in ast.iter_child_nodes(parent)
        }
    parents = {}
    ast_cls, list_cls = ast.AST, list
    for parent in nodes:
        pt = type(parent)
        ndict = parent.__dict__
        if pt.__module__ != "ast" or "_fields" in ndict:
            for child in ast.iter_child_nodes(parent):
                parents[child] = parent
            continue
        for field in pt._fields:
            val = ndict.get(field)
            if isinstance(val, list_cls):
                for item in val:
                    if isinstance(item, ast_cls):
                        parents[item] = parent
            elif isinstance(val, ast_cls):
                parents[val] = parent
    return parents


def _db_python_context_export_stable(trees, provider, name, import_module):
    """Reject reflection, possible module mutation, and imported function escapes."""
    for module, tree in trees:
        meta = _db_tree_meta(tree)
        imported = _db_python_export_aliases(
            meta[2], module, provider, name, import_module
        )
        if imported is None:
            return False
        aliases, modules = imported
        if meta[4] or name in meta[5]:
            return False
        if not aliases and not modules:
            continue
        nodes = _db_module_nodes(tree)
        parents = _db_fast_parents(nodes)
        scopes = {}
        if any(
            _db_python_export_scoped_node_unsafe(
                node, aliases, modules, name, parents, scopes
            )
            for node in nodes
        ):
            return False
    return True


def _db_python_export_scoped_node_unsafe(node, aliases, modules, name, parents, scopes):
    if not _db_python_export_node_unsafe(node, aliases, modules, name, parents):
        return False
    visible = _db_python_export_visible_names(node, aliases | modules, parents, scopes)
    return _db_python_export_node_unsafe(
        node, aliases & visible, modules & visible, name, parents
    )


def _db_python_export_visible_names(node, names, parents, scopes):
    """Resolve function locals without applying them to defaults or decorators."""
    if not names:
        return set()
    visible, unresolved = set(names), set(names)
    child = node
    while unresolved and (parent := parents.get(child)) is not None:
        if isinstance(parent, ast.ClassDef):
            # Class namespaces and their global directives are not function locals.
            break
        if (
            isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef))
            and child in parent.body
        ):
            if parent not in scopes:
                scopes[parent] = _db_python_export_scope_bindings(parent)
            local, global_names = scopes[parent]
            visible.difference_update(unresolved & local)
            unresolved.difference_update(local | global_names)
        child = parent
    return visible


def _db_python_export_scope_bindings(function):
    body = ast.Module(body=function.body, type_ignores=[])
    written, _ = _db_python_write_names(body)
    local = written | _db_python_argument_names(function.args)
    globals_, nonlocals, imports = set(), set(), set()
    for node in _db_python_export_scope_nodes(body):
        if isinstance(node, ast.Global):
            globals_.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            nonlocals.update(node.names)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            imports.update(_db_python_import_names(node))
    # Imported provider aliases still need escape checks in their local scope.
    return local - globals_ - nonlocals - imports, globals_ | imports


def _db_python_export_scope_nodes(node):
    yield node
    for child in ast.iter_child_nodes(node):
        if not isinstance(
            child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            yield from _db_python_export_scope_nodes(child)


def _db_python_export_aliases(nodes, module, provider, name, import_module):
    aliases = {name} if module == provider else set()
    modules = set()
    for node in nodes:
        if isinstance(node, ast.ImportFrom):
            if import_module(module, node) == provider:
                aliases.update(a.asname or a.name for a in node.names if a.name == name)
            for alias in node.names:
                if import_module(module, node) + "." + alias.name == provider:
                    modules.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            if not _db_python_export_module_aliases(node, provider, modules):
                return None
    return aliases, modules


def _db_python_export_module_aliases(node, provider, modules):
    for alias in node.names:
        if alias.name == provider:
            if not alias.asname:
                return False
            modules.add(alias.asname)
    return True


def _db_python_export_node_unsafe(node, aliases, modules, name, parents):
    if _db_python_export_call_unsafe(node, aliases, modules):
        return True
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
        if isinstance(node.value, ast.Attribute) and node.value.attr in {
            "__dict__",
            "modules",
        }:
            return True
    if _db_python_export_attribute_unsafe(node, aliases, name):
        return True
    return _db_python_export_reference_unsafe(node, aliases, modules, name, parents)


def _db_python_export_call_unsafe(node, aliases, modules):
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
        return False
    if node.func.id in {
        "exec",
        "eval",
        "globals",
        "locals",
        "vars",
        "__import__",
        "setattr",
        "delattr",
    }:
        return True
    return bool(
        node.func.id == "getattr"
        and node.args
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id in aliases | modules
    )


def _db_python_export_attribute_unsafe(node, aliases, name):
    if not isinstance(node, ast.Attribute):
        return False
    if node.attr in {
        name,
        "connect",
        "Row",
        "Path",
        "contextmanager",
        "ArgumentParser",
        "parse_args",
        "add_argument",
    } and isinstance(node.ctx, (ast.Store, ast.Del)):
        return True
    return (
        isinstance(node.ctx, (ast.Store, ast.Del))
        and isinstance(node.value, ast.Name)
        and node.value.id in aliases
    )


def _db_python_export_reference_unsafe(node, aliases, modules, name, parents):
    if not isinstance(node, ast.Name) or not isinstance(node.ctx, ast.Load):
        return False
    parent = parents.get(node)
    if node.id in aliases:
        if not isinstance(parent, ast.Call) or parent.func is not node:
            return True
    if node.id in modules:
        outer = parents.get(parent)
        if not (
            isinstance(parent, ast.Attribute)
            and parent.value is node
            and parent.attr == name
            and isinstance(outer, ast.Call)
            and outer.func is parent
        ):
            return True
    return False


def _db_python_export_identity_functions():
    return (
        _db_python_export_identity_functions,
        _db_tree_meta,
        _db_scan_attr_meta,
        _db_scan_call_or_sub,
        _db_fast_parents,
        _db_collect_call_functions,
        _db_clear_callee_contexts,
        _db_python_export_scoped_node_unsafe,
        _db_python_export_visible_names,
        _db_python_export_scope_bindings,
        _db_python_export_scope_nodes,
        _db_python_export_aliases,
        _db_python_export_module_aliases,
        _db_python_export_node_unsafe,
        _db_python_export_call_unsafe,
        _db_python_export_attribute_unsafe,
        _db_python_export_reference_unsafe,
    )


# SQLite AST traversal uses a caller-supplied SQL execution callback.


def _db_python_witnessed_field_contexts_impl(
    unique,
    import_module,
    plain_fields,
    export_stable,
    witnesses,
    called_methods,
    mutated,
):
    """Attach bounded, source-bound constructor contexts for plain instance fields."""
    rows = [(module, *row[:2]) for module, row in unique.items()]
    for _, _, tree in rows:
        if _db_is_clean_tree(tree):
            continue
        for node in _db_module_nodes(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                node.__dict__.pop("_db_field_contexts", None)
    for module, path, tree in rows:
        digest = getattr(tree, "_db_source_sha256", None)
        if not isinstance(digest, str):
            continue
        witness_classes = [
            cls for cls in tree.body if _db_python_witness_initializer(cls)
        ]
        if not witness_classes:
            continue
        path_name = _db_python_path_import(tree)
        if not path_name:
            continue
        for cls in witness_classes:
            _db_python_witnessed_class(
                cls,
                path_name,
                rows,
                module,
                path,
                digest,
                import_module,
                plain_fields,
                export_stable,
                witnesses,
                called_methods,
                mutated,
                owner_tree=tree,
            )


def _db_python_witnessed_class(
    cls,
    path_name,
    rows,
    module,
    path,
    digest,
    import_module,
    plain_fields,
    export_stable,
    witnesses,
    called_methods,
    mutated,
    owner_tree=None,
):
    init = _db_python_witness_initializer(cls)
    if not init:
        return
    fields = plain_fields(cls, init, path_name)
    if not fields:
        return
    trees = [(m, t) for m, _, t in rows]
    if not export_stable(trees, module, cls.name, import_module):
        return
    for witness in witnesses(rows, module, cls.name, import_module):
        _db_python_record_witness(
            cls,
            init,
            fields,
            path,
            digest,
            witness,
            called_methods,
            mutated,
            owner_tree,
        )


def _db_python_record_witness(
    cls, init, fields, path, digest, witness, called_methods, mutated, owner_tree=None
):
    called = called_methods(init, witness["call"])
    for method in cls.body:
        if (
            not isinstance(method, ast.FunctionDef)
            or method.name not in called
            or method.decorator_list
            or mutated(method, fields)
        ):
            continue
        context = {
            "class_path": path,
            "class_sha256": digest,
            "class": cls.name,
            "method": method.name,
            "callsite_path": witness["path"],
            "callsite_sha256": witness["sha256"],
            "callsite_line": witness["call"].lineno,
            "plain_fields": sorted(fields),
        }
        method.__dict__.setdefault("_db_field_contexts", []).append(context)
        _db_mark_field_context(path, owner_tree)


def _db_python_path_import(tree):
    names = [
        a.asname or a.name
        for n in tree.body
        if isinstance(n, ast.ImportFrom) and n.module == "pathlib"
        for a in n.names
        if a.name == "Path"
    ]
    if len(names) != 1:
        return None
    name = names[0]
    if any(
        isinstance(n, ast.Name)
        and n.id == name
        and isinstance(n.ctx, (ast.Store, ast.Del))
        or isinstance(n, ast.arg)
        and n.arg == name
        for n in _db_module_nodes(tree)
    ):
        return None
    return name


def _db_python_witness_initializer(cls):
    if (
        not isinstance(cls, ast.ClassDef)
        or cls.bases
        or cls.keywords
        or cls.decorator_list
    ):
        return None
    if any(
        isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and n.name in {"__new__", "__getattribute__", "__getattr__", "__setattr__"}
        for n in cls.body
    ):
        return None
    constructors = [
        n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "__init__"
    ]
    if len(constructors) != 1:
        return None
    init = constructors[0]
    if any(
        isinstance(n, ast.Call)
        and any(isinstance(a, ast.Name) and a.id == "self" for a in n.args)
        or isinstance(n, ast.Attribute)
        and isinstance(n.value, ast.Name)
        and n.value.id == "self"
        and n.attr == "__dict__"
        for n in ast.walk(init)
    ):
        return None
    return init


def _db_witness_identity_functions():
    return (
        _db_python_witnessed_field_contexts_impl,
        _db_python_witnessed_class,
        _db_python_record_witness,
        _db_python_path_import,
        _db_python_witness_initializer,
    )


def _db_python_import_before_call(import_node, call, parents):
    """Require an earlier import in the same lexical suite or module suite."""
    child = call
    while child in parents:
        parent = parents[child]
        for _, value in ast.iter_fields(parent):
            if isinstance(value, list) and child in value and import_node in value:
                return value.index(import_node) < value.index(child)
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            module = parents.get(parent)
            while module is not None and not isinstance(module, ast.Module):
                module = parents.get(module)
            return bool(
                module is not None
                and import_node in module.body
                and import_node.lineno < parent.lineno
            )
        child = parent
    return False


def _db_python_self_or_field_mutated(method, fields):
    return any(
        isinstance(n, ast.Name)
        and n.id == "self"
        and isinstance(n.ctx, (ast.Store, ast.Del))
        or isinstance(n, ast.Attribute)
        and isinstance(n.value, ast.Name)
        and n.value.id == "self"
        and n.attr in fields | {"__class__"}
        and isinstance(n.ctx, (ast.Store, ast.Del))
        or isinstance(n, ast.Call)
        and any(isinstance(a, ast.Name) and a.id == "self" for a in n.args)
        or isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and isinstance(n.func.value, ast.Name)
        and n.func.value.id == "self"
        or isinstance(n, ast.Attribute)
        and isinstance(n.value, ast.Name)
        and n.value.id == "self"
        and n.attr == "__dict__"
        for n in ast.walk(method)
    )


def _db_python_http_stdlib_digest():
    """Validate the current stdlib handler/server association and bind its bytes."""
    import inspect
    import socketserver
    import textwrap

    try:
        setup = inspect.getsource(socketserver.BaseRequestHandler.__init__)
        finish = inspect.getsource(socketserver.BaseServer.finish_request)
        first = ast.parse(textwrap.dedent(setup)).body[0]
        second = ast.parse(textwrap.dedent(finish)).body[0]
    except (OSError, TypeError, SyntaxError, IndexError):
        return None
    assigned = any(
        isinstance(n, ast.Assign)
        and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Attribute)
        and isinstance(n.targets[0].value, ast.Name)
        and n.targets[0].value.id == "self"
        and n.targets[0].attr == "server"
        and isinstance(n.value, ast.Name)
        and n.value.id == "server"
        for n in first.body
    )
    instantiated = any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and isinstance(n.func.value, ast.Name)
        and n.func.value.id == "self"
        and n.func.attr == "RequestHandlerClass"
        and len(n.args) == 3
        and isinstance(n.args[2], ast.Name)
        and n.args[2].id == "self"
        for n in ast.walk(second)
    )
    return (
        hashlib.sha256((setup + finish).encode()).hexdigest()
        if assigned and instantiated
        else None
    )


def _db_python_server_field_contexts(unique, import_module):
    """Bind plain forwarding fields along a captured stdlib HTTP construction."""
    stdlib = _db_python_http_stdlib_digest()
    if not stdlib:
        return
    classes = {}
    paths = {}
    for module, (path, tree, _, _) in unique.items():
        digest = getattr(tree, "_db_source_sha256", None)
        if not isinstance(digest, str):
            continue
        paths[path] = (module, tree)
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                classes[module, node.name] = (node, path, digest, tree)

    resolve = partial(_db_python_server_resolve, classes, import_module)

    for (store_module, _), (store_cls, store_path, store_hash, _) in classes.items():
        contexts = [
            c
            for m in store_cls.body
            if isinstance(m, ast.FunctionDef)
            for c in getattr(m, "_db_field_contexts", ())
        ]
        for seed in contexts:
            _db_python_server_seed(
                seed,
                paths,
                classes,
                unique,
                import_module,
                resolve,
                store_cls,
                store_path,
                store_hash,
                stdlib,
                _bind_source_call,
            )


def _db_python_server_seed(
    seed,
    paths,
    classes,
    unique,
    import_module,
    resolve,
    store_cls,
    store_path,
    store_hash,
    stdlib,
    _bind_source_call,
):
    if seed["callsite_path"] not in paths:
        return
    server_module, tree = paths[seed["callsite_path"]]
    parents = {
        child: parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }
    stores = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and n.lineno == seed["callsite_line"]
        and isinstance(n.func, ast.Name)
        and (resolved := resolve(server_module, n.func.id, n, tree))
        and resolved[0] is store_cls
    ]
    if len(stores) != 1:
        return
    store_call = stores[0]
    outer = parents.get(store_call)
    if not isinstance(outer, ast.Call) or not isinstance(outer.func, ast.Name):
        return
    server = resolve(server_module, outer.func.id, outer, tree)
    if not server:
        return
    server_cls, server_path, server_hash, _ = server
    server_init = _db_python_server_initializer(server_cls)
    if not server_init or server_cls.decorator_list or server_cls.keywords:
        return
    try:
        bindings = _bind_source_call(
            outer, server_init, receiver=ast.Name(id="self"), apply_defaults=False
        )
    except ValueError:
        return
    parameters = [k for k, v in bindings.items() if v is store_call]
    if len(parameters) != 1:
        return
    server_store = parameters[0]
    _db_python_server_context_from_init(
        unique,
        import_module,
        classes,
        resolve,
        server_module,
        tree,
        server_cls,
        server_init,
        server_store,
        (server_path, server_hash),
        (store_cls, store_path, store_hash),
        seed,
        stdlib,
    )


def _db_python_server_resolve(classes, import_module, module, name, at, tree):
    candidates = []
    if (module, name) in classes:
        candidates.append(classes[module, name])
    parents = {
        child: parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }
    for imp in ast.walk(tree):
        if not isinstance(imp, ast.ImportFrom):
            continue
        scope = parents.get(at)
        while scope is not None and not isinstance(
            scope, (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            scope = parents.get(scope)
        visible_local = bool(scope and imp in scope.body and imp.lineno < at.lineno)
        if not visible_local and not _db_python_import_before_call(imp, at, parents):
            continue
        provider = import_module(module, imp)
        for alias in imp.names:
            if (alias.asname or alias.name) == name and (
                provider,
                alias.name,
            ) in classes:
                candidates.append(classes[provider, alias.name])
    if any(
        isinstance(n, ast.Name)
        and n.id == name
        and isinstance(n.ctx, (ast.Store, ast.Del))
        or isinstance(n, ast.arg)
        and n.arg == name
        for n in ast.walk(tree)
    ):
        return None
    return candidates[0] if len(candidates) == 1 else None


def _db_python_server_initializer(cls):
    found = [
        n
        for n in cls.body
        if isinstance(n, ast.FunctionDef)
        and n.name == "__init__"
        and not n.decorator_list
    ]
    return found[0] if len(found) == 1 else None


def _db_python_server_forward(init, parameter):
    found = [
        n.targets[0].attr
        for n in init.body
        if isinstance(n, ast.Assign)
        and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Attribute)
        and isinstance(n.targets[0].value, ast.Name)
        and n.targets[0].value.id == "self"
        and isinstance(n.value, ast.Name)
        and n.value.id == parameter
    ]
    return found[0] if len(found) == 1 else None


def _db_python_server_plain(cls, field):
    if cls.decorator_list or cls.keywords:
        return False
    return not any(
        isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and (
            n.name
            in {"__new__", "__getattribute__", "__getattr__", "__setattr__", field}
        )
        or isinstance(n, (ast.Assign, ast.AnnAssign))
        and any(
            isinstance(t, ast.Name) and t.id == field
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target])
        )
        for n in cls.body
    )


def _db_python_server_context_from_init(
    unique,
    import_module,
    classes,
    resolve,
    module,
    tree,
    server_cls,
    server_init,
    server_store,
    server_source,
    store_source,
    seed,
    stdlib,
):
    handler = _db_python_server_handler(module, tree, server_cls, server_init, resolve)
    if handler is None:
        return
    handler_cls, handler_path, handler_hash = handler
    service_rows = _db_python_server_services(
        module,
        tree,
        server_cls,
        server_init,
        server_store,
        resolve,
        _bind_source_call,
    )
    if not service_rows:
        return
    chain_sources = _db_python_constructor_resource_closure(
        module,
        tree,
        server_cls,
        server_init,
        server_store,
        unique,
        resolve,
        import_module,
    )
    if chain_sources is None:
        return
    for service_field, service, store_field in service_rows:
        _db_python_handler_work_contexts(
            module,
            tree,
            handler_cls,
            handler_path,
            handler_hash,
            service_field,
            store_field,
            store_source,
            server_source,
            service,
            seed,
            stdlib,
            chain_sources,
            resolve,
            unique,
            import_module,
        )


def _db_python_server_handler(module, tree, server_cls, server_init, resolve):
    stdlib_imports = {
        a.name: a.asname or a.name
        for n in tree.body
        if isinstance(n, ast.ImportFrom) and n.module == "http.server"
        for a in n.names
    }
    if not (
        len(server_cls.bases) == 1
        and isinstance(server_cls.bases[0], ast.Name)
        and server_cls.bases[0].id == stdlib_imports.get("ThreadingHTTPServer")
    ):
        return
    if any(
        isinstance(n, ast.FunctionDef)
        and n.name in {"finish_request", "process_request", "get_request"}
        for n in server_cls.body
    ):
        return
    handlers = []
    for n in ast.walk(server_init):
        if (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "__init__"
            and isinstance(n.func.value, ast.Call)
            and isinstance(n.func.value.func, ast.Name)
            and n.func.value.func.id == "super"
        ):
            handlers.extend(a for a in n.args if isinstance(a, ast.Name))
    handler_classes = [resolve(module, h.id, h, tree) for h in handlers]
    handler_classes = [
        h
        for h in handler_classes
        if h
        and len(h[0].bases) == 1
        and isinstance(h[0].bases[0], ast.Name)
        and h[0].bases[0].id == stdlib_imports.get("BaseHTTPRequestHandler")
    ]
    if len(handler_classes) != 1:
        return
    handler_cls, handler_path, handler_hash, _ = handler_classes[0]
    if not _db_python_server_plain(handler_cls, "server") or any(
        isinstance(n, ast.FunctionDef) and n.name in {"__init__", "setup", "handle"}
        for n in handler_cls.body
    ):
        return
    return handler_cls, handler_path, handler_hash


def _db_python_server_services(
    module,
    tree,
    server_cls,
    server_init,
    server_store,
    resolve,
    _bind_source_call,
):
    service_rows = []
    for n in server_init.body:
        if not (
            isinstance(n, ast.Assign)
            and len(n.targets) == 1
            and isinstance(n.targets[0], ast.Attribute)
            and isinstance(n.targets[0].value, ast.Name)
            and n.targets[0].value.id == "self"
            and isinstance(n.value, ast.Call)
            and isinstance(n.value.func, ast.Name)
        ):
            continue
        service = resolve(module, n.value.func.id, n.value, tree)
        if not service or not _db_python_server_plain(server_cls, n.targets[0].attr):
            continue
        service_init = _db_python_server_initializer(service[0])
        if not service_init:
            continue
        try:
            bound = _bind_source_call(
                n.value,
                service_init,
                receiver=ast.Name(id="self"),
                apply_defaults=False,
            )
        except ValueError:
            continue
        formals = [
            k
            for k, v in bound.items()
            if isinstance(v, ast.Name) and v.id == server_store
        ]
        if len(formals) != 1:
            continue
        field = _db_python_server_forward(service_init, formals[0])
        if field and _db_python_server_plain(service[0], field):
            service_rows.append((n.targets[0].attr, service, field))
    return service_rows


def _db_python_constructor_resource_closure(
    module, tree, cls, init, parameter, unique, resolve, import_module
):
    pending = [(module, tree, cls, init, parameter)]
    visited, sources = set(), []
    while pending:
        if len(visited) >= 64:
            return None
        mod, current_tree, owner, constructor, resource = pending.pop()
        key = (mod, owner.name, resource)
        if key in visited:
            continue
        visited.add(key)
        digest = getattr(current_tree, "_db_source_sha256", None)
        path = unique[mod][0] if mod in unique else None
        if not path or not isinstance(digest, str):
            return None
        sources.append({"path": path, "sha256": digest, "class": owner.name})
        if not _db_python_resource_visit(
            mod,
            current_tree,
            owner,
            constructor,
            resource,
            unique,
            resolve,
            _bind_source_call,
            pending,
        ):
            return None
    return sources


def _db_python_resource_visit(
    mod,
    current_tree,
    owner,
    constructor,
    resource,
    unique,
    resolve,
    _bind_source_call,
    pending,
):
    parents = {
        child: parent
        for parent in ast.walk(constructor)
        for child in ast.iter_child_nodes(parent)
    }
    for n in ast.walk(constructor):
        if (
            isinstance(n, ast.Name)
            and n.id == resource
            and isinstance(n.ctx, (ast.Store, ast.Del))
        ):
            return False
        if isinstance(n, ast.Name) and n.id == resource and isinstance(n.ctx, ast.Load):
            if not _db_python_resource_load_safe(n, parents, owner):
                return False
        if (
            isinstance(n, ast.Attribute)
            and isinstance(n.value, ast.Name)
            and n.value.id == resource
            and isinstance(n.ctx, (ast.Store, ast.Del))
        ):
            return False
        if not (
            isinstance(n, ast.Call)
            and any(
                isinstance(a, ast.Name) and a.id == resource
                for a in list(n.args) + [k.value for k in n.keywords]
            )
        ):
            continue
        next_item = _db_python_resource_call(
            n,
            resource,
            mod,
            current_tree,
            unique,
            resolve,
            _bind_source_call,
        )
        if next_item is None:
            return False
        pending.append(next_item)
    return True


def _db_python_resource_load_safe(n, parents, owner):
    parent = parents.get(n)
    if isinstance(parent, ast.Tuple) and n in parent.elts:
        assignment = parents.get(parent)
        if (
            isinstance(assignment, ast.Assign)
            and assignment.value is parent
            and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Tuple)
            and len(assignment.targets[0].elts) == len(parent.elts)
        ):
            target = assignment.targets[0].elts[parent.elts.index(n)]
            if (
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id == "self"
                and not any(
                    isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and m.name == target.attr
                    or isinstance(m, (ast.Assign, ast.AnnAssign))
                    and any(
                        isinstance(t, ast.Name) and t.id == target.attr
                        for t in (
                            m.targets if isinstance(m, ast.Assign) else [m.target]
                        )
                    )
                    for m in owner.body
                )
            ):
                return True
    forwarded = (
        isinstance(parent, ast.Assign)
        and parent.value is n
        and len(parent.targets) == 1
        and isinstance(parent.targets[0], ast.Attribute)
        and isinstance(parent.targets[0].value, ast.Name)
        and parent.targets[0].value.id == "self"
    )
    argument = (
        isinstance(parent, ast.Call)
        and n in parent.args
        or (
            isinstance(parent, ast.keyword)
            and parent.arg is not None
            and parent.value is n
        )
    )
    if forwarded and any(
        isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))
        and m.name == parent.targets[0].attr
        or isinstance(m, (ast.Assign, ast.AnnAssign))
        and any(
            isinstance(t, ast.Name) and t.id == parent.targets[0].attr
            for t in (m.targets if isinstance(m, ast.Assign) else [m.target])
        )
        for m in owner.body
    ):
        return False
    if not forwarded and not argument:
        return False
    return True


def _db_python_resource_call(
    n, resource, mod, current_tree, unique, resolve, _bind_source_call
):
    if not isinstance(n.func, ast.Name):
        return None
    selected = resolve(mod, n.func.id, n, current_tree)
    if not selected:
        return None
    next_cls, _, _, next_tree = selected
    if next_cls.bases or next_cls.decorator_list or next_cls.keywords:
        return None
    if any(
        isinstance(m, ast.FunctionDef)
        and m.name in {"__new__", "__getattribute__", "__getattr__", "__setattr__"}
        for m in next_cls.body
    ):
        return None
    next_init = _db_python_server_initializer(next_cls)
    if not next_init:
        return None
    try:
        bound = _bind_source_call(
            n, next_init, receiver=ast.Name(id="self"), apply_defaults=False
        )
    except ValueError:
        return None
    formals = [
        k for k, v in bound.items() if isinstance(v, ast.Name) and v.id == resource
    ]
    if len(formals) != 1:
        return None
    next_module = next((m for m, row in unique.items() if row[1] is next_tree), None)
    if not next_module:
        return None
    return next_module, next_tree, next_cls, next_init, formals[0]


def _db_python_handler_reachable(handler_cls):
    methods = {
        m.name: m
        for m in handler_cls.body
        if isinstance(m, ast.FunctionDef) and not m.decorator_list
    }
    reachable, pending = set(), ["do_POST"]
    while pending and len(reachable) < 64:
        name = pending.pop()
        if name in reachable or name not in methods:
            continue
        reachable.add(name)
        for n in ast.walk(methods[name]):
            if (
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name)
                and n.func.value.id == "self"
            ):
                pending.append(n.func.attr)
    return methods, reachable


def _db_python_handler_work_contexts(
    module,
    tree,
    handler_cls,
    handler_path,
    handler_hash,
    service_field,
    store_field,
    store_source,
    server_source,
    service,
    seed,
    stdlib,
    chain_sources,
    resolve,
    unique,
    import_module,
):
    methods, reachable = _db_python_handler_reachable(handler_cls)
    store_cls, store_path, store_hash = store_source
    store_fields = set(seed["plain_fields"])
    for method_name in reachable:
        method = methods[method_name]
        aliases = []
        for n in ast.walk(method):
            if not (
                isinstance(n, ast.Assign)
                and len(n.targets) == 1
                and isinstance(n.targets[0], ast.Name)
            ):
                continue
            value = n.value
            if (
                isinstance(value, ast.Attribute)
                and value.attr == store_field
                and isinstance(value.value, ast.Attribute)
                and value.value.attr == service_field
                and isinstance(value.value.value, ast.Attribute)
                and value.value.value.attr == "server"
                and isinstance(value.value.value.value, ast.Name)
                and value.value.value.value.id == "self"
            ):
                aliases.append(n.targets[0].id)
        if len(aliases) != 1:
            continue
        alias = aliases[0]
        if (
            sum(
                isinstance(n, ast.Name)
                and n.id == alias
                and isinstance(n.ctx, ast.Store)
                for n in ast.walk(method)
            )
            != 1
        ):
            continue
        for call in ast.walk(method):
            if not (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Call)
                and isinstance(call.func.value.func, ast.Name)
            ):
                continue
            _db_python_handler_work_call(
                call,
                module,
                tree,
                method,
                alias,
                store_source,
                unique,
                resolve,
                import_module,
                store_fields,
                handler_path,
                handler_hash,
                chain_sources,
                server_source,
                service,
                stdlib,
            )


def _db_python_handler_barriers(target, work_field, store_fields, store_cls):
    barriers = [
        n.lineno
        for n in ast.walk(target)
        if isinstance(n, ast.Name)
        and n.id == "self"
        and isinstance(n.ctx, (ast.Store, ast.Del))
        or isinstance(n, ast.Attribute)
        and isinstance(n.value, ast.Name)
        and n.value.id == "self"
        and n.attr in {work_field, "__class__", "__dict__"}
        and (isinstance(n.ctx, (ast.Store, ast.Del)) or n.attr == "__dict__")
        or isinstance(n, ast.Call)
        and any(
            isinstance(a, ast.Name) and a.id == "self"
            for argument in list(n.args) + [k.value for k in n.keywords]
            if not (
                isinstance(argument, ast.Attribute)
                and argument.attr in store_fields
                and isinstance(argument.value, ast.Attribute)
                and argument.value.attr == work_field
                and isinstance(argument.value.value, ast.Name)
                and argument.value.value.id == "self"
            )
            for a in ast.walk(argument)
        )
        or isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and isinstance(n.func.value, ast.Name)
        and n.func.value.id == "self"
    ]
    target_parents = {
        child: parent
        for parent in ast.walk(target)
        for child in ast.iter_child_nodes(parent)
    }
    for field_ref in ast.walk(target):
        if not (
            isinstance(field_ref, ast.Attribute)
            and isinstance(field_ref.value, ast.Name)
            and field_ref.value.id == "self"
            and field_ref.attr == work_field
            and isinstance(field_ref.ctx, ast.Load)
        ):
            continue
        parent = target_parents.get(field_ref)
        if isinstance(parent, ast.Attribute) and parent.attr in store_fields:
            continue
        call_parent = target_parents.get(parent)
        if (
            isinstance(parent, ast.Attribute)
            and isinstance(call_parent, ast.Call)
            and call_parent.func is parent
        ):
            known = [
                n
                for n in store_cls.body
                if isinstance(n, ast.FunctionDef)
                and n.name == parent.attr
                and not n.decorator_list
            ]
            if len(known) == 1 and not _db_python_self_or_field_mutated(
                known[0], store_fields
            ):
                continue
        barriers.append(field_ref.lineno)
    return barriers


def _db_python_handler_work_call(
    call,
    module,
    tree,
    method,
    alias,
    store_source,
    unique,
    resolve,
    import_module,
    store_fields,
    handler_path,
    handler_hash,
    chain_sources,
    server_source,
    service,
    stdlib,
):
    store_cls, store_path, store_hash = store_source
    work_call = call.func.value
    prefix = _db_python_handler_prefix_safe(
        module,
        tree,
        method,
        alias,
        work_call,
        store_source,
        unique,
        resolve,
        import_module,
        store_fields,
    )
    if prefix is None:
        return
    work = resolve(module, work_call.func.id, work_call, tree)
    if not work:
        return
    work_cls, work_path, work_hash, work_tree = work
    if work_cls.bases or work_cls.decorator_list or work_cls.keywords:
        return
    work_init = _db_python_server_initializer(work_cls)
    if not work_init:
        return
    try:
        bound = _bind_source_call(
            work_call, work_init, receiver=ast.Name(id="self"), apply_defaults=False
        )
    except ValueError:
        return
    formals = [k for k, v in bound.items() if isinstance(v, ast.Name) and v.id == alias]
    if len(formals) != 1:
        return
    work_field = _db_python_server_forward(work_init, formals[0])
    if not work_field or not _db_python_server_plain(work_cls, work_field):
        return
    targets = [
        n
        for n in work_cls.body
        if isinstance(n, ast.FunctionDef)
        and n.name == call.func.attr
        and not n.decorator_list
    ]
    if len(targets) != 1:
        return
    target = targets[0]
    barriers = _db_python_handler_barriers(target, work_field, store_fields, store_cls)
    target.__dict__.setdefault("_db_field_contexts", []).append(
        {
            "class_path": work_path,
            "class_sha256": work_hash,
            "class": work_cls.name,
            "method": target.name,
            "callsite_path": handler_path,
            "callsite_sha256": handler_hash,
            "callsite_line": work_call.lineno,
            "plain_fields": [],
            "plain_chains": [[work_field, field] for field in sorted(store_fields)],
            "plain_before_line": min(barriers, default=1 << 30),
            "constructor_sources": chain_sources + prefix,
            "server_path": server_source[0],
            "server_sha256": server_source[1],
            "service_path": service[1],
            "service_sha256": service[2],
            "store_path": store_path,
            "store_sha256": store_hash,
            "http_stdlib_sha256": stdlib,
        }
    )
    _db_mark_field_context(work_path, work_tree)


def _db_python_handler_store_call_safe(call, alias, store_cls, store_fields):
    if (
        isinstance(call.func, ast.Attribute)
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id == alias
    ):
        targets = [
            n
            for n in store_cls.body
            if isinstance(n, ast.FunctionDef)
            and n.name == call.func.attr
            and not n.decorator_list
        ]
        if len(targets) != 1 or _db_python_self_or_field_mutated(
            targets[0], store_fields
        ):
            return False
    return True


def _db_python_handler_prefix_closure(
    call,
    actuals,
    alias,
    module,
    tree,
    unique,
    resolve,
    import_module,
    _bind_source_call,
):
    if len(actuals) != 1 or not isinstance(call.func, ast.Name):
        return None
    selected = resolve(module, call.func.id, call, tree)
    if not selected:
        return None
    cls, _, _, selected_tree = selected
    init = _db_python_server_initializer(cls)
    if not init or cls.bases or cls.decorator_list or cls.keywords:
        return None
    try:
        bound = _bind_source_call(
            call, init, receiver=ast.Name(id="self"), apply_defaults=False
        )
    except ValueError:
        return None
    formals = [k for k, v in bound.items() if isinstance(v, ast.Name) and v.id == alias]
    next_module = next(
        (m for m, row in unique.items() if row[1] is selected_tree), None
    )
    if len(formals) != 1 or not next_module:
        return None
    closure = _db_python_constructor_resource_closure(
        next_module,
        selected_tree,
        cls,
        init,
        formals[0],
        unique,
        resolve,
        import_module,
    )
    if closure is None:
        return None
    return closure


def _db_python_handler_prefix_safe(
    module,
    tree,
    method,
    alias,
    work_call,
    store_source,
    unique,
    resolve,
    import_module,
    store_fields,
):
    """Check captured Store-bearing calls that precede the witnessed work call."""
    store_cls, store_path, store_hash = store_source
    sources = [{"path": store_path, "sha256": store_hash, "class": store_cls.name}]
    for call in ast.walk(method):
        if (
            not isinstance(call, ast.Call)
            or call is work_call
            or call.lineno >= work_call.lineno
        ):
            continue
        if not _db_python_handler_store_call_safe(call, alias, store_cls, store_fields):
            return None
        actuals = [
            a
            for a in list(call.args) + [k.value for k in call.keywords]
            if isinstance(a, ast.Name) and a.id == alias
        ]
        if not actuals:
            continue
        closure = _db_python_handler_prefix_closure(
            call,
            actuals,
            alias,
            module,
            tree,
            unique,
            resolve,
            import_module,
            _bind_source_call,
        )
        if closure is None:
            return None
        sources.extend(closure)
    return sources


def _db_server_graph_identity_functions():
    return (
        _db_server_graph_identity_functions,
        _db_python_import_before_call,
        _db_python_self_or_field_mutated,
        _db_python_http_stdlib_digest,
        _db_python_server_field_contexts,
        _db_python_server_seed,
        _db_python_server_resolve,
        _db_python_server_initializer,
        _db_python_server_forward,
        _db_python_server_plain,
        _db_python_server_context_from_init,
        _db_python_server_handler,
        _db_python_server_services,
        _db_python_constructor_resource_closure,
        _db_python_resource_visit,
        _db_python_resource_load_safe,
        _db_python_resource_call,
        _db_python_handler_reachable,
        _db_python_handler_work_contexts,
        _db_python_handler_barriers,
        _db_python_handler_work_call,
        _db_python_handler_store_call_safe,
        _db_python_handler_prefix_closure,
        _db_python_handler_prefix_safe,
    )


def _db_declaration_facts(table):
    """Compare structure without treating source locations as schema facts."""
    return {
        "columns": sorted(
            (
                {
                    key: value
                    for key, value in column.items()
                    if key not in {"source", "field_identity"}
                }
                for column in table["columns"]
            ),
            key=lambda row: row["name"],
        ),
        **{
            key: sorted(table[key], key=lambda row: json.dumps(row, sort_keys=True))
            for key in ("primary_key", "foreign_keys", "unique", "indexes")
        },
    }


def _db_merge_declarations(tables, declared, path, digest, gaps):
    for name, table in declared.items():
        origin = {"kind": "sqlalchemy", "path": path, "sha256": digest}
        declaration = {"source": origin, "facts": _db_declaration_facts(table)}
        previous = tables.get(name)
        if previous is None:
            table["declarations"] = [declaration]
            tables[name] = table
            continue
        origins = previous.setdefault(
            "declarations",
            [
                {
                    "source": {
                        "kind": "sql",
                        "origins": [
                            column.get("source") for column in previous["columns"]
                        ],
                    },
                    "facts": _db_declaration_facts(previous),
                }
            ],
        )
        origins.append(declaration)
        if _db_declaration_facts(previous) != declaration["facts"]:
            gaps.append("database_declaration_conflict:" + name)
        previous.setdefault("models", []).extend(table.get("models", []))


def _db_check_column_duplicates(tables, gaps):
    for name, table in tables.items():
        seen = set()
        for column in table["columns"]:
            if (field := column["name"]) in seen:
                gaps.append(f"duplicate_column_declaration:{name}.{field}")
            seen.add(field)


def _db_validate_references(tables, queries, gaps):
    _db_check_column_duplicates(tables, gaps)
    _db_validate_foreign_keys(tables, gaps)
    _db_validate_queries(tables, queries, gaps)


def _db_validate_foreign_keys(tables, gaps):
    for table in tables.values():
        for key in table["foreign_keys"]:
            name = key["target_table"]
            target = tables.get(name)
            if target is None:
                gaps.append(f"foreign_key_target_unresolved:{name}")
            elif not set(key["target_columns"]).issubset(
                c["name"] for c in target["columns"]
            ):
                gaps.append(f"foreign_key_target_column_unresolved:{name}")


_SQLITE_CATALOG_COLS = {
    "columns": [{"name": c} for c in ("type", "name", "tbl_name", "rootpage", "sql")]
}
_SQLITE_CATALOG_TABLES = dict.fromkeys(
    ("sqlite_master", "sqlite_schema", "sqlite_temp_master", "sqlite_temp_schema"),
    _SQLITE_CATALOG_COLS,
)


def _db_insert_key(name, dialect):
    if dialect and name.startswith('"') and name.endswith('"'):
        name = name[1:-1].replace('""', '"')
        if dialect == "postgres":
            return name
    return re.sub("[A-Z]", lambda m: m[0].lower(), name) if dialect else name


def _db_validate_queries(tables, queries, gaps):
    for query in queries:
        scoped = query.get("scoped_tables", {})
        if query.get("source", {}).get("kind") == "sqlite_execute":
            scoped = {**_SQLITE_CATALOG_TABLES, **scoped}
        private = query.get("private_schema_only") or query.get("schema_unknown")
        available = {} if private else tables
        for table in query["tables"]:
            if table not in scoped and table not in available:
                gaps.append("query_table_unresolved:" + str(table))
        for col in query["columns"]:
            owner, name = col["table"], col["name"]
            table = scoped.get(owner, available.get(owner))
            if table is None or col.get("wildcard"):
                continue
            dialect = col.get("insert_dialect")
            key = _db_insert_key(name, dialect)
            names = (c["name"] for c in table["columns"])
            if not any(key == _db_insert_key(n, dialect) for n in names):
                gaps.append(f"query_column_unresolved:{owner}.{name}")


def _db_python_base_names(tree, symbols, shadowed):
    bases = set()
    base_functions = {
        "sqlalchemy.orm.declarative_base",
        "sqlalchemy.ext.declarative.declarative_base",
    }
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if not isinstance(target, ast.Name):
                    continue
                if (
                    isinstance(value, ast.Call)
                    and _db_python_resolve(value.func, symbols, shadowed)
                    in base_functions
                ):
                    bases.add(target.id)
                else:
                    bases.discard(target.id)
        elif isinstance(node, ast.ClassDef) and any(
            _db_python_resolve(base, symbols, shadowed)
            == "sqlalchemy.orm.DeclarativeBase"
            or isinstance(base, ast.Name)
            and base.id in bases
            for base in node.bases
        ):
            bases.add(node.name)
    return bases


def _db_python_metadata_names(tree, symbols, shadowed):
    names = set()
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if not isinstance(target, ast.Name) or target.id in shadowed:
                continue
            if isinstance(node.value, ast.Call) and _db_python_call(
                node.value, "sqlalchemy.MetaData", symbols, shadowed
            ):
                names.add(target.id)
            else:
                names.discard(target.id)
    return names


def _db_python_literal(node, name):
    for child in node.body:
        if (
            isinstance(child, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == name
                for target in child.targets
            )
            and isinstance(child.value, ast.Constant)
            and isinstance(child.value.value, str)
        ):
            return child.value.value
        if (
            isinstance(child, ast.AnnAssign)
            and isinstance(child.target, ast.Name)
            and child.target.id == name
            and isinstance(child.value, ast.Constant)
            and isinstance(child.value.value, str)
        ):
            return child.value.value
    return None


def _db_python_type(node, symbols, shadowed):
    types = {
        "Integer": "INTEGER",
        "BigInteger": "BIGINT",
        "SmallInteger": "SMALLINT",
        "String": "VARCHAR",
        "Text": "TEXT",
        "Boolean": "BOOLEAN",
        "Date": "DATE",
        "DateTime": "TIMESTAMP",
        "Time": "TIME",
        "Numeric": "NUMERIC",
        "Float": "FLOAT",
        "LargeBinary": "BLOB",
        "JSON": "JSON",
        "Uuid": "UUID",
    }
    resolved = _db_python_resolve(
        node.func if isinstance(node, ast.Call) else node, symbols, shadowed
    )
    if resolved is None or not resolved.startswith("sqlalchemy"):
        return None
    return types.get(resolved.split(".")[-1])


def _db_python_fk(node, symbols, shadowed):
    if (
        not _db_python_call(node, "sqlalchemy.ForeignKey", symbols, shadowed)
        or not node.args
    ):
        return None
    value = node.args[0]
    if (
        not isinstance(value, ast.Constant)
        or not isinstance(value.value, str)
        or "." not in value.value
    ):
        return None
    table, column = value.value.rsplit(".", 1)
    return {"target_table": table, "target_columns": [column]}


def _db_python_column(value, name, symbols, shadowed, core=False):
    if not isinstance(value, ast.Call) or not any(
        _db_python_call(value, func, symbols, shadowed)
        for func in ("sqlalchemy.Column", "sqlalchemy.orm.mapped_column")
    ):
        return None
    explicit_name = bool(
        value.args
        and isinstance(value.args[0], ast.Constant)
        and isinstance(value.args[0].value, str)
    )
    type_index = 1 if core or explicit_name else 0
    if (
        len(value.args) <= type_index
        or _db_python_type(value.args[type_index], symbols, shadowed) is None
    ):
        return None
    options = {
        keyword.arg: keyword.value.value
        for keyword in value.keywords
        if keyword.arg in {"nullable", "primary_key", "unique", "index"}
        and isinstance(keyword.value, ast.Constant)
        and isinstance(keyword.value.value, bool)
    }
    foreign_keys = [
        _db_python_fk(arg, symbols, shadowed) for arg in value.args[type_index + 1 :]
    ]
    column_name = value.args[0].value if explicit_name and not core else name
    return {
        "name": column_name,
        "type": _db_python_type(value.args[type_index], symbols, shadowed),
        "nullable": options.get("nullable", not options.get("primary_key", False)),
        "primary_key": options.get("primary_key", False),
        "unique": options.get("unique", False),
        "index": options.get("index", False),
        "foreign_keys": [fk for fk in foreign_keys if fk],
    }


def _db_python_annotated(annotation, value, name, symbols, shadowed):
    base = annotation
    metadata = None
    mapped_type = False
    while isinstance(base, ast.Subscript):
        resolved = _db_python_resolve(base.value, symbols, shadowed)
        if (
            resolved == "typing.Annotated"
            and isinstance(base.slice, ast.Tuple)
            and base.slice.elts
        ):
            metadata = next(
                (item for item in base.slice.elts[1:] if isinstance(item, ast.Call)),
                None,
            )
            base = base.slice.elts[0]
        else:
            mapped_type = mapped_type or resolved == "sqlalchemy.orm.Mapped"
            base = base.slice
    builtins = {"int": "INTEGER", "str": "VARCHAR", "bool": "BOOLEAN", "float": "FLOAT"}
    type_name = (
        builtins.get(base.id)
        if isinstance(base, ast.Name)
        else _db_python_type(base, symbols, shadowed)
    )
    if type_name is None:
        return _db_python_column(value, name, symbols, shadowed)
    column_call = metadata or (value if isinstance(value, ast.Call) else None)
    options = (
        {
            keyword.arg: keyword.value.value
            for keyword in column_call.keywords
            if keyword.arg in {"nullable", "primary_key", "unique", "index"}
            and isinstance(keyword.value, ast.Constant)
            and isinstance(keyword.value.value, bool)
        }
        if column_call
        else {}
    )
    fks = (
        [_db_python_fk(arg, symbols, shadowed) for arg in column_call.args]
        if column_call
        else []
    )
    default_nullable = not mapped_type and not options.get("primary_key", False)
    return {
        "name": name,
        "type": type_name,
        "nullable": options.get("nullable", default_nullable),
        "primary_key": options.get("primary_key", False),
        "unique": options.get("unique", False),
        "index": options.get("index", False),
        "foreign_keys": [fk for fk in fks if fk],
    }


def _db_python_is_mapped_annotation(annotation, symbols, shadowed):
    current = annotation
    while isinstance(current, ast.Subscript):
        if _db_python_resolve(current.value, symbols, shadowed) in {
            "typing.Annotated",
            "sqlalchemy.orm.Mapped",
        }:
            return True
        current = current.slice
    return False


def _db_merge_python_column(table, column, path, digest, line):
    name = column["name"]
    table["columns"].append(
        {
            "name": name,
            "type": column["type"],
            "nullable": column["nullable"],
            "source": {
                "path": path,
                "sha256": digest,
                "line": line,
                "kind": "sqlalchemy_column",
            },
            **(
                {"field_identity": column["field_identity"]}
                if column.get("field_identity")
                else {}
            ),
        }
    )
    if column["primary_key"]:
        table["primary_key"].append(name)
    if column["unique"]:
        table["unique"].append([name])
    if column["index"]:
        table["indexes"].append(
            {"name": None, "unique": column["unique"], "columns": [name]}
        )
    for fk in column["foreign_keys"]:
        table["foreign_keys"].append({"columns": [name], **fk})


def _db_python_duplicate_table(tables, name, path):
    table = tables.get(name)
    return bool(
        table
        and any(
            model["source"]["path"] == path
            and model["source"]["kind"]
            in {"sqlalchemy_declarative", "sqlalchemy_core_table"}
            for model in table.get("models", [])
        )
    )


def _db_python_core(call, path, digest, symbols, shadowed, metadatas, tables, gaps):
    if (
        not call.args
        or not isinstance(call.args[0], ast.Constant)
        or not isinstance(call.args[0].value, str)
    ):
        gaps.append("dynamic_core_table_name:" + path)
        return
    if (
        len(call.args) < 2
        or not isinstance(call.args[1], ast.Name)
        or call.args[1].id not in metadatas
    ):
        gaps.append("unproven_core_metadata:" + path)
        return
    schema = next(
        (
            kw.value.value
            for kw in call.keywords
            if kw.arg == "schema"
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, str)
        ),
        None,
    )
    if any(kw.arg != "schema" for kw in call.keywords) or any(
        kw.arg == "schema" and schema is None for kw in call.keywords
    ):
        gaps.append("unsupported_core_table_options:" + path)
        return
    name = (schema + "." if schema else "") + call.args[0].value
    if _db_python_duplicate_table(tables, name, path):
        gaps.append("duplicate_orm_table_declaration:" + name)
        return
    table = tables.setdefault(name, _db_empty_table(name))
    table.setdefault("models", []).append(
        {
            "class": name,
            "source": {
                "path": path,
                "sha256": digest,
                "line": call.lineno,
                "kind": "sqlalchemy_core_table",
            },
        }
    )
    for arg in call.args[2:]:
        if isinstance(arg, ast.Call) and _db_python_call(
            arg, "sqlalchemy.Column", symbols, shadowed
        ):
            colname = (
                arg.args[0].value
                if arg.args
                and isinstance(arg.args[0], ast.Constant)
                and isinstance(arg.args[0].value, str)
                else None
            )
            parsed = (
                _db_python_column(arg, colname, symbols, shadowed, core=True)
                if colname
                else None
            )
            if parsed:
                _db_merge_python_column(table, parsed, path, digest, arg.lineno)
            else:
                gaps.append("unsupported_core_column:" + path)
        else:
            gaps.append("unsupported_core_element:" + path)
    table["columns"].sort(key=lambda column: column["name"])


def database_project_exports(paths, unique, import_module):
    """Resolve captured local imports to source-owned exported schema/provider facts."""
    result = {}
    for path, module in paths.items():
        _, tree, shadowed, _ = unique.get(module, (None, None, set(), {}))
        result[path] = (
            _db_python_imported_bindings(module, tree, shadowed, unique, import_module)
            if tree is not None
            else {}
        )
    return result


def _db_python_imported_bindings(module, tree, shadowed, unique, import_module):
    symbols, bases, metadatas, model_bases = {}, set(), set(), {}
    bound = {
        node.id
        for node in _db_module_nodes(tree)
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del))
    }
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom):
            continue
        provider = unique.get(import_module(module, node))
        if provider is None:
            continue
        for alias in node.names:
            local = alias.asname or alias.name
            if local in shadowed or local in bound:
                continue
            kind, value = provider[3].get(alias.name, (None, None))
            if kind == "symbol":
                symbols[local] = value
            elif kind == "base":
                bases.add(local)
            elif kind == "metadata":
                metadatas.add(local)
            elif kind == "model_base":
                model_bases[local] = value
    return {
        "symbols": symbols,
        "bases": bases,
        "metadatas": metadatas,
        "model_bases": model_bases,
    }


def _db_python_flask_model_bases(module, row, unique, symbols_for, resolve):
    path, tree, shadowed, _ = row
    symbols, _ = symbols_for(tree)
    result = {}
    for statement in tree.body:
        if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
            continue
        targets = (
            statement.targets
            if isinstance(statement, ast.Assign)
            else [statement.target]
        )
        value = statement.value
        if (
            not isinstance(value, ast.Call)
            or len(targets) != 1
            or not isinstance(targets[0], ast.Name)
        ):
            continue
        if (
            len(value.args) != 1
            or not isinstance(value.args[0], ast.Name)
            or value.args[0].id != "app"
            or value.keywords
            or _db_python_flask_mutated(tree, targets[0].id)
        ):
            continue
        class_name = value.func.id if isinstance(value.func, ast.Name) else None
        selected = _db_python_flask_model_class(
            class_name, path, tree, symbols, shadowed, unique, resolve
        )
        if selected is None:
            continue
        result[targets[0].id] = (
            "model_base",
            {
                **selected,
                "source_path": path,
                "binding": statement,
                "receiver": targets[0].id,
            },
        )
    return result


def _db_python_flask_mutation_closure(unique, import_module):
    mutated = set()
    for module, (_, tree, _, _) in unique.items():
        for statement in tree.body:
            if not isinstance(statement, ast.ImportFrom):
                continue
            provider = unique.get(import_module(module, statement))
            if provider is None:
                continue
            for alias in statement.names:
                local = alias.asname or alias.name
                kind, value = provider[3].get(alias.name, (None, None))
                if kind == "model_base" and _db_python_flask_mutated(tree, local):
                    mutated.add((value["source_path"], value["receiver"]))
    for _, (_, _, _, exports) in unique.items():
        for name, (kind, value) in list(exports.items()):
            if (
                kind == "model_base"
                and (value["source_path"], value["receiver"]) in mutated
            ):
                exports.pop(name)


def _db_python_flask_model_class(name, path, tree, symbols, shadowed, unique, resolve):
    if not name or name in shadowed:
        return None
    if any(
        module.split(".")[0] == "flask_sqlalchemy"
        for module, rows in unique.items()
        if rows[0][0] == "flask_sqlalchemy.py"
        or rows[0][0].endswith("/flask_sqlalchemy/__init__.py")
    ):
        return None
    classes = [
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == name
    ]
    if len(classes) > 1:
        return None
    if classes:
        owner = classes[0]
        terminal = any(
            resolve(base, symbols, shadowed) == "flask_sqlalchemy.SQLAlchemy"
            for base in owner.bases
        )
        if (
            not terminal
            or _db_python_flask_mutated(tree, name)
            or any(
                isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and item.name
                in {
                    "__init__",
                    "__new__",
                    "__getattr__",
                    "__getattribute__",
                    "__setattr__",
                    "Model",
                    "model_class",
                    "make_declarative_base",
                }
                for item in owner.body
            )
        ):
            return None
        for method in (
            item
            for item in owner.body
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
        ):
            if any(
                isinstance(node, ast.Attribute)
                and isinstance(node.ctx, (ast.Store, ast.Del))
                and isinstance(node.value, ast.Name)
                and node.value.id == "self"
                and node.attr != "session"
                for node in ast.walk(method)
            ):
                return None
            if any(
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "setattr"
                and len(node.args) >= 2
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id == "self"
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value in {"Model", "model_class", "__dict__"}
                for node in ast.walk(method)
            ) or any(
                isinstance(node, ast.Attribute)
                and node.attr in {"Model", "model_class", "__dict__"}
                and isinstance(node.value, ast.Name)
                and node.value.id == "self"
                for node in ast.walk(method)
            ):
                return None
        return {
            "class": name,
            "path": path,
            "line": owner.lineno,
            "api_contract_assumptions": [
                "flask_sqlalchemy.SQLAlchemy default Model semantics"
            ],
        }
    if (
        resolve(ast.Name(id=name, ctx=ast.Load()), symbols, shadowed)
        == "flask_sqlalchemy.SQLAlchemy"
    ):
        return {
            "class": "flask_sqlalchemy.SQLAlchemy",
            "path": path,
            "api_contract_assumptions": [
                "flask_sqlalchemy.SQLAlchemy default Model semantics"
            ],
        }
    return None


def _db_python_flask_mutated(tree, receiver):
    receivers = {receiver}
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.Assign, ast.AnnAssign))
            and isinstance(node.value, ast.Name)
            and node.value.id in receivers
        ):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            receivers.update(
                target.id for target in targets if isinstance(target, ast.Name)
            )
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            root = node.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if (
                isinstance(root, ast.Name)
                and root.id in receivers
                and node.attr in {"Model", "model_class", "__dict__"}
            ):
                return True
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "setattr"
            and len(node.args) >= 2
        ):
            if (
                isinstance(node.args[0], ast.Name)
                and node.args[0].id in receivers
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value in {"Model", "model_class"}
            ):
                return True
        if _db_python_receiver_escape(node, receivers):
            return True
    return False


def _db_python_receiver_escape(node, receivers):
    children = (
        [*node.args, *(keyword.value for keyword in node.keywords)]
        if isinstance(node, ast.Call)
        else list(ast.iter_child_nodes(node))
    )
    return isinstance(node, (ast.Call, ast.List, ast.Tuple, ast.Set, ast.Dict)) and any(
        isinstance(item, ast.Name) and item.id in receivers
        for child in children
        for item in ast.walk(child)
    )


def _db_python_has_model_base(node, bases, model_bases):
    return any(
        isinstance(base, ast.Name) and base.id in bases for base in node.bases
    ) or any(
        isinstance(base, ast.Attribute)
        and base.attr == "Model"
        and isinstance(base.value, ast.Name)
        and base.value.id in model_bases
        for base in node.bases
    )


def _db_python_model_assumptions(node, model_bases):
    return (
        ["flask_sqlalchemy.SQLAlchemy default Model semantics"]
        if any(
            isinstance(base, ast.Attribute)
            and isinstance(base.value, ast.Name)
            and base.value.id in model_bases
            for base in node.bases
        )
        else []
    )


def _db_sqlite_guard_safe(tree, symbols, shadowed):
    """Allow only the unmodified built-in SQLite Row on a fresh local connection."""
    meta = _db_tree_meta(tree)
    if "row_factory" not in meta[5]:
        return _db_sqlite_guard_base(tree, _db_tree_meta, _db_module_nodes)
    if meta[4]:
        return False
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef):
            continue
        match fn.body:
            case [
                ast.Assign([ast.Name(name)], call),
                ast.Assign(
                    [ast.Attribute(ast.Name(target), "row_factory") as attr],
                    ast.Attribute(ast.Name("sqlite3"), "Row"),
                ),
                *_,
            ] if name == target:
                written, wildcard = _db_python_write_names(fn)
                blocked = shadowed | written | _db_python_argument_names(fn.args)
                if (
                    not wildcard
                    and _db_python_sqlite_connect(call, symbols, blocked)
                    and _db_python_resolve(fn.body[1].value, symbols, blocked)
                    == "sqlite3.Row"
                ):
                    return _db_sqlite_guard_base(
                        tree, _db_tree_meta, _db_module_nodes, attr
                    )
    return False


def _db_sqlite_guard(statement, connections, bindings):
    """Admit only facts required to continue after a terminating mismatch."""
    if (
        not bindings.get(("sqlite_guard_safe",))
        or statement.orelse
        or len(statement.body) != 1
        or not isinstance(statement.body[0], (ast.Raise, ast.Return))
    ):
        return
    match statement.test:
        case ast.Compare(
            ast.Call(ast.Name("type"), [ast.Name(name)], []),
            [ast.IsNot()],
            [ast.Attribute(ast.Name(module), "Connection")],
        ) if module in bindings.get(("sqlite_conn_modules",), ()):
            connections.setdefault(name, "sqlite_uncertain")
        case ast.UnaryOp(
            ast.Not(), ast.Compare(ast.Set(columns), [ast.LtE()], [probe])
        ):
            _db_sqlite_guarded_columns(probe, columns, connections, bindings)


def _db_sqlite_guarded_columns(probe, columns, connections, bindings):
    match probe:
        case ast.SetComp(
            ast.Subscript(ast.Name(row), ast.Constant(1)),
            [ast.comprehension(ast.Name(target), call, [], 0)],
        ) if row == target:
            pass
        case _:
            return
    match call:
        case ast.Call(
            ast.Attribute(ast.Name(name), "execute"), [ast.Constant(str() as sql)], []
        ):
            if connections.get(name) not in _SQLITE_DRIVERS:
                return
        case _:
            return
    match = re.fullmatch(r"PRAGMA table_info\(([A-Za-z_][A-Za-z_0-9]*)\)", sql, re.I)
    if not match or name in bindings.get(("sqlite_escaped_receivers",), ()):
        return
    values = [c.value for c in columns if isinstance(c, ast.Constant)]
    if len(values) != len(columns) or not all(isinstance(c, str) for c in values):
        return
    key = ("sqlite_receiver_schemas",)
    schemas = dict(bindings.get(key, {}))
    local = dict(schemas.get(name, {}))
    local[match[1]] = {"columns": [{"name": c} for c in values]}
    bindings[key] = {**schemas, name: local}


def _db_python_executed_statement(
    parsed,
    driver,
    name,
    bindings,
    output,
    query,
    read_statement,
    *,
    foreign_schema=False,
):
    statement, exp, dialect = parsed
    location, queries, gaps = output
    if isinstance(statement, (exp.Select, exp.Insert, exp.Update, exp.Delete)):
        owner = "sqlite" if driver in _SQLITE_DRIVERS else driver
        location["kind"] = owner + "_execute"
        query(statement, exp, dialect, location, queries, gaps)
        _db_python_scoped_query(queries[-1], driver, name, bindings)
        if foreign_schema:
            queries[-1]["schema_unknown"] = True
    elif (
        driver in _SQLITE_DRIVERS
        and isinstance(statement, exp.Create)
        and (statement.kind in {"TABLE", "INDEX"} or statement.args.get("exists"))
    ):
        _db_python_scoped_create(parsed, name, bindings, output, read_statement)
    elif (
        driver in _SQLITE_DRIVERS
        and isinstance(statement, exp.Alter)
        and (
            addition := re.fullmatch(
                r"ALTER TABLE ([A-Za-z_]\w*) ADD COLUMN ([A-Za-z_]\w*) "
                r"(?:TEXT|INTEGER)(?: NOT NULL DEFAULT [0-9]+)?",
                statement.sql(dialect="sqlite"),
                re.ASCII,
            )
        )
    ):
        # A conditional or rolled-back ADD is a dependency, not a live column.
        location["kind"] = "sqlite_execute"
        row = dict(
            operation="add_column",
            tables=[addition[1]],
            columns=[],
            added_column=addition[2],
            source=location,
        )
        _db_python_scoped_query(row, driver, name, bindings)
        local = row.get("scoped_tables", {}).get(addition[1], {})
        if any(
            c["name"].casefold() == addition[2].casefold()
            for c in local.get("columns", ())
        ):
            gaps.append("alter_add_column_duplicate:" + location["path"])
        queries.append(row)
    else:
        schemas = dict(bindings.get(("sqlite_receiver_schemas",), {}))
        schemas.pop(name, None)
        bindings["sqlite_receiver_schemas",] = schemas
        gaps.append("python_executed_non_query_unsupported:" + location["path"])


def _db_python_scoped_query(row, driver, name, bindings):
    if driver == "sqlite_memory":
        row["private_schema_only"] = True
    if driver == "sqlite_uncertain" or name in bindings.get(
        ("sqlite_escaped_receivers",), ()
    ):
        row["schema_unknown"] = True
    scoped = bindings.get(("sqlite_receiver_schemas",), {}).get(name, {})
    relevant = {key: deepcopy(scoped[key]) for key in row["tables"] if key in scoped}
    if relevant:
        row["scoped_tables"] = relevant


def _db_python_scoped_create(parsed, name, bindings, output, read_statement):
    statement, exp, dialect = parsed
    location, queries, gaps = output
    path, digest = location["path"], location["sha256"]
    if name in bindings.get(("sqlite_escaped_receivers",), ()):
        gaps.append("python_connection_escaped_schema_unproven:" + path)
        return
    # IF NOT EXISTS documents a migration, never the live receiver's columns.
    conditional = statement.args.get("exists")
    key = ("sqlite_conditional_ddl" if conditional else "sqlite_receiver_schemas",)
    schemas = dict(bindings.get(key, {}))
    tables = deepcopy(schemas.get(name, {}))
    if conditional and isinstance(statement.this, exp.Index):
        # A runtime column guard can validate an index but cannot grant a table.
        table = _db_table_name(statement.this.args.get("table"), dialect)
        scoped = bindings.get(("sqlite_receiver_schemas",), {}).get(name, {})
        if table not in tables and table in scoped:
            index = _db_index_name(statement.this, exp, path, dialect, gaps)
            params = statement.this, index, statement, exp, dialect
            _db_index_fact(*params, scoped[table], location, gaps)
            return
    source = statement, exp, path, digest, location["statement"]
    read_statement(*source, dialect, tables, [], queries, gaps, line=location["line"])
    if conditional:
        _db_validate_references(tables, [], gaps)
    bindings[key] = {**schemas, name: tables}


def _db_python_sql_literal(node, symbols, shadowed, bindings=None):
    match node:
        case ast.Constant(str() as text):
            return text
        case ast.Name(name) if bindings and name in bindings:
            return bindings[name][0]
        case ast.Call(args=[ast.Constant(str() as text), *_]) if (
            _db_python_is_text_call(node, symbols, shadowed)
        ):
            return text
    return None


def _db_python_is_text_call(node, symbols, shadowed):
    return isinstance(node, ast.Call) and _db_python_resolve(
        node.func, symbols, shadowed
    ) in {"sqlalchemy.text", "sqlalchemy.sql.text"}


def _db_python_contains_text(node, symbols, shadowed, bindings=None):
    if isinstance(node, ast.Name) and bindings and node.id in bindings:
        return bindings[node.id][1]
    return any(
        isinstance(child, ast.Call)
        and _db_python_is_text_call(child, symbols, shadowed)
        for child in ast.walk(node)
    )


def _db_sqlite_file(tree, iq):
    symbols = iq._db_python_symbols(tree)
    paths = {
        n.args[0].value if isinstance(n.args[0], ast.Constant) else None
        for n in ast.walk(tree)
        if _db_python_sqlite_connect(n, *symbols)
    }
    return next(iter(paths), None) if len(paths) < 2 else False
