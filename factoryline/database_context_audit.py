"""Static database evidence from Python bindings, ORM declarations and SQL schema facts."""

import ast
from copy import deepcopy
from pathlib import Path
import hashlib
import json

from . import _bind_source_call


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
        and all(
            kw.arg
            in {
                "timeout",
                "detect_types",
                "isolation_level",
                "check_same_thread",
                "cached_statements",
                "uri",
            }
            for kw in node.keywords
        )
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
    if (
        sum(
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and n.name == name
            for n in nodes
        )
        != 1
    ):
        return False
    return not any(
        isinstance(n, ast.Name)
        and n.id == name
        and isinstance(n.ctx, (ast.Store, ast.Del))
        or isinstance(n, ast.arg)
        and n.arg == name
        or isinstance(n, (ast.Import, ast.ImportFrom))
        and (
            name in _db_python_import_names(n)
            or isinstance(n, ast.ImportFrom)
            and any(a.name == "*" for a in n.names)
        )
        or isinstance(n, (ast.Global, ast.Nonlocal))
        and name in n.names
        or isinstance(n, ast.Attribute)
        and isinstance(n.ctx, (ast.Store, ast.Del))
        and isinstance(n.value, ast.Name)
        and n.value.id == name
        or isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id in {"setattr", "delattr"}
        and n.args
        and isinstance(n.args[0], ast.Name)
        and n.args[0].id == name
        for n in nodes
    )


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
    nodes = tuple(ast.walk(tree))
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
    nodes = tuple(ast.walk(tree))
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


def _db_python_escaped_receivers(value, connections):
    """Find SQLite receiver, bound-method or cursor escapes in finite containers."""
    pending, escaped = [value], set()
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Name) and connections.get(node.id) in {
            "sqlite",
            "sqlite_memory",
            "sqlite_uncertain",
        }:
            escaped.add(node.id)
        elif (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and connections.get(node.value.id)
            in {"sqlite", "sqlite_memory", "sqlite_uncertain"}
        ):
            escaped.add(node.value.id)
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "cursor"
            and isinstance(node.func.value, ast.Name)
            and connections.get(node.func.value.id)
            in {"sqlite", "sqlite_memory", "sqlite_uncertain"}
        ):
            escaped.add(node.func.value.id)
        elif isinstance(node, (ast.Tuple, ast.List, ast.Set, ast.Dict, ast.Starred)):
            pending.extend(ast.iter_child_nodes(node))
    return escaped


def _db_python_control_flow_branches(node):
    """Group uncertain control-flow paths so their binding facts stay isolated."""
    if isinstance(node, ast.If):
        return [[node.test], node.body, node.orelse]
    if isinstance(node, (ast.For, ast.AsyncFor)):
        return [[node.iter], node.body, node.orelse]
    if isinstance(node, ast.While):
        return [[node.test], node.body, node.orelse]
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
    names = tuple(names)
    scoped_key = ("sqlite_receiver_schemas",)
    schemas = dict(sql_bindings.get(scoped_key, {}))
    escaped_key = ("sqlite_escaped_receivers",)
    escaped = set(sql_bindings.get(escaped_key, set()))
    for name in names:
        engines.pop(name, None)
        connections.pop(name, None)
        sql_bindings.pop(name, None)
        schemas.pop(name, None)
        escaped.discard(name)
    if scoped_key in sql_bindings:
        sql_bindings[scoped_key] = schemas
    if escaped_key in sql_bindings:
        sql_bindings[escaped_key] = escaped


def _db_python_forget_escaped_schema(names, sql_bindings):
    """Forwarding cannot rebind the local receiver, but its schema may mutate."""
    schemas = dict(sql_bindings.get(("sqlite_receiver_schemas",), {}))
    escaped = set(sql_bindings.get(("sqlite_escaped_receivers",), set()))
    for name in names:
        schemas.pop(name, None)
        escaped.add(name)
    sql_bindings[("sqlite_receiver_schemas",)] = schemas
    sql_bindings[("sqlite_escaped_receivers",)] = escaped


def _db_python_invalidate_nested_bindings(node, engines, connections, sql_bindings):
    """Invalidate every same-scope write before evaluating uncertain control flow."""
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
        """Inspect a function name and expressions evaluated in its outer scope."""
        self._visit_function_outer_expressions(node)

    def visit_AsyncFunctionDef(self, node):
        """Inspect an async function name and outer-scope expressions."""
        self._visit_function_outer_expressions(node)

    def _visit_function_outer_expressions(self, node):
        self.names.add(node.name)
        expressions = node.decorator_list + node.args.defaults
        expressions.extend(value for value in node.args.kw_defaults if value)
        arguments = (
            node.args.posonlyargs
            + node.args.args
            + node.args.kwonlyargs
            + ([node.args.vararg] if node.args.vararg else [])
            + ([node.args.kwarg] if node.args.kwarg else [])
        )
        expressions.extend(arg.annotation for arg in arguments if arg.annotation)
        if node.returns:
            expressions.append(node.returns)
        for expression in expressions:
            self.visit(expression)

    def visit_ClassDef(self, node):
        """Inspect a class name, decorators, bases, and keyword expressions."""
        self.names.add(node.name)
        expressions = node.decorator_list + node.bases
        expressions.extend(keyword.value for keyword in node.keywords)
        for expression in expressions:
            self.visit(expression)

    def visit_Lambda(self, node):
        """Inspect only lambda defaults evaluated in the surrounding scope."""
        expressions = node.args.defaults + node.args.kw_defaults
        for expression in expressions:
            if expression:
                self.visit(expression)

    def visit_ListComp(self, node):
        """Inspect list-comprehension expressions evaluated in this scope."""
        self._visit_comprehension_expressions(node)

    def visit_SetComp(self, node):
        """Inspect set-comprehension expressions evaluated in this scope."""
        self._visit_comprehension_expressions(node)

    def visit_DictComp(self, node):
        """Inspect dict-comprehension expressions evaluated in this scope."""
        self._visit_comprehension_expressions(node)

    def visit_GeneratorExp(self, node):
        """Inspect generator expressions evaluated in this scope."""
        self._visit_comprehension_expressions(node)

    def _visit_comprehension_expressions(self, node):
        for generator in node.generators:
            self.visit(generator.iter)
            for condition in generator.ifs:
                self.visit(condition)
        expressions = (
            (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
        )
        for expression in expressions:
            self.visit(expression)

    def visit_ExceptHandler(self, node):
        """Record the exception target and inspect the handler's bound names."""
        if node.name:
            self.names.add(node.name)
        self.generic_visit(node)

    def visit_MatchAs(self, node):
        """Record a name captured by a structural pattern."""
        if node.name:
            self.names.add(node.name)
        self.generic_visit(node)

    def visit_MatchStar(self, node):
        """Record a name captured by a starred structural pattern."""
        if node.name:
            self.names.add(node.name)
        self.generic_visit(node)

    def visit_MatchMapping(self, node):
        """Record the rest name captured by a mapping pattern."""
        if node.rest:
            self.names.add(node.rest)
        self.generic_visit(node)


def _db_python_argument_names(arguments):
    """Collect all parameter names that shadow module-level connection facts."""
    values = (
        arguments.posonlyargs
        + arguments.args
        + arguments.kwonlyargs
        + ([arguments.vararg] if arguments.vararg else [])
        + ([arguments.kwarg] if arguments.kwarg else [])
    )
    return {argument.arg for argument in values}


def _db_python_import_names(node):
    """Return names introduced by an import for conservative symbol shadowing."""
    if isinstance(node, ast.Import):
        return {alias.asname or alias.name.split(".")[0] for alias in node.names}
    if isinstance(node, ast.ImportFrom):
        return {alias.asname or alias.name for alias in node.names if alias.name != "*"}
    return set()


def _db_python_with_bindings(statement, symbols, shadowed, *, items=None):
    """Map simple with targets to drivers proven by their context expressions."""
    bindings = {}
    for item in statement.items if items is None else items:
        target = item.optional_vars
        names = _db_python_target_names(target)
        driver = None
        if (
            isinstance(statement, ast.With)
            and isinstance(target, ast.Name)
            and (
                _db_python_sqlite_connect(item.context_expr, symbols, shadowed)
                or (
                    isinstance(item.context_expr, ast.Call)
                    and isinstance(item.context_expr.func, ast.Name)
                    and isinstance(symbols.get(item.context_expr.func.id), str)
                    and symbols[item.context_expr.func.id].startswith(
                        "__sqlite_contextmanager__:"
                    )
                    and item.context_expr.func.id not in shadowed
                    and int(symbols[item.context_expr.func.id].split(":")[1])
                    < item.context_expr.lineno
                    and (
                        all(
                            isinstance(arg, ast.Name)
                            or isinstance(arg, ast.Constant)
                            and isinstance(arg.value, str)
                            or isinstance(arg, ast.Attribute)
                            and getattr(arg, "_db_proven_plain_field", False)
                            for arg in item.context_expr.args
                        )
                        and all(
                            keyword.arg is not None
                            and (
                                isinstance(keyword.value, ast.Name)
                                or isinstance(keyword.value, ast.Constant)
                                and isinstance(keyword.value.value, str)
                                or isinstance(keyword.value, ast.Attribute)
                                and getattr(
                                    keyword.value, "_db_proven_plain_field", False
                                )
                            )
                            for keyword in item.context_expr.keywords
                        )
                    )
                )
            )
        ):
            driver = "sqlite"
            if _db_python_sqlite_connect(item.context_expr, symbols, shadowed):
                if _db_python_private_memory(item.context_expr):
                    driver = "sqlite_memory"
            else:
                marker = symbols[item.context_expr.func.id]
                path_kind = _db_python_context_path_kind(item.context_expr, marker)
                if path_kind == "memory":
                    driver = "sqlite_memory"
                elif path_kind == "unknown":
                    driver = "sqlite_uncertain"
        for name in names:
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
    value = (
        statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
    )
    if not isinstance(value, ast.Call):
        return
    if _db_python_call(value, "sqlalchemy.create_engine", symbols, shadowed):
        engines[name] = "sqlalchemy"
    elif _db_python_sqlite_connect(value, symbols, shadowed):
        connections[name] = (
            "sqlite_memory" if _db_python_private_memory(value) else "sqlite"
        )
    elif any(
        _db_python_call(value, driver + ".connect", symbols, shadowed)
        for driver in ("psycopg", "psycopg2")
    ):
        connections[name] = "psycopg"
    elif _db_python_connection_call(value, "connect", engines):
        connections[name] = "sqlalchemy"
    elif _db_python_connection_call(value, "cursor", connections):
        connections[name] = "psycopg"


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
        if any(
            isinstance(n, ast.Name)
            and n.id in aliases
            and isinstance(n.ctx, (ast.Store, ast.Del))
            or isinstance(n, ast.arg)
            and n.arg in aliases
            for n in ast.walk(tree)
        ):
            continue
        parents = {
            child: parent
            for parent in ast.walk(tree)
            for child in ast.iter_child_nodes(parent)
        }
        for call in ast.walk(tree):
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


def _db_python_context_export_stable(trees, provider, name, import_module):
    """Reject reflection, possible module mutation, and imported function escapes."""
    for module, tree in trees:
        nodes = tuple(ast.walk(tree))
        imported = _db_python_export_aliases(
            nodes, module, provider, name, import_module
        )
        if imported is None:
            return False
        aliases, modules = imported
        parents = {
            child: parent for parent in nodes for child in ast.iter_child_nodes(parent)
        }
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
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                node.__dict__.pop("_db_field_contexts", None)
    for module, path, tree in rows:
        digest = getattr(tree, "_db_source_sha256", None)
        if not isinstance(digest, str):
            continue
        path_name = _db_python_path_import(tree)
        if not path_name:
            continue
        for cls in tree.body:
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
            cls, init, fields, path, digest, witness, called_methods, mutated
        )


def _db_python_record_witness(
    cls, init, fields, path, digest, witness, called_methods, mutated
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
        for n in ast.walk(tree)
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

    from functools import partial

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
    work_cls, work_path, work_hash, _ = work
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
            if column["name"] in seen:
                gaps.append(
                    "duplicate_column_declaration:" + name + "." + column["name"]
                )
            seen.add(column["name"])


def _db_validate_references(tables, queries, gaps):
    _db_check_column_duplicates(tables, gaps)
    _db_validate_foreign_keys(tables, gaps)
    _db_validate_queries(tables, queries, gaps)


def _db_validate_foreign_keys(tables, gaps):
    for table in tables.values():
        for foreign_key in table["foreign_keys"]:
            target = tables.get(foreign_key["target_table"])
            if target is None:
                gaps.append(
                    "foreign_key_target_unresolved:" + str(foreign_key["target_table"])
                )
            else:
                target_columns = {column["name"] for column in target["columns"]}
                if any(
                    column not in target_columns
                    for column in foreign_key["target_columns"]
                ):
                    gaps.append(
                        "foreign_key_target_column_unresolved:"
                        + str(foreign_key["target_table"])
                    )


def _db_validate_queries(tables, queries, gaps):
    for query in queries:
        scoped = query.get("scoped_tables", {})
        available = (
            {}
            if query.get("private_schema_only") or query.get("schema_unknown")
            else tables
        )
        for table in query["tables"]:
            if table not in scoped and table not in available:
                gaps.append("query_table_unresolved:" + str(table))
        for column in query["columns"]:
            table = scoped.get(column["table"], available.get(column["table"]))
            if column.get("wildcard"):
                continue
            if table is not None and column["name"] not in {
                item["name"] for item in table["columns"]
            }:
                gaps.append(
                    "query_column_unresolved:"
                    + str(column["table"])
                    + "."
                    + str(column["name"])
                )


def _db_sqlite_trigger(
    text, sqlglot, exp, path, digest, index, tables, operations, gaps
):
    from hashlib import sha256

    tokens = sqlglot.Dialect.get_or_raise("sqlite").tokenize(text)
    words = [token.text.upper() for token in tokens]
    loc = {"path": path, "sha256": digest, "statement": index}
    invalid = "unsupported_sqlite_trigger:" + path
    if (
        len(tokens) < 17
        or words[:2] != ["CREATE", "TRIGGER"]
        or words[3] != "BEFORE"
        or words[4] not in {"INSERT", "UPDATE", "DELETE"}
        or words[5] != "ON"
        or tokens[2].token_type.name not in {"VAR", "IDENTIFIER"}
        or tokens[6].token_type.name not in {"VAR", "IDENTIFIER"}
        or any(
            tokens[i].token_type.name in {"STRING", "IDENTIFIER"}
            for i in (0, 1, 3, 4, 5)
        )
    ):
        gaps.append(invalid)
        return
    name, event, target = tokens[2].text, words[4], tokens[6].text
    key = next((k for k in tables if k.strip('"`[]').lower() == target.lower()), None)
    if key is None:
        gaps.append("trigger_target_unresolved:" + path)
        return
    if any(
        op.get("op") == "create_trigger" and op.get("name", "").lower() == name.lower()
        for op in operations
    ):
        gaps.append("duplicate_trigger:" + path)
        return
    begin = next(
        (i for i in range(7, len(tokens)) if tokens[i].token_type.name == "BEGIN"), -1
    )
    body = tokens[begin + 1 :] if begin >= 0 else []
    body_words = [t.text.upper() for t in body]
    if (
        begin < 0
        or len(body) != 10
        or body_words[:4] != ["SELECT", "RAISE", "(", "ABORT"]
        or body_words[4] != ","
        or body[5].token_type.name != "STRING"
        or any(
            body[i].token_type.name in {"STRING", "IDENTIFIER"} for i in (0, 1, 3, 8)
        )
        or body_words[6:] != [")", ";", "END", ";"]
    ):
        gaps.append(invalid)
        return
    predicate = None
    if begin != 7:
        if words[7] != "WHEN" or tokens[7].token_type.name != "WHEN":
            gaps.append(invalid)
            return
        predicate_text = text[tokens[8].start : tokens[begin].start].strip()
        predicate = _db_trigger_condition(
            predicate_text, sqlglot, exp, key, event, tables[key], operations
        )
        if predicate is None:
            gaps.append("trigger_predicate_unresolved:" + path)
            return
    operations.append(
        {
            "op": "create_trigger",
            "name": name,
            "table": key,
            "timing": "BEFORE",
            "event": event,
            "predicate": predicate,
            "body": "SELECT_RAISE_ABORT",
            "statement_sha256": sha256(text.encode()).hexdigest(),
            "source": loc,
        }
    )


def _db_trigger_condition(text, sqlglot, exp, target, event, table, operations):
    from hashlib import sha256

    try:
        result = sqlglot.parse_one(
            "SELECT " + text, read="sqlite", error_level=sqlglot.ErrorLevel.RAISE
        )
    except (sqlglot.errors.ParseError, sqlglot.errors.TokenError):
        return None
    if (
        not isinstance(result, exp.Select)
        or len(result.expressions) != 1
        or any(value for key, value in result.args.items() if key != "expressions")
    ):
        return None
    exists = result.expressions[0]
    if not isinstance(exists, exp.Exists) or not isinstance(exists.this, exp.Select):
        return None
    select = exists.this
    source = select.args.get("from_")
    where = select.args.get("where")
    if (
        not isinstance(source, exp.From)
        or not isinstance(source.this, exp.Table)
        or source.this.args.get("alias")
        or source.this.db
        or source.this.catalog
        or _db_table_name(source.this, "sqlite").strip('"`[]').lower()
        != target.strip('"`[]').lower()
        or not isinstance(where, exp.Where)
        or len(select.expressions) != 1
        or not isinstance(select.expressions[0], exp.Literal)
        or select.expressions[0].this != "1"
        or select.expressions[0].is_string
        or any(
            value
            for key, value in select.args.items()
            if key not in {"expressions", "from_", "where"}
        )
    ):
        return None
    tree = _db_trigger_expression(where.this, exp, event, table, operations, target)
    if tree is None:
        return None
    return {
        "kind": "EXISTS",
        "table": target,
        "expression": tree,
        "sha256": sha256(text.encode()).hexdigest(),
    }


def _db_trigger_expression(node, exp, event, table, operations, target):
    if isinstance(node, exp.Paren):
        return _db_trigger_expression(node.this, exp, event, table, operations, target)
    if isinstance(node, (exp.And, exp.Or, exp.EQ)):
        left = _db_trigger_expression(node.this, exp, event, table, operations, target)
        right = _db_trigger_expression(
            node.expression, exp, event, table, operations, target
        )
        if left is not None and right is not None:
            return {"op": type(node).__name__.upper(), "left": left, "right": right}
        return None
    if isinstance(node, exp.Column):
        return _db_trigger_column(node, event, table, operations, target)
    return None


def _db_trigger_column(column, event, table, operations, target):
    qualifier = column.table.upper()
    if (
        column.db
        or column.catalog
        or qualifier not in {"", "NEW", "OLD"}
        or (qualifier == "NEW" and event == "DELETE")
        or (qualifier == "OLD" and event == "INSERT")
    ):
        return None
    name = column.name.lower()
    declared = {str(c["name"]).strip('"`[]').lower() for c in table["columns"]}
    native_rowid = name == "rowid" and any(
        op.get("op") == "create_table" and op.get("table") == target
        for op in operations
    )
    if name not in declared and not native_rowid:
        return None
    return {"column": name, "scope": qualifier or "TABLE"}


def _db_result(status, gaps, manifest, tables, operations, queries, dialect):
    from hashlib import sha256

    result = {
        "status": status,
        "coverage": {
            "sql_files": sum(x["path"].lower().endswith(".sql") for x in manifest),
            "python_files": sum(x["path"].lower().endswith(".py") for x in manifest),
        },
        "gaps": sorted(set(gaps)),
        "dialect": dialect,
        "parser_identity": None,
        "source_manifest": manifest,
        "tables": tables,
        "operations": operations,
        "queries": queries,
    }
    result["graph_digest"] = sha256(
        json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return result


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


def _db_table_name(table, dialect):
    if table is None:
        return None
    unaliased = table.copy()
    unaliased.set("alias", None)
    return unaliased.sql(dialect=dialect, normalize=False, pretty=False)


def _db_ident(identifier, dialect):
    return identifier.sql(dialect=dialect, normalize=False, pretty=False)


def _db_index_name(index, exp, path, dialect, gaps):
    """Retain absent index identity as a gap while preserving other schema facts."""
    name = index.this
    if isinstance(name, exp.Identifier) and name.name:
        return _db_ident(name, dialect)
    reason = "index_name_omitted" if name is None else "malformed_index_name"
    gaps.append(reason + ":" + path)
    return None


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
                tables[table_name]["indexes"].append(
                    _db_index_fact(
                        index,
                        index_name,
                        statement,
                        exp,
                        dialect,
                        tables[table_name],
                        loc,
                        gaps,
                    )
                )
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


def _db_validate_index_columns(index, exp, table, path, gaps):
    params = index.args.get("params")
    columns = (
        params.args.get("columns") if isinstance(params, exp.IndexParameters) else None
    )
    if not columns or any(
        not isinstance(item, exp.Ordered)
        or not isinstance(item.this, exp.Column)
        or item.this.table
        or item.this.db
        or item.this.catalog
        or not isinstance(item.this.this, exp.Identifier)
        for item in columns
    ):
        gaps.append("unsupported_index_expression:" + path)
        return
    names = {str(c["name"]).strip('"`[]').lower() for c in table["columns"]}
    if any(item.this.name.lower() not in names for item in columns):
        gaps.append("index_column_unresolved:" + path)
    return columns


def _db_index_fact(index, name, statement, exp, dialect, table, loc, gaps):
    columns = _db_validate_index_columns(index, exp, table, loc["path"], gaps) or []
    fact = {
        "name": name,
        "unique": bool(statement.args.get("unique") or index.args.get("unique")),
        "columns": sorted(_db_ident(item.this.this, dialect) for item in columns),
    }
    params = index.args.get("params")
    where = (
        params.args.get("where") if isinstance(params, exp.IndexParameters) else None
    )
    if where is not None:
        fact["partial"] = True
        if not isinstance(where, exp.Where):
            gaps.append("unsupported_index_predicate:" + loc["path"])
            return fact
        known = {
            "_declared_columns": {
                str(c["name"]).strip('"`[]').lower() for c in table["columns"]
            }
        }
        check = _db_column_check_fact(
            exp.CheckColumnConstraint(this=where.this), exp, dialect, known, loc, gaps
        )
        if check is not None:
            fact["predicate_sha256"] = check["expression_sha256"]
    return fact


def _db_empty_table(name):
    return {
        "name": name,
        "columns": [],
        "primary_key": [],
        "foreign_keys": [],
        "unique": [],
        "indexes": [],
    }


def _db_sqlite_type_tokens(statements, sqlglot, text):
    """Preserve original SQLite type tokens before SQLGlot normalizes them."""
    from bisect import bisect_right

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
                column.meta["sqlite_exact_integer_type"] = tokens[
                    index
                ].text.upper() == "INTEGER" and tokens[index + 1].token_type.name in {
                    "PRIMARY_KEY",
                    "NOT",
                    "NULL",
                    "UNIQUE",
                    "CHECK",
                    "REFERENCES",
                    "CONSTRAINT",
                    "COLLATE",
                    "DEFAULT",
                }


def _db_valid_create_items(table_node, items, exp, path, gaps):
    if (
        not isinstance(table_node, exp.Table)
        or not isinstance(table_node.this, exp.Identifier)
        or not table_node.this.name.strip()
    ):
        gaps.append("malformed_create_table:" + path)
        return False
    for item in items:
        if isinstance(item, exp.ColumnDef) and (
            not isinstance(item.this, exp.Identifier) or not item.this.name.strip()
        ):
            gaps.append("malformed_column_name:" + path)
            return False
        if isinstance(item, exp.Constraint) and not item.expressions:
            gaps.append("malformed_table_constraint:" + path)
            return False
        if not isinstance(
            item,
            (
                exp.ColumnDef,
                exp.Constraint,
                exp.PrimaryKey,
                exp.ForeignKey,
                exp.UniqueColumnConstraint,
            ),
        ):
            gaps.append("unsupported_table_element:" + path)
            return False
    return True


def _db_create_table(statement, exp, dialect, loc, tables, operations, gaps):
    table_node = statement.this.this
    items = statement.this.expressions
    if not _db_valid_create_items(table_node, items, exp, loc["path"], gaps):
        return
    table_name = _db_table_name(table_node, dialect)
    if table_name in tables:
        if statement.args.get("exists"):
            operations.append(
                {"op": "create_table_if_not_exists", "table": table_name, "source": loc}
            )
            return
        gaps.append("duplicate_create_table:" + loc["path"])
        return
    table = tables.setdefault(table_name, _db_empty_table(table_name))
    primary_count = sum(
        isinstance(kind, (exp.PrimaryKey, exp.PrimaryKeyColumnConstraint))
        for item in items
        for kind in (
            [part.args.get("kind") for part in item.constraints]
            if isinstance(item, exp.ColumnDef)
            else item.expressions
            if isinstance(item, exp.Constraint)
            else [item]
        )
    )
    if primary_count > 1:
        gaps.append("duplicate_primary_key:" + loc["path"])
    table["_declared_columns"] = {
        item.this.name.lower() for item in items if isinstance(item, exp.ColumnDef)
    }
    for item in items:
        if isinstance(item, exp.ColumnDef):
            _db_column_fact(item, exp, dialect, table, loc, gaps)
        elif isinstance(item, exp.Constraint):
            for constraint in item.expressions:
                _db_constraint_fact(constraint, exp, dialect, table, loc, gaps)
        else:
            _db_constraint_fact(item, exp, dialect, table, loc, gaps)
    _db_table_constraint_references(table, loc, gaps)
    table.pop("_declared_columns")
    table["primary_key"] = sorted(set(table["primary_key"]))
    table["unique"] = sorted(
        {json.dumps(x, separators=(",", ":")): x for x in table["unique"]}.values(),
        key=lambda x: json.dumps(x),
    )
    table["foreign_keys"].sort(key=lambda x: json.dumps(x, sort_keys=True))
    table["columns"].sort(key=lambda x: x["name"])
    operations.append({"op": "create_table", "table": table_name, "source": loc})


def _db_column_fact(column, exp, dialect, table, loc, gaps):
    if not isinstance(column.this, exp.Identifier) or not column.this.name.strip():
        gaps.append("malformed_column_name:" + loc["path"])
        return
    name = _db_ident(column.this, dialect)
    constraints = [c.args.get("kind") for c in column.constraints]
    checks = []
    for constraint in constraints:
        _db_apply_column_constraint(
            constraint,
            column,
            constraints,
            name,
            checks,
            exp,
            dialect,
            table,
            loc,
            gaps,
        )
    table["columns"].append(
        {
            "name": name,
            "type": column.args["kind"].sql(dialect=dialect)
            if column.args.get("kind")
            else None,
            "nullable": not any(
                isinstance(
                    c, (exp.NotNullColumnConstraint, exp.PrimaryKeyColumnConstraint)
                )
                for c in constraints
            ),
            "source": loc,
        }
    )
    if checks:
        table["columns"][-1]["checks"] = checks
    if any(isinstance(c, exp.AutoIncrementColumnConstraint) for c in constraints):
        table["columns"][-1]["autoincrement"] = True


def _db_apply_column_constraint(
    constraint, column, constraints, name, checks, exp, dialect, table, loc, gaps
):
    if isinstance(constraint, exp.PrimaryKeyColumnConstraint):
        table["primary_key"].append(name)
    elif isinstance(constraint, exp.UniqueColumnConstraint):
        table["unique"].append([name])
    elif isinstance(constraint, exp.Reference):
        ref = _db_reference_fact(constraint, [name], exp, dialect, loc, gaps)
        if ref is not None:
            table["foreign_keys"].append(ref)
    elif isinstance(constraint, exp.CheckColumnConstraint):
        check = _db_column_check_fact(constraint, exp, dialect, table, loc, gaps)
        if check is not None:
            checks.append(check)
    elif isinstance(constraint, exp.AutoIncrementColumnConstraint):
        _db_validate_autoincrement(column, constraints, exp, dialect, loc, gaps)
    elif not isinstance(
        constraint, (exp.NotNullColumnConstraint, exp.DefaultColumnConstraint)
    ):
        gaps.append("unsupported_column_constraint:" + loc["path"])


def _db_validate_autoincrement(column, constraints, exp, dialect, loc, gaps):
    primary = [c for c in constraints if isinstance(c, exp.PrimaryKeyColumnConstraint)]
    if (
        dialect != "sqlite"
        or column.meta.get("sqlite_exact_integer_type") is not True
        or len(primary) != 1
        or primary[0].args.get("desc") is True
    ):
        gaps.append("invalid_autoincrement:" + loc["path"])


def _db_column_check_fact(constraint, exp, dialect, table, loc, gaps):
    from hashlib import sha256

    expression = constraint.this
    allowed = (
        exp.Column,
        exp.Identifier,
        exp.Literal,
        exp.In,
        exp.GT,
        exp.GTE,
        exp.LT,
        exp.LTE,
        exp.Between,
        exp.And,
        exp.Or,
        exp.Paren,
        exp.EQ,
        exp.NEQ,
        exp.Is,
        exp.Null,
        exp.Boolean,
        exp.Not,
        exp.Neg,
    )
    if expression is None or any(
        not isinstance(node, allowed) for node in expression.walk()
    ):
        gaps.append("unsupported_check_expression:" + loc["path"])
        return None
    columns = list(expression.find_all(exp.Column))
    if any(
        c.table or c.name.lower() not in table.get("_declared_columns", set())
        for c in columns
    ):
        gaps.append("check_column_unresolved:" + loc["path"])
        return None
    canonical = expression.sql(dialect=dialect, pretty=False)
    return {
        "expression_sha256": sha256(canonical.encode()).hexdigest(),
        "columns": sorted({_db_ident(c.this, dialect) for c in columns}),
        "operators": sorted(
            {
                type(node).__name__
                for node in expression.walk()
                if not isinstance(node, (exp.Column, exp.Identifier, exp.Literal))
            }
        ),
    }


def _db_table_constraint_references(table, loc, gaps):
    names = table["_declared_columns"]
    values = list(table["primary_key"])
    values.extend(name for group in table["unique"] for name in group)
    values.extend(name for item in table["foreign_keys"] for name in item["columns"])
    if any(name.strip('"`[]').lower() not in names for name in values):
        gaps.append("table_constraint_column_unresolved:" + loc["path"])


def _db_constraint_fact(constraint, exp, dialect, table, loc, gaps):
    if isinstance(constraint, exp.PrimaryKey):
        table["primary_key"].extend(
            _db_ident(x, dialect) for x in constraint.expressions
        )
    elif isinstance(constraint, exp.UniqueColumnConstraint):
        schema = constraint.this
        table["unique"].append(
            [_db_ident(x, dialect) for x in schema.expressions]
            if isinstance(schema, exp.Schema)
            else []
        )
    elif isinstance(constraint, exp.ForeignKey):
        columns = constraint.expressions
        if (
            not columns
            or constraint.args.get("options")
            or any(not isinstance(x, exp.Identifier) for x in columns)
        ):
            gaps.append("unsupported_foreign_key:" + loc["path"])
            return
        ref = _db_reference_fact(
            constraint.args.get("reference"),
            [_db_ident(x, dialect) for x in columns],
            exp,
            dialect,
            loc,
            gaps,
        )
        if ref is not None:
            table["foreign_keys"].append(ref)
    else:
        gaps.append("unsupported_table_constraint:" + loc["path"])


def _db_reference_fact(reference, columns, exp, dialect, loc, gaps):
    schema = reference.this if isinstance(reference, exp.Reference) else None
    if (
        not isinstance(schema, exp.Schema)
        or reference.args.get("options")
        or not isinstance(schema.this, exp.Table)
        or not schema.expressions
        or len(schema.expressions) != len(columns)
        or any(not isinstance(x, exp.Identifier) for x in schema.expressions)
    ):
        gaps.append("unsupported_foreign_key:" + loc["path"])
        return None
    return {
        "columns": columns,
        "target_table": _db_table_name(schema.this, dialect),
        "target_columns": [_db_ident(x, dialect) for x in schema.expressions],
    }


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
                {
                    "op": "drop_column",
                    "table": name,
                    "column": column_name,
                    "source": loc,
                }
            )
    elif isinstance(action, exp.RenameColumn):
        old = _db_ident(action.this.this, dialect)
        new = _db_ident(action.args["to"].this, dialect)
        names = {column["name"] for column in table["columns"]}
        if old not in names or new in names:
            gaps.append("rename_column_target_invalid:" + loc["path"])
            return
        _db_rename_column(table, old, new, name, tables)
        operations.append(
            {
                "op": "rename_column",
                "table": name,
                "from": old,
                "to": new,
                "source": loc,
            }
        )
    elif isinstance(action, exp.AlterRename) and isinstance(action.this, exp.Table):
        _db_rename_table(
            name, _db_table_name(action.this, dialect), tables, operations, loc, gaps
        )
    else:
        gaps.append("alter_semantics_incomplete:" + loc["path"])


def _db_remove_column(table, name, tables):
    table["columns"] = [column for column in table["columns"] if column["name"] != name]
    table["primary_key"] = [column for column in table["primary_key"] if column != name]
    table["unique"] = [columns for columns in table["unique"] if name not in columns]
    table["foreign_keys"] = [
        fk for fk in table["foreign_keys"] if name not in fk["columns"]
    ]
    table["indexes"] = [
        index for index in table["indexes"] if name not in index["columns"]
    ]


def _db_rename_column(table, old, new, name, tables):
    for column in table["columns"]:
        if column["name"] == old:
            column["name"] = new
    table["primary_key"] = [
        new if column == old else column for column in table["primary_key"]
    ]
    table["unique"] = [
        [new if column == old else column for column in cols]
        for cols in table["unique"]
    ]
    for fk in table["foreign_keys"]:
        fk["columns"] = [new if column == old else column for column in fk["columns"]]
    for index in table["indexes"]:
        index["columns"] = [
            new if column == old else column for column in index["columns"]
        ]
    for owner in tables.values():
        for fk in owner["foreign_keys"]:
            if fk["target_table"] == name:
                fk["target_columns"] = [
                    new if column == old else column for column in fk["target_columns"]
                ]


def _db_rename_table(old, new, tables, operations, loc, gaps):
    if old not in tables or new in tables:
        gaps.append("rename_table_target_invalid:" + loc["path"])
        return
    table = tables.pop(old)
    table["name"] = new
    tables[new] = table
    for owner in tables.values():
        for fk in owner["foreign_keys"]:
            if fk["target_table"] == old:
                fk["target_table"] = new
    operations.append({"op": "rename_table", "from": old, "to": new, "source": loc})


def _db_drop_statement(statement, exp, dialect, loc, tables, operations, gaps):
    kind = statement.args.get("kind")
    targets = statement.args.get("tables") or []
    if kind == "TABLE":
        for target in targets:
            name = _db_table_name(target, dialect)
            if name not in tables:
                if not statement.args.get("exists"):
                    gaps.append("drop_table_target_unresolved:" + loc["path"])
            else:
                del tables[name]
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


def _db_query_wildcards(statement, exp, dialect, alias_map, path, gaps):
    columns = []
    for projection in statement.args.get("expressions") or []:
        target = None
        if isinstance(projection, exp.Star):
            columns.extend(
                {"table": table, "name": "*", "wildcard": True}
                for table in sorted(set(alias_map.values()))
            )
        elif isinstance(projection, exp.Column) and isinstance(
            projection.this, exp.Star
        ):
            target = alias_map.get(projection.table)
            if target is None:
                gaps.append("unresolved_query_qualifier:" + path)
            else:
                columns.append({"table": target, "name": "*", "wildcard": True})
    return columns


def _db_query(statement, exp, dialect, loc, queries, gaps):
    ctes = {cte.alias_or_name for cte in statement.find_all(exp.CTE)}
    nested = any(select is not statement for select in statement.find_all(exp.Select))
    if ctes or nested:
        gaps.append(
            ("unsupported_cte_scope:" if ctes else "unsupported_nested_query_scope:")
            + loc["path"]
        )
        queries.append(
            {
                "operation": type(statement).__name__.lower(),
                "tables": [],
                "columns": [],
                "source": loc,
            }
        )
        return
    alias_map = {}
    for table in statement.find_all(exp.Table):
        if table.name and table.alias_or_name not in ctes:
            relation = _db_table_name(table, dialect)
            if (
                table.alias_or_name in alias_map
                and alias_map[table.alias_or_name] != relation
            ):
                gaps.append("ambiguous_query_alias:" + loc["path"])
                queries.append(
                    {
                        "operation": type(statement).__name__.lower(),
                        "tables": [],
                        "columns": [],
                        "source": loc,
                    }
                )
                return
            alias_map[table.alias_or_name] = relation
    tables = sorted(set(alias_map.values()))
    columns = _db_query_wildcards(statement, exp, dialect, alias_map, loc["path"], gaps)
    for column in statement.find_all(exp.Column):
        if not column.name or isinstance(column.this, exp.Star):
            continue
        if column.table:
            target = alias_map.get(column.table)
            if target is None:
                gaps.append("unresolved_query_qualifier:" + loc["path"])
                continue
        elif len(tables) == 1:
            target = tables[0]
        else:
            gaps.append("unresolved_query_column_scope:" + loc["path"])
            continue
        columns.append({"table": target, "name": _db_ident(column.this, dialect)})
    queries.append(
        {
            "operation": type(statement).__name__.lower(),
            "tables": tables,
            "columns": sorted(columns, key=lambda x: (x["table"], x["name"])),
            "source": loc,
        }
    )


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
        for node in ast.walk(tree)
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


def _db_python_executed_statement(
    statement,
    exp,
    dialect,
    driver,
    name,
    bindings,
    location,
    queries,
    gaps,
    *,
    parse_sql,
    query,
    read_statement,
):
    if isinstance(statement, (exp.Select, exp.Insert, exp.Update, exp.Delete)):
        _db_python_scoped_query(
            statement,
            exp,
            dialect,
            driver,
            name,
            bindings,
            location,
            queries,
            gaps,
            parse_sql=parse_sql,
            query=query,
            read_statement=read_statement,
        )
    elif (
        driver in {"sqlite", "sqlite_memory", "sqlite_uncertain"}
        and isinstance(statement, exp.Create)
        and (statement.kind == "TABLE")
        and isinstance(statement.this, exp.Schema)
        and (not statement.args.get("exists"))
    ):
        _db_python_scoped_create(
            statement,
            exp,
            dialect,
            name,
            bindings,
            location,
            queries,
            gaps,
            parse_sql=parse_sql,
            query=query,
            read_statement=read_statement,
        )
    else:
        schemas = dict(bindings.get(("sqlite_receiver_schemas",), {}))
        schemas.pop(name, None)
        bindings["sqlite_receiver_schemas",] = schemas
        gaps.append("python_executed_non_query_unsupported:" + location["path"])


def _db_python_scoped_query(
    statement,
    exp,
    dialect,
    driver,
    name,
    bindings,
    location,
    queries,
    gaps,
    *,
    parse_sql,
    query,
    read_statement,
):
    location["kind"] = (
        "sqlite" if driver in {"sqlite_memory", "sqlite_uncertain"} else driver
    ) + "_execute"
    query(statement, exp, dialect, location, queries, gaps)
    if driver == "sqlite_memory":
        queries[-1]["private_schema_only"] = True
    if driver == "sqlite_uncertain" or name in bindings.get(
        ("sqlite_escaped_receivers",), set()
    ):
        queries[-1]["schema_unknown"] = True
    scoped = bindings.get(("sqlite_receiver_schemas",), {}).get(name, {})
    relevant = {
        table: deepcopy(scoped[table])
        for table in queries[-1]["tables"]
        if table in scoped
    }
    if relevant:
        queries[-1]["scoped_tables"] = relevant


def _db_python_scoped_create(
    statement,
    exp,
    dialect,
    name,
    bindings,
    location,
    queries,
    gaps,
    *,
    parse_sql,
    query,
    read_statement,
):
    if name in bindings.get(("sqlite_escaped_receivers",), set()):
        gaps.append("python_connection_escaped_schema_unproven:" + location["path"])
        return
    key = ("sqlite_receiver_schemas",)
    schemas = dict(bindings.get(key, {}))
    local_tables = deepcopy(schemas.get(name, {}))
    read_statement(
        statement,
        exp,
        location["path"],
        location["sha256"],
        location["statement"],
        dialect,
        local_tables,
        [],
        queries,
        gaps,
        line=location["line"],
    )
    schemas[name] = local_tables
    bindings[key] = schemas


def _db_python_sql_literal(node, symbols, shadowed, bindings=None):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and bindings and node.id in bindings:
        return bindings[node.id][0]
    if (
        isinstance(node, ast.Call)
        and _db_python_is_text_call(node, symbols, shadowed)
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
    ):
        return node.args[0].value
    return None


def _db_python_is_text_call(node, symbols, shadowed):
    return _db_python_call(
        node, "sqlalchemy.text", symbols, shadowed
    ) or _db_python_call(node, "sqlalchemy.sql.text", symbols, shadowed)


def _db_python_contains_text(node, symbols, shadowed, bindings=None):
    if isinstance(node, ast.Name) and bindings and node.id in bindings:
        return bindings[node.id][1]
    return any(
        isinstance(child, ast.Call)
        and _db_python_is_text_call(child, symbols, shadowed)
        for child in ast.walk(node)
    )


def _db_python_module_name(path):
    parts = list(Path(path).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _db_python_import_module(current, node):
    if node.level:
        package = current.split(".")[:-1]
        keep = max(0, len(package) - node.level + 1)
        base = package[:keep]
        suffix = node.module.split(".") if node.module else []
        return ".".join(base + suffix)
    return node.module or ""


# SQLite statement execution uses explicit parser and projection callbacks.
