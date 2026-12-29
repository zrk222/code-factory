"""Runtime authorization matrix and tenant-isolation evaluation."""

from __future__ import annotations

import ast
from collections import Counter
from dataclasses import dataclass
import re
from typing import Any

from .runtime_audit_common import (
    exact_keys,
    guarded_lane_evaluator,
    lane_result,
    require_digest,
    require_int,
    require_str,
    require_unique_strings,
)
from .runtime_audit_policy import validate_lane_policy

DENIED_RELATIONS = {"cross_tenant", "anonymous", "revoked_session"}


def _identity_matches(artifact: dict[str, Any], engine: str, version: str) -> bool:
    return (
        artifact["schema"] == "factory.runtime.tenant.v1"
        and artifact["engine"] == engine
        and artifact["engine_version"] == version
    )


def _denial_statuses(config: dict[str, Any]) -> set[int] | None:
    raw = config.get("denial_statuses")
    if not isinstance(raw, list) or not 1 <= len(raw) <= 8:
        return None
    return {
        require_int(item, "config.denial_statuses[]", minimum=100, maximum=599)
        for item in raw
    }


def _validate_tenant_case(
    case: Any, ids: set[str]
) -> tuple[dict[str, Any], str, str, str, str, int, set[str]] | dict[str, Any]:
    if not isinstance(case, dict):
        return lane_result(
            "tenant_isolation",
            "INCOMPLETE",
            "TENANT_CASE_INVALID",
            "A request observation is malformed.",
        )
    exact_keys(
        case,
        {
            "id",
            "surface_id",
            "phase",
            "relation",
            "status",
            "tenant_data_sha256",
            "fields",
            "mutation_effect",
        },
    )
    case_id = require_str(case["id"], "case.id")
    if case_id in ids:
        return lane_result(
            "tenant_isolation",
            "INCOMPLETE",
            "TENANT_DUPLICATE_CASE",
            "Duplicate request IDs make the matrix ambiguous.",
        )
    ids.add(case_id)
    surface_id = require_str(case["surface_id"], "case.surface_id", maximum=128)
    phase = require_str(case["phase"], "case.phase", maximum=32)
    if phase not in {"cold", "warm", "post_revocation"}:
        return lane_result(
            "tenant_isolation",
            "INCOMPLETE",
            "TENANT_PHASE_UNKNOWN",
            "Cold, warm, and post-revocation observations are required.",
        )
    relation = require_str(case["relation"], "case.relation", maximum=32)
    if relation not in DENIED_RELATIONS | {"owner"}:
        return lane_result(
            "tenant_isolation",
            "INCOMPLETE",
            "TENANT_RELATION_UNKNOWN",
            "The authorization relation is not recognized.",
        )
    status = require_int(case["status"], "case.status", minimum=100, maximum=599)
    fields = case["fields"]
    if (
        not isinstance(fields, list)
        or len(fields) > 256
        or not all(isinstance(item, str) for item in fields)
    ):
        return lane_result(
            "tenant_isolation",
            "INCOMPLETE",
            "TENANT_FIELDS_INVALID",
            "Returned field names are malformed.",
        )
    return case, case_id, surface_id, phase, relation, status, set(fields)


def _record_owner_case(
    case_id: str,
    status: int,
    digest: object,
    fields: set[str],
    expected_digest: str,
    required_fields: set[str],
    findings: list[dict[str, Any]],
) -> None:
    observed_digest = digest if isinstance(digest, str) else None
    missing_fields = sorted(required_fields - fields)
    if not 200 <= status < 300 or observed_digest != expected_digest or missing_fields:
        findings.append(
            {
                "id": case_id,
                "code": "OWNER_RESPONSE_MISMATCH",
                "status": status,
                "expected_data_sha256": expected_digest,
                "observed_data_sha256": observed_digest,
                "missing_fields": missing_fields,
            }
        )


def _record_denied_case(
    case: dict[str, Any],
    case_id: str,
    relation: str,
    status: int,
    fields: set[str],
    forbidden: set[str],
    denial_statuses: set[int],
    findings: list[dict[str, Any]],
) -> None:
    leaked = sorted(forbidden & fields)
    digest = case["tenant_data_sha256"]
    if (
        status not in denial_statuses
        or digest not in (None, "")
        or leaked
        or case["mutation_effect"] is not False
    ):
        findings.append(
            {
                "id": case_id,
                "code": "TENANT_BOUNDARY_BYPASS",
                "relation": relation,
                "status": status,
                "leaked_fields": leaked,
                "tenant_data_present": digest not in (None, ""),
                "mutation_effect": case["mutation_effect"],
            }
        )


def _record_tenant_case(
    raw_case: Any,
    forbidden: set[str],
    denial_statuses: set[int],
    keyed: dict[tuple[str, str], set[str]],
    ids: set[str],
    pairs: set[tuple[str, str, str]],
    owner_expectations: dict[str, tuple[str, set[str]]],
    findings: list[dict[str, Any]],
) -> dict[str, Any] | None:
    validated = _validate_tenant_case(raw_case, ids)
    if isinstance(validated, dict):
        return validated
    case, case_id, surface_id, phase, relation, status, fields = validated
    keyed.setdefault((surface_id, phase), set()).add(relation)
    pair = (surface_id, phase, relation)
    if pair in pairs:
        return lane_result(
            "tenant_isolation",
            "INCOMPLETE",
            "TENANT_DUPLICATE_CASE",
            "Repeated surface/relation observations are ambiguous.",
        )
    pairs.add(pair)
    if relation == "owner":
        expected_digest, required_fields = owner_expectations[surface_id]
        _record_owner_case(
            case_id,
            status,
            case["tenant_data_sha256"],
            fields,
            expected_digest,
            required_fields,
            findings,
        )
    else:
        _record_denied_case(
            case,
            case_id,
            relation,
            status,
            fields,
            forbidden,
            denial_statuses,
            findings,
        )
    return None


def _matrix_completion(
    config: dict[str, Any],
    keyed: dict[tuple[str, str], set[str]],
    findings: list[dict[str, Any]],
) -> dict[str, Any] | None:
    expected_paths = {
        (item["id"], phase)
        for item in config["surfaces"]
        for phase in ("cold", "warm", "post_revocation")
    }
    complete = set(keyed) == expected_paths and all(
        relations == DENIED_RELATIONS | {"owner"} for relations in keyed.values()
    )
    if not complete:
        return lane_result(
            "tenant_isolation",
            "INCOMPLETE",
            "TENANT_MATRIX_INCOMPLETE",
            "Every signed surface must exercise owner, cross-tenant, anonymous and revoked-session access.",
            details={
                "missing_surfaces": sorted(expected_paths - set(keyed)),
                "observed_findings": findings,
            },
        )
    return None


@guarded_lane_evaluator("tenant_isolation")
def evaluate_tenant(
    artifact: dict[str, Any],
    config: dict[str, Any],
    *,
    engine: str,
    engine_version: str,
) -> dict[str, Any]:
    """Evaluate owner and denied tenant relations across cold, warm, and post-revocation runtime surfaces."""
    validate_lane_policy("tenant_isolation", config)
    exact_keys(artifact, {"schema", "engine", "engine_version", "cases"})
    if not _identity_matches(artifact, engine, engine_version):
        return lane_result(
            "tenant_isolation",
            "INCOMPLETE",
            "TENANT_IDENTITY_MISMATCH",
            "Authorization evidence is not bound to the signed engine.",
        )
    forbidden = set(
        require_unique_strings(
            config.get("forbidden_fields"),
            "config.forbidden_fields",
            minimum=1,
            maximum=128,
        )
    )
    denial_statuses = _denial_statuses(config)
    if denial_statuses is None:
        return lane_result(
            "tenant_isolation",
            "INCOMPLETE",
            "TENANT_CONFIG_INVALID",
            "Approved denial statuses are missing.",
        )
    cases = artifact["cases"]
    if not isinstance(cases, list) or not 2 <= len(cases) <= 256:
        return lane_result(
            "tenant_isolation",
            "INCOMPLETE",
            "TENANT_MATRIX_INCOMPLETE",
            "Runtime request matrix must contain 2..256 cases.",
        )
    keyed: dict[tuple[str, str], set[str]] = {}
    findings: list[dict[str, Any]] = []
    ids: set[str] = set()
    pairs: set[tuple[str, str, str]] = set()
    owner_expectations = {
        item["id"]: (
            require_digest(item["owner_data_sha256"], "surface.owner_data_sha256"),
            set(item["owner_required_fields"]),
        )
        for item in config["surfaces"]
    }
    for case in cases:
        issue = _record_tenant_case(
            case,
            forbidden,
            denial_statuses,
            keyed,
            ids,
            pairs,
            owner_expectations,
            findings,
        )
        if issue is not None:
            return issue
    incomplete = _matrix_completion(config, keyed, findings)
    if incomplete is not None:
        return incomplete
    if findings:
        return lane_result(
            "tenant_isolation",
            "FAIL",
            "TENANT_ISOLATION_VIOLATION",
            "A real request exposed or changed tenant-scoped data outside approved authorization.",
            details={"findings": findings},
        )
    return lane_result(
        "tenant_isolation",
        "PASS",
        "TENANT_MATRIX_HELD",
        "Cold, warm, and post-revocation boundaries held across every signed runtime surface.",
        details={"cases": len(cases), "surface_phases": len(keyed)},
    )


@dataclass(frozen=True, slots=True)
class SqlSinkFinding:
    node: ast.Call
    rule_id: str
    receiver_kind: str
    driver: str
    proven: bool

    @property
    def lineno(self):
        """Return the original sink line for the captured SQL call."""
        return self.node.lineno


_SQL_VERB = re.compile(r"(?i)^\s*(select|insert|update|delete|with|replace|merge)\b")
_SQL_TEXT = {"sqlalchemy.text", "sqlalchemy.sql.text"}
SQL_EXEC_METHODS = {"execute", "executemany", "executescript", "exec_driver_sql"}
_SQL_DRIVERS = {"sqlite3", "psycopg", "psycopg2", "mysql.connector", "pymysql"}


def _sql_imports(body):
    aliases = {}
    for stmt in body:
        if isinstance(stmt, ast.Import):
            for item in stmt.names:
                name = item.asname or item.name.split(".")[0]
                aliases[name] = item.name if item.asname else name
        elif isinstance(stmt, ast.ImportFrom) and not stmt.level and stmt.module:
            for item in stmt.names:
                aliases[item.asname or item.name] = f"{stmt.module}.{item.name}"
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            aliases.pop(stmt.name, None)
        else:
            for node in ast.walk(stmt):
                if isinstance(node, ast.Name) and isinstance(
                    node.ctx, (ast.Store, ast.Del)
                ):
                    aliases.pop(node.id, None)
    return aliases


def _sql_name(node, aliases):
    if isinstance(node, ast.Name):
        return aliases.get(node.id, "")
    if isinstance(node, ast.Attribute) and (base := _sql_name(node.value, aliases)):
        return f"{base}.{node.attr}"
    return ""


def _sql_rebinding(node):
    """Names that can shadow a module literal, including non-Name bindings."""
    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return node.attr
    if isinstance(node, ast.arg):
        return node.arg
    if isinstance(node, ast.alias):
        return node.asname or node.name.partition(".")[0]
    if isinstance(node, ast.MatchMapping):
        return node.rest
    return getattr(node, "name", None)


def _sql_literal_fragments(tree):
    """Accept a single unconditional string assignment with no competing binding."""
    assignments = {
        stmt.targets[0].id: stmt
        for stmt in tree.body
        if isinstance(stmt, ast.Assign)
        and len(stmt.targets) == 1
        and isinstance(stmt.targets[0], ast.Name)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    }
    if not assignments:
        return {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in {
            "exec",
            "globals",
            "vars",
            "setattr",
        }:
            return {}
        name = _sql_rebinding(node)
        if name == "*":
            return {}
        if name in assignments and assignments[name].targets[0] is not node:
            del assignments[name]
    return {name: stmt.value.value for name, stmt in assignments.items()}


def _sql_expression(node, literals):
    """Extract only the static prefix. Bind arguments never count as interpolation."""
    if isinstance(node, ast.Name) and node.id in literals:
        return literals[node.id], False
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, False
    if isinstance(node, ast.JoinedStr):
        first = node.values[0] if node.values else None
        prefix = first.value if isinstance(first, ast.Constant) else ""
        return prefix, any(
            isinstance(part, ast.FormattedValue)
            and not isinstance(part.value, ast.Constant)
            for part in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        prefix, dynamic = _sql_expression(node.left, literals)
        if (
            isinstance(node.op, ast.Add)
            and isinstance(node.right, ast.Name)
            and node.right.id in literals
        ):
            return prefix, dynamic
        return prefix, dynamic or not isinstance(node.right, ast.Constant)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format" and (node.args or node.keywords):
            return _sql_expression(node.func.value, literals)[0], True
    return "", False


def _sql_statement(node, aliases, queries, literals):
    if isinstance(node, ast.Name):
        return queries.get(node.id)
    wrapped = isinstance(node, ast.Call) and _sql_name(node.func, aliases) in _SQL_TEXT
    if wrapped:
        if len(node.args) != 1 or node.keywords:
            return None
        node = node.args[0]
    prefix, dynamic = _sql_expression(node, literals)
    if dynamic and _SQL_VERB.match(prefix):
        return "SQLI_SQLALCHEMY_TEXT" if wrapped else "SQLI_DYNAMIC_EXECUTE"
    return None


def _sql_receiver(node, aliases, handles):
    if isinstance(node, ast.Name):
        return handles.get(node.id)
    if not isinstance(node, ast.Call):
        return None
    name = _sql_name(node.func, aliases)
    driver, _, method = name.rpartition(".")
    if method == "connect" and driver in _SQL_DRIVERS:
        return "connection", driver, True
    if not isinstance(node.func, ast.Attribute) or node.func.attr != "cursor":
        return None
    owner = _sql_receiver(node.func.value, aliases, handles)
    if owner and owner[0] in {"connection", "param", "generic_db", "local_alias"}:
        kind = "cursor_from_connection" if owner[2] else "cursor_from_alias"
        return kind, owner[1], owner[2]
    return None


def _sql_binding(target, value, aliases, handles, queries, literals):
    if not isinstance(target, ast.Name):
        return
    name = target.id
    receiver = _sql_receiver(value, aliases, handles)
    query = _sql_statement(value, aliases, queries, literals)
    aliases.pop(name, None)
    handles.pop(name, None)
    queries.pop(name, None)
    if query:
        queries[name] = query
    if receiver:
        handles[name] = receiver
    elif isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
        if value.func.id in {"get_conn", "get_connection"} and not _sql_name(
            value.func, aliases
        ):
            handles[name] = ("local_alias", "dbapi", False)


def _sql_call(node, aliases, handles, queries, literals):
    if (
        not isinstance(node.func, ast.Attribute)
        or node.func.attr not in SQL_EXEC_METHODS
    ):
        return None
    if not node.args or isinstance(node.args[0], ast.Starred):
        return None
    receiver = _sql_receiver(node.func.value, aliases, handles)
    if not receiver or not (
        rule := _sql_statement(node.args[0], aliases, queries, literals)
    ):
        return None
    kind, driver, proven = receiver
    if driver == "psycopg2" and kind == "connection":
        return None
    if rule == "SQLI_SQLALCHEMY_TEXT":
        driver = "sqlalchemy"
        if kind == "generic_db":
            kind = "param"
    return SqlSinkFinding(node, rule, kind, driver, proven)


def _sql_clear_bindings(stmt, aliases, handles, queries):
    for node in ast.walk(stmt):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            for mapping in (handles, queries, aliases):
                mapping.pop(node.id, None)


def _sql_branches(stmt, aliases, handles, queries, literals):
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        for mapping in (aliases, handles, queries):
            mapping.pop(stmt.name, None)
        return
    for branch in (getattr(stmt, "body", ()), getattr(stmt, "orelse", ())):
        if isinstance(branch, list):
            yield from _sql_block(
                branch, aliases.copy(), handles.copy(), queries.copy(), literals
            )
    if isinstance(stmt, (ast.Try, ast.TryStar)):
        for handler in stmt.handlers:
            local = handles.copy()
            local.pop(handler.name, None)
            yield from _sql_block(
                handler.body, aliases.copy(), local, queries.copy(), literals
            )
        _sql_clear_bindings(stmt, aliases, handles, queries)
        yield from _sql_block(stmt.finalbody, aliases, handles, queries, literals)
    _sql_clear_bindings(stmt, aliases, handles, queries)


def _sql_block(body, aliases, handles, queries, literals):
    for stmt in body:
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                _sql_binding(
                    item.optional_vars,
                    item.context_expr,
                    aliases,
                    handles,
                    queries,
                    literals,
                )
            yield from _sql_block(stmt.body, aliases, handles, queries, literals)
            continue
        if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)):
            value = stmt.value
            if isinstance(value, ast.Await):
                value = value.value
            if isinstance(value, ast.Call) and (
                hit := _sql_call(value, aliases, handles, queries, literals)
            ):
                yield hit
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = (
                    stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                )
                for target in targets:
                    _sql_binding(target, value, aliases, handles, queries, literals)
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            aliases.update(_sql_imports([stmt]))
        else:
            # Only straight-line bindings are eligible across a control-flow boundary.
            yield from _sql_branches(stmt, aliases, handles, queries, literals)


SQL_PARAMETERS = {
    "sqlite3.Connection": ("connection", "sqlite3"),
    "sqlite3.Cursor": ("cursor", "sqlite3"),
    "psycopg.Connection": ("connection", "psycopg"),
    "psycopg.Cursor": ("cursor", "psycopg"),
    "mysql.connector.MySQLConnection": ("connection", "mysql.connector"),
    "mysql.connector.connection.MySQLConnection": ("connection", "mysql.connector"),
    "mysql.connector.cursor.MySQLCursor": ("cursor", "mysql.connector"),
    "psycopg2.extensions.connection": ("connection", "psycopg2"),
    "psycopg2.extensions.cursor": ("cursor", "psycopg2"),
    "sqlalchemy.engine.Connection": ("connection", "sqlalchemy"),
    "sqlalchemy.orm.Session": ("connection", "sqlalchemy"),
    "sqlalchemy.Connection": ("connection", "sqlalchemy"),
}


def scan_python_sql_alias_and_orm_sinks(tree: ast.Module, *, scopes=None):
    """Require SQL-shaped interpolation and a bounded receiver origin."""
    imports = _sql_imports(tree.body)
    literals = _sql_literal_fragments(tree)
    hits = []
    for scope in ast.walk(tree) if scopes is None else scopes:
        if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        aliases = imports.copy()
        handles = {}
        args = scope.args
        for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
            if binding := SQL_PARAMETERS.get(_sql_name(arg.annotation, imports)):
                handles[arg.arg] = (*binding, True)
            aliases.pop(arg.arg, None)
            if arg.annotation is None and arg.arg in {
                "conn",
                "connection",
                "cursor",
                "cur",
                "session",
                "db",
            }:
                # A generic name alone establishes no connection or cursor role.
                kind = "generic_db" if arg.arg in {"db", "session"} else "param"
                handles[arg.arg] = (kind, "dbapi", False)
        hits.extend(_sql_block(scope.body, aliases, handles, {}, literals))
    return hits, []


def _sql_literal_suffix(call, escaped):
    """Accept only a direct local string literal proven at this invocation."""
    match call.args[0]:
        case ast.BinOp(ast.Constant(str()), ast.Add(), ast.Name(name)):
            pass
        case _:
            return False
    scope = getattr(call, "_security_lexical_scope", None)
    statement = getattr(call, "_security_flow_statement", None)
    # A loop can visit this call more than once. An inline receiver can rebind
    # the suffix after the statement's entry facts were captured.
    if (
        name in escaped
        or name not in getattr(scope, "_security_local_names", ())
        or getattr(statement, "_security_parent", None) is not scope
        or getattr(statement, "value", None) is not call
        or not isinstance(call.func.value, ast.Name)
    ):
        return False
    value = (getattr(call, "_security_structural_values", None) or {}).get(name)
    return (
        value is not None
        and value.scalar_kind == "text"
        and not (
            value.unknown or value.content_unknown or value.roots or value.class_roots
        )
        and len(value.trace) == 1
        and value.trace[0][0] == "CONSTANT"
    )


def sql_alias_findings(tree, scopes, relative, make_finding):
    """Project scoped SQL sinks into findings with explicit receiver provenance."""
    hits, _ = scan_python_sql_alias_and_orm_sinks(tree, scopes=scopes)
    if not hits:
        return
    escaped = {
        name for n in ast.walk(tree) if isinstance(n, ast.Nonlocal) for name in n.names
    }
    for hit in hits:
        if _sql_literal_suffix(hit.node, escaped):
            continue
        provenance = "proven" if hit.proven else "heuristic"
        yield make_finding(
            "SECURITY_SQL_INJECTION",
            relative,
            hit.node,
            f"Interpolated SQL reaches a {provenance} {hit.driver} sink. "
            "Bind values separately.",
            "HIGH" if hit.proven else "MEDIUM",
            call=f"{hit.driver}.{hit.node.func.attr}",
            provenance=provenance,
            receiver_kind=hit.receiver_kind,
            rule_id=hit.rule_id,
        )


def _db_sqlite_helpers():
    return (
        _db_sqlite_helpers,
        _db_sqlite_path,
        _db_sqlite_producer,
        _db_sqlite_block,
        _db_sqlite_observe,
        _db_sqlite_catalog,
        _db_sqlite_migration,
        _db_sqlite_pragmas,
        _db_sqlite_owned,
        _db_sqlite_contracts,
        _db_sqlite_project,
        _db_sqlite_finish,
    )


def _db_sqlite_path(expr, definitions, functions, depth=0):
    """Identify a local path producer through a bounded, read-only URI conversion."""
    if depth > 16:
        return None

    def owner(node):
        return _db_sqlite_path(node, definitions, functions, depth + 1)

    match expr:
        case ast.Name(name) if name in definitions:
            return owner(definitions[name])
        case ast.BinOp(base, ast.Add(), ast.Constant("?mode=ro")):
            return owner(base)
        case ast.Call(ast.Attribute(base, "as_uri" | "resolve" | "absolute"), [], []):
            return owner(base)
        case ast.Call(ast.Name("str" | "Path"), [base], []):
            return owner(base)
        case ast.BinOp(base, ast.Div(), ast.Constant(str() as filename)):
            prefix = owner(base)
            return (prefix, filename) if prefix else None
        case ast.Call(ast.Name(factory), [ast.Name()], options) if factory in functions:
            return _db_sqlite_producer(functions[factory], options, owner(expr.args[0]))
        case ast.Name(name):
            return name
    return None


def _db_sqlite_producer(fn, options, supplied):
    if fn.decorator_list or not supplied:
        return None
    match options:
        case [] | [ast.keyword("create", ast.Constant(False))]:
            results = [n.value for n in ast.walk(fn) if isinstance(n, ast.Return)]
            if len(results) == 1 and isinstance(results[0], (ast.Name, ast.BinOp)):
                return fn.name, supplied
    return None


def _db_sqlite_pragmas(function):
    """Only direct, literal PRAGMA helpers can receive a connection without an escape."""
    if function.decorator_list or len(function.args.args) != 1:
        return ()
    name = function.args.args[0].arg
    nodes = tuple(ast.walk(function))
    calls = []
    for node in nodes:
        match node:
            case ast.Call(
                ast.Attribute(
                    ast.Call(
                        ast.Attribute(ast.Name(var), "execute"),
                        [ast.Constant(str() as sql)],
                        [],
                    ) as query,
                    "fetchone" | "fetchall",
                ),
                [],
                [],
            ) if var == name:
                if not re.fullmatch(
                    r"PRAGMA (user_version|journal_mode(?:=WAL)?)", sql, re.I
                ):
                    return ()
                calls.append(query)
    if len(calls) != sum(isinstance(n, ast.Name) and n.id == name for n in nodes):
        return ()
    return calls


def _db_sqlite_block(item, env, definitions, functions):
    """Match a locally proved producer or a literal closing(connect(path)) block."""
    symbols, shadowed, connect, owners = env
    target, expr = item.optional_vars, item.context_expr
    if not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name):
        return None, None
    key = expr.func.id
    if key in owners:
        group, pair = owners[key]
        if pair:
            if not isinstance(target, ast.Tuple) or len(target.elts) != 2:
                return None, None
            target = target.elts[0]
        return target, group
    if symbols.get(key) == "contextlib.closing" and key not in shadowed:
        match expr:
            case ast.Call(_, [db], []) if connect(db, symbols, shadowed) and db.args:
                group = _db_sqlite_path(db.args[0], definitions, functions)
                if isinstance(group, tuple):
                    return target, group
    return None, None


def _db_sqlite_observe(block, fn, name, group, claims, owners, unsafe):
    functions, _, managers = claims["local"]
    for call in ast.walk(block):
        match call:
            case ast.Call(ast.Attribute(ast.Name(var), "execute" | "executemany")) if (
                var == name
            ):
                effects = (
                    ast.Call,
                    ast.Await,
                    ast.NamedExpr,
                    ast.Yield,
                    ast.YieldFrom,
                    ast.Starred,
                )
                if (
                    not call.keywords
                    and 1 <= len(call.args) <= 2
                    and not any(
                        isinstance(n, effects)
                        for arg in call.args
                        for n in ast.walk(arg)
                    )
                ):
                    claims["receivers"][call] = group
            case ast.Call(
                ast.Name("hasattr"), [ast.Name(var), ast.Constant("setlimit")], []
            ) if var == name and "hasattr" not in unsafe:
                claims["helpers"].add(call)
            case ast.Call(ast.Name(helper), [ast.Name(var)], []) if (
                var == name and helper in functions
            ):
                if controls := _db_sqlite_pragmas(functions[helper]):
                    claims["helpers"].add(call)
                    claims["receivers"].update(dict.fromkeys(controls, group))
            case ast.Yield(value) if len(fn.decorator_list) == 1:
                deco = fn.decorator_list[0]
                if not isinstance(deco, ast.Name) or deco.id not in managers:
                    continue
                pair = isinstance(value, ast.Tuple) and len(value.elts) == 2
                result = value.elts[0] if pair else value
                if isinstance(result, ast.Name) and result.id == name:
                    owners[fn.name] = group, pair


def _db_sqlite_catalog(tree, symbols, shadowed, claims):
    nodes = tuple(ast.walk(tree))
    unsafe = {
        n.id
        for n in nodes
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)
    }
    unsafe.update(n.arg for n in nodes if isinstance(n, ast.arg))
    unsafe.update(n.asname or n.name for n in nodes if isinstance(n, ast.alias))
    counts = Counter(n.name for n in nodes if hasattr(n, "name"))
    functions = {
        fn.name: fn
        for fn in tree.body
        if isinstance(fn, ast.FunctionDef)
        and fn.name not in unsafe
        and counts[fn.name] == 1
    }
    parents = {c: n for n in nodes for c in ast.iter_child_nodes(n)}
    managers = {
        k
        for k, v in symbols.items()
        if v == "contextlib.contextmanager" and k not in shadowed
    }
    claims["local"] = functions, parents, managers
    return functions, unsafe


def _db_sqlite_owned(tree, symbols, shadowed, api, claims):
    """Keep path-backed context manager contracts local to one immutable module."""
    functions, unsafe = _db_sqlite_catalog(tree, symbols, shadowed, claims)
    owners = {}
    env = symbols, shadowed, api._db_python_sqlite_connect, owners
    nested = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
    for fn in functions.values():
        local = tuple(ast.walk(fn))
        blocks = [n for n in local if isinstance(n, ast.With)]
        if not blocks or any(isinstance(n, nested) and n is not fn for n in local):
            continue
        if sum(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in local) > 1:
            continue
        assignments = claims["provider"]._db_sqlite_assignments(api, local, set())
        definitions = {key: node.value for key, node in assignments.items()}
        writes = Counter(
            n.id
            for n in local
            if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)
        )
        for block in blocks:
            for item in block.items:
                target, group = _db_sqlite_block(item, env, definitions, functions)
                if isinstance(target, ast.Name) and writes[target.id] == 1:
                    _db_sqlite_observe(
                        block, fn, target.id, group, claims, owners, unsafe
                    )


def _db_sqlite_contracts(tree, symbols, shadowed, provider, api):
    if not provider or not any(
        v == "sqlite3" and k not in shadowed for k, v in symbols.items()
    ):
        return None
    receivers, statements = provider._db_sqlite_evidence(api, tree, symbols, shadowed)
    claims = dict(receivers=receivers, statements=statements, provider=provider)
    claims.update(helpers=set(), models={}, queries=[])
    _db_sqlite_owned(tree, symbols, shadowed, api, claims)
    return claims


def _db_sqlite_migration(claims, call, stmt, exp):
    """Admit unconditional DDL or a literal schema-version-zero migration."""
    if not isinstance(stmt, (exp.Create, exp.Alter)):
        return not isinstance(stmt, exp.Drop)
    functions, parents, _ = claims["local"]
    if claims["provider"]._db_sqlite_declaration_path(call, parents):
        return True
    branch = parents[parents[call]]
    if (
        not isinstance(branch, ast.If)
        or branch.orelse
        or parents[call] not in branch.body
    ):
        return False
    match branch.test:
        case ast.Compare(
            ast.Call(ast.Name(fn), [ast.Name(var)], []) as check,
            [ast.Eq()],
            [ast.Constant(0)],
        ) if check in claims["helpers"]:
            controls = _db_sqlite_pragmas(functions[fn])
            return (
                var == getattr(call.func.value, "id", None)
                and len(controls) == 1
                and controls[0].args[0].value.upper() == "PRAGMA USER_VERSION"
            )
    return False


def _db_sqlite_project(claims, call, source, queries, gaps, parse, read, control):
    """Parse each closed alternative on its original receiver and source line."""
    path, digest, workspace_dialect, sqlglot, exp = source
    group = claims["receivers"][call]
    texts = claims["statements"].get(call)
    if texts is None and call.args and isinstance(call.args[0], ast.Constant):
        texts = (call.args[0].value,)
    if not texts or len(texts) > 128 or not all(isinstance(t, str) for t in texts):
        gaps.append("python_dynamic_or_unwrapped_sql:" + path)
        return
    tables = claims["models"].setdefault(group, {})
    for index, text in enumerate(texts, 1):
        if control(
            text, path, digest, call.lineno, queries
        ) or text.strip().upper() in {"COMMIT", "ROLLBACK"}:
            continue
        try:
            batch = parse(sqlglot, text, "sqlite")
        except (sqlglot.errors.ParseError, sqlglot.errors.TokenError):
            gaps.append("python_sql_parse_error:" + path)
            continue
        if len(batch) != 1:
            gaps.append("python_sqlite_multiple_statements_unsupported:" + path)
            continue
        stmt = batch[0]
        if (
            not _db_sqlite_migration(claims, call, stmt, exp)
            or call.func.attr == "executemany"
            and not isinstance(stmt, (exp.Insert, exp.Update, exp.Delete))
        ):
            gaps.append("python_connection_method_unsupported:" + path)
            continue
        prior = len(queries)
        cte = claims["provider"]._db_sqlite_cte
        if stmt.args.get("with_") and (fact := cte(stmt, exp)):
            fact["source"] = dict(
                path=path, sha256=digest, line=call.lineno, statement=index
            )
            queries.append(fact)
        else:
            source = stmt, exp, path, digest, index, "sqlite"
            read(*source, tables, [], queries, gaps, line=call.lineno)
        for row in queries[prior:]:
            row["source"]["kind"] = "sqlite_execute"
            claims["queries"].append((group, row, workspace_dialect))


def _db_sqlite_finish(claims, validate, gaps):
    """Validate only the tables declared by the same connection owner."""
    if not claims:
        return
    for tables in claims["models"].values():
        validate(tables, [], gaps)
    for group, row, dialect in claims["queries"]:
        if dialect != "sqlite":
            row["schema_unknown"] = True
        model = claims["models"][group]
        relevant = {name: model[name] for name in row["tables"] if name in model}
        if relevant:
            row["scoped_tables"] = relevant
