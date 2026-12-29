"""Isolated migration, reader compatibility and data-integrity evaluation."""

from __future__ import annotations

import ast
import re
from typing import Any

from .test_callback_closure import _db_sqlite_mutated

from .runtime_audit_common import (
    exact_keys,
    guarded_lane_evaluator,
    lane_result,
    require_int,
    require_number,
    require_str,
    require_unique_strings,
)
from .runtime_audit_policy import validate_lane_policy


def _incomplete(code: str, message: str) -> dict[str, Any]:
    return lane_result("migration_integrity", "INCOMPLETE", code, message)


def _validate_identity(artifact: dict[str, Any], engine: str, version: str):
    if (
        artifact["schema"] != "factory.runtime.migration.v1"
        or artifact["engine"] != engine
        or artifact["engine_version"] != version
    ):
        return _incomplete(
            "MIGRATION_IDENTITY_MISMATCH",
            "Migration evidence is not bound to the signed engine.",
        )
    if artifact["isolated"] is not True:
        return _incomplete(
            "MIGRATION_NOT_ISOLATED",
            "The rehearsal did not attest an isolated database target.",
        )
    return None


def _schema_digests(artifact: dict[str, Any], config: dict[str, Any]):
    expected_after = require_str(
        config.get("expected_after_schema_sha256"),
        "config.expected_after_schema_sha256",
        minimum=64,
        maximum=64,
    )
    before = require_str(
        artifact["before_schema_sha256"], "before_schema_sha256", minimum=64, maximum=64
    )
    after = require_str(
        artifact["after_schema_sha256"], "after_schema_sha256", minimum=64, maximum=64
    )
    if before != config["before_schema_sha256"]:
        return None, _incomplete(
            "MIGRATION_BASELINE_MISMATCH",
            "The rehearsal did not begin from the approved schema.",
        )
    return (before, after, expected_after), None


def _digest_item(item: Any, values: dict[str, str], expected: bool):
    digest_key = "expected_sha256" if expected else "actual_sha256"
    id_key = "config.invariant.id" if expected else "invariant.id"
    duplicate = (
        "Invariant IDs must be unique."
        if expected
        else "Observed invariant IDs must be unique."
    )
    malformed = (
        "A signed invariant is malformed."
        if expected
        else "An invariant result is malformed."
    )
    if not isinstance(item, dict):
        return _incomplete("MIGRATION_INVARIANT_INVALID", malformed)
    exact_keys(item, {"id", digest_key})
    item_id = require_str(item["id"], id_key)
    if item_id in values:
        return _incomplete("MIGRATION_DUPLICATE_INVARIANT", duplicate)
    values[item_id] = require_str(
        item[digest_key], f"invariant.{digest_key}", minimum=64, maximum=64
    )
    return None


def _digest_map(items: Any, *, expected: bool):
    source_name = "signed data invariants" if expected else "Invariant query evidence"
    if not isinstance(items, list) or not 1 <= len(items) <= 256:
        return None, _incomplete(
            "MIGRATION_INVARIANTS_MISSING", f"{source_name} are absent."
        )
    values: dict[str, str] = {}
    for item in items:
        result = _digest_item(item, values, expected)
        if result:
            return None, result
    return values, None


def _record_count_losses(counts: Any, config: dict[str, Any]):
    if not isinstance(counts, list) or not 1 <= len(counts) <= 256:
        return None, _incomplete(
            "MIGRATION_COUNTS_MISSING", "Record-count comparisons are absent."
        )
    losses: list[dict[str, Any]] = []
    tables: set[str] = set()
    expected = {item["id"]: item for item in config["tables"]}
    for item in counts:
        if not isinstance(item, dict):
            return None, _incomplete(
                "MIGRATION_COUNT_INVALID", "A record-count comparison is malformed."
            )
        exact_keys(item, {"table", "before", "after"})
        table = require_str(item["table"], "record_count.table")
        if table in tables:
            return None, _incomplete(
                "MIGRATION_DUPLICATE_COUNT", "Record-count tables must be unique."
            )
        tables.add(table)
        old = require_int(
            item["before"], "record_count.before", minimum=0, maximum=10**12
        )
        new = require_int(
            item["after"], "record_count.after", minimum=0, maximum=10**12
        )
        approved = expected.get(table)
        if approved is None or (old, new) != (approved["before"], approved["after"]):
            losses.append({"table": table, "before": old, "after": new})
    if tables != set(expected):
        return None, _incomplete(
            "MIGRATION_COUNTS_MISSING", "Not all approved tables were checked."
        )
    return losses, None


def _reader_recovery(artifact: dict[str, Any], config: dict[str, Any]):
    readers, recovery = artifact["readers"], artifact["recovery"]
    if not isinstance(readers, dict) or not isinstance(recovery, dict):
        return None, _incomplete(
            "MIGRATION_REHEARSAL_INCOMPLETE", "Reader or recovery evidence is missing."
        )
    exact_keys(readers, {"old", "new"})
    exact_keys(recovery, {"strategy", "exercised", "succeeded"})
    strategy = recovery.get("strategy")
    if strategy != config["recovery_strategy"]:
        return None, _incomplete(
            "MIGRATION_RECOVERY_MISSING",
            "Recovery strategy must be rollback or forward_fix.",
        )
    return (readers, recovery, strategy), None


def _migration_failures(
    artifact,
    config,
    expected,
    actual,
    missing,
    losses,
    readers,
    recovery,
    after,
    expected_after,
):
    violations = require_int(
        artifact["integrity_violations"],
        "integrity_violations",
        minimum=0,
        maximum=1_000_000,
    )
    catalog = require_unique_strings(
        artifact["catalog_objects"], "catalog_objects", minimum=1, maximum=256
    )
    invalid_catalog = require_unique_strings(
        artifact["invalid_catalog_objects"],
        "invalid_catalog_objects",
        minimum=0,
        maximum=256,
    )
    missing_catalog = sorted(set(config["required_catalog_objects"]) - set(catalog))
    lock_wait = require_number(artifact["lock_wait_seconds"], "lock_wait_seconds")
    failures = {
        "after_schema_mismatch": after != expected_after,
        "history_invalid": artifact["history_valid"] is not True,
        "drift_detected": artifact["drift_detected"] is not False,
        "missing_invariants": missing,
        "invariant_failures": sorted(
            key for key, value in expected.items() if actual.get(key) != value
        ),
        "unexpected_invariants": sorted(set(actual) - set(expected)),
        "record_loss": losses,
        "integrity_violations": violations,
        "old_reader": readers.get("old"),
        "new_reader": readers.get("new"),
        "recovery": recovery,
        "missing_catalog_objects": missing_catalog,
        "invalid_catalog_objects": invalid_catalog,
        "lock_wait_seconds": lock_wait,
    }
    return failures


def _migration_failed_integrity(failures):
    if failures["after_schema_mismatch"] or failures["history_invalid"]:
        return True
    if failures["drift_detected"] or failures["missing_invariants"]:
        return True
    if failures["invariant_failures"] or failures["unexpected_invariants"]:
        return True
    if failures["record_loss"] or failures["integrity_violations"]:
        return True
    return False


def _migration_failed_compatibility(failures, config):
    if failures["old_reader"] is not True or failures["new_reader"] is not True:
        return True
    recovery = failures["recovery"]
    if recovery.get("exercised") is not True or recovery.get("succeeded") is not True:
        return True
    if failures["missing_catalog_objects"] or failures["invalid_catalog_objects"]:
        return True
    return bool(
        failures["missing_catalog_objects"]
        or failures["invalid_catalog_objects"]
        or failures["lock_wait_seconds"] > config["max_lock_wait_seconds"]
    )


def _migration_failed(failures, config):
    return _migration_failed_integrity(failures) or _migration_failed_compatibility(
        failures, config
    )


def _migration_result(
    before, after, expected_after, expected, counts, strategy, failures, failed
):
    if failed:
        return lane_result(
            "migration_integrity",
            "FAIL",
            "MIGRATION_INTEGRITY_VIOLATION",
            "The rehearsal found schema drift, data loss, broken readers, or unproven recovery.",
            details={"before_schema_sha256": before, **failures},
        )
    return lane_result(
        "migration_integrity",
        "PASS",
        "MIGRATION_REHEARSAL_HELD",
        "The isolated migration preserved approved data invariants, both readers and recovery.",
        details={
            "before_schema_sha256": before,
            "after_schema_sha256": after,
            "invariants": len(expected),
            "record_counts": len(counts),
            "recovery_strategy": strategy,
        },
    )


@guarded_lane_evaluator("migration_integrity")
def evaluate_migration(
    artifact: dict[str, Any],
    config: dict[str, Any],
    *,
    engine: str,
    engine_version: str,
) -> dict[str, Any]:
    """Evaluate isolated migration integrity, compatibility, catalog, locks, and recovery."""
    validate_lane_policy("migration_integrity", config)
    exact_keys(
        artifact,
        {
            "schema",
            "engine",
            "engine_version",
            "isolated",
            "before_schema_sha256",
            "after_schema_sha256",
            "history_valid",
            "drift_detected",
            "invariants",
            "record_counts",
            "integrity_violations",
            "readers",
            "recovery",
            "catalog_objects",
            "invalid_catalog_objects",
            "lock_wait_seconds",
        },
    )
    result = _validate_identity(artifact, engine, engine_version)
    if result:
        return result
    digests, result = _schema_digests(artifact, config)
    if result:
        return result
    before, after, expected_after = digests
    expected, result = _digest_map(config.get("invariants"), expected=True)
    if result:
        return result
    actual, result = _digest_map(artifact["invariants"], expected=False)
    if result:
        return result
    losses, result = _record_count_losses(artifact["record_counts"], config)
    if result:
        return result
    reader_data, result = _reader_recovery(artifact, config)
    if result:
        return result
    readers, recovery, strategy = reader_data
    missing = sorted(set(expected) - set(actual))
    failures = _migration_failures(
        artifact,
        config,
        expected,
        actual,
        missing,
        losses,
        readers,
        recovery,
        after,
        expected_after,
    )
    return _migration_result(
        before,
        after,
        expected_after,
        expected,
        artifact["record_counts"],
        strategy,
        failures,
        _migration_failed(failures, config),
    )


def _db_sqlite_assignments(api, nodes, arguments):
    """Keep simple assignments with no competing writes in this scope."""
    assigned, written, blocked = {}, set(), set(arguments)
    for node in nodes:
        match node:
            case ast.Name(name, ast.Store() | ast.Del()):
                if name in written:
                    blocked.add(name)
                written.add(name)
            case ast.Assign([ast.Name(name)]):
                assigned[name] = node
            case ast.Import() | ast.ImportFrom():
                blocked.update(api._db_python_import_names(node))
            case ast.Global(names) | ast.Nonlocal(names):
                blocked.update(names)
            case (
                ast.FunctionDef()
                | ast.AsyncFunctionDef()
                | ast.ClassDef()
                | ast.ExceptHandler()
                | ast.MatchAs()
                | ast.MatchStar()
            ):
                blocked.add(node.name)
    return {key: value for key, value in assigned.items() if key not in blocked}


def _db_sqlite_constants(tree, candidates):
    statements = {}
    for name, node in candidates.items():
        if node not in tree.body or not isinstance(node.value, ast.Tuple):
            continue
        values = node.value.elts
        if 0 < len(values) <= 64 and all(
            isinstance(x, ast.Constant) and isinstance(x.value, str) for x in values
        ):
            statements[name] = tuple(x.value for x in values)
    return statements


def _db_sqlite_lexical_nodes(fn):
    pending = list(fn.body)
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
        ):
            pending.extend(ast.iter_child_nodes(node))


def _db_sqlite_scope(api, fn):
    nodes = list(_db_sqlite_lexical_nodes(fn))
    names = api._db_python_argument_names(fn.args)
    writes, _ = api._db_python_write_names(ast.Module(body=fn.body, type_ignores=[]))
    assignments = _db_sqlite_assignments(api, nodes, names)
    return nodes, assignments, writes, names | writes


def _db_sqlite_annotation(arg, symbols, blocked):
    match arg.annotation:
        case ast.Name(name):
            return name not in blocked and symbols.get(name) == "sqlite3.Connection"
        case ast.Attribute(ast.Name(name), "Connection"):
            return name not in blocked and symbols.get(name) == "sqlite3"
    return False


def _db_sqlite_parameters(fn, symbols, blocked, writes):
    return {
        arg.arg
        for arg in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)
        if arg.arg not in writes and _db_sqlite_annotation(arg, symbols, blocked)
    }


def _db_sqlite_precedes(statement, node, parents):
    """Require the assignment on the straight-line path to this specific use."""
    enclosing = parents[statement]
    while parents.get(node) is not None and parents[node] is not enclosing:
        node = parents[node]
    body = getattr(enclosing, "body", ())
    return (
        isinstance(body, list)
        and node in body
        and statement in body
        and body.index(statement) < body.index(node)
    )


def _db_sqlite_factory(api, fn, symbols, blocked, nodes, assignments, parents):
    if fn.decorator_list or any(
        isinstance(n, (ast.Yield, ast.YieldFrom)) for n in nodes
    ):
        return None
    returns = [n for n in nodes if isinstance(n, ast.Return) and n.value is not None]
    returns = [
        n
        for n in returns
        if not (isinstance(n.value, ast.Constant) and n.value.value is None)
    ]
    if len(returns) != 1:
        return None
    result = returns[0].value
    if isinstance(result, ast.Name):
        assign = assignments.get(result.id)
        if not assign or not (
            _db_sqlite_precedes(assign, result, parents)
            or _db_sqlite_try_open(assign, result, parents)
        ):
            return None
        result = assign.value
    if api._db_python_sqlite_connect(result, symbols, blocked):
        return result.args[0]


def _db_sqlite_path(path):
    """Match a filename field shared by direct writes and URI read-only opens."""
    match path:
        case ast.JoinedStr(
            [ast.FormattedValue(expr, -1, None), ast.Constant("?mode=ro")]
        ):
            match expr:
                case ast.Call(ast.Attribute(target, "as_uri"), [], []):
                    path = target
                case _:
                    return None
        case ast.Call(ast.Name("str"), [target], []):
            path = target
    match path:
        case ast.Call(ast.Attribute(target, "resolve"), [], []):
            path = target
    match path:
        case ast.Attribute(ast.Name("self"), field):
            return "field:" + field
        case ast.Name(name):
            return "argument:" + name


def _db_sqlite_origin(
    api, call, owner, function, factories, symbols, blocked, *, with_item=False
):
    if not isinstance(call, ast.Call) or any(kw.arg is None for kw in call.keywords):
        return None
    if api._db_python_sqlite_connect(call, symbols, blocked):
        origin = factories.get((owner, function))
        return origin if owner and origin == _db_sqlite_path(call.args[0]) else None
    match call:
        case ast.Call(ast.Name(name), [path], _) if name not in blocked:
            if factories.get(("", name)):
                return _db_sqlite_path(path)
        case ast.Call(ast.Attribute(ast.Name("self"), method), [], []) if owner:
            if with_item and (owner, method, True) in factories:
                return factories[owner, method, True]
            return factories.get((owner, method))


def _db_sqlite_loop(call, names, constants, parents):
    expr = parents[call]
    match parents.get(expr):
        case ast.For(ast.Name(var), ast.Name(seq), [ast.Expr(body)], _):
            if body is call and var == call.args[0].id and seq not in names:
                return constants.get(seq)


def _db_sqlite_placeholder(call, assignments, parents):
    """Only a bound IN list generated entirely from literal question marks."""
    match call.args:
        case [
            ast.JoinedStr(
                [
                    ast.Constant(before),
                    ast.FormattedValue(ast.Name(name), -1, None),
                    ast.Constant(after),
                ]
            ),
            ast.Name(keys),
        ]:
            if not re.search(r"\bIN\s*\(\s*$", before, re.I) or after.strip() != ")":
                return None
            stmt = assignments.get(name)
            if stmt and _db_sqlite_precedes(stmt, call, parents):
                if _db_sqlite_mark_list(stmt.value, keys):
                    return (before + "?" + after,)


def _db_sqlite_mark_list(node, parameter):
    match node:
        case ast.Call(
            ast.Attribute(ast.Constant(","), "join"),
            [ast.GeneratorExp(ast.Constant("?"), [loop])],
            [],
        ):
            return (
                isinstance(loop.iter, ast.Name)
                and loop.iter.id == parameter
                and isinstance(loop.target, ast.Name)
                and not loop.ifs
                and not loop.is_async
            )
    return False


def _db_sqlite_text(call, names, constants, assignments, parents):
    arg = call.args[0]
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return (arg.value,)
    if isinstance(arg, ast.Name) and len(call.args) == 1:
        return _db_sqlite_loop(call, names, constants, parents)
    if isinstance(arg, ast.JoinedStr):
        return _db_sqlite_placeholder(call, assignments, parents)


def _db_sqlite_definitions(api, body):
    """Only an unambiguous top-level declaration can supply an opener."""
    defs, others, duplicate = {}, [], set()
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            if node.name in defs:
                duplicate.add(node.name)
            defs[node.name] = node
        else:
            others.append(node)
    changed, _ = api._db_python_write_names(ast.Module(body=others, type_ignores=[]))
    return [n for name, n in defs.items() if name not in changed | duplicate]


def _db_sqlite_methods(api, tree):
    for cls in _db_sqlite_definitions(api, tree.body):
        if isinstance(cls, ast.FunctionDef):
            yield "", cls
        elif not (cls.decorator_list or cls.keywords or cls.bases):
            for method in _db_sqlite_definitions(api, cls.body):
                if isinstance(method, ast.FunctionDef):
                    yield cls.name, method


def _db_sqlite_field(owner, fn, arguments, mutated, connect):
    if owner and fn.name == "__init__":
        for stmt in fn.body:
            match stmt:
                case ast.Assign(
                    [ast.Attribute(ast.Name("self"), attr) as field], value
                ):
                    bound = isinstance(value, ast.Name) and value.id in arguments
                    if mutated.get(attr) is field and (bound or connect(value)):
                        yield attr


def _db_sqlite_forwarded(owner, fn, path, writes):
    args = fn.args.posonlyargs + fn.args.args
    if not args or args[0].arg in writes:
        return None
    if owner:
        if len(args) == 1 and args[0].arg == "self":
            return _db_sqlite_path(path)
    elif isinstance(path, ast.Name) and path.id == args[0].arg:
        return "argument:" + path.id


def _db_sqlite_callable(fn, symbols, blocked):
    if not fn.decorator_list:
        return True
    if len(fn.decorator_list) != 1 or not isinstance(fn.decorator_list[0], ast.Name):
        return False
    name = fn.decorator_list[0].id
    return name not in blocked and (
        name == "staticmethod" or symbols.get(name) == "contextlib.contextmanager"
    )


def _db_sqlite_try_open(assign, result, parents):
    block = parents[assign]
    if not isinstance(block, ast.Try) or block.body != [assign]:
        return False
    return (
        not block.orelse
        and not block.finalbody
        and _db_sqlite_precedes(block, result, parents)
        and all(
            handler.body
            and isinstance(handler.body[-1], ast.Raise)
            and not any(
                isinstance(n, (ast.Break, ast.Continue)) for n in ast.walk(handler)
            )
            for handler in block.handlers
        )
    )


def _db_sqlite_context_origin(fn, symbols, factories, owner):
    """Only a verified context wrapper around a known direct self opener."""
    if symbols.get(fn.decorator_list[0].id) != "contextlib.contextmanager":
        return None
    body = fn.body[1:] if ast.get_docstring(fn, clean=False) is not None else fn.body
    match body:
        case [
            ast.Assign(
                [ast.Name(name)],
                ast.Call(ast.Attribute(ast.Name("self"), method), [], []),
            ),
            ast.Try(body=steps),
        ]:
            for step in steps:
                match step:
                    case ast.Expr(ast.Yield(ast.Name(yielded))) if name == yielded:
                        break
                    case ast.Expr(
                        ast.Call(
                            ast.Attribute(ast.Name(receiver), "execute"),
                            [ast.Constant(str())],
                            [],
                        )
                    ) if receiver == name:
                        continue
                    case _:
                        return None
            else:
                return None
            if (
                sum(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(fn))
                == 1
            ):
                return factories.get((owner, method))
    return None


def _db_sqlite_with_item(call, name, nodes, parents):
    """Do not admit a reused name, a nested binding, or a use after the with."""
    bindings = [
        n
        for n in nodes
        if isinstance(n, ast.Name) and n.id == name and not isinstance(n.ctx, ast.Load)
    ]
    if len(bindings) != 1:
        return None
    item = parents[bindings[0]]
    if not isinstance(item, ast.withitem):
        return None
    block = parents[item]
    cursor = call
    while cursor in parents and parents[cursor] is not block:
        cursor = parents[cursor]
    if isinstance(block, ast.With) and cursor in block.body:
        return item


def _db_sqlite_facts(api, tree, symbols, shadowed, parents):
    factories, fields, scopes = {}, {}, []
    mutated = _db_sqlite_mutated(parents)
    for owner, fn in _db_sqlite_methods(api, tree):
        nodes, assignments, writes, names = _db_sqlite_scope(api, fn)
        blocked = shadowed | names
        if not _db_sqlite_callable(fn, symbols, blocked):
            continue
        if owner and (None in mutated or owner in mutated or "self" in writes):
            continue
        params = _db_sqlite_parameters(fn, symbols, blocked, writes)

        def connect(value):
            return api._db_python_sqlite_connect(value, symbols, blocked)

        fields.setdefault(owner, set()).update(
            _db_sqlite_field(owner, fn, params, mutated, connect)
        )
        key = (owner, fn.name)
        if owner and fn.decorator_list and fn.name not in mutated:
            origin = _db_sqlite_context_origin(fn, symbols, factories, owner)
            if origin:
                factories[(*key, True)] = origin
        path = _db_sqlite_factory(
            api, fn, symbols, blocked, nodes, assignments, parents
        )
        if path and fn.name not in mutated:
            factories[key] = _db_sqlite_forwarded(owner, fn, path, writes)
        if any(
            isinstance(n, ast.Attribute) and n.attr in {"execute", "executemany"}
            for n in nodes
        ):
            scopes.append((owner, nodes, assignments, names, params, fn.name))
    return scopes, factories, fields


def _db_sqlite_target(call, scope, ctx):
    owner, _, assignments, names, params, function = scope
    api, factories, fields, symbols, shadowed, parents = ctx
    target = call.func.value
    if isinstance(target, ast.Name):
        if target.id in params:
            return ""
        if owner and target.id not in assignments:
            item = _db_sqlite_with_item(call, target.id, scope[1], parents)
            if item is not None:
                return _db_sqlite_origin(
                    api,
                    item.context_expr,
                    owner,
                    function,
                    factories,
                    symbols,
                    shadowed | names,
                    with_item=True,
                )
        assignment = assignments.get(target.id)
        if assignment and (
            _db_sqlite_precedes(assignment, call, parents)
            or _db_sqlite_try_open(assignment, call, parents)
        ):
            return _db_sqlite_origin(
                api,
                assignment.value,
                owner,
                function,
                factories,
                symbols,
                shadowed | names,
            )
    if (
        isinstance(target, ast.Attribute)
        and target.attr in fields.get(owner, ())
        and isinstance(target.value, ast.Name)
        and target.value.id == "self"
    ):
        return ""


def _db_sqlite_evidence(api, tree, symbols, shadowed):
    """Map original SQLite calls to their lexical owner and finite statement shapes."""
    if not any(s == "sqlite3" or s.startswith("sqlite3.") for s in symbols.values()):
        return {}, {}
    if any(api._db_python_sqlite_module_safety(tree)[:2]):
        return {}, {}
    parents = {c: n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
    constants = _db_sqlite_constants(tree, _db_sqlite_assignments(api, parents, set()))
    scopes, factories, fields = _db_sqlite_facts(api, tree, symbols, shadowed, parents)
    ctx = (api, factories, fields, symbols, shadowed, parents)
    receivers, statements, declarations = {}, {}, {}
    for scope in scopes:
        _db_sqlite_calls(scope, ctx, constants, receivers, statements, declarations)
    for call, (owner, target) in tuple(receivers.items()):
        groups = declarations.get(owner, set())
        if not target and len(groups) == 1:
            target = next(iter(groups))
        receivers[call] = owner + ":" + (target or "parameter")
    return receivers, statements


_SQL_EFFECTS = ast.Call, ast.Await, ast.Starred, ast.Yield, ast.YieldFrom, ast.NamedExpr


def _db_sqlite_rollback(node):
    if isinstance(node, ast.Attribute):
        return node.attr == "rollback"
    return isinstance(node, ast.Constant) and bool(
        re.search(r"\bROLLBACK\b", str(node.value), re.I)
    )


def _db_sqlite_declaration_path(call, parents):
    """Do not project a table from an optional or unreachable DDL branch."""
    stmt = parents[call]
    if not isinstance(stmt, ast.Expr):
        return False
    enclosing = parents[stmt]
    if isinstance(enclosing, ast.For) and isinstance(call.args[0], ast.Name):
        stmt, enclosing = enclosing, parents[enclosing]
    while isinstance(enclosing, (ast.With, ast.Try, ast.FunctionDef)):
        if stmt not in enclosing.body:
            return False
        before = enclosing.body[: enclosing.body.index(stmt)]
        if any(
            isinstance(n, (ast.Return, ast.Break, ast.Continue))
            or isinstance(prior, ast.Raise)
            for prior in before
            for n in ast.walk(prior)
        ):
            return False
        if isinstance(enclosing, ast.FunctionDef):
            return not any(map(_db_sqlite_rollback, ast.walk(enclosing)))
        stmt, enclosing = enclosing, parents[enclosing]
    return False


def _db_sqlite_calls(scope, ctx, constants, receivers, statements, declarations):
    owner, nodes, assignments, names, _, _ = scope
    for call in nodes:
        if not (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr in {"execute", "executemany"}
            and 1 <= len(call.args) <= 2
            and not call.keywords
        ):
            continue
        target = _db_sqlite_target(call, scope, ctx)
        if target is None:
            continue
        if any(isinstance(n, _SQL_EFFECTS) for arg in call.args for n in ast.walk(arg)):
            receivers[call], statements[call] = (owner, target), ()
            continue
        texts = _db_sqlite_text(call, names, constants, assignments, ctx[-1])
        if texts:
            if any(re.match(r"\s*(?:CREATE|ALTER)\b", sql, re.I) for sql in texts):
                if not target or not _db_sqlite_declaration_path(call, ctx[-1]):
                    continue
                declarations.setdefault(owner, set()).add(target)
            statements[call] = texts
        receivers[call] = (owner, target)


def _db_sqlite_cte_shape(statement, exp):
    """Accept one nonrecursive CTE and optional direct EXISTS subqueries."""
    clause = statement.args.get("with_")
    if not isinstance(statement, exp.Select) or not isinstance(clause, exp.With):
        return None
    if clause.args.get("recursive") or len(clause.expressions) != 1:
        return None
    cte = clause.expressions[0]
    if not isinstance(cte, exp.CTE) or not isinstance(cte.this, exp.Select):
        return None
    allowed = {
        "add",
        "alias",
        "and",
        "case",
        "column",
        "cte",
        "eq",
        "exists",
        "from",
        "group",
        "gte",
        "identifier",
        "if",
        "is",
        "join",
        "literal",
        "max",
        "mul",
        "not",
        "null",
        "or",
        "order",
        "ordered",
        "paren",
        "placeholder",
        "select",
        "table",
        "tablealias",
        "where",
        "with",
    }
    for node in statement.walk():
        if node.key not in allowed or node.args.get("quoted"):
            return None
        if isinstance(node, exp.TableAlias) and node.args.get("columns"):
            return None
        if isinstance(node, exp.Join) and (
            node.args.get("method") or node.args.get("using")
        ):
            return None
    return cte


def _db_sqlite_cte_outputs(select, exp):
    outputs = set()
    for item in select.expressions:
        if not isinstance(item, (exp.Column, exp.Alias)):
            return None
        name = item.alias_or_name
        if not name or name.lower() in outputs:
            return None
        outputs.add(name.lower())
    return outputs


def _db_sqlite_relations(scope, exp, outer):
    """Collect just the physical relations visible directly in this SELECT."""
    relations = {}
    for relation in scope.find_all(exp.Table):
        if relation.find_ancestor(exp.Select) is not scope:
            continue
        if (
            relation.db
            or relation.catalog
            or not isinstance(relation.this, exp.Identifier)
        ):
            return None
        key = relation.alias_or_name.lower()
        if not key or key in relations or key in outer:
            return None
        relations[key] = relation.name
    return relations


def _db_sqlite_cte_sources(statement, cte, exp):
    root = _db_sqlite_relations(statement, exp, {})
    if not root or cte.alias_or_name not in root.values():
        return None
    scopes = {id(statement): root}
    for scope in statement.find_all(exp.Select):
        if scope is statement:
            continue
        nested = scope is not cte.this
        if nested and not (
            isinstance(scope.parent, exp.Exists)
            and scope.find_ancestor(exp.Select) is statement
        ):
            return None
        outer = root if nested else {}
        local = _db_sqlite_relations(scope, exp, outer)
        if not local or cte.alias_or_name in local.values():
            return None
        scopes[id(scope)] = {**outer, **local}
    return scopes


def _db_sqlite_cte_columns(statement, exp, scopes, cte, derived):
    order_aliases = {p.alias for p in statement.expressions if p.alias}
    columns = []
    for column in statement.find_all(exp.Column):
        scope = column.find_ancestor(exp.Select)
        if column.db or column.catalog or not column.name:
            return None
        if not column.table:
            if not (
                scope is statement
                and isinstance(column.parent, exp.Ordered)
                and column.name in order_aliases
            ):
                return None
            continue
        table = scopes.get(id(scope), {}).get(column.table.lower())
        if not table:
            return None
        if table == cte:
            if column.name.lower() not in derived:
                return None
        else:
            columns.append({"table": table, "name": column.name})
    return sorted(columns, key=lambda c: (c["table"], c["name"]))


def _db_sqlite_cte(statement, exp):
    """Resolve derived names while retaining concrete references for schema checks."""
    cte = _db_sqlite_cte_shape(statement, exp)
    if cte is None or not _db_sqlite_cte_outputs(statement, exp):
        return None
    outputs = _db_sqlite_cte_outputs(cte.this, exp)
    scopes = _db_sqlite_cte_sources(statement, cte, exp)
    if not outputs or not scopes:
        return None
    name = cte.alias_or_name
    columns = _db_sqlite_cte_columns(statement, exp, scopes, name, outputs)
    if columns is None:
        return None
    tables = {t for relations in scopes.values() for t in relations.values()}
    return dict(operation="select", tables=sorted(tables - {name}), columns=columns)
