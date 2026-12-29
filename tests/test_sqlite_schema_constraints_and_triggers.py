"""Regression coverage for sqlite schema constraints and triggers, sqlite execute evaluation order, sqlite export scope."""

import ast
import hashlib
import inspect
import sqlite3

import pytest

from factoryline.import_context import _db_python_context_export_stable
from factoryline.intent_quality import _database_structure, database_structure
from conftest import run_script


def graph(sql):
    return database_structure({"schema.sql": sql.encode()}, "sqlite")


def test_bare_constraints_checks_and_autoincrement_are_retained():
    sql = (
        "CREATE TABLE parent(id INTEGER PRIMARY KEY AUTOINCREMENT); "
        "CREATE TABLE child(id INTEGER, parent_id INTEGER CHECK(parent_id > 0), "
        "PRIMARY KEY(id), FOREIGN KEY(parent_id) REFERENCES parent(id), UNIQUE(parent_id));"
    )
    result = graph(sql)
    assert result["status"] == "COMPLETE", result["gaps"]
    tables = {t["name"]: t for t in result["tables"]}
    assert tables["parent"]["columns"][0]["autoincrement"] is True
    child = tables["child"]
    assert child["primary_key"] == ["id"]
    assert child["unique"] == [["parent_id"]]
    assert child["foreign_keys"] == [
        {"columns": ["parent_id"], "target_table": "parent", "target_columns": ["id"]}
    ]
    check = next(c for c in child["columns"] if c["name"] == "parent_id")["checks"][0]
    assert check["columns"] == ["parent_id"] and check["expression_sha256"]


@pytest.mark.parametrize(
    "sql",
    [
        "CREATE TABLE t(id INTEGER, PRIMARY KEY(missing));",
        "CREATE TABLE t(id INTEGER PRIMARY KEY, PRIMARY KEY(id));",
        "CREATE TABLE t(id INTEGER, UNIQUE(missing));",
        "CREATE TABLE p(id INTEGER); CREATE TABLE t(id INTEGER, FOREIGN KEY(missing) REFERENCES p(id));",
        "CREATE TABLE p(id INTEGER); CREATE TABLE t(id INTEGER REFERENCES p(id) ON DELETE CASCADE);",
        "CREATE TABLE p(id INTEGER); CREATE TABLE t(id INTEGER, FOREIGN KEY(id) REFERENCES p(id) ON UPDATE CASCADE);",
        "CREATE TABLE t(id INTEGER CHECK(missing > 0));",
        "CREATE TABLE t(id INT PRIMARY KEY AUTOINCREMENT);",
        "CREATE TABLE t(id INTEGER UNSIGNED PRIMARY KEY AUTOINCREMENT);",
        "CREATE TABLE t(id INTEGER(8) PRIMARY KEY AUTOINCREMENT);",
        "CREATE TABLE t(id INTEGER AUTOINCREMENT);",
        "CREATE TABLE t(id INTEGER PRIMARY KEY DESC AUTOINCREMENT);",
        "CREATE TABLE t(id INTEGER PRIMARY KEY AUTOINCREMENT) WITHOUT ROWID;",
    ],
)
def test_invalid_constraints_are_incomplete(sql):
    assert graph(sql)["status"] != "COMPLETE"


@pytest.mark.parametrize(
    "type_name", ["INTEGER", "integer", '"INTEGER"', "[INTEGER]", "`INTEGER`"]
)
def test_exact_sqlite_integer_type_accepts_sqlite_identifier_quoting(type_name):
    result = graph(f"CREATE TABLE t(id {type_name} PRIMARY KEY AUTOINCREMENT);")
    assert result["status"] == "COMPLETE", result["gaps"]


def test_trigger_preserves_predicate_and_quoted_statement_boundaries():
    sql = (
        "CREATE TABLE t(id INTEGER, label TEXT); "
        "CREATE TRIGGER prevent BEFORE INSERT ON t WHEN EXISTS "
        "(SELECT 1 FROM t WHERE rowid = NEW.rowid OR id = NEW.id) "
        "BEGIN SELECT RAISE(ABORT, 'private; END'); END; "
        "CREATE TABLE after_it(id INTEGER);"
    )
    result = graph(sql)
    assert result["status"] == "COMPLETE", result["gaps"]
    assert {t["name"] for t in result["tables"]} == {"t", "after_it"}
    trigger = next(o for o in result["operations"] if o["op"] == "create_trigger")
    assert (trigger["name"], trigger["table"], trigger["timing"], trigger["event"]) == (
        "prevent",
        "t",
        "BEFORE",
        "INSERT",
    )
    assert trigger["predicate"]["kind"] == "EXISTS"
    assert trigger["predicate"]["expression"]["op"] == "OR"
    assert trigger["source"]["sha256"] == hashlib.sha256(sql.encode()).hexdigest()
    assert "private; END" not in repr(result)


@pytest.mark.parametrize(
    "trigger",
    [
        "CREATE TRIGGER x BEFORE INSERT ON missing BEGIN SELECT RAISE(ABORT, 'x'); END;",
        "CREATE TRIGGER x BEFORE INSERT ON t WHEN EXISTS(SELECT 1 FROM t WHERE id = OLD.id) BEGIN SELECT RAISE(ABORT, 'x'); END;",
        "CREATE TRIGGER x BEFORE DELETE ON t WHEN EXISTS(SELECT 1 FROM t WHERE id = NEW.id) BEGIN SELECT RAISE(ABORT, 'x'); END;",
        "CREATE TRIGGER x BEFORE INSERT ON t WHEN EXISTS(SELECT 1 FROM t WHERE id = NEW.missing) BEGIN SELECT RAISE(ABORT, 'x'); END;",
        "CREATE TRIGGER x BEFORE INSERT ON t BEGIN DELETE FROM t; SELECT RAISE(ABORT, 'x'); END;",
        "CREATE TRIGGER x BEFORE INSERT ON t BEGIN SELECT RAISE(IGNORE); END;",
        "CREATE TRIGGER x 'BEFORE' INSERT ON t BEGIN SELECT RAISE(ABORT, 'x'); END;",
        "CREATE TRIGGER x BEFORE INSERT ON t BEGIN SELECT RAISE('ABORT', 'x'); END;",
        "CREATE TRIGGER x BEFORE INSERT ON t WHEN EXISTS(SELECT 1 FROM t WHERE id = x.NEW.id) BEGIN SELECT RAISE(ABORT, 'x'); END;",
        "CREATE TRIGGER x AFTER INSERT ON t BEGIN SELECT RAISE(ABORT, 'x'); END;",
        "CREATE TRIGGER x BEFORE INSERT ON t BEGIN SELECT RAISE(ABORT, 'x'); END",
    ],
)
def test_unsupported_triggers_are_incomplete(trigger):
    assert graph("CREATE TABLE t(id INTEGER); " + trigger)["status"] != "COMPLETE"


def test_trigger_comments_and_duplicate_names():
    trigger = (
        "CREATE TRIGGER x BEFORE INSERT ON t BEGIN SELECT RAISE(ABORT, 'x; END'); END;"
    )
    assert (
        graph("CREATE TABLE t(id INTEGER); -- END;\n" + trigger)["status"] == "COMPLETE"
    )
    assert (
        graph("CREATE TABLE t(id INTEGER); " + trigger + trigger)["status"]
        != "COMPLETE"
    )


def native_index_fixture(sql, probe=""):
    """Exercise the same isolated script against SQLite and the source analyzer."""
    source = (
        "import sqlite3\n"
        "with sqlite3.connect(':memory:') as conn:\n"
        f"    conn.executescript({sql!r})\n" + probe
    )
    # Project the same source, including deliberately invalid index controls.
    projected = project(source)
    assert projected["status"] == graph(sql)["status"]
    assert "python_connection_method_unsupported:main.py" not in projected["gaps"]
    return run_script(source)


def test_index_columns_must_exist_and_be_simple():
    valid = 'CREATE TABLE t("id" INTEGER); CREATE INDEX ix ON t("id" DESC);'
    invalid = "CREATE TABLE t(id INTEGER); CREATE INDEX ix ON t(missing);"
    native_index_fixture(valid)
    with pytest.raises(sqlite3.OperationalError, match="no such column"):
        native_index_fixture(invalid)
    assert graph(valid)["status"] == "COMPLETE"
    assert graph(invalid)["status"] != "COMPLETE"
    assert (
        graph("CREATE TABLE t(id INTEGER); CREATE INDEX ix ON t(lower(id));")["status"]
        != "COMPLETE"
    )


def test_partial_index_distinguishes_keys_from_predicate_using_native_sqlite():
    sql = (
        "CREATE TABLE sequence_jobs(job_id TEXT, owned INTEGER); "
        "CREATE UNIQUE INDEX sequence_job_owner ON sequence_jobs(job_id) WHERE owned = 1;"
    )
    native_keys = native_index_fixture(
        sql,
        "    keys = [r[2] for r in conn.execute('PRAGMA index_info(sequence_job_owner)')]",
    ).keys
    result = graph(sql)
    assert result["status"] == "COMPLETE", result["gaps"]
    index = result["tables"][0]["indexes"][0]
    assert native_keys == index["columns"] == ["job_id"]
    assert index["partial"] is True and len(index["predicate_sha256"]) == 64
    assert "owned" not in index["columns"]


def test_partial_index_with_unresolved_predicate_is_incomplete():
    sql = "CREATE TABLE t(id INTEGER); CREATE INDEX idx ON t(id) WHERE missing = 1;"
    with pytest.raises(sqlite3.OperationalError, match="no such column"):
        native_index_fixture(sql)
    assert graph(sql)["status"] != "COMPLETE"


@pytest.mark.parametrize("name", ["_bind_source_call", "_source_call_signature"])
def test_database_cache_identity_tracks_transitive_source_binder(monkeypatch, name):
    import factoryline
    from factoryline.intent_quality import _db_code_identity

    before = _db_code_identity(inspect, hashlib.sha256)
    monkeypatch.setattr(factoryline, name, test_index_columns_must_exist_and_be_simple)
    assert _db_code_identity(inspect, hashlib.sha256) != before


@pytest.mark.parametrize(
    "name", ["_db_index_name", "_db_python_server_field_contexts", "_bind_source_call"]
)
def test_database_leaf_rebinding_invalidates_identity(monkeypatch, name):
    from factoryline import database_context_audit
    from factoryline.intent_quality import _db_code_identity

    before = _db_code_identity(inspect, hashlib.sha256)
    with monkeypatch.context() as patch:
        patch.setattr(database_context_audit, name, graph)
        assert _db_code_identity(inspect, hashlib.sha256) != before
    assert _db_code_identity(inspect, hashlib.sha256) == before


@pytest.mark.parametrize(
    "name", ["_db_index_name", "_db_validate_index_columns", "_db_constraint_fact"]
)
def test_sql_migration_leaf_rebinding_invalidates_identity(monkeypatch, name):
    from factoryline import migration
    from factoryline.intent_quality import _db_code_identity

    before = _db_code_identity(inspect, hashlib.sha256)
    with monkeypatch.context() as patch:
        patch.setattr(migration, name, graph)
        assert _db_code_identity(inspect, hashlib.sha256) != before
    assert _db_code_identity(inspect, hashlib.sha256) == before


def test_call_binding_indexes_aliases_without_collapsing_ambiguity(monkeypatch):
    import ast

    from factoryline import import_context as audit

    # Keep duplicate bindings, ignore unrelated imports and honor lexical order.
    tree = ast.parse(
        "from a import f as open_db, g as open_db\n"
        + "from x import unused\n" * 80
        + "open_db()\nfrom b import f as open_db\nother()"
    )
    seen = []
    earlier = audit._db_python_import_before_call

    def checked(node, call, parents):
        seen.append(node.module)
        return earlier(node, call, parents)

    monkeypatch.setattr(audit, "_db_python_import_before_call", checked)
    row = (None, None, None, None, None, None)
    funcs = {("a", "f"): row, ("a", "g"): row, ("b", "f"): row}
    audit._db_python_bind_tree_calls(
        "test", None, tree, "sha", funcs, [], lambda _m, n: n.module
    )
    assert seen == ["a", "b"]
    assert all(not hasattr(n, "_db_callee_context") for n in ast.walk(tree))


def project(source):
    return _database_structure(
        {"main.py": source.encode()}, "sqlite", None, {"main.py": ast.parse(source)}
    )


def source_with(argument):
    return (
        "import sqlite3\n"
        "with sqlite3.connect(':memory:') as db:\n"
        "    db.execute('CREATE TABLE things(value TEXT)')\n"
        f"    db.execute('SELECT value FROM things WHERE 1 = ?', ({argument},))\n"
    )


def test_pure_parameters_keep_valid_query_and_scoped_schema():
    source = source_with("1")
    run_script(source)
    result = project(source)
    assert result["status"] == "COMPLETE", result["gaps"]
    assert len(result["queries"]) == 1
    assert "things" in result["queries"][0]["scoped_tables"]


@pytest.mark.parametrize(
    "argument,error",
    [
        ("db.close()", sqlite3.ProgrammingError),
        ("db.execute('DROP TABLE things')", sqlite3.OperationalError),
        ("db.executescript('DROP TABLE things;')", sqlite3.OperationalError),
    ],
)
def test_effectful_argument_cannot_leave_stale_outer_query(argument, error):
    source = source_with(argument)
    with pytest.raises(error):
        run_script(source)
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert not [query for query in result["queries"] if query["source"]["line"] == 4]


def test_nested_calls_are_observed_once_in_execution_order():
    result = project(source_with("db.execute('SELECT 2')"))
    assert result["status"] == "INCOMPLETE"
    assert len(result["queries"]) == 1
    assert result["queries"][0]["tables"] == []
    assert "python_execute_argument_effect_unproven:main.py" in result["gaps"]


def test_unknown_argument_callback_does_not_preserve_prior_schema():
    source = (
        "import sqlite3\n"
        "def mutate():\n    db.execute('DROP TABLE things')\n    return 1\n"
        "with sqlite3.connect(':memory:') as db:\n"
        "    db.execute('CREATE TABLE things(value TEXT)')\n"
        "    db.execute('SELECT value FROM things WHERE 1 = ?', (mutate(),))\n"
    )
    with pytest.raises(sqlite3.OperationalError):
        run_script(source)
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert not any(query["operation"] == "select" for query in result["queries"])


def test_rebound_receiver_is_not_replaced_with_post_argument_connection():
    source = (
        "import sqlite3\n"
        "with sqlite3.connect(':memory:') as first, sqlite3.connect(':memory:') as second:\n"
        "    first.execute('CREATE TABLE things(value TEXT)')\n"
        "    second.execute('CREATE TABLE different(value TEXT)')\n"
        "    first.execute('SELECT value FROM things WHERE 1 = ?', ((first := second, 1)[1],))\n"
    )
    # Python captured first.execute before the argument rebound first to second.
    run_script(source)
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert not any(query["operation"] == "select" for query in result["queries"])
    assert "python_execute_target_changed_during_arguments:main.py" in result["gaps"]


def stable(source):
    return _db_python_context_export_stable(
        [("consumer", ast.parse(source))],
        "database",
        "connection",
        lambda _module, node: node.module or "",
    )


@pytest.mark.parametrize(
    "body",
    [
        "def run():\n    connection = object()\n    return connection",
        "def run(connection):\n    return connection",
        "async def run(*, connection):\n    return connection",
        "def run():\n    with object() as connection:\n        return connection",
        "def run():\n    connection = object()\n    def inner():\n        return connection\n    return inner",
        "def run():\n    connection = object()\n    def inner():\n        nonlocal connection\n        return connection\n    return inner",
        "def run():\n    try:\n        pass\n    except Exception as connection:\n        return connection",
        "def run():\n    def connection():\n        pass\n    return connection",
    ],
)
def test_local_bindings_are_not_imported_function_escapes(body):
    assert stable("from database import connection\n" + body)


@pytest.mark.parametrize(
    "body",
    [
        "saved = connection",
        "def run():\n    return connection",
        "def run(connection=connection):\n    return connection",
        "@connection\ndef run(connection):\n    return connection",
        "def run(connection: connection):\n    return connection",
        "def outer():\n    connection = object()\n    def inner():\n        global connection\n        return connection\n    return inner",
        "def run():\n    from database import connection\n    return connection",
        "def outer(connection):\n    def inner():\n        from database import connection\n        return connection\n    return inner",
        "def outer():\n    connection = object()\n    class Worker:\n        global connection\n        saved = connection\n    return Worker",
        "def run():\n    connection = object()\n    eval('anything')",
        "def run():\n    connection = object()\n    database.connect = object()",
    ],
)
def test_real_escapes_and_mutation_remain_rejected(body):
    assert not stable("from database import connection\n" + body)


def test_module_alias_parameter_shadow_does_not_hide_global_escape():
    assert stable("import database as db\ndef run(db):\n    return db")
    assert not stable("import database as db\ndef run(db=db):\n    return db")


def test_class_attribute_does_not_shadow_module_export_in_method():
    assert not stable(
        "from database import connection\n"
        "class Worker:\n    connection = 1\n"
        "    def run(self):\n        return connection\n"
    )


@pytest.mark.parametrize(
    "statement",
    [
        "exec('anything')",
        "eval('anything')",
        "globals()",
        "locals()",
        "vars()",
        "__import__('database')",
        "setattr(target, 'connection', attacker)",
        "delattr(target, 'connection')",
        "target.__dict__['connection'] = attacker",
        "sys.modules['database'] = attacker",
        "database.connect = attacker",
    ],
)
@pytest.mark.parametrize("imported", [False, True])
def test_resolved_or_absent_aliases_do_not_hide_unsafe_nodes(statement, imported):
    prefix = "from database import connection\n" if imported else ""
    assert not stable(
        prefix + "def outer():\n    def inner(connection):\n        " + statement + "\n"
    )


@pytest.mark.parametrize(
    "sql, operation",
    [
        ("PRAGMA integrity_check", "integrity_check"),
        ("PRAGMA index_info(ix)", "index_info"),
        ("ALTER TABLE things ADD COLUMN note TEXT", "add_column"),
        ("ALTER TABLE things ADD COLUMN n INTEGER NOT NULL DEFAULT 1", "add_column"),
    ],
)
def test_sqlite_metadata_and_add_column_are_recorded_without_live_grants(
    sql, operation
):
    prefix = "import sqlite3\nwith sqlite3.connect(':memory:') as db:\n    db.execute('CREATE TABLE things(value TEXT)')\n"
    source = prefix + f"    db.execute({sql!r})\n"
    run_script(source)
    result = project(source)
    assert result["status"] == "COMPLETE", result["gaps"]
    assert result["queries"][-1]["operation"] == operation
    assert result["queries"][-1]["source"]["line"] == 4
    if operation == "add_column":
        row = result["queries"][-1]
        assert row["tables"] == ["things"]
        follow = (
            source + f"    db.execute('SELECT {row['added_column']} FROM things')\n"
        )
        assert project(follow)["status"] == "INCOMPLETE"


@pytest.mark.parametrize(
    "sql",
    [
        "PRAGMA writable_schema=ON",
        "PRAGMA index_info(ix); DROP TABLE things",
        "ALTER TABLE missing ADD COLUMN note TEXT",
        "ALTER TABLE things ADD COLUMN VALUE TEXT",
        "ALTER TABLE things DROP COLUMN value",
        "ALTER TABLE things ADD COLUMN n TEXT REFERENCES other(id)",
    ],
)
def test_sqlite_schema_controls_stay_bounded(sql):
    source = "import sqlite3\nwith sqlite3.connect(':memory:') as db:\n    db.execute('CREATE TABLE things(value TEXT)')\n"
    assert project(source + f"    db.execute({sql!r})\n")["status"] == "INCOMPLETE"
