"""Regression cases for SQL receiver provenance and JS credential evidence."""

import ast
import hashlib
from pathlib import Path
import json

import pytest

from factoryline import intent_quality as iq, service_boundaries as boundaries
from factoryline import runtime_audit_tenant as tenant
from factoryline.review_audits import security_scan
from factoryline.security_sensors import fast_checks as fc
from factoryline.security_sensors.core import scan_tree, to_sarif


def test_sql_call_binding_cost_and_invalidation_are_module_local(monkeypatch):
    from hashlib import sha256
    from factoryline import import_context as ic, intent_quality as iq

    walk = ast.walk
    walks = []

    def observe(node):
        if isinstance(node, ast.Module):
            walks.append(node)
        return walk(node)

    monkeypatch.setattr(ast, "walk", observe)

    def project(count, tail=""):
        source = (
            "def read(db): db.execute('SELECT 1')\n"
            "def other(db): db.execute('SELECT 2')\n"
            + "read(db)\n" * count
            + "other(db)\n"
            + tail
        )
        tree = ast.parse(source)
        tree._db_source_sha256 = sha256(source.encode()).hexdigest()
        ic._db_python_call_contexts(
            {"app": ("app.py", tree)}, iq._db_python_import_module
        )
        return [
            stmt.value._db_callee_context["line"]
            for stmt in tree.body
            if isinstance(stmt, ast.Expr) and hasattr(stmt.value, "_db_callee_context")
        ], walks.count(tree)

    single, before = project(1)
    repeated, after = project(32)
    assert single == [3, 4] and repeated == list(range(3, 36))
    assert after == before
    for tail in (
        "read = fake",
        "del read",
        "def local(read): pass",
        "class read: pass",
    ):
        assert project(2, tail)[0] == [5]
    assert project(2)[0] == [3, 4, 5]


def test_sql_catches_param_local_alias_psycopg2_and_sqlalchemy_text(tmp_path):
    source = """import psycopg2
from sqlalchemy import text

def by_param(conn, uid):
    conn.execute(f"SELECT * FROM users WHERE id = {uid}")

def by_local_alias(uid):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = " + uid)

def by_psycopg2(uid):
    conn = psycopg2.connect("dbname=app")
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM users WHERE id = %s" % uid)

def by_sqlalchemy_text(session, uid):
    stmt = text(f"SELECT * FROM users WHERE id = {uid}")
    session.execute(stmt)
"""
    hits, gaps = tenant.scan_python_sql_alias_and_orm_sinks(ast.parse(source))
    assert not gaps
    assert [(h.lineno, h.rule_id, h.receiver_kind) for h in hits] == [
        (5, "SQLI_DYNAMIC_EXECUTE", "param"),
        (10, "SQLI_DYNAMIC_EXECUTE", "cursor_from_alias"),
        (15, "SQLI_DYNAMIC_EXECUTE", "cursor_from_connection"),
        (19, "SQLI_SQLALCHEMY_TEXT", "param"),
    ]
    assert hits[2].driver == "psycopg2"
    (tmp_path / "app.py").write_text(source)
    report = security_scan(tmp_path, cache_enabled=False)
    rows = [f for f in report["findings"] if f["code"] == "SECURITY_SQL_INJECTION"]
    assert [f["line"] for f in rows] == [5, 10, 15, 19]
    assert [f["facts"]["provenance"] for f in rows] == [
        "heuristic",
        "heuristic",
        "proven",
        "heuristic",
    ]


def test_sql_skips_parameterized_queries_and_non_sql_executors():
    source = """from concurrent.futures import ThreadPoolExecutor
import psycopg2
from sqlalchemy import text

def safe_psycopg2(uid):
    conn = psycopg2.connect("dbname=app")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
    cur = object()
    cur.execute(f"SELECT * FROM {uid}")

def safe_sqlalchemy(session, uid):
    session.execute(text("SELECT * FROM users WHERE id = :uid"), {"uid": uid})
    session.execute("SELECT " + "1")

def safe_executor(pool: ThreadPoolExecutor, task):
    pool.execute(f"SELECT * FROM {task}")
    pool.execute(text(f"SELECT * FROM {task}"))

def unrelated(worker, task):
    worker.execute(f"run {task}")
    worker.execute(f"SELECT * FROM {task}")

def shadowed(conn, uid, text):
    conn.execute(text(f"SELECT * FROM {uid}"))
"""
    assert tenant.scan_python_sql_alias_and_orm_sinks(ast.parse(source)) == ([], [])


@pytest.mark.parametrize(
    ("imports", "receiver", "query", "driver"),
    [
        ("import psycopg2 as db", "db.connect('db').cursor()", "sql", "psycopg2"),
        (
            "from sqlalchemy import create_engine, text as statement\n"
            "engine = create_engine('sqlite://')",
            "engine.connect()",
            "statement(sql)",
            "sqlalchemy",
        ),
    ],
)
def test_proven_driver_passed_through_untyped_parameter(
    tmp_path, imports, receiver, query, driver
):
    source = f"""{imports}
from flask import request

def lookup(handle):
    name = request.args.get("name")
    sql = f"SELECT name FROM records WHERE name = {{name}}"
    handle.execute({query})
    handle.execute("SELECT name FROM records WHERE name = %s", (name,))

def caller():
    conn = {receiver}
    lookup(conn)
"""
    path = tmp_path / "app.py"
    path.write_text(source)
    report = security_scan(tmp_path, cache_enabled=False)
    [hit] = [f for f in report["findings"] if f["code"] == "SECURITY_SQL_INJECTION"]
    assert hit["facts"]["call"] == f"{driver}.execute"
    assert hit["line"] == source.splitlines().index(f"    handle.execute({query})") + 1


@pytest.mark.parametrize("suffix", ["js", "mjs", "ts", "tsx"])
def test_js_lane_flags_aws_key_and_ignores_comments_and_placeholders(tmp_path, suffix):
    access = "AK" + "IAIOSFODNN7EXAMPLE"
    secret = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
    stripe = "sk_" + "live_51N9x8K2mPqR7vT4wXz9AbCdEf"
    source = f"""// Example only: {access}
/* {stripe}
   {access} */
const safeKey = "your_placeholder_secret_value_12345";
const cfg = {{
  accessKeyId: "{access}", eval: eval(input),
  secretAccessKey: "{secret}",
}};
const key = `{stripe}`;
"""
    hits = fc.scan_credentials_shared(source, language=suffix)
    assert [(h.rule_id, h.lineno) for h in hits] == [
        ("CRED_AWS_ACCESS_KEY_ID", 6),
        ("CRED_AWS_SECRET_ACCESS_KEY", 7),
        ("CRED_STRIPE_LIVE_KEY", 9),
    ]
    path = tmp_path / f"app.{suffix}"
    path.write_text(source)
    cache = tmp_path / "observations.json"
    report = scan_tree(tmp_path, files=[path], cache_path=cache)
    assert {f["rule_id"] for f in report["findings"]} == {
        *(h.rule_id for h in hits),
        "TSJS-EVAL-001",
    }
    warm = scan_tree(tmp_path, files=[path], cache_path=cache)
    assert warm["cache_hits"] == 1 and warm["findings"] == report["findings"]
    for value in (access, secret, stripe):
        assert value not in repr((hits, report, to_sarif(report), cache.read_text()))


def test_nested_sql_and_typed_receivers_preserve_locations(tmp_path):
    source = """from psycopg2.extensions import cursor as Cursor
async def run(db: Cursor, value):
    if value:
        await db.executemany("UPDATE item SET value = " + value, batches)
    try:
        db.executescript(f"DELETE FROM item WHERE name = {value}")
    except ValueError:
        db.execute("SELECT value FROM item WHERE name = ?", [value])
"""
    (tmp_path / "app.py").write_text(source)
    report = security_scan(tmp_path, cache_enabled=False)
    rows = [f for f in report["findings"] if f["code"] == "SECURITY_SQL_INJECTION"]
    assert [(f["line"], f["facts"]["provenance"]) for f in rows] == [
        (4, "proven"),
        (6, "proven"),
    ]


def test_js_later_assignment_redacted_even_with_empty_cached_indices():
    from factoryline.security_sensors.core import _scan_text

    value = "Q7" * 13
    source = (
        f'const apiKey = "your_placeholder_value"; cfg.apiKey = "{value}"; eval(input)'
    )
    for cache in (None, []):
        hits = _scan_text(source, "ts_js", "app.js", cached=cache)
        assert any(f.rule_id == "CRED_GENERIC_SECRET_ASSIGN" for f in hits)
        assert value not in repr(hits)


@pytest.mark.parametrize("strict, expected", [(False, 4), (True, 2)])
def test_coverage_separates_file_count_from_partial_semantic_lane_and_exits_nonzero(
    strict, expected
):
    from argparse import Namespace
    from factoryline import runtime_audit_stateful as ras
    from factoryline.cli_first_lap import _apply_scan_gate

    summary = ras.summarize_scan_coverage(
        language="Python",
        files_audited=3,
        files_total=3,
        lane_statuses={"sql_injection": "partial static checks"},
        blocking_findings=0,
        database_context="INCOMPLETE",
        strict=strict,
    )
    assert "complete" not in summary.files_line.lower()
    assert summary.semantic_status == "partial" and summary.exit_code == expected
    for mixed in (False, True):
        py = {
            "audit_coverage": {
                "files_audited": 3,
                "files_discovered": 3,
                "complete": True,
            },
            "database_context": {
                "status": "INCOMPLETE",
                "gaps": ["python_execute_receiver_unproven:app.py"],
            },
            "findings": [],
        }
        scan = {
            "state": "INCOMPLETE",
            "verdict": "INCOMPLETE",
            "static_security": {"python_ast_security": py, "findings": []}
            if mixed
            else py,
        }
        assert (
            _apply_scan_gate(scan, Namespace(require_complete=strict), None, True)
            == expected
        )
        gate = scan["gate"]
        assert gate["decision"] == "BLOCKED" and "semantic_coverage" in gate["reasons"]
        assert gate["semantic_coverage"]["status"] == "partial"
        assert "3/3" in gate["semantic_coverage"]["files"]


def test_untraced_database_cli_and_json_agree(tmp_path, capsys):
    from factoryline.cli import main

    (tmp_path / "source.py").write_text(
        "import sqlite3\n\ndef run(store):\n    return store.execute('SELECT id FROM accounts').fetchall()\n"
    )
    args = ["scan", str(tmp_path), "--static-only"]
    assert main(args) == 4
    text = capsys.readouterr().out
    assert "Semantic coverage: partial" in text
    assert "Python audited 1/1, complete" not in text
    assert main([*args, "--json", "--strict"]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["gate"]["semantic_coverage"]["status"] == "partial"
    assert result["gate"]["decision"] == "BLOCKED"


def test_daily_check_keeps_bound_semantic_rejection_blocking(
    tmp_path, capsys, monkeypatch
):
    from argparse import Namespace
    from factoryline import assembly_process, cli_first_lap as lap
    from factoryline.cli import main

    (tmp_path / "source.py").write_text(
        "import sqlite3\ndef read(store):\n    return store.execute('SELECT id FROM accounts').fetchall()\n"
    )
    assert main(["scan", str(tmp_path), "--static-only", "--json"]) == 4
    child = dict(
        exit_code=4, stdout=capsys.readouterr().out, reason=None, cleanup_confirmed=True
    )
    monkeypatch.setattr(assembly_process, "_spawn_check_child", lambda *_: child)
    args = Namespace(
        run_bricks=False, since="HEAD", worker_config=None, check_deps=False
    )
    report = dict(
        policy="block", required_security=[], missions=["feature"], actions=[], lanes=[]
    )
    assert lap._daily_coverage(args, tmp_path, 123, report, {"paths": ["source.py"]})
    [lane] = report["lanes"]
    assert lane["state"] == "BLOCK"
    assert "database_context" in lane["semantic_coverage"]["partial_lanes"]
    assert lane["semantic_coverage"]["summary"] in report["actions"]
    child["exit_code"] = 2
    with pytest.raises(ValueError, match="scan failed"):
        lap._check_child(tmp_path, 123, "scan", "--static-only")
    lap._check_child(tmp_path, 123, "scan", "--static-only", "--strict")
    child["exit_code"] = 4
    original = json.loads(child["stdout"])
    for key in ("gate", "run_receipt_sha256"):
        child["stdout"] = json.dumps({**original, key: None})
        with pytest.raises(ValueError):
            lap._check_child(tmp_path, 123, "scan", "--static-only")


def test_inferred_sql_is_not_silent_success(tmp_path, capsys):
    from factoryline.cli import main

    (tmp_path / "app.py").write_text(
        'def lookup(conn, value):\n    conn.execute(f"SELECT * FROM users WHERE id={value}")\n'
    )
    assert main(["scan", str(tmp_path), "--static-only", "--json"]) == 4
    report = json.loads(capsys.readouterr().out)
    assert "sql_injection" in report["gate"]["semantic_coverage"]["partial_lanes"]


def test_bind_semantic_coverage_preserves_blockers_and_ignores_absent_evidence():
    from factoryline.cli_scan_delta import bind_semantic_coverage

    gate = {"decision": "PASS", "reasons": [], "failing": 0}
    bind_semantic_coverage({"static_security": {}}, gate, False)
    assert "semantic_coverage" not in gate
    py = {
        "audit_coverage": {
            "files_discovered": 1,
            "files_audited": 1,
            "complete": False,
        },
        "database_context": {"status": "COMPLETE", "gaps": ["unresolved receiver"]},
        "findings": [{"code": "SECURITY_SQL_INJECTION", "severity": "MEDIUM"}],
    }
    result = {"static_security": {"python_ast_security": py}}
    bind_semantic_coverage(result, gate, True)
    assert gate["decision"] == "BLOCKED"
    assert gate["semantic_coverage"]["partial_lanes"] == [
        "database_context",
        "python_ast_security",
        "sql_injection",
    ]
    bind_semantic_coverage(result, gate, True)
    assert gate["reasons"] == ["semantic_coverage"]


def test_print_semantic_coverage_only_emits_bound_summary(capsys):
    from factoryline.cli_scan_delta import print_semantic_coverage

    print_semantic_coverage({})
    print_semantic_coverage({"gate": None})
    print_semantic_coverage({"gate": {"semantic_coverage": {"summary": "Partial"}}})
    assert capsys.readouterr().out == "Partial\n"


def test_flag_private_configs_matches_only_local_config_and_atomic_temp_paths():
    from factoryline.cli_scan_scope import flag_private_configs

    private = [".factory/mcp.json", "nested/.FACTORY/.mcp.json.123.tmp"]
    integrity = {"findings": []}
    flag_private_configs(
        {*private, "mcp.json", ".factory/mcp.json.example", ".factory/mcp.json.tmp"},
        integrity,
    )
    assert [
        (row["path"], row["code"], row["severity"], row["line"])
        for row in integrity["findings"]
    ] == [(path, "PRIVATE_MCP_CONFIG", "error", 1) for path in private]


def test_sql_single_literal_columns_are_static_with_bound_values():
    from factoryline.runtime_audit_tenant import scan_python_sql_alias_and_orm_sinks

    tree = ast.parse("""
_COLUMNS = "name, status"
def store(db, updates):
    db.executemany("INSERT OR REPLACE INTO entries(" + _COLUMNS + ") VALUES(?,?)", updates)
    statement = "SELECT " + _COLUMNS + " FROM entries WHERE name=?"
    db.execute(statement, (updates[0][0],))
""")
    assert scan_python_sql_alias_and_orm_sinks(tree) == ([], [])


@pytest.mark.parametrize(
    ("module", "params", "local", "expr"),
    [
        ("_COLS = user", "", "", "_COLS"),
        ("if flag: _COLS = user", "", "", "_COLS"),
        ("from app import *", "", "", "_COLS"),
        ("globals()['_COLS'] = user", "", "", "_COLS"),
        ("", ", _COLS", "", "_COLS"),
        ("", ", *, _COLS", "", "_COLS"),
        ("", "", "_COLS = user", "_COLS"),
        ("", "", "global _COLS; _COLS = user", "_COLS"),
        ("", "", "from app import cols as _COLS", "_COLS"),
        ("", "", "if user: _COLS = user", "_COLS"),
        ("", "", "", "_COLS + user"),
        ("", "", "", "user + _COLS"),
    ],
)
def test_sql_module_fragments_reject_rebinding_and_dynamic_terms(
    module, params, local, expr
):
    from factoryline.runtime_audit_tenant import scan_python_sql_alias_and_orm_sinks

    tree = ast.parse(f"""
_COLS = "id"
{module}
def store(db, user{params}):
    {local}
    db.executemany("INSERT INTO entries(" + {expr} + ") VALUES(?)", [(user,)])
""")
    hits, gaps = scan_python_sql_alias_and_orm_sinks(tree)
    assert not gaps
    assert len(hits) == 1
    assert hits[0].node.lineno == 6


def test_sqlite_candidate_uses_executable_imports_not_fixture_text():
    from factoryline.intent_quality import _sqlite_only_sources

    source = b"import sqlite3\ndb = sqlite3.connect(':memory:')\ndb.execute('SELECT 1')"
    assert _sqlite_only_sources(
        {"db.py": source, "fixture.py": b"example = 'import psycopg'"}
    ) == {"db.py"}
    for extra in (
        b"import psycopg",
        b"from alembic import op",
        b"__import__('sqlalchemy')",
        b"__import__(name)",
        b"import importlib; importlib.import_module(name, __package__)",
    ):
        assert not _sqlite_only_sources({"db.py": source + b"\n" + extra})


def test_sqlite_class_schema_is_bound_to_its_own_super_receiver():
    from factoryline.intent_quality import _database_structure

    source = """import sqlite3
class Store(sqlite3.Connection):
    def initialize(self):
        ddl = "CREATE TABLE records (key TEXT, value BLOB)"
        super().execute(ddl)
    def read(self):
        return super().execute("SELECT value FROM records WHERE key=?", ("a",))
"""

    def analyze(code):
        return _database_structure({"store.py": code.encode()}, "sqlite", None)

    result = analyze(source)
    assert result["gaps"] == []
    assert result["tables"] == []
    assert "records" in result["queries"][0]["scoped_tables"]
    for variant in (
        source.replace("super().execute(ddl)", "if False: super().execute(ddl)"),
        source.replace("super().execute(ddl)", "ddl = other(); super().execute(ddl)"),
        source
        + """class Other(sqlite3.Connection):
    def read(self):
        return super().execute("SELECT value FROM records")
""",
    ):
        assert "query_table_unresolved:records" in analyze(variant)["gaps"]
    invalid = analyze(source.replace("SELECT value", "SELECT nonexistent"))
    assert "query_column_unresolved:records.nonexistent" in invalid["gaps"]


def test_sql_alias_findings_respects_scope_and_distinguishes_proven_sinks():
    from factoryline.review_audits import _security_finding
    from factoryline.runtime_audit_tenant import sql_alias_findings

    tree = ast.parse("""import sqlite3
def lookup(db, value):
    db.execute(f"SELECT id FROM users WHERE id={value}")
    sqlite3.connect(":memory:").execute(f"SELECT id FROM users WHERE id={value}")
    db.execute("SELECT id FROM users WHERE id=?", (value,))
def ignored(db, value):
    db.execute(f"SELECT id FROM users WHERE id={value}")
""")
    rows = list(sql_alias_findings(tree, [tree.body[1]], "app.py", _security_finding))
    assert [
        (row["line"], row["severity"], row["facts"]["provenance"]) for row in rows
    ] == [
        (3, "MEDIUM", "heuristic"),
        (4, "HIGH", "proven"),
    ]
    assert all(
        row["path"] == "app.py" and row["code"] == "SECURITY_SQL_INJECTION"
        for row in rows
    )


def test_add_js_credential_findings_rebinds_only_affected_lines():
    from factoryline.security_sensors.core import Finding
    from factoryline.the_janitor_core import add_js_credential_findings

    value = "Q7" * 13
    source = (
        f'const apiKey = "{value}"; eval(input)\nconst key = "AKIAIOSFODNN7EXAMPLE";'
    )
    hits = [
        Finding("eval", "error", "95", "Eval", "app.ts", 1, value, "old"),
        Finding("other", "note", "0", "Other", "app.ts", 3, "safe", "unchanged"),
    ]
    add_js_credential_findings(source, "app.ts", hits, Finding)
    assert [(hit.line, hit.level) for hit in hits[2:]] == [(1, "warning"), (2, "error")]
    assert hits[1].snippet == "safe" and hits[1].sha256 == "unchanged"
    for hit in (hits[0], *hits[2:]):
        assert hit.snippet == "[redacted]" and hit.sha256 == hit.evidence_digest()
    assert value not in repr(hits)


def test_staged_check_reports_semantic_rejection_and_validates_receipt(
    tmp_path, capsys, monkeypatch
):
    from argparse import Namespace
    import subprocess
    from factoryline import assembly_process, cli_first_lap as lap
    from factoryline.cli import main

    (tmp_path / "db.py").write_text(
        "import sqlite3\ndef read(store):\n    return store.execute('SELECT id FROM accounts').fetchall()\n"
    )
    for command in (["init", "-q"], ["add", "db.py"]):
        subprocess.run(["git", *command], cwd=tmp_path, check=True)
    assert main(["scan", str(tmp_path), "--staged", "--json"]) == 4
    raw = capsys.readouterr().out
    scan = json.loads(raw)
    child = dict(exit_code=4, stdout=raw, reason=None, cleanup_confirmed=True)
    monkeypatch.setattr(assembly_process, "_spawn_check_child", lambda *_: child)
    args = Namespace(run_bricks=False, since=None, worker_config=None, check_deps=False)
    report = dict(
        policy="warn", required_security=[], missions=[], actions=[], lanes=[]
    )
    snapshot = dict(
        paths=["db.py"], change_sha256=scan["staged_scope"]["change_sha256"]
    )
    assert lap._daily_coverage(args, tmp_path, 123, report, snapshot)
    [lane] = report["lanes"]
    assert lane["state"] == "BLOCK"
    assert lane["semantic_coverage"]["partial_lanes"] == ["database_context"]
    assert lane["semantic_coverage"]["summary"] in report["actions"]
    child.update(stdout=json.dumps(dict(scan, run_receipt_sha256="0" * 64)))
    with pytest.raises(ValueError):
        lap._check_child(tmp_path, 123, "scan", "--staged")
    child.update(stdout=raw, exit_code=2)
    with pytest.raises(ValueError, match="scan failed"):
        lap._check_child(tmp_path, 123, "scan", "--staged")


@pytest.mark.parametrize("strict, expected", [(False, 4), (True, 2)])
def test_measured_partial_python_is_not_a_legacy_scan_flag(strict, expected):
    from argparse import Namespace
    from factoryline.cli_first_lap import _apply_scan_gate

    counts = dict(complete=False, files_discovered=3, files_audited=2)
    scan = dict(
        state="INCOMPLETE",
        verdict="INCOMPLETE",
        static_security=dict(audit_coverage=counts, findings=[]),
    )
    assert (
        _apply_scan_gate(scan, Namespace(require_complete=strict), None, True)
        == expected
    )
    partial = scan["gate"]["semantic_coverage"]
    assert "python_ast_security" in partial["partial_lanes"]
    assert "2/3" in partial["files"]


@pytest.mark.parametrize(
    "extra",
    [
        "python_execute_receiver_unproven:a.py",
        "python_connection_method_unsupported:b.py",
        "unsupported:a.py",
    ],
)
def test_table_note_never_excuses_other_gaps_or_block_policy(extra):
    from factoryline.cli_scan_delta import _semantic_block

    db = dict(
        gaps=["query_table_unresolved:missing"],
        queries=[dict(source=dict(path="a.py"), local_schema_miss=True)],
    )
    semantic = dict(summary="partial", partial_lanes=["database_context"])
    gate = dict(reasons=["semantic_coverage"], semantic_coverage=semantic)
    scan = dict(gate=gate, static_security=dict(database_context=db))
    assert _semantic_block(scan, {}, ["review"], "block")
    db["gaps"].append(extra)
    assert _semantic_block(scan, {}, ["review"], "warn")


def _project_db(code, dialect="sqlite", **files):
    from factoryline.intent_quality import _database_structure

    return _database_structure({"db.py": code.encode(), **files}, dialect, None)


def test_inline_sqlite_requires_unshadowed_driver_without_custom_factory():
    source = "import sqlite3\nsqlite3.connect('a').execute('SELECT id FROM users')\n"
    direct = _project_db(source)
    assert direct["gaps"] == ["query_table_unresolved:users"]
    assert direct["queries"][0]["source"]["line"] == 2
    for altered in (
        source.replace("('a')", "('a', factory=external)"),
        source.replace("sqlite3.connect", "sqlite3 = other\nsqlite3.connect"),
    ):
        assert "python_execute_receiver_unproven:db.py" in _project_db(altered)["gaps"]


@pytest.mark.parametrize("dialect", ["postgres", "sqlite"])
def test_insert_target_columns_are_bound_to_the_destination(dialect):
    from factoryline.intent_quality import _database_structure

    def project(sql):
        ddl = 'CREATE TABLE events (id INTEGER, "User" TEXT); CREATE TABLE other (missing TEXT);'
        return _database_structure({"db.sql": (ddl + sql).encode()}, dialect, None)

    for fields, name in (
        ("(missing)", "missing"),
        ('("Missing")', '"Missing"'),
        ("AS sink (missing)", "missing"),
    ):
        bad = project(f"INSERT INTO events {fields} VALUES (1)")
        assert bad["gaps"] == [f"query_column_unresolved:events.{name}"]
    valid = project('INSERT INTO events ("id", "User") VALUES (1, \'abc\')')
    assert valid["status"] == "COMPLETE"
    assert {c["name"] for c in valid["queries"][0]["columns"]} == {'"id"', '"User"'}
    mixed = project('INSERT INTO events ("user") VALUES (1)')
    assert (mixed["status"] == "COMPLETE") == (dialect == "sqlite")
    assert not project("INSERT INTO events VALUES (1, 'missing')")["gaps"]
    assert not project("INSERT INTO events DEFAULT VALUES")["gaps"]
    assert not project("INSERT INTO events AS sink (ID) VALUES (1)")["gaps"]
    nested = project("INSERT INTO events (missing) SELECT missing FROM other")
    assert nested["gaps"] == ["unsupported_nested_query_scope:db.sql"]


def test_insert_targets_use_the_proven_receiver_schema():
    from factoryline.intent_quality import _database_structure

    source = b"""import sqlite3
db = sqlite3.connect(':memory:')
db.execute('CREATE TABLE events (id INTEGER)')
db.execute('INSERT INTO events(missing) VALUES (?)', (1,))
"""
    files = {"app.py": source, "ddl.sql": b"CREATE TABLE events (missing INTEGER);"}
    result = _database_structure(files, "sqlite", None)
    assert result["gaps"] == ["query_column_unresolved:events.missing"]
    assert result["queries"][0]["source"]["line"] == 4


def test_sqlite_context_schema_stays_with_the_bound_path_and_owner():
    source = """import sqlite3
from contextlib import closing, contextmanager
def location(root):
    return root / "ops.db"
def version(c):
    return c.execute("PRAGMA user_version").fetchone()[0]
@contextmanager
def writer(root):
    with closing(sqlite3.connect(str(location(root)))) as conn:
        version(conn)
        conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, note TEXT)")
        yield conn
def record(root, value):
    with writer(root) as db:
        db.execute("INSERT INTO events (id, note) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET note=excluded.note", (value,))
        db.execute("DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 10)")
def read(root):
    uri = location(root).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        return db.execute("SELECT note FROM events").fetchall()
"""
    result = _project_db(source)
    assert not result["gaps"]
    assert [row["operation"] for row in result["queries"]] == [
        "insert",
        "delete",
        "select",
    ]
    assert all("events" in row["scoped_tables"] for row in result["queries"])
    ddl = {"ddl.sql": b"CREATE TABLE other(id INTEGER)"}
    local = _project_db(source, "postgres", **ddl)
    assert local["status"] == "COMPLETE"
    wrong_owner = source.replace("SELECT note FROM events", "SELECT id FROM other")
    mixed = _project_db(wrong_owner, "postgres", **ddl)
    assert mixed["gaps"] == ["query_table_unresolved:other"]
    assert mixed["queries"][-1]["schema_unknown"]
    for before, after, gap in (
        (
            "location(root).as_uri()",
            '(root / "other.db").as_uri()',
            "query_table_unresolved:events",
        ),
        ("excluded.note", "excluded.unknown", "query_column_unresolved:events.unknown"),
        (
            "SELECT id FROM events",
            "SELECT missing FROM events",
            "query_column_unresolved:events.missing",
        ),
        (
            "SELECT id FROM events",
            "SELECT id FROM unrelated",
            "unsupported_nested_query_scope:db.py",
        ),
        (
            "id INTEGER PRIMARY KEY",
            "id INTEGER PRIMARY KEY, id TEXT",
            "duplicate_column_declaration:events.id",
        ),
        (
            "note TEXT",
            "note TEXT REFERENCES unknown(id)",
            "foreign_key_target_unresolved:unknown",
        ),
        (
            "version(conn)",
            "external(conn)",
            "python_connection_escape_schema_unknown:db.py",
        ),
        ("yield conn", "yield other", "python_execute_receiver_unproven:db.py"),
        (
            "version(conn)",
            "conn = replacement()",
            "python_execute_receiver_unproven:db.py",
        ),
        (".fetchone()[0]", "", "python_connection_escape_schema_unknown:db.py"),
        ("(value,)", "(invoke(db),)", "python_execute_receiver_unproven:db.py"),
        (
            "conn.execute",
            "if optional:\n            conn.execute",
            "python_connection_method_unsupported:db.py",
        ),
    ):
        assert gap in _project_db(source.replace(before, after))["gaps"], before


def test_lazy_cli_import_keeps_both_targets_relative():
    from factoryline import __version__, cli

    assert cli._lazy_import("", "__version__") == __version__
    assert cli._lazy_import("cli", "main") is cli.main


def test_sqlite_health_controls_require_the_proven_driver_and_bounded_check():
    source = (
        "import sqlite3\ndb = sqlite3.connect('local.db')\n"
        "db.execute('PRAGMA temp_store=MEMORY')\n"
        "db.execute('PRAGMA quick_check(1)')\n"
    )
    result = _project_db(source)
    assert not result["gaps"]
    [query] = result["queries"]
    assert query["operation"] == "quick_check" and query["source"]["line"] == 4
    for altered in (
        source.replace("sqlite3.connect('local.db')", "other()"),
        source.replace("quick_check(1)", "quick_check(2)"),
        source.replace("MEMORY", "FILE"),
        source.replace("quick_check(1)", "quick_check(1); DROP TABLE data"),
    ):
        assert _project_db(altered)["gaps"]


def test_sqlite_schema_guard_is_receiver_column_and_continuation_specific():
    source = """import sqlite3
def read(conn):
    if type(conn) is not sqlite3.Connection:
        raise TypeError
    if not {"id"} <= {r[1] for r in conn.execute("PRAGMA table_info(records)")}:
        return None
    return conn.execute("SELECT id FROM records")
"""
    result = _project_db(source)
    assert not result["gaps"]
    assert result["queries"][0]["scoped_tables"]["records"]["columns"] == [
        {"name": "id"}
    ]
    assert (
        "query_column_unresolved:records.other"
        in _project_db(source.replace("SELECT id", "SELECT other"))["gaps"]
    )
    for altered in (
        source.replace("read(conn)", "read(conn, type)"),
        source.replace("raise TypeError", "pass"),
        source.replace("return None", "pass"),
        source.replace("r[1]", "r[2]"),
        source.replace("table_info(records)", "table_info(other)"),
        source.replace(
            "return conn", "conn = sqlite3.connect('other')\n    return conn"
        ),
        source.replace("if not", "conn.row_factory = forge\n    if not"),
        source.replace("return conn", "external(conn)\n    return conn"),
    ):
        assert _project_db(altered)["gaps"]


def test_sqlite_guard_checks_created_index_columns_without_assuming_index_inventory():
    source = """import sqlite3
def prepare(conn):
    if type(conn) is not sqlite3.Connection:
        raise TypeError
    if not {"id"} <= {r[1] for r in conn.execute("PRAGMA table_info(records)")}:
        return None
    conn.execute("CREATE INDEX ix ON records(id)")
"""
    assert _project_db(source)["gaps"] == []
    invalid = _project_db(source.replace("records(id)", "records(unproven)"))
    assert "index_column_unresolved:db.py" in invalid["gaps"]


def test_sqlite_index_maintenance_requires_one_literal_statement():
    source = """import sqlite3
def prepare(conn):
    if type(conn) is not sqlite3.Connection:
        raise TypeError
    conn.execute("DROP INDEX IF EXISTS old_lookup")
    conn.execute("PRAGMA index_list(records)")
"""
    clean = _project_db(source)
    assert clean["gaps"] == []
    assert [row["operation"] for row in clean["queries"]] == [
        "drop_index",
        "index_list",
    ]
    assert clean["queries"][0]["index"] == "old_lookup"
    for altered in ("old_lookup; DROP TABLE records", "?", "old_lookup.other"):
        assert _project_db(source.replace("old_lookup", altered))["gaps"]


def test_sqlite_guarded_local_borrow_and_qualified_scopes():
    from factoryline.intent_quality import _database_structure

    def project(code):
        return _database_structure({"meter.py": code.encode()}, "sqlite", None)

    source = """import sqlite3
def store(db, key):
    if type(db) is not sqlite3.Connection:
        raise TypeError
    db.execute("CREATE TABLE IF NOT EXISTS pairs (id TEXT PRIMARY KEY, amount INTEGER)")
    db.execute("CREATE INDEX IF NOT EXISTS by_amount ON pairs(amount)")
    if not {"id","amount"} <= {r[1] for r in db.execute("PRAGMA table_info(pairs)")}:
        raise ValueError
    if not {"owner","id"} <= {r[1] for r in db.execute("PRAGMA table_info(owners)")}:
        raise ValueError
    if key:
        db.execute("INSERT OR IGNORE INTO owners SELECT pairs.id,pairs.id FROM pairs WHERE pairs.id=?", (key,))
    return db.execute("SELECT SUM(pairs.amount) FROM pairs WHERE pairs.id IN (SELECT owners.id FROM owners WHERE owners.owner=?)", (key,)).fetchone()
def read(key):
    db = sqlite3.connect(":memory:")
    return store(db, key)
"""
    result = project(source)
    assert result["status"] == "COMPLETE" and not result["gaps"]
    assert {q["operation"] for q in result["queries"]} == {"insert", "select"}
    assert all(
        set(q["scoped_tables"]) == {"owners", "pairs"} for q in result["queries"]
    )
    for before, after in (
        ("pairs(amount)", "pairs(missing)"),
        ('{"id","amount"}', '{"id"}'),
        ("SUM(pairs.amount)", "SUM(pairs.missing)"),
        ("SELECT owners.id", "SELECT pairs.id"),
        ("SELECT owners.id", "SELECT id"),
        ("SELECT owners.id", "SELECT owners.*"),
        ("owners.owner=?", "owners.unknown=?"),
        ("if key:", "if key:\n        external(db)"),
        ("if key:", "if key:\n        db.rollback()"),
        ("if key:", "if key:\n        return db.execute"),
        ("if key:", "if key:\n        yield db"),
        (".fetchone()", ""),
        (".fetchone()", ".fetchone"),
        ("type(db)", "other(db)"),
    ):
        assert project(source.replace(before, after))["gaps"], after


@pytest.mark.parametrize(
    "extra",
    [
        "",
        "import sqlite3",
        "from sqlite3 import connect",
        "exec(example)",
        "builtins.exec(example)",
        "alias = exec",
        "conn.execute(query)",
        "__import__('sqlite3')",
        "invalid =",
        "import sqlite3 as driver",
        "alias = 'sqlite3'",
        "db.executescript(query)",
        "eval(example)",
        "compile(example, name, mode)",
    ],
)
def test_driver_example_requires_no_dialect_only_when_inert(tmp_path, extra):
    from factoryline import context_efficiency as ce, review_audits

    path = tmp_path / "test_example.py"
    raw = b"example = 'import sqlite3\\ndb = sqlite3.connect(path)'\n" + extra.encode()
    raw = b"def execute(node): return node\ncallback = execute\n" + raw
    if extra != "invalid =":
        ast.parse(raw)
    path.write_bytes(raw)
    graph = ce.database_workspace_context(
        tmp_path,
        {path: raw},
        review_audits._security_source_bytes,
        [dict(path=path.name, state="read", retained=True)],
    )
    if extra:
        assert graph["status"] == "INCOMPLETE"
        assert "database_dialect_confirmation_required" in graph["gaps"]
    else:
        assert graph["status"] == "NOT_APPLICABLE"
        assert graph["gaps"] == []
        assert graph["discovery"]["source_selection"] == "not_applicable"


@pytest.mark.parametrize("driver", ["psycopg", "psycopg2"])
def test_postgres_receiver_requires_unchanged_connect_and_cursor(driver):
    from factoryline.intent_quality import _database_structure

    def project(mutation="", factory="pg.connect", query="SELECT 1"):
        source = (
            f"import {driver} as pg\n{mutation}\n"
            f"db = {factory}(dsn)\ncur = db.cursor()\ncur.execute({query!r})\n"
        )
        return _database_structure({"app.py": source.encode()}, "postgres", None)

    proven = project()
    assert proven["status"] == "COMPLETE" and len(proven["queries"]) == 1
    missing = project(query="SELECT id FROM events")
    assert "query_table_unresolved:events" in missing["gaps"]
    for mutation in (
        "pg.connect = replacement",
        "del pg.connect",
        "setattr(pg, 'connect', replacement)",
        "monkeypatch.setattr(pg, 'connect', replacement)",
        "pg.__dict__['connect'] = replacement",
        "vars(pg)['connect'] = replacement",
        "copy = pg\ncopy.connect = replacement",
        f"import sys\nsys.modules['{driver}'].connect = replacement",
    ):
        report = project(mutation)
        assert "python_execute_receiver_unproven:app.py" in report["gaps"], mutation
        assert not report["queries"]
    imported = project(
        f"pg.connect = replacement\nfrom {driver} import connect", "connect"
    )
    assert "python_execute_receiver_unproven:app.py" in imported["gaps"]
    injected = project(
        "def wrapper(cursor: pg.Cursor):\n    cursor.execute('SELECT 2')", "custom"
    )
    assert "python_execute_receiver_unproven:app.py" in injected["gaps"]
    assert not injected["queries"]


@pytest.mark.parametrize("driver", ["psycopg", "psycopg2"])
def test_postgres_native_managers_preserve_driver_and_scope(driver):
    prefix = f"import {driver} as pg\n"
    connection = "with pg.connect(dsn, connect_timeout=5) as db:\n"
    cursor = "    with db.cursor() as cur:\n        cur.execute('SELECT 1::int')\n"
    manager = prefix + connection
    nested = manager + cursor
    local = f"""def read(dsn):
    from {driver} import connect as open_db
    with open_db(dsn) as db, db.cursor() as cur:
        cur.execute('SELECT 1::int')"""
    for code in (nested, local):
        result = _project_db(code, "postgres")
        assert result["status"] == "COMPLETE" and result["gaps"] == []
        (query,) = result["queries"]
        assert query["source"]["kind"] == "psycopg_execute"
        assert query["source"]["line"] == 4 and query["operation"] == "select"
    direct = manager + "    db.execute('SELECT 1::int')\n"
    assert bool(_project_db(direct)["queries"]) == (driver == "psycopg")
    conn = prefix + "db = pg.connect(dsn)\n"
    cursor = conn + "cur = db.cursor()\n"
    assigned = cursor + "cur.execute('SELECT 1::int')"
    schema = {"app.sql": b"CREATE TABLE users (id INT)"}
    closed = cursor + "try:\n    cur.execute('SELECT 1')\nfinally:\n    cur.close()"
    assert _project_db(closed, "postgres")["status"] == "COMPLETE"
    deferred = cursor + "def cleanup(cur): cur.close()\ncur.execute('SELECT 1')"
    assert _project_db(deferred, "postgres")["status"] == "COMPLETE"
    helper = "def change(proxy): proxy.execute = replacement\n"
    assert (
        _project_db(cursor + helper + "cur.execute('SELECT 1')", "postgres")["status"]
        == "COMPLETE"
    )
    contexts = [nested, assigned, local]
    if driver == "psycopg":
        contexts.extend([direct, conn + "db.execute('SELECT 1::int')"])
    sqlite = "import sqlite3\ndb = sqlite3.connect('app.db')\n"
    lookup = "db.execute('SELECT id FROM users')"
    create = "db.execute('CREATE TABLE users (id INT)')\n"
    unresolved = ["query_table_unresolved:users"]
    assert _project_db(sqlite + lookup, "postgres", **schema)["gaps"] == unresolved
    assert not _project_db(sqlite + create + lookup, "postgres")["gaps"]
    for source in contexts:
        mixed = _project_db(source.replace("1::int", "id FROM users"), **schema)
        assert mixed["gaps"] == unresolved
        assert mixed["queries"][0]["schema_unknown"]
    aliased = prefix + "db=other=pg.connect(dsn)\nother.cursor_factory=fake\n"
    reused = manager + "    cur = db.cursor()\n" + connection
    patched = f"patch('{driver}.connect')"
    call = "with pg.connect(dsn) as db: db.execute('SELECT 1')"
    for source in (
        cursor + "db.close()\ndb = pg.connect(dsn)\ncur.execute('SELECT 1')",
        reused + "    cur.execute('SELECT 1')",
        f"def read():\n    with {patched}:\n        {prefix}        {call}",
        prefix + f"@{patched}\ndef read(mock):\n    {call}",
        f"def read():\n    import {driver} as alt\n    with patch.object(alt, 'connect', new=fake):\n        {prefix}        {call}",
        cursor + helper + "change(cur)\ncur.execute('SELECT 1')",
        cursor + "change(handle=cur)\ncur.execute('SELECT 1')",
        cursor + "change([cur])\ncur.execute('SELECT 1')",
        manager + "    cur=db.cursor()\ncur.execute('SELECT 1')",
        manager + "    cur=x=db.cursor(); x.execute=fake; cur.execute('SELECT 1')",
        nested.removeprefix(prefix) + prefix,
        f"def tamper():\n    import {driver} as alt\n    alt.connect=fake\ntamper()\n"
        + nested,
        assigned.replace("cur.execute", "db.close()\ncur.execute"),
        aliased + assigned.removeprefix(conn),
        nested.replace("pg.connect", "injected"),
        nested.replace("dsn,", "dsn, cursor_factory=custom,"),
        nested.replace("dsn,", "**options,"),
        nested.replace("cursor()", "cursor(cursor_factory=custom)"),
        nested.replace("    with", "    db.cursor = injected\n    with"),
        nested.replace("    with", "    db = injected\n    with"),
        nested.replace("cur.execute", "cur.execute = injected\n        cur.execute"),
        nested.replace("    with", "    setattr(db, 'cursor', fake)\n    with"),
        nested.replace("    with", "    db.close()\n    with"),
        prefix + "def read(pg):\n    " + connection + "        db.execute('SELECT 1')",
        nested.replace(connection, "pg.connect = injected\n" + connection),
        local.replace("    with", "    open_db = injected\n    with"),
        local.replace("from ", "from ."),
        local.replace("        cur.execute", "        pass\n    cur.execute"),
    ):
        result = _project_db(source, "postgres")
        assert result["gaps"] == ["python_execute_receiver_unproven:db.py"], source
        assert result["queries"] == [], source


def test_guarded_index_needs_native_receiver_and_exact_table_columns():
    code = """import sqlite3
def add(db):
    if type(db) is not sqlite3.Connection:
        raise TypeError
    if not {'id'} <= {row[1] for row in db.execute('PRAGMA table_info(items)')}:
        raise ValueError
    db.execute('CREATE INDEX IF NOT EXISTS ix ON items(id)')
"""

    assert _project_db(code)["status"] == "COMPLETE"
    for bad in (
        code.replace("items(id)", "items(other)"),
        code.replace("items(id)", "orders(id)"),
        code.replace("items(id)", "items(lower(id))"),
        code.replace("raise TypeError", "pass"),
        code.replace("raise ValueError", "pass"),
        code.replace("table_info(items)", "table_info(other)"),
        code + "    db.execute('SELECT missing FROM items')\n",
    ):
        assert _project_db(bad)["status"] == "INCOMPLETE", bad


def test_sqlite_second_schema_guard_requires_fresh_column_evidence():
    def project(column):
        code = f"""import sqlite3
def read(conn):
    if type(conn) is not sqlite3.Connection:
        raise TypeError
    if not {{"id"}} <= {{r[1] for r in conn.execute("PRAGMA table_info(records)")}}:
        return None
    if not {{"note"}} <= {{r[1] for r in conn.execute("PRAGMA table_info(records)")}}:
        return None
    return conn.execute("SELECT {column} FROM records").fetchone()
"""
        return _project_db(code)

    assert project("note")["status"] == "COMPLETE"
    assert "query_column_unresolved:records.extra" in project("extra")["gaps"]


def test_sqlite_borrowed_parameters_do_not_authorize_escape_or_dynamic_writes():
    def project(operation):
        code = f"""import sqlite3
def helper(db: sqlite3.Connection, value):
    {operation}
def write():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE items(id INTEGER)")
    helper(db, 42)
"""
        return _project_db(code)

    execute = 'db.execute("UPDATE items SET id=?", (value,))'
    assert (
        "python_connection_escape_schema_unknown:db.py" not in project(execute)["gaps"]
    )
    for operation in (
        "return " + execute,
        "return (db.execute('SELECT 1').fetchone() for _ in range(2))",
        "db.execute(value)",
        "db.execute('DROP TABLE items')",
        "db.execute('UPDATE items SET id=?', (mutate(db),))",
    ):
        assert (
            "python_connection_escape_schema_unknown:db.py"
            in project(operation)["gaps"]
        )


def test_checked_adapter_requires_one_canonical_captured_provider():
    """No import path, duplicate module or stale digest can attest a guard."""
    path = "factoryline/entitlement_http_server.py"
    raw = (Path(__file__).resolve().parents[1] / path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    mod = "factoryline.entitlement_http_server"
    sources = [(path, raw, digest, "python")]
    modules, _, _ = iq._db_python_parse_modules(sources)
    assert mod in boundaries._db_adapter_trusted(modules, sources)
    assert not boundaries._db_adapter_trusted({}, sources)
    twin = path.removesuffix(".py") + "/__init__.py"
    variants = [
        sources + [(twin, raw, digest, "python")],
        [(path, raw + b"\n", hashlib.sha256(raw + b"\n").hexdigest(), "python")],
    ]
    for inputs in variants:
        candidates, _, _ = iq._db_python_parse_modules(inputs)
        assert not boundaries._db_adapter_trusted(candidates, inputs)


def test_checked_adapter_stream_requires_capture_bound_tree():
    path = "factoryline/entitlement_http_server.py"
    raw = (Path(__file__).resolve().parents[1] / path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    sources = [(path, b"", digest, "python")]
    detached = ast.parse("def checked_connection(db): return db")
    modules, _, _ = iq._db_python_parse_modules(sources, {path: detached})
    assert not boundaries._db_adapter_trusted(modules, sources)
    detached._oracle_source_sha256 = digest
    streamed, _ = iq._db_streamed_sources(
        Path("."),
        [{"path": path, "state": "read"}],
        lambda *_: raw,
        {Path(path): detached},
    )
    assert streamed.trees[path] is not detached
    assert ast.dump(streamed.trees[path]) == ast.dump(ast.parse(raw))
    modules, _, _ = iq._db_python_parse_modules(sources, streamed.trees)
    assert boundaries._db_adapter_trusted(modules, sources)
    stale = [(path, b"", "0" * 64, "python")]
    modules, _, _ = iq._db_python_parse_modules(stale, streamed.trees)
    assert not boundaries._db_adapter_trusted(modules, stale)
