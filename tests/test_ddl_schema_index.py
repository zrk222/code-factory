"""Regression & security tests for cross-module DDL schema indexing."""

from __future__ import annotations

import hashlib
from pathlib import Path

from factoryline.context_efficiency import database_workspace_context


def _read_source(root: Path, rel: str) -> bytes:
    target = (root / rel).resolve()
    if not target.is_relative_to(root.resolve()):
        raise ValueError("escape")
    return target.read_bytes()


def test_cross_module_ddl_resolves_imported_table_and_binds_source_hash(tmp_path: Path):
    pkg = tmp_path / "myapp"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    schema_py = pkg / "schema.py"
    schema_src = (
        "import sqlite3\n"
        "def init_db(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    conn.execute(\n"
        "        'CREATE TABLE IF NOT EXISTS audit_events ('\n"
        "        'id INTEGER PRIMARY KEY, event_hash TEXT, payload_json TEXT)'\n"
        "    )\n"
        "    conn.commit()\n"
        "    conn.close()\n"
    )
    schema_py.write_text(schema_src, encoding="utf-8")

    test_py = tmp_path / "test_audit.py"
    test_src = (
        "import sqlite3\n"
        "from myapp.schema import init_db\n"
        "def test_corrupt_hash(tmp_path):\n"
        "    db_path = tmp_path / 'a.db'\n"
        "    init_db(db_path)\n"
        "    conn = sqlite3.connect(db_path)\n"
        "    conn.execute(\"UPDATE audit_events SET event_hash = 'bad'\")\n"
        "    conn.close()\n"
    )
    test_py.write_text(test_src, encoding="utf-8")
    (tmp_path / "factory.database.json").write_text(
        '{"schema": "factory.database-context-config.v1", "dialect": "sqlite"}',
        encoding="utf-8",
    )

    # Scoped scan ONLY includes test_audit.py (simulating a PR that only edits the test)
    py_sources = {test_py: test_src.encode("utf-8")}
    inventory = [{"path": "test_audit.py", "state": "read", "retained": True}]
    result = database_workspace_context(tmp_path, py_sources, _read_source, inventory)

    assert "query_table_unresolved:audit_events" not in result["gaps"]
    assert result["status"] == "COMPLETE"
    assert "myapp/schema.py" in result["discovery"].get("imported_schema_modules", [])
    bound = {b["path"]: b["sha256"] for b in result["configuration_sources"]}
    assert (
        bound["myapp/schema.py"] == hashlib.sha256(schema_py.read_bytes()).hexdigest()
    )


def test_cross_module_ddl_catches_invalid_column_on_imported_table(tmp_path: Path):
    pkg = tmp_path / "myapp"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "schema.py").write_text(
        "import sqlite3\n"
        "def init_db(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    conn.execute('CREATE TABLE records (id INTEGER PRIMARY KEY, title TEXT)')\n",
        encoding="utf-8",
    )
    test_py = tmp_path / "test_bad_col.py"
    test_src = (
        "import sqlite3\n"
        "from myapp.schema import init_db\n"
        "def check(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    return conn.execute('SELECT nonexistent_col FROM records').fetchall()\n"
    )
    test_py.write_text(test_src, encoding="utf-8")
    (tmp_path / "factory.database.json").write_text(
        '{"schema": "factory.database-context-config.v1", "dialect": "sqlite"}',
        encoding="utf-8",
    )

    result = database_workspace_context(
        tmp_path,
        {test_py: test_src.encode("utf-8")},
        _read_source,
        [{"path": "test_bad_col.py", "state": "read", "retained": True}],
    )
    assert result["status"] == "INCOMPLETE"
    assert "query_table_unresolved:records" not in result["gaps"]
    assert "query_column_unresolved:records.nonexistent_col" in result["gaps"]


def test_cross_module_ddl_does_not_resolve_unimported_module_or_memory_private_schema(
    tmp_path: Path,
):
    # Unimported schema module MUST NOT resolve table!
    (tmp_path / "unimported_schema.py").write_text(
        "import sqlite3\n"
        "def setup(p):\n"
        "    sqlite3.connect(p).execute('CREATE TABLE secret_tbl (id INT)')\n",
        encoding="utf-8",
    )
    caller = tmp_path / "caller.py"
    caller_src = (
        "import sqlite3\n"
        "def read(p):\n"
        "    conn = sqlite3.connect(p)\n"
        "    return conn.execute('SELECT id FROM secret_tbl').fetchall()\n"
    )
    caller.write_text(caller_src, encoding="utf-8")
    (tmp_path / "factory.database.json").write_text(
        '{"schema": "factory.database-context-config.v1", "dialect": "sqlite"}',
        encoding="utf-8",
    )

    result = database_workspace_context(
        tmp_path,
        {caller: caller_src.encode("utf-8")},
        _read_source,
        [{"path": "caller.py", "state": "read", "retained": True}],
    )
    assert result["status"] == "INCOMPLETE"
    assert "query_table_unresolved:secret_tbl" in result["gaps"]

    # Private :memory: connection MUST STILL stay unresolved even if module is imported!
    (tmp_path / "mem_schema.py").write_text(
        "import sqlite3\n"
        "def setup(p):\n"
        "    sqlite3.connect(p).execute('CREATE TABLE mem_tbl (id INT)')\n",
        encoding="utf-8",
    )
    mem_caller = tmp_path / "mem_caller.py"
    mem_src = (
        "import sqlite3\n"
        "import mem_schema\n"
        "def read():\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return conn.execute('SELECT id FROM mem_tbl').fetchall()\n"
    )
    mem_caller.write_text(mem_src, encoding="utf-8")
    result2 = database_workspace_context(
        tmp_path,
        {mem_caller: mem_src.encode("utf-8")},
        _read_source,
        [{"path": "mem_caller.py", "state": "read", "retained": True}],
    )
    assert result2["status"] == "INCOMPLETE"
    assert "query_table_unresolved:mem_tbl" in result2["gaps"]


def test_cross_module_ddl_preserves_dynamic_sql_and_unconfirmed_dialect_gaps(
    tmp_path: Path,
):
    (tmp_path / "schema_mod.py").write_text(
        "import sqlite3\n"
        "def setup(p):\n"
        "    sqlite3.connect(p).execute('CREATE TABLE items (id INT)')\n",
        encoding="utf-8",
    )
    caller = tmp_path / "dyn.py"
    caller_src = (
        "import sqlite3\n"
        "import schema_mod\n"
        "def run(p, tbl):\n"
        "    conn = sqlite3.connect(p)\n"
        "    conn.execute('SELECT id FROM items')\n"
        "    conn.execute(f'SELECT * FROM {tbl}')\n"
    )
    caller.write_text(caller_src, encoding="utf-8")
    # Note: NO factory.database.json!
    result = database_workspace_context(
        tmp_path,
        {caller: caller_src.encode("utf-8")},
        _read_source,
        [{"path": "dyn.py", "state": "read", "retained": True}],
    )
    assert result["status"] == "INCOMPLETE"
    assert "query_table_unresolved:items" not in result["gaps"]
    assert "database_dialect_confirmation_required" in result["gaps"]
    assert any(
        "dynamic" in g or "non_literal" in g or "unsupported" in g
        for g in result["gaps"]
    )


def test_cross_module_ddl_resolves_real_continuity_tables_and_catches_bad_column(
    tmp_path: Path,
):
    repo_root = Path(__file__).resolve().parents[1]
    continuity_bytes = (repo_root / "factoryline" / "continuity.py").read_bytes()

    pkg = tmp_path / "factoryline"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "continuity.py").write_bytes(continuity_bytes)
    (tmp_path / "factory.database.json").write_text(
        '{"schema": "factory.database-context-config.v1", "dialect": "sqlite"}',
        encoding="utf-8",
    )

    valid_test = tmp_path / "test_cont_valid.py"
    valid_src = (
        "import sqlite3\n"
        "from factoryline.continuity import ContinuityStore\n"
        "def check_tamper(db_path):\n"
        "    conn = sqlite3.connect(db_path)\n"
        "    conn.execute(\"UPDATE continuity_audit_events SET event_hash = 'tampered'\")\n"
        "    conn.execute(\"UPDATE continuity_records SET record_sha256 = 'tampered'\")\n"
        "    conn.close()\n"
    )
    valid_test.write_text(valid_src, encoding="utf-8")
    res_ok = database_workspace_context(
        tmp_path,
        {valid_test: valid_src.encode("utf-8")},
        _read_source,
        [{"path": "test_cont_valid.py", "state": "read", "retained": True}],
    )
    assert res_ok["status"] == "COMPLETE"
    assert "query_table_unresolved:continuity_audit_events" not in res_ok["gaps"]
    assert "query_table_unresolved:continuity_records" not in res_ok["gaps"]
    bound = {b["path"]: b["sha256"] for b in res_ok["configuration_sources"]}
    assert (
        bound["factoryline/continuity.py"]
        == hashlib.sha256(continuity_bytes).hexdigest()
    )

    bad_test = tmp_path / "test_cont_bad_col.py"
    bad_src = (
        "import sqlite3\n"
        "from factoryline.continuity import ContinuityStore\n"
        "def check_bad(db_path):\n"
        "    conn = sqlite3.connect(db_path)\n"
        "    conn.execute(\"UPDATE continuity_records SET non_existent_col = 'x'\")\n"
        "    conn.close()\n"
    )
    bad_test.write_text(bad_src, encoding="utf-8")
    res_bad = database_workspace_context(
        tmp_path,
        {bad_test: bad_src.encode("utf-8")},
        _read_source,
        [{"path": "test_cont_bad_col.py", "state": "read", "retained": True}],
    )
    assert res_bad["status"] == "INCOMPLETE"
    assert (
        "query_column_unresolved:continuity_records.non_existent_col" in res_bad["gaps"]
    )
