"""Regression & security tests for cross-module DDL schema indexing."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from factoryline import intent_quality as iq, service_boundaries as boundaries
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


def test_cross_module_ddl_ignores_docstring_only_and_unexecuted_create_table(
    tmp_path: Path,
):
    (tmp_path / "factory.database.json").write_text(
        '{"schema": "factory.database-context-config.v1", "dialect": "sqlite"}',
        encoding="utf-8",
    )
    (tmp_path / "schema.py").write_text(
        '"""CREATE TABLE things(id INTEGER)"""\n'
        "def helper():\n"
        '    """CREATE TABLE things(id INTEGER)"""\n'
        "    unused = 'CREATE TABLE things(id INTEGER)'\n"
        "    return 1\n",
        encoding="utf-8",
    )
    query_py = tmp_path / "query.py"
    query_src = (
        "import sqlite3\n"
        "import schema\n"
        "def run(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    return conn.execute('SELECT id FROM things').fetchall()\n"
    )
    query_py.write_text(query_src, encoding="utf-8")

    res = database_workspace_context(
        tmp_path,
        {query_py: query_src.encode("utf-8")},
        _read_source,
        [{"path": "query.py", "state": "read", "retained": True}],
    )
    assert res["status"] == "INCOMPLETE"
    assert "query_table_unresolved:things" in res["gaps"]


def test_cross_module_ddl_ignores_dead_branch_and_type_checking_imports(
    tmp_path: Path,
):
    (tmp_path / "factory.database.json").write_text(
        '{"schema": "factory.database-context-config.v1", "dialect": "sqlite"}',
        encoding="utf-8",
    )
    (tmp_path / "schema.py").write_text(
        "import sqlite3\n"
        "def init_db(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    conn.execute('CREATE TABLE things(id INTEGER)')\n",
        encoding="utf-8",
    )
    for idx, guard in enumerate(
        (
            "if False:\n    import schema\n",
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import schema\n",
            "if 0:\n    import schema\n",
        )
    ):
        query_py = tmp_path / f"dead_{idx}.py"
        query_src = (
            "import sqlite3\n"
            f"{guard}"
            "def run(path):\n"
            "    conn = sqlite3.connect(path)\n"
            "    return conn.execute('SELECT id FROM things').fetchall()\n"
        )
        query_py.write_text(query_src, encoding="utf-8")
        res = database_workspace_context(
            tmp_path,
            {query_py: query_src.encode("utf-8")},
            _read_source,
            [{"path": f"dead_{idx}.py", "state": "read", "retained": True}],
        )
        assert res["status"] == "INCOMPLETE", f"guard {guard!r} falsely resolved"
        assert "query_table_unresolved:things" in res["gaps"]


def test_cross_module_ddl_keeps_conflicting_imported_schemas_incomplete(tmp_path: Path):
    (tmp_path / "factory.database.json").write_text(
        '{"schema": "factory.database-context-config.v1", "dialect": "sqlite"}',
        encoding="utf-8",
    )
    (tmp_path / "schema.py").write_text(
        "import sqlite3\n"
        "def init_a(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    conn.execute('CREATE TABLE things(id INTEGER)')\n",
        encoding="utf-8",
    )
    (tmp_path / "z.py").write_text(
        "import sqlite3\n"
        "def init_b(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    conn.execute('CREATE TABLE things(other TEXT)')\n",
        encoding="utf-8",
    )
    query_py = tmp_path / "query.py"
    query_src = (
        "import sqlite3\n"
        "import schema\n"
        "import z\n"
        "def run(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    return conn.execute('SELECT id FROM things').fetchall()\n"
    )
    query_py.write_text(query_src, encoding="utf-8")

    res = database_workspace_context(
        tmp_path,
        {query_py: query_src.encode("utf-8")},
        _read_source,
        [{"path": "query.py", "state": "read", "retained": True}],
    )
    assert res["status"] == "INCOMPLETE"
    assert any(
        g in res["gaps"]
        for g in (
            "query_table_unresolved:things",
            "query_table_schema_conflict:things",
        )
    )


def test_cross_module_ddl_scopes_imports_per_query_file(tmp_path: Path):
    (tmp_path / "factory.database.json").write_text(
        '{"schema": "factory.database-context-config.v1", "dialect": "sqlite"}',
        encoding="utf-8",
    )
    (tmp_path / "schema.py").write_text(
        "import sqlite3\n"
        "def init_db(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    conn.execute('CREATE TABLE things(id INTEGER)')\n",
        encoding="utf-8",
    )
    q1 = tmp_path / "q_with_import.py"
    q1_src = (
        "import sqlite3\n"
        "import schema\n"
        "def run_a(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    return conn.execute('SELECT id FROM things').fetchall()\n"
    )
    q2 = tmp_path / "q_without_import.py"
    q2_src = (
        "import sqlite3\n"
        "def run_b(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    return conn.execute('SELECT id FROM things').fetchall()\n"
    )
    q1.write_text(q1_src, encoding="utf-8")
    q2.write_text(q2_src, encoding="utf-8")

    res = database_workspace_context(
        tmp_path,
        {q1: q1_src.encode("utf-8"), q2: q2_src.encode("utf-8")},
        _read_source,
        [
            {"path": "q_with_import.py", "state": "read", "retained": True},
            {"path": "q_without_import.py", "state": "read", "retained": True},
        ],
    )
    assert res["status"] == "INCOMPLETE"
    assert "query_table_unresolved:things" in res["gaps"]


def test_cross_module_ddl_ignores_dead_branch_execute_and_supports_sql_constant(
    tmp_path: Path,
):
    (tmp_path / "factory.database.json").write_text(
        '{"schema": "factory.database-context-config.v1", "dialect": "sqlite"}',
        encoding="utf-8",
    )
    (tmp_path / "dead_schema.py").write_text(
        "import sqlite3\n"
        "def init_db(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    if False:\n"
        "        conn.execute('CREATE TABLE things(id INTEGER)')\n",
        encoding="utf-8",
    )
    q_dead = tmp_path / "q_dead.py"
    q_dead_src = (
        "import sqlite3\n"
        "import dead_schema\n"
        "def run(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    return conn.execute('SELECT id FROM things').fetchall()\n"
    )
    q_dead.write_text(q_dead_src, encoding="utf-8")
    res_dead = database_workspace_context(
        tmp_path,
        {q_dead: q_dead_src.encode("utf-8")},
        _read_source,
        [{"path": "q_dead.py", "state": "read", "retained": True}],
    )
    assert res_dead["status"] == "INCOMPLETE"
    assert "query_table_unresolved:things" in res_dead["gaps"]

    # Live module-level constant actually passed to executescript MUST still resolve!
    (tmp_path / "const_schema.py").write_text(
        "import sqlite3\n"
        "DDL = 'CREATE TABLE things(id INTEGER PRIMARY KEY)'\n"
        "def init_db(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    conn.executescript(DDL)\n",
        encoding="utf-8",
    )
    q_live = tmp_path / "q_live.py"
    q_live_src = (
        "import sqlite3\n"
        "import const_schema\n"
        "def run(path):\n"
        "    conn = sqlite3.connect(path)\n"
        "    return conn.execute('SELECT id FROM things').fetchall()\n"
    )
    q_live.write_text(q_live_src, encoding="utf-8")
    res_live = database_workspace_context(
        tmp_path,
        {q_live: q_live_src.encode("utf-8")},
        _read_source,
        [{"path": "q_live.py", "state": "read", "retained": True}],
    )
    assert res_live["status"] == "COMPLETE"
    assert "const_schema.py" in res_live["discovery"].get("imported_schema_modules", [])


def test_resolve_imported_ddl_tables_preserves_truncated_evidence(tmp_path):
    from factoryline.intent_quality import resolve_imported_ddl_tables

    result = {"status": "INCOMPLETE", "gaps": ["query_table_unresolved:items"]}
    assert (
        resolve_imported_ddl_tables(
            tmp_path,
            {"q.py": b"import schema"},
            None,
            result,
            "sqlite",
            None,
            [],
            ["source_limit"],
            None,
            None,
        )
        == []
    )
    assert result == {"status": "INCOMPLETE", "gaps": ["query_table_unresolved:items"]}


def test_selected_ddl_imports_skip_probes_but_other_paths_stay_checked(
    tmp_path, monkeypatch
):
    from factoryline import intent_quality as iq

    probes = []
    resolutions = []
    resolve = Path.resolve

    def record_resolution(path, *args, **kwargs):
        if path == tmp_path:
            resolutions.append(path)
        return resolve(path, *args, **kwargs)

    def reject(root, resolved, rel):
        probes.append(rel)
        return False

    monkeypatch.setattr(Path, "resolve", record_resolution)
    monkeypatch.setattr(iq, "_safe_candidate_file", reject)
    selected = {
        "a.py": b"import local\nfrom other import item\nimport other\n",
        "b.py": b"import other\n",
        "local.py": b"",
    }
    iq._collect_per_file_ddl_resolutions(
        tmp_path,
        ["a.py", "b.py"],
        selected,
        None,
        set(),
        {},
        "sqlite",
        _read_source,
        iq,
    )
    assert "local.py" not in probes
    assert "local/__init__.py" in probes
    assert probes.count("other.py") == 2
    assert resolutions == [tmp_path]


def test_ddl_candidate_one_probe_and_rechecks_after_changes(tmp_path, monkeypatch):
    from factoryline import intent_quality as iq

    original = Path.stat
    reads = []
    target = tmp_path / "schema.py"
    resolved = tmp_path.resolve()

    def count(path, *args, **kwargs):
        if path == target:
            reads.append(kwargs.get("follow_symlinks", True))
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", count)
    assert not iq._safe_candidate_file(tmp_path, resolved, target.name)
    assert reads == [False]
    target.write_bytes(b"")
    assert iq._safe_candidate_file(tmp_path, resolved, target.name)
    assert not iq._safe_candidate_file(tmp_path, resolved, ".")


def test_ddl_candidate_rejects_symlink_before_following_it(tmp_path, monkeypatch):
    import stat
    from types import SimpleNamespace

    from factoryline import intent_quality as iq

    resolved = tmp_path.resolve()
    (tmp_path / "schema.py").write_bytes(b"")
    monkeypatch.setattr(
        Path, "lstat", lambda self: SimpleNamespace(st_mode=stat.S_IFLNK)
    )
    assert not iq._safe_candidate_file(tmp_path, resolved, "schema.py")


def test_selected_schema_uses_captured_tuple_and_revalidates_columns(tmp_path):
    from factoryline import intent_quality as iq, database_context_audit as db

    provider = b"""import sqlite3
SCHEMA = ('CREATE TABLE ledger(id INTEGER)',)
def init(path):
    conn = sqlite3.connect(path)
    for sql in SCHEMA:
        conn.execute(sql)
"""
    caller = b"import store\n"
    (tmp_path / "store.py").write_bytes(provider.replace(b"id INTEGER", b"wrong TEXT"))

    def resolve(raw, *, extra=None, source=caller, **flags):
        selected = {"store.py": raw, "caller.py": source, **(extra or {})}
        query = dict(
            source={"path": "caller.py", "kind": "sqlite_execute"},
            tables=["ledger"],
            columns=[dict(table="ledger", name="id")],
            **flags,
        )
        result = dict(
            queries=[query], tables=[], gaps=["query_table_unresolved:ledger"]
        )
        bindings = []
        iq.resolve_imported_ddl_tables(
            tmp_path,
            selected,
            None,
            result,
            "sqlite",
            _read_source,
            bindings,
            [],
            iq,
            db,
        )
        return result["gaps"], bindings

    gaps, pins = resolve(provider)
    assert gaps == []
    assert pins == [
        dict(
            path="store.py",
            sha256=hashlib.sha256(provider).hexdigest(),
            bytes=len(provider),
        )
    ]
    wrong = provider.replace(b"id INTEGER", b"wrong TEXT")
    assert resolve(wrong)[0] == ["query_column_unresolved:ledger.id"]
    assert (
        "query_table_schema_conflict:ledger"
        in resolve(provider, extra={"other.py": wrong}, source=b"import store, other")[
            0
        ]
    )
    missing = ["query_table_unresolved:ledger"]
    for bad in (
        provider.replace(b"connect(path)", b"connect(':memory:')"),
        provider.replace(b"sqlite3.connect", b"fake.connect"),
        provider.replace(b"conn.execute(sql)", b"pass"),
        provider.replace(
            b"for sql in SCHEMA:", b"if True: return\n    for sql in SCHEMA:"
        ),
        provider.replace(
            b"for sql in SCHEMA:", b"conn.execute('BEGIN')\n    for sql in SCHEMA:"
        )
        + b"    conn.rollback()\n",
        provider + b"    conn.execute('ROLLBACK')\n",
        provider.replace(
            b"for sql in SCHEMA:", b"SCHEMA = other\n    for sql in SCHEMA:"
        ),
        provider.replace(
            b"for sql in SCHEMA:", b"conn = fake()\n    for sql in SCHEMA:"
        ),
        provider.replace(
            b"for sql in SCHEMA:", b"if False:\n        for sql in SCHEMA:"
        ).replace(b"        conn.execute", b"            conn.execute"),
    ):
        assert resolve(bad)[0] == missing
    assert resolve(provider, source=b"if False:\n    import store")[0] == missing
    assert resolve(provider, private_schema_only=True)[0] == missing
    assert resolve(provider, schema_unknown=True)[0] == missing


def test_local_schema_requires_real_sqlite_receiver_and_live_ddl(tmp_path):
    from factoryline import intent_quality as iq, database_context_audit as db

    code = b"""import sqlite3
def open_store(path):
    con = sqlite3.connect(path)
    con.executescript('CREATE TABLE ledger(id INTEGER);')
    return con
def read(path):
    con = open_store(path)
    return con.execute('SELECT id FROM ledger')
"""
    query = dict(
        source={"path": "local.py", "kind": "sqlite_execute"},
        tables=["ledger"],
        columns=[],
    )
    missing = ["query_table_unresolved:ledger"]
    for raw, expected in (
        (code, []),
        (
            code.replace(
                b"sqlite3.connect(path)", b"sqlite3.connect('one.db')"
            ).replace(b"con = open_store(path)", b"con = sqlite3.connect('two.db')"),
            missing,
        ),
        (code.replace(b"con.executescript", b"fake.executescript"), missing),
        (code.replace(b"con.executescript", b"if False: con.executescript"), missing),
        (
            code.replace(
                b"sqlite3.connect(path)", b"sqlite3.connect('file:memdb?mode=memory')"
            ),
            missing,
        ),
    ):
        result = dict(queries=[query], tables=[], gaps=missing)
        iq.resolve_imported_ddl_tables(
            tmp_path,
            {"local.py": raw},
            None,
            result,
            "sqlite",
            _read_source,
            [],
            [],
            iq,
            db,
        )
        assert result["gaps"] == expected


def test_sqlite_fts5_schema_requires_supported_tokenizer_and_visible_fields():
    from factoryline import intent_quality as iq

    ddl = "CREATE VIRTUAL TABLE docs USING fts5(title, body, tokenize='unicode61');"
    query = "SELECT d.rowid FROM docs d WHERE d.docs MATCH ? ORDER BY bm25(d.docs);"

    def gaps(sql):
        return iq.database_structure({"schema.sql": sql.encode()}, "sqlite")["gaps"]

    assert not gaps(ddl + query)
    assert not gaps(ddl.replace("unicode61", "trigram") + query)
    assert gaps(ddl + query.replace("d.rowid", "d.missing"))
    for invalid in (
        "title, title, tokenize='unicode61'",
        "rank, tokenize='unicode61'",
        "body, tokenize='unknown'",
        "body, content='external', tokenize='unicode61'",
    ):
        assert gaps(ddl.replace("title, body, tokenize='unicode61'", invalid) + query)
    assert gaps(ddl.replace("fts5", "unknown") + query)


def test_sqlite_ddl_resolver_rejects_file_mismatches_across_modules(tmp_path):
    from factoryline import database_context_audit as db, intent_quality as iq

    provider = b"""import sqlite3
def setup(path):
    con = sqlite3.connect('one.db')
    con.execute('CREATE TABLE ledger(id INTEGER)')
    con.close()
"""
    caller = b"""import store
from sqlite3 import connect as open_db
def read(path):
    con = open_db('one.db')
    return con.execute('SELECT id FROM ledger').fetchall()
"""

    def resolve(seed, source):
        selected = {"store.py": source, "caller.py": seed}
        result = iq.database_structure(selected, "sqlite")
        iq.resolve_imported_ddl_tables(
            tmp_path, selected, None, result, "sqlite", _read_source, [], [], iq, db
        )
        return result["gaps"]

    assert resolve(caller, provider) == []
    for target in (b"'two.db'", b"path"):
        other = caller.replace(b"'one.db'", target)
        missing = ["query_table_unresolved:ledger"]
        assert resolve(other, provider) == missing
        assert resolve(caller, provider.replace(b"'one.db'", target)) == missing
        mixed = provider + other.replace(
            b"import store\nfrom sqlite3 import connect as open_db\n", b""
        ).replace(b"open_db(", b"sqlite3.connect(")
        assert resolve(b"", mixed) == missing


def _migrated_execute_sites(sources):
    sites = {}
    for path, raw in sources.items():
        for node in ast.walk(ast.parse(raw)):
            if (
                isinstance(node, ast.Call)
                and getattr(node.func, "attr", "") == "execute"
            ):
                sites[path, node.lineno] = node
    return sites


def test_checked_sql_covers_every_migrated_site_and_binds_dialects():
    root = Path(__file__).resolve().parents[1]
    suppliers = boundaries._db_adapter_sources()
    files = {name.replace(".", "/") + ".py" for name in suppliers}
    assert len(files) == 7
    sources = {path: (root / path).read_bytes() for path in files}
    result = iq._database_structure(sources, "sqlite", None)
    assert result["status"] == "COMPLETE", result["gaps"]
    sites = _migrated_execute_sites(sources)
    assert len(sites) == 178
    checked, dispatch, sqlite = set(), set(), set()
    for row in result["queries"]:
        where = row["source"]
        site = where["path"], where["line"]
        assert site in sites
        assert where["sha256"] == hashlib.sha256(sources[site[0]]).hexdigest()
        if where["kind"] == "sqlite_execute":
            sqlite.add(site)
            continue
        assert where["kind"] == "checked_execute"
        for path, digest in where["bindings"]:
            assert digest == hashlib.sha256(sources[path]).hexdigest()
        if row["operation"] == "checked_dispatch":
            dispatch.add(site)
        else:
            checked.add(site)
            assert row["private_schema_only"]
            assert set(row["tables"]) == set(row["scoped_tables"])
            if where["owner"] in {"billing", "hosted"}:
                assert where["dialect"] == "postgres"
    assert len(dispatch) == 4 and len(sqlite) == 5 and len(checked) == 166
    controls = [sites[key] for key in sites.keys() - checked - dispatch - sqlite]
    # SQLite reports table declaration and column checks as local schema evidence.
    assert sorted(node.args[0].value.split()[0] for node in controls) == [
        "CREATE",
        "PRAGMA",
        "PRAGMA",
    ]
    owners = {}
    for row in result["queries"]:
        where = row["source"]
        if "dialect" in where:
            owners.setdefault(where["owner"], set()).add(where["dialect"])
    assert owners == {
        "hosted": {"postgres"},
        "billing": {"postgres"},
        "connector": {"postgres", "sqlite"},
        "orders": {"postgres", "sqlite"},
    }


def _reviewed_model(owner):
    paths = [
        m.replace(".", "/") + ".py" for m in boundaries._db_adapter_owners()[owner]
    ]
    root = Path(__file__).resolve().parents[1]
    sources = {path: (root / path).read_bytes() for path in paths}
    _, inputs, gaps, _ = iq._db_inventory(sources, hashlib.sha256)
    assert not gaps
    modules, _, _ = iq._db_python_parse_modules(inputs)
    trusted = boundaries._db_adapter_trusted(modules, inputs)
    sql = iq, *iq._db_load_parser()[:2]
    model = boundaries._db_adapter_models(owner, trusted, sql)
    assert not model["errors"]
    return sql, model


def test_adapter_query_rejects_malformed_migrations_placeholders_and_owner_leaks():
    sql, model = _reviewed_model("billing")
    source = dict(path="query.py", line=1, sha256="0" * 64, dialect="postgres")
    for text, count, expected in (
        ("SET search_path TO pg_temp", 1, "adapter_parameters_unbound"),
        ("SELECT '%s'", 1, "adapter_parameters_unbound"),
        ("SELECT %s", 0, "adapter_parameters_unbound"),
        ("SELECT 1; SELECT 2", 0, "adapter_statement_count_invalid"),
        ("SELECT customer FROM factory_tenant_identity", 0, "query_table_unresolved"),
        ("SELECT absent FROM cf_billing_v1", 0, "query_column_unresolved"),
        (
            "CREATE TEMP TABLE cf_billing_v1 (customer text PRIMARY KEY, key_hash text, payload jsonb NOT NULL) ON COMMIT DROP",
            0,
            "adapter_ddl_conflict",
        ),
        (
            'INSERT INTO cf_billing_v1(customer) VALUES (%s) ON CONFLICT(customer) DO UPDATE SET customer="EXCLUDED".customer',
            1,
            "unresolved_query_qualifier",
        ),
        (
            "WITH seed AS (SELECT 1 AS x) SELECT y FROM seed CROSS JOIN LATERAL (SELECT count(*) AS y FROM absent) AS n",
            0,
            "query_table_unresolved",
        ),
    ):
        gaps, queries = [], []
        row = boundaries._db_adapter_row(text, source, sql, model, gaps, count)
        if row:
            boundaries._db_adapter_record(row, model, source, queries)
        iq.database_context_audit._db_validate_queries(
            {"factory_tenant_identity": {"columns": [{"name": "customer"}]}},
            queries,
            gaps,
        )
        assert any(gap.startswith(expected + ":") for gap in gaps), (text, gaps)
