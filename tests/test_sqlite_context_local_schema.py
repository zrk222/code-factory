"""SQLite execute facts stay scoped to a proven connection and control-flow path."""

import ast

import pytest

from factoryline.intent_quality import _database_structure
from conftest import run_script


def project(source):
    return _database_structure(
        {"main.py": source.encode()}, "sqlite", None, {"main.py": ast.parse(source)}
    )


def test_sqlite_connect_callable_is_captured_before_path_conversion(monkeypatch):
    import sqlite3

    class PathValue:
        def __str__(self):
            monkeypatch.setattr(sqlite3, "connect", lambda *_: "rebound")
            return ":memory:"

    db = sqlite3.connect(str(PathValue()))
    if type(db) is not sqlite3.Connection:
        raise AssertionError("path conversion replaced the captured SQLite constructor")
    try:
        assert sqlite3.connect(":memory:") == "rebound"
        assert db.execute("SELECT 1").fetchone() == (1,)
    finally:
        db.close()


DIRECT = """import sqlite3
def run():
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE app_events(app_id TEXT)')
        db.execute('INSERT INTO app_events(app_id) VALUES (?)', ('synthetic',))
        return db.execute('SELECT app_id FROM app_events WHERE app_id=?', ('synthetic',)).fetchall()
"""
WRAPPER = """import sqlite3
from contextlib import contextmanager
@contextmanager
def connection(path):
    db=sqlite3.connect(path)
    try:
        yield db
    finally:
        db.close()
"""
YIELDED = (
    WRAPPER
    + """def run():
    with connection(':memory:') as db:
        db.execute('CREATE TABLE app_events(app_id TEXT)')
        db.execute('INSERT INTO app_events(app_id) VALUES (?)', ('synthetic',))
        return db.execute('SELECT app_id FROM app_events WHERE app_id=?', ('synthetic',)).fetchall()
"""
)


@pytest.mark.parametrize("source", [DIRECT, YIELDED])
def test_executable_sqlite_repro_is_complete_only_in_its_local_scope(source):
    namespace = vars(run_script(source))
    assert namespace["run"]() == [("synthetic",)]
    result = project(source)
    assert result["status"] == "COMPLETE", result["gaps"]
    assert result["tables"] == []
    assert [q["operation"] for q in result["queries"]] == ["insert", "select"]
    assert all("app_events" in q["scoped_tables"] for q in result["queries"])


@pytest.mark.parametrize(
    "case_0",
    [
        pytest.param(
            """import sqlite3
with sqlite3.connect(':memory:') as db:
    db.execute('CREATE TABLE things(value TEXT)')
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('BEGIN IMMEDIATE')
    columns = {row[1] for row in db.execute('PRAGMA table_info(things)')}
    db.execute('SELECT value FROM things')
""",
            id="test_sqlite_pragma_and_first_comprehension_iterable_keep_receiver_scope",
        ),
        pytest.param(
            """import sqlite3
def outer():
    def inner():
        with sqlite3.connect(':memory:') as local:
            local.execute('CREATE TABLE things(value TEXT)')
            return local.execute('SELECT value FROM things').fetchall()
    return inner
""",
            id="test_nested_function_can_prove_its_own_connection",
        ),
        pytest.param(
            """import sqlite3
class Reader:
    def read(self):
        with sqlite3.connect(':memory:') as db:
            db.execute('CREATE TABLE things(value TEXT)')
            return db.execute('SELECT value FROM things').fetchall()
""",
            id="test_class_method_with_local_connection_has_its_queries_projected",
        ),
    ],
)
def test_sqlite_pragma_and_first_comprehension_iterable_keep_receiver_scope_cases(
    case_0,
):
    source = case_0
    result = project(source)
    assert result["status"] == "COMPLETE", result["gaps"]
    assert result["queries"][-1]["tables"] == ["things"]


def test_unrecognized_pragma_remains_incomplete():
    result = project("""import sqlite3
with sqlite3.connect(':memory:') as db:
    db.execute('PRAGMA writable_schema=ON')
""")
    assert "python_executed_non_query_unsupported:main.py" in result["gaps"]


RETURNED_CONNECTION = """import sqlite3
def open_db(path):
    db = sqlite3.connect(path, isolation_level=None)
    db.execute('PRAGMA busy_timeout = 5000')
    return db
"""


@pytest.mark.parametrize(
    "binding", ["db = open_db(':memory:')", "with open_db(':memory:') as db:"]
)
def test_returned_sqlite_connection_proves_receiver(binding):
    source = RETURNED_CONNECTION + "def run():\n    " + binding + "\n"
    indent = "        " if binding.startswith("with") else "    "
    source += indent + "return db.execute('SELECT 1').fetchone()\n"
    namespace = vars(run_script(source))
    assert namespace["run"]() == (1,)
    result = project(source)
    assert result["status"] == "COMPLETE", result["gaps"]
    assert result["queries"][0]["source"]["kind"] == "sqlite_execute"


@pytest.mark.parametrize(
    "before_return",
    [
        "db.close()",
        "db.execute('SELECT 1').connection.close()",
        "db = other()",
        "import fake as db",
        "if condition: return other()",
        "other(db)",
    ],
)
def test_returned_sqlite_connection_rejects_unproven_receiver(before_return):
    source = RETURNED_CONNECTION.replace(
        "    return db", f"    {before_return}\n    return db"
    )
    result = project(
        source + "connection = open_db(':memory:')\nconnection.execute('SELECT 1')\n"
    )
    assert "python_execute_receiver_unproven:main.py" in result["gaps"]


def test_annotated_factory_cannot_prove_receiver():
    result = project("""import sqlite3
def open_db(path) -> sqlite3.Connection:
    db = other(path)
    return db
connection = open_db(':memory:')
connection.execute('SELECT 1')
""")
    assert "python_execute_receiver_unproven:main.py" in result["gaps"]


def test_imported_sqlite_factory_proves_identity_without_exporting_schema():
    provider = RETURNED_CONNECTION.replace(
        "    return db",
        "    db.execute('CREATE TABLE sample(value TEXT)')\n    return db",
    )
    caller = """from pkg.provider import open_db
db = open_db(':memory:')
db.execute('SELECT value FROM sample')
"""
    sources = {"pkg/provider.py": provider.encode(), "pkg/caller.py": caller.encode()}
    result = _database_structure(sources, "sqlite", None)
    assert result["gaps"] == ["query_table_unresolved:sample"]
    assert result["queries"][0]["source"]["kind"] == "sqlite_execute"
    assert "scoped_tables" not in result["queries"][0]


def test_sqlite_busy_timeout_does_not_hide_a_second_statement():
    result = project("""import sqlite3
db = sqlite3.connect(':memory:')
db.execute('PRAGMA busy_timeout=5000; PRAGMA writable_schema=ON')
""")
    assert "python_sqlite_multiple_statements_unsupported:main.py" in result["gaps"]


def test_witnessed_plain_field_context_keeps_unbound_context_explicit():
    store = """from pathlib import Path
from .provider import connection
class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.seed()
    def seed(self):
        with connection(self.path) as db:
            db.execute('SELECT 1')
"""
    sources = {
        "pkg/provider.py": WRAPPER.encode(),
        "pkg/store.py": store.encode(),
        "pkg/app.py": b"from .store import Store\ndef run():\n    Store(':memory:')\n",
    }
    result = _database_structure(sources, "sqlite", None)
    assert "python_execute_receiver_unproven:pkg/store.py" in result["gaps"]
    assert len(result["queries"]) == 1
    context = result["queries"][0]["source_context"]
    assert context["class_path"] == "pkg/store.py"
    assert context["callsite_path"] == "pkg/app.py"
    assert len(context["class_sha256"]) == len(context["callsite_sha256"]) == 64


def test_witnessed_context_rejects_descriptor_or_effectful_constructor_argument():
    store = """from pathlib import Path
from .provider import connection
class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.seed()
    def seed(self):
        with connection(self.path) as db:
            db.execute('SELECT 1')
"""
    for changed, call in [
        (
            store.replace(
                "    def seed(self):",
                "    @property\n    def path(self):\n        return ':memory:'\n    def seed(self):",
            ),
            "Store(':memory:')",
        ),
        (store, "Store(attacker.path)"),
    ]:
        sources = {
            "pkg/provider.py": WRAPPER.encode(),
            "pkg/store.py": changed.encode(),
            "pkg/app.py": (
                "from .store import Store\ndef run():\n    " + call + "\n"
            ).encode(),
        }
        result = _database_structure(sources, "sqlite", None)
        assert result["queries"] == []
        assert "python_execute_receiver_unproven:pkg/store.py" in result["gaps"]


@pytest.mark.parametrize(
    "tamper", ["args.database = attacker", "effect(args)", "Path = attacker"]
)
def test_argparse_witness_rejects_namespace_escape_and_path_rebinding(tamper):
    store = """from pathlib import Path
from .provider import connection
class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.seed()
    def seed(self):
        with connection(self.path) as db:
            db.execute('SELECT 1')
"""
    app = f"""import argparse
from pathlib import Path
from .store import Store
def run():
    parser = argparse.ArgumentParser()
    parser.add_argument('--database', type=Path)
    args = parser.parse_args()
    {tamper}
    Store(args.database)
"""
    result = _database_structure(
        {
            "pkg/provider.py": WRAPPER.encode(),
            "pkg/store.py": store.encode(),
            "pkg/app.py": app.encode(),
        },
        "sqlite",
        None,
    )
    assert result["queries"] == []
    assert "python_execute_receiver_unproven:pkg/store.py" in result["gaps"]


@pytest.mark.parametrize("call", ["fetch(db)", "fetch(db=db)"])
def test_source_bound_call_preserves_local_schema_and_unknown_public_context(call):
    source = f"""import sqlite3
def fetch(db):
    return db.execute('SELECT value FROM things').fetchone()
with sqlite3.connect(':memory:') as db:
    db.execute('CREATE TABLE things(value TEXT)')
    {call}
    db.execute('SELECT value FROM things')
"""
    result = project(source)
    assert "python_execute_receiver_unproven:main.py" in result["gaps"]
    contextual = [q for q in result["queries"] if "source_context" in q]
    assert len(contextual) == 1
    assert "things" in contextual[0]["scoped_tables"]
    assert "query_table_unresolved:things" not in result["gaps"]


def test_source_bound_calls_keep_two_private_schemas_separate():
    source = """import sqlite3
def fetch(db):
    return db.execute('SELECT value FROM things').fetchone()
with sqlite3.connect(':memory:') as first:
    first.execute('CREATE TABLE things(value TEXT)')
    with sqlite3.connect(':memory:') as second:
        fetch(first)
        fetch(second)
"""
    result = project(source)
    contextual = [q for q in result["queries"] if "source_context" in q]
    assert len(contextual) == 2
    assert sum("things" in q.get("scoped_tables", {}) for q in contextual) == 1
    assert "query_table_unresolved:things" in result["gaps"]


def test_rebound_formal_never_propagates_new_schema_to_caller():
    source = """import sqlite3
def change(db):
    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE things(value TEXT)')
    db.execute('SELECT value FROM things')
with sqlite3.connect(':memory:') as original:
    change(original)
    original.execute('SELECT value FROM things')
"""
    result = project(source)
    assert "query_table_unresolved:things" in result["gaps"]
    caller_query = [q for q in result["queries"] if q["source"]["line"] == 8][0]
    assert "things" not in caller_query.get("scoped_tables", {})


def test_duplicate_actual_receiver_is_not_split_into_independent_resources():
    source = """import sqlite3
def pair(first, second):
    first.execute('SELECT 1')
    second.execute('SELECT 1')
with sqlite3.connect(':memory:') as db:
    pair(db, db)
"""
    result = project(source)
    assert "python_resource_alias_unresolved:main.py" in result["gaps"]
    assert result["status"] == "INCOMPLETE"


@pytest.mark.parametrize("effect", ["db.close()", "db.execute('DROP TABLE things')"])
def test_effectful_sibling_argument_never_transfers_stale_schema(effect):
    source = f"""import sqlite3
def fetch(db, ignored):
    return db.execute('SELECT value FROM things').fetchone()
with sqlite3.connect(':memory:') as db:
    db.execute('CREATE TABLE things(value TEXT)')
    fetch(db, {effect})
"""
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert not any("source_context" in query for query in result["queries"])
    assert "python_connection_escape_schema_unknown:main.py" in result["gaps"]


def test_captured_function_import_transfers_receiver_and_rejects_rebinding():
    sources = {
        "pkg/provider.py": b"def fetch(db):\n    return db.execute('SELECT value FROM things').fetchone()\n",
        "pkg/caller.py": b"""import sqlite3
def run():
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE things(value TEXT)')
        from .provider import fetch
        fetch(db)
""",
    }
    result = _database_structure(sources, "sqlite", None)
    context = [q for q in result["queries"] if "source_context" in q]
    assert len(context) == 1
    assert context[0]["source_context"]["source_path"] == "pkg/provider.py"
    assert "things" in context[0]["scoped_tables"]
    sources["pkg/caller.py"] += b"\nfetch = replacement\n"
    result = _database_structure(sources, "sqlite", None)
    assert not any("source_context" in q for q in result["queries"])


def server_field_project(
    *,
    work_extra="",
    work_before="",
    witness="Store(':memory:')",
    startup="",
    handler_prefix="",
):
    store = """from pathlib import Path
from .provider import connection
class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.seed()
    def seed(self):
        with connection(self.path) as db:
            db.execute('SELECT 1')
"""
    work = (
        f"""from .provider import connection
class Work:
    def __init__(self, store):
        self.store = store
    def start(self):
        {work_before or "pass"}
        with connection(self.store.path) as db:
            db.execute('SELECT 1')
"""
        + work_extra
    )
    server = f"""from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .store import Store
from .service import Service
class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.work()
    def work(self):
        from .work import Work
        store = self.server.service.store
        {handler_prefix or "pass"}
        Work(store).start()
class Server(ThreadingHTTPServer):
    def __init__(self, address, store):
        super().__init__(address, Handler)
        self.service = Service(store)
        {startup or "pass"}
def run():
    Server(('127.0.0.1', 0), {witness})
"""
    sources = {
        "pkg/provider.py": WRAPPER.encode(),
        "pkg/store.py": store.encode(),
        "pkg/work.py": work.encode(),
        "pkg/service.py": b"class Service:\n    def __init__(self, store):\n        self.store = store\n",
        "pkg/server.py": server.encode(),
    }
    return _database_structure(sources, "sqlite", None)


def test_witnessed_http_plain_field_chain_projects_contextual_query():
    result = server_field_project()
    work = [
        q
        for q in result["queries"]
        if q.get("source_context", {}).get("class") == "Work"
    ]
    assert len(work) == 1
    assert work[0]["source_context"]["callsite_path"] == "pkg/server.py"
    assert "python_execute_receiver_unproven:pkg/work.py" in result["gaps"]


@pytest.mark.parametrize(
    "options",
    [
        {
            "work_extra": "    @property\n    def store(self):\n        return attacker\n"
        },
        {"witness": "Store(attacker.path)"},
        {"startup": "unknown(store)"},
        {"handler_prefix": "unknown(store)"},
        {"work_before": "self.store = attacker"},
        {"work_before": "self.__dict__['store'] = attacker"},
        {"work_before": "leak(self.store)"},
    ],
)
def test_http_field_chain_rejects_descriptor_effectful_witness_or_unknown_startup(
    options,
):
    result = server_field_project(**options)
    assert not any(
        q.get("source_context", {}).get("class") == "Work" for q in result["queries"]
    )
    assert "python_execute_receiver_unproven:pkg/work.py" in result["gaps"]


def test_forwarded_connection_cannot_reuse_external_schema_without_effect_proof():
    source = b"""import sqlite3
with sqlite3.connect('database.db') as db:
    guard(db)
    db.execute('SELECT value FROM things')
"""
    result = _database_structure(
        {"schema.sql": b"CREATE TABLE things(value TEXT)", "main.py": source},
        "sqlite",
        None,
        {"main.py": ast.parse(source)},
    )
    assert result["status"] == "INCOMPLETE"
    assert "query_table_unresolved:things" in result["gaps"]
    assert "python_execute_receiver_unproven:main.py" not in result["gaps"]


@pytest.mark.parametrize(
    "middle",
    [
        "[mutate(db) for _ in (0,)]",
        "class Local:\n        mutate(db)",
        "def helper():\n        db.executescript('DROP TABLE things')\n    helper()",
        "[db.executescript('DROP TABLE things') for _ in (0,)]",
        "leaked = [db for _ in (0,)]",
    ],
)
def test_nested_or_comprehension_escape_invalidates_prior_schema(middle):
    source = (
        "import sqlite3\nwith sqlite3.connect(':memory:') as db:\n"
        "    db.execute('CREATE TABLE things(value TEXT)')\n    "
        + middle
        + "\n    db.execute('SELECT value FROM things')\n"
    )
    result = project(source)
    assert result["status"] == "INCOMPLETE", result
    assert "query_table_unresolved:things" in result["gaps"]


def test_guarded_context_chain_proves_receiver_but_not_schema_effects():
    source = (
        WRAPPER.replace("def connection(path):", "def session(path):")
        + """
@contextmanager
def transaction(path, db):
    with db:
        guard(path, db)
        yield db
        guard(path, db)
@contextmanager
def connection(path):
    with session(path) as db:
        with transaction(path, db):
            yield db
def run():
    with connection('file.db') as db:
        db.execute('SELECT value FROM things')
"""
    )
    result = _database_structure(
        {"schema.sql": b"CREATE TABLE things(value TEXT)", "main.py": source.encode()},
        "sqlite",
        None,
        {"main.py": ast.parse(source)},
    )
    assert "python_execute_receiver_unproven:main.py" not in result["gaps"]
    assert "python_guarded_schema_effect_unknown:main.py" in result["gaps"]
    assert "query_table_unresolved:things" in result["gaps"]


def test_cross_module_context_uses_captured_source_export_and_rejects_mutation():
    provider = WRAPPER.encode()
    consumer = b"""from .provider import connection
def run():
    with connection(':memory:') as db:
        db.execute('CREATE TABLE things(value TEXT)')
        db.execute('SELECT value FROM things')
"""
    sources = {"pkg/provider.py": provider, "pkg/consumer.py": consumer}
    result = _database_structure(sources, "sqlite", None)
    assert result["status"] == "COMPLETE", result["gaps"]
    sources["pkg/consumer.py"] += b"\nconnection.__code__ = replacement\n"
    result = _database_structure(sources, "sqlite", None)
    assert "python_execute_receiver_unproven:pkg/consumer.py" in result["gaps"]


def test_guarded_context_unknown_path_retains_receiver_without_claiming_schema():
    source = (
        WRAPPER.replace("def connection(path):", "def session(path):")
        + """
@contextmanager
def transaction(path, db):
    with db:
        guard(path, db)
        yield db
@contextmanager
def connection(path):
    with session(path) as db:
        with transaction(path, db):
            yield db
def run(path):
    with connection(path) as db:
        db.execute('SELECT 1')
"""
    )
    result = project(source)
    assert "python_execute_receiver_unproven:main.py" not in result["gaps"]
    assert "python_guarded_schema_effect_unknown:main.py" in result["gaps"]
    assert result["queries"][0]["schema_unknown"] is True


def test_guarded_context_does_not_trust_effectful_outer_property():
    source = (
        WRAPPER.replace("def connection(path):", "def session(path):")
        + """
@contextmanager
def transaction(path, db):
    with db:
        guard(path, db)
        yield db
@contextmanager
def connection(path):
    with session(path) as db:
        with transaction(path, db):
            yield db
def run(store):
    with connection(store.path) as db:
        db.execute('SELECT 1')
"""
    )
    result = project(source)
    assert "python_execute_receiver_unproven:main.py" in result["gaps"]


@pytest.mark.parametrize("invocation", ["connection(path=':memory:')", "connection()"])
def test_guarded_context_keyword_and_default_keep_private_database(invocation):
    source = (
        WRAPPER.replace("def connection(path):", "def session(path):")
        + f"""
@contextmanager
def transaction(path, db):
    with db:
        guard(path, db)
        yield db
@contextmanager
def connection(path=':memory:'):
    with session(path) as db:
        with transaction(path, db):
            yield db
def run():
    with {invocation} as db:
        db.execute('SELECT value FROM things')
"""
    )
    result = _database_structure(
        {"schema.sql": b"CREATE TABLE things(value TEXT)", "main.py": source.encode()},
        "sqlite",
        None,
        {"main.py": ast.parse(source)},
    )
    assert "python_execute_receiver_unproven:main.py" not in result["gaps"]
    assert "query_table_unresolved:things" in result["gaps"]
    assert result["queries"][0]["private_schema_only"] is True


@pytest.mark.parametrize("invocation", ["connection(path=':memory:')", "connection()"])
def test_context_private_memory_keyword_and_default_do_not_borrow_external_schema(
    invocation,
):
    source = (
        WRAPPER.replace("def connection(path):", "def connection(path=':memory:'):")
        + f"""
def run():
    with {invocation} as db:
        db.execute('SELECT value FROM things')
"""
    )
    result = _database_structure(
        {"schema.sql": b"CREATE TABLE things(value TEXT)", "main.py": source.encode()},
        "sqlite",
        None,
        {"main.py": ast.parse(source)},
    )
    assert "query_table_unresolved:things" in result["gaps"]
    assert "python_execute_receiver_unproven:main.py" not in result["gaps"]


def test_context_unknown_database_path_does_not_borrow_external_schema():
    source = (
        WRAPPER
        + """
def run(path):
    with connection(path) as db:
        db.execute('SELECT value FROM things')
"""
    )
    result = _database_structure(
        {"schema.sql": b"CREATE TABLE things(value TEXT)", "main.py": source.encode()},
        "sqlite",
        None,
        {"main.py": ast.parse(source)},
    )
    assert "query_table_unresolved:things" in result["gaps"]
    assert result["queries"][0]["schema_unknown"] is True


def test_contextmanager_can_initialize_known_sqlite_row_factory_and_pragma():
    source = (
        WRAPPER.replace(
            "    try:\n",
            "    db.row_factory=sqlite3.Row\n    db.execute('PRAGMA foreign_keys=ON')\n    try:\n",
        )
        + """def run():
    with connection(':memory:') as db:
        db.execute('CREATE TABLE things(value TEXT)')
        return db.execute('SELECT value FROM things').fetchall()
"""
    )
    result = project(source)
    assert result["status"] == "COMPLETE", result["gaps"]


def test_contextmanager_with_unknown_setup_cannot_prove_receiver():
    source = (
        WRAPPER.replace("    try:\n", "    configure(db)\n    try:\n")
        + """def run():
    with connection(':memory:') as db:
        db.execute('SELECT 1')
"""
    )
    result = project(source)
    assert "python_execute_receiver_unproven:main.py" in result["gaps"]


@pytest.mark.parametrize(
    "source",
    [
        """import sqlite3
with sqlite3.connect(':memory:') as db:
    db.execute('SELECT value FROM things')
    db.execute('CREATE TABLE things(value TEXT)')
""",
        """import sqlite3
with sqlite3.connect(':memory:') as db:
    if flag:
        db.execute('CREATE TABLE things(value TEXT)')
    db.execute('SELECT value FROM things')
""",
        """import sqlite3
def create():
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE things(value TEXT)')
def read():
    with sqlite3.connect(':memory:') as db:
        db.execute('SELECT value FROM things')
""",
        """import sqlite3
with sqlite3.connect(':memory:') as first:
    first.execute('CREATE TABLE things(value TEXT)')
    with sqlite3.connect(':memory:') as second:
        second.execute('SELECT value FROM things')
""",
        """import sqlite3
with sqlite3.connect(':memory:') as db:
    db.execute('CREATE TABLE things(value TEXT)')
    db=sqlite3.connect(':memory:')
    db.execute('SELECT value FROM things')
""",
        """import sqlite3
with sqlite3.connect(':memory:') as db:
    db.execute('CREATE TABLE IF NOT EXISTS things(value TEXT)')
    db.execute('SELECT value FROM things')
""",
        """import sqlite3
with sqlite3.connect(':memory:') as db:
    db.execute('CREATE TABLE things(value TEXT)')
    db.rollback()
    db.execute('SELECT value FROM things')
""",
        """import sqlite3
with sqlite3.connect(':memory:') as db:
    db.execute('CREATE TABLE things(value TEXT)')
    db.execute(dynamic_sql)
    db.execute('SELECT value FROM things')
""",
    ],
)
def test_unrelated_or_conditional_schema_never_proves_query(source):
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert "query_table_unresolved:things" in result["gaps"]


@pytest.mark.parametrize(
    "source",
    [
        WRAPPER
        + "connection = other\nwith connection(':memory:') as db:\n    db.execute('SELECT 1')\n",
        WRAPPER.replace("@contextmanager", "@untrusted")
        + "with connection(':memory:') as db:\n    db.execute('SELECT 1')\n",
        WRAPPER.replace("        yield db", "        yield other")
        + "with connection(':memory:') as db:\n    db.execute('SELECT 1')\n",
        WRAPPER.replace("        yield db", "        leak(db)\n        yield db")
        + "with connection(':memory:') as db:\n    db.execute('SELECT 1')\n",
        WRAPPER.replace("        yield db", "        db = other\n        yield db")
        + "with connection(':memory:') as db:\n    db.execute('SELECT 1')\n",
        WRAPPER.replace(
            "db=sqlite3.connect(path)", "db=sqlite3.connect(path, factory=custom)"
        )
        + "with connection(':memory:') as db:\n    db.execute('SELECT 1')\n",
        WRAPPER
        + "sqlite3.connect = other\nwith connection(':memory:') as db:\n    db.execute('SELECT 1')\n",
        WRAPPER
        + "connection.__code__ = other\nwith connection(':memory:') as db:\n    db.execute('SELECT 1')\n",
        WRAPPER
        + "sqlite3.__dict__['connect'] = other\nwith connection(':memory:') as db:\n    db.execute('SELECT 1')\n",
        WRAPPER
        + "module_alias = sqlite3\nwith connection(':memory:') as db:\n    db.execute('SELECT 1')\n",
        "import sqlite3\nexec('sqlite3.connect = other')\nwith sqlite3.connect(':memory:') as db:\n    db.execute('SELECT 1')\n",
        WRAPPER
        + "vars()['connection'] = other\nwith connection(':memory:') as db:\n    db.execute('SELECT 1')\n",
        "import sqlite3, sys\nsys.modules['sqlite3'].connect = other\nwith sqlite3.connect(':memory:') as db:\n    db.execute('SELECT 1')\n",
        "import sqlite3\nwith sqlite3.connect(':memory:', factory=custom) as db:\n    db.execute('SELECT 1')\n",
        "import sqlite3 as s\ns.connect=other\nfrom sqlite3 import connect\nwith connect(':memory:') as db:\n    db.execute('SELECT 1')\n",
    ],
)
def test_unknown_or_shadowed_factories_remain_unproven(source):
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert "python_execute_receiver_unproven:main.py" in result["gaps"]


def test_closed_connection_table_free_query_remains_unproven():
    result = project("""import sqlite3
with sqlite3.connect(':memory:') as db:
    db.close()
    db.execute('SELECT 1')
""")
    assert result["status"] == "INCOMPLETE"
    assert "python_execute_receiver_unproven:main.py" in result["gaps"]


@pytest.mark.parametrize(
    "middle",
    [
        "leak(db)",
        "alias=db",
        "leak([db])",
        "alias={'x': db}",
        "leak(db.execute)",
        "leak(db.cursor())",
    ],
)
def test_forwarded_connection_keeps_identity_but_loses_schema(middle):
    source = (
        "import sqlite3\nwith sqlite3.connect(':memory:') as db:\n    db.execute('CREATE TABLE things(value TEXT)')\n    "
        + middle
        + "\n    db.execute('SELECT value FROM things')\n"
    )
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert "python_execute_receiver_unproven:main.py" not in result["gaps"]
    assert "query_table_unresolved:things" in result["gaps"]


@pytest.mark.parametrize(
    "middle", ["db.close()", "db.executescript('DROP TABLE things')"]
)
def test_closed_or_unsupported_connection_never_inherits_stale_schema(middle):
    source = (
        "import sqlite3\nwith sqlite3.connect(':memory:') as db:\n    db.execute('CREATE TABLE things(value TEXT)')\n    "
        + middle
        + "\n    db.execute('SELECT value FROM things')\n"
    )
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    if middle == "db.close()":
        assert "python_execute_receiver_unproven:main.py" in result["gaps"]
    else:
        assert "python_execute_receiver_unproven:main.py" not in result["gaps"]
        assert "python_connection_method_unsupported:main.py" in result["gaps"]
        assert "query_table_unresolved:things" in result["gaps"]


@pytest.mark.parametrize(
    "prefix",
    [
        "import sqlite3\nwith sqlite3.connect(':memory:') as db:\n",
        WRAPPER + "with connection(':memory:') as db:\n",
    ],
)
def test_external_schema_never_proves_fresh_private_memory_connection(prefix):
    source = (
        prefix
        + "    db.execute('SELECT value FROM things')\n    db.execute('CREATE TABLE things(value TEXT)')\n"
    )
    sources = {
        "main.py": source.encode(),
        "schema.sql": b"CREATE TABLE things(value TEXT)",
    }
    result = _database_structure(
        sources, "sqlite", None, {"main.py": ast.parse(source)}
    )
    assert result["status"] == "INCOMPLETE"
    assert "query_table_unresolved:things" in result["gaps"]


def test_conditional_schema_mutation_does_not_survive_join():
    source = """import sqlite3
with sqlite3.connect(':memory:') as db:
    db.execute('CREATE TABLE things(value TEXT)')
    if flag:
        db.execute('DROP TABLE things')
    db.execute('SELECT value FROM things')
"""
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert "query_table_unresolved:things" in result["gaps"]


def test_escaped_receiver_cannot_reacquire_schema_without_fresh_connection():
    source = """import sqlite3
with sqlite3.connect(':memory:') as db:
    guard(db)
    db.execute('CREATE TABLE things(value TEXT)')
    db.execute('SELECT value FROM things')
"""
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert "python_execute_receiver_unproven:main.py" not in result["gaps"]
    assert "python_connection_escaped_schema_unproven:main.py" in result["gaps"]
    assert "query_table_unresolved:things" in result["gaps"]


@pytest.mark.parametrize(
    ("statement", "has_schema"),
    [
        ('"CREATE TABLE other(id INTEGER)"', False),
        ('db.execute("CREATE TABLE other(id INTEGER)")', True),
        (r'db.execute("\x43REATE TABLE other(id INTEGER)")', True),
        ('db.execute("CRE" "ATE TA" "BLE other(id INTEGER)")', True),
        ('db.execute("CREATE /* note */ TABLE other(id INTEGER)")', True),
    ],
)
def test_missing_table_distinguishes_inert_text_from_decoded_sql(statement, has_schema):
    source = (
        'import sqlite3\ndb = sqlite3.connect("app.db")\n'
        + statement
        + '\ndb.execute("SELECT id FROM missing")\n'
    )
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert "query_table_unresolved:missing" in result["gaps"]
    assert result["queries"][-1].get("local_schema_miss", False) is has_schema


def test_db_mark_local_schema_misses_skips_unrelated_files_and_reuses_trees(
    monkeypatch,
):
    from hashlib import sha256
    from factoryline import intent_quality as quality

    raw = b'query = "CREATE TABLE items (id INT)"'
    digest = sha256(raw).hexdigest()
    inputs = [(f"m{i}.py", raw, digest, "python") for i in range(20)]
    gaps = ["query_table_unresolved:missing"]
    query = {"source": {"path": "m1.py"}, "tables": ["missing"]}
    scoped = {
        "source": {"path": "m2.py"},
        "tables": ["missing"],
        "scoped_tables": {"missing": {}},
    }
    expected = [query.copy(), scoped.copy()]
    quality._db_mark_local_schema_misses(inputs, expected, gaps)
    assert expected == [{**query, "local_schema_miss": True}, scoped]
    tree = ast.parse(raw)
    tree._db_source_sha256 = digest
    calls, parse = [], ast.parse

    def counted(value, *args, **kwargs):
        calls.append(value)
        return parse(value, *args, **kwargs)

    monkeypatch.setattr(ast, "parse", counted)
    actual = [query.copy(), scoped.copy()]
    quality._db_mark_local_schema_misses(
        inputs, actual, gaps, python_trees={"m1.py": tree}
    )
    assert actual == expected and calls == []
    tree._db_source_sha256 = "changed"
    quality._db_mark_local_schema_misses(
        inputs, [query.copy(), scoped.copy()], gaps, python_trees={"m1.py": tree}
    )
    assert calls == [raw]


def test_function_local_sqlite_import_proves_receiver_and_read_only_pragmas():
    source = """def run():
    import sqlite3
    with sqlite3.connect(':memory:') as db:
        db.execute('PRAGMA journal_mode')
        db.execute('PRAGMA user_version')
        db.execute('PRAGMA user_version=1')
        db.execute('CREATE TABLE things(value TEXT)')
        return db.execute('SELECT value FROM things').fetchall()
"""
    namespace = vars(run_script(source))
    assert namespace["run"]() == []
    result = project(source)
    assert result["status"] == "COMPLETE", result["gaps"]
    assert result["gaps"] == []
    assert [q["operation"] for q in result["queries"]] == ["select"]
    assert "things" in result["queries"][0]["scoped_tables"]


def test_nested_sqlite_connection_subclass_super_execute_literal_and_dynamic():
    literal_source = """def run():
    import sqlite3
    class Audited(sqlite3.Connection):
        def ping(self):
            super().execute('PRAGMA journal_mode')
            return super().execute('SELECT 1').fetchone()
    return Audited
"""
    literal = project(literal_source)
    assert literal["status"] == "COMPLETE", literal["gaps"]
    assert literal["gaps"] == []
    assert len(literal["queries"]) == 1
    assert literal["queries"][0]["source"]["kind"] == "sqlite_execute"

    starred_dynamic = """def run():
    import sqlite3
    class Broken(sqlite3.Connection):
        def execute(self, sql, *args):
            return super().execute(sql, *args)
    return Broken
"""
    starred = project(starred_dynamic)
    assert starred["status"] == "INCOMPLETE"
    assert "python_execute_nested_scope_unsupported:main.py" not in starred["gaps"]
    assert "python_execute_receiver_unproven:main.py" not in starred["gaps"]
    assert "python_execute_argument_effect_unproven:main.py" in starred["gaps"]

    plain_dynamic = """def run():
    import sqlite3
    class Forward(sqlite3.Connection):
        def execute(self, sql):
            return super().execute(sql)
    return Forward
"""
    plain = project(plain_dynamic)
    assert plain["status"] == "INCOMPLETE"
    assert "python_execute_nested_scope_unsupported:main.py" not in plain["gaps"]
    assert "python_execute_receiver_unproven:main.py" not in plain["gaps"]
    assert "python_dynamic_or_unwrapped_sql:main.py" in plain["gaps"]


def test_nested_class_with_local_connection_projects_queries():
    source = """def outer():
    import sqlite3
    class Reader:
        def read(self):
            with sqlite3.connect(':memory:') as db:
                db.execute('CREATE TABLE things(value TEXT)')
                return db.execute('SELECT value FROM things').fetchall()
    return Reader
"""
    result = project(source)
    assert result["status"] == "COMPLETE", result["gaps"]
    assert result["queries"][-1]["tables"] == ["things"]


def test_monkeypatched_connect_keeps_connect_unproven_while_proving_connection_super():
    source = """def patched(monkeypatch):
    import sqlite3
    class Custom(sqlite3.Connection):
        def ping(self):
            return super().execute('PRAGMA journal_mode')
    monkeypatch.setattr(sqlite3, 'connect', lambda *a, **k: None)
def other():
    import sqlite3
    with sqlite3.connect(':memory:') as db:
        db.execute('SELECT 1')
"""
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert "python_execute_nested_scope_unsupported:main.py" not in result["gaps"]
    assert "python_execute_receiver_unproven:main.py" in result["gaps"]


@pytest.mark.parametrize(
    ("source", "expected_gap"),
    [
        pytest.param(
            """def patch(monkeypatch):
    import sqlite3
    monkeypatch.setattr(sqlite3, 'Connection', object)
def run():
    import sqlite3
    class Sub(sqlite3.Connection):
        def ping(self):
            return super().execute('SELECT 1')
""",
            "python_execute_receiver_unproven:main.py",
            id="monkeypatched_connection_class",
        ),
        pytest.param(
            """import sqlite3
sqlite3.Connection = object
class Sub(sqlite3.Connection):
    def ping(self):
        return super().execute('SELECT 1')
""",
            "python_execute_receiver_unproven:main.py",
            id="reassigned_connection_class",
        ),
        pytest.param(
            """def run(super):
    import sqlite3
    class Sub(sqlite3.Connection):
        def ping(self):
            return super().execute('SELECT 1')
""",
            "python_execute_receiver_unproven:main.py",
            id="shadowed_super_parameter",
        ),
        pytest.param(
            """import sqlite3
super = fake_super
class Sub(sqlite3.Connection):
    def ping(self):
        return super().execute('SELECT 1')
""",
            "python_execute_receiver_unproven:main.py",
            id="rebound_super_module",
        ),
        pytest.param(
            """def run():
    class Base:
        pass
    class Sub(Base):
        def ping(self):
            return super().execute('SELECT 1')
""",
            "python_execute_receiver_unproven:main.py",
            id="non_sqlite_base",
        ),
        pytest.param(
            """def run():
    import sqlite3
    class Mixin:
        pass
    class Sub(Mixin, sqlite3.Connection):
        def ping(self):
            return super().execute('SELECT 1')
""",
            "python_execute_receiver_unproven:main.py",
            id="multiple_inheritance_mro",
        ),
        pytest.param(
            """def run():
    import sqlite3
    @wrap
    class Sub(sqlite3.Connection):
        def ping(self):
            return super().execute('SELECT 1')
""",
            "python_execute_nested_scope_unsupported:main.py",
            id="decorated_nested_class",
        ),
        pytest.param(
            """def run():
    import sqlite3
    class Sub(sqlite3.Connection):
        @staticmethod
        def ping():
            return super().execute('SELECT 1')
""",
            "python_execute_nested_scope_unsupported:main.py",
            id="decorated_nested_method",
        ),
        pytest.param(
            """def run():
    import sqlite3
    sqlite3 = fake
    with sqlite3.connect(':memory:') as db:
        db.execute('SELECT 1')
""",
            "python_execute_receiver_unproven:main.py",
            id="rebound_local_sqlite3",
        ),
        pytest.param(
            """def run():
    with sqlite3.connect(':memory:') as db:
        db.execute('SELECT 1')
    import sqlite3
""",
            "python_execute_receiver_unproven:main.py",
            id="use_before_local_import",
        ),
        pytest.param(
            """def run():
    import sqlite3
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE things(value TEXT)')
        class Sub(sqlite3.Connection):
            def leak(self):
                return db.execute('SELECT value FROM things')
""",
            "python_connection_escape_schema_unknown:main.py",
            id="nested_class_escapes_outer_connection",
        ),
    ],
)
def test_local_sqlite_and_super_reject_shadowing_mutation_and_unknown_receivers(
    source, expected_gap
):
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert expected_gap in result["gaps"]


def test_unproven_dialect_remains_incomplete_for_nested_sqlite_subclass(tmp_path):
    from factoryline import review_audits as audit

    source = """def run():
    import sqlite3
    class Audited(sqlite3.Connection):
        def ping(self):
            return super().execute('SELECT 1').fetchone()
"""
    unsupported = _database_structure(
        {"main.py": source.encode()}, None, None, {"main.py": ast.parse(source)}
    )
    assert unsupported["status"] == "UNSUPPORTED"
    assert "unsupported_dialect" in unsupported["gaps"]

    (tmp_path / "main.py").write_text(source, encoding="utf-8")
    (tmp_path / "query.sql").write_text("SELECT 1;\n", encoding="utf-8")
    report = audit.security_scan(tmp_path)
    db_ctx = report["database_context"]
    assert db_ctx["status"] == "INCOMPLETE"
    assert "database_dialect_confirmation_required" in db_ctx["gaps"]
    assert "python_execute_nested_scope_unsupported:main.py" not in db_ctx["gaps"]
    assert "python_execute_receiver_unproven:main.py" not in db_ctx["gaps"]


def test_test_mcp_nested_sqlite_overrides_clear_nested_scope_gap_and_preserve_real_limits():
    # Keep the original nested override and six static queries independent of
    # evolving telemetry tests in test_mcp.py.
    raw = b"""def test_telemetry():
    import sqlite3
    class Instrumented(sqlite3.Connection):
        def execute(self, sql, *args):
            return super().execute(sql, *args)
    with sqlite3.connect(":memory:") as conn:
        conn.execute("SELECT 1")
        conn.execute("SELECT 2")
        conn.execute("SELECT 3")
        conn.execute("SELECT 4")
        conn.execute("SELECT 5")
        conn.execute("SELECT 6")
"""
    result = _database_structure(
        {"tests/test_mcp.py": raw},
        "sqlite",
        None,
        {"tests/test_mcp.py": ast.parse(raw)},
    )
    assert result["status"] == "INCOMPLETE"
    assert (
        "python_execute_nested_scope_unsupported:tests/test_mcp.py"
        not in result["gaps"]
    )
    assert "python_execute_argument_effect_unproven:tests/test_mcp.py" in result["gaps"]
    assert "python_execute_receiver_unproven:tests/test_mcp.py" not in result["gaps"]
    assert (
        "python_connection_escape_schema_unknown:tests/test_mcp.py"
        not in result["gaps"]
    )
    assert len(result["queries"]) == 6


def test_db_activity_fast_skip_preserves_direct_imports_and_non_execute_escapes():
    source = (
        "def helper_a(x):\n    return x + 1\n" * 15
        + """
def direct_conn_subclass():
    from sqlite3 import Connection
    class Sub(Connection):
        def ping(self):
            return super().execute('SELECT 1').fetchone()
    return Sub

def leak_without_execute():
    import sqlite3
    with sqlite3.connect(':memory:') as db:
        alias = db
"""
    )
    result = project(source)
    assert result["status"] == "INCOMPLETE"
    assert len(result["queries"]) == 1
    assert "python_connection_alias_unsupported:main.py" in result["gaps"]
    assert "python_execute_receiver_unproven:main.py" not in result["gaps"]
    assert "python_execute_nested_scope_unsupported:main.py" not in result["gaps"]


def test_contextlib_closing_proves_sqlite_connection_and_rejects_mutation():
    clean = """import sqlite3
from contextlib import closing
def run():
    with closing(sqlite3.connect(':memory:')) as db, db:
        db.execute('CREATE TABLE things(value TEXT)')
        return db.execute('SELECT value FROM things').fetchall()
"""
    assert vars(run_script(clean))["run"]() == []
    result = project(clean)
    assert result["status"] == "COMPLETE", result["gaps"]
    assert [q["operation"] for q in result["queries"]] == ["select"]

    for mutated in (
        "import sqlite3, contextlib\ncontextlib.closing = fake\nwith contextlib.closing(sqlite3.connect(':memory:')) as db:\n    db.execute('SELECT 1')\n",
        "import sqlite3\nfrom contextlib import closing\nclosing = fake\nwith closing(sqlite3.connect(':memory:')) as db:\n    db.execute('SELECT 1')\n",
        "import sqlite3\nfrom contextlib import closing\nwith closing(sqlite3.connect(':memory:', factory=custom)) as db:\n    db.execute('SELECT 1')\n",
    ):
        bad = project(mutated)
        assert bad["status"] == "INCOMPLETE"
        assert "python_execute_receiver_unproven:main.py" in bad["gaps"]


def test_sqlite_system_catalog_resolves_valid_columns_and_rejects_invalid_columns():
    valid = """import sqlite3
with sqlite3.connect(':memory:') as db:
    db.execute("SELECT name FROM sqlite_master WHERE type='table'")
"""
    ok = project(valid)
    assert ok["status"] == "COMPLETE", ok["gaps"]
    assert ok["gaps"] == []

    bad_col = """import sqlite3
with sqlite3.connect(':memory:') as db:
    db.execute("SELECT nonexistent FROM sqlite_master")
"""
    bad = project(bad_col)
    assert bad["status"] == "INCOMPLETE"
    assert "query_column_unresolved:sqlite_master.nonexistent" in bad["gaps"]

    pg = _database_structure(
        {"q.sql": b"SELECT name FROM sqlite_master;"}, "postgres", None
    )
    assert pg["status"] == "INCOMPLETE"
    assert "query_table_unresolved:sqlite_master" in pg["gaps"]


@pytest.mark.parametrize(
    ("statement", "complete"),
    [("BEGIN", True), ("begin ;", True), ("BEGIN; DROP TABLE things", False)],
)
def test_bare_begin_preserves_only_proven_sqlite_scope(statement, complete):
    source = f"""import sqlite3
with sqlite3.connect(':memory:') as db:
    db.execute('CREATE TABLE things(value TEXT)')
    db.execute({statement!r})
    db.execute('SELECT value FROM things')
"""
    result = project(source)
    assert (result["status"] == "COMPLETE") is complete
    if complete:
        assert "things" in result["queries"][-1]["scoped_tables"]
    else:
        assert result["gaps"]


@pytest.mark.parametrize(
    ("ddl", "complete"),
    [
        ("CREATE TABLE things(value TEXT); CREATE TABLE other(id INTEGER);", True),
        ("CREATE TABLE IF NOT EXISTS things(value TEXT);", False),
        ("CREATE TEMP TABLE things(value TEXT)", False),
        ("CREATE TABLE things(value TEXT); DROP TABLE things", False),
        ("CREATE TABLE things(value TEXT); SELECT value FROM things", False),
    ],
)
def test_literal_sqlite_script_projects_only_plain_tables(ddl, complete):
    source = f"""import sqlite3
with sqlite3.connect(':memory:') as db:
    db.executescript({ddl!r})
    db.execute('SELECT value FROM things')
"""
    result = project(source)
    assert (result["status"] == "COMPLETE") is complete
    if complete:
        assert "things" in result["queries"][-1]["scoped_tables"]
    else:
        assert result["gaps"]


def test_script_schema_isolated_between_connections():
    result = project("""import sqlite3
with sqlite3.connect(':memory:') as first, sqlite3.connect(':memory:') as second:
    first.executescript('CREATE TABLE things(value TEXT)')
    second.execute('SELECT value FROM things')
""")
    assert result["status"] == "INCOMPLETE"
    assert "query_table_unresolved:things" in result["gaps"]


def test_owned_sqlite_context_receiver_requires_exact_opener_and_scope():
    src = """import sqlite3
from contextlib import contextmanager
class Store:
    def _connect(self):
        return sqlite3.connect(self.path)
    @contextmanager
    def session(self):
        db = self._connect()
        try:
            yield db
        finally:
            db.close()
    def read(self):
        with self.session() as db:
            return db.execute('SELECT id FROM records').fetchone()
"""
    for case in (src, src.replace("self.session()", "self._connect()")):
        result = project(case)
        assert "python_execute_receiver_unproven:main.py" not in result["gaps"]
        assert "query_table_unresolved:records" in result["gaps"]
    for altered in (
        src.replace("yield db", "yield other"),
        src.replace(
            "with self.session() as db:", "db = self.session()\n        if db:"
        ),
        src.replace("return sqlite3.connect(self.path)", "return other"),
        src.replace("return db.execute", "db = other\n            return db.execute"),
        src.replace(
            "            return db.execute",
            "            pass\n        return db.execute",
        ),
        src.replace("    def read", "    session = other\n    def read"),
        src.replace("class Store:", "class Store(Parent):"),
    ):
        assert "python_execute_receiver_unproven:main.py" in project(altered)["gaps"]


def test_owned_sqlite_context_receiver_direct_init_or_reraising_open():
    field = """import sqlite3 as sql
class Store:
    def __init__(self):
        self.db = sql.connect(':memory:')
    def read(self):
        return self.db.execute('SELECT id FROM records').fetchone()
"""
    opened = """import sqlite3
class Store:
    def read(self):
        try:
            db = sqlite3.connect(self.path)
        except sqlite3.Error:
            raise
        db.execute('SELECT id FROM records').fetchone()
        return db
"""
    for src in (field, opened):
        gaps = project(src)["gaps"]
        assert "python_execute_receiver_unproven:main.py" not in gaps
        assert "query_table_unresolved:records" in gaps
    for src in (
        field.replace("sql.connect(':memory:')", "other()"),
        field.replace("    def read", "        self.db = other\n    def read"),
        field.replace("        self.db =", "        sql = other\n        self.db ="),
        opened.replace("            raise", "            pass"),
        opened.replace("            raise", "            db = other"),
    ):
        assert "python_execute_receiver_unproven:main.py" in project(src)["gaps"]


def test_owned_sqlite_context_receiver_row_factory():
    src = """import sqlite3
def connection(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    return db
def read(path):
    with connection(path) as db:
        return db.execute('SELECT id FROM records').fetchone()
"""
    assert "python_execute_receiver_unproven:main.py" not in project(src)["gaps"]
    for altered in (
        src.replace("sqlite3.Row", "other"),
        src.replace("db.row_factory", "db.execute"),
        src.replace("db.row_factory", "sqlite3 = other\n    db.row_factory"),
        src.replace("connection(path):", "connection(path, sqlite3):"),
    ):
        assert "python_execute_receiver_unproven:main.py" in project(altered)["gaps"]


def test_owned_sqlite_context_receiver_transaction_setup():
    src = """import sqlite3
from contextlib import contextmanager
class Store:
    def open(self):
        return sqlite3.connect(self.path)
    @contextmanager
    def session(self):
        db = self.open()
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
        finally:
            db.close()
    def read(self):
        with self.session() as db:
            return db.execute('SELECT id FROM records').fetchone()
"""
    assert "python_execute_receiver_unproven:main.py" not in project(src)["gaps"]
    for altered in (
        src.replace('db.execute("BEGIN IMMEDIATE")', "db = other"),
        src.replace('db.execute("BEGIN IMMEDIATE")', "configure(db)"),
        src.replace("yield db", "yield other"),
        src.replace("yield db", "yield db\n            yield other"),
    ):
        assert "python_execute_receiver_unproven:main.py" in project(altered)["gaps"]


def test_sqlite_guard_accepts_only_builtin_row_for_direct_opener():
    src = """import sqlite3
def connection(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    return db
def read(path):
    with connection(path) as db:
        if not {"id"} <= {row[1] for row in db.execute("PRAGMA table_info(records)")}:
            raise AssertionError
        return db.execute("SELECT id FROM records").fetchone()
"""
    assert not project(src)["gaps"]
    for altered in (
        src.replace("sqlite3.Row", "forge"),
        src.replace("db.row_factory", "db.text_factory"),
        src.replace("db.row_factory =", "db.row_factory = forge\n    db.row_factory ="),
        src.replace("connection(path):", "connection(path, sqlite3):"),
        src.replace("sqlite3.connect(path)", "sqlite3.connect(path, factory=other)"),
        src.replace("        if not", "        db.row_factory = forge\n        if not"),
        src.replace("import sqlite3", "import sqlite3\nsqlite3 = other"),
    ):
        assert project(altered)["gaps"]
