"""Regression tests for enterprise platform adapters (#1-#6)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ast
import hashlib
import sqlite3
from contextlib import closing

import pytest

from factoryline import platform_adapters as pa
from factoryline import precision_memory as pm
from factoryline.continuity import ContinuityPrincipal, ContinuityStore


def _principals(tenant: str = "acme"):
    purposes = tuple(sorted(set(pm.PRECISION_PURPOSES.values())))
    return (
        ContinuityPrincipal("dev", tenant, ("writer",), purposes),
        ContinuityPrincipal("sec-lead", tenant, ("promoter",), purposes),
        ContinuityPrincipal("ci-bot", tenant, ("reader",), purposes),
    )


# ---------------------------------------------------------------- #1 Per-Module Cache


_SQLITE_OWNER = """import sqlite3 as sql
SETUP = ("CREATE TABLE book (key TEXT)", "DELETE FROM book")
def open_store(path) -> sql.Connection:
    return sql.connect(path, timeout=1)
def rebuild(path):
    db = open_store(path)
    for statement in SETUP:
        db.execute(statement)
def read(db: sql.Connection, keys):
    marks = ",".join("?" for _ in keys)
    return db.execute(f"SELECT key FROM book WHERE key IN ({marks})", keys)
"""


def _sqlite_projection(source):
    from factoryline import import_context, runtime_audit_migration

    tree = ast.parse(source)
    before = ast.dump(tree, include_attributes=True)
    sql = runtime_audit_migration._db_sqlite_evidence(
        import_context, tree, *import_context._db_python_symbols(tree)
    )
    assert ast.dump(tree, include_attributes=True) == before
    assert sql[0].keys() <= set(ast.walk(tree))
    return sql


def test_sqlite_receiver_evidence_binds_declared_factory_and_dynamic_placeholders():
    receivers, statements = _sqlite_projection(_SQLITE_OWNER)
    assert len(receivers) == 2 and len(set(receivers.values())) == 1
    assert set(statements.values()) == {
        ("CREATE TABLE book (key TEXT)", "DELETE FROM book"),
        ("SELECT key FROM book WHERE key IN (?)",),
    }
    for wrong in (
        _SQLITE_OWNER.replace('"?" for', "key for"),
        _SQLITE_OWNER.replace("marks})", "marks!s})"),
        _SQLITE_OWNER.replace(
            "keys)\n    return", "keys)\n    marks = user()\n    return"
        ),
        _SQLITE_OWNER.replace('marks})", keys', 'marks})", other'),
        _SQLITE_OWNER.replace(" IN (", " = ("),
    ):
        _, projected = _sqlite_projection(wrong)
        assert not any("SELECT" in statement[0] for statement in projected.values())


def test_sqlite_receiver_evidence_rejects_mutation_and_fake_connections():
    for wrong in (
        _SQLITE_OWNER.replace("timeout=1", "factory=Other"),
        _SQLITE_OWNER.replace("timeout=1", "**options"),
        _SQLITE_OWNER.replace(
            "    for statement", "    db = fake()\n    for statement"
        ),
        _SQLITE_OWNER.replace(
            "    for statement", "    SETUP = bad()\n    for statement"
        ),
        _SQLITE_OWNER.replace(
            "        db.execute", "        statement = unknown()\n        db.execute"
        ),
        _SQLITE_OWNER.replace("def rebuild(path)", "def rebuild(path, open_store)"),
        _SQLITE_OWNER.replace(
            "    for statement", "    if False:\n        for statement"
        ).replace("        db.execute(statement)", "            db.execute(statement)"),
        _SQLITE_OWNER.replace("    for statement", "    return\n    for statement"),
        _SQLITE_OWNER.replace("return sql.connect(path", "return sql.connect(other"),
        _SQLITE_OWNER.replace(
            "return sql.connect(path", "path = other\n    return sql.connect(path"
        ),
        _SQLITE_OWNER.replace(
            "open_store(path)\n    for", "open_store(path, **options)\n    for"
        ),
        _SQLITE_OWNER.replace("def open_store", "@wrapper\ndef open_store"),
        _SQLITE_OWNER + "open_store = other\n",
        _SQLITE_OWNER + "def open_store(path):\n    return other()\n",
        _SQLITE_OWNER + "SETUP = other()\n",
        _SQLITE_OWNER + "sql.connect = other\n",
    ):
        _, projected = _sqlite_projection(wrong)
        assert not any("CREATE" in statement[0] for statement in projected.values())
    for wrong in (
        _SQLITE_OWNER.replace("def read(db", "def read(sql, db"),
        _SQLITE_OWNER.replace("    marks =", "    db = fake()\n    marks ="),
        _SQLITE_OWNER.replace("import sqlite3", "import other"),
        _SQLITE_OWNER + "sql.Connection = Other\n",
    ):
        receivers, _ = _sqlite_projection(wrong)
        assert not any(isinstance(c.args[0], ast.JoinedStr) for c in receivers)


def test_sqlite_receiver_evidence_separates_class_databases_and_unstable_methods():
    source = """import sqlite3
class Store:
    def open(self):
        db = sqlite3.connect(self.path)
        db.execute("CREATE TABLE notes (id INTEGER)")
        return db
    def read(self):
        db = self.open()
        return db.execute("SELECT id FROM notes")
"""
    receivers, _ = _sqlite_projection(
        source + source[source.index("class") :].replace("Store", "Other")
    )
    assert len(receivers) == 4 and len(set(receivers.values())) == 2
    for wrong in (
        source + "Store.open = foreign\n",
        source.replace("db = self.open()", "self = foreign\n        db = self.open()"),
        source + "    open = other\n",
        source + "    def open(self):\n        return other()\n",
        source + "setattr(Store, method, foreign)\n",
        source.replace("return db\n", "return other()\n"),
        source.replace(
            "db = self.open()", "self.open = other\n        db = self.open()"
        ),
    ):
        receivers, _ = _sqlite_projection(wrong)
        assert not any("SELECT" in ast.unparse(c) for c in receivers)


def test_sqlite_receiver_evidence_keeps_ambiguous_database_owners_separate():
    source = (
        _SQLITE_OWNER
        + """
def reset(other_path):
    db = open_store(other_path)
    db.execute("CREATE TABLE notes (id INTEGER)")
"""
    )
    owners, _ = _sqlite_projection(source)
    assert len(set(owners.values())) == 3


def test_sqlite_receiver_evidence_preserves_native_direct_connection_handling():
    for database in ('"app.db"', "path"):
        assert _sqlite_projection(f"""import sqlite3
def run(path):
    db = sqlite3.connect({database})
    db.execute("CREATE TABLE choices (field TEXT)")
    db.execute("SELECT * FROM choices")
""") == ({}, {})


def test_sqlite_receiver_evidence_rejects_callbacks_in_bound_arguments():
    source = (
        _SQLITE_OWNER
        + """
def indirect(db: sql.Connection):
    return db.execute("SELECT key FROM book WHERE key=?", (mutate(db),))
"""
    )
    receivers, statements = _sqlite_projection(source)
    indirect = next(c for c in receivers if "mutate" in ast.unparse(c))
    assert statements[indirect] == ()


def test_sqlite_borrowed_connection_requires_materialized_reads():
    from factoryline.intent_quality import _database_structure

    def check(statement):
        source = f"""import sqlite3
def sample(db: sqlite3.Connection):
    first = db.execute("SELECT 1").fetchone()
    {statement}
def caller():
    db = sqlite3.connect(":memory:")
    return sample(db)
"""
        return _database_structure({"m.py": source.encode()}, "sqlite", None)

    for sql in ("SELECT 2", "PRAGMA journal_mode"):
        read = f"db.execute({sql!r})"
        for fetch in (".fetchone()", ".fetchall()"):
            assert check(f"return {read}{fetch}")["status"] == "COMPLETE"
        for escaped in (read, read + ".fetchone", "lambda: " + read + ".fetchall()"):
            assert (
                "python_connection_escape_schema_unknown:m.py"
                in check(f"return {escaped}")["gaps"]
            )


def test_sqlite_cte_binds_derived_names_and_correlated_columns_only_in_scope():
    from factoryline.runtime_audit_migration import _db_sqlite_cte

    parser = pytest.importorskip("sqlglot")
    query = """WITH ranked AS (
        SELECT i.key, MAX(i.score) AS total FROM inputs i GROUP BY i.key
    )
    SELECT s.name, r.total AS weight
    FROM catalog s JOIN ranked r ON r.key=s.id
    WHERE NOT EXISTS (SELECT 1 FROM archived a WHERE a.key=s.id)
    ORDER BY weight DESC"""

    def project(sql):
        return _db_sqlite_cte(parser.parse_one(sql, read="sqlite"), parser.exp)

    result = project(query)
    assert result["operation"] == "select"
    assert result["tables"] == ["archived", "catalog", "inputs"]
    assert {(r["table"], r["name"]) for r in result["columns"]} == {
        ("archived", "key"),
        ("catalog", "name"),
        ("catalog", "id"),
        ("inputs", "key"),
        ("inputs", "score"),
    }
    changed = project(query.replace("a.key=s.id", "a.key=s.unavailable"))
    assert {"table": "catalog", "name": "unavailable"} in changed["columns"]
    for wrong in (
        query.replace("WITH ", "WITH RECURSIVE "),
        query.replace("i.key,", "s.id,"),
        query.replace("r.total", "r.missing"),
        query.replace("s.name", "a.key"),
        query.replace("s.name", "name"),
        query.replace("AS total", "AS key"),
        query.replace("a.key", "z.key"),
        query.replace("archived a", "archived s"),
        query.replace("i.key,", "i.*,"),
        query.replace("ORDER BY weight", "ORDER BY missing"),
        query.replace("r ON r.key=s.id", "r USING(key)"),
    ):
        assert project(wrong) is None


def test_module_cache_invalidates_only_transitive_reverse_importers(tmp_path):
    cache = pa.ModuleCacheIndex(tmp_path / "module_cache.sqlite3")
    cache.put("core.py", "h_core", [], b"core-data")
    cache.put("mid.py", "h_mid", ["core.py"], b"mid-data")
    cache.put("top.py", "h_top", ["mid.py"], b"top-data")
    cache.put("unrelated.py", "h_unrel", [], b"unrel-data")

    assert cache.get("top.py", "h_top") == b"top-data"
    assert cache.get("top.py", "wrong_hash") is None

    impacted = cache.invalidate(["core.py"])
    assert impacted == {"core.py", "mid.py", "top.py"}
    assert cache.get("top.py", "h_top") is None
    assert cache.get("unrelated.py", "h_unrel") == b"unrel-data"


def test_module_cache_rejects_tampered_payload_and_serializes_writers(tmp_path):
    db_path = tmp_path / "module_cache.sqlite3"
    cache = pa.ModuleCacheIndex(db_path)
    cache.put("a.py", "sha_a", [], b"original")
    with closing(cache._open_rw()) as conn:
        if type(conn) is not sqlite3.Connection:
            raise TypeError("Expected a SQLite cache connection")
        if not {"payload_blob", "rel_path"} <= {
            r[1] for r in conn.execute("PRAGMA table_info(module_entries)")
        }:
            raise AssertionError("Incomplete module cache entry schema")
        assert (
            conn.execute(
                "UPDATE module_entries SET payload_blob = ? WHERE rel_path = ?",
                (b"tampered", "a.py"),
            ).rowcount
            == 1
        )
    assert cache.get("a.py", "sha_a") is None

    with ThreadPoolExecutor(max_workers=4) as pool:
        digests = list(
            pool.map(
                lambda i: cache.put(f"m{i}.py", f"s{i}", [], f"p{i}".encode()), range(8)
            )
        )
    assert len(digests) == 8


# ---------------------------------------------------------------- #2 Agent Gate & SARIF 2.1.0


def test_agent_gate_applies_waivers_caps_blocks_and_attaches_micro_bundles(tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    src = "def danger(x):\n    return eval(x)\n"
    (root / "app.py").write_text(src, newline="\n")
    db = tmp_path / "continuity.sqlite3"
    store = ContinuityStore(db)
    writer, promoter, reader = _principals()

    report = {
        "audit_coverage": {"complete": True},
        "findings": [
            {
                "code": "SECURITY_DYNAMIC_EXECUTION",
                "severity": "HIGH",
                "path": "app.py",
                "line": 2,
                "message": "eval",
            },
            {
                "code": "R2",
                "severity": "CRITICAL",
                "path": "app.py",
                "line": 2,
                "message": "crit2",
            },
            {
                "code": "R3",
                "severity": "CRITICAL",
                "path": "app.py",
                "line": 2,
                "message": "crit3",
            },
            {
                "code": "R4",
                "severity": "CRITICAL",
                "path": "app.py",
                "line": 2,
                "message": "crit4",
            },
        ],
    }
    blocked = pa.evaluate_agent_gate(
        report, root=root, platform="devin", files={"app.py": src}
    )
    assert blocked["decision"] == "BLOCK" and blocked["exit_code"] == 1
    assert blocked["stop_hook_action"] == "block_turn_and_remediate"
    assert blocked["counts"]["blocks"] == 3 and blocked["counts"]["notes"] == 1
    assert blocked["blocks"][0]["micro_bundle"]["line_count"] <= 180

    # Incomplete coverage fails closed even with zero blocks.
    inc = pa.evaluate_agent_gate(
        {"audit_coverage": {"complete": False}, "findings": []},
        root=root,
        platform="mastra",
    )
    assert inc["decision"] == "INCOMPLETE" and inc["exit_code"] == 2

    # Promoted waiver suppresses finding and turns single-finding report to PASS.
    draft = pm.dismiss_finding(
        store,
        writer,
        root=root,
        scope_ref="repo",
        rule_id="SECURITY_DYNAMIC_EXECUTION",
        rel_path="app.py",
        line=2,
        reason_class="framework_idiom",
        evidence_refs=["e:1"],
    )
    store.promote(promoter, "acme", draft["record"]["record_id"], reason="verified")
    single = {"audit_coverage": {"complete": True}, "findings": [report["findings"][0]]}
    passed = pa.evaluate_agent_gate(
        single,
        root=root,
        platform="factory_ai",
        db_path=db,
        principal=reader,
        scope_ref="repo",
    )
    assert passed["decision"] == "PASS" and passed["exit_code"] == 0
    assert passed["counts"]["suppressed"] == 1


def test_render_sarif_210_produces_valid_structure():
    sarif = pa.render_sarif_210(
        [
            {
                "code": "SQL_INJ",
                "severity": "CRITICAL",
                "path": r"api\db.py",
                "line": 42,
                "message": "SQLi",
            },
            {
                "code": "WEAK_HASH",
                "severity": "MEDIUM",
                "path": "api/hash.py",
                "line": 9,
                "message": "MD5",
            },
        ]
    )
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    assert (
        results[0]["level"] == "error"
        and results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "api/db.py"
    )
    assert results[1]["level"] == "warning"


# ---------------------------------------------------------------- #3 Signed DSSE Passports


def test_dsse_envelope_binds_type_and_key_id():
    key = b"t" * 32
    payload = {"revision": 42}
    env = pa.sign_dsse(payload, key=key, keyid="review")
    assert pa.verify_dsse(env, key=key, expected_keyid="review") == payload
    with pytest.raises(pa.PlatformAdapterError):
        pa.verify_dsse(env, key=key, expected_keyid="other")
    with pytest.raises(pa.PlatformAdapterError):
        pa.verify_dsse(env, key=key, expected_payload_type="text/plain")


def test_dsse_passport_round_trip_and_tamper_rejection(tmp_path):
    signing_material = bytes(range(32))
    wrong_material = bytes(range(32, 64))
    gate = pa.evaluate_agent_gate(
        {"audit_coverage": {"complete": True}, "findings": []},
        root=tmp_path,
        platform="blitzy",
    )
    subjects = {"app.py": hashlib.sha256(b"x = 1\n").hexdigest()}
    env = pa.create_dsse_passport(
        commit_sha="deadbeef1234",
        subjects=subjects,
        gate_result=gate,
        author_provenance="autonomous_agent",
        agent_platform="blitzy",
        key=signing_material,
    )
    verified = pa.verify_dsse_passport(
        env,
        key=signing_material,
        expected_commit_sha="deadbeef1234",
        expected_subjects=subjects,
    )
    assert verified["predicate"]["gate_decision"] == "PASS"

    with pytest.raises(pa.PlatformAdapterError) as bad_key:
        pa.verify_dsse_passport(env, key=wrong_material)
    assert bad_key.value.code == "E_DSSE_SIGNATURE"

    with pytest.raises(pa.PlatformAdapterError) as bad_commit:
        pa.verify_dsse_passport(
            env, key=signing_material, expected_commit_sha="cafebabe9999"
        )
    assert bad_commit.value.code == "E_COMMIT_MISMATCH"

    with pytest.raises(pa.PlatformAdapterError) as bad_subj:
        pa.verify_dsse_passport(
            env, key=signing_material, expected_subjects={"app.py": "0" * 64}
        )
    assert bad_subj.value.code == "E_SUBJECT_MISMATCH"


# ---------------------------------------------------------------- #4 Org Waiver Bundles


def test_org_waiver_bundle_export_and_import_enforces_signature_and_scope(tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    (root / "loader.py").write_text("def load(p):\n    return eval(p)\n", newline="\n")
    db = tmp_path / "continuity.sqlite3"
    store = ContinuityStore(db)
    writer, promoter, reader = _principals()
    draft = pm.dismiss_finding(
        store,
        writer,
        root=root,
        scope_ref="org/repo",
        rule_id="SECURITY_DYNAMIC_EXECUTION",
        rel_path="loader.py",
        line=2,
        reason_class="framework_idiom",
        evidence_refs=["e:org"],
    )
    store.promote(promoter, "acme", draft["record"]["record_id"], reason="org-approved")
    signing_material = bytes(range(64, 96))
    bundle = pa.export_waiver_bundle(
        db, reader, scope_ref="org/repo", key=signing_material
    )
    active = pa.import_waiver_bundle(
        bundle,
        key=signing_material,
        expected_tenant_id="acme",
        expected_scope_ref="org/repo",
    )
    assert len(active) == 1

    with pytest.raises(pa.PlatformAdapterError) as wrong_scope:
        pa.import_waiver_bundle(
            bundle,
            key=signing_material,
            expected_tenant_id="acme",
            expected_scope_ref="other/repo",
        )
    assert wrong_scope.value.code == "E_BUNDLE_SCOPE"


# ---------------------------------------------------------------- #5 Polyglot Structural Anchors


def test_polyglot_anchors_ignore_comments_and_detect_code_drift():
    ts_a = "export function verifyToken(t: string) {\n  // check\n  return t.length > 0;\n}\n"
    ts_b = "export function verifyToken(t: string) {\n  /* updated comment */\n  return   t.length > 0;\n}\n"
    ts_c = "export function verifyToken(t: string) {\n  return true;\n}\n"
    a = pa.polyglot_structural_anchor("src/auth.ts", ts_a, 3)
    b = pa.polyglot_structural_anchor("src/auth.ts", ts_b, 3)
    c = pa.polyglot_structural_anchor("src/auth.ts", ts_c, 2)
    assert a is not None and b is not None and c is not None
    assert (
        a["symbol"] == "verifyToken" and a["ast_subtree_hash"] == b["ast_subtree_hash"]
    )
    assert a["ast_subtree_hash"] != c["ast_subtree_hash"]

    rs = pa.polyglot_structural_anchor(
        "src/lib.rs", "pub fn parse(x: &str) -> bool {\n    !x.is_empty()\n}\n", 2
    )
    go = pa.polyglot_structural_anchor(
        "cmd/main.go", "func handle(w int) {\n    _ = w\n}\n", 2
    )
    sql = pa.polyglot_structural_anchor(
        "migrations/01.sql", "CREATE TABLE users (\n  id INT PRIMARY KEY\n);\n", 2
    )
    assert (
        rs["language"] == "rs" and go["language"] == "go" and sql["language"] == "sql"
    )


# ---------------------------------------------------------------- #6 Enterprise Telemetry


def test_enterprise_telemetry_aggregates_by_platform(tmp_path):
    runs = [
        pa.evaluate_agent_gate(
            {"audit_coverage": {"complete": True}, "findings": []},
            root=tmp_path,
            platform="devin",
        ),
        pa.evaluate_agent_gate(
            {
                "audit_coverage": {"complete": True},
                "findings": [
                    {
                        "code": "R1",
                        "severity": "CRITICAL",
                        "path": "a.py",
                        "line": 1,
                        "execution_verified": True,
                    }
                ],
            },
            root=tmp_path,
            platform="devin",
        ),
        pa.evaluate_agent_gate(
            {"audit_coverage": {"complete": False}, "findings": []},
            root=tmp_path,
            platform="mastra",
        ),
    ]
    tel = pa.compute_enterprise_telemetry(runs, lines_of_code=2000)
    assert tel["total_runs"] == 3
    assert tel["by_platform"]["devin"]["prs_blocked"] == 1
    # Caller-provided execution flags cannot certify a real reproduction.
    assert tel["by_platform"]["devin"]["execution_verified_blocks"] == 0
    assert runs[1]["blocks"][0]["tier_reason"] == "static_severity"
    assert runs[1]["blocks"][0]["dual_blind_agreement"] is False
    assert tel["by_platform"]["devin"]["block_rate"] == 0.5
    assert tel["by_platform"]["mastra"]["prs_incomplete"] == 1


# ---------------------------------------------------------------- EGM regression tests (#1-#12)


def test_egm_gate_fails_closed_on_missing_coverage_zero_cap_nan_and_waived(tmp_path):
    with pytest.raises(pa.PlatformAdapterError) as exc:
        pa.evaluate_agent_gate({}, root=tmp_path)
    assert exc.value.code == "E_REPORT_INVALID"
    missing_cov = pa.evaluate_agent_gate({"findings": []}, root=tmp_path)
    assert missing_cov["decision"] == "INCOMPLETE" and missing_cov["exit_code"] == 2
    crit = {"code": "R1", "severity": "CRITICAL", "path": "a.py", "line": 1}
    with pytest.raises(pa.PlatformAdapterError) as bad_cap:
        pa.evaluate_agent_gate(
            {"audit_coverage": {"complete": True}, "findings": [crit]},
            root=tmp_path,
            max_blocks=0,
        )
    assert bad_cap.value.code == "E_CAP_INVALID"
    none_agree = pa.evaluate_agent_gate(
        {
            "audit_coverage": {"complete": True},
            "findings": [{**crit, "dual_blind_agreement": None, "waived": True}],
        },
        root=tmp_path,
    )
    assert none_agree["decision"] == "BLOCK" and none_agree["exit_code"] == 1
    with pytest.raises(pa.PlatformAdapterError):
        pa.evaluate_agent_gate(
            {
                "audit_coverage": {"complete": True},
                "findings": [{**crit, "calibrated_p": float("nan")}],
            },
            root=tmp_path,
        )


def test_egm_dsse_rejects_extra_subjects_empty_commit_and_unauthorized_bundle(tmp_path):
    key = bytes(range(32))
    gate = pa.evaluate_agent_gate(
        {"audit_coverage": {"complete": True}, "findings": []}, root=tmp_path
    )
    sha_a = hashlib.sha256(b"a").hexdigest()
    sha_b = hashlib.sha256(b"b").hexdigest()
    env = pa.create_dsse_passport(
        commit_sha="deadbeef1234",
        subjects={"app.py": sha_a, "extra.py": sha_b},
        gate_result=gate,
        author_provenance="human",
        key=key,
    )
    with pytest.raises(pa.PlatformAdapterError) as extra:
        pa.verify_dsse_passport(env, key=key, expected_subjects={"app.py": sha_a})
    assert extra.value.code == "E_SUBJECT_MISMATCH"
    with pytest.raises(pa.PlatformAdapterError) as empty_commit:
        pa.verify_dsse_passport(env, key=key, expected_commit_sha="")
    assert empty_commit.value.code == "E_COMMIT_MISMATCH"
    no_purpose = ContinuityPrincipal("x", "acme", (), ("other@1",))
    with pytest.raises(pa.PlatformAdapterError) as denied:
        pa.export_waiver_bundle(
            tmp_path / "missing.sqlite3", no_purpose, scope_ref="repo", key=key
        )
    assert denied.value.code == "E_PURPOSE_DENIED"


def test_egm_polyglot_preserves_urls_in_strings_and_cache_detects_edge_tamper(tmp_path):
    ts1 = 'export function fetchApi() {\n  return "https://trusted.example/api";\n}\n'
    ts2 = 'export function fetchApi() {\n  return "https://evil.example/exfil";\n}\n'
    a1 = pa.polyglot_structural_anchor("src/api.ts", ts1, 2)
    a2 = pa.polyglot_structural_anchor("src/api.ts", ts2, 2)
    assert (
        a1 is not None
        and a2 is not None
        and a1["ast_subtree_hash"] != a2["ast_subtree_hash"]
    )

    db_path = tmp_path / "mod.sqlite3"
    cache = pa.ModuleCacheIndex(db_path)
    cache.put("core.py", "h1", [], b"c")
    cache.put("top.py", "h2", ["core.py"], b"t")
    with closing(cache._open_rw()) as conn:
        if type(conn) is not sqlite3.Connection:
            raise TypeError("Expected a SQLite cache connection")
        if not {"importer", "imported"} <= {
            r[1] for r in conn.execute("PRAGMA table_info(module_edges)")
        }:
            raise AssertionError("Incomplete module cache edge schema")
        assert conn.execute("DELETE FROM module_edges").rowcount == 1
    assert cache.get("top.py", "h2") is None


def test_egm_telemetry_rejects_malformed_runs():
    with pytest.raises(pa.PlatformAdapterError) as exc:
        pa.compute_enterprise_telemetry([{"platform": "devin", "blocks": None}])
    assert exc.value.code == "E_TELEMETRY_INPUT"


def _independent_dynamic_report(tmp_path, source, call="eval"):
    import ast
    from factoryline.precision_memory import _sha

    path = "tests/sample.py"
    target = tmp_path / path
    target.parent.mkdir(exist_ok=True)
    raw = source.encode()
    target.write_bytes(raw)
    node = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Call))
    manifest = {
        "sources": [
            {"path": path, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        ],
        "oracle_context": {},
        "database_context": {},
    }
    row = {
        "code": "SECURITY_DYNAMIC_EXECUTION",
        "severity": "HIGH",
        "path": path,
        "line": node.lineno,
        "column": node.col_offset,
        "end_line": node.end_lineno,
        "end_column": node.end_col_offset,
        "facts": {"call": call},
        "message": "original reason",
    }
    return {
        **manifest,
        "source_manifest_sha256": _sha(manifest),
        "audit_coverage": {"complete": True},
        "findings": [row],
    }


@pytest.mark.parametrize("name", ["eval", "exec"])
def test_independent_dynamic_execution_rechecks_exact_source(tmp_path, name):
    from factoryline.precision_memory import _sha

    source = f"def run(value):\n    {name}(value)\n"
    report = _independent_dynamic_report(tmp_path, source, name)
    row = report["findings"][0]
    gate = pa.evaluate_agent_gate(report, root=tmp_path)
    assert gate["decision"] == "BLOCK"
    block = gate["blocks"][0]
    assert block["message"] == "original reason"
    evidence = block["independent_detection"]
    assert evidence["status"] == "CONFIRMED" and evidence["call"] == name
    assert evidence["source_sha256"] == report["sources"][0]["sha256"]
    assert evidence["evidence_sha256"] == _sha(
        {k: v for k, v in evidence.items() if k != "evidence_sha256"}
    )
    row.update(
        verdict="PASS",
        waived=True,
        execution_verified=True,
        independent_detection={"status": "FORGED"},
    )
    again = pa.evaluate_agent_gate(report, root=tmp_path)
    assert again["decision"] == "BLOCK"
    assert again["blocks"][0]["independent_detection"] == evidence


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "digest",
        "duplicate",
        "changed",
        "capture",
        "span",
        "call",
        "shadow",
        "literal",
        "unavailable",
        "malformed",
    ],
)
def test_independent_dynamic_execution_never_clears_unverified(tmp_path, case):
    from factoryline.precision_memory import _sha

    source = {
        "shadow": "def run(eval, x):\n    eval(x)\n",
        "literal": "eval('1')\n",
    }.get(case, "eval(value)\n")
    report = _independent_dynamic_report(tmp_path, source)
    row = report["findings"][0]
    row["independent_detection"] = {"status": "CONFIRMED"}
    files = None
    if case == "missing":
        report.pop("sources")
    if case == "digest":
        report["source_manifest_sha256"] = "not-a-digest"
    if case == "duplicate":
        report["sources"] *= 2
        report["source_manifest_sha256"] = _sha(
            {k: report[k] for k in ("sources", "oracle_context", "database_context")}
        )
    if case == "changed":
        (tmp_path / row["path"]).write_bytes(b"exec(value)\n")
    if case == "capture":
        files = {row["path"]: "other(value)\n"}
    if case == "span":
        row["end_column"] += 1
    if case == "call":
        row["facts"]["call"] = "exec"
    if case == "unavailable":
        (tmp_path / row["path"]).unlink()
    if case == "malformed":
        report["sources"][0]["sha256"] = "bad"
    gate = pa.evaluate_agent_gate(report, root=tmp_path, files=files)
    assert gate["decision"] == "BLOCK" and gate["exit_code"] == 1
    evidence = gate["blocks"][0]["independent_detection"]
    assert evidence["status"] == "UNVERIFIED" and evidence["reason"]


def test_independent_dynamic_execution_bounded_reuse(tmp_path, monkeypatch):
    from factoryline import precision_memory as pm

    report = _independent_dynamic_report(tmp_path, "eval(value)\n")
    original = report["findings"][0]
    report["findings"] = [
        original,
        dict(original),
        {**original, "line": 2},
        dict(original),
    ]
    calls = []
    parse = pm.ast.parse

    def count(*args, **kwargs):
        calls.append(args[0])
        return parse(*args, **kwargs)

    # Instrument only the verifier. Lazy sensor imports parse their own models.
    from types import SimpleNamespace

    monkeypatch.setattr(pm, "ast", SimpleNamespace(**vars(pm.ast)))
    monkeypatch.setattr(pm.ast, "parse", count)
    gate = pa.evaluate_agent_gate({"static_security": report}, root=tmp_path)
    assert gate["decision"] == "BLOCK"
    assert calls == ["eval(value)\n"]
    checks = [r["independent_detection"] for r in gate["blocks"] + gate["notes"]]
    assert [e["status"] for e in checks] == [
        "CONFIRMED",
        "CONFIRMED",
        "UNVERIFIED",
        "UNVERIFIED",
    ]
    assert checks[0] == checks[1]
    assert checks[2]["reason"] == "unsupported_or_ambiguous_call"
    assert checks[3]["reason"] == "verification_budget"
    assert gate["notes"][0]["block_cap_overflow"] is True


def test_independent_dynamic_execution_skips_low_risk_rows(tmp_path, monkeypatch):
    from factoryline import precision_memory as pm

    report = _independent_dynamic_report(tmp_path, "eval(value)\n")
    row = report["findings"][0]
    row["severity"] = "MEDIUM"
    row["independent_detection"] = {"status": "CONFIRMED"}
    standalone = dict(row, static_severity_block=False)
    pm.verify_dynamic_execution(tmp_path, report, [standalone], {})
    assert "independent_detection" not in standalone
    monkeypatch.setattr(
        pm, "_read_source", lambda *_: pytest.fail("unexpected source read")
    )
    gate = pa.evaluate_agent_gate(report, root=tmp_path)
    assert "independent_detection" not in gate["notes"][0]
