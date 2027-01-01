"""Regression & security tests for cross-process persistent project context cache."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def test_project_context_cache_roundtrip_and_tamper_rejection(
    tmp_path: Path, monkeypatch
):
    from factoryline.context_protocol_audit import (
        project_context_cache_clear,
        project_context_cache_stats,
        read_disk_cache,
        write_disk_cache,
    )

    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(cache_dir))
    project_context_cache_clear(disable_disk=False)

    payload = {"contexts": [{"path": "a.py"}], "edges": [{"from": "a", "to": "b"}]}
    assert read_disk_cache("oracle", "k1") is None
    write_disk_cache("oracle", "k1", payload)
    loaded = read_disk_cache("oracle", "k1")
    assert loaded == payload

    stats = project_context_cache_stats()
    assert stats["oracle_disk_entries"] == 1
    assert stats["disk_hits"] >= 1

    # Tamper with stored payload: must reject and return None
    entry_files = list((cache_dir / "oracle-v1").glob("cf-oracle-*.json"))
    assert len(entry_files) == 1
    doc = json.loads(entry_files[0].read_text(encoding="utf-8"))
    doc["payload"]["edges"] = []
    entry_files[0].write_text(json.dumps(doc), encoding="utf-8")
    assert read_disk_cache("oracle", "k1") is None

    # Tamper with checksum: must reject
    doc["payload"] = payload
    doc["payload_sha256"] = "0" * 64
    entry_files[0].write_text(json.dumps(doc), encoding="utf-8")
    assert read_disk_cache("oracle", "k1") is None

    # Corrupt JSON: must reject cleanly without raising
    entry_files[0].write_text("{corrupt", encoding="utf-8")
    assert read_disk_cache("oracle", "k1") is None


def test_project_context_cache_respects_disable_env_and_clear(
    tmp_path: Path, monkeypatch
):
    # Restore the process-wide switch even if an assertion fails mid-test.
    monkeypatch.setattr("factoryline.context_protocol_audit._PCC_DISK_DISABLED", False)
    from factoryline.context_protocol_audit import (
        project_context_cache_clear,
        read_disk_cache,
        write_disk_cache,
    )

    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", "off")
    project_context_cache_clear(disable_disk=False)
    write_disk_cache("db", "k_off", {"status": "COMPLETE"})
    assert read_disk_cache("db", "k_off") is None

    cache_dir = tmp_path / "cache2"
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(cache_dir))
    project_context_cache_clear(disable_disk=True)
    write_disk_cache("db", "k_dis", {"status": "COMPLETE"})
    assert read_disk_cache("db", "k_dis") is None


def test_oracle_code_constants_do_not_embed_ellipsis_address():
    from factoryline import context_protocol_audit as cache

    fingerprint, eligible = cache._value_fingerprint((lambda: ...).__code__)
    assert eligible
    assert ["ellipsis"] in fingerprint[-1]
    assert str(id(Ellipsis)) not in json.dumps(fingerprint)


def _cache_probe_env(tmp_path):
    # Keep the per-user cache key separate from concurrent workers and captures.
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    return {
        **os.environ,
        "HOME": str(home),
        "USERPROFILE": str(home),
        "FACTORY_SCAN_CACHE_DIR": str(tmp_path / "cache"),
        "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
    }


def test_project_context_cache_cross_process_oracle_and_db_reuse_and_invalidation(
    tmp_path: Path,
):
    repo = tmp_path / "repo"
    repo.mkdir()
    app_py = repo / "app.py"
    app_py.write_text(
        "import sqlite3\n"
        "def run(db_path):\n"
        "    conn = sqlite3.connect(db_path)\n"
        "    conn.execute('CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)')\n"
        "    return conn.execute('SELECT id, name FROM items').fetchall()\n",
        encoding="utf-8",
    )

    probe = (
        "import json, sys; from pathlib import Path; "
        "from factoryline import review_audits as ra; "
        "from factoryline.context_protocol_audit import project_context_cache_stats; "
        "ws = Path(sys.argv[1]); "
        "res = ra.security_scan(ws); "
        "print(json.dumps({'audited': res.get('audit_coverage', {}).get('files_audited'), "
        "'db_status': res.get('database_context', {}).get('status'), "
        "'stats': project_context_cache_stats()}))"
    )
    env = _cache_probe_env(tmp_path)

    def run_proc():
        proc = subprocess.run(
            [sys.executable, "-c", probe, str(repo)],
            capture_output=True,
            text=True,
            env=env,
            cwd=repo,
            timeout=30,
            check=True,
        )
        return json.loads(proc.stdout.strip().splitlines()[-1])

    p1 = run_proc()
    assert p1["audited"] == 1
    assert p1["stats"]["oracle_disk_entries"] >= 1
    assert p1["stats"]["db_disk_entries"] >= 1

    # Second fresh Python process hits disk cache for BOTH oracle context and DB projection!
    p2 = run_proc()
    assert p2["audited"] == 1
    assert p2["stats"]["disk_hits"] >= 2

    # Mutate source file: cache key MUST invalidate (no stale hit)
    app_py.write_text(
        "import sqlite3\n"
        "def run(db_path):\n"
        "    conn = sqlite3.connect(db_path)\n"
        "    conn.execute('CREATE TABLE items2 (id INTEGER PRIMARY KEY, label TEXT)')\n"
        "    return conn.execute('SELECT id, label FROM items2').fetchall()\n",
        encoding="utf-8",
    )
    p3 = run_proc()
    assert p3["audited"] == 1
    assert p3["stats"]["oracle_disk_entries"] >= 2
    assert p3["stats"]["db_disk_entries"] >= 2


def test_project_context_cache_rejects_duplicate_keys_oversized_and_concurrent_writes(
    tmp_path: Path, monkeypatch
):
    from concurrent.futures import ThreadPoolExecutor

    from factoryline.context_protocol_audit import (
        project_context_cache_clear,
        project_context_cache_stats,
        read_disk_cache,
        write_disk_cache,
    )

    cache_dir = tmp_path / "cache_sec"
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(cache_dir))
    project_context_cache_clear(disable_disk=False)

    payload = {"status": "COMPLETE", "gaps": []}
    assert write_disk_cache("db", "sec_k", payload) is True
    entry = next((cache_dir / "db-v1").glob("cf-db-*.json"))

    # Duplicate JSON key must fail closed
    raw = entry.read_text(encoding="utf-8")
    dup = raw[:-1] + ',"schema":"cf.db-context-cache-entry.v1"}'
    entry.write_text(dup, encoding="utf-8")
    assert read_disk_cache("db", "sec_k") is None
    assert project_context_cache_stats()["tamper_rejects"] >= 1

    # Oversized payload (>4 MiB for db) must be rejected cleanly
    big = {"blob": "x" * (4 * 1024 * 1024 + 1024)}
    assert write_disk_cache("db", "big_k", big) is False
    assert read_disk_cache("db", "big_k") is None

    # Concurrent multi-threaded writers + readers must remain atomic and valid
    def worker(idx: int) -> dict | None:
        data = {"worker": idx, "ok": True}
        write_disk_cache("db", "race_key", data)
        return read_disk_cache("db", "race_key")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(16)))
    assert all(isinstance(r, dict) and r.get("ok") is True for r in results)


def test_oracle_cache_key_catches_monkeypatch_and_skips_disk_pollution(
    tmp_path: Path, monkeypatch
):
    from factoryline import review_audits as ra
    from factoryline.context_protocol_audit import (
        project_context_cache_clear,
        project_context_cache_stats,
    )

    cache_dir = tmp_path / "cache_mp"
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(cache_dir))
    project_context_cache_clear(disable_disk=False)

    repo = tmp_path / "ws"
    repo.mkdir()
    (repo / "m.py").write_text("x = 1\n", encoding="utf-8")

    base_key = ra._oracle_context_cache_key(repo, [], {"typecheck": {}})

    def fake_helper(*args, **kwargs):
        return False

    monkeypatch.setattr(ra, "_completion_only_oracle", fake_helper)
    patched_key = ra._oracle_context_cache_key(repo, [], {"typecheck": {}})
    assert patched_key != base_key

    # Ephemeral key from monkeypatched helper MUST NOT write to disk
    ra.security_scan(repo)
    assert project_context_cache_stats()["oracle_disk_entries"] == 0


def test_context_rehashed_payload_is_rejected(tmp_path, monkeypatch):
    from factoryline import ascii_compat_sha, context_protocol_audit as cache

    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path))
    cache.project_context_cache_clear()
    assert cache.write_disk_cache("db", "proof", {"status": "INCOMPLETE"})
    (entry,) = tmp_path.rglob("cf-db-*.json")
    doc = json.loads(entry.read_bytes())
    doc["payload"]["status"] = "COMPLETE"
    doc["payload_sha256"] = ascii_compat_sha(doc["payload"])
    entry.write_text(json.dumps(doc), encoding="utf-8")
    assert cache.read_disk_cache("db", "proof") is None


def test_context_in_place_mutation_invalidates_oracle():
    from types import ModuleType

    from factoryline.context_protocol_audit import stable_oracle_bindings_fingerprint

    owner = ModuleType("factoryline.example")
    owner.methods = {"get"}
    before = stable_oracle_bindings_fingerprint((), (owner,))
    owner.methods.add("post")
    assert stable_oracle_bindings_fingerprint((), (owner,)) != before


def test_context_wrapped_parser_bypasses_disk(monkeypatch):
    import ast
    import functools

    from factoryline.context_protocol_audit import disk_runtime_clean

    orig = ast.parse

    @functools.wraps(orig)
    def substitute(*args, **kwargs):
        return orig(*args, **kwargs)

    mem = {}
    assert disk_runtime_clean(mem, mem)
    monkeypatch.setattr(ast, "parse", substitute)
    assert not disk_runtime_clean(mem, mem)


def test_context_ephemeral_keys_never_age_into_disk(tmp_path, monkeypatch):
    from factoryline import context_protocol_audit as cache

    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path))
    cache.project_context_cache_clear()
    key = cache.mark_ephemeral_key("patched")
    for index in range(300):
        cache.mark_ephemeral_key(str(index))
    assert not cache.write_disk_cache("oracle", key, {"edges": []})


def test_oracle_capture_reuse_binds_checkout_and_rebases_paths(tmp_path, monkeypatch):
    from collections import OrderedDict
    from factoryline import review_audits as audit
    from factoryline.worker_budget import _SCAN_STATS

    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(audit, "_ORACLE_CONTEXT_CACHE", OrderedDict())
    monkeypatch.setattr(audit, "_ORACLE_CONTEXT_CACHE_BYTES", 0)

    def project(name, identity, source, config=None):
        root = tmp_path / name
        root.mkdir()
        path = root / "a.py"
        path.write_text(source, encoding="utf-8")
        token = _SCAN_STATS.set({"workspace": identity})
        before = audit._oracle_context_cache_info()["hits"]
        try:
            contexts, _, edges, _ = audit._project_oracle_context(
                root, [path], collection_identity=config
            )
        finally:
            _SCAN_STATS.reset(token)
        assert set(contexts) == {path}
        return audit._oracle_context_cache_info()["hits"] - before, edges

    code = "def value(x): return x + 1"
    cold, edges = project("capture-a", "True:one", code)
    assert cold == 0
    assert project("capture-b", "True:one", code) == (1, edges)
    assert project("capture-c", "True:one", code + "0")[0] == 0
    assert project("capture-d", "True:two", code)[0] == 0
    assert project("capture-e", "False:one", code)[0] == 0
    assert (
        project("capture-f", "True:one", code, {"python_files": ["unit*.py"]})[0] == 0
    )


def test_capture_disk_reuse_across_processes(tmp_path):
    env = _cache_probe_env(tmp_path)
    code = """
import json, sys
from pathlib import Path
from factoryline import review_audits as audit
from factoryline.worker_budget import _SCAN_STATS
from factoryline.context_protocol_audit import project_context_cache_stats
root = Path(sys.argv[1])
_SCAN_STATS.set({"workspace": "True:workspace"})
contexts, _, edges, _ = audit._project_oracle_context(root, [root/'test_a.py',root/'b.py'])
assert set(contexts) == {root/'test_a.py', root/'b.py'}
print(json.dumps([audit._oracle_context_cache_info()["hits"], edges, project_context_cache_stats()]))
"""
    results = []
    for name in ("stage-first", "stage-second"):
        root = tmp_path / name
        root.mkdir()
        (root / "test_a.py").write_text(
            "from b import assert_value\ndef test_value(): assert_value(42)\n",
            encoding="utf-8",
        )
        (root / "b.py").write_text(
            "def assert_value(value): assert value == 42\n", encoding="utf-8"
        )
        raw = subprocess.check_output(
            [sys.executable, "-c", code, str(root)], cwd=root, env=env, timeout=25
        )
        results.append(json.loads(raw))
    assert results[0][0] == 0
    assert results[0][2]["disk_stores"] == 1, results
    assert results[1][2]["disk_hits"] == 1, results
    assert results[1][:2] == [1, results[0][1]]
    assert results[0][1]
    assert not any(
        b"stage-first" in p.read_bytes()
        for p in (tmp_path / "cache").rglob("cf-oracle-*.json")
    )


def test_capture_rejects_unlisted_or_nested_absolute_paths(tmp_path):
    from factoryline import context_protocol_audit as cache, review_audits as audit

    root = tmp_path / "capture-folder"
    files = [root / "a.py"]
    for path in [files[0], Path("../a.py"), Path("b.py")]:
        assert audit._restore_capture(({path: {}}, []), root, files) is None
    assert (
        cache.write_oracle_disk_document(
            "key", {}, [{"source": str(files[0])}], None, None, {}, {}, root
        )
        is None
    )
