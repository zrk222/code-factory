import copy
import hashlib
import json

import pytest

from factoryline import primitive_observation_binding as binding
from factoryline import review_audits


@pytest.fixture
def scan(tmp_path):
    (tmp_path / "app.py").write_text(
        "import sqlite3\nvalue = 1\n",
        encoding="utf-8",
    )
    (tmp_path / "factory.database.json").write_text(
        json.dumps(
            {"schema": "factory.database-context-config.v1", "dialect": "sqlite"}
        ),
        encoding="utf-8",
    )
    report = review_audits.security_scan(
        tmp_path,
        cache_enabled=False,
        defect_policy="source-role-v3",
        security_only=True,
    )
    captured = dict(report._captured_sources)
    assert (
        captured["factory.database.json"]
        == (tmp_path / "factory.database.json").read_bytes()
    )
    return copy.deepcopy(dict(report)), captured


def test_database_configuration_is_bound_and_regenerated(scan):
    core, captured = scan
    assert core["database_context"]["status"] == "COMPLETE"
    assert core["database_context"]["gaps"] == []
    policy = core["defect_policy_decision"]
    assert policy["state"] == "NO_SUPPORTED_DEFECTS_REVIEW_REQUIRED"
    assert policy["admission"]["source_sha256"]
    assert policy["admission"]["evidence_sha256"]
    assert policy["clean"] is False
    assert policy["release_approved"] is False
    rows = core["oracle_context"]["configuration_sources"]
    row = next(row for row in rows if row["path"] == "factory.database.json")
    assert row in core["database_context"]["configuration_sources"]
    assert (
        binding._trusted_core_complete_sources(core, captured, review_audits)[0]
        == captured
    )
    regenerated, source_hash, native = binding._trusted_core_regenerated_tiers(
        core, captured
    )
    assert regenerated is not None
    assert source_hash is not None
    assert native is not None
    decision = binding.security_defect_policy_decision(core, captured)
    assert decision["state"] == "NO_SUPPORTED_DEFECTS_REVIEW_REQUIRED"
    assert decision["source_sha256"] and decision["evidence_sha256"]
    assert decision["clean"] is False
    assert decision["release_approved"] is False


@pytest.mark.parametrize(
    "fault",
    [
        "wrong_name",
        "outside",
        "wrong_hash",
        "tamper",
        "wrong_size",
        "identity",
        "malformed",
        "duplicate",
    ],
)
def test_database_configuration_rejects_invalid_binding(scan, fault):
    core, captured = scan
    oracle = core["oracle_context"]["configuration_sources"]
    row = next(row for row in oracle if row["path"] == "factory.database.json")
    database_row = next(
        row
        for row in core["database_context"]["configuration_sources"]
        if row["path"] == "factory.database.json"
    )
    if fault in {"wrong_name", "outside"}:
        row["path"] = (
            "other.database.json"
            if fault == "wrong_name"
            else "../factory.database.json"
        )
        database_row["path"] = row["path"]
    elif fault == "wrong_hash":
        row["sha256"] = database_row["sha256"] = "0" * 64
    elif fault == "tamper":
        captured["factory.database.json"] += b" "
    elif fault == "wrong_size":
        row["bytes"] = database_row["bytes"] = 1
    elif fault == "identity":
        database_row["sha256"] = "0" * 64
    elif fault == "malformed":
        raw = b'{"schema":"factory.database-context-config.v1","dialect":"sqlite","dialect":"sqlite"}'
        captured["factory.database.json"] = raw
        row["sha256"] = database_row["sha256"] = hashlib.sha256(raw).hexdigest()
        row["bytes"] = database_row["bytes"] = len(raw)
    else:
        oracle.append(copy.deepcopy(row))
    assert binding._trusted_core_complete_sources(core, captured, review_audits) is None


def test_database_filename_is_not_an_application_configuration():
    row = {"path": "factory.database.json", "sha256": "a" * 64}
    assert binding._trusted_core_source_binding(row, configuration=True) is None
    assert binding._trusted_core_source_binding(
        row, configuration=True, database_configuration=True
    ) == (row["path"], row["sha256"])


def test_database_configuration_change_before_retention_is_rejected(
    tmp_path, monkeypatch
):
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    config = tmp_path / "factory.database.json"
    config.write_text(
        json.dumps(
            {"schema": "factory.database-context-config.v1", "dialect": "sqlite"}
        ),
        encoding="utf-8",
    )
    original = review_audits._verify_security_bindings

    def change_before_capture(workspace, rows, *, captured_out=None):
        if captured_out is not None and any(
            row.get("path") == "factory.database.json" for row in rows
        ):
            config.write_text("{}", encoding="utf-8")
        return original(workspace, rows, captured_out=captured_out)

    monkeypatch.setattr(
        review_audits, "_verify_security_bindings", change_before_capture
    )
    with pytest.raises(review_audits.ReviewAuditError, match="changed"):
        review_audits.security_scan(
            tmp_path,
            cache_enabled=False,
            defect_policy="source-role-v3",
            security_only=True,
        )


def _database_git(root, *args):
    from factoryline.repo_coordination import run_workspace_git

    return (
        run_workspace_git(
            root,
            "-c",
            "user.name=Tester",
            "-c",
            "user.email=test@example.invalid",
            *args,
        )
        .decode()
        .strip()
    )


@pytest.fixture
def staged_store(tmp_path):
    from types import SimpleNamespace

    _database_git(tmp_path, "init", "-q")
    _database_git(tmp_path, "config", "core.autocrlf", "false")
    config = json.dumps(
        dict(
            schema="factory.database-context-config.v1",
            dialect="sqlite",
            migration_order=["migration/schema.sql"],
        )
    ).encode()
    schema = b"CREATE TABLE items(id INTEGER PRIMARY KEY);"
    files = {"factory.database.json": config, "migration/schema.sql": schema}
    for name, data in files.items():
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
    (tmp_path / "unrelated.sql").write_bytes(b"invalid SQL")
    _database_git(tmp_path, "add", ".")
    _database_git(tmp_path, "commit", "-qm", "base")
    (tmp_path / "app.py").write_bytes(
        b"import sqlite3\ndb = sqlite3.connect('store.db')\ndb.execute('SELECT id FROM items')\n"
    )
    _database_git(tmp_path, "add", "app.py")
    return SimpleNamespace(
        root=tmp_path,
        worker_config=None,
        check_deps=False,
        no_fast_checks=False,
        sarif=False,
        max_files=None,
    ), files


@pytest.mark.parametrize("committed", [False, True])
def test_database_staged_support_is_exact_git_context(staged_store, committed):
    from factoryline import cli_first_lap, cli_scan_delta

    args, files = staged_store
    root = args.root
    if committed:
        base = _database_git(root, "rev-parse", "HEAD")
        _database_git(root, "commit", "-qm", "change")
        args.commit_range = (base, _database_git(root, "rev-parse", "HEAD"))
    for name in files:
        (root / name).write_bytes(b"untrusted")
    if committed:
        _database_git(root, "add", ".")
    result = cli_first_lap._scan_staged(args)
    scope = result["commit_scope" if committed else "staged_scope"]
    assert [r["path"] for r in scope["captured"]] == ["app.py"]
    assert result["file_policy"]["counts"] == {"python_lane": 1}
    assert result["supporting_inputs"] == {
        n: hashlib.sha256(raw).hexdigest() for n, raw in files.items()
    }
    db = result["static_security"]["database_context"]
    assert db["dialect"] == "sqlite" and db["gaps"] == []
    assert {s["path"]: s["sha256"] for s in db["configuration_sources"]} == result[
        "supporting_inputs"
    ]
    cli_first_lap._check_digest(result, "run_receipt_sha256")
    if not committed:
        import time

        snapshot = {"head": result["supporting_head"]}

        def check():
            cli_scan_delta._verify_support(
                root,
                time.monotonic() + 15,
                snapshot,
                result,
                cli_first_lap._watch_verify_blobs,
            )

        check()
        snapshot["head"] = "0" * 40
        with pytest.raises(ValueError, match="HEAD changed"):
            check()
        snapshot["head"] = result["supporting_head"]
        _database_git(root, "add", "migration/schema.sql")
        with pytest.raises(ValueError, match="blob bytes changed"):
            check()
        assert result["supporting_head"] == _database_git(root, "rev-parse", "HEAD")
    assert result["static_security"]["state"] == "CLEAN"


@pytest.mark.parametrize(
    "name",
    [
        "-x.sql",
        "../x.sql",
        ":x.sql",
        "C:/x.sql",
        ".git/x.sql",
        "a\\b.sql",
        "x.py",
        "*.sql",
        "NUL.sql",
        "x//y.sql",
    ],
)
def test_database_staged_rejects_unsafe_paths(name):
    from factoryline.cli_scan_delta import _db_stage_paths

    with pytest.raises(ValueError):
        _db_stage_paths([name])


def test_database_staged_requires_regular_index_blob(staged_store, tmp_path):
    from factoryline import cli_ops
    from factoryline.cli_scan_delta import staged_database_scope

    args, files = staged_store
    target = tmp_path / "snapshot"
    target.mkdir()
    (target / "app.py").write_bytes(b"")
    migration = "migration/schema.sql"
    oid = _database_git(args.root, "rev-parse", ":" + migration)
    _database_git(args.root, "update-index", "--cacheinfo", f"120000,{oid},{migration}")
    with pytest.raises(ValueError, match="regular Git"):
        staged_database_scope(args.root, None, target, [{"path": "app.py"}], cli_ops)


def test_database_dependencies_refuse_changed_index(staged_store):
    from factoryline import cli_scan_delta
    from factoryline.repo_coordination import _INDEX_DIFF, run_workspace_git

    args, files = staged_store
    root = args.root
    raw = run_workspace_git(root, *_INDEX_DIFF)
    head = _database_git(root, "rev-parse", "HEAD")
    result = dict(supporting_head=head, supporting_inputs=files, staged_scope={})
    cli_scan_delta.verify_database_snapshot(root, result, _INDEX_DIFF, raw)
    (root / "migration/schema.sql").write_bytes(b"DROP TABLE items;")
    _database_git(root, "add", "migration/schema.sql")
    with pytest.raises(ValueError, match="snapshot changed"):
        cli_scan_delta.verify_database_snapshot(root, result, _INDEX_DIFF, raw)


def test_database_staged_budget_and_missing_migration(staged_store):
    from factoryline import cli_ops
    from factoryline.cli_scan_delta import (
        _db_stage_rows,
        staged_database_scope,
    )

    args, _ = staged_store
    target = args.root / "snapshot"
    target.mkdir()
    (target / "app.py").write_bytes(b"")
    rows = _db_stage_rows(args.root, None, ["migration/schema.sql"])
    with pytest.raises(ValueError, match="budget"):
        cli_ops._db_stage_copy(args.root, target, rows, 1)
    _database_git(args.root, "rm", "--cached", "migration/schema.sql")
    with pytest.raises(ValueError, match="Missing Git"):
        staged_database_scope(args.root, None, target, [{"path": "app.py"}], cli_ops)


def test_staged_database_reuse_detects_new_config_and_bounds_wait(staged_store):
    from time import monotonic
    from factoryline import cli_scan_delta as delta

    args, _ = staged_store
    snapshot = {"paths": ["app.py"]}
    old = {"staged_scope": {"kind": "git_index"}}
    with pytest.raises(ValueError, match="configuration changed"):
        delta._verify_support(args.root, monotonic() + 10, snapshot, old, None)
    with pytest.raises(ValueError):
        delta._verify_support(args.root, monotonic() - 1, snapshot, old, None)
