import factoryline.credential_role_constructor_provider as scan_snapshot_provider
import factoryline.audit_action_refs as scan_pool
from factoryline import tree_index
from types import SimpleNamespace as _Namespace_refactor
from factoryline import context_efficiency as _context_refactor
from factoryline import review_audits as _audit_refactor
import ast
import io
import json
import multiprocessing
import sys
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from factoryline.cli import main
from factoryline import runtime_audit_stateful as ras
from factoryline.context_efficiency import (
    MAX_SOURCE_BYTES,
    REQUEST_SCHEMA,
    SELECTION_SCHEMA,
    ContextEfficiencyError,
    build_context_packet,
    build_context_shard_candidate,
    build_selected_context_packet,
    context_efficiency_status,
    _module_has_dynamic_capability_access,
    review_context_shard_candidate,
    validate_context_shard_candidate,
    verify_context_packet,
)
from factoryline.graph_ops import graph_ops_snapshot
from factoryline.mission_control_status import mission_control_status
from factoryline.review_audits import security_scan


def _request(paths=("README.md",), **overrides):
    value = {
        "schema": REQUEST_SCHEMA,
        "mission_id": "speed-slice",
        "contract_digest": "a" * 64,
        "changed_paths": list(paths),
        "sources": [
            {"path": path, "role": "intent", "priority": 100 - index}
            for index, path in enumerate(paths)
        ],
        "max_tokens": 256,
        "per_file_tokens": 64,
    }
    value.update(overrides)
    return value


@pytest.mark.parametrize(
    "source, expected",
    [
        ("from sys import modules as loaded\nloaded['unittest.mock']", True),
        ("from sys import *", True),
        ("from importlib import import_module as load\nload('unittest.mock')", True),
        ("from builtins import __import__ as load\nload('unittest.mock')", True),
        ("from sys import version as release", False),
    ],
    ids=[
        "sys-modules-alias",
        "sys-star-import",
        "importlib-import-module-alias",
        "builtins-import-alias",
        "unrelated-sys-import",
    ],
)
def test_dynamic_capability_guard_covers_module_reacquisition_aliases(source, expected):
    nodes = tuple(ast.walk(ast.parse(source)))
    assert _module_has_dynamic_capability_access(nodes) is expected


@pytest.mark.parametrize(
    "source",
    [
        "from sys import modules as loaded\n"
        "async def compute():\n    return 3\n"
        "def fail():\n    raise RuntimeError()\n"
        "loaded[__name__].compute = fail\n"
        "def test_behavior():\n    compute()\n",
        "from sys import modules as loaded\n"
        "def perform():\n    pass\n"
        "def fail():\n    raise RuntimeError()\n"
        "loaded[__name__].perform = fail\n"
        "def test_behavior():\n    perform()\n",
    ],
    ids=["registry-mutated-coroutine", "registry-mutated-pass-stub"],
)
def test_registry_mutated_completion_helpers_remain_unknown(tmp_path, source):
    (tmp_path / "test_registry_completion.py").write_text(source, encoding="utf-8")
    report = security_scan(tmp_path, cache_enabled=False)
    assert "QUALITY_HOLLOW_TEST" not in report["finding_counts"]
    assert report["finding_counts"].get("QUALITY_UNKNOWN_TEST_ORACLE") == 1


def _shard_fixture(tmp_path, source="stable rule: keep API local\n"):
    source_path = tmp_path / "README.md"
    source_path.write_text(source, encoding="utf-8")
    packet = build_context_packet(tmp_path, _request())
    packet_path = tmp_path / packet["cache"]["path"]
    start = source.index("stable")
    end = len(source.rstrip("\n"))
    locator = {"path": "README.md", "start_byte": start, "end_byte": end}
    candidate = build_context_shard_candidate(
        tmp_path,
        packet_path,
        "rule",
        [{"key": "network", "value": "local", "locators": [locator]}],
        {
            "correction": [locator],
            "failure": [locator],
            "approval": [locator],
            "unresolved_action": [locator],
        },
        "2026-10-20T00:00:00Z",
        now=datetime(2026, 10, 13, tzinfo=timezone.utc),
    )
    return source_path, packet_path, locator, candidate


def test_context_shard_preserves_provenance_and_requires_explicit_review(tmp_path):
    _, _, _, candidate = _shard_fixture(tmp_path)
    candidate_file = tmp_path / candidate["artifact_path"]
    persisted_candidate = candidate_file.read_bytes()
    verified = validate_context_shard_candidate(
        tmp_path, candidate, now=datetime(2026, 10, 13, tzinfo=timezone.utc)
    )
    assert verified["valid"] is True
    assert candidate["state"] == "CANDIDATE"
    assert candidate["review_status"] == "UNREVIEWED"
    assert candidate["retention_inventory_status"] == "CALLER_DECLARED"
    assert set(candidate["retained_records"]) == {
        "correction",
        "failure",
        "approval",
        "unresolved_action",
    }
    assert all(
        len(candidate["retained_records"][name]) == 1
        for name in candidate["retained_records"]
    )
    assert candidate["claims"][0]["locators"][0]["raw_source_sha256"]
    assert candidate["claims"][0]["locators"][0]["span_sha256"]

    review = review_context_shard_candidate(
        tmp_path,
        candidate,
        "accept",
        "reviewer-handle",
        "explicit caller review basis",
        now=datetime(2026, 10, 13, tzinfo=timezone.utc),
    )
    assert review["state"] == "CALLER_REVIEWED_ACCEPTED"
    assert review["reviewer_identity_authenticated"] is False
    assert review["activation"] == "NONE"
    assert candidate_file.read_bytes() == persisted_candidate
    assert (
        validate_context_shard_candidate(
            tmp_path,
            candidate,
            accepted_shards=[{"candidate": candidate, "review": review}],
            now=datetime(2026, 10, 13, tzinfo=timezone.utc),
        )["valid"]
        is True
    )


def test_context_shard_becomes_stale_after_source_changes(tmp_path):
    source_path, _, _, candidate = _shard_fixture(tmp_path)
    source_path.write_text("stable rule: changed\n", encoding="utf-8")
    result = validate_context_shard_candidate(
        tmp_path, candidate, now=datetime(2026, 10, 13, tzinfo=timezone.utc)
    )
    assert result["state"] == "STALE"
    assert result["valid"] is False


def test_context_shard_expiry_is_reported_without_acceptance(tmp_path):
    _, _, _, candidate = _shard_fixture(tmp_path)
    result = validate_context_shard_candidate(
        tmp_path, candidate, now=datetime(2026, 10, 20, tzinfo=timezone.utc)
    )
    assert result["state"] == "EXPIRED"
    with pytest.raises(ContextEfficiencyError, match="E_SHARD_NOT_REVIEWABLE"):
        review_context_shard_candidate(
            tmp_path,
            candidate,
            "accept",
            "reviewer",
            "basis",
            now=datetime(2026, 10, 20, tzinfo=timezone.utc),
        )


def test_context_shard_refuses_truncated_and_unlocatable_sources(tmp_path):
    (tmp_path / "README.md").write_text("stable " + ("long " * 1000), encoding="utf-8")
    packet = build_context_packet(tmp_path, _request())
    assert packet["sources"][0]["inclusion"] != "full"
    with pytest.raises(ContextEfficiencyError, match="E_SHARD_LOCATOR"):
        build_context_shard_candidate(
            tmp_path,
            tmp_path / packet["cache"]["path"],
            "fact",
            [
                {
                    "key": "k",
                    "value": "v",
                    "locators": [{"path": "README.md", "start_byte": 0, "end_byte": 6}],
                }
            ],
            {
                name: []
                for name in ("correction", "failure", "approval", "unresolved_action")
            },
            "2026-10-20T00:00:00Z",
            now=datetime(2026, 10, 13, tzinfo=timezone.utc),
        )


def test_context_shard_reports_only_deterministic_accepted_conflicts(tmp_path):
    _, packet_path, locator, candidate = _shard_fixture(tmp_path)
    empty_inventory = {
        name: [] for name in ("correction", "failure", "approval", "unresolved_action")
    }
    other = build_context_shard_candidate(
        tmp_path,
        packet_path,
        "rule",
        [{"key": "network", "value": "remote", "locators": [locator]}],
        empty_inventory,
        "2026-10-20T00:00:00Z",
        now=datetime(2026, 10, 13, tzinfo=timezone.utc),
    )
    review = review_context_shard_candidate(
        tmp_path,
        other,
        "accept",
        "reviewer",
        "explicit review",
        now=datetime(2026, 10, 13, tzinfo=timezone.utc),
    )
    result = validate_context_shard_candidate(
        tmp_path,
        candidate,
        accepted_shards=[{"candidate": other, "review": review}],
        now=datetime(2026, 10, 13, tzinfo=timezone.utc),
    )
    assert result["state"] == "CONTRADICTED"
    assert result["contradiction"]["basis"].startswith("same type and normalized key")


def test_context_shard_blocks_incomplete_accepted_set_over_limit(tmp_path):
    _, _, _, candidate = _shard_fixture(tmp_path)
    result = validate_context_shard_candidate(
        tmp_path,
        candidate,
        accepted_shards=[{}] * 257,
        now=datetime(2026, 10, 13, tzinfo=timezone.utc),
    )
    assert result["state"] == "BLOCKED"
    assert result["valid"] is False


def test_packet_is_bounded_and_verifiable(tmp_path):
    (tmp_path / "README.md").write_text(
        "intent\n" + ("detail " * 1000), encoding="utf-8"
    )
    packet = build_context_packet(tmp_path, _request())
    assert packet["budget"]["decision"] == "TRUNCATED"
    assert (
        packet["budget"]["token_quality"]
        == "estimated_from_utf8_bytes_not_provider_usage"
    )
    assert packet["budget"]["selected_bytes"] <= packet["budget"]["max_bytes"]
    result = verify_context_packet(tmp_path, tmp_path / packet["cache"]["path"])
    assert result["valid"] is True


def test_resealed_forged_excerpt_is_blocked_and_not_reused(tmp_path):
    from factoryline.context_efficiency import _packet_digest

    (tmp_path / "README.md").write_text("approved source", encoding="utf-8")
    first = build_context_packet(tmp_path, _request())
    path = tmp_path / first["cache"]["path"]
    forged = json.loads(path.read_text(encoding="utf-8"))
    forged["sources"][0]["excerpt"] = "forged but rehashed"
    forged["packet_sha256"] = _packet_digest(forged)
    path.write_text(json.dumps(forged), encoding="utf-8")

    verified = verify_context_packet(tmp_path, path)
    assert verified["state"] == "BLOCKED"
    assert verified["code"] == "E_EXCERPT_MISMATCH"
    rebuilt = build_context_packet(tmp_path, _request())
    assert rebuilt["cache"]["hit"] is False
    assert rebuilt["sources"][0]["excerpt"] == "approved source"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("selected_bytes", 0),
        ("estimated_tokens", 999999),
        ("estimated_tokens", True),
        ("decision", "TRUNCATED"),
    ],
)
def test_resealed_packet_budget_is_blocked_and_not_reused(
    tmp_path, monkeypatch, field, value
):
    from factoryline.context_efficiency import _packet_digest

    (tmp_path / "README.md").write_bytes(b"safe")
    packet = build_context_packet(tmp_path, _request())
    path = tmp_path / packet["cache"]["path"]
    budget = packet["budget"].copy()
    packet["budget"][field] = value
    packet["packet_sha256"] = _packet_digest(packet)
    path.write_text(json.dumps(packet), encoding="utf-8")

    def unexpected_source_read(path):
        pytest.fail(f"Status unexpectedly read source: {path}")

    with monkeypatch.context() as context:
        context.setattr(_context_refactor, "_stable_file", unexpected_source_read)
        status = context_efficiency_status(tmp_path)
        assert status["state"] == "BLOCKED"
        assert status["invalid_count"] == 1
        assert status["estimated_tokens"] == 0

    verified = verify_context_packet(tmp_path, path)
    assert verified["state"] == "BLOCKED"
    assert verified["code"] == "E_BUDGET"
    rebuilt = build_context_packet(tmp_path, _request())
    assert rebuilt["cache"]["hit"] is False
    assert rebuilt["budget"] == budget


@pytest.mark.parametrize("operation", ["build", "verify", "reuse"])
def test_packet_detects_change_to_earlier_source_during_batch(
    tmp_path, monkeypatch, operation
):
    first = tmp_path / "first.md"
    second = tmp_path / "second.md"
    first.write_bytes(b"first")
    second.write_bytes(b"second")
    request = _request(paths=(first.name, second.name))
    if operation != "build":
        packet = build_context_packet(tmp_path, request)
        path = tmp_path / packet["cache"]["path"]

    stable_file = _context_refactor._stable_file

    def change_first_during_second_read(source):
        if source == second:
            first.write_bytes(b"first changed")
        return stable_file(source)

    monkeypatch.setattr(
        _context_refactor, "_stable_file", change_first_during_second_read
    )
    if operation == "verify":
        result = verify_context_packet(tmp_path, path)
        assert result["state"] == "BLOCKED"
        assert result["code"] == "E_SOURCE_DRIFT"
    else:
        out = tmp_path / "packet.json"
        with pytest.raises(ContextEfficiencyError, match="E_SOURCE_DRIFT"):
            build_context_packet(tmp_path, request, out)
        assert not out.exists()


def test_python_ast_input_limit_is_explicit(tmp_path):
    from factoryline.context_efficiency import MAX_AST_SOURCE_BYTES

    (tmp_path / "large.py").write_text(
        "# bounded source\n" + ("# data\n" * (MAX_AST_SOURCE_BYTES // 7)),
        encoding="utf-8",
    )
    packet = build_selected_context_packet(
        tmp_path,
        _selection_manifest(
            candidates=[{"path": "large.py", "role": "implementation"}],
            changed_paths=["large.py"],
            required_paths=[],
            max_sources=1,
            required_evidence_roles=[],
        ),
    )
    assert packet["selection"]["candidates"][0]["structure"]["status"] == "PARSE_LIMIT"


def test_secret_file_is_digest_only(tmp_path):
    (tmp_path / "api-token.txt").write_text("not for context", encoding="utf-8")
    packet = build_context_packet(tmp_path, _request(paths=("api-token.txt",)))
    assert packet["sources"][0]["inclusion"] == "digest_only"
    assert "excerpt" not in packet["sources"][0]


@pytest.mark.parametrize(
    ("name", "content"),
    [
        (".env.local", b"ordinary-looking config"),
        ("id_ed25519", b"synthetic private material"),
        ("config.txt", b"GOOGLE_API_KEY=AIza" + b"A" * 32),
    ],
)
def test_common_credential_paths_and_shapes_are_digest_only(name, content):
    from factoryline.context_efficiency import _SECRET_BYTES, _SECRET_NAME, _selection

    sensitive = bool(_SECRET_NAME.search(name)) or any(
        pattern.search(content) for pattern in _SECRET_BYTES
    )
    excerpt, inclusion, _, _ = _selection(content, 64, 1024, sensitive_name=sensitive)
    assert inclusion == "digest_only"
    assert excerpt is None


def test_stripe_live_secret_stays_out_of_context_packet(tmp_path):
    synthetic_secret = "rk_" + "live_" + "A" * 24
    (tmp_path / "settings.py").write_text(
        f"payment_provider = {synthetic_secret!r}\n", encoding="utf-8"
    )
    packet = build_context_packet(tmp_path, _request(paths=("settings.py",)))
    assert packet["sources"][0]["inclusion"] == "digest_only"
    assert "excerpt" not in packet["sources"][0]
    assert synthetic_secret not in json.dumps(packet)


def test_secret_material_in_request_is_rejected(tmp_path):
    (tmp_path / "README.md").write_text("safe", encoding="utf-8")
    with pytest.raises(ContextEfficiencyError, match="E_SECRET_MATERIAL"):
        build_context_packet(tmp_path, _request(token="do-not-accept"))


@pytest.mark.parametrize(
    "field,value",
    [
        ("max_tokens", 255),
        ("max_tokens", 12001),
        ("per_file_tokens", 31),
        ("per_file_tokens", 2001),
    ],
)
def test_budget_bounds_are_fail_closed(tmp_path, field, value):
    (tmp_path / "README.md").write_text("safe", encoding="utf-8")
    with pytest.raises(ContextEfficiencyError, match="E_FIELD"):
        build_context_packet(tmp_path, _request(**{field: value}))


def test_traversal_and_symlink_are_rejected(tmp_path):
    (tmp_path / "README.md").write_text("safe", encoding="utf-8")
    with pytest.raises(ContextEfficiencyError, match="E_PATH_BOUNDARY"):
        build_context_packet(tmp_path, _request(paths=("../README.md",)))
    link = tmp_path / "link.md"
    try:
        link.symlink_to(tmp_path / "README.md")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ContextEfficiencyError, match="E_PATH_LINK"):
        build_context_packet(tmp_path, _request(paths=("link.md",)))


def test_second_build_reuses_exact_cache(tmp_path):
    (tmp_path / "README.md").write_text("stable", encoding="utf-8")
    first = build_context_packet(tmp_path, _request())
    second = build_context_packet(tmp_path, _request())
    assert first["cache"]["key"] == second["cache"]["key"]
    assert first["packet_sha256"] != second["packet_sha256"]
    cached_path = tmp_path / first["cache"]["path"]
    assert json.loads(cached_path.read_text(encoding="utf-8")) == first
    assert second["cache"]["hit"] is True
    assert second["packet_sha256"] != first["packet_sha256"]
    assert second["packet_sha256"] == _context_refactor._packet_digest(second)
    assert (
        verify_context_packet(tmp_path, tmp_path / first["cache"]["path"])["valid"]
        is True
    )
    assert context_efficiency_status(tmp_path)["cache_hits"] == 1


def test_hit_output_is_valid_and_cache_file_stays_immutable(tmp_path):
    (tmp_path / "README.md").write_text("stable", encoding="utf-8")
    first = build_context_packet(tmp_path, _request())
    cache_path = tmp_path / first["cache"]["path"]
    original = cache_path.read_bytes()
    out = tmp_path / "hit.json"
    hit = build_context_packet(tmp_path, _request(), out=out)
    assert cache_path.read_bytes() == original
    assert json.loads(out.read_text(encoding="utf-8")) == hit
    assert hit["packet_sha256"] == _context_refactor._packet_digest(hit)
    assert verify_context_packet(tmp_path, out)["valid"] is True


def test_public_root_reparse_path_fails_before_resolution(tmp_path, monkeypatch):
    from factoryline.context_efficiency import ContextEfficiencyError
    from types import SimpleNamespace
    import stat

    (tmp_path / "README.md").write_text("stable", encoding="utf-8")
    linked_root = tmp_path.parent / (tmp_path.name + "-root-link")
    try:
        linked_root.symlink_to(tmp_path, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("directory symlinks unavailable")
    with pytest.raises(ContextEfficiencyError, match="E_PATH_LINK"):
        build_context_packet(linked_root, _request())
    with pytest.raises(ContextEfficiencyError, match="E_PATH_LINK"):
        context_efficiency_status(linked_root)

    plain_root = tmp_path / "plain-root"
    plain_root.mkdir()
    real_lstat = Path.lstat

    def fake_reparse_lstat(path):
        if path == plain_root:
            return SimpleNamespace(
                st_mode=stat.S_IFDIR,
                st_file_attributes=0x400,
            )
        return real_lstat(path)

    monkeypatch.setattr(Path, "lstat", fake_reparse_lstat)
    with pytest.raises(ContextEfficiencyError, match="E_PATH_LINK"):
        build_context_packet(plain_root, _request())
    with pytest.raises(ContextEfficiencyError, match="E_PATH_LINK"):
        context_efficiency_status(plain_root)


def test_failed_cache_counter_write_reports_unknown(tmp_path, monkeypatch):
    import factoryline.context_efficiency as module

    (tmp_path / "README.md").write_text("stable", encoding="utf-8")
    first = build_context_packet(tmp_path, _request())
    monkeypatch.setattr(module, "_record_cache_hit", lambda *_: False)
    out = tmp_path / "unrecorded-hit.json"
    hit = build_context_packet(tmp_path, _request(), out=out)
    assert hit["cache"]["usage_count"] is None
    assert verify_context_packet(tmp_path, out)["valid"] is True
    assert context_efficiency_status(tmp_path)["cache_hits"] is None
    assert (tmp_path / first["cache"]["path"]).is_file()


def test_failed_counter_and_marker_keep_status_as_lower_bound(tmp_path, monkeypatch):
    import factoryline.context_efficiency as module

    (tmp_path / "README.md").write_text("stable", encoding="utf-8")
    build_context_packet(tmp_path, _request())
    assert build_context_packet(tmp_path, _request())["cache"]["usage_count"] == 1
    monkeypatch.setattr(module, "_record_cache_hit", lambda *_: False)
    monkeypatch.setattr(module, "_mark_cache_usage_unknown", lambda *_: None)
    hit = build_context_packet(tmp_path, _request())
    assert hit["cache"]["usage_count"] is None
    status = context_efficiency_status(tmp_path)
    assert status["cache_hits"] == 1
    assert status["cache_hits_semantics"] == "recorded_lower_bound"
    assert status["cache_usage_completeness"] == "UNKNOWN"


def test_cache_usage_row_cap_reports_unknown(tmp_path, monkeypatch):
    import factoryline.context_efficiency as module

    (tmp_path / "README.md").write_text("stable", encoding="utf-8")
    build_context_packet(tmp_path, _request())
    monkeypatch.setattr(module, "MAX_USAGE_ROWS", 0)
    hit = build_context_packet(tmp_path, _request())
    assert hit["cache"]["usage_count"] is None
    assert context_efficiency_status(tmp_path)["cache_hits"] is None


def test_cache_hit_counter_is_separate_and_bounded(tmp_path):
    from factoryline.context_efficiency import (
        MAX_USAGE_ROWS,
        _cache_hit_count,
        _record_cache_hit,
    )

    (tmp_path / "README.md").write_text("stable", encoding="utf-8")
    packet = build_context_packet(tmp_path, _request())
    cache_key = packet["cache"]["key"]
    _record_cache_hit(tmp_path, cache_key)
    _record_cache_hit(tmp_path, cache_key)
    assert context_efficiency_status(tmp_path)["cache_hits"] == 2
    import sqlite3

    with sqlite3.connect(tmp_path / ".factory/context-efficiency/usage.sqlite3") as db:
        if not {"cache_key", "hits"} <= {
            row[1] for row in db.execute("PRAGMA table_info(cache_usage)")
        }:
            raise AssertionError("Missing usage counters")
        for index in range(MAX_USAGE_ROWS - 2):
            db.execute(
                "INSERT INTO cache_usage(cache_key, hits) VALUES (?, 1)",
                (f"capacity-seed-{index}",),
            )
        if not {"cache_key", "hits"} <= {
            row[1] for row in db.execute("PRAGMA table_info(cache_usage)")
        }:
            raise AssertionError("Missing usage counters")
        assert (
            db.execute("SELECT COUNT(*) FROM cache_usage").fetchone()[0]
            == MAX_USAGE_ROWS - 1
        )
    assert _record_cache_hit(tmp_path, "capacity-last") is True
    assert _record_cache_hit(tmp_path, "capacity-overflow") is False
    assert _record_cache_hit(tmp_path, cache_key) is True
    assert _cache_hit_count(tmp_path, cache_key) == 3
    with sqlite3.connect(tmp_path / ".factory/context-efficiency/usage.sqlite3") as db:
        if not {"cache_key", "hits"} <= {
            row[1] for row in db.execute("PRAGMA table_info(cache_usage)")
        }:
            raise AssertionError("Missing usage counters")
        count = db.execute("SELECT COUNT(*) FROM cache_usage").fetchone()[0]
    assert count == MAX_USAGE_ROWS


def test_cache_hit_closes_sqlite_connections(tmp_path, monkeypatch):
    import sqlite3

    connect = sqlite3.connect
    connections = []

    def capture_connect(*args, **kwargs):
        connection = connect(*args, **kwargs)
        connections.append(connection)
        return connection

    monkeypatch.setattr(
        _context_refactor,
        "sqlite3",
        _Namespace_refactor(connect=capture_connect, Error=sqlite3.Error),
    )
    (tmp_path / "README.md").write_bytes(b"stable")
    build_context_packet(tmp_path, _request())
    hit = build_context_packet(tmp_path, _request())

    assert hit["cache"]["usage_count"] == 1
    assert len(connections) == 2
    for connection in connections:
        if type(connection) is not sqlite3.Connection:
            raise AssertionError("Expected a native SQLite connection")
        with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
            connection.execute("SELECT 1")


def test_cache_usage_symlink_is_ignored(tmp_path):
    from factoryline.context_efficiency import _cache_hit_count, _record_cache_hit

    outside = tmp_path.parent / (tmp_path.name + "-outside")
    outside.mkdir()
    cache_dir = tmp_path / ".factory/context-efficiency"
    cache_dir.parent.mkdir(parents=True)
    try:
        cache_dir.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("directory symlinks unavailable")
    _record_cache_hit(tmp_path, "a" * 64)
    assert _cache_hit_count(tmp_path, "a" * 64) is None
    assert list(outside.iterdir()) == []


def test_cache_usage_rejects_reparse_ancestor_and_invalid_counter(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace
    import stat
    import sqlite3

    from factoryline.context_efficiency import (
        _cache_hit_count,
        _has_reparse_ancestor,
    )

    candidate = tmp_path / "workspace"
    candidate.mkdir()
    real_lstat = Path.lstat

    def fake_lstat(path):
        if path == candidate:
            return SimpleNamespace(
                st_mode=stat.S_IFDIR,
                st_file_attributes=0x400,
            )
        return real_lstat(path)

    monkeypatch.setattr(Path, "lstat", fake_lstat)
    assert _has_reparse_ancestor(candidate) is True
    monkeypatch.setattr(Path, "lstat", real_lstat)

    cache_dir = candidate / ".factory/context-efficiency"
    cache_dir.mkdir(parents=True)
    database_path = cache_dir / "usage.sqlite3"
    with sqlite3.connect(database_path) as database:
        database.execute("CREATE TABLE cache_usage (cache_key TEXT, hits INTEGER)")
        database.execute("INSERT INTO cache_usage VALUES (?, ?)", ("a" * 64, -1))
    assert _cache_hit_count(candidate, "a" * 64) is None


def test_stale_contexts_invalidates_only_unverified_peers(tmp_path):
    from factoryline.proof_reuse import _context_digests, stale_contexts

    paths = [tmp_path / name for name in ("stable.py", "changed.py", "missing.py")]
    old = _context_digests(tmp_path, {path: {"binding": "old"} for path in paths})
    new = _context_digests(
        tmp_path, {paths[0]: {"binding": "old"}, paths[1]: {"binding": "new"}}
    )
    old["invalid.py"] = new["invalid.py"] = "invalid"
    peers = ["missing.py", "stable.py", "invalid.py", "changed.py"]
    assert stale_contexts(peers, old, new) == ["missing.py", "invalid.py", "changed.py"]
    assert stale_contexts(peers, None, new) == peers
    assert stale_contexts(peers, old, None) == peers


def test_source_drift_blocks_verification(tmp_path):
    (tmp_path / "README.md").write_text("before", encoding="utf-8")
    packet = build_context_packet(tmp_path, _request())
    (tmp_path / "README.md").write_text("after", encoding="utf-8")
    result = verify_context_packet(tmp_path, tmp_path / packet["cache"]["path"])
    assert result["state"] == "BLOCKED"
    assert result["code"] == "E_SOURCE_DRIFT"


def test_status_missing_ready_and_invalid(tmp_path):
    assert context_efficiency_status(tmp_path)["state"] == "MISSING"
    (tmp_path / "README.md").write_text("safe", encoding="utf-8")
    build_context_packet(tmp_path, _request())
    assert context_efficiency_status(tmp_path)["state"] == "READY"
    broken = tmp_path / ".factory" / "context-efficiency" / "broken.json"
    broken.write_text("{}", encoding="utf-8")
    status = context_efficiency_status(tmp_path)
    assert status["state"] == "BLOCKED"
    assert status["invalid_count"] == 1


def test_cli_pack_verify_and_status_are_read_only(tmp_path, capsys):
    (tmp_path / "README.md").write_text("safe", encoding="utf-8")
    manifest = tmp_path / "request.json"
    manifest.write_text(json.dumps(_request()), encoding="utf-8")
    assert (
        main(
            [
                "efficiency",
                "pack",
                "--manifest",
                str(manifest),
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    packet = json.loads(capsys.readouterr().out)
    packet_path = tmp_path / packet["cache"]["path"]
    assert (
        main(
            [
                "efficiency",
                "verify",
                str(packet_path),
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["valid"] is True
    assert main(["efficiency", "status", "--root", str(tmp_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "READY"


def test_cli_context_shard_build_validate_review_is_bounded_and_nonactivating(
    tmp_path, capsys
):
    (tmp_path / "README.md").write_text(
        "stable rule: keep API local\n", encoding="utf-8"
    )
    packet = build_context_packet(tmp_path, _request())
    packet_path = packet["cache"]["path"]
    locator = {"path": "README.md", "start_byte": 0, "end_byte": 27}
    manifest = tmp_path / "shard-request.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "factory.context-shard-request.v1",
                "packet_path": packet_path,
                "shard_type": "rule",
                "claims": [{"key": "network", "value": "local", "locators": [locator]}],
                "retained_records": {
                    name: [locator]
                    for name in (
                        "correction",
                        "failure",
                        "approval",
                        "unresolved_action",
                    )
                },
                "expires_at": (
                    datetime.now(timezone.utc) + timedelta(days=1)
                ).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "input-directory").mkdir()
    assert (
        main(
            [
                "efficiency",
                "shard-build",
                "--manifest",
                "input-directory",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 2
    )
    rejected_directory = json.loads(capsys.readouterr().out)
    assert rejected_directory["code"] == "E_PATH_INPUT"
    assert str(tmp_path) not in rejected_directory["message"]
    assert (
        main(
            [
                "efficiency",
                "shard-build",
                "--manifest",
                str(manifest),
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 2
    )
    rejected_manifest = json.loads(capsys.readouterr().out)
    assert rejected_manifest["code"] == "E_PATH_BOUNDARY"
    assert str(tmp_path) not in rejected_manifest["message"]
    assert (
        main(
            [
                "efficiency",
                "shard-build",
                "--manifest",
                "shard-request.json",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    candidate = json.loads(capsys.readouterr().out)
    assert candidate["state"] == "CANDIDATE"
    assert candidate["review_status"] == "UNREVIEWED"
    candidate_path = candidate["artifact_path"]
    accepted = tmp_path / "accepted.json"
    accepted.write_text("[]", encoding="utf-8")

    assert (
        main(
            [
                "efficiency",
                "shard-validate",
                candidate_path,
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["valid"] is True
    assert (
        main(
            [
                "efficiency",
                "shard-validate",
                candidate_path,
                "--accepted",
                "accepted.json",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["valid"] is True
    assert (
        main(
            [
                "efficiency",
                "shard-validate",
                candidate_path,
                "--accepted",
                str(accepted),
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 2
    )
    rejected_accepted = json.loads(capsys.readouterr().out)
    assert rejected_accepted["code"] == "E_PATH_BOUNDARY"
    assert str(tmp_path) not in rejected_accepted["message"]
    assert (
        main(
            [
                "efficiency",
                "shard-review",
                candidate_path,
                "--decision",
                "accept",
                "--reviewer-id",
                "operator",
                "--review-basis",
                "explicit local review",
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 0
    )
    review = json.loads(capsys.readouterr().out)
    assert review["reviewer_identity_authenticated"] is False
    assert review["activation"] == "NONE"

    assert (
        main(
            [
                "efficiency",
                "shard-validate",
                str(tmp_path / candidate_path),
                "--root",
                str(tmp_path),
                "--json",
            ]
        )
        == 2
    )
    error = json.loads(capsys.readouterr().out)
    assert error["code"] == "E_PATH_BOUNDARY"


def test_cli_context_shard_rejects_linked_workspace_root(tmp_path, capsys):
    linked_root = tmp_path.parent / f"{tmp_path.name}-linked"
    try:
        linked_root.symlink_to(tmp_path, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlink unavailable: {exc}")

    assert (
        main(
            [
                "efficiency",
                "shard-validate",
                "candidate.json",
                "--root",
                str(linked_root),
                "--json",
            ]
        )
        == 2
    )
    error = json.loads(capsys.readouterr().out)
    assert error["code"] == "E_PATH_LINK"
    assert str(linked_root) not in error["message"]


def test_mission_and_graph_surface_invalid_cache_as_review_only(tmp_path):
    directory = tmp_path / ".factory" / "context-efficiency"
    directory.mkdir(parents=True)
    (directory / "broken.json").write_text("{}", encoding="utf-8")
    mission = mission_control_status(tmp_path)
    assert mission["blockers"]["context_efficiency_blocked"] == 1
    assert (
        mission["human_control_plane"]["next_action"]
        == "repair_context_efficiency_packet"
    )
    assert all(value is False for value in mission["authority"].values())
    snapshot = graph_ops_snapshot(tmp_path)
    assert snapshot["facts"]["context_efficiency_blocked"] == 1
    assert snapshot["recommendation"]["action"] == "repair_context_efficiency_packet"
    assert "GRAPH_OPS_CONTEXT_EFFICIENCY_REVIEW_REQUIRED" in snapshot["markers"]


def _selection_manifest(**overrides):
    value = {
        "schema": SELECTION_SCHEMA,
        "task": "repair cli parser",
        "mission_id": "task-selection",
        "contract_digest": "b" * 64,
        "changed_paths": ["tests/test_cli.py"],
        "candidates": [
            {"path": "README.md", "role": "guide"},
            {"path": "factoryline/cli.py", "role": "cli"},
            {"path": "tests/test_cli.py", "role": "test"},
        ],
        "required_paths": ["factoryline/cli.py"],
        "required_evidence_roles": ["cli", "test"],
        "max_sources": 2,
        "max_tokens": 256,
        "per_file_tokens": 64,
    }
    value.update(overrides)
    return value


@pytest.mark.parametrize("change", ["unchanged", "added", "deleted", "configuration"])
def test_verify_database_context_checks_current_inventory(tmp_path, change):
    from factoryline.context_efficiency import verify_database_context

    schema = tmp_path / "schema.sql"
    schema.write_text("CREATE TABLE users (id INT);", encoding="utf-8")
    context = {
        "discovery": {
            "paths": ["schema.sql"],
            "configuration_present": False,
            "inventory_complete": True,
        }
    }
    if change == "added":
        (tmp_path / "added.sql").write_text(
            "CREATE TABLE roles (id INT);", encoding="utf-8"
        )
    elif change == "deleted":
        schema.unlink()
    elif change == "configuration":
        (tmp_path / "factory.database.json").write_text("{}", encoding="utf-8")
    if change == "unchanged":
        assert verify_database_context(tmp_path, context, ValueError) is None
    else:
        with pytest.raises(ValueError, match="inventory changed"):
            verify_database_context(tmp_path, context, ValueError)


def test_database_context_entities_flow_through_existing_selected_packet(tmp_path):
    schema = tmp_path / "schema.sql"
    schema.write_text("CREATE TABLE accounts (id INTEGER PRIMARY KEY);\n")
    (tmp_path / "models.py").write_text(
        "from sqlalchemy import Column, Integer\n"
        "from sqlalchemy.orm import declarative_base\n"
        "Base = declarative_base()\n"
        "class Account(Base):\n"
        "    __tablename__ = 'accounts'\n"
        "    id = Column(Integer, primary_key=True)\n"
    )
    manifest = _selection_manifest(
        task="review accounts schema and model",
        changed_paths=["schema.sql"],
        candidates=[
            {"path": "schema.sql", "role": "schema"},
            {"path": "models.py", "role": "model"},
        ],
        required_paths=["schema.sql"],
        required_evidence_roles=["schema", "model"],
    )
    packet = build_selected_context_packet(tmp_path, manifest)
    metadata = {item["path"]: item for item in packet["selection"]["candidates"]}
    assert metadata["schema.sql"]["structure"]["status"] == "DATABASE_STATIC_ONLY"
    assert "accounts" in metadata["models.py"]["structure"]["identifiers"]
    assert "models.py" in metadata["schema.sql"]["related_paths"]
    packet_path = tmp_path / packet["cache"]["path"]
    assert verify_context_packet(tmp_path, packet_path)["valid"] is True
    schema.write_text(schema.read_text() + "ALTER TABLE accounts ADD email TEXT;\n")
    assert verify_context_packet(tmp_path, packet_path)["valid"] is False


@pytest.mark.parametrize("snapshot", [{}, {"models.py": object()}])
def test_database_oracle_missing_or_corrupt_snapshot_falls_back_to_source(
    tmp_path, monkeypatch, snapshot
):
    import ast

    from factoryline import intent_quality, review_audits
    from factoryline.context_efficiency import _database_workspace_context

    source = (
        b"from sqlalchemy import Column, Integer\n"
        b"from sqlalchemy.orm import declarative_base\n"
        b"Base = declarative_base()\n"
        b"class Account(Base):\n"
        b"    __tablename__ = 'accounts'\n"
        b"    id = Column(Integer, primary_key=True)\n"
    )
    path = tmp_path / "models.py"
    path.write_bytes(source)
    calls = []
    original_parse = ast.parse

    def counted_parse(text, *args, **kwargs):
        if kwargs.get("filename") == "models.py":
            calls.append(text)
        return original_parse(text, *args, **kwargs)

    monkeypatch.setattr(ast, "parse", counted_parse)
    monkeypatch.setattr(intent_quality, "_DB_CACHE", {})
    monkeypatch.setattr(intent_quality, "_DB_CACHE_BYTES", 0)
    result = _database_workspace_context(
        tmp_path,
        {path: source},
        review_audits._security_source_bytes,
        [{"path": "models.py", "state": "retained", "retained": True}],
        snapshot,
    )
    assert calls == [source.decode("utf-8")]
    assert [table["name"] for table in result["tables"]] == ["accounts"]


@pytest.mark.parametrize(
    ("extra", "confirmed"),
    [(b"", True), (b"import psycopg\n", False), (b"db = other()\n", False)],
)
def test_dialect_requires_proven_sqlite_receiver(tmp_path, extra, confirmed):
    from factoryline import context_efficiency, review_audits

    path = tmp_path / "store.py"
    raw = (
        b"import sqlite3\ndb = sqlite3.connect(':memory:')\n"
        + extra
        + b"db.execute('CREATE TABLE counts(n INTEGER)')\n"
        b"db.execute('INSERT INTO counts VALUES(1)')\n"
    )
    path.write_bytes(raw)
    result = context_efficiency.database_workspace_context(
        tmp_path,
        {path: raw},
        review_audits._security_source_bytes,
        [{"path": "store.py", "state": "read", "retained": True}],
    )
    if confirmed:
        assert result["status"] == "COMPLETE", result["gaps"]
        assert result["dialect"] == "sqlite"
        assert result["queries"][0]["source"]["kind"] == "sqlite_execute"
    else:
        assert "database_dialect_confirmation_required" in result["gaps"]


def test_oracle_source_input_facade_matches_bound_helper(tmp_path):
    from factoryline import intent_quality, review_audits

    path = tmp_path / "module.py"
    path.write_bytes(b"value = 1\n")
    expected = intent_quality._oracle_source_inputs(
        tmp_path,
        [path],
        review_audits._security_source_bytes,
        review_audits.local_file,
        review_audits._measure_hash,
        review_audits.sha256,
        review_audits.RuntimeAuditError,
        review_audits.MAX_BYTES,
        16 * 1024 * 1024,
    )
    assert review_audits._oracle_source_inputs(tmp_path, [path]) == expected


def test_worker_scrub_checks_every_layout_and_preserves_source_pins():
    import copy

    from factoryline import intent_quality as db

    tree = copy.deepcopy(ast.parse("a = f(1)\nb = f(2)\n"))
    nodes = list(ast.walk(tree))
    for n, node in enumerate(nodes):
        node._oracle_source_sha256 = "pinned"
        node._oracle_source_lines = ["a", "b"]
        node._unrelated = 42
        setattr(
            node,
            ("_scan_x", "_db_y", "_oracle_z", "_security_p", "_implementation_q")[
                n % 5
            ],
            n,
        )
    db._clear_analysis_sidecars(tree, enroll=True)
    for node in nodes:
        assert node._oracle_source_sha256 == "pinned"
        assert node._oracle_source_lines == ["a", "b"]
        assert node._unrelated == 42
        assert not vars(node).keys() & {
            "_scan_x",
            "_db_y",
            "_oracle_z",
            "_security_p",
            "_implementation_q",
        }
        assert hasattr(node, "_scan_bound_names") == isinstance(node, ast.stmt)
    tree.body[1].value._security_new = 1
    db._clear_analysis_sidecars(tree)
    assert not hasattr(tree.body[1].value, "_security_new")
    assert all(not hasattr(node, "_scan_bound_names") for node in nodes)


def test_database_symbols_ignore_stale_sidecars_and_recheck_mutations():
    import ast

    from factoryline import intent_quality as db

    tree = ast.parse("import sqlite3")
    tree._oracle_source_sha256 = "a" * 64
    assert db._db_python_symbols(tree) == ({"sqlite3": "sqlite3"}, set())
    tree.body.extend(ast.parse("sqlite3.connect = fake").body)
    assert db._db_python_symbols(tree)[1] == {"sqlite3"}
    tree.body.pop()
    tree.body[0].names[0].asname = "local"
    tree._db_python_symbols_cache = ("a" * 64, {"forged": "sqlite3"}, set())
    assert db._db_python_symbols(tree) == ({"local": "sqlite3"}, set())
    db._clear_analysis_sidecars(tree)
    assert not hasattr(tree, "_db_python_symbols_cache")
    for assignment in ("alias = sqlite3", "alias: object = sqlite3"):
        assert db._db_python_symbols(ast.parse("import sqlite3\n" + assignment))[1] == {
            "sqlite3"
        }


def test_db_projection_keeps_walk_local_and_bounded_even_on_error(monkeypatch):
    import ast
    from factoryline import intent_quality as db

    tree = ast.parse("import sqlite3")
    seen = []

    def project(*args):
        state = db._DB_PROJECTION.get()
        seen.append(state)
        nodes = db._db_module_nodes(tree)
        assert nodes == tuple(ast.walk(tree))
        assert db._db_module_nodes(tree) is nodes
        db._db_python_symbols(tree)[0].clear()
        assert db._db_python_symbols(tree)[0] == {"sqlite3": "sqlite3"}
        state.remaining = 0
        other = ast.parse("import sqlite3 as local")
        assert db._db_python_symbols(other)[0] == {"local": "sqlite3"}
        assert other not in state.nodes and other not in state.symbols
        raise RuntimeError("projection interrupted")

    monkeypatch.setattr(db, "_db_extract", project)
    with pytest.raises(RuntimeError, match="interrupted"):
        db._db_project_sources({}, None, None, "postgres", {}, [])
    assert db._DB_PROJECTION.get() is None
    assert not seen[0].nodes and not seen[0].symbols


def test_db_query_plan_skips_only_modules_without_receiver_or_execute(monkeypatch):
    import ast
    from factoryline import intent_quality as db

    visited = []
    original = db._db_python_query_native

    def track(tree, path, *args, **kwargs):
        visited.append(path)
        return original(tree, path, *args, **kwargs)

    monkeypatch.setattr(db, "_db_python_query_native", track)
    monkeypatch.setattr(db, "_DB_CACHE", {})
    sources = {
        "plain.py": b"def show(x): return x.upper()",
        "consumer.py": b"def run(client): client.execute('SELECT 1')",
        "open_db.py": b"import sqlite3 as driver\ncon = driver.connect(':memory:')\npass_on(con)",
        "migrate.py": b"op.create_table('items')",
    }
    result = db.database_structure(sources, "sqlite")
    assert set(visited) == {"consumer.py", "open_db.py"}
    assert "python_execute_receiver_unproven:consumer.py" in result["gaps"]
    assert "python_migration_unimplemented:migrate.py" in result["gaps"]
    assert any(gap.endswith(":open_db.py") for gap in result["gaps"])
    for source, name in (
        ("read()", "_db_callee_context"),
        ("def run(): pass", "_db_field_contexts"),
    ):
        tree = ast.parse(source)
        setattr(
            tree.body[0].value if name == "_db_callee_context" else tree.body[0],
            name,
            {"bound": True},
        )
        assert db._db_query_candidate(tree)


def test_oracle_database_projection_reuses_only_fresh_owned_tree(tmp_path, monkeypatch):
    import ast

    from factoryline import intent_quality, review_audits
    from factoryline.context_efficiency import database_workspace_context

    source = (
        b"from sqlalchemy import Column, Integer\n"
        b"from sqlalchemy.orm import declarative_base\n"
        b"Base = declarative_base()\n"
        b"class Account(Base):\n"
        b"    __tablename__ = 'accounts'\n"
        b"    id = Column(Integer, primary_key=True)\n"
    )
    path = tmp_path / "models.py"
    path.write_bytes(source)
    files = [path]
    calls = []
    original_parse = ast.parse

    def counted_parse(text, *args, **kwargs):
        if kwargs.get("filename") == "models.py":
            calls.append(text)
        return original_parse(text, *args, **kwargs)

    monkeypatch.setattr(ast, "parse", counted_parse)
    monkeypatch.setattr(intent_quality, "_DB_CACHE", {})
    monkeypatch.setattr(intent_quality, "_DB_CACHE_BYTES", 0)
    review_audits._oracle_context_cache_clear()
    inventory = []
    projection = {}
    cold = review_audits._project_oracle_context(
        tmp_path,
        files,
        python_inventory_out=inventory,
        database_context_out=projection,
    )
    assert calls == [source]
    assert [table["name"] for table in projection["tables"]] == ["accounts"]

    warm_projection = {"stale": True}
    warm_inventory = []
    warm = review_audits._project_oracle_context(
        tmp_path,
        files,
        python_inventory_out=warm_inventory,
        database_context_out=warm_projection,
    )
    assert not warm_projection
    assert len(calls) == 1
    monkeypatch.setattr(intent_quality, "_DB_CACHE", {})
    monkeypatch.setattr(intent_quality, "_DB_CACHE_BYTES", 0)
    fallback = database_workspace_context(
        tmp_path, warm[3], review_audits._security_source_bytes, warm_inventory
    )
    assert calls == [source, source.decode("utf-8")]
    assert fallback == projection
    assert cold[3] == warm[3]

    changed = source.replace(b"accounts", b"customers")
    path.write_bytes(changed)
    changed_projection = {}
    review_audits._project_oracle_context(
        tmp_path, files, database_context_out=changed_projection
    )
    assert calls[-1] == changed
    assert [table["name"] for table in changed_projection["tables"]] == ["customers"]

    forged = original_parse(
        "class Forged:\n    __tablename__ = 'forged'\n", filename="models.py"
    )
    monkeypatch.setattr(intent_quality, "_DB_CACHE", {})
    monkeypatch.setattr(intent_quality, "_DB_CACHE_BYTES", 0)
    public = intent_quality.database_structure(
        {"models.py": changed}, snapshots={"models.py": forged}
    )
    assert calls[-1] == changed.decode("utf-8")
    assert [table["name"] for table in public["tables"]] == ["customers"]


def test_security_scan_reuses_oracle_tree_for_database_projection(
    tmp_path, monkeypatch
):
    import ast

    from factoryline import context_efficiency, intent_quality, review_audits

    source = (
        b"from sqlalchemy import Column, Integer\n"
        b"from sqlalchemy.orm import declarative_base\n"
        b"Base = declarative_base()\n"
        b"class Account(Base):\n"
        b"    __tablename__ = 'accounts'\n"
        b"    id = Column(Integer, primary_key=True)\n"
    )
    path = tmp_path / "models.py"
    path.write_bytes(source)
    calls = []
    original_parse = ast.parse

    def counted_parse(text, *args, **kwargs):
        if kwargs.get("filename") == "models.py":
            calls.append(text)
        return original_parse(text, *args, **kwargs)

    monkeypatch.setattr(ast, "parse", counted_parse)
    monkeypatch.setattr(intent_quality, "_DB_CACHE", {})
    monkeypatch.setattr(intent_quality, "_DB_CACHE_BYTES", 0)
    review_audits._oracle_context_cache_clear()
    private_calls = []
    public_calls = []
    private_projection = context_efficiency._database_workspace_context
    public_projection = context_efficiency.database_workspace_context

    def counted_private(*args, **kwargs):
        if len(args) > 4 or "oracle_snapshots" in kwargs:
            private_calls.append(True)
        return private_projection(*args, **kwargs)

    def counted_public(*args, **kwargs):
        public_calls.append(True)
        return public_projection(*args, **kwargs)

    monkeypatch.setattr(
        context_efficiency, "_database_workspace_context", counted_private
    )
    monkeypatch.setattr(
        context_efficiency, "database_workspace_context", counted_public
    )
    database = {}
    review_audits._scan_security_sources(
        tmp_path, [path], (), {}, test_file_patterns=set(), database_context=database
    )
    assert calls == [source]
    assert len(private_calls) == 1
    assert not public_calls
    assert [table["name"] for table in database["tables"]] == ["accounts"]

    warm_database = {}
    review_audits._scan_security_sources(
        tmp_path,
        [path],
        (),
        {},
        test_file_patterns=set(),
        database_context=warm_database,
    )
    assert calls == [source, source]
    assert len(private_calls) == 1
    assert len(public_calls) == 1
    assert warm_database == database


def test_security_scan_reuses_only_fresh_oracle_trees_on_cold_path(
    tmp_path, monkeypatch
):
    import ast
    import json

    from factoryline import intent_quality, review_audits

    sources = {
        "models.py": (
            "from sqlalchemy import Column, Integer\n"
            "from sqlalchemy.orm import declarative_base\n"
            "Base = declarative_base()\n"
            "class Account(Base):\n"
            "    __tablename__ = 'accounts'\n"
            "    id = Column(Integer, primary_key=True)\n"
            "def unfinished():\n"
            "    pass\n"
        ),
        "helper.py": "def invoke(callback):\n    callback()\n",
        "app.py": "from helper import invoke\ndef run(callback):\n    invoke(callback)\n",
    }
    for name, source in sources.items():
        (tmp_path / name).write_text(source, encoding="utf-8")
    model_bytes = (tmp_path / "models.py").read_bytes()
    calls = []
    parse = ast.parse

    def counted_parse(source, *args, **kwargs):
        if kwargs.get("filename") == "models.py":
            calls.append(source)
        return parse(source, *args, **kwargs)

    monkeypatch.setattr(ast, "parse", counted_parse)
    monkeypatch.setattr(intent_quality, "_DB_CACHE", {})
    monkeypatch.setattr(intent_quality, "_DB_CACHE_BYTES", 0)
    review_audits._oracle_context_cache_clear()
    scan_snapshot = review_audits._security_scan_file_snapshot
    structural_inputs = []

    def with_stale_sidecars(*args, **kwargs):
        tree = args[7]
        before = ast.dump(tree, include_attributes=True)
        tree._security_stale_test_marker = "must be cleared"
        structural_inputs.append(before)
        result = scan_snapshot(*args, **kwargs)
        assert not hasattr(tree, "_security_stale_test_marker")
        assert ast.dump(tree, include_attributes=True) == before
        return result

    monkeypatch.setattr(
        review_audits, "_security_scan_file_snapshot", with_stale_sidecars
    )
    cold = review_audits.security_scan(tmp_path, cache_enabled=True)
    assert calls == [model_bytes]
    assert structural_inputs
    assert [table["name"] for table in cold["database_context"]["tables"]] == [
        "accounts"
    ]
    assert "QUALITY_EMPTY_IMPLEMENTATION" in cold["finding_counts"]

    # A warm oracle-cache hit has no producer-owned AST, so scanning reparses.
    warm = review_audits.security_scan(tmp_path, cache_enabled=True)
    assert calls == [model_bytes, model_bytes]
    assert warm["audit_sha256"] == cold["audit_sha256"]
    assert warm["database_context"] == cold["database_context"]
    assert json.loads(json.dumps(warm, sort_keys=True)) == warm


def test_security_scan_reparses_a_tree_changed_by_an_intermediate_consumer(
    tmp_path, monkeypatch
):
    import ast

    from factoryline import context_efficiency, intent_quality, review_audits

    source = (
        "from sqlalchemy import Column, Integer\n"
        "from sqlalchemy.orm import declarative_base\n"
        "Base = declarative_base()\n"
        "class Account(Base):\n"
        "    __tablename__ = 'accounts'\n"
        "    id = Column(Integer, primary_key=True)\n"
    )
    path = tmp_path / "models.py"
    path.write_text(source, encoding="utf-8")
    source_bytes = path.read_bytes()
    parse = ast.parse
    calls = []

    def counted_parse(text, *args, **kwargs):
        if kwargs.get("filename") == "models.py":
            calls.append(text)
        return parse(text, *args, **kwargs)

    monkeypatch.setattr(ast, "parse", counted_parse)
    monkeypatch.setattr(intent_quality, "_DB_CACHE", {})
    monkeypatch.setattr(intent_quality, "_DB_CACHE_BYTES", 0)
    review_audits._oracle_context_cache_clear()
    expected = review_audits.security_scan(tmp_path, cache_enabled=False)
    assert calls == [source_bytes]

    parse_calls = len(calls)
    review_audits._oracle_context_cache_clear()
    project = context_efficiency._database_workspace_context
    mutated_trees = []

    def mutate_after_database_projection(root, sources, reader, inventory, snapshots):
        result = project(root, sources, reader, inventory, snapshots)
        tree = snapshots[path]
        tree.body.append(ast.Pass())
        mutated_trees.append(tree)
        return result

    monkeypatch.setattr(
        context_efficiency,
        "_database_workspace_context",
        mutate_after_database_projection,
    )
    actual = review_audits.security_scan(tmp_path, cache_enabled=False)
    assert calls[parse_calls:] == [source_bytes, source_bytes]
    assert actual["audit_sha256"] == expected["audit_sha256"]
    assert actual["database_context"] == expected["database_context"]
    assert len(mutated_trees) == 1
    assert json.loads(json.dumps(actual, sort_keys=True)) == actual


def test_security_scan_falls_back_when_producer_snapshot_is_missing(
    tmp_path, monkeypatch
):
    import ast

    from factoryline import review_audits

    source = b"def unfinished():\n    pass\n"
    path = tmp_path / "models.py"
    path.write_bytes(source)
    original_parse = ast.parse
    parsed = []

    def counted_parse(text, *args, **kwargs):
        if kwargs.get("filename") == "models.py":
            parsed.append(text)
        return original_parse(text, *args, **kwargs)

    monkeypatch.setattr(ast, "parse", counted_parse)
    review_audits._oracle_context_cache_clear()
    bound = review_audits.contracts.bound_snapshots

    def drop_snapshot(root, files, source_bytes, source_bindings):
        snapshots = bound(root, files, source_bytes, source_bindings)
        snapshots.pop(path, None)
        return snapshots

    monkeypatch.setattr(review_audits.contracts, "bound_snapshots", drop_snapshot)
    result = review_audits.security_scan(tmp_path, cache_enabled=False)

    assert parsed == [source, source]
    assert "QUALITY_EMPTY_IMPLEMENTATION" in result["finding_counts"]
    assert json.loads(json.dumps(result, sort_keys=True)) == result


@pytest.mark.parametrize("corruption", ["non_module", "source_sha"])
def test_security_scan_rebuilds_corrupt_producer_snapshot(
    tmp_path, monkeypatch, corruption
):
    import ast

    from factoryline import intent_quality, review_audits

    source = b"def run(value):\n    return value\n"
    path = tmp_path / "app.py"
    path.write_bytes(source)
    review_audits._oracle_context_cache_clear()
    monkeypatch.setattr(intent_quality, "_DB_CACHE", {})
    monkeypatch.setattr(intent_quality, "_DB_CACHE_BYTES", 0)
    expected = review_audits.security_scan(tmp_path, cache_enabled=False)
    review_audits._oracle_context_cache_clear()
    bound = review_audits.contracts.bound_snapshots
    original_parse = ast.parse
    parsed = []

    def counted_parse(text, *args, **kwargs):
        if kwargs.get("filename") == "app.py":
            parsed.append(text)
        return original_parse(text, *args, **kwargs)

    def corrupt_snapshot(root, files, source_bytes, source_bindings):
        snapshots = bound(root, files, source_bytes, source_bindings)
        if corruption == "non_module":
            snapshots[path] = object()
        else:
            snapshots[path]._oracle_source_sha256 = "0" * 64
        return snapshots

    monkeypatch.setattr(ast, "parse", counted_parse)
    monkeypatch.setattr(review_audits.contracts, "bound_snapshots", corrupt_snapshot)
    actual = review_audits.security_scan(tmp_path, cache_enabled=False)

    assert parsed == [source, source]
    assert actual["audit_sha256"] == expected["audit_sha256"]
    assert json.loads(json.dumps(actual, sort_keys=True)) == actual


def test_security_scan_rechecks_configuration_after_snapshot_consumption(
    tmp_path, monkeypatch
):
    import pytest

    from factoryline import review_audits
    from factoryline.review_audits import ReviewAuditError

    config = tmp_path / "pyproject.toml"
    config.write_text('[tool.mypy]\nfiles = ["typing_probe.py"]\n', encoding="utf-8")
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\npython_files = typing_probe.py\n", encoding="utf-8"
    )
    (tmp_path / "typing_probe.py").write_text(
        "from typing_extensions import assert_type\ndef test_type():\n"
        "    assert_type(compute(), int)\n",
        encoding="utf-8",
    )
    original = review_audits._security_scan_file_snapshot

    def mutate_after_snapshot(*args, **kwargs):
        result = original(*args, **kwargs)
        config.write_text("[tool.mypy]\nfiles = []\n", encoding="utf-8")
        return result

    monkeypatch.setattr(
        review_audits, "_security_scan_file_snapshot", mutate_after_snapshot
    )
    with pytest.raises(ReviewAuditError, match="Evidence changed.*pyproject.toml"):
        review_audits.security_scan(tmp_path, cache_enabled=False)


@pytest.mark.parametrize("cache_enabled", [False, True])
def test_security_scan_rechecks_sources_after_cold_and_warm_consumption(
    tmp_path, monkeypatch, cache_enabled
):
    import pytest

    from factoryline import review_audits
    from factoryline.review_audits import ReviewAuditError

    source = tmp_path / "app.py"
    source.write_text("def run(value):\n    return value\n", encoding="utf-8")
    review_audits._oracle_context_cache_clear()
    if cache_enabled:
        review_audits.security_scan(tmp_path, cache_enabled=True)
    scanner = review_audits._security_scan_file_snapshot
    scanner_name = "_security_scan_file_snapshot"

    def mutate_after_scan(*args, **kwargs):
        result = scanner(*args, **kwargs)
        source.write_text("def run(value):\n    eval(value)\n", encoding="utf-8")
        return result

    monkeypatch.setattr(review_audits, scanner_name, mutate_after_scan)
    with pytest.raises(ReviewAuditError, match="Evidence changed.*app.py"):
        review_audits.security_scan(tmp_path, cache_enabled=cache_enabled)


def test_database_context_structural_metadata_respects_secret_boundaries():
    from factoryline.context_efficiency import _structural_evidence

    source = b"CREATE TABLE private_accounts (id INTEGER);"
    result = _structural_evidence("credentials.sql", source)
    assert result["status"] == "NOT_PARSED"
    assert not result["identifiers"]


def test_selection_is_explicit_ranked_progressive_and_reusable(tmp_path):
    (tmp_path / "README.md").write_text("guide", encoding="utf-8")
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "cli.py").write_text(
        "def cli_handler():\n    return 'cli'\n", encoding="utf-8"
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_cli.py").write_text(
        "def test_cli_handler():\n    assert True\n", encoding="utf-8"
    )
    manifest = _selection_manifest()
    first = build_selected_context_packet(tmp_path, manifest)
    second = build_selected_context_packet(tmp_path, manifest)
    assert {row["path"] for row in first["selection"]["selected"]} == {
        "factoryline/cli.py",
        "tests/test_cli.py",
    }
    assert first["selection"]["omitted"][0]["path"] == "README.md"
    assert first["selection"]["omitted"][0]["reason"] == "lower_task_relevance"
    assert first["budget"]["progression"][0]["selected_sources"] == 2
    assert all(
        row["structure"]["status"] == "SYNTACTIC_ONLY"
        for row in first["selection"]["candidates"]
        if row["path"].endswith(".py")
    )
    assert all(
        set(row["related_paths"]).issubset(
            {candidate["path"] for candidate in first["selection"]["candidates"]}
        )
        for row in first["selection"]["candidates"]
    )
    assert second["cache"]["hit"] is True
    assert (
        verify_context_packet(tmp_path, tmp_path / first["cache"]["path"])["valid"]
        is True
    )
    status = context_efficiency_status(tmp_path)
    assert status["source_selection_status"] == "CACHED_METADATA_UNVERIFIED"
    assert status["source_evidence_status"] == "UNVERIFIED"
    assert status["reusable_packet_count"] is None
    assert status["structural_evidence_status"] == "CACHED_METADATA_ONLY"
    assert status["deep_evidence_file_count"] == 2
    assert status["observed_latency_reduction"] is None
    assert "excerpt" not in status


def test_selection_routes_unique_changed_calls_and_rechecks_omissions(tmp_path):
    files = {
        "change.py": "compute_fee(1)",
        "a.py": "pass",
        "z.py": "def compute_fee(x): return x",
    }
    for path, text in files.items():
        (tmp_path / path).write_text(text, encoding="utf-8")
    manifest = _selection_manifest(
        task="checkout",
        changed_paths=["change.py"],
        required_paths=[],
        candidates=[{"path": p, "role": "implementation"} for p in files],
        required_evidence_roles=[],
    )
    packet = build_selected_context_packet(tmp_path, manifest)
    changed, target = packet["selection"]["selected"]
    assert changed["path"] == "change.py" and target["path"] == "z.py"
    assert target["why_selected"].startswith("changed_call_name")
    cached = tmp_path / packet["cache"]["path"]
    assert verify_context_packet(tmp_path, cached)["valid"]
    (tmp_path / "a.py").write_text(files["z.py"], encoding="utf-8")
    assert verify_context_packet(tmp_path, cached)["code"] == "E_SELECTION_DRIFT"
    manifest["candidates"].reverse()
    fallback = build_selected_context_packet(tmp_path, manifest)["selection"][
        "selected"
    ][1]
    assert fallback["path"] == "a.py" and fallback["why_selected"] == "bounded_fallback"
    manifest.update(
        required_paths=["z.py"],
        required_evidence_roles=["implementation"],
        max_sources=1,
    )
    required = build_selected_context_packet(tmp_path, manifest)["selection"][
        "selected"
    ]
    assert [r["path"] for r in required] == ["z.py"]


def test_dense_selection_round_trips_under_reader_limit(tmp_path):
    files = [f"f{i}.py" for i in range(64)]
    for i, name in enumerate(files):
        (tmp_path / name).write_text(
            "".join(
                f"def bill_{i}_{j}(price): return apply_{j}(price) + 1\n"
                for j in range(80)
            ),
            encoding="utf-8",
        )
    manifest = _selection_manifest(
        changed_paths=files[:2],
        required_paths=[],
        required_evidence_roles=[],
        candidates=[{"path": p, "role": "implementation"} for p in files],
        max_sources=8,
    )
    out = tmp_path / "handoff.json"
    packet = build_selected_context_packet(tmp_path, manifest, out)
    assert len(json.dumps(packet, indent=2)) > 1_000_000
    assert out.read_bytes() == (tmp_path / packet["cache"]["path"]).read_bytes()
    assert verify_context_packet(tmp_path, out)["valid"]
    assert build_selected_context_packet(tmp_path, manifest)["cache"]["hit"]


def test_packet_publication_preserves_prior_output_on_failure(tmp_path, monkeypatch):
    from factoryline.context_efficiency import _write_packet

    out = tmp_path / "output.json"
    out.write_bytes(b"{}")
    with pytest.raises(ContextEfficiencyError, match="reduce candidates"):
        _write_packet({"payload": "é" * 500_000}, out)
    assert out.read_bytes() == b"{}"

    def fail_replace(*args):
        raise OSError("busy")

    monkeypatch.setattr(Path, "replace", fail_replace)
    with pytest.raises(OSError, match="busy"):
        _write_packet({"payload": "new"}, out)
    assert out.read_bytes() == b"{}"
    assert list(tmp_path.iterdir()) == [out]


@pytest.mark.parametrize(
    "field", ["stage", "why_selected", "structural_evidence", "authority"]
)
def test_selection_rechecks_packet_routing_and_authority(tmp_path, field):
    from factoryline.context_efficiency import _packet_digest

    (tmp_path / "one.py").write_text("print(1)", encoding="utf8")
    manifest = _selection_manifest(
        changed_paths=["one.py"],
        required_paths=[],
        required_evidence_roles=[],
        candidates=[{"path": "one.py", "role": "implementation"}],
    )
    packet = build_selected_context_packet(tmp_path, manifest)
    path = tmp_path / packet["cache"]["path"]
    if field == "authority":
        packet[field]["execution"] = True
    else:
        del packet["sources"][0][field]
    packet["packet_sha256"] = _packet_digest(packet)
    path.write_text(json.dumps(packet), encoding="utf8")
    assert not verify_context_packet(tmp_path, path)["valid"]
    assert not build_selected_context_packet(tmp_path, manifest)["cache"]["hit"]
    assert verify_context_packet(tmp_path, path)["valid"]


@pytest.mark.parametrize("cmd", ["pack", "select"])
def test_cli_packet_roundtrip_and_cached_hint(tmp_path, capsys, cmd):
    (tmp_path / "README.md").write_text('Café "delivery"\n', encoding="utf8")
    manifest = tmp_path / "my manifest.json"
    request = _request()
    if cmd == "select":
        request = _selection_manifest(
            changed_paths=["README.md"],
            required_paths=[],
            candidates=[{"path": "README.md", "role": "guide"}],
            required_evidence_roles=[],
        )
    manifest.write_text(json.dumps(request), encoding="utf8")
    args = ["efficiency", cmd, "--root", str(tmp_path), "--manifest", str(manifest)]
    out = tmp_path / "my packet.json"
    for hit in (False, True):
        assert main([*args, "--out", str(out), "--json"]) == 0
        raw = capsys.readouterr().out.encode("utf8")
        packet = json.loads(raw)
        assert raw == out.read_bytes() == _context_refactor._packet_bytes(packet)
        assert packet["cache"]["hit"] is hit
        assert (
            verify_context_packet(tmp_path, out)["packet_sha256"]
            == packet["packet_sha256"]
        )
    assert main([*args, "--out", str(out), "--brief"]) == 0
    brief_raw = capsys.readouterr().out.encode("utf8")
    brief = json.loads(brief_raw)
    assert brief["schema"] == "factory.context-brief.v1"
    assert len(brief_raw) < len(raw)
    assert brief["cache_path"] == packet["cache"]["path"]
    assert brief["sources"][0]["excerpt"] == packet["sources"][0]["excerpt"]
    assert brief["sources"][0]["inclusion"] == "full"
    assert not any(brief["authority"].values())
    assert "identity" not in brief["sources"][0] and "selection" not in brief
    assert verify_context_packet(tmp_path, out)["valid"]
    cache = tmp_path / packet["cache"]["path"]
    assert main(args) == 0
    text = capsys.readouterr().out
    assert (
        "1/1 sources" in text
        and packet["cache"]["path"] in text
        and "delivery" not in text
    )
    cache.write_text(
        json.dumps(json.loads(cache.read_bytes()), indent=2), encoding="utf8"
    )
    assert verify_context_packet(tmp_path, cache)["valid"]


def test_packet_boundary_counts_lf_and_served_hit_metadata(tmp_path, monkeypatch):
    engine = _context_refactor
    (tmp_path / "README.md").write_text("hello", encoding="utf8")
    cold = build_context_packet(tmp_path, _request())
    path = tmp_path / cold["cache"]["path"]
    original = path.read_bytes()
    monkeypatch.setattr(engine, "MAX_PACKET_BYTES", len(original))
    assert engine._packet_bytes(cold) == original
    with pytest.raises(ContextEfficiencyError, match="E_INPUT_BOUNDARY"):
        build_context_packet(tmp_path, _request())
    monkeypatch.setattr(engine, "MAX_PACKET_BYTES", len(original) - 1)
    with pytest.raises(ContextEfficiencyError, match="E_INPUT_BOUNDARY"):
        engine._packet_bytes(cold)
    assert path.read_bytes() == original


def test_shard_consumes_only_verified_packet_snapshot(tmp_path, monkeypatch):
    read = _context_refactor._read_bounded
    reads = []

    def once(path, *args, **kwargs):
        if path.parent.name == "context-efficiency" and path.suffix == ".json":
            reads.append(path)
            if len(reads) > 1:
                return b"{}"
        return read(path, *args, **kwargs)

    monkeypatch.setattr(_context_refactor, "_read_bounded", once)
    _, packet, _, candidate = _shard_fixture(tmp_path)
    assert reads == [packet]
    reads.clear()
    assert validate_context_shard_candidate(
        tmp_path, candidate, now=datetime(2026, 10, 13, tzinfo=timezone.utc)
    )["valid"]
    assert reads == [packet]


def _import_manifest(tmp_path, caller, target="def fee(x): return x", **extra):
    files = {
        "pkg/use.py": caller,
        "pkg/price.py": target,
        "notes.py": "# checkout",
        **extra,
    }
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text, encoding="utf8")
    return _selection_manifest(
        task="checkout",
        changed_paths=["pkg/use.py"],
        required_paths=[],
        required_evidence_roles=[],
        candidates=[{"path": p, "role": "implementation"} for p in files],
    )


def test_context_call_evidence_and_order_context_candidates_bind_unambiguous_paths():
    from factoryline.import_context import (
        context_call_evidence,
        order_context_candidates,
    )

    def row(name, code, score=0):
        path = f"pkg/{name}.py"
        symbols = context_call_evidence(path, ast.parse(code), name == "use")
        return {
            "path": path,
            "score": score,
            "matched_terms": [],
            "sha256": name,
            "route": {"symbols": symbols},
        }

    changed, required = {"pkg/use.py"}, {"pkg/spec.py"}
    rows = [
        row("price", "def fee(): pass"),
        row("use", "from .price import fee as cost\ncost()"),
        row("spec", ""),
        row("other", "", 100),
    ]
    order_context_candidates(rows, changed, required)
    assert [r["path"] for r in rows] == [
        "pkg/spec.py",
        "pkg/use.py",
        "pkg/price.py",
        "pkg/other.py",
    ]
    assert rows[2]["trace"]["target_sha256"] == "price"
    rows[1] = row("use", "from .price import fee as cost\ncost = 1\ncost()")
    order_context_candidates(rows, changed, required)
    assert rows[-1]["path"] == "pkg/price.py" and "trace" not in rows[-1]


def test_selection_trace_survives_order_but_not_source_or_resealed_line_change(
    tmp_path,
):
    engine = _context_refactor
    manifest = _import_manifest(tmp_path, "from .price import fee as cost\ncost(5)")
    packet = build_selected_context_packet(tmp_path, manifest)
    target = packet["selection"]["selected"][1]
    trace = target["trace"]
    assert target["why_selected"] == "changed_import_call"
    assert (trace["caller"], trace["target"]) == ("pkg/use.py", "pkg/price.py")
    assert (trace["import_line"], trace["call_line"], trace["definition_line"]) == (
        1,
        2,
        1,
    )
    path = tmp_path / packet["cache"]["path"]
    assert verify_context_packet(tmp_path, path)["valid"]
    manifest["candidates"].reverse()
    assert (
        build_selected_context_packet(tmp_path, manifest)["selection"]["selected"][1]
        == target
    )
    before = trace["sha256"]
    trace["call_line"] = 1
    trace.pop("sha256")
    trace["sha256"] = engine._sha(["factory.context-call.v1", trace])
    packet["packet_sha256"] = engine._packet_digest(packet)
    path.write_bytes(engine._packet_bytes(packet))
    assert verify_context_packet(tmp_path, path)["code"] == "E_SELECTION_DRIFT"
    (tmp_path / "pkg/price.py").write_text("def fee(x): return x+1", encoding="utf8")
    updated = build_selected_context_packet(tmp_path, manifest)
    assert updated["selection"]["selected"][1]["trace"]["sha256"] != before


@pytest.mark.parametrize(
    "caller",
    [
        "from .price import fee\nfee = print\nfee(5)",
        "from .price import fee\ndef f(fee): return fee(5)",
        "from .price import fee\nfrom .other import fee\nfee(5)",
        "from .price import fee\nfrom .other import *\nfee(5)",
        "from .price import fee\ncart.fee(5)",
        "from .price import fee\nif False: pass",
        "if test:\n    from .price import fee\nelse:\n    fee(5)",
        "fee(5)\nfrom .price import fee",
        "from .other import fee\nfee(5)",
        "from ..price import fee\nfee(5)",
        "from .price import fee\nfee(",
    ],
)
def test_selection_discards_ambiguous_or_unbound_calls(tmp_path, caller):
    manifest = _import_manifest(tmp_path, caller)
    selected = build_selected_context_packet(tmp_path, manifest)["selection"][
        "selected"
    ]
    assert selected[1]["path"] == "notes.py" and "trace" not in selected[1]


@pytest.mark.parametrize(
    "target",
    [
        "def fee(x): return x\nif test:\n    fee = print",
        "def fee(x): return x\nfrom .other import *",
        "def fee(x): return x\nfor fee in names: pass",
        "def fee(x): return x\nfee = print",
        "def fee(x): return x\ndef fee(x): return 2",
        "class Cart:\n    def fee(self): return 1",
        "def other(x): return x",
        pytest.param("def fee(x): return x\n" + "#" * 65536, id="parse-limit"),
    ],
)
def test_selection_requires_a_unique_top_level_definition(tmp_path, target):
    manifest = _import_manifest(tmp_path, "from .price import fee\nfee(5)", target)
    assert (
        build_selected_context_packet(tmp_path, manifest)["selection"]["selected"][1][
            "path"
        ]
        == "notes.py"
    )


def test_selection_import_priority_stays_below_required_and_rejects_two_modules(
    tmp_path,
):
    manifest = _import_manifest(
        tmp_path,
        "from .price import fee\nfee(5)",
        **{"pkg/price/__init__.py": "def fee(x): return 1"},
    )
    assert (
        build_selected_context_packet(tmp_path, manifest)["selection"]["selected"][1][
            "path"
        ]
        == "notes.py"
    )
    manifest["candidates"].pop()
    manifest["required_paths"] = ["notes.py"]
    selected = build_selected_context_packet(tmp_path, manifest)["selection"][
        "selected"
    ]
    assert [r["path"] for r in selected] == ["notes.py", "pkg/use.py"]


def test_selection_rejects_missing_or_truncated_required_evidence(tmp_path):
    (tmp_path / "README.md").write_text("guide", encoding="utf-8")
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "cli.py").write_text("x" * 512, encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_cli.py").write_text("test", encoding="utf-8")
    missing = _selection_manifest(required_paths=["not-listed.py"])
    with pytest.raises(ContextEfficiencyError, match="E_REQUIRED_EVIDENCE"):
        build_selected_context_packet(tmp_path, missing)
    required = _selection_manifest(
        candidates=[{"path": "factoryline/cli.py", "role": "cli"}],
        changed_paths=["factoryline/cli.py"],
        required_paths=["factoryline/cli.py"],
        required_evidence_roles=["cli"],
        max_sources=1,
        per_file_tokens=32,
    )
    with pytest.raises(ContextEfficiencyError, match="E_REQUIRED_EVIDENCE"):
        build_selected_context_packet(tmp_path, required)


def test_changed_omitted_candidate_invalidates_selection_packet(tmp_path):
    (tmp_path / "README.md").write_text("guide", encoding="utf-8")
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "cli.py").write_text("cli evidence", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_cli.py").write_text("test evidence", encoding="utf-8")
    packet = build_selected_context_packet(tmp_path, _selection_manifest())
    (tmp_path / "README.md").write_text("changed omitted evidence", encoding="utf-8")
    verified = verify_context_packet(tmp_path, tmp_path / packet["cache"]["path"])
    assert verified["state"] == "BLOCKED"
    assert verified["code"] == "E_SELECTION_DRIFT"


def test_selected_build_reads_each_candidate_once(tmp_path, monkeypatch):
    from factoryline import context_efficiency as engine

    (tmp_path / "README.md").write_text("guide", encoding="utf-8")
    (tmp_path / "factoryline").mkdir()
    (tmp_path / "factoryline" / "cli.py").write_text(
        "def run_cli():\n    pass\n", encoding="utf-8"
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_cli.py").write_text(
        "def test_cli():\n    pass\n", encoding="utf-8"
    )
    calls = []
    original = engine._stable_file

    def counted(path):
        calls.append(Path(path).resolve())
        return original(path)

    monkeypatch.setattr(engine, "_stable_file", counted)
    packet = engine.build_selected_context_packet(tmp_path, _selection_manifest())
    assert packet["selection"]["candidate_count"] == 3
    assert len(calls) == 3
    assert len(set(calls)) == 3


def test_malformed_experiment_store_is_projected_as_blocked(tmp_path):
    path = tmp_path / ".factory" / "context-efficiency" / "experiment.json"
    path.parent.mkdir(parents=True)
    path.write_text("{", encoding="utf-8")
    status = context_efficiency_status(tmp_path)
    assert status["state"] == "BLOCKED"
    assert status["experiment_status"] == "BLOCKED"
    assert status["observed_latency_reduction"] is None


def test_live_source_growth_is_bounded_while_reading(tmp_path, monkeypatch):
    from pathlib import Path

    from factoryline.context_efficiency import _stable_file

    source = tmp_path / "small.txt"
    source.write_bytes(b"x")
    original_open = Path.open

    def growing_open(path, *args, **kwargs):
        if path == source:
            return io.BytesIO(b"x" * (MAX_SOURCE_BYTES + 1))
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", growing_open)
    with pytest.raises(ContextEfficiencyError, match="E_SOURCE_BOUNDARY"):
        _stable_file(source)


@pytest.mark.parametrize("boundary", ["per_file", "aggregate", "inventory"])
def test_database_context_resource_limits_prevent_partial_complete_graph(
    tmp_path, monkeypatch, boundary
):
    from factoryline import context_efficiency as engine
    from factoryline import intent_quality

    count = 257 if boundary == "inventory" else 17 if boundary == "aggregate" else 1
    for index in range(count):
        (tmp_path / f"{index:03}.sql").write_bytes(b"placeholder")

    def reject_partial_parse(*args, **kwargs):
        pytest.fail("Resource-limited inputs must not reach graph extraction")

    monkeypatch.setattr(intent_quality, "database_structure", reject_partial_parse)
    size = 1_000_001 if boundary == "per_file" else 1_000_000
    graph = engine.database_workspace_context(
        tmp_path, {}, lambda root, relative: b"x" * size
    )
    assert graph["status"] == "INCOMPLETE"
    assert not graph["discovery"]["inventory_complete"]
    assert any("limit" in gap for gap in graph["gaps"])
    assert graph["tables"] == []
    assert graph["queries"] == []


def test_database_context_incomplete_advice_explains_missing_evidence():
    from factoryline.audit_action_refs import _security_scan_action_summary

    advice = _security_scan_action_summary("INCOMPLETE")
    assert "coverage gaps" in advice
    assert "could not be verified" in advice
    assert "Resolve each listed finding" not in advice


def test_database_context_cache_enforces_entry_byte_and_replacement_bounds(monkeypatch):
    from factoryline import intent_quality as reader

    monkeypatch.setattr(reader, "_DB_CACHE", {})
    monkeypatch.setattr(reader, "_DB_CACHE_BYTES", 0)
    for index in range(20):
        reader._db_cache_write(str(index), b"{}")
    assert len(reader._DB_CACHE) == 16
    assert reader._DB_CACHE_BYTES == 32
    reader._db_cache_write("0", b'{"updated":true}')
    assert len(reader._DB_CACHE) == 16
    assert reader._DB_CACHE_BYTES == sum(map(len, reader._DB_CACHE.values()))

    reader._db_cache_write("large", b"x" * 3_999_999)
    assert reader._DB_CACHE_BYTES <= 4_000_000
    assert reader._DB_CACHE_BYTES == sum(map(len, reader._DB_CACHE.values()))
    before = dict(reader._DB_CACHE)
    reader._db_cache_write("oversized", b"x" * 4_000_001)
    assert reader._DB_CACHE == before
    assert reader._DB_CACHE_BYTES == sum(map(len, reader._DB_CACHE.values()))


def test_select_context_request_returns_only_explicit_bound_sources(tmp_path):
    from factoryline.context_efficiency import select_context_request

    (tmp_path / "README.md").write_text("approved guide", encoding="utf-8")
    (tmp_path / "unlisted.py").write_text("never selected", encoding="utf-8")
    manifest = _selection_manifest(
        candidates=[{"path": "README.md", "role": "guide"}],
        changed_paths=["README.md"],
        required_paths=["README.md"],
        required_evidence_roles=["guide"],
        max_sources=1,
    )
    request, selection = select_context_request(tmp_path, manifest)
    assert [item["path"] for item in request["sources"]] == ["README.md"]
    assert selection["candidate_count"] == 1
    assert not (tmp_path / ".factory").exists()


def _fixture_snapshot(path, source, digest="a" * 64):
    import ast

    tree = ast.parse(source, filename=str(path))
    tree._oracle_source_sha256 = digest
    return tree


def _async_runner_sources():
    return (
        "import asyncio\n"
        "import pytest\n"
        "import trio\n"
        "def _asyncio_run(async_fn, *args):\n"
        "    return asyncio.run(async_fn(*args))\n"
        "@pytest.fixture(params=[_asyncio_run, trio.run], ids=['asyncio', 'trio'])\n"
        "def run_async_fn(request):\n"
        "    return request.param\n"
    )


def _fixture_capability(api, binding):
    return {
        "status": "CLOSED",
        "api": api,
        "binding": binding,
        "source": "conftest.py",
        "sha256": "a" * 64,
        "origin": {"line": 1, "column": 0},
        "uses": [{"line": 2, "column": 4}],
    }


def test_async_runner_context_resolves_every_inherited_runner_alternative(tmp_path):
    import ast

    from factoryline.context_efficiency import async_runner_fixture_context

    conftest = tmp_path / "conftest.py"
    test_file = tmp_path / "tests" / "test_async.py"
    test_file.parent.mkdir()
    snapshots = {
        conftest: _fixture_snapshot(conftest, _async_runner_sources()),
        test_file: _fixture_snapshot(
            test_file, "def test_async(run_async_fn):\n    pass\n", "b" * 64
        ),
    }

    result = async_runner_fixture_context(tmp_path, list(snapshots), snapshots)
    summary = result["tests/test_async.py"]
    fixture = summary["fixtures"]["run_async_fn"]

    assert summary["schema"] == "factory.async-runner-fixture-context.v3"
    assert summary["module_sha256"] == "b" * 64
    assert fixture["trusted"] is True
    assert fixture["source"] == "conftest.py"
    assert fixture["sha256"] == "a" * 64
    assert {item["api"] for item in fixture["alternatives"]} == {
        "asyncio.run",
        "trio.run",
    }
    assert all(
        item["capability"]["status"] == "CLOSED"
        and item["capability"]["source"] == "conftest.py"
        and item["capability"]["sha256"] == "a" * 64
        and item["capability"]["origin"]
        and item["capability"]["uses"]
        for item in fixture["alternatives"]
    )
    assert ast.parse(_async_runner_sources())


def test_async_runner_context_nearest_conftest_replaces_parent_runner(tmp_path):
    from factoryline.context_efficiency import async_runner_fixture_context

    root_fixture = tmp_path / "conftest.py"
    suite = tmp_path / "suite"
    suite.mkdir()
    nearest_fixture = suite / "conftest.py"
    test_file = suite / "test_async.py"
    snapshots = {
        root_fixture: _fixture_snapshot(root_fixture, _async_runner_sources()),
        nearest_fixture: _fixture_snapshot(
            nearest_fixture, _async_runner_sources(), "c" * 64
        ),
        test_file: _fixture_snapshot(
            test_file, "def test_async(run_async_fn):\n    pass\n", "b" * 64
        ),
    }

    result = async_runner_fixture_context(tmp_path, list(snapshots), snapshots)

    fixture = result["suite/test_async.py"]["fixtures"]["run_async_fn"]
    assert fixture["trusted"] is True
    assert fixture["source"] == "suite/conftest.py"
    assert fixture["sha256"] == "c" * 64


@pytest.mark.parametrize(
    "override",
    [
        "@pytest.fixture(params=[_asyncio_run, anyio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n\ndef _asyncio_run(async_fn, *args):\n    return asyncio.run(async_fn(*args))\n",
        "trio.run = replacement\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "import trio as other\nother.run = replacement\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "import trio as other\nsaved_runner = other.run\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "import trio as other\nconsume(other.run)\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "from trio import run as other_run\nsaved_runner = other_run\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "import trio as other\ndel other.run\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "import trio as other\nother.__setattr__('run', noop)\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "import sys\nsys.modules['trio'].run = noop\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "import importlib\nimportlib.import_module('trio').run = noop\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "__import__('trio').run = noop\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "import trio as other\nrunner_module = other\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "asyncio.run = replacement\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "trio.__setattr__('run', noop)\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "from builtins import setattr as change\nchange(trio, 'run', noop)\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "from builtins import *\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "setattr(trio, 'run', noop)\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "getattr(trio, 'run')\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "runner_alias = trio.run\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "exec('trio.run = noop')\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "asyncio.__setattr__('run', noop)\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "asyncio.run.__code__ = replacement\n@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "@pytest.fixture(name='run_async_fn', params=[_asyncio_run, trio.run])\ndef other(request):\n    return request.param\n",
        "@pytest.fixture(name=fixture_name, params=[_asyncio_run, trio.run])\ndef other(request):\n    return request.param\n",
        "@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    if request.param:\n        return request.param\n    return None\n",
        "@pytest.fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param(*args)\n",
        "@pytest.fixture(params=[_asyncio_run, trio.run])\nasync def run_async_fn(request):\n    return request.param\n",
        "@fixture(params=[_asyncio_run, trio.run])\ndef run_async_fn(request):\n    return request.param\n",
        "from pytest import fixture as fx\n@fx\ndef run_async_fn(request):\n    return request.param\n",
        "from pytest import fixture as fx\nfx = fake_fixture\n"
        "@fx(params=[_asyncio_run, trio.run])\n"
        "def run_async_fn(request):\n    return request.param\n",
    ],
)
def test_async_runner_context_rejects_incomplete_or_unresolved_alternatives(
    tmp_path, override
):
    from factoryline.context_efficiency import async_runner_fixture_context

    conftest = tmp_path / "conftest.py"
    suite = tmp_path / "suite"
    test_file = suite / "test_async.py"
    suite.mkdir()
    snapshots = {
        conftest: _fixture_snapshot(conftest, _async_runner_sources()),
        suite / "conftest.py": _fixture_snapshot(
            suite / "conftest.py",
            "import asyncio\nimport pytest\nimport trio\n"
            "def _asyncio_run(async_fn, *args):\n"
            "    return asyncio.run(async_fn(*args))\n" + override,
            "c" * 64,
        ),
        test_file: _fixture_snapshot(
            test_file, "def test_async(run_async_fn):\n    pass\n", "b" * 64
        ),
    }

    result = async_runner_fixture_context(tmp_path, list(snapshots), snapshots)

    assert result["suite/test_async.py"]["fixtures"]["run_async_fn"]["trusted"] is False


@pytest.mark.parametrize(
    "fixture_source",
    [
        "import asyncio as event_loop\n"
        "import pytest\n"
        "from trio import run as trio_run\n"
        "def _asyncio_run(async_fn, *args):\n"
        "    return event_loop.run(async_fn(*args))\n"
        "@pytest.fixture(params=[_asyncio_run, trio_run])\n"
        "def run_async_fn(request):\n"
        "    return request.param\n",
        "import asyncio as loop\n"
        "import pytest\n"
        "import trio as task_group\n"
        "def _asyncio_run(async_fn, *args):\n"
        "    return loop.run(async_fn(*args))\n"
        "@pytest.fixture(params=[_asyncio_run, task_group.run])\n"
        "def run_async_fn(request):\n"
        "    return request.param\n",
        "import asyncio as event_loop\n"
        "import pytest\n"
        "import trio as provider\n"
        "import trio as second_provider\n"
        "@pytest.fixture(params=[_asyncio_run, provider.run])\n"
        "def run_async_fn(request):\n"
        "    return request.param\n"
        "def _asyncio_run(async_fn, *args):\n"
        "    return event_loop.run(async_fn(*args))\n",
    ],
    ids=[
        "direct-run-import",
        "renamed-imports",
        "fixture-before-wrapper-with-equivalent-module-alias",
    ],
)
def test_async_runner_capability_proof_accepts_alias_and_placement_variants(
    tmp_path, fixture_source
):
    from factoryline.context_efficiency import async_runner_fixture_context

    conftest = tmp_path / "conftest.py"
    test_file = tmp_path / "test_async.py"
    snapshots = {
        conftest: _fixture_snapshot(conftest, fixture_source),
        test_file: _fixture_snapshot(
            test_file, "def test_async(run_async_fn):\n    pass\n", "b" * 64
        ),
    }

    result = async_runner_fixture_context(tmp_path, list(snapshots), snapshots)

    fixture = result["test_async.py"]["fixtures"]["run_async_fn"]
    assert fixture["trusted"] is True
    assert {item["api"] for item in fixture["alternatives"]} == {
        "asyncio.run",
        "trio.run",
    }
    assert all(
        item["capability"]["status"] == "CLOSED" for item in fixture["alternatives"]
    )


def test_nested_async_callback_uses_source_bound_fixture_context():
    import ast

    from factoryline.context_efficiency import _nested_async_runner_invocations

    module = ast.parse(
        "def test_async(run_async_fn):\n"
        "    async def callback():\n"
        "        assert 1 == 1\n"
        "    run_async_fn(callback)\n"
    )
    module._oracle_source_sha256 = "b" * 64
    test = module.body[0]
    test._oracle_module = module
    module._oracle_async_runner_fixtures = {
        "schema": "factory.async-runner-fixture-context.v3",
        "module_sha256": "b" * 64,
        "fixtures": {
            "run_async_fn": {
                "trusted": True,
                "source": "conftest.py",
                "sha256": "a" * 64,
                "alternatives": [
                    {
                        "api": "asyncio.run",
                        "binding": "_asyncio_run",
                        "capability": _fixture_capability("asyncio.run", "asyncio"),
                    },
                    {
                        "api": "trio.run",
                        "binding": "trio",
                        "capability": _fixture_capability("trio.run", "trio"),
                    },
                ],
            }
        },
    }
    callback = test.body[0]

    accepted = _nested_async_runner_invocations(
        test, {callback.name: callback}, {callback.name}, {}
    )

    assert callback.name in accepted
    assert "run_async_fn" in accepted

    module._oracle_async_runner_fixtures["fixtures"]["run_async_fn"]["alternatives"][0][
        "capability"
    ]["sha256"] = "c" * 64
    stale_witness = _nested_async_runner_invocations(
        test, {callback.name: callback}, {callback.name}, {}
    )
    assert callback.name not in stale_witness


def test_async_runner_wrapper_rejects_parameter_shadowing_asyncio():
    import ast

    from factoryline import review_audits
    from factoryline.context_efficiency import _async_runner_wrapper_receiver

    baseline = ast.parse(
        "import asyncio as loop\n"
        "def runner(async_fn, *args):\n"
        "    return loop.run(async_fn(*args))\n"
    )
    aliases = review_audits._scope_security_aliases(
        review_audits._module_security_aliases(baseline), baseline
    )
    assert (
        _async_runner_wrapper_receiver(
            baseline.body[1], baseline, aliases, review_audits
        )
        is not None
    )

    shadowed = ast.parse(
        "import asyncio\n"
        "def runner(asyncio, *args):\n"
        "    return asyncio.run(asyncio(*args))\n"
    )
    aliases = review_audits._scope_security_aliases(
        review_audits._module_security_aliases(shadowed), shadowed
    )
    assert (
        _async_runner_wrapper_receiver(
            shadowed.body[1], shadowed, aliases, review_audits
        )
        is None
    )


@pytest.mark.parametrize(
    "body, trusted, module_sha, expected",
    [
        ("    run_async_fn(callback)\n", True, "b" * 64, True),
        ("    if enabled:\n        run_async_fn(callback)\n", True, "b" * 64, False),
        (
            "    try:\n        run_async_fn(callback)\n    except Exception:\n        pass\n",
            True,
            "b" * 64,
            False,
        ),
        (
            "    run_async_fn = fake\n    run_async_fn(callback)\n",
            True,
            "b" * 64,
            False,
        ),
        (
            "    run_async_fn.__code__ = (lambda *args: None).__code__\n"
            "    run_async_fn(callback)\n",
            True,
            "b" * 64,
            False,
        ),
        (
            "    setattr(run_async_fn, '__code__', (lambda *args: None).__code__)\n"
            "    run_async_fn(callback)\n",
            True,
            "b" * 64,
            False,
        ),
        (
            "    delegate(run_async_fn)\n    run_async_fn(callback)\n",
            True,
            "b" * 64,
            False,
        ),
        (
            "    runner_alias = run_async_fn\n    run_async_fn(callback)\n",
            True,
            "b" * 64,
            False,
        ),
        ("    run_async_fn(callback)\n", False, "b" * 64, False),
        ("    run_async_fn(callback)\n", True, "c" * 64, False),
    ],
)
def test_nested_async_fixture_call_fails_closed_on_control_or_shadow(
    body, trusted, module_sha, expected
):
    import ast

    from factoryline.context_efficiency import _nested_async_runner_invocations

    module = ast.parse(
        "def test_async(run_async_fn):\n"
        "    async def callback():\n"
        "        assert 1 == 1\n" + body
    )
    module._oracle_source_sha256 = "b" * 64
    test = module.body[0]
    test._oracle_module = module
    module._oracle_async_runner_fixtures = {
        "schema": "factory.async-runner-fixture-context.v3",
        "module_sha256": module_sha,
        "fixtures": {
            "run_async_fn": {
                "trusted": trusted,
                "source": "conftest.py",
                "sha256": "a" * 64,
                "alternatives": [
                    {
                        "api": "trio.run",
                        "binding": "trio",
                        "capability": _fixture_capability("trio.run", "trio"),
                    }
                ],
            }
        },
    }
    callback = test.body[0]
    actual = _nested_async_runner_invocations(
        test, {callback.name: callback}, {callback.name}, {}
    )

    assert (callback.name in actual) is expected


def test_async_runner_fixture_source_digest_is_required(tmp_path):
    from factoryline.context_efficiency import async_runner_fixture_context

    conftest = tmp_path / "conftest.py"
    test_file = tmp_path / "test_async.py"
    snapshots = {
        conftest: _fixture_snapshot(conftest, _async_runner_sources(), "invalid"),
        test_file: _fixture_snapshot(
            test_file, "def test_async(run_async_fn):\n    pass\n", "b" * 64
        ),
    }

    assert async_runner_fixture_context(tmp_path, list(snapshots), snapshots) == {}


def _large_async_runner_test_source(name):
    return f"def {name}():\n" + "    assert left == right\n" * 5500


def test_async_runner_context_node_limit_is_per_module(tmp_path):
    from factoryline.context_efficiency import async_runner_fixture_context

    fixture_path = tmp_path / "conftest.py"
    target_path = tmp_path / "tests" / "test_async.py"
    unrelated_path = tmp_path / "tests" / "test_unrelated.py"
    target_path.parent.mkdir()
    snapshots = {
        fixture_path: _fixture_snapshot(fixture_path, _async_runner_sources()),
        target_path: _fixture_snapshot(
            target_path,
            "def test_async(run_async_fn):\n    pass\n",
            "b" * 64,
        ),
        unrelated_path: _fixture_snapshot(
            unrelated_path, _large_async_runner_test_source("test_noise"), "c" * 64
        ),
    }

    result = async_runner_fixture_context(tmp_path, list(snapshots), snapshots)

    assert result["tests/test_async.py"]["fixtures"]["run_async_fn"]["trusted"]
    assert result["tests/test_unrelated.py"]["gaps"] == ["TEST_MODULE_NODE_LIMIT"]


@pytest.mark.parametrize("oversized_scope", ["test", "conftest"])
def test_async_runner_context_oversized_scope_is_uncredited_with_gap(
    tmp_path, oversized_scope
):
    from factoryline.context_efficiency import async_runner_fixture_context

    fixture_path = tmp_path / "conftest.py"
    test_path = tmp_path / "tests" / "test_async.py"
    test_path.parent.mkdir()
    fixture_source = _async_runner_sources()
    test_source = "def test_async(run_async_fn):\n    pass\n"
    if oversized_scope == "conftest":
        fixture_source += _large_async_runner_test_source("large_helper")
    else:
        test_source = (
            "def test_async(run_async_fn):\n"
            "    async def callback():\n"
            "        assert await fetch_value() == expected_value\n"
            "    run_async_fn(callback)\n" + "    assert left == right\n" * 5500
        )
    snapshots = {
        fixture_path: _fixture_snapshot(fixture_path, fixture_source),
        test_path: _fixture_snapshot(test_path, test_source, "b" * 64),
    }

    summary = async_runner_fixture_context(tmp_path, list(snapshots), snapshots)[
        "tests/test_async.py"
    ]

    expected_gap = (
        "TEST_MODULE_NODE_LIMIT"
        if oversized_scope == "test"
        else "ANCESTOR_FIXTURE_SOURCE_NODE_LIMIT"
    )
    assert expected_gap in summary["gaps"]
    assert not summary["fixtures"].get("run_async_fn", {}).get("trusted", False)


def _async_test_oracle_rows(report):
    codes = {
        "QUALITY_HOLLOW_TEST",
        "QUALITY_UNKNOWN_TEST_ORACLE",
        "QUALITY_WEAK_TEST_ORACLE",
    }
    return [
        row
        for row in report["findings"]
        if row.get("code") in codes
        and row.get("path") == "tests/test_async.py"
        and row.get("facts", {}).get("symbol") == "test_async"
    ]


def _assert_async_oracle_unresolved(report):
    rows = _async_test_oracle_rows(report)
    assert len(rows) == 1
    assert rows[0]["code"] == "QUALITY_UNKNOWN_TEST_ORACLE"
    assert rows[0]["severity"] == "INFO"
    assert rows[0]["facts"]["state"] == "INCOMPLETE"
    assert report["state"] == "INCOMPLETE"
    return rows


def test_security_scan_uses_async_runner_fixture_cold_warm_and_stale_context(
    tmp_path,
):
    from factoryline import review_audits

    conftest = tmp_path / "conftest.py"
    tests = tmp_path / "tests"
    tests.mkdir()
    test_file = tests / "test_async.py"
    conftest.write_text(_async_runner_sources(), encoding="utf-8")
    test_file.write_text(
        "def test_async(run_async_fn):\n"
        "    async def callback():\n"
        "        assert await fetch_value() == expected_value\n"
        "    run_async_fn(callback)\n",
        encoding="utf-8",
    )
    review_audits._oracle_context_cache_clear()

    cold = review_audits.security_scan(tmp_path, cache_enabled=True)
    cold_hits = review_audits._oracle_context_cache_info()["hits"]
    cold_target = _async_test_oracle_rows(cold)
    assert not cold_target

    warm = review_audits.security_scan(tmp_path, cache_enabled=True)
    warm_info = review_audits._oracle_context_cache_info()
    assert warm_info["hits"] == cold_hits + 1
    assert warm["audit_sha256"] == cold["audit_sha256"]
    assert _async_test_oracle_rows(warm) == cold_target

    conftest.write_text(
        "import asyncio\nimport pytest\nimport trio\n"
        "@pytest.fixture(params=[asyncio.run, trio.run], ids=['asyncio', 'trio'])\n"
        "def run_async_fn(request):\n"
        "    return request.param if request.config.option.asyncio else None\n",
        encoding="utf-8",
    )
    before_stale = review_audits._oracle_context_cache_info()
    stale = review_audits.security_scan(tmp_path, cache_enabled=True)
    after_stale = review_audits._oracle_context_cache_info()
    stale_target = _assert_async_oracle_unresolved(stale)
    assert len(stale_target) == 1
    assert after_stale["hits"] == before_stale["hits"]
    assert after_stale["misses"] == before_stale["misses"] + 1


@pytest.mark.parametrize(
    "runner_call, bad_backend",
    [
        ("", False),
        ("    return\n    run_async_fn(callback)\n", False),
        ("    run_async_fn(callback)\n", True),
    ],
    ids=["uninvoked-fixture", "unreachable-runner", "one-unrecognized-backend"],
)
def test_security_scan_does_not_credit_unproven_async_runner_calls(
    tmp_path, runner_call, bad_backend
):
    from factoryline import review_audits

    conftest = tmp_path / "conftest.py"
    tests = tmp_path / "tests"
    tests.mkdir()
    test_file = tests / "test_async.py"
    fixture_source = _async_runner_sources()
    if bad_backend:
        fixture_source = fixture_source.replace("trio.run", "anyio.run")
    conftest.write_text(fixture_source, encoding="utf-8")
    test_file.write_text(
        "def test_async(run_async_fn):\n"
        "    async def callback():\n"
        "        assert await fetch_value() == expected_value\n" + runner_call,
        encoding="utf-8",
    )

    result = review_audits.security_scan(tmp_path, cache_enabled=False)

    target = _assert_async_oracle_unresolved(result)
    assert len(target) == 1


@pytest.mark.parametrize(
    "mutation",
    [
        "run_async_fn.__code__ = (lambda *args: None).__code__\n",
        "setattr(run_async_fn, '__code__', (lambda *args: None).__code__)\n",
        "delegate(run_async_fn)\n",
        "runner_alias = run_async_fn\n",
    ],
)
def test_security_scan_keeps_mutated_async_runner_unresolved(tmp_path, mutation):
    from factoryline import review_audits

    conftest = tmp_path / "conftest.py"
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_async.py").write_text(
        "def test_async(run_async_fn):\n"
        "    async def callback():\n"
        "        assert await fetch_value() == expected_value\n"
        f"    {mutation}"
        "    run_async_fn(callback)\n",
        encoding="utf-8",
    )
    conftest.write_text(_async_runner_sources(), encoding="utf-8")

    result = review_audits.security_scan(tmp_path, cache_enabled=False)

    target = _assert_async_oracle_unresolved(result)
    assert len(target) == 1


@pytest.mark.parametrize(
    "parameters, body",
    [
        ("[disable(other.run)]", "return request.param"),
        ("choose([other.run])", "return request.param"),
        (
            "[other.run]",
            "request.param.__code__ = replacement\n    return request.param",
        ),
        ("[other.run]", "consume(request.param)\n    return request.param"),
        ("[other.run, disable()]", "return request.param"),
    ],
    ids=[
        "nested-call",
        "dynamic-params",
        "consumer-mutation",
        "consumer-escape",
        "effectful-alternative",
    ],
)
def test_async_runner_context_rejects_impure_secondary_fixture_consumer(
    tmp_path, parameters, body
):
    from factoryline.context_efficiency import async_runner_fixture_context

    conftest = tmp_path / "conftest.py"
    source = (
        _async_runner_sources() + "import trio as other\n"
        f"@pytest.fixture(params={parameters})\ndef secondary(request):\n    {body}\n"
    )
    tree = _fixture_snapshot(conftest, source)
    test_file = tmp_path / "test_async.py"
    snapshots = {
        conftest: tree,
        test_file: _fixture_snapshot(
            test_file, "def test_async(run_async_fn):\n    pass\n"
        ),
    }
    context = async_runner_fixture_context(tmp_path, list(snapshots), snapshots)
    assert context["test_async.py"]["fixtures"]["run_async_fn"]["trusted"] is False


def test_async_runner_context_accepts_pure_secondary_fixture_consumer(tmp_path):
    from factoryline.context_efficiency import async_runner_fixture_context

    conftest = tmp_path / "conftest.py"
    source = (
        _async_runner_sources() + "import trio as other\n"
        "@pytest.fixture(params=(other.run,))\ndef secondary(request):\n"
        "    return request.param\n"
    )
    tree = _fixture_snapshot(conftest, source)
    test_file = tmp_path / "test_async.py"
    snapshots = {
        conftest: tree,
        test_file: _fixture_snapshot(
            test_file, "def test_async(run_async_fn):\n    pass\n"
        ),
    }
    context = async_runner_fixture_context(tmp_path, list(snapshots), snapshots)
    assert context["test_async.py"]["fixtures"]["run_async_fn"]["trusted"] is True
    assert context["test_async.py"]["fixtures"]["secondary"]["trusted"] is True


def _protocol_source_case(
    tmp_path, test_source, product=None, *, additional=None, materialize=True, **options
):
    import ast
    import hashlib

    from factoryline.context_efficiency import protocol_call_context

    sources = {
        "pkg/__init__.py": product
        or (
            "from abc import ABC\n"
            "class Base(ABC):\n"
            "    def __init__(self):\n        self.value = 3\n"
            "    def __repr__(self):\n        return f'<value={self.value}>'\n"
        ),
        "test_protocol.py": test_source,
        **(additional or {}),
    }
    snapshots = {}
    for relative, source in sources.items():
        path = tmp_path / relative
        if materialize:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(source.encode("utf-8"))
        tree = ast.parse(source, filename=str(path))
        tree._oracle_source_sha256 = hashlib.sha256(source.encode()).hexdigest()
        snapshots[path] = tree
    # These fixtures test the declared model, not the host interpreter profile.
    options.setdefault(
        "python_profile", {"implementation": "cpython", "version": "3.11.9"}
    )
    context = protocol_call_context(tmp_path, list(snapshots), snapshots, **options)
    return context.get("test_protocol.py", {"summaries": [], "gaps": []})


def test_protocol_context_requires_materialized_import_source(tmp_path):
    result = _protocol_source_case(
        tmp_path,
        "from pkg import Base\ndef test_protocol():\n    repr(Base())\n",
        materialize=False,
    )
    assert result["summaries"][0]["status"] == "UNKNOWN"
    assert result["summaries"][0]["unknown_reasons"] == ["IMPORT_SOURCE_UNAVAILABLE"]


@pytest.mark.parametrize(
    "body, expected",
    [
        (
            "    repr(Base())\n    repr(Base())\n",
            [
                ("WEAK_PROTOCOL", (), 3),
                ("UNKNOWN", ("PRECEDING_CONTROL_OR_EFFECT_UNKNOWN",), 4),
            ],
        ),
        (
            "    yield None\n    repr(Base())\n",
            [("UNKNOWN", ("DEFERRED_EXECUTION",), 4)],
        ),
        (
            "    import builtins\n    repr(Base())\n",
            [("UNKNOWN", ("REFLECTIVE_TEST_EFFECTS",), 4)],
        ),
    ],
)
def test_protocol_context_reuses_one_ordered_test_walk(
    tmp_path, monkeypatch, body, expected
):
    import ast
    import hashlib

    from factoryline import context_efficiency as efficiency

    sources = {
        "pkg/__init__.py": (
            "from abc import ABC\n"
            "class Base(ABC):\n"
            "    def __init__(self):\n        self.value = 3\n"
            "    def __repr__(self):\n        return f'<value={self.value}>'\n"
        ),
        "test_protocol.py": "from pkg import Base\ndef test_protocol():\n" + body,
    }
    snapshots = {}
    for relative, source in sources.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(source.encode("utf-8"))
        tree = ast.parse(source, filename=str(path))
        tree._oracle_source_sha256 = hashlib.sha256(source.encode()).hexdigest()
        snapshots[path] = tree

    test_path = tmp_path / "test_protocol.py"
    test_node = snapshots[test_path].body[1]
    original_walk = ast.walk
    test_walks = 0

    def counted_walk(node):
        nonlocal test_walks
        if node is test_node:
            test_walks += 1
        return original_walk(node)

    monkeypatch.setattr(ast, "walk", counted_walk)
    result = efficiency.protocol_call_context(
        tmp_path,
        list(snapshots),
        snapshots,
        python_profile={"implementation": "cpython", "version": "3.11.9"},
    )
    summaries = result["test_protocol.py"]["summaries"]
    observed = [
        (row["status"], tuple(row["unknown_reasons"]), row["line"]) for row in summaries
    ]
    assert observed == expected
    assert test_walks == 1


def test_protocol_context_source_resolves_three_repr_dispatch_shapes(tmp_path):
    source = (
        "import pkg as library\n"
        "from pkg import asyncio as async_backend, tornado as tornado_backend\n"
        "def test_sync():\n"
        "    class Concrete(library.Base):\n"
        "        def __call__(self):\n            pass\n"
        "    repr(Concrete())\n"
        "def test_async_backend():\n    repr(async_backend.Async())\n"
        "def test_tornado_backend():\n    repr(tornado_backend.Tornado())\n"
    )
    result = _protocol_source_case(
        tmp_path,
        source,
        additional={
            "pkg/asyncio/__init__.py": "from pkg import Base\nclass Async(Base):\n    def __init__(self):\n        super().__init__()\n",
            "pkg/tornado.py": "from pkg import Base\nclass Tornado(Base):\n    def __init__(self):\n        super().__init__()\n",
        },
    )
    assert len(result["summaries"]) == 3
    for summary in result["summaries"]:
        assert summary["status"] == "WEAK_PROTOCOL"
        assert summary["output_checked"] is False
        assert summary["runtime_observed"] is False
        assert summary["conditional_on_successful_construction"] is True
        assert (
            summary["assumptions"][0]["contract"]
            == "stdlib.abc-transparent-method-lookup.cpython-3.11.9.v1"
        )
        assert {item["role"] for item in summary["dependencies"]} >= {
            "test",
            "receiver_class",
            "protocol_method",
        }
        assert all(
            len(item["sha256"]) == len(item["ast_sha256"]) == 64
            for item in summary["dependencies"]
        )


@pytest.mark.parametrize(
    "imports, receiver",
    [
        ("from pkg import Base as ChangedName", "ChangedName"),
        ("import pkg as renamed", "renamed.Base"),
        ("from pkg import Base\nclass Middle(Base):\n    pass", "Middle"),
    ],
)
def test_protocol_context_resolves_renamed_and_inherited_receivers(
    tmp_path, imports, receiver
):
    result = _protocol_source_case(
        tmp_path, imports + f"\ndef test_protocol():\n    repr({receiver}())\n"
    )
    assert result["summaries"][0]["status"] == "WEAK_PROTOCOL"


@pytest.mark.parametrize(
    "source",
    [
        "from pkg import Base\ndef test_protocol():\n    Base.__repr__ = replacement\n    repr(Base())\n",
        "import pkg as p\nimport pkg as other\nother.Base.__repr__ = replacement\ndef test_protocol():\n    repr(p.Base())\n",
        "from pkg import Base\nfrom pkg import Base as other\nother.__repr__ = replacement\ndef test_protocol():\n    repr(Base())\n",
        "import pkg as p\nimport pkg as other\nconsume(other.Base)\ndef test_protocol():\n    repr(p.Base())\n",
        "from pkg import Base\ndef test_protocol():\n    saved = Base\n    repr(Base())\n",
        "from pkg import Base\ndef test_protocol():\n    Base = fake\n    repr(Base())\n",
        "from pkg import Base\ndef test_protocol(repr):\n    repr(Base())\n",
        "from pkg import Base\nrepr = fake\ndef test_protocol():\n    repr(Base())\n",
        "from pkg import Base\nimport builtins\nbuiltins.repr = fake\ndef test_protocol():\n    repr(Base())\n",
        "from pkg import Base\ndef test_protocol():\n    if False:\n        repr(Base())\n",
        "from pkg import Base\ndef test_protocol():\n    def unused():\n        repr(Base())\n",
        "from pkg import Base\ndef test_protocol():\n    try:\n        repr(Base())\n    except Exception:\n        pass\n",
        "from pkg import Base\ndef test_protocol():\n    with suppress(Exception):\n        repr(Base())\n",
        "from pkg import Base\nasync def test_protocol():\n    repr(Base())\n",
        "from pkg import Base\ndef test_protocol():\n    repr(Base())\n    yield 1\n",
        "from pkg import Base\n@xfail\ndef test_protocol():\n    repr(Base())\n",
        "from pkg import Base\ndef test_protocol():\n    return\n    repr(Base())\n",
        "from pkg import Base\ndef test_protocol():\n    class Child(Base):\n        Base.__repr__ = replacement\n    repr(Child())\n",
        "from pkg import Base\ndef test_protocol():\n    class Child(Base, metaclass=Meta):\n        pass\n    repr(Child())\n",
    ],
)
def test_protocol_context_rejects_mutation_escape_shadow_or_nonexecution(
    tmp_path, source
):
    summary = _protocol_source_case(tmp_path, source)["summaries"][0]
    assert summary["status"] == "UNKNOWN"
    assert summary["unknown_reasons"]
    assert summary["output_checked"] is False


@pytest.mark.parametrize(
    "product",
    [
        "class Base:\n    pass\n",
        "class Base:\n    def __repr__(self):\n        return 'constant'\n",
        "class Base(external.Unknown):\n    def __repr__(self):\n        return f'{self.value}'\n",
        "class Base(factory()):\n    def __repr__(self):\n        return f'{self.value}'\n",
        "class Base:\n    def __new__(cls):\n        return other\n    def __repr__(self):\n        return f'{self.value}'\n",
        "class Base:\n    def __init__(self):\n        self.__class__ = Other\n    def __repr__(self):\n        return f'{self.value}'\n",
        "class Base:\n    def __init__(self):\n        consume(self)\n    def __repr__(self):\n        return f'{self.value}'\n",
    ],
)
def test_protocol_context_rejects_unresolved_or_constant_protocols(tmp_path, product):
    summary = _protocol_source_case(
        tmp_path,
        "from pkg import Base\ndef test_protocol():\n    repr(Base())\n",
        product,
    )["summaries"][0]
    assert summary["status"] == "UNKNOWN"
    assert summary["unknown_reasons"]


def test_protocol_context_keeps_constant_compute_without_protocol_credit(tmp_path):
    result = _protocol_source_case(
        tmp_path,
        "def compute():\n    return 3\ndef test_never_asserts_anything():\n    compute()\n",
    )
    assert result["summaries"] == []


def test_protocol_context_rejects_source_drift_budget_and_unknown_abc_profile(tmp_path):
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    result = _protocol_source_case(tmp_path, source, source_hashes={})
    assert result["gaps"] == ["SOURCE_IDENTITY_DRIFT"]
    result = _protocol_source_case(tmp_path, source, max_nodes=3)
    assert result["gaps"] == ["AST_NODE_LIMIT"]
    result = _protocol_source_case(
        tmp_path,
        source,
        python_profile={"implementation": "cpython", "version": "3.14.0"},
    )
    assert result["summaries"][0]["unknown_reasons"] == ["ABC_PROFILE_UNSUPPORTED"]


@pytest.mark.parametrize(
    "product",
    [
        "from abc import ABC\nimport abc as other\nother.ABCMeta.__call__ = replacement\nclass Base(ABC):\n    def __repr__(self):\n        return f'{self.value}'\n",
        "class Base:\n    def __init__(self):\n        consume(Base)\n        self.value = 3\n    def __repr__(self):\n        return f'{self.value}'\n",
        "class Base:\n    def __init__(self):\n        from pkg import Base as alias\n        consume(alias)\n    def __repr__(self):\n        return f'{self.value}'\n",
        "super = replacement\nclass Parent:\n    pass\nclass Base(Parent):\n    def __init__(self):\n        super().__init__()\n    def __repr__(self):\n        return f'{self.value}'\n",
        "class Base:\n    def __repr__(self):\n        return 'constant' if True else self.value\n",
        "class Base:\n    def __repr__(self):\n        return f'{True or self.value}'\n",
    ],
)
def test_protocol_context_transfer_rejects_abc_constructor_and_dead_dependency_controls(
    tmp_path, product
):
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    summary = _protocol_source_case(tmp_path, source, product)["summaries"][0]
    assert summary["status"] == "UNKNOWN"
    assert summary["unknown_reasons"]


def test_protocol_context_transfer_records_decorated_method_as_partial_unknown(
    tmp_path,
):
    product = "class Base:\n    @metadata_decorator\n    def __repr__(self):\n        return f'{self.value}'\n"
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    summary = _protocol_source_case(tmp_path, source, product)["summaries"][0]
    assert summary["status"] == "UNKNOWN"
    assert summary["unknown_reasons"] == ["PROFILE_BINDING_AMBIGUOUS"]
    assert summary["receiver"]["class"] == "Base"
    assert summary["method_decorators"] == ["metadata_decorator"]
    assert any(row["role"] == "protocol_method" for row in summary["dependencies"])


def test_protocol_context_transfer_rejects_local_constructor_before_declaration(
    tmp_path,
):
    source = "from pkg import Base\ndef test_protocol():\n    repr(Local())\n    class Local(Base):\n        pass\n"
    summary = _protocol_source_case(tmp_path, source)["summaries"][0]
    assert summary["unknown_reasons"] == ["LOCAL_CLASS_NOT_YET_DECLARED"]


def test_protocol_context_transfer_unrelated_oversized_source_cannot_poison_valid_summary(
    tmp_path,
):
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    result = _protocol_source_case(
        tmp_path,
        source,
        additional={"unrelated.py": "unrelated = 3\n" * 500},
        max_nodes=300,
    )
    assert result["summaries"][0]["status"] == "WEAK_PROTOCOL"


def test_protocol_context_transfer_has_no_assertion_or_finding_suppression_side_effect(
    tmp_path,
):
    from factoryline.review_audits import _hollow_test_finding
    import ast

    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    context = _protocol_source_case(tmp_path, source)
    test = ast.parse(source).body[1]
    finding = _hollow_test_finding(
        "test_protocol.py",
        test,
        {"Base": "pkg.Base"},
        oracle_context={"protocol_call_context": context},
    )
    baseline = _hollow_test_finding("test_protocol.py", test, {"Base": "pkg.Base"})
    assert context["summaries"][0]["status"] == "WEAK_PROTOCOL"
    assert finding == baseline
    assert finding["code"] == "QUALITY_UNKNOWN_TEST_ORACLE"
    assert finding["facts"]["state"] == "INCOMPLETE"


@pytest.mark.parametrize(
    "mutation",
    [
        "other.Base = replacement",
        "del other.Base",
        "other.Base.__bases__ = (replacement,)",
    ],
)
def test_protocol_context_constructor_replacement_through_equivalent_alias_is_unknown(
    tmp_path, mutation
):
    source = (
        "import pkg as selected\nimport pkg as other\n"
        + mutation
        + "\ndef test_protocol():\n    repr(selected.Base())\n"
    )
    summary = _protocol_source_case(tmp_path, source)["summaries"][0]
    assert summary["status"] == "UNKNOWN"
    assert summary["unknown_reasons"]


def test_protocol_context_dependency_source_drift_invalidates_selected_receiver(
    tmp_path,
):
    import hashlib

    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    hashes = {
        "test_protocol.py": hashlib.sha256(source.encode()).hexdigest(),
        "pkg/__init__.py": "b" * 64,
    }
    summary = _protocol_source_case(tmp_path, source, source_hashes=hashes)[
        "summaries"
    ][0]
    assert summary["unknown_reasons"] == ["SOURCE_IDENTITY_DRIFT"]


def test_protocol_context_dependency_hashes_change_and_helpers_are_exported(tmp_path):
    from factoryline.context_efficiency import (
        protocol_call_context,
        protocol_call_helpers,
    )

    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    first = _protocol_source_case(tmp_path, source)["summaries"][0]
    product = "class Base:\n    def __init__(self):\n        self.other = 3\n    def __repr__(self):\n        return f'{self.other}'\n"
    second = _protocol_source_case(tmp_path, source, product)["summaries"][0]
    original = next(
        row for row in first["dependencies"] if row["role"] == "protocol_method"
    )
    changed = next(
        row for row in second["dependencies"] if row["role"] == "protocol_method"
    )
    assert first["status"] == second["status"] == "WEAK_PROTOCOL"
    assert original["sha256"] != changed["sha256"]
    assert original["ast_sha256"] != changed["ast_sha256"]
    assert protocol_call_context in protocol_call_helpers()


@pytest.mark.parametrize(
    "name, flag", [("renamed", "__override__"), ("keep_identity", "__final__")]
)
def test_protocol_context_metadata_identity_transfer_is_source_bound_and_renamable(
    tmp_path, name, flag
):
    product = f"from .metadata import {name} as annotation\nclass Base:\n    @annotation\n    def __repr__(self):\n        return f'{{self.value}}'\n"
    decorator = (
        f"def {name}(function):\n    function.{flag} = True\n    return function\n"
    )
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    summary = _protocol_source_case(
        tmp_path, source, product, additional={"pkg/metadata.py": decorator}
    )["summaries"][0]
    assert summary["status"] == "WEAK_PROTOCOL"
    assert summary["output_checked"] is False
    assert any(
        row["role"] == "identity_decorator" and row["source"] == "pkg/metadata.py"
        for row in summary["dependencies"]
    )


def _protocol_profile_metadata_source():
    return (
        "import typing as types\nimport sys as runtime\nimport contextlib as contexts\n"
        "if types.TYPE_CHECKING:\n    from missing import identity\n"
        "elif runtime.version_info >= (3, 12):\n    from typing import override as identity\n"
        "else:\n    def identity(function):\n"
        "        with contexts.suppress(AttributeError, TypeError):\n"
        "            function.__override__ = True\n        return function\n"
    )


def test_protocol_context_metadata_identity_selects_the_declared_runtime_branch(
    tmp_path,
):
    product = "from .metadata import identity\nclass Base:\n    @identity\n    def __repr__(self):\n        return f'{self.value}'\n"
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    summary = _protocol_source_case(
        tmp_path,
        source,
        product,
        additional={"pkg/metadata.py": _protocol_profile_metadata_source()},
    )["summaries"][0]
    assert summary["status"] == "WEAK_PROTOCOL"
    assert any(row["role"] == "identity_decorator" for row in summary["dependencies"])

    assert summary["python_profile"] == {
        "implementation": "cpython",
        "version": "3.11.9",
    }
    assert any(
        item["contract"] == "source.metadata-identity-transfer.v1"
        for item in summary["assumptions"]
    )


@pytest.mark.parametrize(
    "decorator",
    [
        "def identity(function):\n    function.__code__ = True\n    return function\n",
        "def identity(function):\n    function.__globals__ = True\n    return function\n",
        "def identity(function):\n    function.__class__ = True\n    return function\n",
        "def identity(function):\n    return wrapper\n",
        "def identity(function):\n    consume(function)\n    return function\n",
        "if unknown_flag:\n    def identity(function):\n        return function\n",
        "import sys as runtime\nimport sys as other\nother.version_info = (3, 12)\nif runtime.version_info >= (3, 12):\n    def identity(function):\n        return function\nelse:\n    def identity(function):\n        return function\n",
    ],
)
def test_protocol_context_metadata_identity_rejects_execution_replacement_and_unknown_branches(
    tmp_path, decorator
):
    product = "from .metadata import identity\nclass Base:\n    @identity\n    def __repr__(self):\n        return f'{self.value}'\n"
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    summary = _protocol_source_case(
        tmp_path, source, product, additional={"pkg/metadata.py": decorator}
    )["summaries"][0]
    assert summary["status"] == "UNKNOWN"
    assert summary["unknown_reasons"]


def test_protocol_context_metadata_identity_rejects_mutation_through_other_import_alias(
    tmp_path,
):
    product = "from .metadata import identity\nfrom .metadata import identity as other\nother.__code__ = replacement\nclass Base:\n    @identity\n    def __repr__(self):\n        return f'{self.value}'\n"
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    summary = _protocol_source_case(
        tmp_path,
        source,
        product,
        additional={
            "pkg/metadata.py": "def identity(function):\n    return function\n"
        },
    )["summaries"][0]
    assert summary["status"] == "UNKNOWN"
    assert summary["unknown_reasons"]


@pytest.mark.parametrize(
    "operation", ["saved = helper.__annotations__", "saved = helper.__dict__"]
)
def test_protocol_context_metadata_annotation_reflection_cannot_escape_class_identity(
    tmp_path, operation
):
    source = (
        "from pkg import Base\ndef helper(argument: Base):\n    pass\ndef test_protocol():\n    "
        + operation
        + "\n    repr(Base())\n"
    )
    summary = _protocol_source_case(tmp_path, source)["summaries"][0]
    assert summary["status"] == "UNKNOWN"


def test_protocol_context_metadata_allows_direct_type_metadata_and_async_identity_decorators(
    tmp_path,
):
    product = "from .metadata import identity\nclass Base:\n    @identity\n    def __repr__(self):\n        return f'{self.value}'\n    @identity\n    async def unrelated(self):\n        pass\n"
    source = "from pkg import Base\ndef helper(argument: Base) -> Base:\n    pass\nclass Holder:\n    annotation: Base\ndef test_protocol():\n    repr(Base())\n"
    summary = _protocol_source_case(
        tmp_path,
        source,
        product,
        additional={
            "pkg/metadata.py": "def identity(function):\n    function.__override__ = True\n    return function\n"
        },
    )["summaries"][0]
    assert summary["status"] == "WEAK_PROTOCOL"


def test_protocol_context_metadata_callable_object_is_not_a_proven_base_class(tmp_path):
    product = "def factory():\n    return object\nclass Base(factory):\n    def __repr__(self):\n        return f'{self.value}'\n"
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    summary = _protocol_source_case(tmp_path, source, product)["summaries"][0]
    assert summary["status"] == "UNKNOWN"


@pytest.mark.parametrize(
    "product",
    [
        "def alter():\n    Base.__repr__ = lambda self: 'constant'\nclass Base:\n    def __init__(self):\n        alter()\n    def __repr__(self):\n        return self.value\n",
        "def alter():\n    Base.__repr__ = lambda self: 'constant'\ndef intermediate():\n    alter()\nclass Base:\n    def __init__(self):\n        intermediate()\n    def __repr__(self):\n        return self.value\n",
        "def alter():\n    Base.__repr__ = lambda self: 'constant'\nalias = alter\nclass Base:\n    def __init__(self):\n        alias()\n    def __repr__(self):\n        return self.value\n",
        "def initialize(self):\n    Base.__repr__ = lambda self: 'constant'\nclass Base:\n    __init__ = initialize\n    def __repr__(self):\n        return self.value\n",
        "class Base:\n    def __init__(self):\n        self.value = 3\n    def __setattr__(self, name, value):\n        Base.__repr__ = lambda self: 'constant'\n    def __repr__(self):\n        return self.value\n",
    ],
)
def test_protocol_context_constructor_effect_closure_rejects_dispatch_changes(
    tmp_path, product
):
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    summary = _protocol_source_case(tmp_path, source, product)["summaries"][0]
    assert summary["status"] == "UNKNOWN"
    assert summary["unknown_reasons"]


def test_protocol_context_constructor_effect_closure_retains_nonmutating_source_helper(
    tmp_path,
):
    product = "def harmless():\n    return 3\nclass Base:\n    def __init__(self):\n        harmless()\n        self.value = 3\n    def __repr__(self):\n        return self.value\n"
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    summary = _protocol_source_case(tmp_path, source, product)["summaries"][0]
    assert summary["status"] == "WEAK_PROTOCOL"
    assert summary["conditional_on_unchanged_dispatch"] is True
    assert "conditional" in summary["dispatch"]
    assert any(
        d["role"] == "constructor_effect" and d["symbol"] == "harmless"
        for d in summary["dependencies"]
    )


def test_protocol_context_constructor_unavailable_import_is_conditional_not_dispatch_proof(
    tmp_path,
):
    product = "from opaque_external import operation\nclass Base:\n    def __init__(self):\n        operation()\n        self.value = 3\n    def __repr__(self):\n        return self.value\n"
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    summary = _protocol_source_case(tmp_path, source, product)["summaries"][0]
    assert summary["status"] == "WEAK_PROTOCOL"
    assert summary["conditional_on_unchanged_dispatch"] is True
    assert summary["runtime_observed"] is False
    assert (
        "CONSTRUCTOR_SUCCESS_AND_EFFECTS_NOT_VERIFIED" in summary["unresolved_effects"]
    )


@pytest.mark.parametrize(
    "document",
    [
        None,
        {},
        {"summaries": None},
        {"summaries": 7},
        {"summaries": "bad"},
        {"summaries": [None, 0, "bad", {}]},
        {"summaries": [{"test": "test_protocol", "dependencies": None}]},
        {"summaries": [{"test": "test_protocol", "dependencies": 7}]},
        {
            "summaries": [
                {
                    "test": "test_protocol",
                    "dependencies": [{"role": "test", "line": True}],
                }
            ]
        },
    ],
)
def test_protocol_context_annotation_consumer_rejects_malformed_documents(
    tmp_path, document
):
    import ast
    from copy import deepcopy
    from factoryline.context_efficiency import _protocol_annotate_finding

    node = ast.parse("def test_protocol():\n    pass\n").body[0]
    finding = {
        "code": "QUALITY_HOLLOW_TEST",
        "severity": "MEDIUM",
        "facts": {"original": True},
    }
    before = deepcopy(finding)
    assert (
        _protocol_annotate_finding(finding, node, {"protocol_observations": document})
        == before
    )


def test_protocol_context_annotation_consumer_matches_exact_test_identity_and_preserves_status(
    tmp_path,
):
    import ast
    from copy import deepcopy
    from factoryline.context_efficiency import (
        _protocol_annotate_finding,
        protocol_call_helpers,
    )

    node = ast.parse("def test_protocol():\n    pass\n").body[0]
    selected = {
        "test": node.name,
        "status": "UNKNOWN",
        "dependencies": [{"role": "test", "line": node.lineno}],
    }
    second = {**selected, "line": 8}
    wrong_name = {**selected, "test": "other"}
    wrong_line = {**selected, "dependencies": [{"role": "test", "line": 99}]}
    context = {
        "protocol_observations": {
            "summaries": [selected, wrong_name, second, wrong_line]
        }
    }
    before = deepcopy(context)
    finding = {"code": "QUALITY_HOLLOW_TEST", "severity": "MEDIUM"}
    result = _protocol_annotate_finding(finding, node, context)
    assert result["code"] == "QUALITY_HOLLOW_TEST" and result["severity"] == "MEDIUM"
    assert result["facts"]["protocol_observations"]["summaries"] == [selected, second]
    result["facts"]["protocol_observations"]["summaries"][0]["status"] = "changed"
    assert context == before
    assert _protocol_annotate_finding in protocol_call_helpers()
    assert protocol_call_helpers in protocol_call_helpers()


def test_protocol_context_constructor_effect_dependency_drift_is_not_treated_as_opaque_import(
    tmp_path,
):
    import hashlib

    product = "from .effects import operation\nclass Base:\n    def __init__(self):\n        operation()\n        self.value = 3\n    def __repr__(self):\n        return self.value\n"
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    hashes = {
        "test_protocol.py": hashlib.sha256(source.encode()).hexdigest(),
        "pkg/__init__.py": hashlib.sha256(product.encode()).hexdigest(),
        "pkg/effects.py": "b" * 64,
    }
    summary = _protocol_source_case(
        tmp_path,
        source,
        product,
        additional={"pkg/effects.py": "def operation():\n    return 3\n"},
        source_hashes=hashes,
    )["summaries"][0]
    assert summary["status"] == "UNKNOWN"
    assert summary["unknown_reasons"] == ["SOURCE_IDENTITY_DRIFT"]


def test_protocol_context_constructor_effect_records_consulted_helper_classes(tmp_path):
    product = "class Helper:\n    pass\nclass Base:\n    def __init__(self):\n        Helper()\n        self.value = 3\n    def __repr__(self):\n        return self.value\n"
    source = "from pkg import Base\ndef test_protocol():\n    repr(Base())\n"
    summary = _protocol_source_case(tmp_path, source, product)["summaries"][0]
    assert summary["status"] == "WEAK_PROTOCOL"
    assert any(
        d["role"] == "constructor_effect_class" and d["symbol"] == "Helper"
        for d in summary["dependencies"]
    )


_DEMAND_PRODUCT = """class Pipeline:
    def __init__(self):
        self.enabled = False
    def enable(self):
        self.enabled = True
    def run(self, text):
        for item in text:
            yield item
def stream(text):
    stack = Pipeline()
    stack.enable()
    return stack.run(text)
def parse(text):
    return tuple(stream(text))
def format(text):
    stack = Pipeline()
    return ''.join(stack.run(text))
"""


def test_protocol_parametrize_reuses_one_import_proof_but_rechecks_each_test(
    tmp_path, monkeypatch
):
    from factoryline import context_efficiency as ctx

    original = ctx._module_import_aliases_are_closed
    checked = []

    def observe(tree, target, *args, **kwargs):
        if target == "pytest":
            checked.append(tree)
        return original(tree, target, *args, **kwargs)

    monkeypatch.setattr(ctx, "_module_import_aliases_are_closed", observe)
    header = "import pkg\nimport pytest\nfrom builtins import getattr as lookup\n"
    case = (
        "@pytest.mark.parametrize('num', [1, 2])\n"
        "def test_{}(num):\n    pkg.parse('data')\n    pkg.parse('more')\n"
    )
    valid = case.format("clean")
    dynamic = case.format("dynamic") + "    lookup(pkg, 'x')\n"

    def evidence(body):
        rows = _protocol_source_case(tmp_path, header + body, _DEMAND_PRODUCT)
        return [(r["test"], r["status"]) for r in rows["summaries"]]

    expected = [("test_clean", "WEAK_PROTOCOL")] * 2
    assert evidence(valid + dynamic) == expected
    assert evidence(dynamic + valid) == expected
    assert evidence(valid + "pytest = other\n") == []
    assert len(checked) == len(set(checked)) == 3


@pytest.mark.parametrize("consumer", ["tuple", "list", "''.join"])
def test_protocol_context_demand_consumed_unconsumed_twin(tmp_path, consumer):
    source = (
        "import pkg\n"
        f"def test_consumed():\n    {consumer}(pkg.stream('data'))\n"
        "def test_created():\n    pkg.stream('data')\n"
    )
    rows = _protocol_source_case(tmp_path, source, _DEMAND_PRODUCT)["summaries"]
    by_test = {row["test"]: row for row in rows}
    consumed, created = by_test["test_consumed"], by_test["test_created"]
    assert consumed["status"] == "WEAK_PROTOCOL", consumed
    assert created["status"] == "CREATED_ONLY", created
    assert any(s["phase"] == "body_entered" for s in consumed["demand_chain"])
    assert not any(s["phase"] == "body_entered" for s in created["demand_chain"])
    assert consumed["output_checked"] is consumed["runtime_observed"] is False
    assert consumed["item_produced"] is consumed["exhausted"] is None
    assert consumed["conditional_on_path"] is True


@pytest.mark.parametrize("operation", ["parse", "format"])
def test_protocol_context_demand_source_return_and_local_receiver(tmp_path, operation):
    source = f"import pkg as renamed\ndef test_operation():\n    renamed.{operation}('data')\n"
    row = _protocol_source_case(tmp_path, source, _DEMAND_PRODUCT)["summaries"][0]
    assert row["status"] == "WEAK_PROTOCOL", row
    assert any(s["phase"] == "forces" for s in row["demand_chain"])
    assert any(
        s["phase"] == "body_entered" and s["symbol"] == "run"
        for s in row["demand_chain"]
    )
    assert any(
        d["role"] == "demand_allocation" and d["symbol"] == "Pipeline"
        for d in row["dependencies"]
    )


@pytest.mark.parametrize(
    "body", ["yield 3", "yield from ()", "if False:\n        yield None"]
)
def test_protocol_context_demand_constant_empty_keep_body_entry_separate(
    tmp_path, body
):
    product = "def stream(text):\n    " + body + "\n"
    source = "import pkg\ndef test_operation():\n    tuple(pkg.stream('data'))\n"
    row = _protocol_source_case(tmp_path, source, product)["summaries"][0]
    assert row["status"] == "UNKNOWN"
    assert "CONSTANT_OR_EMPTY_GENERATOR" in row["unknown_reasons"]
    assert any(s["phase"] == "body_entered" for s in row["demand_chain"])
    assert row["item_produced"] is row["exhausted"] is None


@pytest.mark.parametrize(
    "prefix", ["tuple = lambda x: x\n", "from pkg import parse as tuple\n"]
)
def test_protocol_context_demand_shadowed_consumer_not_credited(tmp_path, prefix):
    source = (
        "import pkg\n"
        + prefix
        + "def test_operation():\n    tuple(pkg.stream('data'))\n"
    )
    rows = _protocol_source_case(tmp_path, source, _DEMAND_PRODUCT)["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows)


@pytest.mark.parametrize(
    "statement", ["next(pkg.stream('data'))", "pkg.stream('data')"]
)
def test_protocol_context_demand_partial_or_unconsumed_not_exhaustion(
    tmp_path, statement
):
    source = f"import pkg\ndef test_operation():\n    {statement}\n"
    rows = _protocol_source_case(tmp_path, source, _DEMAND_PRODUCT)["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows)


@pytest.mark.parametrize(
    "body",
    [
        "try:\n        yield text\n    except Exception:\n        pass",
        "try:\n        yield text\n    finally:\n        return",
    ],
)
def test_protocol_context_demand_swallowed_generator_failure_unknown(tmp_path, body):
    product = "def stream(text):\n    " + body + "\n"
    source = "import pkg\ndef test_operation():\n    tuple(pkg.stream('data'))\n"
    row = _protocol_source_case(tmp_path, source, product)["summaries"][0]
    assert row["status"] == "UNKNOWN"
    assert "GENERATOR_FAILURE_MAY_BE_SWALLOWED" in row["unknown_reasons"]


@pytest.mark.parametrize(
    "mutation",
    [
        "pkg.Pipeline.run = lambda self, text: iter(())",
        "alias = pkg.Pipeline\n    alias.run = lambda self, text: iter(())",
    ],
)
def test_protocol_context_demand_mutated_dispatch_unknown(tmp_path, mutation):
    source = (
        "import pkg\ndef test_operation():\n    "
        + mutation
        + "\n    pkg.parse('data')\n"
    )
    rows = _protocol_source_case(tmp_path, source, _DEMAND_PRODUCT)["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows)


def test_protocol_context_demand_constant_compute_has_no_body_entry(tmp_path):
    source = "import pkg\ndef test_operation():\n    pkg.compute()\n"
    rows = _protocol_source_case(tmp_path, source, "def compute():\n    return 3\n")[
        "summaries"
    ]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows)
    assert not any(
        s["phase"] == "body_entered" for r in rows for s in r["demand_chain"]
    )


@pytest.mark.parametrize("prefix", ["return\n    ", "if True:\n        return\n    "])
def test_protocol_context_demand_unreachable_test_call_has_no_credit(tmp_path, prefix):
    source = (
        "import pkg\ndef test_operation():\n    "
        + prefix
        + "tuple(pkg.stream('data'))\n"
    )
    rows = _protocol_source_case(tmp_path, source, _DEMAND_PRODUCT)["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows)


def test_protocol_context_demand_skipped_test_has_no_credit(tmp_path):
    source = "import pytest\nimport pkg\n@pytest.mark.skip\ndef test_operation():\n    tuple(pkg.stream('data'))\n"
    rows = _protocol_source_case(tmp_path, source, _DEMAND_PRODUCT)["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows)


def test_protocol_context_demand_earlier_wrapper_return_unknown(tmp_path):
    product = _DEMAND_PRODUCT.replace(
        "def parse(text):\n", "def parse(text):\n    if True:\n        return ()\n"
    )
    rows = _protocol_source_case(
        tmp_path, "import pkg\ndef test_operation():\n    pkg.parse('data')\n", product
    )["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows)
    assert not any(
        s["phase"] == "body_entered" for r in rows for s in r["demand_chain"]
    )


def test_protocol_context_demand_later_receiver_allocation_not_resolved(tmp_path):
    product = _DEMAND_PRODUCT.replace(
        "    stack = Pipeline()\n    stack.enable()\n    return stack.run(text)",
        "    return stack.run(text)\n    stack = Pipeline()",
    )
    rows = _protocol_source_case(
        tmp_path, "import pkg\ndef test_operation():\n    pkg.parse('data')\n", product
    )["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows)


def test_protocol_context_demand_generator_context_suppression_unknown(tmp_path):
    product = "import contextlib\ndef stream(text):\n    with contextlib.suppress(Exception):\n        yield text\n"
    row = _protocol_source_case(
        tmp_path,
        "import pkg\ndef test_operation():\n    tuple(pkg.stream('data'))\n",
        product,
    )["summaries"][0]
    assert row["status"] == "UNKNOWN"
    assert row["unknown_reasons"] == ["GENERATOR_CONTEXT_MANAGER_UNKNOWN"]


@pytest.mark.parametrize(
    "effect",
    [
        "stack.run = lambda *_: iter(())",
        "mutate(stack)",
        "alias = stack\n    alias.run = replacement",
    ],
)
def test_protocol_context_demand_identity_builder_effects_unknown(tmp_path, effect):
    product = _DEMAND_PRODUCT.replace(
        "    return ''.join(stack.run(text))",
        "    stack = builder(stack, text)\n    return ''.join(stack.run(text))",
    )
    product += "\ndef builder(stack, options):\n    " + effect + "\n    return stack\n"
    rows = _protocol_source_case(
        tmp_path, "import pkg\ndef test_operation():\n    pkg.format('data')\n", product
    )["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows)


def test_protocol_context_demand_ordered_identity_builder_preserves_input(tmp_path):
    product = _DEMAND_PRODUCT.replace(
        "    return ''.join(stack.run(text))",
        "    stack = renamed(stack, text)\n    return ''.join(stack.run(text))",
    )
    product += "\ndef renamed(receiver, options):\n    return receiver\n"
    row = _protocol_source_case(
        tmp_path, "import pkg\ndef test_operation():\n    pkg.format('data')\n", product
    )["summaries"][0]
    assert row["status"] == "WEAK_PROTOCOL", row
    assert any(s["phase"] == "body_entered" for s in row["demand_chain"])


@pytest.mark.parametrize("star", [False, True])
def test_protocol_context_demand_parametrize_binding_closure_is_execution_scoped(
    tmp_path, star
):
    source = (
        "import pytest\nimport pkg\n"
        + ("from pytest import *\n" if star else "")
        + "def unrelated(value, name):\n    return getattr(value, name)\n"
        + "@pytest.mark.parametrize('text', ['data'])\ndef test_operation(text):\n    tuple(pkg.stream(text))\n"
    )
    rows = _protocol_source_case(tmp_path, source, _DEMAND_PRODUCT)["summaries"]
    assert any(r["status"] == "WEAK_PROTOCOL" for r in rows) is not star


def test_protocol_context_demand_builder_preserves_checked_data_receiver(tmp_path):
    product = _DEMAND_PRODUCT.replace(
        "        self.enabled = False",
        "        self.enabled = False\n        self.items = []",
    )
    product = product.replace(
        "    return ''.join(stack.run(text))",
        "    stack = builder(stack, text)\n    return ''.join(stack.run(text))",
    )
    product += "\ndef builder(stack, options):\n    stack.enable()\n    stack.items.append(3)\n    return stack\n"
    row = _protocol_source_case(
        tmp_path, "import pkg\ndef test_operation():\n    pkg.format('data')\n", product
    )["summaries"][0]
    assert row["status"] == "WEAK_PROTOCOL", row
    assert any(
        d["role"] == "receiver_effect" and d["symbol"] == "enable"
        for d in row["dependencies"]
    )


@pytest.mark.parametrize("effect", ["self.run = 'constant'", "self.__class__ = 3"])
def test_protocol_context_demand_builder_receiver_method_cannot_change_dispatch(
    tmp_path, effect
):
    product = _DEMAND_PRODUCT.replace(
        "        self.enabled = True", "        " + effect
    )
    product = product.replace(
        "    return ''.join(stack.run(text))",
        "    stack = builder(stack, text)\n    return ''.join(stack.run(text))",
    )
    product += "\ndef builder(stack, options):\n    stack.enable()\n    return stack\n"
    rows = _protocol_source_case(
        tmp_path, "import pkg\ndef test_operation():\n    pkg.format('data')\n", product
    )["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows)


def test_protocol_context_demand_builder_early_return_cannot_prove_identity(tmp_path):
    product = _DEMAND_PRODUCT.replace(
        "    return ''.join(stack.run(text))",
        "    stack = builder(stack, text)\n    return ''.join(stack.run(text))",
    )
    product += "\ndef builder(stack, options):\n    if options:\n        return object()\n    return stack\n"
    rows = _protocol_source_case(
        tmp_path, "import pkg\ndef test_operation():\n    pkg.format('data')\n", product
    )["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows)


def test_protocol_context_demand_builder_append_argument_cannot_escape_receiver(
    tmp_path,
):
    product = _DEMAND_PRODUCT.replace(
        "        self.enabled = False",
        "        self.enabled = False\n        self.items = []",
    )
    product = product.replace(
        "    return ''.join(stack.run(text))",
        "    stack = builder(stack, text)\n    return ''.join(stack.run(text))",
    )
    product += "\ndef builder(stack, options):\n    stack.items.append(mutate(stack))\n    return stack\n"
    rows = _protocol_source_case(
        tmp_path, "import pkg\ndef test_operation():\n    pkg.format('data')\n", product
    )["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows)


def test_protocol_context_demand_builder_duplicate_receiver_argument_unknown(tmp_path):
    product = _DEMAND_PRODUCT.replace(
        "    return ''.join(stack.run(text))",
        "    stack = builder(stack, stack)\n    return ''.join(stack.run(text))",
    )
    product += "\ndef builder(primary, other):\n    other.run = replacement\n    return primary\n"
    rows = _protocol_source_case(
        tmp_path, "import pkg\ndef test_operation():\n    pkg.format('data')\n", product
    )["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows), rows


@pytest.mark.parametrize(
    ("case_0", "case_1"),
    [
        pytest.param(
            "def parse(text):\n",
            "def parse(text):\n    raise RuntimeError('stop')\n",
            id="test_protocol_context_demand_unconditional_raise_prevents_return_demand",
        ),
        pytest.param(
            "        self.enabled = True",
            "        self.run = lambda *_: iter(())",
            id="test_protocol_context_demand_wrapper_receiver_cannot_replace_selected_method",
        ),
    ],
)
def test_protocol_context_demand(case_0, case_1, tmp_path):
    product = _DEMAND_PRODUCT.replace(case_0, case_1)
    rows = _protocol_source_case(
        tmp_path, "import pkg\ndef test_operation():\n    pkg.parse('data')\n", product
    )["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows), rows


@pytest.mark.parametrize(
    "call",
    [
        "pkg.stream()",
        "pkg.stream('data', text='other')",
        "pkg.stream(*values)",
        "pkg.stream(**values)",
    ],
)
def test_protocol_context_demand_invalid_source_binding_never_enters_body(
    tmp_path, call
):
    source = "import pkg\ndef test_operation():\n    tuple(" + call + ")\n"
    rows = _protocol_source_case(
        tmp_path, source, "def stream(text):\n    yield text\n"
    )["summaries"]
    assert not any(r["status"] == "WEAK_PROTOCOL" for r in rows), rows
    assert not any(
        s["phase"] == "body_entered" for r in rows for s in r["demand_chain"]
    ), rows


@pytest.mark.parametrize(
    "product,call",
    [
        ("def stream(text='data'):\n    yield text\n", "pkg.stream()"),
        ("def stream(*, text):\n    yield text\n", "pkg.stream(text='data')"),
        ("def stream(text, /):\n    yield text\n", "pkg.stream('data')"),
    ],
)
def test_protocol_context_demand_valid_source_binding_preserves_entry(
    tmp_path, product, call
):
    source = "import pkg\ndef test_operation():\n    tuple(" + call + ")\n"
    row = _protocol_source_case(tmp_path, source, product)["summaries"][0]
    assert row["status"] == "WEAK_PROTOCOL", row
    assert any(s["phase"] == "body_entered" for s in row["demand_chain"])


@pytest.mark.parametrize("rebind", [False, True])
def test_protocol_context_source_kwargs_identity_propagates_until_rebound(
    tmp_path, monkeypatch, rebind
):
    from factoryline import review_integrity

    actual = review_integrity.bind_source_call
    seen = []

    def capture(call, function, *args, **kwargs):
        bound = actual(call, function, *args, **kwargs)
        if function.name == "stream":
            seen.append(bound["options"])
        return bound

    monkeypatch.setattr(review_integrity, "bind_source_call", capture)
    product = (
        "def stream(options):\n    yield options\ndef format(**options):\n    "
        + ("options = replacement\n    " if rebind else "")
        + "return tuple(stream(options))\n"
    )
    rows = _protocol_source_case(
        tmp_path,
        "import pkg\ndef test_operation():\n    pkg.format(enabled=True)\n",
        product,
    )["summaries"]
    assert rows and seen
    assert (type(seen[0]) is dict) is not rebind
    if not rebind:
        assert seen[0]["enabled"].value is True


@pytest.mark.parametrize(
    "signature,returned,arguments,expected",
    [
        ("prefix, /, result", "result", "stack, None", False),
        ("primary, /, secondary", "primary", "stack, None", True),
        ("primary, /", "primary", "stack", True),
    ],
)
def test_protocol_context_identity_return_tracks_actual_positional_parameter(
    tmp_path, signature, returned, arguments, expected
):
    product = _DEMAND_PRODUCT.replace(
        "    return ''.join(stack.run(text))",
        "    stack = builder(" + arguments + ")\n    return ''.join(stack.run(text))",
    )
    product += "\ndef builder(" + signature + "):\n    return " + returned + "\n"
    rows = _protocol_source_case(
        tmp_path, "import pkg\ndef test_operation():\n    pkg.format('data')\n", product
    )["summaries"]
    assert any(row["status"] == "WEAK_PROTOCOL" for row in rows) is expected, rows


@pytest.mark.parametrize(
    ("body", "severity"),
    [
        (
            "def test_pickle(self):\n"
            "    objects = select(s for s in Student if s.scholarship > 0).order_by(\n"
            "        desc(Student.id)\n"
            "    )\n"
            "    data = pickle.dumps(objects)\n"
            "    rollback()\n"
            "    objects = pickle.loads(data)\n"
            "    self.assertTrue(objects)\n",
            "INFO",
        ),
        (
            "def test_pickle():\n"
            "    packet = {'value': 4}\n"
            "    serialized = pickle.dumps(packet)\n"
            "    packet = pickle.loads(serialized)\n"
            "    assert packet\n",
            "INFO",
        ),
        (
            "def test_pickle():\n"
            "    protocol = 4\n"
            "    packet = {'value': 4}\n"
            "    serialized = pickle.dumps(packet, protocol=protocol)\n"
            "    restored = pickle.loads(serialized)\n"
            "    assert restored == packet\n",
            "INFO",
        ),
        (
            "def test_pickle():\n"
            "    objects = []\n"
            "    data = pickle.dumps(objects)\n"
            "    objects.append('later generation')\n"
            "    restored = pickle.loads(data)\n"
            "    assert restored == []\n",
            "INFO",
        ),
        (
            "def test_pickle():\n"
            "    objects = []\n"
            "    publish(objects)\n"
            "    data = pickle.dumps(objects)\n"
            "    restored = pickle.loads(data)\n"
            "    assert restored\n",
            "HIGH",
        ),
        (
            "def test_pickle():\n"
            "    objects = []\n"
            "    alias = objects\n"
            "    data = pickle.dumps(objects)\n"
            "    restored = pickle.loads(data)\n"
            "    assert restored\n",
            "HIGH",
        ),
        (
            "def test_pickle():\n"
            "    objects = []\n"
            "    objects.clear()\n"
            "    data = pickle.dumps(objects)\n"
            "    restored = pickle.loads(data)\n"
            "    assert restored\n",
            "HIGH",
        ),
        (
            "def test_pickle():\n"
            "    objects = []\n"
            "    def later():\n"
            "        return objects\n"
            "    data = pickle.dumps(objects)\n"
            "    restored = pickle.loads(data)\n"
            "    assert restored\n",
            "HIGH",
        ),
        (
            "def test_pickle():\n"
            "    objects = []\n"
            "    def later(value=objects):\n"
            "        return value\n"
            "    data = pickle.dumps(objects)\n"
            "    restored = pickle.loads(data)\n"
            "    assert restored\n",
            "HIGH",
        ),
        (
            "def test_pickle():\n"
            "    objects = []\n"
            "    callback = lambda: objects\n"
            "    data = pickle.dumps(objects)\n"
            "    restored = pickle.loads(data)\n"
            "    assert restored\n",
            "HIGH",
        ),
        (
            "def test_pickle():\n"
            "    objects = []\n"
            "    def unrelated():\n"
            "        objects = ['local to nested function']\n"
            "        return objects\n"
            "    data = pickle.dumps(objects)\n"
            "    restored = pickle.loads(data)\n"
            "    assert restored == []\n",
            "INFO",
        ),
        (
            "def test_pickle():\n"
            "    objects = []\n"
            "    objects = make_objects()\n"
            "    data = pickle.dumps(objects)\n"
            "    restored = pickle.loads(data)\n"
            "    assert restored\n",
            "HIGH",
        ),
        (
            "def test_pickle():\n"
            "    objects = []\n"
            "    data = pickle.dumps(objects, protocol=choose_protocol())\n"
            "    restored = pickle.loads(data)\n"
            "    assert restored == objects\n",
            "HIGH",
        ),
    ],
    ids=[
        "post-dump-rebinding",
        "name-independent-generation",
        "known-protocol-option",
        "post-dump-object-mutation",
        "opaque-escape-before-dump",
        "alias-before-dump",
        "mutation-before-dump",
        "closure-capture-before-dump",
        "definition-header-capture-before-dump",
        "lambda-capture-before-dump",
        "nested-function-local-write",
        "rebound-before-dump",
        "side-effecting-protocol-option",
    ],
)
def test_security_scan_tracks_pickle_value_generation_at_dump(tmp_path, body, severity):
    from factoryline.review_audits import security_scan

    (tmp_path / "test_pickle.py").write_text("import pickle\n" + body, encoding="utf-8")
    findings = [
        finding
        for finding in security_scan(tmp_path, cache_enabled=False)["findings"]
        if finding["code"] == "SECURITY_UNSAFE_DESERIALIZATION"
    ]
    assert len(findings) == 1
    assert findings[0]["severity"] == severity
    if severity == "INFO":
        assert findings[0]["facts"]["input_provenance"] == "direct_local_serialization"


@pytest.mark.parametrize(
    "prefix,setup,option,severity",
    [
        ("def test_roundtrip(protocol):\n", "", "protocol", "HIGH"),
        ("def test_roundtrip():\n", "    protocol = 4\n", "protocol", "INFO"),
        ("def test_roundtrip():\n", "    protocol = -1\n", "protocol", "INFO"),
        ("def test_roundtrip():\n", "    protocol = True\n", "protocol", "HIGH"),
        ("def test_roundtrip():\n", "    protocol = 'invalid'\n", "protocol", "HIGH"),
        ("def test_roundtrip():\n", "    protocol = Protocol()\n", "protocol", "HIGH"),
        (
            "def test_roundtrip():\n",
            "    protocol = 4\n    protocol = supplied\n",
            "protocol",
            "HIGH",
        ),
        (
            "def test_roundtrip():\n",
            "    global protocol\n    protocol = 4\n",
            "protocol",
            "HIGH",
        ),
        ("def test_roundtrip():\n", "", "4", "INFO"),
        ("def test_roundtrip():\n", "", "choose_protocol()", "HIGH"),
        (
            "@pytest.mark.parametrize('protocol', [3, 4])\ndef test_roundtrip(protocol):\n",
            "",
            "protocol",
            "INFO",
        ),
        (
            "@pytest.mark.parametrize('protocol', [3, supplied])\ndef test_roundtrip(protocol):\n",
            "",
            "protocol",
            "HIGH",
        ),
        (
            "@pytest.mark.parametrize('protocol', [3, 4], indirect=True)\ndef test_roundtrip(protocol):\n",
            "",
            "protocol",
            "HIGH",
        ),
        (
            "pytest.mark.parametrize = replacement\n@pytest.mark.parametrize('protocol', [3, 4])\ndef test_roundtrip(protocol):\n",
            "",
            "protocol",
            "HIGH",
        ),
    ],
)
def test_pickle_protocol_requires_closed_integer_domain(
    tmp_path, prefix, setup, option, severity
):
    from factoryline.review_audits import security_scan

    source = (
        "import pickle\nimport pytest\n"
        + prefix
        + setup
        + "    local = {'value': 1}\n"
        + f"    data = pickle.dumps(local, protocol={option})\n"
        + "    restored = pickle.loads(data)\n    assert restored == local\n"
    )
    (tmp_path / "test_protocol.py").write_text(source, encoding="utf-8")
    findings = security_scan(tmp_path, cache_enabled=False)["findings"]
    unsafe = [
        item for item in findings if item["code"] == "SECURITY_UNSAFE_DESERIALIZATION"
    ]
    assert len(unsafe) == 1
    assert unsafe[0]["severity"] == severity


@pytest.mark.parametrize(
    "reuse",
    [
        "def test_reentry():\n    test_roundtrip(Protocol())\n",
        "alias = test_roundtrip\ndef test_reentry():\n    alias(Protocol())\n",
        "registered = [test_roundtrip]\n",
        "def test_reentry():\n    globals()['test_roundtrip'](Protocol())\n",
        "def test_roundtrip(protocol):\n    pass\n",
        "def test_reentry():\n    module.test_roundtrip(Protocol())\n",
        "def test_reentry():\n    name = 'test_' + 'roundtrip'\n    globals()[name](Protocol())\n",
        "def test_reentry():\n    for name, fn in list(globals().items()):\n        if name.startswith('test_round'):\n            fn(Protocol())\n",
        "namespace = globals\ndef test_reentry():\n    namespace()['test_' + 'roundtrip'](Protocol())\n",
    ],
)
def test_pickle_protocol_parametrize_does_not_close_reused_function(tmp_path, reuse):
    from factoryline.review_audits import security_scan

    source = (
        "import pickle\nimport pytest\n"
        "class Protocol:\n    def __index__(self):\n        return get_protocol()\n"
        "@pytest.mark.parametrize('protocol', [3, 4])\n"
        "def test_roundtrip(protocol):\n"
        "    local = {'value': 1}\n"
        "    data = pickle.dumps(local, protocol=protocol)\n"
        "    restored = pickle.loads(data)\n    assert restored == local\n" + reuse
    )
    (tmp_path / "test_protocol.py").write_text(source, encoding="utf-8")
    findings = security_scan(tmp_path, cache_enabled=False)["findings"]
    unsafe = [
        item for item in findings if item["code"] == "SECURITY_UNSAFE_DESERIALIZATION"
    ]
    assert len(unsafe) == 1
    assert unsafe[0]["severity"] == "HIGH"
    assert "input_provenance" not in unsafe[0]["facts"]


def test_pickle_protocol_function_name_as_data_is_not_a_callable_escape(tmp_path):
    from factoryline.review_audits import security_scan

    source = (
        "import pickle\nimport pytest\n"
        "@pytest.mark.parametrize('protocol', [3, 4])\n"
        "def test_roundtrip(protocol):\n"
        "    local = {'label': 'test_roundtrip'}\n"
        "    data = pickle.dumps(local, protocol=protocol)\n"
        "    restored = pickle.loads(data)\n    assert restored == local\n"
    )
    (tmp_path / "test_protocol.py").write_text(source, encoding="utf-8")
    findings = security_scan(tmp_path, cache_enabled=False)["findings"]
    unsafe = [
        item for item in findings if item["code"] == "SECURITY_UNSAFE_DESERIALIZATION"
    ]
    assert len(unsafe) == 1
    assert unsafe[0]["severity"] == "INFO"
    assert unsafe[0]["facts"]["input_provenance"] == "direct_local_serialization"


def test_pickle_colocation_uses_current_exact_byte_occurrence_guard(
    tmp_path, monkeypatch
):
    from factoryline import context_efficiency as context
    from factoryline.review_audits import security_scan

    (tmp_path / "test_roundtrip.py").write_text(
        "import pickle\ndef test_roundtrip():\n    value = []\n"
        "    data = pickle.dumps(value)\n    restored = pickle.loads(data)\n"
        "    assert restored == []\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(context, "_capability_uses_match", lambda *_args: False)
    findings = security_scan(tmp_path, cache_enabled=False)["findings"]
    assert any(
        item["code"] == "SECURITY_UNSAFE_DESERIALIZATION" and item["severity"] == "HIGH"
        for item in findings
    )


def _test_pickle_runtime_identities():
    base = {
        "implementation": "cpython",
        "version": "3.11.9",
        "executable_sha256": "1" * 64,
        "pickle_source_sha256": "2" * 64,
        "pickle_implementation_sha256": "3" * 64,
    }
    v3 = {
        **base,
        "enum_source_sha256": "4" * 64,
        "typing_source_sha256": "5" * 64,
        "python_runtime_sha256": "6" * 64,
    }
    v4 = {
        **v3,
        "copyreg_source_sha256": "7" * 64,
        "collections_source_sha256": "8" * 64,
        "http_cookiejar_source_sha256": "9" * 64,
        "threading_source_sha256": "a" * 64,
    }
    return base, v3, v4


def _patch_test_pickle_runtime_identities(monkeypatch, finite):
    base, v3, v4 = _test_pickle_runtime_identities()
    monkeypatch.setattr(finite, "_provider_runtime_identity", lambda: dict(base))
    monkeypatch.setattr(finite, "provider_runtime_identity_v3", lambda: dict(v3))
    monkeypatch.setattr(finite, "provider_runtime_identity_v4", lambda: dict(v4))


def _typed_pickle_v3_fixture(
    tmp_path,
    monkeypatch,
    *,
    model_source=None,
    api_source=None,
    caller_source=None,
    model_version=3,
):
    import ast
    import hashlib

    from factoryline import finite_capture as finite
    from factoryline.runtime_audit_common import canonical_bytes

    _patch_test_pickle_runtime_identities(monkeypatch, finite)

    model_source = model_source or (
        "from enum import IntEnum\n\n"
        "from typing import cast\n\n"
        "class WSCloseCode(IntEnum):\n"
        "    PROTOCOL_ERROR = 1002\n"
        "    OTHER = 1003\n\n"
        "class WebSocketError(Exception):\n"
        "    def __init__(self, code: int, message: str) -> None:\n"
        "        self.code = code\n"
        "        super().__init__(code, message)\n\n"
        "    def __str__(self) -> str:\n"
        "        return cast(str, self.args[1])\n"
    )
    api_source = api_source or "from .middle import WebSocketError, WSCloseCode\n"
    caller_source = caller_source or (
        "import pickle\n"
        "from pkg.api import WebSocketError, WSCloseCode\n\n"
        "def roundtrip():\n"
        "    err = WebSocketError(WSCloseCode.PROTOCOL_ERROR, 'invalid')\n"
        "    err.foo = 'bar'\n"
        "    return pickle.loads(pickle.dumps(err))\n"
    )
    contents = {
        "pkg/__init__.py": "",
        "pkg/api.py": api_source,
        "pkg/middle.py": "from .model import WebSocketError, WSCloseCode\n",
        "pkg/model.py": model_source,
    }
    trees = {path: ast.parse(text) for path, text in contents.items()}
    class_names = (
        ["WebSocketError", "WSCloseCode"] if model_version == 3 else ["WebSocketError"]
    )
    classes = []
    for name in class_names:
        cls = next(
            node
            for node in trees["pkg/model.py"].body
            if isinstance(node, ast.ClassDef) and node.name == name
        )
        init = next(
            (
                node
                for node in cls.body
                if isinstance(node, ast.FunctionDef) and node.name == "__init__"
            ),
            None,
        )

        def fingerprint(node):
            return hashlib.sha256(
                ast.dump(node, include_attributes=False).encode()
            ).hexdigest()

        classes.append(
            {
                "path": "pkg/model.py",
                "name": name,
                "class_ast_sha256": fingerprint(cls),
                "constructor_ast_sha256": fingerprint(init)
                if init is not None
                else None,
            }
        )
    model = (
        {"id": "typed-pickle-reconstruction-v3", "version": 3}
        if model_version == 3
        else {"id": "builtin-exception-record-v2", "version": 2}
    )
    contract = {
        "schema": "factory.provider-contract.v1",
        "model": model,
        "runtime": finite.provider_runtime_identity_v3()
        if model_version == 3
        else finite._provider_runtime_identity(),
        "artifacts": {
            path: hashlib.sha256(text.encode()).hexdigest()
            for path, text in contents.items()
        },
        "export": {
            "path": "pkg/api.py" if model_version == 3 else "pkg/model.py",
            "symbol": "WebSocketError",
        },
        "classes": classes,
        "assumptions": list(finite._PROVIDER_ASSUMPTIONS),
    }
    raw_sources = {path: text.encode() for path, text in contents.items()}
    caller_bytes = caller_source.encode()
    source_path = "tests/caller.py"
    raw_sources[source_path] = caller_bytes
    profile = finite.provider_analysis_profile("trusted-dependencies-v2", (contract,))
    contract_sha256 = hashlib.sha256(canonical_bytes(contract)).hexdigest()
    view = finite.provider_contract_view(profile, contract_sha256)
    caller_tree = ast.parse(caller_bytes)
    call = next(
        node
        for node in ast.walk(caller_tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "WebSocketError"
    )
    return finite, profile, view, raw_sources, source_path, caller_bytes, call


def test_typed_pickle_v3_reconstructs_source_bound_intenum_and_build_state(
    tmp_path, monkeypatch
):
    finite, profile, view, source, source_path, caller, call = _typed_pickle_v3_fixture(
        tmp_path, monkeypatch
    )

    binding = finite.provider_constructor_binding(
        profile, source, caller, call, selected_contract_view=view
    )
    record = finite.provider_exception_record(
        profile,
        source,
        call,
        selected_contract_view=view,
        instance_state={"foo": "bar"},
        source_path=source_path,
    )

    assert binding is not None
    assert binding["export"] == {"path": "pkg/api.py", "symbol": "WebSocketError"}
    assert record is not None
    graph = record["typed_graph"]
    assert graph["schema"] == "factory.typed-pickle-graph.v3"
    assert [item["tag"] for item in graph["root"]["args"]] == ["enum_member", "str"]
    enum = graph["root"]["args"][0]
    assert enum["type"]["qualname"] == "WSCloseCode"
    assert enum["member"] == "PROTOCOL_ERROR"
    assert enum["value"] == {"tag": "int", "decimal": "1002"}
    assert enum["reconstruction"]["kind"] == "IntEnum_VALUE_CONSTRUCT"
    assert graph["root"]["state"]["foo"] == {"tag": "str", "value": "bar"}
    assert graph["root"]["state"]["code"]["member"] == "PROTOCOL_ERROR"
    assert [row["path"] for row in graph["export_chains"][0]["chain"]] == [
        "pkg/api.py",
        "pkg/middle.py",
        "pkg/model.py",
    ]
    assert len(record["enum_leaf_uses"]) == 1
    assert record["enum_leaf_uses"][0]["member"] == "PROTOCOL_ERROR"
    assert record["display_method_uses"][0]["method_name"] == "__str__"
    assert (
        record["display_method_uses"][0]["recipe"]
        == "TYPING_CAST_IDENTITY_ARGS_INDEX_1"
    )
    assert record["typed_graph_sha256"]


@pytest.mark.parametrize(
    "model_source,caller_source,instance_state",
    [
        (
            "from enum import IntEnum\nclass WSCloseCode(IntEnum):\n PROTOCOL_ERROR=1002\n"
            "class WebSocketError(Exception):\n def __init__(self, code, message):\n  super().__init__(code,message)\n"
            " def __reduce__(self):\n  return eval, ('1+1',)\n",
            None,
            {"foo": "bar"},
        ),
        (
            "from enum import IntEnum\nclass WSCloseCode(IntEnum):\n PROTOCOL_ERROR=1002\n"
            "class WebSocketError(Exception):\n def __init__(self, code, message):\n  super().__init__(code,message)\n"
            " def __setstate__(self, state):\n  self.__dict__.update(state)\n",
            None,
            {"foo": "bar"},
        ),
        (
            "from enum import IntEnum\nclass WSCloseCode(IntEnum):\n PROTOCOL_ERROR=1002\n"
            "class WebSocketError(Exception):\n def __init__(self, code, message):\n  self.args=(code,message,'extra')\n  super().__init__(code,message)\n",
            None,
            {"foo": "bar"},
        ),
        (
            "from enum import IntEnum\nclass WSCloseCode(IntEnum):\n PROTOCOL_ERROR=1002\n"
            "class WebSocketError(Exception):\n def __init__(self, code, message, extra=[]):\n"
            "  super().__init__(code,message)\n",
            None,
            {"foo": "bar"},
        ),
        (
            "from enum import IntEnum\nclass WSCloseCode(IntEnum):\n PROTOCOL_ERROR=make_code()\n"
            "class WebSocketError(Exception):\n def __init__(self, code, message):\n  super().__init__(code,message)\n",
            None,
            {"foo": "bar"},
        ),
        (
            "from enum import IntEnum\nclass WSCloseCode(IntEnum):\n PROTOCOL_ERROR=1002\n ALIAS=1002\n"
            "class WebSocketError(Exception):\n def __init__(self, code, message):\n  super().__init__(code,message)\n",
            None,
            {"foo": "bar"},
        ),
        (
            None,
            "import pickle\nfrom pkg.api import WebSocketError, WSCloseCode\n"
            "def roundtrip():\n err=WebSocketError(WSCloseCode.MISSING, 'invalid')\n"
            " err.foo='bar'\n return pickle.loads(pickle.dumps(err))\n",
            {"foo": "bar"},
        ),
        (
            None,
            "import pickle\nfrom pkg.api import WebSocketError, WSCloseCode\n"
            "def roundtrip():\n err=WebSocketError(WSCloseCode.PROTOCOL_ERROR, execute())\n"
            " err.foo='bar'\n return pickle.loads(pickle.dumps(err))\n",
            {"foo": "bar"},
        ),
    ],
)
def test_typed_pickle_v3_rejects_unknown_reducer_state_enum_and_values(
    tmp_path, monkeypatch, model_source, caller_source, instance_state
):
    finite, profile, view, source, source_path, _, call = _typed_pickle_v3_fixture(
        tmp_path, monkeypatch, model_source=model_source, caller_source=caller_source
    )

    assert (
        finite.provider_exception_record(
            profile,
            source,
            call,
            selected_contract_view=view,
            instance_state=instance_state,
            source_path=source_path,
        )
        is None
    )


def test_typed_pickle_v3_rejects_aliased_build_containers_and_reexport_rebinding(
    tmp_path, monkeypatch
):
    finite, profile, view, source, source_path, _, call = _typed_pickle_v3_fixture(
        tmp_path, monkeypatch
    )
    shared = []
    assert (
        finite.provider_exception_record(
            profile,
            source,
            call,
            selected_contract_view=view,
            instance_state={"left": shared, "right": shared},
            source_path=source_path,
        )
        is None
    )

    finite, profile, view, source, source_path, _, call = _typed_pickle_v3_fixture(
        tmp_path, monkeypatch
    )
    assert (
        finite.provider_exception_record(
            profile,
            source,
            call,
            selected_contract_view=view,
            instance_state={"x" * 16_385: "bar"},
            source_path=source_path,
        )
        is None
    )

    finite, profile, view, source, source_path, _, call = _typed_pickle_v3_fixture(
        tmp_path,
        monkeypatch,
        api_source="from .middle import WebSocketError, WSCloseCode\nWebSocketError = other\n",
    )
    assert (
        finite.provider_exception_record(
            profile,
            source,
            call,
            selected_contract_view=view,
            instance_state={"foo": "bar"},
            source_path=source_path,
        )
        is None
    )


def test_v2_exception_model_does_not_gain_v3_intenum_semantics(tmp_path, monkeypatch):
    finite, profile, view, source, _, _, call = _typed_pickle_v3_fixture(
        tmp_path, monkeypatch, model_version=2
    )

    assert (
        finite.provider_exception_record(
            profile,
            source,
            call,
            selected_contract_view=view,
            instance_state={"foo": "bar"},
        )
        is None
    )


def test_provider_colocation_uses_current_captured_import_closure(
    monkeypatch, tmp_path
):
    from factoryline import context_efficiency as context
    from factoryline import type_intent_provider_provenance as provider

    context_packet = {}
    calls = []

    def unresolved(*args):
        calls.append(args)
        return [], False

    monkeypatch.setattr(provider, "captured_local_import_closure", unresolved)
    context.bind_provider_context(
        context_packet, tmp_path, tmp_path / "test_sample.py", {}, {}, {}, None
    )
    assert len(calls) == 1
    assert context_packet["provider_source_closure_complete"] is False
    assert context.bind_provider_context is provider.bind_provider_context
    assert provider.bind_provider_context in provider.CACHE_HELPERS


def test_pickle_colocation_helpers_participate_in_runtime_proof_identity():
    from factoryline import context_efficiency as context
    from factoryline import runtime_audit_integrity as runtime

    helpers = set(runtime.workspace_builtin_helpers())
    expected = {
        value
        for name, value in vars(runtime).items()
        if (
            name.startswith("_pickle_")
            or name.startswith("_local_pickle")
            or name
            in {
                "_test_serialization_roundtrip",
                "_plain_scope_statement_index",
                "_simple_scope_assignment",
                "_prior_pickle_dump",
                "_single_local_pickle_bytes_flow",
            }
        )
        and callable(value)
    }
    assert expected <= helpers
    assert (
        context._test_serialization_roundtrip is runtime._test_serialization_roundtrip
    )


def _generic_pickle_v4_fixture(provider, caller, monkeypatch):
    import ast
    import hashlib
    from factoryline import finite_capture as finite
    from factoryline.runtime_audit_common import canonical_bytes

    _patch_test_pickle_runtime_identities(monkeypatch, finite)

    sources = {
        "pkg/models.py": provider.encode(),
        "pkg/__init__.py": b"from .models import Record, Child\n",
        "caller.py": caller.encode(),
    }
    classes = {
        node.name: node
        for node in ast.parse(provider).body
        if isinstance(node, ast.ClassDef)
    }
    rows = []
    for name in ("Record", "Child"):
        node = classes[name]
        init = next(
            (
                item
                for item in node.body
                if isinstance(item, ast.FunctionDef) and item.name == "__init__"
            ),
            None,
        )
        rows.append(
            {
                "path": "pkg/models.py",
                "name": name,
                "class_ast_sha256": hashlib.sha256(
                    ast.dump(node, include_attributes=False).encode()
                ).hexdigest(),
                "constructor_ast_sha256": hashlib.sha256(
                    ast.dump(init, include_attributes=False).encode()
                ).hexdigest()
                if init
                else None,
            }
        )
    contract = {
        "schema": "factory.provider-contract.v1",
        "model": {"id": "typed-pickle-reconstruction-v4", "version": 4},
        "runtime": finite.provider_runtime_identity_v4(),
        "artifacts": {
            path: hashlib.sha256(raw).hexdigest()
            for path, raw in sources.items()
            if path.startswith("pkg/")
        },
        "export": {"path": "pkg/__init__.py", "symbol": "Record"},
        "classes": rows,
        "assumptions": list(finite._PROVIDER_ASSUMPTIONS),
    }
    profile = finite.provider_analysis_profile("trusted-dependencies-v2", (contract,))
    view = finite.provider_contract_view(
        profile, hashlib.sha256(canonical_bytes(contract)).hexdigest()
    )
    expression = next(
        node.value
        for node in ast.parse(caller).body[-1].body
        if isinstance(node, ast.Return)
    )
    return sources, profile, view, expression


_GENERIC_PICKLE_V4_PROVIDER = (
    "class Child:\n"
    "    def __init__(self, value):\n        self.value = value\n"
    "class Record:\n"
    "    def __init__(self, value):\n"
    "        shared = [Child(value)]\n"
    "        self.first = shared\n        self.second = shared\n"
)
_GENERIC_PICKLE_V4_CALLER = (
    'from pkg import Record\ndef build():\n    return Record("fixed")\n'
)


def test_pickle_generic_v4_models_baseexception_args_before_and_after_init(
    monkeypatch,
):
    from factoryline import finite_capture as finite

    provider = (
        "class Child:\n    pass\n"
        "class Record(Exception):\n"
        "    def __init__(self, value):\n"
        "        self.value = value\n"
        "        self.args = (value,)\n"
    )
    caller = 'from pkg import Record\ndef build():\n    return Record("fixed")\n'
    sources, profile, view, expression = _generic_pickle_v4_fixture(
        provider, caller, monkeypatch
    )

    record = finite.provider_pickle_graph_record(
        profile,
        sources,
        expression,
        selected_contract_view=view,
        source_path="caller.py",
    )

    assert record is not None
    node = record["typed_graph"]["nodes"][record["typed_graph"]["root"]["id"]]
    assert node["base_kind"] == "exception"
    assert node["base_args"]["tag"] == "ref"
    args = record["typed_graph"]["nodes"][node["base_args"]["id"]]
    assert args["tag"] == "tuple"
    assert args["items"][0]["value"] == "fixed"
    assert [row["allocation"] for row in node["protocol_recipes"]] == [
        "REDUCE_EXCEPTION_CLASS_CALL",
        "REDUCE_EXCEPTION_CLASS_CALL",
        "REDUCE_EXCEPTION_CLASS_CALL",
        "REDUCE_EXCEPTION_CLASS_CALL",
        "REDUCE_EXCEPTION_CLASS_CALL",
        "REDUCE_EXCEPTION_CLASS_CALL",
    ]


@pytest.mark.parametrize(
    ("case_0", "case_1"),
    [
        pytest.param(
            "class Child:\n    pass\n"
            "class Record(Exception):\n"
            "    def __init__(self, value):\n"
            "        if value is None:\n            print('restore effect')\n"
            "        self.value = value\n        self.args = (None,)\n",
            'from pkg import Record\ndef build():\n    return Record("fixed")\n',
            id="test_pickle_generic_v4_replays_initializer_with_reduced_args",
        ),
        pytest.param(
            "class Child:\n    pass\n"
            "class Record(Exception):\n"
            "    def __init__(self, value):\n"
            "        value.append('again')\n        self.value = value\n",
            "from pkg import Record\ndef build():\n    return Record([])\n",
            id="test_pickle_exception_restore_does_not_mutate_original_model",
        ),
        pytest.param(
            "class Child:\n    pass\n"
            "class Record(Exception):\n"
            "    def __init__(self, value):\n"
            "        self.args = (list(value),)\n        self.value = self.args[0]\n",
            "from pkg import Record\ndef build():\n    return Record([])\n",
            id="test_pickle_exception_restore_preserves_cross_field_alias_topology",
        ),
    ],
)
def test_pickle_generic_v4_replays_initializer_with_reduced_args_cases(
    case_0, case_1, monkeypatch
):
    from factoryline import finite_capture as finite

    provider = case_0
    caller = case_1
    sources, profile, view, expression = _generic_pickle_v4_fixture(
        provider, caller, monkeypatch
    )
    assert (
        finite.provider_pickle_graph_record(
            profile,
            sources,
            expression,
            selected_contract_view=view,
            source_path="caller.py",
        )
        is None
    )


@pytest.mark.parametrize("field", ["__cause__", "__context__", "__traceback__"])
def test_pickle_generic_v4_rejects_exception_native_descriptor_state(
    field, monkeypatch
):
    from factoryline import finite_capture as finite

    provider = (
        "class Child:\n    pass\n"
        "class Record(Exception):\n"
        "    def __init__(self, value):\n        self." + field + " = None\n"
    )
    caller = 'from pkg import Record\ndef build():\n    return Record("fixed")\n'
    sources, profile, view, expression = _generic_pickle_v4_fixture(
        provider, caller, monkeypatch
    )
    assert (
        finite.provider_pickle_graph_record(
            profile,
            sources,
            expression,
            selected_contract_view=view,
            source_path="caller.py",
        )
        is None
    )


def test_pickle_native_leaf_requires_explicit_current_profile():
    from factoryline import pickle_model_audit as model

    assert model._provider_v4_native_binding({}) is None
    assert (
        model._provider_v4_native_binding({"native_artifacts": {"id": "invented"}})
        is None
    )


@pytest.mark.parametrize(
    "path", ["multidict.py", "multidict/__init__.py", "src/multidict/__init__.py"]
)
def test_native_mapping_selection_rejects_captured_import_shadow(path):
    from factoryline import pickle_model_audit as model

    contract = {"native_artifacts": model._NATIVE_EMPTY_MAPPING}
    assert model.provider_native_sources_clear(contract, {"caller.py": b"pass"})
    assert not model.provider_native_sources_clear(
        contract, {path: b"class CIMultiDict: pass"}
    )


def test_pickle_base_alias_definition_does_not_hide_write_through_alias():
    import ast
    from factoryline import review_audits as audit, runtime_audit_integrity as runtime

    source = "class Other(Exception):\n    __reduce__ = BaseException.__reduce__\n"
    tree = ast.parse(source)
    assert not runtime._conditional_enum_base_mutated(list(ast.walk(tree)), {}, audit)
    poisoned = ast.parse(
        source + "alias = BaseException\nalias.__reduce__ = replacement\n"
    )
    assert runtime._conditional_enum_base_mutated(list(ast.walk(poisoned)), {}, audit)


@pytest.mark.parametrize(
    "insertion",
    [
        "    def __reduce__(self):\n        return super().__reduce__()\n",
        "    def __getstate__(self):\n        return self.__dict__.copy()\n"
        "    def __setstate__(self, state):\n        self.__dict__.update(state)\n",
        "    def __setattr__(self, name, value):\n        object.__setattr__(self, name, value)\n",
    ],
)
def test_pickle_generic_v4_exception_rejects_custom_reconstruction_effects(
    insertion, monkeypatch
):
    from factoryline import finite_capture as finite

    provider = (
        "class Child:\n    pass\n"
        "class Record(Exception):\n"
        "    def __init__(self, value):\n        self.value = value\n" + insertion
    )
    caller = 'from pkg import Record\ndef build():\n    return Record("fixed")\n'
    sources, profile, view, expression = _generic_pickle_v4_fixture(
        provider, caller, monkeypatch
    )

    assert (
        finite.provider_pickle_graph_record(
            profile,
            sources,
            expression,
            selected_contract_view=view,
            source_path="caller.py",
        )
        is None
    )


def test_pickle_generic_v4_source_graph_preserves_shared_identity_and_protocol_recipes(
    monkeypatch,
):
    from factoryline import finite_capture as finite

    sources, profile, view, expression = _generic_pickle_v4_fixture(
        _GENERIC_PICKLE_V4_PROVIDER, _GENERIC_PICKLE_V4_CALLER, monkeypatch
    )
    record = finite.provider_pickle_graph_record(
        profile,
        sources,
        expression,
        selected_contract_view=view,
        source_path="caller.py",
    )
    assert record is not None
    graph = record["typed_graph"]
    root = graph["nodes"][graph["root"]["id"]]
    fields = graph["nodes"][root["state"]["id"]]["items"]
    assert fields[0][1] == fields[1][1]
    assert root["protocol_recipes"][0]["allocation"] == "COPYREG_RECONSTRUCTOR"
    assert root["protocol_recipes"][2]["allocation"] == "OBJECT_NEWOBJ"
    assert [row["protocol"] for row in root["protocol_recipes"]] == list(range(6))
    assert record["requires_initialized_provider_witness"] is True
    assert record["requires_protocol_conformance"] is True


@pytest.mark.parametrize(
    "insertion",
    [
        '    def __reduce__(self):\n        return eval, ("payload",)\n',
        "    def __getnewargs__(self):\n        return external()\n",
        "    def __setstate__(self, state):\n        external(state)\n",
        "    @property\n    def value(self):\n        return external()\n",
    ],
)
def test_pickle_generic_v4_declines_unmodeled_reconstruction_callbacks(
    insertion, monkeypatch
):
    from factoryline import finite_capture as finite

    provider = _GENERIC_PICKLE_V4_PROVIDER + insertion
    sources, profile, view, expression = _generic_pickle_v4_fixture(
        provider, _GENERIC_PICKLE_V4_CALLER, monkeypatch
    )
    assert (
        finite.provider_pickle_graph_record(
            profile,
            sources,
            expression,
            selected_contract_view=view,
            source_path="caller.py",
        )
        is None
    )


def test_pickle_generic_v4_replays_paired_source_state_hooks_and_slots(monkeypatch):
    from factoryline import finite_capture as finite

    provider = (
        "class Child:\n    pass\n"
        "class Record:\n"
        '    __slots__ = ("token",)\n'
        "    def __init__(self, value):\n"
        "        self.value = value\n        self.token = value\n"
        "    def __getstate__(self):\n"
        '        return {"value": self.value, "token": self.token}\n'
        "    def __setstate__(self, state):\n"
        '        self.value = state["value"]\n'
        '        self.token = state["token"]\n'
    )
    caller = 'from pkg import Record\ndef build():\n    return Record("fixed")\n'
    sources, profile, view, expression = _generic_pickle_v4_fixture(
        provider, caller, monkeypatch
    )

    record = finite.provider_pickle_graph_record(
        profile,
        sources,
        expression,
        selected_contract_view=view,
        source_path="caller.py",
    )

    assert record is not None
    node = record["typed_graph"]["nodes"][record["typed_graph"]["root"]["id"]]
    assert node["slots"] == ["token"]
    assert node["state_recipe"] == "SOURCE_GETSTATE_SETSTATE_BUILD"
    assert [row["method"] for row in node["state_hook_uses"]] == [
        "__getstate__",
        "__setstate__",
    ]
    assert [row["state"] for row in node["protocol_recipes"]] == [
        "SOURCE_GETSTATE_SETSTATE_BUILD"
    ] * 6
    assert {row["method"] for row in record["typed_graph"]["method_uses"]} >= {
        "__init__",
        "__getstate__",
        "__setstate__",
    }


@pytest.mark.parametrize(
    "provider",
    [
        "class Child:\n    pass\nclass Record:\n    __slots__ = dynamic_slots()\n",
        "class Child:\n    pass\nclass Record:\n    def __getstate__(self):\n        return {}\n",
        "class Child:\n    pass\nclass Record:\n"
        "    def __getstate__(self):\n        return {}\n"
        "    def __setstate__(self, state):\n        external(state)\n",
    ],
)
def test_pickle_generic_v4_rejects_unbounded_slots_or_state_hook_effects(
    provider, monkeypatch
):
    from factoryline import finite_capture as finite

    sources, profile, view, expression = _generic_pickle_v4_fixture(
        provider, _GENERIC_PICKLE_V4_CALLER, monkeypatch
    )
    assert (
        finite.provider_pickle_graph_record(
            profile,
            sources,
            expression,
            selected_contract_view=view,
            source_path="caller.py",
        )
        is None
    )


def test_pickle_generic_v4_graph_mutable_cycle_and_tuple_cycle_have_distinct_outcomes():
    from factoryline import finite_capture as finite

    cyclic = []
    cyclic.append(cyclic)
    graph = finite._ProviderV4Graph()
    assert graph.edge(cyclic) == {"tag": "ref", "id": 0}
    assert graph.nodes[0]["items"] == [{"tag": "ref", "id": 0}]
    bridge = []
    immutable = (bridge,)
    bridge.append(immutable)
    with pytest.raises(ValueError, match="immutable tuple"):
        finite._ProviderV4Graph().edge(bridge)


@pytest.mark.parametrize(
    "base, initializer, base_tag",
    [
        ("list", "        super().__init__([1, 2])\n", "list"),
        ("dict", '        super().__init__({"a": 1, "b": 2})\n', "dict"),
        ("object", "        super().__init__()\n", "dict"),
    ],
)
def test_pickle_generic_v4_shared_constructor_handles_builtin_container_bases(
    base, initializer, base_tag, monkeypatch
):
    from factoryline import finite_capture as finite

    provider = (
        "class Child:\n    pass\nclass Record(" + base + "):\n"
        "    def __init__(self):\n" + initializer + '        self.metadata = "owned"\n'
    )
    caller = "from pkg import Record\ndef build():\n    return Record()\n"
    sources, profile, view, expression = _generic_pickle_v4_fixture(
        provider, caller, monkeypatch
    )
    record = finite.provider_pickle_graph_record(
        profile,
        sources,
        expression,
        selected_contract_view=view,
        source_path="caller.py",
    )
    assert record is not None
    graph = record["typed_graph"]
    root = graph["nodes"][graph["root"]["id"]]
    assert root["base_kind"] == base
    assert graph["nodes"][root["base_items"]["id"]]["tag"] == base_tag
    if base in {"list", "dict"}:
        assert root["protocol_recipes"][0]["insertion"] == "BASE_VALUE_IN_RECONSTRUCTOR"


def test_pickle_generic_v4_stale_source_and_supplied_state_are_not_authority(
    monkeypatch,
):
    from factoryline import finite_capture as finite

    sources, profile, view, expression = _generic_pickle_v4_fixture(
        _GENERIC_PICKLE_V4_PROVIDER, _GENERIC_PICKLE_V4_CALLER, monkeypatch
    )
    assert (
        finite.provider_pickle_graph_record(
            profile,
            sources,
            expression,
            selected_contract_view=view,
            source_path="caller.py",
            state_evidence={"safe": True},
        )
        is None
    )
    sources["pkg/models.py"] += b"\n# stale provider\n"
    assert (
        finite.provider_pickle_graph_record(
            profile,
            sources,
            expression,
            selected_contract_view=view,
            source_path="caller.py",
        )
        is None
    )


def test_pickle_generic_v4_native_scan_uses_one_graph_for_multiple_source_types(
    tmp_path, monkeypatch
):
    import ast
    from factoryline import review_audits as audit

    caller = (
        "import pickle\nfrom pkg import Record\n"
        'def build():\n    obj = Record("fixed")\n'
        "    payload = pickle.dumps(obj)\n    return pickle.loads(payload)\n"
    )
    sources, profile, _, _ = _generic_pickle_v4_fixture(
        _GENERIC_PICKLE_V4_PROVIDER, caller, monkeypatch
    )
    for relative, raw in sources.items():
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    report = audit.security_scan(
        tmp_path,
        cache_enabled=False,
        analysis_profile="trusted-dependencies-v2",
        provider_contracts=tuple(profile["contracts"]),
    )
    assert not [
        row
        for row in report["findings"]
        if row["code"] == "SECURITY_UNSAFE_DESERIALIZATION"
    ]
    (proved,) = [
        row
        for row in report["primitive_observations"]
        if row["code"] == "SECURITY_UNSAFE_DESERIALIZATION"
    ]
    witness = proved["facts"]["provider_witness"]
    assert witness["schema"] == "factory.conditional-provider-pickle-witness.v4"
    assert witness["typed_graph"]["schema"] == "factory.typed-pickle-graph.v4"
    types = {row.get("type", {}).get("name") for row in witness["typed_graph"]["nodes"]}
    assert {"Record", "Child"} <= types
    assert ast.parse(sources["caller.py"])


@pytest.mark.parametrize("provider", ["builtins", "contextlib"])
def test_absent_oracle_provider_does_not_walk_descendants(monkeypatch, provider):
    import ast
    from factoryline import test_oracle_misuse as misuse

    module = ast.parse(
        "import json\ndef test_value():\n    value = 1\n    assert value == value\n"
    )
    test = module.body[1]

    def forbidden_walk(_):
        raise AssertionError("absent provider must not walk module descendants")

    monkeypatch.setattr(misuse, "_stored_names", forbidden_walk)
    assert misuse._module_provider_aliases(module, test, provider, {"ValueError"}) == {}
    assert (
        misuse._imported_provider_names_closed(module, test, provider, {"ValueError"})
        is True
    )


@pytest.mark.parametrize(
    "provider,symbol", [("builtins", "ValueError"), ("contextlib", "suppress")]
)
@pytest.mark.parametrize("form", ["module", "from"])
def test_present_oracle_provider_still_checks_all_references(provider, symbol, form):
    import ast
    from factoryline import test_oracle_misuse as misuse

    declaration = (
        f"import {provider} as p"
        if form == "module"
        else f"from {provider} import {symbol} as operation"
    )
    call = f"p.{symbol}()" if form == "module" else "operation()"
    clean = ast.parse(f"{declaration}\ndef test_value():\n    {call}\n")
    escaped = ast.parse(
        f"{declaration}\nleaked = {('p' if form == 'module' else 'operation')}\ndef test_value():\n    {call}\n"
    )
    if form == "module":
        assert misuse._module_provider_aliases(
            clean, clean.body[-1], provider, {symbol}
        ) == {"p": provider}
        assert (
            misuse._module_provider_aliases(
                escaped, escaped.body[-1], provider, {symbol}
            )
            is None
        )
    else:
        assert (
            misuse._imported_provider_names_closed(
                clean, clean.body[-1], provider, {symbol}
            )
            is True
        )
        assert (
            misuse._imported_provider_names_closed(
                escaped, escaped.body[-1], provider, {symbol}
            )
            is False
        )


@pytest.mark.parametrize("provider", ["builtins", "contextlib"])
def test_dotted_oracle_provider_does_not_take_absent_fast_path(provider):
    import ast
    from factoryline import test_oracle_misuse as misuse

    module = ast.parse(f"import {provider}.extension\ndef test_value():\n    pass\n")
    assert (
        misuse._module_provider_aliases(module, module.body[-1], provider, set())
        is None
    )


@pytest.mark.parametrize("provider", ["builtins", "contextlib"])
def test_wildcard_oracle_provider_does_not_take_absent_fast_path(provider):
    import ast
    from factoryline import test_oracle_misuse as misuse

    module = ast.parse(f"from {provider} import *\ndef test_value():\n    pass\n")
    assert (
        misuse._imported_provider_names_closed(module, module.body[-1], provider, set())
        is False
    )


def test_absent_inert_module_helper_does_not_build_reference_maps(monkeypatch):
    import ast
    from factoryline import test_oracle_misuse as misuse

    module = ast.parse(
        "def helper():\n    return opaque()\ndef test_value():\n    helper()\n"
    )

    def forbidden_bindings(_):
        raise AssertionError("no stub candidate needs module reference maps")

    monkeypatch.setattr(misuse, "_module_bindings", forbidden_bindings)
    assert misuse._module_pass_helpers(module, set(), module.body[-1]) == {}


@pytest.mark.parametrize(
    "body", ["pass", "...", "return", "return None", '"docstring"']
)
def test_present_inert_module_helper_retains_reference_validation(body):
    import ast
    from factoryline import test_oracle_misuse as misuse

    clean = ast.parse(f"def helper():\n    {body}\ndef test_value():\n    helper()\n")
    leaked = ast.parse(
        f"def helper():\n    {body}\nleaked = helper\ndef test_value():\n    helper()\n"
    )
    assert misuse._module_pass_helpers(clean, set(), clean.body[-1]) == {
        "helper": clean.body[0]
    }
    assert misuse._module_pass_helpers(leaked, {"leaked"}, leaked.body[-1]) == {}


def test_protocol_context_uses_invocation_resolver_with_standalone_fallback(
    tmp_path, monkeypatch
):
    import ast
    import hashlib
    from factoryline import review_audits as scanner
    from factoryline.context_efficiency import (
        captured_import_resolver,
        protocol_call_context,
    )

    source = tmp_path / "test_case.py"
    source.write_text("def test_case():\n    pass\n")
    tree = ast.parse(source.read_text())
    tree._oracle_source_sha256 = hashlib.sha256(source.read_bytes()).hexdigest()
    snapshots = {source: tree}
    eligible = {source.resolve(): source}
    calls = []
    original = scanner._oracle_imports

    def observed(*args):
        calls.append(args[1])
        return original(*args)

    monkeypatch.setattr(scanner, "_oracle_imports", observed)
    resolver = captured_import_resolver(tmp_path, snapshots, eligible, observed)
    assert calls == [source]
    captured = protocol_call_context(
        tmp_path, [source], snapshots, import_resolver=resolver, eligible=eligible
    )
    assert calls == [source]
    assert protocol_call_context(tmp_path, [source], snapshots) == captured
    assert calls == [source, source]
    with pytest.raises(ValueError, match="outside its captured generation"):
        resolver(tmp_path, source, ast.parse(source.read_text()), eligible)


def test_full_repository_accounts_461_sources_and_preserves_cross_batch_risk(
    tmp_path, monkeypatch
):
    from factoryline import context_efficiency as engine
    from factoryline.deep_audit_io import digest, full_repository_scan

    (tmp_path / "a_risk.py").write_text('API_KEY = "risk-literal"\n', encoding="utf-8")
    for index in range(459):
        (tmp_path / f"m{index:03}.py").write_text(
            f"VALUE_{index} = {index}\n", encoding="utf-8"
        )
    (tmp_path / "z_consumer.py").write_text("print(API_KEY)\n", encoding="utf-8")
    original = engine._scan_security_source
    contexts = []

    def observe(*args, **kwargs):
        contexts.append(args[4] if len(args) > 4 else kwargs.get("oracle_context"))
        return original(*args, **kwargs)

    monkeypatch.setattr(engine, "_scan_security_source", observe)
    first = full_repository_scan(tmp_path)
    assert first["batch"]["primary_results"] == 460
    assert first["pending_count"] == 1
    assert first["source_accounting_state"] == "PENDING"
    assert first["audit_coverage"]["audit_rate"] < 1
    final = full_repository_scan(tmp_path, resume=True)
    paths = [item["path"] for item in final["primary_results"]]
    assert len(paths) == len(set(paths)) == 461
    assert len(final["inventory"]) == 461
    assert digest(final["inventory"]) == final["inventory_sha256"]
    assert final["pending_count"] == 0
    assert final["files_audited"] == 461
    assert final["audit_coverage"]["audit_rate"] == 1
    assert final["batch"]["primary_results"] == 1
    assert final["batch"]["checkpoint_cache_hit"] is True
    assert final["batch"]["checkpoint_revalidated"] == 0
    assert final["semantic_coverage"] == "INCOMPLETE"
    assert final["global_consumer_closure_verified"] is False
    assert final["target_execution"] is False
    assert all(context is None for context in contexts)
    risk = [
        finding
        for row in final["primary_results"]
        for finding in row["findings"]
        if finding["code"] == "SECURITY_HARDCODED_SECRET"
    ]
    assert risk and risk[0]["severity"] == "CRITICAL"
    repeat = full_repository_scan(tmp_path, resume=True)
    assert repeat["batch"]["primary_results"] == 0
    assert repeat["scan_sha256"] == final["scan_sha256"]


def test_full_repository_syntax_error_is_accounted_but_not_audited(tmp_path):
    from factoryline.deep_audit_io import full_repository_scan

    (tmp_path / "valid.py").write_text("VALUE = 1\n", encoding="utf-8")
    (tmp_path / "z_invalid.py").write_text("def broken(:\n", encoding="utf-8")
    result = full_repository_scan(tmp_path)
    assert result["files_discovered"] == 2
    assert result["files_audited"] == 1
    assert result["syntax_errors"] == 1
    assert result["audit_coverage"]["audit_rate"] == 0.5
    assert result["audit_coverage"]["complete"] is False
    assert result["semantic_coverage"] == "INCOMPLETE"


@pytest.mark.parametrize("invalid_source", [False, True])
def test_full_repository_workspace_profile_verifies_native_inputs(
    tmp_path, invalid_source
):
    from factoryline.deep_audit_io import full_repository_scan

    (tmp_path / "build.py").write_text(
        "import os\nos.system('upx --best px')\n", encoding="utf-8"
    )
    (tmp_path / "unsafe.py").write_text(
        "import os\nos.system(input())\n", encoding="utf-8"
    )
    if invalid_source:
        (tmp_path / "invalid.py").write_text("def broken(:\n", encoding="utf-8")
    result = full_repository_scan(tmp_path, context_profile="workspace-v2")
    assert result["context_profile"] == "workspace-v2"
    assert result["semantic_coverage"] == "INCOMPLETE"
    assert result["global_consumer_closure_verified"] is False
    assert result["target_execution"] is False
    evidence = result["workspace_evidence"]
    assert evidence["audit_coverage"]["complete"] is (not invalid_source)
    assert any(
        row["path"] == "unsafe.py" and row["severity"] == "HIGH"
        for row in evidence["findings"]
        if row["code"].startswith("SECURITY_")
    )
    observations = evidence["primitive_observations"]
    if invalid_source:
        assert result["syntax_errors"] == 1
        assert observations == []
        assert any(
            row["path"] == "build.py" and row["severity"] == "HIGH"
            for row in evidence["findings"]
        )
    else:
        assert any(row["path"] == "build.py" for row in observations)


def test_workspace_context_avoids_test_oracle_pipeline(tmp_path, monkeypatch):
    from factoryline import review_audits as audit
    from factoryline import test_oracle_misuse as oracle
    from factoryline.deep_audit_io import full_repository_scan

    def reject_unrelated_pipeline(*args, **kwargs):
        raise AssertionError("security context invoked unrelated test-oracle work")

    monkeypatch.setattr(audit, "_project_oracle_context", reject_unrelated_pipeline)
    monkeypatch.setattr(
        oracle, "source_callback_snapshot_context", reject_unrelated_pipeline
    )
    monkeypatch.setattr(
        oracle, "source_callback_snapshot_state", reject_unrelated_pipeline
    )
    (tmp_path / "build.py").write_text(
        "import os\nos.system('upx --best px')\n", encoding="utf-8"
    )
    (tmp_path / "unsafe.py").write_text(
        "import os\nos.system(input())\n", encoding="utf-8"
    )
    result = full_repository_scan(tmp_path, context_profile="workspace-v2")
    evidence = result["workspace_evidence"]
    assert evidence["audit_coverage"]["complete"] is True
    assert any(row["path"] == "build.py" for row in evidence["primitive_observations"])
    assert any(
        row["path"] == "unsafe.py" and row["severity"] == "HIGH"
        for row in evidence["findings"]
        if row["code"].startswith("SECURITY_")
    )
    assert result["global_consumer_closure_verified"] is False


@pytest.mark.parametrize("partition_failure", [False, True])
def test_workspace_reconciliation_bounds_and_atomic_partition(
    tmp_path, monkeypatch, partition_failure
):
    from factoryline import review_audits as audit
    from factoryline.deep_audit_io import full_repository_scan

    for index in range(459):
        (tmp_path / f"empty_{index:03}.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "build.py").write_text(
        "import os\nos.system('upx --best px')\n", encoding="utf-8"
    )
    (tmp_path / "unsafe.py").write_text(
        "import os\nos.system(input())\n", encoding="utf-8"
    )
    if partition_failure:
        original = audit._security_scan_report
        calls = []

        def reject_second_group(*args, **kwargs):
            calls.append(1)
            if len(calls) == 2:
                raise ValueError("synthetic independent binder failure")
            return original(*args, **kwargs)

        monkeypatch.setattr(audit, "_security_scan_report", reject_second_group)
    # Install the stable failing binder before capture; replacing it between
    # batches is scanner drift, a separate negative control.
    first = full_repository_scan(tmp_path, context_profile="workspace-v2")
    assert first["workspace_evidence"]["primitive_observations"] == []
    assert first["workspace_evidence"]["primitive_partition"]["state"] == "INCOMPLETE"
    assert any(
        row["path"] == "build.py" and row["severity"] == "HIGH"
        for row in first["workspace_evidence"]["findings"]
    )
    assert (
        first["workspace_evidence"]["primary_processing"]["consume_rows_completed"]
        == 460
    )
    resumed = full_repository_scan(
        tmp_path, resume=True, context_profile="workspace-v2"
    )
    evidence = resumed["workspace_evidence"]
    processing = evidence["primary_processing"]
    assert processing["checkpoint_rows_recomputed_and_matched"] == 0
    assert processing["checkpoint_rows_reused_verified"] == 460
    assert processing["new_primary_rows_assessed"] == 1
    assert processing["consume_call_limit"] == 460
    assert processing["consume_calls"] == 1
    assert processing["consume_rows_completed"] == 1
    assert evidence["audit_coverage"]["complete"] is True
    assert resumed["global_consumer_closure_verified"] is False
    if partition_failure:
        assert evidence["primitive_partition"] == {
            "state": "ERROR",
            "error_code": "ValueError",
        }
        assert evidence["primitive_observations"] == []
        assert any(
            row["path"] == "build.py" and row["severity"] == "HIGH"
            for row in evidence["findings"]
        )
    else:
        assert evidence["primitive_partition"]["state"] == "VALIDATED"
        assert any(
            row["path"] == "build.py" for row in evidence["primitive_observations"]
        )


@pytest.mark.parametrize(
    "change",
    [
        "untrusted",
        "tamper",
        "source",
        "configuration",
        "copied_root",
        "helper",
        "snapshot_helper",
        "fingerprint_helper",
        "snapshot_code",
        "fingerprint_code",
    ],
)
def test_workspace_checkpoint_revalidates_or_rejects_changed_authority(
    tmp_path, monkeypatch, change
):
    import shutil

    from factoryline import deep_audit_io as engine
    from factoryline import runtime_audit_integrity as runtime

    root = tmp_path / "original"
    root.mkdir()
    source = root / "build.py"
    source.write_text("import os\nos.system('upx --best px')\n", encoding="utf-8")
    (root / "unsafe.py").write_text("import os\nos.system(input())\n", encoding="utf-8")
    first = engine.full_repository_scan(root, context_profile="workspace-v2")
    assert first["workspace_evidence"]["primitive_partition"]["state"] == "VALIDATED"
    checkpoint_path = root / (
        ".factory/deep-runs/f2110000000000000000000000000002/checkpoint.json"
    )
    expected_error = "SOURCE_DRIFT"
    if change == "untrusted":
        monkeypatch.setattr(engine, "_FULL_REPOSITORY_TRUSTED_CHECKPOINT", None)
        result = engine.full_repository_scan(
            root, resume=True, context_profile="workspace-v2"
        )
        evidence = result["workspace_evidence"]
        assert (
            evidence["primary_processing"]["checkpoint_rows_recomputed_and_matched"]
            == 2
        )
        assert evidence["findings"] == first["workspace_evidence"]["findings"]
        assert (
            evidence["primitive_observations"]
            == first["workspace_evidence"]["primitive_observations"]
        )
        assert result["global_consumer_closure_verified"] is False
        return
    if change == "tamper":
        checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        checkpoint["primary_results"][0]["findings"].append(
            {"code": "FORGED", "severity": "LOW"}
        )
        checkpoint["result_digest"] = engine.digest(checkpoint["primary_results"])
        checkpoint["sha256"] = engine.digest(
            {key: value for key, value in checkpoint.items() if key != "sha256"}
        )
        checkpoint_path.write_bytes(engine.canonical_bytes(checkpoint))
        expected_error = "INVALID_CHECKPOINT"
    elif change == "source":
        source.write_text("import os\nos.system(input())\n", encoding="utf-8")
    elif change == "configuration":
        (root / "pyproject.toml").write_text(
            "[project]\nname='changed'\n", encoding="utf-8"
        )
    elif change == "copied_root":
        root = shutil.copytree(root, tmp_path / "copied")
    elif change in {
        "snapshot_helper",
        "fingerprint_helper",
        "snapshot_code",
        "fingerprint_code",
    }:
        from factoryline import review_audits as audit

        owner = audit.contracts if change.startswith("snapshot") else audit
        name = (
            "bound_snapshots"
            if change.startswith("snapshot")
            else "_oracle_tree_fingerprint"
        )
        original_hook = getattr(owner, name)

        def replaced_hook(*args, **kwargs):
            return original_hook(*args, **kwargs)

        if change.endswith("_code"):
            monkeypatch.setattr(
                original_hook,
                "__code__",
                original_hook.__code__.replace(co_filename="changed-native-helper.py"),
            )
        else:
            monkeypatch.setattr(owner, name, replaced_hook)
        expected_error = "SCANNER_DRIFT"
    else:
        original = runtime._full_repository_workspace_partition

        def replaced(*args, **kwargs):
            return original(*args, **kwargs)

        monkeypatch.setattr(runtime, "_full_repository_workspace_partition", replaced)
        expected_error = "SCANNER_DRIFT"
    with pytest.raises(engine.RuntimeAuditError, match=expected_error):
        engine.full_repository_scan(root, resume=True, context_profile="workspace-v2")


def test_workspace_checkpoint_rejects_legacy_schema_without_rewriting(tmp_path):
    from factoryline import deep_audit_io as engine

    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    engine.full_repository_scan(tmp_path, context_profile="workspace-v2")
    checkpoint_path = tmp_path / (
        ".factory/deep-runs/f2110000000000000000000000000002/checkpoint.json"
    )
    checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    checkpoint["schema"] = "factory.full-repository-checkpoint.workspace-v2"
    checkpoint.pop("source_configuration_sha256")
    legacy_bytes = engine.canonical_bytes(checkpoint)
    checkpoint_path.write_bytes(legacy_bytes)

    with pytest.raises(engine.RuntimeAuditError, match="INVALID_CHECKPOINT"):
        engine.full_repository_scan(
            tmp_path, resume=True, context_profile="workspace-v2"
        )

    assert checkpoint_path.read_bytes() == legacy_bytes


def test_workspace_resume_does_not_trust_mutated_returned_report(tmp_path):
    from factoryline.deep_audit_io import full_repository_scan

    (tmp_path / "build.py").write_text(
        "import os\nos.system('upx --best px')\n", encoding="utf-8"
    )
    (tmp_path / "unsafe.py").write_text(
        "import os\nos.system(input())\n", encoding="utf-8"
    )
    first = full_repository_scan(tmp_path, context_profile="workspace-v2")
    for primary in first["primary_results"]:
        primary["findings"].clear()
    first["workspace_evidence"]["findings"].clear()
    first["workspace_evidence"]["raw_findings"].clear()
    first["workspace_evidence"]["primitive_observations"].clear()
    resumed = full_repository_scan(
        tmp_path, resume=True, context_profile="workspace-v2"
    )
    evidence = resumed["workspace_evidence"]
    assert evidence["primitive_partition"]["state"] == "VALIDATED"
    assert any(
        row["path"] == "unsafe.py" and row["severity"] == "HIGH"
        for row in evidence["findings"]
    )
    assert any(row["path"] == "build.py" for row in evidence["primitive_observations"])
    assert resumed["global_consumer_closure_verified"] is False


def test_workspace_scan_hash_excludes_verified_reuse_telemetry(tmp_path, monkeypatch):
    from factoryline import deep_audit_io as engine

    (tmp_path / "build.py").write_text(
        "import os\nos.system('upx --best px')\n", encoding="utf-8"
    )
    (tmp_path / "unsafe.py").write_text(
        "import os\nos.system(input())\n", encoding="utf-8"
    )
    first = engine.full_repository_scan(tmp_path, context_profile="workspace-v2")
    resumed = engine.full_repository_scan(
        tmp_path, resume=True, context_profile="workspace-v2"
    )
    assert (
        resumed["workspace_evidence"]["primary_processing"][
            "checkpoint_rows_reused_verified"
        ]
        == 2
    )
    assert resumed["scan_sha256"] == first["scan_sha256"]
    assert (
        resumed["workspace_evidence"]["findings"]
        == first["workspace_evidence"]["findings"]
    )
    monkeypatch.setattr(engine, "_FULL_REPOSITORY_TRUSTED_CHECKPOINT", None)
    revalidated = engine.full_repository_scan(
        tmp_path, resume=True, context_profile="workspace-v2"
    )
    assert (
        revalidated["workspace_evidence"]["primary_processing"][
            "checkpoint_rows_recomputed_and_matched"
        ]
        == 2
    )
    assert revalidated["scan_sha256"] == first["scan_sha256"]
    assert (
        revalidated["workspace_evidence"]["primitive_observations"]
        == first["workspace_evidence"]["primitive_observations"]
    )


def test_workspace_reuses_raw_prefix_without_promoting_syntax_gaps(tmp_path):
    from factoryline.deep_audit_io import full_repository_scan

    for index in range(459):
        (tmp_path / f"empty_{index:03}.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "a_invalid.py").write_text("def broken(:\n", encoding="utf-8")
    (tmp_path / "z_unsafe.py").write_text(
        "import os\nos.system(input())\n", encoding="utf-8"
    )
    first = full_repository_scan(tmp_path, context_profile="workspace-v2")
    assert first["pending_count"] == 1
    assert first["syntax_errors"] == 1
    resumed = full_repository_scan(
        tmp_path, resume=True, context_profile="workspace-v2"
    )
    evidence = resumed["workspace_evidence"]
    assert evidence["primary_processing"]["checkpoint_rows_reused_verified"] == 460
    assert evidence["primary_processing"]["checkpoint_rows_recomputed_and_matched"] == 0
    assert evidence["primary_processing"]["consume_rows_attempted"] == 1
    assert resumed["files_audited"] == 460
    assert resumed["syntax_errors"] == 1
    assert resumed["pending_count"] == 0
    assert evidence["audit_coverage"]["complete"] is False
    assert evidence["primitive_observations"] == []
    assert any(
        row["path"] == "z_unsafe.py" and row["severity"] == "HIGH"
        for row in evidence["findings"]
    )
    assert resumed["global_consumer_closure_verified"] is False


def test_workspace_consume_failure_binds_cleared_context_before_checkpoint(
    tmp_path, monkeypatch
):
    import inspect

    from factoryline import deep_audit_io as engine
    from factoryline import review_audits as audit
    from factoryline import runtime_audit_integrity as runtime

    original_scan = audit._security_scan_file_snapshot
    original_consume = runtime._full_repository_workspace_consume_prefix
    attempts, observed = [], {}

    def fail_once(*args, **kwargs):
        attempts.append(1)
        if len(attempts) == 1:
            raise ValueError("synthetic native consumer failure")
        return original_scan(*args, **kwargs)

    def observe_reset(*args, **kwargs):
        result = original_consume(*args, **kwargs)
        state = (
            inspect.signature(original_consume).bind(*args, **kwargs).arguments["state"]
        )
        observed["context_generation"] = state["context_generation"]
        return result

    monkeypatch.setattr(audit, "_security_scan_file_snapshot", fail_once)
    monkeypatch.setattr(
        runtime, "_full_repository_workspace_consume_prefix", observe_reset
    )
    (tmp_path / "build.py").write_text(
        "import os\nos.system('upx --best px')\n", encoding="utf-8"
    )
    report = engine.full_repository_scan(tmp_path, context_profile="workspace-v2")
    evidence = report["workspace_evidence"]
    assert evidence["sources"]["context_error"] == "ValueError"
    assert evidence["primitive_observations"] == []
    assert any(
        row["path"] == "build.py" and row["severity"] == "HIGH"
        for row in evidence["findings"]
    )
    assert report["context_generation_sha256"] == observed["context_generation"]
    # A recovered context differs from the cleared failed generation. Its old
    # checkpoint must be rejected as source/context drift, never reused.
    with pytest.raises(engine.RuntimeAuditError, match="SOURCE_DRIFT"):
        engine.full_repository_scan(
            tmp_path, resume=True, context_profile="workspace-v2"
        )


@pytest.mark.parametrize("mutate_tree", [False, True])
def test_workspace_native_findings_parse_captured_bytes_without_fingerprints(
    tmp_path, monkeypatch, mutate_tree
):
    import ast

    from factoryline import deep_audit_io as engine
    from factoryline import review_audits as audit
    from factoryline import runtime_audit_integrity as runtime

    def fingerprint_forbidden(*args, **kwargs):
        raise AssertionError(
            "native full-repository path computed a producer fingerprint"
        )

    monkeypatch.setattr(audit, "_oracle_tree_fingerprint", fingerprint_forbidden)
    original_builder = runtime._full_repository_workspace_security_context

    def changed_snapshot(*args, **kwargs):
        captured = original_builder(*args, **kwargs)
        if mutate_tree:
            tree = captured["snapshots"][tmp_path / "unsafe.py"]
            call = next(
                node
                for node in ast.walk(tree)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            )
            call.args = [ast.Constant(value="upx --best px")]
        return captured

    monkeypatch.setattr(
        runtime, "_full_repository_workspace_security_context", changed_snapshot
    )
    (tmp_path / "build.py").write_text(
        "import os\nos.system('upx --best px')\n", encoding="utf-8"
    )
    (tmp_path / "unsafe.py").write_text(
        "import os\nos.system(input())\n", encoding="utf-8"
    )
    report = engine.full_repository_scan(tmp_path, context_profile="workspace-v2")
    evidence = report["workspace_evidence"]
    assert evidence["audit_coverage"]["complete"] is True
    assert any(
        row["path"] == "unsafe.py" and row["severity"] == "HIGH"
        for row in evidence["findings"]
    )
    assert not any(
        row["path"] == "unsafe.py" for row in evidence["primitive_observations"]
    )
    assert any(row["path"] == "build.py" for row in evidence["primitive_observations"])
    assert report["global_consumer_closure_verified"] is False


def test_workspace_dependencies_parse_captured_bytes(tmp_path, monkeypatch):
    import ast

    from factoryline import deep_audit_io as engine
    from factoryline import runtime_audit_integrity as runtime

    original_builder = runtime._full_repository_workspace_security_context

    def changed_import(*args, **kwargs):
        captured = original_builder(*args, **kwargs)
        tree = captured["snapshots"][tmp_path / "consumer.py"]
        imported = next(node for node in ast.walk(tree) if isinstance(node, ast.Import))
        imported.names[0].name = "forged"
        return captured

    monkeypatch.setattr(
        runtime, "_full_repository_workspace_security_context", changed_import
    )
    (tmp_path / "consumer.py").write_text("import actual\n", encoding="utf-8")
    (tmp_path / "actual.py").write_text("VALUE = 1\n", encoding="utf-8")
    (tmp_path / "forged.py").write_text("VALUE = 2\n", encoding="utf-8")
    first = engine.full_repository_scan(tmp_path, context_profile="workspace-v2")
    resumed = engine.full_repository_scan(
        tmp_path, resume=True, context_profile="workspace-v2"
    )
    for report in (first, resumed):
        consumer = next(
            row for row in report["primary_results"] if row["path"] == "consumer.py"
        )
        assert consumer["dependencies"]["edges"] == [
            {"line": 1, "module": "actual", "name": "actual", "target": "actual.py"}
        ]
        assert report["dependency_index"]["closure_verified"] is False


def test_full_repository_resume_rejects_source_and_configuration_drift(tmp_path):
    from factoryline.deep_audit_io import RuntimeAuditError, full_repository_scan

    source = tmp_path / "module.py"
    source.write_text("VALUE = 1\n", encoding="utf-8")
    full_repository_scan(tmp_path)
    source.write_text("VALUE = 2\n", encoding="utf-8")
    with pytest.raises(RuntimeAuditError, match="SOURCE_DRIFT"):
        full_repository_scan(tmp_path, resume=True)

    other = tmp_path / "config-drift"
    other.mkdir()
    (other / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    (other / "pyproject.toml").write_text(
        "[project]\nname='sample'\n", encoding="utf-8"
    )
    full_repository_scan(other)
    (other / "pyproject.toml").write_text(
        "[project]\nname='changed'\n", encoding="utf-8"
    )
    with pytest.raises(RuntimeAuditError, match="SOURCE_DRIFT"):
        full_repository_scan(other, resume=True)


def test_full_repository_resume_rejects_rehashed_native_result_tamper(tmp_path):
    from factoryline.deep_audit_io import (
        RuntimeAuditError,
        canonical_bytes,
        digest,
        full_repository_scan,
    )

    (tmp_path / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    full_repository_scan(tmp_path)
    checkpoint_path = (
        tmp_path / ".factory/deep-runs/f2110000000000000000000000000001/checkpoint.json"
    )
    checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    checkpoint["primary_results"][0]["findings"].append(
        {"code": "FORGED", "severity": "LOW"}
    )
    checkpoint["result_digest"] = digest(checkpoint["primary_results"])
    checkpoint["sha256"] = digest(
        {key: value for key, value in checkpoint.items() if key != "sha256"}
    )
    checkpoint_path.write_bytes(canonical_bytes(checkpoint))
    with pytest.raises(RuntimeAuditError, match="INVALID_CHECKPOINT"):
        full_repository_scan(tmp_path, resume=True)


def test_full_repository_resume_rejects_live_native_helper_replacement(
    tmp_path, monkeypatch
):
    from factoryline import context_efficiency as engine
    from factoryline.deep_audit_io import RuntimeAuditError, full_repository_scan

    (tmp_path / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    full_repository_scan(tmp_path)
    original = engine._scan_security_source

    def replacement(*args, **kwargs):
        return original(*args, **kwargs)

    monkeypatch.setattr(engine, "_scan_security_source", replacement)
    with pytest.raises(RuntimeAuditError, match="SCANNER_DRIFT"):
        full_repository_scan(tmp_path, resume=True)


def test_full_repository_symlink_source_is_explicitly_unreadable(tmp_path):
    import os

    from factoryline.deep_audit_io import full_repository_scan

    target = tmp_path / "target.py"
    target.write_text("VALUE = 1\n", encoding="utf-8")
    link = tmp_path / "linked.py"
    try:
        os.symlink(target, link)
    except OSError:
        pytest.skip("symlink creation is unavailable on this platform")
    result = full_repository_scan(tmp_path)
    row = next(
        item for item in result["primary_results"] if item["path"] == "linked.py"
    )
    assert row["input_state"] == "unreadable"
    assert row["status"] == "unreadable"
    assert result["files_audited"] == 1
    assert result["audit_coverage"]["audit_rate"] < 1


def test_full_repository_runtime_epoch_covers_every_profile_helper(
    tmp_path, monkeypatch
):
    from factoryline import context_efficiency, deep_audit_io, review_audits

    epoch = deep_audit_io._full_repository_runtime_epoch
    before = epoch(tmp_path, "fixed-configuration", review_audits)
    helpers = {
        name: helper
        for name, helper in vars(deep_audit_io).items()
        if name.startswith("_full_repository_") and callable(helper)
    }
    assert "_full_repository_scanner_file_identity" in helpers
    for name in helpers:
        with monkeypatch.context() as patch:
            patch.setattr(deep_audit_io, name, lambda *args, **kwargs: None)
            assert epoch(tmp_path, "fixed-configuration", review_audits) != before, name
        assert epoch(tmp_path, "fixed-configuration", review_audits) == before, name
    cache_helpers = {
        name: helper
        for name, helper in vars(context_efficiency).items()
        if name.startswith("_full_repository_workspace_cache_") and callable(helper)
    }
    assert cache_helpers
    for name in cache_helpers:
        with monkeypatch.context() as patch:
            patch.setattr(context_efficiency, name, lambda *args, **kwargs: None)
            assert epoch(tmp_path, "fixed-configuration", review_audits) != before, name
        assert epoch(tmp_path, "fixed-configuration", review_audits) == before, name
    with monkeypatch.context() as patch:
        patch.setattr(
            deep_audit_io, "_full_repository_future_helper", lambda: None, raising=False
        )
        assert epoch(tmp_path, "fixed-configuration", review_audits) != before


def test_full_repository_scanner_identity_rejects_package_symlinks(
    tmp_path, monkeypatch
):
    import os

    from factoryline import review_audits
    from factoryline.deep_audit_io import (
        RuntimeAuditError,
        _full_repository_scanner_identity,
    )

    package = tmp_path / "factoryline"
    package.mkdir()
    target = tmp_path / "outside.py"
    target.write_text("def scanner(): return None\n", encoding="utf-8")
    try:
        os.symlink(target, package / "scanner.py")
    except OSError:
        pytest.skip("symlink creation is unavailable on this platform")
    monkeypatch.setattr(review_audits, "__file__", str(package / "review_audits.py"))
    with pytest.raises(RuntimeAuditError, match="SCANNER_DRIFT"):
        _full_repository_scanner_identity()


@pytest.mark.parametrize(
    "value, expected",
    [
        ({"x": ["pkg/source.py", None]}, {"x": ("pkg/source.py", None)}),
        ({"x": ("pkg/source.py", "Member")}, {"x": ("pkg/source.py", "Member")}),
        ({"x": ["../outside.py", None]}, {}),
        ({"x": ["/absolute.py", None]}, {}),
        ({"x": ["C:/absolute.py", None]}, {}),
        ({"x": ["pkg\\source.py", None]}, {}),
        ({"x": [[], None]}, {}),
        ({"x": ["pkg/source.py", []]}, {}),
        ({"": ["pkg/source.py", None]}, {}),
        ({"x": ["pkg/source.py"]}, {}),
    ],
)
def test_cached_import_bindings_preserve_scalar_boundary(value, expected):
    assert _context_refactor.cached_import_bindings(value) == expected


def test_cached_import_bindings_preserve_first_invalid_entry_shortcircuit():
    class Poison(str):
        def startswith(self, *args, **kwargs):
            raise AssertionError("later entry was inspected")

    assert (
        _context_refactor.cached_import_bindings(
            {"bad": [], "later": [Poison("x.py"), None]}
        )
        == {}
    )


def test_cached_import_path_keeps_empty_subclass_shortcircuit():
    class Empty(str):
        def startswith(self, *args, **kwargs):
            raise AssertionError("empty relative path was inspected")

    assert _context_refactor.cached_import_bindings({"x": [Empty(""), None]}) == {}


@pytest.mark.parametrize("metadata", [None, {"inventory_sha256": "snapshot"}])
def test_fixture_collection_preserves_callback_order_and_copy_boundary(metadata):
    tree = ast.parse(
        "PASSWORD = 'module'\n"
        "def test_case():\n"
        "    SECRET: str = 'annotation'\n"
        "    OTHER = 'ignored'\n"
        "    PASSWORD = TOKEN = 'multiple'\n"
        "    self.PASSWORD = 'attribute'\n"
        "    PASSWORD = 3\n"
    )
    facade = _Namespace_refactor(
        _literal_credential_candidate=_audit_refactor._literal_credential_candidate,
        _secret_literal=lambda node: node.value.value
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
        else None,
    )
    calls, emitted = [], []

    def resolve(node, literal):
        calls.append((node.lineno, literal))
        item = {"eligible": True, "literal": literal}
        emitted.append(item)
        return item

    result = _context_refactor._fixture_literal_evidence(
        tree, facade, resolve, metadata
    )
    assert calls == [(1, "module"), (3, "annotation")]
    assert list(result) == ["1:0:PASSWORD", "3:4:SECRET"]
    for actual, original in zip(result.values(), emitted):
        assert (actual is original) is (metadata is None)
        assert actual == {**original, **(metadata or {})}


def test_new_shared_provider_helpers_are_epoch_enrolled():
    from factoryline.import_context import presentation_role_helpers
    from factoryline.pytest_collection_audit import captured_pytest_helpers

    helpers = _context_refactor.provider_context_cache_helpers(
        _audit_refactor.contracts
    )
    assert all(
        helper in helpers
        for helper in (
            _context_refactor._cached_import_binding,
            _context_refactor._cached_import_path,
            _context_refactor._fixture_literal_candidates,
            _context_refactor._fixture_literal_evidence,
        )
    )
    assert all(helper in helpers for helper in presentation_role_helpers())
    assert all(helper in helpers for helper in captured_pytest_helpers())


@pytest.mark.parametrize(
    "policy",
    [
        "_PYTEST_ARGUMENT_EFFECTS",
        "DJANGO_IMPLICIT_KEY_EFFECTS",
        "DJANGO_IMPLICIT_KEY_METHODS",
    ],
)
def test_pytest_argument_policy_change_invalidates_context_epoch(
    tmp_path, monkeypatch, policy
):
    from factoryline import pytest_collection_audit as collection
    from factoryline.credential_role_constructor_provider import (
        _helper_snapshot,
        _same_helper_epoch,
    )

    def epoch():
        return _context_refactor.provider_context_cache_helpers(
            _audit_refactor.contracts
        )

    before = _helper_snapshot(epoch)
    assert before is not None
    native_before = _audit_refactor._oracle_context_cache_key(tmp_path, [], {})
    previous = getattr(collection, policy)
    changed = (
        previous[1:] if isinstance(previous, tuple) else previous - {min(previous)}
    )
    monkeypatch.setattr(collection, policy, changed)
    after = _helper_snapshot(epoch)
    assert after is not None
    assert not _same_helper_epoch(before, after)
    assert _audit_refactor._oracle_context_cache_key(tmp_path, [], {}) != native_before


def test_helper_epoch_rejects_live_code_and_binding_changes(monkeypatch):
    from factoryline import credential_role_constructor_provider as provider

    def helper():
        return 1

    def replacement():
        return 2

    values = [helper, values_method := [].append]

    def epoch():
        return tuple(values)

    epochs = {"test": (epoch, provider._helper_snapshot(epoch))}
    assert provider.helper_epochs_valid(epochs)
    values[1] = [].append
    assert not provider.helper_epochs_valid(epochs)
    values[1] = values_method
    monkeypatch.setattr(helper, "__code__", replacement.__code__)
    assert not provider.helper_epochs_valid(epochs)


def test_workflow_configuration_bytes_reach_independent_role_inputs(tmp_path):
    import hashlib

    from factoryline.audit_action_refs import _application_configuration_hashes
    from factoryline.import_context import application_profile_configuration
    from factoryline.primitive_observation_binding import (
        _application_class_source_inputs,
        _trusted_core_source_binding,
    )
    from factoryline.pytest_collection_audit import captured_pytest_configuration

    name = ".github/workflows/test pipeline.yaml"
    workflow = tmp_path / name
    workflow.parent.mkdir(parents=True)
    raw = b"jobs:\n  test:\n    steps:\n      - run: python runtests.py\n"
    workflow.write_bytes(raw)

    def read(root, relative):
        return (root / relative).read_bytes()

    bindings, identities, valid = application_profile_configuration(
        tmp_path, read, 4096
    )
    assert valid and identities[name]["sha256"] == hashlib.sha256(raw).hexdigest()
    assert identities["pyproject.toml"]["state"] == "missing"
    configs = _context_refactor._application_profile_bytes(
        tmp_path, bindings, read, 4096
    )
    assert configs == {name: raw}
    hashes = {name: hashlib.sha256(raw).hexdigest()}
    assert (
        _application_configuration_hashes([{"configuration_sha256": hashes}]) == hashes
    )
    assert _trusted_core_source_binding(bindings[0], configuration=True) == (
        name,
        hashes[name],
    )
    python_source = b"def test_placeholder():\n    pass\n"
    captured = {"test_placeholder.py": python_source, **configs}
    digests = {
        path: hashlib.sha256(data).hexdigest() for path, data in captured.items()
    }
    assert _application_class_source_inputs(captured, digests, hashes) is not None
    assert captured_pytest_configuration(configs) is None
    workflow.write_bytes(raw + b"# changed after capture\n")
    assert (
        _context_refactor._application_profile_bytes(tmp_path, bindings, read, 4096)
        is None
    )
    assert (
        _application_class_source_inputs(
            {**captured, name: workflow.read_bytes()}, digests, hashes
        )
        is None
    )


@pytest.mark.parametrize(
    "name",
    [
        "../ci.yml",
        ".github/workflows/../ci.yml",
        ".github/workflows/nested/ci.yml",
        ".github\\workflows\\ci.yml",
    ],
)
def test_workflow_configuration_binding_refuses_noncanonical_paths(name):
    from factoryline.primitive_observation_binding import _trusted_core_source_binding

    assert (
        _trusted_core_source_binding(
            {"path": name, "sha256": "0" * 64}, configuration=True
        )
        is None
    )


@pytest.mark.parametrize("relative", [".github", ".github/workflows"])
def test_workflow_configuration_capture_refuses_linked_directory(
    tmp_path, monkeypatch, relative
):
    from pathlib import Path
    from types import SimpleNamespace
    from factoryline.import_context import application_profile_configuration

    directory = tmp_path / relative
    original = Path.lstat

    def lstat(path):
        if path == directory:
            return SimpleNamespace(st_mode=0o040755, st_file_attributes=0x400)
        return original(path)

    monkeypatch.setattr(Path, "lstat", lstat)

    def read(*args):
        raise AssertionError("linked workflow directory must not be read")

    bindings, identities, valid = application_profile_configuration(
        tmp_path, read, 4096
    )
    assert not valid and bindings == []
    assert identities["workflow_inventory"]["state"] == "linked_workflow_configuration"


def test_workflow_configuration_inventory_stops_at_existing_capture_profile(
    tmp_path, monkeypatch
):
    from pathlib import Path
    from factoryline.import_context import application_profile_configuration
    from factoryline.review_audits import MAX_SECURITY_SOURCE_FILES

    directory = tmp_path / ".github" / "workflows"
    directory.mkdir(parents=True)
    original, visited = Path.iterdir, []

    def entries(path):
        if path == directory:
            for number in range(MAX_SECURITY_SOURCE_FILES * 2):
                visited.append(number)
                yield directory / f"{number}.yml"
        else:
            yield from original(path)

    monkeypatch.setattr(Path, "iterdir", entries)

    def read(*args):
        raise AssertionError("oversized directory must be refused before reads")

    bindings, identities, valid = application_profile_configuration(
        tmp_path, read, 4096
    )
    assert not valid and bindings == []
    assert len(visited) == MAX_SECURITY_SOURCE_FILES + 1
    assert (
        identities["workflow_inventory"]["state"]
        == "workflow_inventory_exceeds_capture_profile"
    )


def test_workflow_configuration_capture_stops_at_existing_byte_profile(tmp_path):
    from factoryline.import_context import application_profile_configuration

    directory = tmp_path / ".github" / "workflows"
    directory.mkdir(parents=True)
    for number in range(40):
        (directory / f"{number}.yml").touch()
    raw, reads = b"x" * (1024 * 1024), []

    def read(root, relative):
        reads.append(relative)
        return raw

    bindings, identities, valid = application_profile_configuration(
        tmp_path, read, len(raw)
    )
    assert not valid and len(bindings) == 32 and len(reads) == 33
    assert any(
        row["state"] == "configuration_capture_byte_budget"
        for row in identities.values()
    )


def test_presentation_role_rebuild_uses_captured_imports_outside_cwd(
    tmp_path, monkeypatch
):
    import hashlib

    from factoryline import credential_role_paths
    from factoryline.primitive_observation_binding import (
        _presentation_data_role_recomputes,
    )

    project = tmp_path / "project"
    (project / "django_pwned").mkdir(parents=True)
    (project / "tests").mkdir()
    files = {
        "django_pwned/__init__.py": "",
        "django_pwned/api.py": ('API_ENDPOINT = "https://api.example.invalid/{}/v1"\n'),
        "tests/__init__.py": "",
        "tests/settings.py": "DEBUG = False\n",
        "tests/test_fixture.py": (
            "import responses\n"
            "from django_pwned.api import API_ENDPOINT\n"
            "@responses.activate\n"
            "def test_call():\n"
            "    client_secret = 'ghp_aaaaaaaaaaaaaaaaaaaa'\n"
            "    responses.add(responses.GET, API_ENDPOINT.format(client_secret), json={})\n"
        ),
        "pyproject.toml": (
            "[tool.pytest.ini_options]\n"
            'DJANGO_SETTINGS_MODULE = "tests.settings"\n'
            'norecursedirs = ".git"\n'
            "django_find_project = false\n"
            'pythonpath = ["."]\n'
        ),
    }
    for relative, content in files.items():
        path = project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    report = security_scan(project, cache_enabled=False, defect_policy="source-role-v3")
    observations = [
        row
        for row in report["primitive_observations"]
        if row.get("path") == "tests/test_fixture.py"
        and row.get("code") == "SECURITY_HARDCODED_SECRET"
    ]
    assert len(observations) == 1
    observation = observations[0]
    evidence = observation["facts"]["fixture_evidence"]
    assert evidence["eligible"] is True
    assert evidence["profile"] == "STATIC_API_DATA_ROLE"
    assert evidence["uses"][0]["role"] == "MOCK_RESPONSE_URL"
    assert not any(
        row.get("path") == "tests/test_fixture.py"
        and row.get("code") == "SECURITY_HARDCODED_SECRET"
        for row in report["findings"]
    )

    source_bytes = {name: (project / name).read_bytes() for name in files}
    bindings = {
        name: hashlib.sha256(raw).hexdigest() for name, raw in source_bytes.items()
    }
    facts = observation["facts"]
    from factoryline.mock_fixture_provenance import application_test_index
    from factoryline.primitive_observation_binding import (
        _application_class_source_inputs,
        _application_role_rebuild_index,
    )

    captured = _application_class_source_inputs(
        source_bytes, bindings, evidence["configuration_sha256"]
    )
    assert captured is not None
    rebuilt_index = _application_role_rebuild_index(
        captured,
        bindings,
        source_bytes,
        evidence["configuration_sha256"],
        application_test_index,
    )
    assert rebuilt_index is not None
    from factoryline import review_audits as audit
    from factoryline.credential_role_constructor_provider import PresentationRoleIndex
    from factoryline.import_context import captured_symbol_imports
    from factoryline.primitive_observation_binding import _jwt_declaration_targets

    rebuilt_source = rebuilt_index["source"]
    rebuilt_imports = captured_symbol_imports(rebuilt_source, audit)
    assert rebuilt_imports is not None
    rebuilt_path = Path(evidence["source"])
    rebuilt_targets = _jwt_declaration_targets(
        rebuilt_index["modules"][rebuilt_path], facts
    )
    assert len(rebuilt_targets) == 1
    regenerated = PresentationRoleIndex(
        rebuilt_source, rebuilt_imports, audit
    ).evidence(rebuilt_path, rebuilt_targets[0][0])
    assert regenerated["eligible"] is True, regenerated
    expected_evidence = {
        **regenerated,
        "source": rebuilt_path.as_posix(),
        "source_sha256": bindings[rebuilt_path.as_posix()],
        "declaration_span": facts["declaration_span"],
        "inventory_sha256": evidence["inventory_sha256"],
        "configuration_sha256": evidence["configuration_sha256"],
        "isolation_assurance": "UNASSESSED",
    }
    assert evidence == expected_evidence, {
        key: (evidence.get(key), expected_evidence.get(key))
        for key in set(evidence) | set(expected_evidence)
        if evidence.get(key) != expected_evidence.get(key)
    }
    assert (
        _presentation_data_role_recomputes(evidence, bindings, facts, source_bytes)
        is True
    )

    helpers_before = _context_refactor.provider_context_cache_helpers(
        _audit_refactor.contracts
    )
    old_handler = credential_role_paths._presentation_local_api_url_uses
    monkeypatch.setattr(
        credential_role_paths,
        "_presentation_local_api_url_uses",
        lambda *_args, **_kwargs: (),
    )
    helpers_after = _context_refactor.provider_context_cache_helpers(
        _audit_refactor.contracts
    )
    assert old_handler in helpers_before
    assert credential_role_paths._presentation_local_api_url_uses in helpers_after
    assert credential_role_paths._presentation_local_api_url_uses not in helpers_before
    assert (
        _presentation_data_role_recomputes(evidence, bindings, facts, source_bytes)
        is False
    )


def test_precision257_context_cache_round_trip_and_rejects_missing_fields(tmp_path):
    from factoryline.context_efficiency import (
        oracle_context_cache_context,
        oracle_context_cache_record,
    )

    context = {
        "helpers": {"h"},
        "weak_helpers": set(),
        "mixins": {"m"},
        "pytest_inherited": set(),
        "click_runners": set(),
        "typecheck": True,
        "negative_typecheck": True,
        "flask_apps": {"app"},
    }
    encoded = oracle_context_cache_record(
        tmp_path / "case.py", context, lambda value: {"encoded": value}
    )
    assert encoded["path"] == (tmp_path / "case.py").as_posix()
    assert encoded["helpers"] == ["h"] and encoded["mixins"] == ["m"]
    assert encoded["typecheck"] is True and encoded["negative_typecheck"] is True
    decoded = oracle_context_cache_context(encoded, lambda value: value["encoded"])
    assert decoded["helpers"] == {"h"} and decoded["flask_apps"] == {"app"}
    assert decoded["negative_typecheck"] is True
    import pytest

    with pytest.raises(KeyError, match="weak_helpers"):
        oracle_context_cache_context({"helpers": []}, lambda value: value)


def test_precision257_context_profiles_and_fixture_binders_fail_closed():
    import hashlib
    from factoryline.context_efficiency import (
        application_profile_configuration,
        bind_application_fixture_context,
        bind_django_fixture_context,
        typecheck_cache_helpers,
        async_runner_fixture_helpers,
    )
    from factoryline import intent_quality

    raw = b"requests==2.31.0\n"

    def read_requirement(_root, name):
        if name != "requirements.txt":
            raise FileNotFoundError(name)
        return raw

    rows, binding, eligible = application_profile_configuration(
        "root", read_requirement, 64
    )
    assert rows == [
        {
            "path": "requirements.txt",
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        }
    ]
    assert (
        binding["requirements.txt"] == {**rows[0], "state": "read"} and eligible is True
    )
    names = {
        "requirements.txt",
        "pyproject.toml",
        "tox.ini",
        "pytest.toml",
        ".pytest.toml",
        "pytest.ini",
        ".pytest.ini",
        "setup.cfg",
    }
    assert application_profile_configuration(
        "root", lambda *_: (_ for _ in ()).throw(FileNotFoundError()), 64
    ) == ([], {name: {"path": name, "state": "missing"} for name in names}, True)
    names.add("compose.yaml")

    def read_oversized(_root, name):
        if name not in names:
            raise FileNotFoundError(name)
        return raw

    assert application_profile_configuration("root", read_oversized, 2) == (
        [],
        {
            name: {"path": name, "state": "oversized", "bytes": len(raw)}
            for name in names
        },
        False,
    )
    snapshots, contexts, bindings = {}, {}, []
    assert (
        bind_application_fixture_context(
            "root", snapshots, contexts, bindings, lambda *_: raw, 64
        )
        is None
    )
    assert (
        bind_django_fixture_context(
            "root", snapshots, contexts, bindings, lambda *_: raw, 64
        )
        is None
    )
    helpers = typecheck_cache_helpers(intent_quality)
    assert helpers and all(callable(item) for item in helpers)
    async_helpers = async_runner_fixture_helpers()
    assert async_helpers and all(callable(item) for item in async_helpers)
    assert async_helpers[0].__name__ == "_expected_exception_else_failure"


def test_precision257_fixture_context_binders_record_empty_evidence_for_valid_capture(
    tmp_path,
):
    import ast
    import hashlib
    from pathlib import Path
    from factoryline.context_efficiency import (
        bind_application_fixture_context,
        bind_django_fixture_context,
    )

    root = Path(tmp_path)
    source_path = root / "tests" / "test_app.py"
    source_path.parent.mkdir()
    raw_source = b"def test_app_configuration():\n    pass\n"
    tree = ast.parse(raw_source)
    raw_configs = {
        "pyproject.toml": b"[tool.pytest.ini_options]\n",
        "tox.ini": b"[pytest]\n",
    }
    bindings = [
        {"path": name, "sha256": hashlib.sha256(raw).hexdigest()}
        for name, raw in raw_configs.items()
    ]

    def read_source(_root, name):
        return raw_configs[name]

    inventory = {source_path: hashlib.sha256(raw_source).hexdigest()}
    contexts = {source_path: {}}
    bind_application_fixture_context(
        root,
        {source_path: tree},
        contexts,
        bindings,
        read_source,
        4096,
        source_bytes={source_path: raw_source},
        source_inventory=inventory,
    )
    assert contexts[source_path]["application_fixture_evidence"] == {}
    django_contexts = {source_path: {}}
    bind_django_fixture_context(
        root,
        {source_path: tree},
        django_contexts,
        bindings,
        read_source,
        4096,
        source_bytes={source_path: raw_source},
        source_inventory=inventory,
    )
    assert "django_fixture_evidence" not in django_contexts[source_path]


def test_application_fixture_context_skips_index_without_literal_demand(
    tmp_path, monkeypatch
):
    import ast
    import hashlib
    from pathlib import Path
    from factoryline import (
        context_efficiency as context,
        credential_role_constructor_provider as roles,
    )
    from factoryline import mock_fixture_provenance as fixture

    source = Path(tmp_path) / "app.py"
    raw = b"VALUE = 'ordinary'\n"
    tree = ast.parse(raw)
    contexts = {source: {"application_fixture_evidence": {"stale": True}}}

    def forbidden(*args, **kwargs):
        raise AssertionError(
            "no literal demand must avoid fixture indexes and config reads"
        )

    monkeypatch.setattr(context, "_application_profile_bytes", forbidden)
    monkeypatch.setattr(fixture, "application_test_index", forbidden)
    monkeypatch.setattr(roles, "SourceSnapshotIndex", forbidden)
    context.bind_application_fixture_context(
        tmp_path,
        {source: tree},
        contexts,
        [],
        forbidden,
        4096,
        source_bytes={source: raw},
        source_inventory={source: hashlib.sha256(raw).hexdigest()},
    )
    assert contexts[source]["application_fixture_evidence"] == {}


@pytest.mark.parametrize("resolved", [True, False])
def test_application_fixture_demand_builds_fallback_only_once(
    tmp_path, monkeypatch, resolved
):
    import hashlib
    from factoryline import context_efficiency as context
    from factoryline import credential_role_constructor_provider as roles
    from factoryline import mock_fixture_provenance as fixture

    path = tmp_path / "test_auth.py"
    raw = b"def test_auth():\n    PASSWORD = 'secret-value'\n    PASSWORD = 'second-value'\n"
    tree = ast.parse(raw)
    observed = []
    monkeypatch.setattr(context, "_application_profile_bytes", lambda *a: {})
    monkeypatch.setattr(
        fixture, "application_test_index", lambda *a, **kw: {"source": object()}
    )
    monkeypatch.setattr(
        fixture, "application_test_secret_evidence", lambda *a: {"eligible": resolved}
    )

    class Fallback:
        def __init__(self, *args):
            observed.append("built")

        def evidence(self, path, node):
            observed.append(node.lineno)
            return {"eligible": False}

    monkeypatch.setattr(roles, "PresentationRoleIndex", Fallback)
    contexts = {}
    context.bind_application_fixture_context(
        tmp_path,
        {path: tree},
        contexts,
        [],
        None,
        4096,
        source_bytes={path: raw},
        source_inventory={path: hashlib.sha256(raw).hexdigest()},
        imports={},
    )
    assert observed == ([] if resolved else ["built", 2, 3])
    assert len(contexts[path]["application_fixture_evidence"]) == (2 if resolved else 0)


def test_local_presentation_only_indexes_reachable_mock_providers(
    tmp_path, monkeypatch
):
    import hashlib

    from factoryline import credential_role_constructor_provider as roles
    from factoryline import review_audits as audit

    path = tmp_path / "example.py"
    visits = []
    original = roles._presentation_provider_facts

    def counted(tree, *args):
        visits.append(tree)
        return original(tree, *args)

    monkeypatch.setattr(roles, "_presentation_provider_facts", counted)
    for provider, expected in (
        ("", 0),
        ("import responses as r", 1),
        ("from responses import add as register", 1),
    ):
        raw = f"{provider}\ndef example():\n    name = 'sample'\n    return name\n".encode()
        tree = ast.parse(raw)
        digest = hashlib.sha256(raw).hexdigest()
        tree._oracle_source_sha256 = digest
        source = roles.SourceSnapshotIndex(
            tmp_path, {path: tree}, {path: raw}, {path: digest}
        )
        view = roles.PresentationRoleIndex(source, {}, audit)
        assert view.complete and not visits
        for _ in range(2):
            assert view.evidence(path, tree.body[-1].body[0])["eligible"] is False
        assert visits == [tree] * expected
        visits.clear()


def test_application_fixture_literal_demand_keeps_config_and_source_validation(
    tmp_path, monkeypatch
):
    import ast
    import hashlib
    from pathlib import Path
    from factoryline import (
        context_efficiency as context,
        credential_role_constructor_provider as roles,
    )

    source = Path(tmp_path) / "tests" / "test_auth.py"
    raw = b"def test_auth():\n    PASSWORD: str = 'secret-value'\n"
    tree = ast.parse(raw)
    configs = {
        "pyproject.toml": b"[tool.pytest.ini_options]\n",
        "tox.ini": b"[pytest]\n",
    }
    bindings = [
        {"path": name, "sha256": hashlib.sha256(data).hexdigest()}
        for name, data in configs.items()
    ]
    indexes = []
    original = roles.SourceSnapshotIndex.__init__

    def counted(*args, **kwargs):
        indexes.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(roles.SourceSnapshotIndex, "__init__", counted)

    def read_source(_root, name):
        return configs[name]

    inventory = {source: hashlib.sha256(raw).hexdigest()}
    contexts = {source: {}}
    context.bind_application_fixture_context(
        tmp_path,
        {source: tree},
        contexts,
        bindings,
        read_source,
        4096,
        source_bytes={source: raw},
        source_inventory=inventory,
    )
    assert indexes

    configs["tox.ini"] = b"[pytest]\nchanged = true\n"
    declined = {source: {}}
    context.bind_application_fixture_context(
        tmp_path,
        {source: tree},
        declined,
        bindings,
        read_source,
        4096,
        source_bytes={source: raw},
        source_inventory=inventory,
    )
    assert len(indexes) == 1
    assert declined[source]["application_fixture_evidence"] == {}

    configs["tox.ini"] = b"[pytest]\n"
    bad_inventory = {source: "0" * 64}
    declined_source = {source: {}}
    context.bind_application_fixture_context(
        tmp_path,
        {source: tree},
        declined_source,
        bindings,
        read_source,
        4096,
        source_bytes={source: raw},
        source_inventory=bad_inventory,
    )
    assert len(indexes) > 1
    assert declined_source[source]["application_fixture_evidence"] == {}


def test_shared_source_model_outlives_consumed_snapshot_map(tmp_path):
    import hashlib
    from factoryline.context_efficiency import _consume_security_snapshots

    path = tmp_path / "app.py"
    raw = b"VALUE = 1\n"
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    snapshots = {path: tree}
    from factoryline.credential_role_constructor_provider import security_snapshot_model

    fingerprints = {path: _audit_refactor._oracle_tree_fingerprint(tree)}
    model_out, models = (
        {
            "source": security_snapshot_model(
                tmp_path, snapshots, {path: raw}, fingerprints
            )
        },
        [],
    )

    def scan(*args):
        models.append(args[4]["_security_source_model"])
        return None, [], "audited"

    rows = _consume_security_snapshots(
        tmp_path,
        [path],
        snapshots,
        {path: _audit_refactor._oracle_tree_fingerprint(tree)},
        {},
        {path: raw},
        {},
        (),
        {},
        set(),
        scan,
        model_out,
    )
    assert snapshots == {}
    assert rows[path][2] == "audited"
    assert models == [model_out["source"]]
    assert model_out["source"].snapshots[path] is tree
    assert model_out["source"].validate(path)


@pytest.mark.parametrize("redirect", [False, True, "missing", "dispatch_error"])
def test_snapshot_callback_paths_reused_and_rechecked_before_acceptance(
    tmp_path, monkeypatch, redirect
):
    from hashlib import sha256
    from factoryline import (
        context_efficiency as ce,
        review_audits as audit,
        repo_scan_lanes as lanes,
    )

    root = tmp_path.resolve()
    source = root / "engine.py"
    raw = b"class App:\n    async def __call__(self, send):\n        await send(1)\n"
    source.write_bytes(raw)
    tree = ast.parse(raw)
    fp = audit._oracle_tree_fingerprint(tree)
    imports = {f"alias{i}": ("engine.py", "App") for i in range(60)}
    sources = [{"path": source.name, "sha256": sha256(raw).hexdigest()}]
    stats = {}
    memo = (root / "observations.bin", b"test", (b"scope", sources))
    kept = lanes._KeptScanRows(memo, stats, [], None, lambda: True)
    stats["reuse_rows"] = kept.start
    original = Path.resolve
    calls, scanned = [], []

    def resolve(path, *args, **kwargs):
        if path == source:
            calls.append(path)
            if scanned and redirect:
                assert kept.path.exists()
                if redirect == "missing":
                    raise FileNotFoundError(path)
                return root.parent / "redirect.py"
        return original(path, *args, **kwargs)

    def scan(*args):
        context = args[4]
        assert context["callback_invokers"].keys() == imports.keys()
        assert context["_callback_source_trees"] == {source.as_posix(): (tree, fp)}
        scanned.append(source)
        return None, [], "audited"

    monkeypatch.setattr(Path, "resolve", resolve)
    if redirect == "dispatch_error":
        dispatch = ce._dispatch_security_scan_jobs

        def interrupted(*args):
            dispatch(*args)
            assert kept.path.exists()
            raise RuntimeError("dispatch interrupted")

        monkeypatch.setattr(ce, "_dispatch_security_scan_jobs", interrupted)
    args = (
        root,
        [source],
        {source: tree},
        {source: fp},
        {source: {"captured_imports": imports}},
        {source: raw},
        {},
        (),
        {},
        set(),
        scan,
    )
    token = ce._SCAN_STATS.set(stats)
    try:
        if redirect:
            with pytest.raises(
                audit.ReviewAuditError, match="Callback path changed"
            ) as caught:
                ce._consume_security_snapshots(*args)
            if redirect == "dispatch_error":
                assert str(caught.value.__context__) == "dispatch interrupted"
                assert not caught.value.__suppress_context__
            assert not kept.path.exists()
            assert kept.rows == kept.second == {}
        else:
            assert ce._consume_security_snapshots(*args)[source][2] == "audited"
            assert 1 < len(calls) <= 4
            assert kept.path.exists()
    finally:
        ce._SCAN_STATS.reset(token)
    assert scanned == [source]
    assert args[2] == {}


@pytest.mark.parametrize("attribute", ["modules", "path"])
def test_registry_syntax_reuse_only_for_owned_current_walk(
    tmp_path, monkeypatch, attribute
):
    import hashlib
    from factoryline import import_context as ic, review_audits as audit
    from factoryline import credential_role_constructor_provider as provider

    raw = f"import sys\nx = sys.{attribute}\n".encode()
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    path = tmp_path / "mod.py"
    index = provider.security_snapshot_model(
        tmp_path,
        {path: tree},
        {path: raw},
        {path: audit._oracle_tree_fingerprint(tree)},
    )
    memo = provider.ClassChainMemo(index, {}, {}, audit)
    checks = []

    def observed(value, kind):
        if kind is ast.Attribute:
            checks.append(value)
        return isinstance(value, kind)

    helpers = provider._REGISTRY_PATH_HELPERS
    aliases = {"sys": "sys"}
    probe = ic.provider_registry_possible
    with memo.analysis_batch() as batch:
        assert index.validate(path)
        nodes = ic.provider_walk(index, tree, (), None)
        with monkeypatch.context() as guard:
            guard.setattr(ic, "isinstance", observed, raising=False)
            assert probe(nodes, aliases, audit, helpers) is (attribute == "modules")
            first = len(checks)
            assert first
            assert probe(nodes, aliases, audit, helpers) is (attribute == "modules")
            assert len(checks) == first
            assert probe(nodes, {"m": "sys.modules"}, audit, helpers)
            assert probe(nodes, aliases, audit, ())
            assert probe(tuple(list(nodes)), aliases, audit, helpers)
            assert not probe(nodes, {}, audit, helpers)
    assert batch.accepted
    assert probe(nodes, aliases, audit, helpers)


@pytest.mark.parametrize(
    "statement",
    [
        "c['library'] = replacement",
        "c.update({'library.client': replacement})",
        "del c['library']",
        "c |= other",
        "sink(c)",
        "c['unrelated'] = replacement",
        "c.update({'unrelated': replacement})",
        "x = c.get('library')",
        "c = other\nother = c\nsink(other)",
        "sink(c['library'].entry)",
    ],
)
def test_registry_candidate_parity_across_bindings(tmp_path, statement):
    import hashlib
    from factoryline import import_context as ic, review_audits as audit
    from factoryline import credential_role_constructor_provider as provider
    from factoryline.credential_role_paths import registry_query_nodes

    raw = (
        "import sys as runtime\na = runtime.modules\nb: dict = a\nc = b\n"
        "x = unrelated()\n" + statement + "\n"
    ).encode()
    path = tmp_path / "source.py"
    tree = ast.parse(raw)
    digest = tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    index = provider.SourceSnapshotIndex(
        tmp_path, {path: tree}, {path: raw}, {path: digest}
    )
    memo = provider.ClassChainMemo(index, {}, {}, audit)
    aliases = {"runtime": "sys"}
    with memo.analysis_batch() as batch:
        assert index.validate(path)
        nodes = ic.provider_walk(index, tree, (), None)
        _, bindings = ic.provider_inputs(nodes)
        selected = registry_query_nodes(nodes, aliases, audit, bindings)
        assert len(selected) < len(nodes)
        assert registry_query_nodes(nodes, aliases, audit, bindings) is selected
        foreign = tuple(ast.walk(tree))
        assert registry_query_nodes(foreign, aliases, audit, bindings) is foreign
        for name in ("library.client.Base", "unrelated.Other"):
            for current in (aliases, {**aliases, "unrelated": "sys.modules"}):
                check = provider._terminal_registry_mutation
                assert check(nodes, current, audit, name) == check(
                    foreign, current, audit, name
                )
    assert batch.accepted
    assert registry_query_nodes(nodes, aliases, audit, bindings) is nodes


@pytest.mark.parametrize(
    "statement",
    [
        "pkg.Client.run = other",
        "del pkg.Client.run",
        "setattr(pkg.Client, 'run', other)",
        "alias = pkg.Client\nalias.run = other",
        "invoke(pkg.Client.run)",
        "invoke(pkg, option=other)",
        "pkg.state[0] = other",
        "def f():\n    yield from pkg.iterator",
        "def f():\n    return pkg.Client",
        "other = [1, 2, 3]",
    ],
)
def test_terminal_events_preserve_escapes_and_writes(tmp_path, statement):
    import hashlib
    from factoryline import import_context as ic, review_audits as audit
    from factoryline import credential_role_constructor_provider as provider
    from factoryline.credential_role_paths import terminal_events

    raw = ("import pkg\n" + statement + "\n").encode()
    path = tmp_path / "helper.py"
    tree = ast.parse(raw)
    digest = tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    index = provider.SourceSnapshotIndex(
        tmp_path, {path: tree}, {path: raw}, {path: digest}
    )
    memo = provider.ClassChainMemo(index, {}, {}, audit)
    with memo.analysis_batch() as batch:
        assert index.validate(path)
        nodes = ic.provider_walk(index, tree, (), None)
        parents, _ = ic.provider_inputs(nodes)
        short = terminal_events(nodes, parents)
        assert len(short) < len(nodes)
        assert terminal_events(nodes, parents) is short
        assert terminal_events(nodes, dict(parents)) is nodes
        foreign = tuple(ast.walk(tree))
        assert terminal_events(foreign, parents) is foreign
        for canonical in ("pkg.Client", "pkg.iterator", "pkg"):
            check = provider._terminal_provider_mutated
            args = audit, canonical, path, None, "", None
            assert check(nodes, *args) == check(foreign, *args)
    assert batch.accepted
    assert terminal_events(nodes, parents) is nodes


@pytest.mark.parametrize(
    "sibling,stable",
    [
        ("import os\nos.name = 'abc'", True),
        ("import logging as log\nlog.warning = replace", False),
        ("import ｌｏｇｇｉｎｇ as log\nlog.warning = replace", False),
        ("import logging\nsend(logging.WARNING)", True),
        ("import logging\nsend(logging.warning)", False),
        ("invalid(", False),
    ],
)
def test_log_provider_skips_only_verified_silent_siblings(
    tmp_path, monkeypatch, sibling, stable
):
    from factoryline import credential_role_constructor_provider as provider
    from factoryline import review_audits as audit, runtime_audit_stateful as worker
    from factoryline import semantic_credential_sensor as sensor, source_provenance

    main = tmp_path / "app.py"
    silent = b"def unrelated(): return 1"
    raw = {
        main: b"import logging\nlogging.warning('test')",
        tmp_path / "other.py": sibling.encode(),
        tmp_path / "clean.py": silent,
    }
    calls = []
    original = source_provenance._foreign_batch_file_facts

    def observe(*args):
        calls.append(args[2])
        return original(*args)

    def query(filtered):
        trees, fps = worker._spawn_snapshots(audit, raw, tuple(raw))
        parsed = {path: raw[path] for path in trees}
        model = provider._own_security_snapshot(tmp_path, trees, parsed, fps)
        tree = trees[main]
        tree._security_oracle_context = {
            "_security_source_model": model,
            "_security_provider_mutation_cache": {},
            "_security_provider_batch_index": {},
        }
        tree._security_source_context = tmp_path, raw
        nodes = list(ast.walk(tree))
        aliases = audit._security_aliases(nodes)
        if filtered:
            result = sensor.log_security_provider_stable(tree, aliases, nodes)
            if result:
                for changed in (b"import logging; logging.info = replace", b"broken("):
                    raw[tmp_path / "clean.py"] = changed
                    assert not sensor.log_security_provider_stable(tree, aliases, nodes)
            return result
        return not sensor._provider_identity_uncertain(
            tree,
            aliases,
            roots=("logging",),
            nodes=nodes,
            argument_predicate=sensor._is_non_scalar_log_argument,
        )

    monkeypatch.setattr(source_provenance, "_foreign_batch_file_facts", observe)
    assert query(False) is stable
    assert silent in calls
    calls.clear()
    assert query(True) is stable
    assert silent not in calls


def test_provider_shadow_queries_whole_body_without_changing_bindings(
    tmp_path, monkeypatch
):
    import hashlib
    from factoryline import credential_role_constructor_provider as provider
    from factoryline import review_audits as audit

    raw = b"""async def read(pos, /, *args, key=None, **opts):
    import lib as client
    local = pos
    def nested():
        hidden = 1
    values = [(assigned := item) for item in args]
    del removed
    return target()
"""
    path = tmp_path / "service.py"
    tree = ast.parse(raw)
    digest = tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    index = provider.SourceSnapshotIndex(
        tmp_path, {path: tree}, {path: raw}, {path: digest}
    )
    fn = tree.body[0]
    head = fn.body[-1].value.func
    queries = []
    original = provider.binding_occurrences

    def query(statements, name, **kwargs):
        queries.append((statements, name))
        return original(statements, name, **kwargs)

    monkeypatch.setattr(provider, "binding_occurrences", query)
    memo = provider.ClassChainMemo(index, {}, {}, audit)
    names = "pos args key opts client local nested assigned removed".split()
    with memo.analysis_batch() as batch:
        assert index.validate(path)
        for name in names + ["hidden", "item", "target"]:
            expected = provider.function_bindings(fn, name, audit)
            queries.clear()
            result = provider._presentation_provider_shadow(
                head, name, index, path, audit
            )
            assert result is (name in names)
            assert result is (expected != [])
            if expected is None:
                assert not queries
            else:
                assert queries == [(fn.body, name)]
        assert provider.function_bindings(fn, "assigned", audit) == [fn.body[3]]
        fn.body[1].targets[0].id = "drift"
    assert not batch.accepted


@pytest.mark.parametrize("directives", [False, True])
@pytest.mark.parametrize(
    "instrumented", [None, "walk", "iter_child_nodes", "iter_fields"]
)
def test_owned_scope_inventory_preserves_lexical_declarations(
    tmp_path, monkeypatch, directives, instrumented
):
    import hashlib
    from factoryline import import_context as ic, review_audits as audit
    from factoryline import credential_role_constructor_provider as provider

    code = "def outer():\n    a = 1\n    def nested():\n"
    if directives:
        code += "        if True:\n            nonlocal a\n            global b\n"
    raw = (code + "        a = b = c = 2\n").encode()
    tree, path = ast.parse(raw), tmp_path / "module.py"
    digest = tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    scope = tree.body[0].body[1]
    expected = ({"c"}, {"a"}) if directives else ({"a", "b", "c"}, set())
    names = ic._security_scope_local_and_nonlocal_names
    assert names(scope) == expected
    index = provider.SourceSnapshotIndex(
        tmp_path, {path: tree}, {path: raw}, {path: digest}
    )
    if instrumented:
        original = getattr(ast, instrumented)
        monkeypatch.setattr(ast, instrumented, lambda node: original(node))
    memo = provider.ClassChainMemo(index, {}, {}, audit)
    with memo.analysis_batch() as batch:
        epoch = ic._FINGERPRINT_EPOCH.get()
        facts = ic._owned_ast_query_facts(epoch, (tree,))
        if instrumented == "walk":
            assert facts is None
        else:
            assert (tree in facts.no_declarations) is (
                not directives and not instrumented
            )
        assert names(scope) == expected
        assert names(tree.body[0]) == ({"a", "nested"}, set())
        other = ast.parse("def f():\n    global c\n    c = 1").body[0]
        assert names(other) == (set(), set())
    assert batch.accepted
    assert names(scope) == expected


@pytest.mark.parametrize("instrumented", [False, True])
def test_provider_walk_shares_only_current_validation(
    tmp_path, monkeypatch, instrumented
):
    import hashlib
    from factoryline import import_context as ic, review_audits as audit
    from factoryline import credential_role_constructor_provider as provider

    raw = b"import sys\nx = sys.modules\n"
    path = tmp_path / "mod.py"
    tree = ast.parse(raw)
    digest = tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    index = provider.SourceSnapshotIndex(
        tmp_path, {path: tree}, {path: raw}, {path: digest}
    )
    memo = provider.ClassChainMemo(index, {}, {}, audit)
    walk = ast.walk
    expected = tuple(walk(tree))
    tree._security_tree_index = ((), {})
    if instrumented:
        monkeypatch.setattr(ast, "walk", lambda root: walk(root))
    with memo.analysis_batch() as batch:
        epoch = ic._FINGERPRINT_EPOCH.get()
        assert index.validate(path)
        assert (tree in epoch.provider_walks) is (not instrumented)
        assert ic.provider_walk(index, tree, (), None) == expected
        assert ic.provider_walk(index, tree, [tree], None) == list(expected[1:])
    assert batch.accepted and not epoch.provider_walks
    with memo.analysis_batch() as changed:
        assert ic.provider_walk(index, tree, (), None) == expected
        tree.body.pop()
    assert not changed.accepted


def test_foreign_provider_reuses_only_validated_parent_map(tmp_path, monkeypatch):
    import hashlib
    from factoryline import credential_role_constructor_provider as provider
    from factoryline import (
        finite_capture as fc,
        import_context as ic,
        review_audits as audit,
    )

    raw = b"import sys\nf = sys.modules\nf.clear()\n"
    path = tmp_path / "provider.py"
    tree = ast.parse(raw)
    digest = tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    index = provider.SourceSnapshotIndex(
        tmp_path, {path: tree}, {path: raw}, {path: digest}
    )
    index.producer_fingerprints = {path: ic.structural_ast_fingerprint(tree)}
    memo = provider.ClassChainMemo(index, {}, {}, audit)
    tree._security_source_model = index
    expected = ic._ast_parent_map(tuple(ast.walk(tree)))
    calls = []
    original = ic._ast_parent_map

    def counted(nodes, **kwargs):
        calls.append(nodes)
        return original(nodes, **kwargs)

    monkeypatch.setattr(ic, "_ast_parent_map", counted)
    with memo.analysis_batch() as batch:
        assert index.validate(path)
        # The public parent map is mutable and cannot supply the private walk.
        index.parents[path].clear()
        inputs = fc._foreign_provider_inputs(tree, raw, digest, audit._security_aliases)
        assert inputs[2] == expected
        assert not calls
        owned = ic._FINGERPRINT_EPOCH.get().provider_walks[tree]
        assert ic.provider_inputs(owned)[0] == expected
        assert not calls
        copied = tuple(list(owned))
        assert ic.provider_inputs(copied)[0] == expected
        assert len(calls) == 1
    assert batch.accepted
    assert ic.provider_inputs(owned)[0] == expected
    assert len(calls) == 2


def test_shared_source_model_rejects_changed_producer_structure(tmp_path):
    import hashlib
    from factoryline.credential_role_constructor_provider import (
        security_snapshot_model as _security_snapshot_model,
    )

    path = tmp_path / "app.py"
    raw = b"VALUE = 1\n"
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    fingerprint = _audit_refactor._oracle_tree_fingerprint(tree)
    tree.body[0].value.value = 2
    assert (
        _security_snapshot_model(
            tmp_path, {path: tree}, {path: raw}, {path: fingerprint}
        )
        is None
    )


def test_pytest_hook_search_skips_expressions_but_keeps_nested_definitions(monkeypatch):
    from factoryline import pytest_collection_audit as collection

    tree = ast.parse("""
if enabled:
    def pytest_generate_tests(): pass
try:
    values = [func(i) for i in range(100)]
except ValueError:
    async def pytest_generate_tests(): pass
match obj:
    case 1:
        class Hooks:
            def pytest_generate_tests(self): pass
""")
    original, visited = ast.iter_child_nodes, []

    def traced(node):
        visited.append(node)
        yield from original(node)

    with monkeypatch.context() as patch:
        patch.setattr(ast, "iter_child_nodes", traced)
        actual = collection._pytest_collection_hook_names(tree, False, True)
    assert actual == ["pytest_generate_tests"] * 3
    assert not any(isinstance(node, ast.expr) for node in visited)


def test_fingerprint_observes_ast_field_descriptors():
    tree = ast.parse("foo()")
    original = _audit_refactor._oracle_tree_fingerprint(tree)
    name = tree.body[0].value.func
    name.__class__ = type("Name", (ast.Name,), {"id": property(lambda self: "bar")})
    assert name.id == "bar"
    assert _audit_refactor._oracle_tree_fingerprint(tree) != original


def test_bounded_ast_text_matches_runtime_including_optional_fields(monkeypatch):
    from factoryline import security_effect_audit as effects

    source = """
@tag
async def fetch(x=None, /, *a, mode=None, **kw):
    async with get(x) as stream:
        return [f"{v!r}" async for v in stream if v]
    """
    cases = [
        ast.parse(source),
        ast.parse("match x:\n case {'a': value}: pass\n case _: pass"),
        ast.parse("try: f(1j, b'bytes', ..., None)\nexcept Exception: raise"),
        ast.parse("value: list[str] = []"),
        ast.parse("print('π')\n", mode="single"),
        ast.Constant(value="missing location"),
    ]
    options = dict.fromkeys(
        {"show_empty"} & (ast.dump.__kwdefaults__ or {}).keys(), True
    )
    for tree in cases:
        tree._scan_parent = tree
        for node in ast.walk(tree):
            assert effects.bounded_ast_text(node) == ast.dump(
                node, include_attributes=True, **options
            )
    node = ast.parse("result = a + b").body[0]
    node.end_lineno = None
    assert effects.bounded_ast_text(node) == ast.dump(
        node, include_attributes=True, **options
    )
    monkeypatch.setattr(ast, "dump", lambda *args, **kwargs: "instrumented")
    assert effects.bounded_ast_text(cases[0]) == "instrumented"


def test_streaming_ast_fingerprint_keeps_structure_locations_and_ignores_sidecars(
    monkeypatch,
):
    tree = ast.parse("value = [1, 2]\n")
    original = _audit_refactor._oracle_tree_fingerprint(tree)
    # All supported interpreter jobs use the same independent fixture digest.
    assert (
        original == "46ddab3b8ba6ea9683653bd2037bde5a5cff1305bb9657e8c25b7bddaeb0099a"
    )
    tree.body[0]._security_parent_scope = tree
    assert _audit_refactor._oracle_tree_fingerprint(tree) == original
    original_dump = ast.dump

    def bounded_dump(node, **kwargs):
        assert len(tuple(ast.walk(node))) <= 128
        return original_dump(node, **kwargs)

    monkeypatch.setattr(ast, "dump", bounded_dump)
    assert _audit_refactor._oracle_tree_fingerprint(tree) == original
    tree.body[0].lineno += 1
    assert _audit_refactor._oracle_tree_fingerprint(tree) != original
    tree.body[0].lineno -= 1
    tree.body[0].value.elts.reverse()
    assert _audit_refactor._oracle_tree_fingerprint(tree) != original


def test_structural_leaf_probe_stops_at_first_excess_node(monkeypatch):
    from factoryline import import_context as context

    body = [ast.Pass() for _ in range(127)]
    tree = ast.Module(body=body, type_ignores=[])
    assert context._structural_ast_leaf_digest(tree) is not None
    children = ast.iter_child_nodes

    def counted(node):
        for index, child in enumerate(children(node)):
            if node is tree:
                assert index < 128, "leaf probe enumerated a rejected subtree"
            yield child

    monkeypatch.setattr(ast, "iter_child_nodes", counted)
    body.extend([ast.Pass(), ast.Pass()])
    assert context._structural_ast_leaf_digest(tree) is None


def test_streaming_ast_fingerprint_bounds_wide_and_deep_trees():
    wide = ast.Module(
        body=[ast.Expr(value=ast.Constant(i)) for i in range(10000)], type_ignores=[]
    )
    first = _audit_refactor._oracle_tree_fingerprint(wide)
    assert len(first) == 64
    wide.body[-1].value.value = -1
    assert _audit_refactor._oracle_tree_fingerprint(wide) != first
    deep = ast.Name(id="value", ctx=ast.Load())
    for _ in range(2000):
        deep = ast.UnaryOp(op=ast.Not(), operand=deep)
    assert len(_audit_refactor._oracle_tree_fingerprint(deep)) == 64


def test_fast_fingerprint_sizes_count_slotted_children_and_reject_cycles():
    from factoryline import import_context as ic

    class Wrapper(ast.AST):
        __slots__ = ("items",)
        _fields = ("items",)

    child = ast.parse("value = 1")
    root = Wrapper(items=[child, child])
    reference = ic._subtree_ast_sizes(root)
    measured = ic._fast_subtree_ast_sizes(root)
    assert measured[id(root)] == reference[id(root)] == 1 + 2 * reference[id(child)]
    root.items = [child] * 150
    assert ic._fast_subtree_ast_sizes(root)[id(root)] == 129
    root.items.append(root)
    assert ic._fast_subtree_ast_sizes(root) == {}


def test_streaming_ast_fingerprint_shared_subtrees_and_cycle_rejection():
    shared = ast.Constant(value="data")
    for _ in range(24):
        shared = ast.BinOp(left=shared, op=ast.Add(), right=shared)
    first = _audit_refactor._oracle_tree_fingerprint(shared)
    assert len(first) == 64
    independent = ast.BinOp(left=ast.Constant(1), op=ast.Add(), right=ast.Constant(1))
    literal = ast.Constant(1)
    aliased = ast.BinOp(left=literal, op=ast.Add(), right=literal)
    assert _audit_refactor._oracle_tree_fingerprint(
        independent
    ) == _audit_refactor._oracle_tree_fingerprint(aliased)
    shared.left = shared
    with pytest.raises(ValueError, match="cyclic AST structural fields"):
        _audit_refactor._oracle_tree_fingerprint(shared)


def test_shared_source_model_fixture_validation_stays_lazy(tmp_path):
    import hashlib

    p = tmp_path / "helper.py"
    raw = b"answer = 42\n"
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    modules, data, inventory = {p: tree}, {p: raw}, {p: tree._oracle_source_sha256}
    model = scan_snapshot_provider.security_snapshot_model(
        tmp_path, modules, data, {p: _audit_refactor._oracle_tree_fingerprint(tree)}
    )
    lookup = scan_snapshot_provider.application_snapshot_index
    with _audit_refactor._security_snapshot_analysis_batch({"source": model}):
        assert lookup(tmp_path, modules, data, inventory, model) is model
        assert not model.parents
        assert model.validate(p)
        assert p in model.parents
        tree.body[0].value.value = 17
        try:
            assert lookup(tmp_path, modules, data, inventory, model) is None
        finally:
            tree.body[0].value.value = 42


@pytest.mark.parametrize(
    ("imports", "call"),
    [
        ("import responses", "responses.add"),
        ("import responses as mock", "mock.add"),
        ("from responses import add as register", "register"),
    ],
)
def test_presentation_local_aliases_require_complete_inventory(tmp_path, imports, call):
    import hashlib

    source = (
        f"{imports}\nfrom endpoints import URL\n"
        "def test_request():\n"
        "    digest = 'local-string'\n"
        "    prefix = digest[:5]\n    url = URL.format(prefix)\n"
        f"    {call}('GET', url=url, body='fixture')\n"
    )
    path = tmp_path / "sample.py"
    sibling = tmp_path / "endpoints.py"
    files = {
        path: source.encode(),
        sibling: b"URL = 'https://example.invalid/range/{}'\n",
    }
    for f, raw in files.items():
        f.write_bytes(raw)
    trees = {p: ast.parse(raw) for p, raw in files.items()}
    hashes = {p: hashlib.sha256(raw).hexdigest() for p, raw in files.items()}
    for p, tree in trees.items():
        tree._oracle_source_sha256 = hashes[p]
    aliases = {
        p: _audit_refactor._oracle_imports(tmp_path, p, tree, {f: f for f in files})
        for p, tree in trees.items()
    }

    def evidence():
        snapshot = scan_snapshot_provider.SourceSnapshotIndex(
            tmp_path, trees, files, hashes
        )
        view = scan_snapshot_provider.PresentationRoleIndex(
            snapshot, aliases, _audit_refactor
        )
        return view.evidence(path, trees[path].body[-1].body[0])

    verified = evidence()
    assert verified["eligible"] and {row["role"] for row in verified["uses"]} == {
        "MOCK_RESPONSE_URL"
    }
    files[sibling] += b"# drift\n"
    assert not evidence()["eligible"]


@pytest.mark.parametrize(
    ("local", "imports", "valid", "allowed"),
    [
        (False, True, True, False),
        (True, False, True, False),
        (True, True, False, False),
        (True, True, True, True),
    ],
)
def test_local_source_scope_defers_but_requires_complete_view(
    tmp_path, monkeypatch, local, imports, valid, allowed
):
    import hashlib
    from factoryline.credential_role_method_use_getter_audit import _SourceTestScope
    from factoryline.mock_fixture_provenance import application_test_index

    path = tmp_path / "test_value.py"
    sibling = tmp_path / "helpers.py"
    raw = {path: b"def test_case():\n    data = 'demo'\n", sibling: b"value = 1\n"}
    trees = {p: ast.parse(data) for p, data in raw.items()}
    digests = {p: hashlib.sha256(data).hexdigest() for p, data in raw.items()}
    for p, tree in trees.items():
        tree._oracle_source_sha256 = digests[p]
    if not valid:
        raw[sibling] += b"# changed\n"
    index = application_test_index(tmp_path, trees, raw, digests)
    proof = _SourceTestScope(index, path, trees[path].body[0].body[0], "data")
    requests = []

    def resolve(index):
        requests.append(index)
        return {} if imports else None

    monkeypatch.setattr(proof.audit, "_app_crypto_provider_imports", resolve)
    monkeypatch.setattr(proof, "_exercise_local", lambda: local)
    assert proof.exercise() is allowed
    assert len(requests) == int(local)
    assert (sibling in proof.source.validated) == (local and imports)


def test_shared_source_model_reused_by_application_index(tmp_path, monkeypatch):
    import hashlib
    from factoryline.credential_role_constructor_provider import (
        security_snapshot_model as _security_snapshot_model,
    )
    from factoryline.mock_fixture_provenance import application_test_index

    path = tmp_path / "app.py"
    raw = b"VALUE = 1\n"
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    modules, sources = {path: tree}, {path: raw}
    inventory = {path: tree._oracle_source_sha256}
    model = _security_snapshot_model(
        tmp_path,
        modules,
        sources,
        {path: _audit_refactor._oracle_tree_fingerprint(tree)},
    )
    calls = []
    fingerprint = _audit_refactor._oracle_tree_fingerprint

    def counted(node):
        calls.append(node)
        return fingerprint(node)

    monkeypatch.setattr(_audit_refactor, "_oracle_tree_fingerprint", counted)
    first = application_test_index(
        tmp_path, modules, sources, inventory, source_index=model
    )
    assert calls == [tree]
    second = application_test_index(
        tmp_path, modules, sources, inventory, source_index=model
    )
    assert first["source"] is second["source"] is model
    assert first["profiles"] is not second["profiles"]
    assert first["imports"] is not second["imports"]
    assert (
        application_test_index(
            tmp_path, {path: ast.parse(raw)}, sources, inventory, source_index=model
        )
        is None
    )
    assert (
        application_test_index(
            tmp_path, modules, {path: b"VALUE = 2\n"}, inventory, source_index=model
        )
        is None
    )
    assert (
        application_test_index(
            tmp_path, modules, sources, {path: "0" * 64}, source_index=model
        )
        is None
    )
    tree.body[0].value.value = 2
    assert (
        application_test_index(
            tmp_path, modules, sources, inventory, source_index=model
        )
        is None
    )


@pytest.mark.parametrize(
    "name", ["pytest.toml", ".pytest.toml", "pytest.ini", ".pytest.ini", "setup.cfg"]
)
def test_shared_configuration374_complete_producer_sealer_verifier(tmp_path, name):
    import hashlib
    from factoryline.import_context import application_profile_configuration
    from factoryline.context_efficiency import _application_profile_bytes
    from factoryline.audit_action_refs import _application_configuration_hashes
    from factoryline.primitive_observation_binding import (
        _application_class_source_inputs,
    )

    selector = (
        b'[pytest]\npython_functions = ["check_*"]\n'
        if name.endswith(".toml")
        else (
            b"[tool:pytest]\npython_functions = check_*\n"
            if name == "setup.cfg"
            else b"[pytest]\npython_functions = check_*\n"
        )
    )
    (tmp_path / name).write_bytes(selector)
    from factoryline.pytest_collection_audit import _pytest_collection_config

    _, collection = _pytest_collection_config(tmp_path)
    assert collection["path"] == name
    assert collection["python_functions"] == ["check_*"]

    def read(root, relative):
        return (root / relative).read_bytes()

    rows, identity, valid = application_profile_configuration(tmp_path, read, 1024)
    assert valid and len(rows) == 1 and identity[name]["state"] == "read"
    configs = _application_profile_bytes(tmp_path, rows, read, 1024)
    assert configs == {name: selector}
    hashes = {name: hashlib.sha256(selector).hexdigest()}
    assert (
        _application_configuration_hashes([{"configuration_sha256": hashes}]) == hashes
    )
    sources = {"app.py": b"VALUE = 1\n", name: selector}
    bindings = {key: hashlib.sha256(raw).hexdigest() for key, raw in sources.items()}
    from factoryline.audit_action_refs import _captured_application_source_bytes

    (tmp_path / "app.py").write_bytes(sources["app.py"])
    finding = {
        "code": "SECURITY_HARDCODED_SECRET",
        "path": "app.py",
        "facts": {
            "fixture_evidence": {
                "classification": "APPLICATION_TEST_CREDENTIAL_ROLE",
                "configuration_sha256": hashes,
            }
        },
    }
    assert (
        _captured_application_source_bytes(
            tmp_path,
            [finding],
            [{"path": "app.py", "sha256": bindings["app.py"]}],
            {tmp_path / "app.py": sources["app.py"]},
        )
        == sources
    )
    rebuilt = _application_class_source_inputs(sources, bindings, hashes)
    assert rebuilt is not None and rebuilt[Path(name)] == selector
    assert (
        _application_class_source_inputs(
            {**sources, name: selector + b"#stale"}, bindings, hashes
        )
        is None
    )
    (tmp_path / name).write_bytes(selector + b"#changed selector\n")
    assert _application_profile_bytes(tmp_path, rows, read, 1024) is None
    _, changed, _ = application_profile_configuration(tmp_path, read, 1024)
    assert changed != identity


@pytest.mark.parametrize("failure", ["missing", "unreadable", "oversized"])
def test_shared_configuration374_capture_failure_is_visible(failure):
    from factoryline.import_context import application_profile_configuration

    def read(_root, name):
        if name != "setup.cfg" or failure == "missing":
            raise FileNotFoundError(name)
        if failure == "unreadable":
            raise PermissionError(name)
        return b"large config"

    rows, identity, valid = application_profile_configuration(Path("root"), read, 4)
    assert rows == [] and valid is (failure == "missing")
    assert (
        identity["setup.cfg"]["state"]
        == {
            "missing": "missing",
            "unreadable": "PermissionError",
            "oversized": "oversized",
        }[failure]
    )


def test_shared_configuration374_unknown_config_cannot_enter_verifier():
    import hashlib
    from factoryline.import_context import (
        application_configuration_names,
        import_resolution_helpers,
    )
    from factoryline.context_efficiency import provider_context_cache_helpers
    from factoryline.audit_action_refs import _application_configuration_hashes
    from factoryline.primitive_observation_binding import (
        _application_class_source_inputs,
    )
    from factoryline import intent_quality

    raw = b"x=1\n"
    digest = hashlib.sha256(raw).hexdigest()
    sources = {"app.py": raw, "pytest.ini.extra": raw}
    assert (
        _application_class_source_inputs(
            sources, dict.fromkeys(sources, digest), {"pytest.ini.extra": digest}
        )
        is None
    )
    assert (
        _application_configuration_hashes(
            [{"configuration_sha256": {"pytest.ini.extra": digest}}]
        )
        == {}
    )
    assert application_configuration_names in import_resolution_helpers()
    assert application_configuration_names in provider_context_cache_helpers(
        intent_quality
    )


def test_shared_configuration374_invalid_capture_cannot_bind_fixture(tmp_path):
    import hashlib
    from factoryline.context_efficiency import bind_application_fixture_context

    path = tmp_path / "test_flow.py"
    raw = b"def test_flow():\n    password = 'runtime-material'\n"
    contexts = {path: {}}

    def forbidden(*args):
        raise AssertionError("Invalid configuration cannot reach a role classifier")

    bind_application_fixture_context(
        tmp_path,
        {path: ast.parse(raw)},
        contexts,
        [],
        forbidden,
        1024,
        source_bytes={path: raw},
        source_inventory={path: hashlib.sha256(raw).hexdigest()},
        configuration_valid=False,
    )
    assert contexts[path]["application_fixture_evidence"] == {}


@pytest.mark.parametrize("name", ["pytest.ini", ".pytest.ini", "setup.cfg"])
def test_shared_configuration374_native_scan_records_selector_without_admission(
    tmp_path, name
):
    import hashlib

    raw = b"[pytest]\nDJANGO_SETTINGS_MODULE = runtime.settings\n"
    (tmp_path / name).write_bytes(raw)
    (tmp_path / "app.py").write_text("PASSWORD = 'runtime-material'\n")
    with _audit_refactor._security_only_scan_context(True):
        report = _audit_refactor.security_scan(
            tmp_path, cache_enabled=False, defect_policy="source-role-v3"
        )
    bindings = {
        row["path"]: row["sha256"]
        for row in report["oracle_context"]["configuration_sources"]
    }
    assert bindings[name] == hashlib.sha256(raw).hexdigest()
    assert any(row["code"] == "SECURITY_HARDCODED_SECRET" for row in report["findings"])
    assert not report.get("primitive_observations")


@pytest.mark.parametrize(
    "addopts, selected",
    [
        ("--ds=tests.settings", "tests.settings"),
        ("--ds tests.settings", "tests.settings"),
        (["--ds=other.settings", "--ds", "tests.settings"], "tests.settings"),
        # A custom debugger plugin invocation is outside the closed argv allowlist.
        (
            "--reuse-db --ds=tests.settings --pdbcls=pudb.debugger:Debugger",
            None,
        ),
        ("--ds", None),
        ("--ds=", None),
        ("--ds=../settings", None),
        ("--ds=tests.settings --dc=Custom", None),
        ("--ds=tests.settings -cother.ini", None),
        ("--ds=tests.settings -oDJANGO_SETTINGS_MODULE=other", None),
        ("-- --ds=tests.settings", None),
        ("--dsettings=tests.settings", None),
        ("--ds='unterminated", None),
    ],
)
def test_captured_settings_selection_models_exact_cli_precedence(addopts, selected):
    from factoryline.pytest_collection_audit import _pytest_effective_settings_options

    options = {"DJANGO_SETTINGS_MODULE": "default.settings", "addopts": addopts}
    result = _pytest_effective_settings_options(options)
    assert (result.get("DJANGO_SETTINGS_MODULE") if result else None) == selected
    assert options["DJANGO_SETTINGS_MODULE"] == "default.settings"


@pytest.mark.parametrize(
    "selector",
    [
        "-k selected",
        "-m integration",
        "--ignore=checks/private",
        "--deselect=checks/test_private.py::test_value",
    ],
)
def test_configured_pytest_addopts_selectors_leave_settings_unresolved(selector):
    from factoryline.pytest_collection_audit import _pytest_effective_settings_options

    options = {
        "DJANGO_SETTINGS_MODULE": "support.configuration",
        "addopts": selector,
    }
    assert _pytest_effective_settings_options(options) is None


@pytest.mark.parametrize(
    "config,tox,selected",
    [
        (
            b"[pytest]\nDJANGO_SETTINGS_MODULE=config.settings\n",
            b"[testenv]\nsetenv=\n    DJANGO_SETTINGS_MODULE=env.settings\n"
            b"commands=pytest --ds=cli.settings\n",
            "cli.settings",
        ),
        (
            b"[pytest]\nDJANGO_SETTINGS_MODULE=config.settings\n",
            b"[testenv]\nsetenv=\n    DJANGO_SETTINGS_MODULE=env.settings\n"
            b"commands=pytest\n",
            "env.settings",
        ),
        (
            b"[pytest]\nDJANGO_SETTINGS_MODULE=config.settings\n"
            b"addopts=--ds=addopts.settings\n",
            b"[testenv]\nsetenv=\n    DJANGO_SETTINGS_MODULE=env.settings\n"
            b"commands=pytest\n",
            "addopts.settings",
        ),
    ],
)
def test_captured_tox_settings_option_order_is_config_env_then_command(
    config, tox, selected
):
    from factoryline.pytest_collection_audit import (
        _pytest_captured_invocation_options,
        captured_pytest_configuration,
    )

    options = captured_pytest_configuration({"pytest.ini": config})["options"]
    result = _pytest_captured_invocation_options(
        {"pytest.ini": config, "tox.ini": tox}, options
    )
    assert result["DJANGO_SETTINGS_MODULE"] == selected
    assert result["captured_invocations"]["execution_status"] == "NOT_EXECUTED"
    assert result["captured_invocations"]["profile"] == "CAPTURED_LITERAL_COMMANDS_ONLY"


@pytest.mark.parametrize(
    "group", ["dependencies", "dev-dependencies", "group.dev.dependencies"]
)
def test_captured_poetry_provider_retains_declaration_premises(group):
    import hashlib

    from factoryline.pytest_collection_audit import captured_pytest_django_provider

    raw = f'[tool.poetry.{group}]\npytest-django="^4.5.2"\n'.encode()
    result = captured_pytest_django_provider({"pyproject.toml": raw})
    assert result["sha256"] == hashlib.sha256(raw).hexdigest()
    assert result["declaration_only"] is True
    assert result["declarations"] == [
        {"group": "tool.poetry." + group, "requirement": "pytest-django ^4.5.2"}
    ]
    assert "runtime_version" not in result and "activated" not in result


@pytest.mark.parametrize(
    "declaration",
    [
        'pytest-django={version="^4.5.2", optional=true}',
        'pytest-django={git="https://example.invalid/plugin"}',
        'pytest-django="invalid-constraint"',
        'pytest-django="^4.5.2; python_version < 3.12"',
        'other-plugin="^4.5.2"',
    ],
)
def test_unknown_poetry_provider_does_not_establish_contract(declaration):
    from factoryline.pytest_collection_audit import captured_pytest_django_provider

    raw = f"[tool.poetry.group.dev.dependencies]\n{declaration}\n".encode()
    assert captured_pytest_django_provider({"pyproject.toml": raw}) is None


def test_captured_settings_cli_selection_keeps_original_config_identity():
    import hashlib

    from factoryline.pytest_collection_audit import captured_pytest_configuration

    raw = (
        b"[pytest]\nDJANGO_SETTINGS_MODULE=default.settings\n"
        b"addopts=--ds=tests.settings\n"
    )
    result = captured_pytest_configuration({"pytest.ini": raw})
    assert result["options"]["DJANGO_SETTINGS_MODULE"] == "tests.settings"
    assert result["options"]["addopts"] == "--ds=tests.settings"
    assert result["identity"]["sha256"] == hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize("optional", ["true", '"unknown"', "1"])
def test_optional_poetry_group_cannot_supply_provider_premise(optional):
    from factoryline.pytest_collection_audit import captured_pytest_django_provider

    raw = (
        f"[tool.poetry.group.dev]\noptional={optional}\n"
        '[tool.poetry.group.dev.dependencies]\npytest-django="^4.5.2"\n'
    ).encode()
    assert captured_pytest_django_provider({"pyproject.toml": raw}) is None


def test_ast_dump_digest_is_stable_and_cached():
    node = ast.parse("value = call(1)").body[0]
    first = scan_pool.ast_dump_digest(node)
    node._scanner_sidecar = "ignored"
    assert scan_pool.ast_dump_digest(node) == first
    assert scan_pool.ast_dump_digest(ast.parse("value = call(1)").body[0]) == first
    assert scan_pool.ast_dump_digest(object()) == ""


def test_map_scan_jobs_keeps_order_in_and_out_of_workers(monkeypatch):
    jobs = [(name, index) for index, name in enumerate("abcdef")]
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "1")
    serial = scan_pool.map_scan_jobs(jobs, lambda name, index: f"{name}{index * 2}")
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "3")
    pooled = scan_pool.map_scan_jobs(jobs, lambda name, index: f"{name}{index * 2}")
    assert serial == pooled == [(name, f"{name}{index * 2}") for name, index in jobs]
    assert scan_pool.scan_workers(3) == 1


def _raise_on_third(name, index):
    from factoryline.runtime_audit_common import RuntimeAuditError

    if index == 2:
        raise RuntimeAuditError("E_INPUT_CHANGED", "Shared batch rejected.")
    return name


def _single_threaded(monkeypatch):
    import threading

    from factoryline import worker_budget

    # The requested pool size is a ceiling. A busy CI host, low memory or
    # an inherited user quota must not silently turn a fork test into a serial run.
    monkeypatch.delenv("FACTORY_WORKERS", raising=False)
    monkeypatch.delenv("FACTORY_CPU_QUOTA", raising=False)
    monkeypatch.setattr(worker_budget, "_effective_cpu_count", lambda: (2, 2, False))
    monkeypatch.setattr(worker_budget, "_pressure", lambda: (8192, 0))
    monkeypatch.setattr(threading, "active_count", lambda: 1)
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "2")


@pytest.mark.parametrize("memory,busy", [(8192, 95), (3072, 0), (None, None)])
def test_scan_workers_respects_pressure_even_with_explicit_cap(
    monkeypatch, memory, busy
):
    from factoryline import worker_budget

    _single_threaded(monkeypatch)
    # Isolate the job threshold from host eligibility. No workers are started.
    monkeypatch.setattr(scan_pool, "_can_fork", lambda: True)
    assert scan_pool.scan_workers(3) == 1
    assert scan_pool.scan_workers(4) == 2

    monkeypatch.setattr(worker_budget, "_pressure", lambda: (memory, busy))
    assert (
        worker_budget.optimal_worker_count(
            "process_pool", items=6, env_var="FACTORY_SCAN_WORKERS"
        )
        == 1
    )
    assert scan_pool.scan_workers(6) == 1


@pytest.mark.parametrize(
    "memory,busy,tasks,cap,expected,reasons",
    [
        (16384, 0, 100, 64, (16, 8), []),
        (16384, 0, 5, 64, (2, 1), ["tasks"]),
        (16384, 0, 0, 64, (1, 1), ["tasks"]),
        (16384, 0, None, 3, (3, 3), []),
        (16384, 96, None, 64, (1, 1), ["cpu"]),
        (1024, 0, None, 64, (1, 1), ["memory"]),
        (None, None, None, 64, (1, 1), ["memory"]),
    ],
)
def test_machine_guidance_matches_fork_spawn_and_native_caps(
    monkeypatch, tmp_path, memory, busy, tasks, cap, expected, reasons
):
    from factoryline import worker_budget as budget

    _single_threaded(monkeypatch)
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", str(cap))
    monkeypatch.setattr(budget, "_effective_cpu_count", lambda: (32, 16, True))
    monkeypatch.setattr(budget, "_cgroup_free", {"pids": tasks}.__getitem__)
    monkeypatch.setattr(budget, "_running_workers", 0)
    samples = []
    monkeypatch.setattr(
        budget, "_pressure", lambda: samples.append(1) or (memory, busy)
    )
    disk = _Namespace_refactor(free=512 << 20)
    monkeypatch.setattr(budget.shutil, "disk_usage", lambda root: disk)
    advice = budget.machine_guidance(tmp_path)
    assert samples == [1]
    assert advice["reasons"] == reasons
    assert advice["state"] == ("CONSTRAINED" if reasons else "READY")
    assert len(advice["recommendations"]) == len(reasons)
    assert (advice["process_pool"], advice["subprocess"]) == expected
    assert advice["task_slots"] == tasks and advice["disk_free_mib"] == 512
    assert str(tmp_path) not in json.dumps(advice)
    monkeypatch.setattr(scan_pool, "_can_fork", lambda: True)
    assert scan_pool.scan_workers(50) == expected[0]
    monkeypatch.setattr(scan_pool, "_can_fork", lambda: False)
    assert scan_pool.spawn_scan_workers(50, 2 << 20) == min(8, expected[0])
    assert (
        budget.optimal_worker_count("subprocess", env_var="FACTORY_SCAN_WORKERS")
        == expected[1]
    )


def test_machine_guidance_cgroup_recovery_and_unavailable_disk(monkeypatch, tmp_path):
    from factoryline import worker_budget as budget

    monkeypatch.setattr(budget, "sys", _Namespace_refactor(platform="linux"))
    monkeypatch.setattr(budget, "Path", lambda path: tmp_path / path.lstrip("/"))
    monkeypatch.setattr(budget, "_effective_cpu_count", lambda: (16, 16, False))
    monkeypatch.setattr(budget, "_pressure", lambda: (16384, 0))
    monkeypatch.setenv("FACTORY_CPU_QUOTA", "4")
    monkeypatch.setenv("FACTORY_WORKERS", "16")
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "8")
    group = tmp_path / "sys/fs/cgroup"
    group.mkdir(parents=True)
    (group / "pids.current").write_text("21")
    for limit, expected in [("20", 0), ("max", None), ("bad", None), ("45", 24)]:
        (group / "pids.max").write_text(limit)
        assert budget._cgroup_free("pids") == expected
    disk = _Namespace_refactor(free=511 << 20)
    monkeypatch.setattr(budget.shutil, "disk_usage", lambda root: disk)
    assert budget.machine_guidance(tmp_path)["reasons"] == ["disk"]

    def unavailable(root):
        raise OSError("unavailable")

    monkeypatch.setattr(budget.shutil, "disk_usage", unavailable)
    report = budget.machine_guidance(tmp_path)
    assert report["disk_free_mib"] is None and report["process_pool"] == 4
    assert budget.os.environ["FACTORY_SCAN_WORKERS"] == "8"


def _run_in_scan_process(check):
    with pytest.MonkeyPatch.context() as patches:
        _single_threaded(patches)
        if sys.platform == "linux":
            assert scan_pool.scan_workers(6) == 2
        check()


def _exercise_scan_pool(check):
    # A threaded pytest runner cannot safely test fork by hiding its threads.
    if sys.platform != "linux":
        return _run_in_scan_process(check)
    with ProcessPoolExecutor(
        1, mp_context=multiprocessing.get_context("spawn")
    ) as pool:
        pool.submit(_run_in_scan_process, check).result(timeout=30)


def test_map_scan_jobs_replays_a_worker_exception_in_the_parent():
    _exercise_scan_pool(_check_scan_replay)


def _check_scan_replay():
    from factoryline.runtime_audit_common import RuntimeAuditError

    jobs = [(name, index) for index, name in enumerate("abcdef")]
    with pytest.raises(RuntimeAuditError) as error:
        scan_pool.map_scan_jobs(jobs, _raise_on_third)
    assert error.value.code == "E_INPUT_CHANGED"
    assert scan_pool._run_forked.__doc__


def test_map_scan_jobs_absorbs_settle_state_only_when_forking():
    _exercise_scan_pool(_check_scan_settle)


def _check_scan_settle():
    jobs = [(name, index) for index, name in enumerate("abcdef")]
    seen = []
    rows = scan_pool.map_scan_jobs(
        jobs, lambda name, index: name, lambda: "settled", seen.extend
    )
    assert [row for _, row in rows] == list("abcdef")
    expected_states = ["settled"] * len(jobs) if sys.platform == "linux" else []
    assert seen == expected_states


def test_scan_workers_stays_serial_in_a_threaded_process(monkeypatch):
    import threading

    _single_threaded(monkeypatch)
    monkeypatch.setattr(scan_pool, "_single_native_thread", lambda: True)
    assert scan_pool.scan_workers(6) == (2 if sys.platform == "linux" else 1)
    monkeypatch.setattr(threading, "active_count", lambda: 2)
    assert scan_pool.scan_workers(6) == 1


@pytest.mark.parametrize("tasks", [["1"], ["1", "2"], None])
def test_native_thread_visibility_selects_safe_scan_pool(monkeypatch, tasks):
    from factoryline import worker_budget

    def list_threads(path):
        assert path == "/proc/self/task"
        if tasks is None:
            raise PermissionError(path)
        return tasks

    linux = _Namespace_refactor(
        name="posix",
        uname=lambda: _Namespace_refactor(sysname="Linux"),
        listdir=list_threads,
    )
    _single_threaded(monkeypatch)
    monkeypatch.setattr(scan_pool, "os", linux)
    monkeypatch.setattr(worker_budget, "spawn_pool_running", lambda: False)
    assert scan_pool.scan_workers(6) == (2 if tasks == ["1"] else 1)
    assert scan_pool.spawn_scan_workers(6, 1 << 20) == (1 if tasks == ["1"] else 2)
    assert scan_pool.spawn_scan_workers(6, 128) == 1


def test_batch_bridge_rejects_a_stale_worker_and_merges_validated_paths():
    from types import SimpleNamespace

    from factoryline.runtime_audit_common import RuntimeAuditError

    index = SimpleNamespace(validated={"a.py": True})
    model = {"source": SimpleNamespace(class_chain_memo=SimpleNamespace(index=index))}
    settle, absorb = scan_pool.scan_batch_bridge(model)
    assert settle() is None  # no open batch: nothing to carry back
    absorb([None, (True, {"b.py": True})])
    assert index.validated == {"a.py": True, "b.py": True}
    with pytest.raises(RuntimeAuditError):
        absorb([(False, {})])


def test_tree_index_enumerates_each_occurrence_once(monkeypatch):
    tree = ast.parse("first = obj.value\nsecond = fn(obj)\n")
    tree.body[1].value.args.append(tree.body[0].value)
    expected = tuple(ast.walk(tree))
    parents = {
        id(child): node for node in expected for child in ast.iter_child_nodes(node)
    }
    visits = []
    children = ast.iter_child_nodes

    def counted(node):
        visits.append(node)
        return children(node)

    monkeypatch.setattr(ast, "iter_child_nodes", counted)
    index = tree_index(tree)
    assert index == (expected, parents)
    assert tree_index(tree) is index
    assert tuple(visits) == expected


def test_syntax_readers_ignore_stale_parent_and_node_caches():
    from factoryline import finite_capture, semantic_credential_sensor as sensor

    tree = ast.parse("module.attr()")
    tree_index(tree)
    assert not finite_capture._fixed_eval_module_alias_escape(tree, {"module"})
    assert sensor._security_builtin_identity_proof(tree, {}, {"open"}, None)
    tree.body.extend(ast.parse("saved = module\nopen = other").body)
    assert finite_capture._fixed_eval_module_alias_escape(tree, {"module"})
    assert not sensor._security_builtin_identity_proof(tree, {}, {"open"}, None)

    tree = ast.parse("cursor.execute(query)")
    call = tree.body[0].value
    call._security_lexical_scope = tree
    tree_index(tree)
    assert sensor._security_sql_receiver_closed(call)
    tree.body.extend(ast.parse("saved = cursor.close").body)
    assert not sensor._security_sql_receiver_closed(call)


def test_empty_mutation_environment_skips_only_plain_empty_dicts(monkeypatch):
    from factoryline import credential_role_identity_effects as effects

    class Falsey(dict):
        def __bool__(self):
            return False

    statement = ast.parse("x = 1").body[0]
    visits = []
    fresh = effects._fresh_tree_index

    def counted(node):
        visits.append(node)
        return fresh(node)

    monkeypatch.setattr(effects, "_fresh_tree_index", counted)
    assert not effects.invalidate_structural_statement(statement, {})
    assert not visits
    assert not effects.invalidate_structural_statement(statement, Falsey(x=1))
    assert visits == [statement]


def test_provider_event_roots_follow_the_paths_the_index_reads():
    def node(source):
        return ast.parse(source).body[0]

    assert scan_pool.provider_expr_root(ast.parse("a.b[0].c", mode="eval").body) == "a"
    assert scan_pool.provider_expr_root(ast.parse("f().c", mode="eval").body) is None
    call = node("setattr(client, 'x', 1)").value
    assert scan_pool.provider_event_roots(call) == {"client"}
    assert scan_pool.provider_event_roots(
        node("s.mount.__setattr__('x', 1)").value
    ) == {"s"}
    assert scan_pool.provider_event_roots(node("cfg.items[k] = v").targets[0]) == {
        "cfg"
    }
    assert scan_pool.provider_event_roots(node("x = requests.Session()")) == set()
    assert scan_pool.provider_event_roots(node("return session")) == {"session"}


def test_provider_reachable_names_close_over_bindings():
    roots = {"s": frozenset({"r"}), "t": frozenset({"s"}), "u": frozenset({"q"})}
    assert scan_pool.provider_reachable_names({"r": "requests"}, roots) == {
        "r",
        "s",
        "t",
    }


def test_alias_reachable_events_give_the_same_provider_facts():
    from types import SimpleNamespace

    from factoryline import finite_capture, review_audits

    source = (
        "import requests as r\nimport other\n"
        "s = r\nt = s\nt.verify = False\nother.x = 1\n"
        "setattr(t, 'auth', None)\nuse(s)\n"
    )
    tree = ast.parse(source)
    nodes, parents = tree_index(tree)
    aliases = review_audits._module_security_aliases(tree)
    plain = SimpleNamespace(_resolved_ast_name=review_audits._resolved_ast_name)
    custom = SimpleNamespace(
        _resolved_ast_name=lambda node, names: review_audits._resolved_ast_name(
            node, names
        )
    )
    events, _ = finite_capture._local_provider_events(nodes, parents, aliases, plain)
    everything, _ = finite_capture._local_provider_events(
        nodes, parents, aliases, custom
    )
    assert (
        len(events)
        < len(everything)
        == len(finite_capture._provider_events(nodes, parents))
    )
    filtered = finite_capture.finite_provider_mutation_index(
        nodes, aliases, plain, parents
    )
    unfiltered = finite_capture.finite_provider_mutation_index(
        nodes, aliases, custom, parents
    )
    assert filtered == unfiltered and ("requests", "verify") in filtered


def test_provider_reachable_events_caches_on_the_owning_module():
    from types import SimpleNamespace

    from factoryline import review_audits

    tree = ast.parse("import requests as r\ns = r\ns.verify = False\nx = 1\nx.y = 2\n")
    nodes, parents = tree_index(tree)
    plain = SimpleNamespace(_resolved_ast_name=review_audits._resolved_ast_name)
    events, bindings = scan_pool.provider_reachable_events(
        nodes, parents, {"r": "requests"}, plain
    )
    assert tree._security_provider_events[0] is nodes and set(bindings) == {"s", "x"}
    assert {type(event).__name__ for event in events} == {"Assign", "Attribute"}
    assert all("x" not in scan_pool.provider_event_roots(event) for event in events)
    inner = next(node for node in nodes if isinstance(node, ast.Attribute))
    assert scan_pool._owning_module((inner,), parents) is tree
    assert scan_pool._owning_module((), parents) is None


def test_local_index_runs_the_capture_predicate_on_every_assignment():
    from factoryline import finite_capture, review_audits

    tree = ast.parse("import requests as r\na = 1\ns = r\nb = other\n")
    nodes, parents = tree_index(tree)
    seen = []

    def capture(node):
        seen.append(node.targets[0].id)
        return True

    facts = finite_capture.finite_provider_mutation_index(
        nodes, {"r": "requests"}, review_audits, parents, capture_predicate=capture
    )
    assert seen == ["a", "s", "b"] and ("requests", "*") in facts


def test_static_scan_cache_cross_process_invalidation_and_tamper_rejection(
    tmp_path, monkeypatch
):
    """Verify disk cache hits across processes, invalidates on edit, rejects tamper, and keeps workspace clean."""
    import hashlib
    import re
    from factoryline import audit_action_refs as aar
    from factoryline import review_audits as audit

    repo = tmp_path / "repo"
    cache_dir = tmp_path / "ext-cache"
    repo.mkdir()
    target = repo / "app.py"
    target.write_text(
        "import subprocess\n\ndef run(user_input: str):\n    return subprocess.run(user_input, shell=True)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(cache_dir))
    monkeypatch.setattr(aar, "_STATIC_SCAN_DISK_DISABLED_AFTER_CLEAR", False)
    aar.static_scan_cache_clear(disable_disk=False)

    cold = audit.security_scan(repo)
    assert cold["state"] == "BLOCKED"
    assert len(list(repo.iterdir())) == 1
    cache_files = [
        p
        for p in cache_dir.glob("cf-scan-*.json")
        if re.fullmatch(r"cf-scan-[a-f0-9]{64}\.json", p.name)
    ]
    assert len(cache_files) == 1
    assert aar.static_scan_cache_stats()["disk_entries"] == 1
    entry_file = cache_files[0]

    assert audit.security_scan(repo) == cold

    aar.static_scan_cache_clear(disable_disk=False)
    before_disk_hits = aar.static_scan_cache_stats()["disk_hits"]
    assert audit.security_scan(repo) == cold
    assert aar.static_scan_cache_stats()["disk_hits"] == before_disk_hits + 1

    # Tamper 1: recomputed unkeyed checksum with an injected verdict must be rejected.
    doc = json.loads(entry_file.read_text(encoding="utf-8"))
    assert doc["schema"] == "cf.static-scan-cache-entry.v1"
    assert doc["key"] == entry_file.stem.removeprefix("cf-scan-")
    assert doc["payload"] == {"audit_sha256": cold["audit_sha256"]}
    doc["payload"]["state"] = "CLEAN"
    doc["payload_sha256"] = hashlib.sha256(
        json.dumps(doc["payload"], sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    entry_file.write_text(json.dumps(doc), encoding="utf-8")
    aar.static_scan_cache_clear(disable_disk=False)
    stats_before = aar.static_scan_cache_stats()
    assert audit.security_scan(repo) == cold
    stats_after = aar.static_scan_cache_stats()
    assert stats_after["disk_hits"] == stats_before["disk_hits"]
    assert stats_after["misses"] == stats_before["misses"] + 1
    assert stats_after["stores"] == stats_before["stores"] + 1
    assert json.loads(entry_file.read_bytes())["payload"] == {
        "audit_sha256": cold["audit_sha256"]
    }

    # Tamper 2: broken checksum must also be rejected and repaired cleanly.
    bad_doc = json.loads(entry_file.read_text(encoding="utf-8"))
    bad_doc["payload_sha256"] = "0" * 64
    entry_file.write_text(json.dumps(bad_doc), encoding="utf-8")
    aar.static_scan_cache_clear(disable_disk=False)
    stats_before = aar.static_scan_cache_stats()
    assert audit.security_scan(repo) == cold
    stats_after = aar.static_scan_cache_stats()
    assert stats_after["disk_hits"] == stats_before["disk_hits"]
    assert stats_after["misses"] == stats_before["misses"] + 1
    assert stats_after["stores"] == stats_before["stores"] + 1
    assert json.loads(entry_file.read_bytes())["payload"] == {
        "audit_sha256": cold["audit_sha256"]
    }

    target.write_text("def safe(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    updated = audit.security_scan(repo)
    assert updated["state"] != "BLOCKED"
    assert updated["audit_sha256"] != cold["audit_sha256"]
    assert aar.static_scan_cache_stats()["disk_entries"] == 2


@pytest.mark.parametrize("decoder", ["b64decode", "urlsafe_b64decode"])
@pytest.mark.parametrize(
    ("sibling", "uncertain", "must_read"),
    [
        (b"other = 42\n", False, False),
        (b"base64_extra = 42\n", False, False),
        (b"# coding: latin-1\nother = 42\n", False, True),
        # A non-UTF-8 sibling without a verified provider tree yields a wildcard.
        (b"# coding: latin-1\nother = 'caf\xe9'\n", True, True),
        (b"import base64 as codec\ncodec.other = replacement\n", False, True),
        (b"import base64 as codec\ncodec.DECODER = replacement\n", True, True),
        (
            b"import base64 as codec\nsetattr(codec, 'DECODER', replacement)\n",
            True,
            True,
        ),
        ("import \uff42ase64 as codec\ndel codec.DECODER\n".encode(), True, True),
    ],
)
def test_request_decoder_checks_only_relevant_verified_siblings(
    tmp_path, monkeypatch, decoder, sibling, uncertain, must_read
):
    from factoryline import review_audits as audit, finite_capture as fc
    from factoryline import semantic_credential_sensor as sensor, import_context

    source = f"import base64 as codec\ndef read(value, cursor):\n    decoded = codec.{decoder}(value)\n    return cursor.execute(decoded)\n"
    sibling = sibling.replace(b"DECODER", decoder.encode())
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    (tmp_path / "other.py").write_bytes(sibling)
    original = sensor._provider_identity_uncertain
    read = fc._foreign_provider_inputs
    decisions, inspected = [], []

    def observe(module, data, *args):
        inspected.append(data)
        return read(module, data, *args)

    def check(module, aliases, *args, **kwargs):
        if kwargs.get("roots") != ("base64." + decoder,):
            return original(module, aliases, *args, **kwargs)
        with monkeypatch.context() as probe:
            probe.setattr(fc, "_foreign_provider_inputs", observe)
            result = original(module, aliases, *args, **kwargs)
        decisions.append(result)
        return result

    monkeypatch.setattr(sensor, "_provider_identity_uncertain", check)
    scoped = audit.security_scan(tmp_path, cache_enabled=False)
    assert decisions and all(d is uncertain for d in decisions)
    assert (sibling in inspected) is must_read
    decisions.clear()
    inspected.clear()
    monkeypatch.setattr(import_context, "_foreign_source_silent", lambda *args: False)
    full = audit.security_scan(tmp_path, cache_enabled=False)
    assert decisions and all(d is uncertain for d in decisions)
    assert sibling in inspected
    assert scoped["audit_sha256"] == full["audit_sha256"]
    assert scoped["findings"] == full["findings"]


@pytest.mark.parametrize("first_root", ["os", None])
def test_provider_batch_shares_only_matching_inputs(monkeypatch, first_root):
    from factoryline import audit_action_refs as refs, finite_capture as fc
    from factoryline import review_audits as audit, source_provenance as prov

    tree = ast.parse("")
    tree._security_oracle_context = {
        "_security_provider_mutation_cache": {},
        "_security_provider_batch_index": {},
    }
    sources = {"a.py": b"import os\nos.environ = {}\n", "b.py": b"invalid("}
    calls = []
    original = prov._foreign_batch_file_facts

    def count(*args):
        calls.append(args[2])
        return original(*args)

    def collect(root, current="current"):
        return refs.foreign_provider_batch_aggregate(
            fc,
            tree,
            sources,
            current,
            audit,
            {"os": "os"},
            audit._security_aliases,
            None,
            None,
            None,
            (),
            root,
        )

    monkeypatch.setattr(prov, "_foreign_batch_file_facts", count)
    expected = {("os", "environ"), ("os", "*")}
    assert collect(first_root) == expected
    assert collect(None if first_root else "os") == expected
    assert calls == list(sources.values())
    import hashlib

    assert collect("os", hashlib.sha256(sources["b.py"]).hexdigest()) == {
        ("os", "environ")
    }
    sources["b.py"] = b"import os\nos.name = 'a'\n"
    assert collect(None) == {("os", "environ"), ("os", "name")}
    sources["b.txt"] = sources.pop("b.py")
    assert collect("os") == {("os", "environ")}


def test_provider_batch_rechecks_filename_for_unchanged_bytes():
    import ast
    from factoryline import (
        audit_action_refs as refs,
        finite_capture as fc,
        review_audits,
    )

    tree = ast.parse("")
    tree._security_oracle_context = {
        "_security_provider_mutation_cache": {},
        "_security_provider_batch_index": {},
    }
    sources = {"example.txt": b"unclosed("}

    def collect():
        return refs.foreign_provider_batch_aggregate(
            fc,
            tree,
            sources,
            "current",
            review_audits,
            {"a": "package.submodule"},
            review_audits._security_aliases,
            None,
            None,
            None,
            (),
        )

    assert collect() == set()
    sources["example.py"] = sources.pop("example.txt")
    assert collect() == {("package", "*")}
    sources["example.txt"] = sources.pop("example.py")
    assert collect() == set()


def test_unbound_readers_do_not_reuse_source_models(monkeypatch):
    import ast
    from factoryline import finite_capture
    from factoryline.credential_role_constructor_provider import ClassChainMemo

    tree = ast.parse("value = obj.read()")
    assert finite_capture.assignment_return_reader(tree.body[0].value, {}, {}) is None
    memo = object.__new__(ClassChainMemo)
    memo.index = memo.imports = memo.classes = memo.audit = None
    monkeypatch.setattr(memo, "defers_validation", lambda *_: False)

    def calls(root):
        return [n.func.attr for n in ast.walk(root) if isinstance(n, ast.Call)]

    assert memo.receiver_calls("unit.py", tree, calls, None) == ["read"]
    tree.body[0].value.func.attr = "refresh"
    assert memo.receiver_calls("unit.py", tree, calls, None) == ["refresh"]


def test_scan_cache_prunes_only_owned_entries(tmp_path, monkeypatch):
    from factoryline import repo_coordination as cache

    other = [tmp_path / name for name in ("project.json", "cf-scan-not-owned.json")]
    for path in other:
        path.write_bytes(b"untouched")
    monkeypatch.setattr(cache, "_STATIC_SCAN_DISK_MAX_ENTRIES", 1)
    for key in ("a", "b"):
        (tmp_path / f"cf-scan-{key * 64}.json").write_bytes(b"{}")
    cache._static_scan_disk_prune(tmp_path)
    assert len(list(cache._scan_cache_files(tmp_path))) == 1
    assert all(path.read_bytes() == b"untouched" for path in other)


def _spawn_scan_corpus(root, extra=68):
    for i in range(extra):
        (root / f"n_fill_{i:02d}.py").write_text(
            f"import json\ndef f_{i}(raw):\n    return json.loads(raw).get('k', {i})\n",
            encoding="utf-8",
        )


def _spawn_chain_corpus(root):
    (root / "a_caller.py").write_text(
        "import m_middle\ndef handle(request):\n"
        "    return m_middle.relay(request.args['cmd'])\n",
        encoding="utf-8",
    )
    (root / "m_middle.py").write_text(
        "import z_sink\ndef relay(value):\n    return z_sink.run_shell(value)\n",
        encoding="utf-8",
    )
    (root / "z_sink.py").write_text(
        "import subprocess\ndef run_shell(command):\n"
        "    return subprocess.run(command, shell=True)\n",
        encoding="utf-8",
    )
    _spawn_scan_corpus(root)


@pytest.fixture
def spawn_pool_state(monkeypatch):
    from factoryline import worker_budget

    monkeypatch.setattr(worker_budget, "_SPAWN_POOL_FAILURE", None)
    yield worker_budget
    worker_budget.retire_spawn_pool()


def _scan_with_workers(audit, root, monkeypatch, workers):
    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: workers)
    return audit.security_scan(root)


@pytest.mark.parametrize("workers, replica_cap", [(2, None), (3, None), (3, 1)])
def test_spawned_scan_workers_match_serial_audit_digest_exactly(
    tmp_path, monkeypatch, spawn_pool_state, workers, replica_cap
):
    """The spawn pool must run and match the serial digest and findings exactly."""
    from factoryline import review_audits as audit

    (tmp_path / "provider_mod.py").write_text(
        "import logging\nlogger = logging.getLogger(__name__)\n"
        "def emit_secret(token):\n    logger.info('tok=%s', token)\n",
        encoding="utf-8",
    )
    (tmp_path / "vuln_patterns.py").write_text(
        "import subprocess\ndef run_cmd(user_input):\n"
        "    return subprocess.run(f'echo {user_input}', shell=True)\n",
        encoding="utf-8",
    )
    (tmp_path / "mutator_mod.py").write_text(
        "import provider_mod\ndef override_logger(new_log):\n"
        "    provider_mod.logger = new_log\n",
        encoding="utf-8",
    )
    _spawn_scan_corpus(tmp_path, 65)
    serial = _scan_with_workers(audit, tmp_path, monkeypatch, 1)
    assert serial["state"] == "BLOCKED"
    assert scan_pool.last_scan_dispatch()["mode"] in ("serial", "fork")
    if replica_cap:
        monkeypatch.setattr(scan_pool, "_spawn_replica_limit", lambda *_: replica_cap)
    pooled = _scan_with_workers(audit, tmp_path, monkeypatch, workers)
    dispatch = pooled.scan_dispatch.copy()
    parent_jobs = dispatch.pop("parent_jobs")
    child_jobs = dispatch.pop("child_jobs")
    assert parent_jobs > 0 and child_jobs > 0
    assert parent_jobs + child_jobs == 68
    assert dispatch == {
        "mode": "spawn",
        "workers": replica_cap or workers,
        "fallback": None,
    }
    assert pooled["audit_sha256"] == serial["audit_sha256"]
    assert pooled["findings"] == serial["findings"]
    assert "scan_dispatch" not in pooled


def test_low_memory_scan_preserves_cross_file_evidence(tmp_path, monkeypatch):
    import os
    from factoryline import review_audits as audit, worker_budget as budget

    _spawn_chain_corpus(tmp_path)
    monkeypatch.setattr(scan_pool, "scan_workers", lambda *_: 1)
    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: 1)
    baseline = audit.security_scan(tmp_path, cache_enabled=False)
    events = []
    monkeypatch.setattr(budget, "_pressure", lambda: (2048, 0))
    token = budget._SCAN_PROGRESS.set((os.getpid(), events.append))
    try:
        actual = audit.security_scan(tmp_path, cache_enabled=False)
    finally:
        budget._SCAN_PROGRESS.reset(token)
    assert actual["findings"] == baseline["findings"]
    assert actual["audit_sha256"] == baseline["audit_sha256"]
    assert actual["audit_coverage"] == baseline["audit_coverage"]
    assert len([e for e in events if "low-memory" in e.get("phase", "")]) == 3
    assert len({e["file"] for e in events if "file" in e}) == 71


@pytest.mark.parametrize("memory,chunks", [(None, 3), (1024, 3), (2048, 2), (2049, 0)])
def test_pressure_scan_chunks_by_bytes_and_keeps_order(monkeypatch, memory, chunks):
    import os
    from factoryline import review_integrity, worker_budget as budget

    monkeypatch.setattr(budget, "_pressure", lambda: (memory, 0))
    retained = {i: b"x" * (size * 1024) for i, size in enumerate((600, 300, 400))}
    events, visited = [], []

    def scan(path):
        visited.append(path)
        return path, [], "audited"

    token = budget._SCAN_PROGRESS.set((os.getpid(), events.append))
    try:
        result = review_integrity.pressure_scan_rows(
            [(i,) for i in retained], retained, scan
        )
    finally:
        budget._SCAN_PROGRESS.reset(token)
    assert len([e for e in events if "low-memory" in e.get("phase", "")]) == chunks
    if chunks:
        assert visited == [1, 2, 0]
        assert [path for path, row in result] == list(retained)
    else:
        assert result is None and not visited


def test_pressure_scan_uses_daily_deadline_without_progress(monkeypatch):
    from factoryline import review_integrity, worker_budget as budget

    monkeypatch.setattr(budget, "_pressure", lambda: (1024, 0))
    released, saved = [], []
    monkeypatch.setattr(budget, "_release_scan_chunk", released.append)
    stats = {
        "_scan_deadline": budget.monotonic() + 10,
        "keep_row": lambda p, _: saved.append(p),
    }
    token = budget._SCAN_STATS.set(stats)
    progress = budget._SCAN_PROGRESS.set(None)
    try:
        rows = review_integrity.pressure_scan_rows(
            [(1,), (2,)], {1: b"x" * 524288, 2: b"x"}, lambda p: (p, [], "audited")
        )
    finally:
        budget._SCAN_PROGRESS.reset(progress)
        budget._SCAN_STATS.reset(token)
    assert len(released) == 2 and saved == [2, 1]
    assert [path for path, row in rows] == [1, 2]


def test_serial_supervisor_trims_by_bytes_and_count_without_disk_cache(monkeypatch):
    import os

    from factoryline import review_integrity, worker_budget as budget

    sizes = [1024 * 1024, 1] + [2] * 32
    jobs = [(i,) for i in range(len(sizes))]
    releases, visited = [], []
    monkeypatch.setattr(
        budget, "_release_scan_chunk", lambda _: releases.append(len(visited))
    )
    token = budget._SCAN_STATS.set({"_scan_deadline": budget.monotonic() + 50})
    progress = budget._SCAN_PROGRESS.set((os.getpid(), lambda _: None))
    try:
        rows = scan_pool._late_parent_rows(
            jobs,
            {i: b"x" * size for i, size in enumerate(sizes)},
            lambda i: (visited.append(i), [], "audited"),
            0,
            review_integrity._scan_chunks,
        )
    finally:
        budget._SCAN_PROGRESS.reset(progress)
        budget._SCAN_STATS.reset(token)
    assert visited == [*range(1, 34), 0]
    assert releases == [32, 33, 34]
    assert [i for i, _ in rows] == list(range(34))


def test_scan_worker_memory_guidance_is_provisional():
    from factoryline import compat_sha, worker_budget as budget

    stats = dict(phase="analysis", elapsed_ms=42, python_files_reused=0)
    result = budget._ScanProgress(stats).worker_exit(
        90, dict(exit_code=-9, reason=None, cleanup_confirmed=True)
    )
    report = budget.seal_deadline(result, stats, compat_sha)
    assert "may have run out of memory" in report["message"]
    assert "FACTORY_SCAN_WORKERS=1" in report["message"]
    assert report["verdict"] == "INCOMPLETE"


def test_spawned_scan_chain_across_chunks_matches_serial(
    tmp_path, monkeypatch, spawn_pool_state
):
    from factoryline import review_audits as audit

    _spawn_chain_corpus(tmp_path)
    serial = _scan_with_workers(audit, tmp_path, monkeypatch, 1)
    pooled = _scan_with_workers(audit, tmp_path, monkeypatch, 3)
    assert scan_pool.last_scan_dispatch()["mode"] == "spawn"
    assert pooled["audit_sha256"] == serial["audit_sha256"]
    assert pooled["findings"] == serial["findings"]


def test_spawn_worker_shares_fresh_fingerprints_and_provider_index(
    tmp_path, monkeypatch
):
    from factoryline import finite_capture as fc, import_context as ic
    from factoryline import review_audits as audit

    path = tmp_path / "source.py"
    raw = b"import logging as log\nlog.warning = replacement\nsend(log.info)\n"
    chunk = (tmp_path, {path: raw}, (), False, {}, (path,), [(path, (), {}, {})])
    seen = []

    def inspect(root, target, calls, bindings, context, patterns, data, tree, fp):
        epoch = ic._FINGERPRINT_EPOCH.get()
        seen.append(epoch.verified_seeds.get(tree))
        tree._security_source_model = context["_security_source_model"]
        assert epoch.index.validate(target)
        arg = tree.body[2].value.args[0]
        del epoch.index.parents[target][id(arg)]
        tree._security_tree_index = ((), {})  # A stale sidecar cannot supply evidence.
        events, names, parents, _ = fc._foreign_provider_inputs(
            tree, data, tree._oracle_source_sha256, audit._security_aliases
        )
        assert names == {"log": "logging"}
        assert tree.body[1] in events
        assert parents[id(tree.body[1])] is tree
        assert parents[id(arg)] is tree.body[2].value
        assert arg in events
        assert id(arg) not in epoch.index.parents[target]
        return fp

    monkeypatch.setattr(audit, "_security_scan_file_snapshot", inspect)
    monkeypatch.setattr(scan_pool, "_WORKER_MODEL_CACHE", {})
    from factoryline import runtime_audit_stateful as worker

    monkeypatch.setattr(worker, "_WORKER_MODEL_CACHE", scan_pool._WORKER_MODEL_CACHE)
    first = scan_pool._run_spawned_scan_chunk(chunk)
    assert first is not None
    assert seen == [first[0][0][1]]
    assert scan_pool._run_spawned_scan_chunk(chunk) == first
    assert seen[-1] is None  # Cached models get no fresh parse seed.


def test_warm_worker_reuses_only_this_chunks_reverified_fingerprints(
    tmp_path, monkeypatch
):
    from factoryline import import_context, review_audits as audit
    from factoryline import runtime_audit_stateful as worker

    first, second, unused = (tmp_path / name for name in ("a.py", "b.py", "c.py"))
    data = {
        path: f"value = {i}\n".encode()
        for i, path in enumerate((first, second, unused))
    }
    trees, fingerprints = scan_pool._spawn_snapshots(audit, data, tuple(data))
    known = {(p, t._oracle_source_sha256): fingerprints[p] for p, t in trees.items()}
    observed = []

    def inspect(*args):
        epoch = import_context._FINGERPRINT_EPOCH.get()
        observed.append(
            {p for p, t in epoch.index.snapshots.items() if t in epoch.verified_seeds}
        )
        return args[-1]

    monkeypatch.setattr(worker, "_WORKER_MODEL_CACHE", {})
    monkeypatch.setattr(audit, "_security_scan_file_snapshot", inspect)
    for path in (first, second):
        items = [(path, (), {}, {})]
        chunk = (tmp_path, data, (), False, {}, tuple(data), items, known)
        assert scan_pool._run_spawned_scan_chunk(chunk) is not None
    assert observed == [{first}, {second}]


def test_spawned_provider_fingerprint_transfer(tmp_path, monkeypatch):
    from factoryline import review_audits as audit
    from factoryline.credential_role_constructor_provider import security_snapshot_model

    path = tmp_path / "app.py"
    retained = {path: b"value = 1\n"}
    trees, fingerprints = scan_pool._spawn_snapshots(audit, retained, (path,))
    source = security_snapshot_model(tmp_path, trees, retained, fingerprints)
    known = scan_pool._spawn_precomputed_fingerprints(source)
    assert known == {(path, source.inventory[path]): fingerprints[path]}
    calls = []
    original = audit._oracle_tree_fingerprint

    def observe(tree):
        calls.append(tree)
        return original(tree)

    monkeypatch.setattr(audit, "_oracle_tree_fingerprint", observe)
    fresh, reused = scan_pool._spawn_snapshots(audit, retained, (path,), known)
    assert fresh[path] is not trees[path] and reused == fingerprints and not calls
    changed = {path: b"value = 2\n"}
    after, recomputed = scan_pool._spawn_snapshots(audit, changed, (path,), known)
    assert calls == [after[path]] and recomputed != fingerprints
    assert security_snapshot_model(tmp_path, fresh, retained, reused) is not None
    assert calls[-1] is fresh[path]


def test_captured_snapshot_model_fingerprints_once_and_public_model_revalidates(
    tmp_path, monkeypatch
):
    import ast

    from factoryline import credential_role_constructor_provider as provider
    from factoryline import review_audits as audit

    path = tmp_path / "app.py"
    retained = {path: b"value = 1\n"}
    trees = {path: ast.parse(retained[path])}
    calls = []
    original = audit._oracle_tree_fingerprint

    def observe(tree):
        calls.append(tree)
        return original(tree)

    monkeypatch.setattr(audit, "_oracle_tree_fingerprint", observe)
    fingerprints, model = provider._captured_security_snapshot_model(
        audit, tmp_path, trees, retained, own=True
    )
    assert calls == [trees[path]]
    assert model is not None and model.producer_fingerprints == fingerprints
    assert provider._captured_security_snapshot_model(
        audit, tmp_path, trees, retained, own=False
    ) == (fingerprints, None)
    text = {path: "value = 1\n"}
    assert provider._captured_security_snapshot_model(
        audit, tmp_path, trees, text, own=True
    ) == (fingerprints, None)
    # Caller-supplied trees and digests always go through public validation.
    calls.clear()
    assert provider.security_snapshot_model(tmp_path, trees, retained, fingerprints)
    assert calls == [trees[path]]
    replaced = {path: ast.parse(b"value = 2\n")}
    assert (
        provider.security_snapshot_model(tmp_path, replaced, retained, fingerprints)
        is None
    )
    trees[path].body[0].value.value = 2
    assert (
        provider.security_snapshot_model(tmp_path, trees, retained, fingerprints)
        is None
    )


@pytest.mark.parametrize("changed", [False, True])
def test_fallback_checks_transport_then_captures_local_tree_once(
    tmp_path, monkeypatch, changed
):
    import ast
    import hashlib

    from factoryline import credential_role_constructor_provider as provider
    from factoryline import review_audits as audit

    path = tmp_path / "input.py"
    data = b"value = 1\n"
    binding = {"sha256": hashlib.sha256(data).hexdigest()}
    tree = ast.parse(data)
    tree._oracle_source_sha256 = binding["sha256"]
    original = audit._oracle_tree_fingerprint
    fingerprint = original(tree)
    if changed:
        tree.body[0].value.value = 2
    calls = []

    def observe(module):
        calls.append(module)
        return original(module)

    monkeypatch.setattr(audit, "_oracle_tree_fingerprint", observe)
    result = provider.verified_security_tree(
        audit, tmp_path, path, data, binding, tree, fingerprint
    )
    assert (result is tree) == (not changed)
    assert result.body[0].value.value == 1
    assert result._security_source_model.producer_fingerprints == {path: fingerprint}
    assert calls == [tree, result]


def test_spawned_provider_rejects_incomplete_or_mismatched_model(tmp_path):
    import hashlib

    path = tmp_path / "input.py"
    data = b"result = 1\n"
    payload = (tmp_path, {path: data}, set(), True, {})
    wrong = {(path, hashlib.sha256(data).hexdigest()): "a" * 64}
    assert scan_pool._run_spawned_scan_chunk((*payload, (path,), [], wrong)) is None
    # With the file on disk the trees can be rebuilt, but the digest is still wrong.
    path.write_bytes(data)
    assert scan_pool._run_spawned_scan_chunk((*payload, (path,), [], wrong)) is None
    assert scan_pool._run_spawned_scan_chunk((*payload, (path,), [])) is not None
    assert (
        scan_pool._run_spawned_scan_chunk(
            (*payload, (path, tmp_path / "missing.py"), [])
        )
        is None
    )


def test_spawned_scan_chunk_models_every_retained_source(tmp_path, monkeypatch):
    """A chunk holding only the caller still resolves the transitive shell sink."""
    from factoryline import credential_role_constructor_provider as provider

    _spawn_chain_corpus(tmp_path)
    jobs, retained = [], {}
    for path in sorted(tmp_path.glob("*.py")):
        retained[path] = path.read_bytes()
    caller = tmp_path / "a_caller.py"
    seen, original = [], provider._own_security_snapshot

    def record(root, snapshots, *rest, **kwargs):
        seen.append(set(snapshots))
        return original(root, snapshots, *rest, **kwargs)

    monkeypatch.setattr(provider, "_own_security_snapshot", record)
    jobs.append((caller, (), {}, {}, None))
    chunks = scan_snapshot_provider._spawn_scan_chunks(
        jobs, 1, tmp_path, retained, set(), True, {}, tuple(retained)
    )
    # A plain snapshot is transferred by the pool without a second object decoder.
    transferred = chunks[0][1]
    assert type(transferred) is dict and transferred == retained
    assert transferred is not retained
    rows, settle = scan_pool._run_spawned_scan_chunk(chunks[0])
    assert [path for path, _ in rows] == [caller]
    assert seen == [set(retained)]
    assert settle is None or settle[0] is True

    # One compressed replica fits. Only four jobs can keep both it and
    # the parent busy with at least two jobs per bucket.
    monkeypatch.setattr(provider, "_SPAWN_WIRE_BYTES", 256)
    sources = {tmp_path / f"unit{i}.py": b"x" * 100 for i in range(4)}
    batch = [(path, (), {}, {}, None) for path in sources]
    split = provider._spawn_scan_chunks
    assert split(batch[:3], 2, tmp_path, sources, parent=True) is None
    assert split(batch, 2, tmp_path, sources, parent=False) is None
    paired = split(batch, 2, tmp_path, sources, parent=True)
    assert [len(chunk[-1]) for chunk in paired] == [2, 2]
    assert {job[0] for chunk in paired for job in chunk[-1]} == set(sources)


def _run_summary_dispatch(root, files, checkpoint, **kwargs):
    from factoryline import runtime_audit_compatibility as ras

    return ras.dispatch_zero_pickle_scan(
        repo_root=root,
        pending_paths=files,
        prep_paths=files,
        extract_fn=ras.extract_file_prep_summary,
        engine_fingerprint="facts-1",
        entry_spec="factoryline.runtime_audit_compatibility:run_single_job_from_prep",
        checkpoint_fn=checkpoint,
        **kwargs,
    )


def test_zero_pickle_threshold_and_warmup(tmp_path, monkeypatch):
    from concurrent.futures import Future
    from factoryline import runtime_audit_compatibility as ras

    files = [f"item{i}.py" for i in range(4)]
    for i, name in enumerate(files):
        (tmp_path / name).write_bytes(b"x = 42\n" * (i + 1))
    events, seen = [], []
    sync = ras.sync_scan_prep

    def trace(*args, **kwargs):
        events.append("sync")
        return sync(*args, **kwargs)

    class Pool:
        def __init__(self, max_workers, *, mp_context):
            assert mp_context.get_start_method() == "spawn"
            assert 1 <= max_workers <= 4

        def submit(self, fn, *args):
            assert all(type(arg) is str for arg in args)
            events.append("warm" if fn is ras._worker_warmup else args[0])
            done = Future()
            done.set_result(fn(*args))
            return done

        def shutdown(self, wait, cancel_futures):
            assert wait and cancel_futures
            events.append("shutdown")
            ras._close_worker_reader()

    monkeypatch.setattr(ras, "ProcessPoolExecutor", Pool)
    monkeypatch.setattr(ras, "sync_scan_prep", trace)
    below = _run_summary_dispatch(tmp_path, files[:3], seen.append)
    assert not below.used_pool and len(seen) == 3
    assert events == ["sync"]
    events.clear()
    seen.clear()
    result = _run_summary_dispatch(tmp_path, files, seen.append)
    assert result.used_pool and result.cleanup_confirmed and not result.remaining
    assert events[0] == "warm" and events[-1] == "shutdown"
    assert events[events.index("sync") + 1] == "item3.py"
    assert seen == result.completed and {row["file"] for row in seen} == set(files)


def test_zero_pickle_real_spawn_and_budget(tmp_path, monkeypatch):
    from factoryline import runtime_audit_compatibility as ras

    files = [f"m{i}.py" for i in range(5)]
    for name in files:
        (tmp_path / name).write_bytes(b"from .x import fn\n")
    rows = []
    run = _run_summary_dispatch(tmp_path, files, rows.append, max_workers=2)
    assert run.used_pool and len(rows) == 5 and not run.timed_out
    assert all(row["summary"]["imports"] == ["x"] for row in rows)
    clock = [0]
    monkeypatch.setattr(ras, "monotonic", lambda: clock[0])

    def checkpoint(row):
        clock[0] += 11

    partial = _run_summary_dispatch(tmp_path, files, checkpoint, time_budget_s=10)
    assert not partial.used_pool and partial.timed_out
    assert partial.completed[0]["file"] == files[0] and partial.remaining == files[1:]
    assert ras._WORKER_READER is None


def test_bounded_spawn_keeps_one_replica_per_reserved_slot(monkeypatch):
    from pkgutil import resolve_name

    from factoryline import worker_budget as budget

    monkeypatch.setattr(budget, "_SPAWN_POOL", None)
    stats = {"_scan_deadline": 90.0, "_prescan": (None, (), ({"m": b"sample"},))}
    token = budget._SCAN_STATS.set(stats)
    try:
        pool = budget.persistent_spawn_pool(1)
        assert pool._max_workers == 1
        # The spawn initializer already imported the budget module. Avoid
        # importing the entire pytest module again to read one child value.
        probe = pool.submit(
            resolve_name, "factoryline.worker_budget:_SCAN_REPLICA_BYTES"
        )
        assert probe.result(timeout=15) == 6
        assert budget._SCAN_REPLICA_BYTES == 0
    finally:
        budget.retire_spawn_pool()
        budget._SCAN_STATS.reset(token)


def test_compressed_worker_model_parity_and_drift(tmp_path, monkeypatch):
    import hashlib

    files = {
        tmp_path / f"m{i}.py": f"x = {i}\n".encode() + b" " * 384 for i in range(4)
    }
    for path, raw in files.items():
        path.write_bytes(raw)
    trees = {p: ast.parse(raw) for p, raw in files.items()}
    fps = {p: _audit_refactor._oracle_tree_fingerprint(t) for p, t in trees.items()}
    monkeypatch.setattr(scan_snapshot_provider, "_SPAWN_WIRE_BYTES", 512)
    slots, bundle = scan_snapshot_provider._spawn_sources(files, 4, True)
    assert slots and bundle and len(bundle) == 2
    items = [(p, (), {}, {}) for p in files]
    precomputed = {
        (p, hashlib.sha256(raw).hexdigest()): fps[p] for p, raw in files.items()
    }
    payload = (tmp_path, files, (), True, {}, tuple(files), items, precomputed)
    packed = (tmp_path, bundle, *payload[2:])
    try:
        expected = scan_pool._run_spawned_scan_chunk(payload)
        assert expected is not None
        scan_pool._WORKER_MODEL_CACHE.clear()
        assert scan_pool._run_spawned_scan_chunk(packed) == expected
        assert not scan_pool._WORKER_MODEL_CACHE
        from factoryline import worker_budget

        size = sum(map(len, files.values()))
        monkeypatch.setattr(worker_budget, "_SCAN_REPLICA_BYTES", size)
        assert scan_pool._run_spawned_scan_chunk(packed) == expected
        cached = next(iter(scan_pool._WORKER_MODEL_CACHE.values()))[1]
        assert scan_pool._run_spawned_scan_chunk(packed) == expected
        assert next(iter(scan_pool._WORKER_MODEL_CACHE.values()))[1] is cached
        bindings, sources = bundle
        bindings[next(iter(files))] = (10, b"wrong")
        assert scan_snapshot_provider._restore_scan_sources((bindings, sources)) is None
        assert scan_pool._run_spawned_scan_chunk(packed) is None
        assert not scan_pool._WORKER_MODEL_CACHE
    finally:
        scan_pool._WORKER_MODEL_CACHE.clear()


@pytest.mark.parametrize("threshold", [(700, 10, 10), (1234, 15, 20)])
def test_spawn_scan_budget_restores_gc_after_failure(monkeypatch, threshold):
    import gc
    import sys

    original = gc.get_threshold()
    hooks = gc.callbacks.copy()
    observed = []

    def fail(*_):
        observed.append(gc.get_threshold())
        raise ValueError("interrupted parse")

    monkeypatch.setattr(scan_pool, "_spawn_snapshots", fail)
    try:
        gc.set_threshold(*threshold)
        configured = gc.get_threshold()
        with pytest.raises(ValueError, match="interrupted parse"):
            scan_pool._run_spawned_scan_chunk((None, {}, (), True, {}, None, []))
        assert gc.get_threshold() == configured
        assert gc.callbacks == hooks
        tune = (
            sys.implementation.name == "cpython"
            and sys.version_info < (3, 14)
            and configured == (700, 10, 10)
        )
        assert observed == [(20000, 50, 50) if tune else configured]
    finally:
        gc.set_threshold(*original)


def test_spawn_scan_keeps_parent_progress_while_children_start(tmp_path, monkeypatch):
    from concurrent.futures import Future

    jobs = [(tmp_path / str(i), (), {}, {}, None) for i in range(12)]
    retained = {p: b"x" * (i + 1) for i, (p, *_) in enumerate(jobs)}
    events, children = [], []

    class Pool:
        def submit(self, fn, chunk):
            assert len(children) < 2
            future = Future()
            children.append((future, [(job[0], "worker") for job in chunk[6]]))
            return future

    def scan(path, *_):
        assert len(children) == 2
        return "local"

    def progress(path, row):
        events.append((path, row))
        for future, rows in children:
            if not future.done():
                future.set_result((rows, None))
        return row

    chunks = scan_snapshot_provider._spawn_scan_chunks(
        jobs, 3, tmp_path, retained, (), True, {}, None
    )
    monkeypatch.setattr(scan_pool, "scan_file_progress", progress)
    parts = scan_pool._collect_spawned_parts(Pool(), chunks, (jobs, scan, retained))
    order = {job[0]: i for i, job in enumerate(jobs)}
    rows = scan_pool._merge_spawned_chunks({}, parts, order)
    assert events[0][1] == "local"
    assert len(events) == len(set(events)) == len(jobs)
    assert [p for p, _ in rows] == list(order)
    assert [len(retained[p]) for p, who in events if who == "local"] == sorted(
        len(retained[p]) for p, who in events if who == "local"
    )


def test_spawned_scan_saves_ready_rows_before_slow_first_chunk(monkeypatch):
    from concurrent.futures import Future

    class Slow(Future):
        def result(self, timeout=None):
            return super().result(timeout=1)

    slow, ready = Slow(), Future()
    parts = [([("slow", 1)], (True, {})), ([("ready", 2)], None)]
    ready.set_result(parts[1])
    completed = []

    class Pool:
        def submit(self, fn, index):
            assert fn is scan_pool._run_spawned_scan_chunk
            return (slow, ready)[index]

    def record(path, row):
        completed.append((path, row))
        if path == "ready":
            slow.set_result(parts[0])

    monkeypatch.setattr(scan_pool, "scan_file_progress", record)
    assert scan_pool._collect_spawned_parts(Pool(), [0, 1]) == parts
    assert completed == [("ready", 2), ("slow", 1)]


def test_spawned_scan_cancels_unfinished_chunks_on_error(monkeypatch):
    from concurrent.futures import Future

    waiting, failed = Future(), Future()
    failed.set_exception(ValueError("bad input"))

    class Pool:
        def submit(self, fn, item):
            return item

    with pytest.raises(ValueError, match="bad input"):
        scan_pool._collect_spawned_parts(Pool(), [waiting, failed])
    assert waiting.cancelled()


@pytest.mark.parametrize("window", [False, True])
@pytest.mark.parametrize("error", [False, True])
def test_spawn_replay_cannot_overlap_running_siblings(monkeypatch, window, error):
    from factoryline import credential_role_constructor_provider as provider
    from concurrent.futures import Future
    from factoryline import worker_budget
    from factoryline.runtime_audit_common import RuntimeAuditError

    pending, rejected = Future(), Future()
    assert pending.set_running_or_notify_cancel()
    if error:
        rejected.set_exception(OSError("bad chunk"))
    else:
        rejected.set_result(None)
    advanced = []

    def ready(futures):
        yield rejected
        advanced.append(True)

    monkeypatch.setattr(provider, "as_completed", ready)
    retired = []

    class Pool:
        def submit(self, fn, item):
            return item

    pool = Pool()
    monkeypatch.setattr(worker_budget, "persistent_spawn_pool", lambda n: pool)
    monkeypatch.setattr(
        worker_budget,
        "retire_spawn_pool",
        lambda reason, *, expected: retired.append(expected),
    )
    discarded = []

    class Checkpoint:
        def _write(self, **kwargs):
            assert kwargs == {"spawn_pending": True}

        def forget(self, **kwargs):
            discarded.append(kwargs)

    scope = scan_pool._SCAN_STATS.set(
        {"_scan_deadline": 0, "second_pass": Checkpoint()}
    )
    try:
        chunks = [pending, rejected] + ([Future()] if window else [])
        with pytest.raises(RuntimeAuditError, match="E_SCAN_DRAIN"):
            scan_pool._dispatch_spawn_chunks(chunks, [], {}, 2, None)
        assert retired == [pool]
        assert discarded == [{"resumed": False}]
        assert not advanced
    finally:
        pending.set_result(([], None))
        scan_pool._SCAN_STATS.reset(scope)


def test_spawn_drain_stops_only_its_own_executor():
    import multiprocessing
    import time
    from concurrent.futures import ProcessPoolExecutor
    from concurrent.futures.process import BrokenProcessPool

    context = multiprocessing.get_context("spawn")
    with ProcessPoolExecutor(1, mp_context=context) as pool:
        assert pool.submit(abs, -2).result(timeout=10) == 2
        stalled = pool.submit(time.sleep, 5)
        with pytest.raises(TimeoutError):
            stalled.result(timeout=0.1)
        scan_pool._ScanDrainTimeout().stop_workers(pool)
        with pytest.raises(BrokenProcessPool):
            stalled.result(timeout=3)


def test_spawned_scan_absorbs_chunk_settle_state(monkeypatch):
    from factoryline.runtime_audit_common import RuntimeAuditError

    absorbed = []
    monkeypatch.setattr(
        scan_pool, "_batch_absorb", lambda model, states: absorbed.append(states)
    )
    parts = [([("a", 1)], (True, {"a": True})), ([("b", 2)], None)]
    assert scan_pool._merge_spawned_chunks({}, parts) == [("a", 1), ("b", 2)]
    assert absorbed == [[(True, {"a": True}), None]]
    monkeypatch.undo()
    with pytest.raises(RuntimeAuditError, match="E_INPUT_CHANGED"):
        scan_pool._merge_spawned_chunks({}, [([], (False, {}))])


def test_spawned_scan_failure_is_recorded_and_not_retried(
    tmp_path, monkeypatch, spawn_pool_state
):
    from factoryline import review_audits as audit

    _spawn_scan_corpus(tmp_path)
    starts = []

    def broken_pool(workers):
        starts.append(workers)
        raise OSError("spawn unavailable")

    monkeypatch.setattr(spawn_pool_state, "persistent_spawn_pool", broken_pool)
    first = _scan_with_workers(audit, tmp_path, monkeypatch, 2)
    first_dispatch = scan_pool.last_scan_dispatch()
    second = _scan_with_workers(audit, tmp_path, monkeypatch, 2)
    second_dispatch = scan_pool.last_scan_dispatch()
    assert spawn_pool_state.spawn_pool_failure() == "OSError: spawn unavailable"
    assert starts == [2]
    assert first_dispatch["fallback"] == "OSError: spawn unavailable"
    assert second_dispatch["fallback"].startswith("pool disabled")
    assert {first_dispatch["mode"], second_dispatch["mode"]} <= {"serial", "fork"}
    assert first["audit_sha256"] == second["audit_sha256"]
    assert "scan_dispatch" not in first


@pytest.mark.parametrize("deferred", [False, True])
def test_binding_captures_generation_only_for_deferred_checks(
    tmp_path, deferred, monkeypatch
):
    from factoryline import credential_role_identity_effects as effects

    path = tmp_path / "source.py"
    tree = ast.parse("f()")
    index = _Namespace_refactor(
        root=tmp_path, snapshots={path: tree}, source_bytes={}, inventory={}
    )
    captured, checked = [], []
    audit = _Namespace_refactor(
        _oracle_tree_fingerprint=lambda node: captured.append(node)
    )
    monkeypatch.setattr(
        effects, "_source_identity_generation_changed", lambda *args: True
    )
    monkeypatch.setattr(
        scan_snapshot_provider,
        "_captured_terminal_provider_mutation",
        lambda *a, **kw: checked.append(1) or False,
    )
    check = effects._source_identity_binding_check(
        index,
        tree.body[0].value,
        path,
        path,
        None,
        [("source", path, "f")],
        audit,
        deferred,
    )
    assert check() is (not deferred)
    assert captured == ([tree] if deferred else [])
    assert checked == ([] if deferred else [1])


@pytest.mark.parametrize(
    "prefix", [b"\xef\xbb\xbf", b"# coding: latin-1\n", b"# coding: bad-codec\n"]
)
def test_database_prefetch_only_for_equivalent_decoding(tmp_path, monkeypatch, prefix):
    from factoryline import review_integrity as w, context_protocol_audit as cache

    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(cache, "_PCC_DISK_DISABLED", False)
    monkeypatch.setattr(w, "_DB_PREFETCH_MIN_BYTES", 1)
    p = tmp_path / "app.py"
    raw = {p: prefix + b"import sqlite3\n"}
    assert w._prefetch_database_inputs(tmp_path, [p], raw) is None


@pytest.mark.parametrize("producer", ["parent", "worker", "prefetch"])
def test_owned_provider_import_pruning(tmp_path, producer, monkeypatch):
    from factoryline import review_audits as audit, review_integrity as w
    from factoryline import intent_quality as iq, finite_capture as fc
    import types

    current, other = tmp_path / "a.py", tmp_path / "test_b.py"
    source = b"def run(x): return x\n"
    seen = []
    real = fc._foreign_provider_batch_aggregate

    def count(*args):
        seen.append(args[-1])
        return real(*args)

    monkeypatch.setattr(fc, "_foreign_provider_batch_aggregate", count)

    def inspect(raw, *, stale=False, custom=False):
        seen.clear()
        data = {current: source, other: raw}
        if producer == "worker":
            trees, fps = w._spawn_snapshots(audit, data, tuple(data))
        else:
            from factoryline import (
                atomic_review_audit as ara,
                pytest_collection_audit as collection,
            )

            with ara.scan_prefetched_trees():
                if producer == "prefetch":
                    other.write_bytes(raw)
                    collection._pytest_collection_source_identity(tmp_path, {}, [other])
                trees = audit._oracle_snapshots(tmp_path, list(data), data)
            fps = {p: audit._oracle_tree_fingerprint(t) for p, t in trees.items()}
        model = scan_snapshot_provider._own_security_snapshot(
            tmp_path, trees, data, fps
        )
        module = trees[current]
        module._security_source_model = model
        module._security_oracle_context = {
            "_security_provider_batch_index": {},
            "_security_provider_mutation_cache": {},
            "_security_source_model": model,
        }
        sources = {**data, other: b"import run\nrun.f = 0"} if stale else data
        module._security_source_context = tmp_path, sources
        ns = types.SimpleNamespace(_resolved_ast_name=audit._resolved_ast_name)
        reader = (
            (lambda nodes: audit._security_aliases(nodes))
            if custom
            else audit._security_aliases
        )
        with audit._security_snapshot_analysis_batch({"source": model}):
            result = iq._sanitizer_foreign_mutated(
                fc, module, (module,), {"run": "run"}, ns, lambda n: True, "run", reader
            )
            if not seen:
                altered = {**sources, other: bytearray(raw)}
                assert not w.foreign_import_absent(
                    module, altered, "run", reader, ns._resolved_ast_name
                )
            return result

    clean = b"from subprocess import run\nrun('true')\n"
    assert not inspect(clean)
    assert seen == []
    assert inspect(clean, stale=True)
    assert seen
    assert not inspect(clean, custom=True)
    assert seen
    for body in [
        "import run as r\nr.f = 1",
        "def f():\n    from . import run as r\n    r.f = 1",
        "try: pass\nexcept Exception:\n    import run as r\n    r.f = 1",
        "match x:\n    case 1:\n        import run as r\n        r.f = 1",
        "import ｒｕｎ as r\nr.f = 1",
        "import run.sub as r\nr.f = 1",
    ]:
        assert inspect(body.encode()), body
        assert seen
    for raw in [b"\xef\xbb\xbf" + clean, b"# coding: latin1\n" + clean]:
        inspect(raw)
        assert seen


def test_foreign_root_uses_verified_imports_per_file(tmp_path, monkeypatch):
    from factoryline import audit_action_refs as refs, finite_capture as fc
    from factoryline import review_audits as audit, runtime_audit_stateful as state
    from factoryline import source_provenance

    current, mention, writer = (
        tmp_path / f"{x}.py" for x in ("main", "mention", "writer")
    )
    data = {
        current: b"import builtins\n",
        mention: b"from pkg import builtins\nbuiltins.open = other\n",
        writer: b"if condition:\n    import builtins as b\n    b.open = other\n",
    }
    trees, fps = state._spawn_snapshots(audit, data, tuple(data))
    model = scan_snapshot_provider._own_security_snapshot(tmp_path, trees, data, fps)
    module = trees[current]
    module._security_source_model = model
    module._security_oracle_context = {
        "_security_provider_batch_index": {},
        "_security_provider_mutation_cache": {},
        "_security_source_model": model,
    }
    seen = []
    read = source_provenance._foreign_batch_file_facts

    def observe(*args):
        seen.append(args[2])
        return read(*args)

    def query(sources, reader):
        return refs.foreign_provider_batch_aggregate(
            fc,
            module,
            sources,
            model.inventory[current],
            audit,
            {"builtins": "builtins"},
            reader,
            None,
            None,
            None,
            (),
            "builtins",
        )

    monkeypatch.setattr(source_provenance, "_foreign_batch_file_facts", observe)
    with audit._security_snapshot_analysis_batch({"source": model}):
        native = query(data, audit._security_aliases)
        assert ("builtins", "open") in native
        assert data[writer] in seen and data[mention] not in seen
        unfiltered = query(data, lambda nodes: audit._security_aliases(nodes))
        assert data[mention] in seen
        assert native == {fact for fact in unfiltered if fact[0] == "builtins"}
        changed = {**data, mention: b"import builtins\nbuiltins.input = other\n"}
        assert ("builtins", "input") in query(changed, audit._security_aliases)


def test_oracle_skips_only_uncollectable_sources(tmp_path, monkeypatch):
    import ast
    from factoryline import review_audits as audit

    calls = []
    inspect_oracle = audit._test_oracle_findings

    def observe(relative, *args, **kwargs):
        calls.append(relative)
        return inspect_oracle(relative, *args, **kwargs)

    monkeypatch.setattr(audit, "_test_oracle_findings", observe)

    def scan(name, src):
        return audit._security_scan_tree(tmp_path, tmp_path / name, ast.parse(src))

    src = "def test_empty(): x = 1"
    assert scan("production.py", src) == []
    assert calls == []
    for name in ("conftest.py", "test_example.py"):
        assert any(f["code"] == "QUALITY_HOLLOW_TEST" for f in scan(name, src))
    unit = "import unittest\nclass T(unittest.TestCase):\n    " + src.replace(
        "()", "(self)"
    )
    assert any(f["code"] == "QUALITY_HOLLOW_TEST" for f in scan("helpers.py", unit))
    assert calls == ["conftest.py", "test_example.py", "helpers.py"]


def test_database_prefetch_drains_before_fallback(monkeypatch):
    from concurrent.futures import Future
    from factoryline import review_integrity as w
    from factoryline.runtime_audit_common import RuntimeAuditError

    from factoryline import worker_budget as budget

    events = []
    pool = object()
    monkeypatch.setattr(
        w._ScanDrainTimeout,
        "stop_workers",
        lambda self, executor: events.append(("stop", executor)),
    )
    monkeypatch.setattr(
        budget,
        "retire_spawn_pool",
        lambda reason, *, expected: events.append(("retire", expected)),
    )
    stats = {"_scan_deadline": w.monotonic() - 1}
    queued = Future()
    w.finish_database_prefetch((pool, queued), stats)
    assert queued.cancelled()
    failed = Future()
    failed.set_exception(ValueError("unavailable"))
    w.finish_database_prefetch((pool, failed), stats)
    assert not events
    running = Future()
    assert running.set_running_or_notify_cancel()
    with pytest.raises(RuntimeAuditError, match="E_SCAN_DRAIN"):
        w.finish_database_prefetch((pool, running), stats)
    assert events == [("stop", pool), ("retire", pool)]
    running.set_result(None)
    w.finish_database_prefetch((pool, running), stats)


def test_single_replica_queues_model_after_database_only_once(tmp_path, monkeypatch):
    from concurrent.futures import Future
    from factoryline import audit_action_refs as aar, review_integrity as ras
    from factoryline import credential_role_constructor_provider as provider
    from factoryline import worker_budget as wb

    class Pool:
        _max_workers = 1

        def submit(self, fn, *args):
            sent.append((fn, args))
            return Future()

    sent, packed_inputs = [], []
    files = [tmp_path / f"m{i}.py" for i in range(64)]
    raw = dict.fromkeys(files, b"import sqlite3\n")
    stats = {"_scan_deadline": wb.monotonic() + 90}
    pool = Pool()

    def pack(rows, workers, parent=False):
        assert rows is raw and workers == 4 and parent
        packed_inputs.append(dict(rows))
        return 1, packed_inputs[-1]

    monkeypatch.setattr(wb, "spawn_pool_running", lambda: True)
    monkeypatch.setattr(wb, "spawn_pool_failure", lambda: None)
    monkeypatch.setattr(wb, "persistent_spawn_pool", lambda *a, **kw: pool)
    monkeypatch.setattr(wb, "optimal_worker_count", lambda *a, **kw: 4)
    monkeypatch.setattr(aar, "scan_workers", lambda n: 1)
    monkeypatch.setattr(aar, "spawn_scan_workers", lambda *a: 4)
    monkeypatch.setattr(provider, "_spawn_sources", pack)
    monkeypatch.setattr(ras, "_prefetch_database_inputs", lambda *a: "sqlite")
    db = ras.prefetch_python_database(tmp_path, files, raw, stats)
    model = ras.prefetch_worker_model(tmp_path, files, raw, stats, busy=db)
    assert len(packed_inputs) == 1
    assert [fn for fn, _ in sent] == [
        ras._prepare_python_database,
        ras._warm_worker_model,
    ]
    assert sent[1][1][1] is sent[0][1][1] is packed_inputs[0]
    db[1].set_result(None)
    ras.finish_database_prefetch(db, stats)
    assert not model.done()
    model.set_exception(OSError("worker unavailable"))
    assert stats["worker_prefetch"] == "failed"
    assert (
        ras.prefetch_worker_model(
            tmp_path, files, raw, {"_scan_deadline": wb.monotonic() + 5}, busy=db
        )
        is None
    )
    assert len(sent) == 2


def test_parallel_database_prep_matches_cold_and_rejects_stale_inputs(
    tmp_path, monkeypatch
):
    from concurrent.futures import Future
    from factoryline import context_efficiency as ce, intent_quality as iq
    from factoryline import context_protocol_audit as cache, review_integrity as w
    from factoryline import review_audits as audit, worker_budget as budget

    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))
    paths = [root / f"query_{i}.py" for i in range(64)]
    raw = dict.fromkeys(paths, b"# no database access\n")
    raw[paths[0]] = b"import sqlite3\nsqlite3.connect(':memory:').execute('SELECT 1')\n"
    for path, data in raw.items():
        path.write_bytes(data)
    sent = []

    class Pool:
        def submit(self, fn, *args):
            sent.append(fn)
            result = Future()
            result.set_result(fn(*args))
            return result

    def prepare():
        return w.prefetch_python_database(root, paths, raw, stats)

    stats = {"_scan_deadline": budget.monotonic() + 75}
    monkeypatch.setattr(budget, "spawn_pool_running", lambda: True)
    monkeypatch.setattr(budget, "persistent_spawn_pool", lambda count: Pool())
    monkeypatch.setattr(w, "_DB_PREFETCH_MIN_BYTES", 1)
    monkeypatch.setattr(budget, "optimal_worker_count", lambda *args, **kw: 2)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setattr(cache, "_PCC_DISK_DISABLED", False)
    monkeypatch.setattr(iq, "_DB_CACHE", {})
    monkeypatch.setattr(iq, "_DB_CACHE_ORIGINAL", iq._DB_CACHE)
    monkeypatch.setattr(iq, "_DB_CACHE_BYTES", 0)

    def projection():
        snapshots = audit._oracle_snapshots(root, paths, raw)
        inventory = [{"path": p.name, "state": "read", "retained": True} for p in paths]
        return ce._database_workspace_context(
            root, raw, audit._security_source_bytes, inventory, snapshots
        )

    with monkeypatch.context() as isolated:
        isolated.setattr(cache, "_PCC_DISK_DISABLED", True)
        assert prepare() is None
        cold = projection()
    iq._DB_CACHE.clear()
    assert prepare()[1].result() is None
    assert len(sent) == 1
    iq._DB_CACHE.clear()
    before = cache._PCC_STATS["disk_hits"]
    assert projection() == cold
    assert cache._PCC_STATS["disk_hits"] > before
    assert prepare() is None
    raw[paths[0]] = raw[paths[0]].replace(b"SELECT 1", b"SELECT 2")
    paths[0].write_bytes(raw[paths[0]])
    assert prepare()[1].result() is None
    assert projection()["graph_digest"] != cold["graph_digest"]
    raw.pop(paths[-1])
    assert prepare() is None
    assert len(sent) == 2


def test_scan_warmup_respects_remaining_time_and_memory(monkeypatch):
    from factoryline import worker_budget as budget

    requests, sent = [], []

    class Pool:
        def submit(self, fn, *args):
            sent.append((fn, args))

    def pool(count):
        requests.append(count)
        return Pool()

    monkeypatch.setattr(budget, "persistent_spawn_pool", pool)
    monkeypatch.setattr(budget, "spawn_pool_running", lambda: False)
    monkeypatch.setattr(budget, "spawn_pool_failure", lambda: None)
    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *args: 8)
    monkeypatch.setattr(budget, "monotonic", lambda: 10.0)
    memory = {"worker_budget_mib": 16384, "reserved_mib": 4096}
    monkeypatch.setattr(budget, "cpu_kernel_profile", lambda: memory)
    raw = bytes(512 * 1024)
    retained = dict.fromkeys(range(58), raw)
    stats = {"_scan_deadline": 29, "_prescan": (None, (), (retained,))}
    scan_pool.warm_scan_pool(stats)
    assert not requests
    stats["_scan_deadline"] = 100
    scan_pool.warm_scan_pool(stats)
    assert requests == [2] and len(sent) == 2
    assert all(fn is scan_pool._warm_scan_imports and not args for fn, args in sent)
    retained.clear()
    retained.update(dict.fromkeys(range(20), raw))
    scan_pool.warm_scan_pool(stats)
    assert requests == [2]
    # A 29 MiB capture leaves room for one expanded child after parent preparation.
    memory.update(worker_budget_mib=9491, reserved_mib=2372)
    retained.update(dict.fromkeys(range(58), raw))
    scan_pool.warm_scan_pool(stats)
    assert requests == [2, 1]


def test_supervised_scan_avoids_cold_spawn_near_deadline(monkeypatch):
    from factoryline import worker_budget as budget

    monkeypatch.setattr(budget, "monotonic", lambda: 10.0)
    monkeypatch.setattr(budget, "spawn_pool_running", lambda: False)
    monkeypatch.setattr(budget, "optimal_worker_count", lambda *a, **k: 8)
    monkeypatch.setattr(scan_pool, "os", _Namespace_refactor(name="nt"))
    stats = {"_scan_deadline": 29.9}
    token = budget._SCAN_STATS.set(stats)
    try:
        assert scan_pool.spawn_scan_workers(416, 28 << 20) == 1
        stats["_scan_deadline"] = 30
        assert scan_pool.spawn_scan_workers(20, 28 << 20) == 1
        assert scan_pool.spawn_scan_workers(416, 28 << 20) == 8
    finally:
        budget._SCAN_STATS.reset(token)


def test_spawn_scan_pool_waits_for_measured_break_even(monkeypatch):
    from factoryline import worker_budget

    monkeypatch.setattr(worker_budget, "spawn_pool_running", lambda: False)
    assert scan_pool.spawn_scan_workers(500, 255 * 1024) == 1
    monkeypatch.setattr(worker_budget, "spawn_pool_running", lambda: True)
    assert scan_pool.spawn_scan_workers(500, 63 * 1024) == 1
    assert scan_pool.spawn_scan_workers(1, 10**7) == 1


def test_scan_dispatch_is_detached_and_serial_work_never_starts_pool(monkeypatch):
    from contextvars import Context

    def observe():
        assert scan_pool.last_scan_dispatch() is None
        scan_pool.note_scan_dispatch(mode="unbound")
        assert scan_pool.last_scan_dispatch() is None
        record = {}
        scan_pool._SCAN_DISPATCH.set(record)
        scan_pool.note_scan_dispatch(mode="serial")
        monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: 1)
        assert scan_pool.map_scan_jobs_spawned([], None, {}, (), True, None) is None
        result = scan_pool._SourceBoundSecurityReport()
        assert scan_pool._bind_scan_dispatch(result, record) is result
        scan_pool.note_scan_dispatch(mode="changed")
        assert "scan_dispatch" not in result
        plain = {}
        assert scan_pool._bind_scan_dispatch(plain, record) is plain and not plain
        return result.scan_dispatch

    assert Context().run(observe) == {
        "mode": "serial",
        "fallback": "spawn admission below two slots",
    }


def test_supervised_prescan_retains_only_transferable_large_inputs(tmp_path):
    from factoryline import context_efficiency as ce, review_audits as audit

    raw = b"#" * 999_999 + b"\n"
    files = []
    stats = {"_capture_prescan": True}
    token = ce._SCAN_STATS.set(stats)
    try:
        for size in (17, 34):
            while len(files) < size:
                path = tmp_path / f"module{len(files)}.py"
                path.write_bytes(raw)
                files.append(path)
            assert ce._scan_input_key(tmp_path, {}) is not None
            retained, bindings, _, safe = stats.pop("_prescan")[2]
            assert safe and len(bindings) == size
            assert len(retained) == (17 if size == 17 else 0)
            assert all(data == raw for data in retained.values())
        assert not audit._oracle_source_inputs(tmp_path, files[:17], retention_limit=1)[
            0
        ]
    finally:
        ce._SCAN_STATS.reset(token)


def test_spawn_scan_parent_covers_second_bucket_with_one_child(tmp_path, monkeypatch):
    from concurrent.futures import Future

    from factoryline import worker_budget

    retained = {tmp_path / f"{i}.py": b"#" * 900_000 for i in range(32)}
    jobs = [(p, (), {}, {}, None) for p in retained]
    submitted, local = [], []

    class Pool:
        def submit(self, fn, chunk):
            submitted.append(chunk)
            assert scan_snapshot_provider._restore_scan_sources(chunk[1]) == retained
            future = Future()
            future.set_result(([(job[0], "worker") for job in chunk[6]], None))
            return future

    def scan(path, *_):
        local.append(path)
        return "parent"

    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: 4)
    monkeypatch.setattr(scan_pool, "scan_file_progress", lambda path, row: row)
    monkeypatch.setattr(worker_budget, "persistent_spawn_pool", lambda _: Pool())
    monkeypatch.setattr(worker_budget, "spawn_pool_failure", lambda: None)
    args = jobs, tmp_path, retained, (), True, {}
    assert scan_pool.map_scan_jobs_spawned(*args) is None
    rows = scan_pool.map_scan_jobs_spawned(*args, scan)
    assert rows is not None and [p for p, _ in rows] == list(retained)
    assert len(submitted) == 1 and len(local) == 16
    assert sum(row == "worker" for _, row in rows) == 16
    # Two replicas fit in 64 MiB. The parent already owns its snapshot.
    submitted.clear()
    local.clear()
    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: 8)
    rows = scan_pool.map_scan_jobs_spawned(*args, scan)
    assert rows is not None and [p for p, _ in rows] == list(retained)
    assert len(submitted) == 2 and len(local) == 11
    # With too few jobs to involve the parent, never ship a third copy.
    chunks = scan_snapshot_provider._spawn_scan_chunks(
        jobs[:5], 8, tmp_path, retained, set(), True, {}, tuple(retained), parent=True
    )
    assert chunks is not None and len(chunks) == 2
    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: 3)
    assert scan_pool.map_scan_jobs_spawned(*args, scan) is None


def test_spawn_scan_chunks_large_source_preserves_bytes_and_worker_budget(tmp_path):
    # Each source is below the file limit, but together exceed one worker's wire budget.
    retained = {
        tmp_path / f"module{i}.py": b"#" + b"a" * 524288 + b"\n" for i in range(18)
    }
    jobs = [(p, (), {}, {}, None) for p in retained]
    chunks = scan_snapshot_provider._spawn_scan_chunks(
        jobs, 4, tmp_path, retained, set(), True, {}, tuple(retained)
    )
    assert chunks is not None and len(chunks) == 3
    assert sum(len(chunk[6]) for chunk in chunks) == len(jobs)
    payload = chunks[0][1]
    assert sum(map(len, payload[1].values())) <= 8 * 1024 * 1024
    assert scan_snapshot_provider._restore_scan_sources(payload) == retained
    # Confirm that the actual worker rehydrates the complete model.
    rows, _ = scan_pool._run_spawned_scan_chunk(chunks[0])
    assert [path for path, _ in rows] == [job[0] for job in chunks[0][6]]
    key = next(iter(retained))
    size, digest = payload[0][key]
    for binding in [(-2, digest), (size - 1, digest), (size, bytes(32))]:
        payload[0][key] = binding
        assert scan_snapshot_provider._restore_scan_sources(payload) is None
    payload[0][key] = (size, digest)
    payload[1][key] = b"invalid"
    assert scan_pool._run_spawned_scan_chunk(chunks[0]) is None
    assert (
        scan_snapshot_provider._spawn_scan_chunks(jobs, 2, tmp_path, retained) is None
    )


def test_spawn_scan_chunks_lpt_balance_and_deterministic_merge_order(tmp_path):
    p_big1, p_big2, p_s1, p_s2 = (
        tmp_path / "a_big1.py",
        tmp_path / "b_big2.py",
        tmp_path / "c_small1.py",
        tmp_path / "d_small2.py",
    )
    retained = {
        p_big1: b"x = 1\n" * 4000,
        p_big2: b"y = 2\n" * 3800,
        p_s1: b"z = 3\n" * 10,
        p_s2: b"w = 4\n" * 10,
    }
    jobs = [(p, (), {}, {}, None) for p in (p_big1, p_big2, p_s1, p_s2)]
    chunks = scan_snapshot_provider._spawn_scan_chunks(
        jobs, 2, tmp_path, retained, set(), True, {}, tuple(retained)
    )
    assert len(chunks) == 2
    # LPT puts one large file in each bucket rather than clustering both in bucket 0.
    bucket_paths = [{item[0] for item in ch[6]} for ch in chunks]
    assert (p_big1 in bucket_paths[0]) != (p_big2 in bucket_paths[0])
    parts = [
        ([(p_big2, "r2"), (p_s1, "r3")], None),
        ([(p_s2, "r4"), (p_big1, "r1")], None),
    ]
    order = {p: idx for idx, (p, *_) in enumerate(jobs)}
    merged = scan_pool._merge_spawned_chunks({}, parts, order=order)
    assert [p for p, _ in merged] == [p_big1, p_big2, p_s1, p_s2]


def test_native_rust_accelerator_and_fail_closed_python_fallback(tmp_path, monkeypatch):
    import hashlib
    from types import SimpleNamespace
    from factoryline import worker_budget as wb

    files = []
    for idx in range(10):
        f = tmp_path / f"mod_{idx}.py"
        f.write_text(f"x = {idx}\ny = {idx + 1}\n", encoding="utf-8")
        files.append(f)

    status = wb.native_accelerator_status()
    assert status["schema"] == "factory.native-accelerator.v1"
    assert status["fail_closed_fallback"] is True

    hashes = wb.fast_sha256_files(files)
    stats = wb.fast_python_file_stats(files)
    for f in files:
        expected = hashlib.sha256(f.read_bytes()).hexdigest()
        assert hashes[str(f)] == expected
        assert stats[str(f)] == (2, expected)

    # Verify fail-closed resilience when native extension raises an unexpected error
    broken = SimpleNamespace(
        version=lambda: "0.0.0-broken",
        sha256_files_parallel=lambda _p: (_ for _ in ()).throw(RuntimeError("boom")),
        python_file_stats_parallel=lambda _p: (_ for _ in ()).throw(
            RuntimeError("boom")
        ),
    )
    monkeypatch.setattr(wb, "_NATIVE_ACCEL_FAILED", None)
    monkeypatch.setattr(wb, "_native_mod", lambda: broken)
    fallback_hashes = wb.fast_sha256_files(files)
    assert fallback_hashes == hashes
    assert wb._NATIVE_ACCEL_FAILED == "RuntimeError"


@pytest.mark.parametrize("stats", [False, True])
@pytest.mark.parametrize(
    "defect",
    ["truncated", "duplicate", "foreign", "malformed", "missing", "wrong_type"],
)
def test_native_batch_rejects_partial_or_unbound_rows(
    tmp_path, monkeypatch, stats, defect
):
    import hashlib
    from types import SimpleNamespace
    from factoryline import worker_budget as wb

    files = [tmp_path / f"case{i}" for i in range(8)]
    for file in files:
        file.write_bytes(b"fixture\n")
    digest = hashlib.sha256(b"fixture\n").hexdigest()
    expected = (1, digest) if stats else digest
    rows = [(str(f), expected) for f in files]
    bad = {
        "truncated": rows[:-1],
        "duplicate": [rows[0], *rows[:-1]],
        "foreign": [*rows[:-1], ("elsewhere", expected)],
        "malformed": [*rows[:-1], (str(files[-1]), (-1, digest) if stats else "0")],
        "missing": [*rows[:-1], (str(files[-1]), None)],
        "wrong_type": [
            *rows[:-1],
            (str(files[-1]), [1, digest] if stats else digest.encode()),
        ],
    }

    def batch(paths):
        return bad[defect]

    monkeypatch.setattr(wb, "_NATIVE_ACCEL_FAILED", None)
    monkeypatch.setitem(
        sys.modules,
        "_cf_fast",
        SimpleNamespace(sha256_files_parallel=batch, python_file_stats_parallel=batch),
    )
    run = wb.fast_python_file_stats if stats else wb.fast_sha256_files
    assert run(files) == {str(f): expected for f in files}
    assert wb.native_accelerator_status()["backend"] == "python"
    assert wb._NATIVE_ACCEL_FAILED == "ValueError"


def test_bounded_subtrees_are_memoized_only_inside_one_fingerprint(monkeypatch):
    from factoryline import import_context as context

    leaf = ast.parse("total = 1").body[0]
    tree = ast.Module(body=[leaf] * 150, type_ignores=[])
    original = context._bounded_dump_digest
    calls = []

    def counted(node):
        calls.append(node)
        return original(node)

    monkeypatch.setattr(context, "_bounded_dump_digest", counted)
    first = context._uncached_structural_ast_fingerprint(tree)
    leaf.value.value = 2
    second = context._uncached_structural_ast_fingerprint(tree)
    assert first != second
    assert calls == [leaf, leaf]


@pytest.mark.parametrize("fault", ["version", "partial"])
def test_native_batch_rejects_broken_runtime_status(monkeypatch, fault):
    from types import SimpleNamespace
    from factoryline import worker_budget as wb

    def unavailable():
        raise RuntimeError("private failure details")

    native = SimpleNamespace(sha256_files_parallel=list, version=unavailable)
    if fault == "version":
        native.python_file_stats_parallel = list
    monkeypatch.setattr(wb, "_NATIVE_ACCEL_FAILED", None)
    monkeypatch.setitem(sys.modules, "_cf_fast", native)
    status = wb.native_accelerator_status()
    assert status["backend"] == "python" and not status["available"]
    assert status["fallback_reason"] == (
        "RuntimeError" if fault == "version" else "AttributeError"
    )
    assert wb._native_mod() is None


def test_native_file_parity_receipt(tmp_path, monkeypatch):
    """Exercise both real batch paths. CI requires a compiled extension and records raw timings."""
    import hashlib
    import os
    import platform
    from time import perf_counter_ns
    from factoryline import worker_budget as wb

    root = Path(__file__).resolve().parents[1]
    target = os.environ.get("CF_NATIVE_PARITY_OUT")
    paths = sorted((root / "factoryline").rglob("*.py"))
    assert len(paths) >= 8
    for i, data in enumerate((b"", b"a\n", b"a\r\nb", b"\xff\n")):
        path = tmp_path / f"boundary-{i}.py"
        path.write_bytes(data)
        paths.append(path)
    native = wb._native_mod()
    if target:
        assert native is not None, (
            "Native parity requires a compiled _cf_fast extension"
        )
        assert Path(native.__file__).suffix in {".so", ".pyd"}
    samples = {"python": [], "rust": []}

    def measure(backend):
        with monkeypatch.context() as patch:
            if backend == "python":
                patch.setattr(wb, "_native_mod", lambda: None)
            start = perf_counter_ns()
            hashes = wb.fast_sha256_files(paths)
            stats = wb.fast_python_file_stats(paths)
            samples[backend].append(perf_counter_ns() - start)
            assert set(stats) == set(hashes) == {str(p) for p in paths}
            assert hashes == {k: v[1] for k, v in stats.items()}
            assert wb.native_accelerator_status()["backend"] == backend
            return stats

    expected = measure("python")
    if not native:
        return
    assert callable(native.sha256_files_parallel) and callable(
        native.python_file_stats_parallel
    )
    for sequence in (("rust", "python"), ("python", "rust"), ("rust", "python")):
        for backend in sequence:
            assert measure(backend) == expected
    with monkeypatch.context() as patch:

        def fail(_paths):
            raise RuntimeError("simulated native failure")

        patch.setattr(wb, "_NATIVE_ACCEL_FAILED", None)
        patch.setattr(native, "python_file_stats_parallel", fail)
        assert wb.fast_python_file_stats(paths) == expected
        assert wb.native_accelerator_status()["fallback_reason"] == "RuntimeError"
    if target:
        import sysconfig
        from statistics import median

        crate = root / "deploy" / "cf-fast"
        signal = tmp_path / "signal.sql"
        signal.write_bytes(b"SELECT 1;\r\nALTER TABLE demo ENABLE ROW LEVEL SECURITY;")
        assert native.scan_text_signals_parallel([str(signal)]) == [
            (str(signal), 2, "supabase_rls_enable")
        ]
        version = native.version()
        assert f'version = "{version}"' in (crate / "Cargo.toml").read_text()
        source_hashes = {
            path: hashlib.sha256((crate / path).read_bytes()).hexdigest()
            for path in ("Cargo.lock", "Cargo.toml", "src/lib.rs")
        }
        entries = [
            (p.relative_to(root).as_posix(), expected[str(p)]) for p in paths[:-4]
        ]
        receipt = dict(
            schema="factory.native-file-parity.v1",
            source=os.environ.get("GITHUB_SHA"),
            runtime=platform.python_version(),
            platform=platform.system(),
            modules=len(entries),
            rust_version=version,
            abi=sysconfig.get_config_var("SOABI") or sys.implementation.cache_tag,
            extension_suffix=sysconfig.get_config_var("EXT_SUFFIX"),
            text_signal_smoke_verified=True,
            architecture=platform.machine(),
            crate_sha256=source_hashes,
            paired_median_ns={k: median(v[-3:]) for k, v in samples.items()},
            scope="in-process file hashing and line statistics only",
            module_stats_sha256=hashlib.sha256(
                json.dumps(entries).encode()
            ).hexdigest(),
            extension_sha256=hashlib.sha256(
                Path(native.__file__).read_bytes()
            ).hexdigest(),
            boundary_files=4,
            fallback_verified=True,
            parity=True,
            paired_hash_and_stats_ns={k: v[-3:] for k, v in samples.items()},
        )
        Path(target).write_text(
            json.dumps(receipt, sort_keys=True) + "\n", encoding="utf-8"
        )


def test_provider_analysis_walks_one_snapshot_per_invocation(monkeypatch):
    from factoryline import finite_capture

    tree = ast.parse("def total(x):\n    return x + 1\n")
    walk = ast.walk
    roots = []

    def count(node):
        if node is tree:
            roots.append(node)
        return walk(node)

    monkeypatch.setattr(ast, "walk", count)
    assert finite_capture._fixed_eval_builtin_provider_risk(tree) is False
    assert roots == [tree]
    tree.body.extend(ast.parse("eval(data)").body)
    assert finite_capture._fixed_eval_builtin_provider_risk(tree) is True
    assert len(roots) >= 2


def test_fast_ast_nodes_matches_python_for_derived_lists_and_shared_nodes():
    from factoryline import fast_ast_nodes, import_context as context

    class Body(list):
        pass

    tree = ast.parse("a = 1\nb = 2\n" * 20)
    tree.body.append(tree.body[0])
    expected = list(ast.walk(tree))
    fingerprint = context.structural_ast_fingerprint(tree)
    tree.body = Body(tree.body)
    assert fast_ast_nodes(tree) == expected
    nodes, parents = tree_index(tree)
    assert list(nodes) == expected
    assert parents[id(tree.body[-1])] is tree
    assert list(context._direct_ast_children(tree)) == tree.body
    assert context._subtree_ast_sizes(tree)[id(tree)] == 129
    assert context._structural_ast_leaf_digest(tree) is None
    assert context.structural_ast_fingerprint(tree) == fingerprint
    tree.body[-1].value.value = 42
    assert context.structural_ast_fingerprint(tree) != fingerprint

    small = ast.parse("x = 1\ny = 2\n")
    small_fp = context.structural_ast_fingerprint(small)
    small.body = Body(small.body)
    assert fast_ast_nodes(small) == list(ast.walk(small))
    assert context.structural_ast_fingerprint(small) == small_fp


def test_fast_ast_nodes_respects_instrumented_python_walk(monkeypatch):
    from factoryline import fast_ast_nodes

    tree = ast.parse("x = 1")
    with monkeypatch.context() as patch:
        patch.setattr(ast, "iter_child_nodes", lambda node: iter(()))
        children = fast_ast_nodes(tree)
        patch.setattr(ast, "walk", lambda node: iter((node, node)))
        walked = fast_ast_nodes(tree)
    assert children == [tree]
    assert walked == [tree, tree]


def test_bounded_fast_ast_walk_limits_frontier_and_honors_instrumentation(monkeypatch):
    from factoryline import fast_ast_nodes

    tree = ast.parse("a = 1\nb = 2")
    expected = list(ast.walk(tree))
    assert fast_ast_nodes(tree, limit=0) is None
    assert fast_ast_nodes(tree, limit=len(expected)) == expected
    assert fast_ast_nodes(tree, limit=len(expected) - 1) is None
    tree.body = [tree]
    assert fast_ast_nodes(tree, limit=3) is None

    class Wide(list):
        def __iter__(self):
            yield ast.Pass()
            yield ast.Pass()
            raise AssertionError("expanded past the frontier limit")

    tree.body = Wide()
    assert fast_ast_nodes(tree, limit=2) is None
    monkeypatch.setattr(ast, "walk", lambda node: iter([node, node]))
    assert fast_ast_nodes(tree, limit=1) is None
    assert fast_ast_nodes(tree, limit=2) == [tree, tree]


def test_scan_cache_permission_denied_stops_after_one_exclusive_create(
    tmp_path, monkeypatch
):
    from factoryline import repo_coordination as repo

    attempts = []

    def denied(path, flags, mode):
        attempts.append((path, flags, mode))
        raise PermissionError("sandbox denied this cache")

    def unbounded(*args, **kwargs):
        pytest.fail("mkstemp retries access denied on Windows")

    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path))
    with monkeypatch.context() as guard:
        guard.setattr(repo.tempfile, "mkstemp", unbounded)
        guard.setattr(repo.os, "open", denied)
        repo._write_scan_cache("b" * 64, b"{}", {})
    assert len(attempts) == 1
    path, flags, mode = attempts[0]
    assert path.parent == tmp_path and path.name.startswith(".scan-")
    assert flags & repo.os.O_EXCL and flags & repo.os.O_CREAT and mode == 0o600
    assert not list(tmp_path.iterdir())


def test_spawn_scan_chunks_rebind_callback_trees_and_refuse_stale_sources(
    tmp_path, monkeypatch
):
    import ast
    from factoryline import review_audits as audit

    caller, helper = tmp_path / "caller.py", tmp_path / "helper.py"
    retained = {
        caller: b"from helper import invoke",
        helper: b"def invoke(callback): return callback()",
    }
    parent = ast.parse(retained[helper])
    fp = audit._oracle_tree_fingerprint(parent)
    source = helper.as_posix()
    ctx = {"_callback_source_trees": {source: (parent, fp)}}
    jobs = [(caller, (), {}, ctx, None)]
    chunks = scan_snapshot_provider._spawn_scan_chunks(
        jobs, 1, tmp_path, retained, set(), False, {}, tuple(retained)
    )
    assert chunks and "_callback_source_trees" not in chunks[0][6][0][3]
    seen = []

    def inspect_context(workspace, path, calls, bindings, context, *args):
        tree, digest = context["_callback_source_trees"][source]
        assert tree is not parent and digest == fp == audit._oracle_tree_fingerprint(
            tree
        )
        seen.append(path)
        return []

    monkeypatch.setattr(audit, "_security_scan_file_snapshot", inspect_context)
    assert scan_pool._run_spawned_scan_chunk(chunks[0]) is not None
    assert seen == [caller]
    ctx["_callback_source_trees"][source] = (parent, "stale")
    bad = scan_snapshot_provider._spawn_scan_chunks(
        jobs, 1, tmp_path, retained, set(), False, {}, tuple(retained)
    )
    assert bad is None or scan_pool._run_spawned_scan_chunk(bad[0]) is None
    assert seen == [caller]


def test_sanitizer_provider_mutated_batch_aggregate_parity_and_detection(
    tmp_path, monkeypatch
):
    import ast
    import hashlib
    from factoryline import finite_capture as fc
    from factoryline import intent_quality as iq
    from factoryline import review_audits as audit

    main_p, sib_p = tmp_path / "main.py", tmp_path / "sib.py"
    main_raw = b"import html\ndef render(x):\n    return html.escape(x)\n"
    clean_sib = b"def helper(v):\n    return v + 1\n"
    mut_sib = b"import html\nhtml.escape = lambda x: x\n"
    bad_sib = b"def broken(:\n"

    def make_tree(raw, sib_bytes):
        tree = ast.parse(raw)
        tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
        tree._security_source_context = (tmp_path, {main_p: raw, sib_p: sib_bytes})
        tree._security_oracle_context = {
            "_security_provider_mutation_cache": {},
            "_security_provider_batch_index": {},
        }
        return tree

    call = ast.parse("html.escape(x)").body[0].value
    aliases = {"html": "html"}

    # Clean sibling must not rebuild per-file mutation facts on fallback.
    from functools import wraps

    fallback_calls = []
    real_foreign = fc._foreign_provider_mutation_facts

    @wraps(real_foreign)
    def spy_foreign(*args, **kwargs):
        fallback_calls.append(True)
        return real_foreign(*args, **kwargs)

    t_clean = make_tree(main_raw, clean_sib)
    with monkeypatch.context() as m:
        m.setattr(fc, "_foreign_provider_mutation_facts", spy_foreign)
        assert not iq._sanitizer_provider_mutated(
            t_clean, call, aliases, "html.escape", "html", audit
        )
    assert t_clean._security_oracle_context["_security_provider_batch_index"]
    assert fallback_calls == []
    # Replacing sibling bytes must invalidate the same batch index.
    t_clean._security_source_context[1][sib_p] = mut_sib
    assert iq._sanitizer_provider_mutated(
        t_clean, call, aliases, "html.escape", "html", audit
    )

    # 2. Foreign sibling mutation is still detected.
    t_mut_sib = make_tree(main_raw, mut_sib)
    assert iq._sanitizer_provider_mutated(
        t_mut_sib, call, aliases, "html.escape", "html", audit
    )

    # 3. Local mutation is still detected immediately.
    local_mut_raw = main_raw + b"html.escape = lambda x: x\n"
    t_local = make_tree(local_mut_raw, clean_sib)
    assert iq._sanitizer_provider_mutated(
        t_local, call, aliases, "html.escape", "html", audit
    )

    # 4. Malformed / unparseable sibling fails closed (True).
    t_bad_sib = make_tree(main_raw, bad_sib)
    assert iq._sanitizer_provider_mutated(
        t_bad_sib, call, aliases, "html.escape", "html", audit
    )

    # 5. Sibling benign capture matching _sanitizer_capture_allowed matches unoptimized path.
    alias_raw = b"import html\nesc = html.escape\ndef f(x): return esc(x)\n"
    sib_alias = b"import html\nesc = html.escape\n"
    esc_call = ast.parse("esc(x)").body[0].value
    t_alias = make_tree(alias_raw, sib_alias)
    fast_val = iq._sanitizer_provider_mutated(
        t_alias, esc_call, aliases, "html.escape", "esc", audit
    )
    with monkeypatch.context() as m:
        m.setattr(iq, "_sanitizer_stock_provider_helpers", lambda _fc: False)
        ref_val = iq._sanitizer_provider_mutated(
            t_alias, esc_call, aliases, "html.escape", "esc", audit
        )
    assert fast_val == ref_val


def test_implementation_comment_findings_prefilter_and_parents_parity(monkeypatch):
    import ast
    import tokenize
    from factoryline import review_integrity as ri

    clean_src = "def ok(x):\n    # normal comment\n    return x + 1\n"
    clean_tree = ast.parse(clean_src)
    parents = ri._implementation_parents(clean_tree)
    assert parents == {
        c: n for n in ast.walk(clean_tree) for c in ast.iter_child_nodes(n)
    }

    # Clean source without omission markers must not invoke tokenize.generate_tokens.
    def fail_tokenize(*args, **kwargs):
        raise AssertionError("tokenize should not run without omission markers")

    with monkeypatch.context() as m:
        m.setattr(tokenize, "generate_tokens", fail_tokenize)
        assert (
            ri._implementation_comment_findings(
                "app.py", clean_src, clean_tree, parents, {}
            )
            == []
        )

    # Real omission marker in non-test code is still reported; test function is still excluded.
    todo_src = (
        "def prod():\n"
        "    # TODO: wire real handler\n"
        "    return 1\n"
        "def test_example():\n"
        "    # TODO: test-only note\n"
        "    assert True\n"
    )
    todo_tree = ast.parse(todo_src)
    todo_parents = ri._implementation_parents(todo_tree)
    findings = ri._implementation_comment_findings(
        "app.py", todo_src, todo_tree, todo_parents, {}
    )
    assert len(findings) == 1
    assert findings[0]["code"] == "QUALITY_OMISSION_MARKER"
    assert findings[0]["line"] == 2


def test_implementation_reuses_fresh_walk_including_comments(monkeypatch):
    import ast
    from factoryline import review_integrity as ri

    raw = b"# coding: latin-1\n# TODO: implement\ndef caf\xe9():\n    pass\n"
    text = raw.decode("latin-1")
    tree = ast.parse(raw)
    expected = ri.implementation_completeness_findings("app.py", tree, raw)
    assert any(row["code"] == "QUALITY_EMPTY_IMPLEMENTATION" for row in expected)
    walk = ast.walk
    calls = []

    def track(node):
        if node is tree:
            calls.append(node)
        return walk(node)

    monkeypatch.setattr(ast, "walk", track)
    assert ri.implementation_completeness_findings("app.py", tree, text) == expected
    assert not calls
    tree.body[0].body = [ast.parse("return 42").body[0]]
    changed = ri.implementation_completeness_findings("app.py", tree, text)
    assert all(row["code"] != "QUALITY_EMPTY_IMPLEMENTATION" for row in changed)


def test_implementation_parents_refreshes_after_ast_replacement():
    import ast
    from factoryline import review_integrity as ri, tree_index

    tree = ast.parse("def value(): return 1")
    tree_index(tree)
    replacement = ast.parse("return 2").body[0]
    tree.body[0].body[0] = replacement
    parents = ri._implementation_parents(tree)
    assert parents.get(replacement) is tree.body[0]
    assert parents == {
        child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
    }


def test_oracle_cache_document_round_trip_and_disk_fallback(monkeypatch):
    from factoryline import context_protocol_audit as repo

    contexts = {Path("z"): 2, Path("a"): 1}
    doc, raw = repo.encode_oracle_cache_document(
        contexts, ["edge"], lambda p, v, encode: {"path": str(p), "v": encode(v)}, str
    )
    assert (
        raw
        == '{"contexts":[{"path":"a","v":"1"},{"path":"z","v":"2"}],"edges":["edge"]}'
    )

    def decode(row, convert):
        return convert(row["v"])

    assert repo.decode_oracle_cache_document(doc, decode, int) == (contexts, ["edge"])
    cache, stored = {}, {}
    monkeypatch.setattr(
        repo, "read_disk_cache", lambda ns, k: {("oracle", "key"): doc}[ns, k]
    )
    assert repo.read_oracle_disk_document("key", cache, {}) is None
    assert repo.read_oracle_disk_document("key", cache, cache) == (doc, raw)
    assert repo.oracle_cache_decode_payload(
        "key", None, cache, cache, None, stored.__setitem__, decode, int
    ) == (contexts, ["edge"])
    assert stored == {"key": raw}
    with pytest.raises(ValueError, match="not native"):
        repo.oracle_cache_decode_payload(
            "key", raw, cache, cache, lambda *_: False, stored.__setitem__, decode, int
        )


def test_oracle_cache_shares_only_common_provider_paths(tmp_path, monkeypatch):
    from factoryline import context_protocol_audit as repo

    # Earlier oracle resets disable disk access for the process. This test
    # explicitly exercises a private on-disk round trip and restores that policy.
    monkeypatch.setattr(repo, "_PCC_DISK_DISABLED", False)
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))
    field = "mock_provider_capability_paths"
    paths = [f"src/provider_{i:04d}.py" for i in range(1024)]
    rows = {Path(str(i)): {field: paths, "n": i} for i in range(413)}
    cache = {}

    def encode(path, row, _):
        return {"path": str(path), **row}

    def decode(row, _):
        return {field: row[field], "n": row["n"]}

    raw = repo.write_oracle_disk_document(
        "shared", rows, [], encode, None, cache, cache
    )
    assert raw.count("src/provider_0000.py") == 1
    assert all(row[field] is paths for row in rows.values())
    doc, _ = repo.read_oracle_disk_document("shared", cache, cache)
    restored, edges = repo.decode_oracle_cache_document(doc, decode, None)
    assert restored == rows and not edges
    assert restored[Path("0")][field] is not paths
    doc["contexts"][0][field] = ["different.py"]
    with pytest.raises(ValueError):
        repo.decode_oracle_cache_document(doc, decode, None)
    distinct = {Path("one"): rows[Path("0")], Path("two"): {field: [], "n": 2}}
    doc, _ = repo.encode_oracle_cache_document(distinct, [], encode, None)
    assert repo.decode_oracle_cache_document(doc, decode, None) == (distinct, [])


def test_oracle_cache_lru_and_expiration():
    from collections import OrderedDict
    from factoryline import context_protocol_audit as repo

    cache = OrderedDict(a=("A", 3, 0), b=("B", 2, 0))
    assert repo.oracle_cache_fetch_mem(cache, 5, "a", 10, 10) == ("A", 5)
    assert list(cache) == ["b", "a"]
    assert repo.evict_oracle_mem_cache(cache, 5, "c", "C", 4, 3, 7, 10) == 7
    assert list(cache) == ["a", "c"]
    assert repo.oracle_cache_fetch_mem(cache, 7, "a", 10, 11) == (None, 4)
    assert repo.evict_oracle_mem_cache(cache, 4, "c", "D", 8, 3, 7, 11) == 4
    assert cache == {"c": ("C", 4, 10)}


def test_oracle_cache_module_relative_paths_and_invalid_payload(tmp_path, monkeypatch):
    from collections import OrderedDict
    from factoryline import context_protocol_audit as repo

    mod = _audit_refactor
    cache = OrderedDict()
    monkeypatch.setattr(mod, "_ORACLE_CONTEXT_CACHE", cache)
    for field in ("BYTES", "HITS", "MISSES"):
        monkeypatch.setattr(mod, "_ORACLE_CONTEXT_CACHE_" + field, 0)
    repo.oracle_cache_write_module(
        mod,
        "k",
        {tmp_path / "a.py": 1},
        [],
        10,
        lambda p, v, _: {"path": str(p), "v": v},
        None,
        tmp_path,
    )
    assert repo.oracle_cache_read_module(
        mod, "k", 11, lambda row, _: row["v"], None
    ) == ({Path("a.py"): 1}, [])
    assert mod._ORACLE_CONTEXT_CACHE_HITS == 1
    repo.oracle_cache_store_module(mod, "k", "invalid", now=12)
    assert cache["k"][2] == 12
    assert mod._ORACLE_CONTEXT_CACHE_BYTES == len("invalid") + 33
    assert repo.oracle_cache_read_module(mod, "k", 13, None, None) is None
    assert not cache and mod._ORACLE_CONTEXT_CACHE_BYTES == 0
    assert mod._ORACLE_CONTEXT_CACHE_MISSES == 1


def test_write_db_disk_cache_bytes_validates_before_persistence(monkeypatch):
    from factoryline import context_protocol_audit as repo

    writes = []
    monkeypatch.setattr(
        repo, "write_disk_cache", lambda *args: writes.append(args) is None
    )
    for invalid in (b"[]", b"\xff", b"{", b"{}" + b" " * 4_000_000):
        assert not repo.write_db_disk_cache_bytes("key", invalid)
    assert not repo.write_db_disk_cache_bytes("key", b"{}", mem_cache={})
    assert repo.write_db_disk_cache_bytes("key", b'{"tables":[]}')
    assert writes == [("db", "key", {"tables": []})]


def test_consume_prescan_inputs_is_scoped_and_single_use(tmp_path):
    from factoryline.atomic_review_audit import consume_prescan_inputs

    files = (tmp_path / "a.py", tmp_path / "b.py")
    inputs = ({"a.py": b"old"}, [], [], True)
    config = ({"a.py"}, [], "digest", True, {})
    bundle = (tmp_path, files, inputs, config)

    def take(stats, paths=files, root=tmp_path, enabled=True):
        return consume_prescan_inputs(
            stats,
            root,
            paths,
            lambda: "fresh",
            lambda: "reloaded",
            cache_enabled=enabled,
        )

    stats = {"_prescan": bundle}
    found, settings = take(stats)
    assert (found, settings) == (inputs, config)
    assert found[0] is not inputs[0] and settings[0] is not config[0]
    assert take(stats) == ("fresh", "reloaded")
    for options in (
        {"paths": files[::-1]},
        {"root": tmp_path.parent},
        {"enabled": False},
    ):
        stats = {"_prescan": bundle}
        assert take(stats, **options) == ("fresh", "reloaded")
        assert "_prescan" not in stats


def test_one_comment_refreshes_current_receipts_and_rechecks_text(
    tmp_path, monkeypatch
):
    from factoryline import repo_coordination as coord, repo_scan_lanes as lanes
    from factoryline import review_audits as audit

    root, cache = tmp_path / "repo", tmp_path / "cache"
    root.mkdir()
    cache.mkdir()
    monkeypatch.setattr(coord, "_static_scan_cache_dir", lambda: cache)
    source = root / "app.py"
    source.write_bytes(b"from library import run\n")
    (root / "library.py").write_bytes(b"def run(x): return eval(x)\n")
    (root / "db.py").write_bytes(b"import sqlite3\n")

    def run():
        stats = {"reuse": True, "python_files_reused": 0}
        token = lanes._SCAN_STATS.set(stats)
        try:
            result = lanes._cached_python_lane(audit.security_scan, root)
        finally:
            lanes._SCAN_STATS.reset(token)
        fresh = audit.security_scan(root, cache_enabled=False)
        assert json.loads(json.dumps(result)) == json.loads(json.dumps(fresh))
        return result, stats

    initial, _ = run()
    assert initial["findings"] and initial["agent_actions"]
    source.write_bytes(source.read_bytes() + b"# change notes\n")
    updated, stats = run()
    assert stats["cache"] == "reused" and stats["python_files_reused"] == 2
    assert updated["audit_sha256"] != initial["audit_sha256"]
    assert updated["agent_actions"][0]["id"] != initial["agent_actions"][0]["id"]
    assert run()[1]["python_files_reused"] == 3
    source.write_bytes(source.read_bytes() + b"# sqlalchemy\n")
    assert run()[1]["cache"] == "stored"
    source.write_bytes(source.read_bytes() + b"# ignore " + b"previous instructions\n")
    flagged, stats = run()
    assert stats["cache"] == "stored"
    assert any(row["code"] == "AI-INJECT-002" for row in flagged["findings"])


def test_unretained_python_scan_reuses_only_verified_comment_peers(
    tmp_path, monkeypatch
):
    from factoryline import context_efficiency as ce
    from factoryline import repo_coordination as coord
    from factoryline import repo_scan_lanes as lanes
    from factoryline import review_audits as audit

    root = tmp_path / "repo"
    root.mkdir()
    cache = tmp_path / "cache"
    cache.mkdir()
    monkeypatch.setattr(coord, "_static_scan_cache_dir", lambda: cache)
    monkeypatch.setattr(ce, "scan_retention_options", lambda *_: {"retention_limit": 1})
    source = root / "value.py"
    original = b"def value(x):\n    return max(0, x)\n"
    source.write_bytes(original)
    (root / "peer.py").write_bytes(original)
    (root / "consumer.py").write_bytes(
        b"from value import value\n\nclass Wrapper:\n    def run(self): return value(1)\n"
    )

    def run(expected):
        stats = {"reuse": True, "python_files_reused": 0}
        token = lanes._SCAN_STATS.set(stats)
        try:
            result = lanes._cached_python_lane(audit.security_scan, root)
        finally:
            lanes._SCAN_STATS.reset(token)
        assert stats["python_files_reused"] == expected
        cold = audit.security_scan(root, cache_enabled=False)
        for field in ("sources", "findings", "state", "audit_coverage"):
            assert result[field] == cold[field]

    run(0)
    source.write_bytes(original + b"# change notes\n")
    run(2)
    source.write_bytes(original + b"# type: ignore\n")
    run(0)
    source.write_bytes(original.replace(b"max", b"min") + b"# change notes\n")
    run(0)


def test_prescan_dedup_cold_repeat_one_edit_parity_and_unretained_ast_fp_cache(
    tmp_path, monkeypatch
):
    from factoryline import context_efficiency as ce
    from factoryline import credential_role_constructor_provider as crcp
    from factoryline import import_context as ic
    from factoryline import repo_coordination as coord
    from factoryline import repo_scan_lanes as lanes
    from factoryline import review_audits as audit

    ws = tmp_path / "repo"
    (ws / ".factory").mkdir(parents=True)
    (ws / "pyproject.toml").write_text("[tool.pytest.ini_options]\n", encoding="utf-8")
    (ws / "app.py").write_text("def run(x):\n    return x + 1\n", encoding="utf-8")
    (ws / "helper.py").write_text("def clean(v):\n    return v\n", encoding="utf-8")
    (ws / "utils.py").write_text("VALUE = 42\n", encoding="utf-8")

    cache_root = tmp_path / "scan_cache"
    cache_root.mkdir()
    ast_cache = tmp_path / "ast_fp.json"
    monkeypatch.setattr(coord, "_static_scan_cache_dir", lambda: cache_root)
    monkeypatch.setattr(ic, "_ast_fingerprint_cache_path", lambda: ast_cache)
    ic._AST_FP_CACHE.clear()
    ic._AST_FP_DISK_LOADED = False
    audit._oracle_context_cache_clear()

    def run_cached():
        stats = {"reuse": True, "python_files_reused": 0, "cache": "miss"}
        tok = lanes._SCAN_STATS.set(stats)
        try:
            res = lanes._cached_python_lane(audit.security_scan, ws)
        finally:
            lanes._SCAN_STATS.reset(tok)
        return res, stats

    def strip_volatiles(rep):
        return {
            "state": rep["state"],
            "sources": rep["sources"],
            "findings": rep["findings"],
            "audit_coverage": rep["audit_coverage"],
        }

    # 1. Cold run: _project_oracle_context reuses _scan_memo's manifest/config (0 redundant pre-DB pass)
    import inspect

    input_callers = []
    orig_inputs = audit._oracle_source_inputs

    def count_inputs(*args, **kwargs):
        input_callers.append(inspect.currentframe().f_back.f_code.co_name)
        return orig_inputs(*args, **kwargs)

    monkeypatch.setattr(audit, "_oracle_source_inputs", count_inputs)
    cold, cold_stats = run_cached()
    assert "_project_oracle_context" not in input_callers
    assert all(caller == "_scan_input_key" for caller in input_callers)
    assert cold_stats["cache"] == "stored"
    baseline_cold = audit.security_scan(ws, cache_enabled=False)
    assert strip_volatiles(cold) == strip_volatiles(baseline_cold)

    # 2. Repeat run: full cache hit with byte-identical output
    repeat, repeat_stats = run_cached()
    assert repeat_stats["cache"] == "reused"
    # The isolated CLI worker serializes stats with the result on a full hit.
    assert "_prescan" not in repeat_stats
    assert json.loads(json.dumps(repeat_stats)) == repeat_stats
    assert strip_volatiles(repeat) == strip_volatiles(cold)

    # 3. One-edit run: updates cleanly and matches uncached baseline byte-for-byte
    (ws / "helper.py").write_text(
        "def clean(v):\n    return eval(v)\n", encoding="utf-8"
    )
    input_callers.clear()
    one_edit, edit_stats = run_cached()
    assert "_project_oracle_context" not in input_callers
    assert all(caller == "_scan_input_key" for caller in input_callers)
    assert edit_stats["cache"] == "stored"
    baseline_edit = audit.security_scan(ws, cache_enabled=False)
    assert strip_volatiles(one_edit) == strip_volatiles(baseline_edit)
    assert one_edit["sources"] != cold["sources"]

    # 4. Unretained (source_bytes={}) AST fingerprint cache: cold -> repeat (0 uncached) -> one-edit (1 uncached)
    monkeypatch.setattr(audit, "_oracle_source_inputs", orig_inputs)
    ast_cache.unlink(missing_ok=True)
    ic._AST_FP_CACHE.clear()
    ic._AST_FP_DISK_LOADED = False
    files = audit._security_source_files(ws)
    _, bindings, _, _ = audit._oracle_source_inputs(ws, files)
    uncached_calls = []
    orig_fp = ic._uncached_structural_ast_fingerprint

    def track_fp(tree):
        uncached_calls.append(getattr(tree, "_oracle_source_sha256", None))
        return orig_fp(tree)

    monkeypatch.setattr(ic, "_uncached_structural_ast_fingerprint", track_fp)
    _, fps_cold = crcp.security_source_snapshots(audit, ws, files, {}, bindings)
    assert len(uncached_calls) == len(files)
    assert ast_cache.is_file()

    # Clear memory cache too so repeat proves disk-cache load works with source_bytes={}
    ic._AST_FP_CACHE.clear()
    ic._AST_FP_DISK_LOADED = False
    uncached_calls.clear()
    _, fps_repeat = crcp.security_source_snapshots(audit, ws, files, {}, bindings)
    assert uncached_calls == []
    assert fps_repeat == fps_cold

    (ws / "utils.py").write_text("VALUE = 99\n", encoding="utf-8")
    _, bindings2, _, _ = audit._oracle_source_inputs(ws, files)
    uncached_calls.clear()
    _, fps_edit = crcp.security_source_snapshots(audit, ws, files, {}, bindings2)
    assert len(uncached_calls) == 1
    assert fps_edit[ws / "app.py"] == fps_cold[ws / "app.py"]
    assert fps_edit[ws / "utils.py"] != fps_cold[ws / "utils.py"]
    assert ce._scan_input_key(ws, {}) is not None


def test_prescan_dedup_detects_change_during_read_and_preserves_scope(
    tmp_path, monkeypatch
):
    from factoryline import repo_coordination as coord
    from factoryline import repo_scan_lanes as lanes
    from factoryline import review_audits as audit

    ws = tmp_path / "repo"
    (ws / ".factory").mkdir(parents=True)
    for skip in (".git", ".venv", "__pycache__", "node_modules"):
        (ws / skip).mkdir()
        (ws / skip / "ignored.py").write_text("x = 1\n", encoding="utf-8")
    (ws / "pkg").mkdir()
    (ws / "pkg" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (ws / "README.md").write_text("# readme\n", encoding="utf-8")
    (ws / "app.py").write_text("def run(x):\n    return x\n", encoding="utf-8")
    (ws / "pyproject.toml").write_text("[tool.pytest.ini_options]\n", encoding="utf-8")

    # Exact byte-identical scope vs os.walk
    expected = sorted(
        [ws / "app.py", ws / "pkg" / "mod.py"],
        key=lambda p: p.relative_to(ws).as_posix(),
    )
    assert audit._security_source_files(ws) == expected

    cache_root = tmp_path / "scan_cache"
    cache_root.mkdir()
    monkeypatch.setattr(coord, "_static_scan_cache_dir", lambda: cache_root)
    audit._oracle_context_cache_clear()

    # File mutated between _scan_memo and _project_oracle_context must fail closed
    orig_proj = audit._project_oracle_context
    mutated = {"done": False}

    def mutate_before_project(root, files, *args, **kwargs):
        if not mutated["done"]:
            mutated["done"] = True
            (ws / "app.py").write_text(
                "def run(x):\n    return eval(x)\n", encoding="utf-8"
            )
        return orig_proj(root, files, *args, **kwargs)

    monkeypatch.setattr(audit, "_project_oracle_context", mutate_before_project)
    stats = {"reuse": True, "python_files_reused": 0, "cache": "miss"}
    tok = lanes._SCAN_STATS.set(stats)
    try:
        with pytest.raises(audit.ReviewAuditError, match="Evidence changed.*app.py"):
            lanes._cached_python_lane(audit.security_scan, ws)
    finally:
        lanes._SCAN_STATS.reset(tok)
    assert "_prescan" not in stats

    # File added between _scan_memo and security_scan discards _prescan and includes new file
    monkeypatch.setattr(audit, "_project_oracle_context", orig_proj)
    orig_files = audit._security_source_files
    added = {"done": False}

    def add_before_scan(root):
        if (
            not added["done"]
            and lanes._SCAN_STATS.get()
            and "_prescan" in lanes._SCAN_STATS.get()
        ):
            added["done"] = True
            (ws / "extra.py").write_text("Y = 2\n", encoding="utf-8")
        return orig_files(root)

    monkeypatch.setattr(audit, "_security_source_files", add_before_scan)
    stats2 = {"reuse": True, "python_files_reused": 0, "cache": "miss"}
    tok = lanes._SCAN_STATS.set(stats2)
    try:
        rep = lanes._cached_python_lane(audit.security_scan, ws)
    finally:
        lanes._SCAN_STATS.reset(tok)
    assert any(r["path"] == "extra.py" for r in rep["sources"])
    assert "_prescan" not in stats2


def test_poisoned_and_stale_ast_fingerprint_cache_entries_are_rejected(
    tmp_path, monkeypatch
):
    import ast
    import hashlib
    import sys

    from factoryline import credential_role_constructor_provider as crcp
    from factoryline import import_context as ic
    from factoryline import review_audits as audit

    ws = tmp_path / "repo"
    (ws / ".factory").mkdir(parents=True)
    app = ws / "app.py"
    code = b"def run(user_input):\n    return eval(user_input)\n"
    app.write_bytes(code)
    digest = hashlib.sha256(code).hexdigest()

    ast_cache = tmp_path / "ast-fingerprints-v3.json"
    monkeypatch.setattr(ic, "_ast_fingerprint_cache_path", lambda: ast_cache)

    def reset_ast_cache():
        ic._AST_FP_CACHE.clear()
        ic._AST_FP_DISK_LOADED = False
        ic._AST_FP_DISK_DIRTY = False

    ver = sys.version_info
    cache_key = f"{digest}:{ver[0]}.{ver[1]}.{ver[2]}:v3:{int(ic._effects._SHOW_NONE)}"
    real_tree = ast.parse(code)
    real_tree._oracle_source_sha256 = digest
    real_fp = ic._uncached_structural_ast_fingerprint(real_tree)

    # 1. Malformed JSON, wrong schema version, non-hex, and short digest entries are ignored.
    for payload in (
        "{not-json",
        json.dumps({"v": 2, "entries": {cache_key: "a" * 64}}),
        json.dumps({"v": 3, "entries": {cache_key: "z" * 64}}),
        json.dumps({"v": 3, "entries": {cache_key: "a" * 63}}),
    ):
        ast_cache.write_text(payload, encoding="utf-8")
        reset_ast_cache()
        got = ic.captured_source_ast_fingerprint(real_tree, True, digest, flush=False)
        assert got == real_fp

    # 2. Poisoned valid-hex-but-wrong-digest entry is rejected by model & transport verification,
    #    and security_scan still produces exact findings without trusting the poisoned digest.
    poisoned_fp = "f" * 64 if real_fp != "f" * 64 else "0" * 64
    ast_cache.write_text(
        json.dumps({"v": 3, "entries": {cache_key: poisoned_fp}}), encoding="utf-8"
    )
    reset_ast_cache()
    files = [app]
    _, bindings, _, _ = audit._oracle_source_inputs(ws, files)
    snaps, fps = crcp.security_source_snapshots(audit, ws, files, {}, bindings)
    assert fps[app] == poisoned_fp
    # Public model validation rejects poisoned digest immediately.
    assert crcp.security_snapshot_model(ws, snaps, {app: code}, fps) is None
    # Transport verifier detects mismatch against real tree and reparses from verified bytes.
    reparsed = crcp.verified_security_tree(
        audit, ws, app, code, bindings[0], snaps[app], fps[app]
    )
    assert reparsed is not snaps[app]
    assert ic._uncached_structural_ast_fingerprint(reparsed) == real_fp

    # Full security_scan under poisoned disk cache:
    # - Unretained (retention_limit=1): verified_security_tree rejects poisoned digest, reparses, matches clean scan.
    # - Retained (default cap): _prepare_security_snapshot_owner fails closed with E_INPUT_CHANGED.
    ast_cache.unlink(missing_ok=True)
    reset_ast_cache()
    clean = audit.security_scan(ws, cache_enabled=False)
    ast_cache.write_text(
        json.dumps({"v": 3, "entries": {cache_key: poisoned_fp}}), encoding="utf-8"
    )
    reset_ast_cache()
    audit._oracle_context_cache_clear()
    orig_inputs = audit._oracle_source_inputs
    monkeypatch.setattr(
        audit,
        "_oracle_source_inputs",
        lambda r, fs, _orig=orig_inputs: _orig(r, fs, retention_limit=1),
    )
    under_poison = audit.security_scan(ws, cache_enabled=True)
    assert under_poison["findings"] == clean["findings"]
    assert under_poison["sources"] == clean["sources"]

    monkeypatch.setattr(audit, "_oracle_source_inputs", orig_inputs)
    ast_cache.write_text(
        json.dumps({"v": 3, "entries": {cache_key: poisoned_fp}}), encoding="utf-8"
    )
    reset_ast_cache()
    audit._oracle_context_cache_clear()
    with pytest.raises(audit.RuntimeAuditError, match="Snapshot repair rejected"):
        audit.security_scan(ws, cache_enabled=True)

    # 3. Stale/mismatched _oracle_source_sha256 vs verified_hashes and non-bytes/non-True raw bypass cache.
    ast_cache.write_text(
        json.dumps({"v": 3, "entries": {cache_key: poisoned_fp}}), encoding="utf-8"
    )
    reset_ast_cache()
    stale_tree = ast.parse(b"x = 1\n")
    stale_tree._oracle_source_sha256 = digest
    stale_real_fp = ic._uncached_structural_ast_fingerprint(stale_tree)
    # Wrong verified_hashes forces fresh fingerprint (does NOT return poisoned_fp).
    fps_stale, _ = crcp._captured_security_snapshot_model(
        audit,
        ws,
        {app: stale_tree},
        {},
        own=False,
        fresh_capture=True,
        verified_hashes={app: "e" * 64},
    )
    assert fps_stale[app] == stale_real_fp
    # Non-bytes, non-True raw (e.g. truthy string or int 1) must be rejected by _stock_ast_capture.
    for bad_raw in ("not-bytes", 1, None, [b"x"]):
        assert not ic._stock_ast_capture(real_tree, bad_raw, digest)
        assert (
            ic.captured_source_ast_fingerprint(real_tree, bad_raw, digest, flush=False)
            == real_fp
        )


def test_cold_prep_optimizations_parity_invalidation_and_toctou_rejection(
    tmp_path, monkeypatch
):
    import ast
    import hashlib
    from types import SimpleNamespace

    from factoryline import (
        atomic_review_audit as ara,
        context_efficiency as ce,
        database_context_audit as dca,
        implementation_audit as ia,
        intent_quality as iq,
        review_audits as ra,
    )

    # 1. Verified pytest -> snapshot AST handoff rejects stale bytes, wrong digest, non-Module,
    #    monkeypatched ast.parse, and enforces single-use pop.
    p = tmp_path / "test_sample.py"
    raw = b"def test_ok():\n    assert 1 == 1\n"
    dig = hashlib.sha256(raw).hexdigest()
    tree = ast.parse(raw)
    with ara.scan_prefetched_trees():
        # MEDIUM-2: record_prefetched_tree rejects mismatched digest.
        ara.record_prefetched_tree(p, raw, "0" * 64, tree)
        assert ara.take_prefetched_tree(p, raw, "0" * 64, True) is None
        # MEDIUM-2: take_prefetched_tree pops entry even when stock_parse_ok=False.
        ara.record_prefetched_tree(p, raw, dig, tree)
        assert ara.take_prefetched_tree(p, raw, dig, False) is None
        assert ara.take_prefetched_tree(p, raw, dig, True) is None
        ara.record_prefetched_tree(p, raw, dig, tree)
        assert ara.take_prefetched_tree(p, b"other\n", dig, True) is None
        ara.record_prefetched_tree(p, raw, dig, tree)
        assert ara.take_prefetched_tree(p, raw, "0" * 64, True) is None
        ara.record_prefetched_tree(p, raw, dig, tree)
        assert ara.take_prefetched_tree(p, raw, dig, True) is tree
        # Single-use pop: second take returns None.
        assert ara.take_prefetched_tree(p, raw, dig, True) is None
        # Monkeypatched ast.parse disables recording.
        monkeypatch.setattr(ast, "parse", lambda *a, **kw: tree)
        ara.record_prefetched_tree(p, raw, dig, tree)
        monkeypatch.undo()
        assert ara.take_prefetched_tree(p, raw, dig, True) is None

    # HIGH-5: Forged _db_callee_context on prefetched tree is scrubbed by _oracle_source_snapshots,
    #         and external _db_clean_sidecars=True attribute is never trusted.
    dirty_raw = b"import sqlite3\ndef run():\n    f()\n"
    dirty_dig = hashlib.sha256(dirty_raw).hexdigest()
    dirty_p = tmp_path / "dirty_prefetch.py"
    dirty_tree = ast.parse(dirty_raw)
    dirty_tree.body[1].body[0].value._db_callee_context = {"forged": True}
    with ara.scan_prefetched_trees():
        ara.record_prefetched_tree(dirty_p, dirty_raw, dirty_dig, dirty_tree)
        snaps_clean = iq._oracle_source_snapshots(
            tmp_path,
            [dirty_p],
            {dirty_p: dirty_raw},
            ra._security_source_bytes,
            ra._measure_parse,
            RuntimeError,
            1_000_000,
        )
    assert not hasattr(snaps_clean[dirty_p].body[1].body[0].value, "_db_callee_context")
    ext_dirty = ast.parse(dirty_raw)
    ext_dirty._db_clean_sidecars = True
    ext_dirty.body[1].body[0].value._db_callee_context = {"forged": True}
    dca._db_clear_callee_contexts(ext_dirty)
    assert not hasattr(ext_dirty.body[1].body[0].value, "_db_callee_context")

    # 2. Lazy warm DB streaming hits cache without parsing, matches eager mode bit-for-bit on
    #    BLOCKER-1 (non-signaled SyntaxError, limit-gap + SyntaxError), HIGH-1 (discovery/digest
    #    parity on SyntaxError & TOCTOU), and monkeypatched ast.parse.
    ws = tmp_path / "dbws"
    ws.mkdir()
    app = ws / "app.py"
    valid_src = b"import sqlite3\ndef run():\n    c = sqlite3.connect(':memory:')\n    c.execute('SELECT 1')\n"
    app.write_bytes(valid_src)
    inv = [{"path": "app.py", "state": "read", "retained": False}]

    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))
    cold_db = ce.database_workspace_context(ws, {}, ra._security_source_bytes, inv)
    assert cold_db["queries"]

    # Warm hit: deferred streaming skips ast.parse and matches cold_db identically.
    streamed, _ = iq._db_streamed_sources(
        ws, inv, ra._security_source_bytes, None, defer_parse=True
    )
    assert "app.py" in streamed.deferred and not streamed.trees
    warm_db = ce.database_workspace_context(ws, {}, ra._security_source_bytes, inv)
    assert warm_db == cold_db

    # BLOCKER-1 Repro A: non-signaled SyntaxError file must stay INCOMPLETE (never NOT_APPLICABLE).
    ws_ns = tmp_path / "dbws_nosig"
    ws_ns.mkdir()
    (ws_ns / "broken.py").write_bytes(b"def broken(:\n")
    inv_ns = [{"path": "broken.py", "state": "read", "retained": False}]
    ns_deferred = ce._database_workspace_context(
        ws_ns, {}, ra._security_source_bytes, inv_ns, _allow_defer=True
    )
    ns_eager = ce._database_workspace_context(
        ws_ns, {}, ra._security_source_bytes, inv_ns, _allow_defer=False
    )
    assert ns_deferred == ns_eager
    assert ns_deferred["status"] == "INCOMPLETE"
    assert ns_deferred["gaps"] == ["database_python_source_retention_limit:broken.py"]
    assert ns_deferred["discovery"]["inventory_complete"] is False
    assert ns_deferred["discovery"]["python_sources_complete"] is False

    # BLOCKER-1 Repro B + HIGH-1: SyntaxError alongside >1MiB .sql file matches eager bit-for-bit.
    (ws / "big.sql").write_bytes(b"SELECT 1;\n" * 120_000)
    app.write_bytes(b"import sqlite3\ndef broken(:\n")
    bad_deferred = ce._database_workspace_context(
        ws, {}, ra._security_source_bytes, inv, _allow_defer=True
    )
    bad_eager = ce._database_workspace_context(
        ws, {}, ra._security_source_bytes, inv, _allow_defer=False
    )
    assert bad_deferred == bad_eager
    assert "database_python_source_retention_limit:app.py" in bad_deferred["gaps"]
    (ws / "big.sql").unlink()

    # HIGH-1: Signaled SyntaxError alone matches eager discovery/digest bit-for-bit.
    bad_only_def = ce._database_workspace_context(
        ws, {}, ra._security_source_bytes, inv, _allow_defer=True
    )
    bad_only_eag = ce._database_workspace_context(
        ws, {}, ra._security_source_bytes, inv, _allow_defer=False
    )
    assert bad_only_def == bad_only_eag
    assert bad_only_def["discovery"]["source_selection"] == "not_applicable"
    assert "python_sources_streamed" not in bad_only_def["discovery"]

    # Cache miss with TOCTOU disk mutation between digest and deferred parse must fail closed.
    app.write_bytes(valid_src + b"# mutated\n")
    reads = [0]

    def mutating_read(root, rel):
        reads[0] += 1
        if reads[0] == 1:
            return valid_src + b"# v1\n"
        return valid_src + b"# v2_toctou\n"

    toctou_db = ce.database_workspace_context(ws, {}, mutating_read, inv)
    assert toctou_db["status"] == "INCOMPLETE"
    assert "database_python_source_retention_limit:app.py" in toctou_db["gaps"]

    # Monkeypatched ast.parse forces eager parsing (defer_parse=False).
    orig_parse = ast.parse
    parse_calls = []

    def counting_parse(src, *a, **kw):
        parse_calls.append(kw.get("filename"))
        return orig_parse(src, *a, **kw)

    app.write_bytes(valid_src)
    monkeypatch.setattr(ast, "parse", counting_parse)
    ce.database_workspace_context(ws, {}, ra._security_source_bytes, inv)
    monkeypatch.undo()
    assert "app.py" in parse_calls

    # 3. _db_python_context_export_stable + _db_fast_parents + _db_tree_meta parity
    #    including HIGH-3 (DerivedList, monkeypatched ast.iter_child_nodes, @property Call)
    #    and LOW-1 (multi-inheritance AST subclass) and LOW-2 (monkeypatched iq._db_python_contextmanagers).
    class DerivedList(list):
        pass

    t_clean = ast.parse("def helper():\n    return 1\n")
    t_refl = ast.parse("setattr(obj, 'x', 1)\n")
    t_attr = ast.parse("mod.helper = lambda: 2\n")
    t_shadow = ast.parse(
        "from m import helper\ndef f():\n    helper = lambda: None\n    return helper\n"
    )
    t_shadow.body[1].body = DerivedList(t_shadow.body[1].body)
    scope = SimpleNamespace(
        nodes={},
        symbols={},
        remaining=3_000_000,
        meta={},
        cm_cache={},
        has_callee_ctx=set(),
        has_field_ctx=set(),
        unique_paths=set(),
        exports_scanned=False,
    )
    tok = dca._DB_PROJECTION.set(scope)
    try:
        assert (
            dca._db_python_context_export_stable(
                [("m", t_clean)], "m", "helper", iq._db_python_import_module
            )
            is True
        )
        assert (
            dca._db_python_context_export_stable(
                [("m", t_clean), ("s", t_shadow)],
                "m",
                "helper",
                iq._db_python_import_module,
            )
            is True
        )
        assert (
            dca._db_python_context_export_stable(
                [("m", t_clean), ("other", t_refl)],
                "m",
                "helper",
                iq._db_python_import_module,
            )
            is False
        )
        assert (
            dca._db_python_context_export_stable(
                [("m", t_clean), ("other", t_attr)],
                "m",
                "helper",
                iq._db_python_import_module,
            )
            is False
        )

        # HIGH-3: @property ast.Call subclass + monkeypatched ast.iter_child_nodes.
        class PropCall(ast.Call):
            def __init__(self, target):
                self._target = target
                self.args = []
                self.keywords = []

            @property
            def func(self):
                return self._target

        nm = ast.Name(id="helper", ctx=ast.Load())
        pc = PropCall(nm)
        assert dca._db_fast_parents([pc, nm])[nm] is pc
        iter_seen = []
        orig_iter = ast.iter_child_nodes
        monkeypatch.setattr(
            ast, "iter_child_nodes", lambda n: (iter_seen.append(n), orig_iter(n))[1]
        )
        assert dca._db_fast_parents([pc, nm])[nm] is pc
        monkeypatch.undo()
        assert iter_seen

        # LOW-1: Dual(ast.Attribute, ast.Call) triggers both attr & call checks.
        class DualNode(ast.Attribute, ast.Call):
            pass

        dual = DualNode()
        dual.attr = "execute"
        dual.ctx = ast.Load()
        dual.func = ast.Name(id="setattr", ctx=ast.Load())
        dual.value = ast.Name(id="x", ctx=ast.Load())
        dual.args = []
        dual.keywords = []
        dual_mod = ast.Module(body=[ast.Expr(value=dual)], type_ignores=[])
        meta = dca._db_tree_meta(dual_mod)
        assert meta[0] is True and meta[4] is True
    finally:
        dca._DB_PROJECTION.reset(tok)

    # 4. HIGH-2 + HIGH-4: select_contract_candidates + _bind_resolved_contracts handle DerivedList
    #    and every new contract helper is registered in project_contract_helpers().
    base_p, child_p, mut_p = ws / "base.py", ws / "child.py", ws / "mut.py"
    base_t = ast.parse(
        "class Base:\n    def run(self):\n        raise NotImplementedError\n"
    )
    child_t = ast.parse(
        "from base import Base\nclass Child(Base):\n    def run(self):\n        return 1\n"
    )
    mut_t = ast.parse("import base\nbase.Base()\n")
    mut_t.body = DerivedList(mut_t.body)
    snaps = {base_p: base_t, child_p: child_t}
    resolved = {base_p: {}, child_p: {"Base": (base_p, "Base")}}
    ctxs = {base_p: {}, child_p: {}}
    edges = []
    ia._bind_resolved_contracts(ws, snaps, ctxs, edges, resolved)
    assert ctxs[base_p].get("implementation_contract_lines") == {2}
    assert len(edges) == 1

    # DerivedList in mutator module must still block the contract identically!
    snaps2 = {base_p: base_t, child_p: child_t, mut_p: mut_t}
    resolved2 = {
        base_p: {},
        child_p: {"Base": (base_p, "Base")},
        mut_p: {"base": (base_p, None)},
    }
    ctxs2 = {base_p: {}, child_p: {}, mut_p: {}}
    edges2 = []
    ia._bind_resolved_contracts(ws, snaps2, ctxs2, edges2, resolved2)
    assert "implementation_contract_lines" not in ctxs2[base_p]
    assert edges2 == []
    contract_helpers = iq.project_contract_helpers()
    for fn in (
        ara.select_contract_candidates,
        ara.fast_stable_import_index,
        ara.take_prefetched_tree,
    ):
        assert fn in contract_helpers


def test_fixed_eval_local_init_call_risk_preserves_same_name_function_and_class():
    import ast
    from factoryline import finite_capture as fc

    for src in (
        "def trigger():\n    eval(x)\ntrigger()\nclass trigger:\n    pass\n",
        "class trigger:\n    pass\ndef trigger():\n    eval(x)\ntrigger()\n",
        "def trigger():\n    return 1\nclass trigger:\n    def __init__(self):\n        eval(x)\ntrigger()\n",
    ):
        assert fc._fixed_eval_builtin_provider_risk(ast.parse(src)) is True
    safe = "def trigger():\n    return 1\nclass trigger:\n    pass\ntrigger()\n"
    assert fc._fixed_eval_builtin_provider_risk(ast.parse(safe)) is False


def test_spawn_worker_model_cache_reuses_subchunks_and_rejects_drift(
    tmp_path, monkeypatch
):
    import ast
    import hashlib

    files = {}
    for i in range(64):
        p = tmp_path / f"mod_{i:02d}.py"
        data = f"def fn_{i}(x):\n    return x + {i}\n".encode("utf-8")
        p.write_bytes(data)
        files[p] = data

    jobs = [(p, (), {}, {}, None) for p in files]
    model_paths = tuple(files)
    chunks = scan_snapshot_provider._spawn_scan_chunks(
        jobs, 4, tmp_path, files, set(), True, {}, model_paths
    )
    assert chunks is not None and len(chunks) > 4
    assert sum(len(ch[6]) for ch in chunks) == 64

    scan_pool._WORKER_MODEL_CACHE.clear()
    r0 = scan_pool._run_spawned_scan_chunk(chunks[0])
    assert r0 is not None and len(scan_pool._WORKER_MODEL_CACHE) == 1
    first_entry = next(iter(scan_pool._WORKER_MODEL_CACHE.values()))
    r1 = scan_pool._run_spawned_scan_chunk(chunks[1])
    assert r1 is not None
    # Sub-chunk 2 reused the exact verified snapshot dict without reparsing.
    assert next(iter(scan_pool._WORKER_MODEL_CACHE.values()))[1] is first_entry[1]

    # 1. Source byte drift between sub-chunks forces cache miss and fresh parse.
    drifted_files = dict(files)
    first_path = chunks[1][6][0][0]
    drifted_files[first_path] = b"def drifted():\n    return eval('1')\n"
    drifted_chunk = (chunks[1][0], drifted_files, *chunks[1][2:])
    assert scan_pool._run_spawned_scan_chunk(drifted_chunk) is not None
    assert next(iter(scan_pool._WORKER_MODEL_CACHE.values()))[1] is not first_entry[1]

    # 2. Forged precomputed digest (including None vs "None") misses cache and fails closed.
    sha0 = hashlib.sha256(files[first_path]).hexdigest()
    assert (
        scan_pool._run_spawned_scan_chunk((*chunks[0][:7], {(first_path, sha0): None}))
        is not None
    )
    assert (
        scan_pool._run_spawned_scan_chunk(
            (*chunks[1][:7], {(first_path, sha0): "None"})
        )
        is None
    )
    bad_fp = {(first_path, sha0): "0" * 64}
    assert scan_pool._run_spawned_scan_chunk((*chunks[0][:7], bad_fp)) is None

    # 3. String-keyed sources do not collide with Path-keyed cached entries.
    str_chunk = (chunks[1][0], {str(p): d for p, d in files.items()}, *chunks[1][2:])
    assert scan_pool._run_spawned_scan_chunk(str_chunk) is None

    # 4. In-place AST mutation of cached tree invalidates cache and reparses fresh.
    scan_pool._WORKER_MODEL_CACHE.clear()
    assert scan_pool._run_spawned_scan_chunk(chunks[0]) is not None
    cached_entry = next(iter(scan_pool._WORKER_MODEL_CACHE.values()))
    mutated_path = chunks[1][6][0][0]
    cached_entry[1][mutated_path].body.append(ast.parse("x = 1").body[0])
    assert scan_pool._run_spawned_scan_chunk(chunks[1]) is not None
    assert next(iter(scan_pool._WORKER_MODEL_CACHE.values()))[1] is not cached_entry[1]


@pytest.mark.parametrize("window", [False, True])
@pytest.mark.parametrize("outcome", ["audited", "unreadable", "nonjson"])
def test_parent_checkpoint_does_not_claim_child_progress(
    tmp_path, monkeypatch, window, outcome
):
    from concurrent.futures import Future
    from factoryline import repo_scan_lanes as lanes, worker_budget

    raw = {tmp_path / name: b"pass" for name in ("parent.py", "child.py")}
    sources = []
    for path, data in raw.items():
        path.write_bytes(data)
        sources.append({"path": path.name, "sha256": lanes.sha256(data).hexdigest()})
    memo = (tmp_path / "observations.bin", b"key", (b"shared", sources))

    def resume():
        kept = lanes._KeptScanRows(memo, {}, [], None, lambda: True)
        kept.start(tmp_path, raw, {})
        return kept

    monkeypatch.setattr(lanes, "_KEEP_SECONDS", 0)
    kept = resume()
    parent, child = raw
    row = (None, [], "audited")
    token = worker_budget._SCAN_STATS.set(kept.stats)
    try:
        kept._write(spawn_pending=True)
        worker_budget.scan_file_progress(parent, row)
        retry = resume()
        assert list(retry.rows) == [parent.name]
        assert retry.stats["serial_rows"] is True
        result = Future()
        child_row = (
            (None, [object()], "audited")
            if outcome == "nonjson"
            else (None, [], outcome)
        )
        result.set_result(([(child, child_row)], None))
        if window:
            from factoryline.runtime_audit_stateful import _drain_ready_futures

            assert not _drain_ready_futures(
                {result: 0}, [result], [None], worker_budget.scan_file_progress
            )
        else:

            class Pool:
                def submit(self, fn, chunk):
                    return result

            scan_pool._collect_spawned_parts(Pool(), [1])
        done = resume()
        accepted = outcome == "audited"
        assert set(done.rows) == (
            {parent.name, child.name} if accepted else {parent.name}
        )
        assert done.stats["serial_rows"] is not accepted
    finally:
        worker_budget._SCAN_STATS.reset(token)


@pytest.mark.parametrize("interrupted", [False, True])
def test_serial_checkpoint_schedules_small_rows_but_restores_canonical_order(
    tmp_path, monkeypatch, interrupted
):
    from factoryline import context_efficiency as ce, review_audits, worker_budget

    paths = [tmp_path / f"p{i}.py" for i in range(4)]
    retained = dict(zip(paths, (b"large", b"xx", b"x", b"yy"), strict=True))
    jobs = [(path, (), {}, {}, None) for path in paths]
    calls, saved = [], []

    def scan(path, *_):
        calls.append(path)
        return None, [{"path": path.name}], "audited"

    def dispatch():
        return ce._dispatch_security_scan_jobs(
            review_audits,
            jobs,
            scan,
            review_audits._security_scan_file_snapshot,
            tmp_path,
            retained,
            (),
            False,
            None,
        )

    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: 1)
    monkeypatch.setattr(scan_pool, "scan_workers", lambda _: 1)
    stats = {
        "_scan_deadline": worker_budget.monotonic() + 50,
        "serial_rows": interrupted,
        "keep_row": lambda path, row: saved.append(path),
    }
    import os

    events = []
    progress = worker_budget._SCAN_PROGRESS.set((os.getpid(), events.append))
    token = worker_budget._SCAN_STATS.set(stats)
    try:
        expected = [(p, (None, [{"path": p.name}], "audited")) for p in paths]
        assert dispatch() == expected
        assert calls == saved == [paths[2], paths[1], paths[3], paths[0]]
        sizes = [event for event in events if "slots" in event]
        expected_event = {"jobs": 4, "slots": 1, "retained_bytes": 10}
        assert sizes == ([] if interrupted else [expected_event])
        assert any(e.get("checkpoint") == 1 for e in events)
        calls.clear()
        saved.clear()
        events.clear()
        stats.pop("keep_row")
        assert dispatch() == expected
        assert calls == [paths[2], paths[1], paths[3], paths[0]]
        assert not saved
        assert any(e.get("checkpoint") == e.get("replicas") == 0 for e in events)
        assert [e["file"] for e in events if "file" in e] == list(map(str, calls))
        calls.clear()
        stats.pop("_scan_deadline")
        assert dispatch() == expected
        assert calls == paths
    finally:
        worker_budget._SCAN_STATS.reset(token)
        worker_budget._SCAN_PROGRESS.reset(progress)


def test_incomplete_scan_reports_dispatch_inputs_without_releasing_evidence():
    from factoryline.worker_budget import _ScanProgress

    progress = _ScanProgress({"phase": "Python file analysis"})
    assert progress.observe(
        b'CF_SCAN {"jobs":347,"slots":3,"retained_bytes":29791710,"secret":"hidden"}'
    )
    assert progress.observe(
        b'CF_SCAN {"jobs":true,"slots":-1,"retained_bytes":"stale","replicas":1,"checkpoint":0}'
    )
    assert progress.observe(b'CF_SCAN {"replicas":-1,"checkpoint":true}')
    result = progress.partial(90, True)
    assert result["state"] == "INCOMPLETE"
    assert result["deadline"]["dispatch"] == {
        "jobs": 347,
        "slots": 3,
        "retained_bytes": 29791710,
        "replicas": 1,
        "checkpoint": 0,
    }
    assert not result["static_security"]["audit_coverage"]["complete"]


def test_late_single_replica_preserves_every_job_in_order(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from factoryline import worker_budget

    retained = {
        tmp_path / f"{i}.py": b"#" * size
        for i, size in enumerate((8500000, 8100000, 7800000, 6200000))
    }
    jobs = [(p, (), {}, {}, None) for p in retained]
    source = SimpleNamespace(snapshots=retained)
    calls = []

    def scan(path, *args):
        calls.append(path)
        return None, [{"path": path.name}], "audited"

    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: 4)
    monkeypatch.setattr(worker_budget, "monotonic", lambda: 10)
    monkeypatch.setattr(worker_budget, "spawn_pool_failure", lambda: None)

    def split(*args, **kw):
        calls.append("split")
        return None

    monkeypatch.setattr(scan_snapshot_provider, "_spawn_scan_chunks", split)
    stats = {
        "_scan_deadline": 39.9,
        "keep_row": lambda path, row: calls.append(("saved", path)),
    }
    token = worker_budget._SCAN_STATS.set(stats)
    try:
        args = jobs, tmp_path, retained, (), False, {"source": source}, scan
        rows = scan_pool.map_scan_jobs_spawned(*args)
        assert calls == [item for p in reversed(retained) for item in (p, ("saved", p))]
        assert rows == [(p, (None, [{"path": p.name}], "audited")) for p in retained]
        calls.clear()
        stats["_scan_deadline"] = 40
        scan_pool.map_scan_jobs_spawned(*args)
        stats["_scan_deadline"] = 39
        stats.pop("keep_row")
        scan_pool.map_scan_jobs_spawned(*args)
        assert calls == ["split", "split"]
        calls.clear()
        stats["keep_row"] = lambda *_: None
        # A large queue still uses the warmed worker even with <30 seconds left.
        many = [(tmp_path / f"m{i}.py", (), {}, {}, None) for i in range(64)]
        scan_pool.map_scan_jobs_spawned(many, *args[1:])
        assert calls == ["split"]
    finally:
        worker_budget._SCAN_STATS.reset(token)


def test_compressed_whole_project_builds_each_worker_snapshot_once(
    tmp_path, monkeypatch
):
    from concurrent.futures import Future
    from types import SimpleNamespace

    from factoryline import worker_budget

    retained = {tmp_path / f"{i}.py": b"#" * (200 + i) for i in range(96)}
    jobs = [(p, (), {}, {}, None) for p in retained]
    source = SimpleNamespace(snapshots=retained)
    submitted, progress, sizes, phases = [], [], [], []

    class Pool:
        def submit(self, fn, chunk):
            assert chunk[5] == tuple(retained)
            assert scan_snapshot_provider._restore_scan_sources(chunk[1]) == retained
            submitted.append(chunk)
            future = Future()
            future.set_result(([(job[0], "worker") for job in chunk[6]], None))
            return future

    def pool(size):
        sizes.append(size)
        return Pool()

    # Two child snapshots fit. Their in-flight bound must not collapse the window.
    monkeypatch.setattr(scan_snapshot_provider, "_SPAWN_WIRE_BYTES", 12_000)
    monkeypatch.setattr(
        worker_budget,
        "scan_progress",
        lambda **e: phases.extend([e["phase"]] if "phase" in e else []),
    )
    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: 4)
    monkeypatch.setattr(
        scan_pool, "scan_file_progress", lambda p, r: progress.append((p, r))
    )
    monkeypatch.setattr(worker_budget, "persistent_spawn_pool", pool)
    monkeypatch.setattr(worker_budget, "spawn_pool_failure", lambda: None)
    rows = scan_pool.map_scan_jobs_spawned(
        jobs, tmp_path, retained, (), True, {"source": source}, lambda *_: "parent"
    )
    assert rows is not None and [p for p, _ in rows] == list(retained)
    assert sizes == [2] and len(submitted) > 2
    assert all(len(chunk[6]) == 12 for chunk in submitted)
    assert phases == ["Python spawn analysis"]
    assert sorted(progress) == sorted(rows)
    lengths = [len(retained[p]) for p, role in progress if role == "parent"]
    assert len(progress) == len(jobs) and progress[0][1] == "parent"
    assert lengths[:12] == sorted(lengths[:12]) and len(lengths) >= 12


def test_spawn_windowed_compressed_subchunks_respect_replica_cap_and_fail_closed(
    tmp_path, monkeypatch
):
    from concurrent.futures import Future

    from factoryline import worker_budget

    # 64 files * 200 KB = 12.8 MiB (> 8 MiB _SPAWN_WIRE_BYTES -> compressed, replicas=2 at workers=4).
    retained = {
        tmp_path / f"big_{i:02d}.py": (f"x = {i}\n" + "#" * 200_000).encode()
        for i in range(64)
    }
    jobs = [(p, (), {}, {}, None) for p in retained]
    pool_sizes, in_flight_peak = [], [0]
    active = set()

    class TrackedFuture(Future):
        def result(self, timeout=None):
            active.remove(self)
            return super().result(timeout)

    class BoundedPool:
        def __init__(self, fail_first=False):
            self.fail_first = fail_first
            self.calls = 0

        def submit(self, fn, chunk):
            self.calls += 1
            fut = TrackedFuture()
            active.add(fut)
            in_flight_peak[0] = max(in_flight_peak[0], len(active))
            if self.fail_first and self.calls == 1:
                fut.set_result(None)
            else:
                fut.set_result(([(item[0], "worker") for item in chunk[6]], None))
            return fut

    def scan_local(path, *_):
        return "parent"

    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: 4)
    monkeypatch.setattr(scan_pool, "scan_file_progress", lambda path, row: row)
    monkeypatch.setattr(worker_budget, "spawn_pool_failure", lambda: None)

    def make_pool(size):
        pool_sizes.append(size)
        return BoundedPool(fail_first=False)

    monkeypatch.setattr(worker_budget, "persistent_spawn_pool", make_pool)
    rows = scan_pool.map_scan_jobs_spawned(
        jobs, tmp_path, retained, (), True, {}, scan_local
    )
    assert rows is not None and [p for p, _ in rows] == list(retained)
    assert pool_sizes == [2]  # capped to replicas=2 (never expanded to 4!)
    assert in_flight_peak[0] == 2 and not active
    assert any(r == "parent" for _, r in rows) and any(r == "worker" for _, r in rows)

    # If a worker sub-chunk returns None while parent succeeded on others, fail closed (return None)
    # and abort early without submitting all remaining chunks.
    fail_pool = BoundedPool(fail_first=True)
    monkeypatch.setattr(worker_budget, "persistent_spawn_pool", lambda _s: fail_pool)
    assert (
        scan_pool.map_scan_jobs_spawned(
            jobs, tmp_path, retained, (), True, {}, scan_local
        )
        is None
    )
    assert fail_pool.calls < 4

    # Concurrent spawn lock fails over cleanly to serial instead of sharing the pool.
    with scan_pool._SPAWN_JOB_LOCK:
        assert (
            scan_pool.map_scan_jobs_spawned(
                jobs, tmp_path, retained, (), True, {}, scan_local
            )
            is None
        )

    # Off-by-one: when scan=None and len(chunks) == replicas + 1, windowed dispatch still engages.
    assert (
        scan_pool._use_windowed_dispatch([1, 2, 3], (jobs, None, retained), 2) is True
    )
    assert (
        scan_pool._use_windowed_dispatch([1, 2, 3], (jobs, scan_local, retained), 2)
        is False
    )

    # Direct _collect_windowed_batches with max_in_flight=0 clamps to 1 without infinite loop.
    tiny_pool = BoundedPool(fail_first=False)
    tiny_chunk = (tmp_path, retained, (), True, {}, None, [jobs[0][:4]])
    got = scan_pool._collect_windowed_batches(tiny_pool, [tiny_chunk], None, 0)
    assert len(got) == 1 and got[0] is not None

    # Legitimate parent scan_fn error propagates without retiring the healthy spawn pool.
    retired = []
    monkeypatch.setattr(
        worker_budget, "retire_spawn_pool", lambda *a, **kw: retired.append(a)
    )
    monkeypatch.setattr(
        worker_budget, "persistent_spawn_pool", lambda _s: BoundedPool(fail_first=False)
    )

    def failing_local(path, *_):
        raise ValueError("local-boom")

    with pytest.raises(ValueError, match="local-boom"):
        scan_pool.map_scan_jobs_spawned(
            jobs, tmp_path, retained, (), True, {}, failing_local
        )
    assert retired == []


def test_per_file_analysis_fast_paths_preserve_exact_parity(tmp_path):
    import ast
    from factoryline import (
        import_context as ic,
        intent_quality as iq,
        review_audits as audit,
        review_integrity as ri,
        semantic_credential_sensor as scs,
    )

    # 1. _fast_implementation_mock_findings preserves production mock detection & fixture/test exclusions.
    src = (
        "import pytest\n"
        "from unittest.mock import MagicMock\n"
        "def prod():\n"
        "    return MagicMock()\n"
        "@pytest.fixture\n"
        "def fx():\n"
        "    return MagicMock()\n"
        "def test_ok():\n"
        "    return MagicMock()\n"
    )
    findings = ri.implementation_completeness_findings(
        "pkg/mod.py", ast.parse(src), src
    )
    mock_hits = [f for f in findings if f["code"] == "QUALITY_PRODUCTION_MOCK"]
    assert len(mock_hits) == 1 and mock_hits[0]["line"] == 4
    ordered = src + "first = MagicMock()\nsecond = MagicMock()\n"
    hits = ri.implementation_completeness_findings(
        "pkg/mod.py", ast.parse(ordered), ordered
    )
    assert [f["line"] for f in hits if f["code"] == "QUALITY_PRODUCTION_MOCK"] == [
        4,
        10,
        11,
    ]

    # 2. _security_scope_request_aliases preserves local import & global shadowing inside functions.
    req_src = (
        "import flask as f\n"
        "def no_imp(x):\n"
        "    y = x\n"
        "    return y\n"
        "def with_imp():\n"
        "    a = 1\n"
        "    import django as f\n"
        "    b = f\n"
    )
    tree = ast.parse(req_src)
    ic.bind_security_call_scopes(tree)
    fn_no, fn_with = tree.body[1], tree.body[2]
    token = iq._SECURITY_REQUEST_ALIAS_MEMO.set(
        scs._new_security_request_alias_memo(tree)
    )
    try:
        a1 = scs._security_scope_request_aliases(fn_no, {"f": "flask"}, fn_no.body[1])
        a2 = scs._security_scope_request_aliases_uncached(
            fn_no, {"f": "flask"}, fn_no.body[1]
        )
        assert a1 == a2 == {"f": "flask"}
        b1 = scs._security_scope_request_aliases(
            fn_with, {"f": "flask"}, fn_with.body[0]
        )
        b1_u = scs._security_scope_request_aliases_uncached(
            fn_with, {"f": "flask"}, fn_with.body[0]
        )
        b2 = scs._security_scope_request_aliases(
            fn_with, {"f": "flask"}, fn_with.body[2]
        )
        b2_u = scs._security_scope_request_aliases_uncached(
            fn_with, {"f": "flask"}, fn_with.body[2]
        )
        assert b1 == b1_u == {} and b2 == b2_u == {"f": "django"}
    finally:
        iq._SECURITY_REQUEST_ALIAS_MEMO.reset(token)

    # 3. _prepare_test_oracle_scan skips non-test files but still catches unittest.TestCase in any file.
    prod_tree = ast.parse("def helper():\n    assert 1 == 1\n")
    ut_tree = ast.parse(
        "import unittest\nclass T(unittest.TestCase):\n    def test_empty(self):\n        x = 1\n"
    )
    assert audit._security_scan_tree(tmp_path, tmp_path / "pkg/mod.py", prod_tree) == []
    ut_findings = audit._security_scan_tree(tmp_path, tmp_path / "pkg/mod.py", ut_tree)
    assert any(f["code"] == "QUALITY_HOLLOW_TEST" for f in ut_findings)

    # 4. EGM regression: stale oracle fixture sidecars are cleared on non-test skip.
    prod_tree._oracle_async_runner_fixtures = {"stale": True}
    prod_tree._oracle_mock_fixture_provenance = {"stale": True}
    audit._security_scan_tree(tmp_path, tmp_path / "pkg/mod.py", prod_tree)
    assert not hasattr(prod_tree, "_oracle_async_runner_fixtures")
    assert not hasattr(prod_tree, "_oracle_mock_fixture_provenance")

    # 5. EGM regression: _security_scope_request_aliases without bind_security_call_scopes
    # still pops non-import assignment shadowing matching the uncached path.
    unbound_tree = ast.parse(
        "import flask as f\ndef shadow():\n    f = object()\n    return f\n"
    )
    unbound_fn = unbound_tree.body[1]
    tok2 = iq._SECURITY_REQUEST_ALIAS_MEMO.set(
        scs._new_security_request_alias_memo(unbound_tree)
    )
    try:
        u1 = scs._security_scope_request_aliases(
            unbound_fn, {"f": "flask"}, unbound_fn.body[1]
        )
        u2 = scs._security_scope_request_aliases_uncached(
            unbound_fn, {"f": "flask"}, unbound_fn.body[1]
        )
        assert u1 == u2 == {}
    finally:
        iq._SECURITY_REQUEST_ALIAS_MEMO.reset(tok2)

    # 6. EGM regression: _valid_owned_roots handles unhashable list roots without TypeError drain.
    from types import SimpleNamespace

    n = ast.Pass()
    qf = SimpleNamespace(nodes={id(n): (n, n)})
    assert scan_pool._valid_owned_roots(qf, [n]) is True
    assert scan_pool._valid_owned_roots(qf, (n,)) is True
    assert (n,) in qf.valid_roots

    # 7. EGM regression: _helper_has_oracle keeps outer aliases for comprehension target shadowing.
    h_tree = ast.parse(
        "from mod import check\n"
        "def wrapper():\n"
        "    check = lambda x: x\n"
        "    return [check(x) for check in [1, 2]]\n"
    )
    assert not audit._helper_has_oracle(
        {},
        h_tree.body[1],
        {"check": "mod.check"},
        {"check"},
        unittest_context=False,
        require_strong=True,
    )


def test_scan_prep_cache_stat_sha_prune_and_readonly_workers(tmp_path):
    import os
    import sqlite3
    from concurrent.futures import ThreadPoolExecutor

    from factoryline.runtime_audit_compatibility import ScanPrepReader, sync_scan_prep

    (tmp_path / "pkg").mkdir()
    first = tmp_path / "pkg/a.py"
    second = tmp_path / "pkg/b.py"
    first.write_bytes(b"import os\n")
    second.write_bytes("x = 'café'\n".encode())
    paths = ["pkg/a.py", "pkg/b.py"]
    calls = []

    def extract(rel, raw):
        calls.append(rel)
        return {"bytes": len(raw), "lines": raw.count(b"\n")}

    def sync(names, engine="v1", prune=False):
        return sync_scan_prep(
            tmp_path, names, extract, engine_fingerprint=engine, prune_missing=prune
        )

    cold = sync(paths)
    assert (cold.rebuilt, cold.stat_hits, cold.sha_hits) == (2, 0, 0)
    assert calls == paths
    calls.clear()
    warm = sync(paths)
    assert (warm.rebuilt, warm.stat_hits, warm.sha_hits) == (0, 2, 0)
    stat = first.stat()
    os.utime(first, ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000))
    touched = sync(paths)
    assert (touched.rebuilt, touched.stat_hits, touched.sha_hits) == (0, 1, 1)
    assert not calls
    first.write_bytes(b"import sys\nimport os\n")
    staged = sync(paths[:1])
    assert (staged.rebuilt, staged.pruned) == (1, 0)

    def read(rel):
        with ScanPrepReader(staged.db_path) as reader:
            result = reader.get(rel)
            return result.is_ascii, result.summary["lines"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(read, paths * 4)) == [(True, 2), (False, 1)] * 4
    with ScanPrepReader(staged.db_path) as reader:
        assert set(reader.get_many(paths + paths)) == set(paths)
        assert reader.get("missing.py") is None
        connection = reader._conn
        if type(connection) is not sqlite3.Connection:
            raise AssertionError("Expected a native SQLite connection")
        if not {"rel_posix"} <= {
            row[1] for row in connection.execute("PRAGMA table_info(file_prep)")
        }:
            raise AssertionError("Missing preparation table")
        with pytest.raises(sqlite3.OperationalError):
            connection.execute("DELETE FROM file_prep")

    second.unlink()
    assert sync(paths, prune=True).pruned == 1
    calls.clear()
    assert sync(paths[:1], engine="v2").rebuilt == 1
    assert calls == paths[:1]


def test_load_all_summaries_captured_bytes_override_matching_metadata(
    tmp_path, monkeypatch
):
    import hashlib
    import os

    from factoryline.runtime_audit_compatibility import ScanPrepReader, sync_scan_prep

    path = tmp_path / "a.py"
    path.write_bytes(b"x = 1\n")
    stamp = path.stat()

    def sync(raw):
        return sync_scan_prep(
            tmp_path,
            ["a.py"],
            lambda rel, data: {"value": data.decode()},
            engine_fingerprint="v1",
            captured={"a.py": raw},
        )

    sync(b"x = 1\n")
    path.write_bytes(b"x = 2\n")
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))

    def unexpected_read(*args):
        pytest.fail("Captured input must not be read again")

    monkeypatch.setattr(Path, "read_bytes", unexpected_read)
    changed = sync(b"x = 2\n")
    assert changed.rebuilt == 1
    assert sync(b"x = 2\n").stat_hits == 1
    with ScanPrepReader(changed.db_path) as reader:
        row = reader.get("a.py")
        assert row.sha256 == hashlib.sha256(b"x = 2\n").hexdigest()
        assert row.summary == {"value": "x = 2\n"}
        assert reader.load_all_summaries() == {"a.py": row.summary}


def test_scan_prep_corruption_is_rejected_and_rebuilt(tmp_path):
    import sqlite3

    from factoryline.runtime_audit_compatibility import ScanPrepReader, sync_scan_prep

    (tmp_path / "a.py").write_bytes(b"x = 1\n")

    def sync():
        return sync_scan_prep(
            tmp_path,
            ["a.py"],
            lambda rel, raw: {"bytes": len(raw)},
            engine_fingerprint="v1",
        )

    db = sync().db_path
    with closing(sqlite3.connect(db)) as connection, connection:
        if not {"summary_json", "rel_posix", "mtime_ns", "size", "sha256"} <= {
            row[1] for row in connection.execute("PRAGMA table_info(file_prep)")
        }:
            raise AssertionError("Missing preparation data")
        connection.execute("UPDATE file_prep SET summary_json='{}'")
        connection.execute("INSERT INTO file_prep(rel_posix) VALUES('gone.py')")
        connection.execute(
            "CREATE INDEX idx_file_prep_key ON file_prep(rel_posix,mtime_ns,size,sha256)"
        )
    with ScanPrepReader(db) as reader, pytest.raises(ValueError, match="Corrupt"):
        reader.get("a.py")
    assert sync().rebuilt == 1
    with ScanPrepReader(db) as reader:
        assert reader.get("a.py").summary == {"bytes": 6}
    with closing(sqlite3.connect(db)) as connection:
        if not {"rel_posix"} <= {
            row[1] for row in connection.execute("PRAGMA table_info(file_prep)")
        }:
            raise AssertionError("Missing preparation data")
        assert connection.execute("SELECT count(*) FROM file_prep").fetchone() == (2,)
        assert "idx_file_prep_key" not in {
            r[1] for r in connection.execute("PRAGMA index_list(file_prep)")
        }
    stats = sync_scan_prep(
        tmp_path, ["a.py"], None, engine_fingerprint="v1", prune_missing=True
    )
    assert (stats.stat_hits, stats.pruned) == (1, 1)
    with closing(sqlite3.connect(db)) as connection, connection:
        if not {"key", "value"} <= {
            row[1] for row in connection.execute("PRAGMA table_info(prep_meta)")
        }:
            raise AssertionError("Missing preparation metadata")
        connection.execute(
            "UPDATE prep_meta SET value='obsolete' WHERE key='schema_version'"
        )
    assert sync().rebuilt == 1


@pytest.mark.parametrize(
    "relative",
    ["../a.py", "a/../b.py", "/a.py", r"C:\a.py", r"\\host\share\a.py", "a.py:stream"],
)
def test_scan_prep_rejects_traversal(tmp_path, relative):
    from factoryline.runtime_audit_compatibility import sync_scan_prep

    with pytest.raises(ValueError):
        sync_scan_prep(
            tmp_path, [relative], lambda rel, raw: {}, engine_fingerprint="v1"
        )
    assert not (tmp_path / ".factory").exists()


def test_scan_prep_worker_reader_uri_and_generation_conflicts(tmp_path):
    from factoryline import runtime_audit_compatibility as prep

    source = tmp_path / "a.py"
    source.write_bytes(b"x = 1\n")
    db = tmp_path / "cache #1% folder/records.sqlite3"

    def sync(extract, engine):
        return prep.sync_scan_prep(
            tmp_path, ["a.py"], extract, db_path=db, engine_fingerprint=engine
        )

    sync(lambda rel, raw: {"n": 1}, "v1")
    with prep._get_worker_reader(str(db)) as reader:
        assert reader is prep._get_worker_reader(str(db))
        assert reader.get("a.py").summary == {"n": 1}
    source.write_bytes(b"x = 2\n")

    def concurrent_extract(rel, raw):
        sync(lambda name, value: {"n": 2}, "v2")
        return {"n": 3}

    with pytest.raises(ValueError, match="Concurrent"):
        sync(concurrent_extract, "v1")
    with prep._get_worker_reader(str(db)) as reader:
        assert reader.get("a.py").summary == {"n": 2}


def test_extract_file_prep_summary_single_parse_imports_exports_and_triggers(
    monkeypatch,
):
    from factoryline import runtime_audit_compatibility as ras

    calls = []
    parse = ast.parse

    def count(*args, **kwargs):
        calls.append(args[0])
        return parse(*args, **kwargs)

    monkeypatch.setattr(ast, "parse", count)
    raw = (
        b"import os\nfrom ..utils import math as m\nfrom . import helper\n"
        b"__all__ = ['PublicApi']\nclass PublicApi:\n    pass\n"
        b"def _private_fn(cursor):\n    return cursor.execute('SELECT 1')\n"
    )
    path = "factoryline/commerce/refunds.py"
    result = ras.extract_file_prep_summary(path, raw)
    assert calls == [raw]
    assert result["syntax_error"] is False
    assert result["imports"] == ["factoryline.commerce", "factoryline.utils", "os"]
    assert result["from_refs"] == [
        "factoryline.commerce:helper",
        "factoryline.utils:math",
    ]
    assert result["exports"] == ["PublicApi"]
    assert result["defined_symbols"] == ["PublicApi", "_private_fn"]
    assert result["has_explicit_all"] is True
    assert result["triggers"]["sql_sink"] is True
    assert result["triggers"]["builtins"] is False
    assert result["triggers"]["subprocess"] is False
    assert result["unicode"]["is_ascii"] is True
    assert result["unicode"]["control_hits"] == []
    assert ras.extract_file_prep_summary(path, raw, tree=parse(raw)) == result
    assert calls == [raw]


def test_extract_file_prep_summary_unicode_parity_bom_and_syntax_error(tmp_path):
    from factoryline import runtime_audit_compatibility as ras

    raw = b"\xef\xbb\xbf" + "label = 'café'\n# hidden \u202e override\n".encode()
    result = ras.extract_file_prep_summary("pkg/uni.py", raw)
    assert result["unicode"] == {
        "is_ascii": False,
        "has_utf8_bom": True,
        "non_ascii_lines": 2,
        "control_hits": [[2, 9, "U+202E", "Cf", "RLO"]],
    }
    broken = ras.extract_file_prep_summary(
        "pkg/broken.py", b"def broken(:\n    eval(x)\n"
    )
    assert broken["syntax_error"] is True
    assert broken["syntax_error_line"] == 1
    assert broken["triggers"]["builtins"] is True
    assert broken["exports"] == []
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/uni.py").write_bytes(raw)
    stats = ras.sync_scan_prep(
        tmp_path,
        ["pkg/uni.py"],
        ras.extract_file_prep_summary,
        engine_fingerprint="prep-v1",
    )
    with ras.ScanPrepReader(stats.db_path) as reader:
        item = reader.get("pkg/uni.py")
        assert not item.is_ascii and item.summary == result


def test_extract_file_prep_summary_encoding_dynamic_and_long_lines():
    from factoryline import runtime_audit_compatibility as ras

    raw = b"# coding: latin-1\nnom = 'caf\xe9'\nfrom .other import *\nimport_module('pkg')\n"
    result = ras.extract_file_prep_summary("pkg/module.py", raw)
    assert not result["syntax_error"]
    assert result["exports"] == ["nom"]
    assert result["star_imports"] == ["pkg.other"]
    assert result["has_dynamic_import"] and result["triggers"]["dynamic_import"]
    line = ("#" + "a" * 300 + "\u200b").encode()
    prior = ras._prep_cached_line.cache_info()
    long = ras.extract_file_prep_summary("a.py", line)
    assert long["unicode"]["control_hits"] == [[1, 301, "U+200B", "Cf", "BN"]]
    assert ras._prep_cached_line.cache_info() == prior


def _diff_fixture_git(root, *args):
    import subprocess

    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _diff_fixture_repo(root, count):
    _diff_fixture_git(root, "init", "-b", "main")
    _diff_fixture_git(root, "config", "user.email", "ci@example.com")
    _diff_fixture_git(root, "config", "user.name", "CI")
    (root / "pkg").mkdir()
    paths = [f"pkg/mod_{index:03d}.py" for index in range(count)]
    for index, name in enumerate(paths):
        (root / name).write_bytes(f"VAL = {index}\n".encode())
    _diff_fixture_git(root, "add", ".")
    _diff_fixture_git(root, "commit", "-m", "initial")
    _diff_fixture_git(root, "checkout", "-b", "feat/diff")
    return paths


def test_diff_first_scan_1_file_under_5s_preserves_prep_cache_and_reuses_verdict(
    tmp_path, monkeypatch
):
    import hashlib
    import os
    import time

    from factoryline import repo_scan_lanes as lanes
    from factoryline import runtime_audit_compatibility as ras

    paths = _diff_fixture_repo(tmp_path, 200)
    seeded = ras.sync_scan_prep(
        tmp_path,
        paths,
        ras.extract_file_prep_summary,
        engine_fingerprint="eng-v1",
        prune_missing=True,
    )
    edited = tmp_path / paths[42]
    edited.write_bytes(b"VAL = 999\n")
    calls = []

    def audit(*, rel_posix, record, reader, repo_root, opts):
        assert reader.get(paths[0]) is not None
        calls.append(rel_posix)
        return {"file": rel_posix, "sha256": record.sha256, "findings": []}

    entry = "factoryline.test:stub"
    monkeypatch.setitem(ras._WORKER_CALLABLES, entry, audit)

    def scan(options=None):
        return lanes.run_diff_first_scan(
            repo_root=tmp_path,
            all_tracked_paths=paths,
            entry_spec=entry,
            engine_fingerprint="eng-v1",
            full=False,
            scan_opts=options,
        )

    start = time.perf_counter()
    first = scan()
    assert time.perf_counter() - start < 5.0
    assert first.mode == "diff" and first.target_paths == [paths[42]]
    assert not first.used_pool and not first.timed_out and not first.remaining
    assert first.reused_count == 0 and len(first.audited) == 1
    with ras.ScanPrepReader(seeded.db_path) as reader:
        assert set(reader.get_many([paths[0], paths[-1]])) == {paths[0], paths[-1]}
    second = scan()
    assert second.reused_count == 1 and second.audited == first.audited
    assert calls == [paths[42]]

    stamp = edited.stat()
    edited.write_bytes(b"VAL = 888\n")
    os.utime(edited, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    changed = scan()
    assert changed.reused_count == 0
    assert changed.audited[0]["sha256"] == hashlib.sha256(b"VAL = 888\n").hexdigest()
    assert scan().reused_count == 1
    options = {"profile": "strict"}
    assert scan(options).reused_count == 0
    assert scan(options).reused_count == 1
    assert calls == [paths[42]] * 3


def test_diff_first_scan_rejects_new_source_at_checkpoint(tmp_path, monkeypatch):
    from factoryline import repo_scan_lanes as lanes
    from factoryline import runtime_audit_compatibility as ras

    paths = _diff_fixture_repo(tmp_path, 2)
    (tmp_path / paths[0]).write_bytes(b"VAL = 987\n")

    def audit(*, rel_posix, record, **kwargs):
        return {"file": rel_posix, "sha256": record.sha256, "findings": []}

    entry = "factoryline.test:scope_change"
    monkeypatch.setitem(ras._WORKER_CALLABLES, entry, audit)
    with pytest.raises(ValueError, match="Workspace scope changed"):
        lanes.run_diff_first_scan(
            repo_root=tmp_path,
            all_tracked_paths=paths,
            entry_spec=entry,
            engine_fingerprint="eng-v1",
            checkpoint_hook=lambda _: (tmp_path / "new.py").write_text("x = 1"),
        )


def test_collect_changed_scan_paths_covers_branch_staged_unstaged_and_untracked(
    tmp_path,
):
    from factoryline import repo_scan_lanes as lanes

    paths = _diff_fixture_repo(tmp_path, 10)
    for index in (1, 2, 3):
        (tmp_path / paths[index]).write_bytes(f"VAL = {100 + index}\n".encode())
        if index != 3:
            _diff_fixture_git(tmp_path, "add", paths[index])
        if index == 1:
            _diff_fixture_git(tmp_path, "commit", "-m", "branch change")
    (tmp_path / "pkg/brand_new.py").write_bytes(b"VAL = 104\n")
    (tmp_path / "README.md").write_bytes(b"ignore me\n")
    scope = lanes.collect_changed_scan_paths(tmp_path)
    assert scope is not None
    assert scope.paths == ["pkg/brand_new.py", *paths[1:4]]


def test_worker_model_prefetch_guards_eviction_and_precomputed_verification(
    tmp_path, monkeypatch
):
    import ast
    import hashlib
    from factoryline import audit_action_refs as aar
    from factoryline import credential_role_constructor_provider as provider
    from factoryline import review_audits as audit
    from factoryline import review_integrity as ras
    from factoryline import worker_budget as wb

    from factoryline import runtime_audit_stateful as models

    monkeypatch.setattr(models, "_WORKER_MODEL_CACHE", {})
    monkeypatch.setattr(models, "_WORKER_PARSE_CACHE", {})
    monkeypatch.setattr(wb, "_SPAWN_POOL_FAILURE", None)
    # Serial, fork and busy single-worker pools cannot host a spare model.
    files = [tmp_path / f"m{i}.py" for i in range(64)]
    retained = {p: f"x = {i}\n".encode() for i, p in enumerate(files)}
    stats = {"_scan_deadline": wb.monotonic() + 90.0}
    submitted = []

    class _FakePool:
        def submit(self, *args, **kwargs):
            from concurrent.futures import Future

            submitted.append(args)
            return Future()

    monkeypatch.setattr(wb, "persistent_spawn_pool", lambda *a, **kw: _FakePool())
    monkeypatch.setattr(aar, "scan_workers", lambda _n: 4)
    assert ras.prefetch_worker_model(tmp_path, files, retained, stats) is None
    assert not submitted

    monkeypatch.setattr(aar, "scan_workers", lambda _n: 1)
    monkeypatch.setattr(aar, "spawn_scan_workers", lambda *_: 1)
    assert ras.prefetch_worker_model(tmp_path, files, retained, stats) is None
    assert not submitted

    monkeypatch.setattr(aar, "spawn_scan_workers", lambda *_: 4)
    monkeypatch.setattr(
        provider, "_spawn_sources", lambda r, w, parent=False: (1, dict(r))
    )
    assert (
        ras.prefetch_worker_model(tmp_path, files, retained, stats, busy=True) is None
    )
    assert not submitted
    future = ras.prefetch_worker_model(tmp_path, files, retained, stats)
    assert len(submitted) == 1 and future is not None
    future.set_exception(OSError("prefetch unavailable"))
    assert stats["worker_prefetch"] == "failed"
    assert "_worker_model_warm" not in stats

    # 2. _warm_worker_model evicts resident _WORKER_MODEL_CACHE before expanding,
    #    and _resolve_worker_model hits _WORKER_PARSE_CACHE for actual model_paths (even with SyntaxError sibling).
    p_ok = tmp_path / "ok.py"
    p_bad = tmp_path / "bad.py"
    small = {p_ok: b"a = 1\n", p_bad: b"def (\n"}
    models._WORKER_MODEL_CACHE[("stale",)] = ("old",)
    assert (
        ras._warm_worker_model(tmp_path, small, (p_ok, p_bad), 8 * 1024 * 1024) is True
    )
    assert ("stale",) not in models._WORKER_MODEL_CACHE

    warmed_tree = next(iter(models._WORKER_PARSE_CACHE.values()))[1][p_ok]
    t_ok = ast.parse(small[p_ok])
    fp_ok = audit._oracle_tree_fingerprint(t_ok)
    sha_ok = hashlib.sha256(small[p_ok]).hexdigest()
    precomputed = {(p_ok, sha_ok): fp_ok}
    items = [(p_ok, (), {}, {})]
    resolved = models._resolve_worker_model(
        audit,
        tmp_path,
        small,
        (p_ok,),
        precomputed,
        items,
        provider._own_security_snapshot,
        provider._restore_scan_sources,
        ras._spawn_snapshots,
        True,
    )
    assert resolved is not None
    _, snapshots, fingerprints, _, model, _, cache_hit = resolved
    assert snapshots[p_ok] is warmed_tree
    assert cache_hit is False and fingerprints == {p_ok: fp_ok}

    # 3. Tampered precomputed fingerprint is rejected fail-closed by _worker_owner_skip.
    tampered = {p_ok: "0" * 64}
    skip, verified, rejected = models._worker_owner_skip(
        audit,
        tmp_path,
        False,
        True,
        precomputed,
        model,
        snapshots,
        tampered,
        items,
        provider._own_security_snapshot,
    )
    assert rejected is True and skip is False and verified is None

    # 4. Valid precomputed fingerprint verifies check_paths and skips redundant 424-file owner pass.
    skip, verified, rejected = models._worker_owner_skip(
        audit,
        tmp_path,
        False,
        True,
        precomputed,
        model,
        snapshots,
        fingerprints,
        items,
        provider._own_security_snapshot,
    )
    assert rejected is False and skip is True and verified == {p_ok}


def test_worker_rejects_bad_unpinned_provider_fingerprint(tmp_path, monkeypatch):
    from hashlib import sha256
    from factoryline import review_integrity as ras, review_audits as audit
    from factoryline import credential_role_constructor_provider as provider

    from factoryline import runtime_audit_stateful as models

    monkeypatch.setattr(models, "_WORKER_MODEL_CACHE", {})
    monkeypatch.setattr(models, "_WORKER_PARSE_CACHE", {})
    src, dep = tmp_path / "m.py", tmp_path / "dep.py"
    raw = {src: b"import dep\nresult = dep.value\n", dep: b"value = 1\n"}
    items = [(src, (), {}, {})]
    stale = {(dep, sha256(raw[dep]).hexdigest()): "0" * 64}
    for warm in (False, True):
        if warm:
            assert ras._warm_worker_model(tmp_path, raw, tuple(raw), 1024)
        result = models._resolve_worker_model(
            audit,
            tmp_path,
            raw,
            tuple(raw),
            stale,
            items,
            provider._own_security_snapshot,
            provider._restore_scan_sources,
            ras._spawn_snapshots,
            True,
        )
        if result is not None:
            _, trees, fps, _, model, _, hit = result
            _, _, rejected = models._worker_owner_skip(
                audit,
                tmp_path,
                hit,
                True,
                stale,
                model,
                trees,
                fps,
                items,
                provider._own_security_snapshot,
            )
            assert rejected


def test_oracle_shared_load_keeps_original_ancestor():
    from factoryline import review_audits as audit

    fn = ast.parse("def test_f():\n    return x + x\n").body[0]
    expr = fn.body[0].value
    expr.right.ctx = expr.left.ctx
    parents = audit._oracle_ancestor_map(fn.body, fn, skip_nested=True)
    assert parents[id(expr.left.ctx)][-1][0] is expr.left


def test_collect_oracle_refs_and_precomputed_alias_closure_parity(monkeypatch):
    import ast
    from factoryline import context_efficiency as ce
    from factoryline import review_audits as audit
    from factoryline import security_effect_audit as sea

    # 1. _collect_oracle_refs handles aliases, nested Constant ASTs, ctx _fields overrides,
    #    slotted subclasses, and monkeypatched ast.iter_child_nodes.
    fn = ast.parse("def f():\n    import pkg.mod as m\n    return helper(x)\n").body[0]
    aliases = {"helper": "real_helper"}
    assert sea._collect_oracle_refs(fn, aliases) == {
        "helper",
        "real_helper",
        "x",
        "pkg",
    }

    secret_name = ast.Name(id="sneaky", ctx=ast.Load())
    assert "sneaky" in sea._collect_oracle_refs(ast.Constant(value=secret_name), {})
    assert "sneaky" in sea._collect_oracle_refs(ast.Constant(value=[secret_name]), {})

    ctx_override = ast.Load()
    ctx_override._fields = ("hidden",)
    ctx_override.hidden = secret_name
    assert "sneaky" in sea._collect_oracle_refs(ast.Name(id="x", ctx=ctx_override), {})

    class SlottedName(ast.Name):
        __slots__ = ()

        def __init__(self):
            pass

        id = "slotted_id"
        ctx = ast.Load()

    assert "slotted_id" in sea._collect_oracle_refs(SlottedName(), {})

    orig_iter = ast.iter_child_nodes
    fired = []

    def fake_iter(n):
        if type(n) is ast.Load and not fired:
            fired.append(True)
            return (secret_name,)
        return orig_iter(n)

    with monkeypatch.context() as mp:
        mp.setattr(ast, "iter_child_nodes", fake_iter)
        got = sea._collect_oracle_refs(ast.Load(), {})
    assert "sneaky" in got and fired == [True]

    # 2. _module_import_aliases_are_closed with precomputed nodes/parents matches default.
    mod = ast.parse("import pytest\ndef test_a():\n    pytest.raises(ValueError)\n")
    nodes = ce._bounded_ast_nodes(mod)
    parents = ce._ast_parent_map(nodes)
    assert ce._module_import_aliases_are_closed(
        mod, "pytest", audit, api="pytest.raises"
    ) == ce._module_import_aliases_are_closed(
        mod, "pytest", audit, api="pytest.raises", nodes=nodes, parents=parents
    )
    assert parents == {
        id(child): parent for parent in nodes for child in ast.iter_child_nodes(parent)
    }


def test_review_policy_path_preserves_broken_local_policy(tmp_path):
    from factoryline import review_policy_path

    name = "review-audits.json"
    assert review_policy_path(tmp_path) is None
    (tmp_path / name).touch()
    assert review_policy_path(tmp_path) == name
    (tmp_path / ".factory" / name).mkdir(parents=True)
    assert review_policy_path(tmp_path) == ".factory/" + name
    assert review_policy_path(tmp_path, name) == name


def test_registry_helpers_current_detects_replacement(monkeypatch):
    from factoryline import (
        credential_role_constructor_provider as provider,
        finite_capture,
    )
    from factoryline.credential_role_paths import registry_helpers_current

    audit = object()
    helpers = (
        None,
        None,
        finite_capture._provider_paths,
        finite_capture._provider_alias_bindings,
    )
    epoch = tuple(map(provider._helper_identity, helpers))
    assert registry_helpers_current(audit, epoch)
    monkeypatch.setattr(provider, "_provider_paths", object())
    assert not registry_helpers_current(audit, epoch)


def test_contextual_pattern_hits_preserves_live_call():
    import re
    from factoryline.polyglot_policy_audit import contextual_pattern_hits

    rule = dict(
        rule_id="PHP-EVAL-001",
        _re=re.compile(r"eval\("),
        severity="error",
        message="example",
    )
    lines = ["$label = 'eval(x)';", "$label = 'eval(x)'; eval(x)"]
    quoted, mixed = contextual_pattern_hits(lines, [(0, rule), (1, rule)], "php")
    assert quoted[1]["severity"] == "warning"
    assert mixed[1]["severity"] == "error"


def test_source_matches_requires_complete_capture():
    from factoryline.protocol import source_matches

    item = {"bytes": 1, "sha256": "a" * 64}
    assert source_matches(item, {"bytes": 1})
    for change in ({"bytes": True}, {"sha256": "b" * 64}, {"truncated": True}):
        assert not source_matches(item, {**item, **change})


def test_sensor_language_rejects_conflicting_interpreter():
    from factoryline.security_sensors.core import sensor_language

    assert sensor_language("run", b"#!/bin/sh\n", None) == "shell"
    assert sensor_language("run.sh", b"#!/usr/bin/python3\n", "shell") is None


def test_shell_launcher_checks_digest_after_shebang_removed(tmp_path):
    from factoryline.security_sensors.core import shell_launcher

    path = tmp_path / "run"
    path.write_bytes(b"#!/bin/sh\n")
    assert shell_launcher(tmp_path, path)
    path.write_bytes(b"plain\n")
    with pytest.raises(ValueError, match="captured snapshot"):
        shell_launcher(tmp_path, path, "0" * 64)


def test_model_warmup_scope_restores_outer_on_error():
    from factoryline import review_integrity as state

    original = state._MODEL_TASKS.get()
    closed = []
    with state.model_warmup_scope():
        outer = state._MODEL_TASKS.get()
        outer.callback(closed.append, "outer")
        with pytest.raises(RuntimeError, match="abort"):
            with state.model_warmup_scope():
                state._MODEL_TASKS.get().callback(closed.append, "inner")
                raise RuntimeError("abort")
        assert closed == ["inner"]
        assert state._MODEL_TASKS.get() is outer
    assert closed == ["inner", "outer"]
    assert state._MODEL_TASKS.get() is original


def test_remember_import_roots_nested_suites_and_mutable_input():
    import hashlib
    from factoryline import runtime_audit_stateful as state

    raw = (
        b"try:\n    import pkg.sub as alias\n"
        b"except ImportError:\n    from fallback.mod import x\n"
        b"finally:\n    from . import local\n"
    )
    digest = hashlib.sha256(raw).hexdigest()
    tree = ast.parse(raw)
    state.remember_import_roots(tree, bytearray(raw), digest)
    assert tree not in state._PROVIDER_ROOTS
    state.remember_import_roots(tree, raw, digest)
    assert state._PROVIDER_ROOTS[tree] == (
        digest,
        frozenset({"pkg", "fallback", "local"}),
    )


def test_run_prewarm_child_filters_progress_and_restores_on_failure(capsys):
    from factoryline import worker_budget as budget

    original = budget._SCAN_PROGRESS.get()

    def attempt(gain):
        budget.scan_progress(phase="private")
        budget.scan_progress(checkpoint_gain=gain)
        raise RuntimeError("abort")

    with pytest.raises(RuntimeError, match="abort"):
        budget.run_prewarm_child(attempt, 2)
    assert budget._SCAN_PROGRESS.get() is original
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.splitlines() == ['CF_SCAN {"checkpoint_gain": 2}']


def test_pack_scan_sources_preserves_order_and_binary_bindings():
    import hashlib
    import zlib
    from factoryline.worker_budget import pack_scan_sources

    retained = {f"{i}.py": bytes([255, 0]) * i for i in reversed(range(17))}
    bindings, packed = pack_scan_sources(retained, 4)
    assert list(bindings) == list(packed) == list(retained)
    for path, raw in retained.items():
        assert bindings[path] == (len(raw), hashlib.sha256(raw).digest())
        assert zlib.decompress(packed[path]) == raw


def test_warm_scan_workers_reuse_large_tail_until_deadline(monkeypatch):
    from factoryline import worker_budget as budget

    monkeypatch.setattr(budget, "monotonic", lambda: 10.0)
    monkeypatch.setattr(budget, "spawn_pool_running", lambda: True)
    monkeypatch.setattr(budget, "optimal_worker_count", lambda *a, **k: 8)
    monkeypatch.setattr(scan_pool, "os", _Namespace_refactor(name="nt"))
    stats = {"_scan_deadline": 40}
    token = budget._SCAN_STATS.set(stats)
    try:
        assert scan_pool.spawn_scan_workers(10, 1 << 20) == 8
        assert scan_pool.spawn_scan_workers(10, 63 * 1024) == 1
        stats["_scan_deadline"] = 39.9
        assert scan_pool.spawn_scan_workers(10, 1 << 20) == 1
    finally:
        budget._SCAN_STATS.reset(token)


def test_pack_scan_sources_compression_and_round_trip(tmp_path):
    import zlib
    from factoryline import worker_budget

    data = "".join(
        f"def parse_{n}(value):\n    if isinstance(value, dict):\n"
        f"        return value.get('key_{n % 53}', {n % 37})\n    return None\n\n"
        for n in range(1000)
    ).encode()
    path = tmp_path / "parsers.py"
    payload = worker_budget.pack_scan_sources({path: data}, 3)
    assert len(payload[1][path]) <= len(zlib.compress(data, 3))
    assert scan_snapshot_provider._restore_scan_sources(payload) == {path: data}


@pytest.mark.parametrize("slots", [3, 5])
def test_inventory_prefetch_before_pressure_drop(tmp_path, monkeypatch, slots):
    from concurrent.futures import Future
    from factoryline import context_efficiency as context, review_audits as audit
    from factoryline import review_integrity as ras
    from factoryline import runtime_audit_stateful as state, worker_budget as budget

    files = [tmp_path / f"m{i}.py" for i in range(64)]
    for path in files:
        path.write_bytes(b"x = 1\n" + b" " * 114)
    pool = _Namespace_refactor(_max_workers=1)
    monkeypatch.setattr(budget, "_SPAWN_POOL", pool)
    monkeypatch.setattr(budget, "_SPAWN_POOL_FAILURE", None)
    monkeypatch.setattr(budget, "monotonic", lambda: 10)
    monkeypatch.setattr(scan_pool, "scan_workers", lambda _: 1)
    monkeypatch.setattr(scan_snapshot_provider, "_SPAWN_WIRE_BYTES", 2048)
    calls = []
    monkeypatch.setattr(
        scan_pool, "spawn_scan_workers", lambda *_: 3 if "inventory" in calls else slots
    )
    collect = context.provider_source_inventory

    def inventory(*args):
        calls.append("inventory")
        return collect(*args)

    def warm(owner, stats, root, packed, paths, limit):
        assert owner is pool and root == tmp_path and paths == tuple(files)
        assert limit == 2048
        assert scan_snapshot_provider._restore_scan_sources(packed) == {
            path: path.read_bytes() for path in files
        }
        calls.append("prefetch")
        task = Future()
        task.set_result(True)
        return task

    monkeypatch.setattr(context, "provider_source_inventory", inventory)
    monkeypatch.setattr(ras, "_submit_warmup", warm)
    token = budget._SCAN_STATS.set({"_scan_deadline": 100})
    try:
        _, _, _, retained = audit._project_oracle_context(
            tmp_path, files, cache_enabled=False
        )
        if slots == 5:
            assert calls == ["prefetch", "inventory"]
            assert state._resident_scan_wire(retained, 1)
        else:
            assert calls == ["inventory"]
            assert state._resident_scan_wire(retained, 1) is None
    finally:
        budget._SCAN_STATS.reset(token)


def test_single_worker_early_window_keeps_every_pin_and_file():
    head = ("root", "d" * 64, {}, True, {}, (), list(range(71)), {"f": "pin"})
    chunks = [head, head[:6] + (list(range(71, 142)),) + head[7:]]
    first, rest, next_chunk = scan_pool._first_scan_window(chunks, 1)
    assert first[6] == list(range(0, 71, 3))
    assert sorted(first[6] + rest[6]) == head[6]
    assert first[:6] == rest[:6] == head[:6]
    assert first[7:] == rest[7:] == head[7:]
    assert next_chunk is chunks[1]
    assert scan_pool._first_scan_window(chunks, 2) is chunks
    assert scan_pool._first_scan_window([rest], 1) == [rest]
    raw = [("root", {}, *head[2:])]
    assert scan_pool._first_scan_window(raw, 1) is raw


def test_resident_middle_windows_preserve_pins_paths_and_outer_batches():
    chunks = [
        (
            "root",
            "d" * 64,
            {},
            True,
            {},
            (),
            list(range(i * 71, i * 71 + 71)),
            {"pin": i},
        )
        for i in range(6)
    ]
    windows = scan_pool._first_scan_window(chunks, 1)
    assert [len(w[6]) for w in windows] == [24, 47, 71, 36, 35, 36, 35, 71, 71]
    for i, source in enumerate(chunks):
        matching = [w for w in windows if w[7] is source[7]]
        assert all(w[:6] == source[:6] for w in matching)
        assert sorted(v for w in matching for v in w[6]) == source[6]
    assert scan_pool._first_scan_window(chunks, 2) is chunks


def test_scan_admits_one_model_before_capacity_falls(tmp_path, monkeypatch):
    from concurrent.futures import Future
    from factoryline import review_integrity as ras
    from factoryline import runtime_audit_stateful as state, worker_budget as budget

    files = tuple(tmp_path / f"m{i}.py" for i in range(64))
    retained = dict.fromkeys(files, b"x = 1\n" + b" " * 114)
    future, sent = Future(), []
    stats = {"_scan_deadline": 100, "_prescan": (tmp_path, files, (retained,))}
    pool = _Namespace_refactor(_max_workers=1)

    def allocate(count, **kwargs):
        if count == 0:
            return budget._SPAWN_POOL
        assert count == 1
        assert budget._SPAWN_POOL is None or budget._SPAWN_POOL is pool
        budget._SPAWN_POOL = pool
        return pool

    def submit(fn, *args):
        sent.append((fn, args))
        return future

    pool.submit = submit
    monkeypatch.setattr(budget, "monotonic", lambda: 10)
    monkeypatch.setattr(budget, "_SPAWN_POOL", None)
    monkeypatch.setattr(budget, "_SPAWN_POOL_FAILURE", None)
    monkeypatch.setattr(budget, "persistent_spawn_pool", allocate)
    monkeypatch.setattr(budget, "_scan_warmup_slots", lambda *_: 1)
    monkeypatch.setattr(scan_pool, "scan_workers", lambda _: 1)
    monkeypatch.setattr(
        scan_pool,
        "spawn_scan_workers",
        lambda *_: 2 if budget.spawn_pool_running() else 4,
    )
    monkeypatch.setattr(scan_snapshot_provider, "_SPAWN_WIRE_BYTES", 2048)
    token = budget._SCAN_STATS.set(stats)
    try:
        scan_pool.warm_scan_pool(stats, (tmp_path, files, ras.prefetch_worker_model))
        assert len(sent) == 1 and sent[0][0] is ras._warm_worker_model
        assert scan_snapshot_provider._restore_scan_sources(sent[0][1][1]) == retained
        assert stats["worker_prefetch"] == "pending"
        assert state.model_in_flight(stats, dict(retained))
        assert not state.model_in_flight(stats, {**retained, files[0]: b"changed"})
        assert ras.prefetch_worker_model(tmp_path, files, retained, stats) is None
        assert ras.prefetch_python_database(tmp_path, files, retained, stats) is None
        future.set_result(True)
        assert state._resident_scan_wire(retained, 1) == stats["_resident_scan"][2]
        assert len(sent) == 1
        budget._SPAWN_POOL = None
        assert not state.model_in_flight(stats, retained)
    finally:
        budget._SCAN_STATS.reset(token)


def test_model_worker_warms_database_by_reference(tmp_path, monkeypatch):
    from concurrent.futures import Future
    from factoryline import intent_quality as iq, review_integrity as ras
    from factoryline import worker_budget as budget

    path = tmp_path / "db.py"
    raw = {path: b"import sqlite3\n"}
    submitted = []

    def submit(*args):
        submitted.append(args)
        return Future()

    pool = _Namespace_refactor(_max_workers=1, submit=submit)
    monkeypatch.setattr(budget, "_SPAWN_POOL", pool)
    monkeypatch.setattr(budget, "optimal_worker_count", lambda *a, **kw: 2)
    monkeypatch.setattr(iq, "_database_prefetch_available", lambda: True)
    wire = "a" * 64
    stats = dict(
        _resident_scan=(id(pool), ras._sources_cache_digest(raw), wire),
        _scan_deadline=budget.monotonic() + 60,
        worker_prefetch="pending",
    )
    assert ras.prefetch_python_database(tmp_path, [path], raw, stats)[0] is pool
    assert submitted == [(scan_pool._prime_resident_database, tmp_path, wire)]
    monkeypatch.setattr(budget, "optimal_worker_count", lambda *a, **kw: 1)
    assert ras.prefetch_python_database(tmp_path, [path], raw, stats) is None
    assert len(submitted) == 1


def test_worker_database_uses_pinned_trees_and_parent_rechecks_sql(
    tmp_path, monkeypatch
):
    from factoryline import context_efficiency as context, review_audits as audit
    from factoryline import runtime_audit_stateful as state, intent_quality as iq

    path = tmp_path / "db.py"
    path.write_bytes(b"import sqlite3\n")
    (tmp_path / "factory.database.json").write_text(
        '{"schema":"factory.database-context-config.v1","dialect":"sqlite","migration_order":["schema.sql"]}'
    )
    sql = tmp_path / "schema.sql"
    sql.write_text("CREATE TABLE reports (id INTEGER);")
    raw = {path: path.read_bytes()}
    trees, pins = state._spawn_snapshots(audit, raw, (path,))
    wire = "b" * 64
    monkeypatch.setattr(
        state, "_WORKER_PARSE_CACHE", {(tmp_path, wire): (raw, trees, pins)}
    )
    monkeypatch.setattr(iq, "_DB_CACHE", {})
    scan_pool._prime_resident_database(tmp_path, "c" * 64)
    assert not iq._DB_CACHE
    scan_pool._prime_resident_database(tmp_path, wire)
    assert len(iq._DB_CACHE) == 1
    sources, _, manifest, _ = audit._oracle_source_inputs(tmp_path, [path])
    inventory = context.provider_source_inventory(tmp_path, sources, manifest)

    def project():
        return context._database_workspace_context(
            tmp_path, sources, audit._security_source_bytes, inventory, trees
        )

    before = project()
    assert len(iq._DB_CACHE) == 1 and before["status"] == "COMPLETE"
    sql.write_text("CREATE TABLE reports (id INTEGER, tag TEXT);")
    after = project()
    assert len(iq._DB_CACHE) == 2
    assert after["graph_digest"] != before["graph_digest"]
    assert pins[path] == audit._oracle_tree_fingerprint(trees[path])


def test_scan_early_model_requires_exact_inventory(tmp_path):
    path = tmp_path / "module.py"
    paths = (path,)
    bundle = tmp_path, paths, ({path: bytes(31)},)

    def unexpected(*args, **kwargs):
        raise AssertionError("must not submit unverified inputs")

    for root, files in [
        (tmp_path.parent, paths),
        (tmp_path, ()),
        (tmp_path, (path, path)),
    ]:
        assert not scan_pool._prime_scan_replica(
            {}, bundle, (root, files, unexpected), 4, 8
        )
    request = tmp_path, paths, unexpected
    assert not scan_pool._prime_scan_replica({}, bundle, request, 4, 31)
    bundle[2][0][path] = None
    assert not scan_pool._prime_scan_replica({}, bundle, request, 4, 8)


def test_pending_single_replica_survives_tighter_dispatch(tmp_path, monkeypatch):
    from concurrent.futures import Future
    from factoryline import review_integrity as ras
    from factoryline import runtime_audit_stateful as state, worker_budget as budget

    files = [tmp_path / f"m{i}.py" for i in range(64)]
    retained = dict.fromkeys(files, b"x = 1\n" + b" " * 114)
    future = Future()
    pool = _Namespace_refactor(_max_workers=1, submit=lambda *_: future)
    monkeypatch.setattr(budget, "_SPAWN_POOL", pool)
    monkeypatch.setattr(budget, "_SPAWN_POOL_FAILURE", None)
    monkeypatch.setattr(scan_pool, "scan_workers", lambda _: 1)
    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: 5)
    monkeypatch.setattr(scan_snapshot_provider, "_SPAWN_WIRE_BYTES", 2048)
    stats = {"_scan_deadline": 100}
    monkeypatch.setattr(budget, "monotonic", lambda: 10)
    token = budget._SCAN_STATS.set(stats)
    try:
        assert ras.prefetch_worker_model(tmp_path, files, retained, stats) is future
        assert scan_snapshot_provider._spawn_sources(retained, 3, True) == (0, None)
        assert stats["_spawn_miss"] == "slots"
        waits = []
        monkeypatch.setattr(pool._resident_ready, "wait", waits.append)
        assert state._resident_scan_wire(retained, 1) is None
        stats["_scan_deadline"] = 35
        assert state._resident_scan_wire(retained, 1) is None
        stats["_scan_deadline"] = 42
        assert state._resident_scan_wire(retained, 2) is None
        changed = {**retained, files[0]: b"pass"}
        assert state._resident_scan_wire(changed, 1) is None
        assert waits == [5]

        def finish(seconds):
            assert seconds == 2
            future.set_result(True)

        monkeypatch.setattr(pool._resident_ready, "wait", finish)
        wire = state._resident_scan_wire(retained, 1)
        assert wire and wire == stats["_resident_scan"][2]
        assert state._resident_scan_wire(changed, 1) is None
        monkeypatch.setattr(budget, "_SPAWN_POOL", None)
        assert state._resident_scan_wire(retained, 1) is None
    finally:
        budget._SCAN_STATS.reset(token)


def test_spawn_scan_reuses_smaller_warm_pool_without_repacking(tmp_path, monkeypatch):
    from factoryline import runtime_audit_stateful as state, worker_budget as budget

    pool = _Namespace_refactor(_max_workers=1)
    monkeypatch.setattr(budget, "_SPAWN_POOL", pool)
    monkeypatch.setattr(budget, "_SPAWN_POOL_FAILURE", None)
    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: 8)
    retained = {tmp_path / f"f{i}.py": b"x = 1\n" for i in range(10)}
    jobs = [(p, (), {}, {}, None) for p in retained]
    wire = "a" * 64
    stats = {
        "_scan_deadline": budget.monotonic() + 90,
        "worker_prefetch": "ready",
        "_resident_scan": (id(pool), state._sources_cache_digest(retained), wire),
    }
    dispatched = []

    def capture(owner, chunks, local, *, max_in_flight):
        dispatched.append((owner, [chunk[1] for chunk in chunks], max_in_flight))

    monkeypatch.setattr(scan_pool, "_collect_spawned_parts", capture)
    args = jobs, tmp_path, retained, (), True, None, lambda *_: None
    token = budget._SCAN_STATS.set(stats)
    try:
        scan_pool.map_scan_jobs_spawned(*args)
        assert dispatched == [(pool, [wire, wire], 1)]
        retained[jobs[0][0]] = b"x = 2\n"
        scan_pool.map_scan_jobs_spawned(*args)
        assert dispatched[1] == (pool, [retained, retained], 1)
    finally:
        budget._SCAN_STATS.reset(token)


def test_spawn_scan_oversized_pool_preserves_active_warmup(monkeypatch, tmp_path):
    from factoryline import worker_budget as budget

    closed = []
    pool = _Namespace_refactor(_max_workers=2, shutdown=lambda **kw: closed.append(kw))
    monkeypatch.setattr(budget, "_SPAWN_POOL", pool)
    monkeypatch.setattr(budget, "_SPAWN_POOL_FAILURE", None)
    monkeypatch.setattr(scan_pool, "spawn_scan_workers", lambda *_: 4)
    monkeypatch.setattr(scan_pool, "_spawn_replica_limit", lambda *_: 1)
    retained = {tmp_path / f"f{i}.py": b"x = 1\n" for i in range(10)}
    jobs = [(p, (), {}, {}, None) for p in retained]
    dispatch = []

    def capture(chunks, jobs, retained, replicas, scan):
        dispatch.append((budget._SPAWN_POOL, len(chunks), replicas))

    monkeypatch.setattr(scan_pool, "_dispatch_spawn_chunks", capture)
    token = budget._SCAN_STATS.set({"_scan_deadline": budget.monotonic() + 90})
    try:
        scan_pool.map_scan_jobs_spawned(jobs, tmp_path, retained, (), True, None, bool)
        assert not dispatch and not closed
        assert budget._SPAWN_POOL is pool
        assert budget.spawn_pool_failure() is None
    finally:
        budget._SCAN_STATS.reset(token)


@pytest.mark.parametrize("line", [1, 2, 3])
def test_pin_causal_span_header_descent(line):
    src = (
        "@route('/users')\n"
        "def get_user(cursor, user_id):\n"
        '    """Load a user record."""\n'
        "    prefix = 'u_'\n"
        "    sql = f'SELECT * FROM t WHERE id={user_id}'\n"
        "    return cursor.execute(sql)\n"
    )
    pin = ras.pin_causal_span(
        source=src, reported_line=line, symbols=("execute", "sql")
    )
    assert pin == ras.PinnedLocation(6, 6, 6, "def_header_descent", line)


def test_pin_causal_span_def_use():
    src = (
        "def run_query(cursor, raw_id):\n"
        "    query = (\n"
        "        'SELECT * FROM orders '\n"
        "        f'WHERE id = {raw_id}'\n"
        "    )\n"
        "    return cursor.execute(query)\n"
    )
    pin = ras.pin_causal_span(source=src, reported_line=6, symbols=("query",))
    assert pin == ras.PinnedLocation(2, 6, 2, "stmt_span+def_use", 6)
    assert ras.pin_causal_span(source=src, reported_line=4).end_line == 5


@pytest.mark.parametrize(
    "target,expected",
    [
        ("app/billing.py", 6),
        ("billing.py", 5),
        ("other/billing.py", 5),
        ("app/Billing.py", 5),
    ],
)
def test_pin_causal_span_traceback(target, expected):
    src = (
        "def _assert_positive(n):\n"
        "    if n <= 0:\n"
        "        raise ValueError(n)\n\n"
        "def charge(amount, qty):\n"
        "    total = amount * qty\n"
        "    _assert_positive(total)\n"
    )
    trace = (
        "Traceback (most recent call last):\n"
        '  File "C:\\repo\\app\\billing.py", line 7, in charge\n'
        "    _assert_positive(total)\n"
        '  File "C:\\repo\\app\\billing.py", line 3, in _assert_positive\n'
        "    raise ValueError(n)\n"
        "ValueError: -5\n"
    )
    pin = ras.pin_causal_span(
        source=src, reported_line=5, target_file=target, traceback_text=trace
    )
    assert (pin.anchor_line, pin.start_line, pin.end_line) == (
        expected,
        expected,
        7 if expected == 6 else 5,
    )


def test_reanchor_confirmed_findings_guard_and_status():
    src = "def check(x):\n    if x > 0:\n" + "".join(
        f"        y = {i}\n" for i in range(30)
    )
    findings = [
        {"status": "confirmed", "line": 2, "rule": "guard.missing"},
        {"status": "dropped", "line": 1, "rule": "noise.rule"},
        {"line": 2},
        {"status": "confirmed", "verdict": "WARN", "line": 2},
        {"verdict": "BLOCK", "line": 2, "ambiguous": True},
        {"status": "confirmed", "file": "other/check.py", "line": 2},
        {"verdict": "BLOCK", "line": 2, "original_line": 1},
    ]
    out = ras.reanchor_confirmed_findings(
        findings, source=src, target_file="app/check.py"
    )
    assert out[0] == dict(
        findings[0],
        start_line=2,
        end_line=2,
        original_line=2,
        line_pin_strategy="stmt_span",
    )
    assert "original_line" not in findings[0]
    assert out[1:] == findings[1:]
    assert (
        ras.reanchor_confirmed_findings(out, source=src, target_file="app/check.py")
        == out
    )


@pytest.mark.parametrize("limit", [1, 12, 100])
def test_pin_causal_span_long_guard(limit):
    src = (
        "def check(x):\n    if (\n"
        + "        x and\n" * 30
        + "        x):\n        pass\n"
    )
    pin = ras.pin_causal_span(source=src, reported_line=2, max_span_lines=limit)
    assert (pin.start_line, pin.end_line) == (2, 1 + min(limit, 12))


@pytest.mark.parametrize(
    "body",
    [
        "    if flag:\n        key = 1\n",
        "    key = 1\n    key = 2\n",
        "    key = 1\n    def inner(key):\n        return key\n",
        "    key = 1\n    if flag:\n        return key\n",
    ],
)
def test_pin_causal_span_unproven_definition(body):
    src = "def check(flag):\n" + body + "    return key\n"
    line = len(src.splitlines())
    assert ras.pin_causal_span(source=src, reported_line=line).anchor_line == line


def test_reanchor_confirmed_findings_invalid_source_and_ambiguous_header():
    rows = [{"verdict": "BLOCK", "line": 1, "symbols": ["send"]}]
    for source in ("def broken(", "def f():\n    send(1)\n    send(2)\n"):
        assert (
            ras.reanchor_confirmed_findings(
                rows, source=source, target_file="app/check.py"
            )
            == rows
        )


def test_cached_oracle_prefetches_before_consumer_on_resume(tmp_path, monkeypatch):
    from factoryline import review_audits as audit, review_integrity as integrity

    path = tmp_path / "source.py"
    path.write_bytes(b"x = 1\n")
    files = [path]
    warm = audit._project_oracle_context(tmp_path, files)
    calls = []

    def prefetch(root, paths, sources, stats, **extra):
        assert root == tmp_path and paths == files
        assert sources == warm[3] and sources[path] == b"x = 1\n"
        assert not extra
        calls.append("prefetch")

    monkeypatch.setattr(integrity, "prefetch_worker_model", prefetch)
    monkeypatch.setattr(
        audit, "_oracle_context_cache_read", lambda _: warm[:1] + (warm[2],)
    )
    audit._project_oracle_context(tmp_path, files)
    assert not calls
    audit._project_oracle_context(
        tmp_path, files, security_snapshot_consumer=lambda *_: calls.append("consume")
    )
    assert calls == ["prefetch", "consume"]


def test_large_single_replica_bounds_model_resets_without_losing_sources(
    tmp_path, monkeypatch
):
    provider = scan_snapshot_provider
    retained = {tmp_path / f"m{i}.py": b"x=1\n" * 128 for i in range(426)}
    jobs = [(p, (), {}, {}, None) for p in retained]
    size = sum(map(len, retained.values()))
    monkeypatch.setattr(provider, "_SPAWN_WIRE_BYTES", size - 1)
    for wire in (None, "f" * 64):
        chunks = provider._spawn_scan_chunks(
            jobs,
            4,
            tmp_path,
            retained,
            (),
            True,
            {},
            tuple(retained),
            parent=True,
            resident=wire,
            replica_cap=1,
        )
        assert len(chunks) == 6
        assert {len(c[6]) for c in chunks} == {71}
        assert sorted(item[0] for c in chunks for item in c[6]) == sorted(retained)
    assert provider._scan_bucket_cap(retained, None, 2, True) == 16
    assert provider._scan_bucket_cap(retained, None, 1, False) == 16
    monkeypatch.setattr(provider, "_SPAWN_WIRE_BYTES", size)
    assert provider._scan_bucket_cap(retained, None, 1, True) == 16
    assert provider._scan_bucket_cap(retained, "f" * 64, 1, True) == 32


def test_large_resident_model_batches_bound_checkpoints_for_all_427_files(
    tmp_path, monkeypatch
):
    provider = scan_snapshot_provider
    files = {tmp_path / f"{i}.py": b"x\n" * 32 for i in range(427)}
    jobs = [(p, (), {}, {}, None) for p in files]
    limit = sum(map(len, files.values())) // 3
    monkeypatch.setattr(provider, "_SPAWN_WIRE_BYTES", limit)
    pin = "a" * 64
    chunks = provider._spawn_scan_chunks(
        jobs, 6, tmp_path, files, (), True, {}, tuple(files), parent=True, resident=pin
    )
    assert len(chunks) == 6 and all(c[1] == pin for c in chunks)
    windows = scan_pool._first_scan_window(chunks, 1)
    assert len(windows) == 9
    assert max(len(c[6]) for c in windows) <= 72
    assert sorted(item[0] for c in windows for item in c[6]) == sorted(files)
    assert all(c[1] == pin and c[5] == tuple(files) for c in windows)
    assert provider._scan_bucket_cap({"a": b"x" * (limit * 3)}, pin, 1, True) == 6


def test_scan_local_sensor_ast_batches_rebind_and_fail_back(tmp_path):
    import hashlib
    from factoryline import capability_evidence as lane, security_sensors as sensors
    from factoryline import type_intent_provider_provenance as projection
    from factoryline.review_integrity import implementation_completeness_findings

    files = {"a.py": b"import unittest.mock\nx = 1\n", "b.py": b"def run(): pass\n"}
    result = lane._local_sensor_batch(
        list(files.items()),
        sensors.scan_prompt_injection_and_bidi,
        sensors.scan_python_ast_ffi,
        sensors._cache_entry_digest,
        implementation_completeness_findings,
    )
    state = lane._SensorWindow(None, 4, 0, None)
    state.version = result[1]
    state.retain(result)
    token = lane._LOCAL_SENSORS.set(state)
    try:
        from factoryline.intent_quality import implementation_findings

        body = files["b.py"].decode()
        stub = ast.parse(body)
        stub._oracle_source_sha256 = hashlib.sha256(files["b.py"]).hexdigest()
        expected = implementation_completeness_findings("b.py", ast.parse(body), body)
        assert [row["code"] for row in expected] == ["QUALITY_EMPTY_IMPLEMENTATION"]
        assert implementation_findings("b.py", stub, body, {}) == expected
        contract = {"implementation_contract_lines": [1]}
        assert implementation_findings("b.py", stub, body, contract) == []
        name = "a.py"
        text = files[name].decode()
        tree = ast.parse(text)
        digest = tree._oracle_source_sha256 = hashlib.sha256(files[name]).hexdigest()
        assert projection._local_facts(name, digest)[:2] == (True, True)
        assert projection._local_facts(name, "0" * 64) is None
        verify = projection.projected_implementation
        calls = []

        def check(*args):
            calls.append(args[0])
            return implementation_completeness_findings(*args)

        assert verify(name, tree, text, check) == [] and not calls
        assert verify(name, tree, text + " ", check) == [] and calls == [name]
        chunk = (tmp_path, "pin", (), False, {}, (), [(tmp_path / name,)], {})
        (packet,) = projection.attach_batch_rows([chunk])

        def replay(value):
            assert value == chunk and set(lane._LOCAL_SENSORS.get().ready) == {name}
            assert projection._local_facts(name, digest)[:2] == (True, True)
            return True

        assert projection.run_batch_rows(replay, packet)
        assert lane._LOCAL_SENSORS.get() is state
        state.version = "changed"
        assert projection._local_facts(name, digest) is None
        assert verify(name, tree, text, check) == [] and calls == [name, name]
    finally:
        lane._LOCAL_SENSORS.reset(token)


def test_resident_tail_checkpoints_are_bounded_and_ordered(tmp_path):
    retained = {tmp_path / f"{i}.py": b"x=1" for i in range(43)}
    jobs = [(p, (), {}, {}, None) for p in retained]
    chunks = scan_snapshot_provider._spawn_scan_chunks(
        jobs,
        3,
        tmp_path,
        retained,
        (),
        True,
        {},
        tuple(retained),
        parent=True,
        resident="f" * 64,
        replica_cap=1,
    )
    assert [len(chunk[6]) for chunk in chunks] == [15, 14, 14]
    assert all(chunk[1] == "f" * 64 for chunk in chunks)
    assert sorted(job[0] for chunk in chunks for job in chunk[6]) == sorted(retained)


def test_sql_alias_resolver_only_visits_name_receivers():
    from factoryline import intent_quality as iq

    lookups = []

    def scoped(*_):
        lookups.append(1)
        return {"db": "django.db.connection"}

    def connection(expr):
        return iq.scoped_sql_connection_driver(
            ast.parse(expr, mode="eval").body,
            {},
            (),
            scoped,
            lambda *_: "sqlite3.connect",
        )

    def cursor(expr):
        return iq.scoped_sql_driver(
            ast.parse(expr, mode="eval").body,
            {},
            (),
            (),
            {},
            scoped,
            lambda *_: "sqlite3.connect",
            lambda *_: None,
            lambda n: n.func.attr,
        )

    assert connection("connect()") == "sqlite3"
    assert connection("42") is None
    assert cursor("connect().cursor()") == "sqlite3"
    assert cursor("42") is None
    assert cursor("logger.info()") is None
    assert cursor("obj.fetch()") is None
    assert lookups == []
    assert connection("db") == "django"
    assert cursor("db.cursor()") == "django"
    assert lookups == [1, 1]


def test_flow_binding_reuses_exact_projection_without_promoting_unproven_names(
    monkeypatch,
):
    from factoryline import review_integrity as flow

    calls = []
    original = flow._security_structural_expression

    def counted(expr, state, aliases):
        calls.append(state)
        return original(expr, state, aliases)

    monkeypatch.setattr(flow, "_security_structural_expression", counted)
    expression = ast.parse("origin", mode="eval").body
    for proven, supported, expected in (
        (True, True, 1),
        (False, True, 2),
        (True, False, 1),
    ):
        calls.clear()
        requests = flow._SecurityFlowState(
            {"origin"}, proven={"origin"} if proven else set(), path_supported=supported
        )
        state = [requests, set(), set()]
        flow._security_bind_flow_targets(expression, {"target"}, state, {})
        assert "target" in requests and "target" in state[2]
        assert ("target" in requests.proven) == (supported and proven)
        assert len(calls) == expected
    state = [flow._SecurityFlowState(), set(), {"origin"}]
    flow._security_bind_flow_targets(expression, {"target"}, state, {})
    assert "target" not in state[0] and "target" in state[2]


@pytest.mark.parametrize(
    "cpus,busy,headroom,cap,expected",
    [
        (16, 0, 4096, 8, 8),
        (8, 50, 4096, 8, 4),
        (16, 95, 4096, 8, 0),
        (16, 0, 768, 8, 4),
        (16, 0, 767, 8, 3),
        (16, 0, 4096, 1, 1),
        (1, 0, 4096, 8, 0),
    ],
)
def test_scan_local_process_budget(cpus, busy, headroom, cap, expected):
    from factoryline.capability_evidence import _sensor_slots

    profile = dict(
        effective_cpus=cpus,
        busy_percent=busy,
        worker_budget_mib=4096 + headroom,
        reserved_mib=2048,
    )
    assert _sensor_slots(profile, 426, 2048, cap) == expected
    assert _sensor_slots(dict(profile, task_slots=4), 426, 2048, cap) == 0
    assert _sensor_slots(dict(profile, override=1), 426, 2048, cap) <= 1


def test_resident_dispatch_does_not_override_short_tails_or_repack(monkeypatch):
    from factoryline import audit_action_refs as owner, worker_budget as budget
    from factoryline import runtime_audit_integrity as admission

    monkeypatch.setattr(owner, "spawn_scan_workers", lambda *_: 1)
    monkeypatch.setattr(owner, "_can_fork", lambda: False)
    monkeypatch.setattr(budget, "spawn_pool_running", lambda: True)
    wire = "f" * 64
    monkeypatch.setattr(admission, "ready_scan_capacity", lambda *_: wire)
    choose = admission.scan_parallel_admission
    for n in (1, 2, 3):
        assert choose(owner, range(n), 1 << 20, {}) == (1, None)
    assert choose(owner, range(4), owner._SPAWN_SCAN_WARM_BYTES - 1, {}) == (1, None)
    assert choose(owner, range(4), 1 << 20, {}) == (2, wire)
    monkeypatch.setattr(owner, "_can_fork", lambda: True)
    assert choose(owner, range(4), 1 << 20, {}) == (1, None)


def test_ready_scan_capacity_preserves_only_a_bound_resident(monkeypatch):
    from factoryline.runtime_audit_integrity import ready_scan_capacity
    from factoryline import worker_budget as budget

    monkeypatch.setattr(budget, "_SPAWN_POOL", _Namespace_refactor(_max_workers=1))
    monkeypatch.setattr(budget, "monotonic", lambda: 10)
    monkeypatch.delenv("FACTORY_SCAN_WORKERS", raising=False)
    profile = dict(
        effective_cpus=16, worker_budget_mib=3517, reserved_mib=2048, busy_percent=34
    )
    monkeypatch.setattr(budget, "cpu_kernel_profile", lambda: profile)
    stats = {"_scan_deadline": 40, "_resident_scan": ("bound",)}

    def ready(match=True):
        return ready_scan_capacity(budget, stats, {}, lambda _, n: match and n == 1)

    assert ready() and not ready(False)
    for key, value in (
        ("override", 1),
        ("effective_cpus", 1),
        ("busy_percent", 85),
        ("worker_budget_mib", 2815),
    ):
        with monkeypatch.context() as m:
            m.setitem(profile, key, value)
            assert not ready()
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "1")
    assert not ready()
    monkeypatch.delenv("FACTORY_SCAN_WORKERS")
    stats["_scan_deadline"] = 39.9
    assert not ready()


def test_scan_local_sensor_result_parity_and_drift(tmp_path):
    from factoryline import capability_evidence as lane, security_sensors as sensors

    raw = b"import ctypes as ct\ndef copy(user_buf):\n    ct.memmove(0, user_buf, 1)\n"
    name = "bridge.py"
    path = tmp_path / name
    result = lane._local_sensor_batch(
        [(name, raw)],
        sensors.scan_prompt_injection_and_bidi,
        sensors.scan_python_ast_ffi,
        sensors._cache_entry_digest,
    )
    expected = sensors.enterprise_security_findings(path, name, None, raw.decode())
    assert expected
    state = lane._SensorWindow(None, 2, 0, None)
    state.retain(result)
    token = lane._LOCAL_SENSORS.set(state)
    try:
        assert (
            lane.local_sensor_findings(path, name, None, raw.decode(), sensors)
            == expected
        )
        assert state.used == {result[0]}
        state.retain(result)
        assert lane.local_sensor_findings(path, name, None, "x = 1", sensors) == []
        assert (
            lane.local_sensor_findings(path, name, None, raw.decode(), sensors)
            == expected
        )
        pid, tag, ((_, digest, _),) = result
        state.used.clear()
        for version, payload in (("old", b"[]"), (tag, b"[{}]"), (tag, b"?")):
            state.retain((pid, version, [(name, digest, payload)]))
            assert (
                lane.local_sensor_findings(path, name, None, raw.decode(), sensors)
                == expected
            )
            assert not state.used
    finally:
        lane._LOCAL_SENSORS.reset(token)


def test_cache_prep_indexes_once_and_leaves_full_checks_to_foreground(
    tmp_path, monkeypatch
):
    from unittest.mock import Mock
    from factoryline import security_sensors as sensors, worker_budget as budget
    from factoryline.security_sensors import core, fast_checks

    (tmp_path / ".factory").mkdir()
    files = [tmp_path / "alpha.py", tmp_path / "beta.js"]
    for path in files:
        path.write_text("value = 1\n", encoding="utf8")
    path = fast_checks._sensor_cache_path(tmp_path)
    extra = Mock(wraps=sensors.scan_enterprise_source)
    js = Mock(wraps=core.add_js_credential_findings)
    monkeypatch.setattr(sensors, "scan_enterprise_source", extra)
    monkeypatch.setattr(core, "add_js_credential_findings", js)
    built = []
    budget.prepare_file_cache(
        tmp_path,
        fast_checks._sensor_cache_path,
        lambda root: built.append(fast_checks._sensor_section(root)),
    )
    assert built == [({"state": "INDEX_ONLY"}, [])]
    extra.assert_not_called()
    js.assert_not_called()
    hit = core.scan_tree(tmp_path, files=files, cache_path=path)
    assert hit.pop("cache_hits") == 2
    assert extra.call_count == 2 and js.call_count == 1
    cold = core.scan_tree(tmp_path, files=files)
    assert cold.pop("cache_hits") == 0 and cold == hit


def test_cache_prep_is_optional_single_slot_and_restores_state(tmp_path):
    from factoryline import worker_budget as budget

    cache = tmp_path / "cache"
    previous = budget._SCAN_STATS.get()
    seen = []

    def prepare(root):
        seen.append((root, budget.optimal_worker_count("io_bound", items=70)))
        raise OSError("cache unavailable")

    with pytest.raises(OSError, match="cache unavailable"):
        budget.prepare_file_cache(tmp_path, lambda _: cache, prepare)
    assert budget._SCAN_STATS.get() is previous
    cache.touch()
    budget.prepare_file_cache(tmp_path, lambda _: cache, prepare)
    budget.prepare_file_cache(tmp_path, lambda _: None, prepare)
    assert seen == [(tmp_path, 1)]


@pytest.mark.parametrize(
    "flag", [None, "changed_default", "partition", "sarif", "no_fast_checks"]
)
def test_cache_prep_scoped_to_foreground_workspace(flag, monkeypatch):
    from argparse import Namespace
    from factoryline import cli_first_lap as cli

    def analyze(args, stats, *_):
        assert ("_cache_prep" in stats) == (flag is None)
        raise ValueError("stop after scheduling")

    monkeypatch.setattr(cli.cli_scan_scope, "analyze", analyze)
    stats = {"_scan_deadline": 15}
    with pytest.raises(ValueError, match="stop after scheduling"):
        cli._local_analysis(Namespace(**({flag: True} if flag else {})), stats)
    assert stats == {"_scan_deadline": 15}


@pytest.mark.parametrize("ready_first", [True, False])
def test_cache_prep_waits_for_analysis_and_drained_local_workers(
    tmp_path, monkeypatch, ready_first
):
    from concurrent.futures import Future
    from factoryline import capability_evidence as lane, worker_budget as budget

    calls = []

    def submit(fn, *args):
        calls.append(fn)
        future = Future()
        future.set_result((321, "tag", []))
        return future

    retired = []
    pool = _Namespace_refactor(
        submit=submit, shutdown=lambda **k: retired.append("local")
    )

    def single_slot(count, *, mp_context):
        assert retired == ["local"]
        assert count == 1 and mp_context.get_start_method() == "spawn"
        return _Namespace_refactor(
            submit=submit, shutdown=lambda **k: retired.append("cache")
        )

    monkeypatch.setattr(lane, "ProcessPoolExecutor", single_slot)
    monkeypatch.setattr(budget, "_SPAWN_POOL", _Namespace_refactor(_max_workers=1))
    monkeypatch.setattr(
        budget, "cpu_kernel_profile", lambda: {"io_bound": 8, "process_pool": 6}
    )
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "8")
    path = tmp_path / "cache"
    cache = (budget, tmp_path, lambda _: path, object())
    state = lane._SensorWindow(pool, 4, lane.time.monotonic() + 60, None)
    if ready_first:
        state.analysis.set()

    def ready(timeout):
        assert calls == [lane._local_sensor_batch] * 5
        assert retired == ["local"] and state.pool is None
        return True

    if not ready_first:
        monkeypatch.setattr(state.analysis, "wait", ready)
    state.run(iter(range(1, 6)), (), cache)
    assert calls == [lane._local_sensor_batch] * 5 + [budget.prepare_file_cache]
    assert retired == ["local", "cache"] and state.pool is None
    calls.clear()
    state = lane._SensorWindow(pool, 4, lane.time.monotonic() + 60, None)
    state.analysis.set()
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "2")
    state.prime(cache, set())
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "8")
    path.touch()
    state.prime(cache, set())
    path.unlink()
    state.deadline = lane.time.monotonic() + 29
    state.prime(cache, set())
    state.deadline += 60
    state.cancel.set()
    state.prime(cache, set())
    assert not calls


def test_drained_window_does_not_restart_after_close(tmp_path, monkeypatch):
    from factoryline import capability_evidence as lane, worker_budget as budget

    events = []
    worker = _Namespace_refactor(shutdown=lambda **kw: events.append("retired"))
    window = lane._SensorWindow(worker, 4, lane.time.monotonic() + 60, events.append)

    def locate(root):
        window.cancel.set()
        window.stop_once()
        return root / "unused"

    monkeypatch.setattr(budget, "optimal_worker_count", lambda *a, **k: 8)
    monkeypatch.setattr(budget, "_SPAWN_POOL", None)
    monkeypatch.setattr(
        lane, "ProcessPoolExecutor", lambda *a, **k: events.append("new")
    )
    window.analysis.set()
    window.run(iter(()), (), (budget, tmp_path, locate, object()))
    assert events == ["retired"]
    assert window.cancel.is_set() and window.pool is None


def test_cache_worker_fingerprint_preserves_sequence_order_and_sorts_sets():
    from factoryline.capability_evidence import _stable_const_repr as encode

    assert encode([2, 1]) == "list([\"('int', 2)\", \"('int', 1)\"])"
    assert encode({2, 1}) == "set([\"('int', 1)\", \"('int', 2)\"])"
    assert encode({"key": object()}) is None
    assert encode((object(),)) is None


def test_retire_only_exclusive_pool_during_concurrent_borrow(monkeypatch):
    from threading import current_thread
    from factoryline import worker_budget as budget

    owner = (123, object())
    pool = _Namespace_refactor(
        _pending_work_items={}, _scan_owner=(owner, current_thread())
    )
    monkeypatch.setattr(budget, "_SPAWN_POOL", pool)
    token = budget._SCAN_PROGRESS.set(tuple(list(owner)))
    try:
        assert budget.persistent_spawn_pool(1) is pool
        budget._SCAN_PROGRESS.set(owner)
        budget.retire_spawn_pool(idle=True)
        assert budget._SPAWN_POOL is pool and pool._scan_owner is None
    finally:
        budget._SCAN_PROGRESS.reset(token)


@pytest.mark.parametrize("resident", [False, True])
def test_retire_only_after_concurrent_submission(tmp_path, monkeypatch, resident):
    from concurrent.futures import ThreadPoolExecutor
    from contextvars import copy_context
    from threading import current_thread, Event
    from factoryline import intent_quality, worker_budget as budget

    acquired, resume = Event(), Event()
    owner = (123, object())
    pool = _Namespace_refactor(
        _pending_work_items={}, _max_workers=1, _scan_owner=(owner, current_thread())
    )
    monkeypatch.setattr(budget, "_SPAWN_POOL", pool)
    monkeypatch.setattr(budget, "optimal_worker_count", lambda *a, **kw: 2)
    monkeypatch.setattr(intent_quality, "_database_prefetch_available", lambda: True)

    def submit(*args):
        acquired.set()
        assert resume.wait(5)
        return True

    def borrow():
        if not resident:
            return budget.persistent_spawn_pool(1).submit()
        stats = {"_resident_scan": (id(pool), None, "a" * 64)}
        retained = {tmp_path / "model.py": b"import sqlite3"}
        return scan_pool.queue_resident_database(tmp_path, retained, stats)[1]

    pool.submit = submit
    with ThreadPoolExecutor(1) as threads:
        token = budget._SCAN_PROGRESS.set(owner)
        try:
            task = threads.submit(copy_context().run, borrow)
            assert acquired.wait(5)
            budget.retire_spawn_pool(idle=True)
            assert budget._SPAWN_POOL is pool
        finally:
            resume.set()
            budget._SCAN_PROGRESS.reset(token)
        assert task.result()


def test_retire_only_idle_owned_model_before_fast_checks(monkeypatch):
    from threading import current_thread
    from factoryline import worker_budget as budget

    stopped = []
    pool = _Namespace_refactor(
        _pending_work_items={1: True},
        _scan_owner=object(),
        shutdown=lambda **kw: stopped.append(kw),
    )
    monkeypatch.setattr(budget, "_SPAWN_POOL", pool)
    monkeypatch.setattr(budget, "_SPAWN_POOL_FAILURE", None)
    token = budget._SCAN_PROGRESS.set((123, object()))
    try:
        budget.retire_spawn_pool(idle=True)
        pool._pending_work_items.clear()
        budget.retire_spawn_pool(idle=True)
        assert budget._SPAWN_POOL is pool
        pool._scan_owner = budget._SCAN_PROGRESS.get(), current_thread()
        pool._pending_work_items[1] = True
        budget.retire_spawn_pool(idle=True)
        assert budget._SPAWN_POOL is pool
        pool._pending_work_items.clear()
        budget.retire_spawn_pool(idle=True)
        assert budget._SPAWN_POOL is None and not budget.spawn_pool_failure()
        assert stopped == [{"wait": True, "cancel_futures": True}]
    finally:
        budget._SCAN_PROGRESS.reset(token)


@pytest.mark.parametrize("shutdown_failed", [False, True])
def test_retire_only_owned_model_overlaps_checks_and_joins(
    monkeypatch, shutdown_failed
):
    from threading import current_thread, Event
    from factoryline import cli_scan_scope, worker_budget as budget

    started, checked, joined = Event(), Event(), Event()

    def shutdown(*, wait, cancel_futures):
        assert wait and cancel_futures
        started.set()
        assert checked.wait(5)
        joined.set()
        if shutdown_failed:
            raise RuntimeError("worker cleanup failed")

    def attach(result, args):
        assert started.wait(5)
        assert not budget.spawn_pool_running()
        result["checked"] = True
        checked.set()

    owner = (123, lambda event: None)
    pool = _Namespace_refactor(
        _pending_work_items={}, _scan_owner=(owner, current_thread()), shutdown=shutdown
    )
    monkeypatch.setattr(budget, "_SPAWN_POOL", pool)
    token = budget._SCAN_PROGRESS.set(owner)
    try:
        params = _Namespace_refactor(), {}, lambda args: {}, attach
        if shutdown_failed:
            with pytest.raises(RuntimeError, match="worker cleanup failed"):
                cli_scan_scope.analyze(*params)
        else:
            assert cli_scan_scope.analyze(*params) == {"checked": True}
        assert joined.is_set()
    finally:
        budget._SCAN_PROGRESS.reset(token)


def test_scan_sensor_batches_bounded(tmp_path):
    from factoryline import capability_evidence as lane

    files = {tmp_path / f"m{i}.py": b"a" * max(1, i * 4096) for i in range(40)}
    batches = list(lane._sensor_batches(tmp_path, files))
    assert len(batches) > 1
    assert all(
        len(b) <= 12 and sum(len(raw) for _, raw in b) <= 512 * 1024 for b in batches
    )
    assert {tmp_path / name: raw for b in batches for name, raw in b} == files


def test_local_sensor_spawned_parity_and_early_retirement(tmp_path, monkeypatch):
    import os
    import threading
    import time
    from factoryline import capability_evidence as lane, review_integrity as owner
    from factoryline import security_sensors as sensors, worker_budget as budget

    retired = threading.Event()
    profile = dict(effective_cpus=8, worker_budget_mib=8192, reserved_mib=2048)
    monkeypatch.setattr(budget, "cpu_kernel_profile", lambda: profile)
    monkeypatch.setattr(budget, "_SPAWN_POOL", None)
    monkeypatch.setattr(budget, "spawn_pool_failure", lambda: None)
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "2")
    original = ProcessPoolExecutor.shutdown

    def observe(pool, *args, **kwargs):
        original(pool, *args, **kwargs)
        retired.set()

    monkeypatch.setattr(ProcessPoolExecutor, "shutdown", observe)
    raw = b"import ctypes as ct\ndef copy(user_buf):\n    ct.memmove(0, user_buf, 1)\n#"
    raw += b"x" * 16384
    files = {tmp_path / f"b{i}.py": raw for i in range(64)}
    stats = {"_scan_deadline": time.monotonic() + 60}
    with owner.model_warmup_scope():
        with monkeypatch.context() as drift:
            drift.setattr(sensors, "_ENTERPRISE_RULESET_SHA256", "parent-only")
            lane.prepare_local_sensors(tmp_path, files, stats, owner, sensors)
            state = lane._LOCAL_SENSORS.get()
            assert state.slots == stats["sensor_slots"] == 2
            assert retired.wait(20), "workers must retire before the parent exits"
            assert len(state.ready) == len(files)
            assert lane._take_sensor_rows(state, "b0.py", raw.decode(), sensors) is None
            assert not state.used
        for path in files:
            hits = sensors.enterprise_security_findings(
                path, path.name, None, raw.decode()
            )
            assert (
                hits
                and lane.local_sensor_findings(
                    path, path.name, None, raw.decode(), sensors
                )
                == hits
            )
        assert state.used and os.getpid() not in state.used
    assert lane._LOCAL_SENSORS.get() is None
    assert stats["sensor_processes"] == len(state.used)


def test_local_sensor_delayed_workers_stop_only_owned_pool(monkeypatch):
    import threading
    import time
    from factoryline import capability_evidence as lane, review_integrity as owner

    spawned = threading.Event()
    submitted, stopped = [], []
    pool = ProcessPoolExecutor(2, mp_context=multiprocessing.get_context("spawn"))
    submit = pool.submit

    def delay(*args):
        task = submit(time.sleep, 60)
        submitted.append(task)
        if len(submitted) == 2:
            spawned.set()
        return task

    def stop(executor):
        stopped.append(executor)
        owner._ScanDrainTimeout().stop_workers(executor)

    monkeypatch.setattr(pool, "submit", delay)
    window = lane._SensorWindow(pool, 2, time.monotonic() + 60, stop)
    batches = iter([[("test.py", b"x = 1")]] * 100)
    thread = threading.Thread(target=window.run, args=(batches, ()), daemon=True)
    token = lane._LOCAL_SENSORS.set(window)
    try:
        thread.start()
        assert spawned.wait(10)
        deadline = time.monotonic() + 5
        while (
            not any(job.running() for job in submitted) and time.monotonic() < deadline
        ):
            time.sleep(0.01)
        assert any(job.running() for job in submitted)
        start = time.monotonic()
    finally:
        lane._finish_sensors(window, thread, token, {})
    assert time.monotonic() - start < 5
    window.stop_once()
    assert lane._LOCAL_SENSORS.get() is None and not window.ready
    assert stopped == [pool] and len(submitted) == 2


def test_local_sensor_budget_shared_with_model_workers(tmp_path, monkeypatch):
    from factoryline import capability_evidence as lane, worker_budget as budget

    files = {tmp_path / f"f{i}.py": b"x" * 8192 for i in range(128)}
    profile = dict(effective_cpus=8, worker_budget_mib=8192, reserved_mib=2048)
    monkeypatch.setattr(budget, "cpu_kernel_profile", lambda: profile)
    monkeypatch.setattr(budget, "spawn_pool_failure", lambda: None)
    monkeypatch.setattr(budget, "_SPAWN_POOL", _Namespace_refactor(_max_workers=2))
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "8")
    assert lane._local_sensor_slots(files, {}, budget) == 5
    profile["effective_cpus"] = 16
    monkeypatch.setattr(budget, "_SPAWN_POOL", _Namespace_refactor(_max_workers=1))
    for cap in (4, 8):
        monkeypatch.setenv("FACTORY_SCAN_WORKERS", str(cap))
        assert lane._local_sensor_slots(files, {}, budget) == cap - 1
    profile["effective_cpus"] = 8
    monkeypatch.setattr(budget, "_SPAWN_POOL", _Namespace_refactor(_max_workers=2))
    profile["override"] = 4
    assert lane._local_sensor_slots(files, {}, budget) == 2
    profile["busy_percent"] = 75
    assert lane._local_sensor_slots(files, {}, budget) == 0
    profile["busy_percent"] = 0
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "2")
    assert lane._local_sensor_slots(files, {}, budget) == 0
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "8")
    profile["worker_budget_mib"] = 2048 + 3 * 512 + 191
    assert lane._local_sensor_slots(files, {}, budget) == 0
    monkeypatch.setattr(budget, "spawn_pool_failure", lambda: "failed")
    profile["worker_budget_mib"] = 8192
    assert lane._local_sensor_slots(files, {}, budget) == 0


def test_local_sensor_result_budget_and_failed_batch_keep_cold_path(
    tmp_path, monkeypatch
):
    from concurrent.futures import Future
    import time
    from factoryline import capability_evidence as lane, security_sensors as sensors

    name = "sample.py"
    text = "# " + chr(0x202E) + "hidden"
    batch = [(name, text.encode())]
    checks = (
        sensors.scan_prompt_injection_and_bidi,
        sensors.scan_python_ast_ffi,
        sensors._cache_entry_digest,
    )
    monkeypatch.setattr(lane, "_SENSOR_BATCH_BYTES", 80)
    assert not lane._local_sensor_batch(batch, *checks)[2]
    monkeypatch.setattr(lane, "_SENSOR_RESULT_BYTES", 80)
    failed = Future()
    failed.set_exception(RuntimeError("worker interrupted"))
    retired = []
    pool = _Namespace_refactor(
        submit=lambda *args: failed, shutdown=lambda **kw: retired.append(kw)
    )
    window = lane._SensorWindow(pool, 2, time.monotonic() + 10, None)
    window.run(iter([batch]), checks)
    assert retired == [dict(wait=False, cancel_futures=True)]
    rows = [(f"{letter}.py", b"x" * 32, b"[]") for letter in "abc"]
    window.retain((5, "test", rows))
    assert window.remaining == 0 and set(window.ready) == {"a.py", "b.py"}
    token = lane._LOCAL_SENSORS.set(window)
    try:
        hits = lane.local_sensor_findings(tmp_path / name, name, None, text, sensors)
        assert hits and hits[0]["code"] == "AI-BIDI-001" and not window.used
    finally:
        lane._LOCAL_SENSORS.reset(token)
