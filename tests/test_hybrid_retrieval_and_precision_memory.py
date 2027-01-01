"""Regression tests for hybrid retrieval, precision memory and calibrated routing."""

from __future__ import annotations

import subprocess
import sys
import time

import pytest

from factoryline import hybrid_retrieval as hr
from factoryline import precision_memory as pm
from factoryline.continuity import ContinuityPrincipal, ContinuityStore


@pytest.mark.parametrize(
    ("relative", "expected"),
    [
        ("tests/fixtures/test_sample.py", "fixture"),
        (r"tests\test_module.py", "test"),
        ("src/conftest.py", "test"),
        ("src/test_config.py", "test"),
        ("src/config_test.py", "test"),
        ("src/app.spec.mtsx", "test"),
        ("src/app.test.cjs", "test"),
        ("docs/test_sample.py", "test"),
        ("generated/docs/example.py", "docs"),
        ("generated/example.py", "generated"),
        ("src/example.generated.js", "generated"),
        ("src/readme.rst", "docs"),
        ("tests/../fixtures/keys.py", "product"),
        ("/tests/config.py", "product"),
        ("C:/tests/config.py", "product"),
        ("src/testimony.py", "product"),
        ("src/example.spec.ts.bak", "product"),
    ],
)
def test_file_role_precedence(relative, expected):
    assert pm.file_role(relative) == expected


@pytest.mark.parametrize(
    ("path", "decorator", "key", "expected"),
    [
        ("tests/conftest.py", "@pytest.fixture", "test key", True),
        ("fixtures/keys.py", "@pytest.fixture", "test-key", True),
        ("tests/test_config.py", "@pytest.fixture", "test_key", True),
        ("src/config.py", "@pytest.fixture", "test_key", False),
        ("tests/helpers.py", "@pytest.fixture", "test_key", False),
        ("tests/conftest.py", "", "test key", False),
        ("tests/conftest.py", "@pytest.fixture", "test key extra", False),
    ],
)
def test_fixture_secret_key_requires_isolated_fixture(path, decorator, key, expected):
    import ast

    from factoryline import review_audits, source_provenance

    tree = ast.parse(
        f"import pytest\n{decorator}\ndef config():\n    SECRET_KEY = {key!r}\n"
    )
    function = tree.body[1]
    assignment = function.body[0]
    function._security_parent = tree
    assignment._security_parent = function
    assert (
        source_provenance.fixture_secret_key(
            review_audits, path, assignment, assignment.targets[0]
        )
        is expected
    )


def test_bind_product_imports_tracks_only_reachable_fixtures(tmp_path):
    from factoryline.source_provenance import bind_product_imports

    def imports(*targets):
        return {"captured_imports": {name: (name, None) for name in targets}}

    facts = {
        "app.py": imports("tests/helper.py", "missing.py"),
        "tests/helper.py": imports("fixtures/key.py"),
        "fixtures/key.py": imports("tests/helper.py"),
        "tests/unrelated.py": imports("fixtures/unused.py"),
        "fixtures/unused.py": {},
    }
    bind_product_imports(
        tmp_path, {tmp_path / name: value for name, value in facts.items()}
    )
    assert facts["tests/helper.py"]["product_consumer"] == "app.py"
    assert facts["fixtures/key.py"]["product_consumer"] == "tests/helper.py"
    assert "product_consumer" not in facts["tests/unrelated.py"]
    assert "product_consumer" not in facts["fixtures/unused.py"]


# ---------------------------------------------------------------- chunking


def test_form_feed_does_not_shift_line_numbers():
    source = "x = 1\n\x0c\ndef target():\n    return 2\n"
    chunks = hr.chunk_python("m.py", source)
    target = next(c for c in chunks if c.symbol == "target")
    assert (target.start_line, target.end_line) == (3, 4)
    assert (
        len(source.splitlines()) != len(source.split("\n")) - 1
    )  # splitlines would drift


def test_decorators_stay_attached_and_round_trip_is_verbatim():
    source = "import os\n\n@a\n@b(1)\ndef f():\n    pass\n\nclass C:\n    def m(self):\n        return 1\n"
    chunks = hr.chunk_python("m.py", source)
    f = next(c for c in chunks if c.symbol == "f")
    assert f.start_line == 3 and f.text.startswith("@a\n@b(1)\ndef f")
    assert "\n".join(c.text for c in chunks) == source
    assert [c.start_line for c in chunks] == sorted(c.start_line for c in chunks)


def test_large_class_splits_into_methods_and_still_round_trips():
    methods = "".join(
        f"    def m{i}(self):\n        return {'x' * 80!r}\n" for i in range(60)
    )
    source = f"class Big:\n    '''doc'''\n{methods}"
    chunks = hr.chunk_python("big.py", source, max_chars=500)
    assert any(c.symbol == "Big.m0" for c in chunks)
    assert "\n".join(c.text for c in chunks) == source


def test_lone_carriage_return_fails_closed_and_crlf_round_trips():
    with pytest.raises(hr.HybridIndexError) as exc:
        hr.chunk_python("m.py", "x = 1\ry = 2\n")
    assert exc.value.code == "E_LONE_CARRIAGE_RETURN"
    crlf = "x = 1\r\ndef f():\r\n    return 1\r\n"
    assert "\n".join(c.text for c in hr.chunk_python("m.py", crlf)) == crlf


def test_ast_subtree_hash_ignores_comments_and_whitespace_but_not_code():
    a = hr.chunk_python("m.py", "def f(x):\n    return x + 1\n")[0]
    b = hr.chunk_python("m.py", "def f(x):  # note\n\n    return x   +   1\n")[0]
    c = hr.chunk_python("m.py", "def f(x):\n    return x + 2\n")[0]
    assert a.ast_subtree_hash == b.ast_subtree_hash != c.ast_subtree_hash


def test_identifier_tokens_split_camel_snake_and_dotted():
    tokens = hr.identifier_tokens("handle_userAuth os.path HTTPServer")
    assert {"handle_userauth", "handle", "user", "auth", "http", "server"} <= set(
        tokens
    )


def test_damped_rrf_uses_k60_weights():
    fused = dict(hr.fuse_rankings(([1, 2], [2], [3])))
    assert fused[2] == pytest.approx(0.55 / 62 + 0.30 / 61)
    assert fused[1] == pytest.approx(0.55 / 61)
    assert fused[3] == pytest.approx(0.15 / 61)


def test_embedding_is_deterministic_and_normalized():
    import numpy as np

    a, b = hr.embed_text("parse_config loader"), hr.embed_text("parse_config loader")
    assert np.array_equal(a, b) and float(np.linalg.norm(a)) == pytest.approx(1.0)


# ---------------------------------------------------------------- index


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _repo(tmp_path, files):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, newline="\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")
    return repo


def test_hybrid_query_finds_symbol_identifier_and_error_code(tmp_path):
    repo = _repo(
        tmp_path,
        {
            "auth.py": "def handle_userAuth(token):\n    return verify(token)\n",
            "errors.py": "def fail():\n    raise RuntimeError('E_TOKEN_EXPIRED_4711')\n",
            "other.py": "def unrelated():\n    return 0\n",
        },
    )
    index = hr.HybridIndex(repo, "tenant-a", "repo-a")
    index.sync()
    assert index.query("user auth")[0]["symbol"] == "handle_userAuth"
    assert index.query("TOKEN_EXPIRED_47")[0]["rel_path"] == "errors.py"
    assert all("text" not in hit for hit in index.query("auth"))


def test_tombstones_mask_head_for_edit_rename_and_delete(tmp_path):
    repo = _repo(
        tmp_path,
        {
            "a.py": "def ghost_alpha():\n    return 1\n",
            "b.py": "def ghost_beta():\n    return 2\n",
            "c.py": "def ghost_gamma():\n    return 3\n",
        },
    )
    index = hr.HybridIndex(repo, "t", "s")
    index.sync()
    (repo / "a.py").write_text("def fresh_alpha():\n    return 1\n", newline="\n")
    _git(repo, "mv", "b.py", "renamed.py")
    (repo / "c.py").unlink()
    stats = index.sync()
    assert stats["tombstones"] >= 4
    symbols = {
        h["symbol"]
        for q in ("ghost alpha", "ghost beta", "ghost gamma", "fresh alpha")
        for h in index.query(q, k=20)
    }
    assert "ghost_alpha" not in symbols and "ghost_gamma" not in symbols
    assert "fresh_alpha" in symbols
    beta = [h for h in index.query("ghost beta", k=20) if h["symbol"] == "ghost_beta"]
    assert [h["rel_path"] for h in beta] == ["renamed.py"] and beta[0][
        "tier"
    ] == "delta"


def test_incremental_ten_file_delta_is_fast_and_reuses_unchanged(tmp_path, monkeypatch):
    files = {f"pkg/m{i}.py": f"def f{i}(x):\n    return x + {i}\n" for i in range(40)}
    repo = _repo(tmp_path, files)
    index = hr.HybridIndex(repo, "t", "s")
    index.sync()
    for i in range(10):
        (repo / f"pkg/m{i}.py").write_text(
            f"def f{i}(x):\n    return x + {i}\n\ndef g{i}():\n    return {i}\n",
            newline="\n",
        )
    calls = []
    git = hr._git

    def record(root, command, *args, **kwargs):
        calls.append(command)
        return git(root, command, *args, **kwargs)

    monkeypatch.setattr(hr, "_git", record)
    started = time.perf_counter()
    stats = index.sync()
    elapsed = time.perf_counter() - started
    assert sorted(calls) == ["ls-tree", "status"]
    assert stats["head"]["reindexed_files"] == 0
    assert stats["delta"]["reindexed_files"] == 10
    # Per file: f(), the blank gap and the trailing empty line keep their
    # chunk hashes and reuse vectors; only the new g() is embedded.
    assert stats["delta"]["reused_vectors"] == 30
    assert (
        elapsed < 2.0
    )  # bounded on slow CI; the measured local figure is reported separately


def test_incremental_head_revalidates_both_git_and_the_stored_partition(tmp_path):
    repo = _repo(tmp_path, {"a.py": "def first(): return 1\n"})
    index = hr.HybridIndex(repo, "t", "s")
    first = index.sync()["head"]["root_sha256"]
    other = hr.HybridIndex(repo, "t", "s")
    other.sync_tier("head", {"extra.py": b"x = 3\n"}, ())
    repaired = index.sync()["head"]
    assert repaired["root_sha256"] == first and repaired["removed_files"] == 1
    (repo / "a.py").write_text("def second(): return 2\n", newline="\n")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-qm", "second")
    committed = index.sync()
    assert committed["head"]["root_sha256"] != first
    assert committed["head"]["reindexed_files"] == 1 and not committed["tombstones"]
    assert index.query("second")[0]["symbol"] == "second"


def test_partitions_are_physically_isolated(tmp_path):
    repo = _repo(tmp_path, {"a.py": "def shared_secret_symbol():\n    return 1\n"})
    a = hr.HybridIndex(repo, "tenant-a", "scope")
    b = hr.HybridIndex(repo, "tenant-b", "scope")
    a.sync()
    assert a.path != b.path
    assert b.query("shared secret symbol") == []


def test_partition_mismatch_fails_closed(tmp_path):
    repo = _repo(tmp_path, {"a.py": "x = 1\n"})
    index = hr.HybridIndex(repo, "t", "s")
    index.sync()
    impostor = hr.HybridIndex(repo, "other", "s")
    impostor.path = index.path
    with pytest.raises(hr.HybridIndexError) as exc:
        impostor.query("x")
    assert exc.value.code == "E_PARTITION_MISMATCH"


def test_porcelain_parser_includes_rename_origin():
    raw = b" M a.py\0R  new.py\0old.py\0 D gone.py\0?? new_file.py\0"
    assert hr.parse_porcelain_z(raw) == {
        "a.py",
        "new.py",
        "old.py",
        "gone.py",
        "new_file.py",
    }


# ---------------------------------------------------------------- precision memory


def _principals(tenant="t"):
    purposes = tuple(sorted(set(pm.PRECISION_PURPOSES.values())))
    writer = ContinuityPrincipal("dev", tenant, ("writer",), purposes)
    promoter = ContinuityPrincipal("reviewer", tenant, ("promoter",), purposes)
    reader = ContinuityPrincipal("ci", tenant, ("reader",), purposes)
    return writer, promoter, reader


def _waived_workspace(tmp_path, *, promote=True):
    root = tmp_path / "ws"
    root.mkdir()
    (root / "config.py").write_text(
        "def from_pyfile(filename):\n    d = {}\n    exec(compile(open(filename).read(), filename, 'exec'), d)\n    return d\n"
    )
    db = tmp_path / "continuity.sqlite3"
    store = ContinuityStore(db)
    writer, promoter, reader = _principals()
    result = pm.dismiss_finding(
        store,
        writer,
        root=root,
        scope_ref="repo",
        rule_id="SECURITY_DYNAMIC_EXECUTION",
        rel_path="config.py",
        line=3,
        reason_class="framework_idiom",
        evidence_refs=["review:flask-from_pyfile"],
    )
    assert result["effective"] is False
    if promote:
        store.promote(
            promoter, "t", result["record"]["record_id"], reason="reviewed loader idiom"
        )
    finding = {"code": "SECURITY_DYNAMIC_EXECUTION", "path": "config.py", "line": 3}
    return root, db, reader, finding


def test_promoted_waiver_suppresses_exact_ast_match(tmp_path):
    root, db, reader, finding = _waived_workspace(tmp_path)
    result = pm.apply_precision_memory(
        root, [finding], db_path=db, principal=reader, scope_ref="repo"
    )
    assert result["kept"] == [] and len(result["suppressed"]) == 1
    assert "exec" not in str(result["suppressed"])  # only hashes and locations


def test_draft_waiver_has_no_effect(tmp_path):
    root, db, reader, finding = _waived_workspace(tmp_path, promote=False)
    result = pm.apply_precision_memory(
        root, [finding], db_path=db, principal=reader, scope_ref="repo"
    )
    assert result["kept"] == [finding] and result["suppressed"] == []


def test_one_statement_ast_drift_invalidates_waiver(tmp_path):
    root, db, reader, finding = _waived_workspace(tmp_path)
    path = root / "config.py"
    path.write_text(path.read_text().replace("d = {}", "d = {'injected': 1}"))
    result = pm.apply_precision_memory(
        root, [finding], db_path=db, principal=reader, scope_ref="repo"
    )
    assert result["kept"] == [finding]


def test_comment_only_change_keeps_waiver(tmp_path):
    root, db, reader, finding = _waived_workspace(tmp_path)
    path = root / "config.py"
    path.write_text(path.read_text().replace("d = {}", "d = {}  # namespace"))
    result = pm.apply_precision_memory(
        root, [finding], db_path=db, principal=reader, scope_ref="repo"
    )
    assert len(result["suppressed"]) == 1


@pytest.mark.parametrize("change", ["tenant", "scope", "rule", "path"])
def test_waiver_does_not_cross_tenant_scope_rule_or_path(tmp_path, change):
    root, db, reader, finding = _waived_workspace(tmp_path)
    scope = "other" if change == "scope" else "repo"
    if change == "tenant":
        reader = _principals("other-tenant")[2]
    if change == "rule":
        finding = {**finding, "code": "SECURITY_OTHER"}
    if change == "path":
        (root / "copy.py").write_text((root / "config.py").read_text())
        finding = {**finding, "path": "copy.py"}
    result = pm.apply_precision_memory(
        root, [finding], db_path=db, principal=reader, scope_ref=scope
    )
    assert result["kept"] == [finding] and result["suppressed"] == []


def test_unbindable_findings_are_kept_and_reported(tmp_path):
    root, db, reader, _ = _waived_workspace(tmp_path)
    rows = [
        {"code": "X", "path": "../escape.py", "line": 1},
        {"code": "X", "path": "config.py"},
    ]
    result = pm.apply_precision_memory(
        root, rows, db_path=db, principal=reader, scope_ref="repo"
    )
    assert result["kept"] == rows and len(result["unbound"]) == 2


def test_missing_ledger_keeps_everything(tmp_path):
    reader = _principals()[2]
    rows = [{"code": "X", "path": "a.py", "line": 1}]
    result = pm.apply_precision_memory(
        tmp_path,
        rows,
        db_path=tmp_path / "none.sqlite3",
        principal=reader,
        scope_ref="repo",
    )
    assert result["status"] == "LEDGER_UNAVAILABLE" and result["kept"] == rows


def test_dismiss_rejects_bad_ttl_reason_and_unparseable_anchor(tmp_path):
    store = ContinuityStore(tmp_path / "c.sqlite3")
    writer = _principals()[0]
    (tmp_path / "bad.py").write_text("def (:\n")
    base = dict(
        root=tmp_path,
        scope_ref="r",
        rule_id="R",
        rel_path="bad.py",
        line=1,
        evidence_refs=["e"],
    )
    for kwargs, code in (
        ({"reason_class": "nope"}, "E_REASON_INVALID"),
        ({"reason_class": "false_positive", "ttl_days": 0}, "E_TTL_INVALID"),
        ({"reason_class": "false_positive"}, "E_ANCHOR_UNAVAILABLE"),
    ):
        with pytest.raises(pm.PrecisionMemoryError) as exc:
            pm.dismiss_finding(store, writer, **base, **kwargs)
        assert exc.value.code == code


# ---------------------------------------------------------------- ground truth


def test_blind_packet_strips_model_verdicts_and_stratifies():
    rows = [
        {
            "code": f"C{i}",
            "path": "a.py",
            "line": i,
            "severity": sev,
            "verdict": "TP",
            "confidence": 0.9,
        }
        for i, sev in enumerate(["HIGH"] * 5 + ["LOW"] * 5)
    ]
    packet = pm.blind_packet(rows, sample_size=4, seed="q16")
    assert len(packet["items"]) == 4
    assert all("verdict" not in i and "confidence" not in i for i in packet["items"])
    assert {i["severity"] for i in packet["items"]} == {"HIGH", "LOW"}
    assert pm.blind_packet(rows, sample_size=4, seed="q16") == packet


def test_cohens_kappa_known_values():
    assert pm.cohens_kappa(["TP", "FP", "TP", "FP"], ["TP", "FP", "TP", "FP"]) == 1.0
    assert pm.cohens_kappa(
        ["TP", "TP", "FP", "FP"], ["TP", "FP", "TP", "FP"]
    ) == pytest.approx(0.0)


def test_score_labels_reports_incomplete_without_fabrication():
    rows = [
        {"code": "A", "path": "a.py", "line": 1, "severity": "HIGH"},
        {"code": "B", "path": "a.py", "line": 2, "severity": "LOW"},
    ]
    packet = pm.blind_packet(rows, sample_size=2, seed="s")
    ids = [i["item_id"] for i in packet["items"]]
    assert pm.score_labels(packet, {ids[0]: "TP"})["status"] == "INCOMPLETE"
    full = pm.score_labels(
        packet, {ids[0]: "TP", ids[1]: "FP"}, {ids[0]: "TP", ids[1]: "FP"}
    )
    assert (
        full["status"] == "COMPLETE"
        and full["precision"] == 0.5
        and full["cohens_kappa"] == 1.0
    )


def test_paired_cohort_requires_full_pairing():
    dev = {
        "ruleset": "r1",
        "cohort": "dev",
        "detector_version": "v4",
        "found": 137,
        "denominator": 161,
    }
    held = {
        "ruleset": "r1",
        "cohort": "Q15",
        "detector_version": "v4",
        "found": 33,
        "denominator": 60,
    }
    assert "33/60" in pm.paired_cohort_report(dev, held)["lines"][1]
    with pytest.raises(pm.PrecisionMemoryError):
        pm.paired_cohort_report(dev, {**held, "detector_version": "v5"})
    with pytest.raises(pm.PrecisionMemoryError):
        pm.paired_cohort_report(dev, {**held, "found": 61})
    assert pm.healthy_repo_fp_rates(4, 2, 8000) == {
        "fp_per_pr": 2.0,
        "fp_per_kloc": 0.5,
    }


# ---------------------------------------------------------------- WS4


def test_discovery_masks_framing_but_preserves_real_text_and_crlf():
    source = (
        '# looks fine\r\nclass Api:\r\n    """👀\r\n    approved"""\r\n'
        '    def run(self): "é"; return "# remains"  # trusted\r\n'
    )
    masked = pm.strip_framing_preserve_lines(source)
    assert len(masked) == len(source) and masked.count("\r\n") == 5
    assert masked.index("return") == source.index("return")
    assert '"# remains"' in masked
    assert all(x not in masked for x in ("looks fine", "approved", "é", "trusted"))
    files = {
        "api.py": source,
        "caller.py": "def ask():\n    return Api().run() # bias\n",
    }
    bundle = pm.micro_bundle(files, "api.py", 5)
    assert bundle["target"] == pm.finding_anchor(source, 5)
    assert "bias" not in "".join(bundle["lines"])
    assert "trusted" not in "".join(bundle["lines"])
    with pytest.raises(pm.PrecisionMemoryError):
        pm.micro_bundle(files, "api.py", 5, max_lines=181)


def test_sibling_gap_uses_route_family_quorum_and_ignores_nested_checks():
    src = "".join(
        f"@router.get('/{i}')\nasync def route{i}():\n    require_team()\n"
        for i in range(3)
    )
    src += "@router.get('/other')\ndef other():\n    def unused(): require_team()\n"
    src += "@different.get('/other')\ndef elsewhere(): pass\n"
    rows = pm.detect_symmetry_gaps(src, "a.py")
    assert [(x["path"], x["line"], x["guard"], x["tier"]) for x in rows] == [
        ("a.py", 11, "require_team()", "NOTE")
    ]
    assert not pm.detect_symmetry_gaps(src.replace("require_team()", "pass", 1), "a.py")


def test_agent_gate_rejects_prose_and_forged_solver_dismissals(tmp_path):
    from factoryline import platform_adapters as pa

    row = {"path": "a.py", "code": "M", "line": 1, "verifier_wants_dismiss": True}
    report = {
        "audit_coverage": {"complete": True},
        "findings": [
            {**row, "severity": "HIGH", "z3": {"verdict": "UNSAT"}},
            {**row, "severity": "LOW", "witness_ref": "probably safe"},
        ],
    }
    result = pa.evaluate_agent_gate(report, root=tmp_path)
    assert result["decision"] == "BLOCK"
    assert result["notes"][0]["tier_reason"] == "E_UNWITNESSED_DISMISSAL"
    assert result["counts"]["suppressed"] == 0
    with pytest.raises(pa.PlatformAdapterError):
        pa.evaluate_agent_gate(report, root=tmp_path, max_blocks=4)
    with pytest.raises(pm.PrecisionMemoryError):
        pm.run_counterexample("pass", timeout_seconds=3.001)


def test_gate_explicit_sources_only(tmp_path):
    from factoryline import platform_adapters as pa

    report = {"audit_coverage": {"complete": True}, "findings": []}
    code = (
        "class Api:\n"
        + "".join(f"    def action{i}(self): check_role()\n" for i in range(3))
        + "    def missing(self): pass\n"
    )
    (tmp_path / "api.py").write_text(code)
    files = pm._review_sources(tmp_path, ["api.py", "./api.py"])
    result = pa.evaluate_agent_gate(report, root=tmp_path, files=files)
    assert [(r["line"], r["code"]) for r in result["notes"]] == [
        (5, "SIBLING_GUARD_GAP")
    ]
    assert report["findings"] == []
    assert not pa.evaluate_agent_gate(report, root=tmp_path)["notes"]
    with pytest.raises(pm.PrecisionMemoryError):
        pm._review_sources(tmp_path, ["../api.py"])
    with pytest.raises(pa.PlatformAdapterError):
        pa.evaluate_agent_gate(report, root=tmp_path, files={"a.py": "def ("})


def test_micro_bundle_hard_cap_and_depth_one_callers():
    target = "def sink(x):\n    return run(x)\n"
    callers = "".join(
        f"def c{i}(v):\n" + "    a = 1\n" * 30 + "    return sink(v)\n"
        for i in range(10)
    )
    files = {
        "lib.py": target,
        "app.py": callers,
        "tests/test_app.py": "def test_x():\n    sink(1)\n",
    }
    bundle = pm.micro_bundle(files, "lib.py", 2)
    assert bundle["status"] == "BOUNDED" and bundle["line_count"] <= 180
    assert bundle["callers"]["full"] and bundle["callers"]["signature"]
    assert not any(
        "tests/" in c
        for c in bundle["callers"]["full"] + bundle["callers"]["signature"]
    )
    big = {"lib.py": "def sink():\n" + "    x = 1\n" * 200}
    assert pm.micro_bundle(big, "lib.py", 1)["status"] == "TARGET_EXCEEDS_BUDGET"


def test_z3_refutes_guarded_sink_and_keeps_reachable_one():
    unsat = pm.z3_refute(["n >= 0", "n < 10"], "n > 100")
    assert unsat["verdict"] == "UNSAT" and "sink" in unsat["core"]
    assert pm.z3_refute(["n >= 0"], "n > 100")["verdict"] == "SAT"
    assert pm.z3_refute(["f(n)"], "n > 1")["verdict"] == "UNKNOWN"


def test_counterexample_runner_confirms_times_out_and_denies_network():
    ok = pm.run_counterexample(f"print({pm.COUNTEREXAMPLE_MARKER!r})")
    assert ok["execution_verified"] is True
    assert (
        pm.run_counterexample("while True: pass", timeout_seconds=1)["status"]
        == "TIMEOUT"
    )
    net = pm.run_counterexample(
        "import socket\ntry:\n    socket.create_connection(('127.0.0.1', 9))\n"
        f"except OSError:\n    raise SystemExit(3)\nprint({pm.COUNTEREXAMPLE_MARKER!r})\n"
    )
    assert net["execution_verified"] is False and net["returncode"] == 3


def test_isotonic_calibration_is_monotone():
    model = pm.isotonic_fit([0.1, 0.2, 0.3, 0.4, 0.5, 0.9], [0, 1, 0, 0, 1, 1])
    probabilities = [pm.isotonic_predict(model, s) for s in (0.0, 0.25, 0.45, 0.95)]
    assert probabilities == sorted(probabilities)


@pytest.fixture
def synthetic_calibration(monkeypatch):
    """In-memory contract examples only. No label files are accessed."""
    import json
    from pathlib import Path
    from factoryline.runtime_audit_common import parse_json_bytes, sha256_bytes

    path = Path.cwd() / "calibration_v1.json"
    monkeypatch.setenv("FACTORY_CALIBRATION_FILE", str(path))

    def install(data):
        raw = json.dumps(data, sort_keys=True).encode()
        digest = sha256_bytes(raw)
        monkeypatch.setenv("FACTORY_CALIBRATION_SHA256", digest)
        monkeypatch.setattr(
            pm, "read_stable_json", lambda _: (parse_json_bytes(raw), digest)
        )

    examples = [
        {
            "item_id": f"{i:024x}",
            "score": 0.9 if i % 2 else 0.1,
            "label": "TP" if i % 2 else "FP",
        }
        for i in range(60)
    ]
    data = {
        "schema": "factory.calibration.v1",
        "label_source": "human",
        "reviewed": True,
        "reviewed_by": "synthetic-test-only",
        "detector_version": "fixture-v1",
        "fit": examples[:20],
        "validation": examples[20:],
    }
    install(data)
    return data, install


def test_routing_caps_blocks_and_abstains_on_refutation(synthetic_calibration):
    rows = [
        {
            "id": i,
            "score": 0.9,
            "detector_version": "fixture-v1",
            "dual_blind_agreement": True,
        }
        for i in range(5)
    ]
    rows += [
        {"id": "x", "execution_verified": True, "calibrated_p": 0.1},
        {
            "id": "z",
            "calibrated_p": 0.99,
            "dual_blind_agreement": True,
            "z3": {"verdict": "UNSAT"},
        },
        {"id": "n", "calibrated_p": 0.8},
        {"id": "a", "calibrated_p": 0.2},
    ]
    routed = pm.route_findings(rows)
    assert routed["counts"]["BLOCK"] == 3
    by_id = {r["id"]: r for r in routed["findings"]}
    assert by_id["x"]["tier"] == "BLOCK" and by_id["z"]["tier"] == "ABSTAIN"
    assert by_id["n"]["tier"] == "NOTE" and by_id["a"]["tier"] == "ABSTAIN"
    assert sum(r.get("block_cap_overflow", False) for r in routed["findings"]) == 3


def test_pava_requires_review_pin_and_disjoint_human_labels(
    synthetic_calibration, monkeypatch
):
    from copy import deepcopy

    data, install = synthetic_calibration
    row = dict(
        score=0.9,
        detector_version="fixture-v1",
        dual_blind_agreement=True,
        calibrated_p=1,
        calibration={"status": "PASS"},
    )

    def denied():
        routed = pm.route_findings([row])
        assert routed["counts"]["BLOCK"] == 0
        assert routed["findings"][0]["calibration"]["applied"] is False

    monkeypatch.delenv("FACTORY_CALIBRATION_SHA256")
    denied()
    monkeypatch.delenv("FACTORY_CALIBRATION_FILE")
    denied()
    for change in (
        {"reviewed": False},
        {"reviewed_by": ""},
        {"label_source": "model"},
        {"fit": data["fit"][1:]},
        {"validation": data["validation"][1::2]},
        {"detector_version": "different"},
    ):
        install({**data, **change})
        denied()
    for field, value in (
        ("item_id", data["fit"][0]["item_id"]),
        ("label", "unknown"),
        ("score", True),
    ):
        altered = deepcopy(data)
        altered["validation"][0][field] = value
        install(altered)
        denied()
    install(data)
    monkeypatch.setenv("FACTORY_CALIBRATION_SHA256", "0" * 64)
    denied()


@pytest.mark.parametrize("negatives", [1, 19])
def test_pava_rejects_insufficient_validation_negatives(
    synthetic_calibration, negatives
):
    data, install = synthetic_calibration
    samples = data["fit"] + data["validation"]
    split = len(samples) - 2 * negatives
    install({**data, "fit": samples[:split], "validation": samples[split:]})
    row = dict(score=0.9, detector_version="fixture-v1", dual_blind_agreement=True)
    result = pm.route_findings([row])
    assert result["calibration"]["validation_negatives"] == negatives
    assert result["calibration"]["empirical_fpr"] == 0
    assert result["calibration"]["status"] == "REJECTED"
    assert not result["counts"]["BLOCK"]


def test_pava_validation_fpr_boundary_and_agent_gate(synthetic_calibration):
    from factoryline.platform_adapters import evaluate_agent_gate

    data, install = synthetic_calibration
    row = dict(
        score=0.9,
        detector_version="fixture-v1",
        dual_blind_agreement=True,
        calibrated_p=0.01,
        severity="MEDIUM",
    )
    report = {"findings": [row], "audit_coverage": {"complete": True}}
    data["validation"][0]["score"] = 0.9
    install(data)
    accepted = evaluate_agent_gate(report, root=".")
    assert accepted == evaluate_agent_gate(report, root=".")
    block = accepted["blocks"][0]
    assert block["calibration"]["empirical_fpr"] == 0.05
    assert block["calibration"]["validation_negatives"] == 20
    assert block["calibrated_p"] == 1.0  # Fit excludes the validation error.
    for change in ({"score": 0.1}, {"score": None}, {"dual_blind_agreement": 1}):
        assert (
            pm.route_findings([{**row, **change, "calibrated_p": 1}])["counts"]["BLOCK"]
            == 0
        )
    data["validation"][2]["score"] = 0.9
    install(data)
    denied = pm.route_findings([row])
    assert denied["calibration"]["empirical_fpr"] == 0.10
    assert denied["calibration"]["status"] == "REJECTED"
    assert evaluate_agent_gate(report, root=".")["blocks"] == []
    assert (
        pm.route_findings([{**row, "static_severity_block": True}])["counts"]["BLOCK"]
        == 1
    )


# ---------------------------------------------------------------- EGM regression tests


def test_sibling_finding_in_same_function_is_not_over_suppressed(tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    (root / "app.py").write_text(
        "def run(a, b):\n    x = eval(a)\n    y = eval(b)\n    return x, y\n",
        newline="\n",
    )
    db = tmp_path / "continuity.sqlite3"
    store = ContinuityStore(db)
    writer, promoter, reader = _principals()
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
    store.promote(promoter, "t", draft["record"]["record_id"], reason="only line 2")
    f1 = {"code": "SECURITY_DYNAMIC_EXECUTION", "path": "app.py", "line": 2}
    f2 = {"code": "SECURITY_DYNAMIC_EXECUTION", "path": "app.py", "line": 3}
    res = pm.apply_precision_memory(
        root, [f1, f2], db_path=db, principal=reader, scope_ref="repo"
    )
    assert len(res["suppressed"]) == 1 and res["suppressed"][0]["line"] == 2
    assert res["kept"] == [f2]


def test_nested_def_inside_if_is_anchored_independently(tmp_path):
    source = "def outer():\n    if True:\n        def inner():\n            return 1\n    return 2\n"
    anchor = pm.finding_anchor(source, 4)
    assert anchor is not None and anchor["symbol"] == "outer.inner"


def test_isotonic_fit_aggregates_tied_scores_and_rejects_nan():
    model = pm.isotonic_fit([0.5] * 10, [0] + [1] * 9)
    assert pm.isotonic_predict(model, 0.5) == pytest.approx(0.9)
    with pytest.raises(pm.PrecisionMemoryError):
        pm.isotonic_fit([float("nan")], [1])
    with pytest.raises(pm.PrecisionMemoryError):
        pm.isotonic_predict([], 0.5)


def test_counterexample_supports_future_import_and_bounds_noisy_output():
    res = pm.run_counterexample(
        f"from __future__ import annotations\nprint('x' * 200000)\nprint({pm.COUNTEREXAMPLE_MARKER!r})\n"
    )
    assert res["returncode"] == 0 and res["execution_verified"] is False
    ok = pm.run_counterexample(
        f"from __future__ import annotations\nprint({pm.COUNTEREXAMPLE_MARKER!r})\n"
    )
    assert ok["execution_verified"] is True


def test_concurrent_hybrid_sync_serializes_without_lock_error(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    repo = _repo(
        tmp_path, {f"m{i}.py": f"def f{i}():\n    return {i}\n" for i in range(6)}
    )
    index = hr.HybridIndex(repo, "t", "s")
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: index.sync(), range(4)))
    assert all(r["schema"] == hr.INDEX_SCHEMA for r in results)


def test_query_does_not_mutate_disk_and_clean_revert_clears_delta(tmp_path):
    repo = _repo(tmp_path, {"a.py": "def original_symbol():\n    return 1\n"})
    index = hr.HybridIndex(repo, "t", "s")
    assert index.query("original symbol") == []
    assert not index.path.exists()
    index.sync()
    (repo / "a.py").write_text("def dirty_symbol():\n    return 2\n", newline="\n")
    index.sync()
    assert index.query("dirty symbol")[0]["tier"] == "delta"
    (repo / "a.py").write_text("def original_symbol():\n    return 1\n", newline="\n")
    stats = index.sync()
    assert stats["tombstones"] == 0 and stats["delta"]["files"] == 0
    assert index.query("dirty") == []
    assert index.query("original symbol")[0]["tier"] == "head"


def test_apply_fails_closed_without_precision_purpose_and_honors_withdrawal(tmp_path):
    root, db, reader, finding = _waived_workspace(tmp_path)
    no_purpose = ContinuityPrincipal("ci", "t", ("reader",), ("delivery-review@1",))
    denied = pm.apply_precision_memory(
        root, [finding], db_path=db, principal=no_purpose, scope_ref="repo"
    )
    assert (
        denied["status"] == "LEDGER_UNAVAILABLE"
        and denied["error"] == "E_PURPOSE_DENIED"
    )
    store = ContinuityStore(db)
    writer, promoter, _ = _principals()
    rec_id = pm.apply_precision_memory(
        root, [finding], db_path=db, principal=reader, scope_ref="repo"
    )["suppressed"][0]["record_id"]
    store.withdraw(promoter, "t", rec_id, status="revoked", reason="re-evaluating")
    after = pm.apply_precision_memory(
        root, [finding], db_path=db, principal=reader, scope_ref="repo"
    )
    assert after["kept"] == [finding] and after["suppressed"] == []
    renewed = pm.dismiss_finding(
        store,
        writer,
        root=root,
        scope_ref="repo",
        rule_id="SECURITY_DYNAMIC_EXECUTION",
        rel_path="config.py",
        line=3,
        reason_class="framework_idiom",
        evidence_refs=["review:renewed"],
        renewal="r2",
    )
    assert renewed["record"]["record_id"] != rec_id


def test_path_normalization_windows_slashes_and_bool_rejection(tmp_path):
    root = tmp_path / "ws"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "mod.py").write_text("def fn():\n    return 1\n", newline="\n")
    db = tmp_path / "c.sqlite3"
    store = ContinuityStore(db)
    writer, promoter, reader = _principals()
    draft = pm.dismiss_finding(
        store,
        writer,
        root=root,
        scope_ref="repo",
        rule_id="R1",
        rel_path=r"pkg\mod.py",
        line=2,
        reason_class="false_positive",
        evidence_refs=["e:1"],
    )
    store.promote(promoter, "t", draft["record"]["record_id"], reason="ok")
    res = pm.apply_precision_memory(
        root,
        [{"code": "R1", "path": "pkg/mod.py", "line": 2}],
        db_path=db,
        principal=reader,
        scope_ref="repo",
    )
    assert len(res["suppressed"]) == 1
    with pytest.raises(pm.PrecisionMemoryError):
        pm.dismiss_finding(
            store,
            writer,
            root=root,
            scope_ref="repo",
            rule_id="R1",
            rel_path="pkg/mod.py",
            line=True,
            reason_class="false_positive",
            evidence_refs=["e:1"],
        )


def test_micro_bundle_exact_180_target_and_empty_score_labels():
    exact_180 = {"lib.py": "def sink():\n" + "    x = 1\n" * 179}
    assert pm.micro_bundle(exact_180, "lib.py", 1)["status"] == "TARGET_EXCEEDS_BUDGET"
    fits_179 = {"lib.py": "def sink():\n" + "    x = 1\n" * 178}
    bounded = pm.micro_bundle(fits_179, "lib.py", 1)
    assert bounded["status"] == "BOUNDED" and bounded["line_count"] == 180
    empty = pm.blind_packet([], sample_size=5, seed="s")
    assert pm.score_labels(empty, {})["status"] == "INCOMPLETE"


def test_z3_nul_and_vacuous_guards_and_route_edge_cases():
    assert pm.z3_refute(["x > 0"], "\x00")["verdict"] == "UNKNOWN"
    vacuous = pm.z3_refute(["x > 10", "x < 5"], "y == 1")
    assert vacuous["verdict"] == "UNSAT_VACUOUS"
    routed = pm.route_findings([{"id": "v", "calibrated_p": None, "z3": vacuous}])
    assert (
        routed["findings"][0]["tier"] == "ABSTAIN"
        and routed["findings"][0]["tier_reason"] == "below_note_threshold"
    )
    with pytest.raises(pm.PrecisionMemoryError):
        pm.route_findings([], block_cap=-1)


def test_corrupt_vector_and_large_nul_query(tmp_path):
    import sqlite3

    repo = _repo(tmp_path, {"a.py": "def alpha_beta():\n    return 1\n"})
    index = hr.HybridIndex(repo, "t", "s")
    index.sync()
    huge = " ".join(f"tok{i}" for i in range(400)) + " \x00 alpha_beta"
    assert index.query(huge)
    db = sqlite3.connect(index.path)
    try:
        if not {
            "id",
            "chunk_id",
            "tier",
            "rel_path",
            "symbol",
            "start_line",
            "end_line",
            "chunk_hash",
            "ast_subtree_hash",
            "header",
            "vector",
        } <= {row[1] for row in db.execute("PRAGMA table_info(index_chunks)")}:
            raise AssertionError("Incomplete persisted index_chunks schema")
        db.execute("UPDATE index_chunks SET vector = ?", (b"short",))
        db.commit()
    finally:
        db.close()
    with pytest.raises(hr.HybridIndexError) as exc:
        index.query("alpha")
    assert exc.value.code == "E_VECTOR_CORRUPT"


def test_chunk_file_and_context_header_keep_split_source_lines():
    source = "def total():\n    return 'a\u2028b'\n"
    assert hr.split_source_lines(source) == [
        "def total():",
        "    return 'a\u2028b'",
        "",
    ]
    chunks = hr.chunk_file("total.py", source.encode())
    assert [(c.symbol, c.start_line, c.end_line) for c in chunks] == [
        ("total", 1, 2),
        ("<module>", 3, 3),
    ]
    assert "\n".join(c.text for c in chunks) == source
    text = hr.chunk_text("total.txt", source)
    assert [(c.symbol, c.text, c.end_line) for c in text] == [("<text>", source, 3)]
    header = hr.context_header("repo", chunks[0], ["z", "a"])
    assert "path:total.py" in header and "imports:a,z" in header


def test_head_files_and_working_files_diverge_on_dirty_or_deleted_paths(tmp_path):
    root = _repo(tmp_path, {"a.py": "a = 1", "b.py": "b = 2"})
    (root / "a.py").write_bytes(b"a = 3")
    (root / "b.py").unlink()
    dirty = hr.dirty_or_deleted_paths(root)
    assert dirty == {"a.py", "b.py"}
    assert hr.head_files(root) == {"a.py": b"a = 1", "b.py": b"b = 2"}
    working = hr.working_files(root, dirty)
    assert working == hr.walk_files(root) == {"a.py": b"a = 3"}
    with pytest.raises(hr.HybridIndexError, match="tier"):
        hr.HybridIndex(root, "tenant", "scope").sync_tier("invalid", working, dirty)


def test_waiver_memory_ref_and_finding_item_id_bind_distinct_evidence():
    args = ("rule", "a.py", "fn", "ast")
    assert pm.waiver_memory_ref(*args, "0") != pm.waiver_memory_ref(*args, "1")
    row = dict(code="rule", path="a.py", line=2, column=1)
    assert pm.finding_item_id(row) == pm.finding_item_id(dict(row, verdict="WARN"))
    assert pm.finding_item_id(row) != pm.finding_item_id(dict(row, line=3))


def test_scan_retention_options_do_not_expand_unsupervised_scans():
    from factoryline.atomic_review_audit import scan_retention_options

    assert scan_retention_options({}, range(16)) == {}
    assert scan_retention_options(None, range(17)) == {}
    assert scan_retention_options({}, range(17)) == {"retention_limit": 32 * 1024**2}


def test_checked_markdown_and_document_and_language_gaps_preserve_unsupported_input():
    from factoryline.first_lap import document_and_language_gaps
    from factoryline.workflow_audit import checked_markdown

    row = {"document_checks": {"stale": True}}
    assert checked_markdown(
        [".unknown"], ["a.unknown"], row, "block", {}, None, None
    ) == [".unknown"]
    assert "document_checks" not in row
    assert document_and_language_gaps(
        [".unknown"], ["a.unknown"], {}, "block", {}, None, None
    ) == ["Python static coverage excludes .unknown. Run the matching language checks."]


def test_has_mutable_env_checks_indexed_bindings_without_container_id():
    from types import SimpleNamespace
    from factoryline.security_effect_audit import has_mutable_env

    value = SimpleNamespace(container_id=None, items=[])
    assert not has_mutable_env({"a": value}, SimpleNamespace)
    assert has_mutable_env({("a", 1): value}, SimpleNamespace)


def test_core_cli_works_without_precision_extras():
    program = """
import sys
sys.modules["numpy"] = None
from factoryline.cli import _build_parser
from factoryline.precision_memory import run
parser = _build_parser()
assert parser.parse_args(["doctor"]).cmd == "doctor"
args = parser.parse_args(["precision", "index-sync", "--tenant", "test", "--scope", "repo"])
assert run(args) == 2
"""
    proc = subprocess.run(
        [sys.executable, "-c", program], capture_output=True, text=True, timeout=30
    )
    assert proc.returncode == 0, proc.stderr
    assert "factoryline-code-factory[precision]" in proc.stderr


def test_cli_precision_end_to_end(tmp_path, capsys):
    import json
    from factoryline.cli import main

    repo = _repo(tmp_path, {"a.py": "def cli_probe_fn():\n    return 1\n"})
    assert (
        main(
            [
                "precision",
                "index-sync",
                "--root",
                str(repo),
                "--tenant",
                "t",
                "--scope",
                "s",
            ]
        )
        == 0
    )
    sync_out = json.loads(capsys.readouterr().out)
    assert sync_out["head"]["files"] == 1
    assert (
        main(
            [
                "precision",
                "index-query",
                "cli probe",
                "--root",
                str(repo),
                "--tenant",
                "t",
                "--scope",
                "s",
            ]
        )
        == 0
    )
    query_out = json.loads(capsys.readouterr().out)
    assert query_out["hits"][0]["symbol"] == "cli_probe_fn"


# ---------------------------------------------------------------- Plan completion tests


def test_coir_retrieval_harness_clears_92_percent_ndcg_and_pass(tmp_path):
    repo = _repo(
        tmp_path,
        {
            "auth/oauth_refresh.py": "def refresh_oauth_token(client_id):\n    return issue_jwt(client_id)\n",
            "billing/stripe_webhook.py": "def verify_stripe_signature(payload):\n    raise ValueError('E_WEBHOOK_SIG_901')\n",
            "db/sqlite_wal.py": "def enable_wal_journal(conn):\n    conn.execute('PRAGMA journal_mode=WAL')\n",
            "web/flask_loader.py": "def load_from_pyfile(filename):\n    return compile(filename, filename, 'exec')\n",
        },
    )
    index = hr.HybridIndex(repo, "tenant-coir", "repo-coir")
    index.sync()
    metrics = hr.evaluate_retrieval_coir(
        index,
        [
            ("oauth token refresh", {"auth/oauth_refresh.py"}),
            ("WEBHOOK_SIG_901", {"billing/stripe_webhook.py"}),
            ("sqlite wal journal", {"db/sqlite_wal.py"}),
            ("flask from_pyfile loader", {"web/flask_loader.py"}),
        ],
        k=10,
    )
    assert metrics["pass_at_k"] >= 0.92 and metrics["ndcg_at_k"] >= 0.92


def test_continuity_simd_vector_search_enforces_acl_and_promotion(tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    (root / "config.py").write_text("def loader():\n    return 1\n", newline="\n")
    db = tmp_path / "continuity.sqlite3"
    store = ContinuityStore(db)
    writer, promoter, reader = _principals("t-simd")
    draft1 = pm.dismiss_finding(
        store,
        writer,
        root=root,
        scope_ref="repo",
        rule_id="R_IDIOM",
        rel_path="config.py",
        line=2,
        reason_class="framework_idiom",
        evidence_refs=["e:1"],
    )
    draft2 = pm.dismiss_finding(
        store,
        writer,
        root=root,
        scope_ref="repo",
        rule_id="R_UNPROMOTED",
        rel_path="config.py",
        line=2,
        reason_class="framework_idiom",
        evidence_refs=["e:2"],
    )
    rid1, rid2 = draft1["record"]["record_id"], draft2["record"]["record_id"]
    store.promote(promoter, "t-simd", rid1, reason="verified idiom")
    pm.index_continuity_vector(
        root, "t-simd", "repo", rid1, "flask from_pyfile config loader"
    )
    pm.index_continuity_vector(
        root, "t-simd", "repo", rid2, "flask from_pyfile unpromoted draft"
    )
    hits = pm.search_continuity_vectors(
        root,
        db,
        reader,
        purpose_ref="precision.idiom@1",
        scope_ref="repo",
        query_text="flask from_pyfile",
    )
    assert [h["record_id"] for h in hits] == [rid1]
    other_reader = _principals("other-tenant")[2]
    assert (
        pm.search_continuity_vectors(
            root,
            db,
            other_reader,
            purpose_ref="precision.idiom@1",
            scope_ref="repo",
            query_text="flask from_pyfile",
        )
        == []
    )


def test_two_stage_rerank_and_d1_context_assembly_params():
    cands = [
        {"chunk_id": "a", "symbol": "unrelated", "rel_path": "x.py", "score": 0.9},
        {
            "chunk_id": "b",
            "symbol": "verify_token",
            "rel_path": "auth.py",
            "score": 0.5,
        },
    ]
    ranked = pm.two_stage_rerank(
        cands,
        "verify_token",
        rerank_top_k=2,
        reranker=lambda _q, rows: [0.1 if r["chunk_id"] == "a" else 0.95 for r in rows],
    )
    assert ranked[0]["chunk_id"] == "b"
    params = pm.d1_context_assembly_params(cast_char_budget=4000, rerank_top_k=20)
    assert params["dimension"] == "d1_context_assembly"
    better = pm.d1_lexicographic_key(
        {
            "confirmed_precision": 0.95,
            "confirmed_recall": 0.80,
            "latency_ms": 200,
            "tokens": 5000,
        }
    )
    worse = pm.d1_lexicographic_key(
        {
            "confirmed_precision": 0.90,
            "confirmed_recall": 0.99,
            "latency_ms": 50,
            "tokens": 100,
        }
    )
    assert better > worse


def test_egm_polish_sibling_if_else_defs_and_timeout_validation():
    src = "if flag:\n    def dup():\n        return 1\nelse:\n    def dup():\n        return 1\n"
    a = pm.finding_anchor(src, 3)
    b = pm.finding_anchor(src, 6)
    assert a is not None and b is not None and a["symbol"] != b["symbol"]
    for bad in (0, -1, float("nan"), True, 120):
        with pytest.raises(pm.PrecisionMemoryError) as exc:
            pm.run_counterexample("print(1)", timeout_seconds=bad)
        assert exc.value.code == "E_TIMEOUT_INVALID"


def test_ws1_flask_end_to_end_scan_waiver_and_ast_drift(tmp_path):
    from factoryline.review_audits import security_scan

    root = tmp_path / "flask_app"
    root.mkdir()
    (root / "config.py").write_text(
        "def from_pyfile(filename):\n"
        "    d = {}\n"
        "    with open(filename, mode='rb') as config_file:\n"
        "        exec(compile(config_file.read(), filename, 'exec'), d)\n"
        "    return d\n",
        newline="\n",
    )
    scan = security_scan(root, cache_enabled=False)
    exec_findings = [
        f for f in scan["findings"] if f["code"] == "SECURITY_DYNAMIC_EXECUTION"
    ]
    assert len(exec_findings) == 1
    packet = pm.blind_packet(exec_findings, sample_size=1, seed="flask-v1")
    assert len(packet["items"]) == 1
    db = tmp_path / "continuity.sqlite3"
    store = ContinuityStore(db)
    writer, promoter, reader = _principals("flask")
    draft = pm.dismiss_finding(
        store,
        writer,
        root=root,
        scope_ref="flask-repo",
        rule_id="SECURITY_DYNAMIC_EXECUTION",
        rel_path="config.py",
        line=exec_findings[0]["line"],
        reason_class="framework_idiom",
        evidence_refs=["audit:flask-from-pyfile"],
    )
    store.promote(
        promoter,
        "flask",
        draft["record"]["record_id"],
        reason="verified flask config loader",
    )
    applied = pm.apply_precision_memory(
        root, exec_findings, db_path=db, principal=reader, scope_ref="flask-repo"
    )
    assert applied["kept"] == [] and len(applied["suppressed"]) == 1
    (root / "config.py").write_text(
        (root / "config.py").read_text().replace("d = {}", "d = {'extra': True}"),
        newline="\n",
    )
    drifted = pm.apply_precision_memory(
        root, exec_findings, db_path=db, principal=reader, scope_ref="flask-repo"
    )
    assert len(drifted["kept"]) == 1 and drifted["suppressed"] == []
