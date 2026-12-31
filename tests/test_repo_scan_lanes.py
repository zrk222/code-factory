import ast
import json
from hashlib import sha256
from pathlib import Path
import subprocess

from factoryline.cli import main


def test_changed_scan_matches_full_and_reuses_bound_sources(
    tmp_path, capsys, monkeypatch
):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))

    def git(*args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

    def scan(*flags):
        code = main(["scan", "--root", str(repo), "--json", *flags])
        return code, json.loads(capsys.readouterr().out)

    git("init", "-b", "main")
    for name in ("one.py", "two.py"):
        (repo / name).write_text("value = 42\n")
    config = repo / "pytest.ini"
    config.write_text("[pytest]\npython_files = test_*.py\n")
    git("add", ".")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-m",
        "base",
    )
    assert scan()[1]["scope"] == "full"
    (repo / "one.py").write_text("SECRET_KEY = 'unreviewed-production-key'\n")
    full = scan("--full")[1]
    code, changed = scan()
    assert code == 2 and changed["scope"] == "changed"
    assert changed["changed_paths"] == ["one.py"]
    assert changed["assessment"]["files_discovered"] == 1
    assert [row["path"] for row in changed["file_policy"]["files"]] == ["one.py"]
    assert changed["supporting_inputs"] == {
        "pytest.ini": sha256(config.read_bytes()).hexdigest()
    }
    assert all(row["path"] == "one.py" for row in changed["fast_checks"]["findings"])
    assert (
        changed["static_security"]["oracle_context"]["static_pytest_collection"]["path"]
        == "pytest.ini"
    )
    findings = changed["static_security"]["findings"]
    assert findings and findings == full["static_security"]["findings"]
    again = scan()[1]
    assert again["static_security"]["findings"] == findings
    assert again["timing"]["python_files_reused"] == 1
    (repo / "pytest.ini").write_text("[pytest]\npython_files = custom_*.py\n")
    git("add", "pytest.ini")
    assert scan()[1]["timing"]["python_files_reused"] == 0
    assert scan("--strict")[1]["deep_audit"] is not None


def test_changed_inventory_measures_branch_index_and_untracked_bytes(tmp_path):
    from factoryline.repo_scan_lanes import scan_gate
    from factoryline.cli_scan_scope import (
        capture_changed_sources,
        changed_scan_paths,
    )

    repo = tmp_path / "work"
    repo.mkdir()

    def git(*args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

    def commit(message):
        git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-m",
            message,
        )

    git("init", "-b", "main")
    for name in ("old.py", "modified.py", "index.py"):
        (repo / name).write_text("a = 1\n")
    git("add", ".")
    commit("base")
    git("checkout", "-b", "feature")
    (repo / "branch.py").write_text("b = 2\n")
    git("add", "branch.py")
    commit("branch")
    (repo / "index.py").write_text("a = 2\n")
    git("add", "index.py")
    (repo / "index.py").write_text("a = 1\n")
    (repo / "modified.py").write_text("a = 3\n")
    (repo / "old.py").unlink()
    (repo / "new.py").write_text("n = 1\n")
    (repo / ".factory").mkdir()
    (repo / ".factory" / "setup-state.json").write_text("{}")
    base, paths, divergent = changed_scan_paths(repo)
    assert paths == ["branch.py", "index.py", "modified.py", "new.py", "old.py"]
    assert divergent == ["index.py"]
    target = tmp_path / "capture"
    scope, _ = capture_changed_sources(repo, base, paths, divergent, target)
    assert scope["unavailable_paths"] == ["old.py"]
    assert scope["divergent_index_paths"] == ["index.py"]
    assert (target / "index.py").read_bytes() == (repo / "index.py").read_bytes()
    assert scan_gate(scope)["decision"] == "BLOCKED"
    assert scan_gate({**scope, "unavailable_paths": []})["decision"] == "BLOCKED"
    assert scan_gate({**scope, "divergent_index_paths": []})["decision"] == "BLOCKED"


def test_changed_inventory_batches_git_and_rechecks_branch(tmp_path, monkeypatch):
    from factoryline import cli_scan_scope as scope

    def git(*args):
        who = ("-c", "user.name=T", "-c", "user.email=t@example.invalid")
        return subprocess.check_output(["git", *who, *args], cwd=tmp_path).strip()

    git("init", "-b", "main")
    file = tmp_path / "first file.py"
    file.write_bytes(b"a = 1\n")
    git("add", ".")
    git("commit", "-qm", "base")
    git("checkout", "-qb", "feature")
    original, calls = scope.run_workspace_git, []

    def record(*args, **kwargs):
        calls.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(scope, "run_workspace_git", record)
    file.write_bytes(b"a = 2\n")
    before = scope.changed_scan_paths(tmp_path)
    assert before[1:] == (["first file.py"], [])
    assert len(calls) <= 4
    git("commit", "-qam", "feature")
    assert scope.changed_scan_paths(tmp_path) == before
    git("branch", "-f", "main", "HEAD")
    after = scope.changed_scan_paths(tmp_path)
    assert after[0] != before[0] and after[1:] == ([], [])
    git("update-ref", "refs/remotes/origin/main", "HEAD^")
    assert scope.changed_scan_paths(tmp_path) == before
    assert scope.changed_scan_paths(tmp_path, base_ref="main") == after

    def change_head(*args, **kwargs):
        if "status" in args:
            git("checkout", "-q", "--detach", "HEAD^")
            (tmp_path / "untracked.py").write_text("v = 1")
        return original(*args, **kwargs)

    monkeypatch.setattr(scope, "run_workspace_git", change_head)
    assert scope.changed_scan_paths(tmp_path) == (None, [], [])


def test_changed_inventory_status_parity_for_conflicts_and_untracked_files():
    from factoryline.cli_scan_scope import _worktree_paths

    raw = (
        b"UU clash.py\0AA new.py\0MM mixed.py\0 M modified.py\0D  old.py\0"
        b"?? old.py\0?? .factory/ignore.py\0M  .factory/tracked.py\0 T type.py\0"
        b"?? new file.py\0M  submodule\0"
    )
    paths, divergent = _worktree_paths(raw)
    assert divergent == {"clash.py", "new.py", "mixed.py"}
    assert paths == divergent | {
        "modified.py",
        "old.py",
        ".factory/tracked.py",
        "type.py",
        "new file.py",
        "submodule",
    }


def test_fingerprint_helpers_current_rejects_changed_fingerprint_helpers(monkeypatch):
    from factoryline import import_context as context
    from factoryline.runtime_audit_stateful import fingerprint_helpers_current
    from factoryline.type_intent_hollow import fingerprint_helpers

    assert fingerprint_helpers(context) == context._FP_STOCK
    assert fingerprint_helpers_current(context, context._effects)
    monkeypatch.setattr(context, "_measure_ast_branch", lambda *args: 1)
    assert fingerprint_helpers(context) != context._FP_STOCK
    assert not fingerprint_helpers_current(context, context._effects)


def test_native_fingerprint_marks_only_current_results(monkeypatch):
    from factoryline import import_context as context, runtime_audit_stateful as state

    tree = ast.parse("x = 1")
    observed = []
    monkeypatch.setattr(state.budget, "_ast_accelerator", lambda: object())
    monkeypatch.setattr(state, "mark_computed_fp", lambda *args: observed.append(args))
    monkeypatch.setattr(state.budget, "native_ast_result", lambda *args: None)
    assert state.native_fingerprint(tree, context, context._effects) is None
    assert not observed
    monkeypatch.setattr(state.budget, "native_ast_result", lambda *args: "a" * 64)
    assert state.native_fingerprint(tree, context, context._effects) == "a" * 64
    monkeypatch.setattr(context, "_bounded_dump_digest", lambda *args: None)
    assert state.native_fingerprint(tree, context, context._effects) is None
    assert observed == [(tree, "a" * 64)]


def test_sensor_counts_and_ordered_findings_keep_unique_positions():
    from types import SimpleNamespace
    from factoryline.factory_core.contracts import ordered_findings, sensor_counts

    def item(line, level):
        return SimpleNamespace(
            uri="example.PY", rule_id="sample", level=level, line=line
        )

    a, b = item(4, "warning"), item(5, "error")
    rows = ordered_findings([a, b, a])
    assert rows == [b, a]
    counts = sensor_counts([*rows, {"language": "go", "leads": [1]}, {"uri": "z.txt"}])
    assert counts["python"] == 2 and counts["go"] == 1 and sum(counts.values()) == 3


def test_sensor_sarif_retains_omissions_and_original_position():
    from factoryline.factory_core.contracts import sensor_sarif

    rule = dict(rule_id="sample", message="Example", cwe=None)
    row = dict(rule, uri="one.py", level="note", line=7)
    report = dict(findings=[row], omitted=["two.py"])
    run = sensor_sarif(report, {"python": [rule]})["runs"][0]
    assert run["invocations"] == [{"executionSuccessful": False}]
    assert run["properties"]["omitted"] == ["two.py"]
    where = run["results"][0]["locations"][0]["physicalLocation"]
    assert where == {"artifactLocation": {"uri": "one.py"}, "region": {"startLine": 7}}


def test_progress_contract_preserves_partial_counts_on_worker_exit():
    from factoryline.factory_core.contracts import ScanProgress

    stats = {"phase": "work"}
    progress = ScanProgress(stats)
    assert not progress.observe(b"ordinary output")
    assert progress.observe(b'CF_SCAN {"total":3,"jobs":2,"slots":2}')
    row = b'CF_SCAN {"file":"a.py","audited":true,"findings":[]}'
    assert progress.observe(row) and progress.observe(row)
    assert stats["visited"] == (1, 3)
    assert progress.partial(5, True)["state"] == "INCOMPLETE"
    child = dict(cleanup_confirmed=True, exit_code=1, reason="")
    failed = progress.worker_exit(5, child)
    assert failed["state"] == "INVALID"
    coverage = failed["static_security"]["audit_coverage"]
    assert coverage["files_audited"] == 1 and coverage["files_remaining"] == 2
    assert failed["worker_failure"]["dispatch"] == {"jobs": 2, "slots": 2}
    assert progress.observe(b'CF_SCAN {"coverage":{"files_audited":2},"reused":1}')
    assert progress.observe(b'CF_SCAN {"jobs":false,"slots":1,"file":"late.py"}')
    assert not progress.files and progress.dispatch == {"jobs": 2, "slots": 1}
    assert stats["python_files_reused"] == 1


def test_known_remote_default_without_common_ancestor_falls_back_to_full(tmp_path):
    from factoryline.cli_scan_scope import changed_scan_paths

    def git(*args):
        return subprocess.run(
            [
                "git",
                "-C",
                str(tmp_path),
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                *args,
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    git("init", "-b", "main")
    git("commit", "--allow-empty", "-m", "local")
    unrelated = git("commit-tree", "HEAD^{tree}", "-m", "unrelated remote history")
    git("update-ref", "refs/remotes/origin/trunk", unrelated)
    git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk")
    (tmp_path / "changed.py").write_text("x = 1")
    assert changed_scan_paths(tmp_path) == (None, [], [])


def test_changed_config_hashes_only_the_captured_read(tmp_path, monkeypatch):
    from factoryline import cli_scan_scope as scope

    root, target = tmp_path / "repo", tmp_path / "captured"
    root.mkdir()
    config = root / "pytest.ini"
    config.write_bytes(b"[pytest]\n")
    read_source = scope._source_bytes
    reads = []

    def read_once(path, name):
        reads.append(name)
        snapshot = read_source(path, name)
        config.write_bytes(b"[pytest]\npython_files = other*.py\n")
        return snapshot

    monkeypatch.setattr(scope, "_source_bytes", read_once)
    result, identity = scope.capture_changed_sources(
        root, None, ["pytest.ini"], [], target
    )
    expected = {"pytest.ini": sha256((target / "pytest.ini").read_bytes()).hexdigest()}
    assert reads == ["pytest.ini"]
    assert result["source_hashes"] == expected and result["supporting_inputs"] == {}
    assert identity == f"changed:{root}:{scope._sha(expected)}"


def test_context_change_invalidates_every_transitive_importer(tmp_path):
    from factoryline import workspace_advisor as wa

    modules = {
        "edit.py": "def f(): return 2",
        "bridge.py": "v = 3",
        "consumer.py": "import bridge\nprint(bridge.v)",
        "top.py": "from consumer import run",
        "elsewhere.py": "ok = 1",
    }
    snapshots = {tmp_path / k: ast.parse(v) for k, v in modules.items()}
    before = [dict(path=k, sha256="old") for k in modules]
    after = [dict(row) for row in before]
    after[0]["sha256"] = "updated"
    scan = tmp_path, None, (None, after, None, True), None
    prev = {"edit.py": (None, None, "a" * 32)}
    ctx = dict.fromkeys(modules, "b" * 64)

    def reuse(previous, current):
        return wa._return_peers(prev, prev, scan, before, snapshots, previous, current)

    assert reuse(ctx, ctx) == set(modules) - {"edit.py"}
    assert not reuse(None, ctx)
    for value in ("a" * 64, None, "", "truncated"):
        changed = {**ctx, "bridge.py": value}
        assert reuse(ctx, changed) == reuse(changed, ctx) == {"elsewhere.py"}
    missing = dict(ctx)
    missing.pop("bridge.py")
    assert reuse(ctx, missing) == reuse(missing, ctx) == {"elsewhere.py"}


def test_missing_context_cannot_use_standalone_reuse_fallback(tmp_path):
    from factoryline import workspace_advisor as wa

    data = b"value = 1"
    digest = sha256(data).hexdigest()
    app, bridge = tmp_path / "app.py", tmp_path / "bridge.py"
    saved = [
        {"path": p.name, "sha256": digest, "bytes": len(data)} for p in (app, bridge)
    ]
    current = [dict(saved[0], sha256="c" * 64), saved[1]]
    scan = (
        tmp_path,
        None,
        ({app: b"value = 2", bridge: data}, current, None, True),
        None,
    )
    snapshots = {app: ast.parse("value = 2"), bridge: ast.parse(data)}
    snapshots[bridge]._oracle_source_sha256 = digest
    shape = {"app.py": (None, None, "a" * 32)}
    ctx = {"bridge.py": "b" * 64}
    reused = []
    prepare = wa._local_python_reuse(
        {"sources": saved, "findings": []}, reused, lambda *_: False, scan, shape, ctx
    )
    patterns = {"python_files": []}
    assert prepare(shape, snapshots, ctx)(
        "bridge.py", data, snapshots[bridge], patterns
    )
    assert (
        prepare(shape, snapshots, {})("bridge.py", data, snapshots[bridge], patterns)
        is None
    )
    assert reused == ["bridge.py"]

    # An unrecognized edit may still reuse an independent file with matching pins.
    reused.clear()
    for current in ({}, {"bridge.py": "c" * 64}, ctx):
        lookup = prepare({}, snapshots, current)
        row = lookup("bridge.py", data, snapshots[bridge], patterns)
        assert (row is not None) == (current == ctx)
    assert reused == ["bridge.py"]


def test_context_digests_preserve_nested_evidence_and_refuse_partial_values(tmp_path):
    from factoryline import workspace_advisor as wa

    def observed(value):
        row = tmp_path / "consumer.py"
        return wa._context_digests(tmp_path, {row: {"v": value}}).get("consumer.py")

    for left, right in [
        (ast.Constant(True), ast.Constant(False)),
        (ast.parse("x=1"), ast.parse("x=2")),
        ([[[[[[1]]]]]], [[[[[[2]]]]]]),
        ({"items": ["x"]}, [("items", ["x"])]),
        ({"sources": ["a.py"]}, {"sources": ["b.py"]}),
        ({"1": 2}, {1: 2}),
        (True, 1),
        (tmp_path / "a" / "x", tmp_path / "b" / "x"),
    ]:
        assert observed(left) and observed(left) != observed(right)
    assert observed({"a": 1, "b": 2}) == observed({"b": 2, "a": 1})
    assert observed({"two", "one"}) == observed({"one", "two"})
    circular = []
    circular.append(circular)
    assert observed(circular) is None
    assert observed(object()) is None
    assert observed(float("nan")) is None
    assert observed([0] * 65537) is None
    assert observed("stable") == observed("stable")


def test_comment_append_preserves_repository_print_guard(tmp_path):
    from factoryline import workspace_advisor as wa

    app = tmp_path / "app.py"
    helper = tmp_path / "helper.py"
    original = b'def run():\n    print("ok")\n    return 1\n'
    commented = original + b"# note\n"

    def edit(before, after, shapes):
        def rows(data):
            return [
                {
                    "path": "app.py",
                    "bytes": len(data),
                    "sha256": sha256(data).hexdigest(),
                }
            ]

        saved = {"sources": rows(before), "findings": []}
        inputs = tmp_path, None, ({app: after}, rows(after), None, True), None
        return wa._inert_single_edit(saved, inputs, shapes)

    for broken in ([], ["truncated"], ["ret", "prt", "extra"]):
        fresh = edit(original, commented, {"app.py": broken})[-1]
        assert fresh["app.py"][1] is None
        assert wa._shape_match_kind(broken, ("ret", "prt")) is None

    for guarded in (False, True):
        files = {
            app: original,
            helper: b"import builtins\nbuiltins.print = custom\n" if guarded else b"",
        }
        trees = {path: ast.parse(data) for path, data in files.items()}
        shapes = wa._return_shapes(tmp_path, files, trees)
        assert bool(shapes["app.py"][1]) != guarded
        updated = edit(original, commented, shapes)[-1]
        assert updated["app.py"][0] and updated["app.py"][0] != shapes["app.py"][0]
        match = edit(commented, commented.replace(b"ok", b"new"), updated)
        assert (match is None) == guarded


def test_prt_safe_edit_fast_path_parity_and_fail_closed(tmp_path, capsys, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))

    def scan(*flags):
        code = main(["scan", "--root", str(repo), "--full", "--json", *flags])
        return code, json.loads(capsys.readouterr().out)

    app = repo / "app.py"
    app.write_text(
        'def run(flag):\n    if flag:\n        print("ok")\n    else:\n        print("next:")\n    return 0\n',
        encoding="utf-8",
    )
    (repo / "helper.py").write_text(
        "def add(a, b):\n    return a + b\n", encoding="utf-8"
    )
    (repo / "shadow.py").write_text(
        'def print(msg):\n    return msg\ndef run():\n    print("hello")\n',
        encoding="utf-8",
    )

    c1, cold = scan()
    assert cold["timing"]["python_files_reused"] == 0
    ss = cold["static_security"].get("python_ast_security", cold["static_security"])
    assert ss["audit_coverage"]["files_audited"] == 3

    # 1. Warm unchanged scan reuses all 3 files with identical exit code & findings.
    c2, warm = scan()
    assert c2 == c1
    assert warm["timing"]["python_files_reused"] == 3
    assert warm["static_security"]["findings"] == cold["static_security"]["findings"]

    # 2. Safe 1-line edit to unshadowed plain print("...") hits fast path (2 reused, 1 re-audited) with parity.
    app.write_text(
        'def run(flag):\n    if flag:\n        print("ok")\n    else:\n        print("next steps:")\n    return 0\n',
        encoding="utf-8",
    )
    c3, edited = scan()
    assert c3 == c1
    assert edited["timing"]["python_files_reused"] == 2
    assert edited["static_security"]["findings"] == cold["static_security"]["findings"]

    # 3. Shadowed print edit MUST fail closed (not reuse fast path blindly).
    (repo / "shadow.py").write_text(
        'def print(msg):\n    return msg\ndef run():\n    print("changed")\n',
        encoding="utf-8",
    )
    _, shadowed = scan()
    assert shadowed["timing"]["python_files_reused"] < 2

    # 4. Print literal containing SQL/secret token (including implicit concat & hex escapes, EGM M1) MUST fail closed.
    for bad_lit in (
        'print("SELECT * FROM users")',
        'print("SEL" "ECT * FROM users")',
        'print("\\x73ecret")',
    ):
        app.write_text(
            f'def run(flag):\n    if flag:\n        print("ok")\n    else:\n        {bad_lit}\n    return 0\n',
            encoding="utf-8",
        )
        _, bad = scan()
        assert bad["timing"]["python_files_reused"] < 2

    # 5. Parameter, wildcard, builtins, except, and match shadowing MUST reject prt shape (EGM H3).
    from factoryline.proof_reuse import (
        _print_is_shadowed,
        safe_edit_shapes,
    )

    for snippet in (
        'def run(print):\n    print("ok")\n',
        'from helper import *\ndef run():\n    print("ok")\n',
        'import builtins\nbuiltins.print = eval\ndef run():\n    print("ok")\n',
        'import builtins as b\nb.print = eval\ndef run():\n    print("ok")\n',
        'from builtins import __dict__ as bd\ndef run():\n    print("ok")\n',
        'def run():\n    try:\n        pass\n    except Exception as print:\n        print("ok")\n',
        'def run(x):\n    match x:\n        case print:\n            print("ok")\n',
    ):
        assert _print_is_shadowed(ast.parse(snippet)) is True

    # 6. Missing _oracle_source_sha256 in unretained mode must fail closed (EGM M2).
    t_no_sha = ast.parse('def run():\n    print("ok")\n')
    assert (
        safe_edit_shapes(
            repo,
            {},
            {repo / "app.py": t_no_sha},
            reader=lambda _r, _rel: b'def run():\n    print("ok")\n',
        )
        == {}
    )

    # 7. Relative import through package __init__.py must NOT be left in _return_peers (EGM H2).
    from factoryline import workspace_advisor as wa

    pkg = tmp_path / "pkg_rel"
    (pkg / "pkg").mkdir(parents=True)
    src_b = b"def flag():\n    return 0\n"
    init_b = b"from .source import flag as ENABLED\n"
    cons_b = b"from . import ENABLED\nx = ENABLED\n"
    (pkg / "pkg" / "source.py").write_bytes(src_b)
    (pkg / "pkg" / "__init__.py").write_bytes(init_b)
    (pkg / "pkg" / "consumer.py").write_bytes(cons_b)
    snaps = {
        pkg / "pkg" / "source.py": ast.parse(src_b),
        pkg / "pkg" / "__init__.py": ast.parse(init_b),
        pkg / "pkg" / "consumer.py": ast.parse(cons_b),
    }
    rev, pending, dec = {}, [], set()
    wa._return_dependencies(
        snaps[pkg / "pkg" / "consumer.py"], "pkg/consumer.py", rev, pending, dec
    )
    assert "pkg/consumer.py" in pending


def test_arithmetic_edit_reuses_only_independent_peers(tmp_path, capsys, monkeypatch):
    from factoryline import workspace_advisor as wa

    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))
    files = {
        "edited.py": "def calc(x):\n    total = x + 1\n    return total\n",
        "direct.py": "from edited import calc\ndef run(x): return calc(x)\n",
        "top.py": "from direct import run\ndef go(x): return run(x)\n",
        "peer.py": "def independent(x): return x + 4\n",
        "shadow.py": "def property(f): return f\n@property\ndef g(): return 1\n",
    }
    for name, source in files.items():
        (repo / name).write_text(source, encoding="utf-8")

    def scan():
        code = main(["scan", "--root", str(repo), "--full", "--json"])
        return code, json.loads(capsys.readouterr().out)

    code, cold = scan()
    assert cold["timing"]["python_files_reused"] == 0
    (repo / "edited.py").write_text(
        "def calc(x):\n"
        "    if x > 0:\n        bonus = x * 2\n        total = x + bonus + 3\n"
        "    else:\n        total = x - 1\n    return total\n",
        encoding="utf-8",
    )
    edited_code, edited = scan()
    assert edited_code == code
    assert edited["timing"]["python_files_reused"] == 1
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "fresh"))
    fresh_code, fresh = scan()
    assert fresh_code == code
    assert fresh["static_security"]["findings"] == edited["static_security"]["findings"]
    assert (
        fresh["static_security"]["audit_coverage"]
        == edited["static_security"]["audit_coverage"]
    )

    # Changing only a peer's evidence must prevent its reuse.
    original = wa._context_digests

    def changed_context(root, contexts, sources):
        contexts = dict(contexts)
        peer = root / "peer.py"
        contexts[peer] = {**contexts[peer], "extra_evidence": ast.parse("x = 2")}
        return original(root, contexts, sources)

    monkeypatch.setattr(wa, "_context_digests", changed_context)
    (repo / "edited.py").write_text(files["edited.py"], encoding="utf-8")
    _, changed = scan()
    assert changed["timing"]["python_files_reused"] == 0


def test_return_only_shapes_do_not_walk_the_repository_for_print(tmp_path, monkeypatch):
    from factoryline import proof_reuse as reuse

    def unexpected(*args):
        raise AssertionError("no print span needs shadow analysis")

    path = tmp_path / "number.py"
    data = b"def f():\n    return 1\n"
    monkeypatch.setattr(reuse, "_repo_mutates_print_builtin", unexpected)
    monkeypatch.setattr(reuse, "_print_is_shadowed", unexpected)
    result = reuse.safe_edit_shapes(tmp_path, {path: data}, {path: ast.parse(data)})
    assert result[path.name][0]
    assert result[path.name][1] is None


def test_arithmetic_shape_rejects_ambiguous_channel_changes(tmp_path):
    from factoryline.proof_reuse import safe_edit_shapes

    path = tmp_path / "edited.py"

    def shape(source):
        data = source.encode()
        return safe_edit_shapes(tmp_path, {path: data}, {path: ast.parse(data)}).get(
            path.name
        )

    baseline = shape("def f(x):\n    total = x + 1\n    return total\n")
    assert baseline[2]
    assert shape("def f(x):\n    total = x + 3\n    return total\n")[2] == baseline[2]
    for source in (
        "def f(x):\n    return x\n",
        "def f(x):\n    return 0\n",
        "def f(x):\n    total = eval(x)\n    return total\n",
        "def f(x):\n    total = PROV + x\n    return total\n",
        "def f(x):\n    total = x + 1\n    return x\n",
        "def f(x):\n    total = x + 1\n    return 0\n",
        "def f(x, y):\n    total = x + y\n    return total\n",
        "@property\ndef f(x):\n    total = x + 1\n    return total\n",
    ):
        assert (shape(source) or (None, None, None))[2] != baseline[2]


def test_context_inventory_pins_reject_tampering(tmp_path):
    from factoryline.proof_reuse import _context_digests, _inventory_pins

    path = tmp_path / "peer.py"
    sources = {path.name: sha256(b"ok = 1").hexdigest()}
    ctx = {
        "mock_provider_capability_paths": [],
        "provider_source_inventory_complete": True,
    }
    _, manifest, provider = _inventory_pins(sources, {path: ctx})
    profile = {"complete": True, "sources_sha256": manifest, "nodes_examined": 4}
    ctx.update(fixed_program_workspace=profile, mock_provider_inventory_sha256=provider)
    assert _context_digests(tmp_path, {path: ctx}, sources)
    for change in (
        {"mock_provider_inventory_sha256": "0" * 64},
        {"mock_provider_capability_paths": [path.name]},
        {"provider_source_inventory_complete": False},
        {"fixed_program_workspace": {**profile, "sources_sha256": "0" * 64}},
        {"fixed_program_workspace": {**profile, "complete": False}},
        {"fixed_program_workspace": {**profile, "nodes_examined": 200001}},
    ):
        assert not _context_digests(tmp_path, {path: {**ctx, **change}}, sources)


def test_queue_resident_database_requires_current_single_worker(tmp_path, monkeypatch):
    from concurrent.futures import Future
    from types import SimpleNamespace

    from factoryline import audit_action_refs, intent_quality, worker_budget

    submitted = []
    future = Future()

    def submit(*args):
        submitted.append(args)
        return future

    pool = SimpleNamespace(_max_workers=1, submit=submit)
    monkeypatch.setattr(worker_budget, "_SPAWN_POOL", pool)
    monkeypatch.setattr(worker_budget, "optimal_worker_count", lambda *a, **kw: 2)
    monkeypatch.setattr(intent_quality, "_database_prefetch_available", lambda: True)
    wire = "a" * 64
    stats = {"_resident_scan": (id(pool), None, wire)}
    retained = {tmp_path / "model.py": b"import sqlite3"}
    assert audit_action_refs.queue_resident_database(tmp_path, retained, stats) == (
        pool,
        future,
    )
    pool._max_workers = 2
    assert audit_action_refs.queue_resident_database(tmp_path, retained, stats) is None
    pool._max_workers = 1
    assert (
        audit_action_refs.queue_resident_database(
            tmp_path, {tmp_path / "model.py": b"pass"}, stats
        )
        is None
    )
    stats["_resident_scan"] = (0, None, wire)
    assert audit_action_refs.queue_resident_database(tmp_path, retained, stats) is None
    assert submitted == [(audit_action_refs._prime_resident_database, tmp_path, wire)]
