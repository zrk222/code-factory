"""Native import-context tier boundaries, identity and immutability controls."""

import pytest
from factoryline import import_context as capture
from factoryline import type_intent_provider_provenance as provider
from factoryline.proof_reuse import evaluate_proofs, record_proof
from factoryline.incremental_scheduler import (
    SchedulerError,
    SCHEMA,
    compare_shadow,
    paths_intersect,
    plan_incremental,
    validate_schedule_manifest,
)
import ast
from copy import deepcopy
from test_runtime_audit_integrity import _JSON_TEST, _json_enum_graph
from pathlib import Path
from factoryline import intent_quality
from factoryline import review_audits as audit
from factoryline import atomic_review_audit as atomic


@pytest.mark.parametrize("change", ["appeared", "removed", "directory_removed"])
def test_batch_probe_rechecks_live_directory(tmp_path, change):
    from types import SimpleNamespace

    def probe(path, root):
        calls.append(path)
        return path if path.is_file() else None

    root = tmp_path.resolve()
    parent = root / "pkg"
    parent.mkdir()
    path = parent / "unit.py"
    calls = []
    batch = SimpleNamespace(
        helper=probe, resolved=root, probes={}, _stable=lambda: True
    )
    if change == "removed":
        path.touch()
    expected = path if path.exists() else None
    for _ in range(2):
        assert (
            atomic.batch_probe_import_path(batch, path, root, probe.__code__)
            == expected
        )
    assert calls == ([path] if expected else [])
    assert atomic.batch_probes_current(batch, probe.__code__)
    if change == "appeared":
        path.touch()
    elif change == "removed":
        path.unlink()
    else:
        parent.rmdir()
    assert not atomic.batch_probes_current(batch, probe.__code__)


@pytest.mark.parametrize("store", [None, {}])
def test_encoding_cache_checks_bytes_and_rejects_invalid_cookie(store):
    from io import BytesIO
    from tokenize import detect_encoding
    from types import SimpleNamespace

    epoch = SimpleNamespace(active=True)
    calls = []

    def detect(readline):
        calls.append(1)
        return detect_encoding(readline)

    def flags(data):
        return atomic.cached_utf8_ascii_flags(
            data, "same", store, epoch, detect, BytesIO
        )

    assert flags(b"ab") == flags(b"ab") == (True, True)
    assert len(calls) == 1
    assert flags("é".encode()) == (True, False)
    assert flags(b"# coding: invalid-encoding") is None
    assert len(calls) == 3
    assert hasattr(epoch, "encoding_cache") == (store is None)


def test_captured_inventory_deepcopy_preserves_immutable_paths_and_copies_containers(
    tmp_path,
):
    path = tmp_path / "module.py"
    inventory = capture.CapturedImportInventory(tmp_path, [path])
    tree = ast.parse("value = 1")
    tree.inventory = inventory
    copied = deepcopy({"tree": tree, "changes": []})
    assert copied["tree"] is not tree
    assert copied["tree"].inventory is inventory
    copied["changes"].append("new")
    assert inventory.paths == {path: path}
    with pytest.raises(TypeError):
        copied["tree"].inventory.paths[path] = tmp_path / "other.py"
    with pytest.raises(AttributeError):
        copied["tree"].inventory.root = tmp_path / "other"


def test_source_snapshot_deepcopy_discards_runtime_memo_and_rebinds_ast(tmp_path):
    import hashlib
    import sys
    from types import SimpleNamespace

    from factoryline.credential_role_constructor_provider import SourceSnapshotIndex

    path = tmp_path / "module.py"
    raw = b"value = 1\n"
    digest = hashlib.sha256(raw).hexdigest()
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    index.producer_fingerprints = {path: "captured-generation"}
    index.validate(path)
    tree._security_source_model = index
    index.class_chain_memo = SimpleNamespace(audit=sys, entries={"stale": object()})

    copied = deepcopy({"tree": tree, "changes": []})
    copied_tree = copied["tree"]
    copied_index = copied_tree._security_source_model

    assert copied_tree is not tree
    assert copied_index is not index
    assert copied_index.snapshots[path] is copied_tree
    assert copied_index.source_bytes is not index.source_bytes
    assert copied_index.inventory is not index.inventory
    assert copied_index.producer_fingerprints == index.producer_fingerprints
    assert copied_index.validated == copied_index.parents == {}
    assert not hasattr(copied_index, "class_chain_memo")
    copied["changes"].append("new")
    assert copied["changes"] == ["new"]


@pytest.mark.parametrize(
    "size,tier",
    [
        (0, "standard-static-v1"),
        (460, "standard-static-v1"),
        (461, "expanded-static-v1"),
        (2000, "expanded-static-v1"),
        (2001, "unsupported"),
        (True, "unsupported"),
        (-1, "unsupported"),
    ],
)
def test_import_profile_has_bounded_deterministic_selection(size, tier):
    assert capture.native_import_profile(size)["id"] == tier


@pytest.mark.parametrize("size", [1, 461])
@pytest.mark.parametrize("limit", ["bindings", "characters"])
def test_each_tier_accepts_the_limit_then_rejects_entire_view(tmp_path, size, limit):
    source = tmp_path / "source.py"
    views = capture.new_import_views(size)
    imported = {"Alias": (source, "Name")}
    cost = len("Alias") + len(str(source)) + len("Name")
    maximum = views["profile"][limit]
    views[limit] = maximum - (1 if limit == "bindings" else cost)
    capture.capture_project_imports(views, source, imported, {})
    assert source in views["resolved"]
    assert views[limit] == maximum
    capture.capture_project_imports(views, source, imported, {})
    assert views == {}
    capture.capture_project_imports(views, source, {}, {})
    assert views == {}


def test_exact_inventory_and_tier_are_required_and_views_are_immutable(tmp_path):
    source = tmp_path / "source.py"
    snapshots = {source: object()}
    eligible = {source.resolve(): source}
    imported = {"Alias": (source, "Name")}
    views = capture.new_import_views(1)
    capture.capture_project_imports(views, source, imported, eligible)
    imported.clear()
    selected = capture.project_import_views(views, snapshots)
    assert selected[source]["Alias"] == (source, "Name")
    with pytest.raises(TypeError):
        selected[source]["Alias"] = (source, "Other")
    with pytest.raises(TypeError):
        selected[source] = {}
    assert capture.project_import_views(views, {}) is None
    views["profile"] = capture.native_import_profile(461)
    assert capture.project_import_views(views, snapshots) is None
    views["profile"] = capture.native_import_profile(1)
    views["resolved"].clear()
    assert capture.project_import_views(views, snapshots) is None


def test_foreign_or_unsupported_limits_cannot_create_a_partial_view(tmp_path):
    source = tmp_path / "source.py"
    for profile in (
        {"id": "custom", "bindings": 999999, "characters": 9999999},
        capture.native_import_profile(2001),
    ):
        views = capture.new_import_views(1)
        views["profile"] = profile
        capture.capture_project_imports(views, source, {}, {})
        assert views == {}


def test_tier_is_declared_in_cache_configuration_and_scan_metadata():
    standard = capture.import_configuration({}, None, 460)
    expanded = capture.import_configuration({}, None, 461)
    assert standard != expanded
    assert expanded["native_import_context"] == {
        "id": "expanded-static-v1",
        "bindings": 8192,
        "characters": 2097152,
    }
    metadata = capture.import_context_metadata([None] * 461, [], [])
    assert metadata["import_context_profile"] == expanded["native_import_context"]
    assert metadata["resolved_edges"] == []
    assert metadata["edge_count"] == 0


def test_profile_helper_implementation_is_part_of_context_cache_identity(
    tmp_path, monkeypatch
):
    from factoryline import review_audits as audit

    original = audit.contracts.native_import_profile
    identity = capture.import_configuration({}, None, 1)
    before = audit._oracle_context_cache_key(tmp_path, [], identity)

    def replaced(size):
        return original(size)

    monkeypatch.setattr(audit.contracts, "native_import_profile", replaced)
    after = audit._oracle_context_cache_key(tmp_path, [], identity)
    assert before != after


def test_native_context_cold_warm_keeps_the_same_profile_and_evidence(tmp_path):
    from factoryline import review_audits as audit
    from factoryline.review_integrity import encode_structural_context

    (tmp_path / "base.py").write_text(
        "class Adapter:\n    def run(self): raise NotImplementedError\n"
    )
    (tmp_path / "impl.py").write_text(
        "from base import Adapter\nclass Impl(Adapter):\n    def run(self): return 1\n"
    )
    files = sorted(tmp_path.glob("*.py"))
    audit._oracle_context_cache_clear()
    cold = audit._project_oracle_context(tmp_path, files)
    warm = audit._project_oracle_context(tmp_path, files)
    assert encode_structural_context(cold[0]) == encode_structural_context(warm[0])
    assert cold[1:] == warm[1:]
    assert audit._oracle_context_cache_info()["hits"] >= 1


@pytest.mark.parametrize("inventory_kind", ["mapping", "set"])
def test_provider_initializer_resolution_retains_exact_eligible_paths(
    tmp_path, inventory_kind
):
    from factoryline.context_efficiency import _provider_package_initializers

    source = tmp_path / "package" / "nested" / "module.py"
    initializers = [tmp_path / "__init__.py", source.parent / "__init__.py"]
    initializers.append(source.parent.parent / "__init__.py")
    for path in [source, *initializers]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")
    eligible = {path.resolve(): path for path in [source, *initializers]}
    if inventory_kind == "set":
        eligible = set(eligible.values())

    assert _provider_package_initializers(
        tmp_path, [source, source], eligible
    ) == sorted(initializers)
    excluded = source.parent / "__init__.py"
    if isinstance(eligible, dict):
        eligible.pop(excluded.resolve())
    else:
        eligible.remove(excluded)
    assert _provider_package_initializers(tmp_path, [source], eligible) == sorted(
        path for path in initializers if path != excluded
    )


def test_provider_initializer_resolution_does_not_scan_above_root(tmp_path):
    from factoryline.context_efficiency import _provider_package_initializers

    root = tmp_path / "project"
    source = root / "package" / "module.py"
    outside = tmp_path / "__init__.py"
    inside = root / "__init__.py"
    eligible = {path.resolve(): path for path in [outside, inside]}
    assert _provider_package_initializers(root, [source], eligible) == [inside]


def test_provider_initializer_resolves_root_and_each_initializer_once(
    tmp_path, monkeypatch
):
    from pathlib import Path

    from factoryline.context_efficiency import _provider_package_initializers

    source = tmp_path / "package" / "nested" / "module.py"
    initializer = source.parent / "__init__.py"
    eligible = {initializer.resolve(): initializer}
    original = Path.resolve
    calls = []

    def counted(path, *args, **kwargs):
        calls.append(path)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", counted)
    assert _provider_package_initializers(tmp_path, [source], eligible) == [initializer]
    assert calls.count(tmp_path) == 1
    assert calls.count(initializer) == 1
    assert len(calls) == 5


def test_provider_initializer_resolution_preserves_symlink_canonicalization(tmp_path):
    from factoryline.context_efficiency import _provider_package_initializers

    actual = tmp_path / "actual"
    actual.mkdir()
    source = actual / "module.py"
    source.write_text("", encoding="utf-8")
    initializer = actual / "__init__.py"
    initializer.write_text("", encoding="utf-8")
    linked = tmp_path / "linked"
    try:
        linked.symlink_to(actual, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    eligible = {initializer.resolve(): linked / "__init__.py"}
    assert _provider_package_initializers(linked, [linked / "module.py"], eligible) == [
        linked / "__init__.py"
    ]


@pytest.mark.parametrize("mutation", ["inventory", "tree"])
def test_initializer_lookup_rejects_changed_generation(tmp_path, mutation):
    import ast

    from factoryline.context_efficiency import captured_import_resolver

    source = tmp_path / "module.py"
    snapshots = {source: ast.parse("pass")}
    eligible = {source.resolve(): source}
    _, initializers, _validate = captured_import_resolver(
        tmp_path, snapshots, eligible, lambda *args: {}, with_initializers=True
    )
    initializers([source])
    if mutation == "inventory":
        eligible.clear()
    else:
        snapshots[source] = ast.parse("pass")
    with pytest.raises(ValueError, match="outside its captured generation"):
        initializers([source])


@pytest.mark.parametrize("mutation", ["binding", "code"])
def test_initializer_lookup_rejects_changed_helper(tmp_path, monkeypatch, mutation):
    from factoryline import context_efficiency as context

    _, initializers, _validate = context.captured_import_resolver(
        tmp_path, {}, {}, lambda *args: {}, with_initializers=True
    )
    initializers([])

    def replacement(root, sources, eligible):
        return []

    if mutation == "binding":
        monkeypatch.setattr(provider, "_provider_package_initializers", replacement)
    else:
        monkeypatch.setattr(
            context._provider_package_initializers, "__code__", replacement.__code__
        )
    with pytest.raises(ValueError, match="Initializer helper changed"):
        initializers([])


def test_initializer_groups_share_probes_but_recheck_all_paths(tmp_path, monkeypatch):
    from pathlib import Path

    root = tmp_path.resolve()
    package = root / "pkg"
    package.mkdir()
    a, b, init = (package / n for n in ("a.py", "b.py", "__init__.py"))
    for path in (a, b, init):
        path.touch()
    paths = {p: p for p in (a, b, init)}
    calls = []
    original = Path.resolve

    def counted(path):
        calls.append(path)
        return original(path)

    lookup, validate = provider.captured_initializer_lookup(
        root, paths, paths, lambda *_: None
    )
    monkeypatch.setattr(Path, "resolve", counted)
    for group in ([a], [b, a], [a, b, a]):
        assert lookup(group) == [init]
    probes = {a, b, root, init, root / "__init__.py"}
    assert set(calls) == probes and len(calls) == len(probes)
    calls.clear()
    validate()
    assert set(calls) == probes and len(calls) == len(probes)
    monkeypatch.setattr(Path, "resolve", lambda p: b if p == init else original(p))
    with pytest.raises(ValueError, match="Initializer paths changed"):
        validate()


def test_initializer_lookup_memoizes_exact_groups_and_returns_copies(
    tmp_path, monkeypatch
):
    from factoryline import context_efficiency as context

    first = tmp_path / "first.py"
    second = tmp_path / "second.py"
    calls = []

    def arbitrary_helper(root, sources, eligible):
        calls.append(tuple(sources))
        return [root / f"arity_{len(sources)}.py"]

    monkeypatch.setattr(provider, "_provider_package_initializers", arbitrary_helper)
    _, lookup, validate = context.captured_import_resolver(
        tmp_path,
        {first: object(), second: object()},
        {first: first, second: second},
        lambda *args: {},
        with_initializers=True,
    )
    groups = [[], [first], [first, second], [second, first]]
    for group in groups:
        expected = arbitrary_helper(tmp_path, group, {})
        observed = lookup(group)
        assert observed == expected
        observed.clear()
        assert lookup(group) == expected
    assert calls == [item for group in groups for item in [tuple(group), tuple(group)]]
    context.captured_import_resolver(
        tmp_path, {}, {}, lambda *args: {}, with_initializers=True
    )[1]([])
    assert calls[-1] == ()
    assert len(calls) == 9


@pytest.mark.parametrize("module_count,complete", [(62, True), (63, True), (64, False)])
def test_initializer_lookup_preserves_exact_closure_cycle_and_bound(
    tmp_path, module_count, complete
):
    import ast

    from factoryline.context_efficiency import (
        captured_import_resolver,
        captured_local_import_closure,
    )

    modules = [tmp_path / f"module_{index}.py" for index in range(module_count)]
    initializer = tmp_path / "__init__.py"
    snapshots = {path: ast.parse("pass") for path in [*modules, initializer]}
    for tree in snapshots.values():
        tree._oracle_source_sha256 = "b" * 64
    eligible = {path.resolve(): path for path in snapshots}
    imports = {
        source: {"Next": (modules[(index + 1) % module_count], "Name")}
        for index, source in enumerate(modules)
    }
    imports[initializer] = {}
    resolve, lookup, validate = captured_import_resolver(
        tmp_path,
        snapshots,
        eligible,
        lambda root, source, tree, inventory: imports[source],
        with_initializers=True,
    )
    arguments = (
        tmp_path,
        {"Start": (modules[0], "Name")},
        snapshots,
        eligible,
        resolve,
    )
    expected = captured_local_import_closure(*arguments, extra_sources=[modules[0]])
    observed = captured_local_import_closure(
        *arguments, extra_sources=[modules[0]], initializer_lookup=lookup
    )
    assert observed == expected
    rows, actual_complete = observed
    assert actual_complete is complete
    if complete:
        assert len(rows) == module_count + 1
    else:
        assert rows == []


@pytest.mark.parametrize("foreign", ["inventory", "source"])
def test_initializer_lookup_uses_fresh_results_outside_canonical_inventory(
    tmp_path, monkeypatch, foreign
):
    from factoryline import context_efficiency as context

    source = tmp_path / "source.py"
    seen = []

    def counted(root, sources, eligible):
        seen.append(tuple(sources))
        return []

    monkeypatch.setattr(provider, "_provider_package_initializers", counted)
    eligible = {source: source}
    query = [source]
    if foreign == "inventory":
        eligible = {source: tmp_path / "alias.py"}
    else:
        query = [tmp_path / "foreign.py"]
    _, lookup, validate = context.captured_import_resolver(
        tmp_path,
        {source: object()},
        eligible,
        lambda *args: {},
        with_initializers=True,
    )
    assert lookup(query) == lookup(query) == []
    assert len(seen) == 2
    validate()


def test_initializer_validation_rejects_a_new_previously_absent_alias(tmp_path):
    import ast

    from factoryline import context_efficiency as context

    source = tmp_path / "package" / "module.py"
    source.parent.mkdir()
    source.write_text("value = 1", encoding="utf-8")
    poison = tmp_path / "poison.py"
    poison.write_text("value = 1", encoding="utf-8")
    snapshots = {path: ast.parse(path.read_text()) for path in [source, poison]}
    eligible = {path: path for path in snapshots}
    _, lookup, validate = context.captured_import_resolver(
        tmp_path, snapshots, eligible, lambda *args: {}, with_initializers=True
    )
    assert lookup([source]) == []
    validate()
    initializer = source.parent / "__init__.py"
    try:
        initializer.symlink_to(poison)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert lookup([source]) == []
    assert context._provider_package_initializers(tmp_path, [source], eligible) == [
        poison
    ]
    with pytest.raises(ValueError, match="Initializer paths changed"):
        validate()


def test_native_context_builder_requires_initializer_validation_before_cache(
    tmp_path, monkeypatch
):
    from factoryline import context_efficiency as context
    from factoryline import review_audits as audit

    (tmp_path / "source.py").write_text("value = 1", encoding="utf-8")
    original = context.captured_import_resolver
    observed = []
    cache_writes = []

    def captured(*args, **kwargs):
        resolve, lookup, validate = original(*args, **kwargs)

        def rejected():
            observed.append("validated")
            validate()
            raise ValueError("initializer-validation-sentinel")

        return resolve, lookup, rejected

    monkeypatch.setattr(context, "captured_import_resolver", captured)
    monkeypatch.setattr(
        audit, "_oracle_context_cache_write", lambda *args: cache_writes.append(args)
    )
    with pytest.raises(ValueError, match="initializer-validation-sentinel"):
        audit.security_scan(tmp_path, cache_enabled=True)
    assert observed == ["validated"]
    assert cache_writes == []


def test_initializer_factory_implementation_participates_in_cache_epoch(
    tmp_path, monkeypatch
):
    from factoryline import context_efficiency as context
    from factoryline import review_audits as audit

    original = context.captured_initializer_lookup
    assert original in context.provider_context_cache_helpers(audit.contracts)
    before = audit._oracle_context_cache_key(tmp_path, [], {})

    def replacement(*args, **kwargs):
        return original(*args, **kwargs)

    monkeypatch.setattr(context, "captured_initializer_lookup", replacement)
    after = audit._oracle_context_cache_key(tmp_path, [], {})
    assert before != after


def test_initializer_probe_replacement_invalidates_captured_context(
    tmp_path, monkeypatch
):
    from factoryline import review_audits as audit

    previous = provider._initializer_probes
    before = audit._oracle_context_cache_key(tmp_path, [], {})
    monkeypatch.setattr(provider, "_initializer_probes", lambda *args: previous(*args))
    assert audit._oracle_context_cache_key(tmp_path, [], {}) != before


def _manifest(**overrides):
    value = {
        "schema": SCHEMA,
        "plan_id": "plan-1",
        "assurance_level": "isolated_worker",
        "changed_paths": ["src/app.py"],
        "dependency_closure": {"lint": ["src/app.py"], "tests": ["src/app.py"]},
        "gates": [
            {"id": "lint", "depends_on": [], "side_effects": False, "proof": None},
            {
                "id": "tests",
                "depends_on": ["lint"],
                "side_effects": False,
                "proof": None,
            },
        ],
    }
    value.update(overrides)
    return value


@pytest.mark.parametrize(
    "change,expected",
    [
        ("edit", {"tsx"}),
        ("silent-edit", {"tsx"}),
        ("shared", {"tsx", "go", "rust"}),
        ("crosspackage", {"go", "rust"}),
        ("delete", {"tsx"}),
        ("rename", {"tsx"}),
        ("lock", {"tsx", "go", "rust"}),
        ("tool", {"tsx", "go", "rust"}),
    ],
)
def test_polyglot_content_proof_routing_and_fixture_execution_shadow(
    tmp_path, change, expected
):
    """Execute a content-report fixture; this does not qualify any native scanner."""
    import json
    import subprocess
    import sys
    import time

    sources = {"tsx": "web/app.tsx", "go": "server/app.go", "rust": "core/app.rs"}
    shared = ["rules.json", "deps.lock"]
    for name in [*sources.values(), *shared]:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("safe\n", encoding="utf-8")
    script = (
        "import pathlib,sys,json,hashlib; "
        "rows={p:hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest() "
        "if pathlib.Path(p).exists() else 'MISSING' for p in sys.argv[2:]}; "
        "print(json.dumps({'state':'INCOMPLETE' if 'MISSING' in rows.values() else 'OBSERVED',"
        "'inputs':rows,'tool':sys.argv[1]},sort_keys=True))"
    )
    proofs, closures = {}, {}
    for package, source in sources.items():
        inputs = [source, *shared, *([sources["go"]] if package == "rust" else [])]
        proofs[package] = {
            "name": package,
            "command": [sys.executable, "-B", "-c", script, "1", *inputs],
            "inputs": inputs,
            "outputs": [f"{package}.json"],
            "relevant_paths": inputs,
            "read_only": True,
            "safe_to_skip": False,
            "toolchain": {"fixture": "1"},
            "environment": {"mode": "offline"},
        }
        closures[package] = [
            source.split("/")[0],
            *shared,
            *([sources["go"]] if package == "rust" else []),
        ]

    def plan(changed):
        return plan_incremental(
            tmp_path,
            _manifest(
                changed_paths=changed or ["docs/readme.md"],
                gates=[
                    {"id": key, "depends_on": [], "side_effects": False, "proof": proof}
                    for key, proof in proofs.items()
                ],
                dependency_closure=closures,
            ),
        )

    def execute(proof):
        raw = subprocess.check_output(proof["command"], cwd=tmp_path)
        (tmp_path / proof["outputs"][0]).write_bytes(raw)
        return json.loads(raw)

    assert {row["disposition"] for row in plan([])["items"]} == {"RUN"}
    for proof in proofs.values():
        started = time.perf_counter()
        execute(proof)
        record_proof(
            tmp_path,
            proof,
            elapsed_ms=max(1, round((time.perf_counter() - started) * 1000)),
        )
    assert {row["disposition"] for row in plan([])["items"]} == {"REUSE"}
    target = {
        "shared": shared[0],
        "lock": shared[1],
        "crosspackage": sources["go"],
    }.get(change, sources["tsx"])
    changed = [] if change == "silent-edit" else [target]
    if change == "delete":
        (tmp_path / target).unlink()
    elif change == "rename":
        renamed = "web/renamed.tsx"
        (tmp_path / target).rename(tmp_path / renamed)
        changed.append(renamed)
        proofs["tsx"]["inputs"][0] = renamed
        proofs["tsx"]["command"][-3] = renamed
    elif change == "tool":
        changed = []
        for proof in proofs.values():
            proof["toolchain"]["fixture"] = "2"
            proof["command"][4] = "2"
    else:
        (tmp_path / target).write_text("changed\n", encoding="utf-8")
    routed = plan(changed)
    assert {
        row["id"] for row in routed["items"] if row["disposition"] == "RUN"
    } == expected
    incremental = {
        row["id"]: execute(proofs[row["id"]])
        if row["disposition"] == "RUN"
        else json.loads((tmp_path / proofs[row["id"]]["outputs"][0]).read_bytes())
        for row in routed["items"]
    }
    full = {key: execute(proof) for key, proof in proofs.items()}
    assert full["tsx"]["state"] == ("INCOMPLETE" if change == "delete" else "OBSERVED")
    envelope = {"assurance_level": "isolated_worker", "obligations": list(proofs)}
    assert compare_shadow(
        {**envelope, "findings": incremental}, {**envelope, "findings": full}
    )["shadow_equivalent"]


def test_unknown_closure_fails_closed_to_run_and_preserves_topological_order():
    result = plan_incremental(
        __import__("pathlib").Path.cwd(),
        _manifest(dependency_closure={"lint": ["src/app.py"]}),
    )
    assert result["order"] == ["lint", "tests"]
    assert result["findings"]["tests"]["disposition"] == "RUN"
    assert result["findings"]["tests"]["reason"] == "PROOF_RELEVANCE_FAIL_CLOSED"
    assert result["authority"] == "none"


def test_changed_dependency_closure_forces_run_even_with_reusable_proof():
    manifest = _manifest(
        gates=[
            {
                "id": "lint",
                "depends_on": [],
                "side_effects": False,
                "proof": {"assurance_level": "isolated_worker"},
            }
        ],
        dependency_closure={"lint": ["src/app.py"]},
    )
    result = plan_incremental(__import__("pathlib").Path.cwd(), manifest)
    assert result["findings"]["lint"]["disposition"] == "RUN"
    assert result["findings"]["lint"]["reason"] == "DEPENDENCY_CLOSURE_CHANGED"


def test_side_effect_block_propagates_to_dependents():
    manifest = _manifest(
        gates=[
            {"id": "lint", "depends_on": [], "side_effects": True, "proof": None},
            {
                "id": "tests",
                "depends_on": ["lint"],
                "side_effects": False,
                "proof": None,
            },
        ]
    )
    result = plan_incremental(__import__("pathlib").Path.cwd(), manifest)
    assert result["findings"]["lint"]["disposition"] == "BLOCK"
    assert result["findings"]["lint"]["reason"] == "PROOF_SIDE_EFFECT_REUSE_REFUSED"
    assert result["findings"]["tests"]["disposition"] == "BLOCK"
    assert result["findings"]["tests"]["reason"] == "SCHEDULER_DEPENDENCY_BLOCKED"


def test_cycle_and_unsafe_path_are_rejected():
    cyclic = _manifest(
        gates=[
            {"id": "a", "depends_on": ["b"], "side_effects": False, "proof": None},
            {"id": "b", "depends_on": ["a"], "side_effects": False, "proof": None},
        ],
        dependency_closure={"a": ["src/app.py"], "b": ["src/app.py"]},
    )
    with pytest.raises(SchedulerError, match="E_SCHEDULE_CYCLE"):
        plan_incremental(__import__("pathlib").Path.cwd(), cyclic)
    with pytest.raises(SchedulerError, match="unsafe path"):
        validate_schedule_manifest(_manifest(changed_paths=["../secrets.txt"]))
    with pytest.raises(SchedulerError, match="unsafe path"):
        validate_schedule_manifest(_manifest(changed_paths=[".."]))
    with pytest.raises(SchedulerError, match="unsafe path"):
        validate_schedule_manifest(_manifest(changed_paths=["C:\\secrets.txt"]))


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("src/app.py", "src", True),
        ("src/app.py", "src/app.py", True),
        ("src/app.py", "src/apply.py", False),
        ("Src\\App.py", "src", True),
        (".factory/receipts/run.json", ".factory/receipts", True),
        ("./.factory/run.json", "factory/run.json", False),
        ("", "src", False),
    ],
)
def test_paths_intersect_is_conservative_and_segment_aware(
    left: str, right: str, expected: bool
):
    assert paths_intersect(left, right) is expected


def test_shadow_comparison_exposes_differences_without_authority():
    incremental = {
        "assurance_level": "isolated_worker",
        "obligations": ["lint"],
        "findings": {"lint": {"disposition": "RUN"}},
    }
    full = {
        "assurance_level": "isolated_worker",
        "obligations": ["lint"],
        "findings": {"lint": {"disposition": "RUN"}},
    }
    assert compare_shadow(incremental, full)["shadow_equivalent"] is True
    full["findings"]["lint"]["disposition"] = "BLOCK"
    result = compare_shadow(incremental, full)
    assert result["shadow_equivalent"] is False
    assert "lint" in result["differences"]["findings_changed"]
    assert result["release_approval"] is False


def test_incremental_plan_batches_duplicate_proof_names_without_persistence(
    tmp_path, monkeypatch
):
    import factoryline.proof_reuse as proof_reuse

    source = tmp_path / "src" / "app.py"
    source.parent.mkdir(parents=True)
    source.write_text("print('ok')\n", encoding="utf-8")
    outputs = []
    proofs = []
    for index in range(2):
        output = tmp_path / "dist" / f"result-{index}.json"
        output.parent.mkdir(exist_ok=True)
        output.write_text('{"passed":true}\n', encoding="utf-8")
        outputs.append(output)
        proof = {
            "name": "same-proof-name",
            "command": ["python", "-m", f"check{index}"],
            "inputs": ["src/app.py"],
            "outputs": [output.relative_to(tmp_path).as_posix()],
            "relevant_paths": ["src"],
            "safe_to_skip": False,
            "read_only": True,
            "toolchain": {"python": "3.11.9"},
            "environment": {"os": "windows"},
        }
        record_proof(tmp_path, proof, elapsed_ms=1000)
        proofs.append(proof)

    manifest = _manifest(
        changed_paths=["docs/readme.md"],
        gates=[
            {
                "id": f"gate-{index}",
                "depends_on": [],
                "side_effects": False,
                "proof": proof,
            }
            for index, proof in enumerate(proofs)
        ],
        dependency_closure={f"gate-{index}": ["src/app.py"] for index in range(2)},
    )
    original_evaluate = proof_reuse.evaluate_proofs
    calls = []

    def count_batch(*args, **kwargs):
        calls.append(len(args[1]["gates"]))
        return original_evaluate(*args, **kwargs)

    writes = 0
    original_atomic = proof_reuse._atomic_json

    def count_atomic(*args, **kwargs):
        nonlocal writes
        writes += 1
        return original_atomic(*args, **kwargs)

    monkeypatch.setattr(proof_reuse, "evaluate_proofs", count_batch)
    monkeypatch.setattr(proof_reuse, "_atomic_json", count_atomic)
    monkeypatch.setattr(
        "tempfile.TemporaryDirectory",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("temp directory")),
    )
    destination = tmp_path / "incremental-plan.json"
    result = plan_incremental(tmp_path, manifest, out=destination)

    assert calls == [2]
    assert writes == 0
    assert destination.is_file()
    assert not (tmp_path / ".factory" / "proof-plans").exists()
    assert [row["disposition"] for row in result["items"]] == ["REUSE", "REUSE"]
    for row, proof in zip(result["items"], proofs, strict=True):
        single = evaluate_proofs(
            tmp_path,
            {"schema": "factory.proof-request.v1", "gates": [proof]},
            changed_paths=["docs/readme.md"],
        )["items"][0]
        assert row["proof"] == {
            "proof_key": single["proof_key"],
            "receipt_sha256": single["receipt_sha256"],
        }
        assert row["reason"] == single["reason"]


"""Immutable native scope indexes reuse traversal without accepting rebinding."""


def test_scope_write_index_is_shared_across_names(tmp_path, monkeypatch):
    graph = _json_enum_graph(tmp_path)
    scope = graph.functions[tmp_path.resolve() / "test_api.py", "test_invalid_password"]
    graph.assignment_cache.clear()
    calls = []
    original = graph._walk

    def observed(node):
        if node is scope:
            calls.append(node)
        yield from original(node)

    monkeypatch.setattr(graph, "_walk", observed)
    response = graph._unique_name_assignment(scope, "response")
    data = graph._unique_name_assignment(scope, "data")
    assert isinstance(response, ast.Assign)
    assert isinstance(data, ast.Assign)
    assert graph._unique_name_assignment(scope, "response") is response
    assert graph._unique_name_assignment(scope, "missing") is None
    assert len(calls) == 1


def test_scope_index_retains_later_rebinding_veto(tmp_path):
    graph = _json_enum_graph(
        tmp_path, test_source=_JSON_TEST + "    response = supplied\n"
    )
    scope = graph.functions[tmp_path.resolve() / "test_api.py", "test_invalid_password"]
    assert graph._unique_name_assignment(scope, "response") is None
    assert not graph.witnesses()


TARGETS = {
    "factoryline/codex_metadata.py": {"audit_metadata"},
    "factoryline/oracle_firewall.py": {
        "seal_oracle_contract",
        "compile_oracle_challenge",
        "validate_oracle_challenge_plan",
        "verify_oracle_challenge_result",
        "record_oracle_incident",
    },
}
BRANCHES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.IfExp,
    ast.comprehension,
    ast.ExceptHandler,
    ast.Match,
)


def test_public_oracle_coordinators_stay_within_ten_branches() -> None:
    found = set()
    for filename, names in TARGETS.items():
        tree = ast.parse(Path(filename).read_text(encoding="utf-8"), filename=filename)
        for node in tree.body:
            if (
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name in names
            ):
                found.add(node.name)
                assert (
                    sum(isinstance(item, BRANCHES) for item in ast.walk(node)) <= 10
                ), node.name
    assert found == set().union(*TARGETS.values())


def test_a2a_validators_stay_within_forgeline_complexity_limit() -> None:
    """Preserve the measured refactor, including its extracted validators."""
    tree = ast.parse(Path("factoryline/agentic_control.py").read_text(encoding="utf-8"))
    functions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and (node.name.startswith("_a2a_") or node.name == "audit_a2a_agent_card")
    ]
    assert len(functions) == 14
    for node in functions:
        complexity = 1
        for child in ast.walk(node):
            if isinstance(
                child,
                (
                    ast.If,
                    ast.For,
                    ast.While,
                    ast.ExceptHandler,
                    ast.With,
                    ast.Assert,
                    ast.IfExp,
                ),
            ):
                complexity += 1
            elif isinstance(child, ast.BoolOp):
                complexity += len(child.values) - 1
        assert complexity <= 10, (node.name, complexity)


"""Host overrides must remain visible to the real type-intent policy."""


@pytest.fixture
def isolated_host(tmp_path, monkeypatch):
    for name in ("HOME", "USERPROFILE", "APPDATA", "XDG_CONFIG_HOME", "ProgramFiles"):
        directory = tmp_path / name.lower()
        directory.mkdir()
        monkeypatch.setenv(name, str(directory))
    for name in (
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "TY_CONFIG_FILE",
    ):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


@pytest.mark.parametrize(
    "name",
    [
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
    ],
)
def test_git_environment_override_still_vetoes_type_credit(
    isolated_host, monkeypatch, name
):
    monkeypatch.setenv(name, "1")
    state, safe = intent_quality._ty_global_git_configuration(65536)
    assert safe is False
    assert state["state"] == "environment_override"


@pytest.mark.parametrize(
    "relative", ["userprofile/.gitconfig", "xdg_config_home/git/config"]
)
@pytest.mark.parametrize(
    "content", ["[include]\npath = external\n", "[core]\nexcludesFile = external\n"]
)
def test_host_git_file_still_vetoes_type_credit(isolated_host, relative, content):
    # Path.home uses USERPROFILE on Windows and HOME on POSIX.
    from pathlib import Path

    target = isolated_host / relative
    if relative == "userprofile/.gitconfig":
        target = Path.home() / ".gitconfig"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    state, safe = intent_quality._ty_global_git_configuration(65536)
    assert safe is False
    assert state["state"] in {"include", "global_ignore_configured"}


def test_host_ty_configuration_still_vetoes_type_credit(isolated_host):
    config = isolated_host / "appdata/ty/ty.toml"
    config.parent.mkdir()
    config.write_text("[src]\nexclude = ['tests']\n", encoding="utf-8")
    assert intent_quality._ty_external_config_state(isolated_host) == {
        "state": "unknown",
        "config_override": True,
    }


"""Unknown-oracle guidance remains advisory and does not change detection."""


def test_unknown_callback_includes_existing_native_probe_guidance(tmp_path):
    (tmp_path / "test_case.py").write_text(
        "def test_behavior(runner):\n"
        "    def check():\n"
        "        assert compute() == 42\n"
        "    runner.callback = check\n",
        encoding="utf-8",
    )
    report = audit.security_scan(tmp_path, cache_enabled=False)
    finding = next(
        f for f in report["findings"] if f["code"] == "QUALITY_UNKNOWN_TEST_ORACLE"
    )
    assert finding["severity"] == "INFO"
    assert finding["facts"]["state"] == "INCOMPLETE"
    probe = finding["facts"]["native_assertion_probe"]
    assert probe["assertion_lines"] == [3]
    assert probe["nodeid_hint"] == "test_case.py::test_behavior"
    assert probe["exact_collection_id_required"] is True
    assert probe["call_available"] is False
    assert "never started by a static scan" in probe["execution"]


def test_unknown_call_probe_does_not_execute_target_and_cache_preserves_guidance(
    tmp_path,
):
    (tmp_path / "test_case.py").write_text(
        "from pathlib import Path\n"
        "Path('scanner-ran-source').write_text('unexpected')\n"
        "def test_behavior():\n"
        "    callback()\n"
        "    pass\n"
        "def callback():\n"
        "    opaque_operation()\n",
        encoding="utf-8",
    )
    cold = audit.security_scan(tmp_path)
    warm = audit.security_scan(tmp_path)
    assert cold["findings"] == warm["findings"]
    finding = next(
        f for f in cold["findings"] if f["code"] == "QUALITY_UNKNOWN_TEST_ORACLE"
    )
    probe = finding["facts"]["native_assertion_probe"]
    assert probe["call_lines"] == [4]
    assert probe["call_available"] is True
    assert "<exact collected pytest node ID>" in probe["call_command"]
    assert not (tmp_path / "scanner-ran-source").exists()


@pytest.mark.parametrize(
    "source",
    [
        "def test_behavior():\n    def check():\n        assert compute() == 42\n    pass\n",
        "def callback():\n    pass\ndef test_behavior():\n    callback()\n",
    ],
)
def test_proven_inert_bodies_are_not_unknown_guidance_fixtures(tmp_path, source):
    (tmp_path / "test_case.py").write_text(source, encoding="utf-8")
    report = audit.security_scan(tmp_path, cache_enabled=False)
    assert report["finding_counts"] == {"QUALITY_HOLLOW_TEST": 1}
    assert report["findings"][0]["severity"] == "MEDIUM"


def _application_import_binding(signature, asynchronous, attribute):
    """Build a hash-bound source slice without importing the synthetic provider."""
    import hashlib
    from factoryline import mock_fixture_provenance as fixtures

    statement = (
        "import provider as client"
        if attribute
        else "from provider import api as client"
    )
    expression = "client.api" if attribute else "client"
    source = (
        f"{statement}\n{'async ' if asynchronous else ''}def exercise({signature}):\n"
        f"    return {expression}()\n"
    ).encode()
    path, tree = Path("repository/test_api.py"), ast.parse(source)
    digest = hashlib.sha256(source).hexdigest()
    tree._oracle_source_sha256 = digest
    index = fixtures.application_test_index(
        Path("repository"), {path: tree}, {path: source}, {path: digest}
    )
    function = tree.body[1]
    expression = function.body[0].value.func
    return fixtures._app_expression_name(index, path, expression, function)


@pytest.mark.parametrize(
    "signature", ["client", "client, /", "*, client", "*client", "**client"]
)
@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("attribute", [False, True])
def test_application_provider_import_is_not_a_shadowing_parameter(
    signature, asynchronous, attribute
):
    assert _application_import_binding(signature, asynchronous, attribute) is None


@pytest.mark.parametrize("signature", ["", "*other", "**other", "*, other=None"])
@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("attribute", [False, True])
def test_application_provider_import_survives_unrelated_parameters(
    signature, asynchronous, attribute
):
    assert (
        _application_import_binding(signature, asynchronous, attribute)
        == "provider.api"
    )


@pytest.mark.parametrize("mutation", ["binding", "code"])
def test_application_parameter_helper_mutation_invalidates_native_context(
    tmp_path, monkeypatch, mutation
):
    from factoryline import credential_role_identity_effects as effects

    before = audit._oracle_context_cache_key(tmp_path, [], {})

    def unsafe_names(function):
        return set()

    if mutation == "binding":
        monkeypatch.setattr(effects, "_argument_names", unsafe_names)
    else:
        monkeypatch.setattr(effects._argument_names, "__code__", unsafe_names.__code__)
    assert audit._oracle_context_cache_key(tmp_path, [], {}) != before


@pytest.mark.parametrize(
    "paths,statement,expected",
    [
        (["pkg.py"], "import pkg", "pkg.py"),
        (["src/pkg.py"], "import pkg", "src/pkg.py"),
        (["pkg.py", "src/pkg.py"], "import pkg", None),
        # PathFinder prefers an initialized package to a sibling module on one path.
        (["pkg.py", "pkg/__init__.py"], "import pkg", "pkg/__init__.py"),
        (["pkg/child.py", "pkg/__init__.py"], "from pkg import child", None),
        (["pkg/child.py"], "from pkg import child", "pkg/child.py"),
        (["pkg/child.py", "src/pkg.py"], "from pkg import child", None),
        (["pkg.py"], "from ..repository import pkg", None),
    ],
)
def test_captured_import_resolution_uses_exact_lexical_inventory(
    monkeypatch, paths, statement, expected
):
    root, caller = Path("repository"), Path("repository/consumer.py")
    inventory = capture.CapturedImportInventory(
        root, [caller, *(root / p for p in paths)]
    )
    node = ast.parse(statement).body[0]
    imported = node.names[0].name if isinstance(node, ast.ImportFrom) else None
    module = node.module if isinstance(node, ast.ImportFrom) else node.names[0].name

    def forbidden(*args, **kwargs):
        raise AssertionError("captured import resolution probed filesystem")

    with monkeypatch.context() as patch:
        for method in ("resolve", "is_file", "is_symlink", "exists", "stat"):
            patch.setattr(Path, method, forbidden)
        resolved = audit._oracle_import_source(
            root, caller, node, module, inventory, imported, captured=True
        )
    assert resolved == (root / expected if expected else None)


def test_captured_import_inventory_is_owned_and_requires_current_caller():
    """captured_import_inventory owns immutable paths and rejects imports absent from the captured caller inventory."""
    root, caller, target = (
        Path("repository"),
        Path("repository/consumer.py"),
        Path("repository/pkg.py"),
    )
    paths = [target]
    inventory = capture.CapturedImportInventory(root, paths)
    paths.append(caller)
    node = ast.parse("import pkg").body[0]
    assert (
        audit._oracle_import_source(root, caller, node, "pkg", inventory, captured=True)
        is None
    )
    with pytest.raises(TypeError):
        inventory.paths[caller] = caller


@pytest.mark.parametrize("name", ["../outside.py", "/outside.py", "a/../outside.py"])
def test_captured_import_inventory_rejects_escaping_paths(name):
    with pytest.raises(ValueError):
        capture.CapturedImportInventory(Path("repository"), [Path(name)])


def test_captured_from_import_does_not_assume_package_export_authority(tmp_path):
    package = tmp_path / "pkg"
    package.mkdir()
    initializer, child, caller = (
        package / "__init__.py",
        package / "child.py",
        tmp_path / "caller.py",
    )
    initializer.write_text("child = supplied\n", encoding="utf-8")
    child.write_text("class Provider: pass\n", encoding="utf-8")
    caller.write_text("from pkg import child\n", encoding="utf-8")
    inventory = capture.CapturedImportInventory(tmp_path, [caller, initializer, child])
    node = ast.parse(caller.read_bytes()).body[0]
    assert (
        audit._oracle_import_source(
            tmp_path, caller, node, "pkg", inventory, "child", captured=True
        )
        is None
    )


def _captured_test_source_index(root, sources):
    import hashlib

    from factoryline.credential_role_constructor_provider import SourceSnapshotIndex

    trees, hashes = {}, {}
    for path, raw in sources.items():
        digest = hashlib.sha256(raw).hexdigest()
        tree = ast.parse(raw)
        tree._oracle_source_sha256 = digest
        trees[path], hashes[path] = tree, digest
    return SourceSnapshotIndex(root, trees, sources, hashes)


@pytest.mark.parametrize(
    "caller_text,caller_relative",
    [
        ("from pkg import views\n", "consumer.py"),
        ("from . import views\n", "pkg/consumer.py"),
    ],
)
def test_captured_from_import_resolves_unexported_child_module(
    tmp_path, caller_text, caller_relative
):
    root = tmp_path
    caller = root / caller_relative
    package_init = root / "pkg" / "__init__.py"
    child = root / "pkg" / "views.py"
    sources = {
        caller: caller_text.encode(),
        package_init: b"",
        child: b"class View: pass\n",
    }
    source = _captured_test_source_index(root, sources)
    node = source.snapshots[caller].body[0]
    inventory = capture.captured_import_inventory(source)

    assert (
        capture.resolve_import_source(
            root,
            caller,
            node,
            node.module or "",
            inventory,
            "views",
            captured=True,
            source_index=source,
        )
        == child
    )
    assert (
        capture.import_source_symbol(
            root,
            caller,
            node,
            node.module or "",
            "views",
            child,
            captured=True,
            captured_inventory=inventory,
        )
        is None
    )


def test_captured_package_reexport_must_resolve_to_the_exact_child(tmp_path):
    root, caller = tmp_path, tmp_path / "consumer.py"
    package_init, child = (
        tmp_path / "pkg" / "__init__.py",
        tmp_path / "pkg" / "views.py",
    )
    sources = {
        caller: b"from pkg import views\n",
        package_init: b"from . import views\n",
        child: b"class View: pass\n",
    }
    source = _captured_test_source_index(root, sources)
    node = source.snapshots[caller].body[0]

    assert (
        capture.resolve_import_source(
            root,
            caller,
            node,
            "pkg",
            capture.captured_import_inventory(source),
            "views",
            captured=True,
            source_index=source,
        )
        == child
    )


@pytest.mark.parametrize(
    "package_source,expected",
    [(b"VERSION = 1\n", "package"), (b"", None)],
)
def test_captured_package_attribute_requires_a_finite_initializer_binding(
    tmp_path, package_source, expected
):
    root, caller = tmp_path, tmp_path / "consumer.py"
    package_init = tmp_path / "pkg" / "__init__.py"
    source = _captured_test_source_index(
        root,
        {caller: b"from pkg import VERSION\n", package_init: package_source},
    )

    target = capture.resolve_import_source(
        root,
        caller,
        source.snapshots[caller].body[0],
        "pkg",
        capture.captured_import_inventory(source),
        "VERSION",
        captured=True,
        source_index=source,
    )

    assert target == (package_init if expected == "package" else expected)


def test_captured_package_large_literal_metadata_is_not_truncated(tmp_path):
    root, caller = tmp_path, tmp_path / "consumer.py"
    package_init = tmp_path / "pkg" / "__init__.py"
    values = ", ".join(str(value) for value in range(300))
    source = _captured_test_source_index(
        root,
        {
            caller: b"from pkg import VALUES\n",
            package_init: f"VALUES = [{values}]\n".encode(),
        },
    )

    assert (
        capture.resolve_import_source(
            root,
            caller,
            source.snapshots[caller].body[0],
            "pkg",
            capture.captured_import_inventory(source),
            "VALUES",
            captured=True,
            source_index=source,
        )
        == package_init
    )


def test_eager_import_closure_retains_package_and_selected_child_hashes(tmp_path):
    root, caller = tmp_path, tmp_path / "consumer.py"
    package_init, child = (
        tmp_path / "pkg" / "__init__.py",
        tmp_path / "pkg" / "views.py",
    )
    sources = {
        caller: b"from pkg import views\n",
        package_init: b"from . import views\n",
        child: b"class View: pass\n",
    }
    source = _captured_test_source_index(root, sources)

    proof = capture.eager_import_closure(source, [caller], set())

    assert proof["closed"]
    assert {row["path"] for row in proof["sources"]} == {
        path.as_posix() for path in sources
    }
    assert {row["sha256"] for row in proof["sources"]} == set(source.inventory.values())


@pytest.mark.parametrize(
    "package_source",
    [
        b"views = supplied\n",
        b"def __getattr__(name):\n    return supplied\n",
        b"globals()['views'] = supplied\n",
        b"vars()['views'] = supplied\n",
        b"from builtins import globals as namespace\nnamespace()['views'] = supplied\n",
        b"import sys\nsys.modules[__name__].views = supplied\n",
        b"class Exported(unknown):\n    pass\n",
        b"class Exported(metaclass=unknown):\n    pass\n",
        b"def exported(value=mutate()):\n    pass\n",
        b"def exported(value: annotation()):\n    pass\n",
        b"value = imported.attribute\n",
        b"value = imported[0]\n",
        b"value = [item for item in imported]\n",
        b"value = {[1]}\n",
        b"value = {[1]: 1}\n",
    ],
)
def test_captured_package_dynamic_or_conflicting_export_stays_ambiguous(
    tmp_path, package_source
):
    root, caller = tmp_path, tmp_path / "consumer.py"
    package_init, child = (
        tmp_path / "pkg" / "__init__.py",
        tmp_path / "pkg" / "views.py",
    )
    sources = {
        caller: b"from pkg import views\n",
        package_init: package_source,
        child: b"class View: pass\n",
    }
    source = _captured_test_source_index(root, sources)
    node = source.snapshots[caller].body[0]

    assert (
        capture.resolve_import_source(
            root,
            caller,
            node,
            "pkg",
            capture.captured_import_inventory(source),
            "views",
            captured=True,
            source_index=source,
        )
        is None
    )


@pytest.mark.parametrize(
    "alias",
    ["__path__", "__getattr__", "__builtins__"],
)
def test_captured_future_import_cannot_bind_package_control_names(tmp_path, alias):
    root, caller = tmp_path, tmp_path / "consumer.py"
    package_init, child = (
        tmp_path / "pkg" / "__init__.py",
        tmp_path / "pkg" / "views.py",
    )
    source = _captured_test_source_index(
        root,
        {
            caller: b"from pkg import views\n",
            package_init: f"from __future__ import annotations as {alias}\n".encode(),
            child: b"class View: pass\n",
        },
    )

    assert (
        capture.resolve_import_source(
            root,
            caller,
            source.snapshots[caller].body[0],
            "pkg",
            capture.captured_import_inventory(source),
            "views",
            captured=True,
            source_index=source,
        )
        is None
    )


@pytest.mark.parametrize(
    "child_source",
    [
        b"import sys\nsys.modules[__name__] = 42\n",
        b"import sys\nsys.modules = {}\n",
        b"import sys\nreplace(sys)\n",
        b"from sys import modules as registry\nregistry[__name__] = 42\n",
    ],
)
def test_captured_child_module_cannot_replace_its_import_identity(
    tmp_path, child_source
):
    root, caller = tmp_path, tmp_path / "consumer.py"
    package_init, child = (
        tmp_path / "pkg" / "__init__.py",
        tmp_path / "pkg" / "views.py",
    )
    source = _captured_test_source_index(
        root,
        {
            caller: b"from pkg import views\n",
            package_init: b"",
            child: child_source,
        },
    )

    assert (
        capture.resolve_import_source(
            root,
            caller,
            source.snapshots[caller].body[0],
            "pkg",
            capture.captured_import_inventory(source),
            "views",
            captured=True,
            source_index=source,
        )
        is None
    )


@pytest.mark.parametrize("prefix", ["", "src/"])
def test_captured_dotted_import_rejects_nonpackage_ancestor(prefix):
    root, caller = Path("repository"), Path("repository/consumer.py")
    inventory = capture.CapturedImportInventory(
        root, [caller, root / "pkg.py", root / (prefix + "pkg/child.py")]
    )
    node = ast.parse("import pkg.child").body[0]
    assert (
        audit._oracle_import_source(
            root, caller, node, "pkg.child", inventory, captured=True
        )
        is None
    )


@pytest.mark.parametrize("stale", [False, True])
def test_captured_child_resolution_rejects_missing_or_stale_package_snapshot(
    tmp_path, stale
):
    root, caller = tmp_path, tmp_path / "consumer.py"
    package_init, child = (
        tmp_path / "pkg" / "__init__.py",
        tmp_path / "pkg" / "views.py",
    )
    source = _captured_test_source_index(
        root,
        {
            caller: b"from pkg import views\n",
            package_init: b"",
            child: b"class View: pass\n",
        },
    )
    inventory = capture.captured_import_inventory(source)
    if stale:
        source.snapshots[package_init].body.append(
            ast.parse("views = replacement\n").body[0]
        )
    else:
        source.snapshots.pop(package_init)

    assert (
        capture.resolve_import_source(
            root,
            caller,
            source.snapshots[caller].body[0],
            "pkg",
            inventory,
            "views",
            captured=True,
            source_index=source,
        )
        is None
    )


def test_captured_child_resolution_rejects_cross_root_package_ambiguity(tmp_path):
    root, caller = tmp_path, tmp_path / "consumer.py"
    sources = {caller: b"from pkg import views\n"}
    for base in (root, root / "src"):
        sources[base / "pkg" / "__init__.py"] = b""
        sources[base / "pkg" / "views.py"] = b"class View: pass\n"
    source = _captured_test_source_index(root, sources)

    assert (
        capture.resolve_import_source(
            root,
            caller,
            source.snapshots[caller].body[0],
            "pkg",
            capture.captured_import_inventory(source),
            "views",
            captured=True,
            source_index=source,
        )
        is None
    )


@pytest.mark.parametrize("child_module", [False, True])
def test_captured_import_views_distinguish_child_modules_from_exported_symbols(
    child_module,
):
    root, caller = Path("repository"), Path("repository/consumer.py")
    target = root / "pkg/child.py"
    tree = ast.parse(
        "from pkg import child" if child_module else "from pkg.child import Provider"
    )
    inventory = capture.CapturedImportInventory(root, [caller, target])
    views = audit._oracle_imports(root, caller, tree, inventory, captured=True)
    assert views == (
        {"child": (target, None)}
        if child_module
        else {"Provider": (target, "Provider")}
    )


def test_captured_import_candidates_keep_lexical_package_and_child_roles(tmp_path):
    root = tmp_path
    caller = root / "src" / "pkg" / "use.py"
    node = ast.parse("from .dep import child").body[0]
    base = caller.parent
    assert capture.captured_import_path(root, caller)
    assert not capture.captured_import_path(root, root)
    assert not capture.captured_import_path(root, root / ".." / "escape.py")
    assert capture.import_source_bases(root, caller, node) == [base]
    assert capture.import_child_source_choices(base / "dep", node, "child") == [
        (base / "dep" / "child.py", "child"),
        (base / "dep" / "child" / "__init__.py", "child"),
    ]
    assert capture.import_child_source_choices(base, node, "bad/name") is None
    assert capture.import_child_source_choices(base, node, "*") == []
    assert capture.import_source_choices(root, caller, node, "dep", "child") == [
        (base / "dep" / "child.py", "child"),
        (base / "dep" / "child" / "__init__.py", "child"),
        (base / "dep.py", "package"),
        (base / "dep" / "__init__.py", "package"),
    ]
    assert capture.import_source_choices(root, caller, node, "bad/name", "child") == []


def test_captured_import_symbol_separates_child_modules_from_exported_values(tmp_path):
    caller = tmp_path / "pkg" / "use.py"
    node = ast.parse("from .dep import child").body[0]
    child = caller.parent / "dep" / "child.py"
    package = caller.parent / "dep.py"
    assert (
        capture.import_source_symbol(
            tmp_path, caller, node, "dep", "child", child, captured=True
        )
        is None
    )
    assert (
        capture.import_source_symbol(
            tmp_path, caller, node, "dep", "child", package, captured=True
        )
        == "child"
    )
    assert (
        capture.import_source_symbol(
            tmp_path, caller, node, "dep", "child", child, captured=False
        )
        == "child"
    )
    assert (
        capture.import_source_symbol(
            tmp_path, caller, node, "dep", None, package, captured=True
        )
        is None
    )


def test_captured_import_inventory_checks_relative_boundary_and_parent_shadow(tmp_path):
    caller = tmp_path / "src" / "pkg" / "use.py"
    node = ast.parse("from .dep import value").body[0]
    inventory = capture.CapturedImportInventory(tmp_path, [caller])
    assert capture.captured_relative_import(tmp_path, caller, node)
    assert not capture.captured_relative_import(
        tmp_path, caller, ast.parse("from ...dep import value").body[0]
    )
    assert capture.captured_import_inventory_matches(
        tmp_path, caller, node, "dep", inventory
    )
    assert not capture.captured_import_inventory_matches(
        tmp_path, caller, node, "dep", {}
    )
    assert not capture.captured_import_inventory_matches(
        tmp_path, tmp_path / "missing.py", node, "dep", inventory
    )
    absolute = ast.parse("import package.child").body[0]
    assert capture.captured_import_parent_modules(
        tmp_path, caller, absolute, "package.child", inventory
    )
    shadowed = capture.CapturedImportInventory(
        tmp_path, [caller, tmp_path / "package.py"]
    )
    assert not capture.captured_import_parent_modules(
        tmp_path, caller, absolute, "package.child", shadowed
    )


def test_captured_import_resolution_uses_owned_inventory_without_filesystem_probes(
    tmp_path, monkeypatch
):
    caller = tmp_path / "pkg" / "use.py"
    source = caller.parent / "dep.py"
    node = ast.parse("from .dep import value").body[0]
    inventory = capture.CapturedImportInventory(tmp_path, [caller, source])

    def forbidden_probe(*args, **kwargs):
        raise AssertionError("captured imports must not probe live source files")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "is_file", forbidden_probe)
        assert (
            capture.resolve_import_source(
                tmp_path, caller, node, "dep", inventory, "value", captured=True
            )
            == source
        )
        missing = capture.CapturedImportInventory(tmp_path, [caller])
        assert (
            capture.resolve_import_source(
                tmp_path, caller, node, "dep", missing, "value", captured=True
            )
            is None
        )


@pytest.mark.parametrize("strict", [False, True])
def test_import_unique_source_rejects_ambiguity_and_captured_child_package_conflict(
    strict,
):
    child, package = Path("child.py"), Path("package.py")
    assert (
        capture.unique_import_source(
            {"child": set(), "package": {package}}, strict=strict
        )
        == package
    )
    assert (
        capture.unique_import_source(
            {"child": {child}, "package": set()}, strict=strict
        )
        == child
    )
    assert (
        capture.unique_import_source(
            {"child": set(), "package": {child, package}}, strict=strict
        )
        is None
    )
    assert capture.unique_import_source(
        {"child": {child}, "package": {package}}, strict=strict
    ) == (None if strict else child)


def test_captured_package_root378_resolves_nested_regular_package_reexport(tmp_path):
    root = tmp_path
    caller = root / "ajenti-core" / "aj" / "plugins.py"
    package_init = root / "ajenti-core" / "aj" / "__init__.py"
    util_init = root / "ajenti-core" / "aj" / "util" / "__init__.py"
    public_module = root / "ajenti-core" / "aj" / "util" / "public.py"
    statement = ast.parse("from aj.util.public import public").body[0]
    inventory = capture.CapturedImportInventory(
        root, [caller, package_init, util_init, public_module]
    )

    assert capture.import_source_bases(root, caller, statement) == [
        caller.parent,
        root,
        root / "src",
    ]
    assert capture.import_source_bases(
        root, caller, statement, captured_inventory=inventory
    ) == [caller.parent, root, root / "src", root / "ajenti-core"]
    assert (
        capture.resolve_import_source(
            root,
            caller,
            statement,
            "aj.util.public",
            inventory,
            "public",
            captured=True,
        )
        == public_module
    )
    assert (
        capture.import_source_symbol(
            root,
            caller,
            statement,
            "aj.util.public",
            "public",
            public_module,
            captured=True,
            captured_inventory=inventory,
        )
        == "public"
    )


def test_captured_package_root378_preserves_root_shadow_and_ambiguous_targets(tmp_path):
    root = tmp_path
    caller = root / "ajenti-core" / "aj" / "plugins.py"
    package_init = root / "ajenti-core" / "aj" / "__init__.py"
    util_init = root / "ajenti-core" / "aj" / "util" / "__init__.py"
    public_module = root / "ajenti-core" / "aj" / "util" / "public.py"
    statement = ast.parse("from aj.util.public import public").body[0]
    clean = capture.CapturedImportInventory(
        root, [caller, package_init, util_init, public_module]
    )
    assert capture.captured_import_parent_modules(
        root, caller, statement, "aj.util.public", clean
    )

    shadow = root / "ajenti-core" / "aj.py"
    shadowed = capture.CapturedImportInventory(
        root, [caller, package_init, util_init, public_module, shadow]
    )
    assert (
        capture.captured_import_parent_modules(
            root, caller, statement, "aj.util.public", shadowed
        )
        is False
    )
    assert (
        capture.resolve_import_source(
            root, caller, statement, "aj.util.public", shadowed, "public", captured=True
        )
        is None
    )

    competing = root / "aj" / "util" / "public.py"
    ambiguous = capture.CapturedImportInventory(
        root, [caller, package_init, util_init, public_module, competing]
    )
    assert (
        capture.resolve_import_source(
            root,
            caller,
            statement,
            "aj.util.public",
            ambiguous,
            "public",
            captured=True,
        )
        is None
    )


def test_captured_package_root378_stops_at_missing_regular_package_link(tmp_path):
    root = tmp_path
    caller = root / "source-tree" / "pkg" / "mod.py"
    pkg_init = root / "source-tree" / "pkg" / "__init__.py"
    inventory = capture.CapturedImportInventory(root, [caller, pkg_init])
    assert capture.import_source_bases(
        root,
        caller,
        ast.parse("import helper").body[0],
        captured_inventory=inventory,
    ) == [caller.parent, root, root / "src", root / "source-tree"]


def test_captured_package_root378_module_resolution_uses_same_captured_package_root(
    tmp_path,
):
    import ast

    source = tmp_path / "ajenti-core" / "aj" / "plugins.py"
    package_init = tmp_path / "ajenti-core" / "aj" / "__init__.py"
    package_init.parent.mkdir(parents=True)
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text("from aj.util import public\n", encoding="utf-8")
    package_init.write_text("from aj.util.public import public\n", encoding="utf-8")
    util_init = tmp_path / "ajenti-core" / "aj" / "util" / "__init__.py"
    public_module = tmp_path / "ajenti-core" / "aj" / "util" / "public.py"
    util_init.parent.mkdir(parents=True)
    util_init.write_text("from aj.util.public import public\n", encoding="utf-8")
    public_module.write_text("def public(value):\n    return value\n", encoding="utf-8")
    snapshots = {
        source: ast.parse(source.read_text(encoding="utf-8")),
        package_init: ast.parse(package_init.read_text(encoding="utf-8")),
        util_init: ast.parse(util_init.read_text(encoding="utf-8")),
        public_module: ast.parse(public_module.read_text(encoding="utf-8")),
    }

    class CapturedSource:
        root = tmp_path

        def __init__(self, trees):
            self.snapshots = trees

        def validate(self, path):
            return path in self.snapshots

    found, target = capture.captured_import_module(
        CapturedSource(snapshots), source, "aj.util"
    )
    assert found
    assert target == util_init


@pytest.mark.parametrize(
    "text",
    [
        "import dep\n",
        "def consumer():\n    import dep as nested\n",
        "import dep as first, dep as second\nfrom dep import value\n",
    ],
)
def test_validated_import_lookup_reuses_parent_index(tmp_path, monkeypatch, text):
    import hashlib
    from factoryline.credential_role_constructor_provider import SourceSnapshotIndex

    caller, dependency = tmp_path / "app.py", tmp_path / "dep.py"
    raw = {caller: text.encode(), dependency: b"value = 1\n"}
    trees = {path: ast.parse(data) for path, data in raw.items()}
    inventory = {path: hashlib.sha256(data).hexdigest() for path, data in raw.items()}
    for path, tree in trees.items():
        tree._oracle_source_sha256 = inventory[path]
    source = SourceSnapshotIndex(tmp_path, trees, raw, inventory)
    assert all(source.validate(path) for path in trees)

    def unexpected_walk(tree):
        pytest.fail("validated import lookup walked a complete module again")

    monkeypatch.setattr(ast, "walk", unexpected_walk)
    for _ in range(3):
        assert capture.captured_import_module(source, caller, "dep") == (
            True,
            dependency,
        )
        assert capture.captured_import_module(source, caller, "absent") == (False, None)


def test_validated_import_lookup_tracks_source_replacement(tmp_path):
    import hashlib
    from factoryline.credential_role_constructor_provider import SourceSnapshotIndex

    caller, dependency = tmp_path / "app.py", tmp_path / "dep.py"
    raw = {caller: b"import dep\n", dependency: b"value = 1\n"}
    trees = {path: ast.parse(data) for path, data in raw.items()}
    inventory = {path: hashlib.sha256(data).hexdigest() for path, data in raw.items()}
    for path, tree in trees.items():
        tree._oracle_source_sha256 = inventory[path]
    source = SourceSnapshotIndex(tmp_path, trees, raw, inventory)
    assert capture.captured_import_module(source, caller, "dep") == (True, dependency)
    raw[caller] = b"import different\n"
    assert capture.captured_import_module(source, caller, "dep") == (False, None)
    replacement = ast.parse(raw[caller])
    inventory[caller] = hashlib.sha256(raw[caller]).hexdigest()
    replacement._oracle_source_sha256 = inventory[caller]
    trees[caller] = replacement
    assert capture.captured_import_module(source, caller, "dep") == (False, None)
    assert capture.captured_import_module(source, caller, "different") == (True, None)


@pytest.mark.parametrize("drift", [False, True])
def test_contract_fallback_rechecks_shared_hits_and_misses(
    tmp_path, monkeypatch, drift
):
    from factoryline import intent_quality, review_audits

    helper, missing = tmp_path / "helper.py", tmp_path / "missing.py"
    helper.write_text("value = 1")
    trees = {helper: ast.parse("value = 1")}
    trees.update(
        {
            tmp_path / f"caller_{index}.py": ast.parse("import helper, missing")
            for index in range(8)
        }
    )
    original, probes = capture.live_import_path, []

    def probe(choice, root):
        probes.append(choice)
        selected = original(choice, root)
        if drift and choice == missing and selected is None:
            missing.write_text("value = 2")
        return selected

    monkeypatch.setattr(capture, "live_import_path", probe)
    contexts = {path: {} for path in trees}
    if drift:
        with pytest.raises(
            review_audits.ReviewAuditError, match="Import paths changed"
        ):
            intent_quality.bind_project_contracts(tmp_path, trees, contexts, [], None)
    else:
        intent_quality.bind_project_contracts(tmp_path, trees, contexts, [], None)
        assert probes.count(helper) == probes.count(missing) == 2


def test_import_probes_are_shared_only_inside_one_generation(tmp_path, monkeypatch):
    from factoryline import context_efficiency as context, review_audits as audit

    target = tmp_path / "helper.py"
    target.write_text("value = 1")
    trees = {
        tmp_path / f"item_{i}.py": ast.parse("import helper, absent") for i in range(8)
    }
    eligible = {p: p for p in (*trees, target)}
    original, probes = capture.live_import_path, []

    def counted(choice, root):
        probes.append(choice)
        return original(choice, root)

    monkeypatch.setattr(capture, "live_import_path", counted)
    for name in ("helper", "absent"):
        probes.clear()
        resolve, _, validate = context.captured_import_resolver(
            tmp_path, trees, eligible, audit._oracle_imports, with_initializers=True
        )
        for path, tree in trees.items():
            assert resolve(tmp_path, path, tree, eligible) == {name: (target, None)}
        validate()
        for candidate in ("helper.py", "absent.py"):
            assert probes.count(tmp_path / candidate) == 2  # Capture and revalidate.
        if name == "helper":
            target = target.rename(tmp_path / "absent.py")
            eligible[target] = target


@pytest.mark.parametrize("existed", [False, True])
def test_import_capture_rejects_changed_probe(tmp_path, monkeypatch, existed):
    from factoryline import context_efficiency as context, review_audits as audit

    source, target = tmp_path / "app.py", tmp_path / "helper.py"
    if existed:
        target.write_text("value = 1")
    tree = ast.parse("import helper\nimport helper as alias")
    original = capture.live_import_path

    def change_after_first_read(choice, root):
        selected = original(choice, root)
        if choice == target and (selected is not None) == existed:
            if existed:
                target.unlink()
            else:
                target.write_text("value = 1")
        return selected

    monkeypatch.setattr(capture, "live_import_path", change_after_first_read)
    with pytest.raises(ValueError, match="Import paths changed"):
        _, _, validate = context.captured_import_resolver(
            tmp_path,
            {source: tree},
            {target: target, source: source},
            audit._oracle_imports,
            with_initializers=True,
        )
        validate()


def test_import_capture_rejects_drift_after_resolution(tmp_path):
    from factoryline import context_efficiency as context, review_audits as audit

    source, target = tmp_path / "app.py", tmp_path / "helper.py"
    target.write_text("value = 1")
    tree = ast.parse("import helper\nimport helper as alias")
    eligible = {target: target, source: source}
    resolve, _, validate = context.captured_import_resolver(
        tmp_path,
        {source: tree},
        eligible,
        audit._oracle_imports,
        with_initializers=True,
    )
    assert resolve(tmp_path, source, tree, eligible)["alias"] == (target, None)
    target.unlink()
    with pytest.raises(audit.ReviewAuditError, match="Import paths changed"):
        validate()


@pytest.mark.parametrize("drift", ["inventory", "helper", "code"])
def test_import_capture_rechecks_generation_after_replay(tmp_path, monkeypatch, drift):
    from factoryline import context_efficiency as context, review_audits as audit

    source, target = tmp_path / "app.py", tmp_path / "helper.py"
    target.write_text("value = 1")
    tree = ast.parse("import helper")
    eligible = {target: target, source: source}
    original = capture.live_import_path
    replay = False

    def probe(path, root):
        if replay:
            if drift == "inventory":
                eligible.clear()
            elif drift == "helper":
                monkeypatch.setattr(capture, "live_import_path", original)
            else:
                probe.__code__ = probe.__code__.replace()
        return original(path, root)

    monkeypatch.setattr(capture, "live_import_path", probe)
    _, _, validate = context.captured_import_resolver(
        tmp_path,
        {source: tree},
        eligible,
        audit._oracle_imports,
        with_initializers=True,
    )
    replay = True
    with pytest.raises(ValueError, match="captured generation"):
        validate()


def test_live_import_path_requires_real_contained_file(tmp_path):
    source = tmp_path / "owned.py"
    source.write_text("value = 1\n", encoding="utf-8")
    assert capture.import_source_bases(
        tmp_path, source, ast.parse("import dep").body[0]
    ) == [
        tmp_path,
        tmp_path,
        tmp_path / "src",
    ]
    assert capture.live_import_path(source, tmp_path) == source.resolve()
    assert capture.live_import_path(tmp_path / "missing.py", tmp_path) is None
    assert capture.live_import_path(tmp_path, tmp_path) is None
    assert capture.live_import_path(source, tmp_path / "different-root") is None


@pytest.mark.parametrize(
    "imports",
    [
        "import pkg.one\nimport pkg.two\nimport pkg\n",
        "import pkg.one, pkg.two\n",
        "import pkg\nimport pkg\n",
    ],
)
def test_captured_namespace_root378_repeated_imports_keep_namespace_only(imports):
    from factoryline.credential_role_constructor_provider import (
        _terminal_imported_module_receiver,
    )

    tree = ast.parse(
        imports + "consume(pkg.context)\nconsume(pkg)\nconsume(pkg.__dict__)\n"
    )
    parents = {
        id(child): node
        for node in ast.walk(tree)
        for child in ast.iter_child_nodes(node)
    }
    calls = [node for node in tree.body if isinstance(node, ast.Expr)]
    namespace = calls[0].value.args[0].value
    assert _terminal_imported_module_receiver(
        namespace, parents, audit, "pkg.util.public"
    )
    assert not _terminal_imported_module_receiver(
        calls[0].value.args[0], parents, audit, "pkg.util.public"
    )
    assert not _terminal_imported_module_receiver(
        calls[1].value.args[0], parents, audit, "pkg.util.public"
    )
    assert not _terminal_imported_module_receiver(
        calls[2].value.args[0].value, parents, audit, "pkg.util.public"
    )


@pytest.mark.parametrize(
    "source",
    [
        "import pkg\nimport other as pkg\nconsume(pkg.context)\n",
        "import pkg\nfrom other import pkg\nconsume(pkg.context)\n",
        "import pkg\nimport pkg.one as pkg\nconsume(pkg.context)\n",
        "import pkg\nimport pkg.one\npkg = other\nconsume(pkg.context)\n",
        "import pkg\nimport pkg.one\ndef f(pkg):\n    consume(pkg.context)\n",
        "import pkg\nimport pkg.one\ndef f():\n    pkg = other\n    consume(pkg.context)\n",
    ],
)
def test_captured_namespace_root378_rebinding_and_local_shadows_stay_unknown(source):
    from factoryline.credential_role_constructor_provider import (
        _terminal_imported_module_receiver,
    )

    tree = ast.parse(source)
    parents = {
        id(child): node
        for node in ast.walk(tree)
        for child in ast.iter_child_nodes(node)
    }
    node = next(
        item
        for item in ast.walk(tree)
        if isinstance(item, ast.Attribute) and item.attr == "context"
    )
    assert not _terminal_imported_module_receiver(
        node.value, parents, audit, "pkg.util.public"
    )


@pytest.mark.parametrize(
    "expression,escapes",
    [
        ("key in sys.modules", False),
        ("key not in sys.modules", False),
        ("sys.modules in values", True),
        ("low < key in sys.modules", True),
        ("key in sys.modules is other", True),
        ("consume(sys.modules)", True),
        ("[sys.modules]", True),
    ],
)
def test_captured_registry_membership378_only_observes_exact_right_operand(
    expression, escapes
):
    from factoryline.credential_role_constructor_provider import (
        _terminal_registry_escape_use,
    )

    tree = ast.parse(expression)
    parents = {
        id(child): node
        for node in ast.walk(tree)
        for child in ast.iter_child_nodes(node)
    }
    node = next(
        item
        for item in ast.walk(tree)
        if isinstance(item, ast.Attribute) and item.attr == "modules"
    )
    assert (
        _terminal_registry_escape_use(
            node, parents[id(node)], {"sys.modules"}, {}, audit, {}, "pkg.api"
        )
        is escapes
    )
    assert (
        _terminal_registry_escape_use(
            node, parents[id(node)], {"other.modules"}, {}, audit, {}, "pkg.api"
        )
        is True
    )


def test_captured_registry_membership378_unknown_key_effects_are_not_certified(
    tmp_path,
):
    import hashlib
    from factoryline.credential_role_constructor_provider import SourceSnapshotIndex
    from factoryline.credential_role_identity_effects import summarize_identity_effect

    raw = b"import sys\ndef observe(key):\n    return key in sys.modules\n"
    path = tmp_path / "probe.py"
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    summary = summarize_identity_effect(
        tree.body[1], path, index, {"key": "KEY"}, strict_calls=True
    )
    assert summary.status == "UNKNOWN"
    assert summary.unknowns


@pytest.mark.parametrize(
    "helper_name",
    [
        "resolve_import_source",
        "_captured_regular_package_root",
        "_captured_path_set",
    ],
)
def test_import_resolution_helper_binding_and_code_mutation_change_native_epoch(
    tmp_path, monkeypatch, helper_name
):
    original = getattr(capture, helper_name)
    assert original in capture.import_resolution_helpers()
    before = audit._oracle_context_cache_key(tmp_path, [], {})

    def replacement(*args, **kwargs):
        return None

    with monkeypatch.context() as patch:
        patch.setattr(capture, helper_name, replacement)
        assert audit._oracle_context_cache_key(tmp_path, [], {}) != before
    assert audit._oracle_context_cache_key(tmp_path, [], {}) == before
    with monkeypatch.context() as patch:
        patch.setattr(original, "__code__", replacement.__code__)
        assert audit._oracle_context_cache_key(tmp_path, [], {}) != before
    assert audit._oracle_context_cache_key(tmp_path, [], {}) == before


@pytest.mark.parametrize(
    "expression,facts,selected",
    [
        ("not config.FLAG", {"config.FLAG": False}, True),
        ("config.FLAG", {"config.FLAG": False}, False),
        (
            "config.COUNT == 2 and not config.FLAG",
            {"config.COUNT": 2, "config.FLAG": False},
            True,
        ),
        (
            "config.COUNT < 2 or config.FLAG",
            {"config.COUNT": 2, "config.FLAG": False},
            False,
        ),
        ("config.FLAG", {}, None),
        ("config.COUNT < 'two' or True", {"config.COUNT": 2}, None),
        ("config.COUNT < 'two' and False", {"config.COUNT": 2}, None),
        ("not (config.COUNT < 'two' or True)", {"config.COUNT": 2}, None),
        ("True or config.COUNT < 'two'", {"config.COUNT": 2}, True),
        ("False and config.COUNT < 'two'", {"config.COUNT": 2}, False),
        ("1 in 2 or True", {}, None),
        ("config.FLAG and config.OTHER", {"config.FLAG": True}, None),
        ("load().FLAG", {"load().FLAG": False}, None),
        ("config[0].FLAG", {"config[0].FLAG": False}, None),
        ("getattr(config, 'FLAG')", {}, None),
    ],
)
def test_source_proven_attribute_guard_facts_select_without_executing(
    expression, facts, selected
):
    from factoryline.credential_role_identity_effects import identity_value

    branch = ast.parse(f"if {expression}:\n    result = 1\nelse:\n    result = 2").body[
        0
    ]
    before = ast.dump(branch, include_attributes=True)
    projections = {
        ast.dump(
            ast.parse(name, mode="eval").body, include_attributes=False
        ): identity_value(ast.Constant(value=value), {}, strict_calls=True)
        for name, value in facts.items()
    }
    observed = capture.security_literal_branch_blocks(
        branch, expression_values=projections
    )
    expected = (
        (branch.body, branch.orelse)
        if selected is None
        else (branch.body if selected else branch.orelse,)
    )
    assert observed == expected
    assert ast.dump(branch, include_attributes=True) == before


@pytest.mark.parametrize("field", ["unknown", "content_unknown", "roots"])
def test_unproved_attribute_guard_fact_never_selects(field):
    from dataclasses import replace
    from factoryline.credential_role_identity_effects import identity_value

    branch = ast.parse(
        "if not config.FLAG:\n    result = 1\nelse:\n    result = 2"
    ).body[0]
    value = identity_value(ast.Constant(value=False), {}, strict_calls=True)
    value = replace(
        value, **{field: frozenset({"request"}) if field == "roots" else True}
    )
    key = ast.dump(branch.test.operand, include_attributes=False)
    assert capture.security_literal_branch_blocks(
        branch, expression_values={key: value}
    ) == (branch.body, branch.orelse)


def test_known_raising_literal_guard_has_no_branch_authority():
    with pytest.raises(TypeError):
        _ = 2 < "two" or True
    with pytest.raises(TypeError):
        _ = 1 in 2 or True
    for expression in ("2 < 'two' or True", "1 in 2 or True"):
        assert (
            audit._constant_truth_value(ast.parse(expression, mode="eval").body, {})
            is None
        )


def test_guard_only_reads_values_used_in_its_expression():
    from factoryline.credential_role_identity_effects import identity_value

    class LookupOnly(dict):
        def items(self):
            pytest.fail("guard analysis must not scan the complete source environment")

    branch = ast.parse("if flag:\n    yes = 1\nelse:\n    no = 1").body[0]
    values = LookupOnly(flag=identity_value(ast.Constant(value=False), {}))
    assert capture.security_literal_branch_blocks(branch, values) == (branch.orelse,)


def test_guard_node_limit_is_checked_before_dumping_subtrees(monkeypatch):
    branch = ast.parse("if config" + ".field" * 150 + ":\n    yes = 1").body[0]

    def unexpected_dump(*args, **kwargs):
        pytest.fail("oversized guards must stop before structural-key construction")

    monkeypatch.setattr(capture.ast, "dump", unexpected_dump)
    assert capture.security_literal_branch_blocks(branch) == (
        branch.body,
        branch.orelse,
    )


def test_captured_test_configuration_names_and_unmodeled_test_workflow_paths(tmp_path):
    from factoryline.pytest_collection_audit import (
        captured_test_configuration_names,
        unmodeled_test_workflow_paths,
    )

    (tmp_path / ".gitlab-ci.yml").write_text("test: {}\n")
    (tmp_path / "azure-pipelines.yml").mkdir()
    (tmp_path / "unrelated.yml").write_text("test: {}\n")
    names = captured_test_configuration_names(
        [".gitlab-ci.yml", "azure-pipelines.yml", "unrelated.yml"]
    )
    assert {
        "pytest.ini",
        "pyproject.toml",
        ".gitlab-ci.yml",
        "azure-pipelines.yml",
    } <= names
    assert "unrelated.yml" not in names
    assert list(unmodeled_test_workflow_paths(tmp_path)) == [".gitlab-ci.yml"]


_COMMAND_FILE_WORKER = """\
import os
DIRECTORY = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'output')

def render(stem, body):
    save_document(body)
    return os.system('pdflatex ' + os.path.join(DIRECTORY, stem) + '.tex')
"""
_COMMAND_FILE_ROUTE = """\
import time
from random import sample
from routing_support import *
from adapter import render

def handle(record, choose_name):
    if choose_name:
        token = record.label
    else:
        token = ''.join(sample('abcdefghij', 5)) + str(time.time()).split('.')[0]
        return render(token, record)
"""
_COMMAND_STARTUP_WORKER = """\
import os
from tools import normalized

class Renderer:
    def __init__(self, options=None):
        if options is not None:
            self.requested = options.get('directory', None)
            self.root_path = None
            if self.requested is not None:
                self.root_path = normalized(self.requested)
                self.__render()

    def __render(self):
        output = os.path.join(self.root_path, 'docs')
        return os.system('apidoc -i ' + self.root_path + ' -o ' + output)
"""
_COMMAND_PATH_REWRITER = """\
import os

def normalized(path):
    result = ''
    for part in path.split('/'):
        try:
            part.index(' ')
            result += "'" + part + "'/"
        except ValueError as error:
            result += part + '/'
    return os.path.normpath(result)
"""


def _generated_command_sources(change):
    sources = {
        "worker.py": _COMMAND_FILE_WORKER,
        "adapter.py": "from worker import *\n",
        "routing_support.py": "import os\n",
        "route.py": _COMMAND_FILE_ROUTE,
    }
    if change == "published_callable":
        sources["route.py"] += "\ncallback = render\n"
    elif change == "second_source":
        sources["route.py"] += (
            "\ndef next_route(record):\n    return render(record.label, record)\n"
        )
    elif change == "source_path_rebound":
        sources["worker.py"] += "\nDIRECTORY = source_directory()\n"
    elif change == "clock_rebound":
        sources["route.py"] += "\ntime.time = another_clock\n"
    elif change == "unknown_command":
        sources["worker.py"] = _COMMAND_FILE_WORKER.replace("pdflatex ", "process ")
    return sources


def _startup_command_sources(change):
    sources = {
        "worker.py": _COMMAND_STARTUP_WORKER,
        "tools.py": _COMMAND_PATH_REWRITER,
        "driver.py": "import os\nfrom worker import Renderer\nOPTIONS = {'directory': os.getcwd()}\napp = Renderer(OPTIONS)\n",
    }
    if change == "second_source":
        sources["driver.py"] += (
            "\ndef render_more(value):\n    return Renderer({'directory': value})\n"
        )
    elif change == "path_transform":
        sources["tools.py"] = _COMMAND_PATH_REWRITER.replace(
            "normpath(result)", "normpath(source_directory())"
        )
    elif change == "config_escape":
        sources["driver.py"] = sources["driver.py"].replace(
            "app =", "pass_to_callback(OPTIONS)\napp ="
        )
    elif change == "helper_rebound":
        sources["driver.py"] += "\nimport tools\ntools.normalized = transform\n"
    elif change == "receiver_rebound":
        sources["worker.py"] = _COMMAND_STARTUP_WORKER.replace(
            "        output =",
            "        self.root_path = other_path()\n        output =",
        )
    return sources


@pytest.mark.parametrize(
    "kind,change",
    [
        ("generated", None),
        ("generated", "published_callable"),
        ("generated", "second_source"),
        ("generated", "source_path_rebound"),
        ("generated", "clock_rebound"),
        ("generated", "unknown_command"),
        ("startup", None),
        ("startup", "second_source"),
        ("startup", "path_transform"),
        ("startup", "config_escape"),
        ("startup", "helper_rebound"),
        ("startup", "receiver_rebound"),
    ],
)
def test_captured_command_operand_proof(tmp_path, kind, change):
    builder = (
        _generated_command_sources if kind == "generated" else _startup_command_sources
    )
    result = _captured_command_result(tmp_path, builder(change))
    if change:
        assert result is None
    else:
        assert result["operands"] == (
            ["MODULE_LOCAL_DIRECTORY", "ALPHABET_AND_CLOCK_FILENAME"]
            if kind == "generated"
            else ["PROCESS_STARTUP_DIRECTORY", "FIXED_CHILD_DIRECTORY"]
        )
        assert result["deployment_path"] == "UNASSESSED"


def _captured_command_result(tmp_path, sources):
    import hashlib

    from factoryline import captured_operand_audit as operands
    from factoryline.credential_role_constructor_provider import SourceSnapshotIndex

    raw = {tmp_path / path: text.encode() for path, text in sources.items()}
    inventory = {path: hashlib.sha256(data).hexdigest() for path, data in raw.items()}
    snapshots = {path: ast.parse(data) for path, data in raw.items()}
    for path, tree in snapshots.items():
        tree._oracle_source_sha256 = inventory[path]
    index = SourceSnapshotIndex(tmp_path, snapshots, raw, inventory)
    path = tmp_path / "worker.py"
    site = next(
        node
        for node in ast.walk(snapshots[path])
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "os.system"
    )
    return operands.captured_command_operand_proof(index, path, site)


@pytest.mark.parametrize(
    "peer",
    [
        "import worker\nworker.DIRECTORY = other_directory()\n",
        "import worker\nworker.__file__ = other_directory()\n",
        "from exported import renamed as emit\nemit(record.label, record)\n",
        "from worker import render\ndef outer(render):\n    def inner():\n        return render(record.label, record)\n",
    ],
)
def test_command_retains_peer_writes_reexports_and_unmodeled_scope(tmp_path, peer):
    sources = _generated_command_sources(None)
    sources.update(
        {"peer.py": peer, "exported.py": "from adapter import render as renamed\n"}
    )
    assert _captured_command_result(tmp_path, sources) is None


@pytest.mark.parametrize(
    "before,after",
    [
        ("    if choose_name:", "    while choose_name:"),
        ("    else:", "    try:"),
    ],
)
def test_command_retains_operand_with_unmodeled_control_flow(tmp_path, before, after):
    sources = _generated_command_sources(None)
    route = sources["route.py"]
    start = route.index("    if choose_name:")
    generated = route[route.index("    else:", start) :]
    if after == "    try:":
        sources["route.py"] = (
            route[:start]
            + generated.replace(before, after)
            + "    except LookupError:\n        pass\n"
        )
    else:
        sources["route.py"] = route[:start] + generated.replace("    else:", after)
    assert _captured_command_result(tmp_path, sources) is None


def test_command_retains_captured_cwd_change(tmp_path):
    sources = _startup_command_sources(None)
    sources["driver.py"] = sources["driver.py"].replace(
        "OPTIONS =", "os.chdir(runtime_directory())\nOPTIONS ="
    )
    assert _captured_command_result(tmp_path, sources) is None


@pytest.mark.parametrize(
    "site", ["        if options is not None:", "        output = os.path.join"]
)
def test_command_retains_reassigned_receiver(tmp_path, site):
    sources = _startup_command_sources(None)
    sources["worker.py"] = sources["worker.py"].replace(
        site, "        self = an_unknown_receiver()\n" + site
    )
    assert _captured_command_result(tmp_path, sources) is None


@pytest.mark.parametrize(
    "before,inserted",
    [
        ("    def __init__", "    __getattribute__ = other_lookup\n"),
        ("    def __init__", "    from providers import creator as __new__\n"),
        ("                self.__render()", "                pass_object(self)\n"),
        (
            "                self.__render()",
            "                self.__class__ = other_class\n",
        ),
        ("        output = os.path.join", "        pass_object(self)\n"),
    ],
)
def test_command_retains_receiver_hooks_and_escapes(tmp_path, before, inserted):
    sources = _startup_command_sources(None)
    sources["worker.py"] = sources["worker.py"].replace(before, inserted + before)
    assert _captured_command_result(tmp_path, sources) is None


def test_command_retains_bound_constructor_access(tmp_path):
    sources = _startup_command_sources(None)
    sources["driver.py"] += "\napp.__init__(new_settings())\n"
    assert _captured_command_result(tmp_path, sources) is None


def test_command_retains_generated_name_with_additional_formal(tmp_path):
    sources = _generated_command_sources(None)
    sources["worker.py"] = sources["worker.py"].replace(
        "stem, body", "stem, body, extra"
    )
    sources["route.py"] = sources["route.py"].replace(
        "token, record", "token, record, record.label"
    )
    assert _captured_command_result(tmp_path, sources) is None


def test_command_operand_proof_helpers_identify_live_methods(monkeypatch):
    from factoryline import captured_operand_audit as operands

    def guarded_replacement(*_args):
        return None

    helpers = operands.command_operand_proof_helpers()
    assert operands.captured_command_operand_proof in helpers
    assert operands._CommandOperandProof.command in helpers
    monkeypatch.setattr(operands._CommandOperandProof, "command", guarded_replacement)
    assert guarded_replacement in operands.command_operand_proof_helpers()


_INSTALLER_PREREQUISITE = r"""
from os import system
from re import DOTALL, search

content = open("./pyproject.toml").read()
if match := search(r'\[tool.poetry.dependencies\]\npython = "[^"]+"\n(.+?)\n\n', content, DOTALL):
    dependencies = match.group(1)
else:
    raise ValueError("Dependencies missing")
system(install_command)
"""


def _installer_prerequisite_result(tmp_path, source, manifest, independent=False):
    import hashlib

    from factoryline.captured_operand_audit import captured_installer_prerequisite
    from factoryline.credential_role_constructor_provider import SourceSnapshotIndex

    path = tmp_path / "setup_runtime.py"
    raw = source.encode()
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    documents = {} if manifest is None else {"pyproject.toml": manifest}
    if independent:
        tree._security_source_context = (
            tmp_path,
            {tmp_path / name: data for name, data in documents.items()},
        )
    else:
        tree._security_oracle_context = {"_security_launch_configs": documents}
    index = SourceSnapshotIndex(
        tmp_path, {path: tree}, {path: raw}, {path: tree._oracle_source_sha256}
    )
    site = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "system"
    )
    return captured_installer_prerequisite(index, path, site)


@pytest.mark.parametrize("independent", [False, True])
def test_captured_installer_prerequisite_binds_manifest_and_retains_sink(
    tmp_path, independent
):
    import hashlib

    manifest = b'[project]\nname = "sample"\ndependencies = []\n'
    result = _installer_prerequisite_result(
        tmp_path, _INSTALLER_PREREQUISITE, manifest, independent
    )

    assert result["manifest"] == {
        "path": "pyproject.toml",
        "sha256": hashlib.sha256(manifest).hexdigest(),
    }
    assert result["required_header"] == "[tool.poetry.dependencies]"
    assert result["guard_span"][0] == 6
    assert result["raise_span"][0] == 9
    assert result["working_directory_selection"] == "UNASSESSED"
    assert result["shell_operation"] == "RETAINED"


@pytest.mark.parametrize(
    "manifest",
    [
        None,
        b"\xff",
        b"# [tool.poetry.dependencies]\n",
        b"[tool.poetry.dependencies]\n",
        b"[toolXpoetryYdependencies]\n",
        b"[tool\r\npoetry\rdependencies]\r\n",
    ],
)
def test_installer_prerequisite_needs_readable_manifest_missing_the_pattern_header(
    tmp_path, manifest
):
    assert (
        _installer_prerequisite_result(tmp_path, _INSTALLER_PREREQUISITE, manifest)
        is None
    )


@pytest.mark.parametrize(
    "original,replacement",
    [
        ("./pyproject.toml", "../pyproject.toml"),
        ("from re import DOTALL, search", "from other import DOTALL, search"),
        ("from os import system", "from other import system"),
        ("raise ValueError", "report_problem"),
        ("(.+?)", "(.+?)|valid"),
        ("content = open", "open = other\ncontent = open"),
        ("system(install_command)", "def run():\n    system(install_command)"),
    ],
)
def test_installer_prerequisite_keeps_unknown_binding_or_flow(
    tmp_path, original, replacement
):
    source = _INSTALLER_PREREQUISITE.replace(original, replacement)
    assert _installer_prerequisite_result(tmp_path, source, b"[project]\n") is None


def test_installer_prerequisite_requires_provider_import_before_its_use(tmp_path):
    imported = "from re import DOTALL, search\n"
    source = _INSTALLER_PREREQUISITE.replace(imported, "").replace(
        "system(install_command)", imported + "system(install_command)"
    )
    assert _installer_prerequisite_result(tmp_path, source, b"[project]\n") is None


def test_indexed_schedule_matches_segment_comparison_and_refuses_partial_batches(
    tmp_path, monkeypatch
):
    from factoryline import proof_reuse as reuse

    paths = ["Src", "src/a", "SRC/a/b", "src-alt", "other/b", "ß/c", "SS/c/d"]
    for change in paths:
        index = reuse._changed_path_index([change])
        for dep in paths:
            assert reuse._overlaps_change(index, dep) == paths_intersect(change, dep)

    manifest = _manifest(changed_paths=["docs/note"])
    for gate in manifest["gates"]:
        gate["proof"] = {"name": "missing-inputs"}
    blocked, dependent = plan_incremental(tmp_path, manifest)["items"]
    assert blocked["disposition"] == dependent["disposition"] == "BLOCK"
    assert blocked["reason"] == "gate is not explicitly read-only"
    assert dependent["reason"] == "SCHEDULER_DEPENDENCY_BLOCKED"
    monkeypatch.setattr(reuse, "evaluate_proofs", lambda *a, **kw: {"items": []})
    with pytest.raises(ValueError):
        plan_incremental(tmp_path, manifest)


def test_import_context_prep_cold_repeat_one_edit_parity(tmp_path):
    """Verify cold, repeat-cached, and one-edit oracle prep parity on a bounded fixture."""
    pkg = tmp_path / "pkg"
    sub = pkg / "sub"
    tests_dir = tmp_path / "tests"
    sub.mkdir(parents=True)
    tests_dir.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (sub / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "base.py").write_text(
        "class BaseContract:\n    def check(self, x):\n        return x > 0\n",
        encoding="utf-8",
    )
    (pkg / "helpers.py").write_text(
        "def assert_positive(val):\n    assert val > 0\n",
        encoding="utf-8",
    )
    service = sub / "service.py"
    service.write_text(
        "import os\nimport json\nimport sqlite3\n"
        "from pkg.base import BaseContract\n\n"
        "class Service(BaseContract):\n"
        "    def run(self, x):\n"
        "        return self.check(x)\n",
        encoding="utf-8",
    )
    (tests_dir / "conftest.py").write_text(
        "import pytest\n\n@pytest.fixture\ndef sample_val():\n    return 5\n",
        encoding="utf-8",
    )
    (tests_dir / "test_service.py").write_text(
        "from pkg.helpers import assert_positive\n"
        "from pkg.sub.service import Service\n\n"
        "def test_run(sample_val):\n"
        "    assert_positive(Service().run(sample_val))\n",
        encoding="utf-8",
    )
    files = sorted(tmp_path.rglob("*.py"))

    audit._ORACLE_CONTEXT_CACHE.clear()
    cold_ctx, _, cold_edges, _ = audit._project_oracle_context(
        tmp_path, files, cache_enabled=True
    )
    rep_ctx, _, rep_edges, _ = audit._project_oracle_context(
        tmp_path, files, cache_enabled=True
    )
    assert rep_edges == cold_edges
    assert rep_ctx.keys() == cold_ctx.keys()
    for p in cold_ctx:
        assert rep_ctx[p]["helpers"] == cold_ctx[p]["helpers"]

    # One-line edit must invalidate cache and match uncached recomputation exactly.
    service.write_text(
        service.read_text(encoding="utf-8") + "\n# one-line edit\n",
        encoding="utf-8",
    )
    edit_ctx, _, edit_edges, _ = audit._project_oracle_context(
        tmp_path, files, cache_enabled=True
    )
    fresh_ctx, _, fresh_edges, _ = audit._project_oracle_context(
        tmp_path, files, cache_enabled=False
    )
    assert edit_edges == fresh_edges
    assert edit_ctx.keys() == fresh_ctx.keys()
    for p in fresh_ctx:
        assert edit_ctx[p]["helpers"] == fresh_ctx[p]["helpers"]


def test_import_probe_batch_ancestor_miss_detects_new_dir_and_mutation(
    tmp_path, monkeypatch
):
    """Ancestor-miss fast path must invalidate on newly created dirs, mutations, or patches."""
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    mod = pkg / "mod.py"
    mod.write_text("VALUE = 1\n", encoding="utf-8")
    eligible = {mod.resolve(): mod}
    batch = capture._ImportProbeBatch(tmp_path, eligible)

    # Probe path under absent top-level 'src' directory (ancestor miss).
    absent = tmp_path / "src" / "pkg" / "mod.py"
    assert batch.probe(absent, batch.resolved) is None
    assert str(absent) in batch._fast_misses
    assert batch.current() is True

    # Creating the missing ancestor directory invalidates current() immediately.
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    assert batch.current() is False
    src_dir.rmdir()
    assert batch.current() is True

    # Resolve cache hits cleanly and clears on ALL dict mutations (including setdefault/popitem/|=).
    node = ast.parse("from pkg import mod\n").body[0]
    first = capture.resolve_import_source(
        tmp_path, pkg / "caller.py", node, "pkg", batch, "mod", captured=False
    )
    assert first == mod
    assert batch._resolve_cache
    batch[mod.resolve()] = mod
    assert not batch._resolve_cache
    capture.resolve_import_source(
        tmp_path, pkg / "caller.py", node, "pkg", batch, "mod", captured=False
    )
    batch.setdefault(mod.resolve(), mod)
    assert not batch._resolve_cache
    capture.resolve_import_source(
        tmp_path, pkg / "caller.py", node, "pkg", batch, "mod", captured=False
    )
    batch |= {mod.resolve(): mod}
    assert not batch._resolve_cache
    capture.resolve_import_source(
        tmp_path, pkg / "caller.py", node, "pkg", batch, "mod", captured=False
    )
    k_pop, v_pop = batch.popitem()
    assert not batch._resolve_cache
    batch[k_pop] = v_pop

    # Monkeypatching _select_resolved_import or captured_import_path bypasses _resolve_cache.
    capture.resolve_import_source(
        tmp_path, pkg / "caller.py", node, "pkg", batch, "mod", captured=False
    )
    assert batch._resolve_cache
    with monkeypatch.context() as patch:
        patch.setattr(capture, "_select_resolved_import", lambda *a, **kw: None)
        assert (
            capture.resolve_import_source(
                tmp_path, pkg / "caller.py", node, "pkg", batch, "mod", captured=False
            )
            is None
        )
    with monkeypatch.context() as patch:
        patch.setattr(capture, "captured_import_path", lambda *a, **kw: False)
        assert (
            capture.resolve_import_source(
                tmp_path, pkg / "caller.py", node, "pkg", batch, "mod", captured=False
            )
            is None
        )

    # Case-mismatched existing ancestor (e.g. Src/ vs src/) must NOT false-miss via _fast_misses.
    alt = tmp_path / "AltCase"
    alt.mkdir()
    alt_mod = alt / "m.py"
    alt_mod.write_text("Z = 1\n", encoding="utf-8")
    cb = capture._ImportProbeBatch(tmp_path, {alt_mod.resolve(): alt_mod})
    assert not capture._batch_ancestor_miss(
        cb, tmp_path / "altcase" / "m.py", cb.resolved
    )

    # Swapping helper after fast misses invalidates current() and fresh batches use patched helper.
    calls = []

    def fake_live(choice, root):
        calls.append(choice)
        return None

    batch.helper = fake_live
    assert batch.current() is False
    monkeypatch.setattr(capture, "live_import_path", fake_live)
    fresh_batch = capture._ImportProbeBatch(tmp_path, eligible)
    assert (
        capture.resolve_import_source(
            tmp_path,
            pkg / "caller.py",
            node,
            "pkg",
            fresh_batch,
            "mod",
            captured=False,
        )
        is None
    )
    assert calls


def test_bound_names_and_ast_parent_map_parity_with_subclasses_and_walrus():
    """Fast _bound_names and _ast_parent_map must match stock AST semantics exactly."""
    from factoryline.ast_leaf_audit import _bound_names_pure

    src = (
        "import os, sys as s\n"
        "from pkg.mod import a as b\n"
        "from pkg.mod2 import *\n"
        "x = [i for i in items if (y := i)]\n"
        "try:\n"
        "    pass\n"
        "except ValueError as err:\n"
        "    pass\n"
        "def fn(p):\n"
        "    inner = 1\n"
        "match val:\n"
        "    case [head, *tail]:\n"
        "        pass\n"
        "    case {'k': v, **rest}:\n"
        "        pass\n"
    )
    tree = ast.parse(src)
    assert capture._bound_names(tree.body[0]) == {"os", "s"}
    assert capture._bound_names(tree.body[1]) == {"b"}
    assert capture._bound_names(tree.body[2]) == {"*"}
    assert capture._bound_names(tree.body[3]) == {"x", "y"}
    assert capture._bound_names(tree.body[4]) == {"err"}
    assert capture._bound_names(tree.body[5]) == {"fn"}
    assert capture._bound_names(tree.body[6]) == {"head", "tail", "v", "rest"}

    class SubName(ast.Name):
        pass

    class SubStore(ast.Store):
        pass

    custom = ast.Assign(
        targets=[SubName(id="custom_var", ctx=SubStore())], value=ast.Constant(1)
    )
    assert capture._bound_names(custom) == {"custom_var"}
    # Falsy Name.id must NOT be added, and Constant with AST value must still be walked.
    empty_assign = ast.Assign(
        targets=[ast.Name(id="", ctx=ast.Store())],
        value=ast.Constant(value=ast.Name(id="hidden_var", ctx=ast.Store())),
    )
    assert capture._bound_names(empty_assign) == {"hidden_var"}
    for statement in (*tree.body, custom, empty_assign):
        assert _bound_names_pure(statement) == capture._bound_names(statement)

    nodes = (
        tuple(ast.walk(tree))
        + (custom, custom.targets[0], custom.value)
        + (
            empty_assign,
            empty_assign.targets[0],
            empty_assign.value,
            empty_assign.value.value,
        )
    )
    expected_by_id = {
        id(child): parent for parent in nodes for child in ast.iter_child_nodes(parent)
    }
    expected_by_obj = {
        child: parent for parent in nodes for child in ast.iter_child_nodes(parent)
    }
    assert capture._ast_parent_map(nodes, by_id=True) == expected_by_id
    assert capture._ast_parent_map(nodes, by_id=False) == expected_by_obj


def test_db_python_fast_paths_preserve_sqlite_safety_and_context_exports():
    """Optimized DB symbol, safety, and activity checks must preserve exact outcomes."""
    from types import SimpleNamespace

    plain = ast.parse("def f(x):\n    return x + 1\n")
    safe_sql = ast.parse(
        "import sqlite3\ndef run(conn):\n    return conn.execute('SELECT 1')\n"
    )
    mut_sql = ast.parse("import sqlite3\nsetattr(sqlite3, 'connect', fake)\n")
    star_sql = ast.parse("import sqlite3\nfrom other import *\n")
    super_sql = ast.parse("import sqlite3\nsuper = 1\n")

    scope = SimpleNamespace(nodes={}, symbols={}, meta={}, cm_cache={}, remaining=50000)
    token = capture._DB_PROJECTION.set(scope)
    try:
        assert capture._db_python_symbols(plain) == ({}, set())
        assert plain in scope.symbols
        assert capture._db_python_sqlite_module_safety(plain) == (True, True, True)
        assert capture._db_python_sqlite_module_safety(safe_sql) == (
            False,
            False,
            False,
        )
        assert capture._db_python_sqlite_module_safety(mut_sql) == (True, False, False)
        assert capture._db_python_sqlite_module_safety(star_sql) == (True, True, True)
        assert capture._db_python_sqlite_module_safety(super_sql) == (
            False,
            False,
            True,
        )
        assert capture._db_node_has_db_activity(plain.body[0], {}) is False
        assert (
            capture._db_node_has_db_activity(safe_sql.body[1], {"sqlite3": "sqlite3"})
            is True
        )
        # Exhausted remaining budget must not cache empty symbols unconditionally.
        scope.remaining = 0
        plain2 = ast.parse("x = 1\n")
        assert capture._db_python_symbols(plain2) == ({}, set())
        assert plain2 not in scope.symbols
    finally:
        capture._DB_PROJECTION.reset(token)


def test_new_import_context_helpers_bound_in_cache_epochs(tmp_path, monkeypatch):
    """Every new optimization helper must participate in cache epoch invalidation."""
    from factoryline import context_protocol_audit as cpa

    res_helpers = capture.import_resolution_helpers()
    fp_helpers = capture._fingerprint_epoch_helpers()
    db_helpers = capture._db_context_traversal_refactor_helpers()
    for fn in (
        capture._batch_ancestor_miss,
        capture._batch_dir_cf,
        capture._batch_resolve_stock,
        capture._clear_resolve_op,
        capture._probe_name,
        capture._scan_dir_names,
        capture.batch_probe_import_path,
        capture.batch_probes_current,
    ):
        assert fn in res_helpers
    for fn in (
        capture._ast_parent_map,
        capture._walk_bound_names,
        capture._is_plain_const,
        capture._push_ast_children,
        capture._stock_ast_fields,
        capture._fp_loc_tail,
        capture._fp_ctx_str,
    ):
        assert fn in fp_helpers
    for fn in (
        capture._ast_parent_map,
        capture._is_plain_const,
        capture._push_ast_children,
        capture._stock_ast_fields,
        capture._attrs,
    ):
        assert fn in db_helpers
    assert not [
        h
        for h in res_helpers
        if callable(h) and "<locals>" in getattr(h, "__qualname__", "")
    ]

    before = audit._oracle_context_cache_key(tmp_path, [], {})
    assert cpa._persistent_key(before)
    monkeypatch.setattr(capture, "_batch_ancestor_miss", lambda *a, **kw: False)
    assert audit._oracle_context_cache_key(tmp_path, [], {}) != before
