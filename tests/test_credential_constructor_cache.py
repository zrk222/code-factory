"""Constructor-provider reuse stays inside a freshness-checked analysis batch."""

import pytest
from test_credential_role_decorator_boundaries import setup
from factoryline import credential_role_constructor_provider as provider
from factoryline import credential_role_constructor_provider as type_effects
from factoryline import finite_capture
from factoryline.credential_role_constructor_provider import class_chain
from factoryline.credential_role_constructor_provider import constructor_bindings_inert
from factoryline import credential_endpoint_admission as httpx
from factoryline import credential_endpoint_admission as assertions
from factoryline import credential_role_constructor_provider as roles
from factoryline import credential_endpoint_admission as routers
from factoryline import review_audits as audit
import ast
from types import SimpleNamespace
from factoryline import credential_role_paths as selection
import hashlib
from factoryline.credential_role_constructor_provider import auth_constructor_password
from factoryline.credential_role_paths import session_request_context
from factoryline.credential_role_constructor_provider import (
    SourceSnapshotIndex,
    source_session_factories,
)
from factoryline.credential_role_constructor_provider import ClassChainMemo
from factoryline.credential_role_constructor_provider import constructor_url_hops
from factoryline.credential_role_constructor_provider import declaration_fact
from factoryline.review_integrity import bind_source_call

SOURCE = "class Client: pass\nclass Adapter:\n    client_class = Client\n"


@pytest.mark.parametrize(
    "source",
    [
        "client = object()",
        "del client",
        "def client(): pass",
        "class client: pass",
        "client: object",
        "for client in items: pass",
    ],
)
def test_terminal_namespace_rejects_non_import_binding_shapes(source):
    statement = ast.parse(source).body[0]
    bindings = [
        node
        for node in ast.walk(statement)
        if isinstance(node, ast.Name) and node.id == "client"
    ] or [statement]
    for binding in bindings:
        assert (
            provider._terminal_namespace_import_prefix(
                [binding], "client", "library.client.Base"
            )
            is None
        )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("sys.modules['library.client'] = entry", True),
        ("del sys.modules['library.client']", True),
        ("sys.modules['library.client']: object = entry", True),
        ("for sys.modules['library.client'] in entries: pass", True),
        ("[None for sys.modules['library.client'] in entries]", True),
        ("registry = sys.modules\nregistry |= entries", True),
        ("sys.modules['unrelated'] = entry", False),
        ("'library.client' in sys.modules", False),
    ],
)
def test_terminal_registry_checks_all_assignment_target_shapes(source, expected):
    nodes = tuple(ast.walk(ast.parse("import sys\n" + source)))
    assert (
        provider._terminal_registry_mutation(
            nodes, {"sys": "sys"}, audit, "library.client.Base"
        )
        is expected
    )


@pytest.mark.parametrize(
    ("source", "mode", "expected", "full_walk"),
    [
        ("import sys\nconsume(sys.version)", "owned", False, False),
        ("import sys\nconsume(sys.version)", "foreign", False, True),
        ("import sys\nconsume(sys.version)", "callback", False, True),
        ("import sys\nconsume(sys.version)", "resolver", False, True),
        (
            "import sys as runtime\nruntime.modules[key] = replacement",
            "owned",
            True,
            True,
        ),
        ("from sys import modules as registry\nconsume(registry)", "owned", True, True),
        (
            "import sys\nregistry = sys.modules\nregistry[unknown] = replacement",
            "owned",
            True,
            True,
        ),
        ("import sys\nsys.modules['other'] = replacement", "owned", False, True),
    ],
)
def test_terminal_registry_only_skips_complete_owned_registry_free_walks(
    tmp_path, monkeypatch, source, mode, expected, full_walk
):
    from factoryline import import_context

    index, paths = _snapshot(tmp_path, {"source.py": source + "\n"})
    tree = index.snapshots[paths["source.py"]]
    calls = []
    original_inputs = import_context.provider_inputs

    def observed_inputs(nodes):
        calls.append(nodes)
        return original_inputs(nodes)

    monkeypatch.setattr(import_context, "provider_inputs", observed_inputs)
    if mode == "resolver":
        resolve = audit._resolved_ast_name
        monkeypatch.setattr(audit, "_resolved_ast_name", lambda *args: resolve(*args))
    memo = ClassChainMemo(index, {}, {}, audit)
    with memo.analysis_batch() as batch:
        callback = bool if mode == "callback" else None
        nodes = import_context.provider_walk(index, tree, (), callback)
        if mode == "foreign":
            nodes = tuple(ast.walk(tree))
        aliases = finite_capture._shell_import_aliases(
            nodes, audit, "library.client.Base"
        )
        assert (
            provider._terminal_registry_mutation(
                nodes, aliases, audit, "library.client.Base"
            )
            is expected
        )
        assert bool(calls) is full_walk
    assert batch.accepted
    # A retained walk loses its shortcut as soon as the owning batch ends.
    assert import_context.provider_registry_possible(nodes, aliases, audit, ())


@pytest.mark.parametrize(
    "helper_name", ["_walk", "_index_source_nodes", "_references", "_provider_uses"]
)
@pytest.mark.parametrize("mutation", ["binding", "code"])
def test_shared_consumer_index_changes_invalidate_native_context(
    tmp_path, monkeypatch, helper_name, mutation
):
    from factoryline.runtime_audit_integrity import _LiteralConsumers

    original = getattr(_LiteralConsumers, helper_name)
    before = audit._oracle_context_cache_key(tmp_path, [], {})

    def changed(*args, **kwargs):
        return None

    with monkeypatch.context() as patch:
        if mutation == "binding":
            patch.setattr(_LiteralConsumers, helper_name, changed)
        else:
            patch.setattr(original, "__code__", changed.__code__)
        assert audit._oracle_context_cache_key(tmp_path, [], {}) != before
    assert audit._oracle_context_cache_key(tmp_path, [], {}) == before


def test_provider_helper_code_change_revokes_batch(tmp_path, monkeypatch):
    _, index, imports, chain, _ = _context(tmp_path, monkeypatch)

    def changed(*args):
        return False

    with index.class_chain_memo.analysis_batch() as batch:
        assert constructor_bindings_inert(chain, index, imports)
        monkeypatch.setattr(
            provider._captured_mutations_inert, "__code__", changed.__code__
        )
        assert not constructor_bindings_inert(chain, index, imports)
    assert not batch.accepted


def _context(tmp_path, monkeypatch):
    path, index, imports, classes, audit = setup(tmp_path, SOURCE)
    chain = class_chain(index, path, "Client", imports, classes, audit)
    calls = []
    original = provider.constructor_provider_bindings_inert

    def observed(*args):
        calls.append(args)
        return original(*args)

    monkeypatch.setattr(provider, "constructor_provider_bindings_inert", observed)
    return path, index, imports, chain, calls


def test_same_constructor_reuses_one_guard_in_validated_batch(tmp_path, monkeypatch):
    _, index, imports, chain, calls = _context(tmp_path, monkeypatch)
    with index.class_chain_memo.analysis_batch() as batch:
        assert constructor_bindings_inert(chain, index, imports)
        assert constructor_bindings_inert(chain, index, imports)
        assert len(calls) == 1
    assert batch.accepted


def test_outside_batch_recomputes_provider_guard(tmp_path, monkeypatch):
    _, index, imports, chain, calls = _context(tmp_path, monkeypatch)
    assert constructor_bindings_inert(chain, index, imports)
    assert constructor_bindings_inert(chain, index, imports)
    assert len(calls) == 2


def test_different_import_mapping_gets_no_cached_guard(tmp_path, monkeypatch):
    _, index, imports, chain, calls = _context(tmp_path, monkeypatch)
    with index.class_chain_memo.analysis_batch() as batch:
        assert constructor_bindings_inert(chain, index, imports)
        assert constructor_bindings_inert(chain, index, dict(imports))
        assert len(calls) == 2
    assert batch.accepted


def test_changed_provider_helper_revokes_batch_acceptance(tmp_path, monkeypatch):
    _, index, imports, chain, _ = _context(tmp_path, monkeypatch)
    with index.class_chain_memo.analysis_batch() as batch:
        assert constructor_bindings_inert(chain, index, imports)
        monkeypatch.setattr(provider, "_captured_mutations_inert", lambda *args: False)
        assert not constructor_bindings_inert(chain, index, imports)
    assert not batch.accepted


def test_changed_source_after_cache_hit_revokes_batch_acceptance(tmp_path, monkeypatch):
    path, index, imports, chain, calls = _context(tmp_path, monkeypatch)
    with index.class_chain_memo.analysis_batch() as batch:
        assert constructor_bindings_inert(chain, index, imports)
        index.source_bytes[path] += b"\n# changed capture\n"
        assert constructor_bindings_inert(chain, index, imports)
        assert len(calls) == 1
    assert not batch.accepted


@pytest.mark.parametrize("mutation", ["binding", "code"])
def test_transitive_mutation_helper_change_revokes_batch(
    tmp_path, monkeypatch, mutation
):
    _, index, imports, chain, _ = _context(tmp_path, monkeypatch)

    def changed(call, aliases, audit, bindings, facts):
        facts.update((value, "*") for value in aliases.values())

    with index.class_chain_memo.analysis_batch() as batch:
        assert constructor_bindings_inert(chain, index, imports)
        if mutation == "binding":
            monkeypatch.setattr(finite_capture, "_reflective_provider_write", changed)
        else:
            monkeypatch.setattr(
                finite_capture._reflective_provider_write,
                "__code__",
                changed.__code__,
            )
        constructor_bindings_inert(chain, index, imports)
    assert not batch.accepted


@pytest.mark.parametrize("mutation", ["binding", "code"])
def test_type_effect_helper_change_revokes_batch(tmp_path, monkeypatch, mutation):
    _, index, imports, chain, calls = _context(tmp_path, monkeypatch)

    def changed(*args):
        return False

    with index.class_chain_memo.analysis_batch() as batch:
        assert constructor_bindings_inert(chain, index, imports)
        assert constructor_bindings_inert(chain, index, imports)
        assert len(calls) == 1
        if mutation == "binding":
            monkeypatch.setattr(type_effects, "_ordinary_class", changed)
        else:
            monkeypatch.setattr(
                type_effects._ordinary_class, "__code__", changed.__code__
            )
        constructor_bindings_inert(chain, index, imports)
        assert len(calls) == 2
    assert not batch.accepted


# --- Merged from test_credential_cache_identity.py; test definitions and fixtures retained ---
"""Every external native credential validator participates in cache identity."""


@pytest.mark.parametrize(
    "module,name",
    [
        (httpx, "request_client_origin"),
        (assertions, "public_json_assertion"),
        (roles, "binding_dominates"),
        (routers, "router_factory_call_published"),
    ],
)
def test_validator_replacement_invalidates_native_context(
    tmp_path, monkeypatch, module, name
):
    before = audit._oracle_context_cache_key(tmp_path, [], {})
    original = getattr(module, name)

    def replacement(*args, **kwargs):
        return original(*args, **kwargs)

    monkeypatch.setattr(module, name, replacement)
    after = audit._oracle_context_cache_key(tmp_path, [], {})
    assert before != after


@pytest.mark.parametrize(
    "helper_name",
    [
        "request_client_origin",
        "public_json_assertion",
        "_json_assertion_operands",
        "_json_detail_name",
        "_json_cast_response",
        "_json_response_name",
        "_json_response_request",
        "router_factory_call_published",
        "endpoint_binding",
        "endpoint_publication",
        "reviewed_excerpt_fact",
        "openapi_endpoint_declarations",
        "session_factory_witness",
    ],
)
def test_moved_validator_code_mutation_invalidates_native_context(
    tmp_path, monkeypatch, helper_name
):
    helper = getattr(httpx, helper_name)
    before = audit._oracle_context_cache_key(tmp_path, [], {})

    def changed(*args, **kwargs):
        return False

    monkeypatch.setattr(helper, "__code__", changed.__code__)
    after = audit._oracle_context_cache_key(tmp_path, [], {})
    assert before != after


@pytest.mark.parametrize(
    "helper_name",
    [
        "request_client_origin",
        "public_json_assertion",
        "_json_assertion_operands",
        "_json_detail_name",
        "_json_cast_response",
        "_json_response_name",
        "_json_response_request",
        "router_factory_call_published",
        "endpoint_binding",
        "endpoint_publication",
        "reviewed_excerpt_fact",
        "openapi_endpoint_declarations",
        "session_factory_witness",
    ],
)
def test_moved_helper_binding_replacement_invalidates_native_context(
    tmp_path, monkeypatch, helper_name
):
    before = audit._oracle_context_cache_key(tmp_path, [], {})

    def replacement(*args, **kwargs):
        return None

    monkeypatch.setattr(httpx, helper_name, replacement)
    after = audit._oracle_context_cache_key(tmp_path, [], {})
    assert before != after


# --- Merged from test_credential_role_adapter_selection.py; test definitions and fixtures retained ---
"""Unrelated configuration defaults must not hide a declared HTTP adapter."""


def _source(default):
    return ast.parse(
        "class Settings:\n"
        "    @property\n"
        "    def ADAPTER(self):\n"
        f"        return self._setting('ADAPTER', '{default}')\n"
    )


def _snapshots(tmp_path, second_http=False):
    snapshots = {
        tmp_path / "account_settings.py": _source("account.AccountAdapter"),
        tmp_path / "social_settings.py": _source("social.SocialAdapter"),
        tmp_path / "account.py": ast.parse(
            "class AccountAdapter:\n    def login(self):\n        pass\n"
        ),
        tmp_path / "social.py": ast.parse(
            "class SocialAdapter:\n    def get_requests_session(self):\n        pass\n"
        ),
    }
    if second_http:
        snapshots[tmp_path / "account.py"] = ast.parse(
            "class AccountAdapter:\n    def get_requests_session(self):\n        pass\n"
        )
    index = SimpleNamespace(
        root=tmp_path,
        snapshots=snapshots,
        relative=lambda path: path.relative_to(tmp_path).as_posix(),
    )
    return index, snapshots


def test_unrelated_adapter_defaults_do_not_block_http_candidate(tmp_path, monkeypatch):
    index, snapshots = _snapshots(tmp_path)
    monkeypatch.setattr(
        selection, "_setting_getter_shape", lambda _: (tmp_path / "utils.py", object())
    )
    selected = selection._declared_default(index, snapshots)
    assert selected is not None
    assert selected[0] == tmp_path / "social_settings.py"
    assert selected[7] == tmp_path / "social.py"


def test_two_http_adapter_defaults_remain_ambiguous(tmp_path, monkeypatch):
    index, snapshots = _snapshots(tmp_path, second_http=True)
    monkeypatch.setattr(
        selection, "_setting_getter_shape", lambda _: (tmp_path / "utils.py", object())
    )
    assert selection._declared_default(index, snapshots) is None


# --- Merged from test_credential_role_api_boundaries.py; test definitions and fixtures retained ---
"""Exercise native resolver contracts and lazy source validation."""


def test_auth_constructor_uses_canonical_call_contract(tmp_path):
    path = tmp_path / "client.py"
    call = ast.parse("requests.auth.HTTPBasicAuth('user', secret)").body[0].value
    aliases = {path: {"requests": "requests"}}
    assert auth_constructor_password(call, path, aliases) is call.args[1]


def test_source_factory_uses_canonical_call_contract():
    tree = ast.parse(
        "def factory():\n    session = requests.Session()\n    return session\n"
    )
    assert source_session_factories(tree, {"requests": "requests"}) == {"factory"}


@pytest.mark.parametrize("change", ["ast", "bytes", "binding"])
def test_memo_freshness_checks_source_without_rebuilding_parents(
    tmp_path, monkeypatch, change
):
    from factoryline import import_context

    path = tmp_path / "client.py"
    raw = SOURCE.encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    assert index.validate(path)
    assert index.parents[path][id(tree.body[0])] is tree
    memo = provider.ClassChainMemo(index, {}, {}, audit)

    def unexpected_walk(node):
        pytest.fail("freshness revalidation built a throwaway parent map")

    monkeypatch.setattr(import_context, "_direct_ast_children", unexpected_walk)
    assert memo.valid()
    if change == "ast":
        tree.body[0].name = "Different"
    elif change == "bytes":
        index.source_bytes[path] += b"# changed"
    else:
        tree._oracle_source_sha256 = "0" * 64
    assert not memo.valid()


def test_session_context_validates_lazy_source_before_parent_lookup(tmp_path):
    path = tmp_path / "client.py"
    raw = (
        b"def send():\n"
        b"    with get_adapter().get_requests_session() as session:\n"
        b"        session.request('GET', endpoint)\n"
    )
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    call = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "request"
    )
    assert not index.parents
    aliases = {"get_adapter": "provider.get_adapter"}
    assert session_request_context(call, index, path, aliases) == "provider.get_adapter"
    assert path in index.parents


def test_session_context_rejects_stale_source(tmp_path):
    path = tmp_path / "client.py"
    raw = b"session.request('GET', endpoint)"
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = "0" * 64
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: "0" * 64})
    assert session_request_context(tree.body[0].value, index, path, {}) is False


@pytest.mark.parametrize(
    "prefix",
    [
        "session = supplied",
        "session.request = supplied",
        "del session.request",
        "mutate(session)",
        "setattr(session, 'request', supplied)",
    ],
)
def test_session_receiver_mutation_is_unresolved(tmp_path, prefix):
    path = tmp_path / "client.py"
    raw = (
        "def send():\n"
        "    with get_adapter().get_requests_session() as session:\n"
        f"        {prefix}\n"
        "        session.request('GET', endpoint)\n"
    ).encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    call = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "request"
    )
    assert session_request_context(call, index, path, {}) is False


@pytest.mark.parametrize("arguments", ["supplied", "**options", "auth=secret"])
def test_session_factory_arguments_are_unresolved(tmp_path, arguments):
    path = tmp_path / "client.py"
    raw = (
        "def send():\n"
        f"    with get_adapter().get_requests_session({arguments}) as session:\n"
        "        session.request('GET', endpoint)\n"
    ).encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    call = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "request"
    )
    assert session_request_context(call, index, path, {}) is False


@pytest.mark.parametrize(
    "body, expected_slots, expected_checks",
    [
        ("consume(1)\nconsume(2)\nconsume(3)", [], 0),
        ("requests.get(endpoint)", ["endpoint_locator"], 1),
        ("requests.auth.HTTPBasicAuth('user', secret)", ["password"], 1),
        ("consume(requests)\nrequests.get(endpoint)", [], 1),
        ("requests.get = replacement\nrequests.get(endpoint)", [], 1),
    ],
)
def test_sink_planning_checks_provider_only_for_candidate_slots(
    tmp_path, monkeypatch, body, expected_slots, expected_checks
):
    from factoryline import credential_role_paths as paths
    from factoryline import review_audits as audit
    from factoryline.review_integrity import bind_security_call_scopes

    path = tmp_path / "client.py"
    raw = ("import requests\n" + body + "\n").encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    bind_security_call_scopes(tree)
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    aliases = {path: audit._module_security_aliases(tree)}
    original = paths._provider_identity_uncertain
    checks = []

    def observed(*args, **kwargs):
        checks.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(paths, "_provider_identity_uncertain", observed)
    rows = paths._sink_rows({path: tree}, aliases, index, None)
    assert [row[3] for row in rows] == expected_slots
    assert len(checks) == expected_checks


@pytest.mark.parametrize(
    "mutation", ["", "requests.get = supplied", "consume(requests)"]
)
def test_provider_profiles_share_one_module_index_without_changing_vetoes(
    tmp_path, monkeypatch, mutation
):
    from factoryline import credential_role_paths as paths
    from factoryline import review_audits as audit
    from factoryline.review_integrity import bind_security_call_scopes

    path = tmp_path / "client.py"
    raw = (
        "import requests\n" + mutation + "\n"
        "def first():\n    import requests as primary\n    primary.get(endpoint)\n"
        "def second():\n    import requests as secondary\n    secondary.post(endpoint)\n"
    ).encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    bind_security_call_scopes(tree)
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    aliases = {path: audit._module_security_aliases(tree)}
    original = paths._provider_identity_uncertain
    supplied = []

    def observed(tree, lexical, **kwargs):
        supplied.append((kwargs["nodes"], kwargs["parents"]))
        reused = original(tree, lexical, **kwargs)
        assert reused == original(tree, lexical)
        return reused

    monkeypatch.setattr(paths, "_provider_identity_uncertain", observed)
    paths._sink_rows({path: tree}, aliases, index, None)
    assert len(supplied) >= 2
    assert len({id(nodes) for nodes, _ in supplied}) == 1
    assert len({id(parents) for _, parents in supplied}) == 1
    nodes, parents = supplied[0]
    assert parents == {
        id(child): node for node in nodes for child in ast.iter_child_nodes(node)
    }


# --- Merged from test_credential_role_batch_validation.py; test definitions and fixtures retained ---
"""A producer batch must discard every derived role after source mutation."""


def _memo(tmp_path):
    path = tmp_path / "client.py"
    raw = b"class Client: pass\n"
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    index = SourceSnapshotIndex(
        tmp_path, {path: tree}, {path: raw}, {path: tree._oracle_source_sha256}
    )
    assert index.validate(path)
    imports, classes = {path: {}}, {(path, "Client"): tree.body[0]}
    audit = SimpleNamespace(_name=ast.unparse)
    return path, ClassChainMemo(index, imports, classes, audit)


def test_source_models_reuse_only_inside_validated_batch(tmp_path):
    _, memo = _memo(tmp_path)
    calls = []

    def derive():
        calls.append(True)
        return len(calls)

    assert memo.source_model(("fixture", derive), derive) == 1
    assert memo.source_model(("fixture", derive), derive) == 2
    with memo.analysis_batch() as batch:
        assert batch.started
        assert memo.source_model(("fixture", derive), derive) == 3
        assert memo.source_model(("fixture", derive), derive) == 3
    assert batch.accepted
    assert memo.source_model(("fixture", derive), derive) == 4


def test_source_model_cache_cannot_admit_late_mutation(tmp_path):
    path, memo = _memo(tmp_path)
    with memo.analysis_batch() as batch:
        assert batch.started
        assert memo.source_model("fixture", lambda: True)
        memo.index.snapshots[path].body[0].body.append(ast.Pass())
        assert memo.source_model("fixture", lambda: False)
    assert not batch.accepted


def test_rejected_helper_epoch_cannot_seed_the_next_batch(tmp_path):
    _, memo = _memo(tmp_path)
    original = object()
    dependency = [original]

    def epoch():
        return tuple(dependency)

    def drift_during_derivation():
        dependency[0] = object()
        return False

    with memo.analysis_batch() as rejected:
        assert not memo.source_model(
            "fixture", drift_during_derivation, helper_epoch=epoch
        )
        dependency[0] = original
    assert not rejected.accepted

    with memo.analysis_batch() as accepted:
        assert memo.source_model("fixture", lambda: True, helper_epoch=epoch)
    assert accepted.accepted


def test_receiver_identity_summary_reused_only_inside_batch(tmp_path, monkeypatch):
    from factoryline import credential_role_identity_effects as lifetime

    path, memo = _memo(tmp_path)
    memo.index.class_chain_memo = memo
    receiver = ast.Name("client", ast.Load())
    chain = [(path, "Client", memo.classes[(path, "Client")])]
    calls = []

    def derive(*args):
        calls.append(True)
        return False

    monkeypatch.setattr(lifetime, "_local_receiver_stable", derive)
    with memo.analysis_batch() as batch:
        for _ in range(20):
            assert not lifetime.local_receiver_stable(
                path, receiver, "endpoint", chain, memo.index
            )
    assert batch.accepted and len(calls) == 1
    assert not lifetime.local_receiver_stable(
        path, receiver, "endpoint", chain, memo.index
    )
    assert len(calls) == 2


def test_helper_epoch_replacement_rejects_batch_after_fresh_negative(
    tmp_path, monkeypatch
):
    from factoryline import credential_role_identity_effects as lifetime

    path, memo = _memo(tmp_path)
    memo.index.class_chain_memo = memo
    receiver = ast.Name("client", ast.Load())
    chain = [(path, "Client", memo.classes[(path, "Client")])]
    monkeypatch.setattr(
        lifetime,
        "_local_receiver_stable",
        lambda *args: lifetime._field_writes_safe(None, ()),
    )
    monkeypatch.setattr(lifetime, "_field_writes_safe", lambda *args: True)
    with memo.analysis_batch() as batch:
        assert lifetime.local_receiver_stable(
            path, receiver, "endpoint", chain, memo.index
        )
        monkeypatch.setattr(lifetime, "_field_writes_safe", lambda *args: False)
        assert not lifetime.local_receiver_stable(
            path, receiver, "endpoint", chain, memo.index
        )
    assert not batch.accepted


@pytest.mark.parametrize("mutation", ["bytes", "ast", "inventory", "imports", "helper"])
def test_batch_exit_freshly_rejects_mutation(tmp_path, mutation):
    path, memo = _memo(tmp_path)
    with memo.analysis_batch() as batch:
        assert batch.started and not batch.accepted
        assert memo.defers_validation(
            memo.index, memo.imports, memo.classes, memo.audit
        )
        if mutation == "bytes":
            memo.index.source_bytes[path] += b"# changed\n"
        elif mutation == "ast":
            memo.index.snapshots[path].body.append(ast.Pass())
        elif mutation == "inventory":
            memo.index.inventory[path] = "0" * 64
        elif mutation == "imports":
            memo.imports[path]["Alias"] = (path, "Other")
        else:
            memo.audit._name = lambda node: "Other"
    assert not batch.accepted
    assert not memo.defers_validation(
        memo.index, memo.imports, memo.classes, memo.audit
    )


def test_batch_runs_two_fresh_checks_and_does_not_escape(tmp_path, monkeypatch):
    _, memo = _memo(tmp_path)
    calls, original = [], memo.valid

    def observed():
        calls.append(True)
        return original()

    monkeypatch.setattr(memo, "valid", observed)
    with memo.analysis_batch() as batch:
        for _ in range(20):
            assert memo.defers_validation(
                memo.index, memo.imports, memo.classes, memo.audit
            )
        with pytest.raises(ValueError, match="nested"):
            with memo.analysis_batch():
                pass
    assert batch.accepted and len(calls) == 2
    assert not memo.defers_validation(
        memo.index, memo.imports, memo.classes, memo.audit
    )


def test_relative_path_cache_is_inventory_bounded_and_tracks_root(tmp_path):
    path, memo = _memo(tmp_path)
    index = memo.index
    for _ in range(20):
        assert index.relative(path) == "client.py"
        assert index.relative(tmp_path / "uncaptured.py") == "uncaptured.py"
    assert len(index._relative_paths) == 1
    index.root = tmp_path / "different"
    assert index.relative(path) is None
    assert index._relative_paths == {}
    index.root = tmp_path
    assert index.relative(path) == "client.py"


def test_failed_batch_never_reports_acceptance(tmp_path):
    _, memo = _memo(tmp_path)
    with pytest.raises(RuntimeError, match="failed"):
        with memo.analysis_batch() as state:
            raise RuntimeError("failed")
    assert not state.accepted and memo._analysis_batch is None


@pytest.mark.parametrize("width", range(6))
def test_epoch_comparison_requires_identity_in_every_slot(width):
    class NeverCompare:
        def __eq__(self, other):
            pytest.fail("comparison must not invoke user equality")

    same = provider._same_helper_epoch
    row = tuple(NeverCompare() for _ in range(width))
    assert same((row,), (tuple(list(row)),))
    assert not same(None, None)
    assert not same((row,), ())
    assert not same((row,), (row + (NeverCompare(),),))
    for i in range(width):
        changed = row[:i] + (NeverCompare(),) + row[i + 1 :]
        assert not same((row, row), (row, changed))


@pytest.mark.parametrize("failure", ["before", "during", "raise"])
def test_batch_exit_rechecks_helpers_and_retires_invalid_models(
    tmp_path, monkeypatch, failure
):
    from factoryline import import_context as context

    _, memo = _memo(tmp_path)
    valid, children = memo.valid, context._direct_ast_children
    calls = []

    def observed():
        calls.append(True)
        if len(calls) == 2:
            if failure == "raise":
                raise RuntimeError("freshness check failed")
            monkeypatch.setattr(
                context, "_direct_ast_children", lambda *args: children(*args)
            )
        return valid()

    def run():
        with memo.analysis_batch() as state:
            memo.source_models["temp"] = []
            if failure == "before":
                monkeypatch.setattr(
                    context, "_direct_ast_children", lambda *args: children(*args)
                )
        assert not state.accepted

    monkeypatch.setattr(memo, "valid", observed)
    if failure == "raise":
        with pytest.raises(RuntimeError, match="freshness check failed"):
            run()
    else:
        run()
    assert len(calls) == (1 if failure == "before" else 2)
    assert memo._analysis_batch is None and not memo.source_models


def test_candidate_independent_consumer_check_is_reused(tmp_path):
    path, memo = _memo(tmp_path)
    memo.audit._module_security_aliases = lambda tree: {}
    node, calls = memo.index.snapshots[path].body[0], []

    def derive(*args):
        calls.append(args)
        return None

    for _ in range(20):
        assert memo.getter_role(node, path, memo.audit, derive) is False
    assert len(calls) == 1
    memo.audit._module_security_aliases = lambda tree: {}
    assert memo.getter_role(node, path, memo.audit, derive) is False
    assert len(calls) == 2
    memo.index.snapshots[path].body.append(ast.Pass())
    assert memo.valid() is False


def test_actual_scanner_discards_mutated_batch(tmp_path, monkeypatch):
    from factoryline import credential_endpoint_admission as admission
    from factoryline import credential_role_paths as paths
    from factoryline.review_audits import security_scan

    (tmp_path / "client.py").write_text(
        "import requests\nclass Client:\n"
        "    ACCESS_TOKEN_URL = 'https://appleid.apple.com/auth/token'\n"
        "    def send(self):\n        return requests.get(self.ACCESS_TOKEN_URL)\n"
    )
    baseline = security_scan(tmp_path, cache_enabled=False)
    assert any(
        f["code"] == "SECURITY_HARDCODED_SECRET"
        for f in baseline["primitive_observations"]
    )
    original = paths._analyze_fact

    def mutate(fact, evidence, sinks, context, publications, aliases):
        original(fact, evidence, sinks, context, publications, aliases)
        index = context[0]
        index.snapshots[index.root / fact.path].body.append(ast.Pass())

    monkeypatch.setattr(paths, "_analyze_fact", mutate)
    admission._WORKSPACES.clear()
    result = security_scan(tmp_path, cache_enabled=False)
    assert any(
        f["code"] == "SECURITY_HARDCODED_SECRET" and f["severity"] == "CRITICAL"
        for f in result["findings"]
    )


@pytest.mark.parametrize("mutation", ["helper_code", "helper_binding", "provider_code"])
def test_python_helper_code_epoch_recomputes_and_rejects_batch(tmp_path, mutation):
    _, memo = _memo(tmp_path)

    def helper():
        return True

    def replacement():
        return False

    selected = [helper]

    def epoch():
        return (selected[0],)

    def changed_epoch():
        return tuple(selected)

    with memo.analysis_batch() as batch:
        assert memo.source_model("code", lambda: selected[0](), helper_epoch=epoch)
        if mutation == "helper_code":
            helper.__code__ = replacement.__code__
        elif mutation == "helper_binding":
            selected[0] = replacement
        else:
            epoch.__code__ = changed_epoch.__code__
        assert not memo.source_model("code", lambda: False, helper_epoch=epoch)
    assert not batch.accepted


@pytest.mark.parametrize("mutation", ["self", "function", "code"])
def test_bound_helper_code_epoch_is_identity_exact(tmp_path, mutation):
    _, memo = _memo(tmp_path)

    class Helper:
        def check(self):
            return True

        def negative(self):
            return False

    first, second = Helper(), Helper()
    selected, calls = [first], []

    def epoch():
        return (selected[0].check,)

    def derive():
        calls.append(True)
        return len(calls)

    with memo.analysis_batch() as batch:
        assert memo.source_model("bound-code", derive, helper_epoch=epoch) == 1
        assert memo.source_model("bound-code", derive, helper_epoch=epoch) == 1
        if mutation == "self":
            selected[0] = second
        elif mutation == "function":
            Helper.check = Helper.negative
        else:
            Helper.check.__code__ = Helper.negative.__code__
        assert memo.source_model("bound-code", derive, helper_epoch=epoch) == 2
    assert not batch.accepted


def test_fresh_local_epoch_wrappers_reuse_code_and_explicit_dependencies(tmp_path):
    _, memo = _memo(tmp_path)
    dependency, calls = object(), []

    def epoch_factory(value):
        def epoch():
            return (value,)

        return epoch

    def derive():
        calls.append(True)
        return len(calls)

    with memo.analysis_batch() as batch:
        for _ in range(20):
            assert (
                memo.source_model(
                    "local-wrapper", derive, helper_epoch=epoch_factory(dependency)
                )
                == 1
            )
    assert batch.accepted and len(calls) == 1


def test_local_epoch_wrapper_changed_dependency_rejects_batch(tmp_path):
    _, memo = _memo(tmp_path)

    def epoch_factory(value):
        def epoch():
            return (value,)

        return epoch

    with memo.analysis_batch() as batch:
        assert memo.source_model(
            "local-change", lambda: True, helper_epoch=epoch_factory(object())
        )
        assert not memo.source_model(
            "local-change", lambda: False, helper_epoch=epoch_factory(object())
        )
    assert not batch.accepted


@pytest.mark.parametrize("mutation", ["bound_self", "globals"])
def test_provider_implementation_namespace_is_bound(tmp_path, mutation):
    from types import FunctionType

    _, memo = _memo(tmp_path)

    class Provider:
        def epoch(self):
            return ()

    first, second = Provider(), Provider()

    def epoch():
        return ()

    provider = first.epoch if mutation == "bound_self" else epoch
    with memo.analysis_batch() as batch:
        assert memo.source_model("provider", lambda: True, helper_epoch=provider)
        changed = (
            second.epoch
            if mutation == "bound_self"
            else FunctionType(epoch.__code__, {})
        )
        assert not memo.source_model("provider", lambda: False, helper_epoch=changed)
    assert not batch.accepted


def test_opaque_epoch_values_use_identity_without_equality(tmp_path):
    _, memo = _memo(tmp_path)

    class Opaque:
        def __eq__(self, other):
            raise AssertionError("epoch must not call opaque equality")

    opaque = Opaque()
    value = (opaque, "data")

    def epoch():
        return (opaque, value)

    with memo.analysis_batch() as batch:
        assert memo.source_model("opaque", lambda: True, helper_epoch=epoch)
        assert memo.source_model("opaque", lambda: False, helper_epoch=epoch)
    assert batch.accepted


@pytest.mark.parametrize("invalid", ["raises", "non_tuple"])
def test_invalid_provider_epoch_never_accepts_batch(tmp_path, invalid):
    _, memo = _memo(tmp_path)

    def epoch():
        if invalid == "raises":
            raise ValueError("bad epoch")
        return []

    with memo.analysis_batch() as batch:
        assert memo.source_model("invalid-code", lambda: True, helper_epoch=epoch)
    assert not batch.accepted


# --- Merged from test_credential_role_constructor_flow.py; test definitions and fixtures retained ---


class _Audit:
    @staticmethod
    def _name(node):
        return ast.unparse(node)

    @staticmethod
    def _bound_names(node):
        return audit._bound_names(node)


def _snapshot(tmp_path, sources):
    snapshots, source_bytes, inventory, paths = {}, {}, {}, {}
    for name, source in sources.items():
        path = tmp_path / name
        raw = source.encode()
        tree = ast.parse(raw)
        digest = hashlib.sha256(raw).hexdigest()
        tree._oracle_source_sha256 = digest
        snapshots[path] = tree
        source_bytes[path] = raw
        inventory[path] = digest
        paths[name] = path
    return SourceSnapshotIndex(tmp_path, snapshots, source_bytes, inventory), paths


def _case(tmp_path, client_call, constructor):
    index, paths = _snapshot(
        tmp_path,
        {
            "adapter.py": """
from client import Client
class BaseAdapter:
    client_class = Client
    def get_client(self):
        return self.client_class(self.access_token_url)
class AppleAdapter(BaseAdapter):
    access_token_url = 'https://apple.example/token'
""",
            "client.py": f"""
class Client:
    def __init__(self, endpoint):
        {constructor}
    def send(self):
        url = self.endpoint
        with get_adapter().get_requests_session() as sess:
            {client_call}
""",
        },
    )
    adapter, client = paths["adapter.py"], paths["client.py"]
    classes = {
        (path, node.name): node
        for path, tree in index.snapshots.items()
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    }
    imports = {adapter: {"Client": (client, "Client")}, client: {}}
    fact_node = next(
        node
        for node in ast.walk(index.snapshots[adapter])
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "access_token_url"
    )
    fact = declaration_fact(index, adapter, fact_node)
    call = next(
        node
        for node in ast.walk(index.snapshots[client])
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "request"
    )
    expression = call.args[1]
    hops = constructor_url_hops(
        fact,
        client,
        call,
        expression,
        index,
        imports,
        classes,
        _Audit(),
        SimpleNamespace(bind_source_call=bind_source_call),
    )
    return hops


def test_inherited_provider_literal_flows_through_constructor_and_client_field(
    tmp_path,
):
    hops = _case(
        tmp_path,
        'sess.request("POST", url)',
        "self.endpoint = endpoint",
    )
    assert [hop["role"] for hop in hops] == [
        "declared_literal",
        "client_class_selection",
        "constructor_argument",
        "constructor_parameter",
        "constructor_field_binding",
        "canonical_http_url_consumer",
    ]
    assert all(len(hop["source_sha256"]) == 64 for hop in hops)
    assert all("https://" not in str(hop) for hop in hops)


@pytest.mark.parametrize(
    "case_0",
    [
        pytest.param(
            "self.endpoint = transform(endpoint)",
            id="test_unsupported_constructor_assignment_does_not_create_flow",
        ),
        pytest.param(
            "self.endpoint = endpoint\n        self.endpoint = other",
            id="test_duplicate_constructor_field_write_is_unresolved",
        ),
    ],
)
def test_unsupported_constructor_assignment_does_not_create_flow_cases(
    case_0, tmp_path
):
    assert (
        _case(
            tmp_path,
            'sess.request("POST", url)',
            case_0,
        )
        is None
    )


@pytest.mark.parametrize(
    "constructor",
    [
        "endpoint = replacement\n        self.endpoint = endpoint",
        "if condition:\n            self.endpoint = endpoint",
        "self.endpoint = endpoint\n        self.endpoint: str = replacement",
        "self.endpoint = endpoint\n        del self.endpoint",
    ],
)
def test_mutated_or_conditional_constructor_transfer_is_unresolved(
    tmp_path, constructor
):
    assert _case(tmp_path, 'sess.request("POST", url)', constructor) is None


@pytest.mark.parametrize(
    "capture",
    [None, "value = 1\n", 17, bytearray(b"value = 1\n")],
    ids=["missing", "text", "integer", "mutable_bytes"],
)
@pytest.mark.parametrize("mixed", [False, True])
def test_nonbyte_source_capture_rejects_the_whole_snapshot(tmp_path, capture, mixed):
    raw = b"value = 1\n"
    digest = hashlib.sha256(raw).hexdigest()
    path = tmp_path / "missing.py"
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = digest
    snapshots, captured, inventory = {path: tree}, {path: capture}, {path: digest}
    if mixed:
        valid = tmp_path / "valid.py"
        snapshots[valid], captured[valid], inventory[valid] = tree, raw, digest
    index = SourceSnapshotIndex(tmp_path, snapshots, captured, inventory)
    assert index.bounded is False
    assert all(index.validate(member) is False for member in snapshots)
    assert index.parents == {}


def test_immutable_source_capture_keeps_hash_bound_snapshot_valid(tmp_path):
    path, raw = tmp_path / "valid.py", b"value = 1\n"
    digest = hashlib.sha256(raw).hexdigest()
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    assert index.bounded is True
    assert index.validate(path) is True


def test_reference_asts_evict_cold_modules_and_revalidate_drift():
    from factoryline.source_provenance import (
        _ast_matches_source,
        _reference_ast_for_bytes,
    )

    padding = b"#" * 8192
    raw = b"value = 0\n" + padding
    captured = ast.parse(raw)
    reference = _reference_ast_for_bytes(raw)
    assert _ast_matches_source(raw, captured)
    assert _reference_ast_for_bytes(raw) is reference
    for value in range(1, 13):
        other = f"value = {value}\n".encode() + padding
        assert _ast_matches_source(other, ast.parse(other))
    assert _reference_ast_for_bytes.cache_info().currsize <= 2
    assert _reference_ast_for_bytes(raw) is not reference
    captured.body[0].value.value = False
    assert not _ast_matches_source(raw, captured)


def test_small_reference_peers_reuse_parses_across_findings():
    from factoryline.source_provenance import _ast_matches_source, _small_reference_ast

    peers = [f"fixture_peer = {i}\n".encode() for i in range(12)]
    captures = [(raw, ast.parse(raw)) for raw in peers]
    for raw, tree in captures:
        assert _ast_matches_source(raw, tree)
    before = _small_reference_ast.cache_info()
    for raw, tree in captures:
        assert _ast_matches_source(raw, tree)
    assert _small_reference_ast.cache_info().misses == before.misses
    captures[-1][1].body[0].lineno += 1
    assert not _ast_matches_source(*captures[-1])


def test_ast_source_match_rejects_location_and_literal_type_drift():
    from factoryline.credential_role_constructor_provider import _ast_matches_source

    raw = b"items = [0.0, 1]\n"
    tree = ast.parse(raw)
    assert _ast_matches_source(raw, tree)

    tree.body[0].value.elts[0].value = -0.0
    assert not _ast_matches_source(raw, tree)
    tree.body[0].value.elts[0].value = 0.0

    tree.body[0].value.elts[1].value = True
    assert not _ast_matches_source(raw, tree)
    tree.body[0].value.elts[1].value = 1

    tree.body[0].value.elts[1].end_col_offset += 1
    assert not _ast_matches_source(raw, tree)


@pytest.mark.parametrize("mutation", ["binding", "code", "ast_helper"])
def test_constructor_epoch_tracks_extracted_snapshot_validation(monkeypatch, mutation):
    from factoryline import credential_role_constructor_provider as provider

    before = provider._constructor_provider_epoch()
    method = provider.SourceSnapshotIndex._matches_snapshot
    if mutation == "binding":
        monkeypatch.setattr(
            provider.SourceSnapshotIndex, "_matches_snapshot", lambda *args: False
        )
    elif mutation == "code":
        monkeypatch.setattr(
            method, "__code__", (lambda self, path, tree, raw, digest: False).__code__
        )
    else:
        monkeypatch.setattr(provider, "_ast_matches_source", lambda raw, tree: False)
    assert provider._constructor_provider_epoch() != before
    monkeypatch.undo()
    assert provider._constructor_provider_epoch() == before


@pytest.mark.parametrize(
    "source,aliases,expected",
    [
        (
            "import requests as rq\ndef build():\n s = rq.Session()\n return s\n",
            {"rq": "requests"},
            {"build"},
        ),
        (
            "import requests as rq\ndef build():\n s = rq.Session()\n return other\n",
            {"rq": "requests"},
            set(),
        ),
        (
            "import requests as rq\ndef build():\n s = rq.Session()\n return s\n",
            {"rq": "unmodeled"},
            set(),
        ),
    ],
)
def test_source_session_factory_returns_only_the_created_canonical_session(
    source, aliases, expected
):
    assert source_session_factories(ast.parse(source), aliases) == expected


@pytest.mark.parametrize(
    "expression,aliases,expected",
    [
        (
            "requests.auth.HTTPBasicAuth('user', secret)",
            {"requests": "requests"},
            "secret",
        ),
        (
            "httpx.BasicAuth(username='user', password=secret)",
            {"httpx": "httpx"},
            "secret",
        ),
        (
            "requests.auth.HTTPBasicAuth('user', secret, mode)",
            {"requests": "requests"},
            None,
        ),
        (
            "foreign.HTTPBasicAuth('user', secret)",
            {"requests": "requests"},
            None,
        ),
    ],
)
def test_auth_constructor_password_slot_is_exact(expression, aliases, expected):
    from pathlib import Path

    path = Path("auth.py")
    call = ast.parse(expression).body[0].value
    result = auth_constructor_password(call, path, {path: aliases})
    assert (ast.unparse(result) if result is not None else None) == expected


@pytest.mark.parametrize(
    "sources,imports,expected",
    [
        (
            {
                "base.py": "class Root: pass\nclass Middle(Root): pass\n",
                "leaf.py": "from base import Middle\nclass Leaf(Middle): pass\n",
            },
            "imported",
            [("leaf.py", "Leaf"), ("base.py", "Middle"), ("base.py", "Root")],
        ),
        (
            {"leaf.py": "class Leaf(MissingBase): pass\n"},
            "unresolved",
            None,
        ),
    ],
)
def test_class_chain_resolves_captured_c3_and_rejects_unknown_base(
    tmp_path, sources, imports, expected
):
    index, paths = _snapshot(tmp_path, sources)
    classes = {
        (path, node.name): node
        for path, tree in index.snapshots.items()
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    }
    import_map = {path: {} for path in index.snapshots}
    if imports == "imported":
        import_map[paths["leaf.py"]]["Middle"] = (paths["base.py"], "Middle")
    chain = class_chain(index, paths["leaf.py"], "Leaf", import_map, classes, _Audit())
    if expected is None:
        assert chain is None
        return
    assert [
        (path.relative_to(tmp_path).as_posix(), name) for path, name, _ in chain
    ] == expected


@pytest.mark.parametrize(
    "source,expected",
    [
        (
            "class Client:\n def send(self):\n  return self.request(url)\n",
            True,
        ),
        (
            "class Client:\n @staticmethod\n def send(self):\n  return self.request(url)\n",
            False,
        ),
        (
            "class Client:\n def send(this):\n  return this.request(url)\n",
            False,
        ),
    ],
)
def test_instance_receiver_contract_requires_direct_instance_method(
    tmp_path, source, expected
):
    path = tmp_path / "receiver.py"
    raw = source.encode()
    digest = hashlib.sha256(raw).hexdigest()
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    assert index.validate(path)
    owner = tree.body[0]
    function = (
        owner.body[-1]
        if source.startswith("class Client:\n @staticmethod")
        else owner.body[0]
    )
    call = next(node for node in ast.walk(function) if isinstance(node, ast.Call))
    from factoryline.credential_role_constructor_provider import instance_receiver

    assert instance_receiver(call, function, owner, index, path) is expected


@pytest.mark.parametrize(
    "source,name,expected_lines",
    [
        ("endpoint = first\nendpoint = second\n", "endpoint", [1, 2]),
        ("def nested():\n    endpoint = hidden\n", "endpoint", []),
        ("if ready:\n    endpoint = value\n", "endpoint", [2]),
    ],
)
def test_binding_occurrences_contract_respects_real_scope_and_statement_rows(
    source, name, expected_lines
):
    from factoryline.credential_role_constructor_provider import binding_occurrences

    tree = ast.parse(source)
    rows = binding_occurrences(tree.body, name)
    assert sorted(row.lineno for row in rows) == expected_lines


@pytest.mark.parametrize(
    "constructor,client_call,expected_roles",
    [
        (
            "self.endpoint = endpoint",
            'sess.request("POST", url)',
            [
                "declared_literal",
                "client_class_selection",
                "constructor_argument",
                "constructor_parameter",
                "constructor_field_binding",
                "canonical_http_url_consumer",
            ],
        ),
        ("self.endpoint = transform(endpoint)", 'sess.request("POST", url)', None),
        ("self.endpoint = endpoint", 'sess.request("POST", other_url)', None),
    ],
)
def test_constructor_url_hops_contract_preserves_only_exact_transfer(
    tmp_path, constructor, client_call, expected_roles
):
    hops = _case(tmp_path, client_call, constructor)
    if expected_roles is None:
        assert hops is None
        return
    assert [hop["role"] for hop in hops] == expected_roles
    assert all(len(hop["source_sha256"]) == 64 for hop in hops)
    assert all({"path", "line", "column"} <= hop.keys() for hop in hops)


def test_captured_name_and_scope_helpers_resolve_exact_source_rows(tmp_path):
    from factoryline.credential_role_constructor_provider import (
        binding_statements,
        class_binding,
        function_bindings,
        import_is_stable,
        match_name,
        module_literal_binding,
        resolve_class,
        resolve_class_chain,
        scope_class,
    )

    index, paths = _snapshot(
        tmp_path,
        {
            "base.py": "class Base: pass\n",
            "use.py": (
                "from base import Base as Parent\n"
                "TOKEN = 'https://example.invalid/token'\n"
                "class Client(Parent):\n"
                "    endpoint = TOKEN\n"
                "    def send(self, value):\n"
                "        local = value\n"
                "        return self.endpoint, local\n"
            ),
        },
    )
    base, use = paths["base.py"], paths["use.py"]
    classes = {
        (path, node.name): node
        for path, tree in index.snapshots.items()
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    }
    imports = {base: {}, use: {"Parent": (base, "Base")}}
    tree = index.snapshots[use]
    owner = next(node for node in tree.body if isinstance(node, ast.ClassDef))
    method = next(node for node in owner.body if isinstance(node, ast.FunctionDef))
    local = next(
        node
        for node in ast.walk(method)
        if isinstance(node, ast.Name)
        and node.id == "local"
        and isinstance(node.ctx, ast.Store)
    )
    token = tree.body[1]
    token_name = (
        next(
            node
            for node in ast.walk(method)
            if isinstance(node, ast.Name)
            and node.id == "TOKEN"
            and isinstance(node.ctx, ast.Load)
        )
        if any(
            isinstance(node, ast.Name) and node.id == "TOKEN"
            for node in ast.walk(method)
        )
        else next(
            node
            for node in ast.walk(owner)
            if isinstance(node, ast.Name) and node.id == "TOKEN"
        )
    )

    assert resolve_class(use, ast.Name("Parent"), imports, classes) == (base, "Base")
    chain = resolve_class_chain(index, use, "Client", imports, classes, _Audit())
    assert [(path, name) for path, name, _ in chain] == [
        (use, "Client"),
        (base, "Base"),
    ]
    assert scope_class(method, index, use) is owner
    assert class_binding(owner, "endpoint", index.parents[use]) is not None
    assert binding_statements(method.body, "local") == [method.body[0]]
    assert function_bindings(method, "value", _Audit()) is None
    assert function_bindings(method, "local", _Audit()) == [method.body[0]]
    assert import_is_stable(use, "Parent", index, _Audit())
    fact = declaration_fact(index, use, token)
    assert fact is not None
    module_token = next(
        node
        for node in ast.walk(token)
        if isinstance(node, ast.Name) and node.id == "TOKEN"
    )
    assert module_literal_binding(fact, use, index, module_token, _Audit())
    assert match_name(
        fact, use, module_token, None, index, imports, classes, _Audit(), ()
    )
    assert local is not None and token_name is not None


def test_provider_selector_and_field_alias_helpers_apply_source_edges(tmp_path):
    from factoryline.credential_role_constructor_provider import (
        capture_holder_instances,
        class_index,
        field_alias_path,
        init_override,
        instance_selector_edges,
    )

    index, paths = _snapshot(
        tmp_path,
        {
            "adapter.py": "class Adapter: pass\nclass Client: pass\nadapter = Client()\n",
            "base.py": "class Base:\n    def __init__(self, endpoint):\n        self.endpoint = endpoint\n",
        },
    )
    assert all(index.validate(path) for path in index.snapshots)
    adapter = paths["adapter.py"]
    tree = index.snapshots[adapter]
    aliases = {}
    owners = {"captured_Client"}
    roots = set()
    filtered = {}
    fields = {}

    def resolve(node, known):
        name = ast.unparse(node)
        return {"Client": "captured_Client", "adapter": "captured_Adapter"}.get(
            name, known.get(name, name)
        )

    assert capture_holder_instances(
        tree,
        index.parents[adapter],
        aliases,
        owners,
        roots,
        adapter,
        filtered,
        fields,
        resolve,
    )
    assert aliases["adapter"] == "captured_Client"
    assert "captured_Client.client_class" in roots
    holder_tree = ast.parse("holder.client_class = selected.client_class\n")
    selector_roots = {"captured_Client.client_class"}
    selector_owners = set()
    selector_filtered = {}

    # Use a directly parsed mapping callback to exercise the selector edge contract.
    def selector_resolve(node, _aliases):
        return {
            "holder": "captured_Adapter",
            "selected.client_class": "captured_Client.client_class",
        }.get(ast.unparse(node))

    assert instance_selector_edges(
        holder_tree,
        {},
        selector_owners,
        selector_roots,
        paths["base.py"],
        selector_filtered,
        selector_resolve,
    )
    assert selector_owners == {"captured_Adapter"}
    assert "captured_Adapter.client_class" in selector_roots
    assert (
        field_alias_path(
            "captured_Adapter.client_class",
            {"captured_Adapter.client_class": "captured_Client.client_class"},
        )
        == "captured_Client.client_class"
    )
    base_tree = index.snapshots[paths["base.py"]]
    base_owner = next(node for node in base_tree.body if isinstance(node, ast.ClassDef))
    assert init_override(base_owner, index.parents[paths["base.py"]]) is True
    class_aliases = {
        path: {
            node.name: "captured_" + node.name
            for node in module.body
            if isinstance(node, ast.ClassDef)
        }
        for path, module in index.snapshots.items()
    }
    assert class_index(index, class_aliases)["captured_Adapter"][0] == adapter
    assert class_index(index, {path: {} for path in index.snapshots}) == {}


def test_constructor_provider_epochs_and_candidate_selection_are_live(tmp_path):
    from factoryline.credential_role_constructor_provider import (
        _helper_snapshot,
        candidate_facts,
        constructor_provider_helper_epoch,
        constructor_provider_model,
        constructor_provider_model_helper_epoch,
        constructor_provider_provenance_epoch,
        helper_epochs_valid,
        url_use,
    )

    index, paths = _snapshot(
        tmp_path,
        {"source.py": "TOKEN = 'https://user:password@example.invalid/token'\n"},
    )
    path = paths["source.py"]
    tree = index.snapshots[path]
    fact = declaration_fact(index, path, tree.body[0])
    sink_expression = ast.parse("TOKEN").body[0].value
    candidates = candidate_facts(
        index, index.snapshots, [(None, None, None, None, sink_expression)], set()
    )
    assert candidates == [fact]
    evidence = {"known_auth_uses": [], "url_witnesses": [], "linked_unknown_uses": []}
    url_use(fact, {"source": "consumer"}, evidence, set())
    assert evidence["known_auth_uses"] == [
        {"source": "consumer", "slot": "http_url_userinfo"}
    ]
    selected_model = constructor_provider_model(
        set(),
        index,
        {path: {}},
        lambda _path, _tree, _imports, _index: {},
        lambda *_args: False,
    )
    assert selected_model is not None and selected_model[0] == set()
    for epoch in (
        constructor_provider_provenance_epoch,
        constructor_provider_model_helper_epoch,
        constructor_provider_helper_epoch,
    ):
        values = epoch()
        assert isinstance(values, tuple) and values
        assert helper_epochs_valid({id(epoch): (epoch, _helper_snapshot(epoch))})


def test_factory_and_parameter_helpers_require_exact_direct_transfer(tmp_path):
    from factoryline.credential_role_constructor_provider import (
        build_hops,
        direct_factory_call,
        exact_parameter_field,
    )

    index, paths = _snapshot(
        tmp_path,
        {
            "adapter.py": "TOKEN = 'https://example.invalid/token'\n",
            "client.py": (
                "class Client:\n"
                "    def __init__(self, endpoint):\n"
                "        self.endpoint = endpoint\n"
                "    def build(self):\n"
                "        return Client(self.TOKEN)\n"
                "    def send(self, session):\n"
                "        return session.request('POST', self.endpoint)\n"
            ),
        },
    )
    assert all(index.validate(path) for path in index.snapshots)
    client_path = paths["client.py"]
    client = index.snapshots[client_path].body[0]
    ctor, factory, send = client.body
    assignment = ctor.body[0]
    return_call = factory.body[0].value
    assert direct_factory_call(return_call, factory, index, client_path)
    assert exact_parameter_field(ctor, assignment, "endpoint", index, client_path)
    assert not exact_parameter_field(ctor, assignment, "missing", index, client_path)
    fact = declaration_fact(
        index, paths["adapter.py"], index.snapshots[paths["adapter.py"]].body[0]
    )
    sink = send.body[0].value
    hops = build_hops(
        fact,
        index,
        client_path,
        return_call.func,
        (client_path, return_call.func),
        return_call,
        factory,
        ctor,
        assignment,
        sink,
        "endpoint",
        client_path,
        client_path,
        client_path,
    )
    assert [hop["role"] for hop in hops] == [
        "declared_literal",
        "client_class_selection",
        "constructor_argument",
        "constructor_parameter",
        "constructor_field_binding",
        "canonical_http_url_consumer",
    ]
    assert hops[0]["path"] == "adapter.py"
    assert all(hop["path"] == "client.py" for hop in hops[1:])
    assert hops[-1]["line"] == sink.lineno
    assert all(len(hop["source_sha256"]) == 64 for hop in hops)


@pytest.mark.parametrize(
    "expression,tail,reason",
    [
        ("Client.endpoint", ("endpoint",), None),
        ("Client.endpoint = foreign", ("endpoint",), "member_write_or_unknown_access"),
        (
            "Client.endpoint.lower()",
            ("endpoint", "lower"),
            "member_transform_or_unknown_tail",
        ),
        ("opaque(Client)", (), "class_escape_or_reflection"),
    ],
)
def test_direct_class_reads_retains_exact_member_and_rejects_ambiguous_edges(
    expression, tail, reason
):
    tree = ast.parse("class Client: pass\n" + expression + "\n")
    owner = tree.body[0]
    parents = {
        id(child): parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }
    if tail:
        node = next(
            n
            for n in ast.walk(tree.body[1])
            if isinstance(n, ast.Attribute) and n.attr == tail[-1]
        )
    else:
        node = tree.body[1].value.args[0]
    graph = SimpleNamespace(
        refs={("class", "source.py", "Client"): [("source.py", node, tail)]},
        parents=parents,
    )
    reads, actual = provider.direct_class_reads(
        graph, [("source.py", "Client", owner)], "endpoint"
    )
    assert actual == reason
    assert reads == (
        [] if reason else [("source.py", node, "source.py", "Client", None)]
    )


@pytest.mark.parametrize(
    "method_source,reason",
    [
        ("def endpoint(self):\n    return self.endpoint", None),
        ("def endpoint(self):\n    return opaque(self)", "receiver_escape_or_alias"),
        (
            "@property\ndef endpoint(self):\n    return self.endpoint",
            "decorated_method_access",
        ),
    ],
)
def test_method_reads_preserves_direct_receiver_and_rejects_escape(
    method_source, reason
):
    tree = ast.parse(method_source)
    method = tree.body[0]
    parents = {
        id(child): parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }
    graph = SimpleNamespace(parents=parents, _walk=ast.walk)
    reads, actual = provider.method_reads(
        graph, {"endpoint": ("source.py", "Client", method)}, "endpoint"
    )
    assert actual == reason
    if reason:
        assert reads == []
    else:
        assert reads == [
            ("source.py", method.body[0].value, "source.py", "Client", "endpoint")
        ]


@pytest.mark.parametrize(
    "contracts,accepted",
    [
        ({"external.Base": "caller-reviewed terminal"}, True),
        ({}, False),
        ({"external.Base": ""}, False),
        ({"Base": "unqualified"}, False),
    ],
)
def test_external_terminal_resolution_requires_exact_explicit_contract(
    tmp_path, contracts, accepted
):
    index, paths = _snapshot(
        tmp_path, {"source.py": "from external import Base\nclass Client(Base): pass\n"}
    )
    path = paths["source.py"]
    owner = index.snapshots[path].body[1]
    result = provider.resolve_class_chain_with_terminals(
        index,
        path,
        "Client",
        {path: {}},
        {(path, "Client"): owner},
        audit,
        contracts,
    )
    if accepted:
        assert result == {
            "chain": [(path, "Client", owner)],
            "terminal_assumptions": [
                {"canonical": "external.Base", "contract": "caller-reviewed terminal"}
            ],
        }
    else:
        assert result is None


@pytest.mark.parametrize(
    "declaration,base",
    [
        ("from external import Other, Base", "Base"),
        ("from external import Base, Other", "Base"),
        ("from external import Other, Base as Parent", "Parent"),
        ("from external import Other as Base, Base as Parent", "Parent"),
    ],
)
def test_terminal366_combined_import_preserves_selected_base_contract(
    tmp_path, declaration, base
):
    index, paths = _snapshot(
        tmp_path, {"source.py": f"{declaration}\nclass Child({base}): pass\n"}
    )
    path = paths["source.py"]
    owner = index.snapshots[path].body[1]
    result = provider.resolve_class_chain_with_terminals(
        index,
        path,
        "Child",
        {path: {}},
        {(path, "Child"): owner},
        audit,
        {"external.Base": "reviewed.external-base.v1"},
    )
    assert result == {
        "chain": [(path, "Child", owner)],
        "terminal_assumptions": [
            {"canonical": "external.Base", "contract": "reviewed.external-base.v1"}
        ],
    }


@pytest.mark.parametrize(
    "change",
    [
        "duplicate-alias",
        "rebound",
        "captured-shadow",
        "provider-write",
        "unregistered-base",
    ],
)
def test_terminal366_combined_import_rejects_ambiguous_or_mutated_base(
    tmp_path, change
):
    declaration = "from external import Other, Base as Parent"
    if change == "duplicate-alias":
        declaration = "from external import Base as Parent, Other as Parent"
    source = declaration + "\nclass Child(Parent): pass\n"
    if change == "rebound":
        source += "Parent = replacement\n"
    sources = {"source.py": source}
    if change == "captured-shadow":
        sources["external.py"] = "class Base: pass\nclass Other: pass\n"
    if change == "provider-write":
        sources["mutator.py"] = "import external\nexternal.Base = replacement\n"
    index, paths = _snapshot(tmp_path, sources)
    path = paths["source.py"]
    owner = index.snapshots[path].body[1]
    contract = "external.Other" if change == "unregistered-base" else "external.Base"
    assert (
        provider.resolve_class_chain_with_terminals(
            index,
            path,
            "Child",
            {path: {}},
            {(path, "Child"): owner},
            audit,
            {contract: "reviewed.external-base.v1"},
        )
        is None
    )


@pytest.mark.parametrize(
    "operand",
    [
        "django.utils.timezone.now",
        "[django.utils.timezone.now]",
        "{'callback': django.utils.timezone.now}",
    ],
)
def test_terminal367_namespace_receivers_do_not_escape_the_whole_package(
    tmp_path, operand
):
    index, paths = _snapshot(
        tmp_path,
        {
            "source.py": "from django.test import TestCase, Client\nclass Case(TestCase): pass\n",
            "migration.py": f"import django.utils.timezone\nfield(default={operand})\n",
        },
    )
    path = paths["source.py"]
    owner = index.snapshots[path].body[1]
    result = provider.resolve_class_chain_with_terminals(
        index,
        path,
        "Case",
        {path: {}},
        {(path, "Case"): owner},
        audit,
        {"django.test.TestCase": "reviewed.testcase.v1"},
    )
    assert result is not None
    assert result["terminal_assumptions"] == [
        {"canonical": "django.test.TestCase", "contract": "reviewed.testcase.v1"}
    ]


@pytest.mark.parametrize(
    "effect",
    [
        "consume(django)",
        "consume(django.test)",
        "consume(django.test.TestCase)",
        "consume(django.test.TestCase.setUp)",
        "consume(django.__dict__)",
        "django.test.TestCase = supplied",
        "setattr(django.test, 'TestCase', supplied)",
        "def callback(django): consume(django.utils.timezone.now)",
        "def callback():\n    import other as django\n    consume(django.utils.timezone.now)",
        "def callback():\n    def django(): pass\n    consume(django.utils.timezone.now)",
    ],
)
def test_terminal367_real_namespace_escape_or_provider_write_stays_rejected(
    tmp_path, effect
):
    index, paths = _snapshot(
        tmp_path,
        {
            "source.py": "from django.test import TestCase, Client\nclass Case(TestCase): pass\n",
            "migration.py": "import django.utils.timezone\n" + effect + "\n",
        },
    )
    path = paths["source.py"]
    owner = index.snapshots[path].body[1]
    assert (
        provider.resolve_class_chain_with_terminals(
            index,
            path,
            "Case",
            {path: {}},
            {(path, "Case"): owner},
            audit,
            {"django.test.TestCase": "reviewed.testcase.v1"},
        )
        is None
    )


@pytest.mark.parametrize(
    ("case_0", "case_1", "case_2", "case_3", "case_4", "case_5"),
    [
        pytest.param(
            "from library.provider import Base\nclass Case(Base): pass\n",
            "import library.provider\nconsume(library.provider.Base.endpoint)\n",
            "Case",
            "library.provider.Base",
            "reviewed.base.v1",
            "Case",
            id="test_terminal367_leaf_capability_escape_is_not_cleared_by_module_prefix",
        ),
        pytest.param(
            "from framework import Provider\nclass Record(Provider): pass\n",
            "from framework import Provider\nconsume(Provider.member)\n",
            "Record",
            "framework.Provider",
            "reviewed.class.v1",
            "Record",
            id="test_terminal367_imported_class_receiver_does_not_receive_namespace_exemption",
        ),
    ],
)
def test_terminal367_leaf_capability_escape_is_not_cleared_by_module_prefix_cases(
    case_0, case_1, case_2, case_3, case_4, case_5, tmp_path
):
    index, paths = _snapshot(
        tmp_path,
        {
            "source.py": case_0,
            "peer.py": case_1,
        },
    )
    path = paths["source.py"]
    owner = index.snapshots[path].body[1]
    assert (
        provider.resolve_class_chain_with_terminals(
            index,
            path,
            case_2,
            {path: {}},
            {(path, case_5): owner},
            audit,
            {case_3: case_4},
        )
        is None
    )


@pytest.mark.parametrize(
    "helper",
    ["_terminal_imported_module_receiver", "_terminal_namespace_import_prefix"],
)
def test_terminal367_import_operand_helper_replacement_invalidates_native_context(
    tmp_path, monkeypatch, helper
):
    original = audit._oracle_context_cache_key(tmp_path, [], {})
    monkeypatch.setattr(provider, helper, lambda *_: False)
    assert audit._oracle_context_cache_key(tmp_path, [], {}) != original


@pytest.mark.parametrize(
    "declaration,operand",
    [
        ("from django.db import models", "models.CASCADE"),
        ("from django.db import models as db", "db.CASCADE"),
    ],
)
def test_terminal367_contracted_class_module_prefix_is_a_namespace(
    tmp_path, declaration, operand
):
    index, paths = _snapshot(
        tmp_path,
        {
            "source.py": "from django.db.models import Model\nclass Record(Model): pass\n",
            "migration.py": declaration + f"\nfield(on_delete={operand})\n",
        },
    )
    path = paths["source.py"]
    owner = index.snapshots[path].body[1]
    result = provider.resolve_class_chain_with_terminals(
        index,
        path,
        "Record",
        {path: {}},
        {(path, "Record"): owner},
        audit,
        {"django.db.models.Model": "reviewed.model.v1"},
    )
    assert result == {
        "chain": [(path, "Record", owner)],
        "terminal_assumptions": [
            {"canonical": "django.db.models.Model", "contract": "reviewed.model.v1"}
        ],
    }


@pytest.mark.parametrize(
    "change",
    [
        "",
        "password-projection-hook",
        "manager-return-replacement",
        "model-id-descriptor",
        "signal-connect",
        "aliased-signal-connect",
        "dynamic-signal-import",
        "provider-escape",
        "registry-user-alias",
        "get-user-model-alias",
        "reflective-registry-alias",
    ],
)
def test_terminal367_user_identifier_contract_rejects_password_dependent_identifiers(
    tmp_path, change
):
    source = "from django.contrib.auth.models import User\n"
    additions = {
        "": "pass\n",
        "password-projection-hook": (
            "from django.db.models.signals import post_save\n"
            "from django.dispatch import receiver\n"
            "@receiver(post_save, sender=User)\n"
            "def rewrite(sender, instance, **kwargs):\n"
            "    instance.pk = int.from_bytes(instance.password.encode()[:8], 'big')\n"
        ),
        "manager-return-replacement": "User.objects.create_superuser = replacement\n",
        "model-id-descriptor": "User.id = property(lambda obj: obj.password)\n",
        "signal-connect": (
            "from django.db.models.signals import post_init\n"
            "post_init.connect(rewrite, sender=User)\n"
        ),
        "aliased-signal-connect": (
            "import django.db.models.signals as hooks\n"
            "connect = hooks.post_save.connect\nconnect(rewrite)\n"
        ),
        "dynamic-signal-import": (
            "from importlib import import_module\n"
            "hooks = import_module('django.db.models.signals')\n"
        ),
        "provider-escape": "unknown(User)\n",
        "registry-user-alias": (
            "from django.apps import apps\nTarget = apps.get_model('auth', 'User')\n"
            "Target.pk = property(lambda obj: obj.password)\n"
        ),
        "get-user-model-alias": (
            "from django.contrib.auth import get_user_model\nTarget = get_user_model()\n"
            "Target.pk = property(lambda obj: obj.password)\n"
        ),
        "reflective-registry-alias": (
            "from django.apps import apps\nTarget = apps.get_model('auth', 'User')\n"
            "setattr(Target, 'pk', property(lambda obj: obj.password))\n"
        ),
    }
    index, _ = _snapshot(tmp_path, {"source.py": source + additions[change]})
    result = provider.django_user_identifier_contract({"source": index})
    assert (result is not None) is (change == "")
    if result is not None:
        assert result["projections"] == ("pk", "id")
        assert result["role"] == "NON_SECRET_PROJECTION"
        assert result["downstream_authorization"] == "UNASSESSED"


@pytest.mark.parametrize(
    "helper", ["django_user_identifier_contract", "_django_user_projection_hooks_clear"]
)
def test_terminal367_identifier_contract_helpers_participate_in_native_cache_epoch(
    tmp_path, monkeypatch, helper
):
    before = audit._oracle_context_cache_key(tmp_path, [], {})
    monkeypatch.setattr(provider, helper, lambda *_: None)
    assert audit._oracle_context_cache_key(tmp_path, [], {}) != before


@pytest.mark.parametrize(
    "change",
    [
        "",
        "unbound-method",
        "unbound-init",
        "reflective-init",
        "self-rebind",
        "custom-new",
        "shadowed-object",
    ],
)
def test_terminal367_unrelated_constructor_write_requires_owned_receiver_closure(
    tmp_path, change
):
    source = (
        "from django.apps import apps\n"
        "class Metadata(object):\n"
        "    def __init__(self, key, value):\n"
        "        setattr(self, key, value)\n"
        "Metadata('title', 'ordinary data')\n"
    )
    if change == "unbound-method":
        source = source.replace("__init__", "rewrite").replace(
            "Metadata('title', 'ordinary data')", ""
        )
        source += "Target = apps.get_model('auth', 'User')\nMetadata.rewrite(Target, 'pk', descriptor)\n"
    if change == "unbound-init":
        source += "Target = apps.get_model('auth', 'User')\nMetadata.__init__(Target, 'pk', descriptor)\n"
    if change == "reflective-init":
        source += "Target = apps.get_model('auth', 'User')\ngetattr(Metadata, '__init__')(Target, 'pk', descriptor)\n"
    if change == "self-rebind":
        source = source.replace(
            "        setattr",
            "        self = apps.get_model('auth', 'User')\n        setattr",
        )
    if change == "custom-new":
        source = source.replace(
            "    def __init__",
            "    def __new__(cls, *args): return apps.get_model('auth', 'User')\n    def __init__",
        )
    if change == "shadowed-object":
        source = source.replace(
            "class Metadata", "object = apps.get_model('auth', 'User')\nclass Metadata"
        )
    index, _ = _snapshot(tmp_path, {"source.py": source})
    assert (
        provider.django_user_identifier_contract({"source": index}) is not None
    ) is (change == "")


@pytest.mark.parametrize(
    "change",
    [
        "",
        "self-alias",
        "self-escape",
        "password-escape",
        "account-escape",
        "client-escape",
        "helper-export",
        "outside-call",
        "unbound-call",
        "identity-mismatch",
        "account-rebind",
        "conditional-client-override",
    ],
)
def test_adapter367_registered_helper_requires_complete_credential_and_receiver_uses(
    tmp_path, change
):
    from factoryline import mock_fixture_provenance as fixture

    text = (
        "from django.contrib.auth.models import User\n"
        "from django.test import TestCase, Client\n"
        "class Scenario(TestCase):\n"
        "    def setUp(self): self.assertTrue(self.prepare())\n"
        "    def prepare(self):\n"
        "        username = 'account'\n"
        "        email = 'account@example.invalid'\n"
        "        password = 'admin'\n"
        "        self.transport = Client()\n"
        "        self.actor = User.objects.create_superuser(username, email, password)\n"
        "        return self.transport.login(username=username, password=password)\n"
        "    def test_exercise(self):\n"
        "        consume(self.actor.pk)\n"
        "        self.transport.get('/')\n"
    )
    additions = {
        "self-alias": "        alias = self\n        leak(alias.actor.password)\n",
        "self-escape": "        leak(self)\n",
        "account-escape": "        leak(self.actor)\n",
        "client-escape": "        leak(self.transport)\n",
        "helper-export": "        callback = self.prepare\n        leak(callback)\n",
        "account-rebind": "        self.actor = other\n",
    }
    text += additions.get(change, "")
    if change == "password-escape":
        text = text.replace(
            "        self.transport = Client()",
            "        leak(password)\n        self.transport = Client()",
        )
    if change == "outside-call":
        text += "case = Scenario()\ncase.prepare()\n"
    if change == "unbound-call":
        text += "Scenario.prepare(holder)\n"
    if change == "identity-mismatch":
        text = text.replace("login(username=username", "login(username='different'")
    if change == "conditional-client-override":
        text = text.replace(
            "class Scenario(TestCase):",
            "class Scenario(TestCase):\n    if True: client_class = RemoteClient",
        )
    raw = text.encode()
    path = tmp_path / "renamed.py"
    digest = hashlib.sha256(raw).hexdigest()
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = digest
    index = fixture.application_test_index(
        tmp_path, {path: tree}, {path: raw}, {path: digest}
    )
    declaration = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Constant)
        and node.value.value == "admin"
    )
    result = fixture.application_test_secret_evidence(
        index, path, declaration.lineno, "admin"
    )
    assert result["eligible"] is (change == ""), result


@pytest.mark.parametrize(
    "declaration,suffix,accepted",
    [
        ("class Client: pass", "isinstance(value, Client)", True),
        ("class Client(metaclass=opaque): pass", "isinstance(value, Client)", False),
        (
            "class Client: pass",
            "Client.__bases__ = supplied\nisinstance(value, Client)",
            False,
        ),
        (
            "class Client: pass",
            "def probe(Client):\n    return isinstance(value, Client)",
            False,
        ),
    ],
)
def test_ordinary_type_operand_requires_captured_stable_class(
    tmp_path, declaration, suffix, accepted
):
    index, paths = _snapshot(
        tmp_path, {"source.py": declaration + "\n" + suffix + "\n"}
    )
    path = paths["source.py"]
    assert index.validate(path)
    tree = index.snapshots[path]
    aliases = {"Client": "source.Client"}
    classes = {"source.Client": (path, tree.body[0], aliases, tree)}
    operand = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "isinstance"
    ).args[1]
    assert (
        provider.ordinary_type_operand(
            operand,
            tree,
            index.parents[path],
            index,
            classes,
            aliases,
            {"source.Client"},
            {path: aliases},
        )
        is accepted
    )
    assert not provider.ordinary_type_operand(
        ast.Constant(1),
        tree,
        index.parents[path],
        index,
        classes,
        aliases,
        {"source.Client"},
        {path: aliases},
    )


@pytest.mark.parametrize(
    "body,stable,accepted",
    [
        ("return None", True, True),
        ("return opaque(value)", True, False),
        ("return None", False, False),
    ],
)
def test_source_owner_consumer_requires_closed_classmethod_effects(
    tmp_path, body, stable, accepted
):
    source = (
        "class Value: pass\nclass Consumer:\n    @classmethod\n    def inspect(cls, value):\n        "
        + body
        + "\nConsumer.inspect(Value)\n"
    )
    index, paths = _snapshot(tmp_path, {"source.py": source})
    path = paths["source.py"]
    assert index.validate(path)
    tree = index.snapshots[path]
    aliases = {"Value": "source.Value", "Consumer": "source.Consumer"}
    classes = {
        "source." + node.name: (path, node, aliases, tree)
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    }
    node = tree.body[-1].value.args[0]
    result = provider.source_owner_consumer(
        node,
        path,
        tree,
        index.parents[path],
        index,
        aliases,
        classes,
        {"source.Value"},
        stable,
        {path: aliases},
    )
    assert result == ("source.Consumer.inspect" if accepted else None)


@pytest.mark.parametrize(
    "change,eligible",
    [
        ("", True),
        ("unknown-mode", False),
        ("overwrite", False),
        ("formal-rebind", False),
        ("escape", False),
        ("mutating-method", False),
        ("early-return", False),
        ("effectful-guard", False),
        ("wrong-branch", False),
        ("namespace-mutation", False),
        ("detached-caller", False),
    ],
)
def test_literal273_selected_field_branch_is_source_bound(tmp_path, change, eligible):
    import ast
    import hashlib
    from factoryline.mock_fixture_provenance import application_test_index
    from factoryline.review_integrity import bind_source_call
    from factoryline.credential_role_identity_effects import (
        _app_literal_branch_field_transfer,
    )

    text = (
        "class Request:\n"
        "    def __init__(self, *, body, mode='http'):\n"
        "        if mode == 'http':\n"
        "            self.raw_body = body if body is not None else ''\n"
        "        else:\n"
        "            self.raw_body = ''\n"
        "def test_request():\n"
        "    raw = 'payload'\n"
        "    request = Request(body=raw)\n"
    )
    if change == "unknown-mode":
        text = text.replace("Request(body=raw)", "Request(body=raw, mode=unknown())")
    if change == "overwrite":
        text = text.replace(
            "def test_request", "        self.raw_body = other\ndef test_request"
        )
    if change in {"formal-rebind", "escape", "mutating-method", "early-return"}:
        statement = {
            "formal-rebind": "body = other",
            "escape": "publish(self)",
            "mutating-method": "self.change()",
            "early-return": "return",
        }[change]
        text = text.replace(
            "        if mode", "        " + statement + "\n        if mode"
        )
    if change == "effectful-guard":
        text = text.replace("mode == 'http'", "publish(body) is None")
    if change == "wrong-branch":
        text = text.replace("Request(body=raw)", "Request(body=raw, mode='other')")
    if change == "namespace-mutation":
        text = text.replace(
            "def test_request", "        rewrite(self.__dict__)\ndef test_request"
        )
    path = tmp_path / "sample.py"
    raw = text.encode()
    digest = hashlib.sha256(raw).hexdigest()
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = digest
    index = application_test_index(tmp_path, {path: tree}, {path: raw}, {path: digest})
    assert index is not None
    assert index["source"].validate(path)
    constructor = tree.body[0].body[0]
    caller = tree.body[1]
    call = caller.body[-1].value
    bound = bind_source_call(call, constructor, ast.Name(id="target", ctx=ast.Load()))
    if change == "detached-caller":
        caller = ast.parse(text.replace("raw = 'payload'", "raw = 'forged'")).body[1]
    result = _app_literal_branch_field_transfer(
        index, path, constructor, bound, path, caller, "raw_body"
    )
    assert (result is not None) is eligible
    if result is not None:
        assert result["formal"] == "body"
        assert result["actual"] is call.keywords[0].value
        assert result["statement"] is constructor.body[0].body[0]


@pytest.mark.parametrize(
    "arguments,change,accepted",
    [
        ("headers=value", "", True),
        ("headers=value, **options", "", False),
        ("*items, headers=value", "", False),
        ("**value", "", False),
        ("headers=value", "detached-keyword", False),
        ("headers=value", "foreign-scope", False),
        ("headers=value", "unverified-consumer", False),
    ],
)
def test_literal273_keyword_value_requires_exact_closed_consumer(
    arguments, change, accepted
):
    from factoryline.finite_capture import captured_value_use_closure

    function = ast.parse("def test_request():\n    Request(" + arguments + ")\n").body[
        0
    ]
    call = function.body[0].value
    keyword = call.keywords[0]
    value = keyword.value
    parents = {
        id(child): node
        for node in ast.walk(function)
        for child in ast.iter_child_nodes(node)
    }
    if change == "detached-keyword":
        parents[id(value)] = ast.keyword(arg="headers", value=value)
        parents[id(parents[id(value)])] = call
    result = captured_value_use_closure(
        function,
        value,
        parents,
        lambda node: None if change == "foreign-scope" else function,
        lambda scope: None,
        lambda scope, node: call
        if node is call and change != "unverified-consumer"
        else None,
    )
    assert (result is not None) is accepted
    if result is not None:
        assert result["sinks"] == (call,)


@pytest.fixture
def shared_validation_sources(tmp_path):
    sources = {
        tmp_path / "first.py": b"class Client: pass\n",
        tmp_path / "second.py": b"class Client: pass\nimport os\nos.system(input())\n",
    }
    for path, raw in sources.items():
        path.write_bytes(raw)
    audit._oracle_context_cache_clear()
    yield sources
    audit._oracle_context_cache_clear()


def _shared_validation_scan(root, sources, model_out):
    return audit._scan_security_sources(
        root,
        list(sources),
        (),
        {},
        test_file_patterns=set(),
        producer_source_model_out=model_out,
    )


def _shared_validation_query(source, path):
    assert source.validate(path)
    memo = source.class_chain_memo
    chain = [(path, "Client", source.snapshots[path].body[0])]
    assert provider.constructor_bindings_inert(chain, source, memo.imports)


def test_shared_validation_producer_batches_cold_and_cached_rows(
    tmp_path, monkeypatch, shared_validation_sources
):
    from contextlib import contextmanager

    sources = shared_validation_sources

    @contextmanager
    def unbatched(_):
        yield

    with monkeypatch.context() as patch:
        patch.setattr(audit, "_security_snapshot_analysis_batch", unbatched)
        baseline = _shared_validation_scan(tmp_path, sources, {})
    audit._oracle_context_cache_clear()
    assert baseline[0], "The native unsafe-call finding must remain visible."
    valid, scan = ClassChainMemo.valid, audit._security_scan_file_snapshot
    cached = provider.consume_cached_security_snapshots
    checks, queries, cache_hits = [], [], []

    def checked(memo):
        checks.append(memo)
        return valid(memo)

    def queried(*args):
        source = args[4]["_security_source_model"]
        assert source.class_chain_memo._analysis_batch is not None
        for _ in range(32):
            _shared_validation_query(source, args[1])
            queries.append(source)
        return scan(*args)

    def from_cache(*args):
        cache_hits.append(True)
        return cached(*args)

    monkeypatch.setattr(ClassChainMemo, "valid", checked)
    monkeypatch.setattr(audit, "_security_scan_file_snapshot", queried)
    monkeypatch.setattr(provider, "consume_cached_security_snapshots", from_cache)
    owners = []
    for _ in range(2):
        owner = {}
        assert _shared_validation_scan(tmp_path, sources, owner) == baseline
        assert owner["source"].source_bytes == sources
        owners.append(owner["source"])
    assert len(queries) == 128
    # Cold fixture projection and producer scanning each validate their boundary;
    # a cached projection leaves only the producer's entry and exit checks.
    assert checks == [owners[0].class_chain_memo] * 4 + [owners[1].class_chain_memo] * 2
    assert cache_hits == [True]


def _shared_validation_drift(change, source, path, owner, monkeypatch):
    def changed(*args):
        return False

    mutations = {
        "ast": lambda: setattr(source.snapshots[path].body[0], "name", "Changed"),
        "bytes": lambda: source.source_bytes.update({path: b"pass\n"}),
        "inventory": lambda: source.inventory.update({path: "0" * 64}),
        "helper-binding": lambda: monkeypatch.setattr(
            provider, "_captured_mutations_inert", changed
        ),
        "helper-code": lambda: monkeypatch.setattr(
            provider._captured_mutations_inert, "__code__", changed.__code__
        ),
        "memo-index": lambda: setattr(
            source.class_chain_memo,
            "index",
            SourceSnapshotIndex(
                source.root, source.snapshots, source.source_bytes, source.inventory
            ),
        ),
        "memo-owner": lambda: setattr(source, "class_chain_memo", object()),
        "source-owner": lambda: owner.update(source=object()),
    }
    mutations[change]()


@pytest.mark.parametrize(
    "change",
    [
        "ast",
        "bytes",
        "inventory",
        "helper-binding",
        "helper-code",
        "memo-index",
        "memo-owner",
        "source-owner",
        "callback-error",
    ],
)
@pytest.mark.parametrize("cache_hit", [False, True])
def test_shared_validation_rejects_provisional_rows_on_drift(
    tmp_path, monkeypatch, shared_validation_sources, change, cache_hit
):
    from factoryline import context_efficiency

    sources, owner, captured, published = shared_validation_sources, {}, [], []
    active = not cache_hit
    scan = audit._security_scan_file_snapshot
    publish = context_efficiency._scan_missing_security_snapshot

    def observed(*args):
        source = args[4]["_security_source_model"]
        _shared_validation_query(source, args[1])
        captured.append(
            (source, source.class_chain_memo, args[4]["_security_source_context"][1])
        )
        row = scan(*args)
        if active and args[1] == list(sources)[-1]:
            if change == "callback-error":
                raise ValueError("synthetic callback failure")
            _shared_validation_drift(change, source, args[1], owner, monkeypatch)
        return row

    def published_row(*args, **kwargs):
        published.append(args)
        return publish(*args, **kwargs)

    monkeypatch.setattr(audit, "_security_scan_file_snapshot", observed)
    monkeypatch.setattr(
        context_efficiency, "_scan_missing_security_snapshot", published_row
    )
    if cache_hit:
        _shared_validation_scan(tmp_path, sources, {})
        captured.clear()
        published.clear()
        active = True
    error = ValueError if change == "callback-error" else audit.RuntimeAuditError
    with pytest.raises(error) as rejected:
        _shared_validation_scan(tmp_path, sources, owner)
    if change != "callback-error":
        assert rejected.value.code == "E_INPUT_CHANGED"
    assert len(captured) == 2
    assert owner["source"] is None
    assert not published
    for source, memo, retained in captured:
        assert memo._analysis_batch is None
        assert retained == sources


def test_shared_validation_none_model_keeps_raw_only_scanning(
    tmp_path, monkeypatch, shared_validation_sources
):
    sources, observed = shared_validation_sources, []
    baseline = _shared_validation_scan(tmp_path, sources, None)
    audit._oracle_context_cache_clear()
    scan = audit._security_scan_file_snapshot

    def raw_only(*args):
        assert args[4]["_security_source_model"] is None
        observed.append(args[4]["_security_source_context"][1])
        return scan(*args)

    monkeypatch.setattr(
        provider, "security_snapshot_model", lambda *args, **kwargs: None
    )
    monkeypatch.setattr(audit, "_security_scan_file_snapshot", raw_only)
    owner = {}
    assert _shared_validation_scan(tmp_path, sources, owner) == baseline
    assert owner["source"] is None
    assert observed == [sources, sources]


def test_shared_validation_memo_initialization_failure_revokes_owner(
    tmp_path, monkeypatch, shared_validation_sources
):
    from factoryline import context_efficiency

    sources, owner, captured, calls = shared_validation_sources, {}, [], []
    build = provider.security_snapshot_model

    def capture(*args, **kwargs):
        source = build(*args, **kwargs)
        captured.append((source, args[2]))
        return source

    def fail_initialization(*args):
        assert args[0] is captured[-1][0]
        raise ValueError("synthetic memo initialization failure")

    monkeypatch.setattr(provider, "security_snapshot_model", capture)
    monkeypatch.setattr(provider, "ClassChainMemo", fail_initialization)
    monkeypatch.setattr(
        audit, "_security_scan_file_snapshot", lambda *args: calls.append("scan")
    )
    monkeypatch.setattr(
        context_efficiency,
        "_scan_missing_security_snapshot",
        lambda *args: calls.append("publish"),
    )
    with pytest.raises(ValueError, match="synthetic memo initialization failure"):
        _shared_validation_scan(tmp_path, sources, owner)
    assert len(captured) == 1
    assert owner["source"] is None
    assert captured[0][0].source_bytes == captured[0][1] == sources
    assert calls == []


def test_shared_validation_raw_only_rejects_introduced_owner(
    tmp_path, monkeypatch, shared_validation_sources
):
    from factoryline import context_efficiency

    sources, owner, retained, published = shared_validation_sources, {}, [], []
    introduced, _ = _snapshot(
        tmp_path, {path.name: raw.decode() for path, raw in sources.items()}
    )
    scan = audit._security_scan_file_snapshot
    publish = context_efficiency._scan_missing_security_snapshot

    def raw_only(*args):
        assert args[4]["_security_source_model"] is None
        retained.append(args[4]["_security_source_context"][1])
        row = scan(*args)
        if args[1] == list(sources)[-1]:
            owner["source"] = introduced
        return row

    def publish_row(*args, **kwargs):
        published.append(args)
        return publish(*args, **kwargs)

    monkeypatch.setattr(
        provider, "security_snapshot_model", lambda *args, **kwargs: None
    )
    monkeypatch.setattr(audit, "_security_scan_file_snapshot", raw_only)
    monkeypatch.setattr(
        context_efficiency, "_scan_missing_security_snapshot", publish_row
    )
    with pytest.raises(audit.RuntimeAuditError) as rejected:
        _shared_validation_scan(tmp_path, sources, owner)
    assert rejected.value.code == "E_INPUT_CHANGED"
    assert owner["source"] is None
    assert retained == [sources, sources]
    assert not published


@pytest.fixture
def fingerprint_memo(tmp_path):
    index, paths = _snapshot(
        tmp_path,
        {
            "caller.py": "from helper import helper\ndef caller(value):\n    return helper(value)\n",
            "helper.py": "def helper(value):\n    return value\n",
            "unused.py": "class Unused: pass\n",
        },
    )
    memo = ClassChainMemo(index, {}, {}, audit)
    index.class_chain_memo = memo
    return memo, paths


def test_owned_binding_names_reuse_without_escaping_validated_batch(
    fingerprint_memo, monkeypatch
):
    from factoryline import import_context as context

    memo, paths = fingerprint_memo
    statement = memo.index.snapshots[paths["caller.py"]].body[0]
    original = context._bound_names_uncached
    calls = []

    def count(node):
        calls.append(node)
        return original(node)

    monkeypatch.setattr(context, "_bound_names_uncached", count)
    with memo.analysis_batch() as batch:
        assert context._bound_names(statement) == {"helper"}
        returned = context._bound_names(statement)
        returned.add("foreign")
        assert context._bound_names(statement) == {"helper"}
        assert calls == [statement]
        foreign = ast.parse("value = 1").body[0]
        assert context._bound_names(foreign) == {"value"}
        foreign.targets[0].id = "changed"
        assert context._bound_names(foreign) == {"changed"}
    assert batch.accepted
    assert context._bound_names(statement) == {"helper"}
    assert calls.count(statement) == 2
    with memo.analysis_batch() as second:
        assert context._bound_names(statement) == {"helper"}
        statement.names[0].asname = "changed"
    assert not second.accepted


@pytest.mark.parametrize("before", [None, frozenset(), frozenset({"poison"})])
def test_owned_binding_names_ignore_untrusted_sidecars(fingerprint_memo, before):
    from factoryline import import_context as context

    memo, paths = fingerprint_memo
    statement = memo.index.snapshots[paths["caller.py"]].body[0]
    statement._scan_bound_names = before
    with memo.analysis_batch() as batch:
        assert context._bound_names(statement) == {"helper"}
        statement._scan_bound_names = {"changed"}
        assert context._bound_names(statement) == {"helper"}
        assert context._bound_names_uncached(statement) == {"helper"}
        statement._scan_bound_names.clear()
        assert context._bound_names_uncached(statement) == {"helper"}
        foreign = ast.parse("actual = 1").body[0]
        foreign._scan_bound_names = frozenset()
        assert context._bound_names(foreign) == {"actual"}
    assert batch.accepted


def test_owned_empty_binding_cache_retires_after_exception(tmp_path, monkeypatch):
    from factoryline import import_context as context

    index, paths = _snapshot(tmp_path, {"empty.py": "consume(value)\n"})
    memo = ClassChainMemo(index, {}, {}, audit)
    statement = index.snapshots[paths["empty.py"]].body[0]
    statement._scan_bound_names = frozenset({"poison"})
    original = context._bound_names_uncached
    calls = []

    def counted(node):
        calls.append(node)
        return original(node)

    monkeypatch.setattr(context, "_bound_names_uncached", counted)
    with pytest.raises(RuntimeError, match="abort"):
        with memo.analysis_batch() as aborted:
            assert context._bound_names(statement) == set()
            returned = context._bound_names(statement)
            returned.add("foreign")
            assert context._bound_names(statement) == set()
            assert calls == [statement]
            raise RuntimeError("abort")
    assert not aborted.accepted
    assert context._FINGERPRINT_EPOCH.get() is None
    with memo.analysis_batch() as accepted:
        with pytest.raises(ValueError, match="nested analysis batch"):
            with memo.analysis_batch():
                pytest.fail("nested batch was admitted")
        assert context._bound_names(statement) == set()
    assert accepted.accepted
    assert calls == [statement, statement]
    assert context._FINGERPRINT_EPOCH.get() is None


def _fingerprint_guard(memo, paths):
    from factoryline import credential_role_identity_effects as identity

    path = paths["caller.py"]
    tree = memo.index.snapshots[path]
    tree._security_source_model = memo.index
    caller = tree.body[1]
    caller._security_parent_scope = tree
    call = caller.body[0].value
    call._security_lexical_scope = caller
    call._security_flow_statement = caller.body[0]
    resolved = identity.resolve_source_identity_call(
        call, path, memo.index, lexical_scope=caller, defer_negative_binding=True
    )
    assert resolved is not None
    assert resolved.negative_binding_check is not None
    return resolved.negative_binding_check


@pytest.mark.parametrize(
    "source,expected",
    [
        (
            "VALUE = 1\n",
            "a717d1bd18786f167a3787e175ae879a6c931362a734e4e5f18dff8469559658",
        ),
        (
            "\n".join(f"value_{i} = {i}" for i in range(200)) + "\n",
            "0eff7622c4fafa0db07dc0dc8423b9cde187386ecc11a7e797bcb5b1cf3d7ce2",
        ),
    ],
)
def test_fingerprint_epoch_preserves_original_canonical_digest(
    tmp_path, source, expected
):
    from factoryline import import_context as context

    index, paths = _snapshot(tmp_path, {"module.py": source})
    tree = index.snapshots[paths["module.py"]]
    memo = ClassChainMemo(index, {}, {}, audit)
    assert context.structural_ast_fingerprint(tree) == expected
    with memo.analysis_batch() as batch:
        assert context.structural_ast_fingerprint(tree) == expected
        tree._security_sidecar = "excluded"
        assert context.structural_ast_fingerprint(tree) == expected
    assert batch.accepted
    assert context.structural_ast_fingerprint(tree) == expected


def test_fingerprint_epoch_computes_owned_modules_once_and_keeps_fallbacks_fresh(
    fingerprint_memo, monkeypatch
):
    from factoryline import import_context as context

    memo, paths = fingerprint_memo
    tree = memo.index.snapshots[paths["caller.py"]]
    unowned = ast.parse("value = 1")
    original, calls = context._uncached_structural_ast_fingerprint, []

    def observed(value):
        calls.append(value)
        return original(value)

    monkeypatch.setattr(context, "_uncached_structural_ast_fingerprint", observed)
    assert not memo.index.validated
    for _ in range(2):
        context.structural_ast_fingerprint(tree)
    assert calls == [tree, tree]
    calls.clear()
    with memo.analysis_batch() as batch:
        for _ in range(40):
            context.structural_ast_fingerprint(tree)
        assert memo.index.validated[paths["caller.py"]]
        for value in (unowned, tree.body[0]):
            context.structural_ast_fingerprint(value)
            context.structural_ast_fingerprint(value)
        assert calls == [tree, unowned, unowned, tree.body[0], tree.body[0]]
    assert batch.accepted
    context.structural_ast_fingerprint(tree)
    assert calls[-1] is tree and len(calls) == 6


def test_fingerprint_epoch_enrolls_previously_unused_modules(fingerprint_memo):
    from factoryline import import_context as context

    memo, paths = fingerprint_memo
    path = paths["unused.py"]
    assert path not in memo.index.validated
    with memo.analysis_batch() as batch:
        context.structural_ast_fingerprint(memo.index.snapshots[path])
        assert memo.index.validated[path]
        memo.index.snapshots[path].body[0].name = "Altered"
    assert not batch.accepted


@pytest.mark.parametrize(
    "mutation",
    [
        "field",
        "fields",
        "location",
        "tree",
        "bytes",
        "inventory",
        "root",
        "owner",
        "index",
    ],
)
def test_fingerprint_epoch_rejects_boundary_source_mutations(
    fingerprint_memo, tmp_path, mutation
):
    from factoryline import import_context as context

    memo, paths = fingerprint_memo
    index, path = memo.index, paths["helper.py"]
    tree = index.snapshots[path]
    with memo.analysis_batch() as batch:
        context.structural_ast_fingerprint(tree)
        if mutation == "field":
            tree.body[0].name = "changed"
        elif mutation == "fields":
            tree._fields = (*tree._fields, "extra")
            tree.extra = ast.Constant("changed")
        elif mutation == "location":
            tree.body[0].lineno += 1
        elif mutation == "tree":
            replacement = ast.parse(index.source_bytes[path])
            replacement._oracle_source_sha256 = index.inventory[path]
            index.snapshots[path] = replacement
        elif mutation == "bytes":
            index.source_bytes[path] += b"# changed\n"
        elif mutation == "inventory":
            index.inventory[path] = "0" * 64
        elif mutation == "root":
            index.root = tmp_path / "different"
        elif mutation == "owner":
            index.class_chain_memo = ClassChainMemo(index, {}, {}, audit)
        else:
            memo.index = SourceSnapshotIndex(
                index.root, index.snapshots, index.source_bytes, index.inventory
            )
    assert not batch.accepted


@pytest.mark.parametrize("mutation", ["binding", "code"])
@pytest.mark.parametrize(
    "name",
    [
        "structural_ast_fingerprint",
        "_uncached_structural_ast_fingerprint",
        "_structural_ast_leaf_digest",
        "_structural_ast_fields",
        "_direct_ast_children",
        "_collect_comp_targets",
        "_collect_import_bound_names",
        "leaf-children",
        "leaf-cardinality",
        "provider_walk",
        "provider_imports",
        "alias-imports",
        "provider_inputs",
        "_iter_ast_nodes",
        "bind_fingerprint_epoch",
        "_fingerprint_epoch_helpers",
        "lease-factory",
        "binding-alias",
        "validate",
        "ast-match",
        "memo-valid",
        "ast-dump",
    ],
)
def test_fingerprint_epoch_rejects_helper_binding_and_code_drift(
    fingerprint_memo, monkeypatch, name, mutation
):
    from factoryline import import_context as context
    from factoryline import credential_role_identity_effects as identity

    from factoryline import security_effect_audit as effects

    targets = {
        "leaf-children": (effects, "_direct_ast_children"),
        "leaf-cardinality": (effects, "_node_subtree_total"),
        "lease-factory": (context.fingerprint_epoch, "__wrapped__"),
        "binding-alias": (identity, "bind_fingerprint_epoch"),
        "alias-imports": (audit, "provider_imports"),
        "validate": (SourceSnapshotIndex, "validate"),
        "ast-match": (provider, "_ast_matches_source"),
        "memo-valid": (ClassChainMemo, "valid"),
        "ast-dump": (ast, "dump"),
    }
    target, attribute = targets.get(name, (context, name))

    def changed(*args, **kwargs):
        return True

    memo, paths = fingerprint_memo
    with memo.analysis_batch() as batch:
        context.structural_ast_fingerprint(memo.index.snapshots[paths["caller.py"]])
        if mutation == "binding":
            monkeypatch.setattr(target, attribute, changed)
        else:
            monkeypatch.setattr(
                getattr(target, attribute), "__code__", changed.__code__
            )
    assert not batch.accepted


def test_fingerprint_epoch_reuses_deferred_binding_capture_digests(
    fingerprint_memo, monkeypatch
):
    from factoryline import import_context as context

    memo, paths = fingerprint_memo
    original, calls = context._uncached_structural_ast_fingerprint, []

    def observed(tree):
        calls.append(tree)
        return original(tree)

    monkeypatch.setattr(context, "_uncached_structural_ast_fingerprint", observed)
    with memo.analysis_batch() as batch:
        for _ in range(25):
            assert _fingerprint_guard(memo, paths)()
        for name in ("caller.py", "helper.py"):
            assert calls.count(memo.index.snapshots[paths[name]]) == 1
    assert batch.accepted


@pytest.mark.parametrize("target", ["wrapper", "source-guard"])
def test_fingerprint_epoch_registers_generated_guard_code(fingerprint_memo, target):
    memo, paths = fingerprint_memo
    with memo.analysis_batch() as batch:
        guard = _fingerprint_guard(memo, paths)
        assert guard()
        selected = guard
        if target == "source-guard":
            cells = dict(zip(guard.__code__.co_freevars, guard.__closure__))
            selected = cells["check_binding"].cell_contents
        selected.__code__ = selected.__code__.replace(
            co_consts=tuple(
                True if value is False else value
                for value in selected.__code__.co_consts
            )
        )
    assert not batch.accepted


@pytest.mark.parametrize("creation", ["standalone", "accepted"])
def test_fingerprint_epoch_old_guard_cannot_borrow_a_new_cache(
    fingerprint_memo, creation
):
    from factoryline import import_context as context

    memo, paths = fingerprint_memo
    if creation == "accepted":
        with memo.analysis_batch() as previous:
            guard = _fingerprint_guard(memo, paths)
            assert guard()
        assert previous.accepted and guard()
    else:
        guard = _fingerprint_guard(memo, paths)
        assert guard()
    tree = memo.index.snapshots[paths["helper.py"]]
    with memo.analysis_batch() as current:
        context.structural_ast_fingerprint(tree)
        tree.body[0].lineno += 1
        assert not guard()
    assert not current.accepted


def test_fingerprint_epoch_rejected_guard_cannot_recover_after_restore(
    fingerprint_memo,
):
    memo, paths = fingerprint_memo
    tree = memo.index.snapshots[paths["helper.py"]]
    with memo.analysis_batch() as batch:
        guard = _fingerprint_guard(memo, paths)
        assert guard()
        tree.body[0].lineno += 1
    assert not batch.accepted
    tree.body[0].lineno -= 1
    assert not guard()
    with memo.analysis_batch() as fresh:
        assert _fingerprint_guard(memo, paths)()
        assert not guard()
    assert fresh.accepted


def test_fingerprint_epoch_copied_context_retires_before_fresh_exit(
    fingerprint_memo, monkeypatch
):
    from contextvars import copy_context
    from factoryline import import_context as context

    memo, paths = fingerprint_memo
    original, boundaries = memo.valid, []

    def checked():
        boundaries.append(context._FINGERPRINT_EPOCH.get())
        return original()

    monkeypatch.setattr(memo, "valid", checked)
    tree = memo.index.snapshots[paths["helper.py"]]
    with memo.analysis_batch() as batch:
        before = context.structural_ast_fingerprint(tree)
        guard = _fingerprint_guard(memo, paths)
        copied = copy_context()
        lease = context._FINGERPRINT_EPOCH.get()
    assert batch.accepted and not lease.active
    assert boundaries == [None, None]
    tree.body[0].lineno += 1
    assert copied.run(context.structural_ast_fingerprint, tree) != before
    assert not copied.run(guard)


def test_fingerprint_epoch_nested_failure_restores_outer_lease(
    fingerprint_memo, tmp_path
):
    from contextvars import copy_context
    from factoryline import import_context as context

    memo, _ = fingerprint_memo
    _, inner = _memo(tmp_path / "inner")
    with memo.analysis_batch() as outer:
        lease = context._FINGERPRINT_EPOCH.get()
        with pytest.raises(RuntimeError, match="nested failure"):
            with inner.analysis_batch() as rejected:
                inner_lease = context._FINGERPRINT_EPOCH.get()
                copied = copy_context()
                guard = context.bind_fingerprint_epoch(lambda: True)
                raise RuntimeError("nested failure")
        assert context._FINGERPRINT_EPOCH.get() is lease and lease.active
        assert not inner_lease.active and not rejected.accepted
        assert not copied.run(guard)
    assert outer.accepted and context._FINGERPRINT_EPOCH.get() is None


def test_fingerprint_epoch_enter_failure_clears_batch(fingerprint_memo, monkeypatch):
    from contextlib import contextmanager
    from factoryline import import_context as context

    memo, _ = fingerprint_memo
    states = []

    @contextmanager
    def fail_enter(memo, state):
        states.append(state)
        raise RuntimeError("lease enter failure")
        yield

    monkeypatch.setattr(context, "fingerprint_epoch", fail_enter)
    with pytest.raises(RuntimeError, match="lease enter failure"):
        with memo.analysis_batch():
            pytest.fail("must not enter an invalid lease")
    assert len(states) == 1 and not states[0].accepted
    assert memo._analysis_batch is None and context._FINGERPRINT_EPOCH.get() is None


@pytest.fixture
def query_facts_memo(tmp_path):
    index, paths = _snapshot(
        tmp_path,
        {
            "source.py": "import target\nx = 1\nx = 2\ndef outer():\n    x = 3\n    return x\n",
            "target.py": "VALUE = 1\n",
        },
    )
    memo = ClassChainMemo(index, {}, {}, audit)
    index.class_chain_memo = memo
    return memo, paths


def test_query_index_targets_the_last_modules_body_before_unrelated_trees(
    query_facts_memo,
):
    from factoryline import import_context as context

    memo, _ = query_facts_memo
    with memo.analysis_batch() as batch:
        epoch = context._FINGERPRINT_EPOCH.get()
        first, last = epoch.owned
        facts = context._owned_ast_query_facts(epoch, tuple(last.body))
        assert list(facts.waiting) == [first]
        assert context._owned_ast_query_facts(epoch, (first,)) is facts
        assert not facts.waiting
        assert (
            context._owned_ast_query_facts(epoch, (ast.parse("x=0").body[0],)) is None
        )
    assert batch.accepted


def test_oracle_module_hint_requires_identity(query_facts_memo):
    from factoryline import import_context as context

    memo, paths = query_facts_memo
    source = memo.index.snapshots[paths["source.py"]]
    nested = source.body[-1].body[0]
    foreign = ast.parse("outside = 1").body[0]
    with memo.analysis_batch() as batch:
        epoch = context._FINGERPRINT_EPOCH.get()
        nested._oracle_module = source
        assert context._owned_ast_query_facts(epoch, (nested,)) is not None
        foreign._oracle_module = source
        assert context._owned_ast_query_facts(epoch, (foreign,)) is None
        assert len(epoch.query_facts.waiting) == 1
    assert batch.accepted


def test_foreign_binding_queries_leave_unrelated_sources_unparsed(query_facts_memo):
    from factoryline import import_context as context

    memo, paths = query_facts_memo
    external = ast.parse("outside = 1")
    source = memo.index.snapshots[paths["source.py"]]
    with memo.analysis_batch() as batch:
        epoch = context._FINGERPRINT_EPOCH.get()
        for roots in ((external,), tuple(external.body)):
            assert context._owned_ast_query_facts(epoch, roots) is None
            assert len(epoch.query_facts.waiting) == 2
        assert list(provider.binding_occurrences(external.body, "outside"))
        assert len(epoch.query_facts.waiting) == 2
        nested = source.body[-1].body[0]
        nested._security_lexical_scope = source.body[-1]
        source.body[-1]._security_lexical_scope = source
        assert context._owned_ast_query_facts(epoch, (nested,)) is not None
        assert len(epoch.query_facts.waiting) == 1
        external.body[0]._security_lexical_scope = source
        assert context._owned_ast_query_facts(epoch, tuple(external.body)) is None
        assert len(epoch.query_facts.waiting) == 1
    assert batch.accepted


def test_query_index_enrolls_only_the_modules_it_is_asked_about(query_facts_memo):
    from factoryline import import_context as context

    memo, paths = query_facts_memo
    source = memo.index.snapshots[paths["source.py"]]
    target = memo.index.snapshots[paths["target.py"]]
    synthetic = ast.parse("made = 1").body[0]
    with memo.analysis_batch() as batch:
        epoch = context._FINGERPRINT_EPOCH.get()
        assert context._owned_ast_query_facts(epoch, (source,)) is not None
        assert list(epoch.query_facts.waiting) == [target]
        # A statement that no module owns must not pull in the other modules.
        assert context._bound_names(synthetic) == {"made"}
        assert list(epoch.query_facts.waiting) == [target]
        assert context._owned_ast_query_facts(epoch, (target.body[0],)) is not None
        assert not epoch.query_facts.waiting
        assert context._owned_ast_query_facts(epoch, (synthetic,)) is None
    assert batch.accepted


def test_provider_imports_only_reuse_exact_owned_walks(tmp_path):
    from factoryline import import_context as context

    index, paths = _snapshot(
        tmp_path,
        {
            "source.py": (
                "import sys as runtime\nfrom . import shared\n"
                "def nested():\n    import alpha as choice\n    import beta as choice\n"
            )
        },
    )
    path = paths["source.py"]
    tree = index.snapshots[path]
    memo = ClassChainMemo(index, {}, {}, audit)
    index.class_chain_memo = memo
    unowned = tuple(ast.walk(tree))
    assert context.provider_imports(unowned) is unowned
    with memo.analysis_batch() as batch:
        assert index.validate(path)
        nodes = context.provider_walk(index, tree, (), None)
        imports = context.provider_imports(nodes)
        assert imports == tuple(
            n for n in unowned if isinstance(n, (ast.Import, ast.ImportFrom))
        )
        assert context.provider_imports(nodes) is imports
        filtered = context.provider_walk(index, tree, [tree.body[0]], None)
        for other in (unowned, filtered, context.provider_walk(index, tree, (), bool)):
            assert context.provider_imports(other) is other
        assert audit._security_aliases(nodes) == audit._security_aliases(unowned)
        aliases = context._shell_import_aliases
        assert aliases(nodes, audit, "alpha") is None
        assert aliases(nodes, audit, "other", package="a") == aliases(
            unowned, audit, "other", package="a"
        )
        assert aliases(nodes, audit, "other", package="a")["shared"] == "a.shared"
        assert aliases(nodes, audit, "other", package="b")["shared"] == "b.shared"
        audit._security_aliases(nodes).clear()
        assert audit._security_aliases(nodes)["runtime"] == "sys"
    assert batch.accepted
    assert context.provider_imports(nodes) is nodes
    with memo.analysis_batch() as batch:
        assert index.validate(path)
        fresh = context.provider_walk(index, tree, (), None)
        assert context.provider_imports(fresh) is not imports
        tree.body[0].names[0].name = "changed"
    assert not batch.accepted


def test_provider_walk_reuses_only_owned_unfiltered_syntax(
    query_facts_memo, monkeypatch
):
    from factoryline import import_context as context
    from unittest.mock import Mock

    memo, paths = query_facts_memo
    index, path = memo.index, paths["source.py"]
    tree = index.snapshots[path]
    raw = list(ast.walk(tree))
    traverse = Mock(wraps=context.fast_ast_nodes)
    monkeypatch.setattr(context, "fast_ast_nodes", traverse)
    with memo.analysis_batch() as batch:
        assert index.validate(path)
        # Small indexes seed a walk during validation. Large workspaces do not.
        epoch = context._FINGERPRINT_EPOCH.get()
        if tree in epoch.provider_walks:
            assert context.provider_walk(index, tree, (), None) == tuple(raw)
            traverse.assert_not_called()
            epoch.provider_walks.pop(tree)
            epoch.provider_parents.pop(tree, None)
        nodes = context.provider_walk(index, tree, (), None)
        assert list(nodes) == raw
        assert context.provider_walk(index, tree, (), None) is nodes
        traverse.assert_called_once_with(tree)
        indexes = context.provider_inputs(nodes)
        assert context.provider_inputs(nodes) is indexes
        assert context.provider_inputs(tuple(raw)) is not indexes
        with pytest.raises(TypeError):
            indexes[0][id(tree.body[0])] = None
        with pytest.raises(TypeError):
            indexes[1]["x"] = ()
        assert indexes[0][id(tree.body[0])] is tree
        assert [v.value for v in indexes[1]["x"]] == [1, 2, 3]
        assert context.provider_walk(object(), tree, (), None) == raw
        assert context.provider_walk(index, tree, (), lambda: True) == raw
        assert context.provider_walk(index, tree, [tree], None) == raw[1:]
        assert not provider._captured_terminal_provider_mutation(index, audit, "target")
    assert batch.accepted
    assert context.provider_walk(index, tree, (), None) == raw
    assert context.provider_inputs(nodes) is not indexes
    with memo.analysis_batch() as batch:
        assert index.validate(path)
        assert context.provider_walk(index, tree, (), None) is not nodes
        tree.body[1].value.value = 42
    assert not batch.accepted


def test_query_facts_reconstructed_roots_share_events_and_name_results(
    query_facts_memo, monkeypatch
):
    calls, walk = [], ast.iter_child_nodes

    def observed(node):
        calls.append(node)
        return walk(node)

    monkeypatch.setattr(ast, "iter_child_nodes", observed)
    memo, paths = query_facts_memo
    statements = memo.index.snapshots[paths["source.py"]].body
    expected = provider.binding_statements(statements, "x")
    assert [row.lineno for row in expected] == [2, 3]
    with memo.analysis_batch() as batch:
        assert provider.binding_statements(list(statements), "x") == expected
        after_first = len(calls)
        for _ in range(20):
            actual = provider.binding_statements(list(statements), "x")
            assert actual == expected
            actual.clear()
        assert provider.binding_statements(list(statements), "different") == []
        assert len(calls) == after_first
        # Only the module that was asked about is validated, before its first use.
        assert set(memo.index.validated) == {paths["source.py"]}
        assert provider.function_bindings(statements[-1], "x", audit)
        assert provider.function_bindings(statements[-1], "different", audit) == []
    assert batch.accepted


def test_terminal_provider_passes_reuse_only_owned_receiver_bindings(
    tmp_path, monkeypatch
):
    index, paths = _snapshot(
        tmp_path,
        {
            "source.py": (
                "import django.utils.timezone\n"
                "def callback(django): consume(django.utils.timezone.now)\n"
            )
        },
    )
    tree = index.snapshots[paths["source.py"]]
    queries = []
    walk = provider._binding_occurrence_events

    def record(statements, name, *, per_pass_facts=None):
        if tuple(statements) == tuple(tree.body):
            queries.append(name)
        return walk(statements, name, per_pass_facts=per_pass_facts)

    monkeypatch.setattr(provider, "_binding_occurrence_events", record)
    memo = ClassChainMemo(index, {}, {}, audit)
    with memo.analysis_batch() as batch:
        for canonical in ("django.test.TestCase", "django.test.Client"):
            assert provider._captured_terminal_provider_mutation(
                index, audit, canonical
            )
        assert queries == ["django"]
    assert batch.accepted


@pytest.mark.parametrize(
    "source,name,expected",
    [
        ("x=1\nx=2\n", "x", [("Name", 2), ("Name", 1)]),
        ("def nested():\n    x=1\nclass Owner:\n    x=2\nx=3\n", "x", [("Name", 5)]),
        ("[target := item for item in values]\n", "target", [("Name", 1)]),
        ("[target := item for item in values]\n", "item", []),
        (
            "from target import *\ndel x\nx=1\n",
            "x",
            [("Name", 3), ("Name", 2), ("ImportFrom", 1)],
        ),
        ("from target import *\ndel x\nx=1\n", "other", [("ImportFrom", 1)]),
        ("x=x=1\n", "x", [("Name", 1), ("Name", 1)]),
        ("async def nested():\n    x=1\nvalue=lambda:(x:=1)\n", "x", []),
    ],
)
def test_query_facts_preserves_raw_order_scopes_duplicates_and_bindings(
    tmp_path, source, name, expected
):
    index, paths = _snapshot(tmp_path, {"source.py": source})
    statements = index.snapshots[paths["source.py"]].body
    raw = provider.binding_occurrences(statements, name, per_pass_facts=False)
    assert [(type(node).__name__, node.lineno) for node in raw] == expected
    memo = ClassChainMemo(index, {}, {}, audit)
    with memo.analysis_batch() as batch:
        for _ in range(2):
            assert provider.binding_occurrences(list(statements), name) == raw
    assert batch.accepted


@pytest.mark.parametrize("mixed", [False, True])
def test_query_facts_unowned_generator_is_consumed_once(query_facts_memo, mixed):
    memo, paths = query_facts_memo
    unowned = ast.parse("x=7").body[0]
    roots = [unowned]
    if mixed:
        roots.insert(0, memo.index.snapshots[paths["source.py"]].body[1])
    yielded = []

    def statements():
        for node in roots:
            yielded.append(node)
            yield node

    raw = provider.binding_occurrences(roots, "x", per_pass_facts=False)
    with memo.analysis_batch() as batch:
        assert provider.binding_occurrences(statements(), "x") == raw
    assert batch.accepted and yielded == roots


def test_query_facts_preserves_explicit_cache_and_unsupported_fallbacks(
    query_facts_memo,
):
    from factoryline import import_context as context

    memo, paths = query_facts_memo
    statements = memo.index.snapshots[paths["source.py"]].body
    with memo.analysis_batch() as batch:
        lease = context._FINGERPRINT_EPOCH.get()
        cache = {}
        first = provider.binding_occurrences(statements, "x", per_pass_facts=cache)
        assert any(
            key[0] == "binding-occurrence-events" and key[1] == id(statements)
            for key in cache
        )
        first.clear()
        assert (
            len(provider.binding_occurrences(statements, "x", per_pass_facts=cache))
            == 2
        )
        for option in (False, [], object()):
            assert (
                len(
                    provider.binding_occurrences(statements, "x", per_pass_facts=option)
                )
                == 2
            )
        assert provider.binding_occurrences(statements, object()) == []
        assert lease.query_facts is None
    assert batch.accepted


def test_query_facts_import_candidates_reuse_but_resolution_stays_fresh(
    query_facts_memo, monkeypatch
):
    from factoryline import import_context as context

    memo, paths = query_facts_memo
    source, path, target = memo.index, paths["source.py"], paths["target.py"]
    select, resolve = context._captured_import_statement, context.resolve_import_source
    selections, resolutions = [], []

    def selected(*args):
        selections.append(args[-1])
        return select(*args)

    def resolved(*args, **kwargs):
        resolutions.append(args)
        return resolve(*args, **kwargs)

    monkeypatch.setattr(context, "_captured_import_statement", selected)
    monkeypatch.setattr(context, "resolve_import_source", resolved)
    with memo.analysis_batch() as batch:
        for _ in range(10):
            assert context.captured_import_module(source, path, "target") == (
                True,
                target,
            )
        assert selections == ["target"] and len(resolutions) == 10
        assert context.captured_import_module(source, path, "absent") == (False, None)
        assert selections == ["target", "absent"]
        source.source_bytes[target] += b"# target changed\n"
        assert context.captured_import_module(source, path, "target") == (True, None)
        assert selections == ["target", "absent"] and len(resolutions) == 11
    assert not batch.accepted


def test_query_facts_import_inventory_remains_fresh(query_facts_memo):
    from factoryline import import_context as context

    memo, paths = query_facts_memo
    index, path, target = memo.index, paths["source.py"], paths["target.py"]
    with memo.analysis_batch() as batch:
        assert context.captured_import_module(index, path, "target") == (True, target)
        del index.snapshots[target], index.source_bytes[target], index.inventory[target]
        assert context.captured_import_module(index, path, "target") == (True, None)
    assert not batch.accepted


@pytest.mark.parametrize("variant", ["same-root", "foreign-root", "stale", "namespace"])
def test_captured_factory_call_respects_regular_package_precedence(tmp_path, variant):
    from factoryline.credential_role_identity_effects import (
        resolve_source_identity_call,
    )

    sources = {
        "launch.py": "from service import factory\ninstance = factory()\n",
        "service.py": "def factory(override=None): return override\n",
    }
    package = "service/__init__.py"
    if variant != "namespace":
        sources[package] = sources["service.py"]
    else:
        sources["service/other.py"] = "VALUE = 1\n"
    if variant == "foreign-root":
        sources["src/service.py"] = sources["service.py"]
    index, paths = _snapshot(tmp_path, sources)
    if variant == "stale":
        index.source_bytes[paths[package]] += b"# changed\n"
    caller = paths["launch.py"]
    selected = resolve_source_identity_call(
        index.snapshots[caller].body[1].value, caller, index
    )
    if variant in {"foreign-root", "stale"}:
        assert selected is None
    else:
        expected = "service.py" if variant == "namespace" else package
        assert selected is not None and selected.negative_binding_closed
        assert selected.path == paths[expected]
        assert isinstance(selected.arguments["override"], ast.Constant)
        assert selected.arguments["override"].value is None


def test_repeated_absolute_imports_share_one_search_per_lookup(tmp_path, monkeypatch):
    from factoryline import import_context as context

    index, paths = _snapshot(
        tmp_path,
        {
            "source.py": "import target\nfrom target import VALUE\nimport target as t\n",
            "target.py": "VALUE=1\n",
        },
    )
    searches = []
    original = context._matching_import_sources

    def record(*args, **kwargs):
        searches.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(context, "_matching_import_sources", record)
    for expected in (1, 2):
        assert context.captured_import_module(index, paths["source.py"], "target") == (
            True,
            paths["target.py"],
        )
        assert len(searches) == expected


def test_query_facts_import_resolution_ambiguity_remains_fresh(tmp_path, monkeypatch):
    from factoryline import import_context as context

    index, paths = _snapshot(
        tmp_path,
        {
            "source.py": "import target\nimport target as alternate\n",
            "target.py": "VALUE=1\n",
        },
    )
    memo = ClassChainMemo(index, {}, {}, audit)
    original, ambiguous = context.resolve_import_source, False

    def resolve(*args, **kwargs):
        if ambiguous and args[2].names[0].asname == "alternate":
            return None
        return original(*args, **kwargs)

    monkeypatch.setattr(context, "resolve_import_source", resolve)
    with memo.analysis_batch() as batch:
        assert context.captured_import_module(index, paths["source.py"], "target") == (
            True,
            paths["target.py"],
        )
        ambiguous = True
        assert context.captured_import_module(index, paths["source.py"], "target") == (
            True,
            None,
        )
    assert batch.accepted


def test_query_facts_parent_drift_blocks_producer_publication(tmp_path, monkeypatch):
    from factoryline import context_efficiency, import_context as context

    sources = {
        tmp_path / "source.py": b"import target\nx=1\n",
        tmp_path / "target.py": b"VALUE=1\n",
    }
    for path, raw in sources.items():
        path.write_bytes(raw)
    scan, owner, retained, published = audit._security_scan_file_snapshot, {}, [], []

    def consume(*args):
        source = args[4]["_security_source_model"]
        assert context.captured_import_module(source, tmp_path / "source.py", "target")[
            0
        ]
        retained.append(args[4]["_security_source_context"][1])
        row = scan(*args)
        if args[1] == tmp_path / "target.py":
            source.parents[tmp_path / "source.py"] = {}
        return row

    monkeypatch.setattr(audit, "_security_scan_file_snapshot", consume)
    monkeypatch.setattr(
        context_efficiency,
        "_scan_missing_security_snapshot",
        lambda *args: published.append(args),
    )
    with pytest.raises(audit.RuntimeAuditError) as rejected:
        _shared_validation_scan(tmp_path, sources, owner)
    assert rejected.value.code == "E_INPUT_CHANGED"
    assert owner["source"] is None and not published
    assert retained == [sources, sources]


@pytest.mark.parametrize("mutation", ["value", "inner", "outer", "key"])
def test_query_facts_import_parent_mapping_drift_rejects(query_facts_memo, mutation):
    from factoryline import import_context as context

    memo, paths = query_facts_memo
    index, path = memo.index, paths["source.py"]
    with memo.analysis_batch() as batch:
        assert context.captured_import_module(index, path, "target")[0]
        mapping = index.parents[path]
        if mutation == "value":
            key = next(
                key for key, value in mapping.items() if isinstance(value, ast.Import)
            )
            mapping[key] = ast.Import(names=[ast.alias(name="other")])
        elif mutation == "inner":
            index.parents[path] = dict(mapping)
        elif mutation == "outer":
            index.parents = dict(index.parents)
        else:
            mapping[id(object())] = ast.Import(names=[ast.alias(name="other")])
        assert context.captured_import_module(index, path, "target")[0]
    assert not batch.accepted


def test_query_facts_foreign_import_source_stays_uncached(
    query_facts_memo, monkeypatch
):
    from factoryline import import_context as context

    memo, paths = query_facts_memo
    index = memo.index
    foreign = SourceSnapshotIndex(
        index.root, index.snapshots, index.source_bytes, index.inventory
    )
    original, calls = context._raw_import_candidates, []

    def observed(*args):
        calls.append(args)
        return original(*args)

    monkeypatch.setattr(context, "_raw_import_candidates", observed)
    with memo.analysis_batch() as batch:
        for _ in range(2):
            assert context.captured_import_module(
                foreign, paths["source.py"], "target"
            )[0]
        assert len(calls) == 2
    assert batch.accepted


@pytest.mark.parametrize("mutation", ["binding", "code"])
@pytest.mark.parametrize(
    "name",
    [
        "epoch_binding_occurrences",
        "binding_walker_epoch",
        "_owned_ast_query_facts",
        "_owned_ast_query_nodes",
        "_captured_import_candidates",
        "_raw_import_candidates",
        "_bind_import_parent_mapping",
        "_captured_import_statement",
        "raw-events",
        "binds",
        "walk",
        "iter-fields",
    ],
)
def test_query_facts_helper_changes_reject(
    query_facts_memo, monkeypatch, name, mutation
):
    from factoryline import import_context as context

    targets = {
        "raw-events": (provider, "_binding_occurrence_events"),
        "binds": (provider, "_binds"),
        "walk": (ast, "walk"),
        "iter-fields": (ast, "iter_fields"),
    }
    target, attribute = targets.get(name, (context, name))
    original = getattr(target, attribute)

    def changed(*args, **kwargs):
        return original(*args, **kwargs)

    memo, paths = query_facts_memo
    with memo.analysis_batch() as batch:
        provider.binding_occurrences(memo.index.snapshots[paths["source.py"]].body, "x")
        context.captured_import_module(memo.index, paths["source.py"], "target")
        if mutation == "binding":
            monkeypatch.setattr(target, attribute, changed)
        else:
            monkeypatch.setattr(
                original,
                "__code__",
                original.__code__.replace(co_filename="changed-query-helper"),
            )
    assert not batch.accepted


@pytest.mark.parametrize("name", ["_SCOPES", "_COMPREHENSIONS"])
def test_query_facts_scope_contract_changes_reject(query_facts_memo, monkeypatch, name):
    memo, paths = query_facts_memo
    with memo.analysis_batch() as batch:
        provider.binding_occurrences(memo.index.snapshots[paths["source.py"]].body, "x")
        monkeypatch.setattr(provider, name, (*getattr(provider, name), ast.Module))
    assert not batch.accepted


def test_query_facts_copied_context_retires_to_raw_behavior(query_facts_memo):
    from contextvars import copy_context

    memo, paths = query_facts_memo
    tree = memo.index.snapshots[paths["source.py"]]
    roots = [tree.body[1]]
    with memo.analysis_batch() as batch:
        assert len(provider.binding_occurrences(roots, "x")) == 1
        copied = copy_context()
    assert batch.accepted
    roots[0].targets[0].id = "changed"
    assert copied.run(provider.binding_occurrences, list(roots), "x") == []


@pytest.mark.parametrize(
    "mutation", ["field", "location", "bytes", "inventory", "root", "owner"]
)
def test_query_facts_enrolled_source_changes_reject(
    query_facts_memo, tmp_path, mutation
):
    memo, paths = query_facts_memo
    index, path = memo.index, paths["source.py"]
    with memo.analysis_batch() as batch:
        assert provider.binding_occurrences(index.snapshots[path].body, "x")
        if mutation == "field":
            index.snapshots[path].body[1].targets[0].id = "other"
        elif mutation == "location":
            index.snapshots[path].body[1].lineno += 1
        elif mutation == "bytes":
            index.source_bytes[path] += b"# changed\n"
        elif mutation == "inventory":
            index.inventory[path] = "0" * 64
        elif mutation == "root":
            index.root = tmp_path / "other"
        else:
            index.class_chain_memo = object()
    assert not batch.accepted


@pytest.mark.parametrize("unsupported", ["name", "parents"])
def test_query_facts_unsupported_import_inputs_use_raw_fallback(
    query_facts_memo, unsupported
):
    from types import MappingProxyType
    from factoryline import import_context as context

    class Name(str):
        pass

    memo, paths = query_facts_memo
    index, path = memo.index, paths["source.py"]
    assert index.validate(path)
    name = "target"
    if unsupported == "name":
        name = Name(name)
    else:
        index.parents[path] = MappingProxyType(index.parents[path])
    with memo.analysis_batch() as batch:
        assert context.captured_import_module(index, path, name) == (
            True,
            paths["target.py"],
        )
        assert context._FINGERPRINT_EPOCH.get().query_facts is None
    assert batch.accepted


@pytest.fixture
def prepared_snapshot_inputs(tmp_path):
    sources = {
        tmp_path / "source.py": b"from target import value\nVALUE=value\n",
        tmp_path / "target.py": b"value=1\nimport os\nos.system(input())\n",
    }
    for path, raw in sources.items():
        path.write_bytes(raw)
    trees = {path: ast.parse(raw) for path, raw in sources.items()}
    for path, tree in trees.items():
        tree._oracle_source_sha256 = hashlib.sha256(sources[path]).hexdigest()
    fingerprints = {
        path: audit._oracle_tree_fingerprint(tree) for path, tree in trees.items()
    }
    source = provider.security_snapshot_model(tmp_path, trees, sources, fingerprints)
    assert source is not None
    source.class_chain_memo = ClassChainMemo(source, {}, {}, audit)
    return trees, fingerprints, sources, {"source": source}


def test_ast_disk_entries_respect_exact_size_and_failed_replace(tmp_path):
    from factoryline.runtime_audit_stateful import (
        ast_disk_entries,
        write_ast_disk_entries,
    )

    path = tmp_path / "fingerprints.json"
    entries = {"one": "f" * 64}
    write_ast_disk_entries(path, entries, 512, type(path).replace)
    original = path.read_bytes()
    assert ast_disk_entries(path, len(original)) == entries
    assert ast_disk_entries(path, len(original) - 1) == {}
    write_ast_disk_entries(path, {"one": "b" * 64}, len(original) - 1, pytest.fail)

    def interrupted(temp, destination):
        assert destination == path and temp.read_bytes() != original
        raise OSError("interrupted replace")

    write_ast_disk_entries(path, {"two": "a" * 64}, 512, interrupted)
    assert path.read_bytes() == original
    assert list(tmp_path.iterdir()) == [path]


def test_verified_seed_is_local_to_the_prepared_snapshot(
    tmp_path, prepared_snapshot_inputs
):
    from factoryline import import_context as context

    trees, fingerprints, retained, owner = prepared_snapshot_inputs
    path, tree = next(iter(trees.items()))
    with context.prepared_security_snapshot_batch(
        audit, tmp_path, owner, (trees, fingerprints, retained)
    ):
        epoch = context._FINGERPRINT_EPOCH.get()
        assert tree not in epoch.fingerprints
        assert epoch.verified_seeds[tree] == fingerprints[path]
        assert context.structural_ast_fingerprint(tree) == fingerprints[path]
        assert epoch.index.validated[path]
    assert epoch.verified_seeds is None
    tree.body.clear()
    assert context.structural_ast_fingerprint(tree) != fingerprints[path]


def _prepared_snapshot_consume(root, inputs, scanner):
    from factoryline.context_efficiency import _consume_security_snapshots

    trees, fingerprints, retained, owner = inputs
    return _consume_security_snapshots(
        root,
        list(retained),
        trees,
        fingerprints,
        {},
        retained,
        {},
        (),
        {},
        set(),
        scanner,
        owner,
    )


def _prepared_metadata_drift(source, change, root):
    path = next(iter(source.snapshots))
    if change == "root":
        source.root = root / "changed"
    elif change == "inventory":
        source.inventory[path] = "0" * 64
    elif change == "bytes":
        source.source_bytes[path] += b"# changed captured bytes\n"
    elif change == "memo":
        source.class_chain_memo = ClassChainMemo(source, {}, {}, audit)


@pytest.mark.parametrize("change", ["root", "inventory", "bytes"])
def test_prepared_snapshot_rejects_preentry_metadata_drift(
    tmp_path, prepared_snapshot_inputs, change
):
    inputs, calls = prepared_snapshot_inputs, []
    original = dict(inputs[2])
    _prepared_metadata_drift(inputs[3]["source"], change, tmp_path)
    with pytest.raises(audit.RuntimeAuditError):
        _prepared_snapshot_consume(tmp_path, inputs, lambda *args: calls.append(args))
    assert inputs[0] == {} and inputs[2] == original
    assert inputs[3]["source"] is None and not calls


@pytest.mark.parametrize("stage", ["fingerprint", "reparse"])
@pytest.mark.parametrize("change", ["root", "inventory", "bytes", "memo"])
def test_prepared_snapshot_reauthenticates_after_callbacks(
    tmp_path, prepared_snapshot_inputs, monkeypatch, stage, change
):
    inputs, calls, mutations = prepared_snapshot_inputs, [], []
    source, retained = inputs[3]["source"], dict(inputs[2])
    if change != "memo":
        del source.class_chain_memo

    def mutate():
        if not mutations:
            mutations.append(change)
            _prepared_metadata_drift(source, change, tmp_path)

    if stage == "fingerprint":
        original = audit._oracle_tree_fingerprint

        def fingerprint(tree):
            value = original(tree)
            mutate()
            return value

        monkeypatch.setattr(audit, "_oracle_tree_fingerprint", fingerprint)
    else:
        next(iter(inputs[0].values())).body.append(ast.Pass())
        original = audit._measure_parse

        def parse(*args, **kwargs):
            tree = original(*args, **kwargs)
            mutate()
            return tree

        monkeypatch.setattr(audit, "_measure_parse", parse)
    with pytest.raises(audit.RuntimeAuditError) as rejected:
        _prepared_snapshot_consume(tmp_path, inputs, lambda *args: calls.append(args))
    assert rejected.value.code == "E_INPUT_CHANGED" and mutations == [change]
    assert inputs[0] == {} and inputs[2] == retained
    assert inputs[3]["source"] is None and not calls


def test_prepared_snapshot_repairs_crossfile_ast_with_shared_authority(
    tmp_path, prepared_snapshot_inputs, monkeypatch
):
    from factoryline import context_efficiency as context

    inputs = prepared_snapshot_inputs
    original_source = inputs[3]["source"]
    sources = dict(inputs[2])
    baseline = _shared_validation_scan(tmp_path, sources, {})
    assert baseline[0]
    audit._oracle_context_cache_clear()
    consume, scan = (
        context._consume_security_snapshots,
        audit._security_scan_file_snapshot,
    )
    seen, owners = [], []

    def stale(*args):
        source = args[-1]["source"]
        owners.append(source)
        for tree in args[2].values():
            tree.body.append(ast.Pass())
        return consume(*args)

    def scanned(*args):
        source = args[4]["_security_source_model"]
        assert source is not None and source is not owners[0]
        assert source.source_bytes == sources
        assert set(source.snapshots) == set(sources)
        assert source.class_chain_memo._analysis_batch is not None
        assert all(source.validate(path) for path in sources)
        seen.append(source)
        return scan(*args)

    monkeypatch.setattr(context, "_consume_security_snapshots", stale)
    monkeypatch.setattr(audit, "_security_scan_file_snapshot", scanned)
    owner = {}
    assert _shared_validation_scan(tmp_path, sources, owner) == baseline
    assert len(seen) == 2 and seen[0] is seen[1] is owner["source"]
    assert owner["source"] is not original_source


@pytest.mark.parametrize("mutation", ["binding", "code"])
@pytest.mark.parametrize(
    "name",
    [
        "_binding_occurrence_events",
        "_raw_import_candidates",
        "epoch_binding_occurrences",
        "_owned_ast_query_nodes",
        "_owned_ast_query_facts",
        "binding_walker_epoch",
        "_captured_import_candidates",
        "prepared_security_snapshot_batch",
        "_prepare_security_snapshot_owner",
        "_authenticated_snapshot_inventory",
        "_uncached_structural_ast_fingerprint",
        "bind_fingerprint_epoch",
    ],
)
def test_query_facts_inner_helpers_invalidate_native_context(
    tmp_path, monkeypatch, mutation, name
):
    from factoryline import import_context as context

    target = provider if name == "_binding_occurrence_events" else context
    original = getattr(target, name)
    before = audit._oracle_context_cache_key(tmp_path, [], {})

    def changed(*args, **kwargs):
        return False

    with monkeypatch.context() as patch:
        if mutation == "binding":
            patch.setattr(target, name, changed)
        else:
            patch.setattr(
                original,
                "__code__",
                original.__code__.replace(co_filename="changed-native-query-helper"),
            )
        assert audit._oracle_context_cache_key(tmp_path, [], {}) != before
    assert audit._oracle_context_cache_key(tmp_path, [], {}) == before


@pytest.fixture
def verifier_native_source(tmp_path):
    from factoryline.credential_role_constructor_provider import security_snapshot_model

    path = tmp_path / "client.py"
    raw = (
        b"import requests\nclass Client:\n"
        b"    def __init__(self):\n        self.endpoint = 'https://example.test/api'\n"
        b"    def fetch(self):\n        return requests.get(self.endpoint, verify=False)\n"
    )
    path.write_bytes(raw)
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    model = security_snapshot_model(
        tmp_path,
        {path: tree},
        {path: raw},
        {path: audit._oracle_tree_fingerprint(tree)},
    )
    return path, raw, model


def test_verifier_native_batch_reuses_guard_and_keeps_native_rows(
    verifier_native_source, monkeypatch
):
    from factoryline import primitive_observation_binding as binding
    from contextlib import contextmanager

    path, raw, model = verifier_native_source
    checks, original = [], ClassChainMemo.valid

    def checked(memo):
        checks.append(memo)
        return original(memo)

    monkeypatch.setattr(ClassChainMemo, "valid", checked)
    rows = binding._regenerate_native_findings(path.name, raw, source_model=model)
    assert any(row["code"] == "SECURITY_TLS_VERIFY_DISABLED" for row in rows)
    assert len(checks) == 2
    assert model.class_chain_memo._analysis_batch is None

    @contextmanager
    def forbidden(_):
        raise AssertionError("an already active batch must not be nested")
        yield

    with model.class_chain_memo.analysis_batch() as batch:
        monkeypatch.setattr(audit, "_security_snapshot_analysis_batch", forbidden)
        assert (
            binding._regenerate_native_findings(path.name, raw, source_model=model)
            == rows
        )
    assert batch.accepted


@pytest.mark.parametrize("mutation", ["source", "ast", "helper"])
def test_verifier_native_batch_discards_late_mutation(
    verifier_native_source, monkeypatch, mutation
):
    from factoryline import primitive_observation_binding as binding
    from factoryline import credential_role_method_use_getter_audit as getter

    path, raw, model = verifier_native_source
    scan = audit._security_scan_tree

    def changed(*args, **kwargs):
        rows = scan(*args, **kwargs)
        assert rows
        if mutation == "source":
            model.source_bytes[path] = raw + b"# drift\n"
        elif mutation == "ast":
            model.snapshots[path].body.append(ast.Pass())
        else:
            monkeypatch.setattr(
                getter._SelectedReceiverState, "derive", lambda self: None
            )
        return rows

    monkeypatch.setattr(audit, "_security_scan_tree", changed)
    assert binding._regenerate_native_findings(path.name, raw, source_model=model) == []
    assert model.class_chain_memo._analysis_batch is None


def test_verifier_native_failed_batch_does_not_publish(
    verifier_native_source, monkeypatch
):
    from contextlib import contextmanager
    from factoryline import primitive_observation_binding as binding

    path, raw, model = verifier_native_source

    @contextmanager
    def rejected(_):
        yield
        raise audit.RuntimeAuditError("E_INPUT_CHANGED", "rejected at exit")

    monkeypatch.setattr(audit, "_security_snapshot_analysis_batch", rejected)
    assert binding._regenerate_native_findings(path.name, raw, source_model=model) == []


@pytest.mark.parametrize("reject", [False, True])
def test_finding_tier_report_batches_native_rows_and_discards_late_mutation(
    verifier_native_source, monkeypatch, reject
):
    from contextlib import contextmanager

    from factoryline import primitive_observation_binding as binding

    _, raw, _ = verifier_native_source
    files = {"a.py": raw, "b.py": raw}
    fingerprint = hashlib.sha256(raw).hexdigest()
    sources = [{"path": path, "sha256": fingerprint} for path in files]
    findings = [
        {"path": path, "line": 6, "code": "SECURITY_TLS_VERIFY_DISABLED"}
        for path in ("a.py", "b.py", "a.py")
    ]
    batches, native_by_finding = [], []
    analysis_batch = audit._security_snapshot_analysis_batch
    credential_evidence = binding._finding_credential_evidence

    @contextmanager
    def observed_batch(context):
        model = context["source"]
        batches.append(model)
        with analysis_batch(context):
            yield
            if reject:
                model.snapshots[model.root / "a.py"].body.append(ast.Pass())

    def observed_evidence(finding, native_rows, *args, **kwargs):
        native_by_finding.append([row["code"] for row in native_rows])
        return credential_evidence(finding, native_rows, *args, **kwargs)

    monkeypatch.setattr(audit, "_security_snapshot_analysis_batch", observed_batch)
    monkeypatch.setattr(binding, "_finding_credential_evidence", observed_evidence)
    report = binding.build_finding_tier_report(
        findings, [], sources, files, coverage_state=True, partition_state=True
    )
    assert len(batches) == 1
    assert [row["raw_finding"] for row in report["ledger"]] == findings
    if reject:
        assert native_by_finding == [[], [], []]
        assert report["validation"]["native_source_model"] == "UNAVAILABLE"
        assert report["defect_gate"]["reason"] == "native_source_model_unavailable"
    else:
        assert all(
            "SECURITY_TLS_VERIFY_DISABLED" in codes for codes in native_by_finding
        )
        assert (
            report["validation"]["native_source_model"]
            == "NO_REGENERATION_FAILURE_RECORDED"
        )


def test_verifier_native_scan_cache_modes_preserve_report(verifier_native_source):
    from factoryline.pytest_collection_audit import advisory_collection_context

    path, _, _ = verifier_native_source
    audit._oracle_context_cache_clear()
    try:
        with advisory_collection_context(True):
            cold = audit.security_scan(path.parent, cache_enabled=False)
            warm = audit.security_scan(path.parent, cache_enabled=True)
            hit = audit.security_scan(path.parent, cache_enabled=True)
        assert cold == warm == hit
        assert cold["findings"]
    finally:
        audit._oracle_context_cache_clear()


@pytest.mark.parametrize(
    "value", [{"label": "é", "z": [float("nan"), float("inf")]}, None, [1, True]]
)
def test_tier_hash_shared_encoding_preserves_legacy_bytes(value):
    import json
    from factoryline.primitive_observation_binding import _tier_sha256

    raw = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    assert _tier_sha256(value) == hashlib.sha256(raw).hexdigest()


def test_tier_hash_shared_encoding_preserves_invalid_input_error():
    from factoryline.primitive_observation_binding import _tier_sha256

    with pytest.raises(TypeError):
        _tier_sha256({"unsupported": object()})


def test_provider_digest_is_owned_immutable_and_batch_local(tmp_path, monkeypatch):
    from factoryline import import_context as context

    index, paths = _snapshot(
        tmp_path, {"client.py": "name = 1\n", "other.py": "value = 2\n"}
    )
    owner = index.snapshots[paths["client.py"]]
    data = index.source_bytes[paths["other.py"]]
    expected = hashlib.sha256(data).hexdigest()
    original = hashlib.sha256
    hashed = []

    def observed(raw=b"", *args, **kwargs):
        if raw is data:
            hashed.append(1)
        return original(raw, *args, **kwargs)

    monkeypatch.setattr(hashlib, "sha256", observed)
    memo = ClassChainMemo(index, {}, {}, audit)
    with memo.analysis_batch() as batch:
        epoch = context._FINGERPRINT_EPOCH.get()
        with pytest.raises(TypeError):
            epoch.provider_digests[data] = "0" * 64
        baseline = len(hashed)
        assert context._provider_source_digest(owner, data) == expected
        assert context._provider_source_digest(owner, data) == expected
        assert len(hashed) == baseline
        assert context._provider_source_digest(ast.parse("pass"), data) == expected
        assert len(hashed) == baseline + 1
        changed = data + b"# changed"
        assert (
            context._provider_source_digest(owner, changed)
            == original(changed).hexdigest()
        )
    assert batch.accepted and epoch.provider_digests is None
    calls = len(hashed)
    assert context._provider_source_digest(owner, data) == expected
    assert len(hashed) == calls + 1


def test_provider_resolution_shares_only_equivalent_branches(monkeypatch):
    def expr(value):
        return ast.parse(value, mode="eval").body

    seen = []
    resolve = audit._resolved_ast_name

    def record(node, aliases):
        seen.append(node.id)
        return resolve(node, aliases)

    monkeypatch.setattr(audit, "_resolved_ast_name", record)
    paths = finite_capture._provider_paths
    aliases = {"lib": "package.module"}
    graph = {"root": [expr("a"), expr("a")], "a": [expr("lib.fn"), expr("a")]}
    assert paths(expr("root"), aliases, audit, graph) == ({"package.module.fn"}, True)
    assert seen.count("lib") == 1
    graph["a"] = [expr("lib.other")]
    assert paths(expr("root"), aliases, audit, graph) == (
        {"package.module.other"},
        False,
    )
    assert paths(expr("root"), aliases, audit, graph, frozenset({"a"})) == (
        set(),
        False,
    )
    assert paths(expr("root"), aliases, audit, graph, depth=16) == (set(), False)
    graph["root"] = [expr("a"), expr("a[0]")]
    assert paths(expr("root"), aliases, audit, graph) == (
        {"package.module.other"},
        True,
    )


@pytest.mark.parametrize(
    "framework, method",
    [("flask", "register_blueprint"), ("fastapi", "include_router")],
)
def test_route_index_resolves_only_registration_candidates(framework, method):
    from pathlib import Path
    from factoryline.credential_endpoint_admission import _CredentialHandlerIndex

    tree = ast.parse(
        "other.read(item)\n"
        f"app.{method}(group)\n"
        f"wrong.{method}(group)\n"
        f"app.{method}(*args)\n"
        f"app.{method}()\n"
    )
    path = Path("routes.py")
    graph = object.__new__(_CredentialHandlerIndex)
    graph.index = SimpleNamespace(
        snapshots={path: tree},
        parents={
            path: {id(c): p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
        },
    )
    calls = []
    app = {"kind": "application", "framework": framework}
    group = {"kind": "router", "framework": framework}
    other = {
        "kind": "application",
        "framework": "fastapi" if framework == "flask" else "flask",
    }

    def resolve(path, expression, function):
        calls.append(expression.id)
        return {"app": app, "group": group, "wrong": other}.get(expression.id)

    graph.binding = resolve
    graph.edges = []
    graph.allocations = {}
    graph._connect()
    assert not calls and not graph.edges
    graph.allocations = {(path, 1): app, (path, 2): group, (path, 3): other}
    graph._connect()
    assert calls == ["app", "group", "wrong"]
    assert graph.edges == [(app, group, path, tree.body[1].value)]


def test_role_replay_reuses_foreign_parse_only_inside_one_native_check(monkeypatch):
    from factoryline import primitive_observation_binding as roles

    sources = {
        "client.py": b"import pickle\nimport mutator\n"
        b"def load_one(data):\n    return pickle.loads(data)\n"
        b"def load_two(data):\n    return pickle.loads(data)\n",
        "mutator.py": b"import pickle\npickle.loads = replacement\n",
    }
    raw = sources["client.py"]
    baseline = roles._pickle_role_inventory(sources)
    expected = roles._regenerate_native_findings(
        "client.py", raw, source_model=baseline["source_model"]
    )
    assert any(row["code"] == "SECURITY_UNSAFE_DESERIALIZATION" for row in expected)
    parse = ast.parse
    calls = []

    def observed(text, *args, **kwargs):
        if text == sources["mutator.py"].decode():
            calls.append(1)
        return parse(text, *args, **kwargs)

    monkeypatch.setattr(ast, "parse", observed)
    for _ in range(2):
        inventory = roles._pickle_role_inventory(sources)
        calls.clear()
        assert all(roles._pickle_role_native_match(row, inventory) for row in expected)
        assert inventory["native"]["client.py"] == expected
        assert len(calls) == 1


def test_fast_provider_call_args_parity_and_monkeypatch_fallback(monkeypatch):
    from factoryline import _fresh_tree_index
    from factoryline.type_intent_hollow import (
        fast_provider_call_args,
        provider_event_nodes,
    )
    from factoryline import finite_capture as fc

    code = (
        "import yaml\n"
        "def run(fn, obj, xs):\n"
        "    fn(yaml.SafeLoader, *xs, k=obj.attr)\n"
        "    obj.method(yaml.CSafeLoader)\n"
        "    setattr(yaml, 'SafeLoader', obj)\n"
        "    return [a.b for a in xs]\n"
    )
    tree = ast.parse(code)
    nodes, parents = _fresh_tree_index(tree)
    expected = {
        id(n)
        for n in nodes
        if isinstance(n, (ast.Name, ast.Attribute))
        and fc._provider_call_argument(n, parents)
    }
    assert fast_provider_call_args(nodes) == expected

    # Monkeypatching _provider_call_argument must bypass fast path and invoke hook.
    seen = []

    def custom_arg(node, pmap):
        seen.append(id(node))
        return fc._STOCK_PROVIDER_CALL_ARGUMENT(node, pmap)

    monkeypatch.setattr(fc, "_provider_call_argument", custom_arg)
    ev = provider_event_nodes(
        nodes,
        parents,
        fc._PROVIDER_EVENT_TYPES,
        fc._provider_call_argument,
        fc._STOCK_PROVIDER_CALL_ARGUMENT,
    )
    assert seen and ev == fc._provider_events(nodes, parents)


def test_fresh_ast_matches_detects_post_parse_mutation_and_monkeypatch(
    tmp_path, monkeypatch
):
    from factoryline import import_context as ic
    from factoryline.type_intent_hollow import record_fresh_ast

    src = b"def helper(x):\n    return x + 1\n"
    p = tmp_path / "m.py"
    p.write_bytes(src)
    digest = hashlib.sha256(src).hexdigest()
    tree = ast.parse(src)
    tree._oracle_source_sha256 = digest
    fp = ic._uncached_structural_ast_fingerprint(tree)
    record_fresh_ast(tree, digest, fp)
    index = SourceSnapshotIndex(tmp_path, {p: tree}, {p: src}, {p: digest})
    assert index._matches_snapshot(p, tree, src, digest) is True

    # Post-parse AST mutation must fail closed BOTH outside AND inside an active fingerprint_epoch (EGM C1).
    from factoryline.import_context import _FINGERPRINT_EPOCH

    fake_epoch = SimpleNamespace(
        active=True,
        index=index,
        owned={tree},
        fingerprints={tree: fp},
        verified_seeds={tree: fp},
    )
    tok = _FINGERPRINT_EPOCH.set(fake_epoch)
    try:
        tree.body[0].name = "tampered"
        assert index._matches_snapshot(p, tree, src, digest) is False
    finally:
        _FINGERPRINT_EPOCH.reset(tok)

    # Uncomputed / forged disk-cache fingerprint must NOT be trusted by record_fresh_ast (EGM C1).
    src_u = b"def uncomputed(x):\n    return x\n"
    p_u = tmp_path / "u.py"
    p_u.write_bytes(src_u)
    dig_u = hashlib.sha256(src_u).hexdigest()
    tree_u = ast.parse(src_u)
    tree_u._oracle_source_sha256 = dig_u
    record_fresh_ast(tree_u, dig_u, "0" * 64)
    index_u = SourceSnapshotIndex(tmp_path, {p_u: tree_u}, {p_u: src_u}, {p_u: dig_u})
    tree_u.body[0].name = "tampered_u"
    assert index_u._matches_snapshot(p_u, tree_u, src_u, dig_u) is False

    # Monkeypatched ast.parse must fall back to _ast_matches_source.
    src2 = b"def helper2(x):\n    return x + 2\n"
    p2 = tmp_path / "m2.py"
    p2.write_bytes(src2)
    digest2 = hashlib.sha256(src2).hexdigest()
    tree2 = ast.parse(src2)
    tree2._oracle_source_sha256 = digest2
    fp2 = ic._uncached_structural_ast_fingerprint(tree2)
    record_fresh_ast(tree2, digest2, fp2)
    index2 = SourceSnapshotIndex(tmp_path, {p2: tree2}, {p2: src2}, {p2: digest2})
    calls = []
    orig_parse = ast.parse

    def tracked_parse(*a, **kw):
        calls.append(1)
        return orig_parse(*a, **kw)

    monkeypatch.setattr(ast, "parse", tracked_parse)
    assert index2._matches_snapshot(p2, tree2, src2, digest2) is True
    assert calls


def test_loop_can_exhaust_preserves_65_var_incomplete_finding(tmp_path):
    from factoryline.type_intent_hollow import loop_can_exhaust

    simple = ast.parse(
        "def f(xs):\n    out = []\n    for x in xs:\n        out.append(x)\n    return out\n"
    ).body[0]
    assert loop_can_exhaust(simple.body[1], simple) is False

    # 65-variable shift chain inside a loop MUST be allowed to run and emit SECURITY_AUDIT_INCOMPLETE!
    assigns = "\n".join(f"        v{i} = v{i - 1}" for i in range(65, 0, -1))
    chain_src = (
        "def f(xs, v0):\n"
        + "\n".join(f"    v{i} = 0" for i in range(1, 66))
        + "\n    for _ in xs:\n"
        + assigns
        + "\n    return v65\n"
    )
    tree = ast.parse(chain_src)
    fn = tree.body[0]
    loop_node = next(n for n in fn.body if isinstance(n, ast.For))
    assert loop_can_exhaust(loop_node, fn) is True
    p = tmp_path / "loop_exhaust.py"
    p.write_text(chain_src, encoding="utf-8")
    tree._oracle_source_lines = chain_src.splitlines()
    tree._oracle_source_sha256 = hashlib.sha256(chain_src.encode()).hexdigest()
    findings = audit._security_scan_tree(tmp_path, p, tree)
    assert any(
        f["code"] == "SECURITY_AUDIT_INCOMPLETE"
        and f.get("facts", {}).get("reason") == "loop_fixed_point_exhausted"
        for f in findings
    )


def test_release_tree_sidecars_preserves_cross_file_yaml_consumer_binding(tmp_path):
    from factoryline import audit_action_refs as aar
    from factoryline.type_intent_hollow import release_tree_sidecars

    (tmp_path / "consumer.py").write_text(
        "import yaml\ndef parse_it(raw):\n    return yaml.parse(raw, Loader=yaml.CSafeLoader)\n",
        encoding="utf-8",
    )
    (tmp_path / "reader.py").write_text(
        "import yaml\ndef read_it(raw):\n    return yaml.load(raw, Loader=yaml.CSafeLoader)\n",
        encoding="utf-8",
    )
    # Scanning consumer.py first and releasing its sidecars must not corrupt reader.py's cross-file YAML check.
    tree = ast.parse((tmp_path / "consumer.py").read_text(encoding="utf-8"))
    tree._security_calls_by_statement = {1: []}
    tree._security_flow_cache = {"heavy": True}
    release_tree_sidecars(tree)
    assert not hasattr(tree, "_security_flow_cache")
    assert hasattr(tree, "_security_calls_by_statement")

    res = aar.security_scan(audit, tmp_path, cache_enabled=False)
    assert not [f for f in res["findings"] if f["code"] == "SECURITY_UNSAFE_YAML"]


def test_provider_reachable_events_pure_capture_matches_and_preserves_predicates():
    from factoryline import _fresh_tree_index, audit_action_refs as aar

    src = (
        "import yaml\nunrelated = 1\nother = 2\nalias = yaml\nalias.SafeLoader = None\n"
    )
    tree = ast.parse(src)
    nodes, parents = _fresh_tree_index(tree)
    ns = SimpleNamespace(_resolved_ast_name=audit._resolved_ast_name)
    pure_ev, _ = aar.provider_reachable_events(
        nodes,
        parents,
        {"yaml": "yaml"},
        ns,
        capture=True,
        argument=False,
        pure_capture=True,
    )
    full_ev, _ = aar.provider_reachable_events(
        nodes,
        parents,
        {"yaml": "yaml"},
        ns,
        capture=True,
        argument=False,
        pure_capture=False,
    )
    assert len(pure_ev) < len(full_ev)
    assert any(isinstance(n, ast.Attribute) and n.attr == "SafeLoader" for n in pure_ev)
    assert all(n in full_ev for n in pure_ev)


def test_work_stealing_collect_scan_batches_fail_closed_on_worker_error(tmp_path):
    from concurrent.futures import Future
    from factoryline import credential_role_constructor_provider as crcp

    class _BoomPool:
        _max_workers = 1

        def submit(self, fn, chunk):
            fut = Future()
            fut.set_result(
                None
            )  # Worker reports invalid/failed chunk -> must fail closed!
            return fut

    p1, p2, p3, p4 = [tmp_path / f"f{i}.py" for i in range(4)]
    retained = {p: b"x = 1\n" for p in (p1, p2, p3, p4)}
    jobs = [(p, (), {}, {}, ast.parse("x = 1\n")) for p in (p1, p2, p3, p4)]
    chunks = [
        (tmp_path, retained, {}, False, {}, None, [(p1, (), {}, {}), (p2, (), {}, {})]),
        (tmp_path, retained, {}, False, {}, None, [(p3, (), {}, {}), (p4, (), {}, {})]),
    ]
    settled = []
    parts = crcp._collect_scan_batches(
        _BoomPool(),
        chunks,
        (jobs, lambda *a: (a[0], [], "audited"), retained),
        lambda c: None,
        lambda p, r: None,
        settled.append,
    )
    assert len(settled) == 1
    assert any(part is None for part in parts)


def test_loop_can_exhaust_catches_match_and_nested_for_bypasses(tmp_path):
    """Regression for EGM H1: ast.Match bindings and nested for-loops must never skip exhaustion."""
    from factoryline.type_intent_hollow import loop_can_exhaust

    # H1A: 65-variable shift chain using match/case bindings
    matches = "\n".join(
        f"        match v{i - 1}:\n            case v{i}:\n                pass"
        for i in range(65, 0, -1)
    )
    match_src = (
        "def f(xs, v0):\n"
        + "\n".join(f"    v{i} = 0" for i in range(1, 66))
        + "\n    for _ in xs:\n"
        + matches
        + "\n    return v65\n"
    )
    t_match = ast.parse(match_src)
    fn_m = t_match.body[0]
    loop_m = next(n for n in fn_m.body if isinstance(n, ast.For))
    assert loop_can_exhaust(loop_m, fn_m) is True

    # H1B: 65-variable shift chain using nested for-loops
    nested_fors = "\n".join(
        f"        for v{i} in v{i - 1}:\n            pass" for i in range(65, 0, -1)
    )
    nested_src = (
        "def f(xs, v0):\n"
        + "\n".join(f"    v{i} = ()" for i in range(1, 66))
        + "\n    for _ in xs:\n"
        + nested_fors
        + "\n    return v65\n"
    )
    t_nest = ast.parse(nested_src)
    fn_n = t_nest.body[0]
    loop_n = next(n for n in fn_n.body if isinstance(n, ast.For))
    assert loop_can_exhaust(loop_n, fn_n) is True
    p_n = tmp_path / "nested_exhaust.py"
    p_n.write_text(nested_src, encoding="utf-8")
    t_nest._oracle_source_lines = nested_src.splitlines()
    t_nest._oracle_source_sha256 = hashlib.sha256(nested_src.encode()).hexdigest()
    findings = audit._security_scan_tree(tmp_path, p_n, t_nest)
    assert any(
        f["code"] == "SECURITY_AUDIT_INCOMPLETE"
        and f.get("facts", {}).get("reason") == "loop_fixed_point_exhausted"
        for f in findings
    )


def test_dynamic_work_stealing_over_4_chunks_and_none_max_workers(tmp_path):
    """Regression for EGM L2/L6: exercises >4 chunks dynamic loop and _max_workers=None."""
    from concurrent.futures import Future
    from factoryline import credential_role_constructor_provider as crcp

    paths = [tmp_path / f"m{i}.py" for i in range(12)]
    retained = {p: f"x = {i}\n".encode() for i, p in enumerate(paths)}
    jobs = [(p, (), {}, {}, ast.parse(f"x = {i}\n")) for i, p in enumerate(paths)]
    chunks = [
        (
            tmp_path,
            retained,
            {},
            False,
            {},
            None,
            [(paths[2 * i], (), {}, {}), (paths[2 * i + 1], (), {}, {})],
        )
        for i in range(6)
    ]

    class _DynPool:
        _max_workers = 2

        def __init__(self):
            self.submitted = 0

        def submit(self, fn, chunk):
            self.submitted += 1
            fut = Future()
            fut.set_result(
                ([(item[0], (item[0], [], "audited")) for item in chunk[6]], None)
            )
            return fut

    pool = _DynPool()
    seen = []
    parts = crcp._collect_scan_batches(
        pool,
        chunks,
        (jobs, lambda *a: (a[0], [], "audited"), retained),
        lambda c: None,
        lambda p, r: seen.append(p),
        lambda pending: None,
    )
    assert len(parts) == 6 and all(part is not None for part in parts)
    assert sorted(seen) == sorted(paths)
    assert pool.submitted >= 1

    # _max_workers=None must fall back cleanly without TypeError
    class _NonePool(_DynPool):
        _max_workers = None

    parts2 = crcp._collect_scan_batches(
        _NonePool(),
        chunks,
        (jobs, lambda *a: (a[0], [], "audited"), retained),
        lambda c: None,
        lambda p, r: None,
        lambda pending: None,
    )
    assert len(parts2) == 6 and all(part is not None for part in parts2)


@pytest.mark.parametrize("sidecars", [False, True])
def test_security_dispatch_matches_full_walk_order_and_findings(sidecars):
    tree = ast.parse(
        "def run(value):\n"
        "    token: str = value\n"
        "    try:\n"
        "        output = eval(value)\n"
        "    except:\n"
        "        pass\n"
    )
    call = tree.body[0].body[1].body[0].value
    tree.body.append(ast.Expr(value=call))
    nodes = list(ast.walk(tree))
    call._security_supported_precondition = "stale"
    call._security_structural_values = {"stale"}
    targets = audit._reset_scan_tree_sidecars(tree, nodes, sidecars)
    assert targets == [
        node
        for node in nodes
        if isinstance(node, (ast.Call, ast.ExceptHandler, ast.Assign, ast.AnnAssign))
    ]
    assert targets.count(call) == 2
    assert not hasattr(call, "_security_supported_precondition")
    assert not hasattr(call, "_security_structural_values")

    def findings(items):
        return [
            hit
            for node in items
            for hit in audit._security_node_findings("demo.py", node, {}, {})
        ]

    expected = findings(nodes)
    assert expected and findings(targets) == expected


def test_fast_code_identity_sentinel_fallback_and_custom_inspect():
    """Regression for EGM M3: object() default falls back deterministically & honors inspect.getsource."""
    import inspect
    from factoryline.capability_evidence import fast_code_identity

    sentinel = object()

    def fn_with_sentinel(x=sentinel):
        return x

    calls = []

    class _CustomInspect:
        @staticmethod
        def getsource(fn):
            calls.append(fn.__name__)
            return inspect.getsource(fn)

    h1 = fast_code_identity([fn_with_sentinel], "extra", _CustomInspect, hashlib.sha256)
    assert calls == ["fn_with_sentinel"]
    h2 = fast_code_identity([fn_with_sentinel], "extra", inspect, hashlib.sha256)
    assert isinstance(h1, str) and isinstance(h2, str) and len(h2) == 64


def test_bounded_parents_survives_helper_epoch_across_lru_eviction(tmp_path):
    """Regression for EGM H4: >24-file analysis_batch with _BoundedParents must accept."""
    from factoryline import import_context as ic
    from factoryline.type_intent_hollow import _BoundedParents
    from factoryline.credential_role_constructor_provider import ClassChainMemo

    snaps, raw_map, inv = {}, {}, {}
    paths = []
    for i in range(28):
        p = tmp_path / f"mod_{i:02d}.py"
        src = f"import os\ndef f_{i}():\n    return os.name\n".encode("utf-8")
        p.write_bytes(src)
        dig = hashlib.sha256(src).hexdigest()
        t = ast.parse(src)
        t._oracle_source_sha256 = dig
        snaps[p], raw_map[p], inv[p] = t, src, dig
        paths.append(p)

    index = SourceSnapshotIndex(tmp_path, snaps, raw_map, inv)
    memo = ClassChainMemo(index, {}, {}, audit)
    with memo.analysis_batch() as batch:
        for p in paths:
            assert index.validate(p) is True
        assert isinstance(index.parents[paths[0]], _BoundedParents)
        # Exercise _captured_import_candidates across >24 files to force LRU eviction
        for p in paths:
            ic._captured_import_candidates(index, p, snaps[p], "os")
        assert len(index._parent_cache) <= 24
    assert batch.accepted is True


def test_module_paths_cache_copy_and_drift_detection(tmp_path):
    """module_paths() returns shallow copy and re-validates __init__.py on AST drift."""
    pkg = tmp_path / "src" / "mypkg"
    pkg.mkdir(parents=True)
    init_p = pkg / "__init__.py"
    mod_p = pkg / "sub.py"
    raw_i, raw_m = b"X = 1\n", b"Y = 2\n"
    init_p.write_bytes(raw_i)
    mod_p.write_bytes(raw_m)
    dig_i = hashlib.sha256(raw_i).hexdigest()
    dig_m = hashlib.sha256(raw_m).hexdigest()
    t_i, t_m = ast.parse(raw_i), ast.parse(raw_m)
    t_i._oracle_source_sha256 = dig_i
    t_m._oracle_source_sha256 = dig_m
    index = SourceSnapshotIndex(
        tmp_path,
        {init_p: t_i, mod_p: t_m},
        {init_p: raw_i, mod_p: raw_m},
        {init_p: dig_i, mod_p: dig_m},
    )
    m1 = index.module_paths()
    assert m1["src/mypkg/sub.py"] == mod_p
    assert m1["mypkg/sub.py"] == mod_p
    m1["injected.py"] = tmp_path / "evil.py"
    m2 = index.module_paths()
    assert "injected.py" not in m2 and m2["mypkg/sub.py"] == mod_p
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(SourceSnapshotIndex, "relative", lambda self, path: None)
        assert index.module_paths() is None
    assert index.module_paths() == m2
    extra = tmp_path / "mypkg" / "sub.py"
    index.snapshots[extra] = ast.parse(raw_m)
    assert index.module_paths()["mypkg/sub.py"] is None
    del index.snapshots[extra]
    assert index.module_paths() == m2
    # Mutate __init__.py bytes -> cached module_paths MUST revalidate and fail closed (None)
    index.source_bytes[init_p] = b"X = 999\n"
    assert index.module_paths() is None


def test_single_root_filter_requires_original_implementation(monkeypatch):
    """_silent_import rejects dotted/empty roots; _root_filter admits only proven single-root predicates."""
    from factoryline import (
        audit_action_refs as aar,
        finite_capture as fc,
        import_context as ic,
        review_audits as ra,
        review_integrity as ri,
    )
    from factoryline.review_audits import integrity

    assert ri._silent_import(object(), None, None, None, "") is False
    assert ri._silent_import(object(), None, None, None, "a.b") is False
    assert ri._silent_import(object(), None, None, None, 123) is False

    reader, resolver = ra._PROVIDER_READERS[0][0], ra._PROVIDER_READERS[1][0]

    def pure_arg(node):
        return True

    pure_arg._pure_provider_predicate = "test_yaml_only"
    pure_arg._only_provider_root = "yaml"
    assert (
        aar._root_filter(reader, resolver, pure_arg, None, "yaml", fc)
        is integrity._silent_import
    )
    assert (
        aar._root_filter(reader, resolver, pure_arg, None, "json", fc)
        is ic._foreign_source_silent
    )
    assert (
        aar._root_filter(reader, resolver, pure_arg, None, "yaml.safe", fc)
        is ic._foreign_source_silent
    )
    assert (
        aar._root_filter(reader, resolver, lambda n: True, None, "yaml", fc)
        is ic._foreign_source_silent
    )

    for helper in ("_provider_paths", "_provider_argument_escapes"):
        with monkeypatch.context() as changed:
            changed.setattr(fc, helper, lambda *a: None)
            assert (
                aar._root_filter(reader, resolver, pure_arg, None, "yaml", fc)
                is ic._foreign_source_silent
            )
    assert (
        aar._root_filter(reader, resolver, pure_arg, None, "yaml")
        is ic._foreign_source_silent
    )


def test_trim_scan_epoch_preserves_query_facts_nodes():
    """trim_scan_epoch keeps query_facts.nodes alive while capping secondary caches."""
    from types import SimpleNamespace
    from factoryline.worker_budget import _trim_scan_epoch

    qf = SimpleNamespace(
        nodes={1: ("n", "m")},
        waiting={"m": None},
        top_level={2: "m"},
        imports={"m": ()},
        bindings={i: i for i in range(9000)},
        bound_names={i: i for i in range(100)},
    )
    epoch = SimpleNamespace(
        query_facts=qf,
        provider_walks={i: i for i in range(80)},
        provider_parents={i: i for i in range(80)},
        provider_inputs={i: i for i in range(80)},
        provider_digests={i: i for i in range(80)},
        registry_syntax={i: i for i in range(80)},
    )
    _trim_scan_epoch(epoch)
    assert epoch.query_facts is qf
    assert qf.nodes == {1: ("n", "m")}
    assert qf.bindings == {}
    assert len(qf.bound_names) == 100
    assert epoch.provider_walks == {}
    assert epoch.provider_inputs == {}


@pytest.mark.parametrize("enroll", [False, True])
def test_native_sidecar_cleanup_matches_python(monkeypatch, enroll):
    from copy import deepcopy

    from factoryline import intent_quality, worker_budget

    native = worker_budget._ast_accelerator()
    if not hasattr(native, "clear_ast_sidecars"):
        pytest.skip("native cleanup unavailable")
    # Parser-owned operator and context singletons must never acquire test attributes.
    tree = deepcopy(ast.parse("def f(x):\n    return x + 1\n"))
    assert native.clear_ast_sidecars(tree, False) is True
    nodes = list(ast.walk(tree))
    for node in nodes:
        node._oracle_source_lines = ("source",)
        node._oracle_source_sha256 = "digest"
        node._keep = True
        for prefix in ("_oracle_", "_scan_", "_security_", "_implementation_", "_db_"):
            setattr(node, prefix + "cache", 1)
    before = [vars(node).copy() for node in nodes]
    monkeypatch.setattr(worker_budget, "_ast_accelerator", lambda: None)
    intent_quality._clear_analysis_sidecars(tree.body[0], enroll=enroll)
    expected = [vars(node).copy() for node in nodes]
    for node, attrs in zip(nodes, before):
        vars(node).clear()
        vars(node).update(attrs)
    assert native.clear_ast_sidecars(tree.body[0], enroll) is True
    assert [vars(node) for node in nodes] == expected


def test_native_sidecar_preflight_rejects_callbacks_before_mutation():
    from factoryline import intent_quality, worker_budget

    native = worker_budget._ast_accelerator()
    if not hasattr(native, "clear_ast_sidecars"):
        pytest.skip("native cleanup unavailable")
    tree = ast.parse("pass")
    tree._scan_cache = 1
    child = tree.body[0]

    class Detach:
        def __del__(self):
            tree.body.clear()

    child._security_cache = Detach()
    assert native.clear_ast_sidecars(tree, True) is False
    assert tree._scan_cache == 1
    intent_quality._clear_analysis_sidecars(tree, enroll=True)
    assert not tree.body and not hasattr(child, "_security_cache")
    assert child._scan_bound_names is None
    tree.body.append(tree)
    with pytest.raises(ValueError, match="cyclic"):
        native.clear_ast_sidecars(tree, True)


@pytest.mark.parametrize("replace", [False, True])
def test_native_sidecar_nested_finalizer_fails_closed(replace):
    from factoryline import intent_quality, worker_budget

    if not hasattr(worker_budget._ast_accelerator(), "clear_ast_sidecars"):
        pytest.skip("native cleanup unavailable")
    node = ast.Pass()

    class Detach:
        def __del__(self):
            if replace:
                node.__dict__ = {}
            else:
                node._security_injected = True

    node._scan_cache = [Detach()]
    with pytest.raises(ValueError, match="during cleanup"):
        intent_quality._clear_analysis_sidecars(node, enroll=True)


@pytest.mark.parametrize("enroll", [False, True])
@pytest.mark.parametrize("append", [False, True])
def test_native_sidecar_rejects_changed_tree_during_cleanup(enroll, append):
    from factoryline import intent_quality, worker_budget

    if not hasattr(worker_budget._ast_accelerator(), "clear_ast_sidecars"):
        pytest.skip("native cleanup unavailable")
    tree = ast.parse("pass")
    replacement = ast.Pass()
    replacement._scan_cache = 1

    class ChangeBody:
        def __del__(self):
            if append:
                tree.body.append(replacement)
            else:
                tree.body[0] = replacement

    tree._scan_cache = [ChangeBody()]
    with pytest.raises(ValueError, match="during cleanup"):
        intent_quality._clear_analysis_sidecars(tree, enroll=enroll)
    assert tree.body[-1] is replacement


def test_native_sidecar_oversized_layout_falls_back_before_mutation():
    from factoryline import intent_quality, worker_budget

    native = worker_budget._ast_accelerator()
    if not hasattr(native, "clear_ast_sidecars"):
        pytest.skip("native cleanup unavailable")
    tree = ast.parse("pass")
    tree._scan_cache = 1
    child = tree.body[0]
    vars(child).update({f"_scan_{index}": index for index in range(257)})
    assert native.clear_ast_sidecars(tree, True) is False
    assert tree._scan_cache == 1 and child._scan_256 == 256
    intent_quality._clear_analysis_sidecars(tree, enroll=True)
    assert not hasattr(tree, "_scan_cache") and not hasattr(child, "_scan_256")
    assert child._scan_bound_names is None


def test_optional_ast_walk_index_and_fingerprint_parity(monkeypatch):
    """Preserve ordered nodes, parent identity and fingerprints with and without the optional backend."""
    import factoryline as fl
    from factoryline import import_context as ic, worker_budget as wb

    cases = [
        ast.parse("def f(x, y=1):\n    return [x + y, {'a': None, 'b': True}]\n"),
        ast.parse("def g():\n    pass\n    return\n"),
    ]
    m_const = ast.parse("x = 1")
    m_const.body[0].value = ast.Constant(
        value=ast.Name(id="y", ctx=ast.Load()),
        lineno=1,
        col_offset=4,
        end_lineno=1,
        end_col_offset=5,
    )
    cases.append(m_const)
    m_fields = ast.parse("x = 1")
    m_fields._fields = ("body", "extra")
    m_fields.extra = ast.Name(id="z", ctx=ast.Load())
    cases.append(m_fields)

    class _ListSub(list):
        pass

    m_sub = ast.parse("x = 1")
    m_sub.body = _ListSub(m_sub.body)
    cases.append(m_sub)

    for tree in cases:
        monkeypatch.setattr(wb, "_NATIVE_ACCEL_FAILED", "force_py")
        py_walk = fl.fast_ast_nodes(tree)
        py_idx = fl._fresh_tree_index(tree)
        py_fp = ic._uncached_structural_ast_fingerprint(tree)

        monkeypatch.setattr(wb, "_NATIVE_ACCEL_FAILED", None)
        rs_walk = fl.fast_ast_nodes(tree)
        rs_idx = fl._fresh_tree_index(tree)
        rs_fp = ic._uncached_structural_ast_fingerprint(tree)

        assert fl.fast_ast_nodes(tree, limit=len(py_walk)) == py_walk
        assert fl.fast_ast_nodes(tree, limit=len(py_walk) - 1) is None
        assert len(py_walk) == len(rs_walk)
        assert all(a is b for a, b in zip(py_walk, rs_walk))
        assert len(py_idx[0]) == len(rs_idx[0]) and py_idx[1] == rs_idx[1]
        assert py_fp == rs_fp
        assert wb._NATIVE_ACCEL_FAILED is None

    # Cyclic AST must raise ValueError without tripping _NATIVE_ACCEL_FAILED
    m_cyc = ast.parse("x = 1")
    m_cyc.body.append(m_cyc)
    monkeypatch.setattr(wb, "_NATIVE_ACCEL_FAILED", None)
    with pytest.raises(ValueError, match="cyclic"):
        ic._uncached_structural_ast_fingerprint(m_cyc)
    assert wb._NATIVE_ACCEL_FAILED is None

    # Monkeypatched ast.walk must bypass native acceleration cleanly
    walk_calls = []
    orig_walk = ast.walk
    monkeypatch.setattr(ast, "walk", lambda t: (walk_calls.append(1), orig_walk(t))[1])
    fl.fast_ast_nodes(ast.parse("a = 1"))
    assert walk_calls == [1]


def test_missing_accelerator_is_probed_once_and_bad_results_recomputed(monkeypatch):
    import factoryline as fl
    import sys
    from types import SimpleNamespace
    from factoryline import worker_budget as wb, import_context as ic

    tree = ast.parse("def choose(x):\n    return x + 1\n")
    expected = list(ast.walk(tree))
    digest = ic._py_structural_ast_fingerprint(tree)
    calls = []
    monkeypatch.delitem(sys.modules, "_cf_fast", raising=False)
    monkeypatch.setattr(wb, "_AST_MODULE", object())
    monkeypatch.setattr(wb, "_NATIVE_ACCEL_FAILED", None)
    monkeypatch.setattr(
        wb, "_native_mod", lambda: calls.append(1) or sys.modules.get("_cf_fast")
    )
    for _ in range(3):
        assert fl.fast_ast_nodes(tree) == expected
    assert calls == [1]
    bad = SimpleNamespace(
        fast_ast_nodes=lambda *args: (True, []),
        fast_tree_index=lambda tree: ((), {}),
        structural_ast_fingerprint=lambda *args: "invalid",
    )
    monkeypatch.setitem(sys.modules, "_cf_fast", bad)
    assert fl.fast_ast_nodes(tree) == expected
    assert wb._NATIVE_ACCEL_FAILED == "ValueError"
    monkeypatch.setattr(wb, "_NATIVE_ACCEL_FAILED", None)
    assert fl._fresh_tree_index(tree)[0] == tuple(expected)
    assert wb._NATIVE_ACCEL_FAILED == "ValueError"
    monkeypatch.setattr(wb, "_NATIVE_ACCEL_FAILED", None)
    assert ic._uncached_structural_ast_fingerprint(tree) == digest
    assert wb._NATIVE_ACCEL_FAILED == "ValueError"


def test_snapshot_requires_computed_fingerprint_and_rechecks_mutations():
    from types import SimpleNamespace
    from factoryline import import_context as fp, type_intent_hollow as hollow

    raw = b"x = 1"
    tree = ast.parse(raw)
    digest = "source"
    tree._oracle_source_sha256 = digest
    index = SimpleNamespace(bounded=True, inventory={"a.py": digest})
    compute = fp._py_structural_ast_fingerprint
    hollow.record_fresh_ast(tree, digest, "unverified")
    assert not hollow.fresh_ast_matches(tree, digest, index, None, compute)
    fingerprint = compute(tree)
    hollow.mark_computed_fp(tree, fingerprint)
    hollow.record_fresh_ast(tree, digest, fingerprint)
    assert hollow.fresh_ast_matches(tree, digest, index, None, compute)
    assert not hollow.fresh_ast_matches(tree, "other", index, None, compute)

    def reject(raw, tree):
        return False

    args = (
        index,
        "a.py",
        tree,
        raw,
        digest,
        ast.parse,
        reject,
        reject,
        fp,
        fp.structural_ast_fingerprint,
    )
    assert hollow.snapshot_tree_matches(*args)
    tree.body[0].value.value = 2
    assert not hollow.snapshot_tree_matches(*args)
    index.inventory.clear()
    assert not hollow.snapshot_tree_matches(*args)


def test_native_ast_contracts_and_repeated_parent_order(monkeypatch):
    from types import SimpleNamespace
    from factoryline import worker_budget as wb

    tree = ast.parse("a + b")
    expr = tree.body[0].value
    expr.right = expr.left
    parents = {}
    nodes = wb.walk_with_parents(tree, parents)
    assert nodes == list(ast.walk(tree))
    assert parents[id(expr.left)] is expr
    assert parents[id(expr.left.ctx)] is expr.left
    other = ast.parse("a + b")
    other_expr = other.body[0].value
    other_expr.right.ctx = other_expr.left.ctx
    wb.walk_with_parents(other, parents)
    assert parents[id(other_expr.left.ctx)] is other_expr.right
    module = SimpleNamespace(
        clear_ast_sidecars=lambda tree, enroll: True,
        fast_ast_nodes=lambda tree, limit: (True, nodes),
    )
    monkeypatch.setattr(wb, "_ast_accelerator", lambda: module)
    monkeypatch.setattr(wb, "_NATIVE_ACCEL_FAILED", None)
    assert wb.native_clear_sidecars(tree, False)
    assert wb.native_ast_result("fast_ast_nodes", tree, len(nodes)) is nodes
    assert wb.native_ast_result("fast_ast_nodes", tree, 1) is None
    assert wb._NATIVE_ACCEL_FAILED == "ValueError"
    monkeypatch.setattr(ast, "walk", lambda tree: iter(()))
    assert not wb.native_clear_sidecars(tree, False)
