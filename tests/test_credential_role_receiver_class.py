"""Regression coverage for credential role receiver class, credential role field origin, credential role getter consumers."""

import ast
import hashlib
from types import SimpleNamespace

import pytest

from factoryline import review_audits as audit
from factoryline import review_integrity as integrity
from factoryline.credential_endpoint_admission import session_factory_witness
from factoryline.credential_role_constructor_provider import (
    SourceSnapshotIndex,
    declaration_fact,
    declared_origins,
)
from factoryline.credential_role_method_use_getter_audit import (
    candidate_getter_fields,
    exact_local_receiver_relation,
    getter_consumer_role,
    resolve_declared_field_origin,
)
from factoryline.credential_role_paths import (
    endpoint_role_evidence,
    fallback_method,
    forwarding_definition,
    method_url_hops,
    session_request_context,
)
from factoryline.review_integrity import bind_source_call


class _Audit:
    @staticmethod
    def _name(node):
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return f"{_Audit._name(node.value)}.{node.attr}"
        return ""


def _context(tmp_path, source):
    path = tmp_path / "client.py"
    raw = source.encode()
    digest = hashlib.sha256(raw).hexdigest()
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    class_nodes = {
        (path, node.name): node for node in tree.body if isinstance(node, ast.ClassDef)
    }
    literal = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "ACCESS_TOKEN_URL"
            for target in node.targets
        )
    )
    member = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and node.attr == "ACCESS_TOKEN_URL"
    )
    call = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "endpoint"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "self"
    )
    receiver_call = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "endpoint"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "backend"
    )
    trace = [_row(path, digest, literal, "declared_literal")]
    trace.extend(
        [
            _row(path, digest, member, "declared_member_read"),
            _row(path, digest, call, "method_call"),
        ]
    )
    nodes = {_key(row): node for row, node in zip(trace, [literal, member, call])}
    fields = candidate_getter_fields([trace], nodes, index)
    run_function = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "run"
    )
    constructor_receiver = next(
        node
        for node in ast.walk(run_function)
        if isinstance(node, ast.Call) and node is receiver_call
    ).func.value
    return path, index, class_nodes, fields, constructor_receiver


def _row(path, digest, node, role):
    return {
        "path": "client.py",
        "line": node.lineno,
        "column": node.col_offset,
        "end_line": node.end_lineno,
        "end_column": node.end_col_offset,
        "source_sha256": digest,
        "role": role,
    }


def _key(row):
    return tuple(
        row.get(name)
        for name in (
            "path",
            "line",
            "column",
            "end_line",
            "end_column",
            "source_sha256",
            "role",
        )
    )


_BASE = """
class Client:
    ACCESS_TOKEN_URL = "https://provider.example/token"
    def endpoint(self):
        return self.ACCESS_TOKEN_URL
    def uses_endpoint(self):
        return self.endpoint()
    def run(self):
        backend = Client()
        return backend.endpoint()
"""


def _linked(tmp_path, source=_BASE):
    path, index, class_nodes, fields, receiver = _context(tmp_path, source)
    related = {(path, "Client")}
    return (
        exact_local_receiver_relation(
            path,
            receiver,
            "endpoint",
            index,
            {path: {}},
            class_nodes,
            _Audit(),
            related,
            fields,
        )
        == "LINKED"
    )


def _relation(tmp_path, source):
    path, index, class_nodes, fields, receiver = _context(tmp_path, source)
    return exact_local_receiver_relation(
        path,
        receiver,
        "endpoint",
        index,
        {path: {}},
        class_nodes,
        _Audit(),
        {(path, "Client")},
        fields,
    )


def test_unique_constructor_and_exact_field_origin_link(tmp_path):
    assert _linked(tmp_path)


@pytest.mark.parametrize(
    "source",
    [
        _BASE.replace(
            "        backend = Client()",
            "        if True:\n            backend = Client()",
        ),
        _BASE.replace(
            "        return backend.endpoint()",
            "        backend = Client()\n        return backend.endpoint()",
        ),
        _BASE.replace(
            "class Client:\n",
            "class Client:\n    __new__ = lambda cls: object()\n",
        ),
        _BASE.replace(
            "        backend = Client()",
            "        Client = object\n        backend = Client()",
        ),
        _BASE.replace(
            "        backend = Client()",
            "        backend = Client()\n        backend = object()",
        ),
        _BASE + "\nClient = object\n",
    ],
)
def test_unresolved_local_constructor_shapes_stay_unlinked(tmp_path, source):
    assert not _linked(tmp_path, source)


def test_subclass_override_with_distinct_literal_origin_is_not_linked(tmp_path):
    source = (
        _BASE.replace(
            "        backend = Client()",
            "        backend = Child()",
        )
        + """
class Child(Client):
    ACCESS_TOKEN_URL = "https://other.example/token"
"""
    )
    assert not _linked(tmp_path, source)


def test_exact_other_receiver_with_inherited_getter_is_unrelated(tmp_path):
    source = (
        _BASE.replace("        backend = Client()", "        backend = Other()")
        + """\nclass Other(Client):
    ACCESS_TOKEN_URL = "https://other.example/token"
"""
    )
    assert _relation(tmp_path, source) == "UNRELATED"


def test_candidate_subclass_getter_override_stays_unknown(tmp_path):
    source = (
        _BASE.replace("        backend = Client()", "        backend = Child()")
        + """\nclass Child(Client):
    ACCESS_TOKEN_URL = "https://other.example/token"
    def endpoint(self):
        return self.ACCESS_TOKEN_URL
"""
    )
    assert _relation(tmp_path, source) == "UNKNOWN"


@pytest.mark.parametrize(
    ("case_0", "case_1", "case_2"),
    [
        pytest.param(
            """\nclass Other(Client):
    ACCESS_TOKEN_URL = "https://other.example/token"
""",
            "UNRELATED",
            "        backend = Other()",
            id="test_setting_fallback_getter_classifies_exact_other_field_origin",
        ),
        pytest.param(
            """\nclass Child(Client):
    ACCESS_TOKEN_URL = "https://other.example/token"
    def endpoint(self):
        return self.setting('ACCESS_TOKEN_URL', self.ACCESS_TOKEN_URL)
""",
            "UNKNOWN",
            "        backend = Child()",
            id="test_setting_fallback_getter_override_stays_unknown",
        ),
    ],
)
def test_setting_fallback_getter(case_0, case_1, case_2, tmp_path):
    source = (
        _BASE.replace(
            "    def endpoint(self):",
            "    def setting(self, name, default):\n        return default\n"
            "    def endpoint(self):",
        )
        .replace(
            "        return self.ACCESS_TOKEN_URL",
            "        return self.setting('ACCESS_TOKEN_URL', self.ACCESS_TOKEN_URL)",
        )
        .replace("        backend = Client()", case_2)
        + case_0
    )
    assert _relation(tmp_path, source) == case_1


# --- Merged from test_credential_role_receiver_boundaries.py; test definitions and fixtures retained ---
"""Unknown receiver aliases, rebinding and scopes cannot establish HTTP identity."""


@pytest.mark.parametrize(
    "body",
    [
        "alias = session\n        alias.request = supplied\n"
        "        session.request('GET', endpoint)",
        "for item in items:\n            session.request('GET', endpoint)\n"
        "            session = supplied",
        "session.__dict__['request'] = supplied\n"
        "        session.request('GET', endpoint)",
        "session.__dict__.update(request=supplied)\n"
        "        session.request('GET', endpoint)",
        "def session():\n            pass\n        session.request('GET', endpoint)",
        "if condition:\n            class session:\n                pass\n"
        "        session.request('GET', endpoint)",
        "callback = lambda session: session.request('GET', endpoint)",
        "values = [session.request('GET', endpoint) for session in supplied]",
        "import supplied as session\n        session.request('GET', endpoint)",
        "match supplied:\n            case session:\n"
        "                session.request('GET', endpoint)",
        "match supplied:\n            case {**session}:\n"
        "                session.request('GET', endpoint)",
    ],
)
def test_receiver_binding_and_escape_boundaries(tmp_path, body):
    raw = (
        "def send():\n"
        "    with get_adapter().get_requests_session() as session:\n"
        f"        {body}\n"
    ).encode()
    assert _identity(tmp_path, raw) is False


def _identity(tmp_path, raw):
    path = tmp_path / "client.py"
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    call = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "request"
    )
    return session_request_context(call, index, path, {})


@pytest.mark.parametrize(
    "case_0",
    [
        pytest.param(
            "def send():\n"
            "    with get_adapter().get_requests_session() as session, "
            "other() as session:\n"
            "        session.request('GET', endpoint)\n",
            id="test_later_context_target_overwrite_is_unresolved",
        ),
        pytest.param(
            "async def send():\n"
            "    async with get_adapter().get_requests_session() as session:\n"
            "        session.request('GET', endpoint)\n",
            id="test_async_context_requires_a_separate_factory_contract",
        ),
        pytest.param(
            "with get_adapter().get_requests_session() as session:\n"
            "    from supplied import *\n"
            "    session.request('GET', endpoint)\n",
            id="test_module_star_import_can_replace_receiver",
        ),
    ],
)
def test_later_context_target_overwrite_is_unresolved_cases(case_0, tmp_path):
    raw = (case_0).encode()
    assert _identity(tmp_path, raw) is False


@pytest.mark.parametrize(
    "mutation",
    [
        "exec('session = supplied')",
        "globals()['session'] = supplied",
        "locals()['session'] = supplied",
        "vars()['session'] = supplied",
    ],
)
def test_module_dynamic_namespace_is_unresolved(tmp_path, mutation):
    raw = (
        "with get_adapter().get_requests_session() as session:\n"
        f"    {mutation}\n"
        "    session.request('GET', endpoint)\n"
    ).encode()
    assert _identity(tmp_path, raw) is False


# --- Merged from test_credential_role_object_identity.py; test definitions and fixtures retained ---
"""Lambda bodies are expressions and cannot be traversed as statement suites."""


@pytest.mark.parametrize(
    "expression, expected",
    [
        ("lambda: Client", True),
        ("lambda Client: Client", False),
        ("lambda: getattr(Client, 'FIELD')", True),
    ],
)
def test_lambda_lexical_origin_does_not_crash(tmp_path, expression, expected):
    path = tmp_path / "module.py"
    raw = f"class Client:\n    pass\ncallback = {expression}\n".encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    owner = tree.body[0]
    node = next(
        n
        for n in ast.walk(tree.body[1])
        if isinstance(n, ast.Name) and n.id == "Client"
    )
    result = declared_origins(path, node, index, {path: {}}, {(path, "Client"): owner})
    assert bool(result) is expected


# --- Merged from test_credential_session_forwarding.py; test definitions and fixtures retained ---


SOURCE = (
    "import functools\n"
    "class Adapter:\n"
    "    def factory(self):\n"
    "        import requests\n"
    "        session = requests.Session()\n"
    "        session.request = functools.partial(session.request, timeout=30)\n"
    "        return session\n"
)


def _input(tmp_path, source=SOURCE):
    path = tmp_path / "adapter.py"
    raw = source.encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    function = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef))
    return path, function, index, audit._module_security_aliases(tree)


def test_timeout_only_forwarder_preserves_slots_and_binds_every_hop(tmp_path):
    args = _input(tmp_path)
    witness = session_factory_witness(*args)
    assert witness["preserved_slots"] == ["method", "url", "auth", "headers"]
    assert witness["runtime_provider_identity"] == "UNASSESSED"
    assert witness["runtime_factory_dispatch"] == "UNASSESSED"
    assert len(witness["hops"]) == 4
    assert all(
        hop["source_sha256"] == args[2].inventory[args[0]]
        and hop["path"] == "adapter.py"
        for hop in witness["hops"]
    )


def test_unmodified_session_factory_has_three_hops(tmp_path):
    source = SOURCE.replace(
        "        session.request = functools.partial(session.request, timeout=30)\n", ""
    )
    assert len(session_factory_witness(*_input(tmp_path, source))["hops"]) == 3


@pytest.mark.parametrize(
    "replacement",
    [
        "functools.partial(session.request, url='other')",
        "functools.partial(session.request, auth=('u', 'secret'))",
        "functools.partial(session.request, 'POST', timeout=30)",
        "functools.partial(session.request, timeout=30, headers={})",
        "functools.partial(session.request, **options)",
        "functools.partial(*arguments, timeout=30)",
        "functools.partial(other.request, timeout=30)",
        "other.request",
        "opaque(session.request)",
    ],
)
def test_changed_slot_binding_or_unknown_forwarder_is_unresolved(tmp_path, replacement):
    source = SOURCE.replace(
        "functools.partial(session.request, timeout=30)", replacement
    )
    assert session_factory_witness(*_input(tmp_path, source)) is None


@pytest.mark.parametrize(
    "source",
    [
        SOURCE.replace("requests.Session()", "unknown.Session()"),
        SOURCE.replace("requests.Session()", "requests.Session(config)"),
        SOURCE.replace("return session", "return other"),
        SOURCE.replace("    def factory", "    @unknown\n    def factory"),
        SOURCE.replace("class Adapter:", "@unknown\nclass Adapter:"),
        SOURCE.replace("class Adapter:", "class Adapter(metaclass=Unknown):"),
        SOURCE + "    factory = replacement\n",
        SOURCE + "requests.Session = replacement\n",
        SOURCE + "functools.partial = replacement\n",
        SOURCE + "setattr(functools, 'partial', replacement)\n",
        SOURCE + "    if True:\n        def factory(self): return replacement\n",
        SOURCE + "    if True:\n        class factory: pass\n",
    ],
)
def test_unknown_factory_identity_or_mutation_cannot_be_canonical(tmp_path, source):
    assert session_factory_witness(*_input(tmp_path, source)) is None


def test_stale_or_forged_source_tree_cannot_supply_hops(tmp_path):
    path, function, index, aliases = _input(tmp_path)
    index.source_bytes[path] += b"# changed\n"
    assert session_factory_witness(path, function, index, aliases) is None
    path, function, index, aliases = _input(tmp_path)
    forged = next(
        n for n in ast.walk(ast.parse(SOURCE)) if isinstance(n, ast.FunctionDef)
    )
    assert session_factory_witness(path, forged, index, aliases) is None


# --- Merged from test_credential_role_transferred_field.py; test definitions and fixtures retained ---
"""A constructor-renamed value retains its identity in declared descendants."""


@pytest.mark.parametrize(
    "consumer,complete", [("opaque(self.url)", False), ("requests.get(self.url)", True)]
)
def test_descendant_of_client_field_consumer_role(tmp_path, consumer, complete):
    path = tmp_path / "app.py"
    raw = (
        "import requests\n"
        "class Client:\n"
        "    def __init__(self, endpoint):\n        self.url = endpoint\n"
        "    def send(self):\n        return requests.get(self.url)\n"
        "class DerivedClient(Client):\n"
        f"    def auth(self):\n        return {consumer}\n"
        "class Adapter:\n"
        "    client_class = Client\n"
        "    ACCESS_TOKEN_URL = 'https://appleid.apple.com/auth/token'\n"
        "    def get_client(self):\n"
        "        return self.client_class(self.ACCESS_TOKEN_URL)\n"
    ).encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    integrity.bind_security_call_scopes(tree)
    rows = endpoint_role_evidence(
        tmp_path,
        {path: tree},
        {path: {}},
        {path: raw},
        {path: digest},
        audit,
        integrity,
    )
    row = next(
        r for r in rows.values() if r["declaration"]["member"] == "ACCESS_TOKEN_URL"
    )
    assert bool(row["linked_unknown_uses"]) is not complete
    assert row["value_use_audit"]["state"] == ("COMPLETE" if complete else "INCOMPLETE")


def test_selected_subclass_does_not_link_unrelated_sibling_instance(tmp_path):
    path = tmp_path / "app.py"
    raw = (
        "import requests\n"
        "class Client:\n"
        "    def __init__(self, endpoint):\n        self.url = endpoint\n"
        "    def send(self):\n        return requests.get(self.url)\n"
        "class Selected(Client):\n    pass\n"
        "class Sibling(Client):\n"
        "    def auth(self):\n        return opaque(self.url)\n"
        "class Adapter:\n    client_class = Selected\n"
        "    ACCESS_TOKEN_URL = 'https://appleid.apple.com/auth/token'\n"
        "    def get_client(self):\n"
        "        return self.client_class(self.ACCESS_TOKEN_URL)\n"
    ).encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    integrity.bind_security_call_scopes(tree)
    rows = endpoint_role_evidence(
        tmp_path,
        {path: tree},
        {path: {}},
        {path: raw},
        {path: digest},
        audit,
        integrity,
    )
    row = next(
        r for r in rows.values() if r["declaration"]["member"] == "ACCESS_TOKEN_URL"
    )
    assert row["value_use_audit"]["state"] == "COMPLETE"
    assert not row["linked_unknown_uses"]


def _index(tmp_path, files):
    root = tmp_path.resolve()
    snapshots, raw, inventory, paths = {}, {}, {}, {}
    for name, source in files.items():
        path = root / name
        data = source.encode()
        digest = hashlib.sha256(data).hexdigest()
        tree = ast.parse(data)
        tree._oracle_source_sha256 = digest
        snapshots[path], raw[path], inventory[path], paths[name] = (
            tree,
            data,
            digest,
            path,
        )
    return SourceSnapshotIndex(root, snapshots, raw, inventory), paths


def _chain(index, path, names):
    tree = index.snapshots[path]
    classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
    return [(path, name, classes[name]) for name in names]


def _origin(tmp_path, child, base, member="ENDPOINT"):
    index, paths = _index(tmp_path, {"classes.py": child + base})
    path = paths["classes.py"]
    return resolve_declared_field_origin(
        _chain(index, path, ["Child", "Base"]), member, index
    )


def test_inherited_field_returns_only_bound_declaration_identity(tmp_path):
    result = _origin(
        tmp_path,
        "class Child(Base):\n    pass\n",
        'class Base:\n    ENDPOINT = "hidden"\n',
    )
    assert result["state"] == "EXACT"
    assert result["origin"]["path"] == "classes.py"
    assert result["origin"]["span"][0] == 4
    assert len(result["origin"]["source_sha256"]) == 64
    assert "hidden" not in repr(result)


def test_child_override_has_distinct_origin(tmp_path):
    child = 'class Child(Base):\n    ENDPOINT = "child-value"\n'
    base = 'class Base:\n    ENDPOINT = "base-value"\n'
    result = _origin(tmp_path, child, base)
    assert result["state"] == "EXACT"
    assert result["origin"]["span"][0] == 2
    assert "value" not in repr(result)


def test_none_literal_has_source_identity_without_exposing_value(tmp_path):
    index, paths = _index(
        tmp_path,
        {"classes.py": "class Child:\n    ENDPOINT = None\n"},
    )
    path = paths["classes.py"]
    result = resolve_declared_field_origin(
        _chain(index, path, ["Child"]), "ENDPOINT", index
    )
    assert result["state"] == "EXACT"
    assert result["origin"]["span"][0] == 2
    assert set(result["origin"]) == {"path", "span", "source_sha256"}


@pytest.mark.parametrize(
    ("case_0", "case_1", "case_2"),
    [
        pytest.param(
            'class Child(Base):\n    ENDPOINT = "one"\n    ENDPOINT = "two"\n',
            'class Child(Base):\n    if flag:\n        ENDPOINT = "one"\n',
            "class Child(Base):\n    ENDPOINT = make_endpoint()\n",
            id="test_duplicate_conditional_or_dynamic_binding_is_unknown",
        ),
        pytest.param(
            'class Child(Base):\n    def update(self):\n        self.ENDPOINT = "new"\n',
            'class Child(Base):\n    def update(self):\n        setattr(self, "ENDPOINT", "new")\n',
            "class Child(Base):\n    def __getattribute__(self, name):\n        return super().__getattribute__(name)\n",
            id="test_instance_mutation_and_reflection_block_inherited_origin",
        ),
    ],
)
def test_duplicate_conditional_or_dynamic_binding_is_unknown_cases(
    case_0, case_1, case_2, tmp_path
):
    cases = (
        case_0,
        case_1,
        case_2,
    )
    for child in cases:
        result = _origin(tmp_path, child, 'class Base:\n    ENDPOINT = "base"\n')
        assert result["state"] == "UNKNOWN"


def test_stale_source_cannot_return_origin(tmp_path):
    source = 'class Child(Base):\n    pass\nclass Base:\n    ENDPOINT = "base"\n'
    index, paths = _index(tmp_path, {"classes.py": source})
    path = paths["classes.py"]
    index.source_bytes[path] += b"\n"
    result = resolve_declared_field_origin(
        _chain(index, path, ["Child", "Base"]), "ENDPOINT", index
    )
    assert result["state"] == "UNKNOWN"
    assert result["reason"] == "class_source_unbound"


class _field_Audit:
    @staticmethod
    def _name(node):
        return ast.unparse(node)

    @staticmethod
    def _module_security_aliases(tree):
        aliases = {}
        for node in tree.body:
            if isinstance(node, ast.Import):
                for item in node.names:
                    aliases[item.asname or item.name.split(".")[0]] = item.name
            elif isinstance(node, ast.ImportFrom):
                for item in node.names:
                    aliases[item.asname or item.name] = f"{node.module}.{item.name}"
        return aliases


def _snapshot(tmp_path, source):
    path = (tmp_path / "client.py").resolve()
    raw = source.encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(
        tmp_path.resolve(), {path: tree}, {path: raw}, {path: digest}
    )
    aliases = {path: _field_Audit._module_security_aliases(tree)}
    return index, tree, path, aliases


def test_member_return_requires_verified_self_receiver(tmp_path):
    source = """import requests
class Client:
    ENDPOINT = "https://service.example/token"
    def endpoint(self):
        return self.ENDPOINT
    def send(self, other):
        self = other
        return requests.request("GET", self.endpoint())
"""
    index, tree, path, aliases = _snapshot(tmp_path, source)
    declaration = tree.body[1].body[0]
    fact = declaration_fact(index, path, declaration)
    sink = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "request"
    )
    classes = {(path, n.name): n for n in tree.body if isinstance(n, ast.ClassDef)}
    hops = method_url_hops(
        fact,
        path,
        sink,
        sink.args[1],
        index,
        {path: {}},
        classes,
        aliases,
        _field_Audit(),
        SimpleNamespace(bind_source_call=bind_source_call),
    )
    assert hops is None


def test_mutated_typing_provider_does_not_support_cast_flow(tmp_path):
    source = """import requests
import typing
def replacement(*args):
    return "unrelated"
typing.cast = replacement
class Client:
    ENDPOINT = "https://service.example/token"
    def endpoint(self):
        return typing.cast(str, self.ENDPOINT)
    def dispatch(self, url):
        return requests.request("GET", url)
    def send(self):
        return self.dispatch(self.endpoint())
"""
    index, tree, path, aliases = _snapshot(tmp_path, source)
    fact = declaration_fact(index, path, tree.body[-1].body[0])
    sink = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "request"
    )
    classes = {(path, n.name): n for n in tree.body if isinstance(n, ast.ClassDef)}
    assert (
        method_url_hops(
            fact,
            path,
            sink,
            sink.args[1],
            index,
            {path: {}},
            classes,
            aliases,
            _field_Audit(),
            SimpleNamespace(bind_source_call=bind_source_call),
        )
        is None
    )


def test_forwarder_rejects_finally_and_normal_handler_replacement(tmp_path):
    for replacement in (
        "        finally:\n            return None\n",
        "        except ValueError:\n            if condition:\n                raise\n            return None\n",
    ):
        source = """import functools
def transparent(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except ValueError:
            raise
    return wrapper
""".replace("        except ValueError:\n            raise\n", replacement)
        index, tree, path, _ = _snapshot(tmp_path, source)
        decorator = ast.Name("transparent", ast.Load())
        assert (
            forwarding_definition(
                path, decorator, index, {path: {"transparent": (path, "transparent")}}
            )
            is None
        )


def test_strategy_fallback_rejects_rebinding_and_control_flow(tmp_path):
    base = """def setting(self, name, default=None, backend=None):
    names = [name, name]
    if backend:
        names.insert(0, name)
    for value in names:
        try:
            return self.get_setting(value)
        except (AttributeError, KeyError):
            pass
    return default
"""
    variants = (
        base.replace(
            "    return default\n", "    default = None\n    return default\n"
        ),
        base.replace("names = [name, name]", "names = [opaque(default), name]"),
        base.replace(
            "    if backend:\n        names.insert(0, name)\n",
            "    if backend:\n        names.insert(0, opaque(default))\n",
        ),
        base.replace(
            "    if backend:\n        names.insert(0, name)\n",
            '    if backend:\n        names.insert(0, name)\n    else:\n        names[0] = "other"\n',
        ),
        base.replace(
            "        except (AttributeError, KeyError):\n            pass\n",
            '        except (AttributeError, KeyError):\n            pass\n        finally:\n            return "other"\n',
        ),
    )
    for source in variants:
        function = ast.parse(source).body[0]
        assert fallback_method(function) is None


def test_cast_and_format_alias_returns_keep_the_exact_endpoint_callsite(tmp_path):
    for label, imports, returned in (
        ("cast", "import typing", "typing.cast(str, alias)"),
        ("format", "", "alias.format(**{})"),
    ):
        root = tmp_path / label
        root.mkdir()
        source = f"""{imports}
import requests
class Client:
    ENDPOINT = "https://service.example/token"
    def identity(self, value):
        alias = value
        return {returned}
    def send(self):
        return requests.request("GET", self.identity(self.ENDPOINT))
"""
        index, tree, path, aliases = _snapshot(root, source)
        owner = next(node for node in tree.body if isinstance(node, ast.ClassDef))
        fact = declaration_fact(index, path, owner.body[0])
        sink = next(
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "request"
        )
        classes = {(path, owner.name): owner}
        hops = method_url_hops(
            fact,
            path,
            sink,
            sink.args[1],
            index,
            {path: {}},
            classes,
            aliases,
            _field_Audit(),
            SimpleNamespace(bind_source_call=bind_source_call),
        )
        assert hops and any(row["role"] == "declared_member_read" for row in hops)


"""Real AST role derivation with clean, mixed-auth and unresolved-use controls."""


ENDPOINT = "https://appleid.apple.com/auth/token"


def _roles(tmp_path, extra=""):
    path = tmp_path / "client.py"
    raw = (
        "import requests\n"
        "class Client:\n"
        f"    ACCESS_TOKEN_URL = {ENDPOINT!r}\n"
        "    def send(self):\n"
        "        return requests.get(self.ACCESS_TOKEN_URL)\n" + extra
    ).encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    integrity.bind_security_call_scopes(tree)
    rows = endpoint_role_evidence(
        tmp_path,
        {path: tree},
        {path: {}},
        {path: raw},
        {path: digest},
        audit,
        integrity,
    )
    return rows["client.py", 3, "ACCESS_TOKEN_URL"]


def test_direct_endpoint_role_has_complete_declared_value_audit(tmp_path):
    row = _roles(tmp_path)
    assert row["url_witnesses"]
    assert row["value_use_audit"]["state"] == "COMPLETE"
    assert not row["linked_unknown_uses"]


def test_known_password_use_is_retained_separately(tmp_path):
    row = _roles(
        tmp_path,
        "    def login(self):\n"
        "        return requests.get('https://example.test', "
        "auth=('user', self.ACCESS_TOKEN_URL))\n",
    )
    assert row["known_auth_uses"]


@pytest.mark.parametrize(
    "statement",
    [
        "consume(self.ACCESS_TOKEN_URL)",
        "self.ACCESS_TOKEN_URL = replacement",
        "getattr(self, field_name)",
        "getattr(self, 'ACCESS_TOKEN_URL')",
        "self.__dict__['ACCESS_TOKEN_URL'] = replacement",
        "requests.get(self.ACCESS_TOKEN_URL, auth=opaque(self.ACCESS_TOKEN_URL))",
        "alias = self.ACCESS_TOKEN_URL\n        consume(alias)",
    ],
)
def test_unresolved_or_mutated_member_cannot_pass_use_audit(tmp_path, statement):
    row = _roles(tmp_path, f"    def other(self):\n        {statement}\n")
    assert row["linked_unknown_uses"]
    assert row["value_use_audit"]["state"] == "INCOMPLETE"


@pytest.mark.parametrize(
    "statement",
    [
        "getattr(Client, 'ACCESS_TOKEN_URL')",
        "vars(Client)['ACCESS_TOKEN_URL']",
        "Client.__dict__['ACCESS_TOKEN_URL']",
    ],
)
def test_external_reflection_retains_unknown_value_use(tmp_path, statement):
    row = _roles(tmp_path, f"\nconsume({statement})\n")
    assert row["linked_unknown_uses"]
    assert row["value_use_audit"]["state"] == "INCOMPLETE"


def test_descendant_credential_use_cannot_be_omitted(tmp_path):
    row = _roles(
        tmp_path,
        "class Child(Client):\n    pass\n"
        "requests.get('https://example.test', auth=('user', Child.ACCESS_TOKEN_URL))\n",
    )
    assert row["known_auth_uses"]


def test_alias_used_as_url_and_elsewhere_is_incomplete(tmp_path):
    row = _roles(
        tmp_path,
        "    def other(self):\n"
        "        url = self.ACCESS_TOKEN_URL\n"
        "        requests.request('GET', url)\n"
        "        consume(url)\n",
    )
    assert row["linked_unknown_uses"]
    assert row["value_use_audit"]["state"] == "INCOMPLETE"


def _proof(tmp_path, source):
    path = tmp_path / "sample.py"
    raw = source.encode()
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    integrity.bind_security_call_scopes(tree)
    index = SourceSnapshotIndex(
        tmp_path, {path: tree}, {path: raw}, {path: tree._oracle_source_sha256}
    )
    node = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and n.attr == "endpoint"
    )
    return getter_consumer_role(node, index, path, audit)


@pytest.mark.parametrize(
    "source",
    [
        "import responses\nresponses.add('POST', client.endpoint())",
        "import responses as r\nr.replace('POST', url=client.endpoint())",
        "from responses import add\nadd('POST', url=client.endpoint())",
        "import responses\nresponses.get(client.endpoint())",
        "import responses\nresponses.add(responses.POST, client.endpoint())",
        "import requests\nrequests.request('GET', url=client.endpoint())",
        "import requests\nrequests.post(client.endpoint(), data={'value': 'x'})",
        "assert client.endpoint() == 'https://appleid.apple.com/auth/token'",
        "import responses\nx = responses.calls[0].request.url == client.endpoint()",
        "import responses\nx = next(c for c in responses.calls if c.request.url == client.endpoint())",
        "import responses\nx = next(c for c in responses.calls if c.request.url.startswith(client.endpoint()))",
        "import responses\nfrom typing import cast\nx = next(c for c in responses.calls if cast('str', c.request.url).startswith(client.endpoint()))",
    ],
)
def test_exact_getter_result_url_use_is_not_an_origin_witness(tmp_path, source):
    proof = _proof(tmp_path, source)
    assert proof and proof["role"].startswith("verified_url_")
    assert proof["source_sha256"] == hashlib.sha256(source.encode()).hexdigest()
    assert "origin" not in proof and "credential_safety" not in proof


@pytest.mark.parametrize(
    "source",
    [
        "import responses\nresponses.add('GET', 'https://other.test', body=client.endpoint())",
        "import requests\nrequests.get('https://other.test', auth=client.endpoint())",
        "import requests\nrequests.get('https://other.test', headers={'Authorization': client.endpoint()})",
        "import responses\nresponses.add('GET', client.endpoint(), url='https://other.test')",
        "import responses\nresponses.add('GET', client.endpoint(), **options)",
        "import responses\nresponses.add(*methods, url=client.endpoint())",
        "import responses\nresponses.add = opaque\nresponses.add('GET', client.endpoint())",
        "import responses\ndef test(responses):\n    responses.add('GET', client.endpoint())",
        "def test():\n    import responses as r\n    r.add = opaque\n    r.add('GET', client.endpoint())",
        "import responses\nresponses.add('GET', opaque(client.endpoint()))",
        "import responses\nresponses.add('GET', client.endpoint(secret()))",
        "import responses\nx = foreign.request.url == client.endpoint()",
        "import responses\nx = next(c for c in other_calls if c.request.url == client.endpoint())",
        "import responses\nx = next(c for c in responses.calls for c in foreign if c.request.url == client.endpoint())",
        "import responses\nx = next(c for c in responses.calls if (lambda c: c.request.url == client.endpoint())(foreign))",
        "import responses\nfrom typing import cast\ncast = opaque\nx = next(c for c in responses.calls if cast('str', c.request.url).startswith(client.endpoint()))",
        "assert client.endpoint() == supplied_password",
        "assert client.endpoint() == 'https://private.test/credential'",
        "opaque(client.endpoint())",
        "responses.add('GET', client.endpoint())\nimport responses",
        "def test():\n    r.add('GET', client.endpoint())\n    import responses as r",
        "x = responses.calls[0].request.url == client.endpoint()\nimport responses",
        "def test():\n    x = r.calls[0].request.url == client.endpoint()\n    import responses as r",
        "import responses\nresponses.calls[0].request.url = secret\nx = responses.calls[0].request.url == client.endpoint()",
        "import responses\nresponses.calls.append(foreign)\nx = responses.calls[0].request.url == client.endpoint()",
        "import responses\nsaved = responses.calls\nmutate(saved)\nx = responses.calls[0].request.url == client.endpoint()",
        "import responses\nx = next(c for c in responses.calls if mutate(c) or c.request.url == client.endpoint())",
        "import responses\nx = next(c for c in responses.calls if setattr(c.request, 'url', secret) or c.request.url == client.endpoint())",
        "import responses\nsaved=next(c for c in responses.calls)\nsaved.request.url=secret\nx=next(c for c in responses.calls if c.request.url==client.endpoint())",
        "import responses\nsaved=[c for c in responses.calls]\nsaved[0].request.url=secret\nx=next(c for c in responses.calls if c.request.url==client.endpoint())",
        "import responses\nsaved=next(c for c in responses.calls)\nsaved.request.__dict__['url']=secret\nx=next(c for c in responses.calls if c.request.url==client.endpoint())",
        "import responses\nsaved=next(c for c in responses.calls)\nsaved.request.__setattr__('url',secret)\nx=next(c for c in responses.calls if c.request.url==client.endpoint())",
        "import responses\nd={c: 1 for c in responses.calls}\nx=responses.calls[0].request.url==client.endpoint()",
    ],
)
def test_auth_opaque_ambiguous_or_mutated_consumer_stays_unknown(tmp_path, source):
    assert _proof(tmp_path, source) is None


def test_provider_check_cache_is_local_profile_bound_and_freshly_validated(
    tmp_path, monkeypatch
):
    from factoryline import credential_role_method_use_getter_audit as consumer
    from factoryline.credential_role_constructor_provider import ClassChainMemo

    path = tmp_path / "sample.py"
    raw = b"import responses\nresponses.add('GET', 'https://example.test')\n"
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(tmp_path, {path: tree}, {path: raw}, {path: digest})
    assert index.validate(path)
    index.class_chain_memo = ClassChainMemo(index, {path: {}}, {}, audit)
    checked, original = [], consumer._provider_mutated

    def observe(*args):
        checked.append(args[-1])
        return original(*args)

    monkeypatch.setattr(consumer, "_provider_mutated", observe)
    aliases = {"responses": "responses"}
    for _ in range(3):
        assert consumer._provider_result(index, path, aliases, False) is False
        assert consumer._provider_result(index, path, aliases, True) is False
    assert checked == [False, True]
    assert index.class_chain_memo.valid()
    index.source_bytes[path] += b"# changed\n"
    assert index.class_chain_memo.valid() is False


@pytest.mark.parametrize(
    "source",
    [
        "import responses\ndef test():\n    request = next(c.request for c in responses.calls)\n    assert request.url == client.endpoint()",
        "import responses\ndef test():\n    call = responses.calls[0]\n    request = call.request\n    assert request.url.startswith(client.endpoint())",
        "import responses\ndef test():\n    request = next(c.request for c in responses.calls)\n    parse(request.body)\n    assert request.url == client.endpoint()",
    ],
)
def test_transfer155_source_record_scalar_projection(tmp_path, source):
    proof = _proof(tmp_path, source)
    assert proof and proof["role"].startswith("verified_url_")


@pytest.mark.parametrize(
    "extra",
    [
        "opaque(request)",
        "return request",
        "saved = [request]",
        "request.url = secret",
        "del request.body",
        "request.__dict__['url'] = secret",
        "request.__setattr__('url', secret)",
        "request = foreign",
        "def captured(): return request",
        "opaque(responses.calls)",
    ],
)
def test_transfer155_record_capability_escape_is_not_a_scalar_proof(tmp_path, extra):
    source = (
        "import responses\ndef test():\n"
        "    request = next(c.request for c in responses.calls)\n"
        f"    {extra}\n"
        "    assert request.url == client.endpoint()"
    )
    assert _proof(tmp_path, source) is None


@pytest.mark.parametrize(
    "source",
    [
        "import responses\ndef test(responses):\n    request = next(c.request for c in responses.calls)\n    assert request.url == client.endpoint()",
        "import responses\ndef test(next):\n    request = next(c.request for c in responses.calls)\n    assert request.url == client.endpoint()",
        "import responses\ndef test():\n    next = opaque\n    request = next(c.request for c in responses.calls)\n    assert request.url == client.endpoint()",
        "import responses\ndef test():\n    request = next(c.request for c in responses.calls if opaque(c))\n    assert request.url == client.endpoint()",
        "import responses\ndef test():\n    request = next(c.request for c in responses.calls for c in other)\n    assert request.url == client.endpoint()",
        "import responses\ndef test():\n    request = next(c.request for c in responses.calls if (c := foreign))\n    assert request.url == client.endpoint()",
    ],
)
def test_transfer155_unproven_or_invalid_projection_stays_unknown(tmp_path, source):
    # The final row is parseable AST but invalid executable Python, not a bypass.
    assert _proof(tmp_path, source) is None


@pytest.mark.parametrize(
    "body",
    [
        "operation()",
        "with context():\n            operation()",
    ],
)
def test_transfer155_finite_callable_tuple_discards_exact_result(tmp_path, body):
    source = (
        "def test():\n"
        '    for operation, stage in ((client.endpoint, "url"),):\n'
        f"        {body}"
    )
    proof = _proof(tmp_path, source)
    assert proof and proof["role"] == "verified_discarded_callable_result"


@pytest.mark.parametrize(
    "row,body,tail",
    [
        ('(client.endpoint, "url", "extra")', "operation()", ""),
        ("(client.endpoint,)", "operation()", ""),
        ('(client.endpoint, "url")', "if False:\n            operation()", ""),
        ('(client.endpoint, "url")', "operation(secret)", ""),
        ('(client.endpoint, "url")', "opaque(operation)", ""),
        ('(client.endpoint, "url")', "saved = operation", ""),
        ('(client.endpoint, "url")', "operation = other\n        operation()", ""),
        ('(client.endpoint, "url")', "operation()", "\n    return operation"),
    ],
)
def test_transfer155_callable_shape_or_escape_stays_unknown(tmp_path, row, body, tail):
    source = f"def test():\n    for operation, stage in ({row},):\n        {body}{tail}"
    assert _proof(tmp_path, source) is None


@pytest.mark.parametrize("mutation", ["binding", "code"])
def test_transfer155_record_methods_invalidate_context_cache(
    tmp_path, monkeypatch, mutation
):
    from factoryline import credential_role_method_use_getter_audit as records
    from factoryline.credential_endpoint_admission import endpoint_admission_helpers

    method = records.RecordProjectionIndex.closed
    assert method in endpoint_admission_helpers()
    before = audit._oracle_context_cache_key(tmp_path, [], {})

    def reject(self):
        return False

    if mutation == "binding":
        monkeypatch.setattr(records.RecordProjectionIndex, "closed", reject)
    else:
        monkeypatch.setattr(method, "__code__", reject.__code__)
    assert audit._oracle_context_cache_key(tmp_path, [], {}) != before


def test_transfer155_record_budget_exhaustion_cannot_accept_partial_graph():
    from factoryline.credential_role_method_use_getter_audit import (
        RecordProjectionIndex,
    )

    tree = ast.parse("import responses\nx = responses.calls[0].request.url")
    model = RecordProjectionIndex(tree, {"responses": "responses"})
    model.remaining = 0
    assert model.closed() is False


@pytest.mark.parametrize(
    "extra",
    [
        "count = len(responses.calls)",
        "body = responses.calls[-1].request.body",
        'count = sum(1 for c in responses.calls if c.request.url == "x")',
        "requests = [c.request for c in responses.calls]\n    body = requests[-1].body\n    count = len(requests)",
    ],
)
def test_transfer155_readonly_record_collection_operations(tmp_path, extra):
    source = (
        "import responses\ndef test():\n"
        f"    {extra}\n"
        "    assert responses.calls[0].request.url == client.endpoint()"
    )
    assert _proof(tmp_path, source)


@pytest.mark.parametrize(
    "signature,extra",
    [
        ("len", "count = len(responses.calls)"),
        ("*next", "request = next(c.request for c in responses.calls)"),
        ("**next", "request = next(c.request for c in responses.calls)"),
        ("sum", "count = sum(1 for c in responses.calls)"),
    ],
)
def test_transfer155_shadowed_builtin_collection_operation_is_unknown(
    tmp_path, signature, extra
):
    source = (
        f"import responses\ndef test({signature}):\n"
        f"    {extra}\n"
        "    assert responses.calls[0].request.url == client.endpoint()"
    )
    assert _proof(tmp_path, source) is None


def test_transfer155_nested_finite_callable_dispatch(tmp_path):
    source = (
        "def test():\n    values = (1, 2)\n"
        '    for operation, stage in ((client.endpoint, "url"),):\n'
        "        for value in values:\n"
        "            with context():\n"
        "                operation()"
    )
    assert _proof(tmp_path, source)


@pytest.mark.parametrize(
    "mutation",
    [
        "responses.__dict__['calls'] = foreign",
        "namespace = responses.__dict__\nnamespace['calls'] = foreign",
        "globals()['responses'] = foreign",
        "namespace = globals()\nnamespace['responses'] = foreign",
        "locals()['responses'] = foreign",
        "namespace = vars()\nnamespace['responses'] = foreign",
        "opaque(responses.__dict__)",
        "namespace = function.__globals__\nnamespace['responses'] = foreign",
        "import builtins\nbuiltins.__dict__['next'] = foreign",
        "exec(source)",
        "import builtins\nbuiltins.next = foreign",
        "import builtins\nsetattr(builtins, 'next', foreign)",
        "import builtins\nbuiltins.len = foreign",
        "namespace_fn = globals\nnamespace_fn()['responses'] = foreign",
        "namespace = getattr(function, '__globals__')\nnamespace['responses'] = foreign",
        "namespace = function.__getattribute__('__globals__')\nnamespace['responses'] = foreign",
    ],
)
def test_transfer155_namespace_mutation_or_escape_restores_unknown(tmp_path, mutation):
    source = (
        "import responses\n" + mutation + "\n"
        "def test():\n"
        "    request = next(c.request for c in responses.calls)\n"
        "    assert request.url == client.endpoint()"
    )
    assert _proof(tmp_path, source) is None


@pytest.mark.parametrize(
    "expression",
    [
        "any(next(c.request for c in responses.calls).url == client.endpoint() for next in foreign)",
        "(lambda next: next(c.request for c in responses.calls).url == client.endpoint())(foreign)",
        "(lambda *next: next(c.request for c in responses.calls).url == client.endpoint())(foreign)",
        "any(len(responses.calls) and responses.calls[0].request.url == client.endpoint() for len in foreign)",
        "(lambda sum: sum(1 for c in responses.calls) and responses.calls[0].request.url == client.endpoint())(foreign)",
        "(lambda responses: responses.calls[0].request.url == client.endpoint())(foreign)",
        "any(responses.calls[0].request.url == client.endpoint() for responses in foreign)",
        '(lambda cast: cast("str", responses.calls[0].request.url) == client.endpoint())(foreign)',
    ],
)
def test_transfer155_comprehension_or_lambda_builtin_shadow_is_unknown(
    tmp_path, expression
):
    assert (
        _proof(tmp_path, "import responses\nfrom typing import cast\n" + expression)
        is None
    )


@pytest.mark.parametrize(
    "binding,expression",
    [
        ("next = foreign", "next(c.request for c in responses.calls).url"),
        ("len = foreign", "len(responses.calls) and responses.calls[0].request.url"),
        ("responses = foreign", "responses.calls[0].request.url"),
    ],
)
def test_transfer155_class_body_shadow_is_not_a_provider(tmp_path, binding, expression):
    source = (
        "import responses\nclass Case:\n"
        f"    {binding}\n    assert {expression} == client.endpoint()"
    )
    assert _proof(tmp_path, source) is None


@pytest.mark.parametrize(
    "declaration", ["class Case(metaclass=foreign):", "class Case(foreign):"]
)
def test_transfer155_unproven_class_namespace_is_unknown(tmp_path, declaration):
    source = (
        "import responses\n" + declaration + "\n"
        "    assert next(c.request for c in responses.calls).url == client.endpoint()"
    )
    assert _proof(tmp_path, source) is None
