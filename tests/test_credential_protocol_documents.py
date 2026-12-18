"""Regression coverage for credential protocol documents, credential publication catalog."""

import ast
import hashlib
import json
from importlib import resources
from types import SimpleNamespace

import pytest

from factoryline import credential_endpoint_admission as catalog
from factoryline import review_audits, review_integrity
from factoryline.credential_endpoint_admission import (
    matches_openapi_endpoint,
    openapi_endpoint_declarations,
)
from factoryline.credential_role_constructor_provider import (
    ClassChainMemo,
    SourceSnapshotIndex,
    class_attribute,
    class_chain,
    declaration_fact,
    effective_method,
    matches_fact,
)
from factoryline.credential_role_method_use_getter_audit import _stable_self
from factoryline.credential_role_paths import method_url_hops, setting_boundary_nodes
from factoryline.review_audits import security_scan
from factoryline.review_integrity import bind_source_call

SOURCE = "https://publisher.example/openapi.json"
ENDPOINT = "https://auth.example/oauth/token"


def document(endpoint=ENDPOINT):
    return {
        "openapi": "3.0.3",
        "components": {
            "securitySchemes": {
                "OAuth": {
                    "type": "oauth2",
                    "flows": {
                        "authorizationCode": {
                            "tokenUrl": endpoint,
                            "authorizationUrl": "https://auth.example/authorize",
                            "scopes": {},
                        }
                    },
                }
            }
        },
    }


def encode(value):
    return json.dumps(value).encode()


def test_whole_document_extracts_exact_standard_role_without_granting_trust():
    raw = encode(document())
    rows = openapi_endpoint_declarations(raw, source_url=SOURCE)
    assert len(rows) == 1
    assert rows[0]["value"] == ENDPOINT
    assert rows[0]["credential_safety"] == "NOT_ESTABLISHED_BY_PARSER"
    assert rows[0]["origin_authenticity"] == "NOT_ESTABLISHED_BY_PARSER"
    assert matches_openapi_endpoint(ENDPOINT, rows[0], raw)
    assert not matches_openapi_endpoint(ENDPOINT + "/", rows[0], raw)


@pytest.mark.parametrize(
    "endpoint",
    [
        "/oauth/token",
        "http://auth.example/token",
        "https://u:p@auth.example/token",
        "https://auth.example/token?secret=x",
        "https://auth.example/token#secret",
        "https://auth.example:bad/token",
        "https://auth.example/\\token",
        None,
    ],
)
def test_unsafe_or_unsupported_url_is_not_a_publication_fact(endpoint):
    assert (
        openapi_endpoint_declarations(encode(document(endpoint)), source_url=SOURCE)
        is None
    )


def test_opaque_capability_path_is_only_a_declaration_never_safety_evidence():
    raw = encode(document("https://auth.example/private/capability-abc123"))
    rows = openapi_endpoint_declarations(raw, source_url=SOURCE)
    assert rows[0]["credential_safety"] == "NOT_ESTABLISHED_BY_PARSER"
    assert "disposition" not in rows[0]


@pytest.mark.parametrize(
    "mutation", ["reference", "duplicate", "wrong_type", "version", "flow", "scopes"]
)
def test_ambiguous_documents_fail_closed(mutation):
    doc = document()
    scheme = doc["components"]["securitySchemes"]["OAuth"]
    if mutation == "reference":
        scheme["$ref"] = "https://elsewhere.example/schema"
    elif mutation == "duplicate":
        raw = encode(doc).replace(
            b'"tokenUrl":', b'"tokenUrl":"https://evil.example", "tokenUrl":'
        )
        assert openapi_endpoint_declarations(raw, source_url=SOURCE) is None
        return
    elif mutation == "wrong_type":
        doc["components"]["securitySchemes"] = []
    elif mutation == "version":
        doc["openapi"] = "2.0"
    elif mutation == "flow":
        scheme["flows"] = {"unknown": {"tokenUrl": ENDPOINT, "scopes": {}}}
    else:
        scheme["flows"]["authorizationCode"]["scopes"] = []
    assert openapi_endpoint_declarations(encode(doc), source_url=SOURCE) is None


def test_forged_fact_and_changed_document_do_not_match():
    raw = encode(document())
    row = openapi_endpoint_declarations(raw, source_url=SOURCE)[0]
    assert not matches_openapi_endpoint(
        ENDPOINT, {**row, "credential_safety": "SAFE"}, raw
    )
    assert not matches_openapi_endpoint(
        ENDPOINT, row, encode(document("https://other.example/token"))
    )


def test_size_and_node_budgets_fail_closed(monkeypatch):
    import factoryline.credential_endpoint_admission as parser

    raw = encode(document())
    monkeypatch.setattr(parser, "MAX_DOCUMENT_BYTES", len(raw) - 1)
    assert openapi_endpoint_declarations(raw, source_url=SOURCE) is None
    monkeypatch.setattr(parser, "MAX_DOCUMENT_BYTES", len(raw) + 1)
    monkeypatch.setattr(parser, "MAX_DOCUMENT_NODES", 2)
    assert openapi_endpoint_declarations(raw, source_url=SOURCE) is None


def test_multiple_flows_and_schemes_preserve_exact_provenance():
    doc = document()
    schemes = doc["components"]["securitySchemes"]
    schemes["OAuth"]["flows"]["clientCredentials"] = {
        "tokenUrl": ENDPOINT,
        "scopes": {},
    }
    schemes["Basic"] = {"type": "http", "scheme": "basic"}
    rows = openapi_endpoint_declarations(encode(doc), source_url=SOURCE)
    assert len(rows) == 2
    assert {r["flow"] for r in rows} == {"authorizationCode", "clientCredentials"}


@pytest.mark.parametrize(
    "mutation",
    [
        "empty_query",
        "empty_fragment",
        "nan",
        "surrogate",
        "missing_authorize",
        "bad_scopes",
        "deep",
        "ref_sibling",
        "implicit",
    ],
)
def test_reviewer_document_boundary_controls(mutation):
    doc = document()
    flow = doc["components"]["securitySchemes"]["OAuth"]["flows"]["authorizationCode"]
    if mutation == "empty_query":
        flow["tokenUrl"] += "?"
    elif mutation == "empty_fragment":
        flow["tokenUrl"] += "#"
    elif mutation == "nan":
        doc["extra"] = float("nan")
    elif mutation == "surrogate":
        doc["extra"] = "\ud800"
    elif mutation == "missing_authorize":
        flow.pop("authorizationUrl")
    elif mutation == "bad_scopes":
        flow["scopes"] = {"read": 123}
    elif mutation == "deep":
        for _ in range(60):
            doc = {"nested": doc}
    elif mutation == "ref_sibling":
        flow["$ref"] = "https://other.example/doc"
    else:
        doc["components"]["securitySchemes"]["OAuth"]["flows"] = {"implicit": flow}
    assert openapi_endpoint_declarations(encode(doc), source_url=SOURCE) is None


"""Source identity controls for the semantic credential role helpers."""


def _index(tmp_path, texts):
    trees, sources, inventory = {}, {}, {}
    for relative, source in texts.items():
        path = tmp_path / relative
        raw = source.encode()
        tree = ast.parse(raw)
        digest = hashlib.sha256(raw).hexdigest()
        tree._oracle_source_sha256 = digest
        review_integrity.bind_security_call_scopes(tree)
        trees[path] = tree
        sources[path] = raw
        inventory[path] = digest
    return SourceSnapshotIndex(tmp_path, trees, sources, inventory), trees


def _find_fact(index, path, tree, member):
    node = next(
        row
        for row in ast.walk(tree)
        if isinstance(row, (ast.Assign, ast.AnnAssign))
        and getattr(row, "value", None) is not None
        and isinstance(row.value, ast.Constant)
        and isinstance(row.value.value, str)
        and any(
            isinstance(target, ast.Name) and target.id == member
            for target in (row.targets if isinstance(row, ast.Assign) else [row.target])
        )
    )
    return declaration_fact(index, path, node)


def test_parameter_and_local_import_shadows_do_not_match_module_value(tmp_path):
    source = (
        "TOKEN = 'public'\n"
        "def parameter(TOKEN):\n    return requests.get(TOKEN)\n"
        "def imported():\n    from other import TOKEN\n    return requests.get(TOKEN)\n"
    )
    index, trees = _index(tmp_path, {"mod.py": source})
    path, tree = next(iter(trees.items()))
    fact = _find_fact(index, path, tree, "TOKEN")
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    argument = calls[0].args[0]
    assert not matches_fact(fact, path, argument, index, {path: {}}, {}, review_audits)
    argument = calls[1].args[0]
    assert not matches_fact(
        fact,
        path,
        argument,
        index,
        {path: {"TOKEN": (tmp_path / "other.py", "TOKEN")}},
        {},
        review_audits,
    )


def test_local_constant_has_local_role_and_cannot_claim_module_source(tmp_path):
    index, trees = _index(
        tmp_path,
        {
            "mod.py": "def make():\n    TOKEN = 'local'\n    return requests.get(TOKEN)\n"
        },
    )
    path, tree = next(iter(trees.items()))
    fact = _find_fact(index, path, tree, "TOKEN")
    use = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Name)
        and node.id == "TOKEN"
        and isinstance(node.ctx, ast.Load)
    )
    assert fact.owner == "<local:make>"
    assert fact.source_role == "local_literal"
    assert not matches_fact(fact, path, use, index, {path: {}}, {}, review_audits)


def test_nested_function_self_parameter_is_not_outer_instance(tmp_path):
    source = (
        "class API:\n    URL = 'https://example.test'\n"
        "    def send(self):\n"
        "        def nested(self):\n            return requests.get(self.URL)\n"
    )
    index, trees = _index(tmp_path, {"api.py": source})
    path, tree = next(iter(trees.items()))
    owner = next(node for node in tree.body if isinstance(node, ast.ClassDef))
    fact = _find_fact(index, path, tree, "URL")
    use = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and node.attr == "URL"
    )
    aliases = {path: review_audits._module_security_aliases(tree)}
    assert not matches_fact(
        fact, path, use, index, aliases, {(path, "API"): owner}, review_audits
    )


def test_conditional_and_decorated_method_bindings_are_unknown(tmp_path):
    tree = ast.parse(
        "class Base:\n    def read(self): pass\n"
        "class Conditional(Base):\n    if enabled:\n        def read(self): pass\n"
        "class Decorated:\n    @wrapper\n    def read(self): pass\n"
        "class Reassigned:\n    read = replacement\n"
    )
    base, conditional, decorated, reassigned = tree.body
    assert (
        effective_method(
            [(None, "Conditional", conditional), (None, "Base", base)], "read"
        )
        is None
    )
    assert effective_method([(None, "Decorated", decorated)], "read") is None
    assert effective_method([(None, "Reassigned", reassigned)], "read") is None
    assert class_attribute([(None, "Conditional", conditional)], "read") is None


def _setting_snapshots(
    tmp_path,
    *,
    hook="return getattr(_app_settings, name)",
    setting_call="return get_setting(self.prefix + name, dflt)",
):
    texts = {
        "allauth/socialaccount/app_settings.py": (
            "from allauth.utils import get_setting\n"
            "class AppSettings:\n"
            "    def _setting(self, name, dflt):\n"
            "        from allauth.utils import get_setting\n"
            f"        {setting_call}\n"
            "    @property\n"
            "    def ADAPTER(self):\n"
            "        return self._setting('ADAPTER', 'allauth.socialaccount.adapter.DefaultAdapter')\n"
            "_app_settings = AppSettings('SOCIALACCOUNT_')\n"
            "def __getattr__(name):\n    " + hook + "\n"
        ),
        "allauth/utils.py": (
            "from django.conf import settings\n"
            "from django.utils.module_loading import import_string\n"
            "def import_callable(path_or_callable):\n"
            "    if not callable(path_or_callable):\n"
            "        ret = import_string(path_or_callable)\n"
            "    else:\n        ret = path_or_callable\n"
            "    return ret\n"
            "def get_setting(name, dflt):\n"
            "    getter = getattr(settings, 'ALLAUTH_SETTING_GETTER', lambda name, dflt: getattr(settings, name, dflt))\n"
            "    getter = import_callable(getter)\n"
            "    return getter(name, dflt)\n"
        ),
    }
    return _index(tmp_path, texts)


def test_declared_adapter_setting_requires_getattr_bridge_and_source_transfer(tmp_path):
    index, snapshots = _setting_snapshots(tmp_path)
    settings_path = tmp_path / "allauth/socialaccount/app_settings.py"
    owner = next(
        node for node in snapshots[settings_path].body if isinstance(node, ast.ClassDef)
    )
    aliases = {
        path: review_audits._module_security_aliases(tree)
        for path, tree in snapshots.items()
    }
    rows = setting_boundary_nodes(
        index, snapshots, settings_path, owner, aliases[settings_path]
    )
    assert rows is not None
    assert set(rows) == {
        "module_getattr",
        "settings_instance",
        "setting_method",
        "setting_transfer",
        "get_setting",
    }


def test_changed_module_hook_or_setting_target_cannot_complete_chain(tmp_path):
    index, snapshots = _setting_snapshots(tmp_path, hook="return globals()[name]")
    settings_path = tmp_path / "allauth/socialaccount/app_settings.py"
    owner = snapshots[settings_path].body[1]
    aliases = review_audits._module_security_aliases(snapshots[settings_path])
    assert (
        setting_boundary_nodes(index, snapshots, settings_path, owner, aliases) is None
    )

    index, snapshots = _setting_snapshots(
        tmp_path, setting_call="return self.other(name, dflt)"
    )
    settings_path = tmp_path / "allauth/socialaccount/app_settings.py"
    owner = next(
        node for node in snapshots[settings_path].body if isinstance(node, ast.ClassDef)
    )
    aliases = review_audits._module_security_aliases(snapshots[settings_path])
    assert (
        setting_boundary_nodes(index, snapshots, settings_path, owner, aliases) is None
    )


class _Audit:
    @staticmethod
    def _name(node):
        return ast.unparse(node)


_DECORATOR = """
from functools import wraps
def handle_http_errors(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except KeyError:
            raise
    return wrapper
"""

_MUTATING_DECORATOR = """
import functools
def replacement(*args, **kwargs):
    return None
functools.wraps = replacement
def handle_http_errors(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except KeyError:
            raise
    return wrapper
"""

_CONSUMER = """
from decorators import handle_http_errors
class Child:
    @handle_http_errors
    def auth_complete(self):
        return self.access_token_url()
"""


def _case(tmp_path, decorator_source, consumer_source=_CONSUMER):
    root = tmp_path.resolve()
    paths = {name: root / name for name in ("client.py", "decorators.py")}
    sources = {"client.py": consumer_source, "decorators.py": decorator_source}
    trees, raw, inventory = {}, {}, {}
    for name, source in sources.items():
        data = source.encode()
        digest = hashlib.sha256(data).hexdigest()
        tree = ast.parse(data)
        tree._oracle_source_sha256 = digest
        path = paths[name]
        trees[path], raw[path], inventory[path] = tree, data, digest
    index = SourceSnapshotIndex(root, trees, raw, inventory)
    function = next(
        node
        for node in ast.walk(trees[paths["client.py"]])
        if isinstance(node, ast.FunctionDef) and node.name == "auth_complete"
    )
    receiver = next(
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Name) and node.id == "self"
    )
    owner = next(
        node
        for node in trees[paths["client.py"]].body
        if isinstance(node, ast.ClassDef)
    )
    imported = {"handle_http_errors": (paths["decorators.py"], "handle_http_errors")}
    imports = {paths["client.py"]: imported, paths["decorators.py"]: {}}
    classes = {(paths["client.py"], "Child"): owner}
    context = imports, classes, _Audit()
    return _stable_self(receiver, index, paths["client.py"], context)


def test_transparent_imported_decorator_allows_verified_receiver(tmp_path):
    assert _case(tmp_path, _DECORATOR) is True


def test_mutated_decorator_provider_keeps_receiver_unknown(tmp_path):
    assert _case(tmp_path, _MUTATING_DECORATOR) is False


def test_unresolved_base_keeps_decorated_receiver_unknown(tmp_path):
    source = _CONSUMER.replace("class Child:", "class Child(ExternalBase):")
    assert _case(tmp_path, _DECORATOR, source) is False


@pytest.mark.parametrize(
    "first",
    [
        "credential_identity_audit",
        "credential_role_identity_effects",
        "credential_role_method_use_getter_audit",
        "mock_fixture_provenance",
    ],
)
def test_credential_fixture_epoch_is_import_order_independent(first):
    """An isolated test shard must bind the complete helper epoch on first import."""
    import subprocess
    import sys

    script = """
import importlib, sys
importlib.import_module("factoryline." + sys.argv[1])
from factoryline.credential_role_identity_effects import module_fixture_helper_epoch
from factoryline.mock_fixture_provenance import CACHE_HELPERS
helpers = module_fixture_helper_epoch()
print(len(helpers),sum(helper in CACHE_HELPERS for helper in helpers))
"""
    result = subprocess.run(
        [sys.executable, "-B", "-c", script, first],
        check=True,
        timeout=30,
        capture_output=True,
        text=True,
    )
    expected, bound = map(int, result.stdout.split())
    assert expected > 0 and bound == expected


def test_local_witness_requires_external_check_only_after_local_eligibility(
    monkeypatch,
):
    import ast
    from types import SimpleNamespace

    from factoryline import mock_fixture_provenance as fixture
    from factoryline import pytest_collection_audit

    fn = ast.parse("def test_login():\n    label = 'sample'").body[0]
    assignment = fn.body[0]
    index = {"source": SimpleNamespace(parents={"test_login.py": {id(assignment): fn}})}
    calls = []

    def reject_external(*args):
        calls.append(args[-1])
        return False

    monkeypatch.setattr(
        fixture, "_app_test_function_external_uses_clear", reject_external
    )
    for name in (
        "_app_drf_enrollment",
        "_app_pytest_store_enrollment",
        "_app_unittest_enrollment",
    ):
        monkeypatch.setattr(fixture, name, lambda *_: None)
    for witness in (None, {"bound": True}):
        monkeypatch.setattr(
            pytest_collection_audit,
            "captured_pytest_django_user_fixture",
            lambda *_, value=witness: value,
        )
        outcome = fixture._application_test_secret_from_local_binding(
            index, "test_login.py", assignment.value, assignment, "label"
        )
        assert not outcome["eligible"] and outcome["classification"] == "UNPROVEN"
        assert calls == ([fn] if witness else [])
    assert "non-test caller" in outcome["reason"]


def test_no_factory_creation_does_not_search_for_provider(monkeypatch):
    from factoryline import credential_identity_audit as audit

    monkeypatch.setattr(
        audit, "_app_factory_test_context", lambda *_: (None, None, {}, ())
    )
    monkeypatch.setattr(
        audit,
        "_app_factory_client_requests",
        lambda *_: pytest.fail("unreachable client query"),
    )
    assert audit._app_factory_test_authority({}, None, None, "label") is None


def _raw():
    return (
        resources.files("factoryline")
        .joinpath("data/protocol_publications.json")
        .read_bytes()
    )


@pytest.mark.parametrize(
    "value",
    [
        "https://cloud.digitalocean.com/v1/oauth/token",
        "https://appleid.apple.com/auth/token",
        "https://id.twitch.tv/oauth2/token",
        "https://api.login.yahoo.com/oauth2/get_token",
        "https://api.hubapi.com/oauth/v1/token",
        "https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer",
        "https://oauth.yandex.com/token",
        "https://open.feishu.cn/open-apis/authen/v1/access_token",
        "https://auth.dataporten.no/oauth/token",
    ],
)
def test_exact_publications_are_offline_facts_not_safety(value, monkeypatch):
    import socket

    def forbidden(*args, **kwargs):
        raise AssertionError("catalog lookup must not connect")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    fact = catalog.endpoint_publication(value)
    assert fact["value"] == value
    assert fact["catalog_sha256"] == hashlib.sha256(_raw()).hexdigest()
    assert fact["credential_safety"] == "UNASSESSED"
    assert fact["runtime_assurance"] == "INCOMPLETE"
    assert "disposition" not in fact


@pytest.mark.parametrize(
    "value",
    [
        "https://appleid.apple.com/auth/token/",
        "https://appleid.apple.com/auth/token?secret=credential",
        "https://appleid.apple.com/auth/token/credential",
        "https://name:credential@appleid.apple.com/auth/token",
        "https://api.telegram.org/botliteral-credential/getMe",
        "https://appleid.apple.com/auth/{token}",
        "https://appleid.apple.com/auth/",
        "HTTPS://appleid.apple.com/auth/token",
        "https://appleid.apple.com/auth/token#fragment",
        "https://oauth.yandex.com/token/",
        "https://open.feishu.cn/open-apis/authen/v1/access_token/",
        "https://open.feishu.cn/open-apis/auth/v3/app_access_token/internal/",
        "https://auth.dataporten.no/oauth/token/",
        "https://auth.dataporten.no/oauth/token?secret=credential",
        None,
    ],
)
def test_no_prefix_template_normalization_or_url_credential_exemptions(value):
    assert catalog.endpoint_publication(value) is None


def test_corruption_or_missing_resource_is_not_a_publication(monkeypatch):
    assert catalog._read(_raw() + b" ") == ()
    assert catalog._read(b"x" * 1048577) == ()
    assert catalog._read(None) == ()

    class Missing:
        def joinpath(self, *args):
            return self

        def open(self, *args):
            raise FileNotFoundError("missing data")

    monkeypatch.setattr(catalog.resources, "files", lambda *args: Missing())
    assert catalog.endpoint_publication("https://appleid.apple.com/auth/token") is None


def test_raw_metadata_and_capture_are_revalidated():
    row = json.loads(_raw())["entries"][0]
    row["document_utf8"] += " "
    assert catalog._entry(row) is None
    row = json.loads(_raw())["entries"][0]
    row["capture"]["redirect_policy"] = "follow"
    assert catalog._entry(row) is None
    row = json.loads(_raw())["entries"][0]
    row["capture"]["final_url"] += "/other"
    assert catalog._entry(row) is None


def test_catalog_contains_publication_data_only():
    raw = _raw()
    document = json.loads(raw)
    assert (
        document["admission"]["decision"] == "ADMITTED_PUBLIC_PROTOCOL_PUBLICATION_ONLY"
    )
    assert len(document["entries"]) == 27
    assert not any(
        term in raw
        for term in (
            b"case_id",
            b"raw_ids",
            b"packet_id",
            b"repository",
            b"adjudication_label",
        )
    )


def test_batch_snapshot_has_immutable_facts():
    snapshot = catalog.endpoint_publications()
    assert isinstance(snapshot, tuple) and len(snapshot) == 27
    with pytest.raises(TypeError):
        snapshot[0]["value"] = "changed"
    assert catalog.endpoint_publication(snapshot[0]["value"]) == dict(snapshot[0])


def test_catalog_data_changes_invalidate_native_context_cache_key(
    tmp_path, monkeypatch
):
    import io

    from factoryline.review_audits import _oracle_context_cache_key

    before = _oracle_context_cache_key(tmp_path, [], {})
    raw = _raw()

    class Changed:
        def joinpath(self, *args):
            return self

        def open(self, *args):
            return io.BytesIO(raw + b" ")

    monkeypatch.setattr(catalog.resources, "files", lambda *args: Changed())
    after = _oracle_context_cache_key(tmp_path, [], {})
    assert before != after
    assert catalog.endpoint_publications() == ()


@pytest.mark.parametrize(
    "name",
    [
        "_unique_object",
        "_public_https",
        "endpoint_metadata",
        "matches_endpoint_declaration",
    ],
)
def test_moved_parser_callables_invalidate_native_context_cache_key(
    tmp_path, monkeypatch, name
):
    from factoryline.review_audits import _oracle_context_cache_key

    before = _oracle_context_cache_key(tmp_path, [], {})
    original = getattr(catalog, name)

    def replacement(*args, **kwargs):
        return original(*args, **kwargs)

    monkeypatch.setattr(catalog, name, replacement)
    after = _oracle_context_cache_key(tmp_path, [], {})
    assert before != after


ISSUER = "https://issuer.example/tenant"
CATALOG_SOURCE = "https://issuer.example/.well-known/oauth-authorization-server/tenant"
CATALOG_ENDPOINT = "https://issuer.example/tenant/oauth/token"


def _metadata_raw(**changes):
    return json.dumps(
        {"issuer": ISSUER, "token_endpoint": CATALOG_ENDPOINT, **changes}
    ).encode()


def _parse(raw=None, source=CATALOG_SOURCE, issuer=ISSUER):
    return catalog.endpoint_metadata(
        _metadata_raw() if raw is None else raw,
        source_url=source,
        expected_issuer=issuer,
    )


def test_metadata_binds_exact_values_and_retains_unverified_origin_boundary():
    raw = _metadata_raw()
    declaration = _parse(raw)
    assert declaration["origin_authenticity"] == "NOT_ESTABLISHED_BY_PARSER"
    assert declaration["credential_safety"] == "NOT_ESTABLISHED_BY_PARSER"
    assert catalog.matches_endpoint_declaration(CATALOG_ENDPOINT, declaration, raw)
    for value in (
        CATALOG_ENDPOINT + "/",
        CATALOG_ENDPOINT + "/secret",
        CATALOG_ENDPOINT.upper(),
    ):
        assert not catalog.matches_endpoint_declaration(value, declaration, raw)


def test_oidc_path_and_rfc8414_path_are_distinct():
    assert _parse(source=ISSUER + "/.well-known/openid-configuration")
    assert _parse(source=ISSUER + "/.well-known/oauth-authorization-server") is None


@pytest.mark.parametrize(
    "raw",
    [
        b"{}",
        b"[]",
        b"null",
        b"not json",
        b"\xff",
        _metadata_raw(issuer=ISSUER + "/"),
        _metadata_raw(token_endpoint=CATALOG_ENDPOINT + "?client_secret=fixture"),
        _metadata_raw(token_endpoint="https://user:fixture@issuer.example/token"),
        _metadata_raw(token_endpoint="http://issuer.example/token"),
        _metadata_raw(token_endpoint=CATALOG_ENDPOINT + "#fragment"),
        _metadata_raw(token_endpoint=42),
        _metadata_raw(token_endpoint="https://issuer.example:bad/token"),
        _metadata_raw(token_endpoint="https://issuer.example/\\token"),
        _metadata_raw(token_endpoint="https://issuer.example/\ud800"),
        b'{"issuer":"https://issuer.example/tenant","token_endpoint":"a",'
        b'"token_endpoint":"https://issuer.example/token"}',
        b" " * 262145,
    ],
    ids=lambda raw: f"bytes-{len(raw)}",
)
def test_malformed_ambiguous_or_credential_bearing_metadata_fails_closed(raw):
    assert _parse(raw) is None


def test_wrong_origin_or_forged_record_does_not_match():
    assert (
        _parse(source="https://other.example/.well-known/openid-configuration") is None
    )
    record = _parse()
    record["value"] = CATALOG_ENDPOINT + "/secret"
    assert not catalog.matches_endpoint_declaration(
        record["value"], record, _metadata_raw()
    )
    assert not catalog.matches_endpoint_declaration(
        CATALOG_ENDPOINT, _parse(), _metadata_raw(extra="changed")
    )


def test_publication_can_contain_a_path_token_without_becoming_a_safety_verdict():
    raw = _metadata_raw(
        token_endpoint="https://issuer.example/bot/fixture-credential/getMe"
    )
    record = _parse(raw)
    assert record is not None
    assert record["credential_safety"] == "NOT_ESTABLISHED_BY_PARSER"


"""C3 resolution is source-bound, ordered, and fail-closed."""


def _catalog_index(tmp_path, sources, imports=None, *, memo=True):
    snapshots, source_bytes, inventory, classes = {}, {}, {}, {}
    for relative, source in sources.items():
        path = tmp_path / relative
        raw = source.encode()
        tree = ast.parse(raw)
        digest = hashlib.sha256(raw).hexdigest()
        tree._oracle_source_sha256 = digest
        snapshots[path], source_bytes[path], inventory[path] = tree, raw, digest
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                classes[(path, node.name)] = node
    index = SourceSnapshotIndex(tmp_path, snapshots, source_bytes, inventory)
    import_map = {path: {} for path in snapshots}
    for relative, aliases in (imports or {}).items():
        import_map[tmp_path / relative] = {
            alias: (tmp_path / target, symbol)
            for alias, (target, symbol) in aliases.items()
        }
    audit = SimpleNamespace(_name=ast.unparse)
    if memo:
        index.class_chain_memo = ClassChainMemo(index, import_map, classes, audit)
    return index, import_map, classes, audit


def _names(chain):
    return [name for _, name, _ in chain]


def test_imported_multiple_inheritance_uses_c3_order_for_getter(tmp_path):
    index, imports, classes, audit = _catalog_index(
        tmp_path,
        {
            "bases.py": """
class Root: pass
class Left(Root):
    def endpoint(self): return self.ACCESS_TOKEN_URL
class Right(Root):
    def endpoint(self): return 'other'
""",
            "client.py": """
from bases import Left as First, Right as Second
class Client(First, Second): pass
""",
        },
        {"client.py": {"First": ("bases.py", "Left"), "Second": ("bases.py", "Right")}},
    )
    chain = class_chain(
        index, tmp_path / "client.py", "Client", imports, classes, audit
    )
    assert _names(chain) == ["Client", "Left", "Right", "Root"]
    getter = effective_method(chain, "endpoint")
    assert getter[0] == tmp_path / "bases.py"
    assert getter[1].lineno == 4
    assert index.class_chain_memo.valid()


@pytest.mark.parametrize(
    "sources,imports,name",
    [
        ({"app.py": "class A: pass\nclass Child(A, A): pass\n"}, {}, "Child"),
        (
            {"app.py": "class A(B): pass\nclass B(A): pass\n"},
            {},
            "A",
        ),
        (
            {
                "app.py": """
class X: pass
class Y: pass
class A(X, Y): pass
class B(Y, X): pass
class Child(A, B): pass
"""
            },
            {},
            "Child",
        ),
        ({"app.py": "class Child(External): pass\n"}, {}, "Child"),
        (
            {"app.py": "@opaque\nclass Base: pass\nclass Child(Base): pass\n"},
            {},
            "Child",
        ),
    ],
)
def test_invalid_or_unresolved_mro_stays_unknown(tmp_path, sources, imports, name):
    index, import_map, classes, audit = _catalog_index(tmp_path, sources, imports)
    path = tmp_path / next(iter(sources))
    assert class_chain(index, path, name, import_map, classes, audit) is None


def test_import_alias_rebinding_is_rejected(tmp_path):
    index, imports, classes, audit = _catalog_index(
        tmp_path,
        {
            "bases.py": "class Base: pass\n",
            "client.py": "from bases import Base as Alias\nAlias = object\nclass Child(Alias): pass\n",
        },
        {"client.py": {"Alias": ("bases.py", "Base")}},
    )
    assert (
        class_chain(index, tmp_path / "client.py", "Child", imports, classes, audit)
        is None
    )


def test_c3_chain_is_memoized_and_source_mutation_invalidates_credit(tmp_path):
    index, imports, classes, audit = _catalog_index(
        tmp_path,
        {"app.py": "class A: pass\nclass B: pass\nclass Child(A, B): pass\n"},
    )
    path = tmp_path / "app.py"
    first = class_chain(index, path, "Child", imports, classes, audit)
    assert first is class_chain(index, path, "Child", imports, classes, audit)
    assert _names(first) == ["Child", "A", "B"]
    assert index.class_chain_memo.valid()
    index.source_bytes[path] += b"# source changed\n"
    assert not index.class_chain_memo.valid()


def test_mro_over_sixteen_unique_classes_is_rejected(tmp_path):
    source = "class C0: pass\n" + "".join(
        f"class C{number}(C{number - 1}): pass\n" for number in range(1, 17)
    )
    index, imports, classes, audit = _catalog_index(tmp_path, {"app.py": source})
    assert (
        class_chain(index, tmp_path / "app.py", "C16", imports, classes, audit) is None
    )


def _scan_inherited_getter(tmp_path, source):
    path = tmp_path / "client.py"
    path.write_text(source, encoding="utf-8")
    return security_scan(tmp_path, cache_enabled=False)


def test_scanner_retains_auth_override_before_candidate_getter(tmp_path):
    result = _scan_inherited_getter(
        tmp_path,
        "import requests\n"
        "class FieldMixin:\n"
        "    ACCESS_TOKEN_URL = 'https://appleid.apple.com/auth/token'\n"
        "class GetterMixin:\n"
        "    def endpoint(self): return self.ACCESS_TOKEN_URL\n"
        "class AuthMixin:\n"
        "    def endpoint(self):\n"
        "        return requests.request('POST', 'https://example.test/token', "
        "auth=('client', self.ACCESS_TOKEN_URL))\n"
        "class Client(AuthMixin, FieldMixin, GetterMixin):\n"
        "    def send(self): return requests.request('POST', self.endpoint())\n",
    )
    alerts = [
        item
        for item in result["findings"]
        if item["code"] == "SECURITY_HARDCODED_SECRET"
    ]
    assert alerts
    assert all(item["severity"] == "CRITICAL" for item in alerts)


class _catalog_Audit:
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


def _catalog_case(tmp_path, source, replacement=None):
    path = tmp_path / "client.py"
    raw = source.encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    snapshots, source_bytes, inventory = {path: tree}, {path: raw}, {path: digest}
    index = SourceSnapshotIndex(tmp_path, snapshots, source_bytes, inventory)
    classes = {
        (path, node.name): node for node in tree.body if isinstance(node, ast.ClassDef)
    }
    imports = {path: {}}
    aliases = {path: _catalog_Audit._module_security_aliases(tree)}
    fact_node = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.Assign, ast.AnnAssign))
        and isinstance(getattr(node, "value", None), ast.Constant)
        and isinstance(node.value.value, str)
        and isinstance(
            node.targets[0] if isinstance(node, ast.Assign) else node.target, ast.Name
        )
        and (node.targets[0] if isinstance(node, ast.Assign) else node.target).id
        == "ENDPOINT"
    )
    fact = declaration_fact(index, path, fact_node)
    call = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "request"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "requests"
    )
    expression = replacement(call) if replacement else call.args[1]
    audit, integrity = (
        _catalog_Audit(),
        SimpleNamespace(bind_source_call=bind_source_call),
    )
    hops = method_url_hops(
        fact,
        path,
        call,
        expression,
        index,
        imports,
        classes,
        aliases,
        audit,
        integrity,
    )
    return hops, index, path, call, fact, imports, classes, aliases, audit, integrity


_GOOD = """
import requests
class Base:
    def endpoint(self):
        return self.ENDPOINT
    def dispatch(self, url):
        return requests.request("GET", url)
    def send(self):
        return self.dispatch(self.endpoint())
class Child(Base):
    ENDPOINT = "https://provider.example/token"
"""


def test_inherited_return_and_wrapper_parameter_reach_canonical_url(tmp_path):
    hops, *_ = _catalog_case(tmp_path, _GOOD)
    assert [row["role"] for row in hops] == [
        "declared_literal",
        "declared_member_read",
        "declared_method_return",
        "method_call",
        "method_argument_binding",
        "bound_method_parameter",
        "canonical_http_url_sink",
    ]
    assert all(len(row["source_sha256"]) == 64 for row in hops)
    assert "provider.example" not in repr(hops)


@pytest.mark.parametrize(
    "source",
    [
        _GOOD.replace(
            "self.dispatch(self.endpoint())", "self.dispatch(opaque(self.ENDPOINT))"
        ),
        _GOOD.replace(
            "def endpoint(self):\n        return self.ENDPOINT",
            "@dynamic\n    def endpoint(self):\n        return self.ENDPOINT",
        ),
        _GOOD.replace(
            "return self.ENDPOINT", 'return self.setting("URL", self.ENDPOINT)'
        ),
        _GOOD.replace(
            "self.dispatch(self.endpoint())",
            "self.dispatch(self.endpoint(), **options)",
        ),
    ],
)
def test_opaque_decorated_and_expanded_method_flows_are_unresolved(tmp_path, source):
    hops, *_ = _catalog_case(tmp_path, source)
    assert hops is None


def test_auth_slot_is_not_mistaken_for_canonical_url_argument(tmp_path):
    source = _GOOD.replace(
        'return requests.request("GET", url)',
        'return requests.request("GET", "/fixed", auth=("user", self.ENDPOINT))',
    )
    hops, *_ = _catalog_case(
        tmp_path, source, lambda call: call.keywords[0].value.elts[1]
    )
    assert hops is None


def test_replaced_method_and_shadowed_parameter_do_not_flow(tmp_path):
    replaced = _GOOD.replace(
        "class Child(Base):\n    ENDPOINT",
        "class Child(Base):\n    endpoint = replacement\n    ENDPOINT",
    )
    assert _catalog_case(tmp_path / "replaced", replaced)[0] is None
    shadowed = _GOOD.replace(
        'return requests.request("GET", url)',
        'url = replacement\n        return requests.request("GET", url)',
    )
    assert _catalog_case(tmp_path / "shadowed", shadowed)[0] is None


def test_recursive_method_cycle_does_not_create_a_witness(tmp_path):
    source = _GOOD.replace(
        "return self.ENDPOINT",
        "return self.other()\n    def other(self):\n        return self.endpoint()",
    )
    assert _catalog_case(tmp_path, source)[0] is None


def test_returned_parameter_uses_the_exact_callsite_arguments(tmp_path):
    source = _GOOD.replace(
        "    def endpoint(self):\n        return self.ENDPOINT",
        "    def identity(self, value):\n        return value\n"
        "    def endpoint(self):\n        return self.ENDPOINT",
    ).replace(
        "self.dispatch(self.endpoint())",
        'self.dispatch(self.identity("https://different.example/token"))\n'
        "    def irrelevant(self):\n        return self.identity(self.ENDPOINT)",
    )
    assert _catalog_case(tmp_path, source)[0] is None


def test_cross_file_method_call_hop_keeps_callsite_source_path(tmp_path):
    root = tmp_path.resolve()
    texts = {
        "base.py": 'import requests\nclass Base:\n    def endpoint(self):\n        return self.ENDPOINT\n    def dispatch(self, url):\n        return requests.request("GET", url)\n',
        "child.py": 'from base import Base\nclass Child(Base):\n    ENDPOINT = "/token"\n    def send(self):\n        return self.dispatch(self.endpoint())\n',
    }
    snapshots, raw, inventory, paths = {}, {}, {}, {}
    for name, source in texts.items():
        path, data = root / name, source.encode()
        tree = ast.parse(data)
        digest = hashlib.sha256(data).hexdigest()
        tree._oracle_source_sha256 = digest
        snapshots[path], raw[path], inventory[path], paths[name] = (
            tree,
            data,
            digest,
            path,
        )
    index = SourceSnapshotIndex(root, snapshots, raw, inventory)
    audit = _catalog_Audit()
    classes = {
        (path, node.name): node
        for path, tree in snapshots.items()
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    }
    imports = {
        paths["base.py"]: {},
        paths["child.py"]: {"Base": (paths["base.py"], "Base")},
    }
    aliases = {
        path: audit._module_security_aliases(tree) for path, tree in snapshots.items()
    }
    fact_node = snapshots[paths["child.py"]].body[1].body[0]
    fact = declaration_fact(index, paths["child.py"], fact_node)
    sink = next(
        n
        for n in ast.walk(snapshots[paths["base.py"]])
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "request"
    )
    hops = method_url_hops(
        fact,
        paths["base.py"],
        sink,
        sink.args[1],
        index,
        imports,
        classes,
        aliases,
        audit,
        SimpleNamespace(bind_source_call=bind_source_call),
    )
    method_call = next(row for row in hops if row["role"] == "method_call")
    assert method_call["path"] == "child.py"


def test_stale_source_bytes_fail_closed(tmp_path):
    state = _catalog_case(tmp_path, _GOOD)
    assert state[0]
    state[1].source_bytes[state[2]] += b"# changed after capture\n"
    assert (
        method_url_hops(
            state[4], state[2], state[3], state[3].args[1], state[1], *state[5:]
        )
        is None
    )
