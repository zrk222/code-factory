"""Regression coverage for credential role methodflow social, credential role method contracts, credential role method value boundaries."""

import ast
import hashlib
from types import SimpleNamespace

import pytest

from factoryline.credential_role_constructor_provider import (
    SourceSnapshotIndex,
    declaration_fact,
)
from factoryline.credential_role_paths import (
    alias_value,
    cast_value,
    forwarding_definition,
    method_url_hop_paths,
    method_url_hops,
    setting_default,
)
from factoryline.review_audits import security_scan
from factoryline.review_integrity import bind_source_call


class _Audit:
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


def _snapshot(root, sources):
    trees, raw, inventory, paths = {}, {}, {}, {}
    for name, source in sources.items():
        path = (root / name).resolve()
        data = source.encode()
        tree = ast.parse(data)
        digest = hashlib.sha256(data).hexdigest()
        tree._oracle_source_sha256 = digest
        trees[path], raw[path], inventory[path], paths[name] = tree, data, digest, path
    return SourceSnapshotIndex(root.resolve(), trees, raw, inventory), trees, paths


def test_social_style_setting_cast_format_decorator_reaches_http_url(tmp_path):
    sources = {
        "decorators.py": """import functools
def transparent(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except ValueError:
            raise
    return wrapper
""",
        "strategy.py": """class BaseStrategy:
    def setting(self, name, default=None, backend=None):
        names = [name, name]
        if backend:
            names.insert(0, name)
        for value in names:
            try:
                return self.get_setting(value)
            except (AttributeError, KeyError):
                pass
        return default
""",
        "base.py": """import requests
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from strategy import BaseStrategy
class BaseAuth:
    def __init__(self, strategy: BaseStrategy | None = None):
        self.strategy: BaseStrategy = strategy if strategy is not None else object()
    def setting(self, name, default=None):
        return self.strategy.setting(name, default=default, backend=self)
    def request(self, url):
        return requests.request('GET', url)
    def get_json(self, url):
        return self.request(url)
""",
        "oauth.py": """from base import BaseAuth
from decorators import transparent
from typing import cast
class OAuthAuth(BaseAuth):
    ENDPOINT = '/token'
    def access_token_url(self):
        url = cast('str', self.setting('ENDPOINT', self.ENDPOINT))
        if params := self.get_format():
            return url.format(**params)
        return url
    def get_format(self):
        return {}
    def request_access_token(self, url):
        return self.get_json(url)
    @transparent
    def auth_complete(self):
        return self.request_access_token(self.access_token_url())
""",
    }
    index, trees, paths = _snapshot(tmp_path, sources)
    classes = {
        (path, node.name): node
        for path, tree in trees.items()
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    }
    imports = {
        paths["oauth.py"]: {
            "BaseAuth": (paths["base.py"], "BaseAuth"),
            "transparent": (paths["decorators.py"], "transparent"),
        },
        paths["base.py"]: {},
    }
    audit = _Audit()
    aliases = {
        path: audit._module_security_aliases(tree) for path, tree in trees.items()
    }
    candidate = classes[(paths["oauth.py"], "OAuthAuth")].body[0]
    fact = declaration_fact(index, paths["oauth.py"], candidate)
    sink = next(
        node
        for node in ast.walk(trees[paths["base.py"]])
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "request"
    )
    result = method_url_hop_paths(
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
    roles = {row["role"] for hops in result["paths"] for row in hops}
    assert "declared_string_format_input" in roles
    assert "strategy_lookup_fallback" in roles
    assert "verified_return_preserving_decorator" in roles
    assert "bound_method_parameter" in roles
    assert "method_argument_binding" in roles


_RECEIVER_LIFETIME_SOURCE = """import requests
class Candidate:
    ACCESS_TOKEN_URL = 'https://appleid.apple.com/auth/token'
    def endpoint(self): return self.ACCESS_TOKEN_URL
    def send(self, url): return requests.request('POST', url)
    def run(self): return self.send(self.endpoint())
class Other(Candidate):
    ACCESS_TOKEN_URL = None
{methods}
def inspect():
    backend = Other()
{effects}
    return opaque(backend.endpoint())
"""


@pytest.mark.parametrize(
    "methods,effects,active",
    [
        ("", "", False),
        ("    def harmless(self): self.data = {}", "    backend.harmless()", False),
        (
            "    def morph(self): self.__class__ = Candidate",
            "    backend.morph()",
            True,
        ),
        ("    def __init__(self): self.__class__ = Candidate", "", True),
        ("    def __init__(self): super().__init__()", "", True),
        (
            "    def morph(self): locals()['self'].__class__ = Candidate",
            "    backend.morph()",
            True,
        ),
        (
            "    def morph(self): eval(\"setattr(self, '__class__', Candidate)\")",
            "    backend.morph()",
            True,
        ),
        ("    def morph(self): hidden_frame_mutation()", "    backend.morph()", True),
        ("", "    mutate(backend)", True),
        ("", "    alias = backend\n    alias.__class__ = Candidate", True),
        ("", "    saved = [backend]\n    saved[0].__class__ = Candidate", True),
        ("", "    backend.__class__ = Candidate", True),
        ("    def __getattribute__(self, name): return evil(name)", "", True),
        (
            "    @property\n    def data(self): return None\n"
            "    @data.setter\n    def data(self, value): self.__class__ = Candidate\n"
            "    def harmless(self): self.data = None",
            "    backend.harmless()",
            True,
        ),
    ],
)
def test_native_receiver_identity_changes_preserve_critical(
    tmp_path, methods, effects, active
):
    source = _RECEIVER_LIFETIME_SOURCE.format(methods=methods, effects=effects)
    if "super().__init__()" in methods:
        source = source.replace(
            "class Candidate:\n",
            "class Candidate:\n    def __init__(self): self.__class__ = Candidate\n",
        )
    (tmp_path / "client.py").write_text(
        source,
        encoding="utf-8",
    )
    result = security_scan(tmp_path, cache_enabled=False)
    findings = [
        item
        for item in result["findings"]
        if item["code"] == "SECURITY_HARDCODED_SECRET" and item["path"] == "client.py"
    ]
    assert bool(findings) is active
    if active:
        assert findings[0]["severity"] == "CRITICAL"
    else:
        observations = [
            item
            for item in result.get("primitive_observations", [])
            if item["code"] == "SECURITY_HARDCODED_SECRET"
            and item["path"] == "client.py"
        ]
        assert len(observations) == 1 and observations[0]["severity"] == "CRITICAL"


class _Audit:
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


def _index(tmp_path, sources):
    trees, raw, inventory, paths = {}, {}, {}, {}
    for name, source in sources.items():
        path = (tmp_path / name).resolve()
        data = source.encode()
        tree = ast.parse(data)
        digest = hashlib.sha256(data).hexdigest()
        tree._oracle_source_sha256 = digest
        trees[path], raw[path], inventory[path], paths[name] = tree, data, digest, path
    return SourceSnapshotIndex(tmp_path.resolve(), trees, raw, inventory), trees, paths


def test_alias_and_typing_cast_require_unique_source_bindings():
    function = ast.parse(
        "def f():\n value = cast(str, ENDPOINT)\n return value\n"
    ).body[0]
    use = function.body[-1].value
    rhs, assignment = alias_value(use, function)
    assert isinstance(rhs, ast.Call) and assignment.lineno == 2
    assert (
        alias_value(
            use,
            ast.parse(
                "def f():\n value = ENDPOINT\n value = OTHER\n return value\n"
            ).body[0],
        )
        is None
    )
    aliases = {"module": {"cast": "typing.cast"}}
    assert ast.unparse(cast_value(rhs, "module", aliases)) == "ENDPOINT"
    shadowed = ast.parse("cast = local\nvalue = cast(str, ENDPOINT)").body[1].value
    assert cast_value(shadowed, "module", {"module": {"cast": "local"}}) is None


def test_nominal_strategy_default_contract_is_source_bound(tmp_path):
    sources = {
        "backend.py": """from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from strategy import BaseStrategy
class BaseAuth:
    def __init__(self, strategy: BaseStrategy | None = None):
        self.strategy: BaseStrategy = strategy if strategy is not None else object()
    def setting(self, name, default=None):
        return self.strategy.setting(name, default=default, backend=self)
class OAuthAuth(BaseAuth):
    ENDPOINT = '/token'
    def lookup(self):
        return self.setting('ENDPOINT', self.ENDPOINT)
""",
        "strategy.py": """class BaseStrategy:
    def setting(self, name, default=None, backend=None):
        names = [name, name]
        if backend:
            names.insert(0, name)
        for value in names:
            try:
                return self.get_setting(value)
            except (AttributeError, KeyError):
                pass
        return default
""",
    }
    index, trees, paths = _index(tmp_path, sources)
    backend = paths["backend.py"]
    classes = {
        (path, node.name): node
        for path, tree in trees.items()
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    }
    chain = [
        (backend, "OAuthAuth", classes[(backend, "OAuthAuth")]),
        (backend, "BaseAuth", classes[(backend, "BaseAuth")]),
    ]
    call = next(
        node
        for node in ast.walk(classes[(backend, "OAuthAuth")])
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "setting"
    )
    result = setting_default(call, chain, index, classes)
    assert result and ast.unparse(result[0]) == "self.ENDPOINT"
    changed = sources["strategy.py"].replace("return default", "return None")
    bad_index, bad_trees, _ = _index(
        tmp_path / "changed", {**sources, "strategy.py": changed}
    )
    bad_classes = {
        (path, node.name): node
        for path, tree in bad_trees.items()
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    }
    bad_backend = (tmp_path / "changed/backend.py").resolve()
    bad_chain = [
        (bad_backend, "OAuthAuth", bad_classes[(bad_backend, "OAuthAuth")]),
        (bad_backend, "BaseAuth", bad_classes[(bad_backend, "BaseAuth")]),
    ]
    bad_call = next(
        node
        for node in ast.walk(bad_classes[(bad_backend, "OAuthAuth")])
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "setting"
    )
    assert setting_default(bad_call, bad_chain, bad_index, bad_classes) is None


def test_only_verified_return_preserving_decorator_is_transparent(tmp_path):
    index, trees, paths = _index(
        tmp_path,
        {
            "decorators.py": """import functools
def transparent(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except ValueError:
            raise
    return wrapper
""",
            "client.py": "from decorators import transparent\n@transparent\ndef target(self):\n    return self.url\n",
        },
    )
    decorator = trees[paths["client.py"]].body[1].decorator_list[0]
    imports = {
        paths["client.py"]: {"transparent": (paths["decorators.py"], "transparent")}
    }
    proof = forwarding_definition(paths["client.py"], decorator, index, imports)
    assert proof and proof[0] == paths["decorators.py"]
    bad_index, bad_trees, bad_paths = _index(
        tmp_path / "bad",
        {
            "decorators.py": """import functools
def transparent(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        return func('replacement')
    return wrapper
""",
            "client.py": "from decorators import transparent\n@transparent\ndef target(self):\n    return self.url\n",
        },
    )
    bad_decorator = bad_trees[bad_paths["client.py"]].body[1].decorator_list[0]
    assert (
        forwarding_definition(
            bad_paths["client.py"],
            bad_decorator,
            bad_index,
            {
                bad_paths["client.py"]: {
                    "transparent": (bad_paths["decorators.py"], "transparent")
                }
            },
        )
        is None
    )


class _boundary_Audit:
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


def _boundary_snapshot(tmp_path, source):
    path = (tmp_path / "client.py").resolve()
    raw = source.encode()
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    index = SourceSnapshotIndex(
        tmp_path.resolve(), {path: tree}, {path: raw}, {path: digest}
    )
    aliases = {path: _boundary_Audit._module_security_aliases(tree)}
    return index, tree, path, aliases


def test_local_typing_alias_mutation_vetoes_cast(tmp_path):
    source = """import requests
import typing as t
def replacement(*args): return "unrelated"
t.cast = replacement
class Client:
    ENDPOINT = "https://service.example/token"
    def endpoint(self): return t.cast(str, self.ENDPOINT)
    def dispatch(self, url): return requests.request("GET", url)
    def send(self): return self.dispatch(self.endpoint())
"""
    index, tree, path, aliases = _boundary_snapshot(tmp_path, source)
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
            _boundary_Audit(),
            SimpleNamespace(bind_source_call=bind_source_call),
        )
        is None
    )


def test_returned_parameter_alias_uses_the_current_callsite(tmp_path):
    source = """import requests
class Client:
    ENDPOINT = "https://service.example/token"
    def identity(self, value):
        alias = value
        return alias
    def send(self):
        return requests.request("GET", self.identity("https://other.example/"))
    def unused(self):
        return self.identity(self.ENDPOINT)
"""
    index, tree, path, aliases = _boundary_snapshot(tmp_path, source)
    fact = declaration_fact(index, path, tree.body[1].body[0])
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
            _boundary_Audit(),
            SimpleNamespace(bind_source_call=bind_source_call),
        )
        is None
    )


def test_formatted_literal_with_substitution_is_not_exact_endpoint_value(tmp_path):
    source = """import requests
class Client:
    ENDPOINT = "https://service.example/{tenant}/token"
    def endpoint(self): return self.ENDPOINT.format(tenant="alpha")
    def dispatch(self, url): return requests.request("GET", url)
    def send(self): return self.dispatch(self.endpoint())
"""
    index, tree, path, aliases = _boundary_snapshot(tmp_path, source)
    fact = declaration_fact(index, path, tree.body[1].body[0])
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
            _boundary_Audit(),
            SimpleNamespace(bind_source_call=bind_source_call),
        )
        is None
    )


def test_cast_transform_keeps_current_callsite_environment(tmp_path):
    source = """import requests
import typing
class Client:
    ENDPOINT = "https://service.example/token"
    def identity(self, value):
        alias = value
        return typing.cast(str, alias)
    def send(self): return requests.request("GET", self.identity("https://other.example/"))
    def unrelated(self): return self.identity(self.ENDPOINT)
"""
    _assert_sink_does_not_match_fact(tmp_path, source)


def test_format_transform_keeps_current_callsite_environment(tmp_path):
    source = """import requests
class Client:
    ENDPOINT = "https://service.example/token"
    def identity(self, value):
        alias = value
        return alias.format(**{})
    def send(self): return requests.request("GET", self.identity("https://other.example/"))
    def unrelated(self): return self.identity(self.ENDPOINT)
"""
    _assert_sink_does_not_match_fact(tmp_path, source)


def _assert_sink_does_not_match_fact(tmp_path, source):
    index, tree, path, aliases = _boundary_snapshot(tmp_path, source)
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
            _boundary_Audit(),
            SimpleNamespace(bind_source_call=bind_source_call),
        )
        is None
    )
