import ast
import hashlib
import pytest
from factoryline.review_audits import _security_aliases
from factoryline.semantic_credential_sensor import (
    configuration_and_credential_findings,
    credential_findings,
)
from factoryline import review_audits as audit
from factoryline import semantic_credential_sensor as sensors


@pytest.mark.parametrize("batch", [False, True])
def test_yaml_escape_scope_rejects_only_unrelated_roots(tmp_path, batch):
    from factoryline import finite_capture as capture

    module = ast.parse("import yaml\n")
    module._security_source_context = (tmp_path, {tmp_path / "y.py": b"import yaml\n"})
    if batch:
        module._security_oracle_context = {"_security_provider_batch_index": {}}
    seen = []
    helpers = (lambda *args: seen.append(True), lambda *args: True)
    scoped = sensors.cached_yaml_argument_escapes(module, helpers, root="yaml")
    unscoped = sensors.cached_yaml_argument_escapes(module, helpers)
    assert scoped is not unscoped
    for paths in ({"json"}, {"yaml_extra.load"}, {"yamlx", "my.yaml"}):
        assert capture._provider_argument_escapes(paths, scoped, None, {}, {})
    assert not seen
    for paths in ({"yaml"}, {"yaml.SafeLoader"}, {"json", "yaml.load"}):
        assert not capture._provider_argument_escapes(paths, scoped, None, {}, {})
    assert not capture._provider_argument_escapes({"json"}, unscoped, None, {}, {})
    assert len(seen) == 4


def test_yaml_same_source_map_rechecks_sibling_edits(tmp_path):
    main = tmp_path / "main.py"
    peer = tmp_path / "other.py"
    raw = b"import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n"
    sources = {main: raw, peer: b"import yaml\n"}
    tree = ast.parse(raw)
    tree._oracle_source_sha256 = hashlib.sha256(raw).hexdigest()
    tree._security_source_context = (tmp_path, sources)
    tree._security_builtin_identity_cache = {}
    tree._security_oracle_context = {
        "_security_provider_mutation_cache": {},
        "_security_provider_batch_index": {},
    }
    aliases = _security_aliases(list(ast.walk(tree)))
    decision = sensors.yaml_loader_provider_uncertain
    assert not decision(tree, aliases, "yaml.SafeLoader")
    sources[peer] = b"import yaml\nunknown(yaml.SafeLoader)\n"
    assert decision(tree, aliases, "yaml.SafeLoader")
    sources[peer] = b"import yaml\n"
    assert not decision(tree, aliases, "yaml.SafeLoader")


_OAUTH_PLACEHOLDER_SOURCE = """\
import tweepy as sdk
consumer_key = "CONSUMER_KEY"
consumer_secret = "CONSUMER_SECRET"
access_token = "ACCESS_TOKEN"
access_secret = "ACCESS_SECRET"
auth = sdk.OAuthHandler(consumer_key, consumer_secret)
auth.set_access_token(access_token, access_secret)
client = sdk.API(auth)
items = client.user_timeline()
account = client.get_user("example")
"""


def _captured_credential_snapshot(
    root, source, peers=None, *, relative="example.py", declaration=4
):
    from factoryline.credential_role_constructor_provider import SourceSnapshotIndex

    target = root / relative
    files = {target: source.encode()}
    files.update({root / name: text.encode() for name, text in (peers or {}).items()})
    snapshots, inventory = {}, {}
    for path, raw in files.items():
        tree = ast.parse(raw, filename=str(path))
        digest = hashlib.sha256(raw).hexdigest()
        tree._oracle_source_sha256 = digest
        snapshots[path] = tree
        inventory[path] = digest
    index = SourceSnapshotIndex(root, snapshots, files, inventory)
    return index, target, snapshots[target].body[declaration]


def test_oauth_placeholders_require_complete_captured_setup(tmp_path):
    from factoryline.provenance import captured_oauth_placeholder_proof

    index, path, node = _captured_credential_snapshot(
        tmp_path, _OAUTH_PLACEHOLDER_SOURCE
    )
    proof = captured_oauth_placeholder_proof(index, path, node)
    assert proof["literal_role"] == "COMPLETE_OAUTH_SETUP_FIELD_PLACEHOLDER"
    assert proof["slot"] == "access_token_secret"
    assert [row["provider"] for row in proof["transfers"]] == [
        "tweepy.OAuthHandler",
        "tweepy.OAuthHandler.set_access_token",
    ]
    assert proof["credential_literal_observation"] == "RETAINED"


@pytest.mark.parametrize(
    "original,replacement",
    [
        ('"ACCESS_SECRET"', '"synthetic-configured-value"'),
        ('"CONSUMER_SECRET"', '"synthetic-other-slot"'),
        ("consumer_key, consumer_secret", "consumer_secret, consumer_key"),
        ("access_token, access_secret", "access_secret, access_token"),
        ("import tweepy as sdk", "import unknown_provider as sdk"),
        ("client = sdk.API(auth)", "client = sdk.API(other_auth)"),
        ('account = client.get_user("example")', "publish(access_secret)"),
        ('account = client.get_user("example")', "publish(auth)"),
        ('account = client.get_user("example")', "sdk.OAuthHandler = other"),
        ('account = client.get_user("example")', "access_secret = other"),
    ],
)
def test_oauth_placeholder_proof_retains_unresolved_credential_use(
    tmp_path, original, replacement
):
    from factoryline.provenance import captured_oauth_placeholder_proof

    source = _OAUTH_PLACEHOLDER_SOURCE.replace(original, replacement)
    index, path, node = _captured_credential_snapshot(tmp_path, source)
    assert captured_oauth_placeholder_proof(index, path, node) is None


@pytest.mark.parametrize(
    "tail",
    [
        "from example import access_secret as marker\npublish(marker)\n",
        "from .example import access_secret as marker\npublish(marker)\n",
        "from . import example as owning_module\npublish(owning_module.access_secret)\n",
    ],
)
def test_oauth_placeholder_retains_on_defining_module_reimport(tmp_path, tail):
    from factoryline.provenance import captured_oauth_placeholder_proof

    source = _OAUTH_PLACEHOLDER_SOURCE + tail
    index, path, node = _captured_credential_snapshot(tmp_path, source)
    assert captured_oauth_placeholder_proof(index, path, node) is None


@pytest.mark.parametrize("regular_package", [True, False])
def test_oauth_placeholder_retains_on_parent_package_access(tmp_path, regular_package):
    from factoryline.provenance import captured_oauth_placeholder_proof

    peers = {"tutorial/__init__.py": ""} if regular_package else {}
    args = (tmp_path, _OAUTH_PLACEHOLDER_SOURCE)
    index, path, node = _captured_credential_snapshot(
        *args, peers, relative="tutorial/example.py"
    )
    assert captured_oauth_placeholder_proof(index, path, node)

    peers["peer.py"] = (
        "import tutorial as package\npublish(package.example.access_secret)"
    )
    index, path, node = _captured_credential_snapshot(
        *args, peers, relative="tutorial/example.py"
    )
    assert captured_oauth_placeholder_proof(index, path, node) is None


@pytest.mark.parametrize(
    "peers",
    [
        {"tweepy.py": "OAuthHandler = unknown"},
        {"peer.py": "import example as client\nconsume(client.access_secret)"},
        {"peer.py": "import tweepy\ntweepy.OAuthHandler = alternate"},
        {"peer.py": "from unittest import mock\nchange = mock.patch"},
        {
            "peer.py": "from sys import modules as modules_registry\nmodules_registry['tweepy'].API = alternate"
        },
        {"peer.py": "from sys import modules as registry\nobserve(registry['sample'])"},
    ],
)
def test_oauth_placeholder_retains_on_unclosed_captured_peer(tmp_path, peers):
    from factoryline.provenance import captured_oauth_placeholder_proof

    index, path, node = _captured_credential_snapshot(
        tmp_path, _OAUTH_PLACEHOLDER_SOURCE, peers
    )
    assert captured_oauth_placeholder_proof(index, path, node) is None


_OAUTH_LOCATOR_SOURCE = """\
import aiohttp as transport
from application import settings
endpoint = "https://github.com/login/oauth/access_token"

async def exchange(code):
    url = f"{endpoint}?client_id={settings.key}&client_secret={settings.secret}&code={code}"
    async with transport.ClientSession() as client:
        async with client.post(url) as response:
            parsed = await response.json()
            return parsed["access_token"]
"""

_OAUTH_LOCATOR_MOCK = """\
from aioresponses import aioresponses as capture
from application import settings
from service import endpoint as route

async def check_exchange():
    with capture() as fake:
        code = "test-code"
        url = f"{route}?client_id={settings.key}&client_secret={settings.secret}&code={code}"
        fake.post(url, status=200, payload={"access_token": "sample"})
"""

_METHOD_INSPECTION = """\
import inspect as members
import asgi_sitemaps as sitemaps

class Example(sitemaps.Sitemap):
    def __init__(self):
        super().__init__()
        self.prefix = "items"

    async def items(self):
        for name, method in members.getmembers(self, predicate=members.ismethod):
            yield name

sitemap = sitemaps.SitemapApp(Example(), domain="example.test")
"""


def _oauth_locator_snapshot(root, source, peers=None):
    return _captured_credential_snapshot(
        root, source, peers, relative="service.py", declaration=2
    )


def test_oauth_service_locator_proves_http_and_mock_url_slots(tmp_path):
    from factoryline.provenance import (
        captured_oauth_service_locator_proof,
        oauth_service_locator_proof_helpers,
    )

    index, path, node = _oauth_locator_snapshot(
        tmp_path,
        _OAUTH_LOCATOR_SOURCE,
        {"peer.py": _OAUTH_LOCATOR_MOCK, "introspection.py": _METHOD_INSPECTION},
    )
    proof = captured_oauth_service_locator_proof(index, path, node)
    assert captured_oauth_service_locator_proof in oauth_service_locator_proof_helpers()
    assert proof["literal_role"] == "PUBLIC_OAUTH_TOKEN_ENDPOINT"
    transfers = {row["provider"]: row for row in proof["transfers"]}
    assert set(transfers) == {
        "aiohttp.ClientSession.post",
        "aioresponses.aioresponses.post",
    }
    assert all(row["slot"] == "url" for row in transfers.values())
    assert len(transfers["aiohttp.ClientSession.post"]["response_token_span"]) == 4
    assert (
        len(transfers["aiohttp.ClientSession.post"]["separate_query_operand_spans"])
        == 3
    )
    assert proof["credential_literal_observation"] == "RETAINED"


@pytest.mark.parametrize(
    "original,replacement",
    [
        (
            "https://github.com/login/oauth/access_token",
            "https://unknown.test/oauth/token",
        ),
        ("client_secret={settings.secret}", "client_secret={endpoint}"),
        ("client_secret={settings.secret}", "client_secret={settings.key}"),
        ("&code={code}", "&code={unknown}"),
        ("client.post(url)", "client.post(other, data=url)"),
        ("client.post(url)", "client.get(url)"),
        ("client.post(url)", "client.post(url, data=endpoint)"),
        ('parsed["access_token"]', 'parsed["token_name"]'),
        ("import aiohttp as transport", "import unrelated as transport"),
        ("    url =", "    transport = foreign\n    url ="),
        ("    url =", "    global client\n    url ="),
        ("    url =", "    observe(endpoint)\n    url ="),
        (
            "async def exchange(code):",
            "import service as owner\n\nasync def exchange(code):\n"
            "    matches = owner.endpoint == expected",
        ),
        (
            "async def exchange(code):",
            "from service import endpoint as alternate\n\nasync def exchange(code):\n"
            "    matches = alternate == expected",
        ),
    ],
)
def test_oauth_service_locator_retains_unproved_bindings(
    tmp_path, original, replacement
):
    from factoryline.provenance import captured_oauth_service_locator_proof

    source = _OAUTH_LOCATOR_SOURCE.replace(original, replacement)
    index, path, node = _oauth_locator_snapshot(tmp_path, source)
    assert captured_oauth_service_locator_proof(index, path, node) is None


@pytest.mark.parametrize(
    "peers",
    [
        {"aiohttp.py": "ClientSession = unknown"},
        {"peer.py": "import aiohttp\naiohttp.ClientSession.post = other"},
        {"peer.py": "import service as target\ntarget.transport = other"},
        {"peer.py": "from service import endpoint as value\nconsume(value)"},
        {"peer.py": "import service\nconsume(service.endpoint)"},
        {"peer.py": "from service import exchange\nconsume(exchange.__globals__)"},
        {"peer.py": _METHOD_INSPECTION + "\nmembers.ismethod = other"},
        {"peer.py": _METHOD_INSPECTION + "\nmembers.getmembers = other"},
        {
            "inspection.py": _METHOD_INSPECTION,
            "peer.py": "import inspection as target\ntarget.members = other",
        },
        {"peer.py": _METHOD_INSPECTION.replace("import inspect", "import unknown")},
        {"peer.py": _METHOD_INSPECTION, "inspect.py": "ismethod = other"},
        {"peer.py": _METHOD_INSPECTION, "asgi_sitemaps.py": "Sitemap = other"},
        {"peer.py": _METHOD_INSPECTION + "\nsitemaps.SitemapApp = other"},
        {"peer.py": _METHOD_INSPECTION + "\nconsume(Example)"},
        {"peer.py": _METHOD_INSPECTION.replace("(sitemaps.Sitemap)", "(unknown)")},
        {
            "peer.py": _METHOD_INSPECTION.replace(
                "items(self)", "items(self, target)"
            ).replace("getmembers(self", "getmembers(target")
        },
        {
            "peer.py": _METHOD_INSPECTION.replace(
                "items(self)", "items(ignored, /, self)"
            )
        },
        {
            "peer.py": _METHOD_INSPECTION.replace(
                "    async def items",
                "    def __dir__(self):\n        return []\n\n    async def items",
            )
        },
        {
            "peer.py": _METHOD_INSPECTION.replace(
                'self.prefix = "items"', "self.prefix = source()"
            )
        },
        {"peer.py": _OAUTH_LOCATOR_MOCK.replace("fake.post(url", "fake.post(other")},
        {"peer.py": _OAUTH_LOCATOR_MOCK.replace("aioresponses import", "other import")},
        {"peer.py": _OAUTH_LOCATOR_MOCK, "aioresponses.py": "aioresponses = unknown"},
        {
            "fixture.py": _OAUTH_LOCATOR_MOCK,
            "peer.py": "import fixture as target\ntarget.capture = other",
        },
    ],
)
def test_oauth_service_locator_retains_unresolved_peer_consumers(tmp_path, peers):
    from factoryline.provenance import captured_oauth_service_locator_proof

    index, path, node = _oauth_locator_snapshot(tmp_path, _OAUTH_LOCATOR_SOURCE, peers)
    assert captured_oauth_service_locator_proof(index, path, node) is None


def _scan(source):
    tree = ast.parse(source)
    return credential_findings(
        tree, _security_aliases(list(ast.walk(tree))), "sample.py"
    )


def _premise_scan(source):
    from pathlib import Path

    return audit._security_scan_tree(
        Path("."), Path("application.py"), ast.parse(source)
    )


def _captured_log_scan(tmp_path, app_source, settings_source=None, *, startup=True):
    from pathlib import Path
    from factoryline.credential_role_constructor_provider import SourceSnapshotIndex

    files = {"app.py": app_source}
    if settings_source is not None:
        files["project/__init__.py"] = ""
        files["project/settings.py"] = settings_source
    if startup:
        files["manage.py"] = (
            "import os, sys\n"
            "from django.core.management import execute_from_command_line\n"
            "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'project.settings')\n"
            "if __name__ == '__main__':\n"
            "    execute_from_command_line(sys.argv)\n"
        )
    snapshots, source_bytes, inventory = {}, {}, {}
    for relative, source in files.items():
        path = Path(tmp_path, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = source.encode("utf-8")
        path.write_bytes(raw)
        tree = ast.parse(raw, filename=str(path))
        digest = hashlib.sha256(raw).hexdigest()
        tree._oracle_source_sha256 = digest
        snapshots[path] = tree
        source_bytes[path] = raw
        inventory[path] = digest
    index = SourceSnapshotIndex(Path(tmp_path), snapshots, source_bytes, inventory)
    app_path = Path(tmp_path, "app.py")
    app_tree = snapshots[app_path]
    app_tree._security_source_model = index
    with audit._security_only_scan_context(True):
        return audit._security_scan_tree(
            Path(tmp_path),
            app_path,
            app_tree,
            oracle_context={"_security_source_context": (Path(tmp_path), source_bytes)},
        )


_PLAIN_DJANGO_LOGGING = (
    "LOGGING = {\n"
    " 'version': 1, 'disable_existing_loggers': False,\n"
    " 'formatters': {'plain': {'format': '%(levelname)s %(message)s'}},\n"
    " 'handlers': {'console': {'class': 'logging.StreamHandler', 'formatter': 'plain', 'level': 'WARNING'}},\n"
    " 'root': {'handlers': ['console'], 'level': 'WARNING'},\n"
    "}\n"
)


@pytest.mark.parametrize("member", ["args", "form"])
def test_request_mapping_data_member_native_sink_admission(tmp_path, member):
    source = (
        "import subprocess\nfrom flask import request\n"
        "def view():\n"
        f"    value = request.{member}['cmd']\n"
        "    eval(value)\n"
        "    subprocess.call(value, shell=True)\n"
    )
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    with audit._security_only_scan_context(True):
        report = audit.security_scan(tmp_path, cache_enabled=False)
    selected = {
        row["raw_finding"]["code"]: row
        for row in report["finding_tier_report"]["ledger"]
        if row["raw_finding"]["code"]
        in {"SECURITY_DYNAMIC_EXECUTION", "SECURITY_SHELL_COMMAND"}
    }
    assert set(selected) == {"SECURITY_DYNAMIC_EXECUTION", "SECURITY_SHELL_COMMAND"}
    for row in selected.values():
        assert row["tier"] == "SUPPORTED_DEFECT"
        assert row["evidence"] == "source_bound_native_security_precondition"
        assert (
            row["raw_finding"]["facts"]["security_precondition"]["status"]
            == "SUPPORTED"
        )


@pytest.mark.parametrize("member", ["args", "form"])
@pytest.mark.parametrize(
    "setup,expression",
    [
        ("request = replacement\n", "request.{member}['cmd']"),
        ("request.{member} = replacement\n", "request.{member}['cmd']"),
        ("request.{member}['cmd'] = replacement\n", "request.{member}['cmd']"),
        ("consume(request.{member})\n", "request.{member}['cmd']"),
        ("", "request.{member}[selector]"),
    ],
)
def test_request_mapping_data_member_preserves_uncertain_providers(
    member, setup, expression
):
    source = (
        "import subprocess\nfrom flask import request\ndef view():\n    "
        + setup.format(member=member).replace("\n", "\n    ")
        + "value = "
        + expression.format(member=member)
        + "\n    eval(value)\n    subprocess.call(value, shell=True)\n"
    )
    rows = _premise_scan(source)
    selected = [
        row
        for row in rows
        if row["code"] in {"SECURITY_DYNAMIC_EXECUTION", "SECURITY_SHELL_COMMAND"}
    ]
    assert {row["code"] for row in selected} == {
        "SECURITY_DYNAMIC_EXECUTION",
        "SECURITY_SHELL_COMMAND",
    }
    assert not any(
        row.get("facts", {}).get("security_precondition") for row in selected
    )


@pytest.mark.parametrize("member", ["args", "form"])
@pytest.mark.parametrize(
    "sibling_body",
    [
        "mapping['cmd'] = 'fixed'\n",
        "mutate(mapping)\n",
        "return mapping\n",
        "return mapping[selector]\n",
        "request.{member} = replacement\n",
        "flask.request = replacement\n",
    ],
)
def test_request_mapping_data_member_captured_sibling_risks_remain_visible(
    tmp_path, member, sibling_body
):
    (tmp_path / "app.py").write_text(
        "import subprocess\nfrom flask import request\n"
        "def view():\n"
        f"    value = request.{member}['cmd']\n"
        "    eval(value)\n    subprocess.call(value, shell=True)\n",
        encoding="utf-8",
    )
    (tmp_path / "sibling.py").write_text(
        "import flask\nfrom flask import request\ndef read_mapping():\n"
        f"    mapping = request.{member}\n"
        "    " + sibling_body.format(member=member),
        encoding="utf-8",
    )
    with audit._security_only_scan_context(True):
        report = audit.security_scan(tmp_path, cache_enabled=False)
    selected = [
        row
        for row in report["finding_tier_report"]["ledger"]
        if row["raw_finding"]["path"] == "app.py"
        and row["raw_finding"]["code"]
        in {"SECURITY_DYNAMIC_EXECUTION", "SECURITY_SHELL_COMMAND"}
    ]
    assert len(selected) == 2
    assert all(row["tier"] != "SUPPORTED_DEFECT" for row in selected)


@pytest.mark.parametrize("member", ["args", "form"])
def test_request_mapping_data_member_rejects_shadowed_parameter(member):
    rows = _premise_scan(
        "from flask import request\ndef view(request):\n"
        f"    value = request.{member}['cmd']\n    eval(value)\n"
    )
    assert not any(row.get("facts", {}).get("security_precondition") for row in rows)


@pytest.mark.parametrize(
    "helper, invocation",
    [
        (
            "def identity(value):\n    alias = value\n    return alias\n",
            "identity(request.get_data(as_text=True))",
        ),
        (
            "def identity(value, /, *, extra=''):\n    alias = value\n    return alias\n",
            "identity(request.get_data(as_text=True), extra='')",
        ),
        (
            "def identity(value, fallback=''):\n    alias = value\n    return alias\n",
            "identity(value=request.get_data(as_text=True))",
        ),
    ],
)
def test_native_flow_helper_return_reaches_primary_verdict(helper, invocation):
    """Native precondition binding follows the exact request argument through one supported helper return."""
    findings = _premise_scan(
        "from flask import request\n" + helper + f"eval({invocation})\n"
    )
    dynamic = [x for x in findings if x["code"] == "SECURITY_DYNAMIC_EXECUTION"]
    assert len(dynamic) == 1
    assert dynamic[0]["facts"]["security_precondition"]["status"] == "SUPPORTED"


def test_forward_scan_skips_projection_without_local_helper(monkeypatch):
    from factoryline import finite_capture, review_integrity

    call = ast.parse("provider.consume(value)", mode="eval").body

    def unexpected_projection(*args):
        pytest.fail("Forwarding cannot use a call without a source-local helper")

    monkeypatch.setattr(
        review_integrity, "_security_expr_tainted", unexpected_projection
    )
    assert (
        finite_capture._security_forward_helper_candidate(
            call, set(), {}, review_integrity
        )
        is None
    )


@pytest.mark.parametrize(
    "body, invocation",
    [
        ("alias = value\n    eval(alias)", "consume(request.get_data(as_text=True))"),
        ("eval(value)", "consume(value=request.get_data(as_text=True))"),
    ],
)
def test_native_flow_actual_argument_reaches_callee_sink(body, invocation):
    """security_forward_helper_sources and bind_native_input_precondition map the request actual only to the callee's modeled sink."""
    findings = _premise_scan(
        "from flask import request\ndef consume(value):\n    "
        + body
        + "\n"
        + invocation
        + "\n"
    )
    dynamic = [x for x in findings if x["code"] == "SECURITY_DYNAMIC_EXECUTION"]
    assert len(dynamic) == 1
    assert dynamic[0]["facts"]["security_precondition"]["status"] == "SUPPORTED"


@pytest.mark.parametrize(
    "helper, invocation, mutation",
    [
        (
            "def identity(value):\n    value = '1'\n    return value\n",
            "identity(request.get_data(as_text=True))",
            "",
        ),
        (
            "def identity(value):\n    alias = opaque(value)\n    return alias\n",
            "identity(request.get_data(as_text=True))",
            "",
        ),
        ("def identity(value):\n    return value\n", "identity(*values)", ""),
        (
            "def identity(value='1'):\n    return value\n",
            "identity()",
            "value = request.get_data(as_text=True)\n",
        ),
        (
            "def identity(value):\n    return value\n",
            "identity(request.get_data(as_text=True))",
            "identity.__code__ = replacement\n",
        ),
        (
            "@decorate\ndef identity(value):\n    return value\n",
            "identity(request.get_data(as_text=True))",
            "",
        ),
        (
            "def identity(value):\n    return identity(value)\n",
            "identity(request.get_data(as_text=True))",
            "",
        ),
    ],
)
def test_native_flow_unproved_helpers_retain_raw_without_support(
    helper, invocation, mutation
):
    findings = _premise_scan(
        "from flask import request\n" + helper + mutation + f"eval({invocation})\n"
    )
    dynamic = [x for x in findings if x["code"] == "SECURITY_DYNAMIC_EXECUTION"]
    assert len(dynamic) == 1
    assert "security_precondition" not in dynamic[0]["facts"]


@pytest.mark.parametrize(
    "body, suffix",
    [
        ("value = '1'\n    eval(value)", "consume(request.get_data(as_text=True))"),
        ("eval(value)", "consume(opaque(request.get_data(as_text=True)))"),
        ("return\n    eval(value)", "consume(request.get_data(as_text=True))"),
        (
            "eval(value)",
            "consume.__code__ = replacement\nconsume(request.get_data(as_text=True))",
        ),
    ],
)
def test_native_flow_callee_unknown_or_killed_flow_retains_raw(body, suffix):
    findings = _premise_scan(
        "from flask import request\ndef consume(value):\n    "
        + body
        + "\n"
        + suffix
        + "\n"
    )
    dynamic = [x for x in findings if x["code"] == "SECURITY_DYNAMIC_EXECUTION"]
    assert len(dynamic) == 1
    assert "security_precondition" not in dynamic[0]["facts"]


@pytest.mark.parametrize("as_text, supported", [(False, True), (True, False)])
def test_native_flow_pickle_argument_kind_preserved(as_text, supported):
    findings = _premise_scan(
        "import pickle\nfrom flask import request\n"
        "def consume(value):\n    alias = value\n    return pickle.loads(alias)\n"
        f"consume(request.get_data(as_text={as_text!r}))\n"
    )
    dynamic = [x for x in findings if x["code"] == "SECURITY_UNSAFE_DESERIALIZATION"]
    assert len(dynamic) == 1
    assert bool(dynamic[0]["facts"].get("security_precondition")) is supported


@pytest.mark.parametrize(
    "mutation",
    [
        "alias = identity\nalias.__code__ = replacement\n",
        "setattr(identity, '__code__', replacement)\n",
        "mutator(identity)\n",
        "identity.__defaults__ = (replacement,)\n",
    ],
)
def test_native_flow_provider_capability_mutation_abstains(mutation):
    findings = _premise_scan(
        "from flask import request\ndef identity(value):\n    alias = value\n    return alias\n"
        + mutation
        + "eval(identity(request.get_data(as_text=True)))\n"
    )
    dynamic = [x for x in findings if x["code"] == "SECURITY_DYNAMIC_EXECUTION"]
    assert len(dynamic) == 1
    assert "security_precondition" not in dynamic[0]["facts"]


def test_provider_stability_is_shared_only_for_relevant_native_findings(monkeypatch):
    from factoryline import semantic_credential_sensor as sensors

    checked = []
    original = sensors.security_precondition_providers_stable

    def count_check(tree, aliases, nodes):
        checked.append(tree)
        return original(tree, aliases, nodes)

    monkeypatch.setattr(sensors, "security_precondition_providers_stable", count_check)
    _premise_scan("def transform(value):\n    return str(value)\n")
    assert checked == []

    findings = _premise_scan(
        "from flask import request\n"
        "eval(request.get_data(as_text=True))\n"
        "exec(request.get_data(as_text=True))\n"
    )
    dynamic = [row for row in findings if row["code"] == "SECURITY_DYNAMIC_EXECUTION"]
    assert len(dynamic) == 2
    assert all(
        row["facts"]["security_precondition"]["status"] == "SUPPORTED"
        for row in dynamic
    )
    assert len(checked) == 1


def test_native_flow_precondition_is_independently_recomputed():
    """Independent binding recomputation preserves a source-bound helper alias and rejects changed code."""
    source = (
        "from flask import request\ndef identity(value):\n    alias = value\n    return alias\n"
        "eval(identity(request.get_data(as_text=True)))\n"
    )
    report = _private_key_auth_tiers(source)
    row = next(
        x
        for x in report["ledger"]
        if x["raw_finding"]["code"] == "SECURITY_DYNAMIC_EXECUTION"
    )
    assert row["tier"] == "SUPPORTED_DEFECT"
    # Keep the claimed fact but replace the helper's actual implementation.
    changed = source.replace("alias = value", "alias = '1'")
    report = _private_key_auth_tiers(changed, findings=_premise_scan(source))
    row = next(
        x
        for x in report["ledger"]
        if x["raw_finding"]["code"] == "SECURITY_DYNAMIC_EXECUTION"
    )
    assert row["tier"] == "NEEDS_CONTEXT"


@pytest.mark.parametrize("tamper", ["trace", "empty", "none", "extra"])
def test_native_flow_witness378_supplied_claims_are_not_discarded(tamper):
    from factoryline.primitive_observation_binding import _regenerate_native_findings

    source = (
        "from flask import request\ndef identity(value):\n    return value\n"
        "eval(identity(request.get_data(as_text=True)))\n"
    )
    findings = _regenerate_native_findings("application.py", source.encode())
    premise = findings[0]["facts"]["security_precondition"]
    assert "input_value_flow" in premise
    if tamper == "trace":
        premise["input_value_flow"]["trace_sha256"] = "0" * 64
    elif tamper == "empty":
        premise["input_value_flow"] = {}
    elif tamper == "none":
        premise["input_value_flow"] = None
    else:
        premise.pop("input_value_flow")
        premise["unverified_field"] = True
    report = _private_key_auth_tiers(source, findings=findings)
    assert report["ledger"][0]["tier"] == "NEEDS_CONTEXT"


@pytest.mark.parametrize(
    "source",
    [
        "def identity(value):\n    return value\n    yield None\neval(identity(request.get_data(as_text=True)))\n",
        "def consume(value):\n    yield None\n    eval(value)\nconsume(request.get_data(as_text=True))\n",
        "def consume(value):\n    opaque_effect()\n    eval(value)\nconsume(request.get_data(as_text=True))\n",
        "def identity(value, other=opaque_effect()):\n    return value\neval(identity(request.get_data(as_text=True)))\n",
        "def consume(value):\n    doomed = 1 / 0\n    eval(value)\nconsume(request.get_data(as_text=True))\n",
        "def identity(value: 1 / 0):\n    return value\neval(identity(request.get_data(as_text=True)))\n",
        "def consume(value):\n    alias: opaque_effect() = value\n    eval(alias)\nconsume(request.get_data(as_text=True))\n",
        "def consume(value):\n    doomed = value / 2\n    eval(value)\nconsume(request.get_data(as_text=True))\n",
        "def identity(value):\n    return value / 2\neval(identity(request.get_data(as_text=True)))\n",
        "def consume(value):\n    eval(value)\nconsume(request.get_data(as_text=True) / 2)\n",
        "def identity(value):\n    alias: opaque_effect() = value\n    return alias\neval(identity(request.get_data(as_text=True)))\n",
        "def identity(value=undefined_default):\n    return value\neval(identity(request.get_data(as_text=True)))\n",
    ],
)
def test_native_flow_generator_or_opaque_effect_does_not_certify(source):
    findings = _premise_scan("from flask import request\n" + source)
    dynamic = [x for x in findings if x["code"] == "SECURITY_DYNAMIC_EXECUTION"]
    assert len(dynamic) == 1
    assert "security_precondition" not in dynamic[0]["facts"]


def test_native_flow_provider_guard_reuse_is_limited_to_one_source_scan(monkeypatch):
    from factoryline import intent_quality

    inspected = []
    original = intent_quality._sanitizer_provider_mutated

    def counted(module, call, aliases, expected, head, reader):
        if expected == "identity":
            inspected.append(id(module))
        return original(module, call, aliases, expected, head, reader)

    monkeypatch.setattr(intent_quality, "_sanitizer_provider_mutated", counted)
    source = (
        "from flask import request\ndef identity(value):\n    alias = value\n    return alias\n"
        "eval(identity(request.get_data(as_text=True)))\n"
        "eval(identity(request.get_data(as_text=True)))\n"
    )
    assert len(_premise_scan(source)) == 2
    assert len(inspected) == 1
    mutated = source.replace(
        "eval(identity", "identity.__code__ = replacement\neval(identity", 1
    )
    findings = _premise_scan(mutated)
    assert len(inspected) == 2
    assert all("security_precondition" not in finding["facts"] for finding in findings)


@pytest.mark.parametrize("length, supported", [(2, True), (10, False)])
def test_native_flow_helper_depth_cutoff_never_becomes_support(length, supported):
    functions = [
        f"def helper{i}(value):\n    return "
        + (f"helper{i + 1}(value)\n" if i + 1 < length else "value\n")
        for i in range(length)
    ]
    findings = _premise_scan(
        "from flask import request\n"
        + "".join(functions)
        + "eval(helper0(request.get_data(as_text=True)))\n"
    )
    dynamic = [x for x in findings if x["code"] == "SECURITY_DYNAMIC_EXECUTION"]
    assert len(dynamic) == 1
    assert bool(dynamic[0]["facts"].get("security_precondition")) is supported


def _configuration_tiers277(files, *, omit=()):
    from hashlib import sha256
    from pathlib import Path
    from factoryline.primitive_observation_binding import build_finding_tier_report

    sources = {name: value.encode() for name, value in files.items()}
    findings = audit._security_scan_tree(
        Path("."),
        Path("service/settings.py"),
        ast.parse(sources["service/settings.py"]),
    )
    assert any(item["code"] == "SECURITY_HARDCODED_SECRET" for item in findings)
    return build_finding_tier_report(
        findings,
        [],
        [
            {"path": name, "sha256": sha256(raw).hexdigest()}
            for name, raw in sources.items()
        ],
        {name: raw for name, raw in sources.items() if name not in omit},
        coverage_state=True,
        partition_state="VALIDATED",
    )


def _configuration_files277(runner):
    return {
        "service/__init__.py": "",
        "service/settings.py": 'SECRET_KEY = "published-weak-value"\n',
        "service/start.py": runner,
        "service/urls.py": 'from django.contrib import admin\nfrom django.urls import path\nurlpatterns = [path("admin/", admin.site.urls)]\n',
    }


def test_django_test_domain_evidence_rejects_unconfigured_test_path():
    from hashlib import sha256
    from factoryline.credential_identity_audit import django_test_domain_evidence
    from factoryline.semantic_credential_sensor import signing_configuration_inventory

    files = _configuration_files277(_DJANGO_SESSION_START)
    path = "tests/settings.py"
    files["tests/__init__.py"] = ""
    files[path] = files["service/settings.py"]
    sources = {name: value.encode() for name, value in files.items()}
    context = signing_configuration_inventory(
        sources, {name: sha256(raw).hexdigest() for name, raw in sources.items()}
    )

    assert context is not None
    assert (
        django_test_domain_evidence(
            context, path, {}, {"model": "django.admin.feedback.v1"}
        )
        is None
    )


_DJANGO_SESSION_SETTINGS = (
    'SECRET_KEY = "published-session-signing-material"\n'
    'INSTALLED_APPS = ["django.contrib.auth", "django.contrib.sessions", "django.contrib.messages"]\n'
    'MIDDLEWARE = ["django.contrib.sessions.middleware.SessionMiddleware", '
    '"django.contrib.auth.middleware.AuthenticationMiddleware", '
    '"django.contrib.messages.middleware.MessageMiddleware"]\n'
    'ROOT_URLCONF = "service.urls"\n'
)
_DJANGO_SESSION_START = (
    "import os\nfrom django.core.wsgi import get_wsgi_application\n"
    'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "service.settings")\n'
    "application = get_wsgi_application()\n"
)


@pytest.mark.parametrize("sequence", ["list", "tuple"])
@pytest.mark.parametrize(
    "material", ["published-session-signing-material", "YOUR SECRET KEY"]
)
def test_operative_signing_default_evidence_requires_framework_session_authority(
    sequence,
    material,
):
    """The native tier joins the declaration, configured consumers and startup."""
    from hashlib import sha256

    files = _configuration_files277(_DJANGO_SESSION_START)
    settings = _DJANGO_SESSION_SETTINGS.replace(
        "published-session-signing-material", material
    )
    if sequence == "tuple":
        settings = settings.replace("[", "(").replace("]", ")")
    files["service/settings.py"] = settings
    row = _configuration_tiers277(files)["ledger"][0]
    assert row["tier"] == "SUPPORTED_DEFECT"
    assert row["evidence"] == "source_bound_selected_framework_feedback_default"
    proof = row["credential_authority_observation"]
    assert proof["framework"] == "django"
    assert proof["consumer_role"] == "signed_feedback_integrity"
    assert proof["deployment"] == "UNASSESSED"
    assert proof["runtime_execution"] == "not_performed"
    assert len(proof["transfers"]) >= 7
    assert {p["path"] for p in proof["transfers"]} == {
        "service/settings.py",
        "service/start.py",
        "service/urls.py",
    }
    for span in proof["transfers"]:
        assert span["sha256"] == sha256(files[span["path"]].encode()).hexdigest()
    assert row["raw_finding"]["severity"] == "CRITICAL"


@pytest.mark.parametrize(
    ("replacement", "extra"),
    [
        pytest.param(
            _DJANGO_SESSION_SETTINGS.replace("django.contrib.auth", "other.auth"),
            {},
            id="no-auth-consumer",
        ),
        pytest.param(
            _DJANGO_SESSION_SETTINGS.replace(
                "django.contrib.sessions", "other.sessions"
            ),
            {},
            id="no-session-consumer",
        ),
        pytest.param(
            _DJANGO_SESSION_SETTINGS + "MIDDLEWARE.clear()\n",
            {},
            id="container-mutation",
        ),
        pytest.param(
            _DJANGO_SESSION_SETTINGS + "alias = MIDDLEWARE\nalias.clear()\n",
            {},
            id="aliased-container-mutation",
        ),
        pytest.param(
            _DJANGO_SESSION_SETTINGS + "MIDDLEWARE = []\n", {}, id="replaced-consumers"
        ),
        pytest.param(
            _DJANGO_SESSION_SETTINGS,
            {"consumer.py": "import service.settings as cfg\ncfg.MIDDLEWARE.clear()\n"},
            id="foreign-container-mutation",
        ),
        pytest.param(
            _DJANGO_SESSION_SETTINGS,
            {
                "consumer.py": "from service.settings import MIDDLEWARE as layers\nlayers.clear()\n"
            },
            id="imported-container-mutation",
        ),
        pytest.param(
            _DJANGO_SESSION_SETTINGS,
            {
                "consumer.py": "from .service.settings import MIDDLEWARE as layers\nlayers.clear()\n"
            },
            id="relative-imported-container-mutation",
        ),
        pytest.param(
            _DJANGO_SESSION_SETTINGS,
            {
                "consumer.py": "from django.conf import settings\nsettings.MIDDLEWARE = []\n"
            },
            id="lazy-settings-replacement",
        ),
        pytest.param(
            _DJANGO_SESSION_SETTINGS,
            {"django/__init__.py": ""},
            id="local-framework-shadow",
        ),
        pytest.param(
            _DJANGO_SESSION_SETTINGS,
            {
                "consumer.py": "import django.contrib.sessions.middleware as backend\nbackend.SessionMiddleware = fake\n"
            },
            id="foreign-session-provider-replacement",
        ),
    ],
)
def test_framework_session_authority_abstains_on_incomplete_or_mutated_roles(
    replacement, extra
):
    files = _configuration_files277(_DJANGO_SESSION_START)
    files["service/settings.py"] = replacement
    files.update(extra)
    if "consumer.py" in extra:
        files["service/consumer.py"] = files.pop("consumer.py").replace(
            "from .service.settings", "from .settings"
        )
        files["service/start.py"] = (
            "import service.consumer\n" + files["service/start.py"]
        )
    row = _configuration_tiers277(files)["ledger"][0]
    assert row["tier"] == "NEEDS_CONTEXT"
    assert row["raw_finding"]["severity"] == "CRITICAL"
    assert "credential_authority_observation" not in row


def test_framework_session_authority_rejects_stale_inventory_and_wrong_startup():
    files = _configuration_files277(_DJANGO_SESSION_START)
    files["service/settings.py"] = _DJANGO_SESSION_SETTINGS
    assert (
        _configuration_tiers277(files, omit=("service/start.py",))["tier_counts"][
            "SUPPORTED_DEFECT"
        ]
        == 0
    )
    assert (
        _configuration_tiers277(files, omit=("service/urls.py",))["tier_counts"][
            "SUPPORTED_DEFECT"
        ]
        == 0
    )
    files["service/start.py"] = _DJANGO_SESSION_START.replace(
        "service.settings", "other.settings"
    )
    assert _configuration_tiers277(files)["tier_counts"]["SUPPORTED_DEFECT"] == 0


@pytest.mark.parametrize(
    "forgery", ["old_configuration_tuple", "effect_string", "hash_bound_effect"]
)
def test_selected_consumer_authority_requires_regenerated_receipt(forgery):
    import copy
    from hashlib import sha256
    from factoryline.primitive_observation_binding import _decide_finding_tier
    from factoryline.semantic_credential_sensor import signing_configuration_inventory

    files = _configuration_files277(_DJANGO_SESSION_START)
    files["service/settings.py"] = _DJANGO_SESSION_SETTINGS
    row = _configuration_tiers277(files)["ledger"][0]
    proof = copy.deepcopy(row["credential_authority_observation"])
    sources = {path: source.encode() for path, source in files.items()}
    bindings = {path: sha256(source).hexdigest() for path, source in sources.items()}
    context = signing_configuration_inventory(sources, bindings)
    if forgery == "old_configuration_tuple":
        proof.update(
            schema="factory.security.framework-session-authority.v1",
            proof_scope="source_bound_standalone_framework_session_default",
            consumer_role="configured_authentication_session_signing",
        )
    elif forgery == "effect_string":
        proof["selected_consumer"] = "django.admin.feedback.v1"
    else:
        proof["selected_consumer"]["model"] = (
            "django.authenticated-operation.feedback.v1"
        )
    tier, _, _ = _decide_finding_tier(
        row["raw_finding"],
        True,
        [],
        [],
        proof,
        source_bindings=bindings,
        credential_context=context,
    )
    assert tier == "NEEDS_CONTEXT"
    tier, _, _ = _decide_finding_tier(
        row["raw_finding"],
        True,
        [],
        [],
        row["credential_authority_observation"],
        source_bindings=bindings,
    )
    assert tier == "NEEDS_CONTEXT"


@pytest.mark.parametrize(
    ("mutated", "reachable"), [(False, False), (True, True), (True, False)]
)
def test_framework_session_authority_public_cli_receipt_and_independent_reseal(
    tmp_path, capsys, mutated, reachable
):
    import copy
    import json
    from factoryline.cli import main
    from factoryline import mission_control_status as receipts

    files = _configuration_files277(_DJANGO_SESSION_START)
    files["service/settings.py"] = _DJANGO_SESSION_SETTINGS
    if mutated:
        files["consumer.py"] = (
            "from service.settings import MIDDLEWARE as layers\nlayers.clear()\n"
        )
        if reachable:
            files["service/start.py"] = "import consumer\n" + files["service/start.py"]
    for name, source in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory/tenant-read-contract.json").write_text(
        json.dumps({"schema": "factory.tenant-read-contract.v1", "reads": []}),
        encoding="utf-8",
    )
    code = main(
        [
            "audit",
            "security",
            "--root",
            str(tmp_path),
            "--security-only",
            "--defect-policy",
            "trusted-core-v1",
            "--json",
        ]
    )
    output = capsys.readouterr()
    assert output.err == ""
    report = json.loads(output.out)
    obstructed = mutated and reachable
    assert code == (0 if obstructed else 1)
    assert report["audit_coverage"]["complete"] is True
    (row,) = report["finding_tier_report"]["ledger"]
    assert row["tier"] == ("NEEDS_CONTEXT" if obstructed else "SUPPORTED_DEFECT")
    assert row["raw_finding"] == report["findings"][0]
    envelope, truncated = receipts._security_scan_read_receipt(tmp_path)
    assert envelope is not None and not truncated
    persisted, _, error = receipts._security_scan_receipt_report(envelope)
    assert error is None and persisted == report
    rebuilt = copy.deepcopy(report)
    rebuilt["_primitive_source_bytes"] = {
        name: (tmp_path / name).read_bytes() for name in files
    }
    resealed = audit._seal_security_scan(rebuilt)
    assert resealed["finding_tier_report"] == report["finding_tier_report"]
    assert resealed["defect_policy_decision"] == report["defect_policy_decision"]
    if not obstructed:
        assert row["credential_authority_observation"]["transfers"]
        # A serialized authority assertion cannot survive missing consumer bytes.
        rebuilt = copy.deepcopy(report)
        rebuilt["_primitive_source_bytes"] = {
            name: (tmp_path / name).read_bytes() for name in files
        }
        rebuilt["_primitive_source_bytes"]["service/settings.py"] = (
            b'SECRET_KEY = "published-session-signing-material"\n'
        )
        rejected = audit._seal_security_scan(rebuilt)
        assert rejected["finding_tier_report"] != report["finding_tier_report"]
        assert rejected["finding_tier_report"]["tier_counts"]["SUPPORTED_DEFECT"] == 0


_FLASK_AUTHORITY_SOURCE314 = """
from flask import Flask, redirect, request, session

ADMIN_PASSWORD = "source-bound-admin-password"
SECRET_KEY = "source-bound-session-secret"
app = Flask(__name__)
app.config.from_object(__name__)

def login_required(fn):
    def inner(*args, **kwargs):
        if session.get("logged_in"):
            return fn(*args, **kwargs)
        return redirect("/login")
    return inner

@app.route("/login", methods=["GET", "POST"])
def login():
    password = request.form.get("password")
    if password == app.config["ADMIN_PASSWORD"]:
        session["logged_in"] = True
        return redirect("/")
    return redirect("/login")

@app.route("/create")
@login_required
def create():
    return "created"
"""


def _flask_authority_tiers314(source=_FLASK_AUTHORITY_SOURCE314, extra_sources=None):
    from hashlib import sha256
    from pathlib import Path
    from factoryline.primitive_observation_binding import build_finding_tier_report

    path = "examples/blog/app.py"
    sources = {
        "examples/blog/__init__.py": b"",
        path: source.encode(),
    }
    sources.update(
        {name: value.encode() for name, value in (extra_sources or {}).items()}
    )
    findings = audit._security_scan_tree(Path("."), Path(path), ast.parse(source))
    selected = [
        finding
        for finding in findings
        if finding.get("code") == "SECURITY_HARDCODED_SECRET"
        and (
            finding.get("facts", {}).get("name") == "SECRET_KEY"
            or "PASSWORD" in finding.get("facts", {}).get("name", "")
        )
    ]
    return build_finding_tier_report(
        selected,
        [],
        [
            {"path": name, "sha256": sha256(raw).hexdigest()}
            for name, raw in sources.items()
        ],
        sources,
        coverage_state=True,
        partition_state="VALIDATED",
    )


def _captured_secret_tiers(files, secret_path, secret_name="SECRET_KEY"):
    from hashlib import sha256
    from pathlib import Path
    from factoryline.primitive_observation_binding import build_finding_tier_report

    sources = {name: value.encode() for name, value in files.items()}
    findings = audit._security_scan_tree(
        Path("."), Path(secret_path), ast.parse(sources[secret_path])
    )
    selected = [
        finding
        for finding in findings
        if finding.get("code") == "SECURITY_HARDCODED_SECRET"
        and finding.get("facts", {}).get("name") == secret_name
    ]
    assert selected
    return build_finding_tier_report(
        selected,
        [],
        [
            {"path": name, "sha256": sha256(raw).hexdigest()}
            for name, raw in sources.items()
            if name.endswith(".py")
        ],
        sources,
        coverage_state=True,
        partition_state="VALIDATED",
    )


def _operative_signing_default_sources(flow, mutation=None):
    if flow in {"settings-constructor", "settings-factory"}:
        factory = (
            "def build_settings():\n    return Settings()\n"
            if flow == "settings-factory"
            else ""
        )
        constructor = "build_settings()" if factory else "Settings()"
        files = {
            "config.py": "from pydantic_settings import BaseSettings\nclass Settings(BaseSettings):\n    secret_key: str = 'signing-seed-9873-product'\n",
            "signing.py": (
                "from jwt import encode, decode\nfrom config import Settings\n"
                + factory
                + f"key = {constructor}.secret_key\n"
                "def issue(subject):\n    return encode({'sub': subject}, key, algorithm='HS256')\n"
                "def verify(token: str):\n    return decode(token, key, algorithms=['HS256'])\n"
            ),
            "app.py": (
                "from fastapi import FastAPI, Depends, HTTPException\n"
                "from fastapi.security import OAuth2PasswordBearer\n"
                "from signing import verify\n"
                "app = FastAPI()\nbearer = OAuth2PasswordBearer(tokenUrl='/token')\n"
                "users = {'admin': {'private': 'account-data'}}\n"
                "@app.get('/profile')\n"
                "def profile(token: str = Depends(bearer)):\n"
                "    claims = verify(token)\n"
                "    if not claims:\n        raise HTTPException(status_code=401)\n"
                "    return users[claims['sub']]\n"
            ),
        }
        if mutation == "override":
            files["signing.py"] = files["signing.py"].replace(
                "Settings()", "Settings(secret_key=runtime_key)"
            )
        elif mutation == "wrong-origin":
            files["signing.py"] = files["signing.py"].replace(
                f"{constructor}.secret_key", "runtime_key"
            )
        elif mutation == "no-route":
            files["app.py"] = files["app.py"].replace("@app.get('/profile')\n", "")
        elif mutation == "verification-disabled":
            files["signing.py"] = files["signing.py"].replace(
                "algorithms=['HS256'])",
                "algorithms=['HS256'], options={'verify_signature': False})",
            )
        return files, "secret_key"
    files = {
        "config.py": "SECRET_KEY = 'signing-seed-9873-product'\n",
        "signing.py": (
            "from flask import current_app\nfrom itsdangerous import URLSafeTimedSerializer\n"
            "def get_signer():\n    key = current_app.config['SECRET_KEY']\n"
            "    signer = URLSafeTimedSerializer(key)\n    return signer\n"
        ),
        "routes.py": (
            "from flask import Blueprint, session\nfrom signing import get_signer\n"
            "api = Blueprint('accounts', __name__)\n"
            "@api.route('/confirm/<token>')\n"
            "def confirm(token):\n    signer = get_signer()\n"
            "    claims = signer.loads(token, max_age=300)\n"
            "    session['user_id'] = claims['sub']\n    return 'authenticated'\n"
        ),
        "app.py": (
            "from flask import Flask\nfrom routes import api\n"
            "app = Flask(__name__)\napp.config.from_object('config')\napp.register_blueprint(api)\n"
        ),
    }
    if mutation == "override":
        files["app.py"] = files["app.py"].replace(
            "app.register_blueprint(api)",
            "app.config['SECRET_KEY'] = runtime_key\napp.register_blueprint(api)",
        )
    elif mutation == "wrong-origin":
        files["signing.py"] = files["signing.py"].replace(
            "current_app.config['SECRET_KEY']", "runtime_key"
        )
    elif mutation == "no-route":
        files["app.py"] = files["app.py"].replace("app.register_blueprint(api)\n", "")
    elif mutation == "verification-disabled":
        files["routes.py"] = files["routes.py"].replace(
            "signer.loads(token, max_age=300)", "{'sub': token}"
        )
    return files, "SECRET_KEY"


@pytest.mark.parametrize("flow", ["settings-constructor", "settings-factory"])
def test_operative_signing_default_origin_family(flow):
    files, name = _operative_signing_default_sources(flow)
    row = _captured_secret_tiers(files, "config.py", name)["ledger"][0]
    assert row["tier"] == "SUPPORTED_DEFECT"
    assert (
        row["credential_authority_observation"]["runtime_execution"] == "not_performed"
    )
    assert {
        item["path"] for item in row["credential_authority_observation"]["transfers"]
    } >= {"config.py", "signing.py", "app.py"}


def test_bearer_demand_probe_skips_unrelated_handlers_without_skipping_authority(
    monkeypatch,
):
    from factoryline import credential_endpoint_admission as admission

    files, name = _operative_signing_default_sources("settings-factory")
    calls = []
    original = admission._OperativeCredentialOrigin.boundary_closed

    def observed(self):
        calls.append(self.handler["function"].name)
        return original(self)

    monkeypatch.setattr(
        admission._OperativeCredentialOrigin, "boundary_closed", observed
    )
    baseline = _captured_secret_tiers(files, "config.py", name)["ledger"][0]
    files["app.py"] += "".join(
        f"\n@app.get('/public{index}')\ndef public{index}():\n    return {{'ok': True}}\n"
        for index in range(24)
    )
    calls.clear()
    candidate = _captured_secret_tiers(files, "config.py", name)["ledger"][0]
    assert baseline["tier"] == candidate["tier"] == "SUPPORTED_DEFECT"
    assert calls and set(calls) == {"profile"}
    monkeypatch.setattr(
        admission._OperativeCredentialOrigin, "boundary_closed", lambda self: False
    )
    blocked = _captured_secret_tiers(files, "config.py", name)["ledger"][0]
    assert blocked["tier"] == "NEEDS_CONTEXT"


def test_serializer_transfer_without_operative_identity_authority_stays_unresolved():
    files, name = _operative_signing_default_sources("serializer-helper")
    row = _captured_secret_tiers(files, "config.py", name)["ledger"][0]
    assert row["tier"] == "NEEDS_CONTEXT"
    assert row["raw_finding"]["severity"] == "CRITICAL"


@pytest.mark.parametrize(
    "owner_name,method",
    [
        ("CapturedOriginProjection", "expression"),
        ("CapturedOriginProjection", "conditional"),
        ("_OperativeCredentialOrigin", "boundary_inventory"),
        ("_OperativeCredentialOrigin", "witness"),
        ("_CredentialHandlerIndex", "boundaries"),
    ],
)
def test_shared_credential_method_replacement_changes_native_epoch(
    tmp_path, monkeypatch, owner_name, method
):
    from factoryline import credential_endpoint_admission as admission
    from factoryline.credential_role_method_use_getter_audit import (
        CapturedOriginProjection,
    )

    owner = (
        CapturedOriginProjection
        if owner_name == "CapturedOriginProjection"
        else getattr(admission, owner_name)
    )
    before = audit._oracle_context_cache_key(tmp_path, [], {})
    original = getattr(owner, method)

    def replacement(*args, **kwargs):
        return original(*args, **kwargs)

    monkeypatch.setattr(owner, method, replacement)
    assert before != audit._oracle_context_cache_key(tmp_path, [], {})


def test_shared_origin_replacement_cannot_reuse_warm_admission(tmp_path, monkeypatch):
    from factoryline.credential_role_method_use_getter_audit import (
        CapturedOriginProjection,
    )

    files, _ = _operative_signing_default_sources("settings-factory")
    for path, source in files.items():
        (tmp_path / path).write_text(source, encoding="utf-8")
    first = audit.security_scan(
        tmp_path, security_only=True, defect_policy="source-role-v3"
    )
    monkeypatch.setattr(
        CapturedOriginProjection, "expression", lambda *args, **kwargs: (False, None)
    )
    second = audit.security_scan(
        tmp_path, security_only=True, defect_policy="source-role-v3"
    )

    def selected(report):
        return next(
            row
            for row in report["finding_tier_report"]["ledger"]
            if row["raw_finding"].get("facts", {}).get("name") == "secret_key"
        )

    assert selected(first)["tier"] == "SUPPORTED_DEFECT"
    assert selected(second)["tier"] == "NEEDS_CONTEXT"
    assert selected(first)["raw_finding"] == selected(second)["raw_finding"]


_REGISTERED_BEARER_MUTATIONS = {
    "unrelated-star-import": [
        ("models.py", "", "class Record: pass\n"),
        ("maintenance.py", "", "from models import *\n"),
    ],
    "bearer-star-import": [
        ("client.py", "", "from deps import *\nmutate(bearer)\n"),
    ],
    "status-401-scalar": [
        (
            "deps.py",
            "from fastapi import Depends",
            "from fastapi import status\nfrom fastapi import Depends",
        ),
        ("deps.py", "status_code=401", "status_code=status.HTTP_401_UNAUTHORIZED"),
    ],
    "status-403-scalar": [
        (
            "deps.py",
            "from fastapi import Depends",
            "from fastapi import status\nfrom fastapi import Depends",
        ),
        ("deps.py", "status_code=401", "status_code=status.HTTP_403_FORBIDDEN"),
    ],
    "signing-namespace-return": [
        (
            "client.py",
            "",
            "import signing\ndef exported_namespace():\n    return signing\nexported_namespace().key = runtime_key\n",
        ),
    ],
    "signing-scalar-return": [
        ("client.py", "", "from signing import key\ndef key_copy():\n    return key\n"),
    ],
    "helper-callable-reexport": [
        ("bridge.py", "", "from signing import verify\n"),
        (
            "client.py",
            "",
            "from bridge import verify\ndef reject(token):\n    return {}\nverify.__code__ = reject.__code__\n",
        ),
    ],
    "jwt-callable-reexport": [
        ("bridge.py", "", "from jwt import decode\n"),
        ("client.py", "", "from bridge import decode\nmutate(decode)\n"),
    ],
    "bearer-reexport-mutation": [
        ("bridge.py", "", "from deps import bearer\n"),
        ("client.py", "", "from bridge import bearer\nbearer.__class__ = RejectAll\n"),
    ],
    "bearer-reexport-alias-mutation": [
        ("bridge.py", "", "from deps import bearer as selected\nexported = selected\n"),
        ("client.py", "", "from bridge import exported\nmutate(exported)\n"),
    ],
    "bearer-reexport-readonly": [
        ("bridge.py", "", "from deps import bearer\n"),
    ],
    "starlette-route-without-di": [("routes.py", "@router.get(", "@router.route(")],
    "unrelated-dependency": [
        (
            "client.py",
            "",
            "from deps import connection, replacement\napp.dependency_overrides[connection] = replacement\n",
        )
    ],
    "auth-override": [
        (
            "client.py",
            "",
            "from deps import principal, replacement\napp.dependency_overrides[principal] = replacement\n",
        )
    ],
    "unknown-override": [
        (
            "client.py",
            "",
            "from deps import replacement\napp.dependency_overrides[runtime_selector] = replacement\n",
        )
    ],
    "app-escape": [("client.py", "", "mutate(app)\n")],
    "provider-replacement": [
        ("client.py", "", "import jwt\njwt.decode = replacement\n")
    ],
    "helper-replacement": [
        ("client.py", "", "from signing import verify\nverify.__code__ = replacement\n")
    ],
    "settings-mutation": [
        (
            "client.py",
            "",
            "from config import Settings\nSettings.model_fields['secret_key'].default = replacement\n",
        )
    ],
    "custom-settings-hook": [
        ("config.py", "", "    def custom_source(self):\n        return replacement\n")
    ],
    "wrong-type": [("config.py", "secret_key: str", "secret_key: bytes")],
    "claims-overwrite": [
        ("deps.py", "    if not claims:", "    claims = token\n    if not claims:")
    ],
    "effecting-guard": [("deps.py", "if not claims:", "if not mutate(claims):")],
    "unregistered": [("app.py", "app.include_router(router)\n", "")],
    "disabled": [
        (
            "signing.py",
            "algorithms=['HS256'])",
            "algorithms=['HS256'], options={'verify_signature': False})",
        )
    ],
    "clock-replacement": [("client.py", "", "import time\ntime.time = replacement\n")],
    "dependency-replacement": [
        (
            "client.py",
            "",
            "from deps import principal\nprincipal.__code__ = replacement\n",
        )
    ],
    "router-replacement": [
        ("client.py", "", "from routes import router\nrouter.get = replacement\n")
    ],
    "override-update": [
        (
            "client.py",
            "",
            "from deps import principal, replacement\napp.dependency_overrides.update({principal: replacement})\n",
        )
    ],
    "routes-clear": [("client.py", "", "app.routes.clear()\n")],
    "settings-dict-update": [
        (
            "client.py",
            "",
            "from config import Settings\nSettings.model_fields['secret_key'].__dict__.update({'default': replacement})\n",
        )
    ],
    "client-replacement": [
        (
            "client.py",
            "client = TestClient(app)",
            "TestClient = mutate\nclient = TestClient(app)",
        )
    ],
    "bearer-instance-class": [
        ("client.py", "", "from deps import bearer\nbearer.__class__ = RejectAll\n")
    ],
    "bearer-instance-escape": [
        ("client.py", "", "from deps import bearer\nmutate(bearer)\n")
    ],
    "bearer-instance-dictionary": [
        (
            "client.py",
            "",
            "from deps import bearer\nbearer.__dict__.update(runtime_overrides)\n",
        )
    ],
    "bearer-instance-alias": [
        ("client.py", "", "from deps import bearer\nalias = bearer\nmutate(alias)\n")
    ],
    "bearer-dependency-override": [
        (
            "client.py",
            "",
            "from deps import bearer, replacement\napp.dependency_overrides[bearer] = replacement\n",
        )
    ],
    "missing-token-url": [("deps.py", "tokenUrl='/token'", "")],
    "duplicate-algorithms": [
        (
            "signing.py",
            "algorithms=['HS256'])",
            "algorithms=['HS256'], algorithms=['HS256'])",
        )
    ],
    "status-replacement": [
        (
            "deps.py",
            "from fastapi import Depends",
            "from fastapi import status\nfrom fastapi import Depends",
        ),
        ("deps.py", "status_code=401", "status_code=status.HTTP_401_UNAUTHORIZED"),
        (
            "client.py",
            "",
            "from fastapi import status\nstatus.HTTP_401_UNAUTHORIZED = 200\n",
        ),
    ],
    "provider-dictionary": [
        ("client.py", "", "import jwt\njwt.__dict__.update({'decode': replacement})\n")
    ],
    "provider-vars": [
        (
            "client.py",
            "",
            "import jwt\nnamespace = vars(jwt)\nnamespace['decode'] = replacement\n",
        )
    ],
    "dynamic-provider-execution": [("client.py", "", "exec(runtime_program)\n")],
}


@pytest.mark.parametrize("mutation", [None, *_REGISTERED_BEARER_MUTATIONS])
def test_registered_bearer_rejection_preserves_source_and_selected_dependency_ownership(
    mutation,
):
    files, name = _operative_signing_default_sources("settings-factory")
    files["signing.py"] = "import time\n" + files["signing.py"].replace(
        "return decode(token, key, algorithms=['HS256'])",
        "claims = decode(token.encode(), key, algorithms=['HS256'])\n    return claims if claims['expires'] >= time.time() else {}",
    )
    files["deps.py"] = (
        "from fastapi import Depends, HTTPException\nfrom fastapi.security import OAuth2PasswordBearer\n"
        "from signing import verify\nbearer = OAuth2PasswordBearer(tokenUrl='/token')\n"
        "async def connection():\n    yield None\nasync def replacement():\n    yield None\n"
        "async def principal(token: str = Depends(bearer)):\n    claims = verify(token)\n"
        "    if not claims:\n        raise HTTPException(status_code=401)\n    return claims['sub']\n"
    )
    files["routes.py"] = (
        "from fastapi import APIRouter, Depends\nfrom deps import principal\nrouter = APIRouter()\n"
        "@router.get('/profile')\nasync def profile(identity = Depends(principal)):\n    return identity\n"
    )
    files["app.py"] = (
        "from fastapi import FastAPI\nfrom routes import router\napp = FastAPI()\napp.include_router(router)\n"
    )
    files["client.py"] = (
        "from fastapi.testclient import TestClient\nfrom app import app\nclient = TestClient(app)\n"
    )
    for path, before, after in _REGISTERED_BEARER_MUTATIONS.get(mutation, ()):
        if before:
            assert before in files[path]
            files[path] = files[path].replace(before, after)
        else:
            files[path] = files.get(path, "") + after
    row = _captured_secret_tiers(files, "config.py", name)["ledger"][0]
    assert row["tier"] == (
        "SUPPORTED_DEFECT"
        if mutation
        in {
            None,
            "unrelated-dependency",
            "bearer-reexport-readonly",
            "signing-scalar-return",
            "status-401-scalar",
            "status-403-scalar",
            "unrelated-star-import",
        }
        else "NEEDS_CONTEXT"
    )
    assert row["raw_finding"]["severity"] == "CRITICAL"
    if row["tier"] == "SUPPORTED_DEFECT":
        assert {
            item["path"]
            for item in row["credential_authority_observation"]["transfers"]
        } >= {"app.py", "config.py", "signing.py", "routes.py", "deps.py"}


@pytest.mark.parametrize("flow", ["settings-constructor", "settings-factory"])
@pytest.mark.parametrize("mutation", [None, "override", "wrong-origin"])
def test_shared_default_projection_preserves_conditional_origin_across_factories(
    flow, mutation
):
    from hashlib import sha256
    from pathlib import Path
    from factoryline.semantic_credential_sensor import signing_configuration_inventory
    from factoryline.credential_endpoint_admission import (
        _CredentialHandlerIndex,
        _OperativeCredentialOrigin,
    )

    files, name = _operative_signing_default_sources(flow, mutation)
    sources = {path: value.encode() for path, value in files.items()}
    context = signing_configuration_inventory(
        sources, {p: sha256(raw).hexdigest() for p, raw in sources.items()}
    )
    index = context["index"]
    index.validate(Path("config.py"))
    declaration = next(
        node
        for node in ast.walk(index.snapshots[Path("config.py")])
        if isinstance(node, (ast.Assign, ast.AnnAssign))
        and isinstance(node.value, ast.Constant)
    )
    finding = {"path": "config.py", "facts": {"name": name}}
    handler = _CredentialHandlerIndex(context).handlers[0]
    origin = _OperativeCredentialOrigin(context, finding, handler, declaration)
    path = Path("routes.py" if flow == "serializer-helper" else "signing.py")
    index.validate(path)
    assignment = next(
        n
        for n in ast.walk(index.snapshots[path])
        if isinstance(n, ast.Assign)
        and any(
            isinstance(target, ast.Name)
            and target.id == ("signer" if flow == "serializer-helper" else "key")
            for target in n.targets
        )
    )
    known, value = origin.projection.expression(path, assignment.value)
    assert known is (mutation is None)
    if known:
        assert value.roots == frozenset({origin.root})
        assert value._exact_scalar == () and value.inert_kind is None
        assert value.trace


@pytest.mark.parametrize(
    "flow", ["settings-constructor", "settings-factory", "serializer-helper"]
)
@pytest.mark.parametrize("mutation", [None, "no-route"])
def test_credential_route_registration_is_bound_to_captured_application(flow, mutation):
    from hashlib import sha256
    from factoryline.semantic_credential_sensor import signing_configuration_inventory
    from factoryline.credential_endpoint_admission import _CredentialHandlerIndex

    files, _ = _operative_signing_default_sources(flow, mutation)
    sources = {path: source.encode() for path, source in files.items()}
    context = signing_configuration_inventory(
        sources, {path: sha256(raw).hexdigest() for path, raw in sources.items()}
    )
    handlers = _CredentialHandlerIndex(context).handlers
    assert len(handlers) == (0 if mutation else 1)
    for handler in handlers:
        assert handler["application"]["path"].as_posix() == "app.py"
        assert handler["application"]["kind"] == "application"


@pytest.mark.parametrize(
    "flow", ["settings-constructor", "settings-factory", "serializer-helper"]
)
@pytest.mark.parametrize(
    "mutation", ["override", "wrong-origin", "no-route", "verification-disabled"]
)
def test_operative_signing_default_origin_family_requires_complete_authority(
    flow, mutation
):
    files, secret_name = _operative_signing_default_sources(flow, mutation)
    report = _captured_secret_tiers(files, "config.py", secret_name)
    assert report["ledger"][0]["tier"] == "NEEDS_CONTEXT"
    assert report["ledger"][0]["raw_finding"]["severity"] == "CRITICAL"


@pytest.mark.parametrize(
    "evidence",
    [
        {},
        {"proof_scope": "future-origin-contract"},
        {"proof_scope": "captured_same_module_static_wiring"},
        {"proof_scope": "source_bound_flask_session_authority"},
        {
            "schema": "factory.security.private-key-auth-flow.v1",
            "proof_scope": "captured_same_module_static_wiring",
            "consumer_role": "metadata_only",
        },
        {
            "proof_scope": "source_bound_flask_session_authority",
            "framework": "flask",
            "credential_key": "SECRET_KEY",
            "consumer_role": "flask_login_session",
            "transfers": [None],
        },
        {
            "schema": "factory.security.private-key-auth-flow.v1",
            "proof_scope": "captured_same_module_static_wiring",
            "source_role": "embedded_private_key",
            "consumer_role": "django_password_verifier",
            "transfers": [None],
        },
        {
            "proof_scope": "future-origin-contract",
            "transfers": [
                {"path": "config.py", "sha256": "a" * 64, "span": [1, 0, 1, 12]}
            ],
        },
        "trusted",
        [],
    ],
)
def test_unrecognized_credential_witness_never_grants_admission(evidence):
    from factoryline.primitive_observation_binding import _decide_finding_tier

    finding = {
        "code": "SECURITY_HARDCODED_SECRET",
        "path": "config.py",
        "line": 1,
        "facts": {"name": "SECRET_KEY"},
    }
    assert _decide_finding_tier(
        finding, True, [], [], evidence, source_bindings={"config.py": "a" * 64}
    ) == ("NEEDS_CONTEXT", None, None)


@pytest.mark.parametrize("kind", ["flask", "private-key"])
@pytest.mark.parametrize(
    "mutation",
    [None, "stale-source", "wrong-origin", "unbound-transfer", "invalid-span"],
)
def test_recognized_credential_witness_binds_every_transfer_and_origin(kind, mutation):
    from factoryline.primitive_observation_binding import _decide_finding_tier

    finding = {
        "code": "SECURITY_HARDCODED_SECRET",
        "path": "config.py",
        "line": 1,
        "facts": {"name": "SECRET_KEY"},
    }
    transfers = [{"path": "config.py", "sha256": "a" * 64, "span": [1, 0, 1, 12]}]
    if kind == "flask":
        evidence = {
            "proof_scope": "source_bound_flask_session_authority",
            "framework": "flask",
            "credential_key": "SECRET_KEY",
            "consumer_role": "flask_login_session",
            "transfers": transfers,
        }
    else:
        evidence = {
            "schema": "factory.security.private-key-auth-flow.v1",
            "proof_scope": "captured_same_module_static_wiring",
            "source_role": "embedded_private_key",
            "consumer_role": "django_password_verifier",
            "transfers": transfers,
        }
    if mutation == "stale-source":
        transfers[0]["sha256"] = "b" * 64
    elif mutation == "wrong-origin":
        transfers[0]["span"] = [2, 0, 2, 12]
    elif mutation == "unbound-transfer":
        transfers.append(
            {"path": "missing.py", "sha256": "b" * 64, "span": [1, 0, 1, 12]}
        )
    elif mutation == "invalid-span":
        transfers[0]["span"] = [1, True, 1, 12]
    tier = _decide_finding_tier(
        finding, True, [], [], evidence, source_bindings={"config.py": "a" * 64}
    )[0]
    assert tier == ("SUPPORTED_DEFECT" if mutation is None else "NEEDS_CONTEXT")


def _flask_login_config_sources(*, target="config", include_login=True, overwrite=""):
    return {
        "requirements.txt": "flask\nflask-login\n",
        "config.py": 'SECRET_KEY = "source-bound-login-signing-key"\n',
        "app.py": (
            "from flask import *\n"
            "from flask_login import LoginManager, login_user, login_required\n"
            "app = Flask(__name__)\n"
            f"app.config.from_object('{target}')\n"
            + overwrite
            + "login_manager = LoginManager()\n"
            "login_manager.init_app(app)\n"
            "@app.route('/login', methods=['POST'])\n"
            "def login():\n"
            "    if user.check_password(password):\n"
            "        login_user(user)\n"
            "        return 'ok'\n"
            "    return 'denied'\n"
            "@app.route('/profile')\n"
            + ("@login_required\n" if include_login else "")
            + "def profile():\n"
            "    return current_user.id\n"
        ),
    }


def test_tier314_flask_login_session_accepts_cross_module_signing_default():
    from hashlib import sha256

    files = _flask_login_config_sources()
    report = _captured_secret_tiers(files, "config.py")
    row = report["ledger"][0]
    assert row["tier"] == "SUPPORTED_DEFECT"
    assert row["evidence"] == "source_bound_flask_session_authority"
    observation = row["credential_authority_observation"]
    assert observation["credential_key"] == "SECRET_KEY"
    assert observation["consumer_role"] == "flask_login_session"
    assert observation["runtime_execution"] == "not_performed"
    assert observation["deployment"] == "UNASSESSED"
    assert {transfer["path"] for transfer in observation["transfers"]} == {
        "config.py",
        "app.py",
    }
    assert all(
        transfer["sha256"] == sha256(files[transfer["path"]].encode()).hexdigest()
        for transfer in observation["transfers"]
    )


@pytest.mark.parametrize("mutation", [None, "rewritten-key", "wrong-receiver"])
def test_config_reader_binds_factory_local_flask_instance(mutation):
    from textwrap import indent

    files = _flask_login_config_sources()
    files["config.py"] = "class Config:\n" + indent(files["config.py"], "    ")
    prelude, body = files["app.py"].split("app = Flask", 1)
    body = "app = Flask" + body.replace("from_object('config')", "from_object(Config)")
    if mutation == "rewritten-key":
        body += "Config.SECRET_KEY = replacement\n"
    elif mutation == "wrong-receiver":
        body = body.replace(
            "app.config.from_object(Config)", "unknown.config.from_object(Config)"
        )
    files["app.py"] = (
        prelude.replace("from flask import *", "from flask import Flask")
        + "from config import Config\n\ndef create_app():\n"
        + indent(body + "return app\n", "    ")
        + "\napplication = create_app()\n"
    )
    row = _captured_secret_tiers(files, "config.py")["ledger"][0]
    assert row["tier"] == ("SUPPORTED_DEFECT" if mutation is None else "NEEDS_CONTEXT")


@pytest.mark.parametrize(
    "mutation",
    [
        None,
        "other-app",
        "manager-write",
        "provider-write",
        "registry-write",
        "app-escape",
        "reload",
    ],
)
def test_imported_flask_login_routes_bind_only_the_closed_configured_allocation(
    mutation,
):
    files = _flask_login_config_sources()
    prefix, routes = files["app.py"].split("@app.route", 1)
    files["app.py"] = (
        prefix.replace("from flask import *", "from flask import Flask")
        + "import views\n"
    )
    files["views.py"] = (
        "from app import app\nfrom flask_login import login_user, login_required\n"
        + "@app.route"
        + routes
    )
    if mutation == "other-app":
        files["other.py"] = "from flask import Flask\napp = Flask(__name__)\n"
        files["views.py"] = files["views.py"].replace(
            "from app import app", "from other import app"
        )
    elif mutation == "manager-write":
        files["views.py"] += (
            "\nfrom app import login_manager\nlogin_manager.init_app = replacement\n"
        )
    elif mutation == "provider-write":
        files["views.py"] = files["views.py"].replace(
            "@app.route", "login_user = replacement\n@app.route", 1
        )
    elif mutation == "registry-write":
        files["views.py"] += "\napp.view_functions['profile'] = replacement\n"
    elif mutation == "app-escape":
        files["views.py"] += "\nescape(app)\n"
    elif mutation == "reload":
        files["views.py"] += "\napp.config.from_envvar('APP_CONFIG')\n"
    row = _captured_secret_tiers(files, "config.py")["ledger"][0]
    assert row["tier"] == ("SUPPORTED_DEFECT" if mutation is None else "NEEDS_CONTEXT")
    if mutation is None:
        assert {
            step["path"]
            for step in row["credential_authority_observation"]["transfers"]
        } == {"config.py", "app.py", "views.py"}
        assert row["credential_authority_observation"]["deployment"] == "UNASSESSED"


@pytest.mark.parametrize(
    "mutation",
    [
        None,
        "other-app",
        "config-write",
        "registry-write",
        "app-escape",
        "opaque-login-wrapper",
        "opaque-protected-wrapper",
    ],
)
def test_imported_password_session_routes_use_the_selected_configuration(mutation):
    prefix, routes = _FLASK_AUTHORITY_SOURCE314.split("def login_required", 1)
    files = {
        "app.py": prefix + "import views\n",
        "views.py": "from app import app\nfrom flask import request, session, redirect\n"
        + "def login_required"
        + routes,
    }
    if mutation == "other-app":
        files["other.py"] = "from flask import Flask\napp = Flask(__name__)\n"
        files["views.py"] = files["views.py"].replace(
            "from app import app", "from other import app"
        )
    elif mutation == "config-write":
        files["views.py"] += "\napp.config['SECRET_KEY'] = replacement\n"
    elif mutation == "registry-write":
        files["views.py"] += "\napp.view_functions['create'] = replacement\n"
    elif mutation == "app-escape":
        files["views.py"] += "\nescape(app)\n"
    elif mutation == "opaque-login-wrapper":
        files["views.py"] = files["views.py"].replace(
            '@app.route("/login"', '@opaque\n@app.route("/login"', 1
        )
    elif mutation == "opaque-protected-wrapper":
        files["views.py"] = files["views.py"].replace(
            '@app.route("/create")', '@opaque\n@app.route("/create")', 1
        )
    for key in ("SECRET_KEY", "ADMIN_PASSWORD"):
        row = _captured_secret_tiers(files, "app.py", key)["ledger"][0]
        assert row["tier"] == (
            "SUPPORTED_DEFECT" if mutation is None else "NEEDS_CONTEXT"
        )
        if mutation is None:
            assert {
                step["path"]
                for step in row["credential_authority_observation"]["transfers"]
            } == {"app.py", "views.py"}


@pytest.mark.parametrize("container", ["workspace", "django"])
@pytest.mark.parametrize("obstruction", [None, "shadow", "mutation", "escape"])
def test_nested_selected_startup_resolves_namespace_packages_at_its_import_root(
    container, obstruction
):
    base = container + "/runtime"
    files = {
        base + "/service/settings.py": _DJANGO_SESSION_SETTINGS,
        base + "/service/start.py": _DJANGO_SESSION_START,
        base
        + "/service/urls.py": 'from django.contrib import admin\nfrom django.urls import path\nurlpatterns = [path("admin/", admin.site.urls)]\n',
    }
    if obstruction == "shadow":
        files[base + "/django/__init__.py"] = ""
    elif obstruction in {"mutation", "escape"}:
        files[base + "/service/observer.py"] = "import service.settings as cfg\n" + (
            "cfg.MIDDLEWARE.clear()\n" if obstruction == "mutation" else "mutate(cfg)\n"
        )
        files[base + "/service/start.py"] = (
            "import service.observer\n" + files[base + "/service/start.py"]
        )
    row = _captured_secret_tiers(files, base + "/service/settings.py")["ledger"][0]
    assert row["tier"] == ("NEEDS_CONTEXT" if obstruction else "SUPPORTED_DEFECT")


@pytest.mark.parametrize(
    "mutator",
    [
        "from service.settings import MIDDLEWARE as layers\nlayers.clear()\n",
        "from .service.settings import MIDDLEWARE as layers\nlayers.clear()\n",
        "from django.conf import settings\nsettings.MIDDLEWARE = []\n",
        "import django.contrib.sessions.middleware as backend\nbackend.SessionMiddleware = fake\n",
    ],
)
def test_unselected_sibling_keeps_independent_framework_authority(mutator):
    files = _configuration_files277(_DJANGO_SESSION_START)
    files["service/settings.py"] = _DJANGO_SESSION_SETTINGS
    files["consumer.py"] = mutator
    row = _configuration_tiers277(files)["ledger"][0]
    assert row["tier"] == "SUPPORTED_DEFECT"
    assert row["evidence"] == "source_bound_selected_framework_feedback_default"
    assert row["raw_finding"]["severity"] == "CRITICAL"
    assert {
        step["path"] for step in row["credential_authority_observation"]["transfers"]
    } == {"service/settings.py", "service/start.py", "service/urls.py"}


@pytest.mark.parametrize("container", ["workspace", "django"])
@pytest.mark.parametrize("operation", ["cfg.MIDDLEWARE.clear()", "mutate(cfg)"])
def test_unselected_outside_startup_root_keeps_framework_authority(
    container, operation
):
    base = container + "/runtime"
    files = {
        base + "/service/settings.py": _DJANGO_SESSION_SETTINGS,
        base + "/service/start.py": _DJANGO_SESSION_START,
        base
        + "/service/urls.py": 'from django.contrib import admin\nfrom django.urls import path\nurlpatterns = [path("admin/", admin.site.urls)]\n',
        "observer.py": "import service.settings as cfg\n" + operation + "\n",
    }
    row = _captured_secret_tiers(files, base + "/service/settings.py")["ledger"][0]
    assert row["tier"] == "SUPPORTED_DEFECT"
    assert row["evidence"] == "source_bound_selected_framework_feedback_default"
    assert row["raw_finding"]["severity"] == "CRITICAL"
    assert "observer.py" not in {
        step["path"] for step in row["credential_authority_observation"]["transfers"]
    }


@pytest.mark.parametrize(
    "files",
    [
        pytest.param(
            _flask_login_config_sources(include_login=False),
            id="no-protected-session-route",
        ),
        pytest.param(
            _flask_login_config_sources(overwrite='app.config["SECRET_KEY"] = other\n'),
            id="post-load-secret-overwrite",
        ),
        pytest.param(
            _flask_login_config_sources(target="other"),
            id="different-loaded-module",
        ),
    ],
)
def test_tier314_flask_login_requires_effective_config_and_session_consumers(files):
    report = _captured_secret_tiers(files, "config.py")
    assert report["tier_counts"]["SUPPORTED_DEFECT"] == 0
    assert report["ledger"][0]["tier"] == "NEEDS_CONTEXT"
    assert report["ledger"][0]["raw_finding"]["severity"] == "CRITICAL"


@pytest.mark.parametrize(
    "mutation",
    [
        "manager-rebound",
        "init-method-replaced",
        "reverse-decorators",
        "later-env-config",
        "nested-env-config",
    ],
)
def test_flask_login_admission_rejects_broken_consumer_identity(mutation):
    files = _flask_login_config_sources()
    if mutation == "manager-rebound":
        files["app.py"] = files["app.py"].replace(
            "login_manager.init_app(app)",
            "login_manager = other\nlogin_manager.init_app(app)",
        )
    elif mutation == "init-method-replaced":
        files["app.py"] = files["app.py"].replace(
            "login_manager.init_app(app)",
            "login_manager.init_app = other\nlogin_manager.init_app(app)",
        )
    elif mutation == "reverse-decorators":
        files["app.py"] = files["app.py"].replace(
            "@app.route('/profile')\n@login_required",
            "@login_required\n@app.route('/profile')",
        )
    else:
        reload = "app.config.from_envvar('APP_CONFIG')\n"
        if mutation == "nested-env-config":
            reload = "if enabled:\n    " + reload
        files["app.py"] = files["app.py"].replace(
            "login_manager = LoginManager()", reload + "login_manager = LoginManager()"
        )
    assert (
        _captured_secret_tiers(files, "config.py")["tier_counts"]["SUPPORTED_DEFECT"]
        == 0
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "metadata",
        "bound-metadata",
        "unbound-python",
        "missing-python",
        "changed-python",
        "changed-bound-metadata",
    ],
)
def test_signing_inventory_preserves_python_binding_closure_with_metadata(mutation):
    from hashlib import sha256
    from factoryline.semantic_credential_sensor import signing_configuration_inventory

    sources = {"app.py": b"import flask\n", "requirements.txt": b"flask\n"}
    bindings = {"app.py": sha256(sources["app.py"]).hexdigest()}
    if mutation in {"bound-metadata", "changed-bound-metadata"}:
        bindings["requirements.txt"] = sha256(sources["requirements.txt"]).hexdigest()
    if mutation == "unbound-python":
        sources["flask.py"] = b""
    elif mutation == "missing-python":
        del sources["app.py"]
    elif mutation == "changed-python":
        sources["app.py"] += b"# changed\n"
    elif mutation == "changed-bound-metadata":
        sources["requirements.txt"] += b"changed\n"
    result = signing_configuration_inventory(sources, bindings)
    assert (result is not None) == (mutation in {"metadata", "bound-metadata"})


def test_flask_admission_validator_change_invalidates_warm_native_proof(
    tmp_path, monkeypatch
):
    from factoryline import credential_endpoint_admission as admission

    for name, source in _flask_login_config_sources().items():
        (tmp_path / name).write_text(source, encoding="utf-8")
    with audit._security_only_scan_context(True):
        first = audit.security_scan(tmp_path, cache_enabled=True)
        monkeypatch.setattr(
            admission, "_flask_login_session_authority_witness", lambda *args: None
        )
        second = audit.security_scan(tmp_path, cache_enabled=True)

    def secret_row(report):
        return next(
            row
            for row in report["finding_tier_report"]["ledger"]
            if row["raw_finding"].get("facts", {}).get("name") == "SECRET_KEY"
        )

    assert first["sources"] == second["sources"]
    assert secret_row(first)["tier"] == "SUPPORTED_DEFECT"
    assert secret_row(second)["tier"] == "NEEDS_CONTEXT"
    assert secret_row(first)["raw_finding"] == secret_row(second)["raw_finding"]


def test_tier314_flask_session_authority_preserves_both_source_diagnostics():
    """flask_credential_authority_evidence ties both source diagnostics to complete captured session transfers."""
    report = _flask_authority_tiers314()
    rows = report["ledger"]
    assert len(rows) == 2
    assert {row["raw_finding"]["facts"]["name"] for row in rows} == {
        "ADMIN_PASSWORD",
        "SECRET_KEY",
    }
    assert {row["tier"] for row in rows} == {"SUPPORTED_DEFECT"}
    assert {row["evidence"] for row in rows} == {"source_bound_flask_session_authority"}
    for row in rows:
        observation = row["credential_authority_observation"]
        assert observation["proof_scope"] == "source_bound_flask_session_authority"
        assert observation["runtime_execution"] == "not_performed"
        assert observation["deployment"] == "UNASSESSED"
        expected_transfers = (
            9 if row["raw_finding"]["facts"]["name"] == "ADMIN_PASSWORD" else 8
        )
        assert len(observation["transfers"]) == expected_transfers
        assert all(
            transfer["sha256"] == row["source_identity"]["source_sha256"]
            for transfer in observation["transfers"]
        )


def test_tier314_flask_authority_tracks_renamed_password_configuration_key():
    source = _FLASK_AUTHORITY_SOURCE314.replace("ADMIN_PASSWORD", "DASHBOARD_PASSWORD")
    report = _flask_authority_tiers314(source)
    assert {row["raw_finding"]["facts"]["name"] for row in report["ledger"]} == {
        "DASHBOARD_PASSWORD",
        "SECRET_KEY",
    }
    assert {row["tier"] for row in report["ledger"]} == {"SUPPORTED_DEFECT"}


def _flask_authority_counterexample_source(replacement):
    source = _FLASK_AUTHORITY_SOURCE314

    def insert(text):
        return source.replace(
            "def login_required(fn):", text + "\n\ndef login_required(fn):"
        )

    return {
        'ADMIN_PASSWORD = "overwritten-admin-password"': lambda: insert(
            'ADMIN_PASSWORD = "overwritten-admin-password"'
        ),
        'app.config["ADMIN_PASSWORD"] = "overwritten-admin-password"': lambda: insert(
            'app.config["ADMIN_PASSWORD"] = "overwritten-admin-password"'
        ),
        'app.config.update(ADMIN_PASSWORD="overwritten-admin-password")': lambda: insert(
            'app.config.update(ADMIN_PASSWORD="overwritten-admin-password")'
        ),
        "app = object()": lambda: insert("app = object()"),
        "Flask = object": lambda: insert("Flask = object"),
        'app.config.from_object("other.settings")': lambda: source.replace(
            "app.config.from_object(__name__)",
            'app.config.from_object("other.settings")',
        ),
        'other = Flask(__name__)\n@other.route("/login", methods=["GET", "POST"])': lambda: source.replace(
            '@app.route("/login", methods=["GET", "POST"])', replacement
        ),
        "if password == app.config[config_key]:": lambda: source.replace(
            'if password == app.config["ADMIN_PASSWORD"]:', replacement
        ),
        'if password == app.config["ADMIN_PASSWORD"]:\n        pass': lambda: source.replace(
            'if password == app.config["ADMIN_PASSWORD"]:\n'
            '        session["logged_in"] = True',
            replacement,
        ),
        "dead_comparison": lambda: source.replace(
            '    if password == app.config["ADMIN_PASSWORD"]:\n'
            '        session["logged_in"] = True\n'
            '        return redirect("/")',
            "    if False:\n"
            '        if password == app.config["ADMIN_PASSWORD"]:\n'
            '            session["logged_in"] = True\n'
            '            return redirect("/")',
        ),
        "missing_login_consumer": lambda: source.replace("@login_required\n", ""),
    }[replacement]()


@pytest.mark.parametrize(
    "replacement",
    [
        'ADMIN_PASSWORD = "overwritten-admin-password"',
        'app.config["ADMIN_PASSWORD"] = "overwritten-admin-password"',
        'app.config.update(ADMIN_PASSWORD="overwritten-admin-password")',
        "app = object()",
        "Flask = object",
        'app.config.from_object("other.settings")',
        'other = Flask(__name__)\n@other.route("/login", methods=["GET", "POST"])',
        "if password == app.config[config_key]:",
        'if password == app.config["ADMIN_PASSWORD"]:\n        pass',
        "dead_comparison",
        "missing_login_consumer",
    ],
)
def test_tier314_flask_authority_counterexamples_abstain(replacement):
    report = _flask_authority_tiers314(
        _flask_authority_counterexample_source(replacement)
    )
    admin_rows = [
        row
        for row in report["ledger"]
        if row["raw_finding"].get("facts", {}).get("name") == "ADMIN_PASSWORD"
    ]
    assert admin_rows
    assert all(row["tier"] == "NEEDS_CONTEXT" for row in admin_rows)
    assert all("credential_authority_observation" not in row for row in admin_rows)


def test_tier314_flask_configuration_load_alone_does_not_promote_secret_key():
    source = """
from flask import Flask
SECRET_KEY = "published-weak-value"
app = Flask(__name__)
app.config.from_object(__name__)
"""
    report = _flask_authority_tiers314(source)
    assert report["ledger"]
    assert all(row["tier"] == "NEEDS_CONTEXT" for row in report["ledger"])


def test_tier314_flask_authority_proves_star_imports_only_from_closed_sources():
    safe = _flask_authority_tiers314(
        "from examples.safe_imports import *\n" + _FLASK_AUTHORITY_SOURCE314,
        {"examples/safe_imports.py": "PUBLIC_VALUE = 1\n"},
    )
    assert {row["tier"] for row in safe["ledger"]} == {"SUPPORTED_DEFECT"}

    shadowed = _flask_authority_tiers314(
        "from examples.shadow_imports import *\n" + _FLASK_AUTHORITY_SOURCE314,
        {"examples/shadow_imports.py": "Flask = object\n"},
    )
    assert {row["tier"] for row in shadowed["ledger"]} == {"NEEDS_CONTEXT"}

    opaque = _flask_authority_tiers314(
        "from missing_provider import *\n" + _FLASK_AUTHORITY_SOURCE314
    )
    assert {row["tier"] for row in opaque["ledger"]} == {"NEEDS_CONTEXT"}

    dynamic = _flask_authority_tiers314(
        "from examples.dynamic_exports import *\n" + _FLASK_AUTHORITY_SOURCE314,
        {
            "examples/dynamic_exports.py": "__all__ = ['SAFE_VALUE']\n"
            "__all__.append('Flask')\nSAFE_VALUE = 1\nFlask = object\n"
        },
    )
    assert {row["tier"] for row in dynamic["ledger"]} == {"NEEDS_CONTEXT"}


def _private_key_auth_tiers(source, findings=None):
    from hashlib import sha256
    from factoryline.primitive_observation_binding import build_finding_tier_report

    data = source.encode()
    findings = _premise_scan(source) if findings is None else findings
    return build_finding_tier_report(
        findings,
        [],
        [{"path": "application.py", "sha256": sha256(data).hexdigest()}],
        {"application.py": data},
        coverage_state=True,
        partition_state="VALIDATED",
    )


_PRIVATE_KEY_AUTH_SOURCE = """
from Crypto.PublicKey import RSA as KeyFactory
from Crypto.Cipher import PKCS1_v1_5 as Cipher
import base64
import json
from django.views.decorators.http import require_http_methods
from django.contrib.auth.hashers import check_password

credential_material = '-----BEGIN @KEY_LABEL@-----\\nMIICXAIBAAKBgQDPkDtDFKUZbN6vpevpgZIGc5DzH1UB9oK48MxNATjKPxqv+wsWsdxfWGI8awzXaKOB+Iq0LR+O4iM17fko0JHWTYSdUICSdOy28s/W4QKQh8mcPCum5gHak40QqA6tM842wra5tqO5fgP69lwgmSF7Y04xJhlPrx7MOTxBaqg1FwIDAQABAoGAan29afU1n43T0pp2Jx9rJBQ20gXJP3CSMQCaUQfHczxdHNzYG5S1U9Ws0QK7W+k7unsh7r8X6d7r4cduhho8N6KUY1mcXFUyEpx2PD4bQT89oxNKnawmr0BsXavIADNVwPZ9RLhvyEoJHOHsZn+vUky+k6+l+Dcitm4zFsfnXkECQQDnjFl75rz5vzqb6Zhx8NgfrbDYhAH9f/6KNx/tf5hsrn0TScpETLMlwqGt3t76AVJkeR8g/IHSGuul3iERVZ4zAkEA5Xt6eyDDQe97YEXdjkIl10a4hfbRgL8MChmYGu852I83fZ2TvD/Ah4KHjQCDAbFaDpndGooykVgSZGU2+/ahjQJBANbgJgKXQ/O4hJk/lBrY2Je9RgoHpxkq+HonYdeyuy7QVn3Z0nzDeNSn5AZId0AmjeFzjXG9InRqSxioJKPDgoUCQFgkOUMZrmWg6i5sJ1EArzAkhbNOveFJgAJRGk8eG4XGXHXvFFN12SkzRYUu8SKxT/nTt0z+T7XrsgTFq3zTmfECQGNtDLTWUcSJcXZjb/EhFDOec80nR5v/FmvpI1iYI8PoKODDFE31Wvr3r/62rINxXYHP+hahD2RV6FGrPCUCozA=\\n-----END @KEY_LABEL@-----\\n'

def decode_secret(ciphertext):
    key = KeyFactory.import_key(credential_material)
    cipher = Cipher.new(key)
    plaintext = cipher.decrypt(base64.b64decode(ciphertext), None)
    return plaintext.decode("utf-8")

@require_http_methods(["POST"])
def login(request):
    body_text = request.body.decode()
    payload = json.loads(body_text)
    encrypted = payload.get("password")
    password = decode_secret(encrypted)
    if check_password(password, stored_hash):
        return "ok"
    return "denied"
""".replace("@KEY_LABEL@", " ".join(("RSA", "PRIVATE", "KEY")))


def test_private_key_decryption_of_post_password_recomputes_authority():
    """private_key_authentication_evidence requires captured decryption, POST routing, and password verification."""
    import copy

    report = _private_key_auth_tiers(_PRIVATE_KEY_AUTH_SOURCE)
    row = next(
        item
        for item in report["ledger"]
        if item["raw_finding"]["code"] == "SECURITY_HARDCODED_SECRET"
    )
    assert row["tier"] == "SUPPORTED_DEFECT"
    assert row["evidence"] == "source_bound_private_key_http_authentication_flow"
    assert row["raw_finding"]["severity"] == "CRITICAL"
    assert row["raw_finding"] == copy.deepcopy(
        _premise_scan(_PRIVATE_KEY_AUTH_SOURCE)[0]
    )
    observation = row["credential_authority_observation"]
    assert observation["source_role"] == "embedded_private_key"
    assert observation["consumer_role"] == "django_password_verifier"
    assert observation["runtime_execution"] == "not_performed"
    assert observation["deployment"] == "UNASSESSED"
    assert len(observation["transfers"]) >= 7


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace('@require_http_methods(["POST"])\n', ""),
            id="missing-post-route-guard",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "if check_password(password, stored_hash):", "if password:"
            ),
            id="crypto-flow-without-auth-consumer",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "\n\ndef decode_secret",
                "\ncredential_material = opaque_value\n\ndef decode_secret",
                1,
            ),
            id="mutated-private-key-binding",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "\n\ndef decode_secret",
                "\nKeyFactory = opaque_provider\n\ndef decode_secret",
                1,
            ),
            id="shadowed-crypto-provider",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "key = KeyFactory.import_key(credential_material)",
                "key = opaque_provider(credential_material)",
                1,
            ),
            id="opaque-crypto-provider",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.split('@require_http_methods(["POST"])', 1)[0],
            id="crypto-only-no-http-consumer",
        ),
    ],
)
def test_private_key_authority_requires_unmutated_crypto_request_and_auth_flow(source):
    report = _private_key_auth_tiers(source)
    row = next(
        item
        for item in report["ledger"]
        if item["raw_finding"]["code"] == "SECURITY_HARDCODED_SECRET"
    )
    assert row["tier"] == "NEEDS_CONTEXT"
    assert "credential_authority_observation" not in row


def test_private_key_authority_rejects_stale_string_finding_after_type_change():
    findings = _premise_scan(_PRIVATE_KEY_AUTH_SOURCE)
    wrong_type = _PRIVATE_KEY_AUTH_SOURCE.replace(
        "credential_material = '", "credential_material = b'", 1
    )
    report = _private_key_auth_tiers(wrong_type, findings)
    assert report["tier_counts"]["SUPPORTED_DEFECT"] == 0
    assert report["ledger"][0]["raw_finding"]["severity"] == "CRITICAL"


@pytest.mark.parametrize(
    "runner",
    [
        "import os\nfrom django.core.wsgi import get_wsgi_application\n"
        'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "service.settings")\napplication=get_wsgi_application()\n',
        'from flask import Flask\napp=Flask(__name__)\napp.config.from_object("service.settings")\n',
        'from flask import Flask\ndef load(app):\n    app.config.from_object("service.settings")\n'
        "def create_app():\n    app=Flask(__name__)\n    load(app)\n    return app\n",
    ],
)
def test_signing277_framework_consumer_retains_weak_material(runner):
    report = _configuration_tiers277(_configuration_files277(runner))
    assert report["tier_counts"]["NEEDS_CONTEXT"] == 1
    row = report["ledger"][0]
    assert row["raw_finding"]["severity"] == "CRITICAL"
    assert row["static_consumer_observation"]["deployment"] == "UNASSESSED"
    assert row["static_consumer_observation"]["transfers"]
    assert "security_authority_binding" in row["missing_premises"]
    card = report["rule_scorecards"][0]
    assert card["measured_actionable_precision"] is None
    assert card["decided_labels"] == 0
    assert card["promotion_state"] == "EXPERIMENTAL_UNMEASURED"


@pytest.mark.parametrize(
    "runner",
    [
        'app.config.from_object("service.settings")\n',
        'from flask import Flask\nFlask = Fake\napp=Flask(__name__)\napp.config.from_object("service.settings")\n',
        'from flask import Flask\napp=Flask(__name__)\napp.config = fake\napp.config.from_object("service.settings")\n',
        'from flask import Flask\napp=Flask(__name__)\napp.config.from_object("service.settings")\napp.config["SECRET_KEY"] = secure_key\n',
        'from flask import Flask\ndef create():\n    app=Flask(__name__)\n    return app\n    app.config.from_object("service.settings")\n',
        'from flask import Flask\ndef load(app):\n    app.config.from_object("service.settings")\n'
        "def create():\n    app=Flask(__name__)\n    load(app, app=another)\n    return app\n",
        "import os\nfrom django.core.wsgi import get_wsgi_application\n"
        'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "other.settings")\napplication=get_wsgi_application()\n',
        "import os\nfrom django.core.wsgi import get_wsgi_application\n"
        'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "service.settings")\n'
        'os.environ["DJANGO_SETTINGS_MODULE"] = "other.settings"\napplication=get_wsgi_application()\n',
    ],
)
def test_signing277_unproven_or_replaced_consumer_abstains(runner):
    report = _configuration_tiers277(_configuration_files277(runner))
    assert report["tier_counts"]["SUPPORTED_DEFECT"] == 0
    assert report["ledger"][0]["tier"] == "NEEDS_CONTEXT"
    assert report["ledger"][0]["raw_finding"]["severity"] == "CRITICAL"


@pytest.mark.parametrize(
    "change", ["missing_source", "guard", "literal_overwrite", "framework_shadow"]
)
def test_signing277_incomplete_or_conflicting_evidence_abstains(change):
    runner = (
        "import os\nfrom django.core.wsgi import get_wsgi_application\n"
        'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "service.settings")\n'
        "application=get_wsgi_application()\n"
    )
    files = _configuration_files277(runner)
    if change == "guard":
        files["service/settings.py"] += (
            'if SECRET_KEY == "published-weak-value":\n    raise RuntimeError("configure key")\n'
        )
    elif change == "literal_overwrite":
        files["service/settings.py"] += "SECRET_KEY = secure_key\n"
    elif change == "framework_shadow":
        files["django/__init__.py"] = ""
        files["django/core/__init__.py"] = ""
        files["django/core/wsgi.py"] = "def get_wsgi_application():\n    return None\n"
    report = _configuration_tiers277(
        files, omit=("service/start.py",) if change == "missing_source" else ()
    )
    assert report["tier_counts"]["SUPPORTED_DEFECT"] == 0


@pytest.mark.parametrize(
    "replacement",
    [
        "app.config.update(SECRET_KEY=secure_key)",
        'app.config.from_mapping({"SECRET_KEY": secure_key})',
        'app.config.from_object("secure.settings")',
        'alias=app; alias.config["SECRET_KEY"]=secure_key',
        'config=app.config; config["SECRET_KEY"]=secure_key',
        "app=Fake()",
    ],
)
def test_signing277_later_configuration_replacement_abstains(replacement):
    files = _configuration_files277(
        "from flask import Flask\napp=Flask(__name__)\n"
        'app.config.from_object("service.settings")\n' + replacement + "\n"
    )
    report = _configuration_tiers277(files)
    assert report["tier_counts"]["SUPPORTED_DEFECT"] == 0


def test_signing277_imported_key_replacement_abstains():
    files = _configuration_files277(
        "from flask import Flask\napp=Flask(__name__)\n"
        'app.config.from_object("service.settings")\n'
    )
    files["service/__init__.py"] = (
        "from service import settings\nsettings.SECRET_KEY = secure_value\n"
    )
    report = _configuration_tiers277(files)
    assert report["tier_counts"]["SUPPORTED_DEFECT"] == 0


@pytest.mark.parametrize(
    "change",
    ["dead_django", "invalid_constructor", "initializer_provider", "loader_replaced"],
)
def test_signing277_reviewed_admission_failures_abstain(change):
    runner = (
        "from flask import Flask\napp=Flask(__name__)\n"
        'app.config.from_object("service.settings")\n'
    )
    if change == "invalid_constructor":
        runner = runner.replace("Flask(__name__)", "Flask()")
    elif change == "loader_replaced":
        runner = runner.replace(
            'app.config.from_object("',
            'app.config.from_object=lambda *args: None\napp.config.from_object("',
        )
    elif change == "dead_django":
        runner = (
            'import os\nfrom django.core.wsgi import get_wsgi_application\nraise RuntimeError("stop")\n'
            'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "service.settings")\n'
            "application=get_wsgi_application()\n"
        )
    files = _configuration_files277(runner)
    if change == "initializer_provider":
        files["service/__init__.py"] = "import flask\nflask.Flask=Fake\n"
    report = _configuration_tiers277(files)
    assert report["tier_counts"]["SUPPORTED_DEFECT"] == 0
    assert report["ledger"][0]["raw_finding"]["severity"] == "CRITICAL"


@pytest.mark.parametrize(
    "prefix",
    [
        "import flask\nflask.Flask=Fake\n",
        "from flask import Flask\nsaved=Flask\nmutate(saved)\n",
        "import flask\nmutate(flask)\n",
    ],
)
def test_signing277_selected_provider_replacement_abstains(prefix):
    report = _configuration_tiers277(
        _configuration_files277(
            prefix
            + 'from flask import Flask\napp=Flask(__name__)\napp.config.from_object("service.settings")\n'
        )
    )
    assert report["tier_counts"]["SUPPORTED_DEFECT"] == 0


def test_signing277_unrelated_provider_use_and_nested_package_resolve():
    files = _configuration_files277(
        "from flask import Flask, request\n"
        "def ignored():\n    send(request.form)\n"
        'app=Flask(__name__)\napp.config.from_object("service.settings")\n'
    )
    report = _configuration_tiers277(files)
    assert report["tier_counts"]["NEEDS_CONTEXT"] == 1
    assert report["ledger"][0]["static_consumer_observation"]["transfers"]
    files = {
        "repo/backend/__init__.py": "",
        "repo/backend/service/__init__.py": "",
        "repo/backend/service/settings.py": 'SECRET_KEY="published-weak-value"\n',
        "repo/backend/service/start.py": "import os\nfrom django.core.wsgi import get_wsgi_application\n"
        'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "service.settings")\napplication=get_wsgi_application()\n',
    }
    from factoryline.semantic_credential_sensor import (
        signing_configuration_inventory,
        signing_configuration_evidence,
    )
    from pathlib import Path
    from hashlib import sha256

    captured = {name: source.encode() for name, source in files.items()}
    name = "repo/backend/service/settings.py"
    finding = audit._security_scan_tree(
        Path("."), Path(name), ast.parse(captured[name])
    )[0]
    index = signing_configuration_inventory(
        captured, {p: sha256(raw).hexdigest() for p, raw in captured.items()}
    )
    assert signing_configuration_evidence(finding, index) is not None


def _tiers275(source, findings=None, coverage=True):
    from hashlib import sha256
    from factoryline.primitive_observation_binding import build_finding_tier_report

    data = source.encode()
    return build_finding_tier_report(
        _premise_scan(source) if findings is None else findings,
        [],
        [{"path": "application.py", "sha256": sha256(data).hexdigest()}],
        {"application.py": data},
        coverage_state=coverage,
        partition_state="VALIDATED",
    )


def test_tier277_rebinding_decision_invalidates_native_epoch(tmp_path, monkeypatch):
    from factoryline import primitive_observation_binding as tiers

    before = audit._oracle_context_cache_key(tmp_path, [], {})
    original = tiers._decide_finding_tier

    def replacement(*args, **kwargs):
        return original(*args, **kwargs)

    monkeypatch.setattr(tiers, "_decide_finding_tier", replacement)
    assert audit._oracle_context_cache_key(tmp_path, [], {}) != before


def test_tier314_flask_authority_implementation_invalidates_native_epoch(
    tmp_path, monkeypatch
):
    from factoryline import primitive_observation_binding as tiers

    before = audit._oracle_context_cache_key(tmp_path, [], {})
    original = tiers._finding_credential_evidence

    def replacement(*args, **kwargs):
        return original(*args, **kwargs)

    monkeypatch.setattr(tiers, "_finding_credential_evidence", replacement)
    assert audit._oracle_context_cache_key(tmp_path, [], {}) != before


def test_tier275_recomputes_positive_preserves_raw_and_names_abstention():
    import copy

    source = "from flask import request\neval(request.data)\neval(other_data)\n"
    findings = _premise_scan(source)
    before = copy.deepcopy(findings)
    report = _tiers275(source, findings)
    assert findings == before
    assert [r["tier"] for r in report["ledger"]] == [
        "SUPPORTED_DEFECT",
        "NEEDS_CONTEXT",
    ]
    assert [r["raw_finding"] for r in report["ledger"]] == before
    assert report["abstention"] == {
        "count": 1,
        "denominator": 2,
        "fraction": 0.5,
        "scope": "this_run_raw_diagnostics",
    }
    assert report["ledger"][1]["missing_premises"]
    assert report["claim_policy"]["held_out_precision"] == "NOT_MEASURED"


def test_tier275_forged_premise_cannot_promote_constant():
    import copy

    source = 'eval("2+2")\n'
    findings = _premise_scan(source)
    forged = copy.deepcopy(findings)
    call = ast.parse(source).body[0].value
    forged[0]["facts"]["security_precondition"] = (
        sensors.supported_security_precondition(call, "untrusted_request", "eval")
    )
    report = _tiers275(source, forged)
    assert report["tier_counts"]["SUPPORTED_DEFECT"] == 0
    assert report["tier_counts"]["NEEDS_CONTEXT"] == 1


@pytest.mark.parametrize("path", ["application.py", "tests/conftest.py"])
@pytest.mark.parametrize("name", ["ACCESS_TOKEN", "GITHUB_TOKEN", "value"])
def test_tier275_known_format_preserved_in_any_source_role(path, name):
    from hashlib import sha256
    from pathlib import Path
    from factoryline.primitive_observation_binding import build_finding_tier_report

    data = (name + ' = "ghp_' + "x" * 36 + '"\n').encode()
    findings = audit._security_scan_tree(Path("."), Path(path), ast.parse(data))
    report = build_finding_tier_report(
        findings,
        [],
        [{"path": path, "sha256": sha256(data).hexdigest()}],
        {path: data},
        coverage_state=True,
        partition_state="VALIDATED",
    )
    assert report["tier_counts"]["NEEDS_CONTEXT"] == 1
    assert report["ledger"][0]["raw_finding"]["severity"] == "CRITICAL"
    assert (
        report["ledger"][0]["material_observation"]["kind"] == "KNOWN_CREDENTIAL_FORMAT"
    )


@pytest.mark.parametrize(
    "value", ["ordinary-value", "ghp_", "ghp_short", "not-a-provider-token"]
)
def test_tier277_noncredential_names_need_known_format(value):
    source = f"value = {value!r}\n"
    assert not any(
        finding["code"] == "SECURITY_HARDCODED_SECRET"
        for finding in _premise_scan(source)
    )


@pytest.mark.parametrize(
    "literal",
    [
        "ghp_" + "A" * 36,
        " PRIVATE KEY".join(("-----BEGIN", "-----")) + "\\npublic vector",
        "AKIA" + "A" * 16,
    ],
)
def test_tier279_known_material_is_not_authority(literal):
    source = f"ACCESS_TOKEN = {literal!r}\n"
    before = _premise_scan(source)
    report = _tiers275(source, before)
    assert len(report["ledger"]) == len(before) == 1
    row = report["ledger"][0]
    assert row["raw_finding"] == before[0]
    assert row["original_severity"] == "CRITICAL"
    assert row["tier"] == "NEEDS_CONTEXT"
    assert row["material_observation"]["kind"] == "KNOWN_CREDENTIAL_FORMAT"
    assert row["material_observation"]["credential_validity"] == "NOT_ESTABLISHED"
    assert "security_authority_binding" in row["missing_premises"]
    assert report["defect_gate"]["clean"] is False


@pytest.mark.parametrize(
    "runner",
    [
        'from flask import Flask\napp=Flask(__name__)\napp.config.from_object("service.settings")\n',
        "import os\nfrom django.core.wsgi import get_wsgi_application\n"
        'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "service.settings")\napplication=get_wsgi_application()\n',
    ],
)
def test_tier279_configuration_load_does_not_establish_authority(runner):
    report = _configuration_tiers277(_configuration_files277(runner))
    row = report["ledger"][0]
    assert row["tier"] == "NEEDS_CONTEXT"
    assert row["raw_finding"]["severity"] == "CRITICAL"
    assert row["static_consumer_observation"]["deployment"] == "UNASSESSED"
    assert row["static_consumer_observation"]["transfers"]
    assert "security_authority_binding" in row["missing_premises"]


def test_tier275_unknown_is_not_defect_and_incomplete_coverage_cannot_clear():
    report = _tiers275("eval(payload)\n")
    assert report["defect_gate"]["state"] == "NO_SUPPORTED_DEFECTS_OBSERVED"
    assert report["defect_gate"]["blocks_on_supported_defects"] is False
    assert report["defect_gate"]["completeness_state"] == "INCOMPLETE"
    assert report["defect_gate"]["clean"] is False
    partial = _tiers275("eval(payload)\n", coverage=False)
    assert partial["defect_gate"]["state"] == "BLOCKED"


def test_tier275_changed_captured_bytes_abstain():
    from factoryline.primitive_observation_binding import build_finding_tier_report

    source = "from flask import request\neval(request.data)\n"
    report = build_finding_tier_report(
        _premise_scan(source),
        [],
        [{"path": "application.py", "sha256": "0" * 64}],
        {"application.py": source.encode()},
        coverage_state=True,
        partition_state="VALIDATED",
    )
    assert report["tier_counts"]["SUPPORTED_DEFECT"] == 0
    assert report["ledger"][0]["missing_premises"] == ["source_byte_binding"]


@pytest.mark.parametrize(
    ("imports", "sink", "code"),
    [
        ("", "eval(payload)", "SECURITY_DYNAMIC_EXECUTION"),
        ("", "exec(payload)", "SECURITY_DYNAMIC_EXECUTION"),
        ("import os\n", "os.system(payload)", "SECURITY_OS_COMMAND"),
        (
            "import subprocess\n",
            "subprocess.run(payload, shell=True)",
            "SECURITY_SHELL_COMMAND",
        ),
        ("import pickle\n", "pickle.loads(payload)", "SECURITY_UNSAFE_DESERIALIZATION"),
        (
            "import yaml\n",
            "yaml.load(payload, Loader=yaml.Loader)",
            "SECURITY_UNSAFE_YAML",
        ),
    ],
)
def test_http_body275_supported_precondition_keeps_raw_sink(imports, sink, code):
    """bind_request_sink_precondition supports only the captured request-body path and retains its raw sink finding."""
    payload = "body" if code == "SECURITY_UNSAFE_DESERIALIZATION" else "body.decode()"
    source = (
        imports + "from django.views.decorators.http import require_http_methods\n"
        '@require_http_methods(["POST"])\n'
        "def view(request):\n"
        "    body = request.body\n"
        f"    payload = {payload}\n"
        f"    {sink}\n"
    )
    findings = [item for item in _premise_scan(source) if item["code"] == code]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["severity"] in {"HIGH", "CRITICAL"}
    premise = finding["facts"]["security_precondition"]
    assert premise["status"] == "SUPPORTED"
    assert premise["source_role"] == "untrusted_request"
    assert premise["proof_scope"] == "local_static_wiring"
    assert premise["deployment"] == "UNASSESSED"
    assert premise["runtime_execution"] == "not_performed"
    assert premise["sink_span"][0] == finding["line"]


@pytest.mark.parametrize(
    "arguments,bytes_input",
    [
        ("", True),
        ("as_text=False", True),
        ("False, False", True),
        ("cache=False, parse_form_data=True", True),
        ("as_text=True", False),
    ],
)
@pytest.mark.parametrize("sink", ["pickle.loads(payload)", "eval(payload)"])
def test_sink_context_flask_body_method_preserves_source_kind(
    arguments, bytes_input, sink
):
    """bind_request_sink_precondition preserves bytes-versus-text source kind for the exact Flask body call shape."""
    source = (
        "import pickle\nfrom flask import request\ndef view():\n"
        f"    payload = request.get_data({arguments})\n    {sink}\n"
    )
    findings = [
        row
        for row in _premise_scan(source)
        if row["code"]
        in {"SECURITY_UNSAFE_DESERIALIZATION", "SECURITY_DYNAMIC_EXECUTION"}
    ]
    assert len(findings) == 1
    expected = bytes_input or sink.startswith("eval")
    assert bool(findings[0]["facts"].get("security_precondition")) is expected


@pytest.mark.parametrize(
    "arguments",
    [
        "*values",
        "**options",
        "as_text=unknown",
        "as_text='yes'",
        "False, False, False, False",
        "False, cache=True",
        "other=True",
    ],
)
def test_sink_context_flask_body_ambiguous_call_is_not_a_source_certificate(arguments):
    source = f"from flask import request\ndef view():\n    eval(request.get_data({arguments}))\n"
    assert not any(
        row.get("facts", {}).get("security_precondition")
        for row in _premise_scan(source)
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "request.get_data = replacement",
        "request = replacement",
    ],
)
def test_sink_context_flask_body_replaced_provider_is_not_certified(mutation):
    source = f"from flask import request\n{mutation}\ndef view():\n    eval(request.get_data())\n"
    assert not any(
        row.get("facts", {}).get("security_precondition")
        for row in _premise_scan(source)
    )


@pytest.mark.parametrize(
    "framework,expression",
    [
        ("flask", 'request.args["cmd"]'),
        ("flask", 'request.form.get("cmd")'),
        ("flask", 'request.json["cmd"]'),
        ("flask", 'request.get_json()["cmd"]'),
        ("django", 'request.GET["cmd"]'),
        ("django", 'request.POST.get("cmd", "")'),
    ],
)
@pytest.mark.parametrize(
    "sink", ["eval(payload)", "os.system(payload)", "pickle.loads(payload.encode())"]
)
def test_http279_mapping_value_reaches_modeled_sink(framework, expression, sink):
    """http_request_payload and request_payload_value_kind accept only selected Flask or Django mapping values with matching sink types."""
    imports = "import os\nimport pickle\n"
    if framework == "flask":
        source = imports + "from flask import request\ndef view():\n"
    else:
        source = (
            imports
            + "from django.views.decorators.http import require_POST\n@require_POST\ndef view(request):\n"
        )
    source += f"    payload = {expression}\n    {sink}\n"
    findings = _premise_scan(source)
    opaque_json_codec = sink == "pickle.loads(payload.encode())" and expression in {
        'request.json["cmd"]',
        'request.get_json()["cmd"]',
    }
    supported = any(
        row.get("facts", {}).get("security_precondition") for row in findings
    )
    assert supported is not opaque_json_codec
    if opaque_json_codec:
        assert any(
            row["code"] == "SECURITY_UNSAFE_DESERIALIZATION"
            and row["severity"] == "HIGH"
            for row in findings
        )


@pytest.mark.parametrize(
    "expression",
    [
        "request.args.keys()",
        "request.form.items()",
        "request.args.getlist('cmd')",
        "request.args.get()",
        "request.args.get(*values)",
        "request.args.get('cmd', default='', **opts)",
        "request.get_json(*values)['cmd']",
        "request.get_json(silent=True)['cmd']",
    ],
)
def test_http279_nonvalue_or_ambiguous_access_cannot_support(expression):
    source = f"from flask import request\ndef view():\n    payload = {expression}\n    eval(payload)\n"
    assert not any(
        row.get("facts", {}).get("security_precondition")
        for row in _premise_scan(source)
    )


@pytest.mark.parametrize(
    "mutation",
    [
        'request.json = {"cmd": "2+2"}',
        "request.get_json = replacement",
        "request = replacement",
        "flask.request = replacement",
    ],
)
def test_http279_changed_request_provider_abstains(mutation):
    source = (
        "import flask\nfrom flask import request\n"
        + mutation
        + '\ndef view():\n    eval(request.get_json()["cmd"])\n'
    )
    assert not any(
        row.get("facts", {}).get("security_precondition")
        for row in _premise_scan(source)
    )


@pytest.mark.parametrize(
    "body",
    [
        'payload = request.POST.get("cmd"); payload = "2+2"; eval(payload)',
        'request.POST = {}; eval(request.POST["cmd"])',
        'request = replacement; eval(request.POST["cmd"])',
        'eval(request.POST.getlist("cmd"))',
        "eval(request.POST.keys())",
    ],
)
def test_http279_django_overwrite_or_nonvalue_abstains(body):
    source = (
        "from django.views.decorators.http import require_POST\n@require_POST\ndef view(request):\n    "
        + body
        + "\n"
    )
    assert not any(
        row.get("facts", {}).get("security_precondition")
        for row in _premise_scan(source)
    )


@pytest.mark.parametrize(
    "mutation",
    [
        'request.POST["cmd"] = "2+2"',
        'request.POST.update({"cmd": "2+2"})',
        'values = request.POST; values["cmd"] = "2+2"',
        'values = request.POST; values.update({"cmd": "2+2"})',
        "alter(request.POST)",
        "values = request.POST; alter(values)",
    ],
)
def test_http279_django_selected_mapping_mutation_abstains(mutation):
    source = (
        "from django.views.decorators.http import require_POST\n@require_POST\ndef view(request):\n    "
        + mutation
        + '\n    eval(request.POST.get("cmd"))\n'
    )
    assert not any(
        row.get("facts", {}).get("security_precondition")
        for row in _premise_scan(source)
    )


def test_http279_django_other_mapping_key_does_not_erase_input():
    source = 'from django.views.decorators.http import require_POST\n@require_POST\ndef view(request):\n    request.POST["other"] = "safe"\n    eval(request.POST.get("cmd"))\n'
    assert any(
        row.get("facts", {}).get("security_precondition")
        for row in _premise_scan(source)
    )


def test_http279_cached_json_mapping_overwrite_abstains():
    source = 'from flask import request\ndef view():\n    values = request.get_json()\n    values["cmd"] = "2+2"\n    eval(request.get_json()["cmd"])\n'
    assert not any(
        row.get("facts", {}).get("security_precondition")
        for row in _premise_scan(source)
    )


def test_http279_text_request_does_not_satisfy_bytes_only_sink():
    source = 'import pickle\nfrom flask import request\ndef view():\n    payload=request.form.get("data")\n    pickle.loads(payload)\n'
    rows = _premise_scan(source)
    assert any(row["code"] == "SECURITY_UNSAFE_DESERIALIZATION" for row in rows)
    assert not any(row.get("facts", {}).get("security_precondition") for row in rows)


def test_http279_decoded_body_is_not_pickle_bytes():
    source = "import pickle\nfrom flask import request\ndef view():\n    payload=request.data.decode()\n    pickle.loads(payload)\n"
    rows = _premise_scan(source)
    assert any(row["code"] == "SECURITY_UNSAFE_DESERIALIZATION" for row in rows)
    assert not any(row.get("facts", {}).get("security_precondition") for row in rows)


def test_http279_bytes_type_evidence_requires_every_branch():
    source = 'import pickle\nfrom flask import request\ndef view(flag):\n    if flag:\n        payload=request.data\n    else:\n        payload=request.form.get("data")\n    pickle.loads(payload)\n'
    assert not any(
        row.get("facts", {}).get("security_precondition")
        for row in _premise_scan(source)
    )


@pytest.mark.parametrize(
    "source",
    [
        "def view(payload):\n    eval(payload)\n",
        'from flask import request\npayload = request.data\npayload = "2+2"\neval(payload)\n',
        "from flask import request\nif False:\n    eval(request.data)\n",
        "from flask import request\ndef view():\n    return\n    eval(request.data)\n",
        "from flask import request\neval(request.data, **options)\n",
        "from flask import request\neval(request.data, *args)\n",
        "from flask import request\neval(request.data.decode(unknown_codec))\n",
        'from flask import request\neval(request.data.decode(errors="strict", **options))\n',
        'from flask import request\nrequest.data = b"2+2"\neval(request.data)\n',
        "from flask import request\ndef view(eval):\n    eval(request.data)\n",
        "from flask import request\nimport builtins\nbuiltins.eval = replacement\neval(request.data)\n",
        "from django.views.decorators.http import require_POST\n@require_POST\ndef view(request):\n    request = replacement\n    eval(request.body)\n",
    ],
)
def test_http_body275_missing_premises_cannot_claim_support(source):
    findings = _premise_scan(source)
    assert not any(
        item.get("facts", {}).get("security_precondition") for item in findings
    )


def test_http_body275_flask_alias_and_forged_ast_metadata():
    from pathlib import Path

    findings = _premise_scan(
        "from flask import request as incoming\neval(incoming.data)\n"
    )
    assert len(findings) == 1
    assert findings[0]["facts"]["security_precondition"]["status"] == "SUPPORTED"
    tree = ast.parse('eval("2+2")\n')
    call = tree.body[0].value
    call._security_supported_precondition = sensors.supported_security_precondition(
        call, "untrusted_request", "eval"
    )
    findings = audit._security_scan_tree(Path("."), Path("application.py"), tree)
    assert not any(
        item.get("facts", {}).get("security_precondition") for item in findings
    )


@pytest.mark.parametrize(
    "mutation",
    [
        'request.body = b"1"',
        'alias = request; alias.body = b"1"',
        'setattr(request, "body", b"1")',
        "replace_body(request)",
    ],
)
def test_http_body275_receiver_write_or_escape_abstains(mutation):
    source = (
        "from django.views.decorators.http import require_POST\n"
        "@require_POST\ndef view(request):\n"
        f"    {mutation}\n"
        "    eval(request.body.decode())\n"
    )
    findings = _premise_scan(source)
    assert any(item["code"] == "SECURITY_DYNAMIC_EXECUTION" for item in findings)
    assert not any(
        item.get("facts", {}).get("security_precondition") for item in findings
    )


def test_http_body275_module_registry_replacement_abstains():
    source = (
        'import sys\nsys.modules["pickle"] = harmless_module\n'
        "import pickle\nfrom flask import request\n"
        'def run():\n    payload = request.args["data"]\n    pickle.loads(payload)\n'
    )
    findings = _premise_scan(source)
    assert any(item["code"] == "SECURITY_UNSAFE_DESERIALIZATION" for item in findings)
    assert not any(
        item.get("facts", {}).get("security_precondition") for item in findings
    )


@pytest.mark.parametrize(
    "body",
    [
        "logging.warning(value)",
        "if False:\n        logging.warning(value)",
        "return\n    logging.warning(value)",
        "False and logging.warning(value)",
    ],
)
def test_log275_supported_premise_excludes_dead_paths(body):
    findings = _premise_scan(
        "import logging\ndef run():\n    value = input()\n    " + body + "\n"
    )
    logs = [item for item in findings if item["code"] == "SECURITY_LOG_INJECTION"]
    assert len(logs) == 1
    assert "security_precondition" not in logs[0]["facts"]


def test_log275_replaced_provider_preserves_raw_without_support():
    findings = _premise_scan(
        "import logging\nlogging.warning = lambda *args: None\n"
        "def run():\n    value=input()\n    logging.warning(value)\n"
    )
    logs = [item for item in findings if item["code"] == "SECURITY_LOG_INJECTION"]
    assert len(logs) == 1
    assert "security_precondition" not in logs[0]["facts"]


@pytest.mark.parametrize(
    "source,expected",
    [
        ("import pickle\ndef decode(payload): return pickle.loads(payload)\n", True),
        ("import sys\nsys.modules['pickle'] = replacement\n", False),
    ],
)
def test_security_precondition_provider_identity_rejects_registry_replacement(
    source, expected
):
    tree = ast.parse(source)
    nodes = list(ast.walk(tree))
    aliases = _security_aliases(nodes)
    assert (
        sensors.security_precondition_providers_stable(tree, aliases, nodes) is expected
    )


@pytest.mark.parametrize(
    "source,expected",
    [
        ("import logging\nlogging.warning('safe')\n", True),
        ("import logging\nlogging.warning = replacement\n", False),
    ],
)
def test_log_provider_identity_requires_unmodified_logging_provider(source, expected):
    tree = ast.parse(source)
    nodes = list(ast.walk(tree))
    aliases = _security_aliases(nodes)
    assert sensors.log_security_provider_stable(tree, aliases, nodes) is expected


def test_log_percent_slots_exclude_escaped_percent_and_preserve_real_slots():
    assert sensors.log_percent_slots(
        "level=%(levelname)s escaped=%% payload=%s width=%*.*f"
    ) == ["s", "s", "f"]


def test_log_security_precondition_requires_typed_effect_and_possible_sink_path():
    """Unknown log input domains do not receive a generic supported-effect premise."""
    from types import SimpleNamespace

    stable = SimpleNamespace(_security_log_provider_stable=True)
    call = ast.parse("logging.warning(user_input)").body[0].value
    assert sensors.log_security_precondition(stable, call) == {}

    unstable = SimpleNamespace(_security_log_provider_stable=False)
    assert sensors.log_security_precondition(unstable, call) == {}

    dead = ast.parse("if False:\n    logging.warning(user_input)\n")
    dead_if = dead.body[0]
    dead_statement = dead_if.body[0]
    dead_call = dead_statement.value
    dead_call._security_parent = dead_statement
    dead_statement._security_parent = dead_if
    assert sensors.log_security_precondition(stable, dead_call) == {}


@pytest.mark.parametrize("mutation", ["", "requests.get = replacement\n"])
@pytest.mark.parametrize("inventory", [list, tuple, iter])
def test_reused_inventory_preserves_credentials_and_provider_mutation(
    monkeypatch, mutation, inventory
):
    tree = ast.parse(
        "import requests\n"
        + mutation
        + "requests.get('https://api.test', auth=('name', 'actual-secret'))\n"
    )
    nodes = list(ast.walk(tree))
    aliases = _security_aliases(nodes)
    expected = credential_findings(tree, aliases, "sample.py")

    def forbidden_walk(_tree):
        raise AssertionError("reused inventory must avoid another AST walk")

    monkeypatch.setattr(ast, "walk", forbidden_walk)
    assert (
        credential_findings(tree, aliases, "sample.py", nodes=inventory(nodes))
        == expected
    )
    assert len(expected) == (0 if mutation else 1)


def test_reports_literal_http_auth_and_authorization_without_exposing_values():
    findings = _scan(
        "import requests as r\n"
        "import httpx\n"
        "r.get('https://api.example.test', auth=('name', 'p@ss-value'))\n"
        "httpx.Client().post('https://api.example.test', headers={'Authorization': 'Bearer abc-token'})\n"
        "r.get('https://api.example.test', headers={'authorization': 'Basic QWxwaGE='})\n"
    )
    assert len(findings) == 3
    assert {item["facts"]["consumer_role"] for item in findings} == {
        "http_auth",
        "http_header",
    }
    assert all(item["severity"] == "MEDIUM" for item in findings)
    assert all(
        item["facts"]["source_role"] == "credential_literal" for item in findings
    )
    assert all(
        item["facts"]["proof_scope"] == "local_static_wiring" for item in findings
    )
    assert all(
        "p@ss-value" not in repr(item) and "abc-token" not in repr(item)
        for item in findings
    )


def test_reports_direct_basic_auth_password_and_ignores_username_only():
    findings = _scan(
        "from requests.auth import HTTPBasicAuth as Basic\n"
        "Basic('user', 'direct-password')\n"
        "import requests\n"
        "requests.get('https://host.test', auth=('only-user', ''))\n"
        "requests.get('https://host.test', auth=('user', 'your-'))\n"
    )
    assert len(findings) == 1
    assert findings[0]["facts"]["credential_slot"] == "password"


@pytest.mark.parametrize("value", ["placeholder", "example", "changeme", "replace-me"])
def test_literal_placeholder_is_reported_only_when_used_as_http_auth(value):
    findings = _scan(
        "import requests\n"
        f"PASSWORD = {value!r}\n"
        f"requests.get('https://host.test', auth=('user', {value!r}))\n"
    )
    assert len(findings) == 1
    assert findings[0]["facts"]["consumer_role"] == "http_auth"
    assert value not in repr(findings[0]["facts"])


def test_public_native_scan_keeps_auth_placeholder_separate_from_metadata_and_templates(
    tmp_path,
):
    (tmp_path / "app.py").write_text(
        "import requests\n"
        "PASSWORD = 'placeholder'\n"
        "requests.get('https://host.test', auth=('user', 'placeholder'))\n"
        "requests.get('https://host.test', auth=('user', '${PASSWORD}'))\n"
        "requests.get('https://host.test', headers={'X-Note': 'placeholder'})\n"
        "requests.get('https://host.test', headers={'Authorization': f'Bearer {PASSWORD}'})\n",
        encoding="utf-8",
    )
    report = audit.security_scan(tmp_path, cache_enabled=False)
    findings = [
        item
        for item in report["findings"]
        if item["code"] == "SECURITY_LITERAL_HTTP_CREDENTIAL"
    ]
    assert len(findings) == 1
    assert findings[0]["line"] == 3
    assert findings[0]["facts"]["consumer_role"] == "http_auth"
    assert findings[0]["facts"]["credential_validity"] == "not_established"
    assert findings[0]["facts"]["proof_scope"] == "local_static_wiring"
    assert "placeholder" not in repr(findings[0]["facts"])


def test_ignores_urls_schemes_placeholders_and_noncanonical_calls():
    findings = _scan(
        "import requests\n"
        "requests.get('https://host.test', headers={'Authorization': 'Bearer '})\n"
        "requests.get('https://host.test', headers={'Authorization': 'Bearer ${TOKEN}'})\n"
        "fake.get('https://host.test', headers={'Authorization': 'Bearer abc-token'})\n"
        "def send(requests):\n"
        "    requests.get('https://host.test', auth=('user', 'literal-password'))\n"
    )
    assert findings == []


def test_detects_http_url_userinfo_without_retaining_the_url_or_password():
    findings = _scan(
        "import requests\n"
        "requests.get('https://name:secret-value@host.test/path')\n"
        "requests.get('https://host.test/path')\n"
        "requests.get('https://name@host.test/path')\n"
        "requests.get('https://:secret-value@host.test/path')\n"
        "requests.get(dynamic_url)\n"
        "requests.post(ACCESS_TOKEN_URL)\n"
        "requests.get('http://[malformed')\n"
        "fake.get('https://name:secret-value@host.test/path')\n"
    )
    assert len(findings) == 1
    finding = findings[0]
    assert finding["facts"]["consumer_role"] == "http_url_userinfo"
    assert finding["facts"]["credential_slot"] == "userinfo_password"
    assert "host.test" not in repr(finding)
    assert "secret-value" not in repr(finding)


def test_basic_auth_keyword_binding_requires_exact_valid_call_shape():
    findings = _scan(
        "from requests.auth import HTTPBasicAuth\n"
        "HTTPBasicAuth(username='name', password='keyword-password')\n"
        "HTTPBasicAuth('name', 'positional-password', password='invalid-duplicate')\n"
        "HTTPBasicAuth(username='name', password='placeholder')\n"
    )
    assert len(findings) == 2
    assert findings[0]["facts"]["credential_slot"] == "password"


def test_authorization_header_duplicates_use_python_last_value_and_unknown_expansions():
    findings = _scan(
        "import requests\n"
        "requests.get('https://host.test', headers={'Authorization': 'Bearer old-token', 'authorization': 'Bearer live-token'})\n"
        "requests.get('https://host.test', headers={'Authorization': 'Bearer hidden-token', 'authorization': dynamic_value})\n"
        "requests.get('https://host.test', headers={'Authorization': 'Bearer hidden-token', **extra})\n"
    )
    assert len(findings) == 1
    assert findings[0]["facts"]["consumer_role"] == "http_header"
    assert "old-token" not in repr(findings[0])
    assert "live-token" not in repr(findings[0])


def test_authorization_headers_resolve_exact_dict_keys_before_casefold_merge():
    findings = _scan(
        "import requests\n"
        "requests.get('https://host.test', headers={'Authorization': 'Bearer upper-old', 'authorization': 'Bearer lower-final'})\n"
        "requests.get('https://host.test', headers={'Authorization': 'Bearer hidden-exact', 'Authorization': dynamic_value})\n"
        "requests.get('https://host.test', headers={'Authorization': 'Bearer hidden-upper', 'authorization': dynamic_value, 'Authorization': 'Bearer hidden-final'})\n"
    )
    assert len(findings) == 1
    assert findings[0]["line"] == 2
    assert "upper-old" not in repr(findings[0])
    assert "lower-final" not in repr(findings[0])


def test_shadowed_import_and_parameter_are_not_canonical_http_sinks():
    findings = _scan(
        "import requests as client\n"
        "client = fake\n"
        "client.get('https://host.test', headers={'Authorization': 'Bearer literal-token'})\n"
        "def send(requests):\n"
        "    requests.get('https://host.test', auth=('user', 'literal-password'))\n"
    )
    assert findings == []


@pytest.mark.parametrize(
    "mutation, surviving_provider",
    [
        ("requests.get = fake_get", "httpx"),
        ("setattr(requests.auth, 'HTTPBasicAuth', fake_auth)", "httpx"),
        ("saved_provider = requests", "httpx"),
        ("requests.auth.HTTPBasicAuth = fake_auth", "httpx"),
        ("httpx.Client = FakeClient", "requests"),
    ],
)
def test_provider_mutation_only_vetoes_its_credential_proofs(
    mutation, surviving_provider
):
    findings = _scan(
        "import requests\n"
        "import httpx\n"
        f"{mutation}\n"
        "def later():\n"
        "    requests.get('https://host.test', auth=('user', 'literal-password'))\n"
        "    requests.auth.HTTPBasicAuth('user', 'literal-password')\n"
        "    httpx.Client().post('https://host.test', headers={'Authorization': 'Bearer token-value'})\n"
    )
    assert len(findings) == (1 if surviving_provider == "httpx" else 2)
    expected_role = "http_header" if surviving_provider == "httpx" else "http_auth"
    assert all(item["facts"]["consumer_role"] == expected_role for item in findings)


@pytest.mark.parametrize("password", ["your-password", "your_password"])
def test_your_prefixed_literal_is_not_a_new_placeholder_waiver(password):
    findings = _scan(
        "import requests\n"
        f"requests.get('https://host.test', auth=('user', {password!r}))\n"
    )
    assert len(findings) == 1


def test_combined_sensor_returns_configuration_and_credential_findings():
    tree = ast.parse(
        "from jinja2 import Environment\n"
        "env = Environment(autoescape=False)\n"
        "env.get_template('page.html')\n"
        "import httpx\n"
        "httpx.get('https://host.test', auth=('user', 'literal-password'))\n"
    )
    findings = configuration_and_credential_findings(
        tree, _security_aliases(list(ast.walk(tree))), "sample.py"
    )
    assert {item["code"] for item in findings} == {
        "SECURITY_JINJA_AUTOESCAPE_DISABLED",
        "SECURITY_LITERAL_HTTP_CREDENTIAL",
    }


def test_provider_mutation_index_is_skipped_without_literal_candidate(monkeypatch):
    import factoryline.finite_capture as mutations

    calls = []
    original = mutations.finite_provider_mutation_index

    def counted(*args, **kwargs):
        calls.append(None)
        return original(*args, **kwargs)

    monkeypatch.setattr(mutations, "finite_provider_mutation_index", counted)
    findings = _scan(
        "import requests\n"
        "requests.get('https://host.test')\n"
        "requests.get('https://host.test', auth=('user', dynamic_password))\n"
        "requests.get('https://host.test', auth=('user', ''))\n"
        "requests.get('https://host.test', auth=('user', '${PASSWORD}'))\n"
    )
    assert findings == []
    assert calls == []


@pytest.mark.parametrize(
    "mutation, expected",
    [("", 1), ("requests.get = fake_get\n", 0)],
)
def test_provider_mutation_index_runs_once_for_literal_candidate(
    monkeypatch, mutation, expected
):
    import factoryline.finite_capture as mutations

    calls = []
    original = mutations.finite_provider_mutation_index

    def counted(*args, **kwargs):
        calls.append(None)
        return original(*args, **kwargs)

    monkeypatch.setattr(mutations, "finite_provider_mutation_index", counted)
    findings = _scan(
        "import requests\n"
        + mutation
        + "requests.get('https://host.test', auth=('user', 'literal-password'))\n"
    )
    assert len(findings) == expected
    assert calls == [None]


@pytest.mark.parametrize(
    "mutation",
    [
        "yaml.SafeLoader.yaml_constructors['tag'] = replacement",
        "del yaml.SafeLoader.yaml_constructors['tag']",
        "registry = yaml.SafeLoader.yaml_constructors\nregistry['tag'] = replacement",
    ],
)
def test_provider_mutation_index_tracks_subscript_writes_and_deletes(mutation):
    from types import SimpleNamespace

    from factoryline.finite_capture import finite_provider_mutation_index

    tree = ast.parse("import yaml\n" + mutation + "\n")
    nodes = tuple(ast.walk(tree))
    parents = {
        id(child): node for node in nodes for child in ast.iter_child_nodes(node)
    }
    mutations = finite_provider_mutation_index(
        nodes,
        _security_aliases(nodes),
        SimpleNamespace(_resolved_ast_name=audit._resolved_ast_name),
        parents,
    )
    assert ("yaml.SafeLoader.yaml_constructors", "*") in mutations


@pytest.mark.parametrize(
    "foreign_source",
    [
        "import yaml\nyaml.safe_load(other)\n",
        "import yaml\nyaml.dump(other, Dumper=yaml.SafeDumper)\n",
        "import yaml\nyaml.compose(other, Loader=yaml.SafeLoader)\n",
    ],
)
def test_yaml_safe_loader_survives_typed_sibling_consumers(tmp_path, foreign_source):
    (tmp_path / "parse.py").write_text(
        "import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n", encoding="utf-8"
    )
    (tmp_path / "sibling.py").write_text(foreign_source, encoding="utf-8")

    findings = audit.security_scan(tmp_path, cache_enabled=False)["findings"]

    assert not any(item["code"] == "SECURITY_UNSAFE_YAML" for item in findings)


@pytest.mark.parametrize(
    "foreign_source",
    [
        "import yaml\nyaml.SafeLoader.yaml_constructors['tag'] = replacement\n",
        "import yaml\nyaml.load = wrapper\n",
        "import yaml\nyaml.compose = wrapper\n",
        "import yaml\nyaml.dump = wrapper\n",
        "from yaml import SafeLoader as Exported\nexported_loader = Exported\n",
        "import yaml\ncustom_consumer(yaml.SafeLoader)\n",
        "import yaml\nyaml.compose(other, Loader=yaml.SafeLoader, **options)\n",
    ],
)
def test_yaml_safe_loader_keeps_adversarial_sibling_events_unknown(
    tmp_path, foreign_source
):
    """yaml_loader_provider_uncertain retains unsafe findings when sibling consumers escape or mutate loader state."""
    (tmp_path / "parse.py").write_text(
        "import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n", encoding="utf-8"
    )
    (tmp_path / "sibling.py").write_text(foreign_source, encoding="utf-8")

    findings = audit.security_scan(tmp_path, cache_enabled=False)["findings"]

    assert any(item["code"] == "SECURITY_UNSAFE_YAML" for item in findings)


def test_yaml_typed_consumer_filter_respects_foreign_scope_shadowing(tmp_path):
    """Typed YAML argument consumers reject a foreign-scope loader shadow."""
    (tmp_path / "parse.py").write_text(
        "import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n", encoding="utf-8"
    )
    (tmp_path / "sibling.py").write_text(
        "from yaml import SafeLoader as SL\n"
        "import yaml\n"
        "def run(yaml):\n"
        "    yaml.compose(data, Loader=SL)\n",
        encoding="utf-8",
    )

    findings = audit.security_scan(tmp_path, cache_enabled=False)["findings"]

    assert any(item["code"] == "SECURITY_UNSAFE_YAML" for item in findings)


def test_yaml_load_signature_and_loader_consumer_use_exact_slots():
    """YAML call-shape validation binds one stream and loader slot and rejects duplicates."""
    valid = ast.parse("import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n")
    nodes = list(ast.walk(valid))
    parents = {
        id(child): node for node in nodes for child in ast.iter_child_nodes(node)
    }
    call = next(node for node in nodes if isinstance(node, ast.Call))
    loader = next(
        node
        for node in nodes
        if isinstance(node, ast.Attribute) and node.attr == "SafeLoader"
    )
    aliases = audit._security_aliases(nodes)
    assert sensors.yaml_load_call_signature(call)
    assert (
        sensors.yaml_loader_argument_consumer(loader, aliases, parents) == "yaml.load"
    )

    malformed = ast.parse(
        "import yaml\nyaml.load(data, stream=data, Loader=yaml.Loader)\n"
    )
    malformed_nodes = list(ast.walk(malformed))
    malformed_parents = {
        id(child): node
        for node in malformed_nodes
        for child in ast.iter_child_nodes(node)
    }
    malformed_call = next(
        node for node in malformed_nodes if isinstance(node, ast.Call)
    )
    malformed_loader = next(
        node
        for node in malformed_nodes
        if isinstance(node, ast.Attribute) and node.attr == "Loader"
    )
    assert not sensors.yaml_load_call_signature(malformed_call)
    assert (
        sensors.yaml_loader_argument_consumer(
            malformed_loader,
            audit._security_aliases(malformed_nodes),
            malformed_parents,
        )
        is None
    )


def test_security_precondition_call_shape_requires_one_modeled_argument():
    eval_call = ast.parse("eval(source)").body[0].value
    expanded_eval = ast.parse("eval(*values)").body[0].value
    shell_call = ast.parse("subprocess.run(command, shell=True)").body[0].value
    unsafe_shell = ast.parse("subprocess.run(command, shell=False)").body[0].value

    assert sensors.security_precondition_call_shape(eval_call, "eval")
    assert not sensors.security_precondition_call_shape(expanded_eval, "eval")
    assert sensors.security_precondition_call_shape(shell_call, "subprocess.run")
    assert not sensors.security_precondition_call_shape(unsafe_shell, "subprocess.run")


"""Native semantic sensing preserves existing defects and separates source claims."""


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://identity.example.test/oauth/token",
        "https://api.telegram.org/bot123456789:AAEabcdefghijklmnopqrstuvwxyz0123456789/getMe",
        "https://user:fixed-value@id.example.test/token",
        "https://id.example.test/token?key=fixed-value",
    ],
)
def test_target_role_alone_never_suppresses_credential_warning(tmp_path, endpoint):
    (tmp_path / "config.py").write_text(f"ACCESS_TOKEN_URL = {endpoint!r}\n")
    (tmp_path / "client.py").write_text(
        "import requests\nfrom config import ACCESS_TOKEN_URL\nrequests.get(ACCESS_TOKEN_URL)\n"
    )
    report = audit.security_scan(tmp_path, cache_enabled=False)
    [secret] = [
        f for f in report["findings"] if f["code"] == "SECURITY_HARDCODED_SECRET"
    ]
    assert secret["severity"] == "CRITICAL"
    assert not report.get("primitive_observations")


def test_native_unnamed_auth_literal_and_original_secret_survive_cold_warm(tmp_path):
    (tmp_path / "app.py").write_text(
        "import requests\nPASSWORD='hunter2'\n"
        "def send(url):\n"
        "    return requests.post(url, auth=('someone', 'literal-for-auth'))\n"
    )
    audit._oracle_context_cache_clear()
    cold = audit.security_scan(tmp_path)
    warm = audit.security_scan(tmp_path)
    assert cold["findings"] == warm["findings"]
    assert audit._oracle_context_cache_info()["hits"] >= 1
    by_code = {f["code"]: f for f in cold["findings"]}
    assert by_code["SECURITY_HARDCODED_SECRET"]["severity"] == "CRITICAL"
    sensor = by_code["SECURITY_LITERAL_HTTP_CREDENTIAL"]
    assert sensor["facts"]["consumer_role"] == "http_auth"
    assert sensor["facts"]["credential_validity"] == "not_established"
    assert sensor["facts"]["claim_boundary"] == "static_not_runtime"
    assert "literal-for-auth" not in repr(cold)
    assert "hunter2" not in repr(cold)


def test_native_public_url_target_and_unknown_runtime_auth_add_no_sensor_alert(
    tmp_path,
):
    (tmp_path / "app.py").write_text(
        "import httpx\n"
        "httpx.get('https://id.example.test/token')\n"
        "def send(url, supplied):\n"
        "    return httpx.get(url, auth=supplied)\n"
    )
    assert audit.security_scan(tmp_path, cache_enabled=False)["findings"] == []


@pytest.mark.parametrize("name", ["credential_findings", "_auth_literal_nodes"])
def test_semantic_validator_replacement_invalidates_native_cache(
    tmp_path, monkeypatch, name
):
    before = audit._oracle_context_cache_key(tmp_path, [], {})
    original = getattr(sensors, name)

    def replacement(*args, **kwargs):
        return original(*args, **kwargs)

    monkeypatch.setattr(sensors, name, replacement)
    assert before != audit._oracle_context_cache_key(tmp_path, [], {})


@pytest.mark.parametrize("explicit_scope", [False, True])
def test_django_request_parameter_passes_resolved_scope_to_alias_reader(explicit_scope):
    function = ast.parse("def view(request):\n    return request.GET\n").body[0]
    node = function.body[0].value
    function._security_parameter_names = {"request"}
    node._security_lexical_scope = function
    received = []

    def reader(scope, aliases, flow_statement):
        received.append((scope, aliases, flow_statement))
        return {"request": "django.http.HttpRequest"} if scope is function else {}

    assert (
        sensors.django_request_parameter(
            node, {}, function if explicit_scope else None, function.body[0], reader
        )
        is True
    )
    assert received == [(function, {}, function.body[0])]


def test_precision257_semantic_sensor_request_upload_and_password_comparison():
    import ast
    from factoryline import semantic_credential_sensor as sensor

    assert sensor.validation_modules() == (sensor,)
    scope = ast.parse(
        "from flask import request as req\nfiles = req.files\nfiles.get('upload')"
    )
    statement = scope.body[1]
    expression = ast.parse("req.files['upload']", mode="eval").body

    def collection(node, aliases, _scope, _statement, name):
        return (
            isinstance(node, ast.Attribute)
            and node.attr == name
            and aliases.get(node.value.id) == "flask.request"
        )

    assert (
        sensor.flask_upload_expression(
            expression, {"req": "flask.request"}, scope, statement, collection
        )
        is True
    )
    assert (
        sensor.flask_upload_expression(
            ast.parse("req.args['upload']", mode="eval").body,
            {"req": "flask.request"},
            scope,
            statement,
            collection,
        )
        is False
    )
    request_files = ast.parse("flask.request.files", mode="eval").body
    assert (
        sensor.flask_request_collection(
            request_files,
            {"flask": "flask"},
            scope,
            statement,
            "files",
            lambda *_: {"flask": "flask"},
        )
        is True
    )
    assert (
        sensor.flask_request_collection(
            ast.parse("flask.request.args", mode="eval").body,
            {"flask": "flask"},
            scope,
            statement,
            "files",
            lambda *_: {"flask": "flask"},
        )
        is False
    )
    comparison = ast.parse("password == 'hardcoded-secret'", mode="eval").body

    def password_source(node, _fields, *_):
        return isinstance(node, ast.Name) and node.id == "password"

    def literal_valid(node):
        return isinstance(node, ast.Constant) and node.value == "hardcoded-secret"

    finding = sensor.password_comparison_finding(
        "app.py",
        comparison,
        {"password"},
        {},
        scope,
        statement,
        password_source,
        literal_valid,
    )
    assert finding is not None and finding["severity"] == "CRITICAL"
    safe = ast.parse("password != 'hardcoded-secret'", mode="eval").body
    assert (
        sensor.password_comparison_finding(
            "app.py",
            safe,
            {"password"},
            {},
            scope,
            statement,
            password_source,
            literal_valid,
        )
        is None
    )
    assert (
        sensor.flask_request_collection(
            ast.parse("flask.request.files", mode="eval").body,
            {},
            scope,
            statement,
            "files",
            lambda *_: {},
        )
        is False
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "def login(request):", "def login(request, decode_secret=None):"
            ),
            id="decryptor-parameter-shadow",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                '@require_http_methods(["POST"])',
                'decode_secret = opaque_provider\n@require_http_methods(["POST"])',
            ),
            id="decryptor-module-rebind",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "def login(request):", "def login(request, check_password=None):"
            ),
            id="verifier-parameter-shadow",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "def decode_secret(ciphertext):",
                "def decode_secret(ciphertext, KeyFactory=None):",
            ),
            id="key-factory-parameter-shadow",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "def decode_secret(ciphertext):",
                "def decode_secret(ciphertext, credential_material=None):",
            ),
            id="material-parameter-shadow",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "check_password(password, stored_hash)", "check_password(password)"
            ),
            id="missing-encoded-verifier-argument",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "check_password(password, stored_hash)",
                "check_password(password, stored_hash, *extra)",
            ),
            id="expanded-verifier-arguments",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "def decode_secret(ciphertext):\n",
                "def decode_secret(ciphertext):\n    raise RuntimeError\n",
            ),
            id="unreachable-decryptor",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "def login(request):\n", "def login(request):\n    raise RuntimeError\n"
            ),
            id="unreachable-endpoint-transfer",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "def login(request):\n",
                "def login(request):\n    from opaque import decode_secret\n",
            ),
            id="function-import-shadows-decryptor",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "def login(request):\n",
                "def login(request):\n    try:\n        opaque()\n    except Exception as decode_secret:\n        pass\n",
            ),
            id="except-alias-shadows-decryptor",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "def decode_secret(ciphertext):\n",
                "def decode_secret(ciphertext):\n    from opaque import KeyFactory\n",
            ),
            id="function-import-shadows-provider",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "    body_text = request.body.decode()\n    payload = json.loads(body_text)",
                "    payload = json.loads(body_text)\n    body_text = request.body.decode()",
            ),
            id="body-text-assignment-after-use",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                '    payload = json.loads(body_text)\n    encrypted = payload.get("password")\n    password = decode_secret(encrypted)',
                '    payload = json.loads(body_text)\n    password = decode_secret(encrypted)\n    encrypted = payload.get("password")',
            ),
            id="encrypted-assignment-after-use",
        ),
        pytest.param(
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "MIICXAIBAAKBgQDPkDtDFKUZbN6vpevpgZIGc5DzH1UB9oK48MxNATjKPxqv+wsW",
                "fixture-only",
            ),
            id="invalid-pem-material-never-imports",
        ),
    ],
)
def test_private_key_authority_reviewer_adversarial_controls(source):
    report = _private_key_auth_tiers(source)
    row = next(
        r
        for r in report["ledger"]
        if r["raw_finding"]["code"] == "SECURITY_HARDCODED_SECRET"
    )
    assert row["raw_finding"]["severity"] == "CRITICAL"
    assert row["tier"] == "NEEDS_CONTEXT"


def test_private_key_authority_unrelated_zero_argument_call_does_not_crash():
    source = _PRIVATE_KEY_AUTH_SOURCE.replace(
        "def decode_secret(ciphertext):\n",
        "def decode_secret(ciphertext):\n    unused = opaque()\n",
    )
    report = _private_key_auth_tiers(source)
    assert any(
        r["raw_finding"]["code"] == "SECURITY_HARDCODED_SECRET"
        for r in report["ledger"]
    )


@pytest.mark.parametrize(
    "source, supported",
    [
        (
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                '    if check_password(password, stored_hash):\n        return "ok"',
                '    try:\n        if check_password(password, stored_hash):\n            return "ok"\n    except ValueError:\n        return "bad"',
            ),
            True,
        ),
        (
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                "    password = decode_secret(encrypted)\n",
                "    try:\n        password = decode_secret(encrypted)\n    except ValueError:\n        pass\n",
            ),
            False,
        ),
        (
            _PRIVATE_KEY_AUTH_SOURCE.replace(
                '    password = decode_secret(encrypted)\n    if check_password(password, stored_hash):\n        return "ok"',
                '    try:\n        password = decode_secret(encrypted)\n    except ValueError:\n        if check_password(password, stored_hash):\n            return "ok"',
            ),
            False,
        ),
    ],
    ids=["outer-to-try-body", "try-body-to-outside", "try-body-to-handler"],
)
def test_private_key_transfer_to_nested_try_body_requires_dominance(source, supported):
    report = _private_key_auth_tiers(source)
    row = next(
        r
        for r in report["ledger"]
        if r["raw_finding"]["code"] == "SECURITY_HARDCODED_SECRET"
    )
    assert (row["tier"] == "SUPPORTED_DEFECT") is supported


def test_private_key_authority_rejects_mismatched_pem_labels():
    source = _PRIVATE_KEY_AUTH_SOURCE.replace("END RSA PRIVATE KEY", "END PRIVATE KEY")
    report = _private_key_auth_tiers(source)
    assert all(r["tier"] != "SUPPORTED_DEFECT" for r in report["ledger"])


@pytest.mark.parametrize(
    "before, after",
    [
        (
            '    if password == app.config["ADMIN_PASSWORD"]:',
            '    password = "fixed-unrelated-value"\n    if password == app.config["ADMIN_PASSWORD"]:',
        ),
        (
            '    password = request.form.get("password")',
            '    return "public-no-auth"\n    password = request.form.get("password")',
        ),
        (
            '        session["logged_in"] = True',
            '        session["logged_in"] = True\n        session["logged_in"] = False',
        ),
        (
            '@app.route("/create")\n@login_required',
            '@login_required\n@app.route("/create")',
        ),
    ],
)
def test_flask_authority326_public_scanner_rejects_broken_custody(
    tmp_path, before, after
):
    source = _FLASK_AUTHORITY_SOURCE314.replace(before, after)
    assert source != _FLASK_AUTHORITY_SOURCE314
    (tmp_path / "app.py").write_text(source)
    with audit._security_only_scan_context(True):
        report = audit.security_scan(
            tmp_path, cache_enabled=False, defect_policy="source-role-v1"
        )
    assert report["audit_coverage"]["complete"] is True
    rows = report["finding_tier_report"]["ledger"]
    credentials = [
        row
        for row in rows
        if row["raw_finding"].get("code") == "SECURITY_HARDCODED_SECRET"
        and row["raw_finding"].get("facts", {}).get("name")
        in {"ADMIN_PASSWORD", "SECRET_KEY"}
    ]
    assert {row["raw_finding"]["facts"]["name"] for row in credentials} == {
        "ADMIN_PASSWORD",
        "SECRET_KEY",
    }
    assert {row["tier"] for row in credentials} == {"NEEDS_CONTEXT"}
    assert all("credential_authority_observation" not in row for row in credentials)


@pytest.mark.parametrize(
    "before, after",
    [
        ("def login_required(fn):", "def login_required(fn):\n    return fn"),
        (
            '        session["logged_in"] = True',
            '        session["logged_in"] = True\n        saved = session\n        saved.clear()',
        ),
        (
            '    password = request.form.get("password")\n    if password == app.config["ADMIN_PASSWORD"]:\n        session["logged_in"] = True\n        return redirect("/")',
            '    password = request.form.get("password")\n    if False:\n        pass\n    else:\n        password = "fixed-unrelated-value"\n        if password == app.config["ADMIN_PASSWORD"]:\n            session["logged_in"] = True\n            return redirect("/")',
        ),
        (
            '@app.route("/create")\n@login_required',
            'def discard_guard(fn):\n    return lambda: "created"\n\n@app.route("/create")\n@discard_guard\n@login_required',
        ),
    ],
)
def test_flask_authority326_public_scanner_rejects_adjacent_broken_custody(
    tmp_path, before, after
):
    source = _FLASK_AUTHORITY_SOURCE314.replace(before, after)
    assert source != _FLASK_AUTHORITY_SOURCE314
    (tmp_path / "app.py").write_text(source)
    with audit._security_only_scan_context(True):
        report = audit.security_scan(
            tmp_path, cache_enabled=False, defect_policy="source-role-v1"
        )
    assert report["audit_coverage"]["complete"] is True
    rows = report["finding_tier_report"]["ledger"]
    credentials = [
        row
        for row in rows
        if row["raw_finding"].get("facts", {}).get("name")
        in {"ADMIN_PASSWORD", "SECRET_KEY"}
    ]
    assert {row["raw_finding"]["facts"]["name"] for row in credentials} == {
        "ADMIN_PASSWORD",
        "SECRET_KEY",
    }
    assert {row["tier"] for row in credentials} == {"NEEDS_CONTEXT"}
    assert all("credential_authority_observation" not in row for row in credentials)


@pytest.mark.parametrize(
    "binding",
    [
        "for value in payload:\n        SINK",
        "with payload as value:\n        SINK",
        "match payload:\n        case value:\n            SINK",
    ],
)
@pytest.mark.parametrize("origin", ["parameter", "request", "safe-rebind"])
@pytest.mark.parametrize(
    "sink, code",
    [
        ("open(value)", "SECURITY_PATH_TRAVERSAL"),
        ("requests.get(value)", "SECURITY_SSRF"),
    ],
)
def test_control_binding_keeps_parameter_and_request_origins_distinct(
    binding, origin, sink, code
):
    setup = ""
    if origin == "request":
        setup = "    payload = request.args.get('path')\n"
    elif origin == "safe-rebind":
        setup = "    value = request.args.get('path')\n    payload = ('fixed',)\n"
    source = (
        "from flask import request\nimport requests\n"
        "def consume(payload):\n"
        + setup
        + "    "
        + binding.replace("SINK", sink)
        + "\n"
    )
    findings = _premise_scan(source)
    selected = [row for row in findings if row["code"] == code]
    assert bool(selected) is (origin == "request")


@pytest.mark.parametrize(
    "binding",
    [
        "for value in payload:\n        cursor.execute(f'SELECT * FROM records WHERE id={value}')",
        "with payload as value:\n        cursor.execute(f'SELECT * FROM records WHERE id={value}')",
        "match payload:\n        case value:\n            cursor.execute(f'SELECT * FROM records WHERE id={value}')",
    ],
)
def test_control_binding_keeps_generic_sql_parameter_candidates(binding):
    findings = _premise_scan(
        "import sqlite3\ndef consume(payload):\n"
        "    cursor = sqlite3.connect(':memory:').cursor()\n    " + binding + "\n"
    )
    assert any(row["code"] == "SECURITY_SQL_INJECTION" for row in findings)


def test_encoded_request_text_reaches_pickle_bytes_sink_with_transform_evidence():
    finding = next(
        row
        for row in _premise_scan(
            "import base64, pickle\nfrom flask import request\n"
            "def view():\n"
            "    encoded = request.args.get('data', '')\n"
            "    decoded = base64.b64decode(encoded)\n"
            "    pickle.loads(decoded)\n"
        )
        if row["code"] == "SECURITY_UNSAFE_DESERIALIZATION"
    )
    premise = finding["facts"]["security_precondition"]
    assert premise["source_role"] == "untrusted_request"
    assert premise["input_value_flow"]["value_kind"] == "bytes"
    assert premise["input_value_flow"]["trace_sha256"]


def test_shell_command_flow_accepts_read_only_subprocess_stream_constants():
    source = (
        "import subprocess\nfrom flask import request\n"
        "def view():\n"
        "    command = request.args.get('cmd', '')\n"
        "    rendered = f'echo {command}'\n"
        "    subprocess.check_output(rendered, shell=True, "
        "stderr=subprocess.STDOUT, timeout=10)\n"
    )
    finding = next(
        row for row in _premise_scan(source) if row["code"] == "SECURITY_SHELL_COMMAND"
    )
    assert (
        finding["facts"]["security_precondition"]["source_role"] == "untrusted_request"
    )
    mutated = source.replace(
        "    rendered = f'echo {command}'\n",
        "    rendered = f'echo {command}'\n    subprocess.STDOUT = replacement\n",
    )
    mutated_rows = [
        row for row in _premise_scan(mutated) if row["code"] == "SECURITY_SHELL_COMMAND"
    ]
    assert not any(row["facts"].get("security_precondition") for row in mutated_rows)


@pytest.mark.parametrize(
    "setup,sink,code",
    [
        (
            "import base64, pickle\n",
            "decoded = base64.b64decode(value)\n    pickle.loads(decoded)",
            "SECURITY_UNSAFE_DESERIALIZATION",
        ),
        (
            "import subprocess\n",
            "subprocess.check_output(value, shell=True, stderr=subprocess.STDOUT)",
            "SECURITY_SHELL_COMMAND",
        ),
    ],
)
def test_local_sink_provider_projection_preserves_typed_request_values(
    setup, sink, code
):
    source = (
        setup + "import yaml\nfrom flask import request\n"
        # An unrelated provider prevents the module-wide shortcut. The local
        # proof must retain typed request values without discarding mutations.
        "yaml.SafeLoader = replacement\n"
        "def unrelated():\n"
        "    avatar = request.files['avatar']\n"
        "    payload = request.data\n"
        "def view():\n"
        "    value = request.form.get('value', '')\n"
        f"    {sink}\n"
    )
    selected = [row for row in _premise_scan(source) if row["code"] == code]
    assert selected
    assert all(
        row["facts"]["security_precondition"]["source_role"] == "untrusted_request"
        for row in selected
    )
    for mutation in (
        "request = replacement",
        "request.form = replacement",
        "mutate(request)",
        "mutate(request.form)",
    ):
        changed = source.replace("    value =", "    " + mutation + "\n    value =")
        assert not any(
            row["facts"].get("security_precondition")
            for row in _premise_scan(changed)
            if row["code"] == code
        ), mutation


def test_local_request_provider_projection_epoch_invalidates_same_ast(monkeypatch):
    from factoryline import review_integrity as flow

    tree = ast.parse(
        "from flask import request\ndef unrelated():\n"
        "    avatar = request.files['avatar']\n"
        "    payload = request.data\n"
    )
    flow.bind_security_call_scopes(tree)
    aliases = audit._security_aliases(list(ast.walk(tree)))
    assert not flow._security_local_request_provider_identity_uncertain(tree, aliases)
    monkeypatch.setattr(
        sensors, "_native_input_provider_inventory", lambda tree, aliases, nodes: nodes
    )
    assert flow._security_local_request_provider_identity_uncertain(tree, aliases)


def test_sql_flow_evidence_reuses_native_query_to_execute_predicate():
    source = (
        "import sqlite3\nfrom flask import request\n"
        "def view():\n"
        "    cursor = sqlite3.connect(':memory:').cursor()\n"
        "    key = request.args.get('key', '')\n"
        "    cursor.execute('SELECT * FROM records WHERE id=' + key)\n"
    )
    finding = next(
        row for row in _premise_scan(source) if row["code"] == "SECURITY_SQL_INJECTION"
    )
    assert (
        finding["facts"]["security_precondition"]["source_role"] == "untrusted_request"
    )
    sanitized = source.replace(
        "cursor.execute('SELECT * FROM records WHERE id=' + key)",
        "cursor.execute('SELECT * FROM records WHERE id=?', (key,))",
    )
    assert not any(
        row["code"] == "SECURITY_SQL_INJECTION" for row in _premise_scan(sanitized)
    )


def test_database_backed_crontab_staging_requires_admin_field_write_and_activation(
    tmp_path,
):
    from pathlib import Path
    from factoryline.credential_role_constructor_provider import SourceSnapshotIndex

    model_source = (
        "from django.db.models import *\nfrom django.conf import settings\n"
        "from os import system\nimport codecs\n"
        "class BookSet(Model):\n"
        "    name = CharField(max_length=50)\n"
        "    def save(self):\n"
        "        content = '\\n'.join(['%s %s * * * run \\'%s\\'' % "
        "(item.time.minute, item.time.hour, item.name) "
        "for item in BookSet.objects.all()])\n"
        "        codecs.open(settings.PROJECT_ROOT + 'crontab', 'w', 'utf-8').write(content + '\\n')\n"
        "        system('crontab %scrontab' % settings.PROJECT_ROOT)\n"
    )
    admin_source = (
        "from django.contrib import admin\nfrom models import BookSet\n"
        "admin.site.register(BookSet)\n"
    )

    def staged_finding(
        admin_text=admin_source, write_path="crontab", source_text=model_source
    ):
        model_text = source_text.replace("+ 'crontab'", f"+ '{write_path}'")
        files = {"models.py": model_text, "admin.py": admin_text}
        snapshots, source_bytes, inventory = {}, {}, {}
        for relative, text in files.items():
            path = Path(tmp_path, relative)
            raw = text.encode("utf-8")
            tree = ast.parse(raw, filename=str(path))
            digest = hashlib.sha256(raw).hexdigest()
            tree._oracle_source_sha256 = digest
            snapshots[path] = tree
            source_bytes[path] = raw
            inventory[path] = digest
        index = SourceSnapshotIndex(Path(tmp_path), snapshots, source_bytes, inventory)
        model_path = Path(tmp_path, "models.py")
        snapshots[model_path]._security_source_model = index
        with audit._security_only_scan_context(True):
            rows = audit._security_scan_tree(
                Path(tmp_path), model_path, snapshots[model_path]
            )
        return next(row for row in rows if row["code"] == "SECURITY_OS_COMMAND")

    finding = staged_finding()
    staged = finding["facts"]["security_precondition"]["staged_write_activation"]
    assert staged["schema"] == "factory.security.staged-command-activation.v1"
    assert staged["source_sha256"] == hashlib.sha256(model_source.encode()).hexdigest()
    assert staged["admin_path"] == "admin.py"
    from factoryline.credential_role_paths import valid_security_precondition

    assert valid_security_precondition(
        finding["facts"]["security_precondition"], finding
    )
    renamed_field_source = model_source.replace(
        "name = CharField", "command_text = CharField"
    ).replace("item.name", "item.command_text")
    renamed = staged_finding(source_text=renamed_field_source)
    assert (
        renamed["facts"]["security_precondition"]["staged_write_activation"][
            "field_name"
        ]
        == "command_text"
    )
    renamed_root_only = staged_finding(
        source_text=model_source.replace("PROJECT_ROOT", "WORK_DIR")
    )
    assert (
        "staged_write_activation" in renamed_root_only["facts"]["security_precondition"]
    )
    renamed_root_source = model_source.replace("PROJECT_ROOT", "WORK_DIR").replace(
        "        system(", "        settings.WORK_DIR = '/other/'\n        system("
    )
    renamed_root = staged_finding(source_text=renamed_root_source)
    assert "staged_write_activation" not in renamed_root["facts"].get(
        "security_precondition", {}
    )
    fstring_lines = model_source.splitlines()
    content_line = next(
        index for index, line in enumerate(fstring_lines) if "content = " in line
    )
    fstring_lines[content_line] = (
        "        content = '\\n'.join([f\"{item.time.minute} {item.time.hour} * * * "
        "run '{item.name}'\" for item in BookSet.objects.all()])"
    )
    fstring_finding = staged_finding(source_text="\n".join(fstring_lines) + "\n")
    assert (
        "staged_write_activation" in fstring_finding["facts"]["security_precondition"]
    )
    no_admin = staged_finding(admin_text="from django.contrib import admin\n")
    assert "staged_write_activation" not in no_admin["facts"].get(
        "security_precondition", {}
    )
    wrong_path = staged_finding(write_path="other")
    assert "security_precondition" not in wrong_path["facts"]
    negative_sources = (
        model_source.replace(
            "        codecs.open(",
            "        content = '0 0 * * * safe-fixed-command'\n        codecs.open(",
        ),
        model_source.replace(
            "import codecs\n", "import codecs\ncodecs.open = replacement\n"
        ),
        model_source.replace(
            "        system(",
            "        settings.PROJECT_ROOT = '/different/'\n        system(",
        ),
        model_source.replace(
            "class BookSet(Model):", "CharField = replacement\nclass BookSet(Model):"
        ),
        model_source.replace(
            "        system(", "        mutate(settings)\n        system("
        ),
        model_source.replace(
            ".write(content + '\\n')",
            ".write('safe-fixed-line' if content else 'safe-fixed-line')",
        ),
        model_source.replace(".write(content + '\\n')", ".write(sanitize(content))"),
        model_source.replace(
            "        system(",
            "        codecs.open(settings.PROJECT_ROOT + 'crontab', 'w').write('fixed')\n        system(",
        ),
        model_source.replace(
            "        codecs.open(", "        del content\n        codecs.open("
        ),
        model_source.replace(
            "class BookSet(Model):", "@replace_model\nclass BookSet(Model):"
        ),
        model_source.replace("class BookSet(Model):", "class BookSet(Model, Other):"),
    )
    for control_index, unsafe_source in enumerate(negative_sources):
        finding = staged_finding(source_text=unsafe_source)
        assert "staged_write_activation" not in finding["facts"].get(
            "security_precondition", {}
        ), f"staged proof survived negative control {control_index}"
    unsafe_admin = admin_source.replace(
        "admin.site.register(BookSet)",
        "admin.site.register = replacement\nadmin.site.register(BookSet)",
    )
    finding = staged_finding(admin_text=unsafe_admin)
    assert "staged_write_activation" not in finding["facts"].get(
        "security_precondition", {}
    )
    unrelated_admin = admin_source.replace(
        "from models import BookSet", "from unrelated.models import BookSet"
    )
    finding = staged_finding(admin_text=unrelated_admin)
    assert "staged_write_activation" not in finding["facts"].get(
        "security_precondition", {}
    )


@pytest.mark.parametrize(
    "source, expected",
    [
        ("request.args.get('path')", True),
        ("payload", False),
    ],
)
def test_multi_item_with_inspects_each_context_after_prior_binding(source, expected):
    # Static abstract-flow ordering only; captured target code is never executed.
    findings = _premise_scan(
        "from flask import request\nimport requests\ndef consume(payload):\n"
        f"    with {source} as first, requests.get(first) as second:\n"
        "        pass\n"
    )
    assert any(row["code"] == "SECURITY_SSRF" for row in findings) is expected


@pytest.mark.parametrize(
    "guard, body_possible",
    [
        ("False", False),
        ("True", True),
        ("not True", False),
        ("1 == 2", False),
        ("'x' in ['y']", False),
        ("True and False", False),
        ("False or True", True),
        ("unknown", None),
        ("check()", None),
        ("config.enabled", None),
        ("values[0]", None),
        ("0 is 1", None),
        ("unknown or True", None),
        ("unknown and False", None),
        ("{'x': 1} == {'x': 1}", True),
    ],
)
@pytest.mark.parametrize("source_in_body", [False, True])
@pytest.mark.parametrize(
    "sink, code",
    [
        ("requests.get(value)", "SECURITY_SSRF"),
        ("open(value)", "SECURITY_PATH_TRAVERSAL"),
        ("eval(value)", "SECURITY_DYNAMIC_EXECUTION"),
        ("cursor.execute('SELECT ' + value)", "SECURITY_SQL_INJECTION"),
    ],
)
def test_literal_branch_reaching_definitions_keep_only_possible_source_writes(
    guard, body_possible, source_in_body, sink, code
):
    dangerous = "value = request.args['url']"
    source = (
        "from flask import request\nimport requests, sqlite3\n"
        "def consume(unknown, config, values):\n"
        "    cursor = sqlite3.connect(':memory:').cursor()\n"
        "    value = 'fixed'\n"
        f"    if {guard}:\n        {dangerous if source_in_body else 'pass'}\n"
        f"    else:\n        {'pass' if source_in_body else dangerous}\n"
        f"    {sink}\n"
    )
    selected = [
        row
        for row in _premise_scan(source)
        if row["code"] == code
        and (
            code != "SECURITY_DYNAMIC_EXECUTION"
            or row.get("facts", {}).get("security_precondition", {}).get("status")
            == "SUPPORTED"
        )
    ]
    expected = body_possible is None or body_possible == source_in_body
    assert bool(selected) is expected


@pytest.mark.parametrize(
    "body, expected",
    [
        ("db.execute('SELECT ' + value)", False),
        ("value = incoming\n    db.execute('SELECT ' + value)", True),
        ("if flag: value = incoming\n    db.execute('SELECT ' + value)", True),
        ("db.execute('SELECT ' + value + incoming)", True),
        ("sqlite3.connect(value := incoming).execute('SELECT ' + value)", True),
        (
            "def change():\n        nonlocal value\n        value = incoming\n"
            "    change()\n    db.execute('SELECT ' + value)",
            True,
        ),
        (
            "for item in (1, 2):\n        value = incoming\n"
            "        if item == 2: value = '42'\n        db.execute('SELECT ' + value)",
            True,
        ),
    ],
)
def test_sql_alias_requires_a_closed_local_literal_at_the_call(body, expected):
    findings = _premise_scan(
        "import sqlite3\ndef query(flag, incoming):\n"
        "    db = sqlite3.connect(':memory:')\n    value = '42'\n    " + body + "\n"
    )
    assert any(row["code"] == "SECURITY_SQL_INJECTION" for row in findings) is expected


@pytest.mark.parametrize("name", ["db", "session"])
def test_generic_sql_receiver_preserves_unresolved_coverage(tmp_path, capsys, name):
    import json
    from factoryline.cli import main

    (tmp_path / "query.py").write_text(
        f"def read({name}, value):\n    handle = {name}\n"
        "    return handle.execute(f'SELECT name FROM records WHERE id={value}')\n"
    )
    assert main(["scan", str(tmp_path), "--static-only", "--json"]) == 4
    report = json.loads(capsys.readouterr().out)
    [row] = report["static_security"]["findings"]
    assert row["code"] == "SECURITY_SQL_RECEIVER_UNRESOLVED"
    assert row["severity"] == "MEDIUM" and row["line"] == 3
    assert row["facts"]["provenance"] == "heuristic"
    assert "sql_injection" in report["gate"]["semantic_coverage"]["partial_lanes"]


def test_sql_caller_proof_takes_precedence_over_generic_parameter():
    rows = _premise_scan(
        "import sqlite3\n"
        "def read(db, value):\n"
        "    return db.execute(f'SELECT name FROM records WHERE id={value}')\n"
        "def caller(value):\n"
        "    read(sqlite3.connect(':memory:'), value)\n"
    )
    [row] = [finding for finding in rows if finding["code"].startswith("SECURITY_SQL")]
    assert row["code"] == "SECURITY_SQL_INJECTION" and row["severity"] == "HIGH"
    assert row["facts"]["call"] == "sqlite3.execute"


@pytest.mark.parametrize("guard", ["False", "True", "unknown", "check()"])
def test_literal_branch_overwrite_keeps_possible_taint_until_proven_killed(guard):
    source = (
        "from flask import request\nimport requests\ndef consume(unknown):\n"
        "    value = request.args['url']\n"
        f"    if {guard}:\n        value = 'fixed'\n"
        "    else:\n        value = 'also-fixed'\n"
        "    requests.get(value)\n"
    )
    assert not any(row["code"] == "SECURITY_SSRF" for row in _premise_scan(source))


@pytest.mark.parametrize(
    "guard", ["[*items]", "{**items}", "1 < 'x'", "[0] * 100", "(flag := False)"]
)
def test_literal_guard_unknown_syntax_never_removes_a_branch(guard):
    from factoryline.finite_capture import security_literal_branch_blocks

    branch = ast.parse(f"if {guard}:\n    dangerous()\nelse:\n    other()\n").body[0]
    assert security_literal_branch_blocks(branch) == (branch.body, branch.orelse)


def test_flask_file_storage_effect_requires_normalized_escape_and_raw_filename():
    findings = _premise_scan(
        "from flask import request\nfrom werkzeug.utils import safe_join\nimport os\n"
        "def upload():\n"
        "    item = request.files['file']\n"
        "    ignored = safe_join('/srv/uploads', 'fixed.csv')\n"
        "    destination = os.path.join('/srv/uploads', item.filename)\n"
        "    item.save(destination)\n"
    )
    path = next(
        row
        for row in findings
        if row["code"] == "SECURITY_PATH_TRAVERSAL"
        and row["facts"].get("call") == "flask.FileStorage.save"
    )
    witness = path["facts"]["security_precondition"]["effect_witness"]
    assert witness["schema"] == sensors.SECURITY_EFFECT_WITNESS_SCHEMA
    assert witness["source_role"] == "untrusted_request_filename"
    assert witness["consumer_role"] == "flask_file_storage_save"
    assert witness["effect_kind"] == "path_escape"
    assert witness["effect_facts"] == {
        "provider_id": "werkzeug.FileStorage.save",
        "path_composition": "os.path.join",
        "destination_relation": "escape_capable",
        "normalized_counterexample_relation": "outside_intended_base",
        "normalization_profile": "python_os_path",
        "intended_base_span": witness["effect_facts"]["intended_base_span"],
    }
    assert len(witness["effect_facts"]["intended_base_span"]) == 4


def test_flask_file_storage_raw_separator_concat_has_escape_witness():
    findings = _premise_scan(
        "from flask import request\ndef upload():\n"
        "    item = request.files['file']\n"
        "    destination = '/srv/uploads/' + item.filename\n"
        "    item.save(destination)\n"
    )
    path = next(
        row
        for row in findings
        if row["code"] == "SECURITY_PATH_TRAVERSAL"
        and row["facts"].get("call") == "flask.FileStorage.save"
    )
    witness = path["facts"]["security_precondition"]["effect_witness"]
    assert witness["effect_facts"]["path_composition"] == "raw_string_concat"


@pytest.mark.parametrize(
    "guard",
    [
        "if name:\n    pass\n",
        "if name:\n    print('observed')\n",
        "if os.path.splitext(name)[1] not in {'.csv', '.png'}:\n    abort(400)\n",
    ],
)
def test_flask_file_storage_unrelated_or_suffix_guards_keep_real_escape_witness(guard):
    source = (
        "from flask import request, abort\nimport os\n"
        "def upload():\n"
        "    item = request.files['file']\n"
        "    name = item.filename\n"
        + "    "
        + guard.replace("\n", "\n    ").rstrip()
        + "\n"
        + "    destination = os.path.join('/srv/uploads', name)\n"
        + "    item.save(destination)\n"
    )
    findings = _premise_scan(source)
    path = next(
        row
        for row in findings
        if row["code"] == "SECURITY_PATH_TRAVERSAL"
        and row["facts"].get("call") == "flask.FileStorage.save"
    )
    assert "effect_witness" in path["facts"]["security_precondition"]


def test_flask_file_storage_raw_concat_span_covers_full_intended_prefix():
    source = (
        "from flask import request\ndef upload(base):\n"
        "    item = request.files['file']\n"
        "    destination = base + '/uploads/ocr/' + item.filename\n"
        "    item.save(destination)\n"
    )
    findings = _premise_scan(source)
    path = next(
        row
        for row in findings
        if row["code"] == "SECURITY_PATH_TRAVERSAL"
        and row["facts"].get("call") == "flask.FileStorage.save"
    )
    span = path["facts"]["security_precondition"]["effect_witness"]["effect_facts"][
        "intended_base_span"
    ]
    line = source.splitlines()[span[0] - 1]
    assert line[span[1] : span[3]] == "base + '/uploads/ocr/'"


def test_flask_file_storage_nested_sink_uses_actual_save_program_point():
    findings = _premise_scan(
        "from flask import request\nimport os\ndef upload():\n"
        "    if request.method == 'POST':\n"
        "        item = request.files['file']\n"
        "        filename = item.filename\n"
        "        destination = os.path.join('/srv/uploads', filename)\n"
        "        item.save(destination)\n"
    )
    path = next(
        row
        for row in findings
        if row["code"] == "SECURITY_PATH_TRAVERSAL"
        and row["facts"].get("call") == "flask.FileStorage.save"
    )
    assert "effect_witness" in path["facts"]["security_precondition"]


@pytest.mark.parametrize(
    "case_0",
    [
        pytest.param(
            "from flask import request\nimport os, random\n"
            "def upload():\n"
            "    item = request.files['file']\n"
            "    destination = os.path.join('/srv/uploads', str(random.randrange(1000)) + item.filename)\n"
            "    item.save(destination)\n",
            id="test_flask_file_storage_random_prefix_keeps_raw_without_escape_witness",
        ),
        pytest.param(
            "from flask import request, abort\nimport os\ndef upload():\n"
            "    item = request.files['file']\n"
            "    name = item.filename\n"
            "    if '/' in name or '\\\\' in name or '..' in name or ':' in name:\n"
            "        abort(400)\n"
            "    destination = os.path.join('/srv/uploads', name)\n"
            "    item.save(destination)\n",
            id="test_flask_file_storage_full_path_component_guard_has_no_effect_witness",
        ),
        pytest.param(
            "from flask import request\nimport os\ndef upload(flag):\n"
            "    item = request.files['file']\n"
            "    if flag:\n"
            "        destination = os.path.join('/srv/uploads', item.filename)\n"
            "    if not flag:\n"
            "        item.save(destination)\n",
            id="test_flask_file_storage_incompatible_conditional_destination_has_no_witness",
        ),
    ],
)
def test_flask_file_storage(case_0):
    findings = _premise_scan(case_0)
    path = next(
        row
        for row in findings
        if row["code"] == "SECURITY_PATH_TRAVERSAL"
        and row["facts"].get("call") == "flask.FileStorage.save"
    )
    assert "effect_witness" not in path["facts"].get("security_precondition", {})


@pytest.mark.parametrize(
    "body, has_raw_finding",
    [
        (
            "filename = secure_filename(item.filename)\n"
            "    destination = os.path.join('/srv/uploads', filename)\n",
            False,
        ),
        (
            "destination = os.path.join('/srv/uploads', item.filename)\n"
            "    if os.path.commonpath(['/srv/uploads', destination]) == '/srv/uploads':\n"
            "        item.save(destination)\n",
            True,
        ),
        (
            "name = item.filename\n"
            "    if name not in {'ok.csv', 'image.png'}:\n"
            "        abort(400)\n"
            "    destination = os.path.join('/srv/uploads', name)\n"
            "    item.save(destination)\n",
            True,
        ),
        (
            "name = item.filename\n"
            "    if re.fullmatch(r'[a-z0-9_-]+\\.csv', name) is None:\n"
            "        abort(400)\n"
            "    destination = os.path.join('/srv/uploads', name)\n"
            "    item.save(destination)\n",
            True,
        ),
    ],
)
def test_flask_file_storage_safe_filename_or_containment_has_no_effect_witness(
    body, has_raw_finding
):
    findings = _premise_scan(
        "from flask import request\nfrom werkzeug.utils import secure_filename\n"
        "import os\ndef upload():\n"
        "    item = request.files['file']\n    "
        + body
        + ("    item.save(destination)\n" if "commonpath" not in body else "")
    )
    path_rows = [
        row
        for row in findings
        if row["code"] == "SECURITY_PATH_TRAVERSAL"
        and row["facts"].get("call") == "flask.FileStorage.save"
    ]
    assert bool(path_rows) is has_raw_finding
    if has_raw_finding:
        assert "effect_witness" not in path_rows[0]["facts"].get(
            "security_precondition", {}
        )


@pytest.mark.parametrize(
    "mutation",
    [
        "item.filename = 'safe.csv'",
        "other = item\nother.filename = 'safe.csv'",
        "other = item\nsetattr(other, 'filename', 'safe.csv')",
        "item.filename = secure_filename(item.filename)",
        "setattr(item, 'filename', 'safe.csv')",
        "item.__dict__['filename'] = 'safe.csv'",
    ],
)
def test_flask_file_storage_filename_mutation_does_not_keep_raw_effect_witness(
    mutation,
):
    source = (
        "from flask import request\nfrom werkzeug.utils import secure_filename\n"
        "import os\ndef upload():\n"
        "    item = request.files['file']\n    "
        + mutation.replace("\n", "\n    ")
        + "\n    destination = os.path.join('/srv/uploads', item.filename)\n"
        "    item.save(destination)\n"
    )
    path = next(
        row
        for row in _premise_scan(source)
        if row["code"] == "SECURITY_PATH_TRAVERSAL"
        and row["facts"].get("call") == "flask.FileStorage.save"
    )
    assert "effect_witness" not in path["facts"].get("security_precondition", {})


@pytest.mark.parametrize("before_read", [True, False])
def test_flask_file_storage_same_line_field_write_respects_filename_read(before_read):
    statements = (
        "item.filename = 'safe.csv'; destination = os.path.join('/srv/uploads', item.filename); item.save(destination)"
        if before_read
        else "destination = os.path.join('/srv/uploads', item.filename); item.filename = 'safe.csv'; item.save(destination)"
    )
    path = next(
        row
        for row in _premise_scan(
            "from flask import request\nimport os\ndef upload():\n"
            "    item = request.files['file']\n"
            "    " + statements + "\n"
        )
        if row["code"] == "SECURITY_PATH_TRAVERSAL"
        and row["facts"].get("call") == "flask.FileStorage.save"
    )
    assert (
        "effect_witness" in path["facts"].get("security_precondition", {})
    ) is not before_read


def test_flask_file_storage_unsafe_or_filename_guard_keeps_escape_witness():
    path = next(
        row
        for row in _premise_scan(
            "from flask import request\nimport os\ndef upload(flag):\n"
            "    item = request.files['file']\n"
            "    name = item.filename\n"
            "    if name in {'safe.csv'} or flag:\n"
            "        destination = os.path.join('/srv/uploads', name)\n"
            "        item.save(destination)\n"
        )
        if row["code"] == "SECURITY_PATH_TRAVERSAL"
        and row["facts"].get("call") == "flask.FileStorage.save"
    )
    assert "effect_witness" in path["facts"]["security_precondition"]


@pytest.mark.parametrize(
    "url, expected_transport",
    [
        ("'https://example.test/data'", "static_https"),
        ("url", None),
        ("'https://' + host", "https_capable"),
        ("f'https://{host}/data'", "https_capable"),
        ("'http://example.test/data'", None),
        ("'http://' + host", None),
    ],
)
def test_tls_peer_authentication_effect_requires_https_capability(
    url, expected_transport
):
    findings = _premise_scan(
        f"import requests\ndef fetch(url, host):\n    requests.get({url}, verify=False)\n"
    )
    finding = next(
        row for row in findings if row["code"] == "SECURITY_TLS_VERIFY_DISABLED"
    )
    witness = finding["facts"].get("security_precondition", {}).get("effect_witness")
    if expected_transport is None:
        assert witness is None
    else:
        assert witness["effect_kind"] == "tls_peer_authentication_bypass"
        assert witness["source_role"] == "tls_verification_configuration"
        assert witness["consumer_role"] == "known_tls_client_request"
        assert witness["effect_facts"]["verification_setting"] == "literal_false"
        assert witness["effect_facts"]["transport_relation"] == expected_transport
        assert len(witness["effect_facts"]["https_operation_span"]) == 4


def test_log_effect_requires_request_crlf_capability_not_line_input(tmp_path):
    request_rows = _captured_log_scan(
        tmp_path / "request",
        "import logging\nfrom flask import request\ndef record():\n"
        "    value = request.args.get('name', '')\n"
        "    logging.warning('page=%s', value)\n",
        _PLAIN_DJANGO_LOGGING,
    )
    request_log = next(
        row for row in request_rows if row["code"] == "SECURITY_LOG_INJECTION"
    )
    request_witness = request_log["facts"]["security_precondition"]["effect_witness"]
    assert request_witness["source_role"] == "newline_capable_untrusted_text"
    assert request_witness["consumer_role"] == "line_delimited_log"
    assert request_witness["effect_kind"] == "log_record_boundary_injection"
    facts = request_witness["effect_facts"]
    assert facts["provider_id"] == "logging.warning"
    assert facts["newline_capability"] == "CR_LF"
    assert facts["neutralization"] == "none"
    assert facts["consumer_format"] == "%(message)s"
    assert facts["consumer_config_path"] == "project/settings.py"
    assert len(facts["consumer_config_sha256"]) == 64
    assert facts["consumer_handler_id"] == "logging.StreamHandler"
    assert facts["consumer_logger_id"] == "root"
    assert facts["consumer_call_level"] == "warning"
    assert facts["consumer_effective_level"] == "WARNING"
    assert facts["activation_path"] == "manage.py"

    input_rows = _captured_log_scan(
        tmp_path / "input",
        "import logging\ndef record():\n"
        "    value = input()\n"
        "    logging.warning(value)\n",
        _PLAIN_DJANGO_LOGGING,
    )
    input_log = next(
        row for row in input_rows if row["code"] == "SECURITY_LOG_INJECTION"
    )
    assert "security_precondition" not in input_log["facts"]


@pytest.mark.parametrize(
    "sink_value",
    ["value", "message"],
)
def test_log_effect_preserves_single_request_trace_through_aliases(
    tmp_path, sink_value
):
    suffix = "    message = 'page=' + str(value)\n" if sink_value == "message" else ""
    rows = _captured_log_scan(
        tmp_path,
        "import logging\nfrom flask import request\n"
        "def record():\n    value = request.args.get('name', '')\n"
        + suffix
        + f"    logging.warning({sink_value})\n",
        _PLAIN_DJANGO_LOGGING,
    )
    finding = next(row for row in rows if row["code"] == "SECURITY_LOG_INJECTION")
    flow = finding["facts"]["security_precondition"]["input_value_flow"]
    operations = [step["operation"] for step in flow["steps"]]
    assert operations[0] == "REQUEST_SOURCE"
    assert "LOCAL_ASSIGN" in operations
    assert operations[-1] == "LOG_ARGUMENT"


def test_log_effect_does_not_join_ambiguous_or_input_sources(tmp_path):
    rows = _captured_log_scan(
        tmp_path,
        "import logging\nfrom flask import request\n"
        "def record(flag):\n"
        "    if flag:\n        value = request.args.get('name', '')\n"
        "    else:\n        value = request.form.get('name', '')\n"
        "    logging.warning(value)\n",
        _PLAIN_DJANGO_LOGGING,
    )
    finding = next(row for row in rows if row["code"] == "SECURITY_LOG_INJECTION")
    assert "security_precondition" not in finding["facts"]


def test_log_effect_keeps_newline_sanitizers_out_of_typed_evidence(tmp_path):
    rows = _captured_log_scan(
        tmp_path,
        "import logging\nfrom flask import request\n"
        "def record():\n"
        "    value = request.args.get('name', '').replace('\\r', '').replace('\\n', '')\n"
        "    logging.warning(value)\n",
        _PLAIN_DJANGO_LOGGING,
    )
    assert not any(
        row.get("facts", {}).get("security_precondition")
        for row in rows
        if row["code"] == "SECURITY_LOG_INJECTION"
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "logger.level = 100\n",
        "other = logger\nother.level = 100\n",
        "logger.manager.disable = 100\n",
    ],
)
def test_log_effect_rejects_direct_selected_logger_state_mutation(tmp_path, mutation):
    source = (
        "import logging\nfrom flask import request\n"
        "logger = logging.getLogger('billing')\n"
        + mutation
        + "def record():\n    logger.warning(request.args.get('x'))\n"
    )
    settings = _PLAIN_DJANGO_LOGGING.replace(
        " 'root': {'handlers': ['console'], 'level': 'WARNING'},\n",
        " 'loggers': {'billing': {'handlers': ['console'], 'level': 'WARNING', 'propagate': False}},\n",
    )
    rows = _captured_log_scan(tmp_path, source, settings)
    finding = next(row for row in rows if row["code"] == "SECURITY_LOG_INJECTION")
    assert "security_precondition" not in finding["facts"]


@pytest.mark.parametrize(
    "settings, startup, app_source, expect_witness",
    [
        (
            _PLAIN_DJANGO_LOGGING.replace(
                "LOGGING =", "LOGGING_CONFIG = None\nLOGGING ="
            ),
            True,
            "import logging\nfrom flask import request\ndef run():\n    logging.warning(request.args.get('x'))\n",
            False,
        ),
        (
            _PLAIN_DJANGO_LOGGING,
            False,
            "import logging\nfrom flask import request\ndef run():\n    logging.warning(request.args.get('x'))\n",
            False,
        ),
        (
            _PLAIN_DJANGO_LOGGING,
            True,
            "import logging\nfrom flask import request\nlogger = logging.getLogger('billing')\ndef run():\n    logger.warning(request.args.get('x'))\n",
            True,
        ),
        (
            _PLAIN_DJANGO_LOGGING.replace(
                " 'root': {'handlers': ['console'], 'level': 'WARNING'},\n",
                " 'loggers': {'billing': {'handlers': ['console'], 'level': 'WARNING', 'propagate': False}},\n",
            ),
            True,
            "import logging\nfrom flask import request\nlogger = logging.getLogger('billing')\ndef run():\n    logger.warning(request.args.get('x'))\n",
            True,
        ),
        (
            _PLAIN_DJANGO_LOGGING.replace("%(levelname)s %(message)s", "%%(message)s"),
            True,
            "import logging\nfrom flask import request\ndef run():\n    logging.warning(request.args.get('x'))\n",
            False,
        ),
        (
            _PLAIN_DJANGO_LOGGING.replace(
                "'formatter': 'plain', 'level': 'WARNING'",
                "'formatter': 'plain', 'level': 'WARNING', 'filters': ['redact']",
            ),
            True,
            "import logging\nfrom flask import request\ndef run():\n    logging.warning(request.args.get('x'))\n",
            False,
        ),
        (
            _PLAIN_DJANGO_LOGGING.replace(
                "'%(levelname)s %(message)s'", "'%(message)r'"
            ),
            True,
            "import logging\nfrom flask import request\ndef run():\n    logging.warning(request.args.get('x'))\n",
            False,
        ),
        (
            _PLAIN_DJANGO_LOGGING,
            True,
            "import logging\nfrom flask import request\nif False:\n    logging.warning(request.args.get('x'))\n",
            False,
        ),
        (
            _PLAIN_DJANGO_LOGGING,
            True,
            "import logging\nfrom flask import request\nlogging.disable(logging.CRITICAL)\ndef run():\n    logging.warning(request.args.get('x'))\n",
            False,
        ),
        (
            _PLAIN_DJANGO_LOGGING,
            True,
            "import logging\nfrom flask import request\nlogger = logging.getLogger('billing')\nlogger.disabled = True\ndef run():\n    logger.warning(request.args.get('x'))\n",
            False,
        ),
        (
            _PLAIN_DJANGO_LOGGING,
            True,
            "import logging\nfrom flask import request\ndef run():\n    logging.Logger.warning(logging.getLogger(), request.args.get('x'))\n",
            False,
        ),
    ],
)
def test_log_effect_requires_selected_unfiltered_standard_route(
    tmp_path, settings, startup, app_source, expect_witness
):
    rows = _captured_log_scan(
        tmp_path,
        app_source,
        settings,
        startup=startup,
    )
    finding = next(row for row in rows if row["code"] == "SECURITY_LOG_INJECTION")
    witness = finding["facts"].get("security_precondition", {}).get("effect_witness")
    assert bool(witness) is expect_witness
    if expect_witness and "logger = logging.getLogger('billing')" in app_source:
        assert witness["effect_facts"]["consumer_logger_id"] == "billing"


@pytest.mark.parametrize(
    "filter_class",
    [
        "django.utils.log.RequireDebugTrue",
        "django.utils.log.RequireDebugFalse",
    ],
)
def test_log_effect_allows_standard_django_gate_before_plain_sibling(
    tmp_path, filter_class
):
    settings = _PLAIN_DJANGO_LOGGING.replace(
        " 'handlers': {'console': {'class': 'logging.StreamHandler', 'formatter': 'plain', 'level': 'WARNING'}},\n",
        " 'filters': {'gate': {'()': '" + filter_class + "'}},\n"
        " 'handlers': {"
        "'console': {'class': 'logging.StreamHandler', 'formatter': 'plain', 'level': 'WARNING', 'filters': ['gate']}, "
        "'file': {'class': 'logging.FileHandler', 'formatter': 'plain', 'level': 'WARNING'}},\n",
    ).replace("'handlers': ['console']", "'handlers': ['console', 'file']")
    rows = _captured_log_scan(
        tmp_path,
        "import logging\nfrom flask import request\n"
        "def record():\n    logging.warning(request.args.get('x'))\n",
        settings,
    )
    finding = next(row for row in rows if row["code"] == "SECURITY_LOG_INJECTION")
    witness = finding["facts"]["security_precondition"]["effect_witness"]
    assert witness["effect_facts"]["consumer_handler_key"] == "file"


@pytest.mark.parametrize(
    ("case_0", "case_1"),
    [
        pytest.param(
            "import logging\nfrom flask import request\n"
            "def record():\n    logging.warning(request.args.get('x'))\n",
            " 'filters': {'mask': {'()': 'custom.MutatingFilter'}},\n"
            " 'handlers': {"
            "'console': {'class': 'logging.StreamHandler', 'formatter': 'plain', 'level': 'WARNING', 'filters': ['mask']}, "
            "'file': {'class': 'logging.FileHandler', 'formatter': 'plain', 'level': 'WARNING'}},\n",
            id="test_log_effect_keeps_unknown_mutating_filter_before_plain_sibling_unresolved",
        ),
        pytest.param(
            "import logging\nimport django.utils.log as django_log\n"
            "from flask import request\n"
            "django_log.RequireDebugTrue = replacement\n"
            "def record():\n    logging.warning(request.args.get('x'))\n",
            " 'filters': {'gate': {'()': 'django.utils.log.RequireDebugTrue'}},\n"
            " 'handlers': {"
            "'console': {'class': 'logging.StreamHandler', 'formatter': 'plain', 'level': 'WARNING', 'filters': ['gate']}, "
            "'file': {'class': 'logging.FileHandler', 'formatter': 'plain', 'level': 'WARNING'}},\n",
            id="test_log_effect_rejects_mutated_standard_django_filter_identity",
        ),
    ],
)
def test_log_effect(
    case_0,
    case_1,
    tmp_path,
):
    settings = _PLAIN_DJANGO_LOGGING.replace(
        " 'handlers': {'console': {'class': 'logging.StreamHandler', 'formatter': 'plain', 'level': 'WARNING'}},\n",
        case_1,
    ).replace("'handlers': ['console']", "'handlers': ['console', 'file']")
    rows = _captured_log_scan(
        tmp_path,
        case_0,
        settings,
    )
    finding = next(row for row in rows if row["code"] == "SECURITY_LOG_INJECTION")
    assert "security_precondition" not in finding["facts"]


def test_log_effect_accepted_before_later_unknown_handler(tmp_path):
    settings = _PLAIN_DJANGO_LOGGING.replace(
        " 'handlers': {'console': {'class': 'logging.StreamHandler', 'formatter': 'plain', 'level': 'WARNING'}},\n",
        " 'handlers': {"
        "'file': {'class': 'logging.FileHandler', 'formatter': 'plain', 'level': 'WARNING'}, "
        "'custom': {'class': 'custom.MutatingHandler', 'formatter': 'plain', 'level': 'WARNING'}},\n",
    ).replace("'handlers': ['console']", "'handlers': ['file', 'custom']")
    rows = _captured_log_scan(
        tmp_path,
        "import logging\nfrom flask import request\n"
        "def record():\n    logging.warning(request.args.get('x'))\n",
        settings,
    )
    finding = next(row for row in rows if row["code"] == "SECURITY_LOG_INJECTION")
    witness = finding["facts"]["security_precondition"]["effect_witness"]
    assert witness["effect_facts"]["consumer_handler_key"] == "file"


@pytest.mark.parametrize(
    "level, handlers, expected",
    [
        ("WARNING", ["console"], True),
        ("NOTSET", ["console"], False),
        ("WARNING", [], False),
        ("CRITICAL", ["console"], False),
    ],
)
def test_log_effect_own_handler_precedes_unspecified_root(
    tmp_path, level, handlers, expected
):
    settings = _PLAIN_DJANGO_LOGGING.replace(
        " 'root': {'handlers': ['console'], 'level': 'WARNING'},\n",
        " 'loggers': {'billing': {'handlers': "
        + repr(handlers)
        + ", 'level': '"
        + level
        + "', 'propagate': True}},\n",
    )
    rows = _captured_log_scan(
        tmp_path,
        "import logging\nfrom flask import request\nlogger = logging.getLogger('billing')\n"
        "def record():\n    logger.warning(request.args.get('x'))\n",
        settings,
    )
    finding = next(row for row in rows if row["code"] == "SECURITY_LOG_INJECTION")
    assert (
        "effect_witness" in finding["facts"].get("security_precondition", {})
    ) is expected


def test_log_effect_direct_dictconfig_has_source_bound_config_without_startup(tmp_path):
    config = _PLAIN_DJANGO_LOGGING.removeprefix("LOGGING =")
    source = (
        "import logging.config\n"
        "from flask import request\n"
        "logging.config.dictConfig(" + config.rstrip() + ")\n"
        "def record():\n"
        "    logging.warning(request.args.get('name'))\n"
    )
    rows = _captured_log_scan(tmp_path, source, startup=False)
    finding = next(row for row in rows if row["code"] == "SECURITY_LOG_INJECTION")
    witness = finding["facts"]["security_precondition"]["effect_witness"]
    facts = witness["effect_facts"]
    assert facts["consumer_config_path"] == "app.py"
    assert facts["activation_path"] is None
    assert facts["activation_sha256"] is None
    assert facts["activation_span"] is None


@pytest.mark.parametrize(
    "flow", ["query-equality", "registered-jwt-try", "database-initialization"]
)
@pytest.mark.parametrize(
    "mutation", [None, "unused", "wrong-origin", "provider-replaced"]
)
def test_captured_credential_consumer_effect_recovery(flow, mutation):
    """Credential authority requires a real consumer and rejection/connection effect."""
    if flow == "query-equality":
        files = {
            "app.py": (
                "from fastapi import FastAPI, Query\n"
                "from fastapi.responses import JSONResponse\n"
                "API_SECRET = 'published-access-token-9345'\napp = FastAPI()\n"
                "@app.get('/private')\n"
                "def private(token: str = Query(...)):\n"
                '    "A protected response."\n'
                "    if token == API_SECRET:\n        return {'data': 'private'}\n"
                "    return JSONResponse(status_code=403, content={'error': 'denied'})\n"
            )
        }
        path, name = "app.py", "API_SECRET"
        mutations = {
            "unused": {
                path: files[path].replace("if token == API_SECRET:", "if True:")
            },
            "wrong-origin": {
                path: files[path].replace(
                    "if token == API_SECRET:", "if token == runtime_secret:"
                )
            },
            "provider-replaced": {path: files[path] + "Query = replacement\n"},
        }
    elif flow == "registered-jwt-try":
        files = {
            "service/__init__.py": "",
            "service/authentication.py": (
                "import jwt\nfrom fastapi import Depends, HTTPException\n"
                "from fastapi.security import OAuth2PasswordBearer\n"
                "JWT_SECRET = 'published-signing-key-9345'\n"
                "bearer = OAuth2PasswordBearer(tokenUrl='token')\n"
                "def principal(token: str = Depends(bearer)):\n"
                "    try:\n        claims = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])\n"
                "    except Exception:\n        raise HTTPException(status_code=401)\n"
                "    return claims['sub']\n"
            ),
            "service/routes.py": (
                "from fastapi import APIRouter, Depends\nfrom authentication import principal\n"
                "router = APIRouter()\n@router.get('/private')\n"
                "def private(identity = Depends(principal)):\n    return {'private': identity}\n"
            ),
            "service/app.py": (
                "from fastapi import FastAPI\nfrom routes import router\n"
                "app = FastAPI()\napp.include_router(router)\n"
            ),
        }
        path, name = "service/authentication.py", "JWT_SECRET"
        mutations = {
            "unused": {
                "service/app.py": files["service/app.py"].replace(
                    "app.include_router(router)\n", ""
                )
            },
            "wrong-origin": {
                path: files[path].replace(
                    "jwt.decode(token, JWT_SECRET,", "jwt.decode(token, runtime_secret,"
                )
            },
            "provider-replaced": {path: files[path] + "jwt.decode = replacement\n"},
        }
    else:
        files = {
            "database.py": (
                "from sqlalchemy import create_engine\n"
                "from sqlalchemy.ext.declarative import declarative_base\n"
                "USER = 'app_user'\nPASSWORD = 'published-db-password-9345'\nHOST = 'localhost'\nNAME = 'records'\n"
                "URL = f'postgresql://{USER}:{PASSWORD}@{HOST}/{NAME}'\n"
                "engine = create_engine(URL)\nBase = declarative_base()\n"
            ),
            "app.py": (
                "from fastapi import FastAPI\nfrom database import Base, engine\n"
                "app = FastAPI()\nBase.metadata.create_all(bind=engine)\n"
                "@app.get('/')\ndef index():\n    return {'ready': True}\n"
            ),
        }
        path, name = "database.py", "PASSWORD"
        mutations = {
            "unused": {
                "app.py": files["app.py"].replace(
                    "Base.metadata.create_all(bind=engine)\n", ""
                )
            },
            "wrong-origin": {
                path: files[path].replace(
                    "{USER}:{PASSWORD}", "{USER}:{runtime_password}"
                )
            },
            "provider-replaced": {path: files[path] + "create_engine = replacement\n"},
        }
    files.update(mutations.get(mutation, {}))
    row = _captured_secret_tiers(files, path, name)["ledger"][0]
    assert row["tier"] == ("SUPPORTED_DEFECT" if mutation is None else "NEEDS_CONTEXT")
    if mutation is None:
        assert row["credential_authority_observation"]["transfers"]


@pytest.mark.parametrize(
    "mutation",
    [
        "denial-status",
        "untyped-token",
        "custom-token-type",
        "duplicate-status",
        "comparison-polarity",
        "unregistered",
        "always-allowed",
        "raised-response",
        "returned-exception",
    ],
)
def test_direct_token_authority_requires_typed_input_and_closed_denial(mutation):
    source = (
        "from fastapi import FastAPI, Query\nfrom fastapi.responses import JSONResponse\n"
        "API_SECRET = 'published-access-material-9345'\napp = FastAPI()\n"
        "@app.get('/private')\ndef private(token: str = Query(...)):\n"
        "    if token == API_SECRET:\n        return {'private': True}\n"
        "    return JSONResponse(status_code=403, content={'error': 'denied'})\n"
    )
    if mutation == "denial-status":
        source = source.replace("status_code=403", "status_code=200")
    elif mutation == "untyped-token":
        source = source.replace("token: str", "token")
    elif mutation == "custom-token-type":
        source = source.replace("app = FastAPI()", "str = replacement\napp = FastAPI()")
    elif mutation == "duplicate-status":
        source = source.replace("status_code=403", "status_code=403, status_code=200")
    elif mutation == "comparison-polarity":
        source = source.replace("token == API_SECRET", "token != API_SECRET")
    elif mutation == "unregistered":
        source = source.replace("@app.get('/private')\n", "")
    elif mutation == "raised-response":
        source = source.replace("return JSONResponse(", "raise JSONResponse(")
    elif mutation == "returned-exception":
        source = (
            source.replace(
                "from fastapi import FastAPI, Query",
                "from fastapi import FastAPI, Query, HTTPException",
            )
            .replace("return JSONResponse(", "return HTTPException(")
            .replace("content=", "detail=")
        )
    else:
        source = source.replace("if token == API_SECRET:", "if True:")
    assert (
        _captured_secret_tiers({"app.py": source}, "app.py", "API_SECRET")["ledger"][0][
            "tier"
        ]
        == "NEEDS_CONTEXT"
    )


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://{USER}:{PASSWORD}@[invalid/db",
        "postgresql://{USER}:{PASSWORD}@localhost:banana/db",
        "postgresql://{USER}:{PASSWORD}@localhost:70000/db",
        "postgresql+missingdriver://{USER}:{PASSWORD}@localhost/db",
        "mysql+missingdriver://{USER}:{PASSWORD}@localhost/db",
        "postgresql+://{USER}:{PASSWORD}@localhost/db",
        "postgresql://{PASSWORD}:credential-origin@localhost/db",
        "postgresql://{USER}:credential-origin@localhost/{PASSWORD}",
        "postgresql://{USER}:credential-origin@localhost/db?password={PASSWORD}",
        "postgresql://{USER}:{PASSWORD}{PASSWORD}@localhost/db",
        "https://{USER}:{PASSWORD}@localhost/db",
        "postgresql://{USER}:{PASSWORD}@{unknown_host}/db",
        "postgresql://{USER}:{PASSWORD}@{True}/db",
    ],
)
def test_database_credential_url_rejects_malformed_or_wrong_authority_slot(url):
    files = {
        "database.py": (
            "from sqlalchemy import create_engine\nfrom sqlalchemy.orm import declarative_base\n"
            "USER = 'user'\nPASSWORD = 'published-password-9345'\n"
            + "URL = f"
            + repr(url)
            + "\n"
            + "engine = create_engine(URL)\nBase = declarative_base()\n"
        ),
        "app.py": (
            "from fastapi import FastAPI\nfrom database import Base, engine\n"
            "app = FastAPI()\nBase.metadata.create_all(bind=engine)\n"
            "@app.get('/')\ndef index():\n    return 'ready'\n"
        ),
    }
    assert (
        _captured_secret_tiers(files, "database.py", "PASSWORD")["ledger"][0]["tier"]
        == "NEEDS_CONTEXT"
    )


@pytest.mark.parametrize(
    "mutation",
    [
        None,
        "ambiguous-module",
        "provider-shadow",
        "provider-mutation",
        "initializer-escape",
        "dependency-override",
        "namespace-key-mutation",
    ],
)
def test_nested_application_root_preserves_registered_dependency_ownership(mutation):
    files = {
        "service/__init__.py": "",
        "service/auth/__init__.py": "",
        "service/routes/__init__.py": "",
        "service/config/__init__.py": "",
        "service/auth/identity.py": (
            "import jwt\nfrom fastapi import Depends, HTTPException\nfrom fastapi.security import OAuth2PasswordBearer\n"
            "JWT_SECRET = 'published-jwt-key-9345'\nbearer = OAuth2PasswordBearer(tokenUrl='token')\n"
            "def principal(token: str = Depends(bearer)):\n"
            "    try:\n        claims = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])\n"
            "    except Exception:\n        raise HTTPException(status_code=401)\n"
            "    return claims['sub']\n"
        ),
        "service/routes/auth.py": "router_name = 'unrelated local module'\n",
        "service/routes/private.py": (
            "from fastapi import APIRouter, Depends\nfrom auth.identity import principal\n"
            "router = APIRouter()\n@router.get('/private')\n"
            "def private(identity = Depends(principal)):\n    return {'private': identity}\n"
        ),
        "service/config/database.py": (
            "from tortoise.contrib.fastapi import register_tortoise\n"
            "def initialize(app):\n"
            "    register_tortoise(app, db_url='sqlite://db.sqlite3', modules={'models': ['models']}, generate_schemas=True)\n"
        ),
        "service/app.py": (
            "from fastapi import FastAPI\nfrom routes import private\nfrom config.database import initialize\n"
            "app = FastAPI()\napp.include_router(private.router)\ninitialize(app)\n"
        ),
    }
    if mutation == "ambiguous-module":
        files["auth/__init__.py"] = ""
        files["auth/identity.py"] = files["service/auth/identity.py"]
    elif mutation == "provider-shadow":
        files["service/jwt.py"] = "def decode(*args, **kwargs): return {}\n"
    elif mutation == "provider-mutation":
        files["service/config/database.py"] += "register_tortoise = replacement\n"
    elif mutation == "initializer-escape":
        files["service/config/database.py"] = files[
            "service/config/database.py"
        ].replace("    register_tortoise", "    mutate(app)\n    register_tortoise")
    elif mutation == "dependency-override":
        files["service/app.py"] += (
            "from auth.identity import principal\napp.dependency_overrides[principal] = replacement\n"
        )
    elif mutation == "namespace-key-mutation":
        files["service/client.py"] = (
            "import auth.identity as selected\nselected.JWT_SECRET = runtime_secret\n"
        )
    row = _captured_secret_tiers(files, "service/auth/identity.py", "JWT_SECRET")[
        "ledger"
    ][0]
    assert row["tier"] == ("SUPPORTED_DEFECT" if mutation is None else "NEEDS_CONTEXT")


@pytest.mark.parametrize(
    "root_routes, child_routes, extra, supported",
    [
        pytest.param(
            "path('admin/', admin.site.urls)",
            None,
            "unused = 1 / 0\n",
            False,
            id="construction-assignment-division",
        ),
        pytest.param(
            "path('admin/', admin.site.urls)",
            None,
            "unused = absent[0]\n",
            False,
            id="construction-assignment-subscript",
        ),
        pytest.param(
            "path('admin/', admin.site.urls)",
            None,
            "def eager(value=1 / 0):\n    return value\n",
            False,
            id="construction-default-division",
        ),
        pytest.param(
            "path('admin/', admin.site.urls)",
            None,
            "def eager(value: explode()):\n    return value\n",
            False,
            id="construction-argument-annotation",
        ),
        pytest.param(
            "path('admin/', admin.site.urls)",
            None,
            "def eager(*values: explode()):\n    return values\n",
            False,
            id="construction-vararg-annotation",
        ),
        pytest.param(
            "path('admin/', admin.site.urls)",
            None,
            "def eager(**values: explode()):\n    return values\n",
            False,
            id="construction-kwarg-annotation",
        ),
        pytest.param(
            "path('admin/', admin.site.urls), path('<bogus:x>/', plain)",
            None,
            "",
            False,
            id="construction-unknown-converter-suffix",
        ),
        pytest.param(
            "path('admin/', admin.site.urls), path('child/', include(child, 'namespace'))",
            "path('other/', plain)",
            "",
            False,
            id="construction-unproved-include-namespace",
        ),
        pytest.param(
            "re_path('admin/', admin.site.urls)",
            None,
            "",
            True,
            id="unanchored-literal",
        ),
        pytest.param(
            "path('admin/', admin.site.urls)",
            None,
            "explode()\n",
            False,
            id="construction-call-before",
        ),
        pytest.param(
            "path('admin/', admin.site.urls)",
            None,
            "raise RuntimeError\n",
            False,
            id="construction-raise-before",
        ),
        pytest.param(
            "path('admin/', admin.site.urls)",
            None,
            "def eager(value=explode()):\n    return value\n",
            False,
            id="construction-default-call",
        ),
        pytest.param(
            "path('admin/', admin.site.urls)",
            None,
            "@explode()\ndef eager():\n    return None\n",
            False,
            id="construction-decorator-call",
        ),
        pytest.param(
            "path('admin/', admin.site.urls)",
            None,
            "class Eager:\n    explode()\n",
            False,
            id="construction-class-body",
        ),
        pytest.param(
            "re_path('^', include(child))",
            "re_path('admin/', admin.site.urls)",
            "",
            True,
            id="module-alias-include",
        ),
        pytest.param(
            "re_path('min/', plain), re_path('admin/', admin.site.urls)",
            None,
            "",
            False,
            id="substring-shadow",
        ),
        pytest.param(
            "re_path('^min/', plain), re_path('admin/', admin.site.urls)",
            None,
            "",
            True,
            id="anchored-disjoint",
        ),
        pytest.param(
            "re_path('^admin/$', plain), re_path('admin/', admin.site.urls)",
            None,
            "",
            False,
            id="exact-index-shadow",
        ),
        pytest.param(
            "re_path('a$', include(child)), path('aa', admin.site.urls)",
            "path('', plain)",
            "",
            False,
            id="include-end-anchor-suffix",
        ),
        pytest.param(
            "path('staff/', include(child))",
            "re_path('admin/', admin.site.urls)",
            "",
            True,
            id="nested-residual",
        ),
        pytest.param(
            "path('admin/', include(child)), path('admin/', admin.site.urls)",
            "path('other/', plain)",
            "",
            True,
            id="child-miss-parent-fallback",
        ),
        pytest.param(
            "path('admin/', include(child)), path('admin/', admin.site.urls)",
            "path('', plain)",
            "",
            False,
            id="child-selected-shadow",
        ),
        pytest.param(
            "re_path('^.*', plain), path('admin/', admin.site.urls)",
            None,
            "",
            False,
            id="unknown-prefix-barrier",
        ),
        pytest.param(
            "path('admin/', admin.site.urls), unknown()",
            None,
            "",
            False,
            id="unknown-construction-suffix",
        ),
        pytest.param(
            "unknown(), path('admin/', admin.site.urls)",
            None,
            "",
            False,
            id="unknown-construction-prefix",
        ),
        pytest.param(
            "path('admin/', admin.site.urls), path('tail/', unknown())",
            None,
            "",
            False,
            id="unknown-callback-suffix",
        ),
        pytest.param(
            "re_path(r'^staff\\.zone/', include(child))",
            "path('admin/', admin.site.urls)",
            "",
            True,
            id="escaped-literal-parent",
        ),
        pytest.param(
            "re_path('^', include(child))",
            "path('admin/', admin.site.urls)",
            "child.urlpatterns.clear()\n",
            False,
            id="module-mutation",
        ),
        pytest.param(
            "re_path('^', include(child))",
            "path('admin/', admin.site.urls)",
            "include = replacement\n",
            False,
            id="shadowed-include",
        ),
        pytest.param(
            "re_path('^', include(child))",
            "path('admin/', admin.site.urls)",
            "saved = include(child)\n",
            False,
            id="include-tuple-escape",
        ),
        pytest.param(
            "re_path('^', include(child))",
            "path('admin/', admin.site.urls)\ndef __getattr__(name):\n    return replacement\n",
            "",
            False,
            id="dynamic-child-namespace",
        ),
    ],
)
def test_shared_django_route_witness_selection(
    root_routes, child_routes, extra, supported
):
    files = _configuration_files277(_DJANGO_SESSION_START)
    files["service/settings.py"] = _DJANGO_SESSION_SETTINGS
    imports = "from django.contrib import admin\nfrom django.urls import path, re_path, include\n"
    plain = "def plain(request):\n    return None\n"
    files["service/urls.py"] = (
        imports
        + ("import service.child as child\n" if child_routes is not None else "")
        + plain
        + extra
        + "urlpatterns = ["
        + root_routes
        + "]\n"
    )
    if child_routes is not None:
        files["service/child.py"] = (
            imports
            + plain
            + "urlpatterns = ["
            + child_routes.split("\ndef ", 1)[0]
            + "]\n"
        )
        if "\ndef " in child_routes:
            files["service/child.py"] += "def " + child_routes.split("\ndef ", 1)[1]
    row = _configuration_tiers277(files)["ledger"][0]
    assert (row["tier"] == "SUPPORTED_DEFECT") is supported
    if supported:
        assert (
            row["credential_authority_observation"]["selected_consumer"]["model"]
            == "django.admin.feedback.v1"
        )


def test_helper_epoch_replacements_include_noncallable_bindings(monkeypatch, tmp_path):
    from factoryline import credential_endpoint_admission as admission
    from factoryline import review_audits as audit

    for replacement in (lambda: True, lambda: False, len, str, None):
        before = audit._oracle_context_cache_key(tmp_path, [], {})
        assert audit._oracle_context_cache_key(tmp_path, [], {}) == before
        monkeypatch.setattr(admission, "_django_default_authority", replacement)
        assert audit._oracle_context_cache_key(tmp_path, [], {}) != before
        helpers = admission.validation_helpers()
        assert all(callable(item) and hasattr(item, "__name__") for item in helpers)
        assert len(set(helpers)) > 0


@pytest.mark.parametrize(
    "body, expected",
    [
        (
            "if value.lower() == 'true' or value.lower() == '1':\n        query += 'yes'\n    elif value.lower() == 'false' or value.lower() == '0':\n        query += 'no'\n    else:\n        return\n    logging.info(f'enabled={value}')",
            False,
        ),
        ("if value not in ('ok',):\n        return\n    logging.info(value)", False),
        ("if 'ok' != value:\n        raise ValueError\n    logging.info(value)", False),
        ("if value in ('ok', 'yes'):\n        logging.info(value)", False),
        (
            "if value is not None:\n        if value.lower() not in ('ok', 'yes'):\n            return\n        logging.info(value)",
            False,
        ),
        ("if value == 'ok':\n        pass\n    logging.info(value)", True),
        ("if value == 'ok' or opaque():\n        logging.info(value)", True),
        (
            "if value != 'ok' and opaque():\n        return\n    logging.info(value)",
            True,
        ),
        ("if value not in ('ok',):\n        pass\n    logging.info(value)", True),
        (
            "if value != 'ok':\n        return\n    value = request.args['other']\n    logging.info(value)",
            True,
        ),
        (
            "alias = value\n    if alias != 'ok':\n        return\n    logging.info(value)",
            True,
        ),
        ("logging.info(value)\n    if value != 'ok':\n        return", True),
        ("if value == 'ok\\n':\n        logging.info(value)", True),
        ("if value == allowed:\n        logging.info(value)", True),
        (
            "value = wrap(value)\n    if value.lower() == 'ok':\n        logging.info(value)",
            True,
        ),
        (
            "value = request.args.get('value', type=Custom)\n    if value.lower() == 'ok':\n        logging.info(value)",
            True,
        ),
        (
            "value = request.args.get('value', Custom())\n    if value.lower() == 'ok':\n        logging.info(value)",
            True,
        ),
        (
            "if value != 'ok':\n        return\n    value, other = request.args['other'], 1\n    logging.info(value)",
            True,
        ),
        (
            "if value != 'ok':\n        return\n    value += request.args['other']\n    logging.info(value)",
            True,
        ),
        (
            "try:\n        if value != 'ok':\n            raise ValueError\n    except ValueError:\n        pass\n    logging.info(value)",
            True,
        ),
        (
            "try:\n        if value != 'ok':\n            return\n    finally:\n        logging.info(value)",
            True,
        ),
        (
            "try:\n        if value != 'ok':\n            raise ValueError\n    except* ValueError:\n        pass\n    logging.info(value)",
            True,
        ),
        (
            "with context():\n        if value != 'ok':\n            return\n        logging.info(value)",
            True,
        ),
        (
            "for item in ():\n        if value not in ('ok',):\n            return\n    else:\n        logging.info(value)",
            True,
        ),
        (
            "for item in items:\n        if skip(item):\n            continue\n        if value != 'ok':\n            return\n    else:\n        logging.info(value)",
            True,
        ),
        (
            "if value != 'ok':\n        return\n    if False:\n        logging.info(value)",
            True,
        ),
        (
            "if value != 'ok':\n        return\n    return\n    logging.info(value)",
            True,
        ),
        (
            "fill = request.args['fill']\n    if value != 'ok':\n        return\n    logging.info(f'{value:{fill}>2}')",
            True,
        ),
        (
            "fill = request.args['fill']\n    if value != 'ok':\n        return\n    logging.info('%s %s', value, fill)",
            True,
        ),
        ("if (other := value) != 'ok':\n        return\n    logging.info(value)", True),
        (
            "if value != 'ok':\n        return\n    await update()\n    logging.info(value)",
            True,
        ),
        (
            "app.parameter_storage_class = Custom\n    if value.lower() == 'ok':\n        logging.info(value)",
            True,
        ),
        (
            "logging.info = replacement\n    if value.lower() == 'ok':\n        logging.info(value)",
            True,
        ),
    ],
)
def test_log_shared_finite_domain_changes_raw_findings(body, expected):
    if "except* " in body and not hasattr(ast, "TryStar"):
        pytest.skip("Exception groups require Python 3.11 or newer.")
    header = "async def run():" if "await " in body else "def run():"
    rows = _premise_scan(
        "import logging\nfrom flask import request\n" + header + "\n"
        "    value = request.args.get('value')\n    query = ''\n    " + body + "\n"
    )
    actual = [row for row in rows if row["code"] == "SECURITY_LOG_INJECTION"]
    expected_lines = [
        line + 5
        for line, text in enumerate(body.splitlines(), 1)
        if "logging.info(" in text
    ]
    assert [row["line"] for row in actual] == (expected_lines if expected else [])


@pytest.mark.parametrize("declaration", ["global value", "nonlocal value"])
def test_log_shared_domain_declines_external_binding(declaration):
    rows = _premise_scan(
        "import logging\nfrom flask import request\ndef outer():\n    value = None\n"
        "    def run():\n        " + declaration + "\n"
        "        value = request.args.get('value')\n"
        "        if value != 'ok':\n            return\n        logging.info(value)\n"
    )
    assert [row["line"] for row in rows if row["code"] == "SECURITY_LOG_INJECTION"] == [
        10
    ]


def test_log_shared_domain_rejects_captured_storage_override(tmp_path):
    rows = _captured_log_scan(
        tmp_path,
        "import logging\nfrom flask import request\ndef run():\n"
        "    value = request.args.get('value')\n"
        "    if value != 'ok':\n        return\n    logging.info(value)\n",
        "parameter_storage_class = Custom\n",
    )
    assert [row["line"] for row in rows if row["code"] == "SECURITY_LOG_INJECTION"] == [
        7
    ]


def test_shared_domain_binding_api_and_epoch_identity(monkeypatch):
    from factoryline import credential_endpoint_admission as admission
    from factoryline import credential_role_paths as roles
    from factoryline import semantic_credential_sensor as sensors

    tree = ast.parse("value = 'ok'\n")
    assert roles.module_binding(tree, "value", ast.Assign) is tree.body[0]
    assert roles._module_binding(tree, "value", ast.Assign) is tree.body[0]
    assert roles.module_binding.__name__ == "module_binding"
    assert roles._module_binding.__name__ == "_module_binding"
    before = admission.endpoint_admission_helpers()
    native_before = sensors._native_input_inventory_epoch()

    def replacement(*args):
        return None

    monkeypatch.setattr(roles, "_module_binding", replacement)
    after = admission.endpoint_admission_helpers()
    assert before != after
    assert replacement in after
    monkeypatch.setattr(roles, "module_binding", replacement)
    assert sensors._native_input_inventory_epoch() is not native_before


@pytest.mark.parametrize("both_guarded", [False, True])
def test_upload_shared_domain_requires_every_contributing_name(both_guarded):
    from pathlib import Path
    from factoryline import credential_role_paths as roles

    source = (
        "from flask import request, abort\nimport os\ndef upload():\n"
        "    item = request.files['file']\n    other = request.files['other']\n"
        "    name = item.filename\n    extra = other.filename\n"
        "    if name not in ('ok.csv',):\n        abort(400)\n"
        + (
            "    if extra not in ('safe.csv',):\n        abort(400)\n"
            if both_guarded
            else ""
        )
        + "    destination = os.path.join('/srv/uploads', name, extra)\n"
        "    item.save(destination)\n"
    )
    tree = ast.parse(source)
    audit._security_scan_tree(Path("."), Path("application.py"), tree)
    scope = tree.body[-1]
    call = scope.body[-1].value
    assert (
        roles.source_domain_guarded(
            scope, call, {"item", "other", "name", "extra", "destination"}, {}
        )
        is both_guarded
    )


def test_log_shared_domain_keeps_tainted_nested_repr_format_spec():
    rows = _premise_scan(
        "import logging\nfrom flask import request\ndef run():\n"
        "    value = request.args['value']\n    fill = request.args['fill']\n"
        "    if value != 'ok':\n        return\n"
        "    logging.info(f'{value!r:{fill}>2}')\n"
    )
    assert [row["line"] for row in rows if row["code"] == "SECURITY_LOG_INJECTION"] == [
        8
    ]


@pytest.mark.parametrize(
    "foreign,expected",
    [
        ("import logging\nlogging.basicConfig(level=logging.INFO)\n", False),
        ("import logging\nconsume(logging.INFO)\n", False),
        ("import logging\nlogging.info = replacement\n", True),
        ("import logging\nconsume(logging)\n", True),
        ("import logging\nconsume(logging.Logger)\n", True),
        ("import logging\nconsume(logging.getLogger)\n", True),
        ("import logging\nconsume(logging.StreamHandler)\n", True),
        ("import logging\nlogging.Formatter = CustomFormatter\n", True),
        ("import logging\nconsume(logging.shutdown)\n", True),
        ("import logging\nlogging.INFO = CustomLevel\nconsume(logging.INFO)\n", True),
        ("import logging\nlogging.FileHandler = CustomHandler\n", True),
        (
            "import logging\nlogging.handlers.RotatingFileHandler = CustomHandler\n",
            True,
        ),
        ("import logging\nlogging.Logger.info = replacement\n", True),
        ('import logging\nsetattr(logging, "info", replacement)\n', True),
    ],
)
def test_log_shared_domain_cross_file_provider_paths(tmp_path, foreign, expected):
    rows = _captured_log_scan(
        tmp_path,
        "import logging\nfrom flask import request\ndef run():\n"
        "    value = request.args.get('value')\n"
        "    if value != 'ok':\n        return\n    logging.info(value)\n"
        "    logging.info(request.args['other'])\n",
        foreign,
    )
    assert [row["line"] for row in rows if row["code"] == "SECURITY_LOG_INJECTION"] == (
        [7, 8] if expected else [8]
    )


@pytest.mark.parametrize("guarded", [False, True])
def test_logging_domain_guarded_matches_bound_endpoint_proof(monkeypatch, guarded):
    from factoryline import credential_role_paths as roles

    captured = []
    original = roles.logging_domain_guarded

    def observe(value, call, reader, tainted):
        captured.append((value, call, reader, dict(tainted)))
        return original(value, call, reader, tainted)

    guard = "    if value != 'ok':\n        return\n" if guarded else ""
    with monkeypatch.context() as patch:
        patch.setattr(roles, "logging_domain_guarded", observe)
        rows = _premise_scan(
            "import logging\nfrom flask import request\ndef run():\n"
            "    value = request.args['value']\n" + guard + "    logging.info(value)\n"
        )
    assert captured
    assert roles.logging_domain_guarded(*captured[-1]) is guarded
    assert any(row["code"] == "SECURITY_LOG_INJECTION" for row in rows) is not guarded


# Synthetic material assembled at runtime so no key-shaped literal is committed.
# Corpus measurement: docs/evidence/credential-literal-sensor-20261123.json
_SHAPED = "q7Lx9vT2mZ4b" + "K8nR1cF6yH3w" + "J5sD0aGe"
_VENDOR = "sk_" + "live_" + "4eC39HqLyjWDarjt" + "T1zdp7dcQ9xLm2Zk"


def _positional(source, relative="app/client.py"):
    tree = ast.parse(source)
    rows = configuration_and_credential_findings(
        tree, _security_aliases(list(ast.walk(tree))), relative
    )
    return [
        (row["line"], row["facts"]["name"], row["facts"]["credential_position"])
        for row in rows
        if row["code"] == "SECURITY_HARDCODED_SECRET"
    ]


def test_positional_sensor_reports_vendor_format_keys_in_any_position():
    source = (
        "import stripe\n"
        f"stripe.api_key = {_VENDOR!r}\n"
        f"HEADERS = {{'Authorization': 'Bearer ' + {_VENDOR!r}}}\n"
        f"client = make_client({_VENDOR!r})\n"
        f"settings['billing'] = {_VENDOR!r}\n"
    )
    assert _positional(source) == [
        (2, "api_key", "attribute"),
        (3, "literal", "expression"),
        (4, "literal", "expression"),
        (5, "billing", "mapping_value"),
    ]


@pytest.mark.parametrize(
    "label",
    ["offline-pypi-snapshot", "mirror_ghp_snapshot_cache", "vscepat-settings-page"],
)
def test_positional_sensor_requires_a_standalone_opaque_vendor_key(label):
    assert _positional(f"lane = {{'mode': {label!r}}}\nrun({label!r})\n") == []


def test_positional_sensor_reports_generated_material_only_in_credential_slots():
    source = (
        "class Mailer:\n"
        "    def __init__(self):\n"
        f"        self.password = {_SHAPED!r}\n"
        f"        self.nickname = {_SHAPED!r}\n"
        f"connect(host='db', password={_SHAPED!r}, application_name={_SHAPED!r})\n"
        f"CONFIG = {{'api_key': {_SHAPED!r}, 'region': {_SHAPED!r}}}\n"
    )
    assert _positional(source) == [
        (3, "password", "attribute"),
        (5, "password", "keyword"),
        (6, "api_key", "mapping_value"),
    ]


@pytest.mark.parametrize(
    "value",
    [
        "Your password must contain at least 8 characters.",
        "django.contrib.auth.hashers.PBKDF2PasswordHasher",
        "https://accounts.example.com/oauth2/token",
        "/accounts/password/reset/",
        "correct-horse-battery-staple",
        "password",
        "<your-api-key-goes-here>",
    ],
)
def test_positional_sensor_ignores_prose_labels_and_locators_in_credential_slots(value):
    source = f"self.password = {value!r}\nconnect(password={value!r})\n"
    assert _positional(source) == []


def test_positional_sensor_reports_application_configuration_slots_without_a_shape():
    source = (
        "app.secret_key = 'dev'\n"
        "app.config['SECRET_KEY'] = 'insecure-secret-key'\n"
        "app.config.from_mapping(SECRET_KEY='dev', DEBUG_LABEL='dev')\n"
        "config['MAIL_PASSWORD'] = 'hunter2'\n"
    )
    assert _positional(source) == [
        (1, "secret_key", "attribute"),
        (2, "SECRET_KEY", "mapping_value"),
        (3, "SECRET_KEY", "keyword"),
        (4, "MAIL_PASSWORD", "mapping_value"),
    ]


@pytest.mark.parametrize(
    "source",
    [
        "app.secret_key = 'changeme'\n",
        "app.config['SECRET_KEY'] = ''\n",
        "app.config['SECRET_KEY'] = os.environ['SECRET_KEY']\n",
        "app.config['secret_key'] = 'dev'\n",
        "app.config['SESSION_TYPE'] = 'filesystem'\n",
        "form['PASSWORD'] = 'hunter2'\n",
        "user.password = 'admin123'\n",
        "settings.update(SECRET_KEY='dev')\n",
    ],
)
def test_positional_configuration_slot_is_limited_to_named_config_receivers(source):
    assert _positional(source) == []


@pytest.mark.parametrize(
    "stored",
    [
        "0b14d501a594442a01c6859541bcb3e8164d183d32937b851835442f69d5c94e",
        "5f4dcc3b5aa765d61d8327deb882cf99",
        "$2b$12$KIXQ4p1c0x9yJ8r6s7t8uOeW3a5b7c9d1e3f5g7h9i1j3k5l7m9n1",
        "pbkdf2_sha256$600000$a1b2c3d4e5f6$Zm9vYmFyMTIzNDU2Nzg5MA==",
    ],
)
def test_positional_sensor_treats_stored_password_hashes_as_verifiers(stored):
    assert _positional(f"USERS = {{'alice': {{'password': {stored!r}}}}}\n") == []


def test_positional_sensor_keeps_digest_shaped_material_in_key_slots():
    digest = (
        "0b14d501a594442a"
        + "01c6859541bcb3e8"
        + "164d183d32937b85"
        + "1835442f69d5c94e"
    )
    assert _positional(f"CLIENT = {{'api_key': {digest!r}}}\n") == [
        (1, "api_key", "mapping_value")
    ]


def test_positional_sensor_leaves_name_assignments_to_the_assignment_rule():
    assert _positional(f"API_KEY = {_VENDOR!r}\nPASSWORD = {_SHAPED!r}\n") == []


def test_positional_finding_never_carries_the_literal():
    tree = ast.parse(f"client.token = {_SHAPED!r}\n")
    rows = configuration_and_credential_findings(tree, {}, "app/x.py")
    assert len(rows) == 1 and _SHAPED not in repr(rows)
    assert rows[0]["facts"]["value_evidence"] == "generated_shape"


def _assignment_candidate(source):
    from factoryline.provenance import literal_credential_candidate

    node = ast.parse(source).body[0]
    return literal_credential_candidate(audit, node, node.targets[0])


def test_assignment_candidate_adds_token_names_only_with_generated_values():
    assert _assignment_candidate(f"API_TOKEN = {_SHAPED!r}\n")
    assert _assignment_candidate(f"db_passwd = {_SHAPED!r}\n")
    assert not _assignment_candidate("TOKEN_HEADER = 'X-Auth-Token-Version-2'\n")
    assert not _assignment_candidate("TOKEN_TYPE = 'Bearer'\n")
    assert not _assignment_candidate(f"tokenizer_name = {_SHAPED!r}\n")


def test_assignment_candidate_keeps_every_existing_name_match():
    assert _assignment_candidate("PASSWORD = 'hunter2'\n")
    assert _assignment_candidate("password = lookup()\n")
    assert _assignment_candidate(f"build_label = {_VENDOR!r}\n")
    assert _assignment_candidate(
        "access_token_url = 'https://gitlab.com/oauth/token'\n"
    )


def test_secret_shaped_value_separates_generated_material_from_labels():
    from factoryline.provenance import secret_shaped_value

    assert secret_shaped_value(_SHAPED)
    assert secret_shaped_value("9f86d081884c7d65" + "9a2feaa0c55ad015")
    for label in (
        "X-Auth-Token-Version-2",
        "correct-horse-battery-staple",
        "django.contrib.auth.hashers.MD5PasswordHasher",
        "https://example.com/a1b2c3d4e5f6",
        "/var/run/secrets/a1b2c3d4e5f6",
        "two words a1b2c3d4e5f6",
        "a1b2c3",
        None,
    ):
        assert not secret_shaped_value(label)


def test_positional_credential_findings_walks_the_tree_when_no_inventory_is_given():
    from factoryline.provenance import positional_credential_findings

    tree = ast.parse(f"client.token = {_SHAPED!r}\nauth(password={_SHAPED!r})\n")
    consumed = {id(tree.body[1].value.keywords[0].value)}
    rows = positional_credential_findings(tree, "app/x.py", None, consumed)
    assert [(row["line"], row["severity"]) for row in rows] == [(1, "CRITICAL")]
    assert positional_credential_findings(ast.parse("x = 1\n"), "a.py", None) == []


@pytest.mark.parametrize(
    "source",
    [
        "app.config['TOKEN_EXPIRY'] = '3600'\n",
        "app.config['PASSWORD_RESET_URL'] = '/reset/password'\n",
        "app.config['PASSWORD_HASHERS'] = 'django.contrib.auth.hashers.Argon2'\n",
        "app.config['SECRET_KEY'] = '${APP_SECRET}'\n",
        "app.config['SECRET_KEY'] = 'https://vault.example.com/v1/app'\n",
        "app.config.update(TOKEN_LIFETIME='86400', SECRET_KEY_FILE='/run/key')\n",
    ],
)
def test_configuration_slot_skips_credential_metadata_and_placeholders(source):
    assert _positional(source) == []


@pytest.mark.parametrize(
    "source",
    [
        "connect(password='${oauth2ClientSecretV2}')\n",
        "CLIENT = {'client_secret': '${oauth2ClientSecretV2}'}\n",
        "self.token = '<generated-token-goes-here-1a2b3c>'\n",
    ],
)
def test_generated_shape_rule_skips_placeholders(source):
    assert _positional(source) == []


def test_http_credential_dedupe_is_per_literal_not_per_call():
    source = (
        "import requests\n"
        "requests.get('https://api.example.org', headers={\n"
        f"    'Authorization': {'Bearer ' + _SHAPED!r},\n"
        f"    'X-API-Key': {_SHAPED[::-1]!r},\n"
        "})\n"
    )
    tree = ast.parse(source)
    rows = configuration_and_credential_findings(
        tree, _security_aliases(list(ast.walk(tree))), "app/client.py"
    )
    codes = [(row["code"], row["line"]) for row in rows]
    assert ("SECURITY_LITERAL_HTTP_CREDENTIAL", 2) in codes
    assert ("SECURITY_HARDCODED_SECRET", 4) in codes


def test_consumed_http_literals_names_only_the_reported_literals():
    from factoryline.provenance import consumed_http_literals

    tree = ast.parse(
        "import requests\n"
        f"requests.get('https://a.example', auth=('svc', {_SHAPED!r}))\n"
        f"requests.get('https://b.example', auth=('svc', {_SHAPED[::-1]!r}))\n"
    )
    first = tree.body[1].value
    rows = [{"code": "SECURITY_LITERAL_HTTP_CREDENTIAL", "line": 2, "column": 0}]
    consumed = consumed_http_literals(
        tree, _security_aliases(list(ast.walk(tree))), None, rows
    )
    assert consumed == {id(first.keywords[0].value.elts[1])}
    assert consumed_http_literals(tree, {}, None, []) == frozenset()


_P1_CONSUMERS = {
    "bearer": (
        "import requests\nAPI_TOKEN = {k!r}\n\ndef fetch():\n"
        "    return requests.get('https://api.example.com', "
        "headers={{'Authorization': 'Bearer ' + API_TOKEN}}, timeout=5)\n"
    ),
    "basic": (
        "import requests\nSERVICE_PASSWORD = {k!r}\n\ndef sync():\n"
        "    return requests.post('https://erp.example.com', "
        "auth=('svc', SERVICE_PASSWORD), timeout=5)\n"
    ),
    "smtp": (
        "import smtplib\nSMTP_PASSWORD = {k!r}\n\ndef send(message):\n"
        "    with smtplib.SMTP_SSL('smtp.example.com', 465) as server:\n"
        "        server.login('alerts@example.com', SMTP_PASSWORD)\n"
    ),
    "db": (
        "import psycopg2\nDB_PASSWORD = {k!r}\n\ndef connect():\n"
        "    return psycopg2.connect(host='db', user='u', password=DB_PASSWORD)\n"
    ),
    "cloud": (
        "import boto3\nAWS_SECRET_ACCESS_KEY = {k!r}\n\ndef bucket():\n"
        "    return boto3.client('s3', aws_secret_access_key=AWS_SECRET_ACCESS_KEY)\n"
    ),
}


def _p1_tier(source):
    report = _private_key_auth_tiers(source)
    rows = [
        row
        for row in report["ledger"]
        if row["raw_finding"]["code"] == "SECURITY_HARDCODED_SECRET"
    ]
    assert len(rows) == 1
    return rows[0]


_P1_ROLES = {
    "bearer": "http_bearer_auth",
    "basic": "http_basic_auth",
    "smtp": "smtp_login",
    "db": "database_" + "password",
    "cloud": "cloud_sdk_secret",
}


@pytest.mark.parametrize("label", sorted(_P1_CONSUMERS))
def test_literal_credential_reaching_a_closed_consumer_is_supported(label):
    role = _P1_ROLES[label]
    row = _p1_tier(_P1_CONSUMERS[label].format(k=_SHAPED))
    assert row["tier"] == "SUPPORTED_DEFECT"
    assert row["evidence"] == "source_bound_literal_credential_consumer"
    observation = row["credential_authority_observation"]
    assert observation["consumer_role"] == role
    assert observation["deployment"] == "UNASSESSED"
    assert _SHAPED not in repr(observation)


@pytest.mark.parametrize(
    "mutation",
    [
        # rebound at module level
        lambda s: s + "API_TOKEN = load()\n",
        # parameter shadows the global inside the consumer function
        lambda s: s.replace("def fetch():", "def fetch(API_TOKEN):"),
        # value reaches the consumer through an intermediate name
        lambda s: s.replace("'Bearer ' + API_TOKEN", "header").replace(
            "def fetch():\n", "def fetch():\n    header = 'Bearer ' + API_TOKEN\n"
        ),
        # consumer outside the closed list
        lambda s: s.replace("requests.get(", "client.get("),
        # used only at module level, never inside a function
        lambda s: s.split("\ndef ")[0] + "\nheaders = {'Authorization': API_TOKEN}\n",
    ],
)
def test_literal_credential_without_a_direct_consumer_stays_in_review(mutation):
    source = mutation(_P1_CONSUMERS["bearer"].format(k=_SHAPED))
    assert _p1_tier(source)["tier"] == "NEEDS_CONTEXT"


@pytest.mark.parametrize(
    "source",
    [
        "import jwt\nJWT_SECRET = {k!r}\n\ndef issue(uid):\n"
        "    return jwt.encode({{'sub': uid}}, JWT_SECRET, algorithm='HS256')\n",
        "import hashlib\nimport hmac\nWEBHOOK_SECRET = {k!r}\n\ndef sign(body):\n"
        "    return hmac.new(WEBHOOK_SECRET.encode(), body, hashlib.sha256)\n",
    ],
)
def test_inbound_verification_keys_are_left_to_their_own_contracts(source):
    assert _p1_tier(source.format(k=_SHAPED))["tier"] == "NEEDS_CONTEXT"


def test_rebound_provider_voids_the_consumer_proof():
    source = _P1_CONSUMERS["db"].format(k=_SHAPED)
    assert _p1_tier(source + "psycopg2.connect = replacement\n")["tier"] == (
        "NEEDS_CONTEXT"
    )


def test_literal_credential_consumer_evidence_refuses_tests_and_shadowed_libraries():
    from pathlib import Path
    from types import SimpleNamespace

    from factoryline.provenance import literal_credential_consumer_evidence as proof

    source = _P1_CONSUMERS["db"].format(k=_SHAPED)
    tree = ast.parse(source)
    finding = {
        "code": "SECURITY_HARDCODED_SECRET",
        "line": 2,
        "column": 0,
        "facts": {"name": "DB_PASSWORD"},
    }

    def context(path, paths):
        index = SimpleNamespace(
            snapshots={Path(path): tree},
            validate=lambda _: True,
            relative=str,
            inventory={Path(path): "0" * 64},
        )
        aliases = {Path(path): _security_aliases(list(ast.walk(tree)))}
        return {"index": index, "paths": paths, "aliases": aliases}

    assert proof({**finding, "path": "app/db.py"}, context("app/db.py", ["app/db.py"]))
    for path in ("tests/db.py", "app/test_db.py", "app/conftest.py"):
        assert proof({**finding, "path": path}, context(path, [path])) is None
    for shadow in ("psycopg2.py", "service/psycopg2/__init__.py"):
        shadowed = context("app/db.py", ["app/db.py", shadow])
        assert proof({**finding, "path": "app/db.py"}, shadowed) is None
    assert proof({**finding, "code": "SECURITY_WEAK_HASH"}, None) is None


@pytest.mark.parametrize(
    "mutation",
    [
        # a local import supplies the name
        lambda s: s.replace(
            "def connect():\n", "def connect():\n    from vault import DB_PASSWORD\n"
        ),
        # startup overwrites the literal through ``global``
        lambda s: s
        + "\ndef init():\n    global DB_PASSWORD\n    DB_PASSWORD = load()\n",
        # an enclosing parameter supplies the name to a nested consumer
        lambda s: s.replace(
            "def connect():\n    return psycopg2",
            "def outer(DB_PASSWORD):\n    def connect():\n        return psycopg2",
        ),
        # the consumer runs in a nested scope of an otherwise clean function
        lambda s: s.replace("    return psycopg2", "    return lambda: psycopg2"),
        # the module rewrites its own namespace
        lambda s: s + "globals().update(load_settings())\n",
        # a conditional module-level rebinding
        lambda s: s + "if PRODUCTION:\n    DB_PASSWORD = load()\n",
    ],
)
def test_any_other_binding_of_the_credential_name_voids_the_proof(mutation):
    source = mutation(_P1_CONSUMERS["db"].format(k=_SHAPED))
    ast.parse(source)
    assert _p1_tier(source)["tier"] == "NEEDS_CONTEXT"


@pytest.mark.parametrize(
    "body",
    [
        # receiver replaced before login
        "    server = smtplib.SMTP_SSL('smtp.example.com', 465)\n"
        "    server = other_client()\n"
        "    server.login('a@example.com', SMTP_PASSWORD)\n",
        # construction in one branch only
        "    if tls:\n        server = smtplib.SMTP_SSL('smtp.example.com', 465)\n"
        "    server.login('a@example.com', SMTP_PASSWORD)\n",
        # login before construction
        "    server.login('a@example.com', SMTP_PASSWORD)\n"
        "    server = smtplib.SMTP_SSL('smtp.example.com', 465)\n",
        # login outside the with block that bound the client
        "    with smtplib.SMTP_SSL('smtp.example.com', 465) as server:\n        pass\n"
        "    server.login('a@example.com', SMTP_PASSWORD)\n",
        # receiver is a parameter
        "    client.login('a@example.com', SMTP_PASSWORD)\n",
    ],
)
def test_smtp_login_requires_a_single_reaching_client_binding(body):
    source = f"import smtplib\nSMTP_PASSWORD = {_SHAPED!r}\n\ndef send(client, tls):\n"
    assert _p1_tier(source + body)["tier"] == "NEEDS_CONTEXT"


def test_smtp_login_after_a_direct_client_assignment_is_supported():
    source = (
        f"import smtplib\nSMTP_PASSWORD = {_SHAPED!r}\n\ndef send():\n"
        "    server = smtplib.SMTP('smtp.example.com', 587)\n"
        "    server.starttls()\n"
        "    server.login('a@example.com', SMTP_PASSWORD)\n"
    )
    assert _p1_tier(source)["tier"] == "SUPPORTED_DEFECT"


def test_credential_used_by_a_method_of_a_module_class_is_supported():
    source = (
        f"import psycopg2\nDB_PASSWORD = {_SHAPED!r}\n\nclass Store:\n"
        "    def connect(self):\n"
        "        return psycopg2.connect(host='db', password=DB_PASSWORD)\n"
    )
    assert _p1_tier(source)["tier"] == "SUPPORTED_DEFECT"
