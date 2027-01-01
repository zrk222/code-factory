from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from base64 import urlsafe_b64decode, urlsafe_b64encode
from io import BytesIO
import json
import os
from pathlib import Path
import sqlite3
import time
from threading import Thread
from types import SimpleNamespace
from urllib.request import urlopen
from wsgiref.simple_server import make_server
from uuid import uuid4

import api.index as vercel_entrypoint
import factoryline.meta_connector_api as meta_connector_api
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from factoryline.meta_connector_api import (
    ClerkTokenError,
    ConnectorError,
    MetaConnectorAPI,
    PostgresConnection,
    StorageUnavailable,
    create_meta_connector_app_from_env,
    is_postgres,
    verify_clerk_oauth_token,
    verify_clerk_mcp_token,
)


def _claims(subject="one", tenant="team", scopes="cf.audit.read cf.audit.write"):
    now = int(time.time())
    return {
        "signature_verified": True,
        "sub": subject,
        "tenant_id": tenant,
        "scope": scopes,
        "iat": now,
        "exp": now + 600,
    }


def _app(tmp_path, claims=None):
    # All four fixture accounts must reach the ownership checks after the cutoff.
    return MetaConnectorAPI(
        str(tmp_path / "meta.sqlite"),
        lambda _: claims or _claims(),
        authorization_url="https://id.example/authorize",
        token_url="https://id.example/token",
        entitled_subjects=frozenset(
            {("team", "one"), ("team", "two"), ("team", "other"), ("other", "one")}
        ),
    )


def _cutoff_app(tmp_path, clock, claims=None, entitled=(), public_base_url=None):
    return MetaConnectorAPI(
        str(tmp_path / "meta.sqlite"),
        lambda _: claims or _claims(),
        authorization_url="https://id.example/authorize",
        token_url="https://id.example/token",
        entitled_subjects=frozenset(entitled),
        clock=lambda: clock,
        public_base_url=public_base_url,
    )


def _call(app, method, path, body=None, query="", token="test-token", muse_scope=None):
    raw = json.dumps(body).encode() if body is not None else b""
    env = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": query,
        "CONTENT_LENGTH": str(len(raw)),
        "wsgi.input": BytesIO(raw),
        "HTTP_AUTHORIZATION": f"Bearer {token}" if token else "",
    }
    if muse_scope is not None:
        env["HTTP_X_FACTORY_MUSE_SCOPE"] = muse_scope
    captured = {}

    def respond(status, headers):
        captured["status"], captured["headers"] = status, dict(headers)

    result = json.loads(b"".join(app(env, respond)))
    return captured["status"], result, captured["headers"]


def _snapshot():
    return {
        "schema": "factory.meta.audit.v1",
        "repository": "zrk222/code-factory",
        "commit_sha": "a" * 40,
        "policy_sha256": "b" * 64,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "outcomes": {
            "code_factory": "PASS",
            "forgeline": "INCOMPLETE",
            "appforge": "NOT_RUN",
            "saasforge": "NOT_RUN",
            "full_depth": "INCOMPLETE",
        },
        "findings": [
            {
                "path": "src/app.py",
                "line": 12,
                "severity": "high",
                "title": "Missing validation",
                "resolution": "Validate input and rerun test.",
                "lane": "code_factory",
            }
        ],
        "coverage": ["Python AST only; JavaScript and DAST not run"],
    }


def _mcp_call(
    app,
    method,
    params=None,
    *,
    token="test-token",
    origin=None,
    request_id=1,
    request_method="POST",
):
    payload = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        payload["params"] = params
    raw = json.dumps(payload).encode()
    env = {
        "REQUEST_METHOD": request_method,
        "PATH_INFO": "/mcp",
        "CONTENT_TYPE": "application/json",
        "CONTENT_LENGTH": str(len(raw)),
        "HTTP_ACCEPT": "application/json, text/event-stream",
        "HTTP_AUTHORIZATION": f"Bearer {token}" if token else "",
        "wsgi.input": BytesIO(raw),
    }
    if origin:
        env["HTTP_ORIGIN"] = origin
    captured = {}

    def respond(status, headers):
        captured["status"], captured["headers"] = status, dict(headers)

    data = b"".join(app(env, respond))
    return captured["status"], json.loads(data) if data else None, captured["headers"]


def test_mcp_rejects_get_before_authentication_or_body_dispatch(tmp_path, monkeypatch):
    app = _app(tmp_path)

    def unexpected(*_args, **_kwargs):
        raise AssertionError("GET must return before authentication or body parsing")

    monkeypatch.setattr(app, "_mcp_identity", unexpected)
    monkeypatch.setattr(app, "_mcp_request", unexpected)

    status, response, headers = _mcp_call(
        app, "initialize", request_method="GET", token=""
    )

    assert status == "405 Method Not Allowed"
    assert response == {"error": "POST required"}
    assert headers["Allow"] == "POST"


def test_read_only_mcp_lifecycle_and_account_boundary(tmp_path):
    owner = _app(tmp_path)
    audit_id = _call(owner, "POST", "/v1/audits", _snapshot())[1]["id"]
    status, initialized, _ = _mcp_call(
        owner,
        "initialize",
        {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        },
    )
    assert (
        status == "200 OK" and initialized["result"]["protocolVersion"] == "2025-11-25"
    )
    status, compatible, _ = _mcp_call(
        owner,
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "zapier", "version": "1"},
        },
    )
    assert (
        status == "200 OK" and compatible["result"]["protocolVersion"] == "2025-06-18"
    )
    status, tools, _ = _mcp_call(owner, "tools/list")
    assert status == "200 OK" and len(tools["result"]["tools"]) == 5
    assert all(tool["annotations"]["readOnlyHint"] for tool in tools["result"]["tools"])
    status, listed, _ = _mcp_call(
        owner, "tools/call", {"name": "list_audits", "arguments": {"limit": 1}}
    )
    assert (
        status == "200 OK"
        and listed["result"]["structuredContent"]["items"][0]["id"] == audit_id
    )
    status, coverage, _ = _mcp_call(
        owner,
        "tools/call",
        {"name": "get_coverage", "arguments": {"audit_id": audit_id}},
    )
    assert coverage["result"]["structuredContent"]["full_depth"] == "INCOMPLETE"
    other = _app(tmp_path, _claims(subject="other"))
    status, missing, _ = _mcp_call(
        other, "tools/call", {"name": "get_audit", "arguments": {"audit_id": audit_id}}
    )
    assert status == "200 OK" and missing["result"]["isError"] is True


def test_mcp_rejects_untrusted_input_and_advertises_oauth(tmp_path):
    claims = _claims()
    claims["aud"] = "https://cf.example/api/mcp"
    app = MetaConnectorAPI(
        str(tmp_path / "meta.sqlite"),
        lambda _: claims,
        authorization_url="https://clerk.example/oauth/authorize",
        token_url="https://clerk.example/oauth/token",
        public_base_url="https://cf.example/api",
        entitled_subjects=frozenset({("team", "one")}),
    )
    status, metadata, _ = _call(
        app, "GET", "/.well-known/oauth-protected-resource", token=""
    )
    assert status == "200 OK" and metadata["resource"] == "https://cf.example/api/mcp"
    assert metadata["scopes_supported"] == ["cf.audit.read"]
    assert metadata["authorization_servers"] == ["https://clerk.example"]
    status, _, headers = _mcp_call(app, "initialize", token="")
    assert (
        status == "401 Unauthorized"
        and "resource_metadata" in headers["WWW-Authenticate"]
    )
    assert (
        _mcp_call(app, "initialize", origin="https://untrusted.example")[0]
        == "403 Forbidden"
    )
    claims["aud"] = "https://different.example/mcp"
    assert _mcp_call(app, "initialize")[0] == "401 Unauthorized"
    claims["aud"] = "https://cf.example/api/mcp"
    status, result, _ = _mcp_call(
        app, "tools/call", {"name": "get_audit", "arguments": {"audit_id": "bad"}}
    )
    assert status == "200 OK" and result["result"]["isError"] is True
    status, result, _ = _mcp_call(
        app, "tools/call", {"name": "delete_audit", "arguments": {}}
    )
    assert status == "200 OK" and result["result"]["isError"] is True


def test_full_audit_resource_lifecycle(tmp_path):
    app = _app(tmp_path)
    status, created, _ = _call(app, "POST", "/v1/audits", _snapshot())
    assert status == "201 Created"
    assert created["provenance"].startswith("authenticated_submitter")
    audit_id = created["id"]
    assert len(created["snapshot_sha256"]) == 64
    status, listed, _ = _call(app, "GET", "/v1/audits")
    assert status == "200 OK" and len(listed["items"]) == 1
    status, detail, headers = _call(app, "GET", f"/v1/audits/{audit_id}")
    assert status == "200 OK" and detail["finding_count"] == 1
    assert detail["outcomes"]["full_depth"] == "INCOMPLETE"
    assert "findings" not in detail and headers["Cache-Control"] == "no-store"
    assert _call(app, "GET", f"/v1/audits/{audit_id}/findings")[1]["total"] == 1
    assert (
        _call(app, "GET", f"/v1/audits/{audit_id}/coverage")[1]["full_depth"]
        == "INCOMPLETE"
    )
    assert (
        "Validate input"
        in _call(app, "GET", f"/v1/audits/{audit_id}/repair-plan")[1]["actions"][0][
            "action"
        ]
    )
    assert _call(app, "DELETE", f"/v1/audits/{audit_id}")[0] == "200 OK"
    assert _call(app, "GET", f"/v1/audits/{audit_id}")[0] == "404 Not Found"


def test_auth_scope_and_account_revocation(tmp_path):
    app = _app(tmp_path)
    assert _call(app, "GET", "/v1/audits", token="")[0] == "401 Unauthorized"
    read_only = _app(tmp_path, _claims(scopes="cf.audit.read"))
    assert _call(read_only, "POST", "/v1/audits", _snapshot())[0] == "403 Forbidden"
    assert _call(app, "DELETE", "/v1/account")[0] == "200 OK"
    assert _call(app, "GET", "/v1/account")[1]["error"]["code"] == "ACCOUNT_REVOKED"


def test_paid_cutoff_is_default_deny_and_entitlement_is_server_scoped(
    tmp_path, monkeypatch
):
    before = _cutoff_app(
        tmp_path, datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
    )
    status, created, _ = _call(before, "POST", "/v1/audits", _snapshot())
    assert status == "201 Created"
    audit_id = created["id"]

    original_connect = meta_connector_api.connect
    connections = []

    def counted_connect(database):
        connections.append(database)
        return original_connect(database)

    monkeypatch.setattr(meta_connector_api, "connect", counted_connect)
    for cutoff in (
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        datetime(2027, 1, 1, 0, 0, 1, tzinfo=timezone.utc),
    ):
        denied = _cutoff_app(tmp_path, cutoff)
        connections.clear()
        status, result, _ = _call(denied, "GET", f"/v1/audits/{audit_id}")
        assert status == "402 Payment Required"
        assert result["error"]["code"] == "ENTITLEMENT_REQUIRED"
        assert not connections

    entitled = _cutoff_app(
        tmp_path,
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        entitled={("team", "one")},
    )
    assert _call(entitled, "GET", f"/v1/audits/{audit_id}")[0] == "200 OK"
    assert connections


def test_mcp_tool_call_is_cut_off_before_database_lookup(tmp_path, monkeypatch):
    app = _cutoff_app(tmp_path, datetime(2027, 1, 1, tzinfo=timezone.utc))
    original_connect = meta_connector_api.connect
    connections = []

    def counted_connect(database):
        connections.append(database)
        return original_connect(database)

    monkeypatch.setattr(meta_connector_api, "connect", counted_connect)
    status, result, _ = _mcp_call(
        app, "tools/call", {"name": "list_audits", "arguments": {}}
    )
    assert status == "402 Payment Required"
    assert result["error"]["code"] == "ENTITLEMENT_REQUIRED"
    assert not connections


def test_cutoff_keeps_public_metadata_and_account_erasure_available(tmp_path):
    app = _cutoff_app(
        tmp_path,
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        public_base_url="https://cf.example/api",
    )
    status, metadata, _ = _call(
        app, "GET", "/.well-known/oauth-protected-resource", token=""
    )
    assert status == "200 OK"
    assert metadata["resource"] == "https://cf.example/api/mcp"
    assert _call(app, "GET", "/openapi.json", token="")[0] == "200 OK"
    assert _call(app, "DELETE", "/v1/account")[0] == "200 OK"


def test_entitlement_allowlist_configuration_is_bounded_and_validated(tmp_path):
    config = {
        "FACTORY_META_DATABASE": str(tmp_path / "meta.sqlite"),
        "FACTORY_META_OIDC_ISSUER": "https://id.example/",
        "FACTORY_META_OIDC_AUDIENCE": "code-factory",
        "FACTORY_META_JWKS_URL": "https://id.example/jwks.json",
        "FACTORY_META_AUTHORIZATION_URL": "https://id.example/authorize",
        "FACTORY_META_TOKEN_URL": "https://id.example/token",
        "FACTORY_META_ENTITLED_SUBJECTS_JSON": '{"team":["one"]}',
    }
    app = create_meta_connector_app_from_env(config)
    assert ("team", "one") in app.entitled_subjects
    config["FACTORY_META_ENTITLED_SUBJECTS_JSON"] = '{"team":[" one "]}'
    with pytest.raises(ConnectorError) as error:
        create_meta_connector_app_from_env(config)
    assert error.value.code == "CONFIG_INVALID"


def test_revocation_between_identity_check_and_upload_still_blocks(tmp_path):
    app = _app(tmp_path)
    tenant, subject = app._identity(
        {"HTTP_AUTHORIZATION": "Bearer test-token"}, "cf.audit.write"
    )
    assert _call(app, "DELETE", "/v1/account")[0] == "200 OK"
    raw = json.dumps(_snapshot()).encode()
    environment = {"CONTENT_LENGTH": str(len(raw)), "wsgi.input": BytesIO(raw)}
    try:
        app._create_audit(tenant, subject, environment)
    except ConnectorError as exc:
        assert exc.code == "ACCOUNT_REVOKED"
    else:
        raise AssertionError("upload after unlink must be refused")


def test_signed_identities_are_not_trimmed_or_aliased(tmp_path):
    claims = _claims(subject=" one ")
    app = _app(tmp_path, claims)
    assert _call(app, "GET", "/v1/account")[1]["error"]["code"] == "TOKEN_INVALID"


def test_relink_requires_fresh_oauth_grant(tmp_path):
    app = _app(tmp_path)
    assert _call(app, "DELETE", "/v1/account")[0] == "200 OK"
    stale = _claims(scopes="cf.audit.link")
    stale["auth_time"] = stale["iat"] - 10
    assert (
        _call(_app(tmp_path, stale), "POST", "/v1/account/relink")[1]["error"]["code"]
        == "FRESH_LINK_REQUIRED"
    )
    with sqlite3.connect(tmp_path / "meta.sqlite") as db:
        revoked_at = (int(time.time()) - 5,)
        if not {"tenant", "subject", "revoked_at"} <= {
            row[1] for row in db.execute("PRAGMA table_info(meta_accounts)")
        }:
            raise AssertionError("meta_accounts is missing required columns")
        db.execute("UPDATE meta_accounts SET revoked_at=?", revoked_at)
    fresh = _claims(scopes="cf.audit.link")
    fresh["auth_time"] = fresh["iat"]
    assert (
        _call(_app(tmp_path, fresh), "POST", "/v1/account/relink")[1]["status"]
        == "linked"
    )
    assert _call(app, "GET", "/v1/account")[0] == "200 OK"


def test_tenant_and_subject_isolation(tmp_path):
    owner = _app(tmp_path)
    status, created, _ = _call(owner, "POST", "/v1/audits", _snapshot())
    assert status == "201 Created", created
    audit_id = created["id"]
    assert (
        _call(_app(tmp_path, _claims(subject="two")), "GET", f"/v1/audits/{audit_id}")[
            0
        ]
        == "404 Not Found"
    )
    assert (
        _call(_app(tmp_path, _claims(tenant="other")), "GET", f"/v1/audits/{audit_id}")[
            0
        ]
        == "404 Not Found"
    )


def test_post_cutoff_fixture_requires_the_exact_tenant_subject_pair(tmp_path):
    app = _app(tmp_path, _claims(tenant="other", subject="two"))
    app.clock = lambda: datetime(2027, 1, 1, tzinfo=timezone.utc)
    status, result, _ = _call(app, "GET", "/v1/audits")
    assert status == "402 Payment Required"
    assert result["error"]["code"] == "ENTITLEMENT_REQUIRED"


def test_rejects_stale_unbound_and_oversized_input(tmp_path):
    app = _app(tmp_path)
    stale = _snapshot()
    stale["created_at"] = "2020-01-01T00:00:00Z"
    assert (
        _call(app, "POST", "/v1/audits", stale)[1]["error"]["code"] == "STALE_SNAPSHOT"
    )
    bad = _snapshot()
    bad["findings"][0]["path"] = "../private"
    assert (
        _call(app, "POST", "/v1/audits", bad)[1]["error"]["code"] == "INVALID_FINDING"
    )
    for unsafe_path in ("C:/private/key", "https://example.com/file"):
        bad = _snapshot()
        bad["findings"][0]["path"] = unsafe_path
        assert _call(app, "POST", "/v1/audits", bad)[0] == "400 Bad Request"
    bad = _snapshot()
    bad["outcomes"].pop("full_depth")
    assert (
        _call(app, "POST", "/v1/audits", bad)[1]["error"]["code"] == "INVALID_OUTCOMES"
    )
    bad = _snapshot()
    bad["outcomes"]["full_depth"] = []
    assert _call(app, "POST", "/v1/audits", bad)[0] == "400 Bad Request"
    bad = _snapshot()
    bad["findings"][0]["title"] = "broken\ud800"
    assert _call(app, "POST", "/v1/audits", bad)[0] == "400 Bad Request"
    missing_policy = _snapshot()
    missing_policy["policy_sha256"] = None
    missing_policy["outcomes"]["code_factory"] = "INCOMPLETE"
    assert _call(app, "POST", "/v1/audits", missing_policy)[0] == "201 Created"
    missing_policy["outcomes"]["code_factory"] = "PASS"
    assert _call(app, "POST", "/v1/audits", missing_policy)[0] == "400 Bad Request"
    bad = _snapshot()
    bad["findings"][0]["resolution"] = "x" * 501
    assert _call(app, "POST", "/v1/audits", bad)[0] == "400 Bad Request"


def test_openapi_and_capability_boundary(tmp_path):
    app = _app(tmp_path)
    status, spec, _ = _call(app, "GET", "/openapi.json", token="")
    assert status == "200 OK" and spec["openapi"] == "3.1.0"
    assert (
        spec["components"]["securitySchemes"]["oauth"]["flows"]["authorizationCode"][
            "authorizationUrl"
        ]
        == "https://id.example/authorize"
    )
    caps = _call(app, "GET", "/v1/capabilities", token="")[1]
    assert "no release approval or certification" in caps["limits"]
    config = json.loads(
        (
            Path(__file__).resolve().parents[1]
            / "deploy/meta-connector/meta-onboarding.example.json"
        ).read_text()
    )
    operations = {
        operation["operationId"]
        for path in spec["paths"].values()
        for operation in path.values()
    }
    assert set(config["assistant_operations"]).issubset(operations)
    assert set(config["private_operator_operations"]).issubset(operations)
    assert not set(config["assistant_operations"]) & set(
        config["private_operator_operations"]
    )


def test_muse_discovery_is_read_only_even_when_operator_relink_enabled(tmp_path):
    app = _app(tmp_path, _claims(scopes="cf.audit.read"))
    status, schema, _ = _call(app, "GET", "/openapi/muse.json", token="")
    assert status == "200 OK"
    mapping = json.loads(
        (
            Path(__file__).resolve().parents[1]
            / "deploy/meta-connector/meta-onboarding.example.json"
        ).read_bytes()
    )
    assert mapping["openapi_url"].endswith("/openapi/muse.json")
    assert {ops["get"]["operationId"] for ops in schema["paths"].values()} == set(
        mapping["assistant_operations"]
    )
    for path, methods in schema["paths"].items():
        assert list(methods) == ["get"]
        operation = methods["get"]
        if path != "/v1/capabilities":
            assert operation["security"] == [{"oauth": ["cf.audit.read"]}]
        assert ("402" in operation["responses"]) == path.startswith("/v1/audits")
    text = json.dumps(schema)
    assert "cf.audit.write" not in text and "cf.audit.link" not in text
    assert "AuditSnapshot" not in text and "2027-01-01" in text
    assert "post" in app.openapi()["paths"]["/v1/audits"]
    assert _call(app, "DELETE", "/v1/account")[0] == "403 Forbidden"
    assert _call(app, "POST", "/v1/audits", _snapshot())[0] == "403 Forbidden"


def test_onboarding_discloses_connector_availability_and_privacy_boundary(tmp_path):
    root = Path(__file__).resolve().parents[1]
    mapping = json.loads(
        (root / "deploy/meta-connector/meta-onboarding.example.json").read_text()
    )
    availability = mapping["availability"]
    cutoff = datetime.fromisoformat(
        availability["audit_access_requires_entitlement_from"].replace("Z", "+00:00")
    )
    assert cutoff == meta_connector_api.PAID_CUTOFF
    assert (
        "No automatic paid enrollment or live connector checkout"
        in (availability["description"])
    )
    for key in ("privacy_url", "terms_url"):
        assert mapping[key] == (
            "https://cf.wizeme.app/meta-connector/" + key.removesuffix("_url") + ".html"
        )
    for page in ("index.html", "terms.html"):
        content = (root / "public/meta-connector" / page).read_text(encoding="utf-8")
        assert "January 1, 2027 at 00:00 UTC" in content
        assert "No automatic paid enrollment or live connector checkout" in content

    app = _cutoff_app(tmp_path, datetime(2026, 12, 31, tzinfo=timezone.utc))
    assert _call(app, "POST", "/v1/audits", _snapshot())[0] == "201 Created"
    assert _call(app, "DELETE", "/v1/account")[0] == "200 OK"
    with sqlite3.connect(tmp_path / "meta.sqlite") as db:
        if not {"id", "tenant", "subject", "created", "payload"} <= {
            row[1] for row in db.execute("PRAGMA table_info(meta_audits)")
        }:
            raise AssertionError("meta_audits is missing required columns")
        assert db.execute("SELECT count(*) FROM meta_audits").fetchone() == (0,)
        if not {"tenant", "subject", "revoked_at"} <= {
            row[1] for row in db.execute("PRAGMA table_info(meta_accounts)")
        }:
            raise AssertionError("meta_accounts is missing required columns")
        row = db.execute(
            "SELECT tenant, subject, revoked_at FROM meta_accounts"
        ).fetchone()
        assert row[:2] == ("team", "one") and row[2] is not None
    notice = (root / "public/meta-connector/privacy.html").read_text(encoding="utf-8")
    assert "tenant and subject identifiers and revocation timestamp" in notice
    assert "relative finding paths and line numbers" in notice


def test_documented_production_environment_accepts_non_url_audience(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(meta_connector_api, "HttpxTransport", lambda: object())
    monkeypatch.setattr(
        meta_connector_api, "JwksCache", lambda _url, _transport: object()
    )
    config = {
        "FACTORY_META_DATABASE": str(tmp_path / "meta.sqlite"),
        "FACTORY_META_OIDC_ISSUER": "https://id.example/",
        "FACTORY_META_OIDC_AUDIENCE": "code-factory-meta-connector",
        "FACTORY_META_JWKS_URL": "https://id.example/jwks.json",
        "FACTORY_META_AUTHORIZATION_URL": "https://id.example/authorize",
        "FACTORY_META_TOKEN_URL": "https://id.example/token",
    }
    assert create_meta_connector_app_from_env(config).openapi()["openapi"] == "3.1.0"
    config["FACTORY_META_TOKEN_URL"] = "http://id.example/token"
    try:
        create_meta_connector_app_from_env(config)
    except ConnectorError as exc:
        assert exc.code == "CONFIG_INVALID"
    else:
        raise AssertionError("HTTP OAuth token endpoint must be refused")


def test_real_loopback_http_serves_openapi_and_readiness(tmp_path):
    app = _app(tmp_path)
    server = make_server("127.0.0.1", 0, app)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        with urlopen(
            f"http://127.0.0.1:{server.server_port}/ready", timeout=2
        ) as response:
            assert response.status == 200
            assert json.load(response)["ok"] is True
        with urlopen(
            f"http://127.0.0.1:{server.server_port}/openapi.json", timeout=2
        ) as response:
            spec = json.load(response)
        assert (
            spec["paths"]["/v1/audits"]["post"]["requestBody"]["content"][
                "application/json"
            ]["schema"]["$ref"]
            == "#/components/schemas/AuditSnapshot"
        )
        assert (
            spec["paths"]["/v1/audits/{id}/findings"]["get"]["parameters"][0][
                "required"
            ]
            is True
        )
    finally:
        server.shutdown()
        worker.join(timeout=2)
        server.server_close()


def test_is_postgres_recognizes_only_postgres_dsns():
    assert is_postgres("postgresql://host/audit")
    assert is_postgres("postgres://host/audit")
    assert not is_postgres("/data/audit.sqlite")


def test_hosted_config_trims_terminal_newlines_only(tmp_path, monkeypatch):
    database = str(tmp_path / "audit.sqlite")
    config = {
        "FACTORY_META_DATABASE": database + "\r\n",
        "FACTORY_META_OIDC_PROVIDER": "clerk",
        "FACTORY_META_OIDC_ISSUER": "https://clerk.example",
        "FACTORY_META_AUTHORIZATION_URL": "https://clerk.example/oauth/authorize",
        "FACTORY_META_TOKEN_URL": "https://clerk.example/oauth/token",
        "FACTORY_META_CLERK_CLIENT_ID": "client",
        "FACTORY_META_CLERK_CLIENT_SECRET": "secret\n",
        "FACTORY_META_TENANT_ID": "tenant",
    }
    app = create_meta_connector_app_from_env(config)
    assert app.database == database


def test_vercel_mount_strips_only_api_prefix(monkeypatch):
    seen = []

    def connector(environ, start_response):
        seen.append((environ["PATH_INFO"], environ["QUERY_STRING"]))
        start_response("200 OK", [])
        return [b"ok"]

    monkeypatch.setattr(vercel_entrypoint, "connector_app", connector)
    for path, expected in (
        ("/api", "/"),
        ("/api/v1/audits", "/v1/audits"),
        ("/v1/audits", "/v1/audits"),
    ):
        original = {"PATH_INFO": path, "QUERY_STRING": "limit=1"}
        assert vercel_entrypoint.app(original, lambda *_: None) == [b"ok"]
        assert original["PATH_INFO"] == path
        assert seen[-1] == (expected, "limit=1")


def test_vercel_adoption_records_only_successful_audit_reads(
    tmp_path, monkeypatch, capsys
):
    core = _app(tmp_path)
    monkeypatch.setattr(vercel_entrypoint, "connector_app", core)
    app = vercel_entrypoint.app
    route = "/api/v1/audits"
    status, audit, _ = _call(app, "POST", route, _snapshot())
    assert status == "201 Created"
    audit_route = f"{route}/{audit['id']}"
    baseline = _call(app, "GET", audit_route)
    assert baseline[0] == "200 OK"
    assert capsys.readouterr().out == ""

    monkeypatch.setenv("FACTORY_META_MUSE_ADOPTION", "1")
    for path, operation in (
        (route, "list_audits"),
        (audit_route, "get_audit"),
        (f"{audit_route}/findings", "list_findings"),
        (f"{audit_route}/coverage", "get_coverage"),
        (f"{audit_route}/repair-plan", "get_repair_plan"),
    ):
        response = _call(app, "GET", path, token="fixture-token-never-log")
        assert response == _call(core, "GET", path.removeprefix("/api"))
        assert json.loads(capsys.readouterr().out) == {
            "event": "factory.meta.audit_read.v1",
            "operation": operation,
        }

    for method, path, token, expected_status in (
        ("GET", route, "", "401 Unauthorized"),
        ("GET", f"{route}/{uuid4()}", "fixture", "404 Not Found"),
        ("GET", "/api/health", "", "200 OK"),
        ("DELETE", audit_route, "fixture", "200 OK"),
    ):
        assert _call(app, method, path, token=token)[0] == expected_status
        assert capsys.readouterr().out == ""


def test_vercel_adoption_log_failure_preserves_the_read(tmp_path, monkeypatch):
    monkeypatch.setattr(vercel_entrypoint, "connector_app", _app(tmp_path))
    monkeypatch.setenv("FACTORY_META_MUSE_ADOPTION", "1")

    def fail_to_log(*args, **kwargs):
        raise OSError("fixture log unavailable")

    monkeypatch.setattr(vercel_entrypoint, "print", fail_to_log, raising=False)
    assert _call(vercel_entrypoint.app, "GET", "/api/v1/audits")[0] == "200 OK"


def _muse_json(root, name, value):
    from hashlib import sha256

    raw = json.dumps(value).encode()
    (root / name).write_bytes(raw)
    return {"path": name, "sha256": sha256(raw).hexdigest()}


def _muse_scope_fixture(root, monkeypatch):
    from factoryline import canonical_sha
    from factoryline.enterprise_receipts import generate_key_material
    from factoryline.meta_connector_api import SCOPE_SCHEMA, audit_read_target

    generate_key_material(
        out_dir=root,
        keyid="muse-connector",
        identity="code-factory-muse-connector",
        issuer="code-factory",
    )
    trust = json.loads((root / "trust-root.json").read_bytes())
    trust["keys"][0]["roles"] = ["muse-read"]
    policy = "a" * 64
    monkeypatch.setenv("FACTORY_META_MUSE_POLICY_SHA256", policy)
    monkeypatch.setenv(
        "FACTORY_META_MUSE_RECEIPT_KEY_FILE", str(root / "muse-connector.private.pem")
    )
    operation, target = audit_read_target("/v1/audits")
    return _muse_json(
        root,
        "scope.json",
        {
            "schema": SCOPE_SCHEMA,
            "account_sha256": canonical_sha(["factory.muse.account.v1", "team", "one"]),
            "policy_sha256": policy,
            "feature": "audit",
            "source_commit": "a" * 40,
            "trust_root": _muse_json(root, "trust-root.json", trust),
            "required": [
                {
                    "operation": operation,
                    "object_sha256": target,
                    "page_sha256": canonical_sha([0, 20]),
                }
            ],
        },
    )


def _muse_proof_scope(root, legacy_scope):
    from factoryline import canonical_sha
    from factoryline.meta_connector_api import (
        EXPECTED_OUTPUT_SCHEMA,
        PROOF_SCOPE_SCHEMA,
    )

    scope = json.loads((root / legacy_scope["path"]).read_bytes())
    expected = {
        "schema": EXPECTED_OUTPUT_SCHEMA,
        "required": [
            {
                **scope["required"][0],
                "payload_sha256": canonical_sha(
                    {"items": [], "offset": 0, "limit": 20}
                ),
            }
        ],
    }
    scope["expected"] = _muse_json(root, "expected.json", expected)
    scope["schema"] = PROOF_SCOPE_SCHEMA
    return _muse_json(root, "proof-scope.json", scope)


def test_muse_prove_rejects_missing_mismatched_and_conflicting_output(
    tmp_path, monkeypatch
):
    from factoryline import canonical_sha
    from factoryline.meta_connector_api import (
        audit_read_target,
        seal_muse_read,
        verify_muse_scope,
    )

    legacy = _muse_scope_fixture(tmp_path, monkeypatch)
    scope = _muse_proof_scope(tmp_path, legacy)
    app = _app(tmp_path)
    _, _, headers = _call(app, "GET", "/v1/audits", muse_scope=scope["sha256"])
    matching = json.loads(headers["X-Factory-Muse-Receipt"])
    differing = seal_muse_read(
        audit_read_target("/v1/audits"),
        ["team", "one"],
        scope["sha256"],
        {"items": ["private-data"], "offset": 0, "limit": 20},
        datetime.now(timezone.utc),
    )
    for receipts, covered, mismatched, conflicting in (
        ([matching, matching], 1, 0, 0),
        ([], 0, 0, 0),
        ([differing], 0, 1, 0),
        ([matching, differing], 0, 1, 1),
        ([{**matching, "signatures": [None]}], 0, 0, 0),
    ):
        bundle = _muse_json(tmp_path, "receipts.json", receipts)
        proof = verify_muse_scope(tmp_path, scope, bundle, require_expected=True)
        assert proof["state"] == ("COMPLETE" if covered else "INCOMPLETE")
        assert (proof["covered"], proof["mismatched"], proof["conflicting"]) == (
            covered,
            mismatched,
            conflicting,
        )
        assert proof["schema"] == "factory.muse.proof.v1"
        assert proof["scope_sha256"] == scope["sha256"]
        assert proof["evidence_sha256"] == bundle["sha256"]
        assert (
            proof["expected_sha256"]
            == json.loads((tmp_path / scope["path"]).read_bytes())["expected"]["sha256"]
        )
        assert "private-data" not in json.dumps(proof)
        proof_sha256 = proof.pop("proof_sha256")
        assert proof_sha256 == canonical_sha(proof)

    with pytest.raises(ValueError, match="requires a proof scope"):
        verify_muse_scope(tmp_path, legacy, bundle, require_expected=True)

    (tmp_path / "expected.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="input digest or size"):
        verify_muse_scope(tmp_path, scope, bundle, require_expected=True)


@pytest.mark.parametrize("mutation", ["missing", "duplicate", "different-target"])
def test_muse_prove_rejects_incomplete_expected_manifests(
    tmp_path, monkeypatch, mutation
):
    from factoryline.meta_connector_api import verify_muse_scope

    legacy = _muse_scope_fixture(tmp_path, monkeypatch)
    scope_ref = _muse_proof_scope(tmp_path, legacy)
    scope = json.loads((tmp_path / scope_ref["path"]).read_bytes())
    expected = json.loads((tmp_path / "expected.json").read_bytes())
    if mutation == "missing":
        expected["required"] = []
    elif mutation == "duplicate":
        expected["required"] *= 2
        scope["required"].append({**scope["required"][0], "page_sha256": "b" * 64})
    else:
        expected["required"][0]["page_sha256"] = "b" * 64
    scope["expected"] = _muse_json(tmp_path, "expected.json", expected)
    scope_ref = _muse_json(tmp_path, "proof-scope.json", scope)
    bundle = _muse_json(tmp_path, "receipts.json", [])
    with pytest.raises(ValueError, match="cover the declared reads"):
        verify_muse_scope(tmp_path, scope_ref, bundle, require_expected=True)


def test_muse_signed_read_bound_to_scope_account_payload_and_expiry(
    tmp_path, monkeypatch
):
    from datetime import timedelta

    from factoryline import canonical_sha
    from factoryline.meta_connector_api import verify_muse_scope

    scope = _muse_scope_fixture(tmp_path, monkeypatch)
    app = _app(tmp_path)
    pem = (tmp_path / "muse-connector.private.pem").read_text(encoding="ascii")
    monkeypatch.delenv("FACTORY_META_MUSE_RECEIPT_KEY_FILE")
    monkeypatch.setenv("FACTORY_META_MUSE_RECEIPT_KEY_PEM", pem)
    status, body, headers = _call(app, "GET", "/v1/audits", muse_scope=scope["sha256"])
    assert status == "200 OK"
    envelope = json.loads(headers["X-Factory-Muse-Receipt"])
    payload = json.loads(urlsafe_b64decode(envelope["payload"] + "==="))
    assert payload["payload_sha256"] == canonical_sha(body)
    assert "one" not in payload.values()
    assert "test-token" not in json.dumps(payload)
    assert headers["Cache-Control"] == "no-store"

    bundle = _muse_json(tmp_path, "receipts.json", [envelope, envelope])
    coverage = verify_muse_scope(tmp_path, scope, bundle)
    assert coverage["state"] == "COMPLETE"
    assert coverage["verified_unique_receipts"] == 1
    future = datetime.fromisoformat(payload["observed_at"]) + timedelta(days=7)
    assert (
        verify_muse_scope(tmp_path, scope, bundle, now=future)["state"] == "INCOMPLETE"
    )

    tampered = {**envelope, "payload_sha256": "b" * 64}
    bundle = _muse_json(tmp_path, "receipts.json", [tampered])
    assert verify_muse_scope(tmp_path, scope, bundle)["covered"] == 0
    for query, covered in (("offset=0&limit=20", 1), ("offset=1", 0), ("limit=3", 0)):
        _, _, response = _call(
            app, "GET", "/v1/audits", query=query, muse_scope=scope["sha256"]
        )
        bundle = _muse_json(
            tmp_path, "receipts.json", [json.loads(response["X-Factory-Muse-Receipt"])]
        )
        assert verify_muse_scope(tmp_path, scope, bundle)["covered"] == covered
    for malformed in (None, {**envelope, "signatures": [None]}):
        bundle = _muse_json(tmp_path, "receipts.json", [malformed])
        assert verify_muse_scope(tmp_path, scope, bundle)["state"] == "INCOMPLETE"


def test_muse_denied_excluded_and_unconfigured_reads_do_not_receive_proof(
    tmp_path, monkeypatch
):
    scope = _muse_scope_fixture(tmp_path, monkeypatch)
    app = _app(tmp_path)
    for method, path, token, digest, expected in (
        ("GET", "/v1/audits", "", scope["sha256"], "401 Unauthorized"),
        ("GET", "/health", "test", scope["sha256"], "400 Bad Request"),
        ("GET", "/v1/audits", "test", "invalid", "400 Bad Request"),
        ("POST", "/v1/audits", "test", scope["sha256"], "400 Bad Request"),
    ):
        status, _, headers = _call(app, method, path, token=token, muse_scope=digest)
        assert status == expected
        assert "X-Factory-Muse-Receipt" not in headers
    pem = (tmp_path / "muse-connector.private.pem").read_text(encoding="ascii")
    monkeypatch.setenv("FACTORY_META_MUSE_RECEIPT_KEY_PEM", pem)
    status, _, headers = _call(app, "GET", "/v1/audits", muse_scope=scope["sha256"])
    assert status == "503 Service Unavailable"
    assert "X-Factory-Muse-Receipt" not in headers

    monkeypatch.delenv("FACTORY_META_MUSE_RECEIPT_KEY_PEM")
    monkeypatch.delenv("FACTORY_META_MUSE_RECEIPT_KEY_FILE")
    status, _, headers = _call(app, "GET", "/v1/audits", muse_scope=scope["sha256"])
    assert status == "503 Service Unavailable"
    assert "X-Factory-Muse-Receipt" not in headers
    assert _call(app, "GET", "/v1/audits")[0] == "200 OK"


@pytest.mark.parametrize("target", [("delete_audit", "a" * 64), ("get_audit", "bad")])
def test_muse_signer_rejects_non_read_and_unbound_targets(
    tmp_path, monkeypatch, target
):
    from factoryline.meta_connector_api import seal_muse_read

    scope = _muse_scope_fixture(tmp_path, monkeypatch)
    with pytest.raises(ValueError):
        seal_muse_read(
            target, ["team", "one"], scope["sha256"], {}, datetime.now(timezone.utc)
        )


@pytest.mark.parametrize("muse_cmd", ["status", "prove"])
def test_muse_release_gate_rejects_cross_account_and_missing_reads(
    tmp_path, monkeypatch, capsys, muse_cmd
):
    from unittest.mock import Mock

    from factoryline import canonical_sha
    from factoryline.assembly import _AssemblyStage, _assembly_release_evidence_blocked
    from factoryline.cli import main
    from factoryline.release_contract import verify_release_contract
    from test_continuation import _release_contract_fixture

    scope = _muse_scope_fixture(tmp_path, monkeypatch)
    if muse_cmd == "prove":
        scope = _muse_proof_scope(tmp_path, scope)
    stage = "muse:scope"
    contract, policy = _release_contract_fixture(tmp_path, "audit", [stage])
    core = {key: value for key, value in policy.items() if key != "policy_digest"}
    core["candidate"] = {"source_commit": "a" * 40, "source_version": "1.0.0"}
    monkeypatch.setenv("FACTORY_MUSE_RELEASE_SCOPE_SHA256", scope["sha256"])
    for subject, expected in (("other", "INCOMPLETE"), ("one", "COMPLETE")):
        app = _app(tmp_path, _claims(subject=subject))
        _, _, headers = _call(app, "GET", "/v1/audits", muse_scope=scope["sha256"])
        bundle = _muse_json(
            tmp_path, "receipts.json", [json.loads(headers["X-Factory-Muse-Receipt"])]
        )
        core["evidence"] = {stage: {"scope": scope, "receipts": bundle}}
        contract.write_text(json.dumps({**core, "policy_digest": canonical_sha(core)}))
        result = verify_release_contract(tmp_path, "audit", contract, {stage})
        assert result["ok"] == (expected == "COMPLETE")
        exit_code = main(
            [
                "muse",
                muse_cmd,
                "--root",
                str(tmp_path),
                "--scope",
                scope["path"],
                "--scope-sha256",
                scope["sha256"],
                "--receipts",
                bundle["path"],
                "--receipts-sha256",
                bundle["sha256"],
                "--json",
            ]
        )
        assert exit_code == (0 if expected == "COMPLETE" else 2)
        assert json.loads(capsys.readouterr().out)["state"] == expected

    contract_bundle = tmp_path / bundle["path"]
    monkeypatch.setenv("FACTORY_MUSE_RELEASE_SCOPE_SHA256", "d" * 64)
    assert verify_release_contract(tmp_path, "audit", contract, {stage})["marker"] == (
        "MUSE_SCOPE_UNTRUSTED"
    )
    monkeypatch.setenv("FACTORY_MUSE_RELEASE_SCOPE_SHA256", scope["sha256"])
    core["candidate"]["source_commit"] = "b" * 40
    contract.write_text(json.dumps({**core, "policy_digest": canonical_sha(core)}))
    assert verify_release_contract(tmp_path, "audit", contract, {stage})["marker"] == (
        "MUSE_SCOPE_CANDIDATE_MISMATCH"
    )
    core["candidate"]["source_commit"] = "a" * 40
    digest = canonical_sha(core)
    contract.write_text(json.dumps({**core, "policy_digest": digest}))
    ship = _AssemblyStage(
        "forgeline",
        "forge",
        ["ship", "audit"],
        "ship",
        "forgeline:ship",
        True,
        True,
        contract,
        digest,
    )
    report = {"stages": []}
    assert not _assembly_release_evidence_blocked(
        tmp_path, "audit", ship, report, Mock()
    )
    contract_bundle.write_text("[]")
    assert _assembly_release_evidence_blocked(tmp_path, "audit", ship, report, Mock())
    assert report["stages"][0]["marker"] == "MUSE_SCOPE_INVALID"


def test_retention_purges_expired_rows_without_new_upload(tmp_path):
    database = str(tmp_path / "retention.sqlite")
    api = MetaConnectorAPI(
        database,
        lambda _: {},
        authorization_url="https://id.example/authorize",
        token_url="https://id.example/token",
    )
    now = int(time.time())
    with sqlite3.connect(database) as db:
        if not {"id", "tenant", "subject", "created", "payload"} <= {
            row[1] for row in db.execute("PRAGMA table_info(meta_audits)")
        }:
            raise AssertionError("meta_audits is missing required columns")
        for row in [
            ("old", "t", "s", now - 8 * 86400, "{}"),
            ("new", "t", "s", now, "{}"),
        ]:
            db.execute(
                "INSERT INTO meta_audits(id,tenant,subject,created,payload) VALUES(?,?,?,?,?)",
                row,
            )
    assert api.purge_expired() == 1
    with sqlite3.connect(database) as db:
        if not {"id", "tenant", "subject", "created", "payload"} <= {
            row[1] for row in db.execute("PRAGMA table_info(meta_audits)")
        }:
            raise AssertionError("meta_audits is missing required columns")
        assert db.execute("SELECT id FROM meta_audits").fetchall() == [("new",)]


def test_vercel_retention_requires_configured_cron_secret(monkeypatch):
    class Stub:
        def purge_expired(self):
            return 3

    monkeypatch.setattr(vercel_entrypoint, "get_meta_connector_app", Stub)
    secret = "s" * 40
    monkeypatch.setenv("CRON_SECRET", secret)

    def request(token, method="GET"):
        status = {}
        body = vercel_entrypoint.app(
            {
                "PATH_INFO": "/api/internal/retention",
                "REQUEST_METHOD": method,
                "HTTP_AUTHORIZATION": token,
            },
            lambda code, _headers: status.setdefault("code", code),
        )
        return status["code"], json.loads(body[0])

    assert request("Bearer wrong")[0] == "401 Unauthorized"
    assert request(f"Bearer {secret}") == (
        "200 OK",
        {"schema": "factory.meta.retention.v1", "deleted": 3},
    )
    assert request(f"Bearer {secret}", method="POST")[0] == "404 Not Found"
    monkeypatch.setenv("CRON_SECRET", "short")
    assert request("Bearer short")[0] == "401 Unauthorized"
    monkeypatch.delenv("CRON_SECRET")
    assert request(f"Bearer {secret}")[0] == "401 Unauthorized"


def test_openapi_uses_configured_public_base_url(tmp_path):
    app = MetaConnectorAPI(
        str(tmp_path / "audit.sqlite"),
        lambda _: {},
        authorization_url="https://id.example/authorize",
        token_url="https://id.example/token",
        public_base_url="https://wizeme.app/integrations/code-factory",
    )
    assert app.openapi()["servers"] == [
        {"url": "https://wizeme.app/integrations/code-factory"}
    ]


def _postgres_fixture_ddl(db, statement, parameters):
    if type(db) is not sqlite3.Connection:
        raise TypeError("native SQLite fixture required")
    accounts = "CREATE TABLE IF NOT EXISTS meta_accounts (tenant TEXT NOT NULL, subject TEXT NOT NULL, revoked_at INTEGER, PRIMARY KEY (tenant, subject))"
    audits = "CREATE TABLE IF NOT EXISTS meta_audits (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, subject TEXT NOT NULL, created INTEGER NOT NULL, payload TEXT NOT NULL)"
    if statement == accounts:
        return db.execute(accounts, parameters)
    if statement == audits:
        return db.execute(audits, parameters)
    if not {"id", "tenant", "subject", "created", "payload"} <= {
        row[1] for row in db.execute("PRAGMA table_info(meta_audits)")
    }:
        raise AssertionError("missing audit schema")
    owner = "CREATE INDEX IF NOT EXISTS meta_audits_owner ON meta_audits(tenant, subject, created)"
    expiry = "CREATE INDEX IF NOT EXISTS meta_audits_expiry ON meta_audits(created)"
    if statement == owner:
        return db.execute(owner, parameters)
    if statement == expiry:
        return db.execute(expiry, parameters)
    return None


def _postgres_fixture_query(db, statement, parameters):
    """Replay only the connector's expected PostgreSQL shapes on native SQLite."""
    if type(db) is not sqlite3.Connection:
        raise TypeError("native SQLite fixture required")
    if not {"tenant", "subject", "revoked_at"} <= {
        row[1] for row in db.execute("PRAGMA table_info(meta_accounts)")
    }:
        raise AssertionError("missing account schema")
    if not {"id", "tenant", "subject", "created", "payload"} <= {
        row[1] for row in db.execute("PRAGMA table_info(meta_audits)")
    }:
        raise AssertionError("missing audit schema")
    lookup = "SELECT revoked_at FROM meta_accounts WHERE tenant=? AND subject=?"
    pg_lookup = lookup.replace("?", "%s")
    if statement in (pg_lookup, pg_lookup + " FOR UPDATE"):
        return db.execute(lookup, parameters)
    register = "INSERT INTO meta_accounts(tenant, subject) VALUES (?,?) ON CONFLICT(tenant,subject) DO NOTHING"
    if statement == register.replace("?", "%s"):
        return db.execute(register, parameters)
    purge = "DELETE FROM meta_audits WHERE created<?"
    if statement == purge.replace("?", "%s"):
        return db.execute(purge, parameters)
    count = "SELECT COUNT(*) FROM meta_audits WHERE tenant=? AND subject=?"
    if statement == count.replace("?", "%s"):
        return db.execute(count, parameters)
    insert = "INSERT INTO meta_audits VALUES (?,?,?,?,?)"
    if statement == insert.replace("?", "%s"):
        return db.execute(insert, parameters)
    listing = "SELECT id,payload FROM meta_audits WHERE tenant=? AND subject=? AND created>=? ORDER BY created DESC,id DESC LIMIT ? OFFSET ?"
    if statement == listing.replace("?", "%s"):
        return db.execute(listing, parameters)
    raise AssertionError("unexpected SQL in PostgreSQL adapter fixture")


@pytest.fixture
def replay_db():
    with closing(sqlite3.connect(":memory:")) as database:
        yield database


def test_postgres_adapter_keeps_audits_across_stateless_instances(
    tmp_path, monkeypatch, replay_db
):
    """Replay translated statements offline without substituting a native driver."""
    database = tmp_path / "pg-dialect.sqlite"
    statements = []

    # Observe actual connector statements, exercise the PG translator separately.
    # The native PostgreSQL integration runs with FACTORY_META_TEST_DATABASE.
    original = meta_connector_api._ConnectorSession.execute

    def observe(self, statement, parameters=()):
        if statement != "BEGIN IMMEDIATE":
            statements.append(
                (meta_connector_api._postgres_statement(statement), parameters)
            )
        return original(self, statement, parameters)

    monkeypatch.setattr(meta_connector_api._ConnectorSession, "execute", observe)
    now = int(time.time())
    claims = {
        "signature_verified": True,
        "tenant_id": "code-factory",
        "sub": "owner",
        "iat": now,
        "exp": now + 600,
        "scope": "cf.audit.read cf.audit.write",
    }

    def create():
        return MetaConnectorAPI(
            os.getenv("FACTORY_META_TEST_DATABASE") or str(database),
            lambda _token: claims,
            authorization_url="https://id.example/authorize",
            token_url="https://id.example/token",
            entitled_subjects=frozenset({("code-factory", "owner")}),
        )

    def call(app, method, path, payload=None):
        raw = json.dumps(payload).encode() if payload is not None else b""
        state = {}

        def respond(status, _headers):
            state["status"] = status

        result = app(
            {
                "REQUEST_METHOD": method,
                "PATH_INFO": path,
                "CONTENT_LENGTH": str(len(raw)),
                "wsgi.input": BytesIO(raw),
                "HTTP_AUTHORIZATION": "Bearer test",
            },
            respond,
        )
        return state["status"], json.loads(b"".join(result))

    snapshot = {
        "schema": "factory.meta.audit.v1",
        "repository": "zrk222/code-factory",
        "commit_sha": "a" * 40,
        "policy_sha256": "b" * 64,
        "created_at": "2026-09-27T00:00:00Z",
        "outcomes": {
            "code_factory": "PASS",
            "forgeline": "NOT_RUN",
            "appforge": "NOT_RUN",
            "saasforge": "NOT_RUN",
            "full_depth": "INCOMPLETE",
        },
        "findings": [],
        "coverage": ["Only submitted summary is available"],
    }
    # The submitted timestamp must be inside the service's retention window.
    from datetime import datetime, timezone

    snapshot["created_at"] = datetime.now(timezone.utc).isoformat()
    status, created = call(create(), "POST", "/v1/audits", snapshot)
    assert status == "201 Created", created
    status, listed = call(create(), "GET", "/v1/audits")
    assert status == "200 OK" and listed["items"][0]["id"] == created["id"]
    if os.getenv("FACTORY_META_TEST_DATABASE"):
        assert any("FOR UPDATE" in sql for sql, _ in statements)
    assert any("%s" in sql for sql, _ in statements)
    for sql, params in statements:
        if _postgres_fixture_ddl(replay_db, sql, params) is None:
            _postgres_fixture_query(replay_db, sql, params)
    _postgres_fixture_query(
        replay_db,
        "SELECT revoked_at FROM meta_accounts WHERE tenant=%s AND subject=%s FOR UPDATE",
        ("code-factory", "owner"),
    )
    for invalid in ("DELETE FROM meta_audits", "SELECT 1 FOR UPDATE"):
        with pytest.raises(AssertionError, match="unexpected SQL"):
            _postgres_fixture_query(replay_db, invalid, ())
    with pytest.raises(TypeError, match="native SQLite"):
        _postgres_fixture_query(object(), "SELECT 1", ())


def test_connector_checked_connection_refuses_inactive_and_substituted_handles(
    tmp_path, monkeypatch
):
    guard = meta_connector_api.checked_connection
    session = meta_connector_api._connector_session
    path = str(tmp_path / "isolation.db")
    with pytest.raises(StorageUnavailable):
        guard(object())
    with session(path) as first:
        assert guard(first) is first
        with session(path) as other:
            assert guard(other) is other
            with pytest.raises(StorageUnavailable):
                guard(first)
        for value in ([], {"tenant": "x"}, (object(),), (), ("one", "two")):
            with pytest.raises(StorageUnavailable):
                meta_connector_api._check_parameters("SELECT ?", value)
        first.connection.isolation_level = None
        with pytest.raises(StorageUnavailable):
            guard(first)
    with pytest.raises(StorageUnavailable):
        guard(first)
    with monkeypatch.context() as context:
        substitute = SimpleNamespace(
            Connection=sqlite3.Connection,
            connect=lambda *a, **kw: pytest.fail("unexpected dispatch"),
        )
        context.setattr(meta_connector_api, "sqlite3", substitute)
        with pytest.raises(StorageUnavailable, match="SQLite adapter"), session(path):
            pytest.fail("substituted connection must not be used")
    import psycopg

    called = []
    monkeypatch.setattr(psycopg, "connect", lambda *a, **kw: called.append(1))
    with pytest.raises(StorageUnavailable):
        PostgresConnection("postgresql://example.invalid/test")
    assert not called


def test_postgres_connection_errors_do_not_expose_dsn(monkeypatch):
    import psycopg

    def fail(*_args, **_kwargs):
        raise RuntimeError("postgresql://secret:password@provider.example/db")

    monkeypatch.setattr(psycopg, "connect", fail)
    try:
        PostgresConnection("postgresql://secret:password@provider.example/db")
    except StorageUnavailable as exc:
        assert "secret" not in str(exc)
    else:
        raise AssertionError("broken storage must fail closed")


def test_vercel_rejects_ephemeral_sqlite_even_with_identity_configured(tmp_path):
    config = {
        "VERCEL": "1",
        "FACTORY_META_DATABASE": str(tmp_path / "ephemeral.sqlite"),
        "FACTORY_META_OIDC_ISSUER": "https://id.example/",
        "FACTORY_META_OIDC_AUDIENCE": "code-factory",
        "FACTORY_META_JWKS_URL": "https://id.example/jwks.json",
        "FACTORY_META_AUTHORIZATION_URL": "https://id.example/authorize",
        "FACTORY_META_TOKEN_URL": "https://id.example/token",
    }
    try:
        create_meta_connector_app_from_env(config)
    except ConnectorError as exc:
        assert exc.code == "CONFIG_INVALID"
    else:
        raise AssertionError("stateless storage must fail closed")


def test_dedicated_clerk_profile_accepts_one_day_scoped_token(tmp_path):
    now = int(time.time())
    claims = {
        "signature_verified": True,
        "sub": "clerk-user",
        "iat": now,
        "exp": now + 86_400,
        "scope": "cf.audit.read",
    }
    app = MetaConnectorAPI(
        str(tmp_path / "clerk.sqlite"),
        lambda _token: claims,
        authorization_url="https://id.example/authorize",
        token_url="https://id.example/token",
        fixed_tenant="code-factory",
        max_token_seconds=86_400,
    )
    state = {}

    def respond(status, _headers):
        state["status"] = status

    result = app(
        {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/v1/account",
            "HTTP_AUTHORIZATION": "Bearer test",
        },
        respond,
    )
    assert state["status"] == "200 OK"
    assert json.loads(b"".join(result))["tenant_id"] == "code-factory"


def test_clerk_profile_rejects_cross_tenant_claim(tmp_path):
    now = int(time.time())
    app = MetaConnectorAPI(
        str(tmp_path / "clerk.sqlite"),
        lambda _token: {
            "signature_verified": True,
            "tenant_id": "other",
            "sub": "clerk-user",
            "iat": now,
            "exp": now + 86_400,
            "scope": "cf.audit.read",
        },
        authorization_url="https://id.example/authorize",
        token_url="https://id.example/token",
        fixed_tenant="code-factory",
        max_token_seconds=86_400,
    )
    status = {}
    app(
        {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/v1/account",
            "HTTP_AUTHORIZATION": "Bearer test",
        },
        lambda code, _headers: status.setdefault("code", code),
    )
    assert status["code"] == "401 Unauthorized"


def test_clerk_profile_requires_dedicated_tenant_and_valid_public_url(tmp_path):
    config = {
        "FACTORY_META_DATABASE": str(tmp_path / "clerk.sqlite"),
        "FACTORY_META_OIDC_ISSUER": "https://id.example/",
        "FACTORY_META_OIDC_AUDIENCE": "code-factory",
        "FACTORY_META_JWKS_URL": "https://id.example/jwks.json",
        "FACTORY_META_AUTHORIZATION_URL": "https://id.example/authorize",
        "FACTORY_META_TOKEN_URL": "https://id.example/token",
        "FACTORY_META_OIDC_PROVIDER": "clerk",
        "FACTORY_META_CLERK_CLIENT_ID": "client-id",
        "FACTORY_META_CLERK_CLIENT_SECRET": "client-secret",
    }
    try:
        create_meta_connector_app_from_env(config)
    except ConnectorError as exc:
        assert exc.code == "CONFIG_INVALID"
    else:
        raise AssertionError("Clerk must be bound to a dedicated tenant")
    config["FACTORY_META_TENANT_ID"] = "code-factory"
    unbound = create_meta_connector_app_from_env(config)
    assert _mcp_call(unbound, "initialize")[0] == "401 Unauthorized"
    config["FACTORY_META_PUBLIC_BASE_URL"] = "https://user:pass@cf.wizeme.app/api"
    try:
        create_meta_connector_app_from_env(config)
    except ConnectorError as exc:
        assert exc.code == "CONFIG_INVALID"
    else:
        raise AssertionError("public URL must not contain credentials")


def _clerk_test_signer():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()

    def encode(value):
        return urlsafe_b64encode(value).rstrip(b"=").decode()

    def integer(value):
        return encode(value.to_bytes((value.bit_length() + 7) // 8, "big"))

    jwks = {
        "keys": [
            {
                "kid": "test",
                "kty": "RSA",
                "use": "sig",
                "n": integer(numbers.n),
                "e": integer(numbers.e),
            }
        ]
    }
    now = int(time.time())
    claims = {
        "iss": "https://clerk.example",
        "aud": "https://cf.example/api/mcp",
        "sub": "user_123",
        "client_id": "dynamically-registered-client",
        "scope": "cf.audit.read offline_access",
        "iat": now,
        "exp": now + 86400,
    }

    def token(payload):
        header = encode(json.dumps({"alg": "RS256", "kid": "test"}).encode())
        body = encode(json.dumps(payload).encode())
        signature = key.sign(
            f"{header}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256()
        )
        return f"{header}.{body}.{encode(signature)}"

    return jwks, claims, token


@pytest.mark.parametrize(
    "fixed", [False, True], ids=["distinct-tenants", "fixed-tenant"]
)
def test_authenticated_account_matrix(tmp_path, fixed):
    """Exercise the real auth verifier and storage with isolated synthetic subjects."""
    database = os.environ.get("FACTORY_META_TEST_DATABASE") or str(tmp_path / "pair.db")
    if os.environ.get("FACTORY_META_TEST_DATABASE"):
        assert is_postgres(database)
    jwks, claims, sign = _clerk_test_signer()
    namespace = uuid4().hex
    owners = [
        (namespace, "a"),
        (namespace if fixed else namespace + "-two", "b" if fixed else "a"),
    ]

    def verify(token):
        return verify_clerk_mcp_token(token, jwks, claims["iss"], claims["aud"])

    def connect():
        return MetaConnectorAPI(
            database,
            verify,
            authorization_url="https://id.example/authorize",
            token_url="https://id.example/token",
            fixed_tenant=namespace if fixed else None,
            entitled_subjects=frozenset(owners),
        )

    def issue(identity, scope="cf.audit.read"):
        tenant, subject = identity
        payload = {**claims, "sub": subject, "scope": scope, "exp": claims["iat"] + 600}
        if not fixed:
            payload["tenant_id"] = tenant
        return sign(payload)

    app = connect()
    writers = [issue(owner, "cf.audit.read cf.audit.write") for owner in owners]
    ids = []
    try:
        for i, writer in enumerate(writers):
            snapshot = {**_snapshot(), "commit_sha": "ab"[i] * 40}
            status, body, _ = _call(app, "POST", "/v1/audits", snapshot, token=writer)
            assert status == "201 Created"
            ids.append(body["id"])
        assert len(set(ids)) == 2
        for i, owner in enumerate(owners):
            _assert_read_boundary(connect(), issue(owner), ids[i], ids[1 - i])
        if fixed:
            wrong = sign(
                {
                    **claims,
                    "tenant_id": namespace + "-wrong",
                    "exp": claims["iat"] + 600,
                }
            )
            assert _mcp_call(app, "tools/list", token=wrong)[0] == "401 Unauthorized"
    finally:
        for writer in writers:
            assert _call(app, "DELETE", "/v1/account", token=writer)[0] == "200 OK"


def _assert_read_boundary(app, token, own, other):
    def read(path):
        return _call(app, "GET", "/v1/audits" + path, token=token)[:2]

    def rpc(name, params):
        status, body, _ = _mcp_call(
            app, "tools/call", {"name": name, "arguments": params}, token=token
        )
        assert status == "200 OK"
        return body["result"]

    listed = read("")[1]
    assert [row["id"] for row in listed["items"]] == [own]
    assert rpc("list_audits", {})["structuredContent"]["items"] == listed["items"]
    for suffix, tool in (
        ("", "get_audit"),
        ("/findings", "get_findings"),
        ("/coverage", "get_coverage"),
        ("/repair-plan", "get_repair_plan"),
    ):
        status, allowed = read("/" + own + suffix)
        assert status == "200 OK"
        assert rpc(tool, {"audit_id": own})["structuredContent"] == allowed
        status, denied = read("/" + other + suffix)
        assert status == "404 Not Found" and denied["error"]["code"] == "NOT_FOUND"
        assert rpc(tool, {"audit_id": other}) == {
            "isError": True,
            "content": [{"type": "text", "text": "audit not found"}],
        }
    assert _call(app, "DELETE", "/v1/audits/" + own, token=token)[0] == "403 Forbidden"
    assert read("/" + own)[0] == "200 OK"


def test_clerk_mcp_jwt_requires_valid_resource_signature_and_read_scope():
    jwks, claims, token = _clerk_test_signer()
    valid = token(claims)
    assert (
        verify_clerk_mcp_token(valid, jwks, claims["iss"], claims["aud"])["sub"]
        == "user_123"
    )
    prefix, signature = valid.rsplit(".", 1)
    bad_signature = prefix + "." + ("A" if signature[0] != "A" else "B") + signature[1:]
    for invalid in (
        bad_signature,
        token({**claims, "aud": "https://other.example/mcp"}),
        token({**claims, "scope": "cf.audit.write"}),
        token({**claims, "exp": claims["iat"] - 10_000}),
    ):
        with pytest.raises(ClerkTokenError):
            verify_clerk_mcp_token(invalid, jwks, claims["iss"], claims["aud"])


def test_clerk_profile_does_not_advertise_or_allow_unprovable_relink(tmp_path):
    config = {
        "FACTORY_META_DATABASE": str(tmp_path / "clerk.sqlite"),
        "FACTORY_META_OIDC_ISSUER": "https://id.example/",
        "FACTORY_META_AUTHORIZATION_URL": "https://id.example/authorize",
        "FACTORY_META_TOKEN_URL": "https://id.example/token",
        "FACTORY_META_OIDC_PROVIDER": "clerk",
        "FACTORY_META_CLERK_CLIENT_ID": "client-id",
        "FACTORY_META_CLERK_CLIENT_SECRET": "client-secret",
        "FACTORY_META_TENANT_ID": "code-factory",
    }
    application = create_meta_connector_app_from_env(config)
    specification = application.openapi()
    assert "/v1/account/relink" not in specification["paths"]
    scopes = specification["components"]["securitySchemes"]["oauth"]["flows"][
        "authorizationCode"
    ]["scopes"]
    assert "cf.audit.link" not in scopes
    status, body, _ = _call(application, "POST", "/v1/account/relink")
    assert status == "501 Not Implemented"
    assert body["error"]["code"] == "RELINK_UNSUPPORTED"
    assert "/v1/account/relink" in _app(tmp_path).openapi()["paths"]


def test_clerk_introspection_pins_client_and_active_scope(monkeypatch):
    import httpx

    def respond(_endpoint, *, data, headers, timeout, follow_redirects):
        assert data == {"token": "access-token"}
        assert headers["Authorization"].startswith("Basic ")
        assert timeout == 5 and follow_redirects is False
        return httpx.Response(
            200,
            json={
                "active": True,
                "client_id": "expected-client",
                "sub": "user-1",
                "scope": "cf.audit.read",
            },
            request=httpx.Request("POST", _endpoint),
        )

    monkeypatch.setattr(httpx, "post", respond)
    claims = verify_clerk_oauth_token(
        "access-token",
        "https://id.example/oauth/token_info",
        "expected-client",
        "secret",
    )
    assert claims["signature_verified"] is True
    assert claims["scope"] == "cf.audit.read"
    try:
        verify_clerk_oauth_token(
            "access-token",
            "https://id.example/oauth/token_info",
            "other-client",
            "secret",
        )
    except ClerkTokenError:
        pass
    else:
        raise AssertionError("token from another client must be rejected")


@pytest.mark.skipif(
    not os.environ.get("FACTORY_META_TEST_DATABASE"),
    reason="dedicated PostgreSQL integration DSN not configured",
)
def test_postgres_persists_across_instances_and_unlink_removes_rows():
    database = os.environ["FACTORY_META_TEST_DATABASE"]
    assert database.startswith(("postgresql://", "postgres://"))
    subject = f"storage-test-{uuid4()}"
    now = int(datetime.now(timezone.utc).timestamp())
    claims = {
        "signature_verified": True,
        "tenant_id": "code-factory-storage-test",
        "sub": subject,
        "iat": now,
        "exp": now + 600,
        "scope": "cf.audit.read cf.audit.write",
    }

    def make_app():
        return MetaConnectorAPI(
            database,
            lambda _token: claims,
            authorization_url="https://id.example/authorize",
            token_url="https://id.example/token",
            entitled_subjects=frozenset({("code-factory-storage-test", subject)}),
        )

    def call(application, method, path, payload=None):
        raw = json.dumps(payload).encode() if payload is not None else b""
        status = {}
        body = application(
            {
                "REQUEST_METHOD": method,
                "PATH_INFO": path,
                "CONTENT_LENGTH": str(len(raw)),
                "wsgi.input": BytesIO(raw),
                "HTTP_AUTHORIZATION": "Bearer storage-test",
            },
            lambda code, _headers: status.setdefault("code", code),
        )
        return status["code"], json.loads(b"".join(body))

    snapshot = {
        "schema": "factory.meta.audit.v1",
        "repository": "zrk222/code-factory",
        "commit_sha": "a" * 40,
        "policy_sha256": "b" * 64,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "outcomes": {
            "code_factory": "PASS",
            "forgeline": "NOT_RUN",
            "appforge": "NOT_RUN",
            "saasforge": "NOT_RUN",
            "full_depth": "INCOMPLETE",
        },
        "findings": [],
        "coverage": ["Storage integration only; no audit execution"],
    }
    first = make_app()
    try:
        status, created = call(first, "POST", "/v1/audits", snapshot)
        assert status == "201 Created", created
        status, listed = call(make_app(), "GET", "/v1/audits")
        assert status == "200 OK" and listed["items"][0]["id"] == created["id"]
    finally:
        status, _body = call(make_app(), "DELETE", "/v1/account")
        assert status == "200 OK"
    status, blocked = call(make_app(), "GET", "/v1/audits")
    assert status == "401 Unauthorized"
    assert blocked["error"]["code"] == "ACCOUNT_REVOKED"


def _hosted_boundary(client):
    """Fixed public reads only. Never retain response bodies, IDs or credentials."""
    ready = client.get("/api/ready")
    caps = client.get("/api/v1/capabilities")
    rpc = client.post(
        "/api/mcp",
        headers={"Accept": "application/json, text/event-stream"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    return {
        "ready": ready.status_code == 200 and ready.json().get("ok") is True,
        "receipt_backed": caps.status_code == 200
        and caps.json().get("mode") == "receipt-backed",
        "anonymous_denied": rpc.status_code == 401
        and rpc.headers.get("www-authenticate", "").lower().startswith("bearer ")
        and rpc.json().get("error", {}).get("code") == "AUTH_REQUIRED"
        and "result" not in rpc.json(),
    }


@pytest.mark.parametrize("status", [200, 302, 401, 403, 500])
def test_hosted_boundary_requires_auth_challenge(status):
    import httpx

    def response(request):
        assert "authorization" not in request.headers
        if request.url.path == "/api/mcp":
            return httpx.Response(
                status,
                headers={"www-authenticate": 'Bearer realm="test"'},
                json={"error": {"code": "AUTH_REQUIRED"}},
            )
        return httpx.Response(200, json={"ok": True, "mode": "receipt-backed"})

    with httpx.Client(
        transport=httpx.MockTransport(response), base_url="https://test.invalid"
    ) as client:
        result = _hosted_boundary(client)
    assert result == {
        "ready": True,
        "receipt_backed": True,
        "anonymous_denied": status == 401,
    }


@pytest.mark.skipif(
    os.environ.get("CF_VERIFY_PUBLISHED_MUSE") != "1",
    reason="explicit hosted check only",
)
def test_published_connector_contract():
    import httpx

    with httpx.Client(
        base_url="https://cf.wizeme.app",
        timeout=15,
        trust_env=False,
        follow_redirects=False,
    ) as client:
        checks = _hosted_boundary(client)
    receipt = {
        "schema": "factory.muse.hosted-boundary.v1",
        "host": "cf.wizeme.app",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "observer_commit": os.environ.get("GITHUB_SHA"),
        "checks": checks,
        "limits": "Public access contract only. No tenant or penetration-test claim.",
    }
    path = Path(".factory/hosted-boundary.json")
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(receipt, sort_keys=True) + "\n", encoding="utf-8")
    assert all(checks.values()), checks


# Commerce is a distinct sandbox resource, never an audit/MCP capability.
class _StripeSandbox:
    def __init__(self):
        self.sessions = {}
        self.creates = 0
        self.actions = []
        self.fault = False
        self.charge = dict(paid=True, captured=True, amount_refunded=0, disputed=False)

    def create(self, params, key):
        self.creates += 1
        price = params["line_items"][0]["price"]
        sku = price.removeprefix("price_")
        total, interval = vercel_entrypoint.OFFERS[sku]
        item = {
            "quantity": 1,
            "price": {
                "id": price,
                "currency": "usd",
                "unit_amount": total,
                "recurring": {"interval": interval, "interval_count": 1}
                if interval
                else None,
            },
        }
        session = self.sessions.setdefault(
            key,
            {
                "id": "cs_test_" + key,
                "livemode": False,
                "status": "open",
                "client_secret": "FOR_BROWSER_ONLY",
                "currency": "usd",
                "amount_total": total,
                "amount_subtotal": total,
                "payment_status": "unpaid",
                "client_reference_id": params["client_reference_id"],
                "metadata": params["metadata"],
                "mode": params["mode"],
                "line_items": {"data": [item], "has_more": False},
                "subscription": "sub_123" if interval else None,
                "customer": "cus_123",
                "payment_intent": "pi_123" if not interval else None,
            },
        )
        if self.fault:
            raise vercel_entrypoint.ProviderUnavailable
        return session

    def retrieve(self, session):
        return self.sessions[session.removeprefix("cs_test_")]

    def payment(self, payment):
        return {
            "id": payment,
            "status": "succeeded",
            "amount_received": self.current["amount_total"],
            "currency": "usd",
            "latest_charge": self.charge,
        }

    @property
    def current(self):
        return next(iter(self.sessions.values()))

    def paid(self):
        self.current.update(status="complete", payment_status="paid")
        self.sub = dict(
            id="sub_123",
            status="active",
            customer="cus_123",
            metadata=self.current["metadata"],
            items={
                "data": [
                    dict(
                        self.current["line_items"]["data"][0],
                        current_period_end=int(time.time()) + 500,
                    )
                ],
                "has_more": False,
            },
            cancel_at_period_end=False,
            latest_invoice=dict(
                paid=True,
                status="paid",
                amount_paid=self.current["amount_total"],
                currency="usd",
                payments={
                    "data": [
                        dict(
                            status="paid",
                            payment=dict(
                                type="payment_intent", payment_intent="pi_123"
                            ),
                        )
                    ],
                    "has_more": False,
                },
            ),
        )

    def subscription(self, sub):
        return self.sub

    def cancel(self, sub, key):
        self.actions.append(key)
        self.sub["cancel_at_period_end"] = True

    def refund(self, payment, key):
        self.actions.append(key)
        return {"status": "pending"}


@pytest.fixture
def commerce(tmp_path, monkeypatch):
    claims = _claims(
        scopes="cf.audit.read cf.audit.write cf.commerce.read cf.commerce.write"
    )
    core = _app(tmp_path, claims)
    audit = _call(core, "POST", "/v1/audits", _snapshot())[1]["id"]
    client = _StripeSandbox()
    monkeypatch.setattr(vercel_entrypoint, "get_meta_connector_app", lambda: core)
    monkeypatch.setattr(vercel_entrypoint, "_provider", lambda: client)
    monkeypatch.setenv("CF_MUSE_COMMERCE", "sandbox")
    for sku in ("report", "month", "year"):
        monkeypatch.setenv("CF_MUSE_PRICE_" + sku.upper(), "price_" + sku)

    def call(path, body=None):
        return _call(
            vercel_entrypoint.app,
            "GET" if body is None else "POST",
            "/api/commerce/v1/" + path,
            body,
        )[:2]

    return call, client, claims, audit


def _order(consumer, sku="report"):
    call, _, _, audit = consumer
    status, quote = call(
        "quote", {"sku": sku, "audit_id": audit if sku == "report" else ""}
    )
    assert status == "200 OK", quote
    return quote["order"], {"approve": quote["quote_sha256"]}


def test_commerce_report_delivery_and_refund(commerce):
    call, client, _, _ = commerce
    order, approval = _order(commerce)
    assert call(order + "/checkout", {"approve": "0" * 64})[0].startswith("409")
    assert not client.sessions
    assert call(order + "/checkout", approval)[1]["client_secret"] == "FOR_BROWSER_ONLY"
    assert call(order)[1]["state"] == "pending"
    assert "client_secret" not in call(order)[1]
    client.paid()
    receipt = call(order)[1]
    assert receipt["state"] == "report_ready"
    assert receipt["report"]["commit_sha"] == "a" * 40
    assert receipt["report"]["decision"] == "review"
    assert receipt["report"]["priorities"][0]["line"] == 12
    assert (
        call(order + "/refund", {"approve": receipt["receipt_sha256"]})[1]["state"]
        == "refund_pending"
    )
    assert "report" not in call(order)[1]
    client.charge["amount_refunded"] = 2900
    assert call(order)[1]["state"] == "reversed"
    assert len(client.actions) == 1


@pytest.mark.parametrize("sku", ["month", "year"])
def test_commerce_subscription(commerce, sku):
    call, client, _, _ = commerce
    order, approval = _order(commerce, sku)
    call(order + "/checkout", approval)
    client.paid()
    receipt = call(order)[1]
    assert receipt["state"] == "subscription_active"
    assert "report" not in receipt
    assert call(order + "/cancel", {"approve": receipt["receipt_sha256"]})[1][
        "cancel_at_period_end"
    ]
    assert call(order + "/cancel", {"approve": receipt["receipt_sha256"]})[
        0
    ].startswith("409")
    assert len(client.actions) == 1
    client.sub["status"] = "canceled"
    assert call(order)[1]["state"] == "inactive"


def test_commerce_no_audit_authority_or_lateral_access(commerce, monkeypatch):
    call, client, claims, _ = commerce
    order, approval = _order(commerce)
    claims["sub"] = "two"
    assert call(order)[0].startswith("404")
    claims.update(sub="one", tenant_id="second")
    assert call(order + "/checkout", approval)[0].startswith("404")
    claims.update(tenant_id="team", scope="cf.audit.read cf.audit.write")
    assert call(order + "/checkout", approval)[0].startswith("403")
    monkeypatch.delenv("CF_MUSE_COMMERCE")
    assert call(order)[0].startswith("404")
    assert not client.sessions


def test_commerce_ambiguous_retry(commerce):
    call, client, _, _ = commerce
    order, approval = _order(commerce)
    client.fault = True
    assert call(order + "/checkout", approval)[0].startswith("503")
    client.fault = False
    assert call(order + "/checkout", approval)[0] == "200 OK"
    assert len(client.sessions) == 1
    assert _order(commerce) == (order, approval)


@pytest.mark.parametrize(
    ("field", "bad"),
    [
        ("amount_total", 1),
        ("currency", "cad"),
        ("livemode", True),
        ("client_reference_id", "other"),
        ("payment_status", "unpaid"),
    ],
)
def test_commerce_mismatch_never_delivers(commerce, field, bad):
    call, client, _, _ = commerce
    order, approval = _order(commerce)
    call(order + "/checkout", approval)
    client.paid()
    client.current[field] = bad
    assert "report" not in call(order)[1]


def _signed_event(monkeypatch, kind, obj, valid=True, live=False):
    import hashlib
    import hmac

    secret = "whsec_" + uuid4().hex
    monkeypatch.setenv("CF_MUSE_WEBHOOK_SECRET", secret)
    payload = json.dumps(
        {"type": kind, "livemode": live, "data": {"object": obj}}
    ).encode()
    stamp = int(time.time()) - (0 if valid else 600)
    signature = hmac.new(
        secret.encode(), str(stamp).encode() + b"." + payload, hashlib.sha256
    ).hexdigest()
    result = []
    vercel_entrypoint.app(
        dict(
            REQUEST_METHOD="POST",
            PATH_INFO="/api/commerce/v1/webhook",
            CONTENT_LENGTH=str(len(payload)),
            HTTP_STRIPE_SIGNATURE=f"t={stamp},v1={signature}",
            **{"wsgi.input": BytesIO(payload)},
        ),
        lambda code, headers: result.append(code),
    )
    return result[0]


def test_commerce_webhook_reconciles_against_current_provider(commerce, monkeypatch):
    call, client, _, _ = commerce
    order, approval = _order(commerce)
    call(order + "/checkout", approval)
    args = (
        monkeypatch,
        "checkout.session.completed",
        {"id": client.current["id"], "payment_status": "paid"},
    )
    assert _signed_event(*args, valid=False).startswith("400")
    assert _signed_event(*args, live=True).startswith("400")
    assert _signed_event(*args) == "200 OK"
    assert call("orders")[1]["orders"][0]["last_observed"] == "pending"
    client.paid()
    assert _signed_event(*args) == "200 OK"
    assert _signed_event(*args) == "200 OK"
    assert call("orders")[1]["orders"][0]["last_observed"] == "report_ready"
    client.charge["disputed"] = True
    assert (
        _signed_event(
            monkeypatch, "charge.dispute.created", {"payment_intent": "pi_123"}
        )
        == "200 OK"
    )
    assert _signed_event(*args) == "200 OK"
    assert call("orders")[1]["orders"][0]["last_observed"] == "reversed"
    assert "report" not in call(order)[1]


@pytest.mark.parametrize("provider_unavailable", [False, True])
def test_commerce_racing_approvals_use_one_session(
    commerce, monkeypatch, provider_unavailable
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    call, client, _, _ = commerce
    create = client.create
    await_checkout = vercel_entrypoint._await_checkout
    contenders = Barrier(4, timeout=10)
    attempts = []

    def slow_create(*args):
        attempts.append(1)
        contenders.wait()
        time.sleep(1.2)
        if provider_unavailable:
            raise vercel_entrypoint.ProviderUnavailable
        return create(*args)

    def synchronized_await(*args):
        contenders.wait()
        return await_checkout(*args)

    monkeypatch.setattr(client, "create", slow_create)
    monkeypatch.setattr(vercel_entrypoint, "_await_checkout", synchronized_await)
    with ThreadPoolExecutor(max_workers=4) as pool:
        quotes = list(pool.map(lambda _: _order(commerce), range(4)))
        order, approval = quotes[0]
        assert all(x == quotes[0] for x in quotes)
        sessions = list(
            pool.map(lambda _: call(order + "/checkout", approval), range(4))
        )
    assert len(attempts) == 1
    expected = "503 Service Unavailable" if provider_unavailable else "200 OK"
    assert all(s[0] == expected for s in sessions), sessions
    assert all(s == sessions[0] for s in sessions), sessions
    assert (
        len(client.sessions) == client.creates == (0 if provider_unavailable else 1)
    ), sessions
    if provider_unavailable:
        monkeypatch.setattr(client, "create", create)
        monkeypatch.setattr(vercel_entrypoint, "_await_checkout", await_checkout)
        assert call(order + "/checkout", approval)[0] == "200 OK"
        assert len(client.sessions) == client.creates == 1
    assert len(call("orders")[1]["orders"]) == 1


def test_commerce_does_not_leak_deleted_audit(commerce):
    call, client, claims, audit = commerce
    order, approval = _order(commerce)
    call(order + "/checkout", approval)
    client.paid()
    core = vercel_entrypoint.get_meta_connector_app()
    assert _call(core, "DELETE", "/v1/audits/" + audit)[0].startswith("2")
    receipt = call(order)[1]
    assert "report" not in receipt and receipt["delivery"] == "evidence_unavailable"
    assert _call(core, "DELETE", "/v1/account")[0].startswith("2")
    assert call(order)[0].startswith("401")
    assert call("orders")[0].startswith("401")


def test_commerce_subscription_renewal_and_no_cross_upgrade(commerce):
    call, client, _, _ = commerce
    order, approval = _order(commerce, "year")
    call(order + "/checkout", approval)
    assert call("quote", {"sku": "month", "audit_id": ""})[0].startswith("409")
    client.paid()
    client.sub["latest_invoice"]["status"] = "open"
    assert call(order)[1]["state"] == "inactive"
    client.sub["latest_invoice"]["status"] = "paid"
    item = client.sub["items"]["data"][0]
    item["current_period_end"] = int(time.time()) - 10
    assert call(order)[1]["state"] == "inactive"
    item["current_period_end"] += 100
    assert call(order)[1]["state"] == "subscription_active"
    item["price"]["recurring"]["interval"] = "month"
    assert call(order)[0].startswith("409")


def test_commerce_no_confused_deputy(commerce, monkeypatch):
    call, client, claims, audit = commerce
    assert call("quote", {"sku": "report", "amount": 0, "audit_id": audit})[
        0
    ].startswith("400")
    order, approval = _order(commerce)
    claims["scope"] = "cf.commerce.write cf.commerce.read"
    assert call(order + "/checkout", approval)[0].startswith("403")
    claims["sub"] = "unrelated"
    assert call("orders")[1] == {"orders": []}
    monkeypatch.setenv("CF_MUSE_COMMERCE", "live")
    assert call("orders")[0].startswith("404")
    assert not client.sessions


def test_commerce_real_keys_disallowed(monkeypatch):
    monkeypatch.setenv("CF_MUSE_STRIPE_KEY", "sk_" + "live_" + uuid4().hex)
    monkeypatch.setenv("CF_MUSE_WEBHOOK_SECRET", "whsec_" + uuid4().hex)
    with pytest.raises(vercel_entrypoint.ProviderUnavailable):
        vercel_entrypoint._provider()


def test_commerce_metrics_are_operator_only_and_count_once(commerce, monkeypatch):
    call, client, _, _ = commerce
    token = uuid4().hex
    monkeypatch.setenv("CF_MUSE_ANALYTICS_KEY", token)
    assert call("metrics")[0].startswith("401")
    order, approval = _order(commerce)
    call(order + "/checkout", approval)
    client.paid()
    for _ in range(2):
        assert call(order)[1]["delivery"] == "available"
    status, data, _ = _call(
        vercel_entrypoint.app, "GET", "/api/commerce/v1/metrics", token=token
    )
    assert status == "200 OK"
    assert data == dict(
        environment="sandbox",
        orders=1,
        checkout=1,
        delivered=1,
        cancelled=0,
        last_observed={"report_ready": 1},
    )


def test_commerce_postgres_and_sqlite_storage(tmp_path, monkeypatch):
    database = os.getenv("FACTORY_META_TEST_DATABASE") or str(tmp_path / "commerce.db")
    claims = _claims(subject=uuid4().hex, scopes="cf.commerce.read cf.commerce.write")
    core = MetaConnectorAPI(
        database,
        lambda _: claims,
        authorization_url="https://id.example/authorize",
        token_url="https://id.example/token",
    )
    monkeypatch.setattr(vercel_entrypoint, "get_meta_connector_app", lambda: core)
    client = _StripeSandbox()
    monkeypatch.setattr(vercel_entrypoint, "_provider", lambda: client)
    monkeypatch.setenv("CF_MUSE_COMMERCE", "sandbox")
    for sku in ("report", "month", "year"):
        monkeypatch.setenv("CF_MUSE_PRICE_" + sku.upper(), "price_" + sku)

    def call(path, body=None):
        return _call(
            vercel_entrypoint.app,
            "GET" if body is None else "POST",
            "/api/commerce/v1/" + path,
            body,
        )[:2]

    order, approval = _order((call, client, claims, ""), "month")
    assert call(order + "/checkout", approval)[0] == "200 OK"
    client.paid()
    assert call(order)[1]["state"] == "subscription_active"
    claims["sub"] = uuid4().hex
    assert call(order)[0].startswith("404")
    assert call("orders")[1] == {"orders": []}
