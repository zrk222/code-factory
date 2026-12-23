"""Provider-neutral identity and SCM claim adapters.

These adapters normalize already-verified claims into the control-plane
contract. They intentionally do not verify JWTs or webhook signatures; doing
that requires provider-specific key discovery and deployment configuration.
Failing closed when the caller omits a verification marker prevents a raw
webhook or unsigned header from becoming an authority decision.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
import base64
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urlencode, urlsplit

from .control_plane import (
    ControlPlaneError,
    Principal,
    canonical_json,
    _required_claim as _required,
    principal_from_verified_oidc as principal_from_verified_oidc,
    roles_from_groups as roles_from_groups,
)
from tempfile import mkdtemp


SUPPORTED_SCM_PROVIDERS = frozenset({"github", "gitlab", "azure_devops"})


@dataclass(frozen=True)
class SCMEvent:
    schema: str
    provider: str
    tenant_id: str
    delivery_id: str
    event_type: str
    repository: str
    change_id: str
    actor: str
    payload_sha256: str

    def to_dict(self) -> dict[str, str]:
        """Return the normalized SCM event as a stable serializable dictionary."""
        return self.__dict__.copy()


def normalize_scm_event(
    provider: str,
    claims: dict[str, Any],
    *,
    tenant_id: str,
    actor_roles: Iterable[str],
) -> tuple[SCMEvent, Principal]:
    """Normalize a supported SCM webhook and its actor or reject unsafe claims."""
    provider = provider.strip().lower()
    _validate_scm_provider(provider)
    payload = _verified_scm_payload(claims)
    delivery_id, event_type = _event_header(claims)
    repository, actor, change = _provider_identity(provider, payload)
    change_id = _required(str(change) if change is not None else "", "change_id")
    tenant_id = _required(tenant_id, "tenant_id")
    roles = _mapped_roles(actor_roles)
    event = _scm_event(
        provider,
        tenant_id,
        delivery_id,
        event_type,
        repository,
        change_id,
        actor,
        payload,
    )
    principal = Principal(
        subject=f"scm:{provider}:{actor}", tenant_id=tenant_id, roles=roles
    )
    return event, principal


def _validate_scm_provider(provider: str) -> None:
    if provider not in SUPPORTED_SCM_PROVIDERS:
        raise ControlPlaneError(
            "E_SCM_PROVIDER", f"unsupported SCM provider: {provider}"
        )


def _verified_scm_payload(claims: dict[str, Any]) -> dict[str, Any]:
    if claims.get("signature_verified") is not True:
        raise ControlPlaneError(
            "E_UNVERIFIED_WEBHOOK",
            "SCM claims must be signature-verified before normalization",
        )
    payload = claims.get("payload")
    if not isinstance(payload, dict):
        raise ControlPlaneError(
            "E_SCM_PAYLOAD", "verified SCM payload must be an object"
        )
    return payload


def _event_header(claims: dict[str, Any]) -> tuple[str, str]:
    delivery_id = _required(claims.get("delivery_id"), "delivery_id")
    event_type = _required(claims.get("event_type"), "event_type")
    return delivery_id, event_type


def _github_identity(payload: dict[str, Any]) -> tuple[str, str, Any]:
    repository = _required(
        (payload.get("repository") or {}).get("full_name"), "repository.full_name"
    )
    actor = _required((payload.get("sender") or {}).get("login"), "sender.login")
    change = (
        (payload.get("pull_request") or {}).get("number")
        or payload.get("after")
        or payload.get("ref")
    )
    return repository, actor, change


def _gitlab_identity(payload: dict[str, Any]) -> tuple[str, str, Any]:
    repository = _required(
        (payload.get("project") or {}).get("path_with_namespace"),
        "project.path_with_namespace",
    )
    actor = _required(payload.get("user_username"), "user_username")
    change = (payload.get("object_attributes") or {}).get("iid") or payload.get(
        "checkout_sha"
    )
    return repository, actor, change


def _azure_identity(payload: dict[str, Any]) -> tuple[str, str, Any]:
    resource = payload.get("resource") or {}
    repository = _required(
        (resource.get("repository") or {}).get("name"), "resource.repository.name"
    )
    actor = _required(
        (resource.get("createdBy") or {}).get("id"), "resource.createdBy.id"
    )
    change = (
        resource.get("pullRequestId")
        or resource.get("sourceRefName")
        or payload.get("id")
    )
    return repository, actor, change


def _provider_identity(provider: str, payload: dict[str, Any]) -> tuple[str, str, Any]:
    if provider == "github":
        return _github_identity(payload)
    if provider == "gitlab":
        return _gitlab_identity(payload)
    return _azure_identity(payload)


def _mapped_roles(actor_roles: Iterable[str]) -> tuple[str, ...]:
    roles = tuple(sorted({role.strip() for role in actor_roles if role.strip()}))
    if not roles:
        raise ControlPlaneError("E_NO_ROLE", "SCM actor has no mapped factory role")
    return roles


def _scm_event(
    provider: str,
    tenant_id: str,
    delivery_id: str,
    event_type: str,
    repository: str,
    change_id: str,
    actor: str,
    payload: dict[str, Any],
) -> SCMEvent:
    return SCMEvent(
        schema="factory.scm.event.v1",
        provider=provider,
        tenant_id=tenant_id,
        delivery_id=delivery_id,
        event_type=event_type,
        repository=repository,
        change_id=change_id,
        actor=actor,
        payload_sha256=hashlib.sha256(canonical_json(payload)).hexdigest(),
    )


def event_json(event: SCMEvent) -> bytes:
    """Serialize an SCM event into deterministic canonical JSON bytes."""
    return canonical_json(event.to_dict())


# Explicit ticket operations share the existing workflow audit, not another runner.
_ISSUE_LIMIT = 1_048_576
_LINEAR_REDIRECT = "http://127.0.0.1:8767/linear/callback"
_LINEAR_AUTHORIZE = "https://linear.app/oauth/authorize"
_LINEAR_TOKEN_URL = "https://api.linear.app/oauth/token"
_LINEAR_REVOKE = "https://api.linear.app/oauth/revoke"
_LINEAR_VAULT = "factoryline-linear-oauth-v1"
_LINEAR_SCOPES = ("read", "comments:create")
_LINEAR_ISSUE_WRITE_SCOPE = "issues:create"
_LINEAR_WRITE_SCOPES = (*_LINEAR_SCOPES, _LINEAR_ISSUE_WRITE_SCOPE)
_LINEAR_SYNC_CONTEXT: ContextVar[tuple[str, bool] | None] = ContextVar(
    "factoryline_linear_sync_connection", default=None
)
_LINEAR_TOKEN_CONTEXT: ContextVar[str | None] = ContextVar(
    "factoryline_linear_oauth_token", default=None
)
_LINEAR_OAUTH_SESSIONS: dict[str, dict[str, Any]] = {}
_LINEAR_OAUTH_LOCK = threading.RLock()


class IssueIntegrationError(ValueError):
    """Safe refusal which never includes provider response bodies or credentials."""


def _issue_digest(value: object) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _issue_text(value: object, maximum: int = 32768) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise IssueIntegrationError("ISSUE_INPUT_INVALID: missing or oversized text")
    return value


def _issue_key(issue: str) -> str:
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,30}-[1-9][0-9]{0,12}", issue):
        raise IssueIntegrationError("ISSUE_IDENTIFIER_INVALID: use a project issue key")
    return issue


def _issue_target(provider: str, issue: str, site: str) -> str:
    if provider not in {"linear", "jira"}:
        raise IssueIntegrationError("ISSUE_PROVIDER_UNSUPPORTED")
    _issue_key(issue)
    if provider == "linear":
        if site:
            raise IssueIntegrationError("ISSUE_SITE_INVALID: Linear uses its fixed API")
        return "https://api.linear.app/graphql"
    if not re.fullmatch(r"https://[a-z0-9][a-z0-9-]{0,61}\.atlassian\.net", site):
        raise IssueIntegrationError("ISSUE_SITE_INVALID: use an HTTPS Jira Cloud site")
    return site


class _IssueNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Reject redirects so provider credentials cannot cross origins."""
        raise IssueIntegrationError("ISSUE_REDIRECT_REJECTED")


def _issue_opener():
    try:
        import truststore
    except ImportError:
        context = ssl.create_default_context()
    else:
        context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    return urllib.request.build_opener(
        _IssueNoRedirect(), urllib.request.HTTPSHandler(context=context)
    )


def _issue_credentials(provider: str, *, token: str | None = None) -> str:
    if provider == "linear":
        selected = token or _LINEAR_TOKEN_CONTEXT.get()
        token = selected or os.environ.get("FACTORY_LINEAR_TOKEN", "")
        mode = "oauth" if selected else os.environ.get("FACTORY_LINEAR_AUTH", "api-key")
        if mode not in {"api-key", "oauth"}:
            raise IssueIntegrationError("ISSUE_AUTH_MODE_INVALID")
        result = ("Bearer " if selected or mode == "oauth" else "") + token
    else:
        token = os.environ.get("FACTORY_JIRA_TOKEN", "")
        email = (
            ""
            if _LINEAR_TOKEN_CONTEXT.get()
            else os.environ.get("FACTORY_JIRA_EMAIL", "")
        )
        if not email or any(c in email for c in "\r\n:"):
            raise IssueIntegrationError(
                "ISSUE_CREDENTIALS_MISSING: set Jira email privately"
            )
        result = "Basic " + base64.b64encode(f"{email}:{token}".encode()).decode()
    if not token or len(token) > 4096 or any(c.isspace() for c in token):
        raise IssueIntegrationError(
            "ISSUE_CREDENTIALS_MISSING: configure token privately"
        )
    return result


def _issue_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise IssueIntegrationError("ISSUE_DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def _issue_request(
    provider, issue, site, method, suffix="", payload=None, *, token=None
):
    base = _issue_target(provider, issue, site)
    issue = _issue_key(issue)  # Only a checked key may become part of the URL.
    url = base if provider == "linear" else f"{base}/rest/api/3/issue/{issue}{suffix}"
    data = canonical_json(payload) if payload is not None else None
    request = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": _issue_credentials(provider, token=token),
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    value = _issue_http(request)
    if not isinstance(value, dict) or value.get("errors"):
        raise IssueIntegrationError(
            "ISSUE_PROVIDER_FAILED: incomplete provider response"
        )
    return value


def _issue_http(request, *, empty_response=False):
    try:
        with _issue_opener().open(request, timeout=20) as response:
            if empty_response and response.status == 204:
                return None
            raw = response.read(_ISSUE_LIMIT + 1)
        if len(raw) > _ISSUE_LIMIT:
            raise IssueIntegrationError("ISSUE_RESPONSE_TOO_LARGE")
        value = json.loads(raw, object_pairs_hook=_issue_pairs)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        if isinstance(exc, IssueIntegrationError):
            raise
        raise IssueIntegrationError(
            "ISSUE_PROVIDER_FAILED: response unavailable or invalid"
        ) from None
    return value


def _issue_graphql(issue, query, variables, *, token=None):
    value = _issue_request(
        "linear",
        issue,
        "",
        "POST",
        payload={
            "query": query,
            "variables": variables,
        },
        token=token,
    ).get("data", {})
    if not isinstance(value, dict):
        raise IssueIntegrationError("ISSUE_PROVIDER_FAILED: missing GraphQL data")
    return value


_LINEAR_SYNC_ISSUE_FIELDS = (
    "id identifier title description url team { id } state { id type team { id } }"
)


def _linear_sync_uuid(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value
    ):
        raise IssueIntegrationError("LINEAR_SYNC_UUID_INVALID")
    return value


def _linear_sync_query(query, variables, field, *, write=False):
    context = _LINEAR_SYNC_CONTEXT.get()
    if context is None:
        raise IssueIntegrationError("LINEAR_SYNC_VERIFIED_CONNECTION_REQUIRED")
    if write and not context[1]:
        raise IssueIntegrationError("LINEAR_SYNC_WRITE_SCOPE_REQUIRED")
    result = _issue_graphql("CF-1", query, variables)
    if field not in result:
        raise IssueIntegrationError("LINEAR_SYNC_RESPONSE_INCOMPLETE")
    return result[field]


def _linear_sync_issue_result(value, issue_id):
    try:
        team_id = _linear_sync_uuid(value["team"]["id"])
        state = value["state"]
        if value["id"] != issue_id or state["team"]["id"] != team_id:
            raise ValueError
        description = value["description"]
        if description is not None and not isinstance(description, str):
            raise ValueError
        url = _issue_text(value["url"], 2048)
        if not url.startswith("https://linear.app/") or any(c.isspace() for c in url):
            raise ValueError
        return {
            "id": issue_id,
            "team_id": team_id,
            "state_id": _linear_sync_uuid(state["id"]),
            "state_type": _issue_text(state["type"], 128),
            "identifier": _issue_text(value["identifier"], 128),
            "title": _issue_text(value["title"], 1024),
            "description": description,
            "url": url,
        }
    except (TypeError, KeyError, ValueError):
        raise IssueIntegrationError("LINEAR_SYNC_ISSUE_UNVERIFIED") from None


def linear_sync_issue(issue_id: str) -> dict[str, Any] | None:
    """Read one exact issue; only a successful empty result denotes absence."""
    _linear_sync_uuid(issue_id)
    value = _linear_sync_query(
        "query CFSyncIssue($id: ID!) { issues(first: 1, includeArchived: true, filter: {id: {eq: $id}}) "
        "{ pageInfo { hasNextPage } nodes { " + _LINEAR_SYNC_ISSUE_FIELDS + " } } }",
        {"id": issue_id},
        "issues",
    )
    if (
        not isinstance(value, dict)
        or value.get("pageInfo") != {"hasNextPage": False}
        or not isinstance(value.get("nodes"), list)
        or len(value["nodes"]) > 1
    ):
        raise IssueIntegrationError("LINEAR_SYNC_RESPONSE_INCOMPLETE")
    return (
        _linear_sync_issue_result(value["nodes"][0], issue_id)
        if value["nodes"]
        else None
    )


def linear_sync_team(team_id: str) -> dict[str, str]:
    """Verify the team is visible in the pinned OAuth organization."""
    _linear_sync_uuid(team_id)
    value = _linear_sync_query(
        "query CFSyncTeam($id: String!) { team(id: $id) { id organization { id } } }",
        {"id": team_id},
        "team",
    )
    if value != {"id": team_id, "organization": {"id": _LINEAR_SYNC_CONTEXT.get()[0]}}:
        raise IssueIntegrationError("LINEAR_SYNC_TEAM_UNVERIFIED")
    return {"id": team_id}


def linear_sync_create(
    issue_id: str, team_id: str, title: str, description: str
) -> dict[str, Any]:
    """Create using the caller's stable UUID, then verify the exact issue."""
    _linear_sync_uuid(issue_id)
    _issue_text(title, 1024)
    _issue_text(description)
    linear_sync_team(team_id)
    payload = _linear_sync_query(
        "mutation CFSyncCreate($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id } } }",
        {
            "input": {
                "id": issue_id,
                "teamId": team_id,
                "title": title,
                "description": description,
            }
        },
        "issueCreate",
        write=True,
    )
    _linear_sync_acknowledge(payload, issue_id)
    result = linear_sync_issue(issue_id)
    if result is None or (
        result["team_id"],
        result["title"],
        result["description"],
    ) != (team_id, title, description):
        raise IssueIntegrationError("LINEAR_SYNC_CREATE_UNVERIFIED")
    return result


def _linear_sync_acknowledge(payload, issue_id):
    if (
        not isinstance(payload, dict)
        or payload.get("success") is not True
        or not isinstance(payload.get("issue"), dict)
        or payload["issue"].get("id") != issue_id
    ):
        raise IssueIntegrationError("LINEAR_SYNC_MUTATION_UNVERIFIED")


def linear_sync_validate_state(team_id: str, state_id: str) -> None:
    """Verify the destination is a completed state of a team in the OAuth workspace."""
    _linear_sync_uuid(state_id)
    _linear_sync_uuid(team_id)
    state = _linear_sync_query(
        "query CFSyncState($id: String!) { workflowState(id: $id) { id type team { id organization { id } } } }",
        {"id": state_id},
        "workflowState",
    )
    if not isinstance(state, dict) or (state.get("id"), state.get("type")) != (
        state_id,
        "completed",
    ):
        raise IssueIntegrationError("LINEAR_SYNC_STATE_UNVERIFIED")
    team = state.get("team")
    if not isinstance(team, dict) or team.get("id") != team_id:
        raise IssueIntegrationError("LINEAR_SYNC_STATE_UNVERIFIED")
    if team != {
        "id": team_id,
        "organization": {"id": _LINEAR_SYNC_CONTEXT.get()[0]},
    }:
        raise IssueIntegrationError("LINEAR_SYNC_TEAM_UNVERIFIED")


def linear_sync_transition(
    issue_id: str, team_id: str, state_id: str, description: str | None = None
) -> dict[str, Any]:
    """Close an issue in its own team and leave its description untouched."""
    linear_sync_validate_state(team_id, state_id)
    result = linear_sync_issue(issue_id)
    if result is None or result["team_id"] != team_id:
        raise IssueIntegrationError("LINEAR_SYNC_TEAM_UNVERIFIED")
    if description is not None and result["description"] != description:
        raise IssueIntegrationError("LINEAR_SYNC_DESCRIPTION_CHANGED")
    if result["state_id"] == state_id and result["state_type"] == "completed":
        return result
    payload = _linear_sync_query(
        "mutation CFSyncClose($id: String!, $input: IssueUpdateInput!) { issueUpdate(id: $id, input: $input) { success issue { id } } }",
        {"id": issue_id, "input": {"stateId": state_id}},
        "issueUpdate",
        write=True,
    )
    _linear_sync_acknowledge(payload, issue_id)
    result = linear_sync_issue(issue_id)
    if result is None or (
        result["team_id"],
        result["state_id"],
        result["state_type"],
    ) != (team_id, state_id, "completed"):
        raise IssueIntegrationError("LINEAR_SYNC_TRANSITION_UNVERIFIED")
    return result


def _linear_alias(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", value
    ):
        raise IssueIntegrationError("LINEAR_CONNECTION_INVALID")
    return value


def _linear_secure_keyring():
    try:
        import keyring

        backend = keyring.get_keyring()
    except Exception:
        raise IssueIntegrationError("LINEAR_SECURE_VAULT_UNAVAILABLE") from None
    safe = {
        ("keyring.backends.Windows", "WinVaultKeyring"),
        ("keyring.backends.macOS", "Keyring"),
        ("keyring.backends.SecretService", "Keyring"),
        ("keyring.backends.kwallet", "DBusKeyring"),
        ("keyring.backends.kwallet", "DBusKeyringKWallet4"),
        ("keyring.backends.libsecret", "Keyring"),
    }
    kind = (type(backend).__module__, type(backend).__name__)
    if kind in safe:
        return keyring, backend
    if kind == ("keyring.backends.chainer", "ChainerBackend"):
        backends = getattr(backend, "backends", ())
        if backends and all(
            (type(item).__module__, type(item).__name__) in safe for item in backends
        ):
            return keyring, backend
    raise IssueIntegrationError("LINEAR_SECURE_VAULT_UNAVAILABLE")


def _linear_vault_get(connection: str) -> dict[str, Any] | None:
    _, backend = _linear_secure_keyring()
    try:
        raw = backend.get_password(_LINEAR_VAULT, connection)
        value = json.loads(raw) if raw is not None else None
    except Exception:
        raise IssueIntegrationError("LINEAR_SECURE_VAULT_UNAVAILABLE") from None
    if value is None:
        return None
    required = set(
        "schema client_id access_token refresh_token expires_at viewer_id organization_id".split()
    )
    if (
        not isinstance(value, dict)
        or set(value) - {"scopes"} != required
        or value.get("scopes", list(_LINEAR_SCOPES))
        not in (list(_LINEAR_SCOPES), list(_LINEAR_WRITE_SCOPES))
        or value.get("schema") != "factory.linear-oauth-connection.v1"
        or not all(
            isinstance(value.get(name), str) and value[name]
            for name in required - {"expires_at", "schema"}
        )
        or type(value.get("expires_at")) not in {int, float}
    ):
        raise IssueIntegrationError("LINEAR_SECURE_VAULT_INVALID")
    return value


def _linear_vault_set(connection: str, value: dict[str, Any]) -> None:
    keyring, backend = _linear_secure_keyring()
    try:
        backend.set_password(
            _LINEAR_VAULT,
            connection,
            json.dumps(value, sort_keys=True, separators=(",", ":")),
        )
    except Exception:
        raise IssueIntegrationError("LINEAR_SECURE_VAULT_UNAVAILABLE") from None


def _linear_vault_delete(connection: str) -> None:
    keyring, backend = _linear_secure_keyring()
    try:
        backend.delete_password(_LINEAR_VAULT, connection)
    except Exception:
        raise IssueIntegrationError("LINEAR_SECURE_VAULT_UNAVAILABLE") from None


@contextmanager
def _linear_connection_lock(connection: str):
    alias = _linear_alias(connection)
    root = Path.home().resolve()
    relative = (
        Path(".cache/code-factory/linear")
        / f"{hashlib.sha256(alias.encode()).hexdigest()}.lock"
    )
    target = _issue_local(root, relative)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = _issue_local(root, relative)
    with _issue_file_lock(target, "LINEAR_CONNECTION_BUSY"):
        yield


@contextmanager
def _issue_file_lock(target: Path, busy: str):
    """Use a process-owned lock so an interrupted run can reconcile its journal."""
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(target, flags, 0o600)
        if os.name == "nt":
            import msvcrt

            if not os.fstat(descriptor).st_size:
                os.write(descriptor, b"\0")
            os.lseek(descriptor, 0, os.SEEK_SET)
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            os.fchmod(descriptor, 0o600)
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (OSError, ImportError):
        if "descriptor" in locals():
            os.close(descriptor)
        raise IssueIntegrationError(busy) from None
    with os.fdopen(descriptor, "r+b"):
        yield


def _linear_http_form(
    url: str, values: dict[str, str], *, revoke=False
) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        data=urlencode(values).encode("ascii"),
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
    )
    try:
        with _issue_opener().open(request, timeout=20) as response:
            status, raw = response.status, response.read(_ISSUE_LIMIT + 1)
    except Exception:
        raise IssueIntegrationError("LINEAR_OAUTH_PROVIDER_FAILED") from None
    if len(raw) > _ISSUE_LIMIT or status != 200:
        raise IssueIntegrationError("LINEAR_OAUTH_PROVIDER_FAILED")
    if revoke:
        return {}
    try:
        value = json.loads(raw, object_pairs_hook=_issue_pairs)
    except (ValueError, TypeError):
        raise IssueIntegrationError("LINEAR_OAUTH_RESPONSE_INVALID") from None
    if not isinstance(value, dict) or value.get("error"):
        raise IssueIntegrationError("LINEAR_OAUTH_RESPONSE_INVALID")
    return value


def _linear_tokens(
    value: dict[str, Any], *, previous=None, requested=_LINEAR_SCOPES
) -> dict[str, Any]:
    access, refresh = value.get("access_token"), value.get("refresh_token")
    expires = value.get("expires_in")
    scope = value.get("scope")
    if previous:
        requested = previous.get("scopes", _LINEAR_SCOPES)
    if isinstance(scope, str):
        scope = scope.replace(",", " ").split()
    if (
        not isinstance(access, str)
        or not access
        or not isinstance(refresh, str)
        or not refresh
        or type(expires) is not int
        or not 1 <= expires <= 31 * 86400
        or not isinstance(scope, list)
        or not all(isinstance(item, str) for item in scope)
        or len(scope) != len(requested)
        or set(scope) != set(requested)
    ):
        raise IssueIntegrationError("LINEAR_OAUTH_RESPONSE_INVALID")
    return {
        "schema": "factory.linear-oauth-connection.v1",
        "client_id": previous["client_id"] if previous else value.get("client_id", ""),
        "access_token": access,
        "scopes": list(requested),
        "refresh_token": refresh,
        "expires_at": int(time.time()) + expires,
        "viewer_id": previous["viewer_id"] if previous else "",
        "organization_id": previous["organization_id"] if previous else "",
    }


def _linear_viewer(token: str) -> tuple[str, str]:
    value = _issue_graphql(
        "CF-1",
        "query CFConnectionViewer { viewer { id organization { id } } }",
        {},
        token=token,
    ).get("viewer")
    try:
        viewer = _issue_text(value["id"], 128)
        organization = _issue_text(value["organization"]["id"], 128)
    except (KeyError, TypeError, IssueIntegrationError):
        raise IssueIntegrationError("LINEAR_IDENTITY_UNVERIFIED")
    return viewer, organization


def begin_linear_oauth(client_id: str, *, write: bool = False) -> dict[str, Any]:
    """Create a ten-minute, single-use PKCE authorization request."""
    if not isinstance(client_id, str) or not client_id.strip() or len(client_id) > 256:
        raise IssueIntegrationError("LINEAR_CLIENT_ID_INVALID")
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    expires_at = int(time.time()) + 600
    session = {
        "state": state,
        "verifier": verifier,
        "client_id": client_id.strip(),
        "expires_at": expires_at,
    }
    if write:
        session["write"] = True
    query = urlencode(
        {
            "response_type": "code",
            "client_id": session["client_id"],
            "redirect_uri": _LINEAR_REDIRECT,
            "scope": ",".join(_LINEAR_WRITE_SCOPES if write else _LINEAR_SCOPES),
            "actor": "user",
            "prompt": "consent",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    with _LINEAR_OAUTH_LOCK:
        _LINEAR_OAUTH_SESSIONS[state] = session.copy()
    return {**session, "authorization_url": f"{_LINEAR_AUTHORIZE}?{query}"}


def complete_linear_oauth(
    session: dict[str, Any], callback_url: str, connection: str
) -> dict[str, Any]:
    """Verify the loopback callback, then pin its verified Linear identity."""
    alias = _linear_alias(connection)
    state, expected = _linear_pending_session(session)
    code = _linear_callback_code(callback_url, expected)
    with _LINEAR_OAUTH_LOCK:
        if _LINEAR_OAUTH_SESSIONS.get(state) != expected:
            raise IssueIntegrationError("LINEAR_OAUTH_SESSION_INVALID")
        _LINEAR_OAUTH_SESSIONS.pop(state)
    session.clear()
    return _linear_connect(alias, expected, code)


def _linear_pending_session(session):
    state = session.get("state") if isinstance(session, dict) else None
    if not isinstance(state, str):
        raise IssueIntegrationError("LINEAR_OAUTH_SESSION_INVALID")
    with _LINEAR_OAUTH_LOCK:
        expected = _LINEAR_OAUTH_SESSIONS.get(state)
    if expected is None or any(
        session.get(key) != expected.get(key) for key in expected
    ):
        raise IssueIntegrationError("LINEAR_OAUTH_SESSION_INVALID")
    if expected["expires_at"] <= int(time.time()):
        with _LINEAR_OAUTH_LOCK:
            if _LINEAR_OAUTH_SESSIONS.get(state) == expected:
                _LINEAR_OAUTH_SESSIONS.pop(state, None)
        session.clear()
        raise IssueIntegrationError("LINEAR_OAUTH_SESSION_EXPIRED")
    return state, expected


def _linear_callback_code(callback_url, expected):
    try:
        parts = urlsplit(callback_url)
        query = parse_qs(parts.query, keep_blank_values=True, strict_parsing=True)
    except (ValueError, TypeError):
        raise IssueIntegrationError("LINEAR_OAUTH_CALLBACK_INVALID") from None
    if (
        parts.scheme != "http"
        or parts.netloc != "127.0.0.1:8767"
        or parts.path != "/linear/callback"
        or parts.fragment
        or set(query) != {"state", "code"}
        or any(len(items) != 1 or not items[0] for items in query.values())
        or not hmac.compare_digest(
            query["state"][0].encode(), expected["state"].encode()
        )
        or len(query["code"][0]) > 4096
    ):
        raise IssueIntegrationError("LINEAR_OAUTH_CALLBACK_INVALID")
    return query["code"][0]


def _linear_connect(alias, expected, code):
    with _linear_connection_lock(alias):
        if _linear_vault_get(alias) is not None:
            raise IssueIntegrationError("LINEAR_CONNECTION_EXISTS")
        tokens = _linear_http_form(
            _LINEAR_TOKEN_URL,
            {
                "grant_type": "authorization_code",
                "client_id": expected["client_id"],
                "code": code,
                "redirect_uri": _LINEAR_REDIRECT,
                "code_verifier": expected["verifier"],
            },
        )
        record = _linear_tokens(
            tokens,
            requested=_LINEAR_WRITE_SCOPES if expected.get("write") else _LINEAR_SCOPES,
        )
        record["client_id"] = expected["client_id"]
        record["viewer_id"], record["organization_id"] = _linear_viewer(
            record["access_token"]
        )
        _linear_vault_set(alias, record)
        return {
            "connection": alias,
            "viewer_id": record["viewer_id"],
            "organization_id": record["organization_id"],
            "expires_at": record["expires_at"],
            "scopes": list(record.get("scopes", _LINEAR_SCOPES)),
            "sync_enabled": _LINEAR_ISSUE_WRITE_SCOPE
            in record.get("scopes", _LINEAR_SCOPES),
            "state": "CONNECTED",
        }


def cancel_linear_oauth(session: dict[str, Any]) -> None:
    """Discard one pending PKCE verifier when the loopback flow is abandoned."""
    state = session.get("state") if isinstance(session, dict) else None
    if isinstance(state, str):
        with _LINEAR_OAUTH_LOCK:
            expected = _LINEAR_OAUTH_SESSIONS.get(state)
            if expected and all(
                session.get(key) == value for key, value in expected.items()
            ):
                _LINEAR_OAUTH_SESSIONS.pop(state, None)
    if isinstance(session, dict):
        session.clear()


def linear_connection_status(connection: str) -> dict[str, Any]:
    """Return connection state and pinned identity without exposing tokens."""
    alias = _linear_alias(connection)
    record = _linear_vault_get(alias)
    if record is None:
        return {"connection": alias, "state": "NOT_CONNECTED"}
    return {
        "connection": alias,
        "state": "EXPIRED" if record["expires_at"] <= int(time.time()) else "CONNECTED",
        "viewer_id": record["viewer_id"],
        "organization_id": record["organization_id"],
        "expires_at": record["expires_at"],
        "scopes": list(record.get("scopes", _LINEAR_SCOPES)),
        "sync_enabled": _LINEAR_ISSUE_WRITE_SCOPE
        in record.get("scopes", _LINEAR_SCOPES),
    }


def _linear_refresh(connection: str, record: dict[str, Any]) -> dict[str, Any]:
    tokens = _linear_http_form(
        _LINEAR_TOKEN_URL,
        {
            "grant_type": "refresh_token",
            "client_id": record["client_id"],
            "refresh_token": record["refresh_token"],
        },
    )
    refreshed = _linear_tokens(tokens, previous=record)
    viewer, organization = _linear_viewer(refreshed["access_token"])
    if (viewer, organization) != (record["viewer_id"], record["organization_id"]):
        raise IssueIntegrationError("LINEAR_IDENTITY_CHANGED")
    _linear_vault_set(connection, refreshed)
    return refreshed


@contextmanager
def use_linear_connection(connection: str, *, write: bool = False):
    """Bind a verified alias token to the current operation context."""
    alias = _linear_alias(connection)
    with _linear_connection_lock(alias):
        record = _linear_vault_get(alias)
        if record is None:
            raise IssueIntegrationError("LINEAR_CONNECTION_MISSING")
        if write and _LINEAR_ISSUE_WRITE_SCOPE not in record.get(
            "scopes", _LINEAR_SCOPES
        ):
            raise IssueIntegrationError("LINEAR_SYNC_WRITE_SCOPE_REQUIRED")
        refreshed = record["expires_at"] <= int(time.time()) + 60
        if refreshed:
            record = _linear_refresh(alias, record)
        viewer, organization = (record["viewer_id"], record["organization_id"])
        if not refreshed:
            viewer, organization = _linear_viewer(record["access_token"])
            if (viewer, organization) != (
                record["viewer_id"],
                record["organization_id"],
            ):
                raise IssueIntegrationError("LINEAR_IDENTITY_CHANGED")
    token = _LINEAR_TOKEN_CONTEXT.set(record["access_token"])
    sync_token = _LINEAR_SYNC_CONTEXT.set((organization, write))
    try:
        yield {
            "connection": alias,
            "viewer_id": viewer,
            "organization_id": organization,
        }
    finally:
        _LINEAR_SYNC_CONTEXT.reset(sync_token)
        _LINEAR_TOKEN_CONTEXT.reset(token)


LINEAR_OAUTH_CLIENT_ID = "4c540bba7b45718fd184277ee85adca6"


def connect_linear_connection(
    connection, *, client_id=None, enable_sync=False, announce=True
):
    """Open the existing loopback consent flow for CLI or local Studio."""
    linear_connection_status(connection)
    client_id = client_id or os.environ.get(
        "FACTORY_LINEAR_CLIENT_ID", LINEAR_OAUTH_CLIENT_ID
    )
    session = (
        begin_linear_oauth(client_id, write=True)
        if enable_sync
        else begin_linear_oauth(client_id)
    )
    return _linear_connect_callback(
        session, connection, complete_linear_oauth, announce=announce
    )


def _linear_callback_handler(session, connection, complete, outcome):
    from http.server import BaseHTTPRequestHandler

    class Callback(BaseHTTPRequestHandler):
        def log_message(self, *_args) -> None:
            """Discard request and error messages before formatting OAuth parameters."""
            return None

        def do_GET(self):
            valid_host = self.headers.get_all("Host") == ["127.0.0.1:8767"]
            if not valid_host or len(self.path) > 4096:
                self.send_error(400, "Invalid callback")
                return
            try:
                outcome["result"] = complete(
                    session, "http://127.0.0.1:8767" + self.path, connection
                )
            except ValueError:
                if not session:
                    outcome["error"] = "Linear token exchange or secure storage failed"
                self.send_error(400, "Connection not completed")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(
                b"Linear connected to Code Factory. You may close this window."
            )

    return Callback


def _linear_connect_callback(session, connection, complete, *, announce=True):
    try:
        return _linear_wait_callback(session, connection, complete, announce=announce)
    finally:
        cancel_linear_oauth(session)


def _linear_wait_callback(session, connection, complete, *, announce=True):
    from http.server import HTTPServer
    import webbrowser

    outcome = {}
    handler = _linear_callback_handler(session, connection, complete, outcome)

    class LoopbackServer(HTTPServer):
        def get_request(self):
            client, address = super().get_request()
            client.settimeout(2)
            return client, address

    with LoopbackServer(("127.0.0.1", 8767), handler) as server:
        server.timeout = 1
        if announce:
            print(
                "Authorize Code Factory in Linear. Only your selected workspace will be connected.",
                file=sys.stderr,
            )
        if not webbrowser.open(session["authorization_url"]):
            raise ValueError(
                "Browser unavailable; configure a default browser and retry connect"
            )
        deadline = time.monotonic() + 180
        while not outcome and time.monotonic() < deadline:
            server.handle_request()
    if "error" in outcome:
        raise ValueError(outcome["error"])
    if "result" not in outcome:
        raise ValueError("Linear authorization timed out")
    return outcome["result"]


def disconnect_linear_connection(connection: str) -> dict[str, Any]:
    """Revoke provider credentials before removing the secure local record."""
    alias = _linear_alias(connection)
    with _linear_connection_lock(alias):
        record = _linear_vault_get(alias)
        if record is None:
            return {"connection": alias, "state": "DISCONNECTED"}
        _linear_http_form(
            _LINEAR_REVOKE,
            {"token": record["refresh_token"], "token_type_hint": "refresh_token"},
            revoke=True,
        )
        _linear_vault_delete(alias)
        return {"connection": alias, "state": "DISCONNECTED", "revocation": "CONFIRMED"}


def _issue_object(value):
    if not isinstance(value, dict):
        raise IssueIntegrationError("ISSUE_PROVIDER_FAILED: expected an object")
    return value


def _issue_description(value):
    """Flatten Jira ADF text without interpreting links, commands or rich objects."""
    if value is None:
        return ""
    if isinstance(value, str):
        return _issue_text(value)
    if not isinstance(value, dict):
        raise IssueIntegrationError("ISSUE_DESCRIPTION_INVALID")
    stack, texts, count = [(value, 0)], [], 0
    while stack:
        node, depth = stack.pop()
        count += 1
        if count > 4096 or depth > 32 or not isinstance(node, dict):
            raise IssueIntegrationError("ISSUE_DESCRIPTION_TOO_COMPLEX")
        if "text" in node:
            texts.append(_issue_text(node["text"]))
        content = node.get("content", [])
        if not isinstance(content, list):
            raise IssueIntegrationError("ISSUE_DESCRIPTION_INVALID")
        stack.extend((child, depth + 1) for child in reversed(content))
    return _issue_text("\n".join(texts)) if texts else ""


def _jira_executable(root):
    """Find a host install without using the current directory or project tools."""
    name = "acli.exe" if os.name == "nt" else "acli"
    excluded = (Path(root).resolve(), Path.cwd().resolve())
    for folder in os.get_exec_path():
        if not Path(folder).is_absolute():
            continue
        path = (Path(folder) / name).resolve()
        if any(path.is_relative_to(base) for base in excluded):
            continue
        if path.is_file() and os.access(path, os.X_OK):
            return path
    raise IssueIntegrationError("JIRA_CLI_REQUIRED")


def _jira_cli(root, args):
    """Launch only fixed Jira commands. Never relay CLI output to the web page."""
    from tempfile import TemporaryDirectory
    from .assembly_process import run_cli_detailed

    binary = _jira_executable(root)
    allowed = {
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "DISPLAY",
        "XAUTHORITY",
        "XDG_CONFIG_HOME",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "WAYLAND_DISPLAY",
    }
    env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
    env["PATH"] = os.pathsep.join((str(binary.parent), os.defpath))
    with TemporaryDirectory(prefix="factory-jira-") as work:
        result = run_cli_detailed(
            str(binary),
            args,
            Path(work),
            timeout=180 if "--web" in args else 30,
            max_stream_bytes=_ISSUE_LIMIT,
            env=env,
        )
    if not result["ok"]:
        raise IssueIntegrationError("JIRA_CLI_INCOMPLETE")
    return result["stdout"]


def jira_web_connect(root):
    """Atlassian CLI handles sign-in and retains the user's credentials."""
    _jira_cli(root, ["jira", "auth", "login", "--web"])
    return {"state": "AUTHORIZED", "provider": "jira"}


def _jira_web_fetch(root, issue, site):
    _issue_target("jira", issue, site)
    # Check the active site before disclosing even the ticket key.
    status = _jira_cli(root, ["jira", "auth", "status"]).decode("utf-8", "replace")
    sites = re.findall(
        r"(?<![\w.@/-])(?:https://)?([a-z0-9][a-z0-9-]{0,61}\.atlassian\.net)/?(?=\s|$)",
        status.lower(),
    )
    if set(sites) != {site.removeprefix("https://")}:
        raise IssueIntegrationError("JIRA_SITE_MISMATCH")
    raw = _jira_cli(
        root,
        [
            "jira",
            "workitem",
            "view",
            issue,
            "--fields",
            "summary,description,updated",
            "--json",
        ],
    )
    try:
        value = _issue_object(json.loads(raw, object_pairs_hook=_issue_pairs))
    except (ValueError, RecursionError):
        raise IssueIntegrationError("JIRA_CLI_INCOMPLETE") from None
    ident = _sync_positive_id(value.get("id"))
    if value.get("self") not in {
        f"{site}/rest/api/{version}/issue/{ident}" for version in ("2", "3")
    }:
        raise IssueIntegrationError("JIRA_SITE_MISMATCH")
    return _jira_issue_fields(value, issue)


def linear_issue_destinations(connection):
    """Fetch the completed states the user can see in one pinned organization."""
    query = (
        'query CFDestinations { workflowStates(first:100,filter:{type:{eq:"completed"}}) {'
        " pageInfo { hasNextPage } nodes { id name type team { id key name organization { id } } } } }"
    )
    with use_linear_connection(connection) as bound:
        page = _issue_object(_linear_sync_query(query, {}, "workflowStates"))
    nodes = page.get("nodes")
    if (
        not isinstance(nodes, list)
        or len(nodes) > 100
        or page.get("pageInfo") != {"hasNextPage": False}
    ):
        raise IssueIntegrationError("LINEAR_DESTINATIONS_INCOMPLETE")
    rows = [_linear_destination(n, bound["organization_id"]) for n in nodes]
    return sorted(rows, key=lambda r: (r["label"], r["completed_state"]))


def _linear_destination(node, organization):
    item = _issue_object(node)
    team = _issue_object(item.get("team"))
    if item.get("type") != "completed" or team.get("organization") != {
        "id": organization
    }:
        raise IssueIntegrationError("LINEAR_SYNC_STATE_UNVERIFIED")
    labels = [
        _issue_text(v, 128)
        for v in (team.get("key"), team.get("name"), item.get("name"))
    ]
    return {
        "team": _linear_sync_uuid(team.get("id")),
        "completed_state": _linear_sync_uuid(item.get("id")),
        "label": f"{labels[0]} · {labels[1]} → {labels[2]}",
    }


def _issue_fetch(provider, issue, site):
    _issue_target(provider, issue, site)
    if provider == "linear":
        value = _issue_graphql(
            issue,
            "query CFImport($id: String!) { issue(id: $id) { id identifier title description updatedAt } }",
            {"id": issue},
        ).get("issue")
        if not isinstance(value, dict) or value.get("identifier") != issue:
            raise IssueIntegrationError("ISSUE_IDENTITY_MISMATCH")
        return {
            "key": issue,
            "id": _issue_text(value.get("id"), 128),
            "title": _issue_text(value.get("title"), 512),
            "description": _issue_description(value.get("description")),
            "updated": _issue_text(value.get("updatedAt"), 128),
        }
    value = _issue_request(
        provider, issue, site, "GET", "?fields=summary,description,updated"
    )
    return _jira_issue_fields(value, issue)


def _jira_issue_fields(value, issue):
    if value.get("key") != issue or not isinstance(value.get("fields"), dict):
        raise IssueIntegrationError("ISSUE_IDENTITY_MISMATCH")
    fields = value["fields"]
    return {
        "key": issue,
        "id": _issue_text(value.get("id"), 128),
        "title": _issue_text(fields.get("summary"), 512),
        "description": _issue_description(fields.get("description")),
        "updated": _issue_text(fields.get("updated"), 128),
    }


def _issue_local(root, path):
    root, value = Path(root).resolve(), Path(path)
    if value.is_absolute() or ".." in value.parts:
        raise IssueIntegrationError("ISSUE_PATH_REJECTED")
    target = root / value
    for parent in [target, *target.parents]:
        if parent == root:
            break
        if parent.is_symlink() or (
            parent.exists() and getattr(parent.lstat(), "st_file_attributes", 0) & 1024
        ):
            raise IssueIntegrationError("ISSUE_PATH_REJECTED")
    try:
        target.resolve().relative_to(root)
    except ValueError:
        raise IssueIntegrationError("ISSUE_PATH_REJECTED") from None
    return target


def _issue_load(root, path, with_hash=False):
    with _issue_local(root, path).open("rb") as handle:
        raw = handle.read(_ISSUE_LIMIT + 1)
    if len(raw) > _ISSUE_LIMIT:
        raise IssueIntegrationError("ISSUE_INPUT_TOO_LARGE")
    value = json.loads(raw, object_pairs_hook=_issue_pairs)
    if not isinstance(value, dict):
        raise IssueIntegrationError("ISSUE_INPUT_INVALID")
    return (value, hashlib.sha256(raw).hexdigest()) if with_hash else value


def _issue_save(root, body, label):
    digest = _issue_digest(body)
    result = {**body, "sha256": digest}
    encoded = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if len(encoded.encode("utf-8")) > _ISSUE_LIMIT:
        raise IssueIntegrationError("ISSUE_OUTPUT_TOO_LARGE")
    relative = f".factory/issues/{label}-{digest}.json"
    target = _issue_local(root, relative)
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        with target.open("x", encoding="utf-8") as output:
            output.write(encoded)
            output.flush()
            os.fsync(output.fileno())
    except FileExistsError:
        if _issue_load(root, relative) != result:
            raise IssueIntegrationError("ISSUE_LOCAL_CONFLICT") from None
    return {**result, "path": relative}


def _issue_sealed(root, path, schema):
    value = _issue_load(root, path)
    core = {k: v for k, v in value.items() if k != "sha256"}
    if value.get("schema") != schema or value.get("sha256") != _issue_digest(core):
        raise IssueIntegrationError("ISSUE_BINDING_INVALID")
    return value


def import_issue(
    root: Path, provider: str, issue: str, *, site="", criteria=(), web=False
) -> dict:
    """Fetch one explicit issue; preserve untrusted text and operator requirements locally."""
    if web and provider != "jira":
        raise IssueIntegrationError("ISSUE_AUTH_MODE_INVALID")
    requirements = [_issue_text(item, 2048) for item in criteria]
    if len(requirements) > 64 or len(set(requirements)) != len(requirements):
        raise IssueIntegrationError("ISSUE_REQUIREMENTS_INVALID")
    return _issue_save(
        root,
        {
            "schema": "factory.issue-import.v1",
            "provider": provider,
            "site": site,
            "issue": _jira_web_fetch(root, issue, site)
            if web
            else _issue_fetch(provider, issue, site),
            "criteria": requirements,
            "content_trust": "UNTRUSTED_DATA",
            "execution": "NOT_RUN",
            "review_required": True,
        },
        "import",
    )


def _issue_draft(root, imported, contract, observations):
    from .workflow_audit import audit_workflows

    packet = _issue_sealed(root, imported, "factory.issue-import.v1")
    catalog, contract_hash = _issue_load(root, contract, with_hash=True)
    observations_value, observations_hash = _issue_load(
        root, observations, with_hash=True
    )
    receipt = audit_workflows(Path(root), contract, observations)
    if (contract_hash, observations_hash) != (
        receipt["contract_sha256"],
        receipt["observations_sha256"],
    ):
        raise IssueIntegrationError("ISSUE_EVIDENCE_CHANGED_DURING_REVIEW")
    requirements = [row["requirement"] for row in catalog.get("checks", [])]
    if not packet.get("criteria") or set(packet["criteria"]) != set(requirements):
        raise IssueIntegrationError(
            "ISSUE_REQUIREMENTS_UNMAPPED: review all ticket criteria"
        )
    observed = observations_value["observations"]
    bindings = [
        {
            "criterion": criterion,
            "checks": [
                {
                    "id": check["id"],
                    "profiles": check["profiles"],
                    "observations": [
                        {key: row[key] for key in ("profile", "status", "artifacts")}
                        for row in observed
                        if row["id"] == check["id"]
                    ],
                }
                for check in catalog["checks"]
                if check["requirement"] == criterion
            ],
        }
        for criterion in packet["criteria"]
    ]
    core = {
        "schema": "factory.issue-draft.v1",
        "import_path": imported,
        "import_sha256": packet["sha256"],
        "contract_path": contract,
        "observations_path": observations,
        "provider": packet["provider"],
        "site": packet["site"],
        "issue": packet["issue"]["key"],
        "issue_id": packet["issue"]["id"],
        "issue_updated": packet["issue"]["updated"],
        "workflow_receipt_sha256": receipt["receipt_sha256"],
        "candidate_sha256": receipt["candidate_sha256"],
        "declared_criteria_bindings": bindings,
        "criteria_assessment": "DECLARED_COVERAGE_NOT_SEMANTIC_VERIFICATION",
        "state": receipt["state"],
        "checks": receipt["checks"],
    }
    marker = _issue_digest(core)
    core["body"] = (
        f"Code Factory evidence update [cf-evidence:{marker}]\n"
        f"Workflow evidence: {receipt['state']}; declared checks: {receipt['checks']}.\n"
        f"Candidate: {receipt['candidate_sha256']}\n"
        f"Receipt: {receipt['receipt_sha256']}\n"
        "Criteria mapping is declared coverage, not semantic verification. "
        "This verifies recorded evidence completeness and hashes only. "
        "It does not certify software, approve release, or close this issue."
    )
    core["review_required"] = True
    return core


def draft_issue_update(
    root: Path, imported: str, contract: str, observations: str
) -> dict:
    """Prepare a source-current metadata-only comment from the existing workflow audit."""
    return _issue_save(
        root, _issue_draft(root, imported, contract, observations), "draft"
    )


def _issue_comments(provider, issue, site):
    if provider == "linear":
        issue_value = _issue_object(
            _issue_graphql(
                issue,
                "query CFDedup($id: String!) { issue(id: $id) { comments(first: 100) { nodes { id body } pageInfo { hasNextPage } } } }",
                {"id": issue},
            ).get("issue")
        )
        value = _issue_object(issue_value.get("comments"))
        if _issue_object(value.get("pageInfo")).get("hasNextPage") is not False:
            raise IssueIntegrationError("ISSUE_HISTORY_INCOMPLETE")
        rows = value.get("nodes")
    else:
        value = _issue_request(provider, issue, site, "GET", "/comment?maxResults=100")
        rows = value.get("comments")
        if (
            not isinstance(rows, list)
            or type(value.get("total")) is not int
            or value["total"] != len(rows)
        ):
            raise IssueIntegrationError("ISSUE_HISTORY_INCOMPLETE")
    if not isinstance(rows, list) or len(rows) > 100:
        raise IssueIntegrationError("ISSUE_HISTORY_INCOMPLETE")
    return [
        {
            "id": _issue_text(_issue_object(row).get("id"), 128),
            "body": _issue_description(row.get("body")),
        }
        for row in rows
    ]


def _issue_post(provider, issue, site, body, remote_id):
    if provider == "linear":
        value = _issue_object(
            _issue_graphql(
                issue,
                "mutation CFComment($input: CommentCreateInput!) { commentCreate(input: $input) { success comment { id body } } }",
                {"input": {"issueId": remote_id, "body": body}},
            ).get("commentCreate")
        )
        if value.get("success") is not True:
            raise IssueIntegrationError("ISSUE_DELIVERY_UNKNOWN")
        return _issue_object(value.get("comment")).get("id")
    adf = {
        "type": "doc",
        "version": 1,
        "content": [{"type": "paragraph", "content": [{"type": "text", "text": body}]}],
    }
    return _issue_request(provider, issue, site, "POST", "/comment", {"body": adf}).get(
        "id"
    )


def _issue_existing(rows, body):
    marker = body.splitlines()[0]
    matches = [row for row in rows if marker in row["body"]]
    if len(matches) > 1 or any(row["body"] != body for row in matches):
        raise IssueIntegrationError("ISSUE_REMOTE_CONFLICT")
    return matches[0]["id"] if matches else None


def publish_issue_update(root: Path, draft: str, confirmation: str) -> dict:
    """Send one exact confirmed comment; uncertain prior deliveries are never resent."""
    value = _issue_sealed(root, draft, "factory.issue-draft.v1")
    if confirmation != f"publish:{value['sha256']}":
        raise IssueIntegrationError(
            "ISSUE_CONFIRMATION_REQUIRED: approve exact draft digest"
        )
    current = _issue_draft(
        root, value["import_path"], value["contract_path"], value["observations_path"]
    )
    if _issue_digest(current) != value["sha256"]:
        raise IssueIntegrationError("ISSUE_DRAFT_STALE")
    provider, issue, site = value["provider"], value["issue"], value["site"]
    remote = _issue_fetch(provider, issue, site)
    if remote["id"] != value["issue_id"]:
        raise IssueIntegrationError("ISSUE_IDENTITY_MISMATCH")
    comment = _issue_existing(_issue_comments(provider, issue, site), value["body"])
    confirmation_record = _issue_save(
        root,
        {
            "schema": "factory.issue-confirmation.v1",
            "draft_sha256": value["sha256"],
            "candidate_sha256": value["candidate_sha256"],
            "provider": provider,
            "site": site,
            "issue": issue,
            "body_sha256": _issue_digest(value["body"]),
            "basis": "EXPLICIT_OPERATOR_CONFIRMATION_UNAUTHENTICATED",
            "scope": "COMMENT_ONLY",
        },
        "confirmation",
    )
    if comment is None:
        if remote["updated"] != value["issue_updated"]:
            raise IssueIntegrationError(
                "ISSUE_REMOTE_STALE: import changed requirements again"
            )
        attempt = _issue_local(root, f".factory/issues/attempt-{value['sha256']}.json")
        try:
            with attempt.open("x", encoding="utf-8") as output:
                output.write(
                    json.dumps({"draft_sha256": value["sha256"], "state": "RESERVED"})
                )
                output.flush()
                os.fsync(output.fileno())
        except FileExistsError:
            raise IssueIntegrationError(
                "ISSUE_DELIVERY_UNKNOWN: reconcile prior attempt before retry"
            ) from None
        comment = _issue_text(
            _issue_post(provider, issue, site, value["body"], remote["id"]), 128
        )
        if (
            _issue_existing(_issue_comments(provider, issue, site), value["body"])
            != comment
        ):
            raise IssueIntegrationError(
                "ISSUE_DELIVERY_UNKNOWN: comment readback not confirmed"
            )
    return _issue_save(
        root,
        {
            "schema": "factory.issue-delivery.v1",
            "draft_sha256": value["sha256"],
            "provider": provider,
            "issue": issue,
            "comment_id": comment,
            "confirmation_sha256": confirmation_record["sha256"],
            "state": "COMMENT_VERIFIED",
            "issue_closed": False,
            "release_approved": False,
        },
        "delivery",
    )


ISSUE_SYNC_SCHEMA = "factory.issue-sync.v1"
_SYNC_BINDING = "factory.issue-sync-binding.v1"
_SYNC_LIMIT = 50


def _sync_positive_id(value):
    text = str(value)
    if re.fullmatch(r"[1-9][0-9]{0,18}", text):
        return text
    raise IssueIntegrationError("ISSUE_SYNC_REMOTE_ID_INVALID")


def _sync_adf(text):
    return {
        "type": "doc",
        "version": 1,
        "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": line}]}
            for line in text.splitlines()
            if line
        ],
    }


def _sync_rest_token():
    value = os.environ.get("FACTORY_GITHUB_TOKEN", "")
    if not value or len(value) > 4096 or any(char.isspace() for char in value):
        raise IssueIntegrationError(
            "ISSUE_CREDENTIALS_MISSING: configure token privately"
        )
    return f"Bearer {value}"


class _CloudIssueTracker:
    """Use one authenticated cloud project with a fixed API origin."""

    def __init__(self, provider, site, project, completed_state, issue_type):
        self.provider = provider
        self.site = site
        self.project = project
        self.completed_state = completed_state
        self.issue_type = issue_type
        self._actor = None
        if provider == "github":
            self._bind_github()
        else:
            self._bind_jira()

    def _bind_github(self):
        match = re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}", self.project
        )
        if not match or self.project.split("/")[1] in {".", ".."}:
            raise IssueIntegrationError("ISSUE_SYNC_REPOSITORY_INVALID")
        self.api = "https://api.github.com"
        repository = _issue_object(self.request(f"/repos/{self.project}"))
        name = _issue_text(repository.get("full_name"), 140)
        if (
            name.casefold() != self.project.casefold()
            or repository.get("has_issues") is not True
        ):
            raise IssueIntegrationError("ISSUE_SYNC_REPOSITORY_UNVERIFIED")
        self.project = name
        self.target = _sync_positive_id(repository.get("id"))
        self.repo_node = _issue_text(repository.get("node_id"), 128)
        self._actor = _sync_positive_id(_issue_object(self.request("/user")).get("id"))
        self.issue_prefix = f"/repos/{self.project}/issues"

    def _bind_jira(self):
        _issue_target("jira", "CF-1", self.site)
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,30}|[1-9][0-9]{0,18}", self.project):
            raise IssueIntegrationError("ISSUE_SYNC_PROJECT_INVALID")
        self.api = f"{self.site}/rest/api/3"
        project = _issue_object(self.request(f"/project/{self.project}"))
        self.target = _sync_positive_id(project.get("id"))
        if self.project not in {project.get("key"), self.target}:
            raise IssueIntegrationError("ISSUE_SYNC_PROJECT_UNVERIFIED")
        self.project = _issue_text(project.get("key"), 32)
        self.issue_type = _sync_positive_id(self.issue_type)
        self.completed_state = _sync_positive_id(self.completed_state)
        self.issue_prefix = "/issue"

    @property
    def scope(self):
        return _issue_digest([self.provider, self.api, self.target])

    @property
    def actor(self):
        if self._actor is None:
            self._actor = _issue_text(
                _issue_object(self.request("/myself")).get("accountId"), 128
            )
        return self._actor

    def request(self, path, method="GET", payload=None, **options):
        auth = (
            _sync_rest_token()
            if self.provider == "github"
            else _issue_credentials("jira")
        )
        headers = {
            "Authorization": auth,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self.provider == "github":
            headers.update(Accept="application/vnd.github+json")
            headers["X-GitHub-Api-Version"] = "2022-11-28"
        request = urllib.request.Request(
            f"{self.api}{path}",
            data=canonical_json(payload) if payload is not None else None,
            headers=headers,
            method=method,
        )
        return _issue_http(request, **options)

    def body(self, body):
        return (
            body
            if self.provider == "github"
            else "\n".join(line for line in body.splitlines() if line)
        )

    def _github_query(self, query, variables, field):
        value = _issue_object(
            self.request("/graphql", "POST", {"query": query, "variables": variables})
        )
        if value.get("errors"):
            raise IssueIntegrationError(
                "ISSUE_PROVIDER_FAILED: incomplete GitHub response"
            )
        return _issue_object(_issue_object(value.get("data")).get(field))

    def _github_node(self, node):
        if _issue_object(node.get("repository")).get("id") != self.repo_node:
            raise IssueIntegrationError("ISSUE_SYNC_REMOTE_BINDING_INVALID")
        return _issue_text(node.get("id"), 128)

    def read(self, identifier):
        if self.provider == "github":
            key = _sync_positive_id(identifier)
            result = _issue_object(self.request(f"{self.issue_prefix}/{key}"))
            return self._github_row(result, key)
        _issue_target("jira", identifier, self.site)
        result = _issue_object(
            self.request(
                f"{self.issue_prefix}/{identifier}?fields=description,creator,project,status"
            )
        )
        return self._jira_row(result, identifier)

    def _github_row(self, value, key):
        origin = f"{self.api}/repos/{self.project}"
        if value.get("repository_url") != origin or "pull_request" in value:
            raise IssueIntegrationError("ISSUE_SYNC_REMOTE_BINDING_INVALID")
        actor = _issue_object(value.get("user")).get("id")
        if (
            _sync_positive_id(value.get("number")) != key
            or _sync_positive_id(actor) != self.actor
        ):
            raise IssueIntegrationError("ISSUE_SYNC_REMOTE_BINDING_INVALID")
        state = value.get("state")
        if state not in {"open", "closed"}:
            raise IssueIntegrationError("ISSUE_SYNC_REMOTE_STATE_INVALID")
        closed = "completed" if value.get("state_reason") == "completed" else "review"
        node_id = _issue_text(value.get("node_id"), 128)
        node = self._github_query(
            "query CFBoundIssue($id: ID!) { node(id: $id) { ... on Issue { id repository { id } } } }",
            {"id": node_id},
            "node",
        )
        if self._github_node(node) != node_id:
            raise IssueIntegrationError("ISSUE_SYNC_REMOTE_BINDING_INVALID")
        return {
            "id": _sync_positive_id(value.get("id")),
            "identifier": key,
            "team_id": self.target,
            "description": _issue_description(value.get("body")),
            "state_id": state,
            "state_type": closed if state == "closed" else "unstarted",
            "node": node_id,
        }

    def _jira_row(self, value, identifier):
        fields = _issue_object(value.get("fields"))
        project = _issue_object(fields.get("project"))
        actor = _issue_object(fields.get("creator")).get("accountId")
        if (
            project.get("id") != self.target
            or value.get("key") != identifier
            or actor != self.actor
        ):
            raise IssueIntegrationError("ISSUE_SYNC_REMOTE_BINDING_INVALID")
        status = _issue_object(fields.get("status"))
        category = _issue_object(status.get("statusCategory")).get("key")
        if category not in {"new", "indeterminate", "done"}:
            raise IssueIntegrationError("ISSUE_SYNC_REMOTE_STATE_INVALID")
        return {
            "id": _sync_positive_id(value.get("id")),
            "identifier": identifier,
            "team_id": self.target,
            "description": _issue_description(fields.get("description")),
            "state_id": _sync_positive_id(status.get("id")),
            "state_type": "completed" if category == "done" else "unstarted",
        }

    def search(self, delivery_key, expected_body):
        if self.provider == "github":
            query = urlencode(
                {
                    "q": f'repo:{self.project} is:issue in:body "{delivery_key}"',
                    "per_page": 10,
                }
            )
            result = _issue_object(self.request(f"/search/issues?{query}"))
            candidates = result.get("items")
            if result.get("incomplete_results") is not False or not isinstance(
                candidates, list
            ):
                raise IssueIntegrationError("ISSUE_HISTORY_INCOMPLETE")
            if result.get("total_count") != len(candidates):
                raise IssueIntegrationError("ISSUE_HISTORY_INCOMPLETE")
            identifiers = [
                _sync_positive_id(row["number"])
                for row in candidates
                if _sync_exact_block(expected_body, _issue_description(row.get("body")))
            ]
        else:
            result = _issue_object(
                self.request(
                    "/search/jql",
                    "POST",
                    {
                        "jql": f'project = {self.target} AND labels = "{delivery_key}"',
                        "fields": ["key"],
                        "maxResults": 2,
                    },
                )
            )
            candidates = result.get("issues")
            if result.get("isLast") is not True or not isinstance(candidates, list):
                raise IssueIntegrationError("ISSUE_HISTORY_INCOMPLETE")
            identifiers = [row["key"] for row in candidates]
        if len(identifiers) > 1:
            raise IssueIntegrationError("ISSUE_REMOTE_CONFLICT")
        return self.read(identifiers[0]) if identifiers else None

    def create(self, title, body, delivery_key):
        if self.provider == "github":
            value = self._github_query(
                "mutation CFCreate($input: CreateIssueInput!) { createIssue(input: $input) { issue { id number repository { id } } } }",
                {
                    "input": {
                        "repositoryId": self.repo_node,
                        "title": title,
                        "body": body,
                    }
                },
                "createIssue",
            )
            node = _issue_object(value.get("issue"))
            expected_id = self._github_node(node)
            issue = self.read(_sync_positive_id(node.get("number")))
            if issue["node"] != expected_id:
                raise IssueIntegrationError("ISSUE_SYNC_REMOTE_BINDING_INVALID")
            return issue
        value = _issue_object(
            self.request(
                self.issue_prefix,
                "POST",
                {
                    "fields": {
                        "project": {"id": self.target},
                        "issuetype": {"id": self.issue_type},
                        "summary": title,
                        "description": _sync_adf(body),
                        "labels": [delivery_key],
                    }
                },
            )
        )
        return self.read(_issue_text(value.get("key"), 48))

    def comments(self, issue):
        if self.provider == "github":
            node = self._github_query(
                "query CFComments($id: ID!) { node(id: $id) { ... on Issue { id repository { id } comments(first: 100) { pageInfo { hasNextPage } nodes { id body author { ... on User { databaseId } } } } } } }",
                {"id": issue["node"]},
                "node",
            )
            comments = _issue_object(node.get("comments"))
            if (
                self._github_node(node) != issue["node"]
                or _issue_object(comments.get("pageInfo")).get("hasNextPage")
                is not False
            ):
                raise IssueIntegrationError("ISSUE_HISTORY_INCOMPLETE")
            return self._owned_comments(comments.get("nodes"), "author", "databaseId")
        path = f"{self.issue_prefix}/{issue['id']}"
        value = _issue_object(self.request(f"{path}/comment?maxResults=100"))
        rows = value.get("comments")
        if not isinstance(rows, list) or value.get("total") != len(rows):
            raise IssueIntegrationError("ISSUE_HISTORY_INCOMPLETE")
        return self._owned_comments(rows, "author", "accountId")

    def _owned_comments(self, rows, actor_field, id_field):
        if not isinstance(rows, list) or len(rows) > 100:
            raise IssueIntegrationError("ISSUE_HISTORY_INCOMPLETE")
        return [
            {
                "id": _issue_text(row.get("id"), 128),
                "body": _issue_description(row.get("body")),
            }
            for row in rows
            if str(_issue_object(row.get(actor_field) or {}).get(id_field))
            == self.actor
        ]

    def comment(self, issue, body):
        if self.provider == "github":
            response = self._github_query(
                "mutation CFComment($input: AddCommentInput!) { addComment(input: $input) { subject { id } } }",
                {"input": {"subjectId": issue["node"], "body": body}},
                "addComment",
            )
            if _issue_object(response.get("subject")).get("id") != issue["node"]:
                raise IssueIntegrationError("ISSUE_SYNC_COMMENT_UNVERIFIED")
            return response
        path = f"{self.issue_prefix}/{issue['id']}"
        return self.request(f"{path}/comment", "POST", {"body": _sync_adf(body)})

    def close(self, issue, destination, reserve=None):
        new = self.read(issue["identifier"])
        if new["id"] != issue["id"] or new["description"] != issue["description"]:
            raise IssueIntegrationError("ISSUE_SYNC_REMOTE_BINDING_INVALID")
        if new["state_type"] == "completed":
            if new["state_id"] == destination and reserve is None:
                return new
            raise IssueIntegrationError("ISSUE_SYNC_CLOSE_UNVERIFIED")
        if new["state_type"] == "review":
            raise IssueIntegrationError("ISSUE_SYNC_REMOTE_STATE_INVALID")
        path = f"{self.issue_prefix}/{issue['id']}"
        if self.provider == "github":
            response = self._github_query(
                "mutation CFClose($input: CloseIssueInput!) { closeIssue(input: $input) { issue { id repository { id } } } }",
                {"input": {"issueId": new["node"], "stateReason": "COMPLETED"}},
                "closeIssue",
            )
            if self._github_node(_issue_object(response.get("issue"))) != new["node"]:
                raise IssueIntegrationError("ISSUE_SYNC_CLOSE_UNVERIFIED")
        else:
            if self.jira_destination(new) != destination:
                raise IssueIntegrationError("ISSUE_SYNC_COMPLETED_STATE_INVALID")
            if reserve is None:
                raise IssueIntegrationError("ISSUE_SYNC_TRANSITION_DELIVERY_UNKNOWN")
            reserve()
            self.request(
                f"{path}/transitions",
                "POST",
                {"transition": {"id": self.completed_state}},
                empty_response=True,
            )
        verified = self.read(issue["identifier"])
        if (
            verified["id"] != issue["id"]
            or verified["state_type"] != "completed"
            or verified["state_id"] != destination
            or verified["description"] != issue["description"]
        ):
            raise IssueIntegrationError("ISSUE_SYNC_CLOSE_UNVERIFIED")
        return verified

    def jira_destination(self, issue):
        path = f"{self.issue_prefix}/{issue['id']}"
        result = _issue_object(
            self.request(f"{path}/transitions?expand=transitions.fields")
        )
        transitions = result.get("transitions", [])
        allowed = [
            row
            for row in transitions
            if row.get("id") == self.completed_state
            and row.get("isAvailable") is not False
            and _issue_object(_issue_object(row.get("to")).get("statusCategory")).get(
                "key"
            )
            == "done"
        ]
        if len(allowed) != 1:
            raise IssueIntegrationError("ISSUE_SYNC_COMPLETED_STATE_INVALID")
        return _sync_positive_id(allowed[0]["to"].get("id"))


def _sync_git(root, *argv):
    import subprocess

    from .assembly_process import proof_child_environment

    try:
        result = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-C", str(root), *argv],
            capture_output=True,
            timeout=15,
            check=False,
            env=proof_child_environment(),
        )
    except subprocess.TimeoutExpired:
        raise IssueIntegrationError("ISSUE_SYNC_GIT_TIMEOUT") from None
    if result.returncode or len(result.stdout) > 1_000_000:
        raise IssueIntegrationError("ISSUE_SYNC_GIT_UNVERIFIED")
    return result.stdout.decode("utf-8", "strict").strip()


def _sync_checkout(root):
    if Path(_sync_git(root, "rev-parse", "--show-toplevel")).resolve() != root:
        raise IssueIntegrationError("ISSUE_SYNC_REQUIRES_REPO_ROOT")
    if _sync_git(
        root,
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
        "--ignore-submodules=none",
    ):
        raise IssueIntegrationError("ISSUE_SYNC_REQUIRES_CLEAN_WORKTREE")
    return (
        _sync_git(root, "symbolic-ref", "HEAD"),
        _sync_git(root, "rev-parse", "--verify", "HEAD"),
    )


def _sync_scan(root):
    from .adoption import run_repo_scan
    from .protocol import _sarif_result
    from .review_audits import _security_source_files

    result = run_repo_scan(root, deep=False)
    security = result["static_security"]
    python = security.get("python_ast_security", security)
    scope = {path.relative_to(root).as_posix() for path in _security_source_files(root)}
    coverage = python.get("audit_coverage", {})
    complete = (
        coverage.get("complete") is True
        and coverage.get("inventory_complete") is True
        and coverage.get("files_audited") == len(scope)
    )
    rows = [
        row
        for row in python.get("findings", [])
        if row.get("severity", "").upper() in {"HIGH", "CRITICAL"}
        and row.get("path") in scope
    ]
    findings = (
        {
            next(iter(_sarif_result(row)["partialFingerprints"].values())): row["path"]
            for row in rows
        }
        if complete and result["state"] == "BLOCKED"
        else {}
    )
    clear = complete and not python.get("findings") and result["state"] != "BLOCKED"
    _issue_save(
        root,
        {"schema": "factory.issue-sync-source.v1", "receipt": result},
        "source-scan",
    )
    return result["run_receipt_sha256"], findings, scope if clear else set(), complete


def _sync_first_proof(root, test, python):
    from .adoption import run_first_proof_on_repo

    base = _issue_local(root, ".factory/issues")
    base.mkdir(parents=True, exist_ok=True)
    out = Path(mkdtemp(prefix="proof-", dir=base))
    result = run_first_proof_on_repo(root, test=test, python=python, out_dir=out)
    activation = result["activation"]
    subject = activation["subject"]
    mutation = subject["mutation"]
    identity = _issue_digest(
        [
            "factory.first-proof-gap.v1",
            subject["test"],
            subject["function"],
            mutation["original"],
            mutation["broken"],
        ]
    )
    receipt = activation["proof_receipt_sha256"]
    if activation["marker"] == "HOLLOW_TEST_DETECTED":
        return receipt, {identity: subject["test"]}, set(), True
    if activation["marker"] == "TEST_CAUGHT_BREAK":
        return receipt, {}, {identity}, True
    raise IssueIntegrationError("ISSUE_SYNC_FIRST_PROOF_INCOMPLETE")


def _sync_key(root, branch, organization, team, test, python):
    from . import __version__

    policy = _issue_local(root, ".factory/tenant-read-contract.json")
    policy_hash = (
        _issue_load(root, policy.relative_to(root), with_hash=True)[1]
        if policy.is_file()
        else ""
    )
    scope = _issue_digest([str(root), branch, organization, team, test])
    profile = _issue_digest([__version__, policy_hash, test, python])
    return scope, profile


def _sync_bindings(root, scope):
    folder = _issue_local(root, ".factory/issues")
    if not folder.exists():
        return {}
    paths = sorted(folder.glob(f"sync-binding-{scope}-*.json"))
    if len(paths) > _SYNC_LIMIT:
        raise IssueIntegrationError("ISSUE_SYNC_SCOPE_LIMIT")
    result = {}
    for path in paths:
        binding = _issue_load(root, path.relative_to(root))
        body = {key: val for key, val in binding.items() if key != "sha256"}
        if (
            binding.get("sha256") != _issue_digest(body)
            or body.get("schema") != _SYNC_BINDING
        ):
            raise IssueIntegrationError("ISSUE_SYNC_BINDING_INVALID")
        if body["scope"] != scope or path.name != _sync_binding_name(
            scope, body["finding"]
        ):
            raise IssueIntegrationError("ISSUE_SYNC_BINDING_INVALID")
        result[body["finding"]] = body
    return result


def _sync_binding_name(scope, finding):
    if not re.fullmatch(r"[0-9a-f]{64}", finding):
        raise IssueIntegrationError("ISSUE_SYNC_FINDING_INVALID")
    return f"sync-binding-{scope}-{finding}.json"


def _sync_record_binding(root, payload):
    name = _sync_binding_name(payload["scope"], payload["finding"])
    target = _issue_local(root, Path(".factory/issues") / name)
    raw = canonical_json({**payload, "sha256": _issue_digest(payload)})
    with target.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _sync_remote_id(binding):
    from uuid import NAMESPACE_URL, uuid5

    return str(
        uuid5(
            NAMESPACE_URL,
            f"factory.issue-sync.v1:{binding['scope']}:{binding['finding']}",
        )
    )


def _sync_open_body(binding):
    return (
        f"Code Factory finding {binding['finding']}\n\n"
        f"Opening receipt SHA-256: `{binding['receipt']}`"
    )


def _sync_verify_binding(binding, issue, team):
    if issue["team_id"] != team or not _sync_exact_block(
        _sync_open_body(binding), issue["description"]
    ):
        raise IssueIntegrationError("ISSUE_SYNC_REMOTE_BINDING_INVALID")


def _sync_exact_block(body, description):
    expected = body.splitlines()
    actual = (description or "").splitlines()
    return (
        sum(
            actual[index : index + len(expected)] == expected
            for index in range(len(actual) - len(expected) + 1)
        )
        == 1
    )


def _sync_open(binding, team):
    finding = binding["finding"]
    body = _sync_open_body(binding)
    issue_id = _sync_remote_id(binding)
    issue = linear_sync_issue(issue_id)
    if issue is None:
        issue = linear_sync_create(
            issue_id, team, f"Code Factory remediation {finding[:12]}", body
        )
    _sync_verify_binding(binding, issue, team)
    return issue


def _sync_create_reserved(root, path, payload):
    target = _issue_local(root, path)
    with target.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(payload))
        stream.flush()
        os.fsync(stream.fileno())


def _sync_rest_issue(root, binding, tracker, *, create):
    reference = _issue_digest([binding["scope"], binding["finding"]])
    relative = f".factory/issues/sync-rest-{reference}"
    try:
        attempt = _issue_load(root, f"{relative}-attempt.json")
    except FileNotFoundError:
        if not create:
            return None
        return _sync_new_rest_issue(root, relative, binding, tracker)
    marker = _issue_text(attempt.get("marker"), 80)
    if (
        not re.fullmatch(r"cfsync[0-9a-f]{40}", marker)
        or attempt.get("actor") != tracker.actor
    ):
        raise IssueIntegrationError("ISSUE_SYNC_REMOTE_BINDING_INVALID")
    body = _sync_rest_body(tracker, binding, marker)
    try:
        delivery = _issue_load(root, f"{relative}-delivery.json")
    except FileNotFoundError:
        issue = tracker.search(marker, body)
        if issue is None:
            raise IssueIntegrationError("ISSUE_SYNC_ISSUE_DELIVERY_UNKNOWN")
        return _sync_record_rest_delivery(root, relative, issue, body)
    issue = tracker.read(delivery["identifier"])
    if issue["id"] != delivery["id"] or not _sync_exact_block(
        body, issue["description"]
    ):
        raise IssueIntegrationError("ISSUE_SYNC_REMOTE_BINDING_INVALID")
    return issue


def _sync_rest_body(tracker, binding, marker):
    return tracker.body(f"{_sync_open_body(binding)}\nDelivery key: {marker}")


def _sync_new_rest_issue(root, relative, binding, tracker):
    marker = f"cfsync{secrets.token_hex(20)}"
    body = _sync_rest_body(tracker, binding, marker)
    _sync_create_reserved(
        root, f"{relative}-attempt.json", {"marker": marker, "actor": tracker.actor}
    )
    title = f"Code Factory remediation {binding['finding'][:12]}"
    issue = tracker.create(title, body, marker)
    return _sync_record_rest_delivery(root, relative, issue, body)


def _sync_record_rest_delivery(root, relative, issue, body):
    if not _sync_exact_block(body, issue["description"]):
        raise IssueIntegrationError("ISSUE_SYNC_REMOTE_BINDING_INVALID")
    _sync_create_reserved(
        root,
        f"{relative}-delivery.json",
        {
            "identifier": issue["identifier"],
            "id": issue["id"],
        },
    )
    return issue


def _sync_comments(issue, tracker):
    return (
        tracker.comments(issue)
        if tracker
        else _issue_comments("linear", issue["identifier"], "")
    )


def _sync_post_verification(issue, body, tracker):
    if tracker:
        tracker.comment(issue, body)
    else:
        _issue_post("linear", issue["identifier"], "", body, issue["id"])


def _sync_verify_comment(root, binding, issue, context):
    tracker = context.get("tracker")
    identity = [issue["id"], context["head"], binding["receipt"]]
    if tracker:
        identity.append(tracker.scope)
    proof_id = _issue_digest(identity)
    relative = f".factory/issues/sync-verify-{proof_id}.json"
    try:
        prior = _issue_load(root, relative)
    except FileNotFoundError:
        prior = None
    receipt = prior["receipt"] if prior else context["receipt"]
    if not re.fullmatch(r"[0-9a-f]{64}", receipt):
        raise IssueIntegrationError("ISSUE_SYNC_COMMENT_UNVERIFIED")
    marker = f"Code Factory re-verification [cf-verify:{proof_id}]"
    body = (
        f"{marker}\nOpening receipt: {binding['receipt']}\nVerified receipt: {receipt}"
    )
    if _issue_existing(_sync_comments(issue, tracker), body) is not None:
        return receipt
    if prior:
        raise IssueIntegrationError("ISSUE_SYNC_COMMENT_DELIVERY_UNKNOWN")
    attempt = _issue_local(root, relative)
    if _sync_checkout(root) == (context["branch"], context["head"]):
        with attempt.open("x", encoding="utf-8") as stream:
            json.dump({"receipt": receipt}, stream)
            stream.flush()
            os.fsync(stream.fileno())
        _sync_post_verification(issue, body, tracker)
        if _issue_existing(_sync_comments(issue, tracker), body) is not None:
            return receipt
    raise IssueIntegrationError("ISSUE_SYNC_COMMENT_UNVERIFIED")


def _sync_open_findings(root, context, bindings, findings):
    rows = []
    tracker = context.get("tracker")
    for finding, subject in sorted(findings.items()):
        binding = bindings.get(finding)
        if binding is None:
            binding = {
                "schema": _SYNC_BINDING,
                "scope": context["scope"],
                "profile": context["profile"],
                "finding": finding,
                "subject": subject,
                "head": context["head"],
                "receipt": context["receipt"],
            }
            _sync_record_binding(root, binding)
        if _sync_checkout(root) != (context["branch"], context["head"]):
            raise IssueIntegrationError("ISSUE_SYNC_CHECKOUT_CHANGED")
        issue = (
            _sync_rest_issue(root, binding, tracker, create=True)
            if tracker
            else _sync_open(binding, context["team"])
        )
        rows.append(
            {
                "finding": finding,
                "issue": issue["identifier"],
                "action": "RECURRENCE_REVIEW_REQUIRED"
                if issue["state_type"] in {"completed", "review"}
                else "TRACKED",
            }
        )
    return rows


def _sync_has_fix(root, binding, context, proof):
    if context["head"] == binding["head"]:
        return False
    tested = proof["test"] and binding["finding"] in proof["cleared"]
    scanned = not proof["test"] and binding["subject"] in proof["cleared"]
    if not (tested or scanned):
        return False
    try:
        _sync_git(root, "merge-base", "--is-ancestor", binding["head"], context["head"])
    except IssueIntegrationError:
        return False
    return True


def _sync_close_destination(root, tracker, issue):
    if tracker.provider == "github":
        return "closed"
    relative = _sync_jira_transition_path(tracker, issue)
    try:
        prior = _issue_load(root, f"{relative}-plan.json")
    except FileNotFoundError:
        if issue["state_type"] == "completed":
            return None
        status = tracker.jira_destination(issue)
        _sync_create_reserved(root, f"{relative}-plan.json", {"status": status})
        return status
    status = _sync_positive_id(prior.get("status"))
    try:
        attempted = _issue_load(root, f"{relative}-attempt.json").get("status")
    except FileNotFoundError:
        return None if issue["state_type"] == "completed" else status
    if attempted != status or issue["state_type"] != "completed":
        raise IssueIntegrationError("ISSUE_SYNC_TRANSITION_DELIVERY_UNKNOWN")
    return status


def _sync_jira_transition_path(tracker, issue):
    key = _issue_digest([tracker.scope, issue["id"], tracker.completed_state])
    return f".factory/issues/sync-jira-transition-{key}"


def _sync_close_cloud(root, tracker, issue, destination):
    if tracker.provider == "github" or issue["state_type"] == "completed":
        return tracker.close(issue, destination)
    relative = _sync_jira_transition_path(tracker, issue)

    def reserve():
        _sync_create_reserved(root, f"{relative}-attempt.json", {"status": destination})

    return tracker.close(issue, destination, reserve=reserve)


def _sync_remote_review(issue, tracker, destination):
    if issue["state_type"] == "review":
        return True
    return bool(
        tracker
        and issue["state_type"] == "completed"
        and issue["state_id"] != destination
    )


def _sync_close_findings(root, context, bindings, proof):
    rows = []
    tracker = context.get("tracker")
    for finding, binding in sorted(bindings.items()):
        if not _sync_has_fix(root, binding, context, proof):
            continue
        issue = (
            _sync_rest_issue(root, binding, tracker, create=False)
            if tracker
            else linear_sync_issue(_sync_remote_id(binding))
        )
        if issue is None:
            continue
        destination = _sync_close_destination(root, tracker, issue) if tracker else None
        if _sync_remote_review(issue, tracker, destination):
            rows.append(
                {
                    "finding": finding,
                    "issue": issue["identifier"],
                    "action": "REMOTE_STATE_REVIEW_REQUIRED",
                }
            )
            continue
        if not tracker:
            _sync_verify_binding(binding, issue, context["team"])
        receipt = _sync_verify_comment(root, binding, issue, context)
        if _sync_checkout(root) != (context["branch"], context["head"]):
            raise IssueIntegrationError("ISSUE_SYNC_CHECKOUT_CHANGED")
        issue = (
            _sync_close_cloud(root, tracker, issue, destination)
            if tracker
            else linear_sync_transition(
                issue["id"],
                context["team"],
                context["completed_state"],
                issue["description"],
            )
        )
        rows.append(
            {
                "finding": finding,
                "issue": issue["identifier"],
                "action": "VERIFIED_CLOSED",
                "verification_receipt_sha256": receipt,
            }
        )
    return rows


def _sync_profile_review(bindings, profile):
    return [
        {"finding": finding, "action": "PROFILE_REVIEW_REQUIRED"}
        for finding, binding in sorted(bindings.items())
        if binding["profile"] != profile
    ]


def _sync_apply(root, context, proof):
    folder = _issue_local(root, ".factory/issues")
    folder.mkdir(parents=True, exist_ok=True)
    lock = _issue_local(
        root, folder.relative_to(root) / f"sync-{context['scope']}.lock"
    )
    with _issue_file_lock(lock, "ISSUE_SYNC_BUSY"):
        if _sync_checkout(root) != (context["branch"], context["head"]):
            raise IssueIntegrationError("ISSUE_SYNC_CHECKOUT_CHANGED")
        bindings = _sync_bindings(root, context["scope"])
        if len(set(bindings) | set(proof["findings"])) > _SYNC_LIMIT:
            raise IssueIntegrationError("ISSUE_SYNC_SCOPE_LIMIT")
        reviews = _sync_profile_review(bindings, context["profile"])
        review_findings = {row["finding"] for row in reviews}
        findings = {
            finding: subject
            for finding, subject in proof["findings"].items()
            if finding not in review_findings
        }
        compatible = {
            finding: binding
            for finding, binding in bindings.items()
            if finding not in review_findings
        }
        return (
            reviews
            + _sync_open_findings(root, context, compatible, findings)
            + _sync_close_findings(root, context, compatible, proof)
        )


def _sync_preview(root, context, proof, connection, python):
    rows = [
        {"finding": finding, "action": "PROPOSE_TRACK"}
        for finding in sorted(proof["findings"])
    ]
    organization = _sync_organization(context, connection)
    if not organization:
        return rows
    scope, profile = _sync_key(
        root,
        context["branch"],
        organization,
        context["team"],
        proof["test"],
        python,
    )
    bindings = _sync_bindings(root, scope)
    reviews = _sync_profile_review(bindings, profile)
    review_findings = {row["finding"] for row in reviews}
    rows = reviews + [row for row in rows if row["finding"] not in review_findings]
    rows.extend(
        {"finding": finding, "action": "PROPOSE_VERIFY_CLOSE"}
        for finding, binding in sorted(bindings.items())
        if finding not in review_findings
        and _sync_has_fix(root, binding, context, proof)
    )
    return rows


def _sync_organization(context, connection):
    tracker = context.get("tracker")
    if tracker:
        return tracker.scope
    try:
        return linear_connection_status(connection).get("organization_id")
    except IssueIntegrationError:
        return None


def _sync_run(root, context, proof, connection, python, *, apply):
    if not apply:
        return _sync_preview(root, context, proof, connection, python)
    tracker = context.get("tracker")
    if tracker:
        scope, profile = _sync_key(
            root,
            context["branch"],
            tracker.scope,
            context["team"],
            proof["test"],
            python,
        )
        context.update(scope=scope, profile=profile)
        return _sync_apply(root, context, proof)
    with use_linear_connection(connection, write=True) as identity:
        linear_sync_validate_state(context["team"], context["completed_state"])
        scope, profile = _sync_key(
            root,
            context["branch"],
            identity["organization_id"],
            context["team"],
            proof["test"],
            python,
        )
        context.update(scope=scope, profile=profile)
        return _sync_apply(root, context, proof)


def sync_proof_issues(
    root: Path,
    *,
    connection=None,
    team=None,
    completed_state=None,
    provider="linear",
    project=None,
    site="",
    issue_type=None,
    test=None,
    python=None,
    apply=False,
):
    """Run the gate locally and apply its evidence only under an authorized connection."""
    root = Path(root).resolve()
    branch, head = _sync_checkout(root)
    tracker = _sync_target(
        provider, connection, team, site, project, completed_state, issue_type
    )
    receipt, findings, cleared, complete = (
        _sync_first_proof(root, test, python) if test else _sync_scan(root)
    )
    if len(findings) > _SYNC_LIMIT:
        raise IssueIntegrationError("ISSUE_SYNC_SCOPE_LIMIT")
    if _sync_checkout(root) != (branch, head):
        raise IssueIntegrationError("ISSUE_SYNC_CHECKOUT_CHANGED")
    proof = {"test": test, "findings": findings, "cleared": cleared}
    context = {
        "team": tracker.target if tracker else team,
        "completed_state": completed_state,
        "branch": branch,
        "head": head,
        "receipt": receipt,
        "tracker": tracker,
    }
    rows = (
        _sync_run(root, context, proof, connection, python, apply=apply)
        if complete
        else []
    )
    return _issue_save(
        root, _sync_receipt(provider, context, proof, rows, complete, apply), "sync"
    )


def _sync_receipt(provider, context, proof, rows, complete, apply):
    review_required = sum(row["action"].endswith("_REVIEW_REQUIRED") for row in rows)
    if not complete:
        state = "INCOMPLETE"
    elif not apply:
        state = "PREVIEW"
    else:
        state = "REVIEW_REQUIRED" if review_required else "APPLIED"
    return {
        "schema": ISSUE_SYNC_SCHEMA,
        "provider": provider,
        "gate": "first-proof" if proof["test"] else "python-static",
        "head": context["head"],
        "proof_receipt_sha256": context["receipt"],
        "team": context["team"],
        "proof_outcome": "GAP"
        if proof["findings"]
        else ("CHECK_PASSED" if proof["cleared"] else "INCOMPLETE"),
        "state": state,
        "review_required": review_required,
        "actions": rows,
    }


def _sync_target(
    provider, connection, team, site, project, completed_state, issue_type
):
    if provider == "linear" and connection and not any((project, site, issue_type)):
        _linear_sync_uuid(team)
        _linear_sync_uuid(completed_state)
        return None
    if not isinstance(project, str) or not project or connection or team:
        raise IssueIntegrationError("ISSUE_SYNC_TARGET_INVALID")
    github = provider == "github" and not any((site, completed_state, issue_type))
    jira = provider == "jira" and all((site, completed_state, issue_type))
    if github or jira:
        return _CloudIssueTracker(provider, site, project, completed_state, issue_type)
    raise IssueIntegrationError("ISSUE_SYNC_TARGET_INVALID")
