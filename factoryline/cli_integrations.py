"""Bounded, lazily loaded MCP and Junie integration CLI."""

from __future__ import annotations

import json
import os
import sys
import time
from contextlib import nullcontext
from functools import partial
from pathlib import Path
from typing import Any

COMMAND_GROUP = "integrations"
OWNER = "agent-integration-maintainers"
LINEAR_OAUTH_CLIENT_ID = "4c540bba7b45718fd184277ee85adca6"


def add_parser(sub: Any) -> None:
    """Register MCP and Junie integration commands without loading adapters."""
    _add_issues_parser(sub)
    mcp = sub.add_parser("mcp", help="serve or inspect the local read-only MCP adapter")
    mcp_sub = mcp.add_subparsers(required=True, dest="mcp_cmd")
    mcp_status = mcp_sub.add_parser(
        "status", help="show the local read-only MCP boundary"
    )
    mcp_status.add_argument("--root", default=".")
    mcp_status.add_argument("--json", action="store_true")
    mcp_config = mcp_sub.add_parser(
        "config", help="render copy-only setup for a local stdio MCP client"
    )
    mcp_config.add_argument("--root", default=".")
    mcp_config.add_argument(
        "--client",
        choices=[
            "generic",
            "cursor",
            "opencode",
            "codex",
            "junie",
            "copilot",
            "devin",
            "t3",
        ],
        default="generic",
    )
    mcp_config.add_argument("--json", action="store_true")
    mcp_install = mcp_sub.add_parser(
        "install", help="install one explicit, secret-free project MCP entry"
    )
    mcp_install.add_argument("--root", default=".")
    mcp_install.add_argument(
        "--client", choices=["junie", "copilot", "t3"], required=True
    )
    mcp_install.add_argument("--t3-home", type=Path, help="explicit T3 data directory")
    mcp_install.add_argument(
        "--t3-project-id", help="limit the entry to this T3 project"
    )
    mcp_install.add_argument("--confirmation", required=True)
    mcp_install.add_argument("--json", action="store_true")
    mcp_request = mcp_sub.add_parser(
        "request", help="evaluate one self-contained stateless JSON-RPC request"
    )
    mcp_request.add_argument("request", help="workspace-relative JSON request file")
    mcp_request.add_argument("--root", default=".")
    mcp_request.add_argument("--json", action="store_true")
    mcp_serve = mcp_sub.add_parser(
        "serve", help="serve newline-delimited JSON-RPC over stdio"
    )
    mcp_serve.add_argument("--root", default=".")
    mcp_serve.add_argument("--profile", choices=["full", "devin"], default="full")
    mcp_http = mcp_sub.add_parser(
        "serve-http", help="serve stateless MCP Streamable HTTP on loopback only"
    )
    mcp_http.add_argument("--root", default=".")
    mcp_http.add_argument("--port", type=int, default=8765)
    mcp_http.add_argument(
        "--token-env",
        default="FACTORY_MCP_HTTP_TOKEN",
        help="environment variable containing a local bearer token (minimum 24 characters)",
    )
    mcp_http.add_argument(
        "--auth-mode",
        choices=["local-token", "oidc"],
        default="local-token",
        help="use a local shared token or verify an OIDC JWT against pinned issuer, audience, and JWKS",
    )
    mcp_http.add_argument("--oidc-issuer-env", default="FACTORY_MCP_OIDC_ISSUER")
    mcp_http.add_argument("--oidc-audience-env", default="FACTORY_MCP_OIDC_AUDIENCE")
    mcp_http.add_argument("--oidc-jwks-url-env", default="FACTORY_MCP_OIDC_JWKS_URL")
    mcp_http.add_argument("--oidc-tenant-env", default="FACTORY_MCP_OIDC_TENANT_ID")
    mcp_http.add_argument(
        "--oidc-required-group-env", default="FACTORY_MCP_OIDC_REQUIRED_GROUP"
    )
    mcp_http.add_argument(
        "--allow-origin",
        action="append",
        default=[],
        help="exact browser Origin to permit. Use PORT or {port} for the bound port on a loopback origin",
    )

    junie = sub.add_parser(
        "junie", help="inspect or explicitly install the local Junie FactoryLine pack"
    )
    junie_sub = junie.add_subparsers(required=True, dest="junie_cmd")
    junie_taxonomy_parser = junie_sub.add_parser(
        "taxonomy", help="show the complete progressive Junie FactoryLine taxonomy"
    )
    junie_taxonomy_parser.add_argument("--root", default=".")
    junie_taxonomy_parser.add_argument("--json", action="store_true")
    junie_manifest_parser = junie_sub.add_parser(
        "manifest", help="show the copy-only Junie FactoryLine project-pack manifest"
    )
    junie_manifest_parser.add_argument("--root", default=".")
    junie_manifest_parser.add_argument("--json", action="store_true")
    junie_install = junie_sub.add_parser(
        "install",
        help="install secret-free project Junie guidance and MCP config after exact confirmation",
    )
    junie_install.add_argument("--root", default=".")
    junie_install.add_argument("--confirmation", required=True)
    junie_install.add_argument("--json", action="store_true")
    junie_contribution = junie_sub.add_parser(
        "contribution",
        help="validate a Junie-declared FactoryLine contribution from a local JSON object",
    )
    junie_contribution.add_argument("--root", default=".")
    junie_contribution.add_argument(
        "--declaration", required=True, help="workspace-relative JSON declaration file"
    )
    junie_contribution.add_argument("--json", action="store_true")


def run(args: Any) -> int:
    """Execute one MCP or Junie integration command."""
    if args.cmd == "issues":
        return _run_issues(args)
    if args.cmd == "mcp":
        return _run_mcp(args)
    return _run_junie(args)


def _add_issues_parser(sub):
    parser = sub.add_parser(
        "issues", help="import a ticket or review/send exact CF evidence"
    )
    parser.add_argument(
        "action",
        choices=[
            "connect",
            "status",
            "disconnect",
            "import",
            "draft",
            "publish",
            "sync",
            "manifest",
        ],
    )
    parser.add_argument(
        "--connection", help="your local Linear connection name, for example work"
    )
    parser.add_argument(
        "--client-id",
        help="public Linear OAuth application ID (advanced/self-hosted setup)",
    )
    parser.add_argument("--root", default=".")
    parser.add_argument(
        "--expert-token",
        action="store_true",
        help="explicit advanced use of private environment credentials instead of a connection",
    )
    parser.add_argument("--provider", choices=["linear", "jira", "github"])
    parser.add_argument("--issue", help="project issue key, for example APP-123")
    parser.add_argument("--site", default="", help="HTTPS Jira Cloud site (Jira only)")
    parser.add_argument(
        "--criterion",
        action="append",
        default=[],
        help="operator-reviewed acceptance criterion; repeat as needed",
    )
    parser.add_argument("--imported", help="workspace-relative imported issue JSON")
    parser.add_argument("--contract", help="existing workflow audit contract")
    parser.add_argument("--observations", help="existing workflow audit observations")
    parser.add_argument("--draft", help="workspace-relative exact comment draft")
    parser.add_argument(
        "--confirmation", help="publish:<draft sha256>; required for external write"
    )
    parser.add_argument("--json", action="store_true")
    parser.add_argument(
        "--enable-sync",
        action="store_true",
        help="request Linear issue write permission during connect",
    )
    parser.add_argument("--team", help="Linear team UUID for issue sync")
    parser.add_argument("--project", help="GitHub owner/repository or Jira project key")
    parser.add_argument(
        "--issue-type", help="Jira issue type ID for new tracked issues"
    )
    parser.add_argument("--python", help="trusted project interpreter for --test")
    parser.add_argument(
        "--completed-state",
        help="Linear completed state UUID or Jira transition ID into Done",
    )
    parser.add_argument(
        "--test",
        help="run First Proof on this trusted local pytest test instead of the static scan",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="allow this sync run to create or close issues in the chosen tracker",
    )


def _issue_arguments(args, names):
    if any(not getattr(args, name) for name in names):
        raise ValueError("required issue action arguments missing")


def _run_issues(args):
    from .integrations import use_linear_connection

    try:
        if args.action in {"connect", "status", "disconnect"}:
            value = _linear_connection_operation(args)
        elif args.action == "sync":
            return _run_issue_sync(args)
        elif args.action == "manifest":
            return _print_issue_manifest(args)
        else:
            if args.provider == "jira" and (args.connection or not args.expert_token):
                raise ValueError("Jira requires explicit expert token mode")
            if args.action != "draft" and not args.connection and not args.expert_token:
                raise ValueError(
                    "Connect your workspace or explicitly select expert token mode"
                )
            context = (
                use_linear_connection(args.connection)
                if args.connection and args.action != "draft"
                else nullcontext()
            )
            with context:
                return _run_issue_evidence(args)
    except (ValueError, OSError, KeyError, TypeError):
        print(
            "Linear connection incomplete. Use issues connect --connection work, or select --expert-token for advanced environment credentials. Check OAuth app configuration and the OS credential vault.",
            file=sys.stderr,
        )
        return 2
    print(
        json.dumps(value, indent=2, sort_keys=True)
        if args.json
        else f"Linear connection: {value.get('state', 'INCOMPLETE')}"
    )
    return 0


def _print_issue_manifest(args):
    from importlib.resources import files

    if args.provider in {"github", "jira"}:
        print(json.dumps(_rest_issue_manifest(args.provider), indent=2))
        return 0
    print(
        files("factoryline")
        .joinpath("data", "linear-agent-profile.json")
        .read_text(encoding="utf-8"),
        end="",
    )
    return 0


def _rest_issue_manifest(provider):
    github = provider == "github"
    inputs = {"project": "Owner/repository" if github else "Jira project key or ID"}
    preview = [
        "factory",
        "issues",
        "sync",
        "--provider",
        provider,
        "--expert-token",
        "--project",
        "{project}",
        "--json",
    ]
    if not github:
        inputs.update(
            site="Jira Cloud HTTPS site",
            issue_type="Issue type ID",
            completed_state="Transition ID into the Done category",
        )
        preview.extend(
            [
                "--site",
                "{site}",
                "--issue-type",
                "{issue_type}",
                "--completed-state",
                "{completed_state}",
            ]
        )
    return {
        "schema": "factory.issue-agent-profile.v1",
        "provider": provider,
        "inputs": inputs,
        "authorization": {
            "method": "operator-configured-secret-environment",
            "variable_names": ["FACTORY_GITHUB_TOKEN"]
            if github
            else [
                "FACTORY_JIRA_EMAIL",
                "FACTORY_JIRA_TOKEN",
            ],
        },
        "commands": {
            "preview": preview,
            "apply": {
                "arguments": [*preview, "--apply"],
                "approval": "Get approval for issue creation and status updates in the specific project.",
            },
        },
        "execution": {
            "automatic": ["preview"],
            "substitution": "Pass approved inputs as individual arguments without shell interpolation.",
        },
    }


def _run_issue_sync(args):
    from .integrations import IssueIntegrationError, sync_proof_issues

    try:
        provider = args.provider or "linear"
        if args.expert_token != (provider in {"github", "jira"}):
            raise IssueIntegrationError("ISSUE_SYNC_AUTH_MODE_INVALID")
        result = sync_proof_issues(
            Path(args.root),
            connection=args.connection,
            team=args.team,
            completed_state=args.completed_state,
            provider=provider,
            project=args.project,
            site=args.site,
            issue_type=args.issue_type,
            test=args.test,
            python=args.python,
            apply=args.apply,
        )
    except (ValueError, OSError, KeyError) as exc:
        reason = str(exc) if isinstance(exc, IssueIntegrationError) else ""
        return _print_issue_sync_error(reason, json_output=args.json)
    _print_issue_sync_result(result, json_output=args.json)
    return 0 if result["state"] in {"PREVIEW", "APPLIED"} else 2


def _print_issue_sync_error(reason, *, json_output):
    messages = {
        "ISSUE_SYNC_REMOTE_BINDING_INVALID": "Check the tracker project and restore the original finding ID and opening receipt block before retrying.",
        "ISSUE_SYNC_ISSUE_DELIVERY_UNKNOWN": "Issue creation is unconfirmed. Inspect the tracker and retry after the original issue is visible in search.",
        "ISSUE_SYNC_COMPLETED_STATE_INVALID": "Choose an available Jira transition into the Done category.",
        "ISSUE_SYNC_TRANSITION_DELIVERY_UNKNOWN": "A Jira transition is unconfirmed. Review the ticket history and current status before proceeding.",
        "ISSUE_SYNC_AUTH_MODE_INVALID": "Use a named OAuth connection for Linear or explicit expert token mode for GitHub or Jira.",
    }
    if reason not in messages:
        reason = "ISSUE_SYNC_INCOMPLETE"
    message = "Issue sync incomplete. " + messages.get(
        reason,
        "Check the local proof, tracker settings, and authorization. Review any pending delivery before retrying.",
    )
    if json_output:
        print(json.dumps({"state": "INCOMPLETE", "reason": reason, "message": message}))
    else:
        print(message, file=sys.stderr)
    return 2


def _print_issue_sync_result(result, *, json_output):
    if json_output:
        print(json.dumps(result, indent=2))
        return
    print(
        f"Issue sync {result['state']}. Gate: {result['proof_outcome']}. Receipt: {result['path']}."
    )
    if result["review_required"]:
        print(
            f"{result['review_required']} tracked issue(s) need review. Open the receipt for details."
        )


def _run_issue_evidence(args):
    from .integrations import import_issue, draft_issue_update, publish_issue_update

    try:
        if args.action == "import":
            _issue_arguments(args, ("provider", "issue"))
            value = import_issue(
                Path(args.root),
                args.provider,
                args.issue,
                site=args.site,
                criteria=args.criterion,
            )
        elif args.action == "draft":
            _issue_arguments(args, ("imported", "contract", "observations"))
            value = draft_issue_update(
                Path(args.root), args.imported, args.contract, args.observations
            )
        else:
            _issue_arguments(args, ("draft", "confirmation"))
            value = publish_issue_update(Path(args.root), args.draft, args.confirmation)
    except (ValueError, OSError, KeyError, TypeError, AttributeError):
        print(
            "Issue operation incomplete. Check action inputs, evidence freshness and private provider configuration; no success claimed.",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(value, indent=2, sort_keys=True))
    else:
        print(
            f"Issue {args.action}: {value.get('state', 'REVIEW_REQUIRED')}\nSaved: {value['path']}"
        )
        if args.action == "draft":
            print(value["body"])
            print(f"After reviewing: --confirmation publish:{value['sha256']}")
    return 0


def _linear_connection_operation(args):
    from .integrations import (
        linear_connection_status,
        disconnect_linear_connection,
    )

    _issue_arguments(args, ("connection",))
    if args.provider not in {None, "linear"}:
        raise ValueError("OAuth connection currently supports Linear only")
    if args.action == "status":
        return linear_connection_status(args.connection)
    if args.action == "disconnect":
        return disconnect_linear_connection(args.connection)
    return connect_linear_connection(
        args.connection, client_id=args.client_id, enable_sync=args.enable_sync
    )


def connect_linear_connection(
    connection, *, client_id=None, enable_sync=False, announce=True
):
    """Open the existing loopback consent flow for CLI or local Studio."""
    from .integrations import (
        begin_linear_oauth,
        complete_linear_oauth,
        linear_connection_status,
    )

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
        def log_message(self, *_args):
            pass  # Authorization codes and state must never enter an access log.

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
    from .integrations import cancel_linear_oauth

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


def _run_mcp(args: Any) -> int:
    from .mcp import McpError
    from .mcp_setup import McpSetupError

    try:
        return _dispatch_mcp(args)
    except (McpError, McpSetupError) as exc:
        print(f"mcp failed: {exc.marker}: {exc}", file=sys.stderr)
        return 2


def _dispatch_mcp(args: Any) -> int:
    if args.mcp_cmd == "status":
        return _run_mcp_status(args)
    if args.mcp_cmd == "config":
        return _run_mcp_config(args)
    if args.mcp_cmd == "install":
        return _run_mcp_install(args)
    if args.mcp_cmd == "request":
        return _run_mcp_request(args)
    if args.mcp_cmd == "serve-http":
        return _run_mcp_http(args)
    return _run_mcp_stdio(args)


def _run_mcp_status(args: Any) -> int:
    from .mcp import mcp_status

    payload = mcp_status(Path(args.root))
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("Factory MCP status")
        print(f"marker    : {payload['marker']}")
        print(f"transport : {payload['transport']}")
        print(f"tools     : {', '.join(payload['tools'])}")
        print("authority : all external-effect authority is false")
    return 0


def _run_mcp_config(args: Any) -> int:
    from .mcp_setup import mcp_connection_config

    payload = mcp_connection_config(Path(args.root), args.client)
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"Factory MCP config ({payload['client']})")
        print("=" * 44)
        print(f"target       : {payload['target']}")
        print(f"workspace    : {payload['workspace_root']}")
        print(
            "authority    : read-only local context; no execution, approval, publish, deploy, signing, messaging, credentials, or connectors"
        )
        if "command_line" in payload:
            print(f"copy command : {payload['command_line']}")
        else:
            print(json.dumps(payload["config"], indent=2))
    return 0


def _run_mcp_install(args: Any) -> int:
    from .mcp_setup import install_project_mcp_config

    payload = install_project_mcp_config(
        Path(args.root),
        args.client,
        args.confirmation,
        t3_home=args.t3_home,
        t3_project_id=args.t3_project_id,
    )
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if args.json
        else f"Factory MCP {payload['state']}: {payload['target']}"
    )
    return 0


def _mcp_request_file(args: Any, mcp_error: type[Exception]) -> tuple[Path, Any]:
    request_path = Path(args.request)
    root = Path(args.root).resolve()
    try:
        if request_path.is_absolute() or ".." in request_path.parts:
            raise mcp_error(
                "request must be a workspace-relative JSON file",
                "MCP_STATELESS_REQUEST_PATH_REJECTED",
            )
        request_path = (root / request_path).resolve()
        request_path.relative_to(root)
    except ValueError as exc:
        raise mcp_error(
            "request must be a workspace-relative JSON file",
            "MCP_STATELESS_REQUEST_PATH_REJECTED",
        ) from exc
    if request_path.suffix.lower() != ".json" or not request_path.is_file():
        raise mcp_error(
            "request must name an existing workspace-relative JSON file",
            "MCP_STATELESS_REQUEST_PATH_REJECTED",
        )
    try:
        request = json.loads(request_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise mcp_error(
            "request file must contain valid UTF-8 JSON",
            "MCP_STATELESS_REQUEST_INVALID",
        ) from exc
    return root, request


def _run_mcp_request(args: Any) -> int:
    from .mcp import McpError, dispatch_stateless

    root, request = _mcp_request_file(args, McpError)
    payload = dispatch_stateless(request, root)
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if args.json
        else json.dumps(payload, sort_keys=True)
    )
    return 0


def _oidc_environment(args: Any, environ: Any) -> dict[str, str]:
    names = {
        "issuer": args.oidc_issuer_env,
        "audience": args.oidc_audience_env,
        "jwks_url": args.oidc_jwks_url_env,
        "tenant_id": args.oidc_tenant_env,
        "required_group": args.oidc_required_group_env,
    }
    return {key: environ.get(name, "").strip() for key, name in names.items()}


def _http_authentication(args: Any, environ: Any, mcp_error: type[Exception]):
    if args.auth_mode == "local-token":
        return (
            {"bearer_token": environ.get(args.token_env, "")},
            "Local shared-token guard; no OAuth server or remote bind.",
        )
    names = {
        "issuer": args.oidc_issuer_env,
        "audience": args.oidc_audience_env,
        "jwks_url": args.oidc_jwks_url_env,
        "tenant_id": args.oidc_tenant_env,
        "required_group": args.oidc_required_group_env,
    }
    config = _oidc_environment(args, environ)
    missing = sorted(names[key] for key, value in config.items() if not value)
    if missing:
        raise mcp_error(
            "OIDC mode requires configured issuer, audience, JWKS URL, tenant, and group: "
            + ", ".join(missing),
            "MCP_HTTP_OIDC_CONFIG_INVALID",
        )
    return (
        {"bearer_validator": _oidc_bearer_validator(**config)},
        "OIDC RS256 access-token verification; exact issuer, audience, tenant, and group required; "
        "JWKS cached with bounded freshness; no OAuth authorization server or remote bind.",
    )


def _run_mcp_http(args: Any) -> int:
    import os

    from .mcp import McpError, _resolve_http_origins, create_streamable_http_server

    auth_kwargs, auth_description = _http_authentication(args, os.environ, McpError)
    allowed_origins = tuple(args.allow_origin)
    server = create_streamable_http_server(
        Path(args.root),
        **auth_kwargs,
        port=args.port,
        allowed_origins=allowed_origins,
    )
    try:
        port = server.server_address[1]
        print(
            f"Factory MCP Streamable HTTP listening at http://127.0.0.1:{port}/mcp",
            file=sys.stderr,
        )
        resolved = _resolve_http_origins(allowed_origins, port)
        templates = [
            origin
            for original, origin in zip(allowed_origins, resolved)
            if original != origin
        ]
        if templates:
            print(
                f"Resolved loopback origins: {json.dumps(templates)}", file=sys.stderr
            )
        print(auth_description, file=sys.stderr)
        print("No SSE, subscriptions, remote bind, or A2A endpoint.", file=sys.stderr)
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return 0


def _run_mcp_stdio(args: Any) -> int:
    from .mcp import serve_stdio

    return serve_stdio(Path(args.root), profile=args.profile)


def _run_junie(args: Any) -> int:
    from . import junie_taxonomy

    try:
        payload = _junie_payload(args, junie_taxonomy)
    except junie_taxonomy.JunieTaxonomyError as exc:
        print(f"junie failed: {exc.marker}: {exc}", file=sys.stderr)
        return 2
    except (OSError, json.JSONDecodeError) as exc:
        print(f"junie failed: JUNIE_INPUT_INVALID: {exc}", file=sys.stderr)
        return 2
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if getattr(args, "json", False)
        else payload.get("marker", "JUNIE_FACTORYLINE_OK")
    )
    return 0


def _junie_payload(args: Any, taxonomy: Any) -> dict:
    root = Path(args.root)
    if args.junie_cmd == "taxonomy":
        return taxonomy.junie_taxonomy(root)
    if args.junie_cmd == "manifest":
        return taxonomy.junie_manifest(root)
    if args.junie_cmd == "install":
        return taxonomy.install_junie_factoryline_pack(root, args.confirmation)
    return _junie_contribution_payload(args, root, taxonomy)


def _junie_contribution_payload(args: Any, root: Path, taxonomy: Any) -> dict:
    declaration_path = Path(args.declaration)
    if not declaration_path.is_absolute():
        declaration_path = root / declaration_path
    try:
        declaration_path.resolve().relative_to(root.resolve())
    except ValueError as exc:
        raise taxonomy.JunieTaxonomyError(
            "declaration must stay inside the workspace",
            "JUNIE_CONTRIBUTION_PATH_REJECTED",
        ) from exc
    declaration = json.loads(declaration_path.read_text(encoding="utf-8"))
    return taxonomy.validate_junie_contribution(root, declaration)


def _valid_https_issuer(issuer: Any, urlsplit: Any) -> bool:
    if not isinstance(issuer, str) or len(issuer) > 2048:
        return False
    parts = urlsplit(issuer)
    return all(
        (
            parts.scheme == "https",
            bool(parts.netloc),
            not parts.username,
            not parts.password,
            not parts.fragment,
        )
    )


def _bounded_oidc_value(value: Any, maximum: int) -> bool:
    return isinstance(value, str) and bool(value) and len(value) <= maximum


def _validate_oidc_configuration(
    issuer: Any,
    audience: Any,
    tenant_id: Any,
    required_group: Any,
    urlsplit: Any,
    mcp_error: type[Exception],
) -> None:
    if (
        not _valid_https_issuer(issuer, urlsplit)
        or not _bounded_oidc_value(audience, 512)
        or not _bounded_oidc_value(tenant_id, 256)
        or not _bounded_oidc_value(required_group, 256)
    ):
        raise mcp_error(
            "OIDC issuer, audience, tenant, or group configuration is invalid",
            "MCP_HTTP_OIDC_CONFIG_INVALID",
        )


def _validate_oidc_token(
    token: str,
    *,
    cache: Any,
    issuer: str,
    audience: str,
    tenant_id: str,
    required_group: str,
    get_jwks: Any,
    mcp_error: type[Exception],
    assurance_error: type[Exception],
    verify_oidc_token: Any,
) -> bool:
    try:
        claims = verify_oidc_token(token, get_jwks(cache), issuer, audience)
    except assurance_error as exc:
        if exc.code.startswith(("E_JWKS_", "E_HTTP_")):
            raise mcp_error(
                "OIDC signing keys are temporarily unavailable",
                "MCP_HTTP_AUTH_UNAVAILABLE",
            ) from exc
        return False
    groups = claims.get("groups")
    return (
        claims.get("tenant_id") == tenant_id
        and isinstance(groups, list)
        and required_group in groups
    )


def _oidc_bearer_validator(
    *, issuer: str, audience: str, jwks_url: str, tenant_id: str, required_group: str
):
    """Build a cached, fail-closed OIDC token validator for the local MCP adapter."""
    from urllib.parse import urlsplit

    from .hosted_identity import HttpxTransport, JwksCache, get_jwks
    from .mcp import McpError
    from .pr_assurance import PRAssuranceError, verify_oidc_token

    _validate_oidc_configuration(
        issuer, audience, tenant_id, required_group, urlsplit, McpError
    )
    try:
        cache = JwksCache(jwks_url, HttpxTransport())
    except PRAssuranceError as exc:
        raise McpError(
            "OIDC verifier configuration or optional hosted dependency is invalid",
            "MCP_HTTP_OIDC_CONFIG_INVALID",
        ) from exc
    return partial(
        _validate_oidc_token,
        cache=cache,
        issuer=issuer,
        audience=audience,
        tenant_id=tenant_id,
        required_group=required_group,
        get_jwks=get_jwks,
        mcp_error=McpError,
        assurance_error=PRAssuranceError,
        verify_oidc_token=verify_oidc_token,
    )
