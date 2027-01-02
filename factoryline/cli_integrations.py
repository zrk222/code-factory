"""Bounded, lazily loaded MCP and Junie integration CLI."""

from __future__ import annotations

from importlib import import_module
from datetime import datetime, timezone
import json
import sys
from collections import Counter
from contextlib import nullcontext
from functools import partial
from pathlib import Path
from typing import Any

from .cli_foundations import (
    add_integrations_parser as add_parser,  # noqa: F401 - compatibility
)
from . import read_bounded
from .integrations import (
    LINEAR_OAUTH_CLIENT_ID as LINEAR_OAUTH_CLIENT_ID,
    _linear_callback_handler as _linear_callback_handler,
    _linear_connect_callback as _linear_connect_callback,
    _linear_wait_callback as _linear_wait_callback,
    connect_linear_connection,
)
from urllib.parse import urlsplit
import os


COMMAND_GROUP = "integrations"
OWNER = "agent-integration-maintainers"


def run(args: Any) -> int:
    """Execute one MCP or Junie integration command."""
    if args.cmd == "share":
        return _run_share(args)
    if args.cmd == "muse":
        return _run_muse(args)
    if args.cmd == "issues":
        return _run_issues(args)
    if args.cmd == "mcp":
        return _run_mcp(args)
    return _run_junie(args)


def _run_share(args: Any) -> int:
    from .mcp import McpError, project_share

    try:
        options = {
            "project_name": args.project,
            "platform": args.platform,
            "include_project_name": not args.anonymous,
        }
        result = project_share(Path(args.root), options, out_dir=args.out_dir)
    except (OSError, ValueError, McpError) as exc:
        print(f"factory share failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        rep = result["report"]
        lines = [
            f"Code Factory Share Report — {rep['project']} [{rep['verdict']}]",
            f"Files audited : {rep['files_audited']} | Blockers: {rep['blocking_findings']} | New: {rep['new_findings']}",
            f"Evidence SHA  : {rep['evidence_sha256'][:16]}",
            "Privacy       : zero source code, file paths, or secrets included",
            f"Share on X    : {result['share_urls']['x']}",
            f"LinkedIn      : {result['share_urls']['linkedin']}",
            f"Bluesky       : {result['share_urls']['bluesky']}",
        ]
        if result.get("paths"):
            lines.append("Saved files   : " + ", ".join(result["paths"].values()))
        print("\n".join(lines))
    return 0


def _run_muse(args: Any) -> int:
    from .meta_connector_api import verify_muse_scope

    try:
        result = verify_muse_scope(
            Path(args.root),
            {"path": args.scope, "sha256": args.scope_sha256},
            {"path": args.receipts, "sha256": args.receipts_sha256},
            require_expected=args.muse_cmd == "prove",
        )
    except (KeyError, OSError, TypeError, ValueError):
        result = {
            "state": "INCOMPLETE",
            "reason": (
                "Provide a proof scope with a pinned expected-output manifest and signed reads."
                if args.muse_cmd == "prove"
                else "Provide a current Muse scope, trust root, and receipt bundle."
            ),
        }
    print(
        json.dumps(result, indent=2)
        if args.json
        else (
            f"Muse {result['state']} "
            f"({result.get('covered', 0)}/{result.get('required', 0)} declared reads)."
        )
    )
    return 0 if result["state"] == "COMPLETE" else 2


def _issue_arguments(args, names):
    if any(not getattr(args, name) for name in names):
        raise ValueError("required issue action arguments missing")


def _jira_web_operation(args):
    from .integrations import jira_web_connect

    if (
        args.provider != "jira"
        or args.action not in ("connect", "import")
        or args.expert_token
        or args.connection
        or args.apply
        or args.enable_sync
    ):
        raise ValueError("Choose only Jira browser mode")
    if args.action == "import":
        return _run_issue_evidence(args)
    result = jira_web_connect(Path(args.root))
    print(
        json.dumps(result)
        if args.json
        else "Jira sign-in finished. Import a ticket to verify its site and key."
    )
    return 0


def _run_issues(args):
    from .integrations import use_linear_connection

    try:
        if getattr(args, "web", False):
            return _jira_web_operation(args)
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
            "Jira connection incomplete. Install Atlassian CLI on your PATH and run factory issues connect --provider jira --web. Use the managed connector for sync."
            if args.provider == "jira"
            else "Linear connection incomplete. Install the issues extra and use factory issues connect --connection work. Check OAuth and unlock the operating system vault.",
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
        profile = _rest_issue_manifest(args.provider)
        if args.provider == "jira":
            profile["browser"] = {
                "method": "Atlassian CLI browser OAuth",
                "requires": "acli on the host PATH",
                "connect": [
                    "factory",
                    "issues",
                    "connect",
                    "--provider",
                    "jira",
                    "--web",
                ],
                "import": [
                    "factory",
                    "issues",
                    "import",
                    "--provider",
                    "jira",
                    "--web",
                    "--site",
                    "{site}",
                    "--issue",
                    "{issue}",
                    "--json",
                ],
                "approval": "Ask before opening sign-in. Import only the requested issue from the selected site.",
                "remote_writes": False,
            }
        print(json.dumps(profile, indent=2))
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
        "ISSUE_SYNC_TARGET_INVALID": "Check the tracker options in factory issues sync --help, then run a preview.",
        "ISSUE_SYNC_REQUIRES_CLEAN_WORKTREE": "Commit or set aside worktree changes, then run a fresh preview.",
        "ISSUE_SYNC_CHECKOUT_CHANGED": "Inspect the receipt and tracker for any recorded actions, then preview from a stable checkout.",
        "ISSUE_SYNC_COMMENT_DELIVERY_UNKNOWN": "A tracker comment is unconfirmed. Check the issue activity before retrying.",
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
    actions = result.get("actions")
    counts = Counter(row["action"] for row in actions or ())
    if actions is not None:
        print(
            f"Proposed tracking {counts['PROPOSE_TRACK']}, "
            f"proposed closure checks {counts['PROPOSE_VERIFY_CLOSE']}, "
            f"tracked {counts['TRACKED']}, verified closed {counts['VERIFIED_CLOSED']}, "
            f"need review {result['review_required']}."
        )
    elif result["review_required"]:
        print(f"{result['review_required']} tracked issue(s) need review.")
    if result["state"] == "INCOMPLETE":
        next_action = "Resolve the incomplete local proof, then rerun without --apply."
    elif result["review_required"]:
        next_action = "Inspect the receipt and tracker, then rerun without --apply."
    elif result["state"] == "APPLIED":
        next_action = "Rerun without --apply to preview against fresh local proof."
    elif counts:
        next_action = (
            "Review the receipt and obtain approval before rerunning with --apply."
        )
    elif actions is None:
        next_action = "Inspect the receipt for proposed actions."
    else:
        next_action = "Rerun without --apply after the local proof changes."
    print(f"Next: {next_action}")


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
                web=getattr(args, "web", False),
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


def _run_mcp(args: Any) -> int:
    if args.mcp_cmd == "status" and args.readiness:
        from .adoption import project_readiness

        root = Path(args.root).resolve()
        if not root.is_dir():
            print(
                "mcp failed: workspace root must be an existing directory",
                file=sys.stderr,
            )
            return 2
        print(json.dumps(project_readiness(root), sort_keys=True))
        return 0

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
    if args.mcp_cmd == "hook":
        return import_module(".agui", __package__).run_antigravity_hook(
            args.event, sys.stdin.buffer, sys.stdout, sys.stderr
        )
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
        global_install=args.global_install,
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
        else payload.get("text", payload.get("marker", "JUNIE_FACTORYLINE_OK"))
    )
    if args.junie_cmd == "review":
        return 4
    return int(getattr(args, "drift", False) and payload.get("state") != "CURRENT")


def _junie_drift_file(root, entry, legacy, taxonomy):
    target = root / entry["path"]
    if not taxonomy._safe_pack_file(target):
        return "MODIFIED"
    if not target.exists():
        return "MISSING"
    with target.open("rb") as stream:
        data = read_bounded(stream, 65536)
    if len(data) > 65536:
        return "MODIFIED"
    if entry["role"] == "project_mcp":
        entry["sha256"] = taxonomy.sha256(data).hexdigest()
        return _junie_mcp_state(data, root, taxonomy)
    if taxonomy.sha256(data).hexdigest() == entry["sha256"]:
        return "CURRENT"
    return "STALE" if data == legacy[entry["path"]] else "MODIFIED"


def _junie_mcp_state(data, root, taxonomy):
    try:
        config = json.loads(
            data.decode("utf-8-sig"), object_pairs_hook=taxonomy._unique_fields
        )
        expected = json.loads(taxonomy._junie_mcp_bytes(root))["mcpServers"]
        if set(config) == {"mcpServers"} and isinstance(config["mcpServers"], dict):
            servers = config["mcpServers"]
            if "code-factory" not in servers:
                return "MISSING"
            if servers["code-factory"] == expected["code-factory"]:
                return "CURRENT"
    except (TypeError, ValueError, RecursionError):
        pass
    return "MODIFIED"


def _policy_input(path, taxonomy):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise ValueError
    with path.open("rb") as stream:
        data = read_bounded(stream, 65536)
    if len(data) > 65536:
        raise ValueError
    return json.loads(data.decode("utf-8"), object_pairs_hook=taxonomy._unique_fields)


def _policy_fields(policy, signer, manifest, scope):
    identities = [policy[k] for k in ("author", "reviewer", "approver")]
    if any(
        not isinstance(i, str) or not i.strip() or i != i.strip() for i in identities
    ):
        raise ValueError
    if len({i.casefold() for i in identities}) != 3 or identities[-1] != signer:
        raise ValueError
    if policy["manifest_sha256"] != manifest or policy["scope"] != scope:
        raise ValueError
    if policy["risk"] not in ("L0", "L1", "L2", "L3"):
        raise ValueError
    now = datetime.now(timezone.utc)
    issued = datetime.fromisoformat(policy["issued_at"])
    expires = datetime.fromisoformat(policy["expires_at"])
    if not issued <= now < expires:
        raise ValueError
    result = {
        "state": "VERIFIED",
        "risk": policy["risk"],
        "expires_at": expires.isoformat(),
    }
    if "waiver" in policy:
        waiver = policy["waiver"]
        end = datetime.fromisoformat(waiver["expires_at"])
        if not now < end <= expires or not all(
            isinstance(waiver[k], str) and waiver[k].strip()
            for k in ("ticket_id", "compensating_control")
        ):
            raise ValueError
        result["waiver_expires_at"] = end.isoformat()
    return result


def _policy_status(args, root, manifest, taxonomy):
    if not any(v is not None for v in (args.policy, args.trust_root, args.scope)):
        return {"state": "NOT_CONFIGURED"}
    try:
        if not args.scope or not args.policy or not args.trust_root:
            raise ValueError
        if Path(args.trust_root).resolve().is_relative_to(root):
            raise ValueError
        scoped = (root / args.scope).resolve().relative_to(root)
        if scoped.as_posix() != args.scope or not (root / scoped).exists():
            raise ValueError
        signed = taxonomy.verify_policy(
            _policy_input(args.policy, taxonomy),
            _policy_input(args.trust_root, taxonomy),
        )
        return _policy_fields(
            signed["payload"], signed["signature"]["identity"], manifest, args.scope
        )
    except (
        ValueError,
        TypeError,
        KeyError,
        RuntimeError,
        OSError,
        OverflowError,
        AttributeError,
    ):
        raise taxonomy.JunieTaxonomyError(
            "invalid Junie policy, binding or trust root", "JUNIE_POLICY_DENIED"
        ) from None


def _junie_status(root, taxonomy, args):
    root = taxonomy._workspace(root)
    pack = taxonomy._pack()
    snapshot = taxonomy.audit_taxonomy()
    manifest = taxonomy._manifest(root, pack, snapshot)
    graph = taxonomy._domain_graph(pack, snapshot)
    legacy = {
        ".junie/AGENTS.md": taxonomy._guidance(pack),
        taxonomy.SUBAGENT_PATH: taxonomy._junie_proof_agent_bytes(pack),
    }
    rows = [
        {"path": e["path"], "state": _junie_drift_file(root, e, legacy, taxonomy)}
        for e in manifest["files"]
    ]
    states = {row["state"] for row in rows}
    state = next(s for s in ("MODIFIED", "MISSING", "STALE", "CURRENT") if s in states)
    canonical = manifest.pop("manifest_sha256")
    installed = taxonomy._sha(manifest) if state == "CURRENT" else None
    if args.policy and not installed:
        raise taxonomy.JunieTaxonomyError("pack is not current", "JUNIE_POLICY_DENIED")
    return {
        "schema": "factory.junie-status.v1",
        "policy": _policy_status(args, root, installed, taxonomy),
        "marker": f"JUNIE_PACK_{state}",
        "state": state,
        "files": rows,
        "domains": [
            {
                "id": d["measurement_id"],
                "state": "NOT_MEASURED",
                "owner": d["specialist_role"],
                "delegates": [
                    role["specialist_role"]
                    for role in snapshot["specialist_roles"]
                    if d["measurement_id"] in role["measurement_ids"]
                    and role["specialist_role"] != d["specialist_role"]
                ],
                "handoff": d["next_action"],
                "references": graph["references"].get(d["measurement_id"], []),
            }
            for d in snapshot["domains"]
        ],
        "core_version": manifest["core_version"],
        "manifest_sha256": installed,
        "canonical_manifest_sha256": canonical,
        "authority": manifest["authority"],
    }


def _review_pages(root, paths, taxonomy):
    root = taxonomy._workspace(root)
    try:
        pages = []
        for scope, page in taxonomy.review_pages(root, paths):
            pages.append(page)
    except (OSError, ValueError, RuntimeError):
        raise taxonomy.JunieTaxonomyError(
            "invalid or changed review input", "JUNIE_REVIEW_INCOMPLETE"
        ) from None
    result = {
        "schema": "factory.junie-review-pages.v1",
        "marker": "JUNIE_REVIEW_SUMMARY_ONLY",
        "source": "caller_supplied_paths",
        "audit_state": "INCOMPLETE",
        "scope_sha256": scope,
        "rollup_sha256": taxonomy._sha([scope, pages]),
        "pages": pages,
        "authority": dict(taxonomy._AUTHORITY),
    }

    if len(json.dumps(result, indent=2).encode()) >= 65536:
        raise taxonomy.JunieTaxonomyError("review page summary exceeds limit")
    return result


def _junie_payload(args: Any, taxonomy: Any) -> dict:
    root = Path(args.root)
    if args.junie_cmd == "review":
        return _review_pages(root, args.changed_paths, taxonomy)
    if args.junie_cmd == "status":
        return _junie_status(root, taxonomy, args)
    if args.junie_cmd == "playbook":
        return {
            "text": taxonomy._guidance().decode(),
            "authority": dict(taxonomy._AUTHORITY),
        }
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
