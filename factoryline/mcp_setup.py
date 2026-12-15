"""Deterministic local MCP configuration with explicit project-write consent."""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path


MCP_SETUP_SCHEMA = "factory.mcp.setup.v1"
MCP_SETUP_MARKER = "FACTORY_MCP_CONFIG_READY"
MCP_SETUP_MARKERS = (
    MCP_SETUP_MARKER,
    "MCP_CLIENT_RENDERED",
    "MCP_COMMAND_BOUND",
    "MCP_COPY_ONLY",
    "MCP_CLIENT_CONFIG_COPYABLE",
)
_CLIENTS = ("generic", "cursor", "opencode", "codex", "junie", "copilot", "devin", "t3")
DEVIN_TOOLS = (
    "verify_claim",
    "factory.status",
    "factory.audit_taxonomy",
    "factory.search_audit_rules",
    "factory.agent_proof_mission",
    "factory.proof_delta_status",
    "factory.graph_ops",
    "factory.get_receipt",
)


class McpSetupError(ValueError):
    """Raised when a local MCP connection snippet cannot be rendered safely."""

    def __init__(self, message: str, marker: str = "MCP_SETUP_INPUT_REJECTED"):
        super().__init__(message)
        self.marker = marker


def _workspace(root: Path | str) -> Path:
    workspace = Path(root).resolve()
    if not workspace.is_dir():
        raise McpSetupError(
            "workspace root must be an existing directory", "MCP_ROOT_REJECTED"
        )
    return workspace


def _command(root: Path, client: str = "generic") -> list[str]:
    program = "factory"
    if client == "t3":
        import os
        import sysconfig

        scripts = Path(sysconfig.get_path("scripts"))
        exe = scripts / ("factory.exe" if os.name == "nt" else "factory")
        if exe.is_absolute() and exe.is_file():
            program = str(exe)
    command = [program, "mcp", "serve", "--root", str(root)]
    return command + (["--profile", "devin"] if client == "devin" else [])


def _json_config(root: Path, client: str = "generic") -> dict[str, object]:
    exe, *args = _command(root, client)
    entry = {"command": exe, "args": args}
    if client == "cursor":
        entry["env"] = {"FACTORY_LIVE_APP": "cursor"}
    if client == "t3":
        entry = {"enabled": True, "transport": {"type": "stdio", **entry, "env": []}}
    return {"mcpServers": {"code-factory": entry}}


def _opencode_config(root: Path) -> dict[str, object]:
    return {
        "$schema": "https://opencode.ai/config.json",
        "mcp": {
            "code-factory": {
                "type": "local",
                "command": _command(root),
                "enabled": True,
                "timeout": 5000,
            }
        },
    }


def _copilot_agent(root: Path) -> str:
    args = json.dumps(_command(root)[1:], ensure_ascii=False)
    return f"""---
name: FactoryLine Proof
description: Implement one sealed mission, then return evidence for independent FactoryLine review.
target: github-copilot
tools: ["read", "edit", "search", "code-factory/*"]
mcp-servers:
  code-factory:
    type: local
    command: factory
    args: {args}
    tools: ["*"]
---

Discover current worker profiles, versions, scope and evidence rules through
`code-factory/factory.audit_taxonomy`; follow its agent_usage_contract.operations_reference
(`docs/AGENT_CONTRACTS.md#current-audit-operations`) for dated operational evidence.
Inventory is not execution or measured coverage. Preserve unsupported and unavailable states.

Preserve the FactoryLine proof contract. Ask `code-factory/factory.agent_proof_mission`
for the sealed scope before editing. Do not expand scope or weaken a failing test merely
to get green. Return exact changed paths, tests, analyzer SARIF path and provider, failures,
coverage gaps, source bindings, native and normalized evidence hashes, and exact rerun
when available; mark missing evidence and unknowns. Never claim approval, merge,
deployment, or production readiness; FactoryLine
and the human reviewer make that decision from independently supplied evidence.
"""


def mcp_connection_config(
    root: Path | str, client: str = "generic"
) -> dict[str, object]:
    """Return one copy-only MCP configuration without touching a client or workspace."""
    workspace = _workspace(root)
    normalized = (
        client.strip().lower().replace("-", "_") if isinstance(client, str) else ""
    )
    if normalized not in _CLIENTS:
        raise McpSetupError(
            f"client must be one of: {', '.join(_CLIENTS)}", "MCP_CLIENT_REJECTED"
        )

    command = _command(workspace, normalized)
    payload: dict[str, object] = {
        "schema": MCP_SETUP_SCHEMA,
        "marker": MCP_SETUP_MARKER,
        "markers": list(MCP_SETUP_MARKERS),
        "client": normalized,
        "workspace_root": str(workspace),
        "transport": "stdio",
        "connection": {"command": command[0], "args": command[1:]},
        "authority": {
            "execution": False,
            "approval": False,
            "publication": False,
            "deployment": False,
            "signing": False,
            "messaging": False,
            "credential": False,
            "connector": False,
        },
        "writes": False,
        "next_action": "Copy the rendered configuration into the named client, then approve its local MCP server under that client's own controls. Discover canonical worker profiles, versions, scope and evidence boundaries with factory.audit_taxonomy (CLI fallback: factory audit taxonomy --json); follow agent_usage_contract.operations_reference for current operational context. Capability inventory does not prove execution or coverage.",
    }
    if normalized in {"generic", "cursor", "junie", "devin", "t3"}:
        payload["config"] = _json_config(workspace, normalized)
        payload["target"] = {
            "cursor": ".cursor/mcp.json",
            "junie": ".junie/mcp/mcp.json",
            "t3": "T3 Code Settings > Tools",
            "devin": "Devin MCP configuration in the Devin workspace (not this PC's loopback URL)",
        }.get(normalized, "any stdio MCP client")
    elif normalized == "opencode":
        payload["config"] = _opencode_config(workspace)
        payload["target"] = "opencode.json or .opencode/opencode.json"
    elif normalized == "codex":
        payload["command_line"] = "codex mcp add code-factory -- " + " ".join(command)
        payload["target"] = "Codex global MCP configuration"
    else:
        payload["agent_profile"] = _copilot_agent(workspace)
        payload["target"] = ".github/agents/factoryline-proof.agent.md"
    return payload


def dispatch_evidence_profile(
    request: object, root: Path | str
) -> dict[str, object] | None:
    """Enforce Devin's closed read-only surface, including direct hidden-tool calls."""
    from . import mcp

    context = mcp._request_context(request)
    if context is None:
        return mcp.dispatch(request, root)
    request_id, notification, method, params = context
    allowed = method in {
        "initialize",
        "ping",
        "notifications/initialized",
        "tools/list",
    }
    if method == "tools/call" and isinstance(params, dict):
        allowed = params.get("name") in DEVIN_TOOLS
    if not allowed:
        return mcp._error_or_notification(
            notification,
            request_id,
            -32601,
            "outside read-only evidence profile",
            "MCP_PROFILE_REJECTED",
        )
    response = mcp.dispatch(request, root)
    if response is not None:
        payload = response.get("result")
        if isinstance(payload, dict):
            response["result"] = _evidence_profile_result(method, params, payload)
    return response


def _evidence_profile_result(method: str, params: object, result: dict) -> dict:
    from . import mcp

    if method == "initialize":
        return {**result, "capabilities": {"tools": {}}}
    if method == "tools/list":
        return {
            **result,
            "tools": [tool for tool in result["tools"] if tool["name"] in DEVIN_TOOLS],
        }
    if (
        method == "tools/call"
        and isinstance(params, dict)
        and params.get("name") == "factory.status"
    ):
        status = json.loads(result["content"][0]["text"])
        return mcp._content(
            {**status, "tools": list(DEVIN_TOOLS), "resources": [], "profile": "devin"}
        )
    return result


def _validated_install_client(client: str) -> str:
    normalized = client.strip().lower() if isinstance(client, str) else ""
    if normalized not in {"cursor", "junie", "copilot", "t3"}:
        raise McpSetupError(
            "installation supports Cursor, Junie, Copilot and T3", "MCP_CLIENT_REJECTED"
        )
    return normalized


def _require_install_confirmation(normalized: str, confirmation: str) -> None:
    expected_confirmation = f"INSTALL {normalized.title()} MCP"
    if confirmation != expected_confirmation:
        raise McpSetupError(
            f"confirmation must equal {expected_confirmation}",
            "MCP_SETUP_CONFIRMATION_REQUIRED",
        )


def _install_copilot_agent(workspace: Path) -> dict[str, object]:
    target = workspace / ".github/agents/factoryline-proof.agent.md"
    encoded = _copilot_agent(workspace).encode("utf-8")
    if target.exists() and target.read_bytes() != encoded:
        raise McpSetupError(
            "existing FactoryLine Copilot agent differs; no overwrite was performed",
            "MCP_SETUP_CONFLICT",
        )
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(f".{target.name}.tmp")
        temporary.write_bytes(encoded)
        temporary.replace(target)
        state = "installed"
    else:
        state = "already_current"
    return {
        "schema": "factory.mcp.install.v1",
        "marker": "FACTORY_COPILOT_MCP_INSTALLED",
        "state": state,
        "client": "copilot",
        "target": target.relative_to(workspace).as_posix(),
        "file_sha256": sha256(encoded).hexdigest(),
        "connection": {"command": "factory", "args": _command(workspace)[1:]},
        "authority": {
            "agent_start": False,
            "credential": False,
            "network": False,
            "approval": False,
        },
        "next_action": "Open Copilot Chat in JetBrains, choose Configure Agents, select the workspace FactoryLine Proof agent, and review its MCP tools before use.",
    }


def _read_project_config(target: Path) -> dict[str, object]:
    current: dict[str, object] = {}
    if target.exists():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise McpSetupError(
                "existing project MCP config is not valid UTF-8 JSON",
                "MCP_SETUP_CONFLICT",
            ) from exc
        if (
            not isinstance(loaded, dict)
            or set(loaded) - {"mcpServers"}
            or not isinstance(loaded.get("mcpServers", {}), dict)
        ):
            raise McpSetupError(
                "existing project MCP config has an unsupported shape; copy the rendered entry manually",
                "MCP_SETUP_CONFLICT",
            )
        current = loaded
    return current


def _merged_project_config(
    current: dict[str, object], expected: dict[str, object]
) -> bytes:
    servers = dict(current.get("mcpServers", {}))
    existing = servers.get("code-factory")
    if "code-factory" in servers and existing != expected:
        raise McpSetupError(
            "existing code-factory MCP entry differs; no overwrite was performed",
            "MCP_SETUP_CONFLICT",
        )
    servers["code-factory"] = expected
    result = {"mcpServers": servers}
    return (
        json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
        + b"\n"
    )


def _write_project_config(target: Path, encoded: bytes) -> str:
    from tempfile import NamedTemporaryFile

    if not target.exists() or target.read_bytes() != encoded:
        target.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(dir=target.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(encoded)
        try:
            temporary.replace(target)
        finally:
            temporary.unlink(missing_ok=True)
        return "installed"
    return "already_current"


def _project_installation_receipt(
    workspace: Path, target: Path, encoded: bytes, state: str, client: str
) -> dict[str, object]:
    return {
        "schema": "factory.mcp.install.v1",
        "marker": f"FACTORY_{client.upper()}_MCP_INSTALLED",
        "state": state,
        "client": client,
        "target": target.relative_to(workspace).as_posix(),
        "file_sha256": sha256(encoded).hexdigest(),
        "connection": {"command": "factory", "args": _command(workspace)[1:]},
        "authority": {
            "agent_start": False,
            "credential": False,
            "network": False,
            "approval": False,
        },
        "next_action": "Approve code-factory in Cursor, inspect factory.status with activity=true and open factory live --host cursor --terminal."
        if client == "cursor"
        else "Enable custom MCP servers in JetBrains AI Assistant, confirm code-factory is active, then ask Junie for factory.junie_taxonomy before requesting a scoped factory.agent_proof_mission.",
    }


def _install_local_config(workspace: Path, client: str) -> dict[str, object]:
    target = workspace / (
        ".cursor/mcp.json" if client == "cursor" else ".junie/mcp/mcp.json"
    )
    for path in (target, *target.parents):
        if path == workspace:
            break
        if path.is_symlink() or (
            path.exists() and getattr(path.lstat(), "st_file_attributes", 0) & 0x400
        ):
            raise McpSetupError(
                "refusing linked project configuration", "MCP_SETUP_CONFLICT"
            )
    expected = _json_config(workspace, client)["mcpServers"]["code-factory"]
    current = _read_project_config(target)
    encoded = _merged_project_config(current, expected)
    state = _write_project_config(target, encoded)
    return _project_installation_receipt(workspace, target, encoded, state, client)


def _t3_mapping(parent: dict, key: str) -> dict:
    value = parent.setdefault(key, {})
    if not isinstance(value, dict):
        raise McpSetupError(
            f"T3 settings field {key} must be an object", "MCP_SETUP_CONFLICT"
        )
    return value


def _t3_settings(target: Path) -> tuple[bytes | None, dict]:
    try:
        current = target.read_bytes() if target.exists() else None
        config = json.loads(current.decode("utf-8-sig")) if current is not None else {}
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise McpSetupError(
            "T3 settings could not be read as UTF-8 JSON", "MCP_SETUP_CONFLICT"
        ) from exc
    if not isinstance(config, dict):
        raise McpSetupError("T3 settings must be a JSON object", "MCP_SETUP_CONFLICT")
    return current, config


def _install_t3_config(
    workspace: Path, home: Path | None, project_id: str | None
) -> dict:
    import os
    from tempfile import NamedTemporaryFile

    directory = (
        home or Path(os.getenv("T3CODE_HOME") or Path.home() / ".t3")
    ).expanduser().resolve() / "userdata"
    target = directory / "settings.json"
    if not directory.is_dir() or target.is_symlink():
        raise McpSetupError(
            "Use an existing T3 userdata directory with a regular settings file",
            "MCP_SETUP_CONFLICT",
        )
    original, config = _t3_settings(target)
    scope = (
        config
        if project_id is None
        else _t3_mapping(_t3_mapping(config, "projectSettingsOverrides"), project_id)
    )
    servers = _t3_mapping(scope, "mcpServers")
    entry = _json_config(workspace, "t3")["mcpServers"]["code-factory"]
    legacy = {"command": "factory", "args": _command(workspace)[1:]}
    migrated = {"enabled": True, "transport": {"type": "stdio", **legacy, "env": []}}
    current = servers.get("code-factory")
    if current not in (None, entry, legacy, migrated):
        raise McpSetupError(
            "Existing Code Factory T3 entry differs. Review it in T3 Tools.",
            "MCP_SETUP_CONFLICT",
        )
    if current != entry:
        servers["code-factory"] = entry
        with NamedTemporaryFile(
            dir=directory, prefix=".factory-mcp-", delete=False
        ) as handle:
            temporary = Path(handle.name)
            handle.write(
                (json.dumps(config, indent=2, ensure_ascii=False) + "\n").encode(
                    "utf-8"
                )
            )
        try:
            if _t3_settings(target)[0] != original:
                raise McpSetupError(
                    "T3 settings changed during installation. Retry.",
                    "MCP_SETUP_CONFLICT",
                )
            temporary.replace(target)
        finally:
            temporary.unlink(missing_ok=True)
    return {
        "schema": "factory.mcp.install.v1",
        "marker": "FACTORY_T3_MCP_INSTALLED",
        "state": "already_current" if current == entry else "installed",
        "client": "t3",
        "target": str(target),
        "project_id": project_id,
        "connection": {key: entry["transport"][key] for key in ("command", "args")},
        "next_action": "Restart the T3 agent session and inspect Code Factory tools.",
    }


def install_project_mcp_config(
    root: Path | str,
    client: str,
    confirmation: str,
    *,
    t3_home: Path | None = None,
    t3_project_id: str | None = None,
) -> dict[str, object]:
    """Merge one secret-free project MCP entry after exact human confirmation."""
    workspace = _workspace(root)
    normalized = _validated_install_client(client)
    _require_install_confirmation(normalized, confirmation)
    if normalized == "t3":
        return _install_t3_config(workspace, t3_home, t3_project_id)
    if t3_home is not None or t3_project_id is not None:
        raise McpSetupError(
            "T3 settings options require --client t3", "MCP_CLIENT_REJECTED"
        )
    if normalized == "copilot":
        return _install_copilot_agent(workspace)
    return _install_local_config(workspace, normalized)
