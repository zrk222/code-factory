"""Narrow stdio MCP server pinned to the startup workspace."""

import json
from pathlib import Path
import sys

from factory_core.contracts import auto_audit_status

_TOOL = {
    "name": "factory.audit_status",
    "description": "Read advisory local audit status and surviving mutation locations.",
    "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    "annotations": {"readOnlyHint": True},
}


def _result(root, method, params):
    if method == "initialize":
        return {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "factoryline-mcp", "version": "0.1.0"},
        }
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": [_TOOL]}
    if method != "tools/call":
        raise LookupError
    if (
        params.get("name") != _TOOL["name"]
        or params.get("arguments", {}) != {}
        or set(params) - {"name", "arguments", "_meta"}
    ):
        raise ValueError
    row = auto_audit_status(root)
    return {
        "content": [{"type": "text", "text": json.dumps(row)}],
        "structuredContent": row,
    }


def respond(root, request):
    reply = {"jsonrpc": "2.0", "id": None}
    if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
        return dict(reply, error={"code": -32600, "message": "Invalid request"})
    if "id" not in request:
        return None
    if type(request["id"]) not in (str, int):
        return dict(reply, error={"code": -32600, "message": "Invalid id"})
    reply["id"] = request["id"]
    params = request.get("params", {})
    try:
        if not isinstance(params, dict):
            raise ValueError
        reply["result"] = _result(root, request.get("method"), params)
    except LookupError:
        reply["error"] = {"code": -32601, "message": "Unknown method"}
    except ValueError:
        reply["error"] = {"code": -32602, "message": "Invalid parameters"}
    return reply


def main():
    root = Path.cwd().resolve()
    while raw := sys.stdin.buffer.readline(65537):
        if len(raw) > 65536:
            return 2
        try:
            reply = respond(root, json.loads(raw))
        except (ValueError, RecursionError):
            reply = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
        if reply is not None:
            print(json.dumps(reply), flush=True)
    return 0
