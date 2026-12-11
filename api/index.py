"""Vercel's Python WSGI entrypoint for the isolated Meta connector project."""

from __future__ import annotations

from hmac import compare_digest
import json
import os
import re
from typing import Any, Callable, Mapping

from factoryline.meta_connector_api import app as connector_app
from factoryline.meta_connector_api import get_meta_connector_app


def _audit_read_operation(path: str) -> str | None:
    if path == "/v1/audits":
        return "list_audits"
    match = re.fullmatch(
        r"/v1/audits/[0-9a-f-]{36}(?:/(findings|coverage|repair-plan))?/?", path
    )
    if match is None:
        return None
    return {
        None: "get_audit",
        "findings": "list_findings",
        "coverage": "get_coverage",
        "repair-plan": "get_repair_plan",
    }[match[1]]


def _adoption_response(
    environ: Mapping[str, Any], path: str, start_response: Callable
) -> Callable:
    if (
        os.environ.get("FACTORY_META_MUSE_ADOPTION") != "1"
        or environ.get("REQUEST_METHOD") != "GET"
        or (operation := _audit_read_operation(path)) is None
    ):
        return start_response

    def record(status: str, *args: Any) -> Any:
        write = start_response(status, *args)
        if status == "200 OK":
            try:
                print(
                    json.dumps(
                        {
                            "event": "factory.meta.audit_read.v1",
                            "operation": operation,
                        }
                    ),
                    flush=True,
                )
            except OSError:
                # A logging outage must not interrupt an authorized read.
                pass
        return write

    return record


def app(environ: Mapping[str, Any], start_response: Callable) -> list[bytes]:
    """Remove only Vercel's /api mount prefix before core route dispatch."""
    path = str(environ.get("PATH_INFO", "/"))
    if path == "/api/internal/retention":
        secret = os.environ.get("CRON_SECRET", "")
        token = str(environ.get("HTTP_AUTHORIZATION", ""))
        if (
            not secret
            or len(secret) < 32
            or not compare_digest(token, f"Bearer {secret}")
        ):
            body, status = b'{"error":"unauthorized"}', "401 Unauthorized"
        elif environ.get("REQUEST_METHOD") != "GET":
            body, status = b'{"error":"not found"}', "404 Not Found"
        else:
            deleted = get_meta_connector_app().purge_expired()
            body = json.dumps(
                {"schema": "factory.meta.retention.v1", "deleted": deleted}
            ).encode()
            status = "200 OK"
        start_response(
            status,
            [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
        )
        return [body]
    if path == "/api":
        path = "/"
    elif path.startswith("/api/"):
        path = path[4:]
    mounted = dict(environ)
    mounted["PATH_INFO"] = path
    return connector_app(mounted, _adoption_response(mounted, path, start_response))
