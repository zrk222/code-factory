"""Pin the tight CF -> RED-TEAM MCP deep-scan orchestration contract."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from factoryline import redteam_bridge as rb
from factoryline import redteam_deep_scan as ds
from factoryline.cli import main as factory_main


def _serve(handler_fn):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("content-length", 0))
            req = json.loads(self.rfile.read(length))
            status, body = handler_fn(req, self.headers.get("authorization"))
            encoded = body.encode("utf-8")
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/api/mcp"


def _rpc(payload):
    return (
        200,
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                    "isError": False,
                },
            }
        ),
    )


def test_deep_scan_aggregates_lanes_and_projects_sarif(tmp_path):
    seen_tools = []

    def rpc(req, auth):
        assert auth == "Bearer rt_key"
        params = req.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        seen_tools.append(name)
        if name == "platform_health":
            return _rpc({"backend_state": "UP"})
        if name == "engage_create":
            assert args["in_scope_hosts"] == ["example.com"]
            return _rpc({"engagement_id": "eng-1"})
        if name == "job_submit":
            return _rpc({"job_id": f"job-{args['tool']}"})
        if name == "job_status":
            return _rpc({"status": "DONE", "state": "DONE"})
        if name == "job_report":
            jid = args.get("job_id", "")
            if jid == "job-header_strike":
                return _rpc(
                    {
                        "findings": [
                            {
                                "finding_id": "f1",
                                "severity": "HIGH",
                                "title": "CSP absent",
                                "breach_effect": "XSS",
                                "fix": "add CSP",
                                "reproduce": "curl -I",
                            }
                        ]
                    }
                )
            if jid == "job-tech_fingerprint":
                return _rpc(
                    {
                        "findings": [
                            {
                                "finding_id": "f1",
                                "severity": "HIGH",
                                "title": "CSP absent",
                                "breach_effect": "XSS",
                                "fix": "add CSP",
                                "reproduce": "curl -I",
                            },
                            {
                                "finding_id": "f2",
                                "severity": "MED",
                                "title": "php 7.4.3 below 8.1.0",
                                "breach_effect": "EOL",
                                "fix": "upgrade",
                            },
                        ]
                    }
                )
            return _rpc({"findings": []})
        return _rpc({})

    server, url = _serve(rpc)
    try:
        rb.wire(tmp_path, url=url, key="rt_key")
        out = ds.deep_scan(
            tmp_path,
            "https://example.com",
            profile="quick",
            url=url,
            timeout=5,
            max_wait=5,
        )
    finally:
        server.shutdown()
    assert out["state"] == "findings"
    assert out["role"] == "first-class-operator"
    assert "advisory" not in out["intent"].lower()
    assert "advisory" not in out["authority"].lower()
    assert out["engagement_id"] == "eng-1"
    assert out["findings_total"] == 2  # f1 deduped across lanes
    assert [lane["state"] for lane in out["lanes"]] == ["ok", "ok", "ok"]
    assert out["severity_counts"] == {"HIGH": 1, "MED": 1}
    sarif = out["sarif"]
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert ds.exit_code(out["state"]) == 1
    assert "platform_health" in seen_tools and "engage_create" in seen_tools


def test_deep_scan_unavailable_when_preflight_fails(tmp_path):
    def rpc(req, auth):
        return (
            200,
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps({"error": "down"})}
                        ],
                        "isError": True,
                    },
                }
            ),
        )

    server, url = _serve(rpc)
    try:
        rb.wire(tmp_path, url=url, key="rt_key")
        out = ds.deep_scan(tmp_path, "example.com", profile="quick", url=url, timeout=5)
    finally:
        server.shutdown()
    assert out["state"] == "unavailable"
    assert ds.exit_code(out["state"]) == 2
    assert out["target"] == "https://example.com"


def test_deep_scan_invalid_inputs(tmp_path):
    bad = ds.deep_scan(tmp_path, "", profile="quick")
    assert bad["state"] == "invalid"
    bad2 = ds.deep_scan(tmp_path, "https://example.com", profile="nope")
    assert bad2["state"] == "invalid"


def test_cli_deep_scan_registered(tmp_path, capsys):
    calls = []

    def rpc(req, auth):
        params = req.get("params") or {}
        name = params.get("name")
        calls.append(name)
        if name == "platform_health":
            return _rpc({"backend_state": "UP"})
        if name == "engage_create":
            return _rpc({"engagement_id": "eng-cli"})
        if name == "job_submit":
            calls.append(params["arguments"]["tool"])
            return _rpc({"job_id": "job-1"})
        if name == "job_status":
            return _rpc({"status": "DONE", "state": "DONE"})
        return _rpc({"findings": []})

    server, url = _serve(rpc)
    try:
        rb.wire(tmp_path, url=url, key="rt_key")
        rc = factory_main(
            [
                "redteam",
                "deep-scan",
                "https://example.com",
                "--profile",
                "quick",
                "--workspace",
                str(tmp_path),
                "--url",
                url,
                "--json",
            ]
        )
    finally:
        server.shutdown()
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["state"] == "passed"
    assert out["engagement_id"] == "eng-cli"
    assert "header_strike" in calls and "tls_grade" in calls


def test_cli_deep_scan_maps_state_to_exit_code(tmp_path):
    from types import SimpleNamespace

    from factoryline.redteam_deep_scan import cli_deep_scan

    args = SimpleNamespace(
        target="",
        profile="quick",
        engagement_name="",
        token="",
        url="",
        timeout=5,
        allow_remote=False,
        max_wait=5,
        save=False,
    )
    res, code = cli_deep_scan(args, tmp_path)
    assert res["state"] == "invalid" and code == 2


def test_deep_scan_rejects_bad_scheme_runs_jwt_with_token_and_fails_closed(tmp_path):
    assert (
        ds.deep_scan(tmp_path, "file:///etc/passwd", profile="quick")["state"]
        == "invalid"
    )
    submitted: list[str] = []

    def rpc(req, auth):
        params = req.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "platform_health":
            return _rpc({"backend_state": "UP"})
        if name == "engage_create":
            return _rpc({"engagement_id": "eng-jwt"})
        if name == "job_submit":
            tool = args["tool"]
            submitted.append(tool)
            if tool == "jwt_attack":
                return _rpc(
                    {
                        "job_id": "job-jwt",
                        "report": {"status": "ABORTED", "detail": "aborted"},
                    }
                )
            return _rpc({"job_id": f"job-{tool}", "report": {"findings": []}})
        return _rpc({})

    server, url = _serve(rpc)
    try:
        rb.wire(tmp_path, url=url, key="rt_key")
        out = ds.deep_scan(
            tmp_path,
            "https://example.com",
            profile="quick",
            token="synthetic-fixture",
            url=url,
            timeout=5,
            max_wait=5,
        )
    finally:
        server.shutdown()
    assert "jwt_attack" in submitted
    assert out["state"] == "incomplete"
    assert ds.exit_code(out["state"]) == 2
