"""First-class Code Factory controls over the RED-TEAM MCP (engage/report/doctor)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from factoryline import redteam_bridge as rb
from factoryline.cli import main as factory_main


def _serve(handler_fn):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("content-length", 0))
            req = json.loads(self.rfile.read(length))
            body = handler_fn(req, self.headers.get("authorization"))
            encoded = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/api/mcp"


def _ok(payload):
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{"type": "text", "text": json.dumps(payload)}],
            "isError": False,
        },
    }


def _tool(payload):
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


def test_engage_create_abort_status_cli(tmp_path, capsys):
    calls = []

    def rpc(req, auth):
        if req.get("method") == "tools/call":
            params = req["params"]
            calls.append((params["name"], params["arguments"]))
            if params["name"] == "engage_create":
                return _ok({"engagement_id": "eng-9", "state": "OPEN"})
            if params["name"] == "engage_abort":
                return _ok({"engagement_id": "eng-9", "aborted": True})
            return _ok(
                {"engagement_id": "eng-9", "state": "OPEN", "in_scope": ["example.com"]}
            )
        return {"jsonrpc": "2.0", "id": 1, "result": {}}

    server, url = _serve(rpc)
    try:
        rb.wire(tmp_path, key="rt_key")
        rc = factory_main(
            [
                "redteam",
                "engage",
                "create",
                "--workspace",
                str(tmp_path),
                "--url",
                url,
                "--name",
                "acme",
                "--host",
                "example.com",
                "--aggression",
                "loud",
                "--json",
            ]
        )
        assert rc == 0
        assert json.loads(capsys.readouterr().out)["result"]["engagement_id"] == "eng-9"
        assert calls[0][0] == "engage_create"
        assert calls[0][1]["in_scope_hosts"] == ["example.com"]
        assert calls[0][1]["aggression"] == "loud"

        rc = factory_main(
            [
                "redteam",
                "engage",
                "abort",
                "eng-9",
                "--workspace",
                str(tmp_path),
                "--url",
                url,
                "--reason",
                "stop",
                "--json",
            ]
        )
        assert rc == 0 and calls[1][0] == "engage_abort"
        assert calls[1][1] == {"engagement_id": "eng-9", "reason": "stop"}
        capsys.readouterr()

        rc = factory_main(
            [
                "redteam",
                "engage",
                "status",
                "eng-9",
                "--workspace",
                str(tmp_path),
                "--url",
                url,
                "--json",
            ]
        )
        assert rc == 0 and calls[2][0] == "engage_run_status"
        assert json.loads(capsys.readouterr().out)["result"]["state"] == "OPEN"
    finally:
        server.shutdown()


def test_report_passes_sarif_and_paging_arguments(tmp_path, capsys):
    seen = []

    def rpc(req, auth):
        name = req["params"]["name"]
        seen.append((name, req["params"]["arguments"]))
        if name == "job_status":
            return _ok({"state": "DONE"})
        return _ok({"version": "2.1.0", "runs": []})

    server, url = _serve(rpc)
    try:
        rb.wire(tmp_path, key="rt_key")
        rc = factory_main(
            [
                "redteam",
                "report",
                "job-1",
                "--workspace",
                str(tmp_path),
                "--url",
                url,
                "--wait",
                "--max-wait",
                "1",
                "--sarif",
                "--offset",
                "20",
                "--limit",
                "10",
                "--json",
            ]
        )
        assert rc == 0
    finally:
        server.shutdown()
    report_args = [args for name, args in seen if name == "job_report"][0]
    assert report_args == {"job_id": "job-1", "fmt": "sarif", "offset": 20, "limit": 10}
    assert json.loads(capsys.readouterr().out)["result"]["version"] == "2.1.0"


def test_doctor_reports_server_freshness_and_adapter(tmp_path):
    def handler(req, auth):
        if req.get("method") == "redteam/health":
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "version": "2.4.0",
                    "build": "abc123",
                    "uptime_s": 5,
                    "tools": 25,
                },
            }
        names = sorted(rb.EXPECTED_TOOLS_V2)
        return {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"tools": [{"name": n} for n in names]},
        }

    server, url = _serve(handler)
    try:
        rb.wire(tmp_path, key="rt_key")
        report = rb.doctor(tmp_path, url=url)
    finally:
        server.shutdown()
    assert report["state"] == "OK"
    assert report["server"]["version"] == "2.4.0"
    assert report["server"]["build"] == "abc123"
    assert "file_audit_adapter" in report


def test_deep_scan_save_writes_workspace_artifacts(tmp_path, capsys):
    def rpc(req, auth):
        name = req["params"]["name"]
        _args = req["params"]["arguments"]
        if name == "platform_health":
            return _ok({"backend_state": "UP"})
        if name == "engage_create":
            return _ok({"engagement_id": "eng-save"})
        if name == "job_submit":
            return _ok(
                {
                    "job_id": "job-s",
                    "status": "DONE",
                    "report": {
                        "findings": [
                            {
                                "finding_id": "f-s",
                                "severity": "HIGH",
                                "title": "HSTS absent",
                                "fix": "add hsts",
                            }
                        ]
                    },
                }
            )
        return _ok({})

    server, url = _serve(rpc)
    try:
        rb.wire(tmp_path, key="rt_key")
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
                "--save",
                "--json",
            ]
        )
    finally:
        server.shutdown()
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    artifacts = out["artifacts"]
    for rel in (artifacts["json"], artifacts["sarif"]):
        path = tmp_path / rel
        assert path.is_file() and rel.startswith(".factory/redteam")
    saved = json.loads((tmp_path / artifacts["json"]).read_text(encoding="utf-8"))
    assert saved["state"] == "findings"
    assert saved["sarif"]["version"] == "2.1.0"


def test_report_exit_honors_state_and_live_observes_sarif(tmp_path):
    from factoryline import live_activity as la
    from factoryline.redteam_cli import _report_exit

    assert _report_exit({"result": {"state": "RUNNING"}}) == 3
    assert _report_exit({"result": {"state": "FAILED"}}) == 4
    assert _report_exit({"result": {"state": "DONE", "findings": []}}) == 0

    la.live_directory(tmp_path, create=True)
    la.observe_bridge_report(
        tmp_path,
        {
            "state": "OK",
            "result": {
                "version": "2.1.0",
                "tier": "pro",
                "runs": [{"results": [{"ruleId": "A"}, {"ruleId": "B"}]}],
            },
        },
    )
    brief = la._bridge_report(tmp_path)
    assert brief is not None
    assert brief["items"] == 2
    assert brief["tier"] == "pro"
