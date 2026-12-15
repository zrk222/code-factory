from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).parents[1]
PLUGIN = ROOT / "plugins" / "code-factory-deepseek-harness"


def test_deepseek_harness_overlay_is_opt_in_local_mcp_only() -> None:
    overlay = (PLUGIN / "code-factory.cordis.yml").read_text(encoding="utf-8")

    assert "@deepseek-ai/dsh-mcp-client" in overlay
    assert "serverName: code_factory" in overlay
    assert "command: factory" in overlay
    assert "args: [mcp, serve, --root, .]" in overlay
    assert "cwd: !!js process.cwd()" in overlay
    assert "failOnStartupError: true" in overlay
    assert "reconnect:" in overlay
    assert "DEEPSEEK_API_KEY" not in overlay
    assert "token" not in overlay.lower()


def test_deepseek_harness_docs_keep_identity_and_execution_boundaries_explicit() -> (
    None
):
    readme = (PLUGIN / "README.md").read_text(encoding="utf-8")

    assert "dsh web --patch" in readme
    assert "factory mcp serve --root ." in readme
    assert "declared" in readme and "identifiers" in readme
    assert "not an execution grant" in readme
    assert "developer preview" in readme
    assert "dsh-plugin" in readme


def test_deepseek_readiness_is_local_bounded_and_fresh(tmp_path):
    import json
    from factoryline import compat_sha, mcp

    def call(args):
        return mcp.dispatch(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "factory.status", "arguments": args},
            },
            tmp_path,
        )

    def read():
        reply = call({"readiness": True})
        body = json.loads(reply["result"]["content"][0]["text"])
        assert body.pop("receipt_sha256") == compat_sha(body)
        assert str(tmp_path) not in str(body)
        assert not body["release_approval"] and not body["coverage_verified"]
        return body

    assert read()["worker_state"] == "MISSING"
    assert not list(tmp_path.iterdir())
    assert read()["next_action"] == "CHECK_CHANGES"
    for args in (
        {"readiness": 1},
        {"readiness": "true"},
        {"readiness": True, "root": ".."},
    ):
        assert call(args)["error"]["code"] == -32602
    path = tmp_path / ".factory" / "native-worker-config.json"
    path.parent.mkdir()
    path.write_text('{"private":"never-forward"}', encoding="utf8")
    result = read()
    assert result["worker_state"] == "BLOCKED"
    assert result["next_action"] == "VERIFY_WORKERS"
    assert "never-forward" not in str(result)
    path.unlink()
    assert read()["worker_state"] == "MISSING"
    from factoryline import live_activity as live

    directory = live.live_directory(tmp_path, create=True)
    operation = live.LiveOperation(directory, "forge", "qa", "codex")
    assert read()["next_action"] == "WAIT_FOR_RESULT"
    operation.record(status="finished", exit_code=2)
    assert read()["next_action"] == "REVIEW_FAILURE"
    assert read()["focus_brick"] == "forge"
    run = live.LiveActivity(tmp_path, "run", "checkout", 4)
    run.start()
    run.finish("waiting_for_human", paused_at="architecture_approval")
    assert read()["next_action"] == "ASK_HUMAN"
