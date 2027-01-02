import json

import pytest

from factoryline import mcp


def request(dispatch, root, name, args):
    return dispatch(
        {
            "id": 7,
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        },
        root,
    )


@pytest.mark.parametrize("dispatch", [mcp.dispatch, mcp.dispatch_antigravity_profile])
@pytest.mark.parametrize(
    "name,args",
    [
        ("factory_preflight_brief", {"target_paths": ["demo.py"]}),
        ("factory_run_mutant_proof", {"staged_only": True}),
    ],
)
def test_local_tool_routing(tmp_path, monkeypatch, dispatch, name, args):
    from factoryline import adoption, mcp_replay

    leaf = adoption if name.endswith("proof") else mcp_replay

    def observe(root, *values, **kwargs):
        assert root == tmp_path
        assert "trusted" not in kwargs
        return {"called": name}

    monkeypatch.setattr(leaf, name, observe)
    response = request(dispatch, tmp_path, name, args)
    content = response["result"]["content"][0]
    assert json.loads(content["text"])["called"] == name


@pytest.mark.parametrize(
    "args",
    [
        {"root": "../other"},
        {"trusted": True},
        {"staged_only": False},
        {"max_mutants": True},
        {"max_mutants": 13},
        {"timeout_s": 46},
    ],
)
def test_mutation_requests_cannot_grant_execution(tmp_path, args):
    with pytest.raises(mcp.McpError):
        mcp._local_proof_tool(tmp_path, args, brief=False)


@pytest.mark.parametrize(
    "args",
    [
        {"target_paths": ["../a"]},
        {"target_paths": ["a"] * 9},
        {"target_paths": ["a"], "max_recall_items": 6},
        {"max_callers_per_file": False},
    ],
)
def test_brief_limits(tmp_path, args):
    with pytest.raises(mcp.McpError):
        mcp._local_proof_tool(tmp_path, args, brief=True)


def test_local_proof_trust_boundaries(tmp_path):
    from factoryline import redteam_bridge as bridge, update_notifier as trust

    root = tmp_path / "project"
    root.mkdir()
    home = tmp_path / "config"
    assert trust.normalize_origin("https://Example.com:443/a") == (
        "https://example.com",
        False,
    )
    with pytest.raises(trust.UntrustedEndpointError):
        trust.normalize_origin("http://example.com")
    assert (
        trust.trust_store_path(repo_root=root, env={"FACTORY_HOME": str(home)})
        == home / "trusted_hosts.json"
    )
    with pytest.raises(trust.UntrustedEndpointError):
        trust.trust_store_path(repo_root=root, env={"FACTORY_HOME": str(root)})
    private = root / ".factory"
    private.mkdir()
    ignore = private / ".gitignore"
    ignore.write_bytes(b"/user-cache/")
    bridge.ensure_private_ignore(root)
    rules = ignore.read_bytes()
    assert rules.startswith(b"/user-cache/\n")
    assert b"/mcp.json" in rules.splitlines()
    bridge.ensure_private_ignore(root)
    assert ignore.read_bytes() == rules
