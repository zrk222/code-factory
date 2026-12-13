"""Static contract checks for the Official MCP Registry release path."""

from __future__ import annotations

import io
import json
import urllib.request

import pytest
import yaml
from pathlib import Path

try:  # pragma: no cover - each branch is selected by the test runtime.
    import tomllib
except ModuleNotFoundError:  # Python 3.10 uses the declared test dependency.
    import tomli as tomllib

from factoryline import __version__
from factoryline.mcp import _tool_definitions


ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "mcp" / "server.json"
WORKFLOW = ROOT / ".github" / "workflows" / "publish.yml"
SERVER_NAME = "io.github.zrk222/code-factory"
MARKER = f"<!-- mcp-name: {SERVER_NAME} -->"


def _server() -> dict[str, object]:
    return json.loads(SERVER.read_text(encoding="utf-8"))


def test_registry_descriptor_is_bound_to_the_released_local_stdio_package() -> None:
    server = _server()
    package = server["packages"][0]

    assert (
        server["$schema"]
        == "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
    )
    assert server["name"] == SERVER_NAME
    assert server["version"] == __version__
    assert server["repository"] == {
        "url": "https://github.com/zrk222/code-factory",
        "source": "github",
        "id": "1293217553",
    }
    assert package["registryType"] == "pypi"
    assert package["registryBaseUrl"] == "https://pypi.org"
    assert package["identifier"] == "factoryline-code-factory"
    assert package["version"] == __version__
    assert package["transport"] == {"type": "stdio"}
    assert package["runtimeHint"] == "uvx"
    assert package["runtimeArguments"] == [
        {
            "type": "named",
            "name": "--from",
            "value": f"factoryline-code-factory=={__version__}",
        }
    ]
    assert [argument["value"] for argument in package["packageArguments"]] == [
        "factory",
        "mcp",
        "serve",
    ]
    assert "environmentVariables" not in package


def test_pypi_long_description_source_and_registry_guide_carry_the_exact_marker() -> (
    None
):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    guide = (ROOT / "docs" / "MCP_REGISTRY.md").read_text(encoding="utf-8")

    assert MARKER in readme
    assert MARKER in guide
    assert (
        f"uvx --from factoryline-code-factory=={__version__} factory mcp serve" in guide
    )
    for prohibited_claim in (
        "does not create a hosted",
        "add write authority",
        "access credentials",
    ):
        assert prohibited_claim in guide


def test_registry_descriptor_is_shipped_with_the_source_distribution() -> None:
    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]

    assert "include mcp/server.json" in manifest
    assert project["version"] == __version__


def test_publisher_discovery_tools_exist_and_are_declared_read_only() -> None:
    server = _server()
    discovery = server["_meta"]["io.modelcontextprotocol.registry/publisher-provided"]
    definitions = {tool["name"]: tool for tool in _tool_definitions()}
    assert server["version"] == __version__
    assert server["packages"][0]["version"] == server["version"]
    assert discovery["discoveryTools"] == [
        "factory.deep_audit_status",
        "factory.runtime_audit_status",
        "factory.search_audit_rules",
        "factory.audit_taxonomy",
        "factory.audit_agent_context",
    ]
    assert set(discovery["discoveryTools"]) <= definitions.keys()
    for name in discovery["discoveryTools"]:
        tool = definitions[name]
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False
    assert len(server["description"]) <= 100


def test_registry_publication_is_post_pypi_oidc_and_fails_closed_on_drift() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")

    assert "publish_mcp_registry:" in workflow
    assert "needs: [guard, publish]" in workflow
    assert "ref: ${{ needs.guard.outputs.candidate_commit }}" in workflow
    job = yaml.safe_load(workflow)["jobs"]["publish_mcp_registry"]
    assert "if" not in job and job["needs"] == ["guard", "publish"]
    assert job["uses"] == "./.github/workflows/mcp-registry.yml"
    assert job["permissions"] == {"contents": "read", "id-token": "write"}
    workflow = WORKFLOW.with_name("mcp-registry.yml").read_text(encoding="utf-8")
    assert "workflow_call:" in workflow and "workflow_dispatch:" in workflow
    assert "github.ref_protected" in workflow and "refs/heads/main" in workflow
    assert "git merge-base --is-ancestor" in workflow
    assert "id-token: write" in workflow
    assert "Validate release tag and MCP Registry metadata" in workflow
    assert "Wait for PyPI package and ownership marker" in workflow
    assert "MCP_REGISTRY_RELEASE_METADATA_VALID" in workflow
    assert "MCP_REGISTRY_METADATA_REJECTED" in workflow
    assert "registry description exceeds 100 characters" in workflow
    assert "PYPI_MCP_OWNERSHIP_MARKER_VERIFIED" in workflow
    assert "mcp-publisher login github-oidc" in workflow
    assert "mcp-publisher publish mcp/server.json" in workflow
    assert "mcp-publisher_linux_amd64.tar.gz" in workflow
    assert "sha256sum --check --strict --status" in workflow
    assert "secrets." not in workflow
    steps = yaml.safe_load(workflow)["jobs"]["registry"]["steps"]
    assert steps[-1]["name"] == "Verify the active public entry"
    assert all(
        step["if"] == "steps.lookup.outputs.current == 'false'" for step in steps[-4:]
    )
    assert workflow.index("PYPI_MCP_OWNERSHIP_MARKER_VERIFIED") < workflow.index(
        "mcp-publisher login"
    )
    assert workflow.index("mcp-publisher publish") < workflow.index(
        "Verify the active public entry"
    )


def _registry_step(name):
    source = WORKFLOW.with_name("mcp-registry.yml").read_text(encoding="utf-8")
    steps = yaml.safe_load(source)["jobs"]["registry"]["steps"]
    body = next(step["run"] for step in steps if step.get("name") == name)
    return compile(body.split("<<'PY'\n", 1)[1].split("\nPY", 1)[0], name, "exec")


def test_registry_release_binding(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    tag = "v" + __version__
    commit = "a" * 40
    env = tmp_path / "env"
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_ENV", str(env))
    monkeypatch.setenv("RELEASE_TAG", tag)
    monkeypatch.setenv("CANDIDATE_SHA", commit)
    release = {
        "draft": False,
        "prerelease": False,
        "tag_name": tag,
        "target_commitish": commit,
        "assets": [
            {
                "name": f"factoryline_code_factory-{__version__}-py3-none-any.whl",
                "digest": "sha256:" + "b" * 64,
            }
        ],
    }
    code = _registry_step("Validate release tag and MCP Registry metadata")
    for drift in (
        {"draft": True},
        {"prerelease": True},
        {"tag_name": "v0.0.1"},
        {"target_commitish": "c" * 40},
        {"assets": []},
    ):
        (tmp_path / "release.json").write_text(json.dumps({**release, **drift}))
        with pytest.raises(SystemExit):
            exec(code, {})
        assert not env.exists()
    (tmp_path / "release.json").write_text(json.dumps(release))
    exec(code, {})
    assert env.read_text().strip() == "WHEEL_DIGEST=sha256:" + "b" * 64


def test_pypi_ownership_and_wheel_gate(monkeypatch):
    import sys

    code = _registry_step("Wait for PyPI package and ownership marker")
    monkeypatch.setattr(sys, "argv", ["-", __version__])
    monkeypatch.setenv("WHEEL_DIGEST", "sha256:" + "b" * 64)
    info = {"version": __version__, "description": MARKER}
    wheel = {
        "filename": f"factoryline_code_factory-{__version__}-py3-none-any.whl",
        "digests": {"sha256": "b" * 64},
        "yanked": False,
    }
    payload = {"info": info, "urls": [wheel]}
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *a, **kw: io.BytesIO(json.dumps(payload).encode()),
    )
    exec(code, {})
    for drift in (
        {"info": dict(info, description="")},
        {"info": dict(info, version="0.0.1")},
        {"urls": []},
        {"urls": [dict(wheel, yanked=True)]},
        {"urls": [dict(wheel, digests={"sha256": "a" * 64})]},
    ):
        with monkeypatch.context() as ctx:
            ctx.setattr(
                urllib.request,
                "urlopen",
                lambda *a, **kw: io.BytesIO(json.dumps({**payload, **drift}).encode()),
            )
            with pytest.raises(SystemExit):
                exec(code, {})


def test_registry_readback_requires_active_exact_launch(monkeypatch):
    monkeypatch.chdir(ROOT)
    code = _registry_step("Check the active registry entry")
    expected = _server()
    official = {"status": "active", "isLatest": True}
    payload = {
        "server": expected,
        "_meta": {"io.modelcontextprotocol.registry/official": official},
    }
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *a, **kw: io.BytesIO(json.dumps(payload).encode()),
    )
    exec(code, {})
    payload["server"] = dict(expected, version="0.0.1")
    with pytest.raises(SystemExit) as missing:
        exec(code, {})
    assert missing.value.code == 3
    payload["server"] = dict(expected, packages=[])
    with pytest.raises(SystemExit, match="launch metadata"):
        exec(code, {})
    payload["server"] = expected
    official["isLatest"] = False
    with pytest.raises(SystemExit, match="active"):
        exec(code, {})
