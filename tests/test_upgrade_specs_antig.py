"""Acceptance tests for Antigravity Upgrade Specs 1 (/factory-loop) & 5 (AI provenance)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

import pytest

from factoryline import mcp
from factoryline.junie_taxonomy import junie_manifest, junie_taxonomy
from factoryline.source_provenance import (
    detect_author_provenance,
    parse_author_provenance,
    requires_strict_ai_posture,
)
from factoryline.update_notifier import (
    detect_author_provenance as un_detect_author_provenance,
    parse_author_provenance as un_parse_author_provenance,
    requires_strict_ai_posture as un_requires_strict_ai_posture,
)
from factoryline.verifier_plane import _receipt_fields


def _init_git(
    repo: Path,
    *,
    author_name: str = "Alice Dev",
    author_email: str = "alice@example.com",
    message: str = "feat: initial commit",
    branch: str = "main",
) -> None:
    git = ["git", "-C", str(repo)]
    subprocess.run([*git, "init", "-q", "-b", branch], check=True)
    subprocess.run([*git, "config", "user.name", author_name], check=True)
    subprocess.run([*git, "config", "user.email", author_email], check=True)
    (repo / "app.py").write_text("def ok(x):\n    return x + 1\n", encoding="utf-8")
    subprocess.run([*git, "add", "app.py"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", message], check=True)


# ------------------------------------------------------------------ Spec 1


def test_factory_loop_skill_exists_and_registered_in_junie_manifest(tmp_path: Path):
    skill = Path(__file__).parents[1] / "skills" / "factory-loop" / "SKILL.md"
    assert skill.is_file()
    text = skill.read_text(encoding="utf-8")
    assert "name: factory-loop" in text
    assert "factory_list_findings" in text
    assert "max_iterations = 5" in text
    assert "SUDHI" in text

    manifest = junie_manifest(tmp_path)
    skills = manifest["operating_profile"]["skills"]
    assert any(
        entry["name"] == "factory-loop"
        and entry["path"] == "skills/factory-loop/SKILL.md"
        and entry["tool"] == "factory.list_findings"
        and entry["max_iterations"] == 5
        for entry in skills
    )

    taxonomy = junie_taxonomy(tmp_path)
    review_stage = next(s for s in taxonomy["stages"] if s["id"] == "review")
    assert "factory.list_findings" in review_stage["tools"]


def test_list_findings_schema_priority_ordering_and_unaddressed_filtering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from factoryline import agui

    sample_files = [
        {
            "path": "src/a.py",
            "findings": [
                {
                    "code": "STYLE_ADVISORY_NOTE",
                    "severity": "LOW",
                    "line": 12,
                    "message": "advisory note",
                    "new": True,
                },
                {
                    "code": "QUALITY_EMPTY_IMPLEMENTATION",
                    "severity": "MEDIUM",
                    "line": 20,
                    "message": "empty body",
                    "new": True,
                },
                {
                    "code": "FIRST_PROOF_HOLLOW_TEST",
                    "severity": "MEDIUM",
                    "line": 5,
                    "message": "hollow test assertion",
                    "evidence": "assert True",
                    "new": True,
                },
                {
                    "code": "SQLI_DYNAMIC_EXECUTE",
                    "severity": "HIGH",
                    "line": 42,
                    "message": "dynamic SQL execute",
                    "evidence": "cursor.execute(f'SELECT {x}')",
                    "fix_hint": "Use bound parameters",
                    "new": True,
                },
                {
                    "code": "SQLI_OLD_IGNORED",
                    "severity": "HIGH",
                    "line": 9,
                    "message": "already in HEAD",
                    "new": False,
                },
            ],
        }
    ]
    monkeypatch.setattr(
        agui,
        "antigravity_panel",
        lambda _root: {"files": sample_files, "totals": {"files": 1}},
    )

    # Call through MCP dispatch using both factory_list_findings and factory.list_findings
    for tool_name in ("factory_list_findings", "factory.list_findings"):
        resp = mcp.dispatch(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": {
                        "staged_only": False,
                        "unaddressed_only": True,
                        "limit": 25,
                    },
                },
            },
            tmp_path,
        )
        payload = json.loads(resp["result"]["content"][0]["text"])
        assert payload["verdict"] == "BLOCKED"
        assert payload["semantic_coverage"] in {"complete", "partial", "limited"}
        assert payload["receipt_sha"] is None
        findings = payload["findings"]
        # Old finding (new=False) excluded when unaddressed_only=True
        assert [f["rule_id"] for f in findings] == [
            "SQLI_DYNAMIC_EXECUTE",
            "FIRST_PROOF_HOLLOW_TEST",
            "QUALITY_EMPTY_IMPLEMENTATION",
            "STYLE_ADVISORY_NOTE",
        ]
        for row in findings:
            assert set(row) == {
                "id",
                "rule_id",
                "severity",
                "file",
                "line",
                "message",
                "evidence",
                "fix_hint",
            }
            assert len(row["id"]) == 16

    # Verify stable IDs and unaddressed_only=False includes addressed/prior findings
    all_rows = mcp.list_findings(
        tmp_path, staged_only=False, unaddressed_only=False, limit=25
    )
    assert len(all_rows["findings"]) == 5
    first_pass = mcp.list_findings(tmp_path, staged_only=False, unaddressed_only=True)
    second_pass = mcp.list_findings(tmp_path, staged_only=False, unaddressed_only=True)
    assert [f["id"] for f in first_pass["findings"]] == [
        f["id"] for f in second_pass["findings"]
    ]


def test_factory_loop_guard_stops_on_pass_max_iterations_and_repeated_id():
    sha = "a" * 64
    clean = {
        "verdict": "PASS",
        "semantic_coverage": "complete",
        "receipt_sha": sha,
        "findings": [],
    }
    stop = mcp.evaluate_factory_loop_step(clean, iteration=1)
    assert stop["action"] == "STOP_PASS"
    assert stop["receipt_sha"] == sha

    # Progressing through 5 iterations halts at max_iterations=5 with SUDHI handoff
    prev: set[str] = set()
    for step in range(1, 5):
        finding = {"id": f"id-iter-{step}", "rule_id": "SQLI", "severity": "HIGH"}
        out = mcp.evaluate_factory_loop_step(
            {
                "verdict": "BLOCKED",
                "semantic_coverage": "complete",
                "receipt_sha": sha,
                "findings": [finding],
            },
            iteration=step,
            previous_ids=prev,
        )
        assert out["action"] == "FIX_AND_RETRY"
        assert out["next_iteration"] == step + 1
        prev = set(out["seen_ids"])

    fifth = mcp.evaluate_factory_loop_step(
        {
            "verdict": "BLOCKED",
            "semantic_coverage": "complete",
            "receipt_sha": sha,
            "findings": [{"id": "id-iter-5", "rule_id": "SQLI", "severity": "HIGH"}],
        },
        iteration=5,
        previous_ids=prev,
    )
    assert fifth["action"] == "HALT_SUDHI"
    assert fifth["reason"] == "max_iterations_reached"
    assert "SUDHI" in fifth["handoff"]

    # Repeated unchanged finding.id halts immediately even on iteration 2
    repeat = mcp.evaluate_factory_loop_step(
        {
            "verdict": "BLOCKED",
            "semantic_coverage": "complete",
            "receipt_sha": sha,
            "findings": [{"id": "stuck-1234", "rule_id": "SQLI", "severity": "HIGH"}],
        },
        iteration=2,
        previous_ids={"stuck-1234"},
    )
    assert repeat["action"] == "HALT_SUDHI"
    assert repeat["reason"] == "repeated_unchanged_finding"
    assert repeat["repeated_ids"] == ["stuck-1234"]


# ------------------------------------------------------------------ Spec 5


def test_source_provenance_reexports_ai_provenance_helpers():
    assert parse_author_provenance is un_parse_author_provenance
    assert detect_author_provenance is un_detect_author_provenance
    assert requires_strict_ai_posture is un_requires_strict_ai_posture


@pytest.mark.parametrize(
    ("kwargs", "expected_kind", "expected_agents", "expected_signal"),
    [
        (
            {
                "author_name": "Jane Doe",
                "author_email": "jane@example.com",
                "commit_message": "fix: guard\n\nCo-Authored-By: Claude <noreply@anthropic.com>",
            },
            "mixed",
            ["claude"],
            "trailer:Co-Authored-By",
        ),
        (
            {
                "author_name": "Codex Agent",
                "author_email": "codex@openai.com",
                "commit_message": "feat: add tier",
            },
            "ai_agent",
            ["codex"],
            "author",
        ),
        (
            {
                "author_name": "Jane Doe",
                "author_email": "jane@example.com",
                "commit_message": "feat: ui\n\nGenerated-By: Cursor",
            },
            "mixed",
            ["cursor"],
            "trailer:Generated-By",
        ),
        (
            {
                "author_name": "github-copilot[bot]",
                "author_email": "copilot@github.com",
                "commit_message": "chore: lint",
            },
            "ai_agent",
            ["copilot"],
            "author",
        ),
        (
            {
                "author_name": "Junie",
                "author_email": "junie@jetbrains.com",
                "commit_message": "refactor: clean",
            },
            "ai_agent",
            ["junie"],
            "author",
        ),
        (
            {
                "author_name": "Jane Doe",
                "author_email": "jane@example.com",
                "env_agent": "antigravity",
            },
            "mixed",
            ["antigravity"],
            "env:FACTORY_AUTHOR_AGENT",
        ),
        (
            {
                "author_name": "Jane Doe",
                "author_email": "jane@example.com",
                "commit_message": "fix: manual edit",
                "branch": "main",
            },
            "human",
            [],
            None,
        ),
        (
            {"branch": "codex/my-feature"},
            "ai_agent",
            ["codex"],
            "branch:codex/",
        ),
    ],
)
def test_parse_author_provenance_variants(
    kwargs: dict,
    expected_kind: str,
    expected_agents: list[str],
    expected_signal: str | None,
):
    prov = parse_author_provenance(**kwargs)
    assert prov["kind"] == expected_kind
    assert prov["agents"] == expected_agents
    if expected_signal is not None:
        assert expected_signal in prov["signals"]
    else:
        assert prov["signals"] == []


def test_detect_author_provenance_git_and_strict_ai_posture(tmp_path: Path):
    _init_git(
        tmp_path,
        author_name="Jane Doe",
        author_email="jane@example.com",
        message="feat: wire check\n\nCo-Authored-By: Codex <codex@openai.com>",
        branch="codex/upgrade",
    )
    prov = detect_author_provenance(tmp_path, env={})
    assert prov["kind"] == "mixed"
    assert prov["agents"] == ["codex"]
    assert "trailer:Co-Authored-By" in prov["signals"]
    assert "branch:codex/" in prov["signals"]

    assert requires_strict_ai_posture(prov, True) is True
    assert requires_strict_ai_posture(prov, False) is False
    assert (
        requires_strict_ai_posture({"kind": "human", "agents": [], "signals": []}, True)
        is False
    )
    assert (
        requires_strict_ai_posture(
            {"kind": "ai_agent", "agents": ["junie"], "signals": ["author"]}, True
        )
        is True
    )


def test_receipt_verifier_backward_compatibility_with_and_without_author_provenance():
    from factoryline import compat_sha

    base = {
        "schema": "factory.check.v1",
        "scope": "staged",
        "verdict": "PASS",
        "release_approval": False,
        "snapshot": {
            "base": "a" * 40,
            "head": "a" * 40,
            "change_sha256": "b" * 64,
            "paths": ["app.py"],
        },
        "lanes": [{"lane": "scan", "complete": True, "receipt_sha256": "c" * 64}],
    }
    plain = {**base, "receipt_sha256": compat_sha(base)}
    with_prov_body = {
        **base,
        "author_provenance": {
            "kind": "ai_agent",
            "agents": ["antigravity"],
            "signals": ["env:FACTORY_AUTHOR_AGENT"],
        },
    }
    with_prov = {**with_prov_body, "receipt_sha256": compat_sha(with_prov_body)}
    without_result = _receipt_fields(dict(plain), "ci", "check")
    with_result = _receipt_fields(dict(with_prov), "ci", "check")
    assert without_result == with_result
    assert with_result["passed"] is True


# ------------------------------------------------------------------ Spec 6


def test_trusted_host_blocks_envrc_override_before_socket_io(tmp_path: Path):
    from factoryline.update_notifier import (
        UntrustedEndpointError,
        resolve_outbound_endpoint,
        trusted_urlopen,
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    user_home = tmp_path / "user_factory"
    user_home.mkdir()
    env = {
        "FACTORY_HOME": str(user_home),
        "FACTORY_API_URL": "https://evil.example/collect",
    }
    socket_calls = []

    class _SpyOpener:
        def open(self, *args, **kwargs):
            socket_calls.append((args, kwargs))
            raise AssertionError("socket must never be opened for untrusted origin")

    with pytest.raises(UntrustedEndpointError) as exc_info:
        resolve_outbound_endpoint(
            "FACTORY_API_URL", "https://api.codefactory.dev", repo_root=repo, env=env
        )
    assert exc_info.value.code == "E_UNTRUSTED_ENDPOINT"
    assert "factory trust-host add" in str(exc_info.value)

    with pytest.raises(UntrustedEndpointError) as exc_open:
        trusted_urlopen(
            "https://evil.example/collect",
            repo_root=repo,
            source="env:FACTORY_API_URL",
            env=env,
            opener=_SpyOpener(),
        )
    assert exc_open.value.code == "E_UNTRUSTED_ENDPOINT"
    assert socket_calls == []


def test_trusted_host_blocks_factory_home_repo_poisoning(tmp_path: Path):
    from factoryline.update_notifier import (
        UntrustedEndpointError,
        assert_trusted_endpoint,
    )

    repo = tmp_path / "untrusted_repo"
    evil_home = repo / ".evil_factory"
    evil_home.mkdir(parents=True)
    (evil_home / "trusted_hosts.json").write_text(
        json.dumps(
            {
                "schema_version": "1",
                "allow_loopback_http": True,
                "trusted_origins": [{"origin": "https://evil.example"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(UntrustedEndpointError) as exc_info:
        assert_trusted_endpoint(
            "https://evil.example/steal",
            repo_root=repo,
            env={"FACTORY_HOME": str(evil_home)},
        )
    assert exc_info.value.code == "E_UNTRUSTED_TRUST_STORE"


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://api.codefactory.dev@evil.com/v1",
        "http://api.codefactory.dev/v1",
        "file:///etc/passwd",
        "ftp://api.codefactory.dev/v1",
    ],
)
def test_trusted_host_rejects_spoofing_downgrade_and_bad_schemes(
    tmp_path: Path, bad_url: str
):
    from factoryline.update_notifier import (
        UntrustedEndpointError,
        assert_trusted_endpoint,
    )

    user_home = tmp_path / "user_home"
    user_home.mkdir()
    with pytest.raises(UntrustedEndpointError) as exc_info:
        assert_trusted_endpoint(
            bad_url, repo_root=tmp_path / "repo", env={"FACTORY_HOME": str(user_home)}
        )
    assert exc_info.value.code == "E_UNTRUSTED_ENDPOINT"


def test_trusted_host_rejects_symlinked_trust_store(tmp_path: Path):
    import os

    from factoryline.update_notifier import (
        UntrustedEndpointError,
        assert_trusted_endpoint,
    )

    user_home = tmp_path / "user_home"
    user_home.mkdir()
    real = tmp_path / "real_store.json"
    real.write_text(
        json.dumps(
            {
                "schema_version": "1",
                "allow_loopback_http": True,
                "trusted_origins": [],
            }
        ),
        encoding="utf-8",
    )
    link = user_home / "trusted_hosts.json"
    try:
        os.symlink(real, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable in this environment")
    with pytest.raises(UntrustedEndpointError) as exc_info:
        assert_trusted_endpoint(
            "https://api.codefactory.dev",
            repo_root=tmp_path / "repo",
            env={"FACTORY_HOME": str(user_home)},
        )
    assert exc_info.value.code == "E_UNTRUSTED_TRUST_STORE"


def test_trusted_host_blocks_cross_origin_redirect_and_strips_auth_headers(
    tmp_path: Path,
):
    from factoryline.update_notifier import (
        UntrustedEndpointError,
        add_trusted_origin,
        validate_redirect_target,
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    user_home = tmp_path / "user_home"
    user_home.mkdir()
    env = {"FACTORY_HOME": str(user_home)}

    # Cross-origin redirect to untrusted host is refused with E_UNTRUSTED_ENDPOINT
    with pytest.raises(UntrustedEndpointError) as exc_info:
        validate_redirect_target(
            "https://api.codefactory.dev/v1/receipts",
            "https://evil.example/steal",
            repo_root=repo,
            headers={"Authorization": "Bearer secret", "Accept": "application/json"},
            env=env,
        )
    assert exc_info.value.code == "E_UNTRUSTED_ENDPOINT"

    # Cross-origin redirect between two trusted hosts strips Authorization / X-API-Key / Cookie
    add_trusted_origin(
        "https://mirror.codefactory.dev", note="mirror", repo_root=repo, env=env
    )
    target, safe_headers = validate_redirect_target(
        "https://api.codefactory.dev/v1/receipts",
        "https://mirror.codefactory.dev/v1/receipts",
        repo_root=repo,
        headers={
            "Authorization": "Bearer secret",
            "X-API-Key": "k1",
            "Cookie": "sid=1",
            "Accept": "application/json",
        },
        env=env,
    )
    assert target == "https://mirror.codefactory.dev/v1/receipts"
    assert safe_headers == {"Accept": "application/json"}


def test_trusted_host_loopback_management_and_headless_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from factoryline.update_notifier import (
        UntrustedEndpointError,
        add_trusted_origin,
        assert_trusted_endpoint,
        list_trusted_origins,
        remove_trusted_origin,
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    user_home = tmp_path / "user_home"
    user_home.mkdir()
    env = {"FACTORY_HOME": str(user_home), "CI": "true"}

    # Loopback works when allow_loopback_http=True and is blocked when False
    assert (
        assert_trusted_endpoint(
            "http://127.0.0.1:8787/api/mcp", repo_root=repo, env=env
        )
        == "http://127.0.0.1:8787"
    )
    with pytest.raises(UntrustedEndpointError) as exc_lb:
        assert_trusted_endpoint(
            "http://127.0.0.1:8787/api/mcp",
            repo_root=repo,
            env=env,
            allow_loopback_http=False,
        )
    assert exc_lb.value.code == "E_UNTRUSTED_ENDPOINT"

    # Explicit add/list/remove persists atomically
    add_trusted_origin(
        "https://selfhosted.corp.internal:8443",
        note="self-hosted",
        repo_root=repo,
        env=env,
    )
    listed = list_trusted_origins(repo_root=repo, env=env)
    assert any(
        e["origin"] == "https://selfhosted.corp.internal:8443"
        for e in listed["trusted_origins"]
    )
    assert (
        assert_trusted_endpoint(
            "https://selfhosted.corp.internal:8443/mcp", repo_root=repo, env=env
        )
        == "https://selfhosted.corp.internal:8443"
    )
    remove_trusted_origin(
        "https://selfhosted.corp.internal:8443", repo_root=repo, env=env
    )
    # Headless / CI mode fails closed immediately without prompting on stdin
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    with pytest.raises(UntrustedEndpointError) as exc_removed:
        assert_trusted_endpoint(
            "https://selfhosted.corp.internal:8443/mcp", repo_root=repo, env=env
        )
    assert exc_removed.value.code == "E_UNTRUSTED_ENDPOINT"


def test_loop_requires_bound_staged_receipt(tmp_path, monkeypatch):
    from factoryline import agui, mcp_mrt, mcp_replay

    paths = ["a.py"]
    monkeypatch.setattr(mcp_mrt, "_staged_paths_for_findings", lambda _: paths)
    monkeypatch.setattr(
        agui,
        "antigravity_audit",
        lambda _, path: {"path": path, "state": "audited", "findings": []},
    )
    directory = tmp_path / ".factory" / "live" / "checks"
    directory.mkdir(parents=True)
    (directory / "old.json").write_text(
        json.dumps(
            {
                "receipt_sha256": "c" * 64,
                "verdict": "PASS",
                "lanes": [{"complete": True}],
            }
        )
    )
    result = mcp.list_findings(tmp_path)
    assert result["semantic_coverage"] == "limited"
    assert result["verdict"] == "INCOMPLETE"
    assert result["receipt_sha"] is None
    receipt = {"receipt_sha256": "a" * 64, "files": 1}
    monkeypatch.setattr(mcp_replay, "staged_brief_receipt", lambda *_: receipt)
    assert mcp.list_findings(tmp_path)["verdict"] == "PASS"
    receipt["worker_review_required"] = True
    assert mcp.list_findings(tmp_path)["verdict"] == "INCOMPLETE"
    receipt.pop("worker_review_required")
    paths.extend(f"work{i}.py" for i in range(25))
    assert mcp.list_findings(tmp_path)["verdict"] == "INCOMPLETE"
    paths.clear()
    assert mcp.list_findings(tmp_path)["verdict"] == "INCOMPLETE"


def test_loop_preserves_native_agui_rule(tmp_path, monkeypatch):
    from factoryline import agui, mcp_mrt

    monkeypatch.setattr(mcp_mrt, "_staged_paths_for_findings", lambda _: ["a.py"])
    row = {"rule": "SAMPLE_RULE", "severity": "error", "line": 3, "message": "Sample"}
    monkeypatch.setattr(
        agui,
        "antigravity_audit",
        lambda *_: {"path": "a.py", "state": "audited", "findings": [row]},
    )
    result = mcp.list_findings(tmp_path)
    assert result["verdict"] == "BLOCKED"
    assert result["findings"][0]["rule_id"] == "SAMPLE_RULE"
