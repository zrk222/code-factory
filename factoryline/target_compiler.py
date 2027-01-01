"""Compile one intent into a governed, reviewable software starter target."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from typing import Any, cast
import json
import os
import re
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns

from .app_builder import (
    _app_input,
    ScaffoldOutputExists,
    _extract_name,
    _write_app_files,
    _staged_scaffold,
    _purpose_from_text,
)
from .capability_packs import target_inventory
from .app_builder import NO_EVAL, NO_NETWORK, ssat_module, ssat_yaml, write_output_map
from . import (
    ascii_compat_sha as _verification_digest,
    compat_sha,
    file_sha256 as _file_sha,
)
from .failure_guidance import explain_failure
from .security_sensors import (
    scan_enterprise_tree,
    _enterprise_inventory,
    _read_enterprise_file,
    _MAX_ENTERPRISE_FILE_BYTES,
    _ENTERPRISE_RULESET_SHA256,
    scan_python_ast_ffi,
    scan_polyglot_ffi,
    scan_prompt_injection_and_bidi,
    verify_abi_compatibility,
    verify_ci_evidence_json,
)
from .security_sensors.library_breaches import (
    discover_manifests,
    evaluate_license_compliance,
    generate_cyclonedx_sbom,
    generate_spdx_sbom,
    _parse_text,
    _complete_manifest,
)


TARGET_SCHEMA = "factory.target.v1"
COMPILE_RECEIPT_SCHEMA = "factory.target_compile_receipt.v1"
SUPPORTED_TRIGGERS = ("manual", "cron", "hook", "goal", "heartbeat")
TARGETS: dict[str, dict[str, Any]] = target_inventory()


class TargetCompileError(ValueError):
    """A fail-closed target compilation error with a stable public code."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message

        self.guidance = explain_failure(code, message)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content.rstrip() + "\n", encoding="utf-8")


def _write_json(path: Path, value: dict[str, Any]) -> None:
    _write(path, json.dumps(value, indent=2, sort_keys=True))


def _deployment_profile(target: str, selected: str | None) -> dict[str, Any]:
    profiles = TARGETS[target]["deployment_profiles"]
    profile_id = selected or profiles[0]["id"]
    for profile in profiles:
        if profile["id"] == profile_id:
            return dict(profile)
    choices = ", ".join(profile["id"] for profile in profiles)
    raise TargetCompileError(
        "DEPLOYMENT_PROFILE_UNSUPPORTED",
        f"deployment profile for {target} must be one of {choices}",
    )


def _validate_request(
    text: str, target: str, trigger: str, deployment_profile: str | None
) -> None:
    if not text.strip():
        raise TargetCompileError(
            "SOURCE_REQUIRED", "prompt or PRD content must be non-empty"
        )
    if target not in TARGETS:
        raise TargetCompileError(
            "TARGET_UNSUPPORTED", f"target must be one of {', '.join(TARGETS)}"
        )
    if trigger not in SUPPORTED_TRIGGERS:
        raise TargetCompileError(
            "TRIGGER_UNSUPPORTED",
            f"trigger must be one of {', '.join(SUPPORTED_TRIGGERS)}",
        )

    if hits := scan_prompt_injection_and_bidi(text, "intent"):
        first = hits[0]
        raise TargetCompileError(
            "PROMPT_INJECTION_BLOCKED",
            f"[{first['rule_id']}] {first['message']} (line {first['line']})",
        )
    _deployment_profile(target, deployment_profile)


def _manifest(
    name: str,
    target: str,
    purpose: str,
    trigger: str,
    source_kind: str,
    source_sha256: str,
    deployment_profile: str | None,
) -> dict[str, Any]:
    runtime = TARGETS[target]["runtime_mode"]
    profile = _deployment_profile(target, deployment_profile)
    return {
        "schema": TARGET_SCHEMA,
        "name": name,
        "target_kind": target,
        "capability_pack": {
            "id": TARGETS[target]["pack_id"],
            "version": TARGETS[target]["pack_version"],
        },
        "runtime": {
            "mode": runtime,
            "model_calls": "disabled_by_default",
            "entrypoint": TARGETS[target]["entrypoint"],
        },
        "intent": {
            "source_kind": source_kind,
            "source_sha256": source_sha256,
            "purpose": purpose,
        },
        "trigger": {
            "kind": trigger,
            "configuration": "review_required" if trigger != "manual" else "local",
        },
        "deployment": {
            "selected_profile_id": profile["id"],
            "profile": profile,
            "state": "guidance_only",
            "external_effects_authorized": False,
        },
        "connectors": [],
        "allowed_actions": ["read_project", "write_target_output", "run_local_checks"],
        "budgets": {
            "max_iterations": 5,
            "max_wall_seconds": 900,
            "max_build_tokens": 0,
            "max_runtime_cost_usd": 0,
        },
        "approvals": {
            "required_for": [
                "deploy",
                "publish",
                "sign",
                "destructive_action",
                "external_message",
                "connector_grant",
            ],
        },
        "privacy": {
            "source_boundary": "local_workspace",
            "network_egress": "not_granted",
            "credential_injection": "not_granted",
        },
        "promotion": {
            "state": "blocked",
            "reason": "product-specific proof gates have not run",
        },
    }


def _architecture_mermaid(target: str) -> str:
    runtime = (
        "Deterministic runtime"
        if target == "worker"
        else "Governed application runtime"
    )
    return f'''flowchart LR
    I["Intent"] --> T["{TARGETS[target]["label"]}"]
    T --> R["{runtime}"]
    T --> G["Spec, architecture, smoke, design gates"]
    G --> C["Hash-bound compile receipt"]
    C --> H["Human release approval"]
    R --> M["Measured local runtime"]
    classDef intent fill:#dbeafe,stroke:#2563eb,color:#10233f
    classDef target fill:#fef3c7,stroke:#d97706,color:#10233f
    classDef proof fill:#dcfce7,stroke:#16a34a,color:#10233f
    classDef human fill:#fee2e2,stroke:#dc2626,color:#10233f
    class I intent
    class T,R,M target
    class G,C proof
    class H human
'''


MOBILE_VERSION = "0.1.0"
MOBILE_BUILD = "1"


def _display_name(name: str) -> str:
    return name.replace("-", " ").title()


def _bundle_identifier(name: str) -> str:
    """A placeholder reverse-DNS id derived from the target name; replace com.example before release."""
    return "com.example." + (
        "".join(ch for ch in name.lower() if ch.isalnum()) or "app"
    )


def _store_delivery_section(name: str, manifest: dict[str, Any]) -> str:
    """A-CON-1: the AppForge start for a mobile target, pre-filled from mobile/app.json and the manifest."""
    purpose = str(manifest["intent"].get("purpose") or "the intended users").replace(
        '"', "'"
    )
    return f"""
## Store delivery (AppForge)

Commit the target to git first (AppForge records the exact build commit), then start the iOS evidence chain.
Add `.factory/ops/` to `.gitignore` so Code Factory's own records keep the checkout clean for `init`.
Values come from `mobile/app.json`; replace `com.example`, the audience (who the app serves; the PRD's
purpose is "{purpose}") and the mission wording with the real ones:

```bash
factory appforge init --root . --out-dir .factory/appforge/init-{MOBILE_BUILD} --app-name "{_display_name(name)}" --bundle-identifier {_bundle_identifier(name)} --version {MOBILE_VERSION} --build-number {MOBILE_BUILD} --audience "REPLACE_WITH_WHO_IT_SERVES" --primary-job "Use {_display_name(name)}" --desired-emotion "confident" --json
factory appforge next --root .
```
"""


def _common_docs(name: str, target: str, manifest: dict[str, Any]) -> str:
    profile = manifest["deployment"]["profile"]
    prerequisites = "\n".join(f"- {item}" for item in profile["prerequisites"])
    return f"""# Target workflow

```mermaid
{_architecture_mermaid(target).rstrip()}
```

## Promotion boundary

This `{target}` target is a starter. Deployment, publication, signing,
destructive actions, connector grants, and external messages require explicit
human approval. Run the generated smoke and coverage checks before adding
product-specific proof.

```bash
factory coverage --root .
factory optimize-pr --changed target_manifest.json --feature {name}
```

## Bring the starter under ForgeLine

The target starts with no Forge run. From this directory, review the SSAT, approve it, and adopt the generated
files (nothing is regenerated):

```bash
forge expand {name} --root .
forge gate architected {name} {name}.ssat.yaml --root .
forge architect {name} {name}.ssat.yaml --adopt-existing --root .
forge status {name} --root .
```

## Self-healing harness (HSF)

Optional. A harness checks the gates on every assembly run (`hsf:harness-check`) and lets a bounded repair
loop fix failures without touching protected tests:

```bash
hsf harness init {name} --target {target}
hsf harness seed --from all --feature {name}
hsf harness check
```

## Selected deployment route

**{profile["label"]}** (`{profile["id"]}`)

Prerequisites:

{prerequisites}

| Phase | Command or action |
| --- | --- |
| Build | `{profile["build"]}` |
| Verify | `{profile["verify"]}` |
| Release | `{profile["release"]}` |

Approval boundary: **{profile["approval"]}**. This route is guidance only;
`external_effects_authorized` remains `false` until a separate human approval
grants the exact credentials, spend, and external actions required by the route.
""" + (_store_delivery_section(name, manifest) if target == "mobile" else "")


def _coverage(name: str, requirements: list[tuple[str, str]]) -> dict[str, Any]:
    return {
        "schema": "factory.requirement_coverage.v1",
        "app": name,
        "requirements": [
            {"id": requirement_id, "summary": summary, "source": "target_compiler"}
            for requirement_id, summary in requirements
        ],
    }


def _backend(name: str, purpose: str, *, agent_ui: bool = False) -> str:
    if not agent_ui:
        return f'''"""FastAPI boundary generated by Code Factory."""
from fastapi import FastAPI

app = FastAPI(title="{name}")


@app.get("/healthz")
def healthz():
    return {{"ok": True, "app": "{name}", "purpose": "{purpose}"}}
'''
    return f'''"""Supervised task preview boundary generated by Code Factory."""
from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title="{name}")


class TaskPreview(BaseModel):
    instruction: str = Field(min_length=1, max_length=4000)


@app.get("/healthz")
def healthz():
    return {{"ok": True, "app": "{name}", "purpose": "{purpose}"}}


@app.post("/tasks/preview")
def preview_task(request: TaskPreview):
    return {{
        "status": "previewed",
        "instruction": request.instruction,
        "approval_required": True,
        "executed": False,
        "receipt_status": "unassessed",
    }}


@app.get("/receipts/latest")
def latest_receipt():
    return {{"status": "unassessed", "verified": False, "source": "local"}}
'''


def _backend_test(agent_ui: bool = False) -> str:
    extra = (
        """

def test_task_preview_never_executes_without_approval():
    response = TestClient(app).post("/tasks/preview", json={"instruction": "prepare a release"})
    assert response.status_code == 200
    assert response.json()["approval_required"] is True
    assert response.json()["executed"] is False
"""
        if agent_ui
        else ""
    )
    return (
        """from fastapi.testclient import TestClient
from backend.main import app


def test_healthz():
    response = TestClient(app).get("/healthz")
    assert response.status_code == 200
    assert response.json()["ok"] is True
"""
        + extra
    )


def _write_backend(
    root: Path, name: str, purpose: str, *, agent_ui: bool = False
) -> None:
    _write(root / "backend" / "__init__.py", "")
    _write(root / "backend" / "main.py", _backend(name, purpose, agent_ui=agent_ui))
    _write(root / "backend" / "requirements.txt", "fastapi\nuvicorn\npytest\nhttpx\n")
    _write(root / "tests" / "test_health.py", _backend_test(agent_ui=agent_ui))


def _scaffold_worker(root: Path, name: str, purpose: str, text: str) -> list[str]:
    _write(root / "PRD.md", text)
    _write(root / "worker" / "__init__.py", "")
    _write(
        root / "worker" / "main.py",
        '''"""Deterministic headless worker starter."""
from __future__ import annotations
import json
import sys


def run_task(payload: dict) -> dict:
    message = str(payload.get("message", "")).strip()
    if not message:
        raise ValueError("message is required")
    return {"status": "completed", "message": message, "characters": len(message)}


def main() -> int:
    payload = json.loads(sys.stdin.read() or "{}")
    print(json.dumps(run_task(payload), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
''',
    )
    _write(
        root / "tests" / "test_worker.py",
        """import pytest
from worker.main import run_task


def test_worker_is_deterministic():
    payload = {"message": "review receipt"}
    assert run_task(payload) == run_task(payload)
    assert run_task(payload)["characters"] == 14


def test_worker_rejects_empty_input():
    with pytest.raises(ValueError, match="message is required"):
        run_task({})
""",
    )
    _write(
        root / f"{name}.ssat.yaml",
        ssat_yaml(
            name,
            [
                ssat_module(
                    "worker",
                    "worker/main.py",
                    ["json", "sys"],
                    [
                        (
                            "run_task",
                            ["payload: dict"],
                            "dict",
                            "Return the same normalized result for the same payload.",
                        )
                    ],
                )
            ],
            [NO_EVAL, NO_NETWORK],
        ),
    )
    _write_json(
        root / "smoke" / f"{name}.json",
        {
            "checks": [
                {
                    "name": "worker_determinism",
                    "kind": "python",
                    "run": "from worker.main import run_task\np={'message':'review receipt'}\nassert run_task(p) == run_task(p)\n",
                    "covers": ["WORKER_DETERMINISM"],
                    "must_fail_on_stub": True,
                }
            ]
        },
    )
    _write_json(
        root / "coverage" / "requirements.json",
        _coverage(
            name,
            [
                (
                    "WORKER_DETERMINISM",
                    "Identical payloads return identical worker results.",
                ),
                (
                    "PRODUCT_WORKFLOW",
                    "The product-specific worker workflow is implemented.",
                ),
            ],
        ),
    )
    _write(
        root / "README.md",
        f"""# {name.replace("-", " ").title()}

Generated as a deterministic worker target for `{purpose}`.

```bash
echo '{{"message":"review receipt"}}' | python -m worker.main
python -m pytest -q
factory coverage --root .
```

The worker has no network, credential, or external-message grant. Add those
only through a reviewed Loop Passport and connector adapter.
""",
    )
    return ["WORKER_EMITTED"]


def _scaffold_cli(root: Path, name: str, purpose: str, text: str) -> list[str]:
    _write(root / "PRD.md", text)
    _write(root / "cli_app" / "__init__.py", "")
    _write(
        root / "cli_app" / "main.py",
        '''"""Deterministic command-line application starter."""
from __future__ import annotations
import argparse
import json


def render(message: str, uppercase: bool = False) -> dict:
    normalized = message.strip()
    if not normalized:
        raise ValueError("message is required")
    return {"message": normalized.upper() if uppercase else normalized, "characters": len(normalized)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("message")
    parser.add_argument("--uppercase", action="store_true")
    args = parser.parse_args(argv)
    print(json.dumps(render(args.message, uppercase=args.uppercase), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
''',
    )
    _write(
        root / "tests" / "test_cli.py",
        """import pytest
from cli_app.main import render


def test_cli_result_is_deterministic():
    assert render(" hello ") == {"message": "hello", "characters": 5}
    assert render("hello", uppercase=True)["message"] == "HELLO"


def test_cli_rejects_empty_input():
    with pytest.raises(ValueError, match="message is required"):
        render("  ")
""",
    )
    _write(
        root / f"{name}.ssat.yaml",
        ssat_yaml(
            name,
            [
                ssat_module(
                    "cli_app",
                    "cli_app/main.py",
                    ["argparse", "json"],
                    [
                        (
                            "render",
                            ["message: str", "uppercase: bool"],
                            "dict",
                            "Normalize one command input deterministically.",
                        )
                    ],
                )
            ],
            [NO_EVAL, NO_NETWORK],
        ),
    )
    _write_json(
        root / "smoke" / f"{name}.json",
        {
            "checks": [
                {
                    "name": "cli_determinism",
                    "kind": "python",
                    "run": "from cli_app.main import render\nassert render('hello') == render('hello')\n",
                    "covers": ["CLI_DETERMINISM"],
                    "must_fail_on_stub": True,
                }
            ]
        },
    )
    _write_json(
        root / "coverage" / "requirements.json",
        _coverage(
            name,
            [
                (
                    "CLI_DETERMINISM",
                    "Identical arguments return identical structured output.",
                ),
                (
                    "PRODUCT_WORKFLOW",
                    "The product-specific CLI workflow is implemented.",
                ),
            ],
        ),
    )
    _write(
        root / "README.md",
        f"""# {name.replace("-", " ").title()}

Generated as a deterministic CLI target for `{purpose}`.

```bash
python -m cli_app.main "hello"
python -m pytest -q
factory coverage --root .
```

The command has no network, credential, deployment, or external-message grant.
""",
    )
    return ["CLI_EMITTED"]


def _scaffold_api(root: Path, name: str, purpose: str, text: str) -> list[str]:
    _write(root / "PRD.md", text)
    _write(root / "backend" / "__init__.py", "")
    _write(
        root / "backend" / "main.py",
        f'''"""FastAPI boundary generated by Code Factory."""
from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title="{name}")


class EchoRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)


@app.get("/healthz")
def healthz():
    return {{"ok": True, "app": "{name}", "purpose": "{purpose}"}}


@app.post("/v1/echo")
def echo(request: EchoRequest):
    return {{"message": request.message, "characters": len(request.message)}}
''',
    )
    _write(root / "backend" / "requirements.txt", "fastapi\nuvicorn\npytest\nhttpx\n")
    _write(
        root / "tests" / "test_api.py",
        """from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)


def test_health_and_echo_contracts():
    assert client.get("/healthz").json()["ok"] is True
    first = client.post("/v1/echo", json={"message": "hello"})
    second = client.post("/v1/echo", json={"message": "hello"})
    assert first.status_code == 200
    assert first.json() == second.json() == {"message": "hello", "characters": 5}


def test_api_rejects_empty_message():
    assert client.post("/v1/echo", json={"message": ""}).status_code == 422
""",
    )
    _write(
        root / f"{name}.ssat.yaml",
        ssat_yaml(
            name,
            [
                ssat_module(
                    "api",
                    "backend/main.py",
                    ["fastapi", "pydantic"],
                    [
                        (
                            "healthz",
                            [],
                            "dict",
                            "Return stable API health and identity.",
                        ),
                        (
                            "echo",
                            ["request: EchoRequest"],
                            "dict",
                            "Return a validated deterministic response.",
                        ),
                    ],
                )
            ],
            [NO_EVAL],
        ),
    )
    _write_json(
        root / "smoke" / f"{name}.json",
        {
            "checks": [
                {
                    "name": "api_contract",
                    "kind": "python",
                    "run": "from fastapi.testclient import TestClient\nfrom backend.main import app\nc=TestClient(app)\nassert c.get('/healthz').json()['ok'] is True\nassert c.post('/v1/echo',json={'message':'hello'}).json()['characters'] == 5\n",
                    "covers": ["API_CONTRACT"],
                    "must_fail_on_stub": True,
                }
            ]
        },
    )
    _write_json(
        root / "coverage" / "requirements.json",
        _coverage(
            name,
            [
                (
                    "API_CONTRACT",
                    "The validated API health and echo contracts execute.",
                ),
                (
                    "PRODUCT_WORKFLOW",
                    "The product-specific API workflow is implemented.",
                ),
            ],
        ),
    )
    _write(
        root / "README.md",
        f"""# {name.replace("-", " ").title()}

Generated as a local-first FastAPI target for `{purpose}`.

```bash
python -m pip install -r backend/requirements.txt
uvicorn backend.main:app --reload
python -m pytest -q
```

Network egress, credentials, deployment, and publication remain ungranted.
""",
    )
    return ["API_EMITTED"]


def _scaffold_mcp(root: Path, name: str, purpose: str, text: str) -> list[str]:
    _write(root / "PRD.md", text)
    _write(root / "mcp_server" / "__init__.py", "")
    _write(
        root / "mcp_server" / "main.py",
        '''"""Minimal local JSON-RPC MCP server with one deterministic tool."""
from __future__ import annotations
import json
import sys


def dispatch(request: dict) -> dict:
    request_id = request.get("id")
    method = request.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "factory-mcp", "version": "0.1.0"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "echo", "description": "Return local text unchanged.", "inputSchema": {"type": "object", "required": ["message"], "properties": {"message": {"type": "string", "minLength": 1}}}}]}
    elif method == "tools/call" and request.get("params", {}).get("name") == "echo":
        message = str(request.get("params", {}).get("arguments", {}).get("message", "")).strip()
        if not message:
            return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "message is required"}}
        result = {"content": [{"type": "text", "text": message}], "isError": False}
    else:
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def main() -> int:
    for line in sys.stdin:
        if line.strip():
            print(json.dumps(dispatch(json.loads(line)), sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
''',
    )
    _write(
        root / "tests" / "test_mcp.py",
        """from mcp_server.main import dispatch


def test_mcp_tool_discovery_and_call_are_deterministic():
    listing = dispatch({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert listing["result"]["tools"][0]["name"] == "echo"
    request = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "echo", "arguments": {"message": "hello"}}}
    assert dispatch(request) == dispatch(request)
    assert dispatch(request)["result"]["content"][0]["text"] == "hello"


def test_mcp_rejects_unknown_method():
    response = dispatch({"jsonrpc": "2.0", "id": 3, "method": "missing"})
    assert response["error"]["code"] == -32601
""",
    )
    _write(
        root / f"{name}.ssat.yaml",
        ssat_yaml(
            name,
            [
                ssat_module(
                    "mcp_server",
                    "mcp_server/main.py",
                    ["json", "sys"],
                    [
                        (
                            "dispatch",
                            ["request: dict"],
                            "dict",
                            "Dispatch one local JSON-RPC request deterministically.",
                        )
                    ],
                )
            ],
            [("stdio_only", r"\b(socket|requests|urllib3|httpx)\b"), NO_EVAL],
        ),
    )
    _write_json(
        root / "smoke" / f"{name}.json",
        {
            "checks": [
                {
                    "name": "mcp_dispatch",
                    "kind": "python",
                    "run": "from mcp_server.main import dispatch\nr={'jsonrpc':'2.0','id':1,'method':'tools/list'}\nassert dispatch(r)['result']['tools'][0]['name'] == 'echo'\n",
                    "covers": ["MCP_PROTOCOL"],
                    "must_fail_on_stub": True,
                }
            ]
        },
    )
    _write_json(
        root / "coverage" / "requirements.json",
        _coverage(
            name,
            [
                (
                    "MCP_PROTOCOL",
                    "The local MCP server discovers and dispatches a deterministic tool.",
                ),
                (
                    "PRODUCT_WORKFLOW",
                    "The product-specific MCP workflow is implemented.",
                ),
            ],
        ),
    )
    _write(
        root / "README.md",
        f"""# {name.replace("-", " ").title()}

Generated as a local stdio MCP target for `{purpose}`.

```bash
python -m mcp_server.main
python -m pytest -q
factory coverage --root .
```

The starter exposes no network, credentials, external messages, or promotion authority.
""",
    )
    return ["MCP_EMITTED"]


def _mobile_app(name: str, purpose: str) -> str:
    title = name.replace("-", " ").title()
    return f"""import {{ StatusBar }} from "expo-status-bar";
import {{ SafeAreaView, StyleSheet, Text, View }} from "react-native";

export default function App() {{
  return (
    <SafeAreaView style={{styles.screen}}>
      <StatusBar style="dark" />
      <View style={{styles.header}}>
        <Text style={{styles.eyebrow}}>CODE FACTORY / {purpose.upper()}</Text>
        <Text style={{styles.title}}>{title}</Text>
        <Text style={{styles.body}}>A governed Expo starter with local proof hooks and human-owned release approval.</Text>
      </View>
      <View style={{styles.status}}>
        <Text style={{styles.statusLabel}}>PROMOTION STATE</Text>
        <Text style={{styles.statusValue}}>Blocked pending product proof</Text>
      </View>
    </SafeAreaView>
  );
}}

const styles = StyleSheet.create({{
  screen: {{ flex: 1, backgroundColor: "#f7f9fc", padding: 24 }},
  header: {{ flex: 1, justifyContent: "center", maxWidth: 520 }},
  eyebrow: {{ color: "#1d4ed8", fontSize: 12, fontWeight: "700" }},
  title: {{ color: "#111827", fontSize: 40, fontWeight: "700", marginTop: 12 }},
  body: {{ color: "#475569", fontSize: 18, lineHeight: 28, marginTop: 16 }},
  status: {{ borderTopWidth: 1, borderTopColor: "#cbd5e1", paddingVertical: 20 }},
  statusLabel: {{ color: "#64748b", fontSize: 11, fontWeight: "700" }},
  statusValue: {{ color: "#9a3412", fontSize: 16, fontWeight: "600", marginTop: 6 }},
}});
"""


def _scaffold_mobile(root: Path, name: str, purpose: str, text: str) -> list[str]:
    _write(root / "PRD.md", text)
    _write(root / "mobile" / "App.tsx", _mobile_app(name, purpose))
    _write_json(
        root / "mobile" / "package.json",
        {
            "name": name,
            "version": "0.1.0",
            "private": True,
            "main": "node_modules/expo/AppEntry.js",
            "scripts": {
                "start": "expo start",
                "android": "expo start --android",
                "ios": "expo start --ios",
                "web": "expo start --web",
                "typecheck": "tsc --noEmit",
                "doctor": "expo-doctor",
            },
            "dependencies": {
                "expo": "~57.0.0",
                "expo-status-bar": "~57.0.1",
                "react": "19.2.3",
                "react-native": "0.86.0",
            },
            "devDependencies": {
                "@types/react": "~19.2.2",
                "expo-doctor": "1.20.1",
                "typescript": "~6.0.3",
            },
            "overrides": {"uuid": "11.1.1"},
        },
    )
    _write_json(
        root / "mobile" / "app.json",
        {
            "expo": {
                "name": _display_name(name),
                "slug": name,
                "version": MOBILE_VERSION,
                "orientation": "portrait",
                "userInterfaceStyle": "automatic",
                "ios": {
                    "bundleIdentifier": _bundle_identifier(name),
                    "buildNumber": MOBILE_BUILD,
                },
            }
        },
    )
    _write(
        root / "mobile" / "tsconfig.json",
        '{"extends":"expo/tsconfig.base","compilerOptions":{"strict":true}}',
    )
    _write(root / "mobile" / ".gitignore", "node_modules\n.expo\ndist\nandroid\nios\n")
    _write_backend(root, name, purpose)
    _write(
        root / f"{name}.ssat.yaml",
        ssat_yaml(
            name,
            [
                ssat_module(
                    "backend",
                    "backend/main.py",
                    ["fastapi"],
                    [("healthz", [], "dict", "Return API health and app identity.")],
                ),
                ssat_module(
                    "mobile",
                    "mobile/App.tsx",
                    ["expo-status-bar", "react-native"],
                    [
                        (
                            "App",
                            [],
                            "JSX.Element",
                            "Render the governed mobile starter state.",
                        )
                    ],
                ),
            ],
            [NO_EVAL],
        ),
    )
    _write_json(
        root / "smoke" / f"{name}.json",
        {
            "checks": [
                {
                    "name": "backend_health",
                    "kind": "python",
                    "run": "from fastapi.testclient import TestClient\nfrom backend.main import app\nassert TestClient(app).get('/healthz').json()['ok'] is True\n",
                    "covers": ["RUNTIME_HEALTH"],
                    "must_fail_on_stub": True,
                },
                {
                    "name": "mobile_entry",
                    "kind": "python",
                    "run": "from pathlib import Path\nt=Path('mobile/App.tsx').read_text()\nassert 'export default function App' in t and 'Blocked pending product proof' in t\n",
                    "covers": ["MOBILE_ENTRY"],
                    "must_fail_on_stub": True,
                },
            ]
        },
    )
    _write_json(
        root / "coverage" / "requirements.json",
        _coverage(
            name,
            [
                ("RUNTIME_HEALTH", "The local API exposes a passing health endpoint."),
                ("MOBILE_ENTRY", "The Expo entry renders the blocked proof state."),
                (
                    "PRODUCT_WORKFLOW",
                    "The product-specific mobile workflow is implemented.",
                ),
            ],
        ),
    )
    _write(
        root / "README.md",
        f"""# {name.replace("-", " ").title()}

Generated as an Expo SDK 57 CNG target for `{purpose}`. The New Architecture
is the SDK default and is not redundantly declared in app config.

```bash
npm --prefix mobile install
npm --prefix mobile run doctor
npm --prefix mobile run typecheck
npm --prefix mobile start
```

Native Android and iOS directories are intentionally not generated. Expo CNG
creates them on demand. Store submission and release approval remain external
to this starter.
""",
    )
    return ["MOBILE_EMITTED"]


def _agent_page(name: str) -> str:
    title = name.replace("-", " ").title()
    return f""""use client";

import {{ FormEvent, useState }} from "react";

export default function Home() {{
  const [instruction, setInstruction] = useState("");
  const [preview, setPreview] = useState("No task previewed");

  function previewTask(event: FormEvent) {{
    event.preventDefault();
    const normalized = instruction.trim();
    setPreview(normalized ? `Approval required: ${{normalized}}` : "Enter an instruction first");
  }}

  return (
    <main className="workspace">
      <header className="topbar"><strong>{title}</strong><span>Local / supervised</span></header>
      <section className="commandBand">
        <div><p className="eyebrow">OPERATOR CONTROL</p><h1>Preview work before anything runs.</h1></div>
        <div className="state"><span>Promotion</span><strong>Blocked</strong></div>
      </section>
      <section className="grid">
        <form className="task" onSubmit={{previewTask}}>
          <label htmlFor="instruction">Task instruction</label>
          <textarea id="instruction" value={{instruction}} onChange={{(event) => setInstruction(event.target.value)}} maxLength={{4000}} />
          <button type="submit">Preview task</button>
        </form>
        <aside className="receipt"><p className="eyebrow">LATEST RECEIPT</p><h2>Unassessed</h2><p>{{preview}}</p><dl><dt>Execution</dt><dd>Not started</dd><dt>Approval</dt><dd>Required</dd></dl></aside>
      </section>
    </main>
  );
}}
"""


def _agent_css() -> str:
    return """:root { color-scheme: light; color: #15202b; background: #f5f7fa; }
* { box-sizing: border-box; }
body { margin: 0; font-family: Inter, ui-sans-serif, system-ui, sans-serif; }
.workspace { min-height: 100vh; }
.topbar { height: 64px; padding: 0 5vw; display: flex; align-items: center; justify-content: space-between; background: #111827; color: white; }
.topbar span { color: #93c5fd; font-size: 13px; }
.commandBand { padding: 52px 5vw 40px; display: grid; grid-template-columns: 1fr auto; gap: 32px; background: white; border-bottom: 1px solid #dbe2ea; }
.eyebrow { color: #1d4ed8; font-size: 12px; font-weight: 800; }
h1 { margin: 8px 0 0; max-width: 760px; font-size: 44px; line-height: 1.08; }
.state { min-width: 150px; padding: 16px; border-left: 4px solid #ea580c; background: #fff7ed; }
.state span, .state strong { display: block; }
.state span { color: #9a3412; font-size: 12px; }
.state strong { margin-top: 6px; font-size: 20px; }
.grid { padding: 40px 5vw; display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(280px, .6fr); gap: 24px; }
.task, .receipt { background: white; border: 1px solid #dbe2ea; border-radius: 8px; padding: 24px; }
label { display: block; font-weight: 700; margin-bottom: 10px; }
textarea { width: 100%; min-height: 220px; resize: vertical; border: 1px solid #94a3b8; border-radius: 6px; padding: 14px; font: inherit; }
button { margin-top: 14px; border: 0; border-radius: 6px; padding: 12px 16px; background: #166534; color: white; font-weight: 750; cursor: pointer; }
dl { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; border-top: 1px solid #e2e8f0; padding-top: 18px; }
dt { color: #64748b; } dd { margin: 0; font-weight: 700; text-align: right; }
@media (max-width: 760px) { .commandBand, .grid { grid-template-columns: 1fr; } h1 { font-size: 34px; } }
"""


def _scaffold_app_target(
    root: Path,
    name: str,
    purpose: str,
    text: str,
    source_kind: str,
    source_ref: Path | None,
    target: str,
) -> list[str]:
    if source_kind == "prd":
        assert source_ref is not None
    blueprint, prd_text = _app_input(
        text, source_ref, name, "nextjs-fastapi-postgres", purpose
    )
    _write_app_files(blueprint, out_dir=root, prd_text=prd_text)
    if target == "agent-ui":
        _write(root / "frontend" / "app" / "page.tsx", _agent_page(name))
        _write(root / "frontend" / "app" / "globals.css", _agent_css())
        _write_backend(root, name, purpose, agent_ui=True)
        smoke_path = root / "smoke" / f"{name}.json"
        smoke = json.loads(smoke_path.read_text(encoding="utf-8"))
        smoke["checks"].append(
            {
                "name": "approval_boundary",
                "kind": "python",
                "run": "from fastapi.testclient import TestClient\nfrom backend.main import app\nr=TestClient(app).post('/tasks/preview',json={'instruction':'prepare release'}).json()\nassert r['approval_required'] is True and r['executed'] is False\n",
                "covers": ["AGENT_APPROVAL"],
                "must_fail_on_stub": True,
            }
        )
        _write_json(smoke_path, smoke)
        coverage_path = root / "coverage" / "requirements.json"
        coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
        coverage["requirements"].append(
            {
                "id": "AGENT_APPROVAL",
                "summary": "Tasks are previewed but never executed before approval.",
                "source": "target_compiler",
            }
        )
        _write_json(coverage_path, coverage)
        return ["AGENT_UI_EMITTED"]
    return ["WEB_EMITTED"]


def _write_proof_contract(
    root: Path, name: str, target: str, manifest: dict[str, Any], source_sha256: str
) -> tuple[dict[str, Any], list[str], list[str]]:
    if not (root / "pyproject.toml").exists():
        _write(
            root / "pyproject.toml",
            """[tool.pytest.ini_options]
pythonpath = ["."]
testpaths = ["tests"]
""",
        )
    _write_json(root / "target_manifest.json", manifest)
    _write(root / ".factory" / "target-architecture.mmd", _architecture_mermaid(target))
    _write(root / "docs" / "TARGET_WORKFLOW.md", _common_docs(name, target, manifest))
    output_map = write_output_map(
        root,
        name=name,
        source_sha256=source_sha256,
        status="compiled_blocked",
        expected_paths=[".factory/target-compile-receipt.json"],
    )
    markers = [
        "TARGET_MANIFEST_WRITTEN",
        "MERMAID_PROOF_WRITTEN",
        "OUTPUT_MERMAID_MAP_WRITTEN",
    ]
    files = cast(list[str], output_map["files"])
    relative_hashes = {
        path: _file_sha(root / path)
        for path in files
        if path.rsplit("/", 1)[-1] != "target-compile-receipt.json"
    }
    receipt = {
        "schema": COMPILE_RECEIPT_SCHEMA,
        "target_kind": target,
        "name": name,
        "status": "compiled_blocked",
        "source_sha256": source_sha256,
        "manifest_sha256": relative_hashes["target_manifest.json"],
        "files": relative_hashes,
        "output_map": {"path": output_map["path"], "sha256": output_map["sha256"]},
        "forge": {"state": "not_started", "note": "product-specific proof has not run"},
        "claims": {
            "model_calls": 0,
            "runtime_tokens": 0 if target == "worker" else "not_claimed",
            "production_ready": False,
        },
    }
    _write_json(root / ".factory" / "target-compile-receipt.json", receipt)
    markers.append("COMPILE_RECEIPT_BOUND")
    return receipt, markers, files


def _scaffold_adapter(builder):
    def _generate(
        root: Path,
        name: str,
        purpose: str,
        text: str,
        source_kind: str,
        source_ref: Path | None,
        target: str,
    ) -> list[str]:
        del source_kind, source_ref, target
        return builder(root, name, purpose, text)

    return _generate


_generate_worker = _scaffold_adapter(_scaffold_worker)
_generate_cli = _scaffold_adapter(_scaffold_cli)
_generate_api = _scaffold_adapter(_scaffold_api)
_generate_mcp = _scaffold_adapter(_scaffold_mcp)
_generate_mobile = _scaffold_adapter(_scaffold_mobile)


def _generate_application(
    root: Path,
    name: str,
    purpose: str,
    text: str,
    source_kind: str,
    source_ref: Path | None,
    target: str,
) -> list[str]:
    return _scaffold_app_target(
        root, name, purpose, text, source_kind, source_ref, target
    )


GENERATOR_ADAPTERS = {
    "cli": _generate_cli,
    "api": _generate_api,
    "mcp": _generate_mcp,
    "worker": _generate_worker,
    "mobile": _generate_mobile,
    "web": _generate_application,
    "agent-ui": _generate_application,
}


def _generate_from_pack(
    root: Path,
    name: str,
    purpose: str,
    text: str,
    source_kind: str,
    source_ref: Path | None,
    target: str,
) -> list[str]:
    adapter_id = str(TARGETS[target]["generator_adapter"])
    adapter = GENERATOR_ADAPTERS.get(adapter_id)
    if adapter is None:
        raise TargetCompileError(
            "PACK_GENERATOR_UNSUPPORTED",
            f"capability pack {TARGETS[target]['pack_id']} declares unavailable generator adapter {adapter_id}",
        )
    return adapter(root, name, purpose, text, source_kind, source_ref, target)


def _compile(
    text: str,
    *,
    source_kind: str,
    source_ref: Path | None,
    target: str,
    out_dir: Path,
    name: str | None,
    purpose: str,
    trigger: str,
    source_sha256: str,
    deployment_profile: str | None,
) -> dict[str, Any]:
    _validate_request(text, target, trigger, deployment_profile)
    destination = Path(out_dir).absolute()
    resolved_name = _extract_name(text, name)
    resolved_purpose = _purpose_from_text(text, purpose)
    markers = [
        "TARGET_KIND_SET",
        "SOURCE_EXACTLY_ONE",
        "TARGET_PACK_BOUND",
        "TARGET_DEPLOYMENT_PROFILE_BOUND",
    ]
    try:
        with _staged_scaffold(destination, resolved_name) as staging:
            markers.extend(
                _generate_from_pack(
                    staging,
                    resolved_name,
                    resolved_purpose,
                    text,
                    source_kind,
                    source_ref,
                    target,
                )
            )
            markers.append("TARGET_PACK_GENERATOR_DISPATCHED")
            manifest = _manifest(
                resolved_name,
                target,
                resolved_purpose,
                trigger,
                source_kind,
                source_sha256,
                deployment_profile,
            )
            receipt, proof_markers, files = _write_proof_contract(
                staging, resolved_name, target, manifest, source_sha256
            )
            markers.extend(proof_markers)
            verified_receipt = _check_staging(staging, text, source_ref, receipt)
    except ScaffoldOutputExists as error:
        raise TargetCompileError(
            "OUTPUT_EXISTS", str(error).partition(": ")[2]
        ) from error
    return {
        "schema": "factory.target_compile_result.v1",
        "status": "compiled_blocked",
        "target_kind": target,
        "name": resolved_name,
        "out_dir": str(destination),
        "files": files,
        "receipt": str(destination / ".factory" / "target-compile-receipt.json"),
        "receipt_sha256": verified_receipt,
        "output_map": str(destination / str(receipt["output_map"]["path"])),
        "output_map_sha256": receipt["output_map"]["sha256"],
        "markers": markers,
        "deployment": manifest["deployment"],
        "next_commands": [
            f"forge expand {resolved_name} --root {destination}",
            f"forge gate architected {resolved_name} {resolved_name}.ssat.yaml --root {destination}",
            f"forge architect {resolved_name} {resolved_name}.ssat.yaml --adopt-existing --root {destination}",
            f"factory coverage --root {destination}",
            f"factory optimize-pr --root {destination} --changed target_manifest.json --feature {resolved_name}",
        ],
        "claims": receipt["claims"],
    }


def create_target_from_prompt(
    prompt: str,
    target: str,
    out_dir: Path,
    name: str | None = None,
    purpose: str = "auto",
    trigger: str = "manual",
    *,
    deployment_profile: str | None = None,
) -> dict[str, Any]:
    """Compile one prompt into a governed target without replacing existing work."""
    source_sha256 = sha256(prompt.encode("utf-8")).hexdigest()
    return _compile(
        prompt,
        source_kind="prompt",
        source_ref=None,
        target=target,
        out_dir=Path(out_dir),
        name=name,
        purpose=purpose,
        trigger=trigger,
        source_sha256=source_sha256,
        deployment_profile=deployment_profile,
    )


def create_target_from_prd(
    prd_path: Path,
    target: str,
    out_dir: Path,
    name: str | None = None,
    purpose: str = "auto",
    trigger: str = "manual",
    *,
    deployment_profile: str | None = None,
) -> dict[str, Any]:
    """Compile one exact UTF-8 PRD into a governed target."""
    path = Path(prd_path)
    if not path.is_file():
        raise TargetCompileError("PRD_NOT_FOUND", f"PRD file does not exist: {path}")
    source_bytes = path.read_bytes()
    text = source_bytes.decode("utf-8")
    return _compile(
        text,
        source_kind="prd",
        source_ref=path,
        target=target,
        out_dir=Path(out_dir),
        name=name,
        purpose=purpose,
        trigger=trigger,
        source_sha256=sha256(source_bytes).hexdigest(),
        deployment_profile=deployment_profile,
    )


def _target_inventory(root):
    packages, errors, pins = [], [], {}
    for manifest in discover_manifests(root, brief=True):
        relative = manifest.relative_to(root).as_posix()
        try:
            data = manifest.read_bytes()
            name = manifest.name.lower()
            text = data.decode("utf-8-sig")
            entries = _parse_text(name, text)
            if not entries or not _complete_manifest(name, text, len(entries)):
                raise ValueError("incomplete dependency inventory")
            pins[relative] = sha256(data).hexdigest()
            for eco, package, version in entries:
                packages.append(
                    {
                        "ecosystem": eco,
                        "name": package,
                        "version": version,
                        "status": "PINNED" if version else "UNPINNED",
                    }
                )
        except (OSError, ValueError, TypeError, KeyError) as exc:
            errors.append({"manifest": relative, "error": str(exc)})
    return packages, errors, pins


def _target_abi(baseline, candidate, required, built, reasons):
    if baseline is not None and candidate is None:
        reasons.append("missing_candidate_abi")
    if candidate is not None and baseline is None:
        reasons.append("missing_baseline_abi")
    if baseline is None or candidate is None:
        if not required:
            return None
        baseline, candidate = {}, {}
    return verify_abi_compatibility(
        baseline, candidate, required_targets=required, built_targets=built
    )


def _target_licenses(packages, package_licenses, project_license, manifest_errors):
    licenses = package_licenses or []
    licensed = {row.get("name") for row in licenses}
    missing = sorted({pkg["name"] for pkg in packages} - licensed)
    license_check = evaluate_license_compliance(
        licenses, project_license=project_license
    )
    if not any((packages, licenses, manifest_errors)):
        license_check["verdict"] = "NOT_APPLICABLE"
    elif (missing or manifest_errors) and license_check["verdict"] == "PASS":
        license_check["verdict"] = "INCOMPLETE"
    return license_check, missing


def _target_verdict(scan, license_check, abi, reasons):
    results = [scan["verdict"]]
    if license_check["verdict"] != "NOT_APPLICABLE":
        results.append(license_check["verdict"])
    if abi is not None:
        results.append(abi["verdict"])
    if "BLOCK" in results or scan["findings"]:
        return "BLOCK"
    if reasons or any(result != "PASS" for result in results):
        return "INCOMPLETE"
    return "PASS"


_RECEIPT = ".factory/target-compile-receipt.json"
_OUTPUT_MAP = "docs/CODE_FACTORY_OUTPUT_MAP.md"
_REPLAY_CACHE = {}


def _bound_output(root, name):
    path = root / name
    relative = path.resolve(strict=True).relative_to(root).as_posix()
    if relative != name or not path.is_file():
        raise ValueError("unsafe target artifact")
    return path


def _check_artifacts(root, original=None):
    """Hash the output map's files independently of the compiler receipt."""
    root = root.resolve(strict=True)
    index = _bound_output(root, _OUTPUT_MAP).read_bytes()
    names = re.findall(r"^- `([^`]+)`\r?$", index.decode("utf-8"), re.M)
    names.remove(_RECEIPT)
    files = {n: _file_sha(_bound_output(root, n)) for n in names}
    data = _bound_output(root, "target_manifest.json").read_bytes()
    manifest = json.loads(data)
    source = manifest["intent"]["source_sha256"]
    raw = _bound_output(root, _RECEIPT).read_bytes()
    receipt = json.loads(raw)
    if not all(
        (
            len(files) == len(names),
            files == receipt["files"],
            sha256(data).hexdigest()
            == files["target_manifest.json"]
            == receipt["manifest_sha256"],
            sha256(index).hexdigest() == files[_OUTPUT_MAP],
            receipt["output_map"] == dict(path=_OUTPUT_MAP, sha256=files[_OUTPUT_MAP]),
            receipt["schema"] == COMPILE_RECEIPT_SCHEMA,
            manifest["schema"] == TARGET_SCHEMA,
            receipt["target_kind"] == manifest["target_kind"],
            receipt["name"] == manifest["name"],
            source == receipt["source_sha256"],
            re.fullmatch("[a-f0-9]{64}", source),
            f"Source SHA-256: `{source}`" in index.decode("utf-8"),
            original is None or source == original,
        )
    ):
        raise ValueError("target artifact mismatch")
    return sha256(raw).hexdigest()


def _receipt_digest(receipt):
    text = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    return sha256(text.replace("\n", os.linesep).encode()).hexdigest()


def _check_staging(root, text, source_ref, receipt):
    try:
        source = (
            _file_sha(source_ref) if source_ref else sha256(text.encode()).hexdigest()
        )
        pin = _check_artifacts(root, source)
        found = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
        if found == set(receipt["files"]) | {_RECEIPT} and pin == _receipt_digest(
            receipt
        ):
            return pin
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        pass
    raise TargetCompileError(
        "TARGET_EVIDENCE_DRIFT", "Compiled inputs or outputs changed."
    )


def _replay_file(rel, lang, data, digest):
    """Only private content-bound digests are reusable. Never consult scan results."""
    key = (_ENTERPRISE_RULESET_SHA256, rel, lang, digest)
    if (prior := _REPLAY_CACHE.get(key)) is not None:
        return prior
    text = data.decode("utf-8-sig")
    if "\0" in text:
        raise ValueError("binary source")
    rows = scan_prompt_injection_and_bidi(text, rel)
    if lang == "python":
        rows.extend(scan_python_ast_ffi(text, rel))
    elif lang in {"rust", "go", "c_cpp", "ts_js"}:
        rows.extend(scan_polyglot_ffi(text, lang, rel))
    rows.sort(key=lambda row: (row["line"], row["rule_id"]))
    result = _verification_digest(rows) if rows else ""
    if len(_REPLAY_CACHE) >= 4096:
        _REPLAY_CACHE.pop(next(iter(_REPLAY_CACHE), None), None)
    _REPLAY_CACHE[key] = result
    return result


def _replay_inputs(root, limit, expected):
    """Reopen original bytes and run the deterministic rules without a prior verdict."""
    targets, truncated, links, errors = _enterprise_inventory(root, limit)
    if not targets or truncated or links or errors:
        raise ValueError("incomplete inventory")
    sources, findings = [], {}
    for rel, lang, path in targets:
        data = _read_enterprise_file(path)
        if data is None or len(data) > _MAX_ENTERPRISE_FILE_BYTES:
            raise ValueError("oversized source")
        digest = sha256(data).hexdigest()
        sources.append((rel, digest))
        if hit := _replay_file(rel, lang, data, digest):
            findings[rel] = hit
    manifests = {
        m.relative_to(root).as_posix(): _file_sha(m)
        for m in discover_manifests(root, brief=True)
    }
    bound = expected is not None or any(
        os.path.lexists(root / p) for p in (_RECEIPT, "target_manifest.json")
    )
    receipt = _check_artifacts(root) if bound else None
    if expected is not None and expected != receipt:
        raise ValueError("receipt drift")
    return compat_sha(sorted(sources)), manifests, findings, receipt


def _verify_replay(root, limit, scan, manifests, expected, reasons):
    try:
        sources, pins, hits, receipt = _replay_inputs(root, limit, expected)
        grouped = {}
        for row in scan["findings"]:
            grouped.setdefault(row["uri"], []).append(row)
        original = {k: _verification_digest(v) for k, v in grouped.items()}
        observed = scan.get("source_inventory_sha256"), manifests, original
        metadata = "workers disk_cache_hits invalid_cache_entries elapsed_ms files_per_sec scan_sha256".split()
        digest = compat_sha({k: v for k, v in scan.items() if k not in metadata})
        if (sources, pins, hits) == observed and scan.get("scan_sha256") == digest:
            return {
                "state": "MATCH",
                "inputs_sha256": _verification_digest([sources, pins, hits, receipt]),
                "compile_receipt_sha256": receipt,
            }
    except (OSError, ValueError, RuntimeError, KeyError, TypeError):
        pass
    reasons.append("independent_verification_incomplete")
    return {"state": "INCOMPLETE"}


def verify_compiled_target(
    out_dir: Path | str,
    *,
    baseline_abi: dict[str, str] | None = None,
    candidate_abi: dict[str, str] | None = None,
    required_targets: list[str] | None = None,
    built_targets: list[str] | None = None,
    project_license: str = "MIT",
    package_licenses: list[dict[str, str]] | None = None,
    max_files: int = 50_000,
    expected_receipt_sha256: str | None = None,
) -> dict[str, Any]:
    """Run fast static/FFI/BiDi/prompt-injection, SBOM/license, and ABI checks on a compiled target."""
    root = Path(out_dir).resolve()
    if not root.is_dir():
        raise TargetCompileError(
            "TARGET_DIR_MISSING", f"target directory not found: {root}"
        )
    # A project-supplied cache cannot attest to its own contents.
    abi_inputs = baseline_abi, candidate_abi, required_targets, built_targets
    declared = (*abi_inputs, project_license, package_licenses)
    original_inputs = _verification_digest(declared)
    tree_scan = scan_enterprise_tree(root, max_files=max_files)
    findings = tree_scan["findings"]
    packages, manifest_errors, pins = _target_inventory(root)
    inventory = {"checked": packages, "breaches": []}
    sbom_cdx = generate_cyclonedx_sbom(inventory, project_name=root.name)
    sbom_spdx = generate_spdx_sbom(inventory, project_name=root.name)
    license_check, missing = _target_licenses(
        packages, package_licenses, project_license, manifest_errors
    )
    reasons = list(tree_scan["incomplete_reasons"])
    abi_check = _target_abi(*abi_inputs, reasons)
    if manifest_errors:
        reasons.append("manifest_parse_errors")
    if missing:
        reasons.append("missing_package_licenses")
    if any(pkg["status"] == "UNPINNED" for pkg in packages):
        reasons.append("unpinned_dependencies")
    if license_check["verdict"] == "INCOMPLETE":
        reasons.append("unknown_licenses")
    replay = _verify_replay(
        root, max_files, tree_scan, pins, expected_receipt_sha256, reasons
    )
    if _verification_digest(declared) != original_inputs:
        reasons.append("declared_input_drift")
        replay["state"] = "INCOMPLETE"
    verdict = _target_verdict(tree_scan, license_check, abi_check, reasons)
    core = {
        "schema": "factory.target-verification.v1",
        "verdict": verdict,
        "scan_verdict": tree_scan["verdict"],
        "files_scanned": tree_scan["files_scanned"],
        "source_inventory_sha256": tree_scan.get("source_inventory_sha256"),
        "manifest_sha256": pins,
        "unlicensed_packages": missing,
        "scope": "static_source_and_declared_inputs",
        "build_execution_verified": False,
        "release_approval": False,
        "declared_inputs_sha256": original_inputs,
        "independent_verification": replay,
        "cyclonedx_sha256": _verification_digest(sbom_cdx),
        "spdx_sha256": _verification_digest(sbom_spdx),
        **{
            k: tree_scan[k]
            for k in "files_skipped unreadable_files oversized_files binary_files skipped_symlinks".split()
        },
        "incomplete_reasons": reasons,
        "manifest_errors": manifest_errors,
        "finding_count": len(findings),
        "findings": findings,
        "manifests": sorted([*pins, *(error["manifest"] for error in manifest_errors)]),
        "sbom": {
            "cyclonedx_components": len(sbom_cdx["components"]),
            "spdx_packages": len(sbom_spdx["packages"]),
        },
        "license_compliance": license_check,
        "abi": abi_check,
    }
    return {
        **core,
        "cyclonedx": sbom_cdx,
        "spdx": sbom_spdx,
        "verification_sha256": _verification_digest(core),
    }


def _verify_enterprise_ci(root: Path, evidence: Path) -> None:
    """Read declared licenses, generate both SBOMs and require complete target evidence."""
    policy = root / ".cf-licenses.json"
    licenses = None

    def read_policy():
        if os.path.lexists(policy):
            return _bound_output(root.resolve(), policy.name).read_bytes()

    previous = read_policy()
    if previous is not None:
        licenses = json.loads(previous.decode("utf-8"))
        if not isinstance(licenses, list) or not all(
            isinstance(row, dict) for row in licenses
        ):
            raise ValueError("expected an array of license declarations")
    report = verify_compiled_target(root, package_licenses=licenses)
    if read_policy() != previous:
        raise ValueError("license declarations changed")
    payload = json.dumps(report).encode()
    evidence.write_bytes(payload)
    actual = evidence.read_bytes()
    if actual != payload:
        raise ValueError("enterprise evidence changed")
    core = json.loads(actual)
    pin = core.pop("verification_sha256", None)
    for kind in ("cyclonedx", "spdx"):
        if _verification_digest(core.pop(kind, None)) != core.get(kind + "_sha256"):
            raise ValueError("SBOM evidence changed")
    if pin != _verification_digest(core):
        raise ValueError("verification evidence changed")
    verify_ci_evidence_json(evidence, label="enterprise source and SBOM")


_BLOOD_OUTPUT = ("wasm", "native")
_BLOOD_VERSION = "0.0.25"


def _blood_project(root, dest=None):
    """Snapshot a standalone package. No inherited workspace or build products."""
    from .repo_coordination import is_workspace_link

    def failed(error):
        raise error

    sources = {}
    total = 0
    for base, dirs, files in os.walk(root, onerror=failed):
        dirs[:] = [d for d in dirs if d not in {".git", ".factory", ".blood"}]
        if any(is_workspace_link(Path(base) / name) for name in dirs):
            raise TargetCompileError(
                "BLOOD_LINK", "Linked directories are unsupported."
            )
        for name in files:
            if not name.endswith(".blood") and name != "package.lock":
                continue
            file = Path(base) / name
            if is_workspace_link(file) or not file.is_file():
                raise TargetCompileError(
                    "BLOOD_LINK", "Expected a regular source file."
                )
            rel = file.relative_to(root).as_posix()
            with file.open("rb") as stream:
                raw = stream.read(8_000_001)
            total += len(raw)
            _blood_source_limit(len(sources), len(raw), total)
            sources[rel] = sha256(raw).hexdigest()
            if dest:
                (dest / rel).parent.mkdir(parents=True, exist_ok=True)
                (dest / rel).write_bytes(raw)
    if "package.blood" not in sources or "workspace.blood" in sources:
        raise TargetCompileError(
            "BLOOD_PACKAGE", "Select a standalone package.blood directory."
        )
    return sources


def _blood_source_limit(count, size, total):
    if count >= 4096 or size > 8_000_000 or total > 64_000_000:
        raise TargetCompileError(
            "BLOOD_LIMIT", "Package exceeds the source snapshot limits."
        )


def _blood_check_tool(compiler, pin):
    if not compiler.is_absolute() or not compiler.is_file() or compiler.is_symlink():
        raise TargetCompileError(
            "BLOOD_TOOL", "Use an absolute path to a trusted Blood compiler."
        )
    if not re.fullmatch("[a-f0-9]{64}", pin) or _file_sha(compiler) != pin:
        raise TargetCompileError(
            "BLOOD_PIN", "Compiler digest does not match the supplied SHA-256."
        )


def _blood_invoke(tool, args, work, deadline_ns):
    from .assembly_process import run_cli_detailed

    remaining_ns = deadline_ns - monotonic_ns()
    if remaining_ns <= 0:
        raise TargetCompileError("BLOOD_TIMEOUT", "Compilation deadline reached.")
    allowed = {
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "PATHEXT",
        "INCLUDE",
        "LIB",
        "LIBPATH",
        "SDKROOT",
        "BLOOD_CC",
        "BLOOD_WASM_LD",
    }
    env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
    result = run_cli_detailed(
        str(tool),
        args,
        work,
        env={**env, "BLOOD_TOOLCHAIN": "local"},
        timeout=remaining_ns / 1_000_000_000,
        max_stream_bytes=1_048_576,
    )
    if not (
        result.get("ok")
        and result.get("cleanup_confirmed")
        and result.get("streams_closed")
        and result.get("exit_code") == 0
    ):
        raise TargetCompileError(
            "BLOOD_COMMAND",
            f"Step {args[0]} failed or cleanup was incomplete (exit {result.get('exit_code')}).",
        )
    return result["stdout"]


def _blood_preflight(tool, work, deadline_ns):
    version = _blood_invoke(tool, ["--version"], work, deadline_ns).decode().strip()
    if version.split()[:2] != ["blood", _BLOOD_VERSION]:
        raise TargetCompileError("BLOOD_VERSION", "Use Blood " + _BLOOD_VERSION + ".")
    try:
        checked = json.loads(
            _blood_invoke(tool, ["--json", "check"], work, deadline_ns)
        )
    except (ValueError, UnicodeError) as exc:
        raise TargetCompileError(
            "BLOOD_DIAGNOSTICS", "Cannot verify compiler response."
        ) from exc
    if (
        not isinstance(checked, dict)
        or checked.get("ok") is not True
        or checked.get("diagnostics") != []
    ):
        raise TargetCompileError(
            "BLOOD_DIAGNOSTICS", "Resolve compiler diagnostics first."
        )


def _blood_build(kind, tool, entry, work, stage, deadline_ns):
    native = {"win32": ".dll", "darwin": ".dylib"}.get(sys.platform, ".so")
    output = stage / ("module.wasm" if kind == "wasm" else "module" + native)
    flags = (
        ["--target", "wasm32-unknown-unknown", "--opt", "z"]
        if kind == "wasm"
        else ["--opt", "2"]
    )
    args = ["build", entry, "--emit", "cdylib", "--release", *flags]
    _blood_invoke(tool, [*args, "-o", str(output)], work, deadline_ns)
    if (
        output.is_symlink()
        or not output.is_file()
        or not 8 <= output.stat().st_size <= 128_000_000
    ):
        raise TargetCompileError(
            "BLOOD_ARTIFACT", "Missing or invalid compiler output."
        )
    with output.open("rb") as stream:
        header = stream.read(8)
    magic = {"win32": b"MZ", "darwin": b"\xcf\xfa\xed\xfe"}.get(
        sys.platform, b"\x7fELF"
    )
    if not header.startswith(b"\0asm\x01\0\0\0" if kind == "wasm" else magic):
        raise TargetCompileError(
            "BLOOD_FORMAT", "Artifact header did not match its target."
        )
    return {
        "name": output.name,
        "sha256": _file_sha(output),
        "bytes": output.stat().st_size,
        "argv": args,
    }


def _blood_outputs(target, tool, entry, work, stage, deadline_ns):
    from concurrent.futures import ThreadPoolExecutor

    kinds = ("native", "wasm") if target == "both" else (target,)
    if any(kind not in _BLOOD_OUTPUT for kind in kinds):
        raise TargetCompileError("BLOOD_TARGET", "Use native, wasm or both.")
    if len(kinds) == 1:
        return {target: _blood_build(target, tool, entry, work, stage, deadline_ns)}
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = {
            k: pool.submit(_blood_build, k, tool, entry, work, stage, deadline_ns)
            for k in kinds
        }
        return {k: job.result() for k, job in jobs.items()}


def compile_blood_target(
    out_dir,
    *,
    project,
    entry,
    compiler,
    compiler_sha256,
    target="wasm",
    trust_project=False,
):
    """Explicitly compile a trusted standalone Blood package. Never load its output."""

    if trust_project is not True:
        raise TargetCompileError(
            "BLOOD_TRUST", "Review the package and pass --trust-project to compile."
        )
    if not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", entry, re.ASCII):
        raise TargetCompileError(
            "BLOOD_ENTRY", "Use a qualified entry such as app.preview."
        )
    tool = Path(compiler)
    _blood_check_tool(tool, compiler_sha256)
    root = Path(project).resolve(strict=True)
    deadline_ns = monotonic_ns() + 90_000_000_000
    with (
        _staged_scaffold(Path(out_dir), "blood") as stage,
        TemporaryDirectory(prefix="cf-blood-") as tmp,
    ):
        work = Path(tmp).resolve()
        sources = _blood_project(root, work)
        _blood_preflight(tool, work, deadline_ns)
        artifacts = _blood_outputs(target, tool, entry, work, stage, deadline_ns)
        _blood_check_tool(tool, compiler_sha256)
        if sources != _blood_project(root) or sources != _blood_project(work):
            raise TargetCompileError(
                "BLOOD_DRIFT", "Package inputs changed during compilation."
            )
        report = {
            "schema": "factory.blood-build.v1",
            "scope": "compile_only",
            "compiler_version": _BLOOD_VERSION,
            "compiler_sha256": compiler_sha256,
            "sources": sources,
            "artifacts": artifacts,
            "entry": entry,
            "runtime_verified": False,
            "release_approval": False,
        }
        report["receipt_sha256"] = _verification_digest(report)
        _write_json(stage / "receipt.json", report)
        _verify_blood_outputs(stage, report)
    return report


def _verify_blood_outputs(stage, report):
    try:
        if _file_sha(_bound_output(stage, "receipt.json")) != _receipt_digest(report):
            raise ValueError
        for artifact in report["artifacts"].values():
            path = _bound_output(stage, artifact["name"])
            actual = _file_sha(path), path.stat().st_size
            if actual != (artifact["sha256"], artifact["bytes"]):
                raise ValueError
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        raise TargetCompileError("BLOOD_DRIFT", "Built artifact changed.") from exc
