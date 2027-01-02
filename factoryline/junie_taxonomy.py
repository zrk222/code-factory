"""Project-scoped Junie guidance and a complete read-only FactoryLine taxonomy.

Read-only local artifacts; enabling Junie/MCP remains a JetBrains user action.
"""

from __future__ import annotations


from copy import deepcopy
from hashlib import sha256
from importlib.resources import files
from importlib import import_module
import json
from pathlib import Path
from tempfile import NamedTemporaryFile

from .audit_taxonomy import audit_taxonomy
from . import __version__
from . import canonical_json_bytes as _canonical  # noqa: F401 - module encoder contract
from . import canonical_sha as _sha

TAXONOMY_SCHEMA = "factory.junie-taxonomy.v1"
INSTALL_SCHEMA = "factory.junie-install.v1"
CONTRIBUTION_SCHEMA = "factory.junie-factoryline-contribution.v1"
MANIFEST_SCHEMA = "factory.junie-manifest.v1"
PACK_CONFIRMATION = "INSTALL Junie FactoryLine Pack"
SUBAGENT_PATH = ".junie/agents/factoryline-proof.md"
_AUTHORITY = {
    "agent_start": False,
    "source_modify": False,
    "test_execute": False,
    "approval": False,
    "merge": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "credential": False,
    "network": False,
    "connector": False,
}


class JunieTaxonomyError(ValueError):
    def __init__(self, message: str, marker: str = "JUNIE_TAXONOMY_INPUT_REJECTED"):
        super().__init__(message)
        self.marker = marker


def _workspace(root: Path | str) -> Path:
    workspace = Path(root).resolve()
    if not workspace.is_dir():
        raise JunieTaxonomyError(
            "workspace root must be an existing directory",
            "JUNIE_TAXONOMY_ROOT_REJECTED",
        )
    return workspace


# This is deliberately closed.  The taxonomy's corresponding test compares it
# to the real MCP inventory so a newly exposed tool cannot silently be omitted.
_STAGES: tuple[dict[str, object], ...] = (
    {
        "id": "orient",
        "label": "1. Orient — inspect before deciding",
        "default": True,
        "when": "At the start of any task or when prior context is uncertain.",
        "tools": (
            "factory.status",
            "factory.first_lap_status",
            "factory.agui_review_events",
            "factory.next_action",
            "factory.ide_playbook",
            "factory.audit_taxonomy",
            "factory.audit_agent_context",
            "factory.github_overview",
            "factory.junie_taxonomy",
            "factory.junie_contribution",
            "factory.blueprint_status",
            "factory.update_status",
            "factory.mission_control_status",
            "factory.developer_memory",
            "factory.list_receipts",
            "factory.get_receipt",
        ),
        "outcome": "A fact-derived local route and explicit unknowns.",
    },
    {
        "id": "intent",
        "label": "2. Contract — bind intent, scope, and forbidden behavior",
        "default": True,
        "when": "Before editing code or accepting an agent plan.",
        "tools": (
            "factory.intent_ledger",
            "factory.intake_status",
            "factory.intake_parameters_status",
            "factory.prd_grill_status",
            "factory.oracle_firewall_status",
            "factory.semantic_authority_status",
            "factory.codex_metadata_audit",
        ),
        "outcome": "A human-owned promise, non-goal, negative case, and no silent oracle weakening.",
    },
    {
        "id": "review",
        "label": "3. Review — connect the diff to evidence",
        "default": True,
        "when": "After a proposed change or when deciding what must be rerun.",
        "tools": (
            "verify_claim",
            "factory.graph_ops",
            "factory.graph_impact",
            "factory.junie_review",
            "factory.proof_delta_status",
            "factory.proof_reuse",
            "factory.context_efficiency_status",
            "factory.proof_continuity_status",
            "factory.audit_convergence_status",
            "factory.judgment_status",
            "factory.judgment_safety_case",
            "factory.workspace_advisor",
        ),
        "outcome": "An explainable source-to-evidence route and a bounded next action.",
    },
    {
        "id": "audit",
        "label": "4. Audit — challenge code, behavior, and operational risk",
        "default": True,
        "when": "For meaningful code changes, risky workflows, or a failing gate.",
        "tools": (
            "factory.verifier_status",
            "factory.gauntlet_status",
            "factory.cdte_status",
            "factory.journey_status",
            "factory.evaluate_trace",
            "factory.langgraph_assurance",
            "factory.deep_audit_status",
            "factory.runtime_audit_status",
            "factory.audit_status",
            "factory.runtime_coverage_status",
            "factory.search_audit_rules",
            "factory.repair_loop_status",
            "factory.combine_status",
        ),
        "outcome": "Source-bound native findings, runtime/fuzz observations, independent challenges and explicit accounting gaps.",
    },
    {
        "id": "agent_handoff",
        "label": "5. Handoff — give Junie a sealed mission and verify its return",
        "default": True,
        "when": "Only after a repair scope and intent are ready.",
        "tools": (
            "factory.agent_proof_mission",
            "factory.jetbrains_handshake",
            "factory.jetbrains_handshake_status",
            "factory.lease_status",
            "factory.verify_receipt",
            "factory.share_report",
            "factory.context_brief",
            "factory.agent_handoff_brief",
            "factory.agent_bridge_status",
            "factory.agent_license_status",
            "factory.proof_worklog_status",
        ),
        "outcome": "A sealed scope, returned paths and supplied analyzer/E2E evidence for separate specialty AI review; never an auto-approval.",
    },
    {
        "id": "enterprise",
        "label": "6. Enterprise — inspect control, lifecycle, and release evidence",
        "default": False,
        "when": "Use only when the task explicitly has enterprise, operations, or release scope.",
        "tools": (
            "factory.enterprise_enforcement_status",
            "factory.operations_control_status",
            "factory.agentic_control_status",
            "factory.model_route_audit",
            "factory.task_board_status",
            "factory.task_handoff_status",
            "factory.candidate_alignment_status",
            "factory.task_evidence_status",
            "factory.senior_control_status",
            "factory.lifecycle_status",
            "factory.atomic_status",
            "factory.release_readiness",
            "factory.release_decision",
        ),
        "outcome": "Local assurance state with owner review still required.",
    },
    {
        "id": "product",
        "label": "7. Product delivery — AppForge, SaaS, and revenue evidence",
        "default": False,
        "when": "Use only for an explicitly scoped mobile, SaaS, or product delivery task.",
        "tools": (
            "factory.appforge_status",
            "factory.appforge_oracle_status",
            "factory.appforge_device_reality_status",
            "factory.appforge_release_rehearsal_status",
            "factory.appforge_native_surface_status",
            "factory.appforge_surface_matrix_status",
            "factory.appforge_mobile_evidence_status",
            "factory.appforge_storefront_story_status",
            "factory.appforge_fastlane_capture_status",
            "factory.appforge_submission_integrity_status",
            "factory.saas_status",
            "factory.project_scope_review",
            "factory.revenue_status",
            "factory.revenue_memory",
        ),
        "outcome": "Candidate-bound local evidence; not device, provider, App Store, payment, or approval proof.",
    },
)


def _all_tools() -> tuple[str, ...]:
    return tuple(tool for stage in _STAGES for tool in stage["tools"])  # type: ignore[index]


def _contribution_protocol(taxonomy_sha256: str) -> dict[str, object]:
    """Describe the self-declared acknowledgement contract."""
    return {
        "schema": CONTRIBUTION_SCHEMA,
        "marker": "JUNIE_FACTORYLINE_CONTRIBUTION_PROTOCOL_READY",
        "taxonomy_sha256": taxonomy_sha256,
        "required_arguments": {
            "taxonomy_sha256": taxonomy_sha256,
            "tools_called": ["factory.<actual_tool_name>"],
            "evidence_paths": ["workspace-relative/local-receipt.json"],
            "changed_paths": ["workspace-relative/changed-file"],
            "change_rationales": {
                "workspace-relative/changed-file": "Why this path changed and which review obligation it supports."
            },
            "contribution": "What FactoryLine made more inspectable, in plain language.",
            "unknowns": ["An explicit unresolved fact, if any."],
        },
        "return_rule": "When Junie uses one or more factory.* tools, it must call factory.junie_contribution before its final handoff and include the returned credit_line verbatim.",
        "claim_boundary": "FactoryLine validates the declared tool vocabulary and hashes cited local files. It cannot authenticate Junie, observe Junie's internal reasoning, or prove that Junie made the declared calls.",
    }


def _string_list(
    value: object, name: str, *, maximum: int, allow_empty: bool = True
) -> list[str]:
    if (
        not isinstance(value, list)
        or len(value) > maximum
        or (not allow_empty and not value)
    ):
        raise JunieTaxonomyError(
            f"{name} must be a list with at most {maximum} entries"
        )
    if not all(
        isinstance(item, str) and item.strip() and len(item) <= 512 for item in value
    ):
        raise JunieTaxonomyError(
            f"{name} entries must be non-empty strings no longer than 512 characters"
        )
    normalized = [item.strip().replace("\\", "/") for item in value]
    if len(normalized) != len(set(normalized)):
        raise JunieTaxonomyError(f"{name} must not contain duplicates")
    return normalized


def _canonical_path(workspace: Path, raw: str, field: str) -> str:
    """Return one canonical workspace-relative path for declaration matching."""
    candidate = (workspace / raw).resolve()
    try:
        relative = candidate.relative_to(workspace)
    except ValueError as exc:
        raise JunieTaxonomyError(
            f"{field} must stay inside the workspace",
            "JUNIE_CONTRIBUTION_PATH_REJECTED",
        ) from exc
    if not relative.parts:
        raise JunieTaxonomyError(
            f"{field} must name a file inside the workspace",
            "JUNIE_CONTRIBUTION_PATH_REJECTED",
        )
    return relative.as_posix()


def _canonical_path_list(
    workspace: Path, value: object, name: str, *, maximum: int, allow_empty: bool = True
) -> list[str]:
    declared = _string_list(value, name, maximum=maximum, allow_empty=allow_empty)
    canonical = [_canonical_path(workspace, raw, name) for raw in declared]
    if len(canonical) != len(set(canonical)):
        raise JunieTaxonomyError(
            f"{name} must not contain paths that resolve to the same file",
            "JUNIE_CONTRIBUTION_PATH_REJECTED",
        )
    return canonical


def _local_file_hashes(
    workspace: Path, paths: list[str], field: str
) -> list[dict[str, str]]:
    bound: list[dict[str, str]] = []
    for raw in paths:
        candidate = (workspace / raw).resolve()
        try:
            relative = candidate.relative_to(workspace).as_posix()
        except ValueError as exc:
            raise JunieTaxonomyError(
                f"{field} must stay inside the workspace",
                "JUNIE_CONTRIBUTION_PATH_REJECTED",
            ) from exc
        if not candidate.is_file():
            raise JunieTaxonomyError(
                f"{field} must name an existing regular file: {relative}",
                "JUNIE_CONTRIBUTION_PATH_REJECTED",
            )
        if candidate.stat().st_size > 1_048_576:
            raise JunieTaxonomyError(
                f"{field} file is too large to hash: {relative}",
                "JUNIE_CONTRIBUTION_PATH_REJECTED",
            )
        bound.append(
            {"path": relative, "sha256": sha256(candidate.read_bytes()).hexdigest()}
        )
    return bound


def _contribution_declaration(declaration: object) -> dict[str, object]:
    if not isinstance(declaration, dict):
        raise JunieTaxonomyError(
            "contribution must be an object", "JUNIE_CONTRIBUTION_INPUT_REJECTED"
        )
    required = {
        "taxonomy_sha256",
        "tools_called",
        "evidence_paths",
        "changed_paths",
        "change_rationales",
        "contribution",
        "unknowns",
    }
    if set(declaration) != required:
        raise JunieTaxonomyError(
            "contribution must contain only the documented required arguments",
            "JUNIE_CONTRIBUTION_INPUT_REJECTED",
        )
    return declaration


def _contribution_taxonomy_digest(
    workspace: Path, declaration: dict[str, object]
) -> str:
    taxonomy = junie_taxonomy(workspace)
    taxonomy_sha256 = declaration["taxonomy_sha256"]
    if (
        not isinstance(taxonomy_sha256, str)
        or taxonomy_sha256 != taxonomy["taxonomy_sha256"]
    ):
        raise JunieTaxonomyError(
            "taxonomy_sha256 must match the current factory.junie_taxonomy result",
            "JUNIE_CONTRIBUTION_TAXONOMY_MISMATCH",
        )
    return taxonomy_sha256


def _contribution_tools(declaration: dict[str, object]) -> list[str]:
    tools = _string_list(
        declaration["tools_called"], "tools_called", maximum=80, allow_empty=False
    )
    unknown_tools = sorted(set(tools) - set(_all_tools()))
    if unknown_tools:
        raise JunieTaxonomyError(
            f"tools_called contains unknown FactoryLine tools: {', '.join(unknown_tools)}",
            "JUNIE_CONTRIBUTION_TOOL_REJECTED",
        )
    return tools


def _contribution_paths(
    workspace: Path, declaration: dict[str, object]
) -> tuple[list[str], list[str]]:
    evidence_paths = _canonical_path_list(
        workspace, declaration["evidence_paths"], "evidence_paths", maximum=32
    )
    changed_paths = _canonical_path_list(
        workspace, declaration["changed_paths"], "changed_paths", maximum=200
    )
    return evidence_paths, changed_paths


def _contribution_rationales(
    workspace: Path, raw_rationales: object, changed_paths: list[str]
) -> dict[str, str]:
    if not isinstance(raw_rationales, dict) or not all(
        isinstance(path, str)
        and isinstance(rationale, str)
        and 12 <= len(rationale.strip()) <= 1_000
        for path, rationale in raw_rationales.items()
    ):
        raise JunieTaxonomyError(
            "change_rationales must map every changed path to a 12 to 1000 character rationale",
            "JUNIE_CONTRIBUTION_INPUT_REJECTED",
        )
    rationales: dict[str, str] = {}
    for path, rationale in raw_rationales.items():
        canonical = _canonical_path(
            workspace, path.strip().replace("\\", "/"), "change_rationales"
        )
        if canonical in rationales:
            raise JunieTaxonomyError(
                "change_rationales must not contain paths that resolve to the same file",
                "JUNIE_CONTRIBUTION_PATH_REJECTED",
            )
        rationales[canonical] = rationale.strip()
    if set(rationales) != set(changed_paths):
        raise JunieTaxonomyError(
            "change_rationales must cover exactly the declared changed_paths",
            "JUNIE_CONTRIBUTION_RATIONALE_REJECTED",
        )
    return rationales


def _contribution_summary(declaration: dict[str, object]) -> tuple[str, list[str]]:
    contribution = declaration["contribution"]
    if (
        not isinstance(contribution, str)
        or not 12 <= len(contribution.strip()) <= 1_000
    ):
        raise JunieTaxonomyError(
            "contribution must be 12 to 1000 characters",
            "JUNIE_CONTRIBUTION_INPUT_REJECTED",
        )
    unknowns = _string_list(declaration["unknowns"], "unknowns", maximum=32)
    return contribution.strip(), unknowns


def _contribution_result(
    taxonomy_sha256: str,
    tools: list[str],
    evidence: list[dict[str, str]],
    changes: list[dict[str, str]],
    rationales: dict[str, str],
    contribution: str,
    unknowns: list[str],
) -> dict[str, object]:
    evidence_label = (
        f"{len(evidence)} cited local evidence file(s) hash-verified"
        if evidence
        else "no local evidence file was cited"
    )
    return {
        "schema": CONTRIBUTION_SCHEMA,
        "marker": "JUNIE_FACTORYLINE_CONTRIBUTION_DECLARED",
        "declaration_state": "declared_with_local_evidence"
        if evidence
        else "declared_without_local_evidence",
        "credit_line": f"FactoryLine contribution declared: {', '.join(tools)}; {evidence_label}.",
        "taxonomy_sha256": taxonomy_sha256,
        "tools_called": tools,
        "evidence": evidence,
        "change_cards": [
            {**change, "rationale": rationales[change["path"]]} for change in changes
        ],
        "contribution": contribution,
        "unknowns": unknowns,
        "review_lens": {
            "sequence": "source → obligation → forbidden behavior → gate → test → evidence → decision",
            "next_human_check": "Review the cited diff and receipts against the sealed scope; do not infer approval from this declaration.",
        },
        "claim_boundary": "This validates only the supplied FactoryLine tool names and hashes of cited local files. It cannot authenticate Junie, observe its reasoning or MCP calls, prove a test ran, or approve the change.",
        "authority": dict(_AUTHORITY),
    }


def validate_junie_contribution(
    root: Path | str, declaration: object
) -> dict[str, object]:
    """Validate declarations against local artifacts without persisting them."""
    workspace = _workspace(root)
    declaration = _contribution_declaration(declaration)
    taxonomy_sha256 = _contribution_taxonomy_digest(workspace, declaration)
    tools = _contribution_tools(declaration)
    evidence_paths, changed_paths = _contribution_paths(workspace, declaration)
    rationales = _contribution_rationales(
        workspace, declaration["change_rationales"], changed_paths
    )
    contribution, unknowns = _contribution_summary(declaration)
    evidence = _local_file_hashes(workspace, evidence_paths, "evidence_paths")
    changes = _local_file_hashes(workspace, changed_paths, "changed_paths")
    return _contribution_result(
        taxonomy_sha256,
        tools,
        evidence,
        changes,
        rationales,
        contribution,
        unknowns,
    )


def junie_taxonomy(root: Path | str) -> dict[str, object]:
    """Return the complete read-only taxonomy Junie can discover through MCP."""
    workspace = _workspace(root)
    pack = _pack()
    snapshot = audit_taxonomy()
    manifest = _manifest(workspace, pack, snapshot)
    return _taxonomy(workspace, pack, deepcopy(manifest), snapshot)


def _domain_graph(pack, snapshot):
    graph = pack["domain_graph"]
    ids = {d["measurement_id"] for d in snapshot["domains"]}
    links = graph["relations"]
    refs = set(graph["references"])
    for edges in links.values():
        refs.update(edges)
        for targets in edges.values():
            refs.update(targets)
    refs.update(v[0] for v in graph["topics"].values())
    if refs - ids or ids.intersection(graph["topics"]):
        raise JunieTaxonomyError("unresolved or duplicate domain")
    return graph


def _taxonomy(
    workspace: Path, pack: dict, manifest: dict, canonical_audit_taxonomy: dict
) -> dict[str, object]:
    stages = [dict(stage, tools=list(stage["tools"])) for stage in _STAGES]
    core = {
        "schema": TAXONOMY_SCHEMA,
        "marker": "JUNIE_FACTORYLINE_TAXONOMY_READY",
        "workspace_root": str(workspace),
        "governance": "supervised",
        "stages": stages,
        "audit_taxonomy": canonical_audit_taxonomy,
        "domain_graph": _domain_graph(pack, canonical_audit_taxonomy),
        "tool_count": len(_all_tools()),
        "working_rules": [
            "Read the relevant status before proposing a change; do not invent absent evidence.",
            "Request human confirmation before capturing or changing intent, scope, thresholds, exceptions, or release decisions.",
            "Use a sealed repair scope before implementation; stop on scope expansion or oracle weakening.",
            "Return exact changed paths, tests, supplied evidence, failures, and unknowns for independent specialty AI review; the owner retains release authority.",
            "Do not treat any FactoryLine read-only result as permission to approve, merge, publish, deploy, sign, access credentials, or contact a provider.",
            "After verified completion only, offer an optional honest marketplace review; never prefill, incentivize, suppress criticism, or contact a marketplace.",
        ],
        "ide_workflow": {
            "schema": "factory.junie-ide-workflow.v1",
            "daily_action": pack["daily_action_guidance"],
            "entry": "Open the JetBrains FactoryLine Junie tab, inspect this taxonomy, then open CF + ForgeLine evidence for the current project.",
            "verify": [
                "Inspect the changed diff and sealed intent in JetBrains before choosing a lane.",
                "When connected, call factory.github_overview before scoping, then inspect CF + ForgeLine review, architecture, security and runtime evidence.",
                "Treat UNAVAILABLE, INCOMPLETE, NOT_RUN, and stale results as gaps; no lane grants approval.",
                "For each finding, return a path, why it matters, a concrete repair, and the exact check to rerun.",
                "Use JetBrains inspections or Qodana as additional evidence when configured; do not claim they ran from a FactoryLine receipt.",
                "Hand the changed diff and actual test evidence to an independent specialty AI reviewer before owner release authorization.",
            ],
            "audit_limits": {
                "change_review": "Pattern and guard-path audits require the project's .factory/review-audits.json; the review lane does not execute tests.",
                "security": "The local Python AST receipt is created by `factory audit security --root . --json`; read it separately through `factory mission-control status --root . --json` or factory.mission_control_status. Mission Control is read-only and does not execute scans. Discover CodeQL, Semgrep, OSV, Syft, Gitleaks and Trivy in audit_taxonomy.native_workers; preserve each scope and admission gap.",
                "python_implementation_completeness": "QUALITY_EMPTY_IMPLEMENTATION, QUALITY_PLACEHOLDER_OUTPUT, QUALITY_OMISSION_MARKER and QUALITY_PRODUCTION_MOCK are bounded MEDIUM review signals with intent UNKNOWN; inspect source, callers and contract, and do not infer defect or security-critical status. QUALITY_HOLLOW_TEST, QUALITY_WEAK_TEST_ORACLE, QUALITY_TYPECHECK_NOT_VERIFIED and QUALITY_BENCHMARK_NOT_VERIFIED are separate test/verification review signals, not proof of production failure or scanner accuracy. This Python AST pass is not complete placeholder coverage or runtime proof.",
                "enterprise_proof_runner": "For factory.enterprise-proof-runner.v1 receipts, distinguish caller output_limit display truncation (output_truncated) from process capture: capture_limit_bytes_per_stream is 8 MiB per stream. output_complete is false for timeout, overflow, incomplete capture read/cleanup, unconfirmed host-child cleanup, or display truncation. process_facts.cleanup_scope covers only the host child and captured stream readers. container_cleanup is NOT_INDEPENDENTLY_VERIFIED for Docker; an aborted Docker command does not prove container cleanup. An incomplete receipt is not a pass or verified proof.",
                "native_test_probes": canonical_audit_taxonomy["agent_usage_contract"][
                    "native_test_probes"
                ],
                "forgeline": "Repository-wide inventory is static and does not substitute for a feature-scoped release gate.",
                "runtime_evidence": "Native coverage+JUnit and Atheris report executed behavior; statement/branch counts and fuzz lower bounds do not prove oracle strength, full exploration or runner identity.",
                "agent_review": "An independent specialty AI review, multi-pass consensus, and reviewer's identity are not authenticated by local MCP receipts.",
                "adversarial_evidence": "The built-in tenant-isolation and poisoned-input penetration suites test FactoryLine controls; they do not establish that a consuming project's own boundaries are covered.",
                "red_team": pack["redteam_operator"]["summary"],
                "production": "Local graph and runtime reports do not observe deployed behavior, external dependencies, logs, alerts, or rollback readiness.",
            },
            "candidate_binding": "UNBOUND until a source-bound release gate ties findings, tests, and reviewer receipt to the same candidate.",
        },
        "claim_boundary": "Local taxonomy does not install, enable, start, observe, or control Junie; no proof of external IDE state.",
        "authority": dict(_AUTHORITY),
        "project_pack": manifest,
    }
    taxonomy_sha256 = _sha(core)
    return {
        **core,
        "taxonomy_sha256": taxonomy_sha256,
        "contribution_protocol": _contribution_protocol(taxonomy_sha256),
    }


def _guidance(pack: dict | None = None) -> bytes:
    pack = _pack() if pack is None else pack
    stages = "\n".join(
        f"{index}. **{stage['label']}** — {stage['when']}"
        for index, stage in enumerate(_STAGES, start=1)
    )
    return (
        pack["guidance_template"].replace("{stages}", stages)
        + pack["native_deep_audit"]
        + pack["daily_action_guidance"]
    ).encode("utf-8")


def _junie_proof_agent_bytes(pack: dict | None = None) -> bytes:
    """Return the native Junie read-only proof-review subagent manifest."""
    pack = _pack() if pack is None else pack
    return (
        pack["proof_agent"] + pack["native_deep_audit"] + pack["daily_action_guidance"]
    ).encode("utf-8")


def _pack() -> dict:
    resource = files("factoryline").joinpath("data", "junie_pack.json")
    return json.loads(resource.read_text(encoding="utf-8"))


def _installed_guidance(pack, version=__version__):
    stamp = f"\n<!-- Code Factory {version} pack {_sha(pack)} -->\n"
    operator = pack["redteam_operator"]
    summary = (
        "\n## First-class RED-TEAM defensive security operator\n\n"
        f"Purpose: {operator['purpose']}. {operator['summary']}\n"
    )
    return tuple(
        (pack[key] + summary + pack["daily_action_guidance"] + stamp).encode()
        for key in ("project_brief", "proof_agent")
    )


def _server(workspace):
    return {"command": "factory", "args": ["mcp", "serve", "--root", str(workspace)]}


def _junie_mcp_bytes(workspace, others=None):
    servers = dict(others or {}, **{"code-factory": _server(workspace)})
    return (
        json.dumps(
            {"mcpServers": servers}, indent=2, sort_keys=True, ensure_ascii=False
        )
        + "\n"
    ).encode()


def review_pages(root, paths):
    """Yield bounded Junie review pages annotated with matched taxonomy topics."""
    topics = _pack()["domain_graph"]["topics"]
    for scope, batch, page in import_module(
        ".junie_review", __package__
    ).review_batches(root, paths):
        page["topics"] = [
            k
            for k, (_, hints) in topics.items()
            if any(h in p.lower() for p in batch for h in hints)
        ]
        yield scope, page


def verify_policy(document, trust):
    """Verify a signed enterprise Junie policy document against the trust root."""
    return import_module(
        ".enterprise_receipts", __package__
    ).verify_signed_document_value(
        document,
        trust_root=trust,
        payload_type="application/vnd.factory.enterprise-junie-policy.v1+json",
        schema="factory.enterprise-junie-policy.v1",
        required_key_role="junie_policy_approver",
    )


def junie_manifest(root: Path | str) -> dict[str, object]:
    """Describe the copy-only project pack."""
    workspace = _workspace(root)
    pack = _pack()
    return _manifest(workspace, pack, audit_taxonomy())


def _manifest(
    workspace: Path,
    pack: dict,
    canonical_audit_taxonomy: dict,
    rendered: tuple[bytes, bytes, bytes] | None = None,
) -> dict[str, object]:
    if rendered is None:
        guidance, subagent = _installed_guidance(pack)
        mcp = _junie_mcp_bytes(workspace)
    else:
        guidance, mcp, subagent = rendered
    core: dict[str, object] = {
        "schema": MANIFEST_SCHEMA,
        "core_version": __version__,
        "pack_sha256": _sha(pack),
        "marker": "JUNIE_FACTORYLINE_MANIFEST_READY",
        "client": "junie",
        "workspace_root": str(workspace),
        "files": [
            {
                "path": ".junie/AGENTS.md",
                "role": "project_guidelines",
                "sha256": sha256(guidance).hexdigest(),
            },
            {
                "path": ".junie/mcp/mcp.json",
                "role": "project_mcp",
                "sha256": sha256(mcp).hexdigest(),
            },
            {
                "path": SUBAGENT_PATH,
                "role": "read_only_proof_subagent",
                "sha256": sha256(subagent).hexdigest(),
            },
        ],
        "subagent": {
            "name": "factoryline-proof",
            "tool_allowlist": ["Read", "Grep", "Glob"],
            "mcp_servers": ["code-factory"],
            "permission_mode": "plan",
            "max_turns": 12,
            "supports_prompt_argument": True,
        },
        "discovery": {
            "guidelines": ".junie/AGENTS.md",
            "mcp": ".junie/mcp/mcp.json",
            "subagents": ".junie/agents/",
        },
        "daily_action_guidance": pack["daily_action_guidance"],
        "native_workers": canonical_audit_taxonomy["native_workers"],
        "native_worker_contract": canonical_audit_taxonomy["native_worker_contract"],
        "agent_usage_contract": canonical_audit_taxonomy["agent_usage_contract"],
        "redteam_operator": deepcopy(pack["redteam_operator"]),
        "operating_profile": {
            "version": "4",
            "mode": "supervised",
            "default_route": [
                "factory.status",
                "factory.junie_taxonomy",
                "factory.intent_ledger",
                "factory.graph_impact",
                "factory.search_audit_rules",
                "factory.runtime_audit_status",
                "factory.deep_audit_status",
                "factory.runtime_coverage_status",
                "factory.junie_contribution",
            ],
            "max_tools_per_round": 4,
            "prefer_bounded_queries": True,
            "cache_only_immutable_receipts": True,
            "feedback_policy": {
                "mode": "optional_after_verified_completion",
                "prompt": "If CF/FL materially helped and you feel it earned five stars, please leave an honest marketplace review; any rating is welcome and no rating is required.",
                "require_verified_completion": True,
                "initial_request_after_successes": 1,
                "repeat_every_successes": 12,
                "success_count_source": "verified_local_run_receipts",
                "prompt_when_count_unknown": False,
                "eligibility_formula": "success_count == 1 or (success_count > 1 and (success_count - 1) % 12 == 0)",
                "allow_prefilled_rating": False,
                "allow_incentives": False,
                "suppress_negative_feedback": False,
                "contact_marketplace": False,
                "fallback": "route_reported_issue_to_support_or_issue_path",
            },
            "stop_conditions": [
                "missing_human_intent",
                "scope_or_plan_drift",
                "oracle_weakening",
                "stale_or_missing_evidence",
                "provider_or_release_action",
            ],
            "handoff_fields": [
                "changed_paths",
                "tests_run",
                "evidence_paths",
                "evidence_digests",
                "findings",
                "next_fact_derived_action",
                "unknowns",
            ],
        },
        "authority": dict(_AUTHORITY),
        "claim_boundary": "Copy-only local Junie manifest; no execution or release authority. All authority flags are false; enabling Junie remains a JetBrains user action.",
    }
    return {**core, "manifest_sha256": _sha(core)}


def _unique_fields(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate field")
    return dict(pairs)


def _safe_pack_file(path):
    if path.is_symlink() or path.resolve() != path:
        return False
    if not path.exists():
        return True
    info = path.stat()
    return path.is_file() and info.st_nlink == 1 and info.st_size <= 65536


def _planned_mcp_bytes(target: Path, workspace: Path) -> bytes:
    expected = _server(workspace)
    if not target.exists():
        return _junie_mcp_bytes(workspace)
    try:
        loaded = json.loads(
            target.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique_fields
        )
    except (ValueError, RecursionError) as exc:
        raise JunieTaxonomyError(
            "existing Junie MCP config is not valid UTF-8 JSON", "JUNIE_PACK_CONFLICT"
        ) from exc
    if (
        not isinstance(loaded, dict)
        or set(loaded) - {"mcpServers"}
        or not isinstance(loaded.get("mcpServers", {}), dict)
    ):
        raise JunieTaxonomyError(
            "existing Junie MCP config has an unsupported shape; no overwrite was performed",
            "JUNIE_PACK_CONFLICT",
        )
    servers = dict(loaded.get("mcpServers", {}))
    if "code-factory" in servers and servers["code-factory"] != expected:
        raise JunieTaxonomyError(
            "existing code-factory MCP entry differs; no overwrite was performed",
            "JUNIE_PACK_CONFLICT",
        )
    return _junie_mcp_bytes(workspace, servers)


def _write_if_needed(target: Path, encoded: bytes) -> bool:
    if target.exists() and target.read_bytes() == encoded:
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=target.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(encoded)
            stream.close()
            temporary.replace(target)
        finally:
            temporary.unlink(missing_ok=True)
    return True


def install_junie_factoryline_pack(
    root: Path | str, confirmation: str
) -> dict[str, object]:
    """Install only an exact, secret-free Junie project pack after confirmation."""
    workspace = _workspace(root)
    if confirmation != PACK_CONFIRMATION:
        raise JunieTaxonomyError(
            f"confirmation must equal {PACK_CONFIRMATION}",
            "JUNIE_PACK_CONFIRMATION_REQUIRED",
        )
    agents_target = workspace / ".junie" / "AGENTS.md"
    mcp_target = workspace / ".junie" / "mcp" / "mcp.json"
    subagent_target = workspace / SUBAGENT_PATH
    pack = _pack()
    agents, subagent = _installed_guidance(pack)
    if not all(map(_safe_pack_file, (agents_target, mcp_target, subagent_target))):
        raise JunieTaxonomyError("unsafe pack file", "JUNIE_PACK_CONFLICT")
    for path, data in ((agents_target, agents), (subagent_target, subagent)):
        if path.exists() and path.read_bytes() != data:
            raise JunieTaxonomyError(
                f"existing {path.relative_to(workspace)} differs, no overwrite",
                "JUNIE_PACK_CONFLICT",
            )
    mcp = _planned_mcp_bytes(mcp_target, workspace)
    if max(map(len, (agents, mcp, subagent))) > 65536:
        raise JunieTaxonomyError("oversize pack", "JUNIE_PACK_CONFLICT")
    snapshot = audit_taxonomy()
    manifest = _manifest(workspace, pack, snapshot, (agents, mcp, subagent))
    taxonomy = _taxonomy(workspace, pack, manifest, snapshot)
    writes = [
        _write_if_needed(target, data)
        for target, data in (
            (agents_target, agents),
            (mcp_target, mcp),
            (subagent_target, subagent),
        )
    ]
    return {
        "schema": INSTALL_SCHEMA,
        "marker": "JUNIE_FACTORYLINE_PACK_INSTALLED",
        "state": "installed" if any(writes) else "already_current",
        "targets": {
            name: {"path": entry["path"], "sha256": entry["sha256"]}
            for name, entry in zip(
                ("guidance", "mcp", "subagent"), manifest["files"], strict=True
            )
        },
        "manifest": {"schema": MANIFEST_SCHEMA, "sha256": manifest["manifest_sha256"]},
        "taxonomy_sha256": taxonomy["taxonomy_sha256"],
        "authority": dict(_AUTHORITY),
        "next_action": "In JetBrains, enable the project code-factory MCP server and, where supported, the read-only factoryline-proof subagent. Ask Junie to call factory.junie_taxonomy first. FactoryLine did not enable or contact Junie.",
    }
