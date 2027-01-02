"""CLI boundary for architecture, external evidence, journey, and efficiency."""

from __future__ import annotations

from abc import ABC, abstractmethod
from argparse import ArgumentParser, BooleanOptionalAction
import json
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any

from .protocol import _SCRIPT_LANGUAGE_SUFFIXES, cli_command as cli_command

from .failure_guidance import explain_failure


class CommandParser(ArgumentParser, ABC):
    """Parse errors that name the closest command or flag instead of all of them."""

    def parse_known_args(self, args=None, namespace=None):
        """Remember the raw arguments so a flag typo can be matched to its command."""
        self.factory_argv = list(sys.argv[1:] if args is None else args)
        return super().parse_known_args(args, namespace)

    @abstractmethod
    def render_error(self, message: str) -> str:
        """Provide a safe fallback for subclasses that cannot classify an error."""
        return f"{self.prog}: invalid arguments. Run with --help.\n"

    def error(self, message: str):
        """Print a short error with the closest command or flag, then exit with 2."""
        sys.stderr.write(self.render_error(message))
        raise SystemExit(2)


def explicit_root(argv: list[str], fallback: Path) -> Path:
    """Resolve the last explicit workspace without loading command parsers."""
    # Match argparse: the last explicit root before the option terminator wins.
    stop = argv.index("--") if "--" in argv else len(argv)
    for index in reversed(range(stop)):
        value = argv[index]
        if value == "--root" and index + 1 < stop:
            return (fallback / argv[index + 1]).resolve()
        if value.startswith("--root="):
            return (fallback / value.partition("=")[2]).resolve()
    return Path(fallback).resolve()


def _script_alias_suffix(entry, root: Path) -> str:
    """Check an in-tree alias without traversing it as another inventory path."""
    if not entry.is_symlink():
        raise ValueError(f"unsupported script inventory reparse point: {entry.name}")
    path = Path(entry.path)
    target = path.resolve(strict=True)
    if not target.is_relative_to(root):
        raise ValueError(f"script inventory link escapes the workspace: {entry.name}")
    return path.suffix.lower() if target.is_file() else ""


def _script_directory(current, root, ignored, entries, max_entries, deadline):
    children, suffixes = [], set()
    with os.scandir(current) as stream:
        for entry in stream:
            entries += 1
            if entries > max_entries:
                raise ValueError("script inventory entry limit exceeded")
            if time.monotonic() >= deadline:
                raise ValueError("script inventory deadline exceeded")
            if entry.name.lower() in ignored:
                continue
            attributes = entry.stat(follow_symlinks=False)
            if entry.is_symlink() or getattr(
                attributes, "st_file_attributes", 0
            ) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
                suffixes.add(_script_alias_suffix(entry, root))
            elif entry.is_dir(follow_symlinks=False):
                children.append(Path(entry.path))
            elif entry.is_file(follow_symlinks=False):
                suffixes.add(Path(entry.name).suffix.lower())
    return children, suffixes, entries


def project_script_inventory(
    root: Path,
    *,
    max_entries: int = 100_000,
    max_directories: int = 10_000,
    max_depth: int = 64,
    timeout: float = 5.0,
    diagnostics: dict[str, str] | None = None,
) -> tuple[set[str], list[Path], bool]:
    """Bound script discovery without traversing generated trees or links."""
    ignored = set(
        ".git .hg .svn .factory .venv venv node_modules vendor "
        "build dist coverage .next .nuxt .cache target".split()
    )
    scripts = set().union(*_SCRIPT_LANGUAGE_SUFFIXES.values())
    suffixes: set[str] = set()
    roots: list[Path] = []
    root = Path(root).resolve()
    pending = [(root, 0)]
    entries = directories = 0
    deadline = time.monotonic() + timeout
    try:
        while pending:
            current, depth = pending.pop()
            directories += 1
            if directories > max_directories:
                raise ValueError("script inventory directory limit exceeded")
            if depth > max_depth:
                raise ValueError("script inventory depth limit exceeded")
            if time.monotonic() >= deadline:
                raise ValueError("script inventory deadline exceeded")
            children, local_suffixes, entries = _script_directory(
                current, root, ignored, entries, max_entries, deadline
            )
            found = local_suffixes & scripts
            if found:
                suffixes.update(found)
                roots.append(current.resolve())
            pending.extend(
                (child, depth + 1) for child in sorted(children, reverse=True)
            )
        if time.monotonic() >= deadline:
            raise ValueError("script inventory deadline exceeded")
    except (OSError, RuntimeError, ValueError) as error:
        if diagnostics is not None:
            diagnostics.update(
                reason=(
                    str(error)
                    if isinstance(error, ValueError)
                    else type(error).__name__
                ),
                path=current.relative_to(root).as_posix(),
            )
        return suffixes, roots, False
    return suffixes, roots, True


def emit_version(as_json: bool) -> int:
    """Use the installed entry point's version and provenance paths."""
    if as_json:
        from .protocol import _emit_version

        return _emit_version(True)
    from . import __version__

    print(f"factory {__version__}")
    return 0


_APP_STACK_CHOICES = (
    "nextjs-fastapi-postgres",
    "react-fastapi-postgres",
    "react-fastapi-sqlite",
)


def add_app_parser(sub: Any) -> None:
    """Register app handoff and scaffolding commands."""
    s = sub.add_parser("app", help="Check an exported app or build from a PRD")
    app_sub = s.add_subparsers(dest="app_cmd", required=True)
    app_sub.add_parser("stacks", help="list supported deterministic starter stacks")
    h = app_sub.add_parser("handoff", help="check an export and connect a local editor")
    h.add_argument("path", nargs="?", default=".", help="trusted app folder")
    mode = h.add_mutually_exclusive_group()
    mode.add_argument(
        "--open", choices=("codex", "claude"), help="start with CF for this session"
    )
    mode.add_argument("--json", action="store_true")
    a_prd = app_sub.add_parser("from-prd", help="scaffold from a PRD markdown file")
    _add_scaffold_arguments(a_prd, "prd")
    a_prompt = app_sub.add_parser(
        "from-prompt", help="scaffold an app from a plain-English app idea"
    )
    _add_scaffold_arguments(a_prompt, "prompt")


def _add_scaffold_arguments(parser, positional: str) -> None:
    parser.add_argument(positional)
    parser.add_argument("--out", help="output directory; defaults to app slug")
    parser.add_argument("--name", help="app slug override")
    parser.add_argument(
        "--stack", default="nextjs-fastapi-postgres", choices=sorted(_APP_STACK_CHOICES)
    )
    parser.add_argument(
        "--purpose",
        default="auto",
        help="auto, developer, healthcare, fintech, marketplace, saas",
    )
    parser.add_argument("--json", action="store_true")


def add_integrations_parser(sub: Any) -> None:
    """Register integration commands without loading adapters."""
    _add_issues_parser(sub)
    share = sub.add_parser(
        "share",
        help="preview an anonymous local audit summary, or use --project for a public label",
    )
    for flag in ("--project", "--out-dir"):
        share.add_argument(flag, default=None)
    for flag in ("--anonymous", "--json"):
        share.add_argument(flag, action="store_true")
    share.add_argument("--root", default=".")
    share.add_argument(
        "--platform",
        choices="all x linkedin bluesky reddit markdown".split(),
        default="all",
    )
    muse = sub.add_parser("muse", help="verify signed connector reads")
    muse_sub = muse.add_subparsers(required=True, dest="muse_cmd")
    status = muse_sub.add_parser("status", aliases=["doctor"])
    prove = muse_sub.add_parser(
        "prove", help="verify independently pinned expected output"
    )
    for action in (status, prove):
        action.add_argument("--root", default=".")
        action.add_argument("--scope", required=True)
        action.add_argument("--scope-sha256", required=True)
        action.add_argument("--receipts", required=True)
        action.add_argument("--receipts-sha256", required=True)
        action.add_argument("--json", action="store_true")
    mcp = sub.add_parser("mcp", help="serve or inspect the local read-only MCP adapter")
    mcp_sub = mcp.add_subparsers(required=True, dest="mcp_cmd")
    mcp_status = mcp_sub.add_parser(
        "status", help="show the local read-only MCP boundary"
    )
    mcp_status.add_argument("--root", default=".")
    mcp_status.add_argument(
        "--readiness",
        action="store_true",
        help="read bounded worker and project proof readiness",
    )
    mcp_status.add_argument("--json", action="store_true")
    mcp_config = mcp_sub.add_parser(
        "config", help="render copy-only setup for a local stdio MCP client"
    )
    mcp_config.add_argument("--root", default=".")
    mcp_config.add_argument(
        "--client",
        choices="generic cursor opencode codex junie copilot devin blitzy mastra t3 antigravity claude jetbrains vscode deepseek muse".split(),
        default="generic",
    )
    mcp_config.add_argument("--json", action="store_true")
    mcp_install = mcp_sub.add_parser(
        "install", help="install one explicit, secret-free project MCP entry"
    )
    mcp_install.add_argument("--root", default=".")
    mcp_install.add_argument(
        "--client", choices="cursor junie copilot t3 antigravity".split(), required=True
    )
    mcp_install.add_argument(
        "--global",
        dest="global_install",
        action="store_true",
        help="antigravity: install for every workspace, with the server bound to --root",
    )
    mcp_install.add_argument("--t3-home", type=Path, help="explicit T3 data directory")
    mcp_install.add_argument(
        "--t3-project-id", help="limit the entry to this T3 project"
    )
    mcp_install.add_argument("--confirmation", required=True)
    mcp_install.add_argument("--json", action="store_true")
    mcp_request = mcp_sub.add_parser(
        "request", help="evaluate one self-contained stateless JSON-RPC request"
    )
    mcp_request.add_argument("request", help="workspace-relative JSON request file")
    mcp_request.add_argument("--root", default=".")
    mcp_request.add_argument("--json", action="store_true")
    mcp_serve = mcp_sub.add_parser(
        "serve", help="serve newline-delimited JSON-RPC over stdio"
    )
    mcp_serve.add_argument("--root", default=".")
    mcp_serve.add_argument(
        "--profile",
        choices=["full", "devin", "hollow", "antigravity"],
        default="full",
        help="hollow: only the hollow-test loop tools (hollow_status, mutant_diff, verify_fix); antigravity: full plus the pane",
    )
    mcp_hook = mcp_sub.add_parser("hook", help="answer one Antigravity hook on stdin")
    mcp_hook.add_argument("event", choices=["post-tool-use", "pre-invocation", "stop"])
    mcp_http = mcp_sub.add_parser(
        "serve-http", help="serve stateless MCP Streamable HTTP on loopback only"
    )
    mcp_http.add_argument("--root", default=".")
    mcp_http.add_argument("--port", type=int, default=8765)
    mcp_http.add_argument(
        "--token-env",
        default="FACTORY_MCP_HTTP_TOKEN",
        help="environment variable containing a local bearer token (minimum 24 characters)",
    )
    mcp_http.add_argument(
        "--auth-mode",
        choices=["local-token", "oidc"],
        default="local-token",
        help="use a local shared token or verify an OIDC JWT against pinned issuer, audience, and JWKS",
    )
    for name in ("issuer", "audience", "jwks-url", "tenant", "required-group"):
        env = "TENANT_ID" if name == "tenant" else name.replace("-", "_").upper()
        mcp_http.add_argument(f"--oidc-{name}-env", default=f"FACTORY_MCP_OIDC_{env}")
    mcp_http.add_argument(
        "--allow-origin",
        action="append",
        default=[],
        help="exact browser Origin to permit. Use PORT or {port} for the bound port on a loopback origin",
    )

    _add_junie_parser(sub)


def _add_junie_parser(sub):
    junie = sub.add_parser("junie", help="inspect or install the local Junie pack")
    commands = junie.add_subparsers(required=True, dest="junie_cmd")
    for name, text in (
        ("taxonomy", "show the progressive Junie taxonomy"),
        ("manifest", "preview the project pack"),
        ("playbook", "read the full local reference"),
        ("status", "check pack drift and optional organization policy"),
        ("review", "summarize up to 200 files in local review pages"),
        ("install", "install the project pack after exact confirmation"),
        ("contribution", "validate a local JSON contribution"),
    ):
        cmd = commands.add_parser(name, help=text)
        cmd.add_argument("--root", default=".")
        cmd.add_argument("--json", action="store_true")
        if name == "review":
            cmd.add_argument("--changed-paths", nargs="+", required=True)
        if name in {"install", "contribution"}:
            flag = "--confirmation" if name == "install" else "--declaration"
            cmd.add_argument(flag, required=True)
        if name == "status":
            cmd.add_argument("--policy", help="offline DSSE policy")
            cmd.add_argument("--trust-root", help="key registry outside the project")
            cmd.add_argument("--scope", help="project-relative policy scope")
            cmd.add_argument("--drift", action="store_true", help="exit 1 on drift")


def _add_issues_parser(sub):
    parser = sub.add_parser(
        "issues", help="import a ticket or review/send exact CF evidence"
    )
    parser.add_argument(
        "action",
        choices="connect status disconnect import draft publish sync manifest".split(),
    )
    parser.add_argument(
        "--connection", help="your local Linear connection name, for example work"
    )
    parser.add_argument(
        "--client-id",
        help="public Linear OAuth application ID (advanced/self-hosted setup)",
    )
    parser.add_argument("--root", default=".")
    parser.add_argument(
        "--expert-token",
        action="store_true",
        help="explicit advanced use of private environment credentials instead of a connection",
    )
    parser.add_argument("--provider", choices=["linear", "jira", "github"])
    parser.add_argument(
        "--web",
        action="store_true",
        help="Jira browser sign-in via installed Atlassian CLI, for connect and read-only import",
    )
    parser.add_argument("--issue", help="project issue key, for example APP-123")
    parser.add_argument("--site", default="", help="HTTPS Jira Cloud site (Jira only)")
    parser.add_argument(
        "--criterion",
        action="append",
        default=[],
        help="operator-reviewed acceptance criterion; repeat as needed",
    )
    parser.add_argument("--imported", help="workspace-relative imported issue JSON")
    parser.add_argument("--contract", help="existing workflow audit contract")
    parser.add_argument("--observations", help="existing workflow audit observations")
    parser.add_argument("--draft", help="workspace-relative exact comment draft")
    parser.add_argument(
        "--confirmation", help="publish:<draft sha256>; required for external write"
    )
    parser.add_argument("--json", action="store_true")
    parser.add_argument(
        "--enable-sync",
        action="store_true",
        help="request Linear issue write permission during connect",
    )
    parser.add_argument("--team", help="Linear team UUID for issue sync")
    parser.add_argument("--project", help="GitHub owner/repository or Jira project key")
    parser.add_argument(
        "--issue-type", help="Jira issue type ID for new tracked issues"
    )
    parser.add_argument("--python", help="trusted project interpreter for --test")
    parser.add_argument(
        "--completed-state",
        help="Linear completed state UUID or Jira transition ID into Done",
    )
    parser.add_argument(
        "--test",
        help="run First Proof on this trusted local pytest test instead of the static scan",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="allow this sync run to create or close issues in the chosen tracker",
    )


def _proof_inputs(parser, *, plan):
    if plan:
        parser.add_argument(
            "--plan", required=True, help="factory.agent_plan.v1 JSON path"
        )
    parser.add_argument("--root", default=".")
    parser.add_argument("--base", default="main")
    parser.add_argument(
        "--changed",
        action="append",
        default=[],
        help="workspace-relative changed path; repeat as needed",
    )


def add_github_parser(sub: Any) -> None:
    """Register GitHub context and advisory proof-review commands."""
    github = sub.add_parser(
        "github",
        help="read connected GitHub context or prepare evidence-bound advisory reviews",
    )
    github_sub = github.add_subparsers(required=True, dest="github_cmd")
    workflow_sync = github_sub.add_parser(
        "workflow-sync",
        help="read a connected GitHub issue/PR and persist its local workflow state; no dispatch",
    )
    queue = github_sub.add_parser(
        "queue", help="triage open PRs in one read-only query"
    )
    queue.add_argument("--repository", required=True, help="GitHub owner/repository")
    queue.add_argument("--json", action="store_true")
    workflow_sync.add_argument("--number", type=int, required=True)
    workflow_sync.add_argument(
        "--kind", choices=["issue", "pull_request"], default="issue"
    )
    history = github_sub.add_parser(
        "workflow-history",
        help="inspect persisted local transitions; no network or replay",
    )
    for command in workflow_sync, history:
        command.add_argument("--root", default=".")
        command.add_argument("--account", required=True, help="allowed GitHub login")
        command.add_argument(
            "--repository", required=True, help="allowed owner/repository"
        )
        command.add_argument("--json", action="store_true")
    history.add_argument("--source-key", required=True)
    history.add_argument("--after", type=int, default=0)
    history.add_argument("--limit", type=int, default=50)
    github_overview = github_sub.add_parser(
        "overview",
        help="read a bounded overview for this workspace's connected GitHub repository",
    )
    github_overview.add_argument("--root", default=".")
    github_overview.add_argument(
        "--limit", type=int, default=30, help="maximum rows per section (1-100)"
    )
    github_overview.add_argument("--json", action="store_true")
    babysit = github_sub.add_parser(
        "babysit", help="watch one pull request and report current-head readiness"
    )
    babysit.add_argument("number", type=int, help="pull request number")
    babysit.add_argument("--repository", required=True, help="GitHub owner/repository")
    babysit.add_argument(
        "--head-sha", required=True, help="expected pull request head SHA"
    )
    babysit.add_argument(
        "--until",
        choices=("ready", "green"),
        default="ready",
        help="wait for required checks and review, or for required checks only",
    )
    babysit.add_argument(
        "--timeout",
        type=int,
        default=3600,
        help="watch timeout in seconds (default: 3600)",
    )
    babysit.add_argument(
        "--t3", action="store_true", help="emit a handoff for the owning T3 thread"
    )
    babysit.add_argument("--json", action="store_true")

    github_proof_review = github_sub.add_parser(
        "proof-review",
        help="compile a Diff-to-Proof Review into an advisory Check/comment payload",
    )
    github_plan_proof = github_sub.add_parser(
        "plan-proof-review",
        help="compile Plan-to-Proof facts into one advisory Check/comment payload",
    )
    for parser in (github_proof_review, github_plan_proof):
        _proof_inputs(parser, plan=parser is github_plan_proof)
        parser.add_argument(
            "--head-sha",
            required=True,
            help="exact 40-character lowercase pull-request head SHA",
        )
        parser.add_argument(
            "--out-dir",
            help="explicit local directory for JSON and Markdown payload artifacts",
        )
        parser.add_argument("--json", action="store_true")
    github_policy_snapshot = github_sub.add_parser(
        "policy-snapshot",
        help="validate a supplied local GitHub policy snapshot without a network call",
    )
    github_policy_snapshot.add_argument(
        "snapshot", help="factory.github_policy_snapshot.v1 JSON path"
    )
    github_policy_snapshot.add_argument("--json", action="store_true")
    github_assurance = github_sub.add_parser(
        "assurance-dossier",
        help="join local proof review and supplied policy snapshots into merge evidence",
    )
    github_assurance.add_argument(
        "--proof-review", required=True, help="factory.github_proof_review.v1 JSON path"
    )
    github_assurance.add_argument(
        "--policy-snapshot",
        required=True,
        help="current factory.github_policy_snapshot.v1 JSON path",
    )
    github_assurance.add_argument(
        "--baseline-policy-snapshot",
        help="previous comparable policy snapshot JSON path",
    )
    github_assurance.add_argument(
        "--exception",
        action="append",
        default=[],
        help="named expiring exception JSON path; repeat as needed",
    )
    github_assurance.add_argument(
        "--out-dir",
        help="explicit local directory for dossier JSON, Markdown, and Mermaid artifacts",
    )
    github_assurance.add_argument(
        "--require-aligned",
        action="store_true",
        help="exit non-zero after writing when baseline or high drift needs human action",
    )
    github_assurance.add_argument("--json", action="store_true")
    add_github_wow_subparsers(github_sub)


def add_deep_audit_parser(sub: Any) -> None:
    """Register senior-audit commands without loading audit engines."""
    deep = sub.add_parser(
        "deep-audit",
        help="evaluate signed analyzer evidence or read local repair guidance; never release approval",
    )
    deep_sub = deep.add_subparsers(required=True, dest="deep_cmd")
    coordinator = deep_sub.add_parser(
        "coordinator",
        help="serve opt-in foreground signed audit requests over owned raw stdin",
    )
    coordinator.add_argument("--root", default=".")
    coordinator.add_argument("--session-nonce", required=True)
    coordinator.add_argument("--lease-seconds", type=int, default=300)
    blade = deep_sub.add_parser(
        "blade-structure", help="account for Blade expression spans and view references"
    )
    blade.add_argument("source", type=Path)
    blade.add_argument("--grammar-dir", type=Path, required=True)
    blade.add_argument(
        "--views-root",
        type=Path,
        help="trace literal includes and layouts within this directory",
    )
    blade.add_argument("--json", action="store_true")
    _add_deep_audit_execution_parsers(deep_sub)
    for action in ("evaluate", "status", "compare", "attestation"):
        command = deep_sub.add_parser(action)
        command.add_argument("--root", default=".")
        command.add_argument("--json", action="store_true")
        if action == "compare":
            command.add_argument("--before", required=True)
            command.add_argument("--after", required=True)
            command.add_argument("--before-attestation")
            command.add_argument("--after-attestation")
            command.add_argument("--trust-root")
            command.add_argument("--require-attestation", action="store_true")
            command.add_argument("--max-age-seconds", type=int, default=3600)
        if action == "attestation":
            command.add_argument("attestation")
            command.add_argument("--receipt", required=True)
            command.add_argument("--trust-root", required=True)
            command.add_argument("--max-age-seconds", type=int, default=3600)
        if action == "evaluate":
            command.add_argument("--plan", required=True)
            command.add_argument("--trust-root", required=True)
            command.add_argument("--trust-root-sha256", required=True)

    runtime = sub.add_parser(
        "runtime-audit", help="run or inspect six signed senior-engineering audit lanes"
    )
    runtime_sub = runtime.add_subparsers(required=True, dest="runtime_audit_cmd")
    diff = runtime_sub.add_parser(
        "mutation-diff", help="inspect unsigned historical local diff bytes"
    )
    diff.add_argument("capture")
    diff.add_argument("--root", default=".")
    diff.add_argument("--json", action="store_true")
    for action in ("inspect", "run"):
        command = runtime_sub.add_parser(
            action, help=f"{action} one signed runtime audit plan"
        )
        command.add_argument("plan")
        command.add_argument("--root", default=".")
        command.add_argument("--trust-root", required=True)
        command.add_argument("--trust-root-sha256", required=True)
        command.add_argument("--environment-sha256", required=True)
        command.add_argument(
            "--require-intake",
            action="store_true",
            help="require the signed plan to bind an authoritative intake-parameter envelope",
        )
        if action == "run":
            command.add_argument("--out", default=".factory/runtime-audits")
            command.add_argument(
                "--max-parallelism",
                type=int,
                default=1,
                choices=range(1, 9),
                metavar="1..8",
                help="bounded lane concurrency, allowed only by the signed execution policy",
            )
        command.add_argument("--json", action="store_true")
    status = runtime_sub.add_parser(
        "status", help="read the latest self-hash-verified local runtime audit receipt"
    )
    status.add_argument("--root", default=".")
    status.add_argument("--json", action="store_true")

    senior = sub.add_parser(
        "senior",
        help="independent evidence, real-defect benchmarks, and incremental scheduling",
    )
    senior_sub = senior.add_subparsers(required=True, dest="senior_cmd")
    attest = senior_sub.add_parser(
        "attest", help="verify one DSSE-signed independent execution attestation"
    )
    attest.add_argument("receipt")
    attest.add_argument("--trust-root", required=True)
    attest.add_argument("--candidate-sha256")
    attest.add_argument("--plan-sha256")
    attest.add_argument("--json", action="store_true")
    boundary = senior_sub.add_parser(
        "boundary", help="verify one DSSE-signed runtime-boundary attestation"
    )
    boundary.add_argument("receipt")
    boundary.add_argument("--trust-root", required=True)
    boundary.add_argument("--candidate-sha256")
    boundary.add_argument("--plan-sha256")
    boundary.add_argument("--environment-sha256")
    boundary.add_argument("--json", action="store_true")
    benchmark = senior_sub.add_parser(
        "benchmark", help="evaluate supplied defect benchmark or recall observations"
    )
    benchmark.add_argument("manifest")
    benchmark.add_argument(
        "--observations",
        required=True,
        help="Observation file or trusted Q9 model record",
    )
    benchmark.add_argument(
        "--confirmation-dir",
        metavar="DIR",
        help="Reconcile retained Q9 scores offline, including overlap and missing cases",
    )
    benchmark.add_argument("--out")
    benchmark.add_argument("--json", action="store_true")
    schedule = senior_sub.add_parser(
        "schedule", help="plan dependency-aware proof routing without executing gates"
    )
    schedule.add_argument("manifest")
    schedule.add_argument("--root", default=".")
    schedule.add_argument("--out")
    schedule.add_argument("--json", action="store_true")
    shadow = senior_sub.add_parser(
        "shadow", help="compare incremental and full plan obligations/findings"
    )
    shadow.add_argument("incremental")
    shadow.add_argument("full")
    shadow.add_argument("--out")
    shadow.add_argument("--json", action="store_true")
    replay = senior_sub.add_parser(
        "replay",
        help="reproduce one contract-bound candidate in a fresh process workspace",
    )
    replay.add_argument("manifest")
    replay.add_argument("--root", default=".")
    replay.add_argument(
        "--execute",
        action="store_true",
        help="run the declared argv; without this flag only validate the replay plan",
    )
    replay.add_argument("--out")
    replay.add_argument("--json", action="store_true")
    repair = senior_sub.add_parser(
        "repair", help="compare the original failure, repair, and negative controls"
    )
    repair.add_argument("manifest")
    repair.add_argument("--root", default=".")
    repair.add_argument(
        "--execute",
        action="store_true",
        help="run all declared replay legs; without this flag only validate the comparison",
    )
    repair.add_argument("--out")
    repair.add_argument("--json", action="store_true")
    reuse = senior_sub.add_parser(
        "reuse", help="explain exact proof reuse or the reason a gate must run"
    )
    reuse.add_argument("manifest")
    reuse.add_argument("--root", default=".")
    reuse.add_argument("--out")
    reuse.add_argument("--json", action="store_true")
    brief = senior_sub.add_parser(
        "brief", help="turn one failed receipt into an evidence-linked failure briefing"
    )
    brief.add_argument("receipt")
    brief.add_argument("--out")
    brief.add_argument("--json", action="store_true")
    live = senior_sub.add_parser(
        "live", help="give change-aware feedback and run only affected checks"
    )
    live.add_argument("manifest")
    live.add_argument("--root", default=".")
    live.add_argument(
        "--changed",
        action="append",
        help="override changed paths; repeat for multiple paths",
    )
    live.add_argument(
        "--execute",
        action="store_true",
        help="run affected checks in fresh temporary workspaces",
    )
    live.add_argument("--out")
    live.add_argument("--json", action="store_true")
    fix = senior_sub.add_parser(
        "fix",
        help="reproduce a failure, verify a repair, and challenge negative controls",
    )
    fix.add_argument("manifest")
    fix.add_argument("--root", default=".")
    fix.add_argument(
        "--execute",
        action="store_true",
        help="run all replay legs in fresh temporary workspaces",
    )
    fix.add_argument("--out")
    fix.add_argument("--json", action="store_true")
    fix.add_argument("--prior-attempt", action="append", default=[])
    fix.add_argument("--max-rounds", type=int, default=3)
    incident = senior_sub.add_parser(
        "incident", help="prepare an exposed incident regression packet"
    )
    incident.add_argument("manifest")
    incident.add_argument("--root", default=".")
    incident.add_argument("--out")
    incident.add_argument("--json", action="store_true")


def _add_deep_audit_execution_parsers(sub: Any) -> None:
    for action in tuple(
        "inventory scan progress cancel pause playback review repairs".split()
    ):
        parser = sub.add_parser(
            action, help=f"{action} explicit isolated deep-audit execution"
        )
        parser.add_argument("--root", default=".")
        parser.add_argument("--json", action="store_true")
        if action in {"progress", "cancel", "pause", "playback", "review", "repairs"}:
            parser.add_argument("--run-id", required=True)
        if action == "playback":
            parser.add_argument("--after", type=int, default=0)
            parser.add_argument("--limit", type=int, default=100)
        if action == "repairs":
            parser.add_argument("--before-run")
        if action == "scan":
            parser.add_argument("--manifest", required=True)
            parser.add_argument("--manifest-sha256", required=True)
            parser.add_argument("--authorization", required=True)
            parser.add_argument(
                "--request-file",
                help="bounded exact operator request under .factory/deep-runs/requests",
            )
            parser.add_argument("--resume")
            parser.add_argument(
                "--events",
                action="store_true",
                help="emit NDJSON progress and final result",
            )
        if action in {"scan", "review"}:
            parser.add_argument("--trust-root", required=True)
            parser.add_argument("--trust-root-sha256", required=True)
        if action == "review":
            parser.add_argument("--attestation", required=True)
            parser.add_argument("--invocation", required=True)


def add_parser(sub: Any) -> None:
    """Register the foundational proof and architecture command families."""
    version = sub.add_parser("version", help="show package provenance")
    version.add_argument("--json", action="store_true")
    architecture = sub.add_parser(
        "architecture", help="measure architecture debt and enforce growth budgets"
    )
    architecture_sub = architecture.add_subparsers(
        required=True, dest="architecture_cmd"
    )
    architecture_health = architecture_sub.add_parser(
        "health",
        help="report documentation, CLI, module-surface, and release-cadence health",
    )
    architecture_health.add_argument("--root", default=".")
    architecture_health.add_argument(
        "--policy", help="policy JSON; defaults to architecture-policy.json below root"
    )
    architecture_health.add_argument(
        "--strict",
        action="store_true",
        help="treat existing architecture debt as blocking",
    )
    architecture_health.add_argument("--json", action="store_true")

    external = sub.add_parser(
        "external", help="import and compare offline external runtime evidence"
    )
    external_sub = external.add_subparsers(required=True, dest="external_cmd")
    external_import = external_sub.add_parser(
        "import", help="verify one provider bundle and write an observed-only receipt"
    )
    external_import.add_argument(
        "bundle",
        help="workspace-contained factory.external-runtime-bundle.v1 JSON path",
    )
    external_import.add_argument("--root", default=".")
    external_import.add_argument(
        "--provider", required=True, help="declared adapter id, for example testsprite"
    )
    external_import.add_argument(
        "--out", help="receipt path below .factory/external-evidence/"
    )
    external_import.add_argument("--json", action="store_true")
    external_diff = external_sub.add_parser(
        "diff", help="compare two verified receipts without provider execution"
    )
    external_diff.add_argument("left", help="left receipt path")
    external_diff.add_argument("right", help="right receipt path")
    external_diff.add_argument("--root", default=".")
    external_diff.add_argument("--json", action="store_true")

    journey = sub.add_parser(
        "journey",
        help="prove runtime journeys, stateful workflows, failures, and bounded healing",
    )
    journey_sub = journey.add_subparsers(required=True, dest="journey_cmd")
    journey_reality = journey_sub.add_parser(
        "reality", help="compare declared and observed journey graphs without inference"
    )
    journey_reality.add_argument(
        "declaration", help="factory.journey-declaration.v1 JSON path"
    )
    journey_reality.add_argument(
        "observation", help="factory.journey-observation.v1 JSON path"
    )
    journey_reality.add_argument("--root", default=".")
    journey_reality.add_argument(
        "--out", help="receipt path below .factory/journey-proof/"
    )
    journey_reality.add_argument("--json", action="store_true")
    journey_capsule = journey_sub.add_parser(
        "capsule",
        help="bind a failed step and adjacent evidence into JSON and Markdown",
    )
    journey_capsule.add_argument(
        "input", help="factory.failure-capsule-input.v1 JSON path"
    )
    journey_capsule.add_argument("--root", default=".")
    journey_capsule.add_argument(
        "--out", help="receipt path below .factory/journey-proof/"
    )
    journey_capsule.add_argument("--json", action="store_true")
    journey_workflow = journey_sub.add_parser(
        "workflow-proof", help="prove state flow, cleanup, and idempotency"
    )
    journey_workflow.add_argument(
        "input", help="factory.stateful-workflow-input.v1 JSON path"
    )
    journey_workflow.add_argument("--root", default=".")
    journey_workflow.add_argument(
        "--out", help="receipt path below .factory/journey-proof/"
    )
    journey_workflow.add_argument("--json", action="store_true")
    journey_healing = journey_sub.add_parser(
        "heal-verify", help="challenge a repair under human or supervised-auto review"
    )
    journey_healing.add_argument(
        "input", help="factory.proof-gated-healing-input.v1 JSON path"
    )
    journey_healing.add_argument("--root", default=".")
    journey_healing.add_argument(
        "--out", help="receipt path below .factory/journey-proof/"
    )
    journey_healing.add_argument("--timeout-seconds", type=int, default=300)
    journey_healing.add_argument("--json", action="store_true")
    journey_status = journey_sub.add_parser(
        "status", help="read verified local Journey Proof receipts without execution"
    )
    journey_status.add_argument("--root", default=".")
    journey_status.add_argument("--json", action="store_true")
    journey_evaluate = journey_sub.add_parser(
        "evaluate-trace", help="evaluate a hash-bound local trace-evaluation request"
    )
    journey_evaluate.add_argument("request", help="trace-evaluation request JSON path")
    journey_evaluate.add_argument("--request-sha256", required=True)
    journey_evaluate.add_argument("--root", default=".")
    journey_evaluate.add_argument("--json", action="store_true")

    efficiency = sub.add_parser(
        "efficiency", help="compile and verify bounded, cacheable context packets"
    )
    efficiency_sub = efficiency.add_subparsers(dest="efficiency_cmd", required=True)
    efficiency_pack = efficiency_sub.add_parser(
        "pack", help="build a read-only bounded context packet"
    )
    efficiency_pack.add_argument(
        "--manifest", required=True, help="JSON request manifest"
    )
    efficiency_select = efficiency_sub.add_parser(
        "select", help="rank explicit task candidates and build progressive context"
    )
    efficiency_select.add_argument(
        "--manifest", required=True, help="bounded candidate-selection JSON manifest"
    )
    for parser in (efficiency_pack, efficiency_select):
        parser.add_argument("--root", default=".")
        parser.add_argument("--out", help="save the full verifiable packet")
        output = parser.add_mutually_exclusive_group()
        output.add_argument("--json", action="store_true")
        output.add_argument(
            "--brief", action="store_true", help="emit lean context JSON for a model"
        )
    efficiency_record = efficiency_sub.add_parser(
        "record", help="evaluate and store operator-supplied paired observations"
    )
    efficiency_record.add_argument(
        "--manifest", required=True, help="paired observation JSON"
    )
    efficiency_record.add_argument("--root", default=".")
    efficiency_record.add_argument("--json", action="store_true")
    efficiency_verify = efficiency_sub.add_parser(
        "verify", help="verify packet and source hashes"
    )
    efficiency_verify.add_argument("packet")
    efficiency_verify.add_argument("--root", default=".")
    efficiency_verify.add_argument("--json", action="store_true")
    efficiency_status = efficiency_sub.add_parser(
        "status", help="show bounded packet/cache metadata"
    )
    efficiency_status.add_argument("--root", default=".")
    efficiency_status.add_argument("--json", action="store_true")

    shard_build = efficiency_sub.add_parser(
        "shard-build", help="build an immutable source-bound context shard candidate"
    )
    shard_build.add_argument(
        "--manifest", required=True, help="bounded shard request JSON"
    )
    shard_build.add_argument("--root", default=".")
    shard_build.add_argument("--json", action="store_true")
    shard_validate = efficiency_sub.add_parser(
        "shard-validate", help="validate candidate provenance and freshness"
    )
    shard_validate.add_argument(
        "candidate", help="workspace-relative candidate JSON path"
    )
    shard_validate.add_argument(
        "--accepted", help="bounded workspace-relative accepted-shards JSON list"
    )
    shard_validate.add_argument("--root", default=".")
    shard_validate.add_argument("--json", action="store_true")
    shard_review = efficiency_sub.add_parser(
        "shard-review", help="record an explicit unauthenticated caller review"
    )
    shard_review.add_argument(
        "candidate", help="workspace-relative candidate JSON path"
    )
    shard_review.add_argument(
        "--decision", required=True, choices=("accept", "reject", "defer")
    )
    shard_review.add_argument("--reviewer-id", required=True)
    shard_review.add_argument("--review-basis", required=True)
    shard_review.add_argument("--root", default=".")
    shard_review.add_argument("--json", action="store_true")


def _architecture_summary(report: dict) -> str:
    metrics = report["metrics"]
    grades = metrics["modularity"]
    counts = "  ".join(f"{grade} {n}" for grade, n in grades["counts"].items())
    decision = report["decision"]
    if decision == "HEALTHY":
        full = metrics.get("at_capacity")
        decision = "AT LIMIT" if full else "WITHIN LIMITS"
        if grades["grade"] == "F":
            decision = "AT LIMIT (GRADE F)" if full else "DEGRADED (GRADE F)"
    lines = [
        f"Budget decision {decision}  |  Package grade {grades['grade']}",
        f"Module grades  {counts}",
    ]
    limits = report["policy"]["budgets"]
    ratio = metrics["d_module_ratio"]
    if ratio is not None and "max_d_module_ratio" in limits:
        lines.append(f"D or worse  {ratio:.2%} / {limits['max_d_module_ratio']:.2%}")
    for name in ("core_modules", "python_files", "cli_lines", "import_cycle"):
        actual = metrics.get("largest_import_cycle" if name == "import_cycle" else name)
        cap = limits.get("max_" + name)
        if actual is not None and cap is not None:
            suffix = "  AT LIMIT" if actual == cap else ""
            lines.append(f"{name}  {actual}/{cap}{suffix}")
    worst = sorted(
        grades["modules"].items(),
        key=lambda item: (item[1]["grade"], item[1]["lines"], item[0]),
        reverse=True,
    )
    for name, row in worst[:5]:
        if row["drivers"]:
            reasons = ", ".join(f"{k}={row[k]}" for k in row["drivers"])
            lines.append(f"  {row['grade']}  {name}  {reasons}")
    issues = report["regressions"] + report["baseline_debt"]
    lines.extend(row["message"] for row in issues)
    lines.append(report["next_action"])
    return "\n".join(lines)


def _run_architecture(args: Any) -> int:
    from .architecture_health import (
        ArchitectureHealthError,
        evaluate_architecture_health,
    )

    try:
        result = evaluate_architecture_health(
            Path(args.root),
            Path(args.policy) if args.policy else None,
            strict=args.strict,
        )
    except (
        ArchitectureHealthError,
        OSError,
        ValueError,
    ) as exc:
        error = {
            "schema": "factory.architecture-health-error.v1",
            "status": "failed",
            "code": getattr(exc, "code", "E_ARCHITECTURE_HEALTH"),
            "message": str(exc),
        }
        print(json.dumps(error, indent=2, sort_keys=True), file=sys.stderr)
        return 2
    text = (
        json.dumps(result, indent=2, sort_keys=True)
        if args.json
        else _architecture_summary(result)
    )
    print(text)
    if record := getattr(args, "record_brief", None):
        record(result, _architecture_summary(result) if args.json else text)
    return 1 if result.get("decision") == "BLOCKED" else 0


def _external_result(args: Any) -> dict[str, Any]:
    from .external_evidence import (
        diff_external_runtime_receipts,
        import_external_runtime_bundle,
    )

    if args.external_cmd == "import":
        return import_external_runtime_bundle(
            Path(args.root),
            Path(args.bundle),
            args.provider,
            Path(args.out) if args.out else None,
        )
    return diff_external_runtime_receipts(
        Path(args.root), Path(args.left), Path(args.right)
    )


def _run_external(args: Any) -> int:
    from .external_evidence import ExternalEvidenceError

    try:
        result = _external_result(args)
    except ExternalEvidenceError as exc:
        print(
            json.dumps(
                {
                    "schema": "factory.workflow_error.v1",
                    "status": "failed",
                    "code": exc.code,
                    "message": exc.message,
                    "marker": exc.code,
                    "failure": explain_failure(exc.code, exc.message),
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.external_cmd == "diff" and result.get("comparable") is not True:
        return 1
    return 0


def _journey_result(args: Any, root: Path) -> dict[str, Any]:
    from .journey_proof import (
        compile_reality_graph,
        create_failure_capsule,
        journey_proof_status,
        verify_proof_gated_healing,
        verify_stateful_workflow,
    )

    command = args.journey_cmd
    if command == "evaluate-trace":
        from .analysis_evidence import evaluate_spans_file

        return evaluate_spans_file(root, Path(args.request), args.request_sha256)
    output_path = getattr(args, "out", None)
    output = Path(output_path) if output_path else None
    if command == "reality":
        return compile_reality_graph(
            root, Path(args.declaration), Path(args.observation), output
        )
    if command == "capsule":
        return create_failure_capsule(root, Path(args.input), output)
    if command == "workflow-proof":
        return verify_stateful_workflow(root, Path(args.input), output)
    if command == "heal-verify":
        return verify_proof_gated_healing(
            root, Path(args.input), output, args.timeout_seconds
        )
    return journey_proof_status(root)


def _run_journey(args: Any) -> int:
    from .analysis_evidence import AnalysisEvidenceError
    from .journey_proof import JourneyProofError

    try:
        result = _journey_result(args, Path(args.root))
    except JourneyProofError as exc:
        print(
            json.dumps(
                {
                    "schema": "factory.workflow_error.v1",
                    "status": "failed",
                    "code": exc.code,
                    "message": str(exc),
                    "marker": exc.code,
                    "failure": explain_failure(exc.code, str(exc)),
                },
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 1
    except AnalysisEvidenceError as exc:
        print(
            json.dumps(
                {
                    "schema": "factory.trace-evaluation.error.v1",
                    "status": "BLOCKED",
                    "code": exc.code,
                    "message": str(exc),
                    "marker": exc.code,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.journey_cmd == "reality" and result.get("decision") != "matched":
        return 1
    if args.journey_cmd in {"workflow-proof", "heal-verify"} and result.get(
        "decision"
    ) not in {"passed", "admissible_for_human_review"}:
        return 1
    if args.journey_cmd == "evaluate-trace":
        state = result.get(
            "status", result.get("state", result.get("decision", result.get("verdict")))
        )
        if not isinstance(state, str) or state.upper() not in {
            "PASS",
            "PASSED",
            "SUCCESS",
        }:
            return 1
    return 0


def _efficiency_result(args: Any, root: Path) -> tuple[dict[str, Any], int]:
    from .context_efficiency import (
        build_context_packet,
        build_selected_context_packet,
        context_efficiency_status,
        record_context_experiment,
        verify_context_packet,
    )

    if args.efficiency_cmd in {"shard-build", "shard-validate", "shard-review"}:
        return _efficiency_shard_result(args, root)
    if args.efficiency_cmd in {"pack", "select", "record"}:
        with Path(args.manifest).open("rb") as stream:
            raw = stream.read(1_000_001)
        if len(raw) > 1_000_000:
            from .context_efficiency import ContextEfficiencyError

            raise ContextEfficiencyError("E_INPUT_BOUNDARY", "manifest exceeds 1 MB")
        manifest = json.loads(raw.decode("utf-8-sig"))
    if args.efficiency_cmd == "pack":
        return (
            build_context_packet(root, manifest, Path(args.out) if args.out else None),
            0,
        )
    if args.efficiency_cmd == "select":
        return (
            build_selected_context_packet(
                root, manifest, Path(args.out) if args.out else None
            ),
            0,
        )
    if args.efficiency_cmd == "record":
        return record_context_experiment(root, manifest), 0
    if args.efficiency_cmd == "verify":
        result = verify_context_packet(root, Path(args.packet))
        return result, 0 if result.get("valid") is True else 1
    return context_efficiency_status(root), 0


def _efficiency_shard_result(args: Any, root: Path) -> tuple[dict[str, Any], int]:
    from .context_efficiency import (
        MAX_SHARD_ARTIFACT_BYTES,
        ContextEfficiencyError,
        build_context_shard_candidate,
        review_context_shard_candidate,
        validate_context_shard_candidate,
    )

    if args.efficiency_cmd == "shard-build":
        raw, _ = _read_shard_cli_input(root, args.manifest, "manifest", 1_000_000)
        request = json.loads(raw.decode("utf-8-sig"))
        fields = {
            "schema",
            "packet_path",
            "shard_type",
            "claims",
            "retained_records",
            "expires_at",
        }
        if (
            not isinstance(request, dict)
            or set(request) != fields
            or request.get("schema") != "factory.context-shard-request.v1"
        ):
            raise ContextEfficiencyError(
                "E_SHARD_FIELDS",
                "manifest must use the exact context-shard request schema",
            )
        if not isinstance(request["packet_path"], str):
            raise ContextEfficiencyError(
                "E_SHARD_FIELDS", "packet_path must be workspace-relative"
            )
        if (
            not isinstance(request["shard_type"], str)
            or not isinstance(request["claims"], list)
            or not isinstance(request["retained_records"], dict)
            or not isinstance(request["expires_at"], str)
        ):
            raise ContextEfficiencyError(
                "E_SHARD_FIELDS", "manifest field types are invalid"
            )
        return build_context_shard_candidate(
            root,
            Path(request["packet_path"]),
            request["shard_type"],
            request["claims"],
            request["retained_records"],
            request["expires_at"],
        ), 0

    candidate_raw, relative = _read_shard_cli_input(
        root, args.candidate, "candidate path", MAX_SHARD_ARTIFACT_BYTES
    )
    candidate = json.loads(candidate_raw.decode("utf-8"))
    if not isinstance(candidate, dict):
        raise ContextEfficiencyError(
            "E_SHARD_FIELDS", "candidate artifact must be an object"
        )
    candidate["artifact_path"] = relative
    if args.efficiency_cmd == "shard-review":
        return (
            review_context_shard_candidate(
                root,
                candidate,
                args.decision,
                args.reviewer_id,
                args.review_basis,
            ),
            0,
        )
    accepted_shards = ()
    if args.accepted:
        accepted_raw, _ = _read_shard_cli_input(
            root, args.accepted, "accepted shards", 1_000_000
        )
        accepted_shards = json.loads(accepted_raw.decode("utf-8"))
        if not isinstance(accepted_shards, list):
            raise ContextEfficiencyError(
                "E_SHARD_FIELDS", "accepted shards input must be a JSON list"
            )
    result = validate_context_shard_candidate(
        root, relative, accepted_shards=accepted_shards
    )
    return result, 0 if result.get("valid") is True else 1


def _read_shard_cli_input(
    root: Path, raw_path: str, field: str, limit: int
) -> tuple[bytes, str]:
    """Read one regular, workspace-contained shard input without path disclosure."""
    from .context_efficiency import (
        ContextEfficiencyError,
        _has_reparse_ancestor,
        _read_bounded,
        _shard_relative_path,
    )

    path, relative = _shard_relative_path(root, raw_path, field)
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or _has_reparse_ancestor(path):
            raise ContextEfficiencyError(
                "E_PATH_INPUT", f"{field} must be a regular workspace file"
            )
        return _read_bounded(path, limit), relative
    except ContextEfficiencyError:
        raise
    except OSError as exc:
        raise ContextEfficiencyError(
            "E_PATH_INPUT", f"{field} cannot be read as a bounded workspace file"
        ) from exc


def _run_efficiency(args: Any) -> int:
    from .context_efficiency import ContextEfficiencyError

    try:
        root = Path(args.root)
        if args.efficiency_cmd in {"shard-build", "shard-validate", "shard-review"}:
            root = root.absolute()
        else:
            root = root.resolve()
        result, code = _efficiency_result(args, root)
    except (
        ContextEfficiencyError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        result = {
            "schema": "factory.context-efficiency-error.v1",
            "marker": "CONTEXT_EFFICIENCY_REFUSED",
            "code": getattr(exc, "code", "E_CONTEXT_INPUT"),
            "message": getattr(exc, "message", str(exc)),
        }
        code = 2
    _render_efficiency(result, code, args)
    return code


def _render_efficiency(result: dict[str, Any], code: int, args: Any) -> None:
    if code == 0 and args.efficiency_cmd in {"pack", "select"}:
        _render_packet(result, args)
    elif getattr(args, "json", False) or getattr(args, "brief", False):
        print(json.dumps(result, indent=2, sort_keys=True))
    elif code == 0:
        print(result.get("marker", result.get("state", "CONTEXT_EFFICIENCY_OK")))
        print(
            "authority   : bounded local context metadata only; no execution, approval, repair, release, publication, or credentials"
        )
    else:
        print(json.dumps(result, indent=2, sort_keys=True), file=sys.stderr)


def _context_brief(packet):
    """Keep evidence on disk and send each selected excerpt just once."""
    request, budget = packet["request"], packet["budget"]
    fields = ("path", "role", "why_selected", "inclusion", "omitted_bytes", "excerpt")
    return {
        "schema": "factory.context-brief.v1",
        "mission_id": request["mission_id"],
        "contract_digest": request["contract_digest"],
        "cache_path": packet["cache"]["path"],
        "candidate_count": (packet.get("selection") or {}).get(
            "candidate_count", len(packet["sources"])
        ),
        "decision": budget["decision"],
        "sources": [
            {key: row[key] for key in fields if key in row} for row in packet["sources"]
        ],
        "authority": packet["authority"],
    }


def _render_packet(packet, args):
    from .context_efficiency import _packet_bytes

    if args.json or args.brief:
        raw = _packet_bytes(_context_brief(packet) if args.brief else packet)
        if hasattr(sys.stdout, "buffer"):
            sys.stdout.buffer.write(raw)
        else:
            sys.stdout.write(raw.decode("utf-8"))
        return
    selected = len(packet["sources"])
    total = (packet.get("selection") or {}).get("candidate_count", selected)
    print(
        f"CONTEXT_EFFICIENCY_OK  {selected}/{total} sources selected, {packet['budget']['decision']}"
    )
    print("Read-only context. No execution or approval authority.")
    print(
        f'Verify cached original from the workspace root with factory efficiency verify "{packet["cache"]["path"]}"'
    )


def add_telemetry_parser(sub: Any) -> None:
    """Register the read-only telemetry inventory command."""
    telemetry = sub.add_parser(
        "telemetry", help="reconcile local receipts, runs, traces, and meter ledgers"
    )
    telemetry_sub = telemetry.add_subparsers(dest="telemetry_cmd", required=True)
    inventory = telemetry_sub.add_parser(
        "inventory", help="emit a privacy-safe reconciled inventory"
    )
    inventory.add_argument("--root", default=".")
    inventory.add_argument("--json", action="store_true")


def _run_telemetry(a: Any) -> int:
    """Emit the local inventory without execution, mutation, or publication authority."""
    from .telemetry import telemetry_inventory

    payload = telemetry_inventory(Path(a.root))
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def run(args: Any) -> int:
    """Dispatch one foundational command after parser selection."""
    if args.cmd == "telemetry":
        return _run_telemetry(args)
    if args.cmd == "architecture":
        return _run_architecture(args)
    if args.cmd == "external":
        return _run_external(args)
    if args.cmd == "journey":
        return _run_journey(args)
    return _run_efficiency(args)


def _doctor_cache_path() -> Path:
    return Path.home() / ".factoryline" / "cache" / "doctor-v1.json"


def _load_doctor_cache() -> dict:
    try:
        data = json.loads(_doctor_cache_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_doctor_cache(cache: dict) -> None:
    try:
        path = _doctor_cache_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cache, sort_keys=True), encoding="utf-8")
    except OSError:
        pass


def _doctor_module_fingerprint(module: Any, binary: str | None) -> str | None:
    if not module.installed or not binary:
        return None
    try:
        st = Path(binary).stat()
    except OSError:
        return None
    extra = ""
    if module.name == "forgeline":
        ts_suffixes, _, complete = project_script_inventory(Path.cwd())
        extra = f"|ts={sorted(ts_suffixes)}|ok={complete}|node_path={os.environ.get('NODE_PATH', '')}"
    from .contract import MODULES
    from .protocol import package_version

    pkg_ver = package_version(MODULES[module.name]["pip"])
    return f"{module.name}|{binary}|{st.st_size}|{st.st_mtime_ns}|{pkg_ver}{extra}"


def _doctor_probe_module(
    module: Any,
    binary: str | None,
    probe_help,
    workflow_canary,
    cache: dict | None,
    cache_out: dict | None,
) -> tuple[str | None, dict]:
    from concurrent.futures import ThreadPoolExecutor

    fp = _doctor_module_fingerprint(module, binary) if cache is not None else None
    cached = cache.get(module.name) if cache is not None and fp else None
    if isinstance(cached, dict) and cached.get("fingerprint") == fp:
        return cached.get("help_text"), dict(cached["workflow"])
    if module.installed and getattr(module, "cli_reachable", True):
        with ThreadPoolExecutor(max_workers=2) as pool:
            help_future = pool.submit(probe_help, module)
            workflow = workflow_canary(module)
            help_text = help_future.result()
    else:
        help_text, workflow = None, workflow_canary(module)
    if (
        cache_out is not None
        and fp
        and workflow.get("ok")
        and workflow.get("provenance_ok")
    ):
        cache_out[module.name] = {
            "fingerprint": fp,
            "help_text": help_text,
            "workflow": dict(workflow),
        }
    return help_text, workflow


def _run_canary_batch(suffixes: list[str], run_one, compiler_path, *, parallel: bool):
    if len(suffixes) > 1 and parallel:
        from .worker_budget import optimal_worker_count, ordered_work

        if any(s != "py" for s in suffixes):
            compiler_path()
        workers = max(1, optimal_worker_count("subprocess", items=len(suffixes), cap=8))
        return list(ordered_work(run_one, suffixes, workers, kind="subprocess"))
    return [run_one(s) for s in suffixes]


def _run_doctor_checks(
    mods: list, check_one, *, no_cache: bool, default_hooks: bool
) -> tuple[list, list]:
    use_cache = (
        not no_cache
        and default_hooks
        and not os.environ.get("PYTEST_CURRENT_TEST")
        and os.environ.get("FACTORY_DOCTOR_CACHE") != "0"
    )
    from .worker_budget import optimal_worker_count, ordered_work

    cache = _load_doctor_cache() if use_cache else None
    cache_out = dict(cache) if cache is not None else None
    workers = max(1, optimal_worker_count("subprocess", items=len(mods), cap=8))
    runner = (
        (lambda m: check_one(m, cache=cache, cache_out=cache_out))
        if cache is not None
        else check_one
    )
    results = list(ordered_work(runner, mods, workers, kind="subprocess"))
    if cache_out is not None and cache_out != cache:
        _save_doctor_cache(cache_out)
    return mods, results


def _print_doctor_module(module: Any, check: Any, workflow: dict, mark: str) -> None:
    version = check.version or "not installed"
    print(
        f"  [{mark:>12}]  {module.name:<10} {version:<10} requires >= {check.minimum}"
    )
    if check.missing_commands:
        print(f"                 missing commands: {', '.join(check.missing_commands)}")
    if workflow.get("version_mismatch"):
        print(
            f"                 version mismatch: {workflow.get('binary')} reports a different build "
            "than the installed package metadata"
        )
    if not workflow["ok"]:
        print(f"                 workflow: {workflow['reason']}")
        if workflow.get("remediation"):
            print(f"                 {workflow['remediation']}")
    elif not workflow.get("provenance_ok"):
        print("                 provenance: source identity is incomplete")


def _build_doctor_check_result(
    module: Any, binary: str | None, help_text: str | None, workflow: dict
) -> tuple[Any, dict]:
    from .contract import MODULES
    from .protocol import compatibility, package_version

    prov = workflow.get("provenance")
    reported = prov.get("version") if isinstance(prov, dict) else None
    reported = reported if isinstance(reported, str) else None
    meta = MODULES[module.name]
    check = compatibility(module.name, meta, help_text, reported_version=reported)
    meta_ver = package_version(meta["pip"])
    if check.installed and not check.cli_reachable:
        workflow["reason"] = "package installed but CLI entry point unavailable"
        workflow["remediation"] = (
            "Add the virtualenv bin/Scripts directory to PATH or repair its console script."
        )
    workflow["binary"] = binary
    workflow["version_mismatch"] = bool(reported and meta_ver and reported != meta_ver)
    return check, workflow


def _add_assemble_subparser(sub: Any) -> None:
    s = sub.add_parser("assemble", help="run the assembly line for a feature")
    s.add_argument(
        "--restart-failed",
        type=Path,
        metavar="ARCHIVED_CONTRACT",
        help="start a fresh sequence after a failed stage, preserving the old policy",
    )
    s.add_argument("feature")
    s.add_argument("--root", default=".")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument(
        "--release-contract",
        help="explicit release contract path to carry into stage receipts",
    )


_LAUNCH_STACKS = (
    "nextjs-fastapi-postgres",
    "react-fastapi-postgres",
    "react-fastapi-sqlite",
)


def add_launch_parser(sub: Any) -> None:
    """Register ``factory launch``."""
    launch = sub.add_parser(
        "launch", help="turn an app idea into a GitHub repo with a green first PR"
    )
    launch.add_argument("idea", help="plain-English app idea, in quotes")
    launch.add_argument(
        "--name", help="repository and folder name (default: from the idea)"
    )
    launch.add_argument(
        "--stack", default="react-fastapi-sqlite", choices=_LAUNCH_STACKS
    )
    launch.add_argument(
        "--out", default=".", help="folder to create the app in (default: here)"
    )
    launch.add_argument(
        "--public", action="store_true", help="create a public repo (default: private)"
    )
    launch.add_argument(
        "--yes", action="store_true", help="run the plan; without it nothing is created"
    )
    launch.add_argument("--json", action="store_true")


def add_github_wow_subparsers(github_sub: Any) -> None:
    """Register ``factory github redteam`` and ``factory github report-card``."""
    redteam = github_sub.add_parser(
        "redteam", help="red-team scoreboard for pull requests"
    )
    redteam_sub = redteam.add_subparsers(dest="redteam_cmd", required=True)
    run = redteam_sub.add_parser(
        "run", help="score one PR diff; optionally post the comment and check runs"
    )
    run.add_argument("--root", default=".")
    run.add_argument("--base", required=True, help="base commit SHA")
    run.add_argument("--head", required=True, help="head commit SHA")
    run.add_argument("--repo", required=True, help="owner/repository")
    run.add_argument("--pr", type=int, required=True)
    run.add_argument(
        "--first-proof", type=Path, help="factory first-proof --json output"
    )
    run.add_argument(
        "--scope", type=Path, help="factory change scope-check --json output"
    )
    for flag, text in (
        ("--blocking", "exit 1 when a lane fails"),
        ("--strict", "exit 1 when a lane that applies did not run"),
        ("--publish", "post the sticky comment and check runs with gh"),
    ):
        run.add_argument(flag, action="store_true", help=text)
    run.add_argument("--out", type=Path, help="also write the comment markdown here")
    run.add_argument("--json", action="store_true")
    run.add_argument(
        "--mcp-target",
        help="loopback/private URL of the running app for the RED-TEAM MCP lane",
    )
    run.add_argument(
        "--mcp-tool",
        action="append",
        help="RED-TEAM MCP tool to run (repeatable; default header_strike)",
    )
    run.add_argument(
        "--mcp-report",
        type=Path,
        help="saved RED-TEAM MCP report JSON (from --mcp-save)",
    )
    run.add_argument(
        "--mcp-save", type=Path, help="write the combined RED-TEAM MCP report here"
    )
    run.add_argument(
        "--mcp-wait-s",
        type=float,
        default=120.0,
        help="max seconds to wait for each MCP job",
    )
    redteam_sub.add_parser(
        "today", help="your open PRs ranked by red-team result (uses gh)"
    )

    card = github_sub.add_parser(
        "report-card", help="first-run report card for a launched app"
    )
    card.add_argument("--root", default=".")
    card.add_argument("--junit", type=Path)
    card.add_argument("--first-proof", type=Path)
    card.add_argument("--duration-s", type=int)
    card.add_argument("--run-url")
    card.add_argument("--repo", help="owner/repository (with --publish)")
    card.add_argument("--pr", type=int, help="pull request number (with --publish)")
    card.add_argument("--publish", action="store_true")
    card.add_argument("--out", type=Path)


def _home_parser(sub):
    s = sub.add_parser("home", help="show local code audit state and next action")
    s.add_argument("--root", default=".")
    s.add_argument("--schedule", help="schedule manifest")
    s.add_argument("--json", action="store_true")


def _doctor_parser(sub):
    s = sub.add_parser("doctor", help="show brick versions and command compatibility")
    s.add_argument("--strict", action="store_true")
    s.add_argument("--json", action="store_true")
    for flag, text in (
        ("--no-cache", "bypass doctor cache"),
        ("--brief", "emit compact deterministic JSON for agents and editors"),
        ("--probe-sinks", "verify paired offline source-to-sink cases"),
        ("--fix", "show the onboarding and policy hygiene plan (dry-run by default)"),
        ("--optimize-cpu", "show non-admin Windows CPU steps (dry-run by default)"),
        ("--apply", "with --fix or --optimize-cpu, apply the planned local changes"),
        ("--revert", "with --optimize-cpu, restore the saved Windows power plan"),
    ):
        s.add_argument(flag, action="store_true", help=text)
    s.add_argument("--root", default=".")
    s.add_argument("--worker-config", help="verify a signed Polyglot plan offline")
    s.add_argument(
        "--auto-repair",
        action=BooleanOptionalAction,
        help="verify safe process repairs by default, disable with --no-auto-repair",
    )
    for flag, text in (
        ("--janitor", "verify Janitor receipts"),
        ("--probe-scan", "run an isolated three-file scanner smoke test"),
        ("--online", "compare the installed version to PyPI"),
    ):
        s.add_argument(flag, action="store_true", help=text)
    mode = s.add_mutually_exclusive_group()
    hooks = ("install-hooks", "verify-hooks", "uninstall-hooks")
    for flag in (*hooks, "emit-ci", "emit-ide", "managed-hook"):
        mode.add_argument("--" + flag, action="store_true")


def _plan_parser(sub):
    plan = sub.add_parser(
        "plan", help="print the assembly pipeline or verify a human-approved agent plan"
    )
    plan_sub = plan.add_subparsers(dest="plan_cmd")
    plan_verify = plan_sub.add_parser(
        "verify",
        help="join an agent-plan envelope to local Diff-to-Proof facts without execution",
    )
    _proof_inputs(plan_verify, plan=True)
    plan_verify.add_argument(
        "--out-dir",
        help="explicit local directory for JSON, Markdown, and Mermaid review artifacts",
    )
    plan_verify.add_argument("--json", action="store_true")


COMMON_PARSERS = {
    "home": _home_parser,
    "doctor": _doctor_parser,
    "plan": _plan_parser,
    "assemble": _add_assemble_subparser,
}


def _check_options(sub: Any) -> None:
    check = sub.add_parser(
        "check",
        allow_abbrev=False,
        help="one bounded local verdict for staged files or a clean PR",
    )
    check.add_argument(
        "--run-bricks",
        action="store_true",
        help="run Assembly for approved, trusted --task missions before checking evidence",
    )
    check.add_argument(
        "--autopilot",
        metavar="FEATURE",
        help="run a feature mission and its gates with --since BASE --trust-tests",
    )
    check.add_argument("--restart-failed", metavar="ARCHIVED_CONTRACT")
    check.add_argument("--root", default=".")
    check.add_argument(
        "--recheck-repair",
        type=Path,
        metavar="RECEIPT",
        help="verify an applied test patch against its pinned prior check",
    )
    check.add_argument(
        "--prior-sha256", help="previous check receipt_sha256 from trusted storage"
    )
    check.add_argument(
        "--turbo",
        action="store_true",
        help="prewarm mixed staged changes with --watch --json",
    )
    check.add_argument(
        "--watch",
        action="store_true",
        help="reuse one staged worker via prepare/check/quit lines on stdin; requires --json",
    )
    check.add_argument(
        "--feature",
        help="also verify this assembly feature against current local evidence",
    )
    check.add_argument(
        "--physical-matrix",
        type=Path,
        help="require physical iOS and Android evidence for this commit",
    )
    check.add_argument(
        "--billing-policy-sha256",
        help="trusted exemption digest for the explicit or detected physical matrix",
    )
    check.add_argument(
        "--check-deps",
        action="store_true",
        help="allow package names and versions to be checked with OSV on a clean revision",
    )
    check.add_argument(
        "--heal-receipt",
        type=Path,
        help="approved Journey heal-verify receipt for the current Git patch",
    )
    check.add_argument(
        "--heal-sha256", help="trusted SHA-256 of the full Journey receipt file"
    )
    manifests = check.add_mutually_exclusive_group()
    manifests.add_argument(
        "--native-manifest", help="reviewed native mutation on the changed paths"
    )
    manifests.add_argument(
        "--typescript-manifest",
        help="reviewed JavaScript or TypeScript mutation on the changed paths",
    )
    workers = check.add_mutually_exclusive_group()
    workers.add_argument(
        "--worker-config", help="use local signed native workers on a clean PR revision"
    )
    workers.add_argument(
        "--deep",
        dest="worker_config",
        action="store_const",
        const=".factory/native-worker-config.json",
        help="run signed workers from .factory/native-worker-config.json with --since BASE",
    )
    check.add_argument(
        "--task",
        choices=("feature", "fix", "debug", "refactor", "dependency"),
        help="require an explicit maintenance mission and its change evidence",
    )
    check.add_argument(
        "--incident", type=Path, help="pinned sanitized production regression record"
    )
    check.add_argument("--incident-sha256", help="externally retained incident digest")
    check.add_argument(
        "--repair-oracle",
        type=Path,
        metavar="PATH",
        help="try one test-only assertion in a disposable copy using sealed expected results",
    )
    check.add_argument(
        "--intent-sha256", help="independently retained Oracle contract digest"
    )
    check.add_argument(
        "--python",
        type=Path,
        metavar="PATH",
        help="project interpreter with pytest (requires --trust-tests)",
    )
    scope = check.add_mutually_exclusive_group()
    scope.add_argument("--solo", action="store_true", help="check staged files offline")
    scope.add_argument("--team", action="store_true", help="strict PR on origin/main")
    scope.add_argument("--staged", action="store_true", help="check the index offline")
    check.add_argument("--reject-hollow", action="store_true", help="reject hollow")
    scope.add_argument(
        "--since",
        metavar="BASE",
        help="scan changed Git blobs since BASE on a clean checkout (--strict scans the workspace)",
    )
    check.add_argument(
        "--trust-tests",
        action="store_true",
        help="allow First Proof to execute project tests with your permissions",
    )
    check.add_argument(
        "--strict", action="store_true", help="block on incomplete requested checks"
    )
    check.add_argument(
        "--require-complete",
        action="store_true",
        help="block unless the full scan passes, even on staged files",
    )
    check.add_argument(
        "--agent",
        action="store_true",
        help="require a sealed HSF harness, agent contract, complete coverage and a caught mutation",
    )
    check.add_argument(
        "--budget",
        "--budget-seconds",
        type=int,
        help="shared deadline in seconds (staged 10–90, PR 90, Team 270 by default, maximum 270 for Team or 300 otherwise)",
    )
    check.add_argument(
        "--explain", action="store_true", help="show the per-lane verdict and evidence"
    )
    for key, meaning in (
        ("receipt", "imported local audit receipt"),
        ("sha256", "expected receipt digest"),
        ("project", "expected project ID"),
        ("test", "expected audit ID"),
        ("environment", "expected environment fingerprint"),
    ):
        check.add_argument(
            "--redteam-" + key, help=meaning + " for an offline PR review"
        )
    check.add_argument("--json", action="store_true")
    check.add_argument("--diff", action="store_true", help="run every diff lane")
    check.add_argument(
        "--lanes",
        help="diff lanes or units to run (lint = lint,format,types; "
        "hollow = coverage,mutation,oracles; security = semgrep,fast-checks)",
    )
    check.add_argument(
        "--skip",
        help="lanes or units to leave out; factory.toml [check] lanes/skip set the team default",
    )
    check.add_argument("--install-hooks", action="store_true", help="add Lefthook jobs")
    check.add_argument("--receipt", help="also write the lane result to this path")


def _doctor_failures(checks: list) -> list:
    return [
        check
        for check, workflow in checks
        if not check.ok or not workflow["ok"] or not workflow.get("provenance_ok")
    ]
