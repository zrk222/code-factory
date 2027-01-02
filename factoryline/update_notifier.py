"""Read-only local update notifications for Code Factory clients."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


UPDATE_MANIFEST_SCHEMA = "factory.update-manifest.v1"
UPDATE_NOTICE_SCHEMA = "factory.update-notice.v1"
_VERSION = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:[-+][0-9A-Za-z.-]+)?$"
)


class UpdateNotifierError(ValueError):
    """Invalid or unverifiable local update metadata."""


def _version(value: object, field: str) -> tuple[int, int, int]:
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        raise UpdateNotifierError(f"{field} must be a semantic version like 0.46.7")
    parts = value.split("-", 1)[0].split("+", 1)[0].split(".")
    return tuple(int(part) for part in parts)  # type: ignore[return-value]


def _text(value: object, field: str, maximum: int = 300) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > maximum:
        raise UpdateNotifierError(f"{field} must be bounded text")
    return value.strip()


def _digest(value: object) -> str:
    return sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def validate_manifest(manifest: object) -> dict[str, Any]:
    """Validate a local release manifest without contacting a provider."""
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema") != UPDATE_MANIFEST_SCHEMA
    ):
        raise UpdateNotifierError(f"manifest must use {UPDATE_MANIFEST_SCHEMA}")
    channel = _text(manifest.get("channel", "stable"), "channel", 40)
    releases = manifest.get("releases")
    if not isinstance(releases, list) or not releases:
        raise UpdateNotifierError("manifest releases must be a non-empty list")
    normalized: list[dict[str, Any]] = []
    versions: dict[str, tuple[int, int, int]] = {}
    for release in releases:
        if not isinstance(release, dict):
            raise UpdateNotifierError("each release must be an object")
        version = _text(release.get("version"), "release.version", 40)
        if version in versions:
            raise UpdateNotifierError("release versions must be unique")
        versions[version] = _version(version, "release.version")
        normalized.append(
            {
                "version": version,
                "released_at": _text(
                    release.get("released_at"), "release.released_at", 80
                ),
                "summary": _text(release.get("summary"), "release.summary", 512),
            }
        )
    normalized.sort(key=lambda item: versions[item["version"]], reverse=True)
    return {
        "schema": UPDATE_MANIFEST_SCHEMA,
        "channel": channel,
        "releases": normalized,
    }


def check_for_update(
    installed_version: str, manifest: object, *, channel: str = "stable"
) -> dict[str, Any]:
    """Return a deterministic notice for the newest local release, if any."""
    installed = _text(installed_version, "installed_version", 40)
    installed_tuple = _version(installed, "installed_version")
    normalized = validate_manifest(manifest)
    if normalized["channel"] != channel:
        raise UpdateNotifierError("requested channel does not match manifest channel")
    latest = normalized["releases"][0]
    if _version(latest["version"], "release.version") <= installed_tuple:
        latest = None
    status = "UPDATE_AVAILABLE" if latest else "UP_TO_DATE"
    core = {
        "schema": UPDATE_NOTICE_SCHEMA,
        "marker": status,
        "channel": channel,
        "installed_version": installed,
        "latest_version": latest["version"] if latest else installed,
        "release": latest,
        "manifest_sha256": _digest(normalized),
        "authority": {
            "download": False,
            "install": False,
            "restart": False,
            "publish": False,
        },
        "claim_boundary": "Local manifest comparison only; no provider request, download, installation, restart, or release action ran.",
    }
    return {**core, "notice_sha256": _digest(core)}


def read_manifest(path: Path) -> dict[str, Any]:
    """Read and validate a JSON release manifest from a local path."""
    return validate_manifest(_read_json(path))


def check_manifest_file(
    installed_version: str, path: Path, *, channel: str = "stable"
) -> dict[str, Any]:
    """Load local metadata and perform a single validation for CLI and MCP."""
    return check_for_update(installed_version, _read_json(path), channel=channel)


def _read_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpdateNotifierError(f"unable to read update manifest: {exc}") from exc


def add_parser(sub: argparse._SubParsersAction) -> None:
    """Register the read-only local-manifest update command."""
    parser = sub.add_parser(
        "update",
        help="check a local release manifest for an update (update-check asks PyPI)",
    )
    parser.add_argument(
        "--manifest",
        default=".factory/update-manifest.json",
        help="local release JSON file (default: %(default)s)",
    )
    parser.add_argument("--installed-version")
    parser.add_argument("--channel", default="stable")
    parser.add_argument("--json", action="store_true")


def run(args: argparse.Namespace) -> int:
    """Compare the installed version with local release metadata."""
    from . import __version__

    interactive = not args.json and sys.stdout.isatty()
    try:
        notice = check_manifest_file(
            args.installed_version or __version__,
            Path(args.manifest),
            channel=args.channel,
        )
    except (UpdateNotifierError, OSError, ValueError) as exc:
        if interactive:
            print(f"UPDATE_CHECK_REFUSED  {exc}")
            print(
                "Use --manifest to select a local release JSON file. See factory update --help."
            )
            return 1
        print(
            json.dumps(
                {
                    "schema": "factory.update-notice-error.v1",
                    "marker": "UPDATE_CHECK_REFUSED",
                    "message": str(exc),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 1
    if interactive:
        print(
            f"{notice['marker']}  Installed {notice['installed_version']}  "
            f"Latest applicable {notice['latest_version']}  (local check only)"
        )
    else:
        print(
            json.dumps(notice, indent=2, sort_keys=True)
            if args.json
            else notice["marker"]
        )
    return 0


_AI_AGENTS = (
    "claude",
    "codex",
    "cursor",
    "copilot",
    "devin",
    "junie",
    "antigravity",
    "gemini",
    "aider",
)
_AI_BRANCH_PREFIXES = ("codex/", "claude/", "cursor/", "ai/", "agent/")
_AI_AGENT_RE = re.compile(
    r"(?<![a-z0-9])(" + "|".join(_AI_AGENTS) + r")(?![a-z0-9])", re.IGNORECASE
)
_TRAILER_RE = re.compile(
    r"^\s*(Co-Authored-By|Generated-By)\s*:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE
)


def _match_agents(text: str) -> list[str]:
    if not text:
        return []
    return sorted({m.group(1).lower() for m in _AI_AGENT_RE.finditer(text)})


def _trailer_signals(commit_message: str) -> tuple[set[str], list[str]]:
    agents: set[str] = set()
    signals: list[str] = []
    for match in _TRAILER_RE.finditer(commit_message or ""):
        key = (
            "Co-Authored-By"
            if match.group(1).lower().startswith("co")
            else "Generated-By"
        )
        found = _match_agents(match.group(2))
        if found:
            agents.update(found)
            tag = f"trailer:{key}"
            if tag not in signals:
                signals.append(tag)
    return agents, signals


def _branch_signals(branch: str) -> tuple[set[str], list[str]]:
    lowered = (branch or "").strip().lower()
    for prefix in _AI_BRANCH_PREFIXES:
        if lowered.startswith(prefix):
            agents = set(_match_agents(prefix.rstrip("/")))
            return agents, [f"branch:{prefix}"]
    return set(), []


def parse_author_provenance(
    *,
    commit_message: str = "",
    author_name: str = "",
    author_email: str = "",
    committer_name: str = "",
    committer_email: str = "",
    branch: str = "",
    env_agent: str = "",
) -> dict[str, Any]:
    """Deterministically classify commit/diff author provenance offline."""
    agents, signals = _trailer_signals(commit_message)
    author_blob = f"{author_name} {author_email}".strip()
    committer_blob = f"{committer_name} {committer_email}".strip()
    author_ai = _match_agents(author_blob)
    if author_ai:
        agents.update(author_ai)
        signals.append("author")
    committer_ai = _match_agents(committer_blob)
    if committer_ai:
        agents.update(committer_ai)
        signals.append("committer")
    br_agents, br_signals = _branch_signals(branch)
    agents.update(br_agents)
    signals.extend(br_signals)
    env_clean = (env_agent or "").strip().lower()
    if env_clean:
        env_found = _match_agents(env_clean)
        agents.update(env_found or [env_clean])
        signals.append("env:FACTORY_AUTHOR_AGENT")
    has_human_author = bool(author_blob) and not author_ai
    if not signals:
        kind = "human" if has_human_author else "unknown"
    elif has_human_author:
        kind = "mixed"
    else:
        kind = "ai_agent"
    return {
        "kind": kind,
        "agents": sorted(agents),
        "signals": list(dict.fromkeys(signals)),
    }


def _git_author_metadata(
    workspace: Path, revision: str
) -> tuple[str, str, str, str, str, str]:
    author_name = author_email = committer_name = committer_email = message = branch = (
        ""
    )
    if not workspace.is_dir():
        return (
            author_name,
            author_email,
            committer_name,
            committer_email,
            message,
            branch,
        )
    try:
        log = subprocess.run(
            ["git", "log", "-1", "--format=%an%x00%ae%x00%cn%x00%ce%x00%B", revision],
            cwd=workspace,
            capture_output=True,
            timeout=5,
            check=False,
        )
        if log.returncode == 0:
            parts = log.stdout.decode("utf-8", errors="replace").split("\0", 4)
            if len(parts) == 5:
                author_name, author_email, committer_name, committer_email, message = (
                    parts
                )
        br = subprocess.run(
            ["git", "symbolic-ref", "--short", "HEAD"],
            cwd=workspace,
            capture_output=True,
            timeout=5,
            check=False,
        )
        if br.returncode == 0:
            branch = br.stdout.decode("utf-8", errors="replace").strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return author_name, author_email, committer_name, committer_email, message, branch


def detect_author_provenance(
    root: Path | str,
    *,
    revision: str = "HEAD",
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Read-only offline Git & env inspection for receipt author_provenance."""
    workspace = Path(root).resolve()
    env_map = os.environ if env is None else env
    env_agent = str(env_map.get("FACTORY_AUTHOR_AGENT") or "")
    author_name, author_email, committer_name, committer_email, message, branch = (
        _git_author_metadata(workspace, revision)
    )
    return parse_author_provenance(
        commit_message=message,
        author_name=author_name,
        author_email=author_email,
        committer_name=committer_name,
        committer_email=committer_email,
        branch=branch,
        env_agent=env_agent,
    )


def requires_strict_ai_posture(
    provenance: dict[str, Any] | None, strict_ai_provenance: bool
) -> bool:
    """Pure monotonic hook for Spec 2: enforce strict AI posture when enabled."""
    return bool(
        strict_ai_provenance
        and isinstance(provenance, dict)
        and provenance.get("kind") in {"ai_agent", "mixed"}
    )
