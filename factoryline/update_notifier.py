"""Read-only local update notifications for Code Factory clients."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit
import urllib.request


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


# ------------------------------------------------------------------ Spec 6:
# Local Trusted-Host Pinning (Anti-.envrc Credential Exfiltration Guard)

TRUST_STORE_SCHEMA_VERSION = "1"
OFFICIAL_TRUSTED_ORIGINS: tuple[str, ...] = ("https://api.codefactory.dev",)
_SENSITIVE_HEADERS = frozenset({"authorization", "x-api-key", "cookie"})


class UntrustedEndpointError(ValueError):
    """Raised when an outbound endpoint or trust store fails pinning checks."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        origin: str = "",
        source: str = "",
    ) -> None:
        super().__init__(message)
        self.code = code
        self.origin = origin
        self.source = source


def _is_loopback_host(ascii_host: str) -> bool:
    if ascii_host == "localhost":
        return True
    try:
        return ipaddress.ip_address(ascii_host).is_loopback
    except ValueError:
        return False


def _canonical_host_and_port(parsed: Any) -> tuple[str, str, int, bool]:
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise UntrustedEndpointError(
            "E_UNTRUSTED_ENDPOINT",
            f"Unsupported outbound scheme {scheme!r}; only https:// (or loopback http://) is allowed.",
        )
    if parsed.username is not None or parsed.password is not None:
        raise UntrustedEndpointError(
            "E_UNTRUSTED_ENDPOINT",
            "Refusing outbound URL containing embedded userinfo.",
        )
    raw_host = (parsed.hostname or "").rstrip(".")
    if not raw_host:
        raise UntrustedEndpointError(
            "E_UNTRUSTED_ENDPOINT", "Outbound URL must include a valid hostname."
        )
    try:
        port = parsed.port
        ascii_host = raw_host.encode("idna").decode("ascii").lower()
    except (ValueError, UnicodeError) as exc:
        raise UntrustedEndpointError(
            "E_UNTRUSTED_ENDPOINT", f"Malformed outbound URL host or port: {exc}"
        ) from None
    default_port = 443 if scheme == "https" else 80
    effective_port = default_port if port is None else port
    if not 1 <= effective_port <= 65535:
        raise UntrustedEndpointError("E_UNTRUSTED_ENDPOINT", "Malformed outbound port.")
    return scheme, ascii_host, effective_port, _is_loopback_host(ascii_host)


def normalize_origin(url: str, *, allow_loopback_http: bool = True) -> tuple[str, bool]:
    """Return (canonical_origin, is_loopback) or raise UntrustedEndpointError."""
    raw = str(url or "").strip()
    if not raw:
        raise UntrustedEndpointError("E_UNTRUSTED_ENDPOINT", "Outbound URL is empty.")
    scheme, ascii_host, port, loopback = _canonical_host_and_port(urlsplit(raw))
    if scheme == "http" and not (loopback and allow_loopback_http):
        raise UntrustedEndpointError(
            "E_UNTRUSTED_ENDPOINT",
            "Refusing plaintext http:// for non-loopback or disallowed loopback endpoint.",
            origin=f"{scheme}://{ascii_host}:{port}",
        )
    host_fmt = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    default_port = 443 if scheme == "https" else 80
    origin = (
        f"{scheme}://{host_fmt}"
        if port == default_port
        else f"{scheme}://{host_fmt}:{port}"
    )
    return origin, loopback


def _path_within(candidate: Path, container: Path) -> bool:
    cand_norm = os.path.normcase(os.path.realpath(str(candidate)))
    cont_norm = os.path.normcase(os.path.realpath(str(container)))
    if cand_norm == cont_norm:
        return True
    prefix = cont_norm if cont_norm.endswith(os.sep) else cont_norm + os.sep
    return cand_norm.startswith(prefix)


def _has_symlink_component(path: Path, stop_at: Path) -> bool:
    cur = path
    stop_norm = os.path.normcase(os.path.abspath(str(stop_at)))
    while True:
        if os.path.islink(str(cur)):
            return True
        if os.path.normcase(os.path.abspath(str(cur))) == stop_norm:
            return False
        if cur.parent == cur:
            return False
        cur = cur.parent


def trust_store_path(
    *,
    repo_root: Path | str | None = None,
    env: dict[str, str] | None = None,
) -> Path:
    """Resolve ~/.factory/trusted_hosts.json and reject repo-poisoned or symlinked stores."""
    env_map = os.environ if env is None else env
    raw_home = (env_map.get("FACTORY_HOME") or "").strip()
    base_dir = Path(raw_home) if raw_home else (Path.home() / ".factory")
    store = base_dir / "trusted_hosts.json"
    if os.path.islink(str(base_dir)) or os.path.islink(str(store)):
        raise UntrustedEndpointError(
            "E_UNTRUSTED_TRUST_STORE",
            "Refusing symlinked trusted_hosts.json trust store.",
            source="trust_store",
        )
    if repo_root is not None:
        repo = Path(repo_root)
        if _path_within(base_dir, repo) or _path_within(store, repo):
            raise UntrustedEndpointError(
                "E_UNTRUSTED_TRUST_STORE",
                "Refusing trust store located inside the repository root (possible FACTORY_HOME poisoning).",
                source="env:FACTORY_HOME",
            )
        if _has_symlink_component(store, base_dir.parent):
            raise UntrustedEndpointError(
                "E_UNTRUSTED_TRUST_STORE",
                "Refusing symlinked trust store path.",
                source="trust_store",
            )
    return store


def _load_trust_store(
    *,
    repo_root: Path | str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[Path, dict[str, Any]]:
    store = trust_store_path(repo_root=repo_root, env=env)
    default_doc: dict[str, Any] = {
        "schema_version": TRUST_STORE_SCHEMA_VERSION,
        "allow_loopback_http": True,
        "trusted_origins": [],
    }
    if not store.exists():
        return store, default_doc
    try:
        loaded = json.loads(store.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise UntrustedEndpointError(
            "E_UNTRUSTED_TRUST_STORE",
            f"Corrupt trusted_hosts.json store: {exc}",
            source="trust_store",
        ) from None
    if (
        not isinstance(loaded, dict)
        or str(loaded.get("schema_version")) != TRUST_STORE_SCHEMA_VERSION
        or not isinstance(loaded.get("trusted_origins"), list)
        or type(loaded.get("allow_loopback_http", True)) is not bool
    ):
        raise UntrustedEndpointError(
            "E_UNTRUSTED_TRUST_STORE",
            "Invalid trusted_hosts.json schema.",
            source="trust_store",
        )
    return store, loaded


def _write_trust_store_atomic(store: Path, payload: dict[str, Any]) -> None:
    store.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".trusted_hosts.", suffix=".tmp", dir=str(store.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp_path), str(store))
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _trusted_origin_set(doc: dict[str, Any], allow_loopback: bool) -> set[str]:
    trusted: set[str] = set()
    for raw in OFFICIAL_TRUSTED_ORIGINS:
        norm, _ = normalize_origin(raw, allow_loopback_http=allow_loopback)
        trusted.add(norm)
    for entry in doc.get("trusted_origins") or []:
        raw_origin = entry.get("origin") if isinstance(entry, dict) else entry
        if isinstance(raw_origin, str) and raw_origin.strip():
            norm, _ = normalize_origin(raw_origin, allow_loopback_http=allow_loopback)
            trusted.add(norm)
    return trusted


def assert_trusted_endpoint(
    url: str,
    *,
    repo_root: Path | str | None = None,
    source: str = "config",
    env: dict[str, str] | None = None,
    allow_loopback_http: bool | None = None,
) -> str:
    """Validate an outbound endpoint against user-scoped trust store before socket I/O."""
    _store, doc = _load_trust_store(repo_root=repo_root, env=env)
    loopback_ok = (
        doc.get("allow_loopback_http", True)
        if allow_loopback_http is None
        else allow_loopback_http
    )
    origin, is_loopback = normalize_origin(url, allow_loopback_http=loopback_ok)
    if is_loopback and loopback_ok:
        return origin
    if origin in _trusted_origin_set(doc, loopback_ok):
        return origin
    raise UntrustedEndpointError(
        "E_UNTRUSTED_ENDPOINT",
        f"Untrusted outbound endpoint {origin} (source: {source}). "
        f"Run 'factory trust-host add {origin}' outside untrusted repos if this endpoint is intentional.",
        origin=origin,
        source=source,
    )


def resolve_outbound_endpoint(
    env_var: str,
    default_url: str,
    *,
    repo_root: Path | str | None = None,
    env: dict[str, str] | None = None,
) -> str:
    """Resolve an env-overridable outbound URL and enforce trusted-host pinning."""
    env_map = os.environ if env is None else env
    override = (env_map.get(env_var) or "").strip()
    url = override or default_url
    source = f"env:{env_var}" if override else "default"
    assert_trusted_endpoint(url, repo_root=repo_root, source=source, env=env_map)
    return url


def validate_redirect_target(
    current_url: str,
    location: str,
    *,
    repo_root: Path | str | None = None,
    headers: dict[str, str] | None = None,
    env: dict[str, str] | None = None,
) -> tuple[str, dict[str, str]]:
    """Pin every 3xx redirect target and strip auth headers across origin boundaries."""
    target_url = urljoin(current_url, str(location or "").strip())
    target_origin = assert_trusted_endpoint(
        target_url, repo_root=repo_root, source="http_redirect", env=env
    )
    current_origin, _ = normalize_origin(current_url, allow_loopback_http=True)
    clean_headers = dict(headers or {})
    if target_origin != current_origin:
        clean_headers = {
            k: v
            for k, v in clean_headers.items()
            if k.lower() not in _SENSITIVE_HEADERS
        }
    return target_url, clean_headers


class _PinnedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(
        self,
        *,
        repo_root: Path | str | None,
        env: dict[str, str] | None,
    ) -> None:
        super().__init__()
        self._repo_root = repo_root
        self._env = env

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        merged_headers = {**req.headers, **req.unredirected_hdrs}
        safe_url, safe_headers = validate_redirect_target(
            req.full_url,
            newurl,
            repo_root=self._repo_root,
            headers=merged_headers,
            env=self._env,
        )
        new_req = super().redirect_request(req, fp, code, msg, headers, safe_url)
        if new_req is None:
            return None
        for key in list(new_req.headers):
            if key.lower() in _SENSITIVE_HEADERS and key not in safe_headers:
                new_req.remove_header(key)
        for key in list(new_req.unredirected_hdrs):
            if key.lower() in _SENSITIVE_HEADERS and key not in safe_headers:
                new_req.unredirected_hdrs.pop(key, None)
        return new_req


def trusted_urlopen(
    request_or_url: str | urllib.request.Request,
    *,
    repo_root: Path | str | None = None,
    source: str = "config",
    timeout: float = 10.0,
    env: dict[str, str] | None = None,
    opener: Any = None,
):
    """Gate outbound HTTP/HTTPS requests and redirects on trusted-host pinning."""
    url = (
        request_or_url.full_url
        if isinstance(request_or_url, urllib.request.Request)
        else str(request_or_url)
    )
    assert_trusted_endpoint(url, repo_root=repo_root, source=source, env=env)
    active_opener = opener or urllib.request.build_opener(
        _PinnedRedirectHandler(repo_root=repo_root, env=env)
    )
    return active_opener.open(request_or_url, timeout=timeout)


def add_trusted_origin(
    origin: str,
    note: str = "",
    *,
    repo_root: Path | str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Persist a normalized trusted origin atomically to ~/.factory/trusted_hosts.json."""
    store, doc = _load_trust_store(repo_root=repo_root, env=env)
    canonical, _ = normalize_origin(
        origin, allow_loopback_http=doc.get("allow_loopback_http", True)
    )
    entries = [
        e
        for e in (doc.get("trusted_origins") or [])
        if isinstance(e, dict) and e.get("origin") != canonical
    ]
    entries.append(
        {
            "origin": canonical,
            "added_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "note": str(note or "").strip()[:160],
        }
    )
    updated = {
        "schema_version": TRUST_STORE_SCHEMA_VERSION,
        "allow_loopback_http": bool(doc.get("allow_loopback_http", True)),
        "trusted_origins": entries,
    }
    _write_trust_store_atomic(store, updated)
    return updated


def remove_trusted_origin(
    origin: str,
    *,
    repo_root: Path | str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Remove a trusted origin atomically from ~/.factory/trusted_hosts.json."""
    store, doc = _load_trust_store(repo_root=repo_root, env=env)
    canonical, _ = normalize_origin(
        origin, allow_loopback_http=doc.get("allow_loopback_http", True)
    )
    entries = [
        e
        for e in (doc.get("trusted_origins") or [])
        if isinstance(e, dict) and e.get("origin") != canonical
    ]
    updated = {
        "schema_version": TRUST_STORE_SCHEMA_VERSION,
        "allow_loopback_http": bool(doc.get("allow_loopback_http", True)),
        "trusted_origins": entries,
    }
    _write_trust_store_atomic(store, updated)
    return updated


def list_trusted_origins(
    *,
    repo_root: Path | str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Return the validated trust store plus pinned official defaults."""
    store, doc = _load_trust_store(repo_root=repo_root, env=env)
    return {
        "path": str(store),
        "schema_version": TRUST_STORE_SCHEMA_VERSION,
        "allow_loopback_http": bool(doc.get("allow_loopback_http", True)),
        "official_defaults": list(OFFICIAL_TRUSTED_ORIGINS),
        "trusted_origins": list(doc.get("trusted_origins") or []),
    }
