"""The Janitor — defensive workspace-hygiene core (unwired module).

Pure, deterministic functions for credential provenance, leak leads,
cleanup manifests, rotation policy, incident-response phase planning,
and signable receipt payloads. No CLI, no gate wiring, no side effects
unless a function's contract explicitly returns a plan requiring the
explicit ``execute=True`` confirmation flag. Defensive only.

Codex integration surface (after merge): blame -> provenance receipt,
guard -> pre-commit/CI gate (leads != findings), sweep -> bounded
readiness pre-gate, rotation_check -> policy + signed ledger,
ir_phases -> resumable mission with human checkpoint on revoke.

Leads are suspicion records for human/agent triage — never
auto-classified verdicts. Destructive actions are returned as plans,
never executed here.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_BASE = "factory.janitor"
#: Age (days) after which a credential should be recommended for rotation.
ROTATION_WARN_DAYS = 90
#: Candidates matched by these families become LEADS (suspicion records).
LEAD_FAMILIES: tuple[tuple[str, str], ...] = (
    (r"pk_(?:live|test)_[A-Za-z0-9]{16,}", "stripe-publishable"),
    (r"sk_(?:live|test)_[A-Za-z0-9]{16,}", "stripe-secret"),
    (r"ghp_[A-Za-z0-9]{30,}", "github-pat"),
    (r"github_pat_[A-Za-z0-9_]{30,}", "github-fine-grained"),
    (r"AIzaSy[A-Za-z0-9_-]{30,}", "google-api"),
    (r"xox[bap]-[A-Za-z0-9-]{10,}", "slack-token"),
    (r"AKIA[0-9A-Z]{16}", "aws-access-key"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "private-key-block"),
    (r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[\w-]+\.[\w-]+", "jwt-credential"),
)
#: Well-known placeholder/doc specimens that are not live secrets.
_STRUCTURAL_SAMPLE = re.compile(
    r"EXAMPLE|EXAMPLF|ABCDEFG|[a-z]{30,}|_aaa|XXXX|REPLACE_ME|<YOUR_", re.I
)
#: Snippets that indicate the match describes key handling, not a key value.
_VALIDATOR_SHAPES = re.compile(
    r"contains\(|hasPrefix|validate|isValid|fixture|canary|unknown\s*=|"
    r"mixed\s*=|example\s*=|placeholder|REPLACE_ME",
    re.I,
)
#: Filenames whose key-shaped content defines scanning rules, not secrets.
_RULESET_NAMES = re.compile(
    r"(?:gitleaks|trufflehog|secret[s]?-scan)[\w.-]*\.toml$", re.I
)
#: JSON files that carry brand/theme tokens, not credentials.
_DESIGN_TOKEN_HEAD = re.compile(
    r'^\s*[{[]\s*"(?:title|colors|fonts|palette|theme)', re.I
)
_KEYFILE_NAMES = {".wmm_full.key", "mcp_full_keys.json", "tokens.json", ".tok.txt"}
_SKIP_PARTS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "site-packages",
    "target",
}
_SWEEP_FILE_GLOBS = (
    "**/*.pid",
    "**/*.pyc",
    "**/*.tmp",
    "**/*.orig",
    "**/*.rej",
    "**/npm-debug.log*",
    "**/yarn-error.log*",
    "**/.DS_Store",
    "**/Thumbs.db",
)
_SWEEP_DIR_NAMES = (
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".next/cache",
)
_PROBE_FILE = re.compile(
    r"^(_probe|_race|_parity|_debug|_demo|probe_|tmp_)[\w.-]*\.py$"
)


# ======================================================================
# Result records (all plain dataclasses — serializable by receipt_payload)
# ======================================================================


@dataclass(slots=True)
class Lead:
    """A credential-leak suspicion record. Leads != findings."""

    path: str
    kind: str
    line: int
    snippet_hash: str
    tracked_in_git: bool
    basis: str  # why this is only a LEAD


@dataclass(slots=True)
class CleanupManifest:
    """What a sweep WOULD remove. Deletion requires explicit confirmation."""

    root: str
    candidate_files: list[dict] = field(default_factory=list)
    candidate_dirs: list[dict] = field(default_factory=list)
    total_candidate_bytes: int = 0
    kept: list[str] = field(default_factory=list)
    deletion_executed: bool = False


@dataclass(slots=True)
class RotationRecommendation:
    identity: str
    source: str
    created: str | None
    age_days: int | None
    status: str  # FRESH | WARN | OVERDUE | UNKNOWN


@dataclass(slots=True)
class Phase:
    """One incident-response phase. Destructive phases require a human."""

    order: int
    name: str
    description: str
    human_required: bool
    reversible: bool


# ======================================================================
# helpers (tiny, deterministic)
# ======================================================================


def _run_git(repo: Path, *args: str) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return out.stdout if out.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _is_git_tracked(repo: Path, path: Path) -> bool:
    try:
        rel = path.relative_to(repo).as_posix()
    except ValueError:
        return False
    return bool(
        _run_git(repo, "--literal-pathspecs", "ls-files", "--error-unmatch", "--", rel)
    )


def _snippet_hash(snippet: str) -> str:
    return hashlib.sha256(snippet.encode()).hexdigest()[:16]


def _iter_code_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.stat().st_size > 2_000_000:
            continue
        if any(part in _SKIP_PARTS for part in p.parts[:-1]):
            continue
        files.append(p)
    return files


# ======================================================================
# 1) BLAME — credential provenance
# ======================================================================


def blame(path: str | Path) -> dict[str, Any]:
    """Who introduced each tracked suspicious file, when, where it travels."""
    repo = Path(path).resolve()
    if not (repo / ".git").exists():
        return {
            "schema": f"{SCHEMA_BASE}.blame.v1",
            "repo": str(repo),
            "error": "not a git repository",
            "traced": [],
        }
    remotes = sorted(
        {
            line.split()[1]
            for line in _run_git(repo, "remote", "-v").splitlines()
            if line.strip()
        }
    )
    leads = _lead_paths(repo)
    traced: list[dict[str, Any]] = []
    for rel in leads:
        log = _run_git(
            repo,
            "--literal-pathspecs",
            "log",
            "--follow",
            "--date=iso",
            "--pretty=format:%H|%an|%ad|%s",
            "--",
            rel,
        )
        commits = []
        for line in log.splitlines():
            parts = line.split("|", 3)
            if len(parts) == 4:
                commits.append(
                    {
                        "sha": parts[0][:10],
                        "author": parts[1],
                        "date": parts[2][:19],
                        "subject": parts[3][:80],
                    }
                )
        first = commits[-1] if commits else None
        on_remote_branch = any(
            "/" in b for b in _run_git(repo, "branch", "-a").splitlines()
        )
        traced.append(
            {
                "file": rel,
                "introduced_by": (first or {}).get("author"),
                "introduced_at": (first or {}).get("date"),
                "introducing_commit": (first or {}).get("sha"),
                "touch_commits": len(commits),
                "remote_count": len(remotes),
                "pushed_assumption": on_remote_branch,
            }
        )
    return {
        "schema": f"{SCHEMA_BASE}.blame.v1",
        "repo": str(repo),
        "remotes": remotes,
        "traced": traced,
    }


def _lead_paths(repo: Path) -> list[str]:
    """Tracked files that raised leads, by scanning their current content."""
    return sorted(
        path.relative_to(repo).as_posix()
        for path in _iter_code_files(repo)
        if _blame_lead_candidate(path) and _is_git_tracked(repo, path)
    )


def _blame_lead_candidate(path: Path) -> bool:
    """Check only whether a file can be traced, without building lead records."""
    if path.name in _KEYFILE_NAMES:
        return True
    if _RULESET_NAMES.search(path.name):
        return False
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    return any(_line_is_lead(line) for line in lines)


# ======================================================================
# 2) GUARD — leak LEADS (never verdicts)
# ======================================================================


def _line_is_lead(line: str) -> bool:
    if _VALIDATOR_SHAPES.search(line):
        return False
    for pattern, kind in LEAD_FAMILIES:
        match = re.search(pattern, line)
        if not match:
            continue
        if _STRUCTURAL_SAMPLE.search(match.group(0)):
            return False
        return True
    return False


def guard(directory: str | Path) -> list[dict[str, Any]]:
    """Return LEADS (suspicion records) — not classified findings.

    Basis strings state exactly why each record is suspicion-level, so a
    human or agent triages rather than trusts.
    """
    root = Path(directory).resolve()
    leads: list[dict[str, Any]] = []
    for p in _iter_code_files(root):
        leads.extend(_leads_for_file(p, root))
    return leads


def _leads_for_file(p: Path, root: Path) -> list[dict[str, Any]]:
    rel = p.relative_to(root).as_posix()
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    if p.name in _KEYFILE_NAMES:
        return _keyfile_lead(p, root, rel, text)
    if _RULESET_NAMES.search(p.name):
        return []
    tracked = _is_git_tracked(root, p)
    return _scan_lines_for_leads(text, rel, tracked)


def _keyfile_lead(p: Path, root: Path, rel: str, text: str) -> list[dict[str, Any]]:
    if p.suffix == ".json" and _DESIGN_TOKEN_HEAD.match(text[:220]):
        return []
    if not _is_git_tracked(root, p):
        return []
    lead = Lead(
        path=rel,
        kind="keyfile-tracked",
        line=1,
        snippet_hash=_snippet_hash(text[:80]),
        tracked_in_git=True,
        basis="credential-named file is git-tracked; verify intended",
    )
    return [asdict(lead)]


def _scan_lines_for_leads(text: str, rel: str, tracked: bool) -> list[dict[str, Any]]:
    leads: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not _line_is_lead(line):
            continue
        lead = Lead(
            path=rel,
            kind=_lead_kind(line),
            line=lineno,
            snippet_hash=_snippet_hash(line.strip()[:160]),
            tracked_in_git=tracked,
            basis=(
                "pattern match on git-tracked file; human triage "
                "required (may be fixture/validator/sample)"
            ),
        )
        leads.append(asdict(lead))
    return leads


def _lead_kind(line: str) -> str:
    for pattern, kind in LEAD_FAMILIES:
        if re.search(pattern, line):
            return kind
    return "unknown-pattern"


# ======================================================================
# 3) SWEEP — cleanup MANIFEST (never deletes without execute flag)
# ======================================================================


def sweep(
    directory: str | Path, aggressive: bool = False, execute: bool = False
) -> dict[str, Any]:
    """Build the CleanupManifest. With ``execute=False`` (default) nothing
    is deleted; with ``execute=True`` the manifest's candidates are removed
    and the manifest records ``deletion_executed: True``.
    """
    root = Path(directory).resolve()
    manifest = CleanupManifest(root=str(root))
    _sweep_files(root, manifest, execute)
    _sweep_dirs(root, manifest, execute)
    if aggressive:
        _sweep_probes(root, manifest, execute)
    manifest.deletion_executed = bool(execute)
    return {"schema": f"{SCHEMA_BASE}.sweep.v1", **asdict(manifest)}


def _sweep_remove(
    manifest: CleanupManifest,
    p: Path,
    root: Path,
    execute: bool,
    kind: str | None = None,
) -> None:
    try:
        size = p.stat().st_size
        entry: dict[str, Any] = {"path": str(p.relative_to(root)), "bytes": size}
        if kind:
            entry["kind"] = kind
        manifest.candidate_files.append(entry)
        manifest.total_candidate_bytes += size
        if execute:
            p.unlink()
    except OSError:
        manifest.kept.append(str(p.relative_to(root)) + " (locked)")


def _sweep_files(root: Path, manifest: CleanupManifest, execute: bool) -> None:
    for pattern in _SWEEP_FILE_GLOBS:
        for p in root.glob(pattern):
            if not p.is_file() or any(x in p.parts for x in _SKIP_PARTS):
                continue
            _sweep_remove(manifest, p, root, execute)


def _sweep_dirs(root: Path, manifest: CleanupManifest, execute: bool) -> None:
    for dirname in {dn.split("/")[0] for dn in _SWEEP_DIR_NAMES}:
        for p in root.glob(f"**/{dirname}"):
            if not p.is_dir() or any(x in p.parts[:-1] for x in _SKIP_PARTS):
                continue
            size = sum(f.stat().st_size for f in p.rglob("*") if f.is_file())
            manifest.candidate_dirs.append(
                {"path": str(p.relative_to(root)), "bytes": size}
            )
            manifest.total_candidate_bytes += size
            if execute:
                import shutil

                shutil.rmtree(p, ignore_errors=True)


def _sweep_probes(root: Path, manifest: CleanupManifest, execute: bool) -> None:
    for p in root.rglob("*.py"):
        if any(x in p.parts for x in _SKIP_PARTS):
            continue
        if _PROBE_FILE.match(p.name):
            _sweep_remove(manifest, p, root, execute, kind="probe")


# ======================================================================
# 4) ROTATION CHECK — deterministic 90-day policy
# ======================================================================


def rotation_check(
    keys: list[dict[str, Any]],
    now: datetime.datetime,
    warn_days: int = ROTATION_WARN_DAYS,
) -> list[dict[str, Any]]:
    """Deterministic policy: age >= warn_days -> recommend rotation.

    ``keys`` entries: {"identity", "created" (ISO), "source"} — pure input,
    no filesystem access, trivially unit-testable.
    """
    recommendations: list[dict[str, Any]] = []
    for key in keys:
        created = str(key.get("created") or "")[:19]
        age = _age_of(created, now)
        if age is None:
            recommendations.append(
                {
                    "identity": key.get("identity", "?"),
                    "source": key.get("source", "?"),
                    "created": created or None,
                    "age_days": None,
                    "recommendation": "UNKNOWN_AGE",
                    "within_policy": False,
                }
            )
            continue
        due = age >= warn_days
        recommendations.append(
            {
                "identity": key.get("identity", "?"),
                "source": key.get("source", "?"),
                "created": created,
                "age_days": age,
                "recommendation": "ROTATE" if due else "HOLD",
                "within_policy": not due,
            }
        )
    return recommendations


def _age_of(created: str, now: datetime.datetime) -> int | None:
    try:
        d = datetime.datetime.fromisoformat(created)
    except (TypeError, ValueError):
        return None
    return (now - d).days


# ======================================================================
# 5) IR PHASES — 4-phase plan, revoke is human-gated
# ======================================================================


def ir_phases(exposure: dict[str, Any]) -> list[dict[str, Any]]:
    """Plan the 4-phase incident response for an ``exposure`` event.

    exposure: {"repo"/"workspace": str, "leads": [...], "severity": str}
    Phases: guard -> revoke (human_required) -> sweep -> rotate.
    Returns the plan; executes nothing.
    """
    severity = str(exposure.get("severity", "UNKNOWN"))
    lead_count = len(exposure.get("leads") or [])
    return [
        {
            "order": 1,
            "name": "guard",
            "description": (
                "re-scan for credential leads and confirm exposure "
                f"scope (currently {lead_count} lead(s), severity {severity})"
            ),
            "human_required": False,
            "reversible": True,
        },
        {
            "order": 2,
            "name": "revoke",
            "description": (
                "revoke implicated credentials at their providers; "
                "destructive — plan only, requires explicit human "
                "confirmation per credential"
            ),
            "human_required": True,
            "reversible": False,
        },
        {
            "order": 3,
            "name": "sweep",
            "description": (
                "produce cleanup manifest for attacker-residue and "
                "sweep with execute=True after human review"
            ),
            "human_required": False,
            "reversible": False,
        },
        {
            "order": 4,
            "name": "rotate",
            "description": (
                "issue replacement credentials via rotation_check "
                "policy; record in signed ledger"
            ),
            "human_required": False,
            "reversible": True,
        },
    ]


# ======================================================================
# 6) RECEIPT PAYLOAD — signable serialization
# ======================================================================


def receipt_payload(obj: Any, actor: str = "janitor") -> dict[str, Any]:
    """Serialize any Janitor result into a deterministic, signable payload.

    Shape mirrors house receipt conventions: schema, payload (json-stable
    digest), generated_at, actor. Callers sign ``payload_digest`` with their
    own key material — this module stays key-agnostic.
    """
    canonical = json.dumps(obj, sort_keys=True, default=str, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    return {
        "schema": f"{SCHEMA_BASE}.receipt.v1",
        "actor": actor,
        "generated_at": datetime.datetime.utcnow().isoformat(timespec="seconds"),
        "payload_type": type(obj).__name__,
        "payload_digest": digest,
        "payload_bytes": len(canonical),
        "signable_input": canonical,
    }


def _janitor_scope_binding(selection: list, *, staged: bool, base: str | None) -> dict:
    from . import canonical_sha

    def excluded(path: Path) -> bool:
        return bool(
            _SKIP_PARTS.intersection(path.parts[:-1])
            or _RULESET_NAMES.search(path.name)
        )

    return {
        "scope": "index" if staged else "diff" if base else "tree",
        "base": base,
        "selection_sha256": canonical_sha(selection),
        "policy_excluded_paths": [
            name for name, _ in selection if excluded(Path(name))
        ],
        "classifier_policy": "source-role-v3",
    }


def _janitor_release_findings(body: dict) -> bool:
    findings = body["findings"]
    if not isinstance(findings, list) or body["blocked"] is not bool(findings):
        raise ValueError("Janitor release finding state is inconsistent")
    leads = {
        (item["path"], item["line"], item["snippet_hash"])
        for item in body["leads"]
        if item["tracked_in_git"] is True
    }
    if any(
        (item["classification"], item["code"], item["classifier"])
        != ("real_secret", "SECURITY_HARDCODED_SECRET", "source-role-v3")
        or (item["path"], item["line"], item["lead_snippet_hash"]) not in leads
        for item in findings
    ):
        raise ValueError("Janitor release finding lacks a classified source lead")
    return bool(findings)


def _janitor_complete_guard(body: dict, selection: list) -> bool:
    return (
        body.get("state") == "OBSERVED"
        and body.get("excluded_paths") == []
        and body.get("classification") in {"CLASSIFIED", "NO_LEADS", "ADVISORY"}
        and [item["path"] for item in body["inputs"]] == [name for name, _ in selection]
        and all(
            re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) for item in body["inputs"]
        )
    )


_HEADLINE_NEXT = {
    "trust-required": "Run factory ops janitor keygen, then factory ops janitor guard --staged.",
    "empty": "Run factory ops janitor guard --staged to record the first verified check.",
    "blocked": "Remove or rotate the classified credential, then rerun factory ops janitor guard.",
    "leads": "Review the advisory leads with factory blame <path>; allowlist reviewed ones.",
    "clean": "No action needed. The pre-commit hook rechecks each staged change.",
}


def workspace_headline(records: list[dict], *, state: str = "ready") -> dict:
    """Summarize the newest verified guard for Live, Studio, daily and MCP views."""
    guard = next((row for row in records if row.get("kind") == "guard"), None)
    if guard is None:
        key = "trust-required" if state == "trust-required" else "empty"
        return {
            "state": state,
            "records": records,
            "blocked": False,
            "summary": "Janitor is not set up yet"
            if key == "trust-required"
            else "No verified Janitor check yet",
            "next_action": _HEADLINE_NEXT[key],
        }
    counts = guard.get("counts", {})
    findings = counts.get("Supported findings", 0)
    leads = counts.get("Leads", counts.get("Historical leads", 0))
    blocked = bool(guard.get("blocked")) or findings > 0
    key = "blocked" if blocked else "leads" if leads else "clean"
    return {
        "state": "BLOCKED" if blocked else "ADVISORY" if leads else "CLEAN",
        "records": records,
        "blocked": blocked,
        "findings_count": findings,
        "leads_count": leads,
        "checked_at": guard.get("at"),
        "source": guard.get("source"),
        "summary": f"{findings} classified findings · {leads} advisory leads · {guard.get('source') or 'workspace'} check",
        "next_action": _HEADLINE_NEXT[key],
    }
