"""Versioned protocol, package identity, and cross-brick compatibility."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from . import CodedError, __version__
from . import compat_sha as _identity_sha
from ._build_provenance import SOURCE_COMMIT

RECEIPT_SCHEMA = "factory.receipt.v2"
CHALLENGE_SCHEMA = "factory.challenge.v1"
PASSPORT_SCHEMA = "factory.passport.v1"

AGENT_IDENTITY_SCHEMA = "factory.agent-identity.v1"
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,159}$")


class AgentLicenseError(CodedError):
    """A stable, fail-closed license error."""


def _agent_identity_text(value: object, field: str, *, maximum: int = 160) -> str:
    """Validate bounded text using the stable agent license error contract."""
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > maximum:
        raise AgentLicenseError(
            "E_LICENSE_INPUT_INVALID",
            f"{field} must be a non-empty string of at most {maximum} characters",
        )
    return value.strip()


def normalize_agent_identity(value: object, field: str = "agent") -> dict[str, str]:
    """Normalize a declared, non-secret agent identity with a stable digest."""
    allowed = {"schema", "subject", "provider", "model", "identity_sha256"}
    if (
        not isinstance(value, dict)
        or not {"schema", "subject", "provider", "model"}.issubset(value)
        or set(value) - allowed
    ):
        raise AgentLicenseError(
            "E_LICENSE_IDENTITY_INVALID",
            f"{field} must contain schema, subject, provider, and model",
        )
    if value.get("schema") != AGENT_IDENTITY_SCHEMA:
        raise AgentLicenseError(
            "E_LICENSE_IDENTITY_INVALID",
            f"{field}.schema must equal {AGENT_IDENTITY_SCHEMA}",
        )
    identity = {
        "schema": AGENT_IDENTITY_SCHEMA,
        "subject": _agent_identity_text(value.get("subject"), f"{field}.subject"),
        "provider": _agent_identity_text(value.get("provider"), f"{field}.provider"),
        "model": _agent_identity_text(value.get("model"), f"{field}.model"),
    }
    for key in ("subject", "provider", "model"):
        if not _IDENTIFIER.fullmatch(identity[key]):
            raise AgentLicenseError(
                "E_LICENSE_IDENTITY_INVALID",
                f"{field}.{key} contains unsupported characters",
            )
    digest = _identity_sha(identity)
    if "identity_sha256" in value and value["identity_sha256"] != digest:
        raise AgentLicenseError(
            "E_LICENSE_IDENTITY_INVALID",
            f"{field}.identity_sha256 does not match identity fields",
        )
    return {**identity, "identity_sha256": digest}


MINIMUM_VERSIONS = {
    "specline": "0.6.1",
    "forgeline": "0.10.9",
    "hsf": "0.6.1",
    "prestige": "0.9.0",
}

ASSEMBLY_STAGES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("specline", ("strict", "{f}", "--json")),
    ("specline", ("verify-validators", "{f}", "--json")),
    ("specline", ("gate", "spec", "{f}")),
    ("specline", ("tasks", "{f}")),
    ("specline", ("gate", "plan", "{f}")),
    ("forgeline", ("architect", "{f}", "{f}.ssat.yaml")),
    ("forgeline", ("review", "{f}", "{f}.ssat.yaml")),
    ("forgeline", ("arch-gate", "{f}", "{f}.ssat.yaml")),
    ("forgeline", ("verify-tests", "{f}", "{f}.ssat.yaml")),
    ("forgeline", ("smoke", "{f}")),
    ("prestige", ("score", "smoke/{f}.ui", "--json", "--strict")),
    ("prestige", ("states", "smoke/{f}.ui", "--json", "--threshold", "90")),
    ("hsf", ("compile", "specs/{f}.yaml")),
    ("specline", ("evidence", "{f}")),
    ("hsf", ("harness", "check", "--json", "--no-cache")),
    ("forgeline", ("ship", "{f}")),
)

# Stages that run only when their inputs are declared; they are never part of the base requirement.
CONDITIONAL_STAGE_KEYS = frozenset({("specline", "evidence"), ("prestige", "states")})
DECISION_HANDOFF_ARGS = ("handoff", "{f}", "specs/{f}.md", "--compile")


def receipt_stage(module: str, args: list[str] | tuple[str, ...]) -> str:
    """Name stages without collapsing distinct commands into one receipt.

    SpecLine's two ``gate`` calls protect different obligations.  Storing both
    as ``gate`` let a later plan gate replace the spec gate during rollup.
    """
    stage = args[0].replace("_", "-")
    if module == "specline" and stage == "gate" and len(args) > 1:
        return f"gate-{args[1].replace('_', '-')}"
    if module == "hsf" and stage == "harness" and len(args) > 1:
        return f"harness-{args[1].replace('_', '-')}"
    return stage


ASSEMBLY_STAGE_KEYS = tuple(
    (module, receipt_stage(module, args)) for module, args in ASSEMBLY_STAGES
)


DEFAULT_CHAIN = [(module, list(args)) for module, args in ASSEMBLY_STAGES]


_STAGE_ORDER = {key: index for index, key in enumerate(ASSEMBLY_STAGE_KEYS)}


def assembly_stage_order(module: str, stage: str) -> tuple[int, str, str]:
    """Sort receipts by canonical execution order, including legacy spellings."""
    normalized = stage.replace("_", "-")
    return (
        _STAGE_ORDER.get((module, normalized), len(ASSEMBLY_STAGES)),
        module,
        normalized,
    )


def invalidated_stages(path: str) -> tuple[tuple[str, str, str], ...]:
    """Map a normalized repository path to ordered proof obligations and reasons."""
    if path.startswith(("specs/", "plans/", "handoff/")):
        return (
            ("specline", "strict", "spec contract changed"),
            ("specline", "verify-validators", "spec validator coverage changed"),
            ("specline", "gate", "sealed spec evidence changed"),
            ("forgeline", "architect", "architecture may need regeneration"),
            ("forgeline", "review", "architecture review may be stale"),
            ("forgeline", "arch-gate", "architecture gate may be stale"),
            ("forgeline", "verify-tests", "test instrument must match new spec"),
            ("forgeline", "smoke", "runtime evidence may be stale"),
        )
    if path.endswith(".ssat.yaml") or "ssat" in path:
        return (
            ("forgeline", "architect", "SSAT scaffold changed"),
            ("forgeline", "review", "SSAT review may be stale"),
            ("forgeline", "arch-gate", "SSAT gate may be stale"),
            (
                "forgeline",
                "verify-tests",
                "stub identity and hollow-test proof changed",
            ),
            ("forgeline", "smoke", "runtime evidence may be stale"),
        )
    if path.startswith("smoke/"):
        return (
            ("forgeline", "verify-tests", "smoke instrument changed"),
            ("forgeline", "smoke", "runtime smoke evidence changed"),
        )
    if path.startswith("slices/"):
        return (
            ("forgeline", "smoke", "implementation behavior changed"),
            ("forgeline", "ship", "shipping receipt must reflect new implementation"),
        )
    if path.startswith(("registry/", "registry_store/")):
        return (("hsf", "compile", "compiled artifact changed"),)
    if path.endswith((".md", ".rst", ".txt")):
        return (("factoryline", "evidence", "public evidence/docs changed"),)
    return (
        (
            "specline",
            "strict",
            "unknown change; safest minimal entry is input contract",
        ),
        (
            "specline",
            "verify-validators",
            "unknown change may affect validator coverage",
        ),
        ("forgeline", "smoke", "unknown change may affect behavior"),
    )


BASE_REQUIRED_MODULES = ("specline", "forgeline")


REQUIRED_COMMANDS = {
    "specline": {"challenge"},
    "forgeline": {"gate", "fill", "challenge", "handoff"},
    "hsf": {"compile", "goldens", "challenge"},
    "prestige": {
        "audit",
        "render-audit",
        "challenge",
        "tokens",
        "verify-tokens",
        "init",
        "report",
        "pr",
        "ci",
        "benchmark",
    },
}


for _module, _args in ASSEMBLY_STAGES:
    # Conditional stages run only when declared, so they must not make an older companion "incompatible".
    if (
        _module in {"specline", "forgeline"}
        and (_module, receipt_stage(_module, _args)) not in CONDITIONAL_STAGE_KEYS
    ):
        REQUIRED_COMMANDS[_module].add(_args[0])


def version_tuple(value: str) -> tuple[int, ...]:
    """Parse the numeric release components from a version for compatibility checks."""
    numbers = re.findall(r"\d+", value)
    return tuple(int(part) for part in numbers[:3]) or (0,)


@dataclass(frozen=True)
class Compatibility:
    module: str
    cli: str
    package: str
    installed: bool
    version: str | None
    minimum: str
    version_ok: bool
    commands_ok: bool | None = None
    missing_commands: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        """Return whether the installed producer satisfies the required protocol range."""
        return self.installed and self.version_ok and self.commands_ok is not False


def package_version(package: str) -> str | None:
    """Return an installed package version, or None when the package is unavailable."""
    # importlib.metadata costs ~0.15 s cold; most protocol users never need it.
    from importlib import metadata

    try:
        return metadata.version(package)
    except metadata.PackageNotFoundError:
        return None


def compatibility(
    module: str,
    meta: dict,
    help_text: str | None = None,
    *,
    reported_version: str | None = None,
) -> Compatibility:
    """Evaluate producer compatibility against explicit minimum and maximum versions."""
    installed = shutil.which(meta["cli"]) is not None
    version = package_version(meta["pip"]) or reported_version
    minimum = MINIMUM_VERSIONS[module]
    required = REQUIRED_COMMANDS[module]
    advertised = set(re.findall(r"[\w-]+", help_text or ""))
    missing = tuple(
        sorted(
            command
            for command in required
            if help_text is not None and command not in advertised
        )
    )
    return Compatibility(
        module=module,
        cli=meta["cli"],
        package=meta["pip"],
        installed=installed,
        version=version,
        minimum=minimum,
        version_ok=version is not None
        and version_tuple(version) >= version_tuple(minimum),
        commands_ok=None if help_text is None else not missing,
        missing_commands=missing,
    )


class ProtocolEnum(str, Enum):
    """String enum whose values are safe to persist in JSON protocol artifacts."""

    @classmethod
    def values(cls) -> frozenset[str]:
        """Return the stable wire values accepted by this protocol type."""
        return frozenset(member.value for member in cls)


class AuthorityOrigin(ProtocolEnum):
    """Provenance classification for a contract rule or source."""

    HUMAN_CONFIRMED = "human_confirmed"
    TRUSTED_SOURCE = "trusted_source"
    OBSERVED_PRODUCTION = "observed_production"
    AGENT_PROPOSED = "agent_proposed"


class RuleEffect(ProtocolEnum):
    """The allowable decision effect of an Oracle rule."""

    ADVISORY = "advisory"
    BLOCKING = "blocking"
    RELEASE = "release"


class AutonomyLevel(ProtocolEnum):
    """Human-to-agent authority gradient used by governed handoffs."""

    HUMAN_CONTROLLED = "human_controlled"
    SUPERVISED = "supervised"
    AUTONOMOUS = "autonomous"


class AgentProvider(ProtocolEnum):
    """Declared coding-agent handoff source; this is not identity proof."""

    EVE = "eve"
    JUNIE = "junie"
    GROK_BUILD = "grok_build"
    CODERABBIT = "coderabbit"
    DEVIN = "devin"
    GENERIC = "generic"


class AgentRunStatus(ProtocolEnum):
    """Terminal or paused status reported by an evidence-only agent envelope."""

    COMPLETED = "completed"
    PAUSED = "paused"
    BLOCKED = "blocked"
    FAILED = "failed"


class IsolationBoundary(ProtocolEnum):
    """Declared isolation boundary; declarations are not sandbox verification."""

    WORKTREE = "declared_worktree"
    CONTAINER = "declared_container"
    VM = "declared_vm"
    REMOTE = "declared_remote"
    UNVERIFIED = "unverified"


class WorkflowNodeKind(ProtocolEnum):
    """Typed role in a supplied handoff DAG."""

    PLANNER = "planner"
    WORKER = "worker"
    REVIEWER = "reviewer"
    VALIDATOR = "validator"
    APPROVAL = "approval"


class AgentCapability(ProtocolEnum):
    """Declared local capability in a handoff topology."""

    READ_WORKSPACE = "read_workspace"
    WRITE_WORKSPACE = "write_workspace"
    VERIFY = "verify"
    REVIEW = "review"
    APPROVE = "approve"
    HANDOFF = "handoff"


class EvidenceKind(ProtocolEnum):
    """Evidence type accepted by the portable agent bridge."""

    LOGIC = "logic"
    VISUAL = "visual"


class OperationsEvidenceTier(ProtocolEnum):
    """Minimum proof tier selected for a bounded operations change."""

    LOGS_METRICS = "logs_metrics"
    VISUAL_PAIR = "visual_pair"
    INTERACTION_VIDEO = "interaction_video"


class OperationsWorkKind(ProtocolEnum):
    """Work kind used to select controlled reproduction requirements."""

    BUG_FIX = "bug_fix"
    FEATURE = "feature"


class LifecycleEvent(ProtocolEnum):
    """Hash-linked lifecycle event emitted by the local ledger."""

    CREATED = "created"
    ISOLATED = "isolated"
    CONTEXT_READY = "context_ready"
    PROOF_READY = "proof_ready"
    REVIEW_REQUIRED = "review_required"
    ESCALATED = "escalated"
    COMPLETED = "completed"
    STOPPED = "stopped"


class SessionTraceStage(ProtocolEnum):
    """Explicit stage recorded for an agent or harness session trace."""

    INTAKE = "intake"
    PLANNING = "planning"
    IMPLEMENTATION = "implementation"
    VERIFICATION = "verification"
    HANDOFF = "handoff"
    REVIEW = "review"


class RepairSeverity(ProtocolEnum):
    """Human-readable consequence severity in a repair-loop packet."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RepairConsequence(ProtocolEnum):
    """Consequence classification requiring named human review."""

    AVAILABILITY = "availability"
    COMPLIANCE = "compliance"
    DATA_INTEGRITY = "data_integrity"
    SECURITY = "security"
    USER_EXPERIENCE = "user_experience"
    UNKNOWN = "unknown"


class MissionControlState(ProtocolEnum):
    """Read-only Mission Control state derived from evidence projections."""

    BLOCKED = "blocked"
    REVIEW_REQUIRED = "review_required"
    EVIDENCE_MISSING = "evidence_missing"
    SUPERVISED_ONLY = "supervised_only"


def _source_commit(module_dir: Path) -> str | None:
    source_root = module_dir.parent
    manifest = source_root / "pyproject.toml"
    if not (source_root / ".git").exists() or not manifest.exists():
        return None
    if 'name = "factoryline-code-factory"' not in manifest.read_text(encoding="utf-8"):
        return None
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=source_root,
            capture_output=True,
            text=True,
            timeout=3,
        )
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=source_root,
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0 or dirty.returncode != 0 or dirty.stdout.strip():
        return None
    return result.stdout.strip()


def _build_hash(module_dir: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(module_dir.rglob("*.py")):
        digest.update(path.relative_to(module_dir).as_posix().encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def provenance() -> dict:
    """Return package, source-commit, and build-hash provenance for this installation."""
    from importlib import metadata

    module_dir = Path(__file__).resolve().parent
    direct_url = None
    origin = "unknown"
    try:
        distribution = metadata.distribution("factoryline-code-factory")
        text = distribution.read_text("direct_url.json")
        if text:
            direct_url = json.loads(text).get("url")
            origin = "direct-url"
        else:
            origin = "site-packages"
    except metadata.PackageNotFoundError:
        origin = "source-tree"
    commit = _source_commit(module_dir) or SOURCE_COMMIT
    build_hash = _build_hash(module_dir)
    return {
        "schema": "factoryline.provenance.v1",
        "package": "factoryline-code-factory",
        "version": __version__,
        "source_commit": commit,
        "build_hash": build_hash,
        "install_origin": origin,
        "direct_url": direct_url,
        "python": sys.version.split()[0],
        "runtime": {
            "python": sys.version.split()[0],
            "implementation": sys.implementation.name,
        },
        "receipt_schema": RECEIPT_SCHEMA,
        "identity_complete": bool(commit and build_hash),
    }


def _emit_version(as_json: bool) -> int:
    """Print the same provenance envelope as the full CLI."""
    payload = provenance()
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if as_json
        else f"factory {payload['version']}"
    )
    return 0


# Shared command vocabulary and scan export format.
_SCRIPT_LANGUAGE_SUFFIXES = {
    "javascript": (".js", ".jsx", ".mjs", ".cjs"),
    "typescript": (".ts", ".tsx", ".mts", ".cts"),
}

POLYGLOT_SUFFIXES = {
    **_SCRIPT_LANGUAGE_SUFFIXES,
    "go": (".go",),
    "rust": (".rs",),
    "java": (".java",),
    "kotlin": (".kt", ".kts"),
    "c_cpp": (".c", ".h", ".cpp", ".hpp", ".cc", ".cxx"),
    "csharp": (".cs",),
    "ruby": (".rb", ".erb", ".gemspec"),
    "php": (".php", ".phtml"),
    "swift": (".swift",),
    "shell": (".sh", ".ps1", ".bash", ".zsh", ".psm1", ".psd1"),
}


def _coverage_status(state, covered, total):
    if not all(type(n) is int for n in (covered, total)) or not 0 <= covered <= total:
        return False
    if not 0 < total <= 100_000:
        return False
    if state == "REVIEW_REQUIRED":
        return covered == total
    return state == "INCOMPLETE" or (state in ("NOT_RUN", "BLOCKED") and not covered)


def worker_coverage_rows(rows):
    """Bound local display data to known languages, coverage counts and states."""
    if not isinstance(rows, list) or len(rows) > len(POLYGLOT_SUFFIXES):
        return []
    result = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        lang, state = row.get("language"), row.get("state")
        if not isinstance(lang, str) or lang not in POLYGLOT_SUFFIXES:
            continue
        if lang in result:
            return []
        total, covered = row.get("sources"), row.get("covered")
        if _coverage_status(state, covered, total):
            result[lang] = dict(
                language=lang, state=state, covered=covered, sources=total
            )
    return _bounded_language_rows(result, len(rows))


def _bounded_language_rows(result, expected):
    """Keep valid partial evidence without certifying an incomplete panel."""
    if len(result) != expected:
        for row in result.values():
            if row["state"] == "REVIEW_REQUIRED":
                row["state"] = "INCOMPLETE"
    return [result[name] for name in sorted(result)]


# `factory appforge <short>` reuses the `factory revenue <long>` parser and handler.
APPFORGE_SHORT_NAMES = {
    "init": "appforge-init",
    "build": "appforge-build",
    "design": "appforge-design",
    "kit": "evidence-kit",
    "status": "appforge-status",
    "next": "appforge-next",
    "advance": "appforge-advance",
    "native-surface": "appforge-native-surface",
    "surface-matrix": "appforge-surface-matrix",
    "app-review": "app-review-gate",
    "store-media": "store-media-gate",
    "storefront-story": "appforge-storefront-story",
    "fastlane-capture": "appforge-fastlane-capture",
    "submission-integrity": "appforge-submission-integrity",
    "quality-audit": "quality-audit",
    "oracle": "appforge-oracle",
    "device-reality-intent": "device-reality-intent",
    "device-reality": "device-reality-gate",
    "eas": "appforge-eas",
    "submission-assurance": "submission-assurance",
    "rehearse": "appforge-rehearse",
    "mobile-evidence": "appforge-mobile-evidence",
    "ci-export": "appforge-ci-export",
    "dossier": "appforge-dossier",
    "outcomes": "appforge-outcomes",
    "device-first-proof": "appforge-device-first-proof",
}


def _sarif_rule(row: dict) -> str:
    value = row.get("code") or row.get("rule_id") or "FINDING"
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value):
        return value
    return "FINDING"


def _sarif_message(row: dict) -> str:
    value = row.get("message") or row.get("summary") or row.get("remediation")
    if not isinstance(value, str):
        text = "Review finding evidence."
    else:
        # External diagnostic text is untrusted; do not export local absolute roots.
        value = re.sub(r"(?:\\\\|[A-Za-z]:[\\/]|(?<!\w)/)[^\s]+", "[local path]", value)
        text = (
            "".join(c if c.isprintable() else " " for c in value)[:2048]
            or "Review finding evidence."
        )
    if row.get("code") in {"QUALITY_HOLLOW_TEST", "QUALITY_UNKNOWN_TEST_ORACLE"}:
        prefix = "This test would not notice a break: "
        if not text.startswith(prefix):
            text = (prefix + text)[:2048]
    return text


def _sarif_location(row: dict) -> list:
    from urllib.parse import quote

    path, line = row.get("path"), row.get("line")
    if not isinstance(path, str) or not path or type(line) is not int or line <= 0:
        return []
    if (
        path.startswith("/")
        or any(c in path for c in "\\:\0")
        or any(part in {"", ".", ".."} for part in path.split("/"))
        or any(not c.isprintable() for c in path)
    ):
        return []
    return [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": quote(path, safe="/")},
                "region": {"startLine": line},
            }
        }
    ]


def _sarif_result(row: dict) -> dict:
    severity = row.get("severity", "INFO")
    severity = severity if isinstance(severity, str) and len(severity) <= 32 else "INFO"
    result = {
        "ruleId": _sarif_rule(row),
        "level": {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}.get(
            severity.upper(), "note"
        ),
        "message": {"text": _sarif_message(row)},
        "properties": {"originalSeverity": severity},
    }
    location = _sarif_location(row)
    if location:
        result["locations"] = location
    identity = [row.get("lane_id"), row.get("finding_id")]
    if all(isinstance(v, str) and v for v in identity):
        raw = json.dumps(identity, ensure_ascii=True, separators=(",", ":")).encode()
        result["partialFingerprints"] = {
            "factoryNativeIdentity/v1": hashlib.sha256(raw).hexdigest()
        }
    elif isinstance(row.get("finding_id"), str) and row["finding_id"]:
        fingerprints = {"factoryFinding/v1": row["finding_id"]}
        legacy = row.get("legacy_finding_id")
        if isinstance(legacy, str) and legacy:
            fingerprints["factoryFindingLegacy/v1"] = legacy
        result["partialFingerprints"] = fingerprints
    else:
        raw = json.dumps(result, sort_keys=True, ensure_ascii=True).encode()
        result["partialFingerprints"] = {
            "factoryFinding/v1": hashlib.sha256(raw).hexdigest()
        }
    return result


def _scan_findings(result: dict) -> list:
    findings = list(result.get("static_security", {}).get("findings", []))
    findings.extend(result.get("text_integrity", {}).get("findings", []))
    deep = result.get("deep_audit") or {}
    findings.extend(deep.get("native_domains", {}).get("findings", []))
    for lane in deep.get("lanes", []):
        if lane.get("measurement_id") != "python_ast_security":
            findings.extend((lane.get("result") or {}).get("findings", []))
    # The scan and lane projections can contain the same native observation.
    seen_native = set()
    displayed = []
    for row in findings:
        identity = (row.get("lane_id"), row.get("finding_id"))
        if all(identity):
            if identity in seen_native:
                continue
            seen_native.add(identity)
        displayed.append(row)
    return displayed


def scan_output_contract() -> dict:
    """Discover the bundled additive output boundary without scanning a workspace."""
    from importlib.resources import files

    raw = files("factoryline").joinpath("data/repo_scan.schema.json").read_bytes()
    schema = json.loads(raw)
    if (
        not isinstance(schema, dict)
        or schema.get("$id") != "urn:code-factory:repo-scan:v1"
        or "$schema" not in schema
    ):
        raise ValueError("Invalid bundled scan output contract")
    return {
        "schema": "factory.scan-interface-discovery.v1",
        "contract_sha256": hashlib.sha256(raw).hexdigest(),
        "output_schema": schema,
    }


def _sarif_scan_properties(result: dict, code: int, contract=None) -> dict:
    coverage = result.get("static_security", {}).get("audit_coverage", {})
    coverage = coverage.get("python_ast_security", coverage)
    keys = (
        "complete",
        "measurement_state",
        "files_discovered",
        "files_attempted",
        "files_audited",
        "inventory_complete",
        "audit_rate",
    )
    properties = {
        "state": result.get("state", "INVALID"),
        "verdict": result.get("verdict", "INCOMPLETE"),
        "exitCode": code,
        "releaseApproval": False,
        "claimBoundary": "Output adaptation does not independently validate evidence or grant release approval.",
        "staticCoverage": {k: coverage[k] for k in keys if k in coverage},
        "deepLanes": [
            {"measurementId": row.get("measurement_id"), "state": row.get("state")}
            for row in (result.get("deep_audit") or {}).get("lanes", [])
        ],
    }
    scan_hash = result.get("scan_sha256")
    if isinstance(scan_hash, str) and re.fullmatch("[0-9a-f]{64}", scan_hash):
        properties["scanSha256"] = scan_hash
    if partition := result.get("source_partition"):
        properties["sourcePartition"] = partition
    if integrity := result.get("text_integrity"):
        properties["stagedTextIntegrity"] = {
            key: integrity[key]
            for key in (
                "coverage",
                "omitted",
                "omitted_count",
                "unsupported_extensions",
            )
        }
    if "file_policy" in result:
        properties["filePolicy"] = result["file_policy"]
    properties.update(_sarif_native_context(result))
    properties["contractSha256"] = (contract or scan_output_contract())[
        "contract_sha256"
    ]
    return properties


def _sarif_native_context(result: dict) -> dict:
    security = result.get("static_security") or {}
    policy = security.get("policy_scopes", {}).get("native_static", {}).get("state")
    properties = {"nativePolicyState": policy} if policy is not None else {}
    native = (result.get("deep_audit") or {}).get("native_domains") or {}
    properties["nativeDomains"] = [
        {
            "measurementId": row.get("measurement_id"),
            "state": row.get("state"),
            **(
                {"sourceCurrent": row["result"]["source_current"]}
                if isinstance(row.get("result"), dict)
                and "source_current" in row["result"]
                else {}
            ),
        }
        for row in native.get("domains", [])
    ]
    return properties


def _scan_execution_successful(result: dict) -> bool:
    """Separate completed findings from an analyzer that could not execute."""
    static = result.get("static_security", {})
    layers = [
        result,
        static,
        static.get("python_ast_security", {}),
        result.get("deep_audit"),
    ]
    return all(
        layer.get("state") not in {"INVALID", "ERROR"}
        and not str(layer.get("schema", "")).endswith(".error.v1")
        and layer.get("audit_coverage", {}).get("measurement_state")
        not in {"invalid", "error", "failed"}
        for layer in layers
        if isinstance(layer, dict)
    )


def _scan_sarif(result: dict, code: int, *, contract: dict) -> dict:
    findings = _scan_findings(result)
    rows = [_sarif_result(row) for row in findings]
    accepted = {
        entry["finding_id"]: entry
        for entry in (result.get("gate") or {}).get("accepted_findings", [])
    }
    for row, finding in zip(rows, findings):
        if entry := accepted.get(finding.get("finding_id")):
            row["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": entry["reason"],
                }
            ]
    notifications = []
    if result.get("state") != "PASS" or result.get("verdict") != "PASS":
        notifications.append(
            {
                "level": "warning",
                "message": {
                    "text": "Scan is not PASS; findings or evidence gaps remain. No release approval is granted."
                },
            }
        )
    if any("locations" not in row for row in rows):
        notifications.append(
            {
                "level": "warning",
                "message": {
                    "text": "Some findings lack a safe known source location; no location or column was inferred."
                },
            }
        )
    invocation = {"executionSuccessful": _scan_execution_successful(result)}
    if notifications:
        invocation["toolExecutionNotifications"] = notifications
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Code Factory",
                        "rules": [
                            {"id": key} for key in sorted({r["ruleId"] for r in rows})
                        ],
                    }
                },
                "results": rows,
                "invocations": [invocation],
                "properties": _sarif_scan_properties(result, code, contract),
            }
        ],
    }


LANGUAGES = {
    "python": ".py .pyi",
    "javascript": ".js .jsx .mjs .cjs",
    "typescript": ".ts .tsx .mts .cts",
    "java": ".java",
    "kotlin": ".kt .kts",
    "go": ".go",
    "rust": ".rs",
    "swift": ".swift",
    "c": ".c .h",
    "cpp": ".cpp .cc .cxx .hpp",
    "csharp": ".cs",
    "ruby": ".rb .erb .gemspec",
    "php": ".php .phtml",
    "shell": ".sh .bash .zsh",
    "powershell": ".ps1 .psm1 .psd1",
    "web": ".html .htm .vue .svelte .css .scss",
    "configuration": ".json .jsonc .yml .yaml .toml .ini .cfg .xml .gradle .tf .tfvars .properties .csproj .props .targets .sln .slnx .qls",
    "dependency": ".lock .sum .dll .jar",
    "archive": ".gz",
    "batch": ".bat .cmd",
    "codeql": ".ql .qll",
    "source-fixture": ".fixture",
    "patch": ".patch .diff",
    "notebook": ".ipynb",
    "data": ".md .rst .txt .adoc .csv .tsv .png .jpg .jpeg .gif .ico .webp .pdf .woff .woff2 .ttf .mp4 .wav .mp3",
    "document-code": ".svg .mdc",
    "structured-data": ".jsonl .sarif .cff",
    "log": ".log",
}
LANGUAGE_BY_SUFFIX = {
    ext: lang for lang, group in LANGUAGES.items() for ext in group.split()
}
DATA_BASENAMES = frozenset(
    "license license-apache license-mit sha256sums notice authors codeowners "
    ".gitignore .gitattributes .dockerignore .editorconfig".split()
)
DEPENDENCY_BASENAMES = frozenset(
    "requirements.txt poetry.lock uv.lock package-lock.json yarn.lock go.mod go.sum cargo.lock packages.config packages.lock.json".split()
)


_SHEBANG_EXECUTABLE = re.compile(
    rb"(?P<python>python(?:[23](?:\.[0-9]+)?)?)|(?P<javascript>node(?:js)?)|"
    rb"(?P<php>php)|(?P<ruby>ruby)|(?P<swift>swift)|(?P<kotlin>kotlinc?)|"
    rb"(?P<powershell>(?:pwsh|powershell)(?:\.exe)?)|"
    rb"(?P<shell>sh|bash|dash|ash|ksh|zsh)"
)


def _interpreter_language(first: bytes) -> str:
    """Recognize the explicit executable in a direct or simple env shebang."""
    directive = first[2:].removesuffix(b"\r").strip(b" \t")
    if not directive.startswith(b"/") or b"\0" in directive or b"\r" in directive:
        return "unknown"
    command, *args = re.split(rb"[ \t]+", directive, maxsplit=3)
    if command.rsplit(b"/", 1)[-1] == b"env":
        if len(args) == 1:
            command = args[0]
        elif args and args[0] == b"-S":
            command = args[1]
        else:
            return "unknown"
        # env -S can change the executable through expansion, quoting or escaping.
        if not re.fullmatch(rb"[A-Za-z0-9_./+-]+", command):
            return "unknown"
    match = _SHEBANG_EXECUTABLE.fullmatch(command.rsplit(b"/", 1)[-1])
    return match.lastgroup if match else "unknown"


def source_language(name: str, raw: bytes) -> str:
    """Classify source paths and interpreter markers."""
    path = Path(name)
    suffix, base = path.suffix.lower(), path.name.lower()
    if base in {"dockerfile", "makefile", "justfile", "procfile"}:
        return "configuration"
    if base in DEPENDENCY_BASENAMES:
        return "dependency"
    if raw.startswith(b"#!"):
        line_end = raw.find(b"\n")
        return _interpreter_language(raw if line_end < 0 else raw[:line_end])
    if base in {".npmrc", ".vscodeignore", "manifest.in", "env.example"}:
        return "configuration"
    if base in DATA_BASENAMES:
        return "data"
    return LANGUAGE_BY_SUFFIX.get(suffix, "ruby" if base == "gemfile" else "unknown")
