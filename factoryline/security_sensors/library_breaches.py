"""Known-vulnerable dependency check against OSV.dev (keyless).

One batched POST per up to OSV_CHUNK packages to /v1/querybatch, cached for
the life of the process. Only package ecosystem, name and version leave the
machine. OSV is the only network call in this module.

Result per package: CLEAN, BREACH (known advisory ids), UNKNOWN (OSV could not
be reached or answered badly, or the package was beyond the cap) or UNPINNED
(no exact version, so there is nothing to look up). `gate` decides pass/fail;
use fail_closed=True in release pipelines so UNKNOWN and UNPINNED fail the gate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import threading
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Iterable

import tomllib

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_CHUNK = 500  # OSV accepts up to 1000 queries per batch
TIMEOUT_S = 20
DEFAULT_MAX_PACKAGES = 5000  # above this, extra packages are reported UNKNOWN

UA = {
    "User-Agent": "code-factory-security-sensors/0.2 (+https://github.com/zrk222/code-factory)"
}
ECOSYSTEM_NAMES = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
    "rubygems": "RubyGems",
    "packagist": "Packagist",
    "cargo": "crates.io",
}

Fetch = Callable[[list[dict]], list[dict]]
_CACHE: dict[tuple[str, str, str], tuple[str, ...]] = {}
_CACHE_LOCK = threading.Lock()

_REQ_LINE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<spec>[^;#]*)"
)
_EXACT = re.compile(r"^===?\s*(?P<ver>[A-Za-z0-9][A-Za-z0-9.!+_-]*)\s*(?:--.*)?$")


def _valid_lock_packages(packages):
    return bool(packages) and all(
        isinstance(p, dict)
        and all(isinstance(p.get(k), str) and p[k].strip() for k in ("name", "version"))
        for p in packages
    )


def _cargo_lock_policy(text, row, toml_parser, policy_mapping):
    parser = toml_parser()
    if not parser:
        return "missing_parser", ()
    data = parser.loads(text)
    version, packages = data.get("version"), data.get("package")
    if (
        type(version) is not int
        or version not in range(1, 5)
        or not isinstance(packages, list)
        or not _valid_lock_packages(packages)
    ):
        return "unsupported_dependency", ()
    row["rules_checked"] = len(packages)
    return "cargo_lock", policy_mapping(data)


def _composer_lock_policy(text, row, parse_json, policy_mapping):
    data = parse_json(text)
    if not isinstance(data, dict):
        return "unsupported_dependency", ()
    chash, pkgs, dev = (
        data.get("content-hash"),
        data.get("packages"),
        data.get("packages-dev", []),
    )
    all_pkgs = [*pkgs, *dev] if isinstance(pkgs, list) and isinstance(dev, list) else []
    if not (
        isinstance(chash, str) and chash.strip() and _valid_lock_packages(all_pkgs)
    ):
        return "unsupported_dependency", ()
    row["rules_checked"] = len(all_pkgs)
    return "composer_lock", policy_mapping(data)


def _http_fetch(queries: list[dict]) -> list[dict]:
    body = json.dumps({"queries": queries}).encode()
    req = urllib.request.Request(
        OSV_BATCH, data=body, headers={**UA, "Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
        data = json.loads(r.read().decode())
    results = data.get("results")
    if not isinstance(results, list) or len(results) != len(queries):
        raise ValueError("OSV returned a result list of the wrong length")
    return results


def parse_requirements(text: str) -> list[tuple[str, str, str]]:
    """(ecosystem, name, version) for each requirement. `version` is "" when
    the line has no exact pin (>=, ~=, <, bare name): those become UNPINNED."""
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-")):
            continue
        m = _REQ_LINE.match(line)
        if not m:
            continue
        spec = m.group("spec").strip()
        ex = _EXACT.match(spec.split(",")[0].strip()) if "," not in spec else None
        out.append(("PyPI", m.group("name"), ex.group("ver") if ex else ""))
    return out


def format_dependency_checks(dependencies: dict) -> str:
    state = dependencies.get("state")
    if state in ("OK", "PARTIAL"):
        return (
            f"deps     : {dependencies['checked_count']} packages from {len(dependencies['manifests'])} manifest(s): "
            f"{dependencies['breach_count']} with known advisories, {dependencies['unknown_count']} unknown, "
            f"{dependencies['unpinned_count']} unpinned"
            + (" (OSV unreachable for some)" if dependencies["unknown_count"] else "")
            + (
                " (manifest coverage incomplete)"
                if len(dependencies.get("manifest_sha256", dependencies["manifests"]))
                != len(dependencies["manifests"])
                else ""
            )
        )
    if state == "NO_MANIFESTS":
        return "deps     : no requirements or lockfiles found"
    if state == "ERROR":
        return f"deps     : check failed ({dependencies.get('message', '')})"
    return ""


def _locked_version(value):
    # Do not forward URL, range or local-path values as package versions.
    if isinstance(value, str) and re.fullmatch(r"[0-9][A-Za-z0-9.!+_-]*", value):
        return value
    return ""


def _lock_v2(pkgs: dict) -> list[tuple[str, str, str]]:
    out = []
    for key, meta in pkgs.items():
        if not key or (isinstance(meta, dict) and meta.get("link") is True):
            continue
        name = key.rsplit("node_modules/", 1)[-1]  # prefix, not char-strip
        if not name or not isinstance(meta, dict):
            raise ValueError("invalid npm package entry")
        out.append(("npm", name, _locked_version(meta.get("version"))))
    return out


def _lock_v1(deps: dict) -> list[tuple[str, str, str]]:
    out = []
    for name, meta in deps.items():
        if not isinstance(meta, dict):
            raise ValueError("invalid npm dependency entry")
        out.append(("npm", name, _locked_version(meta.get("version"))))
        if isinstance(meta.get("dependencies"), dict):
            out.extend(_lock_v1(meta["dependencies"]))
    return out


def parse_package_lock(text: str) -> list[tuple[str, str, str]]:
    """npm package-lock.json: v2/v3 `packages`, falling back to v1 `dependencies`."""
    data = json.loads(text)
    if isinstance(data.get("packages"), dict):
        return _lock_v2(data["packages"])
    if isinstance(data.get("dependencies"), dict):
        return _lock_v1(data["dependencies"])
    return []


def parse_pipfile_lock(text: str) -> list[tuple[str, str, str]]:
    data = json.loads(text)
    out = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            ver = str((meta or {}).get("version", "")).removeprefix("==")
            out.append(("PyPI", name, _locked_version(ver)))
    return out


def _parse_toml_packages(text: str, ecosystem: str) -> list[tuple[str, str, str]]:
    packages = tomllib.loads(text).get("package", [])
    if not isinstance(packages, list):
        raise ValueError("lockfile packages must be an array")
    out = []
    for package in packages:
        if not isinstance(package, dict):
            raise ValueError("invalid lockfile package")
        name = package.get("name")
        version = _locked_version(package.get("version"))
        if not isinstance(name, str) or not re.fullmatch(
            r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name
        ):
            raise ValueError("invalid lockfile package name")
        if not version:
            raise ValueError("invalid lockfile package version")
        out.append((ecosystem, name, version))
    return out


def parse_cargo_lock(text: str) -> list[tuple[str, str, str]]:
    """Rust Cargo.lock: extract pinned crates.io package name/version pairs."""
    return _parse_toml_packages(text, "crates.io")


_GO_SUM_ROW = re.compile(
    r"(\S+) v([0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+-]*)(?:/go\.mod)? h1:[A-Za-z0-9+/]+=*"
)


def parse_go_sum(text: str) -> list[tuple[str, str, str]]:
    """Go go.sum: extract pinned module/version pairs."""
    pairs: dict[tuple[str, str, str], None] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        match = _GO_SUM_ROW.fullmatch(" ".join(line.split()))
        if not match:
            raise ValueError("invalid Go checksum entry")
        module, version = match.groups()
        pairs[("Go", module, version)] = None
    return list(pairs)


def parse_poetry_lock(text: str) -> list[tuple[str, str, str]]:
    """Python poetry.lock: extract pinned PyPI package name/version pairs."""
    return _parse_toml_packages(text, "PyPI")


def parse_manifest(path: Path) -> list[tuple[str, str, str]]:
    return _parse_text(path.name.lower(), path.read_text(encoding="utf-8"))


def _parse_text(name: str, text: str):
    if not _manifest_name(name):
        raise ValueError("unsupported dependency manifest")
    if name == "package-lock.json":
        return parse_package_lock(text)
    if name == "pipfile.lock":
        return parse_pipfile_lock(text)
    if name == "poetry.lock":
        return parse_poetry_lock(text)
    if name == "cargo.lock":
        return parse_cargo_lock(text)
    if name == "go.sum":
        return parse_go_sum(text)
    return parse_requirements(text)


def discover_manifests(root: Path, *, brief: bool = False) -> list[Path]:
    """requirements*.txt, package-lock.json, Pipfile.lock, poetry.lock, Cargo.lock and go.sum under root
    (skipping vendored and build directories), in sorted order."""
    skip = {"node_modules", ".git", ".venv", "venv", "dist", "build", "__pycache__"}
    if brief:
        skip.add(".factory")
    found = []
    for directory, children, names in os.walk(root):
        children[:] = [name for name in children if name not in skip]
        for name in names:
            if _manifest_name(name.lower()):
                path = Path(directory, name)
                if path.is_file() and not path.is_symlink():
                    found.append(path)
    return sorted(found)


def _manifest_name(name: str) -> bool:
    return name in (
        "package-lock.json",
        "pipfile.lock",
        "poetry.lock",
        "cargo.lock",
        "go.sum",
    ) or (name.startswith("requirements") and name.endswith(".txt"))


def _entry(key: tuple[str, str, str], status: str, **extra) -> dict:
    eco, name, ver = key
    return {"ecosystem": eco, "name": name, "version": ver, "status": status, **extra}


def _from_ids(key: tuple[str, str, str], ids: tuple[str, ...]) -> dict:
    return _entry(key, "BREACH" if ids else "CLEAN", vuln_ids=list(ids))


def _advisories(result: dict) -> tuple[str, ...]:
    # OSV uses an empty object for a clean result. Null, service errors and
    # pagination cannot certify absence, even with the expected batch length.
    if not isinstance(result, dict) or result.keys() - {"vulns"}:
        raise ValueError("incomplete advisory response")
    rows = result.get("vulns", [])
    if not isinstance(rows, list):
        raise ValueError("invalid advisory list")
    ids = set()
    for row in rows:
        key = row.get("id") if isinstance(row, dict) else None
        if not isinstance(key, str) or not key.strip():
            raise ValueError("missing advisory id")
        ids.add(key)
    return tuple(sorted(ids))


def _query_chunk(chunk: list, fetch: Fetch, entries: dict) -> None:
    queries = [
        {"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk
    ]
    try:
        results = fetch(queries)
        if not isinstance(results, list) or len(results) != len(chunk):
            raise ValueError("result count mismatch")
    except Exception as exc:  # network or protocol failure: UNKNOWN, never CLEAN
        for key in chunk:
            entries[key] = _entry(key, "UNKNOWN", error=str(exc)[:80])
        return
    for key, res in zip(chunk, results):
        try:
            ids = _advisories(res)
        except ValueError as exc:
            entries[key] = _entry(key, "UNKNOWN", error=str(exc))
            continue
        with _CACHE_LOCK:
            _CACHE[key] = ids
        entries[key] = _from_ids(key, ids)


def _classify(uniq: list, max_pkgs: int) -> tuple[dict, list]:
    """Resolve what needs no lookup; return (entries, keys still to query)."""
    entries: dict = {}
    todo = []
    for i, key in enumerate(uniq):
        if not key[2]:
            entries[key] = _entry(key, "UNPINNED")
        elif i >= max_pkgs:
            entries[key] = _entry(key, "UNKNOWN", error="over package cap")
        else:
            with _CACHE_LOCK:
                cached = _CACHE.get(key)
            if cached is not None:
                entries[key] = _from_ids(key, cached)
            else:
                todo.append(key)
    return entries, todo


def check_dependencies(
    pairs: Iterable[tuple[str, str, str]],
    max_pkgs: int = DEFAULT_MAX_PACKAGES,
    fetch: Fetch | None = None,
) -> dict:
    """pairs: (ecosystem, name, version). `fetch` is injectable for tests."""
    fetch = fetch or _http_fetch
    uniq = list(
        dict.fromkeys(  # de-duplicate, keep order
            (ECOSYSTEM_NAMES.get(eco.lower(), eco), name, ver)
            for eco, name, ver in pairs
        )
    )
    entries, todo = _classify(uniq, max_pkgs)
    for start in range(0, len(todo), OSV_CHUNK):
        _query_chunk(todo[start : start + OSV_CHUNK], fetch, entries)
    checked = [entries[k] for k in uniq]
    return {
        "schema": "factory.library-breach-check.v2",
        "source": "osv.dev querybatch (live, keyless)",
        "checked": checked,
        "breaches": [c for c in checked if c["status"] == "BREACH"],
        "checked_count": len(checked),
        "unknown_count": sum(c["status"] == "UNKNOWN" for c in checked),
        "unpinned_count": sum(c["status"] == "UNPINNED" for c in checked),
    }


def _complete_manifest(name, text, parsed):
    if name in (
        "package-lock.json",
        "pipfile.lock",
        "poetry.lock",
        "cargo.lock",
        "go.sum",
    ):
        return True
    # Includes, editable/path declarations and unparsed lines require review.
    declarations = sum(
        1
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )
    return declarations == parsed


def check_manifests(paths: Iterable[Path], **kw) -> dict:
    pairs, used, pins = [], [], {}
    for path in map(Path, paths):
        used.append(str(path))
        name = path.name.lower()
        if not _manifest_name(name):
            continue
        if path.is_symlink() or path.resolve() != path.absolute() or not path.is_file():
            continue
        data = path.read_bytes()
        try:
            text = data.decode("utf-8-sig")
            parsed = _parse_text(name, text)
        except ValueError:
            continue
        pairs.extend(parsed)
        if parsed and _complete_manifest(name, text, len(parsed)):
            pins[str(path)] = hashlib.sha256(data).hexdigest()
    report = check_dependencies(pairs, **kw)
    report["manifests"] = used
    report["manifest_sha256"] = pins
    return report


_PURL_TYPES = {
    "PyPI": "pypi",
    "npm": "npm",
    "Go": "golang",
    "crates.io": "cargo",
    "RubyGems": "gem",
    "Packagist": "composer",
}
_PERMISSIVE_LICENSES = frozenset(
    {
        "MIT",
        "APACHE-2.0",
        "BSD-2-CLAUSE",
        "BSD-3-CLAUSE",
        "ISC",
        "0BSD",
        "UNLICENSE",
        "CC0-1.0",
        "ZLIB",
        "PSF-2.0",
        "BSL-1.0",
    }
)
_WEAK_COPYLEFT_LICENSES = frozenset(
    {
        "LGPL-2.1-ONLY",
        "LGPL-2.1-OR-LATER",
        "LGPL-3.0-ONLY",
        "LGPL-3.0-OR-LATER",
        "MPL-2.0",
        "EPL-2.0",
    }
)
_STRONG_COPYLEFT_LICENSES = frozenset(
    {
        "GPL-2.0-ONLY",
        "GPL-2.0-OR-LATER",
        "GPL-3.0-ONLY",
        "GPL-3.0-OR-LATER",
        "AGPL-3.0-ONLY",
        "AGPL-3.0-OR-LATER",
        "SSPL-1.0",
        "EUPL-1.2",
        "GPL-2.0",
        "GPL-3.0",
        "AGPL-3.0",
    }
)


def _purl(eco: str, name: str, version: str) -> str:
    ptype = _PURL_TYPES.get(eco, eco.lower())
    return f"pkg:{ptype}/{name}@{version}" if version else f"pkg:{ptype}/{name}"


def generate_cyclonedx_sbom(
    report: dict,
    *,
    project_name: str = "workspace",
    project_version: str = "0.0.0",
) -> dict:
    """Generate a CycloneDX 1.5 JSON SBOM directly from a dependency check report."""
    components = []
    vulnerabilities = []
    for item in report.get("checked", []):
        eco = str(item.get("ecosystem", ""))
        name = str(item.get("name", ""))
        ver = str(item.get("version", ""))
        ref = _purl(eco, name, ver)
        comp = {
            "type": "library",
            "bom-ref": ref,
            "name": name,
            "version": ver or "unpinned",
            "purl": ref,
        }
        if item.get("license"):
            comp["licenses"] = [{"license": {"id": str(item["license"])}}]
        components.append(comp)
        for adv in item.get("vuln_ids") or item.get("advisories") or ():
            vulnerabilities.append({"id": str(adv), "affects": [{"ref": ref}]})
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": project_name,
                "version": project_version,
            }
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
    }


def generate_spdx_sbom(report: dict, *, project_name: str = "workspace") -> dict:
    """Generate an SPDX 2.3 JSON SBOM directly from a dependency check report."""
    packages = []
    relationships = []
    for idx, item in enumerate(report.get("checked", []), 1):
        eco = str(item.get("ecosystem", ""))
        name = str(item.get("name", ""))
        ver = str(item.get("version", ""))
        spdx_id = f"SPDXRef-Package-{idx}"
        license_id = str(item.get("license") or "NOASSERTION")
        packages.append(
            {
                "SPDXID": spdx_id,
                "name": name,
                "versionInfo": ver or "NOASSERTION",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": license_id,
                "licenseDeclared": license_id,
                "copyrightText": "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": _purl(eco, name, ver),
                    }
                ],
            }
        )
        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": spdx_id,
            }
        )
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": project_name,
        "documentNamespace": f"https://code-factory.local/spdx/{project_name}",
        "creationInfo": {
            "created": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": ["Tool: Code Factory"],
        },
        "packages": packages,
        "relationships": relationships,
    }


_SPDX_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")
_SPDX_ID_RE = re.compile(r"[A-Z0-9][A-Z0-9.-]*\+?")
_SPDX_OPERATORS = {"AND", "OR", "WITH"}
_SPDX_EXCEPTIONS = {
    "AUTOCONF-EXCEPTION-2.0",
    "AUTOCONF-EXCEPTION-3.0",
    "BISON-EXCEPTION-2.2",
    "CLASSPATH-EXCEPTION-2.0",
    "FONT-EXCEPTION-2.0",
    "GCC-EXCEPTION-2.0",
    "GCC-EXCEPTION-3.1",
    "LLVM-EXCEPTION",
    "OPENSSL-EXCEPTION",
}
_SPDX_VERDICT_ORDER = {
    "AND": ("BLOCK", "UNKNOWN", "PASS"),
    "OR": ("PASS", "UNKNOWN", "BLOCK"),
}


def _eval_spdx_atom(token: str, commercial_or_permissive: bool) -> str:
    norm = token.strip().upper()
    if not norm or norm in {"UNKNOWN", "NOASSERTION", "NONE"}:
        return "UNKNOWN"
    if commercial_or_permissive and norm in _STRONG_COPYLEFT_LICENSES:
        return "BLOCK"
    if (
        norm in _PERMISSIVE_LICENSES
        or norm in _WEAK_COPYLEFT_LICENSES
        or not commercial_or_permissive
    ):
        return "PASS"
    return "UNKNOWN"


class _SpdxParser:
    def __init__(self, expr: str, commercial_or_permissive: bool) -> None:
        self.tokens = _SPDX_TOKEN_RE.findall(expr.upper())
        self.pos = 0
        self.commercial_or_permissive = commercial_or_permissive

    def accept(self, token: str) -> bool:
        if self.pos < len(self.tokens) and self.tokens[self.pos] == token:
            self.pos += 1
            return True
        return False

    def parse_chain(self, operator: str, operand: Callable[[], str]) -> str:
        order = _SPDX_VERDICT_ORDER[operator]
        verdict = operand()
        while self.accept(operator):
            verdict = min(verdict, operand(), key=order.index)
        return verdict

    def parse_atom(self) -> str:
        if self.accept("("):
            verdict = self.parse_or()
            if not self.accept(")"):
                raise ValueError("unclosed SPDX group")
            return verdict
        token = self.tokens[self.pos]
        if token in _SPDX_OPERATORS or not _SPDX_ID_RE.fullmatch(token):
            raise ValueError("invalid SPDX license identifier")
        self.pos += 1
        if self.accept("WITH"):
            if self.tokens[self.pos] not in _SPDX_EXCEPTIONS:
                raise ValueError("unrecognized SPDX exception")
            self.pos += 1
        return _eval_spdx_atom(token, self.commercial_or_permissive)

    def parse_and(self) -> str:
        return self.parse_chain("AND", self.parse_atom)

    def parse_or(self) -> str:
        return self.parse_chain("OR", self.parse_and)


def _eval_spdx_expression(expr: str, commercial_or_permissive: bool) -> str:
    """Evaluate compound SPDX expressions supporting parentheses, WITH, AND, and OR."""
    parser = _SpdxParser(expr, commercial_or_permissive)
    try:
        verdict = parser.parse_or()
    except (IndexError, ValueError, RecursionError):
        return "UNKNOWN"
    return verdict if parser.pos == len(parser.tokens) else "UNKNOWN"


def _license_verdict(violations: list, unknown: list, allow_unknown: bool) -> str:
    if violations:
        return "BLOCK"
    if unknown and not allow_unknown:
        return "INCOMPLETE"
    return "PASS"


def evaluate_license_compliance(
    packages: Iterable[dict],
    *,
    project_license: str = "MIT",
    allow_unknown: bool = False,
    allowlist: Iterable[str] | None = None,
) -> dict:
    """Flag strong-copyleft leaks (GPL/AGPL/SSPL) across simple & compound SPDX expressions."""
    proj_norm = str(project_license or "MIT").strip().upper()
    commercial_or_permissive = (
        proj_norm in _PERMISSIVE_LICENSES or proj_norm == "PROPRIETARY"
    )
    exempt = {str(p).lower() for p in (allowlist or ())}
    violations = []
    unknown = []
    checked = 0
    for pkg in packages:
        checked += 1
        name = str(pkg.get("name", "unknown"))
        if name.lower() in exempt:
            continue
        lic = str(pkg.get("license") or "").strip()
        outcome = _eval_spdx_expression(lic, commercial_or_permissive)
        if outcome == "UNKNOWN":
            unknown.append(
                {
                    "name": name,
                    "license": lic or "NOASSERTION",
                    "reason": "unknown_license",
                }
            )
        elif outcome == "BLOCK":
            violations.append(
                {
                    "name": name,
                    "license": lic,
                    "reason": f"strong copyleft ({lic}) incompatible with {project_license}",
                }
            )
    return {
        "schema": "factory.license-compliance.v1",
        "project_license": project_license,
        "verdict": _license_verdict(violations, unknown, allow_unknown),
        "checked_count": checked,
        "violations": violations,
        "unknown": unknown,
    }


def attach_code_provenance(
    receipt: dict[str, Any],
    *,
    author_kind: str,
    source_sha256: str,
    agent_model: str | None = None,
    agent_provider: str | None = None,
) -> dict[str, Any]:
    """Embed hash-bound AI-vs-human code provenance inside an evidence receipt."""
    if author_kind not in {"human", "ai_agent", "co_authored"}:
        raise ValueError("author_kind must be human, ai_agent, or co_authored")
    if not re.fullmatch(r"[0-9a-f]{64}", str(source_sha256 or "")):
        raise ValueError("source_sha256 must be a lowercase 64-hex SHA-256 digest")
    core = {
        "schema": "factory.code-provenance.v1",
        "author_kind": author_kind,
        "source_sha256": source_sha256,
        "agent_model": str(agent_model)[:80] if agent_model else None,
        "agent_provider": str(agent_provider)[:80] if agent_provider else None,
        "privacy": {"contains_raw_prompt": False, "contains_credentials": False},
    }
    provenance = {
        **core,
        "provenance_sha256": hashlib.sha256(
            json.dumps(
                core, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        ).hexdigest(),
    }
    return {**receipt, "code_provenance": provenance}


def verify_reproducible_builds(
    build_a: dict[str, str],
    build_b: dict[str, str],
    *,
    builder_a: str = "env-a",
    builder_b: str = "env-b",
) -> dict[str, Any]:
    """Verify bit-for-bit SHA-256 artifact parity across two isolated hermetic builds."""
    if not build_a or not build_b:
        return {
            "schema": "factory.reproducible-build.v1",
            "verdict": "BLOCK",
            "reproducible": False,
            "reason": "both build artifact manifests must be non-empty",
            "mismatches": [],
            "missing_in_b": sorted(build_a),
            "extra_in_b": sorted(build_b),
        }
    mismatches = []
    missing_in_b = sorted(set(build_a) - set(build_b))
    extra_in_b = sorted(set(build_b) - set(build_a))
    for name in sorted(set(build_a) & set(build_b)):
        da, db = str(build_a[name]).lower(), str(build_b[name]).lower()
        if (
            not (
                re.fullmatch(r"[0-9a-f]{64}", da) and re.fullmatch(r"[0-9a-f]{64}", db)
            )
            or da != db
        ):
            mismatches.append({"artifact": name, builder_a: da, builder_b: db})
    ok = not mismatches and not missing_in_b and not extra_in_b
    core = {
        "schema": "factory.reproducible-build.v1",
        "builders": [builder_a, builder_b],
        "artifact_count": len(build_a),
        "verdict": "PASS" if ok else "BLOCK",
        "reproducible": ok,
        "mismatches": mismatches,
        "missing_in_b": missing_in_b,
        "extra_in_b": extra_in_b,
    }
    return {
        **core,
        "reproducibility_sha256": hashlib.sha256(
            json.dumps(
                core, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        ).hexdigest(),
    }


_C_DECL_RE = re.compile(
    r"(?m)^\s*(?:extern\s+(?:\"C\"\s+)?|EXPORT\s+|__declspec\s*\(\s*dllexport\s*\)\s+)?([A-Za-z_][\w\s\*]+?)\s+([A-Za-z_]\w*)\s*(\([^;{}]*\))\s*;"
)
_TS_EXPORT_RE = re.compile(
    r"(?m)^\s*export\s+(?:declare\s+)?(?:function|const|class|interface|type)\s+([A-Za-z_]\w*)\s*([^\n;{]*)"
)


def extract_c_abi_symbols(header_text: str) -> dict[str, str]:
    """Extract exported C function symbol -> normalized signature map from a .h header."""
    out: dict[str, str] = {}
    for ret, name, params in _C_DECL_RE.findall(header_text):
        sig = f"{' '.join(ret.split())} {' '.join(params.split())}"
        out[name] = sig
    return out


def extract_ts_exports(dts_text: str) -> dict[str, str]:
    """Extract exported TypeScript symbol -> normalized declaration map from a .d.ts file."""
    return {
        name: " ".join(sig.split()) for name, sig in _TS_EXPORT_RE.findall(dts_text)
    }


def verify_abi_compatibility(
    baseline_exports: dict[str, str],
    candidate_exports: dict[str, str],
    *,
    required_targets: Iterable[str] | None = None,
    built_targets: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Verify public ABI symbol stability and multi-target cross-compilation completeness."""
    removed = sorted(set(baseline_exports) - set(candidate_exports))
    added = sorted(set(candidate_exports) - set(baseline_exports))
    changed = [
        {
            "symbol": sym,
            "baseline": baseline_exports[sym],
            "candidate": candidate_exports[sym],
        }
        for sym in sorted(set(baseline_exports) & set(candidate_exports))
        if baseline_exports[sym] != candidate_exports[sym]
    ]
    req = sorted(set(required_targets or ()))
    built = sorted(set(built_targets or ()))
    missing_targets = sorted(set(req) - set(built))
    compatible = not removed and not changed and not missing_targets
    core = {
        "schema": "factory.abi-verification.v1",
        "verdict": "PASS" if compatible else "BLOCK",
        "compatible": compatible,
        "removed_symbols": removed,
        "changed_signatures": changed,
        "added_symbols": added,
        "required_targets": req,
        "built_targets": built,
        "missing_targets": missing_targets,
    }
    return {
        **core,
        "abi_sha256": hashlib.sha256(
            json.dumps(
                core, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        ).hexdigest(),
    }


def _require_passing_ci_state(data: dict, label: str) -> None:
    states = [data[key] for key in ("verdict", "state", "status") if key in data]
    if not states:
        raise ValueError(f"{label}: missing verdict/state in evidence")
    for state in states:
        if not isinstance(state, str) or state.upper() not in {"PASS", "OK", "CLEAN"}:
            raise ValueError(f"{label}: non-passing verdict {state}")


def _require_nonblocking_ci_finding(row: object, label: str) -> None:
    if not isinstance(row, dict):
        raise ValueError(f"{label}: finding must be a JSON object")
    levels = [row[key] for key in ("severity", "level") if key in row]
    if not levels:
        raise ValueError(f"{label}: finding must declare severity or level")
    for level in levels:
        if not isinstance(level, str):
            raise ValueError(f"{label}: finding severity must be a string")
        normalized = level.strip().lower()
        if normalized in {"critical", "error", "fatal", "high"}:
            raise ValueError(f"{label}: blocking {normalized} finding present")
        if normalized not in {
            "info",
            "low",
            "medium",
            "none",
            "note",
            "warning",
            "warn",
        }:
            raise ValueError(f"{label}: unrecognized finding severity {level}")


def verify_ci_evidence_json(path: Path | str, *, label: str = "gate") -> dict:
    """Fail-closed CI evidence checker: refuses missing, invalid, INCOMPLETE, or BLOCK reports."""
    target = Path(path)
    if not target.is_file():
        raise ValueError(f"{label}: missing evidence file {target}")
    raw = target.read_text(encoding="utf-8-sig").strip()
    if not raw:
        raise ValueError(f"{label}: evidence file is empty")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"{label}: evidence payload must be a JSON object")
    _require_passing_ci_state(data, label)
    findings = data.get("findings", [])
    if not isinstance(findings, list):
        raise ValueError(f"{label}: findings must be a JSON array")
    for row in findings:
        _require_nonblocking_ci_finding(row, label)
    return data


def _incomplete_dependency_report(report: dict) -> bool:
    return (
        bool(report.get("unknown_count"))
        or bool(report.get("unpinned_count"))
        or report.get("manifest_sha256", {}).keys() != set(report.get("manifests", []))
    )


def gate(
    report: dict,
    fail_on: str = "BREACH",
    fail_closed: bool = False,
    unknown_is_failure: bool | None = None,
    license_report: dict | None = None,
) -> bool:
    """CI gate predicate: True = pass. fail_closed also fails on UNKNOWN and
    UNPINNED results (nothing was verified for those packages).
    `unknown_is_failure` is the old name for fail_closed."""
    if unknown_is_failure is not None:
        fail_closed = unknown_is_failure
    if fail_on == "BREACH" and report.get("breaches"):
        return False
    if license_report is not None:
        lv = license_report.get("verdict")
        if lv == "BLOCK" or (fail_closed and lv != "PASS"):
            return False
    return not (fail_closed and _incomplete_dependency_report(report))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="library_breaches")
    ap.add_argument(
        "target",
        nargs="?",
        default=".",
        help="directory to search for manifests, or a manifest file",
    )
    ap.add_argument(
        "--fail-closed",
        action="store_true",
        help="also fail when a package is UNKNOWN or UNPINNED",
    )
    args = ap.parse_args(argv)
    t = Path(args.target)
    paths = [t] if t.is_file() else discover_manifests(t)
    if not paths:
        print(json.dumps({"error": f"no manifests found under {t}"}))
        return 2 if args.fail_closed else 0
    report = check_manifests(paths)
    json.dump(report, sys.stdout, indent=1)
    sys.stdout.write("\n")
    return 0 if gate(report, fail_closed=args.fail_closed) else 1


if __name__ == "__main__":
    raise SystemExit(main())
