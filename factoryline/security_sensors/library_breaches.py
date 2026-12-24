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
import re
import sys
import threading
import urllib.request
from pathlib import Path
from typing import Callable, Iterable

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


def parse_cargo_lock(text: str) -> list[tuple[str, str, str]]:
    """Rust Cargo.lock: extract pinned crates.io package name/version pairs."""
    out: list[tuple[str, str, str]] = []
    name, version = "", ""
    for raw in text.splitlines():
        line = raw.strip()
        if line == "[[package]]":
            if name and version:
                out.append(("crates.io", name, version))
            name, version = "", ""
        elif line.startswith("name = "):
            name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = "):
            version = _locked_version(line.split("=", 1)[1].strip().strip('"'))
    if name and version:
        out.append(("crates.io", name, version))
    return out


def parse_go_sum(text: str) -> list[tuple[str, str, str]]:
    """Go go.sum: extract pinned module/version pairs."""
    out: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) < 2:
            continue
        mod, ver = parts[0], parts[1].split("/")[0].lstrip("v")
        locked = _locked_version(ver)
        if mod and (mod, locked) not in seen:
            seen.add((mod, locked))
            out.append(("Go", mod, locked))
    return out


def parse_poetry_lock(text: str) -> list[tuple[str, str, str]]:
    """Python poetry.lock: extract pinned PyPI package name/version pairs."""
    out: list[tuple[str, str, str]] = []
    name, version = "", ""
    for raw in text.splitlines():
        line = raw.strip()
        if line == "[[package]]":
            if name and version:
                out.append(("PyPI", name, version))
            name, version = "", ""
        elif line.startswith("name = "):
            name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = "):
            version = _locked_version(line.split("=", 1)[1].strip().strip('"'))
    if name and version:
        out.append(("PyPI", name, version))
    return out


def parse_manifest(path: Path) -> list[tuple[str, str, str]]:
    return _parse_text(path.name.lower(), path.read_text(encoding="utf-8"))


def _parse_text(name: str, text: str):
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


def discover_manifests(root: Path) -> list[Path]:
    """requirements*.txt, package-lock.json, Pipfile.lock, poetry.lock, Cargo.lock and go.sum under root
    (skipping vendored and build directories), in sorted order."""
    skip = {"node_modules", ".git", ".venv", "venv", "dist", "build", "__pycache__"}
    found = []
    for p in sorted(root.rglob("*")):
        # Only folders below root count: a checkout under /build/... is fine.
        inner = p.relative_to(root).parts[:-1]
        if not p.is_file() or any(part in skip for part in inner):
            continue
        n = p.name.lower()
        if n in ("package-lock.json", "pipfile.lock", "poetry.lock", "cargo.lock", "go.sum") or (
            n.startswith("requirements") and n.endswith(".txt")
        ):
            found.append(p)
    return found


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
    if name in ("package-lock.json", "pipfile.lock", "poetry.lock", "cargo.lock", "go.sum"):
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
        if path.is_symlink() or path.resolve() != path.absolute() or not path.is_file():
            continue
        data = path.read_bytes()
        text = data.decode("utf-8-sig")
        name = path.name.lower()
        parsed = _parse_text(name, text)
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
        comp = {"type": "library", "bom-ref": ref, "name": name, "version": ver or "unpinned", "purl": ref}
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
            "component": {"type": "application", "name": project_name, "version": project_version}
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
        packages.append(
            {
                "SPDXID": spdx_id,
                "name": name,
                "versionInfo": ver or "NOASSERTION",
                "downloadLocation": "NOASSERTION",
                "licenseConcluded": str(item.get("license") or "NOASSERTION"),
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
        "packages": packages,
        "relationships": relationships,
    }


_SPDX_TOKEN_RE = re.compile(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[A-Za-z0-9.+-]+", re.IGNORECASE)


def _eval_spdx_atom(token: str, commercial_or_permissive: bool) -> str:
    norm = token.strip().upper()
    if not norm or norm in {"UNKNOWN", "NOASSERTION", "NONE"}:
        return "UNKNOWN"
    if commercial_or_permissive and norm in _STRONG_COPYLEFT_LICENSES:
        return "BLOCK"
    if norm in _PERMISSIVE_LICENSES or norm in _WEAK_COPYLEFT_LICENSES or not commercial_or_permissive:
        return "PASS"
    return "UNKNOWN"


def _eval_spdx_expression(expr: str, commercial_or_permissive: bool) -> str:
    """Evaluate compound SPDX expressions supporting parentheses, WITH, AND, and OR."""
    tokens = _SPDX_TOKEN_RE.findall(expr)
    if not tokens:
        return "UNKNOWN"
    pos = 0

    def parse_or() -> str:
        nonlocal pos
        res = parse_and()
        while pos < len(tokens) and tokens[pos].upper() == "OR":
            pos += 1
            rhs = parse_and()
            if res == "PASS" or rhs == "PASS":
                res = "PASS"
            elif res == "UNKNOWN" or rhs == "UNKNOWN":
                res = "UNKNOWN"
            else:
                res = "BLOCK"
        return res

    def parse_and() -> str:
        nonlocal pos
        res = parse_atom()
        while pos < len(tokens) and tokens[pos].upper() == "AND":
            pos += 1
            rhs = parse_atom()
            if res == "BLOCK" or rhs == "BLOCK":
                res = "BLOCK"
            elif res == "UNKNOWN" or rhs == "UNKNOWN":
                res = "UNKNOWN"
            else:
                res = "PASS"
        return res

    def parse_atom() -> str:
        nonlocal pos
        if pos >= len(tokens):
            return "UNKNOWN"
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
            return val
        pos += 1
        base = _eval_spdx_atom(tok, commercial_or_permissive)
        if pos < len(tokens) and tokens[pos].upper() == "WITH":
            pos += 2  # skip WITH <exception-id>
        return base

    return parse_or()


def evaluate_license_compliance(
    packages: Iterable[dict],
    *,
    project_license: str = "MIT",
    allow_unknown: bool = False,
    allowlist: Iterable[str] | None = None,
) -> dict:
    """Flag strong-copyleft leaks (GPL/AGPL/SSPL) across simple & compound SPDX expressions."""
    proj_norm = str(project_license or "MIT").strip().upper()
    commercial_or_permissive = proj_norm in _PERMISSIVE_LICENSES or proj_norm == "PROPRIETARY"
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
            unknown.append({"name": name, "license": lic or "NOASSERTION", "reason": "unknown_license"})
        elif outcome == "BLOCK":
            violations.append(
                {
                    "name": name,
                    "license": lic,
                    "reason": f"strong copyleft ({lic}) incompatible with {project_license}",
                }
            )
    if violations:
        verdict = "BLOCK"
    elif unknown and not allow_unknown:
        verdict = "INCOMPLETE"
    else:
        verdict = "PASS"
    return {
        "schema": "factory.license-compliance.v1",
        "project_license": project_license,
        "verdict": verdict,
        "checked_count": checked,
        "violations": violations,
        "unknown": unknown,
    }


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
    verdict = str(data.get("verdict") or data.get("state") or data.get("status") or "").upper()
    if not verdict:
        raise ValueError(f"{label}: missing verdict/state in evidence")
    if verdict not in {"PASS", "OK", "CLEAN"}:
        raise ValueError(f"{label}: non-passing verdict {verdict}")
    for row in data.get("findings") or ():
        if isinstance(row, dict) and str(row.get("severity") or row.get("level") or "").lower() == "error":
            raise ValueError(f"{label}: blocking error finding present")
    return data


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
    if fail_closed and (
        report.get("unknown_count")
        or report.get("unpinned_count")
        or len(report.get("manifest_sha256", {})) != len(report.get("manifests", []))
    ):
        return False
    return True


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
