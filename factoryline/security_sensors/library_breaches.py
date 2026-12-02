"""Fresh advisory sensor: point-queries OSV.dev at test runtime for the
libraries in one lockfile/requirements surface. Keyless, no bulk memos --
one small HTTPS request per package, cached per-process, capped batch size.
Docs: https://google.github.io/osv.dev/api/ (POST /v1/querybatch).
"""
from __future__ import annotations

import json
import urllib.request
from functools import lru_cache

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
MAX_PACKAGES = 60          # hard cap per invocation (keeps CI time bounded)
TIMEOUT_S = 12

UA = {"User-Agent": "code-factory-security-sensors/0.1 (+https://github.com/zrk222/code-factory)"}


def _read_requirements(path: str) -> list[tuple[str, str]]:
    """(name, version) pairs from a requirements/lockfile-ish text file."""
    out = []
    for line in Path_text(path):
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        name, _, ver = line.partition("==")
        if ver:
            out.append((name.strip(), ver.split(",")[0].strip().rstrip("*")))
    return out


def Path_text(path: str):
    from pathlib import Path as _P
    return _P(path).read_text(encoding="utf-8", errors="replace").splitlines()


ECOSYSTEM_NAMES = {"pypi": "PyPI", "npm": "npm", "go": "Go",
                   "rubygems": "RubyGems", "packagist": "Packagist",
                   "cargo": "crates.io"}


@lru_cache(maxsize=4096)
def _vuln_ids(ecosystem: str, name: str, version: str) -> tuple[str, ...]:
    """One cached OSV point query. Returns known-vuln ids for that exact version."""
    eco = ECOSYSTEM_NAMES.get(ecosystem.lower(), ecosystem)
    body = json.dumps({
        "queries": [{"package": {"ecosystem": eco, "name": name},
                     "version": version}]
    }).encode()
    req = urllib.request.Request(OSV_BATCH, data=body,
                                 headers={**UA, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
        data = json.loads(r.read().decode())
    results = data.get("results", [])
    if not results:
        return ()
    vulns = results[0].get("vulns") or []
    return tuple(sorted({v.get("id", "?") for v in vulns}))


def check_dependencies(pairs: list[tuple[str, str, str]],
                       max_pkgs: int = MAX_PACKAGES) -> dict:
    """pairs: (ecosystem, name, version). Returns advisory report dict.

    Failure policy: network errors mark the package 'unknown' (never crash
    the build) so the gate behaves deterministically offline.
    """
    checked, breaches = [], []
    for eco, name, ver in pairs[:max_pkgs]:
        try:
            ids = _vuln_ids(eco.lower(), name, ver)
            status = "CLEAN" if not ids else "BREACH"
            entry = {"ecosystem": eco, "name": name, "version": ver,
                     "status": status, "vuln_ids": list(ids)}
            if ids:
                breaches.append(entry)
        except Exception as e:
            entry = {"ecosystem": eco, "name": name, "version": ver,
                     "status": "UNKNOWN", "error": str(e)[:80]}
        checked.append(entry)
    return {
        "schema": "factory.library-breach-check.v1",
        "source": "osv.dev querybatch (live, keyless, point-query)",
        "checked": checked,
        "breaches": breaches,
        "checked_count": len(checked),
        "unknown_count": sum(1 for c in checked if c["status"] == "UNKNOWN"),
    }


def check_python_requirements(requirements_txt: str) -> dict:
    pairs = [(("PyPI"), name, ver) for name, ver in _read_requirements(requirements_txt)]
    return check_dependencies(pairs)


def check_npm_lock(package_lock_json: str) -> dict:
    data = json.loads(Path_text_one(package_lock_json))
    pairs = []
    for name, meta in (data.get("packages") or {}).items():
        if not name or not isinstance(meta, dict):
            continue
        ver = meta.get("version")
        if ver:
            pairs.append(("npm", name.lstrip("node_modules/").split("node_modules/")[-1], ver))
    return check_dependencies(pairs)


def Path_text_one(path: str) -> str:
    from pathlib import Path as _P
    return _P(path).read_text(encoding="utf-8", errors="replace")


def gate(report: dict, fail_on: str = "BREACH", unknown_is_failure: bool = False) -> bool:
    """CI gate predicate: True = pass."""
    if report.get("unknown_count") and unknown_is_failure:
        return False
    return not (fail_on == "BREACH" and report.get("breaches"))
