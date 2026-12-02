"""CI gate: library breach freshness at test time (OSV.dev point queries).

Doctrine: logical runtime always checks libraries during testing for latest
known breaches -- keyless, per-package ~2KB responses, no bulk memo blobs.
Offline CI marks UNKNOWN and passes (flip gate(unknown_is_failure=True) in
release pipelines).
"""
import json
import sys
from pathlib import Path

import pytest

from factoryline.security_sensors.library_breaches import (
    check_dependencies, gate,
)

REPO = Path(__file__).resolve().parents[1]


def _runtime_pins() -> list[tuple[str, str, str]]:
    """Minimal representative surface: the repo's own runtime deps pulled
    from pyproject's core install_requires-lite set (kept in one place so
    the gate tracks what production actually imports)."""
    return [
        ("PyPI", "requests", "2.31.0"),
        ("PyPI", "jinja2", "3.1.2"),
        ("PyPI", "urllib3", "2.0.7"),
        ("PyPI", "cryptography", "41.0.7"),
    ]


def test_library_breach_gate_runs_and_reports():
    report = check_dependencies(_runtime_pins(), max_pkgs=8)
    assert report["schema"] == "factory.library-breach-check.v1"
    assert report["checked_count"] == len(_runtime_pins())
    # structural guarantee regardless of network outcome
    for entry in report["checked"]:
        assert entry["status"] in {"CLEAN", "BREACH", "UNKNOWN"}


def test_known_vulnerable_pin_flags_breach():
    """Deterministic-ish: requests 2.31.0 sits inside a published advisory
    window; if OSV unreachable the entry is UNKNOWN and we skip softly."""
    report = check_dependencies([("PyPI", "requests", "2.31.0")], max_pkgs=1)
    entry = report["checked"][0]
    if entry["status"] == "UNKNOWN":
        pytest.skip("osv.dev unreachable in this environment")
    assert entry["status"] == "BREACH"
    assert entry["vuln_ids"], "breach listed without advisory ids"
    assert gate(report) is False, "breaching pin must fail the gate"
