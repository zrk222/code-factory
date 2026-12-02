"""Polyglot security sensors (PHP/TS-JS/Ruby/Go) — evidence-bound findings.

Doctrine: lean core (factoryline/security_sensors/core.py), data-driven rule
tables, triptych canaries, SARIF via deep_audit_sarif seam. Pack identity
lives in builtin_packs/security-sensors/pack.yaml under the signed-pack trust
chain (capability_packs.py).
"""
from .core import RULES, Finding, scan_file, scan_tree, to_sarif
from .selftest import run_selftest

__all__ = ["RULES", "Finding", "scan_file", "scan_tree", "to_sarif",
           "run_selftest"]
