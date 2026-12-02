# security_sensors

A small single-line regex scanner (PHP, TS/JS, Ruby, Go) plus an OSV
dependency check. It reports known risky code patterns and known-vulnerable
library versions. It does not test for or exploit breaches.

Also runs inside `factory scan` (advisory, see docs/START_HERE.md). Use
`--check-deps` to opt into OSV or `--no-fast-checks` to omit the advisory block.

Run: `python -m factoryline.security_sensors [--sarif] [--exclude DIR] TARGET`
Dependencies: `python -m factoryline.security_sensors.library_breaches TARGET [--fail-closed]`
Self-test: `python -m factoryline.security_sensors.selftest`

## What it does and does not do
- 24 rules in `core.py` (PHP 8, TS/JS 6, Ruby 5, Go 5). Each rule matches one line.
- No data flow. `$s = $_GET['x']; eval($s);` is not detected (documented
  known miss, pinned in `tests/test_security_sensors_rules.py`).
- Precision and recall have not been measured on CF's held-out cohorts.
  Treat findings as leads, not verdicts.
- Some rules match on a bare token (for example `eval(`, `deepMerge`,
  `text/template`) and will produce false positives on safe code.

## Rust engine (`examples/security-sensors-rust`)
Experimental and opt-in (`engine="rust"`). It carries its own copy of the rules
and is not kept in sync with `core.RULES` (Rust's regex crate has no
lookarounds, and the Python `unless` suppression is not ported). The two
engines can disagree, so `auto` always uses Python. This crate was not
rebuilt or re-tested when the Python rules were fixed.

## Capability pack
`builtin_packs/security-sensors/pack.signature.json` is an integrity manifest
(file hashes) with an ed25519 signature from a local development key. Nothing
in this repo verifies that signature; the test checks only that the payload
hash matches the payload. It is not a trust-chain seal.

## OSV check
Sends package ecosystem, name and version to api.osv.dev (the only network
call). Unpinned requirements are reported UNPINNED, never CLEAN. Network
failures are UNKNOWN. Use `--fail-closed` in release pipelines so UNKNOWN and
UNPINNED fail the gate.
