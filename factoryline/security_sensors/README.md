# security_sensors

A static pattern scanner plus an OSV
dependency check. It reports known risky code patterns and known-vulnerable
library versions. It does not test for or exploit breaches.

In `factory scan`, built-in pattern findings participate in the severity gate.
Dependency leads remain advisory. Use `--check-deps` to opt into OSV or
`--no-fast-checks` to skip both checks.

Run: `python -m factoryline.security_sensors [--sarif] [--exclude DIR] TARGET`
Dependencies: `python -m factoryline.security_sensors.library_breaches TARGET [--fail-closed]`
Self-test: `python -m factoryline.security_sensors.selftest`

## What it does and does not do
- 31 rules in `core.py` (PHP 8, TS/JS 6, Ruby 5, Go 5, Kotlin 2, Rust 2,
  shell 2, PowerShell 1). The seven configuration checks cover
  explicit WebView debugging, insecure Gradle transport and certificate
  overrides in Rust clients, curl, wget and PowerShell web requests.
  They recognize wrapped literal calls and assignments, explicit shell and
  PowerShell line continuations, and simple PowerShell request hashtables.
  Reports point to the start of the call or command. They keep the original
  physical line as the snippet.
- The checks mask common comments and strings. They do not execute code or
  resolve general data flow. Computed settings, custom aliases, nested shell
  expansions and changes to a hashtable across scopes can give wrong results.
  The other 24 rules still check one line at a time.
  `$s = $_GET['x']; eval($s);` is not detected (documented
  known miss, pinned in `tests/test_security_sensors_rules.py`).
- Precision and recall have not been measured on CF's held-out cohorts.
  Treat findings as leads, not verdicts.
- Some rules match on a bare token (for example `eval(`, `deepMerge`,
  `text/template`) and will produce false positives on safe code.

## Rust engine (`examples/security-sensors-rust`)
Python is the default. With the matching core installed, build the optional
extension from the repository root using `python -m pip install ./examples/security-sensors-rust`
(requires Rust). Run `python -m factoryline.security_sensors --engine rust .`
from outside the source checkout, or set `FACTORY_SENSOR_ENGINE=rust` for
`factory scan`. An explicitly requested but unavailable backend reports an error.

Rust 0.2 selects candidate anchors from the Python rule registry. Python applies
the same lexical processing, rules, exclusions and evidence binding. Both paths check
non-ASCII lines in Python. Optional cache entries store line offsets and digests.
Use a trusted local cache or omit `--cache` for independent comparison.
These checks do not grant signed worker coverage.

## Capability pack
The pack uses an Ed25519 signature over its manifest and assets. Run
`factory pack validate factoryline/builtin_packs/security-sensors` to verify
the signature against the pack-specific public trust root.

## OSV check
Sends package ecosystem, name and version to api.osv.dev (the only network
call). Unpinned requirements are reported UNPINNED, never CLEAN. Network
failures are UNKNOWN. Use `--fail-closed` in release pipelines so UNKNOWN and
UNPINNED fail the gate.
