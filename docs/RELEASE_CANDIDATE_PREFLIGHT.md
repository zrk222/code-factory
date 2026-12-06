# Release candidate preflight

`factory release preflight` is a read-only, fail-closed identity gate for a
release candidate. It binds a workspace-contained release contract to the
current source version and Git commit, checks every supplied package filename
against the source-declared platform version, and optionally audits active
Codex metadata before any external upload step.

The receipt uses schema `factory.release-candidate-preflight.v1` and emits
`RELEASE_CANDIDATE_PREFLIGHT_PASS` only when contract, source, artifact, and
requested metadata checks pass. Authority flags are always false: the command
does not sign, publish, deploy, merge, access credentials, or contact a
provider.

CI must pass `--contract`, both core/editor artifact directories, and
`--metadata-path context/PROGRESS.md`; the protected publish job must verify the
receipt marker before uploading. A stale, missing, unreadable, mixed-version, or
metadata-invalid candidate remains blocked for human remediation.

## Require Janitor evidence for a release

Add `janitor:guard` to the release contract's `required_stages`. Run
`factory ops janitor guard --ci` with the intended commit checked out and
tracked files clean in a full checkout. Use the committed-tree mode by omitting `--base`,
`--staged`, and `--history`. Under `evidence`, give that stage a
`receipt` workspace-relative path and a `sha256` of the receipt file. Seal
the contract after adding the evidence reference.

Provide `FACTORY_JANITOR_PUBLIC_KEY` as the operator's public-key file path
and independently set `FACTORY_JANITOR_PUBLIC_KEY_SHA256` to the lowercase
SHA-256 of the raw 32-byte Ed25519 public key. Keep these settings in the
release runner's trusted configuration.

The guard covers the committed regular-file inventory within Janitor's scan
and classifier policies. A supported finding blocks the declared gate.
Advisory leads remain reviewable. Missing, incomplete, or changed evidence
also blocks the gate and asks for a current receipt. Assembly verifies the
bound receipt again before ship and on resume.

When `--supply-chain-manifest` is supplied, preflight also checks that the
verified build evidence covers each selected distribution file by its
workspace-relative path and SHA-256.
