# Proof Continuity Ledger

The Proof Continuity Ledger is Code Factory's repository-level senior-engineering
audit receipt. It is not an AppForge feature and it does not make an agent's
green build authoritative. AppForge is simply one optional evidence lane beside
tests, independent challenges, CI, runtime observations, and release evidence.

It seals one immutable chain for one exact repository revision:

```text
source -> obligation -> forbidden behavior -> gate -> test -> evidence -> decision
```

Only Oracle rules with `human_confirmed` or `trusted_source` provenance and a
`blocking` or `release` effect can enter that chain. Agent-proposed and
observed-production rules remain outside the release chain until a named human
or trusted source promotes them through the Oracle Firewall.

## What it does

`factory proof-continuity seal` reads a current sealed Oracle Contract and a
fixed-shape local input. It binds:

- repository, exact Git-like revision, and approved scope;
- the Oracle's original-intent handoff and contract digest;
- every critical requirement, forbidden behavior, gate, and test;
- hash-valid evidence references, optionally including AppForge, CI, challenge,
  runtime, device, storefront, capture, or release receipts;
- the named reviewer and rationale; and
- a human-controlled or supervised autonomy posture.

`factory proof-continuity observe` attaches later local evidence to one sealed
obligation. A `contradicted` observation emits `E_PROOF_CONTINUITY_REOPENED`,
opens a local incident capsule, and changes the recommended autonomy mode to
`supervised`. An `inconclusive` observation requires review. Neither outcome
changes code, runs a test, revokes a real credential, contacts a provider, or
approves/rejects a release.

## Minimal workflow

1. Capture the original request and seal an Oracle Contract.
2. Collect independent, hash-valid evidence receipts for the exact revision.
3. Create a `factory.proof-continuity-contract-input.v1` with the complete
   source-to-evidence chain.
4. Seal it locally:

   ```powershell
   py -3 -m factoryline.cli proof-continuity seal --root . `
     --input audit-input.json `
     --out .factory/proof-continuity/contracts/<audit>.json --json
   ```

5. Review it in Graph Ops or through the read-only MCP tool
   `factory.proof_continuity_status`.
6. When later evidence changes the picture, create a bounded observation input
   and record it. Treat a reopened chain as a named human-review event, not as
   permission for an agent to rewrite the gate.


## Portable audit review

Export one sealed contract and one or more observation receipts in the order
the reviewer has agreed to record. The export embeds the complete receipt JSON values and records their
positions. It refuses duplicate observation IDs or receipts for another contract,
and fails if the destination already exists.

```text
python -I scripts/verify_release_preflight.py continuity-history export contract.json first.json second.json --out history.json
python -I scripts/verify_release_preflight.py continuity-history verify history.json --expected-sha256 <reviewed-history-sha256>
```

Give the reviewer the manifest and communicate its SHA-256 through a separately
trusted channel. The verifier uses the standard library and needs only the
script, manifest, and independently obtained digest. It validates the numbered
positions within the export, receipt seals, and contract links. The digest covers the exact exported
bytes, so edits, missing entries, and changes in order invalidate a prior pin.
The export covers the explicitly supplied history. Keep reviewed digests
externally to detect later truncation or replacement of that history. Receipt
links preserve the recorded revision, observations, and decisions. Provenance of
the underlying evidence requires independent review.

For a CI receipt, the same script can check the published schema and expected
repository, commit and raw file digest offline. Copy the script alongside the
schema at its repository-relative path and use Python with `jsonschema` installed. For example, from PowerShell with the
reviewer's digest, repository, and commit already set in the environment:

```powershell
python -I scripts/verify_release_preflight.py ci-receipt-digest ./ci-receipt.json `
  --repository $env:REVIEWED_REPOSITORY --commit $env:REVIEWED_COMMIT `
  --expected-sha256 $env:REVIEWED_RECEIPT_SHA256
```

`DIGEST_MATCH` describes only the byte and metadata checks. Use the existing
`ci-receipt` attestation command for signer and workflow verification.

## Team handoff for a payment rule

For a change to an entitlement or refund rule, keep the account data and
private test inputs with their custodian. Use an approved synthetic boundary
case in the shared example. Name the policy owner, release revision, decision
table digest and the reviewer responsible for the next check.

| Review question | Share with the reviewer | Stop if |
| --- | --- | --- |
| What was agreed? | Sealed obligation and its revision | The intent, table or revision has changed |
| Is the rule enforced? | HSF row challenge and the matching First Proof result | Rows are missing, a mutation survives or the result is inconclusive |
| What changed after the build? | Pinned CI receipt and ordered observation history | A receipt is missing, the digest differs or a contradiction remains open |
| Can another engineer reproduce it? | Trusted verifier revision, input references and the recorded decision | The only verifier, trust root or expected digest comes from the producer |

Have a second engineer reproduce one success and one intentionally changed
receipt in a clean environment before relying on the handoff. Record who
reviewed it, the date and unresolved limitations in the team's existing
change record. A changed receipt should fail verification against its prior
digest. Keep the original export when a later observation reopens the issue.

An export can contain project identifiers and complete evidence references.
Inspect it before sharing. For a public example, share an approved synthetic
[First Proof card](OVERVIEW.md#verify-a-proof-card-offline) instead. Never
publish private inputs, reviewer lists or customer history as a template.
This workflow supplies material for a control review. Compliance, approval
and the release decision remain with the organization.

## Boundary

The ledger is Windows-operable because it reads and writes bounded local JSON
only. It provides audit integrity, not execution proof: no tests, simulators,
devices, providers, credentials, releases, deployment, or approval actions run
through this command. A receipt reports the evidence that was bound; it does
not claim that the evidence source was truthful or that an external system
accepted work.
