# Signed Factory Receipts

A factory receipt records what a gate observed. A Sigstore bundle adds the
missing issuer claim: which OIDC identity signed those exact receipt bytes, with
certificate and transparency-log verification material in one sidecar file.

## Install

```bash
pip install "factoryline-code-factory[sigstore]"
```

## Sign

```bash
factory receipt sign .factory/receipts/factoryline-checkout-verify-abc123.json
```

Local signing opens Sigstore's OIDC authentication flow. In supported CI
systems, Sigstore uses the ambient workload identity instead. Successful
signing writes the standard sidecar:

```text
.factory/receipts/factoryline-checkout-verify-abc123.json.sigstore.json
```

The bundle includes the signature, short-lived certificate, and transparency
verification material. Code Factory does not copy the receipt body into its
command result.

## Verify The Expected Signer

Never infer the signer from the receipt or accept any valid Sigstore identity.
Specify the identity and issuer your policy expects:

```bash
factory receipt verify .factory/receipts/factoryline-checkout-verify-abc123.json \
  --cert-identity "https://github.com/OWNER/REPO/.github/workflows/WORKFLOW.yml@refs/heads/main" \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com"
```

Success returns JSON with:

```json
{
  "schema": "factory.sigstore.result.v1",
  "verification_method": "sigstore_identity",
  "verdict": "SIGSTORE_IDENTITY_VERIFIED"
}
```

Changing the receipt, bundle, expected identity, or expected issuer makes the
command exit non-zero with `E_VERIFICATION_FAILED`. A receipt without a sidecar
returns `UNSIGNED`; Code Factory never upgrades that state to `VERIFIED`.

## GitHub Actions

The browser witness looks up public Code Factory CI attestations in GitHub's
registry by the SHA-256 of the **receipt file bytes**. The proof card's digest
describes the card itself. The browser sends only the fingerprint.

With the original CI receipt file, verify the signer and signature:

```bash
gh attestation verify ci-receipt.json --repo zrk222/code-factory \
  --signer-workflow zrk222/code-factory/.github/workflows/signed-receipts.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners
```

The witness locates a signed record. The verification command checks its
signature, signer and file binding. Neither decides software readiness.

The repository workflow
[`signed-receipts.yml`](../.github/workflows/signed-receipts.yml) creates a real
receipt, signs it with GitHub's ambient OIDC identity, verifies that exact
workflow identity, and uploads both files as one artifact. It requires only:

```yaml
permissions:
  contents: read
  id-token: write
```

No signing key or API secret is stored in the repository.

## Verify a portable CI receipt

The [CI receipt JSON Schema](schemas/factory.receipt.ci.v1.schema.json) describes
the existing `factory.receipt.ci.v1` aggregate. The subject is the original
UTF-8 file, including whitespace. Publish the receipt and its attestation
together. A consumer supplies the repository, workflow and commit it trusts.

Use the standalone verifier with Python, `jsonschema`, and the trusted GitHub
CLI. A Code Factory installation is optional. Keep the schema and verifier in
their repository-relative locations.

```bash
python -m pip install jsonschema
python -I scripts/verify_release_preflight.py ci-receipt ci-receipt.json \
  --repository zrk222/code-factory \
  --workflow .github/workflows/signed-receipts.yml \
  --commit "$EXPECTED_COMMIT"
```

For offline verification, download the GitHub provenance attestation and
obtain the trusted root from an authenticated source.

```bash
gh attestation download ci-receipt.json --repo zrk222/code-factory \
  --predicate-type https://slsa.dev/provenance/v1
gh attestation trusted-root > trusted_root.jsonl
```

Set `BUNDLE_FILE` to the digest-named JSONL file printed by
`gh attestation download`. The archive's `ci-receipt.json.sigstore.json`
serves the detached-signature workflow described above.

Add `--bundle "$BUNDLE_FILE" --trusted-root trusted_root.jsonl` to the
verifier command. Keep the trusted root separate from the receipt
publisher's bundle. Apply the release's required-check policy after
verification.

`VERIFIED` means the expected source and GitHub-hosted signer authenticated the
receipt bytes. `INVALID_RECEIPT` covers invalid payload or source pins, and
`UNVERIFIED` covers a failed attestation check. `VERIFIER_UNAVAILABLE` indicates
a missing local verification dependency. The result carries no release authority.

## Scope

This release authenticates existing receipts. It does not yet implement the
multi-tenant control plane, signed policy bundles, revocation, OSCAL, BBS, or
zkVM architecture described in `ENTERPRISE_1_0.md`. Those remain a vision until
external usage provides a concrete requirement.
