# Spec: portable-ci-receipt-v1
Status: draft
SpecFactor-target: 0.75–2.5

## MUST - Functional core
### Description
Let a verifier authenticate existing signed CI receipts from another tool or a clean Python environment. Bind the original bytes to an expected repository, workflow and source commit.

### User roles
- Receipt consumer
- CI producer

### Requirements (EARS)
- When `receipt_schema_valid` and `expected_source_matches` and `github_attestation_valid` hold, the verifier shall return `VERIFIED` with the receipt SHA-256 and exit 0.
- If `receipt_schema_invalid` or `expected_source_mismatch` holds, the verifier shall return `INVALID_RECEIPT` and exit 2.
- If `github_attestation_invalid` holds, the verifier shall return `UNVERIFIED` and exit 1.
- If `verification_tool_unavailable` holds, the verifier shall return `VERIFIER_UNAVAILABLE` and exit 2.

### Acceptance criteria (Gherkin)
```gherkin
Scenario: authenticate an existing signed CI record
  Given `receipt_schema_valid` and `expected_source_matches` and `github_attestation_valid`
  When the verifier runs
  Then it returns `VERIFIED` with the receipt SHA-256 and exit 0

Scenario: refuse malformed or mismatched source evidence
  Given `receipt_schema_invalid` or `expected_source_mismatch`
  When the verifier runs
  Then it returns `INVALID_RECEIPT` and exit 2

Scenario: reject a modified receipt or substituted signer
  Given `github_attestation_invalid`
  When the verifier runs
  Then it returns `UNVERIFIED` and exit 1

Scenario: report missing verifier dependency
  Given `verification_tool_unavailable`
  When the verifier runs
  Then it returns `VERIFIER_UNAVAILABLE` and exit 2
```

## SHOULD - Technical and structural
- Publish the current `factory.receipt.ci.v1` payload as JSON Schema 2020-12.
- Reuse GitHub's artifact attestation verifier and its maintained trust roots.
- Bind the original UTF-8 bytes. The verifier takes exact repo, workflow path and commit pins from its caller.
- Accept a local attestation bundle and trusted root as a pair for offline use.

## Authorized parameters

- CI_RECEIPT_MAX_BYTES = 1000000
- MAX_RECEIPT_BYTES = 4194304
- timeout = 60

The byte bound matches the existing signed-receipt API. The existing release-preflight mode retains its 4 MiB bound. The verifier returns
an unverified verdict if the external attestation check exceeds 60 seconds.

## Non-goals
- The verification verdict carries no release decision or software certification.
- Witness federation and a public benchmark leaderboard have independent acceptance criteria.
- Existing producers and their signed receipt bytes remain compatible.

## Risks and rollback
- Unknown or incorrect trust input can reject otherwise valid receipts. Keep trust policy explicit and preserve distinct rejection results.
- The standalone entry point and schema can be reverted without changing the signing workflow.
