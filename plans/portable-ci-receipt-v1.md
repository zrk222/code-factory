# Plan: portable-ci-receipt-v1
Spec: specs/portable-ci-receipt-v1.md
Architect verdict: PASS

## Logical decomposition
1. Publish the current payload shape and bind validation to original bytes.
2. Exercise the verifier against real signed, mutated and mismatched inputs.

## Tasks
- [x] T1 | slice=docs | files=docs/schemas/factory.receipt.ci.v1.schema.json,docs/SIGNED_RECEIPTS.md | verify=`python -m json.tool docs/schemas/factory.receipt.ci.v1.schema.json` | Publish the CI receipt schema and verification instructions.
- [x] T2 | slice=scripts | files=scripts/verify_release_preflight.py | verify=`python -m py_compile scripts/verify_release_preflight.py` | Verify pinned source and issuer through GitHub's verifier.
- [x] T3 | slice=tests | files=tests/test_signed_receipts.py | verify=`py -3.11 -m pytest -q tests/test_signed_receipts.py` | Check receipt validation, trust pins and the unverified outcome.
- [x] T4 | slice=pyproject.toml | files=pyproject.toml | verify=`py -3.11 -m pytest -q tests/test_signed_receipts.py` | Install the pinned schema validator in the development test extra.
