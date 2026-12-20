# Plan: meta-connector-rest-v1
Spec: specs/meta-connector-rest-v1.md
Architect verdict: PASS

## Logical decomposition (phases)

1. Verify the existing account boundary and the published read-only contract.
2. Exercise one report and both subscription intervals in an isolated sandbox.
3. Reconcile sessions and callbacks with current payment state, deny access across
   accounts, and test concurrent approvals against the same order.
4. Review the buyer component and deployment settings. Replay the exact source
   and evidence checks before proposing any change to the directory listing.

## Tasks (atomic)

- [ ] T1 | slice=factoryline | files=factoryline/meta_connector_api.py,tests/test_meta_connector_api.py | verify=`python -m pytest -q tests/test_meta_connector_api.py -k "authenticated_account_matrix or tenant_and_subject_isolation or vercel_retention"` | Check OAuth claims, revocation and data isolation.
- [ ] T2 | slice=api | files=api/index.py,tests/test_meta_connector_api.py | verify=`python -m pytest -q tests/test_meta_connector_api.py -k commerce` | Verify order ownership, recovery, payment matching, report delivery and subscription lifecycle.
- [ ] T3 | slice=deploy | files=deploy/meta-connector/checkout.mjs,deploy/meta-connector/checkout.test.mjs,deploy/meta-connector/env.example | verify=`node --test deploy/meta-connector/checkout.test.mjs` | Check consent, concurrent clicks and rejection of live quotes. Review the payment terms and sandbox keys separately.
- [ ] T4 | slice=factoryline | files=factoryline/hosted_control.py,tests/test_hosted_control.py | verify=`python -m pytest -q tests/test_hosted_control.py -k isolation` | Verify the pinned tenant suite and reject unsafe test destinations.
- [ ] T5 | slice=evidence | files=evidence/core-proof-review-request.json,tests/test_github_proof_review.py | verify=`python -m pytest -q tests/test_github_proof_review.py -k core_proof_review` | Confirm the current proof graph.

## Release conditions

Local verification covers the synthetic provider boundary. Retain the browser
and PostgreSQL results with the source revision. Require a sandbox checkout,
a forwarded signed event, verified delivery and reversal, separate Pro access
verification, and Meta approval of sensitive operations before live use.
On a failed gate keep commerce disabled. Never weaken existing read access,
use the subscription result as a security verdict, or grant store authority.
