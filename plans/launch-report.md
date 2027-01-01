# Plan: launch-report
Spec: specs/launch-report.md
Architect verdict: PASS

## Logical decomposition (phases)
1. Check report access, binding and refunds in the existing receiver.
2. Exercise local file handling and payment recovery in a browser.
3. Verify staging, then allow checkout only with current evidence.

## Tasks (atomic)
- [x] T1 | slice=factoryline | files=factoryline/entitlement_http_server.py,tests/test_commercial_packaging.py | verify=`python -m pytest tests/test_commercial_packaging.py -k launch_report` | Reject mismatched, stale and refunded orders.
- [x] T2 | slice=deploy | files=deploy/entitlements/public/report.html,deploy/entitlements/public/report.js,deploy/entitlements/vercel.json | verify=`node --check deploy/entitlements/public/report.js` | Preview before checkout and deliver a printable report.
- [x] T3 | slice=docs | files=docs/commercial-model.md | verify=`git diff --check` | Publish offer, limits and recovery.
