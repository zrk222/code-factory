# Plan: Assembly receipt links and live savings
Spec: specs/harness-e2e.md
Architect verdict: PASS

## Tasks
- [ ] T1 | slice=factoryline | files=factoryline/assembly.py,factoryline/verification.py | verify=`py -3.11 -m pytest -q tests/test_assembly.py tests/test_continuation.py` | Bind receipt links and remove duplicate manifest read per intent.
- [ ] T2 | slice=factoryline | files=factoryline/savings.py,factoryline/live_activity.py,factoryline/studio_live.html | verify=`py -3.11 -m pytest -q tests/test_studio.py tests/test_oracle_firewall.py` | Display exact paired token evidence.
- [ ] T3 | slice=tests | files=tests/test_studio.py,tests/test_assembly.py,tests/test_continuation.py,tests/test_oracle_firewall.py | verify=`py -3.11 -m pytest -q tests/test_continuation.py tests/test_oracle_firewall.py` | Preserve gates, receipt identity and the unmeasured UI state.
- [ ] T4 | slice=docs | files=docs/ASSEMBLY_CONTINUE.md | verify=`git diff --check` | Explain receipt links and paired savings in Live.
