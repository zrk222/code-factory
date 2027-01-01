# Plan: doctor-s-class
Spec: specs/doctor-s-class.md
Architect verdict: PASS

## Logical decomposition (phases)
1. Keep probes pure and bounded. Check state before writes.
2. Keep Git changes explicit and reversible. Cache only advisory environment facts.
3. Exercise all four exits, offline startup, smoke, and the automation boundary.

## Tasks (atomic — each independently shippable)
- [x] T1 | slice=factoryline | files=factoryline/architecture_health.py,factoryline/update_check.py | verify=`python -m pytest tests/test_doctor_s_class.py -k probe` | Add runtime health probes in factoryline/architecture_health.py and registry check in factoryline/update_check.py
- [x] T2 | slice=factoryline | files=factoryline/cli_setup_plan.py,factoryline/cli_setup.py | verify=`python -m pytest tests/test_doctor_s_class.py -k hook` | Add lifecycle operations and emitters in factoryline/cli_setup_plan.py and factoryline/cli_setup.py
- [x] T3 | slice=factoryline | files=factoryline/cli.py,factoryline/cli_foundations.py,factoryline/runtime_audit_policy.py | verify=`python -m pytest tests/test_doctor_s_class.py` | Wire probes, events and cached preflight via factoryline/cli.py, factoryline/cli_foundations.py and factoryline/runtime_audit_policy.py
- [x] T4 | slice=tests | files=tests/test_doctor_s_class.py | verify=`python -m pytest tests/test_doctor_s_class.py` | Verify complete CLI contract and failures in tests/test_doctor_s_class.py
