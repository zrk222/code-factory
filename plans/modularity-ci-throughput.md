# Plan: Module dependencies and Ubuntu CI throughput
Spec: specs/modularity-ci-throughput.md
Architect verdict: PASS

## Tasks
- [ ] T1 | slice=factoryline | files=factoryline/agent_proof_bridge.py,factoryline/enterprise_enforcement.py,factoryline/semantic_authority.py | verify=`py -3.11 -m pytest -q tests/test_agent_proof_bridge.py tests/test_enterprise_enforcement.py tests/test_semantic_authority.py` | Use the protocol owner for identity-only imports.
- [ ] T2 | slice=tests | files=tests/conftest.py,tests/test_assembly_process.py | verify=`py -3.11 -m pytest -q tests/test_assembly_process.py` | Rebalance the Ubuntu shards with a deterministic seed and verify exact assignment.

- [ ] T3 | slice=.github | files=.github/workflows/ci.yml | verify=`py -3.11 -m pytest -q tests/test_runtime_audit.py -k runtime_coverage` | Enable the measured seed for the Ubuntu Python 3.11 primary job.
