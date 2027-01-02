# Plan: core-133
Spec: specs/core-133.md
Architect verdict: PASS

Review of the dependency graph on 290787428 identified nine pairs. Check for colliding constants and local functions before each move. Keep the existing digest algorithms and all tenant checks. Combine the entire migration and its callers in one atomic commit after testing. Preserve the historical records and keep this separate from the older startup timing project.

## Tasks (atomic — each independently shippable)
- [ ] T1 | slice=factoryline | files=factoryline/compliance.py,factoryline/privacy.py,tests/test_operations_control_plane.py | verify=`python -m pytest -q tests/test_operations_control_plane.py` | Merge compliance into privacy and migrate its tests.
- [ ] T2 | slice=factoryline | files=factoryline/control_api.py,factoryline/control_plane.py,tests/test_change_review.py | verify=`python -m pytest -q tests/test_change_review.py` | Merge control_api into control_plane and migrate its tests.
- [ ] T3 | slice=factoryline | files=factoryline/engineering_memory.py,factoryline/developer_memory.py,tests/test_evidence_supply_line.py | verify=`python -m pytest -q tests/test_evidence_supply_line.py` | Merge engineering_memory into developer_memory and migrate its tests.
- [ ] T4 | slice=factoryline | files=factoryline/index_continuity.py,factoryline/jetbrains_handshake.py,tests/test_evidence_supply_line.py | verify=`python -m pytest -q tests/test_evidence_supply_line.py` | Merge index_continuity into jetbrains_handshake and migrate its tests.
- [ ] T5 | slice=factoryline | files=factoryline/release_decision.py,factoryline/release_integrity.py,tests/test_release_integrity.py | verify=`python -m pytest -q tests/test_release_integrity.py` | Merge release_decision into release_integrity and migrate its tests.
- [ ] T6 | slice=factoryline | files=factoryline/gauntlet_draft.py,factoryline/reality_check.py,tests/test_evidence_supply_line.py | verify=`python -m pytest -q tests/test_evidence_supply_line.py` | Merge gauntlet_draft into reality_check and migrate its tests.
- [ ] T7 | slice=factoryline | files=factoryline/resilience.py,factoryline/graph_forensics.py,tests/test_operations_control_plane.py | verify=`python -m pytest -q tests/test_operations_control_plane.py` | Merge resilience into graph_forensics and migrate its tests.
- [ ] T8 | slice=factoryline | files=factoryline/senior_engineering.py,factoryline/senior_assurance.py,tests/test_senior_assurance.py | verify=`python -m pytest -q tests/test_senior_assurance.py` | Merge senior_engineering into senior_assurance and migrate its tests.
- [ ] T9 | slice=factoryline | files=factoryline/team_pilot.py,factoryline/saas_proof.py,tests/test_assembly.py | verify=`python -m pytest -q tests/test_assembly.py` | Merge team_pilot into saas_proof and migrate its tests.
- [ ] T10 | slice=factoryline | files=factoryline/cli.py,factoryline/cli_release.py,factoryline/cli_review_surfaces.py,factoryline/cli_controls.py | verify=`python -m pytest -q tests/test_cli_bootstrap.py` | Resolve commands through their new owners.
- [ ] T11 | slice=factoryline | files=factoryline/mcp.py,factoryline/graph_ops.py,tests/test_mcp.py,tests/test_graph_ops.py | verify=`python -m pytest -q tests/test_mcp.py tests/test_graph_ops.py` | Preserve graph projections and MCP tool identity.
- [ ] T12 | slice=tests | files=tests/test_continuity.py,tests/test_langchain_plugin.py | verify=`python -m pytest -q tests/test_continuity.py tests/test_langchain_plugin.py` | Update continuity and language client test imports.
- [ ] T13 | slice=.factory | files=.factory/tenant-read-contract.json | verify=`python -m pytest -q tests/test_continuity.py` | Move the three identical tenant-read checks to control_plane.py.
- [ ] T14 | slice=smoke | files=smoke/evidence-supply-line-v1.json,smoke/team-pilot-readiness-v1.json | verify=`python -m pytest -q tests/test_evidence_supply_line.py tests/test_assembly.py` | Update only module names in executable smoke scenarios.
- [ ] T15 | slice=architecture-policy.json | files=architecture-policy.json,tests/test_architecture_health.py | verify=`python -m pytest -q tests/test_architecture_health.py` | Pin the 133 cap and exercise both sides.
- [ ] T16 | slice=.github/workflows | files=.github/workflows/ci.yml,tests/test_assembly_process.py | verify=`python -m pytest -q tests/test_assembly_process.py -k candidate_quality` | Synchronize the CI count pin and its regression test.
