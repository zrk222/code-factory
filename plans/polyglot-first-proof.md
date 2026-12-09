# Plan: polyglot-first-proof
Spec: specs/polyglot-first-proof.md
Architect verdict: PASS

The plan reuses the structural worker and the protected producer for static evidence. Native first proof uses the existing bounded process runner and records baseline, mutant and recheck against source hashes. The decision table classifies their normalized observations. T3 can display a receipt only after matching its mission and source identity. Architecture review accepts these interfaces. Runtime, checkpoint and protected-producer results require their respective execution gates.

## Logical decomposition
1. Qualify static workers against positive, negative and identity controls.
2. Run reviewed native trials and bind evidence to project sources.
3. Project the result into the selected mission and invalidate stale receipts.

## Tasks
- [ ] T1 | slice=scripts | files=scripts/verify_polyglot_qualification.mjs,scripts/verify_codeql_structural.mjs,scripts/verify_worker_cves.test.mjs | verify=`node --test scripts/verify_worker_cves.test.mjs` | Qualify Java and preserve the existing language controls.
- [ ] T2 | slice=factoryline | files=factoryline/e2e_proof.py,factoryline/cli_first_lap.py,tests/test_e2e_proof.py | verify=`python -m pytest -q tests/test_e2e_proof.py` | Execute baseline and mutant with a named native test.
- [ ] T3 | slice=factoryline | files=factoryline/adoption.py,tests/test_adoption.py | verify=`python -m pytest tests/test_adoption.py -q -k checkpoint` | Bind checkpoint identity and clear stale proof.
- [ ] T4 | slice=.github/workflows | files=.github/workflows/worker-verification.yml | verify=`node --test scripts/select_worker_targets.test.mjs` | Collect the Java worker evidence and same-attempt marker on protected main.
- [ ] T5 | slice=scripts | files=scripts/t3_checkpoint_projection.mjs | verify=`node --check scripts/t3_checkpoint_projection.mjs` | Project the bound receipt into the selected mission.
- [ ] T6 | slice=specs | files=specs/polyglot-first-proof.md | verify=`specline verify-validators polyglot-first-proof --root .` | Check the named outcomes and incomplete-evidence fallback in the decision contract.
- [ ] T7 | slice=examples | files=examples/polyglot-first-proof/specs/decisions.yaml,examples/polyglot-first-proof/goldens/polyglot_first_proof_decisions/cases.jsonl | verify=`hsf compile specs/decisions.yaml --json` | Compile the decision contract against reviewed examples.
