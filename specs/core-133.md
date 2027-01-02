# Spec: core-133
Status: proposed for local verification
SpecFactor-target: 0.75–2.5

## MUST — Functional core
### Description
Reduce the core implementation count on 290787428 from 142 to 133. Preserve supported CLI, MCP and Python package entrypoints, stable evidence schemas and tenant scope.

### User roles
- CLI operator
- MCP integrator
- Repository maintainer

### Requirements (EARS)
- When `missing_evidence` is true, the system shall return `BLOCKED`.
- When `regression` is true, the system shall return `REJECT`.
- When `over_target` is true, the system shall return `REWORK`.
- If no rule matches, the system shall return `ACCEPT`.

### Acceptance criteria (Gherkin)
```gherkin
Scenario: Missing measurement
  Given a request where `missing_evidence` is true
  When the request is processed
  Then the system returns `BLOCKED`

Scenario: Regression
  Given a request where `regression` is true
  When the request is processed
  Then the system returns `REJECT`

Scenario: Core count above target
  Given a request where `over_target` is true
  When the request is processed
  Then the system returns `REWORK`

Scenario: Verified candidate
  Given a request matching no rule
  When the request is processed
  Then the system returns `ACCEPT`
```

### Mandatory measurement and acceptance thresholds
Count Python files with the existing architecture policy on the staged Git tree. Keep architecture-boundaries.json unchanged. Require exactly 9 physical implementation files removed, 272 total implementation modules and 133 core modules. Set the maximum to 133. Verify 133 is admitted and 134 is blocked. Preserve all tenant read bindings, moving only the adapter file path. Migrate internal importers, smoke commands and mocks. Private implementation paths may change. Preserve CLI flags, output schema IDs and public entry points.
Missing evidence means any absent strict architecture report, regression test outcome, workflow audit or staged receipt. Regression means a new cycle, increased largest cycle, worse grade for a surviving module, failed test, weaker contract or a policy increase. Over target means core count above 133. Measure counts separately from elapsed time. Make no speed claim.

## SHOULD — Technical/structural
Use existing owners. Bound changes to the named pairs, their callers, test contracts and the count policy. Compare imports on first use and validate exact output fields using the existing tests.

## SHOULD NOT — Implementation details
No boundary reclassification, compatibility shims to evade counting, weakened gates or budget increases.

## Non-goals
- No publication, installation or release approval.

## Risks and rollback
- Risk: Moving imports can hide first-use errors and consolidation can introduce cycles.
- Rollback: Revert each atomic change with its caller migrations and restore the prior budget.

## Decision logic (factory candidates)
| # | if | then |
|---|----|------|
| 1 | missing_evidence == true | BLOCKED: Missing evidence |
| 2 | regression == true | REJECT: Regression |
| 3 | over_target == true | REWORK: Above target |
| 4 | missing_evidence == false and regression == false and over_target == false | ACCEPT: Verified candidate |
