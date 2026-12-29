# TASK PACKET T2 — checked-database-adapters
<!-- One session. Finish, verify, stop. Context resets after this. -->

## Your single task
Migrate control, advisory locks and test doubles. Review the two isolation suite source pins and verify isolation with FACTORY_TEST_POSTGRES_DSN set to a disposable PostgreSQL database, zero skips, timezone restoration, rollback, tenant policy and advisory lock tests.

## Slice (you may only create/modify files here + tests)
factoryline

## Files in scope (R_f — read nothing else except context/PROGRESS.md)
- factoryline/hosted_control.py
- tests/test_hosted_control.py
- tests/test_hosted_postgres.py

## Complete governing specification
# Spec: checked-database-adapters
Status: proposed for local verification
SpecFactor-target: 0.75–2.5

## MUST — Functional core
### Description
Require checked database adapters for hosted transactions and migrate repository callers. Keep the default PostgreSQL connection path. Validate the driver, owner, statement and schema at the boundary and preserve one source location per operation. Keep the seven affected files in the full static scan.

### User roles
- Maintainers of hosted, billing and connector stores
- CI reviewers verifying database evidence

### Requirements (EARS)
- When `invalid_handle` is true, the system shall return `REJECTED`.
- When `operation_proven` is true, the system shall return `VERIFIED`.
- If no rule matches, the system shall return `INCOMPLETE`.

### Acceptance criteria (Gherkin)
```gherkin
Scenario: Invalid handle
  Given a request where `invalid_handle` is true
  When the request is processed
  Then the system returns `REJECTED`

Scenario: Positive proof
  Given a request where `operation_proven` is true
  When the request is processed
  Then the system returns `VERIFIED`

Scenario: Fallback
  Given a request matching no rule
  When the request is processed
  Then the system returns `INCOMPLETE`
```

### Mandatory evidence and delivery criteria
Use the first matching rule. A positive proof requires an accepted native receiver with the correct active owner, valid bound parameters, verified driver and adapter sources, and complete statement and schema evidence for the actual dialect. An invalid receiver takes precedence over any proof flag. All of the following conditions are mandatory.

The outcome describes one operation. An invalid handle means an arbitrary connector callback, substituted driver, closed handle, incorrect owner, unsafe transaction state or invalid parameter container. Refuse it before SQL dispatch. Accept the default connection and checked adapter options. Preserve parameter binding, tenant selection, transaction isolation, commit, rollback and advisory lock lifetime.

Unresolved evidence includes missing source, ambiguous import, unknown receiver, unsupported SQL, unproven statement alternatives, unbound schema, missing table or missing column. Bind every source and schema to its captured SHA256, owner and native SQLite or PostgreSQL dialect. Reject stale evidence after a change. Preserve SQL findings, receipt semantics and existing context limits. Test doubles cannot supply native PostgreSQL evidence.

Inventory at commit 306ef70c includes 174 execution sites across 7 files. Account for each original operation and any new ones after migration. Verify the 106 hosted sites and both dialects using positive and negative controls. Require 0 unresolved static gaps across the 426-file Python workspace and no loss of Polyglot scope before merge. Keep complexity at 10 or below and core modules at 140 or below.

## SHOULD — Technical/structural
Use existing SQL parsing and source binding. Keep the existing PostgreSQL tenant controls, time zone behavior and advisory session locks under regression tests. Exercise the migration against a disposable PostgreSQL database with zero skipped hosted database tests.

## SHOULD NOT — Implementation details
No driver assumptions based on names, annotations, a DSN or a successful live test. Do not accept a wrapper merely because it is named like a checked adapter.

## Non-goals
- No release exception, automatic signing, production writes, credential retrieval, or limit increases.

## Risks and rollback
- Risk: Third-party integrations using raw callbacks need a checked adapter. Incorrect lifetime tracking can assign evidence to a closed cursor.
- Rollback: Revert the adapter and caller migration together and regenerate static evidence against the restored sources.

## Decision logic (factory candidates)
| # | if | then |
|---|----|------|
| 1 | invalid_handle == true | REJECTED: Refuse SQL dispatch |
| 2 | invalid_handle == false and operation_proven == true | VERIFIED: Record source-bound operation evidence |
| 3 | invalid_handle == false and operation_proven == false | INCOMPLETE: Emit a coverage gap |


## CONSTITUTION DIGEST: one task only; read ONLY listed files; tests ship with code; never touch skeleton/; never add deps without ADR; never leave stubs; decision logic goes to the factory, not inline; stop and ask on ambiguity.

## Definition of done
Run: `python -m pytest -q tests/test_hosted_control.py tests/test_hosted_postgres.py` — must pass. Then STOP and report the diff summary.
