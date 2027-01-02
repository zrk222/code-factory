# TASK PACKET T6 — junie-operations
<!-- One session. Finish, verify, stop. Context resets after this. -->

## Your single task
Bind drift, handoff and coverage view to explicit local actions. Check Kotlin tests separately.

## Slice (you may only create/modify files here + tests)
editors

## Files in scope (R_f — read nothing else except context/PROGRESS.md)
- editors/intellij/src/main/kotlin/app/factoryline/intellij/FactoryLineJunie.kt
- editors/intellij/src/main/kotlin/app/factoryline/intellij/FactoryLineActions.kt
- editors/intellij/src/main/kotlin/app/factoryline/intellij/FactoryLineCore.kt
- editors/intellij/src/test/kotlin/app/factoryline/intellij/FactoryLineCoreTest.kt

## Complete governing specification
# Spec: junie-operations
Status: proposed for local review
SpecFactor-target: 0.75–2.5

## MUST — Functional core
### Description
Give Junie users a compact local project pack, verifiable installation status, optional organization policy checks, and bounded review pages. Display evidence and specialist handoffs in JetBrains. Keep current measurements separate from guidance.

### User roles
- Developer
- Independent reviewer
- Organization policy owner

### Requirements (EARS)
- When `customized` is true, the system shall return `MODIFIED`.
- When `absent` is true, the system shall return `MISSING`.
- When `obsolete` is true, the system shall return `STALE`.
- If no rule matches, the system shall return `CURRENT`.

### Acceptance criteria (Gherkin)
```gherkin
Scenario: Preserve a custom file
  Given a request where `customized` is true
  When the request is processed
  Then the system returns `MODIFIED`

Scenario: Identify absent installation
  Given a request where `absent` is true
  When the request is processed
  Then the system returns `MISSING`

Scenario: Recognize an older generated template
  Given a request where `obsolete` is true
  When the request is processed
  Then the system returns `STALE`

Scenario: Exact managed content
  Given a request matching no rule
  When the request is processed
  Then the system returns `CURRENT`
```

### Measurement and acceptance
These outcomes classify installed files only. Check managed MCP settings independently from other servers. Preserve team edits. Reject unsafe paths. A status check writes zero configuration files. Bind generated guidance to the core version and a noncircular template digest. Return the exact manifest digest. Keep primary instructions within 4096 UTF-8 bytes. Retain the detailed playbook on demand without duplicating it in the proof agent.

Expose 28 existing ledger domains, 15 specialist owners and 5 supplemental topics via typed relations and standards references. Include Team coordination, decision board and local report status. Use references only for navigation. Reject dangling links. Keep unmeasured states explicit.

Validate up to 200 changed paths before splitting. Preserve the direct 20-path contract. Bind page order, file content and results to digests. Reject duplicate files or changed inputs. Keep summary pages within 65536 bytes. Block a complete rollup on any absent or failed page.

Offer local verification of a signed policy against an explicit trust root and manifest digest. Enforce distinct identities and expiry for scoped exceptions. Keep permissions false. Surface drift, evidence status and owner handoff in the existing IDE. Preserve 133 core modules and a maximum cycle size of 25.

## SHOULD — Technical/structural
Reuse the existing enterprise verifier and taxonomy snapshot. Test changed inputs, expiry, absent evidence, drift and offline behavior.

## SHOULD NOT — Implementation details
No default remote calls, new signing keys, overwrite of team files or automatic action.

## Non-goals
- No release grant, compliance certification, security testing or expansion of executable tools.

## Risks and rollback
- Risk: A partial response could be read as completed verification.
- Rollback: Restore the previous local pack renderer and commands. Retain all installed files and prior receipts.

## Decision logic (factory candidates)
| # | if | then |
|---|----|------|
| 1 | customized == true | MODIFIED: Preserve custom content |
| 2 | absent == true | MISSING: Absent file |
| 3 | obsolete == true | STALE: Known prior template |
| 4 | customized == false and absent == false and obsolete == false | CURRENT: Managed content matches |


## CONSTITUTION DIGEST: one task only; read ONLY listed files; tests ship with code; never touch skeleton/; never add deps without ADR; never leave stubs; decision logic goes to the factory, not inline; stop and ask on ambiguity.

## Definition of done
Run: `python -m pytest -q tests/test_junie_taxonomy.py` — must pass. Then STOP and report the diff summary.
