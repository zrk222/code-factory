# Spec: cf-reliability
Status: proposed for local verification
SpecFactor-target: 0.75–2.5

## MUST — Functional core
### Description
Reduce repeated read-only work in Live, keep evidence visible through interruption, and allow an explicitly enabled project to share a bounded status view with authorized team members. Solo remains offline. Support a separate private build and device evidence pilot.

### User roles
- Solo developer
- Team viewer
- Build operator
- Device lab reviewer

### Requirements (EARS)
- When `unauthorized` is true, the system shall return `DENY`.
- When `stale` is true, the system shall return `REFRESH`.
- When `unresolved` is true, the system shall return `ATTENTION`.
- If no rule matches, the system shall return `CURRENT`.

### Acceptance criteria (Gherkin)
```gherkin
Scenario: Unapproved project
  Given a request where `unauthorized` is true
  When the request is processed
  Then the system returns `DENY`

Scenario: Obsolete generation
  Given a request where `stale` is true
  When the request is processed
  Then the system returns `REFRESH`

Scenario: Required repair
  Given a request where `unresolved` is true
  When the request is processed
  Then the system returns `ATTENTION`

Scenario: Fresh view
  Given a request matching no rule
  When the request is processed
  Then the system returns `CURRENT`
```

### Measurement and acceptance
These outcomes describe view eligibility only. A current view grants no approval. Deny a disabled remote feature, unbound identity, wrong tenant, project or role. An expired observation, different source revision or missed stream generation requires a new snapshot. Missing prerequisites, failed checks and unverified evidence remain actionable. Group only causally linked issues and retain every required check and original receipt. Recovery requires a matching verified outcome. Retrying an unchanged deterministic failure is forbidden.

Coordinate simultaneous preparation of one read-only Live snapshot within an existing server. Out of 20 equivalent callers, allow 19 to cancel independently with 1 valid survivor and 1 producer. Prevent sharing across contexts, roots, identities or changed inputs. Retire failed or expired work. Keep every foreground deadline bounded. Reuse existing prewarm ownership. Do not share verdicts or bypass validation.

On reconnect, reconcile from authoritative state. Replay 10000 updates with a stalled consumer, bounded memory, no lost terminal outcome and no repeated savings credit. Distinguish missing, stale, paused and zero readings. Use simulated time and controlled event order for recovery tests.

Keep 133 or fewer core modules. Solo makes zero new network calls. Run at least 30 paired trials for the affected local path and separately measure remote build turnaround, memory and queue time. Count failed trials. Retain worker and full-scope evaluation criteria unchanged. Require equivalent outputs and 20 percent lower measured p95 for a remote speed claim or identify a platform unavailable locally.

## SHOULD — Technical/structural
Keep the private summary separate from Studio. Export only project reference, revision, scope, verdict, check identifier, waiting and failed counts, freshness and receipt digest. Validate authorization per request. Bind jobs to a project, source, toolchain, capacity and expiring lease. Accept one result per generation. Preserve device supervision and independent verification. CI is opt-in and restricted to approved identities.

## SHOULD NOT — Implementation details
No new default CLI dependency. No unbounded subscribers, remote shell, port forwarding of Live, public endpoint, access by untrusted jobs, source export or silent fallback to a broader role.

## Non-goals
- No policy waiver, remote deployment, live account changes, package publication or release approval.
- No replacement of the original build, test, tenant or device evidence by connectivity.

## Risks and rollback
- Risk: Stale state, wrong-project output or duplicate completion may mislead operators.
- Rollback: Disable the optional adapter, drain active leases, and restore local-only behavior without deleting records.

## Decision logic (factory candidates)
| # | if | then |
|---|----|------|
| 1 | unauthorized == true | DENY: Access refused |
| 2 | stale == true | REFRESH: Reconcile snapshot |
| 3 | unresolved == true | ATTENTION: Required evidence |
| 4 | unauthorized == false and stale == false and unresolved == false | CURRENT: Current view |
