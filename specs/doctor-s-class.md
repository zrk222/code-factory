# Spec: doctor-s-class
Status: proposed for local verification
SpecFactor-target: 0.75–2.5

## MUST — Functional core
### Description
Give developers a local readiness report before scans, staged checks and First Proof. Diagnose unsafe workspace state without starting an untrusted hook. Keep release and proof decisions separate.

### User roles
- Repository developer
- CI maintainer

### Requirements (EARS)
- When `unsafe_state` is true, the system shall return `BLOCKED`.
- When `temporary_fault` is true, the system shall return `TRANSIENT`.
- When `strict_warning` is true, the system shall return `DEGRADED`.
- If no rule matches, the system shall return `PROCEED`.

### Acceptance criteria (Gherkin)
```gherkin
Scenario: Unsafe state
  Given a request where `unsafe_state` is true
  When the request is processed
  Then the system returns `BLOCKED`

Scenario: Temporary failure
  Given a request where `temporary_fault` is true
  When the request is processed
  Then the system returns `TRANSIENT`

Scenario: Warning under strict checks
  Given a request where `strict_warning` is true
  When the request is processed
  Then the system returns `DEGRADED`

Scenario: Fallback
  Given a request matching no rule
  When the request is processed
  Then the system returns `PROCEED`
```

## SHOULD — Technical/structural
Use doctor.v2 with ordered exit codes 2, 3, 1 and 0. Preserve existing JSON evidence. Return advisory warnings without failing ordinary mode. Default Doctor runs offline in under 1 second. Target warm preflight below 15 ms. The operator can request a smoke scan of up to 3 tracked Python files and a PyPI metadata check. Retry a temporary canary failure once. Report host and cgroup constraints, available language tools, test runner and token meter readiness. Refuse linked or corrupt local state. Support four reversible Git hooks and opt-in CI and editor templates.

## SHOULD NOT — Implementation details
No new core modules. Use the existing worker budget and package registry.

## Non-goals
- No provider login, package installation, release, or automatic execution of untrusted repository commands.

## Risks and rollback
- Risk: Invalid cached readiness could hide local state changes.
- Rollback: Remove only the managed Git blocks and revert the isolated feature branch.

## Decision logic (factory candidates)
| # | if | then |
|---|----|------|
| 1 | unsafe_state == true | BLOCKED: Unsafe workspace |
| 2 | temporary_fault == true | TRANSIENT: Temporary failure |
| 3 | strict_warning == true | DEGRADED: Strict warning |
| 4 | unsafe_state == false and temporary_fault == false and strict_warning == false | PROCEED: No blocker |
