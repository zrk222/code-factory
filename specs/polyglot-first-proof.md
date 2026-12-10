# Spec: polyglot-first-proof
Status: reviewed

## MUST — Functional core

A developer selects a production mutation and one test in a trusted project. TypeScript, Ruby, Go, PHP, Java, Rust and Swift use their own test runners. A first-proof receipt records the response of the selected test to that mutation.

For Java, each phase gets a bounded disposable Maven cache copy. Windows traverses source components relative to verified parent handles using `NtCreateFile` and `FILE_OPEN_REPARSE_POINT`; POSIX uses directory descriptors with `O_NOFOLLOW`. Both paths verify source identity while copying.

### Requirements (EARS)

- When `caught_control` holds, the source and test bindings remain current, the baseline and recheck pass with exit zero, and the mutant fails the selected assertion with exit one, the system shall return `CAUGHT`.
- When `missed_control` holds, the bindings remain current and all three trials pass with exit zero, the system shall return `MISSED`.
- When either snapshot binding changes or a required trial has an absent, contradictory, or unrecognized outcome, the system shall return `INCOMPLETE` under `incomplete_control`.

### Acceptance criteria (Gherkin)

```gherkin
Scenario: A named assertion detects the mutation
  Given the conditions of `caught_control`
  When the native trial receipt is evaluated
  Then the system returns `CAUGHT`

Scenario: A test succeeds on the mutant
  Given the conditions of `missed_control`
  When the native trial receipt is evaluated
  Then the system returns `MISSED`

Scenario: A build error or stale snapshot prevents a decision
  Given the conditions of `incomplete_control`
  When the native trial receipt is evaluated
  Then the system returns `INCOMPLETE`

Scenario: Java phases do not write to the host Maven cache
  Given Java is selected for a native trial
  When baseline, mutant and recheck run
  Then each phase uses a bounded disposable cache copy
  And the host cache remains unchanged

Scenario Outline: Decide from bound trial observations
  Given the snapshot binding is <current>
  And the baseline is <baseline> and the recheck is <recheck>
  When the mutant result is <mutant>
  Then return <expected_status> with reason <expected_reason>

  Examples:
    | current | baseline | mutant | recheck | expected_status | expected_reason |
    | true | passed | assertion | passed | CAUGHT | NamedAssertion |
    | true | passed | passed | passed | MISSED | MutantPassed |
    | true | passed | error | passed | INCOMPLETE | InsufficientEvidence |
    | true | error | assertion | passed | INCOMPLETE | InsufficientEvidence |
    | true | passed | assertion | error | INCOMPLETE | InsufficientEvidence |
    | false | passed | assertion | passed | INCOMPLETE | InsufficientEvidence |
```

## SHOULD — Evidence boundaries

The decision inputs are normalized observations. A pass requires the named test and exit zero. An assertion requires an assertion from the named test and exit one. A build error, mismatched exit code or absent report supplies an error observation. A stale binding sets the current flag to false. The decision receipt has no release authority. A static worker receipt describes its own fixture separately.

## Decision logic (factory candidates)

| # | if | then |
|---|----|------|
| 1 | current == true and baseline == "passed" and mutant == "assertion" and recheck == "passed" | CAUGHT: NamedAssertion |
| 2 | current == true and baseline == "passed" and mutant == "passed" and recheck == "passed" | MISSED: MutantPassed |
| 3 | else | INCOMPLETE: InsufficientEvidence |
