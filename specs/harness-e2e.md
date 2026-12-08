# Spec: Assembly receipt links and live savings
Status: implementation requested

## MUST - Functional core
### Description
Expose Assembly stage evidence and measured token savings in the local dashboard.

### User roles
- Coding agent
- Repository maintainer

### Requirements (EARS)
- When `REQ_RECEIPT` receives a stage with a recorded receipt, the system shall return the exact receipt link.
- When `REQ_INTENT` receives a declared stage, the system shall write the exclusive intent bound to the validated manifest before dispatch.
- When `REQ_SAVINGS` receives complete equivalent-outcome token pairs, the system shall show the net observed token change.
- If `REQ_UNKNOWN` receives zero qualifying token pairs, the system shall display an unmeasured state.

### Acceptance criteria (Gherkin)
```gherkin
Scenario: Recorded stage evidence
 Given REQ_RECEIPT receives a stage with a recorded receipt
 When REQ_RECEIPT reports the stage
 Then REQ_RECEIPT returns the exact receipt link
Scenario: Bound stage intent
 Given REQ_INTENT receives a declared stage
 When REQ_INTENT records the next position
 Then REQ_INTENT writes the exclusive intent bound to the validated manifest before dispatch
Scenario: Observed token change
 Given REQ_SAVINGS receives complete equivalent-outcome token pairs
 When REQ_SAVINGS renders the local statistics
 Then REQ_SAVINGS shows the net observed token change
Scenario: Unmeasured token change
 Given REQ_UNKNOWN receives zero qualifying token pairs
 When REQ_UNKNOWN renders the local statistics
 Then REQ_UNKNOWN displays an unmeasured state
```

## SHOULD - Structural
Use program-owned receipt paths and the existing savings ledger. Revalidate the native outcome independently after a stage executes.
