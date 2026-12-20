# Spec: launch-report
Status: reviewed for direct Code Factory checkout
SpecFactor-target: 0.75–2.5

## MUST — Functional core
### Description
A buyer purchases a launch report for one submitted Code Factory summary. One US$29 payment covers seven days of downloads and full refunds on request.

### User roles
- Buyer with an audit summary and checkout email
- Operator processing receipt-based refunds

### Requirements (EARS)
- When a verified one-time USD 2900 cent checkout for the designated link is `paid`, the service shall record `available`.
- When matching checkout and buyer credentials bind one `digest` during access, the service shall return a `signed_report` receipt.
- If a payment is `reversed` or access reaches 604800 seconds, the service shall return `unavailable`.
- If a `foreign_link` is received, the service shall return `ignored`.

### Acceptance criteria (Gherkin)
```gherkin
Scenario: Paid checkout
  Given a verified one-time USD 2900 cent checkout marked `paid`
  When the matching link event arrives
  Then the service records `available`

Scenario: Report retrieval
  Given matching checkout and buyer credentials with one `digest`
  When the report is retrieved during access
  Then the buyer receives a `signed_report` receipt

Scenario: Payment reversal
  Given a `reversed` payment
  When checkout completion is replayed
  Then the report remains `unavailable`

Scenario: End of access
  Given a checkout aged 604800 seconds
  When the report is requested
  Then the report is `unavailable`

Scenario: Fallback
  Given a `foreign_link` from an unrelated payment
  When the request is processed
  Then the service returns `ignored`
```

## SHOULD — Technical/structural
Only local summary processing. The hosted service signs hashes and expiry. Handle duplicate notifications and offline return visits.

## Non-goals
No Muse payment tool, recurring access, repository upload, new scan or release decision.

## Risks and rollback
Disable the purchase link on delivery failure. Retain paid downloads and support refunds.
