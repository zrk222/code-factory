# 21-day adoption sprint

The first 21 days after the adoption release optimize one outcome: a new user
can see Code Factory catch a hollow test, understand the receipt, and decide
whether to use it on a real repository.

## Change boundary

- No new subsystem or architecture surface during the sprint.
- Allowed work: critical security or reliability fixes, first-run activation,
  documentation clarity, packaging, compatibility, and provider trust repairs.
- Every exception needs a named maintainer, reason, expiry, and linked evidence.
- Provider downloads are distribution signals, not people, users, or outcomes.

## Measured funnel

`factory adoption status --root .` aggregates explicit local milestones:
`first_proof_completed`, `proof_receipt_saved`, `proof_card_saved`, and
`seven_day_return`. The first-proof milestones come from a sandbox.
Count real-repository adoption only when a user voluntarily supplies a
verified project receipt. See the [distribution scorecard](DISTRIBUTION_SCORECARD.md)
for provider measurements. The CLI transmits no identity or source.

Success means fewer avoidable first-run failures and more voluntarily verified
proofs. It does not mean fabricated testimonials, automatic telemetry, or an
unsupported productivity claim.
