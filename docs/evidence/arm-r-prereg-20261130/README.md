# Arm R: Haiku promotion router, registered 2026-11-30

This record adds a secondary arm beside [precision-tier-prereg-20261129](../precision-tier-prereg-20261129/README.md). Arm G stays the only confirmatory arm. None of Arm G's files change, nor its lock, definition, decision rule, labels or population, and Arm R cannot rescue or qualify an Arm G result. The full record is [`arm_r.json`](arm_r.json).

## What it tests

Rule tiers alone put few confirmed fix cases in the finding tier. Arm R keeps every finding-tier alert and adds each low-tier alert that one Claude Haiku verifier labels TP. Every other alert stays listed as a lead, so nothing is suppressed. On the development cohorts ([checkpoint-20261130](../checkpoint-20261130/README.md)) this raised TP-backed fix cases on the 20261123 set from 4 of 15 to 12 of 15. Precision was 58.6% and 72.7% across two passes, against 56.5% for rule tiers alone.

## Run

1. Arm R applies to a cohort only if this record is on main before that cohort's Arm G `packet.json` is built.
2. After the packet exists, `python scripts/arm_r.py parts RUN` cuts it into parts of at most 64 items.
3. Each part goes to one fresh Haiku agent with [`verifier_prompt.txt`](verifier_prompt.txt). A failed part is retried once. If it fails again, its items are not promoted.
4. Labels are Arm G's census labels for the same run (Opus and Fable, adjudicated). The verifier never labels, and labelers never see its output.
5. After Arm G's adjudication, `python scripts/arm_r.py score RUN SCORE KEY_SHA256` reads out Arm R, using the same score file and key digest as Arm G's score step.

## Decision

- **Met:** the router's finding-tier hit cases are at least 1.5 times those of rule tiers alone and at least 3 more, and its finding-tier precision is no more than 10 points below rule tiers alone.
- **Inconclusive:** rule tiers alone have fewer than 2 finding-tier hit cases, or the router has fewer than 5 decided findings.
- **Not met:** otherwise.

There is one run, with no re-run after reading. Q4 is reported separately.

## Differences from development

During development the verifier saw short context only, and the labels included a Sonnet labeler. On the reserve the verifier sees the full Arm G items (including `context_wide` and imports), and the labels exclude Sonnet and Haiku.
