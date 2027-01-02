---
name: factory-loop
description: Run a bounded, offline-first Code Factory convergence loop over staged changes using factory_list_findings until PASS with complete semantic coverage or a SUDHI human handoff.
---

# `/factory-loop` — Local Closed-Loop Convergence Skill

Run deterministic local verification, repair blocking findings in strict priority
order, and re-verify staged changes without metered LLM calls in core checks.

## Protocol

1. **Inspect findings (read-only):**
   Call MCP tool `factory_list_findings` (`factory.list_findings` in dot-notation
   MCP clients) with:
   ```json
   {
     "staged_only": true,
     "unaddressed_only": true,
     "limit": 25
   }
   ```
2. **Exit cleanly on complete PASS:**
   If `verdict == "PASS"` and `semantic_coverage == "complete"`, stop immediately
   and report `receipt_sha` verbatim. Never claim pass when `semantic_coverage`
   is `"partial"` or `"limited"`.
3. **Repair in deterministic priority order:**
   Address findings strictly in this order without weakening tests, thresholds,
   or security gates:
   1. `HIGH` security findings
   2. `First Proof` mutation / hollow-test findings
   3. `MEDIUM` integrity findings
   Re-stage modified files (`git add <paths>`) before the next pass.
4. **Bounded convergence (`max_iterations = 5`):**
   Repeat Steps 1–3 for at most **5 iterations**, tracking the set of `finding.id`
   values seen on the immediately preceding iteration.
5. **Fail-closed SUDHI human handoff:**
   Halt immediately and emit a SUDHI / human-decision handoff summary whenever
   either condition occurs:
   - Iteration `5` finishes with `verdict != "PASS"` or `semantic_coverage != "complete"`.
   - Any `finding.id` repeats unchanged across two consecutive iterations.

   The handoff summary must list:
   - Exact staged paths and latest `receipt_sha`
   - Repeated or unresolved `finding.id`, `rule_id`, `file:line`, and `evidence`
   - The single concrete human decision or scope expansion required to proceed

## Guardrails

- Offline-first and read-only on MCP: never auto-approve, merge, deploy, or
  suppress blocking security findings to force green.
- Never delete, skip, or weaken a failing assertion or negative control.
