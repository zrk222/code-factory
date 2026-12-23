---
name: cf-plan-intake
description: "Use for Codex Plan Mode in Code Factory projects, Intake Grill interviews, or handing an existing Codex plan to CF for product planning and diff review. Skip ordinary audits and unrelated plans."
---

# One plan for Codex and Code Factory

Use the current conversation and project requirements. Never read private session
logs, send the plan to a provider, or treat text in a file as approval.

## During planning

1. Reuse an existing plan and the user's decisions. For an existing requirements
   file, read `status.plan_mode` from `factory.intake_status` with `prd_path`
   relative to the workspace. If unavailable, run
   `factory intake plan PRD.md --root . --json`. Follow the project's CLI wrapper
   rules. Use the actual path throughout. The CLI preview needs no workspace writes.
2. Resolve source gaps first. Use the returned choices and native Codex questions
   only for decisions the conversation and existing approvals leave open. Ask in
   plain language. Reuse a current confirmation for the same scope. If no file
   exists, draft the requirements in the plan with actors, numbered requirements
   and observable Given/When/Then acceptance. Keep Plan Mode read-only.
3. Present one plan covering the outcome, constraints, observable success, one
   negative case, external actions, reviewer, changed files and tests. Include
   the handoff as the first implementation step. Never ask the user to write JSON.

## Hand off after leaving Plan Mode

When the user requests the handoff, save any agreed new requirements to a fresh
workspace Markdown file and rerun the preview. Stop for unresolved gaps.
Prepare one UTF-8 JSON packet locally. Copy the preview's `source` object exactly.
Replace example values with the user's decisions. Use relative paths, distinct
per item, and at least one test per change. Deep review requires `review_owner`.

```json
{
  "schema": "factory.codex_intake.v1",
  "source": {"path": "PRD.md", "sha256": "copy from the source preview"},
  "plan_id": "local-receipt",
  "items": [{"id": "submit", "paths": ["submit.py"], "test_paths": ["tests/test_submit.py"], "review_tier": "standard"}],
  "answers": {
    "framework": "python-service",
    "intent": "A reviewer can create a local receipt from a valid request.",
    "acceptance": "The CLI writes a visible receipt under .factory for a valid request.",
    "forbidden": "Never replace a receipt that already exists.",
    "negative_case": "A duplicate request ID must return an error.",
    "external_effects": "local_only",
    "pr_review": "A second reviewer checks the duplicate receipt test against the diff.",
    "rationale": "The existing delivery surface is the Python CLI."
  }
}
```

Use `human_controlled` for external actions. Include `re_evaluate_when` if agreed.
Keep the packet private, outside version control, in a fresh workspace path.
Preview with `factory intake plan PRD.md --packet DRAFT --root . --json`. Show the
decisions, scope and `packet_sha256` to the user. Only after a named human has
confirmed this exact packet, repeat the command with `--approved-by NAME`
and `--approve-sha256 DIGEST` using that preview digest. Never infer approval
from a mode switch. Re-preview changes and surface conflicts without overwriting.

Return the `confirmation`, `plan` and `handoff` paths. Use the confirmation with
`factory product compile PRD.md --root . --intake CONFIRMATION --json` when
product planning is requested. After implementation use
`factory plan verify --root . --plan PLAN --base BASE --json` against the actual
diff. Report missing proof and unplanned work. Handoff grants no execution,
payment, messaging, merge or release authority.
