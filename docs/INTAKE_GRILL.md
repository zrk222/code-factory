# Intake Grill

`factory intake` resolves the four decisions that should be explicit before a
product mission starts:

1. the first delivery framework or surface;
2. the exact user or operator intent, stated by a human rather than inferred;
3. the observable acceptance evidence; and
4. whether the work is local-only or contains externally visible effects that
   stay human-controlled.

It is a native Code Factory intake stage. It creates a source-bound decision
worksheet and then a separate named-human confirmation. It is not an agent,
does not call a model, and does not generate code.

## Codex Plan Mode

Run `factory agent host-hook --host codex --install` in a project to install
the hooks and the bundled planning skill. Add `--user` to make them available
across your projects. After upgrading CF, rerun the installer at the same scope.
The skill goes in `.agents/skills/cf-plan-intake` under the project or home
directory. A customized copy is preserved. Codex may ask you to trust the hooks.

Open a new Codex thread in Plan Mode and ask
`$cf-plan-intake Plan this feature from PRD.md and hand it to Code Factory`.
Codex can also pick the skill from its description. Bring an existing plan or
start with the desired outcome. Codex uses the same Intake Grill questions and
reuses decisions already given. If the project lacks a requirements file, Codex
can draft one in conversation and save the agreed version after planning.

**What you review.** Check the intended outcome, affected files, tests,
forbidden behavior, failure case and external actions. Codex prepares the
[packet](../factoryline/data/cf-plan-intake/SKILL.md) for you. Confirm the
specific preview with a name to record it. Leaving Plan Mode alone grants
no approval. A changed packet needs a new review.

**How CF connects the steps.** For a local requirements file, the read-only
MCP call `factory.intake_status` with `prd_path` returns `status.plan_mode`.
It includes question prompts, choices, gap codes and a source fingerprint.
The command line supports the same preview and an explicit local handoff.

```sh
factory intake plan PRD.md --root . --json
factory intake plan PRD.md --packet draft.json --root . --json
# Use the exact packet_sha256 from the preview after the named reviewer agrees.
factory intake plan PRD.md --packet draft.json --root . --approved-by "$OWNER" --approve-sha256 "$DIGEST" --json
```

Use `--packet -` for standard input. Keep drafts private and within 64 KiB
of UTF-8 text. CF returns the paths to the confirmation, the plan and their local
handoff record. Use the returned paths with the following commands when ready.

```sh
factory product compile PRD.md --root . --intake "$CONFIRMATION" --json
factory plan verify --root . --plan "$PLAN" --base main --json
```

Review uses the exported plan in its original handoff directory to detect
changes to the PRD, approval evidence or scope. Check the reported gaps against
the actual diff. A local name and hash record the decision without authenticating
the person. The handoff starts no mission, test run, deployment or paid call.

## Recommended sequence

```powershell
# 1. Produce a local decision tree from the exact PRD bytes.
factory intake grill PRD.md --root . --json

# 2. Read the worksheet, then record the actual human decisions.
factory intake confirm .factory/intake-grills/<project>/<prd-sha>.json `
  --root . `
  --framework python-service `
  --intent "A reviewer can record a visible local approval decision." `
  --acceptance "A Given/When/Then scenario emits one hash-bound receipt." `
  --external-effects local_only `
  --approved-by "named-owner" `
  --rationale "The first delivery surface is the existing Python CLI." `
  --re-evaluate-when "The delivery surface or acceptance scenario changes." `
  --json

# 3. Bind the confirmation to the Product Graph, then require it for the mission.
factory product compile PRD.md --root . --intake .factory/intake-confirmations/<project>/<prd-sha>.json --json
factory product slices .factory/products/<project>/product_graph.json --root . --json
factory mission create .factory/products/<project>/value_slices.json <slice-id> `
  --root . --owner "named-owner" --require-intake --json
```

The worksheet provides a deterministic shortlist from explicit terms already in
the PRD. That shortlist is only a review aid. It is not a recommendation,
architecture evaluation, or an implicit framework choice. A confirmation must
select a listed option and supplies the intent and acceptance evidence in the
human's own words.

## What is bound

An Intake Grill receipt captures the PRD SHA-256, a stable decision tree, and
the source-derived shortlist. A confirmation captures the worksheet hash, PRD
SHA-256, framework id, intent, acceptance statement, external-effects posture,
named approver, rationale, and optional re-evaluation condition. `factory
product compile --intake` rejects a confirmation from different PRD bytes.

The Product Graph records only the hashes and selected framework needed to
validate the binding. A mission created with `--require-intake` fails closed if
the graph has no verified confirmation or the confirmation has drifted.

## Graph Ops and MCP

Unified Graph Ops projects a read-only **intake** lane when a Product Graph
contains an intake confirmation. It shows the selected framework, evidence
binding state, external-effects posture, and whether a re-evaluation condition
was recorded. It does not expose the human's intent text or add execution
controls.

The local MCP adapter exposes `factory.intake_status`. It can report a scoped
confirmation status to any stdio MCP client, but cannot create worksheets,
confirm decisions, create missions, select a framework, or authorize work.

## Boundary

Intake Grill does not prove the selected framework is best, that the intent is
complete, that the acceptance statement will pass, or that a product is ready
for implementation. It does not override SpecLine clarification, CDTE
contradiction checks, independent verification, named mission approval, or
external-effect controls. The receipt only proves exactly which source-bound
decisions a named human recorded.
