# Prestige Intake Grill

**A gating questionnaire that runs before any design generation or Prestige
review. It exists to stop aesthetic vanity work before it starts.**

The Intake Grill is a structured stakeholder interview with six pillars. It is
a review aid: it records what the team claims about utility, focus, and
validation, and it refuses to treat a project as ready when those claims are
missing. It does not measure conversion, certify usability, or replace user
research. Intake answers are stakeholder statements, not evidence; when an
answer cites numbers, ask where the numbers came from.

The protocol derives from the design laws in "Brutally Honest Advice About App
Design": most negative reviews come from broken utility rather than looks,
reinventing standard controls taxes users, one screen needs one focal action,
opinion loses to measured behavior, creators are too close to see their own
friction, and volume of iterations beats polishing one draft.

## When it runs

- Before any Prestige-scoped generation, scaffolding, or redesign brief.
- Before a design-quality review of a new screen or flow, so the reviewer
  knows what the screen is for.
- A run produces an intake record (JSON, schema below) plus a readiness score.

## The six pillars

### 1. Utility and core functionality audit

- Q1.1 What exact functional problem does this screen or flow solve, stated so
  a first-time user would agree it is indispensable rather than attractive?
- Q1.2 Has the core logic been tried by real users in a barebones state before
  visual work started? If not, say so plainly.
- Q1.3 For every custom illustration, transition, or graphic asset proposed,
  what functional purpose does it serve in telling the user what to do next?

### 2. The one-unique-thing isolation contract

- Q2.1 What is the single signature surface that makes this product unique and
  earns the custom craft?
- Q2.2 Are default OS components (tab bars, back buttons, settings layouts)
  strictly kept for every secondary screen and flow?
- Q2.3 Which proposed non-standard elements can be replaced with default
  components right now?

### 3. Single-action visual hierarchy

- Q3.1 For each screen or state, what is the one action the user needs right
  now?
- Q3.2 Is any screen letting more than one element compete for primary
  dominance (size, boldness, motion)?
- Q3.3 How are secondary and tertiary actions visually muted so the primary
  action draws attention without effort?

### 4. Metric-driven validation

- Q4.1 What single quantitative metric (signup conversion, task completion,
  30-day retention) must this design move?
- Q4.2 Which visual choices rest on internal opinion rather than observed or
  tested behavior?

### 5. Curse-of-knowledge and real-user observation

- Q5.1 How will the team hand the product to five first-time users with no
  explanation or assistance?
- Q5.2 Which observed hesitation points will trigger an immediate redesign of
  the flow?

### 6. Rapid volume and iteration cadence

- Q6.1 What is the schedule for exploring ten or more rapid variations (for
  example one screen in under two hours) before committing?
- Q6.2 Is the team prepared to discard low-performing explorations?

## Readiness score

Score each pillar 0-100 against its rubric, then take the mean:

- 100: every question answered with specifics; claims that sound measurable
  name their source.
- 60: answered but generic; no source for measurable claims.
- 20: partly answered or circular ("it looks premium").
- 0: unanswered.

Readiness below 80 means NEEDS_REFINEMENT: do not generate screens, scaffold
components, or open a redesign brief. Record the gaps and send the stakeholder
back to the unanswered questions. Factory Studio and its CLI block local
generation until the intake reaches 80. The human team owns the release
decision. Claims are intake answers and require their own evidence.

Save the intake record at `.factory/prestige-intake/<feature>.json`. Then run
`factory studio --scaffold-prestige <feature>` and
`factory studio --verify-prestige <feature>` after editing the design.
Verification joins the design tokens, source mutations, and ranked surviving
mutants in one receipt. Add `--browser-receipt <path>` to include a passing
local browser contract for the same HTML and tokens.

## Intake record schema

Programmatic callers (agent pipelines, MCP tools) validate intake records
against this JSON shape:

```json
{
  "$schema": "https://json.schemastore.org/draft-07/schema#",
  "title": "prestige-intake-grill.v1",
  "type": "object",
  "required": ["project", "pillar_scores", "answers"],
  "properties": {
    "project": {"type": "string", "minLength": 1},
    "pillar_scores": {
      "type": "object",
      "required": ["utility", "isolation", "hierarchy", "metric", "observation", "cadence"],
      "properties": {
        "utility": {"type": "integer", "minimum": 0, "maximum": 100},
        "isolation": {"type": "integer", "minimum": 0, "maximum": 100},
        "hierarchy": {"type": "integer", "minimum": 0, "maximum": 100},
        "metric": {"type": "integer", "minimum": 0, "maximum": 100},
        "observation": {"type": "integer", "minimum": 0, "maximum": 100},
        "cadence": {"type": "integer", "minimum": 0, "maximum": 100}
      },
      "additionalProperties": false
    },
    "answers": {
      "type": "object",
      "description": "Nonblank answers keyed by the question IDs with underscores in place of periods.",
      "required": [
        "Q1_1", "Q1_2", "Q1_3", "Q2_1", "Q2_2", "Q2_3", "Q3_1", "Q3_2",
        "Q3_3", "Q4_1", "Q4_2", "Q5_1", "Q5_2", "Q6_1", "Q6_2"
      ],
      "maxProperties": 15,
      "additionalProperties": {"type": "string", "pattern": "\\S"}
    },
    "readiness": {"type": "number", "minimum": 0, "maximum": 100},
    "verdict": {"enum": ["READY", "NEEDS_REFINEMENT"]}
  },
  "additionalProperties": false
}
```

`readiness` is the mean of the six pillar scores; `verdict` is READY at 80 or
above, otherwise NEEDS_REFINEMENT.

## Honest limits

The grill improves the questions a team answers before design work. It does
not improve taste, does not validate that answers are true, and does not turn
a high score into a design approval. Observed-user sessions (pillar 5) remain
the strongest check, and no questionnaire substitutes for them.
