# PRD Grill

## Build an app when you are new to coding

Tell your agent who the app helps and one thing you want those people to do.
Ask it to capture that idea in `PRD.md`, keeping unknown choices explicit.
You do not need to choose a framework or learn CF's internal vocabulary first.

Run `factory prd grill PRD.md --root . --mode deep --json`. The agent reads
`interview.next_question_id` and asks that ready question in everyday language,
with a recommendation and example. You can accept, change, or reject the proposal.
It records your answer in the PRD and reruns clarification before asking a
dependent question. No answer is inferred from silence.

For example, instead of asking you to write an "acceptance contract", it asks:
"After someone saves a note, what should they see?" Your answer becomes a
visible behavior the developer agent must demonstrate. Include the failure
case too: what happens if saving fails, and how can the user recover?

This adapts [Matt Pocock's Grill-Me / grilling](https://github.com/mattpocock/skills/tree/main/skills/productivity/grilling)
decision tree to CF's saved, bounded question frontier. Upstream grilling asks
independent questions in rounds; CF's beginner agent presents one at a time.
Repository facts should be inspected by the agent; product choices stay yours.

Before building, review the first useful journey, expected result, error
recovery, data access and human approval boundaries with your agent. Confirm
shared understanding explicitly. An empty detected frontier means the current
section checks found no gaps; it does not prove the PRD is complete or correct.
The build then follows the existing optimization, compilation, small value
slices and CF/FL audit route below. Findings lead to repair and another check;
missing evidence remains visible. This helps guide development but does not
guarantee a good app or authorize deployment.

PRD Grill is the local clarification pass that runs before PRD optimization,
Product Graph compilation, or app scaffolding. It turns the deterministic gaps
already observed in a source PRD into a small, dependency-safe question
frontier. It does not generate answers, rewrite the PRD, call a model, or grant
implementation, release, or external-effect authority.

```powershell
factory prd grill .\PRD.md --root . --mode quick --json
```

The default **quick** pass asks at most three current questions. **Deep** asks
at most five and includes user-experience-state gaps. Questions are ordered by
their explicit dependencies, so a journey question waits for its primary actor
and an acceptance question waits for a concrete requirement.

```mermaid
flowchart LR
    A["Author-owned PRD"] --> B["PRD Grill: bounded local analysis"]
    B --> C["Question frontier + answer stubs"]
    C --> D["Author deliberately updates PRD"]
    D --> E["SpecLine PRD optimization"]
    E --> F["Product Graph and value slices"]
    classDef source fill:#dbeafe,stroke:#2563eb,color:#172554
    classDef clarify fill:#fef3c7,stroke:#d97706,color:#451a03
    classDef proof fill:#dcfce7,stroke:#16a34a,color:#052e16
    class A,D source
    class B,C clarify
    class E,F proof
```

## What it writes

For a PRD named `PRD.md`, the command writes only local, source-bound
artifacts below `.factory/prd-grills/<project>/`:

- `<source-digest>.source.md` â€” an immutable source copy used for verification;
- `<source-digest>.json` â€” the receipt, observed gaps, selected questions,
  deferred dependencies, local allowlisted repository-file hashes, and authority
  boundary;
- `<source-digest>.md` â€” the answer sheet with recommendations and answer
  stubs.

The source digest is SHA-256 of the exact UTF-8 input bytes. Re-running the
same PRD reuses its receipt. A changed source produces a different artifact;
`--force` is required only to replace a conflicting artifact at an explicitly
chosen output path.

```powershell
factory prd grill .\PRD.md --root . --mode deep
factory prd verify .\.factory\prd-grills\my-product\<source-digest>.json --json
```

## Review and confirmation boundary

Each question names its target PRD section, observed source evidence, and a
recommended starting point. Recommendations are prompts for a human decision,
not facts or implementation instructions. Deferred questions identify the
question or round limit that blocks them.

After the author updates the source, rerun the pass. A human can record the
limited shared-understanding marker only when the PRD has no observed gaps:

```powershell
factory prd grill .\PRD.md --root . --mode deep --confirm --json
```

`--confirm` never starts implementation. It writes
`PRD_GRILL_SHARED_UNDERSTANDING_CONFIRMED` only; creating a scaffold, executing
a mission, merging, publishing, deploying, signing, sending messages, using
credentials, or granting connectors remains separately governed.

## Recommended path

```powershell
factory prd grill .\PRD.md --root . --mode quick
# Answer the current frontier in PRD.md, then rerun until gaps are resolved.
specline optimize-prd .\PRD.md
factory product compile .\PRD.md --root . --json
factory product slices .\.factory\products\<project>\product_graph.json --root . --json
```

For a first MVP, this saves a novice from discovering essential PRD decisions
only after a scaffold exists. For an experienced team, it makes the unresolved
product contract explicit, source-bound, and reviewable before dependent
automation proceeds.

## Working with a smaller coding agent

A product mission now includes a sealed `task_packet` for its selected value
slice. It carries exact requirements, acceptance examples, dependencies,
source hashes and run budgets instead of asking the agent to reinterpret the
entire product.

The packet starts at `prepared_needs_candidate_binding`. File paths, commands
and applicability across all six audit lanes require repository inspection.
It does not start a build or grant release authority. Use the existing scoped
proof workflow before changing code, and retain positive and negative controls.
Changed product sources invalidate the packet. Legacy missions remain readable
and explicitly report that their task packet is unavailable.

This supplies bounded agent context. Whether a smaller model achieves the same
app quality at lower total cost still requires the paired benchmark in
[the upgrade plan](../plans/prd-grill.md); no equivalence result is claimed.


## Compile and approve intent

Use named EARS requirements in the PRD and describe their measurable checks in
a separate assertion manifest. The same requirement can have several checks.
The compiler produces a SpecLine draft and a receipt with links in both
directions between requirement IDs and assertions.

```json
{
  "schema": "factory.prd-assertions.v1",
  "assertions": [
    {
      "id": "qualifying-shipping",
      "requirement_id": "REQ-SHIPPING",
      "given": "the cart meets the free-shipping threshold",
      "when": "checkout totals the cart",
      "metric": "shipping_cents",
      "expected": 0,
      "counterexample": 500,
      "counterexample_reason": "The cart qualifies, but the customer is charged shipping.",
      "test": "tests/test_checkout.py::test_free_shipping"
    }
  ]
}
```

```powershell
factory prd intent PRD.md --assertions assertions.json --root . --json
```

The generated spec and receipt are stored under
`.factory/prd-intents/<draft_sha256>/`. Structural findings block sealing.
The receipt names open review findings and preserves optional `model_leads` as
advice. The exact test selector is recorded at intake. ForgeLine and First Proof
evidence is pending until the tests and challenges are run.

Use `domain` to select `fintech`, `healthtech`, `mobile`, or `saas`. Each required
domain obligation must appear as `domain_evidence` on a testable assertion.
The receipt identifies the relevant brick for each obligation.

A human records the exact draft hash in a `factory.receipt.prd-intent-approval.v1`
receipt with `id`, `version`, `approved_by`, `approval_rationale`, and
`scope_paths`. For an unresolved review finding, include its `finding_id` and
a specific explanation in a `waivers` entry. Structural blockers require
corrected input. The designated reviewer signs the approval with the existing
`factory receipt sign` command.

```powershell
factory prd seal-intent .factory/prd-intents/<draft_sha256>/draft.json --approval approval.json --signer reviewer@example.com --issuer https://issuer.example.com --out .factory/oracles/checkout.json
```

Set the signer and issuer from the team's trusted approval policy. The sealer
verifies the exact approval and bundle and binds their hashes, the live PRD,
the assertion manifest, and the generated spec into the existing Oracle
contract. Use its path and hash in the release contract for Assembly and
AppForge evidence checks. A changed source makes the bound Oracle verification
fail. Pass the previous draft or sealed Oracle path with `--previous` to see
which requirements were added, removed, or changed before approving again.

The seal records reviewable, falsifiable intent and test targets. Runtime
correctness still depends on executing those tests and reviewing the evidence.
