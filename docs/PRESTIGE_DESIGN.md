# Prestige Design Review

[Read a worked design review (3-page PDF)](assets/prestige-design-review.pdf).
Compare a mobile page before and after its entrance animation, then check
whether a higher score corresponds to any visible change. The report
separates observations from proposed acceptance tests.

**Design is part of the review, not a promise that an interface is done.**

Prestige is Code Factory's optional design-quality companion for UI-scoped
work. It helps a builder or reviewer make the visual and interaction decisions
around a change inspectable before the team accepts it.

## What it adds

- An intake grill that gates design work: six stakeholder-interview pillars
  with a readiness score, so generation and review start from answered
  questions about utility, focus, and validation instead of taste. See
  [Prestige Intake Grill](PRESTIGE_INTAKE_GRILL.md).

- A purpose-led design brief, so a developer tool, SaaS interface, or
  marketplace is evaluated against its intended job instead of a generic
  "looks good" standard.
- Reviewer-visible checks for hierarchy, responsive behavior, affordances,
  visual consistency, and declared design tokens.
- A distinction between deterministic findings that can inform a local gate and
  heuristic critique that remains a human review prompt.
- Local adoption artifacts that a team can attach to its own pull-request or
  release process.

Prestige does **not** measure conversion, certify WCAG conformance, replace
usability testing, approve a pull request, publish an interface, or declare a
product production-ready.

The bundled Prestige benchmark checks expected token-lint outcomes on
static HTML, React CSS Modules, and compiled Tailwind fixtures. Those cases
measure the deterministic checks. Prestige scores are heuristic review inputs
and have no published validation against independent human design judgments.

## Add the lane deliberately

```powershell
pip install code-factory-4-design
prestige init --root .
prestige pr app.html --design DESIGN.md --root . --out-dir .prestige/pr
```

Use the design document and artifacts as review inputs. For a public UI, run
the design package's strict audit and challenge steps as part of the team's
normal validation policy; do not turn a heuristic critique into an automatic
release decision.

## How it fits FactoryLine

When UI scope is declared and the `prestige` CLI is installed, the FactoryLine
assembly chain requires Intake Grill readiness of at least 80, a passing
design score, and a source challenge that catches a planted design failure.
If `DESIGN.md` is present, the same receipt also requires its token checks
and deletion mutations to pass. Assembly rechecks these inputs before
ForgeLine ships. Rerun `factory assemble <feature>` after changing them.

For teams using a Prestige build with `prestige states`, add
`prestige:states` to the feature's release contract to check interaction states
as part of assembly. It reads the same `smoke/<feature>.ui` markup and records
the threshold, the source path, and a preview of rule IDs and messages in the
stage receipt. Run `prestige states smoke/<feature>.ui --json --threshold 90`
to see the full report. Review heuristic findings alongside rendered behavior.

```mermaid
flowchart LR
  brief["Product intent"] --> spec["SpecLine: clear contract"]
  spec --> build["ForgeLine: bounded implementation"]
  build --> design["Prestige: design-quality review"]
  design --> proof["FactoryLine: receipts and Proof Debt"]
  proof --> human["Human review and release decision"]
```

The design lane is optional because not every feature has a UI. It is never an
authority escalation: Code Factory does not upload source, alter a design,
start a browser session, approve a change, merge, deploy, or publish on its own.

## Use it at the right level

| Situation | Use Prestige for | Keep with the human team |
| --- | --- | --- |
| New MVP screen | Purpose, hierarchy, primary action, responsive review | Product fit and user research |
| Existing UI change | Visible regression and design-token review inputs | Acceptance criteria and release risk |
| Enterprise workflow | A repeatable artifact alongside Proof Debt | Policy, accessibility assessment, security, and merge authority |

For the complete team flow, read the [Teams and Enterprise Operations Manual](ENTERPRISE_TEAMS_OPERATIONS.md).
