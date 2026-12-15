# Agent Experience Contract

Code Factory treats its CLI as an interface for both people and coding agents.
The front door follows a small, testable subset of the AXI agent-experience
principles without inheriting external benchmark claims.

## Contract

| Principle | Factory behavior |
|---|---|
| Content first | `factory` returns live state instead of generic help. |
| Definitive empty states | Proof categories print explicit zero counts. |
| Pre-computed aggregates | Brick compatibility and proof counts arrive in one call. |
| Contextual disclosure | One state-derived action; commands appear only when a safe command is available. |
| Structured automation | `factory home --json` and `factory doctor --json` are stable machine views. |
| Fail loud | Unknown commands and flags retain argparse exit code 2. |
| Bounded output | Home output contains counts and paths, not receipt bodies. |

Receipts remain JSON because they are durable interchange artifacts with schema
validation and hashing. Token-optimized display formats may be added only after
their parser, round-trip behavior, and measured token effect are benchmarked.

## First Call

```console
$ factory
bin: .../factory
description: Local code audit and next action
bricks: ... installed
action: Inspect evidence gaps and define this task's checks
proof:
  receipts: 0
  traces: 0
  challenges: 0
  passports: 0
next:
```

The home view complements the first-class Mermaid Factory Passport graph in
[ProofLab](PROOFLAB.md): one is the lowest-cost discovery surface; the other is
the durable visual proof artifact.

## Explicit task checks

The current source candidate adds `factory home --root . --schedule checks.json
--json`. `checks.json` must be an explicitly selected, workspace-contained
`factory.incremental-plan.v1` manifest. The command plans through the existing
incremental scheduler and does not execute a check or create workspace telemetry.
With no selected manifest, `audit_state` is `NOT_REQUESTED`; missing or invalid
inputs are `INCOMPLETE`, never a clean audit.

`daily_action` carries one `primary_action`, `RUN/REUSE/SKIP/BLOCK` proof counts,
and plan/manifest identities when available. `freshness: PLAN_INPUTS_ONLY` and
`execution: NOT_RUN` distinguish planning from execution and source coverage.
A missing command is intentional: choose the approved workflow for the task.
Do not invent a feature name or treat an action label as execution permission.
Mission Control and `factory.next_action` use the same loaded action projection;
the browser tools cannot select a schedule or start an audit.

This candidate guidance is not evidence of installation, registry publication
or a replacement of immutable public `0.48.1` packages. Required CI and versioned
distribution gates remain separate.

### RED-TEAM · 25-tool MCP security suite

Use the optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) in the separate CLI to retrieve a brief and compare redacted reports in Graph Ops. Keep the service key out of prompts.

**Free basic audit and two free deep reports per agent key.** This powerful suite stays private to limit misuse. Authorized reviews only. [See access options](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge).

## Connect tickets to local proof

Open **Factory Studio → Integrations** and choose the tracker for this project.
Each user signs in with their own account. Keep credentials out of Studio forms.

- **Linear** — Start Studio with the `issues` extra, choose **Connect Linear**,
  then approve the requested permissions. **Load teams and completed states**
  lists destinations from that workspace. Select a team and its completed
  state or enter the IDs manually if the list is incomplete.
- **Jira Cloud** — Install [Atlassian CLI](https://developer.atlassian.com/cloud/acli/guides/how-to-get-started/)
  on the host outside the project. Choose **Connect Jira**, finish sign-in
  in the browser and paste the issue URL, for example
  `https://your-team.atlassian.net/browse/APP-123`. The active site must
  match before lookup. Import checks the returned site, ID and issue key.
  Browser sign-in supports reading and local drafting only.
- **Managed Jira sync** — On a managed host, the operator can configure
  `FACTORY_JIRA_SITE` with the exact HTTPS site and supply private
  `FACTORY_JIRA_EMAIL` and `FACTORY_JIRA_TOKEN` values. Restart Studio
  after changing the environment. **Check local setup** checks configuration
  only. Import a known ticket to verify access.

The Jira browser path also works from the project terminal.

```console
factory issues connect --provider jira --web
factory issues import --provider jira --web --site https://your-team.atlassian.net --issue APP-123 --json
```

### Review the evidence

- **Import issue** fetches one ticket by key and saves its untrusted contents in
  a local receipt. Enter reviewed criteria, one per line, to get a local draft
  command. Supply the matching workflow contract and observations. A missing
  mapping blocks the draft. Importing alone gives no authority to write.
- **Preview sync** checks a clean Git branch and reports proposed tracking,
  proposed closure checks and items for review. It uses the existing Python
  static gate. The ticket import is separate from branch-wide issue tracking.
- **Copy preview command** repeats the exact target in the terminal. Review
  the local receipt before adding `--apply`. A fresh proof and matching remote
  evidence are required to close a ticket. Preview never publishes a comment,
  creates a ticket or closes one.

Changing the target clears the displayed receipt. The CLI also supports a
specific trusted test with First Proof, as described below.

## Connect your own Linear workspace

The source candidate uses a public Code Factory OAuth application, so every CF
user can authorize their own workspace. No owner account or shared API token is
required. Install CF with the `issues` extra to enable secure OS-vault storage.
Open `factory studio`, then choose **Integrations → Linear**. Enter a connection
name and choose **Connect Linear**. Complete the consent screen in your browser.
Enable **Request permission to create issues and update their status during approved syncs** if
you plan to apply syncs. Use a separate connection name for a separate grant.

```console
factory issues connect --connection work
factory issues status --connection work --json
factory issues import --connection work --provider linear --issue APP-123 --criterion "Returns expected value" --json
factory issues draft --imported .factory/issues/import-<hash>.json --contract checks.json --observations observations.json --json
factory issues publish --connection work --draft .factory/issues/draft-<hash>.json --confirmation publish:<draft-sha256> --json
factory issues disconnect --connection work
```

Connect opens Linear's own consent screen using PKCE S256. Each connection pins
the consenting user and workspace; tokens stay in that local user's secure OS
credential vault. The default grant requests read and comment creation. To
authorize status changes from CLI, add `--enable-sync` to `factory issues connect`.
The OAuth client is public. Named connections permit separate workspaces without sharing
credentials; refresh preserves identity pins and disconnect confirms revocation.
The fixed loopback callback closes after completion or timeout.

Review imported ticket text as untrusted data; repeat `--criterion` for each
operator-reviewed requirement. The local draft reuses the existing workflow audit
and maps requirements to check IDs, profiles and evidence hashes. Its PASS means
recorded evidence completeness, not semantic correctness. Inspect the exact draft
before confirming. Publication rechecks freshness, deduplicates and requires
remote readback. Uncertain writes and more than 100 comments stop safely.

Jira Cloud and automation may use explicit `--expert-token` mode with private
`FACTORY_JIRA_EMAIL`/`FACTORY_JIRA_TOKEN` or `FACTORY_LINEAR_TOKEN`. Jira import
also requires `--site https://your-team.atlassian.net`. An existing Linear OAuth
access token uses `FACTORY_LINEAR_AUTH=oauth`. A ticket never authorizes code
execution, repair or release.

Give a local agent the bundled
[Linear agent profile](../factoryline/data/linear-agent-profile.json) and the
approved connection name. Run `factory issues manifest --json` to print the
installed profile. It describes CLI argument arrays the agent can run under
the same OS user. Factory resolves the grant at execution time.
The agent can check the saved connection and preview evidence sync for the
supplied team and completed-state UUIDs.

```console
factory issues status --connection work --json
factory issues sync --connection work --team TEAM_UUID --completed-state STATE_UUID --json
factory issues sync --connection work --team TEAM_UUID --completed-state STATE_UUID --apply --json
```

Replace `TEAM_UUID` and `STATE_UUID` with IDs from the intended Linear team.
Review the preview before approving an apply. Applying requires the optional
`issues:create` scope, which covers creation and updates. The sync can create
tracked findings and transition previously tracked issues when evidence clears.
`CONNECTED` means the local vault holds a grant. Use `sync_enabled` to check
the write permission. `PREVIEW` reports local findings, `APPLIED` reports the
verified actions in the receipt, and `INCOMPLETE` calls for review before retrying.
An item marked `PROFILE_REVIEW_REQUIRED` keeps its existing issue binding.
Review it against the current proof profile before changing the ticket. If the
opening evidence was removed from the issue description, restore the original
finding ID and opening receipt block before retrying sync.
Use the receipt's gate, commit and proof hash to identify what was checked.
The default is a local Python static scan. For an explicitly approved test,
add `--test FILE::NAME --python PATH_TO_PROJECT_PYTHON` to the preview and
apply commands. Use a trusted project interpreter with pytest installed.

The public OAuth app is registered. Live Windows consent, OS-vault storage,
refresh rotation, identity verification and issue import have been exercised in
one workspace. A separate customer workspace and live comment publication remain
unverified; fixture tests do not prove those flows.
A user's ChatGPT Linear connection is separate from CF's product authorization.

### Sync to GitHub Issues or Jira Cloud

Use a GitHub personal access token with Issues read and write access to the
selected repository, or a Jira Cloud API token with access to the selected
project. Set `FACTORY_GITHUB_TOKEN` for GitHub, or `FACTORY_JIRA_EMAIL` and
`FACTORY_JIRA_TOKEN` for Jira, through your secret manager. The profile contains
only the variable names. Factory excludes these tracker credentials from its
native proof subprocesses.

```console
factory issues manifest --provider github --json
factory issues sync --provider github --expert-token --project OWNER/REPO --json
factory issues manifest --provider jira --json
factory issues sync --provider jira --expert-token --site https://TEAM.atlassian.net --project PROJECT --issue-type TYPE_ID --completed-state TRANSITION_ID --json
```

For Jira, choose a transition into the project's Done category and an issue type
that accepts summary, description and labels. Preview uses read-only requests
to verify the project's identity. For an approved apply, repeat the preview
command with `--apply` using the same account. Factory binds each issue to its
opening proof and verifies a fresh proof comment before changing its state.
An interrupted create is reconciled through its delivery key. If the provider
has yet to index the ticket, the receipt remains incomplete until it can be found.

## Assembly process evidence (source candidate)

Assembly records an unsuccessful enrollment receipt before each CLI attempt,
then updates that same attempt with bounded exit, cleanup and stream facts.
Output evidence hashes and counts the captured bytes; it does not copy raw
streams into the action record. Repeated attempts have distinct receipt IDs
and retain the shared Assembly run identity. Atomic replacement preserves the
prior receipt if a final write fails; power-loss durability is not claimed.
Process completion does not prove correct task output, provider/model identity,
validated token usage or release readiness. The existing audit and review gates
still apply. Missing process observations remain incomplete.

## Repair selected findings (source candidate)

```text
factory repair scope --change-list "Selected fixes" --audit-run-id RUN_ID --finding-id FINDING_SHA256 --out-dir .factory/scopes --root . --json
```

Repeat `--finding-id` for additional selected findings.
CF derives only their source paths, seals the current audit origin, and rejects
stale or mismatched selections. The existing candidate, approval and isolated
repair commands follow; approval inherits the selected scope's origin.
Preparation does not write a patch, approve changes or execute repairs. Local
unsigned audit observations remain untrusted and do not certify a finding.
