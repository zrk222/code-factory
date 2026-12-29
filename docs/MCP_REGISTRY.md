# Official MCP Registry

Ask your coding agent which test missed a regression or which build evidence is missing. Use the local CLI for Assembly. The registry server gives the agent read-only access to evidence.

[10 reasons for beginners](https://github.com/zrk222/code-factory#10-reasons-for-beginners) · [10 reasons for senior engineers](https://github.com/zrk222/code-factory#10-reasons-for-senior-engineers)

Give an agent the verdict first and fetch details when needed. In a three-report CLI sample, CF briefs used [35,253 fewer input tokens](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session) (36,124 to 871) and kept every verdict.

[Compare the same two reports in Codex, Claude Code and Antigravity](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#three-editor-checkpoint). The briefs used 3,116 tokens versus 5,247 for the full reports in a local adapter test.

Code Factory is published to the Official MCP Registry as
`io.github.zrk222/code-factory`. The source descriptor targets
`factoryline-code-factory==0.56.5`. Keep the registry on the published
0.56.4 wheel until the new wheel and its attestation are verified.
Use the released local stdio adapter until then.

**Use it to give an AI coding client read-only facts about declared intent,
test challenges, Graph Ops, and review evidence—without handing that client
write or release authority.**

```text
uvx --from factoryline-code-factory==0.56.4 factory mcp serve
```

After 0.56.5 is published and verified, use this matching command.

```text
uvx --from factoryline-code-factory==0.56.5 factory mcp serve
```

Compare the [active public registry entry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.zrk222%2Fcode-factory/versions/latest)
with the [released package on PyPI](https://pypi.org/project/factoryline-code-factory/).
The registry workflow verifies the version and exact stdio launch arguments after publication.

Current source also adds deep-audit and runtime-assurance projections to the
loaded Graph Ops page's WebMCP tools. See [the browser contract](MCP_WEBMCP.md).
The server needs a workspace root. Configure that explicit path in a client
that supports local stdio MCP, or use the existing configuration renderer:

```powershell
factory mcp config --client generic --root C:\work\my-mvp --json
```

## What it exposes

The server returns bounded, deterministic local facts: Graph Ops, path-scoped
proof impact, receipts, verifier and contradiction status, source-bound Intake
and Proof-Delta status, existing Gauntlet Survival Card status, a redacted
Developer Memory Brief, hash-only LangGraph assurance facts, and the shared
Control Plane status (Oracle Firewall, Operations Control, Session Trace, and
Proof-gated Repair Loop). It never uploads source,
starts a worker, runs a graph, writes files, executes a repair, approves work,
publishes, deploys, signs, sends a message, or accesses credentials.

The published 0.48.1 source includes `factory.project_scope_review`, which reads
bounded, workspace-relative PRD/spec Markdown and routes matching scope to the
existing AppForge and provider-neutral SaaS proof status projections. The
registry publishes installation metadata; a client must still install and
approve its configured server before using these tools.

The registry descriptor has `stdio` transport only and contains no environment
variables or remote endpoint. Your MCP client remains responsible for its own
installation, local-server approval, tool-call confirmation, and workspace
access controls. See [AI client connections](AI_CLIENTS.md) for Cursor,
OpenCode, Codex, and portable local setup examples, and [the MCP contract](MCP.md)
for tool schemas and failure behavior. The descriptor does not create a hosted
service, add write authority, or access credentials.

## Muse Code plugin catalog

### Code Factory in Muse

[See the Muse preview](https://cf.wizeme.app/meta-connector/). The native
`code-factory-build-audit` plugin has its own version. Edition **2.0.2**
calls the local Code Factory CLI. Installing it leaves the core CLI version unchanged.
Once core 0.56.5 is published, run `python -m pip install --upgrade factoryline-code-factory==0.56.5`
in the environment used by Muse Code and restart the host. Confirm with `factory --version`.
Live WebMCP reports the running core in `factory.capabilities.core_version`.
The stdio MCP server exposes it through `initialize` in `serverInfo.version`.
The Muse ZIP keeps its own version and download URL.

From the checkout, run `muse plugins validate plugins/muse-code-factory-audit`,
then `muse plugins install plugins/muse-code-factory-audit --scope user`.
Inspect with `muse plugins inspect code-factory-build-audit` and review the
hooks and MCP permissions before enabling them. In a new Muse Code session
use `/verify-work` in a trusted Git workspace.

| User question | Local tool and result |
| --- | --- |
| What needs my attention? | `cf_readiness` reports the worker state and next action without scanning. |
| What changed since review? | `cf_audit_status` checks the receipt against the commit, workspace and policy. |
| What can I trust? | `cf_pr_review_brief` gives the receipt digest, expiry, recorded outcomes, counts, coverage limits and next tool in one read. |
| Which checks are missing? | `cf_audit_coverage` lists recorded limits. |
| What needs repair? | `cf_audit_findings` pages through retained findings and shows any truncation. |
| How do I refresh the result? | `cf_audit_run` runs the bounded local checks and returns the brief. |

Reuse a current brief. If a later page reports a different digest, refresh
before comparing results. A current receipt can still contain failed checks.

The repository's [Claude-compatible plugin catalog](../.claude-plugin/marketplace.json)
also includes `expertise-agent-workflows` and `code-factory-build-audit`. Muse
Code's marketplace importer accepts Claude catalogs and reads the packages'
native `.muse-plugin/plugin.json` manifests. The Expertise plugin exposes three distinct
MCP tools—Earnie vendor value review, Cluso account impact review, and Surely
portfolio watch—through one Muse skill. Its local stdio router selects a
workflow contract only; it does not access Expertise.ai or the remote agents'
backends. On a plugin-capable host, review and approve its MCP server and the
build-audit hooks before relying on them in a new session.

After the catalog change is available from the selected Git ref, the local
installation flow is:

```text
muse plugins marketplace add code-factory https://github.com/zrk222/code-factory
muse plugins list --available
muse plugins install code-factory-build-audit@code-factory
muse plugins inspect code-factory-build-audit
muse plugins install expertise-agent-workflows@code-factory
muse plugins inspect expertise-agent-workflows
muse plugins approve expertise-agent-workflows
```

For older builds without plugin management, the standalone installer provides
the two skills, post-build hooks and MCP servers. Choose one installation path
to avoid duplicate hooks.

```text
node scripts/install_muse_extensions.mjs
muse skills list --source user
```

The installer preserves unrelated `settings.json` entries, copies managed
runtime files under the Muse config directory, and registers a user-level stdio
server. The post-build hook runs in Muse shell sessions; the three workflow
tools are available to Muse sessions that load the user's MCP settings. Each
MCP tool call still follows Muse's ordinary approval flow. Use the standalone
path while the installed build lacks the plugin command; a plugin-capable build
can install and review the native packages from the catalog above.

The `code-factory-build-audit` package defines automatic bounded checks for
relevant build, test, lint, edit, and patch events. Its local stdio server
provides `cf_audit_run`, `cf_audit_status`, `cf_audit_findings`,
`cf_audit_coverage`, `cf_readiness` and `cf_pr_review_brief`. The tools do not modify project
source; receipts bind to the Git head, worktree digest, and audit-policy digest.
Receipts expire after 24 hours and old state is eligible for cleanup after
seven days. State is kept under `MUSE_PLUGIN_DATA_DIR` when set, or the OS temp
directory otherwise. The hook invokes the installed `rtk` and `forge` CLIs;
their own network behavior is outside this package. The Python security lane
parses Python ASTs, pattern/guard-path checks require `.factory/review-audits.json`,
and `forge qa --repo-wide` is inventory-only. Full-depth penetration remains
`incomplete`; these local checks do not certify code or approve a release.

MCP stdio accepts single messages and JSON-RPC batches. Each newline-delimited
message is limited to 32 KiB before it is buffered; invalid JSON receives a
JSON-RPC parse error, oversized messages receive an invalid-request error, and
notification-only messages receive no response. Muse Code 1.4.28 supports
native validation and installation.

This is a team-hosted Muse Code plugin catalog, not an entry in the Official
MCP Registry and not Meta approval or a listing in the consumer Muse connector
directory. Meta's [Muse Connector Platform](https://muse.ai/platform) describes
a functional, security, legal, and end-to-end review. The [Meta AI Connectors
developer page](https://dev.meta.ai/products/connectors) describes an early
access path for a live REST API (or one in active development), a clear use
case, and account linking. Meta says developer access is selected in waves and
public publishing/discovery comes later.

The Muse Code packages still use local stdio. A separate Code Factory REST
resource now runs in its own Vercel project at `https://cf.wizeme.app/api`,
backed by a dedicated Neon database and production Clerk instance. On
2026-09-27, the deployed `/api/health` and `/api/ready` routes returned 200,
OpenAPI advertised the production Clerk URLs, and an unauthenticated audit
request returned `AUTH_REQUIRED`. These checks do not establish a completed
OAuth link or a populated account. The production read-only client has no
Meta-assigned redirect URI yet; scoped account access, upload, unlink, and
cross-account isolation still need an end-to-end live exercise. Clerk does
not support self-service relink because introspection lacks `auth_time`; the
generic OIDC profile supports fresh relink. Public
connector-specific privacy and terms pages now return 200 under
`cf.wizeme.app/meta-connector/`. On 2026-09-27, the signed-in Muse Platform
accepted the Code Factory Audit Evidence connector submission and displayed
"Thank you for your submission! We'll review Code Factory Audit Evidence and
get in touch." The existing portal record currently shows all three
requirements in review; this is not a directory listing or approval. The
0.47.0 loop runtime budget admission update is a local CLI capability and does
not change this hosted REST API, its connector tools, scopes, or data handling,
so it does not require a duplicate Muse submission. Meta's separate
early-access application was also submitted; neither receipt proves live OAuth
account linking.

The hosted `/api/mcp` route offers `list_audits`, `get_audit`, `get_findings`,
`get_coverage`, and `get_repair_plan` over the caller's submitted summaries.
It uses Streamable HTTP with Clerk OAuth discovery, a resource-bound JWT,
`cf.audit.read`, and account/subject isolation. It cannot upload, delete, run
audits, or read repositories. For Zapier's MCP Client, use the server URL
`https://cf.wizeme.app/api/mcp`, Streamable HTTP, and OAuth. Clerk's dedicated
Code Factory instance advertises dynamic client registration with PKCE and
consent; the default scopes are `cf.audit.read` and `offline_access`. A
connected Zapier account and a live tool invocation are separate verification
steps; this code and configuration alone do not prove them.

The hosted audit read/upload features are free through December 31, 2026 and
require a server-provisioned entitlement at or after 2027-01-01 00:00 UTC.
The Vercel adapter reads `FACTORY_META_ENTITLED_SUBJECTS_JSON` as a bounded
tenant-to-subject allowlist; it never accepts entitlement from request fields or
OAuth scopes. An absent or malformed allowlist grants no paid access (malformed
configuration fails closed at startup). Operators must provision entries only
after their separate human-approved commercial process. No checkout, billing,
or automatic entitlement feed is implemented, so paid activation remains
unavailable until that process and deployment configuration exist. OAuth
discovery, API contracts, account revocation, and account/audit deletion remain
available after the cutoff. The daily retention cron uses the same warm-process
application cache as API requests; the operator console and API do not poll.

Candidate requests for user research—not evidence of market demand—include:

- “Compare this renewal with the dated pricing records I provide, and show
  what is missing before I speak to the vendor.”
- “Summarize verified signals for this customer account since my review date,
  and separate facts from items that need checking.”
- “Which sites should I ask an operator about after these official alerts? Do
  not label a site affected without confirmation.”

These are focused business workflows, not proven mass-market consumer use
cases. They serve a different purpose from Junie; no superiority claim is
supported by current evidence.

## Release boundary

The publisher normally calls `mcp-registry.yml` from protected main after
a successful release. The separate Friday exception applied to v0.55.0 only.
To recover a missed listing, run
**Official MCP Registry** from main with the latest stable release tag and
its full commit SHA. This only updates discovery metadata. It verifies the
tag, main ancestry and the published wheel digest across GitHub and PyPI.
An already matching active listing skips upload.

The workflow publishes only after the
same PyPI version is live and its long description contains this exact ownership
marker:

<!-- mcp-name: io.github.zrk222/code-factory -->

The workflow uses GitHub OIDC rather than a stored MCP Registry token. A
published registry descriptor makes the installation metadata discoverable; it
does not prove a particular AI client installed, approved, or used the server.
