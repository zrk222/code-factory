# Context Efficiency

Code Factory can assemble a small, repeatable hand-off for an agent without
making the agent reread a whole repository. `factory efficiency pack` accepts a
sealed request manifest and produces a `factory.context-efficiency-packet.v1`
artifact containing:

- the mission and immutable contract digest;
- changed paths and a deterministic priority/role order;
- bounded excerpts (head and tail when truncation is required), or digest-only
  rows for binary and secret-shaped material;
- source identity and SHA-256 hashes so drift is visible before hand-off; and
- an exact cache key for reusing the same request/source observation.

Cache reuse avoids repeating packet assembly and context serialization for an
unchanged observation. The builder still rechecks bounded source identities and
digests before reuse; this is intentional evidence work, not an unsafe stat-only
shortcut.

The packet is deliberately read-only. It does not execute a source, call a
provider, alter intent, approve a gate, or publish a release. Four UTF-8 bytes
per token is used only to estimate a budget; it is not a provider usage or
savings measurement.

## Send less context to the model

Use `factory efficiency select --manifest request.json --brief --out packet.json`
to send the selected excerpts once and keep the full evidence on disk.
`pack` supports the same output. The brief preserves roles, order, truncation
and digest-only markers. The full packet retains file hashes, routing traces
and candidate lists. Verify the full packet with `factory efficiency verify
packet.json`. The brief is read-only and cannot stand in for that evidence.

Use `--json` when a consumer expects the full packet. Smaller serialized
output reduces the bytes supplied to an agent. Only measured, equivalent
runs can establish provider token savings.

## CLI

```powershell
factory efficiency pack --manifest .factory/context-request.json --root . --json
factory efficiency verify .factory/context-efficiency/<key>.json --root . --json
factory efficiency status --root . --json
factory efficiency select --manifest .factory/context-selection.json --root . --json
factory efficiency record --manifest .factory/context-pair.json --root . --json
```

The request manifest has exactly `schema`, `mission_id`, `contract_digest`,
`changed_paths`, `sources`, `max_tokens`, and `per_file_tokens`. Budgets are
bounded to 256..12,000 total tokens and 32..2,000 tokens per file. Source and
changed-path lists are capped at 128 entries, and each source is read with a
stable before/after filesystem identity check. Unknown fields, traversal,
symlinks, secret-shaped request fields, or source drift fail closed.

Mission Control, Graph Ops, stdio MCP, and progressive WebMCP expose only the
packet/cache status. A `BLOCKED` cache is a review cue to rebuild from the
sealed request; `MISSING` is not a release failure. The feature preserves the
existing seven-reader Mission Control performance baseline.

`select` accepts a bounded list of explicit candidates with declared evidence
roles. Required paths come first and also satisfy their declared roles. Changed
files follow. For optional files, CF first looks for an explicit Python
`from` import, a direct call to that name or alias after the import, and a
unique matching definition in a declared module. A matching path gets
`why_selected: changed_import_call`. Its `trace` records the caller and target
hashes, import, call and definition lines, and a SHA-256 fingerprint. Verification
rebuilds the trace from the current sources. The fingerprint binds those bytes
and locations. It cannot establish that the call ran.

Other files are ranked by task terms. An unbound call name can break a tie
when a single declared module defines it. Ambiguous imports, detected shadowing
and attribute calls receive no direct-import boost. Remaining ties use path order.
No routing hint opens an undeclared file or increases the context budget.

### Secondary review

The native scanner uses its own captured source index. A context selection
does not limit scan coverage or grant a finding. For secondary review,
the Python producer binds the candidate revision, location, finding, query,
source inventory, dependency hashes, source excerpts and five review slots
in a `factory.retrieval-transport.v2` trace. Local JavaScript intake checks
the fingerprint before review. An identical line elsewhere in the file
cannot replace the original reference. Older v1 records remain readable
without a trace claim. The digest detects drift, not who produced the packet.
A retrieval hint never resolves an unknown or counts as a verified trace edge.

Successful `pack` and `select` runs use compact UTF-8 JSON with one trailing
line feed for saved packets and `--json` output. The text summary shows the
selected count, candidate count and a command to verify the cached original.
Use `--out` to save the current response including its cache-hit metadata.
Verification still accepts earlier indented JSON within the size limit.

Both the cache and an explicit output
file have the same 1,000,000-byte limit as the verifier. This includes metadata
for omitted candidates. If a packet exceeds that limit, split the candidate
list or reduce its size. Each file is replaced only after writing succeeds.
A later output failure can leave the cache and its usage counter updated.

Python sources add bounded AST summaries (definitions and line ranges, imports, calls, identifiers, and
shared-identifier references to other candidates). These are syntactic evidence
only, not a resolved call graph or runtime proof. The selection score and
rationale are heuristic metadata and are explicitly marked unverified. AST
parsing is limited to Python source files no larger than 64 KiB, with a 20,000
visited-node and 2,048-identifier/import/call collection bound; larger Python
files are marked `PARSE_LIMIT`. Other file types are marked `NOT_PARSED`.
Selection reuses its one stable source snapshot to build the
packet; `verify` rereads candidates to check freshness. Recognizable credential
files and key shapes remain digest-only; screening is best-effort, not complete
secret discovery.

`record` evaluates operator-supplied paired observations without running a
model. Both arms bind the same task, revision, model, tools, budget, and quality
rubric. Elapsed time includes context gathering, coding, and repair; at least
three pairs are required before evaluating the 50% elapsed-time reduction
target (two times throughput). Cost and token deltas are absolute USD and
tokens when recorded. Observations are unverified, and the target is not a
global performance claim. Status marks cached evidence unverified and makes no
provider-usage, freshness, or production-savings claim.
