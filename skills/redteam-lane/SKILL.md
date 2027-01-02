---
name: redteam-lane
description: Authorized DEFENSIVE security verification through the RED-TEAM lane -- what an outsider could reach on a site or on the repo's own handled files, with a ticket-ready fix per finding. Read-only and consent-scoped, safe against production. Use when asked whether an app is exposed, safe to ship, or hardened; when auditing headers, TLS, CORS, JWT, dotfiles or shipped secrets; or before a release or a public launch.
---

# RED-TEAM lane (defensive verification)

An outsider's view of what this workspace ships, turned into fixes. Every probe
is read-only and consent-scoped: it fetches what any browser already gets and
inspects it. Nothing writes, floods, brute-forces or leaves scope.

Treat findings as **evidence, not exploit output** -- the deliverable is the
fix, not the payload. Bounded, single-opinion, advisory: it complements a human
pentest, it does not replace one.

## When to use

- "Is this site exposed / are my headers sane / is this safe to ship?"
- Before a release, a public launch, or handing a repo to someone.
- Reviewing a change that touches auth, cookies, TLS, CORS, or `.env`-shaped files.
- Secret material possibly committed or bundled.

Skip for a pure logic/UI change with no network or config surface.

## Loop

Run from the workspace root. The endpoint and key are already wired, so no
argument is needed -- do not hand-roll MCP calls.

1. **Check the lane** -- `factory redteam doctor --json`. `state: OK` means the
   server is reachable and its tool surface is complete. `TRUNCATED` means the
   server is older than the client; still usable, say so.
2. **Local files first** (cheap, no network) -- `factory redteam audit-files <paths> --json`.
   Samples come back masked, so the report is safe to paste.
3. **Declare scope** -- `factory redteam engage create --name <t> --host <host> --json`,
   or for a one-off owned host `factory redteam call ownership_begin --args '{"host": "..."}'`
   then `ownership_confirm`. Loopback and private targets need no proof.
4. **Scan by profile** -- `factory redteam deep-scan <url> --profile standard --json`
   (start `quick`, go `deep` once the target tolerates it; for offline JWT
   verification use `--profile jwt --token-env <VAR>` or `--token-file <path>`,
   or add `--token-env <VAR>` to any profile without putting tokens on argv).
5. **Triage** -- order CRIT, HIGH, MED. Each finding carries `breach_effect`,
   `fix` and `reproduce`. Apply the fix, then re-run the same profile to prove
   the delta; a closed finding disappears, a new one appears.
6. **Escalate** -- any CRIT, and anything you cannot fix, goes to a human with
   the `reproduce` line.

## Reading the output

- `state` values are honest: `passed`, `findings`, `incomplete` (some lane
  failed -- say which), `unavailable` (server down), `RATE_LIMITED`,
  `TRUNCATED` (surface incomplete).
- `tier`: findings may come back gated with a `NEED ATTENTION` marker instead of
  the fix. A gated finding still says whether to care; only the remedy is held.
- Every payload repeats `purpose` and `intent` -- restate them in your summary so
  the reader knows this was passive, scoped and read-only.

## Rules

- Only scan hosts you are authorized to touch; declare scope before any active
  probe. If a host is not yours, say so instead of scanning.
- Report `incomplete` and `TRUNCATED` honestly; never call a partial scan clean.
- Never invent a finding. If a lane failed, its absence is not a pass.
- Quote the `reproduce` line when handing off, and the `fix` line when proposing
  a change.
- SARIF: add `--sarif` (deep-scan `--save`) to land results in the repo's
  existing SARIF readers.

## Boundaries

The service implementation is outside this repository; the lane is a client to
it. It can route calls but cannot certify the server's own isolation. It is not
a compliance verdict, a pen-test sign-off, or a release gate on its own.
