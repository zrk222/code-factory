# Private Team pilot

Solo stays offline. None of these modules start when Code Factory starts.
This is an optional adapter for one project. It neither authorizes a release
nor replaces a receipt, independent worker or supervised device test.

## Check locally

Run from the repository root with Node 22+, Python with the project test
dependencies, and OpenSSL available. The TLS test uses temporary certificates
and a loopback listener. The device test uses synthetic files.

```sh
node --test deploy/team-link/*.test.mjs evals/live-reliability.test.mjs
node evals/live-reliability.mjs
```

The second command compares isolated and shared snapshot reads in randomized
pairs. It records Python allocations under tracing, dispatch delay, CPU time,
wall time and capture count using fixture history. It measures neither whole
process RSS nor scanner throughput.

## Enable one local status view

Use a trusted local supervisor to import `listen` from `server.mjs`. Pass
`{enabled:true,policy,observation,ca,key,cert}` and optionally a fixed port.
Supply PEM buffers from outside the repository. Keep the server private key
with the supervisor. Both providers must be synchronous, local and bounded.
The returned Node server binds only to 127.0.0.1. Use its listening event
before checking its address. Call `server.close()` to stop it.

* `policy()` returns `enabled`, opaque lowercase SHA-256 identifiers for
  `tenant` and `project`, a 40-character Git `revision`, an increasing integer
  `generation`, and `grants`. Each grant binds the same tenant and project to
  a client certificate SHA-256 fingerprint (`peer`, lowercase without separators),
  one `role` and `expiresAt` in Unix milliseconds. Issue individual viewer,
  submitter, worker and device grants. Do not infer roles from network identity.
* `observation()` reads an authoritative local snapshot for the same scope
  and generation. Include `observedAt` in Unix milliseconds, `check`, `scope`,
  `verdict`, `failed`, `waiting` and the original receipt digest in `receipt`.
  Set `verified` only from existing local receipt verification. Never accept these
  fields from an HTTP caller. See `status.test.mjs` for the exact input shape.
* Only `GET /status` is served. Expect DENY for unauthorized access,
  REFRESH for stale data, ATTENTION for unresolved work and CURRENT for a
  fresh verified view. No state confers permission. A viewer must present a
  client certificate trusted by the configured CA and individually granted.
  Ignore forwarded user identity. A separately authorized private TCP proxy
  must preserve end-to-end TLS. Never forward Studio or Live or use Funnel.

## Coordinate a build and import device evidence

A trusted in-process operator creates one `coordinator(policy, directory)` per
project and platform. Supply an absolute path to a persistent, private local
directory outside the workspace. All coordinators for this project must use
the same directory and a filesystem with exclusive creation. Each generation
reserves one small claim file. A missing directory or existing claim refuses
new ownership. Keep claims for as long as their generation can be replayed.
Bind the policy to `platform`, `toolchain` digest and
`requiredMiB`. Use only locally authenticated identities and trusted capacity
measurements. Provide up to 128 hosts with heartbeat milliseconds, free slots,
available MiB, draining state and up to 64 complete timings for their route
and toolchain. See `builds.test.mjs` for examples.

`claim` leases a generation for 60 seconds. An unavailable or draining host
cannot receive new work. `finish` accepts one matching artifact and evidence
digest as pending local verification. It never runs a command. This coordinator
is process-local. Persist generation ownership in the supervisor and advance
it before restart or reassignment across supervisors. Never run competing
coordinators for the same lane. There is no remote execution service.

For AppForge, stage the reviewed export as `manifest.json` with referenced
files in a dedicated local directory. Add the independently approved approval
file SHA-256 to local policy as `approval`. Call `importDevice` from
`evidence.mjs` with that directory as `root`, a separate authenticated device
peer, the policy callback and coordinator. The local verifier checks the first
proof and original build. IMPORTED is limited to those bytes. Supervision,
physical release matrix, mutation proofs and signing retain their own gates.

## Pilot and rollback

The manual workflow requires protected main, a protected `team-link-pilot`
environment restricted to main, the approved operator's numeric GitHub ID
in `CF_TEAM_OPERATOR_ID`, repository opt-in `CF_TEAM_PILOT=enabled` and
dispatch input `connect`. A separate administrator must first authorize the
pilot, restrict the OIDC trust to this workflow, repository, environment and
branch, and restrict `tag:cf-team-pilot` to the dedicated build host.
The environment supplies `CF_TEAM_CLIENT_ID`, `CF_TEAM_AUDIENCE` and the
`CF_TEAM_BUILD_IP` variable. The workflow checks reachability only. It has no
checkout, pull request trigger or release steps. Follow the
[Tailscale action documentation](https://github.com/tailscale/github-action)
for ephemeral identity management. No deployment is included.

For a performance comparison, run at least 30 randomized pairs per revision,
route and cold or warm condition. Feed a JSON document under 4 MiB to
`node deploy/team-link/pilot.mjs` on stdin. See `pilot.test.mjs` for a
complete synthetic example. Keep `kind` set to `simulation` for fixtures and
use `operator-records` only for measured trials. Retain raw evidence locally.
Include paired output digests, peak MiB and integer milliseconds for queue,
setup, transfer, execution, return and validation. Failed or expired trials
invalidate a comparison. A timing threshold requires at least 20% lower
end-to-end p95. Review real pilot evidence separately. This tool never
certifies a live deployment or grants shipping approval.

To roll back, disable dispatch, drain hosts and let outstanding leases finish
or expire. Disable project policy, stop the local listener and retire private
pilot grants through the authorized operator. Keep receipts, trial records
and previous failures. Solo needs no reset.
