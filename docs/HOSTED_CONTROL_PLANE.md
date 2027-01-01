# Hosted control plane

Version 0.19 adds a supervised tenant lifecycle to the hosted PR-assurance
adapter. It is a deployable reference control plane, not a managed service.

## Verify tenant boundaries locally

In a trusted development checkout with pytest and enterprise dependencies, run
`factory enterprise tenant-isolation-audit --json`. This runs the pinned local
checks in a child process. Missing, changed, failed or skipped tests prevent
signing. The result contains the observed test IDs, source and JUnit hashes,
an Ed25519 envelope and an ephemeral verification root. Keep the envelope
and receipt together. That root alone cannot establish operator identity.

The checks cover in-process authorization, installation state, retention,
SQLite leases across separate workspaces and explicitly separate disk cache
directories. They do not certify shared caches, a deployed database or live
production isolation. Review test changes before refreshing the source pins.

CI also runs `factory enterprise tenant-isolation-audit --postgres-test-port PORT --json`
against a fresh disposable PostgreSQL service on IPv4 loopback. Use only a
dedicated test cluster. This option writes test records and creates a test role.
It uses the `cf_isolation_test` database, the `postgres` account and
`FACTORY_TEST_POSTGRES_PASSWORD`. It ignores ambient service and host settings.
The signed `postgres_fixture_verified` flag requires the pinned database checks
for row visibility, tenant operations and repair ownership to pass. Without
the flag the local checks still run. Neither mode verifies a production tenant.

## Authority model

```mermaid
flowchart LR
    BOOT["Bootstrap OIDC<br/>platform_admin + tenant *"] --> TENANT["Create tenant"]
    TENANT --> ID["Pin tenant OIDC + JWKS"]
    ID --> ROLES["Map directory groups"]
    ROLES --> REF["Store env secret reference"]
    REF --> STATE["Issue 600-second state"]
    STATE --> GH["GitHub setup callback"]
    GH --> BIND["Immutable installation binding"]
    BIND --> PR["Authenticated PR assurance"]
    TENANT --> AUDIT["Hash-linked admin audit"]
    ID --> AUDIT
    ROLES --> AUDIT
    REF --> AUDIT
    BIND --> AUDIT
```

- Bootstrap tenant creation requires a verified `platform_admin` principal
  whose tenant claim is exactly `*`.
- Tenant `admin` principals may configure only their verified tenant.
- Tenant `viewer` principals may load only their tenant overview.
- The GitHub setup callback has no general authority. It can consume one
  unexpired state and bind one installation in one PostgreSQL transaction.
- The `/console` surface is read-only. It cannot mutate configuration, approve
  a change, publish a release, operate a connector, or retrieve secret values.

## Bootstrap configuration

The bootstrap issuer remains an environment boundary so the first tenant can
be created without trusting an unauthenticated setup route:

```text
FACTORY_OIDC_ISSUER=https://id.example.com
FACTORY_OIDC_AUDIENCE=code-factory-control
FACTORY_JWKS_URL=https://id.example.com/.well-known/jwks.json
FACTORY_ROLE_MAP_JSON={"platform-owners":"platform_admin"}
```

`FACTORY_WEBHOOK_SECRETS_JSON` and
`FACTORY_INSTALLATION_TENANTS_JSON` are optional legacy bootstrap maps. New
tenants should use the control-plane lifecycle.

## Onboarding API

All administrative routes require a short-lived OIDC Bearer token. The setup
callback is bounded by its one-time state instead.

```text
POST /v1/admin/tenants
PUT  /v1/admin/tenants/{tenant_id}/identity
PUT  /v1/admin/tenants/{tenant_id}/roles
PUT  /v1/admin/tenants/{tenant_id}/secrets/{purpose}
POST /v1/admin/tenants/{tenant_id}/installation-state
POST /v1/github/installations/callback
GET  /v1/admin/tenants/{tenant_id}/overview
GET  /v1/admin/tenants/{tenant_id}/operations
PUT  /v1/admin/tenants/{tenant_id}/operations
GET  /console
```

The onboarding order is intentional:

1. A bootstrap platform administrator creates the tenant.
2. The platform administrator pins the tenant's HTTPS issuer, audience, and
   credential-free HTTPS JWKS URL.
3. It atomically replaces the tenant's group-to-role map.
4. It stores an `env://UPPERCASE_NAME` reference for purpose
   `github_webhook`. PostgreSQL receives only the reference.
5. It issues a state backed by 32 random bytes. Only the SHA-256 digest is
   stored, and the state expires after 600 seconds.
6. GitHub returns the plaintext state and positive installation id to the
   callback. The state is consumed once and the installation cannot move to a
   different tenant.

## Approval policy and delivery health

Use the operations endpoint with your existing tenant OIDC token. A viewer
can read the policy and measurements. A tenant admin or bootstrap platform
admin can replace policy for an active tenant. Read the current revision
first. Revision zero means the original approval rules still apply.
For a first policy, send this complete JSON body with PUT.

```json
{
  "expected_revision": 0,
  "pause_approvals": false,
  "require_approver_role": true,
  "max_approval_age_minutes": 60,
  "support_evidence": {}
}
```

The age limit is 1 to 43,200 minutes from receipt of a PR delivery. A
paused policy blocks new approvals. Rejections and already queued deliveries
can still proceed. Requiring an explicit approver prevents an admin with
only the admin role from approving. The requester cannot approve their
own change. A stale revision or approval returns HTTP 409. Read the policy
again and review the change before retrying. A storage failure returns 503.

The policy applies when the database commits the approval and queues the
check in the same transaction. Decisions record the SHA-256 of the canonical
policy including tenant and revision. Pre-migration decisions retain a null
digest. The administrative audit records the actor and policy digest.
Initialize the store and upgrade all decision writers before the first PUT.
Drain old writers before rollback. An older binary cannot enforce a new policy.
Use a database role without superuser or row-security bypass privileges.

Poll GET from the team's monitoring system. `delivery_slo` measures the time
from queuing a check to publication. Its internal objective is 99% within
300 seconds. The 24-hour window ends five minutes ago to give each row its
entire deadline. The start is exclusive and the end inclusive. Unpublished
eligible rows count as misses. Overdue open work or an exhausted retry budget
causes `BREACH` even outside the window. The two counts may overlap. Route a
breach to the incident owner. An empty window returns `INCOMPLETE` unless a
backlog already warrants escalation. This measures check delivery only.

Supply SHA-256 references by [activation evidence name](SUPPORT_SLA_POLICY.json)
in `support_evidence`. An empty object explicitly clears those references on
the new revision. Store private records in your own evidence system. Responses
list missing categories and counts. Even a full set still needs independent
review under the [support policy](SUPPORT_SLA.md). No API operation activates
a commercial SLA or grants merge permission.

## Dynamic identity and secrets

Tenant tokens are decoded before verification only to obtain a tenant lookup
hint. The selected tenant configuration grants no authority until the adapter
verifies RS256 signature, exact issuer, audience, expiry, not-before, tenant,
groups, and token identifier. Missing tenant identity or role configuration
fails closed; it does not fall back to bootstrap authority.

The reference secret resolver accepts only `env://NAME` references and resolves
them at webhook request time. Resolved bytes are never returned, stored, or
added to structured operation events. Production deployments may replace this
resolver with a reviewed managed-secret adapter that preserves the same
interface and redaction contract.

## PostgreSQL boundary

Identity, role mapping, secret-reference, and administrative-audit tables
enable and force RLS using transaction-local `factory.tenant_id`. Installation
routing and one-time state lookup are global routing indexes; callers cannot
query them directly through the public API. Administrative audit writes take a
tenant advisory transaction lock so concurrent mutations preserve one hash
chain.

The overview returns only allowlisted status fields: tenant display/status,
identity configured, role counts, installation ids, secret purposes, approval
and outbox counts, and the most recent 20 audit events. It never returns token
material, secret references, secret values, webhook bodies, or private keys.

## Operator console

Open `/console`, enter the tenant id and a short-lived OIDC token, and select
**Inspect tenant evidence**. The token is copied into a JavaScript variable for
one GET request and the password input is cleared immediately. The page uses no
persistent browser token storage and sets `Cache-Control: no-store` plus a
restrictive Content Security Policy.

## Evidence and limits

The lane is classified `supervised`: every configuration mutation needs
verified human authority, and the GitHub callback has one bounded transition.
It proves the declared tenant, identity, RLS, replay, redaction, and audit-chain
contracts in the supplied environment. It does not claim SCIM, SAML enrollment,
managed KMS, HA, disaster recovery, SOC 2, or an SLA.

## Hosted adapter container

Build from the repository root:

```bash
docker build -f deploy/hosted/Dockerfile -t code-factory-hosted:local .
```

Inject every required variable through a managed secret store. Do not commit
database credentials, webhook secrets, OIDC tokens, or the GitHub App key.
See [Hosted PR assurance](HOSTED_PR_ASSURANCE.md) for the configuration contract.
The Muse connector is a separate deployment with its own [Assembly plan](../plans/meta-connector-rest-v1.md).

The web process serves authenticated ingress. Run outbox dispatch from a
separate supervised worker by constructing `HostedPRAssuranceService` with the
same configuration and invoking `dispatch(tenant_id)` on a schedule. The
adapter intentionally does not create a schedule or obtain infrastructure
credentials by itself.
