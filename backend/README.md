# SENTINEL AI backend

## Start

From the repository root:

```bash
backend/.venv/bin/pip install -r backend/requirements.txt
backend/.venv/bin/python -m backend.database.migrations
backend/.venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Database migrations are an explicit operator action and do not run at application
startup. The migration command applies pending versions transactionally. Before
v3 it creates the non-overwriting `sentinel.db.pre_v3.backup`, checks integrity,
and compares the backup with the current database. Preserve all migration
backups under the deployment's backup policy. Migration v4 is additive and
creates tenant-scoped event/workload tables plus event query permissions; it is
not run automatically at application startup.

The current migration registry is shared across SQLite and PostgreSQL and ends
at v29. Migration v29 adds vulnerability management (`vulnerability_findings`,
`kev_catalog`, append-only `vulnerability_scan_runs`, forced RLS, column-limited grants,
`vulnerabilities:read`/`vulnerabilities:manage`). Migration v28 adds tenant threat intelligence (`threat_indicators`,
`threat_feed_runs`, forced RLS, a read-only collector policy for matching, and the
`threat_intel:read`/`threat_intel:manage` permissions). Migration v27 installs the PostgreSQL bound-collector metadata function
used by signed event ingestion; it replaces the hand-applied
`backend/database/collector_metadata.sql` (a no-op on SQLite). Migration v6 adds the transactional event outbox; v7 adds tenant-scoped
findings and append-only finding transition history; v8 adds the immutable,
tenant-qualified finding-to-alert link; v9 requires status changes to include
matching transition and audit records; v10 authorizes those transitions from
active, tenant-scoped role grants. PostgreSQL migration tests
use isolated schemas. SQLite migration tests use temporary database files; do
not run migration verification against the default database.

## OIDC configuration

Authenticated routes use each tenant's approved provider issuer, HTTPS JWKS URL
and API audience. JWTs must be RS256 and pass signature, issuer, audience, expiry
and required-claim checks. Provider JWKS requests are restricted to public
addresses, pinned to their resolved address for TLS-verified HTTPS, do not follow
redirects, and have response-size and time limits.

For a pending migrated provider, use the guarded bootstrap command after an
operator independently verifies the subject with the trusted IdP. Supply the
exact issuer, JWKS endpoint and API audience. Recovery activation is restricted
to that subject until a separate authorized provider setup process broadens it:

```bash
backend/.venv/bin/python -m backend.bootstrap_user \
  bootstrap \
  --tenant tenant_default --issuer 'https://identity.example/' \
  --subject 'provider-subject' \
  --jwks-url 'https://identity.example/.well-known/jwks.json' \
  --audience 'sentinel-api' --email 'admin@example.com'
```

The command never runs migrations. It refuses disabled identities, users or
memberships and will not activate a suspended or retired provider.

### Emergency administrator recovery

When IdP/JWKS service is unavailable, use the separate `recover` operation.
It accepts only an already existing active identity, user, and membership in
the explicitly named tenant and provider. It does not create identities, revive
disabled records, or fetch JWKS. For a pending provider it activates only the
approved subject; normal sign-in still requires a valid RS256 token and the
provider's stored JWKS, issuer, and audience.

Recovery requires an Ed25519 signature over a short-lived approval payload
created out of band by an authorized operator. Keep the private signing key
outside this repository and protect it with the deployment's operator controls.
Configure `SENTINEL_RECOVERY_PUBLIC_KEY_FILE` to a protected deployment-managed
PEM public key. The approval JSON contains `payload` and base64 `signature`;
the signature covers UTF-8 JSON serialized with sorted keys and separators
`,` and `:`. The payload must bind exactly these fields:

`operation` (`emergency_admin_recovery`), `tenant_id`, `provider_id`, `issuer`,
`subject`, `jwks_url`, `audience`, `expires_at` (Unix time, no more than 15
minutes ahead), `nonce` (at least 16 characters), and `reference` (incident or
change record). The operator must independently verify the subject and approve
the exact target and configuration. Used nonces are rejected, and successful
recovery records an immutable tenant identity audit event with the operation,
target, grant provenance, operator reference, and deterministic source key.
Invalid attempts produce a safe category-only log; secrets and approval
signatures are not written to audit records.

```bash
SENTINEL_RECOVERY_PUBLIC_KEY_FILE=/secure/deployment/recovery-public.pem \
backend/.venv/bin/python -m backend.bootstrap_user recover \
  --tenant tenant_default --provider pc_existing \
  --issuer 'https://identity.example/' --subject 'provider-subject' \
  --jwks-url 'https://identity.example/.well-known/jwks.json' \
  --audience 'sentinel-api' --authorization-file /secure/incident/approval.json
```

Additional IdPs are registered through the separate, operator-driven provider
setup workflow. The operator must be a current tenant administrator and must
verify the issuer, JWKS URL, audience, and any identity subject independently:

```bash
backend/.venv/bin/python -m backend.provider_setup register \
  --actor 'tenant-admin-user-id' --tenant tenant_default \
  --name 'Secondary IdP' --issuer 'https://secondary.example/' \
  --jwks-url 'https://secondary.example/.well-known/jwks.json' \
  --audience 'sentinel-api'
backend/.venv/bin/python -m backend.provider_setup approve \
  --actor 'tenant-admin-user-id' --tenant tenant_default --provider 'pc_…'
backend/.venv/bin/python -m backend.provider_setup link-identity \
  --actor 'tenant-admin-user-id' --tenant tenant_default --provider 'pc_…' \
  --subject 'independently-verified-subject'
```

Provider registration, approval, bootstrap-scope expansion, and identity linking
are audited and recheck tenant-admin permissions in the service. The regular
member API only assigns a role to an identity that has already been explicitly
linked.

## AI gateway foundation

The authenticated `POST /api/v1/tenants/{tenant_id}/ai/analyze` route requires
the caller's active tenant context and `assets:read` permission. It accepts a
bounded prompt plus timestamped evidence items, does not retrieve conversations
or other tenant context, and does not persist the submitted prompt or evidence.
The caller cannot choose a provider endpoint: operators configure model routes
and per-tenant model approvals in `SENTINEL_AI_MODEL_ROUTES` and
`SENTINEL_AI_TENANT_MODELS` JSON environment variables. No route is available by
default. A route must explicitly advertise `security_analysis` capability.

For example, the non-secret route configuration can describe a model without
enabling it for any tenant:

```json
[{"model_id":"sentinel-analysis","provider":"nvidia","provider_model":"operator-approved-model","capabilities":["security_analysis"],"available":true,"timeout_seconds":30,"max_output_tokens":1200,"cost_per_1k_tokens":0.02}]
```

The tenant allowlist uses the same `model_id` values, keyed by tenant ID. NVIDIA
connectivity requires `SENTINEL_NVIDIA_API_BASE_URL` and
`SENTINEL_NVIDIA_API_KEY`; the endpoint must be an operator-configured HTTPS
URL. Redirects and ambient proxy environment settings are disabled. Credentials
are read from the environment for each call, never returned, and never written
to logs or audit records. Rotate credentials through the
deployment secret injection mechanism and restart workers when its environment
is not dynamically refreshed. There is no fallback to another provider.

Model input and evidence are framed as untrusted data under a fixed system
policy. The adapter exposes no tools or action interface. Output must satisfy a
strict JSON contract; generated summaries and claims are always labeled as
inferences, cite supplied evidence IDs, and include confidence and uncertainty.
Original caller evidence is returned separately from model-generated analysis.
Invalid, malformed, or uncited output is rejected. This reduces prompt-injection
impact but cannot guarantee that a model follows instructions; callers must treat all generated analysis
as untrusted and must not use it to execute commands or security actions.
Evidence arrives from the authenticated caller. The gateway verifies that
output references only supplied identifiers, but it cannot verify the origin
or semantic support of client-supplied observations. Integrations should build
evidence from tenant-scoped backend records and preserve source and observation
time. Model confidence is an uncalibrated estimate.

Request bodies, provider responses, timeouts, concurrency, and a per-tenant,
per-user rate are bounded. Five consecutive provider failures open a 30-second
process-local circuit. A single retry occurs only on connection-establishment
failure; timeouts and HTTP errors are not retried. Audit records include model,
provider, latency, returned usage/cost metadata, status, correlation ID, and a
safe failure category, but never prompt/evidence content. The rate limiter is
process-local and intended for this SQLite deployment; multi-worker or
multi-instance deployments need a shared rate-limit service before relying on
it as a global quota.

For another SQLite file, set `SENTINEL_DATABASE_PATH` before startup. Do not put
private signing keys, access tokens, or credentials in source control.

## Security event ingestion

The v1 pilot endpoint is `POST /api/v1/tenants/{tenant_id}/events`. It accepts a
bounded JSON source envelope and emits separate immutable raw-observation and
normalized event records. Raw request bytes are retained in the SQLite
`raw_event_payloads` table; event query responses contain normalized data and
an opaque raw reference, never the raw bytes. This storage is suitable only for
the initial development/pilot deployment, not a high-volume production log
archive. Current retention is tagged `security_telemetry_default`; lifecycle
deletion, legal-hold workflow and customer-specific schedules are not yet
implemented.

Create a workload credential on a trusted operator host after applying
migrations. The command writes an Ed25519 private key to a new mode-0600 file
and stores only its public key in the tenant-scoped database. It never prints
private key material and refuses to overwrite an existing file:

```bash
backend/.venv/bin/python -m backend.events.workloads create \
  --tenant tenant_default --source-id src_synthetic \
  --source-instance-id instance_synthetic --connector-id con_synthetic \
  --product 'Synthetic Sentinel Source' --product-version 1 \
  --private-key-file /secure/connector/sentinel-events.pem \
  --expires-in-days 90
```

The returned `key_id` and `workload_id` are identifiers, not secrets. A trusted
connector signs the exact HTTP request body with the private key. The signed
UTF-8 message is six newline-separated fields:

```text
SENTINEL-EVENT-INGEST-V1
POST
/api/v1/tenants/{tenant_id}/events
<Unix timestamp seconds>
<32 lowercase hexadecimal nonce>
<lowercase SHA-256 hex digest of exact request body bytes>
```

Send the Ed25519 signature as lowercase hex in `X-Sentinel-Signature`, along
with `X-Sentinel-Key-Id`, `X-Sentinel-Timestamp`, and `X-Sentinel-Nonce`.
Requests more than five minutes from server time and reused nonces are rejected.
The signature binds method, route (therefore tenant), timestamp, nonce and body.
Keys expire after at most 365 days; rotation issues an overlapping key and
revocation is explicit:

```bash
backend/.venv/bin/python -m backend.events.workloads rotate \
  --tenant tenant_default --workload-id wli_example \
  --private-key-file /secure/connector/sentinel-events-next.pem
backend/.venv/bin/python -m backend.events.workloads revoke-key \
  --tenant tenant_default --key-id wlk_example
```

`GET /api/v1/tenants/{tenant_id}/events` requires `events:read` (tenant
administrators and security analysts); it filters by ingestion time and never
returns raw payload content. `POST
/api/v1/tenants/{tenant_id}/events/{event_id}/replay` requires
`events:replay` (tenant administrators). Replay verifies the stored raw digest,
runs the recorded normalizer version, returns normalized output only, records
an audit event, and has no downstream response side effects. A fixed synthetic
request body for local integration tests can be generated with:

```bash
backend/.venv/bin/python -m backend.events.synthetic
```

This slice uses synchronous SQLite transactions with durable local commits and
at-least-once retry semantics. Identical idempotency key/content returns the
accepted IDs; conflicting content is rejected. It does not claim global
exactly-once delivery or provide a durable external queue.

## Verify

```bash
curl --fail http://127.0.0.1:8000/health
curl --fail http://127.0.0.1:8000/health/ready
backend/.venv/bin/pip install -r backend/requirements-dev.txt
backend/.venv/bin/pytest -q
```

Choose the active tenant with the `X-Tenant-ID` header when the user belongs to
more than one tenant. Both the old `/assets` routes and `/api/v1` inventory
routes require bearer authentication and tenant membership.
