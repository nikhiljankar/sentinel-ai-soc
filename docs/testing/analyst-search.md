# M3 analyst search

The analyst API uses the existing OpenSearch projection as an eventually consistent search surface. The transactional event API and evidence replay continue to use the existing authoritative storage. Schema v26 is unchanged.

## Prepare a development deployment

1. Use an isolated Redpanda and OpenSearch stack with the existing Kafka mTLS and OpenSearch HTTPS settings. With the index setup identity, run `SENTINEL_SEARCH_ANALYST_FIELDS=1 python -m backend.events.search_worker --prepare-index`. This adds `summary` and `host.hostname` mappings to the concrete index.
2. Run the projection worker with `SENTINEL_SEARCH_ANALYST_FIELDS=1 python -m backend.events.search_worker --limit 20`, an independent write identity and its existing dedicated retry-state file. Earlier documents gain the additional fields when projected again. The preparation step does not rewrite old documents or reset consumer offsets.
3. Provision an OpenSearch internal reader account per tenant. An operator can generate its exact DLS/FLS role specification with the command below. Install that role and map the reader to it alone. Use the concrete projection index, never a wildcard or an alias. Use a dedicated reader distinct from the index writer or administrator.
4. Provide the API read-only tenant credential files named `<reader_role>.json` with JSON string keys `username` and `password` under `SENTINEL_ANALYST_SEARCH_CREDENTIAL_DIR`. Configure `SENTINEL_OPENSEARCH_URL` and its trust chain via `SENTINEL_OPENSEARCH_TLS_CA` as needed. The optional `SENTINEL_ANALYST_SEARCH_INDEX` selects the concrete index and defaults to `sentinel-security-events-v1`. Configure a private 32–128 byte cursor signing key file via `SENTINEL_ANALYST_SEARCH_CURSOR_KEY_FILE`. Share this key only across API replicas serving the same deployment.

```bash
python -c 'import json, sys; from backend.analyst_search.access import reader_role, role_definition; tenant, index = sys.argv[1:]; print(reader_role(tenant)); print(json.dumps(role_definition(tenant, index)))' tenant_default sentinel-security-events-v1
```

## Query and retrieve

Both routes require the existing `events:read` permission and a verified tenant context. The path tenant is compared with that context. The request body has no tenant selector.

```bash
curl -sS "$API/api/v1/tenants/tenant_default/search/events" \
  -H "Authorization: Bearer $TOKEN" -H 'X-Tenant-ID: tenant_default' \
  -H 'Content-Type: application/json' -d '{
    "start":"2026-12-10T00:00:00Z","end":"2026-12-11T00:00:00Z",
    "time_field":"ingested_at","text":"authentication",
    "filters":[{"field":"actor.identity","op":"eq","value":"alice"}],
    "fields":["event_id","event_time","actor.identity","host.hostname","summary"],
    "sort":"ingested_at","direction":"desc","limit":25
  }'

curl -sS "$API/api/v1/tenants/tenant_default/search/events/$EVENT_ID" \
  -H "Authorization: Bearer $TOKEN" -H 'X-Tenant-ID: tenant_default'
```

Send the same query plus its `next_cursor` to continue. The page contains selected fields, the page count and a capped total with the OpenSearch `eq` or `gte` relation. Search time ranges are half-open. The approved username field is `actor.identity`. Hostname is a case-insensitive exact match over canonical host entities' `hostname` attributes. Source and destination IPs use the canonical network fields. Missing telemetry stays absent. Full text searches the projected summary only. Projection responses use dotted registry field names and omit raw evidence and the canonical payload object.

## Boundaries and verification

For deployments where analyst search is a readiness dependency, set `SENTINEL_ANALYST_SEARCH_READINESS_TENANT` to a provisioned tenant whose dedicated scoped reader is available to the API. `/health/ready` then verifies the reader's identity and role and executes a zero-hit `match_none` search against the configured concrete index. Missing indexes, unavailable readers, timeouts, failed shards and partial responses return 503; `/health/live` remains independent. Without this setting, readiness retains its database-only behavior and does not certify search. Use the orchestrator's repeated readiness checks to wait during startup; this probe does not retry user queries or expose indexed data. A yellow single-node cluster can be usable when the requested index's shards respond successfully.

The API independently verifies OpenSearch reader identity and role before each operation. OpenSearch DLS limits visible documents to the tenant, and FLS permits registry fields only. Every API query also adds its authenticated tenant filter and rejects unexpected hits. Audit writes record actor, request ID, operation, duration and outcome. Returning search results requires a successful audit write. Search outages return 503 and retry guidance through the API.

Requests have an 8 KiB body cap and three-second body deadline. Search allows at most eight exact filters, seven days per interval, 100 hits per page and 1,000 hits per cursor chain. Cursors expire after five minutes and bind the authenticated actor, tenant, concrete index and query. Queries have a two-second OpenSearch execution timeout and three-second transport timeouts with automatic retries disabled. Partial hits are rejected. Search-after pagination uses deterministic sorting with event ID as the tie-breaker. It reflects refreshes during traversal. Snapshot pagination, managed credential rotation and large-window capacity qualification are deferred.

```bash
.venv/bin/python -m pytest -q tests/test_analyst_search.py tests/test_api_security.py tests/test_infrastructure_adapters.py tests/test_local_event_capacity.py

# On the isolated fixture with native Kafka, OpenSearch and PostgreSQL clients configured.
SENTINEL_REAL_NATIVE_CLIENTS=1 .venv/bin/python -m pytest -qx \
  tests/test_real_infrastructure.py::test_native_tenant_authorized_analyst_search
```

The native fixture expects the existing Redpanda trust files, OpenSearch writer identity, PostgreSQL owner and application DSNs, and `SENTINEL_TEST_SEARCH_OPERATOR_USERNAME` and `SENTINEL_TEST_SEARCH_OPERATOR_PASSWORD` for disposable role provisioning. Provide operator credentials only to the integration test harness. The [SentiQL v0.1 endpoint](sentiql.md) emits the same validated query plan. SentiQL v0.2 adds bounded count aggregation. See the linked guide for limits and exactness.


## Experimental browser authentication

The optional Keycloak browser flow uses authorization code with PKCE and an opaque Secure, HttpOnly, SameSite=Lax session cookie. Access tokens remain in the API process, are validated on each request, and are not returned to browser code. Unsafe cookie-authenticated requests require both a matching Origin and a per-session CSRF token. Configure `SENTINEL_BFF_ENABLED=1`, `SENTINEL_BFF_ISSUER`, `SENTINEL_BFF_CLIENT_ID`, `SENTINEL_BFF_PUBLIC_ORIGIN`, `SENTINEL_BFF_CLIENT_SECRET_FILE`, and `SENTINEL_BFF_SESSION_KEY_FILE`; provide HTTPS on port 443 for both public URLs and use secret files protected from other users. Register the callback at `<origin>/api/v1/browser-auth/callback` and grant the client an access-token audience accepted by the existing identity provider configuration. Without this setting, existing bearer-token authentication remains available.

Local development defaults to process-local sessions, which disappear on restart and are not shared across workers. The deployment profile supports the separate PostgreSQL session store described below; production qualification still requires the actual issuer, ingress, and multi-replica tests. Sign-out ends the SENTINEL session only; it does not revoke the access token or end the provider SSO session. Restrict outbound traffic to the configured trusted provider; the public-address check before OAuth calls does not pin DNS resolution for the subsequent HTTP connection. The isolated browser test used a disposable local Keycloak and test-process-only changes to permit loopback HTTP; it did not relax the deployed application checks.


## Repeatable isolated real-service check

On a Linux host with Podman, OpenSSL, Python 3 and enough memory, run `make test-stack`. The command builds a dedicated runner image, creates a new private temporary directory with generated credentials and two-day test certificates, and starts PostgreSQL, OpenSearch and Redpanda in a pod with no external network or published ports. It provisions a test search identity, waits for authenticated service readiness and runs the real analyst-search integration test. The generated path is printed as `Isolated fixture:`; keep it for the commands below. Initial image downloads require network access. PostgreSQL runs over the private pod loopback without TLS; this fixture is not a production deployment.

- Rerun the check: `make test-stack-run STATE=/tmp/sentinel-real-test-...`
- Stop or start services while retaining data: `make test-stack-stop STATE=...` or `make test-stack-start STATE=...`
- Remove only that fixture's pod, its anonymous container volumes and generated files: `make test-stack-clean STATE=... CONFIRM=sentinel-real-test-...` (the confirmation is the exact directory name). The command validates the fixture marker, pod label, and container ownership. It does not clean up unrelated pods or volumes.

The first cold integration run has intermittently failed closed because OpenSearch reported `terminated_early`; a later run against the warmed services passed. The cause remains under investigation; readiness is not a guarantee that this condition cannot occur.

### Deployment sign-in prerequisites and verification

For deployment, use a trusted HTTPS issuer and application origin on port 443.
The [Keycloak nginx example](../../infra/deployment/keycloak.nginx.conf.example)
terminates CA-issued TLS, adds HSTS, verifies upstream TLS and exposes only the
realm and resource paths. Configure Keycloak's public hostname, restrict
administration to a private listener, and apply HSTS at the application edge
as well. Supply `SENTINEL_IDP_TLS_CA` with the approved CA bundle. Both API JWKS
retrieval and BFF HTTPS use explicit hostname and certificate verification and
allow TLS 1.2 or 1.3. Keep DNS and outbound access restricted to the approved
identity endpoints. The OAuth client uses direct connections and refuses
redirect following. API JWKS fetching continues to pin resolved public
addresses and refreshes cached keys on a new key ID. Back-channel mTLS remains
an optional deployment decision and needs issuer-side support.

Provision a dedicated sessions database and a least-privilege
`sentinel_browser_app` login, then install
[`browser-sessions.sql`](../../infra/deployment/browser-sessions.sql) as its
migration owner. Use the following file-backed deployment settings in addition
to the existing BFF configuration:

- `SENTINEL_BFF_POSTGRES_DSN_FILE` and `SENTINEL_BFF_POSTGRES_TLS_CA` for a TCP
  PostgreSQL connection with hostname verification and TLS 1.3.
- `SENTINEL_BFF_ENCRYPTION_KEY_FILE` for a deployment-owned Fernet key shared by
  all API replicas. Keep it separate from the OAuth-state signing key and the
  tenant-context signing secret. Rotating this key invalidates existing
  sessions.

The session store persists encrypted access tokens and CSRF values and stores
a hash of the browser's random session ID. Login replaces the old ID, logout
deletes the row, and database-clock expiry enforces five minutes of inactivity
and an absolute limit of fifteen minutes or the token's shorter lifetime.
The API revalidates JWT claims and grants on every authenticated request.
Deployment refuses missing store configuration. Store failures deny access with
503. Local development can continue to use process-local sessions. The
separate sessions database leaves the application schema at v26.

```bash
.venv/bin/python -m pytest -q tests/test_browser_auth.py tests/test_api_security.py

# Enabled only against disposable PostgreSQL with a fixture administrator.
SENTINEL_REAL_NATIVE_CLIENTS=1 .venv/bin/python -m pytest -q tests/test_postgres_browser_sessions.py
```

Before production cutover, verify the real certificate chain and HSTS, sign in
through two API replicas and a restart, and check logout and expiry. The
tenant-context signing secret requires a separate coordinated rotation. Install
the replacement verification key in PostgreSQL, switch all issuers to the new
key ID and protected secret, verify restricted-role identity and tenant
isolation, and retire the exposed verifier through the authorized database
owner. Treat the exposed key as unavailable for rollback.
