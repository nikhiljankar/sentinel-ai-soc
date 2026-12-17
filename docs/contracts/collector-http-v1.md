# SENTINEL AI Collector HTTP Contract v1

**Status:** Proposed for cross-language conformance. This document describes the current Python ingestion boundary and freezes its existing v1 behavior; it does not change the backend.

This transport schema is separate from the internal event record defined in [Security Event Contract v1](security-event-v1.md). Collectors submit a source observation. The server authenticates the workload, validates the request, and constructs its own tenant-scoped canonical event.

## Endpoint

`POST /api/v1/tenants/{tenant_id}/events`

Send `Content-Type: application/json`. A media-type parameter such as `charset=utf-8` is accepted. The body limit is 262,144 bytes inclusive. The server enforces the limit from both `Content-Length` and streamed bytes; `Content-Length` is not required.

## Request body

The body is a UTF-8 JSON object. Duplicate object keys, invalid UTF-8, non-JSON constants (`NaN`, `Infinity`), unknown fields, invalid types, and schema violations are rejected. Object key order and insignificant whitespace are accepted. `schema_version` is optional and defaults to `"1.0.0"`.

```json
{
  "schema_version": "1.0.0",
  "idempotency_key": "source-cursor-42",
  "source_event_id": "source-event-42",
  "event_time": "2026-11-14T10:12:00Z",
  "time_quality": "source",
  "source_payload": {
    "category": "authentication",
    "activity": "login",
    "outcome": "failure",
    "severity": "medium",
    "summary": "Authentication attempt failed",
    "source_fields": {"vendor.event_id": "42"}
  }
}
```

| Field | Required | Current validation |
|---|---:|---|
| `schema_version` | No | Literal `"1.0.0"`; omission defaults to that value. Other values, including null, are rejected. |
| `idempotency_key` | Yes | String, 1–200 characters; not blank and contains no control characters. |
| `source_event_id` | No | String or null, at most 200 characters; if a string, not blank and contains no control characters. |
| `event_time` | No | String or null; RFC 3339 date/time with seconds, optional 1–6 fractional digits, and explicit `Z` or numeric UTC offset. Offset magnitude may not exceed 14 hours. |
| `time_quality` | No | `source`, `unknown`, or `unavailable`; defaults to `source`. Missing `event_time` requires `unknown` or `unavailable`. Present `event_time` requires `source`. |
| `source_payload` | Yes | Object with the fields below. |

`source_payload` accepts:

| Field | Required | Current validation |
|---|---:|---|
| `category` | Yes | String, 1–64 characters, matching `^[a-z][a-z0-9_.-]{0,63}$`. |
| `activity` | Yes | String, 1–96 characters; not blank and contains no control characters. |
| `outcome` | Yes | `success`, `failure`, `unknown`, or `not_applicable`. |
| `severity` | No | String (1–64 characters), integer/float from 0 through 5, or null. Numeric values must be finite. |
| `summary` | Yes | String, 1–512 characters. |
| `native_event` | No | Structured provider and optional native code, scoped by source format. The field is telemetry and has no effect on identity or authorization. [Provider and code contract](provider-event-code-v1.md) |
| `source_fields` | No | Object, defaults to `{}`, at most 64 keys. Keys match `^[a-z][a-z0-9_-]{0,31}\.[a-zA-Z0-9_.:-]{1,95}$`. Values are JSON values; the whole parsed document is limited to depth 24 and 20,000 nodes. The body limit remains the overall byte bound. |

Models are strict: values are not coerced to another field type, and extra fields are forbidden at both object levels. A collector must not send canonical/server-owned fields such as `tenant_id`, `event_id`, `source`, `observed_at`, `ingested_at`, `provenance`, `payload`, or `retention`.

## Workload identity and required headers

Every request requires:

| Header | Format |
|---|---|
| `X-Sentinel-Key-Id` | `wlk_` followed by exactly 32 lowercase hexadecimal digits. |
| `X-Sentinel-Timestamp` | 10–12 decimal digits interpreted as Unix seconds. |
| `X-Sentinel-Nonce` | Exactly 32 lowercase hexadecimal digits (16 random bytes). |
| `X-Sentinel-Signature` | 128 lowercase hexadecimal digits (64 Ed25519 signature bytes). |

The key is looked up by `(tenant_id from URL, key_id)`, and must belong to an active workload in that tenant. Key status, workload status, not-before time, and expiration are checked again in the acceptance transaction. The registered workload supplies source ID, source-instance ID, product metadata, connector ID, and workload ID; body fields cannot override them. Key provisioning, rotation, and revocation are operator-managed as described in the backend README.

The workload provisioning code accepts tenant identifiers matching `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`; tenant IDs created by the application use `ten_` followed by 32 lowercase hexadecimal digits. Tenant identifiers are case-sensitive values. A collector must use the exact tenant identifier provisioned with its workload. Construct the ordinary route path by inserting that identifier literally as the path segment:

```text
/api/v1/tenants/<provisioned-tenant-id>/events
```

Do not independently percent-encode the identifier, lowercase it, or normalize the path before signing. The application passes Starlette's server-visible `request.url.path` value to the signing code; this is based on the ASGI `scope["path"]`, not the raw request-target bytes. ASGI servers commonly decode percent-encoded path octets before populating that value. In the current Starlette test stack, an encoded unreserved character in the tenant segment can route as the decoded tenant ID. The application does not have a separate canonical-path rejection check. If the request reaches the route under a decoded path, the signature must cover that decoded `request.url.path`; signing the encoded wire spelling will fail signature verification. The application does not lowercase tenant IDs; a case-mismatched ID does not resolve the registered tenant/key. Other noncanonical forms may be normalized upstream, fail route matching, or fail tenant/key lookup. Do not rely on a universal rejection behavior for them; send the literal provisioned identifier and canonical path shown above.

The signed timestamp must be within 300 seconds of server time in either direction (the 300-second boundary is accepted). A nonce is single-use per `(tenant_id, key_id)` and is retained for 600 seconds. Replayed nonces return 409. A nonce is consumed after credential and timestamp checks, before payload schema validation; after a signed 422 response, retry with a fresh nonce.

## Authentication, nonce, audit, and persistence outcomes

The matrix describes effects of one request attempt. `Nonce inserted` means this attempt inserted a new nonce row in the acceptance transaction; a replay does not insert one, although the earlier row remains until expiry cleanup. “Authenticated audit” means a workload-scoped audit written after the key and signature have been verified. For successful new events, detection can append its own audit records; the matrix lists ingestion-path audit behavior only.

| Request outcome | HTTP | Nonce inserted | Authenticated audit | Raw evidence | Event records | Outbox | Detection invoked |
|---|---:|---:|---|---:|---:|---:|---|
| Missing/malformed credential headers, unknown key, or invalid signature | 401 | No | None; these failures occur before authenticated write handling. | 0 | 0 | No | No |
| Malformed timestamp header | 401 | No | None; header format is rejected before key lookup. | 0 | 0 | No | No |
| Validly signed request timestamp outside the ±300-second window | 401 | No | `event.ingestion.denied`, reason `request_timestamp_outside_window`. | 0 | 0 | No | No |
| Expired/not-yet-valid key or inactive/revoked key/workload | 401 | No | `event.ingestion.denied`, reason `credential_expired_or_inactive` or `credential_revoked`. A missing/replaced key on the transactional recheck is denied without this audit. | 0 | 0 | No | No |
| Replayed nonce | 409 | No new nonce row | `event.ingestion.denied`, reason `request_nonce_replayed`. | 0 | 0 | No | No |
| Valid signature and timestamp, but invalid JSON or request schema | 422 | Yes; it commits | `event.ingestion.denied`, reason `invalid_event_payload`. | 0 | 0 | No | No |
| Identical idempotency duplicate with a fresh nonce | 202 | Yes; it commits | `event.ingestion.duplicate`, outcome `success`. | 0 | 0 | No | No; the stored result is returned without rerunning detection. |
| Conflicting content for an accepted idempotency key | 409 | Yes; it commits | `event.ingestion.conflict`, reason `idempotency_key_content_conflict`. | 0 | 0 | No | No |
| Successful new event | 202 | Yes; it commits | `event.ingested`, outcome `success`, reason `accepted`. | 1 | 2 (raw observation and normalized) | Yes | Yes; detection may return a result or be recorded as skipped on its handled failure path. |
| Persistence failure before credential lookup completes | 503 | No | None | 0 | 0 | No | No |
| Persistence error during the acceptance transaction | 503 | If the transaction aborts, no nonce or other transaction writes persist. | Any audit written in that transaction rolls back with it. | 0 committed | 0 committed | No committed row | Depends on where the error occurred; any detection database writes in the transaction roll back. |

The transaction context rolls back on raised database errors. The existing SQLite persistence-failure integration test exercises a read-only database failure and successful retry, but does not inject a failure after nonce insertion or after detection. A failure/connection loss with an ambiguous commit result cannot be resolved from the HTTP response alone; retry with the same idempotency key and content and a fresh nonce/signature.

## Signature construction

Sign the exact HTTP request body bytes as transmitted. Do not parse, reserialize, normalize line endings, or otherwise alter the body after signing.

1. Compute SHA-256 over the raw body bytes.
2. Encode the digest as 64 lowercase hexadecimal ASCII characters.
3. Join the following UTF-8 fields with one LF byte (`0x0a`), with no leading or trailing LF:

```text
SENTINEL-EVENT-INGEST-V1
POST
/api/v1/tenants/{tenant_id}/events
<X-Sentinel-Timestamp exactly as sent>
<X-Sentinel-Nonce exactly as sent>
<lowercase SHA-256 hex of raw body>
```

The implementation uppercases the HTTP method before signing. Ed25519 signs those message bytes directly. Encode the 64-byte signature as lowercase hexadecimal for `X-Sentinel-Signature`. The `Content-Type` must still be accepted, but it is not signed.

The signature does not include `X-Request-ID`, content type, host, scheme, or query string. `X-Request-ID` is optional correlation metadata (up to 200 characters when accepted); it is not an identity, authorization value, or event idempotency key. The ingestion route has no query parameters. Sign the exact route path sent to the server, including the tenant path component.

## Idempotency and retries

The server compares idempotency within `(tenant_id, registered source_id, registered source_instance_id, idempotency_key)`. For comparison, it parses the submitted JSON and serializes the parsed document as UTF-8 JSON with sorted object keys, compact separators, non-ASCII preserved, and non-finite numbers forbidden, then hashes those bytes. Thus whitespace and object key order do not affect duplicate detection. The exact raw body remains separately hashed and preserved as evidence. Omitted defaults and explicit defaults can compare differently because the digest is calculated from the submitted document before model defaults are inserted.

- Same scope, same normalized-document digest: return 202 with the original event/ingestion/evidence references and `duplicate: true`; do not create another event or rerun detection.
- Same scope and idempotency key, different digest: return 409 and audit the conflict; do not create a second accepted event.
- A nonce is independent of the idempotency key. For each retry, retain the same idempotency key and equivalent body content, but use a fresh nonce, current timestamp, and newly computed signature.
- Retry a 503 with the same idempotency key and content. Do not infer from a timeout whether the request committed; retry safely using a new nonce/signature.
- Delivery is not exactly once. The application database uniqueness constraints and idempotency behavior protect accepted records; downstream/outbox consumers have their own delivery semantics.

## Responses

An accepted new request returns HTTP 202 with JSON fields `event_id`, `raw_event_id`, `ingestion_id`, `raw_payload_ref`, `duplicate: false`, `correlation_id`, and a detection result. An accepted duplicate returns HTTP 202 with the original `event_id`, `ingestion_id`, and `raw_payload_ref`, `raw_event_id: null`, `duplicate: true`, and `correlation_id`.

Errors use the current FastAPI JSON shape `{"detail":"..."}`. Current status behavior:

| Status | Meaning in current implementation |
|---:|---|
| 400 | Invalid `Content-Length` syntax. |
| 401 | Invalid/missing workload headers, unknown or inactive key/workload, invalid signature, or request signing timestamp outside the permitted window. |
| 405 | Method is not routed (for example, `PUT` on the ingest path); route dispatch occurs before signature verification. |
| 409 | Replayed nonce **or** idempotency content conflict. The detail text differs, but there is no stable machine-readable error code. |
| 413 | Request body exceeds 262,144 bytes. |
| 415 | Content type is not `application/json`. |
| 422 | Invalid JSON or request schema. |
| 503 | Persistence operation unavailable; retry using the same idempotency key and content with a fresh nonce/signature. |

HTTP 202 is returned after the application transaction commits the raw evidence, raw and normalized event records, ingestion audit, and transactional outbox entry. Detection is attempted synchronously within that transaction, but its failure may be rolled back to a savepoint and recorded as skipped while event acceptance still commits. Therefore 202 does not promise a finding, alert, successful broker publication, OpenSearch indexing, or completion by any external consumer. No global exactly-once or downstream completion guarantee is implied.

## Versioning and compatibility

This endpoint accepts only schema version `1.0.0`. Unknown versions and unknown fields are rejected; they are not silently ignored. A compatible v1 clarification must preserve the listed validation and signing semantics. Any change to signature domain, signed fields, header encodings, identity binding, body interpretation, or required fields needs a new explicitly versioned contract and coordinated server/collector rollout. Do not send the internal canonical event schema as a collector request. The internal event contract remains [security-event-v1.md](security-event-v1.md).

## Current behavior and future considerations

The statements above describe behavior implemented in the Python service. The current endpoint does not enforce a maximum age for source `event_time`; request-signature clock skew is a separate check. An old source time is accepted, while a source time more than 300 seconds in the future may be marked `skewed` by normalization. This contract does not add an age policy.

Workload credentials are provisioned locally by an operator; this document does not define remote enrollment, automated secret distribution, or a transport-security deployment profile. Deployments should protect the private signing key and use authenticated TLS transport. Those operational recommendations do not change the request signature or current application behavior.

Shared deterministic conformance vectors are in [`../../tests/fixtures/collector-http-v1/`](../../tests/fixtures/collector-http-v1/README.md).

### Operational measurement

Schema v26 records one operational usage entry per unique ingestion in its durable acceptance transaction. Accepted bytes are the exact signed HTTP request-body bytes, excluding headers and transport framing. Duplicate delivery and replay add no accepted events or bytes. The measurement begins at v26, with no reconstruction of earlier acceptances. Ingestion processing timing records wall time from the service entry point through synchronous processing, before the usage insert and transaction commit.

The tenant management API `GET /api/v1/tenants/{tenant_id}/events/usage` reports counts, bytes and average throughput over an offset-aware half-open interval of up to 24 hours. An optional source filter applies to that ingestion interval. The storage values report current tenant-wide retained raw payload bytes and rows. They exclude indexes, WAL, database overhead and search storage. The usage report requires the tenant's `operational_usage` feature override. Ingestion continues to measure accepted work when the report is disabled.
