# SENTINEL AI — Phase 2.2: API and Integration Contracts

**Phase:** 2.2.8 — API and Integration Contracts Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Covers public API boundaries, internal API boundaries, versioning, authentication, authorization, tenant propagation, idempotency, error contracts, rate limits, pagination, webhooks, collector contracts, integration lifecycle, contract compatibility, schema evolution, and API security testing. Inspects existing contracts before proposing replacements.

---

## 1. API Boundary Classification

```mermaid
flowchart LR
    subgraph Public[Public API Boundaries]
        REST[REST API v1\n/api/v1/...]
        Collector[Collector HTTP v1\n/api/v1/tenants/{t}/events]
        Webhooks[Webhooks v1\nPOST /webhooks/...]
    end

    subgraph Internal[Internal API Boundaries]
        DomainRouters[Domain Routers\nAD-12, AD-13, AD-15, ...]
        ServiceLayer[Service Layer\nPython function calls]
        OutboxPub[Outbox Publisher\nAsync handoff]
        Consumers[Async Consumers\nDetection, Enrichment]
    end

    subgraph Platform[Platform Boundaries]
        Auth[PS-01 AuthZ\nOIDC + Workload]
        Audit[PS-08 Audit\nAppend-only]
        Config[PS-11 Config\nVersioned artifacts]
    end

    Public --> Auth
    Public --> DomainRouters
    DomainRouters --> ServiceLayer
    ServiceLayer --> Audit
    ServiceLayer --> OutboxPub
    OutboxPub --> Consumers
    Consumers --> ServiceLayer
    Consumers --> Audit
    ServiceLayer --> Config
```

---

## 2. Public REST API (Implemented — backend/main.py, domain routers)

### 2.1 Base Conventions

| Convention | Specification |
|------------|---------------|
| **Base Path** | `/api/v1/` |
| **Tenant Scoping** | All routes under `/tenants/{tenant_id}/...` |
| **Authentication** | `Authorization: Bearer <JWT>` + `X-Tenant-ID` header |
| **Authorization** | RBAC via `require_permission` / `scoped_permission` dependencies |
| **Request ID** | `X-Request-ID` (client-supplied or server-generated `req_<uuid>`) |
| **Correlation** | `X-Request-ID` propagated to audit, outbox, logs |
| **Content-Type** | `application/json` (request/response) |
| **Date Format** | RFC3339 UTC with `Z` suffix (e.g., `2026-12-06T10:30:00Z`) |
| **UUID Format** | Prefixed: `tnt_`, `evt_`, `alr_`, `fnd_`, `inv_`, `act_`, `obx_`, `wlk_`, etc. |

### 2.2 Implemented Routes (backend/main.py + domain routers)

| Domain | Router | Key Routes |
|--------|--------|------------|
| **Health** | `main.py` | `GET /health`, `GET /health/live`, `GET /health/ready` |
| **Identity** | `main.py` | `GET /api/v1/me` |
| **Tenants** | `main.py` | `GET/POST /api/v1/tenants`, `GET/POST /api/v1/tenants/{id}/members`, `POST /api/v1/tenants/{id}/role-grants/{grant_id}/revoke` |
| **Assets** | `main.py` | `GET/POST/PATCH/RETIRE /api/v1/tenants/{id}/assets`, `GET/POST /api/v1/tenants/{id}/assets/{id}/relationships`, `GET /api/v1/tenants/{id}/audit-events` |
| **Events** | `events/api.py` | `POST /api/v1/tenants/{id}/events`, `GET /api/v1/tenants/{id}/events`, `GET /api/v1/tenants/{id}/events/{event_id}`, `POST /api/v1/tenants/{id}/events/{event_id}/replay` |
| **Detections** | `detections/api.py` | `GET /api/v1/tenants/{id}/alerts`, `GET /api/v1/tenants/{id}/alerts/{alert_id}`, `POST /api/v1/tenants/{id}/alerts/{alert_id}/transition`, `GET /api/v1/tenants/{id}/detections/rules` |
| **Findings** | `findings/api.py` | `GET /api/v1/tenants/{id}/findings`, `GET /api/v1/tenants/{id}/findings/{finding_id}`, `POST /api/v1/tenants/{id}/findings/{finding_id}/transition` |
| **AI Gateway** | `ai/api.py` | `POST /api/v1/tenants/{id}/ai/investigate` (bounded, optional) |

### 2.3 Request/Response Patterns

#### Collection Response
```json
{
  "count": 50,
  "items": [...]
}
```

#### Single Resource Response
```json
{
  "id": "evt_...",
  "tenant_id": "tnt_...",
  "...": "..."
}
```

#### Transition Request
```json
{
  "to_status": "acknowledged",
  "reason": "Benign confirmed: authorized admin activity"
}
```

#### Transition Response
```json
{
  "alert_id": "alr_...",
  "status": "acknowledged",
  "acknowledged_at": "2026-12-06T10:35:00Z",
  "transition_id": "trn_..."
}
```

---

## 3. Collector HTTP Contract (Frozen — docs/contracts/collector-http-v1.md)

### 3.1 Request

```
POST /api/v1/tenants/{tenant_id}/events
Content-Type: application/json
X-Sentinel-Key-Id: wlk_<32 hex>
X-Sentinel-Timestamp: <unix seconds>
X-Sentinel-Nonce: <32 hex>
X-Sentinel-Signature: <128 hex>
```

**Body:** `EventSubmission` schema (see `backend/events/contracts.py`)

### 3.2 Signing Message (Immutable)

```
SENTINEL-EVENT-INGEST-V1
<METHOD>
<PATH>
<TIMESTAMP>
<NONCE>
<SHA256(BODY)>
```

### 3.3 Response

| Status | Body |
|--------|------|
| `202 Accepted` | `{event_id, raw_event_id, ingestion_id, raw_payload_ref, duplicate, correlation_id, detection}` |
| `400` | `{"detail": "Invalid request"}` |
| `401` | `{"detail": "Invalid workload credentials"}` |
| `409` | `{"detail": "Request replay rejected"}` or `"Idempotency key conflicts"` |
| `413` | `{"detail": "Security event payload exceeds the size limit"}` |
| `415` | `{"detail": "Content-Type must be application/json"}` |
| `422` | `{"detail": "Invalid security event payload"}` |
| `503` | `{"detail": "Event persistence unavailable; retry with the same idempotency key"}` |

### 3.4 Compatibility Promise

**HTTP v1 is frozen.** No breaking changes. Future versions use `/api/v2/` or new content-type negotiation.

---

## 4. Internal API Boundaries

### 4.1 Service Layer (Python Function Calls — Current)

| Boundary | Pattern | Example |
|----------|---------|---------|
| **Router → Service** | Direct function call | `ingest_signed_event(...)` |
| **Service → Repository** | Direct function call | `connection.execute(...)` |
| **Service → Service** | Direct function call | `process_detection_for_canonical_event(...)` |
| **Service → Audit** | Direct function call | `append_event_audit(...)` |
| **Service → Outbox** | `EVENT_OUTBOX.enqueue(connection, event)` | Transactional |

**All in-process.** No network serialization. Tenant context passed explicitly as parameter.

### 4.2 Async Handoff (Target — Outbox → Broker → Consumer)

| Boundary | Protocol | Contract |
|----------|----------|----------|
| **Publisher → Broker** | Kafka produce | `topic: sentinel.events.{tenant_id}.raw`, `key: event_id`, `value: canonical_event_json`, `headers: {schema_version, tenant_id, correlation_id}` |
| **Broker → Consumer** | Kafka consume | Same message; consumer validates schema, tenant, idempotency |
| **Consumer → Service** | Direct function call | `process_detection_outbox_item(connection, event, entry)` |

---

## 5. Versioning Strategy

| Component | Versioning Mechanism | Current Version |
|-----------|---------------------|-----------------|
| **REST API** | URL prefix `/api/v1/` | v1 |
| **Collector HTTP** | Path version + message version | v1 (`SENTINEL-EVENT-INGEST-V1`) |
| **Canonical Event** | `schema_version` field | `1.0.0` |
| **Normalizer** | `normalizer_version` field | `sentinel-generic-source/1` |
| **Detection Rules** | `rule_version` integer | Per-rule |
| **Detection Engine** | `ENGINE_VERSION` constant | `sentinel-detection-engine/1.2.0` |
| **Finding Schema** | `schema_version` field | `1.0.0` |
| **Audit Record** | Implicit via table schema | Migration version |

### 5.2 Evolution Rules

| Rule | Enforcement |
|------|-------------|
| **Additive First** | New optional fields only; no required field additions without version bump |
| **Consumer Before Producer** | Consumers handle new version before producers emit it |
| **Explicit Deprecation** | Deprecation window ≥ 2 releases; communication to tenants |
| **Replay Compatibility** | Old schema versions re-normalizable with current normalizer |
| **URL Versioning** | Breaking REST changes → `/api/v2/`; v1 maintained during transition |

---

## 6. Authentication and Authorization

### 6.1 Human API (Implemented)

| Layer | Mechanism |
|-------|-----------|
| **Transport** | TLS 1.2+ (edge termination) |
| **Credential** | JWT Bearer token (OIDC) |
| **Validation** | RS256, JWKS from tenant-configured provider, `iss`/`aud`/`exp`/`sub` verified |
| **Principal** | `Principal` dataclass: `user_id`, `tenant_id`, `issuer`, `subject`, `permissions`, `provider_connection_id`, `external_identity_id` |
| **Tenant Scoping** | `scoped_permission` dependency: `principal.tenant_id == route tenant_id` |
| **RBAC** | Permissions from active `membership_role_grants` → `role_permissions` |

### 6.2 Workload API (Implemented — Collector)

| Layer | Mechanism |
|-------|-----------|
| **Credential** | Ed25519 key pair per workload |
| **Request Signing** | Headers: `Key-Id`, `Timestamp`, `Nonce`, `Signature` |
| **Validation** | Signature verification, timestamp skew (±300s), nonce replay prevention (10-min TTL) |
| **Binding** | Key → workload → source → tenant (immutable) |
| **Idempotency** | `(tenant_id, source_id, source_instance_id, idempotency_key)` unique |

### 6.3 Service-to-Service (Proposed — Requires ADR-003/004)

| Layer | Mechanism (Candidate) |
|-------|----------------------|
| **Credential** | Ed25519 key pair per service (PS-12 managed) |
| **Message Signing** | Envelope: `{service_id, tenant_id, payload, signature, timestamp}` |
| **Validation** | Signature verification, timestamp, tenant revalidation |
| **Broker ACLs** | Per-tenant topics or ACLs on shared topics |
| **Consumer Reauth** | Consumer validates message `tenant_id` matches assignment |

---

## 7. Tenant Context Propagation

| Path | Propagation Mechanism |
|------|----------------------|
| **Human Request** | `X-Tenant-ID` header → validated against `principal.tenant_id` |
| **Workload Request** | Key lookup → `key.tenant_id` → validated against route `tenant_id` |
| **Service Function** | Explicit `tenant_id` parameter (never from global state) |
| **Database Query** | `WHERE tenant_id = ?` predicate on every query |
| **Outbox Entry** | `event_outbox.tenant_id` + canonical event `tenant_id` |
| **Broker Message** | Message header `tenant_id` + payload `tenant_id` |
| **Consumer** | Reads `tenant_id` from message; opens tenant-scoped DB connection |
| **Search Query** | PS-05 enforces `tenant_id` filter on every query |
| **Audit Write** | `audit_events.tenant_id` from principal/message context |

**Invariant:** No component trusts `tenant_id` from unvalidated source.

---

## 8. Idempotency

### 8.1 Collector Ingestion (Implemented)

| Scope | Key | Storage |
|-------|-----|---------|
| Per `(tenant, source, source_instance)` | `idempotency_key` (client-provided) | `security_events` UNIQUE constraint |

### 8.2 API Mutations (Proposed for v1)

| Operation | Idempotency Key | Storage |
|-----------|-----------------|---------|
| Alert transition | `X-Idempotency-Key` header | `detection_alert_transitions.transition_id` (server-generated) |
| Finding transition | `X-Idempotency-Key` header | `finding_transitions.transition_id` (server-generated) |
| Response action | `X-Idempotency-Key` header | `incident_actions.idempotency_key` |

**Pattern:** Client generates UUID; server stores with operation; duplicate key → return existing result.

---

## 9. Error Contracts

### 9.1 Standard Error Response

```json
{
  "detail": "Human-readable error message",
  "error_code": "MACHINE_READABLE_CODE",
  "request_id": "req_<uuid>",
  "timestamp": "2026-12-06T10:30:00Z"
}
```

### 9.2 HTTP Status Codes

| Code | Meaning | Usage |
|------|---------|-------|
| `200` | Success | GET, PATCH |
| `201` | Created | POST (resource creation) |
| `202` | Accepted | Async ingestion, long-running operations |
| `400` | Bad Request | Malformed request, validation error |
| `401` | Unauthorized | Missing/invalid authentication |
| `403` | Forbidden | Authenticated but insufficient permission |
| `404` | Not Found | Resource not found (or tenant scope mismatch) |
| `409` | Conflict | Idempotency conflict, concurrent transition |
| `413` | Payload Too Large | Body exceeds limit |
| `415` | Unsupported Media Type | Wrong Content-Type |
| `422` | Unprocessable Entity | Semantic validation error |
| `429` | Too Many Requests | Rate limit exceeded (not yet implemented) |
| `500` | Internal Server Error | Unexpected error (logged, not exposed) |
| `503` | Service Unavailable | Dependency down (DB, broker, AI) |

### 9.3 Error Codes (Machine-Readable)

| Code | HTTP | Description |
|------|------|-------------|
| `AUTH_MISSING_BEARER` | 401 | No Authorization header |
| `AUTH_INVALID_SCHEME` | 401 | Not Bearer token |
| `AUTH_INVALID_JWT` | 401 | JWT validation failed |
| `AUTH_EXPIRED_JWT` | 401 | JWT expired |
| `AUTH_TENANT_MISMATCH` | 404 | Principal tenant ≠ route tenant |
| `AUTH_INSUFFICIENT_PERMISSION` | 403 | Missing required permission |
| `WORKLOAD_INVALID_CREDENTIALS` | 401 | Signature/timestamp/nonce/status fail |
| `WORKLOAD_NONCE_REPLAY` | 409 | Nonce already used |
| `IDEMPOTENCY_CONFLICT` | 409 | Same key, different content |
| `VALIDATION_ERROR` | 422 | Request body invalid |
| `RESOURCE_NOT_FOUND` | 404 | Resource not found in tenant |
| `TRANSITION_INVALID` | 409 | Invalid status transition |
| `TRANSITION_CONFLICT` | 409 | Concurrent transition |
| `APPROVAL_REQUIRED` | 403 | Action requires approval |
| `APPROVAL_DENIED` | 403 | Approval policy denied |
| `AI_UNAVAILABLE` | 503 | AI gateway/provider unavailable |
| `AI_POLICY_DENIED` | 403 | AI request denied by tenant policy |
| `INTERNAL_ERROR` | 500 | Unexpected error |

---

## 10. Rate Limits (Not Yet Implemented — Requires PO-10, ADR-016/017)

### 10.1 Proposed Limits

| Endpoint Category | Limit | Window | Scope |
|-------------------|-------|--------|-------|
| **Collector Ingestion** | 10,000 req/s | 1 second | Per workload key |
| **Event Query** | 100 req/s | 1 second | Per tenant |
| **Alert/Finding Query** | 200 req/s | 1 second | Per tenant |
| **Mutation (transition)** | 50 req/s | 1 second | Per tenant |
| **AI Investigation** | 10 req/s | 1 minute | Per tenant |
| **Admin (tenant/member/role)** | 20 req/s | 1 minute | Per tenant |

### 10.2 Rate Limit Response

```
HTTP 429 Too Many Requests
Retry-After: 60
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 1701859200
```

```json
{
  "detail": "Rate limit exceeded",
  "error_code": "RATE_LIMIT_EXCEEDED",
  "retry_after_seconds": 60
}
```

---

## 11. Pagination

### 11.1 Standard Parameters

| Parameter | Default | Max | Description |
|-----------|---------|-----|-------------|
| `limit` | 50 | 100 | Page size |
| `offset` | 0 | 100,000 | Page offset |

### 11.2 Cursor-Based (Proposed for High-Volume)

```json
{
  "cursor": "eyJvZmZzZXQiOjEwMCwibGltaXQiOjUwfQ==",
  "limit": 50
}
```

**Response:**
```json
{
  "items": [...],
  "next_cursor": "eyJvZmZzZXQiOjE1MCwibGltaXQiOjUwfQ==",
  "has_more": true
}
```

---

## 12. Webhooks (Proposed — Not Implemented)

### 12.1 Event Types

| Event | Trigger | Payload |
|-------|---------|---------|
| `alert.created` | New detection alert | Alert rationale + evidence refs |
| `alert.acknowledged` | Analyst acknowledges | Alert + actor |
| `alert.resolved` | Analyst resolves | Alert + actor |
| `incident.created` | Escalation from alert | Incident + source alerts |
| `incident.transitioned` | State change | Incident + transition |
| `finding.created` | New finding | Finding + evidence |
| `finding.transitioned` | Status change | Finding + actor |
| `response.action.executed` | SOAR action completes | Action + result |

### 12.2 Webhook Contract

```
POST {configured_url}
Content-Type: application/json
X-Sentinel-Webhook-Signature: <HMAC-SHA256>
X-Sentinel-Webhook-Timestamp: <unix seconds>
X-Sentinel-Webhook-Id: <uuid>
```

**Payload:**
```json
{
  "event_type": "alert.created",
  "event_id": "evt_<uuid>",
  "tenant_id": "tnt_<uuid>",
  "timestamp": "2026-12-06T10:30:00Z",
  "payload": { /* event-specific */ }
}
```

**Security:** HMAC signature with per-webhook secret; timestamp skew ±300s; retry with exponential backoff.

---

## 13. Integration Lifecycle

### 13.1 Connector Onboarding (PS-03)

```mermaid
flowchart TD
    A[Admin registers connector] --> B[PS-03 validates source schema]
    B --> C[Create event_workload + keys]
    C --> D[Distribute credentials to collector]
    D --> E[Collector begins ingestion]
    E --> F[PS-03 health monitoring]
    F --> G{Healthy?}
    G -->|No| H[Alert + auto-disable after threshold]
    G -->|Yes| I[Continuous ingestion]
```

### 13.2 Connector Contract

| Element | Specification |
|---------|---------------|
| **Registration** | `POST /api/v1/tenants/{id}/connectors` (proposed) |
| **Schema** | Versioned source mapping (ADR-005) |
| **Credentials** | Ed25519 key pair (PS-12 generated) |
| **Health** | Heartbeat event every 5 min; missing → alert |
| **Versioning** | Connector version pinned; upgrade via new workload |

---

## 14. Contract Compatibility and Schema Evolution

### 14.1 Compatibility Matrix

| Change | Collector v1 | REST API v1 | Canonical Event | Finding Schema |
|--------|--------------|-------------|-----------------|----------------|
| Add optional field | ✅ | ✅ | ✅ | ✅ |
| Add required field | ❌ (v2) | ❌ (v2) | ❌ (v2) | ❌ (v2) |
| Remove field | ❌ | ❌ (deprecate first) | ❌ (deprecate first) | ❌ (deprecate first) |
| Change field type | ❌ | ❌ | ❌ | ❌ |
| Change enum values | ❌ (add only) | ❌ (add only) | ❌ (add only) | ❌ (add only) |
| New endpoint | N/A | ✅ (v1) | N/A | N/A |
| Remove endpoint | N/A | ❌ (v2) | N/A | N/A |

### 14.2 Deprecation Process

1. **Announce** — 2 releases before removal
2. **Deprecate** — Add `Deprecation` header; log warnings
3. **Support** — Continue functioning during deprecation window
4. **Remove** — After window; breaking change → new version

---

## 15. API Security Testing

### 15.1 Test Categories (Implemented — tests/)

| Category | Test File | Coverage |
|----------|-----------|----------|
| **Authentication** | `test_identity_alert_lifecycle.py`, `test_provider_setup.py` | OIDC validation, bootstrap gating, session mgmt |
| **Authorization** | `test_api_security.py` | RBAC, tenant scoping, permission denial |
| **Collector Contract** | `test_collector_http_contract.py` | Signature, nonce, idempotency, error codes |
| **Input Validation** | `test_event_ingestion.py` | Body size, JSON depth, duplicate keys, schema |
| **Injection** | `test_api_security.py` | SQL injection, path traversal, header injection |
| **Replay/Integrity** | `test_event_ingestion.py` | Raw payload digest verification |
| **Rate Limiting** | Not implemented | Requires PO-10 |

### 15.2 Adversarial Test Scenarios (Required for Production)

| Scenario | Expected Behavior |
|----------|-------------------|
| Cross-tenant access via tenant_id manipulation | 404/403; audit `tenant_scope_mismatch` |
| JWT with `alg=none` | 401; rejected by RS256 enforcement |
| JWT with HS256 (key confusion) | 401; rejected by RS256 enforcement |
| Malformed JSON (deep nesting, duplicate keys) | 422; rejected by parser |
| Oversized body (>256KB) | 413; rejected at stream reading |
| Nonce replay | 409; `request_nonce_replayed` |
| Idempotency key reuse with different content | 409; `idempotency_key_content_conflict` |
| SQL injection in query parameters | Parameterized queries; no effect |
| Path traversal in resource IDs | Validation regex; 404/422 |

---

## 16. Existing Contracts Reference

| Contract | File | Status |
|----------|------|--------|
| Collector HTTP v1 | `docs/contracts/collector-http-v1.md` | **FROZEN** |
| Collector HTTP v2 Candidate | `docs/contracts/collector-http-v2-candidate.md` | **CANDIDATE** |
| Security Event v1 | `docs/contracts/security-event-v1.md` | **IMPLEMENTED** |
| Alert v1 | `docs/contracts/alert-v1.md` | **IMPLEMENTED** |
| Finding v1 | `docs/contracts/finding-v1.md` | **IMPLEMENTED** |
| Case v1 | `docs/contracts/case-v1.md` | **DESIGNED** |
| Evidence Reference v1 | `docs/contracts/evidence-reference-v1.md` | **IMPLEMENTED (relational)** |
| Audit Record v1 | `docs/contracts/audit-record-v1.md` | **IMPLEMENTED** |
| Cryptographic Verification Receipt v1 | `docs/contracts/cryptographic-verification-receipt-v1.md` | **DESIGNED** |

---

## 17. Implementation Status Summary

| Capability | Status | Evidence |
|------------|--------|----------|
| REST API v1 routing | **IMPLEMENTED AND VERIFIED** | `backend/main.py`, domain routers |
| Human authentication (OIDC/JWT) | **IMPLEMENTED AND VERIFIED** | `backend/identity/auth.py` |
| Workload authentication (Ed25519) | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py`, `test_collector_http_contract.py` |
| Tenant scoping enforcement | **IMPLEMENTED AND VERIFIED** | `scoped_permission` dependency |
| RBAC permission enforcement | **IMPLEMENTED AND VERIFIED** | `require_permission`, `test_api_security.py` |
| Collector HTTP v1 contract | **IMPLEMENTED AND VERIFIED** | Frozen; `test_collector_http_contract.py` |
| Canonical event schema v1 | **IMPLEMENTED AND VERIFIED** | `backend/events/canonical.py` |
| Error contract standardization | **PARTIAL** | Consistent in code; not formalized in OpenAPI |
| Rate limiting | **NOT IMPLEMENTED** | PO-10, ADR-016/017 pending |
| Pagination (offset/limit) | **IMPLEMENTED** | Standard params on list endpoints |
| Cursor pagination | **PROPOSED** | Not implemented |
| Webhooks | **PROPOSED** | Not implemented |
| Service-to-service auth | **PROPOSED** | ADR-003/004 pending |
| API versioning (/api/v1/) | **IMPLEMENTED** | URL prefix |
| OpenAPI/Swagger docs | **NOT GENERATED** | FastAPI auto-docs available at `/docs` |
| Contract test coverage | **PARTIAL** | Key paths covered; full matrix not automated |

---

## 18. Open Decisions Blocking API/Integration Contracts

| Decision | Impact | Status |
|----------|--------|--------|
| PO-09: Integration ownership/portfolio | Connector catalog, SDK, partner ecosystem | **OPEN** |
| PO-10: Metering/quotas/noisy neighbor | Rate limits, quotas, billing units | **OPEN** |
| PO-11: SLO/recovery/support | Availability targets, error budgets | **OPEN** |
| ADR-003: Service identity & auth | Service-to-service auth mechanism | **OPEN** |
| ADR-004: Canonical external schema mapping | Connector source schemas, normalization | **OPEN** |
| ADR-005: Broker/stream semantics | Async event contracts, topic design | **OPEN** |
| ADR-009: Search workload | Query API, index contracts, rebuild | **OPEN** |
| ADR-016/017: Telemetry/SLO, Operational controls | Monitoring, alerting, rate limiting | **OPEN** |

---

## 19. References

- [Architecture Baseline v1.0](../final-architecture-approval.md) — §3.1, §6, §8, §10
- [Overall Technical Architecture Blueprint](../phase-2/overall-technical-architecture.md) — §3.1, §3.2, §6, §10
- [Event Processing Detailed Design](../phase-2/event-processing-detailed-design.md) — §1, §3, §17
- [Identity and Authorization Architecture](../phase-2/identity-and-authorization-architecture.md) — §2, §3, §5, §12
- [Product Owner Decision Register](../product-owner-decision-register.md) — PO-09, PO-10, PO-11
- [Phase 3.4 ADR Backlog](../phase-3.4-architecture-decision-backlog.md) — ADR-003, ADR-004, ADR-005, ADR-009, ADR-016, ADR-017
- Contracts: `docs/contracts/*.md`
- Backend implementation: `backend/main.py`, `backend/events/api.py`, `backend/detections/api.py`, `backend/findings/api.py`, `backend/ai/api.py`, `backend/identity/auth.py`
- Tests: `tests/test_api_security.py`, `tests/test_collector_http_contract.py`, `tests/test_event_ingestion.py`, `tests/test_identity_alert_lifecycle.py`, `tests/test_provider_setup.py`