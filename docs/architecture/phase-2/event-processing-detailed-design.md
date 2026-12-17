# SENTINEL AI — Phase 2.2: Event Processing Detailed Design

**Phase:** 2.2.5 — Event Processing Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Covers collector architecture, existing HTTP v1 contract, future contract evolution, canonical event schema, event validation, raw event preservation, idempotency, durable ingestion, transactional outbox, broker integration, consumer architecture, at-least-once delivery, retry and backoff, dead-letter handling, ordering limitations, late events, replay, backpressure, poison messages, schema evolution, tenant isolation, failure recovery, and observability. Preserves existing contract compatibility. Does not claim exactly-once delivery or unsupported global ordering.

---

## 1. Collector Architecture

### 1.1 Current: Collector HTTP v1 (Implemented)

```mermaid
sequenceDiagram
    participant Collector
    participant Edge as TLS/Ingress
    participant API as FastAPI (PS-04)
    participant DB as SQLite/PostgreSQL
    participant Outbox as Event Outbox

    Collector->>Edge: POST /api/v1/tenants/{tnt}/events\nHeaders: X-Sentinel-Key-Id, Timestamp, Nonce, Signature\nBody: JSON event
    Edge->>API: Forward (TLS terminated)
    API->>API: Validate headers, body size (256KB)
    API->>DB: Lookup workload key (tenant + key_id)
    API->>API: Verify Ed25519 signature
    API->>API: Check timestamp skew (±300s)
    API->>DB: Check/insert nonce (10-min TTL)
    API->>API: Parse & validate JSON (depth limit, dup keys)
    API->>API: Normalize to canonical schema
    API->>DB: BEGIN TRANSACTION
    API->>DB: INSERT raw_event_payloads (evidence_id, body, sha256)
    API->>DB: INSERT security_events (raw_observation + normalized)
    API->>DB: INSERT audit_events (event.ingested)
    API->>DB: INSERT event_outbox (canonical event JSON)
    API->>API: Run deterministic detection (savepoint)
    API->>DB: COMMIT
    API-->>Collector: 202 Accepted {event_id, ingestion_id, detection}
```

### 1.2 Collector Contract (docs/contracts/collector-http-v1.md — Frozen)

| Element | Specification |
|---------|---------------|
| **Endpoint** | `POST /api/v1/tenants/{tenant_id}/events` |
| **Authentication** | Ed25519 signed request (headers: Key-Id, Timestamp, Nonce, Signature) |
| **Content-Type** | `application/json` (required) |
| **Max Body** | 256 KB (`MAX_BODY_BYTES`) |
| **Response** | `202 Accepted` with `event_id`, `raw_event_id`, `ingestion_id`, `raw_payload_ref`, `duplicate`, `correlation_id`, `detection` |
| **Error Codes** | 400 (malformed), 401 (invalid credentials), 409 (replay/idempotency conflict), 413 (too large), 415 (wrong content-type), 422 (invalid payload), 503 (unavailable) |

**Compatibility Promise:** HTTP v1 Ed25519 contract is **frozen**. No breaking changes without versioned transition (cryptographic security policy).

### 1.3 Future: Collector HTTP v2 / PQ Profile (Candidate — docs/contracts/collector-http-v2-candidate.md)

| Aspect | Direction |
|--------|-----------|
| **Signature Algorithm** | Hybrid classical + PQ (e.g., Ed25519 + ML-DSA-65) or pure PQ per policy |
| **Key Format** | Multi-algorithm key container; backward compatible v1 key_id prefix |
| **Message Format** | Versioned envelope; v1 message as subset for compatibility |
| **Migration** | Dual-support period; v1 keys remain valid until expiry; new workloads provisioned with v2 |
| **Decision Gate** | Cryptographic security policy approval; ADR-016/017; no Rust/PQ implementation currently |

---

## 2. Canonical Event Schema

### 2.1 Schema Definition (backend/events/canonical.py — CanonicalSecurityEvent)

```python
class CanonicalSecurityEvent(BaseModel):
    event_id: str                    # "evt_<uuid>"
    tenant_id: str                   # "tnt_<uuid>"
    schema_version: str              # "1.0.0"
    source: EventSource              # source_id, source_instance_id, product, version, connector_id, workload_id
    source_event_id: str | None      # Original source event identifier
    idempotency_key: str             # Client-provided deduplication key
    event_time: datetime | None      # Source-reported event time
    observed_at: datetime            # Ingestion timestamp
    ingested_at: datetime            # Persistence timestamp
    processed_at: datetime           # Processing timestamp (== ingested_at in sync path)
    time_quality: TimeQuality        # status: "source" | "unknown" | "unavailable" | "skewed"
    category: EventCategory          # Normalized category enum
    summary: str                     # Human-readable summary
    action_outcome: ActionOutcome    # action + outcome enums
    risk: Risk                       # severity: "info" | "low" | "medium" | "high" | "critical"
    evidence: List[EvidenceReference] # [{evidence_id, digest_sha256}]
    raw_source_payload: Dict         # Original source payload (excluded from outbox)
    canonical_payload: Dict          # Normalized payload
    provenance: Provenance           # collection_method, trust_status, source_cursor, lineage
    parser_version: ParserVersion    # parser name/version, normalizer version
    correlation_id: str              # Request correlation ID
```

### 2.2 Normalization (backend/events/contracts.py — normalize_source_payload)

| Source Field | Canonical Mapping |
|--------------|-------------------|
| `category` | Mapped to `EventCategory` enum (authentication, network, process, file, registry, email, web, cloud, identity, vulnerability, threat_intel, other) |
| `summary` | Truncated to 500 chars |
| `activity` | Mapped to `ActionOutcome.action` enum |
| `outcome` | Mapped to `ActionOutcome.outcome` enum (success, failure, blocked, unknown) |
| `severity.normalized` | 0-5 → `Risk.severity` label (info, low, medium, high, critical) |
| `entities` | Preserved in `canonical_payload.entities` for AD-02 linkage |

---

## 3. Event Validation

### 3.1 Input Validation (Implemented — backend/events/service.py:63-74)

| Check | Implementation |
|-------|----------------|
| **UTF-8 decoding** | Strict decode; reject on error |
| **JSON parsing** | `json.loads` with `object_pairs_hook` rejecting duplicate keys |
| **Depth limit** | `validate_json_depth` (max 32 levels) |
| **Non-finite numbers** | `parse_constant` rejects `NaN`, `Infinity`, `-Infinity` |
| **Schema validation** | Pydantic `EventSubmission.model_validate` |
| **Body size** | 256 KB enforced at stream reading + Content-Length header |

### 3.2 Semantic Validation

| Rule | Implementation |
|------|----------------|
| **Idempotency key required** | `EventSubmission.idempotency_key` (min 1, max 256 chars) |
| **Source event ID optional** | `source_event_id` max 256 chars |
| **Event time optional** | RFC3339 if provided; `time_quality` set to `skewed` if >300s future |
| **Schema version fixed** | `security_events.schema_version` CHECK = '1.0.0' |

---

## 4. Raw Event Preservation

### 4.1 Current: Relational Storage (Implemented — Migration v4)

```sql
raw_event_payloads(
    tenant_id, evidence_id, body BLOB, sha256, collected_at, retention_class, legal_hold
    PK(tenant_id, evidence_id)
)
```

**Properties:**
- Raw request bytes stored verbatim
- SHA-256 digest for integrity verification
- `evidence_id` referenced by `security_events.raw_payload_ref`
- `legal_hold` flag for litigation preservation
- Append-only: triggers prevent UPDATE/DELETE

### 4.2 Target: Object/WORM Evidence Store (Requires PO-06/07, ADR-008/011/012)

| Requirement | Design Direction |
|-------------|------------------|
| **Large payloads** | Offload >1MB to object store; relational keeps metadata + digest |
| **WORM/Immutability** | Object lock / S3 Object Lock / MinIO governance mode |
| **Retention Classes** | Per-tenant, per-class policies (PO-06) |
| **Legal Hold** | Propagated to object store; prevents deletion |
| **Encryption** | Per-tenant envelope keys (PO-07) |
| **Integrity** | SHA-256 verified on read; independent anchoring (ADR-012) |

**Current Gap:** Object evidence service not implemented. Relational `raw_event_payloads` is development/pilot only.

---

## 5. Idempotency

### 5.1 Implementation (backend/events/service.py:209-236)

```sql
-- Unique constraint enforces idempotency
UNIQUE(tenant_id, source_id, source_instance_id, idempotency_key, record_kind)
```

### 5.2 Behavior Matrix

| Scenario | Behavior | Response |
|----------|----------|----------|
| **New event** | Insert raw + normalized + outbox; run detection | 202 with `duplicate=false` |
| **Duplicate (same content)** | Return existing `event_id`; no new detection | 202 with `duplicate=true` |
| **Conflict (same key, different content)** | Reject; audit `event.ingestion.conflict` | 409 `Idempotency key conflicts` |

**Key Scope:** Per `(tenant_id, source_id, source_instance_id)` — different sources can reuse same idempotency key.

---

## 6. Durable Ingestion

### 6.1 Transactional Guarantees (Current Sync Path)

```mermaid
flowchart TD
    A[START TRANSACTION] --> B[Insert raw_event_payloads]
    B --> C[Insert security_events: raw_observation]
    C --> D[Insert security_events: normalized]
    D --> E[Insert audit_events: event.ingested]
    E --> F[Insert event_outbox: canonical event]
    F --> G[SAVEPOINT detection_processing]
    G --> H[Run deterministic detection]
    H --> I{Success?}
    I -->|Yes| J[RELEASE savepoint]
    I -->|No| K[ROLLBACK TO savepoint]
    K --> L[Audit detection.error]
    L --> M[Return skipped_on_error]
    J --> N[COMMIT]
    M --> N
    N --> O[202 Accepted]
```

**Guarantees:**
- Event acceptance is atomic: all-or-nothing for raw+normalized+audit+outbox
- Detection failure **never rolls back event acceptance** (savepoint isolation)
- Outbox entry committed with event → durable handoff foundation

### 6.2 Target: Async Acceptance (Proposed — Requires ADR-005/009/015)

| Stage | Current | Target |
|-------|---------|--------|
| **Acknowledgment** | 202 after full sync detection | 202 after transactional outbox enqueue |
| **Detection** | In ingestion transaction | Async via outbox consumer |
| **Failure visibility** | `skipped_on_error` in response | DLQ + audit + alert |
| **Replay** | Manual API replay | Consumer rewind from offset |

---

## 7. Transactional Outbox (Implemented — backend/events/handoff.py)

### 7.1 Schema (Migration v6)

```sql
event_outbox(
    tenant_id, outbox_id, event_id, schema_version, canonical_payload_ref,
    canonical_event_json, status, created_at, available_at,
    retry_count, retry_limit, lease_owner, lease_token, lease_expires_at,
    completed_at, last_error,
    PK(tenant_id, outbox_id), UNIQUE(tenant_id, event_id),
    FK(tenant_id, event_id) REFERENCES security_events,
    CHECK(canonical_payload_ref=event_id),
    CHECK(status transitions), CHECK(lease consistency)
)

event_outbox_history(
    tenant_id, transition_id, outbox_id, from_status, to_status,
    worker_id, reason, occurred_at,
    PK(tenant_id, transition_id), FK(tenant_id, outbox_id)
)
```

### 7.2 State Machine

```mermaid
stateDiagram-v2
    [*] --> pending: enqueue()
    pending --> leased: claim_batch()
    leased --> pending: release() or lease_expiry (retry_count < retry_limit)
    leased --> completed: complete()
    leased --> dead_letter: retry() at retry_limit OR dead_letter()
    pending --> dead_letter: (manual)
    completed --> [*]
    dead_letter --> [*]
```

### 7.3 Operations (SQLiteEventOutbox class)

| Operation | Method | Transactional | Idempotent |
|-----------|--------|---------------|------------|
| **Enqueue** | `enqueue(connection, event)` | Yes (caller's TX) | Yes (UNIQUE on event_id) |
| **Claim Batch** | `claim_batch(connection, worker_id, now, lease_seconds, limit)` | Yes | Yes (lease_token unique per attempt) |
| **Complete** | `complete(connection, tenant_id, outbox_id, lease_token, completed_at)` | Yes | Yes (lease_token match) |
| **Retry** | `retry(connection, tenant_id, outbox_id, lease_token, retry_at, safe_error)` | Yes | Yes (lease_token match) |
| **Dead Letter** | `dead_letter(connection, tenant_id, outbox_id, lease_token, failed_at, safe_error)` | Yes | Yes (lease_token match) |
| **Release** | `release(connection, tenant_id, outbox_id, lease_token, available_at)` | Yes | Yes (lease_token match) |

### 7.4 Local Worker (Implemented — SQLiteOutboxWorker)

- **Not auto-started** — opt-in for local development
- Processes claimed entries via `process_detection_outbox_item`
- Handles retry, DLQ, detection failure audit persistence per lease token

---

## 8. Broker Integration (Adapter Implemented — Not Wired)

### 8.1 Kafka/Redpanda Adapter (backend/events/kafka_bus.py)

```python
class KafkaEventBus:
    def __init__(self, *, bootstrap_servers, security_protocol, sasl_mechanism,
                 sasl_username, sasl_password, client_id, producer_config, consumer_config):
        # confluent-kafka producer/consumer
    
    def publish(self, topic, key, value, headers) -> None:
        # Async produce with delivery callback
    
    def subscribe(self, topics, handler, *, consumer_group, retry_state_path) -> None:
        # Consumer loop with in-memory retry state (dev only)
        # Production requires persistent SQLite retry state path
```

### 8.2 Publishing Topology (Proposed)

| Topic Pattern | Key | Partitions | Retention | Use Case |
|---------------|-----|------------|-----------|----------|
| `sentinel.events.{tenant_id}.raw` | `event_id` | Per-tenant (configurable) | 7 days | Raw canonical events for consumers |
| `sentinel.events.{tenant_id}.enriched` | `event_id` | Per-tenant | 7 days | Post-enrichment events |
| `sentinel.detections.{tenant_id}` | `alert_id` | Per-tenant | 30 days | Detection results for AD-12/AD-15 |
| `sentinel.audit.{tenant_id}` | `audit_id` | Per-tenant | 90 days | Audit event streaming |

**Not Configured:** Broker ACLs, producer/consumer credentials, partition strategy, cross-region replication.

---

## 9. Consumer Architecture (Proposed — Not Implemented)

### 9.1 Consumer Contract (DurableEventHandoff Protocol)

```python
class DurableEventHandoff(Protocol):
    def enqueue(self, connection, event) -> str: ...
    def claim_batch(self, connection, *, worker_id, now, lease_seconds, limit) -> Sequence[OutboxEntry]: ...
    def complete(self, connection, *, tenant_id, outbox_id, lease_token, completed_at) -> bool: ...
    def retry(self, connection, *, tenant_id, outbox_id, lease_token, retry_at, safe_error) -> bool: ...
    def dead_letter(self, connection, *, tenant_id, outbox_id, lease_token, failed_at, safe_error) -> bool: ...
    def release(self, connection, *, tenant_id, outbox_id, lease_token, available_at) -> bool: ...
```

### 9.2 Consumer Responsibilities

| Responsibility | Implementation |
|----------------|----------------|
| **Schema validation** | Validate message against `CanonicalSecurityEvent` schema version |
| **Tenant revalidation** | Verify message `tenant_id` matches consumer's tenant assignment |
| **Idempotent processing** | Use `outbox_id` as message identity; deduplicate via consumer-side receipt store |
| **Tenant-scoped writes** | All DB operations include `tenant_id` predicate |
| **Audit every mutation** | Write to `audit_events` with actor=`system`, correlation from message |
| **Graceful failure** | Return error → framework retries with backoff; DLQ at retry limit |

### 9.3 Detection Consumer (Target)

```mermaid
flowchart TD
    A[Claim batch from outbox] --> B[For each entry:]
    B --> C[Validate schema version]
    C --> D[Revalidate tenant_id]
    D --> E[Load canonical event JSON]
    E --> F[Run deterministic detection\n(AD-13 pinned content)]
    F --> G{Success?}
    G -->|Yes| H[Persist alerts/findings\nin tenant TX]
    H --> I[Complete outbox entry]
    G -->|No| J[Audit detection.error]
    J --> K[Retry or DLQ]
    I --> L[Next entry]
    K --> L
```

---

## 10. At-Least-Once Delivery (Not Exactly-Once)

### 10.1 Guarantee Statement

**The system provides at-least-once delivery.** Duplicate message processing is possible and must be handled idempotently by consumers.

### 10.2 Duplicate Sources

| Source | Mitigation |
|--------|------------|
| **Publisher crash after send, before complete** | Consumer sees same `outbox_id` again; deduplicate via `outbox_id` receipt store |
| **Broker redelivery** | Consumer deduplicates via `outbox_id` |
| **Consumer crash after processing, before complete** | Next claim processes same entry; consumer deduplicates |
| **Network partition** | Lease expiry → re-claim → reprocess; consumer deduplicates |

### 10.3 Consumer Deduplication Pattern

```python
# Pseudocode for consumer-side idempotency
def process(entry):
    receipt_key = f"receipt:{entry.tenant_id}:{entry.outbox_id}"
    if redis.setnx(receipt_key, entry.lease_token):
        try:
            do_processing(entry)
            redis.expire(receipt_key, 24*3600)  # TTL > max replay window
            outbox.complete(...)
        except Exception:
            redis.delete(receipt_key)  # Allow retry
            raise
    else:
        # Duplicate delivery - acknowledge without reprocessing
        outbox.complete(...)
```

---

## 11. Retry and Backoff

### 11.1 Outbox Retry Policy (Implemented — SQLiteEventOutbox)

| Parameter | Default | Configurable |
|-----------|---------|--------------|
| **Retry Limit** | 5 | Per-outbox (constructor) |
| **Lease Duration** | 60 seconds | Per claim_batch call |
| **Retry Delay** | 5 seconds | Per SQLiteOutboxWorker |

### 11.2 Backoff Strategy (Proposed for Production)

| Attempt | Delay | Jitter |
|---------|-------|--------|
| 1 | 5s | ±1s |
| 2 | 30s | ±5s |
| 3 | 2m | ±30s |
| 4 | 10m | ±2m |
| 5 | 1h | ±10m |

**Dead Letter:** After `retry_limit` exhausted → `dead_letter` status; alert raised.

---

## 12. Dead-Letter Handling

### 12.1 DLQ Entry (event_outbox.status = 'dead_letter')

| Field | Purpose |
|-------|---------|
| `last_error` | Sanitized error message (max 500 chars) |
| `retry_count` | = `retry_limit` |
| `event_outbox_history` | Full transition audit trail |

### 12.2 DLQ Operations (Proposed)

| Operation | Description |
|-----------|-------------|
| **Inspect** | Query `event_outbox WHERE status='dead_letter'` with error details |
| **Replay** | Reset to `pending` with `retry_count=0` after root cause fix |
| **Discard** | Only with explicit authorization + audit; never silent drop |
| **Alert** | PS-11 monitoring alerts on DLQ growth rate |

---

## 13. Ordering Limitations

### 13.1 No Global Ordering Guarantee

| Level | Guarantee |
|-------|-----------|
| **Per-source-instance** | Events from same `(tenant, source_id, source_instance_id)` ingested in request order (single-threaded ingestion) |
| **Per-tenant** | No ordering guarantee across sources |
| **Cross-tenant** | No ordering guarantee |
| **Broker partitions** | Per-tenant partitioning; ordering within partition only |

### 13.2 Late Events

| Scenario | Handling |
|----------|----------|
| **Event time < ingestion time** | `time_quality` = `source` (normal) or `skewed` (>300s future) |
| **Event time >> ingestion time** | Accepted; `time_quality` = `source`; detection runs on ingestion |
| **Replay of old event** | Re-normalizes with current normalizer version; no downstream side effects |

---

## 14. Replay

### 14.1 Event Replay API (Implemented — backend/events/service.py:464-525)

```python
def replay_event(tenant_id, event_id, actor_id, request_id, source_ip):
    # 1. Load normalized event + raw payload from DB
    # 2. Verify raw payload SHA-256 integrity
    # 3. Check normalizer version matches current
    # 4. Re-parse and re-normalize
    # 5. Audit: event.replayed (side_effects=none)
    # 6. Return replay_id, normalized payload
```

**Properties:**
- Read-only: no new persistence, no detection re-run, no outbox enqueue
- Integrity verified via stored SHA-256
- Normalizer version compatibility required

### 14.2 Full Replay (Proposed — Requires ADR-015)

| Type | Trigger | Scope | Mechanism |
|------|---------|-------|-----------|
| **Single event** | Analyst request | One `event_id` | API replay endpoint |
| **Time range** | Detection content update | Tenant + time range | Outbox re-publish from `created_at` range |
| **Full tenant** | Migration / disaster recovery | All tenant events | Outbox re-publish from beginning |

---

## 15. Backpressure

### 15.1 Ingestion Backpressure (Current)

| Mechanism | Implementation |
|-----------|----------------|
| **Body size limit** | 256 KB hard limit (stream + Content-Length) |
| **Connection limits** | Uvicorn/ASGI server config (not application-level) |
| **Development admission** | Opt-in single-process SQLite profile. One event-plane request at a time, a five-second request-body deadline, and a tenant cap of one 20-entry worker batch per live queue. |

The local profile returns 429 with `Retry-After` when the lane or tenant backlog is full. Backlog rejections are recorded in the workload audit and commit without accepting the event. A collector can retry with the same idempotency key and a fresh nonce. An already accepted duplicate can still resolve while the backlog is full when admitted to the lane. Admission before workload verification produces a process log without tenant or workload attribution. The profile requires a single process and applies to SQLite development only.

### 15.2 Processing Backpressure (Target)

| Mechanism | Design |
|-----------|--------|
| **Outbox lag monitoring** | `event_outbox` status=pending count per tenant; alert on threshold |
| **Consumer scaling** | Horizontal scaling of consumer workers per tenant/partition |
| **Broker flow control** | Consumer `max.poll.records`, `fetch.max.bytes`; producer `max.in.flight` |
| **Circuit breaker** | Consumer pauses claiming on repeated failures; alerts PS-11 |

Tenant operators can inspect a read-only snapshot through `GET /api/v1/tenants/{tenant_id}/events/outbox/health` with an active `tenant:manage` grant. Each live queue reports ready and scheduled counts, active and expired lease counts, dead letters, and the oldest claimable creation timestamp when work can be claimed.

---

## 16. Poison Messages

### 16.1 Definition

A poison message is an outbox entry that consistently fails processing due to:
- Schema corruption (invalid JSON, version mismatch)
- Logical error (detection engine bug, constraint violation)
- External dependency failure (non-transient)

### 16.2 Handling

| Stage | Action |
|-------|--------|
| **First failure** | Retry with backoff; audit `detection.error` |
| **Retry limit reached** | Move to `dead_letter`; alert raised |
| **DLQ inspection** | Operator analyzes `last_error`, raw event, canonical JSON |
| **Remediation** | Fix root cause (code, data, config); reset to `pending` |
| **Discard** | Only with explicit authorization; audit `event.discarded` |

**Never:** Silent drop, automatic discard, retry without backoff.

---

## 17. Schema Evolution

### 17.1 Versioning Strategy

| Component | Versioning |
|-----------|------------|
| **Collector Contract** | HTTP v1 frozen; v2 candidate; URL versioning |
| **Canonical Event** | `schema_version` field (currently "1.0.0"); additive changes first |
| **Normalizer** | `normalizer_version` in `security_events` (currently "sentinel-generic-source/1") |
| **Detection Content** | `rule_version` integer; AD-13 publishes immutable artifacts |
| **API Routes** | `/api/v1/` prefix; v2 would be `/api/v2/` |

### 17.2 Evolution Rules

| Rule | Enforcement |
|------|-------------|
| **Additive first** | New optional fields only; no required field additions |
| **Consumer before producer** | Consumers handle new version before producers emit it |
| **Explicit deprecation** | Deprecation window ≥ 2 releases; communication to tenants |
| **Replay compatibility** | Old schema versions re-normalizable with current normalizer |

---

## 18. Tenant Isolation in Event Processing

| Plane | Isolation Mechanism | Verified |
|-------|---------------------|----------|
| **API Ingestion** | `scoped_permission` + workload key tenant binding | ✅ |
| **Relational Persistence** | `tenant_id` leading column; all queries scoped | ✅ |
| **Outbox** | `tenant_id` partition; `UNIQUE(tenant_id, event_id)` | ✅ |
| **Broker** | Per-tenant topics or ACLs | 🟡 Adapter only |
| **Consumer** | Tenant-scoped consumer group; revalidate `tenant_id` | 🟡 Design only |
| **Search** | Per-tenant index alias + DLS | 🟡 Adapter only |
| **Object Evidence** | Per-tenant prefix + IAM | 🟡 Not implemented |
| **Audit** | Per-tenant audit tables | ✅ |

---

## 19. Failure Recovery

| Failure | Detection | Recovery |
|---------|-----------|----------|
| **Ingestion DB failure** | 503 from API | Client retries with same idempotency key |
| **Detection error (sync)** | `skipped_on_error` in response | Event accepted; alert on detection error rate |
| **Outbox publish failure** | Publisher exception | Retry with backoff; alert on persistent failure |
| **Consumer crash** | Lease expiry → re-claim | Automatic; idempotent reprocessing |
| **Broker unavailability** | Producer/consumer errors | Outbox buffers; consumer pauses; alert |
| **Search index failure** | Write errors | Read from relational; rebuild index async |
| **Raw evidence corruption** | Replay integrity check fails | Audit `event.replay.integrity_failure`; alert |

---

## 20. Observability

### 20.1 Metrics (Proposed — PS-11)

| Metric | Labels | Purpose |
|--------|--------|---------|
| `events_ingested_total` | tenant_id, source_id, status | Ingestion volume & success rate |
| `events_ingestion_latency_seconds` | tenant_id, source_id | P50/P95/P99 latency |
| `outbox_pending_count` | tenant_id, status | Backpressure signal |
| `outbox_processing_duration_seconds` | tenant_id, worker_id | Consumer performance |
| `detection_evaluation_duration_seconds` | tenant_id, rule_id | Detection cost |
| `detection_errors_total` | tenant_id, rule_id, error_type | Detection health |
| `dlq_entries_total` | tenant_id | Poison message tracking |

### 20.2 Structured Logs

| Event | Fields |
|-------|--------|
| Ingestion | `tenant_id`, `event_id`, `source_id`, `latency_ms`, `detection_status` |
| Detection | `tenant_id`, `event_id`, `rule_id`, `matched`, `duration_ms` |
| Outbox | `tenant_id`, `outbox_id`, `status`, `worker_id`, `retry_count` |
| Replay | `tenant_id`, `event_id`, `replay_id`, `integrity_ok` |

### 20.3 Traces (Proposed — OpenTelemetry)

| Span | Attributes |
|------|------------|
| `event.ingest` | `tenant_id`, `event_id`, `source_id`, `detection_status` |
| `detection.evaluate` | `tenant_id`, `event_id`, `rule_count`, `matched_count` |
| `outbox.publish` | `tenant_id`, `outbox_id`, `topic`, `partition` |
| `consumer.process` | `tenant_id`, `outbox_id`, `handler`, `duration_ms` |

---

## 21. Implementation Status Summary

| Capability | Status | Evidence |
|------------|--------|----------|
| Collector HTTP v1 ingestion | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py`, `test_collector_http_contract.py`, `test_event_ingestion.py` |
| Ed25519 signature verification | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:87-94` |
| Canonical event schema | **IMPLEMENTED AND VERIFIED** | `backend/events/canonical.py`, `test_canonical_events.py` |
| Event normalization | **IMPLEMENTED AND VERIFIED** | `backend/events/contracts.py:normalize_source_payload` |
| Raw evidence preservation (relational) | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:312-317`, migration v4 |
| Idempotency | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:209-236` |
| Transactional outbox enqueue | **IMPLEMENTED AND VERIFIED** | `backend/events/handoff.py:147-180`, `test_outbox.py` |
| Sync detection in ingestion TX | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:349-353`, `backend/detections/service.py` |
| Event replay with integrity check | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:464-525` |
| Kafka/Redpanda adapter | **IMPLEMENTED, NOT WIRED** | `backend/events/kafka_bus.py`, `test_infrastructure_adapters.py` (skipped) |
| Outbox publisher to broker | **DESIGNED, NOT IMPLEMENTED** | `handoff.py` repo only; no publisher process |
| Async detection consumers | **DESIGNED, NOT IMPLEMENTED** | `handoff.py` protocol; no consumer deployment |
| At-least-once delivery | **ARCHITECTURE CONTRACT** | Not verified in production |
| Retry/backoff/DLQ | **PARTIALLY IMPLEMENTED** | Local worker only; production consumer not deployed |
| Schema evolution | **DESIGNED** | Version fields present; process not exercised |
| Cross-plane tenant isolation | **ARCHITECTURE REQUIREMENT** | Baseline v1.0 H-06; not verified |

---

## 22. Open Decisions Blocking Event Processing

| Decision | Impact | Status |
|----------|--------|--------|
| ADR-005: Canonical external schema mapping | Collector v2, source onboarding, normalization | **OPEN** |
| ADR-009: Broker/stream semantics | Topic design, partitioning, consumer groups, ordering | **OPEN** |
| ADR-015: Ordering/replay/state recovery | Replay semantics, consumer offset management | **OPEN** |
| PO-06: Evidence authority/retention/hold | Raw evidence lifecycle, object storage | **OPEN** |
| PO-07: Per-tenant encryption/keys | Evidence encryption, key hierarchy | **OPEN** |

---

## 23. References

- [Architecture Baseline v1.0](../final-architecture-approval.md) — §3.1, §5.2, §6.2, §7, §8
- [Overall Technical Architecture Blueprint](../phase-2/overall-technical-architecture.md) — §3.1, §3.2, §3.3, §6.2
- [Collector HTTP v1 Contract](../../contracts/collector-http-v1.md)
- [Collector HTTP v2 Candidate](../../contracts/collector-http-v2-candidate.md)
- [Security Event Contract](../../contracts/security-event-v1.md)
- [Cryptographic Security Policy](../cryptographic-security-policy.md)
- [Event Processing Architecture](../../event-processing-architecture.md)
- [Phase 3.4 ADR Backlog](../phase-3.4-architecture-decision-backlog.md) — ADR-005, ADR-009, ADR-015
- Backend implementation: `backend/events/` (api.py, service.py, canonical.py, contracts.py, handoff.py, kafka_bus.py, storage.py, workloads.py)
- Tests: `tests/test_event_ingestion.py`, `tests/test_collector_http_contract.py`, `tests/test_canonical_events.py`, `tests/test_outbox.py`, `tests/test_event_pipeline_e2e.py`, `tests/test_infrastructure_adapters.py`