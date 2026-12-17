# SENTINEL AI — Phase 2.2: Data and Evidence Architecture

**Phase:** 2.2.6 — Data and Evidence Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Covers SQLite and PostgreSQL roles, relational data, event storage, object storage, evidence references, immutable raw evidence, search projections, cache boundaries, data classification, tenant isolation, retention, deletion, legal hold, data residency, encryption, key ownership, backup, restore, data migration, evidence integrity, and auditability. Does not invent retention durations, residency commitments, or deletion guarantees. Records unresolved choices as product-owner decisions.

---

## 1. Data Architecture Principles

| Principle | Enforcement |
|-----------|-------------|
| **Single authoritative owner** | Each data class has one owning domain; consumers use read contracts |
| **Tenant isolation at every layer** | `tenant_id` leading partition; enforced at API, DB, broker, search, object, backup, operator |
| **Immutable evidence** | Raw payloads and audit logs are append-only; triggers prevent UPDATE/DELETE |
| **Derived projections are rebuildable** | Search indexes, analytics views are derived from authoritative records |
| **Schema evolution via migration** | Ordered, transactional migrations (v1-v10); backward compatibility for replay |
| **No retention/deletion without PO decision** | PO-06/07 required before production evidence lifecycle |

---

## 2. Relational Database: SQLite and PostgreSQL Roles

### 2.1 Current Implementation

| Aspect | SQLite (Default) | PostgreSQL (Opt-in) |
|--------|------------------|---------------------|
| **Use Case** | Local development, testing, single-node pilot | Multi-instance production, HA, horizontal scaling |
| **Connection** | `sqlite3` stdlib; file-based | `psycopg` pool; `backend/database/postgres.py` |
| **Migration** | Same migration registry (v1-v10) | Same migrations via `_migrate_postgresql` |
| **Dialect Differences** | Triggers for append-only; no FK enforcement by default | FK enforced; PL/pgSQL triggers for finding status guard |
| **Current Migration Version** | v10 (grant-based finding trigger) | v10 |
| **Backup** | File copy + `.backup` files (verified) | `pg_dump` / `pg_basebackup` (not tested) |

### 2.2 Migration Registry (backend/database/migrations.py)

| Version | Description | Key Tables Added |
|---------|-------------|------------------|
| v1 | Core: tenants, users, memberships, roles, permissions, assets, audit | `tenants`, `users`, `tenant_memberships`, `roles`, `permissions`, `role_permissions`, `membership_roles`, `assets`, `asset_identifiers`, `asset_tags`, `asset_relationships`, `audit_events` |
| v2 | Identity: providers, external identities, groups, grants, sessions | `provider_connections`, `external_identities`, `provider_groups`, `provider_group_memberships`, `membership_role_grants`, `auth_sessions`, `identity_audit_events` |
| v3 | Provider config hardening | `provider_connections.audience`, `bootstrap_subject`, triggers |
| v4 | Event ingestion: workloads, keys, nonces, raw payloads, security events | `event_workloads`, `event_workload_keys`, `event_workload_nonces`, `raw_event_payloads`, `security_events` |
| v5 | Detection alerts | `detection_alerts`, `detection_alert_transitions` |
| v6 | Event outbox | `event_outbox`, `event_outbox_history` |
| v7 | Findings | `findings`, `finding_transitions` |
| v8 | Alert-finding links + finding permissions | `detection_alert_findings`, `findings:read/manage` perms |
| v9 | Finding status guard (transition + audit required) | `findings.status_changed_at`, triggers |
| v10 | Grant-based finding authorization | Updated trigger uses `membership_role_grants` |

### 2.3 Production Readiness Gap

| Requirement | SQLite | PostgreSQL |
|-------------|--------|------------|
| **Connection pooling** | N/A (file) | Implemented in `postgres.py` |
| **Read replicas** | No | Supported via connection config |
| **Point-in-time recovery** | No | WAL archiving (not configured) |
| **Cross-region replication** | No | Logical/physical replication (not configured) |
| **Automated failover** | No | Requires external orchestrator (Patroni, etc.) |

**Decision Gate:** PO-02/04/11 must be resolved before PostgreSQL production topology selection.

---

## 3. Relational Data Ownership Map

| Table Group | Authoritative Owner | Read Contract | Consumers |
|-------------|---------------------|---------------|-----------|
| `tenants`, `users`, `tenant_memberships`, `roles`, `permissions`, `role_permissions`, `membership_role_grants` | PS-01 | PS-01 (self) | All domains |
| `provider_connections`, `external_identities`, `provider_groups`, `provider_group_*`, `auth_sessions`, `identity_audit_events` | PS-01 | PS-01 | PS-03, AD-05 |
| `assets`, `asset_identifiers`, `asset_tags`, `asset_relationships`, `asset_relationship_types`, `asset_types` | AD-02 | PS-02 | AD-04, AD-05, AD-06, AD-07, AD-08, AD-09, AD-10, AD-11, AD-12, AD-13, AD-14, AD-15, AD-16, AD-17, AD-18, AD-19 |
| `event_workloads`, `event_workload_keys`, `event_workload_nonces` | PS-03/PS-04 | PS-04 | AD-12 |
| `raw_event_payloads` | PS-04 (subject to PO-06) | PS-04 | AD-12, AD-15, PS-09 |
| `security_events` (raw_observation + normalized) | AD-12 | PS-05 (projection) | AD-12, AD-13, AD-14, AD-15, PS-09 |
| `detection_alerts`, `detection_alert_transitions` | AD-12 | AD-12 | AD-15, AD-18 |
| `findings`, `finding_transitions` | AD-12/AD-13 (per finding_type) | AD-12/AD-13 | AD-15, AD-18 |
| `detection_alert_findings` | AD-12 | AD-12 | AD-15 |
| `event_outbox`, `event_outbox_history` | PS-04 | PS-04 | Consumers |
| `audit_events` | PS-08 | PS-08 | All domains, XC-03/IPSA |

**Rule:** No domain writes to another domain's authoritative tables. Cross-domain access via read contracts or versioned events.

---

## 4. Event Storage

### 4.1 Security Events Table (Migration v4)

```sql
security_events(
    tenant_id, event_id, ingestion_id, record_kind,  -- 'raw_observation' | 'normalized'
    workload_id, source_id, source_instance_id, source_product, source_product_version, connector_id,
    source_event_id, idempotency_key,
    event_time, time_quality,  -- 'source' | 'unknown' | 'unavailable' | 'skewed'
    observed_at, ingested_at, correlation_id,
    schema_version,  -- CHECK = '1.0.0'
    normalizer_version,
    original_source_json, provenance_json,
    retention_class,
    payload_json,  -- NULL for raw_observation; JSON for normalized
    raw_payload_ref,  -- evidence_id from raw_event_payloads
    content_sha256,  -- SHA-256 of payload_json (normalized) or original_source_json (raw)
    PK(tenant_id, event_id), UNIQUE(event_id),
    UNIQUE(tenant_id, ingestion_id, record_kind),
    UNIQUE(tenant_id, source_id, source_instance_id, idempotency_key, record_kind),
    FK(tenant_id, workload_id) REFERENCES event_workloads,
    FK(tenant_id, raw_payload_ref) REFERENCES raw_event_payloads,
    CHECK(record_kind='raw_observation' AND payload_json IS NULL
          OR record_kind='normalized' AND payload_json IS NOT NULL)
)
```

**Indexes:**
- `idx_security_events_tenant_time` (tenant_id, event_time, event_id)
- `idx_security_events_tenant_ingested` (tenant_id, ingested_at, event_id)
- `idx_security_events_tenant_source` (tenant_id, source_id, source_instance_id, ingested_at)

**Triggers:** `security_events_no_update`, `security_events_no_delete` (append-only)

### 4.2 Event Lifecycle

| Stage | Record Kind | Persistence | Authority |
|-------|-------------|-------------|-----------|
| **Ingestion** | `raw_observation` | Raw bytes → `raw_event_payloads`; metadata → `security_events` | PS-04 |
| **Normalization** | `normalized` | Canonical JSON → `security_events.payload_json` | PS-04/AD-12 |
| **Detection** | — | Alerts/findings in separate tables | AD-12/AD-13 |
| **Projection** | — | OpenSearch documents | PS-05 (derived) |
| **Replay** | Read-only | Re-read `raw_event_payloads` + re-normalize | AD-12 |
| **Retention** | Per `retention_class` | PO-06 decision required | PS-11/AD-12 |

---

## 5. Object Storage (Target — Not Implemented)

### 5.1 Requirements (PO-06, PO-07, ADR-008, ADR-011, ADR-012)

| Requirement | Design Direction |
|-------------|------------------|
| **Large payload offload** | Payloads >1MB → object store; relational keeps metadata + digest |
| **WORM/Immutability** | S3 Object Lock / MinIO governance mode / Azure immutable blob |
| **Per-tenant isolation** | Bucket per tenant OR prefix + IAM policy per tenant |
| **Encryption** | Envelope encryption with per-tenant data keys (PO-07) |
| **Retention/Deletion** | Per-class policies; legal hold overrides; PO-06 |
| **Integrity Verification** | SHA-256 on write; periodic verification scans; independent anchoring |
| **Backup/Restore** | Cross-region replication; point-in-time restore per tenant |

### 5.2 Evidence Reference Contract (docs/contracts/evidence-reference-v1.md)

```json
{
  "evidence_id": "evd_<uuid>",
  "tenant_id": "tnt_<uuid>",
  "storage_class": "relational" | "object",
  "location": "raw_event_payloads" | "s3://bucket/tenant/prefix/evd_<uuid>",
  "digest_sha256": "<64 hex chars>",
  "size_bytes": 12345,
  "collected_at": "2026-12-06T10:30:00Z",
  "retention_class": "security_telemetry_default",
  "legal_hold": false
}
```

**Current State:** Only `relational` storage class implemented. `object` class requires PO-06/07.

---

## 6. Search Projections (PS-05)

### 6.1 OpenSearch Adapter (backend/events/storage.py)

```python
class OpenSearchEventProjection:
    def __init__(self, client: opensearchpy.OpenSearch, index_prefix: str = "sentinel-events"):
        self.client = client
        self.index_prefix = index_prefix
    
    def index_event(self, event: CanonicalSecurityEvent) -> None:
        # Index normalized event with tenant_id filter
    
    def search(self, tenant_id: str, query: dict, size: int, from_: int) -> dict:
        # Enforce tenant_id in query; return hits
    
    def rebuild_tenant(self, tenant_id: str, batch_size: int = 1000) -> None:
        # Full rebuild from relational security_events
```

### 6.2 Projection Properties

| Property | Implementation |
|----------|----------------|
| **Non-authoritative** | Search never determines event existence; relational is source of truth |
| **Tenant filter enforced** | Every query adds `term: {tenant_id: ...}`; index alias per tenant |
| **Rebuildable** | `rebuild_tenant` reads from `security_events` and re-indexes |
| **Retention reconciled** | Index retention ≤ relational retention; delete-by-query on expiry |
| **Schema** | Maps `CanonicalSecurityEvent` fields; `raw_source_payload` excluded |

**Current Gap:** Cluster roles, snapshot controls, DLS, rebuild operations not verified.

---

## 7. Cache Boundaries

| Cache | Scope | Invalidation | Tenant Isolation |
|-------|-------|--------------|------------------|
| **JWKS** | In-memory (process) | TTL 5 min; max 512 entries | Per-provider (includes tenant via provider_connection_id) |
| **Permission Resolution** | None (query per request) | N/A | Per-request via principal |
| **Asset Context** | None (query per request) | N/A | Per-request via tenant_id |
| **Detection Rules** | In-memory (process) | Restart on content change | Global (same rules for all tenants) |
| **OpenSearch Client** | Connection pool | N/A | Tenant filter at query time |

**No distributed cache** (Redis, etc.) currently implemented. Cache boundaries are process-local.

---

## 8. Data Classification

### 8.1 Classification Levels (Candidate — Requires PO-05)

| Class | Description | Examples | Handling |
|-------|-------------|----------|----------|
| **Public** | No sensitivity | Documentation, public threat intel | Standard |
| **Internal** | Operational metadata | Asset names, event counts, rule IDs | Tenant-isolated |
| **Confidential** | Security telemetry | Raw events, normalized events, findings | Encrypted at rest; tenant keys (PO-07) |
| **Restricted** | PII, credentials, evidence | User emails, IPs, hostnames, raw payloads | Envelope encryption; legal hold; access logging |
| **Highly Restricted** | Malware samples, forensic images | AD-16 artifacts | Isolated storage; air-gapped analysis (AD-16) |

**Current State:** No classification enforcement implemented. All data treated as `Confidential` by default in relational storage.

---

## 9. Tenant Isolation (Per Baseline v1.0 H-06)

| Plane | Mechanism | Verified |
|-------|-----------|----------|
| **Relational DB** | `tenant_id` leading column; all queries scoped; FKs include tenant | ✅ Code convention |
| **Broker** | Per-tenant topics or ACLs | 🟡 Adapter only |
| **Search** | Per-tenant index alias + DLS | 🟡 Adapter only |
| **Object Evidence** | Per-tenant bucket/prefix + IAM | 🟡 Not implemented |
| **Key Management** | Per-tenant key hierarchy | 🟡 PS-12 foundation only |
| **Audit/Logging** | Per-tenant tables; centralized sink with tenant labels | ✅ Relational |
| **Backup/Recovery** | Per-tenant backup sets; restore validates tenant | 🟡 Not implemented |
| **Operator Access** | JIT per tenant; break-glass per tenant | 🟡 OP-07 design only |

---

## 10. Retention, Deletion, Legal Hold

### 10.1 Current State

| Data Class | Retention | Deletion | Legal Hold |
|------------|-----------|----------|------------|
| `raw_event_payloads` | `retention_class` column (default: `security_telemetry_default`) | Not implemented | `legal_hold` column (0/1) |
| `security_events` | `retention_class` column | Not implemented | Via `raw_event_payloads.legal_hold` |
| `detection_alerts` | None | Not implemented | Not implemented |
| `findings` | `retention_json` column (flexible) | Not implemented | Not implemented |
| `audit_events` | None | Not implemented (append-only) | Not implemented |

### 10.2 Required Decisions (PO-06, PO-07)

| Decision | Impact |
|----------|--------|
| **Retention Classes** | Define classes (e.g., `security_telemetry_default: 1yr`, `evidence_high: 7yr`, `malware_sample: 90d`) |
| **Deletion Process** | Soft delete → hard delete after grace period; reconciliation across relational, search, object |
| **Legal Hold** | Propagate to all planes (relational, search, object, backup); prevent deletion |
| **Export/Production** | Scoped export with chain of custody; PO-06 authority |
| **Cross-plane Reconciliation** | Deletion in relational triggers search delete-by-query, object delete, backup exclusion |

**No retention durations, deletion guarantees, or residency commitments are invented here.** All await PO-06/07.

---

## 11. Data Residency (PO-05 — OPEN)

| Requirement | Design Direction |
|-------------|------------------|
| **Per-tenant region** | Tenant metadata includes `region`; all data planes deployed in region |
| **Cross-region replication** | Async replication for DR only; primary region authoritative |
| **Sovereignty** | No data leaves tenant's approved region without explicit consent |
| **Support Access** | Operator access from approved regions only (OP-07) |

**Current State:** No region concept in data model. Single SQLite file / PostgreSQL instance.

---

## 12. Encryption and Key Ownership

### 12.1 Current Encryption

| Layer | Algorithm | Key Management |
|-------|-----------|----------------|
| **TLS** | TLS 1.2/1.3 (edge) | Certificates (not managed by app) |
| **Relational Data** | None (plaintext in SQLite/PostgreSQL) | N/A |
| **Raw Payloads** | None (plaintext BLOB) | N/A |
| **Workload Keys** | Ed25519 (signing only) | Stored as raw public keys in `event_workload_keys` |
| **Session Tokens** | SHA-256 hash (storage) | `token_hash` in `auth_sessions` |
| **Audit** | None | N/A |

### 12.2 Target Encryption (PO-07, ADR-012, Cryptographic Security Policy)

| Data Class | Encryption | Key Hierarchy |
|------------|------------|---------------|
| **Relational (Confidential+)** | Transparent (TDE) + column-level envelope | Per-tenant data keys → master key (KMS/HSM) |
| **Object Evidence** | Envelope (AES-256-GCM) | Per-tenant data keys → master key (KMS/HSM) |
| **Search Index** | At-rest (OpenSearch) + envelope for restricted fields | Per-tenant data keys |
| **Backup** | Envelope (AES-256-GCM) | Per-tenant backup keys → master key |
| **Workload Signing** | Ed25519 (unchanged) | PS-12 key service |
| **Service-to-Service** | Ed25519 / Hybrid PQ (future) | PS-12 key service |

**Key Ownership Models (PO-07 Candidate):**
1. **Service-managed shared keys** — Simplest; larger blast radius
2. **Per-tenant envelope keys** — Tenant-scoped data keys; service manages master
3. **Customer-managed KMS/HSM** — Customer controls master; SENTINEL uses data keys
4. **Customer-held keys** — Customer encrypts/decrypts; SENTINEL never sees plaintext
5. **Split by region/class** — Hybrid model

---

## 13. Backup and Restore

### 13.1 Current State

| Aspect | SQLite | PostgreSQL |
|--------|--------|------------|
| **Backup Method** | File copy (`.backup` files verified pre-migration) | Not implemented |
| **Verification** | `PRAGMA integrity_check` pre/post migration | Not implemented |
| **Point-in-Time** | No | WAL archiving (not configured) |
| **Cross-Region** | Manual file copy | Not configured |
| **Tenant-Level Restore** | Not supported (whole DB) | Not supported |

### 13.2 Target (PS-11, OP-04)

| Requirement | Design |
|-------------|--------|
| **Per-Tenant Backup** | Logical backup per tenant (SELECT ... WHERE tenant_id) OR physical with tenant filtering on restore |
| **Restore Validation** | Integrity check + row count + sample data verification |
| **Restore Quarantine** | Restored tenant isolated; verification before production cutover |
| **Cross-Tenant Safety** | Restore never writes to other tenant's partition |
| **RPO/RTO** | PO-11 decision required |
| **DR Exercise** | Quarterly restore test per tenant (OP-04) |

---

## 14. Data Migration

### 14.1 Migration Framework (Implemented)

- **Ordered, transactional** — Each migration runs in single transaction
- **Verified Backups** — Pre-migration snapshot + integrity check (SQLite)
- **Rollback** — Restore from `.backup` file (SQLite); `pg_restore` (PostgreSQL)
- **Idempotent** — `schema_migrations` table tracks applied versions
- **Dialect-Aware** — Separate PL/pgSQL triggers for PostgreSQL (v9, v10)

### 14.2 Migration Safety Rules

| Rule | Enforcement |
|------|-------------|
| **No data loss** | Migrations only ADD tables/columns; never DROP without PO approval |
| **Backward Compatible** | New columns nullable or with defaults; old code works |
| **Replay Safe** | Schema version in events; normalizer version check on replay |
| **Tenant Isolation** | Migrations run per-tenant (SQLite) or globally with tenant predicates |

---

## 15. Evidence Integrity and Auditability

### 15.1 Integrity Guarantees

| Evidence Type | Integrity Mechanism |
|---------------|---------------------|
| **Raw Payload** | SHA-256 stored in `raw_event_payloads.sha256`; verified on replay |
| **Normalized Event** | `content_sha256` in `security_events`; matches `payload_json` |
| **Canonical Event (Outbox)** | JSON serialized deterministically; `canonical_event_json` in outbox |
| **Audit Events** | Append-only triggers; `audit_events_no_update/no_delete` |
| **Finding Transitions** | Trigger `finding_status_guard` requires matching transition + audit |
| **Outbox History** | Append-only; `event_outbox_history_no_update/no_delete` |

### 15.2 Independent Anchoring (ADR-012 — OPEN)

| Requirement | Design Direction |
|-------------|------------------|
| **Tamper-Evident Log** | Periodic Merkle root of audit events → external anchor (blockchain, KSI, cloud notarization) |
| **Verification Receipt** | `cryptographic-verification-receipt-v1.md` contract for proof of inclusion |
| **Frequency** | Configurable (e.g., every 1000 events or hourly) |
| **Tenant Scoping** | Per-tenant Merkle tree; anchor includes tenant_id |

**Not Implemented:** Awaits ADR-012 and PO-06/07.

---

## 16. Implementation Status Summary

| Capability | Status | Evidence |
|------------|--------|----------|
| SQLite default persistence | **IMPLEMENTED AND VERIFIED** | `backend/database/connection.py`, `migrations.py`, `sentinel.db` |
| PostgreSQL adapter | **IMPLEMENTED, NOT FULLY VERIFIED** | `backend/database/postgres.py`, `_migrate_postgresql`; 8 tests skipped |
| Migration registry v1-v10 | **IMPLEMENTED AND VERIFIED** | `backend/database/migrations.py`, `test_migrations.py` |
| Asset/entity relational model | **IMPLEMENTED AND VERIFIED** | `backend/assets/`, migration v1 |
| Identity/authorization model | **IMPLEMENTED AND VERIFIED** | Migration v2, `backend/identity/auth.py` |
| Event ingestion tables | **IMPLEMENTED AND VERIFIED** | Migration v4, `backend/events/service.py` |
| Detection alert tables | **IMPLEMENTED AND VERIFIED** | Migration v5, `backend/detections/service.py` |
| Event outbox tables | **IMPLEMENTED AND VERIFIED** | Migration v6, `backend/events/handoff.py`, `test_outbox.py` |
| Findings tables | **IMPLEMENTED AND VERIFIED** | Migration v7/v8, `backend/findings/service.py`, `test_finding_repository.py` |
| Finding status guard | **IMPLEMENTED AND VERIFIED** | Migration v9/v10, triggers |
| Raw evidence preservation (relational) | **IMPLEMENTED AND VERIFIED** | `raw_event_payloads`, replay integrity check |
| Object/WORM evidence store | **ARCHITECTURE REQUIREMENT** | PO-06/07, ADR-008/011/012 pending |
| Search projection (OpenSearch) | **IMPLEMENTED ADAPTER, NOT INTEGRATED** | `backend/events/storage.py`, `test_infrastructure_adapters.py` (skipped) |
| Data classification enforcement | **NOT IMPLEMENTED** | PO-05 pending |
| Retention/deletion/legal hold | **PARTIAL (columns only)** | PO-06/07 pending |
| Encryption at rest | **NOT IMPLEMENTED** | PO-07, ADR-012 pending |
| Per-tenant backup/restore | **NOT IMPLEMENTED** | OP-04, PO-11 pending |
| Cross-plane tenant isolation | **ARCHITECTURE REQUIREMENT** | Baseline v1.0 H-06; relational only verified |

---

## 17. Open Decisions Blocking Data/Evidence Architecture

| Decision | Impact | Status |
|----------|--------|--------|
| PO-05: Data classification & residency | Region selection, sovereignty, classification enforcement | **OPEN** |
| PO-06: Evidence authority, retention, deletion, legal hold | Object storage, lifecycle, hold, export authority | **OPEN** |
| PO-07: Per-tenant encryption & key ownership | KMS design, envelope encryption, key hierarchy | **OPEN** |
| PO-11: SLO, RPO, RTO, support | Backup frequency, DR investment, restore testing | **OPEN** |
| ADR-008: Evidence object storage | Object store selection, WORM, API | **OPEN** |
| ADR-011: Key lifecycle | Rotation, compromise, recovery, import/export | **OPEN** |
| ADR-012: Recovery & anchoring | Backup/restore, tamper-evident anchoring, verification receipts | **OPEN** |
| ADR-016/017: Telemetry/SLO, Operational controls | Monitoring, alerting, capacity, quotas | **OPEN** |

---

## 18. References

- [Architecture Baseline v1.0](../final-architecture-approval.md) — §5, §7, §8, H-06
- [Overall Technical Architecture Blueprint](../phase-2/overall-technical-architecture.md) — §3.1, §3.3, §7, §8, §9
- [Canonical Capability Registry](../canonical-capability-registry.md) — AD-02, PS-02, PS-04, PS-05, PS-08, PS-11, PS-12
- [Product Owner Decision Register](../product-owner-decision-register.md) — PO-05, PO-06, PO-07, PO-11
- [Cryptographic Security Policy](../cryptographic-security-policy.md)
- [Cryptographic Agility and PQC](../cryptographic-agility-and-pqc.md)
- [Phase 3.4 ADR Backlog](../phase-3.4-architecture-decision-backlog.md) — ADR-008, ADR-011, ADR-012, ADR-016, ADR-017
- [Evidence Reference Contract](../../contracts/evidence-reference-v1.md)
- [Audit Record Contract](../../contracts/audit-record-v1.md)
- [Cryptographic Verification Receipt Contract](../../contracts/cryptographic-verification-receipt-v1.md)
- Backend implementation: `backend/database/`, `backend/events/`, `backend/assets/`, `backend/findings/`, `backend/audit/`
- Tests: `tests/test_migrations.py`, `tests/test_event_ingestion.py`, `tests/test_outbox.py`, `tests/test_finding_repository.py`, `tests/test_infrastructure_adapters.py`, `tests/test_postgres_infrastructure.py` (skipped)