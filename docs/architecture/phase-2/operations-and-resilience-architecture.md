# SENTINEL AI — Phase 2.2: Operations and Resilience Architecture

**Phase:** 2.2.12 — Operations and Resilience Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Covers availability, reliability, durability, disaster recovery, backup, capacity, scaling, observability, alerting, incident response, runbooks, chaos engineering, SLO/SLI definitions, error budgets, deployment safety, rollback, blue/green/canary, feature flags, configuration management, secret management, dependency management, supply chain, and runbook automation. Does not claim production readiness or verified SLOs.

---

## 1. Operations Principles (Per Baseline v1.0)

| Principle | Enforcement |
|-----------|-------------|
| **Resilience by Design** | Modular monolith with isolated failure domains (ADR-003) |
| **Observability First** | Logs, metrics, traces for every capability; ADR-016, ADR-017 pending |
| **Graceful Degradation** | Core ingestion/detection continues when AI, enrichment, search unavailable |
| **Tenant Isolation in Operations** | Failures do not cascade across tenants; per-tenant SLOs |
| **Automated Recovery** | Self-healing where safe; human-in-the-loop for data-affecting actions |
| **Runbook-Driven** | Every alert maps to runbook; every runbook tested |
| **Change Safety** | Canary, feature flags, rollback < 5 min; no unreviewed changes |
| **Supply Chain Integrity** | SBOM, provenance, dependency scanning (ADR-010) |

---

## 2. Service Level Objectives (Target — ADR-016, ADR-017 Pending)

### 2.1 Core SLOs (Per Tenant)

| SLI | Target | Measurement Window | Error Budget Policy |
|-----|--------|-------------------|---------------------|
| **Event Ingestion Availability** | 99.95% | 30 days | Freeze non-critical changes at 50% burn |
| **Event Ingestion Latency (P99)** | < 500 ms | 30 days | Alert at 80% budget |
| **Event Durability (Acked)** | 99.999% | 30 days | Zero tolerance; immediate response |
| **Detection Evaluation Latency (P99)** | < 2 s | 30 days | Alert at 80% budget |
| **Alert Delivery (P99)** | < 30 s | 30 days | Alert at 80% budget |
| **API Availability (Read)** | 99.9% | 30 days | Standard |
| **API Availability (Write)** | 99.95% | 30 days | Standard |
| **AI Investigation Availability** | 99.5% | 30 days | Degraded mode acceptable |
| **Search Availability** | 99.5% | 30 days | Degraded mode acceptable |
| **Evidence Retrieval Availability** | 99.9% | 30 days | Standard |

### 2.2 SLO Hierarchy

```
Platform SLOs (Aggregate)
├── Tenant SLOs (Per tenant, weighted by tier)
│   ├── Ingestion Pipeline SLO
│   ├── Detection Pipeline SLO
│   ├── Alerting Pipeline SLO
│   ├── API Gateway SLO
│   ├── AI Gateway SLO
│   ├── Search SLO
│   └── Evidence SLO
└── Dependency SLOs (Kafka, DB, Search, KMS, Providers)
```

### 2.3 Error Budget Consumption

| Burn Rate | Action |
|-----------|--------|
| **< 1x** | Normal; continue releases |
| **1x - 2x** | Alert on-call; pause non-critical deployments |
| **2x - 10x** | Page on-call; freeze all deployments; incident response |
| **> 10x** | SEV-1; all hands; stakeholder notification |

---

## 3. Availability Architecture

### 3.1 Failure Domains (Modular Monolith)

| Domain | Components | Failure Mode | Mitigation |
|--------|------------|--------------|------------|
| **Ingestion** | API (ingest), Kafka, DB write | Request failure, backpressure | Circuit breaker, retry, DLQ |
| **Detection** | Consumer, rules engine, DB read/write | Delayed alerts, missed detections | Horizontal scaling, replay |
| **Enrichment** | Consumer, TI providers, DB write | Stale enrichment | Async, timeout, fallback cache |
| **Alerting** | Consumer, notification dispatch | Missed pages, delayed alerts | Multi-channel, escalation |
| **API Gateway** | FastAPI routers, auth, RBAC | Request failure | Stateless, horizontal scale |
| **AI Gateway** | PS-09, provider APIs | Investigation unavailable | Degraded mode, manual path |
| **Search** | OpenSearch, sync consumers | Query failure | Fallback to DB, read-only |
| **Evidence** | Object store, DB metadata | Retrieval failure | Multi-region replication |

### 3.2 Graceful Degradation Matrix

| Component Down | Ingestion | Detection | Alerting | API Read | API Write | AI Invest | Search | Evidence |
|----------------|-----------|-----------|----------|----------|-----------|-----------|--------|----------|
| **Kafka** | ❌ Queue local | ❌ | ❌ | ✅ | ⚠️ Async | ✅ | ⚠️ Sync lag | ✅ |
| **PostgreSQL** | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Redis** | ✅ | ✅ | ✅ | ⚠️ No cache | ⚠️ No cache | ✅ | ✅ | ✅ |
| **OpenSearch** | ✅ | ✅ | ✅ | ✅ | ✅ | ⚠️ No context | ❌ | ✅ |
| **Object Store** | ✅ | ✅ | ✅ | ✅ | ✅ | ⚠️ No raw | ✅ | ❌ |
| **AI Provider** | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ |
| **TI Provider** | ✅ | ⚠️ No enrich | ✅ | ✅ | ✅ | ⚠️ No context | ✅ | ✅ |
| **KMS** | ✅ | ✅ | ✅ | ❌* | ❌* | ❌ | ❌* | ❌* |

*If data encryption enabled (PO-07). Current baseline: plaintext.

---

## 4. Reliability Patterns

### 4.1 Ingestion Path Reliability

```mermaid
flowchart TD
    A[Collector] --> B[API: POST /events]
    B --> C{Validate\nSignature + Schema}
    C -->|Fail| D[4xx + Audit]
    C -->|Pass| E[Write to Outbox Table\n+ Kafka in same TX]
    E --> F[Kafka ACK]
    F --> G[202 Accepted\n+ event_id]
    G --> H[Collector retries on 5xx/timeout]
    
    style E fill:#e8f5e9
    style F fill:#e8f5e9
```

**Guarantees:**
- **At-least-once delivery** (collector retries + idempotency key)
- **Transactional outbox** ensures Kafka publish atomic with DB write
- **Durability**: Event persisted before 202 response

### 4.2 Consumer Reliability (Detection, Enrichment, Alerting)

| Pattern | Implementation |
|---------|----------------|
| **Exactly-Once Processing** | Idempotency key per event; consumer tracks processed keys in DB |
| **Checkpointing** | Kafka consumer group offsets committed after DB transaction |
| **Dead Letter Queue** | Failed events → `kafka_dlq` topic after 3 retries + backoff |
| **Replay Capability** | `replay_consumer` tool reprocesses from offset; idempotent |
| **Backpressure** | Consumer lag metric → auto-scale consumers (K8s HPA) |
| **Poison Pill Handling** | Schema validation before processing; invalid → DLQ immediately |

### 4.3 Database Resilience

| Concern | Mitigation |
|---------|------------|
| **Connection Pool Exhaustion** | Pool sizing; queue timeout; reject new work gracefully |
| **Long-Running Queries** | Statement timeout (5s default); read replicas for analytics |
| **Migration Safety** | Expand-contract pattern; backward-compatible; rollback tested |
| **Backup/Restore** | Point-in-time recovery (PostgreSQL WAL); tested quarterly |
| **Multi-AZ** | Synchronous replica for HA; async for DR |

---

## 5. Durability and Disaster Recovery

### 5.1 Durability Guarantees

| Data | Durability Target | Mechanism |
|------|-------------------|-----------|
| **Security Events** | 99.999% (acked) | Transactional outbox + Kafka replication factor 3 |
| **Canonical Events** | 99.999% | PostgreSQL synchronous replication |
| **Raw Evidence** | 99.999% | Object store multi-AZ + DB metadata sync |
| **Findings/Alerts** | 99.99% | PostgreSQL synchronous replication |
| **Audit Logs** | 99.999% | Append-only table + WAL + object store archive |
| **AI Investigations** | 99.9% | PostgreSQL + provider replay capability |
| **Configuration** | 99.99% | GitOps + DB + etcd/consul |

### 5.2 Recovery Point/Time Objectives (Target — PO-06, ADR-012)

| Tier | RPO | RTO | Scope |
|------|-----|-----|-------|
| **Critical (Events, Findings, Audit)** | 0 (sync replication) | < 15 min | Primary region failover |
| **Standard (Enrichment, Search Index, AI)** | < 5 min | < 1 hour | Rebuild from source |
| **Archive (Raw Evidence, Backups)** | < 24 hours | < 4 hours | Cross-region restore |

### 5.3 Disaster Recovery Architecture

```
Primary Region (Active)          DR Region (Warm Standby)
┌─────────────────────────┐      ┌─────────────────────────┐
│ Kafka (RF=3)            │ ──▶  │ Kafka MirrorMaker       │
│ PostgreSQL (Sync Rep)   │ ──▶  │ PostgreSQL (Async Rep)  │
│ OpenSearch (CCR)        │ ──▶  │ OpenSearch (Follower)   │
│ Object Store (Multi-AZ) │ ──▶  │ Object Store (CRR)      │
│ Redis (Cluster)         │ ──▶  │ Redis (Replica)         │
└─────────────────────────┘      └─────────────────────────┘
                                        │
                                        ▼
                              ┌─────────────────────────┐
                              │ DNS Failover (RTO<15m)  │
                              │ Runbook: DR-001         │
                              └─────────────────────────┘
```

### 5.4 Backup Strategy (Target — PO-06, ADR-012)

| Backup Type | Frequency | Retention | Encryption | Verification |
|-------------|-----------|-----------|------------|--------------|
| **PostgreSQL PITR** | Continuous (WAL) | 30 days | TDE + backup key | Restore test weekly |
| **Object Store** | Daily incremental | 90 days | AES-256 (per-tenant) | Checksum verify |
| **OpenSearch Snapshot** | Daily | 30 days | At-rest + envelope | Restore test monthly |
| **Configuration (GitOps)** | On change | Indefinite | N/A | CI validation |
| **KMS Key Material** | On rotation | Indefinite | HSM export | Import test quarterly |

---

## 6. Capacity and Scaling

### 6.1 Scaling Dimensions

| Component | Scaling Trigger | Mechanism | Limits |
|-----------|-----------------|-----------|--------|
| **API Pods** | CPU > 70%, latency P99 > 300ms | K8s HPA (replicas) | Min 3, Max 50 |
| **Detection Consumers** | Consumer lag > 1000 | K8s HPA (replicas) | Min 2, Max 20 |
| **Enrichment Consumers** | Consumer lag > 5000 | K8s HPA (replicas) | Min 1, Max 10 |
| **Alerting Consumers** | Queue depth > 100 | K8s HPA (replicas) | Min 2, Max 10 |
| **Kafka Partitions** | Throughput > 10k/s per partition | Repartition (downtime) | 100 partitions |
| **PostgreSQL** | CPU > 80%, connections > 80% | Read replicas + vertical | 3 read replicas |
| **OpenSearch** | JVM heap > 75%, query latency | Add data nodes | 10 data nodes |
| **Redis** | Memory > 80% | Cluster add shards | 6 shards |

### 6.2 Capacity Planning (Target — ADR-016, ADR-017)

| Metric | Current Baseline | Projected (10x) | Planning Trigger |
|--------|------------------|-----------------|------------------|
| **Events/Day** | 1M | 10M | > 5M/day sustained |
| **Events/Second (Peak)** | 500 | 5,000 | > 2,000/s sustained |
| **Tenants** | 10 | 100 | > 50 tenants |
| **Rules per Tenant** | 100 | 1,000 | > 500 rules |
| **Raw Evidence/Day** | 500 GB | 5 TB | > 2 TB/day |
| **Search Index Size** | 1 TB | 10 TB | > 5 TB |
| **AI Investigations/Day** | 100 | 10,000 | > 1,000/day |

---

## 7. Observability (ADR-016, ADR-017 Pending)

### 7.1 Three Pillars Implementation Status

| Pillar | Current State | Target |
|--------|---------------|--------|
| **Logs** | Structured JSON (stdout); `structlog` | Centralized (Loki/ELK); tenant-scoped; PII scrubbing |
| **Metrics** | Prometheus client; `/metrics` endpoint | Full RED/USE per capability; tenant labels; SLO burn alerts |
| **Traces** | OpenTelemetry SDK initialized | End-to-end (collector→ingest→detect→alert); sampling 10% |

### 7.2 Key Metrics (Per Capability)

**Ingestion (PS-04):**
- `sentinel_events_ingested_total{tenant,result}` — Counter
- `sentinel_ingest_latency_seconds{tenant}` — Histogram
- `sentinel_kafka_produce_latency_seconds` — Histogram
- `sentinel_outbox_pending_gauge` — Gauge

**Detection (AD-12/AD-13):**
- `sentinel_detections_evaluated_total{tenant,rule,result}` — Counter
- `sentinel_detection_latency_seconds{tenant}` — Histogram
- `sentinel_findings_created_total{tenant,severity}` — Counter

**Alerting (AD-15):**
- `sentinel_alerts_created_total{tenant,severity}` — Counter
- `sentinel_alert_delivery_latency_seconds{tenant,channel}` — Histogram
- `sentinel_alert_delivery_failures_total{tenant,channel}` — Counter

**API (PS-01):**
- `sentinel_api_requests_total{method,path,status,tenant}` — Counter
- `sentinel_api_latency_seconds{method,path,tenant}` — Histogram
- `sentinel_auth_failures_total{tenant,reason}` — Counter

**AI (PS-09):**
- `sentinel_ai_investigations_total{tenant,model,status}` — Counter
- `sentinel_ai_latency_seconds{tenant,model}` — Histogram
- `sentinel_ai_tokens_total{tenant,model,direction}` — Counter
- `sentinel_ai_confidence_bucket{tenant}` — Histogram

**Infrastructure:**
- `sentinel_kafka_consumer_lag{topic,partition}` — Gauge
- `sentinel_db_connections_active{pool}` — Gauge
- `sentinel_db_query_latency_seconds{query_type}` — Histogram

### 7.3 Logging Standard

```json
{
  "timestamp": "2026-12-06T10:30:00.123Z",
  "level": "INFO",
  "logger": "sentinel.events.ingest",
  "message": "Event accepted",
  "tenant_id": "tnt_abc123",
  "event_id": "evt_xyz789",
  "workload_id": "wlk_def456",
  "trace_id": "00-abc123...",
  "span_id": "def456...",
  "duration_ms": 45,
  "result": "accepted"
}
```

**Required Fields:** `timestamp`, `level`, `logger`, `message`, `tenant_id`, `trace_id`, `span_id`
**PII Policy:** No raw event payloads, emails, IPs in logs (scrubbed at source)

### 7.4 Distributed Tracing

| Span | Attributes |
|------|------------|
| `ingest.http` | `http.method`, `http.route`, `http.status_code`, `tenant_id`, `event_id` |
| `ingest.kafka_produce` | `kafka.topic`, `kafka.partition`, `kafka.key` |
| `detect.evaluate` | `tenant_id`, `rule_id`, `event_id`, `result` |
| `alert.create` | `tenant_id`, `alert_id`, `severity` |
| `alert.deliver` | `tenant_id`, `alert_id`, `channel`, `result` |
| `ai.investigate` | `tenant_id`, `investigation_id`, `model`, `status` |

---

## 8. Alerting and Incident Response

### 8.1 Alert Classification

| Severity | Response Time | Escalation | Examples |
|----------|---------------|------------|----------|
| **SEV-1 (Critical)** | 5 min | Page → Manager → Director | Ingestion down, data loss, RPO breach |
| **SEV-2 (Major)** | 15 min | Page → Manager | Detection lag > 5m, alert delivery failing |
| **SEV-3 (Minor)** | 1 hour | Ticket → On-call | Search degraded, AI unavailable, non-critical latency |
| **SEV-4 (Low)** | Next business day | Ticket | Metric anomaly, capacity warning |

### 8.2 Core Alerts (Runbook-Mapped)

| Alert | Condition | Severity | Runbook |
|-------|-----------|----------|---------|
| `IngestionDown` | 0 events/5m per tenant | SEV-1 | RB-001 |
| `IngestionLatencyHigh` | P99 > 1s for 5m | SEV-2 | RB-002 |
| `KafkaConsumerLagHigh` | Lag > 10k for 10m | SEV-2 | RB-003 |
| `DetectionLagHigh` | Event-to-finding > 60s | SEV-2 | RB-004 |
| `AlertDeliveryFailing` | > 10% failure rate 5m | SEV-1 | RB-005 |
| `DatabaseUnavailable` | Connection pool exhausted | SEV-1 | RB-006 |
| `SearchUnavailable` | Query error rate > 5% | SEV-3 | RB-007 |
| `AIProviderUnavailable` | > 50% failure rate 5m | SEV-3 | RB-008 |
| `DiskSpaceCritical` | > 85% | SEV-2 | RB-009 |
| `CertificateExpiring` | < 30 days | SEV-4 | RB-010 |

### 8.3 Incident Response Process

```mermaid
flowchart TD
    A[Alert Fires] --> B[On-call Acknowledges\n< 5 min SEV-1/2]
    B --> C[Runbook Execution]
    C --> D{Root Cause Found?}
    D -->|Yes| E[Mitigation Applied]
    D -->|No| F[Escalate + War Room]
    E --> G[Verify Resolution]
    G --> H[Post-Incident Review\n< 48h]
    H --> I[Action Items → Backlog]
    F --> G
```

---

## 9. Deployment Safety

### 9.1 Deployment Pipeline

```mermaid
flowchart LR
    A[PR Merge] --> B[CI: Test + Lint + Scan]
    B --> C[Build Image\n+ SBOM]
    C --> D[Deploy to Staging]
    D --> E[Integration Tests\n+ Contract Tests]
    E --> F[Canary Deploy\n(5% traffic)]
    F --> G{Canary Health?}
    G -->|Pass| H[Progressive Rollout\n25% → 50% → 100%]
    G -->|Fail| I[Auto Rollback]
    H --> J[Post-Deploy Verification]
    J --> K[Mark Release]
```

### 9.2 Safety Gates

| Gate | Criteria | Blocking |
|------|----------|----------|
| **CI** | All tests pass; lint clean; no critical vulns | Yes |
| **Contract Tests** | Collector HTTP v1, API contracts compatible | Yes |
| **Staging Smoke** | Ingestion→Detection→Alert flow works | Yes |
| **Canary** | Error rate < baseline; latency P99 < 1.5x; no new errors | Yes |
| **Rollout** | Each step holds 10 min; metrics stable | Auto-pause on regression |
| **Rollback** | < 5 min (image rollback + DB migration down) | Manual trigger or auto on SEV-1 |

### 9.3 Database Migration Safety

| Pattern | Rule |
|---------|------|
| **Expand-Contract** | Add column → deploy code reading both → backfill → drop old |
| **Backward Compatible** | New code works with old schema; old code works with new schema |
| **No Locking Migrations** | `CONCURRENTLY` for indexes; no `ALTER TABLE` locks > 1s |
| **Rollback Tested** | Down migration verified in CI |
| **Zero-Downtime** | Default for all schema changes |

### 9.4 Feature Flags (Target — ADR-018)

| Flag | Purpose | Default | Rollout |
|------|---------|---------|---------|
| `ai_investigation_enabled` | PS-09 gateway | `false` | Per-tenant |
| `enrichment_v2` | New TI provider | `false` | Canary |
| `detection_rule_engine_v2` | New rule format | `false` | Shadow mode |
| `search_hybrid` | Vector + keyword | `false` | Per-tenant |
| `evidence_encryption` | PO-07 at-rest enc | `false` | Per-tenant (PO-07) |

---

## 10. Configuration and Secret Management

### 10.1 Configuration Hierarchy

```
Platform Defaults (GitOps)
    ↓
Tenant Overrides (DB: tenant_config)
    ↓
Environment Overrides (K8s ConfigMap/Secret)
    ↓
Runtime Overrides (Feature Flags)
```

### 10.2 Secret Management

| Secret Type | Storage | Rotation | Access |
|-------------|---------|----------|--------|
| **DB Passwords** | K8s Secret (sealed) / Vault | 90 days | API pods only |
| **Kafka SASL** | K8s Secret / Vault | 90 days | Consumers + API |
| **OIDC Client Secrets** | K8s Secret / Vault | Per provider | Auth service |
| **AI Provider API Keys** | PS-12 (encrypted) | Per provider | AI Gateway only |
| **TLS Certificates** | cert-manager / Vault | Auto (Let's Encrypt) | Ingress |
| **Encryption Keys** | HSM / Cloud KMS | Per ADR-011 | PS-12 service |

---

## 11. Dependency and Supply Chain Management

### 11.1 Runtime Dependencies

| Dependency | Version Pinning | Update Policy | Monitoring |
|------------|-----------------|---------------|------------|
| **Python** | `3.11.x` (exact minor) | Security patches weekly; minor quarterly | `pip-audit` in CI |
| **FastAPI** | `0.109.x` | Security patches; minor with testing | Release notes |
| **Kafka Client** | `aiokafka 0.8.x` | Compatibility with broker | Consumer lag |
| **PostgreSQL Driver** | `asyncpg 0.29.x` | Security patches | Query latency |
| **OpenSearch Client** | `opensearch-py 2.x` | Compatibility | Search latency |
| **Cryptography** | `cryptography 42.x` | Security patches immediately | CVE monitoring |
| **OpenTelemetry** | `1.22.x` | Minor with testing | Trace sampling |

### 11.2 Supply Chain Security (ADR-010)

| Control | Implementation |
|---------|----------------|
| **SBOM Generation** | `syft` in CI; SPDX JSON artifact |
| **Provenance** | `cosign` keyless signing; SLSA Level 2 target |
| **Dependency Scanning** | `pip-audit` + `trivy` in CI; fail on critical |
| **Base Image** | Distroless / `python:3.11-slim`; rebuild weekly |
| **Admission Control** | `kyverno` / `gatekeeper`; verify signatures |
| **Runtime Scanning** | `trivy` scheduled; alert on new CVEs |

---

## 12. Runbook Automation (Target)

### 12.1 Runbook Catalog

| Runbook ID | Trigger | Automation Level | Owner |
|------------|---------|------------------|-------|
| RB-001 | IngestionDown | Semi-auto (diagnose → suggest) | Platform |
| RB-002 | IngestionLatencyHigh | Auto (scale API pods) | Platform |
| RB-003 | KafkaConsumerLagHigh | Auto (scale consumers) | Platform |
| RB-004 | DetectionLagHigh | Semi-auto (diagnose rules) | Detection |
| RB-005 | AlertDeliveryFailing | Auto (failover channel) | Alerting |
| RB-006 | DatabaseUnavailable | Manual (failover) | Platform |
| RB-007 | SearchUnavailable | Auto (disable search, fallback DB) | Platform |
| RB-008 | AIProviderUnavailable | Auto (disable AI, notify) | AI |
| RB-009 | DiskSpaceCritical | Auto (cleanup, expand) | Platform |
| RB-010 | CertificateExpiring | Auto (renew) | Platform |

### 12.2 Runbook Template

```markdown
# RB-XXX: Alert Name

**Trigger:** Alert condition
**Severity:** SEV-X
**Owner:** Team
**Estimated Resolution:** X min

## Diagnosis (Automated)
1. Check metric X
2. Check log pattern Y
3. Run diagnostic script Z

## Mitigation
- [ ] Step 1 (Automated: `script.sh`)
- [ ] Step 2 (Manual: ...)
- [ ] Step 3 (Verify: metric returns to normal)

## Escalation
- If not resolved in X min → Escalate to Y

## Post-Incident
- Root cause:
- Action items:
```

---

## 13. Chaos Engineering (Target)

### 13.1 Experiment Catalog

| Experiment | Hypothesis | Blast Radius | Frequency |
|------------|------------|--------------|-----------|
| **API Pod Kill** | Ingestion continues via other pods | Single tenant | Weekly |
| **Kafka Broker Down** | MirrorMaker maintains sync; consumers reconnect | All tenants | Monthly |
| **DB Primary Failover** | Synchronous replica promotes < 30s | All tenants | Monthly |
| **Search Node Down** | Queries fall back to DB; no data loss | Search-dependent | Monthly |
| **AI Provider Timeout** | Gateway returns 503; manual path works | AI-dependent | Quarterly |
| **Network Partition** | Tenant isolation holds; no cross-tenant leak | All tenants | Quarterly |
| **Clock Skew** | Event ordering preserved; signatures valid | All tenants | Quarterly |

### 13.2 Safety Controls

- **Pre-approval** required for production experiments
- **Observability** enhanced during experiment (1s metrics)
- **Auto-abort** if SEV-1 alert fires
- **Rollback** documented and tested

---

## 14. Implementation Status Summary

| Capability | Status | Evidence |
|------------|--------|----------|
| Structured Logging | **IMPLEMENTED** | `backend/main.py`, `structlog` config |
| Prometheus Metrics | **PARTIAL** | `/metrics` endpoint; basic counters |
| OpenTelemetry Traces | **INITIALIZED** | SDK setup; not instrumented end-to-end |
| Health Endpoints | **IMPLEMENTED** | `/health/live`, `/health/ready` |
| Circuit Breakers | **NOT IMPLEMENTED** | Resilience4j / `pybreaker` not added |
| Retry/Backoff | **PARTIAL** | Kafka consumer retry; not systematic |
| Dead Letter Queue | **IMPLEMENTED** | `kafka_dlq` topic; consumer logic |
| Transactional Outbox | **IMPLEMENTED** | `backend/events/service.py:345-375` |
| Idempotent Consumers | **IMPLEMENTED** | `event_workload_keys` + processed tracking |
| Horizontal Scaling | **K8s READY** | HPA configs not in repo |
| Database HA | **INFRASTRUCTURE** | Not in repo; PostgreSQL config |
| Backup/Restore | **NOT IMPLEMENTED** | No backup system in repo |
| DR Architecture | **DESIGNED** | Not implemented |
| Canary Deployment | **CI READY** | GitHub Actions; no Argo/Flux in repo |
| Feature Flags | **NOT IMPLEMENTED** | No flag system |
| Secret Management | **PARTIAL** | `.env`; K8s/Vault not configured |
| SBOM/Provenance | **NOT IMPLEMENTED** | No `syft`/`cosign` in CI |
| Runbooks | **DOCUMENTED ONLY** | This doc; no automation |
| Chaos Engineering | **PLANNED** | Not implemented |

---

## 15. Open Decisions Blocking Operations/Resilience

| Decision | Impact | Status |
|----------|--------|--------|
| PO-06: Evidence authority/retention/hold | Backup scope, RPO, legal hold process | **OPEN** |
| PO-07: Per-tenant encryption/key ownership | Backup encryption, key rotation in DR | **OPEN** |
| PO-09: AI scope/metering/fallback | AI SLO, fallback behavior, cost alerts | **OPEN** |
| PO-10: Multi-tenant metering/quotas | Capacity planning, quota alerts, billing | **OPEN** |
| PO-12: Deployment model | DR topology, scaling limits, compliance | **OPEN** |
| ADR-010: Supply chain provenance | SBOM, signing, admission control | **OPEN** |
| ADR-012: Recovery & anchoring | Backup strategy, PITR, verification receipts | **OPEN** |
| ADR-016: Observability & telemetry | Metrics, logs, traces, SLO definitions | **OPEN** |
| ADR-017: SLO/SLI/error budgets | Concrete targets, burn alerts, budget policy | **OPEN** |
| ADR-018: Feature flags & config | Rollout safety, per-tenant toggles | **OPEN** |

---

## 16. References

- [Architecture Baseline v1.0](../final-architecture-approval.md) — §5, §7, Principle 11, 12
- [Overall Technical Architecture Blueprint](../phase-2/overall-technical-architecture.md) — §3.1, §3.3, §6, §7
- [Canonical Capability Registry](../canonical-capability-registry.md) — PS-11, XC-03
- [Product Owner Decision Register](../product-owner-decision-register.md) — PO-06, PO-07, PO-09, PO-10, PO-12
- [Phase 3.4 ADR Backlog](../phase-3.4-architecture-decision-backlog.md) — ADR-010, ADR-012, ADR-016, ADR-017, ADR-018
- [Vertical Slice Definition](../phase-2/vertical-slice-definition.md) — §5, §8
- [Deployment and Tenancy Architecture](../phase-2/deployment-and-tenancy-architecture.md) — §3, §5
- [Service and Subsystem Architecture](../phase-2/service-and-subsystem-architecture.md) — §4, §5
- [Event Processing Detailed Design](../phase-2/event-processing-detailed-design.md) — §4, §5, §6
- Backend implementation: `backend/main.py`, `backend/events/service.py`, `backend/health.py`
- Tests: `tests/test_health.py`, `tests/test_event_ingestion.py`