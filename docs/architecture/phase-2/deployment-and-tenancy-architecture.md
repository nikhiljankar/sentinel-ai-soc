# SENTINEL AI — Phase 2.2: Deployment and Tenancy Architecture

**Phase:** 2.2.2 — Deployment and Tenancy Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Defines the four intended deployment profiles, control/data plane responsibilities, tenant hierarchy, MSSP model, delegated access, cross-tenant restrictions, data movement, trust boundaries, and isolation requirements. Does not select a launch deployment profile without an approved decision.

---

## 1. Deployment Profiles

### 1.1 Profile Definitions

| Profile | Description | Control Plane | Data Plane | Tenancy Model | Operations |
|---------|-------------|---------------|------------|---------------|------------|
| **Shared SaaS** | Multi-tenant SENTINEL-operated service | SENTINEL-operated, shared | SENTINEL-operated, logically isolated | Flat tenants; optional parent/child (PO-03) | SENTINEL full ops |
| **Dedicated SaaS** | Single-tenant SENTINEL-operated deployment | SENTINEL-operated, dedicated | SENTINEL-operated, physically isolated | Single tenant (or parent with children) | SENTINEL full ops |
| **Customer-Managed** | Customer-operated in their environment | Customer-operated (SENTINEL provides software/updates) | Customer-operated, customer infrastructure | Customer-defined | Customer ops; SENTINEL support |
| **Hybrid** | Combination: control plane SaaS, data plane customer-hosted (or vice versa) | Split per design | Split per design | Per-plane tenancy | Shared ops responsibility |

### 1.2 Profile Comparison Matrix

| Concern | Shared SaaS | Dedicated SaaS | Customer-Managed | Hybrid |
|---------|-------------|----------------|------------------|--------|
| **Tenant isolation** | Logical (DB, broker, search, object, keys, audit, backup, operator) | Physical + logical | Customer responsibility | Per-plane |
| **Data residency** | Region selection (PO-05) | Region selection (PO-05) | Customer choice | Per-plane |
| **Key ownership** | Service-managed or per-tenant (PO-07) | Service-managed or per-tenant (PO-07) | Customer-managed (PO-07) | Per-plane |
| **Upgrade control** | SENTINEL schedule | SENTINEL schedule (coordinated) | Customer schedule | Coordinated |
| **Connector/collector** | SENTINEL-managed endpoints | SENTINEL-managed endpoints | Customer-managed | Split |
| **AI provider egress** | SENTINEL-controlled (PO-08) | SENTINEL-controlled (PO-08) | Customer-controlled | Per-plane |
| **Support access** | SENTINEL JIT/break-glass (OP-07) | SENTINEL JIT/break-glass | Customer grants | Per-plane |
| **Disaster recovery** | SENTINEL (OP-04) | SENTINEL (OP-04) | Customer (PS-11 guidance) | Shared |

**No profile is selected for launch.** PO-02, PO-03, PO-04, and PO-11 must be resolved before a deployment profile decision.

---

## 2. Control Plane and Data Plane Responsibilities

### 2.1 Control Plane (CP)

**Purpose:** Provision, configure, and govern the platform. Changes here alter what data is accepted or what actions are permitted.

| Responsibility | Owner | Implementation Notes |
|----------------|-------|---------------------|
| Tenant lifecycle (create/suspend/terminate) | PS-01 / OP-01 | Immutable tenant ID; status transitions audited |
| Identity provider onboarding | PS-01 | OIDC config validation; bootstrap subject gating (migration v3) |
| Workload/source registration | PS-03 | Ed25519 key provisioning; source binding immutable |
| Role/permission management | PS-01 | Grant-based; revocation audited; IDP group mapping optional |
| Detection content governance | AD-13 | Versioned immutable artifacts; promotion workflow |
| Policy/approval configuration | PS-06 | Action approval policies; break-glass definitions |
| Configuration versioning | PS-11 / OP-05 | Immutable config artifacts; rollback capability |
| AI model/provider allowlist | PS-09 | Tenant-scoped; evaluation gates before enablement |
| Connector catalog management | PS-03 | Versioned connector contracts; health monitoring |

**Current state:** CP functions run in the same FastAPI process and SQLite/PostgreSQL database as data plane. No separate CP deployment exists. Logical separation via API routes, permissions, and audit is implemented; physical separation is a deployment decision (PO-02/04).

### 2.2 Data Plane (DP)

**Purpose:** Accept, process, store, and serve security telemetry and derived artifacts at scale.

| Responsibility | Owner | Implementation Notes |
|----------------|-------|---------------------|
| Event ingestion (collector HTTP) | PS-04 / AD-12 | Workload auth; idempotency; raw evidence; canonical event; outbox |
| Durable event handoff | PS-04 | Transactional outbox → broker (target); local leased worker (current) |
| Detection evaluation | AD-12 (runtime) / AD-13 (content) | Pinned rule versions; async evaluation via broker consumers (target) |
| Finding/alert persistence | AD-12 | Append-only transitions; deduplication |
| Search/index projection | PS-05 | OpenSearch adapter; derived, rebuildable, non-authoritative |
| Raw evidence storage | PS-04 | Relational today; object/WORM target (PO-06/07) |
| Asset/entity context | AD-02 / PS-02 | Authoritative in AD-02; read contract via PS-02 |
| Threat intelligence enrichment | AD-14 | Indicator lifecycle; enrichment API (not implemented) |
| Investigation evidence retrieval | AD-15 / PS-09 | Cross-domain query with tenant enforcement |
| Response action execution | AD-18 | Idempotent execution; reconciliation; approval-gated |

**Trust boundary:** CP and DP must enforce authorization independently. DP never trusts tenant IDs from event bodies; only from authenticated principal/workload context.

---

## 3. Tenant Hierarchy

### 3.1 Enterprise Customer Model

```
Tenant (Enterprise Organization)
├── Identity Providers (1..N)
├── Members (Users)
│   └── Role Grants (via membership_role_grants)
├── Workloads (Collectors)
│   ├── Keys (Ed25519, rotatable)
│   └── Sources (1..N per workload)
├── Assets/Entities (AD-02 authoritative)
├── Events/Findings/Alerts/Incidents
├── Detection Content (pinned versions from AD-13)
├── AI Model Allowlist (PS-09)
├── Approval Policies (PS-06)
└── Retention/Legal Hold Config (PO-06)
```

**Key properties:**
- Tenant ID is immutable, globally unique (`tnt_<uuid>`)
- All data plane records carry `tenant_id` as leading partition key
- No cross-tenant queries at API or repository layer
- Tenant status: `active` | `suspended` (suspended = no ingestion, no query, no action)

### 3.2 MSSP Parent/Child Tenant Model (PO-03 — OPEN)

**Current architecture decision:** Flat independent tenants only. Parent/child hierarchy is **not implemented** and requires PO-03 approval.

**Proposed design (candidate, not approved):**

```
MSSP Parent Tenant
├── Delegated Administrators (scoped roles)
├── Consolidated Reporting (read-only aggregated views)
└── Child Tenants (Customer Organizations)
    ├── Child Tenant A
    │   ├── Own IdP, Members, Workloads, Data
    │   └── Delegated Access Grants (explicit, scoped, audited)
    ├── Child Tenant B
    │   └── ...
    └── Child Tenant N
```

**Required controls if hierarchy approved:**
1. **No automatic access:** Parent never has implicit access to child data
2. **Explicit delegation:** Each cross-tenant grant records: parent actor, child tenant, resource scope, permissions, expiration, approver, audit trail
3. **Delegation revocation:** Immediate, audited, cascades to active sessions
4. **Audit separation:** Child tenant audit logs remain in child; parent sees only delegation grants and aggregated reports
5. **No confused deputy:** Child workload keys never valid in parent context; parent keys never valid in child context

---

## 4. Delegated Access and Cross-Tenant Restrictions

### 4.1 Delegated Access Model (Requires PO-03)

| Attribute | Requirement |
|-----------|-------------|
| **Grant type** | Explicit, time-bounded, resource-scoped |
| **Granularity** | Per-tenant, per-resource-type (events, alerts, findings, assets, investigations), per-action (read, investigate, respond) |
| **Approval** | Child tenant administrator must approve each grant |
| **Audit** | Both parent and child record delegation grant/revoke/use |
| **Revocation** | Immediate effect; active sessions terminated; audit on both sides |
| **Chaining** | No transitive delegation (A→B→C not permitted) |

### 4.2 Cross-Tenant Restrictions (Enforced Regardless of PO-03)

| Restriction | Enforcement Point | Current Implementation |
|-------------|-------------------|------------------------|
| API route tenant mismatch → 404 | All FastAPI routes (`scoped_permission` dependency) | ✅ Implemented |
| Database query tenant predicate | All repository functions | ✅ Implemented (code convention) |
| Broker topic ACL | Per-tenant topic/partition; consumer group per tenant | 🟡 Adapter exists; ACLs not configured |
| OpenSearch index permissions | Per-tenant index alias + document-level security | 🟡 Adapter exists; DLS not configured |
| Object storage policies | Per-tenant bucket/prefix; IAM policies | 🟡 Not implemented |
| Key management separation | Per-tenant key hierarchy; no cross-tenant key use | 🟡 PS-12 foundation only |
| Backup/restore isolation | Per-tenant backup sets; restore to same tenant only | 🟡 Not implemented |
| Operator/support access | JIT per-tenant; break-glass per tenant; no cross-tenant | 🟡 OP-07 design only |

---

## 5. Data Movement and Trust Boundaries

### 5.1 Data Flow Classification

| Flow | Direction | Trust Boundary | Controls |
|------|-----------|----------------|----------|
| Collector → Ingress | External → DP | Internet edge | TLS, Ed25519, rate limits, nonce, idempotency |
| Ingress → Relational DB | DP internal | Process → DB | Parameterized queries, tenant-scoped connection |
| Relational → Outbox | DP internal | Transactional | Same transaction; append-only |
| Outbox → Broker | DP → DP (async) | Process → Broker | Workload identity, tenant-bound message, schema validation |
| Broker → Consumer | DP internal | Broker → Process | Consumer identity, tenant revalidation, idempotent receipt |
| Consumer → Relational | DP internal | Process → DB | Tenant-scoped writes, audit |
| Relational → Search | DP → DP (projection) | Process → Search | Tenant filter, non-authoritative, rebuildable |
| Relational → Object Evidence | DP → DP (evidence) | Process → Object Store | Tenant-bound object ID, encryption, lifecycle policy |
| CP → DP Config | CP → DP | Process → Process | Versioned immutable artifacts; no runtime config mutation |
| AI Gateway → Provider | DP → External | Process → External | Tenant/model allowlist, evidence scope, no PII without PO-08 |
| Response → External System | DP → External | AD-18 → Vendor | Approval-gated, idempotent, credential isolation |

### 5.2 Trust Boundary Diagram

```mermaid
flowchart TB
    subgraph EXT[External]
        Collector[Collector Workload]
        User[Analyst Browser]
        IdP[Tenant IdP]
        Vendor[SOAR/EDR/Cloud Vendor]
        AIProv[AI Provider]
    end

    subgraph EDGE[Edge / Ingress]
        TLS[TLS Termination]
        WAF[Rate Limits / WAF]
    end

    subgraph CP[Control Plane]
        API_CP[Admin API Routes]
        TenantSvc[Tenant/IdP/Workload Mgmt]
        ContentSvc[Detection Content Gov]
        PolicySvc[Approval Policies]
        ConfigSvc[Config Versioning]
    end

    subgraph DP[Data Plane]
        API_DP[Ingestion/Query API Routes]
        IngestSvc[Event Ingestion]
        Outbox[(Transactional Outbox)]
        Broker[(Kafka-compatible Broker)]
        Consumer[Detection/Enrichment Consumers]
        RelDB[(Relational DB)]
        Search[(OpenSearch Projection)]
        Object[(Object Evidence Store)]
        KMS[(Key Management)]
        AuditSvc[Audit/Provenance]
    end

    subgraph AI[AI Layer]
        AIG[AI Gateway]
    end

    Collector --> TLS --> WAF --> API_DP --> IngestSvc
    IngestSvc --> RelDB
    IngestSvc --> Outbox
    Outbox --> Broker
    Broker --> Consumer
    Consumer --> RelDB
    Consumer --> Search
    IngestSvc --> Object
    API_DP --> Search
    API_DP --> RelDB
    API_CP --> TenantSvc
    API_CP --> ContentSvc
    API_CP --> PolicySvc
    API_CP --> ConfigSvc
    TenantSvc --> RelDB
    User --> TLS --> WAF --> API_CP
    User --> TLS --> WAF --> API_DP
    IdP -.-> API_CP
    IdP -.-> API_DP
    Consumer --> KMS
    API_DP --> KMS
    AuditSvc --> RelDB
    AuditSvc --> KMS
    API_DP --> AIG
    AIG --> AIProv
    API_DP --> Vendor
```

**Boundary enforcement:**
- Every arrow crossing a shaded box boundary requires: authenticated identity, tenant context, authorization check, audit
- No component trusts tenant ID from message body; only from verified principal/workload context
- Broker ACLs, Search DLS, Object IAM, KMS policies, Backup IAM are **separate enforcement points** — not inherited from API checks

---

## 6. Tenant Isolation Requirements (Per Baseline v1.0 H-06)

| Plane | Isolation Mechanism | Verification Evidence Required |
|-------|---------------------|--------------------------------|
| **Relational DB** | `tenant_id` leading column on all tables; FKs include tenant; row-level predicates in all queries | Integration test: cross-tenant query returns zero rows; adversarial test |
| **Broker** | Per-tenant topics or ACLs on shared topics; consumer group per tenant; message carries tenant_id | Infrastructure test: consumer cannot read other-tenant messages |
| **Search (OpenSearch)** | Per-tenant index alias; document-level security (DLS) on tenant_id; snapshot per tenant | Infrastructure test: query returns only own-tenant docs |
| **Object Evidence** | Per-tenant bucket/prefix; IAM policies; encryption keys per tenant | Infrastructure test: PUT/GET fails cross-tenant |
| **Key Management** | Per-tenant key hierarchy; KMS policies restrict to tenant; no cross-tenant key operations | Infrastructure test: decrypt fails cross-tenant |
| **Audit/Logging** | Per-tenant audit tables; centralized log sink with tenant labels; operator queries scoped | Integration test: audit query scoped; log search scoped |
| **Backup/Recovery** | Per-tenant backup sets; restore validates tenant_id; no cross-tenant restore | DR exercise: restore single tenant; verify no data leakage |
| **Operator/Support** | JIT access per tenant; break-glass per tenant; session scoped to tenant; all actions audited | Operational exercise: support cannot access tenant without grant |

**Current verified:** Relational DB and API layer only. All other planes are **architecture requirements without runtime verification** (Baseline v1.0 §7).

---

## 7. Deployment Connectivity

### 7.1 Network Zones (Proposed Logical Topology)

| Zone | Components | Ingress | Egress |
|------|------------|---------|--------|
| **Edge** | TLS termination, WAF, rate limiting, static frontend hosting | Internet (collectors, users) | Application zone |
| **Application (CP/DP API)** | FastAPI replicas (stateless) | Edge | Data zones, KMS, Audit |
| **Data (Relational)** | PostgreSQL primary + replicas | Application | Backup zone |
| **Data (Broker)** | Kafka/Redpanda cluster | Application, Workers | Workers, Audit |
| **Data (Search)** | OpenSearch cluster | Application, Workers | Workers, Backup |
| **Data (Object)** | S3-compatible / MinIO | Application, Workers | Workers, Backup |
| **Data (KMS)** | HSM / Cloud KMS | Application, Workers | — |
| **Workers** | Detection, enrichment, outbox publisher consumers | Broker | Data zones, KMS, Audit, AI Gateway |
| **AI Gateway** | PS-09 service | Application | Approved AI providers (allowlist) |
| **Operations** | Observability, admin, backup, DR | All zones (scoped) | — |

**Network policy:** Defense in depth only. Never a substitute for tenant/resource authorization at API, service, broker, search, object, KMS, backup layers.

### 7.2 Customer-Hosted / Hybrid Connectivity (PO-04 — OPEN)

| Mode | Control Plane | Data Plane | Connectivity Requirements |
|------|---------------|------------|---------------------------|
| **SaaS (shared/dedicated)** | SENTINEL | SENTINEL | Standard HTTPS ingress |
| **Customer-hosted connected** | Customer | Customer | Outbound to SENTINEL for updates/licensing; inbound for support (JIT) |
| **Air-gapped / offline** | Customer | Customer | Signed update bundles; local key lifecycle; offline evidence buffering; local recovery |

**Not designed:** Air-gapped collector buffering, offline evidence sync, disconnected update verification. Requires PO-04 resolution and ADR-008/011/012.

---

## 8. Upgrade and Lifecycle Strategy

| Aspect | Shared SaaS | Dedicated SaaS | Customer-Managed | Hybrid |
|--------|-------------|----------------|------------------|--------|
| **Release cadence** | SENTINEL-controlled | SENTINEL-controlled (coordinated window) | Customer-controlled | Per-plane |
| **Schema migrations** | Automated, blue/green | Automated, coordinated | Customer-run (tooling provided) | Per-plane |
| **Rollback** | Automated (DB + code) | Automated (DB + code) | Customer-run | Per-plane |
| **Backward compatibility** | N-1 API version supported | N-1 API version supported | N-1 API version supported | Per-plane |
| **Collector compatibility** | HTTP v1 frozen; v2 opt-in | HTTP v1 frozen; v2 opt-in | HTTP v1 frozen; v2 opt-in | Per-plane |
| **Detection content** | AD-13 publishes; AD-12 pins | AD-13 publishes; AD-12 pins | Customer pins | Per-plane |
| **AI model updates** | PS-09 allowlist update | PS-09 allowlist update | Customer allowlist | Per-plane |

**Key principle:** Collector HTTP v1 contract is **frozen compatibility behavior**. No breaking changes without versioned transition (cryptographic security policy).

---

## 9. Failure and Recovery Scenarios

| Scenario | Detection | Recovery Action | RPO/RTO Target |
|----------|-----------|-----------------|----------------|
| API replica failure | Health check / load balancer | Traffic shifted to healthy replicas | RTO: PO-11 decision |
| Relational DB primary failure | Replication lag monitor | Promote replica; DNS/connection update | RPO: 0 (sync rep); RTO: PO-11 |
| Broker partition loss | ISR monitoring | Rebalance; consumer rewind from offset | RPO: PO-11; RTO: PO-11 |
| Search cluster degradation | Query latency / error rate | Read from relational; rebuild index | RPO: N/A (derived); RTO: PO-11 |
| Object store unavailability | Write/read errors | Queue evidence locally; retry with backoff | RPO: PO-06; RTO: PO-11 |
| KMS unavailability | Key operation failures | Cache valid keys; reject new ops; alert | RPO: 0; RTO: PO-11 |
| AI provider failure | Gateway timeout / error | Return 503; core path continues; audit | RPO: N/A; RTO: N/A (advisory only) |
| Tenant data corruption | Integrity check / audit mismatch | Restore single-tenant from backup; quarantine | RPO: PO-11; RTO: PO-11 |
| Cross-tenant leakage detected | Adversarial test / audit alert | Immediate isolation; forensic investigation | RPO: 0; RTO: Immediate |

**PO-11 (SLO, recovery, support commitments) is OPEN.** No RPO/RTO values are approved.

---

## 10. Open Decisions Blocking Deployment Architecture

| Decision | Impact | Status |
|----------|--------|--------|
| PO-01: First funded outcome & sequence | Determines which deployment profile is needed first | **OPEN** |
| PO-02: Tenant operating model (shared/dedicated/customer) | Control/data plane topology, isolation investment | **OPEN** |
| PO-03: MSSP parent/child & delegation | Tenant hierarchy, cross-tenant access, reporting | **OPEN** |
| PO-04: Deployment modes (SaaS/customer-hosted/offline) | Packaging, upgrade, connectivity, support design | **OPEN** |
| PO-05: Data classification & residency | Region selection, data plane placement, sovereignty | **OPEN** |
| PO-06: Evidence authority, retention, deletion, legal hold | Object storage, WORM, lifecycle, hold implementation | **OPEN** |
| PO-07: Per-tenant encryption & key ownership | KMS design, key hierarchy, envelope encryption | **OPEN** |
| PO-11: SLO, RPO, RTO, support commitments | HA design, DR investment, operational staffing | **OPEN** |
| ADR-001: Control plane / data plane separation | Deployment topology, separate CP processes | **OPEN** |
| ADR-004: Canonical external schema mapping | Collector contract evolution, source onboarding | **OPEN** |
| ADR-008/011/012: Evidence object storage, key lifecycle, recovery | Production evidence plane | **OPEN** |
| ADR-016/017: Telemetry/SLO, operational controls | Observability, alerting, incident response | **OPEN** |

---

## 11. References

- [Architecture Baseline v1.0](../final-architecture-approval.md) — §5 Ownership, §6 Remaining decisions, §7 Runtime gaps, §8 Trust boundaries, §9 Deployment
- [Overall Technical Architecture Blueprint](../phase-2/overall-technical-architecture.md) — §5 Technical planes, §9 Deployment overview
- [Product Owner Decision Register](../product-owner-decision-register.md) — PO-02 through PO-11, PO-03
- [Master Hierarchy Reconciliation](../master-hierarchy-reconciliation.md) — §3 Data ownership, §4 Tenant isolation
- [Revised Domain Dependency Matrix](../revised-domain-dependency-matrix.md) — Cross-domain interfaces
- [Cryptographic Security Policy](../cryptographic-security-policy.md) — Key ownership, profiles
- [Phase 3.4 ADR Backlog](../phase-3.4-architecture-decision-backlog.md) — ADR-001, ADR-004, ADR-008, ADR-011, ADR-012, ADR-016, ADR-017