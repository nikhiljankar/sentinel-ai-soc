# SENTINEL AI — Phase 3 Readiness Package: Document 3 of 8

**Governance update.** Founder v1.1 supersedes M0 production acceptance as a universal development prerequisite. Applicable technical dependencies below still apply.
## Implementation Roadmap (M0-M6)

**Package:** Phase 3 Readiness Package
**Document:** 3/8 — Implementation Roadmap
**Source:** `docs/architecture/phase-2/implementation-roadmap.md`
**Status:** Validated; ready for Phase 3 sprint planning.

---

## Roadmap Overview

| Phase | Weeks | Theme | Entry Criteria | Exit Criteria |
|-------|-------|-------|----------------|---------------|
| **M0** | 1-4 | Foundation | Repo ready | 203 tests green; CI/CD; contracts pass |
| **M1A** | 5-6 | Technical Vertical Slice | M0 exit + PO-01 (approved) | Ingest→Detect→Finding/Alert→tenant-scoped query→core analyst APIs for 1 tenant |
| **M1B** | 7-8 | First Customer Workflow | M1A exit + PO-13 (approved) | Analyst triage/disposition; case mgmt; append-only audit; human-approved response recommendation; execution excluded |
| **M2** | 9-12 | Multi-Tenant | M1 exit | 3+ tenants; workload keys; PITR tested |
| **M3** | 13-16 | Enrichment/Search | M2 exit | TI enrichment; OpenSearch queries |
| **M4** | 17-22 | AI Investigation | M3 exit + ADR-014 + PO-08 | AI gateway; human oversight enforced |
| **M5** | 23-28 | Response/Crypto | M4 exit + **ADR-003,008,011,012** | Actions+approval; encryption; DR failover |
| **M6** | 29-36 | Ops/Verification | M5 exit + ADR-010,016,017,018 | SLOs; pen test clean; Phase 3 package |

**Total:** ~36-50 engineering weeks (9-12 months at 4 engineers parallel)

---

## Critical Path Dependencies

```
M0 → M1 → M2 → M3 → M4 → M5 → M6
          ↓        ↓        ↓
        PO-01    ADR-014   ADR-003,008,011,012
        PO-06    PO-08     ADR-010,016,017,018
        ADR-018  PO-09
```

**Blocking Cluster (Must Resolve for M5):**
- ADR-003: Service Identity & Auth
- ADR-011: Key Lifecycle (HSM/KMS)
- ADR-008: Evidence Object Storage
- ADR-012: DR & Anchoring

---

## Phase Detail

### M0: Foundation (Weeks 1-4) — "Walking Skeleton"
**Deliverables:**
- Collector HTTP v1 (contract tests pass)
- Transactional outbox + Kafka
- Canonical event schema + storage
- Tenant-scoped API + RLS
- Structured logging + /health
- CI/CD pipeline + contract tests
- SBOM generation + container scan (basic)

**Decisions Required:** None (all DECIDED)

### M1A: Technical Vertical Slice Complete (Weeks 5-6)
**Deliverables:**
- Ingest (collector v1) + deterministic detection rule engine v1
- Finding and Alert records with tenant-scoped links
- Tenant-scoped query (events, findings, alerts)
- Core analyst APIs
- OIDC auth + RBAC; Prometheus RED metrics
- Integration test suite (real PostgreSQL RLS + replay/idempotency)

**Exit criteria:** M0 exit evidence satisfied; tenant isolation and replay/idempotency verified; no AI in path.

### M1B: First Customer Workflow Complete (Weeks 7-8) — PO-01 Outcome
**Deliverables:**
- Analyst triage and disposition
- Case management (Case = Incident; PO-13)
- Append-only audit history (event→finding→alert→case→recommendation)
- Human-approved response recommendation (approval ledger)
- Response execution **excluded** from first release
- AI assistance only after PO-08 + ADR-014 (otherwise deferred)

**Exit criteria:** One-tenant alert-to-decision loop demonstrated with synthetic data; recommendation/approval distinct; execution not performed; satisfies approved PO-01 outcome.

**Decisions Required:** PO-13 approved (M1B model); PO-08 Founder-approved but PENDING XC-03/IPSA + Legal; ADR-014 only if AI is in scope.

### M2: Multi-Tenant Hardening (Weeks 9-12) — "Tenancy Ready"
**Deliverables:**
- Workload key provisioning (PS-03)
- Multi-tenant Kafka (tenant_id in messages)
- Raw evidence SHA-256 + replay verification
- Per-tenant config (retention, quotas) via DB table
- PostgreSQL PITR + restore test (basic)
- Chaos experiment: API pod kill

**Decisions Required:** PO-06 (evidence authority), ADR-018 fallback (DB config)

**Local development evidence:** `SENTINEL_LOCAL_EVENT_CAPACITY=1` enables a single-process SQLite profile with bounded admission, one outstanding worker batch per tenant per queue, and explicit retry guidance. Batches give visible tenants age-ordered turns. Existing v26 usage, outbox health, evidence integrity and recovery checks provide the local operating baseline. Retain distributed query concurrency, cross-instance admission, large-backlog query optimization, complete storage and downstream resource attribution, automated quota alerts, managed threshold rollout, enterprise capacity qualification and production evidence policy as later work. Commercial billing and meter integration for future endpoint or AI capabilities remain separately sequenced.

### M3: Enrichment and Search (Weeks 13-16) — "Context Ready"
**Deliverables:**
- Threat intel enrichment consumer
- OpenSearch sync consumer
- Analyst search API + frontend
- Enrichment source management (PS-03)
- DAST scan in CI (OWASP ZAP)

**Local M3 start:** The Kafka-to-OpenSearch projection worker uses a dedicated consumer group and retry state. The real-service test covers tenant separation and recovery. The analyst API connects typed, bounded search and detail queries to the projection through authenticated tenant scope, audit and OpenSearch document- and field-level reader restrictions. SentiQL v0.2 compiles bounded analyst pipelines and exact count aggregations through the typed and authorized search plan. Time binning, provider-and-code normalization and snapshot pagination remain later increments. [Language and verification](../../testing/sentiql.md). [API and development verification](../../testing/analyst-search.md). The existing threat-intelligence feed plan still requires final approval and connector ownership under PO-09. ADR-020 still applies to production frontend integration.

**Decisions Required:** ADR-008 (evidence storage — OpenSearch only for search)

### M4: AI Investigation (Weeks 17-22) — "AI Advisory"
**Deliverables:**
- AI Gateway (PS-09) full implementation
- Provider adapters (OpenAI, Anthropic + mock)
- Evidence bundle construction
- Prompt template + output validation
- Investigation audit record (PS-08)
- Human oversight gates (strict advisory)
- AI token metering + quotas (basic)

**Decisions Required:** ADR-014 (AI autonomy), PO-08 (AI data policy), PO-09 (AI scope)

### M5: Response and Cryptography (Weeks 23-28) — "Action Ready"
**Deliverables:**
- Response actions (AD-18) + approval workflow (PS-06)
- Service identity + mTLS (ADR-003)
- Per-tenant DEKs + envelope encryption (ADR-011)
- Evidence object storage (ADR-008)
- Cryptographic verification receipts (ADR-012)
- DR warm standby + failover test (ADR-012)

**Decisions Required:** **ADR-003, ADR-008, ADR-011, ADR-012 ALL REQUIRED**

### M6: Operations and Verification (Weeks 29-36) — "Phase 3 Ready"
**Deliverables:**
- Full OTel stack (logs, metrics, traces)
- SLO dashboards + burn alerts (ADR-017)
- Feature flag system (ADR-018)
- Penetration test (external)
- Red team exercise
- Compliance evidence package (SOC 2/ISO 27001/GDPR mapping)
- Phase 3 Readiness Package delivery

**Decisions Required:** ADR-010, ADR-016, ADR-017, ADR-018 ALL REQUIRED

---

## Capacity Estimates

| Phase | Engineering Weeks | Key Skills | Infrastructure |
|-------|-------------------|------------|----------------|
| M0 | 4-6 | Backend, DevOps, Kafka, PostgreSQL | K8s dev, Kafka, PostgreSQL |
| M1 | 4-6 | Backend, Detection, Frontend, Auth | + OpenSearch (dev) |
| M2 | 4-6 | Backend, Security, Crypto, DevOps | + PITR, Chaos tooling |
| M3 | 4-6 | Backend, Data, Search, TI integration | + OpenSearch (prod sizing) |
| M4 | 6-8 | AI/ML, Backend, Security, Prompt Eng | + AI provider accounts |
| M5 | 6-8 | Crypto, Backend, Security, HSM/KMS | + HSM/Cloud KMS, S3/MinIO |
| M6 | 8-10 | DevOps, Security, Compliance, SRE | + OTel stack, Pen test vendor |

---

## Risk Register (Top 5)

| Risk | Phase Impact | Mitigation |
|------|--------------|------------|
| ADR decisions delayed | M5/M6 blocked | Single decision forum; fallback designs for M1-M4 |
| PO-01 approved 2026-12-06; PO-13 approved | M1 scope funded; execution gated by M0 exit | Proceed to M1A after M0 exit; M1B after M1A (PO-13 model approved) |
| AI provider contracts | M4 blocked | Mock provider; parallel contractual review |
| Crypto library maturity | ADR-011/019 delayed | Track NIST PQC; hybrid approach; defer pure PQ |
| Pen test critical findings | M6 delayed | DAST/SAST pre-scan; fix critical before pen test |

---

## Phase 3 Entry Criteria (From M6 Exit)

| Criterion | Document Reference |
|-----------|-------------------|
| SLOs measured and error budget policy enforced | 2.2.12, ADR-017 |
| Penetration test clean (critical/high remediated) | 2.2.13, ADR-010 |
| Red team exercise complete (zero tenant isolation bypass) | 2.2.13 |
| All ADRs DECIDED (0 PENDING) | 2.2.14 |
| Compliance mapping complete | 2.2.13 |
| Phase 3 Readiness Package delivered | This package |