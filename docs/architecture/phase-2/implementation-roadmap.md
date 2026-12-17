# SENTINEL AI — Phase 2.2: Implementation Roadmap

**Governance update.** Founder v1.1 supersedes M0 production acceptance as a universal development prerequisite. Applicable technical dependencies below still apply.

**Phase:** 2.2.15 — Implementation Roadmap
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Maps Phase 2.2 architecture to implementation phases (M0-M6), identifies dependencies on open PO decisions and ADRs, defines entry/exit criteria per phase, and provides capacity estimates. Does not commit to dates or resource allocation — those require PO-01 prioritization and planning.

---

## 1. Roadmap Principles

| Principle | Application |
|-----------|-------------|
| **Vertical Slice First** | M0-M1 deliver end-to-end ingestion→detection→alert for one tenant |
| **Decision-Driven** | No work on ADR-dependent features until decision recorded |
| **Test Evidence Required** | Each phase produces verification artifacts (per Threat Model §6.2) |
| **No Production Claims** | Roadmap builds toward Phase 3 readiness; not production launch |
| **Tenant Isolation Preserved** | Every phase maintains RLS, namespace, crypto boundaries |
| **Graceful Degradation** | AI, Search, Enrichment optional; core path never depends on them |

---

## 2. Phase Definitions

### M0: Foundation (Weeks 1-4) — "Walking Skeleton"
**Goal:** End-to-end event ingestion → storage → query for single tenant. No detection, no AI, no multi-tenant.

| Deliverable | Workstream | Dependencies | Exit Criteria |
|-------------|------------|--------------|---------------|
| Collector HTTP v1 implementation | 2.2.5, 2.2.11 | ADR-005 (DECIDED) | Contract tests pass; 203 tests green |
| Transactional outbox + Kafka | 2.2.5 | ADR-002 (DECIDED) | Events durable; replay works |
| Canonical event schema + storage | 2.2.5 | ADR-006 (DECIDED) | Schema validation; OCSF alignment |
| Tenant-scoped API + RLS | 2.2.2, 2.2.4 | ADR-004 (DECIDED) | Cross-tenant queries blocked |
| Structured logging + /health | 2.2.12 | — | Logs JSON; health endpoints return 200 |
| CI/CD pipeline + contract tests | 2.2.8, 2.2.13 | ADR-015 (DECIDED) | PR gates: lint, unit, contract, build |
| SBOM generation + container scan | 2.2.13 | ADR-010 (PENDING) → **Basic only** | Syft + Trivy in CI |

**Open Decisions Blocking M0:** None (all DECIDED ADRs)
**PO Decisions Required:** None for M0 scope

---

### M1: Vertical Slice Complete (Weeks 5-8) — "First Tenant Value"
**Goal:** Ingestion → Detection → Alert → Analyst Review for one tenant. Demo frontend integrated.

| Deliverable | Workstream | Dependencies | Exit Criteria |
|-------------|------------|--------------|---------------|
| Detection rule engine (v1) | 2.2.7 | ADR-007 (DECIDED) | Rules evaluate; findings created |
| Alert lifecycle (open→investigating→resolved) | 2.2.7 | ADR-009 (DECIDED) | State transitions audited |
| Analyst API (query events, findings, alerts) | 2.2.8 | ADR-015 (DECIDED) | OpenAPI contract tests pass |
| Frontend demo with sample data → real API | 2.2.9 | ADR-020 (DECIDED) | Demo loads real tenant data |
| OIDC authentication + RBAC | 2.2.4 | ADR-004 (DECIDED) | Roles enforce permissions |
| Prometheus metrics (RED per capability) | 2.2.12 | ADR-016 (PENDING) → **Metrics-first** | /metrics exposes ingestion, detection, API RED |
| Integration test suite (Testcontainers) | 2.2.13 | — | E2E flow: ingest→detect→alert→query |

**Open Decisions Blocking M1:** ADR-016 (Observability) → Use metrics-first fallback
**PO Decisions Required:** PO-01 (prioritization) to fund M1

---

### M2: Multi-Tenant Hardening (Weeks 9-12) — "Tenancy Ready"
**Goal:** Multiple isolated tenants; workload provisioning; evidence integrity; backup/restore.

| Deliverable | Workstream | Dependencies | Exit Criteria |
|-------------|------------|--------------|---------------|
| Workload key provisioning (PS-03) | 2.2.5, 2.2.11 | ADR-005 (DECIDED) | Admin UI: create/revoke keys; nonce replay works |
| Multi-tenant Kafka (tenant_id in messages) | 2.2.5 | ADR-002, ADR-004 | Consumer lag per tenant; no cross-tenant leak |
| Raw evidence SHA-256 + replay verification | 2.2.6, 2.2.11 | ADR-006 (DECIDED) | Replay detects tampering |
| Per-tenant config (retention, quotas) | 2.2.2 | ADR-018 (PENDING) → **DB config table** | Tenant admin manages config via API |
| PostgreSQL PITR + restore test | 2.2.12 | ADR-012 (PENDING) → **Basic PITR** | Restore test passes; RPO=0 verified |
| Chaos experiment: API pod kill | 2.2.13 | ADR-016 (PENDING) | Ingestion continues via other pods |

**Open Decisions Blocking M2:** ADR-018 (Feature Flags) → Use DB config table fallback; ADR-012 (DR) → Basic PITR only
**PO Decisions Required:** PO-06 (evidence authority) for retention config; PO-07 (encryption) for future

---

### M3: Enrichment and Search (Weeks 13-16) — "Context Ready"
**Goal:** Threat intel enrichment; OpenSearch integration; analyst search UX.

| Deliverable | Workstream | Dependencies | Exit Criteria |
|-------------|------------|--------------|---------------|
| Threat intel enrichment consumer | 2.2.5, 2.2.7 | ADR-002, ADR-007 | Enrichment findings attached to events |
| OpenSearch sync consumer | 2.2.5 | ADR-002, ADR-008 (PENDING) | Events searchable; fallback to DB |
| Analyst search API + frontend | 2.2.8, 2.2.9 | ADR-015, ADR-020 | Query DSL; pagination; export CSV |
| Enrichment source management (PS-03) | 2.2.3 | — | Admin adds/removes TI feeds |
| DAST scan in CI | 2.2.13 | ADR-010 (PENDING) → **OWASP ZAP** | Scan runs on staging; no critical findings |

**Open Decisions Blocking M3:** ADR-008 (Evidence Storage) → OpenSearch only for search; raw evidence in DB for now
**PO Decisions Required:** PO-06 for evidence retention in search

---

### M4: AI Investigation (Weeks 17-22) — "AI Advisory"
**Goal:** AI gateway operational; investigation workflow; human oversight enforced.

| Deliverable | Workstream | Dependencies | Exit Criteria |
|-------------|------------|--------------|---------------|
| AI Gateway (PS-09) full implementation | 2.2.10 | ADR-014 (PENDING) → **Strict Advisory** | `/ai/investigate` returns structured findings |
| Provider adapters (OpenAI, Anthropic) | 2.2.10 | PO-08 (OPEN) → **Mock provider for dev** | Adapter interface works; real provider in staging |
| Evidence bundle construction | 2.2.10 | ADR-006, ADR-009 | Bundle includes events, findings, assets |
| Prompt template + output validation | 2.2.10 | ADR-014 (PENDING) | Schema validation; evidence refs required |
| Investigation audit record | 2.2.10, 2.2.8 | ADR-009 | PS-08 audit for every investigation |
| Human oversight gates (no auto-disposition) | 2.2.10, 2.2.7 | ADR-014 (PENDING) | Analyst must confirm; "known benign" prohibited |
| AI token metering + quotas | 2.2.10 | PO-10 (OPEN) → **Basic counting** | Tokens tracked per tenant; 429 at quota |

**Open Decisions Blocking M4:** ADR-014 (AI Autonomy) → Strict Advisory fallback; PO-08 (AI data policy); PO-10 (metering)
**PO Decisions Required:** PO-08, PO-09 (AI scope), PO-10 for production quotas

---

### M5: Response and Cryptography (Weeks 23-28) — "Action Ready"
**Goal:** Incident response actions; approval workflow; per-tenant encryption; key management.

| Deliverable | Workstream | Dependencies | Exit Criteria |
|-------------|------------|--------------|---------------|
| Response actions (AD-18) + approval (PS-06) | 2.2.7 | ADR-009, ADR-003 (PENDING) | Actions require commander approval; audited |
| Service identity + mTLS (ADR-003) | 2.2.4, 2.2.11 | ADR-003 (PENDING) → **DECIDED REQUIRED** | Services authZ each other; audit trail |
| Per-tenant DEKs + envelope encryption (ADR-011) | 2.2.11 | ADR-011 (PENDING) → **DECIDED REQUIRED** | Data encrypted at rest; key rotation works |
| Evidence object storage (ADR-008) | 2.2.6 | ADR-008 (PENDING) → **DECIDED REQUIRED** | Raw evidence in S3/MinIO; encrypted |
| Cryptographic verification receipts | 2.2.11 | ADR-012 (PENDING) | Receipts issued for sign/encrypt/rotate |
| DR warm standby + failover test | 2.2.12 | ADR-012 (PENDING) → **DECIDED REQUIRED** | RTO < 15m; RPO = 0 for critical data |

**Open Decisions Blocking M5:** ADR-003, ADR-008, ADR-011, ADR-012 **ALL REQUIRED** — M5 cannot start without these decisions
**PO Decisions Required:** PO-06, PO-07, PO-12, ADR approvals

---

### M6: Operations and Verification (Weeks 29-36) — "Phase 3 Ready"
**Goal:** Full observability; SLOs; penetration test; compliance evidence; Phase 3 readiness package.

| Deliverable | Workstream | Dependencies | Exit Criteria |
|-------------|------------|--------------|---------------|
| Full OTel stack (logs, metrics, traces) | 2.2.12 | ADR-016 (PENDING) → **DECIDED REQUIRED** | End-to-end traces; PII scrubbed |
| SLO dashboards + burn alerts | 2.2.12 | ADR-017 (PENDING) → **DECIDED REQUIRED** | Error budget policy enforced in deploy |
| Feature flag system (ADR-018) | 2.2.12 | ADR-018 (PENDING) → **DECIDED REQUIRED** | Per-tenant toggles; kill switch |
| Penetration test (external) | 2.2.13 | ADR-010 (PENDING) → **DECIDED REQUIRED** | Report delivered; critical/high remediated |
| Red team exercise | 2.2.13 | M5 complete | Zero tenant isolation bypass findings |
| Compliance evidence package | 2.2.13 | All ADRs DECIDED | SOC 2/ISO 27001 mapping complete |
| Phase 3 Readiness Package (8 docs) | 2.2.15 | All Phase 2.2 complete | Delivered to PO/XC-03 |

**Open Decisions Blocking M6:** ADR-010, ADR-016, ADR-017, ADR-018 **ALL REQUIRED**
**PO Decisions Required:** All PO decisions; ADR approvals

---

## 3. Dependency Graph

```mermaid
graph TD
    M0[M0: Foundation] --> M1[M1: Vertical Slice]
    M1 --> M2[M2: Multi-Tenant]
    M2 --> M3[M3: Enrichment/Search]
    M3 --> M4[M4: AI Investigation]
    M4 --> M5[M5: Response/Crypto]
    M5 --> M6[M6: Ops/Verification]
    
    ADR003[ADR-003: Service Identity] -.-> M5
    ADR008[ADR-008: Evidence Storage] -.-> M3 & M5
    ADR011[ADR-011: Key Lifecycle] -.-> M5
    ADR012[ADR-012: DR/Anchoring] -.-> M2 & M5 & M6
    ADR014[ADR-014: AI Autonomy] -.-> M4
    ADR016[ADR-016: Observability] -.-> M1(fallback) & M6
    ADR017[ADR-017: SLOs] -.-> M6
    ADR018[ADR-018: Feature Flags] -.-> M2(fallback) & M6
    ADR010[ADR-010: Supply Chain] -.-> M0(basic) & M3 & M6
    
    PO01[PO-01: Prioritization] -.-> M1
    PO06[PO-06: Evidence] -.-> M2 & M3 & M5
    PO07[PO-07: Encryption] -.-> M5
    PO08[PO-08: AI Policy] -.-> M4
    PO09[PO-09: AI Scope] -.-> M4
    PO10[PO-10: Metering] -.-> M4 & M6
    PO12[PO-12: Deployment] -.-> M5 & M6
```

---

## 4. Capacity Estimates (Order of Magnitude)

| Phase | Engineering Weeks | Key Skills | Infrastructure |
|-------|-------------------|------------|----------------|
| **M0** | 4-6 | Backend, DevOps, Kafka, PostgreSQL | K8s dev, Kafka, PostgreSQL |
| **M1** | 4-6 | Backend, Detection, Frontend, Auth | + OpenSearch (dev) |
| **M2** | 4-6 | Backend, Security, Crypto, DevOps | + PITR, Chaos tooling |
| **M3** | 4-6 | Backend, Data, Search, TI integration | + OpenSearch (prod sizing) |
| **M4** | 6-8 | AI/ML, Backend, Security, Prompt Eng | + AI provider accounts |
| **M5** | 6-8 | Crypto, Backend, Security, HSM/KMS | + HSM/Cloud KMS, S3/MinIO |
| **M6** | 8-10 | DevOps, Security, Compliance, SRE | + OTel stack, Pen test vendor |

**Total:** ~36-50 engineering weeks (9-12 months at 4 engineers parallel)
**Critical Path:** ADR-003, ADR-008, ADR-011, ADR-012 decisions → M5 start

---

## 5. Entry/Exit Criteria per Phase

| Phase | Entry Criteria | Exit Criteria |
|-------|----------------|---------------|
| **M0** | Repo cloned; baseline docs read | 203 tests green; contract tests pass; CI/CD runs |
| **M1** | M0 exit; PO-01 approved | Ingest→Detect→Alert→Query works for tenant; demo loads real data |
| **M2** | M1 exit; PO-06 drafted | 3+ tenants isolated; workload keys managed; PITR restore tested |
| **M3** | M2 exit; ADR-008 drafted | Enrichment findings visible; search queries return results |
| **M4** | M3 exit; ADR-014 DECIDED; PO-08 approved | AI investigation returns structured findings; human oversight enforced |
| **M5** | M4 exit; ADR-003,008,011,012 DECIDED; PO-06,07,12 approved | Actions require approval; data encrypted; DR failover tested |
| **M6** | M5 exit; ADR-010,016,017,018 DECIDED | SLOs measured; pen test clean; Phase 3 package delivered |

---

## 6. Risk Register

| Risk | Impact | Likelihood | Mitigation |
|------|--------|------------|------------|
| **R1: ADR Decisions Delayed** | M5/M6 blocked | High | Escalate to PO/XC-03; use fallback designs for M1-M4 |
| **R2: PO-01 Not Approved** | No funding beyond M0 | Medium | M0 delivers value; demonstrate to secure PO-01 |
| **R3: AI Provider Contracts (PO-08)** | M4 blocked | Medium | Mock provider for dev; contractual review parallel |
| **R4: Crypto Library Maturity** | ADR-011/019 delayed | Low | Track NIST PQC; use hybrid; defer pure PQ |
| **R5: OpenSearch Operational Burden** | M3/M6 delayed | Medium | Evaluate managed service; fallback to DB search |
| **R6: HSM/KMS Integration Complexity** | M5 delayed | Medium | Start with Cloud KMS; HSM later if required |
| **R7: Pen Test Findings** | M6 delayed | Medium | Pre-scan with DAST/SAST; fix critical before pen test |
| **R8: Team Capacity** | All phases slip | Medium | Phase-gate reviews; adjust scope not quality |

---

## 7. Phase 3 Readiness Package (Delivered at M6 Exit)

Per Phase 2.2 completion, the following 8 documents constitute the Phase 3 Readiness Package:

| # | Document | Source |
|---|----------|--------|
| 1 | **Phase 2.2 Master Architecture Document** | Consolidation of all 15 workstreams |
| 2 | **Phase 2.2 Final Review Report** | Cross-workstream consistency, identity preservation, open decisions |
| 3 | **Implementation Roadmap (this doc)** | M0-M6 with dependencies |
| 4 | **Architecture Decision Register** | All ADRs with decisions |
| 5 | **Threat Model and Verification Plan** | STRIDE, verification strategy, pen test scope |
| 6 | **Operations Runbook Catalog** | RB-001 through RB-010 + templates |
| 7 | **Compliance Mapping Matrix** | SOC 2, ISO 27001, GDPR control mapping |
| 8 | **Phase 3 Workstream Proposals** | 8 proposed workstreams with entry criteria |

---

## 8. Open Decisions Summary (Blocking Implementation)

| Decision | Blocks Phase | Status | Urgency |
|----------|--------------|--------|---------|
| **PO-01: First funded outcome** | M1+ | **OPEN** | **CRITICAL** — No work beyond M0 without |
| **PO-06: Evidence authority/retention/hold** | M2, M3, M5 | **OPEN** | **HIGH** — Retention config, object storage scope |
| **PO-07: Per-tenant encryption/key ownership** | M5 | **OPEN** | **HIGH** — Key hierarchy, envelope encryption |
| **PO-08: AI autonomy/data policy** | M4 | **OPEN** | **HIGH** — Provider contracts, data egress, autonomy |
| **PO-09: AI scope/metering/fallback** | M4 | **OPEN** | **HIGH** — Quotas, fallback behavior |
| **PO-10: Multi-tenant metering/quotas** | M4, M6 | **OPEN** | **MEDIUM** — Token quotas, capacity planning |
| **ADR-003: Service identity** | M5 | **PENDING** | **CRITICAL** — Unblocks M5 |
| **ADR-008: Evidence storage** | M3, M5 | **PENDING** | **HIGH** — Unblocks object storage |
| **ADR-011: Key lifecycle** | M5 | **PENDING** | **CRITICAL** — Unblocks encryption, DR |
| **ADR-012: DR/Anchoring** | M2, M5, M6 | **PENDING** | **HIGH** — Unblocks DR, verification |
| **ADR-014: AI autonomy** | M4 | **PENDING** | **HIGH** — Unblocks AI workflow |
| **ADR-016: Observability** | M1(fallback), M6 | **PENDING** | **MEDIUM** — Metrics-first for M1 |
| **ADR-017: SLOs** | M6 | **PENDING** | **MEDIUM** — Unblocks error budget policy |
| **ADR-018: Feature flags** | M2(fallback), M6 | **PENDING** | **MEDIUM** — DB config for M2 |
| **ADR-010: Supply chain provenance** | M0(basic), M3, M6 | **PENDING** | **HIGH** — Unblocks SLSA, admission |

**Note:** PO-12 (Deployment Model) and PO-15 (Canonical Event Schema) are **APPROVED** per Architecture Baseline v1.0. They are not open decisions. 13 PO decisions remain open in total (PO-01 through PO-11, PO-13, PO-14).

---

## 9. References

- [Architecture Baseline v1.0](../final-architecture-approval.md)
- [Phase 3.4 ADR Backlog](../phase-3.4-architecture-decision-backlog.md)
- [Product Owner Decision Register](../product-owner-decision-register.md)
- [Vertical Slice Definition](../phase-2/vertical-slice-definition.md) — §5, §8, §9
- All Phase 2.2 workstream documents in `docs/architecture/phase-2/`
- [Implementation Status Tracker](#) — To be maintained during execution