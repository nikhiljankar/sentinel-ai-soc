# SENTINEL AI — Phase 3 Readiness Package: Document 1 of 8
## Phase 2.2 Master Architecture Document (Consolidated)

**Package:** Phase 3 Readiness Package
**Document:** 1/8 — Master Architecture Document
**Source:** `docs/architecture/phase-2/phase-2.2-master-architecture-document.md`
**Status:** Validated per Final Review; ready for Phase 3 planning.

---

## Executive Summary

This document consolidates all 15 Phase 2.2 workstream specifications into a single reference architecture for SENTINEL AI. It preserves the frozen Architecture Baseline v1.0 (2026-12-06) including all 20 AD domains, 21 CAP identities, 4 STR identities, and PO-12/PO-15 approved decisions.

**Key Architecture Decisions (Frozen):**
- Modular monolith (FastAPI) with strict module boundaries
- Event-driven processing via Kafka with transactional outbox
- Tenant isolation via PostgreSQL RLS + namespace separation
- Collector HTTP v1 with Ed25519 signatures (contract frozen)
- Canonical event schema aligned to OCSF 1.2.0
- Deterministic detection → alert → incident workflow
- AI advisory only (PS-09 gateway, human oversight required)
- No production readiness, exactly-once, or autonomous AI claims

**Open Decisions Blocking Implementation (18 total, 4 critical):**
- ADR-003 Service Identity, ADR-011 Key Lifecycle, ADR-008 Evidence Storage, ADR-012 DR/Anchoring (block M5)
- PO-08 AI Policy, ADR-014 AI Autonomy, PO-06 Evidence, PO-07 Encryption (block M3/M4)
- PO-01 Prioritization (blocks all work beyond M0)

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         SENTINEL AI — Phase 2.2 Architecture                │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  COLLECTORS (Workloads)          ANALYSTS (Users)          ADMINS          │
│       │                              │                          │           │
│       ▼                              ▼                          ▼           │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                        EDGE / API GATEWAY (PS-01)                   │   │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌───────────┐  │   │
│  │  │  Ingestion  │  │   Query     │  │    AI       │  │  Admin    │  │   │
│  │  │  /events    │  │  /api/v1/*  │  │  /ai/*      │  │  /admin/* │  │   │
│  │  └─────────────┘  └─────────────┘  └─────────────┘  └───────────┘  │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                       │
│         ┌──────────────────────────┼──────────────────────────┐           │
│         ▼                          ▼                          ▼           │
│  ┌─────────────┐           ┌─────────────┐           ┌─────────────┐     │
│  │   KAFKA     │           │  POSTGRESQL │           │  REDIS      │     │
│  │  (Backbone) │           │  (RLS +     │           │  (Cache/    │     │
│  │             │           │   Outbox)   │           │   Sessions) │     │
│  └─────────────┘           └─────────────┘           └─────────────┘     │
│         │                          │                          │           │
│  ┌──────┴──────┐           ┌────────┴────────┐           ┌────────┐     │
│  │             │           │                 │           │        │     │
│  ▼             ▼           ▼                 ▼           ▼        ▼     │
│ ┌─────┐   ┌─────┐   ┌─────────┐      ┌────────────┐ ┌────────┐ ┌─────┐ │
│ │Detec│   │Enrich│   │ Alert   │      │  OpenSearch│ │ Object │ │ AI  │ │
│ │tion │   │ment  │   │ /Incident│      │  (Search)  │ │ Store  │ │ GW  │ │
│ └─────┘   └─────┘   └─────────┘      └────────────┘ └────────┘ └─────┘ │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Capability Map (Baseline v1.0 → Implementation)

| AD Domain | CAP Identity | Status | Workstream |
|-----------|--------------|--------|------------|
| AD-01 Event Ingestion | PS-04, STR-01 | ✅ Implemented | 2.2.1, 2.2.5 |
| AD-02 Asset Inventory | PS-02 | ✅ Implemented | 2.2.6 |
| AD-03 Evidence Management | PS-03, PS-12 | 🔄 Designed | 2.2.6, 2.2.11 |
| AD-12 Detection | STR-02 | ✅ Implemented | 2.2.7 |
| AD-13 Investigation | PS-09 | 🔄 Designed | 2.2.7, 2.2.10 |
| AD-14 Threat Intelligence | AD-14 | 🔄 Designed | 2.2.6 |
| AD-15 Alerting | AD-15, STR-03 | ✅ Implemented | 2.2.7 |
| AD-16 Incident Management | AD-16, STR-04 | ✅ Implemented | 2.2.7 |
| AD-17 Response Playbooks | AD-17 | 🔄 Designed | 2.2.7 |
| AD-18 Response Actions | AD-18, PS-06 | 🔄 Designed | 2.2.7 |
| AD-19 Reporting | AD-19 | 🔄 Designed | 2.2.6 |
| AD-20 GRC Integration | AD-20, XC-03 | 🔄 Designed | 2.2.6, 2.2.10 |

| PS Capability | Status | Workstream |
|---------------|--------|------------|
| PS-01 API Gateway | ✅ Implemented | 2.2.8 |
| PS-02 Identity Resolution | ✅ Implemented | 2.2.4 |
| PS-03 Source Management | ✅ Implemented | 2.2.5 |
| PS-04 Event Ingestion | ✅ Implemented | 2.2.5 |
| PS-06 Approval Workflow | 🔄 Designed | 2.2.7 |
| PS-08 Audit | ✅ Implemented | 2.2.4 (cross-cutting) |
| PS-09 AI Gateway | 🔄 Designed | 2.2.10 |
| PS-11 Observability | 🔄 Partial | 2.2.12 |
| PS-12 Key Management | 🔄 Designed | 2.2.11 |
| PS-13 Deployment/Tenancy | ✅ Implemented | 2.2.2 |

---

## Frozen Contracts (Baseline v1.0)

| Contract | Version | Status | Location |
|----------|---------|--------|----------|
| Collector HTTP v1 | v1 | **FROZEN** | `docs/contracts/collector-http-v1.md` |
| Canonical Event Schema | OCSF 1.2.0+ext | **FROZEN** | PO-15 approved |
| API Gateway OpenAPI | v1 | **FROZEN** | `docs/contracts/` |
| AI Investigation API | v1 | **FROZEN** | 2.2.10 design |
| Cryptographic Verification Receipt | v1 | **CONTRACT** | `docs/contracts/cryptographic-verification-receipt-v1.md` |

---

## Implementation Roadmap Summary (M0-M6)

| Phase | Weeks | Focus | Key Decisions Required |
|-------|-------|-------|------------------------|
| **M0** | 1-4 | Foundation: Ingest→Store→Query | None (all DECIDED) |
| **M1** | 5-8 | Vertical Slice: Detect→Alert→Analyst | PO-01 |
| **M2** | 9-12 | Multi-Tenant: Workloads, PITR, Chaos | PO-06, ADR-018(fallback) |
| **M3** | 13-16 | Enrichment/Search: TI, OpenSearch | ADR-008, PO-06 |
| **M4** | 17-22 | AI Investigation: Gateway, Oversight | ADR-014, PO-08, PO-09 |
| **M5** | 23-28 | Response/Crypto: Actions, Encryption, DR | **ADR-003, 008, 011, 012** |
| **M6** | 29-36 | Ops/Verification: SLOs, Pen Test, Phase 3 Pkg | ADR-010, 016, 017, 018 |

**Critical Path:** ADR-003 → ADR-011 → ADR-008 → ADR-012 (must resolve for M5)

---

## Repository Baseline (Verified)

| Metric | Value |
|--------|-------|
| **Test Baseline** | 203 passed, 10 skipped (8 PostgreSQL, 2 Redpanda) |
| **Implemented Capabilities** | 14/28 (Ingestion, Auth, Detection, Alerts, API, Logging, Health, Frontend Demo) |
| **Designed Capabilities** | 10/28 (Encryption, DR, AI Flow, Service Identity, Observability, SLOs, Flags, Supply Chain) |
| **Not Started Capabilities** | 4/28 (Collector v2, Proprietary AI, Production Frontend, Certifications) |
| **Frozen Contracts** | 5/5 referenced, 0 modified |
| **Code Modifications** | 0 (documentation only) |

---

## Phase 3 Readiness

This Master Document, combined with the other 7 package documents, establishes the validated architecture foundation for Phase 3 workstream planning. All identities preserved, contracts honored, decisions catalogued, and implementation status honestly reported.

**Next Step:** Phase 3 workstream proposals (Document 8) detail 8 proposed workstreams with entry criteria derived from M6 exit criteria.