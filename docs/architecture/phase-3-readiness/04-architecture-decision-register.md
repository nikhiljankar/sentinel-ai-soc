# SENTINEL AI — Phase 3 Readiness Package: Document 4 of 8
## Architecture Decision Register (Consolidated)

**Package:** Phase 3 Readiness Package
**Document:** 4/8 — Architecture Decision Register
**Source:** `docs/architecture/phase-2/architecture-decision-register.md`
**Status:** Validated; 6 DECIDED, 14 PENDING/PROPOSED

---

## ADR Status Summary

| Status | Count | ADRs |
|--------|-------|------|
| **DECIDED** (Frozen in Baseline v1.0) | 9 | ADR-001, 002, 004, 005, 006, 007, 009, 015, 020 |
| **PENDING** (Await PO/XC-03) | 10 | ADR-003, 008, 010, 011, 012, 013, 014, 016, 017, 018 |
| **PROPOSED** (Candidate) | 1 | ADR-019 |
| **TOTAL** | 20 | |

---

## Decided ADRs (Frozen — No Changes Permitted)

| ADR | Title | Key Decision | Workstream Impact |
|-----|-------|--------------|-------------------|
| **ADR-001** | Modular Monolith Architecture | Single FastAPI deployment; strict module boundaries; shared kernel only | All (2.2.3 primary) |
| **ADR-002** | Event-Driven Processing with Kafka | Transactional outbox; consumers per pipeline; exactly-once via idempotency | 2.2.5, 2.2.1, 2.2.7, 2.2.12 |
| **ADR-004** | Tenant Isolation Model | Single PostgreSQL + RLS on `tenant_id`; namespace isolation in Kafka | All (2.2.2 primary) |
| **ADR-005** | Collector HTTP v1 Contract | Ed25519 signature over canonical message; nonce replay protection; frozen | 2.2.5, 2.2.11, 2.2.1 |
| **ADR-006** | Canonical Event Schema | OCSF 1.2.0 aligned; versioned via `schema_version`; JSONB metadata | 2.2.5, 2.2.6, 2.2.7 |
| **ADR-007** | Detection Rule Engine | SQL-like DSL or Python callables; versioned rules; idempotent evaluation | 2.2.7 |
| **ADR-009** | Alert and Incident Lifecycle | Finding→Alert→Incident→Response Actions; all transitions audited | 2.2.7, 2.2.8 |
| **ADR-015** | API Versioning and Contract Evolution | URL versioning (/api/v1/); additive-only changes; contract tests; 2-version deprecation | 2.2.8 |
| **ADR-020** | Frontend Architecture | React/TS/Vite demo with sample data; no API integration; design validation only | 2.2.9 |

---

## Pending ADRs (Require Decision Before Implementation)

### Critical Path (Block M5 — Must Resolve First)

| ADR | Title | Blocks | Decision Needed | Owner |
|-----|-------|--------|-----------------|-------|
| **ADR-003** | Service Identity & Inter-Service Auth | M5: Response actions, DR, encryption | mTLS/SPIFFE vs OAuth2 vs HMAC vs JWT | Platform + XC-03 |
| **ADR-011** | Key Lifecycle Management (HSM/KMS) | M5: Per-tenant DEKs, encryption, DR | Cloud KMS vs Vault vs Hardware HMS vs Hybrid | Crypto + PO-07 |
| **ADR-008** | Evidence Object Storage | M3/M5: Raw evidence, PCAPs, forensic images | S3/MinIO vs PostgreSQL LO vs Cloud Native vs Distributed FS | Data + PO-06 |
| **ADR-012** | Disaster Recovery & Tamper-Evident Anchoring | M2/M5/M6: RPO/RTO, backup encryption, receipts | Full DR vs Pilot Light vs Backup-only; KSI/blockchain/cloud ledger | Platform + PO-06,07 |

### High Priority (Block M3/M4)

| ADR | Title | Blocks | Decision Needed | Owner |
|-----|-------|--------|-----------------|-------|
| **ADR-014** | AI Autonomy Boundaries | M4: Investigation workflow | Strict Advisory vs Auto-Resolve vs Policy-Driven vs No AI | AI + PO-08, PO-09 |
| **ADR-013** | GRC Content Licensing | M4: AI output, enrichment | Open Only vs Licensed Feeds vs AI Output Policy vs Hybrid | Legal + AI |
| **PO-08** | AI Autonomy/Data Policy | M4: Provider contracts, data egress | Provider contracts, zero-retention, autonomy level | PO + AI + Legal |
| **PO-06** | Evidence Authority/Retention | M2/M3/M5: Retention config, legal hold | Retention periods, legal hold process, export | PO + Legal |
| **PO-07** | Per-Tenant Encryption/Key Ownership | M5: Key hierarchy, envelope encryption | DEK per tenant, HSM integration, rotation | PO + Crypto |
| **ADR-010** | Supply Chain Provenance | M0(basic)/M3/M6: SBOM, signing, admission | SLSA Level 3 vs 2 vs Basic vs Minimal | Security + XC-03 |

### Medium Priority (Block M6)

| ADR | Title | Blocks | Decision Needed | Owner |
|-----|-------|--------|-----------------|-------|
| **ADR-016** | Observability & Telemetry Standards | M6: OTel, logs, metrics, traces | Full OTel vs Metrics-First vs Cloud Native vs Hybrid | Platform + PO-10,12 |
| **ADR-017** | SLO/SLI Definitions & Error Budgets | M6: Release gating, on-call priority | Per-Capability vs Platform vs Customer-Facing vs Minimal | Platform + PO-10,12 |
| **ADR-018** | Feature Flag & Configuration Management | M2(fallback)/M6: Safe rollout, per-tenant toggles | LaunchDarkly/Unleash vs Custom DB vs ConfigMap vs Hybrid | Platform + PO-12 |

### Future (Proposed)

| ADR | Title | Status | Notes |
|-----|-------|--------|-------|
| **ADR-019** | Collector HTTP v2 (Post-Quantum Hybrid) | PROPOSED | Candidate in `collector-http-v2-candidate.md`; hybrid Ed25519+ML-DSA-65 |

---

## ADR Dependency Graph

```
ADR-011 (Key Lifecycle) ──▶ ADR-003 (Service Identity)
       │                         │
       ▼                         ▼
ADR-008 (Evidence Storage) ◀── ADR-012 (DR/Anchoring)
       │
       ▼
ADR-019 (Collector v2)

ADR-013 (GRC Licensing) ──▶ ADR-014 (AI Autonomy)
       │                         │
       ▼                         ▼
    PO-08 (AI Policy) ◀───────┘

ADR-016 (Observability) ──▶ ADR-017 (SLOs) ──▶ ADR-018 (Feature Flags)
```

---

## Decision Authority Matrix

| ADR Category | Approver |
|--------------|----------|
| Platform Architecture (001, 002, 004, 015, 020) | Platform Lead |
| Security/Crypto (003, 005, 010, 011, 012, 019) | XC-03/IPSA + Crypto Lead |
| Data/Evidence (006, 008) | Data Lead + PO-06, PO-07 |
| Detection/Response (007, 009) | Detection Lead + PO-09 |
| AI/ML (013, 014) | AI Lead + PO-08, Legal |
| Observability/Reliability (016, 017, 018) | Platform Lead + PO-10 |

---

## Phase 3 Action Items

1. **Convene ADR Decision Forum** for critical cluster (ADR-003, 011, 008, 012) — single session recommended
2. **Schedule PO Decisions** — PO-01, PO-06, PO-07, PO-08, PO-09, PO-10, PO-12
3. **Track ADR Status** in architecture decision log (this document serves as baseline)
4. **Phase 3 Workstreams** — Each proposed workstream (Document 8) maps to resolved ADRs