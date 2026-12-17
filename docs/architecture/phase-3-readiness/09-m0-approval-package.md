# SENTINEL AI — Phase 3 M0 Approval Package

**Phase:** 3.0 — M0 Foundation ("Walking Skeleton")
**Status:** Draft for approval; not an implementation authorization.
**Baseline:** Architecture Baseline v1.0 frozen 2026-12-06; Phase 2.2 workstreams complete.
**Source Documents:** Implementation Roadmap (§2 M0), ADR Register, PO Decision Register, Overall Technical Architecture, Phase 2.2 Final Review.

---

## 1. PO-01 Decision and Business Justification

### 1.1 Decision Required
**PO-01 — Product scope, customer outcomes and sequence**
- **Question:** Which customer outcomes and capability groups are in initial product scope, and what sequence is funded?
- **Status:** **OPEN** — No approved record exists.

### 1.2 Business Justification for M0
M0 is the **minimum viable foundation** to validate the technical architecture end-to-end for a single tenant before committing to funded customer outcomes. It answers:

| Risk | M0 Mitigation |
|------|---------------|
| Architecture integration risk | Proves ingestion → storage → query path works with frozen contracts |
| Tenant isolation verification | Validates RLS + namespace boundaries in a deployed environment |
| Contract stability | Exercises Collector HTTP v1, canonical event schema, API versioning under test |
| Operational baseline | Establishes CI/CD, contract tests, structured logging, health endpoints |
| Decision deferral | M0 has **zero blocking PO/ADR decisions** — all M0 dependencies are DECIDED |

### 1.3 Candidate Default (Not Approved)
> Retain the blueprint as long-term scope, deliver one measurable SIEM/SOC incident workflow first, and gate later domains on shared platform and customer evidence.

**PO-01 was approved 2026-12-06** (SIEM/SOC-first staged delivery; first outcome: one-tenant alert-to-decision workflow with synthetic data). M0 still proceeds on the **architecture baseline alone**; PO-01 approval funds M1 and defines the first customer outcome.

---

## 2. M0 Objectives, Scope and Exclusions

### 2.1 Objective
**End-to-end event ingestion → storage → query for a single tenant on multi-tenant infrastructure. No detection, no AI, no multi-tenant operations.**

M0 operates with **single-tenant data provisioned** on a **multi-tenant schema with RLS enforced** (ADR-004). The infrastructure is multi-tenant ready; only one tenant is provisioned and exercised in M0. Cross-tenant queries are blocked by RLS policy; `app.current_tenant` is set per request and cannot be overridden by the client.

### 2.2 In Scope
| Capability | Description |
|------------|-------------|
| Collector HTTP v1 | Ed25519-signed ingestion; nonce replay protection; frozen contract |
| Transactional outbox | Durable event persistence; Kafka publish path (adapter only) |
| Canonical event schema | OCSF 1.2.0 aligned; versioned; JSONB metadata; schema validation |
| Tenant-scoped API + RLS | Single-tenant API; PostgreSQL RLS enforced; cross-tenant queries blocked |
| Structured logging | JSON logs; correlation IDs; PII-scrubbed |
| Health endpoints | `/health`, `/ready`; liveness/readiness probes |
| CI/CD pipeline | Lint, unit, contract, build gates; PR verification |
| SBOM + container scan | Syft + Trivy in CI (basic SLSA Level 2 subset) |

### 2.3 Explicitly Out of Scope (Deferred to M1+)
| Capability | Deferred To | Reason |
|------------|-------------|--------|
| Detection rule engine | M1 | ADR-007 DECIDED but requires M0 foundation first |
| Alert/incident lifecycle | M1 | ADR-009 DECIDED; depends on findings |
| Analyst API (query events/findings/alerts) | M1 | Requires detection output |
| Frontend API integration | M1 | ADR-020 DECIDED; demo uses sample data only |
| OIDC authentication + RBAC | M1 | ADR-004 DECIDED; M0 uses single-tenant context only |
| Prometheus metrics (RED) | M1 | ADR-016 PENDING; metrics-first fallback |
| Multi-tenant workload provisioning | M2 | PS-03; requires ADR-018 (feature flags) |
| Evidence object storage (WORM) | M3/M5 | ADR-008 PENDING; PO-06/07 open |
| AI gateway | M4 | ADR-014 PENDING; PO-08/09 open |
| Disaster recovery (full DR) | M5/M6 | ADR-012 PENDING; PO-06/07/11 open |
| Supply chain SLSA Level 3 | M6 | ADR-010 PENDING; XC-03 approval |

---

## 3. M0 Deliverables and Acceptance Criteria

| # | Deliverable | Workstream | Acceptance Criteria | Verification Method |
|---|-------------|------------|---------------------|---------------------|
| **M0.1** | Collector HTTP v1 implementation | 2.2.5, 2.2.11 | All contract tests pass (`test_collector_http_contract.py`); Ed25519 sign/verify; nonce replay rejection; body size limits enforced | Automated contract test suite (Schemathesis) |
| **M0.2** | Transactional outbox + Kafka adapter | 2.2.5 | Events written to `event_outbox` atomically with acceptance; local worker can publish to Kafka (opt-in); **replay from outbox table** reproduces canonical events | Integration test: ingest → outbox → replay → schema validation |
| **M0.3** | Canonical event schema + storage | 2.2.5 | Schema validation on ingest; OCSF 1.2.0 field mapping verified; `schema_version` column populated; JSONB metadata queryable | Schema validation tests + manual OCSF mapping review |
| **M0.4** | Tenant-scoped API + RLS | 2.2.2, 2.2.4 | Single-tenant context enforced; cross-tenant query returns 0 rows; RLS policies active on all tables; `app.current_tenant` session variable set per request | Cross-tenant isolation test suite (10 test cases) |
| **M0.5** | Structured logging + /health | 2.2.12 | JSON logs with `timestamp`, `level`, `tenant_id`, `correlation_id`, `event_id`; `/health` returns 200; `/ready` reflects DB/broker connectivity | Log format tests; health endpoint contract tests |
| **M0.6** | CI/CD pipeline + contract tests | 2.2.8, 2.2.13 | PR gates: `ruff`, `mypy`, `pytest` (unit), contract tests, `docker build`; main branch protected; artifact upload | GitHub Actions workflow; branch protection rules verified |
| **M0.7** | SBOM generation + container scan | 2.2.13 | `syft` produces SPDX SBOM; `trivy` scans container image; results uploaded as CI artifacts; no CRITICAL/HIGH unmitigated | CI artifact inspection; Trivy SARIF upload |

### 3.1 Test Baseline (Entry Gate for M0)
- **203 tests passing, 10 skipped** (8 PostgreSQL unavailable, 2 Redpanda unavailable)
- All M0 deliverables must maintain or improve this baseline
- No new test failures introduced by M0 work

---

## 4. Required Infrastructure and Resources

### 4.1 Development / Pilot Environment (Minimum)
| Component | Specification | Notes |
|-----------|---------------|-------|
| **Compute** | 2x API replicas (2 vCPU, 4 GiB each) | Stateless FastAPI; horizontal scaling via replicas |
| **Database** | PostgreSQL 16 (single instance, 4 vCPU, 16 GiB) | RLS enabled; PITR configured; connection pooling (PgBouncer) |
| **Message Broker** | Redpanda/Kafka (3 brokers, 2 vCPU, 4 GiB each) | Topic: `sentinel.events.v1`; retention 7 days; replication factor 3. **M0: adapter implemented; operational publishing opt-in; not required for M0 exit** |
| **Object Storage** | MinIO (3 nodes, 4 vCPU, 8 GiB, 500 GiB each) | S3-compatible; for future evidence storage (M0: unused) |
| **Search** | OpenSearch (2 nodes, 4 vCPU, 16 GiB) | For future projection (M0: unused) |
| **CI/CD** | GitHub Actions (self-hosted runners) | Linux AMD64; Docker; Trivy; Syft; cosign |
| **Secrets** | HashiCorp Vault (dev mode) or cloud KMS | Workload Ed25519 keys; JWT signing keys; DB credentials |
| **Observability** | Prometheus + Grafana (dev) | Metrics endpoint `/metrics`; log aggregation (Loki optional) |

### 4.2 Network and Security
- **TLS termination** at ingress (cert-manager + Let's Encrypt or internal CA)
- **Network policies**: API ↔ DB, API ↔ Broker, API ↔ Vault only
- **No public exposure** of DB, broker, Vault, MinIO, OpenSearch
- **Collector ingress**: dedicated path `/api/v1/tenants/{tenant_id}/events` with rate limiting (100 req/s per workload key)

### 4.3 Team Resources (Estimated)
| Role | Allocation | Duration |
|------|------------|----------|
| Platform Engineer (backend) | 1.0 FTE | 4 weeks |
| Platform Engineer (infra/CI) | 0.5 FTE | 4 weeks |
| Security Engineer (review) | 0.25 FTE | 4 weeks |
| QA / Test Engineer | 0.5 FTE | 4 weeks |

---

## 5. Dependencies on ADR-003, ADR-011, ADR-008, ADR-012

| ADR | Title | M0 Impact | Resolution Required By | Current Status |
|-----|-------|-----------|------------------------|----------------|
| **ADR-003** | Service Identity & Inter-Service Auth | **None for M0** — single-process monolith; no service-to-service calls. Required for M5 (response actions, DR, encryption). | M5 | PENDING (Options: mTLS/SPIFFE, OAuth2, HMAC, JWT) |
| **ADR-011** | Key Lifecycle Management (HSM/KMS) | **None for M0** — Ed25519 workload keys stored in DB; no envelope encryption. Required for M5 (per-tenant DEKs, encryption, DR). | M5 | PENDING (Options: Cloud KMS, Vault, Hardware HSM, Hybrid) |
| **ADR-008** | Evidence Object Storage | **None for M0** — raw evidence in relational `raw_event_payloads` table. Required for M3 (search consumer) and M5 (evidence integrity). | M3/M5 | PENDING (Options: S3/MinIO, PostgreSQL LO, Cloud Native, Distributed FS) |
| **ADR-012** | Disaster Recovery & Tamper-Evident Anchoring | **None for M0** — basic PITR only. Required for M2 (restore test), M5/M6 (full DR). | M2/M5/M6 | PENDING (Options: Full DR, Pilot Light, Backup/Restore, Anchoring) |

**Conclusion:** **M0 has zero blocking ADR dependencies.** All M0 deliverables depend only on DECIDED ADRs (001, 002, 004, 005, 006, 015, 020). The four PENDING ADRs above affect M2+ and are explicitly deferred with fallbacks documented in the roadmap.

---

## 6. Required Approvals and Unresolved Decisions

### 6.1 Approvals Required Before M0 Start
| Approval | Authority | Status | Notes |
|----------|-----------|--------|-------|
| **M0 Funding** | Product Owner | **REQUIRED** | PO-01 **not required** for M0; M0 validates architecture. PO-01 **approved 2026-12-06** for M1 funding. |
| **Infrastructure Provisioning** | Platform Lead / Ops | **REQUIRED** | Dev/pilot environment per §4 |
| **Security Architecture Review** | XC-03 / IPSA | **REQUIRED** | Validate tenant isolation, collector auth, secrets handling |
| **CI/CD Pipeline Approval** | Platform Lead | **REQUIRED** | Branch protection, artifact signing, scan gates |

### 6.2 Open Decisions Not Blocking M0 (Block M1+)
| Decision | ID | Status | Blocks | Owner |
|----------|-----|--------|--------|-------|
| **Blocking M0** | — | — | **None** | — |
| Product scope / first customer outcome | PO-01 | APPROVED 2026-12-06 | M1 funding | Product Owner |
| Tenant operating model (SaaS/hosted/on-prem) | PO-02 | OPEN | M2+ topology | Product Owner + Security |
| Parent/child tenants, MSP delegation | PO-03 | OPEN | M2+ tenancy | Product Owner |
| Deployment/connectivity modes | PO-04 | OPEN | Packaging | Product Owner + Platform |
| Data classification/residency | PO-05 | OPEN | M3+ evidence, AI | Product Owner + Legal |
| Evidence authority/retention/legal hold | PO-06 | OPEN | M2 config, M3 search, M5 evidence | Product Owner + Legal |
| Per-tenant encryption/key ownership | PO-07 | OPEN | M5 encryption | Product Owner + Crypto |
| AI autonomy/data policy | PO-08 | OPEN | M4 AI | Product Owner + AI + Legal |
| Integration portfolio | PO-09 | OPEN | M3 enrichment | Product Owner + Domain |
| Metering/quotas/noisy neighbor | PO-10 | OPEN | M6 SLOs | Product Owner + Platform |
| Availability/recovery/support commitments | PO-11 | OPEN | M6 SLOs/DR | Product Owner + SRE |
| IPSA appointment and procedures | — | OPEN | Internal product security | Product Owner + Security |

### 6.3 ADR Decisions Not Required for M0
All 10 PENDING ADRs and 1 PROPOSED ADR are **explicitly not required for M0**. Fallbacks are documented in the roadmap for M1-M3 where they first become relevant.

---

## 7. M0 Implementation Milestones and Security Gates

### 7.1 Milestones (4-Week Sprint)

| Week | Milestone | Deliverables | Gate |
|------|-----------|--------------|------|
| **W1** | **Foundation** | PostgreSQL + RLS schema; Kafka topic creation (adapter config); CI pipeline skeleton; Vault dev setup | **Infra Ready**: DB migrated to v10; Kafka topics exist; CI runs lint/unit |
| **W2** | **Ingestion Core** | Collector HTTP v1 endpoint; Ed25519 verification; transactional outbox; raw event storage | **Contract Tests Pass**: `test_collector_http_contract.py` 100% green |
| **W3** | **Schema + Query** | Canonical event schema validation; normalized event storage; event query API; outbox worker (local, opt-in Kafka publish) | **Integration Test**: ingest → store → query → replay from outbox → schema valid |
| **W4** | **Hardening** | Structured logging; health endpoints; SBOM + Trivy in CI; cross-tenant isolation tests; documentation | **M0 Exit Criteria** (below) |

### 7.2 Security Gates (Must Pass Before M0 Complete)

| Gate | Criteria | Verification |
|------|----------|--------------|
| **G1: Collector Authentication** | Ed25519 signature verified; nonce replay rejected (10-min TTL); invalid signature returns 401; body size limit enforced (1 MiB) | Contract tests + manual penetration test (OWASP ASVS L1) |
| **G2: Tenant Isolation** | Cross-tenant query returns 0 rows; RLS policies active on all tables; `app.current_tenant` cannot be overridden by client | Automated isolation test suite (10 cases) + code review |
| **G3: Secrets Management** | No secrets in logs, code, or container images; workload Ed25519 **public keys** stored in DB (raw); JWT **validation** keys in Vault (RS256 JWKS); TLS 1.2+ at ingress (infrastructure) | Trivy scan + manual secrets audit |
| **G4: Supply Chain** | SBOM generated (SPDX); container image scanned (Trivy); no CRITICAL/HIGH unmitigated; base image pinned to digest | CI artifact review |
| **G5: Audit Trail** | All ingestion events produce audit record (actor, tenant, action, timestamp, outcome); audit table append-only | Audit log inspection + trigger verification |
| **G6: Health & Observability** | `/health` returns 200; `/ready` reflects DB/broker connectivity; JSON logs with required fields; correlation IDs propagated | Contract tests + log format validation |

### 7.3 M0 Exit Criteria (Definition of Done)

| Criterion | Threshold | Evidence |
|-----------|-----------|----------|
| All M0.1–M0.7 acceptance criteria met | 100% | Automated test reports |
| Security Gates G1–G6 passed | 100% | Gate verification records |
| Test baseline maintained | ≥203 passed, ≤10 skipped | `pytest` output |
| Zero CRITICAL/HIGH vulnerabilities in container | 0 | Trivy SARIF |
| CI/CD pipeline green on `main` | 5 consecutive runs | GitHub Actions history |
| Architecture decision log updated | M0 decisions recorded | ADR register append |
| Threat model updated with M0 findings | New threats documented | Threat model v1.1 |

---

## 8. Approval Request

This package requests **approval to proceed with M0 implementation** under the following constraints:

1. **No PO-01 approval required** to start M0 — M0 validates architecture, not customer outcomes (PO-01 since approved 2026-12-06)
2. **No pending ADR decisions required** — all M0 dependencies are DECIDED
3. **Infrastructure and security approvals (§6.1) are mandatory prerequisites**
4. **M0 exit criteria (§7.3) are the acceptance gate for M1 readiness**
5. **PO-01 approved 2026-12-06; PO-13 approved (date not supplied)**; M1 planning may begin after M0 exit evidence

---

## 9. References

- [Final Architecture Approval — Baseline v1.0](../final-architecture-approval.md)
- [Implementation Roadmap](../phase-2/implementation-roadmap.md#2-m0-foundation-weeks-1-4---walking-skeleton)
- [Architecture Decision Register](../phase-2/architecture-decision-register.md)
- [Product Owner Decision Register](../product-owner-decision-register.md#po-01--product-scope-customer-outcomes-and-sequence)
- [Overall Technical Architecture](../phase-2/overall-technical-architecture.md)
- [Phase 2.2 Final Review](../phase-2/phase-2.2-final-review.md)
- [Collector HTTP v1 Contract](../../contracts/collector-http-v1.md)
- [Canonical Capability Registry](../canonical-capability-registry.md)

---

## 10. Repository Implementation Status (M0 pre-authorization)

This section records actual repository evidence; it does not grant approval.

| Item | Status | Evidence |
|------|--------|----------|
| PostgreSQL RLS migration (ADR-004) | IMPLEMENTED BUT NOT FULLY VERIFIED | `backend/database/migrations.py` `_migration_11` (30 tenant tables + `tenants`); real-PG test `tests/test_postgres_rls.py` skips without a DSN |
| Tenant-context propagation | IMPLEMENTED BUT NOT FULLY VERIFIED | `set_current_tenant` in `backend.database.connection`; set in `backend.identity.auth`; unit test `tests/test_tenant_context.py` |
| Restricted runtime role | IMPLEMENTED BUT NOT FULLY VERIFIED | `infra/postgres/init/01-app-roles.sql`, `docker-compose.yml` (migrator vs `sentinel_app`) |
| Collector HTTP v1 + outbox + worker + Kafka adapter | IMPLEMENTED AND VERIFIED | `tests/test_collector_http_contract.py`, `tests/test_outbox.py`, `backend/events/kafka_bus.py` |
| PostgreSQL runtime config | IMPLEMENTED BUT NOT FULLY VERIFIED | `docker-compose.yml`, `SENTINEL_POSTGRES_DSN`; real-PG tests skip without DSN |
| CI/CD + supply chain | IMPLEMENTED BUT NOT FULLY VERIFIED | `.github/workflows/ci.yml` (test, postgres, build, gitleaks, pip-audit, syft, trivy, cosign); not executed locally |
| Health endpoints | IMPLEMENTED AND VERIFIED | `/health`, `/health/live`, `/health/ready`, `/ready` in `backend/main.py` |
| Frontend/API integration | NOT IMPLEMENTED (deferred by ADR-020) | `frontend/` is demo-only, no API calls |

Corrections to earlier drafts: health paths are `/health`, `/health/live`,
`/health/ready` (plus `/ready` alias), not `/health` + `/ready`; the CI/CD
pipeline now exists at `.github/workflows/ci.yml`; PostgreSQL migrations now
reach version 11.

---

**Document Control**
- **Author:** Architecture Team
- **Reviewers:** Platform Lead, Product Owner, XC-03/IPSA, Security Lead
- **Next Review:** M0 Exit Review (Week 4)
- **Classification:** Internal — Architecture Approval Package