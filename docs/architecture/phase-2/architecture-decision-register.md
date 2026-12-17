# SENTINEL AI — Phase 2.2: Architecture Decision Register

**Phase:** 2.2.14 — Architecture Decision Register (ADR)
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Consolidates all Architecture Decision Records (ADRs) from Phase 2.2 workstreams. Includes ADRs from Phase 3.4 backlog that are in-scope for Phase 2.2 deliverables. Each ADR follows the standard format: Context, Decision, Consequences, Status, Links. ADRs marked **DECIDED** are frozen in baseline v1.0. ADRs marked **PROPOSED** or **PENDING** require PO/XC-03 approval before implementation.

---

## 1. ADR Index

| ID | Title | Status | Workstream | Owner | Baseline v1.0 |
|----|-------|--------|------------|-------|---------------|
| ADR-001 | Modular Monolith Architecture | **DECIDED** | 2.2.3 | Platform | ✅ |
| ADR-002 | Event-Driven Processing with Kafka | **DECIDED** | 2.2.5 | Platform | ✅ |
| ADR-003 | Service Identity and Inter-Service Auth | **PENDING** | 2.2.4, 2.2.11, 2.2.13 | Platform | ❌ |
| ADR-004 | Tenant Isolation Model (Namespace + RLS) | **DECIDED** | 2.2.2 | Platform | ✅ |
| ADR-005 | Collector HTTP v1 Contract (Ed25519) | **DECIDED** | 2.2.5, 2.2.11 | Platform | ✅ |
| ADR-006 | Canonical Event Schema (OCSF-aligned) | **DECIDED** | 2.2.5 | Platform | ✅ |
| ADR-007 | Detection Rule Engine Architecture | **DECIDED** | 2.2.7 | Detection | ✅ |
| ADR-008 | Evidence Object Storage | **PENDING** | 2.2.6 | Data | ❌ |
| ADR-009 | Alert and Incident Lifecycle | **DECIDED** | 2.2.7 | Detection | ✅ |
| ADR-010 | Supply Chain Provenance (SBOM, Signing) | **PENDING** | 2.2.13 | Security | ❌ |
| ADR-011 | Key Lifecycle Management (HSM/KMS) | **Vault-first approved; production hierarchy PENDING** | 2.2.11 | Crypto | ❌ |
| ADR-012 | Disaster Recovery and Tamper-Evident Anchoring | **PENDING** | 2.2.12, 2.2.11, 2.2.13 | Platform | ❌ |
| ADR-013 | GRC Content Licensing and Attribution | **PENDING** | 2.2.10 | Legal/AI | ❌ |
| ADR-014 | AI Autonomy Boundaries and Human Oversight | **PENDING** | 2.2.10 | AI | ❌ |
| ADR-015 | API Versioning and Contract Evolution | **DECIDED** | 2.2.8 | Platform | ✅ |
| ADR-016 | Observability and Telemetry Standards | **PENDING** | 2.2.12 | Platform | ❌ |
| ADR-017 | SLO/SLI Definitions and Error Budgets | **PENDING** | 2.2.12 | Platform | ❌ |
| ADR-018 | Feature Flag and Configuration Management | **DECIDED** | 2.2.12 | Platform | ✅ |
| ADR-019 | Collector HTTP v2 (Post-Quantum Hybrid) | **PROPOSED** | 2.2.11 | Crypto | ❌ |
| ADR-020 | Frontend Architecture (Demo vs. Production) | **DECIDED** | 2.2.9 | Frontend | ✅ |

**Status Summary:** 10 DECIDED, 9 PENDING, 1 PROPOSED = 20 ADRs total.

---

## 2. Decided ADRs (Frozen in Baseline v1.0)

### ADR-001: Modular Monolith Architecture

Founder v1.1 distinguishes development, production and release acceptance. Architecture and individual ADR dependencies continue to apply to local development.

**Context:** Need to balance deployment simplicity with domain isolation. Microservices add operational overhead; monolith risks coupling.

**Decision:** Single FastAPI deployment unit with strict internal module boundaries. Each capability (PS-xx, AD-xx) is a Python package with explicit public API. No cross-module imports of private symbols. Shared kernel only for core types (tenant_id, event_id, etc.).

**Consequences:**
- ✅ Simple deployment, debugging, transactions
- ✅ Clear module ownership; team autonomy via package boundaries
- ⚠️ Scaling is per-process (all modules scale together)
- ⚠️ Requires discipline to maintain boundaries (enforced by `import-linter` in CI)

**Status:** **DECIDED** — Frozen in baseline v1.0
**Links:** [Service and Subsystem Architecture](../phase-2/service-and-subsystem-architecture.md#2), `backend/` package structure

### ADR-002: Event-Driven Processing with Kafka

**Context:** Ingestion, detection, enrichment, alerting must be decoupled for resilience and replay. Synchronous chains create cascading failures.

**Decision:** Kafka as backbone. Transactional outbox pattern for ingestion → Kafka atomicity. Consumers per pipeline stage (detection, enrichment, alerting). Topics per stage with retention. Exactly-once semantics via idempotent consumers + offset management.

**Consequences:**
- ✅ Decoupled pipelines; independent scaling; replay capability
- ✅ Durability via Kafka replication; backpressure handling
- ⚠️ Operational complexity (Kafka expertise required)
- ⚠️ Eventual consistency between stages (ms to s)

**Status:** **DECIDED** — Frozen in baseline v1.0
**Links:** [Event Processing Detailed Design](../phase-2/event-processing-detailed-design.md#3), `backend/events/service.py`

### ADR-004: Tenant Isolation Model (Namespace + RLS)

**Context:** Multi-tenancy is mandatory. Data leakage between tenants is unacceptable. Row-level security (RLS) provides database-enforced isolation.

**Decision:** Single PostgreSQL database. `tenant_id` column on all tables. RLS policies enforce `tenant_id = current_setting('app.current_tenant')`. Application sets session variable per request. No cross-tenant queries possible. Namespace isolation in Kafka (topic per tenant or tenant_id in message).

**Consequences:**
- ✅ Database-enforced isolation; no application bypass
- ✅ Simple schema; shared infrastructure
- ⚠️ RLS performance overhead (mitigated by indexes)
- ⚠️ Schema changes must preserve RLS

**Status:** **DECIDED** — Frozen in baseline v1.0
**Links:** [Deployment and Tenancy Architecture](../phase-2/deployment-and-tenancy-architecture.md#4), `backend/identity/auth.py`

### ADR-005: Collector HTTP v1 Contract (Ed25519)

**Context:** Collectors (workload agents) must authenticate and prove event integrity without shared secrets. Asymmetric signatures enable key rotation and non-repudiation.

**Decision:** HTTPS POST to `/api/v1/events`. Ed25519 signature over canonical message: `SENTINEL-EVENT-INGEST-V1\n<METHOD>\n<PATH>\n<TIMESTAMP>\n<NONCE>\n<SHA256(BODY)>`. Signature in `X-Sentinel-Signature` header. Nonce replay protection (10-min TTL). Public keys provisioned via PS-03, stored in `event_workload_keys`.

**Consequences:**
- ✅ Strong authentication; non-repudiation; key rotation without coordination
- ✅ No shared secrets; workload keys independently revocable
- ⚠️ Collector must manage private key securely
- ⚠️ Clock sync required (10-min window)

**Status:** **DECIDED** — Frozen in baseline v1.0
**Links:** [Event Processing Detailed Design](../phase-2/event-processing-detailed-design.md#2), [Cryptography and Key Management](../phase-2/cryptography-and-key-management-design.md#2.1), `docs/contracts/collector-http-v1.md`

### ADR-006: Canonical Event Schema (OCSF-aligned)

**Context:** Detection rules, enrichment, search, and export need a stable, well-defined event schema. OCSF provides industry alignment.

**Decision:** Canonical schema based on OCSF 1.2.0 with SENTINEL extensions. Stored in `canonical_security_events` table. Fields: `event_id`, `tenant_id`, `timestamp`, `event_type`, `severity`, `actor`, `target`, `metadata` (JSONB), `raw_ref`. Schema validated on ingestion; versioned via `schema_version` column.

**Consequences:**
- ✅ Stable contract for detection, search, export
- ✅ OCSF alignment enables tooling interoperability
- ⚠️ Schema evolution requires migration (expand-contract)
- ⚠️ JSONB flexibility vs. query performance tradeoff

**Status:** **DECIDED** — Frozen in baseline v1.0
**Links:** [Event Processing Detailed Design](../phase-2/event-processing-detailed-design.md#2.2), `backend/events/schemas.py`

### ADR-007: Detection Rule Engine Architecture

**Context:** Detection must be expressive, performant, and auditable. Rules define threat logic; findings are deterministic outputs.

**Decision:** Rule engine evaluates normalized events against registered rules. Rules: SQL-like DSL (compiled to Python AST) or native Python callables. Each rule produces `Finding` with `rule_id`, `confidence`, `evidence_refs`. Rules versioned; evaluation is idempotent per event. Findings stored in `findings` table with severity, status, MITRE tags.

**Consequences:**
- ✅ Deterministic, auditable detection; rule versioning
- ✅ Expression power via Python; performance via compilation
- ⚠️ Rule authoring requires code review (security boundary)
- ⚠️ DSL limits vs. Python flexibility balance

**Status:** **DECIDED** — Frozen in baseline v1.0
**Links:** [Detection, Investigation, Response Design](../phase-2/detection-investigation-response-design.md#4), `backend/detections/`

### ADR-009: Alert and Incident Lifecycle

**Context:** Findings must be triaged into alerts; alerts escalated to incidents; incidents drive response. State machines must be auditable.

**Decision:** 
- **Finding** → (auto/grouping) → **Alert** (states: `open`, `investigating`, `resolved_benign`, `escalated`)
- **Alert** → (analyst/escalation) → **Incident** (states: `open`, `investigating`, `contained`, `eradicated`, `recovering`, `closed`)
- **Incident** → (commander approval) → **Response Actions** (AD-18)
- All transitions audited (PS-08) with actor, rationale, timestamp.

**Consequences:**
- ✅ Clear workflow; audit trail; human oversight gates
- ✅ Separation of detection (automated) vs. response (authorized)
- ⚠️ State machine complexity; requires UI/UX alignment

**Status:** **DECIDED** — Frozen in baseline v1.0
**Links:** [Detection, Investigation, Response Design](../phase-2/detection-investigation-response-design.md#5), `backend/alerts/`, `backend/incidents/`

### ADR-015: API Versioning and Contract Evolution

**Context:** APIs must evolve without breaking collectors, analysts, or integrations. Contract testing ensures compatibility.

**Decision:** 
- **URL Versioning:** `/api/v1/...` (major versions only)
- **Minor Changes:** Additive only (new fields, new endpoints, new optional params)
- **Contract Tests:** Schemathesis for OpenAPI; Pact for consumer-driven contracts
- **Deprecation:** 2 minor versions notice; `Deprecation` header; sunset date
- **Collector Contract:** Separate versioning (`collector-http-v1.md` frozen)

**Consequences:**
- ✅ Predictable evolution; automated compatibility verification
- ✅ Collector stability (separate frozen contract)
- ⚠️ Requires discipline; no breaking changes in v1

**Status:** **DECIDED** — Frozen in baseline v1.0
**Links:** [API and Integration Contracts](../phase-2/api-and-integration-contracts.md#2), `docs/contracts/`

### ADR-020: Frontend Architecture (Demo vs. Production)

**Context:** Frontend is a React/TypeScript/Vite demo for design validation only. Not production-ready; no API integration.

**Decision:** Frontend uses sample data (`frontend/src/sampleData.ts`). No backend API calls. Components demonstrate UI patterns for: event timeline, detection rules, alert queue, investigation panel, incident dashboard. Tailwind CSS + shadcn/ui. TypeScript strict mode.

**Consequences:**
- ✅ Fast iteration on UX; no backend coupling
- ✅ Clear boundary: demo ≠ production
- ⚠️ Production frontend requires separate architecture (auth, real API, state management)

**Status:** **DECIDED** — Frozen in baseline v1.0
**Links:** [Frontend Architecture](../phase-2/frontend-architecture.md), `frontend/`

---

## 3. Pending ADRs (Require PO/XC-03 Approval)

### ADR-003: Service Identity and Inter-Service Auth

**Context:** Services (API, consumers, AI gateway) call each other and shared infrastructure. Need mutual authentication and authorization without user context.

**Options:**
1. **mTLS + SPIFFE:** Service mesh (Istio/Linkerd) issues identities; automatic mTLS.
2. **OAuth2 Client Credentials:** Each service has client_id/secret; token exchange via auth service.
3. **Shared Secret + HMAC:** Pre-shared keys per service pair; request signing.
4. **JWT Service Tokens:** Auth service issues short-lived JWTs with `service_id` claim; services verify.

**Decision Required:** Select approach. Impacts ADR-011 (key management), ADR-016 (observability), deployment model.

**Status:** **PENDING** — Blocked on PO-12 (deployment model), ADR-011
**Owner:** Platform
**Links:** [Identity and Authorization Architecture](../phase-2/identity-and-authorization-architecture.md#9), [Cryptography and Key Management](../phase-2/cryptography-and-key-management-design.md#8), [Threat Model](../phase-2/threat-model-and-verification-plan.md#3.2.2)

### ADR-008: Evidence Object Storage

**Context:** Raw event payloads, PCAPs, memory dumps, forensic images exceed relational DB capacity. Need scalable, durable, encrypted object storage with per-tenant isolation.

**Options:**
1. **S3/MinIO + Presigned URLs:** Standard object store; API generates presigned GET/PUT.
2. **PostgreSQL Large Objects (LO):** Native DB; simpler ops; size/performance limits.
3. **Cloud Provider Native (GCS, Azure Blob):** Managed; integrated IAM; vendor lock-in.
4. **Distributed FS (Ceph, SeaweedFS):** Self-hosted; complex ops.

**Decision Required:** Select primary + fallback. Define encryption envelope (ADR-011), retention (PO-06), access control.

**Status:** **PENDING** — Blocked on PO-06 (evidence authority), PO-07 (encryption), ADR-011
**Owner:** Data
**Links:** [Data and Evidence Architecture](../phase-2/data-and-evidence-architecture.md#4), [Cryptography and Key Management](../phase-2/cryptography-and-key-management-design.md#6)

### ADR-010: Supply Chain Provenance (SBOM, Signing)

**Context:** Executive Order 14028; SLSA framework. Need verifiable build provenance, SBOM, and admission control.

**Options:**
1. **Full SLSA Level 3:** Hermetic builds; provenance; signed artifacts; two-party review.
2. **SLSA Level 2:** Provenance generation; SBOM; signed container images; automated checks.
3. **Basic:** SBOM (Syft); container signing (Cosign keyless); Trivy scanning; no provenance.
4. **Minimal:** Dependency scanning only (pip-audit); no signing.

**Decision Required:** Select target level. Impacts CI/CD, build infrastructure, admission control (Kyverno/Gatekeeper).

**Status:** **PENDING** — Blocked on PO-12 (deployment model), XC-03 approval
**Owner:** Security
**Links:** [Operations and Resilience](../phase-2/operations-and-resilience-architecture.md#11), [Threat Model](../phase-2/threat-model-and-verification-plan.md#6)

### ADR-011: Key Lifecycle Management (HSM/KMS)

Founder v1.1 approves purpose-specific separation alongside tenant-scoped Vault-first keys. Production hierarchy, named custody and deployment evidence remain open.

**Context:** Encryption keys (data, service, workload, AI) need provisioning, rotation, revocation, import/export, HSM integration. ADR-003, ADR-008, ADR-012 depend on this.

**Options:**
1. **Cloud KMS (AWS/Azure/GCP) Native:** Managed HSM; IAM policies; per-tenant key policies.
2. **HashiCorp Vault + Transit:** Self-hosted; multi-cloud; PKI, KMS, secrets in one.
3. **Hardware HSM (Thales, nCipher, CloudHSM):** FIPS 140-2 Level 3; highest assurance; complex ops.
4. **Hybrid:** Cloud KMS for data keys; HSM for root keys; Vault for service identities.

**Decision Required:** Select architecture. Define key hierarchy (per-tenant DEKs), rotation schedules, compromise response, import/export for portability.

**Founder decision recorded 2026-12-10:** Select Vault Transit as the initial provider for a tenant-scoped cryptographic boundary. Use separate workload policies for Transit and secret delivery. Keep the interface extensible to future cloud KMS, customer-managed providers and HSMs.

**Status:** Provider direction approved. Production custody, data-class hierarchy, key schedules and recovery authorities remain pending under PO-07, ADR-003 and ADR-008. The foundation boundary is exercised on isolated data. Production integrations require their own approval and evidence.
**Owner:** Crypto
**Links:** [Cryptography and Key Management](../phase-2/cryptography-and-key-management-design.md#3), [Operations and Resilience](../phase-2/operations-and-resilience-architecture.md#10)

### ADR-012: Disaster Recovery and Tamper-Evident Anchoring

**Context:** RPO/RTO targets (PO-06), backup encryption (ADR-011), verification receipts (cryptographic verification receipt contract), independent anchoring for audit integrity.

**Options:**
1. **Full DR:** Cross-region warm standby; synchronous DB replication; Kafka MirrorMaker; automated failover (RTO < 15m, RPO = 0).
2. **Pilot Light:** Core infra in DR; data sync; manual failover (RTO < 1h, RPO < 5m).
3. **Backup/Restore Only:** PITR + object store CRR; manual rebuild (RTO < 4h, RPO < 24h).
4. **Anchoring:** Merkle tree of audit logs → KSI/blockchain/cloud ledger (AWS QLDB, Azure Confidential Ledger).

**Decision Required:** Select DR tier per data class (critical/standard/archive). Define anchoring mechanism and verification receipt issuance.

**Status:** **PENDING** — Blocked on PO-06, PO-07, ADR-011
**Owner:** Platform
**Links:** [Operations and Resilience](../phase-2/operations-and-resilience-architecture.md#5), [Cryptography and Key Management](../phase-2/cryptography-and-key-management-design.md#12)

### ADR-013: GRC Content Licensing and Attribution

**Context:** Detection rules, MITRE mappings, threat intel enrichment may incorporate licensed content (MITRE ATT&CK®, STIX, commercial TI feeds). AI-generated content (investigation summaries) raises copyright questions.

**Options:**
1. **Open Source Only:** Use only MITRE (permitted), STIX, open TI feeds. No commercial feeds.
2. **Licensed Feeds:** Procure licenses for commercial TI; track attribution in enrichment metadata.
3. **AI Output Policy:** AI outputs are derivative works; define ownership, licensing, attribution requirements.
4. **Hybrid:** Open core; licensed add-ons per tenant; AI outputs marked "advisory only, no warranty."

**Decision Required:** Define content policy. Impacts ADR-014 (AI autonomy), enrichment pipeline, export/compliance.

**Status:** **PENDING** — Blocked on PO-08 (AI data policy), Legal review
**Owner:** Legal/AI
**Links:** [AI Intelligence Architecture](../phase-2/ai-intelligence-architecture.md#10), [Data and Evidence Architecture](../phase-2/data-and-evidence-architecture.md#5)

### ADR-014: AI Autonomy Boundaries and Human Oversight

**Context:** AI investigations are advisory. Must define: what AI can/cannot recommend; when human confirmation required; "known benign" prohibition; confidence thresholds for auto-escalation.

**Options:**
1. **Strict Advisory:** AI only produces findings + recommendations; human decides all dispositions.
2. **Auto-Resolve Low Risk:** AI can auto-resolve `benign` findings below confidence threshold with analyst review sampling.
3. **Policy-Driven:** Tenant configures AI autonomy level (strict / assisted / semi-auto) per detection type.
4. **No AI in Loop:** AI only for summarization; detection→alert→analyst unchanged.

**Decision Required:** Select model. Impacts ADR-013 (licensing), PO-08, PO-09, investigation workflow.

**Status:** **PENDING** — Blocked on PO-08, PO-09
**Owner:** AI
**Links:** [AI Intelligence Architecture](../phase-2/ai-intelligence-architecture.md#9), [Detection, Investigation, Response Design](../phase-2/detection-investigation-response-design.md#6)

### ADR-016: Observability and Telemetry Standards

**Context:** Need unified logging, metrics, tracing across all capabilities. OpenTelemetry is standard; but schema, sampling, cardinality, PII scrubbing need decisions.

**Options:**
1. **Full OTel:** Logs, metrics, traces via OTel Collector; Loki + Prometheus + Tempo/Grafana.
2. **Metrics-First:** Prometheus metrics + structured JSON logs; tracing optional (sampling 1%).
3. **Cloud Provider Native:** CloudWatch/Cloud Monitoring/Stackdriver; less portable.
4. **Hybrid:** OTel SDK in apps; export to cloud + local stack.

**Decision Required:** Select stack. Define: metric naming (Prometheus conventions), log schema (ECS/OTel), trace sampling (10% + error 100%), PII scrubbing rules, tenant label propagation.

**Status:** **PENDING** — Blocked on PO-12 (deployment), ADR-017
**Owner:** Platform
**Links:** [Operations and Resilience](../phase-2/operations-and-resilience-architecture.md#7), [Threat Model](../phase-2/threat-model-and-verification-plan.md#6)

### ADR-017: SLO/SLI Definitions and Error Budgets

**Context:** Need measurable reliability targets per capability. Error budget policy drives release gating and on-call prioritization.

**Options:**
1. **Per-Capability SLOs:** Each PS/AD defines SLIs/SLOs; error budget tracked per capability.
2. **Platform SLOs:** Aggregate SLOs (ingestion, detection, API); tenant-weighted.
3. **Customer-Facing Only:** SLOs only for external APIs; internal pipelines best-effort.
4. **Minimal:** Availability + latency only; no error budget enforcement.

**Decision Required:** Select model. Define SLIs, targets, measurement windows, burn alerts, budget policy (freeze at 50%, page at 2x).

**Status:** **PENDING** — Blocked on PO-10 (metering), PO-12, ADR-016
**Owner:** Platform
**Links:** [Operations and Resilience](../phase-2/operations-and-resilience-architecture.md#2), [Threat Model](../phase-2/threat-model-and-verification-plan.md#6)

### ADR-018: Feature Flag and Configuration Management

**Context:** Need safe rollout, per-tenant toggles, kill switches. Configuration hierarchy: defaults → tenant → environment → runtime.

**Options:**
1. **LaunchDarkly/Unleash:** Managed flag service; targeting; analytics; cost.
2. **Custom + DB:** `feature_flags` table; tenant overrides; API for evaluation; simple.
3. **ConfigMap + Reload:** K8s ConfigMap; app watches for changes; no per-tenant.
4. **Hybrid:** DB for tenant flags; ConfigMap for platform flags; client-side evaluation.

**Decision Required:** Select approach. Define: flag lifecycle (create → rollout → cleanup), audit, emergency kill switch, migration from old config.

**Status:** **DECIDED** — Founder approval recorded 2026-12-10.
**Decision:** Use proprietary server-side evaluation with typed, version-controlled secure defaults and database-backed tenant overrides. Precedence runs from the optional feature's checked-in default to the authenticated tenant override, then to an authoritative deployment-wide emergency disable. Unverified optional configuration disables the feature. The emergency setting takes effect before querying tenant configuration. Revisions are append-only and audited, and rollback is a new revision that restores an earlier value or the default. Apply additive migrations and stage rollout by tenant. Mandatory platform security controls are unconditional.
**Owner:** Platform
**Links:** [Operations and Resilience](../phase-2/operations-and-resilience-architecture.md#9), [Deployment and Tenancy Architecture](../phase-2/deployment-and-tenancy-architecture.md#5)

### ADR-019: Collector HTTP v2 (Post-Quantum Hybrid)

**Context:** Collector HTTP v1 uses Ed25519 (vulnerable to CRQC). Need migration path to PQ-hybrid signatures before CRQC threat materializes.

**Options:**
1. **Hybrid Ed25519 + ML-DSA-65:** Dual signatures; verify either; new workloads get v2 keys.
2. **Pure ML-DSA-65:** Single PQ signature; break compatibility; require collector update.
3. **KEM + Signature:** ML-KEM-768 for key exchange + ML-DSA for signing; TLS-like.
4. **Wait for Standards:** NIST PQC finalized 2024; libraries maturing 2025-2026; defer.

**Decision Required:** Select migration strategy. Impacts collector SDK, key provisioning (PS-03), contract versioning.

**Status:** **PROPOSED** — Candidate design in `docs/contracts/collector-http-v2-candidate.md`
**Owner:** Crypto
**Links:** [Cryptography and Key Management](../phase-2/cryptography-and-key-management-design.md#9), `docs/contracts/collector-http-v2-candidate.md`

---

## 4. ADR Lifecycle and Governance

### 4.1 ADR States

| State | Meaning | Transition |
|-------|---------|------------|
| **PROPOSED** | Draft under review | → PENDING (if needs approval) or DECIDED (if trivial) |
| **PENDING** | Awaiting PO/XC-03 decision | → DECIDED (approved) or REJECTED |
| **DECIDED** | Approved and frozen | → SUPERSEDED (by new ADR) |
| **REJECTED** | Not approved | → PROPOSED (revised) |
| **SUPERSEDED** | Replaced by newer ADR | Final |

### 4.2 Approval Authorities

| ADR Category | Approver |
|--------------|----------|
| **Platform Architecture** (ADR-001, 002, 004, 015, 020) | Platform Lead |
| **Security/Crypto** (ADR-003, 005, 010, 011, 012, 019) | XC-03/IPSA + Crypto Lead |
| **Data/Evidence** (ADR-006, 008) | Data Lead + PO-06, PO-07 |
| **Detection/Response** (ADR-007, 009) | Detection Lead + PO-09 |
| **AI/ML** (ADR-013, 014) | AI Lead + PO-08, Legal |
| **Observability/Reliability** (ADR-016, 017, 018) | Platform Lead + PO-10 |

### 4.3 ADR Template

```markdown
# ADR-XXX: Title

**Status:** PROPOSED | PENDING | DECIDED | REJECTED | SUPERSEDED
**Date:** YYYY-MM-DD
**Deciders:** [Roles/Names]
**Consulted:** [Roles/Names]

## Context
[Problem statement; forces; assumptions]

## Decision
[Chosen option; rationale]

## Consequences
### Positive
- ...
### Negative
- ...
### Risks
- ...

## Alternatives Considered
| Option | Pros | Cons | Verdict |
|--------|------|------|---------|

## Links
- Related ADRs: ADR-XXX, ADR-YYY
- Workstream: 2.2.X
- Baseline: v1.0 section
```

---

## 5. Cross-ADR Dependencies

```mermaid
graph TD
    ADR003[ADR-003: Service Identity] --> ADR011[ADR-011: Key Lifecycle]
    ADR003 --> ADR016[ADR-016: Observability]
    ADR008[ADR-008: Evidence Storage] --> ADR011
    ADR008 --> ADR012[ADR-012: DR/Anchoring]
    ADR011 --> ADR012
    ADR011 --> ADR019[ADR-019: Collector v2]
    ADR013[ADR-013: GRC Licensing] --> ADR014[ADR-014: AI Autonomy]
    ADR014 --> ADR009[ADR-009: Alert/Incident]
    ADR016 --> ADR017[ADR-017: SLOs]
    ADR017 --> ADR018[ADR-018: Feature Flags]
    ADR005[ADR-005: Collector v1] --> ADR019
```

**Critical Path:** ADR-011 (Key Lifecycle) unblocks ADR-003, ADR-008, ADR-012, ADR-019. ADR-013/014 (AI) unblock investigation workflow. ADR-016/017/018 (Observability) unblock operations readiness.

---

## 6. References

- [Architecture Baseline v1.0](../final-architecture-approval.md) — §5, §7
- [Phase 3.4 ADR Backlog](../phase-3.4-architecture-decision-backlog.md)
- [Product Owner Decision Register](../product-owner-decision-register.md)
- [Canonical Capability Registry](../canonical-capability-registry.md)
- All Phase 2.2 workstream documents in `docs/architecture/phase-2/`