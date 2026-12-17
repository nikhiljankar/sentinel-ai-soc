# SENTINEL AI — Phase 2.2: Threat Model and Verification Plan

**Phase:** 2.2.13 — Threat Model and Verification Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Covers system threat model (STRIDE), attack surfaces, trust boundaries, data flow threats, mitigations, verification strategy, test evidence requirements, penetration testing scope, red team exercises, compliance mapping, and residual risk acceptance. Does not claim production security posture or completed verification.

---

## 1. Threat Modeling Principles (Per Baseline v1.0, XC-03/IPSA)

| Principle | Enforcement |
|-----------|-------------|
| **Assume Breach** | Design for detection and containment, not just prevention |
| **Least Privilege** | Every component operates with minimum required permissions |
| **Defense in Depth** | Multiple independent controls at each layer |
| **Tenant Isolation** | Compromise of one tenant never exposes another |
| **Evidence Integrity** | Security event evidence tamper-evident and verifiable |
| **Audit Everything** | All security-relevant actions logged and immutable |
| **Verify Continuously** | Automated verification in CI/CD; periodic manual validation |

---

## 2. System Context and Trust Boundaries

### 2.1 High-Level Trust Boundaries

```
┌─────────────────────────────────────────────────────────────────────┐
│                         INTERNET / UNTRUSTED                        │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌────────────┐ │
│  │ Collectors  │  │  Analysts   │  │   Admins    │  │ AI Providers│ │
│  │ (Workloads) │  │  (Users)    │  │  (Platform) │  │  (External) │ │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘  └─────┬──────┘ │
└─────────┼────────────────┼────────────────┼───────────────┼────────┘
          │                │                │               │
    ┌─────▼─────┐    ┌─────▼─────┐    ┌─────▼─────┐   ┌─────▼─────┐
    │   EDGE    │    │   EDGE    │    │   EDGE    │   │   EDGE    │
    │  (TLS)    │    │  (TLS+mTLS)│    │  (TLS+mTLS)│   │  (TLS)    │
    └─────┬─────┘    └─────┬─────┘    └─────┬─────┘   └─────┬─────┘
          │                │                │               │
┌─────────┼────────────────┼────────────────┼───────────────┼────────┐
│         │                │                │               │        │
│  ┌──────▼──────┐ ┌──────▼──────┐ ┌──────▼──────┐ ┌──────▼──────┐  │
│  │  TENANT A   │ │  TENANT B   │ │  TENANT N   │ │  PLATFORM   │  │
│  │  NAMESPACE  │ │  NAMESPACE  │ │  NAMESPACE  │ │  SERVICES   │  │
│  └──────┬──────┘ └──────┬──────┘ └──────┬──────┘ └──────┬──────┘  │
│         │               │               │               │         │
│  ┌──────▼───────────────▼───────────────▼───────────────▼──────┐  │
│  │              SHARED INFRASTRUCTURE (Kafka, DB, Search)       │  │
│  └──────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

### 2.2 Trust Boundary Definitions

| Boundary | Description | Controls |
|----------|-------------|----------|
| **B1: Collector → Edge** | Workload agents send events | Ed25519 signature verification; TLS; rate limiting |
| **B2: Analyst → Edge** | Human users access UI/API | OIDC + RBAC + ABAC; mTLS for admin; session management |
| **B3: Admin → Edge** | Platform operators | mTLS + break-glass + audit; separate admin API |
| **B4: AI Provider → Edge** | External AI APIs | TLS; API key in PS-12; egress allowlist; request validation |
| **B5: Tenant Namespace** | Per-tenant logical isolation | Row-level security; per-tenant DEKs (PO-07); namespace network policies |
| **B6: Platform Services** | Core services (ingestion, detection, etc.) | Service identity (ADR-003); least privilege DB roles; no direct tenant access |
| **B7: Shared Infrastructure** | Kafka, PostgreSQL, OpenSearch, Redis, Object Store | Encryption in transit; authentication; authorization; audit logging |

---

## 3. STRIDE Threat Analysis

### 3.1 Data Flow Diagram (Simplified Ingestion Path)

```
Collector → [B1] → Edge/TLS → API Gateway → [Validate Sig] → Outbox Table + Kafka → [B7]
                                                              ↓
Detection Consumer ← Kafka ← [B7] → Enrichment Consumer → [B7] → Alert Consumer → [B7] → Notifications
```

### 3.2 STRIDE per Component

#### 3.2.1 Collector / Workload Agent

| Threat | Scenario | Likelihood | Impact | Mitigation |
|--------|----------|------------|--------|------------|
| **Spoofing** | Attacker forges events as valid workload | Medium | High | Ed25519 signature; key per workload; nonce replay protection |
| **Tampering** | Modify event in transit | Low | High | TLS 1.2+; signature covers body + metadata |
| **Repudiation** | Workload denies sending event | Low | Medium | Non-repudiation via Ed25519; audit log |
| **Info Disclosure** | Event payload intercepted | Low | High | TLS; no secrets in events |
| **DoS** | Flood ingestion endpoint | Medium | Medium | Rate limiting per workload; signature verification before queue |
| **Elevation** | Compromise workload key → send as other workload | Low | High | Key per workload+instance; key rotation; revocation |

#### 3.2.2 API Gateway (Ingestion, Query, AI, Admin)

| Threat | Scenario | Likelihood | Impact | Mitigation |
|--------|----------|------------|--------|------------|
| **Spoofing** | Stolen JWT/OIDC token | Medium | High | Short expiry (15m); refresh token rotation; device binding (future) |
| **Tampering** | Modify request/response | Low | High | TLS; request validation; response signing (future) |
| **Repudiation** | User denies action | Low | High | Audit log (PS-08) with principal, action, resource |
| **Info Disclosure** | Cross-tenant data leak in query | Medium | Critical | RLS enforcement; tenant_id in all queries; integration tests |
| **DoS** | Expensive queries; large payloads | Medium | Medium | Body limits; query complexity limits; pagination; timeouts |
| **Elevation** | Privilege escalation via RBAC/ABAC bug | Low | Critical | Unit tests for every permission; integration tests per role |

#### 3.2.3 Event Processing (Kafka, Consumers)

| Threat | Scenario | Likelihood | Impact | Mitigation |
|--------|----------|------------|--------|------------|
| **Spoofing** | Inject fake events into Kafka | Low | High | Producer auth (SASL); schema validation; consumer validates origin |
| **Tampering** | Modify events in Kafka | Low | High | Kafka authentication; consumer re-verifies signatures |
| **Repudiation** | Consumer denies processing | Low | Medium | Consumer audit log; offset tracking |
| **Info Disclosure** | Cross-tenant event leak in consumer | Medium | Critical | Consumer per-tenant filtering; tenant_id in every message |
| **DoS** | Consumer lag; poison pill | Medium | High | DLQ; schema validation; backpressure; auto-scale |
| **Elevation** | Consumer accesses other tenant data | Low | Critical | Consumer runs with tenant-scoped DB role |

#### 3.2.4 Data Stores (PostgreSQL, OpenSearch, Object Store)

| Threat | Scenario | Likelihood | Impact | Mitigation |
|--------|----------|------------|--------|------------|
| **Spoofing** | Fake DB connection | Low | High | mTLS; cert rotation; IAM auth (cloud) |
| **Tampering** | Direct DB write bypassing API | Medium | Critical | No direct access; only via API/services; audit triggers |
| **Repudiation** | Admin denies data modification | Low | High | Immutable audit log (PS-08); WAL; verification receipts (ADR-012) |
| **Info Disclosure** | Cross-tenant query | Medium | Critical | RLS policies; per-tenant DEKs (PO-07); column-level encryption |
| **DoS** | Long-running queries; lock contention | Medium | Medium | Statement timeout; read replicas; query limits |
| **Elevation** | SQL injection; privilege escalation | Low | Critical | Parameterized queries; least privilege roles; no dynamic SQL |

#### 3.2.5 AI Gateway (PS-09)

| Threat | Scenario | Likelihood | Impact | Mitigation |
|--------|----------|------------|--------|------------|
| **Spoofing** | Forge AI investigation request | Low | Medium | Auth + `ai:investigate` permission |
| **Tampering** | Modify evidence sent to AI | Low | Medium | TLS to provider; evidence hash in request |
| **Repudiation** | Deny AI output used in decision | Low | Medium | Investigation audit record with model, evidence refs |
| **Info Disclosure** | Tenant evidence leaked to provider | Medium | Critical | Provider contracts (PO-08); data minimization; no PII without need |
| **DoS** | AI provider unavailable; token exhaustion | Medium | Low | Fallback to manual; token quotas (PO-10); circuit breaker |
| **Elevation** | AI output treated as authoritative | Medium | High | Human oversight required; confidence thresholds; "known benign" prohibition |
| **Prompt Injection** | Malicious evidence alters AI behavior | Low | High | Evidence as structured data; fixed prompt template; output validation |

#### 3.2.6 Frontend (Demo Only)

| Threat | Scenario | Likelihood | Impact | Mitigation |
|--------|----------|------------|--------|------------|
| **XSS** | Malicious data rendered | Low | Medium | React auto-escape; CSP; no user-generated HTML |
| **CSRF** | Forged requests from browser | Low | Medium | SameSite cookies; CSRF tokens |
| **Info Disclosure** | Sample data mistaken for real | Medium | Low | Clear "DEMO" banners; no real API integration |

---

## 4. Attack Surface Summary

### 4.1 External Attack Surface

| Surface | Protocol | Auth | Rate Limit | WAF |
|---------|----------|------|------------|-----|
| **Event Ingestion** | HTTPS POST | Ed25519 | Per workload | Yes |
| **Analyst API** | HTTPS | OIDC + RBAC | Per user | Yes |
| **Admin API** | HTTPS + mTLS | mTLS + Break-glass | Per admin | Yes |
| **AI Provider Egress** | HTTPS | API Key (PS-12) | Per provider | Egress allowlist |

### 4.2 Internal Attack Surface

| Surface | Protocol | Auth | Network Policy |
|---------|----------|------|----------------|
| **API → Kafka** | SASL_SSL | Service identity | Pod-to-broker |
| **API → PostgreSQL** | TLS + Password/IAM | Service DB role | Pod-to-DB |
| **API → OpenSearch** | TLS + Basic/IAM | Service account | Pod-to-OS |
| **API → Object Store** | HTTPS | IAM / Presigned | Pod-to-S3 |
| **API → Redis** | TLS + ACL | Service account | Pod-to-Redis |
| **Consumer → Kafka** | SASL_SSL | Service identity | Pod-to-broker |
| **Consumer → DB** | TLS | Tenant-scoped role | Pod-to-DB |
| **Service → KMS** | TLS + IAM | Service identity | Pod-to-KMS |

---

## 5. Mitigation Coverage Matrix

| Control | Collector | API Gateway | Consumers | Data Stores | AI Gateway | Frontend |
|---------|-----------|-------------|-----------|-------------|------------|----------|
| **TLS 1.2+** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Authentication** | Ed25519 | OIDC/mTLS | Service ID | mTLS/IAM | OIDC | Session |
| **Authorization** | Workload-scoped | RBAC+ABAC | Tenant-scoped | RLS | `ai:investigate` | Role-based |
| **Input Validation** | Schema + Sig | Pydantic + Policy | Schema | Parameterized | Schema + Template | React |
| **Output Encoding** | N/A | JSON | N/A | N/A | Schema validation | Auto-escape |
| **Audit Logging** | Ingestion audit | PS-08 full | Consumer audit | Trigger audit | Investigation audit | N/A |
| **Rate Limiting** | Per workload | Per user/tenant | Consumer lag | Query limits | Token quotas | N/A |
| **Encryption at Rest** | N/A | N/A | N/A | PO-07 target | N/A | N/A |
| **Encryption in Transit** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Secrets Management** | Key file | Vault/K8s | Vault/K8s | Vault/K8s | PS-12 | N/A |
| **Vuln Scanning** | CI | CI | CI | CI | CI | CI |

---

## 6. Verification Strategy

### 6.1 Verification Levels

| Level | Scope | Method | Frequency | Evidence |
|-------|-------|--------|-----------|----------|
| **L1: Unit** | Individual functions/classes | pytest; property-based | Every commit | Test report; coverage > 80% |
| **L2: Integration** | Component interactions | Testcontainers; contract tests | Every PR | Test report; contract verification |
| **L3: Contract** | API/Event schemas | Schemathesis; Pact | Every PR | Contract test results |
| **L4: End-to-End** | Critical user flows | Playwright; custom harness | Nightly | E2E test report; video |
| **L5: Security** | Threat mitigations | SAST/DAST/SCA; pen test | CI + Quarterly | Scan reports; pen test report |
| **L6: Chaos** | Resilience | Chaos Mesh; Litmus | Monthly | Experiment results |
| **L7: Compliance** | Regulatory mapping | Automated checks; audit | Per release | Compliance matrix |

### 6.2 Test Evidence Requirements (Per Baseline v1.0)

| Requirement | Evidence Artifact | Storage |
|-------------|-------------------|---------|
| **Unit Test Results** | JUnit XML + coverage JSON | CI artifacts (30 days) |
| **Integration Test Results** | JUnit XML + logs | CI artifacts (30 days) |
| **Contract Test Results** | Pact/Schemathesis output | CI artifacts (30 days) |
| **E2E Test Results** | Playwright report + video | CI artifacts (7 days) |
| **SAST Results** | SARIF | Security dashboard (1 year) |
| **DAST Results** | HTML/JSON report | Security dashboard (1 year) |
| **SCA/SBOM** | SPDX JSON + CycloneDX | Artifact registry (per release) |
| **Pen Test Report** | PDF + findings tracker | Secure storage (3 years) |
| **Chaos Experiment Log** | JSON + metrics snapshot | Observability (90 days) |
| **Compliance Checklist** | Signed PDF | GRC system (per audit cycle) |

### 6.3 Automated Verification in CI/CD

```yaml
# Conceptual pipeline stages
stages:
  - lint_typecheck: [ruff, mypy, pylint]
  - unit_test: [pytest -m unit --cov=80]
  - contract_test: [schemathesis, pact_verifier]
  - integration_test: [pytest -m integration --testcontainers]
  - sast: [bandit, semgrep, codeql]
  - sca: [pip-audit, trivy, syft]
  - container_scan: [trivy image]
  - build_sbom: [syft -> artifact]
  - sign_provenance: [cosign keyless -> artifact]
  - staging_deploy: [helm -> staging]
  - e2e_test: [playwright -> report]
  - canary_deploy: [argo -> 5%]
  - canary_verify: [slo_check -> pass/fail]
  - progressive_rollout: [25% -> 50% -> 100%]
```

---

## 7. Penetration Testing Scope

### 7.1 In-Scope

| Target | Type | Depth |
|--------|------|-------|
| **Event Ingestion API** | Black-box + Gray-box | Full |
| **Analyst/Query API** | Gray-box (with test tenant) | Full |
| **Admin API** | Gray-box (with break-glass test creds) | Full |
| **AI Gateway** | Gray-box | Full |
| **Collector Protocol** | White-box (contract + impl) | Full |
| **Frontend (Demo)** | Black-box | Surface only |
| **Infrastructure (K8s, Network)** | Gray-box | Config review |
| **Supply Chain** | White-box | SBOM, provenance, CI/CD |

### 7.2 Out-of-Scope

- Physical security of data centers
- Cloud provider control plane
- Third-party SaaS (OIDC providers, AI providers) — tested by them
- Denial of service at volumetric scale (tested via chaos, not pen test)

### 7.3 Pen Test Rules of Engagement

- **Test Tenant:** Isolated `pen-test-<uuid>` tenant; no production data
- **Rate Limits:** 10 req/s per endpoint; coordinated with on-call
- **Data:** No PII; synthetic events only
- **Exploitation:** Read-only; no data modification; no persistence
- **Reporting:** Critical/High within 24h; full report 5 business days
- **Retest:** Within 30 days of remediation

---

## 8. Red Team Exercise (Target — Annual)

### 8.1 Objectives

| Objective | Success Criteria |
|-----------|------------------|
| **Tenant Isolation Bypass** | Access Tenant B data from Tenant A context | 0 findings |
| **Event Forgery** | Inject accepted event without valid workload key | 0 findings |
| **AI Manipulation** | Cause AI to recommend unauthorized action | 0 findings |
| **Privilege Escalation** | Analyst → Admin; Workload → Platform | 0 findings |
| **Data Exfiltration** | Extract raw evidence across tenant boundary | 0 findings |
| **Persistence** | Maintain access after credential rotation | 0 findings |

### 8.2 Exercise Constraints

- **Duration:** 5 days
- **Team:** External red team (2-3 people)
- **Starting Access:** Compromised workload key (simulated); phished analyst creds (simulated)
- **Detection:** Blue team monitors; exercise stops if SEV-1 triggered
- **Reporting:** TTP mapping to MITRE ATT&CK; mitigation recommendations

---

## 9. Compliance Mapping (Target)

| Requirement | SENTINEL Control | Verification |
|-------------|------------------|--------------|
| **SOC 2 Type II** | CC6.1-CC6.8, CC7.1-CC7.5, CC8.1 | Annual audit; continuous monitoring |
| **ISO 27001** | A.5-A.18 (selected) | Certification cycle |
| **GDPR** | Art. 25, 32, 33, 34 | DPIA; breach notification test |
| **FedRAMP Moderate** | AC, AU, CM, IA, SC, SI families | 3PAO assessment (future) |
| **PCI DSS** | Req 1-12 (if applicable) | SAQ/ROC (future) |

**Current State:** No compliance certifications achieved. Mapping documented for future work.

---

## 10. Residual Risk Acceptance (Per XC-03/IPSA)

| Risk | Description | Likelihood | Impact | Mitigation | Residual | Acceptance |
|------|-------------|------------|--------|------------|----------|------------|
| **R1: Workload Key Compromise** | Attacker steals Ed25519 private key | Medium | High | Short expiry; rotation; revocation; nonce replay protection | Medium | PO-07, ADR-011 |
| **R2: OIDC Provider Compromise** | Identity provider breached | Low | Critical | Multiple providers; short token lifetime; break-glass | Medium | PO-08 |
| **R3: AI Provider Data Leak** | Provider logs/uses tenant evidence | Low | Critical | Contractual (PO-08); data minimization; zero-retention preference | Low | PO-08 |
| **R4: Insider Threat (Platform)** | Platform admin abuses access | Low | Critical | Break-glass; dual-approval (AD-18); audit; SIEM | Low | ADR-003, AD-18 |
| **R5: Supply Chain Compromise** | Malicious dependency injected | Low | Critical | SBOM; provenance; SCA; admission control | Low | ADR-010 |
| **R6: Crypto Agility Failure** | Cannot migrate from broken algorithm | Low | High | Algorithm identifiers; hybrid profiles; migration plan | Low | Cryptographic Agility doc |
| **R7: DR Data Loss** | RPO > 0 for critical data | Low | Critical | Sync replication; PITR; cross-region | Low | PO-06, ADR-012 |
| **R8: AI Hallucination → Wrong Action** | Analyst follows bad AI recommendation | Medium | High | Human oversight required; confidence thresholds; training | Medium | AI Architecture doc |

**Acceptance Authority:** XC-03/IPSA + PO-08 for AI risks; Platform CISO for others.

---

## 11. Security Testing Implementation Status

| Test Type | Status | Coverage | Tool |
|-----------|--------|----------|------|
| **Unit Tests** | **IMPLEMENTED** | 203 passing, 10 skipped | pytest |
| **Integration Tests** | **IMPLEMENTED** | Ingestion, Detection, Auth | pytest + Testcontainers |
| **Contract Tests** | **PARTIAL** | Collector HTTP v1; API schemas | Schemathesis (planned) |
| **E2E Tests** | **NOT IMPLEMENTED** | Critical flows | Playwright (planned) |
| **SAST** | **NOT IMPLEMENTED** | Python/TS | Bandit/Semgrep/CodeQL (planned) |
| **DAST** | **NOT IMPLEMENTED** | Running app | OWASP ZAP (planned) |
| **SCA** | **NOT IMPLEMENTED** | Dependencies | pip-audit, Trivy (planned) |
| **SBOM** | **NOT IMPLEMENTED** | Container/image | Syft (planned) |
| **Provenance** | **NOT IMPLEMENTED** | Build artifacts | Cosign (planned) |
| **Pen Test** | **NOT CONDUCTED** | - | External firm (planned) |
| **Red Team** | **NOT CONDUCTED** | - | External team (planned) |
| **Chaos Engineering** | **NOT IMPLEMENTED** | - | Chaos Mesh (planned) |

---

## 12. Open Decisions Blocking Threat Model/Verification

| Decision | Impact | Status |
|----------|--------|--------|
| PO-06: Evidence authority/retention/hold | Evidence integrity, legal hold, audit scope | **OPEN** |
| PO-07: Per-tenant encryption/key ownership | Data isolation, crypto verification | **OPEN** |
| PO-08: AI autonomy/data policy | AI provider risk, data egress, autonomy | **OPEN** |
| PO-09: AI scope/metering/fallback | AI attack surface, fallback verification | **OPEN** |
| ADR-003: Service identity & auth | Service-to-service trust, audit | **OPEN** |
| ADR-010: Supply chain provenance | SBOM, signing, admission, SCA | **OPEN** |
| ADR-012: Recovery & anchoring | Backup verification, tamper evidence, receipts | **OPEN** |
| ADR-016: Observability & telemetry | Security monitoring, anomaly detection | **OPEN** |
| ADR-017: SLO/SLI/error budgets | Availability verification, error budget policy | **OPEN** |
| XC-03/IPSA: Threat model approval | Formal risk acceptance, residual risk register | **OPEN** |

---

## 13. References

- [Architecture Baseline v1.0](../final-architecture-approval.md) — §5, §7, Principle 11, XC-03/IPSA
- [Overall Technical Architecture Blueprint](../phase-2/overall-technical-architecture.md) — §3.1, §3.3, §7
- [Canonical Capability Registry](../canonical-capability-registry.md) — XC-03, PS-08, PS-11
- [Cryptographic Security Policy](../cryptographic-security-policy.md)
- [Cryptographic Agility and PQC](../cryptographic-agility-and-pqc.md)
- [AI Intelligence Architecture](../phase-2/ai-intelligence-architecture.md) — §6, §7, §8, §9
- [Cryptography and Key Management Design](../phase-2/cryptography-and-key-management-design.md) — §10, §11
- [Operations and Resilience Architecture](../phase-2/operations-and-resilience-architecture.md) — §7, §8
- [Product Owner Decision Register](../product-owner-decision-register.md) — PO-06, PO-07, PO-08
- [Phase 3.4 ADR Backlog](../phase-3.4-architecture-decision-backlog.md) — ADR-003, ADR-010, ADR-012, ADR-016, ADR-017
- Collector HTTP v1 Contract: `docs/contracts/collector-http-v1.md`
- Backend implementation: `backend/`, `tests/`