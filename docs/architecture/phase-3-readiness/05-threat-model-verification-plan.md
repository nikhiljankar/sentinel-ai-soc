# SENTINEL AI — Phase 3 Readiness Package: Document 5 of 8
## Threat Model and Verification Plan

**Package:** Phase 3 Readiness Package
**Document:** 5/8 — Threat Model and Verification Plan
**Source:** `docs/architecture/phase-2/threat-model-and-verification-plan.md`
**Status:** Validated; STRIDE complete, verification levels defined, pen test scope ready.

---

## Threat Model Summary (STRIDE)

### System Context
```
Internet → Edge/TLS → API Gateway → Kafka → Consumers → PostgreSQL/OpenSearch/Object Store
                ↓              ↓           ↓
            Collectors    Analysts      Admins
              (Ed25519)    (OIDC)      (mTLS)
```

### Top Threats by Component

| Component | Top Threats (STRIDE) | Key Mitigations |
|-----------|---------------------|-----------------|
| **Collector/Ingestion** | Spoofing (forged events), Tampering (in-transit), DoS (flood) | Ed25519 sig + nonce, TLS 1.2+, rate limiting per workload |
| **API Gateway** | Spoofing (stolen JWT), Info Disclosure (cross-tenant), DoS (expensive queries) | Short JWT expiry, RLS enforcement, body limits + pagination |
| **Event Processing** | Spoofing (fake Kafka events), Info Disclosure (cross-tenant leak), DoS (poison pill) | Producer auth, consumer tenant filtering, schema validation + DLQ |
| **Data Stores** | Tampering (direct DB write), Info Disclosure (cross-tenant query), Elevation (SQLi) | No direct access, RLS policies, parameterized queries |
| **AI Gateway** | Info Disclosure (evidence to provider), Elevation (AI output as authority), Prompt Injection | Provider contracts (PO-08), human oversight required, evidence-as-data |
| **Frontend (Demo)** | XSS, CSRF, Info Disclosure (sample data mistaken for real) | React auto-escape, CSP, SameSite, clear DEMO banners |

### Trust Boundaries (7 Defined)

| Boundary | Controls |
|----------|----------|
| B1: Collector → Edge | Ed25519 verification, TLS, rate limiting |
| B2: Analyst → Edge | OIDC + RBAC/ABAC, session management |
| B3: Admin → Edge | mTLS + break-glass + audit |
| B4: AI Provider → Edge | TLS, API key in PS-12, egress allowlist |
| B5: Tenant Namespace | RLS, per-tenant DEKs (PO-07), network policies |
| B6: Platform Services | Service identity (ADR-003), least privilege DB roles |
| B7: Shared Infrastructure | Encryption in transit, auth, authorization, audit logging |

### Residual Risks (Accepted per XC-03/IPSA)

| Risk | Residual | Acceptance |
|------|----------|------------|
| R1: Workload Key Compromise | Medium | PO-07, ADR-011 |
| R2: OIDC Provider Compromise | Medium | PO-08 |
| R3: AI Provider Data Leak | Low | PO-08 |
| R4: Insider Threat (Platform) | Low | ADR-003, AD-18 |
| R5: Supply Chain Compromise | Low | ADR-010 |
| R6: Crypto Agility Failure | Low | Crypto Agility doc |
| R7: DR Data Loss | Low | PO-06, ADR-012 |
| R8: AI Hallucination → Wrong Action | Medium | AI Architecture doc |

---

## Verification Strategy

### Verification Levels (L1-L7)

| Level | Scope | Method | Frequency | Evidence Artifact |
|-------|-------|--------|-----------|-------------------|
| **L1: Unit** | Functions/classes | pytest; property-based | Every commit | JUnit XML + coverage JSON |
| **L2: Integration** | Component interactions | Testcontainers; contract tests | Every PR | JUnit XML + logs |
| **L3: Contract** | API/Event schemas | Schemathesis; Pact | Every PR | Contract test results |
| **L4: End-to-End** | Critical user flows | Playwright; custom harness | Nightly | Playwright report + video |
| **L5: Security** | Threat mitigations | SAST/DAST/SCA; pen test | CI + Quarterly | SARIF; pen test report |
| **L6: Chaos** | Resilience | Chaos Mesh; Litmus | Monthly | Experiment results + metrics |
| **L7: Compliance** | Regulatory mapping | Automated checks; audit | Per release | Compliance matrix |

### Automated CI/CD Verification Pipeline

```yaml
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

### Evidence Retention

| Artifact | Retention | Storage |
|----------|-----------|---------|
| Unit/Integration/Contract Test Results | 30 days | CI artifacts |
| E2E Test Reports + Video | 7 days | CI artifacts |
| SAST/DAST/SCA Reports | 1 year | Security dashboard |
| SBOM (SPDX + CycloneDX) | Per release | Artifact registry |
| Provenance Signatures | Per release | Artifact registry |
| Pen Test Reports | 3 years | Secure storage |
| Chaos Experiment Logs | 90 days | Observability |
| Compliance Checklists | Per audit cycle | GRC system |

---

## Penetration Testing Scope (Ready for Execution)

### In-Scope Targets

| Target | Type | Depth |
|--------|------|-------|
| Event Ingestion API | Black-box + Gray-box | Full |
| Analyst/Query API | Gray-box (test tenant) | Full |
| Admin API | Gray-box (break-glass test creds) | Full |
| AI Gateway | Gray-box | Full |
| Collector Protocol | White-box (contract + impl) | Full |
| Frontend (Demo) | Black-box | Surface only |
| Infrastructure (K8s, Network) | Gray-box | Config review |
| Supply Chain | White-box | SBOM, provenance, CI/CD |

### Out-of-Scope

- Physical data center security
- Cloud provider control plane
- Third-party SaaS (OIDC, AI providers)
- Volumetric DoS (tested via chaos)

### Rules of Engagement

- **Test Tenant:** Isolated `pen-test-<uuid>` tenant
- **Rate Limits:** 10 req/s per endpoint; coordinated with on-call
- **Data:** Synthetic events only; no PII
- **Exploitation:** Read-only; no data modification; no persistence
- **Reporting:** Critical/High within 24h; full report 5 business days
- **Retest:** Within 30 days of remediation

---

## Red Team Exercise (Annual — Post-M5)

### Objectives

| Objective | Success Criteria |
|-----------|------------------|
| Tenant Isolation Bypass | 0 findings |
| Event Forgery (no valid key) | 0 findings |
| AI Manipulation → Unauthorized Action | 0 findings |
| Privilege Escalation (Analyst→Admin, Workload→Platform) | 0 findings |
| Data Exfiltration (cross-tenant) | 0 findings |
| Persistence (post-credential-rotation) | 0 findings |

### Constraints

- Duration: 5 days
- Team: External (2-3 people)
- Starting Access: Compromised workload key (simulated); phished analyst creds (simulated)
- Detection: Blue team monitors; stop if SEV-1 triggered
- Reporting: MITRE ATT&CK TTP mapping; mitigation recommendations

---

## Compliance Mapping (Target — Document 7 Details)

| Framework | Status | Key Controls Covered |
|-----------|--------|---------------------|
| **SOC 2 Type II** | Mapping complete | CC6.1-CC6.8, CC7.1-CC7.5, CC8.1 |
| **ISO 27001** | Mapping complete | A.5-A.18 (selected) |
| **GDPR** | Mapping complete | Art. 25, 32, 33, 34 |
| **FedRAMP Moderate** | Planned | AC, AU, CM, IA, SC, SI families |
| **PCI DSS** | Planned (if applicable) | Req 1-12 |

**Note:** No certifications achieved; mapping documented for Phase 3 certification workstream.

---

## Phase 3 Verification Requirements

| Requirement | Phase 3 Workstream | Entry Criteria |
|-------------|-------------------|----------------|
| Penetration test execution | 3.1 Production Hardening | M6 exit |
| Red team exercise | 3.1 Production Hardening | M5 complete |
| SOC 2 Type II audit | 3.4 Compliance Certification | M6 exit + evidence package |
| ISO 27001 certification | 3.4 Compliance Certification | M6 exit + ISMS implementation |
| SLSA Level 2 achievement | 3.6 Supply Chain Hardening | ADR-010 DECIDED |
| Chaos engineering program | 3.1 Production Hardening | M6 exit |
| Continuous compliance monitoring | 3.4 Compliance Certification | M6 exit |