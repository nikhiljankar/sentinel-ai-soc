# SENTINEL AI — Phase 3 Readiness Package: Document 7 of 8
## Compliance Mapping Matrix

**Package:** Phase 3 Readiness Package
**Document:** 7/8 — Compliance Mapping Matrix
**Source:** `docs/architecture/phase-2/threat-model-and-verification-plan.md` §9, `docs/architecture/phase-2/operations-and-resilience-architecture.md` §5
**Status:** Validated; mappings documented for Phase 3 certification workstreams.

---

## Compliance Status Summary

| Framework | Current Status | Phase 3 Target | Certification Workstream |
|-----------|----------------|----------------|-------------------------|
| **SOC 2 Type II** | Control mapping complete | Audit readiness | 3.4 Compliance Certification |
| **ISO 27001** | Control mapping complete | ISMS implementation + certification | 3.4 Compliance Certification |
| **GDPR** | DPIA framework defined | Article 25/32/33/34 compliance | 3.4 Compliance Certification |
| **FedRAMP Moderate** | Control family mapping | 3PAO assessment readiness | 3.4 Compliance Certification |
| **PCI DSS** | Scoping complete (if applicable) | SAQ/ROC readiness | 3.4 Compliance Certification |

**No certifications currently held.** All mappings are preparatory for Phase 3.

---

## SOC 2 Type II Mapping (Trust Services Criteria)

| TSC | Criterion | SENTINEL Control | Implementation Status | Evidence |
|-----|-----------|------------------|----------------------|----------|
| **CC6.1** | Logical access security | OIDC + RBAC/ABAC + RLS | ✅ Implemented | Auth tests; RLS policies |
| **CC6.2** | Credential management | Workload Ed25519 keys; JWT rotation | ✅ Implemented | Key provisioning; 15m JWT expiry |
| **CC6.3** | Network segmentation | K8s NetworkPolicy; tenant namespaces | 🔄 Designed (M2) | NetworkPolicy manifests |
| **CC6.4** | Encryption in transit | TLS 1.2+ everywhere | ✅ Implemented | TLS config; cert-manager |
| **CC6.5** | Encryption at rest | Per-tenant DEKs (PO-07) | 🔄 Designed (M5) | ADR-011; ADR-008 |
| **CC6.6** | Vulnerability management | SAST/DAST/SCA in CI | 🔄 Designed (M6) | ADR-010; pipeline config |
| **CC6.7** | Data transmission security | TLS + signed events | ✅ Implemented | Collector HTTP v1 |
| **CC6.8** | Security incident response | Alert→Incident→Response workflow | ✅ Implemented | AD-15, AD-16, AD-18 |
| **CC7.1** | System monitoring | Prometheus metrics; structured logs | 🔄 Partial (M1) | /metrics; structlog |
| **CC7.2** | Incident detection | Detection rules; alerting | ✅ Implemented | AD-12, AD-15 |
| **CC7.3** | Incident response | Runbooks RB-001 to RB-010 | 🔄 Designed (M2-M6) | Document 6 |
| **CC7.4** | Incident recovery | DR warm standby (ADR-012) | 🔄 Designed (M5) | ADR-012; PITR tested |
| **CC7.5** | Post-incident review | 48h RCA; action items | 🔄 Designed | Runbook template |
| **CC8.1** | Change management | CI/CD with canary; contract tests | ✅ Implemented | Pipeline; ADR-015 |

---

## ISO 27001 Annex A Mapping (Selected Controls)

| Control | Title | SENTINEL Control | Status |
|---------|-------|------------------|--------|
| **A.5.1** | Information security policies | Architecture baseline v1.0; ADR governance | ✅ |
| **A.6.1** | Internal organization | Capability registry; ADR ownership | ✅ |
| **A.7.1** | Human resource security | RBAC/ABAC; break-glass; audit | ✅ |
| **A.8.1** | Asset management | Asset inventory (AD-02); CMDB | 🔄 Designed |
| **A.8.2** | Information classification | Evidence classification; retention (PO-06) | 🔄 Designed |
| **A.8.3** | Media handling | Object storage encryption (ADR-008) | 🔄 Designed |
| **A.9.1** | Access control | OIDC + RBAC/ABAC + RLS | ✅ |
| **A.9.2** | User access management | Tenant admin self-service (PS-03) | 🔄 Designed |
| **A.9.3** | User responsibilities | Break-glass audit; analyst oversight | ✅ |
| **A.9.4** | System/application access | API gateway; service identity (ADR-003) | 🔄 Designed |
| **A.10.1** | Cryptographic controls | Ed25519; TLS; per-tenant DEKs | 🔄 Partial |
| **A.12.1** | Operational procedures | Runbooks; deployment pipeline | 🔄 Designed |
| **A.12.2** | Malware protection | Container scanning; supply chain (ADR-010) | 🔄 Designed |
| **A.12.3** | Backup | PITR; object store CRR; DR (ADR-012) | 🔄 Designed |
| **A.12.4** | Logging and monitoring | Structured logs; Prometheus; OTel (ADR-016) | 🔄 Partial |
| **A.13.1** | Network security | NetworkPolicy; mTLS; egress allowlist | 🔄 Designed |
| **A.13.2** | Information transfer | Signed events; encrypted channels | ✅ |
| **A.14.1** | Secure development | CI/CD; SAST/DAST; contract tests | 🔄 Partial |
| **A.15.1** | Supplier relationships | AI provider contracts (PO-08); TI feeds | 🔄 Designed |
| **A.16.1** | Incident management | Alert→Incident→Response; runbooks | ✅ |
| **A.17.1** | Business continuity | DR warm standby; RPO=0 critical | 🔄 Designed |
| **A.18.1** | Compliance | GDPR mapping; SOC 2 mapping | ✅ |

---

## GDPR Compliance Mapping

| Article | Requirement | SENTINEL Control | Status |
|---------|-------------|------------------|--------|
| **Art. 25** | Data protection by design/default | RLS; per-tenant DEKs; minimization | 🔄 Designed |
| **Art. 32** | Security of processing | TLS; Ed25519; encryption at rest; access control | 🔄 Partial |
| **Art. 33** | Breach notification (72h) | Alert→Incident workflow; automated detection | 🔄 Designed |
| **Art. 34** | Communication to data subject | Incident communication playbook | 🔄 Designed |
| **Art. 28** | Processor agreements | AI provider contracts (PO-08); TI feeds | 🔄 Designed |
| **Art. 30** | Records of processing | Audit log (PS-08); processing register | ✅ |
| **Art. 17** | Right to erasure | Evidence retention (PO-06); deletion workflow | 🔄 Designed |
| **Art. 20** | Data portability | Export API (AD-19); standard formats | 🔄 Designed |

**DPIA Status:** Framework defined in 2.2.6; full DPIA requires PO-06/PO-07 decisions.

---

## FedRAMP Moderate Mapping (Selected Families)

| Family | Controls | SENTINEL Coverage | Status |
|--------|----------|-------------------|--------|
| **AC** | Access Control | OIDC + RBAC/ABAC + RLS + break-glass | ✅ |
| **AU** | Audit & Accountability | PS-08 audit; all transitions logged | ✅ |
| **CM** | Configuration Management | GitOps; ADR governance; feature flags | 🔄 Designed |
| **IA** | Identification & Authentication | Workload Ed25519; OIDC; service identity | 🔄 Partial |
| **SC** | System & Communications Protection | TLS 1.2+; mTLS; egress allowlist; encryption | 🔄 Partial |
| **SI** | System & Information Integrity | SAST/DAST; container scan; detection rules | 🔄 Designed |
| **CP** | Contingency Planning | DR warm standby; PITR; backup encryption | 🔄 Designed |
| **IR** | Incident Response | Alert→Incident→Response; runbooks | ✅ |
| **MA** | Maintenance | Canary deployment; rolling updates | ✅ |
| **MP** | Media Protection | Object storage encryption; key management | 🔄 Designed |
| **PE** | Physical/Environmental | Cloud provider responsibility | N/A |
| **PL** | Planning | Architecture baseline; ADR process | ✅ |
| **PS** | Personnel Security | Break-glass; least privilege; audit | ✅ |
| **RA** | Risk Assessment | STRIDE; STR-01/02/03/04; residual risks | ✅ |
| **SA** | System & Services Acquisition | Supply chain (ADR-010); vendor contracts | 🔄 Designed |

---

## PCI DSS Mapping (If Applicable — Scoping Required)

| Requirement | SENTINEL Relevance | Control |
|-------------|-------------------|---------|
| **Req 1** | Firewall configuration | K8s NetworkPolicy; egress allowlist |
| **Req 2** | Default passwords | No defaults; all secrets in Vault/K8s |
| **Req 3** | Stored cardholder data | NOT STORED — SENTINEL processes security events, not PAN |
| **Req 4** | Encryption in transit | TLS 1.2+ everywhere |
| **Req 5** | Anti-virus | Container scanning; host protection (cloud provider) |
| **Req 6** | Secure development | CI/CD; SAST/DAST; contract tests |
| **Req 7** | Access control | RBAC/ABAC + RLS |
| **Req 8** | Authentication | Ed25519 workloads; OIDC users; service identity |
| **Req 9** | Physical access | Cloud provider |
| **Req 10** | Audit logging | PS-08 comprehensive audit |
| **Req 11** | Vulnerability scanning | SAST/DAST/SCA in CI; pen test (M6) |
| **Req 12** | Information security policy | Architecture baseline; ADR governance |

**Scoping Note:** SENTINEL does not process cardholder data. PCI mapping included for tenants who may correlate security events with PCI scope.

---

## Evidence Package for Phase 3 Audits

| Evidence Type | Frameworks | Collection Method | Frequency |
|---------------|------------|-------------------|-----------|
| **Architecture Baseline v1.0** | All | Document control | Frozen |
| **ADR Decision Log** | All | Architecture decision register | Per decision |
| **CI/CD Pipeline Config** | SOC 2, ISO, FedRAMP, PCI | Code repository | Per change |
| **Test Results (Unit/Integration/Contract)** | SOC 2, ISO, PCI | CI artifacts | Per build |
| **SAST/DAST/SCA Reports** | SOC 2, ISO, PCI | Security dashboard | Per build |
| **Pen Test Reports** | SOC 2, ISO, PCI, FedRAMP | Secure storage | Quarterly |
| **Chaos Experiment Logs** | SOC 2, ISO | Observability | Monthly |
| **Incident Records + RCA** | SOC 2, ISO, FedRAMP, PCI | Incident management system | Per incident |
| **DR Test Results** | SOC 2, ISO, FedRAMP | DR runbook execution | Quarterly |
| **Certificate Transparency Logs** | All | cert-manager / CT logs | Continuous |
| **Access Review Reports** | SOC 2, ISO, FedRAMP | IAM system | Quarterly |
| **Supplier Contracts (AI, TI)** | SOC 2, ISO, FedRAMP | Legal repository | Per contract |
| **DPIA Records** | GDPR | Privacy office | Per processing activity |
| **Data Flow Diagrams** | All | Architecture docs | Per release |

---

## Phase 3 Certification Workstream (3.4) — Entry Criteria

| Prerequisite | Source Document | Status |
|--------------|-----------------|--------|
| All ADRs DECIDED | Document 4 | ❌ 12 PENDING |
| Penetration test clean | Document 5 | ❌ Requires M6 |
| Red team exercise complete | Document 5 | ❌ Requires M5 |
| DR failover tested (RPO=0) | Document 3 (M5) | ❌ Requires ADR-012 |
| Encryption at rest operational | Document 3 (M5) | ❌ Requires ADR-008, 011 |
| SLOs measured + error budget policy | Document 3 (M6) | ❌ Requires ADR-017 |
| Supply chain SLSA Level 2 | Document 3 (M6) | ❌ Requires ADR-010 |
| Feature flags + safe rollout | Document 3 (M6) | ❌ Requires ADR-018 |
| Full OTel observability | Document 3 (M6) | ❌ Requires ADR-016 |

**Recommendation:** Phase 3.4 Compliance Certification workstream starts only after M6 exit criteria met.