# SENTINEL AI — Final Architecture Approval

**Decision:** APPROVED AND FROZEN — Architecture Baseline v1.0
**Approval date:** 2026-12-06
**Approval basis:** Product-owner approvals PO-12 and PO-15, completion of documentation blockers B-01 through B-04, and review of findings H-01 through H-15.
**Scope:** Logical product hierarchy, domain/data ownership, dependency direction, shared services, cross-cutting controls and minimum tenant-isolation requirements.
**Not implied:** This approval does not establish runtime implementation, test results, production readiness, deployment selection, customer release scope or operational control verification.

## 1. Product-owner decisions recorded

### PO-12 — Approved

Use the **20-domain technical architecture**. CAP-12 SIEM/SOC and CAP-14 Threat Hunting remain independently owned capabilities and separate subsystems under AD-12. CAP-15 Threat Intelligence and CAP-17 Malware Research remain separate domains. All 21 canonical CAP identities and four STR identities remain unchanged.

Recorded in [product-owner-decision-register.md](product-owner-decision-register.md) with the approved choice, approval authority/date, consequences, affected documents, rejected options and revisit trigger. No blueprint change is made.

### PO-15 — Approved

Select both customer-facing security architecture/assurance and internal SENTINEL AI product security/engineering governance:

- **AD-03 / CAP-03:** customer-facing architecture patterns, threat models, design reviews and assurance workflow, using customer-scoped records and permissions.
- **XC-03 / IPSA:** internal SENTINEL product security, secure engineering governance, vulnerability intake/disclosure and release assurance, using separate internal data, permissions, workflows and audit.

The Internal Product Security Authority (IPSA) is separately accountable from the AD-03 customer capability. PS-11 implements platform release/operations controls but does not own product-security decisions. PO-15 is recorded with date, consequences, affected documents and revisit trigger in the decision register. Appointment of the individual role holder and operational procedures remain delivery tasks.

## 2. Frozen hierarchy

The approved product contains **20 L1 product architecture domains**, plus typed shared-platform, cross-cutting-control and infrastructure/deployment branches. These branches are not added to the product-domain count.

| L1 ID | Domain | Canonical capability |
|---|---|---|
| AD-01 | Governance, Risk and Compliance | CAP-01; STR-01 |
| AD-02 | Asset and Exposure Management | CAP-02 |
| AD-03 | Customer Security Architecture and Assurance | CAP-03 |
| AD-04 | Vulnerability and Patch Management | CAP-04 |
| AD-05 | Identity and Access Security | CAP-05 |
| AD-06 | Endpoint Security | CAP-06 |
| AD-07 | Network Security | CAP-07 |
| AD-08 | Cloud and Infrastructure Security | CAP-08 |
| AD-09 | Application, API and DevSecOps Security | CAP-09 |
| AD-10 | Email and Web Security | CAP-10 |
| AD-11 | Data Security and Privacy | CAP-11 |
| AD-12 | SIEM, Security Operations and Threat Hunting | CAP-12 and CAP-14 as separate owners/subsystems; STR-03 runtime and STR-04 under CAP-12 |
| AD-13 | Detection Engineering and UEBA | CAP-13; STR-02; STR-03 content |
| AD-14 | Threat Intelligence | CAP-15 |
| AD-15 | Digital Forensics and Incident Response | CAP-16 |
| AD-16 | Malware Research and Analysis | CAP-17 |
| AD-17 | Fraud, Insider Threat and Security Abuse | CAP-18 |
| AD-18 | Security Orchestration and Automated Response | CAP-19 |
| AD-19 | OT, IoT and Critical Infrastructure Security | CAP-20 |
| AD-20 | Business Continuity and Cyber Resilience | CAP-21 |

The [approved hierarchy](revised-product-hierarchy-candidate.md), [canonical registry](canonical-capability-registry.md), [traceability](revised-capability-traceability.md), [dependency matrix](revised-domain-dependency-matrix.md), and [reconciliation](master-hierarchy-reconciliation.md) are the current architecture authorities. The older DOM-based hierarchy, boundary, dependency and traceability documents remain preserved and marked superseded.

## 3. Findings H-01 through H-15

| Finding | Final disposition |
|---|---|
| H-01 — Domain count versus canonical scope | **Closed.** 20 technical domains approved; CAP-01–CAP-21 remain unchanged. |
| H-02 — Hierarchy parents and levels | **Closed.** L0–L4 and typed L1 branches are defined in the frozen hierarchy. |
| H-03 — Asset/entity authority | **Closed.** AD-02 owns entity truth and merge/split; PS-02 provides shared APIs/read models. |
| H-04 — Discovery traceability | **Closed.** Revised traceability covers every CAP/STR and the discovered platform/operational capabilities. |
| H-05 — Threat intelligence and malware boundary | **Closed.** CAP-15/AD-14 and CAP-17/AD-16 are separate domains and trust boundaries. |
| H-06 — Tenant isolation | **Closed as an architecture requirement.** Eight data-plane requirements are defined; runtime enforcement is unverified. |
| H-07 — Evidence, audit, case/task/action ownership | **Closed.** PS-04, PS-08, AD-15, PS-07 and the action owner have distinct responsibilities. |
| H-08 — SIEM/detection flow direction | **Closed as an architecture contract.** Versioned content flows CAP-13 → CAP-12; results return asynchronously. |
| H-09 — Workload identity/key lifecycle | **Closed as an ownership boundary.** PS-03 registration/binding, PS-12 crypto, PS-01 authorization and CAP-05 customer identity risk are distinct. Implementation propagation tests remain required. |
| H-10 — Atomic L4 units | **Non-blocking planning work.** L4 has a bounded-outcome definition; engineering plans must refine atomic acceptance units. |
| H-11 — Dependency classification | **Closed.** The approved matrix distinguishes mandatory controls, feature data dependencies, async handoffs and optional integrations. |
| H-12 — Deployment/capacity/recovery detail | **Open, non-blocking to the logical hierarchy.** Deployment scenarios and trust boundaries exist; deployment mode, quotas, SLOs and recovery targets remain decisions before deployment/production commitments. |
| H-13 — Blueprint change control | **Closed.** PO-12 makes no canonical merge or reclassification; future canonical changes require blueprint §7 process. |
| H-14 — CAP-03 and product security remit | **Closed.** PO-15 approves customer AD-03 and separate internal IPSA/XC-03 responsibility. |
| H-15 — Decision records | **Closed for PO-12/PO-15.** Their approval records are complete; remaining PO decisions retain open status. |

## 4. Blockers B-01 through B-04

| Blocker | Final disposition |
|---|---|
| B-01 — Conflicting hierarchy/ownership documents | **Closed.** The authoritative document set is named; historical documents are retained with supersession notices and links. |
| B-02 — AD-02/PS-02 entity authority conflict | **Closed.** AD-02 is sole source-of-truth owner; PS-02 is the shared context interface/read model. |
| B-03 — Minimum tenant-isolation requirements | **Closed as architecture requirements.** Relational DB, broker, search, object evidence, key management, audit/logging, backup/recovery and admin/support access each specify identity, authorization, separation, keys, audit, operators, failure/recovery and verification evidence. |
| B-04 — Dependency matrix/runtime-flow conflict | **Closed.** The revised AD-based matrix is authoritative; the old DOM matrix is superseded. CAP-13 publication, CAP-12 pinning/evaluation and asynchronous quality feedback do not form a synchronous runtime cycle. |

## 5. Ownership, shared services and security boundaries

- AD-02 owns authoritative asset/entity records; PS-02 provides reusable context.
- AD-12 owns CAP-12 SIEM/SOC operations and CAP-14 hunting remains separately accountable within its own subsystem. AD-13 owns detection content/semantics and UEBA; runtime and content dependencies are versioned and asynchronous.
- AD-14 threat intelligence and AD-16 malware research are separate. Malware analysis has an isolated trust boundary.
- AD-03 owns customer-facing security architecture/assurance. IPSA/XC-03 owns internal product security, with separate data, permissions, workflows, audits and accountability.
- Shared platform responsibilities are assigned to PS-01 through PS-12; cross-cutting controls and infrastructure/deployment responsibilities have typed L1 parents. Domain owners retain business semantics and authoritative domain records.
- Tenant isolation is a required architecture property at API/service/repository/database, broker, search, evidence, key, audit/logging, backup/recovery and operator/support boundaries. Missing or mismatched tenant context fails closed for protected access.

Detailed owners and requirements are in the [reconciliation](master-hierarchy-reconciliation.md) and [dependency matrix](revised-domain-dependency-matrix.md).

## 6. Remaining non-blocking decisions

These items do not change the frozen full-product logical hierarchy. Their stated implementation or production gates still apply:

- **PO-01:** initial customer outcomes, funded release scope and sequence remain open. This freeze describes the complete target product and makes no release/funding commitment.
- **PO-02–PO-11:** tenant/MSP operating model, deployment modes, data classification/residency, evidence lifecycle, key ownership, AI policy, integrations, commercial usage pricing, capacity commitments and SLO/support choices remain open. The Founder approved unbilled operational metering and capacity-derived safeguards on 2026-12-10 under PO-10.
- **PO-13–PO-14:** detailed findings/case/action lifecycle choices and privacy/high-impact monitoring policy remain open within the approved ownership and safety boundaries.
- **PO-15 implementation follow-through:** appoint the IPSA role holder and define operating procedures without merging internal records with customer AD-03 records.

If an open decision changes an approved domain boundary, ownership, canonical capability scope, or tenant/security guarantee, use the change-control procedure below before updating the architecture.

## 7. Runtime implementation gaps

Architecture approval is not runtime security evidence. The repository discovery reports the following relevant gaps; this approval did not run tests or verify deployments:

- Tenant-aware application and relational controls exist in parts of the foundation, but complete isolation across broker ACLs, OpenSearch cluster roles/snapshots, object evidence, backup/restore, operator access, regional placement and key ownership is not established.
- Object/WORM evidence storage, product-wide retention/deletion/legal hold, and independent tamper-evident anchoring are not established.
- Full SIEM operations, general connector lifecycle, mature detection content promotion/UEBA, case/DFIR service, SOAR, and most domain services remain partial or unimplemented.
- Production deployment, signed release process, backup/restore exercises, operational SLOs and disaster-recovery evidence remain unverified.
- IPSA is an approved accountability boundary, not an implemented governance process or assigned individual role holder.

The isolation matrix and required verification evidence are specifications for future implementation and deployment gates. No tests, migrations or infrastructure services were run for this approval.

## 8. Architecture change control

Architecture Baseline v1.0 is frozen. Proposed changes must follow this process:

1. Create a dated change request with the reason, affected baseline version and decision owner.
2. Identify affected CAP/STR identities, domain/subsystem ownership, data authorities, dependencies/interfaces, tenant/security boundaries, deployment scenarios, traceability and customer impact.
3. Include migration/successor mapping and compatibility/rollback analysis where records or interfaces change.
4. Obtain review from affected domain owners and security/architecture authority. Obtain explicit product-owner approval for product scope, customer outcomes, packaging, data policy or accountability changes.
5. For any CAP identity, scope or owner change, follow blueprint §7: impact analysis, successor mapping, explicit product approval, version increment and dated change-log entry.
6. Update all authoritative artifacts together, increment the architecture version, and mark prior documents superseded without deleting the historical record.
7. Keep implementation and runtime verification evidence separate from architecture approval.

No silent merge, rename, deletion, reclassification or owner transfer is permitted.

## 9. Next engineering milestone

Close PO-01 for the first funded customer outcome and delivery sequence. Then produce an engineering decomposition from the frozen L0–L4 baseline into a bounded vertical-slice plan, including explicit acceptance evidence for tenant isolation, audit, replay/idempotency and failure recovery. The first implementation batch must be separately scoped and approved; this architecture freeze itself authorizes no runtime change.

## Final decision

**APPROVED AND FROZEN — Architecture Baseline v1.0, effective 2026-12-06.** The product owner approved PO-12 and PO-15; blockers B-01 through B-04 are closed; no critical or high-severity architecture blocker remains for the logical hierarchy. This is approval of the architecture definition only, not a statement of production readiness or runtime security-control implementation.

## Founder foundation directive (recorded 2026-12-10)

The Master Engineering Directive v1.0 consolidates the approved engineering program. The frozen architecture, detailed decision records, and mandatory acceptance gates continue to govern implementation and release.

The approved deployment direction uses one Linux/container and browser-console codebase with configuration for SaaS, on-premises, private cloud and hybrid deployment. Future Windows and Linux agents retain the versioned collector boundary. Platform/Ops owns deployment identity, DNS, trust and certificate rotation. Deployment transport configuration and evidence are recorded in the foundation handover.

GitHub Actions verifies branch changes. Release requires a protected integration branch, mandatory real PostgreSQL tests with zero skips, versioned artifacts, SBOM and the full vulnerability gate. An authorized release dispatch publishes the scanned image and signs its registry digest with Cosign. Operators retain signed digest, migration and recovery evidence and obtain separate deployment approval. The five-run M0 requirement stands.

The Founder controls product vision, priorities, architecture, risk and release authorization. Engineering implements approved work. Tests and CI verify changes. Qualified humans provide required security, infrastructure and release approvals. Engineering reads the checkpoint, traces the requirement, implements and tests a focused change, runs justified regressions, records actual evidence, refreshes memory and continues within scope. Escalate material architecture and unresolved ownership changes, security exceptions, destructive actions, external publication or deployment, costs, production key/credential changes and roadmap changes.

The key-provider decision is recorded in [PO-07](product-owner-decision-register.md#po-07--founder-approved-vault-first-direction-recorded-2026-12-10) and [ADR-011](phase-2/architecture-decision-register.md#adr-011-key-lifecycle-management-hsmkms). The risk-based release policy is recorded in the [security policy](cryptographic-security-policy.md#enterprise-vulnerability-disposition).

## Founder governance amendment v1.1 (2026-12-10)

The Master Engineering Directive v1.1 supplements v1.0 and preserves all twenty engineering categories and the frozen architecture. Its decisions are effective for the following scope.

| Founder decision | Approved operating direction |
| --- | --- |
| 01 Runtime | Alpine is conditionally approved for API and worker services. Promote a qualified runtime after hosted scanner, SBOM, workload, licensing, maintenance, independent security and operational requirements are demonstrated. Retain both runtimes and historical evidence. Other services use qualified runtimes appropriate to their workloads. |
| 02 Cryptography | Vault-first, tenant- and purpose-specific keys, protected classified fields and evidence, separate secrets, backup protection and signing authority, and authenticated transport. Controlled development is authorized. Production custody requires named human custodians and environment evidence. |
| 03 Repository and CI | Reviewed commits and ordinary CI on a verified Founder-owned private repository are authorized. Verify repository identity, privacy, permissions and applicable resource limits before submission. Protected main is the intended integration branch. Administrative changes and release remain separately controlled. |
| 04 Deployment | Local-first development on the Ubuntu VM with bounded isolated services and progressive production verification. Validate actual resource availability, including host storage. Use the shared architecture across SaaS, on-premises, private cloud and hybrid deployment. |
| 05 Acceptance gates | Gate A permits dependency-ready implementation and controlled testing. Gate B requires production qualification. Gate C requires release qualification and Founder authorization. The former universal requirement for M0 production acceptance before M1 or Phase 2 development is superseded. Applicable technical, data, architecture and security prerequisites still apply. |
| 06 Execution and assurance | Continue eligible work when independent production or release requirements are pending. Preserve the distinct responsibilities of the Founder, engineering, CI/CD, Platform/Ops and independent XC-03/IPSA reviewers. |

Apply **Adopt, Adapt or Invent** to significant technology decisions. Use qualified components where they fit, adapt them for demonstrated requirements, and prototype original mechanisms when available options fall short. Retain established cryptography and authentication standards. Material trust-boundary changes remain subject to Founder approval.
