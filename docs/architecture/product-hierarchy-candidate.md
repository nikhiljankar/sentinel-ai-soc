# SENTINEL AI Product Hierarchy — Candidate

**Status:** Candidate for product and architecture review; not approved or frozen.

> **SUPERSEDED — historical candidate only.** Use [revised-product-hierarchy-candidate.md](revised-product-hierarchy-candidate.md) as the current L0–L4 hierarchy candidate and [master-hierarchy-reconciliation.md](master-hierarchy-reconciliation.md) for boundary/ownership decisions. This file is retained for review history and must not be used as the current domain count or ownership baseline.

**Scope source:** [Master Cybersecurity Capability Blueprint v1.0](../master-cybersecurity-capability-blueprint.md), reconciled with [Phase 0 discovery](master-product-discovery.md), [Phase 3.3 target traceability](../phase-3.3-capability-architecture-traceability.md), and open/proposed Phase 3.4 decision records.

**Implementation status:** This is a target structure. It does not claim that listed capabilities or services are implemented.

## 1. L0 — Product

**SENTINEL AI** is the complete multi-tenant cybersecurity product for security visibility, risk reduction, detection, investigation, authorized response, resilience, and evidence-based governance. AI assistance is optional; deterministic security controls and authorized human decisions remain available when AI is disabled.

## 2. L1 — Candidate product domains

The candidate has **18 L1 customer-facing cybersecurity domains**. The count results from treating distinct customer outcomes and data/lifecycle ownership as domains, consolidating threat hunting into the SOC domain, consolidating malware research into threat intelligence as a separately isolated subsystem, and treating security architecture/engineering as a cross-cutting internal governance capability rather than a customer-facing product domain. These are reviewable boundary proposals, not approved business decisions.

| ID | Candidate domain | Mission and primary outcome | Blueprint coverage |
|---|---|---|---|
| DOM-01 | Governance, Risk and Compliance | Govern cyber risk, control applicability, exceptions, assurance evidence and scoped reports. | CAP-01; STR-01 |
| DOM-02 | Asset and Exposure Management | Maintain trusted asset/entity inventory and prioritize reachable exposure. | CAP-02 |
| DOM-03 | Vulnerability and Patch Management | Identify, prioritize and verify remediation of software and infrastructure weaknesses. | CAP-04 |
| DOM-04 | Identity and Access Security | Govern identity posture and access risk across human, workload and machine identities. | CAP-05 |
| DOM-05 | Endpoint Security | Integrate endpoint posture and telemetry, investigations and authorized endpoint controls. | CAP-06 |
| DOM-06 | Network Security | Provide network visibility, control posture and authorized security coordination. | CAP-07 |
| DOM-07 | Cloud and Infrastructure Security | Assess and manage risk in cloud accounts, infrastructure, containers and workloads. | CAP-08 |
| DOM-08 | Application, API and DevSecOps Security | Find and manage software, API, pipeline and release security risks. | CAP-09 |
| DOM-09 | Email and Web Security | Detect and investigate phishing, malicious content and web threats. | CAP-10 |
| DOM-10 | Data Security and Privacy | Govern sensitive-data exposure, access/movement signals and security/privacy workflows. | CAP-11 |
| DOM-11 | SIEM, Security Operations and Threat Hunting | Onboard security telemetry, search it, operate analyst alert workflows and investigate hunt hypotheses. | CAP-12, CAP-14; STR-03 runtime; STR-04 |
| DOM-12 | Detection Engineering and Behavior Analytics | Own detection content quality and explainable user/entity behavior findings. | CAP-13; STR-02; STR-03 content |
| DOM-13 | Threat Intelligence and Malware Research | Curate threat knowledge and safely analyze artifacts to produce vetted intelligence. | CAP-15, CAP-17 |
| DOM-14 | Digital Forensics and Incident Response | Own incident/case lifecycle, investigation coordination and defensible forensic evidence. | CAP-16 |
| DOM-15 | Fraud, Insider Threat and Security Abuse | Investigate authorized abuse signals with privacy and human-impact safeguards. | CAP-18 |
| DOM-16 | Security Orchestration and Approved Response | Execute authorized, auditable and bounded security workflows/actions. | CAP-19 |
| DOM-17 | OT, IoT and Critical Infrastructure Security | Monitor cyber risk in safety-critical environments under approved operational constraints. | CAP-20 |
| DOM-18 | Business Continuity and Cyber Resilience | Prepare, exercise and improve business cyber disruption and recovery outcomes. | CAP-21 |

### Source authority and design status

| Source | Authority used here | Qualification |
|---|---|---|
| [Master Cybersecurity Capability Blueprint](../master-cybersecurity-capability-blueprint.md) | Authoritative names and scope IDs CAP-01–CAP-21 and STR-01–STR-04. | Defines intended scope, not implementation or proof the count/boundaries must never change. |
| [Master product discovery](master-product-discovery.md) | Current repository implementation, test-definition and historical-evidence inventory. | Tests were not run for the discovery report; use its evidence labels. |
| [Phase 3.3 capability traceability](../phase-3.3-capability-architecture-traceability.md) | Target architecture, shared-service and delivery-sequence input. | It explicitly says proposed target architecture; some implementation-status statements predate current code. |
| [Phase 3.4 ADR backlog](../phase-3.4-architecture-decision-backlog.md) and [recommendations](../phase-3.4-architecture-decision-recommendations.md) | Open decisions and proposed recommendations. | Recommendations are not approval; confirm status per ADR before implementation. |
| [Cryptographic security policy](cryptographic-security-policy.md) and [agility ADR](cryptographic-agility-and-pqc.md) | Cryptographic/key-management constraints for future collector and evidence work. | Security policy approves future design principles; V2 and PQ profiles remain candidates and are not implemented/production-approved. |

## 3. L2–L4 decomposition

Notation: **L2 subsystem → L3 component → L4 independently implementable outcome unit(s).** L4 defines bounded work and acceptance outcomes, not a premature technology, service, or database design. Each unit should have explicit tenant scope, authorization, audit/evidence, failure handling, API/data contract, and tests appropriate to its risk.

### DOM-01 — Governance, Risk and Compliance

- **L2.1 Risk and policy governance** → L3 risk register; policy library; exception workflow → L4 version a policy/control source; create and assign a scoped risk; record approval, rationale, expiry and reassessment.
- **L2.2 Compliance assessment and reporting** → L3 applicability; evidence mapping; assessment; report/export → L4 select framework edition and scope; link evidence with provenance; record control status and uncertainty; produce permission-scoped report.

### DOM-02 — Asset and Exposure Management

- **L2.1 Inventory and source reconciliation** → L3 asset catalog; source adapters; provenance/conflict queue → L4 ingest one approved source; preserve source identity/confidence; detect duplicate candidates; record reviewed merge/split.
- **L2.2 Entity context and exposure** → L3 entity relationships; exposure graph; prioritization → L4 add temporal relationship; compute explainable exposure facts; track ownership/criticality change.

### DOM-03 — Vulnerability and Patch Management

- **L2.1 Vulnerability intake and identity** → L3 scanner/SBOM adapters; vulnerability normalization; deduplication → L4 ingest one source format; map affected component/asset; preserve source version and evidence.
- **L2.2 Remediation and verification** → L3 prioritization; campaign/SLA; exception; verification → L4 record scoped remediation request; approve expiring exception; ingest independent verification result.

### DOM-04 — Identity and Access Security

- **L2.1 Identity posture and lifecycle** → L3 human identity; workload/machine identity; entitlement inventory → L4 reconcile one IdP identity; register/revoke one workload credential; retain lifecycle provenance.
- **L2.2 Access risk and governance** → L3 access review; entitlement analysis; privileged access integrations → L4 generate scoped review; record reviewer disposition; ingest PAM/access-risk evidence.

### DOM-05 — Endpoint Security

- **L2.1 Endpoint coverage and telemetry** → L3 EDR/MDM connectors; health/posture; endpoint inventory signals → L4 enroll/test one connector; map endpoint events to canonical contract; report source health.
- **L2.2 Endpoint investigation and controls** → L3 host evidence/timeline; response request interface → L4 link authorized evidence; submit an approved reversible action; record outcome and failure.

### DOM-06 — Network Security

- **L2.1 Network telemetry and topology** → L3 flow/DNS/proxy/firewall integrations; network entity context → L4 validate one network source; map time/zone/provenance; expose tenant-scoped pivots.
- **L2.2 Network control posture** → L3 rule/configuration posture; segmentation findings; approved control requests → L4 compare versioned posture; produce explainable finding; require approval for control change.

### DOM-07 — Cloud and Infrastructure Security

- **L2.1 Cloud account posture** → L3 cloud account onboarding; configuration assessment; identity posture → L4 establish read-only scoped account integration; evaluate one control; retain evaluation evidence.
- **L2.2 Workload and infrastructure security** → L3 container/Kubernetes posture; runtime signals; IaC findings → L4 map one workload source; ingest one IaC result; link findings to owned assets.

### DOM-08 — Application, API and DevSecOps Security

- **L2.1 Software supply and pipeline findings** → L3 SAST/DAST/SCA/secrets/IaC adapters; SBOM/provenance → L4 ingest one result format; map repository/build/artifact identity; preserve tool and rule version.
- **L2.2 API and developer remediation** → L3 API inventory/testing; deduplicated findings; developer workflow → L4 create scoped issue; record approved suppression/exception; verify a fixed release.

### DOM-09 — Email and Web Security

- **L2.1 Message and URL intake** → L3 user report/gateway connectors; URL/domain enrichment; campaign grouping → L4 ingest minimal authorized report; normalize indicators; group related evidence with provenance.
- **L2.2 Triage and remediation coordination** → L3 analyst case handoff; quarantine/action request → L4 create linked case; request approved reversible action; record provider acknowledgment.

### DOM-10 — Data Security and Privacy

- **L2.1 Data inventory and classification** → L3 catalog/connectors; classification and ownership; exposure context → L4 register one source; version classification; link data asset ownership.
- **L2.2 Data access, movement and privacy workflow** → L3 DLP/CASB signals; privacy incident; retention/deletion request → L4 ingest authorized signal; record purpose/legal basis metadata; track deletion/export approval.

### DOM-11 — SIEM, Security Operations and Threat Hunting

- **L2.1 Source onboarding and event data operations (STR-04)** → L3 connector/source registry; authentication/schema validation; normalization/quarantine; event search/replay → L4 onboard one source; validate one schema version; quarantine one malformed event; execute one authorized tenant query/replay.
- **L2.2 Correlation runtime and alert operations (STR-03 runtime)** → L3 event-time correlation; alert queue/lifecycle; analyst triage → L4 define ordering/late-data behavior; deduplicate one correlation output; record an analyst transition.
- **L2.3 Threat hunting (CAP-14)** → L3 query workspace; hypothesis/evidence notes; detection feedback → L4 save a bounded tenant query; link evidence to a hypothesis; promote reviewed hunt to a detection-content proposal.

### DOM-12 — Detection Engineering and Behavior Analytics

- **L2.1 Detection content lifecycle** → L3 rule catalog; fixtures/simulation; review/promotion/rollback → L4 version a rule; add positive/negative fixture; compare replay results; approve staged promotion.
- **L2.2 UEBA and explainable analytics (STR-02)** → L3 feature governance; baselines/peer groups; anomaly scoring; drift/feedback review → L4 register an allowed feature; produce an explainable baseline delta; review drift and human disposition.

### DOM-13 — Threat Intelligence and Malware Research

- **L2.1 Intelligence source and indicator lifecycle** → L3 source/license governance; indicator normalization/expiry; sightings/enrichment → L4 register source terms; ingest/version one feed; expire or revoke one indicator.
- **L2.2 Malware artifact research** → L3 controlled artifact intake; isolated analysis; report/signature production → L4 preserve hash/provenance; execute an approved analysis profile in isolation; publish a reviewed indicator/report. Sandbox execution is a separate trust boundary.

### DOM-14 — Digital Forensics and Incident Response

- **L2.1 Incident and case lifecycle** → L3 incident criteria/state; case links; tasks/communications/SLA → L4 create case from authorized signal; record assignment/transition; close with rationale and evidence references.
- **L2.2 Forensic evidence and investigation** → L3 acquisition references; chain of custody; timeline/export → L4 register evidence; record each custody transfer; verify integrity; approve scoped export/legal hold.

### DOM-15 — Fraud, Insider Threat and Security Abuse

- **L2.1 Sensitive signal governance** → L3 purpose/eligibility policy; authorized source intake; access review → L4 document approved purpose; scope one source; audit every privileged query.
- **L2.2 Abuse investigation and adjudication** → L3 case triage; human review/correction; outcome/feedback → L4 distinguish hypothesis from finding; record reviewer and rationale; support correction/appeal where required.

### DOM-16 — Security Orchestration and Approved Response

- **L2.1 Playbook and approval governance** → L3 versioned playbooks; simulation; approval policy → L4 define an allowlisted action; simulate dry run; require correct approver/dual control.
- **L2.2 Action execution and reconciliation** → L3 connector action broker; idempotency/rollback; execution ledger → L4 dispatch one scoped action; handle timeout/retry safely; reconcile actual state and audit result.

### DOM-17 — OT, IoT and Critical Infrastructure Security

- **L2.1 Passive discovery and asset context** → L3 protocol-aware sensor intake; zones/conduits; vendor/product lifecycle → L4 onboard passive source; map protocol/zone; record asset confidence.
- **L2.2 Safety-aware monitoring and response coordination** → L3 advisories/posture; detection; maintenance/safety approval → L4 produce a safety-aware finding; require site approval before action; record operational impact.

### DOM-18 — Business Continuity and Cyber Resilience

- **L2.1 Business impact and continuity planning** → L3 service dependency map; recovery objectives; continuity plans → L4 register owner/dependency; version approved RTO/RPO; record plan review.
- **L2.2 Exercise, recovery and learning** → L3 exercise coordination; restore evidence; crisis workflow/lessons → L4 schedule exercise; capture tested restore result; track corrective action to verification.

## 4. Cross-cutting hierarchy (not additional L1 product domains)

Shared platform services are a product-wide foundation plane with owners and consumers, not duplicated inside each domain and not included in the **18** customer-facing domain count. Each service has bounded L2–L4 work to make the foundation explicit without assuming a new deployable.

- **PS-01 Identity and authorization** → L2 tenant/principal lifecycle; policy evaluation → L3 human/workload principal, tenant membership, permission/privilege and delegated-admin contracts → L4 validate tenant context; evaluate/revoke grant; audit privileged access.
- **PS-02 Asset/entity context** → L2 identity resolution; relationship/provenance → L3 stable IDs, temporal assertions, merge/split review → L4 ingest assertion; compare candidate match; approve/reverse merge.
- **PS-03 Connector/control plane** → L2 source registry; credential/health lifecycle → L3 connector profile, workload identity, rate budget, cursor/health → L4 register source; rotate/revoke credential; report connector health.
- **PS-04 Event/evidence data plane** → L2 canonical contract/ingestion; evidence/retention; durable handoff/replay → L3 validation, provenance, raw reference, outbox, lifecycle policy → L4 validate version; persist evidence reference; process duplicate/replay safely.
- **PS-05 Search/analytics projections** → L2 index/query; metrics/exports → L3 tenant filters, rebuild/checkpoint, query budgets → L4 index deterministic record; verify tenant query; reconcile projection lag.
- **PS-06 Policy/approval enforcement** → L2 policy decision; approval/SoD → L3 scoped policy, approver eligibility, decision receipt → L4 evaluate action; collect required approvals; deny on unavailable policy.
- **PS-07 Workflow primitives** → L2 tasks/assignment; due dates/escalation → L3 reusable task state, idempotent notifications → L4 assign; transition; handle duplicate/failed notification.
- **PS-08 Audit/provenance** → L2 audit append API; evidence lineage/receipt → L3 actor/action/outcome, integrity, external-anchor interface → L4 append audit; verify chain/reference; record anchor acknowledgment separately.
- **PS-09 AI/model governance** → L2 model/provider route; inference boundary/evaluation → L3 tenant policy, evidence references, output validation, model provenance → L4 request advisory; validate grounded output; audit provider failure. AI remains optional.
- **PS-10 API/UI/notification edge** → L2 public API/auth session; operator/analyst UI; notification/export → L3 versioning, accessibility, tenant UI context → L4 enforce API scope; render permission-aware state; export audited result.
- **PS-11 Platform operations/resilience** → L2 secure release/deployment; observability/capacity; backup/restore/DR → L3 build provenance, SLO telemetry, recovery plan → L4 verify artifact; alert on pipeline loss; exercise restore. This service does not own DOM-18 customer continuity plans.
- **PS-12 Cryptographic/key services** → L2 workload/key lifecycle; crypto profile verification; KMS/HSM boundary → L3 provisioning, rotation/revocation, algorithm policy, verification receipt linkage → L4 verify profile/key status; rotate and revoke; preserve historical public-key/lifecycle evidence. No custom cryptography.

## 5. Cross-cutting capability hierarchy

- **Cross-cutting CAP-03 Security Architecture and Engineering:** design authority, threat-model and review workflow, secure patterns, engineering exceptions. It serves every domain and platform team; it does not own each domain's runtime enforcement or GRC assessment.
- **XSEC-01 L2 Secure architecture governance** → L3 reference patterns/threat modeling; design review; engineering exception lifecycle → L4 version one pattern; record threat-model decision; approve/expire an exception with rationale.
- **XSEC-02 L2 Product security engineering** → L3 threat-model and secure-design gates; secure-build/release assurance; vulnerability intake/disclosure → L4 capture a security finding; verify release evidence; track disclosure/remediation SLA. Internal operating ownership is a product-owner decision.
- **Shared platform services:** identity/authorization, entity context, connectors, event/evidence data plane, policy, audit, workflow primitives, AI/model governance, API/analytics, and operations. They provide reusable contracts and enforcement; domain owners retain business decisions and lifecycle content.
- **Cross-cutting controls:** privacy, safety, secure SDLC, cryptographic policy, data governance, abuse prevention, accessibility, localization, and product security apply across domains. They are not copied into each domain as separately owned implementations.

## 6. Candidate operating principles

1. Domains own business semantics, authoritative domain records, lifecycle decisions, and domain content; platform services own reusable enforcement and shared records.
2. Domain boundaries do not imply microservices. Deployment units follow reliability, scale, security, team ownership and operational evidence; a modular monolith is acceptable initially.
3. Each domain consumes versioned contracts and exposes documented interfaces. Cross-domain writes occur through owning-domain interfaces or approved events, not shared-table mutation.
4. AI outputs remain advisory and evidence-linked. Detection confirmation and response execution require deterministic controls or authorized human approval as appropriate.
5. Failure of optional integrations or AI must not disable core authentication, deterministic ingestion/detection, audit, or human-approved workflows.

## 7. Review gates

This hierarchy is ready for architecture review, not implementation or freeze. Reviewers should challenge the 18-domain boundary, especially the consolidation of CAP-14 into DOM-11 and CAP-15/CAP-17 into DOM-13, and the placement of CAP-03 outside customer-facing domains. Revisit after product-owner decisions on operating model, priorities, data obligations, deployments, licensing and safety.
