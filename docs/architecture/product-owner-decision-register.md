# SENTINEL AI Product-Owner Decision Register

**Status:** PO-01, PO-12, PO-13 and PO-15 are approved by explicit product-owner direction dated 2026-12-06 (PO-13 approval date not supplied). PO-08 is Founder-approved (date not supplied) but PENDING XC-03/IPSA and Legal review. Other entries remain open unless separately recorded below. Candidate defaults remain proposals and are not approvals.

**Related:** [Phase 3.4 ADR backlog](../phase-3.4-architecture-decision-backlog.md) and [recommendations](../phase-3.4-architecture-decision-recommendations.md), which explicitly identify their recommendations as proposed/open.

**Purpose:** Record product-owner decisions governing the approved hierarchy and remaining implementation constraints.
**Hierarchy reference:** Use [revised-product-hierarchy-candidate.md](revised-product-hierarchy-candidate.md), [canonical-capability-registry.md](canonical-capability-registry.md), [revised-domain-dependency-matrix.md](revised-domain-dependency-matrix.md), and [master-hierarchy-reconciliation.md](master-hierarchy-reconciliation.md). This decision register records product choices and does not define a competing domain map. Earlier references to the 18-DOM proposal are historical and have been corrected in PO-12.

## Decision status vocabulary

- **Open:** no approved answer identified in repository documents.
- **Candidate default:** recommended for review only; not permission to build or an approved requirement.
- **Architecture-blocking:** hierarchy/interface/trust boundaries may materially change based on answer.
- **Implementation-blocking:** candidate structure can be reviewed, but a dependent implementation cannot safely be specified or released without the decision.

**Freeze boundary:** The architecture approval freezes the logical L0–L4 hierarchy and the ownership/interface requirements recorded in the approved authorities. “Architecture-blocking” entries below identify unresolved detail for the affected deployment, data, lifecycle or feature design; they do not reopen the frozen domain count or canonical identities. A later decision that changes a frozen boundary requires the change-control process in the final approval record. Those decisions remain gates for their dependent implementation and production commitments.

## Register

### PO-01 — Product scope, customer outcomes and sequence

- **Question:** Which customer outcomes and capability groups are in initial product scope, and what sequence is funded?
- **Choices:** all 21 divisions at once; SIEM/SOC-first staged rollout; selected verticals first; platform/tooling product; or revise the approved blueprint.
- **Historical candidate default (before approval):** retain the blueprint as long-term scope, deliver one measurable SIEM/SOC incident workflow first, and gate later domains on shared platform and customer evidence. This was a proposal only and is superseded by the approved record below.
- **Consequences:** broad scope raises integration, support and cost risk; narrow scope risks overfitting common services; a revised blueprint changes traceability and domain ownership.
- **Blocks:** Closed for funded M1 scope and sequence by the approved record below. Eligible M1 development follows Gate A under v1.1. PO-13 is approved. M0 production and release acceptance, PO-08 and ADR-014 remain separately applicable.
- **Status:** Approved 2026-12-06 — see approved record below.

### PO-02 — Tenant operating model and service boundary (ADR-001)

- **Question:** Shared SaaS, single-tenant hosted, customer-hosted, managed SOC/MSP, or combination?
- **Choices:** shared control/data plane; regional shared cells; dedicated tenant deployment; customer-operated on-prem; hybrid managed operations.
- **Candidate default:** one single-region shared pilot cell with strict logical tenant identity and data boundaries, designed so dedicated cells can be added. This reflects an existing recommendation only; it is not selected.
- **Consequences:** shared cells lower operational cost but raise isolation/noisy-neighbor burden; dedicated/customer-hosted deployments improve control but multiply upgrades/support; MSP changes admin and tenant aggregation boundaries.
- **Blocks:** Architecture-blocking for control-plane/data-plane trust and service boundaries; implementation-blocking for deployment, security controls and support model.

### PO-03 — Parent/child tenants, MSP delegation and cross-tenant operations

- **Question:** Are tenant trees, MSP/customer relationships, delegated administrators, consolidated reporting or cross-tenant investigation required?
- **Choices:** flat independent tenants; parent/child hierarchy with delegated scoped administration; MSP workspace with explicit customer context; separate deployment per customer.
- **Candidate default:** flat tenants and no cross-tenant data access initially; add parent-child control relationships only after use cases and authorization semantics are approved.
- **Consequences:** flat model is simpler and safer but cannot support consolidated MSP workflows; hierarchy adds inheritance, delegation, audit and confused-deputy risks.
- **Blocks:** Architecture-blocking for identity, tenancy, entity IDs and reports if hierarchy is required; otherwise can be deferred beyond first tenant model.

### PO-04 — Customer-hosted, managed and offline deployment modes

- **Question:** Which deployment and connectivity modes are supported and who operates each?
- **Choices:** SaaS only; SaaS plus dedicated hosted; customer-hosted connected; air-gapped/offline; separate product editions.
- **Candidate default:** choose one managed deployment for pilot; define any future offline collector buffering and air-gap update requirements before promising them.
- **Consequences:** customer-hosted/offline needs signed updates, local key lifecycle, offline evidence buffering, support diagnostics and local recovery; each mode increases qualification matrix.
- **Blocks:** Architecture-blocking if any mode changes data/identity trust boundary; implementation-blocking for packaging, upgrades, connectors and support in that mode.

### PO-05 — Data classification, residency and sovereignty (ADR-002)

- **Question:** What data classes may be collected, where may each be processed/stored, and which jurisdictions apply?
- **Choices:** global shared region; tenant-selected region; regional cells with local metadata; customer-controlled storage; allowlisted class-by-region matrix.
- **Candidate default:** define data classes and jurisdiction matrix before production data onboarding; default to regional confinement of raw evidence and derived personal data, subject to legal/security review.
- **Consequences:** regional confinement increases deployment and analytics complexity; global shared storage may be impermissible; customer-controlled storage affects latency and search.
- **Blocks:** Architecture-blocking for data plane, AI, backups and support access; implementation-blocking before real tenant data.

### PO-06 — Evidence authority, retention, deletion and legal hold

- **Question:** Which records are evidentiary, authoritative, immutable, searchable, retained and deletable, and who approves export/legal hold?
- **Choices:** relational-only operational evidence; separate object/WORM archive; tiered hot/warm/cold with retention classes; customer-managed archive; jurisdiction-specific policy.
- **Candidate default:** keep raw evidence authority distinct from normalized events and rebuildable search projections; require explicit per-class retention and legal hold before onboarding sensitive production data.
- **Consequences:** long retention increases cost and privacy exposure; deletion can conflict with investigations; WORM/legal hold changes export and lifecycle semantics; projections need reconciliation.
- **Blocks:** Architecture-blocking for evidence, case, query and storage contracts; implementation-blocking before production ingestion and forensic use.

### PO-07 — Per-tenant encryption and key ownership

- **Question:** Who controls encryption keys and which data classes require separate tenant keys?
- **Choices:** service-managed shared keys; per-tenant envelope keys; customer-managed KMS/HSM keys; customer-held keys; split keys by region/data class.
- **Candidate default:** service-managed envelope encryption with tenant-scoped data-key boundaries for an initial hosted pilot, designed for later customer-managed key integration; only if approved after threat, cost and provider review.
- **Consequences:** shared keys simplify operations but enlarge blast radius; per-tenant/customer keys improve separation but complicate rotation, search, backup restore and key-loss recovery.
- **Blocks:** Architecture-blocking for evidence/data storage and recovery; implementation-blocking before storing high-sensitivity production evidence.
- **Status:** Founder-approved key policy. Production data-class mapping, designated custody and deployment qualification remain open. See the approved record below.

### PO-08 — AI autonomy, data use and human approval

- **Question:** Which AI uses/data classes/providers are allowed, and may AI initiate any action?
- **Choices:** no AI; evidence-grounded analyst assistance only; approved low-impact automation; broader agent execution (requires separate explicit safety case).
- **Historical candidate default (before approval):** optional evidence-grounded advisory analysis only; no independent maliciousness confirmation, authorization change, containment or response. Human approval and deterministic controls remain required. Superseded by the approved record below.
- **Consequences:** advisory mode limits automation but minimizes safety and accountability risk; greater autonomy requires action policy, scoped credentials, evaluation, rollback and incident ownership.
- **Blocks:** Founder-approved; **XC-03/IPSA and Legal review PENDING**. AI remains gated until all required approvals exist.
- **Status:** Founder APPROVED (date not supplied); external reviews pending — see approved record below.

### PO-09 — External integration ownership and first-party support

- **Question:** Which connectors are required, maintained by SENTINEL, supplied by partners, or customer-built?
- **Choices:** narrow first-party catalog; adapter SDK with partner ecosystem; customer-built collectors; managed integrations; combinations by source risk.
- **Candidate default:** prioritize a small source set tied to the initial SIEM/SOC outcome; use versioned connector contracts and least-privilege credentials; do not commit to vendor breadth without demand/support data.
- **Consequences:** first-party integrations improve support consistency but create maintenance burden; ecosystem SDK expands reach but requires compatibility/security certification; customer-built lowers vendor scope but shifts operational burden.
- **Blocks:** Architecture review can proceed; implementation-blocking for connector ordering, staffing, support SLA and test matrix.

### PO-10 — Licensing, metering, capacity and noisy-neighbor limits

- **Question:** What is billable (ingest volume, retained data, assets, users, modules, actions), what quotas apply, and how are costs attributed?
- **Choices:** fixed tenant tiers; ingest/retention usage; per-asset/user/module; managed service; no usage billing during pilot.
- **Candidate default:** measure tenant/source ingestion, storage, query and connector usage from pilot; enforce safety quotas before production, but defer commercial billing model until unit-cost data and business strategy exist.
- **Consequences:** strict quotas protect service but can suppress security data; usage billing can make customers omit logs; flat pricing transfers capacity risk to operator.
- **Blocks:** Architecture-blocking for metering/data lifecycle only if pricing depends on those units; implementation-blocking for production capacity/SLO promises.

**Founder consolidation, 2026-12-10 — operational scope approved.** Unbilled development and controlled pilot metering may measure deduplicated durable acceptances, request-body bytes, throughput, storage, query concurrency, processing and resource use, and applicable endpoint and AI workloads. Attribute use by tenant and develop fair scheduling. Derive enforceable thresholds from measured capacity. Use bounded buffering, explicit retry guidance, quota alerts and audited rejection. Preserve durable acknowledgement and evidence custody. External pilot deployment, commercial pricing, billing rates and contractual limits require their own authorization.

### PO-11 — Availability, regionality, recovery and support commitments (ADR-016/017)

- **Question:** What availability, ingestion latency/loss, query latency, RPO/RTO, support hours, upgrades and incident response commitments apply?
- **Choices:** best-effort pilot; tiered SLOs; multi-region active/standby; per-tenant dedicated recovery; customer-operated recovery.
- **Candidate default:** define measurable pilot objectives and exercise backup/restore before promising enterprise SLOs; keep multi-region implementation deferred until data residency and volume are known.
- **Consequences:** stronger objectives increase replication, telemetry, on-call and cost; weak objectives risk lost evidence and failed incident operations.
- **Blocks:** Architecture review can proceed with assumptions noted; implementation/release-blocking for production claims and regulated deployment.

### PO-12 — Domain consolidation and portfolio ownership (original decision prompt; superseded by approved record below)

- **Question:** Approve or reject the proposed AD-12 technical L1 boundary containing separate CAP-12 SIEM/SOC and CAP-14 Threat Hunting subsystems; confirm the proposed 20-domain count or use the 21-domain fallback. Confirm CAP-03 packaging/remit and preserve separate CAP-15 Threat Intelligence and CAP-17 Malware Research domains.
- **Choices:** accept the candidate 20 technical-domain structure with CAP-12 and CAP-14 as distinct owned subsystems under AD-12; reject that grouping and use separate L1 domains for CAP-12 and CAP-14 (21 domains); request another explicitly documented architecture-boundary proposal. Any CAP identity, scope or owner change must follow blueprint §7 change control.
- **Historical candidate default (before approval):** retain CAP-12/CAP-14 grouped only at technical L1 with distinct owners and workflows; CAP-15/CAP-17 separate; STR-03 runtime/content split; AI optional. This pending default is superseded by the approved PO-12 record below, including its explicit CAP-03 treatment.
- **Consequences:** the 20-domain option shares a technical container while keeping hunt and SIEM/SOC business semantics separate; the 21-domain option makes the boundary visible at L1. Neither changes CAP identity or accountability. Any later canonical merge/reclassification changes customer packaging, interfaces, ownership and traceability and requires a separate approved blueprint change.
- **Historical gate:** PO-12 had to close before final hierarchy sign-off or freezing the domain count. It was closed by the approved PO-12 record below on 2026-12-06.

### PO-13 — Findings, alerts, cases, incidents and response ownership (ADR-007)

- **Question:** What authoritative relationships and transition authority apply among detection output, finding, alert, case/incident, task and action?
- **Choices:** separate typed records; shared base contract with domain-specific lifecycle; event-sourced transitions; relational state with append-only histories.
- **Historical candidate default (before approval):** separate finding, alert and case/incident contracts with explicit links; alert is a triage signal, findings retain domain ownership, incident requires defined criteria/human decision, response action has a separate approval/execution ledger. Superseded by the approved record below.
- **Consequences:** separate types preserve ownership but require orchestration/linking; a shared state model risks conflating severity, remediation and incident status.
- **Blocks:** Closed by the approved record below. Case/response implementation may proceed within the approved model; contracts remain *Proposed* until separately approved.
- **Status:** Approved — see approved record below (approval date not supplied).

### PO-14 — Privacy and high-impact individual monitoring

- **Question:** Which identity/employee/fraud signals are permitted and what review, correction, appeal, retention and jurisdictional safeguards are required?
- **Choices:** exclude workforce analytics; customer-purpose-configured monitoring; limited privileged-account signals; regulated, reviewed use case by use case.
- **Candidate default:** no cross-tenant baselines, no broad employee surveillance, purpose-limited signals with human review and privacy/legal approval.
- **Consequences:** safeguards may limit analytics but reduce harm and legal risk; broad monitoring has material privacy, bias and trust costs.
- **Blocks:** Architecture review must retain purpose, access and human-review boundaries for AD-13/AD-17; implementation-blocking before collecting sensitive workforce data.

### PO-15 — Security architecture/engineering remit and product security ownership (original decision prompt; superseded by approved record below)

- **Question:** Is CAP-03 customer-facing product functionality, internal design authority, or both? Who owns secure SDLC, vulnerability intake/disclosure and release assurance?
- **Choices:** internal security governance only; customer-facing architecture assurance; both with separated data and workflows; delegate product security to corporate process.
- **Historical candidate default (before approval):** establish an internal accountable product-security/design-review function while leaving the customer feature choice open. This pending default is superseded by the approved PO-15 record below.
- **Consequences:** customer-facing product broadens scope and data handling; internal-only still requires release security, incident disclosure and secure engineering ownership.
- **Blocks:** Product hierarchy approval for CAP-03 placement; implementation of security release practices is blocking for production but not for reviewing domains.

## 3. Required approval record

For each decision record the decision owner, approver, date, rationale, options rejected, evidence reviewed, dependencies, revisit trigger and affected documents. Candidate defaults remain proposals until an approved record exists. For PO-12 and PO-15, the approved records below supersede their original prompts and candidate defaults. Update the hierarchy, boundary, dependency and traceability documents together; retain CAP/STR IDs when domain ownership changes.

### Approved decision records

#### PO-01 — APPROVED — 2026-12-06

- **Approved choice:** SIEM/SOC-first staged delivery. First customer outcome: a **one-tenant alert-to-decision workflow using synthetic demonstration data** — analyst investigation, disposition and case management, producing an **auditable, human-approved response recommendation**. **Response execution is excluded from the first release.** Later cybersecurity domains are deferred to subsequent roadmap decisions.
- **Approval authority:** Founder.
- **Architectural consequences:** Preserves frozen Baseline v1.0 and all canonical CAP/STR identities; no domain ownership change; later domains reuse the shared platform. The original approval required M0 exit before M1 implementation. Founder v1.1 supersedes that universal development restriction. AI-dependent tasks additionally require PO-08 and ADR-014.
- **Affected documents:** product-owner-decision-register.md; phase-3-readiness/03-implementation-roadmap.md; phase-3-readiness/09-m0-approval-package.md; m1-implementation-backlog.md.
- **Options not selected:** all 21 divisions at once; selected verticals first without a shared platform; platform/tooling-only; revising the approved blueprint (requires change control).
- **Revisit trigger:** first-loop evidence is in, a new customer outcome is funded, or a later domain requires different data/identity trust boundaries.
- **Signature:** __________ (not recorded)
- **Status:** Approved; effective for the frozen architecture version recorded in final-architecture-approval.md.

#### PO-13 — APPROVED — (approval date not supplied)

- **Approved choice:** Separate typed records with explicit tenant-scoped links and append-only histories: **Finding** (domain-owned analytic assertion); **Alert** (tenant-scoped triage unit aggregating findings); **Case** (investigation container); **Incident** is a **Case meeting documented severity/impact criteria, not a separate entity**; **Response Action** has a separate approval/execution ledger with verification. Recommendation, authorization, execution, and verification remain distinct. **Response execution is excluded from the first release** unless separately approved.
- **Approval authority:** Founder. **Conditions:** none.
- **Architectural consequences:** Preserves frozen Baseline v1.0 and CAP identities; no domain ownership change. Contracts remain *Proposed* until separately approved. AI-dependent work still requires PO-08 + ADR-014.
- **Affected documents:** product-owner-decision-register.md; m1-implementation-backlog.md; phase-3-readiness/03-implementation-roadmap.md; contracts (on their own approval).
- **Options not selected:** separate Case and Incident entities; shared base contract; event-sourced-only; non-append-only state.
- **Revisit trigger:** case/response scope expansion, contract change, or regulated retention needs.
- **Signature:** __________ (not supplied)
- **Status:** Approved; effective for the frozen architecture version recorded in final-architecture-approval.md.

**Founder consolidation, 2026-12-10 — incident classification approved.** Apply versioned, documented severity and impact criteria to evidence associated with the case. Keep detector severity, investigation priority, compromise, business impact and the human decision distinct. Record evidence references, rationale, rubric version, actor and decision history. Use a dedicated tenant incident reviewer role without default human appointments. Advisory AI cannot authorize classification. Preserve the case identity, resolution history and existing links.

#### PO-08 — APPROVED (Founder) — PENDING EXTERNAL APPROVALS — (approval date not supplied)

- **Approved choice (Founder):** Evidence-grounded, **advisory-only** AI. Permitted: summarize evidence, correlate events, explain findings/alerts, identify missing evidence, draft investigation/remediation recommendations. Prohibited: authorize, enforce, execute response, create/close/resolve records, bypass tenant authorization, present hypotheses as facts. Safeguards: tenant-scoped access, minimization/redaction, zero-retention before external processing, model/version audit, human accountability, safe fallback.
- **Approval authority:** Founder. **Conditions:** none.
- **Pending:** **XC-03/IPSA review; Legal review.** Overall status: **PENDING REQUIRED EXTERNAL APPROVALS.**
- **Architectural consequences:** AI remains gated; no activation until all approvals. ADR-014 remains PENDING.
- **Affected documents:** product-owner-decision-register.md; po-08-approval-package.md; adr-014-proposal.md; m1-implementation-backlog.md.
- **Options not selected:** no AI; low-impact automation; broader agent execution.
- **Revisit trigger:** provider/data policy change, non-advisory proposal, or regulatory change.
- **Signature:** __________ (not supplied)
- **Status:** Founder-approved; not fully effective until XC-03/IPSA and Legal approvals recorded.

#### PO-12 — APPROVED — 2026-12-06

- **Approved choice:** Use the 20-domain technical architecture. CAP-12 SIEM/SOC and CAP-14 Threat Hunting remain independently owned capabilities and separate subsystems under AD-12. CAP-15 Threat Intelligence and CAP-17 Malware Research remain separate domains. All canonical CAP and STR identities remain unchanged.
- **Approval authority:** Product owner, explicitly approved in the Phase 1.2 final architecture approval instruction dated 2026-12-06.
- **Architectural consequences:** AD-12 is a shared technical boundary only; it does not merge scope, ownership, workflow, data authority or lifecycle for CAP-12 and CAP-14. CAP-15 and CAP-17 retain separate trust and domain boundaries. Blueprint v1.0 remains the canonical identity/scope authority; no blueprint identity change is made.
- **Affected documents:** revised-product-hierarchy-candidate.md; canonical-capability-registry.md; revised-capability-traceability.md; revised-domain-dependency-matrix.md; master-hierarchy-reconciliation.md; hierarchy-approval-checklist.md; architecture-blocker-closure.md; final-architecture-approval.md. Superseded historical candidates remain preserved.
- **Options not selected:** Separate CAP-12 and CAP-14 L1 domains (21-domain architecture); another technical boundary proposal; any canonical CAP merge, rename, scope change or owner change.
- **Revisit trigger:** A material change to domain scope, data authority, team/accountability model, deployment isolation or customer packaging. Any CAP identity/scope/owner change additionally requires blueprint §7 change control.
- **Status:** Approved; effective for the frozen architecture version recorded in final-architecture-approval.md.

#### PO-15 — APPROVED — 2026-12-06

- **Approved choice:** Both customer-facing security architecture and assurance functionality, and internal SENTINEL AI product security and engineering governance, with separate data, permissions, workflows, audit trails and accountable ownership.
- **Approval authority:** Product owner, explicitly approved in the Phase 1.2 final architecture approval instruction dated 2026-12-06.
- **Architectural consequences:** CAP-03/AD-03 owns the customer-facing architecture and assurance product capability and its customer-scoped records. The Internal Product Security Authority (IPSA) is separately accountable for internal product security, secure engineering governance, vulnerability intake/disclosure and release assurance under cross-cutting control XC-03. IPSA records and permissions are separate from customer AD-03 records. PS-11 implements platform release/operations controls but does not own product-security decisions. The two functions exchange only explicitly authorized, audited references where necessary.
- **Affected documents:** revised-product-hierarchy-candidate.md; canonical-capability-registry.md; revised-capability-traceability.md; master-hierarchy-reconciliation.md; hierarchy-approval-checklist.md; architecture-blocker-closure.md; final-architecture-approval.md.
- **Options not selected:** Internal governance only; customer-facing assurance only; delegation of SENTINEL product security to an unspecified corporate process.
- **Revisit trigger:** Change to customer-facing CAP-03 scope, internal product-security accountability, data classification, access/permission model, regulatory obligations or release-assurance responsibility.
- **Status:** Approved; role-holder appointment and operational procedures remain implementation/operations tasks and do not merge the two accountability boundaries.

### PO-07 — Founder-approved Vault-first direction (recorded 2026-12-10)

- **Approved direction:** Use Vault Transit as the initial cryptographic provider behind a provider-independent, tenant-scoped boundary. Keep Vault secret delivery separate from Transit key use. Preserve the Ed25519 collector contract. Retain an extension path for customer-managed keys and other KMS/HSM providers.
- **Approved custody policy:** Initial hosted deployments use platform-managed, tenant-scoped, versioned keys. Customer-hosted deployments support customer-controlled custody. Keep cryptographic purposes separate and designate human security administrators and separate recovery custodians. See Category 13.
- **v1.1 refinement:** Use purpose-specific, versioned cryptography for applicable classified fields, protected evidence and AI investigation memory. Keep secret delivery, backup protection and software signing separate. Maintain authorized search and keep protected raw keys outside AI access. See Founder decision 02.
- **Production decisions and evidence still required:** Identify production data classes requiring separate keys, appoint the root, recovery and tenant-key custodians, and verify deployment and recovery. The isolated workload proof uses synthetic data.
- **Dependencies and revisit trigger:** Crypto and Security must qualify the hierarchy, deployment and recovery once ownership is decided. Revisit at a customer custody requirement, data-class change or new provider. See [ADR-011](phase-2/architecture-decision-register.md#adr-011-key-lifecycle-management-hsmkms).
