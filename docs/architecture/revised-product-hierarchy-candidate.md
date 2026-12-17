# SENTINEL AI Product Hierarchy — Approved and Frozen v1.0

**Status:** APPROVED AND FROZEN architecture baseline v1.0, effective 2026-12-06. This approval freezes the logical architecture; it does not claim implementation or runtime verification.
**Scope authority:** [Master Cybersecurity Capability Blueprint v1.0](../master-cybersecurity-capability-blueprint.md). See the [reconciliation](master-hierarchy-reconciliation.md) and [canonical registry](canonical-capability-registry.md).
**Document precedence:** This is the sole approved/frozen L0–L4 hierarchy. The legacy [product-hierarchy-candidate.md](product-hierarchy-candidate.md) and [domain-boundaries-candidate.md](domain-boundaries-candidate.md) are retained as historical candidates and are superseded for current hierarchy/ownership by this document and the [reconciliation](master-hierarchy-reconciliation.md). The legacy [domain-dependency-matrix.md](domain-dependency-matrix.md) is superseded by [revised-domain-dependency-matrix.md](revised-domain-dependency-matrix.md). The older [capability-to-domain-traceability.md](capability-to-domain-traceability.md) is superseded by [revised-capability-traceability.md](revised-capability-traceability.md). No historical file is deleted.
**Approved architecture authorities:** L1/L2 and domain responsibility: this file; CAP/STR identity and approved business accountability: [canonical-capability-registry.md](canonical-capability-registry.md) plus blueprint v1.0; discovery traceability: [revised-capability-traceability.md](revised-capability-traceability.md); data ownership and tenant-isolation requirements: [master-hierarchy-reconciliation.md](master-hierarchy-reconciliation.md) §§3–4; dependency direction/classes and cross-domain interfaces: [revised-domain-dependency-matrix.md](revised-domain-dependency-matrix.md), with reconciliation §5 as supporting flow narrative. The [final architecture approval](final-architecture-approval.md) records the freeze and its limitations.

## Hierarchy rules

- **L0 — Product:** SENTINEL AI as a complete cybersecurity product.
- **L1 — Architecture boundary:** typed branches distinguish product domains, shared platform services, cross-cutting controls, and infrastructure/deployment. The domain count counts only AD product domains.
- **L2 — Subsystem:** a coherent responsibility within its L1 parent.
- **L3 — Component:** a bounded capability within one subsystem, with one accountable owner.
- **L4 — Implementation unit:** an independently implementable and verifiable outcome. L4 is a decomposition target, not a ticket list or claim of existing code.

Every item has one primary parent and one accountable owner. Consumers do not acquire ownership by using a service. Cross-boundary contracts are interfaces, not duplicate state owners.

## L0 — Complete product

SENTINEL AI provides tenant-scoped security visibility, risk management, detection, investigation, authorized response and resilience. AI remains optional and bounded by authorization, evidence and human approval policy.

## L1-P — Product architecture domains (20 approved)

The approved architecture has 20 technical domains. All 21 canonical CAP identities remain individually traceable with their approved owners and business scopes. AD-12 contains CAP-12 and CAP-14 as separately owned L2 subsystems. AD IDs are architecture identifiers and do not replace canonical CAP IDs.

| L1 ID | Product domain | Canonical responsibility | L2 subsystems (owner remains capability owner) |
|---|---|---|---|
| AD-01 | Governance, Risk and Compliance | CAP-01; STR-01 | Applicability and control assessment; exceptions and assurance reporting |
| AD-02 | Asset and Exposure Management | CAP-02 | Asset/entity authority and resolution; exposure graph and prioritization |
| AD-03 | Customer Security Architecture and Assurance | CAP-03 | Customer-facing architecture patterns/threat models; customer design review and assurance workflow |
| AD-04 | Vulnerability and Patch Management | CAP-04 | Vulnerability intake/identity; remediation, exception and verification |
| AD-05 | Identity and Access Security | CAP-05 | Customer identity posture/lifecycle; access risk and reviews |
| AD-06 | Endpoint Security | CAP-06 | Endpoint telemetry/posture; endpoint investigation and authorized controls |
| AD-07 | Network Security | CAP-07 | Network visibility/topology; network posture and coordination |
| AD-08 | Cloud and Infrastructure Security | CAP-08 | Cloud/infrastructure posture; workload/container risk |
| AD-09 | Application, API and DevSecOps Security | CAP-09 | Software/API risk intake; pipeline and developer remediation |
| AD-10 | Email and Web Security | CAP-10 | Email/web source intake; phishing/content investigation and remediation coordination |
| AD-11 | Data Security and Privacy | CAP-11 | Data inventory/classification; privacy-aware exposure and data workflows |
| AD-12 | SIEM, Security Operations and Threat Hunting | CAP-12, CAP-14; STR-03 runtime and STR-04 under CAP-12 | CAP-12 source/event operations and SOC/alert operations. CAP-14 hypothesis-led hunt workspace and hunt evidence. Distinct owners and lifecycles. |
| AD-13 | Detection Engineering and UEBA | CAP-13; STR-02; STR-03 content | Detection content lifecycle and quality; UEBA features, baselines and review |
| AD-14 | Threat Intelligence | CAP-15 | Intelligence sources, licensing and confidence; indicator lifecycle/enrichment |
| AD-15 | Digital Forensics and Incident Response | CAP-16 | Incident/case lifecycle; forensic evidence and custody |
| AD-16 | Malware Research and Analysis | CAP-17 | Controlled artifact intake; isolated analysis and reviewed outputs |
| AD-17 | Fraud, Insider Threat and Security Abuse | CAP-18 | Sensitive-signal governance; human-led abuse investigation/adjudication |
| AD-18 | Security Orchestration and Automated Response | CAP-19 | Playbook/approval governance; action execution and reconciliation |
| AD-19 | OT, IoT and Critical Infrastructure Security | CAP-20 | Passive discovery/context; safety-aware monitoring/coordination |
| AD-20 | Business Continuity and Cyber Resilience | CAP-21 | Business continuity/dependency planning; exercise/recovery learning |

### L2–L4 decomposition for every product domain

These are approved responsibility boundaries. L3 names a component within the listed L2; L4 describes a bounded outcome that can later receive acceptance criteria. These are architecture boundaries, not an implementation plan.

| L1 parent | L2 subsystem | L3 components | L4 independently verifiable outcomes |
|---|---|---|---|
| AD-01 | Applicability and control assessment | Framework/source version; applicability; assessment rationale | Pin one framework edition; record applicability decision with reviewer and evidence. |
| AD-01 | Exceptions and assurance reporting | Exception lifecycle; evidence mapping; scoped report | Expire or renew one approved exception; generate a scope/version-bounded report. |
| AD-02 | Asset/entity authority and resolution | Source assertions; identity resolution; merge/split history | Ingest a tenant-scoped assertion; approve/reverse a merge while preserving history. |
| AD-02 | Exposure graph and prioritization | Reachability relationships; confidence/freshness; prioritization | Recompute one exposure path and show source, confidence and time basis. |
| AD-03 | Customer architecture patterns and threat models | Customer pattern catalog; customer threat model; customer risk decisions | Version a customer-facing pattern; record a customer threat-model decision with residual risk and owner. |
| AD-03 | Customer design review and assurance | Customer review workflow; customer exception expiry; assurance evidence | Record a customer review disposition; expire a customer exception and notify its owner. |
| AD-04 | Vulnerability intake and identity | Scanner/SBOM intake; vulnerability deduplication; asset linkage | Ingest a versioned observation; link or reject a duplicate with provenance. |
| AD-04 | Remediation and verification | Campaign; exception/SLA; closure verification | Assign remediation; record approval/expiry of exception; verify closure from a new observation. |
| AD-05 | Customer identity posture and lifecycle | IdP/directory connector; identity inventory; lifecycle state | Reconcile one identity with source/time provenance; record a lifecycle change. |
| AD-05 | Access risk and reviews | Entitlement graph; access review; privileged-risk context | Produce a scoped review and record a human disposition with rationale. |
| AD-06 | Endpoint telemetry and posture | Endpoint source connector; posture; coverage/health | Onboard one authorized endpoint source; show stale or missing coverage. |
| AD-06 | Endpoint investigation and authorized controls | Investigation context; action request; result reconciliation | Request one allowlisted action; enforce approval and record actual result. |
| AD-07 | Network visibility and topology | Network source integration; asset/topology context; flow analytics | Ingest one scoped network observation and link it to a versioned topology view. |
| AD-07 | Network posture and coordination | Control posture; segmentation findings; approved change request | Record a posture gap; require approval before a disruptive change. |
| AD-08 | Cloud/infrastructure posture | Account registration; configuration assessment; IaC findings | Assess one authorized account against a versioned control set. |
| AD-08 | Workload/container risk | Workload inventory; runtime context; remediation coordination | Link one workload observation to an asset and preserve source/version. |
| AD-09 | Software/API risk intake | Repository/pipeline connector; SBOM/artifact provenance; findings | Ingest one signed/provenanced build result and link it to a versioned application. |
| AD-09 | Pipeline and developer remediation | Finding deduplication; ownership; suppression/exception review | Assign one finding; require recorded approval for suppression; verify a fixed build. |
| AD-10 | Email/web source intake | Gateway/report source; URL/domain context; campaign grouping | Ingest one minimized authorized report with source and tenant provenance. |
| AD-10 | Phishing/content investigation and remediation coordination | Analyst triage; evidence links; approved quarantine request | Link evidence to a triage decision; require approval and audit for quarantine. |
| AD-11 | Data inventory and classification | Data catalog/source; classification; ownership assertion | Record classification with source, confidence and review timestamp. |
| AD-11 | Privacy-aware exposure and data workflows | Access/movement signals; purpose policy; deletion/retention request | Deny an out-of-purpose query; track an authorized deletion request through dependent stores. |
| AD-12 / CAP-12 | Source/event operations | Source onboarding; normalization/quarantine; event search/replay | Validate one source schema; quarantine malformed input; authorize and audit one tenant replay. |
| AD-12 / CAP-12 | SOC and alert operations | Alert queue; triage; alert lifecycle | Create one idempotent alert; record an authorized state transition with actor and reason. |
| AD-12 / CAP-14 | Hunt workspace and hypothesis | Bounded query; hypothesis/evidence notes; reviewed feedback | Save an authorized tenant query; link evidence to a hypothesis; submit reviewed feedback. |
| AD-13 | Detection content lifecycle | Rule catalog; positive/negative fixtures; review/promotion | Version a rule; run fixtures; stage or roll back a reviewed release. |
| AD-13 | UEBA features and review | Feature/purpose registry; baseline; anomaly/drift review | Explain one baseline delta; record uncertainty and human disposition. |
| AD-14 | Intelligence sources and licensing | Source terms; feed ingest/version; source confidence | Register terms and provenance; reject an unlicensed or invalid feed. |
| AD-14 | Indicator lifecycle and enrichment | Normalization; expiry/revocation; sightings | Expire/revoke an indicator; return enrichment with provenance and confidence. |
| AD-15 | Incident/case lifecycle | Criteria and state; case links; assignment/tasks | Create a case from an eligible signal; record a justified transition and closure. |
| AD-15 | Forensic evidence and custody | Acquisition references; custody transfers; export/legal hold | Verify evidence integrity; record each transfer; authorize a scoped export. |
| AD-16 | Controlled artifact intake | Artifact identity/hash; provenance; quarantine | Accept an authorized artifact and retain immutable hash/source metadata. |
| AD-16 | Isolated analysis and reviewed outputs | Sandbox profile; containment/egress; report review | Run an approved analysis in isolation; publish only a reviewed report/indicator. |
| AD-17 | Sensitive-signal governance | Purpose/eligibility; source access; access review | Reject an out-of-purpose signal/query; record approval and access review. |
| AD-17 | Human-led investigation/adjudication | Triage; reviewer decision; correction/appeal | Keep hypothesis separate from conclusion; record reviewer, rationale and correction route. |
| AD-18 | Playbook and approval governance | Versioned playbook; simulation; approver policy | Simulate an allowlisted action and require the configured independent approval. |
| AD-18 | Action execution and reconciliation | Action broker; idempotency/rollback; execution ledger | Retry a timed-out action safely; reconcile actual state and record outcome. |
| AD-19 | Passive discovery and context | Protocol-aware sensor; zones/conduits; asset confidence | Map one passive observation to a zone and show confidence/provenance. |
| AD-19 | Safety-aware monitoring and coordination | Safety constraints; maintenance window; action authorization | Produce a monitored finding; block action until authorized site approval. |
| AD-20 | Continuity and dependency planning | Business service map; owner; recovery objectives | Version an approved dependency and RTO/RPO with accountable owner. |
| AD-20 | Exercise and recovery learning | Exercise; restore evidence; corrective action | Record an exercise result and track one corrective action to verification. |

The CAP-14 rows remain a separate subsystem and owner from CAP-12 under the approved AD-12 L1 technical boundary.

## L1-S — Shared platform services (branch; not included in domain count)

The branch is an architectural parent so service L2s are not orphaned. These service IDs are architecture identifiers, not CAP identities.

| L2 service | Sole shared responsibility | Explicit boundary |
|---|---|---|
| PS-01 Identity and authorization | Principal, tenant membership, permission and policy enforcement contracts | Does not own customer identity-risk analytics (CAP-05). |
| PS-02 Asset/entity context | Shared APIs/read models and tenant-scoped context contract | AD-02 owns authoritative asset/entity assertions and merge/split. |
| PS-03 Connector and workload control plane | Workload/source registration, binding, health and credential references | Domain owns source semantics; PS-12 owns crypto operations. |
| PS-04 Event/evidence ingestion plane | Canonical event acceptance, evidence references, durable handoff and replay | Search is a projection; raw evidence lifecycle policy remains subject to PO decision. |
| PS-05 Search and analytics projections | Query/index contracts, tenant filtering, rebuild/reconciliation | Never the authoritative domain record or durable evidence archive. |
| PS-06 Policy and approval enforcement | Shared decision/approval enforcement and decision receipts | Domain owner defines action semantics; policy failure denies protected action. |
| PS-07 Generic workflow primitives | Reusable task/assignment/reminder primitives | Does not own case, finding, alert, incident or action lifecycle. |
| PS-08 Audit and provenance | Append-only action/provenance contracts and verification/anchor receipts | Does not own case/evidence business state; external anchoring is separate. |
| PS-09 AI/model governance | Optional provider/model policy, evaluation and output controls | Advisory only absent approved autonomy policy; no authorization or action execution. |
| PS-10 API/UI/reporting edge | Common API conventions, tenant-aware UI, exports and notifications | Domain owners retain business semantics and report correctness. |
| PS-11 Platform operations and resilience | Secure builds/releases, telemetry, capacity, backup/restore and platform DR | Does not own customer continuity plans (CAP-21). |
| PS-12 Cryptographic/key services | Profile/key lifecycle, verification and key evidence interfaces | No custom cryptography; algorithm policy follows approved security policy. |

Each PS L2 service can have L3 APIs/adapters/enforcement components and L4 independent contract outcomes. One component must not create a competing authoritative record owned by a product domain.

## L1-X — Cross-cutting controls (branch; not included in domain count)

Controls apply to domains and platform services. They are requirements with named control owners, not shadow business domains.

| L2 control | Accountable control owner | Required effect |
|---|---|---|
| XC-01 Tenant isolation and authorization assurance | PS-01 plus every resource-owning domain | Tenant context is authenticated and enforced at route/service/repository/persistence and async boundaries. |
| XC-02 Privacy, data minimization and human impact | CAP-11 policy with affected domain owners | Purpose limitation, review, correction and retention for sensitive person-related data. |
| XC-03 Internal SENTINEL product security and engineering governance | Internal Product Security Authority (IPSA); PS-11 implements platform release/operations controls | Internal threat modeling, secure SDLC, product vulnerability intake/disclosure, and release assurance. Separate from customer CAP-03/AD-03 data, permissions, workflows and audit. |
| XC-04 Cryptographic policy | PS-12 | Approved profiles, no downgrade, key lifecycle and historical verification. |
| XC-05 AI safety and evidence grounding | PS-09 with consuming domain owner | No unsupported conclusions or action authority; trace model, evidence and human disposition. |
| XC-06 OT/critical-system safety | CAP-20 and action-owning CAP-19 | Passive-by-default collection and safety authorization before disruptive actions. |
| XC-07 Auditability and separation of duties | PS-08 and PS-06 | Sensitive mutations are attributable, reviewable and policy-gated. |

Each control has L3 policy/test specifications and L4 verified control outcomes. Domain teams remain responsible for applying controls in their boundary.

## L1-O — Infrastructure and deployment (branch; not included in domain count)

| L2 operational capability | Primary owner | L3 focus | L4 outcome examples |
|---|---|---|---|
| OP-01 Deployment cells and environment profiles | PS-11 | SaaS, dedicated, customer-hosted and disconnected profiles | Isolated deployment profile is reproducible and its boundary tested. |
| OP-02 Data locality and regional operations | PS-11 with data owners | Placement/replication map for DB, broker, search, object evidence, logs, AI and support | Regional failover preserves residency and access policy. |
| OP-03 Observability and incident operations | PS-11 | SLOs, telemetry, alert routes, operator access | Failure is visible with tenant-safe diagnostics. |
| OP-04 Backup, restore and disaster recovery | PS-11 | Backup isolation, restore validation, RPO/RTO | Restore succeeds in an isolated exercise and records evidence. |
| OP-05 Supply chain and release integrity | PS-11 / XC-03 | Build provenance, dependency risk, signing and release approvals | Artifact provenance and rollback are verified. |
| OP-06 Capacity, quotas and cost attribution | PS-11 with product/commercial owner | Tenant budgets, noisy-neighbor controls and metering | Quotas are observable and do not silently drop security data. |
| OP-07 Support and privileged access | PS-01/08/11 | JIT access, break-glass, customer support process | Every privileged session is scoped, time-limited and audited. |

These are operating capabilities, not a commitment to a vendor, topology, deployment mode or SLA.

## Approval and remaining decision gates

PO-12 and PO-15 are approved and recorded in the [product-owner decision register](product-owner-decision-register.md); the 20-domain technical structure is frozen for architecture baseline v1.0. The AD-12 boundary contains independently owned CAP-12 and CAP-14 subsystems. AD-03 is customer-facing; XC-03 is internal SENTINEL product security, with separate records, permissions, workflows, audit and accountable owners.

Tenant/MSP model, deployment modes, residency, evidence authority/retention, key ownership, AI autonomy, privacy-sensitive monitoring, and SLO/support commitments remain open where listed in the decision register. They do not alter the frozen logical hierarchy absent a reviewed change request. This approval does not authorize implementation beyond separately approved engineering scope and does not claim runtime controls exist.
