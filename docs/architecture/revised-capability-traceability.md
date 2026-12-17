# SENTINEL AI Capability Traceability — Approved and Frozen v1.0

**Status:** Approved and frozen architecture traceability v1.0, effective 2026-12-06. Canonical scope and accountability remain governed by [blueprint v1.0](../master-cybersecurity-capability-blueprint.md).
**Companion:** [canonical capability registry](canonical-capability-registry.md), [revised hierarchy](revised-product-hierarchy-candidate.md), [Phase 0 discovery](master-product-discovery.md).
**Document precedence:** This is the approved/frozen capability mapping. It replaces the older [capability-to-domain-traceability.md](capability-to-domain-traceability.md); the older file remains preserved as historical work.

## 1. Canonical capability to approved architecture map

An architecture destination is a technical placement, not an owner transfer. Implementation states below reflect Phase 0 discovery's repository audit and must not be read as test-execution evidence.

| Canonical ID | Canonical capability | Approved destination and responsibility | Implementation state in discovery | Test/evidence qualification |
|---|---|---|---|---|
| CAP-01 | Governance, Risk and Compliance | AD-01; control applicability, assessment and scoped reporting | Designed, not implemented | No identified GRC runtime tests. |
| CAP-02 | Asset and Exposure Management | AD-02; authoritative asset/entity assertions and exposure | Partially implemented | Asset APIs/tests identified; exposure breadth not established. |
| CAP-03 | Security Architecture and Engineering | AD-03 customer-facing security architecture/assurance; XC-03 internal product security and engineering governance under separate IPSA accountability | Designed, not implemented | PO-15 approved both scopes and their separate data, permissions, workflows and audit. Runtime implementation is not established. |
| CAP-04 | Vulnerability and Patch Management | AD-04; vulnerability lifecycle and remediation verification | Designed, not implemented | Finding primitives are not vulnerability lifecycle. |
| CAP-05 | Identity and Access Security | AD-05; customer identity posture; PS-01 owns SENTINEL authorization | Partially implemented | Identity foundation and tests identified; domain breadth incomplete. |
| CAP-06 | Endpoint Security | AD-06; endpoint posture, telemetry and authorized controls | Designed, not implemented | No endpoint domain service established in discovery. |
| CAP-07 | Network Security | AD-07; network posture, topology and telemetry | Designed, not implemented | No network domain service established. |
| CAP-08 | Cloud and Infrastructure Security | AD-08; cloud posture and workload risk | Designed, not implemented | No cloud posture domain established. |
| CAP-09 | Application, API and DevSecOps Security | AD-09; software/API risk lifecycle | Designed, not implemented | No domain integrations established. |
| CAP-10 | Email and Web Security | AD-10; email/web security intake and triage | Designed, not implemented | No domain integrations established. |
| CAP-11 | Data Security and Privacy | AD-11; classification, exposure and privacy workflows | Designed, not implemented | No domain lifecycle established. |
| CAP-12 | SIEM and Security Operations | AD-12, CAP-12 subsystem; event operations and SOC/alerts | Partially implemented | Event/detection/outbox code and tests exist; deployment and full SIEM capability not established by code presence. |
| CAP-13 | Detection Engineering and UEBA | AD-13; deterministic content semantics, quality and UEBA | Partially implemented | Deterministic rules/findings have code/tests; UEBA, promotion and model governance not established. |
| CAP-14 | Threat Hunting | AD-12, separate CAP-14 subsystem and owner | Partially implemented foundation only | Event query/replay is not a hunt workspace or hypothesis lifecycle. |
| CAP-15 | Threat Intelligence | AD-14; feed, indicator and confidence lifecycle | Designed, not implemented | No runtime established. |
| CAP-16 | Digital Forensics and Incident Response (DFIR) | AD-15; case/incident and custody lifecycle | Designed, not implemented | A contract document is not runtime; no case service established. |
| CAP-17 | Malware Research and Analysis | AD-16; isolated artifact analysis and vetted output | Designed, not implemented | No sandbox/runtime established. |
| CAP-18 | Fraud, Insider Threat and Security Abuse | AD-17; purpose-limited investigation and adjudication | Designed, not implemented | No domain runtime established. |
| CAP-19 | Security Orchestration and Automated Response | AD-18; approved playbooks/actions and reconciliation | Designed, not implemented | AI gateway is not SOAR/action execution. |
| CAP-20 | OT, IoT and Critical Infrastructure Security | AD-19; passive context and safety-aware operations | Designed, not implemented | No domain runtime established. |
| CAP-21 | Business Continuity and Cyber Resilience | AD-20; customer continuity, exercise and recovery learning | Designed, not implemented | Platform backup/recovery is not this domain. |

## 2. Strategic capability traceability

| ID | Blueprint owner | Approved placement | Ownership constraint |
|---|---|---|---|
| STR-01 Regulatory Compliance Reporting | CAP-01 | AD-01 assessment/reporting, with PS-08 evidence and PS-10 presentation contracts | Shared services do not decide applicability or compliance. |
| STR-02 UEBA | CAP-13 | AD-13 | Behavior semantics and human-impact safeguards remain CAP-13/domain responsibility. |
| STR-03 Real-Time Event Correlation | CAP-12 runtime; CAP-13 content | AD-12 executes approved/pinned content; AD-13 owns authoring, test and promotion | Runtime and content are separate responsibilities; no synchronous cycle. |
| STR-04 Log Aggregation and Normalization | CAP-12 | AD-12 source/event operations, using PS-03/PS-04 shared contracts | Parser and normalization semantics remain accountable to CAP-12. |

## 3. Phase 0 discovery and enterprise capability coverage

These rows make discovery traceable beyond CAP/STR identities. They do not create new canonical CAP identities or reassign CAP accountability. Shared/platform and cross-cutting owners follow the approved architecture authorities.

| Discovery capability / concern | Approved destination | Approved responsibility/dependency | Status and decision boundary |
|---|---|---|---|
| Security event collection and SIEM | AD-12; PS-03/04/05 | Source onboarding, event acceptance, normalization, search projection | Partial foundation; production durability/scale remains unverified in discovery. |
| Detection engineering and analytics | AD-13; runtime AD-12 | Content/version/test/promotion; requires normalized events and entity context | Partial deterministic rules; UEBA/stateful correlation incomplete. |
| Threat intelligence | AD-14 | Source/license/indicator lifecycle; enriches detection and investigations | Designed, not implemented. |
| Human identity and access security | AD-05; PS-01 | Customer identity domain consumes core tenant authorization | Foundation partial; operator/customer identity boundary needs PO-03/15. |
| Endpoint and network security | AD-06 / AD-07 | Integrations, posture, telemetry and controlled action interfaces | Designed, not implemented. |
| Cloud and infrastructure security | AD-08 | Account/workload posture and scoped cloud integrations | Designed, not implemented. |
| Asset and exposure management | AD-02; PS-02 | Source assertions, identity resolution, exposure graph | Partial asset foundation; shared read model cannot become competing source of truth. |
| Vulnerability management | AD-04 | Scanner/SBOM findings, prioritization, remediation and verification | Designed, not implemented. |
| DFIR and incident response | AD-15; PS-04/07/08 | Incident/case state, custody, evidence references and tasks | Designed, not implemented; findings/alerts are not cases. |
| SOAR and security automation | AD-18; PS-06/08/12 | Approved action execution and reconciliation | Designed, not implemented; PO-08 and safety approvals constrain autonomy. |
| Application security and DevSecOps | AD-09 | Pipeline, artifact and developer security workflow | Designed, not implemented. |
| Email and web security | AD-10 | Phishing/content and URL workflows | Designed, not implemented. |
| Data security and privacy | AD-11; PS-04/08/12 | Classification, minimized signals, retention/deletion | Designed, not implemented; residency/key/lifecycle choices open. |
| Malware and file analysis | AD-16 | Isolated artifact intake, analysis and vetted intelligence | Designed, not implemented; separate trust zone required. |
| OT and IoT security | AD-19 | Passive telemetry and safety-constrained workflows | Designed, not implemented; PO deployment/safety decisions required. |
| GRC and compliance | AD-01; PS-08/10 | Control mapping, assessment, evidence and reporting | Designed, not implemented. |
| Fraud, insider threat and abuse | AD-17; AD-13 signals | Restricted-purpose analysis, human investigation and correction | Designed, not implemented; PO-14 before collection. |
| Threat hunting | AD-12 CAP-14 subsystem | Hypotheses, bounded queries and evidence notes | Partial event query substrate only; distinct CAP-14 ownership. |
| Real-time event correlation | AD-12 runtime / AD-13 content | Event time, late data, idempotent outputs and versioned rules | Partial deterministic evaluation; streaming semantics not established. |
| Log aggregation and normalization | AD-12; PS-03/04 | Versioned parsing, quarantine and source health | Partial ingestion foundation; broad catalog/operations incomplete. |
| AI-assisted security operations | PS-09 consumers in AD-12/13/15 | Optional evidence-grounded assistance | Partial AI gateway; autonomy and provider/data policy remain governed/open. |
| Security analytics and reporting | PS-05/10 plus domain owners | Projection, query, metrics and scoped reports | Projection capability must not own authoritative records. |
| Enterprise platform administration | PS-01/03/06/10/11 | Tenant, identity, configuration, support and operations | Partial foundations; tenant operating model and support access open. |
| Deployment, resilience and recovery | PS-11 and L1-O | Platform deployment/recovery; AD-20 customer continuity | Platform foundations do not establish customer DR product capability. |
| Security architecture and engineering | AD-03, XC-03 | Patterns/reviews and product secure engineering controls | Designed; PO-15 approves customer-facing AD-03 and separate internal IPSA/XC-03 governance. Runtime implementation is not established. |
| Shared evidence and audit | PS-04/08; AD-15 custody | Raw evidence reference/lineage vs audit/provenance vs case custody | Responsibilities separated; evidence authority/retention requires PO-06. |
| Tenant isolation | XC-01, PS-01 plus all data owners | Identity through persistence, broker, search, storage, backups and operators | Approved responsibility map; no complete isolation claim. |
| Product security and supply chain | XC-03, PS-11 | Secure SDLC, build provenance, disclosure and release controls | Partially designed; operational ownership and evidence not established. |
| Data classification and residency | AD-11/PO-05; L1-O | Classification policy and regional placement | Not decided. |
| Per-tenant encryption and key ownership | PS-12/PO-07 | Key boundary and rotation options | Not decided; no per-tenant-key guarantee. |
| Retention, deletion and legal hold | Domain owners, PS-04/08/11 | Reconcile source records, projections, backups and holds | Not fully designed; PO-06 required. |
| Support/operator access | PS-01/08/11 | Scoped privileged access and audited support | Not fully designed; PO-02/03/11 decisions affect model. |
| Capacity, quotas, metering and noisy-neighbor protection | PS-11 with product/commercial owner | Measure, limit and attribute resource use safely | Not decided; PO-10. |
| Reconciliation, reindexing and partial failure recovery | PS-04/05/08/11 and domain owners | Replay, projection rebuild, lag/error visibility and integrity | Some foundations exist; end-to-end recovery is not established as a universal guarantee. |
| Multi-region, customer-hosted and offline operation | L1-O / PS-11 | Deployment profiles and isolated recovery | Scenarios are proposed, not selected; PO-02/04/05/11. |
| Business continuity and cyber resilience | AD-20, separate from PS-11 | Customer plans and exercises rely on platform recovery evidence | Designed in blueprint; runtime not implemented. |

## 4. Traceability and change control

The approved blueprint remains the source of capability names, IDs, scope and accountability. PO-12 approves the AD-12 shared technical boundary while preserving separate CAP-12 and CAP-14 ownership. A future change to the frozen boundary requires architecture change control; any canonical capability change additionally requires blueprint §7 approval.
