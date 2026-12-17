# SENTINEL AI Domain Boundaries — Candidate

**Status:** Candidate for review; not approved or frozen.

> **SUPERSEDED — historical boundary proposal only.** Use [revised-product-hierarchy-candidate.md](revised-product-hierarchy-candidate.md), [canonical-capability-registry.md](canonical-capability-registry.md), and [master-hierarchy-reconciliation.md](master-hierarchy-reconciliation.md) for current proposed domains, ownership and data authority. This file is retained; its DOM mappings must not override the AD/CAP mappings in the current candidate.

**Historical parent:** [Product hierarchy candidate](product-hierarchy-candidate.md).

**Authority and caveat:** CAP/STR names come from the product-scope blueprint; proposed ownership below resolves overlaps for review. The Phase 3.3 and Phase 3.4 architecture material is target/recommendation work, not approved production architecture.

## 1. Boundary rules

- A domain owns its business definitions, authoritative records, domain lifecycle, and domain-specific validation. It does not own shared authentication, tenant authorization, audit transport, key custody, or common event envelopes.
- A shared service owns a reusable contract and enforcement boundary. It does not silently take over a domain's decision or lifecycle.
- A domain boundary does not require a separate process, database, or microservice. Begin with explicit module/interface boundaries; split deployables only when isolation, scaling, availability, ownership, or compliance justifies it.
- Tenant identity is established from trusted authenticated context and registration. Tenant identifiers in event content, URLs, message keys, indexes or caches are never sufficient authorization by themselves.
- Optional AI, threat feeds, analytics, and external actions fail independently. Identity, audit, deterministic checks and safe manual workflows must remain functional.

## 2. L1 domain boundary register

| Domain | Owns authoritative data and business logic | In scope / explicit exclusions | Interfaces and consumers | Hard dependencies / optional integrations | Failure boundary and security responsibility |
|---|---|---|---|---|---|
| **DOM-01 GRC** | Risks, control applicability, framework editions, assessments, exceptions, assurance reports. Owns assessment rationale, not the underlying technical evidence. | Includes policy/control governance and STR-01; excludes certification/legal advice and source evidence custody. | Consumes evidence references from all domains; exposes scoped assessments/reports to customer governance, auditor exports and remediation owners. | Hard: PS-01 authorization, PS-06 policy/approval, PS-08 audit/evidence references, PS-10 reporting. Optional: framework/content licensors, GRC/ticketing. | Stale/incorrect mapping must be marked uncertain and versioned; report generation failure cannot mutate assessments. Strict export authorization and SoD. |
| **DOM-02 Asset & Exposure** | Canonical tenant-local asset/entity identifiers, ownership/criticality assertions, source provenance, temporal relationships, exposure assessments. | Includes inventory, entity resolution and exposure graph; excludes raw telemetry ownership and scanner execution. | Consumes source observations from connectors and domains; exposes identity/asset context and confidence to all domains. | Hard: PS-01, PS-02, PS-03, PS-08. Optional: CMDB, EDR/MDM, cloud inventory, DNS/certificates, external ASM. | Uncertain matches remain separate/reviewable; reconciliation must be replayable and merges reversible. Protect sensitive inventory and prevent cross-tenant entity linking. |
| **DOM-03 Vulnerability & Patch** | Vulnerability records, affected component/asset mapping, prioritization rationale, remediation campaigns, exceptions, verification state. | Includes vuln lifecycle and patch verification; excludes scanner engines and platform patch management. | Ingests scanners/SBOM/intel; consumes DOM-02, 07, 08, 13 context; exposes remediation status to DOM-01, 02 and 14. | Hard: PS-01, PS-02, PS-03, PS-04, PS-07, PS-08. Optional: scanners, SBOM, patch/change/ITSM APIs, CVE/vendor feeds. | Stale feeds/verification remain explicit; connector outage cannot mark fixed. Scan scope and exceptions are authorized, attributed and expiring. |
| **DOM-04 Identity & Access Security** | Identity posture assertions, access-risk and review outcomes, entitlement context, identity-domain investigations. Human principal authentication and core tenant authorization are shared platform responsibilities. | Includes customer identity security analysis and access governance; excludes replacing customer IdP/PAM or owning SENTINEL core RBAC. | Consumes IdP/HR/directory/PAM signals; provides identity context to DOM-02/11/12/15 and findings to DOM-14. | Hard: PS-01, PS-02, PS-03, PS-08. Optional: IdP, HRIS, directory, SCIM, MFA, PAM, cloud IAM. | Identity-source outage/stale state must not grant access. Sensitive identity data is minimized, scoped, reviewed and auditable. |
| **DOM-05 Endpoint** | Endpoint posture assertions, endpoint investigation references, coverage/health state, endpoint-specific finding context. | Includes endpoint integrations and authorized endpoint requests; excludes agent platform/OS ownership and general action approval. | Consumes EDR/MDM telemetry; emits events/findings to DOM-11/12/14 and proposed actions to DOM-16. | Hard: PS-01, PS-02, PS-03, PS-04, PS-07, PS-08. Optional: EDR/XDR, MDM, endpoint vendor control APIs. | Connector/agent failure is visible; no false healthy state. Containment requires scoped authorization/approval, idempotency and audited result. |
| **DOM-06 Network** | Network topology assertions, network posture findings and network-specific investigation context. | Includes network telemetry/control posture; excludes general packet capture infrastructure and unapproved inline enforcement. | Consumes firewall/DNS/VPN/NAC/flow/NDR data; emits signals to DOM-11/12/14/17; proposed controls go through DOM-16. | Hard: PS-01, PS-02, PS-03, PS-04, PS-05, PS-08. Optional: firewall, DNS, proxy, VPN, NAC, NDR, WAF, NetFlow/IPFIX. | High-volume ingress has backpressure and loss visibility. Control changes require approval and safety/availability validation. |
| **DOM-07 Cloud & Infrastructure** | Cloud account posture, configuration evaluations, workload/container findings and cloud-specific provenance. | Includes security posture and cloud telemetry; excludes cloud-provider infrastructure ownership and shared SENTINEL hosting operations. | Consumes CSPM/CNAPP, cloud APIs, Kubernetes/IaC signals; feeds DOM-02/03/11/14 and authorized DOM-16 actions. | Hard: PS-01, PS-02, PS-03, PS-04, PS-07, PS-08. Optional: AWS/Azure/GCP, Kubernetes, registries, IaC/CI, cloud-native security tools. | Credentials are least privilege, scoped, rotated and revocable. Cloud API throttling or partial pages cannot be mistaken for full assessment. |
| **DOM-08 Application/API/DevSecOps** | Application/repository/build identities, software findings, suppression/exception approvals and verified release fixes. | Includes application security findings and developer workflow; excludes source code hosting/build execution and generic vulnerability database. | Consumes CI/CD, source-control, SAST/DAST/SCA/secrets/IaC/SBOM; sends mapped vulnerabilities to DOM-03 and material signals to DOM-11/14. | Hard: PS-01, PS-02, PS-03, PS-07, PS-08. Optional: code hosts, CI/CD, registries, scanners, SBOM tools. | Protect source/tokens; preserve build provenance; integration failure cannot report a clean build. Suppressions are scoped, approved and reviewable. |
| **DOM-09 Email & Web** | Phishing/report/campaign records, URL/domain triage and email/web remediation outcome. | Includes investigation and action request; excludes mail transport, user identity source and action execution authority. | Consumes email/web gateway and user reports; emits indicators/events to DOM-11/13/14; action requests route through DOM-16. | Hard: PS-01, PS-03, PS-04, PS-07, PS-08. Optional: email gateways, secure web gateways, DNS/reputation/sandbox services. | Minimize captured message/body data; isolate attachments; quarantine/revoke only with scoped approval; preserve action acknowledgment. |
| **DOM-10 Data Security & Privacy** | Data classification assertions, data exposure findings, privacy/security request records and data-use purpose metadata. | Includes sensitive-data posture and privacy-security workflow; excludes general enterprise data catalog ownership and legal interpretation. | Consumes data catalog/DLP/CASB/access signals; supplies scoped evidence to DOM-01/11/14/15 and deletion instructions to owning stores. | Hard: PS-01, PS-02, PS-03, PS-06, PS-08, PS-11. Optional: DLP/CASB, data catalogs, cloud stores, privacy request systems. | Data-classification uncertainty remains explicit. Deletion/retention must reconcile all stores and preserve lawful holds. Access to privacy/employee data is highly restricted. |
| **DOM-11 SIEM/SOC/Hunting** | Source onboarding policy and health, SIEM query/hunt workspaces, operational alert triage and correlation runtime outputs. Source bytes remain in PS-04 evidence authority; search is PS-05 projection. | Includes STR-04 source operations, STR-03 runtime, CAP-14 hunting and SOC alert operations; excludes detection-content approval (DOM-12), case/incident ownership (DOM-14), evidence archive (PS-04) and response execution (DOM-16). | Consumes all domain telemetry; exposes normalized events, alerts, hunt references and case handoffs to DOM-12/14/15/16; external APIs/SOC UI. | Hard: PS-01, PS-03, PS-04, PS-05, PS-08, PS-11. Optional: customer log sources, broker/search products, ticketing and threat feeds. | Ingest/query/replay failures are observable and never imply complete coverage. Tenant/source controls, query budgets, retention policies and analyst permissions are mandatory. |
| **DOM-12 Detection Engineering & Behavior Analytics** | Detection content/version/tests, promotion status, feature definitions, baseline references, anomaly findings and quality/drift metrics. | Includes CAP-13, STR-02 and STR-03 content lifecycle; excludes event transport/stream runtime (DOM-11), human incident adjudication (DOM-14) and response action. | Consumes event/entity context from DOM-11/02/04 and intel from DOM-13; publishes explainable findings/alerts to DOM-11/14/15. | Hard: PS-01, PS-02, PS-04, PS-05, PS-06, PS-08, PS-11. Optional: model-serving/AI service, emulation and external detection content. | Bad rule/model promotion must be reversible; replay deterministic; privacy, feature provenance, false positives and drift reviewed. Anomaly never independently proves maliciousness. |
| **DOM-13 Threat Intelligence & Malware Research** | Intelligence sources, indicator lifecycle, confidence/provenance, malware sample metadata, analysis reports and reviewed derived indicators. | Includes CAP-15/17; excludes unrestricted sample execution, incident ownership and direct containment. Malware analysis runs in a separately controlled isolation boundary. | Consumes external feeds and approved submissions; enriches DOM-03/05/06/07/09/11/12/14. | Hard: PS-01, PS-03, PS-04, PS-08, PS-11. Optional: STIX/TAXII, licensed feeds, reputation, sandbox and sharing partners. | Feed poisoning/licensing, malicious sample escape and uncontrolled egress are explicit threats. Analysis outage must not block core ingest; no unreviewed attribution. |
| **DOM-14 DFIR & Incident Response** | Incident criteria and lifecycle, case records, tasks/communications, evidence custody references, timeline and closure rationale. | Includes CAP-16; excludes upstream detection decision and execution of response actions. | Receives alerts/findings from all domains; queries authorized evidence; coordinates DOM-16 actions and ITSM/customer communication. | Hard: PS-01, PS-04, PS-07, PS-08, PS-10, PS-11. Optional: ITSM, legal hold/e-discovery, endpoint/cloud acquisition and communications. | Case state and custody transitions are append-only/audited; evidence export controlled. Partial acquisition is labeled incomplete; legal hold supersedes deletion per approved policy. |
| **DOM-15 Fraud/Insider/Abuse** | Sensitive abuse investigations, eligibility/purpose records, human dispositions and correction/appeal outcomes. | Includes CAP-18; excludes employment decisions, disciplinary conclusions, broad surveillance and autonomous action. | Consumes authorized signals from DOM-04/09/10/11/12; case collaboration is via DOM-14 subject to restricted access. | Hard: PS-01, PS-02, PS-06, PS-07, PS-08. Optional: authorized HR/legal/fraud systems. | Highest human-impact data boundary: purpose limitation, need-to-know, independent review, access audit, correction and no automated punitive conclusion. |
| **DOM-16 Orchestration & Approved Response** | Playbook versions, authorization/approval evidence, action requests/executions, retries, compensation and outcome ledger. | Includes CAP-19 orchestration and execution; excludes detection, incident classification, and policy authorship. | Accepts authorized requests from DOM-14 and domain workflows; integrates with endpoint, IAM, network, cloud and email control APIs. | Hard: PS-01, PS-03, PS-06, PS-07, PS-08, PS-11. Optional: action connectors. | Separate execution identity; explicit allowlists/scopes, approval/dual control, idempotency, rollback/compensation, rate limits, kill switch and immutable audit. |
| **DOM-17 OT/IoT/Critical Infrastructure** | OT/IoT inventory assertions, zone context, safety-aware findings and site-specific constraints. | Includes CAP-20 passive visibility and safety-aware coordination; excludes default active scanning, unsanctioned controls, and domain-specific plant operations. | Consumes passive sensors/advisories and asset context; sends signals to DOM-11/12/14/16/18. | Hard: PS-01, PS-02, PS-03, PS-04, PS-06, PS-08, PS-11. Optional: OT sensors, historians, vendor advisories and site systems. | Availability and safety dominate; passive by default, disconnected/segmented deployment may be required; every action requires site authority and maintenance constraints. |
| **DOM-18 Business Continuity & Cyber Resilience** | Business impact/dependency maps, recovery objectives, continuity plans, exercises, recovery evidence and lessons. | Includes CAP-21 planning and assurance; excludes operation of shared infrastructure backups (PS-11) and incident command execution (DOM-14). | Consumes service/asset dependencies, backup/restore evidence and incident outcomes; publishes recovery requirements to platform and domains. | Hard: PS-01, PS-07, PS-08, PS-11. Optional: GRC, ITSM, backup products and crisis communication systems. | Plans/contact data restricted; objectives are not claimed as achieved until tested evidence exists. Exercise and restore failures remain visible. |

## 3. L2 subsystem responsibility boundaries

Subsystem names correspond to the hierarchy document. A subsystem is accountable for the listed business data/logic; dependencies listed here are candidate hard dependencies unless called optional in §2.

| Domain / L2 subsystem | Owns inside the boundary | Outside the boundary / interface | Dependencies and failure/security rule |
|---|---|---|---|
| DOM-01 Risk and policy governance | Risks, policy/control editions, approvals and exceptions. | Technical observations from domains; shares policy decisions with PS-06. | PS-01/06/08; policy unavailability blocks policy-changing actions, not read-only evidence capture. |
| DOM-01 Compliance assessment and reporting | Applicability, assessment rationale, mapped evidence, reports. | Evidence custody belongs to PS-04/08; framework authorship may use external licensors. | PS-08/10; failed export must not alter assessment status. |
| DOM-02 Inventory and source reconciliation | Asset/entity records, assertions, source confidence, merge/split history. | Raw source bytes and connector execution belong to PS-03/04. | PS-02/03/08; uncertain conflicts enter review, never silent destructive merge. |
| DOM-02 Entity context and exposure | Temporal relationships, ownership, criticality and exposure reasoning. | Detection semantics remain DOM-12; vulnerability state remains DOM-03. | PS-02/05/08; stale sources are surfaced and scoring is explainable. |
| DOM-03 Vulnerability intake and identity | Normalized vulnerability and affected component/asset mapping. | Scanner runtime and generic CVE feed ingestion are external/shared connectors. | PS-02/03/04/08; incomplete scans cannot close findings. |
| DOM-03 Remediation and verification | Campaigns, exception, SLA and verified closure. | Action dispatch belongs to DOM-16 or external patch tool. | PS-06/07/08; stale verification requires recheck. |
| DOM-04 Identity posture and lifecycle | Domain-level identity observations, entitlement context and source reconciliation. | SENTINEL login, principal, RBAC enforcement and workload secrets belong PS-01/03. | PS-01/02/03/08; source failure never changes authenticated permissions. |
| DOM-04 Access risk and governance | Access reviews, risk analysis and PAM integrations. | Actual access change remains with customer IdP/PAM or authorized DOM-16 request. | PS-01/06/07/08; review disposition attributed and time-bounded. |
| DOM-05 Endpoint coverage and telemetry | Connector coverage/health and endpoint posture records. | Agent OS/build lifecycle and raw evidence storage are external/PS-04. | PS-02/03/04/08; missing heartbeat marks unknown/stale, not healthy. |
| DOM-05 Endpoint investigation and controls | Endpoint investigation references and scoped request creation. | Approval/action execution belongs DOM-16. | PS-07/08; actions require authorized endpoint scope and outcome reconciliation. |
| DOM-06 Network telemetry and topology | Network source observations and topology assertions. | Broker/search are PS-04/05; inline control is not automatic. | PS-02/03/04/05/08; preserve ordering/time quality and expose loss. |
| DOM-06 Network control posture | Versioned configuration posture findings. | Enforcement belongs external control through DOM-16. | PS-06/08; no direct control write without approval. |
| DOM-07 Cloud account posture | Account configuration assessment and evidence references. | Cloud provider owns infrastructure state and credentials; DOM-16 owns action execution. | PS-02/03/04/08; partial API permission/throttling is an incomplete assessment. |
| DOM-07 Workload/infrastructure security | Container/workload and IaC security observations. | CI execution and cloud runtime remain external. | PS-02/03/04/08; attach source/build/account identity. |
| DOM-08 Software findings and supply chain | Repository/build/artifact identity and mapped security findings. | Code hosting, CI builders and patch execution remain external. | PS-01/03/07/08; protect source secrets and build provenance. |
| DOM-08 API/developer remediation | Developer issues, approved suppressions and verified release state. | Generic case and notification primitives are PS-07/10. | PS-07/08/10; failed ticket integration must not imply remediation. |
| DOM-09 Message and URL intake | Minimized phishing/message reports, URLs and campaign observations. | Mail delivery and object custody belong providers/PS-04. | PS-03/04/08; sensitive message content needs restricted access and retention. |
| DOM-09 Triage/remediation coordination | Threat disposition and action request. | Quarantine/delete action is DOM-16/external gateway. | PS-06/07/08; action acknowledgment/reconciliation required. |
| DOM-10 Data inventory/classification | Classification and ownership assertions. | Enterprise catalog source remains external; central retention enforcement is PS-11. | PS-02/03/08/11; uncertainty and authorized purpose are first-class fields. |
| DOM-10 Data signals/privacy workflow | DLP/CASB signals and privacy request tracking. | Data-store deletion is performed by each authoritative store under shared lifecycle policy. | PS-06/08/11; deletion completion is not claimed until reconciled. |
| DOM-11 Source onboarding and event operations | Source profiles, parser selection, validation/quarantine, tenant queries, replay requests. | Workload identity/connector runtime PS-03; authoritative evidence PS-04; index PS-05. | PS-01/03/04/05/08/11; quarantine on invalid trust/schema and report ingest gaps. |
| DOM-11 Correlation and alert operations | STR-03 runtime outputs and analyst alert queue/lifecycle. | Rule quality/content approval DOM-12; case lifecycle DOM-14. | PS-04/05/08/11; duplicate-safe replay and explicit event-time semantics. |
| DOM-11 Threat hunting | Hunt queries, hypotheses, saved investigation notes. | Detection promotion DOM-12; incident case DOM-14. | PS-01/04/05/08; bound query cost and keep hypothesis separate from finding. |
| DOM-12 Detection content lifecycle | Rule content, test fixtures, versions, approvals, rollout/rollback. | Event stream runtime DOM-11; final incident adjudication DOM-14. | PS-01/04/06/08/11; promote only reviewed content with reproducible tests. |
| DOM-12 UEBA | Allowed features, baselines, anomaly rationale and drift quality. | Entity source DOM-02/04; optional model operations PS-09; human case decisions DOM-14/15. | PS-01/02/04/05/06/08; privacy review, deletion and human adjudication required. |
| DOM-13 Intelligence lifecycle | Feed licensing/provenance, indicator confidence/expiry, sightings. | Malware execution component and event storage are isolated/shared. | PS-03/04/08; untrusted feeds cannot directly authorize actions. |
| DOM-13 Malware research | Artifact metadata, analysis job profile/results, vetted output. | Sample execution environment must be separately isolated; case ownership DOM-14. | PS-04/08/11; deny uncontrolled egress and contain worker compromise. |
| DOM-14 Incident/case lifecycle | Incident criteria, case state, tasks, communications and closure. | Detection/alert source remains DOM-11/12; action execution DOM-16. | PS-01/04/07/08/10/11; case writes are attributable and replay-safe. |
| DOM-14 Forensic evidence | Custody ledger, acquisition references, timeline and export request. | Evidence bytes/retention service PS-04/08; acquisition tools external/domain adapters. | PS-01/04/08/11; integrity and chain of custody gate disclosure. |
| DOM-15 Sensitive-signal governance | Purpose/eligibility/access policy and source scope. | General RBAC foundation PS-01; HR/legal decisions are customer-owned. | PS-01/06/08; deny access if purpose/authorization cannot be established. |
| DOM-15 Abuse case adjudication | Human investigation disposition, correction and review record. | Incident command DOM-14; no employment action or punitive automation. | PS-07/08; independent review and restricted disclosure. |
| DOM-16 Playbook/approval governance | Playbook versions, action allowlists and approval requirements. | Domain determines whether a response is warranted; policy engine PS-06 enforces. | PS-01/06/07/08/11; unavailable approval service blocks high-impact action. |
| DOM-16 Action execution/reconciliation | Action request/execution ledger, retries, compensation and actual-state reconciliation. | Vendor APIs are optional external integrations. | PS-03/06/08/11; safe idempotency, least privilege and emergency stop. |
| DOM-17 Passive discovery and asset context | OT/IoT observations, protocol/zone context and provenance. | Active discovery prohibited unless site policy authorizes. | PS-02/03/04/08/11; passive operation and segmented transfer boundary. |
| DOM-17 Safety-aware monitoring | Findings, site constraints, approved coordination. | Plant safety authority retains final operational decision. | PS-06/08/11; action on OT requires site approval and safety case. |
| DOM-18 Continuity planning | Business impact, dependencies, recovery objectives and approved plans. | Technical backup infrastructure belongs PS-11; incident command DOM-14. | PS-01/07/08/11; protect sensitive contacts/plans and record approver/expiry. |
| DOM-18 Exercise/recovery learning | Exercises, tested recovery evidence and corrective actions. | Actual service restoration by owning service/platform operator. | PS-08/11; report achieved RTO/RPO only from verified exercise/incident data. |

## 4. Shared service ownership and consumers

| ID / owner | Shared service responsibility | Consumers | Must not own |
|---|---|---|---|
| PS-01 Identity and authorization | Tenant context, human/workload principals, permission/policy enforcement, privileged access foundation. | All domains and platform operators. | Domain-specific risk decisions, access review outcomes, case status. |
| PS-02 Asset/entity context | Stable tenant-local entity IDs, temporal assertions, provenance, merge/split and query interfaces. | All domains, especially DOM-02/04/11/12/15. | Source truth from every connector; high-impact identity conclusions without review. |
| PS-03 Connector/control plane | Connector registry, workload identity binding, credentials references, health, rate budgets and source lifecycle. | DOM-02–17, platform operations. | Domain normalization semantics or response decisions. |
| PS-04 Event/evidence data plane | Canonical event contract, raw evidence authority, provenance, ingestion, durable handoff, replay, retention/deletion controls. | All telemetry-producing domains; DOM-11/14 primary consumers. | Domain business state, search-only projection, approval decisions. |
| PS-05 Search and analytics projection | Tenant-aware query/index and rebuildable derived projections/metrics. | DOM-01/02/03/11/12/14/15/18. | Authoritative raw evidence or domain lifecycle state. |
| PS-06 Policy and approval enforcement | Common policy decision/enforcement contracts, approval rules and SoD controls. | DOM-01/04/10/15/16/17 and all sensitive operations. | Policy content ownership (domain/GRC) or action execution. |
| PS-07 Workflow primitives | Generic tasks, assignment, due dates, notifications and approval records. | DOM-03/05/09/10/14/15/16/18. | Case, finding or remediation lifecycle semantics. |
| PS-08 Audit and provenance | Append-only audit interface, actor attribution, data lineage and evidence receipt/anchor interfaces. | All domains and platform services. | Replace domain source records or claim external anchoring before confirmed. |
| PS-09 AI/model governance | Optional provider/model routing, isolated inference, evaluation, provenance and bounded outputs. | DOM-11/12/14 and approved domains. | Authentication, deterministic detection confirmation or response execution. |
| PS-10 API/UI and notification edge | Versioned public/internal APIs, authenticated UI integration, notification delivery and export edge. | All product domains. | Domain authorization decisions or persistence ownership. |
| PS-11 Platform operations and resilience | Deployment, observability, secure SDLC, capacity/cost, backups/restore, regional recovery. | All domains/platform services. | Customer business recovery plans (DOM-18) or domain findings. |
| PS-12 Cryptographic/key services | Key lifecycle interfaces, signing/verifying profile policy, KMS/HSM integration and rotation evidence. | PS-01/03/04/08, DOM-13/14/16 and deployment trust boundaries. | Domain-specific key decisions or private-key logging/storage in receipts. |

**Hard vs optional:** PS-01 and PS-08 are mandatory for every tenant-facing state transition; PS-03/04 are mandatory for collected telemetry; PS-05 is mandatory only for search/analytics features; PS-06/07 apply to governed actions/workflows. PS-09 is optional. External feeds and control APIs are optional per domain configuration and must not become hidden availability dependencies.

## 5. Control plane, data plane, and trust boundaries

```mermaid
flowchart LR
  subgraph CP[Control plane — tenant administration and policy]
    ID[PS-01 Identity / authorization]
    CON[PS-03 Connector registry / credentials]
    POL[PS-06 Policy / approvals]
    CFG[Domain configuration / rule approvals]
  end
  subgraph DP[Security data plane]
    SRC[Collectors / external sources]
    ING[PS-04 Validate, normalize, evidence, durable handoff]
    DET[DOM-11 correlation runtime + DOM-12 content]
    IDX[PS-05 search/index projections]
    WF[DOM-14 cases / DOM-16 approved actions]
  end
  AUD[PS-08 audit / provenance]
  OPS[PS-11 operations / recovery]
  SRC --> ING --> DET --> IDX
  DET --> WF
  ID --> ING
  CON --> SRC
  POL --> CFG
  POL --> WF
  ID --> WF
  ING --> AUD
  DET --> AUD
  WF --> AUD
  OPS -. monitors and recovers .-> ING
  OPS -. monitors and recovers .-> IDX
```

Trust boundaries to design explicitly: customer IdP ↔ SENTINEL identity; customer collector/source ↔ ingestion edge; tenant control plane ↔ telemetry processing; relational authority ↔ broker delivery; evidence authority ↔ search projection; domain services ↔ external response APIs; platform operators ↔ tenant content; isolated malware-analysis execution ↔ all internal/customer networks; regional cell ↔ customer/jurisdiction boundary.

## 6. Candidate boundary decisions

1. DOM-11 owns STR-03 runtime; DOM-12 owns detection content quality, fixtures and promotion. This preserves a clean stream-processing versus detection-semantics boundary.
2. DOM-11 owns SOC alert operations and hunting workspace; DOM-14 owns incident/case lifecycle. An alert or hunt does not automatically constitute an incident.
3. DOM-13 groups intelligence and malware research for portfolio ownership, but malware analysis remains a distinct L2 and isolated trust boundary. Product owners may split it if customer/user and operating requirements justify a separate domain.
4. DOM-02 owns stable asset/entity context; source domains own their own assertions and domain-specific findings. Entity merges/splits are centrally governed, reversible and tenant-local.
5. DOM-03 owns vulnerability lifecycle; source domains retain originating findings and remediation details. Shared finding contracts do not merge domain-specific closure authority.
6. DOM-16 owns execution, not decision. DOM-14 or the originating domain requests action; PS-06 verifies policy/approval; DOM-16 records actual execution and reconciliation.
7. CAP-03 is cross-cutting security architecture/engineering governance. If commercial packaging or customer workflows require it, it may become an L1 domain after owner decision.

## 7. Open boundary questions

- Should threat hunting be a separately packaged domain or an SOC subsystem? Candidate: SOC subsystem until user, budget and product lifecycle require separation.
- Should threat intelligence and malware research share a domain owner? Candidate: shared portfolio domain with separate subsystem and execution isolation; do not share unrestricted data or runtime.
- Is CAP-03 a customer product capability, internal platform assurance function, or both with separate interfaces?
- Who owns global tenant policy versus customer-specific GRC policy and product-action approvals?
- Do MSP and parent/child tenant needs require cross-tenant data services or only delegated control-plane operations?
- Which case/incident definitions and legal-hold obligations are customer-specific versus common platform contracts?
