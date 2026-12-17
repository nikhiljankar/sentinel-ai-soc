# SENTINEL AI Domain Dependency Matrix — Candidate

**Status:** Candidate; not approved/frozen.

> **SUPERSEDED — historical dependency model only.** The current dependency authority is [revised-domain-dependency-matrix.md](revised-domain-dependency-matrix.md), read with [revised-product-hierarchy-candidate.md](revised-product-hierarchy-candidate.md) and the ownership contracts in [master-hierarchy-reconciliation.md](master-hierarchy-reconciliation.md). This file is retained for review history; its DOM IDs and R/C/O matrix are not current dependency decisions.

**Historical companions:** [Product hierarchy](product-hierarchy-candidate.md) and [domain boundaries](domain-boundaries-candidate.md).

## 1. Notation and interpretation

- `H` = hard contract dependency: the capability cannot safely perform its described operation without this shared service/contract. It does **not** imply a separately deployed service.
- `C` = contextual domain dependency: useful source/consumer relationship; the dependent domain must still handle absent or stale data.
- `O` = optional integration or capability.
- `—` = no direct dependency proposed.
- Domain-to-domain arrows describe data/decision handoffs, not synchronous runtime calls. Prefer versioned events/APIs and owner-mediated records. Do not assume exactly-once delivery.

## 2. Domain dependency matrix

| Domain | Direct domain relationships (provider → consumer) | Hard platform dependencies | Optional integrations / notes |
|---|---|---|---|
| DOM-01 GRC | C: DOM-02/03/04/11/14/18 → control evidence | H: PS-01, PS-06, PS-08, PS-10 | O: framework licensors, auditors, ITSM. Evidence absence must be reported, not inferred as compliant. |
| DOM-02 Asset & Exposure | C: DOM-03/04/05/06/07/08/10/11/17 → inventory assertions; DOM-13 → indicators | H: PS-01, PS-02, PS-03, PS-08 | O: CMDB, cloud inventory, EDR/MDM, DNS/certs, external ASM. |
| DOM-03 Vulnerability & Patch | C: DOM-02/07/08/13 → prioritization and intelligence; DOM-01 → exception evidence | H: PS-01, PS-02, PS-03, PS-07, PS-08 | O: scanners, SBOM, patch/ITSM, vendor feeds. |
| DOM-04 Identity & Access | C: DOM-02/11/12/15 → identity context/findings | H: PS-01, PS-02, PS-03, PS-08 | O: IdP, HR, directory, SCIM, MFA, PAM, cloud IAM. |
| DOM-05 Endpoint | C: DOM-02/11/12/14/16 | H: PS-01, PS-02, PS-03, PS-04, PS-07, PS-08 | O: EDR/XDR, MDM, endpoint action APIs. |
| DOM-06 Network | C: DOM-02/11/12/14/16/17 | H: PS-01, PS-02, PS-03, PS-04, PS-05, PS-08 | O: firewall, DNS, VPN, NAC, WAF, NDR, flow/proxy. |
| DOM-07 Cloud & Infrastructure | C: DOM-02/03/11/12/14/16 | H: PS-01, PS-02, PS-03, PS-04, PS-07, PS-08 | O: AWS/Azure/GCP, Kubernetes, registries, IaC/CI, CSPM/CNAPP. |
| DOM-08 Application/API/DevSecOps | C: DOM-02/03/11/14 | H: PS-01, PS-03, PS-07, PS-08 | O: Git, CI/CD, SAST/DAST/SCA, SBOM, registries. |
| DOM-09 Email & Web | C: DOM-04/11/13/14/16 | H: PS-01, PS-03, PS-04, PS-07, PS-08 | O: email/web gateway, URL reputation, isolated detonation. |
| DOM-10 Data Security & Privacy | C: DOM-01/02/04/11/14/15 | H: PS-01, PS-02, PS-03, PS-06, PS-08, PS-11 | O: DLP/CASB, data catalog, privacy request tooling. |
| DOM-11 SIEM/SOC/Hunting | C: all telemetry-producing domains → events/findings; DOM-12 → approved content; DOM-14 → case handoff | H: PS-01, PS-03, PS-04, PS-05, PS-08, PS-11 | O: customer sources, SIEM feeds, ITSM, licensed intel. |
| DOM-12 Detection & Behavior Analytics | C: DOM-02/04/11/13 → context/features; DOM-11/14/15 → findings | H: PS-01, PS-02, PS-04, PS-05, PS-06, PS-08, PS-11 | O: governed model service, emulation, external content. AI/model inference is optional. |
| DOM-13 Threat Intel & Malware Research | C: DOM-03/05/06/07/09/11/12/14 → enrichment; source inputs from DOM-14 and external feeds | H: PS-01, PS-03, PS-04, PS-08, PS-11 | O: STIX/TAXII, licensed feeds, reputation, isolated sandbox. |
| DOM-14 DFIR & Incident Response | C: all domains → authorized case signals; DOM-16 → action results; DOM-18 → lessons/recovery | H: PS-01, PS-04, PS-07, PS-08, PS-10, PS-11 | O: ITSM, legal hold, acquisition tools, customer communications. |
| DOM-15 Fraud/Insider/Abuse | C: DOM-04/09/10/11/12 → authorized signals; DOM-14 → restricted case collaboration | H: PS-01, PS-02, PS-06, PS-07, PS-08 | O: HR, legal, fraud systems where authorized. No cross-tenant peer baselines by default. |
| DOM-16 Orchestration & Approved Response | C: DOM-14 and originating domains → authorized action requests; target control domains/vendors → execution | H: PS-01, PS-03, PS-06, PS-07, PS-08, PS-11 | O: EDR, IdP/PAM, firewall, email, cloud control APIs. No action if policy/approval cannot be validated. |
| DOM-17 OT/IoT | C: DOM-02/06/11/12/14/16/18 | H: PS-01, PS-02, PS-03, PS-04, PS-06, PS-08, PS-11 | O: passive OT sensors, historian, vendor advisories. Active controls need site safety approval. |
| DOM-18 Business Continuity & Resilience | C: all domains/platform services → dependencies, recovery objectives/evidence; DOM-14 → incident outcomes | H: PS-01, PS-07, PS-08, PS-11 | O: backup products, ITSM/crisis communications, GRC. Recovery objectives are unverified until exercised. |

## 3. Shared-service dependency matrix

Service IDs and ownership are defined in [domain-boundaries-candidate.md](domain-boundaries-candidate.md). `R` required by the domain's base contract, `C` required only for specific functions, `O` optional, `—` no direct dependency. `PS-04` is authoritative event/evidence data; `PS-05` is a derived search/analytics projection.

| Domain | PS-01 IAM | PS-02 Entity | PS-03 Connectors | PS-04 Event/evidence | PS-05 Search | PS-06 Policy | PS-07 Workflow | PS-08 Audit | PS-09 AI | PS-10 API/UI | PS-11 Ops | PS-12 Crypto |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| DOM-01 GRC | R | C | C | C | C | R | C | R | O | R | C | C |
| DOM-02 Asset/Exposure | R | R | R | C | C | C | C | R | — | C | C | C |
| DOM-03 Vulnerability | R | R | R | R | C | C | R | R | O | C | C | C |
| DOM-04 Identity Security | R | R | R | C | C | C | C | R | O | C | C | R |
| DOM-05 Endpoint | R | R | R | R | C | C | R | R | O | C | C | C |
| DOM-06 Network | R | R | R | R | R | C | C | R | O | C | C | C |
| DOM-07 Cloud | R | R | R | R | C | C | C | R | O | C | C | C |
| DOM-08 AppSec/DevSecOps | R | C | R | C | C | C | R | R | O | C | C | C |
| DOM-09 Email/Web | R | C | R | R | C | C | R | R | O | C | C | C |
| DOM-10 Data/Privacy | R | R | R | C | C | R | C | R | O | C | R | C |
| DOM-11 SIEM/SOC | R | C | R | R | R | C | C | R | O | R | R | C |
| DOM-12 Detection/UEBA | R | R | C | R | R | R | C | R | O | C | R | C |
| DOM-13 Intel/Malware | R | C | R | R | C | C | C | R | O | C | R | C |
| DOM-14 DFIR | R | C | C | R | C | C | R | R | O | R | R | C |
| DOM-15 Fraud/Insider | R | R | C | C | C | R | R | R | O | C | C | C |
| DOM-16 Response | R | C | R | C | C | R | R | R | — | C | R | C |
| DOM-17 OT/IoT | R | R | R | R | C | R | C | R | O | C | R | C |
| DOM-18 Resilience | R | C | C | C | C | C | R | R | — | C | R | C |

## 4. Data ownership map

| Data class / record | Authoritative owner | Derived/read copies | Tenant and lifecycle rule |
|---|---|---|---|
| Tenant, membership, grant, permission, workload registration | PS-01; connector identity/lifecycle in PS-03 | Domain-scoped authorization context/cache | Tenant ID is server-established; revocation and role changes have explicit propagation semantics. |
| Source credentials and cryptographic keys | PS-03/PS-12 lifecycle metadata; private key stays at customer/collector or approved HSM | Public-key/fingerprint and lifecycle evidence only where appropriate | Never duplicate private keys into domain data or receipts. Customer-managed key ownership is open. |
| Raw submitted evidence | PS-04 authoritative evidence record | Controlled evidence references in events/findings/cases; optional search metadata only | Preserve digest, provenance, source/tenant and retention/legal-hold policy; no object store is implemented today. |
| Canonical security event and outbox/handoff | PS-04; DOM-11 owns ingest/source policy and processing semantics | PS-05 index and domain-specific derived findings | Immutable identity and schema version; idempotent at-least-once processing; deletion/replay policy remains to decide. |
| Search document/aggregates | PS-05 derived projection | Rebuild from retained authoritative event/evidence inputs | Must be tenant-filtered; never sole record of evidentiary truth. |
| Asset/entity assertions | DOM-02 | Contextual references in each domain | Preserve source, confidence and validity interval; merge/split history retained. |
| Detection rule, evaluation, anomaly output | DOM-12 owns content/feature semantics; DOM-11 owns runtime processing/alert operations | Search/read models | Versioned, explainable and rollback-capable; AI suggestions are not confirmations. |
| Alert lifecycle | DOM-11 | Linked evidence/findings/cases | Alert is triage signal; not automatically an incident. |
| Finding lifecycle | Originating domain owns domain-specific finding meaning; shared contract/audit primitives PS-07/08 | Search/index projection | Finding closure/verification authority stays with the source domain unless explicit transfer recorded. |
| Case/incident and forensic custody | DOM-14 | Domain links and projections | Append-only transitions/custody; legal hold/export approvals enforced. |
| Action request/execution | DOM-16 | Originating case/domain links | Immutable actor, policy, approval, idempotency, external response and reconciliation record. |
| Risk/control assessment and report | DOM-01 | Read-only domain evidence pointers | Framework version, applicability, scope, rationale and export access are explicit. |
| Audit/provenance record | PS-08 shared append interface; event/domain owner supplies semantic action | Independent anchor/WORM copy if approved | Append-only behavior and retention/external anchoring guarantees need deployment qualification. |

## 5. Critical integration relationships

| Flow | Producer → consumer | Contract and failure behavior |
|---|---|---|
| Source telemetry | Customer source/collector → PS-03 registration → PS-04 ingestion → DOM-11 normalization | Authenticated tenant/source binding; versioned schema; bounded body/rate; at-least-once handoff; quarantine malformed/unauthorized data; replay must preserve idempotency. |
| Entity enrichment | DOM-02/04/07/08 source assertions → DOM-11/12/13/14 queries | Stable tenant-local IDs, confidence and temporal provenance; stale context surfaced; no irreversible auto-merge. |
| Detection | DOM-11 event runtime + DOM-12 approved content → alert/finding | Versioned rule/content, contributing evidence IDs, deterministic replay and duplicate protection. Detection failure must be auditable and have explicit retry/reprocess policy. |
| Case and investigation | DOM-11/other domain finding → DOM-14 case | Link preserves source ownership; case creation idempotent; alert/finding does not become incident without explicit criteria/human decision. |
| Approved action | DOM-14/originating domain request → PS-06 authorization → DOM-16 connector → external control → result | No direct AI action; approval and scope checked at execution; timeout/retry reconciled; audit survives partial external outcomes. |
| Search | PS-04 authoritative records → PS-05 projection | Projection is rebuildable; lag/index failure does not acknowledge evidence as indexed; index deletion/retention mirrors approved policy. |
| Compliance evidence | Domains/PS-08 evidence references → DOM-01 assessment | Evidence freshness/authority is visible; absence is not success; framework license/version/applicability tracked. |

## 6. Deployment and trust boundaries

Candidate logical zones (not a deployment decision):

1. **Tenant control plane:** identity, policy, tenant configuration, connectors, key references and administration. Highly privileged, low-volume.
2. **Ingestion edge:** internet/customer-facing collector endpoints and connector ingress; strict authentication, request limits, abuse protection and quarantine.
3. **Processing/data plane:** normalized event processing, broker and stateful detection. High-volume; tenant-aware routing and backpressure.
4. **Evidence authority:** relational metadata plus future raw object/WORM stores; key, retention, legal hold and export controls.
5. **Search/analytics:** derived stores with independent access-control configuration and rebuild/reconciliation capabilities.
6. **Response/action plane:** isolated service identity, action allowlists, approvals, egress restrictions and emergency stop.
7. **Research/AI plane:** optional inference/model services with approved evidence access; malware-analysis worker is separately sandboxed, with no ambient tenant or platform credentials.
8. **Operations plane:** deployment, secrets/KMS, observability, backups, recovery and just-in-time operator access.

Hard deployment dependencies and failure assumptions remain open until operating model, throughput, availability, residency and budget are selected. These zones can initially be modules in one deployable with strict interfaces; do not infer microservice deployment.

## 7. Candidate dependency graph

```mermaid
flowchart TD
  P1[PS-01 Identity / policy] --> ALL[All tenant-facing domains]
  P3[PS-03 Connectors / workload identity] --> P4[PS-04 Event and evidence plane]
  P4 --> D11[DOM-11 SIEM/SOC runtime]
  P2[PS-02 Asset/entity context] --> D11
  P2 --> D12[DOM-12 Detection/UEBA]
  D11 --> D12
  D12 --> D11
  D11 --> D14[DOM-14 Incident response]
  D14 --> D16[DOM-16 Approved response]
  P6[PS-06 Policy/approvals] --> D16
  P4 --> P5[PS-05 Search projection]
  P8[PS-08 Audit/provenance] --> ALL
  P11[PS-11 Operations/resilience] --> ALL
  D13[DOM-13 Threat intel/malware] -. enriches .-> D11
  D2[DOM-02 Asset/exposure] -. context .-> D3[DOM-03 Vulnerability]
  D11 -. evidence .-> D1[DOM-01 GRC]
  D14 -. outcomes .-> D18[DOM-18 Resilience]
```

## 8. Architecture review checks

- Does each record have exactly one authoritative writer/owner, with explicit references to derived copies?
- Are every hard dependency and failure outcome covered by a contract, observable metric and recovery path?
- Is each shared service a real reusable capability rather than an assumed new deployment?
- Can each domain operate safely when its optional integrations, AI, search projection, or notification provider is unavailable?
- Are tenant identity, privilege, data lifecycle, and evidence provenance enforced at every storage/processing boundary?
