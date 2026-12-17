# SENTINEL AI — Phase 3.3 Capability-to-Architecture Traceability Matrix

**Status:** Proposed target architecture and implementation roadmap  
**Assessment date:** 2026-11-14  
**Scope authority:** [Master Cybersecurity Capability Blueprint v1.0](master-cybersecurity-capability-blueprint.md)  
**Scope:** Unified enterprise cybersecurity platform with SIEM/Security Operations as its first operational pillar and four cross-cutting strategic capabilities.

> **Traceability:** Division names and order below match the authoritative supplied product vision. Capability IDs CAP-01–CAP-21 and strategic IDs STR-01–STR-04 are stable references defined by the blueprint. This document describes target architecture; it does not imply implementation completion or enterprise readiness.

## 1. Executive architecture

Build SENTINEL AI as a shared, tenant-isolated security data and workflow platform with domain modules above common identity, authorization, asset context, evidence, policy, audit, integration, and AI services. SIEM/SOC is the first operational slice because it establishes the ingestion, normalization, detection, case, and analyst workflow primitives that later capabilities can reuse.

```text
External security products / cloud / identity / business systems
                          │ connectors, APIs, agents, webhooks
                          ▼
       Ingestion edge → validation → tenant routing → quarantine
                          ▼
   Event bus / durable queues → normalized security data lake
         │                   │                    │
         │                   ├─ asset & identity context graph
         │                   ├─ evidence / provenance / retention
         │                   └─ search, metrics, feature services
         ▼
 Detection & correlation → alert queue → cases / response workflows
         │                                  │
         └──────── SOC console / APIs ──────┘
                          │
    21 domain capability modules (table below; staged delivery)
                          │
 Shared platform: tenant/IAM/RBAC · policy · audit · secrets ·
 integrations · workflow · notification · reporting · AI gateway
                          │
 Operations: observability · SRE · backup/restore · security controls
```

### Platform design principles

1. **Tenant isolation by construction:** tenant context is established from authenticated identity and server-side membership, then carried through every storage key, queue envelope, query, cache, audit event, and AI request. Never trust a tenant ID supplied only in event content.
2. **Evidence before inference:** retain source, observed/ingested times, collection identity, schema version, and transformation lineage. AI results are optional suggestions linked to evidence; deterministic policy and authorized humans own decisions and actions. Core capabilities function with AI integrations disabled.
3. **One platform, bounded modules:** use shared services and contracts; domain services own their policy and lifecycle. Avoid a single unrestricted AI agent or a monolithic schema that couples all divisions.
4. **Open, versioned contracts:** normalize around a canonical event and entity envelope, support versioned parsers/connectors, and preserve original records in controlled raw storage for replay where policy permits.
5. **Fail closed on trust and governance:** quarantine malformed, unauthorized, unapproved, or provenance-deficient data. Make retention, deletion, residency, and legal basis explicit per data class.
6. **Operationally incremental:** begin with a deployable SIEM/SOC slice and prove volume, tenant isolation, detection quality, case workflow, resilience, and cost before expanding.

## 2. Repository assessment and implementation truth

The assessment is limited to files present in this repository and their stated behavior. “Implemented” below means a code/documentation foundation exists, not that the capability is production-operational or enterprise-scale.

| Area | Observed implementation | Actual status / gap |
|---|---|---|
| Backend/API | FastAPI application with health, asset, tenant/member, role-grant, audit, and AI analysis routes in `backend/main.py` | Working application foundation. Domain API coverage is limited to inventory, identity administration, audit, and one AI route. |
| Persistence | SQLite connection helper and explicit, transactional v1–v3 migrations; composite tenant keys, asset/relationship schema, append-only audit triggers, migration backups | Implemented for a single-node foundation. No event bus, analytical store, search index, HA database, partitioning, or production backup automation. |
| Authentication | OIDC/JWT validation with provider-specific issuer/audience/JWKS, constrained HTTPS retrieval, RS256 checks, and tenant membership resolution in `backend/identity/auth.py` | Strong baseline implementation. No user-facing login/session frontend, SCIM lifecycle, MFA policy engine, service workload identity, or IdP group sync execution shown. |
| Authorization / RBAC | Tenant roles, permission grants, membership checks, route dependencies, audited denial paths | Implemented baseline RBAC. No ABAC/policy engine, approval workflow, SoD, delegated admin model, or comprehensive per-domain permission catalogue. |
| Asset context | Tenant-scoped assets, identifiers, tags, relationships, optimistic versioning and audit in `backend/assets/` and `backend/models/asset.py` | Implemented inventory foundation. Not a discovery/CMDB reconciliation pipeline; no software inventory feed, cloud graph sync, or exposure scoring. |
| Audit | Append-only tenant audit table plus identity audit events; AI audit excludes prompt/evidence content | Implemented application audit foundation. Not an immutable external archive, compliance evidence system, or complete infrastructure/admin audit pipeline. |
| AI gateway | Authenticated tenant-scoped analysis, configured provider/model routes and tenant approval, bounded input/output, rate/concurrency controls, structured evidence-linked output and audit (`backend/ai/`) | Implemented external NVIDIA adapter foundation. It is not a proprietary SENTINEL model, agent, detection engine, or automated response. Process-local throttling/circuit state does not scale globally. |
| Dataset governance | `proprietary_ai/dataset-manifest.schema.json` and standard-library metadata validator; example is explicitly synthetic metadata | Implemented manifest contract/validator only. No real approved data, byte acquisition/hash verification pipeline, registry, tokenizer, training, evaluation, model artifacts, or inference adapter. |
| Frontend | React/TypeScript/Vite Overview and Assets pages | Demo only. `frontend/README.md` states sample data is local and no backend, auth, tenant telemetry, or operations are connected. |
| Security operations | No SIEM ingestion, normalized event store, rules, detections, alert lifecycle, case management, SOC workflow, or response integrations found | Missing. This is the first major product build. |
| Other cybersecurity divisions | No domain implementations found for the 21 areas in the matrix below | Missing, except shared foundations noted above. |
| Blueprint | Authoritative product scope is recorded in `docs/master-cybersecurity-capability-blueprint.md` v1.0 | Scope is authoritative; implementation traceability is represented by CAP/STR IDs below. |

**Workspace note:** Existing modified and untracked implementation files were treated as user work and left intact. This phase changes architecture documentation only.

## 3. Shared platform services

These services are cross-cutting dependencies for the divisions in §4 and the four strategic pillars detailed in §12. They are target capabilities unless explicitly identified as existing above.

| ID | Shared service | Required contract / controls | Current footing |
|---|---|---|---|
| S1 | Tenant identity, SSO, IAM and authorization | OIDC federation; lifecycle/SCIM; tenant-aware RBAC plus policy attributes; workload identities; MFA/conditional access delegated to IdP; privileged access and approval | OIDC, membership and RBAC foundation exists; lifecycle and policy expansion required. |
| S2 | Asset, identity and relationship context | Stable tenant-scoped entity IDs; source confidence; temporal attributes; reconciliation; graph links between users, devices, workloads, software and owners | Asset records/relationships exist; ingestion, reconciliation and identity graph absent. |
| S3 | Connector and ingestion platform | Connector SDK, registry, health, secret references, backpressure, retries, idempotency, cursor/checkpoint, schema validation, tenant routing, quarantine, replay and rate budgets | Not implemented. |
| S4 | Security data plane | Durable queue; canonical event envelope; raw/normalized/curated zones; time partitioning; hot search and long-term object storage; tenant-aware query; retention/legal hold/deletion; encryption and key boundaries | Not implemented beyond SQLite operational records. |
| S5 | Detection, rules and content lifecycle | Versioned detections, parser/normalizer dependencies, test fixtures, simulation, staged deploy/rollback, suppression, tuning and quality metrics | Not implemented. |
| S6 | Case, workflow and response orchestration | State machine, tasks, approvals, evidence timeline, SLA, deduplication, playbooks, connector action policy, idempotency and rollback | Not implemented. |
| S7 | Evidence, audit and provenance | Source and transformation lineage, tamper-evident export, chain of custody, actor/action/outcome, retention, legal hold, redaction and independent archive | Application audit exists; evidence lineage/archive absent. |
| S8 | AI/ML gateway and model governance | Provider-neutral task contracts; tenant-approved models; isolated inference; input minimization; evidence references; output validation; evaluation, registry, provenance, rollback and human approval | External analysis gateway exists; proprietary AI is design/manifest foundation only. |
| S9 | Policy, risk and compliance control plane | Control library, policy versions, scope, ownership, exception/expiry, evidence mapping, risk acceptance and regulatory mappings | Not implemented. |
| S10 | API, UI and notification platform | Versioned APIs, authenticated frontend, event-driven notifications, accessibility, tenant branding, export and audit of administrative changes | API foundation exists; frontend is sample-only. |
| S11 | Platform security and operations | Secrets/KMS, encryption, key rotation, secure SDLC, SBOM, vulnerability management, observability, SLOs, DR, capacity/cost controls and incident response | Partial code-level security controls; operations plane missing. |

### Strategic capability ownership and traceability

| Strategic ID | Accountable division | Shared service / runtime boundary | Traceability |
|---|---|---|---|
| STR-01 Regulatory Compliance Reporting | CAP-01 GRC | S7 evidence/provenance, S9 policy/control, S3 connectors, S4 data, S6 workflow, S1 authorization | Owns framework/version/applicability/control assessment/reporting. Consumes evidence; does not certify compliance or replace an auditor. |
| STR-02 UEBA | CAP-13 Detection Engineering and UEBA | S2 entity context, S3/S4 events/features, S5 findings/correlation, S7 evidence, S8 optional governed models | Owns behavior features, baselines, anomaly semantics and quality. Emits explainable findings; one anomaly is not a maliciousness verdict. |
| STR-03 Real-Time Event Correlation | CAP-12 SIEM/Security Operations; detection content lifecycle shared with CAP-13 | S3/S4 stream and event contracts, S5 rules, S2 entity context, S6 alerts/cases, S7 provenance, S11 operations | Owns event-time correlation runtime and output evidence; CAP-13 owns content quality/tests; CAP-12 owns SIEM and SOC operations. |
| STR-04 Log Aggregation and Normalization | CAP-12 SIEM/Security Operations | S1 workload identity, S3 connectors, S4 queue/storage/search, S2 context, S7 provenance, S9 retention policy, S11 operations | Owns source onboarding, collection, parsing/normalization, raw references, quarantine, replay and source health. Shared data-plane services enforce tenant boundaries and lifecycle. |

## 4. Capability-to-architecture matrix — 21 divisions

Status labels describe repository evidence only: **Implemented foundation** means a relevant shared primitive exists; **Partial foundation** means some domain functionality exists but the capability is incomplete; **Planned** means target scope only, with no domain implementation found. None of these labels means a complete capability or production readiness.

| Capability ID | Authoritative division and purpose | Required modules / submodules | Shared services | Required data sources | Observed status and dependencies |
|---|---|---|---|---|---|
| CAP-01 | **Governance, Risk and Compliance:** govern security policy, enterprise cyber risk, control ownership, exceptions and assurance readiness. | Policy/control library; risk register; applicability; evidence; exceptions; remediation; STR-01 reporting. | S1, S3, S4, S6, S7, S9, S10 | Policies, legal/framework content, business scope, assets, events, incidents, control owners and evidence. | **Planned.** No GRC/compliance implementation found; depends on policy, evidence and workflow foundations. |
| CAP-02 | **Asset and Exposure Management:** maintain owned-asset context and identify reachable/exploitable exposure. | Discovery; inventory; reconciliation; entity resolution; external exposure graph; prioritization; remediation campaigns. | S2, S3, S4, S6, S7, S9 | CMDB, EDR/MDM, cloud, DNS/certificates, scanners, SaaS and ownership sources. | **Partial foundation.** Tenant-scoped manual asset records/relationships exist; discovery and exposure management do not. |
| CAP-03 | **Security Architecture and Engineering:** define secure architecture patterns and validate system designs and controls. | Reference patterns; threat modeling; security requirements; design reviews; engineering exceptions; control patterns. | S1, S7, S9, S10, S11 | Architecture records, service/data inventories, threat models, design and control evidence. | **Planned.** No product implementation found. |
| CAP-04 | **Vulnerability and Patch Management:** identify weaknesses and coordinate risk-based remediation and verification. | Scanner/SBOM ingestion; deduplication; exploitability context; patch campaigns; exception/SLA; verification. | S2, S3, S4, S6, S7, S9 | Scanners, package/SBOM, threat feeds, assets, cloud posture and tickets. | **Planned.** No vulnerability or patch workflow found; depends on connectors, asset/software coverage and workflow. |
| CAP-05 | **Identity and Access Security:** govern human, service, workload and machine identities and access. | Federation; identity lifecycle; access reviews; entitlement/PAM integration; authentication signals; STR-02 entity inputs. | S1, S2, S3, S6, S7, S10, S11 | IdPs, HRIS, directories, SaaS/cloud IAM, PAM, MFA and auth logs. | **Partial foundation.** OIDC, tenant memberships and RBAC exist; IGA, PAM, lifecycle and workload identity are absent. |
| CAP-06 | **Endpoint Security:** protect and monitor managed endpoints and coordinate authorized endpoint actions. | EDR/XDR; posture; malware/behavior findings; host investigation; coverage; approved action integration. | S2, S3, S4, S5, S6, S7 | EDR/AV, OS telemetry, MDM, software inventory and endpoint action APIs. | **Planned.** No endpoint connector or security workflow found. |
| CAP-07 | **Network Security:** secure network boundaries, traffic, naming, access and segmentation. | Firewall/WAF/DNS/VPN/NAC; flow analytics; topology; IDS/NDR; segmentation posture. | S2, S3, S4, S5, S7, S11 | Firewalls, proxies, DNS, VPN, NetFlow/IPFIX, NDR/IDS, cloud flow, NAC and topology. | **Planned.** No network telemetry or control integration found. |
| CAP-08 | **Cloud and Infrastructure Security:** secure cloud accounts, infrastructure, containers, workloads and platform services. | Cloud posture/config; workload/container security; IaC; cloud identity; infrastructure telemetry. | S1, S2, S3, S4, S5, S6, S7, S9 | Cloud APIs, Kubernetes, registries, runtime, CI/CD, IaC and workload tools. | **Planned.** No cloud posture or infrastructure connector found. |
| CAP-09 | **Application, API and DevSecOps Security:** manage risks across software, APIs, pipelines and releases. | SAST/DAST/SCA/secrets/IaC; API discovery/testing; SBOM; pipeline controls; developer remediation. | S2, S3, S4, S6, S7, S9, S10 | CI/CD, source control, scanners, package registries, SBOM and API discovery. | **Planned.** No application security integrations found. |
| CAP-10 | **Email and Web Security:** detect and manage phishing, malicious content and unsafe web activity. | Email/web gateway integration; user reports; URL analysis; campaign grouping; quarantine/remediation. | S1, S2, S3, S4, S5, S6, S7 | Email gateways, collaboration audit, DNS/proxy/SWG, user reports and sandbox verdicts. | **Planned.** No email/web security integrations found. |
| CAP-11 | **Data Security and Privacy:** understand sensitive data exposure and support privacy-aware controls. | Data inventory/classification; DLP/CASB; access/movement signals; exposure; retention/deletion workflows. | S1, S2, S3, S4, S6, S7, S9, S11 | Data catalogs, DLP/CASB, storage/database, access logs, privacy systems. | **Planned.** No data security implementation found. |
| CAP-12 | **SIEM and Security Operations:** collect/search events, detect suspicious activity and operate analyst alert workflows. | STR-03 correlation; STR-04 log aggregation/normalization; source onboarding; search; SIEM runtime; SOC alert operations. | S1–S7, S9–S11 | Identity, endpoint, network, cloud, application, email, database and domain findings. | **Planned.** First operational pillar; no SIEM/SOC runtime, ingestion or alert/case workflow found. |
| CAP-13 | **Detection Engineering and UEBA:** engineer detection content and identify explainable behavior anomalies. | STR-02 UEBA; rule/content lifecycle; test/replay; behavior features/baselines; anomaly findings; drift/feedback governance. | S2–S8, S11 | Normalized events, identity/asset context, benign baselines, cases, threat intel and feedback. | **Planned.** No detection runtime, UEBA profiles, models or rules found. |
| CAP-14 | **Threat Hunting:** proactively investigate hypotheses and validate telemetry/detection coverage. | Hunt workspace; governed queries; entity pivots; saved hypotheses; emulation; findings-to-detection. | S2, S4, S5, S7, S8, S10, S11 | Searchable SIEM history, ATT&CK, asset/identity graph, intel and cases. | **Planned.** Depends on searchable event history, authorization and replay/test foundations. |
| CAP-15 | **Threat Intelligence:** curate external/internal threat knowledge and contextualize findings. | Feed governance; indicator lifecycle; STIX/TAXII-compatible exchange; provenance/confidence; sightings/enrichment. | S2, S3, S4, S5, S7, S9 | External/internal feeds, malware research, incidents and sightings. | **Planned.** No feed or indicator service found; licensing and source trust are dependencies. |
| CAP-16 | **Digital Forensics and Incident Response (DFIR):** coordinate incidents and preserve/analyze defensible evidence. | Incident/case lifecycle; evidence chain of custody; acquisition references; investigation tasks; response coordination; lessons. | S1, S2, S4, S6, S7, S9, S10, S11 | Alerts, endpoint/cloud artifacts, logs, identity, cases, tickets and response results. | **Planned.** No case or forensic evidence system found; depends on protected object storage and audit. |
| CAP-17 | **Malware Research and Analysis:** safely analyze suspicious artifacts and produce vetted intelligence. | Artifact intake; isolated analysis; behavior reports; signatures/indicators; research case workflow. | S3, S4, S7, S11 | Artifacts, sandbox/analysis, threat feeds and incident submissions. | **Planned.** No malware research capability found; secure isolated analysis is prerequisite. |
| CAP-18 | **Fraud, Insider Threat and Security Abuse:** detect and investigate security-relevant abuse with appropriate safeguards. | Fraud/abuse signals; privileged activity; anomaly triage; case coordination; controlled feedback. | S1, S2, S4, S5, S6, S7, S9, S11 | Identity, UEBA, email/data access, transactions where authorized, cases and policies. | **Planned.** No domain implementation found; privacy and human-impact governance are prerequisites. |
| CAP-19 | **Security Orchestration and Automated Response:** execute approved, repeatable workflows/actions. | Playbooks; action broker; approval; dry-run; secrets; idempotency; rollback; execution audit. | S1, S3, S6, S7, S9, S10, S11 | Authorized alerts/cases and EDR/IdP/email/cloud action APIs. | **Planned.** No response integrations found; depends on case lifecycle and action safety controls. |
| CAP-20 | **OT, IoT and Critical Infrastructure Security:** monitor and manage risk in safety-critical environments. | Passive discovery; protocol inventory; zones/conduits; posture/advisories; safety-aware detection and response coordination. | S2, S3, S4, S5, S6, S7, S9, S11 | OT/IoT assets, passive sensors, advisories, historian/control logs and maintenance windows. | **Planned.** No OT/IoT capability found; safety engineering and deployment isolation are required. |
| CAP-21 | **Business Continuity and Cyber Resilience:** prepare for, withstand, recover from and learn from cyber disruption. | Business impact/dependency maps; continuity/recovery plans; exercises; restore evidence; crisis workflow; resilience metrics. | S1, S6, S7, S9, S10, S11 | Service dependencies, criticality, DR/backup evidence, incidents, objectives and exercise records. | **Planned.** No resilience planning capability found; depends on service ownership and tested recovery evidence. |

## 5. SIEM/SOC first operational pillar — target slice

### Initial release boundary

Deliver an analyst-usable, tenant-safe SIEM/SOC slice that accepts a small, deliberately chosen set of sources, produces explainable detections, and supports a complete alert-to-case workflow. Suggested first sources: identity provider audit/sign-in events, one endpoint detection feed, cloud control-plane audit, and the SENTINEL asset inventory. Source selection is a deployment decision; each connector must pass tenant isolation, schema, replay, and volume gates before onboarding.

### End-to-end sequence

1. **Connector registration:** administrator configures source, tenant scope, credentials by secret reference, permitted event families, and rate budget; connectivity health is visible and audited.
2. **Ingest and quarantine:** connector attaches tenant, source, collection time and cursor; schema failures, missing tenant context, duplicate IDs, and oversized payloads go to bounded quarantine with safe diagnostics.
3. **Normalize and enrich:** parser produces versioned canonical event; preserve raw reference under retention policy; enrich with asset, identity, geo/time and threat context where permitted.
4. **Store and search:** durable ingestion, idempotent writes, tenant-partitioned hot search, long-term governed storage, retention and replay controls.
5. **Detect:** versioned rules use normalized events and context; each alert records rule version, source event references, reason/evidence, confidence/priority basis and suppression history.
6. **Triage and case:** analysts assign, annotate, pivot to authorized evidence, create/link a case, track SLA and produce an auditable disposition.
7. **Respond:** initial release supports manual/runbook actions and ticket creation. Any automated containment is a later gated capability requiring authorization, approval, idempotency, rollback and action simulation.
8. **AI assist (optional):** external provider routes may receive only server-resolved, bounded, tenant-authorized evidence. Core SIEM/SOC does not depend on an AI API. Future proprietary inference must use SENTINEL-controlled models initialized from random weights, SENTINEL-owned tokenizer/training artifacts, and verified SENTINEL model weights as specified in `proprietary_ai/ARCHITECTURE.md`. Treat output as untrusted inference; record model metadata and references, never use it as action authorization.

### Initial acceptance measures (set numeric SLOs before pilot)

- Tenant isolation verified across ingestion, storage, search, alerts, cases, exports, caches and AI.
- Source completeness/lag, parser success, duplicate rate, quarantine rate and replay correctness are observable per tenant/source.
- Detection tests include expected matches, non-matches, duplicate/replay behavior, suppression and rollback.
- Analyst workflow supports ownership, evidence references, audit, case linkage, disposition and export under retention policy.
- Capacity and cost measured at representative event rates; ingest throttling and backpressure preserve service health.
- Backup/restore, queue replay, index rebuild, key rotation and tenant deletion/retention procedures are exercised before production onboarding.

## 6. Reference data contracts and service boundaries

### Canonical event envelope (target, not currently implemented)

Minimum envelope: `event_id`, `tenant_id` (trusted connector context), `source_id`, `source_type`, `schema_version`, `event_time`, `ingest_time`, `observed_time` where available, `event_kind`, `severity` or source priority, `principal_refs[]`, `asset_refs[]`, `network_refs[]`, `raw_evidence_ref`, `parser_id`/version, `collection_run_id`, and a typed normalized payload. Keep original vendor fields available through governed raw references. Reject or quarantine unknown contract versions; do not silently coerce security-significant values.

### Core domain objects (target)

`Tenant`, `Principal`, `Asset`, `SecurityEvent`, `Indicator`, `DetectionRule`, `Alert`, `Case`, `EvidenceReference`, `ActionRequest`, `ActionExecution`, `Control`, `Risk`, and `AuditRecord` should have stable IDs, tenant scope, explicit lifecycle, creation/update provenance, and versioned APIs. Domain services own validation and transitions; read models/search indexes can be rebuilt from authoritative records and event history.

### Storage separation (target)

- **Operational relational store:** tenants, configuration, identities, permissions, connector state, rule metadata, alert/case state and references.
- **Durable stream/queue:** ingestion buffering, retries, replay, and service decoupling.
- **Hot event/search store:** time-bound, high-volume normalized telemetry with tenant-aware authorization and retention.
- **Object storage:** raw evidence, archives, model/data artifacts with separate keys, policy and access logs.
- **Analytics store:** aggregated service/detection/coverage metrics with privacy and tenant controls.

SQLite is suitable for current foundation and local development; it is not the target event analytics store for a multi-tenant enterprise SIEM. Keep migrations and repository interfaces explicit so the transactional control plane and high-volume telemetry plane can evolve independently.

## 7. Dependency map

| Foundation / platform dependency | Enables | Build sequence |
|---|---|---|
| Tenant identity, authorization and service identity | All divisions | Harden tenant context and workload identity before external ingestion. |
| Asset and identity resolution | SIEM enrichment, vulnerability, cloud, exposure, endpoint, IAM analytics | Extend existing inventory with connector-fed reconciliation and temporal provenance. |
| Connector SDK, queue, canonical schema and quarantine | SIEM and nearly all operational domains | Build once as S3/S4; make first source connectors vertical slices. |
| Search, retention, replay and deletion | SIEM, SOC, hunting, forensics, compliance | Decide data classes, residency and cost model before onboarding production logs. |
| Detection content lifecycle | SIEM, SOC, hunting, threat intel | Implement tests/replay/deploy/rollback alongside initial detection runtime. |
| Alert/case workflow and audit evidence | SOC, IR, SOAR, vulnerability/remediation, GRC | Deliver cases with SIEM alert queue; expand reusable workflow primitives later. |
| Policy and approval framework | Admin, access, containment, data use, AI and regulated operations | Add before any irreversible or high-impact action and before tenant-data training. |
| Model governance / dataset provenance | Optional AI assistance and proprietary model program | Existing gateway/manifest are footholds; registry, evaluation and inference are later gates. |
| Resilience, observability and cost controls | All production tenants | Establish SLOs, backups, restore, quota, secure operations before production SLA. |

## 8. Implementation roadmap and exit gates

Roadmap is dependency-based; quarters are intentionally omitted until team size, deployment model, source contracts, and blueprint priorities are known.

| Stage | Scope | Exit gate |
|---|---|---|
| **0 — Baseline and platform decisions** | Confirm authoritative blueprint v1.0 traceability; deployment model, residency, tenancy isolation, expected event rates/retention, initial sources, customer-specific compliance applicability, threat model and SLO targets. Resolve blocking ADRs from the Phase 3.4 backlog. | Approved traceability, architecture decisions, capacity/cost envelope and threat model. |
| **1 — Shared control plane hardening** | Extend S1/S2/S7/S9/S10/S11: service identities, permission catalogue, asset reconciliation, secrets/KMS, audit export, frontend auth/API integration, CI security and observability. Establish compliance framework applicability/version model. | Tenant isolation and admin lifecycle validated; production storage, key management, deployment, DR and incident ownership decided. |
| **2 — Strategic data foundation: log aggregation and normalization** | Build S3/S4: connector SDK/registry, initial adapters, durable queue, canonical envelope/schema registry, quarantine/DLQ, parser framework, raw evidence references, normalized storage/search, quotas, retention and replay. | Source health/lag/completeness measured; idempotence, replay, isolation, retention and deletion demonstrated at agreed load. |
| **3 — SIEM/SOC with real-time correlation** | Build S5/S6 and CAP-12, CAP-13 (detection content), CAP-16 (incident cases), CAP-19 (approved orchestration boundary): detection-as-code, stateful event-time correlation, replay/testing, alert lifecycle, analyst console, evidence timeline, cases, SLA, ticket integration and metrics. | Pilot workflow works; detection quality and end-to-end latency baselines reviewed; audit/export/rollback and runbooks accepted. |
| **4 — UEBA and contextual intelligence** | Deliver privacy-aware entity profiles, baselines, explainable anomaly findings and feedback; extend identity/asset context, threat enrichment, hunts and optional evidence-grounded AI summaries. | Precision/false-positive burden, drift, privacy and isolation accepted; one anomaly cannot label a person malicious; AI cannot authorize action. |
| **5 — STR-01 Regulatory Compliance Reporting (CAP-01)** | Deliver framework/control library, applicability assessment, mappings, evidence automation, effectiveness/gap/risk assessment, exceptions, remediation verification, evidence history and controlled reports/exports. | Applicability, framework versions, provenance, report permissions and auditor limitations accepted; no unsupported compliance assertion. |
| **6 — Governed response and adjacent risk** | Introduce approved automation and vulnerability/posture, cloud/endpoint/app/email integrations, remediation links and exposure prioritization. | Simulation, approval, idempotency, rollback and control mapping pass; owners and data approvals exist. |
| **7 — Enterprise breadth and specialized domains** | Deliver remaining authoritative scope across CAP-03, CAP-06–11, CAP-14–15, CAP-17–18 and CAP-20–21, plus specialized privacy, forensics, malware, fraud/abuse, OT/IoT and continuity workflows. | Legal/safety review, performance, resilience and support model proven per environment. |
| **8 — Proprietary AI research gate** | Separately governed dataset acquisition and verification, isolated training/evaluation, tokenizer/model registry, reproducibility and optional provider-neutral adapter. | Data permissions, quality thresholds, security/privacy review, checkpoint provenance and economics approved before production route. |

## 9. Architecture risks and required decisions

| Risk | Why it matters | Mitigation / decision needed |
|---|---|---|
| Scope trace must remain synchronized | Future blueprint changes can make architecture rows or backlog omit/diverge from approved capability scope. | Treat the Master Blueprint v1.0 as scope authority; version changes require explicit change control and CAP/STR mapping updates. |
| Event scale mismatch with SQLite foundation | High ingest rates, concurrent search and long retention will exceed a single-file operational database's role. | Keep SQLite for local/control-plane foundation only; select queue, search, object and analytics stores from measured workload and deployment constraints. |
| Cross-tenant leakage in queues, caches or derived features | Tenant scoping currently visible in database/API foundation does not automatically govern future data plane. | Carry authenticated tenant context out-of-band; tenant-aware keys/partitions and authorization at every access; automated isolation tests and audits. |
| Vendor schema drift and poor source quality | Silent parser errors create missed detections or misleading alerts. | Versioned parsers, contract tests, source-health telemetry, quarantine, replay, raw references, and detection coverage reporting. |
| Retention, residency and deletion obligations | SIEM, evidence and training data have different legal and operational needs. | Define data classes and tenant policy before ingestion; implement deletion lineage, legal hold and region-aware storage. |
| Detection noise and analyst overload | Poor precision undermines trust and incident response. | Pilot baselines, test corpora, staged rollouts, suppression controls, analyst feedback and measured false-positive/coverage gates. |
| Automated response harm | Incorrect or duplicate containment may disrupt business or safety-critical systems. | Manual/approval-first; dry-run and scoped service identities; idempotency, rollback, allowlists, independent audit and OT exclusion by default. |
| AI hallucination, injection, privacy and overreach | Existing gateway constrains output but cannot establish source truth or semantic support. | Resolve evidence server-side; minimize inputs; label inference; evaluate task-specific quality; prevent action authority; govern model routes and data. |
| AI audit/data leakage from future telemetry | Prompts and raw security records can contain credentials and personal data. | Redaction/minimization, non-content audit, protected inference boundary, retention controls and provider contract review. |
| Identity lifecycle gaps | RBAC foundation is not a complete lifecycle or privileged access system. | Integrate HR/IdP lifecycle and machine identities; add access review, break-glass, SoD, approval and deprovisioning controls. |
| Availability and disaster recovery absent | A SOC platform must remain useful during an incident or infrastructure failure. | Define RTO/RPO and multi-zone/region strategy; test restore, replay, degraded mode and control-plane recovery. |
| Proprietary model ambition ahead of evidence | Dataset validator is not dataset approval, and architecture notes specify no trained model. | Treat as research program with separate budget, governance and quality gates; external gateway remains clearly labeled as third party. |

## 10. Traceability and governance workflow

Use the approved blueprint's stable CAP and STR IDs to track the chain:

`Blueprint CAP/STR ID → module → shared service → domain object/API/data contract → security/privacy control → implementation story → acceptance evidence`.

Maintain a decision log for scope changes and mark each implementation trace as `proposed`, `approved`, `in progress`, `verified`, or `deferred` with an owner and evidence link. Capability completion should require both a functional demonstration and tenant isolation, observability, retention, failure handling, and operational runbook evidence. Do not mark a division complete merely because a UI page, schema, connector, or model endpoint exists. Scope changes follow the blueprint's version/change-control policy.

## 11. Source files inspected

- `backend/main.py`, `backend/database/migrations.py`, `backend/database/connection.py`
- `backend/identity/auth.py`, `backend/tenants/service.py`, `backend/provider_setup.py`, `backend/bootstrap_user.py`
- `backend/assets/`, `backend/models/asset.py`, `backend/audit/service.py`
- `backend/ai/`, `backend/README.md`
- `proprietary_ai/ARCHITECTURE.md`, `proprietary_ai/dataset-manifest.schema.json`, `proprietary_ai/dataset_manifest.py`, `proprietary_ai/example-dataset-manifest.json`
- `frontend/README.md`, `frontend/src/`
- Existing migrations and tests under `tests/`
- `docs/master-cybersecurity-capability-blueprint.md` v1.0 and `docs/phase-3.4-architecture-decision-backlog.md`

## 12. Mandatory strategic pillar designs

The following four capabilities are strategic product pillars, not dashboard features. They share S1–S11 and the same tenant-aware event/evidence architecture. None is implemented in the repository today beyond the general foundation explicitly identified in §2.

### 12.1 STR-04 — Log Aggregation and Normalization (CAP-12 owner)

**Strategic ownership:** STR-04 is owned by CAP-12. CAP-12 owns source onboarding and SIEM integration; shared S3/S4 services own reusable connector execution, durable delivery, schemas, storage, search, tenant enforcement, retention and replay controls.

**Purpose:** reliably acquire security telemetry from customer environments, preserve source truth, and publish validated, searchable normalized events for detection, UEBA, investigations, and compliance evidence.

#### Components and module inventory

| Component | Modules / responsibilities | Ownership recommendation |
|---|---|---|
| Connector control plane | Connector catalog/SDK; agent and agentless modes; syslog, API, file and stream adapters; source configuration; credential references; tenant/source scope; health and quotas | Develop SENTINEL connector contracts, control plane and customer-facing lifecycle. Use reviewed vendor SDKs only behind adapters. |
| Collection edge | Local buffering; TLS; authentication; batching/compression; checkpoint/cursor; backpressure; secure upgrade; optional customer-side relay | Develop minimal agent/relay where product control is required; evaluate reviewed open-source collectors (e.g. OpenTelemetry Collector or Fluent Bit) for compatible protocols after security, license, support and tenant-boundary review. |
| Ingestion gateway | AuthN of connector/workload; tenant resolution from registration; request validation; size/rate limits; schema/version routing; dedupe key; idempotent acknowledgement | Develop internally; this is a trust boundary and business-specific policy point. |
| Durable queue and DLQ | Partitioned tenant/source streams; bounded retries; poison-message isolation; replay; backpressure; per-tenant quotas; encryption | Prefer mature reviewed queue/stream infrastructure (managed or self-hosted) over writing a broker; select only after throughput, residency, operations, licensing and failure testing. |
| Parser and normalization service | Format detection; parser registry/versioning; timestamp parsing/UTC normalization; field mapping; typed validation; OCSF/ECS mapping profiles; source-specific extensions; enrichment hooks | Develop SENTINEL schema, mappings, parser test harness and proprietary mappings; leverage reviewed parser/content packages where licenses and provenance permit. |
| Raw and normalized storage | Immutable/raw object references; hot normalized event index; archival tiers; retention and deletion; tenant key separation; integrity metadata | Use established object/search stores after deployment and workload review; develop policy, metadata, authorization and lifecycle controls internally. |
| Data quality and operations | Ingest rate/loss/lag; parser success; duplicate/quarantine counts; storage/query costs; source health; alerts; replay controls | Develop product-specific telemetry and SLO views; use established observability stack where approved. |

**Data flow:** source/agent → authenticated connector → tenant-bound ingestion gateway → validation and idempotency → durable queue → raw preservation/reference → parser/normalizer and enrichment → schema validation → normalized index plus archive → health metrics. Invalid/unknown data routes to quarantine/DLQ with reason codes and replay metadata. Downstream consumers receive normalized events and evidence references, not direct access to connector secrets or raw stores.

**Storage requirements:** connector/source configuration and cursor state in relational control-plane storage; queue retention sufficient for recovery; raw objects in encrypted, access-logged object storage with integrity hashes and lifecycle policies; normalized events in horizontally scalable time-aware search/analytics storage; schema/parser metadata in a versioned registry; quarantine metadata separated from payloads where feasible. Every record needs tenant, source, schema/parser version, event/ingest times, collection run and raw reference. Support legal hold, retention expiry, tenant deletion, region placement and auditable access. SQLite remains local/control-plane prototype storage only, not the telemetry index.

**API boundaries:** source admin APIs manage connector registration/config/health and require tenant-scoped permissions; collection protocols accept only workload credentials tied to a registered source; normalized-event read APIs authorize tenant and field-level access; replay APIs are privileged, bounded and audited. Connector payload cannot override authenticated tenant or source identity. Publish versioned ingestion and event schemas; expose OCSF/ECS as mappings, not as the sole internal contract.

**Threats and controls:** forged source identity, cross-tenant routing, credential theft, parser exploit/DoS, decompression bombs, event injection, replay abuse, malicious schemas, poisoning, integrity tampering, overbroad raw access, and retention bypass. Mitigate with workload identity/mTLS, scoped secrets, network controls, strict size/time/resource limits, sandboxed parsers, queue isolation, signed/versioned connector artifacts, schema allowlists, immutable audit, encryption/key separation, quotas, quarantine and tested deletion. Treat event content as untrusted, including any instructions or claimed tenant metadata.

**Failure and recovery:** edge persists bounded encrypted buffers; gateway uses explicit acknowledgements after durable acceptance; queue retries transient errors with capped backoff and sends poison records to DLQ; consumers checkpoint only after durable writes; processing is idempotent; replay is deterministic against parser version and recorded enrichment version. On index outage, retain queue/archive and apply backpressure rather than drop silently. Monitor lag and disk/buffer exhaustion; define a documented overload policy and operator alerts. Restore control-plane state and secrets first, then queue offsets/objects/indexes; rebuild indexes from retained normalized/raw data when possible. Report irrecoverable loss as a measurable incident.

**Scale and measures:** partition by tenant/source/time according to measured skew; autoscale stateless gateways and consumers; isolate heavy tenants with quotas/fair scheduling; batch writes while bounding latency; separate hot and cold retention. Establish workload targets before claiming throughput. Measure accepted events/sec, rejected and lost events, event-time-to-search latency, source lag, parser success, duplicate rate, queue age, bytes/event, compression/storage ratio, query p50/p95/p99 and cost per ingested volume. No numeric performance claims are made until representative load tests exist.

**Test and acceptance strategy:** schema/parser unit fixtures; fuzz malformed/oversized inputs; connector contract and credential rotation tests; duplicate and out-of-order delivery; tenant spoof/cross-tenant isolation; load/soak/chaos; queue/index outage and replay; retention/deletion/legal-hold; raw integrity; restore and index rebuild. Acceptance requires zero cross-tenant reads/writes in adversarial tests, no silent loss under declared fault envelope, deterministic replay, quarantine/recovery visibility, and measured performance meeting agreed source-specific SLOs.

### 12.2 STR-03 — Real-Time Event Correlation (CAP-12 runtime; CAP-13 content)

**Strategic ownership:** STR-03 runtime is owned by CAP-12; CAP-13 owns detection content quality, authoring, test fixtures, and promotion criteria. Shared stream/data services provide durable tenant-scoped inputs and processing state; CAP-12 SOC owns alert operations after correlation emits a finding.

**Purpose:** evaluate normalized event streams with stateful, explainable rules to identify multi-event behavior and produce grouped alerts with evidence lineage.

#### Components and module inventory

| Component | Modules / responsibilities | Ownership recommendation |
|---|---|---|
| Rule authoring/control plane | Rule DSL/schema; source/entity requirements; sequence/threshold/window settings; ATT&CK/control mappings; versions, approvals, staging and rollback | Develop rule model, validation, UI/API, policy and governance internally. |
| Rule compiler/validator | Type checking; schema compatibility; resource cost checks; query/window bounds; static safety checks; deterministic compiled artifact | Develop internally; no arbitrary user code in the initial rule format. |
| Stateful stream processor | Event-time and processing-time clocks; tumbling/sliding/session windows; keyed state; joins/sequences; timers; watermarks; late/out-of-order handling | Prefer reviewed stream-processing infrastructure (e.g. Apache Flink or Kafka Streams, subject to language/runtime, license, support and deployment review); develop SENTINEL rule semantics and adapters. |
| Correlation state backend | Checkpointed keyed state, TTL, dedupe keys, recovery metadata and per-tenant quotas | Use processor-supported durable state backend; do not build a bespoke distributed state store without demonstrated need. |
| Alert grouping/output | Correlation evidence, suppression/dedup, grouping, severity rationale, source event references, downstream alert/case event | Develop product-specific alert semantics and evidence contract. |
| Replay/simulation service | Time-bounded replay, fixture runner, deterministic backtest, shadow mode, performance/resource report | Develop internally using the same rule artifact and normalized event contracts as production. |

**Data flow:** normalized stream plus asset/identity/relationship enrichments → tenant partition and event-time ordering/watermarks → compiled versioned rules → bounded keyed state and windows → candidate match → dedupe/group/suppress → explainable alert event with contributing evidence references and rule version → SOC queue/case. Rule changes are validated, replayed against test data, staged in shadow/canary mode, then promoted with rollback. ATT&CK mapping is metadata supporting analyst context, not proof that an attack occurred.

**Storage requirements:** immutable versioned rule definitions and approvals in control-plane relational storage; compiled artifacts content-addressed; checkpointed keyed state in durable processor state storage; event history/replay in S4 retention tiers; alert/group/suppression lifecycle in operational storage; test fixtures and expected outcomes versioned with rule source. State TTL and maximum cardinality must be explicit per rule, tenant and entity key.

**API boundaries:** rule CRUD/validate/test/promote/rollback requires dedicated permissions and approval; stream processors consume only authenticated tenant-partitioned normalized data; alert output is an event contract consumed by SOC/cases; replay API accepts a bounded time range and authorized sources. Rules cannot fetch arbitrary URLs, execute arbitrary code, or bypass tenant scope. External response actions belong to S6/SOAR and require separate authorization.

**Threats and controls:** rule abuse causing resource exhaustion; cross-tenant joins; event-time manipulation; duplicate/replay floods; state poisoning; unsafe expressions; malicious rule promotion; clock skew; and alert evidence mismatch. Enforce typed restricted DSL, compile-time complexity limits, tenant-keyed state, quotas, signed/approved rule versions, bounded windows/cardinality, dedupe, source trust metadata, immutable promotion audit, and recomputation/replay controls.

**Failure and recovery:** checkpoint state and offsets atomically or with processor-supported exactly-once/idempotent semantics; ensure output sink idempotency even when end-to-end exactly-once is unavailable. On worker failure, restore checkpoint and replay from committed offsets; on prolonged outage, apply queue backpressure and surface lag. Late events follow rule-specific allowed lateness and correction policy; emit retractions/updates with lineage when a prior alert changes. Version upgrades require state compatibility checks or controlled drain/rebuild. Define degraded mode that preserves ingest even if correlation pauses.

**Scale and measures:** partition by stable tenant/entity keys to preserve ordering where needed; isolate skewed tenants and high-cardinality rules; autoscale workers based on lag/state/CPU; cap state TTL/window size; separate expensive joins. Measure end-to-end event-time and processing-time latency, watermark lag, records/sec, state size, checkpoint duration/failures, backpressure, late-event rate, duplicate/suppression rate, rule resource cost and alert production quality. Set target percentiles from measured pilot workloads; do not claim real-time latency before benchmark.

**Test and acceptance strategy:** rule unit fixtures; property/fuzz tests for parser/compiler; deterministic event-time simulations; boundary tests for all windows, thresholds, sequences, duplicates, late events and clock skew; tenant-isolation tests; replay equivalence; checkpoint/failover/upgrade tests; load/soak and state growth tests. Acceptance requires reproducible alert evidence, bounded state/resource use, correct late-event policy, recovery without untracked gaps/duplicates, and agreed latency/throughput targets under representative load.

### 12.3 STR-02 — UEBA — User and Entity Behavior Analytics (CAP-13 owner)

**Strategic ownership:** STR-02 is owned by CAP-13, with identity and entity source contracts supplied by CAP-05 and CAP-02. Shared services provide tenant-authorized events, entity references, policy, audit and storage; CAP-13 owns features, baselines, anomaly semantics and quality controls.

**Purpose:** identify unusual behavior by users, devices, service accounts, applications and other entities as explainable risk signals for analysts. UEBA findings are investigative leads; a single anomaly must never label a person malicious or automatically trigger a punitive action.

#### Components and module inventory

| Component | Modules / responsibilities | Ownership recommendation |
|---|---|---|
| Entity resolver | Map source principals/devices/apps/service identities to tenant-scoped stable entities; confidence, aliases and temporal validity | Develop on S2 identity/asset contracts; source adapters remain connector-owned. |
| Profile service | Privacy-minimized features and historical aggregates by entity, peer group and time segment; access-controlled profile history | Develop product-specific definitions and controls. |
| Feature pipeline | Authentication, privilege, access, data movement, device posture, relationship and time/peer features; missingness and provenance | Develop internally; features must be interpretable and lineage-tracked. |
| Baseline/anomaly engine | Rules/statistical baselines first; optional reviewed ML models for peer/time-series deviations; model version and drift monitoring | Build explainable baseline capabilities internally; use ML libraries only in isolated, reviewed analytics environment when justified. |
| Finding and risk service | Evidence-linked anomaly, contributing features, peer/baseline comparison, uncertainty, impact context, feedback disposition and expiry | Develop internally; risk score is triage aid, never a verdict. |
| Privacy and governance controls | Feature allowlists, sensitive field suppression, retention windows, access logging, tenant opt-in/config where required, purpose limitation and review | Develop internally with privacy/legal owners. |

**Data flow:** authenticated normalized events → tenant/entity resolution → feature extraction with source/time lineage → privacy filter and permitted-use policy → baseline/peer comparison → explainable anomaly finding → real-time correlation and SOC case consumers. Analyst feedback is stored with provenance and review state; it may tune thresholds or approved model versions only after controlled evaluation, never by silently self-training in production.

**Storage requirements:** tenant-scoped entity/profile references; time-windowed aggregate features instead of unnecessary raw content; feature definitions and model/baseline versions; peer-group membership and eligibility history; anomaly findings and explanations; analyst feedback; model evaluation/drift metrics. Enforce configurable retention, deletion propagation and access logs for profiles. Avoid storing message contents or detailed personal activity when derived features suffice. Ensure peer comparisons cannot reveal other tenants or unauthorized individuals.

**API boundaries:** profile and anomaly query endpoints require explicit tenant and purpose-specific permissions; downstream alert/correlation APIs receive finding ID, severity/risk factors, confidence/uncertainty, model/rule version and evidence references. No public API exposes unrestricted profiles. Feedback endpoints accept controlled dispositions with actor, reason and audit. AI may summarize selected findings but cannot infer hidden facts beyond supplied evidence.

**Threats and controls:** sensitive surveillance, re-identification, biased peer groups, poisoned baselines, model drift, evasion, false accusation, insider misuse, cross-tenant leakage and feedback manipulation. Apply minimization/purpose limitation, role-based restricted access, transparent explanations, protected review, subgroup/drift monitoring, robust baselining, tenant-separated features, retention limits, appeal/correction workflow where applicable, and prohibition on automatic employment/disciplinary conclusions. Investigate only through authorized case processes.

**Failure and recovery:** if source feeds are stale or entity resolution confidence is low, suppress or downgrade findings and state data freshness. Baseline jobs are versioned and reproducible; preserve prior version for rollback. On feature pipeline outage, queue bounded events and mark coverage gaps; do not silently score partial history as normal. Model or baseline rollback must not erase finding/audit history. Rebuild aggregates from retained permitted events when possible; honor deletion requests in derived features and model-training pipelines.

**Scale and measures:** use incremental windowed aggregates, partition by tenant/entity, cap peer-group sizes and feature cardinality, and separate batch baseline refresh from low-latency scoring. Measure coverage/freshness, entity-match confidence, anomaly latency, alerts per entity/time, analyst-confirmed utility, false-positive burden, drift, feature-store cost and deletion completion. Define thresholds with pilot data and human review; no universal risk score or accuracy claim is assumed.

**Test and acceptance strategy:** synthetic behavior scenarios; benign seasonal/shift changes; rare events; missing and delayed data; entity merges/splits; tenant isolation; privacy field scans; bias/subgroup and drift tests; poisoning/evasion; feedback abuse; retention/deletion propagation; explanation validity and analyst usability. Acceptance requires traceable explanations and evidence, freshness indicators, privacy approval, monitored drift, a reviewed false-positive burden, and explicit safeguards against treating one anomaly as proof of malicious intent.

### 12.4 STR-01 — Regulatory Compliance Reporting (CAP-01 owner)

**Strategic ownership:** STR-01 is owned by CAP-01. CAP-01 governs framework/legal content, applicability, control assessments, exceptions and reports; shared connector, evidence, asset, identity, workflow and audit services provide governed evidence and enforcement. Domain divisions remain responsible for their technical controls and remediation evidence.

**Purpose:** provide a dedicated compliance intelligence platform that maps customer-applicable, versioned obligations and controls to assets, security events, evidence and remediation outcomes. It reports assessment status and evidence gaps; it does not certify compliance or replace an authorized auditor.

Applicable content may include ISO/IEC 27001, NIST CSF, NIST SP 800-53, SOC 2, PCI DSS, GDPR, India's DPDP requirements, CERT-In directions and sector-specific obligations. Applicability is assessed per organization, scope, jurisdiction, service and period; the product must not assume all frameworks apply to every tenant. Framework content and legal interpretations require review by qualified owners and versioned provenance.

#### Components and module inventory

| Component | Modules / responsibilities | Ownership recommendation |
|---|---|---|
| Framework content registry | Framework/version records; source and effective dates; requirement/control hierarchy; mappings; change history; licensing/reuse terms | Develop registry, lifecycle and mapping model internally; ingest licensed or public content only after legal review and preserve source attribution. |
| Applicability and scope service | Organization profile; jurisdiction/industry/service scope; applicability rationale; exclusions; approver and reassessment date | Develop internally with customer-controlled decisions and auditable approvals. |
| Control management | Control objectives, owners, implementations, frequency, evidence requirements, effectiveness criteria, inherited/shared controls | Develop internally; permit customer extensions without mutating published framework versions. |
| Evidence collection and provenance | Connector-based evidence pulls; evidence references; timestamp/source/collector/transform hash; freshness; access policy; chain of history | Develop internally on S3/S4/S7; reuse approved connectors; never fabricate evidence from an inference. |
| Assessment and risk engine | Control status workflow; evidence sufficiency rules; gap/risk mapping; exception and risk acceptance; remediation tasks and verification | Develop deterministic, explainable rules internally; AI can assist classification/gap suggestions only. |
| Reporting/export | Customer-scoped templates; period/scope selection; evidence index; caveats; redaction; signed manifest; access-controlled export/audit | Develop internally; support auditor review and evidence export with least privilege. |
| Change monitoring | Framework revision impact; control/evidence freshness; security event and remediation change linkage; reassessment triggers | Develop internally and integrate with change, asset, SIEM and workflow events. |

**Data flow:** reviewed framework version → customer applicability assessment and scoped control set → control-to-asset/event mappings → scheduled/on-demand evidence requests → source system returns evidence references and provenance → deterministic freshness/completeness/effectiveness checks → control status plus gap/risk → approved remediation task → verified closure evidence → report/export snapshot. Security events and UEBA/correlation findings may inform risk or evidence context but do not alone establish a control failure. AI may interpret text, classify candidate evidence or suggest gaps; every suggestion is labeled, reviewed and traceable to source material.

**Storage requirements:** immutable framework editions and mapping history; tenant-specific scope/applicability decisions; control ownership and assessment periods; evidence metadata and immutable object references; source timestamps, hashes, collector/version and transformations; control status history; risk/exception approvals and expiry; remediation tasks and verification; report snapshots and export-access audit. Store evidence payloads in governed encrypted object storage, not broad-access relational rows. Retention, legal hold, deletion and residency policy apply to both evidence and exports.

**API boundaries:** framework content APIs are platform-governed/versioned; tenant APIs manage scope, controls, evidence requests, assessments, exceptions and reports under fine-grained permissions; connector evidence APIs return metadata/reference plus permitted payload channel; exports are short-lived, scoped and audited. No API returns a blanket “compliant” assertion without scope, period, applicable framework version, assessment method, evidence freshness and limitations. Report status language must distinguish `satisfied`, `partially_satisfied`, `not_satisfied`, `not_assessed`, `not_applicable` and `stale`, each with rationale.

**Threats and controls:** false assurance from stale/incorrect evidence; framework mapping errors; unauthorized evidence access/export; tampered evidence; AI hallucination; customer scope mistakes; exceptions never expiring; and regulatory content becoming obsolete. Use source provenance and integrity hashes, framework review/version control, customer approval for applicability, freshness indicators, scoped exports/watermarks, separation of duties, exception expiry, immutable assessment history, explicit caveats and human approval. AI output is never a compliance determination or auditor substitute.

**Failure and recovery:** failed evidence connectors produce `unavailable`/`stale`, never positive status by default. Partial collection is visible per control; retry is idempotent and bounded. Preserve assessment snapshots so reports are reproducible after framework updates; framework revisions create new versions and impact review rather than silently rewriting history. Restore content registry and tenant assessment metadata from backup; evidence objects are integrity-verified. Recompute assessments from their recorded rule/content versions and evidence references.

**Scale and measures:** separate global framework content from tenant assessment workloads; schedule collection with per-source quotas; cache only versioned public/control metadata; parallelize evidence pulls while respecting source limits. Measure applicable-control coverage, evidence freshness/completeness, connector success, assessment latency, stale/unknown rates, gap aging, remediation verification time, report generation time and export access. Do not report a compliance percentage without its defined denominator, applicability basis, evidence date and assessment method.

**Test and acceptance strategy:** framework version migration; applicability edge cases; evidence freshness/provenance and tampering; scope changes; control mappings; stale/unavailable sources; exception expiry/approval; remediation close/reopen; tenant/export authorization; report reproducibility; AI suggestion labeling and review; deletion/legal hold; audit trail. Acceptance requires every report to state applicable scope, framework version and period; trace each status to evidence/rationale; respect export permissions; preserve history; and avoid asserting certification or compliance beyond assessed controls.

### 12.5 Cross-pillar event and evidence flow

```text
Identity / endpoint / cloud / network / app / database sources
             │
             ▼
Log aggregation & normalization (tenant-bound, provenance-preserving)
             ├──────────────► searchable event and evidence store
             │                              │
             ├────────► UEBA profiles/findings ───────┐
             │                                         ▼
             └────────────────────────► Real-time correlation engine
                                                   │ grouped detections
                                                   ▼
                                      SOC alerts → investigations/cases
                                                   │
Assets, controls, evidence ───────► Compliance intelligence assessments
                                                   │
                         authorized remediation + verification evidence
                                                   └──────► status history
```

All flows carry tenant-scoped identity, source/time/version provenance, policy and audit context. UEBA findings are evidence-bearing signals into correlation; correlation emits detections with explicit event references; cases retain investigation history; compliance consumes verified controls/evidence and remediation outcomes. Feedback loops update rule/baseline candidates only through controlled review, testing and versioned promotion. No cross-tenant model or peer feature aggregation is allowed without a separately approved privacy-preserving architecture.

### 12.6 Pillar-wide security threat model

**Trust boundaries:** customer source/agent to ingestion; connector control plane to queue; queue to parsers/processors; raw/normalized storage to search/API; entity feature stores to UEBA; rule control plane to correlation runtime; evidence sources to compliance assessment; analyst/browser to API; external AI provider to gateway; export/download boundary.

**Protected assets:** tenant telemetry and personal data; source credentials; raw evidence and chain of custody; entity profiles and derived risk; rules/models/framework mappings; customer applicability decisions; reports/exports; audit and encryption keys.

**Adversaries and abuse cases:** external attacker forging or flooding source events; compromised tenant connector; malicious/misconfigured parser or rule; insider browsing profiles/evidence; cross-tenant query/cache bug; poisoned event/baseline feedback; compromised framework package; unauthorized report export; model prompt injection or provider compromise; ransomware or control-plane outage.

**Required controls:** authenticated workload identities and tenant binding outside payload; least-privilege service-to-service authorization; per-tenant key/partition strategy; encrypted transport/storage; secret manager; parser and rule resource isolation; quotas and backpressure; signed/versioned content; immutable audit and evidence hashes; redaction/minimization; retention/deletion controls; scoped report exports; secure SDLC/SBOM/dependency review; monitored admin operations; incident response and tested recovery. Complete a deployment-specific STRIDE/privacy assessment before production and record residual risks.

### 12.7 Internal build versus reviewed infrastructure

Develop internally the tenant/security contracts, canonical event and evidence models, connector lifecycle policy, parser/rule governance, UEBA feature definitions and privacy safeguards, compliance framework/applicability/evidence workflows, authorization, audit semantics, explainability, product APIs and acceptance suites. Consider reviewed open-source infrastructure for collection agents, durable queues/stream processing, object storage, search/analytics, metrics/tracing and workflow primitives. Candidate projects named above are options only, not selected dependencies. Evaluate maintenance health, CVEs, license/SBOM, data residency, multi-tenancy isolation, upgrade path, operational expertise and total cost. Keep vendor-specific APIs behind SENTINEL interfaces and add no dependency until a workload-backed decision is recorded.
