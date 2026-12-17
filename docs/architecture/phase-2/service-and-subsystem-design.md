# SENTINEL AI — Phase 2.2: Service and Subsystem Architecture

**Phase:** 2.2.3 — Service and Subsystem Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Maps all 20 approved AD domains, 21 CAP identities, and 4 STR identities. Documents purpose, responsibilities, capabilities, inputs, outputs, owned data, APIs/events, dependencies, trust boundaries, tenant requirements, failure modes, security controls, operational requirements, implementation status, and future extraction criteria for each. Preserves approved ownership and boundaries. Identifies shared platform services and prevents duplicate ownership. No microservices introduced without explicit architectural justification.

---

## 1. Architecture Mapping Principles

| Principle | Enforcement |
|-----------|-------------|
| **No CAP identity change** | CAP-01 through CAP-21 and STR-01 through STR-04 are frozen (Baseline v1.0, PO-12) |
| **No domain merge/split** | 20 AD domains frozen; AD-12 contains CAP-12 and CAP-14 as separate subsystems (PO-12) |
| **Single data owner** | Each data class has one authoritative owner; consumers use read contracts |
| **Shared services are not domains** | PS-01 through PS-12, XC-01 through XC-07, OP-01 through OP-07 are typed branches, not AD domains |
| **Explicit extraction criteria** | A module becomes a separate service only when scale, isolation, availability, team ownership, or deployment requirements justify distributed-systems cost (ADR required) |

---

## 2. AD Domain Specifications

### AD-01: Governance, Risk and Compliance (CAP-01; STR-01)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Customer-facing GRC: framework applicability, control assessment, assurance reporting, exception lifecycle |
| **Responsibilities** | Versioned framework catalog; applicability decisions with evidence; control assessments; exception requests/approvals/expiry; scoped assurance reports |
| **Capabilities** | Framework onboarding; control mapping; assessment workflows; exception governance; report generation |
| **Inputs** | Framework sources (regulatory, standards); asset/entity context (AD-02); finding/alert data (AD-12/13); audit records (PS-08) |
| **Outputs** | Applicability decisions; assessment records; exception records; assurance reports (STR-01) |
| **Owned Data** | Framework versions; control catalog; applicability records; assessment evidence; exception lifecycle; report artifacts |
| **APIs/Events** | `POST /grc/frameworks`, `POST /grc/applicability`, `POST /grc/assessments`, `POST /grc/exceptions`, `GET /grc/reports`; emits `grc.assessment.completed`, `grc.exception.approved` |
| **Dependencies** | PS-01 (authz), PS-02 (asset context), PS-08 (audit), PS-10 (reporting), AD-02 (entity truth), AD-12/13 (findings) |
| **Trust Boundaries** | Customer GRC data isolated per tenant; no cross-tenant framework leakage; exception approvals audited |
| **Tenant Requirements** | Per-tenant framework subscriptions; tenant-scoped assessments/exceptions; report data never crosses tenant |
| **Failure Modes** | Framework source unavailable → assessment delayed; report generation failure → retry + alert |
| **Security Controls** | XC-01 (tenant isolation), XC-02 (privacy in assessments), XC-07 (audit/SOD for approvals) |
| **Operational Requirements** | Framework update monitoring; assessment SLA tracking; report delivery verification |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** — No code modules exist |
| **Future Extraction Criteria** | If GRC becomes a separate product line or requires independent scaling/deployment |

### AD-02: Asset and Exposure Management (CAP-02)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Authoritative tenant-local asset/entity assertions and resolution; exposure graph and prioritization |
| **Responsibilities** | Asset/entity CRUD; identity resolution (merge/split with provenance); identifier management; relationships; exposure graph computation; prioritization |
| **Capabilities** | Source assertions ingestion; resolution engine; merge/split history; exposure reachability; confidence/freshness scoring |
| **Inputs** | Collector source assertions (PS-03/PS-04); manual admin input; connector discovery (PS-03); vulnerability links (AD-04) |
| **Outputs** | Authoritative asset records; entity resolution decisions; exposure graph API; prioritization scores |
| **Owned Data** | Asset records (authoritative); asset identifiers; asset relationships; merge/split history; exposure graph edges; prioritization metadata |
| **APIs/Events** | `POST/GET/PATCH /assets`, `POST /assets/{id}/relationships`, `GET /exposure/graph`, `GET /exposure/prioritization`; emits `asset.created`, `asset.merged`, `asset.split`, `exposure.updated` |
| **Dependencies** | PS-01 (authz), PS-02 (read contract for consumers), PS-03 (source registration), PS-08 (audit), AD-04 (vuln linkage), AD-12 (event correlation) |
| **Trust Boundaries** | AD-02 is SOLE source of entity truth; PS-02 provides read-only context; consumers cannot write entity truth |
| **Tenant Requirements** | All assets/entity data tenant-scoped; resolution never crosses tenant; exposure graph per tenant |
| **Failure Modes** | Resolution conflict → manual review queue; merge reversal → history preserved; graph recomputation → idempotent |
| **Security Controls** | XC-01 (tenant isolation), XC-07 (audit for merge/split), asset source provenance |
| **Operational Requirements** | Resolution accuracy monitoring; graph freshness SLA; identifier deduplication |
| **Implementation Status** | **PARTIALLY IMPLEMENTED** — `backend/assets/` (repository, service, API); migration v1; entity resolution & exposure graph **NOT IMPLEMENTED** |
| **Future Extraction Criteria** | If asset resolution requires independent scaling (e.g., millions of entities) or separate team ownership |

### AD-03: Customer Security Architecture and Assurance (CAP-03)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Customer-facing architecture patterns, threat models, design reviews, assurance workflow — separate from internal IPSA (XC-03) |
| **Responsibilities** | Customer pattern catalog; customer threat models; customer design review workflow; customer exception/expiry; assurance evidence |
| **Capabilities** | Pattern versioning; threat model decisions with residual risk; review dispositions; exception tracking; assurance artifacts |
| **Inputs** | Customer requests; AD-02 asset context; AD-12/13/15 findings; AD-14 threat intel; AD-16 malware outputs |
| **Outputs** | Versioned patterns; threat model records; review dispositions; assurance evidence packages |
| **Owned Data** | Customer pattern catalog; customer threat models; review workflow state; assurance records; customer exceptions |
| **APIs/Events** | `POST/GET /assurance/patterns`, `POST/GET /assurance/threat-models`, `POST /assurance/reviews`, `GET /assurance/evidence`; emits `assurance.pattern.versioned`, `assurance.review.completed` |
| **Dependencies** | PS-01 (authz), PS-02 (asset context), PS-08 (audit), AD-02, AD-12, AD-13, AD-14, AD-15, AD-16 |
| **Trust Boundaries** | **STRICTLY SEPARATE** from XC-03/IPSA: separate data, permissions, workflows, audit, ownership (PO-15). No shared tables. |
| **Tenant Requirements** | All customer assurance data tenant-scoped; patterns/threat models per tenant; no cross-tenant visibility |
| **Failure Modes** | Review timeout → escalation; evidence gap → request for information |
| **Security Controls** | XC-01 (tenant isolation), XC-03 separation (enforced), XC-07 (SOD for reviews) |
| **Operational Requirements** | Review SLA tracking; pattern currency monitoring; assurance evidence retention |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** — No code modules exist |
| **Future Extraction Criteria** | If customer assurance becomes a separate product/service with independent release cycle |

### AD-04: Vulnerability and Patch Management (CAP-04)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Scanner/SBOM intake, prioritization, remediation, verification |
| **Responsibilities** | Versioned observation ingestion; vulnerability deduplication; asset linkage; remediation campaigns; exception/SLA; closure verification |
| **Capabilities** | Multi-source scanner intake; SBOM parsing; deduplication; risk scoring; remediation tracking; verification from new observations |
| **Inputs** | Scanner/SBOM connectors (PS-03); asset context (AD-02); threat intel (AD-14); patch availability feeds |
| **Outputs** | Vulnerability observations; deduplicated findings; remediation campaigns; verification records |
| **Owned Data** | Scanner observations; vulnerability identities; remediation campaigns; exceptions; verification evidence |
| **APIs/Events** | `POST /vuln/observations`, `GET /vuln/findings`, `POST /vuln/campaigns`, `POST /vuln/exceptions`, `POST /vuln/verify`; emits `vuln.observed`, `vuln.remediated`, `vuln.verified` |
| **Dependencies** | PS-01, PS-03, PS-04, PS-06, PS-08, AD-02, AD-13, AD-14 |
| **Trust Boundaries** | Per-tenant vulnerability data; scanner credentials isolated; remediation approvals audited |
| **Tenant Requirements** | All vuln data tenant-scoped; deduplication per tenant; campaigns per tenant |
| **Failure Modes** | Scanner feed failure → alert; deduplication conflict → manual review; verification failure → campaign remains open |
| **Security Controls** | XC-01, XC-06 (patch safety), XC-07 |
| **Operational Requirements** | Scanner health monitoring; deduplication accuracy; remediation SLA tracking |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** — Finding primitives exist but not vulnerability lifecycle |
| **Future Extraction Criteria** | If vulnerability management requires independent scaling or separate vendor integration platform |

### AD-05: Identity and Access Security (CAP-05)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Customer identity posture and lifecycle; access risk and reviews — consumes PS-01 platform authorization |
| **Responsibilities** | IdP/directory connector; identity inventory; lifecycle state; entitlement graph; access reviews; privileged-risk context |
| **Capabilities** | Identity reconciliation with provenance; access review workflows; privileged access analytics; risk scoring |
| **Inputs** | IdP connectors (PS-03); HR/authoritative sources; PS-01 grants; AD-02 entity context |
| **Outputs** | Identity records; access review dispositions; risk reports |
| **Owned Data** | Customer identity inventory; entitlement graph; review records; risk assessments |
| **APIs/Events** | `POST /identity/sources`, `GET /identity/inventory`, `POST /identity/reviews`, `GET /identity/risk`; emits `identity.reconciled`, `identity.review.completed` |
| **Dependencies** | PS-01 (platform authz), PS-03 (connectors), PS-08, AD-02, AD-12, AD-13 |
| **Trust Boundaries** | Customer identity data separate from PS-01 SENTINEL principals; PO-14 governs sensitive monitoring |
| **Tenant Requirements** | All identity data tenant-scoped; no cross-tenant identity correlation |
| **Failure Modes** | Connector sync failure → alert; review timeout → escalation; provenance gap → manual reconciliation |
| **Security Controls** | XC-01, XC-02 (privacy), XC-07, PO-14 (purpose limitation) |
| **Operational Requirements** | Connector health; review completion rates; risk model accuracy |
| **Implementation Status** | **PARTIALLY IMPLEMENTED** — PS-01 identity foundation exists; customer identity domain **NOT IMPLEMENTED** |
| **Future Extraction Criteria** | If identity security becomes a standalone product (e.g., IGA replacement) |

### AD-06: Endpoint Security (CAP-06)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Endpoint telemetry, posture, investigation, authorized controls |
| **Responsibilities** | Endpoint source onboarding; posture assessment; investigation context; action request/result reconciliation |
| **Capabilities** | Connector management; posture scoring; investigation enrichment; allowlisted actions with approval |
| **Inputs** | Endpoint connectors (PS-03); asset context (AD-02); detection alerts (AD-12); threat intel (AD-14) |
| **Outputs** | Posture findings; investigation context; action execution results |
| **Owned Data** | Endpoint source configs; posture assessments; investigation notes; action requests/results |
| **APIs/Events** | `POST /endpoint/sources`, `GET /endpoint/posture`, `POST /endpoint/investigations`, `POST /endpoint/actions`; emits `endpoint.posture.updated`, `endpoint.action.executed` |
| **Dependencies** | PS-01, PS-03, PS-04, PS-06, PS-08, AD-02, AD-12, AD-13, AD-15, AD-18 |
| **Trust Boundaries** | Endpoint telemetry per tenant; action credentials isolated; approval required for controls |
| **Tenant Requirements** | All endpoint data tenant-scoped; actions require PS-06 approval |
| **Failure Modes** | Connector failure → coverage gap alert; action timeout → reconciliation retry; approval denial → audit |
| **Security Controls** | XC-01, XC-06 (action safety), XC-07 |
| **Operational Requirements** | Coverage monitoring; action success rates; connector version management |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** |
| **Future Extraction Criteria** | If endpoint security requires independent agent platform or separate scaling |

### AD-07: Network Security (CAP-07)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Network source integration, topology, posture, coordination |
| **Responsibilities** | Network source ingestion; asset/topology linkage; flow analytics; control posture; segmentation findings; approved change requests |
| **Capabilities** | Flow log ingestion; topology mapping; posture assessment; change coordination |
| **Inputs** | Network connectors (PS-03); asset context (AD-02); cloud config (AD-08); detection alerts (AD-12) |
| **Outputs** | Topology views; posture gaps; segmentation findings; change requests |
| **Owned Data** | Network observations; topology graphs; posture records; change requests |
| **APIs/Events** | `POST /network/sources`, `GET /network/topology`, `GET /network/posture`, `POST /network/changes`; emits `network.topology.updated`, `network.posture.gap` |
| **Dependencies** | PS-01, PS-03, PS-04, PS-05, PS-08, AD-02, AD-08, AD-12, AD-13 |
| **Trust Boundaries** | Network data per tenant; topology never crosses tenant |
| **Tenant Requirements** | All network data tenant-scoped |
| **Failure Modes** | Source failure → topology staleness alert; correlation gap → manual investigation |
| **Security Controls** | XC-01, XC-07 |
| **Operational Requirements** | Source health; topology freshness; flow volume capacity |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** |
| **Future Extraction Criteria** | If network security requires dedicated flow processing pipeline |

### AD-08: Cloud and Infrastructure Security (CAP-08)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Cloud account/workload posture and risk |
| **Responsibilities** | Account registration; configuration assessment; IaC findings; workload inventory; runtime context; remediation coordination |
| **Capabilities** | Multi-cloud account onboarding; versioned control sets; assessment engine; workload risk linking |
| **Inputs** | Cloud connectors (PS-03); asset context (AD-02); IaC pipelines (AD-09); detection alerts (AD-12) |
| **Outputs** | Assessment results; workload risk links; remediation coordination |
| **Owned Data** | Cloud account configs; assessment results; workload risk mappings |
| **APIs/Events** | `POST /cloud/accounts`, `GET /cloud/assessments`, `GET /cloud/workloads`, `POST /cloud/remediation`; emits `cloud.assessment.completed`, `cloud.workload.risk` |
| **Dependencies** | PS-01, PS-03, PS-04, PS-08, AD-02, AD-09, AD-12, AD-13 |
| **Trust Boundaries** | Cloud credentials per tenant; assessment results per tenant |
| **Tenant Requirements** | All cloud data tenant-scoped; multi-account per tenant supported |
| **Failure Modes** | API rate limits → backoff; assessment drift → re-evaluation; credential rotation → connector update |
| **Security Controls** | XC-01, XC-07 |
| **Operational Requirements** | Connector health; assessment coverage; control set versioning |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** |
| **Future Extraction Criteria** | If cloud security requires independent multi-cloud platform scaling |

### AD-09: Application, API and DevSecOps Security (CAP-09)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Pipeline, artifact, software/API risk lifecycle |
| **Responsibilities** | Repository/pipeline connector; SBOM/artifact provenance; findings intake; deduplication; ownership; suppression/exception review; fixed build verification |
| **Capabilities** | Build integration; provenance verification; finding workflow; developer remediation |
| **Inputs** | Pipeline connectors (PS-03); SBOM/provenance; scanner results (AD-04); asset context (AD-02) |
| **Outputs** | Application risk findings; remediation tracking; verified fixes |
| **Owned Data** | Pipeline configs; provenance records; finding deduplication; exception records |
| **APIs/Events** | `POST /appsec/pipelines`, `POST /appsec/artifacts`, `GET /appsec/findings`, `POST /appsec/exceptions`, `POST /appsec/verify`; emits `appsec.finding.created`, `appsec.fixed.verified` |
| **Dependencies** | PS-01, PS-03, PS-04, PS-06, PS-08, AD-02, AD-04, AD-12, AD-13 |
| **Trust Boundaries** | Pipeline credentials per tenant; provenance immutable; findings per tenant |
| **Tenant Requirements** | All AppSec data tenant-scoped |
| **Failure Modes** | Pipeline connector failure → intake gap; provenance mismatch → rejection; verification failure → finding remains open |
| **Security Controls** | XC-01, XC-07 |
| **Operational Requirements** | Connector health; finding deduplication accuracy; fix verification latency |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** |
| **Future Extraction Criteria** | If AppSec becomes a standalone developer security platform |

### AD-10: Email and Web Security (CAP-10)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Email/web ingestion, phishing/content investigation, coordinated remediation |
| **Responsibilities** | Gateway/report source intake; URL/domain context; campaign grouping; analyst triage; evidence links; approved quarantine requests |
| **Capabilities** | Minimized report ingestion; phishing investigation; coordinated remediation |
| **Inputs** | Email/web connectors (PS-03); user reports; threat intel (AD-14); asset context (AD-02) |
| **Outputs** | Triage decisions; evidence packages; quarantine requests |
| **Owned Data** | Email/web observations; campaign groups; triage records; quarantine requests |
| **APIs/Events** | `POST /emailweb/reports`, `GET /emailweb/campaigns`, `POST /emailweb/triage`, `POST /emailweb/quarantine`; emits `emailweb.report.ingested`, `emailweb.quarantine.requested` |
| **Dependencies** | PS-01, PS-03, PS-04, PS-06, PS-08, AD-02, AD-05, AD-12, AD-13, AD-14, AD-15, AD-18 |
| **Trust Boundaries** | Email/web data per tenant; minimized PII; quarantine requires approval |
| **Tenant Requirements** | All email/web data tenant-scoped |
| **Failure Modes** | Connector failure → intake gap; triage timeout → escalation; quarantine denial → audit |
| **Security Controls** | XC-01, XC-02 (PII minimization), XC-06 (action safety), XC-07 |
| **Operational Requirements** | Connector health; triage SLA; campaign detection accuracy |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** |
| **Future Extraction Criteria** | If email/web security becomes a standalone gateway product |

### AD-11: Data Security and Privacy (CAP-11)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Classification, privacy controls, exposure, data lifecycle |
| **Responsibilities** | Data catalog/source; classification; ownership; access/movement signals; purpose policy; deletion/retention requests |
| **Capabilities** | Classification engine; privacy-aware query enforcement; lifecycle tracking |
| **Inputs** | Data source connectors (PS-03); asset context (AD-02); audit logs (PS-08); retention policy (PO-06) |
| **Outputs** | Classification records; privacy decisions; deletion tracking |
| **Owned Data** | Data catalog; classification records; purpose policies; deletion requests |
| **APIs/Events** | `POST /datasec/sources`, `GET /datasec/classification`, `POST /datasec/purpose`, `POST /datasec/deletion`; emits `datasec.classified`, `datasec.deletion.requested` |
| **Dependencies** | PS-01, PS-03, PS-04, PS-06, PS-08, PS-11, AD-02, AD-12, AD-13 |
| **Trust Boundaries** | Classification data per tenant; purpose enforcement at query layer; PO-05/06/07 govern residency/keys |
| **Tenant Requirements** | All data security data tenant-scoped; deletion requests tracked across dependent stores |
| **Failure Modes** | Classification error → re-classification; deletion propagation failure → reconciliation alert |
| **Security Controls** | XC-01, XC-02 (privacy), XC-07 |
| **Operational Requirements** | Classification accuracy; deletion completion verification; policy currency |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** |
| **Future Extraction Criteria** | If data privacy becomes a standalone DSPM product |

### AD-12: SIEM, Security Operations and Threat Hunting (CAP-12, CAP-14; STR-03 runtime, STR-04)

| Aspect | Definition |
|--------|------------|
| **Purpose** | CAP-12: Source/event normalization, SIEM/SOC/alert operations. CAP-14: Hypothesis-led hunt workspace and hunt evidence. Distinct owners and lifecycles under shared AD-12 technical boundary (PO-12). |
| **Responsibilities** | **CAP-12 (SIEM/SOC):** Source onboarding; normalization/quarantine; event search/replay; alert queue; triage; alert lifecycle. **CAP-14 (Hunting):** Bounded query; hypothesis/evidence notes; reviewed feedback. |
| **Capabilities** | **CAP-12:** Event acceptance (PS-04), deterministic detection (AD-13 content), alert/finding lifecycle, analyst queue, investigation evidence retrieval. **CAP-14:** Hunt workspace; query authorization; evidence linking; feedback to AD-13. |
| **Inputs** | Collector events (PS-04); detection content (AD-13 pinned versions); asset context (AD-02); threat intel (AD-14); hunt hypotheses (analyst) |
| **Outputs** | **CAP-12:** Normalized events, alerts, findings, investigation records. **CAP-14:** Hunt queries, evidence notes, reviewed feedback to AD-13. |
| **Owned Data** | **CAP-12:** Security events (normalized), detection alerts, findings (detection), investigation records. **CAP-14:** Hunt workspace records, hypothesis notes, feedback submissions. |
| **APIs/Events** | **CAP-12:** `POST /events` (PS-04), `GET /events`, `GET /alerts`, `POST /alerts/{id}/transition`, `POST /investigations`, `GET /investigations`. **CAP-14:** `POST /hunts/queries`, `POST /hunts/hypotheses`, `POST /hunts/feedback`. Emits: `siem.event.accepted`, `siem.alert.created`, `hunt.query.executed`, `hunt.feedback.submitted` |
| **Dependencies** | PS-01, PS-02, PS-03, PS-04, PS-05, PS-06, PS-08, PS-09, AD-02, AD-13, AD-14, AD-15, AD-18 |
| **Trust Boundaries** | **CAP-12 and CAP-14 are SEPARATE SUBSYSTEMS with distinct owners, workflows, data, permissions, audit** (PO-12). Shared AD-12 is technical boundary only. |
| **Tenant Requirements** | All SIEM/hunt data tenant-scoped; hunt queries authorized per tenant; no cross-tenant hunt |
| **Failure Modes** | Normalization failure → quarantine; detection error → `skipped_on_error`; hunt query timeout → partial results; feedback loss → resubmit |
| **Security Controls** | XC-01 (tenant isolation at all planes), XC-07 (SOD for alert transitions), XC-05 (AI grounding for investigations) |
| **Operational Requirements** | Ingestion EPS capacity; alert triage SLA; hunt workspace performance; detection content pinning discipline |
| **Implementation Status** | **PARTIALLY IMPLEMENTED** — Event ingestion, canonical events, deterministic detection, alerts, findings, outbox, replay exist. Full SIEM operations, hunting product, async detection path **NOT ESTABLISHED**. |
| **Future Extraction Criteria** | If SIEM and Hunting require independent scaling, deployment, or team ownership (ADR required). Current design: modular monolith with clear module boundaries. |

### AD-13: Detection Engineering and UEBA (CAP-13; STR-02; STR-03 content)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Detection content authoring/test/promotion, UEBA feature/baseline governance — separate content/semantics owner from CAP-12 runtime |
| **Responsibilities** | Rule catalog; positive/negative fixtures; review/promotion; versioned immutable artifacts; UEBA feature registry; baseline computation; anomaly/drift review |
| **Capabilities** | Content lifecycle (draft → review → promoted → pinned → deprecated); fixture testing; UEBA feature governance; quality feedback from AD-12 |
| **Inputs** | Analyst/content author input; AD-12 evaluation feedback (async); threat intel (AD-14); asset/entity context (AD-02) |
| **Outputs** | Immutable detection content artifacts; UEBA feature definitions; baseline models; promotion decisions |
| **Owned Data** | Rule catalog (versions, fixtures, metadata); UEBA feature registry; baseline models; promotion history |
| **APIs/Events** | `POST /detections/rules`, `POST /detections/rules/{id}/promote`, `GET /detections/rules`, `POST /ueba/features`, `GET /ueba/baselines`; emits `detection.content.published`, `detection.content.pinned`, `ueba.baseline.updated` |
| **Dependencies** | PS-01, PS-04, PS-05, PS-06, PS-08, PS-09, AD-02, AD-05, AD-12, AD-14 |
| **Trust Boundaries** | Content artifacts immutable once promoted; AD-12 pins exact versions; AD-13 receives async feedback only; PO-14 governs UEBA workforce analytics |
| **Tenant Requirements** | Content promotion per tenant (or global with tenant opt-in); UEBA baselines per tenant; no cross-tenant baseline sharing |
| **Failure Modes** | Fixture failure → promotion blocked; baseline drift → review queue; feedback processing error → retry |
| **Security Controls** | XC-01, XC-02 (UEBA privacy), XC-05 (AI grounding), XC-07 |
| **Operational Requirements** | Content review SLA; fixture coverage; baseline freshness; promotion audit trail |
| **Implementation Status** | **PARTIALLY IMPLEMENTED** — Deterministic rule engine (`backend/detections/engine.py`, `rules.py`), rule catalog API (`backend/detections/api.py`). Content governance, UEBA, promotion workflow **NOT ESTABLISHED**. |
| **Future Extraction Criteria** | If detection engineering requires independent content platform or separate team |

### AD-14: Threat Intelligence (CAP-15)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Intelligence sources, licensing, confidence; indicator lifecycle and enrichment — separate from malware analysis (AD-16) |
| **Responsibilities** | Source terms/feed ingest/version; source confidence; indicator normalization; expiry/revocation; sightings; enrichment contracts |
| **Capabilities** | Multi-source feed management; licensing compliance; indicator lifecycle; enrichment API; confidence scoring |
| **Inputs** | Commercial/open feeds; ISAC/ISAO; AD-16 reviewed outputs; AD-12 sightings |
| **Outputs** | Enriched indicators; enrichment API responses; sighting correlations |
| **Owned Data** | Source configs; feed versions; indicator records; confidence scores; licensing metadata |
| **APIs/Events** | `POST /intel/sources`, `POST /intel/indicators`, `GET /intel/enrich`, `POST /intel/sightings`; emits `intel.indicator.published`, `intel.enrichment.updated` |
| **Dependencies** | PS-01, PS-03, PS-04, PS-05, PS-08, AD-12, AD-13, AD-16 |
| **Trust Boundaries** | **SEPARATE from AD-16 (Malware Research)** — distinct trust/safety requirements (PO-12, H-05). Intelligence lifecycle ≠ malware execution. |
| **Tenant Requirements** | Indicator data per tenant; licensing per tenant; enrichment scoped to tenant |
| **Failure Modes** | Feed failure → gap alert; licensing expiry → feed suspension; enrichment timeout → cached response |
| **Security Controls** | XC-01, XC-07 |
| **Operational Requirements** | Feed health monitoring; indicator freshness; licensing compliance; enrichment latency |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** |
| **Future Extraction Criteria** | If threat intelligence becomes a standalone TIP product |

### AD-15: Digital Forensics and Incident Response (CAP-16)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Incident/case lifecycle, forensic evidence and custody |
| **Responsibilities** | Criteria and state; case links; assignment/tasks; acquisition references; custody transfers; export/legal hold |
| **Capabilities** | Case creation from eligible signals; justified transitions; evidence custody; scoped export; legal hold |
| **Inputs** | Eligible signals from AD-12, AD-13, AD-14, AD-16, AD-17; analyst escalation; evidence references |
| **Outputs** | Cases/incidents; task assignments; custody records; export packages |
| **Owned Data** | Case records; state transitions; task assignments; evidence custody logs; export/hold records |
| **APIs/Events** | `POST /dfir/cases`, `GET /dfir/cases`, `POST /dfir/cases/{id}/transition`, `POST /dfir/evidence`, `POST /dfir/export`; emits `dfir.case.created`, `dfir.case.transitioned`, `dfir.evidence.acquired`, `dfir.export.authorized` |
| **Dependencies** | PS-01, PS-04, PS-06, PS-07, PS-08, PS-11, AD-02, AD-12, AD-13, AD-14, AD-16, AD-18 |
| **Trust Boundaries** | Case data per tenant; evidence custody immutable; export requires authorization; PO-06 governs evidence lifecycle |
| **Tenant Requirements** | All DFIR data tenant-scoped; custody chain per tenant |
| **Failure Modes** | Evidence integrity failure → alert; custody gap → investigation; export denial → audit |
| **Security Controls** | XC-01, XC-07 (SOD for case transitions), PO-06 (evidence authority) |
| **Operational Requirements** | Case triage SLA; custody chain verification; export audit; hold/release tracking |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** — Audit/evidence primitives exist; DFIR service **NOT ESTABLISHED** |
| **Future Extraction Criteria** | If DFIR becomes a standalone case management product |

### AD-16: Malware Research and Analysis (CAP-17)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Controlled artifact intake, isolated analysis, reviewed outputs — isolated analysis boundary |
| **Responsibilities** | Artifact identity/hash/provenance/quarantine; sandbox profile; containment/egress; report review |
| **Capabilities** | Artifact acceptance; isolated execution; reviewed report/indicator publication |
| **Inputs** | Authorized artifact submissions; CAP-12/15 signals; external shares |
| **Outputs** | Reviewed analysis reports; vetted indicators for AD-14 |
| **Owned Data** | Artifact metadata; sandbox profiles; analysis reports; review records |
| **APIs/Events** | `POST /malware/artifacts`, `GET /malware/analyses`, `POST /malware/reports`; emits `malware.artifact.accepted`, `malware.report.published` |
| **Dependencies** | PS-01, PS-04, PS-08, PS-11, PS-12, AD-06, AD-12, AD-15 |
| **Trust Boundaries** | **ISOLATED ANALYSIS BOUNDARY** — no sample egress; only reviewed outputs cross boundary (PO-12, H-05). Separate from AD-14. |
| **Tenant Requirements** | Artifact handling per tenant; analysis isolation per tenant; no cross-tenant sample sharing |
| **Failure Modes** | Sandbox escape → containment alert; analysis timeout → partial report; review rejection → re-analysis |
| **Security Controls** | XC-01, XC-06 (OT/safety), XC-07, XC-04 (crypto for artifact integrity) |
| **Operational Requirements** | Sandbox health; analysis turnaround; review SLA; artifact retention |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** — No sandbox established |
| **Future Extraction Criteria** | If malware research requires dedicated isolated infrastructure (likely separate deployment) |

### AD-17: Fraud, Insider Threat and Security Abuse (CAP-18)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Purpose-limited sensitive signals, human-led abuse investigation/adjudication |
| **Responsibilities** | Purpose/eligibility; source access; access review; triage; reviewer decision; correction/appeal |
| **Capabilities** | Sensitive signal governance; human adjudication workflow; correction/appeal process |
| **Inputs** | Purpose-approved signals (HR, finance, etc.); AD-05 identity context; AD-13 UEBA (if PO-14 approved); AD-12 alerts |
| **Outputs** | Adjudication decisions; correction records; appeal outcomes |
| **Owned Data** | Signal eligibility records; access reviews; investigation notes; adjudication records; appeals |
| **APIs/Events** | `POST /fraud/signals`, `GET /fraud/investigations`, `POST /fraud/adjudications`, `POST /fraud/appeals`; emits `fraud.signal.accepted`, `fraud.adjudication.recorded` |
| **Dependencies** | PS-01, PS-06, PS-08, AD-05, AD-11, AD-12, AD-13 |
| **Trust Boundaries** | **HEIGHTENED INDIVIDUAL-IMPACT CONTROLS** — PO-14 required before sensitive collection. Separate permissions, audit, workflow. |
| **Tenant Requirements** | All fraud/insider data tenant-scoped; purpose enforcement; no cross-tenant |
| **Failure Modes** | Signal rejection → audit; adjudication timeout → escalation; appeal → re-review |
| **Security Controls** | XC-01, XC-02 (privacy), XC-07, PO-14 (purpose limitation, review, correction, appeal) |
| **Operational Requirements** | Access review cadence; adjudication SLA; appeal process; signal purpose audit |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** |
| **Future Extraction Criteria** | If fraud/insider becomes a standalone product with distinct compliance requirements |

### AD-18: Security Orchestration and Automated Response (CAP-19)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Approved playbooks/actions, execution and reconciliation — action approval/execution distinct from detection and AI |
| **Responsibilities** | Versioned playbooks; simulation; approver policy; action broker; idempotency/rollback; execution ledger |
| **Capabilities** | Playbook governance; approval workflow; action execution; reconciliation; rollback |
| **Inputs** | Approved requests from AD-12, AD-15, AD-17; PS-06 approval receipts; integration credentials (PS-03) |
| **Outputs** | Execution results; reconciliation evidence; rollback records |
| **Owned Data** | Playbook catalog; approval policies; execution ledger; reconciliation records |
| **APIs/Events** | `POST /soar/playbooks`, `POST /soar/actions`, `GET /soar/executions`, `POST /soar/reconcile`; emits `soar.action.requested`, `soar.action.executed`, `soar.action.reconciled` |
| **Dependencies** | PS-01, PS-03, PS-06, PS-08, PS-11, PS-12, AD-12, AD-15, AD-17 |
| **Trust Boundaries** | Action credentials isolated per integration; execution requires PS-06 approval; AD-18 owns action semantics |
| **Tenant Requirements** | Playbooks/actions per tenant; credentials per tenant; execution ledger per tenant |
| **Failure Modes** | Action timeout → safe retry (idempotent); reconciliation mismatch → alert; rollback failure → manual intervention |
| **Security Controls** | XC-01, XC-05 (AI never authorizes), XC-06 (OT safety), XC-07 (SOD for approvals) |
| **Operational Requirements** | Playbook simulation coverage; execution success rates; reconciliation completeness; credential rotation |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** — No SOAR/action execution service |
| **Future Extraction Criteria** | If SOAR becomes a standalone automation platform with independent scaling |

### AD-19: OT, IoT and Critical Infrastructure Security (CAP-20)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Passive discovery, safety-aware monitoring, coordination |
| **Responsibilities** | Protocol-aware sensors; zones/conduits; asset confidence; safety constraints; maintenance windows; action authorization |
| **Capabilities** | Passive protocol parsing; zone mapping; safety-aware monitoring; site-authorized actions |
| **Inputs** | OT sensors (PS-03); asset context (AD-02); network topology (AD-07); site safety systems |
| **Outputs** | Passive observations; monitored findings; action authorizations |
| **Owned Data** | Sensor configs; zone maps; observation records; safety constraints; action authorizations |
| **APIs/Events** | `POST /ot/sensors`, `GET /ot/zones`, `GET /ot/observations`, `POST /ot/actions`; emits `ot.observation.recorded`, `ot.action.authorized` |
| **Dependencies** | PS-01, PS-03, PS-04, PS-06, PS-08, AD-02, AD-07, AD-12, AD-15, AD-18 |
| **Trust Boundaries** | **SAFETY BOUNDARY EXPLICIT** — passive-by-default; disruptive action requires site approval (XC-06). |
| **Tenant Requirements** | OT data per tenant; safety constraints per deployment |
| **Failure Modes** | Sensor failure → coverage gap; safety constraint violation → action block; site approval timeout → escalation |
| **Security Controls** | XC-01, XC-06 (safety), XC-07 |
| **Operational Requirements** | Sensor health; zone accuracy; safety constraint currency; action authorization audit |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** |
| **Future Extraction Criteria** | If OT security requires specialized protocol handling or safety-certified deployment |

### AD-20: Business Continuity and Cyber Resilience (CAP-21)

| Aspect | Definition |
|--------|------------|
| **Purpose** | Business continuity/dependency planning, exercise/recovery learning — distinct from PS-11 platform DR |
| **Responsibilities** | Business service map; owner; RTO/RPO; exercise; restore evidence; corrective action |
| **Capabilities** | Dependency mapping; objective versioning; exercise orchestration; learning tracking |
| **Inputs** | Business service owners; AD-02 asset context; AD-15 incidents; PS-11 platform DR results |
| **Outputs** | Dependency maps; RTO/RPO records; exercise results; corrective actions |
| **Owned Data** | Service maps; RTO/RPO versions; exercise records; corrective action tracking |
| **APIs/Events** | `POST /bcp/services`, `POST /bcp/exercises`, `GET /bcp/reports`; emits `bcp.exercise.completed`, `bcp.corrective.action` |
| **Dependencies** | PS-01, PS-08, PS-11, AD-02, AD-03, AD-15, AD-18, AD-19 |
| **Trust Boundaries** | Customer continuity plans per tenant; PS-11 platform DR is separate responsibility |
| **Tenant Requirements** | All BCP data tenant-scoped |
| **Failure Modes** | Exercise failure → corrective action; dependency gap → map update; RTO breach → review |
| **Security Controls** | XC-01, XC-07 |
| **Operational Requirements** | Exercise cadence; corrective action closure; map currency |
| **Implementation Status** | **DESIGNED, NOT IMPLEMENTED** |
| **Future Extraction Criteria** | If BCP becomes a standalone resilience planning product |

---

## 3. Shared Platform Services (L1-S Branch)

| Service | Responsibility | Current Implementation | Ownership Boundary |
|---------|----------------|------------------------|-------------------|
| **PS-01 Identity and Authorization** | Principal, tenant membership, permission/policy enforcement contracts | `backend/identity/auth.py` — OIDC/JWKS, tenant-scoped principal, RBAC grants | Does NOT own customer identity-risk analytics (CAP-05/AD-05) |
| **PS-02 Asset/Entity Context** | Shared APIs/read models, tenant-scoped context contract | `backend/assets/repository.py` (partial) | AD-02 owns authoritative assertions; PS-02 is read-only context |
| **PS-03 Connector/Workload Control Plane** | Workload/source registration, binding, health, credential refs | `backend/events/workloads.py`, `backend/events/api.py` (collector auth) | Domain owns source semantics; PS-12 owns crypto ops |
| **PS-04 Event/Evidence Ingestion Plane** | Canonical event acceptance, evidence refs, durable handoff, replay | `backend/events/service.py`, `backend/events/handoff.py`, `backend/events/storage.py` | Search is projection; raw evidence lifecycle subject to PO decision |
| **PS-05 Search/Analytics Projections** | Query/index contracts, tenant filtering, rebuild/reconciliation | `backend/events/storage.py` (OpenSearch adapter) | Never authoritative domain record or durable evidence archive |
| **PS-06 Policy/Approval Enforcement** | Shared decision/approval enforcement and decision receipts | Permission gates exist; generic approval workflow **NOT ESTABLISHED** | Domain owner defines action semantics; policy failure denies protected action |
| **PS-07 Generic Workflow Primitives** | Reusable task/assignment/reminder primitives | **NOT ESTABLISHED** | Does not own case/finding/alert/incident/action lifecycle |
| **PS-08 Audit and Provenance** | Append-only action/provenance contracts and verification/anchor receipts | `backend/audit/service.py`, `backend/events/audit.py`, migration triggers | Does not own case/evidence business state; external anchoring separate |
| **PS-09 AI/Model Governance** | Optional provider/model policy, evaluation, output controls | `backend/ai/` (gateway, bounded endpoint) | Advisory only; no authorization or action execution |
| **PS-10 API/UI/Reporting Edge** | Common API conventions, tenant-aware UI, exports, notifications | FastAPI endpoints exist; frontend demo only | Domain owners retain business semantics and report correctness |
| **PS-11 Platform Operations/Resilience** | Secure builds/releases, telemetry, capacity, backup/restore, platform DR | Health routes exist; IaC, observability, tested backup/restore **NOT ESTABLISHED** | Does not own customer continuity plans (CAP-21/AD-20) |
| **PS-12 Cryptographic/Key Services** | Profile/key lifecycle, verification, key evidence interfaces | `backend/events/service.py` (Ed25519 verify), `backend/events/workloads.py` | No custom crypto; algorithm policy follows approved security policy |

---

## 4. Cross-Cutting Controls (L1-X Branch)

| Control | Accountable Owner | Required Effect |
|---------|-------------------|-----------------|
| **XC-01 Tenant Isolation** | PS-01 + every resource-owning domain | Tenant context authenticated and enforced at route/service/repository/persistence and async boundaries |
| **XC-02 Privacy/Data Minimization** | CAP-11/AD-11 with affected domain owners | Purpose limitation, review, correction, retention for sensitive person-related data |
| **XC-03 Internal Product Security (IPSA)** | IPSA; PS-11 implements platform release/ops | Internal threat modeling, secure SDLC, vuln intake/disclosure, release assurance — SEPARATE from customer AD-03 |
| **XC-04 Cryptographic Policy** | PS-12 | Approved profiles, no downgrade, key lifecycle, historical verification |
| **XC-05 AI Safety/Evidence Grounding** | PS-09 with consuming domain owner | No unsupported conclusions or action authority; trace model, evidence, human disposition |
| **XC-06 OT/Critical System Safety** | CAP-20/AD-19 and CAP-19/AD-18 | Passive-by-default collection; safety authorization before disruptive actions |
| **XC-07 Auditability/Separation of Duties** | PS-08 and PS-06 | Sensitive mutations attributable, reviewable, policy-gated |

---

## 5. Infrastructure and Deployment (L1-O Branch)

| Operational Capability | Primary Owner | Focus |
|------------------------|---------------|-------|
| **OP-01 Deployment Cells** | PS-11 | SaaS, dedicated, customer-hosted, disconnected profiles |
| **OP-02 Data Locality** | PS-11 with data owners | Placement/replication for DB, broker, search, object, logs, AI, support |
| **OP-03 Observability/Incident Ops** | PS-11 | SLOs, telemetry, alert routes, operator access |
| **OP-04 Backup/Restore/DR** | PS-11 | Backup isolation, restore validation, RPO/RTO |
| **OP-05 Supply Chain/Release** | PS-11 / XC-03 | Build provenance, dependency risk, signing, release approvals |
| **OP-06 Capacity/Quotas/Cost** | PS-11 with product/commercial | Tenant budgets, noisy-neighbor controls, metering |
| **OP-07 Support/Privileged Access** | PS-01/08/11 | JIT access, break-glass, customer support process |

---

## 6. Duplicate Ownership Prevention

| Data/Capability | Authoritative Owner | Read Contract Provider | Consumers |
|-----------------|---------------------|------------------------|-----------|
| Asset/Entity Truth | AD-02 | PS-02 | AD-04, AD-05, AD-06, AD-07, AD-08, AD-09, AD-10, AD-12, AD-13, AD-14, AD-15, AD-16, AD-17, AD-18, AD-19 |
| Tenant/Principal/AuthZ | PS-01 | PS-01 (self) | All domains |
| Event Acceptance | PS-04 | PS-04 | AD-12, AD-13, AD-14, AD-15 |
| Detection Content | AD-13 | AD-13 (versioned artifacts) | AD-12 (pins versions) |
| Audit/Provenance | PS-08 | PS-08 | All domains |
| Keys/Crypto | PS-12 | PS-12 | All domains |
| AI Model Policy | PS-09 | PS-09 | AD-12, AD-13, AD-14, AD-15, AD-17 |

**Rule:** No domain creates a competing authoritative record. Consumers use read contracts or versioned artifacts.

---

## 7. Service Dependencies (Directed, Per Revised Domain Dependency Matrix)

```mermaid
flowchart TD
    PS01[PS-01 AuthZ] --> PS02
    PS01 --> PS03
    PS01 --> PS04
    PS01 --> PS05
    PS01 --> PS06
    PS01 --> PS08
    PS01 --> PS09
    PS01 --> PS10
    PS01 --> PS11
    PS01 --> PS12
    PS01 --> AD01
    PS01 --> AD02
    PS01 --> AD03
    PS01 --> AD04
    PS01 --> AD05
    PS01 --> AD06
    PS01 --> AD07
    PS01 --> AD08
    PS01 --> AD09
    PS01 --> AD10
    PS01 --> AD11
    PS01 --> AD12
    PS01 --> AD13
    PS01 --> AD14
    PS01 --> AD15
    PS01 --> AD16
    PS01 --> AD17
    PS01 --> AD18
    PS01 --> AD19
    PS01 --> AD20
    
    PS03 --> PS04
    PS04 --> AD12
    PS04 --> PS05
    AD13 -. async .-> AD12
    AD12 -. async .-> AD13
    AD02 --> PS02
    PS02 --> AD12
    AD12 --> AD15
    AD15 --> AD18
    AD14 --> AD12
    AD14 --> AD13
    AD16 -. reviewed output .-> AD14
    AD18 --> PS06
    PS06 --> AD18
    PS08 --> ALL
    PS12 --> ALL
    PS09 --> AD12
```

**Key:** Solid = mandatory control/data dependency; Dashed = async handoff; Dotted = optional integration.

---

## 8. Future Extraction Criteria (When to Split a Module)

A domain module may be extracted into a separately deployed service **only when** an ADR documents:

1. **Measured need:** Quantitative evidence (CPU, memory, I/O, latency, throughput) that in-process calls are a bottleneck
2. **Isolation requirement:** Security, regulatory, or tenant-isolation requirement that cannot be satisfied in-process
3. **Availability requirement:** Independent failure domain needed (e.g., detection engine failure must not block ingestion)
4. **Team ownership:** Distinct team with independent release cadence
5. **Deployment requirement:** Customer-hosted or air-gapped profile requires physical separation

**Default:** Retain modular monolith. Current architecture: FastAPI composes domain routers calling Python services in-process.

---

## 9. Implementation Status Summary

| Domain | Status | Key Gaps |
|--------|--------|----------|
| AD-01 GRC | Designed | No implementation |
| AD-02 Asset | Partial | Entity resolution, exposure graph missing |
| AD-03 Customer Assurance | Designed | No implementation; separate from IPSA |
| AD-04 Vuln | Designed | No implementation |
| AD-05 Identity Security | Partial (PS-01 only) | Customer identity domain missing |
| AD-06 Endpoint | Designed | No implementation |
| AD-07 Network | Designed | No implementation |
| AD-08 Cloud | Designed | No implementation |
| AD-09 AppSec | Designed | No implementation |
| AD-10 Email/Web | Designed | No implementation |
| AD-11 Data Privacy | Designed | No implementation |
| AD-12 SIEM/SOC | Partial | Ingestion, detection, alerts, findings exist; full SOC ops, hunting missing |
| AD-13 Detection Eng | Partial | Rule engine, API exist; content governance, UEBA missing |
| AD-14 Threat Intel | Designed | No implementation |
| AD-15 DFIR | Designed | No implementation |
| AD-16 Malware | Designed | No implementation; no sandbox |
| AD-17 Fraud/Insider | Designed | No implementation |
| AD-18 SOAR | Designed | No implementation |
| AD-19 OT/IoT | Designed | No implementation |
| AD-20 BCP | Designed | No implementation |

---

## 10. References

- [Architecture Baseline v1.0](../final-architecture-approval.md)
- [Canonical Capability Registry](../canonical-capability-registry.md)
- [Revised Product Hierarchy](../revised-product-hierarchy-candidate.md)
- [Revised Capability Traceability](../revised-capability-traceability.md)
- [Revised Domain Dependency Matrix](../revised-domain-dependency-matrix.md)
- [Master Hierarchy Reconciliation](../master-hierarchy-reconciliation.md)
- [Overall Technical Architecture Blueprint](../phase-2/overall-technical-architecture.md) — §4, §5, §6
- [Product Owner Decision Register](../product-owner-decision-register.md) — PO-12, PO-15