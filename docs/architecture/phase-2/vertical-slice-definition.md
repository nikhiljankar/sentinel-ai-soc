# SENTINEL AI — Phase 2.2: First Customer Workflow and Vertical Slice Definition

**Phase:** 2.2.1 — Vertical Slice Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Defines the Enterprise SOC Operations vertical slice as the first end-to-end customer workflow. Specifies how this slice can be implemented without claiming the entire platform is operational.

---

## 1. Target Customer and Initial Use Case

| Aspect | Definition |
|--------|------------|
| **Target customer** | Enterprise organization operating an internal Security Operations Center (SOC) |
| **Persona** | Tier-1/Tier-2 security analysts, SOC lead, incident commander |
| **Initial use case** | Detect, investigate, and respond to a credential-theft and lateral-movement attack chain against cloud and on-premises identities |
| **Event sources in scope** | Cloud identity provider (IdP) logs, endpoint detection telemetry, network authentication logs |
| **Out of scope for first slice** | Email/web security, vulnerability management, malware analysis, OT/IoT, fraud/insider threat, GRC, business continuity |

**Rationale:** Credential theft and lateral movement is a high-prevalence, well-understood attack pattern with clear detection signatures, investigation playbooks, and measurable response actions. It exercises the core event→detection→alert→investigation→incident→response flow without requiring every approved domain.

---

## 2. Customer and SOC Actors

| Actor | Role | Responsibilities in this slice |
|-------|------|-------------------------------|
| **Tier-1 Analyst** | Triage and initial investigation | Acknowledge alerts, run AI-assisted investigation, classify as benign/suspicious/critical, escalate or request closure confirmation |
| **Tier-2 Analyst / SOC Lead** | Deep investigation and incident management | Own incident lifecycle, coordinate evidence collection, authorize response actions, communicate with stakeholders |
| **Incident Commander** | High-severity incident authority | Approve containment/remediation actions, declare incident closure, post-incident review |
| **Tenant Administrator** | Platform configuration | Onboard event sources, manage workload credentials, configure detection content, manage RBAC |
| **AI Assistant (PS-09)** | Evidence-grounded investigation aid | Summarize evidence, map to MITRE ATT&CK, propose findings with confidence, flag gaps — never authorize action |

---

## 3. User Journeys

### 3.1 Journey: Alert Triage and AI Investigation

```mermaid
sequenceDiagram
    participant Analyst as Tier-1 Analyst
    participant UI as SENTINEL UI
    participant API as FastAPI (AD-12/PS-01)
    participant Detect as Detection Engine (AD-13)
    participant AIG as AI Gateway (PS-09)
    participant Evidence as Event/Raw Evidence Store

    Analyst->>UI: Opens alert queue (filtered: new, high/critical)
    UI->>API: GET /alerts?status=new&severity=high,critical
    API-->>UI: Alert list with evidence refs
    Analyst->>UI: Selects alert → requests AI investigation
    UI->>API: POST /investigations {alert_id, evidence_scope}
    API->>Detect: Retrieve alert rationale + linked findings
    API->>Evidence: Fetch canonical events + raw payloads
    API->>AIG: Request investigation (evidence, alert context, tenant policy)
    AIG-->>API: Structured findings + confidence + gaps + MITRE mapping
    API->>UI: Return investigation record
    UI-->>Analyst: Display findings, evidence timeline, recommendations
```

**Acceptance criteria:**
- Analyst sees alert with rule rationale, evidence references, and source context within 2 seconds (P95)
- AI investigation completes within 30 seconds for typical evidence scope
- Investigation output includes: alert/event refs, timeline, affected assets/identities/IPs, evidence examined, behavioral comparisons, threat intel context (if available), MITRE ATT&CK mapping, findings with confidence, missing/conflicting evidence, recommendations
- Every investigation step is audited (PS-08)

### 3.2 Journey: Analyst Confirmation and Escalation

```mermaid
sequenceDiagram
    participant Analyst as Tier-1 Analyst
    participant UI as SENTINEL UI
    participant API as FastAPI
    participant Audit as PS-08 Audit

    Analyst->>UI: Reviews AI findings → selects disposition
    alt Known benign
        Analyst->>UI: Request closure with confirmation
        UI->>API: POST /alerts/{id}/transition {to: acknowledged, reason: "benign_confirmed", confirmation: true}
        API->>Audit: Record transition + analyst decision
        API-->>UI: Alert acknowledged, closure pending Tier-2 review
    else Suspicious / Critical / Unknown / Conflicting
        Analyst->>UI: Escalate to incident
        UI->>API: POST /incidents {alert_ids, severity, summary}
        API->>Audit: Record incident creation + escalation rationale
        API-->>UI: Incident created, assigned to Tier-2 queue
    end
```

**Key rule:** AI **must not** classify activity as safe solely because similar activity was previously observed. "Known benign" disposition requires explicit analyst confirmation with documented rationale.

### 3.3 Journey: Incident Management and Authorized Response

```mermaid
sequenceDiagram
    participant Lead as Tier-2 Analyst / Incident Commander
    participant UI as SENTINEL UI
    participant API as FastAPI
    participant AD18 as AD-18 SOAR
    participant Policy as PS-06 Approval
    participant Audit as PS-08

    Lead->>UI: Opens incident → reviews evidence → requests containment
    UI->>API: POST /response-actions {incident_id, action: "disable_identity", target, justification}
    API->>Policy: Evaluate approval policy (requires independent approver)
    Policy-->>API: Approval required: incident_commander role
    Lead->>UI: Requests approval from Incident Commander
    Commander->>UI: Reviews → Approves
    UI->>API: POST /approvals/{id}/approve
    API->>AD18: Execute action (idempotent, with rollback plan)
    AD18-->>API: Execution result + reconciliation evidence
    API->>Audit: Record action execution + outcome
    API-->>UI: Action completed, incident updated
```

---

## 4. Event-to-Alert-to-Incident Lifecycle

| Stage | Owner | Trigger | Output | Audit |
|-------|-------|---------|--------|-------|
| **Event ingestion** | PS-04 / AD-12 | Collector HTTP v1 POST | Raw evidence + canonical event + outbox entry | `event.ingested` |
| **Detection evaluation** | AD-13 (content) / AD-12 (runtime) | Event accepted (sync in v1, async via outbox in target) | Zero or more rule matches | `detection.evaluated` |
| **Alert creation** | AD-12 | Rule match + deduplication | `detection_alerts` row (status=new) | `detection.alert.created` |
| **Finding creation** | AD-12 / AD-13 | Per rule match | `findings` row (type=detection, status=new) | `finding.created` |
| **Alert triage** | Tier-1 Analyst (CAP-12) | Analyst acknowledges | Alert status=acknowledged | `alert.acknowledged` |
| **AI investigation** | PS-09 (advisory) | Analyst requests | Investigation record (findings, confidence, gaps) | `investigation.completed` |
| **Disposition** | Tier-1 Analyst | Analyst decides | Benign closure request OR incident escalation | `alert.disposition` |
| **Incident creation** | AD-15 (CAP-16) | Escalation from alert | `cases`/`incidents` row (AD-15 owned) | `incident.created` |
| **Response authorization** | PS-06 / AD-18 | Containment/remediation request | Approval record (independent approver) | `response.approved` |
| **Response execution** | AD-18 | Approved action | Execution ledger + reconciliation | `response.executed` |
| **Incident closure** | Incident Commander | All actions verified | Incident status=closed | `incident.closed` |

---

## 5. AI Investigation Workflow

### 5.1 Inputs (Evidence-Grounded)

| Input | Source | Required |
|-------|--------|----------|
| Alert rationale & matched clauses | `detection_alerts.rationale_json` | Yes |
| Linked findings | `detection_alert_findings` → `findings` | Yes |
| Canonical events (normalized) | `security_events` (record_kind=normalized) | Yes |
| Raw event payloads | `raw_event_payloads` via evidence refs | Yes |
| Asset/entity context | AD-02 (PS-02 read contract) | When available |
| Threat intelligence enrichment | AD-14 (if integrated) | Optional |
| MITRE ATT&CK mapping | AD-13 rule metadata | When defined in rule |

### 5.2 Investigation Steps (Deterministic Pipeline)

```mermaid
flowchart TD
    A[Receive investigation request] --> B{Validate evidence scope\nand tenant policy}
    B -->|Denied| C[Return authorization error\naudit: investigation.denied]
    B -->|Allowed| D[Retrieve all evidence\nrefs from alert/findings]
    D --> E[Fetch canonical events\n+ raw payloads]
    E --> F[Enrich with asset/entity\ncontext (AD-02/PS-02)]
    F --> G[Query threat intel\n(AD-14 if available)]
    G --> H[Build investigation\ntimeline]
    H --> I[Behavioral comparison\nagainst baselines]
    I --> J[MITRE ATT&CK mapping\nfrom rule metadata]
    J --> K[Assess confidence\n& identify gaps]
    K --> L[Generate structured\nfindings + recommendations]
    L --> M[Persist investigation\nrecord + audit]
```

### 5.3 Output: Structured Investigation Record

```json
{
  "investigation_id": "inv_...",
  "alert_id": "alr_...",
  "tenant_id": "tnt_...",
  "status": "completed",
  "requested_by": "user_...",
  "completed_at": "2026-12-06T10:30:00Z",
  "evidence_scope": {
    "event_ids": ["evt_...", "evt_..."],
    "finding_ids": ["fnd_...", "fnd_..."],
    "raw_evidence_refs": ["evd_...", "evd_..."]
  },
  "timeline": [
    {"time": "2026-12-06T10:00:00Z", "event": "evt_...", "description": "Initial credential use from new IP"}
  ],
  "affected_entities": {
    "assets": ["ast_..."],
    "identities": ["idn_..."],
    "ips": ["203.0.113.42"]
  },
  "evidence_examined": [
    {"ref": "evt_...", "type": "canonical_event", "relevance": "primary"},
    {"ref": "evd_...", "type": "raw_payload", "relevance": "supporting"}
  ],
  "behavioral_comparisons": [
    {"baseline": "user_signin_pattern", "deviation": "new_country_new_asn", "confidence": 0.87}
  ],
  "threat_intel_context": [
    {"indicator": "203.0.113.42", "source": "AD-14 feed X", "confidence": "high", "tags": ["credential_theft"]}
  ],
  "mitre_attack_mapping": [
    {"tactic": "Initial Access", "technique": "T1078 Valid Accounts", "confidence": 0.92}
  ],
  "findings": [
    {"finding": "Credential use from previously unseen geographic location and ASN", "confidence": 0.89, "supporting_evidence": ["evt_..."], "conflicting_evidence": []}
  ],
  "missing_evidence": ["No endpoint telemetry for target host"],
  "conflicting_evidence": [],
  "recommendations": [
    {"action": "escalate_to_incident", "priority": "high", "rationale": "High-confidence credential theft indicator"}
  ],
  "ai_model": "provider/model@v1.2.3",
  "ai_confidence_overall": 0.85,
  "human_disposition_required": true
}
```

### 5.4 AI Authorization Boundaries (Enforced by PS-09)

| AI Capability | Authorized | Not Authorized |
|---------------|------------|----------------|
| Summarize evidence | ✅ | — |
| Map to MITRE ATT&CK | ✅ | — |
| Propose findings with confidence | ✅ | — |
| Flag missing/conflicting evidence | ✅ | — |
| Recommend disposition (benign/suspicious/critical) | ✅ | — |
| Confirm maliciousness independently | ❌ | Must not |
| Authorize response actions | ❌ | PS-06 + human approval required |
| Execute containment/remediation | ❌ | AD-18 only, after approval |
| Suppress alerts or delete evidence | ❌ | Never |
| Modify tenant configuration | ❌ | Never |

---

## 6. Analyst Confirmation and Escalation Rules

| AI Recommendation | Required Analyst Action | Escalation Path |
|-------------------|------------------------|-----------------|
| **Known benign** (high confidence, no gaps) | Explicit confirmation with rationale; Tier-2 review within 24h | If Tier-2 disagrees → reopen as suspicious |
| **Suspicious** (evidence suggests threat, gaps exist) | Must escalate to incident | Auto-create incident, assign Tier-2 |
| **Critical** (active compromise indicators) | Immediate escalation, notify Incident Commander | Auto-create critical incident, page on-call |
| **Unknown / Inconclusive** (insufficient evidence) | Escalate for deeper investigation | Assign Tier-2, request additional telemetry |
| **Conflicting evidence** (indicators point both ways) | Escalate, document conflict | Assign Tier-2, require human adjudication |
| **AI investigation failure** (timeout, provider error, policy denial) | Manual investigation required | Assign Tier-1, flag for manual review |

**Non-negotiable:** AI never silently closes an alert. Every "benign" path requires analyst confirmation. Every other path requires escalation per policy.

---

## 7. Incident Lifecycle (AD-15 / CAP-16 Owned)

| State | Entry Criteria | Exit Criteria | Owner |
|-------|----------------|---------------|-------|
| **open** | Created from eligible signal (alert, finding, hunt result) | Triage complete, severity assigned | Tier-2 Analyst |
| **investigating** | Evidence collection underway | Root cause identified, scope bounded | Tier-2 Analyst |
| **containment** | Authorized containment actions approved | All containment actions executed + reconciled | Incident Commander |
| **eradication** | Authorized remediation actions approved | All remediation actions executed + verified | Incident Commander |
| **recovery** | Systems restored, monitoring enhanced | Verification complete, no recurrence | Tier-2 / IT Ops |
| **closed** | Commander approves closure, lessons recorded | Post-incident review completed | Incident Commander |

**Transitions** are audited append-only records (`case_transitions` equivalent). Every state change requires actor, reason, and timestamp.

---

## 8. Evidence Lifecycle (This Slice)

| Evidence Class | Authority | Persistence | Retention (Policy) | Legal Hold |
|----------------|-----------|-------------|-------------------|------------|
| Raw collector payload | PS-04 | `raw_event_payloads` (relational, dev only) | PO-06 decision required | PO-06 decision required |
| Canonical event (normalized) | AD-12 | `security_events` (record_kind=normalized) | PO-06 decision required | PO-06 decision required |
| Detection rationale | AD-13/AD-12 | `detection_alerts.rationale_json` | PO-06 decision required | PO-06 decision required |
| Findings | AD-12/AD-13 | `findings` table | PO-06 decision required | PO-06 decision required |
| Investigation record | PS-09 | New table (to be designed) | PO-06 decision required | PO-06 decision required |
| Audit events | PS-08 | `audit_events` + `identity_audit_events` | PO-06 decision required | PO-06 decision required |
| Response execution ledger | AD-18 | New table (to be designed) | PO-06 decision required | PO-06 decision required |

**Current gap:** Object/WORM evidence storage, independent tamper-evident anchoring, and product-wide retention/deletion/legal hold are **not implemented** (per Architecture Baseline v1.0 §7). This slice documents the requirement; implementation awaits PO-06/07 and ADR-008/011/012.

---

## 9. Human Approval Boundaries

| Action | Requires Approval | Approver | Policy Enforcement |
|--------|-------------------|----------|-------------------|
| Acknowledge alert | No (Tier-1) | — | PS-01 permission `alerts:manage` |
| Request alert closure (benign) | Yes (Tier-1 confirmation + Tier-2 review) | Tier-2 Analyst | PS-06: dual-actor transition |
| Escalate to incident | No (Tier-1) | — | PS-01 permission `incidents:create` |
| Containment action (e.g., disable identity) | Yes (independent) | Incident Commander | PS-06: approval workflow + AD-18 execution |
| Remediation action (e.g., reset password, block IP) | Yes (independent) | Incident Commander | PS-06: approval workflow + AD-18 execution |
| Incident closure | Yes | Incident Commander | PS-06: approval workflow |
| Detection content promotion | Yes | AD-13 content owner | AD-13 governance process (separate) |

**Key principle:** No sensitive response action executes without an audited, independent human approval recorded in PS-08. AI never appears in the approval chain as an approver.

---

## 10. Failure Scenarios and Required Behavior

| Scenario | Detection Point | Required Behavior | Audit |
|----------|----------------|-------------------|-------|
| Collector signature invalid | Ingestion (PS-04) | Reject 401, no persistence, audit `event.ingestion.denied` | ✅ Implemented |
| Nonce replay detected | Ingestion (PS-04) | Reject 409, audit `event.ingestion.denied` reason=replay | ✅ Implemented |
| Idempotency key conflict (different content) | Ingestion (PS-04) | Reject 409, audit conflict | ✅ Implemented |
| Detection engine error (savepoint) | Sync detection (AD-12) | Rollback detection only, keep event accepted, audit `detection.error`, return `skipped_on_error` | ✅ Implemented |
| Outbox publish failure | Async handoff (target) | Retry with backoff, lease expiry → DLQ, alert on DLQ | 🟡 Partial (outbox exists, publisher not wired) |
| Consumer processing failure | Async consumer (target) | Retry per retry_limit, then DLQ, audit each attempt | 🟡 Partial (handoff repo exists, consumer not wired) |
| AI gateway unavailable | Investigation request | Return 503, audit `investigation.denied` reason=ai_unavailable, allow manual investigation | 🟡 Partial (gateway exists, not wired to investigation flow) |
| AI returns malformed output | Investigation processing | Reject output, audit `investigation.failure` reason=invalid_output, allow manual investigation | 🟡 Design only |
| Approval policy denies action | Response request | Return 403, audit `response.denied` reason=policy_denied | 🟡 PS-06 partial |
| AD-18 execution fails (timeout, external error) | Response execution | Record failure in execution ledger, support retry with idempotency, alert on-call | 🟡 Design only |
| Tenant isolation bypass attempt | Any API/data plane | Fail closed, audit `authorization.denied` | 🟡 Relational only; broker/search/object not verified |

---

## 11. Functional Acceptance Criteria (Vertical Slice)

| ID | Criterion | Verification Method |
|----|-----------|---------------------|
| VS-F-01 | Collector HTTP v1 ingests signed events, persists raw + canonical + outbox in one transaction | Integration test: `test_event_ingestion.py` + contract test |
| VS-F-02 | Deterministic detection evaluates enabled rules against canonical event in ingestion transaction (current) or via outbox consumer (target) | Unit: `test_detection_alerts.py`; Integration: `test_event_pipeline_e2e.py` |
| VS-F-03 | Alert created with deduplication on (tenant, rule, event); finding linked | Integration test |
| VS-F-04 | Analyst can query alerts, view rationale, evidence refs, transition status | API contract test + E2E test |
| VS-F-05 | AI investigation accepts alert+evidence scope, returns structured record with all required fields | Contract test + mocked provider test |
| VS-F-06 | AI investigation output includes: findings with confidence, gaps, MITRE mapping, recommendations | Contract test |
| VS-F-07 | AI never authorizes action; all response actions require PS-06 approval + AD-18 execution | Security test: attempt action without approval → 403 |
| VS-F-08 | "Known benign" disposition requires explicit analyst confirmation; audit records both actors | Integration test |
| VS-F-09 | Suspicious/critical/unknown/conflicting/AI-failure all create incident in AD-15 | Integration test |
| VS-F-10 | Incident lifecycle transitions are audited, append-only, require authorized actor | Integration test |
| VS-F-11 | Response action requires independent approval, executes via AD-18, records reconciliation | Integration test (mocked AD-18) |
| VS-F-12 | All tenant-scoped operations enforce tenant context from authenticated principal | Adversarial test: cross-tenant access → 404/403 |
| VS-F-13 | Event replay verifies raw payload integrity, re-normalizes, no downstream side effects | Unit test: `test_event_ingestion.py::test_replay` |

---

## 12. Security Acceptance Criteria (Vertical Slice)

| ID | Criterion | Verification Method |
|----|-----------|---------------------|
| VS-S-01 | Workload authentication: Ed25519 signature verification on every ingestion request | Unit + contract test |
| VS-S-02 | Human authentication: OIDC/JWKS validation, tenant-scoped principal, RBAC enforcement | Unit + integration test |
| VS-S-03 | Tenant isolation at API layer: principal.tenant_id == route tenant_id enforced on every route | Adversarial test suite |
| VS-S-04 | Tenant isolation at database layer: all queries include tenant_id predicate | Code review + integration test |
| VS-S-05 | Audit append-only: triggers prevent UPDATE/DELETE on `audit_events`, `identity_audit_events`, `detection_alert_transitions`, `finding_transitions`, `event_outbox_history` | Migration test + integration test |
| VS-S-06 | Raw evidence integrity: SHA-256 digest stored, verified on replay | Unit test |
| VS-S-07 | Nonce replay prevention: 10-minute TTL, per-key uniqueness | Unit test |
| VS-S-08 | Idempotency: same (tenant, source, instance, idempotency_key) → same event_id | Integration test |
| VS-S-09 | AI data egress: only explicitly authorized evidence sent to provider; tenant/model allowlist enforced | Code review + config test |
| VS-S-10 | AI output validation: strict schema, no tool/action execution path exposed | Contract test |

---

## 13. Testable Requirements (Traceable to Implementation)

| Req ID | Description | Implementation Status | Evidence |
|--------|-------------|----------------------|----------|
| VR-01 | Collector HTTP v1 ingestion with Ed25519 verification | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:117-149`, `test_collector_http_contract.py` |
| VR-02 | Canonical event schema + normalization | **IMPLEMENTED AND VERIFIED** | `backend/events/canonical.py`, `test_canonical_events.py` |
| VR-03 | Raw evidence persistence (relational) | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:312-317`, migration v4 |
| VR-04 | Idempotency on (tenant, source, instance, key) | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:209-236` |
| VR-05 | Transactional outbox enqueue in ingestion transaction | **IMPLEMENTED AND VERIFIED** | `backend/events/handoff.py:147-180`, `test_outbox.py` |
| VR-06 | Synchronous detection in ingestion transaction (current path) | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:349-353`, `backend/detections/service.py:156-238` |
| VR-07 | Detection alert deduplication (tenant, rule, event) | **IMPLEMENTED AND VERIFIED** | `backend/detections/service.py:111-122`, migration v5 |
| VR-08 | Finding creation + alert linking | **IMPLEMENTED AND VERIFIED** | `backend/findings/service.py`, migration v7/v8 |
| VR-09 | Alert lifecycle transitions (new→acknowledged→resolved) | **IMPLEMENTED AND VERIFIED** | `backend/detections/service.py:335-402` |
| VR-10 | OIDC/JWKS JWT validation with tenant-scoped principal | **IMPLEMENTED AND VERIFIED** | `backend/identity/auth.py:230-421`, `test_identity_alert_lifecycle.py` |
| VR-11 | RBAC permission enforcement on API routes | **IMPLEMENTED AND VERIFIED** | `backend/identity/auth.py:482-499`, `backend/main.py:39-47` |
| VR-12 | Audit append-only triggers | **IMPLEMENTED AND VERIFIED** | Migrations v1, v2, v5, v6, v7, v8, v9, v10 |
| VR-13 | Event replay with integrity verification | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:464-525` |
| VR-14 | AI gateway bounded endpoint + strict output contract | **IMPLEMENTED, NOT FULLY VERIFIED** | `backend/ai/api.py`, `test_ai_gateway.py` (no integration with investigation flow) |
| VR-15 | Async outbox publisher + broker consumer | **DOCUMENTED, NOT IMPLEMENTED** | `backend/events/handoff.py` (repo only), `backend/events/kafka_bus.py` (adapter only) |
| VR-16 | Investigation record persistence | **PROPOSED** | Not implemented |
| VR-17 | Incident/case lifecycle (AD-15) | **PROPOSED** | Not implemented |
| VR-18 | Response approval workflow (PS-06) | **PARTIALLY IMPLEMENTED** | Permission gates exist; generic approval workflow not established |
| VR-19 | Response execution + reconciliation (AD-18) | **PROPOSED** | Not implemented |
| VR-20 | Cross-tenant isolation at broker/search/object/backup layers | **DOCUMENTED, NOT IMPLEMENTED** | Architecture requirement only (Baseline v1.0 §5, H-06) |

---

## 14. Implementation Status Summary (This Slice)

| Capability | Status | Notes |
|------------|--------|-------|
| Event ingestion (collector → canonical → outbox) | **IMPLEMENTED AND VERIFIED** | Sync detection in transaction; async path not wired |
| Deterministic detection + alert + finding | **IMPLEMENTED AND VERIFIED** | Rule engine, alert deduplication, finding linking |
| Alert triage + status transitions | **IMPLEMENTED AND VERIFIED** | API + audit |
| AI investigation workflow | **DESIGNED, NOT IMPLEMENTED** | Gateway exists; investigation orchestration, evidence retrieval, structured output not built |
| Analyst confirmation/escalation UI | **DEMONSTRATION ONLY** | Frontend uses sample data; no API integration |
| Incident lifecycle (AD-15) | **PROPOSED** | Schema not implemented |
| Response approval (PS-06) | **PARTIAL** | Permission checks exist; approval workflow not implemented |
| Response execution (AD-18) | **PROPOSED** | Not implemented |
| Evidence lifecycle (object/WORM/retention/hold) | **ARCHITECTURE REQUIREMENT ONLY** | Awaits PO-06/07, ADR-008/011/012 |
| Full tenant isolation (broker/search/object/backup) | **ARCHITECTURE REQUIREMENT ONLY** | Relational/API only; external planes not verified |

---

## 15. Scope Boundary: What This Slice Does NOT Require

The following approved domains/capabilities are **explicitly out of scope** for the first vertical slice implementation. They remain in the architecture baseline for future increments:

- AD-01 GRC, AD-03 Customer Assurance, AD-04 Vulnerability, AD-05 Identity Security (beyond PS-01), AD-06 Endpoint, AD-07 Network, AD-08 Cloud, AD-09 AppSec, AD-10 Email/Web, AD-11 Data Privacy, AD-14 Threat Intel, AD-16 Malware, AD-17 Fraud/Insider, AD-19 OT/IoT, AD-20 Business Continuity
- STR-01 Compliance Reporting, STR-02 UEBA (beyond detection engine foundation)
- PS-07 Generic Workflow, PS-10 API/UI Edge (beyond current API), PS-11 Platform Operations (beyond health checks), XC-02 Privacy, XC-06 OT Safety
- Customer-hosted/hybrid deployment modes, MSSP parent/child tenancy, regional residency, customer-managed keys

---

## 16. Open Decisions Blocking This Slice Implementation

| Decision | Required For | Status |
|----------|--------------|--------|
| PO-01: Funded release scope & sequence | Prioritizing this slice vs. others | **OPEN** |
| PO-06: Evidence authority, retention, deletion, legal hold | Evidence lifecycle tables, object storage | **OPEN** |
| PO-07: Per-tenant encryption & key ownership | Evidence/data encryption design | **OPEN** |
| PO-08: AI autonomy/data policy | AI investigation data egress scope | **OPEN** |
| ADR-005/009/015: Broker/stream semantics, search workload, ordering/replay | Async detection path, outbox publisher | **OPEN** |
| ADR-008/011/012: Evidence object storage, key lifecycle, recovery | Production evidence persistence | **OPEN** |

---

## 17. References

- [Architecture Baseline v1.0](../final-architecture-approval.md)
- [Overall Technical Architecture Blueprint](../phase-2/overall-technical-architecture.md)
- [Canonical Capability Registry](../canonical-capability-registry.md)
- [Revised Product Hierarchy](../revised-product-hierarchy-candidate.md)
- [Product Owner Decision Register](../product-owner-decision-register.md)
- [Collector HTTP v1 Contract](../../contracts/collector-http-v1.md)
- [Security Event Contract](../../contracts/security-event-v1.md)
- [Alert Contract](../../contracts/alert-v1.md)
- [Finding Contract](../../contracts/finding-v1.md)
- [Case Contract](../../contracts/case-v1.md)
- [Evidence Reference Contract](../../contracts/evidence-reference-v1.md)