# SENTINEL AI — Phase 2.2: Detection, Investigation and Response Design

**Phase:** 2.2.7 — Detection, Investigation and Response Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Covers deterministic detection, correlation, detection lifecycle, alert lifecycle, finding lifecycle, investigation lifecycle, incident lifecycle, case management, threat hunting, evidence collection, AI-assisted investigation, risk assessment, escalation, human approval, SOAR integration, response execution, remediation verification, and audit history. Preserves separate approved CAP ownership boundaries. AI investigation must be evidence-based. Defines behavior when evidence is missing, contradictory, or unavailable. Separates recommendations from authorized execution.

---

## 1. Ownership Boundaries (Per PO-12, PO-15, Baseline v1.0)

| Capability | Owner | Boundary |
|------------|-------|----------|
| **Deterministic Detection Runtime** | CAP-12 / AD-12 | Executes pinned content versions; produces alerts/findings |
| **Detection Content Authoring** | CAP-13 / AD-13 | Authors, tests, promotes immutable content artifacts |
| **UEBA Features/Baselines** | CAP-13 / AD-13 | Feature registry, baseline governance, drift review |
| **Threat Hunting** | CAP-14 / AD-12 (subsystem) | Hypothesis-led workspace; separate owner from CAP-12 |
| **Threat Intelligence** | CAP-15 / AD-14 | Indicator lifecycle, enrichment; separate from malware |
| **Malware Research** | CAP-17 / AD-16 | Isolated analysis; reviewed outputs only |
| **DFIR / Case Management** | CAP-16 / AD-15 | Incident/case lifecycle, evidence custody |
| **SOAR / Response Execution** | CAP-19 / AD-18 | Approved playbooks, action execution, reconciliation |
| **AI Investigation** | PS-09 | Advisory only; evidence-grounded; no action authority |
| **Customer Assurance** | CAP-03 / AD-03 | Separate from internal IPSA (XC-03) |

**Key Separation:** AD-13 (content) → AD-12 (runtime) is **async, versioned, pinned**. AD-12 never modifies content. AD-13 receives async quality feedback.

---

## 2. Deterministic Detection

### 2.1 Rule Engine (Implemented — backend/detections/engine.py, rules.py)

```python
# Engine Version: ENGINE_VERSION = "sentinel-detection-engine/1.2.0"
# Rules: enabled_rules() returns list of Rule objects
# Evaluation: evaluate(rule, context) -> (matched: bool, matched_clauses: List[Dict])

class Rule:
    rule_id: str
    version: int
    enabled: bool
    alert_severity: Literal["info", "low", "medium", "high", "critical"]
    title: str
    description: str
    rationale: str
    condition: Dict  # Structured condition AST
```

### 2.2 Condition Language (Implemented)

```json
{
  "type": "and",
  "clauses": [
    {"type": "field_eq", "field": "category", "value": "authentication"},
    {"type": "field_eq", "field": "action_outcome.action", "value": "sign_in"},
    {"type": "field_eq", "field": "action_outcome.outcome", "value": "success"},
    {"type": "field_in", "field": "risk.severity", "values": ["high", "critical"]}
  ]
}
```

**Supported Operators:** `and`, `or`, `not`, `field_eq`, `field_ne`, `field_in`, `field_not_in`, `field_gt`, `field_lt`, `field_contains`, `field_regex`, `exists`, `missing`.

### 2.3 Evaluation Context

```python
context = {
    "event": {
        "source_event_id": "...",
        "event_time": "...",
        "time_quality": "source",
        "source_id": "...",
        "source_instance_id": "...",
        "source_product": "...",
        "source_product_version": "...",
        "connector_id": "...",
        "workload_id": "..."
    },
    "payload": { /* canonical_payload */ }
}
```

### 2.4 Processing Guarantees (Implemented — backend/detections/service.py:156-238)

| Guarantee | Mechanism |
|-----------|-----------|
| **Isolation** | `SAVEPOINT detection_processing` in ingestion transaction |
| **Failure Containment** | Detection error → rollback to savepoint; event accepted; `skipped_on_error` |
| **Deduplication** | `UNIQUE(tenant_id, rule_id, event_id)` on `detection_alerts` |
| **Audit** | Every evaluation, match, error audited with deterministic IDs |
| **Version Pinning** | `rule_version` stored with alert; rule signature hashed in audit |

---

## 3. Detection Lifecycle

### 3.1 Content Lifecycle (AD-13 Owned — Proposed)

```mermaid
stateDiagram-v2
    [*] --> draft: Author creates rule
    draft --> testing: Author submits for review
    testing --> review: Fixtures pass
    review --> promoted: Reviewer approves
    promoted --> pinned: AD-12 pins exact version for evaluation
    pinned --> deprecated: New version promoted
    deprecated --> [*]: Archived
```

### 3.2 Runtime Lifecycle (AD-12 Owned — Implemented)

| Stage | Trigger | Output | Audit |
|-------|---------|--------|-------|
| **Content Published** | AD-13 promotes | Immutable artifact (versioned) | `detection.content.published` |
| **Content Pinned** | AD-12 selects version | `pinned_rule_versions` table (proposed) | `detection.content.pinned` |
| **Event Evaluated** | Event accepted | Zero or more rule matches | `detection.evaluated` |
| **Alert Created** | Rule matched + dedup | `detection_alerts` row (status=new) | `detection.alert.created` |
| **Finding Created** | Per rule match | `findings` row (type=detection) | `finding.created` |
| **Alert-Finding Link** | Alert created | `detection_alert_findings` row | `detection.alert.finding.linked` |

---

## 4. Alert Lifecycle (AD-12 Owned)

### 4.1 Alert States (Implemented — Migration v5)

```sql
detection_alerts(
    status IN ('new', 'acknowledged', 'resolved'),
    CHECK(
        (status='new' AND acknowledged_at IS NULL AND resolved_at IS NULL)
        OR (status='acknowledged' AND acknowledged_at IS NOT NULL AND resolved_at IS NULL)
        OR (status='resolved' AND acknowledged_at IS NOT NULL AND resolved_at IS NOT NULL)
    )
)
```

### 4.2 Transitions (Implemented in the alert service)

| Transition | Actor | Permission | Audit |
|------------|-------|------------|-------|
| `new` → `acknowledged` | Tier-1 Analyst | `alerts:manage` | `alert.acknowledged` |
| `acknowledged` → `resolved` | Tier-1/2 Analyst | `alerts:manage` | `alert.resolved` |
| `resolved` → `new` | Authorized analyst with an explicit reason, through `/reopen` | `alerts:manage` | `alert.reopened` |
| **Invalid** | — | — | `alert.transition.denied` |

For the implemented alert lifecycle, `new` is the existing open triage state. Reopen clears the current acknowledgement and resolution timestamps, preserving the prior cycle in append-only transition history and retaining the same alert ID and evidence links.

### 4.3 Alert Rationale (Stored in `rationale_json`)

```json
{
  "engine": "sentinel-detection-engine/1.2.0",
  "rule_id": "RULE-001",
  "rule_version": 3,
  "title": "Impossible Travel Sign-In",
  "rule_description": "Detects sign-ins from geographically impossible locations",
  "detection_rationale": "User signed in from Country A, then Country B within 2 hours",
  "alert_severity": "high",
  "matched_conditions": [
    {"field": "category", "operator": "eq", "value": "authentication", "matched": true},
    {"field": "action_outcome.action", "operator": "eq", "value": "sign_in", "matched": true}
  ],
  "evaluated_at": "2026-12-06T10:30:00Z"
}
```

### 4.4 Alert Evidence (Stored in `evidence_json`)

```json
{
  "event_id": "evt_...",
  "ingestion_id": "ing_...",
  "source_event_id": "src_evt_123",
  "raw_payload_ref": "evd_...",
  "event_time": "2026-12-06T10:00:00Z",
  "time_quality": "source",
  "observed_at": "2026-12-06T10:00:05Z",
  "ingested_at": "2026-12-06T10:00:05Z",
  "source": {
    "source_id": "src_001",
    "source_instance_id": "inst_001",
    "product": "Okta",
    "product_version": "2026.11",
    "connector_id": "conn_okta_01",
    "workload_id": "wlk_..."
  }
}
```

---

## 5. Finding Lifecycle (AD-12/AD-13 Shared — Implemented Migrations v7-v10)

### 5.1 Finding States

```sql
findings(
    status IN ('new', 'active', 'resolved', 'suppressed', 'withdrawn'),
    finding_type,  -- 'detection', 'investigation', 'hunt', 'intel', 'malware', 'vuln', ...
    producer,      -- e.g., 'detection-engine/1', 'ai-gateway/1', 'hunt-workspace/1'
    detector,      -- rule_id or 'ai-investigation'
    detector_version,
    execution_id,  -- correlation for grouped findings
    idempotency_key UNIQUE per (tenant, producer, detector, detector_version)
)
```

### 5.2 Finding Transitions (Implemented — Migration v9/v10)

```sql
finding_transitions(
    from_status, to_status,
    actor_type, actor_id,  -- 'user' + user_id
    reason, authorization_ref,  -- request_id from approval
    occurred_at,
    CHECK(valid transitions)
)
```

**Trigger `finding_status_guard` (Migration v10):** Status change requires:
1. Valid transition (new→active/resolved/suppressed/withdrawn, active→resolved/suppressed/withdrawn, resolved→active)
2. Matching `finding_transitions` row with `actor_type='user'`
3. Matching `audit_events` row with `action='finding.transitioned'` or `'finding.reopened'`
4. Actor has active `findings:manage` grant via `membership_role_grants`

### 5.3 Finding Types by Producer

| Producer | Finding Type | Owner |
|----------|--------------|-------|
| `detection-engine/1` | `detection` | AD-12 |
| `ai-gateway/1` | `investigation` | PS-09 (advisory) |
| `hunt-workspace/1` | `hunt` | AD-12 (CAP-14) |
| `intel-enrichment/1` | `intel` | AD-14 |
| `malware-analysis/1` | `malware` | AD-16 |
| `vuln-scanner/1` | `vuln` | AD-04 |

---

## 6. Investigation Lifecycle (PS-09 Advisory + AD-12/AD-15)

### 6.1 Investigation Record (Proposed — Not Implemented)

```json
{
  "investigation_id": "inv_<uuid>",
  "tenant_id": "tnt_<uuid>",
  "alert_id": "alr_<uuid>",
  "status": "requested" | "in_progress" | "completed" | "failed",
  "requested_by": "user_<uuid>",
  "requested_at": "2026-12-06T10:30:00Z",
  "evidence_scope": {
    "event_ids": ["evt_..."],
    "finding_ids": ["fnd_..."],
    "raw_evidence_refs": ["evd_..."]
  },
  "ai_model": "provider/model@v1.2.3",
  "completed_at": "2026-12-06T10:30:15Z",
  "output": { /* See §8 AI Investigation Output */ }
}
```

### 6.2 Investigation Flow

```mermaid
flowchart TD
    A[Analyst requests investigation] --> B{Validate evidence scope\n& tenant policy}
    B -->|Denied| C[Return 403\naudit: investigation.denied]
    B -->|Allowed| D[Create investigation record\nstatus=requested]
    D --> E[Fetch evidence:\ncanonical events, raw payloads,\nasset context, threat intel]
    E --> F[Call AI Gateway\nwith evidence + context]
    F --> G{AI Response\nValid?}
    G -->|No| H[Record failure\nstatus=failed]
    G -->|Yes| I[Parse structured output]
    I --> J[Persist investigation record\nstatus=completed]
    J --> K[Return to Analyst]
```

---

## 7. Incident Lifecycle (AD-15 / CAP-16 Owned — Proposed)

### 7.1 Incident/Case States

| State | Entry Criteria | Exit Criteria | Owner |
|-------|----------------|---------------|-------|
| **open** | Created from eligible signal (alert, finding, hunt) | Triage complete, severity assigned | Tier-2 Analyst |
| **investigating** | Evidence collection underway | Root cause identified, scope bounded | Tier-2 Analyst |
| **containment** | Authorized containment actions approved | All containment executed + reconciled | Incident Commander |
| **eradication** | Authorized remediation actions approved | All remediation executed + verified | Incident Commander |
| **recovery** | Systems restored, monitoring enhanced | Verification complete, no recurrence | Tier-2 / IT Ops |
| **closed** | Commander approves closure | Post-incident review completed | Incident Commander |

### 7.2 Incident Data Model (Proposed)

```sql
incidents(
    tenant_id, incident_id, title, description,
    severity IN ('low', 'medium', 'high', 'critical'),
    status IN ('open', 'investigating', 'containment', 'eradication', 'recovery', 'closed'),
    source_alert_ids JSON,  -- [alr_...]
    source_finding_ids JSON, -- [fnd_...]
    assigned_to_user_id,
    created_at, updated_at, closed_at,
    commander_user_id,
    PK(tenant_id, incident_id)
)

incident_transitions(
    tenant_id, incident_id, transition_id,
    from_status, to_status,
    actor_type, actor_id,  -- 'user' + user_id
    reason, authorization_ref,
    occurred_at,
    PK(tenant_id, transition_id)
)

incident_tasks(
    tenant_id, incident_id, task_id,
    title, description,
    assignee_user_id,
    status IN ('pending', 'in_progress', 'completed', 'blocked'),
    created_at, completed_at,
    PK(tenant_id, task_id)
)

incident_evidence(
    tenant_id, incident_id, evidence_id,
    evidence_ref,  -- evd_... or evt_...
    collected_by, collected_at,
    custody_chain JSON,  -- [{actor, action, at}]
    PK(tenant_id, evidence_id)
)
```

---

## 8. AI-Assisted Investigation (PS-09 — Advisory Only)

### 8.1 Authorization Boundaries (Enforced by PS-09)

| AI Capability | Authorized | Not Authorized |
|---------------|------------|----------------|
| Summarize evidence | ✅ | — |
| Map to MITRE ATT&CK | ✅ | — |
| Propose findings with confidence | ✅ | — |
| Flag missing/conflicting evidence | ✅ | — |
| Recommend disposition | ✅ | — |
| **Confirm maliciousness independently** | ❌ | Must not |
| **Authorize response actions** | ❌ | PS-06 + human approval required |
| **Execute containment/remediation** | ❌ | AD-18 only, after approval |
| **Suppress alerts or delete evidence** | ❌ | Never |
| **Modify tenant configuration** | ❌ | Never |

### 8.2 Evidence-Grounded Input (Required)

| Input | Source | Required |
|-------|--------|----------|
| Alert rationale & matched clauses | `detection_alerts.rationale_json` | Yes |
| Linked findings | `detection_alert_findings` → `findings` | Yes |
| Canonical events | `security_events` (normalized) | Yes |
| Raw event payloads | `raw_event_payloads` via evidence refs | Yes |
| Asset/entity context | AD-02 via PS-02 read contract | When available |
| Threat intelligence | AD-14 enrichment | Optional |
| MITRE mapping | AD-13 rule metadata | When defined |

### 8.3 Structured Output (Required Fields)

```json
{
  "investigation_id": "inv_...",
  "status": "completed",
  "evidence_scope": { "event_ids": [...], "finding_ids": [...], "raw_evidence_refs": [...] },
  "timeline": [{"time": "...", "event": "evt_...", "description": "..."}],
  "affected_entities": { "assets": [...], "identities": [...], "ips": [...] },
  "evidence_examined": [{"ref": "evt_...", "type": "canonical_event", "relevance": "primary"}],
  "behavioral_comparisons": [{"baseline": "user_signin_pattern", "deviation": "new_country", "confidence": 0.87}],
  "threat_intel_context": [{"indicator": "203.0.113.42", "source": "AD-14 feed", "confidence": "high", "tags": ["credential_theft"]}],
  "mitre_attack_mapping": [{"tactic": "Initial Access", "technique": "T1078", "confidence": 0.92}],
  "findings": [{"finding": "Credential use from unseen geo/ASN", "confidence": 0.89, "supporting_evidence": ["evt_..."], "conflicting_evidence": []}],
  "missing_evidence": ["No endpoint telemetry for target host"],
  "conflicting_evidence": [],
  "recommendations": [{"action": "escalate_to_incident", "priority": "high", "rationale": "High-confidence credential theft"}],
  "ai_model": "provider/model@v1.2.3",
  "ai_confidence_overall": 0.85,
  "human_disposition_required": true
}
```

### 8.4 Handling Missing/Contradictory/Unavailable Evidence

| Evidence State | AI Behavior | Output |
|----------------|-------------|--------|
| **Missing** (expected but not collected) | Explicitly list in `missing_evidence`; do not assume benign | `missing_evidence: ["No endpoint telemetry for host X"]` |
| **Contradictory** (indicators point both ways) | List in `conflicting_evidence`; do not resolve; recommend human adjudication | `conflicting_evidence: [{"indicator": "IP reputation clean", "counter": "Geo-impossible travel"}]` |
| **Unavailable** (system error, timeout) | Record in `missing_evidence` with reason; recommend manual investigation | `missing_evidence: [{"ref": "evt_...", "reason": "raw_payload_integrity_failure"}]` |
| **AI Failure** (provider error, timeout, policy denial) | Return `status=failed`; `human_disposition_required=true`; audit `investigation.failure` | Analyst falls back to manual investigation |

**Non-Negotiable:** AI never classifies activity as safe solely because similar activity was previously observed. "Known benign" requires explicit analyst confirmation with documented rationale.

---

## 9. Risk Assessment and Escalation

### 9.1 Disposition Matrix (From Vertical Slice)

| AI Recommendation | Required Analyst Action | Escalation Path |
|-------------------|------------------------|-----------------|
| **Known benign** (high confidence, no gaps) | Explicit confirmation + rationale; Tier-2 review within 24h | Tier-2 disagrees → reopen as suspicious |
| **Suspicious** (evidence suggests threat, gaps exist) | Must escalate to incident | Auto-create incident, assign Tier-2 |
| **Critical** (active compromise indicators) | Immediate escalation, notify Commander | Auto-create critical incident, page on-call |
| **Unknown / Inconclusive** | Escalate for deeper investigation | Assign Tier-2, request additional telemetry |
| **Conflicting Evidence** | Escalate, document conflict | Assign Tier-2, require human adjudication |
| **AI Investigation Failure** | Manual investigation required | Assign Tier-1, flag for manual review |

### 9.2 Risk Scoring (Proposed)

| Factor | Weight | Source |
|--------|--------|--------|
| AI Confidence | 30% | `ai_confidence_overall` |
| Alert Severity | 20% | `detection_alerts.severity` |
| Threat Intel Confidence | 15% | AD-14 enrichment |
| Behavioral Deviation | 15% | UEBA baselines (AD-13) |
| Asset Criticality | 10% | AD-02 exposure graph |
| Missing Evidence Penalty | 10% | `missing_evidence` count |

**Output:** Risk tier (Low/Medium/High/Critical) → drives escalation SLA.

---

## 10. Human Approval Boundaries

| Action | Requires Approval | Approver | Policy Enforcement (PS-06) |
|--------|-------------------|----------|----------------------------|
| Acknowledge alert | No (Tier-1) | — | `alerts:manage` permission |
| Request alert closure (benign) | Yes (Tier-1 confirm + Tier-2 review) | Tier-2 Analyst | Dual-actor transition |
| Escalate to incident | No (Tier-1) | — | `incidents:create` permission |
| Containment action (disable identity, block IP) | Yes (independent) | Incident Commander | Approval workflow + AD-18 execution |
| Remediation action (reset password, patch) | Yes (independent) | Incident Commander | Approval workflow + AD-18 execution |
| Incident closure | Yes | Incident Commander | Approval workflow |
| Detection content promotion | Yes | AD-13 content owner | AD-13 governance process |

**Key Principle:** No sensitive response action executes without audited, independent human approval recorded in PS-08. AI never appears in approval chain as approver.

---

## 11. SOAR Integration and Response Execution (AD-18 — Proposed)

### 11.1 Action Request Flow

```mermaid
sequenceDiagram
    participant Analyst
    participant API
    participant PS06 as PS-06 Approval
    participant AD18 as AD-18 SOAR
    participant Vendor as EDR/Cloud/Identity Vendor

    Analyst->>API: POST /response-actions {incident_id, action, target, justification}
    API->>PS06: Evaluate approval policy
    PS06-->>API: Approval required: incident_commander role
    Analyst->>API: Request approval from Commander
    Commander->>API: POST /approvals/{id}/approve
    API->>AD18: Execute action (idempotent, with rollback plan)
    AD18->>Vendor: API call with tenant-scoped credentials
    Vendor-->>AD18: Result
    AD18->>API: Execution result + reconciliation evidence
    API->>Audit: Record action execution + outcome
```

### 11.2 Action Contract (Proposed)

```json
{
  "action_id": "act_<uuid>",
  "tenant_id": "tnt_<uuid>",
  "incident_id": "inc_<uuid>",
  "playbook_id": "pbk_<uuid>",
  "action_type": "disable_identity" | "block_ip" | "quarantine_host" | "reset_password" | "revoke_token",
  "target": { "type": "identity" | "ip" | "host", "identifier": "..." },
  "parameters": { "reason": "...", "duration_minutes": 60 },
  "approval": { "approval_id": "apv_<uuid>", "approver": "user_<uuid>", "approved_at": "..." },
  "execution": {
    "status": "pending" | "executing" | "completed" | "failed" | "rolled_back",
    "started_at": "...",
    "completed_at": "...",
    "result": { "vendor_response": "...", "reconciliation": "..." },
    "idempotency_key": "act_<uuid>_attempt_1"
  },
  "rollback_plan": { "action": "enable_identity", "parameters": "..." }
}
```

### 11.3 Execution Guarantees

| Guarantee | Mechanism |
|-----------|-----------|
| **Idempotency** | `idempotency_key` per attempt; vendor API idempotency where supported |
| **Rollback** | Every action defines `rollback_plan`; executed on failure or manual revert |
| **Reconciliation** | Post-execution query to vendor verifies actual state matches intended |
| **Audit** | Every step recorded in `audit_events` + `incident_actions` ledger |
| **Credential Isolation** | Vendor credentials per-tenant, per-integration; never cross-tenant |

---

## 12. Remediation Verification

| Step | Description |
|------|-------------|
| **1. Execution** | AD-18 executes action via vendor API |
| **2. Immediate Reconciliation** | Query vendor for current state; compare to intended |
| **3. Delayed Verification** | Scheduled re-check (e.g., 15 min, 1 hr, 24 hr) |
| **4. Drift Detection** | If state diverges → alert + auto-remediate or escalate |
| **5. Closure** | All verifications pass → mark action `verified` |

**Audit Trail:** Every verification step logged with timestamp, actor=`system`, outcome.

---

## 13. Audit History (PS-08 / XC-07)

### 13.1 Detection/Alert Audit (Implemented)

| Event | Table | Key Fields |
|-------|-------|------------|
| `detection.evaluated` | `audit_events` | `resource_type=security_event`, `reason=matched=RULE-001,RULE-002` |
| `detection.alert.created` | `audit_events` + `detection_alert_transitions` | `resource_type=detection_alert`, `from_status=NULL`, `to_status=new` |
| `alert.acknowledged` | `audit_events` + `detection_alert_transitions` | `actor_type=user`, `from_status=new`, `to_status=acknowledged` |
| `alert.resolved` | `audit_events` + `detection_alert_transitions` | `actor_type=user`, `from_status=acknowledged`, `to_status=resolved` |
| `alert.reopened` | `audit_events` + `detection_alert_transitions` | `actor_type=user`, `from_status=resolved`, `to_status=new`, explicit reason |
| `detection.error` | `audit_events` | `outcome=failure`, `reason=evaluation_failed_...` |

### 13.2 Finding Audit (Implemented — Migration v9/v10)

| Event | Enforcement |
|-------|-------------|
| `finding.created` | `audit_events` on insert |
| `finding.transitioned` | Trigger `finding_status_guard` requires matching transition + audit |
| `finding.reopened` | Same guard; `from_status=resolved`, `to_status=active` |

### 13.3 Investigation Audit (Proposed)

| Event | Fields |
|-------|--------|
| `investigation.requested` | `actor_type=user`, `resource_type=investigation`, `resource_id=inv_...` |
| `investigation.completed` | `outcome=success`, `reason=ai_model=provider/model@v1.2.3` |
| `investigation.failed` | `outcome=failure`, `reason=provider_timeout` / `policy_denied` / `invalid_output` |

### 13.4 Incident/Response Audit (Proposed)

| Event | Tables |
|-------|--------|
| `incident.created` | `audit_events` + `incident_transitions` |
| `incident.transitioned` | `audit_events` + `incident_transitions` |
| `response.action.requested` | `audit_events` + `incident_actions` |
| `response.action.approved` | `audit_events` + `approvals` |
| `response.action.executed` | `audit_events` + `incident_actions` (result + reconciliation) |
| `response.action.rolled_back` | `audit_events` + `incident_actions` |
| `incident.closed` | `audit_events` + `incident_transitions` + post-incident review record |

---

## 14. Threat Hunting (CAP-14 / AD-12 Subsystem — Proposed)

### 14.1 Hunt Workspace

```sql
hunt_workspaces(
    tenant_id, workspace_id, name, description,
    created_by, created_at, status IN ('active', 'archived'),
    PK(tenant_id, workspace_id)
)

hunt_queries(
    tenant_id, workspace_id, query_id,
    query_text,  -- Bounded query language (not raw SQL)
    executed_at, execution_time_ms, result_count,
    PK(tenant_id, query_id)
)

hunt_hypotheses(
    tenant_id, workspace_id, hypothesis_id,
    title, description, mitre_techniques JSON,
    status IN ('proposed', 'investigating', 'validated', 'refuted'),
    evidence_refs JSON,  -- [evt_..., fnd_...]
    created_by, created_at, updated_at,
    PK(tenant_id, hypothesis_id)
)

hunt_feedback(
    tenant_id, hypothesis_id, feedback_id,
    feedback_type IN ('supporting', 'refuting', 'refinement'),
    content, submitted_by, submitted_at,
    PK(tenant_id, feedback_id)
)
```

### 14.2 Hunt-to-Detection Feedback (Async — AD-14 → AD-13)

| Feedback Type | Action |
|---------------|--------|
| **New detection logic** | Create draft rule in AD-13; link to hypothesis |
| **Rule tuning** | Propose version update to existing rule |
| **False positive** | Add negative fixture to rule test suite |
| **Coverage gap** | Request new data source via PS-03 |

---

## 15. Evidence Collection (Cross-Cutting)

| Evidence Type | Collection Point | Custody |
|---------------|------------------|---------|
| **Raw Event Payload** | Ingestion (PS-04) | `raw_event_payloads` → Object store (PO-06) |
| **Canonical Event** | Normalization (PS-04) | `security_events` + outbox |
| **Detection Rationale** | Alert creation (AD-12) | `detection_alerts.rationale_json` |
| **Finding Record** | Finding creation (AD-12/13) | `findings` |
| **Investigation Output** | AI Gateway (PS-09) | Investigation record (proposed) |
| **Analyst Notes** | Manual entry | `hunt_hypotheses`, `incident_tasks`, `finding_transitions.reason` |
| **Response Execution** | AD-18 | `incident_actions` ledger + vendor response |
| **Approval Records** | PS-06 | `approvals` + `audit_events` |

**Chain of Custody:** Every handoff records `actor`, `action`, `at`, `evidence_ref` in `incident_evidence.custody_chain` or equivalent.

---

## 16. Implementation Status Summary

| Capability | Status | Evidence |
|------------|--------|----------|
| Deterministic rule engine | **IMPLEMENTED AND VERIFIED** | `backend/detections/engine.py`, `rules.py`, `test_detection_alerts.py` |
| Sync detection in ingestion TX | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:349-353`, `backend/detections/service.py:156-238` |
| Alert creation + deduplication | **IMPLEMENTED AND VERIFIED** | `backend/detections/service.py:70-153`, migration v5 |
| Alert lifecycle transitions | **IMPLEMENTED AND VERIFIED** | `backend/detections/service.py:335-402` |
| Finding creation + alert linking | **IMPLEMENTED AND VERIFIED** | `backend/findings/service.py`, migration v7/v8 |
| Finding status guard (v10) | **IMPLEMENTED AND VERIFIED** | Migration v9/v10 triggers |
| Detection content governance | **DESIGNED, NOT IMPLEMENTED** | AD-13 content lifecycle proposed |
| UEBA features/baselines | **DESIGNED, NOT IMPLEMENTED** | AD-13 UEBA proposed; PO-14 gate |
| Investigation orchestration | **PROPOSED** | Not implemented |
| AI investigation integration | **DESIGNED, NOT IMPLEMENTED** | Gateway exists; investigation flow not built |
| Incident/Case management | **PROPOSED** | AD-15 not implemented |
| SOAR/Response execution | **PROPOSED** | AD-18 not implemented |
| Threat Hunting workspace | **PROPOSED** | CAP-14 subsystem not implemented |
| Cross-domain audit history | **PARTIAL** | Detection/alert/finding audit implemented; investigation/incident/response not |

---

## 17. Open Decisions Blocking Detection/Investigation/Response

| Decision | Impact | Status |
|----------|--------|--------|
| PO-01: First funded outcome | Prioritizes which detection/investigation/response features | **OPEN** |
| PO-06: Evidence lifecycle | Investigation evidence retention, case evidence custody | **OPEN** |
| PO-08: AI autonomy/data policy | AI investigation scope, data egress, model allowlist | **OPEN** |
| PO-13: Finding/alert/case/action lifecycle | Detailed semantics, transitions, ownership | **OPEN** |
| PO-14: Privacy/high-impact monitoring | UEBA/workforce analytics enablement | **OPEN** |
| ADR-007: Finding/alert/case/incident relationships | Data model, transitions, cross-domain links | **OPEN** |
| ADR-013: GRC content licensing | Detection content licensing, compliance | **OPEN** |
| ADR-014: UEBA governance | Feature registry, baseline review, drift handling | **OPEN** |

---

## 18. References

- [Architecture Baseline v1.0](../final-architecture-approval.md) — §2, §5, §6, H-07, H-08
- [Canonical Capability Registry](../canonical-capability-registry.md) — CAP-12, CAP-13, CAP-14, CAP-15, CAP-16, CAP-17, CAP-19
- [Revised Product Hierarchy](../revised-product-hierarchy-candidate.md) — AD-12, AD-13, AD-14, AD-15, AD-16, AD-18
- [Product Owner Decision Register](../product-owner-decision-register.md) — PO-12, PO-13, PO-14, PO-15
- [Vertical Slice Definition](../phase-2/vertical-slice-definition.md) — §5, §6, §7, §8, §9
- [Event Processing Detailed Design](../phase-2/event-processing-detailed-design.md) — §6, §9
- [Alert Contract](../../contracts/alert-v1.md)
- [Finding Contract](../../contracts/finding-v1.md)
- [Case Contract](../../contracts/case-v1.md)
- [Evidence Reference Contract](../../contracts/evidence-reference-v1.md)
- Backend implementation: `backend/detections/`, `backend/findings/`, `backend/events/service.py`, `backend/events/handoff.py`
- Tests: `tests/test_detection_alerts.py`, `tests/test_finding_repository.py`, `tests/test_event_pipeline_e2e.py`, `tests/test_identity_alert_lifecycle.py`