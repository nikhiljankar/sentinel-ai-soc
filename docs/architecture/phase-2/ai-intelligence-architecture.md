# SENTINEL AI — Phase 2.2: AI Intelligence Architecture

**Phase:** 2.2.10 — AI Intelligence Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Covers AI gateway, model abstraction, internal/proprietary AI strategy, model lifecycle, model governance, evidence grounding, retrieval boundaries, tenant isolation, prompt injection risks, data leakage, tool permissions, AI confidence limitations, hallucination controls, model evaluation, human oversight, AI audit records, fallback behaviour, cost and resource boundaries, and AI-independent deterministic detection. Specifies the SOC investigation workflow: Event → Detection → Alert → AI Investigation → Findings → Risk Classification → Analyst Decision → Incident/Closure. Does not let AI independently authorize sensitive remediation. Does not present unverified AI capability as already implemented.

---

## 1. AI Architecture Principles (Per Baseline v1.0)

| Principle | Enforcement |
|-----------|-------------|
| **AI is Optional and Bounded** | PS-09 gateway disabled by default; no default model route configured |
| **Advisory Only** | AI never authorizes actions; never confirms maliciousness independently; human oversight required |
| **Evidence-Grounded** | All AI inputs are authorized evidence references; no blind generation |
| **Tenant Isolation** | Model/data/evidence never crosses tenant boundary |
| **Fail Independent** | Core ingestion/detection continues when AI unavailable or disabled |
| **Audit Everything** | Every AI request/response audited with evidence refs, model version, confidence |
| **No Tool/Action Execution** | Gateway exposes no tool calls; no action path |
| **Deterministic Detection Independence** | AD-12/AD-13 detection works without AI |

---

## 2. AI Gateway (Implemented — backend/ai/)

### 2.1 Current Implementation (backend/ai/api.py, backend/ai/body_limit.py)

| Component | Status | Description |
|-----------|--------|-------------|
| **Gateway Endpoint** | **IMPLEMENTED** | `POST /api/v1/tenants/{tenant_id}/ai/investigate` (bounded, optional) |
| **Request Validation** | **IMPLEMENTED** | Body size limit (configurable); schema validation |
| **Provider Abstraction** | **IMPLEMENTED** | Configurable provider adapters; allowlist |
| **Response Contract** | **IMPLEMENTED** | Strict output schema; evidence references required |
| **Authentication** | **IMPLEMENTED** | Uses PS-01 `scoped_permission("ai:investigate")` |
| **Tenant Scoping** | **IMPLEMENTED** | Route tenant_id validated against principal |
| **Default Model Routes** | **DISABLED** | No model route enabled by default |
| **Tool/Action Path** | **NOT EXPOSED** | Gateway does not expose function calling |

### 2.2 Gateway Request/Response Contract

**Request:**
```json
{
  "alert_id": "alr_<uuid>",
  "evidence_scope": {
    "event_ids": ["evt_<uuid>", "..."],
    "finding_ids": ["fnd_<uuid>", "..."],
    "raw_evidence_refs": ["evd_<uuid>", "..."]
  },
  "investigation_type": "triage" | "deep_dive" | "correlation",
  "model_preference": "provider/model@version" | null
}
```

**Response (Strict Schema):**
```json
{
  "investigation_id": "inv_<uuid>",
  "status": "completed" | "failed",
  "model": "provider/model@version",
  "evidence_references": ["evt_<uuid>", "fnd_<uuid>", "evd_<uuid>"],
  "findings": [
    {
      "finding": "string",
      "confidence": 0.85,
      "supporting_evidence": ["evt_<uuid>"],
      "conflicting_evidence": [],
      "mitre_technique": { "tactic": "Initial Access", "technique": "T1078", "id": "T1078" }
    }
  ],
  "missing_evidence": ["No endpoint telemetry for host X"],
  "conflicting_evidence": [],
  "recommendations": [
    { "action": "escalate_to_incident", "priority": "high", "rationale": "..." }
  ],
  "ai_confidence_overall": 0.82,
  "human_disposition_required": true,
  "completed_at": "2026-12-06T10:30:15Z"
}
```

### 2.3 Provider Adapter Interface (backend/ai/providers/)

```python
class AIProviderAdapter(Protocol):
    async def investigate(
        self,
        *,
        tenant_id: str,
        evidence: EvidenceBundle,      # Canonical events, findings, raw refs
        alert_context: AlertContext,   # Rationale, severity, rule metadata
        investigation_type: str,
        model: str,                    # Specific model identifier
        request_id: str,
    ) -> InvestigationResult: ...
```

**Implemented Adapters:** Framework exists; specific provider implementations (OpenAI, Anthropic, local) not yet built.

---

## 3. Model Abstraction and Lifecycle

### 3.1 Model Registry (Proposed — PS-09)

```sql
ai_models(
    tenant_id, model_id,              -- e.g., "gpt-4o@2024-11-20", "claude-3.5-sonnet@2024-10"
    provider: "openai" | "anthropic" | "vertex" | "local" | "custom",
    display_name,
    status: "available" | "deprecated" | "disabled",
    approved_for: JSON,               -- ["investigation", "summarization", "classification"]
    cost_per_1k_tokens: { input: 0.005, output: 0.015 },
    max_context_tokens: 128000,
    capabilities: JSON,               -- ["json_mode", "structured_output", "vision"]
    created_at, updated_at,
    PK(tenant_id, model_id)
)
```

### 3.2 Model Lifecycle

| Stage | Process | Gate |
|-------|---------|------|
| **Evaluation** | Benchmark against golden dataset (accuracy, hallucination rate, latency, cost) | PS-09 evaluation criteria |
| **Approval** | Tenant admin approves model for tenant; platform admin approves for platform | PO-08, tenant policy |
| **Deployment** | Model added to tenant allowlist; gateway routes enabled | Config change + audit |
| **Monitoring** | Latency, error rate, token usage, output quality (sampled human review) | PS-11 telemetry |
| **Deprecation** | 90-day notice; fallback model auto-selected; tenant notified | PO-08 |
| **Removal** | After deprecation window; routes disabled | Audit |

### 3.3 Version Pinning

- **Explicit Version Required:** Every request specifies `model@version` (e.g., `gpt-4o@2024-11-20`)
- **No Implicit Upgrades:** Provider-side model updates do not affect SENTINEL without explicit pin update
- **Replay Compatibility:** Investigation replay uses same model version

---

## 4. Evidence Grounding and Retrieval Boundaries

### 4.1 Evidence Bundle Construction (Gateway Responsibility)

```typescript
interface EvidenceBundle {
  canonicalEvents: CanonicalSecurityEvent[];    // From security_events (normalized)
  findings: Finding[];                          // From findings table
  rawEvidenceRefs: EvidenceReference[];         // From raw_event_payloads
  assetContext: AssetContext[];                 // From AD-02 via PS-02 (optional)
  threatIntel: ThreatIntelEnrichment[];         // From AD-14 (optional)
}
```

### 4.2 Retrieval Boundaries (Enforced by Gateway)

| Boundary | Enforcement |
|----------|-------------|
| **Tenant Scope** | All queries include `tenant_id` from authenticated principal |
| **Evidence Scope** | Only evidence referenced in `evidence_scope` + alert-linked findings |
| **No Blind Search** | Gateway does NOT perform open-ended semantic search |
| **Data Minimization** | Only fields required for investigation included in prompt |
| **No PII Without Need** | Emails, IPs, hostnames included only if relevant to alert |

### 4.3 Prompt Construction (Deterministic Template)

```
SYSTEM: You are a security analyst assistant. Analyze the provided evidence and produce structured findings.
CONSTRAINTS:
- Output ONLY valid JSON matching the InvestigationResult schema.
- Every finding MUST reference supporting evidence by ID.
- Flag missing evidence explicitly.
- Do NOT confirm maliciousness independently.
- Do NOT recommend actions requiring authorization.
- Express confidence as 0.0-1.0.

ALERT CONTEXT:
{alert_rationale_json}

EVIDENCE:
{canonical_events_json}
{findings_json}
{asset_context_json}
{threat_intel_json}

TASK: {investigation_type}
```

---

## 5. Tenant Isolation in AI Layer

| Plane | Isolation Mechanism |
|-------|---------------------|
| **Request Routing** | `scoped_permission` validates `principal.tenant_id == route tenant_id` |
| **Evidence Retrieval** | All DB queries scoped to `principal.tenant_id` |
| **Model Allowlist** | Per-tenant `ai_models` table; gateway validates model ∈ tenant allowlist |
| **Provider Credentials** | Per-tenant API keys stored in PS-12 (encrypted); never shared |
| **Prompt/Response Logs** | Stored per-tenant (if logged); never cross-tenant |
| **Billing/Usage** | Token usage tracked per-tenant for quotas (PO-10) |

---

## 6. Prompt Injection Risks and Mitigations

| Risk | Mitigation |
|------|------------|
| **Evidence as Injection Vector** | Evidence serialized as structured JSON; not interpolated into prompt template |
| **Malicious Alert Rationale** | Alert rationale from deterministic detection (AD-13); not user-controlled |
| **Finding Content Injection** | Findings from AD-12/AD-13/AD-14; structured, not free-text |
| **Model Output Injection** | Strict output schema validation (Pydantic); reject non-conforming |
| **Jailbreak Attempts** | System prompt reinforced; input/output monitoring for anomaly patterns |

**Architectural Decision:** Evidence is **data**, not **instructions**. Prompt template is fixed; evidence injected as structured context only.

---

## 7. Data Leakage Prevention

| Vector | Prevention |
|--------|------------|
| **Cross-Tenant Evidence** | Tenant-scoped queries; gateway validates every retrieval |
| **Model Training on Tenant Data** | Provider contracts: zero-retention, no-training (PO-08); prefer providers with contractual guarantees |
| **Logging/Telemetry** | Prompts/responses NOT logged by default; only metadata (model, latency, token counts, investigation_id) |
| **Provider Egress** | Only explicitly authorized evidence sent; allowlist enforced |
| **Error Messages** | Sanitized; no evidence content in error responses |

---

## 8. Tool Permissions (Explicitly Denied)

| Capability | Gateway Support |
|------------|-----------------|
| **Function Calling** | ❌ Not exposed |
| **Code Execution** | ❌ Not exposed |
| **File System Access** | ❌ Not exposed |
| **Network Requests** | ❌ Not exposed |
| **Database Queries** | ❌ Not exposed |
| **Action Execution** | ❌ Not exposed (AD-18 only, after approval) |

**Rationale:** AI is advisory only. Tool use would require action authorization (PS-06) which AI cannot provide.

---

## 9. AI Confidence Limitations and Hallucination Controls

### 9.1 Confidence Calibration

| Confidence Range | Meaning | Required Human Action |
|------------------|---------|----------------------|
| **0.9 - 1.0** | High confidence; strong evidence alignment | Review recommended; can auto-escalate if policy allows |
| **0.7 - 0.9** | Moderate confidence; some gaps | Human review required before disposition |
| **0.5 - 0.7** | Low confidence; significant gaps | Human investigation required; AI output as hint only |
| **< 0.5** | Very low confidence; contradictory/insufficient | Treat as "unknown"; manual investigation |

### 9.2 Hallucination Controls

| Control | Implementation |
|---------|----------------|
| **Structured Output Only** | Pydantic schema validation; reject free-form |
| **Evidence Reference Required** | Every finding must cite `supporting_evidence` IDs |
| **Contradiction Detection** | Post-process: check if finding contradicts known evidence |
| **Confidence Consistency** | Flag if `ai_confidence_overall` ≠ mean of finding confidences |
| **Human Review Sampling** | 10% of investigations randomly selected for human quality review |

### 9.3 "Known Benign" Prohibition

**AI MUST NOT classify activity as safe solely because similar activity was previously observed.**

- No "this looks like normal admin behavior" without current evidence
- "Known benign" disposition requires explicit analyst confirmation with documented rationale
- AI may only *recommend* benign closure; human must confirm

---

## 10. Model Evaluation and Governance

### 10.1 Evaluation Dimensions (PS-09)

| Dimension | Metric | Target |
|-----------|--------|--------|
| **Accuracy** | Precision/Recall on labeled investigation outcomes | > 0.85 F1 |
| **Hallucination Rate** | % findings with unsupported claims | < 2% |
| **Missing Evidence Detection** | Recall of known gaps in test cases | > 0.9 |
| **Confidence Calibration** | Brier score / reliability diagram | Well-calibrated |
| **Latency** | P95 end-to-end investigation time | < 30s |
| **Cost** | Avg tokens per investigation | < $0.10 |
| **Availability** | Success rate (non-5xx) | > 99.5% |

### 10.2 Evaluation Process

```mermaid
flowchart TD
    A[Golden Dataset\n(Labeled Investigations)] --> B[Run Model Evaluation]
    B --> C{Meets Thresholds?}
    C -->|Yes| D[Approve for Tenant Allowlist]
    C -->|No| E[Reject / Request Retraining]
    D --> F[Deploy to Gateway]
    F --> G[Production Monitoring\n(Sampled Human Review)]
    G --> H{Drift Detected?}
    H -->|Yes| I[Alert + Re-evaluate]
    H -->|No| J[Continue]
```

### 10.3 Governance Roles

| Role | Responsibility |
|------|----------------|
| **PS-09 Owner** | Model registry, evaluation pipeline, gateway config |
| **Tenant Admin** | Approves models for tenant; sets investigation policy |
| **AD-12/AD-13 Owner** | Defines investigation types, evidence scopes, output schema |
| **XC-03/IPSA** | Reviews AI safety, prompt injection, data leakage risks |
| **PO-08 Authority** | Final approval on AI autonomy, data use, provider contracts |

---

## 11. Human Oversight and Audit

### 11.1 Investigation Audit Record (PS-08)

```json
{
  "audit_id": "aud_<uuid>",
  "tenant_id": "tnt_<uuid>",
  "actor_type": "system",
  "actor_id": "ai-gateway/1",
  "action": "investigation.completed" | "investigation.failed",
  "resource_type": "investigation",
  "resource_id": "inv_<uuid>",
  "request_id": "req_<uuid>",
  "source_ip": "10.0.0.1",
  "outcome": "success" | "failure",
  "reason": "model=provider/model@v1.2.3, confidence=0.82, findings=3",
  "details_json": {
    "model": "provider/model@v1.2.3",
    "evidence_scope": { "event_ids": [...], "finding_ids": [...] },
    "ai_confidence_overall": 0.82,
    "human_disposition_required": true
  }
}
```

### 11.2 Human Decision Audit

| Decision | Audit Action |
|----------|--------------|
| **Analyst confirms benign** | `alert.transitioned` + `investigation.disposition=benign_confirmed` |
| **Analyst escalates to incident** | `incident.created` + `investigation.disposition=escalated` |
| **Analyst rejects AI finding** | `finding.transitioned` (withdrawn) + `investigation.analyst_override=true` |
| **Commander approves action** | `approval.granted` + `response.action.executed` |

---

## 12. Fallback Behaviour

| Scenario | Fallback |
|----------|----------|
| **AI Gateway Unavailable** | Return `503 AI_UNAVAILABLE`; audit `investigation.denied reason=ai_unavailable`; analyst proceeds manually |
| **Provider Timeout** | Return `504`; retry once; if fails → `503` |
| **Provider Error (5xx)** | Return `503`; audit `investigation.failed reason=provider_error` |
| **Output Schema Invalid** | Return `500`; audit `investigation.failed reason=invalid_output`; alert PS-09 |
| **Policy Denial** | Return `403 AI_POLICY_DENIED`; audit `investigation.denied reason=policy_denied` |
| **Token Limit Exceeded** | Return `413`; audit `investigation.denied reason=token_limit` |
| **Model Deprecated** | Auto-fallback to approved alternative; audit model switch |

**Core Path Independence:** Event ingestion, deterministic detection, alerting **never depend on AI**. AI is purely additive advisory layer.

---

## 13. Cost and Resource Boundaries

| Boundary | Limit | Enforcement |
|----------|-------|-------------|
| **Max Tokens per Investigation** | 50,000 (configurable) | Gateway truncates evidence bundle |
| **Max Concurrent Investigations** | 10 per tenant (configurable) | Semaphore in gateway |
| **Daily Token Quota** | Per-tenant (PO-10) | PS-11 metering; 429 when exceeded |
| **Provider Cost Alert** | > $X/day per tenant | PS-11 alerting |
| **Model Latency SLA** | P95 < 30s | PS-11 monitoring; fallback on breach |

---

## 14. SOC Investigation Workflow (Event → Closure)

```mermaid
flowchart TD
    A[Event Ingestion\nPS-04] --> B[Deterministic Detection\nAD-12/AD-13]
    B --> C{Rule Matched?}
    C -->|No| D[Event Stored\nNo Alert]
    C -->|Yes| E[Alert Created\nAD-12]
    E --> F[Finding Created\nAD-12/AD-13]
    F --> G[Analyst Reviews Alert Queue]
    G --> H{Request AI\nInvestigation?}
    H -->|No| I[Manual Investigation]
    H -->|Yes| J[AI Gateway\nPS-09]
    J --> K[Evidence Retrieval\nTenant-Scoped]
    K --> L[Structured Prompt\nFixed Template]
    L --> M[Provider Inference\nAllowlisted Model]
    M --> N[Output Validation\nStrict Schema]
    N --> O[Investigation Record\n+ Audit]
    O --> P[Analyst Reviews\nAI Output]
    P --> Q{AI Recommendation}
    Q -->|Known Benign| R[Analyst Confirms\n+ Rationale]
    Q -->|Suspicious/Critical/Unknown/Conflicting| S[Escalate to Incident\nAD-15]
    Q -->|AI Failure| T[Manual Investigation\nFlagged]
    R --> U[Tier-2 Review\nwithin 24h]
    U -->|Agree| V[Alert Resolved]
    U -->|Disagree| W[Reopen as Suspicious]
    S --> X[Incident Lifecycle\nAD-15]
    X --> Y[Response Actions\nAD-18 + PS-06 Approval]
    Y --> Z[Incident Closure\nCommander Approval]
```

---

## 15. Internal/Proprietary AI Strategy (proprietary_ai/)

### 15.1 Current State

| Component | Status | Description |
|-----------|--------|-------------|
| **Architecture Doc** | `proprietary_ai/ARCHITECTURE.md` | Design material; not part of mandatory event/security path |
| **Schema/Manifest Tooling** | `proprietary_ai/` | Experimental; no production model-serving plane |
| **Integration** | None | Not connected to PS-09 gateway or investigation flow |

### 15.2 Strategy Direction

- **Proprietary models** treated as additional providers in PS-09 registry
- **Same governance:** evaluation, approval, tenant allowlist, audit
- **No special privileges:** Same evidence grounding, output validation, isolation
- **Research Separation:** `proprietary_ai/` remains research; production use via PS-09

---

## 16. Implementation Status Summary

| Capability | Status | Evidence |
|------------|--------|----------|
| AI Gateway Endpoint | **IMPLEMENTED** | `backend/ai/api.py`, `backend/ai/body_limit.py` |
| Provider Abstraction | **IMPLEMENTED** | Adapter protocol; allowlist config |
| Request/Response Schema | **IMPLEMENTED** | Strict Pydantic validation |
| Authentication/Authorization | **IMPLEMENTED** | PS-01 `scoped_permission("ai:investigate")` |
| Tenant Scoping | **IMPLEMENTED** | Route validation |
| Default Model Routes Disabled | **IMPLEMENTED** | No routes enabled by default |
| Tool/Action Path Not Exposed | **IMPLEMENTED** | No function calling in gateway |
| Evidence Retrieval | **DESIGNED, NOT IMPLEMENTED** | Gateway stubs; no evidence bundle construction |
| Prompt Template | **DESIGNED, NOT IMPLEMENTED** | Fixed template not coded |
| Output Validation | **DESIGNED, NOT IMPLEMENTED** | Schema defined; not enforced in flow |
| Model Registry | **PROPOSED** | `ai_models` table not implemented |
| Model Evaluation Pipeline | **PROPOSED** | Not implemented |
| Prompt Injection Defenses | **ARCHITECTURAL** | Evidence-as-data design; not tested |
| Data Leakage Prevention | **ARCHITECTURAL** | Tenant scoping; not verified end-to-end |
| Hallucination Controls | **DESIGNED** | Structured output + evidence refs; not implemented |
| Human Oversight Audit | **PARTIAL** | Audit framework exists; investigation audit not coded |
| Fallback Behaviour | **DESIGNED** | 503 responses; not integrated with analyst flow |
| Cost/Quota Boundaries | **PROPOSED** | PO-10 pending |
| Proprietary AI Integration | **RESEARCH ONLY** | `proprietary_ai/` separate |

---

## 17. Open Decisions Blocking AI Intelligence

| Decision | Impact | Status |
|----------|--------|--------|
| PO-01: First funded outcome | Prioritizes AI investigation vs. other features | **OPEN** |
| PO-08: AI autonomy/data policy | Model allowlist, data egress, provider contracts, autonomy level | **OPEN** |
| PO-10: Metering/quotas | Token quotas, cost allocation, billing | **OPEN** |
| ADR-013: GRC content licensing | Compliance of AI-generated content | **OPEN** |
| ADR-016/017: Telemetry/SLO | AI latency, availability, cost monitoring | **OPEN** |

---

## 18. References

- [Architecture Baseline v1.0](../final-architecture-approval.md) — §5.4, §7, Principle 8, 9, 10
- [Overall Technical Architecture Blueprint](../phase-2/overall-technical-architecture.md) — §3.1, §5.4
- [Canonical Capability Registry](../canonical-capability-registry.md) — PS-09, XC-05
- [Vertical Slice Definition](../phase-2/vertical-slice-definition.md) — §5, §8, §9
- [Identity and Authorization Architecture](../phase-2/identity-and-authorization-architecture.md) — §11, §12
- [Detection, Investigation, Response Design](../phase-2/detection-investigation-response-design.md) — §6, §8, §14
- [API and Integration Contracts](../phase-2/api-and-integration-contracts.md) — §2, §6
- [Cryptographic Security Policy](../cryptographic-security-policy.md) — AI provider credential handling
- [Product Owner Decision Register](../product-owner-decision-register.md) — PO-08
- Backend implementation: `backend/ai/`, `backend/main.py` (router inclusion)
- Tests: `tests/test_ai_gateway.py`
- Proprietary AI: `proprietary_ai/ARCHITECTURE.md`