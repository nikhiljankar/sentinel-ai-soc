# PO-08 Approval Package — AI Autonomy, Data Use and Human Approval

**Status:** Founder APPROVED (date/signature not supplied); XC-03/IPSA and Legal PENDING. Overall: PENDING REQUIRED EXTERNAL APPROVALS. AI remains gated.
**Approvals required:** Founder; XC-03/IPSA (security architecture); Legal.

## 1. Business rationale
Deliver analyst productivity (summarize evidence, correlate events, explain findings, identify missing evidence, draft investigation/remediation recommendations) with a clear accountability boundary and no autonomous action.

## 2. Policy boundaries
**Permitted:** summarize security evidence; correlate events; explain findings/alerts; identify missing evidence; draft investigation and remediation recommendations.
**Prohibited:** authorize actions; execute remediation/response; enforce policy; create/close/resolve security records; bypass tenant authorization; present hypotheses as facts.

## 3. Security and privacy implications
- Tenant-scoped evidence access only; no cross-tenant.
- Data minimization + redaction before external processing.
- Contractual zero-retention required before any external provider processing.
- Facts vs hypotheses vs confidence vs missing evidence must be distinguishable.
- Model identity/version auditable; human accountable.
- Safe fallback to manual analysis on failure/uncertainty.

## 4. Rejected alternatives
No AI; low-impact automation; broader agent execution (each requires separate safety case).

## 5. Required technical controls
Read-only tenant-scoped evidence; no AI write scope to findings/alerts/cases/response; audit of request/model/version; advisory labeling; timeout/circuit fallback; redaction; provider zero-retention.

## 6. Acceptance criteria
1. AI output labeled advisory and never triggers action.
2. Evidence minimized/redacted; zero-retention contracted before processing.
3. Every AI step audited with model/version and human decision.
4. AI cannot authorize/execute; no sensitive transmission without separate approval.

## 7. Current implementation gap (gated, not fixed)
`backend/ai/gateway.py` has no state writes and is tenant-scoped/audited, but `AnalysisResponse` lacks an explicit `advisory` label and model **version** (only `model_id`). Fix is deferred until PO-08 approval; AI remains gated.

## 8. Founder approval
Approver: Founder. **Status: APPROVED** (date/signature not supplied). Signature/date: __________ / __________.

## 9. XC-03/IPSA review
Reviewer: XC-03/IPSA. **Status: PENDING.** Signature/date: __________ / __________.

## 10. Legal review
Reviewer: Legal. **Status: PENDING.** Signature/date: __________ / __________.