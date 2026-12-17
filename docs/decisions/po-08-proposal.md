# Decision Proposal — PO-08 AI Autonomy, Data Use and Human Approval

**Decision package:** M1 decision refinement (founder review).
**Status:** APPROVED by Founder (approval date/signature not supplied). **XC-03/IPSA review: PENDING. Legal review: PENDING. Overall: PENDING REQUIRED EXTERNAL APPROVALS.** Original proposal preserved below; AI remains gated.
**Decision owner (role):** Product Owner. **Approver (role):** Founder (with XC-03/IPSA and Legal review).
**Date/approval/signature:** intentionally omitted; to be completed only by the approver.
**Related:** `product-owner-decision-register.md` (PO-08 Founder-approved, external reviews pending); `adr-014-proposal.md` (dependent); PS-09 AI gateway; `master-cybersecurity-capability-blueprint.md`.

## Founder decision brief
**Approve PO-08 as proposed?** One decision: evidence-grounded, advisory-only AI; no authorize/enforce/execute; minimization + redaction + zero-retention before external processing; model/version audit. Requires Founder + XC-03/IPSA + Legal. Status: PROPOSED (AI not activated).

## Recommendation
Allow **evidence-grounded, advisory-only AI assistance**.

**Permitted AI analysis:** summarize normalized evidence, correlate events/findings, draft investigation notes, and suggest next steps or response *recommendations*.

**Prohibited AI authority:** confirm maliciousness, change authorization/RBAC/ABAC, create/close cases or incidents, contain, or execute any response. AI output is never authoritative.

**Preconditions before any external provider processing:** evidence minimization, redaction of sensitive fields, and **contractual zero-retention**. AI must not authorize or execute response.

## Implications
- **Business:** analyst productivity with a clear accountability boundary; avoids autonomous-action safety-case overhang.
- **Architecture:** PS-09 remains a side-channel; deterministic detection/alerting stays authoritative; evidence treated as data (prompt-injection defenses).
- **Security:** minimizes data-egress/misuse risk; preserves human-in-the-loop; full audit of AI inputs/outputs.
- **Implementation:** requires provider contracts, redaction, output validation, evaluation, and model/version tracking before any non-advisory mode.

## Affected capabilities / contracts / dependencies
- Capabilities: PS-09, AD-13, AD-20, XC-03.
- Contracts: AI Investigation API v1; `audit-record-v1`.
- Dependencies: PO-06 (evidence), PO-07 (encryption), PO-05 (residency); **ADR-014 (implements this policy)**; provider contract review.

## Acceptance criteria
1. AI output is labeled advisory and never triggers an action.
2. Evidence sent to providers is minimized and redacted; zero-retention is contractually required before processing.
3. Every AI-assisted step is audited with model/version and the accountable human decision.
4. AI cannot authorize or execute response; no sensitive-data transmission without a separate approved decision.

## Rejected alternatives
- No AI (foregoes productivity; revisit later).
- Approved low-impact automation (needs action policy + safety case).
- Broader agent execution (unacceptable without separate explicit safety case).

## Approver and revisit conditions
- **Approver:** Founder (Product Owner authority), with XC-03/IPSA and Legal review.
- **Revisit when:** provider/data policy changes, a non-advisory use is proposed, or regulation/region changes.