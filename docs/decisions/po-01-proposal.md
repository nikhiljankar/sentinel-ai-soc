# Decision Proposal — PO-01 Product Scope and First Customer Outcome

**Decision package:** M1 decision refinement (founder review).
**Status:** PROPOSED — pending founder approval. Not an approved decision.
**Decision owner (role):** Product Owner. **Approver (role):** Founder.
**Date/approval/signature:** intentionally omitted; to be completed only by the approver.
**Related:** `product-owner-decision-register.md` (PO-01 approved 2026-12-06); `phase-3-readiness/03-implementation-roadmap.md`; `phase-3-readiness/08-phase-3-workstream-proposals.md`.

## Recommendation
Adopt **SIEM/SOC-first staged delivery**. Fund one measurable first customer outcome:

> **Alert-to-decision loop:** for **one tenant using synthetic demonstration data**, an analyst triages an alert, records a disposition, and produces an **auditable, human-approved response recommendation**. Execution of response is out of first-release scope and requires a separate approval.

Later cybersecurity domains remain **future roadmap capabilities**, gated on shared-platform and customer evidence.

## Implications
- **Business:** fastest demonstrable value loop; avoids broad-scope cost/support risk; defers vertical breadth until evidence exists.
- **Architecture:** preserves frozen Baseline v1.0 and all 21 CAP identities; no domain ownership change; later domains reuse the shared platform.
- **Security:** deterministic detection stays authoritative; AI advisory only; response requires human approval; tenant isolation (RLS) enforced; synthetic data only.
- **Implementation:** first release is testable end-to-end; depends on PO-13 (workflow objects) and PO-08/ADR-014 (AI boundary) before any AI step.

## Affected capabilities / contracts / dependencies
- Capabilities: AD-12, AD-13, AD-15, AD-16, AD-17, AD-18; PS-06, PS-08, PS-09.
- Contracts: `finding-v1`, `alert-v1`, `case-v1`, `audit-record-v1`.
- Dependencies: PO-13; PO-08 → ADR-014; M0 exit evidence + human approvals.

## Acceptance criteria
1. One end-to-end alert-to-decision loop demonstrated for one tenant with synthetic data.
2. Recommendation, approval, and execution are distinct recorded steps; execution is not performed in first release.
3. Every transition and recommendation is audited and human-approved.
4. No autonomous response action; no cross-tenant data access.
5. Later domains are explicitly deferred to a follow-on decision.

## Rejected alternatives
- All 21 divisions at once (integration/cost/support risk).
- Selected verticals first without a shared platform (overfitting).
- Platform/tooling-only (defers customer outcome).
- Revising the approved blueprint (traceability/ownership change; requires change control).

## Approver and revisit conditions
- **Approver:** Founder (Product Owner authority).
- **Revisit when:** first-loop evidence is in, a new customer outcome is funded, or a later domain requires different data/identity trust boundaries.