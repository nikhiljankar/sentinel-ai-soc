# Decision Proposal — PO-13 Finding, Alert, Case, Incident and Response Ownership

**Decision package:** M1 decision refinement (founder review).
**Status:** APPROVED — Founder. Approval date not supplied; signature not supplied. Original proposal and rationale preserved below.
**Decision owner (role):** Product Owner. **Approver (role):** Founder.
**Date/approval/signature:** intentionally omitted; to be completed only by the approver.
**Related:** `product-owner-decision-register.md` (PO-13 approved, ADR-007); contracts `finding-v1.md`, `alert-v1.md`, `case-v1.md`, `audit-record-v1.md`.

## Founder decision brief
**Approved as proposed (Founder; date/signature not supplied):** separate Finding/Alert/Case/Response records with Case = Incident (one entity), append-only histories, and recommendation/approval/execution/verification separated; execution excluded from first release. Status: APPROVED (not implemented).

## Recommendation
Use **separate typed records with explicit, tenant-scoped links and append-only histories**, and **separate recommendation, approval, execution, and execution verification**:
- **Finding** — domain-owned analytic assertion (`finding-v1`).
- **Alert** — tenant-scoped triage unit aggregating findings (`alert-v1`).
- **Case** — investigation container; **an Incident is a Case that meets severity/impact criteria** (see resolution below).
- **Response Action** — separate approval/execution ledger with post-execution verification; never executed by AI.

### Case vs Incident resolution
**Case and Incident are one entity.** A Case becomes an Incident when it meets documented severity/impact criteria; "Incident" is a qualifying status, not a separate record.
**Rationale:** avoids dual authority and duplicate lifecycle/state; keeps one audit history and one owner; reduces orchestration complexity for the first release. A separate Incident entity can be introduced later only with a documented change and migration.

## Lifecycle and incident criteria
- **Finding:** new → active → resolved/suppressed/withdrawn (domain-owned).
- **Alert:** open → acknowledged → in_progress → resolved/suppressed/withdrawn; resolved→open only with explicit reopen reason.
- **Case/Incident:** open → investigating → contained/resolved/closed; Incident requires documented severity/impact criteria and a human decision.
- **Response Action:** recommended → approved → executing → verified (execution verification recorded separately).

## Implications
- **Business:** clear ownership/accountability; clean hand-off between triage and case management.
- **Architecture:** preserves domain boundaries (AD-12/13/15/16/17/18); avoids conflating severity, remediation, and incident status.
- **Security:** response requires human approval; all transitions audited; least-privilege execution; AI excluded.
- **Implementation:** linking/orchestration plus case service and approval/verification ledger are new M1 work.

## Affected capabilities / contracts / dependencies
- Capabilities: AD-12, AD-13, AD-15, AD-16, AD-17, AD-18; PS-06, PS-08.
- Contracts: `finding-v1`, `alert-v1`, `case-v1`, `audit-record-v1` (currently *Proposed, founder review required*).
- Dependencies: PO-01; contract approval; PO-08/ADR-014 for any AI step.

## Acceptance criteria
1. Finding → Alert → Case links are explicit, tenant-scoped, and audited.
2. Alert transitions follow the approved lifecycle with actor/time/reason.
3. Incident creation requires documented criteria and a human decision.
4. Response actions require separate approval and produce execution + verification audit records.
5. Append-only histories exist for all four record types.

## Rejected alternatives
- Separate Case and Incident entities (dual authority/lifecycle; deferred).
- Shared base contract for all objects (conflates lifecycle/authority).
- Event-sourced transitions only (higher complexity; not required first).
- Relational state without append-only history (weak auditability).

## Approver and revisit conditions
- **Approver:** Founder (Product Owner authority).
- **Revisit when:** case/response scope expands, contracts are approved/changed, or a regulated client imposes different retention/legal-hold needs.