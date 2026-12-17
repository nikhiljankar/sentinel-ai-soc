# Decision Proposal — ADR-014 AI Autonomy Boundaries

**Decision package:** M1 decision refinement (founder review).
**Status:** PROPOSED — pending approval. Not an approved decision.
**Decision owner (role):** AI Lead with Product Owner. **Approver (role):** XC-03/IPSA + AI Lead (per ADR authority matrix), with Legal.
**Prerequisite:** **PO-08 must be approved first.** ADR-014 is the enforceable technical translation of PO-08.
**Date/approval/signature:** intentionally omitted; to be completed only by the approver.
**Related:** `phase-3-readiness/04-architecture-decision-register.md` (ADR-014 PENDING); `po-08-proposal.md`; PS-09.

## Founder decision brief
**Approve ADR-014 after PO-08?** One decision: Strict Advisory technical boundary (read-only evidence, no AI writes, audit, labeling, fail-safe). Requires PO-08 first, then XC-03/IPSA + AI Lead + Legal. Status: PENDING (not implemented).

## Recommendation
Adopt **Strict Advisory** as the AI autonomy boundary, translating PO-08 into enforceable technical rules:
- AI is outside deterministic detection, authorization, and enforcement paths.
- AI **cannot** create/close cases or incidents, change RBAC/ABAC, or execute response; it cannot modify security records or response state.
- All AI access is bounded, permissioned, audited, and human-approved.

## Enforceable technical boundaries
- **API permissions:** AI endpoints require tenant-scoped read of authorized evidence only; no write scope to findings/alerts/cases/response.
- **Audit:** every request records tenant, user, model id/version, prompt hash, and advisory output reference.
- **Failure behaviour:** provider timeout/error degrades to manual analysis; never blocks ingestion/detection.
- **Output labeling:** responses are marked `advisory`, versioned, and non-authoritative.
- **State safety:** AI-originated writes to security/response records are rejected by contract and code.

## Implications
- **Business:** predictable accountability; no autonomous-action liability.
- **Architecture:** PS-09 stays a side-channel; no AI in the enforcement trust path.
- **Security:** prevents prompt-injection/elevation from becoming authority; least privilege.
- **Implementation:** advisory UX only; auto-resolve/policy-driven modes out of scope.

## Affected capabilities / contracts / dependencies
- Capabilities: PS-09, AD-13, AD-17, AD-18, PS-06.
- Contracts: AI Investigation API v1; `audit-record-v1`.
- Dependencies: **PO-08 (prerequisite)**; PO-06/07/05 for data handling.

## Acceptance criteria
1. No AI-originated state change to findings, alerts, cases, or response (contract + code enforced).
2. Human approval is required and recorded for any AI-informed action.
3. AI failure/timeout degrades to manual analysis without blocking ingestion/detection.
4. Advisory outputs are labeled, versioned, and non-authoritative.

## Rejected alternatives
- Auto-resolve (unsafe; no accountability boundary).
- Policy-driven autonomy (requires action policy + safety case; premature).
- No AI (revisit; forgoes advisory value).

## Approver and revisit conditions
- **Approver:** XC-03/IPSA + AI Lead, with Legal, contingent on PO-08.
- **Revisit when:** a non-advisory capability is proposed, evaluation/rollback evidence exists, or provider/regulatory constraints change.