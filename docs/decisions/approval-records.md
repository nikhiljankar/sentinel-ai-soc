# Founder Decision Records — M1 Gate (Templates)

**Status:** PO-01, PO-13, and PO-08 (Founder) are APPROVED; PO-08 is PENDING XC-03/IPSA + Legal. ADR-014 remains PENDING. These are decision *records ready for review*, not approvals.
**Rule:** No approver may sign on the founder's behalf. Dates, signatures, and identities are intentionally blank and must be completed only by the designated approver. Approved registers remain unchanged until then.

---

## PO-01 — Product Scope and First Customer Outcome
- **Status:** APPROVED — 2026-12-06. **Approver (role):** Founder (Product Owner authority).
- **Authority source:** Product Owner Decision Register (PO-01 approved record).
- **Decision (recommended):** SIEM/SOC-first staged delivery. First outcome: one tenant, synthetic data, analyst investigates an alert, records a disposition, manages a case, and produces an auditable, human-approved response recommendation. Response execution excluded from first release. Other domains deferred.
- **Options rejected:** all-21-at-once; verticals-first without shared platform; platform-only; blueprint revision.
- **Evidence reviewed:** PO-01 proposal; Phase 3 roadmap; M0 package.
- **Dependencies:** PO-13; PO-08 → ADR-014; M0 exit evidence.
- **Affected documents:** PO register (on approval), roadmap, M1 backlog.
- **Revisit trigger:** first-loop evidence; new funded outcome; changed trust boundaries.
- **Approver signature / date:** __________ / __________

## PO-13 — Finding, Alert, Case, Incident and Response Ownership
- **Status:** APPROVED. **Approver (role):** Founder. **Approval date / signature:** not supplied (left blank).
- **Authority source:** Product Owner Decision Register (PO-13 approved record; ADR-007).
- **Decision (recommended):** Separate typed records with explicit tenant-scoped links and append-only histories. Case and Incident are **one entity** (Incident = Case meeting severity/impact criteria). Recommendation, authorization, execution, and verification are separate steps. Response execution excluded from first release.
- **Options rejected:** separate Case/Incident entities; shared base contract; event-sourced-only; non-append-only state.
- **Evidence reviewed:** PO-13 proposal; finding-v1/alert-v1/case-v1/audit-record-v1.
- **Dependencies:** PO-01; contract approval; PO-08/ADR-014 for AI.
- **Affected documents:** PO register (on approval); contracts; M1 backlog.
- **Revisit trigger:** scope expansion; contract change; regulated retention needs.
- **Approver signature / date:** __________ / __________

## PO-08 — AI Autonomy, Data Use and Human Approval
- **Status:** APPROVED by Founder (date/signature not supplied); **XC-03/IPSA + Legal PENDING**. **Approver (role):** Founder.
- **Authority source:** Product Owner Decision Register (PO-08 Founder-approved record; external reviews pending).
- **Decision (recommended):** Evidence-grounded, advisory-only AI. Permitted: summarize/correlate/draft recommendations. Prohibited: authorize, enforce, create/close cases, execute response. Minimization + redaction + contractual zero-retention before external processing. Model/version audit; human accountability.
- **Options rejected:** no AI; low-impact automation; broader agent execution.
- **Evidence reviewed:** PO-08 proposal; PS-09; PO-05/06/07.
- **Dependencies:** PO-06/07/05; ADR-014 implements; provider review.
- **Affected documents:** PO register (on approval); ADR-014; AI Investigation API.
- **Revisit trigger:** provider/data policy change; non-advisory proposal; regulation change.
- **Approver signature / date:** __________ / __________

## ADR-014 — AI Autonomy Boundaries
- **Approver (role):** XC-03/IPSA + AI Lead, with Legal.
- **Authority source:** ADR register authority matrix (AI/ML 013/014).
- **Prerequisite:** PO-08 approved first.
- **Decision (recommended):** Strict Advisory. AI outside detection/authorization/enforcement; no write to findings/alerts/cases/response; tenant-scoped read-only evidence; audit; advisory labeling/versioning; fail-safe to manual.
- **Options rejected:** auto-resolve; policy-driven autonomy; no AI.
- **Evidence reviewed:** ADR-014 proposal; PO-08; PS-09.
- **Dependencies:** PO-08; PO-06/07/05.
- **Affected documents:** ADR register (on approval); AI contracts.
- **Revisit trigger:** non-advisory capability; evaluation/rollback evidence; provider/regulatory change.
- **Approver signature / date:** __________ / __________

---

## Final decision sequence
1. ~~PO-01~~ **APPROVED 2026-12-06** → 2. ~~PO-13~~ **APPROVED (date not supplied)** → 3. ~~PO-08~~ **Founder APPROVED; PENDING XC-03/IPSA + Legal** → 4. ADR-014 (after PO-08 fully approved). M1 build gates on PO-01 + PO-13 + M0 exit; AI tasks gate on PO-08 (all approvals) + ADR-014.