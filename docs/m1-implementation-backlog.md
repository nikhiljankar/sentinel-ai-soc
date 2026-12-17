# M1 Implementation Backlog (Dependency-Ordered)

**Status:** Dependency-ordered plan with local execution evidence. PO-01 **approved 2026-12-06**; PO-13 **approved (date not supplied)**; PO-08 **Founder-approved, PENDING XC-03/IPSA + Legal**. Eligible development follows Gate A. M0 production and release criteria remain open. AI tasks also need PO-08 (all approvals) + ADR-014. Execution excluded from first release.

## M1A — Technical Vertical Slice (Gate A)
- **T1 Finding-to-Alert linking** — Reuse `findings/service.link_finding_to_alert` and schema v22. Dependencies: active grants, verified tenant context, RLS, composite foreign keys, and retention guards. Acceptance: same-tenant links and audit work through the analyst API, replay is idempotent, and cross-tenant writes are rejected. Historical unlinking remains blocked by PO-06. Tests: `test_detection_alerts.py`, `test_finding_repository.py`.
- **T2 Alert lifecycle + append-only history** — reuse `transition_alert`, `list_alert_history`. Deps: T1. Locally verified: authorized, reasoned `resolved → new` reopening maps the contract’s open triage state to the existing runtime state. Prior cycles remain in immutable history. Tests: `test_detection_alerts.py`.
- **T3 Tenant-scoped query + core analyst APIs** — reuse events/findings/alerts APIs. Deps: T2. Acceptance: tenant-scoped reads only; 404 cross-tenant. Tests: `test_api_security.py`.
- **T4 Ingest + detection verification** — reuse collector v1 + `detections/engine`. Deps: signed collector contract and isolated runtime evidence. Acceptance: replay/idempotency verified. Tests: `test_collector_http_contract.py`.
- **T5 Audit + evidence traceability** — reuse `audit_events`, `append_event_audit`. Deps: T3. Acceptance: ordered event→finding→alert chain. Tests: audit chain test.

**M1A development exit:** Tenant isolation, replay/idempotency and the local technical slice are verified with no AI in path. M0 production and release acceptance remain separate.

## M1B — First Customer Workflow (gated by M1A + PO-13)
- **T6 Case service + creation criteria** — new `backend/cases/{service,api}.py`, migration. Deps: T2, PO-13. Investigation draft creation and read are locally implemented. The Founder-approved rubric and dedicated human reviewer workflow are implemented in schema v26. Tests: `test_cases.py`.
- **T7 Finding→Alert→Case relationships** — reuse T1/T6. Deps: T6. Draft case-to-alert links are implemented. Traversal uses independent alert and finding permissions, and link listing requires access to both the case and alerts. Incident-specific progression remains separate.
- **T8 Analyst triage + disposition** — ordinary investigation transitions are locally implemented and verified with revision checks and actor/time/reason audit. Deps: T7. Tests: `test_cases.py`.
- **T9 Response recommendation + approval ledger** — locally implemented and verified with independent human approval and append-only records. Deps: T8, PO-13. Tests: `test_response.py`.

**M1B local PO-01 outcome:** the complete synthetic alert-to-decision backend workflow passed with real PostgreSQL, Redpanda and OpenSearch. See the integrated evidence.

## Gated (not in M1A/M1B)
- **T10 Advisory AI investigation** — reuse `backend/ai/*`. Deps: **PO-08 + ADR-014 approved**; T5. AI remains out of M1 unless a formally approved roadmap change moves it forward.

## Parallelism
T1→T2→T3→T5 and T4 can run in parallel once their development prerequisites hold; T6→T7→T8→T9 sequential in M1B; T10 only after AI approvals.