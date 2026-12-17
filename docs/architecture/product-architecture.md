# SENTINEL AI — Product Architecture (Seven Pillars)

**Status:** Authoritative product-architecture structure. Preserves Architecture Baseline v1.0 and approved PO-01/PO-08 (partial)/PO-12/PO-13/PO-15. Does not mark any capability implemented.
**Classification:** Product/architecture definition, not implementation.

## 1. Product vision
SENTINEL AI is a unified, modular enterprise cybersecurity platform for enterprises and MSSPs, integrating security data, engines, investigations, intelligence, risk, automation and AI-assisted operations on a shared, tenant-isolated foundation. Capabilities are delivered progressively through the approved roadmap; architecture-defined functionality is not assumed implemented.

## 2. Official pillars
### Pillar 1 — Core Platform Foundation
- **Purpose:** Shared identity, tenant, authorization, audit, config, licensing and admin services used by every domain.
- **Owns:** tenants, users, service identities, authn/authz, RBAC, sessions, audit, platform/tenant config, entitlements, platform admin.
- **Must not own:** domain detection logic, evidence storage semantics, response execution.
- **Exclusions:** no domain-specific analytics.

### Pillar 2 — Data and Infrastructure
- **Purpose:** Ingest, normalize, enrich, store, search and retain security data durably.
- **Owns:** collectors, ingestion gateway, canonical events, event bus/outbox, workers, dedup/idempotency/replay, storage, indexing, retention/lifecycle.
- **Must not own:** detection decisions, case/response workflow, AI inference.
- **Exclusions:** no dashboard/AI/search dependency for ingestion; no silent event loss.

### Pillar 3 — Core Cybersecurity Engines
- **Purpose:** Reusable deterministic analysis engines.
- **Owns:** detection, correlation, threat intelligence, asset inventory, vulnerability mgmt, analytics, risk, UEBA foundations.
- **Must not own:** tenant/identity (P1), case/response (P4), AI autonomy (P6).
- **Exclusions:** detection remains AI-independent.

### Pillar 4 — Security Operations and Response
- **Purpose:** SOC workflow from alert to human-approved response.
- **Owns:** SIEM/SOC ops, alert mgmt, investigation, case, incident, response recommendations, approval/execution ledger, SOAR foundations, controlled remediation, verification.
- **Must not own:** detection engine internals, raw evidence authority.
- **Exclusions:** no unapproved response execution; recommendation/authorization/execution/verification distinct (PO-13).

### Pillar 5 — Remaining Security Domains
- **Purpose:** Cloud, Identity, Endpoint, Network, App, Malware, OT/IoT, GRC/compliance.
- **Owns:** domain telemetry, detection content, investigations, reporting within shared contracts.
- **Must not own:** platform identity/tenant/audit, core engines duplication.
- **Exclusions:** no unsafe scanning/malware execution/OT disruption without isolation + authorization.

### Pillar 6 — SENTINEL AI Intelligence Layer
- **Purpose:** Evidence-grounded advisory intelligence.
- **Owns:** AI investigation assistance, correlation/analysis support, recommendations, explainability, model mgmt/eval/governance.
- **Must not own:** authorization, enforcement, response execution, authoritative determinations.
- **Exclusions:** **GATED** — PO-08 Founder-approved but XC-03/IPSA + Legal pending; ADR-014 pending. No activation.

### Pillar 7 — Frontend and User Experience
- **Purpose:** Operational UI across admin, SOC, intelligence, domains, AI.
- **Owns:** dashboards, workflows, asset/vuln views, admin, reporting, customer interfaces, UX system.
- **Must not own:** business rules/authorization (consumes P1–P6 APIs).
- **Exclusions:** current frontend is demo per frozen ADR-020; no production API integration until authorized.

## 3. Cross-cutting: Platform Integration (not an 8th pillar)
Shared contracts for identity, tenant context, authorization, audit, events, findings, alerts, cases, assets, TI, risk, response, AI evidence access, config, licensing. Stable versioned APIs; tenant isolation across APIs/events/DB/workers/caches/search; no domain bypasses another's authz/audit.

## 4. Ownership overlaps & shared rules
- **Assets:** P3 owns inventory/risk; P4 consumes for cases; P2 stores telemetry.
- **Findings/Alerts:** P3 produces; P4 manages lifecycle; P1 authorizes; P2 persists.
- **AI evidence:** P6 reads via P1-authorized, P2-stored evidence; never writes.
- **Licensing:** P1 enforces; all pillars consume entitlements.

## 5. Architecture principles
Preserve Baseline v1.0 and approved decisions; modular monolith (no premature microservices/K8s); explicit migrations; tenant isolation; append-only audit; least privilege; secure defaults; versioned contracts; AI advisory-only until fully authorized; no production-readiness claims without evidence.

## 6. Implemented vs vision
Current verified implementation is limited to parts of Pillars 1–4 (identity/RBAC/audit, collector/events/outbox, detection, findings/alerts) and a gated AI gateway (P6). Pillars 5 and most of 7 are architecture/vision. See `docs/execution/pillar-implementation-map.md`.
Detailed decomposition: `docs/architecture/capability-catalog.md` (7 pillars, 35 domains, 124 capabilities). Integration design: `docs/architecture/integration-architecture.md`. Blueprints: `docs/architecture/blueprints/` (common standards + 7 pillars).

## 7. Open questions requiring Founder approval
- Pillar 1 licensing/entitlement model and enforcement boundaries.
- Pillar 5 domain sequencing and first-party vs partner ownership (PO-09).
- Pillar 6 activation timing (PO-08 external approvals + ADR-014).
- Pillar 7 production API integration vs ADR-020.
- Platform Integration contract versioning authority.

---
**Preserved:** PO-01, PO-12, PO-13, PO-15 approved; PO-08 partial; ADR-014 pending; Baseline v1.0 frozen. No code/schema/API changes.