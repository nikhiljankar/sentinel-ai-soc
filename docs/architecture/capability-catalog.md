# SENTINEL AI — Capability Catalog (Seven Pillars)

**Status:** Authoritative decomposition. Documentation only; no implementation implied. Preserves Baseline v1.0, PO-01/12/13/15, PO-08 (partial), ADR-014 (pending). Reuses approved CAP identities (e.g., CAP-03, CAP-12, CAP-14, CAP-15, CAP-16, CAP-17).
**Hierarchy:** Pillar → Domain → Subsystem → Module → Submodule → Capability.
**Status values:** IMPLEMENTED / PARTIAL / ARCH-ONLY / NOT-IMPL / GATED.

## Counts
- Pillars: **7**
- Domains: **35**
- Subsystems/Modules (leaf): **124**
- Capabilities: **124** (register below; each capability is a leaf module)

## Pillar 1 — Core Platform Foundation (CAP-03 internal governance separate)
Domains: D1.1 Identity & Access; D1.2 Tenant & Organization; D1.3 Audit & Accountability; D1.4 Configuration & Licensing; D1.5 Platform Administration.
| ID | Capability | Purpose | Inputs → Outputs | Deps | Data owner | Security | Audit | Status |
|----|-----------|---------|------------------|------|-----------|----------|-------|--------|
| CAP-1-001 | Tenant provisioning | Create tenant | req → tenant | — | P1 | authz, isolation | yes | IMPLEMENTED |
| CAP-1-002 | Tenant lifecycle | suspend/close | admin → state | 001 | P1 | authz | yes | PARTIAL |
| CAP-1-003 | Org/customer mgmt | org hierarchy | admin → org | 001 | P1 | authz | yes | NOT-IMPL |
| CAP-1-004 | User identity | user records | admin → user | 001 | P1 | authz | yes | IMPLEMENTED |
| CAP-1-005 | Service identity | workload ids | admin → svc | 001 | P1 | least priv | yes | PARTIAL |
| CAP-1-006 | OIDC authentication | verify token | token → principal | 004 | P1 | JWKS, exp/aud | yes | IMPLEMENTED |
| CAP-1-007 | Session mgmt | sessions | login → session | 006 | P1 | secure cookies | yes | PARTIAL |
| CAP-1-008 | RBAC | roles/perms | principal → perms | 004 | P1 | least priv | yes | IMPLEMENTED |
| CAP-1-009 | Permission mgmt | permission catalog | admin → perms | 008 | P1 | authz | yes | PARTIAL |
| CAP-1-010 | Authorization decision | check perm | principal+res → allow/deny | 008 | P1 | fail-closed | yes | IMPLEMENTED |
| CAP-1-011 | Audit append | audit record | action → record | — | P1 | append-only | yes | IMPLEMENTED |
| CAP-1-012 | Audit query | audit search | filter → records | 011 | P1 | privileged | yes | PARTIAL |
| CAP-1-013 | Platform config | config store | admin → config | 001 | P1 | authz | yes | PARTIAL |
| CAP-1-014 | Tenant config | per-tenant cfg | admin → cfg | 001 | P1 | authz | yes | NOT-IMPL |
| CAP-1-015 | Entitlement validation | feature gate | tenant → entitle | 001 | P1 | fail-closed | yes | NOT-IMPL |
| CAP-1-016 | Subscription state | plan state | admin → sub | 015 | P1 | authz | yes | NOT-IMPL |
| CAP-1-017 | Platform admin API | admin ops | admin → ops | 008 | P1 | authz | yes | PARTIAL |
| CAP-1-018 | Security policy mgmt | policy store | admin → policy | 013 | P1 | authz | yes | NOT-IMPL |
| CAP-1-019 | Platform health | status | probe → health | — | P1 | none | no | IMPLEMENTED |
| CAP-1-020 | Internal product security (IPSA) | internal governance | internal → assurance | — | IPSA | separate | yes | ARCH-ONLY |

## Pillar 2 — Data & Infrastructure
Domains: D2.1 Collection; D2.2 Ingestion; D2.3 Processing; D2.4 Storage & Search; D2.5 Lifecycle.
| ID | Capability | Purpose | Inputs → Outputs | Deps | Owner | Security | Audit | Status |
|----|-----------|---------|------------------|------|-------|----------|-------|--------|
| CAP-2-001 | Collector auth | verify agent | key/sig → auth | P1 | P2 | Ed25519 | yes | IMPLEMENTED |
| CAP-2-002 | Event ingestion | accept event | HTTP → receipt | 001 | P2 | limits | yes | IMPLEMENTED |
| CAP-2-003 | Replay protection | nonce | event → accept/reject | 002 | P2 | replay | yes | IMPLEMENTED |
| CAP-2-004 | Idempotency | dedup | event → once | 002 | P2 | key | yes | IMPLEMENTED |
| CAP-2-005 | Validation | schema check | raw → valid | 002 | P2 | bounds | yes | IMPLEMENTED |
| CAP-2-006 | Normalization | canonical | valid → canonical | 005 | P2 | none | yes | IMPLEMENTED |
| CAP-2-007 | Enrichment | context | canonical → enriched | 006 | P2 | none | yes | PARTIAL |
| CAP-2-008 | Event bus | publish | event → bus | 006 | P2 | none | yes | IMPLEMENTED |
| CAP-2-009 | Transactional outbox | durable | event → outbox | 008 | P2 | atomic | yes | IMPLEMENTED |
| CAP-2-010 | Worker/queue | process | outbox → done | 009 | P2 | lease | yes | IMPLEMENTED |
| CAP-2-011 | Retry/DLQ | recovery | fail → retry | 010 | P2 | bounded | yes | IMPLEMENTED |
| CAP-2-012 | Raw evidence storage | immutable | event → blob | 002 | P2 | WORM | yes | PARTIAL |
| CAP-2-013 | Search/index | query | q → hits | 006 | P2 | tenant | yes | PARTIAL |
| CAP-2-014 | Retention/lifecycle | expire | policy → delete | 012 | P2 | hold | yes | ARCH-ONLY |
| CAP-2-015 | Ingestion monitoring | metrics | → health | 002 | P2 | none | no | PARTIAL |
| CAP-2-016 | Backpressure | load shed | load → reject | 002 | P2 | none | yes | ARCH-ONLY |
| CAP-2-017 | Tenant data access | scoped read | principal → rows | P1 | P2 | isolation | yes | IMPLEMENTED |
| CAP-2-018 | Data integrity | digest | blob → verify | 012 | P2 | hash | yes | PARTIAL |

## Pillar 3 — Core Engines
Domains: D3.1 Detection & Correlation; D3.2 Threat Intelligence; D3.3 Asset & Vulnerability; D3.4 Analytics & Risk.
| ID | Capability | Purpose | Inputs → Outputs | Deps | Owner | Security | Audit | Status |
|----|-----------|---------|------------------|------|-------|----------|-------|--------|
| CAP-3-001 | Rule mgmt | CRUD rules | admin → rule | P1 | P3 | authz | yes | PARTIAL |
| CAP-3-002 | Rule versioning | version | rule → ver | 001 | P3 | none | yes | NOT-IMPL |
| CAP-3-003 | Detection eval | match | event → finding | 001 | P3 | none | yes | IMPLEMENTED |
| CAP-3-004 | Correlation | correlate | events → finding | 003 | P3 | none | yes | PARTIAL |
| CAP-3-005 | Stateful detection | state | seq → finding | 003 | P3 | none | yes | NOT-IMPL |
| CAP-3-006 | Alert generation | alert | finding → alert | 003 | P3 | none | yes | IMPLEMENTED |
| CAP-3-007 | Detection testing | test | rule → result | 001 | P3 | none | yes | NOT-IMPL |
| CAP-3-008 | Tuning | tune | metrics → rule | 001 | P3 | authz | yes | NOT-IMPL |
| CAP-3-009 | IOC mgmt | CRUD IOC | admin → ioc | P1 | P3 | authz | yes | NOT-IMPL |
| CAP-3-010 | Feed ingestion | feeds → IOC | feed → ioc | 009 | P3 | source trust | yes | NOT-IMPL |
| CAP-3-011 | Reputation | score | ioc → rep | 009 | P3 | none | yes | NOT-IMPL |
| CAP-3-012 | TI correlation | match | event → ti | 009 | P3 | none | yes | NOT-IMPL |
| CAP-3-013 | Asset inventory | CRUD assets | admin → asset | P1 | P3 | authz | yes | PARTIAL |
| CAP-3-014 | Asset discovery | discover | scan → asset | 013 | P3 | isolation | yes | NOT-IMPL |
| CAP-3-015 | Asset criticality | score | asset → crit | 013 | P3 | none | yes | NOT-IMPL |
| CAP-3-016 | Vulnerability mgmt | track | scan → vuln | 013 | P3 | authz | yes | NOT-IMPL |
| CAP-3-017 | Risk scoring | score | asset+vuln → risk | 015,016 | P3 | none | yes | NOT-IMPL |
| CAP-3-018 | Exposure prioritization | rank | risk → prio | 017 | P3 | none | yes | NOT-IMPL |
| CAP-3-019 | Security analytics | metrics | events → metrics | P2 | P3 | none | yes | NOT-IMPL |
| CAP-3-020 | UEBA foundations | baseline | events → anomaly | 019 | P3 | privacy | yes | NOT-IMPL |

## Pillar 4 — Security Operations & Response
Domains: D4.1 SOC Ops; D4.2 Alert & Finding; D4.3 Investigation & Case; D4.4 Response & SOAR.
| ID | Capability | Purpose | Inputs → Outputs | Deps | Owner | Security | Audit | Status |
|----|-----------|---------|------------------|------|-------|----------|-------|--------|
| CAP-4-001 | SOC overview | monitor | alerts → view | P3 | P4 | tenant | yes | PARTIAL |
| CAP-4-002 | Alert triage | ack | alert → ack | 001 | P4 | authz | yes | IMPLEMENTED |
| CAP-4-003 | Alert lifecycle | transitions | alert → state | 002 | P4 | authz | yes | IMPLEMENTED |
| CAP-4-004 | Alert suppression | suppress | policy → supp | 003 | P4 | authz | yes | NOT-IMPL |
| CAP-4-005 | Finding mgmt | lifecycle | finding → state | P3 | P4 | authz | yes | IMPLEMENTED |
| CAP-4-006 | Finding→Alert link | link | finding+alert | 003,005 | P4 | tenant | yes | IMPLEMENTED |
| CAP-4-007 | Case mgmt | case CRUD | req → case | 006 | P4 | authz | yes | NOT-IMPL |
| CAP-4-008 | Incident qualification | criteria | case → incident | 007 | P4 | authz | yes | NOT-IMPL |
| CAP-4-009 | Investigation history | timeline | case → hist | 007 | P4 | append | yes | NOT-IMPL |
| CAP-4-010 | Analyst assignment | assign | case → owner | 007 | P4 | authz | yes | NOT-IMPL |
| CAP-4-011 | Evidence mgmt | refs | case → ev | 007 | P4 | tenant | yes | NOT-IMPL |
| CAP-4-012 | Response recommendation | draft | case → rec | 009 | P4 | none | yes | NOT-IMPL |
| CAP-4-013 | Response approval | approve | rec → appr | 012 | P4 | authz | yes | NOT-IMPL |
| CAP-4-014 | Response execution | execute | appr → act | 013 | P4 | least priv | yes | NOT-IMPL |
| CAP-4-015 | Response verification | verify | act → ver | 014 | P4 | none | yes | NOT-IMPL |
| CAP-4-016 | Incident reporting | report | case → report | 008 | P4 | tenant | yes | NOT-IMPL |
| CAP-4-017 | SOAR foundations | orchestrate | playbook → act | 013 | P4 | authz | yes | ARCH-ONLY |
| CAP-4-018 | Controlled remediation | remediate | appr → fix | 014 | P4 | isolation | yes | NOT-IMPL |

## Pillar 5 — Remaining Security Domains
Domains: D5.1 Cloud; D5.2 Identity Security; D5.3 Endpoint; D5.4 Network; D5.5 Application; D5.6 Malware (CAP-17); D5.7 OT/IoT; D5.8 GRC.
| ID | Capability | Purpose | Inputs → Outputs | Deps | Owner | Security | Audit | Status |
|----|-----------|---------|------------------|------|-------|----------|-------|--------|
| CAP-5-001 | Cloud asset inventory | inventory | cloud → asset | P3 | P5 | authz | yes | NOT-IMPL |
| CAP-5-002 | Cloud posture | misconfig | cloud → finding | 001 | P5 | none | yes | NOT-IMPL |
| CAP-5-003 | Cloud workload sec | detect | events → finding | P2 | P5 | none | yes | NOT-IMPL |
| CAP-5-004 | Identity threat detect | detect | id events → finding | P2 | P5 | privacy | yes | NOT-IMPL |
| CAP-5-005 | Privileged access mon | monitor | id → finding | 004 | P5 | privacy | yes | NOT-IMPL |
| CAP-5-006 | Auth anomaly | detect | id → finding | 004 | P5 | privacy | yes | NOT-IMPL |
| CAP-5-007 | Endpoint telemetry | collect | ep → events | P2 | P5 | isolation | yes | NOT-IMPL |
| CAP-5-008 | Endpoint detection | detect | ep → finding | 007 | P5 | none | yes | NOT-IMPL |
| CAP-5-009 | Network telemetry | collect | net → events | P2 | P5 | isolation | yes | NOT-IMPL |
| CAP-5-010 | Network threat detect | detect | net → finding | 009 | P5 | none | yes | NOT-IMPL |
| CAP-5-011 | App security mon | detect | app → finding | P2 | P5 | none | yes | NOT-IMPL |
| CAP-5-012 | API security | detect | api → finding | 011 | P5 | none | yes | NOT-IMPL |
| CAP-5-013 | Malware static analysis | analyze | file → report | P2 | P5 | isolation | yes | NOT-IMPL |
| CAP-5-014 | Malware intel | intel | analysis → ioc | 013 | P5 | isolation | yes | NOT-IMPL |
| CAP-5-015 | OT/IoT inventory | inventory | ot → asset | P3 | P5 | safety | yes | NOT-IMPL |
| CAP-5-016 | OT protocol monitor | monitor | ot → finding | 015 | P5 | safety | yes | NOT-IMPL |
| CAP-5-017 | Policy mgmt | policies | admin → policy | P1 | P5 | authz | yes | NOT-IMPL |
| CAP-5-018 | Control mapping | map | policy → control | 017 | P5 | none | yes | NOT-IMPL |
| CAP-5-019 | Compliance evidence | collect | control → ev | 018 | P5 | tenant | yes | NOT-IMPL |
| CAP-5-020 | Risk register | track | risk → reg | 018 | P5 | authz | yes | NOT-IMPL |
| CAP-5-021 | Compliance reporting | report | ev → report | 019 | P5 | tenant | yes | NOT-IMPL |

## Pillar 6 — SENTINEL AI Intelligence Layer (GATED)
Domains: D6.1 AI Core; D6.2 Investigation Assistance; D6.3 Model Governance.
| ID | Capability | Purpose | Inputs → Outputs | Deps | Owner | Security | Audit | Status |
|----|-----------|---------|------------------|------|-------|----------|-------|--------|
| CAP-6-001 | Evidence-grounded analysis | summarize | evidence → summary | P2,P1 | P6 | tenant, redact | yes | GATED |
| CAP-6-002 | Correlation assistance | correlate | events → assist | 001 | P6 | tenant | yes | GATED |
| CAP-6-003 | Alert summarization | summarize | alert → summary | 001 | P6 | tenant | yes | GATED |
| CAP-6-004 | Threat explanation | explain | finding → expl | 001 | P6 | tenant | yes | GATED |
| CAP-6-005 | Risk analysis assist | analyze | risk → assist | 001 | P6 | tenant | yes | GATED |
| CAP-6-006 | Recommendations | draft | case → rec | 001 | P6 | advisory | yes | GATED |
| CAP-6-007 | Missing-evidence ID | identify | evidence → gaps | 001 | P6 | none | yes | GATED |
| CAP-6-008 | Confidence reporting | score | → confidence | 001 | P6 | none | yes | GATED |
| CAP-6-009 | Explainability | trace | → evidence refs | 001 | P6 | none | yes | GATED |
| CAP-6-010 | Model registry | register | model → ver | P1 | P6 | authz | yes | NOT-IMPL |
| CAP-6-011 | Model evaluation | eval | model → metrics | 010 | P6 | none | yes | NOT-IMPL |
| CAP-6-012 | AI auditability | audit | request → record | 001 | P6 | append | yes | GATED |

## Pillar 7 — Frontend & UX
Domains: D7.1 Admin UI; D7.2 SOC UI; D7.3 Intelligence UI; D7.4 Domain UIs; D7.5 AI UI; D7.6 Reporting/UX.
| ID | Capability | Purpose | Inputs → Outputs | Deps | Owner | Security | Audit | Status |
|----|-----------|---------|------------------|------|-------|----------|-------|--------|
| CAP-7-001 | Platform overview | dashboard | api → view | P1 | P7 | tenant | no | ARCH-ONLY |
| CAP-7-002 | Tenant mgmt UI | admin | api → view | 001 | P7 | authz | yes | NOT-IMPL |
| CAP-7-003 | User/role UI | admin | api → view | 001 | P7 | authz | yes | NOT-IMPL |
| CAP-7-004 | Licensing UI | admin | api → view | 001 | P7 | authz | yes | NOT-IMPL |
| CAP-7-005 | SOC overview UI | monitor | api → view | P4 | P7 | tenant | no | ARCH-ONLY |
| CAP-7-006 | Alerts UI | triage | api → view | 005 | P7 | tenant | yes | NOT-IMPL |
| CAP-7-007 | Findings UI | view | api → view | 005 | P7 | tenant | yes | NOT-IMPL |
| CAP-7-008 | Case UI | investigate | api → view | 005 | P7 | tenant | yes | NOT-IMPL |
| CAP-7-009 | Response UI | approve | api → view | 005 | P7 | authz | yes | NOT-IMPL |
| CAP-7-010 | Asset/vuln UI | view | api → view | P3 | P7 | tenant | no | NOT-IMPL |
| CAP-7-011 | TI UI | view | api → view | P3 | P7 | tenant | no | NOT-IMPL |
| CAP-7-012 | Domain UIs | view | api → view | P5 | P7 | tenant | no | NOT-IMPL |
| CAP-7-013 | AI analyst UI | assist | api → view | P6 | P7 | tenant | yes | GATED |
| CAP-7-014 | Reporting | export | api → report | P4 | P7 | tenant | yes | NOT-IMPL |
| CAP-7-015 | Design system/UX | consistent | → ui | — | P7 | none | no | PARTIAL |

## Ownership matrix (summary)
- P1 owns identity/tenant/authz/audit/licensing; all consume.
- P2 owns data plane; P3/P4 consume.
- P3 owns engines; P4 consumes findings/alerts.
- P4 owns workflow/response; P6 advises only.
- P5 owns domain content; integrates via shared contracts.
- P6 read-only advisory; no writes.
- P7 consumes APIs; no business rules.
- Internal product security (CAP-1-020) is IPSA, separate from customer CAP-03.

## Dependency references
P1 → P2 → P3 → P4 → P5; P6 depends on P1/P2 (gated); P7 depends on all. Cross-cutting Platform Integration contracts (see `product-architecture.md`).

## Unresolved capability questions
- Licensing enforcement granularity (CAP-1-015/016).
- Case/Incident boundary confirmation (CAP-4-007/008) — PO-13 approved Case=Incident.
- AI activation (P6) pending PO-08 external + ADR-014.
- P7 production integration vs ADR-020.
- Malware/OT safe-execution isolation requirements.