# SENTINEL AI — Cross-Pillar Integration Architecture

**Status:** Authoritative integration design. Documentation only; no implementation. Preserves Baseline v1.0, approved PO decisions, PO-08 partial, ADR-014 pending. AI advisory-only and gated.

## 1. Pillar-to-pillar dependency matrix
| From → To | Why | Information | Sync/Async | If unavailable |
|-----------|-----|-------------|------------|----------------|
| P1 → all | authz/tenant/audit | principal, tenant, perms | Sync (API) | Fail-closed (deny) |
| P2 → P3 | events | canonical events | Async (bus) | Buffer/retry; no loss |
| P3 → P4 | findings/alerts | finding, alert | Async | Retry; alert not created |
| P4 → P5 | cases/evidence | case refs | Async | Case persists; link later |
| P5 → P3 | domain findings | findings/IOC | Async | Retry |
| P6 → P1/P2 | evidence read | authorized evidence | Sync read | Degrade to manual |
| P7 → P1–P6 | views | read models | Sync (API) | Error/empty state |
| P3 → P2 | TI enrichment | IOC/rep | Async | Detection continues |

## 2. Shared services ownership matrix
| Service | Owner | Consumers | Rule |
|---------|-------|-----------|------|
| Tenant context | P1 | all | request-scoped, never client-set |
| Identity/authz | P1 | all | fail-closed; least privilege |
| Audit | P1 | all | append-only; no bypass |
| Configuration | P1 | all | tenant/platform scoped |
| Licensing/entitlements | P1 | all | enforce at API boundary |
| Event/data contracts | P2 | P3–P7 | versioned schemas |
| Notifications | P1 | P4/P7 | tenant-scoped |
| Secrets/keys | P1 | all | Vault/KMS; no hardcode |
| Observability | P1 | all | RED metrics, correlation IDs |
| API governance | P1 | all | versioned, validated |

## 3. Data ownership matrix
| Data | Owner | Producer | Consumers | Lifecycle |
|------|-------|----------|-----------|-----------|
| Raw evidence | P2 | collector | P3/P4/P6 | immutable, retention |
| Canonical events | P2 | ingestion | P3/P4 | retention |
| Assets | P3 | P3/P5 | P4/P7 | lifecycle |
| Findings | P3 | engines | P4/P7 | append history |
| Alerts | P4 | P3 | P4/P7 | append history |
| Cases/Incidents | P4 | P4 | P5/P7 | append history |
| TI indicators | P3 | feeds | P3/P4 | freshness/confidence |
| Risk | P3 | analytics | P4/P7 | computed |
| Evidence refs | P4 | case | P6/P7 | tenant-scoped |
| Audit | P1 | all | P1/P7 | append-only |

## 4. Integration contract inventory
| Contract | Status | Notes |
|----------|--------|-------|
| Collector HTTP v1 | IMPLEMENTED | `docs/contracts/collector-http-v1.md` |
| Security event v1 | IMPLEMENTED | `security-event-v1.md` |
| Finding v1 | PROPOSED | needs approval |
| Alert v1 | PROPOSED | needs approval |
| Case v1 | PROPOSED | needs approval |
| Audit record v1 | PROPOSED | needs approval |
| AI Investigation API v1 | PARTIAL/GATED | `backend/ai/contracts.py` |
| Asset v1 | MISSING | no contract |
| TI indicator v1 | MISSING | no contract |
| Risk v1 | MISSING | no contract |
| Response action v1 | MISSING | no contract |
| Notification v1 | MISSING | no contract |
| Config/entitlement v1 | MISSING | no contract |

## 5. End-to-end workflow maps (status)
1. Ingest→Detect: IMPLEMENTED (collector→events→detection).
2. Detect→Finding/Alert: IMPLEMENTED.
3. Alert→Investigation: PARTIAL (no case).
4. Investigation→Case: NOT IMPLEMENTED.
5. Asset discovery→Vuln: NOT IMPLEMENTED.
6. TI enrichment→Detection: NOT IMPLEMENTED.
7. Analysis→Risk: NOT IMPLEMENTED.
8. AI assist→human-reviewed rec: GATED (PO-08/ADR-014).
9. Approved response→execution→verification: NOT IMPLEMENTED (execution excluded first release).

## 6. Failure-handling requirements
- Tenant isolation failure → deny + audit + alert.
- Unauthorized access → 404/403 + audit.
- Invalid/duplicate events → reject/idempotent + audit.
- Delivery failure → outbox retry/DLQ; no loss.
- Out-of-order → versioned/ordered keys.
- Service unavailable → backpressure/ degrade; ingestion independent.
- Corruption → hash verify + quarantine.
- Retry/replay → idempotent, no duplicate audit.
- Audit gap → fail-closed for high-risk.
- AI misuse → no state writes; advisory only.
- Unauthorized remediation → blocked; approval required.

## 7. Cross-pillar security requirements
Tenant isolation at API/DB/worker/cache/search; least privilege; append-only audit; immutable raw evidence; deterministic detection AI-independent; AI read-only advisory (gated); secrets in Vault/KMS; TLS 1.2+; signed images; SBOM/scan; no cross-tenant refs; redaction of inaccessible content.

## 8. Missing integration contracts (priority)
Asset v1, TI indicator v1, Risk v1, Response action v1, Notification v1, Config/entitlement v1; finalize Finding/Alert/Case/Audit after PO-13 (contract approvals).