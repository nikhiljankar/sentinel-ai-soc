# Common Technical Standards (All Pillars)

**Status:** Proposed standards; approved architecture preserved. No implementation.
- **API:** versioned (`/api/v1`), tenant-scoped, validated, RBAC-checked, audited; fail-closed.
- **Events:** versioned canonical schemas; at-least-once + idempotent consumers; immutable raw evidence.
- **Data:** tenant_id mandatory; RLS on PostgreSQL; append-only histories; retention classes.
- **Security:** OIDC/JWKS; least privilege; Vault/KMS secrets; TLS 1.2+; no hardcoded creds.
- **Audit:** append-only, actor/time/reason, no secrets/payloads.
- **Observability:** RED metrics, correlation IDs, health/readiness.
- **Testing:** unit/integration/API/security/tenant-isolation/failure/perf.
- **Deployment:** modular monolith; explicit migrations; no premature K8s.
- **AI:** advisory-only, read-only, gated (PO-08/ADR-014).
- **Frontend:** ADR-020 demo until authorized.
- **Readiness:** design only; not production-ready.