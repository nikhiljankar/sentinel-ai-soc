# Pillar 6 Blueprint — SENTINEL AI Intelligence Layer (GATED)

**Status:** Proposed blueprint; gateway exists but GATED (PO-08 partial; ADR-014 pending). No activation.
## Architecture
Components: AI gateway, evidence reader, model registry/eval, audit. Read-only; outside detection/authz/enforcement.
## Backend
API: AI Investigation v1 (advisory). Errors: timeout/circuit → manual. Authz: tenant + `assets:read`; no write scope.
## Data
Reads authorized evidence; writes only audit. Model/version tracked.
## Security
Tenant-scoped, redaction, zero-retention before external, no state writes, advisory label, fail-safe.
## Frontend
AI analyst UI (P7, gated).
## Testing
Advisory labeling, no-write, tenant isolation, failure fallback.
## Ops
Model latency, provider health, cost.
## Dependencies
P1/P2; PO-08/ADR-014.
## Open decisions
Model/version labeling; provider conditions.
## Readiness
Gateway implemented; gated; not activated.