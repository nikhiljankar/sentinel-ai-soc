# Pillar 1 Blueprint — Core Platform Foundation

**Status:** Proposed blueprint; approved Baseline preserved. Not implemented beyond current identity/RBAC/audit.
## Architecture
Components: tenant service, identity/auth, RBAC, audit, config, licensing, admin API. Internal boundaries per module; external: OIDC IdP, DB. Deps: P2 storage, P7 UI.
## Backend
APIs: tenants, users, roles, permissions, config, entitlements, admin. Background: none critical. Errors fail-closed. Authz: per-permission checks.
## Data
Entities: tenants, users, roles, permissions, memberships, sessions, audit, configs, subscriptions. Relationships tenant-scoped. Retention per class. RLS + tenant_id.
## Security
OIDC/JWKS, RBAC least privilege, tenant isolation, Vault/KMS, append-only audit, fail-closed.
## Frontend
Admin: tenants, users/roles, licensing, config, health (P7).
## Testing
Unit/integration/API/security/tenant-isolation (cross-tenant deny), failure.
## Ops
Logs/metrics/health, backup, migrations.
## Dependencies
P1 is the trust spine for all.
## Open decisions
Licensing/entitlement granularity; admin API surface.
## Readiness
Identity/RBAC/audit implemented; licensing/admin partial; not production-ready.