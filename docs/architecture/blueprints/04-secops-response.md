# Pillar 4 Blueprint — Security Operations & Response

**Status:** Proposed blueprint; findings/alerts implemented; case/response not. PO-13 approved model.
## Architecture
Components: alert mgmt, findings, case, incident, response recommendation/approval/execution/verification, SOAR. Deps: P3 findings, P1 authz, P2 evidence.
## Backend
APIs: alerts, findings, cases, response. Background: playbooks (later). Errors: audited. Authz: distinct perms per transition/approval.
## Data
Entities: findings, alerts, cases(=incident), response actions, approval ledger. Append-only. RLS.
## Security
Human approval required; execution excluded first release; least privilege; tenant isolation; audit.
## Frontend
SOC, alerts, findings, cases, response UI (P7).
## Testing
Lifecycle, links, approval separation, tenant isolation, negative.
## Ops
Queue, SLA, audit.
## Dependencies
P3 upstream; P5/P7.
## Open decisions
Case/Incident criteria detail; SOAR scope.
## Readiness
Findings/alerts implemented; case/response not.