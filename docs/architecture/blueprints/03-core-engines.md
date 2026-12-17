# Pillar 3 Blueprint — Core Cybersecurity Engines

**Status:** Proposed blueprint; detection implemented. Not production-ready.
## Architecture
Components: rule mgmt, detection eval, correlation, TI, asset, vuln, analytics/risk. Deps: P2 events, P1 authz, P4 consumer.
## Backend
APIs: rules, detections, assets, TI, risk. Background: detection workers. Errors: deterministic, no AI. Authz: tenant + engine perms.
## Data
Entities: rules(+versions), findings, assets, IOCs, vulns, risk. Append histories. RLS.
## Security
Deterministic detection AI-independent; least privilege; tenant isolation; audit.
## Frontend
Asset/vuln/TI/risk views (P7).
## Testing
Detection, correlation, rule versioning, tenant isolation, perf.
## Ops
Detection latency, rule coverage, metrics.
## Dependencies
P2 upstream; P4 downstream.
## Open decisions
UEBA privacy (PO-14); TI licensing (PO-09).
## Readiness
Detection/alerts implemented; TI/vuln/UEBA not.