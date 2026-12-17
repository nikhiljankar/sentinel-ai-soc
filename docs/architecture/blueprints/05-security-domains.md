# Pillar 5 Blueprint — Remaining Security Domains

**Status:** Proposed blueprint; architecture/vision only.
## Architecture
Domains: Cloud, Identity, Endpoint, Network, App, Malware (CAP-17), OT/IoT, GRC. Each integrates via shared contracts; no duplicate platform services.
## Backend
Per-domain collectors/services expose findings/IOC via P3 contracts. Authz via P1.
## Data
Domain entities tenant-scoped; evidence in P2; findings in P3.
## Security
Isolation for malware/OT; safety-aware; least privilege; audit; no unsafe actions without authorization.
## Frontend
Domain UIs (P7).
## Testing
Per-domain detection, isolation, safety.
## Ops
Per-domain health/metrics.
## Dependencies
P1/P2/P3/P4.
## Open decisions
Sequencing; first-party vs partner (PO-09); malware/OT isolation.
## Readiness
Not implemented.