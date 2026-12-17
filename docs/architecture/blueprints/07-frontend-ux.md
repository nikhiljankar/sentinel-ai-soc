# Pillar 7 Blueprint — Frontend & UX

**Status:** Proposed blueprint; current app is demo per frozen ADR-020. No production API integration.
## Architecture
React/Vite SPA; design system; permission-aware, tenant-aware views consuming P1–P6 APIs (future).
## Backend
Consumes versioned APIs; no business rules client-side.
## Data
Read models only; no local authority.
## Security
Token handling, route/permission guards, no cross-tenant views, redaction.
## Frontend
Screens: admin, SOC, alerts/findings/cases, assets/vuln/TI, domains, AI, reporting; loading/empty/error/permission states.
## Testing
Component, workflow, permission, error states.
## Ops
Build, static hosting (later).
## Dependencies
All pillars.
## Open decisions
Production integration timing vs ADR-020.
## Readiness
Demo only; not production.