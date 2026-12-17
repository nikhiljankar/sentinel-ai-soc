# Decision Request — M1A Progression

**Historical request.** Founder v1.1 superseded the universal restriction below. Eligible M1A development now follows Gate A.

**Status:** REQUESTED — not authorized. No M1 implementation until approved.
**Gate:** M0 exit evidence (real-PG RLS, 5 CI runs, approvals) + Founder progression authorization.

## Requested decision
Authorize M1A (Technical Vertical Slice) to begin once M0 exit evidence is recorded.

## Scope (M1A only)
Ingest, deterministic detection, Finding/Alert with tenant-scoped links, tenant-scoped query, core analyst APIs. No Case/Response, no AI, no frontend API integration (ADR-020).

## First task
T1 Finding→Alert linking (reuse `detections/service.link_finding_to_alert`), audited, cross-tenant rejected.

## Approver
Founder (progression), with Platform Lead (M0 exit) and XC-03/IPSA (security).

## Status
PENDING. M0 remains incomplete; M1A/M1B gated.