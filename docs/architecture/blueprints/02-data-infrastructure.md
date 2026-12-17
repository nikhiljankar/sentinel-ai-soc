# Pillar 2 Blueprint — Data & Infrastructure

**Status:** Proposed blueprint; collector/events/outbox implemented. Not production-ready.
## Architecture
Components: collector auth, ingestion API, normalizer, enricher, bus, outbox, workers, storage, search, lifecycle. Deps: P1 auth, P3 consumers.
## Backend
APIs: collector v1, event query. Background: outbox workers (leased). Errors: retry/DLQ, no loss. Authz: tenant + collector perms.
## Data
Entities: raw evidence (immutable), canonical events, outbox, DLQ. Relationships tenant-scoped. Retention classes; legal hold. RLS.
## Security
Ed25519 collector auth, replay/idempotency, WORM raw evidence, tenant isolation, backpressure.
## Frontend
Ingestion monitoring (P7).
## Testing
Contract, replay, idempotency, outbox, failure/recovery, tenant isolation, perf (EPS).
## Ops
Queue lag, DLQ, storage growth, backup, replay.
## Dependencies
Feeds P3/P4; P6 reads.
## Open decisions
Retention enforcement; search index ownership.
## Readiness
Core pipeline implemented; lifecycle/search partial.