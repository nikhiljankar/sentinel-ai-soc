# Alert Contract v1

**Status:** Proposed, founder review required. Technology-neutral specification, not a database schema.  
**Version:** 1.0.0

## Purpose and relationships

An alert is a tenant-scoped operational triage unit presented to an authorized analyst or queue. It may aggregate one or more findings under a versioned grouping policy. It is not the underlying analytic assertion and is not a full incident case. Alerts may be linked to one or more cases; closing an alert does not close findings or cases automatically.

## Required fields

| Field | Type / rule |
|---|---|
| alert_id | Opaque immutable ID unique within tenant. |
| tenant_id | Trusted tenant context. |
| schema_version | 1.0.0. |
| status | open, acknowledged, in_progress, resolved, suppressed, or withdrawn. |
| created_at / updated_at | Platform UTC timestamps. |
| origin | Producer and grouping/dedupe policy name + immutable version; execution/replay reference. |
| finding_refs | One or more tenant-local findings, each with relation role. |
| title / summary | Bounded triage text and scope; no unsupported maliciousness claim. |
| priority | Operational ordering, distinct from severity/confidence; policy/version provenance required. |
| idempotency_key | Stable key for deterministic aggregation/retries within tenant and grouping policy. |
| assignment | Optional queue/team/user references, all tenant-authorized. |
| retention | Operational alert retention class and tenant policy reference, with expiry/review and hold status where applicable; this does not govern linked event/evidence retention. |

Optional fields: severity summary, entity refs, SLA timestamps, suppression metadata, tags, case refs and analyst disposition.

## Validation and lifecycle

Creating an alert requires authorized producer identity and at least one valid finding reference (or explicit manual-origin rationale). Verify referenced records belong to the same tenant. Grouping policy and version are retained. Repeated creation with the same idempotency key and content is idempotent; conflicts are audited.

Transitions are append-only with actor, time, reason, prior/new state and authorization. Allowed: open→acknowledged/suppressed/resolved/withdrawn; acknowledged→in_progress/suppressed/resolved/withdrawn; in_progress→resolved/suppressed/withdrawn; resolved→open only with explicit reopen reason; suppressed→open only after expiry or authorized review; withdrawn is terminal. Assignment and priority changes are separately recorded. Alert aggregation/rekeying creates a linked successor and does not erase the original.

Replay/re-detection must not silently recreate analyst work or execute response. Policy specifies whether replay output is shadow-only, linked to existing alerts, or creates a clearly marked review batch.

### Implemented PO-13 reopen behavior

The current alert service represents open triage as `new`. An authorized analyst with `alerts:manage` can use `POST /api/v1/tenants/{tenant_id}/alerts/{alert_id}/reopen` with a nonblank reason to move a resolved alert back to `new`. The operation preserves its identity, findings, and prior transitions. The additional states proposed in this contract retain their draft status.

## Access, retention and integrity

Alert read/triage requires tenant-scoped permissions; assignment and transition permissions are distinct. Evidence and finding access are checked independently when followed. Suppression requires actor/policy, scope, rationale and expiry or explicit non-expiry approval. Cross-tenant grouping is prohibited.

Retention is governed by operational workflow policy and linked evidence schedules. Closing an alert does not authorize deleting underlying events/findings. Legal hold may preserve history. Export includes alert state history and linked-reference scope under authorization. Audit state changes and sensitive reads.

## Example

```json
{
  "alert_id": "alr_opaque",
  "tenant_id": "ten_opaque",
  "schema_version": "1.0.0",
  "status": "open",
  "created_at": "2026-11-14T10:20:00Z",
  "updated_at": "2026-11-14T10:20:00Z",
  "origin": {"producer": "soc-correlation", "grouping_policy": "auth-burst/2", "execution_id": "run_22"},
  "finding_refs": [{"finding_id": "fin_opaque", "role": "primary"}],
  "title": "Authentication burst candidate",
  "summary": "Review repeated failures associated with the same identity context",
  "priority": {"value": "high", "policy": "triage-priority/1"},
  "idempotency_key": "tenant-auth-burst-entity-window"
}
```
