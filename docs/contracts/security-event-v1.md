# Security Event Contract v1

**Status:** Proposed, founder review required. Technology-neutral specification, not a database schema.  
**Version:** 1.0.0

## Purpose and relationships

One accepted source observation or one normalized representation of that observation. Raw and normalized forms are separate immutable records: raw preserves received bytes/structured input (subject to minimization and retention policy); normalized maps a source record into canonical fields. A normalized record may reference its raw evidence. Events may reference entities and may support many findings. Events are not alerts or cases.

## Required envelope

| Field | Type / rule |
|---|---|
| event_id | Globally unique opaque identifier for this immutable representation; normalization output receives a distinct ID from its raw-ingest record. |
| ingestion_id | Unique immutable ID for the accepted platform ingestion record. Delivery retries that resolve to the same accepted record reuse/link to its ingestion ID; a distinct source record gets a distinct ingestion ID. Failed transport attempts are recorded separately and do not mint accepted event records. |
| tenant_id | Opaque tenant identifier assigned from authenticated connector registration. Must match server-side workload scope; payload value alone is never authority. |
| schema_version | Exact contract version, initially 1.0.0. |
| record_kind | raw_observation or normalized. |
| source | Object: source_id, source_instance_id, product, optional product_version, connector_id, workload_id. IDs are tenant-scoped; secret material forbidden. |
| correlation_id | Optional opaque request/trace correlation value propagated by trusted platform components. It is diagnostic only, is not an event identity or authorization credential, and must be bounded and tenant-scoped. |
| event_time | Source-claimed occurrence timestamp, RFC 3339 UTC instant with offset normalized to UTC; null only when genuinely unavailable and paired with `time_quality=unknown` or `unavailable`. |
| time_quality | `source`, `unknown`, `unavailable`, or `skewed`. The platform may mark an otherwise valid source time skewed under its clock policy while retaining the original source timestamp in raw data. |
| observed_at | Trusted collector/platform time when it observed/acquired the source record; required even when source event time is unavailable. |
| ingested_at | Platform acceptance time, assigned by platform; immutable. |
| idempotency_key | Stable deduplication key scoped to tenant + source instance + source policy/window. |
| provenance | Object: collection_method, source_cursor or batch_id where available, parser/mapping name and version for normalized records, transformation lineage, and trust status. |
| original_source | Required source-native event ID when available, source timestamp text/zone and source schema/version; retain bounded source fields that cannot be represented canonically. Never silently discard unknown source information. |
| raw_payload_ref | Evidence reference to the original received payload/bytes, when separately retained. It is not a URL or bearer credential. If minimization or policy prevents retaining raw content, record that disposition and reason in provenance. |
| payload | For normalized records, canonical event fields plus bounded namespaced extensions. Raw content is represented by an evidence reference, not duplicated here. |
| retention | Tenant/data-class retention policy reference and retention class, with expiry or review time and hold state. Telemetry retention is independent of evidentiary retention. |

### Canonical normalized fields

Require category (controlled broad class), activity (source-neutral verb), outcome (success/failure/unknown/not_applicable), severity (source value plus optional normalized ordinal and mapping provenance), and summary (bounded, non-authoritative text). Optional fields include action, actor/entity references, target/entity references, network endpoints, resource identifiers, process/artifact indicators, labels, and source-specific extension map. Every normalized value whose mapping could change meaning retains source value or mapping provenance. Unmapped values remain in extension/source fields; do not fabricate canonical meaning.

### Validation

Reject/quarantine missing tenant, source, ID, schema version, idempotency key, observed time or ingestion time; invalid timestamps; oversized/deep payloads; disallowed content types; invalid extension namespaces; and unsupported security-critical enum values. A missing `event_time` is permitted only with `time_quality=unknown` or `unavailable`; it is not silently treated as a source timestamp. Validate connector/source registration independently of payload. Protect against future timestamps, excessive age and clock skew with configurable policy; preserve original timestamp and record a quality flag instead of silently rewriting it. Secrets and credentials are prohibited. Validation failure retains a bounded safe diagnostic and quarantine reference under separate permissions.

## Identity, dedupe, order and replay

A source event identifier is preferred only when stable and scoped. Otherwise derive idempotency from tenant, source instance, cursor/record identity, or canonical raw digest. Same key + same content is a duplicate and returns/links to the original accepted representation. Same source ID/key + different digest is a conflict, quarantined and audited. Deduplication never crosses tenants or sources.

Delivery is at least once. Consumers must be idempotent. Ordering is not global; preserve source sequence/cursor and partition by tenant/source or an authorized correlation key. Late and out-of-order records are accepted if policy allows, annotated, and evaluated according to each rule's bounded lateness. Reprocessing creates a new derived representation/run with parser/rule versions; it does not rewrite the original. Replay outputs are isolated from live response execution.

## Access, retention and integrity

Ingest requires an active workload identity and source-specific ingest permission. Raw payload access is more restricted than normalized search; queries enforce tenant and field-level permissions server-side. Raw object digests and version references support integrity checks. Retention class and deletion deadline derive from tenant policy and data classification; event, raw object, indexes, derived features and backups must have linked deletion/hold behavior. Legal hold suspends eligible deletion with authorized, audited release. Retention expiry removes searchable projections and source data according to policy, and emits a deletion audit record. Event references in findings remain tombstoned/minimized if content is deleted.

Contract version upgrades are explicit; replay pins the contract, parser and mapping versions. Corrections/supersession use new records with lineage, not mutation. Unknown extensions are bounded and namespaced.

## Example

```json
{
  "event_id": "evt_opaque",
  "ingestion_id": "ing_opaque",
  "tenant_id": "ten_opaque",
  "schema_version": "1.0.0",
  "correlation_id": "corr_opaque",
  "record_kind": "normalized",
  "source": {
    "source_id": "src_idp",
    "source_instance_id": "srcinst_01",
    "product": "identity_provider",
    "connector_id": "con_01",
    "workload_id": "wli_01"
  },
  "event_time": "2026-11-14T10:12:00Z",
  "observed_at": "2026-11-14T10:12:02Z",
  "ingested_at": "2026-11-14T10:12:03Z",
  "idempotency_key": "idem_source_cursor_44",
  "provenance": {
    "collection_method": "api_poll",
    "source_cursor": "cursor_44",
    "parser": {"name": "idp_audit", "version": "3"},
    "trust_status": "validated"
  },
  "payload": {
    "category": "authentication",
    "activity": "login",
    "outcome": "failure",
    "severity": {"source_value": "medium", "normalized": 2, "mapping": "idp-map/2"},
    "summary": "Authentication attempt failed"
  }
}
```
