# Entity Contract v1

**Status:** Proposed, founder review required. Technology-neutral specification, not a database schema.  
**Version:** 1.0.0

## Purpose and relationships

A tenant-local representation of a user, device, workload, application, cloud resource, network asset, data object or other addressable security subject. Events, findings, alerts, cases and evidence may reference entities. Entity identity is distinct from any source identifier; entities never merge across tenants.

## Required fields

| Field | Type / rule |
|---|---|
| entity_id | Opaque immutable ID unique within tenant; never reused after retirement. |
| tenant_id | Tenant scope assigned by trusted service; cross-check authorization on every access. |
| schema_version | 1.0.0. |
| entity_type | Controlled type including user, account, host, endpoint, IP address, domain, application, cloud resource, service, network device, workload, data asset, and versioned extensions. A type registry defines canonical names and validation. |
| lifecycle_state | active, inactive, retired, or unresolved. |
| created_at / updated_at | UTC platform timestamps; updated_at is projection freshness, not occurrence time. |
| provenance | At least one assertion source for a newly discovered entity; manual assertions identify an authorized actor. |
| identifiers | Zero or more typed, normalized identifiers with issuer/source scope, validity interval, first/last observed time, confidence in [0,1], assertion provenance and source record reference where available. Uncertain matches remain candidate links and cannot silently become authoritative identifiers. |
| retention | Tenant/data-class policy reference, retention class, review/expiry time and legal-hold state where applicable. |
| revision | Monotonic entity revision or equivalent concurrency token. |

Optional attributes include display label, sensitivity classification, ownership references, environment, criticality, and namespaced source attributes. Minimize personal data. Attribute changes retain source assertion history rather than silently replacing conflicting claims.

## Validation and resolution

Reject blank/invalid identifiers, unknown type values, invalid temporal ranges, cross-tenant references, unsupported schema versions, unbounded attributes and raw secrets. Identifier normalization is type-specific and versioned; retain original source value when normalization can be lossy. Identifier uniqueness is not global unless the identifier issuer and scope are explicit.

Resolution defaults to deterministic scoped matching (for example, same trusted issuer + immutable subject, or source instance + stable asset key). Similarity scores may propose candidates but cannot by themselves merge identities. Every assertion records source, observed/valid times, confidence/rationale and resolver version. Conflicts remain visible.

## Merge and split semantics

Entity IDs remain immutable. Merge creates a tenant-scoped alias/supersession relation from retired IDs to a canonical entity, with effective time, actor/process, reason, evidence, resolver version and reversible status. Do not physically rewrite historical event references. Split creates successor entities and a correction record identifying the assertions moved, retained, uncertain and their provenance. Derived features, UEBA baselines and findings are recomputed or invalidated with lineage. Prior references remain resolvable under authorization for audit; deletion policy may tombstone them.

## Access, retention and integrity

Entity read/write requires tenant membership and a purpose-appropriate permission; sensitive identity attributes may require narrower access. Identifier searches are tenant-filtered and audited when sensitive. Tenant context comes from the authenticated principal/workload, not a request body. Entity history and merge/split corrections are append-only semantically. Retain identifiers and attributes only according to classification, purpose and tenant retention policy; deletion removes or anonymizes eligible attributes and invalidates derived profiles, subject to legal hold. Keep a minimal tombstone only when permitted and needed to prevent identifier resurrection.

Replay of events uses entity-resolution version/context captured for that run; later corrections create new derived outputs and do not rewrite event-time truth silently. Entities link to security events, findings, cases and evidence through tenant-qualified references.

## Example

```json
{
  "entity_id": "ent_opaque",
  "tenant_id": "ten_opaque",
  "schema_version": "1.0.0",
  "entity_type": "human_identity",
  "lifecycle_state": "active",
  "created_at": "2026-11-14T10:00:00Z",
  "updated_at": "2026-11-14T10:00:00Z",
  "revision": 1,
  "identifiers": [{
    "type": "provider_subject",
    "issuer": "https://id.example",
    "value": "subject-123",
    "source_id": "src_idp",
    "valid_from": "2026-10-01T00:00:00Z",
    "confidence": 1.0
  }],
  "provenance": [{"source_id": "src_idp", "asserted_at": "2026-11-14T10:00:00Z"}]
}
```
