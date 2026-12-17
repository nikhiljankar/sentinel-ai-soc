# Evidence Reference Contract v1

**Status:** Proposed, founder review required. Technology-neutral specification, not a storage schema.  
**Version:** 1.0.0

## Purpose and relationships

A metadata reference to bytes or a separately addressable record used to support investigation, findings, cases or compliance claims. The contract does not prescribe a storage provider or guarantee that evidence is truthful. Content is accessed only through an authorization-enforcing resolver; the reference is not a bearer URL.

## Required fields

| Field | Type / rule |
|---|---|
| evidence_id | Opaque random identifier, unique within tenant; do not expose a content hash as the identifier. |
| tenant_id | Trusted tenant scope. |
| schema_version | 1.0.0. |
| evidence_kind | raw_event, normalized_export, artifact, report, capture, note_attachment, or namespaced extension. |
| created_at | Platform UTC acceptance time. |
| provenance | Collector/actor, source/workload, acquisition time, method, source record references and custody start. |
| content_integrity | Digest algorithm and digest, byte length, optional signed manifest and immutable object version/generation. |
| storage_locator | Opaque internal locator; no public URL or embedded credential. |
| classification | Sensitivity/data class and allowed purpose. |
| retention | Retention class, delete-after or review date, legal_hold state/reference, policy version. |
| state | pending_validation, available, quarantined, deletion_pending, deleted/tombstoned, or held. |

## Validation, integrity and chain of custody

Validate byte length, digest syntax/algorithm allowlist, media/type limits, malware/format policy where relevant, tenant ownership and storage version. Compute or independently verify digest at trusted ingestion and on integrity-sensitive export/read; a supplied hash alone is not proof. A changed byte sequence creates a new immutable evidence version/reference, never an overwrite. Do not deduplicate across tenants; content equality can itself disclose information.

Custody is an append-only sequence: acquired, validated, stored, accessed/exported where policy requires, transferred, placed/released from hold, and deleted. Each record includes actor/workload, UTC time, action, purpose, source/destination reference, result, digest/version and request/case reference. Corrections are additional records. Hashes establish byte consistency relative to a digest, not authenticity, lawful acquisition or chain-of-custody completeness.

## Access, retention and deletion

Tenant and purpose authorization is required for metadata and separately for content retrieval. Content access is mediated, logged and time-limited; storage locators never authorize access. Raw evidence has stricter permissions than derived summaries. Export requires permission and records recipient, scope, time, digest and reason. Legal holds are scoped, authorized, audited and have an owner/review date; they suspend eligible deletion until release.

Deletion follows data-class policy through primary object, replicas, temporary copies, indexes, caches and backups according to declared guarantees and timelines. A deleted reference becomes a tombstone only if allowed/needed; it must not expose digest or prior content to unauthorized users. Holds and retention exceptions are visible to authorized governance roles. Event/finding/case links may become unavailable or minimized after deletion, with an audit record of the action.

## Relationships and replay

Security events may point to raw evidence; findings cite supporting evidence; alerts/cases link to evidence references. Every link includes tenant and relation role and rechecks access. Replay reads only retained authorized versions, records evidence IDs/digests and parser/rule version, and writes derived outputs separately. Deletion or key destruction can make replay impossible; record that limitation. Compliance exports preserve source versions, scope, generation time and digests.

## Example

```json
{
  "evidence_id": "evd_opaque",
  "tenant_id": "ten_opaque",
  "schema_version": "1.0.0",
  "evidence_kind": "raw_event",
  "created_at": "2026-11-14T10:12:03Z",
  "provenance": {"source_id": "src_idp", "workload_id": "wli_01", "method": "api_poll"},
  "content_integrity": {"algorithm": "SHA-256", "digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "byte_length": 381, "object_version": "v1"},
  "storage_locator": "opaque-internal-ref",
  "classification": {"data_class": "security_telemetry", "purpose": ["detection", "investigation"]},
  "retention": {"policy": "tenant-policy-version", "delete_after": "2027-02-12T00:00:00Z", "legal_hold": false},
  "state": "available"
}
```
