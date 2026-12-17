# Case Contract v1

**Status:** Proposed, founder review required. Technology-neutral specification, not a database schema.  
**Version:** 1.0.0

## Purpose and relationships

A case is a governed investigation or incident workspace with ownership, scope, tasks, notes and disposition. It can link many alerts, findings, entities and evidence references. It is not a finding or alert. CAP-16 owns incident/case lifecycle semantics; other domains may own specialized case types under this shared envelope.

## Required fields

| Field | Type / rule |
|---|---|
| case_id | Opaque immutable identifier unique within tenant. |
| tenant_id | Trusted tenant scope. |
| schema_version | 1.0.0. |
| case_type | Namespaced type (for example, investigation, incident, compliance_review). An incident classification follows CAP-16 criteria and authorized review; an alert does not automatically create or equal an incident. |
| status | draft, open, contained, eradication, recovery, monitoring, closed, or cancelled; type-specific extensions versioned. |
| created_at / updated_at | UTC platform timestamps. |
| created_by | User or workload principal scoped to tenant. |
| provenance | Creation channel (user/API/integration/system), initiating request or external source reference where applicable, and originating service. Do not include credentials. |
| title | Bounded, sensitivity-aware text. |
| linked_records | Tenant-qualified typed refs to alerts/findings/entities/evidence; each records relation and added-by/time. |
| owner | Optional authorized user/team queue. |
| revision | Monotonic revision/concurrency token. |
| retention | Case retention class and tenant policy reference, with review/expiry and hold state; linked evidence retains its own schedule. |

Optional fields: severity/impact assessment with provenance, priority, description, tasks, due times, authorized participants, disposition/closure reason, external ticket reference, legal hold and classification.

## Validation and transitions

Case creation requires case-create permission; every linked record is independently validated for same tenant and access. Linking or unlinking records records actor/time/reason. Free text is untrusted and must not contain credentials; field visibility follows case classification. State changes require transition permissions and append-only history.

Generic transitions: draft→open/cancelled; open→contained/closed/cancelled; contained→eradication/recovery/monitoring/closed; eradication→recovery/monitoring/closed; recovery→monitoring/closed; monitoring→open/closed; closed→open only by authorized reopen with reason; cancelled is terminal. Case type owners may define stricter versioned transitions, never silently broaden access. Containment is a recorded workflow state, not proof that an action occurred. Response actions require separate authorization/approval and audit.

## Access, retention and integrity

Case access is tenant-scoped and may be narrower than ordinary alert access due to sensitivity, legal, insider-threat or privacy context. Membership in a case is not sufficient to bypass record-level policy; case views must redact inaccessible linked content and avoid revealing cross-tenant existence. Export and external sharing require explicit permission and are audited.

Retain case history and evidence according to case classification, regulatory/legal obligations and tenant schedule. Legal hold blocks eligible deletion only under authorized hold scope and release workflow. On expiry, remove eligible content and references, retain only permitted audit/tombstone data. Case transitions, note edits, link changes and exports have actor/time/reason history. Reopening preserves prior closure and disposition.

## Implemented Gate A investigation workflow

An authorized analyst creates a tenant investigation draft with a title through `POST /api/v1/tenants/{tenant_id}/cases` and reads it by ID with `cases:read`. Creation and reads are audited. A case reader can discover ordinary investigations through a bounded, paginated `GET /cases` within the same tenant. `PUT /cases/{case_id}/alerts/{alert_id}` under the same tenant scope adds an immutable link with a reason. Linking requires `cases:link`, `cases:read`, and `alerts:read`. The separately authorized, paginated `GET /cases/{case_id}/alerts` exposes only alert link references to callers who can read both record types. Finding and evidence access remains subject to the source record permissions. Repeated PUT requests return the original link without a second successful audit event.

`POST /cases/{case_id}/transitions` requires `cases:read` and `cases:transition`. It accepts a target `status`, the current `revision` and a nonblank `reason`. Ordinary investigations support draft → open or cancelled, open → closed or cancelled, and closed → open. Cancelled is terminal. A case starts at revision 1. Each transition advances its revision and updates its timestamp atomically with an append-only audit event containing actor, time and rationale. Stale revisions and invalid transitions return 409. Reopening preserves the original draft and prior disposition. Incident classification follows the rubric and human review under PO-13.

A user with `cases:read` and `response:recommend` can post a textual recommendation to `/cases/{case_id}/recommendations`. A case reader can list recommendations through the same case-scoped collection or retrieve one by ID. Both reads include the approval when present and write an audit record. An independent user with `cases:read` and `response:approve` records approval by posting a reason to `/cases/{case_id}/recommendations/{recommendation_id}/approval`. Default tenant admin and security analyst roles can recommend. Tenant admins have the default approval grant and authors cannot approve their own proposals. Each recommendation has at most one approval. Both records are immutable and each successful write is audited in the same transaction. Approval records a human decision on the recommendation.

### Incident rubric v1

A tenant administrator grants the dedicated `incident_reviewer` role through the existing membership API. The migration makes the role available without assigning it to users. Reviewers post to `/cases/{case_id}/incident-decisions` with the current decision revision, rubric version, compromise assessment, tenant business impact, rationale, and at least one original evidence reference from an alert linked to the case. Investigation priority can be recorded independently. Review history is available at the same case-scoped collection. Reassessment appends a decision without rewriting previous assessments or changing case status.

| Severity | Evidence-based reviewer assessment |
|---|---|
| Critical | Confirmed compromise and material tenant impact |
| High | Confirmed compromise or material tenant impact |
| Medium | Suspected compromise without material impact |
| Low | Limited impact without suspected or confirmed compromise |
| Informational (`info`) | Compromise not established and no identified impact |

An authorized reviewer records a qualifying incident finding at high or critical severity. A reviewer assesses impact against the tenant's operations and documents the affected assets, services or data in the rationale. A warning from a detector does not establish compromise. Only the human review can record the classification.

## Example

```json
{
  "case_id": "cas_opaque",
  "tenant_id": "ten_opaque",
  "schema_version": "1.0.0",
  "case_type": "investigation",
  "status": "open",
  "created_at": "2026-11-14T10:30:00Z",
  "updated_at": "2026-11-14T10:30:00Z",
  "created_by": {"kind": "user", "id": "usr_opaque"},
  "provenance": {"channel": "user_interface", "service": "case-service"},
  "title": "Investigate authentication activity",
  "linked_records": [{"kind": "alert", "id": "alr_opaque", "relation": "trigger"}],
  "revision": 1
}
```
