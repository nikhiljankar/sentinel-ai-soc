# Audit Record Contract v1

**Status:** Proposed, founder review required. Technology-neutral specification, not a database schema.  
**Version:** 1.0.0

## Purpose and relationships

An append-only record of a security-relevant access, administrative, policy, lifecycle, evidence, export or system action and its outcome. Audit records complement, but do not replace, domain transition history. They may refer to any tenant-scoped event, entity, finding, alert, case, evidence reference, connector or policy resource.

## Required fields

| Field | Type / rule |
|---|---|
| audit_id | Opaque unique record ID; never reused. |
| tenant_id | Tenant scope. For platform-level actions, use an explicit platform scope and constrained platform authorization rather than a fake tenant. |
| schema_version | 1.0.0. |
| occurred_at | Trusted service UTC time when the action occurred; source-claimed times are separate. |
| recorded_at | Trusted append time; supports delayed delivery and ordering diagnostics. |
| actor | Principal kind (user, workload, service, system), immutable principal ID and authenticated issuer/context reference. |
| action_class | human_action, workload_action, system_action, security_decision, authorization_decision, or administrative_change. `actor.kind` identifies who/what acted; action_class identifies the audit purpose, so both may be present (for example, a human-triggered authorization decision). |
| action | Stable namespaced verb. |
| resource | Type and tenant-local opaque ID or safe aggregate reference. |
| outcome | success, denied, failure, or partial. |
| request_id | Correlation ID, not a credential or authorization token. |
| provenance | Originating service/workload, deployment, source IP/network context where lawful, and policy/authorization decision reference. |
| reason | Required for denial overrides, state changes, exports, holds and destructive actions; bounded and sanitized. |
| integrity | Append sequence or equivalent ordering metadata; optional chained digest/signature according to storage design. |
| retention | Audit retention class and policy reference, including authorized hold/expiry semantics; must not silently inherit telemetry retention. |

Optional before/after summaries must be minimized, bounded, classified and redacted. Never include secrets, access tokens, raw event payloads, evidence bytes, full prompts, or unbounded personal data. Tenant IDs and resource references are exposed only to principals authorized for that tenant; platform-wide reporting uses minimized aggregates where individual tenant detail is not needed.

## Validation and integrity

Audit append requires an authenticated actor or constrained system identity. Validate tenant/resource consistency, action vocabulary, outcome, UTC timestamps, field limits and redaction. Denied and failed attempts should be recorded where safely possible without leaking sensitive details. If audit persistence is unavailable, high-risk/destructive actions fail closed; lower-risk availability exceptions must be explicit policy and reconciled.

Records are append-only; correction is a new linked record, not update/delete. Storage must prevent ordinary application roles from altering history. A hash chain or signed checkpoints can make tampering evident but does not prove completeness if an attacker controls both writer and keys; protect keys and export independent checkpoints where required. Preserve ordering/sequence per tenant or audit stream; global ordering is not assumed.

## Access, retention and deletion

Audit read is a privileged permission, tenant-filtered and itself audited where feasible. Sensitive fields receive narrower access. Cross-tenant audit search is prohibited except a separately authorized platform-security function with explicit scope and independent auditing.

Retention is governed by audit purpose, legal/regulatory obligations and tenant policy. Audit must not become a loophole for retaining deleted event content; store safe resource references and minimized summaries. Expiry/deletion follows policy and legal hold; hold creation/release is authorized, scoped and audited. If legal rules require immutable audit retention, document that exception and avoid retaining unrelated payloads. Export records include scope, filters, actor, recipient and integrity manifest.

## Relationships and replay

Domain state transitions reference an audit record or share a correlation identifier, but audit is not the authoritative state machine. Audit records can refer to source events, entity resolution changes, detector runs, case transitions, evidence custody, key operations and replay runs. Replaying domain events must not duplicate historical audit actions as though they occurred again; replay is recorded as a new system action with the original record/run references.

## Example

```json
{
  "audit_id": "aud_opaque",
  "tenant_id": "ten_opaque",
  "schema_version": "1.0.0",
  "occurred_at": "2026-11-14T10:30:00Z",
  "recorded_at": "2026-11-14T10:30:01Z",
  "actor": {"kind": "user", "id": "usr_opaque", "issuer": "https://id.example"},
  "action": "case.status.transition",
  "resource": {"type": "case", "id": "cas_opaque"},
  "outcome": "success",
  "request_id": "req_opaque",
  "provenance": {"service": "case-service", "authorization_decision": "decision_opaque"},
  "reason": "Investigation opened",
  "integrity": {"stream_sequence": 85}
}
```
