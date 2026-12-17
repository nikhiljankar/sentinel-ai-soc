# Finding Contract v1

**Status:** Proposed, founder review required. Technology-neutral specification, not a database schema.  
**Version:** 1.0.0

## Purpose and distinction

A finding is a versioned analytic or domain assertion that a condition may require attention. It can originate from deterministic rules, statistical/UEBA analysis, a connector, or an authorized human. A finding is not itself an operational alert or an investigation case. Findings may be grouped into alerts and linked to cases; one finding may support multiple workflow objects when explicitly authorized.

## Required fields

| Field | Type / rule |
|---|---|
| finding_id | Opaque immutable identifier; unique within tenant. |
| tenant_id | Trusted tenant scope. |
| schema_version | 1.0.0. |
| finding_type | Stable namespaced detector/domain identifier. |
| status | new, active, resolved, suppressed, or withdrawn. |
| created_at / last_evaluated_at | UTC platform timestamps. |
| source | Producer service/workload, detector/rule/model name and immutable version, execution/replay ID. |
| summary | Bounded explanation, not a verdict of intent. |
| severity | Source severity and optional normalized value with mapping provenance. |
| confidence | Optional calibrated score in [0,1] plus calibration/version context; never interchangeable with severity. |
| evidence_refs | Tenant-qualified event/entity/evidence references and their role in the rationale. |
| rationale | Structured reason codes and bounded explanation; identify matched logic/features and uncertainty. |
| idempotency_key | Stable within tenant + producer + detector version/policy scope to prevent duplicate outputs. |
| retention | Finding retention class and tenant policy reference; expiry/review and hold status where applicable, separate from source event/evidence retention. |

Optional fields: affected entity references, first/last observed event time, ATT&CK or other taxonomy mapping with version, recommended disposition, related finding IDs and expiration/suppression policy.

## Validation, lifecycle and replay

Require trusted producer identity, authorized tenant, detector version, valid evidence references, bounded rationale and supported state. Findings are immutable assertions; corrections create a new revision/withdrawal record linked to the prior finding. State transitions are append-only records with actor/process, time, prior/new state, reason and authorization. Allowed transitions: new→active/resolved/suppressed/withdrawn; active→resolved/suppressed/withdrawn; resolved→active only by explicit reopen/re-evaluation; suppressed→active only after suppression expiry/review; withdrawn is terminal except a new replacement finding.

Replays and detector upgrades use new execution/version lineage. Replayed output is marked as replay and cannot trigger response implicitly. A same idempotency key and same content resolves to existing finding; conflicting content is a producer conflict. Severity/confidence changes retain history and rationale. Human disposition is separate from machine confidence.

## Access, retention and integrity

Read requires tenant-scoped finding permission; sensitive rationale/features require narrower authorization. Only the owning detector or authorized workflow may create/change state. Closure and suppression require reason and actor; bulk transitions require explicit scope and audit. Evidence retrieval rechecks authorization independently.

Retention follows finding class and source evidence policy. Deleting source data may leave a minimized/tombstoned finding with references invalidated; legal hold may preserve it. Audit transition records follow audit retention. Finding links are always tenant-qualified and never expose cross-tenant existence.

## Example

```json
{
  "finding_id": "fin_opaque",
  "tenant_id": "ten_opaque",
  "schema_version": "1.0.0",
  "finding_type": "sentinel.auth.bruteforce_candidate",
  "status": "new",
  "created_at": "2026-11-14T10:15:00Z",
  "last_evaluated_at": "2026-11-14T10:15:00Z",
  "source": {"producer": "correlation", "detector": "auth_burst", "version": "4", "execution_id": "run_22"},
  "summary": "Repeated failed authentication attempts warrant review",
  "severity": {"normalized": "medium", "mapping": "severity-map/1"},
  "confidence": {"value": 0.82, "calibration": "auth-burst-cal/2"},
  "idempotency_key": "tenant-source-rule-window",
  "evidence_refs": [{"kind": "event", "id": "evt_opaque", "role": "supporting"}],
  "rationale": {"reason_codes": ["threshold_exceeded"], "uncertainty": "No conclusion about user intent"}
}
```
