# ADR-014 Technical Review — Strict Advisory Boundary

**Status:** PENDING — prerequisite PO-08 not approved. Not a final approval.
**Prerequisite:** PO-08 approved by Founder + XC-03/IPSA + Legal (not satisfied).
**Approvals required:** XC-03/IPSA; AI Lead; Legal.

## Boundary checks (static evidence)
| # | Check | Result | Evidence |
|---|-------|--------|----------|
| 1 | AI outside deterministic detection | PASS (static) | no AI imports in `backend/detections/*` |
| 2 | AI cannot authorize actions | PASS (static) | no authorization writes in `backend/ai/*` |
| 3 | AI cannot execute response | PASS (static) | no response module writes in `backend/ai/*` |
| 4 | AI no direct writes to findings/alerts/cases/response | PASS (static) | grep `INSERT/UPDATE/DELETE` in `backend/ai/` = none |
| 5 | Tenant-scoped read-only evidence | PASS (static) | `backend/ai/api.py` tenant check + `assets:read` |
| 6 | Recommendations labeled advisory | GAP | `AnalysisResponse` lacks `advisory` label |
| 7 | Model/version auditable | GAP | audit records `model_id`, not version |
| 8 | Failure/uncertainty → manual | PASS (static) | timeout/circuit + 503 fallback |

## Decision
Adopt Strict Advisory **only after** PO-08 approval and the two GAPs (advisory label, model version) are closed. No AI activation before then.

## Approvals
- XC-03/IPSA: __________ / __________ (not supplied)
- AI Lead: __________ / __________ (not supplied)
- Legal: __________ / __________ (not supplied)