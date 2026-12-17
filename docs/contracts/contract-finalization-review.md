# Contract Finalization Review

**Status:** Review only. No contract is converted from *Proposed* to *Approved* here.

## Consistency findings
| Contract | Status | Consistency notes | Finalization gate |
|----------|--------|-------------------|-------------------|
| finding-v1 | Proposed | Aligns with PO-13 (Finding = domain assertion); needs `link` relations to alert/case | PO-13 approved; contract approval still required |
| alert-v1 | Proposed | Lifecycle matches T2; needs explicit case-link field | PO-13 approved; contract approval still required |
| case-v1 | Proposed | `case_type` already allows `incident`; supports Case=Incident resolution | PO-13 approved; contract approval still required |
| audit-record-v1 | Proposed | Append-only, tenant-scoped, redaction rules match T5 | PO-13 approved; contract approval still required |
| AI Investigation API v1 | Partial (code) | `backend/ai/contracts.py` enforces bounded input/output; needs advisory label + no-write enforcement | PO-08 + ADR-014 |

## Cross-contract rules to enforce at finalization
- All IDs opaque and tenant-unique; `tenant_id` mandatory on every record.
- `schema_version` present and additive-only evolution.
- Transitions append-only with actor/time/reason; no silent access broadening.
- Cross-tenant references prohibited; redaction of inaccessible linked content.
- Audit records never carry secrets, tokens, raw payloads, or full prompts.

## Sequence
1. PO-13 approved → finalize finding-v1, alert-v1, case-v1, audit-record-v1 (each still needs its own contract approval).
2. Approve PO-08 + ADR-014 → finalize AI Investigation API v1 (advisory, read-only).
3. Re-run `tests/test_collector_http_contract.py` and contract tests after any change.