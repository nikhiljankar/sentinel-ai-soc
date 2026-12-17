# SENTINEL AI Architecture and Implementation Gate Checklist

**Status:** Architecture Baseline v1.0 was approved and frozen on 2026-12-06; see [final-architecture-approval.md](final-architecture-approval.md). This checklist is retained as a gate reference. Its unchecked items include future product-policy, implementation and production gates and do not reopen the approved logical hierarchy. The final approval record controls if wording here conflicts.
**Related:** [reconciliation](master-hierarchy-reconciliation.md), [canonical registry](canonical-capability-registry.md), [revised hierarchy](revised-product-hierarchy-candidate.md), [revised dependency matrix](revised-domain-dependency-matrix.md), [revised traceability](revised-capability-traceability.md), [decision register](product-owner-decision-register.md).
**Blocker closure:** B-01 through B-04 were closed as documented in [architecture-blocker-closure.md](architecture-blocker-closure.md); product-owner approval is recorded in the decision register and final approval record.

Mark an item approved only with named approver, date, rationale, evidence reviewed and affected document versions. A checked box without that record is not approval.

## Gate 1 — Canonical scope protection

- [ ] Confirm blueprint v1.0 remains the scope authority.
- [ ] Confirm every CAP-01 through CAP-21 identifier, name, owner and scope is retained.
- [ ] Confirm every STR-01 through STR-04 identity and ownership is retained.
- [ ] Confirm architecture grouping has not been mistaken for a merge, rename, reclassification or owner transfer.
- [ ] If any canonical identity or scope must change, complete the blueprint §7 change proposal, impact analysis, successor mapping, explicit PO approval and versioned change before updating architecture artifacts.

**Required approvers:** product owner for any canonical change; architecture owner for traceability consistency.

## Gate 2 — Level model and domain boundaries

- [ ] Approve L0–L4 definitions and typed L1 branches.
- [x] Product owner approved the 20-domain count and AD-12 CAP-12/CAP-14 technical grouping on 2026-12-06; see PO-12.
- [x] Not applicable: the 21-domain alternative was not selected; CAP identities and owners are preserved.
- [ ] Confirm CAP-12 and CAP-14 have independent L2 responsibilities and no implied owner transfer.
- [ ] Confirm CAP-15 and CAP-17 remain separate domains/trust boundaries.
- [x] Product owner approved customer-facing AD-03 and separate internal XC-03/IPSA responsibilities on 2026-12-06; see PO-15.
- [ ] Confirm every L2/L3/L4 has one parent and one accountable owner; identify interfaces where multiple teams contribute.
- [ ] Confirm L4 denotes a bounded verifiable outcome, not an implementation commitment.

**Required approvers:** product owner for packaging, portfolio ownership and CAP-03 remit; architecture council for technical boundaries.

## Gate 3 — Ownership, data and lifecycle

- [ ] Approve the source-of-truth owner for every shared entity, event, finding, alert, case, evidence, audit, action and projection record.
- [ ] Confirm AD-02 owns asset/entity assertions while PS-02 provides shared context interfaces.
- [ ] Confirm PS-04 evidence/ingestion, PS-08 audit/provenance, PS-05 search projection, AD-15 case/custody, and PS-07 generic task boundaries.
- [ ] Confirm domain state changes use owning-domain interfaces; projections and generic workflow cannot overwrite domain lifecycle.
- [ ] Approve dependency direction and failure behavior, including async CAP-12 results and CAP-13 content publication.
- [ ] Confirm data-classification, evidence authority, retention, deletion and legal-hold decisions are explicit before production data use.

**Required approvers:** domain owners and architecture council; product owner for customer data lifecycle and retention policy.

## Gate 4 — Security and tenant boundaries

- [ ] Review tenant isolation matrix from authenticated identity through API, service, repository/database, broker, search, evidence, backups/logs, operator access and regions.
- [ ] Assign an enforcement owner and test evidence for each layer.
- [ ] Confirm no claim of complete isolation or RLS enforcement is made without implementation evidence.
- [ ] Confirm cross-tenant admin/MSP behavior is explicitly defined and least-privilege.
- [ ] Approve operator/support and break-glass access model.
- [ ] Approve privacy and individual-impact controls for UEBA, insider/fraud and identity signals.
- [ ] Confirm cryptographic profile, key ownership, rotation, revocation and historical verification decisions are consistent with the security policy.
- [ ] Confirm malware analysis and OT/critical-system safety boundaries have threat models and fail-safe behavior.
- [ ] Confirm AI authority and allowed data use; no AI-based authorization or unapproved response action.

**Required approvers:** security architecture/privacy; product owner for tenant model, data residency, key ownership, AI autonomy and support commitments.

## Gate 5 — Dependencies and deployment

- [ ] Review dependency matrix using distinct labels for hard control, required data contract, optional integration and asynchronous consumer.
- [ ] Resolve cycles by separating control-plane publication from data-plane execution.
- [ ] Confirm shared services are parented under L1-S and do not inflate product-domain count.
- [ ] Confirm cross-cutting controls are requirements with owners, not duplicate domain state.
- [ ] Confirm L1-O deployment/operations responsibilities distinguish platform DR from CAP-21 customer continuity.
- [ ] Review shared SaaS, dedicated/customer-hosted, offline/disconnected and multi-region scenarios without treating a scenario as selected.
- [ ] Define capacity, quota, recovery, observability and support criteria for each approved deployment mode.

**Required approvers:** architecture council and SRE/platform owner; product owner for supported modes, SLOs, residency, cost and support model.

## Gate 6 — Product-owner decisions to close or explicitly defer

| Decision | Needed for hierarchy approval? | Needed before dependent implementation/production? | Status |
|---|---|---|---|
| PO-01 Scope, outcomes and sequencing | No for full-product target architecture v1.0; yes for delivery roadmap | Yes for release scope | Open; architecture freeze makes no release/sequence commitment |
| PO-02 Tenant operating model | Yes if it changes domain/control-plane boundaries | Before deployment implementation | Open |
| PO-03 Parent/child tenants and MSP | Yes if required in initial model | Before any cross-tenant admin feature | Open |
| PO-04 Deployment/connectivity modes | Candidate hierarchy can be reviewed with scenarios | Before packaging/support for a mode | Open |
| PO-05 Data classification/residency | No for logical hierarchy; disclose as an assumption | Before real tenant data processing | Open |
| PO-06 Evidence, retention, deletion, legal hold | Confirm owner boundary now | Before production evidence use | Open |
| PO-07 Encryption and key ownership | Confirm PS-12 responsibility now | Before high-sensitivity production storage | Open |
| PO-08 AI autonomy/data/provider policy | Confirm AI boundary now | Before any use beyond approved advisory scope | Open |
| PO-09 Integration ownership/catalog | No | Before connector commitments and support | Open |
| PO-10 Licensing, metering, quotas | No | Before commercial/SLO commitments | Open |
| PO-11 Availability, recovery, support | No for logical structure | Before production commitments | Open |
| PO-12 Domain consolidation/portfolio ownership | Yes; decide CAP-12/CAP-14 boundary and proposed count | Before hierarchy freeze | **Approved 2026-12-06; 20-domain structure frozen** |
| PO-13 Findings/alerts/cases/incidents/actions | Confirm owner distinctions now | Before lifecycle implementation | Open |
| PO-14 Privacy and high-impact monitoring | Confirm guardrails now | Before collecting sensitive workforce data | Open |
| PO-15 CAP-03 and internal product-security remit | Yes for final CAP-03 packaging | Before customer-facing assurance/release-security claims | **Approved 2026-12-06; separate AD-03 and XC-03/IPSA boundaries** |

Candidate defaults elsewhere in the decision register are not approvals.

## Gate 7 — Final architecture review record

- [ ] All H-01 through H-15 review findings have a disposition and none is silently dropped.
- [ ] Every disputed boundary has an accepted choice or an explicit fallback.
- [ ] Registry, hierarchy, dependency, boundary and traceability documents agree on IDs, owner and destination.
- [ ] All open PO decisions are recorded with owner, consequence, implementation block and revisit trigger.
- [ ] Product/security/data owners have reviewed external integration, data, privacy, safety and deployment assumptions.
- [ ] Architecture approval explicitly states that it does not authorize implementation outside separately approved scope.

**Approval record fields:** decision ID; approver name/role; date; rationale; evidence reviewed; options rejected; dependencies; revisit trigger; document versions; approval scope and exclusions.

## Final gate result

Architecture baseline v1.0 is approved and frozen by [final-architecture-approval.md](final-architecture-approval.md), with PO-12 and PO-15 recorded. Items checked for PO-12/PO-15 reflect those explicit approvals. Other unchecked items remain requirements, product-policy decisions or implementation/production gates; they do not imply that runtime controls exist.
