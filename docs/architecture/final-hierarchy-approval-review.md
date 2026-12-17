# SENTINEL AI — Final Hierarchy Approval Review

> **Historical review:** This document records the pre-closure NOT APPROVABLE result. B-01 through B-04 were subsequently closed in [architecture-blocker-closure.md](architecture-blocker-closure.md), and the final decision is recorded in [final-architecture-approval.md](final-architecture-approval.md).

**Review type:** Documentation-only approval gate
**Decision:** **NOT APPROVABLE**
**Scope:** Findings H-01 through H-15, limited to unresolved high-severity issues, ownership consistency, CAP-12/CAP-14 grouping, CAP-03, capability traceability, dependencies, and tenant/security boundaries.
**Documents reviewed:** [master-hierarchy-review.md](master-hierarchy-review.md), [master-hierarchy-reconciliation.md](master-hierarchy-reconciliation.md), [revised-product-hierarchy-candidate.md](revised-product-hierarchy-candidate.md), [revised-capability-traceability.md](revised-capability-traceability.md), [domain-boundaries-candidate.md](domain-boundaries-candidate.md), [domain-dependency-matrix.md](domain-dependency-matrix.md), and [hierarchy-approval-checklist.md](hierarchy-approval-checklist.md).

## Decision summary

The revised candidate resolves several findings in its own text: it preserves CAP-01–CAP-21 and STR-01–STR-04, gives shared services typed L1 parents, assigns asset/entity authority to AD-02, separates CAP-15 from CAP-17, and describes versioned CAP-13 content flowing into CAP-12 runtime with asynchronous results back to CAP-13.

The reviewed document set is still internally inconsistent. The unrevised product-hierarchy-candidate.md, domain-boundaries-candidate.md, and domain-dependency-matrix.md remain active candidate documents and do not say they are superseded by the revised AD model. They retain the 18-domain DOM model, group CAP-15/CAP-17, place CAP-03 outside product L1, retain overlapping PS-02/DOM-02 authority language, and use an unlabeled bidirectional DOM-11/DOM-12 dependency graph. The reconciliation does not establish a document precedence rule that makes those artifacts historical. This prevents reviewers from identifying one approved-for-review hierarchy and dependency model.

The revised tenant matrix is a useful responsibility map, but it does not yet state the minimum isolation mode and key/audit boundary for each shared data plane. That omission is material to approval of a multi-tenant product architecture. No claim of complete tenant isolation is made or supported.

## Blocking findings

| Gate finding | Related review IDs | Evidence and status | Required before approval |
|---|---|---|---|
| **B-01 — Candidate documents disagree on the authoritative hierarchy and ownership map** | H-01, H-02, H-03, H-05, H-14 | revised-product-hierarchy-candidate.md proposes 20 AD domains, retains CAP-03 as AD-03, groups CAP-12/CAP-14 under AD-12, and separates CAP-15/17. The older product-hierarchy-candidate.md still declares 18 DOM domains, places CAP-03 in XSEC, and groups CAP-15/17 under DOM-13. domain-boundaries-candidate.md still assigns the combined DOM-13 boundary and includes CAP-14 in DOM-11. The newer reconciliation describes a proposal but does not explicitly mark the old hierarchy and boundaries as superseded or establish the revised documents as the only current candidate baseline. | Record document precedence. Either mark the older candidate hierarchy/boundaries/dependency matrix as superseded by the revised set, or reconcile their IDs, ownership and boundaries to the revised set. This is a document-control correction; no capability identity or new domain is required. |
| **B-02 — Asset/entity source-of-truth ownership remains contradictory across the reviewed set** | H-03 | The reconciliation and revised hierarchy assign authoritative assertions and merge/split to AD-02 and limit PS-02 to shared context APIs/read models. The old boundary document says DOM-02 owns canonical tenant-local entity IDs, while its PS-02/service description and old hierarchy still describe PS-02 identity resolution, stable IDs, temporal assertions and merge/split review. The dependency matrix marks PS-02 as a hard dependency for DOM-02 and does not resolve the writer/decision authority. | Make the AD-02/PS-02 boundary authoritative across the active boundary and dependency documents: AD-02 owns entity truth and merge/split decisions; PS-02 serves shared interfaces/projections and cannot author competing truth. |
| **B-03 — Tenant isolation is not yet specified at the minimum architecture boundary level** | H-06 | The reconciliation matrix names the major layers, owners and verification gates, and appropriately labels them as candidate rather than verified controls. It does not consistently specify for each broker, search, evidence, backup/log and operator boundary whether isolation is shared logical or separately provisioned, where tenant context is authenticated, the applicable key boundary, the audit owner, and the deny/deletion/restore behavior. The revised checklist itself leaves tenant operating model and data/key ownership open. | Add these minimum per-boundary responsibilities or explicitly identify them as architecture approval conditions. Product owners may still select shared versus dedicated deployment, residency and key ownership later, but tenant context, authorization owner, audit, fail-closed behavior and isolation assumptions must be explicit. |
| **B-04 — The active dependency matrix is not reconciled with the revised flow** | H-08, H-11 | Reconciliation §5 and the revised traceability describe immutable/versioned CAP-13 content publication to CAP-12, with asynchronous evaluation results to CAP-13. The old dependency matrix still has DOM-11 → DOM-12 and DOM-12 → DOM-11 arrows without those semantics, and its domain-wide R/H markings preserve the ambiguity identified in H-11. The old matrix says arrows are handoffs rather than synchronous calls, so a runtime cycle is not proven; however, the versioning, pinning, availability and result-consumption contract is absent from that active artifact. Its DOM identifiers also belong to the superseded 18-domain model if B-01 is resolved by supersession. | Align or supersede the dependency matrix. The authoritative version must show content publication, pinned runtime consumption, asynchronous result feedback, dependency classes, and which operations fail closed or degrade. No synchronous service cycle should be implied. |

These are approval blockers because the candidate set currently has multiple competing ownership/dependency interpretations and an incomplete minimum tenant-boundary model. They are document and architecture-boundary issues, not a request to add product domains.

## Product-owner decisions: sign-off gates and deferrals

Some product choices can remain in the PO register during logical architecture review. Others define the proposed hierarchy itself and must close before final sign-off.

### Required before final hierarchy sign-off

- **PO-12 / CAP-12 and CAP-14:** The revised proposal preserves separate canonical IDs, business owners, and L2 responsibilities while proposing one technical L1 container. This is a defensible candidate grouping, not a capability merge. The 20-versus-21 count is not a technical defect, but PO-12 must select the grouping before final hierarchy sign-off, consistent with the approval checklist. If rejected, use the documented 21-domain fallback; no canonical CAP change is needed.
- **PO-15 / CAP-03:** The revised candidate retains CAP-03 as AD-03 and separately describes cross-cutting secure engineering controls. Confirm the domain placement and the customer-facing versus internal remit at sign-off; assign internal product-security accountability before release/security claims.

### Decisions that can remain open with explicit scope limits

- **PO-02–PO-11, PO-13 and PO-14:** Tenant operating model, MSP hierarchy, deployment modes, residency, evidence retention, key ownership, AI autonomy, connector priorities, metering, SLO/support commitments, detailed lifecycle semantics, and privacy-sensitive monitoring can remain open for logical hierarchy review if the current scope limits and implementation gates remain explicit. They remain implementation or production gates where identified in the checklist. H-12 scenario notes are useful but are not detailed deployment approval.
- **H-13:** No canonical CAP merge, rename, deletion, reclassification or owner change is proposed. Therefore a blueprint change proposal is not required for the current candidate grouping. If any such canonical change is later proposed, blueprint §7 change control is mandatory.
- **H-10 and H-15:** L4 acceptance-unit refinement and fuller option-by-option PO decision criteria are not blockers to this focused domain-boundary approval, but remain planning/governance work.

## H-01 through H-15 disposition

| ID | Original severity | Final review disposition |
|---|---|---|
| H-01 | High | **Blocking:** CAP identities are preserved in the revised registry, but active older candidate docs still present the incompatible 18-DOM model without a superseded status. |
| H-02 | High | **Resolved in revised hierarchy; blocking cross-document:** typed L1-P/L1-S/L1-X/L1-O branches provide parents, but old candidate docs retain the earlier orphaned-level model and no precedence statement. |
| H-03 | High | **Blocking:** AD-02/PS-02 ownership is clear in revised docs but remains ambiguous in the active older boundary/hierarchy artifacts. |
| H-04 | High | **Resolved:** revised traceability covers all 21 CAPs, four STRs and the discovered product/platform/operational capability inventory. No material omission was found in the reviewed traceability table. |
| H-05 | High | **Blocking:** revised proposal separates CAP-15 and CAP-17; old hierarchy/boundaries still combine them in DOM-13. The malware isolation note does not remove the portfolio/data ownership contradiction. |
| H-06 | High | **Partially resolved; blocking:** a layer-by-layer responsibility matrix exists, but minimum isolation/key/audit assumptions are not explicit for every shared data plane. |
| H-07 | High | **Resolved in revised proposal; document alignment required under B-01:** PS-04 raw ingestion evidence, PS-08 audit/receipt, CAP-16 custody, PS-07 generic tasks and CAP-19 action ledger have distinct proposed owners. |
| H-08 | Medium | **Semantically resolved in reconciliation; blocking alignment under B-04:** the active graph remains bidirectional without the revised versioned/asynchronous contract. No synchronous runtime cycle is established by the graph alone. |
| H-09 | Medium | **Resolved in proposal:** PS-03 registration/binding, PS-12 cryptographic lifecycle, PS-01 authorization and CAP-05 customer identity risk are distinguished. Revocation propagation remains a later contract. |
| H-10 | Medium | **Open, nonblocking here:** L4 examples are more bounded, but some still combine outcomes; atomic implementation units belong in later planning. |
| H-11 | Medium | **Not resolved in active dependency artifact; blocking alignment under B-04:** domain-wide hard-dependency labels and PS-05 ambiguity remain in the old matrix. |
| H-12 | High | **Partially addressed, nonblocking for logical hierarchy:** deployment scenarios are listed, but detailed control/data-plane placement, quotas, recovery order and replication assumptions remain open with deployment decisions. |
| H-13 | High | **Resolved for this candidate:** no canonical identity or ownership change is proposed; formal change control remains a guardrail for future changes. |
| H-14 | Medium | **Structurally resolved in revised proposal; sign-off gate remains:** CAP-03 is retained as AD-03 and separated from GRC and cross-cutting secure engineering. Align/supersede the older XSEC-only treatment under B-01. Close PO-15 before final sign-off. |
| H-15 | Low | **Nonblocking:** the decision register and approval checklist provide options/consequences and decision-record fields; richer measurable option comparisons can be added later. |

## Focused findings

### CAP-12/CAP-14

The revised candidate preserves separate identities, owners and L2 work: CAP-12 owns SIEM/SOC event operations and CAP-14 owns hunt hypotheses/workspace. The shared AD-12 boundary is therefore a technical grouping, not an identity merge. No new domain is needed. The grouping may remain a candidate during review, but PO-12 must select it or the 21-domain fallback before final sign-off.

### CAP-03

The revised hierarchy and registry retain CAP-03 as AD-03; XC-03 applies secure architecture/product-engineering controls across the product and does not replace the domain. The unresolved internal versus customer-facing remit is a product-owner decision, not a missing capability, provided the older XSEC-only hierarchy is explicitly superseded and internal product-security accountability is not left ownerless.

### Capability traceability

The revised traceability lists CAP-01–CAP-21 and STR-01–STR-04, then separately maps Phase 0 capabilities and enterprise concerns into product domains, platform services, cross-cutting controls, operations or PO decisions. It appropriately distinguishes candidate mappings from implementation claims. No new L1 domain is justified by an identified omission.

### Dependencies

The revised flow is acyclic at runtime when interpreted as: CAP-13 publishes immutable approved content; CAP-12 pins and evaluates it; results are consumed asynchronously by CAP-13 quality analytics. The current domain-dependency matrix does not yet express that flow, so it must not be treated as aligned with the revised candidate. The matrix's R labels also remain domain-wide and do not consistently distinguish control dependencies from feature-specific or asynchronous dependencies.

### Security and tenant boundaries

The revised proposal identifies authentication, route/service, repository/database, broker, search, evidence, backups/logs, operator and regional boundaries. It correctly avoids claiming complete isolation. Approval still needs an explicit minimum per-boundary isolation and audit/key model; selecting SaaS versus dedicated deployment, region, and customer key control may remain open.

## Minimum closure evidence for a re-review

1. A document-control statement names the authoritative candidate hierarchy and marks conflicting older hierarchy/boundary/dependency documents as superseded or reconciles them.
2. Active boundary and dependency documents consistently assign AD-02 as the entity source of truth and PS-02 as the context API/read model.
3. Active domain mappings separate CAP-15 and CAP-17 and retain CAP-03 as a canonical capability; CAP-12/CAP-14 are represented as distinct owners even if grouped at L1.
4. An authoritative dependency view records content version publication, runtime pinning, asynchronous result feedback, dependency categories and failure behavior.
5. Tenant isolation responsibilities include tenant-context source, enforcement point, isolation assumption, key/audit responsibility and deny/deletion/restore expectations for each data plane.

## Final verdict

**NOT APPROVABLE.** The revised hierarchy itself is materially improved, and the remaining product-owner decisions do not require redesign or new domains. Approval is blocked by unresolved contradictions between the revised model and the still-active older candidate documents, plus the incomplete minimum tenant-isolation boundary specification. Close the five items above and perform a focused re-review; no application implementation is authorized by this report.

No code, database, migration, container, or existing candidate document was changed for this review. Existing modified and untracked workspace files were preserved.
