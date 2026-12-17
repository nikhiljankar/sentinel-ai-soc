# SENTINEL AI — Phase 1.2 Architecture Blocker Closure

**Status:** Documentation blocker closure accepted by final architecture approval dated 2026-12-06; runtime implementation remains unverified.
**Scope:** Closes the documentation blockers B-01 through B-04 from [final-hierarchy-approval-review.md](final-hierarchy-approval-review.md).
**Authority:** [Master Cybersecurity Capability Blueprint v1.0](../master-cybersecurity-capability-blueprint.md) remains authoritative for CAP/STR identities, scope and accountability.

## Approved architecture authority

The approved and frozen architecture authority is divided by artifact responsibility:

| Decision area | Sole current authority |
|---|---|
| L0–L4 hierarchy, L1 domains and L2 subsystems | [revised-product-hierarchy-candidate.md](revised-product-hierarchy-candidate.md) |
| Canonical CAP-01–CAP-21 and STR-01–STR-04 identity/accountability | [canonical-capability-registry.md](canonical-capability-registry.md), subordinate to blueprint v1.0 |
| Capability destinations and Phase 0 inventory traceability | [revised-capability-traceability.md](revised-capability-traceability.md) |
| Domain/data ownership and tenant-isolation requirements | [master-hierarchy-reconciliation.md](master-hierarchy-reconciliation.md), §§3–4 |
| Dependency direction/classes and cross-domain interfaces | [revised-domain-dependency-matrix.md](revised-domain-dependency-matrix.md); reconciliation §5 is supporting flow narrative |
| Product-owner decisions and approval gates | [product-owner-decision-register.md](product-owner-decision-register.md) and [hierarchy-approval-checklist.md](hierarchy-approval-checklist.md) |

The original [product-hierarchy-candidate.md](product-hierarchy-candidate.md), [domain-boundaries-candidate.md](domain-boundaries-candidate.md), [domain-dependency-matrix.md](domain-dependency-matrix.md), and [capability-to-domain-traceability.md](capability-to-domain-traceability.md) are not deleted. Each is marked **SUPERSEDED**, links to the current authority, and is retained only as historical proposal material. Their DOM identifiers, domain count, ownership statements, and dependency markings do not override the current AD/CAP candidate.

The frozen architecture preserves all 21 CAP identities and four STR identities. CAP-12 and CAP-14 remain separately owned capabilities and subsystems within approved AD-12. The 20-domain L1 grouping is approved; the 21-domain alternative is not selected. No new domain or canonical identity change is introduced.

## Blocker disposition

| Original blocker | Correction made | Supporting architectural evidence | Closure status and limits |
|---|---|---|---|
| **B-01 — Conflicting hierarchy and ownership documents** (H-01, H-02, H-03, H-05, H-14) | Declared one current candidate authority per decision area above. Added supersession notices and direct links to each older candidate document without deleting or rewriting its historical content. The frozen architecture keeps CAP-03 as customer-facing AD-03, retains CAP-12/CAP-14 as separate owners under AD-12, and keeps CAP-15 and CAP-17 as separate domains. | Revised hierarchy document-precedence header; banners in the four older documents; canonical registry; revised traceability. | **Closed.** PO-12 and PO-15 are approved and recorded in the decision register and final approval record. |
| **B-02 — AD-02/PS-02 source-of-truth conflict** (H-03) | Established AD-02 (CAP-02) as sole authoritative owner for asset/entity assertions, resolution, stable identifiers, and merge/split decisions. PS-02 supplies shared tenant-scoped APIs/read models/projections and enforcement only; it cannot create competing entity truth. | Reconciliation §3 ownership table; revised hierarchy L1-S PS-02 boundary and AD-02 subsystem decomposition; revised traceability CAP-02 row. | **Closed as an architecture ownership rule.** Database implementation, conflict workflows and tenant-scoped verification remain unimplemented/subject to later design and code review. |
| **B-03 — Minimum tenant isolation requirements incomplete** (H-06) | Added a normative architecture matrix for relational DB, event broker, search/index, object evidence, key management, audit/logging, backup/recovery and administrative/support access. Each row states tenant propagation, authorization, data separation, key ownership/access, audit, operator boundary, failure/recovery, and required verification evidence. Added a guarantee-versus-mechanism distinction. | Reconciliation §4, “Minimum tenant-isolation requirements”; revised hierarchy XC-01; checklist Gate 4. | **Closed as a requirements-definition blocker only.** These are required architecture outcomes, not runtime controls or evidence of implementation. Chosen tenant/deployment/key mechanisms and adversarial tests remain future gates. |
| **B-04 — Dependency matrix not aligned with revised runtime flow** (H-08, H-11) | Added a current AD-based dependency/interface matrix with explicit T/D/A/O semantics and versioned direction. CAP-13 publishes immutable approved artifacts; CAP-12 pins and evaluates them; evaluation results return asynchronously for CAP-13 quality analysis. Marked the old DOM matrix superseded and linked it to the new authority. Protected operations fail closed where authorization/audit is mandatory; optional integrations/projections may degrade with visible lag. | [revised-domain-dependency-matrix.md](revised-domain-dependency-matrix.md) §§1–4; supersession banner in [domain-dependency-matrix.md](domain-dependency-matrix.md); revised hierarchy authority header. | **Closed as the approved dependency contract.** Runtime delivery, replay, compatibility and failure behavior are not implemented or tested by this documentation change. |

## Required architecture guarantees versus mechanisms

The tenant-isolation matrix defines outcomes the selected architecture must satisfy. It does not prescribe that all tenants use dedicated databases, topics, indexes, buckets, KMS partitions or deployment cells. Shared resources are acceptable only when their authorization, data-separation, audit and recovery controls meet the stated guarantee and are verified in the selected threat/deployment model.

Mechanism choices still requiring product/security architecture review include:

- Shared versus dedicated tenant cells and any parent/child or MSP delegation model.
- Logical versus physical separation by store, topic, index, object namespace and backup set.
- Data classification, geographic residency and replication policy.
- Service-managed, per-tenant or customer-managed encryption keys and recovery authority.
- Evidence retention, deletion, legal hold and external immutable anchoring.
- Operator/support access, break-glass approval and customer notification.

These decisions do not alter canonical CAP/STR identities. They may constrain deployment architecture and must close before the relevant production data or access path is enabled.

## Remaining approval gates and limitations

1. PO-12 and PO-15 are approved and recorded; they are no longer open hierarchy sign-off gates.
2. Deployment, residency, customer key ownership and evidence lifecycle mechanisms remain product/security decisions before the corresponding implementation gates.
3. No claim is made that the repository currently enforces the minimum isolation requirements across PostgreSQL, broker, OpenSearch, object storage, keys, backups or operator access. The discovery report documents existing implementation limits.

## Final disposition

**Documentation blockers B-01 through B-04 are closed and their definitions are included in the approved/frozen architecture baseline v1.0. PO-12 and PO-15 decisions are recorded. This document does not establish runtime security guarantees; implementation and deployment verification remain separate.**

No application source, database, migration, container, or historical document was deleted or changed outside the documentation updates listed in this phase. No tests or migrations were run.
