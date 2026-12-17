# SENTINEL AI — Independent Master Hierarchy Review

> **Historical review:** This assessment reviewed the earlier candidate set. Its findings were reconciled in Phase 1.1/1.2; the current approval status is recorded in [final-architecture-approval.md](final-architecture-approval.md). This notice does not alter the original review conclusions.

**Review type:** Read-only architecture review

**Review date:** 2026-12-05

**Reviewed:** [product-hierarchy-candidate.md](product-hierarchy-candidate.md), [domain-boundaries-candidate.md](domain-boundaries-candidate.md), [domain-dependency-matrix.md](domain-dependency-matrix.md), [capability-to-domain-traceability.md](capability-to-domain-traceability.md), [product-owner-decision-register.md](product-owner-decision-register.md), [master-product-discovery.md](master-product-discovery.md), and [Master Cybersecurity Capability Blueprint v1.0](../master-cybersecurity-capability-blueprint.md).

## 1. Executive assessment

The candidate documents provide a strong working inventory of responsibilities, interfaces, shared-service candidates, data ownership concerns, and unresolved product decisions. They preserve the CAP/STR identifiers and clearly state that the architecture is not approved or frozen.

The proposed **18 L1 domains are not ready to replace the approved 21-division scope model**. The blueprint's §7 states that version 1.0 establishes the authoritative 21 divisions and requires an explicit, versioned product approval for splitting or merging them. The 18-domain proposal consolidates CAP-14 into CAP-12, CAP-15 with CAP-17, and moves CAP-03 outside the product domains. These are material scope/ownership changes. The fact that PO-12 is open is good disclosure, but the candidate should retain a canonical 21-capability hierarchy until that change is approved. For architecture review, the 18-group model may remain as a proposed portfolio/deployment grouping, with CAP identities and domain accountability preserved.

The decomposition also lacks a consistent level for shared platform services, duplicates ownership of asset/entity identity, and does not trace every discovery-inventory capability to a destination. The service/domain circular relationship between SIEM runtime and detection content is acceptable as a workflow, but its synchronous and deployment direction must be made explicit. L4 units need more atomic boundaries and observable acceptance outcomes before they can be used as implementation units.

**Recommended domain count at this approval gate:** retain **21 approved capability-domain identities** as the canonical scope baseline. This is not a claim that all 21 require independent deployables, teams, UIs, or release trains. Product owners may approve a changed L1 count through the blueprint's change-control process after receiving impact analysis and successor mapping. Do not silently publish 18 as the complete approved product hierarchy.

## 2. Findings

### H-01 — The 18-domain count changes an explicitly approved scope baseline

- **Document and section:** `product-hierarchy-candidate.md` §2 “L1 — Candidate product domains”; `capability-to-domain-traceability.md` §§1, 4; `product-owner-decision-register.md` PO-12; blueprint §7 “Version and change control”.
- **Problem:** CAP-14 is consolidated into DOM-11, CAP-15 and CAP-17 into DOM-13, and CAP-03 is reclassified as cross-cutting. The blueprint says the 21 divisions and strategic owners are authoritative; merging/splitting requires a recorded proposal, impact analysis, successor mapping and explicit product approval, plus a version increment.
- **Why it matters:** A trace table can preserve IDs while the hierarchy still changes product ownership, packaging, customer accountability, funding, and acceptance criteria. A pending PO decision is not equivalent to an approved scope change.
- **Recommended correction:** Keep CAP-01–CAP-21 as the canonical L1 capability-domain identities in the approval hierarchy. Show the 18 items, if retained, as proposed portfolio groupings over those domains, not replacements. Alternatively, complete a formal blueprint change proposal that identifies each merge/reclassification, successor ownership, impact on scope/interfaces/roadmap, approver, version and date before adopting the reduced L1 count.
- **Severity:** **High**.

### H-02 — Shared services and cross-cutting capabilities have no consistent hierarchy level

- **Document and section:** `product-hierarchy-candidate.md` §§2–5; `domain-boundaries-candidate.md` §4; `domain-dependency-matrix.md` §3.
- **Problem:** The hierarchy says L1 is the product domains and that shared services are “not additional L1 product domains,” but then gives PS-01–PS-12 L2/L3/L4 decompositions without an L1 parent. CAP-03 is similarly described as cross-cutting, then decomposed as XSEC-01/XSEC-02 at L2 without a stated parent level. The product tree is therefore incomplete/ambiguous even though the service catalog is useful.
- **Why it matters:** Ownership, scope boundaries, and level numbers become inconsistent. It is unclear whether the product has an L1 “Shared Platform Services” branch, an overlay outside the hierarchy, or a set of L1 services. This also obscures whether XSEC is product functionality or internal operating capability.
- **Recommended correction:** Define the taxonomy explicitly: either (a) retain 21 L1 product domains and add a separately typed L1 “Shared Platform” branch with its own L2–L4; or (b) keep the service and cross-cutting catalogs outside the L0–L4 product tree and stop labeling their components L2/L3/L4. Make the same choice for XSEC and internal operations. Do not count shared services as cybersecurity product domains unless approved.
- **Severity:** **High**.

### H-03 — Asset/entity ownership is assigned to both DOM-02 and PS-02

- **Document and section:** `domain-boundaries-candidate.md` §2 DOM-02 and §4 PS-02; `domain-dependency-matrix.md` §4 “Data ownership map” and §3 service matrix; `product-hierarchy-candidate.md` §4 PS-02.
- **Problem:** DOM-02 is said to own canonical tenant-local asset/entity IDs and temporal relationships, while PS-02 is defined as owning stable entity IDs, temporal assertions and merge/split. The traceability document likewise says DOM-02 owns entity resolution while PS-02 exposes context. These are inconsistent authority statements.
- **Why it matters:** Conflicting writers can cause divergent IDs, duplicate merge histories, unsafe identity joins, and unclear correction authority across tenant boundaries.
- **Recommended correction:** Choose one accountable data owner. Recommended: DOM-02 owns asset/entity domain semantics and authoritative entity/relationship records; PS-02 owns only the shared API/index/read model and enforcement contract, with no independent source of entity truth. Explicitly name which service authorizes and records merges/splits and how domains correct source assertions.
- **Severity:** **High**.

### H-04 — Discovery capabilities are not fully traced into the capability-to-domain register

- **Document and section:** `capability-to-domain-traceability.md` §§1–4; `master-product-discovery.md` §§5, 8 and 11.
- **Problem:** Traceability maps every blueprint CAP and STR ID, but not every capability discovered in Phase 0. Several are only implicitly scattered across PS rows: enterprise platform administration; security analytics and reporting; connector lifecycle; general workflow/notifications; audit/evidence governance; observability/service operations; cryptographic agility; customer-hosted/offline deployment; metering/cost/noisy-neighbor controls; and support/operator access. XSEC-02 product security engineering is added without identifying whether it came from the discovery inventory or is a new proposal.
- **Why it matters:** A statement that capability coverage is complete is only true for the blueprint IDs. Phase 0 explicitly discovered additional shared/platform capabilities and operational concerns; untraced ones may be omitted from hierarchy, dependency, and ownership decisions.
- **Recommended correction:** Add a second traceability section for every Phase 0 capability and enterprise concern, mapping each to a domain, shared platform service, cross-cutting control, internal operation, explicit non-goal, or open product decision. Mark XSEC-02 as a proposed discovery-derived capability with source and status. Keep coverage for CAP/STR separate from discovery inventory coverage.
- **Severity:** **High**.

### H-05 — Malware research and threat intelligence are grouped by portfolio convenience despite different trust boundaries

- **Document and section:** `product-hierarchy-candidate.md` §2 DOM-13 and §3 DOM-13; `domain-boundaries-candidate.md` §§2–3 DOM-13; `domain-dependency-matrix.md` §§2–3 DOM-13.
- **Problem:** The proposal groups CAP-15 and CAP-17 because they generate intelligence, while the documents separately acknowledge that malware execution requires a distinct isolated environment, separate evidence handling, and potentially different access/operations.
- **Why it matters:** Threat intelligence source curation, licensing, indicator confidence/expiry and sharing have a different lifecycle and trust model from receiving and detonating hostile samples. A single domain boundary may imply shared credentials, administrative surfaces, data visibility, release cadence or incident ownership across an especially dangerous sandbox boundary.
- **Recommended correction:** Keep CAP-15 and CAP-17 as distinct accountable capability domains in the canonical model unless an owner approves otherwise. They may share PS-03/04/08 and an intelligence exchange interface. If grouped for portfolio reporting, state that the grouping creates no shared sandbox trust boundary or data privilege. Include explicit sandbox ingress/egress, artifact custody, credential isolation and compromise recovery requirements.
- **Severity:** **High**.

### H-06 — Tenant isolation is a principle, not yet a complete target enforcement architecture

- **Document and section:** `domain-boundaries-candidate.md` §§1–2; `domain-dependency-matrix.md` §§3–6; `master-product-discovery.md` §6.
- **Problem:** The documents enumerate trust zones and mark PS-01 as required, but do not specify target enforcement/evidence for shared broker topics, OpenSearch roles/indexes/snapshots, caches, object storage, backups, regional replication, logs, operator access, or service-to-service authorization. Phase 0 says those guarantees are unverified; the hierarchy has not converted them into per-boundary requirements or gates.
- **Why it matters:** Application-level tenant checks do not isolate shared infrastructure or prevent privileged operator, restore, export, cache, broker-consumer, or index access from crossing tenants. This is a central product-wide security property.
- **Recommended correction:** Add a tenant-isolation control matrix by data plane and trust boundary. For each store/transport/cache/export/backup/operator path, define logical versus physical isolation, tenant context source, enforcement point, key boundary, authorization owner, audit, failure-deny behavior, deletion/restore behavior, and required adversarial tests. Tie approval to the chosen SaaS/MSP/customer-hosted model.
- **Severity:** **High**.

### H-07 — PS-04, PS-08 and PS-07 boundaries blur evidence, provenance and workflow ownership

- **Document and section:** `domain-boundaries-candidate.md` §§2, 3–4; `domain-dependency-matrix.md` §4 data ownership.
- **Problem:** PS-04 is “event/evidence data plane” and owns raw evidence/provenance; PS-08 owns evidence lineage, receipts and provenance. PS-07 owns generic tasks, while DOM-14 owns case tasks/communications and DOM-16 owns approval state. The data ownership map does not state whether evidence metadata, custody transitions, task/approval records, and case-linked task state have distinct authoritative owners.
- **Why it matters:** Two services may write competing custody/provenance or approval histories; a generic workflow projection may diverge from authoritative case/action state. These inconsistencies undermine forensic traceability and audit reconstruction.
- **Recommended correction:** Define record-level ownership: PS-04 raw bytes and ingestion provenance; PS-08 append/audit and integrity/anchor receipt; DOM-14 custody/case transitions; PS-07 generic task primitives only if their state is authoritative or explicitly a projection; DOM-16 approval/execution ledger for actions, with PS-06 decision receipts. Specify immutable references and transactional/async consistency contracts.
- **Severity:** **High**.

### H-08 — SIEM and detection dependencies form a bidirectional relationship without lifecycle direction

- **Document and section:** `domain-dependency-matrix.md` §§2, 7; `domain-boundaries-candidate.md` §§2–3 DOM-11/12; `product-hierarchy-candidate.md` DOM-11/12.
- **Problem:** DOM-11 consumes approved detection content from DOM-12, while DOM-12 consumes events from DOM-11 and emits findings back. The graph shows DOM-11 → DOM-12 and DOM-12 → DOM-11 without distinguishing build-time content publication from runtime event evaluation and output handoff.
- **Why it matters:** Without direction and version boundaries, this can become a synchronous circular dependency, complicate independent deploy/rollback, replay, rule version pinning, and failure behavior.
- **Recommended correction:** Specify a one-way runtime pipeline: DOM-12 publishes immutable approved content artifacts; DOM-11 loads a pinned content version, evaluates events, and emits versioned results; those results may be consumed by DOM-12 quality analytics asynchronously. Define compatibility, rollout/rollback, unavailable-content behavior and replay version selection.
- **Severity:** **Medium**.

### H-09 — Workload identity is split among PS-01, PS-03, PS-12 and DOM-04 without clear lifecycle ownership

- **Document and section:** `product-hierarchy-candidate.md` §§4–5; `domain-boundaries-candidate.md` §§2, 4 (DOM-04, PS-01/03/12); `domain-dependency-matrix.md` §3.
- **Problem:** PS-01 owns workload principals, PS-03 owns connector workload identity binding/credentials, PS-12 owns key lifecycle, and DOM-04 covers workload/machine identity posture. The candidates do not distinguish enrollment/identity authority, public/private credential lifecycle, authorization policy, customer identity security analytics, and key cryptographic operations consistently.
- **Why it matters:** Credential issue/revoke, workload-to-source binding, tenant policy and machine identity risk may be owned by multiple components, causing stale authorization or unclear compromise response.
- **Recommended correction:** Assign one owner for workload principal registration and tenant/source binding (candidate PS-03); PS-12 provides cryptographic key operations and lifecycle evidence; PS-01 authorizes the resulting principal; DOM-04 consumes external machine-identity posture and risk. Define atomic revocation propagation and compromise handling across those boundaries.
- **Severity:** **Medium**.

### H-10 — L4 units are not consistently small or independently testable

- **Document and section:** `product-hierarchy-candidate.md` §3, all DOM decomposition bullets; `domain-boundaries-candidate.md` §3.
- **Problem:** L4 often bundles multiple outcomes (for example, ingest a source, preserve confidence, detect duplicates, and record merge/split) and does not assign stable unit IDs, prerequisites, observable acceptance outcomes, owner, or failure behavior. Some L4s are broad workstreams rather than independently implementable units.
- **Why it matters:** Teams cannot estimate, assign, sequence or verify completion consistently. Work may reintroduce undocumented scope or split ownership across components.
- **Recommended correction:** Preserve the L2/L3 candidate taxonomy, but make L4 a later planning artifact with atomic unit IDs, one primary outcome per unit, explicit preconditions/dependencies, acceptance evidence, tenant/security controls, and failure/retry behavior. Avoid presenting the current compound bullets as ready implementation tickets.
- **Severity:** **Medium**.

### H-11 — Shared-service dependency marks overstate “hard” dependencies

- **Document and section:** `domain-dependency-matrix.md` §§1–3, especially the definition of `R` and the service matrix.
- **Problem:** `R` is defined as required by a domain's base contract, but some dependencies appear necessary only for particular features or integrations (for example PS-03 connectors, PS-04 event/evidence, and PS-05 search). The text separately says PS-05 is mandatory only for search/analytics features. This makes matrix semantics ambiguous and may force unnecessary coupling.
- **Why it matters:** Hard dependencies drive availability, deployment, startup, scaling and failure policy. Misclassification can turn optional projections/connectors into control-path dependencies or obscure genuine mandatory authorization/audit dependencies.
- **Recommended correction:** Define dependency rows at capability/subsystem level, not only domain level. Use distinct codes for mandatory control-plane contract, feature-specific dependency, optional integration, and asynchronous consumer. Resolve the PS-05 contradiction and state which operations fail closed versus degrade gracefully.
- **Severity:** **Medium**.

### H-12 — Deployment, capacity and recovery boundaries are conceptual but not tied to domain failure contracts

- **Document and section:** `domain-dependency-matrix.md` §§6–7; `product-owner-decision-register.md` PO-02, PO-04, PO-10, PO-11; `master-product-discovery.md` §§10–12.
- **Problem:** Logical zones are listed, but the architecture does not specify which services are control-plane critical, which data-plane components may be isolated/scaled independently, the failure/degradation contract per zone, tenant quotas, noisy-neighbor controls, data locality, or restore order. These are deferred as owner decisions, which is appropriate, but no minimal architecture scenarios are recorded for each option.
- **Why it matters:** The hierarchy may change materially for shared SaaS, MSP, dedicated tenant, customer-hosted, offline and multi-region deployments. Capacity and recovery assumptions affect domain interfaces, tenant isolation, event ordering and evidence authority.
- **Recommended correction:** Keep deployment choices open, but add scenario architecture views for at least (a) shared single-region SaaS, (b) dedicated/customer-hosted cell, and (c) disconnected/offline collector/OT edge. For each, state control/data-plane placement, trust boundaries, service failure modes, tenant/resource quotas, recovery order, and data replication assumptions. Defer technology selection until requirements are chosen.
- **Severity:** **High**.

### H-13 — Product-owner decision register does not fully enact blueprint change control

- **Document and section:** `product-owner-decision-register.md` PO-12 and §3; blueprint §7.
- **Problem:** PO-12 identifies the 18-domain choice, and the traceability map preserves CAP IDs, but the register does not provide a completed impact analysis/successor mapping for each merge/reclassification or a blueprint version/change proposal artifact. The approval-record section is generic.
- **Why it matters:** The blueprint expressly makes merges/splits a controlled scope change. A general hierarchy decision may not capture migration of business ownership, customer packaging, KPIs, dependencies, docs and future contract IDs.
- **Recommended correction:** Add an explicit change proposal linked to PO-12 with per-CAP before/after owner, affected interfaces/data/lifecycles, impacted docs/backlogs, downstream consumers, customer impact, successor IDs (if any), rationale, approver and new blueprint version. Until approved, label 18 only a portfolio grouping.
- **Severity:** **High**.

### H-14 — L1 boundaries do not fully resolve customer-facing vs internal capabilities

- **Document and section:** `product-hierarchy-candidate.md` §§2, 5; `domain-boundaries-candidate.md` DOM-01, DOM-18 and §6; discovery §5.
- **Problem:** CAP-03 moves to internal/cross-cutting XSEC; DOM-01 includes customer policy and controls; PS-11 owns secure SDLC/platform operations; XSEC-02 adds product security and disclosure. These responsibilities may refer to different actors: customer security architecture, SENTINEL's internal architecture review, product security engineering, and customer GRC.
- **Why it matters:** Internal product governance must not leak into a customer-facing product module, and customer architecture assurance must not be silently omitted. Product-security ownership needs accountable operators even if not sold as an L1 feature.
- **Recommended correction:** Separate the concerns explicitly: (1) customer-facing security architecture/assurance service if approved, (2) internal SENTINEL product security/design authority and secure SDLC as operating capability, and (3) customer GRC policy/control workflows in DOM-01. Map each to the blueprint and discovery inventory; do not conflate them under XSEC without owner.
- **Severity:** **Medium**.

### H-15 — PO decision alternatives are not consistently paired with option-specific consequences

- **Document and section:** `product-owner-decision-register.md` PO-02–PO-11 and PO-13–PO-15.
- **Problem:** The register lists choices and a candidate default, but many consequences are summarized comparatively rather than recorded for each choice, and some options omit who bears operation/cost/risk. The status is clear, but evidence and decision criteria are not consistently measurable.
- **Why it matters:** Owners cannot make a defensible choice or compare options consistently; defaults can become de facto approvals.
- **Recommended correction:** For each option, record security impact, user/business impact, cost/support burden, data/residency consequence, implementation dependency, and objective decision criteria. Mark defaults as “for discussion” and require explicit acceptance/rejection.
- **Severity:** **Low**.

## 3. Domain completeness and grouping decision

All 21 blueprint capability IDs and four strategic IDs appear in the traceability document. That is good traceability, but the current count is still a scope decision:

| Current grouping | Review position | Evidence |
|---|---|---|
| CAP-14 Threat Hunting under CAP-12 SIEM/SOC | Reasonable subsystem proposal, but preserve CAP-14 as an approved accountable capability until the product owner approves merge. Hunting has separate hypothesis, workspace and proactive investigation outcomes in blueprint §3. | Blueprint names CAP-14 a division; candidate DOM-11 includes it as a subsystem. |
| CAP-15 Threat Intelligence with CAP-17 Malware Research | Recommend separate domain/accountability boundaries. They have materially different input trust, licensing, lifecycle, execution risk and isolation requirements. Shared evidence/intelligence interfaces are appropriate. | Blueprint defines independent CAP-15 and CAP-17 scopes; candidate groups them while acknowledging a distinct sandbox boundary. |
| CAP-03 Security Architecture and Engineering outside product L1 | Do not reclassify without approval. Separate internal product design authority from customer-facing architecture assurance; the blueprint currently names CAP-03 as a division. | Blueprint §3 defines architecture review, standards and engineering exceptions; §7 requires approval for scope boundary change. |
| Remaining CAP-01–CAP-13 and CAP-16/CAP-18–CAP-21 | Preserve as baseline domain identities. Some may later share modules, teams, UI, infrastructure or releases; those implementation groupings do not require deleting the capability identity. | Blueprint v1.0 is authoritative and IDs must persist. |

I recommend **21 canonical L1 capability domains at this gate**, with shared platform services represented in a clearly typed sibling foundation/overlay. This honors the approved scope while still allowing L2 subsystem reuse and shared implementations. A later product-approved change may group domains differently. The 18 grouping can remain a portfolio view; it should not be presented as the canonical hierarchy until PO-12 and the required blueprint change control are complete.

## 4. Cross-document consistency summary

- **Coverage:** CAP/STR coverage is complete; Phase 0 capability-to-destination coverage is not.
- **Boundaries:** Most domain responsibilities are readable, but asset/entity, workload identity, evidence/provenance and generic workflow/case/action state have overlapping ownership.
- **Dependencies:** The DOM-11/DOM-12 cycle is a valid logical flow only if content publication and event-time evaluation are separate asynchronous/versioned directions. Hard dependency semantics need subsystem-level precision.
- **Security:** Tenant trust principles are present, but target isolation controls are not yet mapped to every broker, index, cache, object, backup, export and operator boundary.
- **Hierarchy:** Product domains, shared platform services and internal cross-cutting operations need a consistent level model. Current PS/XSEC components have L2 labels without an L1 parent.
- **Deployment:** Technology agnosticism is appropriate; the options need scenario architecture and failure contracts before architecture can be approved.
- **Implementation readiness:** L4 is a useful decomposition sketch, not a ready-to-execute work breakdown.

## 5. Recommended correction sequence

1. Maintain CAP-01–CAP-21 and STR-01–STR-04 as the unchanged canonical scope identities; recast the proposed 18 as an optional grouping pending formal change approval.
2. Decide and document the hierarchy placement of shared services and internal cross-cutting capabilities, so every L2–L4 has a level parent.
3. Resolve single-writer ownership for DOM-02/PS-02, PS-04/PS-08 evidence/provenance, PS-07 versus case/action workflows, and PS-01/03/12 workload identity.
4. Add discovery-inventory traceability and define tenant isolation controls/failure behavior for all state and operator boundaries.
5. Split threat intelligence and malware research as separately accountable domains unless owners approve the grouping and sandbox boundary; define DOM-11/DOM-12 runtime/content contracts.
6. Add deployment scenario views and refine hard/conditional dependencies; only then decompose L4 into atomic, testable implementation units.
7. Complete PO-12's versioned change proposal and compare decision options with explicit consequences before approval.

No implementation work, tests, migrations, database or container operations were performed for this review. Existing modified and untracked workspace work was preserved.

## 6. Verdict

**Requires substantial restructuring.** The documents are a useful architecture-review draft, but the canonical hierarchy cannot be approved as 18 domains while the approved blueprint remains at 21 and its change-control requirements are unmet. First correct the level model, data ownership conflicts, discovery traceability and tenant-boundary architecture. This verdict is about the candidate documentation, not a rejection of the product vision or implementation foundation.
