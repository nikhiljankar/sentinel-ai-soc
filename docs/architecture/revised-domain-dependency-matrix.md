# SENTINEL AI Domain Dependency Matrix — Approved and Frozen v1.0

**Status:** Approved and frozen architecture dependency/interface contract v1.0, effective 2026-12-06. This does not claim runtime implementation or verification.
**Hierarchy authority:** [revised-product-hierarchy-candidate.md](revised-product-hierarchy-candidate.md).
**Ownership/data authority:** [master-hierarchy-reconciliation.md](master-hierarchy-reconciliation.md) §§3–5 and [canonical-capability-registry.md](canonical-capability-registry.md).
**Document precedence:** This replaces the historical [domain-dependency-matrix.md](domain-dependency-matrix.md). That DOM-based matrix is retained, marked superseded and is not an active dependency definition.

## 1. Dependency semantics

All arrows below represent versioned contracts or data handoffs; they do not imply synchronous calls or a shared database.

| Code | Meaning | Failure rule |
|---|---|---|
| T — mandatory control | Authorization, approval or audit contract required before a protected action. | Fail closed if identity, scope, approval or required audit is unavailable or indeterminate. |
| D — required data contract for enabled feature | A specific feature needs the stated source/context to produce its result. | Degrade only that feature; label incomplete/stale inputs and do not infer success. |
| A — asynchronous producer/consumer | A committed authoritative record is delivered to another owner through a versioned, replayable contract. | Producer remains authoritative; consumer lag/failure is observable and retry/reconciliation is supported. |
| O — optional integration | External or optional provider not required for core deterministic behavior. | Disable/degrade without corrupting authoritative state or bypassing controls. |

These codes apply to the named contract or feature, not every operation in an AD domain. Search is required only for search/query features; an unavailable projection does not invalidate the authoritative record.

## 2. Product-domain contract edges

| Producer → consumer | Contract and owner | Type | Versioning, failure and isolation rule |
|---|---|---|---|
| Source domains/collectors → PS-03 → PS-04 → AD-12 | Workload/source binding, canonical event/evidence acceptance, then CAP-12 normalization and SIEM operations | T for source authorization; A for handoff | Tenant comes from trusted registration/principal; invalid binding is rejected; at-least-once replay is idempotent and tenant-scoped. |
| AD-02 → AD-03/04/05/06/07/08/09/10/11/12/13/14/15/17/19 | Versioned tenant-local asset/entity context and source-confidence assertions | D | AD-02 is sole authority for entity resolution/merge/split; missing or stale context is visible and cannot grant access. |
| AD-04/05/06/07/08/09/10/11/17 and other registered sources → AD-12 | Normalized event and source-health contracts under CAP-12/STR-04 | A | Event schema and source/parser version are explicit; quarantine, replay and completeness status are visible. |
| AD-12 ↔ AD-13 | Control flow: AD-13 publishes immutable approved detection-content artifacts; AD-12 pins a content version and evaluates events. Feedback flow: AD-12 emits versioned evaluation results asynchronously for AD-13 quality/replay analysis. | A, two distinct directions | No synchronous service cycle. Content unavailability blocks only evaluation requiring that content; selected version is recorded for replay. Feedback lag cannot change prior authoritative evaluation records. |
| AD-12 → AD-15/17 | Alert/finding references and eligible incident/abuse signals | A | Alerts/findings remain separate from cases; the receiving owner applies its own criteria and authorization. |
| AD-13 → AD-12/15/17 | Explainable detection/behavior findings with content/feature version and evidence references | A | A finding is a signal, not proof of maliciousness; human/domain criteria govern case or adjudication. |
| AD-14 → AD-04/06/07/08/09/12/13/15/16 | Vetted intelligence enrichment, source confidence, license and expiry | D or O by feature | Consumers retain provenance/terms and tolerate expired/unavailable feeds; intelligence does not itself assert attribution. |
| AD-16 → AD-14/06/12/15 | Reviewed malware-analysis reports and derived indicators | A | Analysis runs in isolated trust boundary; only reviewed output crosses to intelligence or operational domains. Artifact references preserve custody and access scope. |
| Eligible domain signals → AD-15 | Authorized case/incident creation request with source references | A | AD-15 alone owns case/incident state and custody; deduplicate by stable source identity; alert/finding does not automatically imply an incident. |
| AD-15 or authorized originating domain → PS-06 → AD-18 | Scoped response request, approval decision, allowlisted action and execution/reconciliation result | T, then A | AD-18 executes only after current authorization/approval; AI/detection cannot directly execute. Timeout/retry is idempotent and actual external state is reconciled. |
| AD-18 → requesting domain / AD-15 | Action result and reconciliation reference | A | Result is distinct from request/approval; partial or unknown outcome remains explicit and audited. |
| Domain records/evidence references → PS-05 | Search/index/analytics projection | A | Projection is derived and tenant-filtered; lag/rebuild does not change source state or imply evidence loss. |
| Domain actions and lifecycle transitions → PS-08 | Append-only audit/provenance record | T for protected mutation | Record actor/service, tenant, resource, action, outcome and time. Required audit failure aborts the protected mutation. |
| AD-01 consumes evidence references from domain owners and PS-08 | Versioned evidence, provenance and scoped assessment inputs | D | AD-01 owns control applicability/assessment; evidence absence or stale evidence is not compliance. |
| AD-14/AD-15/AD-18/AD-19 outcomes → AD-20 | Incident, action, safety and recovery observations | D | AD-20 owns customer continuity plans; platform DR remains PS-11. Outcomes are evidence, not claims of exercised recovery. |

## 3. Shared-service contract requirements

| Shared service | Required users/contracts | Dependency classification | Ownership boundary |
|---|---|---|---|
| PS-01 Identity and authorization | Every tenant data access and protected mutation | T | Domain supplies resource/action; PS-01 resolves trusted principal/tenant and authorization. |
| PS-02 Asset/entity context | Domains needing shared entity enrichment | D | AD-02 owns truth; PS-02 API/read-model only. |
| PS-03 Connector/workload control plane | Source registration, collector authentication, approved action connector identity | T for identity, D/O for connector feature | Binds workload/source to tenant; PS-12 supplies crypto lifecycle; domain owns source semantics. |
| PS-04 Event/evidence plane | Event ingestion and evidence-dependent features | D/T as applicable | Owns accepted raw evidence and ingestion handoff; not search projection or case custody. |
| PS-05 Search/analytics projections | Search, hunt, analytics and reporting features | D only for those features | Derived projection; query authorization and tenant filtering required. |
| PS-06 Policy/approval | Sensitive, privacy-restricted or response operations | T for protected operation | Enforces policy/approval decision; does not author domain lifecycle semantics. |
| PS-07 Workflow primitives | Optional reusable assignment/task/reminder feature | D/O by workflow | Generic tasks only; originating domain owns case/finding/action lifecycle. |
| PS-08 Audit/provenance | Protected state changes, sensitive reads/exports and administrative operations | T for required audit actions | Shared append/verification interface; domain supplies semantic event. |
| PS-09 AI/model governance | Optional AI-assisted feature | O | AI is not an authority for authorization, maliciousness confirmation or action execution. |
| PS-10 API/UI/reporting edge | Customer/operator access and reports | T for identity/authorization; D for presentation | Domain owns business result; edge enforces scope and export controls. |
| PS-11 Platform operations/resilience | Deployment, observability, backup/restore and platform DR | T for operator controls; D/O by domain | Platform operations do not own CAP-21 customer continuity. |
| PS-12 Cryptographic/key services | Workload authentication, signing and protected key operations | T for crypto validation/use | Key lifecycle contract; tenant/customer key ownership remains PO decision. |

## 4. Direction, replay and failure rules

1. Domain-to-domain exchange uses owner-mediated versioned events or APIs. Consumers do not write another domain's authoritative tables.
2. Asynchronous handoffs are at-least-once unless an interface explicitly specifies otherwise; each consumer must define idempotency and replay scope.
3. The AD-12/AD-13 relationship is not a runtime dependency cycle: immutable content publication is a control/configuration direction; event evaluation is a data-plane direction; evaluation feedback is asynchronous.
4. Mandatory authorization, approval and audit controls fail closed. Optional AI, external intelligence feeds, notifications and projections may degrade with visible status.
5. Missing/stale domain context must not be substituted for tenant authorization. Security-sensitive access always uses an authenticated tenant context.
6. This matrix is an architecture proposal. It does not assert these interfaces, queues, failure behaviors, or recovery mechanisms exist in runtime code.
