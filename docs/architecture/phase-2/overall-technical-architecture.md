# SENTINEL AI — Overall Technical Architecture Blueprint

**Phase:** 2.1 — Detailed Engineering Architecture
**Status:** Architecture blueprint for independent review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** System-level technical decomposition and interaction model. This document does not reopen PO-12 or PO-15, select an unresolved deployment model, or claim that proposed controls run in the repository.

## 1. Reading this blueprint

Every material statement is classified as one of:

- **Implemented:** present in repository code/configuration. This says nothing by itself about production suitability.
- **Approved design:** required by the frozen architecture authorities, but not necessarily implemented.
- **Proposed design:** a technical direction for review. It requires the relevant ADR/product decision where marked and is not a selected runtime configuration.
- **Unverified:** code or a historical test record exists, but current execution/deployment evidence was not established during this documentation-only phase.

This blueprint was prepared by repository inspection. No tests, migrations, or infrastructure services were run. It introduces no code or technology dependency.

## 2. Architecture overview

SENTINEL AI is currently a **Python modular monolith**: a FastAPI application composes domain and platform routers, which call Python services and repositories in the same process. SQLite is the default database. A PostgreSQL adapter is selectable through explicit environment configuration. The current UI is a separate React/TypeScript/Vite demonstration and does not call the API.

The approved future product is larger than that implementation. Its technical target keeps the approved 20 AD domains and shared PS services as clear ownership/module boundaries. It does not require a separately deployed microservice for every domain. The proposed first deployment shape is a small number of independently operated planes, with domain modules separated in code and APIs/events at ownership boundaries. Split a module into a service only when scale, isolation, availability, team ownership or deployment requirements justify the added distributed-systems cost.

```mermaid
flowchart TB
  subgraph Actors[External actors and systems]
    Analyst[Analysts and tenant administrators]
    Collector[Registered collector / workload]
    IdP[Tenant OIDC identity provider]
    Sources[Customer security sources]
    Vendors[Approved external providers]
  end

  subgraph Edge[Ingress and presentation]
    Browser[React UI — current demo only]
    Gateway[HTTPS ingress / reverse proxy — deployment requirement]
    API[FastAPI application — current modular monolith]
  end

  subgraph Security[Security and identity plane]
    Auth[OIDC principal, tenant context and RBAC]
    Workload[Workload key and source binding]
    Policy[Authorization / approval contracts]
    Crypto[Key lifecycle and verification contract]
  end

  subgraph Control[Control plane]
    Tenant[Tenants, memberships, roles, providers]
    Admin[Connector and workload administration]
    Content[Detection content governance — planned]
    Config[Policy, model and configuration governance]
  end

  subgraph Data[Data plane]
    Ingest[Event acceptance and evidence reference]
    RelDB[(Relational system of record)]
    Outbox[(Transactional outbox)]
    Broker[(Kafka-compatible broker — optional adapter)]
    Detect[Deterministic detection and findings]
    Search[(OpenSearch projection adapter)]
    Object[(Object evidence store — planned)]
  end

  subgraph Domains[Approved domain modules]
    AD12[AD-12 SIEM/SOC + separate Hunting subsystem]
    AD13[AD-13 Detection Engineering / UEBA]
    AD02[AD-02 Asset authority]
    AD15[AD-15 DFIR]
    AD18[AD-18 Response actions]
    Other[Other approved AD domains — planned]
  end

  subgraph AI[Optional intelligence layer]
    AIG[PS-09 AI gateway / provider adapters]
  end

  Analyst --> Browser --> Gateway --> API
  Collector --> Gateway
  IdP -. token issuer .-> API
  Sources --> Collector
  Vendors -. approved enrichment/provider integrations .-> API
  API --> Auth
  API --> Workload
  Auth --> Tenant
  Workload --> Crypto
  API --> Ingest --> RelDB
  Ingest --> Outbox
  Ingest --> Detect --> AD12
  AD13 -. versioned content publication .-> AD12
  AD12 -. asynchronous quality feedback .-> AD13
  Outbox -. proposed async handoff .-> Broker
  Broker -. proposed consumer processing .-> AD12
  AD12 --> Search
  AD02 -. tenant-scoped entity context .-> AD12
  AD12 -. eligible signal .-> AD15
  AD15 -. approved request .-> AD18
  AD18 --> Policy
  API --> AIG
  AD12 -. optional evidence-grounded assistance .-> AIG
  Ingest --> Object
  API --> RelDB
  Other -. owner-mediated contracts .-> AD12
```

**Diagram status:** Solid implementation-specific routes/components are present only where described in §3. Dashed connections and generic deployment nodes are approved requirements or proposed design, not evidence of active wiring. In particular, the broker is not the current API's detection execution path and the UI is not connected to the API.

## 3. Repository implementation baseline

### 3.1 Application and data components

| Component | Repository evidence | Current status and limit |
|---|---|---|
| HTTP application and route composition | [`backend/main.py`](../../../backend/main.py) | **Implemented:** FastAPI app mounts AI, event, detection and finding routers plus tenant, asset and audit routes. API and service code run in one application process. |
| Authentication and authorization | [`backend/identity/auth.py`](../../../backend/identity/auth.py), [`backend/tenants/service.py`](../../../backend/tenants/service.py), migration registry | **Implemented in part:** tenant OIDC provider/JWKS JWT validation, tenant-scoped principal, permission resolution from active grants, role/member administration and auditing. Workload auth is a separate ingestion path. This is not proof of isolation in every external data plane. |
| Relational persistence | [`backend/database/connection.py`](../../../backend/database/connection.py), [`backend/database/postgres.py`](../../../backend/database/postgres.py), [`backend/database/migrations.py`](../../../backend/database/migrations.py) | **Implemented:** SQLite is default; PostgreSQL is explicit opt-in. Current migration registry reaches v10. The v10 grant-based finding trigger is additive. PostgreSQL production selection, pool sizing, deployment credentials and recovery remain deployment decisions. |
| Assets | [`backend/assets/`](../../../backend/assets/) and [`backend/database/asset_repository.py`](../../../backend/database/asset_repository.py) | **Partially implemented:** tenant-scoped asset CRUD/relationships and audit foundations exist. They do not implement the full CAP-02 exposure graph or complete entity-resolution program. |
| Event ingestion and evidence | [`backend/events/api.py`](../../../backend/events/api.py), [`backend/events/service.py`](../../../backend/events/service.py), [`backend/events/storage.py`](../../../backend/events/storage.py) | **Partially implemented:** signed Collector HTTP v1, body validation, tenant-bound workload/source lookup, raw request bytes in relational persistence, normalized event records, idempotency, audit, and event query/replay routes exist. Object/WORM evidence storage and product retention/deletion are absent. |
| Event outbox | [`backend/events/handoff.py`](../../../backend/events/handoff.py), [`docs/event-processing-architecture.md`](../../event-processing-architecture.md) | **Implemented foundation:** transaction-bound outbox and lease/retry/dead-letter repository; explicit local worker path. The API also performs synchronous detection in the acceptance transaction; production processing has not switched to broker-backed asynchronous detection. |
| Broker adapter | [`backend/events/bus.py`](../../../backend/events/bus.py), [`backend/events/kafka_bus.py`](../../../backend/events/kafka_bus.py) | **Implemented optional adapter:** Kafka/Redpanda producer-consumer adapter with explicit construction and optional dependency. It is not started/wired by FastAPI. Consumer retry state defaults to in-memory for injected clients; real clients require a persistent local SQLite retry-state path. Multi-host durable retry state is not supplied by the current adapter. |
| Detection and alert/finding lifecycle | [`backend/detections/`](../../../backend/detections/), [`backend/findings/`](../../../backend/findings/), [`backend/models/finding.py`](../../../backend/models/finding.py) | **Partially implemented:** deterministic rules, event linkage, findings, alerts, transitions, audit and tenant-qualified persistence exist. Full detection content approval/promotion, streaming state/correlation, UEBA and mature SOC operations are not established. |
| Search/index | [`backend/events/storage.py`](../../../backend/events/storage.py) | **Implemented adapter, wiring incomplete:** an OpenSearch event projection adapter exists and can be constructed with an injected client or optional package. Search is a derived projection, never the authority for raw evidence. The API ingestion-to-indexing lifecycle and operational rebuild/reconciliation are not a complete deployed service. |
| AI gateway | [`backend/ai/`](../../../backend/ai/) | **Implemented optional foundation:** authenticated bounded analysis endpoint, configured provider/model allowlists, strict response contract and evidence references. No model route is enabled by default; no tools/action path is exposed. AI cannot replace deterministic detection or authorize response. |
| Audit | [`backend/audit/service.py`](../../../backend/audit/service.py), [`backend/events/audit.py`](../../../backend/events/audit.py) | **Partially implemented:** application/identity/event/finding audit records and append-only protections exist in current schema paths. Independent WORM anchoring and complete centralized audit/log lifecycle are not established. |
| Browser client | [`frontend/src/App.tsx`](../../../frontend/src/App.tsx), [`frontend/src/data/sampleData.ts`](../../../frontend/src/data/sampleData.ts), [`frontend/README.md`](../../../frontend/README.md) | **Demonstration only:** React, TypeScript and Vite pages use labelled sample data; no backend API, authentication flow, live tenant telemetry or operational action is connected. |
| Proprietary AI research | [`proprietary_ai/ARCHITECTURE.md`](../../../proprietary_ai/ARCHITECTURE.md) | **Experimental/design material:** not part of the mandatory event/security path; no production model-serving plane is established. |

### 3.2 Runtime request path today

1. Human API requests enter FastAPI and use the tenant OIDC principal/permission dependencies. The router checks the URL tenant against the authenticated principal; service/repository functions then use tenant-scoped queries for their records.
2. A collector posts to `POST /api/v1/tenants/{tenant_id}/events`. Workload credentials are Ed25519 keys registered against a tenant, workload, source and source instance. V1 bytes and signing rules are frozen in [`docs/contracts/collector-http-v1.md`](../../contracts/collector-http-v1.md).
3. For a new valid event, the service persists raw evidence bytes, raw and normalized event rows, acceptance audit and outbox snapshot. Detection is invoked synchronously within the acceptance transaction. A handled detection failure may roll back its savepoint and leave an accepted event with a `skipped_on_error` detection result; outer persistence failures roll back the acceptance transaction.
4. Finding/alert writes and their audit/link records are persisted through relational repositories. A local outbox worker can separately lease committed rows, but it is opt-in and is not the API's active detection path.
5. OpenSearch and Kafka adapters exist, but current ingestion is not automatically publishing/indexing through them as a complete asynchronous pipeline. Do not infer end-to-end recovery from the adapter classes or historical integration-test records.

### 3.3 Technology inventory

| Concern | Existing technology | Blueprint treatment |
|---|---|---|
| API/backend | Python; FastAPI; Pydantic 2; Uvicorn | Existing implementation; retain unless a reviewed ADR justifies change. |
| Human authentication | Tenant-configured OIDC/JWKS and PyJWT crypto support | Existing implementation; provider onboarding and service-to-service identity remain incomplete for the target system. |
| Workload authentication | Ed25519 Collector HTTP v1; raw request-body digest in signed message | Implemented compatibility contract. Cryptographic policy allows v1 compatibility; HTTP v2/PQ profile is candidate, not operational. |
| Persistence | SQLite default; opt-in PostgreSQL adapter using psycopg | Existing choices, not a selected production topology. SQLite stays appropriate for local/dev; PostgreSQL is a candidate transactional multi-instance system of record subject to PO/ADR decisions. |
| Event handoff | Transactional relational outbox; local leased worker; optional `confluent-kafka` adapter | Foundations exist. Broker selection, publishing topology and operational consumer group model remain open. |
| Search | OpenSearch projection adapter | Existing adapter. Search remains non-authoritative. Index strategy, ACL model, retention and restore are open. |
| Raw evidence | Raw bytes in relational `raw_event_payloads` table | Current development/pilot implementation only. Object storage, WORM, retention, deletion and legal hold are undecided. |
| Frontend | React 19, TypeScript, Vite | Existing demo; authentication/API integration and production hosting are not implemented. |
| AI provider | Optional configured gateway/provider adapter | Existing foundation; exact approved use cases, providers, data classes, hosting and evaluation requirements remain open. |
| Deployment | No repository Docker Compose/Kubernetes/IaC baseline found in inspected file inventory | Not established. Historical local service validation is evidence of a past test run, not a deployment design or current service availability. |

## 4. Frozen logical-to-technical mapping

The 20 AD rows below are the approved ownership map. “Implemented status” summarizes the repository traceability and inspected modules; it is not a test result. No domain is removed or merged. Shared PS/XC/OP services are not added to the 20-domain count.

| Approved domain | Primary technical responsibility/interface | Current implementation status |
|---|---|---|
| AD-01 GRC (CAP-01; STR-01) | Versioned controls, applicability, assessment and assurance evidence | Designed, not implemented. |
| AD-02 Asset and Exposure (CAP-02) | Authoritative tenant-local asset/entity assertions and resolution; exposure context API | Partial asset foundation; full exposure graph/entity lifecycle is not established. |
| AD-03 Customer Security Architecture and Assurance (CAP-03) | Customer-facing patterns, threat models, customer review and assurance records | Designed, not implemented. Separate from internal IPSA/XC-03. |
| AD-04 Vulnerability and Patch (CAP-04) | Scanner/SBOM intake, prioritization, remediation and verification | Designed, not implemented; finding primitives are not vulnerability lifecycle. |
| AD-05 Identity and Access Security (CAP-05) | Customer identity posture and risk; consumes PS-01 platform authorization | Partial identity foundation; complete customer identity security domain is not established. |
| AD-06 Endpoint Security (CAP-06) | Endpoint telemetry, posture, investigation and authorized controls | Designed, not implemented. |
| AD-07 Network Security (CAP-07) | Network source integration, topology and posture | Designed, not implemented. |
| AD-08 Cloud and Infrastructure Security (CAP-08) | Cloud account/workload posture and risk | Designed, not implemented. |
| AD-09 Application/API/DevSecOps (CAP-09) | Pipeline, artifact and software/API risk lifecycle | Designed, not implemented. |
| AD-10 Email and Web Security (CAP-10) | Email/web ingestion, phishing/content investigation and coordinated remediation | Designed, not implemented. |
| AD-11 Data Security and Privacy (CAP-11) | Classification, privacy controls, exposure and data lifecycle | Designed, not implemented. |
| AD-12 SIEM, Security Operations and Threat Hunting (CAP-12 + CAP-14 separate subsystems; STR-03 runtime and STR-04 under CAP-12) | CAP-12 source/event normalization, SIEM/SOC/alerts; separately owned CAP-14 hunt hypotheses/workspace | Partial ingestion, deterministic detection, findings/alerts and event-query substrate. Full SIEM operations and hunting product are not established. |
| AD-13 Detection Engineering and UEBA (CAP-13; STR-02; STR-03 content) | Detection content authoring/test/promotion, UEBA feature/baseline governance | Deterministic rules foundation exists; content governance, stateful correlation and UEBA are not established. |
| AD-14 Threat Intelligence (CAP-15) | Source/licence/confidence/indicator lifecycle and enrichment contract | Designed, not implemented. |
| AD-15 DFIR (CAP-16) | Incident/case lifecycle, forensic evidence and custody | Designed, not implemented; audit/evidence primitives do not constitute DFIR. |
| AD-16 Malware Research and Analysis (CAP-17) | Isolated artifact analysis and reviewed outputs | Designed, not implemented; no analysis sandbox established. |
| AD-17 Fraud, Insider Threat and Security Abuse (CAP-18) | Purpose-limited sensitive signals and human-led adjudication | Designed, not implemented; privacy decision gates remain. |
| AD-18 Security Orchestration and Automated Response (CAP-19) | Approved playbooks/actions, execution and reconciliation | Designed, not implemented; no SOAR/action execution service. |
| AD-19 OT/IoT/Critical Infrastructure (CAP-20) | Passive discovery, safety-aware monitoring and coordination | Designed, not implemented. |
| AD-20 Business Continuity and Cyber Resilience (CAP-21) | Customer dependency/recovery plans, exercises and learning | Designed, not implemented; platform backup/DR is separate PS-11 responsibility. |

### 4.1 Shared platform services and controls

| Approved service/control | Technical role and current state |
|---|---|
| PS-01 Identity and authorization | Python OIDC principal, tenant membership, active role-grant permission checks and API dependencies are present. Cross-system service identity/authorization and complete tenant-isolation proof are not. |
| PS-02 Asset/entity context | Asset repository/API foundation exists; AD-02 remains the only source of entity truth. Shared resolution service is incomplete. |
| PS-03 Connector/workload control plane | Tenant-bound workload/key/source models and Collector v1 exist. General connector catalog, lifecycle, health service and credential federation are incomplete. |
| PS-04 Event/evidence plane | Event acceptance, raw relational bytes, canonical event and transactional outbox foundations exist. Durable object evidence lifecycle and a fully asynchronous production handoff do not. |
| PS-05 Search/analytics projection | OpenSearch adapter exists; projection lifecycle, dedicated authorization, reconciliation/rebuild operations and product analytics are incomplete. |
| PS-06 Policy/approval enforcement | Permission gates and specific checks exist; generic approval workflow and response-action policy service are not established. |
| PS-07 Generic workflow primitives | No general task/assignment/reminder service established. |
| PS-08 Audit/provenance | Relational audit services and trigger protections are implemented in parts; independent external anchoring, centralized log operations and complete lifecycle are not. |
| PS-09 AI/model governance | Optional bounded gateway and model/provider configuration exist; model governance and AI-independent product behavior at product scale need additional verification. |
| PS-10 API/UI/reporting edge | FastAPI endpoints exist. Frontend is demo-only; production auth/API wiring, reporting and export controls are incomplete. |
| PS-11 Platform operations/resilience | Health routes and runtime settings exist; infrastructure-as-code, observability/SLO ownership, tested backup/restore and DR operations are not established. |
| PS-12 Cryptographic/key services | Ed25519 key lookup/signature validation and key provisioning foundations exist. A general KMS/HSM-backed key service and candidate PQ profile do not. |
| XC-01–XC-07 | Approved cross-cutting requirements: tenant isolation; privacy/human impact; separate internal product security (IPSA); cryptographic policy; AI grounding; OT safety; audit/separation of duties. Requirements do not establish operational implementation. |
| L1-O operations | Approved deployment/operations capability map. No selected deployment mode, IaC stack, region, runtime topology or customer support model has been established. |

## 5. Technical planes and service boundaries

### 5.1 Control plane

**Purpose:** provision tenants, identities, workload/source bindings, roles, permissions, policies, detector content and deployment configuration. Control-plane changes can alter what data is accepted or what action is permitted and therefore require elevated authorization, audit and change provenance.

**Today:** some tenant, provider, member, role-grant, workload and detection API/storage functions exist inside the same FastAPI process and relational database as data-plane services. There is no separate control-plane deployment or operator plane established.

**Approved target:** keep administration interfaces and their authorization contracts logically distinct from high-volume telemetry processing. Store configuration with immutable/versioned identity where it affects replay or authorization. Enforce actor, tenant, scope and approval checks at the owning service; do not trust tenant IDs supplied by event bodies.

**Proposed deployment boundary:** separate ingress/routes and worker credentials first; deploy dedicated control-plane processes only if selected tenancy, scale or availability requirements justify it. PO-02/03 and ADR-001/004 remain relevant; this document does not choose shared versus dedicated tenancy.

### 5.2 Data plane

**Purpose:** accept collector/customer data, preserve provenance, normalize it, evaluate pinned rules, persist findings/alerts, deliver owner-mediated contracts and serve authorized investigations.

**Current synchronous path:** collector HTTPS → workload/key/source validation → tenant and replay/idempotency checks → transaction with raw evidence, raw/normalized event, audit and outbox → deterministic detection in the request transaction → finding/alert/transition/audit persistence → commit/202. Search and Kafka are not assumed in this path.

**Target asynchronous path (proposed):** authenticated ingestion writes durable evidence reference + canonical event + audit + outbox in one database transaction. A publisher claims/leases outbox entries and publishes at least once to an approved broker. Consumers validate schema, tenant/source binding and idempotency before committing their own result/receipt. Detection content is pinned by immutable version. Findings/alerts and audit are owner-written; projections/indexes are rebuildable. Failed work is retried with bounded backpressure and observable quarantine/DLQ. An acknowledgment means durable acceptance only at the documented boundary; it must not imply detection, indexing or downstream response completion.

This target requires ADR-005/009/015 and operational decisions. It is not enabled by the presence of `KafkaEventBus`.

### 5.3 Security and identity plane

Human identities are established through tenant-configured OIDC providers. Workload identities are separately provisioned and bound to tenant/source. Authorization is tenant/resource/action scoped; authentication alone is not authorization. Each future service-to-service hop must carry verifiable workload identity and enough tenant/resource context for the receiving owner to reauthorize. Broker ACLs, index roles, object policies, KMS roles, operator access and backup authorization are separate enforcement points, not inherited from API route checks.

**Approved requirements:** fail closed when required principal, tenant, permission, approval or audit context is missing; protect tenant context against caller substitution; keep CAP-05 customer identity analytics separate from PS-01 SENTINEL access control; keep AD-03 customer assurance separate from XC-03 internal IPSA records and workflows.

**Current limit:** relational/API-layer scoping exists in parts. The repository does not establish all external data-plane controls, per-tenant keys, operator boundary, regional residency or complete adversarial tests.

### 5.4 AI intelligence layer

PS-09 is an optional consumer-facing intelligence service. It may summarize or classify supplied, authorized evidence under explicit tenant/model policy. It is not in the event acceptance or deterministic detection critical path, does not own evidence, does not decide access, does not independently confirm maliciousness and cannot execute response. Model input is untrusted; outputs are advisory and must preserve evidence references, uncertainty and human disposition.

The existing gateway is implemented as a bounded optional API foundation. No default model route is configured. Integration with detection or analyst UI, tenant data retrieval, deployment isolation, provider approval, evaluation, and model provenance are not established. Core ingestion/detection must continue when AI is unavailable or disabled.

### 5.5 Frontend and user interfaces

**Today:** the Vite application is a standalone demonstration using sample data, without backend calls or authentication. The usable API interface is currently HTTP endpoints and test/collector clients.

**Target:** browser traffic goes through a TLS-terminating ingress to authenticated tenant-scoped APIs. Use OIDC bearer tokens for human access; the API derives tenant identity from validated principal context and verifies route scope. Do not put workload private keys in browser code. Keep privileged administration, customer assurance, IPSA internal governance, and security operations experiences distinct by permission and data boundary. Any SPA token storage/session strategy, CSRF model, CSP, export control and frontend/API origin policy require a security design before integration.

### 5.6 External integrations

| Integration | Current state | Technical boundary |
|---|---|---|
| Tenant identity providers | OIDC/JWKS provider configuration and JWT validation implemented | External issuer is trusted only through tenant-approved configuration; provider setup is audited. |
| Collectors/workloads | Collector HTTP v1 implemented; event contract frozen | Tenant/source binding and key lifecycle are server-owned. HTTP v2/PQ is a candidate only. |
| Customer security sources | No broad production connector catalog established | Each adapter must use PS-03 registration, least privilege, versioned source mapping, bounded retries and tenant provenance. |
| Kafka-compatible broker | Optional Kafka/Redpanda adapter exists | Not automatically connected to API/outbox; broker ACLs, production config and durable cross-host retry state remain required. |
| OpenSearch | Search projection adapter exists | Non-authoritative; tenant query authorization, snapshots, rebuild and reconcile operations need independent design/verification. |
| Object storage / WORM | No system implementation established | Required for large/long-retention evidence only after PO-06/07 and ADR-008/011/012 decisions. |
| AI providers | Configurable optional provider adapter; no default route | Operator allowlist, tenant model approval, secret injection, data policy and evaluation required; no fallback is assumed. |
| SOAR/EDR/cloud/network vendors | Not implemented as general integrations | AD-18 owns approved action semantics; integration credentials and action reconciliation are distinct contracts. |

## 6. Service interaction and dependency model

### 6.1 Interaction rules

1. **In-process calls now:** current routers call Python services/repositories directly. This is the simplest deployment boundary and should remain until an ADR and measured need justify a network hop.
2. **Synchronous APIs:** use for request/response control-plane operations and bounded reads. Every call carries authenticated actor/service identity, tenant scope, request/correlation ID and versioned contract. A consumer authorizes access to its own resource.
3. **Asynchronous domain events:** use for durable fan-out, expensive detection, indexing, notifications and cross-domain lifecycle notifications. The producer commits authoritative state plus outbox row atomically. Delivery is at least once; consumer effects are idempotent. Consumer lag and poison records are visible; no silent data drop.
4. **Configuration/content distribution:** AD-13 publishes reviewed immutable content artifacts; AD-12 pins exact versions for evaluation. Evaluation results feed back asynchronously to AD-13. This separates control-plane publication from data-plane execution and avoids a synchronous cycle.
5. **Projections:** PS-05 projections are derived from authoritative records and can be rebuilt. Search availability cannot decide whether evidence exists or an event was accepted.
6. **Actions:** a detection or AI output is only a request/signal. The owning domain and PS-06 policy/approval contract authorize; AD-18 executes and reconciles actual external outcome; PS-08 records the audit trail.
7. **Schema evolution:** version each event/API contract; additive compatible changes first, consumer support before producer emission, explicit deprecation window and replay compatibility. Do not silently reinterpret historical payloads.

### 6.2 Main data flows

| Flow | Current implementation | Approved/target design |
|---|---|---|
| Human administration | Browser demo is disconnected; API endpoints authenticate OIDC principals and enforce permissions | Authenticated UI to control-plane API; changes audited; operator/customer identities separated. |
| Collector ingestion | HTTP v1 → relational transaction → synchronous deterministic detection → response 202 | Preserve HTTP v1 compatibility; future versioned async acceptance may publish through transactional outbox after separate contract approval. |
| Detection content | Deterministic rule code exists; full content registry/promotion is absent | AD-13 author/review/test/promote immutable content; AD-12 pin and evaluate by version; return quality feedback asynchronously. |
| Finding/alert/case | Findings/alerts and lifecycle foundations exist; no full DFIR case service | Finding, alert and case remain distinct, linked objects; AD-15 alone owns case lifecycle; lifecycle changes append audit/history. |
| Evidence and query | Raw request bytes in relational storage; OpenSearch adapter exists | Relational metadata + selected object evidence authority; search/index is rebuildable projection; retention/legal hold/delete reconciled. |
| Response | No general SOAR runtime; permissions/approval foundations only | Request → policy/human approval → allowlisted execution → reconciliation → audit. No autonomous AI action. |
| AI assistance | Optional bounded gateway; no default model route | Explicitly approved, tenant-scoped evidence context; fail independently from core path; untrusted advisory output only. |
| Recovery/replay | Event read/replay and outbox primitives exist; full distributed reconciliation unverified | Replay preserves stable identities/version references; consumer receipts prevent duplicate effects; recovery is tenant-scoped and audited. |

### 6.3 Dependency direction

- All data-plane work depends on PS-01 authentication/authorization and the owner-scoped persistence boundary.
- Collectors enter through PS-03 identity/source binding and PS-04 event/evidence acceptance.
- AD-12 consumes normalized/versioned events and pinned AD-13 content; AD-13 receives asynchronous evaluation facts.
- AD-02 supplies authoritative entity context; consumers cannot write entity truth.
- AD-14 intelligence may enrich a feature but cannot assert attribution by itself.
- AD-16 emits only reviewed outputs across its isolated analysis boundary.
- AD-15 receives eligible signals and owns case/incident state; AD-18 owns action execution/reconciliation after PS-06 authorization.
- PS-05 consumes committed records as a projection; PS-08 receives audit facts for protected mutations; neither becomes the business source of truth.
- PS-11 platform DR is distinct from AD-20 customer continuity planning.

## 7. Data architecture and ownership

| Data class | Authority/owner | Current persistence | Target design constraints |
|---|---|---|---|
| Tenant, provider, membership, role grants | PS-01 | Relational database | Tenant-qualified constraints, active grant evaluation, audited privileged changes, isolated recovery. |
| Workload, source and key metadata | PS-03/PS-12 | Relational database | Tenant and source binding; rotation/revocation state; no private keys in logs or event rows. |
| Assets/entity assertions | AD-02; PS-02 read/context contract | Relational asset tables | AD-02 sole entity truth; corrections and merge/split provenance; tenant scope throughout. |
| Raw request evidence | PS-04 under PO-06 lifecycle | Current raw bytes in relational `raw_event_payloads` | Target separate evidence authority and metadata reference; encryption, integrity, retention, legal hold, deletion and restore policy undecided. |
| Normalized events and detections | AD-12/AD-13 responsibilities | Relational event, detection, finding/alert data | Version source parser/content; immutable provenance; tenant idempotency; replay-safe processing. |
| Findings, alerts, cases and actions | Respective owning domain | Findings/alerts partly relational; case/action runtime absent | Separate lifecycle and transition ownership; explicit typed links; auditable authorized transitions. |
| Search/index documents | PS-05 projection | OpenSearch adapter/model | Derived only, tenant-authorized, rebuildable, retention reconciled with authority. |
| Audit/provenance | PS-08 | Relational audit tables/services | Append-only application contracts plus independent tamper-evident anchoring and separate administration. |
| AI prompts/responses | PS-09 under approved policy | Gateway does not persist request prompt/evidence; audit metadata only per backend docs | Data class, retention, model provenance and per-tenant policy must be decided before broader use. |
| Backup and recovery copies | PS-11 with each data owner | No complete product-wide backup/restore system verified | Separate keys/admin, restore quarantine, cross-tenant verification and deletion/hold reconciliation. |

Physical database separation, object stores, topic layout, indexes, KMS/HSM, regional cells, and retention periods are mechanisms to decide, not guarantees currently implemented. Relational FK/trigger protections do not replace tenant authorization at API, service, broker, search, object, backup and operator layers.

## 8. Trust boundaries and minimum security controls

| Boundary | Threat/control objective | Current evidence vs gap |
|---|---|---|
| Internet/collector to ingress | TLS, request limits, signed workload identity, nonce/time/idempotency, abuse controls | Collector v1 request verification and bounded body handling exist. Production TLS termination, WAF/rate limiting, certificate operations and edge config are unverified. |
| Browser to API | User authentication, CSRF/session policy, tenant scope, XSS/CSP, safe export | OIDC-secured API exists; browser is not integrated. Frontend session/security architecture is unimplemented. |
| API module to database | Least-privilege service path, parameterization, tenant-scoped repository access, transaction/audit integrity | Tenant-qualified queries and DB constraints exist in parts; no separate per-domain DB credentials or comprehensive bypass proof. |
| API/outbox to broker | Workload identity, tenant-bound message, ACL, schema validation, replay and DLQ controls | Kafka adapter and message tenant fields exist; runtime wiring, broker ACLs, production credentials and cross-host retry store are not established. |
| Consumer to domain state | Consumer identity, tenant/source revalidation, idempotent receipt, exactly scoped writes | Architecture contract only for broker consumers; active production consumer path not established. |
| Application to search | Tenant-authorized indexing/query, non-authoritative projection, restricted snapshots/admin | OpenSearch adapter includes tenant document/query filters; cluster roles, snapshot controls and complete projection integration are not verified. |
| Application to evidence/object storage | Tenant-bound object identity, authorization per operation, encryption and lifecycle | Current relational raw evidence; object evidence service absent. |
| Application to key service | Key purpose/tenant/profile binding, restricted use, rotation/revocation and audit | Ed25519 verification/provisioning foundation; general KMS service and key separation model open. |
| Domain to AI provider | Approved data egress, tenant/model allowlist, prompt injection containment, bounded/untrusted result | AI gateway has explicit route allowlist and strict output checks; model routes disabled by default; production data policy/hosting unresolved. |
| Malware analysis zone | Contain samples, network egress and execution; reviewed output only crosses boundary | AD-16 isolation is approved design; no sandbox implementation exists. |
| Operator/admin to control plane | Separate principal, JIT/approval, scoped tenant, audited access and break-glass | Some admin APIs and audits exist; complete support/operator design and exercises absent. |
| Backup/region boundary | Separate restore authority, key access, residency and tenant-safe recovery | Requirements documented; no complete runtime/operational proof. |

Trust boundaries are requirements. The specific identity propagation, transport, network segmentation, key custodian, tenancy model and deployment topology remain subject to ADR/PO choices and verification evidence.

## 9. Deployment overview

### 9.1 Current development topology

- One FastAPI process exposes API routes.
- SQLite file persistence is the default; a selectable PostgreSQL connection backend exists.
- Optional Kafka/Redpanda and OpenSearch adapters can be constructed separately; neither is implied to run with the API.
- The front-end Vite server/build is independent and uses demonstration data only.
- The repository inventory inspected for this blueprint did not contain a checked-in Compose, Kubernetes, Terraform or equivalent production deployment definition. Historical validation notes describe past local service tests, not current running services.

### 9.2 Proposed logical production topology (not selected)

```mermaid
flowchart LR
  Internet[Collectors / users] --> Edge[TLS ingress / rate controls]
  Edge --> Web[Static frontend hosting]
  Edge --> API[Stateless API replicas]
  API --> DB[(Transactional relational store)]
  API --> Evidence[(Evidence object service)]
  DB --> Pub[Outbox publisher workers]
  Pub --> Broker[(Approved Kafka-compatible broker)]
  Broker --> Workers[Detection / enrichment consumers]
  Workers --> DB
  Workers --> Search[(Search projection)]
  API --> Search
  API --> KMS[Key management]
  Workers --> KMS
  API --> Audit[(Audit sink / external anchor)]
  Workers --> Audit
  Ops[Observability and admin plane] --> Edge
  Ops --> API
  Ops --> DB
  Ops --> Broker
```

This is a **proposed topology**, not an approved vendor/region/deployment choice. PostgreSQL is a reasonable candidate for a multi-replica transactional system because the code has an adapter and the repository records isolated PostgreSQL integration verification; the active app still defaults to SQLite, and this document does not authorize switching it. Kafka-compatible brokers/OpenSearch exist as optional adapters; selection, HA, credentials, ACLs, data retention and operational responsibility remain open. Object storage/KMS/audit anchoring are architectural requirements or candidates without implementations.

**Proposed placement:** put public ingress and browser static assets in an edge zone; API/control plane in a private application zone; database, broker, search, key provider and object evidence in restricted data zones; processing workers in private worker zones; administration and recovery access in a separately authenticated operations zone. Use network policy as defense in depth, never as a substitute for tenant/resource authorization. A customer-hosted or disconnected topology requires a separate qualified profile and update/recovery design.

### 9.3 Availability and scaling rules

No availability, EPS, latency, retention, RPO or RTO claim is approved. Before committing these values, measure representative source rates, burst shape, tenant count, query mix, evidence size/retention, detection cost and replay load. Scale API and stateless workers independently only after database pool limits, broker partitioning, per-tenant quotas, backpressure, idempotency, index rebuild and noisy-neighbor behavior are defined. Multi-region active-active is not assumed.

## 10. Technology decisions and open approval gates

### 10.1 Existing choices retained for the design baseline

- Python/FastAPI and React/TypeScript/Vite remain the existing implementation technologies; no rewrite is proposed.
- SQLite remains local/default behavior; PostgreSQL remains explicit opt-in. Migration v10 is current in repository code. Do not claim that final hierarchy approval selected PostgreSQL as production DB.
- Collector HTTP v1 Ed25519 remains frozen compatibility behavior. Cryptographic policy's HTTP v2/PQ profile remains candidate; no Rust or PQ implementation is present.
- Kafka-compatible adapter and OpenSearch adapter remain optional existing integrations; no broker or search vendor is mandated by this blueprint.
- AI remains optional and advisory only under the approved architecture boundaries.

### 10.2 Decisions required before detailed deployment/feature designs

| Decision | Gate and owner evidence needed |
|---|---|
| PO-01 first funded customer outcome and sequencing | Product owner: measurable user workflow, initial scope, delivery order and acceptance target. Required before Phase 2.2 vertical-slice implementation planning. |
| PO-02/03 deployment and tenant/MSP model | Product owner/security: tenant count/size, cross-tenant workflows, support model, threat boundary and cost. Required before tenant/control-plane topology and cross-tenant features. |
| PO-04 deployment/connectivity modes | Product owner/platform: SaaS/customer-hosted/offline needs and who operates each. Required before packaging and mode-specific architecture. |
| PO-05 data classification/residency | Product owner/legal/security: data classes, jurisdictions, processing/replication and support access. Required before production data onboarding and region choices. |
| PO-06 evidence authority, retention, deletion and legal hold | Product owner/legal/DFIR: evidence classes, custody, hold/export authority and deletion proof. Required before production evidence/forensic use. |
| PO-07 encryption/key ownership | Product owner/security: service-managed vs tenant/customer keys and recovery. Required before high-sensitivity production storage. |
| PO-08 AI autonomy/provider/data policy | Product owner/security/privacy: permitted use, data, provider and approval boundary. No response-action autonomy without separate case. |
| PO-09 integration portfolio | Product owner/domain owners: source list, licensing, credential and support ownership. Required before connector commitments. |
| PO-10 metering/quotas/noisy neighbor | Product/commercial/platform: billable units, safety quotas and attribution. Required before production limits/commercial promises. |
| PO-11 SLO, recovery and support | Product owner/SRE: availability, ingest loss/latency, RPO/RTO, support hours and escalation. Required before production commitments. |
| PO-13 detailed lifecycle relationships | Domain owners/product owner: finding/alert/case/action semantics beyond current foundational contract. Required before full case/action workflow. |
| PO-14 privacy/high-impact monitoring | Product owner/privacy/legal: allowed workforce/fraud use, purpose, review, correction, appeal and retention. Required before sensitive collection/UEBA use. |
| IPSA appointment and procedure | Product/security leadership: accountable role holder, reporting line, incident/disclosure process and separate access/audit. Required before claiming internal product-security governance is operating. |
| ADR-005/006/007/009/010/015 | Architecture/domain owners: canonical external schema mapping, entity resolution, lifecycle compatibility, broker/stream semantics, search workload, ordering/replay/state recovery. Required before corresponding production implementations. |
| ADR-008/011/012/016/017 | Security/platform/product: evidence, object storage, key lifecycle, recovery, telemetry/SLO and operational controls. Required before production data plane. |
| ADR-013/014/018 | Legal/domain/privacy/AI owners: GRC content licensing, UEBA governance and AI provider/model boundaries. Required before those capabilities operate beyond their current foundation. |

PO-12 and PO-15 are **closed and are not reopened here**. If implementation evidence or new requirements later imply a change to the frozen 20-domain ownership map or CAP/STR identities, use the architecture change-control procedure in [`final-architecture-approval.md`](../final-architecture-approval.md); do not silently revise this target.

## 11. Principal risks and constraints

1. **Synchronous detection in acceptance path:** detection work and failure behavior are coupled to ingestion latency/transaction. Moving to asynchronous processing must preserve durable acceptance, replay, duplicate behavior and failure visibility.
2. **No complete deployment topology:** no IaC/Compose baseline, selected tenancy mode, regions, service identities, secrets system or production operating model was found. Security boundaries are design requirements, not deployed controls.
3. **Evidence lifecycle gap:** raw request bytes currently live in relational storage; object/WORM authority, encryption, residency, retention, deletion/legal hold and independent anchor are not implemented.
4. **Distributed tenant isolation gap:** API/database scoping does not prove broker ACL, consumer, OpenSearch role/snapshot, object, backup, logs, KMS, operator or regional isolation.
5. **Optional adapters can be mistaken for production wiring:** Kafka and OpenSearch classes do not mean the application routes every event through them, that they are running, or that replay/reconciliation has been operationally tested.
6. **Frontend disconnected:** sample UI cannot yet demonstrate real authorization, tenant context, safe browser session handling, accessibility or operational workflows.
7. **Domain portfolio breadth:** most approved domains have no runtime. Shared primitives must not be treated as delivered end-to-end product capability.
8. **Content/version governance:** rule execution exists, but governed detector authoring, approval, rollout, pinning and compatibility/replay lifecycle remain incomplete.
9. **Cryptographic evolution:** Ed25519 v1 is compatibility-only under approved security policy; candidate V2/PQ and verification receipts are design work and not implemented. Preserve v1 exactly until a versioned transition is approved and verified.
10. **Capacity and recovery unknowns:** throughput, data growth, replay bounds, quotas, restore time and regional failure impacts have not been measured for a selected deployment.
11. **Internal product security not operational:** PO-15 defines separate accountability but IPSA has no appointed operator/process established by repository evidence.
12. **Historical evidence is not current verification:** previous test reports are documented claims from earlier runs. This blueprint did not rerun or independently reproduce them.

## 12. Next engineering design tasks (Phase 2.2 candidates)

1. **Choose the first vertical slice:** close PO-01 and identify one customer role, tenant, event source, detection, investigation outcome and measurable success condition. Do not broaden scope to all domains.
2. **Define runtime/deployment profile:** resolve PO-02/04/05/07/11 sufficiently for a development/pilot boundary; specify API, worker, database, broker, search, evidence and operator zones. Record dev/test/prod differences.
3. **Resolve data and identity contracts:** complete ADR-003/004/005/006 with workload identity, service identity, tenant context, canonical event mapping, entity provenance, schemas, authorization and revocation semantics.
4. **Design acceptance-to-processing state machine:** synchronous vs asynchronous boundary, transaction/outbox publisher, consumer receipt, lease, retry/backpressure, poison event/DLQ, at-least-once delivery, deduplication, replay and correction/retraction behavior.
5. **Design evidence and audit lifecycle:** resolve PO-06/07 and ADR-008/011/012; evidence object metadata, integrity, retention/legal hold/delete, restore, external anchoring, key lifecycle and operator separation.
6. **Design detection operations:** immutable content artifacts, review/promotion, per-event rule version, deterministic replay, event-time/late-data semantics, alert/findings lifecycle, analyst audit and bounded search.
7. **Design frontend identity and workflows:** authenticated browser integration, session/token handling, tenant switching rules, customer/admin/IPSA separation, API error semantics and accessible interaction.
8. **Design operational controls:** threat model, secrets, TLS edge, rate/backpressure limits, telemetry redaction, service ownership, SLOs, backup/restore, incident response, upgrades and rollback.
9. **Create an evidence matrix and verification plan:** distinguish contract tests, isolated backend integration, real service tests, adversarial tenant tests, failure injection, load tests and operational recovery drills. Do not count a test definition as execution evidence.
10. **Review proposed service extraction:** retain modular monolith by default; make an ADR-backed split only where a measurable scaling/isolation/availability/team boundary requires it.

## 13. References and authority

- [Final Architecture Approval — Baseline v1.0](../final-architecture-approval.md)
- [Approved L0–L4 hierarchy](../revised-product-hierarchy-candidate.md)
- [Canonical capability registry](../canonical-capability-registry.md)
- [Approved capability traceability](../revised-capability-traceability.md)
- [Approved domain dependency matrix](../revised-domain-dependency-matrix.md)
- [Architecture blocker closure and tenant-isolation requirements](../architecture-blocker-closure.md)
- [Master hierarchy reconciliation](../master-hierarchy-reconciliation.md)
- [Collector HTTP v1 contract](../../contracts/collector-http-v1.md)
- [Cryptographic security policy](../cryptographic-security-policy.md)
- [Event processing architecture](../../event-processing-architecture.md)
- [PostgreSQL compatibility audit](../../postgresql-compatibility.md)
- [Phase 3.4 architecture decision backlog](../../phase-3.4-architecture-decision-backlog.md)
- [`backend/main.py`](../../../backend/main.py), [`backend/database/migrations.py`](../../../backend/database/migrations.py), [`backend/events/service.py`](../../../backend/events/service.py), [`backend/events/kafka_bus.py`](../../../backend/events/kafka_bus.py), [`backend/events/storage.py`](../../../backend/events/storage.py), [`backend/ai/`](../../../backend/ai/), [`frontend/README.md`](../../../frontend/README.md)
