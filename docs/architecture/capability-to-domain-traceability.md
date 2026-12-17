# Capability-to-Domain Traceability — Candidate

**Status:** Candidate mapping for review; not approved or frozen.

> **SUPERSEDED — historical traceability candidate only.** Use [revised-capability-traceability.md](revised-capability-traceability.md) and [canonical-capability-registry.md](canonical-capability-registry.md) for current capability destinations. This file remains preserved and is not the active CAP/STR ownership map.

**Scope authority:** [Master Cybersecurity Capability Blueprint v1.0](../master-cybersecurity-capability-blueprint.md).

**Implementation evidence:** [Phase 0 discovery](master-product-discovery.md). Test files are evidence of test coverage only; no tests were executed for this mapping.

## 1. CAP-01–CAP-21 destination map

| Source ID | Blueprint capability | Candidate destination | Owned responsibility / mapped L2 | Current implementation evidence and boundary |
|---|---|---|---|---|
| CAP-01 | Governance, Risk and Compliance | DOM-01 | Risk/policy governance; compliance assessment/reporting | Designed, not implemented as runtime. Scope in blueprint and Phase 3.3; no GRC service/test found. |
| CAP-02 | Asset and Exposure Management | DOM-02 | Inventory/reconciliation; entity context/exposure | Partial asset CRUD/relationships in `backend/assets/`, `backend/main.py`; `tests/test_api_security.py`. No discovery/exposure graph. |
| CAP-03 | Security Architecture and Engineering | Cross-cutting capability **XSEC-01**, consumed by all domains and PS-11 | Secure patterns; threat models/reviews; engineering exceptions | Designed in blueprint/Phase 3.3 only; no product service found. Candidate excludes it from customer-facing L1 pending owner decision. |
| CAP-04 | Vulnerability and Patch Management | DOM-03 | Vulnerability intake/identity; remediation/verification | Designed, not implemented as a domain service. Finding primitives exist but are not vulnerability lifecycle. |
| CAP-05 | Identity and Access Security | DOM-04 | Identity posture/lifecycle; access-risk/governance | Partial identity foundation in `backend/identity/auth.py`, `backend/tenants/service.py`; `tests/test_api_security.py`, `tests/test_identity_remediation.py`. Core SENTINEL auth/RBAC is shared PS-01, not duplicated. |
| CAP-06 | Endpoint Security | DOM-05 | Endpoint coverage/telemetry; investigation/controls | Designed, not implemented; no endpoint connector/agent domain service identified. |
| CAP-07 | Network Security | DOM-06 | Network telemetry/topology; control posture | Designed, not implemented; no NDR/network control integration identified. |
| CAP-08 | Cloud and Infrastructure Security | DOM-07 | Cloud posture; workload/infrastructure security | Designed, not implemented as a domain service; no cloud posture/account connector identified. |
| CAP-09 | Application, API and DevSecOps Security | DOM-08 | Software findings/supply chain; API/developer remediation | Designed, not implemented; no software security integrations identified. |
| CAP-10 | Email and Web Security | DOM-09 | Message/URL intake; triage/remediation coordination | Designed, not implemented; no email/web security integration identified. |
| CAP-11 | Data Security and Privacy | DOM-10 | Data inventory/classification; data signals/privacy workflow | Designed, not implemented; no classification/DLP/CASB lifecycle found. |
| CAP-12 | SIEM and Security Operations | DOM-11 | Source/event operations; correlation/alert operations; SOC workflow | Partial platform foundation: event intake/query/outbox in `backend/events/`, deterministic detection in `backend/detections/`, alerts in detection service. Tests exist in event/detection/outbox files; deployment and full SIEM remain unverified. |
| CAP-13 | Detection Engineering and UEBA | DOM-12 | Detection content lifecycle; UEBA/behavior analytics | Partial deterministic rule engine in `backend/detections/`, linked findings; `tests/test_detection_alerts.py`. UEBA, backtesting, content promotion and feature governance are designed/not implemented. |
| CAP-14 | Threat Hunting | DOM-11 | Threat hunting subsystem | Partial event query/replay foundation in `backend/events/`; no hunt workspace, hypothesis lifecycle, saved hunts or dedicated test workflow found. |
| CAP-15 | Threat Intelligence | DOM-13 | Intelligence sources/indicator lifecycle | Designed, not implemented; no feed/indicator service identified. |
| CAP-16 | Digital Forensics and Incident Response | DOM-14 | Incident/case lifecycle; forensic evidence/investigation | Case contract in `docs/contracts/case-v1.md`; no case service, custody workflow or runtime test found. Findings/alerts are not a case system. |
| CAP-17 | Malware Research and Analysis | DOM-13 | Malware artifact research, separately isolated within the domain | Designed, not implemented; no sandbox/artifact analysis service found. Consolidation with intelligence is portfolio grouping only; isolation remains mandatory. |
| CAP-18 | Fraud, Insider Threat and Security Abuse | DOM-15 | Sensitive-signal governance; abuse case adjudication | Designed, not implemented; no domain-specific service/test identified. Privacy/human-impact safeguards are prerequisites. |
| CAP-19 | Security Orchestration and Automated Response | DOM-16 | Playbook/approval governance; action execution/reconciliation | Designed, not implemented; no action connector or SOAR service identified. AI gateway does not execute actions. |
| CAP-20 | OT, IoT and Critical Infrastructure Security | DOM-17 | Passive discovery/context; safety-aware monitoring/coordination | Designed, not implemented; no OT/IoT integration identified. |
| CAP-21 | Business Continuity and Cyber Resilience | DOM-18 | Continuity planning; exercise/recovery learning | Designed, not implemented as product capability; backup/recovery foundations do not constitute continuity planning. |

## 2. Strategic capability mapping

| Strategic ID | Blueprint ownership | Candidate destination and ownership split | Current state |
|---|---|---|---|
| STR-01 Regulatory Compliance Reporting | CAP-01 | DOM-01, compliance assessment/reporting; shared PS-08 evidence and PS-10 reporting interfaces | Designed, not implemented. |
| STR-02 UEBA | CAP-13 | DOM-12 UEBA subsystem owns feature/baseline/anomaly semantics; DOM-02/04 provide entity/identity context; DOM-11 provides events; DOM-14/15 own human investigation | Designed, not implemented as UEBA. Deterministic detection exists but is not UEBA. |
| STR-03 Real-Time Event Correlation | CAP-12 runtime; CAP-13 content ownership | DOM-11 owns event-time processing and alert operations; DOM-12 owns rule content, fixtures, review and promotion | Partial event-by-event deterministic rules; stateful event-time streaming correlation is designed, not implemented. |
| STR-04 Log Aggregation and Normalization | CAP-12 | DOM-11 owns source onboarding policy and SIEM normalization workflow; PS-03 connector execution and PS-04 event/evidence contract enforce reusable controls | Partial signed ingestion/canonical events/outbox; broad parser catalog, quarantine operations and enterprise retention are not implemented. |

## 3. Shared and cross-cutting destinations

| Capability class | Candidate destination | Coverage rule |
|---|---|---|
| Tenant/human/workload identity and authorization | PS-01, with cryptographic key lifecycle PS-12 and connector identity PS-03 | One shared enforcement boundary. Domains consume scoped principals and policy results; they do not implement competing tenant RBAC. |
| Asset/entity identity and source reconciliation | DOM-02 owns entity domain logic; PS-02 exposes stable shared context contract | Source domains own assertions; entity resolution is tenant-local, provenance-aware and reversible. |
| Event/evidence contract, ingestion, retention and replay | PS-04; DOM-11 owns SIEM/source operations | One canonical event/evidence interface. Raw evidence authority and derived search are kept distinct. |
| Search/index/analytics | PS-05 | Derived projections only; source domain retains authoritative records and projection rebuild contract. |
| Policy, approval and action authorization | PS-06 | Central enforcement; policy meaning may be owned by DOM-01 or originating domain. |
| Generic tasks/workflow, notifications, audit and provenance | PS-07/08/10 | Reusable primitives, not competing case/finding domain state machines. |
| AI and model governance | PS-09, consumed optionally by DOM-11/12/14 and other authorized domains | AI remains evidence-grounded and advisory; no AI-owned detection confirmation or automatic response. |
| Security architecture/engineering | XSEC-01 cross-cutting; PS-11 embeds secure engineering operations | Review/patterns apply across all domains; exact customer-facing versus internal remit remains open. |

## 4. Coverage and omission check

Every source division CAP-01 through CAP-21 appears exactly once as an L1 domain destination or explicit cross-cutting capability. Every strategic ID STR-01 through STR-04 has a destination and ownership split. The CAP-03 cross-cutting placement, CAP-14 consolidation into DOM-11, and CAP-15/CAP-17 grouping into DOM-13 are candidate boundary choices that require architecture/product review; they do not erase those capabilities or change their source IDs.

No mapping should imply that a design document or contract is runtime implementation. Current partial code, test definitions and historical infrastructure execution are distinguished in the table. No tests were executed during this architecture phase.
