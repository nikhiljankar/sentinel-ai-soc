# SENTINEL AI Canonical Capability Registry

**Status:** Approved and frozen architecture traceability registry v1.0, effective 2026-12-06. The [Master Cybersecurity Capability Blueprint v1.0](../master-cybersecurity-capability-blueprint.md) remains authoritative for canonical identity, scope and accountability; this registry does not amend it.

## Rules

- CAP-01 through CAP-21 retain their canonical identifiers, names, scope and accountability from blueprint v1.0.
- STR-01 through STR-04 retain their canonical identifiers and strategic ownership assignments.
- An architecture-domain mapping records the approved technical boundary only. It does not transfer a capability's business owner or merge its scope.
- Any identity, name, scope, or accountability change requires the blueprint §7 change proposal, impact analysis, successor mapping, explicit product-owner approval and a versioned blueprint update.

## Canonical CAP registry

| Canonical ID and name (unchanged) | Blueprint accountability | Approved architecture destination | Treatment, reason and impact | Dependencies | Required approval |
|---|---|---|---|---|---|
| CAP-01 Governance, Risk and Compliance | CAP-01 division owner | AD-01 GRC | Preserved as independent capability and domain. | PS-01, PS-06, PS-08, PS-10; domain evidence sources | Architecture review only for boundary; PO for scope changes. |
| CAP-02 Asset and Exposure Management | CAP-02 division owner | AD-02 Asset and Exposure | Preserved. Owns authoritative asset/entity assertions and resolution. | PS-02, PS-03, PS-04, PS-08 | Architecture review. |
| CAP-03 Security Architecture and Engineering | CAP-03 division owner | AD-03 Customer Security Architecture and Assurance; XC-03 Internal SENTINEL Product Security Authority (IPSA) is a separate cross-cutting accountability | PO-15 approves both functions with separate data, permissions, workflows, audit trails and accountable owners. CAP-03 identity/scope remains unchanged. | All domains; PS-08, PS-11; IPSA secure SDLC and release governance | Approved PO-15; any canonical scope/owner change still follows blueprint §7. |
| CAP-04 Vulnerability and Patch Management | CAP-04 division owner | AD-04 Vulnerability and Patch | Preserved. | AD-02, AD-13, PS-03/04/06/07/08 | Architecture review. |
| CAP-05 Identity and Access Security | CAP-05 division owner | AD-05 Identity and Access Security | Preserved as customer identity security; SENTINEL principal authorization stays in PS-01. | PS-01/03/08; customer IdPs and directories | Architecture review; PO for product scope. |
| CAP-06 Endpoint Security | CAP-06 division owner | AD-06 Endpoint Security | Preserved. | AD-02, AD-12/13/15, PS-03/04/06/08 | Architecture review. |
| CAP-07 Network Security | CAP-07 division owner | AD-07 Network Security | Preserved. | AD-02/12/13/15, PS-03/04/05/08 | Architecture review. |
| CAP-08 Cloud and Infrastructure Security | CAP-08 division owner | AD-08 Cloud and Infrastructure Security | Preserved. | AD-02/12/15, PS-03/04/06/08 | Architecture review. |
| CAP-09 Application, API and DevSecOps Security | CAP-09 division owner | AD-09 Application, API and DevSecOps | Preserved. | AD-02/04/12, PS-03/04/06/08 | Architecture review. |
| CAP-10 Email and Web Security | CAP-10 division owner | AD-10 Email and Web Security | Preserved. | AD-05/07/12/13/15, PS-03/04/06/08 | Architecture review. |
| CAP-11 Data Security and Privacy | CAP-11 division owner | AD-11 Data Security and Privacy | Preserved. Data classification/privacy policy is not reassigned to shared storage. | PS-01/04/06/08/11/12; data owners | PO-05/06/07 for residency, lifecycle and key ownership. |
| CAP-12 SIEM and Security Operations | CAP-12 division owner; STR-03 runtime and STR-04 | AD-12 SIEM/SOC and Hunting boundary, subsystem CAP-12 | Preserved as distinct CAP and owner; PO-12 approves technical L1 grouping with CAP-14, without combining scope or workflow. | PS-03/04/05/08/11; AD-13, AD-15 | Approved PO-12 on 2026-12-06. |
| CAP-13 Detection Engineering and UEBA | CAP-13 division owner; STR-02 and STR-03 content | AD-13 Detection Engineering and UEBA | Preserved as separate content/semantics owner from CAP-12 runtime. | AD-02/05/12, PS-04/05/06/08/09 | Architecture review; PO-14 before sensitive workforce analytics. |
| CAP-14 Threat Hunting | CAP-14 division owner | AD-12 shared SIEM/SOC and Hunting boundary, subsystem CAP-14 | Identity, name, scope and owner preserved; separate hunt workflow and authorization under approved PO-12 grouping. | CAP-12 data/search; CAP-13 feedback; PS-01/04/05/08 | Approved PO-12 on 2026-12-06. |
| CAP-15 Threat Intelligence | CAP-15 division owner | AD-14 Threat Intelligence | Preserved and separate from malware analysis because source governance, licensing and intelligence lifecycle differ. | AD-12/13/16, PS-03/04/05/08 | Architecture review. |
| CAP-16 Digital Forensics and Incident Response (DFIR) | CAP-16 division owner | AD-15 DFIR | Preserved. Owns case/incident and custody semantics. | AD-12 and domain signals; PS-04/07/08/11 | PO-06 for evidence lifecycle. |
| CAP-17 Malware Research and Analysis | CAP-17 division owner | AD-16 Malware Research and Analysis | Preserved as isolated analysis boundary; not merged with CAP-15. | AD-06/12/15; PS-04/08/11/12; isolated execution | Architecture and security approval. |
| CAP-18 Fraud, Insider Threat and Security Abuse | CAP-18 division owner | AD-17 Fraud, Insider Threat and Security Abuse | Preserved. Heightened individual-impact controls apply. | AD-05/11/12/13/15; PS-01/06/08 | PO-14 before sensitive monitoring. |
| CAP-19 Security Orchestration and Automated Response | CAP-19 division owner | AD-18 Security Orchestration and Automated Response | Preserved; action approval/execution remains distinct from detection and AI. | PS-03/06/08/11/12; requesting domains | PO-08 on AI autonomy; action policy approval. |
| CAP-20 OT, IoT and Critical Infrastructure Security | CAP-20 division owner | AD-19 OT, IoT and Critical Infrastructure Security | Preserved. Safety boundary remains explicit. | AD-02/07/12/15/18/20; PS-03/04/08/11 | PO approval for safety and deployment operating model. |
| CAP-21 Business Continuity and Cyber Resilience | CAP-21 division owner | AD-20 Business Continuity and Cyber Resilience | Preserved; customer continuity planning is distinct from PS-11 platform DR. | AD-03/15/18/19; PS-08/11 | PO-11 for SLO/RTO/RPO and support commitments. |

## Canonical STR registry

| ID and name | Authoritative capability owner | Approved architecture responsibility | Treatment |
|---|---|---|---|
| STR-01 Regulatory Compliance Reporting | CAP-01 | AD-01 business assessment/reporting; shared platform evidence and presentation contracts | Identity and owner preserved. |
| STR-02 UEBA | CAP-13 | AD-13 feature, baseline, behavior and uncertainty semantics | Identity and owner preserved. |
| STR-03 Real-Time Event Correlation | CAP-12 runtime; CAP-13 content ownership | AD-12 executes pinned content; AD-13 authors/tests/promotes content | Split responsibility follows blueprint; not a transfer. |
| STR-04 Log Aggregation and Normalization | CAP-12 | AD-12 source/event operations; PS-03/04 provide reusable connector and ingestion services | Identity and owner preserved. |

## Approved architecture treatment register

| Original identity | Proposed treatment | Reason | Impact/dependencies | Required approval |
|---|---|---|---|---|
| CAP-12 SIEM and Security Operations | CAP-12 division owner; STR-03 runtime and STR-04 | AD-12 SIEM/SOC and Hunting boundary, subsystem CAP-12 | Preserved as distinct CAP and owner; PO-12 approves technical L1 grouping with CAP-14, without combining scope or workflow. | PS-03/04/05/08/11; AD-13, AD-15 | Approved PO-12 on 2026-12-06. |
| CAP-14 Threat Hunting | CAP-14 division owner | AD-12 shared SIEM/SOC and Hunting boundary, subsystem CAP-14 | Identity, name, scope and owner preserved; separate hunt workflow and authorization under approved PO-12 grouping. | CAP-12 data/search; CAP-13 feedback; PS-01/04/05/08 | Approved PO-12 on 2026-12-06. |
| CAP-15 / CAP-17 | Keep both identities and separate L1 domains; share only controlled data/interfaces. | Intelligence lifecycle and malware execution have distinct trust and safety requirements. | Malware analysis requires isolation; vetted output may feed intelligence. | Architecture/security review; any grouping requires PO and §7 change control. |
| CAP-03 | Keep identity; AD-03 is customer-facing, while XC-03 is separately accountable internal product-security governance. | Customer architecture assurance and internal product security need distinct data, permissions, workflows and audit. | Separate AD-03 customer records from IPSA/XC-03 internal records; CAP-03 canonical scope unchanged. | PO-15 approved 2026-12-06. |

No other identity treatment is recorded. This registry does not replace the blueprint or authorize a canonical identity change.
