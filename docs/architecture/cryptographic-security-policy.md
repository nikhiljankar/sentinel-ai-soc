# SENTINEL AI Cryptographic Security Policy

**Status:** Approved design policy for future implementation; no new cryptographic runtime behavior is implemented by this document. Profile V2 remains a candidate and is not production approved until all qualification gates pass.
**Applies to:** Collector workload authentication, evidence verification, key lifecycle, and collector transport.
**Related documents:** [Cryptographic agility ADR](cryptographic-agility-and-pqc.md), [Collector HTTP v1](../contracts/collector-http-v1.md), [Collector HTTP v2 candidate](../contracts/collector-http-v2-candidate.md), [Verification Receipt v1](../contracts/cryptographic-verification-receipt-v1.md).

## 1. Policy decisions

1. Preserve HTTP v1 Ed25519 verification byte-for-byte. It is a compatibility-only profile. Do not add negotiation, fallback, changed headers, or changed signed bytes to v1.
2. Adopt ML-DSA-65 (FIPS 204) as the candidate workload-signature algorithm for HTTP v2. Use pure ML-DSA with an empty algorithm context when AWS-LC interoperability is required; perform protocol domain separation in v2's signed message. Do not implement a custom hybrid signature.
3. Use ML-KEM-768 (FIPS 203) only for TLS key establishment. Candidate TLS is TLS 1.3 with a standardized hybrid group. `X25519MLKEM768` is the general interoperability candidate; a FIPS-constrained deployment must select a group and exact provider configuration approved by its compliance owner. Do not claim `X25519MLKEM768` is FIPS-approved based on its name or underlying ML-KEM alone.
4. Bind every credential to exactly one immutable profile. Server key metadata, endpoint, tenant policy, and presented profile must agree. Never select an algorithm by trial verification.
5. Authentication/provider failure fails closed. No weak-algorithm fallback. A tenant requiring V2 receives no successful V1 ingestion.
6. No production V2 acceptance until provider, cross-language, key lifecycle, receipt, TLS, security, and performance gates in this policy pass.

## 2. Profile states

| Profile identifier | Algorithm/transport | Policy state | Acceptance rule |
|---|---|---|---|
| `sentinel-collector-http-v1-ed25519` | Existing Ed25519 HTTP v1; raw 32-byte public key; 64-byte signature in lowercase hex; existing LF-joined message and SHA-256 body digest | **Deprecated for new deployments; compatibility only. Currently implemented.** | May be accepted only for a tenant whose minimum permits V1 and while V1 remains enabled. Semantics remain exactly those in the frozen v1 contract. Existing records cannot be upgraded into cryptographically re-verifiable requests if the signature was not retained. |
| `sentinel-collector-http-v2-mldsa65` | Pure ML-DSA-65 / FIPS 204; raw FIPS 204 public key and signature; canonical unpadded Base64url transport | **Candidate; not implemented or production approved.** | Enable only after all release gates pass. No V1 fallback. |
| `sentinel-tls13-x25519mlkem768-v1` | TLS 1.3 hybrid key establishment with RFC 10024 `X25519MLKEM768` | **Candidate transport policy; not implemented.** | Use only when the actual negotiated group is observed and policy allows it. PQ-required mode must reject classical-only negotiation. This identifier is separate from an HTTP signature profile. |

Unknown, disabled, expired, revoked, or tenant-disallowed profiles are rejected. A profile identifier is immutable: changing message framing, parameter set, encoding, algorithm, digest, route, or verification semantics requires a new identifier.

### Tenant minimum profile

Future tenant configuration must include an explicit minimum accepted profile, allowed profile set, and policy revision. Default existing tenants to their current compatibility behavior during rollout. For tenants with minimum V2, reject V1 even if a valid V1 key is presented. Server policy is authoritative; a collector's local minimum is an additional guard, not a substitute. Configuration lookup failure, stale policy beyond the configured propagation bound, or ambiguity fails closed. Do not infer profile policy from `key_id`, request body, TLS cipher suite, or client preference.

## 3. Provider qualification decision

**Recommended candidates:** pyca/cryptography for Python API, AWS-LC via `aws-lc-rs` for Rust ML-DSA, rustls with AWS-LC for Rust TLS, and OpenSSL 3.5.9 for deployments needing its FIPS-validated provider. These are qualified only at the upstream capability level; SENTINEL has not selected or tested a package build. Production requires pinning exact patch releases, build features, provider module, target OS/CPU, and artifact checksums/SBOM.

| Provider | Officially documented support and version facts | API / backend constraints | FIPS status and platform notes | Decision |
|---|---|---|---|---|
| Python `cryptography` | ML-DSA and ML-KEM API surfaces added in 47.0.0. Release 47 required AWS-LC or BoringSSL backend for PQ operations. Release 48 added support with OpenSSL 3.5.0 or later. | ML-DSA APIs expose pure signing with optional context; backend may raise `UnsupportedAlgorithm`. Require direct dependency pin and startup self-check for the exact algorithm/provider. The repo currently only declares `PyJWT[crypto]`; this is not a direct cryptography pin. | Wheels are published for Linux (manylinux/musllinux), macOS, and Windows, but wheel/backend versions determine algorithm availability. Do not equate a wheel with FIPS mode. pyca explicitly says OpenSSL support does not guarantee every operation is available. | **Candidate for Python.** Initial qualification baseline: `cryptography >=48.0.0` plus verified supported PQ backend; pin exact patch and prove ML-DSA-65 cross-language vectors. No environment was inspected for this policy. |
| Rust `aws-lc-rs` | Stable ML-DSA signing/verification APIs are in `aws-lc-rs` 1.18.0+. Its API documents pure ML-DSA with empty context. AWS-LC supports ML-KEM and ML-DSA. | FIPS 4.x path requires `aws-lc-fips-sys` and a C/C++ toolchain; non-FIPS builds use `aws-lc-sys`. `aws-lc-rs` requires `std`; it is not `no_std`. AWS-LC supports listed mainstream platforms; target-specific qualification remains mandatory. | `aws-lc-rs` 1.18.x uses AWS-LC-FIPS 4.x when the `fips` feature is selected. AWS currently reports FIPS 4.x submitted/in review, not validated. FIPS 3.x is validated but does not provide the stable ML-DSA APIs in the same configuration. Do not call the candidate FIPS validated. Static FIPS builds are Linux-only; shared FIPS builds support Linux and Windows, per AWS-LC FIPS guidance. | **Candidate for Rust signing.** Use >=1.18.0 API baseline for feasibility; exact pinned release and CPU/platform qualification required. If policy mandates validated ML-DSA module, this candidate does not currently meet that gate. |
| Rust `rustls` + AWS-LC | rustls 0.23.22+ documents ML-KEM key exchange and a `prefer-post-quantum` option. | `prefer-post-quantum` is a preference, not a PQ-only control. Configure and test an explicit allowed-group policy for PQ-required mode. ML-DSA TLS certificate/signature support is separate from workload signature code and provider-specific. | rustls is not itself a FIPS certificate. Compliance depends on provider, module, integration, configuration, and tested environment. FIPS 4.x status above applies if using AWS-LC-FIPS. | **Candidate for Rust TLS.** Require policy enforcement and negotiated-group telemetry; no unconditional fallback. |
| OpenSSL 3.5.9 | OpenSSL 3.5 documents ML-DSA, ML-KEM, and hybrid TLS groups. | Group configuration must be explicit. OpenSSL warns that large ClientHello key shares can trigger fragmentation/middlebox issues. Exact provider and build must be inspected. | The OpenSSL Corporation's FIPS Provider 3.5.9 has NIST CMVP certificate 5586, and its security policy lists ML-DSA and ML-KEM services. This does **not** make arbitrary OpenSSL 3.5 builds validated. The security policy lists `X25519MLKEM768` with a non-approved X25519 component/no security claim under the cited IG. FIPS deployments need compliance approval of a group such as `SecP256r1MLKEM768` and its exact operational configuration. | **Candidate for TLS edge and Python backend.** FIPS use requires the exact certified module/security policy path; the general hybrid profile is not by itself a FIPS claim. |

Sources: [pyca PQ changelog](https://cryptography.io/en/stable/changelog/), [pyca installation/platforms](https://cryptography.io/en/stable/installation/), [aws-lc-rs releases](https://github.com/aws/aws-lc-rs/releases), [aws-lc-rs build and FIPS notes](https://github.com/aws/aws-lc-rs/blob/main/aws-lc-rs/README.md), [AWS-LC FIPS status and platform limits](https://github.com/aws/aws-lc/blob/main/crypto/fipsmodule/FIPS.md), [rustls PQ notes](https://github.com/rustls/rustls/blob/main/rustls-post-quantum/README.md), [OpenSSL 3.5 group docs](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/), [OpenSSL FIPS Provider certificate 5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586), [certificate security policy](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf).

## 4. Key provisioning and lifecycle policy

### Provisioning

- Credentials are generated/provisioned by an authenticated administrator or controlled enrollment service and bound to one tenant, workload, source identity, profile, algorithm parameter set, public-key encoding, and key ID.
- The private key is generated/stored on the collector in an OS keystore, secure element, TPM, or HSM where supported. If the least-capable target has no hardware store, use a documented platform secret store with encrypted-at-rest storage and strict file permissions. That exception must be scoped and audited. Never store private keys in application DB rows, source, logs, ordinary environment variables, crash reports, or receipts.
- Store immutable public-key bytes, fingerprint, algorithm/profile ID, encoding, issuance actor, issuance time, `not_before`, `expires_at`, and lifecycle-event reference. Never update public-key bytes in place or reuse a key ID.
- Validate an issuance record and tenant/workload binding before activation. Do not allow a client to self-assert an algorithm or tenant identity.

### Rotation and expiry

- V2 default maximum key lifetime: **90 days**. Start rotation at least **30 days** before expiry. Allow a maximum **30-day overlap** for separate keys bound to the same workload/profile; end overlap earlier when all collectors confirm rotation.
- Do not extend an existing key's expiry to mask a failed rotation. A new key receives a new key ID and a new issuance record.
- Reject before `not_before`, at or after `expires_at`, and when lifecycle/policy state cannot be established. V1's existing expiration semantics remain unchanged.
- Audit issue, activate, overlap start/end, expiry, revoke, emergency disable, and replacement with actor, tenant/workload, key ID, profile, trusted server time, reason, and reference to the prior lifecycle event.

### Revocation and compromised-key response

- Central authoritative lookup: revocation applies to the next acceptance transaction. If a cache is introduced, its maximum stale interval is **60 seconds**; if the revocation service or policy state is stale/unavailable beyond that interval, reject ingestion with a service error and do not accept under a weaker profile.
- Recheck key and tenant policy inside the acceptance transaction after signature verification. Fail closed if key/profile/public-key values changed between lookup and commit.
- On compromise: immediately disable the key and, where indicated, the workload/profile; stop or quarantine the collector; provision a replacement on a trusted device; review events accepted since the suspected compromise time; preserve old public keys and lifecycle evidence; mark the suspected compromise interval explicitly. Do not retroactively declare every old signature invalid without a policy decision.
- Preserve separate `revoked_at` and `compromise_effective_at` semantics. Revocation says when the service stopped accepting; compromise time may be earlier and uncertain.

## 5. Downgrade and provider-failure policy

- V1 endpoint always means Ed25519 V1. V2 endpoint always requires its explicitly configured profile and profile-bound key. Never probe algorithms or retry a failing V2 signature with Ed25519.
- Collector pins endpoint and minimum profile in trusted local configuration. A profile mismatch, unsupported algorithm, missing provider, malformed key, signature failure, or required-PQ TLS failure stops delivery and raises an observable security/operations error. Do not automatically retry on V1.
- Server authorization is authoritative. For tenants with minimum V2, V1 requests fail even with a valid V1 signature. For tenants that permit V1, acceptance is explicitly marked as compatibility-profile use.
- During migration, allow separate concurrent V1 and V2 credentials only if tenant policy allows both. This is not dual-signature hybridization. Retire V1 by policy after measured migration; retain historical verification metadata available for events whose signatures exist.
- Emergency algorithm migration: disable the affected profile at the server; publish a new profile/endpoint and credentials; require explicit collector update; do not silently reinterpret existing key bytes or route old requests to a weaker profile. Preserve old keys, signatures, receipts, and status history for verification. If urgent cutover is needed, ingestion pauses until the stronger profile is available.
- TLS PQ preference is not enforcement. In required-PQ mode, configure only approved hybrid key-exchange groups and verify negotiated group. TLS failure is terminal; do not reconnect using classical groups.

## 6. Evidence verification policy

Every newly accepted V2 event must commit its raw evidence, event records, audit, outbox row, and [Verification Receipt v1](../contracts/cryptographic-verification-receipt-v1.md) atomically. If receipt creation fails, the event transaction fails. Receipt anchoring is asynchronous; HTTP acceptance may report `anchor_pending`, but must never imply external anchoring until acknowledged by the independent anchor.

Keep three conclusions separate:

1. **Mathematical signature validity:** signature verifies over the exact body-bound signed input with the declared public key and profile.
2. **Trust at acceptance:** at the server's recorded accepted time, the key was bound to the tenant/workload, active, within validity, and permitted by tenant policy, as shown by preserved lifecycle history.
3. **Receipt integrity/time anchor:** external append-only evidence confirms a particular receipt digest was anchored no later than a trusted anchor time. This is distinct from the collector's signature and application timestamp.

The existing v1 ingestion code does not store original signatures or signed-message metadata. Do not claim independent historical signature verification for those existing events. Preserve their raw bytes and current SHA-256 and mark their signature receipt unavailable.

## 7. Implementation checklist and release gate

### Architecture and provider

- [ ] Security owner approves profile policy, v1 exception sunset, tenant minimum semantics, timestamp trust, receipt retention, and FIPS scope.
- [ ] Pin exact Python, Rust, TLS, and provider versions; record build features, OS/CPU targets, SBOM, provenance, and security advisory baseline.
- [ ] Prove ML-DSA-65 sign/verify and raw key/signature encodings across selected providers. Use empty ML-DSA context with v2 domain separation in the message.
- [ ] Confirm whether deployment needs FIPS 140-3 validation. If yes, validate exact modules and operational environments; do not rely on algorithm standardization or a library's `fips` feature name.
- [ ] Confirm key storage options on the least-capable collector and backend; never deploy a production key in source or ordinary logs.

### Protocol and evidence

- [ ] Freeze HTTP v2 method, endpoint, schema, signed-message framing, headers, timestamp, nonce, idempotency, error codes, and maximum sizes.
- [ ] Publish machine-readable vectors with exact bytes, digests, signatures, receipt bytes, and expected effects; independently implemented Python and Rust harnesses agree.
- [ ] Design and review additive profile/key/lifecycle/receipt persistence; preserve v1 records without fabricated receipts.
- [ ] Define external anchor service, independent administration, immutable retention, receipt-digest format, trusted time, availability, and recovery procedures.

### Implementation and operational tests

- [ ] Cross-language positive/negative signature tests; changed body/method/path/tenant/key/profile; malformed key/signature encoding.
- [ ] Replay and timestamp boundary/future/past tests; idempotent duplicate and conflicting-content tests.
- [ ] Wrong-profile, unknown-algorithm, tenant minimum, V1 downgrade, unsupported-provider, and provider-startup-failure tests.
- [ ] Provision/rotate/expire/revoke/compromise timelines and concurrent revocation-vs-acceptance tests.
- [ ] Atomic rollback when evidence, receipt, audit, outbox, or detection-linked operation fails.
- [ ] Independent receipt verifier proves body digest and signature; key lifecycle determines trust separately.
- [ ] Receipt alteration, deletion, reordering, missing-anchor, delayed-anchor, anchor outage, and WORM retention tests.
- [ ] Actual TLS edge tests verify TLS 1.3, negotiated hybrid group, classical-only rejection in required-PQ mode, certificate authentication, and proxy-to-app protection.
- [ ] Benchmarks on minimum collector: signing latency, CPU, RAM, binary size, energy, 256 KiB body handling, TLS packetization, offline/retry behavior, and header limits.
- [ ] Security review of NIST errata, dependency advisories, side-channel risk, entropy, build chain, and incident response.

No production V2 go-live until all applicable items pass and the security owner signs the release record.

## 8. Official references

- NIST [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
- IETF [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024) and [RFC 9954](https://datatracker.ietf.org/doc/html/rfc9954).
- Provider links in the qualification matrix above. Review current errata, releases, advisories, and CMVP status again at qualification time; documentation may change.

## Enterprise vulnerability disposition

Founder-approved direction recorded 2026-12-10. Exploitable critical vulnerabilities, authentication or authorization bypasses, cross-tenant exposure and unacceptable key exposure block release. Immediately escalate known active exploitation to Security. Apply supported fixes and verify them on the resulting artifact. Keep scanner findings visible, including documented non-applicability assessments supported by exact-artifact evidence.

A permitted exception requires accountable Security review and authorized human risk acceptance, owner, mitigation, residual risk, review date and expiry. Automated systems and AI may collect evidence and recommend disposition. Acceptance authority remains with authorized humans. A package, deployment, exposure, vendor-fix or exploitation change triggers reassessment. The existing full HIGH/CRITICAL scan gate applies. Any proposed adjustment to that gate requires separate authorization and a recorded security impact assessment. Authorized adjustment (2026-12-17): the gate fails on HIGH/CRITICAL findings for which a fix is released; unfixed findings stay in the full report. See the [gate record](../security/VULNERABILITY_GATE_2026-12-17.md). Candidate disposition.


### Purpose-bound Transit development (Founder directive v1.1)

A trusted deployment can configure a purpose-bound Transit provider using an explicitly provisioned key named `tenant-<tenant>.purpose-<purpose>`. Issue one workload policy for the exact encrypt/decrypt paths of that key. Keep the binding outside request control, use separate key administration and record the key ID and version with ciphertext. Existing tenant-only key references remain readable through their legacy binding. A new purpose binding does not authorize reinterpretation or historical re-encryption of those records. Implement classification-specific storage integrations only under their applicable contracts and custody requirements. [Exact-path policy example](../../infra/acceptance/transit-purpose-workload.hcl.example) · Local evidence.
