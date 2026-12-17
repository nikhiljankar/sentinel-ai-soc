# SENTINEL AI Cryptographic Agility and Post-Quantum Readiness

**Status:** Proposed architecture decision record; no runtime implementation is approved by this document.
**Scope:** Collector authentication, evidence integrity, workload key lifecycle, and transport protection.
**Decision date:** 2026-12-05

## 1. Decision summary

Keep Collector HTTP v1 exactly as the compatibility contract: Ed25519, the existing headers, the existing signing message, and the existing verification behavior. Do not add algorithm negotiation or a fallback path to v1. Treat v1 as a legacy-compatible profile that remains enabled only while policy permits it.

Design any later cryptographic profile as a separately versioned protocol and separately provisioned credential. The first post-quantum application-signature candidate is ML-DSA-65 as standardized by NIST FIPS 204. ML-KEM-768 is a key-establishment algorithm, not an event-signing algorithm; use it only through a reviewed protocol such as the standardized TLS 1.3 hybrid group `X25519MLKEM768` (RFC 10024). These are candidate choices pending dependency, performance, interoperability, compliance, and threat-model review. SENTINEL currently implements no ML-DSA, ML-KEM, hybrid TLS policy, or cryptographic negotiation.

Use stable, explicit profile identifiers; bind every key record to one profile; and reject mismatches. Select a profile from credential provisioning and server policy, never by trying algorithms until one verifies. A client configured to require a profile must fail closed if the server, TLS stack, key record, or endpoint cannot satisfy it. Do not invent a combined Ed25519-plus-ML-DSA signature.

## 2. Current cryptographic architecture (implemented)

The source implementation is in [events/service.py](../../backend/events/service.py), [events/api.py](../../backend/events/api.py), and [events/workloads.py](../../backend/events/workloads.py). The compatibility details are documented in [Collector HTTP v1](../contracts/collector-http-v1.md).

- `POST /api/v1/tenants/{tenant_id}/events` accepts a signed body up to 262,144 bytes. The route passes `request.method`, Starlette's `request.url.path`, headers, and raw body bytes into `ingest_signed_event`.
- Keys are Ed25519. The key identifier has the `wlk_` prefix; public key bytes are stored as 32-byte raw Ed25519 data. Signatures are 64 bytes carried as 128 lowercase hexadecimal characters.
- The signed message consists of `SENTINEL-EVENT-INGEST-V1`, uppercased method, server-visible path, timestamp text, nonce text, and lowercase hex SHA-256 of the exact raw body, joined with LF and no trailing LF. Ed25519 signs this message directly.
- The key lookup is tenant-scoped. A key is bound to a workload, and that workload supplies registered tenant source identity. Active status, not-before, expiry, and revocation are checked in the transactional acceptance path.
- Local operator provisioning generates an Ed25519 key pair, writes an unencrypted PKCS#8 PEM private key to a mode-0600 file using exclusive creation, and stores the raw public key. Key rotation may overlap; key and workload revocation are explicit and audited.
- The code uses SHA-256 for the request-body signing digest, raw evidence digest, canonical idempotency digest, and evidence-integrity recheck. Persisted rows record SHA-256 fields, but not a general digest-algorithm identifier.
- On successful ingestion, the raw body and event records are persisted with an outbox row. The ingestion code does **not** persist the request signature, full signed message, timestamp, nonce, HTTP method, or request path as a durable signature-verification receipt. Current audit/provenance is evidence that the service accepted an authenticated request at ingestion time; existing events are not necessarily independently re-verifiable as signed statements later.
- The repository has no Rust manifest or implementation, no inbound TLS termination/deployment configuration, and no direct cryptography package pin in `backend/requirements.txt` (it declares `PyJWT[crypto]`). The backend README's local Uvicorn example is not evidence of production TLS enforcement.

### Existing profile registry

| Identifier | Status | Meaning |
|---|---|---|
| `sentinel-collector-http-v1-ed25519` | Implemented compatibility profile | Exact current HTTP v1 behavior above. The identifier is an architecture label; it is not currently transmitted or stored in a credential row. |
| `sentinel-collector-http-v2-mldsa65` | Proposed, not implemented | Candidate new application-signature profile using FIPS 204 ML-DSA-65. Requires a new protocol version, explicit key profile metadata, durable verification receipt, and cross-language qualification. |
| `sentinel-tls13-x25519-mlkem768-v1` | Proposed transport policy label, not implemented | TLS 1.3 group policy using `X25519MLKEM768` as defined by RFC 10024, subject to provider and deployment verification. It is not an HTTP signing profile. |

Identifiers are immutable names for precise protocol semantics. A change to bytes, framing, algorithm parameters, key encoding, signature encoding, TLS policy, or acceptance behavior requires a new identifier or version. They must not be silently redefined.

## 3. Threat model

Protect against forged or modified collector events, cross-tenant credential use, replay, credential theft, downgrade, passive capture of encrypted traffic for later decryption, accidental algorithm/key confusion, and loss of historical evidence-verification capability. Assume an attacker may control a network path, submit malformed traffic, replay captured requests, obtain one workload private key, exploit operational misconfiguration, or retain encrypted traffic for years. Database and signing infrastructure compromise are high-impact residual risks.

The HTTP signature proves possession of a workload signing key for the signed message. It does not by itself prove device integrity, collector binary integrity, the truth of reported telemetry, server identity, confidentiality, or authorization for response actions. Tenant and source bindings remain server-side authorization decisions. AI processing does not replace deterministic validation or authorization.

Post-quantum algorithms reduce selected future quantum risks; they do not fix key theft, implementation side channels, weak entropy, compromised hosts, TLS misconfiguration, or application flaws. “Post-quantum ready” is not a security certification.

## 4. Classical risks and PQ strategy

Ed25519 remains a strong and efficient classical signature scheme but is not believed to resist a sufficiently capable cryptographically relevant quantum computer. Shor's algorithm threatens elliptic-curve discrete-log signatures. A sufficiently capable quantum computer also reduces the effective security margin of generic hash search, though SHA-256 is not thereby immediately broken. SHA-256 remains suitable for the current compatibility contract; algorithm agility and long retention call for explicit digest identifiers and a controlled future re-digest strategy.

NIST FIPS 204 specifies ML-DSA for digital signatures; FIPS 203 specifies ML-KEM for shared-secret establishment. NIST describes both as believed secure against quantum-capable adversaries, while noting FIPS 203 has a published planning note about an issue for a future revision and FIPS 204 has potential errata. Implementations must track NIST errata and algorithm validation status rather than treating publication as proof that a particular library build is correct. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).

### Proposed application-signature profiles

The recommended candidate for initial PQ interoperability evaluation is `sentinel-collector-http-v2-mldsa65`:

- Algorithm: pure ML-DSA-65 per final FIPS 204; no custom combination with Ed25519 and no pre-hash mode unless a later profile explicitly specifies and validates it.
- Parameter identifier: `ML-DSA-65` is part of the profile and cannot be client-selected independently.
- Public key: FIPS 204 encoded public-key bytes (1952 bytes), carried as unpadded Base64url in the proposed credential representation.
- Signature: FIPS 204 ML-DSA-65 signature bytes (3309 bytes), carried as unpadded Base64url in the proposed HTTP header. Strictly reject invalid alphabet, padding, noncanonical encoding, and any decoded length other than the profile's fixed size.
- Proposed v2 headers: `X-Sentinel-Signature-Profile`, `X-Sentinel-Key-Id`, `X-Sentinel-Timestamp`, `X-Sentinel-Nonce`, and `X-Sentinel-Signature`. `X-Sentinel-Signature-Profile` must equal the profile bound to the selected key record and provisioned to that workload. These names and encodings require a new contract; they do not alter v1.
- Proposed v2 domain separation: the signed input begins with `SENTINEL-EVENT-INGEST-V2\0`. It encodes a fixed ordered list of UTF-8 fields (`profile_id`, method, exact server-visible path, tenant ID, workload ID, key ID, timestamp text, nonce text, lowercase SHA-256 hex of exact body) as `uint32_be(byte_length) || bytes` for each field. There is no terminator or optional field. Use pure ML-DSA with an **empty ML-DSA context** for cross-provider compatibility; the explicit domain separator and profile field in the signed input provide protocol separation. AWS-LC's documented Rust API uses pure mode with empty context and does not expose a non-empty context parameter. This framing is a protocol encoding proposal, not a new cryptographic construction; it requires published vectors before implementation.
- The candidate does not rely on a secret algorithm choice. The key record and server policy are authoritative; the explicit profile header is checked for equality and cannot cause fallback.

ML-DSA-44 and ML-DSA-87 are not initial deployment choices. ML-DSA-44 is a smaller parameter set; ML-DSA-87 has larger keys and signatures. Revisit profiles only for a concrete security-strength or policy requirement and with compatibility/performance evidence. FIPS 204 key and signature sizes make request headers and credential storage materially larger than Ed25519. [OpenSSL documents the FIPS 204 algorithms and signature size range](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/) and the encoded public-key sizes [here](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-DSA/).

### ML-KEM role

Do not use ML-KEM to authenticate an HTTP event: a KEM establishes a shared secret and does not provide the workload signature identity needed here. For transport confidentiality against “harvest now, decrypt later,” evaluate a TLS 1.3 hybrid key-establishment group. RFC 10024 specifies `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`; the first has a 1216-byte client key share and 1120-byte server share, before other TLS framing. RFC 9954 supplies the hybrid TLS 1.3 framework. These groups provide hybrid key agreement only; they do not make the TLS certificate signature post-quantum. [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024), [RFC 9954](https://datatracker.ietf.org/doc/html/rfc9954).

## 5. Algorithm negotiation and downgrade prevention

There is no cryptographic negotiation in current HTTP v1. Its endpoint accepts Ed25519 only. Keep it that way.

For a future profile:

1. Provision each workload credential with exactly one `profile_id`, algorithm parameter set, key ID, public key, validity interval, and status. A workload may have separate active credentials for separate profiles during a migration window, but every key is individually bound to one profile.
2. Enforce tenant and workload policy at credential lookup. A client-supplied algorithm name is not authority to reinterpret key bytes.
3. If a profile header is present, require an exact match with the key record and endpoint version; reject unknown or mismatched values before payload acceptance. Never try another verifier after failure.
4. Collector configuration declares a minimum required profile. If no server endpoint/key can satisfy it, fail closed and report an operational error; do not silently fall back to v1 or classical TLS. Any temporary compatibility exception must be explicit, scoped, time-limited, audited, and enabled by an operator.
5. Prefer separate versioned routes or explicit protocol versions over opportunistic algorithm negotiation. Do not permit an unauthenticated capability response to lower the collector's configured minimum.
6. Roll out server verification and storage first, then provision test credentials, then controlled collectors, then policy enforcement. Retire v1 only through an announced and measured migration; preserve existing verification evidence according to retention policy.

## 6. Key lifecycle and historical verification

### Provisioning and storage

The current local CLI is operator-managed and writes unencrypted PKCS#8 Ed25519 private-key PEM to a mode-0600 local file. This is current behavior, not a recommended universal deployment model. Before adding PQ keys, choose supported secret stores (OS credential service, hardware-backed key, KMS/HSM, or tightly controlled secret file), ensure the selected implementation can import/generate the exact profile key safely, and avoid private keys in source, databases, logs, crash dumps, or ordinary configuration. A key file's mode alone does not protect against host/root compromise or backups.

An additive credential model should store `profile_id`, encoding identifier, public-key bytes, created/not-before/expiry/revocation timestamps, issuer/provisioning actor, and rotation linkage. Keep private material outside the application database. Public keys should be immutable after issuance. Tenant, workload, profile, and key identity must be included in the binding and checked on every request.

### Rotation and revocation

- Issue a new key before expiry; overlap old/new keys only for a defined deployment window. A key is accepted only while active and within its validity interval.
- Record provisioning, activation, rotation, expiry, revocation, and emergency disablement in append-only audit/history records with actor, reason, timestamps, and profile.
- Revocation blocks new request acceptance immediately after authoritative state is refreshed. In distributed deployments, define a bounded propagation SLA and fail closed if revocation state is stale beyond that bound.
- On suspected compromise: revoke the key and, if needed, the entire workload; stop the affected collector; issue a replacement on a trusted host; review accepted events in the compromise interval; preserve the compromised public key and revocation history. Do not erase old public keys because they are needed to interpret historical records.
- A revoked key's old signature may remain mathematically verifiable, but its trust interpretation depends on trusted acceptance time and revocation/compromise history. A signature alone cannot establish when it was created if attacker-controlled timestamps are the only time source.

### Durable verification receipt (required for new profiles)

Before promising long-term cryptographic verification, persist an append-only receipt linked to the raw evidence. It must include profile ID, algorithm parameter set, key ID and tenant/workload binding, public-key reference or immutable fingerprint, exact signature bytes, signature encoding, method, exact signed path, timestamp, nonce (or a privacy-reviewed commitment), raw-body digest algorithm/value, signed-message framing version, acceptance time from the server, and verification result. The receipt itself must be integrity-protected and retained for at least as long as the referenced evidence. Define access controls and redaction for nonce/signature material. Existing v1 rows lack these fields, so backfilling a verifiable v1 signature is impossible where the original signature was not retained; do not imply otherwise.

For old events, preserve raw bytes, their existing SHA-256 digest, existing public key rows, current audit/provenance, and whatever acceptance records exist. A later stronger digest can be computed over retained raw bytes and stored alongside the original digest; never replace or reinterpret an existing SHA-256 value. Do not re-sign historical events as if the new key signed them at collection time. If a separate server attestation is added, label it as a later attestation with its own actor, time, and profile.

## 7. Hash agility and evidence integrity

Retain SHA-256 for v1 compatibility. For future records, represent digests as algorithm-qualified values (for example `sha-256:<lowercase-hex>`), validate the algorithm ID and exact digest length, and store the original digest plus any additional digest. Never infer an algorithm from digest length alone and never choose the weakest mutually available hash. Do not silently rewrite signed bytes when a hash policy changes.

The v2 candidate above still places SHA-256 of the raw body into its signed message. This preserves continuity with current evidence infrastructure and a 256-bit digest; classically, generic collision search has about a 128-bit work factor, while generic preimage search has about a 256-bit work factor. A future migration to SHA-384 or another approved digest would need a distinct profile and fixtures. The body digest protects body binding; ML-DSA signs the complete framed message. Evidence verification must rehash the original raw bytes, check the receipt's declared digest algorithm, validate the signature with the referenced public key/profile, and consult key validity/revocation history. A valid signature does not mean the event content is true.

## 8. Transport architecture

Use HTTPS with TLS 1.3 for production collector traffic. The current repository does not show an inbound TLS edge/proxy configuration or application enforcement, so this is a deployment requirement to implement and verify, not a present guarantee. Terminate TLS only at a managed trusted edge; protect and authenticate edge-to-application traffic; ensure proxy headers cannot be spoofed by direct clients; reject public cleartext HTTP; maintain certificate verification and hostname validation for clients. Workload signatures remain required even over TLS, and TLS does not replace tenant/source authorization.

For PQ key establishment, evaluate the standardized TLS 1.3 `X25519MLKEM768` group through the selected production TLS terminator and client libraries. Set the group's preference and fallback policy explicitly. A deployment that requires PQ key agreement must fail closed when the peer or provider lacks the required group; a compatibility deployment may allow classical fallback only where policy explicitly permits it and reports that the connection was classical. Measure TLS ClientHello/server flight size, fragmentation, middlebox behavior, connection resumption, CPU, and handshake failures. Do not call a channel PQ-protected merely because a client offered the group: verify the negotiated group in telemetry and tests.

TLS hybrid key agreement is separate from certificate authentication. TLS 1.3 hybrid group support does not imply ML-DSA certificate issuance, certificate-path validation, or post-quantum client/server identity. Continue conventional certificate validation until a distinct certificate profile and compatible PKI are approved.

## 9. Compatibility and migration plan

1. Freeze current `collector-http-v1.md` as the exact Ed25519 compatibility contract. Do not mutate its message, headers, digest, timestamp, nonce, or raw-body semantics.
2. Inventory existing active workloads and key rotation needs without exposing private key material. Decide tenant-by-tenant whether v1 remains acceptable during rollout.
3. Select and qualify Python and Rust cryptographic providers and TLS stacks. Pin exact versions; check FIPS/provider requirements, advisories, side-channel posture, release cadence, supported encodings, and cross-platform behavior. The repository currently contains no Rust dependency manifest and has no selected PQ library.
4. Add profile-aware credential metadata and an append-only verification receipt through a reviewed additive schema/API design. Do not change migrations in this architecture task.
5. Publish a new HTTP contract and language-neutral vectors for every profile. Both language implementations must verify each other's signatures and reject altered inputs, malformed encodings, unknown profiles, wrong key/profile pairs, replay, downgrade, and cross-tenant use.
6. Implement server-side v2 verification and observability before issuing production v2 credentials. Keep separate verification code paths selected by endpoint/profile and shared validation, not silent fallbacks.
7. Pilot one tenant with distinct v1 and v2 credentials. Monitor profile use, errors, latency, signature/header size, event acceptance, and key rotation. Enforce profile minimums only after collectors are known to support them.
8. If policy eventually retires v1, disable new v1 acceptance by tenant/credential policy, but keep old verification material and profile parsers available for evidence retention and audit.

Compatibility does not require accepting old and new algorithms for one key. It requires an explicit overlap window where separate, profile-bound keys coexist.

## 10. Library and operational readiness (verified from repository and upstream docs)

### Python

The current repo's Ed25519 implementation imports `cryptography` directly but `backend/requirements.txt` only declares `PyJWT[crypto]`; it does not directly pin `cryptography` or any PQ version/provider. The presence of the Ed25519 import is verified; the actual environment version/provider was not assessed. pyca/cryptography added ML-DSA and ML-KEM APIs in 47.0.0, initially requiring AWS-LC or BoringSSL backends. Version 48.0.0 added support when using OpenSSL 3.5.0 or later. API availability is therefore not enough: the exact installed version and backend must be checked at startup/build and qualified. [ML-DSA API docs](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/mldsa/), [ML-KEM API docs](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/mlkem/), [changelog](https://cryptography.io/en/stable/changelog/).

OpenSSL documents ML-DSA, ML-KEM, and the hybrid TLS groups in 3.5. As of this ADR's review, the OpenSSL Corporation's OpenSSL FIPS Provider 3.5.9 has a NIST CMVP certificate (5586); its security policy lists ML-DSA and ML-KEM services. That does not make every OpenSSL 3.5 build FIPS validated: use the exact validated module, approved configuration, operational environment, and security policy. The policy identifies `X25519MLKEM768` as a TLS hybrid with a non-approved X25519 component and no security claim under the cited IG, so do not claim that group is FIPS-approved. FIPS-required deployments need a compliance decision on an approved group such as `SecP256r1MLKEM768` and exact provider configuration. [OpenSSL FIPS security policy](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf), [CMVP certificate 5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586), [OpenSSL TLS group docs](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/).

### Rust

No Rust source, `Cargo.toml`, or `Cargo.lock` is present in the inspected repository. Upstream candidate capabilities are more specific than the previous draft stated: `aws-lc-rs` 1.18.0 introduced stable ML-DSA APIs, and current docs show ML-DSA signing/verification; the documented interface uses pure ML-DSA with an empty context. rustls 0.23.22 and later documents ML-KEM key exchange and `prefer-post-quantum`; that feature prioritizes PQ groups but is not by itself a PQ-only enforcement policy. `aws-lc-rs` 1.18.x's `fips` feature uses AWS-LC-FIPS 4.x, which AWS currently lists as submitted/in review rather than validated. RustCrypto also publishes `ml-dsa` and `ml-kem`; their existence alone is not sufficient evidence for production selection. Select and pin a provider only after source/build qualification, API and vector tests, and current advisory review. [aws-lc-rs release notes](https://github.com/aws/aws-lc-rs/releases), [aws-lc-rs signature API](https://docs.rs/aws-lc-rs/latest/aws_lc_rs/signature/), [rustls PQ notes](https://github.com/rustls/rustls/blob/main/rustls-post-quantum/README.md), [aws-lc-rs build/FIPS guide](https://github.com/aws/aws-lc-rs/blob/main/aws-lc-rs/README.md), [AWS-LC FIPS status](https://github.com/aws/aws-lc/blob/main/crypto/fipsmodule/FIPS.md).

No library is selected or validated here. Before selection, require maintained releases, security contact/advisory process, source/build provenance, constant-time and memory-zeroization analysis where applicable, known-answer tests, FIPS/CMVP status if policy requires it, and a cross-language compatibility harness. FIPS-standardized algorithms are not the same as a FIPS-validated implementation/module.

## 11. Cost and performance implications

Ed25519 uses 32-byte public keys and 64-byte signatures. ML-DSA-65 uses a 1952-byte public key and 3309-byte signature; ML-DSA-44/87 signatures are 2420/4627 bytes and public keys 1312/2592 bytes. With hex, an ML-DSA-65 signature would require 6618 characters; the proposed unpadded Base64url encoding is about 4412 characters. These costs are small relative to the 256 KiB body limit but may hit reverse-proxy/header limits, log redaction policies, and credential-store limits. Measure rather than assume.

ML-KEM hybrid TLS shares are roughly kilobyte-scale before TLS framing (for `X25519MLKEM768`, 1216-byte client and 1120-byte server key shares). This can increase initial handshake packet count, fragmentation, CPU, memory, and failure rates on constrained or middlebox-heavy networks. Post-quantum signature and TLS costs must be benchmarked on supported collector hardware, production-like networks, Python worker concurrency, and the selected TLS edge. No performance measurement has been run for this repository.

## 12. Security testing and release gates

Before production acceptance of a new profile, require:

- FIPS 204/203 known-answer and validation vectors for the exact library/provider version; positive and negative tests for all encodings, parameter sets, malformed lengths, and cross-algorithm/key confusion.
- Shared deterministic signing vectors and independent Python/Rust verification, including the exact framed message, raw-body digest, endpoint path, tenant/key/profile binding, timestamp, nonce, and signature encoding.
- Key lifecycle tests: provisioning, rotation overlap, expiry boundary, revocation race, compromised-key shutdown, no stale cache acceptance, tenant isolation, and immutable public-key/profile records.
- Downgrade tests: unsupported required profile, mismatched header/key profile, fallback disabled, classical fallback explicitly observable when allowed, and endpoint-version isolation.
- Durable receipt tests: signature and signed metadata survive restart/export; evidence hashes reverify; historical key/profile versions remain resolvable; retention and access control are enforced.
- TLS interoperability tests against the actual production terminator and Rust/Python clients, with negotiated TLS version and group recorded; verify failure on unsupported PQ when required; test certificate validation independently from key agreement.
- Fuzzing of parsers/encodings and protocol framing; concurrency and replay tests; dependency/SBOM, vulnerability, reproducible build, side-channel, and memory-handling review.
- Performance, bandwidth, handshake-size, header-limit, throughput, tail-latency, battery/CPU, and offline/reconnect benchmarks on the lowest supported collector class.

No PQ implementation or test has been run as part of this ADR. The existing HTTP v1 conformance tests do not validate ML-DSA, ML-KEM, hybrid TLS, or durable historical signature verification.

## 13. Open decisions and risks

1. Does policy require PQ signatures immediately for new workloads, or allow an explicitly time-bounded Ed25519 period? Define tenant/industry deadlines and exception ownership.
2. Is ML-DSA-65 the correct default strength/size tradeoff, and does the deployment need ML-DSA-87 or a FIPS-validated provider?
3. Which Python and Rust libraries/providers will be supported, and who owns security updates, advisories, SBOMs, and cross-platform qualification?
4. Which TLS termination stack can negotiate RFC 10024 groups in production, and what is the enforceable minimum TLS/group policy at the edge?
5. What hardware-backed secret-management options exist for the collectors and backend? Current key provisioning writes unencrypted PKCS#8 PEM files.
6. What retention period and trusted timestamp/audit mechanism are required to interpret signatures after key revocation or compromise?
7. Should a future profile sign full request bytes with SHA-256 (candidate above), or use another digest/profile? How will long-retention evidence be re-digested without rewriting old records?
8. Which receipt fields can be retained without creating unacceptable privacy, storage, or nonce-retention risk? Current v1 does not retain signatures.
9. What exact protocol route, response/error codes, profile metadata schema, and key enrollment API will v2 use? This ADR provides candidate values, not a frozen v2 contract.
10. NIST has published potential errata notices for FIPS 203 and FIPS 204. Track the corrections and re-evaluate vectors/provider compatibility before deployment.

## 14. Final security policy and implementation checklist

The detailed policy, profile states, receipt schema, candidate HTTP v2 wire contract, provider qualification matrix, and implementation checklist are maintained in [Cryptographic Security Policy](cryptographic-security-policy.md). The v2 framing in this ADR is a candidate only. The receipt schema is separately specified in [Cryptographic Verification Receipt v1](../contracts/cryptographic-verification-receipt-v1.md), and the wire proposal in [Collector HTTP v2 Candidate](../contracts/collector-http-v2-candidate.md).

## 15. Recommended implementation sequence

1. Approve policy decisions for legacy acceptance, required PQ posture, compliance, retention, TLS edge, and trust in timestamps.
2. Select candidate Python/Rust crypto and TLS providers; pin and audit exact versions; verify algorithm availability on target platforms and assess current advisories.
3. Specify a profile-aware credential and append-only signature-receipt data model, including historical v1 limitations; review an additive migration separately.
4. Freeze an HTTP v2 protocol and deterministic cross-language vectors, then run independent implementation review before code.
5. Implement and validate server verification, key lifecycle, audit/receipt persistence, and downgrade controls without changing v1.
6. Verify the production TLS edge's TLS 1.3 policy and hybrid group behavior independently from HTTP signatures.
7. Pilot separate v1 and v2 credentials, measure operations and costs, then progressively enforce minimum profile policy.
8. Retire v1 only after measured fleet migration and documented evidence-retention support.

**Recommendation:** Rust cryptographic implementation should not begin until steps 1–4 are approved and the chosen libraries/providers are shown to interoperate on shared vectors. Rust collector development that does not embed or select cryptographic behavior may proceed independently, but it must consume the frozen HTTP v1 contract unchanged until a v2 contract is separately approved.
