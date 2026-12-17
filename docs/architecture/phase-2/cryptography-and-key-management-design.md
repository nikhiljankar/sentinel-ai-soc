echo "========== 1. CONTAINER CONFIGURATION =========="

podman inspect sentinel-batch9-postgres \
  --format 'Image: {{.Config.Image}} | Created: {{.Created}}'

echo
echo "========== 2. POSTGRES USER AND DATABASE =========="

podman inspect sentinel-batch9-postgres \
  --format '{{range .Config.Env}}{{println .}}{{end}}' |
  awk -F= '
    $1=="POSTGRES_USER" || $1=="POSTGRES_DB" {
      print $1 "=" $2
    }
  '

echo
echo "========== 3. INITIALIZATION LOG SUMMARY =========="

podman logs sentinel-batch9-postgres 2>&1 |
  grep -Ei 'database system is ready|init process complete|ready to accept connections|error|fatal' |
  tail -25# SENTINEL AI — Phase 2.2: Cryptography and Key Management Design

**Phase:** 2.2.11 — Cryptography and Key Management Engineering Specification
**Status:** Architecture workstream for review; not an implementation authorization.
**Baseline:** Consistent with approved and frozen Architecture Baseline v1.0 dated 2026-12-06.
**Scope:** Covers existing Ed25519 signing implementation, signature verification, key storage, key rotation, revocation, TLS, data encryption, key ownership, tenant key separation, HSM/KMS integration boundaries, cryptographic agility, post-quantum migration planning, algorithm deprecation, secure downgrade prevention, and verification evidence. No custom cryptographic algorithms. No unsupported PQ security claims.

---

## 1. Cryptographic Principles (Per Baseline v1.0, Cryptographic Security Policy)

| Principle | Enforcement |
|-----------|-------------|
| **No Custom Algorithms** | Only standardized, vetted algorithms (Ed25519, RSA, AES, SHA-2/3, TLS 1.2+) |
| **Approved Profiles Only** | Cryptographic security policy defines allowed algorithms, key sizes, modes |
| **No Downgrade** | Protocol negotiation cannot select weaker algorithms |
| **Key Lifecycle Management** | Provisioning, rotation, revocation, destruction all audited |
| **Tenant Key Separation** | Per-tenant key hierarchies; no cross-tenant key usage |
| **Cryptographic Agility** | Algorithm identifiers in all protocols; migration path defined |
| **Post-Quantum Readiness** | Hybrid classical+PQ profiles designed; not deployed without approval |
| **Verification Evidence** | Every crypto operation audited; independent verification receipts (ADR-012) |

---

## 2. Current Cryptographic Implementation

### 2.1 Ed25519 Workload Signing (Implemented — Collector HTTP v1)

| Aspect | Implementation |
|--------|----------------|
| **Algorithm** | Ed25519 (RFC 8032) via `cryptography.hazmat.primitives.asymmetric.ed25519` |
| **Key Generation** | External (collector-side); public key provisioned via PS-03 |
| **Key Storage** | `event_workload_keys.public_key` (RAW 32-byte public key) |
| **Signature Format** | 64-byte Ed25519 signature → hex (128 chars) in `X-Sentinel-Signature` |
| **Signing Message** | `SENTINEL-EVENT-INGEST-V1\n<METHOD>\n<PATH>\n<TIMESTAMP>\n<NONCE>\n<SHA256(BODY)>` |
| **Verification** | `Ed25519PublicKey.from_public_bytes(pk).verify(sig, message)` |
| **Key Binding** | Immutable: `tenant_id`, `workload_id`, `source_id`, `source_instance_id` |
| **Key Lifecycle** | `not_before` / `expires_at`; `status` = `active` | `revoked` |
| **Replay Prevention** | Nonce (32-byte hex) + 10-min TTL in `event_workload_nonces` |

**Contract:** `docs/contracts/collector-http-v1.md` — **FROZEN**

### 2.2 OIDC/JWT Validation (Implemented — Human Auth)

| Aspect | Implementation |
|--------|----------------|
| **Algorithm** | RS256 only (enforced) |
| **JWKS Fetching** | HTTPS only; public IP validation; 1MB size limit; 5-min cache |
| **Key Validation** | RSA ≥ 2048 bits; `use=sig`, `key_ops` includes `verify` |
| **Claim Validation** | `iss`, `aud`, `exp`, `sub` required; 30s leeway |
| **Provider Config** | HTTPS issuer/JWKS; no userinfo/password/port/fragment |

### 2.3 PostgreSQL Tenant Assertion Signing (Implemented)

| Aspect | Implementation |
|--------|----------------|
| **Algorithm** | HMAC-SHA256 using a 256-bit application-provisioned secret |
| **Payload** | Fixed protocol label, principal ID, tenant ID, Unix expiry, and random nonce |
| **Lifetime** | 300 seconds at issuance; database rejects values beyond a 900-second maximum |
| **Replay Prevention** | `(principal_id, nonce)` used assertion table plus backend-PID session reuse |
| **Key Storage** | Hex-encoded secret in `tenant_context_keys`; secret never committed or logged |
| **Key Distribution** | Environment variable shared only with application and secure provisioning operator |
| **Key Rotation** | New `key_id` provisioned independently; old key overlap/revocation supported by table state |
| **Database Verification** | `sentinel_set_tenant_context` verifies HMAC, expiry, key state, active user, tenant membership and tenant status |
| **RLS Binding** | Verified assertion establishes a private backend-PID session used by tenant RLS policies |
| **Limitations** | HMAC secret compromise allows assertion forgery; PostgreSQL does not independently validate JWTs |

This assertion mechanism is intentionally separate from workload Ed25519 signing and
OIDC/JWT validation. JWT verification establishes the application principal; the
assertion binds that principal to one tenant only for the PostgreSQL connection.

### 2.4 Session Token Hashing (Implemented)

| Aspect | Implementation |
|--------|----------------|
| **Algorithm** | SHA-256 (via `hashlib.sha256`) |
| **Storage** | `auth_sessions.token_hash` (BLOB) |
| **CSRF Token** | SHA-256 hash in `auth_sessions.csrf_token_hash` |

### 2.5 Raw Evidence Integrity (Implemented)

| Aspect | Implementation |
|--------|----------------|
| **Algorithm** | SHA-256 |
| **Storage** | `raw_event_payloads.sha256` (64 hex chars) |
| **Verification** | Re-computed on replay; mismatch → audit `event.replay.integrity_failure` |

### 2.6 TLS (Edge/Infrastructure — Not Application)

| Aspect | Status |
|--------|--------|
| **Termination** | Edge/Ingress (not in FastAPI process) |
| **Certificate Management** | Infrastructure responsibility (not implemented in repo) |
| **Minimum Version** | TLS 1.2 (policy) |

---

## 3. Key Management Architecture (PS-12)

### 3.1 Key Hierarchy (Target — Requires PO-07, ADR-011, ADR-012)

```
Platform Master Key (HSM/KMS)
├── Tenant Master Key (per tenant)
│   ├── Data Encryption Key (per data class: events, evidence, audit, backup)
│   ├── Search Index Key (per tenant)
│   ├── Object Evidence Key (per tenant)
│   └── Backup Key (per tenant)
├── Service Identity Keys (per service)
│   ├── Outbox Publisher Key
│   ├── Detection Consumer Key
│   ├── Enrichment Consumer Key
│   └── AI Gateway Key
├── Workload Signing Keys (per workload, per tenant)
│   └── Ed25519 (collector HTTP v1)
├── OIDC Provider Keys (external, per tenant)
└── AI Provider Credentials (per tenant, per provider)
```

### 3.2 Key Types and Uses

| Key Type | Algorithm | Use Case | Rotation |
|----------|-----------|----------|----------|
| **Platform Master** | AES-256 / RSA-4096 / P-384 | Root of trust; HSM-protected | Annual + compromise |
| **Tenant Master** | AES-256 | Derives tenant DEKs | Annual + compromise |
| **Data Encryption (DEK)** | AES-256-GCM | Encrypt relational columns, objects, backups | 90 days + compromise |
| **Search Index Key** | AES-256 | Encrypt OpenSearch indices | 90 days |
| **Object Evidence Key** | AES-256-GCM | Encrypt S3/MinIO objects | 90 days |
| **Backup Key** | AES-256-GCM | Encrypt backup archives | Per-backup (unique) |
| **Service Identity** | Ed25519 / RSA-PSS | Service-to-service auth | 90 days |
| **Workload Signing** | Ed25519 | Collector HTTP v1 | Per `expires_at` (configurable) |
| **AI Provider Creds** | API Key / OAuth | Provider API access | Per provider policy |

### 3.3 Key Storage

| Key Category | Storage | Access Control |
|--------------|---------|----------------|
| **HSM/Cloud KMS Keys** | AWS KMS / Azure Key Vault / GCP KMS / Hardware HSM | IAM policies; per-tenant key policies |
| **Derived DEKs** | Encrypted in DB (`key_material` table) | Decrypted only by PS-12 service |
| **Workload Public Keys** | `event_workload_keys.public_key` (plaintext) | Read-only; immutable |
| **Service Private Keys** | Encrypted in DB; loaded at startup | PS-12 service only |
| **AI Provider Secrets** | Encrypted in DB; PS-12 managed | PS-09 gateway only |

---

## 4. Key Provisioning and Rotation

### 4.1 Workload Keys (Implemented)

```mermaid
flowchart TD
    A[Admin creates workload] --> B[PS-03 generates Ed25519 keypair]
    B --> C[Store public_key in event_workload_keys]
    C --> D[Distribute private key to collector\n(secure channel, one-time)]
    D --> E[Collector signs requests]
    E --> F[API verifies via public_key]
    F --> G{Key Expired?}
    G -->|Yes| H[Admin provisions new key\nwith future not_before]
    H --> I[Old key expires per expires_at]
    G -->|No| J[Continue]
```

**Rotation:** New key inserted with `not_before` in future; old key expires per `expires_at`. Overlap supported.

### 4.2 Data Encryption Keys (Target — PO-07)

| Operation | Process |
|-----------|---------|
| **Provision** | PS-12 generates DEK → encrypts with Tenant Master → stores encrypted DEK |
| **Rotation** | New DEK generated; new data encrypted with new DEK; old DEK retained for decryption |
| **Re-encryption** | Background job re-encrypts old data (optional; PO-07 decision) |
| **Compromise** | Immediate DEK rotation; re-encrypt affected data; audit |

### 4.3 Service Identity Keys (Target — ADR-003)

| Operation | Process |
|-----------|---------|
| **Provision** | PS-12 generates Ed25519 keypair per service; stores encrypted private key |
| **Distribution** | Service reads private key at startup (from PS-12 API) |
| **Rotation** | New keypair; old public key retained for verification grace period |
| **Revocation** | Immediate; distributed via PS-12 revocation list |

---

## 5. Key Revocation

### 5.1 Revocation Triggers

| Trigger | Scope | Action |
|---------|-------|--------|
| **Key Expiry** | Workload keys | Automatic per `expires_at`; rechecked in ingestion TX |
| **Admin Revocation** | Workload, service, DEK | `status='revoked'`, `revoked_at` set; immediate effect |
| **Compromise** | Any key | Emergency rotation; all dependent keys rotated; audit |
| **Tenant Termination** | All tenant keys | DEKs destroyed; backups encrypted with destroyed keys unrecoverable |
| **Provider Credential Rotation** | AI provider secrets | Old secret revoked at provider; new secret stored |

### 5.2 Revocation Propagation

| Key Type | Propagation Mechanism |
|----------|----------------------|
| **Workload Keys** | Rechecked in ingestion transaction (`status`, `expires_at`) |
| **Service Keys** | PS-12 revocation list; consumers check on each request |
| **DEKs** | Key version in encrypted payload; decrypt fails for revoked version |
| **TLS Certs** | Edge certificate rotation (infrastructure) |

---

## 6. Data Encryption (Target — PO-06, PO-07, ADR-008, ADR-011, ADR-012)

### 6.1 Encryption at Rest

| Data Class | Encryption | Key |
|------------|------------|-----|
| **Relational (Confidential+)** | Transparent (TDE) + Column-level AES-256-GCM | Per-tenant DEK |
| **Raw Evidence (Object)** | AES-256-GCM (envelope) | Per-tenant DEK |
| **Search Index** | OpenSearch encryption at rest + envelope for restricted fields | Per-tenant DEK |
| **Audit Logs** | AES-256-GCM (append-only) | Per-tenant DEK |
| **Backups** | AES-256-GCM (unique per backup) | Per-backup DEK → Tenant Backup Key |

### 6.2 Encryption in Transit

| Path | Protocol | Notes |
|------|----------|-------|
| **Client → Edge** | TLS 1.2+ | Edge termination |
| **Edge → API** | mTLS or TLS | Internal network |
| **API → DB** | TLS (PostgreSQL) | `sslmode=verify-full` |
| **API → Broker** | SASL_SSL / mTLS | Kafka security |
| **API → Search** | TLS + auth | OpenSearch security |
| **API → Object** | TLS (HTTPS) | S3/MinIO |
| **API → KMS** | TLS + auth | Cloud KMS / HSM |
| **Consumer → DB** | TLS | Same as API |
| **AI Gateway → Provider** | TLS 1.2+ | Provider API |

---

## 7. Tenant Key Separation

| Requirement | Enforcement |
|-------------|-------------|
| **No Cross-Tenant Decryption** | DEKs encrypted with Tenant Master Key; Tenant Master Keys distinct |
| **Key Isolation in KMS** | Per-tenant key policies; `kms:Decrypt` condition on tenant ID |
| **Backup Key Separation** | Each tenant's backups encrypted with unique backup key |
| **Search Index Isolation** | Per-tenant index + per-tenant encryption key |
| **Object Evidence Isolation** | Per-tenant bucket/prefix + per-tenant encryption key |
| **Service Key Isolation** | Service keys not tenant-scoped; but service-to-service auth includes tenant context |

---

## 8. HSM/KMS Integration Boundaries

### 8.1 Supported KMS Providers (Target)

| Provider | Use Case | Integration |
|----------|----------|-------------|
| **AWS KMS** | Multi-tenant SaaS | `boto3`; key policies per tenant |
| **Azure Key Vault** | Azure deployments | `azure-keyvault-keys` |
| **GCP KMS** | GCP deployments | `google-cloud-kms` |
| **Hardware HSM** | Customer-managed / high-assurance | PKCS#11 via `python-pkcs11` |
| **HashiCorp Vault** | Self-hosted / hybrid | `hvac` |

### 8.2 PS-12 Abstraction Layer

```python
class KeyManagementService(Protocol):
    # Key Hierarchy
    def create_tenant_master_key(self, tenant_id: str) -> KeyRef: ...
    def create_data_encryption_key(self, tenant_id: str, key_type: str) -> EncryptedDEK: ...
    
    # Encryption/Decryption
    def encrypt(self, tenant_id: str, plaintext: bytes, key_ref: KeyRef) -> Ciphertext: ...
    def decrypt(self, tenant_id: str, ciphertext: Ciphertext) -> bytes: ...
    
    # Signing/Verification (Service Identity)
    def sign(self, service_id: str, payload: bytes) -> Signature: ...
    def verify(self, service_id: str, payload: bytes, signature: Signature) -> bool: ...
    
    # Rotation/Revocation
    def rotate_key(self, key_ref: KeyRef) -> KeyRef: ...
    def revoke_key(self, key_ref: KeyRef) -> None: ...
    
    # Workload Keys (Ed25519)
    def provision_workload_key(self, tenant_id: str, workload_id: str) -> KeyPair: ...
    def revoke_workload_key(self, tenant_id: str, key_id: str) -> None: ...
```

**Current State:** `backend/events/workloads.py` has workload key provisioning; general KMS abstraction **not implemented**.

---

## 9. Cryptographic Agility

### 9.1 Algorithm Identifiers in Protocols

| Protocol | Algorithm Field | Current Value |
|----------|-----------------|---------------|
| **Collector HTTP** | Message version | `SENTINEL-EVENT-INGEST-V1` |
| **JWT** | `alg` header | `RS256` |
| **TLS** | Cipher suite | Negotiated (policy: TLS 1.2+, AES-GCM, ChaCha20-Poly1305) |
| **Data Encryption** | `enc_alg` in envelope | `AES-256-GCM` |
| **Signatures** | `sig_alg` in envelope | `Ed25519` / `RSA-PSS-SHA256` |
| **Hash** | `hash_alg` | `SHA-256` |

### 9.2 Migration Path (Collector HTTP v2 — Candidate)

```
V1 (Current)                    V2 (Candidate)
Ed25519                         Hybrid: Ed25519 + ML-DSA-65
SHA-256                         SHA-256 (unchanged)
V1 message format               V2 envelope with alg identifiers
Key ID: wlk_<32hex>             Key ID: wlk2_<alg>_<32hex>
```

**Transition:** Dual-support period; v1 keys valid until expiry; new workloads get v2 keys.

---

## 10. Post-Quantum Migration Planning

### 10.1 Threat Assessment

| Algorithm | Classical Security | Quantum Security (CRYSTALS) | Migration Priority |
|-----------|-------------------|----------------------------|-------------------|
| **RSA-2048** | ~112 bits | **Broken** (Shor's) | High (OIDC providers) |
| **RSA-3072** | ~128 bits | **Broken** | High |
| **ECDSA P-256** | ~128 bits | **Broken** | High |
| **Ed25519** | ~128 bits | **Broken** | High (collector signing) |
| **AES-256** | 256 bits | 128 bits (Grover's) | Medium (double key size) |
| **SHA-256** | 128 bits (collision) | 128 bits (collision) | Low (SHA-3 available) |

### 10.2 Migration Strategy (Per Cryptographic Agility and PQC)

| Phase | Action | Timeline |
|-------|--------|----------|
| **1. Inventory** | Catalog all crypto uses; identify PQ-vulnerable | Now |
| **2. Hybrid Profiles** | Design hybrid classical+PQ profiles (Ed25519+ML-DSA, RSA+ML-KEM) | Design phase |
| **3. Provider Alignment** | Coordinate with OIDC providers, AI providers on PQ support | Ongoing |
| **4. Collector v2** | Deploy hybrid signing; maintain v1 compatibility | When PQ libs mature |
| **5. Service Identity** | Migrate service keys to hybrid/PQ | After collector |
| **6. Data Encryption** | AES-256 → AES-256 (Grover mitigation: 256-bit keys sufficient) | Continuous |
| **7. Deprecation** | Retire classical-only algorithms after transition | 5-10 years |

### 10.3 No Unsupported Claims

- **No "quantum-resistant" claims** without NIST standardization and implementation validation
- **Hybrid approach** ensures classical security even if PQ algorithm flawed
- **Migration triggered** by NIST standardization + provider support + threat assessment

---

## 11. Algorithm Deprecation and Secure Downgrade Prevention

### 11.1 Deprecation Process

| Step | Action |
|------|--------|
| **1. Announce** | 2 releases before removal; document migration path |
| **2. Dual Support** | New algorithm preferred; old accepted with warning |
| **3. Monitoring** | Track usage of deprecated algorithm; alert on new usage |
| **4. Hard Deprecation** | Reject deprecated algorithm; return error with migration guide |
| **5. Removal** | Code paths removed; tests updated |

### 11.2 Downgrade Prevention

| Mechanism | Implementation |
|-----------|----------------|
| **TLS** | `SSL_OP_NO_SSLv2|SSLv3|TLSv1|TLSv1_1`; minimum TLS 1.2 |
| **JWT** | Reject `alg != RS256`; no algorithm negotiation |
| **Collector** | Message version fixed; v2 separate endpoint/path |
| **KMS** | Key policies enforce algorithm; no fallback |
| **Data Encryption** | Envelope includes `enc_alg`; decrypt rejects unknown/weak |

---

## 12. Verification Evidence (ADR-012, Cryptographic Verification Receipt)

### 12.1 Cryptographic Verification Receipt (Contract: `docs/contracts/cryptographic-verification-receipt-v1.md`)

```json
{
  "receipt_id": "cvr_<uuid>",
  "tenant_id": "tnt_<uuid>",
  "operation": "sign" | "verify" | "encrypt" | "decrypt" | "key_rotation" | "key_revocation",
  "algorithm": "Ed25519" | "AES-256-GCM" | "RSA-PSS-SHA256" | "ML-DSA-65",
  "key_ref": "key_<uuid>",
  "input_digest": "sha256:<64hex>",
  "output_digest": "sha256:<64hex>",
  "performed_at": "2026-12-06T10:30:00Z",
  "performed_by": "ps12/1" | "ai-gateway/1" | "outbox-publisher/1",
  "verification": {
    "method": "independent_recompute" | "hsm_attestation" | "merkle_inclusion",
    "verified_at": "2026-12-06T10:30:01Z",
    "verifier": "audit-verifier/1"
  }
}
```

### 12.2 Independent Anchoring (Target)

| Mechanism | Purpose |
|-----------|---------|
| **Merkle Tree** | Periodic root of audit events → external anchor |
| **KSI/Blockchain** | Keyless Signature Infrastructure / blockchain timestamp |
| **Cloud Notarization** | AWS QLDB / Azure Confidential Ledger / GCP |
| **Verification Receipt** | Proves inclusion in anchored log |

**Current State:** Not implemented. Awaits ADR-012 and PO-06/07.

---

## 13. Implementation Status Summary

| Capability | Status | Evidence |
|------------|--------|----------|
| Ed25519 Workload Signing | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:77-94`, `test_collector_http_contract.py` |
| Ed25519 Verification | **IMPLEMENTED AND VERIFIED** | Same |
| Collector HTTP v1 Contract | **IMPLEMENTED AND VERIFIED** | Frozen; `docs/contracts/collector-http-v1.md` |
| OIDC/JWT RS256 Validation | **IMPLEMENTED AND VERIFIED** | `backend/identity/auth.py:230-267` |
| JWKS Fetching/Validation | **IMPLEMENTED AND VERIFIED** | `backend/identity/auth.py:183-207` |
| Session Token Hashing | **IMPLEMENTED AND VERIFIED** | `backend/identity/auth.py:298` |
| Raw Evidence SHA-256 | **IMPLEMENTED AND VERIFIED** | `backend/events/service.py:312-317`, replay test |
| TLS Termination | **INFRASTRUCTURE** | Not in repo; edge responsibility |
| General KMS/Key Hierarchy | **DESIGNED, NOT IMPLEMENTED** | PS-12 abstraction only |
| Per-Tenant DEKs | **ARCHITECTURE REQUIREMENT** | PO-07, ADR-011 pending |
| Data Encryption at Rest | **NOT IMPLEMENTED** | Plaintext SQLite/PostgreSQL |
| Object Evidence Encryption | **NOT IMPLEMENTED** | No object store |
| Search Index Encryption | **NOT IMPLEMENTED** | OpenSearch adapter only |
| Backup Encryption | **NOT IMPLEMENTED** | No backup system |
| Service Identity Keys | **PROPOSED** | ADR-003 pending |
| Collector HTTP v2 / PQ | **CANDIDATE** | `docs/contracts/collector-http-v2-candidate.md` |
| Cryptographic Agility | **DESIGNED** | Algorithm identifiers in protocols |
| Post-Quantum Planning | **PLANNING** | `docs/architecture/cryptographic-agility-and-pqc.md` |
| Verification Receipts | **CONTRACT ONLY** | `docs/contracts/cryptographic-verification-receipt-v1.md` |
| Independent Anchoring | **ARCHITECTURE REQUIREMENT** | ADR-012 pending |

---

## 14. Open Decisions Blocking Cryptography/Key Management

| Decision | Impact | Status |
|----------|--------|--------|
| PO-06: Evidence authority/retention/hold | Evidence encryption, object storage, lifecycle | **OPEN** |
| PO-07: Per-tenant encryption/key ownership | KMS design, key hierarchy, envelope encryption | **OPEN** |
| PO-08: AI autonomy/data policy | AI provider credential management, data egress | **OPEN** |
| ADR-003: Service identity & auth | Service-to-service keys, signing, verification | **OPEN** |
| ADR-008: Evidence object storage | Object store encryption, key management | **OPEN** |
| ADR-011: Key lifecycle | Rotation, compromise response, import/export, HSM | **OPEN** |
| ADR-012: Recovery & anchoring | Backup encryption, tamper-evident anchoring, receipts | **OPEN** |
| ADR-016/017: Telemetry/SLO | Crypto operation monitoring, latency, error rates | **OPEN** |

---

## 15. References

- [Architecture Baseline v1.0](../final-architecture-approval.md) — §5, §7, Principle 12
- [Overall Technical Architecture Blueprint](../phase-2/overall-technical-architecture.md) — §3.1, §3.3, §7
- [Cryptographic Security Policy](../cryptographic-security-policy.md)
- [Cryptographic Agility and PQC](../cryptographic-agility-and-pqc.md)
- [Canonical Capability Registry](../canonical-capability-registry.md) — PS-12, XC-04
- [Product Owner Decision Register](../product-owner-decision-register.md) — PO-06, PO-07, PO-08
- [Phase 3.4 ADR Backlog](../phase-3.4-architecture-decision-backlog.md) — ADR-003, ADR-008, ADR-011, ADR-012, ADR-016, ADR-017
- [Collector HTTP v1 Contract](../../contracts/collector-http-v1.md)
- [Collector HTTP v2 Candidate](../../contracts/collector-http-v2-candidate.md)
- [Cryptographic Verification Receipt Contract](../../contracts/cryptographic-verification-receipt-v1.md)
- Backend implementation: `backend/events/service.py`, `backend/events/workloads.py`, `backend/identity/auth.py`, `backend/ai/`
- Tests: `tests/test_collector_http_contract.py`, `tests/test_event_ingestion.py`, `tests/test_ai_gateway.py`, `tests/test_provider_setup.py`