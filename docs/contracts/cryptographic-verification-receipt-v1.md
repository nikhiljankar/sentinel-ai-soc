# SENTINEL AI Cryptographic Verification Receipt v1

**Status:** Candidate receipt schema; not implemented.
**Schema identifier:** `sentinel.crypto-verification-receipt.v1`
**Purpose:** Preserve enough public verification material to independently verify a collector's signature over retained evidence, and enough separately anchored lifecycle metadata to assess whether the key was trusted at acceptance time.

This receipt is not the event schema, HTTP request, certificate, or a collector signature. It contains no private key. A mathematically valid collector signature is not the same as proof that the key was authorized or uncompromised at acceptance time.

## 1. Canonical artifact and digest

The receipt is an immutable UTF-8 JSON artifact serialized using [RFC 8785 JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785). Persist the exact canonical bytes. Every field under `receipt` is covered by `receipt.integrity.receipt_digest`, except the `integrity` object itself. The digest is SHA-256 over canonical JSON bytes of the receipt object with `integrity` omitted. Store its lowercase hex value.

The signed-input byte string is Base64url encoded without padding in the JSON. All binary values use canonical Base64url without padding unless explicitly specified as lowercase hex. Reject noncanonical encoding when verifying. The receipt records both exact signed-input bytes and the framing/profile identifier needed to independently reconstruct and compare them.

## 2. Receipt schema example

Fields below are normative for the candidate schema. Values in angle brackets are placeholders and not valid fixture values.

```json
{
  "receipt": {
    "schema": "sentinel.crypto-verification-receipt.v1",
    "receipt_id": "cvr_<opaque-id>",
    "created_at": "<server UTC RFC3339 timestamp captured during request handling>",
    "event": {
      "tenant_id": "ten_<tenant>",
      "event_id": "evt_<normalized-event>",
      "raw_event_id": "evt_<raw-observation>",
      "ingestion_id": "ing_<ingestion>",
      "evidence_id": "evd_<raw-evidence>",
      "body_length": 1234,
      "body_digest": {
        "algorithm": "sha-256",
        "encoding": "lowercase-hex",
        "value": "<64 lowercase hex characters>"
      }
    },
    "identity": {
      "tenant_id": "ten_<tenant>",
      "workload_id": "wli_<workload>",
      "source_id": "<registered source>",
      "source_instance_id": "<registered instance>"
    },
    "request": {
      "protocol_version": "collector-http-v2",
      "profile_id": "sentinel-collector-http-v2-mldsa65",
      "method": "POST",
      "path": "/api/v2/tenants/<tenant>/events",
      "workload_id": "wli_<workload>",
      "key_id": "wlk_<key-id>",
      "timestamp_text": "<exact timestamp header>",
      "nonce": "<exact nonce header>",
      "request_id": "req_<correlation-id>"
    },
    "signature": {
      "algorithm": "ML-DSA-65",
      "standard": "FIPS-204",
      "mode": "pure",
      "context_encoding": "empty",
      "encoding": "base64url-unpadded",
      "value": "<exact signature bytes>"
    },
    "signed_input": {
      "format": "sentinel-event-ingest-v2-lp32-v1",
      "encoding": "base64url-unpadded",
      "value": "<exact bytes passed to ML-DSA verify>",
      "digest": {
        "algorithm": "sha-256",
        "encoding": "lowercase-hex",
        "value": "<64 lowercase hex characters>"
      }
    },
    "key": {
      "tenant_id": "ten_<tenant>",
      "workload_id": "wli_<workload>",
      "key_id": "wlk_<key-id>",
      "profile_id": "sentinel-collector-http-v2-mldsa65",
      "algorithm": "ML-DSA-65",
      "public_key_encoding": "FIPS-204-raw",
      "public_key": "<exact public-key bytes, base64url-unpadded>",
      "public_key_fingerprint": {
        "algorithm": "sha-256",
        "encoding": "lowercase-hex",
        "value": "<64 lowercase hex characters>"
      },
      "lifecycle_record_id": "klr_<immutable-record-id>",
      "lifecycle_anchor_ref": "<external anchor locator>"
    },
    "verification": {
      "signature_result": "valid",
      "body_binding_result": "valid",
      "profile_binding_result": "valid",
      "tenant_binding_result": "valid",
      "verified_at": "<server UTC timestamp>",
      "verifier": {
        "name": "<provider and wrapper>",
        "version": "<exact release/build identifier>",
        "provider": "<provider/module identifier>",
      "build_digest": "<release artifact or SBOM digest reference>",
      "compliance_mode": "<non-fips or exact fips module and configuration reference>"
      }
    },
    "trust_at_acceptance": {
      "result": "authorized_at_acceptance",
      "accepted_at": "<server UTC timestamp captured in transaction before commit>",
      "policy_revision": "<tenant policy revision>",
      "key_lifecycle_sequence": "<sequence or immutable event reference>",
      "assessment": "<separate key status/validity assessment>"
    },
    "integrity": {
      "canonicalization": "RFC-8785",
      "receipt_digest": {
        "algorithm": "sha-256",
        "encoding": "lowercase-hex",
        "value": "<64 lowercase hex characters>"
      },
      "anchor_status": "pending",
      "anchor_ref": null
    }
  }
}
```

### V1 receipts

For a V1 request captured **after** receipt support is implemented, use the same schema with:

- `protocol_version: "collector-http-v1"`, `profile_id: "sentinel-collector-http-v1-ed25519"`, `algorithm: "Ed25519"`;
- public key encoding `Ed25519-raw-32`, signature encoding `lowercase-hex-64`;
- framing `sentinel-event-ingest-v1-lf-v1`, and exact V1 signing input bytes;
- exact original signature, request fields, and stored public key snapshot.

Existing historical events for which signature bytes and signing metadata were not recorded must instead have a migration/inspection status `signature_receipt_unavailable`. Never synthesize a collector signature or claim independent signature verification for them.

## 3. Independent verification procedure

An offline verifier must:

1. Validate the schema version, required fields, strict encoding, size bounds, and canonical JSON artifact.
2. Load the referenced immutable raw evidence and verify its length and declared body digest.
3. Reconstruct the signed input from the protocol version, profile, exact method/path/tenant/key/timestamp/nonce, and body digest using the named framing. Require byte-for-byte equality with `signed_input.value`.
4. Verify the signature using the embedded public key bytes, declared algorithm/profile, parameters, mode, and context. Do not infer the algorithm from key or signature length; do not try other algorithms.
5. Verify all receipt bindings: path tenant, identity tenant, key tenant, request workload, identity workload, key workload, event/evidence IDs, and profile must agree.
6. Separately verify the key lifecycle record and tenant policy at `accepted_at`, including issuance, not-before, expiry, revocation, compromise-effective time, and policy revision.
7. Verify the receipt digest and external anchor proof. Report signature validity, trust-at-acceptance, and anchor validity as separate results.

`timestamp_text` is a signed collector-supplied value subject to request skew policy. It is not a trusted timestamp. Because the receipt is committed atomically with the event, `accepted_at` is captured by the server immediately before commit; it is not a precise database commit timestamp and remains a server claim unless independently anchored. Revocation after acceptance does not make the signature mathematically invalid; compromise-effective time may change its trust interpretation.

## 4. Key lifecycle record

The referenced immutable lifecycle record must preserve:

- tenant, workload, key ID, profile, algorithm, public-key encoding and exact public-key bytes;
- issuer/provisioning actor, issuance/activation/not-before/expiry times, rotation predecessor/successor;
- append-only transitions `issued`, `activated`, `overlap_started`, `revoked`, `expired`, `disabled`, and any `compromise_reported` event;
- each transition's actor, reason, server time, effective time if different, and sequence/reference;
- tenant minimum-profile policy revision applicable at acceptance.

Never delete old public keys or rewrite key lifecycle rows. Record `revoked_at` (service stopped accepting) separately from `compromise_effective_at` (suspected start of compromise). A verification receipt embeds public-key bytes so it can still verify cryptographically if an operational key database is later unavailable; lifecycle evidence is still required to assess trust.

## 5. External tamper-evident anchor

### Decision

Use an independently administered append-only/WORM anchor for the **receipt digest and key-lifecycle event digest**, not for private keys or necessarily the full event body. Recommended service shape:

1. The application commits the raw evidence, event, audit/outbox, immutable receipt artifact, and pending anchor outbox item in one database transaction.
2. A separate anchor publisher sends `(receipt_id, receipt_digest, lifecycle_digest, created_at, tenant_id)` to a security-owned append-only log or object store with retention lock. The storage account, administrator role, KMS signing key, and audit trail are separate from application database administrators.
3. The anchor service returns an immutable object/log locator, immutable storage version, server receipt time, and signed batch manifest/proof. It uses a standard approved signing algorithm and managed key; it does not alter or re-sign the collector receipt.
4. The application appends anchor status `anchored` and reference only after proof verification. Failures retain `pending` or `failed`; retry with the same receipt digest is idempotent. Never rewrite the original receipt.
5. Offline verification fetches the receipt artifact and anchor proof, verifies the receipt digest against the external entry and verifies the anchor's signature/trust chain independently.

Use provider-supported SHA-256 and a standard detached signature for the batch manifest; do not design a bespoke hash combiner or signature. WORM access controls, retention mode, legal hold, recovery, and independent administrator boundaries must be tested. A plain co-located database digest is not a tamper-evident anchor.

The HTTP `202` for a newly accepted event may state `anchor_status: "pending"`; it guarantees the local transaction committed, not that external anchoring has completed. If policy requires anchor-before-acceptance, make the anchor synchronous and define its availability/latency behavior explicitly.

## 6. Retention and privacy

Retain receipt and lifecycle evidence at least as long as the referenced raw event evidence and any legal hold. Public keys, signatures, signed inputs, body digests, profile identifiers, and nonces are not private keys, but may reveal operational metadata; apply tenant-scoped access control, audit reads/exports, and do not place them in ordinary application logs. The receipt need not duplicate the full raw event body when it references immutable retained evidence by tenant/evidence ID and digest.

Do not store collector private keys, expanded private key material, seed bytes, signing-service credentials, or anchor signing private keys in receipts. Anchor keys belong to an independent KMS/HSM or equivalent signing boundary.

## 7. Schema evolution

- `sentinel.crypto-verification-receipt.v1` is immutable once approved. Unknown schema versions are rejected for verification, not guessed.
- Additive optional metadata requires a new compatible receipt version only if the canonicalization/hash rules remain explicit; otherwise create v2.
- Any change to signature algorithm, parameters, signature encoding, signed-input framing, digest, key encoding, trust fields, or canonicalization requires a new profile or receipt schema version and new conformance vectors.
- Preserve exact original receipt bytes and all old algorithms/decoders needed for evidence verification through the applicable retention period.
