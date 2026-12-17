# Collector HTTP v1 conformance vectors

`vectors.json` is the shared language-neutral fixture set for the collector HTTP v1 contract. All credentials are deterministic test-only Ed25519 material. Never provision the included seed or key in a real environment.

## Fixture structure

- `test_only_key` gives the raw 32-byte private seed and raw 32-byte public key as lowercase hex. Runtime application tests should install only the public key in their isolated test database.
- `fixed_server_time_unix_seconds` is the clock value required for timestamp boundary vectors.
- Each vector has a stable `id` and a description.
- `request.body_utf8` is the exact UTF-8 request body. `request.body_hex` is the same sequence encoded as lowercase hex; `request.body_sha256` hashes those exact body bytes.
- `request.method`, `request.path`, and `request.headers` are the HTTP request values. `Content-Type` is included in the header map.
- `signing` records the method, path, timestamp, nonce, body digest, UTF-8 signing message, message hex, public key, and presented signature. For `modified_body`, `signed_body_utf8` and `signed_body_hex` preserve the original bytes covered by the signature; the request body is the tampered version. For all other vectors, the signing body is the request body.
- `signature_verifies_for_signing_message` records whether the signature cryptographically verifies against the exact message the signer used. `signature_verifies_for_request` records whether it verifies against the request actually presented to the service.
- `expected` records HTTP result (or route/verifier rejection), any setup request needed for duplicate/replay scenarios, and a `persistence` object. `nonce_consumed` means this attempt inserted a nonce row that committed; `authenticated_audit` is a list of guaranteed ingestion-path audit `{action, outcome, reason}` objects (it does not enumerate detection audits); `raw_evidence_created`, `outbox_created`, and `detection_invoked` are booleans; `event_records_created` is the number of event rows created by this attempt. A replay does not insert a nonce even though the original request's nonce row remains.

## Consumer guidance

Python and Rust conformance tests should independently:

1. Decode `request.body_hex` and compare it byte-for-byte with UTF-8 encoding of `request.body_utf8`.
2. Recompute request SHA-256 and compare with `request.body_sha256`.
3. Reconstruct the signing message from `signing.method`, `signing.path`, timestamp, nonce, and the signed body digest; compare both UTF-8 bytes and hex with the fixture.
4. Derive the Ed25519 public key from the test seed and verify the presented signature. Invalid-signature and tampered-request vectors intentionally fail request verification.
5. Run HTTP vectors with the fixed clock and isolated workload rows. For `setup` values, execute the prerequisite request before the vector under test.
6. Assert the expected response and tenant-scoped database side effects using the structured `expected.persistence` fields. For cases with `setup`, compare side-effect deltas for the vector under test after performing its setup request.

The `modified_method` vector targets verifier behavior separately: the current API router returns 405 for `PUT` before service authentication. A service-level signature check using the actual `PUT` must reject the signature produced for `POST`.

The maximum body vector includes its full body string and full hex representation. It is exactly 262,144 bytes and should be exercised through the real bounded HTTP request path, not only by testing the size constant.
