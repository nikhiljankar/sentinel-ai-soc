# P3.4 Threat Intelligence — Implementation Plan (Founder Review, Amended)

**Status:** PROPOSED — amended after Founder review (conditions applied). Awaiting final Founder approval. No implementation started.
**Scope:** Tenant-scoped threat intelligence indicator (IOC) management and feed ingestion (CAP-3-009, CAP-3-010). Deterministic, not AI. Not gated by PO-08/ADR-014. Relevant to PO-09 (connector/feed ownership).

## Founder-approved conditions (all incorporated)
1. Separate canonical IOC identity, IOC versions, source observations and feed provenance; no feed silently overwrites another feed's verdict or confidence.
2. Strict normalization/validation for IPv4, IPv6, domains, URLs and SHA-256.
3. SSRF protections: destination validation, redirect validation, DNS/IP restrictions, timeouts, response-size limits, safe parsing.
4. Secure credential-reference handling, tenant-scoped access, secret redaction.
5. Source confidence, verdict conflicts, freshness and expiration semantics; no unsupported confidence aggregation formula.
6. Lookup populates existing `ThreatIntelContext` without unnecessary canonical event schema changes or automatic response actions.

## 1. Current completion state
- `backend/threat_intel/` = empty package (`__init__.py` docstring only). No service, API, migration, model, worker, or tests.
- Reusable structures: `ThreatIntelContext` (`verdict`, `indicators`, `sources`) in `backend/events/canonical.py`; `threat_intelligence` field in `backend/events/storage.py` + OpenSearch mapping.
- Capability catalog: CAP-3-009 (IOC mgmt), CAP-3-010 (feed ingestion) NOT-IMPL.
- No router registered in `backend/main.py`. Max migration v13 = correlation. No intel tables.
- No test coverage for threat intelligence.

## 2. Scope (bounded)
**In scope:**
- IOC indicator CRUD (tenant-scoped): type (ipv4, ipv6, domain, url, file_hash_sha256), normalized value, severity, confidence, source, first/last seen, expiration, tags, enabled.
- IOC versioning: canonical identity + immutable versions; published indicators never overwritten.
- Source observations: each feed's per-observation verdict/confidence recorded separately (no cross-feed overwrite).
- Feed provenance: feed source config, feed run audit, per-feed observation lineage.
- Feed ingestion: versioned feed source config, manual trigger fetch/parse/normalize/idempotent upsert, feed run audit.
- Enrichment lookup: observables → matching active indicators with verdict/confidence/source, populating `ThreatIntelContext`.
- Migration v14: intel tables + permissions `intel:read`, `intel:manage`.
- Tenant isolation (RLS-ready), RBAC, append-only audit, secret redaction, SSRF protections.

**Out of scope (deferred):**
- Automated feed scheduling/cron (PO-09 pending); STIX/TAXII; AI enrichment (P6 gated); blocking/enforcement (P4); frontend UI (ADR-020); unsupported confidence aggregation formula.

## 3. Data model (migration v14, proposed)

### Canonical IOC identity
Canonical IOC identity is the triple `(tenant_id, type, normalized_value)`. A canonical indicator exists once per tenant per type per normalized value.

### Uniqueness constraints
- `intel_indicators`: PK `(tenant_id, indicator_id)`, unique index on `(tenant_id, type, normalized_value)` — canonical IOC identity enforced at the DB level; duplicate indicator creation for an existing `(tenant_id, type, normalized_value)` is rejected with a conflict (409), pointing to the existing indicator. No silent upsert across canonical identity.
- `intel_indicator_versions`: PK `(tenant_id, indicator_id, version)`, FK to `intel_indicators`; immutable once published; new version created for each material change.
- `intel_source_observations`: PK `(tenant_id, observation_id)`, FK to `intel_indicators` and `intel_feed_sources`; idempotency key for observations from the same feed is `(tenant_id, feed_source_id, type, normalized_value)`; repeated feed observations of the same IOC create a new observation record (append-only), never overwrite an existing observation.
- Historical observations remain auditable: `intel_source_observations` is append-only; each observation carries `observed_at`, `feed_source_id`, `feed_run_id`, `verdict`, `confidence`, `observed_raw_value`; no observation row is updated or deleted after insert.

### Confidence ownership
Competing sources of truth for confidence are removed. Confidence ownership is per-source observation: each row in `intel_source_observations` carries its own `confidence` value owned by that feed's observation. `intel_indicators.confidence` is retained only as a canonical summary field (e.g. most severe / most recent contributing observation at publish time) and must never be treated as an aggregated, averaged, or cross-feed-derived value. Lookup reports per-source confidence from `intel_source_observations`; consumers decide how to interpret conflicts.

### Tables
- `intel_indicators(tenant_id, indicator_id, type, normalized_value, severity, confidence, expires_at, tags, enabled, created_at, updated_at, PK tenant_id+indicator_id, UNIQUE (tenant_id, type, normalized_value))` — canonical IOC identity.
- `intel_indicator_versions(tenant_id, indicator_id, version, ..., status, PK tenant_id+indicator_id+version, FK)` — immutable versions.
- `intel_source_observations(tenant_id, observation_id, indicator_id, feed_source_id, verdict, confidence, observed_at, feed_run_id, observed_raw_value, ..., PK)` — per-feed verdict/confidence, append-only, never overwritten by another feed.
- `intel_feed_sources(tenant_id, source_id, name, type, url, credential_ref, enabled, created_at, ...)` — credentials by reference only.
- `intel_feed_runs(tenant_id, run_id, source_id, started_at, finished_at, seen, inserted, updated, status, error, ...)` — append-only feed audit.
- `intel_indicator_hits(tenant_id, hit_id, indicator_id, observable_type, observable_value, source_event_id, occurred_at, ...)` — append-only lookup hit log.
- Permissions: `intel:read`, `intel:manage`.

## 4. Feed ingestion architecture

### SSRF protections (required security acceptance criteria)
- **HTTPS by default:** All feed fetch destinations must use HTTPS unless an explicit exception is approved and documented.
- **HTTP exception:** HTTP is permitted only through an explicitly approved exception with documented justification recorded in the feed source config; unapproved HTTP destinations are rejected at config validation time.
- **Feed destination approval:** Every feed destination URL must be approved/allowlisted before ingestion; destinations not on the allowlist are rejected.
- **DNS validation:** DNS results are validated before connecting; the resolved destination IP must be checked against the block list.
- **Validated IP connection:** The actual connection must use the validated destination IP; connections to unvalidated or unresolved destinations are aborted.
- **Redirect revalidation:** Every redirect destination is revalidated against the allowlist and block list before following.
- **DNS rebinding prevention:** DNS rebinding is prevented from bypassing validation (resolve-then-connect must not allow TTL-based rebinding between validation and connection; resolution is repeated immediately before connect, or the connection IP is pinned to the validated result).
- **Blocked destination classes:** Loopback, private (RFC1918 / RFC4193), link-local, multicast, reserved and unspecified IPv4/IPv6 destinations are blocked.
- **Cloud metadata endpoints:** Cloud metadata endpoints (e.g. 169.254.169.254 and equivalent) are explicitly blocked.
- **Limits:** Redirect count bounded (max 5), connect timeout bounded (e.g. 10s), read timeout bounded (e.g. 30s), response-size limit bounded (e.g. 10 MiB).
- **Safe failure behavior:** On SSRF violation, timeout, size limit exceedance, or parse failure, the feed run fails closed with an error recorded in `intel_feed_runs`; no partial data is ingested; no destination details are leaked in error messages beyond what is safe for audit.

### Feed ingestion architecture
- Manual trigger only (no scheduling).
- Feed source config stores URL + credential reference (never raw secret).
- Destination validation: allowlisted schemes (http only via approved exception, https default), no private/link-local/multicast/reserved IPs, no loopback.
- Redirect validation: same allowlist, max redirect count, no redirect to private/reserved destinations.
- DNS/IP restrictions: block private ranges (RFC1918), loopback, link-local, multicast; no DNS rebinding assumptions.
- Timeouts: connect/read bounded; response-size limit bounded; safe content-type/parse validation.
- Normalization before upsert; idempotent by (feed_source_id, type, normalized_value); each feed's observation recorded separately in `intel_source_observations` — never overwrites another feed's verdict/confidence.
- Credential reference resolved at fetch time; never logged, never returned in API responses.

## 5. Approved secret-management mechanism
- `credential_ref` is a reference to a secret, never a plaintext secret. No raw secret is stored in any intel table.
- Resolver interface: the feed fetcher resolves `credential_ref` at fetch time through an abstracted secret resolver; the interface must support lookup by reference and tenant-scoped authorization checks.
- Authorization checks: the resolver enforces tenant-scoped reference ownership and access — a tenant can only resolve references it owns; cross-tenant reference resolution is denied.
- Secrets must never appear in API responses, logs, exceptions, or audit payloads.
- No assumption of Vault, KMS, or another specific product being installed or approved. The resolver is pluggable and configured per deployment.
- If no approved secret-management mechanism exists, authenticated feed fetching remains disabled until one is approved; unauthenticated (public) feed fetching is unaffected.

## 6. Lookup behavior

### Deterministic lookup semantics
- **Active vs disabled indicators:** Only `enabled = true` indicators participate in lookup; disabled indicators are excluded.
- **Published vs unpublished versions:** Lookup matches against the current published version of an indicator; unpublished/draft versions are excluded from lookup results.
- **Expired indicators:** Indicators with `expires_at` in the past are excluded from lookup.
- **Stale source observations:** Source observations are never silently dropped as "stale" by lookup; each observation retains its `observed_at` timestamp and is reported as-is. Lookup does not filter observations by age unless an explicit freshness parameter is supplied.
- **Multiple feeds reporting the same IOC:** All contributing source observations for the matched indicator are preserved and reported separately; no feed's verdict or confidence is collapsed or overwritten.
- **Conflicting verdicts and different confidence values:** Conflicting verdicts and different confidence values are reported per source; lookup does not silently average confidence or collapse conflicting verdicts into a single unsupported result. Consumers decide how to interpret conflicts.

### ThreatIntelContext population
Lookup input: observables (type + value), normalized identically to ingestion. Lookup matches active, non-expired, published indicators by `(type, normalized_value)` for the requesting tenant. Multiple matches are resolved by a documented deterministic rule (e.g. most recent `updated_at`, then highest severity) — no unsupported confidence aggregation formula; each contributing source is listed with its own verdict and confidence. Output populates `ThreatIntelContext` (`verdict`, `indicators`, `sources`) — no canonical event schema change, no automatic response action, read-only enrichment for detection/correlation (P3). Lookup is read-only.

### Hit logging
Append-only hit logged in `intel_indicator_hits`.

### Fail-closed
Lookup error returns empty context, never blocks ingestion/detection.

## 7. Normalization & validation
- IPv4: dotted-quad, octets 0-255, no leading-zero ambiguity.
- IPv6: full/short form, zone IDs rejected.
- Domain: RFC-compliant labels, length bounded, punycode for IDNA, no trailing dot ambiguity.
- URL: scheme http/https only, host validated, path/query bounded, fragments stripped.
- SHA-256: exactly 64 lowercase hex chars.
- Invalid observables rejected with bounded error; never silently coerced.

## 8. Semantics
- Source confidence: per-observation value on `intel_source_observations`; no cross-feed aggregation formula invented.
- Verdict conflicts: each feed's verdict retained separately; lookup surfaces contributing sources and their verdicts; consumers decide.
- Freshness/expiration: `expires_at` on indicator; expired indicators excluded from lookup; versions immutable once published.

## 9. Security controls
- Tenant-scoped queries (`tenant_id` on every table; RLS-ready).
- RBAC: `intel:read` → security_analyst/tenant_admin; `intel:manage` → tenant_admin.
- Credential reference handling: secrets never stored in intel tables; reference resolved at fetch time; secret redaction in logs/API/audit.
- SSRF: destination/redirect/DNS/IP/timeout/size/parse controls (see §4).
- Immutable published indicators: new version only, never overwrite.
- Append-only feed run + hit audit; fail-closed lookup.
- No credential or secret values in indicators/observables.

## 10. Dependencies
- P1: tenants, RBAC, audit (`append_event_audit`).
- P2: canonical `ThreatIntelContext`, storage patterns.
- P3: detection/correlation consume lookup output (read-only, no coupling).
- PO-09: future automated feed scheduling (out of scope).
- Not dependent on PO-08/ADR-014 (not AI).

## 11. Testing strategy
- Unit: indicator normalization/validation (IPv4/IPv6/domain/URL/SHA-256 edge cases), validation rejection, lookup matching, SSRF destination/redirect validation, credential redaction.
- Integration: CRUD APIs, publish/immutability, tenant isolation (cross-tenant deny 404 + audit), feed upsert idempotency, multiple-source conflict retention (each feed's verdict/confidence preserved), feed run audit, hit logging, migration v14 forward/rollback on isolated SQLite temp DB, canonical IOC identity uniqueness `(tenant_id, type, normalized_value)`.
- Security: RBAC enforcement, tenant-scope mismatch, secret redaction, SSRF defense cases (private/reserved/loopback/multicast destinations, redirect to private, oversized response, blocked scheme, cloud metadata endpoints, DNS rebinding), expiry exclusion, published-version immutability, disabled/unpublished indicator exclusion.
- Performance: lookup indexed by (type, normalized_value); batch lookup bound.
- Acceptance: migration applies after v13 on isolated SQLite; rollback tested.

### Acceptance-test baseline
- The historical reported baseline was 261 passed, 11 skipped, 0 failures. These figures are historical reported results, not independently verified current results.
- Requirement: capture the actual full-suite baseline immediately before P3.4 implementation.
- No new unexplained skips.
- No increase in failures.
- All new P3.4 tests pass.
- PostgreSQL/RLS tests are not counted as passing when skipped.
- Any baseline difference must be documented and explained.

## 12. Acceptance criteria (Founder sign-off)
1. Canonical IOC identity `(tenant_id, type, normalized_value)` enforced; duplicate creation rejected with conflict.
2. Indicator create/list/get/update/deactivate with tenant isolation.
3. Published indicators immutable; versioning supported; no silent overwrite.
4. Each feed's verdict/confidence preserved separately (no cross-feed overwrite); idempotency key `(tenant_id, feed_source_id, type, normalized_value)`.
5. Feed ingestion idempotent; re-ingest same feed → no duplicates; feed run audited.
6. Enrichment lookup returns matching active indicators; expired/disabled/unpublished excluded; populates `ThreatIntelContext`; no canonical event schema change; no automatic response; per-source verdict/confidence retained; no confidence averaging or verdict collapsing.
7. Normalization rejects invalid IPv4/IPv6/domain/URL/SHA-256; accepts valid edge cases.
8. SSRF defenses block private/reserved/loopback/multicast destinations, bad redirects, oversized responses, blocked schemes, cloud metadata endpoints, DNS rebinding; HTTPS default with approved HTTP exception only.
9. Credentials never logged/returned; reference-only handling; tenant-scoped reference ownership; if no approved secret-management mechanism exists, authenticated feed fetching disabled.
10. Migration v14 applies cleanly after v13 on isolated SQLite + rollback tested.
11. All new tests pass; full suite baseline captured before implementation; no new unexplained skips; no increase in failures; PostgreSQL/RLS tests skipped are not counted as passing; baseline differences documented and explained.

## 13. Approval gates
- Founder: approve this amended P3.4 scope/plan before implementation.
- XC-03/IPSA: security review (tenant isolation, feed credentials/SSRF, immutability) before production exposure.
- No PO-08/ADR-014 dependency (not AI).
- PO-09 noted for future automated feed scheduling (out of scope).

## 14. Implementation batches (parallel vs sequential)
**Independent (parallel-safe):**
- IOC models + normalization/validation logic.
- Test fixtures for normalization edge cases and SSRF cases.
**Sequential (shared-file conflicts):**
1. Migration v14 + indicator service (CRUD, versioning, immutability, source observations, canonical identity uniqueness).
2. Feed source config + feed ingestion (SSRF protections, credential reference, idempotent upsert, provenance).
3. Indicator API + RBAC + audit.
4. Enrichment lookup service + API + tests.
No migrations executed against user databases; no commits/pushes/deploys in this plan.

## Change summary (amendment)
- Defined canonical IOC identity as `(tenant_id, type, normalized_value)`; duplicate creation rejected with conflict; uniqueness constraint `(tenant_id, type, normalized_value)`; idempotency key `(tenant_id, feed_source_id, type, normalized_value)`; repeated feed observations append new records; historical observations append-only and auditable; confidence ownership per-source observation; canonical `confidence` field retained only as summary, not aggregated.
- Strengthened SSRF protections as required acceptance criteria: HTTPS default, HTTP via approved exception with justification, feed destination allowlist, DNS validation before connect, validated IP connection, redirect revalidation, DNS rebinding prevention, blocked loopback/private/link-local/multicast/reserved/unspecified IPv4/IPv6, cloud metadata endpoints blocked, redirect count/connect/read timeouts/response-size limits, safe failure behavior.
- Clarified `credential_ref` as reference-only; resolver interface with tenant-scoped authorization; secrets never in API responses/logs/exceptions/audit; no Vault/KMS assumed; authenticated feed fetching disabled if no approved secret-management mechanism.
- Defined deterministic lookup semantics: active/disabled, published/unpublished, expired, stale source observations, multiple feeds, conflicting verdicts/confidence; per-source reporting preserved; no averaging or collapsing; `ThreatIntelContext` population specified; lookup read-only, no schema change, no automatic response.
- Replaced arbitrary baseline `≥203 passed, ≤10 skipped` with: capture actual full-suite baseline before implementation; historical reported 261 passed/11 skipped/0 failures (not independently verified); no new unexplained skips; no increase in failures; all new P3.4 tests pass; PostgreSQL/RLS skipped tests not counted as passing; baseline differences documented and explained.
- Updated data model and uniqueness constraints, feed ingestion architecture, SSRF and credential security, lookup semantics, testing strategy, acceptance criteria, acceptance-test baseline, implementation batches, and approval gates.
- Kept P3.4 scope bounded: no AI enrichment, automated feed scheduling, enforcement, frontend integration or unrelated architecture changes.
