# SENTINEL AI — Security Baseline Audit (v1 gate, Gate 1)

**Date:** 2026-12-11
**Scope:** branch `wip/idp-trust-and-broker` at commit `2e767df`, plus the full history of all 3 GitHub branches (16 commits)
**Method:** read-only. Code review, automated scanners, and the full test suite run on SQLite and on a disposable PostgreSQL 16.
**Repository changes made by the audit:** none, except adding this report and `tools/vm_security_checks.sh`.

---

## 1. Summary

| # | Check (v1 gate) | Result |
|---|---|---|
| S1 | No secrets in code or Git history | **PASS, one cleanup item.** Only one already-revoked key is in history (see F4). |
| S2 | Every endpoint requires authentication | **PASS.** 69 of 69 business endpoints return 401 without a token; only `/`, `/health*` and `/ready` are open. |
| S3 | Tenant isolation (PostgreSQL RLS) | **PASS in tests.** `tests/test_postgres_rls.py` passes on real PostgreSQL 16. |
| S4 | The app connects as a non-superuser role without BYPASSRLS | **PASS (live VM verified).** The live `.env` uses `sentinel_app` (rolsuper=f, rolbypassrls=f). |
| S5 | RBAC | **PASS in tests** (API security and identity tests pass) |
| S6 | Append-only audit | **PASS in tests** |
| S7 | Dependency vulnerabilities | **PASS.** pip-audit: 0 known; npm audit: 0 |
| S8 | Static analysis | **PASS after review.** 60 bandit B608 warnings, all reviewed; runtime SQL is parameterized. False positives. |
| S9 | Dynamic web scan (OWASP ZAP) | Not run yet (needs the running API) |
| S10 | DB, broker and search not reachable from the network | **PASS (live VM verified).** The API, PostgreSQL, Redpanda, OpenSearch and Keycloak are published on 127.0.0.1 only. |
| S11 | Backup restore actually works | Not run yet |
| S12 | Key rotation procedure | **PASS.** `tools/rotate_tenant_context_key.py`, verified on the live VM |
| — | JWT / OIDC verification | **PASS** (see section 3) |

**Test suite before fixes:** SQLite **409 passed, 0 failed, 22 skipped**. PostgreSQL subset: **31 passed, 3 failed** (F1, F2).
**After the F1 and F2 fixes (schema v27):** full suite with PostgreSQL 16 **427 passed, 0 failed, 5 skipped** (4 need Podman real infrastructure, 1 is an opt-in fixture).
(The earlier agent report of "11/11 = full suite" was wrong. It ran 2 test files out of 41.)

---

## 2. Findings (fix in this order)

### F1 — HIGH — Signed event ingestion fails on fresh PostgreSQL databases — **FIXED (schema v27)**
- **Where:** `backend/events/service.py:196` calls `public.sentinel_bound_collector_metadata()`.
- **Problem:** the function is defined only in the hand-applied `backend/database/collector_metadata.sql` (WIP commit `5055a83`). No migration, script or CI step installs it.
- **Effect:** the live VM database has the function because it was applied by hand, so live ingestion works (verified). Every **fresh** PostgreSQL database (new server, CI, tests) lacks it, and every signed event gets **503 "Event persistence unavailable"**.
- **Proof:** `test_postgresql_application_auth_assets_events_detection_audit` and `test_postgresql_finding_status_guard_uses_active_tenant_grants` fail with exactly this error.
- **Fix applied:** migration v27 (`install_bound_collector_metadata` in `backend/database/workload_schema.py`) installs the same function in the application schema: SECURITY DEFINER, fixed `search_path=pg_catalog,<schema>,pg_temp`, EXECUTE for `sentinel_app` only, no PUBLIC grant. It uses `CREATE OR REPLACE`, so it is safe on the live database where the function already exists. Ingestion now calls the schema-local name. A regression test in `tests/test_postgres_rls.py` fails without v27 and passes with it.

### F2 — LOW — Outdated test — **FIXED**
- **Where:** `tests/test_postgres_infrastructure.py:204` expects 4 default roles in `tenant_default`; the migrations now create 5.
- **Fix applied:** the test now asserts the five exact role names (the 5th is `incident_reviewer`, added by v26).

### F3 — MEDIUM — Signing keys stored as plain text in the database — **MITIGATED 2026-12-15 (backups); at-rest encryption open**
- **Where:** `tenant_context_keys.secret_hex`.
- **Effect:** anyone who reads the database or a backup gets valid signing keys. This already happened: a `pg_dump` pushed to GitHub exposed the active key.
- **Mitigation now:** treat every database backup as a secret (`backups/` is git-ignored with `chmod 700`; encrypt backups that leave the VM). Rotate with the script after any exposure.
- **Done 2026-12-15:** `tools/migrate_as_owner.py` and `tools/ops/backup_restore_drill.py` dump with `--exclude-table-data=tenant_context_keys`; the drill fails if the restored copy contains any key row; after a restore a new key is issued with the rotation script. The app role cannot read the table.
- **Still open (G2.3b):** the live table still holds the key in plain text for superuser/owner readers. Design: keep the key out of table data, for example by supplying it through a server-side setting only the superuser can read, or encrypt the column with a key held outside the database.

### F4 — LOW — A revoked key value is in a document and in GitHub history
- **Where:** `docs/PROJECT_STATE.md` line 45 contains the original exposed key (`fe674c…`). It is revoked and rejected by the database.
- **Fix:** remove the value from the document. Rewriting Git history is **not needed**, because the key no longer works.

### F5 — LOW — API documentation is public — **FIXED 2026-12-15**
- `/docs`, `/redoc` and `/openapi.json` return 200 without login.
- **Fix:** disable them when `SENTINEL_ENV=production` (`FastAPI(docs_url=None, redoc_url=None, openapi_url=None)`).
- **Done:** off by default everywhere; enabled only with `SENTINEL_API_DOCS=1`. Scanners use `tools/ops/export_openapi.py` (offline export). Test: `tests/test_security_headers.py`.

### F6 — LOW — Development defaults in `docker-compose.yml`
- Fallback passwords such as `sentinel_owner_dev_pw` are hard-coded, and the API port is published as `"8000:8000"`, which listens on all interfaces.
- **Fix:** remove the password fallbacks (fail if unset) and use `"127.0.0.1:8000:8000"`.

### F7 — INFO — Asset search wildcards
- `backend/assets/repository.py:15`: `%` and `_` typed into search are not escaped, so they act as wildcards. This is not a security hole, just a minor correctness and performance issue.

---

## 3. What was reviewed and found solid

- **JWT verification** (`backend/identity/auth.py`): only RS256 is allowed; issuer and audience are enforced; `exp`, `sub`, `iss` and `aud` are required; RSA keys must be at least 2048 bits; the token size is capped. The unverified read (`_untrusted_claims`) only picks the identity provider. The principal is built from the **verified** claims (`_resolve_principal`).
- **Tenant context:** the database function `sentinel_set_tenant_context` checks that the key is active and inside its validity window, checks the HMAC signature, checks membership, and prevents replay through `tenant_context_used_assertions`.
- **SQL:** request paths use `?` parameters; dynamic SQL parts are fixed strings; update field names come from Pydantic models with `extra="forbid"`.
- **Database roles** (`postgres_init/01_roles.sql`): `sentinel_app` and `sentinel_owner` are NOSUPERUSER, NOCREATEDB and NOCREATEROLE.
- **No CORS middleware**, so the API is not opened to other origins.

---

## 4. Still to do for Gate 1

1. ~~VM checks~~ done: S4 and S10 pass.
2. ~~F1 and F2~~ fixed. On the VM, apply v27 with the explicit migration command, as the owner role, after a verified backup.
3. S11: restore `backups/pg_pre_t1_dump.dump` into a scratch database and run the app's readiness check against it.
4. S9: run an OWASP ZAP baseline scan against the running API.
5. Fix F4–F6.

## 5. OWASP ZAP scan (G2.2) — 2026-12-15

`tools/ops/zap_scan.sh`: active + passive scan of all 74 documented endpoints on an isolated API copy, signed in as an
admin with the real tenant path. First run: 0 High, 0 Medium; Low "X-Content-Type-Options missing" (x10) — fixed by
`backend/core/security_headers.py` (nosniff, DENY framing, CSP default-src 'none', no-referrer, no-store on /api/, HSTS on
HTTPS). Re-scan: 0 High, 0 Medium, 0 server crashes. Remaining Low "XSS weakness (persistent in JSON response)": a stored
string is echoed inside JSON; accepted — responses are `application/json` with nosniff and CSP, and the React UI escapes output.

VM re-run with the current ZAP container (2026-12-15) found 909 server errors and "Application Error Disclosure"
on correlation rule endpoints: `configuration` keys were read before validation (KeyError), rule validation errors
were not mapped to 4xx, and `version` had no upper bound (OverflowError). Fixed in `backend/correlation/api.py` and
`service.py` (422 for invalid rules, 409 for duplicates, version <= 2^31-1). New regression test
`tests/test_api_robustness.py` sends 800+ hostile requests to every documented endpoint and fails on any 500 or
unhandled exception (it reports 30 crashes without the fix). Local ZAP re-scan: 0 High, 0 Medium, 0 server crashes.

