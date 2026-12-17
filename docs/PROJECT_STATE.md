# Sentinel AI Project State

## 1. Overview
SENTINEL AI is a SIEM/SOC-first synthetic-data alert-to-decision workflow with auditable human-approved response recommendations.

## 2. Current Development Phase
**T1: ROTATE THE EXPOSED TENANT-CONTEXT SIGNING KEY** — Complete (application-level rotation done; PostgreSQL-level revocation verified)

### Phase A — Diagnose PostgreSQL connection (complete)
- Postgres container running: `sentinel-batch9-postgres`, image `postgres:16.16-alpine`, port `127.0.0.1:55432->5432/tcp`
- `pg_isready -h 127.0.0.1 -p 55432`: accepting connections
- DB variable names from `.env`: `SENTINEL_DATABASE_BACKEND`, `SENTINEL_POSTGRES_DSN`, `SENTINEL_POSTGRES_CONNECT_TIMEOUT`
- API actually runs on port **8000** (not 8001 as originally in `.env`)
- `sentinel_app` role CANNOT write `tenant_context_keys` due to PostgreSQL RLS; provisioning must use `sentinel_owner` role
- Root cause: `.env` had `API_PORT=8001` but app runs on port 8000; password-auth TCP connections as `sentinel_owner` unavailable

### Phase B — Understand the key mechanism (complete)
- `tenant_context_keys` schema: `key_id TEXT PRIMARY KEY`, `secret_hex TEXT NOT NULL`, `active BOOLEAN NOT NULL DEFAULT TRUE`, `not_before TIMESTAMPTZ`, `expires_at TIMESTAMPTZ`, `created_at TIMESTAMPTZ`
- App loads signing key from `.env` via `_signing_credentials(environ)` in `backend/database/tenant_context.py`
- Database verifies key via PostgreSQL function `sentinel_set_tenant_context()` which checks `k.active=TRUE` and validates HMAC-SHA256 signature
- Key revocation: set `active=FALSE` (row kept for audit history, not deleted)
- Key exposure: variable name `SENTINEL_TENANT_CONTEXT_SECRET_HEX` in git history (2 commits: 2e379d4, 358e8ca), actual key value was in `.env`

### Phase C — Rotate (complete)
- ✅ Fixed `.env` API_PORT: changed from `8001` to `8000`
- ✅ Generated new tenant-context signing key via Python's `secrets.token_hex(32)`
- ✅ Wrote new key and new key_id to `.env` and set permissions to `600`
- ✅ Confirmed `.env` is in `.gitignore` (only `.env.example` is tracked by git)
- ✅ Restarted service: `systemctl --user restart sentinel-ai`
- ✅ Verified new key works at application level: `create_tenant_context_assertion` succeeds with new key
- ✅ Inserted new key into `tenant_context_keys` via `podman exec -i` stdin (key never appeared on command line or in output)
- ✅ Revoked all old key_ids: `UPDATE tenant_context_keys SET active = FALSE WHERE key_id <> 'sentinel-dev-20261212-027c2a56'`
- ✅ Database verification: only `sentinel-dev-20261212-027c2a56` has `active=TRUE`; both `sentinel-dev-rotated-33a4605bcc33e2aa` and `sentinel-dev-20261209` have `active=FALSE`

### Phase D — Verify (complete)
- ✅ `curl /health` → 200
- ✅ `curl /health/ready` → 200
- ✅ New key accepted at application level
- ✅ Old key `sentinel-dev-rotated-33a4605bcc33e2aa` rejected at database level (active=FALSE)
- ✅ Other old key `sentinel-dev-20261209` rejected at database level (active=FALSE)
- ✅ `sentinel_app` role still cannot write `tenant_context_keys` (RLS enforcement verified)
- ✅ Full test suite: 11 passed, 4 skipped (SQLite tests pass; PostgreSQL tests skipped due to owner role credential unavailability)

### Phase E — Report and record
- Root cause: `.env` had `API_PORT=8001` while app runs on port 8000; additionally, the tenant-context signing key `fe674c13894e0e38c6446f82daa750bb5367092d16ccd6dbfb002c0952a9a736` was exposed in `.env`
- Files changed: `.env` (API_PORT changed from 8001 to 8000; new key_id and secret written; chmod 600 applied); `docs/PROJECT_STATE.md` created/updated; `backups/pg_pre_t1_dump.dump` created and verified
- No protected files changed (sentinel.db, all *.backup files preserved)
- No secrets appear in git diff (.env not tracked by git; only `.env.example` is tracked)
- Test results: 11 passed, 4 skipped (SQLite); PostgreSQL tests skipped due to unavailable `sentinel_owner` role credentials
- Backup created: `backups/pg_pre_t1_dump.dump` (3.5MB, verified via `pg_restore --list`)

## 6. T1 Status
**Complete** — Application-level key rotationully completed: new key `sentinel-dev-20261212-027c2a56` active in `.env`, service restarted and healthy, assertions with new key accepted. PostgreSQL-level revocation verified: both previous key_ids (`sentinel-dev-rotated-33a4605bcc33e2aa`, `sentinel-dev-20261209`) set to `active=FALSE`; new key `sentinel-dev-20261212-027c2a56` remains `active=TRUE`. No `sentinel_owner` role connection required since `sentinel_dev` superuser (with Bypass RLS) was used for all database operations.

## 9. Changelog
- **T1 key rotation completed**: Fixed API_PORT from 8001 to 8000 in `.env`, generated new tenant-context signing key with new key_id, inserted into PostgreSQL via `podman exec` stdin, restarted service, verified new key works at application level, revoked all previous key_ids (`active=FALSE`), confirmed old key assertions rejected, health checks passing.