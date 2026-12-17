# PostgreSQL compatibility audit

## Boundary and current selection

The application repositories and domain services are shared. They obtain
connections from `backend.database.connection`, whose default remains the
existing SQLite backend. PostgreSQL is selected only when
`SENTINEL_DATABASE_BACKEND=postgresql` and `SENTINEL_POSTGRES_DSN` are
explicitly supplied. Verification uses an isolated PostgreSQL schema and does
not migrate or switch the live SQLite database.

The PostgreSQL connection wrapper owns parameter conversion, known SQL
translations, row compatibility, transaction integration, and driver-error
mapping. PostgreSQL-specific migration trigger functions are generated at the
migration boundary; application services are not duplicated.

## SQLite assumption classifications

| Class | Finding | Disposition |
|---|---|---|
| A — cross-backend behavior | Shared repositories use SQLite `?` placeholders. | Translated to psycopg `%s` parameters outside quoted text; values remain bound parameters. |
| A — cross-backend behavior | Shared insert paths use `INSERT OR IGNORE`. | Translated to PostgreSQL `ON CONFLICT DO NOTHING`; affected-row checks remain in the repository. |
| A — cross-backend behavior | Member listing used `GROUP_CONCAT(DISTINCT ...)` and grouped only by user ID. | Aggregate maps to `STRING_AGG`; the repository groups every selected nonaggregate field for PostgreSQL correctness. |
| A — cross-backend behavior | Authorization audit IDs use `lower(hex(randomblob(16)))`. | The connection boundary maps this known expression to a PostgreSQL-generated hexadecimal identifier. |
| A — cross-backend behavior | Emergency recovery replay checks use SQLite `json_extract`. | The connection boundary maps the supported scalar JSON path to PostgreSQL JSONB extraction. |
| A — cross-backend behavior | Administrator bootstrap uses `BEGIN IMMEDIATE`. | The connection boundary maps it to PostgreSQL `BEGIN`; PostgreSQL has no SQLite-style immediate write lock. |
| A — cross-backend behavior | Migrations use SQLite `PRAGMA` metadata and trigger syntax. | Table metadata uses PostgreSQL `information_schema`; append-only and state-transition triggers are installed as PL/pgSQL functions. SQLite file integrity/foreign-key checks stay on the SQLite migration path. |
| A — cross-backend behavior | Repositories depend on SQLite row iteration, named lookup, `executemany`, `in_transaction`, and SQLite exception handling. | The wrapper supplies compatible row access and transaction properties, supports cursor-based batch execution, and maps psycopg failures to the existing database-error contract. |
| A — cross-backend behavior | Timestamps, boolean parameters, and binary evidence cross the connection boundary. | Datetimes are serialized consistently for the existing text columns; Python booleans are passed natively; event evidence uses ordinary bytes accepted by both backends. |
| B — backend-specific | SQLite enables foreign keys and busy timeout and uses `BEGIN IMMEDIATE`. | These connection settings remain in `SQLiteBackend`. PostgreSQL enforces its native constraints and transaction semantics. |
| B — backend-specific | SQLite migrations create verified, non-overwriting file backups and run SQLite integrity checks. | These protections remain intact for SQLite. PostgreSQL migrations use isolated schema transactions and do not attempt SQLite file backups. |
| B — backend-specific | `SQLiteRetryStateStore` persists Kafka retry attempts to a separate SQLite file. | It is an infrastructure retry store, not the application's selected persistence backend or the live control-plane database. |
| C — test-only | Migration, API, and fixture helpers use direct `sqlite3` calls, PRAGMAs, and SQLite row factories. | Retained as the SQLite regression suite; real PostgreSQL behavior is tested in `tests/test_postgres_infrastructure.py`. |
| D — documentation-only | Architecture and testing documents describe backend selection and verification. | Updated to record the current opt-in PostgreSQL boundary and distinguish fake-client tests from real-service tests. |
| E — intentional SQLite compatibility | SQLite remains the default backend and existing file-backed behavior remains supported. | No live migration or backend switch is performed by PostgreSQL tests. |

## Verified migration and application paths

The real PostgreSQL tests create random schemas in the isolated verification
database, apply migrations 1 through 8, confirm version tracking and repeat
migration idempotently, and drop their test schemas. They exercise the actual
shared bootstrap and HTTP application repositories, including authentication,
tenant context, RBAC, assets, signed event persistence, canonical records,
outbox state, detection, alert transitions, and audit records. Failure cases
cover transaction rollback, outbox failure rollback, cross-tenant foreign keys,
duplicate event idempotency, and append-only audit enforcement.

SQLite and PostgreSQL share migration versions 1 through 9. SQLite applies v7
to add findings and append-only finding transition tables, then v8 to add
tenant-qualified alert links and v9 to guard audited finding status changes;
PostgreSQL applies the same migrations through
the trigger translation boundary. Backend
differences are limited to transaction, metadata, backup, and trigger DDL
mechanics; no backend-specific version numbering is intended.

The suite separately probes native boolean binding, row access, parameter
binding, JSON extraction, metadata lookup, commit/rollback, and tenant-scoped
foreign keys. These are real PostgreSQL interactions, not fake connections.

## Limits

This verification does not change the active application backend and does not
establish production readiness. Connection pooling, deployment credentials,
privilege separation, backup/restore drills, high-contention behavior,
failover, and production workload capacity require separate deployment
engineering and validation.

## Row-level security and runtime role separation

Migration 11 enables PostgreSQL row-level security on tenant-owned tables
discovered by the live schema and on `tenants`, with a `tenant_isolation`
policy keyed on `app.current_tenant` (ADR-004). An unset setting matches no
rows, so isolation is fail-closed. Migration and runtime connections establish
the tenant explicitly inside their transaction boundary.

The authenticated tenant is propagated request-locally
(`backend.database.connection.set_current_tenant`, set in
`backend.identity.auth`) and applied with `set_config('app.current_tenant', …,
true)` after a transaction begins and clears it on commit/rollback. SQLite
ignores the context and is unaffected.

`infra/postgres/init/00-sentinel-roles.sh` is the authoritative Compose role
initializer. `sentinel_owner` runs migrations and `sentinel_app` serves API and
worker connections. Both are NOSUPERUSER, NOBYPASSRLS, and NOINHERIT.
