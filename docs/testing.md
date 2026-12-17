# Test suites

Tests carry one of three pytest markers:

- `unit`: isolated logic and adapter tests with no external service dependency.
- `integration`: API, database, and multi-component tests using local test fixtures.
- `real_infrastructure`: checks that connect to the isolated PostgreSQL, Redpanda,
  or OpenSearch services and fail on service/test errors rather than substituting
  fake clients. A test skips with an explicit reason when its service is absent.

Run groups independently:

```sh
backend/.venv/bin/python -m pytest -q -m unit
backend/.venv/bin/python -m pytest -q -m integration
backend/.venv/bin/python -m pytest -q -s -m real_infrastructure
```

Install optional infrastructure test clients when needed:

```sh
backend/.venv/bin/python -m pip install -r backend/requirements-infra.txt
```

The ordinary application and development requirements do not install external
service clients, and the application backend remains SQLite by default. The
Redpanda test uses a clearly named `rpk` CLI shim that sends producer/consumer
commands to the real broker from inside its container. OpenSearch uses real
HTTP requests through `httpx`. The PostgreSQL test uses the `PostgresBackend`
and psycopg against the configured isolated server.

The combined PostgreSQL-to-broker regression is:

```sh
SENTINEL_REAL_REDPANDA_CONTAINER=sentinel-batch9-redpanda \
SENTINEL_REAL_OPENSEARCH_URL=http://127.0.0.1:19200 \
backend/.venv/bin/python -m pytest -q -s \
  tests/test_real_infrastructure.py::test_postgres_outbox_real_redpanda_detection_opensearch
```

Start the isolated PostgreSQL container as well, or set
`SENTINEL_POSTGRES_DSN` through the local test environment. This test applies
migrations in a temporary PostgreSQL schema, ingests a signed event through the
ASGI test client, publishes its PostgreSQL outbox record to real Redpanda,
processes detection and audit state in PostgreSQL, and writes/retrieves the
projection through real OpenSearch HTTP requests. Redpanda I/O uses the
explicitly named `rpk` shim; the separate retry-attempt file is SQLite under
pytest's temporary directory. The live application backend remains unchanged.

## Disposable PostgreSQL only (never the live database)

PostgreSQL tests create schemas, databases and cluster-wide roles, so they run
only against a throwaway server:

```bash
tools/ops/test_postgres.sh up     # sentinel-test-postgres, 127.0.0.1:55433, data in RAM
python -m pytest -q               # fixtures auto-detect that container
tools/ops/test_postgres.sh down   # delete it
```

`tests/pg_safety.py` stops the whole run (exit code 4) before any test touches
a server that contains a protected database (`SENTINEL_PROTECTED_DATABASES`,
default `sentinel_dev`). This applies to `SENTINEL_POSTGRES_DSN` and the
`SENTINEL_REAL_POSTGRES_{OWNER,APP}_DSN` overrides too, so an exported live DSN
cannot be used by mistake. Auto-detection never falls back to the live
`sentinel-batch9-postgres` container.

## PostgreSQL row-level security tests

`tests/test_postgres_rls.py` (markers `real_infrastructure`, `postgresql`)
verifies ADR-004 enforcement against a real PostgreSQL server. It migrates a
temporary schema through migration 14, seeds two tenants, then connects as a
non-owner, non-superuser, non-BYPASSRLS role and asserts: an unset
`app.current_tenant` yields zero rows (fail-closed), same-tenant reads succeed,
and cross-tenant reads and writes are blocked. Tenant context must be scoped
independently for application and worker connections.

It is not valid to count SQLite tests or an infrastructure skip as proof of
PostgreSQL RLS. The real PostgreSQL suite must pass against PostgreSQL 16.
