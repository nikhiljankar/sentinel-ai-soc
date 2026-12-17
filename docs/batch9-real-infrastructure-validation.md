# Batch 9 local infrastructure validation

This note records a development-only validation run on 2026-11-16. No
production service configuration was changed. The live SQLite database remained
at schema versions 1 through 5 and was read in SQLite read-only mode.

## Isolated containers

| Service | Image | Container | Host endpoint | Persistent volume | Resource cap |
|---|---|---|---|---|---|
| PostgreSQL | `postgres:16.16-alpine` | `sentinel-batch9-postgres` | `127.0.0.1:55432` | `sentinel-batch9-pgdata` | 512 MiB, 1 CPU |
| Redpanda | `redpandadata/redpanda:v26.2.6` | `sentinel-batch9-redpanda` | `127.0.0.1:19092`, admin `19644` | `sentinel-batch9-redpanda-data` | 1280 MiB, 1 CPU |
| OpenSearch | `opensearchproject/opensearch:3.9.0` | `sentinel-batch9-opensearch` | `127.0.0.1:19200` | `sentinel-batch9-opensearch-data` | 1536 MiB, 1 CPU |

The PostgreSQL password was generated into a mode-0600 environment file under
`/tmp` and supplied with Podman `--env-file`; it was not placed in the
repository. OpenSearch security was disabled only for its loopback-bound local
development container. The Redpanda node was configured in its development
container mode with one node, one replica, 16 partitions per event topic, and
separate internal/external Kafka listeners.

All three containers are currently stopped. To restart one for validation:

```sh
podman start sentinel-batch9-postgres
podman start sentinel-batch9-redpanda
podman start sentinel-batch9-opensearch
```

For this VM, run services in stages by default. PostgreSQL was independently
tested and stopped before starting Redpanda. The combined Redpanda plus
OpenSearch test was run with PostgreSQL stopped and resource caps active. Stop
containers after use:

```sh
podman stop sentinel-batch9-postgres sentinel-batch9-redpanda sentinel-batch9-opensearch
```

Stopping containers retains their named volumes. Do not add `--rm`, `podman
volume rm`, or `podman volume prune` if the test data should persist.

## Validation performed

- PostgreSQL 16.16 reached healthy state. `pg_isready` passed, `SELECT
  current_database(), current_user, version()` returned the isolated
  `sentinel_dev` database/user, and a temporary-table insert/read/rollback
  transaction passed. This used `psql` inside the actual container. The
  Python `PostgresBackend` was not connected because `psycopg` was unavailable
  and package-index access failed.
- Redpanda 26.2.6 reached healthy state. `sentinel.security.events.v1` and
  `sentinel.security.events.dlq.v1` were created with 16 partitions and one
  replica. Real `rpk` producer/consumer commands verified tenant keys in the
  expected partitions, order at offsets 0 and 1, duplicate envelope delivery
  at offsets 2 and 3, and a DLQ envelope. The broker was restarted; health and
  previously written event/DLQ records remained available from its volume.
- OpenSearch 3.9.0 reached green single-node health. The adapter created
  `sentinel-security-events-v1`, installed its mapping, indexed and retrieved a
  canonical event, searched tenant/source/type/severity fields, returned no
  event for another tenant, kept evidence references, omitted
  `raw_source_payload`, and preserved stable identity on repeated writes.
  Real service validation used an `httpx` transport implementing the injected
  OpenSearch client port because `opensearch-py` was unavailable.
- `tests/test_real_infrastructure.py` detects service availability and runs
  automatically when Redpanda and OpenSearch are healthy; otherwise it skips
  with a specific reason. It signs and ingests an event
  using the test API fixture, claims its transactional outbox item, exercises
  the `KafkaEventBus` through an `rpk` client shim against real Redpanda,
  recovers after an injected processing failure using persistent SQLite retry
  metadata, performs detection and alert idempotency, writes/searches the real
  OpenSearch index, and checks audit evidence and tenant isolation. It also
  exercises same-partition ordering and retry-to-DLQ against the real broker.

Run that test while the Redpanda and OpenSearch containers are healthy:

```sh
SENTINEL_REAL_REDPANDA_CONTAINER=sentinel-batch9-redpanda \
SENTINEL_REAL_OPENSEARCH_URL=http://127.0.0.1:19200 \
backend/.venv/bin/python -m pytest -q -s tests/test_real_infrastructure.py
```

The test shim uses the real broker’s `rpk` CLI but does not exercise
`confluent-kafka` group coordination or its network client implementation.
`confluent-kafka`, `psycopg`, and `opensearch-py` are optional dependencies.
Install the separate infrastructure test requirements when needed; the normal
application and development dependency sets remain small. The test's named
`rpk` shims issue real broker operations and OpenSearch uses real `httpx` calls.
See `docs/testing.md` for test groups and commands.

This validation does not make PostgreSQL the active control-plane backend,
does not switch production detection to asynchronous processing, and does not
establish production readiness for any infrastructure adapter.
