# Event processing boundaries

The signed workload endpoint remains the v5 transport boundary. It authenticates
the registered workload, validates the submitted source contract, accepts and
persists raw plus normalized records in the existing SQLite transaction, then
passes a `CanonicalSecurityEvent` into detection. Detection keeps its established
rule engine, alert uniqueness guard, response summary, and audit behavior.

`backend/events/canonical.py` defines the versioned downstream contract.
Context such as actor, network, file, process, threat intelligence, and ATT&CK
is optional and represented only when applicable. Missing source facts stay
missing rather than being fabricated.

`backend/events/processing.py` defines injectable accept, normalize, enrich, and
detect hooks for reuse by a future queue consumer. Authentication/parsing remain
ingestion-edge responsibilities. The existing transactional endpoint currently
does source normalization before its atomic SQLite write, then detection after
the writes inside the same transaction; separating those commits requires a
later outbox/durable-queue decision to avoid a lost-detection window.

`backend/events/bus.py` provides producer/consumer protocols and a deterministic
in-process adapter for local development and tests. Its queue and consumer
receipts are process-local and lost on restart. It is not Kafka or Redpanda
integration. Broker adapters are contracts only; none is implemented or enabled.

### Distributed bus contract (design; broker adapter not implemented)

- Versioned topics are `sentinel.security.events.v1` and
  `sentinel.security.events.dlq.v1`.
- The routing key is `tenant:<tenant_id>`. A broker adapter must derive a
  partition using the stable SHA-256-based `partition_for_tenant` function.
  Consumer authorization and all persistence effects remain tenant-scoped.
- Same-tenant records preserve partition order when published to the same
  topic/partition. No total ordering is promised across tenants or across
  partition-count changes. Partition-count changes require an ordering cutover.
- Delivery is at least once. `outbox_id` is stable handoff/message identity;
  `event_id` is canonical event identity. The event idempotency scope is
  `(tenant_id, source_id, source_instance_id, idempotency_key)`.
- Envelope metadata includes tenant, message/event IDs, schema version, topic,
  partition key, correlation/trace IDs, retry attempt/limit, publish time, and
  optional outbox/lease references. Raw evidence bytes are excluded.
- The local adapter provides FIFO order per tenant, deterministic partition
  assignment, retries, process-local receipts scoped by consumer/tenant/message,
  and a dead-letter record after the retry limit. It does not persist queue
  state or coordinate processes.

`EventProducer`, `EventConsumer`, and `EventBus` are the adapter seam. No broker
client, broker runtime, or production dispatch is implemented.

`backend/events/storage.py` defines archive/write, retrieval, search, and replay
reference operations with an in-memory development adapter. It is not a
production archive. Existing SQLite event tables remain in use and were not
migrated. SQLite continues to hold control-plane/application state including
tenants, memberships, role grants, identity-provider configuration, workloads
and workload keys, audit history, assets, alert state/history, plus the current
v5 raw-event and normalized-event persistence, the v6 handoff table, and the
v7 finding tables. Future
high-volume telemetry belongs behind the event storage boundary; moving it to
PostgreSQL or a dedicated telemetry store requires a separate approved
migration.

### OpenSearch storage projection

`OpenSearchEventArchive` is an optional client-injected adapter using the
versioned `sentinel-security-events-v1` index. It stores a typed search
projection and the canonical semantic payload, while excluding
`raw_source_payload`; `evidence_refs` retain pointers to the separate raw
evidence store. Every search includes a tenant term filter, documents are
keyed by a hash of `(tenant_id, event_id)`, and writes reject tenant mismatch.
The adapter is covered by fake-client unit tests and a real-service integration
test that sends HTTP requests to an isolated OpenSearch instance. The real test
verifies index creation, indexing, retrieval, search, and tenant isolation.
The active API does not route events to OpenSearch.

The deployment design is hot/warm/cold: recent events on hot searchable
storage, older queryable events moved to warm tiers, and long-retention evidence
archived in cold object storage with searchable metadata retained. Retention,
ISM policies, snapshots, encryption, and restore drills require deployment
decisions and are not implemented here.

### Optional distributed infrastructure adapters

`backend/events/kafka_bus.py` adds an optional `confluent-kafka` adapter for
Kafka-compatible brokers, including Redpanda. It publishes with tenant key,
idempotent producer settings and `acks=all`, disables automatic offset commit,
commits only after handler success or acknowledged DLQ publication, and seeks
back to retry a failed partition offset to preserve that partition's order.
It explicitly chooses the SHA-256-derived partition returned by
`partition_for_tenant`; topic partition count must match adapter configuration.
The adapter is not wired into the API or outbox worker. The Kafka package is
optional. For real clients, the adapter requires
`SENTINEL_KAFKA_RETRY_STATE_PATH` and persists per-record attempts in an
isolated SQLite retry-state file, so a process restart does not reset the retry
limit for an uncommitted offset. Injected test clients default to in-memory
state. This file is separate from the live control-plane database; multi-host
consumer groups need a shared durable retry-state implementation. The real
infrastructure regression test uses named `rpk` command shims against
Redpanda and verifies producer/consumer behavior, partition order, retry/DLQ,
detection, OpenSearch indexing/search, and audit evidence. It does not verify
`confluent-kafka` group coordination or its native network client. Delivery
remains at least once; no exactly-once claim is made.

`backend/database/postgres.py` provides a psycopg 3 connection boundary for
the shared repositories. It translates the repository's qmark parameters and
known SQLite SQL idioms, preserves the row access patterns used by existing
code, maps driver errors at the boundary, and installs PostgreSQL equivalents
of the migration invariants. The real PostgreSQL suite verifies fresh schema
migrations and application persistence against an isolated PostgreSQL 16
service. PostgreSQL is opt-in through `SENTINEL_DATABASE_BACKEND=postgresql`
and `SENTINEL_POSTGRES_DSN`; SQLite remains the application default.

`backend/database/connection.py` exposes a `PersistenceBackend` and
`ConnectionPort` seam. The same application repositories use either
`SQLiteBackend` or `PostgresBackend`; dialect-specific behavior stays in the
connection and migration boundary. Current PostgreSQL integration evidence
does not make PostgreSQL the active application backend or establish
production readiness.

## Current v5 transaction path

The signed POST bounds the body and checks its content type, then the service
looks up the key by `(tenant_id, key_id)` and verifies the signature over the
HTTP path and body digest. It rechecks key/workload status inside `BEGIN
IMMEDIATE`, consumes the nonce, validates the submission, and performs the
tenant/source/idempotency lookup. For a new event it builds the canonical model
**before event inserts**, but after the transaction has started. The transaction
then inserts raw evidence, raw and normalized event records, appends the ingest
audit, inserts a canonical snapshot into `event_outbox`, runs synchronous
detection, and commits. Detection creates alerts and detection audits through
the same connection, inside a savepoint nested in the outer transaction.

As a result, successful event and alert writes commit together. Detection
exceptions inside its savepoint are rolled back and converted to an audited
`skipped_on_error` result; the event and error audit can then commit without an
alert. This is an intentional availability behavior and means an accepted event
can lack detection results. A failure outside that savepoint aborts the outer
transaction. Duplicate submissions with the same tenant/source-instance/key and
same canonical body return the original event IDs without rerunning detection;
content conflicts fail, and the database unique constraints provide a second
deduplication guard. Alert uniqueness prevents duplicate alert rows when the
same event is evaluated again, though repeat evaluation can create additional
detection audit entries. Workload key lookup, event writes, and alert writes are
tenant-scoped; user event queries separately require the principal's tenant to
match the route tenant.

## Durable asynchronous handoff

`backend/events/handoff.py` implements the transaction-bound SQLite outbox
repository and an explicitly invoked local one-shot worker. The worker is not
started by the API. New ingests insert raw evidence, raw and normalized event
records, acceptance audit, and a canonical outbox snapshot in one transaction.
The existing synchronous detection call still runs in that transaction after
the outbox insertion; production processing has not switched to asynchronous
detection. The local worker leases committed outbox rows, performs detection and
marks completion in one transaction. A worker crash rolls back its detection
and completion writes; lease expiry makes the row available again.

The canonical snapshot omits the embedded `raw_source_payload`; the original
raw bytes remain in `raw_event_payloads` and are referenced by the event's
evidence ID. Consumers use the stable outbox ID as message identity and remain
idempotent. The local worker is a SQLite adapter only; there is no Kafka or
Redpanda integration.

### SQLite v6 schema

Migration v6 (kept separate from v5) creates an `event_outbox` table with:

- `tenant_id`, `outbox_id`, `event_id`, `schema_version`, a canonical payload
  reference, and a serialized canonical event snapshot;
- `status` constrained to `pending`, `leased`, `completed`, or `dead_letter`;
- `created_at`, `available_at`, `retry_count`, `retry_limit`, `lease_owner`,
  `lease_token`, `lease_expires_at`, `completed_at`, and bounded `last_error`;
- primary key `(tenant_id, outbox_id)`, unique `(tenant_id, event_id)` for the
  detection handoff, and a foreign key `(tenant_id, event_id)` to
  `security_events(tenant_id, event_id)`;
- an index on `(status, available_at, created_at)` for polling and an index on
  `(tenant_id, event_id)` for tenant-scoped lookup.

The SQLite schema is:

```sql
CREATE TABLE event_outbox (
    tenant_id TEXT NOT NULL,
    outbox_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    schema_version TEXT NOT NULL CHECK(length(schema_version) BETWEEN 1 AND 64),
    canonical_payload_ref TEXT NOT NULL,
    canonical_event_json TEXT NOT NULL CHECK(length(canonical_event_json) <= 1048576),
    status TEXT NOT NULL CHECK(status IN ('pending','leased','completed','dead_letter')),
    created_at TEXT NOT NULL,
    available_at TEXT NOT NULL,
    retry_count INTEGER NOT NULL DEFAULT 0 CHECK(retry_count >= 0),
    retry_limit INTEGER NOT NULL DEFAULT 5 CHECK(retry_limit BETWEEN 0 AND 100),
    lease_owner TEXT CHECK(lease_owner IS NULL OR length(lease_owner) BETWEEN 1 AND 128),
    lease_token TEXT CHECK(lease_token IS NULL OR length(lease_token) = 48),
    lease_expires_at TEXT,
    completed_at TEXT,
    last_error TEXT CHECK(last_error IS NULL OR length(last_error) <= 500),
    PRIMARY KEY(tenant_id, outbox_id),
    UNIQUE(tenant_id, event_id),
    FOREIGN KEY(tenant_id, event_id)
        REFERENCES security_events(tenant_id, event_id),
    CHECK(retry_count <= retry_limit),
    CHECK(canonical_payload_ref=event_id),
    CHECK((status='leased' AND lease_owner IS NOT NULL AND lease_token IS NOT NULL
           AND lease_expires_at IS NOT NULL)
       OR (status!='leased' AND lease_owner IS NULL AND lease_token IS NULL
           AND lease_expires_at IS NULL)),
    CHECK((status='completed' AND completed_at IS NOT NULL)
       OR (status!='completed' AND completed_at IS NULL))
);
CREATE INDEX idx_event_outbox_ready
    ON event_outbox(status, available_at, created_at);
CREATE INDEX idx_event_outbox_event
    ON event_outbox(tenant_id, event_id);
```

`event_json` should carry the canonical processing fields and evidence reference,
with the embedded raw source payload omitted to avoid another sensitive copy.
Migration v6 also creates `event_outbox_history` for append-only transition
records, immutable outbox identity and no-delete triggers, a legal-state
transition trigger, and ready/event/history indexes. Repository operations
cover transactional insert, lease/reclaim, release, completion, retry,
dead-letter, and tenant-scoped retrieval.

SQLite migration v7 adds tenant-scoped `findings` and append-only
`finding_transitions` persistence. Migration v8 adds immutable tenant-qualified
links from detection alerts to findings. Migration v9 requires an authorized
transition and audit record for each status change. The same ordered v1–v9 migration
registry is used by PostgreSQL; backend differences are limited to backup,
metadata, and trigger DDL handling.

Claim ready or expired rows in a short write transaction, using an opaque lease
token and bounded batch size. Completion, retry, and dead-letter updates must
check both tenant and current lease token. Retry exhaustion retains the row for
operator review with append-only transition history; replay creates a new linked attempt or handoff identity
rather than resetting event identity. A SQLite detection worker can mark the
outbox item complete in the same transaction as its alert writes. If delivery
later moves through a broker, that boundary needs a separate durable consumer
receipt or at-least-once handling that relies on existing
`(tenant_id, rule_id, event_id)` alert uniqueness plus an idempotent receipt.

The migration is applied by the normal migration runner on databases that are
behind v9. The live development database was not migrated as part of this
implementation batch. The local worker remains opt-in and asynchronous
detection remains disabled in the API path.
