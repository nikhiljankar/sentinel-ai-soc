# SentiQL

SentiQL compiles a bounded analyst pipeline into the existing `SearchRequest`. The existing search service still enforces tenant identity, field permissions, OpenSearch document and field restrictions, retry behavior and audit before releasing results. PostgreSQL remains authoritative for retained evidence. Schema v26 stays unchanged.

## Grammar

```text
query      = SecurityEvents ("|" operation)*
operation  = "where" field comparison literal
           | "project" field ("," field)*
           | "sort" "by" field ("asc" | "desc")?
           | "take" integer
literal    = JSON-style double-quoted string | number | Boolean
           | "ago" "(" positive-integer ("s" | "m" | "h" | "d") ")"
comparison = "==" | ">" | ">=" | "<"
```

Keywords, aliases and canonical field names are case-insensitive. String values retain the existing typed search field behavior. Strings support JSON escaping. Syntax and semantic errors include one-based line and column positions without returning query text.

- Exact `==` comparison supports the fields that advertise `eq` in the registry. Keyword, hostname and IP filters require quoted strings. Numeric and Boolean literals tokenize and parse, but the current registry contains no filterable numeric or Boolean field.
- Time predicates support `>`, `>=` and `<` on a single timestamp field. Include a lower bound. A missing upper bound resolves to the server's execution reference. Use offset-aware quoted timestamps or relative durations from one second to seven days. Multiple compatible predicates intersect, including strict boundary semantics. The resulting interval is at most seven days.
- Place all `where` operations before `project` and `sort`. Use at most one projection and one sortable field. When sorting after a projection, include the sort field in that projection. A sort without a direction uses descending order. Without a sort, the service uses descending ingestion time with its existing deterministic event-ID tie-breaker.
- Place `take` last. It caps the entire result chain at 1–1,000, with a separate page size of 1–100. The total remains the capped match count before `take`. The server limits each query to 4 KiB, 256 tokens, 13 operations and eight exact filters.

| Alias | Field |
|---|---|
| Timestamp | `event_time` |
| IngestedAt | `ingested_at` |
| EventID, EventUID | `event_id`, the canonical event identifier within a tenant |
| Username | `actor.identity` |
| Hostname | `host.hostname` |
| SourceIP, DestinationIP | `network.source_ip`, `network.destination_ip` |
| Category | `event_type` in the search projection, from the canonical event category |
| Outcome, Severity, Summary | `outcome`, `severity`, `summary` |

The collector's `source_event_id` is source-specific provenance. The search registry has no normalized event-code field, so `EventCode` is unsupported. Results use registry field names.

## Run a query

Use the [analyst search setup](analyst-search.md) to provision the search projection, scoped readers and cursor signing key. Run the API with the same settings as structured analyst search.

```bash
curl -sS "$API/api/v1/tenants/tenant_default/search/events/sentiql" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'X-Tenant-ID: tenant_default' \
  -H 'Content-Type: application/json' \
  -d '{"query":"SecurityEvents | where Username == \"alice\" | where Timestamp > ago(24h) | project Timestamp, EventID, Username, Summary | sort by Timestamp desc | take 25","page_size":10}'
```

For a continuation, submit the identical query and page size along with the response's `next_cursor` as `cursor` and its `reference_time`. The signed cursor binds the authenticated tenant and user, index, compiled plan, original query and reference time. The same reference resolves `ago()` on every page. The cursor expires after five minutes.

```bash
.venv/bin/python -m pytest -q \
  tests/test_sentiql.py tests/test_analyst_search.py tests/test_api_security.py \
  tests/test_infrastructure_adapters.py tests/test_local_event_capacity.py \
  tests/test_response.py tests/test_m2_capabilities.py

# With the isolated native fixtures described in analyst-search.md.
SENTINEL_REAL_NATIVE_CLIENTS=1 .venv/bin/python -m pytest -qx \
  tests/test_real_infrastructure.py::test_native_tenant_authorized_analyst_search
```

## Bounded analytics

```text
aggregate = "count"
          | "summarize" (alias "=")? "count" "(" ")" ("by" field ("," field)*)?
```

An analytics pipeline has pre-aggregation `where` clauses, one aggregation stage, up to four post-aggregation count predicates, an optional single sort, and an optional terminal `take`. The default aggregate alias is `Count`. Use a simple alias of at most 32 characters that does not collide with an analyst field or alias. Post-aggregation predicates compare the count alias to nonnegative integers with `==`, `>`, `>=`, `<`, or `<=`. Sort by the count alias or an output grouping field. Group labels use the identifiers in the query. Ties use ascending group keys with missing values last. Missing group values form an explicit null bucket.

```sentiql
SecurityEvents
| where Timestamp > ago(24h)
| summarize TotalEvents = count() by Username
| where TotalEvents > 5
| sort by TotalEvents desc
| take 20
```

```bash
curl -fsS "$API/api/v1/tenants/tenant_default/search/events/sentiql"   -H "Authorization: Bearer $TOKEN"   -H 'X-Tenant-ID: tenant_default' -H 'Content-Type: application/json'   -d '{"query":"SecurityEvents | where Timestamp > ago(24h) | summarize TotalEvents = count() by Username, Category | where TotalEvents > 5 | sort by TotalEvents desc | take 20"}'
```

The registry allows grouping by username, category, outcome and severity. The server submits a native, exact OpenSearch total for an ungrouped count. It retrieves one composite page of at most the bucket budget plus one for grouped counts. For grouped queries, exact hit tracking is also enabled. The service reconciles native bucket counts with the authorized total because every approved group field is scalar and nulls get a bucket. A complete page within the budget supplies exact native document counts. The API applies count predicates and ordering to that complete bucket set before truncating rows. Requests exceeding the bucket budget return 422 with no analytics rows. Timeout, early termination, failed shards and inexact totals fail closed. This avoids per-shard terms candidates and the need for scripts, pipeline aggregations or event downloads. Numeric metric functions, distinct and top remain deferred.

Aggregation responses have `result_type: "aggregation"`, column definitions, `rows`, `count_exact`, `rows_truncated`, `matching_rows`, and execution metadata. `rows_truncated` indicates intentional output limiting after full evaluation. An ungrouped empty input has one zero-count row before any post-filter. An empty grouped input has zero rows. Aggregations reject cursor and page-size options. Use terminal `take` to limit rows. Event queries retain the v0.1 response and signed pagination behavior.

Local process settings can tighten evaluation limits.

| Setting | Default | Allowed |
|---|---:|---:|
| `SENTINEL_AGG_BUCKETS` | 250 | 1–500 |
| `SENTINEL_AGG_GROUPS` | 2 | 1–2 |
| `SENTINEL_AGG_ROWS` | 100 | 1–100 |
| `SENTINEL_AGG_HOURS` | 168 | 1–168 |
| `SENTINEL_AGG_TIMEOUT_MS` | 2000 | 1–2000 |
| `SENTINEL_AGG_CONCURRENCY` | 2 | 1–8 |

The grammar also caps the expression count at one, pipeline complexity at 13 operations, and post-aggregation predicates at four. The concurrency budget is per API process and returns 429 with retry guidance. Existing authorization, local capacity, projection restrictions and audit apply before analytics results are released.

## Event-code semantics

`EventID` and `EventUID` remain the canonical opaque event identity. Structured
collectors can now supply a format, provider and optional native code under the
[normalization contract](../contracts/provider-event-code-v1.md). These fields
remain unavailable to analyst search and the restricted reader. The
[proposed analyst query contract](../contracts/analyst-native-event-query-v1.md)
defines provider-scoped matching, permissions, historical limitations and gates
for a future implementation; its examples are not yet executable.

## Limits and next increment

Joins, arbitrary functions, scripts, unrestricted regex, raw Query DSL and tenant selectors remain unsupported. Search-after pagination follows index refreshes. Snapshot pagination, managed reader rotation, distributed capacity controls and enterprise qualification retain their existing roadmap status. The next analytics increment is a separately bounded time-binning plan after date-histogram semantics and bucket budgets have real-service coverage.

Verify v0.2 with:

```bash
.venv/bin/python -m pytest -q tests/test_sentiql_aggregation.py tests/test_sentiql.py tests/test_analyst_search.py
SENTINEL_REAL_NATIVE_CLIENTS=1 .venv/bin/python -m pytest -qx   tests/test_real_infrastructure.py::test_native_tenant_authorized_analyst_search
```

## Bounded time aggregation

Submit these queries in the `query` field of an authenticated
`POST /api/v1/tenants/{tenant_id}/search/events/sentiql` request.

```text
SecurityEvents
| where Timestamp > ago(24h)
| summarize EventCount = count() by bin(Timestamp, 1h)
| sort by Timestamp asc
```

```text
SecurityEvents
| where Timestamp >= "2025-03-08T00:00:00Z"
| where Timestamp < "2025-03-11T00:00:00Z"
| summarize EventCount = count() by calendar_bin(Timestamp, day, "America/New_York")
```

- `bin(field, duration[, "UTC"])` rounds down to an elapsed interval anchored at the Unix epoch in UTC. Use a positive integer with `s`, `m`, `h` or `d`, from one second to seven days. A fixed day always lasts 86,400 seconds. Microsoft KQL supplies the familiar floor operation and syntax. SentiQL explicitly defines its alignment and supported units. [Microsoft KQL bin documentation](https://learn.microsoft.com/en-us/kusto/query/bin-function?view=azure-data-explorer)
- `calendar_bin(field, unit[, "Area/Location"])` rounds down to a local calendar boundary. Supported units are day, week (Monday start), month, quarter and year. UTC is the default. For example, a Kolkata day starts at 18:30 UTC on the preceding UTC date, and a New York spring-forward day can last 23 hours. Named zones must be available in the API runtime's IANA timezone database and supported by OpenSearch. Deployments need current timezone data in both runtimes. [OpenSearch date histogram](https://docs.opensearch.org/latest/aggregations/bucket/date-histogram/) · [Python IANA timezone support](https://docs.python.org/3/library/zoneinfo.html)
- The bin field must be the timestamp constrained by the query's bounded window (`Timestamp` or `IngestedAt`). One time bin can be combined with one approved scalar group. Bucket keys use the input field name and return UTC ISO 8601 timestamps. The column metadata describes the interval and alignment zone. Buckets include their start and exclude their end, intersected with the query's own bounds. Default ordering is ascending by group keys. Existing sorting, count predicates and `take` apply. Missing time buckets are omitted, and a query matching zero events returns an empty row list.
- OpenSearch merges per-shard date and scalar keys in a single composite request. SentiQL asks for one more populated group than `SENTINEL_AGG_BUCKETS`, checks exact hit totals and rejects timeouts, partial responses or group totals that fail to reconcile. An overflow returns 422 even with a small `take`. The row limit is separate and reports truncation explicitly. The existing query window, timeout, process concurrency and transport limits apply. Populated-bucket limits bound the returned keys, while search timeouts and the cluster's search and circuit-breaker limits govern the work of collecting them. [Composite aggregation](https://docs.opensearch.org/latest/aggregations/bucket/composite/) · [Search settings](https://docs.opensearch.org/latest/install-and-configure/configuring-opensearch/search-settings/) · [Circuit breaker settings](https://docs.opensearch.org/latest/install-and-configure/configuring-opensearch/circuit-breaker/)

The native test creates seven known March events for one tenant and a peer event
on an identical timestamp. The New York query above returns starts at
`2025-03-08T05:00:00.000+00:00`, `2025-03-09T05:00:00.000+00:00`, and
`2025-03-10T04:00:00.000+00:00`, with counts 3, 3 and 1.

```bash
.venv/bin/python -m pytest -q tests/test_sentiql.py tests/test_sentiql_aggregation.py tests/test_analyst_search.py

# With the isolated services and scoped test credentials configured as in analyst-search.md.
SENTINEL_REAL_NATIVE_CLIENTS=1 .venv/bin/python -m pytest -qx \
  tests/test_real_infrastructure.py::test_native_tenant_authorized_analyst_search
```
