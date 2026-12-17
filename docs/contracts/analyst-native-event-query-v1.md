# Proposed analyst native-event query contract v1

Status: design for a future implementation, not enabled or production approved.
The implemented collector and projection contract is [provider and native event
code normalization v1](provider-event-code-v1.md). Today `EventFormat`,
`EventProvider`, and `EventCode` are unsupported analyst fields; the scoped
reader excludes `native_event`. `EventID` and `EventUID` continue to mean the
tenant-scoped canonical event identity. A source record ID, category, activity,
outcome and collector identity are separate concepts.

## Proposed operations and authorization

Expose three optional scalar keyword fields only after all rollout gates below
are met: `EventFormat` → `native_event.format`, `EventProvider` →
`native_event.provider`, and `EventCode` → `native_event.code`. Names and
aliases are case-insensitive; quoted values are not automatically normalized.
The proposed minimum permission for each is the existing `events:read`, under
the same live tenant grant, audit and document-level isolation as analyst
search. This is a proposed operational-data classification, not evidence that
all tenant policies permit disclosure. Deployment security owners must approve
the classification; if stronger restrictions are needed, implement an
independently enforced reader identity and field policy before enabling them.
Application-only per-user checks are insufficient because the existing
OpenSearch field-level security role is tenant-scoped and shared across users.

The initial capability supports only exact `==` filters with quoted, canonical
strings and explicit projection. A provider filter requires exactly one format
equality filter; a code filter requires exactly one format and one provider
equality filter in the same pre-aggregation filter set. Reject omitted,
duplicated or conflicting scope filters with the existing safe 422 semantics.
All filters are conjunctive, applied to the same single-valued native object;
never expand, infer, wildcard or search across providers for a code. Provider
and code cannot select a tenant or grant access. Source-provided names are
untrusted claims, not verified publisher identities.

Projection of `EventProvider` requires `EventFormat`; projection of
`EventCode` requires both `EventFormat` and `EventProvider`, even when filters
already constrain them. Missing metadata is omitted from individual events,
as in the existing optional projection contract; it must not be represented as
an empty string or a synthetic provider. The new fields are not defaults. In
this first increment they are not sortable, full-text searchable, aggregate
grouping keys or post-aggregation filters. A pre-aggregation tuple filter may
constrain an otherwise supported count only if the same permission and scope
checks are enforced and the existing exactness and resource bounds apply.
Do not change default fields, identity semantics, cursor bindings, query
limits, or existing result and denial behavior.

All three terms use exact OpenSearch keyword equality against the indexed
canonical strings. There is no wildcard, prefix, range, numeric coercion,
case-folding, fuzzy match, or implicit cross-format alias. Analysts must supply
the canonical representation from the collector contract: Windows provider
names are lowercase and Windows codes are decimal strings including any
combined qualifiers; Linux Audit provider is `linux-audit` and record types
are uppercase; RFC 5424 and generic values preserve case and spelling. Thus
generic text `001` is not `1`; `SYSCALL` is not `syscall`. Validate field
lengths and format-specific admissibility consistently with the canonical
contract without rewriting a value into a different meaning. Use a single
format and provider per query; multiple providers require separate queries.

Illustrative future query (currently rejected, deliberately):

```text
SecurityEvents
| where Timestamp >= ago(24h)
| where EventFormat == "windows_event_log"
| where EventProvider == "microsoft-windows-security-auditing"
| where EventCode == "4624"
| project Timestamp, EventID, EventFormat, EventProvider, EventCode
| take 25
```

The same code under another provider or format is not a match. A missing code
cannot match any code equality. A provider-only lookup still includes an
explicit format. No native field changes deduplication or existing source
classification. Results continue to respect configured search limits and
snapshot limitations; a row cap or pagination must not be presented as full
coverage.

## Historical coverage and absence

Old events and new events without structured native metadata can legitimately
lack all three fields; a known provider can also lack a code. Older arbitrary
source extensions, raw text, or coincidentally named fields must not be inferred
to be native metadata. A query with a native equality therefore searches only
documents that already have matching indexed metadata. A zero count is an
exact count over the successfully searched indexed population, not proof the
activity did not occur in retained evidence. Distinguish missing metadata from
missing documents, failed projection, retention expiry, data ingestion gaps,
partial results and an empty result set.

The existing search response has no authoritative per-tenant, per-source,
per-time-window coverage ledger. Until an independently verified mechanism
exists, any UI or API coverage indicator must state `unknown`, not calculate
coverage from hit totals or a global enablement date. Any later claim of
complete coverage must be backed by tenant-scoped inventory, collector and
normalizer version intervals, retained-evidence scope, index mapping and
projection checkpoints, known gaps and deletions, and freshness of that
evidence for the requested interval. Unknown or stale coverage must remain
unknown; do not reveal another tenant's coverage information.

Historical reprojection is a separate authorized operation: verify retained
canonical data, tenant and evidence integrity and normalization version; use
new versioned indexes and a reversible cutover, with audited checkpoints and
document reconciliation. Do not invent values from legacy extensions, mutate
signed evidence, overwrite retained history, or claim older events are covered
solely because a new index mapping exists. Actual raw-data parsing or
reclassification needs its own approved versioned contract and provenance.

## Gates before enabling

1. Approve classification and provision tenant-scoped reader roles whose
   document and field restrictions cover all three fields; verify that a direct
   OpenSearch reader cannot access unauthorized documents or other fields.
2. Add the registry, aliases, tuple validation and canonical value checks in
   every entry point, including structured search and aggregate prefilters.
   Apply the projection dependency and fail closed on partial upgrades.
3. Add the explicit unknown-coverage behavior to the response or user
   interface without weakening current response compatibility. Define a
   versioned coverage contract before any stronger coverage claim.
4. Test exact cross-format and cross-provider collisions, case and leading
   zeros, qualified Windows codes, missing fields, scope omissions, permission
   denial, tenant isolation, projection, cursor replay, bounded aggregation,
   stale coverage and audit failures. Verify restricted readers and real
   PostgreSQL, Redpanda and OpenSearch against synthetic events.
5. Roll out compatible canonical consumers and index mappings first; then
   configure authorized readers, deploy API/UI support, and finally enable
   structured collectors. Validate the new and old index states, rollback and
   non-disclosure before enabling use. Keep historical backfill separately
   gated, and do not advertise production readiness without release evidence.
