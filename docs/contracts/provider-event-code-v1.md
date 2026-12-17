# Provider and native event code normalization v1

This additive Gate A contract extends signed collector HTTP v1 and the internal
canonical event under ADR-005 and ADR-006. Database schema v26 and the canonical
schema identifier remain in use. This contract covers structured collector
submissions. Raw XML, Audit line and syslog text parsing belong to their
collectors.

| Field | Meaning |
| --- | --- |
| `event_id` | Server-assigned opaque canonical event identity, scoped to the tenant. SentiQL `EventID` and `EventUID` retain this meaning. |
| `source_event_id` | Optional collector record identity or cursor. Its meaning and stability are source-specific. The existing source instance and idempotency rules continue to govern duplicate decisions. |
| `native_event.format` | Explicit namespace, one of `windows_event_log`, `linux_audit`, `rfc5424` or `generic`. |
| `native_event.provider` | Name claimed by the registered collector for the producer within that namespace. It is distinct from the authenticated workload, connector, source instance and source product. Unknown provider names are accepted as opaque telemetry. |
| `native_event.code` | Optional provider-defined event type identifier, canonically a string. Interpret it by the tuple `(format, provider, code)`. A missing code is omitted from the normalized payload and index. |
| `category`, `activity`, `outcome` | Existing broad classification, normalized action and source-reported outcome. The server preserves these inputs and does not infer them from an unverified native provider or code. |
| Evidence and provenance | Exact signed submission bytes and digest stay in the tenant-scoped raw evidence store. Canonical provenance keeps the registration, evidence reference, source cursor, parser version and lineage. Collector-provided source fields retain bounded original header details when needed. |

## Collector representation

Set the optional `source_payload.native_event` object. Omit it when the source
has no usable provider. For a known provider without a code, omit the code or
send null. Explicit null for the whole object behaves like omission. No other
payload or extension is consulted to infer native metadata.

| Format | Input and normalization |
| --- | --- |
| Windows Event Log | Extract `System/Provider/@Name` and `System/EventID`. The provider is normalized to ASCII lowercase. EventID is a nonnegative 16-bit integer or up to five ASCII decimal digits. Leading zeros are removed. If a legacy EventID has `@Qualifiers`, send the unsigned 16-bit value as `qualifiers`. The canonical code is the decimal form of the combined high and low words. Channel, provider GUID, event version and EventRecordID remain original source context. |
| Linux Audit | Use provider `linux-audit` and the uppercase record `type` such as `SYSCALL`. The timestamp and serial in `msg=audit(...)` can associate records and remain source context. A multi-record Audit observation can contain several distinct record types. |
| RFC 5424 | Use `APP-NAME` as provider and `MSGID` as code. Names are case-sensitive and use the protocol limits of 48 and 32 printable non-space ASCII characters respectively. A nil MSGID becomes absent. If APP-NAME is nil, omit the object and retain available header data in source fields. PRI, facility, severity and PROCID are not native event codes. |
| Generic | Preserve provider and code case and textual spelling. Unsigned JSON integers through 64 bits convert to decimal strings. Text `"001"` remains distinct from integer `1`. A collector should choose a provider name specific enough to disambiguate the producer within the generic namespace. |

Provider names are 1–128 printable ASCII characters, with spaces permitted
inside the name where the format allows them. Codes are 1–128 printable
non-space ASCII characters. Invalid types, overlong values, control characters,
unsupported formats and invalid format-specific combinations receive the
existing audited HTTP 422 denial. Existing source fields remain valid regardless
of their historical naming. This preserves historical replay and avoids
promoting arbitrary payload content into indexed metadata.

## Architectural sources

- Windows distinguishes a provider's event identifier from the log record number. Manifest providers use EventID, and legacy providers can supply high bits as Qualifiers. The same numeric code from an unrelated provider can describe a different action. [Windows Event Schema](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-elements) · [System properties and Qualifiers](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-systempropertiestype-complextype) · [Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)
- ECS separates identifiers, codes and providers from category, action and outcome. OCSF separately organizes categories, event classes and activities. Keeping them separate lets sources share an action vocabulary without flattening the original code. [Elastic Common Schema event fields](https://www.elastic.co/docs/reference/ecs/ecs-event) · [Understanding OCSF](https://github.com/ocsf/ocsf-docs/blob/main/overview/understanding-ocsf.md)
- Linux Audit records carry a type and an event timestamp/serial. Syslog's identifying header fields have different semantics and may be absent. [Red Hat Audit log format](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/epub/security_hardening/understanding-audit-log-files_auditing-the-system) · [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424.html#section-6.2)
- The OpenSearch projection uses explicitly mapped keyword scalars for format,
  provider and code. This preserves exact string values and permits a
  provider-scoped term query. Install the additive mapping through the existing
  projection worker's index setup before ingesting new metadata. Historical
  documents retain missing values. The fields remain outside the structured
  analyst registry, SentiQL grammar and analyst reader field allowlist.
  [OpenSearch keyword mapping](https://docs.opensearch.org/latest/mappings/supported-field-types/keyword/)

## Rollout and verification

Update consumers before enabling collectors to send the new object. Previous
consumers using the strict canonical model cannot read the new non-null field.
Events without native metadata retain normalizer `sentinel-generic-source/1`;
the opted-in path records `sentinel-generic-source/2`. Replay validates the
stored version and raw digest, uses the same normalization, and has no
downstream writes. No backfill or reclassification is implied.

The automated fixtures are synthetic. They cover Windows Security Auditing
4624, 4625, 4634, 4672, 4688 and Sysmon process creation, plus Linux Audit,
RFC 5424, unknown producers and malformed submissions. They verify the
normalization boundary and do not certify production connectors.

```bash
.venv/bin/python -m pytest -q tests/test_native_event_identity.py

# With the isolated native fixture configured as described in the analyst search guide.
SENTINEL_REAL_NATIVE_CLIENTS=1 .venv/bin/python -m pytest -qx \
  tests/test_real_infrastructure.py::test_postgres_outbox_real_redpanda_detection_opensearch \
  tests/test_real_infrastructure.py::test_native_tenant_authorized_analyst_search
```
