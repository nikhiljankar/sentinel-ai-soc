"""Telemetry storage boundary; implementations may be replaced independently."""
import json
import os
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from backend.events.canonical import CanonicalSecurityEvent
from backend.security.transport import deployment_transport


@dataclass(frozen=True)
class EventQuery:
    tenant_id: str
    source_id: str | None = None
    start: datetime | None = None
    end: datetime | None = None
    limit: int = 100
    event_type: str | None = None
    severity: str | None = None


class EventArchive(Protocol):
    def write(self, tenant_id: str, event: CanonicalSecurityEvent | dict[str, Any]) -> str: ...
    def retrieve(self, tenant_id: str, event_id: str) -> dict[str, Any] | None: ...
    def search(self, query: EventQuery) -> list[dict[str, Any]]: ...
    def replay_reference(self, tenant_id: str, event_id: str) -> dict[str, Any] | None: ...


class InMemoryEventArchive:
    """Small local adapter for development/tests; not durable or production storage."""

    def __init__(self):
        self._events: dict[tuple[str, str], dict[str, Any]] = {}

    def write(self, tenant_id, event):
        if isinstance(event, CanonicalSecurityEvent):
            event = event.model_dump(mode="json", exclude={"raw_source_payload"})
        else:
            event = dict(event)
            event.pop("raw_source_payload", None)
        if event.get("tenant_id") != tenant_id:
            raise ValueError("event tenant does not match archive scope")
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not event_id:
            raise ValueError("event_id is required")
        self._events.setdefault((tenant_id, event_id), dict(event))
        return event_id

    def retrieve(self, tenant_id, event_id):
        event = self._events.get((tenant_id, event_id))
        return dict(event) if event is not None else None

    def search(self, query):
        if not query.tenant_id or query.limit < 0:
            raise ValueError("tenant_id and a non-negative limit are required")
        results = []
        for (tenant, _), event in self._events.items():
            if tenant != query.tenant_id:
                continue
            source = event.get("source", {})
            if query.source_id and source.get("source_id") != query.source_id:
                continue
            if query.event_type and event.get("event_type", event.get("category")) != query.event_type:
                continue
            if query.severity and event.get("severity", event.get("risk", {}).get("severity")) != query.severity:
                continue
            timestamp = event.get("event_time") or event.get("ingested_at")
            if timestamp is not None:
                if isinstance(timestamp, str):
                    from datetime import datetime
                    timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                if query.start and timestamp < query.start:
                    continue
                if query.end and timestamp > query.end:
                    continue
            results.append(dict(event))
        return results[:max(0, query.limit)]

    def replay_reference(self, tenant_id, event_id):
        event = self.retrieve(tenant_id, event_id)
        if event is None:
            return None
        return {"tenant_id": tenant_id, "event_id": event_id,
                "schema_version": event.get("schema_version"),
                "referenced_at": datetime.now(UTC)}


class OpenSearchEventDocument(BaseModel):
    """Versioned search projection; canonical semantics stay in the event contract."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    event_id: str = Field(min_length=1, max_length=200)
    schema_version: str
    event_type: str
    event_time: datetime | None = None
    observed_at: datetime
    ingested_at: datetime
    time_quality: dict[str, Any]
    severity: str
    outcome: str
    actor: dict[str, Any] | None = None
    source: dict[str, Any]
    destination: dict[str, Any] | None = None
    network: dict[str, Any] | None = None
    process: dict[str, Any] | None = None
    file: dict[str, Any] | None = None
    threat_intelligence: dict[str, Any] | None = None
    mitre_attack: dict[str, Any] | None = None
    risk: dict[str, Any]
    detection: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: list[dict[str, Any]] = Field(default_factory=list)
    canonical_payload: dict[str, Any]

    @classmethod
    def from_event(cls, event: CanonicalSecurityEvent):
        source = event.source.model_dump(mode="json", exclude_none=True)
        network = event.network.model_dump(mode="json", exclude_none=True) if event.network else None
        destination = None
        if network and (network.get("destination_ip") or network.get("destination_port")):
            destination = {k: v for k, v in {
                "ip": network.get("destination_ip"),
                "port": network.get("destination_port"),
            }.items() if v is not None}
        canonical = event.model_dump(mode="json", exclude={"raw_source_payload"})
        return cls(
            tenant_id=event.tenant_id, event_id=event.event_id,
            schema_version=event.schema_version, event_type=event.category,
            event_time=event.event_time, observed_at=event.observed_at,
            ingested_at=event.ingested_at,
            time_quality=event.time_quality.model_dump(mode="json"),
            severity=event.risk.severity, outcome=event.action_outcome.outcome,
            actor=event.actor.model_dump(mode="json", exclude_none=True) if event.actor else None,
            source=source, destination=destination, network=network,
            process=event.process.model_dump(mode="json", exclude_none=True) if event.process else None,
            file=event.file.model_dump(mode="json", exclude_none=True) if event.file else None,
            threat_intelligence=(event.threat_intelligence.model_dump(mode="json", exclude_none=True)
                                 if event.threat_intelligence else None),
            mitre_attack=event.mitre.model_dump(mode="json") if event.mitre else None,
            risk=event.risk.model_dump(mode="json", exclude_none=True),
            detection=event.enrichment.get("detection", {}),
            evidence_refs=[item.model_dump(mode="json", exclude_none=True) for item in event.evidence],
            canonical_payload=canonical,
        )


OPENSEARCH_INDEX_PREFIX = "sentinel-security-events"
OPENSEARCH_INDEX_VERSION = "v1"
OPENSEARCH_INDEX_NAME = f"{OPENSEARCH_INDEX_PREFIX}-{OPENSEARCH_INDEX_VERSION}"

OPENSEARCH_EVENT_MAPPING = {
    "dynamic": "strict",
    "properties": {
        "tenant_id": {"type": "keyword"}, "event_id": {"type": "keyword"},
        "schema_version": {"type": "keyword"}, "event_type": {"type": "keyword"},
        "event_time": {"type": "date"}, "observed_at": {"type": "date"},
        "ingested_at": {"type": "date"}, "time_quality": {"type": "object", "enabled": False},
        "severity": {"type": "keyword"}, "outcome": {"type": "keyword"},
        "actor": {"properties": {"entity_id": {"type": "keyword"},
            "identity": {"type": "keyword"}, "identity_type": {"type": "keyword"},
            "display_name": {"type": "keyword", "ignore_above": 256},
            "attributes": {"type": "object", "enabled": False}}},
        "source": {"properties": {"source_id": {"type": "keyword"},
            "source_instance_id": {"type": "keyword"}, "product": {"type": "keyword"},
            "product_version": {"type": "keyword"}, "connector_id": {"type": "keyword"},
            "workload_id": {"type": "keyword"}}},
        "destination": {"properties": {"ip": {"type": "ip"}, "port": {"type": "integer"}}},
        "network": {"properties": {"source_ip": {"type": "ip"},
            "destination_ip": {"type": "ip"}, "source_port": {"type": "integer"},
            "destination_port": {"type": "integer"}, "protocol": {"type": "keyword"},
            "direction": {"type": "keyword"}}},
        "process": {"properties": {"pid": {"type": "long"}, "parent_pid": {"type": "long"},
            "name": {"type": "keyword", "ignore_above": 256},
            "command_line": {"type": "text", "index": False},
            "executable": {"type": "keyword", "ignore_above": 1024}}},
        "file": {"properties": {"path": {"type": "keyword", "ignore_above": 1024},
            "name": {"type": "keyword", "ignore_above": 256}, "size_bytes": {"type": "long"},
            "hashes": {"dynamic": False, "properties": {
                "md5": {"type": "keyword"}, "sha1": {"type": "keyword"},
                "sha256": {"type": "keyword"}, "sha512": {"type": "keyword"},
            }}}},
        "threat_intelligence": {"properties": {"verdict": {"type": "keyword"},
            "indicators": {"type": "keyword", "ignore_above": 1024},
            "sources": {"type": "keyword"}}},
        "mitre_attack": {"properties": {"tactic_ids": {"type": "keyword"},
            "technique_ids": {"type": "keyword"}, "subtechnique_ids": {"type": "keyword"}}},
        "risk": {"properties": {"severity": {"type": "keyword"},
            "severity_score": {"type": "float"}, "confidence": {"type": "float"},
            "risk_score": {"type": "float"}}},
        "detection": {"properties": {"rule_id": {"type": "keyword"},
            "status": {"type": "keyword"}, "alert_id": {"type": "keyword"}}},
        "evidence_refs": {"type": "object", "enabled": False},
        "canonical_payload": {"type": "object", "enabled": False},
    },
}


ANALYST_PROJECTION_MAPPING = {
    "summary": {"type": "text"},
    "host": {"properties": {"hostname": {"type": "keyword", "ignore_above": 253}}},
    # Deliberately separate from the analyst field registry and reader FLS.
    "native_event": {"type": "object", "dynamic": "strict", "properties": {
        field: {"type": "keyword"} for field in ("format", "provider", "code")
    }},
}


def analyst_projection(event):
    fields = {"summary": event.summary}
    if event.native_event is not None:
        fields["native_event"] = event.native_event.model_dump(exclude_none=True)
    hostnames = sorted({
        name.lower() for entity in event.entities if entity.entity_type == "host"
        and isinstance(name := entity.attributes.get("hostname"), str)
        and 0 < len(name) <= 253 and not any(ord(char) < 32 for char in name)
    })
    if hostnames:
        fields["host"] = {"hostname": hostnames}
    return fields


class OpenSearchEventArchive:
    """Archive using the low-level OpenSearch client API."""

    def __init__(self, client, *, index_name=OPENSEARCH_INDEX_NAME, analyst_fields=False):
        if (not index_name or len(index_name) > 255 or index_name != index_name.lower()
                or any(char in index_name for char in "*/\\?\"<>| ,#:")):
            raise ValueError("invalid OpenSearch index name")
        self.client = client
        self.index_name = index_name
        self.analyst_fields = analyst_fields

    @classmethod
    def from_environment(cls, *, index_name=OPENSEARCH_INDEX_NAME, analyst_fields=False):
        """Create the optional official client using explicit TLS verification."""
        endpoint = os.environ.get("SENTINEL_OPENSEARCH_URL")
        if not endpoint:
            raise ValueError("SENTINEL_OPENSEARCH_URL is required")
        try:
            from opensearchpy import OpenSearch
        except ImportError as exc:
            raise RuntimeError("OpenSearchEventArchive requires optional opensearch-py") from exc
        username = os.environ.get("SENTINEL_OPENSEARCH_USERNAME")
        password = os.environ.get("SENTINEL_OPENSEARCH_PASSWORD")
        password_file = os.environ.get("SENTINEL_OPENSEARCH_PASSWORD_FILE")
        if password and password_file:
            raise ValueError("configure only one OpenSearch password source")
        if password_file:
            password = Path(password_file).read_text(encoding="utf-8").rstrip("\r\n")
        auth = (username, password) if username and password else None
        url = urlsplit(endpoint)
        if (url.scheme not in ("http", "https") or not url.hostname or url.username is not None):
            raise ValueError("OpenSearch requires an HTTP(S) endpoint without URL credentials")
        ca_file = os.environ.get("SENTINEL_OPENSEARCH_TLS_CA")
        if bool(username) != bool(password):
            raise ValueError("OpenSearch requires both username and password")
        if (auth or ca_file) and url.scheme != "https":
            raise ValueError("OpenSearch credentials and private trust require HTTPS")
        if deployment_transport() and (url.scheme != "https" or not auth):
            raise ValueError("deployment OpenSearch requires authenticated HTTPS")
        tls = {}
        if url.scheme == "https":
            context = ssl.create_default_context(cafile=ca_file)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            tls["ssl_context"] = context
        return cls(OpenSearch(hosts=[endpoint], http_auth=auth, **tls),
                   index_name=index_name, analyst_fields=analyst_fields)

    @staticmethod
    def _document(event):
        if not isinstance(event, CanonicalSecurityEvent):
            try:
                event = CanonicalSecurityEvent.model_validate(event)
            except ValidationError:
                event = CanonicalSecurityEvent.model_validate_json(
                    json.dumps(event, default=lambda value: value.isoformat())
                )
        return OpenSearchEventDocument.from_event(event)

    @staticmethod
    def _id(tenant_id, event_id):
        identity = json.dumps([tenant_id, event_id], separators=(",", ":"))
        return sha256(identity.encode("utf-8")).hexdigest()

    def ensure_index(self):
        if not self.client.indices.exists(index=self.index_name):
            self.client.indices.create(index=self.index_name, body={"mappings": OPENSEARCH_EVENT_MAPPING})
        if self.analyst_fields:
            self.client.indices.put_mapping(index=self.index_name, body={"properties": ANALYST_PROJECTION_MAPPING})

    def write(self, tenant_id, event):
        document = self._document(event)
        if document.tenant_id != tenant_id:
            raise ValueError("event tenant does not match archive scope")
        body = document.model_dump(mode="json", exclude_none=True)
        if self.analyst_fields:
            canonical = event if isinstance(event, CanonicalSecurityEvent) else (
                CanonicalSecurityEvent.model_validate_json(json.dumps(document.canonical_payload))
            )
            body.update(analyst_projection(canonical))
        self.client.index(index=self.index_name, id=self._id(tenant_id, document.event_id), body=body)
        return document.event_id

    def retrieve(self, tenant_id, event_id):
        try:
            result = self.client.get(index=self.index_name,
                                     id=self._id(tenant_id, event_id))
        except Exception as exc:
            if getattr(exc, "status_code", None) == 404:
                return None
            raise
        source = result.get("_source")
        if not source or source.get("tenant_id") != tenant_id:
            return None
        return source.get("canonical_payload")

    def search(self, query):
        if not query.tenant_id or query.limit < 0:
            raise ValueError("tenant_id and a non-negative limit are required")
        filters = [{"term": {"tenant_id": query.tenant_id}}]
        if query.source_id:
            filters.append({"term": {"source.source_id": query.source_id}})
        if query.event_type:
            filters.append({"term": {"event_type": query.event_type}})
        if query.severity:
            filters.append({"term": {"severity": query.severity}})
        range_filter = {}
        if query.start:
            range_filter["gte"] = query.start.isoformat()
        if query.end:
            range_filter["lte"] = query.end.isoformat()
        if range_filter:
            filters.append({"range": {"event_time": range_filter}})
        result = self.client.search(index=self.index_name, body={
            "size": query.limit, "query": {"bool": {"filter": filters}},
        })
        return [hit["_source"]["canonical_payload"]
                for hit in result.get("hits", {}).get("hits", [])
                if hit.get("_source", {}).get("tenant_id") == query.tenant_id]

    def replay_reference(self, tenant_id, event_id):
        event = self.retrieve(tenant_id, event_id)
        if event is None:
            return None
        return {"tenant_id": tenant_id, "event_id": event_id,
                "schema_version": event.get("schema_version"),
                "referenced_at": datetime.now(UTC)}
