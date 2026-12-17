"""Analyst field catalog shared by request validation and future query front ends."""

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class FieldRule:
    kind: str
    operators: tuple[str, ...] = ()
    sortable: bool = False
    searchable: bool = False
    aggregatable: bool = False
    sensitivity: str = "operational"
    permission: str = "events:read"


FIELDS = MappingProxyType({
    "event_id": FieldRule("keyword", ("eq",), sortable=True),
    "event_time": FieldRule("timestamp", sortable=True),
    "ingested_at": FieldRule("timestamp", sortable=True),
    "event_type": FieldRule("keyword", ("eq",), aggregatable=True),
    "outcome": FieldRule("keyword", ("eq",), aggregatable=True),
    "severity": FieldRule("keyword", ("eq",), aggregatable=True),
    "actor.identity": FieldRule("keyword", ("eq",), aggregatable=True, sensitivity="identity"),
    "host.hostname": FieldRule("hostname", ("eq",), sensitivity="asset"),
    "network.source_ip": FieldRule("ip", ("eq",), sensitivity="network"),
    "network.destination_ip": FieldRule("ip", ("eq",), sensitivity="network"),
    "summary": FieldRule("text", searchable=True, sensitivity="event_content"),
})
DEFAULT_FIELDS = ("event_id", "event_time", "ingested_at", "event_type", "outcome", "severity")
