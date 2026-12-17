"""Versioned internal contract for validated, normalized security events.

Optional context is represented by absent/null sub-objects so unrelated event
families do not need to invent identity, network, process, or file data.
"""
import ipaddress
import math
import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_serializer, model_validator

from backend.events.native_identity import NativeEvent

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")
_CATEGORY = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class EventSource(StrictModel):
    source_id: str = Field(min_length=1, max_length=128)
    source_instance_id: str = Field(min_length=1, max_length=128)
    product: str = Field(min_length=1, max_length=128)
    product_version: str | None = Field(default=None, max_length=128)
    connector_id: str = Field(min_length=1, max_length=128)
    workload_id: str = Field(min_length=1, max_length=128)


class TimeQuality(StrictModel):
    status: Literal["source", "unknown", "unavailable", "skewed"]
    reason: str | None = Field(default=None, max_length=256)


class ActorContext(StrictModel):
    entity_id: str | None = Field(default=None, max_length=200)
    identity: str | None = Field(default=None, max_length=320)
    identity_type: str | None = Field(default=None, max_length=64)
    display_name: str | None = Field(default=None, max_length=200)
    attributes: dict[str, Any] = Field(default_factory=dict, max_length=32)


class Entity(StrictModel):
    entity_type: str = Field(min_length=1, max_length=64)
    entity_id: str = Field(min_length=1, max_length=200)
    role: str | None = Field(default=None, max_length=64)
    attributes: dict[str, Any] = Field(default_factory=dict, max_length=32)


class ActionOutcome(StrictModel):
    action: str = Field(min_length=1, max_length=128)
    outcome: Literal["success", "failure", "unknown", "not_applicable"]


class Risk(StrictModel):
    severity: Literal["info", "low", "medium", "high", "critical", "unknown"] = "unknown"
    severity_score: float | None = Field(default=None, ge=0, le=100)
    confidence: float | None = Field(default=None, ge=0, le=1)
    risk_score: float | None = Field(default=None, ge=0, le=100)

    @field_validator("severity_score", "confidence", "risk_score")
    @classmethod
    def finite_scores(cls, value):
        if value is not None and not math.isfinite(value):
            raise ValueError("scores must be finite")
        return value


class NetworkContext(StrictModel):
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=32)
    direction: Literal["inbound", "outbound", "internal", "unknown"] | None = None

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def valid_ip(cls, value):
        if value is not None:
            try:
                ipaddress.ip_address(value)
            except ValueError as exc:
                raise ValueError("network addresses must be valid IP literals") from exc
        return value


class FileContext(StrictModel):
    path: str | None = Field(default=None, max_length=4096)
    name: str | None = Field(default=None, max_length=512)
    hashes: dict[str, str] = Field(default_factory=dict, max_length=8)
    size_bytes: int | None = Field(default=None, ge=0)


class ProcessContext(StrictModel):
    pid: int | None = Field(default=None, ge=0)
    name: str | None = Field(default=None, max_length=512)
    command_line: str | None = Field(default=None, max_length=4096)
    executable: str | None = Field(default=None, max_length=4096)
    parent_pid: int | None = Field(default=None, ge=0)


class ThreatIntelContext(StrictModel):
    verdict: Literal["malicious", "suspicious", "benign", "unknown"] | None = None
    indicators: list[str] = Field(default_factory=list, max_length=64)
    sources: list[str] = Field(default_factory=list, max_length=32)


class MitreContext(StrictModel):
    tactic_ids: list[str] = Field(default_factory=list, max_length=32)
    technique_ids: list[str] = Field(default_factory=list, max_length=64)
    subtechnique_ids: list[str] = Field(default_factory=list, max_length=64)

    @field_validator("tactic_ids", "technique_ids", "subtechnique_ids")
    @classmethod
    def mitre_ids(cls, values):
        if any(not re.fullmatch(r"TA[0-9]{4}|T[0-9]{4}(?:\.[0-9]{3})?", value) for value in values):
            raise ValueError("invalid MITRE ATT&CK identifier")
        return values


class EvidenceReference(StrictModel):
    evidence_id: str = Field(min_length=1, max_length=200)
    relation: str = Field(default="supports", max_length=64)
    digest_sha256: str | None = None

    @field_validator("digest_sha256")
    @classmethod
    def valid_digest(cls, value):
        if value is not None and not re.fullmatch(r"[a-fA-F0-9]{64}", value):
            raise ValueError("evidence digest must be SHA-256 hex")
        return value

    @field_validator("evidence_id")
    @classmethod
    def safe_evidence_id(cls, value):
        if not _ID.fullmatch(value):
            raise ValueError("evidence_id is invalid")
        return value


class ParserVersion(StrictModel):
    parser: str = Field(min_length=1, max_length=128)
    normalizer: str = Field(min_length=1, max_length=128)


class Provenance(StrictModel):
    collection_method: str = Field(min_length=1, max_length=128)
    trust_status: Literal["authenticated", "validated", "untrusted", "derived"]
    source_cursor: str | None = Field(default=None, max_length=512)
    lineage: list[str] = Field(default_factory=list, max_length=64)
    attributes: dict[str, Any] = Field(default_factory=dict, max_length=32)


class CanonicalSecurityEvent(StrictModel):
    schema_version: Literal["sentinel.security-event/1.0.0"] = "sentinel.security-event/1.0.0"
    event_id: str = Field(min_length=1, max_length=200)
    tenant_id: str = Field(min_length=1, max_length=128)
    source: EventSource
    source_event_id: str | None = Field(default=None, max_length=200)
    native_event: NativeEvent | None = None
    idempotency_key: str = Field(min_length=1, max_length=200)
    event_time: datetime | None = None
    observed_at: datetime
    ingested_at: datetime
    processed_at: datetime
    time_quality: TimeQuality
    category: str = Field(min_length=1, max_length=64)
    summary: str = Field(min_length=1, max_length=512)
    actor: ActorContext | None = None
    entities: list[Entity] = Field(default_factory=list, max_length=256)
    action_outcome: ActionOutcome
    risk: Risk = Field(default_factory=Risk)
    network: NetworkContext | None = None
    file: FileContext | None = None
    process: ProcessContext | None = None
    threat_intelligence: ThreatIntelContext | None = None
    mitre: MitreContext | None = None
    evidence: list[EvidenceReference] = Field(default_factory=list, max_length=64)
    raw_source_payload: dict[str, Any] | None = None
    canonical_payload: dict[str, Any] = Field(default_factory=dict)
    enrichment: dict[str, Any] = Field(default_factory=dict, max_length=64)
    provenance: Provenance
    parser_version: ParserVersion
    correlation_id: str | None = Field(default=None, max_length=200)

    @model_serializer(mode="wrap")
    def serialize(self, handler):
        data = handler(self)
        if self.native_event is None:
            data.pop("native_event", None)
        return data

    @field_validator("event_id", "tenant_id")
    @classmethod
    def stable_safe_ids(cls, value):
        if not _ID.fullmatch(value) or any(ord(char) < 32 for char in value):
            raise ValueError("identifier contains unsupported characters")
        return value

    @field_validator("idempotency_key")
    @classmethod
    def safe_idempotency_key(cls, value):
        if not value.strip() or any(ord(char) < 32 for char in value):
            raise ValueError("idempotency key is invalid")
        return value

    @field_validator("source_event_id", "correlation_id")
    @classmethod
    def optional_safe_ids(cls, value):
        if value is not None and (not value.strip() or any(ord(char) < 32 for char in value)):
            raise ValueError("identifier contains unsupported characters")
        return value

    @field_validator("event_time", "observed_at", "ingested_at", "processed_at")
    @classmethod
    def aware_timestamp(cls, value):
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("timestamps must include a UTC offset")
        return value

    @model_validator(mode="after")
    def timestamp_quality_consistent(self):
        if self.event_time is None and self.time_quality.status == "source":
            raise ValueError("missing event_time requires unknown or unavailable quality")
        if self.event_time is not None and self.time_quality.status in {"unknown", "unavailable"}:
            raise ValueError("available event_time cannot have unknown quality")
        if self.observed_at > self.ingested_at or self.ingested_at > self.processed_at:
            raise ValueError("observed, ingested, and processed timestamps must be ordered")
        return self

    @field_validator("category")
    @classmethod
    def controlled_category(cls, value):
        if not _CATEGORY.fullmatch(value):
            raise ValueError("category must be a lowercase token")
        return value
