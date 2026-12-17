import math
import re
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.events.native_identity import NativeEventInput

_CATEGORY = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_EXTENSION = re.compile(r"^[a-z][a-z0-9_-]{0,31}\.[a-zA-Z0-9_.:-]{1,95}$")
_RFC3339 = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$"
)


class SourcePayload(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    category: str = Field(min_length=1, max_length=64)
    activity: str = Field(min_length=1, max_length=96)
    outcome: Literal["success", "failure", "unknown", "not_applicable"]
    severity: str | int | float | None = None
    summary: str = Field(min_length=1, max_length=512)
    source_fields: dict[str, Any] = Field(default_factory=dict, max_length=64)
    native_event: NativeEventInput | None = None

    @field_validator("category")
    @classmethod
    def valid_category(cls, value):
        if not _CATEGORY.fullmatch(value):
            raise ValueError("category must be a lowercase namespaced token")
        return value

    @field_validator("activity")
    @classmethod
    def valid_activity(cls, value):
        if not value.strip() or any(ord(char) < 32 for char in value):
            raise ValueError("activity is invalid")
        return value

    @field_validator("severity")
    @classmethod
    def valid_severity(cls, value):
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("severity must be finite")
        if isinstance(value, (int, float)) and not isinstance(value, bool) and not 0 <= value <= 5:
            raise ValueError("numeric severity must be between 0 and 5")
        if isinstance(value, str) and (not value or len(value) > 64):
            raise ValueError("severity text is invalid")
        return value

    @field_validator("source_fields")
    @classmethod
    def namespaced_source_fields(cls, value):
        if any(not _EXTENSION.fullmatch(key) for key in value):
            raise ValueError("source field keys must be namespaced")
        return value


class EventSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal["1.0.0"] = "1.0.0"
    idempotency_key: str = Field(min_length=1, max_length=200)
    source_event_id: str | None = Field(default=None, max_length=200)
    event_time: str | None = None
    time_quality: Literal["source", "unknown", "unavailable"] = "source"
    source_payload: SourcePayload

    @field_validator("idempotency_key", "source_event_id")
    @classmethod
    def safe_identifiers(cls, value):
        if value is not None and (not value.strip() or any(ord(char) < 32 for char in value)):
            raise ValueError("identifier is invalid")
        return value

    @field_validator("event_time")
    @classmethod
    def valid_event_time(cls, value):
        if value is None:
            return value
        if not _RFC3339.fullmatch(value):
            raise ValueError("event_time must be RFC 3339 with an explicit UTC offset")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("event_time is invalid") from exc
        if parsed.utcoffset() is None:
            raise ValueError("event_time must include an offset")
        if abs(parsed.utcoffset().total_seconds()) > 14 * 60 * 60:
            raise ValueError("event_time offset is outside the supported range")
        return value

    @model_validator(mode="after")
    def time_quality_matches_time(self):
        if self.event_time is None and self.time_quality == "source":
            raise ValueError("missing event_time requires unknown or unavailable time_quality")
        if self.event_time is not None and self.time_quality != "source":
            raise ValueError("provided event_time requires source time_quality")
        return self


def validate_json_depth(value, *, max_depth=24, max_nodes=20000):
    """Bound recursive extension values after JSON parsing."""
    stack = [(value, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes or depth > max_depth:
            raise ValueError("source payload structure exceeds limits")
        if isinstance(current, dict):
            stack.extend((child, depth + 1) for child in current.values())
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)
        elif isinstance(current, float) and not math.isfinite(current):
            raise ValueError("non-finite numbers are not valid JSON values")


def normalize_source_payload(source_payload: SourcePayload) -> dict[str, Any]:
    severity = source_payload.severity
    severity_map = {
        "critical": 5, "high": 4, "medium": 3, "moderate": 3,
        "low": 2, "info": 1, "informational": 1, "none": 0,
    }
    if isinstance(severity, (int, float)) and not isinstance(severity, bool):
        normalized = int(severity) if float(severity).is_integer() else None
    elif isinstance(severity, str):
        normalized = severity_map.get(severity.strip().lower())
    else:
        normalized = None
    result = {
        "category": source_payload.category,
        "activity": source_payload.activity,
        "outcome": source_payload.outcome,
        "severity": {
            "source_value": severity,
            "normalized": normalized,
            "mapping": "sentinel-severity-map/1",
        },
        "summary": source_payload.summary,
        "extensions": {"source_fields": source_payload.source_fields},
    }
    if source_payload.native_event is not None:
        result["native_event"] = source_payload.native_event.normalize().model_dump(exclude_none=True)
    return result


def utc_now():
    return datetime.now(UTC)


def utc_text(value: datetime):
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def canonical_event_time(value: str | None):
    if value is None:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return utc_text(parsed)
