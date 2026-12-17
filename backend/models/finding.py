"""Typed public finding and lifecycle request contracts."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

FindingStatus = Literal["new", "active", "resolved", "suppressed", "withdrawn"]
FindingTransitionTarget = Literal["active", "resolved", "suppressed", "withdrawn"]


class FindingEvidenceReference(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    kind: str = Field(min_length=1, max_length=128)
    id: str = Field(min_length=1, max_length=128)
    role: str = Field(min_length=1, max_length=128)


class FindingRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    tenant_id: str
    schema_version: Literal["1.0.0"]
    finding_type: str
    status: FindingStatus
    created_at: str
    status_changed_at: str
    last_evaluated_at: str
    source: dict[str, Any]
    summary: str
    severity: dict[str, Any]
    confidence: dict[str, Any] | None
    idempotency_key: str
    evidence_refs: list[FindingEvidenceReference]
    rationale: dict[str, Any]
    retention: dict[str, Any] | None


class FindingTransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    to_status: FindingTransitionTarget
    reason: str = Field(min_length=1, max_length=1000)

    @field_validator("reason")
    @classmethod
    def reason_not_blank(cls, value):
        if not value.strip() or any(ord(char) < 32 and char not in "\t\n\r" for char in value):
            raise ValueError("reason must contain printable text")
        return value.strip()


class FindingReopenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    reason: str = Field(min_length=1, max_length=1000)

    @field_validator("reason")
    @classmethod
    def reason_not_blank(cls, value):
        if not value.strip() or any(ord(char) < 32 and char not in "\t\n\r" for char in value):
            raise ValueError("reason must contain printable text")
        return value.strip()


class FindingTransitionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    transition_id: str
    tenant_id: str
    finding_id: str
    from_status: FindingStatus | None
    to_status: FindingStatus
    actor_type: str
    actor_id: str
    reason: str
    authorization_ref: str | None
    occurred_at: str
