"""Validated, bounded contracts for the AI gateway."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class EvidenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=1, max_length=120)
    observed_at: datetime
    observation: str = Field(min_length=1, max_length=4000)

    @field_validator("observed_at")
    @classmethod
    def timestamp_has_timezone(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Evidence timestamp must include a timezone")
        return value


class AnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_id: str = Field(min_length=1, max_length=120)
    prompt: str = Field(min_length=1, max_length=8000)
    evidence: list[EvidenceItem] = Field(min_length=1, max_length=40)

    @field_validator("prompt")
    @classmethod
    def prompt_not_blank(cls, value):
        if not value.strip():
            raise ValueError("Prompt must not be blank")
        return value

    @model_validator(mode="after")
    def validate_evidence(self):
        ids = [item.evidence_id for item in self.evidence]
        if len(set(ids)) != len(ids):
            raise ValueError("Evidence identifiers must be unique")
        if len(self.prompt) + sum(len(item.observation) for item in self.evidence) > 20000:
            raise ValueError("Combined analysis input is too large")
        return self


class AnalysisClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["inference"]
    statement: str = Field(min_length=1, max_length=2000)
    evidence_ids: list[str] = Field(min_length=1, max_length=40)
    confidence: float = Field(ge=0, le=1)
    uncertainty: str = Field(min_length=1, max_length=1000)


class AnalysisDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1, max_length=4000)
    summary_evidence_ids: list[str] = Field(min_length=1, max_length=40)
    summary_confidence: float = Field(ge=0, le=1)
    summary_uncertainty: str = Field(min_length=1, max_length=1000)
    claims: list[AnalysisClaim] = Field(max_length=40)
    limitations: list[str] = Field(max_length=20)

    @field_validator("limitations")
    @classmethod
    def limit_limitation_lengths(cls, values):
        if any(not value.strip() or len(value) > 1000 for value in values):
            raise ValueError("Limitations must be non-empty and bounded")
        return values


class AnalysisResponse(BaseModel):
    request_id: str
    provider: str
    model: str
    supplied_evidence: list[EvidenceItem]
    result: AnalysisDocument
    usage: dict[str, int] | None
    estimated_cost: float | None
