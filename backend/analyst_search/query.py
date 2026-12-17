"""Typed request and normalized query plan for analyst search."""

from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.analyst_search.fields import DEFAULT_FIELDS, FIELDS

MAX_RESULTS = 1000


class Filter(BaseModel):
    model_config = ConfigDict(extra="forbid")
    field: str = Field(max_length=64)
    op: Literal["eq"]
    value: str = Field(min_length=1, max_length=320)

    @model_validator(mode="after")
    def validate_filter(self):
        spec = FIELDS.get(self.field)
        if not spec or self.op not in spec.operators:
            raise ValueError("Unsupported field or operator")
        if any(ord(char) < 32 for char in self.value):
            raise ValueError("Invalid filter value")
        if spec.kind == "ip":
            value = ip_address(self.value)
            if getattr(value, "scope_id", None) is not None:
                raise ValueError("IPv6 scope identifiers are not searchable")
            self.value = str(value)
        if spec.kind == "hostname":
            self.value = self.value.lower()
        return self


class SearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: datetime
    end: datetime
    start_exclusive: bool = Field(default=False, strict=True)
    result_cap: int = Field(default=MAX_RESULTS, strict=True, ge=1, le=MAX_RESULTS)
    time_field: Literal["ingested_at", "event_time"] = "ingested_at"
    filters: list[Filter] = Field(default_factory=list, max_length=8)
    text: str | None = Field(default=None, min_length=1, max_length=200)
    sort: str = "ingested_at"
    direction: Literal["asc", "desc"] = "desc"
    fields: list[str] = Field(default_factory=lambda: list(DEFAULT_FIELDS), min_length=1, max_length=len(FIELDS))
    limit: int = Field(default=25, strict=True, ge=1, le=100)
    cursor: str | None = Field(default=None, max_length=2048)

    @field_validator("start", "end", mode="before")
    @classmethod
    def timestamp_string(cls, value):
        if not isinstance(value, str) or "T" not in value or len(value) > 40:
            raise ValueError("Use an offset-aware ISO 8601 timestamp")
        return value

    @model_validator(mode="after")
    def validate_plan(self):
        if self.start.utcoffset() is None or self.end.utcoffset() is None:
            raise ValueError("Time bounds must include a UTC offset")
        if not timedelta(0) < self.end - self.start <= timedelta(days=7):
            raise ValueError("Search requires a positive interval of at most seven days")
        if self.sort not in FIELDS or not FIELDS[self.sort].sortable:
            raise ValueError("Unsupported sort field")
        if len(set(self.fields)) != len(self.fields) or any(field not in FIELDS for field in self.fields):
            raise ValueError("Unsupported or duplicate projected field")
        if self.text is not None and not 1 <= len(self.text.split()) <= 24:
            raise ValueError("Search text must contain 1 to 24 words")
        return self

    def authorized(self, permissions):
        names = {*self.fields, self.sort, self.time_field, *(item.field for item in self.filters)}
        if self.text:
            names.update(name for name, rule in FIELDS.items() if rule.searchable)
        return all(FIELDS[name].permission in permissions for name in names)


def query_dsl(plan, scope, after, size):
    filters = [
        {"term": {"tenant_id": scope}},
        {"range": {plan.time_field: {"gt" if plan.start_exclusive else "gte": plan.start.isoformat(),
                                     "lt": plan.end.isoformat()}}},
        *({"term": {item.field: item.value}} for item in plan.filters),
    ]
    query = {"filter": filters}
    if plan.text:
        query["must"] = [{"multi_match": {"query": plan.text, "operator": "and",
                                         "fields": [name for name, rule in FIELDS.items() if rule.searchable]}}]
    sort = [{plan.sort: {"order": plan.direction, "missing": "_last"}}]
    if plan.sort != "event_id":
        sort.append({"event_id": "asc"})
    body = {"query": {"bool": query}, "sort": sort, "size": size, "track_total_hits": MAX_RESULTS,
            "timeout": "2s", "_source": sorted({*plan.fields, "tenant_id", "event_id"})}
    if after is not None:
        body["search_after"] = after
    return body
