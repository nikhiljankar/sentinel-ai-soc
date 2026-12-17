"""Typed, bounded analytics plans over authorized search projections."""

from dataclasses import dataclass
from typing import Literal

from backend.analyst_search.query import SearchRequest

MAX_GROUP_FIELDS = 2
MAX_ROWS = 100
MAX_BUCKETS = 500
MAX_PREDICATES = 4


@dataclass(frozen=True)
class TimeBin:
    interval: str
    kind: Literal["fixed_interval", "calendar_interval"]
    timezone: str = "UTC"


@dataclass(frozen=True)
class Group:
    name: str
    field: str
    time_bin: TimeBin | None = None


@dataclass(frozen=True)
class CountPredicate:
    operator: Literal["==", ">", ">=", "<", "<="]
    threshold: int


@dataclass(frozen=True)
class AggregationPlan:
    search: SearchRequest
    count_alias: str
    groups: tuple[Group, ...]
    predicates: tuple[CountPredicate, ...]
    order: str | None
    descending: bool
    take: int | None
