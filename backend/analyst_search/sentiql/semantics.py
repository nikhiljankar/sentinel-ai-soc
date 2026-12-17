"""Resolve aliases, validate pipeline semantics, and produce normalized search inputs."""

from datetime import UTC, datetime, timedelta
from types import MappingProxyType

from pydantic import ValidationError

from backend.analyst_search.fields import DEFAULT_FIELDS, FIELDS
from backend.analyst_search.query import Filter
from backend.analyst_search.sentiql.lexer import QueryError
from backend.analyst_search.sentiql.parser import Project, RelativeTime, Sort, Take, Where

ALIASES = MappingProxyType({
    "timestamp": "event_time",
    "ingestedat": "ingested_at",
    "eventid": "event_id",
    "eventuid": "event_id",
    "username": "actor.identity",
    "hostname": "host.hostname",
    "sourceip": "network.source_ip",
    "destinationip": "network.destination_ip",
    "category": "event_type",
    "outcome": "outcome",
    "severity": "severity",
    "summary": "summary",
})


def resolve(token):
    name = token.value.lower()
    name = ALIASES.get(name, name)
    if name not in FIELDS:
        raise QueryError("Unsupported analyst field", token)
    return name


def _timestamp(value, reference):
    if isinstance(value, RelativeTime):
        duration = value.duration.value
        seconds = int(duration[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[duration[-1]]
        if not 1 <= seconds <= 7 * 86400:
            raise QueryError("Relative duration must be between one second and seven days", value.duration)
        try:
            return reference - timedelta(seconds=seconds)
        except OverflowError as exc:
            raise QueryError("Relative timestamp is out of range", value.duration) from exc
    if value.kind != "string" or "T" not in value.value or len(value.value) > 40:
        raise QueryError("Expected an offset-aware timestamp string or ago(duration)", value)
    try:
        result = datetime.fromisoformat(value.value)
        if result.utcoffset() is None:
            raise ValueError
        return result.astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise QueryError("Invalid offset-aware timestamp", value) from exc


def analyze(tree, reference):
    if tree.dataset.value.lower() != "securityevents":
        raise QueryError("Unsupported dataset", tree.dataset)
    lower = upper = time_field = projection = sorting = take = None
    filters = []

    for operation in tree.operations:
        if take is not None:
            raise QueryError("Take must be the final operation", _position(operation))
        if isinstance(operation, Where):
            if projection is not None or sorting is not None:
                raise QueryError("Where must precede project and sort", operation.field)
            field = resolve(operation.field)
            op = operation.comparison.value
            rule = FIELDS[field]
            if rule.kind == "timestamp":
                if op not in (">", ">=", "<"):
                    raise QueryError("Unsupported time comparison", operation.comparison)
                if time_field is not None and time_field != field:
                    raise QueryError("Use a single timestamp field in time filters", operation.field)
                time_field = field
                value = _timestamp(operation.value, reference)
                if op == "<":
                    upper = value if upper is None else min(upper, value)
                else:
                    bound = (value, op == ">")
                    lower = bound if lower is None else max(lower, bound)
            else:
                if op != "==" or "eq" not in rule.operators:
                    raise QueryError("Unsupported field comparison", operation.comparison)
                token = operation.value.operator if isinstance(operation.value, RelativeTime) else operation.value
                if token.kind != "string":
                    raise QueryError("This field requires a string literal", token)
                if len(filters) == 8:
                    raise QueryError("Query exceeds the exact filter limit", operation.field)
                try:
                    filters.append(Filter(field=field, op="eq", value=token.value).model_dump())
                except ValidationError as exc:
                    raise QueryError("Invalid value for this field", token) from exc
        elif isinstance(operation, Project):
            if projection is not None:
                raise QueryError("Only one project operation is supported", operation.fields[0])
            projection = []
            for token in operation.fields:
                field = resolve(token)
                if field in projection:
                    raise QueryError("Duplicate projected field", token)
                projection.append(field)
        elif isinstance(operation, Sort):
            field = resolve(operation.field)
            if sorting is not None or not FIELDS[field].sortable:
                raise QueryError("Unsupported or repeated sort field", operation.field)
            if projection is not None and field not in projection:
                raise QueryError("Sort field is absent from the preceding projection", operation.field)
            sorting = field, operation.direction
        else:
            literal = operation.count.value
            if not literal.isdecimal() or not 1 <= int(literal) <= 1000:
                raise QueryError("Take requires an integer from 1 to 1000", operation.count)
            take = int(literal)

    end = upper if upper is not None else reference
    if lower is None or not timedelta(0) < end - lower[0] <= timedelta(days=7):
        raise QueryError("Query requires a lower time bound and a positive interval of at most seven days", tree.dataset)
    sort, direction = sorting or ("ingested_at", "desc")
    return {
        "start": lower[0].isoformat(), "end": end.isoformat(), "start_exclusive": lower[1],
        "time_field": time_field, "filters": filters, "fields": projection or DEFAULT_FIELDS,
        "sort": sort, "direction": direction, "result_cap": take or 1000,
    }


def _position(operation):
    if isinstance(operation, Project):
        return operation.fields[0]
    if isinstance(operation, Take):
        return operation.count
    return operation.field
