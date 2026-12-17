"""Event enrichment for P2.5 normalization and enrichment.

Enrichment is additive: it attaches computed, tenant-scoped fields to the
event's ``enrichment`` dict without modifying the original raw evidence,
normalized payload, or source-provided values. Enrichment lookups are
tenant-scoped and never introduce cross-tenant data.

Enrichment stages are injected per pipeline so the same boundary can be reused
by ingestion, outbox workers, and consumers. Each stage is a pure function
``(event, context) -> enrichment_dict``; exceptions in one stage are captured
and recorded as enrichment errors rather than failing the whole event.
"""

from collections.abc import Callable
from typing import Any

from backend.events.canonical import CanonicalSecurityEvent


class EnrichmentError(Exception):
    """Enrichment service failure."""


class EnrichmentStage:
    """A single enrichment stage with a name and a callable."""

    def __init__(self, name: str, func: Callable[[CanonicalSecurityEvent, dict[str, Any]], dict[str, Any]]):
        if not name or not isinstance(name, str):
            raise EnrichmentError("stage name is required")
        if not callable(func):
            raise EnrichmentError("stage func must be callable")
        self.name = name
        self.func = func


class EventEnricher:
    """Applies ordered enrichment stages to a canonical event.

    Stages run sequentially. Each stage receives the event and a shared
    context dict; its return value is merged into ``event.enrichment`` under
    the stage name. Stage failures are caught and recorded under
    ``enrichment["errors"][stage_name]`` so one bad stage cannot block
    enrichment of the rest.
    """

    def __init__(self, stages: list[EnrichmentStage] | None = None):
        self._stages = list(stages or [])

    def add_stage(self, stage: EnrichmentStage) -> None:
        self._stages.append(stage)

    def enrich(self, event: CanonicalSecurityEvent,
               context: dict[str, Any] | None = None) -> CanonicalSecurityEvent:
        """Apply all stages to the event and return the enriched event."""
        if not isinstance(event, CanonicalSecurityEvent):
            raise EnrichmentError("event must be a CanonicalSecurityEvent")
        ctx = dict(context or {})
        errors: dict[str, str] = {}
        enrichment = dict(event.enrichment or {})
        for stage in self._stages:
            try:
                result = stage.func(event, ctx)
                if not isinstance(result, dict):
                    raise EnrichmentError(f"stage '{stage.name}' returned non-dict")
                enrichment[stage.name] = result
            except Exception as exc:
                errors[stage.name] = f"{type(exc).__name__}: {exc}"
        if errors:
            enrichment["_enrichment_errors"] = errors
        return event.model_copy(update={"enrichment": enrichment})


def severity_normalization_stage(event: CanonicalSecurityEvent,
                                 context: dict[str, Any]) -> dict[str, Any]:
    """Built-in stage: record severity normalization provenance."""
    payload = event.canonical_payload or {}
    sev = payload.get("severity", {}) if isinstance(payload, dict) else {}
    normalized = sev.get("normalized") if isinstance(sev, dict) else None
    source_value = sev.get("source_value") if isinstance(sev, dict) else None
    mapping = sev.get("mapping") if isinstance(sev, dict) else None
    return {
        "source_severity": source_value,
        "normalized_severity": normalized,
        "severity_mapping": mapping,
        "normalized_at": event.processed_at.isoformat() if event.processed_at else None,
    }


def time_quality_stage(event: CanonicalSecurityEvent,
                       context: dict[str, Any]) -> dict[str, Any]:
    """Built-in stage: record time quality assessment."""
    return {
        "event_time": event.event_time.isoformat() if event.event_time else None,
        "observed_at": event.observed_at.isoformat() if event.observed_at else None,
        "ingested_at": event.ingested_at.isoformat() if event.ingested_at else None,
        "time_quality": event.time_quality.status if event.time_quality else None,
        "time_quality_reason": event.time_quality.reason if event.time_quality else None,
    }


def default_enricher() -> EventEnricher:
    """Return an enricher with the standard P2 enrichment stages."""
    enricher = EventEnricher()
    enricher.add_stage(EnrichmentStage("severity_normalization", severity_normalization_stage))
    enricher.add_stage(EnrichmentStage("time_quality", time_quality_stage))
    return enricher