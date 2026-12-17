"""Internal event processing boundary shared by transport and consumers."""
from collections.abc import Callable
from typing import Protocol

from backend.events.canonical import CanonicalSecurityEvent


class EventProcessor(Protocol):
    def process(self, event: CanonicalSecurityEvent) -> object: ...


class EventProcessingBoundary:
    """Explicit VALIDATE -> ACCEPT -> NORMALIZE -> ENRICH -> DETECT hooks.

    Transport authentication and payload parsing remain at the ingestion edge.
    `accept` is expected to durably commit before downstream hooks are invoked.
    Each hook is injectable so queue consumers can reuse the same boundary.
    """

    def __init__(self, *, accept: Callable, normalize: Callable,
                 enrich: Callable | None = None, detect: Callable | None = None):
        self.accept = accept
        self.normalize = normalize
        self.enrich = enrich or (lambda event: event)
        self.detect = detect or (lambda event: None)

    def process(self, event):
        validated = event if isinstance(event, CanonicalSecurityEvent) else CanonicalSecurityEvent.model_validate(event)
        accepted = self.accept(validated)
        normalized = self.normalize(accepted)
        enriched = self.enrich(normalized)
        return enriched, self.detect(enriched)


def validate_canonical_event(value):
    return CanonicalSecurityEvent.model_validate(value)
