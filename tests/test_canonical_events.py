from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from backend.events.canonical import (
    ActionOutcome,
    CanonicalSecurityEvent,
    EventSource,
    EvidenceReference,
    ParserVersion,
    Provenance,
    TimeQuality,
)
from backend.events.processing import EventProcessingBoundary


def valid_event(**updates):
    now = datetime(2026, 11, 15, 10, tzinfo=UTC)
    value = {
        "event_id": "evt_abc123", "tenant_id": "tenant_a",
        "source": EventSource(source_id="src_a", source_instance_id="inst_a",
                               product="identity", connector_id="con_a", workload_id="wli_a"),
        "idempotency_key": "idem_1", "event_time": now,
        "observed_at": now, "ingested_at": now, "processed_at": now,
        "time_quality": TimeQuality(status="source"),
        "category": "authentication", "summary": "Login failed",
        "action_outcome": ActionOutcome(action="login", outcome="failure"),
        "provenance": Provenance(collection_method="signed_connector_push",
                                 trust_status="validated", lineage=["evt_raw"]),
        "parser_version": ParserVersion(parser="source/1", normalizer="normalizer/1"),
    }
    value.update(updates)
    return CanonicalSecurityEvent(**value)


def test_canonical_event_valid_and_optional_context_is_absent():
    event = valid_event()
    assert event.schema_version == "sentinel.security-event/1.0.0"
    assert event.tenant_id == "tenant_a"
    assert event.actor is None and event.network is None
    assert event.file is None and event.process is None
    assert event.entities == [] and event.evidence == []


def test_tenant_identity_is_required_and_identifier_is_validated():
    with pytest.raises(ValidationError):
        valid_event(tenant_id="")
    with pytest.raises(ValidationError):
        valid_event(tenant_id="tenant a")


def test_timestamps_require_offsets_and_ordering():
    with pytest.raises(ValidationError):
        valid_event(event_time=datetime(2026, 11, 15))
    with pytest.raises(ValidationError):
        valid_event(processed_at=datetime(2026, 11, 14, tzinfo=UTC))
    with pytest.raises(ValidationError):
        valid_event(event_time=None, time_quality=TimeQuality(status="source"))


def test_schema_version_evidence_and_provenance_are_strict():
    with pytest.raises(ValidationError):
        valid_event(schema_version="1.0.1")
    with pytest.raises(ValidationError):
        EvidenceReference(evidence_id="evidence", digest_sha256="not-a-digest")
    with pytest.raises(ValidationError):
        Provenance(collection_method="push", trust_status="trusted")
    with pytest.raises(ValidationError):
        valid_event(unexpected="value")


def test_security_context_validation_and_versioned_pipeline_order():
    with pytest.raises(ValidationError):
        valid_event(network={"source_ip": "999.1.1.1"})
    with pytest.raises(ValidationError):
        valid_event(mitre={"technique_ids": ["T123"]})


def test_processing_boundary_runs_in_declared_order():
    event = valid_event()
    order = []
    boundary = EventProcessingBoundary(
        accept=lambda item: order.append("accept") or item,
        normalize=lambda item: order.append("normalize") or item,
        enrich=lambda item: order.append("enrich") or item,
        detect=lambda item: order.append("detect") or "done",
    )
    result, detection = boundary.process(event)
    assert result is event and detection == "done"
    assert order == ["accept", "normalize", "enrich", "detect"]
