import sqlite3

import pytest
from test_outbox import _new_event

from backend.database import finding_repository as findings


@pytest.fixture
def finding_db(api_env, tmp_path):
    client, _, database_path = api_env
    response, _, _, _ = _new_event(client, database_path, tmp_path)
    assert response.status_code == 202, response.text
    connection = sqlite3.connect(database_path)
    try:
        evidence_id = connection.execute(
            "SELECT raw_payload_ref FROM security_events WHERE tenant_id='tenant_default' AND event_id=?",
            (response.json()["event_id"],),
        ).fetchone()[0]
    finally:
        connection.close()
    return database_path, response.json()["event_id"], evidence_id


def sample_finding(event_id, evidence_id):
    return {
        "tenant_id": "tenant_default",
        "finding_type": "sentinel.auth.bruteforce_candidate",
        "source": {
            "producer": "correlation",
            "detector": "auth_burst",
            "version": "4",
            "execution_id": "run_22",
        },
        "summary": "Repeated failed authentication attempts warrant review",
        "severity": {"normalized": "medium", "mapping": "severity-map/1"},
        "confidence": {"value": 0.82, "calibration": "auth-burst-cal/2"},
        "idempotency_key": "tenant-source-rule-window",
        "evidence_refs": [
            {"kind": "event", "id": event_id, "role": "supporting"},
            {"kind": "evidence", "id": evidence_id, "role": "raw_source"},
        ],
        "rationale": {
            "reason_codes": ["threshold_exceeded"],
            "uncertainty": "No conclusion about user intent",
        },
    }


def test_create_finding_uses_migration_schema_and_decodes_contract(finding_db):
    _, event_id, evidence_id = finding_db
    finding = findings.create_finding(**sample_finding(event_id, evidence_id))
    assert finding["finding_id"].startswith("fin_")
    assert finding["tenant_id"] == "tenant_default"
    assert finding["schema_version"] == "1.0.0"
    assert finding["status"] == "new"
    assert finding["source"]["detector"] == "auth_burst"
    assert finding["evidence_refs"][0]["id"] == event_id


def test_finding_is_not_visible_to_another_tenant(finding_db):
    _, event_id, evidence_id = finding_db
    created = findings.create_finding(**sample_finding(event_id, evidence_id))
    assert findings.get_finding("tenant_b", created["finding_id"]) is None


def test_identical_idempotent_request_returns_existing_finding(finding_db):
    _, event_id, evidence_id = finding_db
    payload = sample_finding(event_id, evidence_id)
    first = findings.create_finding(**payload)
    second = findings.create_finding(**payload)
    assert first["finding_id"] == second["finding_id"]


def test_conflicting_idempotent_request_is_rejected(finding_db):
    _, event_id, evidence_id = finding_db
    first = sample_finding(event_id, evidence_id)
    findings.create_finding(**first)
    conflicting = sample_finding(event_id, evidence_id)
    conflicting["summary"] = "Different finding content"
    with pytest.raises(findings.FindingConflictError):
        findings.create_finding(**conflicting)


def test_invalid_confidence_is_rejected(finding_db):
    _, event_id, evidence_id = finding_db
    payload = sample_finding(event_id, evidence_id)
    payload["confidence"] = {"value": 1.5}
    with pytest.raises(ValueError):
        findings.create_finding(**payload)


def test_nonexistent_and_cross_tenant_evidence_are_rejected(finding_db):
    _, event_id, evidence_id = finding_db
    payload = sample_finding(event_id, evidence_id)
    payload["evidence_refs"] = [
        {"kind": "event", "id": "evt_not_in_this_tenant", "role": "supporting"}
    ]
    with pytest.raises(ValueError, match="unavailable in this tenant"):
        findings.create_finding(**payload)


def test_finding_tenant_must_exist(finding_db):
    _, event_id, evidence_id = finding_db
    payload = sample_finding(event_id, evidence_id)
    payload["tenant_id"] = "tenant_missing"
    with pytest.raises(ValueError, match="tenant does not exist"):
        findings.create_finding(**payload)
