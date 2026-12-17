from contextlib import closing
from datetime import UTC, datetime, timedelta

from test_api_security import auth
from test_event_ingestion import _db, _signed_headers
from test_outbox import _new_event


def verify_usage(client, root, admin, monkeypatch, *, minimum_events, expected_bytes=None):
    feature = f"{root}/features/operational_usage"
    now = datetime.now(UTC)
    params = {"since": (now - timedelta(hours=1)).isoformat(), "until": (now + timedelta(seconds=5)).isoformat()}
    usage = f"{root}/events/usage"

    def update(enabled, revision):
        return client.request("PUT", feature, headers=admin,
                              json={"enabled": enabled, "revision": revision, "reason": "Controlled rollout"})

    assert client.get(usage, headers=admin, params=params).status_code == 404
    assert update(True, 0).json()["effective"] is True
    assert update(False, 0).status_code == 409
    report = client.get(usage, headers=admin, params=params)
    assert report.status_code == 200, report.text
    result = report.json()
    assert result["accepted_events"] >= minimum_events
    if expected_bytes is not None:
        assert result["accepted_events"] == minimum_events
        assert result["accepted_bytes"] == result["retained_payload_bytes"] == expected_bytes
    assert result["accepted_events_per_second"] > 0
    assert result["ingestion_processing_us"] > 0
    with monkeypatch.context() as patch:
        patch.setenv("SENTINEL_OPTIONAL_FEATURES_DISABLED", "1")
        assert client.get(usage, headers=admin, params=params).status_code == 404
    assert update(None, 1).json()["effective"] is False
    history = client.get(f"{feature}/history", headers=admin).json()
    assert [(row["revision"], row["enabled"]) for row in history] == [(2, None), (1, True)]
    assert client.get(usage, headers=admin, params=params).status_code == 404


def verify_incident(client, case_url, admin, reviewer, evidence_id):
    url = f"{case_url}/incident-decisions"
    decision = {"revision": 0, "rubric_version": "1", "compromise": "confirmed",
                "business_impact": "material", "investigation_priority": "normal",
                "rationale": "Reviewed controlled evidence", "evidence_refs": [evidence_id]}
    assert client.post(url, headers=admin, json=decision).status_code == 403
    assert client.post(url, headers=reviewer, json={**decision, "evidence_refs": ["evd_missing"]}).status_code == 422
    created = client.post(url, headers=reviewer, json=decision)
    assert created.status_code == 201, created.text
    assert created.json()["severity"] == "critical"
    assert created.json()["is_incident"] is True
    assert client.post(url, headers=reviewer, json=decision).status_code == 409
    reassessed = client.post(url, headers=reviewer, json={
        **decision, "revision": 1, "compromise": "not_established", "business_impact": "none",
    })
    assert reassessed.status_code == 201, reassessed.text
    assert reassessed.json()["is_incident"] is False
    assert client.get(url, headers=reviewer).json() == [reassessed.json(), created.json()]


def test_incident_and_usage_workflow(api_env, tmp_path, monkeypatch):
    client, token, database_path = api_env
    admin, reviewer = auth(token("subject-a")), auth(token("subject-ro"))
    root = "/api/v1/tenants/tenant_default"
    accepted, body, key, credential = _new_event(client, database_path, tmp_path)
    assert accepted.status_code == 202, accepted.text
    duplicate = client.post(f"{root}/events", content=body,
                            headers=_signed_headers(credential["key_id"], key, "tenant_default", body))
    assert duplicate.json()["duplicate"] is True
    with closing(_db(database_path)) as connection:
        alert_id = connection.execute("SELECT alert_id FROM detection_alerts").fetchone()[0]
    granted = client.post(f"{root}/members", headers=admin, json={
        "provider_connection_id": "pc_default", "subject": "subject-ro", "role": "incident_reviewer",
    })
    assert granted.status_code == 201, granted.text
    draft = client.post(f"{root}/cases", headers=admin, json={"title": "Review synthetic incident"}).json()
    case_url = f"{root}/cases/{draft['case_id']}"
    assert client.request("PUT", f"{case_url}/alerts/{alert_id}", headers=admin,
                          json={"reason": "Evidence source"}).status_code == 200
    verify_incident(client, case_url, admin, reviewer, accepted.json()["raw_payload_ref"])
    assert client.get(case_url, headers=admin).json() == draft
    verify_usage(client, root, admin, monkeypatch, minimum_events=1, expected_bytes=len(body))


def test_feature_evaluation_fails_closed_without_config(monkeypatch):
    import sqlite3

    from backend.configuration.features import Feature, enabled_for

    class UnavailableConfiguration:
        calls = 0

        def execute(self, *args):
            self.calls += 1
            raise sqlite3.OperationalError("configuration unavailable")

    connection = UnavailableConfiguration()
    monkeypatch.setenv("SENTINEL_OPTIONAL_FEATURES_DISABLED", "0")
    assert not enabled_for(tenant_id="tenant_default", feature=Feature.OPERATIONAL_USAGE, connection=connection)
    assert connection.calls == 1
    monkeypatch.setenv("SENTINEL_OPTIONAL_FEATURES_DISABLED", "1")
    assert not enabled_for(tenant_id="tenant_default", feature=Feature.OPERATIONAL_USAGE, connection=connection)
    assert connection.calls == 1
