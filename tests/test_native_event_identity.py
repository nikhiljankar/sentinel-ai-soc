"""Synthetic structured collector fixtures, independent of production connectors."""

import hashlib
import json

import pytest

from backend.events.canonical import CanonicalSecurityEvent
from backend.events.contracts import SourcePayload, normalize_source_payload
from backend.events.storage import analyst_projection
from test_event_ingestion import _body, _credential, _db, _signed_headers

WINDOWS = "Microsoft-Windows-Security-Auditing"


@pytest.mark.parametrize(("provider", "code", "category", "action", "outcome"), [
    (WINDOWS, 4624, "authentication", "login", "success"),
    (WINDOWS, "04625", "authentication", "login", "failure"),
    (WINDOWS, 4634, "authentication", "logout", "success"),
    (WINDOWS, 4672, "authentication", "assign_privileges", "success"),
    (WINDOWS, 4688, "process", "create_process", "success"),
    ("Microsoft-Windows-Sysmon", 1, "process", "create_process", "unknown"),
    ("Unknown-Windows-Provider", 4624, "other", "observe", "unknown"),
])
def test_windows_provider_code_and_classification(provider, code, category, action, outcome):
    source = SourcePayload(category=category, activity=action, outcome=outcome, summary="Synthetic",
                           native_event={"format": "windows_event_log", "provider": provider, "code": code})
    normalized = normalize_source_payload(source)
    assert normalized["native_event"] == {
        "format": "windows_event_log", "provider": provider.lower(), "code": str(int(code)),
    }
    assert (normalized["category"], normalized["activity"], normalized["outcome"]) == (category, action, outcome)


@pytest.mark.parametrize(("native", "expected"), [
    ({"format": "windows_event_log", "provider": "Legacy", "code": 42, "qualifiers": 1}, "65578"),
    ({"format": "linux_audit", "provider": "linux-audit", "code": "SYSCALL"}, "SYSCALL"),
    ({"format": "rfc5424", "provider": "sshd", "code": "AUTH_FAILURE"}, "AUTH_FAILURE"),
    ({"format": "rfc5424", "provider": "sshd", "code": "-"}, None),
    ({"format": "generic", "provider": "Unknown Vendor", "code": "001"}, "001"),
    ({"format": "generic", "provider": "Unknown Vendor"}, None),
])
def test_other_native_codes(native, expected):
    source = SourcePayload(category="other", activity="observe", outcome="unknown", summary="Synthetic",
                           native_event=native)
    assert normalize_source_payload(source)["native_event"].get("code") == expected


@pytest.mark.parametrize("bad", [
    {"provider": False}, {"provider": " p"}, {"provider": "name\n"}, {"provider": "a" * 129},
    {"code": True}, {"code": 4.0}, {"code": -1}, {"code": ["4624"]}, {"code": "a" * 129},
    {"code": "1\n"}, {"code": "other"}, {"code": 65536}, {"code": None, "qualifiers": 1},
    {"tenant_id": "tenant_b"},
])
def test_malformed_native_codes_are_rejected(bad):
    raw = json.loads(_body())
    raw["source_payload"]["native_event"] = {
        "format": "windows_event_log", "provider": WINDOWS, "code": 4624, **bad,
    }
    from backend.events.errors import EventServiceError
    from backend.events.service import _parse_submission

    with pytest.raises(EventServiceError) as error:
        _parse_submission(json.dumps(raw).encode())
    assert error.value.status_code == 422


def test_signed_native_code_preserves_identity_replay_and_evidence(api_env, tmp_path):
    client, token, db_path = api_env
    credential, key = _credential(tmp_path)
    submission = json.loads(_body(source_event_id="windows-record-123"))
    submission["source_payload"]["native_event"] = {
        "format": "windows_event_log", "provider": WINDOWS, "code": 4624,
    }
    raw = json.dumps(submission).encode()
    route = "/api/v1/tenants/tenant_default/events"

    def post(body):
        return client.post(route, content=body, headers=_signed_headers(
            credential["key_id"], key, "tenant_default", body,
        ))

    accepted = post(raw)
    assert accepted.status_code == 202, accepted.text
    event_id = accepted.json()["event_id"]
    assert event_id != "4624" and event_id != submission["source_event_id"]
    duplicate = post(raw)
    assert duplicate.status_code == 202 and duplicate.json()["duplicate"]
    assert duplicate.json()["event_id"] == event_id
    submission["source_payload"]["native_event"]["provider"] = "Other-Provider"
    assert post(json.dumps(submission).encode()).status_code == 409
    submission["source_payload"]["native_event"]["code"] = False
    assert post(json.dumps(submission).encode()).status_code == 422

    headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}
    stored = client.get(f"{route}/{event_id}", headers=headers).json()
    replay = client.post(f"{route}/{event_id}/replay", headers=headers)
    assert replay.status_code == 200, replay.text
    assert replay.json()["payload"] == stored["payload"]
    assert replay.json()["normalizer_version"] == "sentinel-generic-source/2"
    assert stored["source_event_id"] == "windows-record-123"
    assert stored["source"]["product"] == "sentinel-synthetic"

    with _db(db_path) as connection:
        evidence = connection.execute("SELECT body, sha256 FROM raw_event_payloads WHERE evidence_id=?",
                                      (accepted.json()["raw_payload_ref"],)).fetchone()
        assert evidence["body"] == raw and evidence["sha256"] == hashlib.sha256(raw).hexdigest()
        outbox = connection.execute("SELECT canonical_event_json FROM event_outbox WHERE event_id=?",
                                    (event_id,)).fetchone()
    event = CanonicalSecurityEvent.model_validate_json(outbox["canonical_event_json"])
    assert event.event_id == event_id and event.tenant_id == "tenant_default"
    assert event.evidence[0].digest_sha256 == evidence["sha256"]
    assert analyst_projection(event)["native_event"] == stored["payload"]["native_event"]
    historical = event.model_dump_json(exclude={"native_event"})
    legacy_event = CanonicalSecurityEvent.model_validate_json(historical)
    assert legacy_event.native_event is None and "native_event" not in legacy_event.model_dump()
    assert CanonicalSecurityEvent.model_validate_json(event.model_dump_json()) == event


def test_historical_extension_is_never_treated_as_native_identity():
    raw = json.loads(_body())
    raw["source_payload"]["source_fields"]["windows.EventID"] = 4624
    result = normalize_source_payload(SourcePayload.model_validate(raw["source_payload"]))
    assert "native_event" not in result
    assert result["extensions"]["source_fields"]["windows.EventID"] == 4624
