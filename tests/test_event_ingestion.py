import hashlib
import json
import os
import sqlite3
import time
import uuid
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives import serialization

from backend.events import service as event_service
from backend.events.service import signing_message
from backend.events.synthetic import build_synthetic_event
from backend.events.workloads import (
    issue_workload_key,
    revoke_workload,
    revoke_workload_key,
)


def _credential(tmp_path, tenant_id="tenant_default", source_id="src_synthetic",
                source_instance_id="instance_synthetic"):
    private_path = tmp_path / ("workload-" + uuid.uuid4().hex + ".pem")
    result = issue_workload_key(
        tenant_id=tenant_id,
        source_id=source_id,
        source_instance_id=source_instance_id,
        connector_id="con_synthetic",
        product="sentinel-synthetic",
        product_version="1",
        private_key_file=private_path,
        expires_in_days=1,
    )
    key = serialization.load_pem_private_key(private_path.read_bytes(), password=None)
    assert os.stat(private_path).st_mode & 0o777 == 0o600
    return result, key


def _signed_headers(key_id, private_key, tenant_id, raw_body, *, timestamp=None,
                    nonce=None, path=None):
    timestamp = timestamp or str(int(time.time()))
    nonce = nonce or uuid.uuid4().hex
    path = path or f"/api/v1/tenants/{tenant_id}/events"
    message = signing_message(
        method="POST", path=path, timestamp=timestamp, nonce=nonce,
        raw_body=raw_body,
    )
    return {
        "Content-Type": "application/json",
        "X-Sentinel-Key-Id": key_id,
        "X-Sentinel-Timestamp": timestamp,
        "X-Sentinel-Nonce": nonce,
        "X-Sentinel-Signature": private_key.sign(message).hex(),
    }


def _body(**overrides):
    value = build_synthetic_event(idempotency_key="synthetic-event-1")
    value.update(overrides)
    return json.dumps(value, separators=(",", ":")).encode()


def _db(database_path):
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def test_signed_ingest_preserves_raw_normalizes_and_is_idempotent(api_env, tmp_path):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    headers = _signed_headers(credential["key_id"], private_key, "tenant_default", raw_body)
    accepted = client.post("/api/v1/tenants/tenant_default/events", content=raw_body, headers=headers)
    assert accepted.status_code == 202, accepted.text
    result = accepted.json()
    assert result["duplicate"] is False
    assert result["event_id"].startswith("evt_")
    assert result["raw_event_id"].startswith("evt_")
    assert result["raw_event_id"] != result["event_id"]
    assert result["ingestion_id"].startswith("ing_")
    assert result["raw_payload_ref"].startswith("evd_")

    connection = _db(database_path)
    raw = connection.execute(
        "SELECT body,sha256 FROM raw_event_payloads WHERE tenant_id=? AND evidence_id=?",
        ("tenant_default", result["raw_payload_ref"]),
    ).fetchone()
    assert raw["body"] == raw_body
    assert hashlib.sha256(raw_body).hexdigest() == raw["sha256"]
    assert connection.execute(
        "SELECT COUNT(*) FROM security_events WHERE tenant_id=? AND ingestion_id=?",
        ("tenant_default", result["ingestion_id"]),
    ).fetchone()[0] == 2
    connection.close()

    user_headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}
    listed = client.get("/api/v1/tenants/tenant_default/events", headers=user_headers)
    assert listed.status_code == 200
    event = listed.json()["events"][0]
    assert event["event_id"] == result["event_id"]
    assert event["payload"]["category"] == "authentication"
    assert event["payload"]["severity"]["normalized"] == 3
    assert event["source"]["product"] == "sentinel-synthetic"
    assert event["provenance"]["parser"]["version"] == "1"
    assert "body" not in event and "source_payload" not in event
    assert client.get(
        f"/api/v1/tenants/tenant_default/events/{result['event_id']}",
        headers=user_headers,
    ).json()["event_id"] == result["event_id"]

    duplicate = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body),
    )
    assert duplicate.status_code == 202
    assert duplicate.json()["duplicate"] is True
    assert duplicate.json()["event_id"] == result["event_id"]
    changed = json.loads(raw_body)
    changed["source_payload"]["summary"] = "different signed content"
    conflict_body = json.dumps(changed, separators=(",", ":")).encode()
    conflict = client.post(
        "/api/v1/tenants/tenant_default/events", content=conflict_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", conflict_body),
    )
    assert conflict.status_code == 409

    connection = _db(database_path)
    assert connection.execute(
        "SELECT COUNT(*) FROM security_events WHERE tenant_id='tenant_default' AND record_kind='normalized'"
    ).fetchone()[0] == 1
    audit = connection.execute(
        "SELECT actor_type,action,outcome,before_json,after_json FROM audit_events WHERE tenant_id='tenant_default' AND resource_id=? ORDER BY occurred_at,id",
        (result["event_id"],),
    ).fetchall()
    assert any(row["actor_type"] == "workload" and row["action"] == "event.ingested" and row["outcome"] == "success" for row in audit)
    assert any(row["action"] == "event.ingestion.duplicate" for row in audit)
    assert all(row["before_json"] is None and row["after_json"] is None for row in audit)
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' AND action='event.query' AND outcome='success'"
    ).fetchone()[0] == 1
    for statement in (
        "UPDATE security_events SET payload_json='{}' WHERE tenant_id='tenant_default'",
        "DELETE FROM raw_event_payloads WHERE tenant_id='tenant_default'",
    ):
        try:
            connection.execute(statement)
        except sqlite3.Error:
            pass
        else:
            raise AssertionError("stored event and raw payload data must be append-only")
    connection.close()


def test_rejects_human_auth_invalid_credentials_and_malformed_or_oversized_events(api_env, tmp_path):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    path = "/api/v1/tenants/tenant_default/events"
    human = client.post(path, content=raw_body, headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token('subject-a')}",
        "X-Tenant-ID": "tenant_default",
    })
    assert human.status_code == 401

    invalid = _signed_headers(credential["key_id"], private_key, "tenant_default", raw_body)
    invalid["X-Sentinel-Signature"] = "0" * 128
    assert client.post(path, content=raw_body, headers=invalid).status_code == 401

    malformed_body = b'{"schema_version":"1.0.0","idempotency_key":"bad","source_payload":{}}'
    malformed = client.post(
        path, content=malformed_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", malformed_body),
    )
    assert malformed.status_code == 422

    duplicate_keys = b'{"idempotency_key":"a","idempotency_key":"b"}'
    duplicate = client.post(
        path, content=duplicate_keys,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", duplicate_keys),
    )
    assert duplicate.status_code == 422

    too_large = b"{" + b" " * event_service.MAX_BODY_BYTES
    oversized = client.post(
        path, content=too_large,
        headers={"Content-Type": "application/json", **_signed_headers(
            credential["key_id"], private_key, "tenant_default", too_large,
        )},
    )
    assert oversized.status_code == 413

    invalid_event_time = json.loads(raw_body)
    invalid_event_time["event_time"] = "2026-01-01T00:00:00"
    invalid_body = json.dumps(invalid_event_time).encode()
    assert client.post(
        path, content=invalid_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", invalid_body),
    ).status_code == 422

    connection = _db(database_path)
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' AND action='event.ingestion.denied' AND reason='invalid_event_payload'"
    ).fetchone()[0] >= 2
    assert connection.execute(
        "SELECT COUNT(*) FROM security_events"
    ).fetchone()[0] == 0
    connection.close()


def test_tenant_binding_is_enforced_for_ingest_query_and_replay(api_env, tmp_path):
    client, token, _ = api_env
    credential_a, key_a = _credential(tmp_path)
    body_a = _body(idempotency_key="tenant-a-event")
    accepted_a = client.post(
        "/api/v1/tenants/tenant_default/events", content=body_a,
        headers=_signed_headers(credential_a["key_id"], key_a, "tenant_default", body_a),
    )
    assert accepted_a.status_code == 202

    credential_b, key_b = _credential(
        tmp_path, tenant_id="tenant_b", source_id="src_b", source_instance_id="instance_b",
    )
    body_b = _body(idempotency_key="tenant-b-event")
    accepted_b = client.post(
        "/api/v1/tenants/tenant_b/events", content=body_b,
        headers=_signed_headers(credential_b["key_id"], key_b, "tenant_b", body_b),
    )
    assert accepted_b.status_code == 202

    tenant_a_headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}
    tenant_b_headers = {"Authorization": f"Bearer {token('subject-b')}", "X-Tenant-ID": "tenant_b"}
    assert client.get("/api/v1/tenants/tenant_b/events", headers=tenant_a_headers).status_code == 404
    assert client.get("/api/v1/tenants/tenant_default/events", headers=tenant_b_headers).status_code == 404
    assert client.get(
        f"/api/v1/tenants/tenant_default/events/{accepted_b.json()['event_id']}",
        headers=tenant_a_headers,
    ).status_code == 404

    signed_for_b = _signed_headers(
        credential_b["key_id"], key_b, "tenant_default", body_b,
        path="/api/v1/tenants/tenant_default/events",
    )
    assert client.post(
        "/api/v1/tenants/tenant_default/events", content=body_b, headers=signed_for_b,
    ).status_code == 401

    assert client.post(
        f"/api/v1/tenants/tenant_default/events/{accepted_a.json()['event_id']}/replay",
        headers=tenant_a_headers,
    ).status_code == 200
    read_only_headers = {"Authorization": f"Bearer {token('subject-ro')}", "X-Tenant-ID": "tenant_default"}
    assert client.post(
        f"/api/v1/tenants/tenant_default/events/{accepted_a.json()['event_id']}/replay",
        headers=read_only_headers,
    ).status_code == 403


def test_replay_is_read_only_authorized_audited_and_integrity_checked(api_env, tmp_path):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    body = _body()
    accepted = client.post(
        "/api/v1/tenants/tenant_default/events", content=body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", body),
    )
    assert accepted.status_code == 202
    event_id = accepted.json()["event_id"]
    headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}
    connection = _db(database_path)
    before = connection.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
    connection.close()

    replay = client.post(f"/api/v1/tenants/tenant_default/events/{event_id}/replay", headers=headers)
    assert replay.status_code == 200, replay.text
    replay_body = replay.json()
    assert replay_body["event_id"] == event_id
    assert replay_body["side_effects"] == "none"
    assert "Synthetic test" in replay_body["payload"]["summary"]
    assert "source_payload" not in replay_body and "body" not in replay_body

    connection = _db(database_path)
    assert connection.execute("SELECT COUNT(*) FROM security_events").fetchone()[0] == before
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' AND action='event.replayed' AND resource_id=? AND outcome='success'",
        (event_id,),
    ).fetchone()[0] == 1
    raw_ref = accepted.json()["raw_payload_ref"]
    connection.execute("DROP TRIGGER raw_event_payloads_no_update")
    connection.execute("UPDATE raw_event_payloads SET sha256=? WHERE tenant_id=? AND evidence_id=?",
                       ("0" * 64, "tenant_default", raw_ref))
    connection.execute("""CREATE TRIGGER raw_event_payloads_no_update BEFORE UPDATE ON raw_event_payloads
        BEGIN SELECT RAISE(ABORT,'raw event payloads are append only'); END""")
    connection.commit()
    connection.close()
    failed = client.post(f"/api/v1/tenants/tenant_default/events/{event_id}/replay", headers=headers)
    assert failed.status_code == 409
    connection = _db(database_path)
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' AND action='event.replay.integrity_failure' AND resource_id=?",
        (event_id,),
    ).fetchone()[0] == 1
    connection.close()


def test_persistence_failure_rolls_back_and_retry_succeeds(api_env, tmp_path, monkeypatch):
    client, _, database_path = api_env
    credential, private_key = _credential(tmp_path)
    body = _body(idempotency_key="retry-after-persistence-failure")
    path = "/api/v1/tenants/tenant_default/events"

    def readonly_connection():
        connection = sqlite3.connect(f"file:{database_path}?mode=ro", uri=True, timeout=1)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    with monkeypatch.context() as scoped:
        scoped.setattr(event_service, "get_connection", readonly_connection)
        failed = client.post(
            path, content=body,
            headers=_signed_headers(credential["key_id"], private_key, "tenant_default", body),
        )
    assert failed.status_code == 503

    retried = client.post(
        path, content=body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", body),
    )
    assert retried.status_code == 202, retried.text
    assert retried.json()["duplicate"] is False
    connection = _db(database_path)
    assert connection.execute(
        "SELECT COUNT(*) FROM security_events WHERE tenant_id='tenant_default' AND record_kind='normalized'"
    ).fetchone()[0] == 1
    connection.close()


def test_workload_key_revocation_is_audited_and_takes_effect(api_env, tmp_path):
    client, _, _ = api_env
    credential, private_key = _credential(tmp_path)
    body = _body()
    assert revoke_workload_key(tenant_id="tenant_default", key_id=credential["key_id"])["key_id"] == credential["key_id"]
    rejected = client.post(
        "/api/v1/tenants/tenant_default/events", content=body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", body),
    )
    assert rejected.status_code == 401


def test_key_rotation_overlap_expiration_and_nonce_replay(api_env, tmp_path, monkeypatch):
    client, _, database_path = api_env
    original, original_private = _credential(tmp_path)
    rotated_path = tmp_path / "rotated-key.pem"
    rotated = issue_workload_key(
        tenant_id="tenant_default", workload_id=original["workload_id"],
        private_key_file=rotated_path, expires_in_days=1,
    )
    rotated_private = serialization.load_pem_private_key(rotated_path.read_bytes(), password=None)
    path = "/api/v1/tenants/tenant_default/events"

    first_body = _body(idempotency_key="before-rotation")
    first_headers = _signed_headers(original["key_id"], original_private, "tenant_default", first_body)
    first = client.post(path, content=first_body, headers=first_headers)
    assert first.status_code == 202
    replayed_nonce = client.post(path, content=first_body, headers=first_headers)
    assert replayed_nonce.status_code == 409

    rotated_body = _body(idempotency_key="after-rotation")
    assert client.post(
        path, content=rotated_body,
        headers=_signed_headers(rotated["key_id"], rotated_private, "tenant_default", rotated_body),
    ).status_code == 202

    # Explicit revocation ends the overlap period for the old key only.
    revoke_workload_key(tenant_id="tenant_default", key_id=original["key_id"])
    revoked_body = _body(idempotency_key="revoked-key")
    assert client.post(
        path, content=revoked_body,
        headers=_signed_headers(original["key_id"], original_private, "tenant_default", revoked_body),
    ).status_code == 401

    expires_at = datetime.fromisoformat(rotated["expires_at"].replace("Z", "+00:00"))
    simulated_now = expires_at + timedelta(minutes=1)
    monkeypatch.setattr(event_service, "utc_now", lambda: simulated_now)
    expired_body = _body(idempotency_key="expired-key")
    assert client.post(
        path, content=expired_body,
        headers=_signed_headers(
            rotated["key_id"], rotated_private, "tenant_default", expired_body,
            timestamp=str(int(simulated_now.timestamp())),
        ),
    ).status_code == 401

    connection = _db(database_path)
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' AND action='event.ingestion.denied' AND reason='request_nonce_replayed'"
    ).fetchone()[0] == 1
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' AND action='event.ingestion.denied' AND reason='credential_revoked'"
    ).fetchone()[0] == 1
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' AND action='event.ingestion.denied' AND reason='credential_expired_or_inactive'"
    ).fetchone()[0] == 1
    connection.close()


def test_event_query_filters_boundaries_and_content_type(api_env, tmp_path):
    client, token, database_path = api_env
    credential_a, key_a = _credential(tmp_path)
    credential_b, key_b = _credential(
        tmp_path, source_id="src_other", source_instance_id="instance_other",
    )
    path = "/api/v1/tenants/tenant_default/events"
    body_a = _body(idempotency_key="filter-source-a")
    assert client.post(
        path, content=body_a,
        headers=_signed_headers(credential_a["key_id"], key_a, "tenant_default", body_a),
    ).status_code == 202
    body_b = _body(idempotency_key="filter-source-b")
    assert client.post(
        path, content=body_b,
        headers=_signed_headers(credential_b["key_id"], key_b, "tenant_default", body_b),
    ).status_code == 202

    user = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}

    assert client.get(path + "?source_id=src_synthetic", headers=user).json()["count"] == 1
    assert client.get(path + "?source_id=src_other", headers=user).json()["count"] == 1
    assert client.get(path + "?source_id=src_unknown", headers=user).json()["count"] == 0

    now = datetime.now(UTC)
    past = (now - timedelta(days=1)).isoformat(timespec="microseconds").replace("+00:00", "Z")
    future = (now + timedelta(days=1)).isoformat(timespec="microseconds").replace("+00:00", "Z")
    assert client.get(path + f"?since={past}&until={future}", headers=user).json()["count"] == 2
    assert client.get(path + f"?until={past}", headers=user).json()["count"] == 0
    assert client.get(path + f"?since={future}", headers=user).json()["count"] == 0

    for invalid in ("not-a-time", "2026-01-01T00:00:00", "2026-01-01T00:00:00Z" + "x" * 20):
        response = client.get(path + f"?since={invalid}", headers=user)
        assert response.status_code == 422, (invalid, response.text)
    assert client.get(
        path + f"?since={future}&until={past}", headers=user,
    ).status_code == 422

    assert client.get(path + "?limit=0", headers=user).status_code == 422
    assert client.get(path + "?limit=101", headers=user).status_code == 422
    assert client.get(path + "?offset=-1", headers=user).status_code == 422
    assert client.get(path + "?limit=100&offset=10000", headers=user).status_code == 200

    body = _body(idempotency_key="content-type-check")
    signed = _signed_headers(credential_a["key_id"], key_a, "tenant_default", body)
    assert client.post(
        path, content=body, headers={**signed, "Content-Type": "text/plain"},
    ).status_code == 415
    without_type = {name: value for name, value in signed.items() if name != "Content-Type"}
    assert client.post(path, content=body, headers=without_type).status_code == 415
    assert client.post(
        path, content=body, headers={**signed, "Content-Type": "application/json; charset=utf-8"},
    ).status_code == 202

    connection = _db(database_path)
    assert connection.execute(
        "SELECT COUNT(*) FROM security_events WHERE tenant_id='tenant_default' AND record_kind='normalized'"
    ).fetchone()[0] == 3
    connection.close()


def test_signing_message_format_and_tenant_path_binding_are_pinned(api_env, tmp_path):
    message = signing_message(
        method="post", path="/api/v1/tenants/tenant_default/events",
        timestamp="1700000000", nonce="ab" * 16, raw_body=b'{"pinned":true}',
    )
    digest = hashlib.sha256(b'{"pinned":true}').hexdigest().encode()
    assert message == (
        b"SENTINEL-EVENT-INGEST-V1\nPOST\n/api/v1/tenants/tenant_default/events\n"
        b"1700000000\n" + b"ab" * 16 + b"\n" + digest
    )

    client, _, database_path = api_env
    credential, private_key = _credential(tmp_path)
    body = _body(idempotency_key="path-binding-check")
    wrong_path = _signed_headers(
        credential["key_id"], private_key, "tenant_default", body,
        path="/api/v1/tenants/tenant_default/other",
    )
    assert client.post(
        "/api/v1/tenants/tenant_default/events", content=body, headers=wrong_path,
    ).status_code == 401
    connection = _db(database_path)
    assert connection.execute(
        "SELECT COUNT(*) FROM security_events WHERE tenant_id='tenant_default'"
    ).fetchone()[0] == 0
    connection.close()


def test_revoke_workload_validates_identifiers_like_the_other_operations(api_env):
    client, _, _ = api_env
    for kwargs in (
        {"tenant_id": "../escape", "workload_id": "wli_" + "0" * 32},
        {"tenant_id": "tenant default", "workload_id": "wli_" + "0" * 32},
        {"tenant_id": None, "workload_id": "wli_" + "0" * 32},
        {"tenant_id": "tenant_default", "workload_id": "bad id"},
        {"tenant_id": "tenant_default", "workload_id": ""},
        {"tenant_id": "tenant_default", "workload_id": None},
    ):
        try:
            revoke_workload(**kwargs)
        except ValueError:
            continue
        raise AssertionError(f"revoke_workload must validate identifiers: {kwargs}")
