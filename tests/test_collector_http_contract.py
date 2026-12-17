import hashlib
import json
import re
import sqlite3
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from backend.events import service as event_service

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "collector-http-v1" / "vectors.json"
FIXTURES = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
VECTORS = {item["id"]: item for item in FIXTURES["vectors"]}
FIXED_NOW = datetime.fromtimestamp(FIXTURES["fixed_server_time_unix_seconds"], UTC)
ERROR_VECTOR_IDS = (
    "incorrect_signature", "modified_body", "modified_path", "invalid_nonce_format",
    "expired_timestamp", "excessive_future_timestamp", "cross_tenant_workload_misuse",
    "unknown_schema_version", "unknown_request_field",
)


def _message(method, path, timestamp, nonce, body):
    digest = hashlib.sha256(body).hexdigest()
    fields = ("SENTINEL-EVENT-INGEST-V1", method.upper(), path, timestamp, nonce, digest)
    return "\n".join(fields).encode("utf-8")


def _install_test_workload(database_path):
    connection = sqlite3.connect(database_path)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute(
        "INSERT INTO tenants(id,name,status) VALUES('tenant_test','Collector fixture tenant','active')"
    )
    connection.execute(
        """INSERT INTO event_workloads
           (tenant_id,workload_id,source_id,source_instance_id,source_product,
            source_product_version,connector_id,status,created_at,created_by)
           VALUES('tenant_test','wli_00000000000000000000000000000001',
                  'src_test','instance_test','fixture-source','1','con_test',
                  'active','2020-01-01T00:00:00Z','fixture')"""
    )
    connection.execute(
        """INSERT INTO event_workload_keys
           (tenant_id,key_id,workload_id,public_key,status,not_before,expires_at,created_at)
           VALUES(?,?,?,?, 'active','2020-01-01T00:00:00Z','2030-01-01T00:00:00Z',
                  '2020-01-01T00:00:00Z')""",
        (
            "tenant_test", "wlk_00000000000000000000000000000001",
            "wli_00000000000000000000000000000001",
            bytes.fromhex(FIXTURES["test_only_key"]["public_key_raw_hex"]),
        ),
    )
    connection.commit()
    connection.close()


def _request(client, vector):
    request = vector["request"]
    return client.request(
        request["method"], request["path"],
        content=bytes.fromhex(request["body_hex"]), headers=request["headers"],
    )


def _counts(database_path):
    connection = sqlite3.connect(database_path)
    values = {
        "events": connection.execute(
            "SELECT COUNT(*) FROM security_events WHERE tenant_id='tenant_test'"
        ).fetchone()[0],
        "evidence": connection.execute(
            "SELECT COUNT(*) FROM raw_event_payloads WHERE tenant_id='tenant_test'"
        ).fetchone()[0],
        "outbox": connection.execute(
            "SELECT COUNT(*) FROM event_outbox WHERE tenant_id='tenant_test'"
        ).fetchone()[0],
    }
    connection.close()
    return values


def _effect_state(database_path):
    connection = sqlite3.connect(database_path)
    state = _counts(database_path)
    state["nonces"] = connection.execute(
        "SELECT COUNT(*) FROM event_workload_nonces WHERE tenant_id='tenant_test' AND key_id=?",
        ("wlk_00000000000000000000000000000001",),
    ).fetchone()[0]
    rows = connection.execute(
        """SELECT action,outcome,reason FROM audit_events
           WHERE tenant_id='tenant_test' AND actor_type='workload'
             AND actor_id='wli_00000000000000000000000000000001'"""
    ).fetchall()
    connection.close()
    state["audits"] = Counter(tuple(row) for row in rows if row[0] in {
        "event.ingested", "event.ingestion.denied", "event.ingestion.duplicate",
        "event.ingestion.conflict",
    })
    return state


def _assert_effects(before, after, vector, detection_call_count):
    expected = vector["expected"]["persistence"]
    assert after["nonces"] - before["nonces"] == int(expected["nonce_consumed"])
    assert after["evidence"] - before["evidence"] == int(expected["raw_evidence_created"])
    assert after["events"] - before["events"] == expected["event_records_created"]
    assert after["outbox"] - before["outbox"] == int(expected["outbox_created"])
    expected_audits = Counter(
        (entry["action"], entry["outcome"], entry["reason"])
        for entry in expected["authenticated_audit"]
    )
    assert after["audits"] - before["audits"] == expected_audits
    assert detection_call_count == int(expected["detection_invoked"])


def _prepare(api_env, monkeypatch):
    client, _, database_path = api_env
    _install_test_workload(database_path)
    monkeypatch.setattr(event_service, "utc_now", lambda: FIXED_NOW)
    detection_calls = []
    original_detection = event_service.process_detection_for_canonical_event

    def track_detection(*args, **kwargs):
        detection_calls.append(True)
        return original_detection(*args, **kwargs)

    monkeypatch.setattr(event_service, "process_detection_for_canonical_event", track_detection)
    return client, database_path, detection_calls


def test_collector_fixture_integrity_and_ed25519_vectors():
    seed = bytes.fromhex(FIXTURES["test_only_key"]["private_seed_hex"])
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    assert public_key.hex() == FIXTURES["test_only_key"]["public_key_raw_hex"]
    assert len(FIXTURES["vectors"]) == 15

    for vector in FIXTURES["vectors"]:
        request = vector["request"]
        signing = vector["signing"]
        headers = request["headers"]
        body = request["body_utf8"].encode("utf-8")
        assert body == bytes.fromhex(request["body_hex"]), vector["id"]
        assert hashlib.sha256(body).hexdigest() == request["body_sha256"], vector["id"]
        assert re.fullmatch(r"[0-9a-f]{32}", signing["nonce"]) or vector["id"] == "invalid_nonce_format"
        assert re.fullmatch(r"[0-9a-f]{128}", signing["signature_hex"])
        assert headers["X-Sentinel-Signature"] == signing["signature_hex"]
        assert headers["X-Sentinel-Timestamp"] == signing["timestamp"]
        assert headers["X-Sentinel-Nonce"] == signing["nonce"]
        assert signing["method"] == signing["method"].upper()
        assert signing["test_public_key_hex"] == public_key.hex()

        signed_body = (
            signing["signed_body_utf8"].encode("utf-8")
            if "signed_body_utf8" in signing else body
        )
        signed_body_hex = signing.get("signed_body_hex", request["body_hex"])
        assert signed_body == bytes.fromhex(signed_body_hex)
        assert hashlib.sha256(signed_body).hexdigest() == signing["body_sha256"]
        message = _message(
            signing["method"], signing["path"], signing["timestamp"],
            signing["nonce"], signed_body,
        )
        assert message == signing["message_utf8"].encode("utf-8"), vector["id"]
        assert message.hex() == signing["message_hex"], vector["id"]

        signature = bytes.fromhex(signing["signature_hex"])
        valid_for_signed_message = True
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        except Exception:
            valid_for_signed_message = False
        assert valid_for_signed_message is signing["signature_verifies_for_signing_message"], vector["id"]

        actual_message = _message(
            request["method"], request["path"], request["headers"]["X-Sentinel-Timestamp"],
            request["headers"]["X-Sentinel-Nonce"], body,
        )
        valid_for_request = True
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, actual_message)
        except Exception:
            valid_for_request = False
        assert valid_for_request is signing["signature_verifies_for_request"], vector["id"]

        persistence = vector["expected"]["persistence"]
        assert isinstance(persistence["nonce_consumed"], bool)
        assert isinstance(persistence["authenticated_audit"], list)
        assert all(set(item) == {"action", "outcome", "reason"}
                   for item in persistence["authenticated_audit"])
        assert isinstance(persistence["raw_evidence_created"], bool)
        assert isinstance(persistence["event_records_created"], int)
        assert isinstance(persistence["outbox_created"], bool)
        assert isinstance(persistence["detection_invoked"], bool)

    assert len(bytes.fromhex(VECTORS["maximum_request_body"]["request"]["body_hex"])) == 262144


@pytest.mark.parametrize("vector_id", ERROR_VECTOR_IDS)
def test_signed_http_rejection_vectors(api_env, monkeypatch, vector_id):
    client, database_path, detection_calls = _prepare(api_env, monkeypatch)
    vector = VECTORS[vector_id]
    before = _effect_state(database_path)
    response = _request(client, vector)
    assert response.status_code == vector["expected"]["http_status"], response.text
    _assert_effects(before, _effect_state(database_path), vector, len(detection_calls))


def test_changed_method_is_rejected_by_signature_and_router(api_env, monkeypatch):
    client, database_path, detection_calls = _prepare(api_env, monkeypatch)
    vector = VECTORS["modified_method"]
    before = _effect_state(database_path)
    request = vector["request"]
    signing = vector["signing"]
    public_key = bytes.fromhex(FIXTURES["test_only_key"]["public_key_raw_hex"])
    actual_message = _message(
        request["method"], request["path"], request["headers"]["X-Sentinel-Timestamp"],
        request["headers"]["X-Sentinel-Nonce"], bytes.fromhex(request["body_hex"]),
    )
    with pytest.raises(Exception):
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(signing["signature_hex"]), actual_message,
        )
    response = _request(client, vector)
    assert response.status_code == 405
    _assert_effects(before, _effect_state(database_path), vector, len(detection_calls))


def test_percent_encoded_tenant_alias_signs_server_visible_path(api_env, monkeypatch):
    client, database_path, detection_calls = _prepare(api_env, monkeypatch)
    vector = VECTORS["valid_signed_request"]
    request = vector["request"]
    body = bytes.fromhex(request["body_hex"])
    canonical_path = request["path"]
    encoded_path = canonical_path.replace("tenant_test", "%74enant_test")
    private_key = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(FIXTURES["test_only_key"]["private_seed_hex"]),
    )

    decoded_path_headers = dict(request["headers"])
    decoded_nonce = "77" * 16
    decoded_path_headers["X-Sentinel-Nonce"] = decoded_nonce
    decoded_path_headers["X-Sentinel-Signature"] = private_key.sign(
        _message("POST", canonical_path, "1700000000", decoded_nonce, body),
    ).hex()
    before_accept = _effect_state(database_path)
    accepted = client.post(encoded_path, content=body, headers=decoded_path_headers)
    assert accepted.status_code == 202, accepted.text
    _assert_effects(before_accept, _effect_state(database_path),
                    VECTORS["valid_signed_request"], len(detection_calls))

    wire_path_headers = dict(request["headers"])
    wire_nonce = "88" * 16
    wire_path_headers["X-Sentinel-Nonce"] = wire_nonce
    wire_path_headers["X-Sentinel-Signature"] = private_key.sign(
        _message("POST", encoded_path, "1700000000", wire_nonce, body),
    ).hex()
    before_reject = _effect_state(database_path)
    rejected = client.post(encoded_path, content=body, headers=wire_path_headers)
    assert rejected.status_code == 401
    _assert_effects(before_reject, _effect_state(database_path),
                    VECTORS["incorrect_signature"], 0)

    case_changed_path = canonical_path.replace("tenant_test", "TENANT_TEST")
    case_headers = dict(request["headers"])
    case_nonce = "99" * 16
    case_headers["X-Sentinel-Nonce"] = case_nonce
    case_headers["X-Sentinel-Signature"] = private_key.sign(
        _message("POST", case_changed_path, "1700000000", case_nonce, body),
    ).hex()
    case_changed = client.post(case_changed_path, content=body, headers=case_headers)
    assert case_changed.status_code == 401
    assert _counts(database_path) == {"events": 2, "evidence": 1, "outbox": 1}


@pytest.mark.parametrize("vector_id", ("valid_signed_request", "maximum_request_body"))
def test_signed_http_accepts_valid_and_exact_limit_body(api_env, monkeypatch, vector_id):
    client, database_path, detection_calls = _prepare(api_env, monkeypatch)
    vector = VECTORS[vector_id]
    before = _effect_state(database_path)
    response = _request(client, vector)
    assert response.status_code == 202, response.text
    assert response.json()["duplicate"] is False
    _assert_effects(before, _effect_state(database_path), vector, len(detection_calls))


def test_idempotent_retry_returns_original_without_duplicate_persistence(api_env, monkeypatch):
    client, database_path, detection_calls = _prepare(api_env, monkeypatch)
    first = _request(client, VECTORS["valid_signed_request"])
    before_duplicate = _effect_state(database_path)
    duplicate = _request(client, VECTORS["duplicate_idempotency_identical"])
    assert first.status_code == duplicate.status_code == 202
    assert duplicate.json()["duplicate"] is True
    assert duplicate.json()["event_id"] == first.json()["event_id"]
    _assert_effects(before_duplicate, _effect_state(database_path),
                    VECTORS["duplicate_idempotency_identical"], len(detection_calls) - 1)


def test_conflicting_idempotency_content_is_rejected_without_duplicate_event(api_env, monkeypatch):
    client, database_path, detection_calls = _prepare(api_env, monkeypatch)
    first = _request(client, VECTORS["valid_signed_request"])
    before_conflict = _effect_state(database_path)
    conflict = _request(client, VECTORS["duplicate_idempotency_conflicting"])
    assert first.status_code == 202
    assert conflict.status_code == 409
    _assert_effects(before_conflict, _effect_state(database_path),
                    VECTORS["duplicate_idempotency_conflicting"], len(detection_calls) - 1)


def test_replayed_nonce_is_rejected_without_duplicate_persistence(api_env, monkeypatch):
    client, database_path, detection_calls = _prepare(api_env, monkeypatch)
    vector = VECTORS["replayed_nonce"]
    first = _request(client, vector)
    before_replay = _effect_state(database_path)
    replay = _request(client, vector)
    assert first.status_code == 202
    assert replay.status_code == 409
    _assert_effects(before_replay, _effect_state(database_path), vector, len(detection_calls) - 1)


def test_timestamp_skew_boundaries_are_inclusive(api_env, monkeypatch):
    client, database_path, detection_calls = _prepare(api_env, monkeypatch)
    vector = VECTORS["valid_signed_request"]
    private_key = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(FIXTURES["test_only_key"]["private_seed_hex"]),
    )
    body = bytes.fromhex(vector["request"]["body_hex"])
    path = vector["request"]["path"]
    responses = []
    for timestamp, nonce in (("1699999700", "10" * 16), ("1700000300", "20" * 16)):
        headers = dict(vector["request"]["headers"])
        headers["X-Sentinel-Timestamp"] = timestamp
        headers["X-Sentinel-Nonce"] = nonce
        headers["X-Sentinel-Signature"] = private_key.sign(
            _message("POST", path, timestamp, nonce, body),
        ).hex()
        responses.append(client.post(path, content=body, headers=headers))
    assert [response.status_code for response in responses] == [202, 202]
    assert responses[1].json()["duplicate"] is True
    assert _counts(database_path) == {"events": 2, "evidence": 1, "outbox": 1}
    assert len(detection_calls) == 1
