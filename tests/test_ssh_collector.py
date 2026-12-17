"""SSH journal collector: parsing, contract compatibility and idempotency."""
import importlib.util
import json
import secrets
import time
import uuid
from pathlib import Path

from backend.events.service import signing_message as server_signing_message
from backend.events.workloads import issue_workload_key

_SPEC = importlib.util.spec_from_file_location(
    "ssh_collector", Path(__file__).resolve().parents[1] / "tools" / "collector" / "ssh_collector.py")
collector = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(collector)


def _entry(message, identifier="sshd-session", cursor="s=abc;i=1"):
    return {"MESSAGE": message, "SYSLOG_IDENTIFIER": identifier, "_HOSTNAME": "vm-01", "_PID": "4242",
            "__CURSOR": cursor, "__REALTIME_TIMESTAMP": "1765486800123456"}


def test_parses_failed_accepted_invalid_and_max_attempts():
    failed = collector.parse_journal_entry(_entry("Failed password for invalid user admin from 203.0.113.9 port 51022 ssh2"))
    payload = failed["source_payload"]
    assert payload["outcome"] == "failure" and payload["severity"] == "medium"
    assert payload["source_fields"] == {"ssh.user": "admin", "source.ip": "203.0.113.9", "host.name": "vm-01",
                                        "ssh.invalid_user": True, "ssh.method": "password",
                                        "source.port": 51022, "process.pid": 4242}
    assert failed["event_time"] == "2025-12-11T21:00:00Z" and failed["time_quality"] == "source"

    accepted = collector.parse_journal_entry(_entry("Accepted publickey for ubuntu from 2001:db8::7 port 40000 ssh2: ED25519 SHA256:x"))
    assert accepted["source_payload"]["outcome"] == "success"
    assert accepted["source_payload"]["source_fields"]["source.ip"] == "2001:db8::7"
    assert accepted["source_payload"]["source_fields"]["ssh.invalid_user"] is False

    invalid = collector.parse_journal_entry(_entry("Invalid user oracle from 198.51.100.4 port 2222", identifier="sshd"))
    assert invalid["source_payload"]["source_fields"]["ssh.invalid_user"] is True
    maximum = collector.parse_journal_entry(_entry("error: maximum authentication attempts exceeded for root from 198.51.100.4 port 2223 ssh2 [preauth]"))
    assert maximum["source_payload"]["severity"] == "high"


def test_ignores_unrelated_messages_and_other_programs():
    assert collector.parse_journal_entry(_entry("Connection closed by 203.0.113.9 port 51022 [preauth]")) is None
    assert collector.parse_journal_entry(_entry("Failed password for root from 1.2.3.4 port 1 ssh2", identifier="cron")) is None
    assert collector.parse_journal_entry({"MESSAGE": None}) is None


def test_idempotency_key_is_stable_per_journal_entry():
    first = collector.parse_journal_entry(_entry("Failed password for root from 203.0.113.9 port 1 ssh2", cursor="c1"))
    again = collector.parse_journal_entry(_entry("Failed password for root from 203.0.113.9 port 1 ssh2", cursor="c1"))
    other = collector.parse_journal_entry(_entry("Failed password for root from 203.0.113.9 port 1 ssh2", cursor="c2"))
    assert first["idempotency_key"] == again["idempotency_key"] != other["idempotency_key"]


def test_collector_signature_matches_server_contract():
    raw = b'{"a":1}'
    assert collector.signing_message("/api/v1/tenants/t/events", "1700000000", "ab" * 16, raw) == \
        server_signing_message(method="post", path="/api/v1/tenants/t/events", timestamp="1700000000",
                               nonce="ab" * 16, raw_body=raw)


def test_collector_events_are_accepted_by_real_ingestion_and_deduplicated(api_env, tmp_path):
    client, token, _database = api_env
    key_file = tmp_path / ("collector-" + uuid.uuid4().hex + ".pem")
    credential = issue_workload_key(tenant_id="tenant_default", source_id="linux-ssh", source_instance_id="vm-01",
                                    connector_id="ssh-journal", product="openssh", private_key_file=key_file,
                                    expires_in_days=1)
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    private_key = load_pem_private_key(key_file.read_bytes(), password=None)
    path = "/api/v1/tenants/tenant_default/events"
    entry = _entry("Failed password for invalid user admin from 203.0.113.9 port 51022 ssh2")
    entry["__REALTIME_TIMESTAMP"] = str(int(time.time() * 1_000_000))
    body = collector.parse_journal_entry(entry)
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

    def post():
        timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
        signature = private_key.sign(collector.signing_message(path, timestamp, nonce, raw)).hex()
        return client.post(path, content=raw, headers={
            "Content-Type": "application/json", "X-Sentinel-Key-Id": credential["key_id"],
            "X-Sentinel-Timestamp": timestamp, "X-Sentinel-Nonce": nonce, "X-Sentinel-Signature": signature})

    first = post()
    assert first.status_code == 202, first.text
    assert first.json()["duplicate"] is False
    retry = post()  # a retry with a fresh nonce must not create a second event
    assert retry.status_code == 202 and retry.json()["duplicate"] is True
    assert retry.json()["event_id"] == first.json()["event_id"]

    listed = client.get(path, headers={"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"})
    assert listed.status_code == 200
    events = [event for event in listed.json()["events"] if event["event_id"] == first.json()["event_id"]]
    assert len(events) == 1
    assert events[0]["source"]["source_id"] == "linux-ssh"
