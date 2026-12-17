"""Behavior detection rules through the real signed ingestion path."""
import importlib.util
import json
import secrets
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key

from backend.events.workloads import issue_workload_key

_SPEC = importlib.util.spec_from_file_location(
    "ssh_collector", Path(__file__).resolve().parents[1] / "tools" / "collector" / "ssh_collector.py")
collector = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(collector)
PATH = "/api/v1/tenants/tenant_default/events"


class Sender:
    def __init__(self, client, tmp_path):
        key_file = tmp_path / ("behavior-" + uuid.uuid4().hex + ".pem")
        self.credential = issue_workload_key(
            tenant_id="tenant_default", source_id="linux-ssh", source_instance_id="vm-" + uuid.uuid4().hex[:8],
            connector_id="ssh-journal", product="openssh", private_key_file=key_file, expires_in_days=1)
        self.key = load_pem_private_key(key_file.read_bytes(), password=None)
        self.client, self.counter, self.base = client, 0, int(time.time()) - 300

    def send(self, message, offset_seconds):
        self.counter += 1
        entry = {"MESSAGE": message, "SYSLOG_IDENTIFIER": "sshd-session", "_HOSTNAME": "vm",
                 "__CURSOR": f"c{self.counter}-{uuid.uuid4().hex}",
                 "__REALTIME_TIMESTAMP": str((self.base + offset_seconds) * 1_000_000)}
        raw = json.dumps(collector.parse_journal_entry(entry), sort_keys=True, separators=(",", ":")).encode()
        timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
        response = self.client.post(PATH, content=raw, headers={
            "Content-Type": "application/json", "X-Sentinel-Key-Id": self.credential["key_id"],
            "X-Sentinel-Timestamp": timestamp, "X-Sentinel-Nonce": nonce,
            "X-Sentinel-Signature": self.key.sign(collector.signing_message(PATH, timestamp, nonce, raw)).hex()})
        assert response.status_code == 202, response.text
        return response.json()["detection"]["matched_rule_ids"]


def _alerts(client, token, rule_id):
    response = client.get("/api/v1/tenants/tenant_default/alerts", params={"rule_id": rule_id},
                          headers={"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"})
    assert response.status_code == 200, response.text
    return response.json()["alerts"]


def test_brute_force_fires_once_at_the_threshold_per_source(api_env, tmp_path):
    client, token, _ = api_env
    sender = Sender(client, tmp_path)
    rule = "drl_sentinel_auth_bruteforce_source"
    for attempt in range(4):
        assert rule not in sender.send(f"Failed password for root from 203.0.113.9 port {5000 + attempt} ssh2", attempt * 10)
    sender.send("Failed password for root from 198.51.100.7 port 6000 ssh2", 45)  # other source does not count
    assert rule in sender.send("Failed password for root from 203.0.113.9 port 5004 ssh2", 50)
    assert rule not in sender.send("Failed password for root from 203.0.113.9 port 5005 ssh2", 60)
    alerts = _alerts(client, token, rule)
    assert len(alerts) == 1 and alerts[0]["severity"] == "high"


def test_success_after_failures_is_critical(api_env, tmp_path):
    client, token, _ = api_env
    sender = Sender(client, tmp_path)
    for attempt in range(3):
        sender.send(f"Failed password for admin from 192.0.2.50 port {7000 + attempt} ssh2", attempt * 20)
    assert "drl_sentinel_auth_success_after_failures" in sender.send(
        "Accepted password for admin from 192.0.2.50 port 7100 ssh2", 100)
    alerts = _alerts(client, token, "drl_sentinel_auth_success_after_failures")
    assert len(alerts) == 1 and alerts[0]["severity"] == "critical"


def test_success_without_recent_failures_is_not_flagged(api_env, tmp_path):
    client, _token, _ = api_env
    sender = Sender(client, tmp_path)
    sender.send("Failed password for admin from 192.0.2.60 port 1 ssh2", 0)
    assert "drl_sentinel_auth_success_after_failures" not in sender.send(
        "Accepted password for admin from 192.0.2.60 port 2 ssh2", 30)


def test_new_source_for_known_user(api_env, tmp_path):
    client, token, _ = api_env
    sender = Sender(client, tmp_path)
    rule = "drl_sentinel_auth_new_source_for_user"
    assert rule not in sender.send("Accepted publickey for ubuntu from 192.0.2.10 port 1 ssh2", 0)   # first login ever
    assert rule not in sender.send("Accepted publickey for ubuntu from 192.0.2.10 port 2 ssh2", 10)  # known source
    assert rule in sender.send("Accepted publickey for ubuntu from 203.0.113.77 port 3 ssh2", 20)    # new source
    assert rule not in sender.send("Accepted publickey for ubuntu from 203.0.113.77 port 4 ssh2", 30)
    alerts = _alerts(client, token, rule)
    assert len(alerts) == 1 and alerts[0]["severity"] == "low"
