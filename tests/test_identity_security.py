"""W2.3 identity & access security: Keycloak event mapping, cursor, detection rules end to end.

Event shapes are copied from a real Keycloak 26.8.2 (user events and admin events APIs).
"""
import importlib.util
import json
import secrets
import sys
import time
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from test_api_security import auth

from backend.events.contracts import EventSubmission
from backend.events.workloads import issue_workload_key

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "collector"))
_SPEC = importlib.util.spec_from_file_location("keycloak_collector", ROOT / "tools/collector/keycloak_collector.py")
kc = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(kc)
import ssh_collector  # same signing as the collectors  # noqa: I001
PATH = "/api/v1/tenants/tenant_default/events"
NOW = int(time.time() * 1000) - 120_000


def user_event(kind, user, ip="203.0.113.10", offset=0, error=None, client="sentinel-cli", event_id=None):
    event = {"id": event_id or str(uuid.uuid4()), "time": NOW + offset, "type": kind, "realmId": "r1",
             "clientId": client, "userId": str(uuid.uuid4()), "ipAddress": ip,
             "details": {"username": user, "grant_type": "password", "auth_method": "openid-connect"}}
    if error:
        event["error"] = error
    return event


def role_event(roles, offset=0, operation="CREATE", kind="CLIENT_ROLE_MAPPING"):
    target = str(uuid.uuid4())
    return {"id": str(uuid.uuid4()), "time": NOW + offset, "realmId": "r1",
            "authDetails": {"realmId": "m", "clientId": "c", "userId": str(uuid.uuid4()), "ipAddress": "198.51.100.5"},
            "operationType": operation, "resourceType": kind,
            "resourcePath": f"users/{target}/role-mappings/clients/{uuid.uuid4()}",
            "representation": json.dumps([{"id": str(uuid.uuid4()), "name": role, "clientRole": True} for role in roles])}


# ---------- mapping (pure) ----------

def test_user_events_map_to_valid_submissions():
    failed = kc.map_user_event(user_event("LOGIN_ERROR", "alice", error="invalid_user_credentials"), "sentinel-dev")
    EventSubmission.model_validate(failed)  # exactly what the API accepts
    payload = failed["source_payload"]
    assert (payload["category"], payload["activity"], payload["outcome"]) == ("authentication", "login", "failure")
    assert payload["source_fields"]["user.name"] == "alice" and payload["source_fields"]["source.ip"] == "203.0.113.10"
    assert failed["idempotency_key"].startswith("keycloak-user-") and failed["time_quality"] == "source"
    ok = kc.map_user_event(user_event("LOGIN", "alice"), "sentinel-dev")["source_payload"]
    assert ok["outcome"] == "success" and "succeeded" in ok["summary"]
    mfa = kc.map_user_event(user_event("REMOVE_TOTP", "alice"), "sentinel-dev")["source_payload"]
    assert (mfa["category"], mfa["activity"]) == ("iam", "mfa_removed")


def test_noise_and_malformed_events_are_skipped():
    assert kc.map_user_event(user_event("CLIENT_LOGIN", "svc", client=kc.READER), "r") is None  # collector itself
    assert kc.map_user_event(user_event("INTROSPECT_TOKEN", "alice"), "r") is None
    assert kc.map_user_event(user_event("LOGIN", "alice", event_id="bad id;drop"), "r") is None
    assert kc.map_admin_event({**role_event(["x"]), "resourceType": "REALM", "operationType": "UPDATE"}, "r") is None


@pytest.mark.parametrize(("roles", "activity"), [
    (["realm-admin"], "privileged_role_granted"), (["manage-users"], "privileged_role_granted"),
    (["sentinel-admins"], "privileged_role_granted"), (["view-events"], "role_granted"),
])
def test_role_grants_are_classified(roles, activity):
    body = kc.map_admin_event(role_event(roles), "sentinel-dev")
    EventSubmission.model_validate(body)
    payload = body["source_payload"]
    assert payload["activity"] == activity and payload["source_fields"]["iam.roles"] == ",".join(roles)
    assert payload["severity"] in ("low", "medium")  # never "high": avoids a duplicate generic alert
    assert kc.map_admin_event(role_event(roles, operation="DELETE"), "r")["source_payload"]["activity"] == "role_revoked"


def test_cursor_pages_newest_first_without_gaps_or_duplicates():
    events = [{"id": f"e{i}", "time": 1000 + i // 2} for i in range(250)]  # two events per millisecond
    newest_first = list(reversed(events))

    def fetch(first):
        return newest_first[first:first + kc.PAGE]
    batch = kc.new_events(fetch, {})
    assert [e["id"] for e in batch] == [e["id"] for e in events]
    cursor = kc.advance({}, batch)
    assert cursor == {"time": 1124, "ids": ["e248", "e249"]}
    newest_first.insert(0, {"id": "e250", "time": 1124})  # same millisecond, arrived later
    assert [e["id"] for e in kc.new_events(fetch, cursor)] == ["e250"]
    assert kc.advance(cursor, [{"id": "e250", "time": 1124}])["ids"] == ["e248", "e249", "e250"]


def test_secret_file_must_be_private(tmp_path):
    secret = tmp_path / "s"
    secret.write_text("x\n")
    secret.chmod(0o644)
    with pytest.raises(SystemExit, match="chmod 600"):
        kc.read_secret(str(secret))
    secret.chmod(0o600)
    assert kc.read_secret(str(secret)) == "x"


# ---------- end to end through signed ingestion and detection ----------

class KeycloakSender:
    def __init__(self, client, tmp_path):
        key_file = tmp_path / ("kc-" + uuid.uuid4().hex + ".pem")
        self.credential = issue_workload_key(
            tenant_id="tenant_default", source_id="keycloak", source_instance_id="idp-" + uuid.uuid4().hex[:6],
            connector_id="keycloak-events", product="keycloak", private_key_file=key_file, expires_in_days=1)
        self.key = load_pem_private_key(key_file.read_bytes(), password=None)
        self.client = client

    def send(self, event):
        mapper = kc.map_admin_event if "operationType" in event else kc.map_user_event
        raw = json.dumps(mapper(event, "sentinel-dev"), sort_keys=True, separators=(",", ":")).encode()
        timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
        response = self.client.post(PATH, content=raw, headers={
            "Content-Type": "application/json", "X-Sentinel-Key-Id": self.credential["key_id"],
            "X-Sentinel-Timestamp": timestamp, "X-Sentinel-Nonce": nonce,
            "X-Sentinel-Signature": self.key.sign(ssh_collector.signing_message(PATH, timestamp, nonce, raw)).hex()})
        assert response.status_code == 202, response.text
        return response.json()["detection"]["matched_rule_ids"]


MULTI = "drl_sentinel_auth_account_multi_source"
SINGLE = "drl_sentinel_auth_bruteforce_source"


def test_account_attacked_from_several_sources_fires_once(api_env, tmp_path):
    client, _token, _ = api_env
    sender = KeycloakSender(client, tmp_path)
    ips = ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.1", "203.0.113.2"]
    fired = [sender.send(user_event("LOGIN_ERROR", "carol", ip, i * 1000, "invalid_user_credentials")) for i, ip in enumerate(ips)]
    assert [MULTI in f for f in fired] == [False, False, False, False, True]
    assert all(SINGLE not in f for f in fired)  # no single IP reached 5
    assert MULTI not in sender.send(user_event("LOGIN_ERROR", "carol", "203.0.113.4", 6000, "invalid_user_credentials"))
    # Five failures for one account from ONE source is the single-source rule, not this one.
    single = [sender.send(user_event("LOGIN_ERROR", "dave", "198.51.100.9", 10_000 + i, "x")) for i in range(5)]
    assert SINGLE in single[-1] and all(MULTI not in f for f in single)


def test_privileged_grant_and_mfa_removal_raise_alerts(api_env, tmp_path):
    client, token, _ = api_env
    sender = KeycloakSender(client, tmp_path)
    assert "drl_sentinel_iam_privileged_role_granted" in sender.send(role_event(["realm-admin"]))
    plain = sender.send(role_event(["view-events"]))
    assert "drl_sentinel_iam_privileged_role_granted" not in plain and "drl_sentinel_generic_severity_high" not in plain
    assert "drl_sentinel_iam_mfa_removed" in sender.send(user_event("REMOVE_TOTP", "erin"))
    alerts = client.get("/api/v1/tenants/tenant_default/alerts", headers=auth(token("subject-a"))).json()["alerts"]
    severities = {a["rule"]["rule_id"]: a["severity"] for a in alerts}
    assert severities["drl_sentinel_iam_privileged_role_granted"] == "high"
    assert severities["drl_sentinel_iam_mfa_removed"] == "medium"
    events = client.get("/api/v1/tenants/tenant_default/events", params={"source_id": "keycloak"},
                        headers=auth(token("subject-a"))).json()["events"]
    assert len(events) >= 3
