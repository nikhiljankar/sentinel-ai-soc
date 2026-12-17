"""H2b part A: per-tenant detection tuning through the real signed ingestion path."""
import sqlite3

from test_api_security import auth
from test_behavior_detection import Sender, _alerts

BASE = "/api/v1/tenants/tenant_default/detection-tuning"
BRUTE = "drl_sentinel_auth_bruteforce_source"
FAIL = "drl_sentinel_auth_login_failure"
INTEL = "drl_sentinel_threat_intel_match"


def _put(client, token, rule_id, subject="subject-a", **body):
    current = next(r for r in client.get(BASE + "/rules", headers=auth(token("subject-a"))).json()["rules"]
                   if r["rule_id"] == rule_id)
    body.setdefault("reason", "tuning test change with a reason")
    body.setdefault("revision", (current["setting"] or {}).get("revision", 0))
    return client.request("PUT", f"{BASE}/rules/{rule_id}", headers=auth(token(subject)), json=body)


def _attack(sender, ip, count, start=0, user="root"):
    return [sender.send(f"Failed password for {user} from {ip} port {6000 + start + i} ssh2", start + i * 5)
            for i in range(count)]


def test_disable_and_severity_override_for_a_normal_rule(api_env, tmp_path):
    client, token, _ = api_env
    sender = Sender(client, tmp_path)
    assert _put(client, token, FAIL, severity="low").status_code == 200
    sender.send("Failed password for bob from 192.0.2.10 port 5000 ssh2", 0)
    assert [a["severity"] for a in _alerts(client, token, FAIL)] == ["low"]
    assert _put(client, token, FAIL, enabled=False).status_code == 200
    assert FAIL not in sender.send("Failed password for bob from 192.0.2.10 port 5001 ssh2", 5)
    assert len(_alerts(client, token, FAIL)) == 1
    history = client.get(f"{BASE}/rules/{FAIL}/history", headers=auth(token("subject-a"))).json()["history"]
    assert [h["revision"] for h in history] == [2, 1] and history[0]["before"]["severity"] == "low"


def test_protected_rules_have_guard_rails(api_env):
    client, token, _ = api_env
    for change in ({"enabled": False}, {"severity": "low"}, {"threshold": 21}):  # 21 > 4 x default 5
        pending = _put(client, token, BRUTE, **change)
        assert pending.status_code == 202 and pending.json()["status"] == "pending_approval", change
    rules = {r["rule_id"]: r for r in client.get(BASE + "/rules", headers=auth(token("subject-a"))).json()["rules"]}
    assert rules[BRUTE]["effective"] == {"enabled": True, "severity": "high"}  # nothing applied yet
    assert _put(client, token, FAIL, threshold=10).status_code == 422  # single-event rule has no threshold
    assert _put(client, token, BRUTE, threshold=8, revision=7).status_code == 409  # stale revision
    assert _put(client, token, BRUTE, suppress_fields=["source.ip"]).status_code == 422  # needs a window
    assert _put(client, token, BRUTE, suppress_fields=["password"], suppress_window_seconds=600).status_code == 422
    assert _put(client, token, BRUTE, subject="subject-ro", threshold=8).status_code == 403
    assert _put(client, token, BRUTE, reason="short").status_code == 422


def test_threshold_override_changes_when_brute_force_fires(api_env, tmp_path):
    client, token, _ = api_env
    assert _put(client, token, BRUTE, threshold=8, window_seconds=900).status_code == 200
    fired = _attack(Sender(client, tmp_path), "198.51.100.20", 8)
    assert [BRUTE in f for f in fired] == [False] * 7 + [True]


def test_exceptions_skip_alerts_until_revoked_or_expired(api_env, tmp_path):
    client, token, database_path = api_env
    sender = Sender(client, tmp_path)
    created = client.post(BASE + "/exceptions", headers=auth(token("subject-a")), json={
        "rule_id": BRUTE, "field": "source.ip", "match_type": "cidr", "value": "198.51.100.0/24",
        "reason": "authorised vulnerability scanner", "expires_in_days": 7})
    assert created.status_code == 201, created.text
    results = _attack(sender, "198.51.100.30", 5)
    assert BRUTE not in results[-1] and results[-1] == [FAIL]
    assert _alerts(client, token, BRUTE) == []
    with sqlite3.connect(database_path) as db:
        assert db.execute("SELECT COUNT(*) FROM audit_events WHERE action='detection.excepted'").fetchone()[0] == 1
    revoke = client.post(f"{BASE}/exceptions/{created.json()['exception_id']}/revoke",
                         headers=auth(token("subject-a")), json={"reason": "scanner retired from service"})
    assert revoke.status_code == 200
    assert BRUTE in _attack(sender, "198.51.100.31", 5, start=100)[-1]
    # all-rules exception for one exact user; expired exceptions do nothing
    everyone = client.post(BASE + "/exceptions", headers=auth(token("subject-a")), json={
        "rule_id": "*", "field": "user.name", "value": "svc-backup", "reason": "known noisy service account",
        "expires_in_days": 1}).json()
    assert everyone["value"] == "svc-backup"
    assert _attack(sender, "198.51.100.40", 1, start=200, user="svc-backup")[-1] == []  # user.name covers ssh.user
    with sqlite3.connect(database_path) as db:
        db.execute("UPDATE detection_exceptions SET expires_at='2000-01-01T00:00:00Z'")
        db.commit()
    assert client.get(BASE + "/exceptions", headers=auth(token("subject-a"))).json()["exceptions"] == []


def test_exception_guard_rails(api_env):
    client, token, _ = api_env
    post = lambda **b: client.post(BASE + "/exceptions", headers=auth(token("subject-a")), json={
        "rule_id": BRUTE, "field": "source.ip", "match_type": "eq", "value": "192.0.2.1",
        "reason": "a valid reason here", "expires_in_days": 7, **b})
    assert post(match_type="cidr", value="10.0.0.0/8").status_code == 422      # too broad
    assert post(rule_id="*", match_type="cidr", value="10.1.0.0/16").status_code == 422
    assert post(expires_in_days=365).status_code == 422                       # max 90 days
    assert post(field="password").status_code == 422
    assert post(value="not-an-ip").status_code == 422
    assert post(rule_id="drl_does_not_exist").status_code == 404
    assert client.post(BASE + "/exceptions", headers=auth(token("subject-ro")), json={
        "rule_id": BRUTE, "field": "source.ip", "value": "192.0.2.1", "reason": "a valid reason here",
        "expires_in_days": 7}).status_code == 403


def test_suppression_joins_repeats_to_the_open_alert(api_env, tmp_path):
    client, token, _ = api_env
    assert client.post("/api/v1/tenants/tenant_default/threat-intel/indicators/import", headers=auth(token("subject-a")),
                       json={"source": "analyst", "indicators": [{"type": "ip", "value": "203.0.113.50"},
                                                                 {"type": "ip", "value": "203.0.113.51"}]}).status_code == 201
    assert _put(client, token, INTEL, suppress_fields=["source.ip"], suppress_window_seconds=3600).status_code == 200
    sender = Sender(client, tmp_path)
    for i in range(3):
        sender.send(f"Failed password for root from 203.0.113.50 port {7000 + i} ssh2", i)
    sender.send("Failed password for root from 203.0.113.51 port 7100 ssh2", 10)
    alerts = _alerts(client, token, INTEL)
    assert len(alerts) == 2
    assert sorted(len(a["finding_refs"]) for a in alerts) == [1, 3]  # 3 hits from .50 share one alert


def test_tuning_is_per_tenant(api_env, tmp_path):
    client, token, _ = api_env
    other = client.get("/api/v1/tenants/tenant_b/detection-tuning/rules", headers=auth(token("subject-b"), "tenant_b"))
    assert other.status_code == 200
    assert _put(client, token, FAIL, enabled=False).status_code == 200
    rules_b = {r["rule_id"]: r for r in other.json()["rules"]}
    assert rules_b[FAIL]["effective"]["enabled"] is True
    assert client.get("/api/v1/tenants/tenant_b/detection-tuning/rules", headers=auth(token("subject-a"))).status_code in (403, 404)
