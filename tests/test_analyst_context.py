"""H2 analyst context (Key facts): facts, permission trimming, tenant isolation."""
from types import SimpleNamespace

import pytest
from test_api_security import auth
from test_behavior_detection import Sender, _alerts

from backend.context import service
from backend.context.service import ip_scope

BASE = "/api/v1/tenants/tenant_default"


@pytest.mark.parametrize(("ip", "scope"), [
    ("8.8.8.8", "public"), ("10.1.2.3", "private"), ("192.168.1.5", "private"), ("127.0.0.1", "loopback"),
    ("169.254.1.1", "link_local"), ("::1", "loopback"), ("fe80::1", "link_local"), ("::ffff:10.0.0.1", "private"),
    ("224.0.0.1", "multicast"), ("0.0.0.0", "unspecified"), ("not-an-ip", None),
    ("172.20.0.5", "private"), ("100.64.0.1", "shared"), ("203.0.113.9", "documentation"),
    ("198.51.100.4", "documentation"), ("2001:db8::1", "documentation"), ("1.1.1.1", "public"),
    ("2606:4700::1111", "public"), ("240.0.0.1", "reserved"),
])
def test_ip_scope(ip, scope):
    assert ip_scope(ip) == scope


def _setup_attack(client, token, tmp_path):
    headers = auth(token("subject-a"))
    asset = client.post(BASE + "/assets", headers=headers, json={
        "asset_type": "server", "name": "vm", "hostname": "vm", "criticality": "high",
        "environment": "production", "owner_team": "platform"})
    assert asset.status_code == 201, asset.text
    asset_id = asset.json()["id"]
    assert client.post(BASE + "/threat-intel/indicators/import", headers=headers, json={
        "source": "analyst", "indicators": [{"type": "ip", "value": "203.0.113.9", "confidence": 90}]}).status_code == 201
    assert client.post(BASE + "/vulnerabilities/import", headers=headers, json={
        "asset_id": asset_id, "scanner": "trivy", "report": {"Results": [{"Vulnerabilities": [
            {"VulnerabilityID": "CVE-2024-3094", "PkgName": "xz-utils", "Severity": "CRITICAL"}]}]}}).status_code == 201
    sender = Sender(client, tmp_path)
    for attempt in range(5):
        sender.send(f"Failed password for root from 203.0.113.9 port {5000 + attempt} ssh2", attempt * 10)
    sender.send("Accepted password for root from 203.0.113.9 port 5100 ssh2", 60)
    sender.send("Failed password for alice from 198.51.100.4 port 6000 ssh2", 65)  # other user, same host
    return asset_id


def test_alert_context_answers_the_analyst_questions(api_env, tmp_path):
    client, token, _ = api_env
    asset_id = _setup_attack(client, token, tmp_path)
    alert = _alerts(client, token, "drl_sentinel_auth_bruteforce_source")[0]
    response = client.get(f"{BASE}/context/alerts/{alert['alert_id']}", headers=auth(token("subject-a")))
    assert response.status_code == 200, response.text
    facts = response.json()
    assert facts["who"]["user"] == "root" and facts["who"]["privileged_account"] is True
    source = facts["source"]
    assert source["ip"] == "203.0.113.9" and source["scope"] == "documentation"  # TEST-NET-3
    assert source["last_24h"]["failures"] == 5 and source["last_24h"]["successes"] == 1
    assert source["new_source"] is True
    assert [hit["value"] for hit in source["threat_intel"]] == ["203.0.113.9"]
    host = facts["host"]
    assert host["asset"]["id"] == asset_id and host["asset"]["criticality"] == "high"
    assert host["vulnerabilities"] == {"open": 1, "known_exploited": 0, "critical_or_high": 1}
    assert facts["how"]["outcome"] == "failure" and facts["how"]["method"] == "password"
    assert len(facts["timeline"]) >= 6 and any(item["this_event"] for item in facts["timeline"])
    # Other activity on the same host within the window belongs in the timeline too.
    assert any(item["user"] == "alice" and item["ip"] == "198.51.100.4" for item in facts["timeline"])
    rules = {a["rule_id"] for a in facts["related_alerts"]}
    assert {"drl_sentinel_auth_bruteforce_source", "drl_sentinel_auth_success_after_failures",
            "drl_sentinel_threat_intel_match"} <= rules


def test_sections_need_their_own_permission(api_env, tmp_path):
    client, token, _ = api_env
    _setup_attack(client, token, tmp_path)
    alert = _alerts(client, token, "drl_sentinel_auth_bruteforce_source")[0]
    events_only = SimpleNamespace(tenant_id="tenant_default", user_id="user_a", permissions={"events:read"})
    detail = client.get(f"{BASE}/alerts/{alert['alert_id']}", headers=auth(token("subject-a"))).json()
    facts = service.event_context(principal=events_only, event_id=detail["evidence"]["event_id"],
                                  request_id="r", source_ip=None)
    assert "threat_intel" not in facts["source"] and "asset" not in facts["source"]
    assert "asset" not in facts["host"] and facts["related_alerts"] is None
    assert facts["who"]["user"] == "root"  # event data itself is visible with events:read


def test_permissions_and_tenant_isolation(api_env, tmp_path):
    client, token, _ = api_env
    _setup_attack(client, token, tmp_path)
    alert = _alerts(client, token, "drl_sentinel_auth_bruteforce_source")[0]
    assert client.get(f"{BASE}/context/alerts/{alert['alert_id']}", headers=auth(token("subject-ro"))).status_code == 403
    other = client.get(f"/api/v1/tenants/tenant_b/context/alerts/{alert['alert_id']}",
                       headers=auth(token("subject-b"), "tenant_b"))
    assert other.status_code == 404
    assert client.get(f"{BASE}/context/alerts/{alert['alert_id']}",
                      headers=auth(token("subject-b"), "tenant_b")).status_code in (403, 404)
    assert client.get(f"{BASE}/context/events/evt_missing", headers=auth(token("subject-a"))).status_code == 404
