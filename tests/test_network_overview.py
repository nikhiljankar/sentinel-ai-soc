"""Network page API: aggregated sensor view, permissions, input checks and tenant isolation."""
from test_api_security import auth
import test_suricata_collector as sensor

from backend.network.service import summarize

BASE = "/api/v1/tenants/tenant_default/network/overview"


def test_overview_aggregates_what_the_sensor_saw(api_env, tmp_path):
    sensor.test_network_events_through_the_api(api_env, tmp_path)
    sensor.test_lateral_movement_and_beaconing_through_the_api(api_env, tmp_path)
    client, token, _ = api_env
    response = client.get(BASE, params={"hours": 24}, headers=auth(token("subject-a")))
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["activity"]["port_scan"] == 1 and data["activity"]["admin_connection"] == 4
    assert data["scans"][0]["ports"] == 300 and data["scans"][0]["source"] == "192.168.159.145"
    assert {"value": "evil-c2.example.net", "count": 1} in data["top_domains"]
    assert data["top_tls_sites"][0]["value"] == "c2.example.test"
    assert any(s["value"] == "ET SCAN Sqlmap SQL Injection Scan" for s in data["top_signatures"])
    assert data["beacons"] and data["beacons"][0]["source"] == "192.168.159.143"
    assert {a["service"] for a in data["admin_connections"]} == {"SMB"}
    rules = {a["rule_id"] for a in data["alerts"]}
    assert {"drl_sentinel_net_port_scan", "drl_sentinel_net_lateral_admin_fanout", "drl_sentinel_net_beaconing"} <= rules


def test_overview_inputs_permissions_and_isolation(api_env):
    client, token, _ = api_env
    assert client.get(BASE, params={"hours": 5}, headers=auth(token("subject-a"))).status_code == 422
    assert client.get(BASE, params={"hours": "x"}, headers=auth(token("subject-a"))).status_code == 422
    assert client.get(BASE, headers=auth(token("subject-b"), tenant="tenant_b")).status_code in (403, 404)
    other = client.get("/api/v1/tenants/tenant_b/network/overview", headers=auth(token("subject-b"), tenant="tenant_b"))
    assert other.status_code == 200 and other.json()["events"] == 0
    assert client.get(BASE).status_code == 401


def test_summarize_ignores_non_network_and_malformed_payloads():
    rows = [("e1", "t", {"category": "authentication"}), ("e2", "t", "not a dict"), ("e3", "t", {"category": "network"})]
    assert summarize(rows)["activity"] == {None: 1}
