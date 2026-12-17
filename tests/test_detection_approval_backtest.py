"""H2b part B: two-person approval for weakening protected rules, and backtests."""
import sqlite3

import pytest
from test_api_security import auth
from test_behavior_detection import Sender, _alerts
from test_detection_tuning import BASE, BRUTE, FAIL, _put


@pytest.fixture
def second_admin(api_env):
    """user_c: another tenant_default administrator (subject-c)."""
    _client, _token, database_path = api_env
    with sqlite3.connect(database_path) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("INSERT INTO users(id,issuer,subject,email,display_name,status) "
                   "VALUES('user_c','https://issuer.test','subject-c','c@test','User C','active')")
        db.execute("INSERT INTO tenant_memberships(tenant_id,user_id,status) VALUES('tenant_default','user_c','active')")
        db.execute("INSERT INTO external_identities(id,tenant_id,provider_connection_id,subject,user_id,link_method) "
                   "VALUES('ei_c','tenant_default','pc_default','subject-c','user_c','verified_flow')")
        db.execute("INSERT INTO membership_roles(tenant_id,user_id,role_id) "
                   "VALUES('tenant_default','user_c','role_default_tenant_admin')")
        db.execute("INSERT INTO membership_role_grants(id,tenant_id,user_id,role_id,source_kind,source_key,granted_by) "
                   "VALUES('grant_c','tenant_default','user_c','role_default_tenant_admin','administrator','test:c','user_a')")
        db.commit()
    return "subject-c"


def _pending(client, token):
    return client.get(BASE + "/requests", headers=auth(token("subject-a"))).json()["requests"]


def test_disabling_a_protected_rule_needs_a_second_person(api_env, second_admin, tmp_path):
    client, token, database_path = api_env
    request = _put(client, token, BRUTE, enabled=False, reason="maintenance window for the scanner").json()
    assert request["needs_approval_because"] == "disabling a high rule"
    decide = lambda subject, verb: client.post(
        f"{BASE}/requests/{request['request_id']}/{verb}", headers=auth(token(subject)),
        json={"reason": "checked with the change ticket"})
    assert decide("subject-a", "approve").status_code == 403          # requester cannot approve
    assert decide("subject-ro", "approve").status_code == 403         # no detections:tune
    still_on = Sender(client, tmp_path)
    assert BRUTE in [r for r in [still_on.send(f"Failed password for root from 192.0.2.7 port {i} ssh2", i)
                                 for i in range(5)][-1]]
    approved = decide(second_admin, "approve")
    assert approved.status_code == 200 and approved.json()["applied"]["enabled"] is False
    assert decide(second_admin, "approve").status_code == 404         # decided once only
    assert BRUTE not in [Sender(client, tmp_path).send(f"Failed password for root from 192.0.2.8 port {i} ssh2", i)
                         for i in range(5)][-1]
    history = client.get(f"{BASE}/rules/{BRUTE}/history", headers=auth(token("subject-a"))).json()["history"]
    assert history[0]["after"]["approved_by"] == "user_c" and history[0]["changed_by"] == "user_a"
    with sqlite3.connect(database_path) as db:
        actions = {r[0] for r in db.execute("SELECT action FROM audit_events WHERE action LIKE 'detection.tuning.%'")}
    assert {"detection.tuning.requested", "detection.tuning.approved", "detection.tuning.updated"} <= actions


def test_rejected_expired_and_stale_requests_never_apply(api_env, second_admin):
    client, token, database_path = api_env
    first = _put(client, token, BRUTE, severity="info").json()
    assert client.post(f"{BASE}/requests/{first['request_id']}/reject", headers=auth(token(second_admin)),
                       json={"reason": "not justified by the ticket"}).json()["status"] == "rejected"
    second = _put(client, token, BRUTE, enabled=False).json()
    with sqlite3.connect(database_path) as db:
        db.execute("UPDATE detection_tuning_requests SET expires_at='2000-01-01T00:00:00Z' WHERE request_id=?",
                   (second["request_id"],))
        db.commit()
    expired = client.post(f"{BASE}/requests/{second['request_id']}/approve", headers=auth(token(second_admin)),
                          json={"reason": "late approval attempt"})
    assert expired.status_code == 409
    third = _put(client, token, BRUTE, enabled=False).json()
    assert _put(client, token, BRUTE, threshold=6).status_code == 200    # rule changes meanwhile
    stale = client.post(f"{BASE}/requests/{third['request_id']}/approve", headers=auth(token(second_admin)),
                        json={"reason": "approving an outdated request"})
    assert stale.status_code == 409
    rules = {r["rule_id"]: r for r in client.get(BASE + "/rules", headers=auth(token("subject-a"))).json()["rules"]}
    assert rules[BRUTE]["effective"] == {"enabled": True, "severity": "high"}
    with sqlite3.connect(database_path) as db, pytest.raises(sqlite3.IntegrityError):  # DB refuses self-approval
        db.execute("UPDATE detection_tuning_requests SET decided_by=requested_by WHERE request_id=?",
                   (third["request_id"],))


def test_backtest_compares_current_and_proposed_without_writing(api_env, tmp_path):
    client, token, database_path = api_env
    sender = Sender(client, tmp_path)
    for i in range(6):
        sender.send(f"Failed password for root from 203.0.113.80 port {i} ssh2", i * 5)
    for i in range(8):
        sender.send(f"Failed password for admin from 198.51.100.81 port {100 + i} ssh2", 60 + i * 5)
    with sqlite3.connect(database_path) as db:
        alerts_before = db.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0]
    result = client.post(f"{BASE}/rules/{BRUTE}/backtest", headers=auth(token("subject-a")),
                         json={"threshold": 8, "days": 1})
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["events_scanned"] == 14 and body["current"]["alerts"] == 2 and body["proposed"]["alerts"] == 1
    assert body["top_sources"] == [{"source": "198.51.100.81", "alerts": 1}]
    assert len(_alerts(client, token, BRUTE)) == 2  # matches what live detection actually produced
    quiet = client.post(f"{BASE}/rules/{FAIL}/backtest", headers=auth(token("subject-a")),
                        json={"suppress_fields": ["source.ip"], "suppress_window_seconds": 3600}).json()
    assert quiet["current"]["alerts"] == 14 and quiet["proposed"] == {"alerts": 2, "excepted": 0, "suppressed": 12}
    assert client.post(f"{BASE}/rules/{BRUTE}/backtest", headers=auth(token("subject-ro")), json={}).status_code == 403
    with sqlite3.connect(database_path) as db:
        assert db.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0] == alerts_before  # nothing written
