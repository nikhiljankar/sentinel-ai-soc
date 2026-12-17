"""W2.1 threat intelligence: validation, feed safety, API security, detection matches."""
import json
import sqlite3

import httpx
import pytest
from test_api_security import auth
from test_behavior_detection import Sender, _alerts

from backend.database import connection as db_connection
from backend.detections.intel import observables
from backend.threat_intel import feeds
from backend.threat_intel.indicators import IndicatorError, normalize
from backend.threat_intel.service import misp_items

BASE = "/api/v1/tenants/tenant_default/threat-intel"
RULE = "drl_sentinel_threat_intel_match"


# ---------- pure validation ----------

@pytest.mark.parametrize(("kind", "raw", "expected"), [
    ("ip", " 203.0.113.7 ", "203.0.113.7"),
    ("ip", "2001:DB8:0:0::1", "2001:db8::1"),
    ("domain", "Evil.Example.COM.", "evil.example.com"),
    ("domain", "bücher.example", "xn--bcher-kva.example"),
    ("url", "https://bad.example/x?y=1", "https://bad.example/x?y=1"),
    ("sha256", "A" * 64, "a" * 64),
    ("md5", "0123456789abcdef0123456789ABCDEF", "0123456789abcdef0123456789abcdef"),
])
def test_normalize_accepts_and_canonicalizes(kind, raw, expected):
    assert normalize(kind, raw) == expected


@pytest.mark.parametrize(("kind", "raw"), [
    ("ip", "999.1.1.1"), ("ip", "evil.com"), ("domain", "no_tld"), ("domain", "a..b.com"),
    ("url", "javascript:alert(1)"), ("url", "ftp://x.example/a"), ("sha256", "abc"),
    ("sha1", "z" * 40), ("domain", "evil\x00.example.com"), ("url", "https://a.example/\r\nX: y"), ("bogus", "x"), ("url", "https://x.example/" + "a" * 3000),
])
def test_normalize_rejects_invalid(kind, raw):
    with pytest.raises(IndicatorError):
        normalize(kind, raw)


def test_parsers_keep_valid_rows_and_count_rejects():
    feodo = json.dumps([{"ip_address": "198.51.100.10", "status": "online", "malware": "QakBot"},
                        {"ip_address": "not-an-ip"}, "junk"]).encode()
    items, rejected = feeds.parse(feeds.FEEDS["abusech_feodo"], feodo)
    assert [(i["type"], i["value"], i["confidence"]) for i in items] == [("ip", "198.51.100.10", 90)]
    assert "QakBot" in items[0]["tags"] and rejected == 2
    csv_body = (b"# comment\n"
                b'"1","2026-12-01","https://dl.bad.example/a.exe","online","","malware_download","exe,Emotet","l","r"\n'
                b'"2","2026-12-01","javascript:x","offline","","x","","l","r"\n')
    items, rejected = feeds.parse(feeds.FEEDS["abusech_urlhaus"], csv_body)
    assert [(i["type"], i["value"]) for i in items] == [("url", "https://dl.bad.example/a.exe")]
    assert rejected == 1


def test_misp_event_import_maps_supported_attributes_only():
    event = {"Event": {"Tag": [{"name": "tlp:amber"}], "Attribute": [
        {"type": "ip-dst", "value": "192.0.2.50", "to_ids": True},
        {"type": "domain", "value": "c2.example.net"},
        {"type": "comment", "value": "free text"},
        {"type": "sha256", "value": "b" * 64, "to_ids": False},
    ], "Object": [{"Attribute": [{"type": "url", "value": "https://c2.example.net/p"}]}]}}
    items, skipped = misp_items(event)
    assert sorted((i["type"], i["value"]) for i in items) == [
        ("domain", "c2.example.net"), ("ip", "192.0.2.50"), ("url", "https://c2.example.net/p")]
    assert skipped == 2 and items[0]["tags"] == ["tlp:amber"]


def test_observables_use_known_fields_and_derive_url_domain():
    payload = {"extensions": {"source_fields": {
        "source.ip": "203.0.113.7", "url.full": "https://Bad.Example/x", "file.hash.sha256": "C" * 64,
        "message": "198.51.100.1 evil.com",  # free text is never parsed
    }}}
    assert sorted((t, v) for t, v, _f in observables(payload)) == [
        ("domain", "bad.example"), ("ip", "203.0.113.7"), ("sha256", "c" * 64),
        ("url", "https://Bad.Example/x")]


# ---------- feed download safety ----------

def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def test_download_refuses_redirects_errors_and_oversize(monkeypatch):
    feed = feeds.FEEDS["abusech_feodo"]
    with pytest.raises(feeds.FeedError, match="HTTP 302"):
        feeds.download(feed, _client(lambda r: httpx.Response(302, headers={"Location": "http://169.254.169.254/"})))
    with pytest.raises(feeds.FeedError, match="HTTP 500"):
        feeds.download(feed, _client(lambda r: httpx.Response(500)))
    monkeypatch.setattr(feeds, "MAX_FEED_BYTES", 10)
    with pytest.raises(feeds.FeedError, match="larger than"):
        feeds.download(feed, _client(lambda r: httpx.Response(200, content=b"x" * 11)))
    assert feeds.download(feed, _client(lambda r: httpx.Response(200, content=b"[]"))) == b"[]"


def test_catalog_is_https_only_and_feed_ids_are_not_urls(api_env):
    client, token, _ = api_env
    assert all(f.url.startswith("https://") for f in feeds.FEEDS.values())
    response = client.post(BASE + "/feeds/https:%2F%2Fevil.example/sync", headers=auth(token("subject-a")))
    assert response.status_code in (404, 422)
    response = client.post(BASE + "/feeds/not_a_feed/sync", headers=auth(token("subject-a")))
    assert response.status_code == 404


# ---------- API: permissions, tenant isolation, audit ----------

def _import(client, token, subject="subject-a", tenant="tenant_default", **body):
    body.setdefault("source", "analyst")
    return client.post(f"/api/v1/tenants/{tenant}/threat-intel/indicators/import",
                       json=body, headers=auth(token(subject), tenant))


def test_import_list_revoke_with_audit(api_env):
    client, token, database_path = api_env
    response = _import(client, token, indicators=[
        {"type": "ip", "value": "203.0.113.7", "confidence": 95, "tags": ["c2"]},
        {"type": "domain", "value": "Evil.Example.com"},
        {"type": "sha256", "value": "nothex"},
    ])
    assert response.status_code == 201, response.text
    assert response.json()["stored"] == 2 and response.json()["rejected"] == 1
    listed = client.get(BASE + "/indicators", headers=auth(token("subject-ro"))).json()
    assert {i["value"] for i in listed["items"]} == {"203.0.113.7", "evil.example.com"}
    target = next(i for i in listed["items"] if i["value"] == "203.0.113.7")
    assert target["tags"] == ["c2"] and target["status"] == "active"

    revoked = client.post(f"{BASE}/indicators/{target['indicator_id']}/revoke",
                          json={"reason": "false positive"}, headers=auth(token("subject-a")))
    assert revoked.status_code == 200 and revoked.json()["status"] == "revoked"
    again = client.post(f"{BASE}/indicators/{target['indicator_id']}/revoke",
                        json={"reason": "again"}, headers=auth(token("subject-a")))
    assert again.status_code == 404
    # A re-import refreshes the indicator but never silently un-revokes it.
    _import(client, token, indicators=[{"type": "ip", "value": "203.0.113.7"}])
    status = client.get(BASE + "/indicators", params={"q": "203.0.113"}, headers=auth(token("subject-a")))
    assert status.json()["items"][0]["status"] == "revoked"

    with sqlite3.connect(database_path) as db:
        actions = {row[0] for row in db.execute(
            "SELECT action FROM audit_events WHERE tenant_id='tenant_default' AND action LIKE 'threat_intel.%'")}
    assert {"threat_intel.indicators.imported", "threat_intel.indicator.revoked"} <= actions


def test_read_only_cannot_manage_and_misp_source_is_validated(api_env):
    client, token, _ = api_env
    assert _import(client, token, subject="subject-ro",
                   indicators=[{"type": "ip", "value": "203.0.113.8"}]).status_code == 403
    assert client.post(BASE + "/feeds/abusech_feodo/sync", headers=auth(token("subject-ro"))).status_code == 403
    assert _import(client, token, source="feed:abusech_feodo",
                   indicators=[{"type": "ip", "value": "203.0.113.8"}]).status_code == 422
    assert _import(client, token, source="Bad Source!",
                   indicators=[{"type": "ip", "value": "203.0.113.8"}]).status_code == 422
    assert _import(client, token, indicators=[]).status_code == 422
    assert _import(client, token, indicators=[{"type": "ip", "value": "1.2.3.4", "extra": 1}]).status_code == 422


def test_tenants_cannot_see_or_use_each_others_indicators(api_env):
    client, token, _ = api_env
    assert _import(client, token, subject="subject-b", tenant="tenant_b",
                   indicators=[{"type": "ip", "value": "198.51.100.77"}]).status_code == 201
    mine = client.get(BASE + "/indicators", headers=auth(token("subject-a"))).json()
    assert all(i["value"] != "198.51.100.77" for i in mine["items"])
    # A token for tenant_default cannot address tenant_b paths.
    other = client.get("/api/v1/tenants/tenant_b/threat-intel/indicators", headers=auth(token("subject-a")))
    assert other.status_code in (403, 404)


def test_feed_sync_stores_indicators_and_records_runs(api_env, monkeypatch):
    client, token, _ = api_env
    body = json.dumps([{"ip_address": "198.51.100.10", "status": "online"}]).encode()
    monkeypatch.setattr(feeds, "download", lambda feed, client=None: body)
    ok = client.post(BASE + "/feeds/abusech_feodo/sync", headers=auth(token("subject-a")))
    assert ok.status_code == 200 and ok.json()["status"] == "succeeded" and ok.json()["stored"] == 1

    def broken(feed, client=None):
        raise feeds.FeedError("abuse.ch Feodo Tracker answered HTTP 503")
    monkeypatch.setattr(feeds, "download", broken)
    failed = client.post(BASE + "/feeds/abusech_feodo/sync", headers=auth(token("subject-a"))).json()
    assert failed["status"] == "failed" and "503" in failed["error"]

    summary = client.get(BASE + "/summary", headers=auth(token("subject-ro"))).json()
    assert [r["status"] for r in summary["recent_runs"]] == ["failed", "succeeded"]
    assert {"indicator_type": "ip", "source": "feed:abusech_feodo", "n": 1} in summary["active"]
    assert {f["feed_id"] for f in summary["feeds"]} == {"abusech_feodo", "abusech_urlhaus"}


# ---------- detection through the real signed ingestion path ----------

def test_ingested_event_matching_an_indicator_raises_one_alert(api_env, tmp_path):
    client, token, _ = api_env
    assert _import(client, token, indicators=[{"type": "ip", "value": "203.0.113.66", "confidence": 90}]).status_code == 201
    assert _import(client, token, subject="subject-b", tenant="tenant_b",
                   indicators=[{"type": "ip", "value": "198.51.100.99"}]).status_code == 201
    sender = Sender(client, tmp_path)
    assert RULE in sender.send("Failed password for root from 203.0.113.66 port 4000 ssh2", 0)
    assert RULE not in sender.send("Failed password for root from 192.0.2.1 port 4001 ssh2", 5)
    # tenant_b's indicator must not match tenant_default's event
    assert RULE not in sender.send("Failed password for root from 198.51.100.99 port 4002 ssh2", 10)
    alerts = _alerts(client, token, RULE)
    assert len(alerts) == 1 and alerts[0]["severity"] == "high"
    detail = client.get(f"/api/v1/tenants/tenant_default/alerts/{alerts[0]['alert_id']}",
                        headers=auth(token("subject-a"))).json()
    clause = detail["rationale"]["matched_conditions"][0]
    assert clause["field"] == "intel.source.ip" and clause["source"] == "analyst" and clause["confidence"] == 90


def test_revoked_and_expired_indicators_do_not_match(api_env, tmp_path):
    client, token, _ = api_env
    _import(client, token, indicators=[{"type": "ip", "value": "203.0.113.70"}, {"type": "ip", "value": "203.0.113.71"}])
    listed = client.get(BASE + "/indicators", params={"q": "203.0.113.70"}, headers=auth(token("subject-a"))).json()
    client.post(f"{BASE}/indicators/{listed['items'][0]['indicator_id']}/revoke",
                json={"reason": "fp"}, headers=auth(token("subject-a")))
    with db_connection.get_connection() as db:
        db.execute("UPDATE threat_indicators SET expires_at='2000-01-01T00:00:00Z' WHERE value='203.0.113.71'")
        db.commit()
    sender = Sender(client, tmp_path)
    assert RULE not in sender.send("Failed password for root from 203.0.113.70 port 4100 ssh2", 0)
    assert RULE not in sender.send("Failed password for root from 203.0.113.71 port 4101 ssh2", 5)


def test_rule_appears_in_catalog(api_env):
    client, token, _ = api_env
    rules = client.get("/api/v1/tenants/tenant_default/detection-rules", headers=auth(token("subject-a")))
    assert rules.status_code == 200
    assert RULE in {r["rule_id"] for r in rules.json()["rules"]}


def test_intel_lookup_failure_never_blocks_other_rules(api_env, tmp_path, monkeypatch):
    """E.g. new code on a not-yet-migrated database: other rules still fire, error is audited."""
    client, token, database_path = api_env
    from backend.threat_intel import service as ti_service

    def missing_table(*_args, **_kwargs):
        raise sqlite3.OperationalError("no such table: threat_indicators")
    monkeypatch.setattr(ti_service, "match_observables", missing_table)
    sender = Sender(client, tmp_path)
    matched = sender.send("Failed password for root from 203.0.113.80 port 4200 ssh2", 0)
    assert "drl_sentinel_auth_login_failure" in matched and RULE not in matched
    with sqlite3.connect(database_path) as db:
        reasons = [row[0] for row in db.execute(
            "SELECT reason FROM audit_events WHERE action='detection.error' AND resource_id=?", (RULE,))]
    assert reasons == ["intel_evaluation_failed_OperationalError"]
