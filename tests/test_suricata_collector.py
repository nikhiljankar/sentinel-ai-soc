"""Network Security: Suricata collector on genuine EVE output, scan summaries, network rules, API and Key facts."""
import importlib.util
import json
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from backend.detections import engine
from backend.detections.rules import NET_IDS_MEDIUM, NET_PORT_SCAN, NETWORK_RULES, RULES

_ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("suricata_collector", _ROOT / "tools" / "collector" / "suricata_collector.py")
collector = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(collector)
# Real Suricata 7.0.3 output for: nmap -sS 300 ports, sqlmap web request, a response leaking "uid=0(root)",
# a TLS connection with a server name and a DNS lookup; addresses rewritten to the lab (Kali .145 -> Ubuntu .142).
SAMPLE = _ROOT / "tests" / "fixtures" / "suricata_eve_sample.json"


def _records():
    return [json.loads(line) for line in SAMPLE.read_text().splitlines() if line.strip()]


def _events(records=None, ignore=frozenset()):
    detectors, out = collector.Detectors(), []
    for record in records if records is not None else _records():
        out += collector.build_events(record, "ubuntu-sensor", detectors, ignore)
    return out + detectors.flush(None, "ubuntu-sensor")


def _by(activity):
    return [e for e in _events() if e["source_payload"]["activity"] == activity]


def _context(event):
    payload = dict(event["source_payload"])
    return {"payload": {**payload, "extensions": {"source_fields": payload.pop("source_fields")}}}


def _fired(event):
    return {rule.rule_id for rule in RULES if engine.evaluate(rule, _context(event))[0]}


def test_genuine_eve_output_becomes_seven_events():
    activities = sorted(e["source_payload"]["activity"] for e in _events())
    assert activities == ["dns_query", "http_request", "http_request", "ids_alert", "ids_alert", "port_scan", "tls_connection"]
    keys = [e["idempotency_key"] for e in _events()]
    assert len(set(keys)) == len(keys) and all(e["event_time"].endswith("Z") for e in _events())


def test_ids_alert_fields_include_mitre_from_the_rule_metadata():
    sqlmap = next(e for e in _by("ids_alert") if "Sqlmap" in e["source_payload"]["summary"])
    fields = sqlmap["source_payload"]["source_fields"]
    assert fields["ids.signature_id"] == 2008538 and fields["ids.severity"] == 2
    assert fields["ids.mitre_technique"] == "T1595" and fields["ids.mitre_tactic"] == "Reconnaissance"
    assert fields["source.ip"] == "192.168.159.145" and fields["destination.port"] == 8088
    assert fields["observer.name"] == "ubuntu-sensor"
    assert sqlmap["source_payload"]["severity"] in ("low", "medium")  # never "high": the rules decide


def test_port_scan_is_one_summary_with_real_totals():
    scan, = _by("port_scan")
    fields = scan["source_payload"]["source_fields"]
    assert fields["scan.ports_probed"] == 300 and fields["scan.hosts_probed"] == 1
    assert fields["source.ip"] == "192.168.159.145" and fields["destination.ip"] == "192.168.159.142"
    assert "300 ports" in scan["source_payload"]["summary"]


def test_http_dns_tls_fields():
    sqlmap_request = next(e for e in _by("http_request") if "sqlmap" in json.dumps(e))
    fields = sqlmap_request["source_payload"]["source_fields"]
    assert fields["url.full"] == "http://192.168.159.142:8088/index.html?id=1%27%20OR%201=1--"
    assert fields["user_agent.original"].startswith("sqlmap/")
    assert _by("dns_query")[0]["source_payload"]["source_fields"]["dns.question.name"] == "evil-c2.example.net"
    tls = _by("tls_connection")[0]["source_payload"]["source_fields"]
    assert tls["tls.sni"] == "c2.example.test" and tls["destination.domain"] == "c2.example.test"


def test_own_uploads_to_the_entrance_are_ignored_but_alerts_are_not():
    records = _records()
    ignored = _events(records, collector.parse_ignore(["192.168.159.142:8443", "192.168.159.142:8088"]))
    activities = sorted(e["source_payload"]["activity"] for e in ignored)
    assert "tls_connection" not in activities and "http_request" not in activities
    assert activities.count("ids_alert") == 2  # alerts on the entrance are always sent


@pytest.mark.parametrize("bad", ["8443", "host:8443", "192.168.159.142", "1.2.3.4:x"])
def test_ignore_must_be_ip_and_port(bad):
    with pytest.raises(SystemExit):
        collector.parse_ignore([bad])


def _flow(source, dest, port, at, proto="TCP", pkts=1, bytes_=60, toclient=1):
    stamp = (datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc) + timedelta(seconds=at)).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
    return {"event_type": "flow", "timestamp": stamp, "src_ip": source, "dest_ip": dest, "dest_port": port, "proto": proto,
            "flow_id": at * 1000 + port, "flow": {"pkts_toserver": pkts, "bytes_toserver": bytes_, "pkts_toclient": toclient, "end": stamp}}


def test_normal_traffic_is_not_a_scan():
    browsing = [_flow("192.168.159.143", "203.0.113.10", 443, i, pkts=20, bytes_=5000) for i in range(100)]
    dns = [_flow("192.168.159.143", "192.168.159.2", 53, i, proto="UDP", pkts=1, toclient=0) for i in range(50)]
    assert _events(browsing + dns) == []


def test_host_sweep_and_repeat_suppression():
    sweep = [_flow("192.168.159.145", f"192.168.159.{10 + i}", 445, i) for i in range(12)]
    first = _events(sweep)
    assert len(first) == 1 and first[0]["source_payload"]["source_fields"]["scan.kind"] == "host sweep"
    detector = collector.ScanDetector()
    out = []
    for i in range(40):  # one long scan, two quiet gaps under the repeat time: still a single summary
        out += detector.feed(_flow("192.168.159.145", "192.168.159.142", 1000 + i, i * 2), "s")
    out += detector.feed(_flow("192.168.159.145", "192.168.159.142", 5000, 200), "s")  # 120 s later, within 5 min
    out += detector.flush(None, "s")
    assert len(out) == 1


def test_scan_summary_waits_for_quiet():
    detector = collector.ScanDetector()
    for i in range(20):
        assert detector.feed(_flow("192.168.159.145", "192.168.159.142", 2000 + i, i), "s") == []
    assert detector.flush(datetime(2026, 12, 16, 10, 0, 22, tzinfo=timezone.utc).timestamp(), "s") == []  # 3 s quiet
    done = detector.flush(datetime(2026, 12, 16, 10, 0, 40, tzinfo=timezone.utc).timestamp(), "s")
    assert len(done) == 1 and done[0]["source_payload"]["source_fields"]["scan.ports_probed"] == 20


def test_suricata_8_dns_request_type_and_skipped_answers():
    query = {"event_type": "dns", "timestamp": "2026-12-16T10:00:00.000000+0000", "src_ip": "192.168.159.143",
             "dest_ip": "192.168.159.2", "dest_port": 53, "proto": "UDP", "dns": {"type": "request", "rrname": "Example.COM."}}
    answer = {**query, "dns": {"type": "answer", "rrname": "example.com"}}
    events = _events([query, answer])
    assert [e["source_payload"]["source_fields"]["dns.question.name"] for e in events] == ["example.com"]


def test_network_rules_fire_on_the_sample():
    fired = set().union(*(_fired(e) for e in _events()))
    assert {NET_IDS_MEDIUM.rule_id, NET_PORT_SCAN.rule_id} <= fired
    assert "drl_sentinel_generic_severity_high" not in fired
    assert NET_PORT_SCAN.mitre == ("T1046",)


@pytest.mark.parametrize("severity,rule", [(1, "drl_sentinel_net_ids_high"), (2, "drl_sentinel_net_ids_medium"),
                                           (3, "drl_sentinel_net_ids_low")])
def test_ids_severity_maps_to_one_rule(severity, rule):
    record = {"event_type": "alert", "timestamp": "2026-12-16T10:00:00.000000+0000", "src_ip": "203.0.113.66",
              "dest_ip": "192.168.159.142", "proto": "TCP", "alert": {"signature": "X", "signature_id": 1, "severity": severity}}
    event, = _events([record])
    assert _fired(event) & {r.rule_id for r in NETWORK_RULES} == {rule}


def test_malformed_and_unknown_records_are_skipped():
    assert _events([{"event_type": "stats"}, {"event_type": "fileinfo"}, {"event_type": "alert"}])[0]["source_payload"]["activity"] == "ids_alert"
    assert collector.build_events({"event_type": "flow", "timestamp": "bad"}, "s", collector.Detectors()) == []


# --- through the API: signed ingestion -> rules + threat intel -> Key facts -------------------------
def test_network_events_through_the_api(api_env, tmp_path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from test_api_security import auth
    from test_behavior_detection import _alerts
    from test_behavior_detection import collector as ssh_collector

    from backend.events.workloads import issue_workload_key

    client, token, _ = api_env
    base = "/api/v1/tenants/tenant_default"
    assert client.post(base + "/threat-intel/indicators/import", headers=auth(token("subject-a")), json={
        "source": "analyst", "indicators": [{"type": "domain", "value": "evil-c2.example.net", "confidence": 90}]}).status_code == 201
    key_file = tmp_path / "suricata.pem"
    credential = issue_workload_key(tenant_id="tenant_default", source_id="network-suricata", source_instance_id="ubuntu-sensor",
                                    connector_id="suricata-eve", product="suricata", private_key_file=key_file, expires_in_days=1)
    key = load_pem_private_key(key_file.read_bytes(), password=None)
    path, matched = base + "/events", set()
    now = datetime.now(timezone.utc) - timedelta(minutes=2)
    for index, event in enumerate(_events()):
        event = {**event, "event_time": (now + timedelta(seconds=index)).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                 "idempotency_key": event["idempotency_key"][:100] + uuid.uuid4().hex[:8]}
        raw = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
        timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
        response = client.post(path, content=raw, headers={
            "Content-Type": "application/json", "X-Sentinel-Key-Id": credential["key_id"], "X-Sentinel-Timestamp": timestamp,
            "X-Sentinel-Nonce": nonce, "X-Sentinel-Signature": key.sign(ssh_collector.signing_message(path, timestamp, nonce, raw)).hex()})
        assert response.status_code == 202, response.text
        matched |= set(response.json()["detection"]["matched_rule_ids"])
    assert {NET_IDS_MEDIUM.rule_id, NET_PORT_SCAN.rule_id, "drl_sentinel_threat_intel_match"} <= matched

    scan_alert = _alerts(client, token, NET_PORT_SCAN.rule_id)[0]
    facts = client.get(f"{base}/context/alerts/{scan_alert['alert_id']}", headers=auth(token("subject-a"))).json()
    assert facts["network"]["scan"]["ports"] == 300 and facts["source"]["ip"] == "192.168.159.145"
    ids_alert = [a for a in _alerts(client, token, NET_IDS_MEDIUM.rule_id) if "Sqlmap" in json.dumps(a)] or \
        _alerts(client, token, NET_IDS_MEDIUM.rule_id)
    facts = client.get(f"{base}/context/alerts/{ids_alert[0]['alert_id']}", headers=auth(token("subject-a"))).json()
    assert facts["network"]["ids"]["signature"] and facts["destination"]["port"] in (8088, 34878)


def test_suricata_8_dns_v3_layout():
    record = {"event_type": "dns", "timestamp": "2026-12-16T10:00:00.000000+0000", "src_ip": "192.168.159.143",
              "dest_ip": "192.168.159.2", "dest_port": 53, "proto": "UDP",
              "dns": {"version": 3, "type": "request", "id": 7, "queries": [{"rrname": "evil-c2.example.net", "rrtype": "A"}]}}
    event, = _events([record])
    fields = event["source_payload"]["source_fields"]
    assert fields["dns.question.name"] == "evil-c2.example.net" and fields["dns.question.type"] == "A"


# --- part 2: admin connections between internal machines (lateral movement) and beaconing ----------
def _stamp(at):
    return (datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc) + timedelta(seconds=at)).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def _session(source, dest, port, at, kind="flow", pkts=12):
    record = {"event_type": kind, "timestamp": _stamp(at), "src_ip": source, "dest_ip": dest, "src_port": 50000 + at % 1000,
              "dest_port": port, "proto": "TCP", "flow_id": at * 7 + port}
    if kind == "flow":
        record["flow"] = {"pkts_toserver": pkts, "pkts_toclient": pkts, "bytes_toserver": 2000, "bytes_toclient": 3000,
                          "start": _stamp(at), "end": _stamp(at + 5)}
    if kind == "ssh":
        record["ssh"] = {"client": {"software_version": "OpenSSH_9.7p1"}, "server": {"software_version": "OpenSSH_9.6"}}
    return record


def test_admin_connection_first_sight_and_throttle():
    events = _events([_session("192.168.159.145", "192.168.159.142", 22, 0, kind="ssh"),
                      _session("192.168.159.145", "192.168.159.142", 22, 30),            # same session's flow: throttled
                      _session("192.168.159.145", "192.168.159.143", 445, 40),           # another machine: sent
                      _session("192.168.159.145", "192.168.159.142", 22, 700, kind="ssh")])  # after 10 minutes: sent
    summaries = [e["source_payload"]["summary"] for e in events]
    assert summaries == ["192.168.159.145 connected to SSH on 192.168.159.142:22 (OpenSSH_9.7p1)",
                         "192.168.159.145 connected to SMB on 192.168.159.143:445",
                         "192.168.159.145 connected to SSH on 192.168.159.142:22 (OpenSSH_9.7p1)"]
    assert all(e["source_payload"]["activity"] == "admin_connection" for e in events)


@pytest.mark.parametrize("record", [
    _session("192.168.159.145", "203.0.113.5", 22, 0),          # to the internet: not lateral
    _session("192.168.159.145", "192.168.159.142", 8443, 0),    # not an admin port
    _session("192.168.159.145", "192.168.159.142", 445, 0, pkts=2),  # a probe, not a session
])
def test_not_admin_connections(record):
    assert _events([record]) == []


def _beacon_flows(source, dest, port, every, count, jitter=()):
    return [{"event_type": "flow", "timestamp": _stamp(i * every + (jitter[i] if i < len(jitter) else 0)), "src_ip": source,
             "dest_ip": dest, "dest_port": port, "proto": "TCP", "flow_id": i,
             "flow": {"pkts_toserver": 8, "pkts_toclient": 8, "bytes_toserver": 900, "bytes_toclient": 1200,
                      "start": _stamp(i * every + (jitter[i] if i < len(jitter) else 0))}} for i in range(count)]


def test_regular_call_home_is_reported_once_with_the_server_name():
    tls = {"event_type": "tls", "timestamp": _stamp(0), "src_ip": "192.168.159.143", "dest_ip": "203.0.113.66",
           "dest_port": 443, "proto": "TCP", "tls": {"sni": "cdn-update.example.net", "version": "TLS 1.2"}}
    events = _events([tls] + _beacon_flows("192.168.159.143", "203.0.113.66", 443, 60, 12, jitter=(0, 2, -1, 1, 0, -2, 1)))
    beacons = [e for e in events if e["source_payload"]["activity"] == "beacon_suspected"]
    assert len(beacons) == 1
    fields = beacons[0]["source_payload"]["source_fields"]
    assert 55 <= fields["beacon.interval_seconds"] <= 65 and fields["destination.domain"] == "cdn-update.example.net"
    assert "every 60s" in beacons[0]["source_payload"]["summary"] or "every 59s" in beacons[0]["source_payload"]["summary"]


@pytest.mark.parametrize("flows", [
    _beacon_flows("192.168.159.143", "203.0.113.66", 443, 60, 12, jitter=(0, 40, -30, 25, 0, -45, 35, 10, -20, 30)),  # irregular
    _beacon_flows("192.168.159.143", "203.0.113.66", 443, 60, 4),        # too few
    _beacon_flows("192.168.159.143", "192.168.159.2", 123, 64, 12),      # NTP (and internal)
    _beacon_flows("192.168.159.143", "203.0.113.66", 123, 64, 12),       # NTP to the internet
    _beacon_flows("192.168.159.143", "203.0.113.66", 443, 2, 12),        # faster than 10 s: streaming, not a beacon
])
def test_not_beacons(flows):
    assert [e for e in _events(flows) if e["source_payload"]["activity"] == "beacon_suspected"] == []


def test_admin_fanout_decision_fires_once_at_the_third_machine():
    from backend.detections.behavior import ADMIN_CONNECTION, BehaviorSpec, decide
    spec = BehaviorSpec("admin_fanout", 600, 3)
    now = datetime(2026, 12, 16, 10, 10, tzinfo=timezone.utc)
    seen = lambda *targets: [(now - timedelta(seconds=60 * i), ADMIN_CONNECTION, {"source.ip": "192.168.159.145", "destination.ip": t})
                             for i, t in enumerate(targets, 1)]
    this = lambda target: {"source.ip": "192.168.159.145", "destination.ip": target}
    assert decide(spec, this("10.0.0.3"), now, seen("10.0.0.1", "10.0.0.2"))[0] is True
    assert decide(spec, this("10.0.0.2"), now, seen("10.0.0.1", "10.0.0.2"))[0] is False      # not a new machine
    assert decide(spec, this("10.0.0.4"), now, seen("10.0.0.1", "10.0.0.2", "10.0.0.3"))[0] is False  # 4th: already alerted
    old = [(now - timedelta(minutes=30), ADMIN_CONNECTION, {"source.ip": "192.168.159.145", "destination.ip": "10.0.0.1"})]
    assert decide(spec, this("10.0.0.3"), now, old + seen("10.0.0.2"))[0] is False             # outside the window
    logins = [(now - timedelta(seconds=30), "failure", {"source.ip": "192.168.159.145", "destination.ip": "10.0.0.9"})]
    assert decide(spec, this("10.0.0.3"), now, logins + seen("10.0.0.2"))[0] is False          # logins do not count


def test_lateral_movement_and_beaconing_through_the_api(api_env, tmp_path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from test_behavior_detection import collector as ssh_collector

    from backend.events.workloads import issue_workload_key

    client, token, _ = api_env
    key_file = tmp_path / "suricata2.pem"
    credential = issue_workload_key(tenant_id="tenant_default", source_id="network-suricata", source_instance_id="sensor-2",
                                    connector_id="suricata-eve", product="suricata", private_key_file=key_file, expires_in_days=1)
    key = load_pem_private_key(key_file.read_bytes(), password=None)
    path = "/api/v1/tenants/tenant_default/events"
    base = int((datetime.now(timezone.utc) - timedelta(minutes=5)).timestamp()) - int(datetime(2026, 12, 16, 10, tzinfo=timezone.utc).timestamp())
    records = [_session("192.168.159.145", f"192.168.159.{10 + i}", 445, base + 20 * i) for i in range(4)]
    records += _beacon_flows("192.168.159.143", "203.0.113.66", 443, 30, 8)
    fired = []
    for event in _events(records):
        raw = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
        timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
        response = client.post(path, content=raw, headers={
            "Content-Type": "application/json", "X-Sentinel-Key-Id": credential["key_id"], "X-Sentinel-Timestamp": timestamp,
            "X-Sentinel-Nonce": nonce, "X-Sentinel-Signature": key.sign(ssh_collector.signing_message(path, timestamp, nonce, raw)).hex()})
        assert response.status_code == 202, response.text
        fired.append(set(response.json()["detection"]["matched_rule_ids"]))
    lateral = [i for i, ids in enumerate(fired) if "drl_sentinel_net_lateral_admin_fanout" in ids]
    assert lateral == [2]  # exactly once, at the third machine
    assert any("drl_sentinel_net_beaconing" in ids for ids in fired)
